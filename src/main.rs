//! Argv law CLI. Typed verdict is Cap'n `PolicyDecision` (see lib).
//! `check-mail` reads an RFC 5322 message on stdin and prints allow.
//! `check-text` reads a text and a private context config and prints allow.

use std::env;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{self, Command};

use ljos_policyd::{
    check_mail_argv, check_with, decode_shell_check_request, encode_fail_open, encode_verdict,
    MAIL_MESSAGE_MAX,
};

/// Exit status when a warning blocks, and when `check-mail`, `check-text`,
/// `replay`, or `rules` is used wrong.
///
/// Claude Code treats a hook exit of 2 as a block of that tool call.
/// The same status is already the usage error for a missing config.
const BLOCKED: i32 = 2;

/// Maximum Cap'n `ShellCheck` stdin message size (4 MiB).
const CAPNP_STDIN_MAX: u64 = 4 * 1024 * 1024;

/// The usage lines. `help` prints them on stdout. A bad `check-mail` or
/// `check-text` call prints them on stderr. The last line points at the
/// verb table in the README.
fn usage_text() -> &'static str {
    "\
usage: ljos-policyd check|exec|capnp|explain|version -- argv...
usage: ljos-policyd capnp [--user-allow PAT] [--config PATH] [--stdin | -- argv...]
usage: ljos-policyd explain [--json|--sarif] [--user-allow PAT] [--config PATH] -- argv...
usage: ljos-policyd check-mail --config PATH [--argv [--] RECIPIENT...]
usage: ljos-policyd check-text [--config PATH] [--path TARGET_PATH] [--file FILE]
usage: ljos-policyd replay [DENY_LOG]
usage: ljos-policyd rules [--json]
see the verb table in README.md
"
}

fn usage() {
    eprint!("{}", usage_text());
}

/// `rules` and `rules --json` print the table. Any other word is usage.
fn rules_verb(args: &[String]) -> i32 {
    let json = match args {
        [] => false,
        [flag] if flag == "--json" => true,
        _ => {
            usage();
            return BLOCKED;
        }
    };
    let rows = ljos_policyd::rules();
    if json {
        println!("{}", rules_json(rows));
    } else {
        for rule in rows {
            println!("{}\t{}\t{}", rule.name(), rule.kind(), rule.warning());
        }
    }
    0
}

fn rules_json(rows: &[ljos_policyd::Rule]) -> String {
    let mut out = String::from("[");
    for (i, rule) in rows.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":");
        out.push_str(&json_string(rule.name()));
        out.push_str(",\"kind\":");
        out.push_str(&json_string(rule.kind()));
        out.push_str(",\"warning\":");
        out.push_str(&json_string(rule.warning()));
        out.push('}');
    }
    out.push(']');
    out
}

fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // U+2028 and U+2029 are not controls. Left raw they split the
            // one-line JSON document the verb prints.
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn main() {
    ljos_policyd::enable_inline_phronesis();
    process::exit(enter());
}

fn is_capnp_invocation() -> bool {
    env::args().nth(1).as_deref() == Some("capnp")
}

/// The process entry. A panic, a parse error, a missing rules file, or an
/// I/O failure inside the check prints `allow` (or emits a fail-open Cap'n
/// `PolicyDecision` for `capnp`) and exits 0.
fn enter() -> i32 {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
        Ok(code) => code,
        Err(_) => {
            if is_capnp_invocation() {
                capnp_fail_open("main")
            } else {
                println!("allow\tfail-open\tmain");
                0
            }
        }
    }
}

fn allow_open(reason: &str) -> i32 {
    println!("allow\tfail-open\t{reason}");
    0
}

fn capnp_fail_open(reason: &str) -> i32 {
    if let Ok(bytes) = encode_fail_open(reason) {
        let _ = io::stdout().write_all(&bytes);
    }
    0
}

/// `LJOS_POLICYD_FAULT` is read only while this binary is built for its
/// own tests. The release binary does not read it. A debug build also
/// reads the site when `LJOS_POLICYD_FAULT_INJECT` is `1`, so the exec
/// suite can panic one site and watch the process.
fn entry_fault(site: &str) {
    if fault_site_armed(site) {
        panic!("fault {site}");
    }
}

fn fault_site_armed(site: &str) -> bool {
    #[cfg(test)]
    {
        std::env::var("LJOS_POLICYD_FAULT").ok().as_deref() == Some(site)
    }
    #[cfg(all(not(test), debug_assertions))]
    {
        std::env::var("LJOS_POLICYD_FAULT_INJECT").as_deref() == Ok("1")
            && std::env::var("LJOS_POLICYD_FAULT").ok().as_deref() == Some(site)
    }
    #[cfg(not(any(test, debug_assertions)))]
    {
        let _ = site;
        false
    }
}

fn run() -> i32 {
    entry_fault("main");
    ljos_policyd::fault("main");
    let mut args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        return allow_open("no args");
    }
    let verb = args.remove(0);
    if args.first().map(String::as_str) == Some("--") {
        args.remove(0);
    }
    match verb.as_str() {
        "check" => {
            let (rules, config, argv) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| user_allows(&args)))
                {
                    Ok(parsed) => parsed,
                    Err(_) => return allow_open("user_allows"),
                };
            let mut ctx = ljos_policyd::Context::from_env();
            ctx.user_allow.extend(rules);
            if config.is_some() {
                ctx.config_path = config;
            }
            let v = ljos_policyd::verdict_with(&argv, &ctx);
            if let Some(hit) = v.strip_prefix("allow\twarn\t") {
                if ctx.config_path.as_deref().is_some_and(blocks_on_warning) {
                    println!("deny\t{hit}");
                    return BLOCKED;
                }
            }
            println!("{v}");
            return 0;
        }
        "explain" => {
            let mut format = "text";
            let mut stripped: Vec<String> = Vec::with_capacity(args.len());
            let mut past_sep = false;
            for arg in &args {
                if !past_sep && arg == "--" {
                    past_sep = true;
                    stripped.push(arg.clone());
                    continue;
                }
                if !past_sep && arg == "--json" {
                    format = "json";
                    continue;
                }
                if !past_sep && arg == "--sarif" {
                    format = "sarif";
                    continue;
                }
                stripped.push(arg.clone());
            }
            let (rules, config, argv) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    user_allows(&stripped)
                })) {
                    Ok(parsed) => parsed,
                    Err(_) => return allow_open("user_allows"),
                };
            let mut ctx = ljos_policyd::Context::from_env();
            ctx.user_allow.extend(rules);
            if config.is_some() {
                ctx.config_path = config;
            }
            let trace = ljos_policyd::explain_argv(&argv, &ctx);
            match format {
                "json" => print!("{}", trace.render_json()),
                "sarif" => print!("{}", trace.render_sarif()),
                _ => print!("{}", trace.render_text()),
            }
            return 0;
        }
        "capnp" => {
            let (rules, config, argv) =
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| user_allows(&args)))
                {
                    Ok(parsed) => parsed,
                    Err(_) => return capnp_fail_open("user_allows"),
                };
            let argv = if argv.len() == 1 && argv[0] == "--stdin" {
                let mut buf = Vec::new();
                if io::stdin()
                    .take(CAPNP_STDIN_MAX + 1)
                    .read_to_end(&mut buf)
                    .is_err()
                    || buf.len() as u64 > CAPNP_STDIN_MAX
                {
                    return capnp_fail_open("stdin io");
                }
                match decode_shell_check_request(&buf) {
                    Ok((argv, _cwd)) => argv,
                    Err(_) => return capnp_fail_open("capnp parse"),
                }
            } else {
                argv
            };
            let mut ctx = ljos_policyd::Context::from_env();
            ctx.user_allow.extend(rules);
            if config.is_some() {
                ctx.config_path = config;
            }
            let c = check_with(&argv, &ctx);
            let block = ctx.config_path.as_deref().is_some_and(blocks_on_warning);
            let (bytes, blocked) = match encode_verdict(&argv, &c, block) {
                Ok(out) => out,
                Err(_) => return capnp_fail_open("internal error"),
            };
            if io::stdout().write_all(&bytes).is_err() {
                return capnp_fail_open("io");
            }
            return if blocked { BLOCKED } else { 0 };
        }
        "exec" => return exec_verb(&args),
        "check-mail" => {
            let Some(mail) = mail_args(&args) else {
                usage();
                process::exit(2);
            };
            let mut buf = Vec::new();
            let mut input = io::stdin().take(MAIL_MESSAGE_MAX as u64 + 1);
            if input.read_to_end(&mut buf).is_err() {
                return allow_open("io");
            }
            let v = check_mail_argv(&buf, Path::new(&mail.config), &mail.recipients);
            println!("{}", v.json());
        }
        "check-text" => return check_text_verb(&args),
        "replay" => {
            let path = args
                .first()
                .map(std::path::PathBuf::from)
                .or_else(ljos_policyd::deny_log_path)
                .unwrap_or_else(|| {
                    eprintln!("replay: no deny log path");
                    process::exit(2);
                });
            let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
                eprintln!("replay: {}: {e}", path.display());
                process::exit(2);
            });
            let mut seen = 0usize;
            let mut warn = 0usize;
            let mut plain = 0usize;
            // A warning still names a rule. A plain `allow` is silent.
            // These are the other kinds `verdict_line` prints, in the
            // order the summary names them, so a rewrite is not counted
            // as a silent allow.
            let mut kinds = [
                ("rewrite", 0usize),
                ("user-rule", 0usize),
                ("consent", 0usize),
                ("fail-open", 0usize),
            ];
            // A kind this build does not list, in the order the log first
            // shows it, so the named counts still add up to the rows.
            let mut extra: Vec<(String, usize)> = Vec::new();
            for row in text.lines().filter(|l| !l.trim().is_empty()) {
                let mut fields = row.splitn(3, '\t');
                let (Some(_when), Some(was), Some(line)) =
                    (fields.next(), fields.next(), fields.next())
                else {
                    continue;
                };
                seen += 1;
                let argv = ljos_policyd::replay_argv(line);
                let now = ljos_policyd::verdict_quiet(&argv);
                let kind = if now == "allow" {
                    "allow"
                } else if let Some(rest) = now.strip_prefix("allow\t") {
                    rest.split('\t')
                        .next()
                        .filter(|kind| !kind.is_empty())
                        .unwrap_or("allow")
                } else {
                    now.split('\t')
                        .next()
                        .filter(|kind| !kind.is_empty())
                        .unwrap_or("other")
                };
                if kind == "warn" {
                    warn += 1;
                } else if kind == "allow" {
                    plain += 1;
                } else if let Some(slot) = kinds.iter_mut().find(|(name, _)| *name == kind) {
                    slot.1 += 1;
                } else if let Some(slot) = extra.iter_mut().find(|(name, _)| name == kind) {
                    slot.1 += 1;
                } else {
                    extra.push((kind.to_string(), 1));
                }
                println!("was deny\t{was}\tnow {now}\t{line}");
            }
            // One row is "line". Zero and every larger count are "lines".
            let noun = if seen == 1 { "line" } else { "lines" };
            let mut parts = vec![format!("{warn} still warn"), format!("{plain} now allow")];
            for (name, n) in kinds {
                if n > 0 {
                    parts.push(format!("{n} now {name}"));
                }
            }
            for (name, n) in &extra {
                parts.push(format!("{n} now {name}"));
            }
            println!("{seen} logged {noun}: {}", parts.join(", "));
        }
        "rules" => return rules_verb(&args),
        "version" | "--version" => {
            println!(
                "ljos-policyd {} ({})",
                env!("CARGO_PKG_VERSION"),
                ljos_policyd::BACKEND
            );
        }
        "help" | "--help" | "-h" => {
            print!("{}", usage_text());
        }
        _ => return allow_open("unknown verb"),
    }
    0
}

/// Run ARGV. A panic while reading policyd's own flags prints the
/// fail-open line on stderr and still runs the argv after those flags.
/// Stdout belongs to the command.
fn exec_verb(args: &[String]) -> i32 {
    let (rules, config, argv) =
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| user_allows(args))) {
            Ok(parsed) => parsed,
            Err(_) => {
                eprintln!("allow\tfail-open\tuser_allows");
                let (_, _, argv) = leading_flags(args);
                return run_command(&argv);
            }
        };
    let mut ctx = ljos_policyd::Context::from_env();
    ctx.user_allow.extend(rules);
    // The file is read only for the setting. A missing file stays a
    // warning, and the command still runs. `check` fail-opens that case.
    let v = ljos_policyd::verdict_with(&argv, &ctx);
    if let Some(hit) = v.strip_prefix("allow\twarn\t") {
        eprintln!("allow\twarn\t{hit}");
        if config.as_deref().is_some_and(blocks_on_warning) {
            eprintln!("exec: not run because block-on-warning is on");
            return BLOCKED;
        }
    }
    run_command(&argv)
}

fn run_command(argv: &[String]) -> i32 {
    if argv.is_empty() {
        return 0;
    }
    match Command::new(&argv[0]).args(&argv[1..]).status() {
        Ok(status) => status.code().unwrap_or(127),
        Err(e) => {
            eprintln!("exec: {e}");
            127
        }
    }
}

/// `--user-allow PATTERN` and `--config PATH` are policyd's own flags,
/// and only when they lead the command. A `--` ends those flags. Nothing
/// after it, and no `--` inside the command, is read as a policyd flag.
/// The pattern is the line `ljos rule --user` wrote with verdict allow.
/// A `--config` file that is not there allows the command.
fn user_allows(args: &[String]) -> (Vec<String>, Option<String>, Vec<String>) {
    entry_fault("user_allows");
    ljos_policyd::fault("user_allows");
    leading_flags(args)
}

fn leading_flags(args: &[String]) -> (Vec<String>, Option<String>, Vec<String>) {
    let mut rules = Vec::new();
    let mut config = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if let Some(pattern) = arg.strip_prefix("--user-allow=") {
            if !pattern.is_empty() {
                rules.push(pattern.to_string());
            }
            i += 1;
            continue;
        }
        if let Some(path) = arg.strip_prefix("--config=") {
            config = Some(path.to_string());
            i += 1;
            continue;
        }
        if arg == "--user-allow" {
            if let Some(pattern) = args
                .get(i + 1)
                .filter(|p| !p.is_empty() && !p.starts_with('-'))
            {
                rules.push(pattern.clone());
                i += 2;
                continue;
            }
        }
        if arg == "--config" {
            if let Some(path) = args
                .get(i + 1)
                .filter(|p| !p.is_empty() && !p.starts_with('-'))
            {
                config = Some(path.clone());
                i += 2;
                continue;
            }
        }
        if arg == "--" {
            return (rules, config, args[i + 1..].to_vec());
        }
        return (rules, config, args[i..].to_vec());
    }
    (rules, config, Vec::new())
}

/// A `block-on-warning true` line in the `--config` file. The last such
/// line wins, so a later `false` turns the setting off. A file that
/// cannot be read, another value, or no line leaves every warning an allow.
fn blocks_on_warning(path: &str) -> bool {
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    text.lines()
        .rev()
        .find_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("block-on-warning"))
                .then(|| words.next() == Some("true") && words.next().is_none())
        })
        .unwrap_or(false)
}

struct TextArgs {
    config: Option<String>,
    path: Option<String>,
    file: Option<String>,
}

/// `--config`, `--path`, and `--file` in either `--flag VALUE` or
/// `--flag=VALUE` form. A repeated flag, a missing value, or any other
/// word is a usage error. All three flags are optional.
fn text_args(args: &[String]) -> Option<TextArgs> {
    let mut config = None;
    let mut path = None;
    let mut file = None;
    let mut i = 0;
    while i < args.len() {
        let (name, inline) = text_opt(args[i].as_str())?;
        let (value, step) = match inline {
            Some(value) => (value.to_string(), 1),
            None => {
                let value = args.get(i + 1)?;
                if value.is_empty() || value.starts_with('-') {
                    return None;
                }
                (value.clone(), 2)
            }
        };
        if value.is_empty() {
            return None;
        }
        let slot = match name {
            "config" => &mut config,
            "path" => &mut path,
            "file" => &mut file,
            _ => return None,
        };
        if slot.is_some() {
            return None;
        }
        *slot = Some(value);
        i += step;
    }
    Some(TextArgs { config, path, file })
}

fn text_opt(arg: &str) -> Option<(&str, Option<&str>)> {
    let rest = arg.strip_prefix("--")?;
    let (name, inline) = if let Some((name, value)) = rest.split_once('=') {
        (name, Some(value))
    } else {
        (rest, None)
    };
    matches!(name, "config" | "path" | "file").then_some((name, inline))
}

fn read_check_text(file: Option<&str>) -> Result<String, String> {
    if let Some(path) = file {
        let input = std::fs::File::open(path).map_err(|err| format!("{path}: {err}"))?;
        read_limited(input, path)
    } else {
        read_limited(io::stdin(), "stdin")
    }
}

fn read_limited(input: impl Read, what: &str) -> Result<String, String> {
    let mut buf = Vec::new();
    input
        .take(MAIL_MESSAGE_MAX as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|err| format!("{what}: {err}"))?;
    if buf.len() > MAIL_MESSAGE_MAX {
        return Err(format!("input exceeds {MAIL_MESSAGE_MAX} bytes"));
    }
    String::from_utf8(buf).map_err(|_| "input is not utf-8".to_string())
}

/// `allow` on stdout when the text stays inside one context per group.
/// `deny`, `context-separation`, and the context names when it does not.
/// The config is resolved before the text is read. No config, or a missing
/// default or env file, prints `allow` and does not read stdin or `--file`.
/// An explicit path that is missing, or any present file that cannot be
/// read or parsed, prints the error on stderr and does not read the text.
fn check_text_verb(args: &[String]) -> i32 {
    let Some(parsed) = text_args(args) else {
        usage();
        return BLOCKED;
    };
    let explicit = parsed.config.as_deref().map(Path::new);
    let Some(spec) = ljos_policyd::resolve_context_config(explicit) else {
        println!("allow");
        return 0;
    };
    let cfg = match ljos_policyd::load_context_config(&spec) {
        ljos_policyd::ContextConfigLoad::Absent => {
            println!("allow");
            return 0;
        }
        ljos_policyd::ContextConfigLoad::Error(err) => {
            eprintln!("check-text: {err}");
            return BLOCKED;
        }
        ljos_policyd::ContextConfigLoad::Ready(cfg) => cfg,
    };
    let text = match read_check_text(parsed.file.as_deref()) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("check-text: {err}");
            return BLOCKED;
        }
    };
    match cfg.violation(&text, parsed.path.as_deref()) {
        Some(reason) => {
            println!("deny\tcontext-separation\t{reason}");
            BLOCKED
        }
        None => {
            println!("allow");
            0
        }
    }
}

struct MailArgs {
    config: String,
    recipients: Vec<String>,
}

/// `--config PATH` and, when the caller has extra sendmail recipients,
/// `--argv` and those recipients. Anything else is a usage error: a
/// recipient this check does not see is a recipient it cannot refuse.
fn mail_args(args: &[String]) -> Option<MailArgs> {
    let mut config = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if let Some(path) = arg.strip_prefix("--config=") {
            if config.is_some() || path.is_empty() {
                return None;
            }
            config = Some(path.to_string());
            i += 1;
            continue;
        }
        match arg {
            "--config" => {
                if config.is_some() {
                    return None;
                }
                let path = args.get(i + 1)?;
                if path.is_empty() || path.starts_with('-') {
                    return None;
                }
                config = Some(path.clone());
                i += 2;
            }
            "--argv" => {
                i += 1;
                if args.get(i).map(String::as_str) == Some("--") {
                    i += 1;
                }
                return Some(MailArgs {
                    config: config?,
                    recipients: args[i..].to_vec(),
                });
            }
            _ => return None,
        }
    }
    Some(MailArgs {
        config: config?,
        recipients: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_string()).collect()
    }

    #[test]
    fn rules_json_stays_one_line() {
        let enc = json_string("a\u{2028}b\"c\\d\n\u{0001}");
        assert_eq!(enc, "\"a\\u2028b\\\"c\\\\d\\n\\u0001\"");
        assert!(!enc.contains('\n'));
        assert!(!enc.contains('\u{2028}'));
    }

    #[test]
    fn argv_recipients_are_the_words_after_the_flag() {
        let got = mail_args(&args(&[
            "--config",
            "mail.conf",
            "--argv",
            "--",
            "evil@blocked.test",
        ]))
        .unwrap();
        assert_eq!(got.config, "mail.conf");
        assert_eq!(got.recipients, vec!["evil@blocked.test".to_string()]);
        let got = mail_args(&args(&["--config=mail.conf", "--argv", "a@ok.test"])).unwrap();
        assert_eq!(got.recipients, vec!["a@ok.test".to_string()]);
        let got = mail_args(&args(&["--config", "mail.conf", "--argv"])).unwrap();
        assert!(got.recipients.is_empty());
        assert!(mail_args(&args(&["--config", "mail.conf", "evil@blocked.test"])).is_none());
        assert!(mail_args(&args(&["--argv", "evil@blocked.test"])).is_none());
    }

    #[test]
    fn check_text_flags_parse() {
        let got = text_args(&args(&[
            "--config",
            "sep.toml",
            "--path",
            "Software/North/a.md",
            "--file",
            "note.txt",
        ]))
        .unwrap();
        assert_eq!(got.config.as_deref(), Some("sep.toml"));
        assert_eq!(got.path.as_deref(), Some("Software/North/a.md"));
        assert_eq!(got.file.as_deref(), Some("note.txt"));
        let got = text_args(&args(&["--config=sep.toml", "--path=a.md"])).unwrap();
        assert_eq!(got.config.as_deref(), Some("sep.toml"));
        assert_eq!(got.path.as_deref(), Some("a.md"));
        assert!(got.file.is_none());
        assert!(text_args(&args(&[])).unwrap().config.is_none());
        assert!(text_args(&args(&["--config"])).is_none());
        assert!(text_args(&args(&["--config", "sep.toml", "extra"])).is_none());
        assert!(text_args(&args(&["--nope"])).is_none());
        assert!(text_args(&args(&["--file="])).is_none());
    }

    #[test]
    fn the_entry_point_allows_on_a_panic() {
        std::env::set_var("LJOS_POLICYD_FAULT", "main");
        let code = enter();
        std::env::remove_var("LJOS_POLICYD_FAULT");
        assert_eq!(code, 0);
    }

    #[test]
    fn flags_stop_at_the_command() {
        let (rules, config, argv) = user_allows(&args(&[
            "--user-allow",
            "rm -rf /srv/x",
            "--config",
            "/nope",
            "--",
            "rm",
            "-rf",
            "--",
            "/srv/x",
            "--config",
            "/nope",
        ]));
        assert_eq!(rules, vec!["rm -rf /srv/x".to_string()]);
        assert_eq!(config.as_deref(), Some("/nope"));
        assert_eq!(
            argv,
            args(&["rm", "-rf", "--", "/srv/x", "--config", "/nope"])
        );
        let (rules, config, argv) =
            user_allows(&args(&["rm", "-rf", "--", "/srv/x", "--config", "/nope"]));
        assert!(rules.is_empty());
        assert!(config.is_none());
        assert_eq!(
            argv,
            args(&["rm", "-rf", "--", "/srv/x", "--config", "/nope"])
        );
    }
}
