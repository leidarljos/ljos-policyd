//! Here-documents: which ones are data, which run as a script, and their
//! bodies.

use super::{
    base_of, braced, commands, git_subcommand, heredoc_at, heredoc_end, heredoc_substitutions,
    is_apply_patch, is_assignment, is_name, is_redirection, line_runs_text, named_by_path,
    nested_end, operator_word, past_wrappers, patch_header, program_word, quoted_operator,
    redirection_body, remember_text, shell_script, shell_words, spelled, starts_comment,
    stdin_interpreter, stdin_runner, unwrap_wrappers, without_redirections, word_may_name_shell,
    HeredocRaw, HEREDOC_RAW, KEYWORDS, MAX_DEPTH, RUNNERS, SHELLS, WRAPPERS,
};

/// Whether the commands on the line that opened a here-document only
/// read it as text: each command word is a plain program name that is
/// not a shell, an interpreter, `eval`, `source` or a runner that may
/// hand its input to one. `at`, `batch` and `crontab` run their input
/// later, and `ssh` and `docker exec` run it on another host or in a
/// container, so none of them reads it as text. Only a pipeline that
/// has a `<<` takes a body: a command after `&&` or `;` on that line
/// reads nothing from it. A python with no program that a `<<` feeds
/// runs the body as python, which no shell splits. A line that ends in `|`
/// does not show the command that reads the text next.
pub(crate) fn heredoc_read_as_text(line: &[String]) -> bool {
    let list = |w: &String| matches!(w.as_str(), ";" | "&&" | "||" | "&");
    let opens = |w: &String| heredoc_operator(w).is_some();
    let lists: Vec<&[String]> = line.split(list).filter(|p| !p.is_empty()).collect();
    let holding: Vec<&[String]> = lists
        .iter()
        .copied()
        .filter(|p| p.iter().any(opens))
        .collect();
    let lists = if holding.is_empty() { lists } else { holding };
    let mut stages = lists.iter().flat_map(|p| p.split(|w| w == "|"));
    stages.all(|cmd| {
        if cmd.iter().any(opens) && python_reads_stdin(cmd) {
            return true;
        }
        let cmd = past_keywords(cmd);
        if cmd.is_empty() || feeds_a_command(cmd) {
            return false;
        }
        let head = cmd
            .iter()
            .find(|w| !is_assignment(w) && !is_redirection(w))
            .map_or("", String::as_str);
        let b = base_of(head);
        let in_container = matches!(b, "docker" | "podman") && cmd.iter().any(|w| w == "exec");
        let at = cmd
            .iter()
            .position(|w| !is_assignment(w) && !is_redirection(w))
            .unwrap_or(cmd.len());
        let plain = without_redirections(&cmd[at..]);
        !head.contains(['/', '$', '`', '('])
            && !in_container
            && stdin_runner(unwrap_wrappers(&plain).0).is_none()
            && !word_may_name_shell(head)
            && stdin_interpreter(b).is_none()
            && !RUNNERS.iter().any(|(r, _)| *r == b)
            && !WRAPPERS.contains(&b)
            && !matches!(
                b,
                "eval"
                    | "source"
                    | "."
                    | "exec"
                    | "parallel"
                    | "find"
                    | "at"
                    | "batch"
                    | "crontab"
                    | "ssh"
            )
    })
}

/// `cmd` past the words that open the branch, the loop or the group it is in,
/// as in `then cat`. The group may hand the text on, as in
/// `{ cat <<'EOF' ... } | sh`, so they stay when a command of the line runs
/// text. A `time` may have a flag and stays.
fn past_keywords(cmd: &[String]) -> &[String] {
    let front = cmd
        .iter()
        .take_while(|w| *w != "time" && KEYWORDS.contains(&w.as_str()))
        .count();
    if front > 0 && line_runs_text() {
        return cmd;
    }
    &cmd[front..]
}

/// Whether `line`, the last one of `script`, gives its here-document to a
/// loop, a branch or a group that may run what it reads, as in
/// `while read -r l; do $l; done <<'EOF'` and `{ sh; } <<'EOF'`.
fn group_runs_input(script: &[String], line: &[String]) -> bool {
    const OPENERS: [&str; 7] = ["for", "while", "until", "select", "if", "case", "{"];
    let closes = |cmd: &[&str]| matches!(cmd[0], "done" | "fi" | "esac" | "}");
    let reads = |cmd: &[&str]| closes(cmd) && cmd.iter().any(|w| heredoc_operator(w).is_some());
    if !commands(line).iter().any(|cmd| reads(cmd)) {
        return false;
    }
    let cmds = commands(script);
    let mut group: Vec<&[&str]> = Vec::new();
    let mut depth = 0;
    for cmd in cmds.iter().rev().skip_while(|cmd| !reads(cmd)) {
        depth += usize::from(closes(cmd));
        let front = cmd
            .iter()
            .take_while(|w| KEYWORDS.contains(w) || OPENERS.contains(w));
        depth -= front.filter(|w| OPENERS.contains(w)).count().min(depth);
        group.push(cmd);
        if depth == 0 {
            break;
        }
    }
    let names: Vec<&str> = group.iter().flat_map(|cmd| names_read(cmd)).collect();
    group.iter().any(|cmd| runs_input(cmd, &names))
}

/// The names a `read` or a `mapfile` fills with what it reads.
fn names_read<'a>(cmd: &[&'a str]) -> Vec<&'a str> {
    let mut words = cmd
        .iter()
        .copied()
        .skip_while(|w| KEYWORDS.contains(w) || is_assignment(w));
    match words.next() {
        Some("read" | "mapfile" | "readarray") => words
            .filter(|w| is_name(w))
            .chain(["REPLY", "MAPFILE"])
            .collect(),
        _ => Vec::new(),
    }
}

/// Whether `cmd` may run what its group reads: a shell with no script, a
/// runner that passes its input on, or a command word, an `eval` or a script
/// that holds one of the `names` read.
fn runs_input(cmd: &[&str], names: &[&str]) -> bool {
    let holds = |w: &String| {
        let named = |n: &&str| w.contains(&format!("${n}")) || w.contains(&format!("${{{n}"));
        names.iter().any(named)
    };
    let (owned, wrappers) = past_wrappers(cmd);
    let run = &owned[wrappers..];
    let Some((head, args)) = run.split_first() else {
        return false;
    };
    let b = base_of(head);
    holds(head)
        || stdin_runner(run).is_some()
        || (b == "eval" && args.iter().any(holds))
        || (SHELLS.contains(&b)
            && match shell_script(run) {
                Some(_) => args.iter().any(holds),
                None => args.iter().all(|w| w.starts_with('-')),
            })
}

/// A shell with no `-c` script runs the here-document body as a shell
/// program. Python reading stdin runs Python, not shell, so it is checked
/// by the Python rules rather than split as shell words.
pub(crate) fn heredoc_runs_script(line: &[String]) -> bool {
    let list = |w: &String| matches!(w.as_str(), ";" | "&&" | "||" | "&");
    let opens = |w: &String| heredoc_operator(w).is_some();
    let lists: Vec<&[String]> = line.split(list).filter(|p| !p.is_empty()).collect();
    let holding: Vec<&[String]> = lists
        .iter()
        .copied()
        .filter(|p| p.iter().any(opens))
        .collect();
    let lists = if holding.is_empty() { lists } else { holding };
    lists.iter().any(|cmd| {
        cmd.split(|w| w.as_str() == "|").any(|stage| {
            let plain = without_redirections(stage);
            let run = unwrap_wrappers(&plain).0;
            let Some(head) = run.first() else {
                return false;
            };
            let b = base_of(head);
            SHELLS.contains(&b) && shell_script(run).is_none()
        })
    })
}

/// Whether the line opens a here-document directly into Python reading stdin.
pub(crate) fn heredoc_fed_to_python(line: &[String]) -> bool {
    let list = |w: &String| matches!(w.as_str(), ";" | "&&" | "||" | "&");
    let opens = |w: &String| heredoc_operator(w).is_some();
    let lists: Vec<&[String]> = line.split(list).filter(|p| !p.is_empty()).collect();
    let holding: Vec<&[String]> = lists
        .iter()
        .copied()
        .filter(|p| p.iter().any(opens))
        .collect();
    let lists = if holding.is_empty() { lists } else { holding };
    lists.iter().any(|cmd| {
        cmd.split(|w| w.as_str() == "|")
            .any(|stage| stage.iter().any(opens) && python_reads_stdin(stage))
    })
}

/// A here-document is data when every stage that receives it is `cat`,
/// `tee`, `patch`, `apply_patch`, `git commit -F -`, `git apply`, `git am`,
/// a request or an issue of `gh` or `glab`, or `printf` redirected into a
/// file. A shell, an interpreter, `eval`, `ssh`, `xargs`, or any other
/// reader is still checked.
fn heredoc_fed_to_writer(line: &[String]) -> bool {
    let list = |w: &String| matches!(w.as_str(), ";" | "&&" | "||" | "&");
    let opens = |w: &String| heredoc_operator(w).is_some();
    let lists: Vec<&[String]> = line.split(list).filter(|p| !p.is_empty()).collect();
    let holding: Vec<&[String]> = lists
        .iter()
        .copied()
        .filter(|p| p.iter().any(&opens))
        .collect();
    let lists = if holding.is_empty() { lists } else { holding };
    !lists.is_empty()
        && lists.iter().all(|segment| {
            let stages: Vec<&[String]> = segment.split(|w| w.as_str() == "|").collect();
            !stages.is_empty() && stages.iter().copied().all(stage_is_file_writer)
        })
}

fn stage_is_file_writer(cmd: &[String]) -> bool {
    let cmd = past_keywords(cmd);
    if feeds_a_command(cmd) {
        return false;
    }
    let head = cmd
        .iter()
        .find(|w| !is_assignment(w) && !is_redirection(w))
        .map_or("", String::as_str);
    match base_of(head) {
        "cat" | "tee" | "patch" => true,
        "printf" => file_redirect(cmd),
        "git" => git_commit_message(cmd) || git_reads_patch(cmd),
        // By a path of the tree, these are some program of that name.
        _ if named_by_path(head) => false,
        "apply_patch" | "applypatch" => true,
        "gh" | "glab" => forge_text(cmd),
        _ => false,
    }
}

/// `gh` and `glab` send the text of a request, an issue, a release, a
/// snippet or an API call to the forge. An extension, an alias and
/// `gh codespace ssh` may hand it to any program.
fn forge_text(cmd: &[String]) -> bool {
    let mut words = cmd
        .iter()
        .skip_while(|w| !matches!(base_of(w), "gh" | "glab"))
        .skip(1);
    while let Some(w) = words.next() {
        if matches!(w.as_str(), "-R" | "--repo" | "--hostname") {
            words.next();
        } else if !w.starts_with('-') {
            return matches!(
                w.as_str(),
                "pr" | "mr" | "issue" | "release" | "gist" | "snippet" | "api"
            );
        }
    }
    false
}

/// Whether a stage hands what it reads to a command: `tee >(sh)`, or
/// `cat > >(sh)`.
fn feeds_a_command(cmd: &[String]) -> bool {
    cmd.iter().any(|w| redirection_body(w).starts_with(">("))
}

/// `git apply` reads a diff and `git am` a mailbox from stdin or a
/// here-document, never shell.
fn git_reads_patch(cmd: &[String]) -> bool {
    let Some(at) = cmd.iter().position(|w| base_of(w) == "git") else {
        return false;
    };
    git_subcommand(&cmd[at..]).is_some_and(|(sub, _)| matches!(sub, "apply" | "am"))
}

/// `git commit -F -` reads the message from stdin or a here-document.
fn git_commit_message(cmd: &[String]) -> bool {
    let mut commit = false;
    let mut i = 0;
    while i < cmd.len() {
        let a = cmd[i].as_str();
        if a == "commit" {
            commit = true;
        }
        if commit && (a == "-F" || a == "--file") {
            return cmd
                .get(i + 1)
                .is_some_and(|v| v == "-" || v.starts_with("<<"));
        }
        if commit && (a == "-F-" || a.starts_with("--file=") || a.starts_with("-F")) {
            let value = a
                .strip_prefix("--file=")
                .or_else(|| a.strip_prefix("-F"))
                .unwrap_or("");
            return value.is_empty() || value == "-" || value.starts_with("<<");
        }
        i += 1;
    }
    false
}

fn file_redirect(cmd: &[String]) -> bool {
    cmd.iter().any(|w| {
        let body = redirection_body(w);
        body.starts_with('>')
            && !body.starts_with(">&")
            && !body.starts_with(">(")
            && is_redirection(w)
    })
}

/// A `-c` script with a quoted here-document body removed. A process
/// substitution is left in place: `<(cmd)` and `>(cmd)` run.
pub(crate) fn elide_c_scripts(argv: &[String]) -> std::borrow::Cow<'_, [String]> {
    let mut needs_elide = false;
    let mut i = 0;
    while i < argv.len() {
        if (argv[i] == "-c" || argv[i] == "-lc")
            && argv.get(i + 1).is_some_and(|s| s.contains("<<"))
        {
            needs_elide = true;
            break;
        }
        i += 1;
    }
    if !needs_elide {
        return std::borrow::Cow::Borrowed(argv);
    }
    let mut out = argv.to_vec();
    let mut i = 0;
    while i < out.len() {
        if out[i] == "-c" || out[i] == "-lc" {
            if let Some(script) = out.get(i + 1) {
                if script.contains("<<") {
                    out[i + 1] = elide_data_regions(script);
                }
            }
        }
        i += 1;
    }
    std::borrow::Cow::Owned(out)
}

/// `script` without the here-document bodies only a file writer reads,
/// when the delimiter is quoted (`<<'EOF'`, `<<"EOF"`, `<<\EOF`). An
/// unquoted body stays, so `$(...)`, backticks and `<(...)` in it are still
/// scanned. The opening and the closing line stay, so the command is still
/// visible.
pub(crate) fn elide_data_regions(script: &str) -> String {
    elide_data_at(script, 0)
}

/// [`elide_data_regions`] of a script `depth` here-documents down. Past
/// [`MAX_DEPTH`] the text is copied as written.
fn elide_data_at(script: &str, depth: usize) -> String {
    if !script.contains("<<") || depth > MAX_DEPTH {
        return script.to_string();
    }
    let chars: Vec<char> = script.chars().collect();
    let n = chars.len();
    let mut out = String::new();
    let mut double = false;
    // Here-documents the current line opens, and where that line starts.
    let mut pending: Vec<(String, bool, bool)> = Vec::new();
    let mut line_at = 0;
    let mut i = 0;
    while i < n {
        let from = i;
        match chars[i] {
            '\\' => i += 2,
            '\'' if !double => {
                i = (i + 1..n).find(|k| chars[*k] == '\'').map_or(n, |k| k + 1);
            }
            '"' => {
                double = !double;
                i += 1;
            }
            // A substitution in quotes and arithmetic keep their text: a
            // `<<` there belongs to them, not to this line.
            '$' if chars.get(i + 1) == Some(&'(') && (double || chars.get(i + 2) == Some(&'(')) => {
                i = nested_end(&chars, i);
            }
            _ if double => i += 1,
            '#' if starts_comment(&chars, i) => {
                i = (i..n).find(|k| chars[*k] == '\n').unwrap_or(n);
            }
            '<' if chars.get(i + 1) == Some(&'<') => {
                if chars.get(i + 2) == Some(&'<') {
                    // A here-string has no body.
                    i += 3;
                } else {
                    let (doc, end) = heredoc_at(&chars, i + 2);
                    pending.extend(doc);
                    i = end;
                }
            }
            '\n' => {
                i += 1;
                if !pending.is_empty() {
                    let line: String = chars[line_at..from].iter().collect();
                    let words = opener_words(&line);
                    out.push('\n');
                    for doc in std::mem::take(&mut pending) {
                        i = copy_heredoc(&chars, i, &words, &doc, depth, &mut out);
                    }
                    line_at = i;
                    continue;
                }
                line_at = i;
            }
            _ => i += 1,
        }
        i = i.min(n);
        out.extend(&chars[from..i]);
    }
    out
}

/// Copy the here-document whose body starts at `at` and return where it
/// ends. `words` are those of the line that opens it. A body only a file
/// writer reads is left out, but for the files a patch names. One a shell
/// or an unknown runner reads is a script of its own, and any other is
/// copied as written. A body the script does not close is copied too.
fn copy_heredoc(
    chars: &[char],
    at: usize,
    words: &[String],
    (delim, tabs, quoted): &(String, bool, bool),
    depth: usize,
    out: &mut String,
) -> usize {
    let Some((body_end, end)) = heredoc_end(chars, at, delim, *tabs, false) else {
        out.extend(&chars[at..]);
        return chars.len();
    };
    let body: String = chars[at..body_end].iter().collect();
    if *quoted && heredoc_fed_to_writer(words) {
        // The files a patch writes stay, for the rules that guard them.
        if words.iter().any(|w| is_apply_patch(w)) {
            for line in body.lines().filter(|l| patch_header(l).is_some()) {
                out.push_str(line);
                out.push('\n');
            }
        }
    } else if heredoc_read_as_text(words) {
        out.push_str(&body);
    } else {
        out.push_str(&elide_data_at(&body, depth + 1));
    }
    out.extend(&chars[body_end..end]);
    end
}

/// The words of a line that opens here-documents. [`shell_words`] reads
/// each one as empty when its body is not there, leaves a row in
/// [`HEREDOC_RAW`] for it, and ends the words with its delimiter, which is
/// no word of the line.
pub(crate) fn opener_words(line: &str) -> Vec<String> {
    let rows = || HEREDOC_RAW.with(|s| s.borrow().len());
    let before = rows();
    let mut words = shell_words(line);
    let docs = rows() - before;
    HEREDOC_RAW.with(|s| s.borrow_mut().truncate(before));
    words.truncate(words.len().saturating_sub(2 * docs));
    words
}

/// Whether a command on the line that opened a here-document is a
/// batch `sftp -b -`, which reads its batch lines from it.
pub(crate) fn heredoc_fed_to_sftp(out: &[String]) -> bool {
    let sep = |w: &String| matches!(w.as_str(), ";" | "&&" | "||" | "|" | "&");
    let end = out.len() - usize::from(out.last().is_some_and(|w| w == ";"));
    let start = out[..end]
        .iter()
        .rposition(|w| w == ";")
        .map_or(0, |i| i + 1);
    out[start..end].split(sep).any(|cmd| {
        let at = cmd
            .iter()
            .position(|w| !is_assignment(w) && !is_redirection(w))
            .unwrap_or(cmd.len());
        let plain = without_redirections(&cmd[at..]);
        let run = unwrap_wrappers(&plain).0;
        run.first().is_some_and(|w| base_of(w) == "sftp") && stdin_runner(run).is_some()
    })
}

/// sftp batch lines as the local shell sees them. A line may start
/// with `-` or `@`, and one that then starts with `!` runs the rest in
/// a local shell, so the prefix is dropped to judge that command.
pub(crate) fn sftp_batch_lines(body: &str) -> String {
    let mut out = String::new();
    for line in body.lines() {
        let line = line.trim_start().trim_start_matches(['-', '@']);
        out.push_str(line.strip_prefix('!').unwrap_or(line));
        out.push('\n');
    }
    out
}

/// The delimiter `<<` / `<<-` names, and whether a leading tab is
/// stripped (`<<-`). A bare operator has an empty name, and the next word
/// is the delimiter. A quoted `'<<EOF'` opens no here-document, whoever
/// reads that argument later: the lines after it are commands of this
/// shell.
pub(crate) fn heredoc_operator(w: &str) -> Option<(String, bool)> {
    let rest = w.strip_prefix("<<")?;
    if rest.starts_with('<') || quoted_operator(w) {
        return None;
    }
    let tabs = rest.starts_with('-');
    let rest = rest.trim_start_matches('-');
    let rest = rest.strip_prefix('\\').unwrap_or(rest);
    Some((heredoc_name(rest), tabs))
}

/// The delimiter of each here-document `cmd` opens.
pub(crate) fn heredoc_delims<S: AsRef<str>>(cmd: &[S]) -> Vec<String> {
    let mut out = Vec::new();
    let mut words = cmd.iter().map(|w| w.as_ref());
    while let Some(w) = words.next() {
        match heredoc_operator(w) {
            Some(_) if matches!(w, "<<" | "<<-") => out.extend(words.next().map(heredoc_name)),
            Some((delim, _)) => out.push(delim),
            None => {}
        }
    }
    out
}

pub(crate) fn heredoc_name(w: &str) -> String {
    // Quotes wrap part of the word. A `\r` after the closing quote stays,
    // so `<<'EOF'\r` is the delimiter `EOF\r`.
    let chars: Vec<char> = w.chars().collect();
    let mut name = String::new();
    let mut i = 0;
    let mut quote: Option<char> = None;
    while i < chars.len() {
        let c = chars[i];
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => name.push(c),
            None if c == '\'' || c == '"' => quote = Some(c),
            None if c == '\\' => {
                i += 1;
                if let Some(&n) = chars.get(i) {
                    name.push(n);
                }
            }
            None => name.push(c),
        }
        i += 1;
    }
    name
}

/// A here-document whose body the splitter has yet to read.
pub(crate) struct OpenHeredoc {
    pub(crate) delim: String,
    /// `<<-`: leading tabs of each line drop out.
    pub(crate) tabs: bool,
    /// Whether the delimiter had a quote, which turns expansion off.
    pub(crate) quoted: bool,
    /// Which word of the line names the delimiter.
    pub(crate) at: usize,
}

/// Read each here-document the line opened from the raw lines at `i`. The
/// body is tokenized on its own, so a quote in it stops at the delimiter
/// line. The delimiter is then a word of its own. A script may close several
/// here-documents with one word. From the second on, the delimiter gets a
/// number, where the line opens and closes it and in [`HEREDOC_RAW`], so a
/// command names its own body.
pub(crate) fn take_heredoc_bodies(
    chars: &[char],
    i: &mut usize,
    out: &mut Vec<String>,
    opened: std::collections::VecDeque<OpenHeredoc>,
    line_start: usize,
    closed: &mut std::collections::HashMap<String, usize>,
) {
    if opened.is_empty() {
        return;
    }
    let opener = &out[line_start.min(out.len())..];
    // On the last line it has no body, and nobody reads it.
    let read = *i < chars.len();
    let text = read && heredoc_read_as_text(opener) && !group_runs_input(out, opener);
    let data = read && heredoc_fed_to_writer(opener);
    let py_stdin = read && heredoc_fed_to_python(opener);
    // Same reader set as the substitution scan: a shell or any program
    // that does not read the body as plain text. Python stdin bodies are
    // held in HEREDOC_RAW and checked as Python, never split as shell.
    let runs_script = !py_stdin && (heredoc_runs_script(opener) || !text);
    for doc in opened {
        let OpenHeredoc {
            mut delim,
            tabs,
            quoted,
            at,
        } = doc;
        let mut body = String::new();
        loop {
            if *i >= chars.len() {
                break;
            }
            let start = *i;
            // A newline ends the line. `\r` stays, so it can be part of
            // the delimiter word.
            while *i < chars.len() && chars[*i] != '\n' {
                *i += 1;
            }
            let raw: String = chars[start..*i].iter().collect();
            if *i < chars.len() {
                *i += 1;
            }
            let line = if tabs {
                raw.trim_start_matches('\t').to_string()
            } else {
                raw
            };
            if line == delim {
                break;
            }
            body.push_str(&line);
            body.push('\n');
        }
        let nth = closed.entry(delim.clone()).or_insert(0);
        *nth += 1;
        if *nth > 1 {
            let number = format!("#{nth}");
            out[at].push_str(&number);
            delim.push_str(&number);
        }
        // A quoted delimiter expands nothing, and neither does a body with no
        // `$`, backtick or backslash.
        let literal = quoted || !body.contains(['$', '`', '\\']);
        HEREDOC_RAW.with(|s| {
            s.borrow_mut().push(HeredocRaw {
                delim: delim.clone(),
                data,
                literal,
                body: body.clone(),
            });
        });
        // An unquoted body expands for every reader. Quotes and `#` in it
        // are literal. A reader that runs the body (a shell, python3 -, ssh,
        // docker exec, source, at, batch, crontab) is also scanned as a
        // script, quoted delimiter or not.
        if !quoted {
            for script in heredoc_substitutions(&body) {
                let words = shell_words(&script);
                if !words.is_empty() {
                    push_commands(out, words);
                }
            }
        }
        if !(body.is_empty() || data || py_stdin) {
            let words = if heredoc_fed_to_sftp(out) {
                // An sftp batch line that starts with `!` is a local shell
                // command. The mark comes off before the script scan.
                shell_words(&sftp_batch_lines(&body))
            } else if literal && text && !runs_script {
                // Such a body only text reads is data: each line is one word,
                // as if quoted, and no command of the line.
                let mut words = Vec::new();
                for line in body.lines().map(str::trim).filter(|l| !l.is_empty()) {
                    spelled(line, true);
                    braced(line, false);
                    operator_word(line, true);
                    words.push(line.to_string());
                    words.push(";".to_string());
                }
                remember_text(&words, &delim);
                words
            } else {
                shell_words(&body)
            };
            push_commands(out, words);
        }
        out.push(delim);
        out.push(";".to_string());
    }
}

/// Put the commands of a script on the line, and a separator after them.
fn push_commands(out: &mut Vec<String>, words: Vec<String>) {
    let open = words
        .last()
        .is_none_or(|w| !matches!(w.as_str(), ";" | "&&" | "||" | "|" | "&"));
    out.extend(words);
    if open {
        out.push(";".to_string());
    }
}

/// Whether `cmd` is a python that names no program, so it runs its stdin.
fn python_reads_stdin(cmd: &[String]) -> bool {
    let plain = without_redirections(cmd);
    let run = unwrap_wrappers(&plain).0;
    let Some(b) = run.first().map(|w| base_of(w)) else {
        return false;
    };
    (b.starts_with("python") || b.starts_with("pypy"))
        && program_word(&run[1..], "cm", "WX").is_none()
}

/// The bodies of the here-documents a `python` reading stdin may run,
/// pulled from [`HEREDOC_RAW`] so Python syntax (`>`, `->`, quotes) is
/// checked as Python rather than split as shell words, each with whether
/// the shell leaves it as written. A script inside the line may close one
/// with the same word, and the command does not say which is its own, so it
/// gets all but those a file writer reads.
pub(crate) fn python_heredocs(cmd: &[String]) -> Vec<(String, bool)> {
    if !python_reads_stdin(cmd) {
        return Vec::new();
    }
    let delims = heredoc_delims(cmd);
    let mut out: Vec<(String, bool)> = Vec::new();
    HEREDOC_RAW.with(|s| {
        for doc in s.borrow().iter() {
            if doc.data || doc.body.is_empty() || !delims.contains(&doc.delim) {
                continue;
            }
            match out.iter_mut().find(|(body, _)| *body == doc.body) {
                Some((_, shown)) => *shown &= doc.literal,
                None => out.push((doc.body.clone(), doc.literal)),
            }
        }
    });
    out
}

/// Whether any stored here-document body matches `pred`.
pub(crate) fn any_heredoc_body(mut pred: impl FnMut(&str) -> bool) -> bool {
    HEREDOC_RAW.with(|s| s.borrow().iter().any(|doc| pred(&doc.body)))
}

/// `w`, in quotes when it is or ends in a separator that stood in quotes
/// or behind a backslash, so no later split takes it for one.
pub(crate) fn closed_word(w: String) -> String {
    if matches!(w.as_str(), ";" | "&&" | "||" | "|" | "&") || w.ends_with(';') {
        format!("'{w}'")
    } else {
        w
    }
}

/// The text of a word [`closed_word`] put in quotes, for what reads it as
/// a script or a program: `bash -c 'make;'` runs `make;`.
pub(crate) fn opened_word(w: &str) -> &str {
    w.strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .filter(|s| matches!(*s, "&&" | "||" | "|" | "&") || s.ends_with(';'))
        .unwrap_or(w)
}
