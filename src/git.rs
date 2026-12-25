//! Git calls that throw away work: force pushes, lease pushes, remote
//! deletes, and config that runs a command.

use super::{
    climbs, config_writes, disk, first_command, harm, open, quoted_body, shell_words, unquote,
};

/// `git push` options that take the next word as their value.
const PUSH_VALUED: &[&str] = &["-o", "--push-option", "--receive-pack", "--exec", "--repo"];

/// What one `git push` argument is, after unique long-option prefixes
/// (`--force-w`, `--de`, `--dry`) expand and valued options give up their
/// next word. A value of `-o` is not a flag and not a refspec.
struct PushSeen<'a> {
    dry: bool,
    force: bool,
    mirror: bool,
    plus: bool,
    lease: bool,
    delete: bool,
    hits_default: bool,
    every: bool,
    words: Vec<&'a str>,
    named: Vec<Option<String>>,
}

fn push_rest(argv: &[String]) -> Option<&[String]> {
    let (sub, rest) = git_subcommand(argv)?;
    (sub == "push").then_some(rest)
}

fn see_push(rest: &[String]) -> PushSeen<'_> {
    let mut seen = PushSeen {
        dry: false,
        force: false,
        mirror: false,
        plus: false,
        lease: false,
        delete: false,
        hits_default: false,
        every: false,
        words: Vec::new(),
        named: Vec::new(),
    };
    let mut i = 0;
    let mut opts = true;
    let mut delete_flag = false;
    while i < rest.len() {
        let raw = rest[i].as_str();
        i += 1;
        if !opts {
            note_push_word(&mut seen, &mut delete_flag, raw);
            continue;
        }
        if raw == "--" {
            opts = false;
            continue;
        }
        let (opt_name, eq) = if raw.starts_with("--") {
            match raw.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (raw, None),
            }
        } else {
            (raw, None)
        };
        let expanded = harm::expand_long(opt_name, harm::GIT_PUSH_LONG);
        let name = expanded.as_ref();
        if name.starts_with('-') {
            if name != "-" {
                let takes_next = note_push_flag(&mut seen, &mut delete_flag, name, eq);
                if takes_next || (eq.is_none() && PUSH_VALUED.contains(&name)) {
                    i += 1;
                }
            }
            continue;
        }
        note_push_word(&mut seen, &mut delete_flag, raw);
    }
    seen
}

/// Record one `git push` flag. Returns true when a short cluster ends with
/// `-o` so the next argv word is consumed as its push-option value.
fn note_push_flag(
    seen: &mut PushSeen<'_>,
    delete_flag: &mut bool,
    name: &str,
    eq: Option<&str>,
) -> bool {
    if name == "--dry-run" {
        if eq.is_none() {
            seen.dry = true;
        }
        return false;
    }
    if name == "--no-dry-run" {
        seen.dry = false;
        return false;
    }
    if name == "--force-with-lease" {
        seen.lease = true;
        if let Some(value) = eq {
            let branch = value.split_once(':').map_or(value, |(branch, _)| branch);
            if !branch.is_empty() {
                seen.named.push(lease_branch(branch));
            }
        }
        return false;
    }
    if name == "--force" {
        seen.force = true;
        return false;
    }
    if name == "--mirror" {
        seen.mirror = true;
        return false;
    }
    if name == "--delete" {
        seen.delete = true;
        *delete_flag = true;
        return false;
    }
    if name == "--all" || name == "--branches" {
        seen.every = true;
        return false;
    }
    let Some(cluster) = name
        .strip_prefix('-')
        .filter(|c| !c.is_empty() && !c.starts_with('-'))
    else {
        return false;
    };
    let mut chars = cluster.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            'o' => return chars.peek().is_none(),
            'n' => seen.dry = true,
            'f' => seen.force = true,
            'd' => {
                seen.delete = true;
                *delete_flag = true;
            }
            _ => {}
        }
    }
    false
}

fn note_push_word<'a>(seen: &mut PushSeen<'a>, delete_flag: &mut bool, raw: &'a str) {
    seen.words.push(raw);
    if raw.starts_with('+') && raw.len() > 1 {
        seen.plus = true;
    }
    if let Some(name) = raw.strip_prefix(':').filter(|n| !n.is_empty()) {
        seen.delete = true;
        let name = name.split(':').next().unwrap_or(name);
        if is_default_branch(name) {
            seen.hits_default = true;
        }
    }
    if *delete_flag && !raw.starts_with('-') {
        if is_default_branch(raw) {
            seen.hits_default = true;
        }
        *delete_flag = false;
    }
}

/// A `git push` that can overwrite history on the remote: `--force`, a
/// short cluster holding `f`, `--mirror`, or a refspec that starts with
/// `+`. Unique prefixes count (`--mir`). The value of `-o` or `--repo`
/// does not. `--dry-run` (`-n`, `--dry`) does not rewrite. A lease push
/// is judged by [`lease_push_guarded`]. A word `push` that is not the
/// subcommand (`git commit -m push --force`, `git stash push`) is not one.
fn force_push(argv: &[String]) -> bool {
    let Some(rest) = push_rest(argv) else {
        return false;
    };
    let seen = see_push(rest);
    !seen.dry && (seen.force || seen.mirror || seen.plus)
}

fn has_lease_push(argv: &[String]) -> bool {
    let Some(rest) = push_rest(argv) else {
        return false;
    };
    let seen = see_push(rest);
    !seen.dry && seen.lease
}

/// The branch a name means on the remote: `refs/heads/` taken off.
/// `None` when the words do not say: empty, `HEAD`, or a word the shell
/// still expands or globs (`$b`, `*`).
fn lease_branch(name: &str) -> Option<String> {
    let name = name.strip_prefix("refs/heads/").unwrap_or(name);
    if name.is_empty() || name == "HEAD" || name.contains(['$', '`', '*', '?', '[']) {
        return None;
    }
    Some(name.to_string())
}

/// The branch a refspec writes on the remote: the `dst` of `src:dst`,
/// else the refspec itself, a leading `+` taken off.
fn refspec_branch(spec: &str) -> Option<String> {
    let spec = spec.strip_prefix('+').unwrap_or(spec);
    lease_branch(refspec_colon_dest(spec))
}

/// A `--force-with-lease` push (any form, with `--force-if-includes` or
/// not) whose destination is main, master or develop, or that its words do
/// not name: no refspec, `HEAD`, a wildcard, `--all` or `--branches`. The
/// destination is each refspec's branch on the remote, and a ref the lease
/// names (`--force-with-lease=main:abc123`) counts too. The first word past
/// the options is the remote. A lease push to any other branch is allowed:
/// the remote refuses it when it holds commits the pusher has not seen.
fn lease_push_guarded(argv: &[String]) -> bool {
    let Some(rest) = push_rest(argv) else {
        return false;
    };
    let seen = see_push(rest);
    if seen.dry || !seen.lease {
        return false;
    }
    let specs = seen.words.get(1..).unwrap_or(&[]);
    if seen.every || specs.is_empty() {
        return true;
    }
    let remote = seen.words.first().copied().unwrap_or("origin");
    let head = open::remote_head(git_c_dir(argv).as_deref(), remote);
    specs
        .iter()
        .map(|s| refspec_branch(s))
        .chain(seen.named)
        .any(|branch| match branch {
            Some(b) => push_is_default(&b, head.as_deref()),
            None => true,
        })
}

/// A command word that is still a parameter expansion (`$g`, `${GIT}`).
pub(crate) fn unresolved(base: &str) -> bool {
    quoted_body(base).starts_with('$')
}

/// Where git's subcommand stands, past global options such as `-C DIR`,
/// `-c KEY=VALUE` and `--git-dir=DIR`.
fn subcommand_at(argv: &[String]) -> Option<usize> {
    let mut i = 1;
    while i < argv.len() {
        let a = argv[i].as_str();
        if matches!(a, "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace") {
            i += 2;
        } else if a.starts_with('-') {
            i += 1;
        } else {
            return Some(i);
        }
    }
    None
}

/// Git's subcommand and the words after it.
pub(crate) fn git_subcommand(argv: &[String]) -> Option<(&str, &[String])> {
    let at = subcommand_at(argv)?;
    Some((argv[at].as_str(), &argv[at + 1..]))
}

/// The git command `argv` starts with. A whole script is judged with its
/// separators as words, and what stands behind one belongs to another
/// command, which the walk judges on its own. The value of a global option
/// is git's, whatever it ends in.
fn git_command(argv: &[String]) -> Vec<String> {
    let at = subcommand_at(argv).unwrap_or(argv.len());
    let mut out = argv[..at].to_vec();
    out.extend(first_command(&argv[at..]));
    out
}

/// Pathspecs that name the whole tree.
pub(crate) fn whole_tree(p: &str) -> bool {
    matches!(p, "." | "./" | ":/" | ":" | "*" | "-A")
}

/// Config keys whose value git runs as a command.
const GIT_COMMAND_KEYS: &[&str] = &[
    "core.sshcommand",
    "core.pager",
    "core.editor",
    "core.fsmonitor",
    "core.askpass",
    "sequence.editor",
    "diff.external",
    "gpg.program",
    "credential.helper",
];

/// The `-c KEY=VALUE` pairs given before git's subcommand, key lowercased.
pub(crate) fn git_configs(argv: &[String]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut i = 1;
    while i < argv.len() {
        let a = argv[i].as_str();
        if a == "-c" {
            // The lexer keeps the quotes of a word that ends in `;`.
            let pair = argv.get(i + 1).map(|kv| unquote(kv));
            if let Some((k, val)) = pair.and_then(|kv| kv.split_once('=')) {
                out.push((
                    k.to_ascii_lowercase(),
                    val.trim_matches(['"', '\'']).to_string(),
                ));
            }
            i += 2;
        } else if matches!(a, "-C" | "--git-dir" | "--work-tree" | "--namespace") {
            i += 2;
        } else if a.starts_with('-') {
            i += 1;
        } else {
            break;
        }
    }
    out
}

/// The alias a config key defines, as `alias.NAME` or `alias.NAME.command`.
fn alias_name(key: &str) -> Option<&str> {
    let name = key.strip_prefix("alias.")?;
    Some(name.strip_suffix(".command").unwrap_or(name))
}

/// The argv of a script git hands to a shell.
fn shell_line(script: &str) -> Vec<String> {
    ["sh", "-c", script].map(String::from).to_vec()
}

/// The shell line of an alias that starts with `!`. The words behind the
/// alias go behind its script, and are `$1` and on inside it.
fn alias_line(script: &str, rest: &[String]) -> Vec<String> {
    if rest.is_empty() {
        return shell_line(script);
    }
    let mut line = script.to_string();
    for word in rest {
        line.push_str(&format!(" '{}'", word.replace('\'', "'\\''")));
    }
    let mut argv = shell_line(&line);
    argv.push(script.to_string());
    argv.extend_from_slice(rest);
    argv
}

/// The command a `git config` call stores for a later git to run: the
/// value of one of [`GIT_COMMAND_KEYS`], or an alias that starts with `!`.
/// The word behind the key of an `--unset` is a pattern and not a value.
fn stored_command(call: &[String]) -> Option<String> {
    let (sub, rest) = git_subcommand(call)?;
    let unset = rest.iter().any(|w| w.starts_with("--unset"));
    if sub != "config" || unset || !config_writes(rest) {
        return None;
    }
    rest.windows(2).find_map(|pair| {
        let key = unquote(&pair[0]).to_ascii_lowercase();
        let value = unquote(&pair[1]);
        let script = alias_name(&key).is_some() && value.starts_with('!');
        (script || GIT_COMMAND_KEYS.contains(&key.as_str())).then(|| value.to_string())
    })
}

/// What one git command runs.
pub(crate) struct GitRuns {
    /// The calls of git: the words as written, then each alias expansion.
    pub(crate) calls: Vec<Vec<String>>,
    /// The argv of each shell line git starts: an alias with a leading
    /// `!`, every `-c` value git runs as a command, and one that `git
    /// config` stores.
    pub(crate) shells: Vec<Vec<String>>,
}

/// What the git command `argv` starts with runs.
///
/// An alias given with `-c` is expanded as git does it. The last
/// definition counts, the global options stay in front, so `-C DIR` still
/// says which checkout a push leaves, and a name that comes back ends the
/// expansion. The words as written are in the list too, because git
/// ignores an alias with the name of one of its own commands.
pub(crate) fn git_runs(argv: &[String]) -> GitRuns {
    let mut call = git_command(argv);
    let mut calls = Vec::new();
    let mut shells = Vec::new();
    let mut names = Vec::new();
    while let Some(at) = subcommand_at(&call) {
        let name = call[at].to_ascii_lowercase();
        let configs = git_configs(&call);
        let defined = configs.iter().rfind(|(k, _)| alias_name(k) == Some(&name));
        let Some((_, value)) = defined else {
            break;
        };
        let rest = &call[at + 1..];
        if let Some(script) = value.strip_prefix('!') {
            shells.push(alias_line(script, rest));
            break;
        }
        let mut next = call[..at].to_vec();
        next.extend(shell_words(value));
        next.extend_from_slice(rest);
        names.push(name);
        let sub = subcommand_at(&next).map(|at| next[at].to_ascii_lowercase());
        if sub.is_none_or(|sub| names.contains(&sub)) {
            break;
        }
        calls.push(std::mem::replace(&mut call, next));
    }
    let mut values = git_configs(&call);
    values.retain(|(key, _)| GIT_COMMAND_KEYS.contains(&key.as_str()));
    let mut commands: Vec<String> = values.into_iter().map(|(_, value)| value).collect();
    calls.push(call);
    commands.extend(calls.iter().filter_map(|call| stored_command(call)));
    commands.retain(|command| !command.is_empty());
    shells.extend(
        commands
            .iter()
            .map(|command| shell_line(command.trim_start_matches('!'))),
    );
    GitRuns { calls, shells }
}

/// A refspec or flag on `git push` that deletes a remote ref: `--delete`,
/// `-d` in a short cluster, or a refspec with an empty source (`:main`).
fn push_delete(rest: &[String]) -> bool {
    let seen = see_push(rest);
    !seen.dry && seen.delete
}

/// A git call that rewrites or deletes what others may hold: a force
/// push, a deleted remote ref, `filter-branch`, `filter-repo` and
/// `update-ref -d`. Work that only this checkout holds is
/// `harm::git_lost_work`.
pub(crate) enum GitHit {
    /// The push reaches a default branch.
    Deny(&'static str),
    Warn(&'static str),
}

pub(crate) fn git_dangerous(argv: &[String]) -> Option<GitHit> {
    let force = force_push(argv);
    let lease = has_lease_push(argv);
    if force || lease {
        let deny = (force && push_rewrites_default(argv)) || (lease && lease_push_guarded(argv));
        return Some(if deny {
            GitHit::Deny("git-force-push")
        } else {
            GitHit::Warn("git-force-push")
        });
    }
    let (sub, rest) = git_subcommand(argv)?;
    let short = |c: char| {
        rest.iter()
            .any(|a| a.starts_with('-') && !a.starts_with("--") && a[1..].contains(c))
    };
    match sub {
        "push" if push_delete(rest) => Some(if delete_hits_default(rest) {
            GitHit::Deny("git-push-delete")
        } else {
            GitHit::Warn("git-push-delete")
        }),
        "filter-branch" | "filter-repo" => Some(GitHit::Warn("git-history-rewrite")),
        "update-ref" if short('d') => Some(GitHit::Warn("git-update-ref-delete")),
        _ => None,
    }
}

/// A force or lease push whose remote side is `main`, `master`, or
/// `develop`, a mirror, or a push that names no other branch while the
/// checkout is on a default branch. One positional word does not name
/// another branch (`git push --force host:feature` still follows the
/// checkout).
fn push_rewrites_default(argv: &[String]) -> bool {
    let Some(rest) = push_rest(argv) else {
        return false;
    };
    let seen = see_push(rest);
    if seen.mirror || seen.every {
        return true;
    }
    let dests = explicit_push_dests(rest);
    let remote = seen
        .words
        .first()
        .copied()
        .filter(|w| is_push_remote_word(w))
        .unwrap_or("origin");
    let head = open::remote_head(git_c_dir(argv).as_deref(), remote);
    if dests.iter().any(|d| {
        let bare = d.strip_prefix("refs/heads/").unwrap_or(d);
        bare == "develop" || push_is_default(d, head.as_deref())
    }) {
        return true;
    }
    (dests.is_empty() || seen.words.len() <= 1) && unnamed_is_default(git_c_dir(argv))
}

/// An unnamed push lands on the checkout. A detached checkout is `HEAD`,
/// which is not a branch we can call safe, so it stays a deny. A missing
/// `git -C` directory has no name and is not this case.
fn unnamed_is_default(dir: Option<std::path::PathBuf>) -> bool {
    matches!(
        open::head_name(dir.as_deref()).as_deref(),
        Some("main" | "master" | "develop" | "HEAD")
    )
}

/// `main` and `master` are defaults on their own. Any other name, including
/// `develop`, is a default only when it is the remote HEAD in the checkout.
fn push_is_default(name: &str, remote_head: Option<&str>) -> bool {
    let name = name.strip_prefix("refs/heads/").unwrap_or(name);
    if matches!(name, "main" | "master") {
        return true;
    }
    remote_head.is_some_and(|head| head == name)
}

fn is_default_branch(name: &str) -> bool {
    let name = name.strip_prefix("refs/heads/").unwrap_or(name);
    matches!(name, "main" | "master" | "develop")
}

fn git_c_dir(argv: &[String]) -> Option<std::path::PathBuf> {
    let mut i = 0;
    while i < argv.len() {
        if argv[i] == "-C" {
            return argv.get(i + 1).map(std::path::PathBuf::from);
        }
        if argv[i] == "push" {
            break;
        }
        i += 1;
    }
    None
}

/// Whether the first positional word of `git push` names a remote (a plain
/// remote alias, a `scheme://...` URL, an SCP-like `[user@]host:path`
/// remote, or a local path whose colon belongs to the path) rather than a
/// refspec (`+main`, `:main`, `HEAD:refs/heads/main`, `HEAD^{/http://x}:main`).
pub(crate) fn is_push_remote_word(word: &str) -> bool {
    if word.starts_with('+') || word.starts_with(':') {
        return false;
    }
    if !word.contains(':') {
        return true;
    }
    // A `://` inside a revision (`HEAD^{/http://x}:main`) is not a scheme URL.
    if let Some((scheme, _)) = word.split_once("://") {
        return scheme_is_remote_url(scheme);
    }
    let Some((left, right)) = word.split_once(':') else {
        return false;
    };
    if refspec_lhs(left) {
        return false;
    }
    if local_colon_path(left) {
        return true;
    }
    if left.contains('/') {
        return false;
    }
    if left.contains('@') {
        return scp_with_user(left, right);
    }
    bare_scp(left, right)
}

fn scheme_is_remote_url(scheme: &str) -> bool {
    !scheme.is_empty()
        && scheme.as_bytes()[0].is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn refspec_lhs(left: &str) -> bool {
    left.is_empty()
        || left == "@"
        || left == "HEAD"
        || left.contains(['{', '}', '^', '~'])
        || left.starts_with("refs/")
}

fn local_colon_path(left: &str) -> bool {
    left.starts_with('/') || left.starts_with("./") || left.starts_with("../")
}

fn scp_with_user(left: &str, right: &str) -> bool {
    left.split_once('@')
        .is_some_and(|(user, host)| !user.is_empty() && !host.is_empty() && !host.contains('@'))
        && !right.is_empty()
}

fn bare_scp(left: &str, right: &str) -> bool {
    !right.is_empty()
        && (left.contains('.')
            || right.ends_with(".git")
            || right.ends_with(".git/")
            || right.starts_with("~/")
            || right.starts_with('/')
            || (right.contains('/') && !right.starts_with("refs/")))
}

fn explicit_push_dests(rest: &[String]) -> Vec<String> {
    let seen = see_push(rest);
    let specs: &[&str] = if seen.words.first().is_some_and(|w| is_push_remote_word(w)) {
        &seen.words[1..]
    } else {
        seen.words.as_slice()
    };
    specs
        .iter()
        .filter_map(|spec| refspec_dest_name(spec))
        .collect()
}

/// Branch a push refspec writes, with a leading `refs/heads/` removed.
/// `None` when the destination is empty, `HEAD`, or still a shell glob.
pub(crate) fn refspec_dest_name(spec: &str) -> Option<String> {
    let spec = spec.strip_prefix('+').unwrap_or(spec);
    let dest = refspec_colon_dest(spec);
    if dest.is_empty() || dest == "HEAD" || dest.contains(['$', '`', '*', '?', '[']) {
        return None;
    }
    Some(dest.trim_start_matches("refs/heads/").to_string())
}

/// The refspec destination. A colon inside `{...}` belongs to the source
/// revision (`HEAD^{/http://x}:main`), not to the `src:dst` split.
fn refspec_colon_dest(spec: &str) -> &str {
    let mut depth = 0u32;
    for (i, b) in spec.bytes().enumerate() {
        match b {
            b'{' => depth = depth.saturating_add(1),
            b'}' if depth > 0 => depth -= 1,
            b':' if depth == 0 => return &spec[i + 1..],
            _ => {}
        }
    }
    spec
}

fn delete_hits_default(rest: &[String]) -> bool {
    see_push(rest).hits_default
}

/// A path that stays under `/tmp` or `/var/tmp`.
pub(crate) fn under_tmp(p: &str) -> bool {
    if climbs(p) {
        return false;
    }
    let lexical =
        p == "/tmp" || p.starts_with("/tmp/") || p == "/var/tmp" || p.starts_with("/var/tmp/");
    if !lexical {
        return false;
    }
    let disk = disk::on_disk(std::path::Path::new(p));
    disk.starts_with("/tmp") || disk.starts_with("/var/tmp")
}

#[cfg(test)]
mod tests {
    use super::{
        explicit_push_dests, git_dangerous, git_runs, is_push_remote_word, push_rewrites_default,
        GitHit,
    };

    fn args(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| (*s).to_string()).collect()
    }

    /// The last definition counts, the global options stay in front, and
    /// the words behind the alias stay behind it.
    #[test]
    fn an_alias_expands_as_git_expands_it() {
        let runs = git_runs(&args(&[
            "git",
            "-C",
            "dir",
            "-c",
            "alias.x=!rm -rf ~",
            "-c",
            "alias.X=log -1",
            "x",
            "main",
            "&&",
            "rm",
        ]));
        assert!(runs.shells.is_empty(), "{:?}", runs.shells);
        let front = "git|-C|dir|-c|alias.x=!rm -rf ~|-c|alias.X=log -1";
        assert_eq!(
            runs.calls.iter().map(|c| c.join("|")).collect::<Vec<_>>(),
            [format!("{front}|x|main"), format!("{front}|log|-1|main")]
        );

        let runs = git_runs(&args(&["git", "-c", "alias.x=!f", "x", "it's", "b"]));
        assert_eq!(runs.calls.len(), 1);
        assert_eq!(
            runs.shells,
            [args(&["sh", "-c", "f 'it'\\''s' 'b'", "f", "it's", "b"])]
        );

        let runs = git_runs(&args(&["git", "-c", "alias.a=b", "-c", "alias.b=a", "a"]));
        assert_eq!(runs.calls.len(), 2, "{:?}", runs.calls);
    }

    #[test]
    fn short_cluster_push_option_value_is_not_a_refspec_destination() {
        assert!(explicit_push_dests(&args(&["-fo", "ci.skip", "origin"])).is_empty());
        assert!(explicit_push_dests(&args(&["-uo", "ci.skip", "--force", "origin"])).is_empty());
        assert!(explicit_push_dests(&args(&["--force", "git@github.com:org/repo.git"])).is_empty());
        assert!(explicit_push_dests(&args(&["--force", "git@host:org/repo"])).is_empty());
        assert!(explicit_push_dests(&args(&["--force", "github.com:org/repo.git"])).is_empty());
        assert!(explicit_push_dests(&args(&["--force", "ssh://host/org/repo.git"])).is_empty());
        assert_eq!(
            explicit_push_dests(&args(&["--force", "git@github.com:org/repo.git", "main"])),
            vec!["main".to_string()]
        );
        assert_eq!(
            explicit_push_dests(&args(&["--force", "HEAD:main"])),
            vec!["main".to_string()]
        );
        assert_eq!(
            explicit_push_dests(&args(&["--force", "HEAD:refs/heads/main"])),
            vec!["main".to_string()]
        );
        assert_eq!(
            explicit_push_dests(&args(&["--force", ":main"])),
            vec!["main".to_string()]
        );
        assert_eq!(
            explicit_push_dests(&args(&["--force", "+main"])),
            vec!["main".to_string()]
        );
        assert_eq!(
            explicit_push_dests(&args(&["--force", "main:main"])),
            vec!["main".to_string()]
        );
        for spec in [
            "HEAD:main",
            "HEAD:refs/heads/main",
            ":main",
            "+main",
            "main:main",
        ] {
            assert!(
                matches!(
                    git_dangerous(&args(&["git", "push", "--force", spec])),
                    Some(GitHit::Deny("git-force-push"))
                ),
                "expected deny for {spec}"
            );
        }
        assert_eq!(
            explicit_push_dests(&args(&["-fo", "ci.skip", "origin", "develop"])),
            vec!["develop".to_string()]
        );
    }

    #[test]
    fn force_with_lease_never_downgrades_force_push_on_develop_or_vice_versa() {
        assert!(matches!(
            git_dangerous(&args(&[
                "git",
                "push",
                "--force-with-lease",
                "--force",
                "origin",
                "develop",
            ])),
            Some(GitHit::Deny("git-force-push"))
        ));
        assert!(matches!(
            git_dangerous(&args(&[
                "git",
                "push",
                "--force-with-lease",
                "--no-force-with-lease",
                "--force",
                "origin",
                "develop",
            ])),
            Some(GitHit::Deny("git-force-push"))
        ));
        assert!(matches!(
            git_dangerous(&args(&[
                "git",
                "push",
                "--force-with-lease=main:abc123",
                "-f",
                "origin",
                "feature",
            ])),
            Some(GitHit::Deny("git-force-push"))
        ));
    }

    #[test]
    fn scp_remotes_are_not_refspecs_and_revision_lhs_is() {
        for remote in [
            "github.com:org/repo",
            "github.com:org/repo.git/",
            "host:~/repo",
            "/tmp/foo:bar",
            "./foo:bar",
            "../foo:bar",
        ] {
            assert!(
                explicit_push_dests(&args(&["--force", remote])).is_empty(),
                "{remote}"
            );
        }
        for spec in [
            "@:main",
            "@:refs/heads/main",
            "@{u}:main",
            "HEAD@{0}:main",
            "HEAD@{1}:refs/heads/main",
            "HEAD^{/http://x}:main",
        ] {
            assert_eq!(
                explicit_push_dests(&args(&["--force", spec])),
                vec!["main".to_string()],
                "{spec}"
            );
            assert!(
                matches!(
                    git_dangerous(&args(&["git", "push", "--force", spec])),
                    Some(GitHit::Deny("git-force-push"))
                ),
                "{spec}"
            );
        }
        for word in [
            "@:main",
            "@{u}:main",
            "HEAD@{0}:main",
            "HEAD^{/http://x}:main",
            "user@:main",
            "@host:main",
            "foo/bar:main",
        ] {
            assert!(!is_push_remote_word(word), "{word}");
        }
        for word in [
            "github.com:org/repo",
            "github.com:org/repo.git/",
            "host:~/repo",
            "/tmp/foo:bar",
            "git@github.com:org/repo.git",
            "ssh://host/org/repo.git",
            "./foo:bar",
            "../foo:bar",
        ] {
            assert!(is_push_remote_word(word), "{word}");
        }
    }

    #[test]
    fn one_positional_force_push_on_main_rewrites_the_default() {
        let dir = std::env::temp_dir().join(format!("policyd-push-remote-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(&dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_AUTHOR_NAME", "Test User")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test User")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .status()
                .unwrap();
            assert!(status.success(), "{args:?}");
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["commit", "-q", "--allow-empty", "-m", "empty"]);
        let checkout = dir.to_str().unwrap();
        for spec in ["github.com:org/repo", "host:feature"] {
            let argv = args(&["git", "-C", checkout, "push", "--force", spec]);
            assert!(push_rewrites_default(&argv), "{spec}");
            assert!(
                matches!(git_dangerous(&argv), Some(GitHit::Deny("git-force-push"))),
                "{spec}"
            );
        }
        let feature = args(&[
            "git",
            "-C",
            checkout,
            "push",
            "--force",
            "git@github.com:org/repo.git",
            "feature",
        ]);
        assert!(!push_rewrites_default(&feature));
        assert!(matches!(
            git_dangerous(&feature),
            Some(GitHit::Warn("git-force-push"))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn force_push_origin_on_main_in_directory_named_push_denies() {
        let parent =
            std::env::temp_dir().join(format!("policyd-push-basename-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&parent);
        let dir = parent.join("push");
        std::fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(&dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_AUTHOR_NAME", "Test User")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test User")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .status()
                .unwrap();
            assert!(status.success(), "{args:?}");
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["commit", "-q", "--allow-empty", "-m", "empty"]);
        let checkout = dir.to_str().unwrap();
        let argv = args(&["git", "-C", checkout, "push", "--force", "origin"]);
        assert!(
            matches!(git_dangerous(&argv), Some(GitHit::Deny("git-force-push"))),
            "{argv:?}"
        );
        // The earlier word `push` is not the subcommand. `position` used to
        // slice from it and treat `origin` as a branch, so this warned.
        let buried = args(&[
            "git",
            "-C",
            checkout,
            "--namespace",
            "push",
            "push",
            "--force",
            "origin",
        ]);
        assert!(
            matches!(git_dangerous(&buried), Some(GitHit::Deny("git-force-push"))),
            "{buried:?}"
        );
        let _ = std::fs::remove_dir_all(&parent);
    }
}
