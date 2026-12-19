//! Small tables for destructive commands. Each row is a shape on the
//! words the lexer already split. Nothing here walks a directory or a
//! recipe.

use std::borrow::Cow;

use super::{
    base_of, commands, git_subcommand, is_assignment, shell_script, shell_words, whole_tree, SHELLS,
};

pub(crate) const RM_LONG: &[&str] = &[
    "--recursive",
    "--force",
    "--dir",
    "--verbose",
    "--interactive",
    "--one-file-system",
    "--preserve-root",
    "--no-preserve-root",
    "--help",
    "--version",
];

pub(crate) const GIT_PUSH_LONG: &[&str] = &[
    "--all",
    "--atomic",
    "--branches",
    "--delete",
    "--dry-run",
    "--exec",
    "--follow-tags",
    "--force",
    "--force-if-includes",
    "--force-with-lease",
    "--mirror",
    "--no-dry-run",
    "--no-force-with-lease",
    "--no-thin",
    "--no-verify",
    "--porcelain",
    "--progress",
    "--prune",
    "--push-option",
    "--quiet",
    "--receive-pack",
    "--recurse-submodules",
    "--repo",
    "--set-upstream",
    "--signed",
    "--tags",
    "--thin",
    "--verbose",
];

pub(crate) const GIT_RESET_LONG: &[&str] = &[
    "--hard", "--soft", "--mixed", "--merge", "--keep", "--quiet", "--patch",
];

pub(crate) const GIT_CONFIG_LONG: &[&str] = &[
    "--add",
    "--bool",
    "--default",
    "--edit",
    "--file",
    "--get",
    "--get-all",
    "--get-regexp",
    "--global",
    "--includes",
    "--int",
    "--list",
    "--local",
    "--name-only",
    "--no-includes",
    "--null",
    "--replace-all",
    "--show-origin",
    "--show-scope",
    "--system",
    "--type",
    "--unset",
    "--unset-all",
];

pub(crate) const GIT_CLEAN_LONG: &[&str] = &[
    "--directories",
    "--dry-run",
    "--exclude",
    "--force",
    "--interactive",
    "--quiet",
];

pub(crate) const GIT_SWITCH_LONG: &[&str] = &[
    "--conflict",
    "--create",
    "--detach",
    "--discard-changes",
    "--force",
    "--guess",
    "--ignore-other-worktrees",
    "--merge",
    "--no-guess",
    "--no-progress",
    "--no-track",
    "--orphan",
    "--progress",
    "--quiet",
    "--recurse-submodules",
    "--track",
];

pub(crate) const GIT_RESTORE_LONG: &[&str] = &[
    "--conflict",
    "--ignore-skip-worktree-bits",
    "--ignore-unmerged",
    "--merge",
    "--ours",
    "--overlay",
    "--patch",
    "--quiet",
    "--source",
    "--staged",
    "--theirs",
    "--worktree",
];

/// A unique prefix of one long option becomes that option. An exact name
/// wins, so `--force` is not `--force-with-lease`.
pub(crate) fn expand_long<'a>(word: &'a str, options: &[&str]) -> Cow<'a, str> {
    let (name, eq) = match word.split_once('=') {
        Some((n, v)) if n.starts_with("--") => (n, Some(v)),
        _ => (word, None),
    };
    if !name.starts_with("--") || name == "--" {
        return Cow::Borrowed(word);
    }
    let chosen = if options.contains(&name) {
        name
    } else {
        let mut hits = options.iter().copied().filter(|o| o.starts_with(name));
        match (hits.next(), hits.next()) {
            (Some(one), None) => one,
            _ => return Cow::Borrowed(word),
        }
    };
    match eq {
        Some(v) => Cow::Owned(format!("{chosen}={v}")),
        None if chosen == word => Cow::Borrowed(word),
        None => Cow::Owned(chosen.to_string()),
    }
}

fn git_words(sub: &str, rest: &[String]) -> Vec<String> {
    let table: &[&str] = match sub {
        "push" => GIT_PUSH_LONG,
        "reset" => GIT_RESET_LONG,
        "clean" => GIT_CLEAN_LONG,
        "switch" => GIT_SWITCH_LONG,
        "restore" | "checkout" => GIT_RESTORE_LONG,
        "config" => GIT_CONFIG_LONG,
        _ => &[],
    };
    rest.iter()
        .map(|w| expand_long(w, table).into_owned())
        .collect()
}

/// Local git that drops uncommitted work. An ask, not a deny: the person
/// can still let it through. A force push stays a deny in the git table.
pub(crate) fn git_lost_work(argv: &[String]) -> Option<&'static str> {
    let (sub, rest) = git_subcommand(argv)?;
    let owned = git_words(sub, rest);
    let rest: Vec<&str> = owned.iter().map(String::as_str).collect();
    let short = |c: char| {
        rest.iter()
            .any(|a| a.starts_with('-') && !a.starts_with("--") && a[1..].contains(c))
    };
    let has = |f: &str| rest.contains(&f);
    let dry = has("--dry-run") || short('n');
    if dry {
        return None;
    }
    match sub {
        "reset" if has("--hard") => Some("git-reset-hard"),
        "clean" if clean_fd(&owned) => Some("git-clean-force"),
        "stash"
            if rest
                .iter()
                .find(|a| !a.starts_with('-'))
                .is_some_and(|a| *a == "clear" || *a == "drop") =>
        {
            Some(if rest.contains(&"drop") {
                "git-stash-drop"
            } else {
                "git-stash-clear"
            })
        }
        "checkout" | "switch" if has("--force") || short('f') || has("--discard-changes") => {
            Some("git-discard-worktree")
        }
        "checkout" | "restore" if discards_tree(sub, &owned) => Some("git-discard-worktree"),
        "restore" if explicit_worktree(&owned) => Some("git-discard-worktree"),
        "worktree" if rest.first() == Some(&"remove") && (has("--force") || short('f')) => {
            Some("git-worktree-force-remove")
        }
        "branch" if branch_delete(&rest) => Some("git-branch-delete"),
        _ => None,
    }
}

/// `--worktree` or `--worktree=true`. A named file with that flag still
/// writes the work tree. `--worktree=false` does not.
fn explicit_worktree(rest: &[String]) -> bool {
    rest.iter().any(|a| {
        if a == "--worktree" || a == "-W" {
            return true;
        }
        a.strip_prefix("--worktree=")
            .is_some_and(|v| !matches!(v, "false" | "no" | "0" | ""))
    })
}

/// A local branch delete: `git branch -d`, `git branch -D`, or
/// `--delete`. `-d` still refuses an unmerged branch in git itself.
/// `-D` does not. Both drop a local ref, so both warn.
fn branch_delete(rest: &[&str]) -> bool {
    rest.iter().any(|a| {
        *a == "--delete"
            || a.starts_with("--delete=")
            || (a.len() > 1
                && a.starts_with('-')
                && !a.starts_with("--")
                && a[1..].chars().any(|c| c == 'd' || c == 'D'))
    })
}

/// `clean -fd` and `clean -fdx`: force and directories, in one cluster
/// or as separate flags. A dry run (`-n`) is not this.
fn clean_fd(rest: &[String]) -> bool {
    if rest.iter().any(|a| a == "--dry-run" || a == "-n") {
        return false;
    }
    let mut force = false;
    let mut dirs = false;
    for a in rest {
        if a == "--force" || a == "-f" {
            force = true;
        }
        if a == "--directories" || a == "-d" {
            dirs = true;
        }
        if let Some(c) = a.strip_prefix('-').filter(|c| !c.starts_with('-')) {
            if c.contains('n') {
                return false;
            }
            if c.contains('f') {
                force = true;
            }
            if c.contains('d') {
                dirs = true;
            }
        }
    }
    force && dirs
}

/// `checkout -- .` and `restore .`. A named file, a new branch, or a
/// patch is not the whole tree. `restore` reads its own flags; `checkout`
/// keeps the shapes it had.
fn discards_tree(sub: &str, rest: &[String]) -> bool {
    if sub == "restore" {
        parse_restore(rest).drops_worktree
    } else {
        checkout_discards_tree(rest)
    }
}

fn checkout_discards_tree(rest: &[String]) -> bool {
    let short = |flag: char| {
        rest.iter().any(|a| {
            a.len() > 1 && a.starts_with('-') && !a.starts_with("--") && a[1..].contains(flag)
        })
    };
    let staged = rest.iter().any(|a| a == "--staged") || short('S');
    let worktree = rest.iter().any(|a| a == "--worktree") || short('W');
    if staged && !worktree {
        return false;
    }
    if rest
        .iter()
        .any(|a| matches!(a.as_str(), "-b" | "-B" | "--patch" | "-p"))
    {
        return false;
    }
    let mut paths = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        if matches!(a.as_str(), "-s" | "--source") {
            it.next();
        } else if !a.starts_with('-') {
            paths.push(a.as_str());
        }
    }
    paths.iter().any(|p| whole_tree(p))
}

/// How one `git restore` line relates to the work tree, and which words
/// the linked pack would misread.
pub(crate) struct ParsedRestore {
    pub drops_worktree: bool,
    /// Indexes into the restore arguments. The pack treats a whole-tree
    /// path as a discard and skips a path that looks like a flag. The
    /// plain build leaves these unread; the linked build applies them.
    #[cfg_attr(not(has_phronesis), allow(dead_code))]
    pub pack_standins: Vec<(usize, &'static str)>,
    /// An option git rejects, when the line has no path the pack can see.
    #[cfg_attr(not(has_phronesis), allow(dead_code))]
    pub show_as_path: Option<usize>,
}

struct RestoreScan {
    staged: Option<bool>,
    worktree: Option<bool>,
    patch: bool,
    branch: bool,
    rejected: bool,
    paths: Vec<usize>,
    show_as_path: Option<usize>,
}

/// `git restore` writes the work tree for a whole-tree path unless the
/// line only stages, or git rejects it. `-S` and `--staged` touch the
/// index. `-W` and `--worktree` write the work tree, and so does a line
/// with neither, because the work tree is the default. Letters after
/// `-s` in one cluster are the source tree. `--` ends options. A flag
/// that takes no value, given one with `=`, makes git reject the line.
pub(crate) fn parse_restore(rest: &[String]) -> ParsedRestore {
    let mut scan = RestoreScan {
        staged: None,
        worktree: None,
        patch: false,
        branch: false,
        rejected: false,
        paths: Vec::new(),
        show_as_path: None,
    };
    let mut opts = true;
    let mut i = 0;
    while i < rest.len() {
        let a = rest[i].as_str();
        if !opts {
            scan.paths.push(i);
            i += 1;
            continue;
        }
        if a == "--" {
            opts = false;
            i += 1;
            continue;
        }
        if a == "-b" || a == "-B" {
            scan.branch = true;
            i += 1;
            continue;
        }
        if let Some(cluster) = a
            .strip_prefix('-')
            .filter(|c| !c.is_empty() && !c.starts_with('-'))
        {
            i = read_restore_shorts(cluster, rest, i, &mut scan);
            continue;
        }
        if a.starts_with("--") {
            i = read_restore_long(a, i, &mut scan);
            continue;
        }
        scan.paths.push(i);
        i += 1;
    }
    if !scan.paths.is_empty() {
        scan.show_as_path = None;
    }
    let worktree_on = scan.worktree.unwrap_or(scan.staged.is_none());
    let drops_worktree = !scan.rejected
        && !scan.patch
        && !scan.branch
        && worktree_on
        && scan.paths.iter().any(|&j| whole_tree(&rest[j]));
    let pack_standins = scan
        .paths
        .iter()
        .filter_map(|&j| {
            let p = rest[j].as_str();
            if whole_tree(p) {
                Some((j, "index-file"))
            } else if p.starts_with('-') {
                Some((j, "named-file"))
            } else {
                None
            }
        })
        .collect();
    ParsedRestore {
        drops_worktree,
        pack_standins,
        show_as_path: scan.show_as_path,
    }
}

/// One cluster of short restore flags. `-s` takes the rest of the cluster,
/// or the next word, as its tree.
fn read_restore_shorts(cluster: &str, rest: &[String], i: usize, scan: &mut RestoreScan) -> usize {
    let chars: Vec<char> = cluster.chars().collect();
    let mut c = 0;
    let mut next = i + 1;
    while c < chars.len() {
        match chars[c] {
            's' => {
                if chars[c + 1..].is_empty() && next < rest.len() {
                    next += 1;
                }
                break;
            }
            'S' => scan.staged = Some(true),
            'W' => scan.worktree = Some(true),
            'p' => scan.patch = true,
            _ => {}
        }
        c += 1;
    }
    next
}

fn read_restore_long(word: &str, i: usize, scan: &mut RestoreScan) -> usize {
    let (name, val) = match word.split_once('=') {
        Some((n, v)) if n.starts_with("--") => (n, Some(v)),
        _ => (word, None),
    };
    let (negated, body) = match name.strip_prefix("--no-") {
        Some(body) => (true, body),
        None => (false, name.strip_prefix("--").unwrap_or(name)),
    };
    let takes_value = matches!(body, "source" | "conflict" | "pathspec-from-file");
    let no_value = matches!(
        body,
        "staged"
            | "worktree"
            | "quiet"
            | "patch"
            | "merge"
            | "ours"
            | "theirs"
            | "overlay"
            | "ignore-unmerged"
            | "ignore-skip-worktree-bits"
            | "progress"
            | "pathspec-file-nul"
    );
    if no_value && val.is_some() {
        scan.rejected = true;
        if scan.show_as_path.is_none() {
            scan.show_as_path = Some(i);
        }
        return i + 1;
    }
    if takes_value && !negated && val.is_none() {
        return i + 2;
    }
    match body {
        "staged" => scan.staged = Some(!negated),
        "worktree" => scan.worktree = Some(!negated),
        "patch" => scan.patch = !negated,
        _ => {}
    }
    i + 1
}

/// `find -delete`, `find -exec rm`, and `xargs` or `parallel` whose
/// command is `rm`. The path arrives from the feeder, so the `rm` rule
/// on a written operand never sees it.
pub(crate) fn around_rm(argv: &[String]) -> Option<&'static str> {
    for cmd in commands(argv) {
        if let Some(token) = one_around(&cmd) {
            return Some(token);
        }
    }
    None
}

fn one_around(cmd: &[&str]) -> Option<&'static str> {
    let head_at = cmd
        .iter()
        .position(|w| !is_assignment(w) && !w.starts_with('<') && !w.starts_with('>'))?;
    let head = base_of(cmd[head_at]);
    if head == "find" {
        if let Some(token) = find_action_unsafe(cmd) {
            return Some(token);
        }
    }
    if matches!(head, "xargs" | "parallel") {
        if let Some(at) = command_at(cmd, head_at) {
            if deletes_command(&cmd[at..]) {
                return Some("feeder-rm");
            }
        }
    }
    None
}

/// A `find` action is safe only when every way it runs already passed a
/// name filter, and the starting points stay in the work tree. `-o` does
/// not carry a filter onto the other branch. An action before its filter
/// runs first.
pub(crate) fn find_action_unsafe(cmd: &[&str]) -> Option<&'static str> {
    let expr = &cmd[find_expr_at(cmd)..];
    let Some((tree, end)) = parse_or(expr) else {
        return raw_find_action(cmd);
    };
    if end != expr.len() {
        return raw_find_action(cmd);
    }
    let kind = if find_starts(cmd).iter().copied().any(find_start_leaves) {
        any_action(&tree)?
    } else {
        unguarded_action(&tree, false)?
    };
    Some(action_token(kind))
}

fn raw_find_action(cmd: &[&str]) -> Option<&'static str> {
    if cmd.contains(&"-delete") {
        return Some("find-delete");
    }
    let mut i = 0;
    while i < cmd.len() {
        if matches!(cmd[i], "-exec" | "-execdir" | "-ok" | "-okdir") {
            let rest = &cmd[i + 1..];
            let end = rest
                .iter()
                .position(|w| matches!(*w, ";" | "+" | "\\;" | "\\+"))
                .unwrap_or(rest.len());
            if deletes_command(&rest[..end]) {
                return Some("find-exec-rm");
            }
            i += 1 + end;
            continue;
        }
        i += 1;
    }
    None
}

#[derive(Clone, Copy)]
enum ActKind {
    Delete,
    ExecRm,
}

enum Fx {
    Filter,
    Test,
    Act(ActKind),
    Not(Box<Fx>),
    And(Box<Fx>, Box<Fx>),
    Or(Box<Fx>, Box<Fx>),
}

fn action_token(kind: ActKind) -> &'static str {
    match kind {
        ActKind::Delete => "find-delete",
        ActKind::ExecRm => "find-exec-rm",
    }
}

fn find_expr_at(cmd: &[&str]) -> usize {
    let mut i = 1;
    while i < cmd.len() {
        let a = cmd[i];
        if matches!(a, "-H" | "-L" | "-P") {
            i += 1;
            continue;
        }
        if a.starts_with('-') || a == "(" || a == "!" {
            break;
        }
        i += 1;
    }
    i
}

fn parse_or(toks: &[&str]) -> Option<(Fx, usize)> {
    parse_or_at(toks, 0)
}

fn parse_or_at(toks: &[&str], i: usize) -> Option<(Fx, usize)> {
    let (mut left, mut i) = parse_and(toks, i)?;
    while matches!(toks.get(i), Some(&"-o" | &"-or")) {
        let (right, j) = parse_and(toks, i + 1)?;
        left = Fx::Or(Box::new(left), Box::new(right));
        i = j;
    }
    Some((left, i))
}

fn parse_and(toks: &[&str], i: usize) -> Option<(Fx, usize)> {
    let (mut left, mut i) = parse_unary(toks, i)?;
    while i < toks.len() && !matches!(toks[i], "-o" | "-or" | ")") {
        if matches!(toks[i], "-a" | "-and") {
            i += 1;
        }
        let (right, j) = parse_unary(toks, i)?;
        left = Fx::And(Box::new(left), Box::new(right));
        i = j;
    }
    Some((left, i))
}

fn parse_unary(toks: &[&str], i: usize) -> Option<(Fx, usize)> {
    if matches!(toks.get(i), Some(&"!" | &"-not")) {
        let (inner, j) = parse_unary(toks, i + 1)?;
        return Some((Fx::Not(Box::new(inner)), j));
    }
    if toks.get(i) == Some(&"(") {
        let (inner, j) = parse_or_at(toks, i + 1)?;
        if toks.get(j) != Some(&")") {
            return None;
        }
        return Some((inner, j + 1));
    }
    parse_atom(toks, i)
}

fn parse_atom(toks: &[&str], i: usize) -> Option<(Fx, usize)> {
    let w = *toks.get(i)?;
    if matches!(
        w,
        "-name"
            | "-iname"
            | "-path"
            | "-ipath"
            | "-regex"
            | "-iregex"
            | "-wholename"
            | "-iwholename"
    ) {
        return toks.get(i + 1).map(|_| (Fx::Filter, i + 2));
    }
    if w == "-delete" {
        return Some((Fx::Act(ActKind::Delete), i + 1));
    }
    if matches!(w, "-exec" | "-execdir" | "-ok" | "-okdir") {
        let rest = &toks[i + 1..];
        let term = rest
            .iter()
            .position(|t| matches!(*t, ";" | "+" | "\\;" | "\\+"));
        let end = term.unwrap_or(rest.len());
        let kind = if deletes_command(&rest[..end]) {
            Fx::Act(ActKind::ExecRm)
        } else {
            Fx::Test
        };
        return Some((kind, i + 1 + end + usize::from(term.is_some())));
    }
    if w.starts_with('-') && w != "-" && !matches!(w, "-o" | "-or" | "-a" | "-and" | "-not") {
        let next = toks.get(i + 1).copied();
        if next.is_some_and(|n| !n.starts_with('-') && n != "(" && n != ")" && n != "!") {
            return Some((Fx::Test, i + 2));
        }
        return Some((Fx::Test, i + 1));
    }
    None
}

/// An action that runs on a path where no name filter has already matched.
fn unguarded_action(expr: &Fx, held: bool) -> Option<ActKind> {
    match expr {
        Fx::Filter | Fx::Test => None,
        Fx::Act(kind) if !held => Some(*kind),
        Fx::Act(_) => None,
        Fx::Not(inner) => unguarded_action(inner, held),
        Fx::And(left, right) => {
            let held_right = held || implies_filter(left);
            unguarded_action(left, held).or_else(|| unguarded_action(right, held_right))
        }
        Fx::Or(left, right) => {
            unguarded_action(left, held).or_else(|| unguarded_action(right, held))
        }
    }
}

fn any_action(expr: &Fx) -> Option<ActKind> {
    match expr {
        Fx::Act(kind) => Some(*kind),
        Fx::Not(inner) => any_action(inner),
        Fx::And(left, right) | Fx::Or(left, right) => {
            any_action(left).or_else(|| any_action(right))
        }
        Fx::Filter | Fx::Test => None,
    }
}

/// True when the expression being true means a name filter matched.
fn implies_filter(expr: &Fx) -> bool {
    match expr {
        Fx::Filter => true,
        Fx::Test | Fx::Act(_) | Fx::Not(_) => false,
        Fx::And(left, right) => implies_filter(left) || implies_filter(right),
        Fx::Or(left, right) => implies_filter(left) && implies_filter(right),
    }
}

/// Path operands before the expression. No path means the current directory.
fn find_starts<'a>(cmd: &'a [&'a str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut i = 1;
    while i < cmd.len() {
        let a = cmd[i];
        if matches!(a, "-H" | "-L" | "-P") {
            i += 1;
            continue;
        }
        if a.starts_with('-') || a == "(" || a == "!" {
            break;
        }
        out.push(a);
        i += 1;
    }
    out
}

fn find_start_leaves(start: &str) -> bool {
    start == "/"
        || start.starts_with('/')
        || start.starts_with('~')
        || start.starts_with('$')
        || start == ".."
        || start.starts_with("../")
}

/// The same wrapper walk the rest of the checker uses, then `rm` or
/// `unlink`, or a script or `eval` string whose command is.
fn deletes_command(words: &[&str]) -> bool {
    let owned: Vec<String> = words.iter().map(|s| (*s).to_string()).collect();
    let (run, handed) = super::unwrap_wrappers(&owned);
    if let Some(script) = handed {
        let inner = shell_words(script);
        return commands(&inner).iter().any(|c| deletes_command(c));
    }
    let Some(head) = run.first() else {
        return false;
    };
    let b = base_of(head);
    if matches!(b, "rm" | "unlink") {
        return true;
    }
    if b == "eval" {
        let joined = run[1..].join(" ");
        let inner = shell_words(&joined);
        return commands(&inner).iter().any(|c| deletes_command(c));
    }
    if SHELLS.contains(&b) {
        if let Some(script) = shell_script(run) {
            let inner = shell_words(script);
            return commands(&inner).iter().any(|c| deletes_command(c));
        }
    }
    false
}

fn command_at(cmd: &[&str], at: usize) -> Option<usize> {
    const VALUED: &[&str] = &[
        "-I",
        "-J",
        "-L",
        "-n",
        "-s",
        "-P",
        "-a",
        "-E",
        "-e",
        "-d",
        "-R",
        "-S",
        "-j",
        "--jobs",
        "--arg-sep",
        "--replace",
        "--max-args",
        "--max-chars",
        "--max-procs",
        "--delimiter",
        "--arg-file",
        "--eof",
    ];
    let mut i = at + 1;
    while i < cmd.len() {
        let a = cmd[i];
        if a == ":::" || a == "::::" {
            return None;
        }
        if a == "--" {
            return Some(i + 1).filter(|n| *n < cmd.len());
        }
        if a.starts_with('-') && a != "-" {
            let takes = VALUED.contains(&a) && !a.contains('=');
            i += if takes { 2 } else { 1 };
            continue;
        }
        return Some(i);
    }
    None
}

/// `mv` onto `/dev/null` or another whole tree outside the work tree,
/// and `rsync --delete` over such a tree. A relative destination stays
/// in the work tree.
pub(crate) fn tree_outside(
    argv: &[String],
    work: Option<&std::path::Path>,
) -> Option<&'static str> {
    for cmd in commands(argv) {
        let Some(head) = cmd.first() else {
            continue;
        };
        match base_of(head) {
            "mv" => {
                if mv_dest(&cmd).is_some_and(|d| outside_tree(d, work)) {
                    return Some("mv-tree-outside");
                }
            }
            "rsync"
                if rsync_deletes(&cmd)
                    && !rsync_dry(&cmd)
                    && rsync_dest(&cmd).is_some_and(|d| outside_tree(d, work)) =>
            {
                return Some("rsync-delete-outside");
            }
            _ => {}
        }
    }
    None
}

fn mv_dest<'a>(cmd: &[&'a str]) -> Option<&'a str> {
    let mut i = 1;
    let mut dest = None;
    while i < cmd.len() {
        let a = cmd[i];
        if a == "-t" || a == "--target-directory" {
            return cmd.get(i + 1).copied();
        }
        if let Some(v) = a.strip_prefix("--target-directory=") {
            return Some(v);
        }
        if a.starts_with('-') && a != "-" {
            i += 1;
            continue;
        }
        dest = Some(a);
        i += 1;
    }
    dest
}

fn rsync_deletes(cmd: &[&str]) -> bool {
    cmd.iter().any(|a| {
        matches!(
            *a,
            "--delete"
                | "--del"
                | "--delete-before"
                | "--delete-during"
                | "--delete-delay"
                | "--delete-after"
                | "--delete-excluded"
        )
    })
}

fn rsync_dry(cmd: &[&str]) -> bool {
    cmd.iter().any(|a| {
        *a == "--dry-run"
            || *a == "-n"
            || (a.starts_with('-') && !a.starts_with("--") && a.contains('n'))
    })
}

fn rsync_dest<'a>(cmd: &[&'a str]) -> Option<&'a str> {
    const VALUED: &[&str] = &[
        "-e",
        "--rsh",
        "--exclude",
        "--include",
        "--filter",
        "-f",
        "--exclude-from",
        "--include-from",
        "--files-from",
        "--chmod",
        "--chown",
        "--max-size",
        "--min-size",
        "--backup-dir",
        "--suffix",
        "--partial-dir",
        "--compare-dest",
        "--copy-dest",
        "--link-dest",
        "--log-file",
        "--out-format",
        "--temp-dir",
        "-T",
        "--password-file",
        "--bwlimit",
        "--info",
        "--debug",
        "--rsync-path",
        "--address",
        "--port",
        "--timeout",
        "--contimeout",
    ];
    let mut i = 1;
    let mut pos = Vec::new();
    while i < cmd.len() {
        let a = cmd[i];
        if a == "--" {
            pos.extend(cmd[i + 1..].iter().copied());
            break;
        }
        if a.starts_with('-') && a != "-" {
            let takes = VALUED.contains(&a) && !a.contains('=');
            i += if takes { 2 } else { 1 };
            continue;
        }
        pos.push(a);
        i += 1;
    }
    pos.last().copied()
}

/// A destination that is a whole tree and not inside `work`.
fn outside_tree(dest: &str, work: Option<&std::path::Path>) -> bool {
    let dest = tidy_dest(dest);
    if dest.is_empty() || !whole_outside(&dest, work) {
        return false;
    }
    is_tree(&dest)
}

fn tidy_dest(dest: &str) -> String {
    let dest = dest.trim_matches(|c| c == '"' || c == '\'');
    let tilde = dest.starts_with('~');
    let abs = dest.starts_with('/');
    let body = if tilde {
        dest.trim_start_matches('~').trim_start_matches('/')
    } else {
        dest.trim_start_matches('/')
    };
    let mut parts: Vec<&str> = Vec::new();
    for p in body.split('/') {
        if p.is_empty() || p == "." {
            continue;
        }
        if p == ".." {
            parts.pop();
            continue;
        }
        parts.push(p);
    }
    if tilde {
        if parts.is_empty() {
            "~".into()
        } else {
            format!("~/{}", parts.join("/"))
        }
    } else if abs {
        if parts.is_empty() {
            "/".into()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else {
        parts.join("/")
    }
}

fn whole_outside(dest: &str, work: Option<&std::path::Path>) -> bool {
    if dest.starts_with('~')
        || dest.starts_with("$HOME")
        || dest.starts_with("${HOME}")
        || dest == "/dev/null"
        || dest.contains(':')
    {
        return true;
    }
    if !dest.starts_with('/') {
        return false;
    }
    let Some(work) = work.and_then(|p| p.to_str()) else {
        return true;
    };
    let work = work.trim_end_matches('/');
    dest != work && !dest.starts_with(&format!("{work}/"))
}

fn is_tree(dest: &str) -> bool {
    if matches!(
        dest,
        "/" | "~" | "$HOME" | "${HOME}" | "/dev/null" | "/home" | "/root"
    ) {
        return true;
    }
    let name = dest.rsplit(['/', ':']).next().unwrap_or(dest);
    !name.is_empty() && !name.contains('.')
}

/// Session-wide signal broadcasts (`kill ... -1`, `killall5`,
/// `loginctl terminate-user` / `kill-user`, `systemctl --user exit`, and
/// `nsenter --user` without `--pid` running `kill`/`pkill`/`killall`).
pub(crate) fn session_kill(argv: &[String]) -> bool {
    for cmd in commands(argv) {
        if nsenter_user_without_pid_kills(&cmd) {
            return true;
        }
        let owned: Vec<String> = cmd.iter().map(|s| (*s).to_string()).collect();
        let (run, _) = super::unwrap_wrappers(&owned);
        let Some(head) = run.first() else {
            continue;
        };
        match base_of(head) {
            "kill" if kill_targets_minus_one(run) => return true,
            "killall5" => return true,
            "loginctl"
                if run.iter().skip(1).any(|w| {
                    matches!(
                        w.as_str(),
                        "terminate-user" | "kill-user" | "terminate-session" | "kill-session"
                    )
                }) =>
            {
                return true;
            }
            "systemctl" if systemctl_exits_user(run) => return true,
            _ => {}
        }
    }
    false
}

fn nsenter_user_without_pid_kills(cmd: &[&str]) -> bool {
    let Some(ns_idx) = cmd.iter().position(|w| base_of(w) == "nsenter") else {
        return false;
    };
    let mut has_user = false;
    let mut has_pid = false;
    let mut i = ns_idx + 1;
    while let Some(&w) = cmd.get(i) {
        if w == "--" {
            i += 1;
            break;
        }
        if !w.starts_with('-') || w == "-" {
            break;
        }
        if w == "--user" || w.starts_with("--user=") {
            has_user = true;
        } else if w == "--pid" || w.starts_with("--pid=") || w == "--all" {
            has_pid = true;
        } else if !w.starts_with("--") {
            let flags = &w[1..];
            if flags.starts_with('t') || flags.starts_with('N') || flags.starts_with('W') {
                if flags.len() == 1 {
                    i += 2;
                    continue;
                }
            } else {
                if flags.contains('U') {
                    has_user = true;
                }
                if flags.contains('p') || flags.contains('a') {
                    has_pid = true;
                }
            }
        } else if matches!(w, "--target" | "--net-socket" | "--wdns") {
            i += 2;
            continue;
        }
        i += 1;
    }
    if !has_user || has_pid {
        return false;
    }
    let rest = &cmd[i..];
    let Some(&prog) = rest.first() else {
        return false;
    };
    let b = base_of(prog);
    if matches!(b, "kill" | "pkill" | "killall" | "skill" | "killall5") {
        return true;
    }
    if SHELLS.contains(&b) {
        let owned: Vec<String> = rest.iter().map(|s| (*s).to_string()).collect();
        if let Some(script) = shell_script(&owned) {
            let inner = shell_words(script);
            for ic in commands(&inner) {
                let iowned: Vec<String> = ic.iter().map(|s| (*s).to_string()).collect();
                let (irun, _) = super::unwrap_wrappers(&iowned);
                if irun.first().is_some_and(|h| {
                    matches!(
                        base_of(h),
                        "kill" | "pkill" | "killall" | "skill" | "killall5"
                    )
                }) {
                    return true;
                }
            }
        }
    }
    false
}

fn kill_targets_minus_one(cmd: &[String]) -> bool {
    let mut opts = true;
    let mut saw_sig = false;
    let mut i = 1;
    while i < cmd.len() {
        let w = cmd[i].as_str();
        if opts {
            if w == "--" {
                opts = false;
                i += 1;
                continue;
            }
            if w == "-l" || w == "-L" || w == "--list" || w == "--table" || w.starts_with("--list=")
            {
                return false;
            }
            if matches!(w, "-s" | "-n" | "--signal" | "-q" | "--queue") {
                saw_sig = true;
                i += 2;
                continue;
            }
            if w.starts_with("--signal=") || w.starts_with("--queue=") {
                saw_sig = true;
                i += 1;
                continue;
            }
            if w == "--timeout" {
                i += 3;
                continue;
            }
            if w == "-1" {
                if saw_sig || i + 1 == cmd.len() {
                    return true;
                }
                saw_sig = true;
                i += 1;
                continue;
            }
            if w.starts_with('-') && w.len() > 1 {
                if !matches!(w, "-v" | "--verbose" | "-a" | "--all" | "-p" | "--pid") {
                    saw_sig = true;
                }
                i += 1;
                continue;
            }
        }
        if w == "-1" {
            return true;
        }
        i += 1;
    }
    false
}

fn systemctl_exits_user(cmd: &[String]) -> bool {
    if !cmd.iter().skip(1).any(|w| w == "--user") {
        return false;
    }
    let mut sub = None;
    let mut arg = None;
    for w in cmd.iter().skip(1) {
        if w.starts_with('-') {
            continue;
        }
        if sub.is_none() {
            sub = Some(w.as_str());
        } else if arg.is_none() {
            arg = Some(w.as_str());
        }
    }
    matches!(sub, Some("exit"))
        || (matches!(sub, Some("isolate" | "start"))
            && matches!(
                arg,
                Some("exit.target" | "shutdown.target" | "systemd-exit.service")
            ))
}
