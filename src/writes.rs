//! The files a command writes: archives, patches, in-place edits, copies,
//! redirections, and inline programs.

use super::{
    bare_words, base_of, cmd_head, command_at, disk, expand_guard, fetched_paths, follow_links,
    inline_program, landed, quoted_strings, redirect_targets_of, saved_name, unquote, GuardLook,
};

/// Paths a `tar` extract writes into, or the archive a `tar -c` creates.
/// A named member is joined onto the `-C` directory in effect for it.
pub(crate) fn tar_paths(args: &[&str]) -> Vec<String> {
    let mut extract = false;
    let mut create = false;
    let mut dirs = Vec::new();
    let mut archive = None;
    let mut cur = ".".to_string();
    let mut members = Vec::new();
    let mut first = true;
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        if a == "--extract" || a == "--get" {
            extract = true;
            first = false;
            continue;
        }
        if a == "--create" {
            create = true;
            first = false;
            continue;
        }
        if a == "-C" || a == "--directory" {
            if let Some(d) = it.next() {
                cur = d.to_string();
                dirs.push(d.to_string());
            }
            first = false;
            continue;
        }
        if let Some(d) = a.strip_prefix("--directory=") {
            cur = d.to_string();
            dirs.push(d.to_string());
            first = false;
            continue;
        }
        if a == "-f" || a == "--file" {
            archive = it.next().map(str::to_string);
            first = false;
            continue;
        }
        if let Some(f) = a.strip_prefix("--file=") {
            archive = Some(f.to_string());
            first = false;
            continue;
        }
        if let Some(cluster) = a
            .strip_prefix('-')
            .filter(|c| !c.is_empty() && !c.starts_with('-'))
        {
            extract |= cluster.contains('x');
            create |= cluster.contains('c');
            if let Some(i) = cluster.find('f') {
                let rest = &cluster[i + 1..];
                archive = if rest.is_empty() {
                    it.next().map(str::to_string)
                } else {
                    Some(rest.to_string())
                };
            }
            if let Some(i) = cluster.find('C') {
                let rest = &cluster[i + 1..];
                if rest.is_empty() {
                    if let Some(d) = it.next() {
                        cur = d.to_string();
                        dirs.push(d.to_string());
                    }
                } else {
                    cur = rest.to_string();
                    dirs.push(rest.to_string());
                }
            }
            first = false;
            continue;
        }
        if first
            && a.chars().all(|c| "xtczfjJhvOp".contains(c))
            && (a.contains('x') || a.contains('c'))
        {
            extract |= a.contains('x');
            create |= a.contains('c');
            first = false;
            continue;
        }
        first = false;
        members.push(join_member(&cur, a));
    }
    if extract {
        if members.is_empty() {
            if dirs.is_empty() {
                vec![".".to_string()]
            } else {
                dirs
            }
        } else {
            members
        }
    } else if create {
        archive.into_iter().collect()
    } else {
        Vec::new()
    }
}

fn join_member(dir: &str, member: &str) -> String {
    if member.starts_with('/') || member.starts_with('~') || member.starts_with('$') {
        return member.to_string();
    }
    if dir == "." {
        return member.to_string();
    }
    format!(
        "{}/{}",
        dir.trim_end_matches('/'),
        member.trim_start_matches("./")
    )
}

pub(crate) fn unzip_paths(args: &[&str]) -> Vec<String> {
    let mut dir = ".".to_string();
    let mut members = Vec::new();
    let mut zip = true;
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        if a == "-d" {
            if let Some(d) = it.next() {
                dir = d.to_string();
            }
            continue;
        }
        if let Some(d) = a.strip_prefix("-d").filter(|d| !d.is_empty()) {
            dir = d.to_string();
            continue;
        }
        if a.starts_with('-') && a != "-" {
            continue;
        }
        if zip {
            zip = false;
            continue;
        }
        members.push(a.to_string());
    }
    if members.is_empty() {
        vec![dir]
    } else {
        members.iter().map(|m| join_member(&dir, m)).collect()
    }
}

pub(crate) fn patch_paths(args: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut dir: Option<String> = None;
    let mut dry_run = false;
    let mut to_stdout = false;
    let mut saw_orig = false;
    let mut after_dashdash = false;
    let mut positional = 0usize;
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        if !after_dashdash {
            if a == "--" {
                after_dashdash = true;
                continue;
            }
            // `--dry-run` (GNU) and `-C` / `--check` (BSD) apply nothing.
            // A bare `-C` is the BSD check flag, not a GNU context value.
            if matches!(a, "--dry-run" | "--check" | "-C") {
                dry_run = true;
                continue;
            }
            if matches!(a, "-d" | "--directory") {
                if let Some(p) = it.next() {
                    dir = Some(p.to_string());
                }
                continue;
            }
            if let Some(p) = a
                .strip_prefix("--directory=")
                .or_else(|| a.strip_prefix("-d").filter(|p| !p.is_empty()))
            {
                dir = Some(p.to_string());
                continue;
            }
            if matches!(a, "-o" | "--output") {
                if let Some(p) = it.next() {
                    if p == "-" {
                        to_stdout = true;
                    } else {
                        out.push(p.to_string());
                    }
                }
                continue;
            }
            if let Some(p) = a
                .strip_prefix("--output=")
                .or_else(|| a.strip_prefix("-o").filter(|p| !p.is_empty()))
            {
                if p == "-" {
                    to_stdout = true;
                } else {
                    out.push(p.to_string());
                }
                continue;
            }
            if matches!(a, "-r" | "--reject-file") {
                if let Some(p) = it.next() {
                    if p != "-" {
                        out.push(p.to_string());
                    }
                }
                continue;
            }
            if let Some(p) = a
                .strip_prefix("--reject-file=")
                .or_else(|| a.strip_prefix("-r").filter(|p| !p.is_empty()))
            {
                if p != "-" {
                    out.push(p.to_string());
                }
                continue;
            }
            // Value-taking options that name read-only input or patch knobs,
            // never files that patch writes.
            if matches!(
                a,
                "-i" | "--input"
                    | "-p"
                    | "--strip"
                    | "-F"
                    | "--fuzz"
                    | "-B"
                    | "--prefix"
                    | "-D"
                    | "--ifdef"
                    | "-g"
                    | "--get"
                    | "-V"
                    | "--version-control"
                    | "-Y"
                    | "--basename-prefix"
                    | "-z"
                    | "--suffix"
                    | "--reject-format"
                    | "--quoting-style"
                    | "--read-only"
            ) {
                it.next();
                continue;
            }
            if a.starts_with('-') && a != "-" {
                continue;
            }
        }
        positional += 1;
        // `patch [options] [origfile [patchfile]]`: only the first positional
        // operand is the file being patched; the second is the read-only diff.
        if positional == 1 && a != "-" {
            saw_orig = true;
            out.push(join_member(dir.as_deref().unwrap_or("."), a));
        }
    }
    if dry_run {
        return Vec::new();
    }
    if !saw_orig && !to_stdout {
        if let Some(d) = dir {
            out.push(d);
        } else if out.is_empty() {
            out.push(".".to_string());
        }
    }
    out
}

pub(crate) fn awk_inplace(args: &[&str]) -> bool {
    args.windows(2).any(|w| w[0] == "-i" && w[1] == "inplace")
        || args.iter().any(|a| *a == "-iinplace" || *a == "--inplace")
}

pub(crate) fn awk_files(args: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut it = args.iter().copied();
    let mut program = false;
    while let Some(a) = it.next() {
        if a == "--" {
            out.extend(it.map(str::to_string));
            break;
        }
        if matches!(a, "-e" | "-f" | "--source" | "--file" | "-v" | "--assign") {
            program |= matches!(a, "-e" | "-f" | "--source" | "--file");
            it.next();
            continue;
        }
        if a == "-i" || a == "--include" {
            it.next();
            continue;
        }
        if a.starts_with('-') && a != "-" {
            continue;
        }
        if !program {
            program = true;
            continue;
        }
        out.push(a.to_string());
    }
    out
}

pub(crate) fn chown_paths(args: &[&str]) -> Vec<String> {
    let mut paths = bare_words(args, "", &["reference", "from"]);
    if paths
        .first()
        .is_some_and(|p| !p.contains('/') && !p.starts_with(['~', '$', '.']))
    {
        paths.remove(0);
    }
    paths.into_iter().map(str::to_string).collect()
}

/// The files `cmd` writes the content of, each with what writes it: a
/// redirection, `tee`, the target of `cp`, `mv`, `install` and `rsync`,
/// `dd of=`, the files of `sed -i`, `perl -i` and `awk -i inplace`, a
/// file an awk program prints into, what `curl` and `wget` save, the link
/// `ln` makes, a file `truncate` sizes, where `tar` extracts or the
/// archive it creates, and the paths an inline `perl -e`, `node -e` or
/// `ruby -e` program that writes files spells out.
fn content_writes<'a>(cmd: &[&'a str]) -> Vec<(&'a str, String)> {
    let mut out: Vec<(&str, String)> = redirect_targets_of(cmd)
        .into_iter()
        .map(|t| (">", t.to_string()))
        .collect();
    let Some((head, args)) = cmd_head(cmd) else {
        return out;
    };
    let paths = match head {
        "tee" | "sponge" => bare_words(&args, "", &[])
            .into_iter()
            .map(str::to_string)
            .collect(),
        "cp" | "install" | "mv" | "rsync" => copy_target(&args, false, &|_| false),
        "ln" => copy_target(&args, true, &|_| false),
        "curl" | "wget" => {
            let owned: Vec<String> = cmd.iter().map(|s| (*s).to_string()).collect();
            fetched_paths(&owned)
        }
        "truncate" => bare_words(&args, "sr", &["size", "reference"])
            .into_iter()
            .map(str::to_string)
            .collect(),
        "tar" => tar_paths(&args),
        "dd" => args
            .iter()
            .filter_map(|a| a.strip_prefix("of="))
            .map(str::to_string)
            .collect(),
        "sed" if sed_in_place(&args) => {
            let given = args.iter().any(|a| {
                matches!(*a, "--expression" | "--file")
                    || a.starts_with("--expression=")
                    || a.starts_with("--file=")
                    || a.strip_prefix('-')
                        .filter(|f| !f.starts_with('-'))
                        .and_then(|f| f.chars().find(|c| matches!(c, 'e' | 'f' | 'l')))
                        .is_some_and(|c| c != 'l')
            });
            let files = sed_files(&args);
            files.into_iter().skip(usize::from(!given)).collect()
        }
        "perl" if perl_in_place(&args) => {
            let given = args.iter().any(|a| {
                a.strip_prefix('-')
                    .filter(|f| !f.starts_with('-'))
                    .is_some_and(|f| perl_cluster(f).1)
            });
            let files = perl_files(&args);
            files.into_iter().skip(usize::from(!given)).collect()
        }
        "perl" | "node" | "ruby" => {
            let run: Vec<String> = std::iter::once(head)
                .chain(args.iter().copied())
                .map(str::to_string)
                .collect();
            inline_program(&run)
                .map(|code| inline_written_paths(unquote(code)))
                .unwrap_or_default()
        }
        "awk" | "gawk" | "mawk" => {
            let mut t = if awk_inplace(&args) {
                awk_files(&args)
            } else {
                Vec::new()
            };
            t.extend(awk_printed_files(&args));
            t
        }
        _ => Vec::new(),
    };
    out.extend(paths.into_iter().map(|p| (head, p)));
    out
}

/// Names in an inline perl, node or ruby program that may make, change
/// or remove a file.
const INLINE_WRITE_CALLS: &[&str] = &[
    "open",
    "rename",
    "link",
    "unlink",
    "mkdir",
    "rmdir",
    "truncate",
    "copy",
    "move",
    "chmod",
    "utime",
    "write",
    "append",
    "FileUtils",
    "rm_",
    "rmSync",
    "cpSync",
    "mkpath",
    "make_path",
];

/// Filesystem write operations in an inline Python program. Read-only
/// `open(path)` and in-memory methods like `list.append(...)`, `dict.copy()`,
/// or `str.replace(...)` are not filesystem writes. `Path(...).replace(...)`
/// renames a file. `Path(...).read_text().replace(...)` and
/// `Path(...).name.replace(...)` edit a string.
const PYTHON_WRITE_CALLS: &[&str] = &[
    ".writelines(",
    ".write_text(",
    ".write_bytes(",
    ".truncate(",
    ".touch(",
    ".unlink(",
    ".rmdir(",
    ".mkdir(",
    ".rename(",
    ".chmod(",
    ".chown(",
    ".symlink_to(",
    ".hardlink_to(",
    "os.remove(",
    "os.unlink(",
    "os.rmdir(",
    "os.mkdir(",
    "os.makedirs(",
    "os.rename(",
    "os.replace(",
    "os.chmod(",
    "os.chown(",
    "os.link(",
    "os.symlink(",
    "os.truncate(",
    "os.utime(",
    "shutil.rmtree",
    "shutil.copy",
    "shutil.move",
    "copyfile(",
    "copy2(",
    "copytree(",
    "O_WRONLY",
    "O_RDWR",
    "O_CREAT",
    "O_TRUNC",
];

fn is_python_write_mode(mode: &str) -> bool {
    !mode.is_empty()
        && mode.len() <= 4
        && mode
            .chars()
            .all(|c| matches!(c, 'r' | 'w' | 'x' | 'a' | 'b' | 't' | '+' | 'U'))
        && mode.chars().any(|c| matches!(c, 'w' | 'a' | 'x' | '+'))
}

fn python_open_writes(code: &str) -> bool {
    let mut from = 0;
    while let Some(at) = code[from..].find("open(") {
        let start = from + at + "open(".len();
        from = start;
        let rest = &code[start..];
        let args = rest.split(')').next().unwrap_or(rest);
        if let Some((_, after_first)) = args.split_once(',') {
            if quoted_strings(after_first)
                .iter()
                .any(|m| is_python_write_mode(m))
            {
                return true;
            }
        }
    }
    false
}

/// `Path(...).replace(...)` renames. A `.replace(` chained off a string
/// (`read_text()`, `name`, `str(...)`, and the string methods those return)
/// does not. `p = Path(a); p.replace(b)` still counts: the receiver is the
/// path, not one of those accessors.
fn path_replace_writes(code: &str) -> bool {
    if !code.contains("Path") || !code.contains(".replace(") {
        return false;
    }
    let mut from = 0;
    while let Some(rel) = code[from..].find(".replace(") {
        let at = from + rel;
        if !replace_is_on_string(&code[..at]) {
            return true;
        }
        from = at + ".replace(".len();
    }
    false
}

fn replace_is_on_string(before: &str) -> bool {
    let mut chars: Vec<char> = before.chars().collect();
    // An unclosed string or f-string fails closed: this `.replace(` may write.
    if !mask_hash_comments(&mut chars) {
        return false;
    }
    replace_is_on_string_in(&chars, 0, chars.len())
}

/// Blank `#` comments outside strings and f-string format specs with spaces.
/// A comment ends at `\n` or a bare `\r`; that terminator stays put so a
/// backward scan cannot read a token out of a comment (`Path(p) # .name` /
/// `(Path(p) # .name\n)` / `# x\rPath`). `false` when a string or f-string
/// is unclosed.
fn mask_hash_comments(chars: &mut [char]) -> bool {
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '#' {
            i = blank_hash_comment(chars, i);
            continue;
        }
        if c == '"' || c == '\'' {
            let Some(after) = skip_py_string(chars, i, is_fstring_prefix(chars, i), 0) else {
                return false;
            };
            i = after;
            continue;
        }
        i += 1;
    }
    true
}

/// Blank one `#` comment in place. `i` is the `#`. The `\n` or `\r` that ends
/// it is not overwritten.
fn blank_hash_comment(chars: &mut [char], mut i: usize) -> usize {
    while i < chars.len() && !matches!(chars[i], '\n' | '\r') {
        chars[i] = ' ';
        i += 1;
    }
    i
}

/// `i` is a `#`. Stop on `\n` or bare `\r` without consuming that terminator.
fn skip_hash_comment(chars: &[char], mut i: usize, end: usize) -> usize {
    while i < end && !matches!(chars[i], '\n' | '\r') {
        i += 1;
    }
    i
}

fn replace_is_on_string_in(chars: &[char], mut floor: usize, mut i: usize) -> bool {
    // Grouping parens past this depth fail closed (treated as a write).
    const MAX_UNWRAP: usize = 64;
    let mut unwraps = 0usize;
    loop {
        i = skip_ws_rev_to(chars, floor, i);
        if i <= floor {
            return false;
        }
        if chars[i - 1] == ')' {
            let close_at = i - 1;
            let Some((open, nested)) = match_paren(chars, close_at) else {
                return false;
            };
            if open < floor {
                return false;
            }
            // A bare newline between the callee and `(` is a statement
            // boundary (`str\n(Path(...))` is not a call). Inside `()`, `[]`,
            // or `{}`, and across `\` + `\n` / `\r\n` / `\r`, it still is:
            // `print(f\n(expr))`, `f \\\n(expr)`, `f\x0c(expr)`.
            let name_end = skip_py_ws_and_cont_rev_to(chars, floor, open, nested);
            let (name, name_at) = ident_rev_to(chars, floor, name_end);
            // Grouping `(expr)`: only unwrap when `(` is not a call on a
            // preceding expression (e.g. `f()(x)` or `funcs[0](x)`) and the
            // parenthesized body is a single attribute/call chain with no
            // top-level operators (`if`/`else`/`or`/`and`/`,`).
            if name.is_empty() {
                if !is_grouping_open(chars, floor, name_end)
                    || !is_single_chain(chars, open + 1, close_at)
                {
                    return false;
                }
                unwraps += 1;
                if unwraps > MAX_UNWRAP {
                    return false;
                }
                floor = open + 1;
                i = close_at;
                continue;
            }
            let dot = before_dot_to(chars, floor, name_at, nested);
            // `str(` is the builtin only when no dot binds it. A dot joined by
            // a newline, a masked comment, a `\` continuation, or a form feed
            // (`O.\nstr`, `O.\\\nstr`, `O.\x0cstr`) is `obj.str`, which is not
            // a string producer.
            let mut dotted = dot.is_some();
            if name == "str" && !dotted && before_dot_to(chars, floor, name_at, true).is_some() {
                dotted = true;
            }
            if is_string_call(&name, dotted) {
                return true;
            }
            // Only a chained `.replace(...)` preserves string-ness across the
            // receiver; a bare call (`Path(...)`) or any other method
            // (`.joinpath(...)`, `.as_path(...)`) stops the walk.
            if dotted && name == "replace" {
                let Some(prev) = dot else {
                    return false;
                };
                i = prev;
                continue;
            }
            return false;
        }
        if matches!(chars[i - 1], '"' | '\'') && string_literal_ends_at(chars, floor, i) {
            return true;
        }
        let (name, name_at) = ident_rev_to(chars, floor, i);
        if name.is_empty()
            || !preceded_by_dot_to(
                chars,
                floor,
                name_at,
                inside_enclosing_bracket(chars, name_at),
            )
        {
            return false;
        }
        return is_string_property(&name);
    }
}

fn is_string_call(name: &str, dotted: bool) -> bool {
    if !dotted {
        return name == "str";
    }
    matches!(
        name,
        "read_text"
            | "read_bytes"
            | "as_posix"
            | "as_uri"
            | "upper"
            | "lower"
            | "casefold"
            | "strip"
            | "lstrip"
            | "rstrip"
            | "title"
            | "capitalize"
            | "swapcase"
            | "encode"
            | "decode"
            | "format"
            | "read"
            | "readline"
            | "removeprefix"
            | "removesuffix"
            | "expandtabs"
    )
}

fn is_string_property(name: &str) -> bool {
    matches!(name, "name" | "stem" | "suffix")
}

/// PEP 3131 names, plus any other non-ASCII byte. A combining mark stays in
/// the name so `e\u{0301}str` does not truncate to `str`.
fn is_py_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || !c.is_ascii()
}

fn is_grouping_open(chars: &[char], floor: usize, name_end: usize) -> bool {
    if name_end <= floor {
        return true;
    }
    let prev = chars[name_end - 1];
    !(is_py_ident_char(prev) || matches!(prev, ')' | ']' | '}' | '"' | '\''))
}

/// True iff `chars[start..end]` is a single attribute/call/subscript chain
/// (no top-level operators, keywords like `if`/`else`/`or`/`and`, or commas).
fn is_single_chain(chars: &[char], start: usize, end: usize) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Start,
        Expr,
        AfterDot,
    }
    let mut state = State::Start;
    let mut i = start;
    while i < end {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '#' {
            i = skip_hash_comment(chars, i, end);
            continue;
        }
        if c == '.' {
            if state != State::Expr {
                return false;
            }
            state = State::AfterDot;
            i += 1;
            continue;
        }
        if c == '(' || c == '[' {
            let ok = match state {
                State::Start => c == '(',
                State::Expr => true,
                State::AfterDot => false,
            };
            if !ok {
                return false;
            }
            let Some(after) = skip_balanced_group(chars, i, end) else {
                return false;
            };
            state = State::Expr;
            i = after;
            continue;
        }
        if is_py_ident_char(c) && !c.is_ascii_digit() {
            if state == State::Expr {
                return false;
            }
            i += 1;
            while i < end && is_py_ident_char(chars[i]) {
                i += 1;
            }
            state = State::Expr;
            continue;
        }
        return false;
    }
    state == State::Expr
}

fn skip_balanced_group(chars: &[char], start: usize, end: usize) -> Option<usize> {
    let mut stack = Vec::new();
    let mut i = start;
    while i < end {
        let c = chars[i];
        if c == '#' {
            i = skip_hash_comment(chars, i, end);
            continue;
        }
        if c == '"' || c == '\'' {
            let next = skip_py_string(&chars[..end], i, is_fstring_prefix(&chars[..end], i), 0)?;
            i = next;
            continue;
        }
        match c {
            '(' => stack.push(')'),
            '[' => stack.push(']'),
            '{' => stack.push('}'),
            ')' | ']' | '}' => {
                if stack.pop()? != c {
                    return None;
                }
                i += 1;
                if stack.is_empty() {
                    return Some(i);
                }
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn preceded_by_dot_to(chars: &[char], floor: usize, name_at: usize, allow_newlines: bool) -> bool {
    attribute_dot_before(chars, floor, name_at, allow_newlines).is_some()
}

fn before_dot_to(
    chars: &[char],
    floor: usize,
    name_at: usize,
    allow_newlines: bool,
) -> Option<usize> {
    attribute_dot_before(chars, floor, name_at, allow_newlines)
}

/// The `.` of an attribute ending at `name_at`.
///
/// Spaces, tabs, and form feeds never separate the dot from the name. A bare
/// newline does only when `allow_newlines` is set (implicit joining inside
/// brackets). A `\` immediately before `\n`, `\r\n`, or `\r` always joins.
/// `...` and a numeric literal (`1.`, `0x10.`) are not attribute access.
fn attribute_dot_before(
    chars: &[char],
    floor: usize,
    name_at: usize,
    allow_newlines: bool,
) -> Option<usize> {
    let j = skip_py_ws_and_cont_rev_to(chars, floor, name_at, allow_newlines);
    if j <= floor || chars[j - 1] != '.' {
        return None;
    }
    let dot = j - 1;
    dot_binds_attribute(chars, floor, dot).then_some(dot)
}

fn dot_binds_attribute(chars: &[char], floor: usize, dot: usize) -> bool {
    if chars.get(dot) != Some(&'.') {
        return false;
    }
    if dot > floor && chars[dot - 1] == '.' {
        return false;
    }
    let mut k = dot;
    while k > floor {
        let c = chars[k - 1];
        if !c.is_whitespace() && is_py_ident_char(c) {
            k -= 1;
        } else {
            break;
        }
    }
    !(k < dot && chars[k].is_ascii_digit())
}

fn skip_hspace_rev_to(chars: &[char], floor: usize, mut i: usize) -> usize {
    while i > floor && matches!(chars[i - 1], ' ' | '\t' | '\x0c') {
        i -= 1;
    }
    i
}

/// Walk back over spaces, tabs, form feeds, and Python line joins.
///
/// Outside a string, a `\` immediately before the line ending is always an
/// explicit continuation (`\` + `\n`, `\` + `\r\n`, or `\` + `\r`). When
/// `allow_newlines` is set, the `(` is inside `()`, `[]`, or `{}`, so a bare
/// newline is an implicit join as well (comments are already spaces).
fn skip_py_ws_and_cont_rev_to(
    chars: &[char],
    floor: usize,
    mut i: usize,
    allow_newlines: bool,
) -> usize {
    while i > floor {
        let skipped = skip_hspace_rev_to(chars, floor, i);
        if skipped != i {
            i = skipped;
            continue;
        }
        let c = chars[i - 1];
        if c != '\n' && c != '\r' {
            break;
        }
        let mut nl = i - 1;
        if c == '\n' && nl > floor && chars[nl - 1] == '\r' {
            nl -= 1;
        }
        if nl > floor && chars[nl - 1] == '\\' {
            i = nl - 1;
            continue;
        }
        if allow_newlines {
            i -= 1;
            continue;
        }
        break;
    }
    i
}

/// True when `at` sits inside an unclosed `(`, `[`, or `{` from the start of
/// `chars`. Strings and `#` comments (ended by `\n` or `\r`) do not count.
fn inside_enclosing_bracket(chars: &[char], at: usize) -> bool {
    let at = at.min(chars.len());
    let mut depth = 0i32;
    let mut i = 0;
    while i < at {
        let c = chars[i];
        if c == '#' {
            i = skip_hash_comment(chars, i, at);
            continue;
        }
        if c == '"' || c == '\'' {
            let Some(after) = skip_py_string(chars, i, is_fstring_prefix(chars, i), 0) else {
                return false;
            };
            if after > at {
                return false;
            }
            i = after;
            continue;
        }
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            _ => {}
        }
        i += 1;
    }
    depth > 0
}

fn skip_ws_rev_to(chars: &[char], floor: usize, mut i: usize) -> usize {
    while i > floor && chars[i - 1].is_whitespace() {
        i -= 1;
    }
    i
}

fn ident_rev_to(chars: &[char], floor: usize, end: usize) -> (String, usize) {
    let mut i = end;
    while i > floor && is_py_ident_char(chars[i - 1]) {
        i -= 1;
    }
    (chars[i..end].iter().collect(), i)
}

/// Matching `(`, and whether that `(` sits inside another `(`, `[`, or `{`.
fn match_paren(chars: &[char], close_at: usize) -> Option<(usize, bool)> {
    let mut stack: Vec<(char, usize)> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '#' {
            i = skip_hash_comment(chars, i, chars.len());
            continue;
        }
        if c == '"' || c == '\'' {
            i = skip_py_string(chars, i, is_fstring_prefix(chars, i), 0)?;
            continue;
        }
        match c {
            '(' => stack.push((')', i)),
            '[' => stack.push((']', i)),
            '{' => stack.push(('}', i)),
            ')' | ']' | '}' => {
                let (expected, open) = stack.pop()?;
                if expected != c {
                    return None;
                }
                if c == ')' && i == close_at {
                    return Some((open, !stack.is_empty()));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn is_fstring_prefix(chars: &[char], quote_at: usize) -> bool {
    let mut k = quote_at;
    while k > 0 {
        let c = chars[k - 1];
        // A non-ASCII space is whitespace, not part of `f` / `t`.
        if c.is_whitespace() || !is_py_ident_char(c) {
            break;
        }
        k -= 1;
    }
    // `f`/`F` and PEP 750 template prefixes `t`/`T`, alone or paired with `r`.
    match &chars[k..quote_at] {
        [a] => matches!(a, 'f' | 'F' | 't' | 'T'),
        [a, b] => {
            (matches!(a, 'f' | 'F' | 't' | 'T') && matches!(b, 'r' | 'R'))
                || (matches!(a, 'r' | 'R') && matches!(b, 'f' | 'F' | 't' | 'T'))
        }
        _ => false,
    }
}

fn skip_py_string(
    chars: &[char],
    quote_at: usize,
    is_fstring: bool,
    depth: usize,
) -> Option<usize> {
    if depth > 16 {
        return None;
    }
    let quote = chars[quote_at];
    let triple =
        quote_at + 2 < chars.len() && chars[quote_at + 1] == quote && chars[quote_at + 2] == quote;
    let mut i = if triple { quote_at + 3 } else { quote_at + 1 };
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' {
            // `\{` and `\}` stay active f-string braces. A normal escape
            // still consumes the following character.
            if is_fstring && matches!(chars.get(i + 1), Some('{' | '}')) {
                i += 1;
                continue;
            }
            if chars.get(i + 1) == Some(&'\r') && chars.get(i + 2) == Some(&'\n') {
                i += 3;
                continue;
            }
            i += 2;
            if i > chars.len() {
                return None;
            }
            continue;
        }
        if triple {
            if i + 2 < chars.len()
                && chars[i] == quote
                && chars[i + 1] == quote
                && chars[i + 2] == quote
            {
                return Some(i + 3);
            }
        } else {
            if c == quote {
                return Some(i + 1);
            }
            // A raw CR is a universal newline, same as LF: the literal ends.
            if matches!(c, '\n' | '\r') {
                return None;
            }
        }
        if is_fstring && c == '{' {
            if i + 1 < chars.len() && chars[i + 1] == '{' {
                i += 2;
                continue;
            }
            i = skip_fstring_expr(chars, i + 1, depth + 1)?;
            continue;
        }
        if is_fstring && c == '}' {
            if i + 1 < chars.len() && chars[i + 1] == '}' {
                i += 2;
                continue;
            }
            return None;
        }
        i += 1;
    }
    None
}

fn skip_fstring_expr(chars: &[char], mut i: usize, depth: usize) -> Option<usize> {
    if depth > 16 {
        return None;
    }
    let mut braces = 1usize;
    let mut parens = 0usize;
    let mut brackets = 0usize;
    let mut in_format_spec = false;
    while i < chars.len() {
        let c = chars[i];
        if in_format_spec {
            // `{1:#x}` and `{1:'>5}` are not Python. `#` and quotes stay
            // literal. A nested `{...}` is an expression. `}` closes this field.
            if c == '{' {
                i = skip_fstring_expr(chars, i + 1, depth + 1)?;
                continue;
            }
            if c == '}' {
                return Some(i + 1);
            }
            i += 1;
            continue;
        }
        if c == '#' {
            i = skip_hash_comment(chars, i, chars.len());
            continue;
        }
        if c == '"' || c == '\'' {
            i = skip_py_string(chars, i, is_fstring_prefix(chars, i), depth)?;
            continue;
        }
        match c {
            '(' => parens += 1,
            ')' => parens = parens.saturating_sub(1),
            '[' => brackets += 1,
            ']' => brackets = brackets.saturating_sub(1),
            ':' if braces == 1 && parens == 0 && brackets == 0 => {
                // `{1:=#x}` is a format spec: `=` is a legal fill. An
                // unparenthesized walrus is a SyntaxError, so `:=` here is
                // not an expression operator. `(x := 1)` keeps `parens >= 1`.
                in_format_spec = true;
            }
            '{' => braces += 1,
            '}' => {
                braces -= 1;
                if braces == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// `end` is one past a quote. True when a forward scan from `floor` shows
/// that quote closes a string literal, rather than opening one or sitting
/// in a comment.
fn string_literal_ends_at(chars: &[char], floor: usize, end: usize) -> bool {
    if end <= floor || end > chars.len() {
        return false;
    }
    let mut i = floor;
    while i < end {
        let c = chars[i];
        if c == '#' {
            i = skip_hash_comment(chars, i, end);
            continue;
        }
        if c == '"' || c == '\'' {
            let Some(after) = skip_py_string(chars, i, is_fstring_prefix(chars, i), 0) else {
                return false;
            };
            if after == end {
                return true;
            }
            if after > end {
                return false;
            }
            i = after;
            continue;
        }
        i += 1;
    }
    false
}

fn python_code_writes(code: &str) -> bool {
    if PYTHON_WRITE_CALLS.iter().any(|c| code.contains(c)) || python_open_writes(code) {
        return true;
    }
    if path_replace_writes(code) {
        return true;
    }
    // `f = open(path, mode_var); f.write(...)` writes through a file object;
    // `sys.stdout.write(...)` / `sys.stderr.write(...)` without `open(` does not.
    if code.contains(".write(") && code.contains("open(") {
        return true;
    }
    false
}

/// The paths an inline program spells when it may write files, respecting
/// language-specific write semantics so read-only Python data is not flagged.
pub(crate) fn inline_written_paths_for(head: &str, code: &str) -> Vec<String> {
    let stem = base_of(head).trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let writes = if matches!(stem, "python" | "pypy") {
        python_code_writes(code)
    } else {
        INLINE_WRITE_CALLS.iter().any(|c| code.contains(c))
    };
    if !writes {
        return Vec::new();
    }
    extract_written_literals(code)
}

/// The paths an inline program spells when it may write files: each
/// quoted string that, past a perl open mode such as `>` or `+<`, starts
/// at `/` or `~` or climbs with `..`. A path the program builds is not
/// placed, as for a shell write.
pub(crate) fn inline_written_paths(code: &str) -> Vec<String> {
    if !INLINE_WRITE_CALLS.iter().any(|c| code.contains(c)) {
        return Vec::new();
    }
    extract_written_literals(code)
}

fn extract_written_literals(code: &str) -> Vec<String> {
    program_literals(code)
        .into_iter()
        .map(|s| {
            s.trim_start_matches(['+', '<', '>', '|'])
                .trim()
                .to_string()
        })
        .filter(|s| {
            ((s.starts_with('/') || s.starts_with('~')) && s.chars().any(char::is_alphanumeric))
                || s.split('/').any(|p| p == "..")
        })
        .collect()
}

/// The string literals an inline program spells: each quoted string, and
/// the body of a perl `q`, `qq` or `qw` or a ruby `%q`, `%Q`, `%w` or
/// `%W`, with any delimiter. A paired delimiter such as `{}` nests. A
/// `qw` or `%w` list gives each of its words.
fn program_literals(code: &str) -> Vec<String> {
    let mut out = quoted_strings(code);
    let chars: Vec<char> = code.chars().collect();
    let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '@' | '%' | '&');
    let mut i = 0;
    while i < chars.len() {
        if i > 0 && word(chars[i - 1]) {
            i += 1;
            continue;
        }
        let rest: String = chars[i..chars.len().min(i + 2)].iter().collect();
        let (len, words, spaced) = if rest == "qq" {
            (2, false, true)
        } else if rest == "qw" {
            (2, true, true)
        } else if rest.starts_with('q') {
            (1, false, true)
        } else if matches!(rest.as_str(), "%q" | "%Q") {
            (2, false, false)
        } else if matches!(rest.as_str(), "%w" | "%W") {
            (2, true, false)
        } else {
            i += 1;
            continue;
        };
        let mut j = i + len;
        while spaced && chars.get(j).is_some_and(|c| *c == ' ') {
            j += 1;
        }
        let Some(&open) = chars.get(j) else {
            break;
        };
        if open.is_alphanumeric() || open.is_whitespace() || "_,;=)]}>".contains(open) {
            i += 1;
            continue;
        }
        let close = match open {
            '(' => ')',
            '[' => ']',
            '{' => '}',
            '<' => '>',
            c => c,
        };
        let mut depth = 0;
        let mut body = String::new();
        let mut k = j + 1;
        while k < chars.len() {
            let c = chars[k];
            if c == '\\' && k + 1 < chars.len() {
                body.push(chars[k + 1]);
                k += 2;
                continue;
            }
            if c == close && depth == 0 {
                break;
            }
            if open != close && c == open {
                depth += 1;
            } else if open != close && c == close {
                depth -= 1;
            }
            body.push(c);
            k += 1;
        }
        if words {
            out.extend(body.split_whitespace().map(str::to_string));
        } else {
            out.push(body);
        }
        i = k + 1;
    }
    out
}

/// The literal files an awk program prints into: `print > "f"` and
/// `printf ... >> "f"`. A `>` before a string is read as one even where
/// it compares, so a program never hides a write as a comparison.
fn awk_printed_files(args: &[&str]) -> Vec<String> {
    let program = args
        .iter()
        .position(|a| matches!(*a, "-e" | "--source"))
        .and_then(|i| args.get(i + 1))
        .or_else(|| args.iter().find(|a| !a.starts_with('-')));
    let Some(program) = program else {
        return Vec::new();
    };
    let program = unquote(program);
    let mut out = Vec::new();
    let mut rest = program;
    while let Some(i) = rest.find('>') {
        let after = rest[i + 1..].trim_start_matches('>').trim_start();
        rest = &rest[i + 1..];
        if let Some(body) = after.strip_prefix('"') {
            if let Some(end) = body.find('"') {
                out.push(body[..end].to_string());
            }
        }
    }
    out
}

/// The first content write of `cmd` that goes out of `work`, with what
/// writes it and the path it writes. A target the line does not spell out,
/// or a relative one where the directory is not known, is not placed.
pub(crate) fn outside_content_write(
    cmd: &[&str],
    look: &GuardLook<'_>,
    links: &[(String, String)],
    work: &std::path::Path,
) -> Option<(String, String)> {
    content_writes(cmd).into_iter().find_map(|(by, word)| {
        let expanded = expand_guard(&word, look.names, look.home, look.cfg, look.data);
        if expanded.starts_with('~') {
            return Some((by.to_string(), expanded));
        }
        let at = landed(&expanded, look.cwd)?;
        // The link `ln` makes is the write, not the file it points at.
        let abs = if by == "ln" {
            at
        } else {
            follow_links(&at, links)
        };
        disk::writes_outside(std::path::Path::new(&abs), Some(work)).then(|| (by.to_string(), abs))
    })
}

/// The file a stdout redirection writes: `> i.sh`, `>i.sh`, `>>i.sh`,
/// `2> i.sh`, `>|i.sh`, and `>&i.sh`, which writes stdout and stderr
/// there. `>&1`, `2>&1` and `>&-` duplicate or close a descriptor.
pub(crate) fn output_target<'a>(word: &'a str, next: Option<&'a str>) -> Option<(&'a str, bool)> {
    let fd = |t: &str| t == "-" || (!t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()));
    let rest = word.trim_start_matches(|c: char| c.is_ascii_digit());
    let rest = rest.strip_prefix("&>").or_else(|| rest.strip_prefix('>'))?;
    if let Some(dup) = rest.strip_prefix('&') {
        if dup.is_empty() {
            let target = next.filter(|t| !fd(t) && !matches!(*t, "|" | ">" | ">>"))?;
            return Some((target, true));
        }
        return (!fd(dup)).then_some((dup, false));
    }
    let rest = rest.trim_start_matches(['>', '|']);
    if rest.is_empty() {
        let target = next.filter(|t| !t.starts_with('&') && !matches!(*t, "|" | ">" | ">>"))?;
        return Some((target, true));
    }
    Some((rest, false))
}

/// Files a command's stdout redirections name, by last path part.
pub(crate) fn redirection_files(argv: &[String]) -> Vec<String> {
    redirection_targets(argv)
        .into_iter()
        .filter_map(saved_name)
        .collect()
}

/// The words a command's output redirections name as the file.
fn redirection_targets(argv: &[String]) -> Vec<&str> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < argv.len() {
        let next = argv.get(i + 1).map(String::as_str);
        if let Some((target, ate)) = output_target(&argv[i], next) {
            if saved_name(target).is_some() {
                out.push(target);
            }
            if ate {
                i += 1;
            }
        }
        i += 1;
    }
    out
}

/// Files `tee` writes, by last path part. Flags are not files.
pub(crate) fn tee_files(cmd: &[String]) -> Vec<String> {
    tee_paths(cmd).into_iter().filter_map(saved_name).collect()
}

/// The words that name the files `tee` writes.
fn tee_paths(cmd: &[String]) -> Vec<&str> {
    let Some(at) = command_at(cmd) else {
        return Vec::new();
    };
    if base_of(&cmd[at]) != "tee" {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut args = cmd[at + 1..].iter().map(String::as_str);
    while let Some(a) = args.next() {
        if a == "--" {
            out.extend(args.filter(|a| saved_name(a).is_some()));
            break;
        }
        if !a.starts_with('-') && saved_name(a).is_some() {
            out.push(a);
        }
    }
    out
}

/// Commands known to change no file but by a redirection the line
/// shows, or only by removing one or changing its mode, which leaves
/// no script with new text.
pub(crate) fn perl_in_place(args: &[&str]) -> bool {
    args.iter()
        .take_while(|a| **a != "--")
        .filter_map(|a| a.strip_prefix('-').filter(|f| !f.starts_with('-')))
        .any(|f| perl_cluster(f).0)
}

/// Whether a `perl` switch cluster edits in place, and whether the word
/// after it is the program `-e` or `-E` takes. A switch with a value
/// (`-i.bak`, `-Mstrict`, `-I lib`) ends the cluster.
fn perl_cluster(cluster: &str) -> (bool, bool) {
    for (k, c) in cluster.char_indices() {
        match c {
            'i' => return (true, false),
            'e' | 'E' => return (false, k + 1 == cluster.len()),
            'I' | 'M' | 'm' | 'x' | 'C' | 'd' | 'D' | '0' | 'l' => return (false, false),
            _ => {}
        }
    }
    (false, false)
}

/// The operands of a `perl`, past the program `-e` or `-E` takes, alone
/// or at the end of a cluster (`-pe`). With no `-e` the first is the
/// program file, which is kept: a path no script is run from.
pub(crate) fn perl_files(args: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut words = args.iter().copied();
    let mut end = false;
    while let Some(a) = words.next() {
        if end || !a.starts_with('-') || a == "-" {
            out.push(a.to_string());
        } else if a == "--" {
            end = true;
        } else if perl_cluster(&a[1..]).1 {
            words.next();
        }
    }
    out
}

/// The paths a `cp`, `mv`, `ln` or `install` writes. Into a directory
/// (`-t`, a trailing `/`, several sources, or one `is_dir` names) each
/// source lands as `dir/name`, unless the copy is recursive and may
/// fill the directory. An `ln` with one operand makes a link of that
/// name where it runs.
pub(crate) fn copy_target(args: &[&str], ln: bool, is_dir: &dyn Fn(&str) -> bool) -> Vec<String> {
    let mut ops = Vec::new();
    let mut target = None;
    let mut no_target = false;
    let mut recursive = false;
    let mut words = args.iter().copied();
    let mut end = false;
    while let Some(a) = words.next() {
        if end || !a.starts_with('-') || a == "-" {
            ops.push(a);
            continue;
        }
        if a == "--" {
            end = true;
        } else if let Some(t) = a.strip_prefix("--target-directory") {
            target = t.strip_prefix('=').or_else(|| words.next());
        } else if matches!(a, "--suffix" | "--mode" | "--owner" | "--group") {
            words.next();
        } else if a == "--no-target-directory" {
            no_target = true;
        } else if matches!(a, "--recursive" | "--archive") {
            recursive = true;
        } else if let Some(f) = a.strip_prefix('-').filter(|f| !f.starts_with('-')) {
            for (k, c) in f.char_indices() {
                no_target |= c == 'T';
                recursive |= matches!(c, 'r' | 'R' | 'a');
                if matches!(c, 't' | 'S' | 'm' | 'o' | 'g') {
                    let v = &f[k + 1..];
                    let v = if v.is_empty() { words.next() } else { Some(v) };
                    if c == 't' {
                        target = v;
                    }
                    break;
                }
            }
        }
    }
    let name = |src: &str| base_of(src.trim_end_matches('/')).to_string();
    let (dir, sources) = match (target, ops.as_slice()) {
        (Some(t), _) => (t, &ops[..]),
        (None, [one]) if ln => return vec![name(one)],
        (None, [srcs @ .., last]) if !srcs.is_empty() => {
            let into = !no_target && (srcs.len() > 1 || last.ends_with('/') || is_dir(last));
            if !into {
                return vec![(*last).to_string()];
            }
            (*last, srcs)
        }
        _ => return Vec::new(),
    };
    if recursive {
        return vec![dir.to_string()];
    }
    let dir = dir.trim_end_matches('/');
    sources
        .iter()
        .map(|s| format!("{dir}/{}", name(s)))
        .collect()
}

/// Whether a `sed` with `args` edits its files in place.
pub(crate) fn sed_in_place(args: &[&str]) -> bool {
    args.iter().any(|a| {
        a.starts_with("--in-place")
            || a.strip_prefix('-')
                .filter(|f| !f.starts_with('-'))
                .is_some_and(|f| f.split(['e', 'f', 'l']).next().unwrap_or("").contains('i'))
    })
}

/// The operands of a `sed`, past the script and option values. With no
/// `-e` or `-f` the first is the script, which is kept: a path it might
/// name is still no file the line runs.
pub(crate) fn sed_files(args: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut words = args.iter().copied();
    while let Some(a) = words.next() {
        if matches!(a, "--expression" | "--file" | "--line-length") {
            words.next();
        } else if let Some(f) = a
            .strip_prefix('-')
            .filter(|f| !f.starts_with('-') && !f.is_empty())
        {
            if f.find(['e', 'f', 'l']).is_some_and(|k| k + 1 == f.len()) {
                words.next();
            }
        } else if !a.starts_with("--") {
            out.push(a.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{patch_paths, python_code_writes};

    #[test]
    fn patch_check_flags_write_no_paths() {
        assert!(patch_paths(&["-C"]).is_empty());
        assert!(patch_paths(&["--check"]).is_empty());
        assert!(patch_paths(&["--dry-run"]).is_empty());
        assert!(patch_paths(&["-C", "orig.c", "fix.diff"]).is_empty());
        assert!(patch_paths(&["--check", "-p1", "orig.c"]).is_empty());
        assert!(patch_paths(&["--dry-run", "-p1", "-d", "/tmp/work"]).is_empty());
        assert_eq!(
            patch_paths(&["orig.c", "fix.diff"]),
            vec!["orig.c".to_string()]
        );
        assert_eq!(patch_paths(&["-p1", "orig.c"]), vec!["orig.c".to_string()]);
    }

    #[test]
    fn path_replace_writes_a_file_and_string_replace_does_not() {
        assert!(!python_code_writes(
            r#"Path("README.md").read_text().replace("a", "b")"#
        ));
        assert!(!python_code_writes(
            r#"(Path("a").read_text()).replace("a", "b")"#
        ));
        assert!(!python_code_writes(
            r#"Path("a").read_text(encoding="utf-8").replace("a", "b")"#
        ));
        assert!(!python_code_writes(
            r#"Path("a").read_bytes().replace(b"a", b"b")"#
        ));
        assert!(!python_code_writes(r#"Path("a").name.replace("a", "b")"#));
        assert!(!python_code_writes(r#"Path("a").stem.replace("a", "b")"#));
        assert!(!python_code_writes(r#"Path("a").suffix.replace("a", "b")"#));
        assert!(!python_code_writes(
            r#"Path("a").as_posix().replace("a", "b")"#
        ));
        assert!(!python_code_writes(r#"str(Path("a")).replace("a", "b")"#));
        assert!(!python_code_writes(
            r#"Path("a").name.upper().replace("a", "b")"#
        ));
        assert!(python_code_writes(r#"Path("a").replace("b")"#));
        assert!(python_code_writes(r#"(Path("a")).replace("b")"#));
        assert!(python_code_writes(r#"Path('a').replace('b')"#));
        assert!(python_code_writes("p = Path(a); p.replace(b)"));
        assert!(python_code_writes("p = Path(a)\np.replace(b)"));
        assert!(python_code_writes("os.replace(a, b)"));
        assert!(python_code_writes(
            r#"Path("a").joinpath("c").replace("b")"#
        ));
        assert!(python_code_writes(
            r#"Path("README.md").read_text().replace("a", "b"); Path("a").replace("b")"#
        ));
        assert!(!python_code_writes(
            r#"Path("README.md").read_text().replace("a", "b").replace("c", "d")"#
        ));
        // Statement boundary: prior statement ending in a string producer must
        // not mask a subsequent `Path(...).replace(...)` write.
        assert!(python_code_writes(
            "s = Path(\"/tmp/a\").read_text()\nPath(\"/etc/hosts\").replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "s = \"hello\".strip()\nPath(\"/etc/hosts\").replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "x = str(1)\nPath(\"/etc/hosts\").replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "x = Path(\"/tmp/a\").name\nPath(\"/etc/hosts\").replace(\"/tmp/b\")"
        ));
        // Non-string method chained after a string producer must stop the walk.
        assert!(python_code_writes(
            r#"Path("a").read_text().as_path().replace("/tmp/b")"#
        ));
        assert!(python_code_writes(
            r#"obj.str(Path("/etc/hosts")).replace("/tmp/b")"#
        ));
        // Callable invocation and compound grouping expressions must not unwrap.
        assert!(python_code_writes(
            r#"get_path()(Path("a").read_text()).replace("/tmp/b")"#
        ));
        assert!(python_code_writes(
            r#"funcs[0](Path("a").read_text()).replace("/tmp/b")"#
        ));
        assert!(python_code_writes(
            r#"(Path("/etc/hosts") if True else Path("a").read_text()).replace("/tmp/b")"#
        ));
        assert!(python_code_writes(
            r#"(Path("/etc/hosts") or str("x")).replace("/tmp/b")"#
        ));
        // Comments, triple-quoted strings, and nested f-strings must not spoof
        // paren matching onto an earlier `str(`.
        assert!(python_code_writes(
            "# str( \"\nPath( # \"\n \"/etc/hosts\").replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "\"\"\" str( \" \"\"\"\nPath(\"/etc/hosts\").replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "''' str( ' '''\nPath(\"/etc/hosts\").replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "x = f\"{f\"str(\"}\"\nPath(\"/etc/hosts\").replace(\"/tmp/b\")"
        ));
        assert!(!python_code_writes(
            "msg = f\"ok {p}\"\ns = Path(\"a\").read_text().replace(\"x\", \"y\")"
        ));
        // Malformed inputs fail closed without panicking.
        assert!(python_code_writes("Path(\"a\").replace(\"b\") # ("));
        assert!(python_code_writes("str((Path(\"a\").replace(\"b\")"));
        assert!(python_code_writes("(((Path(\"a\").replace(\"b\")"));
    }

    #[test]
    fn path_replace_rejects_statement_and_fstring_spoofs() {
        assert!(python_code_writes(
            "x: str\n(Path(\"/home/u/.cursor/hooks.json\")).replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "name = Path(\"/home/u/.cursor/hooks.json\")\nx = 1.\nname.replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "name = Path(\"/home/u/.cursor/hooks.json\")\n...\nname.replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "p = Path(\"/home/u/.cursor/hooks.json\")\n1.name.replace(\"/tmp/b\")"
        ));
        assert!(!python_code_writes(
            "from pathlib import Path\n(Path(\"/home/u/.gitconfig\").read_text()).replace(\"a\", \"b\")"
        ));
        assert!(python_code_writes(
            "d = {\n    f\"\"\"{1:#x}\"\"\": 1,\n}\n\"\"\"\n} str(\n\"\"\"\nPath( # \"\"\"\n\"/home/u/.cursor/hooks.json\").replace(\"/tmp/b\")"
        ));
        assert!(!python_code_writes(
            "s = f\"{0x10:#x}\"\nprint(Path(\"/home/u/.gitconfig\").read_text().replace(\"a\", \"b\"))"
        ));
        assert!(!python_code_writes(
            "s = rf\"\\{1}\"\nprint(Path(\"/home/u/.gitconfig\").read_text().replace(\"a\", \"b\"))"
        ));
        assert!(!python_code_writes(
            "s = f\"{1:'>5}\"\nprint(Path(\"/home/u/.gitconfig\").read_text().replace(\"a\", \"b\"))"
        ));
        assert!(!python_code_writes(
            "from pathlib import Path\n\"hello\".replace(\"h\", \"j\")"
        ));
        assert!(!python_code_writes(
            r#"Path("a").open().read().replace("a", "b")"#
        ));
        assert!(!python_code_writes(
            r#"Path("a").open().readline().replace("a", "b")"#
        ));
        assert!(python_code_writes(r#"Path("a").replace("b")"#));
        let core = "Path(\"a\").read_text()";
        let shallow = format!(
            "{}{core}{}.replace(\"a\", \"b\")",
            "(".repeat(8),
            ")".repeat(8)
        );
        assert!(!python_code_writes(&shallow));
        let deep = format!(
            "{}{core}{}.replace(\"a\", \"b\")",
            "(".repeat(70),
            ")".repeat(70)
        );
        assert!(python_code_writes(&deep));
    }

    #[test]
    fn comment_between_path_and_replace_still_writes() {
        assert!(python_code_writes(
            "print(Path(\"/home/u/.cursor/hooks.json\") # .name\n.replace(\"/tmp/b\"))"
        ));
        assert!(python_code_writes(
            "(Path(\"/home/u/.cursor/hooks.json\") # .name\n).replace(\"/tmp/b\")"
        ));
        assert!(!python_code_writes(
            "Path(\"a\").read_text() # comment\nPath(\"a\").read_text().replace(\"x\", \"y\")"
        ));
        assert!(!python_code_writes(
            "Path(\"a\").read_text() # comment\n.replace(\"x\", \"y\")"
        ));
    }

    #[test]
    fn format_spec_equals_fill_cannot_swallow_a_path_replace() {
        assert!(python_code_writes(
            "d = {1: f\"\"\"{1:=#x}\"\"\"\n}\n\"\"\"\nstr(\n\"\"\"\nPath( # \"\"\"\n\"/home/u/.cursor/hooks.json\").replace(\"/tmp/b\")"
        ));
        assert!(!python_code_writes(
            "s = f\"{(x := 1):#x}\"\nPath(\"a\").read_text().replace(\"a\", \"b\")"
        ));
        assert!(!python_code_writes(
            "s = f\"{1:=#10x}\"\nPath(\"a\").read_text().replace(\"a\", \"b\")"
        ));
    }

    #[test]
    fn non_ascii_name_cannot_truncate_to_str() {
        assert!(python_code_writes(
            "éstr = Path\néstr(\"/home/u/.cursor/hooks.json\").replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "e\u{0301}str = Path\ne\u{0301}str(\"/home/u/.cursor/hooks.json\").replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "def é(x): return Path(\"/home/u/.cursor/hooks.json\")\né(Path(\"/tmp/x\").read_text()).replace(\"/tmp/b\")"
        ));
    }

    #[test]
    fn template_string_cannot_swallow_a_path_replace() {
        assert!(python_code_writes(
            "x = t\"\"\"{\n    # \"\"\"\n    \"x\"\n}\"\"\"\n\"\"\"\nstr(\n\"\"\"\nPath( # \"\"\"\n\"/home/u/.cursor/hooks.json\").replace(\"/tmp/b\")"
        ));
        assert!(!python_code_writes(
            "t\"{1:#x}\"\nPath(\"a\").read_text().replace(\"a\", \"b\")"
        ));
        assert!(!python_code_writes(
            "\u{a0}t\"{1:#x}\"\nPath(\"a\").read_text().replace(\"a\", \"b\")"
        ));
    }

    #[test]
    fn implicit_line_join_and_continuation_call_cannot_masquerade_as_grouping_parens() {
        // Inside brackets a newline is an implicit join, so the `(` is a call.
        assert!(python_code_writes(
            "from pathlib import Path\nprint(f\n(str(1)).replace(\"/tmp/b\"))"
        ));
        assert!(python_code_writes(
            "print(f # c\n(Path(\"a\").read_text()).replace(\"/tmp/b\"))"
        ));
        assert!(python_code_writes(
            "from pathlib import Path\nprint(funcs[0]\n(str(1)).replace(\"/tmp/b\"))"
        ));
        assert!(python_code_writes(
            "from pathlib import Path\n((f)\n(str(1))).replace(\"/tmp/b\")"
        ));
        // Bare CR is a universal newline, same as LF.
        assert!(python_code_writes(
            "from pathlib import Path\nprint(f\r(str(1)).replace(\"/tmp/b\"))"
        ));
        // Explicit continuations, including CR and CRLF, and a form feed.
        assert!(python_code_writes(
            "from pathlib import Path\nf \\\n(str(1)).replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "from pathlib import Path\nf \\\r\n(str(1)).replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "from pathlib import Path\nf \\\r(str(1)).replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "from pathlib import Path\nf\x0c(str(1)).replace(\"/tmp/b\")"
        ));
        // Top-level grouping after a real statement boundary stays a string.
        assert!(!python_code_writes(
            "from pathlib import Path\n(Path(\"a\").read_text()).replace(\"x\", \"y\")"
        ));
    }

    #[test]
    fn dotted_str_across_continuation_newline_comment_or_formfeed_still_writes() {
        assert!(python_code_writes(
            "O.str = Path\nO.\\\nstr(\"/home/u/.cursor/hooks.json\").replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "O.str = Path\nprint(O.\nstr(\"/home/u/.cursor/hooks.json\").replace(\"/tmp/b\"))"
        ));
        assert!(python_code_writes(
            "O.str = Path\nprint(O. # c\nstr(\"/home/u/.cursor/hooks.json\").replace(\"/tmp/b\"))"
        ));
        assert!(python_code_writes(
            "O.str = Path\nO.\x0cstr(\"/home/u/.cursor/hooks.json\").replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "O.str = Path\nO.\\\r\nstr(\"/home/u/.cursor/hooks.json\").replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "O.str = Path\nprint(O.\rstr(\"/home/u/.cursor/hooks.json\").replace(\"/tmp/b\"))"
        ));
        // PEP 3131 receivers with an ASCII digit after a non-ASCII char still bind `.`.
        assert!(python_code_writes(
            "class é0:\n    str = Path\né0.str(\"/home/u/.cursor/hooks.json\").replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "class e\u{0301}0:\n    str = Path\ne\u{0301}0.str(\"/home/u/.cursor/hooks.json\").replace(\"/tmp/b\")"
        ));
    }

    #[test]
    fn cr_comment_cannot_mask_path_replace_or_desync_fstring() {
        assert!(python_code_writes(
            "str(1)\n# x\rPath(\"/home/u/.cursor/hooks.json\").replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "\"a\"\n#\rPath(\"/home/u/.cursor/hooks.json\").replace(\"/tmp/b\")"
        ));
        assert!(python_code_writes(
            "x = f\"\"\"{1 # c\r}\"\"\"; y = '''\n}\"\"\"str(\"\"\" #'''\nPath( # \"\"\"\n\"/home/u/.cursor/hooks.json\").replace(\"/tmp/b\")"
        ));
        // CRLF explicit line continuation inside a single-quoted string stays valid.
        assert!(!python_code_writes(
            "s = \"a\\\r\nb\"\r\nPath(\"a\").read_text().replace(\"x\", \"y\")"
        ));
    }
}
