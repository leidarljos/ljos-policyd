//! Python on the line: the commands its program runs, and the text it only
//! holds.

use std::borrow::Cow;

use super::{
    command_rereads, is_fstring_prefix, is_py_ident_char, line_runs_text, skip_py_string,
    subprocess_cwd, with_cwd, Program,
};

/// Modules that start no process, run no text and open no connection, but
/// for the names [`runs_text`] lists.
const TEXT_MODULES: &[&str] = &[
    "__future__",
    "ast",
    "base64",
    "bisect",
    "collections",
    "configparser",
    "copy",
    "csv",
    "dataclasses",
    "datetime",
    "decimal",
    "difflib",
    "enum",
    "fnmatch",
    "functools",
    "glob",
    "hashlib",
    "html",
    "io",
    "itertools",
    "json",
    "math",
    "os",
    "pathlib",
    "pprint",
    "random",
    "re",
    "shutil",
    "statistics",
    "string",
    "sys",
    "tempfile",
    "textwrap",
    "time",
    "tokenize",
    "tomllib",
    "typing",
    "unicodedata",
];

/// How many characters of a call are read in search of its end.
const CALL_CAP: usize = 4_000;

/// What a program hands to the system.
pub(crate) enum Handed {
    /// A line that a shell splits, or that may reach one.
    Line(String),
    /// The words of a command, as the program passes them.
    Words(Vec<String>),
}

pub(crate) fn is_python(name: &str) -> bool {
    name.starts_with("python") || name.starts_with("pypy")
}

/// The strings [`blanked`] takes out of a program, besides its comments.
#[derive(Clone, Copy, PartialEq)]
enum Strings {
    None,
    /// All but the f-strings, whose fields run.
    Plain,
    All,
}

/// `code` with each comment and the inside of each of `strings` blanked.
/// Every other byte keeps its offset. `None` when a string does not close.
fn blanked(code: &str, strings: Strings) -> Option<String> {
    let chars: Vec<char> = code.chars().collect();
    let blank = |out: &mut String, text: &[char]| {
        for c in text {
            out.extend(std::iter::repeat_n(' ', c.len_utf8()));
        }
    };
    let mut out = String::with_capacity(code.len());
    let mut i = 0;
    while i < chars.len() {
        let from = i;
        match chars[i] {
            '#' => {
                while i < chars.len() && !matches!(chars[i], '\n' | '\r') {
                    i += 1;
                }
                blank(&mut out, &chars[from..i]);
            }
            // A line that goes on after a backslash is one statement.
            '\\' if matches!(chars.get(i + 1), Some('\n' | '\r')) => {
                i += 2;
                if chars[i - 1] == '\r' && chars.get(i) == Some(&'\n') {
                    i += 1;
                }
                blank(&mut out, &chars[from..i]);
            }
            quote @ ('"' | '\'') => {
                let fields = is_fstring_prefix(&chars, i);
                i = skip_py_string(&chars, i, fields, 0)?;
                if strings == Strings::All || (strings == Strings::Plain && !fields) {
                    out.push(quote);
                    blank(&mut out, &chars[from + 1..i - 1]);
                    out.push(quote);
                } else {
                    out.extend(&chars[from..i]);
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Some(out)
}

/// Each name in `view`, with its byte offset.
fn names(view: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(from) = view[at..].find(is_py_ident_char) {
        let start = at + from;
        let name = first_name(&view[start..]);
        at = start + name.len();
        out.push((start, name));
    }
    out
}

/// The name `s` starts with.
fn first_name(s: &str) -> &str {
    let end = s.find(|c: char| !is_py_ident_char(c)).unwrap_or(s.len());
    &s[..end]
}

/// What the name at `at` is an attribute of: the name in front of its dot,
/// or nothing when that is a call or a subscript. `None` with no dot.
fn receiver(view: &str, at: usize) -> Option<&str> {
    let before = view[..at].trim_end().strip_suffix('.')?.trim_end();
    let end = before.trim_end_matches(is_py_ident_char).len();
    Some(&before[end..])
}

/// Whether `name` starts a process, runs text as code, or looks one of
/// those up by a name that is text.
fn runs_text(name: &str) -> bool {
    const NAMES: &[&str] = &[
        "Popen",
        "breakpoint",
        "call",
        "check_call",
        "check_output",
        "eval",
        "get_type_hints",
        "getattr",
        "getoutput",
        "getstatusoutput",
        "globals",
        "locals",
        "popen",
        "run",
        "startfile",
        "system",
        "vars",
    ];
    // `execvp`, `spawnl`, `posix_spawn`, `forkpty`, `create_subprocess_exec`.
    const STEMS: &[&str] = &["create_subprocess", "exec", "fork", "posix_spawn", "spawn"];
    const PLAIN: &[&str] = &["__doc__", "__file__", "__future__", "__init__", "__name__"];
    NAMES.contains(&name)
        || STEMS.iter().any(|stem| name.starts_with(stem))
        || (name.starts_with("__") && !PLAIN.contains(&name))
        // Python folds a full-width letter to the plain one.
        || name.chars().any(|c| !c.is_ascii() && c.is_alphanumeric())
}

/// Where the statement that has the name at `at` starts.
fn statement_at(view: &str, at: usize) -> usize {
    view[..at]
        .rfind(['\n', '\r', ';', ':'])
        .map_or(0, |i| i + 1)
}

/// Whether the `import` at `at` is of modules in [`TEXT_MODULES`] alone.
fn imports_text_modules(view: &str, at: usize) -> bool {
    let known = |module: &str| {
        let name = module.split_whitespace().next().unwrap_or("");
        TEXT_MODULES.contains(&name.split('.').next().unwrap_or(""))
    };
    let before = view[statement_at(view, at)..at].trim();
    if let Some(module) = before.strip_prefix("from") {
        return known(module);
    }
    let after = &view[at + "import".len()..];
    let end = after.find(['\n', '\r', ';']).unwrap_or(after.len());
    before.is_empty() && after[..end].split(',').all(known)
}

/// Whether a program can run nothing it says: it imports only
/// [`TEXT_MODULES`] and names nothing that runs text. What it prints or
/// writes may still run elsewhere. One the shell expands first may say
/// anything.
pub(crate) fn only_holds_text(program: &Program) -> bool {
    if !(program.python && program.shown) {
        return false;
    }
    blanked(&program.code, Strings::Plain).is_some_and(|view| {
        names(&view).iter().all(|&(at, name)| match name {
            "import" => imports_text_modules(&view, at),
            "compile" => receiver(&view, at) == Some("re"),
            _ => !runs_text(name),
        })
    })
}

/// Whether the text of a program is data: neither the program nor another
/// command of the line can run it.
pub(crate) fn text_is_data(program: &Program) -> bool {
    only_holds_text(program) && !line_runs_text()
}

/// The program as a search for a call reads it, each byte at its offset. A
/// Python comment never runs. A string counts unless [`text_is_data`] rules
/// it out.
pub(crate) fn call_text(program: &Program) -> Cow<'_, str> {
    let code = program.code.as_str();
    if !(program.python && program.shown) {
        return Cow::Borrowed(code);
    }
    let strings = if text_is_data(program) {
        Strings::Plain
    } else {
        Strings::None
    };
    blanked(code, strings).map_or(Cow::Borrowed(code), Cow::Owned)
}

/// Where the arguments start of a call whose name ends at `end`. `None` when
/// no call opens there.
fn args_at(text: &str, end: usize) -> Option<usize> {
    let args = text[end..].trim_start().strip_prefix('(')?;
    Some(text.len() - args.len())
}

/// Where the arguments of each call of a name that ends in `name` start.
pub(crate) fn call_args(text: &str, name: &str) -> Vec<usize> {
    text.match_indices(name)
        .filter_map(|(at, _)| args_at(text, at + name.len()))
        .collect()
}

/// Where each argument from `at` to the `)` that closes the call is, by the
/// [`call_shape`] of the program. `None` when no such `)` is near.
fn call_parts(shape: &str, at: usize) -> Option<Vec<(usize, usize)>> {
    let mut parts = Vec::new();
    let mut from = at;
    let mut depth = 0usize;
    for (i, c) in shape.get(at..)?.char_indices().take(CALL_CAP) {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' if depth == 0 => {
                parts.push((from, at + i));
                return Some(parts);
            }
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push((from, at + i));
                from = at + i + 1;
            }
            _ => {}
        }
    }
    None
}

/// The length of the blanks, line ends and comments `s` starts with.
fn past_blanks(s: &str) -> usize {
    let mut rest = s;
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '\\');
        let Some(comment) = rest.strip_prefix('#') else {
            return s.len() - rest.len();
        };
        rest = &comment[comment.find('\n').unwrap_or(comment.len())..];
    }
}

/// The text of the string literal `s` starts with, and its length. `None`
/// for an f-string with a field and for an escape by number or name.
fn one_string(s: &str) -> Option<(String, usize)> {
    let open = s.find(|c: char| !c.is_ascii_alphabetic())?;
    let prefix = s.get(..open)?.to_ascii_lowercase();
    if !matches!(
        prefix.as_str(),
        "" | "b" | "br" | "f" | "fr" | "r" | "rb" | "rf" | "u"
    ) || !s[open..].starts_with(['"', '\''])
    {
        return None;
    }
    let one = &s[open..=open];
    let three = one.repeat(3);
    let quote = if s[open..].starts_with(&three) {
        three.as_str()
    } else {
        one
    };
    let (raw, fields) = (prefix.contains('r'), prefix.contains('f'));
    let mut text = String::new();
    let mut rest = &s[open + quote.len()..];
    loop {
        if let Some(after) = rest.strip_prefix(quote) {
            return Some((text, s.len() - after.len()));
        }
        let mut chars = rest.chars();
        match chars.next()? {
            '\\' => match chars.next()? {
                c if raw => text.extend(['\\', c]),
                '\n' => {}
                'n' => text.push('\n'),
                'r' => text.push('\r'),
                't' => text.push('\t'),
                c @ ('\\' | '\'' | '"') => text.push(c),
                'x' | 'u' | 'U' | 'N' | '0'..='7' => return None,
                c => text.extend(['\\', c]),
            },
            '\n' if quote.len() == 1 => return None,
            '{' | '}' if fields => return None,
            c => text.push(c),
        }
        rest = chars.as_str();
    }
}

/// The text of the string `s` starts with, joined with the literals right
/// after it or past a `+`, and how long they are.
fn string_at(s: &str) -> Option<(String, usize)> {
    let (mut text, mut end) = one_string(s)?;
    loop {
        let mut next = end + past_blanks(&s[end..]);
        if s[next..].starts_with('+') {
            next += 1 + past_blanks(&s[next + 1..]);
        }
        let Some((more, len)) = one_string(&s[next..]) else {
            return Some((text, end));
        };
        text.push_str(&more);
        end = next + len;
    }
}

/// The words of the list or tuple `s` starts with, and how long it is.
/// `None` when one of them is no string written out.
fn string_list_at(s: &str) -> Option<(Vec<String>, usize)> {
    let close = match s.chars().next()? {
        '[' => ']',
        '(' => ')',
        _ => return None,
    };
    let mut words = Vec::new();
    let mut commas = 0;
    let mut at = 1;
    loop {
        at += past_blanks(&s[at..]);
        if s[at..].starts_with(close) {
            // `("x")` is the string itself.
            return (close == ']' || commas > 0).then_some((words, at + 1));
        }
        let (word, len) = string_at(&s[at..])?;
        words.push(word);
        at += len;
        at += past_blanks(&s[at..]);
        if s[at..].starts_with(',') {
            commas += 1;
            at += 1;
        } else if !s[at..].starts_with(close) {
            return None;
        }
    }
}

/// `code` with its strings and comments blanked, to read where a call ends
/// and what its arguments are.
pub(crate) fn call_shape(code: &str) -> Option<String> {
    blanked(code, Strings::All)
}

/// Whether the call whose arguments start at `start` hands the list that
/// ends at `end` on as the words of a command. A function of `subprocess`
/// does, with no more than keywords after the list, unless one of them asks
/// for a shell or names the program. Another function may join the words.
fn passes_words(shape: &str, start: usize, end: usize) -> bool {
    let call = shape[..start].trim_end_matches('(').trim_end();
    let name = call.trim_end_matches(is_py_ident_char).len();
    let keyword = |(i, &(from, to)): (usize, &(usize, usize))| {
        let arg = shape[from..to].trim();
        match arg.split_once('=') {
            _ if arg.is_empty() => true,
            Some((key, value)) if i > 0 => match key.trim_end() {
                "shell" => value.trim() == "False",
                "executable" => false,
                key => key.chars().all(is_py_ident_char),
            },
            _ => false,
        }
    };
    receiver(shape, name) == Some("subprocess")
        && call_parts(shape, end).is_some_and(|parts| parts.iter().enumerate().all(keyword))
}

/// What a call whose arguments start at `start` hands to the system, when
/// they are strings written out there. `None` when they are not. `shape` is
/// the program as [`call_shape`] gives it.
pub(crate) fn python_command(
    program: &Program,
    shape: Option<&str>,
    start: usize,
) -> Option<Vec<Handed>> {
    let code = program.code.as_str();
    let mut at = start + past_blanks(&code[start..]);
    let named = code[at..].strip_prefix("args").map(str::trim_start);
    if let Some(value) = named.and_then(|rest| rest.strip_prefix('=')) {
        at = code.len() - value.trim_start().len();
    }
    let args = &code[at..];
    let split = args.strip_prefix("shlex.split(").map(str::trim_start);
    if let Some((line, _)) = string_at(split.unwrap_or(args)) {
        return Some(vec![Handed::Line(line)]);
    }
    let (words, len) = string_list_at(args)?;
    if words.is_empty() {
        return Some(Vec::new());
    }
    let words = with_cwd(words, subprocess_cwd(code, start));
    let refs: Vec<&str> = words.iter().map(String::as_str).collect();
    let passed = program.shown && shape.is_some_and(|shape| passes_words(shape, start, at + len));
    let mut out = Vec::new();
    if !passed || command_rereads(&refs) {
        out.push(Handed::Line(words.join(" ")));
    }
    if passed {
        out.push(Handed::Words(words));
    }
    Some(out)
}
