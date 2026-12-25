//! Text on the line: a quoted `'> file'` is an argument, until a shell, a
//! host or a script it was written to reads it again.

use super::{
    base_of, commands, expand_aliases, git_configs, git_subcommand, heredoc_delims,
    inline_programs, inner_commands_expanded, interpreter_flag, is_assignment, is_python,
    keyword_at, only_holds_text, operands, quoted_operator, shell_script, stdin_interpreter,
    unwrap_wrappers, BRACE_OVER, CAP_LABEL, KEYWORDS, MAX_DEPTH, SHELLS, SOURCERS, STDIN_RUNNERS,
};

/// The line being checked, and the answers to what a rule has asked about
/// it. Outside a check there is no line.
#[derive(Default)]
struct Line {
    argv: Vec<String>,
    rereads: Option<bool>,
    runs_text: Option<bool>,
}

/// A question about each command of the line.
#[derive(Clone, Copy)]
enum Ask {
    /// [`command_rereads`].
    Rereads,
    /// [`command_runs_text`].
    RunsText,
}

impl Ask {
    fn holds(self, cmd: &[&str]) -> bool {
        match self {
            Self::Rereads => command_rereads(cmd),
            Self::RunsText => command_runs_text(cmd),
        }
    }

    fn answer(self, line: &mut Line) -> &mut Option<bool> {
        match self {
            Self::Rereads => &mut line.rereads,
            Self::RunsText => &mut line.runs_text,
        }
    }
}

thread_local! {
    static LINE: std::cell::RefCell<Line> = std::cell::RefCell::default();
    /// The here-documents of the line that only text reads, each as the
    /// words the splitter made of it, up to and with its delimiter.
    static TEXTS: std::cell::RefCell<std::collections::HashSet<Vec<String>>> =
        std::cell::RefCell::default();
}

pub(crate) fn remember_line(argv: &[String]) {
    LINE.with(|s| {
        *s.borrow_mut() = Line {
            argv: argv.to_vec(),
            ..Line::default()
        };
    });
    TEXTS.with(|s| s.borrow_mut().clear());
}

/// Whether `w` is a word of the argv being checked, which its program gets
/// as it is.
pub(crate) fn line_passes(w: &str) -> bool {
    LINE.with(|s| s.borrow().argv.iter().any(|a| a == w))
}

/// Record the words of a here-document that only text reads.
pub(crate) fn remember_text(words: &[String], delim: &str) {
    let mut words = words.to_vec();
    words.push(delim.to_string());
    TEXTS.with(|s| s.borrow_mut().insert(words));
}

pub(crate) fn forget_line() {
    remember_line(&[]);
}

/// Whether the redirection `w` begins with is text: it stood in quotes in
/// every place of the line, and no command of the line may read it again.
pub(crate) fn text_operator(w: &str) -> bool {
    quoted_operator(w) && !line_rereads()
}

/// Programs, besides the shells and the runners in [`STDIN_RUNNERS`], that
/// hand their arguments, a file or their input to a shell: this one, one
/// on another host, or one in another window. `make` runs the lines of a
/// makefile it reads on stdin.
const REREADERS: &[&str] = &[
    "eval",
    "source",
    "at",
    "batch",
    "crontab",
    "csh",
    "tcsh",
    "yash",
    "pwsh",
    "watch",
    "parallel",
    "make",
    "gmake",
    "just",
    "expect",
    "script",
    "su",
    "runuser",
    "sg",
    "unshare",
    "machinectl",
    "autossh",
    "rsh",
    "pdsh",
    "clush",
    "pssh",
    "adb",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "telnet",
    "tmux",
    "screen",
];

/// Programs that run neither the text they are given nor a file of the
/// tree. `git`, `cargo`, `rg` and `sed` do some of their work without either.
const TEXT_PROGRAMS: &[&str] = &[
    ":",
    "[",
    "[[",
    "basename",
    "cat",
    "cd",
    "chmod",
    "cmp",
    "comm",
    "cp",
    "cut",
    "date",
    "df",
    "diff",
    "dirname",
    "du",
    "echo",
    "egrep",
    "exit",
    "export",
    "false",
    "fgrep",
    "file",
    "grep",
    "head",
    "jq",
    "ln",
    "local",
    "ls",
    "md5sum",
    "mkdir",
    "mv",
    "nl",
    "popd",
    "printf",
    "pushd",
    "pwd",
    "read",
    "readonly",
    "realpath",
    "return",
    "rm",
    "rmdir",
    "ruff",
    "rustfmt",
    "set",
    "sha256sum",
    "sleep",
    "sort",
    "stat",
    "tac",
    "tail",
    "tee",
    "test",
    "touch",
    "tr",
    "tree",
    "true",
    "uniq",
    "unset",
    "wc",
];

/// The subcommands of `git` that only read or change files and the index.
/// `git commit` runs the hooks the repository has, which the line does not
/// write.
const GIT_TEXT: &[&str] = &[
    "add",
    "apply",
    "branch",
    "commit",
    "diff",
    "log",
    "ls-files",
    "mv",
    "restore",
    "rev-parse",
    "rm",
    "show",
    "status",
];

/// Whether a command of the line may read text of the line as commands.
fn line_rereads() -> bool {
    line_answers(Ask::Rereads)
}

/// Whether a command of the line may run text a program of the line holds,
/// prints or writes.
pub(crate) fn line_runs_text() -> bool {
    line_answers(Ask::RunsText)
}

/// Whether `ask` holds for a command of the line, at any depth the walk
/// reads. The walk is made once a line, when a rule first asks. With no
/// line to walk the answer is yes.
fn line_answers(ask: Ask) -> bool {
    let known = LINE.with(|s| *ask.answer(&mut s.borrow_mut()));
    if let Some(known) = known {
        return known;
    }
    // The walk splits the line, which asks both. A quoted operator it meets
    // counts. The strings of a program that only holds text do not: the
    // command that would run them answers for itself.
    let (argv, rereads) = LINE.with(|s| {
        let mut line = s.borrow_mut();
        let rereads = line.rereads;
        line.rereads = Some(rereads.unwrap_or(true));
        if matches!(ask, Ask::RunsText) {
            line.runs_text = Some(false);
        }
        (line.argv.clone(), rereads)
    });
    // The check makes the same walk, and labels the caps it meets.
    let label = CAP_LABEL.with(std::cell::Cell::get);
    let brace = BRACE_OVER.with(std::cell::Cell::get);
    let texts = TEXTS.with(|s| s.borrow().clone());
    let found = argv.is_empty() || any_command(&argv, 0, ask);
    CAP_LABEL.with(|s| s.set(label));
    BRACE_OVER.with(|s| s.set(brace));
    // The walk reads a here-document in a group as text, which the answer
    // may rule out.
    TEXTS.with(|s| *s.borrow_mut() = texts);
    LINE.with(|s| {
        let mut line = s.borrow_mut();
        line.rereads = rereads;
        *ask.answer(&mut line) = Some(found);
    });
    found
}

fn any_command(argv: &[String], depth: usize, ask: Ask) -> bool {
    let argv: &[String] = &expand_aliases(argv);
    let cmds = commands(argv);
    let text = text_lines(&cmds);
    if (cmds.iter().zip(&text)).any(|(cmd, text)| !text && ask.holds(cmd)) {
        return true;
    }
    let mut inner = inner_commands_expanded(argv)
        .into_iter()
        .filter(|(at, inner)| !text[*at] && inner.as_slice() != argv);
    if depth >= MAX_DEPTH {
        // What is below the last step the walk reads is not known.
        return inner.next().is_some();
    }
    inner.any(|(_, inner)| any_command(&inner, depth + 1, ask))
}

/// Which of `cmds` no shell runs: the lines of a here-document that only
/// text reads, and the word that closes any here-document. The splitter
/// leaves each as a word of its own.
fn text_lines(cmds: &[Vec<&str>]) -> Vec<bool> {
    let mut text = vec![false; cmds.len()];
    TEXTS.with(|s| {
        for body in s.borrow().iter() {
            let lines = commands(body);
            let mut at = 0;
            while at + lines.len() <= cmds.len() {
                if cmds[at..at + lines.len()] == lines[..] {
                    text[at..at + lines.len()].fill(true);
                    at += lines.len();
                } else {
                    at += 1;
                }
            }
        }
    });
    let mut open: Vec<String> = Vec::new();
    for (cmd, text) in cmds.iter().zip(&mut text) {
        if let Some(at) = open.iter().position(|d| cmd[..] == [d.as_str()]) {
            open.remove(at);
            *text = true;
        } else if !*text {
            open.extend(heredoc_delims(cmd));
        }
    }
    text
}

/// `cmd` past its assignments and keywords, with how many of those words
/// are wrappers of the command that runs.
pub(crate) fn past_wrappers(cmd: &[&str]) -> (Vec<String>, usize) {
    let words = operands(cmd);
    let front = (0..words.len())
        .take_while(|&i| is_assignment(words[i]) || keyword_at(&words, i))
        .count();
    let owned: Vec<String> = words[front..].iter().map(|w| (*w).to_string()).collect();
    let wrappers = owned.len() - unwrap_wrappers(&owned).0.len();
    (owned, wrappers)
}

/// A word that names a program of [`REREADERS`] or [`STDIN_RUNNERS`].
fn names_rereader(w: &str) -> bool {
    let b = base_of(w);
    REREADERS.contains(&b) || STDIN_RUNNERS.contains(&b)
}

/// Whether `cmd` may run text it is given or reads: a shell with no `-c`
/// script, a program of [`REREADERS`], an interpreter, or a program named
/// by a path or a parameter, which the line may have written itself. The
/// script of a `sh -c` is walked as its own commands, and a python whose
/// program only holds text runs nothing.
pub(crate) fn command_rereads(cmd: &[&str]) -> bool {
    let (owned, wrappers) = past_wrappers(cmd);
    let (front, run) = owned.split_at(wrappers);
    if front.iter().any(|w| names_rereader(w)) {
        return true;
    }
    let Some(head) = run.first() else {
        return false;
    };
    if shell_script(run).is_some() || python_holds_text(cmd, run) {
        return false;
    }
    let runs_code = |w: &String| {
        let b = base_of(w);
        SHELLS.contains(&b)
            || interpreter_flag(b).is_some()
            || stdin_interpreter(b).is_some()
            || w.contains("system(")
    };
    SOURCERS.contains(&head.as_str())
        || run.iter().any(|w| names_rereader(w) || runs_code(w))
        || (!head.starts_with('(') && (head.contains(['$', '`', '{']) || named_by_path(head)))
}

/// Whether `w` sets a variable by which a shell, `git` or another program
/// finds one to run or to load, as `GIT_EDITOR=./x.py` and `PATH=.:$PATH`
/// do. A bare name, as in `GIT_PAGER=cat`, is no file the line wrote.
fn names_a_program(w: &str) -> bool {
    const PARTS: &[&str] = &[
        "COMMAND", "EDITOR", "ENV", "PAGER", "PATH", "SHELL", "VISUAL",
    ];
    const STEMS: &[&str] = &["BASH", "CARGO", "GIT_", "LD_", "LESS", "PYTHON", "RUST"];
    let Some((name, value)) = w.split_once('=').filter(|_| is_assignment(w)) else {
        return false;
    };
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
    !value.chars().all(plain)
        && (PARTS.iter().any(|part| name.contains(part))
            || STEMS.iter().any(|stem| name.starts_with(stem)))
}

/// Whether `cmd` may run text that a program of the line holds, prints or
/// writes to a file. Only what is known not to says no: the programs of
/// [`TEXT_PROGRAMS`], and a python whose own program only holds text. A
/// shell's `-c` script and a subshell are walked as their own commands.
fn command_runs_text(cmd: &[&str]) -> bool {
    if cmd.iter().any(|w| names_a_program(w)) {
        return true;
    }
    let closes = |w: &&str| matches!(*w, "for" | "done" | "fi" | "esac" | "}");
    if cmd.first().is_some_and(closes) {
        return false;
    }
    let (owned, wrappers) = past_wrappers(cmd);
    let (front, run) = owned.split_at(wrappers);
    if front.iter().any(|w| names_rereader(w)) {
        return true;
    }
    let Some(head) = run.first() else {
        return false;
    };
    if head.starts_with('(') || shell_script(run).is_some() {
        return false;
    }
    let b = base_of(head);
    // An environment links the interpreter as its `bin/python`.
    let linked = is_python(b) && head.ends_with(&format!("bin/{b}"));
    if head.contains(['$', '`', '{']) || (named_by_path(head) && !linked) {
        return true;
    }
    match b {
        b if is_python(b) => !python_holds_text(cmd, run),
        "git" => {
            !git_configs(run).is_empty()
                || git_subcommand(run).is_none_or(|(sub, _)| !GIT_TEXT.contains(&sub))
        }
        "cargo" => run.get(1).is_none_or(|w| w != "fmt"),
        "rg" => run.iter().any(|w| {
            ["--pre", "--hostname-bin"]
                .iter()
                .any(|flag| w.starts_with(flag))
        }),
        "sed" => !prints_lines(&run[1..]),
        b => !TEXT_PROGRAMS.contains(&b),
    }
}

/// Whether `run`, the words of `cmd` past its wrappers and redirections, is
/// a python that gets its whole program from the line, and that program only
/// holds text.
fn python_holds_text(cmd: &[&str], run: &[String]) -> bool {
    if !run.first().is_some_and(|w| is_python(base_of(w))) {
        return false;
    }
    // A `<<` that names the program is a redirection.
    let whole: Vec<String> = cmd
        .iter()
        .skip_while(|w| KEYWORDS.contains(*w))
        .map(|w| (*w).to_string())
        .collect();
    let programs = inline_programs(run, &whole);
    !programs.is_empty() && programs.iter().all(only_holds_text)
}

/// `sed -n 1,20p file`: a program of line numbers that prints. Others can
/// run a command.
fn prints_lines(args: &[String]) -> bool {
    let [flag, program, files @ ..] = args else {
        return false;
    };
    let line = |c: char| c.is_ascii_digit() || matches!(c, ',' | '$');
    flag == "-n"
        && program
            .strip_suffix('p')
            .is_some_and(|n| n.chars().all(line))
        && files.iter().all(|f| !f.starts_with('-'))
}

/// A program outside the system's own directories.
pub(crate) fn named_by_path(head: &str) -> bool {
    head.contains('/')
        && !["/bin/", "/sbin/", "/usr/"]
            .iter()
            .any(|dir| head.starts_with(dir))
}
