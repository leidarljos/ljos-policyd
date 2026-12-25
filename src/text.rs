//! Text on the line: a quoted `'> file'` is an argument, until a shell, a
//! host or a script it was written to reads it again.

use super::{
    base_of, commands, expand_aliases, inner_commands_expanded, interpreter_flag, is_assignment,
    keyword_at, operands, quoted_operator, shell_script, stdin_interpreter, unwrap_wrappers,
    BRACE_OVER, CAP_LABEL, MAX_DEPTH, SHELLS, SOURCERS, STDIN_RUNNERS,
};

thread_local! {
    /// The line being checked, and whether a command of it may read its
    /// text again, once a rule has asked. No line outside a check.
    static LINE: std::cell::RefCell<(Vec<String>, Option<bool>)> =
        const { std::cell::RefCell::new((Vec::new(), None)) };
    /// The here-documents of the line that only text reads, each as the
    /// words the splitter made of it, up to and with its delimiter.
    static TEXTS: std::cell::RefCell<std::collections::HashSet<Vec<String>>> =
        std::cell::RefCell::default();
}

pub(crate) fn remember_line(argv: &[String]) {
    LINE.with(|s| *s.borrow_mut() = (argv.to_vec(), None));
    TEXTS.with(|s| s.borrow_mut().clear());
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

/// Whether a command of the line being checked, at any depth the walk
/// reads, may read text of the line as commands. The walk is made once a
/// line, and only for a line that has such text. With no line to walk the
/// answer is yes.
fn line_rereads() -> bool {
    let line = LINE.with(|s| {
        let mut s = s.borrow_mut();
        if let Some(known) = s.1 {
            return Err(known);
        }
        // A question asked while the walk splits the line gets this.
        s.1 = Some(true);
        Ok(s.0.clone())
    });
    let line = match line {
        Ok(line) => line,
        Err(known) => return known,
    };
    // The check makes the same walk, and labels the caps it meets.
    let label = CAP_LABEL.with(std::cell::Cell::get);
    let brace = BRACE_OVER.with(std::cell::Cell::get);
    let found = line.is_empty() || rereads(&line, 0);
    CAP_LABEL.with(|s| s.set(label));
    BRACE_OVER.with(|s| s.set(brace));
    LINE.with(|s| s.borrow_mut().1 = Some(found));
    found
}

fn rereads(argv: &[String], depth: usize) -> bool {
    let argv: &[String] = &expand_aliases(argv);
    let cmds = commands(argv);
    let text = text_lines(&cmds);
    if (cmds.iter().zip(&text)).any(|(cmd, text)| !text && command_rereads(cmd)) {
        return true;
    }
    let mut inner = inner_commands_expanded(argv)
        .into_iter()
        .filter(|(at, inner)| !text[*at] && inner.as_slice() != argv);
    if depth >= MAX_DEPTH {
        // What is below the last step the walk reads is not known.
        return inner.next().is_some();
    }
    inner.any(|(_, inner)| rereads(&inner, depth + 1))
}

/// Which of `cmds` are lines of a here-document that only text reads. The
/// splitter leaves each line as a word of its own, which no shell runs.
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
    text
}

/// Whether `cmd` may run text it is given or reads: a shell with no `-c`
/// script, a program of [`REREADERS`], an interpreter, or a program named
/// by a path or a parameter, which the line may have written itself. The
/// script of a `sh -c` is walked as its own commands.
fn command_rereads(cmd: &[&str]) -> bool {
    let words = operands(cmd);
    let front = (0..words.len())
        .take_while(|&i| is_assignment(words[i]) || keyword_at(&words, i))
        .count();
    let owned: Vec<String> = words[front..].iter().map(|w| (*w).to_string()).collect();
    let run = unwrap_wrappers(&owned).0;
    let named = |w: &String| {
        let b = base_of(w);
        REREADERS.contains(&b) || STDIN_RUNNERS.contains(&b)
    };
    if owned[..owned.len() - run.len()].iter().any(named) {
        return true;
    }
    let Some(head) = run.first() else {
        return false;
    };
    if shell_script(run).is_some() {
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
        || run.iter().any(|w| named(w) || runs_code(w))
        || (!head.starts_with('(') && (head.contains(['$', '`', '{']) || named_by_path(head)))
}

/// A program outside the system's own directories.
pub(crate) fn named_by_path(head: &str) -> bool {
    head.contains('/')
        && !["/bin/", "/sbin/", "/usr/"]
            .iter()
            .any(|dir| head.starts_with(dir))
}
