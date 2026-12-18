//! `check-text` resolves the context config before it reads the text.
//! A deny names contexts and lines. It does not repeat a term or the path.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ljos_policyd::MAIL_MESSAGE_MAX;

const SEP: &str = r#"
[[context]]
name = "north-studio"
group = "employers"
terms = ["Acme Corp", "acme.example"]
paths = ["Software/North/"]

[[context]]
name = "south-labs"
group = "employers"
terms = ["Globex", "globex.example"]
paths = ["Software/South/"]
"#;

struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp() -> Tmp {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "policyd-check-text-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    Tmp(dir)
}

fn write_at(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, body).unwrap();
}

fn run(
    args: &[&str],
    input: &[u8],
    home: &Path,
    context_config: Option<&Path>,
) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ljos-policyd"));
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home)
        .env_remove("LJOS_POLICYD_CONTEXT_CONFIG");
    if let Some(path) = context_config {
        cmd.env("LJOS_POLICYD_CONTEXT_CONFIG", path);
    }
    let mut child = cmd.spawn().expect("spawn check-text");
    let mut stdin = child.stdin.take().expect("stdin");
    match stdin.write_all(input) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(err) => panic!("write stdin: {err}"),
    }
    drop(stdin);
    child.wait_with_output().expect("wait")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn assert_no_terms(hay: &str) {
    let lower = hay.to_lowercase();
    for term in ["acme", "globex", "secret-term", "secret_term"] {
        assert!(!lower.contains(term), "{hay}");
    }
}

#[test]
fn one_context_is_allow() {
    let dir = tmp();
    let conf = dir.0.join("sep.toml");
    write_at(&conf, SEP);
    let note = dir.0.join("note.txt");
    write_at(&note, "only Acme Corp here\n");
    let out = run(
        &[
            "check-text",
            "--config",
            conf.to_str().unwrap(),
            "--file",
            note.to_str().unwrap(),
        ],
        b"Globex should not be read\n",
        &dir.0,
        None,
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(text(&out.stdout), "allow\n");
    assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
}

#[test]
fn two_contexts_deny_without_the_terms() {
    let dir = tmp();
    let conf = dir.0.join("sep.toml");
    write_at(&conf, SEP);
    let out = run(
        &["check-text", "--config", conf.to_str().unwrap()],
        b"Acme Corp\nGlobex\n",
        &dir.0,
        None,
    );
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let stdout = text(&out.stdout);
    assert_eq!(
        stdout,
        "deny\tcontext-separation\tgroup=employers contexts=north-studio,south-labs lines=1,2\n"
    );
    assert_no_terms(&stdout);
    assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
}

#[test]
fn a_path_mismatch_denies_without_the_path_or_the_term() {
    let dir = tmp();
    let conf = dir.0.join("sep.toml");
    write_at(&conf, SEP);
    let out = run(
        &[
            "check-text",
            "--config",
            conf.to_str().unwrap(),
            "--path",
            "Software/North/notes.md",
        ],
        b"Globex\n",
        &dir.0,
        None,
    );
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let stdout = text(&out.stdout);
    assert_eq!(
        stdout,
        "deny\tcontext-separation\tgroup=employers path=north-studio intrudes=south-labs line=1\n"
    );
    assert_no_terms(&stdout);
    assert!(!stdout.contains("Software"), "{stdout}");
    assert!(!stdout.contains("North"), "{stdout}");
    assert!(!stdout.contains("notes.md"), "{stdout}");
    assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
}

#[test]
fn a_missing_default_or_env_file_allows_without_reading() {
    let dir = tmp();
    let junk = [0xff, 0xfe, 0x00];
    let big = vec![0xff; MAIL_MESSAGE_MAX + 1];
    let huge = dir.0.join("huge.bin");
    std::fs::write(&huge, &big).unwrap();
    let odd = dir.0.join("odd.bin");
    std::fs::write(&odd, junk).unwrap();

    for args in [
        vec!["check-text"],
        vec!["check-text", "--file", odd.to_str().unwrap()],
        vec!["check-text", "--file", huge.to_str().unwrap()],
    ] {
        let out = run(&args, &junk, &dir.0, None);
        assert_eq!(out.status.code(), Some(0), "{args:?} {out:?}");
        assert_eq!(text(&out.stdout), "allow\n");
        assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
    }

    let out = run(&["check-text"], &big, &dir.0, None);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(text(&out.stdout), "allow\n");
    let err = text(&out.stderr);
    assert!(err.is_empty(), "{err}");
    assert!(!err.contains("utf-8"));
    assert!(!err.contains("exceeds"));

    let present = dir.0.join("ljos-policyd").join("context-separation.toml");
    write_at(&present, SEP);
    let missing = dir.0.join("missing-env.toml");
    let out = run(&["check-text"], &junk, &dir.0, Some(&missing));
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(text(&out.stdout), "allow\n");
    assert!(text(&out.stderr).is_empty(), "{}", text(&out.stderr));
}

#[test]
fn a_missing_explicit_config_errors_without_reading_stdin() {
    let dir = tmp();
    let missing = dir.0.join("no-such.toml");
    let out = run(
        &["check-text", "--config", missing.to_str().unwrap()],
        &[0xff, 0xfe],
        &dir.0,
        None,
    );
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty());
    let err = text(&out.stderr);
    assert!(err.contains("not found"), "{err}");
    assert!(!err.contains("utf-8"), "{err}");
    assert_no_terms(&err);
}

#[test]
fn a_present_bad_config_errors_without_a_term() {
    let dir = tmp();
    let bad = "[[context]]\nname = \"north-studio\"\nsecret-term = \"Acme Corp\"\n";
    let explicit = dir.0.join("bad.toml");
    write_at(&explicit, bad);
    let out = run(
        &["check-text", "--config", explicit.to_str().unwrap()],
        &[0xff, 0xfe],
        &dir.0,
        None,
    );
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(out.stdout.is_empty());
    let err = text(&out.stderr);
    assert!(err.contains("unknown key"), "{err}");
    assert!(!err.contains("utf-8"), "{err}");
    assert_no_terms(&err);

    let default = dir.0.join("ljos-policyd").join("context-separation.toml");
    write_at(&default, "[[context]]\nterms = [\"Acme Corp\"]\n");
    let out = run(&["check-text"], &[0xff], &dir.0, None);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let err = text(&out.stderr);
    assert!(err.contains("missing name"), "{err}");
    assert!(!err.contains("utf-8"), "{err}");
    assert_no_terms(&err);

    let env = dir.0.join("env.toml");
    write_at(&env, "[[context]]\nterms = [\"Globex\"]\n");
    let out = run(&["check-text"], &[0xff], &dir.0, Some(&env));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let err = text(&out.stderr);
    assert!(err.contains("missing name"), "{err}");
    assert!(!err.contains("utf-8"), "{err}");
    assert_no_terms(&err);
}

#[test]
fn the_env_config_is_the_one_that_is_read() {
    let dir = tmp();
    let conf = dir.0.join("env.toml");
    write_at(&conf, SEP);
    let out = run(&["check-text"], b"only Acme Corp\n", &dir.0, Some(&conf));
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(text(&out.stdout), "allow\n");

    let out = run(&["check-text"], b"Acme Corp\nGlobex\n", &dir.0, Some(&conf));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let stdout = text(&out.stdout);
    assert!(stdout.starts_with("deny\tcontext-separation\t"), "{stdout}");
    assert!(
        stdout.contains("contexts=north-studio,south-labs"),
        "{stdout}"
    );
    assert_no_terms(&stdout);
    assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
}

#[test]
fn a_bad_flag_is_usage_and_does_not_read_stdin() {
    let dir = tmp();
    let out = run(&["check-text", "--nope"], &[0xff, 0xfe], &dir.0, None);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let err = text(&out.stderr);
    assert!(err.contains("check-text [--config PATH]"), "{err}");
    assert!(!err.contains("utf-8"), "{err}");
}
