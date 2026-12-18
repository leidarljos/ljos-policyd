//! `rules` prints one row per rule, sorted by name.
//! `--json` prints the same rows.
//! An extra word or an unknown flag is a usage error.

use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_ljos-policyd")
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin())
        .args(args)
        .output()
        .expect("run policyd");
    let code = out.status.code().unwrap_or(1);
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    (code, stdout, stderr)
}

fn rows(text: &str) -> Vec<(&str, &str, &str)> {
    text.lines()
        .map(|line| {
            let mut fields = line.split('\t');
            let name = fields.next().unwrap_or("");
            let kind = fields.next().unwrap_or("");
            let warning = fields.next().unwrap_or("");
            assert!(fields.next().is_none(), "{line}");
            (name, kind, warning)
        })
        .collect()
}

fn json_field<'a>(object: &'a str, key: &str) -> &'a str {
    let marker = format!("\"{key}\":\"");
    let start = object
        .find(&marker)
        .unwrap_or_else(|| panic!("missing {key} in {object}"))
        + marker.len();
    let rest = &object[start..];
    let end = rest.find('"').unwrap_or_else(|| panic!("open {key}"));
    &rest[..end]
}

fn json_rows(text: &str) -> Vec<(String, String, String)> {
    let line = text.trim_end_matches('\n');
    assert!(line.starts_with('['), "{line}");
    assert!(line.ends_with(']'), "{line}");
    assert!(!line.contains('\n'), "{line}");
    let body = &line[1..line.len() - 1];
    if body.is_empty() {
        return Vec::new();
    }
    body.split("},{")
        .map(|part| {
            let object = format!("{{{}}}", part.trim_start_matches('{').trim_end_matches('}'));
            (
                json_field(&object, "name").to_string(),
                json_field(&object, "kind").to_string(),
                json_field(&object, "warning").to_string(),
            )
        })
        .collect()
}

#[test]
fn rules_prints_sorted_rows() {
    let (code, stdout, stderr) = run(&["rules"]);
    assert_eq!(code, 0, "stderr={stderr} stdout={stdout}");
    assert_eq!(stderr, "");
    assert!(stdout.ends_with('\n'), "{stdout:?}");
    let parsed = rows(&stdout);
    assert!(!parsed.is_empty());
    let names: Vec<&str> = parsed.iter().map(|(name, _, _)| *name).collect();
    let mut ordered = names.clone();
    ordered.sort_unstable();
    assert_eq!(names, ordered, "rows are not sorted");
    ordered.dedup();
    assert_eq!(names.len(), ordered.len(), "a name is repeated");
    let sudo = parsed.iter().find(|(name, _, _)| *name == "sudo");
    assert_eq!(
        sudo,
        Some(&("sudo", "warn", "a privilege runner is on the command"))
    );
    let force = parsed.iter().find(|(name, _, _)| *name == "git-force-push");
    assert_eq!(
        force,
        Some(&(
            "git-force-push",
            "irreversible",
            "a force push rewrites a published branch"
        ))
    );
}

#[test]
fn rules_json_lists_the_same_names() {
    let (code, text, stderr) = run(&["rules"]);
    assert_eq!(code, 0, "{stderr}");
    let (jcode, json, jerr) = run(&["rules", "--json"]);
    assert_eq!(jcode, 0, "{jerr}");
    assert_eq!(jerr, "");
    let plain = rows(&text);
    let decoded = json_rows(&json);
    assert_eq!(decoded.len(), plain.len());
    for (row, (name, kind, warning)) in decoded.iter().zip(plain.iter()) {
        assert_eq!(row.0, *name);
        assert_eq!(row.1, *kind);
        assert_eq!(row.2, *warning);
    }
}

#[test]
fn extra_words_are_a_usage_error() {
    let (_, help, help_err) = run(&["help"]);
    assert_eq!(help_err, "");
    for args in [
        &["rules", "extra"][..],
        &["rules", "--nope"][..],
        &["rules", "--json", "extra"][..],
        &["rules", "--json", "--nope"][..],
    ] {
        let (code, stdout, stderr) = run(args);
        assert_eq!(code, 2, "{args:?} stdout={stdout} stderr={stderr}");
        assert_eq!(stdout, "", "{args:?}");
        assert_eq!(stderr, help, "{args:?}");
    }
}
