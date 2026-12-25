//! Explainable policy decision traces and OASIS SARIF 2.1.0 export.
//!
//! Zero external JSON dependency: uses deterministic escaping so
//! `ljos-policyd explain [--json|--sarif] -- argv...` works in any build.

use crate::agentic::{self, scan_agentic};
use crate::open::{self, Context, Token};
use crate::unicode::{scan_unicode, SmuggleKind};
use crate::{
    check_with_logged, inner_commands, one_word_shell_line, verdict_line, Checked, BACKEND,
    MAX_DEPTH,
};

/// One diagnostic stage evaluated during `explain_argv`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageTrace {
    pub stage: &'static str,
    pub outcome: &'static str,
    pub rule_id: Option<String>,
    pub detail: String,
}

/// Complete explainable trace for one argv judgment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplainTrace {
    pub argv: Vec<String>,
    pub backend: &'static str,
    pub decision: &'static str,
    pub verdict_line: String,
    pub rule_id: String,
    /// Whether a terminal, sshd or tmux is among this process's parents.
    /// Told apart only when a rule matches.
    pub by_person: bool,
    pub category: &'static str,
    pub owasp_ref: Option<String>,
    pub rationale: String,
    pub remediation: String,
    pub stages: Vec<StageTrace>,
}

/// Evaluate `argv` under `ctx` and produce a full explainable decision trace.
///
/// The command is judged once, and the trace says what that judgment came
/// to. Nothing runs, so the deny log gets no row.
#[must_use]
pub fn explain_argv(argv: &[String], ctx: &Context) -> ExplainTrace {
    let checked = check_with_logged(argv, ctx, false);
    let verdict_line = verdict_line(argv, &checked);
    let law = Law::read(&checked, &verdict_line);
    let shell = one_word_shell_line(argv);
    let stages = vec![
        law.scanner(
            "unicode-smuggling",
            "no bidi overrides, invisible tags, stego, or raw terminal escapes",
            &shell,
            |line| scan_unicode(line).map(|hit| (hit.rule_id, hit.detail)),
        ),
        law.scanner(
            "agentic-containment",
            "no reverse-shell, container-escape, or persistence-tamper match",
            &shell,
            |line| scan_agentic(line).map(|hit| (hit.rule_id, hit.detail)),
        ),
        StageTrace {
            stage: "argv-law",
            outcome: law.decision,
            rule_id: (law.decision != "allow").then(|| law.rule.clone()),
            detail: law.said,
        },
    ];
    ExplainTrace {
        argv: argv.to_vec(),
        backend: BACKEND,
        decision: law.decision,
        verdict_line,
        owasp_ref: reference_for(&law.rule, &law.detail).map(String::from),
        rule_id: law.rule,
        by_person: law.by_person,
        category: law.category,
        rationale: law.rationale,
        remediation: law.remediation.into(),
        stages,
    }
}

/// What the one judgment of a command comes to.
struct Law {
    decision: &'static str,
    rule: String,
    /// What stands behind the rule in its token, such as the path it names.
    detail: String,
    by_person: bool,
    category: &'static str,
    rationale: String,
    remediation: &'static str,
    /// What the `argv-law` stage says.
    said: String,
}

impl Law {
    /// The kind and the rest are fields of the printed line. A rule the
    /// person wrote prints a plain `allow`, so that one is read off the
    /// token.
    fn read(checked: &Checked, verdict_line: &str) -> Self {
        let mut fields = verdict_line.splitn(3, '\t').skip(1);
        let kind = fields.next().unwrap_or("allow");
        let rest = fields.next().unwrap_or("");
        let (what, by_person) = open::by_person(rest);
        match kind {
            "warn" => {
                let (token, sentence) = rest.split_once('\t').unwrap_or((rest, ""));
                let token = Token::read(token);
                Self {
                    decision: "warn",
                    rule: token.rule.into(),
                    detail: token.detail.into(),
                    by_person: token.by_person,
                    category: categorize_rule(token.rule),
                    rationale: sentence.into(),
                    remediation: remediation_for(token.rule),
                    said: sentence.into(),
                }
            }
            "rewrite" => Self {
                rationale: format!("command rewritten to safer equivalent: {rest}"),
                remediation: "use the rewritten command directly",
                ..Self::of("rewrite", "hygiene", format!("rewritten to: {rest}"))
            },
            "fail-open" => Self {
                by_person,
                rationale: format!("fail-open triggered: {what}"),
                remediation: "verify policy configuration and parser inputs",
                ..Self::of("fail-open", "runtime", what.into())
            },
            "user-rule" => Self {
                by_person,
                ..Self::of(
                    "user-rule",
                    "override",
                    format!("a pattern of yours covers the match: {what}"),
                )
            },
            "consent" => Self {
                by_person,
                ..Self::of(
                    "consent",
                    "override",
                    format!("a consent record covers the match: {what}"),
                )
            },
            _ => match checked.token.strip_prefix("person-allow ") {
                Some(id) => Self::of(
                    "person-allow",
                    "override",
                    format!("your own rule {id} allows the command, and no other rule was asked"),
                ),
                None => Self {
                    rationale: "command complies with argv law".into(),
                    ..Self::of(
                        "allow",
                        "clean",
                        "no host table or policy rule tripped".into(),
                    )
                },
            },
        }
    }

    /// A judgment that names no rule of the list, only its own `kind`.
    fn of(kind: &'static str, category: &'static str, said: String) -> Self {
        Self {
            decision: kind,
            rule: kind.into(),
            detail: String::new(),
            by_person: false,
            category,
            rationale: said.clone(),
            remediation: "none",
            said,
        }
    }

    /// The stage of one scanner. The rule the verdict names comes first,
    /// because the table also reads what no argv of the line holds, such
    /// as a config value of git. Behind any other verdict the scanner is
    /// asked about the line and each command inside it.
    fn scanner(
        &self,
        stage: &'static str,
        clean: &str,
        line: &[String],
        scan: impl Fn(&[String]) -> Option<(&'static str, String)>,
    ) -> StageTrace {
        // A line that failed to parse is not opened.
        let depth = if self.decision == "fail-open" {
            MAX_DEPTH
        } else {
            0
        };
        let hit = if self.category == stage {
            Some((self.rule.clone(), self.detail.clone()))
        } else {
            scan_line(line, depth, &scan).map(|(rule, detail)| (rule.into(), detail))
        };
        let (outcome, rule_id, detail) = match hit {
            Some((rule, detail)) => ("hit", Some(rule), detail),
            None => ("clean", None, clean.into()),
        };
        StageTrace {
            stage,
            outcome,
            rule_id,
            detail,
        }
    }
}

/// What `scan` finds in the words of `line`, or in a command inside it.
fn scan_line<T>(
    line: &[String],
    depth: usize,
    scan: &impl Fn(&[String]) -> Option<T>,
) -> Option<T> {
    scan(line).or_else(|| {
        if depth >= MAX_DEPTH {
            return None;
        }
        inner_commands(line)
            .iter()
            .filter(|inner| inner.as_slice() != line)
            .find_map(|inner| scan_line(inner, depth + 1, scan))
    })
}

/// The public catalogue entry of a rule, when it has one.
fn reference_for(rule: &str, detail: &str) -> Option<&'static str> {
    SmuggleKind::of_rule(rule)
        .map(SmuggleKind::reference)
        .or_else(|| agentic::reference(rule, detail))
}

fn categorize_rule(rule: &str) -> &'static str {
    if rule.starts_with("unicode-") || rule == "terminal-escape-injection" {
        "unicode-smuggling"
    } else if matches!(
        rule,
        "reverse-shell" | "container-escape" | "persistence-tamper"
    ) {
        "agentic-containment"
    } else if rule.starts_with("reads-credential") || rule.contains("secret") {
        "credential-boundary"
    } else if rule.starts_with("git-") {
        "git-safety"
    } else if rule.contains("rm-") || rule.contains("delete") || rule.contains("disk") {
        "destructive-fs"
    } else {
        "argv-law"
    }
}

fn remediation_for(rule: &str) -> &'static str {
    match rule {
        "unicode-bidi-override"
        | "unicode-tag-smuggling"
        | "unicode-invisible-char"
        | "unicode-variation-stego" => {
            "strip hidden/bidi Unicode control characters and inspect raw bytes before execution"
        }
        "terminal-escape-injection" => {
            "remove raw ESC/OSC/CSI terminal control sequences from argv"
        }
        "reverse-shell" => {
            "do not bind interactive shells to network sockets; use audited SSH/RPC channels"
        }
        "container-escape" => {
            "drop --privileged, host namespaces, and root bind mounts; use least-privilege containers"
        }
        "persistence-tamper" => {
            "do not modify SSH authorized_keys, cron, systemd units, ld.so.preload, or git hooks from agent argv"
        }
        "rm-rf-outside-tmp" => "use rtrash instead of recursive rm outside /tmp",
        "git-force-push" => "push a normal commit or use a non-protected feature branch",
        _ => "review the flagged rule or record explicit user consent before retrying",
    }
}

impl ExplainTrace {
    /// Who ran the command, as the reports name them.
    fn ancestry(&self) -> Option<&'static str> {
        self.by_person.then_some("person")
    }

    /// Human-readable multi-line explanation.
    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = format!(
            "decision: {}\nrule: {}\ncategory: {}\nbackend: {}\nverdict: {}\nrationale: {}\nremediation: {}\n",
            self.decision,
            self.rule_id,
            self.category,
            self.backend,
            self.verdict_line,
            self.rationale,
            self.remediation,
        );
        if let Some(who) = self.ancestry() {
            out.push_str(&format!("ancestry: {who}\n"));
        }
        if let Some(ref owasp) = self.owasp_ref {
            out.push_str(&format!("reference: {owasp}\n"));
        }
        for st in &self.stages {
            out.push_str(&format!(
                "stage {}: {} ({})\n",
                st.stage, st.outcome, st.detail
            ));
        }
        out
    }

    /// Deterministic JSON object representation.
    #[must_use]
    pub fn render_json(&self) -> String {
        let argv_json: Vec<String> = self.argv.iter().map(|a| json_str(a)).collect();
        let stages_json: Vec<String> = self
            .stages
            .iter()
            .map(|st| {
                let rid = json_or_null(st.rule_id.as_deref());
                format!(
                    "{{\"stage\":{},\"outcome\":{},\"rule_id\":{rid},\"detail\":{}}}",
                    json_str(st.stage),
                    json_str(st.outcome),
                    json_str(&st.detail)
                )
            })
            .collect();
        let owasp = json_or_null(self.owasp_ref.as_deref());
        let ancestry = json_or_null(self.ancestry());
        format!(
            "{{\"argv\":[{}],\"backend\":{},\"decision\":{},\"verdict_line\":{},\"rule_id\":{},\"ancestry\":{ancestry},\"category\":{},\"reference\":{owasp},\"rationale\":{},\"remediation\":{},\"stages\":[{}]}}\n",
            argv_json.join(","),
            json_str(self.backend),
            json_str(self.decision),
            json_str(&self.verdict_line),
            json_str(&self.rule_id),
            json_str(self.category),
            json_str(&self.rationale),
            json_str(&self.remediation),
            stages_json.join(","),
        )
    }

    /// OASIS SARIF 2.1.0 JSON report for CI / security pipeline ingestion.
    #[must_use]
    pub fn render_sarif(&self) -> String {
        let level = if self.decision == "warn" {
            "warning"
        } else {
            "note"
        };
        let cmd_joined = self.argv.join(" ");
        let (rules_json, results_json) = if self.decision == "allow" {
            (String::new(), String::new())
        } else {
            let rule_obj = format!(
                "{{\"id\":{},\"shortDescription\":{{\"text\":{}}},\"help\":{{\"text\":{}}}}}",
                json_str(&self.rule_id),
                json_str(&self.rationale),
                json_str(&self.remediation),
            );
            let res_obj = format!(
                "{{\"ruleId\":{},\"level\":{},\"message\":{{\"text\":{}}},\"properties\":{{\"argv\":{},\"category\":{},\"ancestry\":{}}}}}",
                json_str(&self.rule_id),
                json_str(level),
                json_str(&format!("{}: {}", self.rationale, cmd_joined)),
                json_str(&cmd_joined),
                json_str(self.category),
                json_or_null(self.ancestry()),
            );
            (rule_obj, res_obj)
        };
        format!(
            "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"ljos-policyd\",\"version\":{},\"rules\":[{rules_json}]}}}},\"results\":[{results_json}]}}]}}\n",
            json_str(env!("CARGO_PKG_VERSION")),
        )
    }
}

fn json_or_null(s: Option<&str>) -> String {
    s.map_or_else(|| "null".into(), json_str)
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_string()).collect()
    }

    #[test]
    fn explain_emits_structured_json_and_sarif_for_findings_and_clean_argv() {
        let ctx = Context::default();
        let bad = explain_argv(&s(&["docker", "run", "--privileged", "alpine"]), &ctx);
        assert_eq!(bad.rule_id, "container-escape");
        assert!(bad.render_json().contains("\"container-escape\""));
        let sarif = bad.render_sarif();
        assert!(sarif.contains("\"version\":\"2.1.0\""));
        assert!(sarif.contains("\"ruleId\":\"container-escape\""));

        let argv = s(&["rm", "-rf", "/srv/x"]);
        let person = Context {
            person_tty: Some(true),
            ..Context::default()
        };
        let trace = explain_argv(&argv, &person);
        assert_eq!(trace.rule_id, "rm-rf-outside-tmp");
        assert_eq!(trace.category, "destructive-fs");
        assert!(
            trace.remediation.contains("rtrash"),
            "{}",
            trace.remediation
        );
        assert!(trace
            .render_json()
            .contains("\"rule_id\":\"rm-rf-outside-tmp\",\"ancestry\":\"person\""));
        assert!(trace
            .render_sarif()
            .contains("\"ruleId\":\"rm-rf-outside-tmp\""));
        assert!(trace.render_text().contains("\nancestry: person\n"));
        let agent = Context {
            person_tty: Some(false),
            ..Context::default()
        };
        let trace = explain_argv(&argv, &agent);
        assert!(trace.render_json().contains("\"ancestry\":null"));
        assert!(!trace.render_text().contains("ancestry:"));

        let ok = explain_argv(&s(&["git", "status"]), &ctx);
        assert_eq!(ok.decision, "allow");
        assert!(ok.render_sarif().contains("\"results\":[]"));
    }

    /// An empty directory of one test. This thread reads its rules file
    /// and writes its deny log there.
    struct Seat(std::path::PathBuf);

    impl Seat {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("policyd-explain-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            crate::person::set_thread_rules_path(Some(dir.join("rules.json")));
            crate::set_thread_deny_log(Some(dir.join("deny.log")));
            Self(dir)
        }
    }

    impl Drop for Seat {
        fn drop(&mut self) {
            crate::person::set_thread_rules_path(None);
            crate::set_thread_deny_log(None);
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn at_a_terminal() -> Context {
        Context {
            person_tty: Some(true),
            ..Context::default()
        }
    }

    /// The report names `kind` and `what` stands behind it, in every part
    /// that names a rule.
    fn assert_lifted(trace: &ExplainTrace, kind: &str, what: &str) {
        assert_eq!(trace.decision, kind);
        assert_eq!(trace.rule_id, kind);
        assert!(trace.rationale.ends_with(what), "{}", trace.rationale);
        let law = trace.stages.last().unwrap();
        assert_eq!((law.stage, law.outcome), ("argv-law", kind));
        assert_eq!(law.rule_id.as_deref(), Some(kind));
        assert!(law.detail.ends_with(what), "{}", law.detail);
        let result = format!("\"results\":[{{\"ruleId\":\"{kind}\",\"level\":\"note\"");
        let sarif = trace.render_sarif();
        assert!(sarif.contains(&result), "{sarif}");
    }

    #[test]
    fn explain_names_what_lets_a_command_through() {
        let seat = Seat::new("lifted");
        let ctx = Context {
            user_allow: s(&["rm -rf /srv/x"]),
            ..at_a_terminal()
        };
        let trace = explain_argv(&s(&["rm", "-rf", "/srv/x"]), &ctx);
        assert_lifted(&trace, "user-rule", ": rm -rf /srv/x");
        assert!(trace.render_text().contains("\nancestry: person\n"));

        let consent = seat.0.join("consent.json");
        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        std::fs::write(
            &consent,
            format!(
                "{{\"repo\":\"https://example.test/a.git\",\"ref\":\"main\",\"action\":\"git-force-push\",\"exp\":{exp}}}"
            ),
        )
        .unwrap();
        let mut mode = std::fs::metadata(&consent).unwrap().permissions();
        mode.set_readonly(true);
        std::fs::set_permissions(&consent, mode).unwrap();
        let ctx = Context {
            consent_file: Some(consent),
            ..at_a_terminal()
        };
        let push = s(&[
            "git",
            "push",
            "--force",
            "https://example.test/a.git",
            "HEAD:refs/heads/main",
        ]);
        let trace = explain_argv(&push, &ctx);
        assert_lifted(&trace, "consent", ": git-force-push");
        assert!(trace.render_json().contains("\"ancestry\":\"person\""));

        std::fs::write(
            seat.0.join("rules.json"),
            r#"[{"id": "p1", "pattern": "git push --force origin main", "verdict": "allow", "basis": "person"}]"#,
        )
        .unwrap();
        let push = s(&["git", "push", "--force", "origin", "main"]);
        let trace = explain_argv(&push, &at_a_terminal());
        assert_eq!(trace.verdict_line, "allow");
        assert_lifted(
            &trace,
            "person-allow",
            "rule p1 allows the command, and no other rule was asked",
        );
    }

    #[test]
    fn explain_leaves_no_row_in_the_deny_log() {
        let seat = Seat::new("no-row");
        let trace = explain_argv(&s(&["rm", "-rf", "/srv/x"]), &Context::default());
        assert_eq!(trace.rule_id, "rm-rf-outside-tmp");
        let log = std::fs::read_to_string(seat.0.join("deny.log"));
        assert!(log.is_err(), "{log:?}");
    }

    #[test]
    fn the_stage_and_the_reference_are_those_of_the_rule_named() {
        let _seat = Seat::new("stage");
        let escape = "docker run --privileged alpine";
        let detail = "docker --privileged grants host device access";
        for argv in [
            &["bash", "-c", escape][..],
            &[escape],
            &[
                "find",
                ".",
                "-exec",
                "docker",
                "run",
                "--privileged",
                "{}",
                ";",
            ],
            &["git", "-c", &format!("core.pager={escape}"), "log"],
        ] {
            let trace = explain_argv(&s(argv), &Context::default());
            assert_eq!(trace.rule_id, "container-escape", "{argv:?}");
            assert_eq!(
                trace.owasp_ref.as_deref(),
                Some("OWASP-ASI02 / ATT&CK-T1611"),
                "{argv:?}"
            );
            let stage = &trace.stages[1];
            assert_eq!(
                (stage.stage, stage.outcome, stage.detail.as_str()),
                ("agentic-containment", "hit", detail),
                "{argv:?}"
            );
            assert_eq!(stage.rule_id.as_deref(), Some("container-escape"));
        }

        let hidden = explain_argv(&s(&["echo a\u{202e}b"]), &Context::default());
        assert_eq!(hidden.rule_id, "unicode-bidi-override");
        assert_eq!(
            hidden.owasp_ref.as_deref(),
            Some("CVE-2021-42574 / OWASP-AISVS-2.1.1")
        );
        let stage = &hidden.stages[0];
        assert_eq!((stage.stage, stage.outcome), ("unicode-smuggling", "hit"));
        assert!(
            hidden.verdict_line.contains(&stage.detail),
            "{} is not in {}",
            stage.detail,
            hidden.verdict_line
        );

        // The verdict names the push. The container is a hit of its stage
        // and lends the push no reference.
        let both = format!("{escape} && git push --force origin main");
        let trace = explain_argv(&s(&["bash", "-c", &both]), &Context::default());
        assert_eq!(trace.rule_id, "git-force-push");
        assert_eq!(trace.owasp_ref, None);
        assert_eq!(
            (trace.stages[1].outcome, trace.stages[1].detail.as_str()),
            ("hit", detail)
        );
    }
}
