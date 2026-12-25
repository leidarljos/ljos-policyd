//! Explainable policy decision traces and OASIS SARIF 2.1.0 export.
//!
//! Zero external JSON dependency: uses deterministic escaping so
//! `ljos-policyd explain [--json|--sarif] -- argv...` works in any build.

use crate::agentic::scan_agentic;
use crate::open::{self, Context, Token};
use crate::policy_capnp::Decision;
use crate::unicode::scan_unicode;
use crate::{check_with_logged, verdict_line, BACKEND};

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
    let mut stages = Vec::new();
    let mut owasp_ref: Option<String> = None;

    if let Some(u) = scan_unicode(argv) {
        owasp_ref = Some(u.kind.reference().to_string());
        stages.push(StageTrace {
            stage: "unicode-smuggling",
            outcome: "hit",
            rule_id: Some(u.rule_id.to_string()),
            detail: u.detail,
        });
    } else {
        stages.push(StageTrace {
            stage: "unicode-smuggling",
            outcome: "clean",
            rule_id: None,
            detail: "no bidi overrides, invisible tags, stego, or raw terminal escapes".into(),
        });
    }

    if let Some(a) = scan_agentic(argv) {
        if owasp_ref.is_none() {
            owasp_ref = Some(a.owasp_ref.to_string());
        }
        stages.push(StageTrace {
            stage: "agentic-containment",
            outcome: "hit",
            rule_id: Some(a.rule_id.to_string()),
            detail: a.detail,
        });
    } else {
        stages.push(StageTrace {
            stage: "agentic-containment",
            outcome: "clean",
            rule_id: None,
            detail: "no reverse-shell, container-escape, or persistence-tamper match".into(),
        });
    }

    let checked = check_with_logged(argv, ctx, false);
    let verdict_line = verdict_line(argv, &checked);

    let mut by_person = false;
    let (decision, rule_id, category, rationale, remediation) =
        if let Some(hit) = verdict_line.strip_prefix("allow\twarn\t") {
            let (tok, msg) = hit.split_once('\t').unwrap_or((hit, ""));
            let token = Token::read(tok);
            by_person = token.by_person;
            let rule = token.rule.to_string();
            let cat = categorize_rule(&rule);
            let rem = remediation_for(&rule).to_string();
            stages.push(StageTrace {
                stage: "argv-law",
                outcome: "warn",
                rule_id: Some(rule.clone()),
                detail: msg.to_string(),
            });
            ("warn", rule, cat, msg.to_string(), rem)
        } else if let Some(rest) = verdict_line.strip_prefix("allow\trewrite\t") {
            stages.push(StageTrace {
                stage: "argv-law",
                outcome: "rewrite",
                rule_id: Some("rewrite".into()),
                detail: format!("rewritten to: {rest}"),
            });
            (
                "rewrite",
                "rewrite".into(),
                "hygiene",
                format!("command rewritten to safer equivalent: {rest}"),
                "use the rewritten command directly".into(),
            )
        } else if let Some(rest) = verdict_line.strip_prefix("allow\tfail-open\t") {
            stages.push(StageTrace {
                stage: "argv-law",
                outcome: "fail-open",
                rule_id: Some("fail-open".into()),
                detail: rest.to_string(),
            });
            (
                "fail-open",
                "fail-open".into(),
                "runtime",
                format!("fail-open triggered: {rest}"),
                "verify policy configuration and parser inputs".into(),
            )
        } else if checked.decision == Decision::Deny || checked.decision == Decision::Prompt {
            let token = Token::read(&checked.token);
            by_person = token.by_person;
            let rule = token.rule.to_string();
            let cat = categorize_rule(&rule);
            let msg = open::allow_annotation(checked.token.as_ref());
            let rationale = msg
                .splitn(4, '\t')
                .nth(3)
                .unwrap_or(checked.token.as_ref())
                .to_string();
            stages.push(StageTrace {
                stage: "argv-law",
                outcome: "deny",
                rule_id: Some(rule.clone()),
                detail: rationale.clone(),
            });
            (
                "deny",
                rule.clone(),
                cat,
                rationale,
                remediation_for(&rule).to_string(),
            )
        } else {
            stages.push(StageTrace {
                stage: "argv-law",
                outcome: "allow",
                rule_id: None,
                detail: "no host table or policy rule tripped".into(),
            });
            (
                "allow",
                "allow".into(),
                "clean",
                "command complies with argv law".into(),
                "none".into(),
            )
        };

    ExplainTrace {
        argv: argv.to_vec(),
        backend: BACKEND,
        decision,
        verdict_line,
        rule_id,
        by_person,
        category,
        owasp_ref,
        rationale,
        remediation,
        stages,
    }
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
        let level = match self.decision {
            "deny" => "error",
            "warn" => "warning",
            _ => "note",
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

    #[test]
    fn explain_leaves_no_row_in_the_deny_log() {
        let seat = Seat::new("no-row");
        let trace = explain_argv(&s(&["rm", "-rf", "/srv/x"]), &Context::default());
        assert_eq!(trace.rule_id, "rm-rf-outside-tmp");
        let log = std::fs::read_to_string(seat.0.join("deny.log"));
        assert!(log.is_err(), "{log:?}");
    }
}
