//! Private context separation.
//!
//! A config file names groups of contexts. Each context has terms and
//! optional path prefixes. Inside one group, terms from two contexts in
//! the same text are refused, and so is a term from one context when the
//! target path belongs to another. The refusal names the contexts and the
//! line numbers. It does not repeat the terms or the path.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Where a context-separation config path came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextConfigOrigin {
    /// `--config PATH` was passed.
    Explicit,
    /// `LJOS_POLICYD_CONTEXT_CONFIG` was set.
    Env,
    /// The XDG config path, or `~/.config` when `XDG_CONFIG_HOME` is unset.
    Default,
}

/// A resolved config path and why that path was chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextConfigPath {
    pub path: PathBuf,
    pub origin: ContextConfigOrigin,
}

/// A parsed context-separation file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextSeparation {
    rules: Vec<ContextRule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ContextRule {
    name: String,
    group: String,
    terms: Vec<String>,
    paths: Vec<String>,
}

/// The file was missing, loaded, or refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextConfigLoad {
    /// A default or env path does not exist. The check allows.
    Absent,
    /// The file parsed.
    Ready(ContextSeparation),
    /// The explicit path is missing, or a present file cannot be read or parsed.
    Error(String),
}

/// What `check-text` prints, aside from the exit status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContextTextVerdict {
    /// Print `allow`.
    Allow,
    /// Print `deny`, `context-separation`, and this reason.
    Deny(String),
    /// Print this error on stderr. The reason does not include a term.
    Error(String),
}

/// Resolve `--config`, else `LJOS_POLICYD_CONTEXT_CONFIG`, else the XDG
/// file `ljos-policyd/context-separation.toml`. `None` means neither an
/// explicit path, the env var, `XDG_CONFIG_HOME`, nor `HOME` named a file.
#[must_use]
pub fn resolve_context_config(explicit: Option<&Path>) -> Option<ContextConfigPath> {
    resolve_context_config_in(
        explicit,
        nonempty_env("LJOS_POLICYD_CONTEXT_CONFIG").as_deref(),
        nonempty_env("XDG_CONFIG_HOME").as_deref(),
        nonempty_env("HOME").as_deref(),
    )
}

fn nonempty_env(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|value| !value.is_empty())
}

fn resolve_context_config_in(
    explicit: Option<&Path>,
    env_config: Option<&str>,
    xdg_config_home: Option<&str>,
    home: Option<&str>,
) -> Option<ContextConfigPath> {
    if let Some(path) = explicit {
        return Some(ContextConfigPath {
            path: path.to_path_buf(),
            origin: ContextConfigOrigin::Explicit,
        });
    }
    if let Some(path) = env_config.filter(|path| !path.is_empty()) {
        return Some(ContextConfigPath {
            path: PathBuf::from(path),
            origin: ContextConfigOrigin::Env,
        });
    }
    let base = if let Some(xdg) = xdg_config_home.filter(|path| !path.is_empty()) {
        PathBuf::from(xdg)
    } else {
        PathBuf::from(home.filter(|path| !path.is_empty())?).join(".config")
    };
    Some(ContextConfigPath {
        path: base.join("ljos-policyd").join("context-separation.toml"),
        origin: ContextConfigOrigin::Default,
    })
}

/// Read `spec`. A missing default or env file is [`ContextConfigLoad::Absent`].
/// A missing explicit file, or any file that cannot be read or parsed, is
/// [`ContextConfigLoad::Error`]. The error names the path and the line. It
/// does not repeat a term.
#[must_use]
pub fn load_context_config(spec: &ContextConfigPath) -> ContextConfigLoad {
    match std::fs::read_to_string(&spec.path) {
        Ok(text) => match ContextSeparation::parse(&text) {
            Ok(cfg) => ContextConfigLoad::Ready(cfg),
            Err(err) => ContextConfigLoad::Error(format!("{}: {err}", spec.path.display())),
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if spec.origin == ContextConfigOrigin::Explicit {
                ContextConfigLoad::Error(format!("{}: not found", spec.path.display()))
            } else {
                ContextConfigLoad::Absent
            }
        }
        Err(err) => ContextConfigLoad::Error(format!("{}: unreadable: {err}", spec.path.display())),
    }
}

/// Resolve, load, and judge `text`. An absent default or env config allows.
/// `target_path` is the `--path` value, not a config path.
#[must_use]
pub fn check_context_text(
    explicit: Option<&Path>,
    target_path: Option<&str>,
    text: &str,
) -> ContextTextVerdict {
    let Some(spec) = resolve_context_config(explicit) else {
        return ContextTextVerdict::Allow;
    };
    verdict_of(load_context_config(&spec), target_path, text)
}

fn verdict_of(
    load: ContextConfigLoad,
    target_path: Option<&str>,
    text: &str,
) -> ContextTextVerdict {
    match load {
        ContextConfigLoad::Absent => ContextTextVerdict::Allow,
        ContextConfigLoad::Error(err) => ContextTextVerdict::Error(err),
        ContextConfigLoad::Ready(cfg) => match cfg.violation(text, target_path) {
            Some(reason) => ContextTextVerdict::Deny(reason),
            None => ContextTextVerdict::Allow,
        },
    }
}

impl ContextSeparation {
    /// Parse the context-separation TOML subset.
    ///
    /// Repeated `[[context]]` blocks carry `name`, optional `group`
    /// (default `default`), `terms`, and optional `paths`. `#` comments,
    /// basic-string escapes, and multi-line arrays are read. Other TOML
    /// is refused.
    ///
    /// # Errors
    ///
    /// A block that is not `[[context]]`, a missing or empty `name`, a
    /// duplicate key, an unknown key, or a string or array that does not
    /// close. The message is `line N: ...` and does not repeat a term.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut parser = Parser::new(text);
        let mut rules = Vec::new();
        loop {
            parser.skip();
            if parser.eof() {
                break;
            }
            rules.push(parser.block()?);
        }
        Ok(Self { rules })
    }

    /// The deny reason when `text` mixes contexts in one group.
    ///
    /// `path` is the target file. When it matches one context, a term from
    /// another context in that group is a mismatch. The reason names the
    /// group, the context names, and the line numbers. It does not include
    /// the terms or `path`.
    #[must_use]
    pub fn violation(&self, text: &str, path: Option<&str>) -> Option<String> {
        let mut folded = self.folded();
        mark_lines(&mut folded, text);
        let clauses = clauses(&folded, path);
        if clauses.is_empty() {
            None
        } else {
            Some(clauses.join("; "))
        }
    }

    fn folded(&self) -> BTreeMap<(String, String), FoldedRule> {
        let mut map: BTreeMap<(String, String), FoldedRule> = BTreeMap::new();
        for rule in &self.rules {
            let entry = map
                .entry((rule.group.clone(), rule.name.clone()))
                .or_default();
            for term in &rule.terms {
                let chars = fold(term);
                if !chars.is_empty() {
                    entry.terms.push(chars);
                }
            }
            entry.paths.extend(rule.paths.iter().cloned());
        }
        map
    }
}

#[derive(Debug, Default)]
struct FoldedRule {
    terms: Vec<Vec<char>>,
    paths: Vec<String>,
    line: Option<usize>,
}

fn mark_lines(map: &mut BTreeMap<(String, String), FoldedRule>, text: &str) {
    for (idx, line) in text.lines().enumerate() {
        let hay = fold(line);
        let number = idx + 1;
        for rule in map.values_mut() {
            if rule.line.is_some() {
                continue;
            }
            if rule.terms.iter().any(|term| term_in(&hay, term)) {
                rule.line = Some(number);
            }
        }
    }
}

fn clauses(map: &BTreeMap<(String, String), FoldedRule>, target: Option<&str>) -> Vec<String> {
    let keys: Vec<&(String, String)> = map.keys().collect();
    let mut out = Vec::new();
    let mut start = 0;
    while start < keys.len() {
        let group = keys[start].0.as_str();
        let mut end = start + 1;
        while end < keys.len() && keys[end].0 == group {
            end += 1;
        }
        let members: Vec<(&str, &FoldedRule)> = keys[start..end]
            .iter()
            .filter_map(|key| map.get(*key).map(|rule| (key.1.as_str(), rule)))
            .collect();
        if let Some(clause) = co_occur_clause(group, &members) {
            out.push(clause);
        }
        if let Some(path) = target {
            out.extend(path_clauses(group, &members, path));
        }
        start = end;
    }
    out
}

fn co_occur_clause(group: &str, members: &[(&str, &FoldedRule)]) -> Option<String> {
    let hits: Vec<(&str, usize)> = members
        .iter()
        .filter_map(|(name, rule)| rule.line.map(|line| (*name, line)))
        .collect();
    if hits.len() < 2 {
        return None;
    }
    let names = hits
        .iter()
        .map(|(name, _)| *name)
        .collect::<Vec<_>>()
        .join(",");
    let lines = hits
        .iter()
        .map(|(_, line)| line.to_string())
        .collect::<Vec<_>>()
        .join(",");
    Some(format!("group={group} contexts={names} lines={lines}"))
}

fn path_clauses(group: &str, members: &[(&str, &FoldedRule)], target: &str) -> Vec<String> {
    let matched: Vec<&str> = members
        .iter()
        .filter(|(_, rule)| rule.paths.iter().any(|path| path_matches(target, path)))
        .map(|(name, _)| *name)
        .collect();
    if matched.is_empty() {
        return Vec::new();
    }
    let path_ctx = matched.join(",");
    members
        .iter()
        .filter_map(|(name, rule)| {
            let line = rule.line?;
            if matched.contains(name) {
                return None;
            }
            Some(format!(
                "group={group} path={path_ctx} intrudes={name} line={line}"
            ))
        })
        .collect()
}

fn fold(text: &str) -> Vec<char> {
    text.chars().flat_map(char::to_lowercase).collect()
}

/// `term` matches on Unicode alphanumeric boundaries, and only on an end
/// that is itself alphanumeric. `@employer.nl` matches inside
/// `user@employer.nl`, and `.employer.nl` matches inside `mail.employer.nl`.
/// A letter or digit glued to an alphanumeric end is not a match, so `acme`
/// does not match `macme`, `acmes`, or `coördinatie`.
fn term_in(hay: &[char], term: &[char]) -> bool {
    if term.is_empty() || term.len() > hay.len() {
        return false;
    }
    let left = term[0].is_alphanumeric();
    let right = term[term.len() - 1].is_alphanumeric();
    let last = hay.len() - term.len();
    for i in 0..=last {
        if hay[i..i + term.len()] != term[..] {
            continue;
        }
        let before_ok = !left || i == 0 || !hay[i - 1].is_alphanumeric();
        let after = i + term.len();
        let after_ok = !right || after == hay.len() || !hay[after].is_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

/// `\` is `/`, repeated slashes collapse, `.` drops, and `..` resolves.
/// A trailing `/` is kept, so a directory pattern stays a directory pattern.
fn lexical_slash_path(raw: &str) -> String {
    let unified = raw.replace('\\', "/");
    let trail = unified.ends_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in unified.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.last().is_some_and(|part| *part != "..") {
                parts.pop();
            } else {
                parts.push("..");
            }
            continue;
        }
        parts.push(seg);
    }
    let mut out = parts.join("/");
    if trail && !out.ends_with('/') {
        out.push('/');
    }
    out
}

/// `pattern` matches `target` at the start or just after `/`.
/// Both sides are normalized with [`lexical_slash_path`], then compared
/// without case. `notes/north-` matches `repo/notes/north-studio/a.md` and
/// not `repo/mynotes/north-studio/a.md`. `Software/North/../South/note.org`
/// matches `South` and not `North`.
fn path_matches(target: &str, pattern: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    let target = fold(&lexical_slash_path(target));
    let pattern = fold(&lexical_slash_path(pattern));
    if pattern.is_empty() || pattern.len() > target.len() {
        return false;
    }
    let last = target.len() - pattern.len();
    for i in 0..=last {
        if target[i..i + pattern.len()] != pattern[..] {
            continue;
        }
        if i == 0 || target[i - 1] == '/' {
            return true;
        }
    }
    false
}

struct Parser<'a> {
    s: &'a str,
    i: usize,
    line: usize,
}

struct BlockFields {
    name: Option<String>,
    group: Option<String>,
    terms: Option<Vec<String>>,
    paths: Option<Vec<String>>,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Self { s, i: 0, line: 1 }
    }

    fn rest(&self) -> &str {
        &self.s[self.i..]
    }

    fn eof(&self) -> bool {
        self.i >= self.s.len()
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let mut chars = self.rest().chars();
        let c = chars.next()?;
        self.i += c.len_utf8();
        if c == '\n' {
            self.line += 1;
        }
        Some(c)
    }

    fn err(&self, msg: &str) -> String {
        format!("line {}: {msg}", self.line)
    }

    fn skip(&mut self) {
        loop {
            while matches!(self.peek(), Some(' ' | '\t' | '\n' | '\r')) {
                self.bump();
            }
            if self.peek() != Some('#') {
                break;
            }
            while let Some(c) = self.peek() {
                if c == '\n' {
                    break;
                }
                self.bump();
            }
        }
    }

    fn skip_spaces(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.bump();
        }
    }

    fn at_header(&self) -> bool {
        self.rest().starts_with("[[")
    }

    fn eat(&mut self, want: char) -> Result<(), String> {
        match self.bump() {
            Some(c) if c == want => Ok(()),
            _ => Err(self.err(&format!("expected '{want}'"))),
        }
    }

    fn block(&mut self) -> Result<ContextRule, String> {
        let at = self.line;
        self.header()?;
        let mut fields = BlockFields {
            name: None,
            group: None,
            terms: None,
            paths: None,
        };
        loop {
            self.skip();
            if self.eof() || self.at_header() {
                break;
            }
            let key_line = self.line;
            let key = self.ident()?;
            self.skip();
            self.eat('=')?;
            self.skip();
            self.assign(key_line, &key, &mut fields)?;
        }
        let name = fields
            .name
            .ok_or_else(|| format!("line {at}: context is missing name"))?;
        Ok(ContextRule {
            name,
            group: fields.group.unwrap_or_else(|| "default".to_string()),
            terms: fields.terms.unwrap_or_default(),
            paths: fields.paths.unwrap_or_default(),
        })
    }

    fn header(&mut self) -> Result<(), String> {
        if !self.at_header() {
            return Err(self.err("expected [[context]]"));
        }
        self.bump();
        self.bump();
        self.skip_spaces();
        let name = self.ident()?;
        if name != "context" {
            return Err(self.err("expected [[context]]"));
        }
        self.skip_spaces();
        self.eat(']')?;
        self.eat(']')?;
        Ok(())
    }

    fn ident(&mut self) -> Result<String, String> {
        let Some(c) = self.peek() else {
            return Err(self.err("expected a key"));
        };
        if !is_ident_start(c) {
            return Err(self.err("expected a key"));
        }
        let mut out = String::new();
        while let Some(c) = self.peek() {
            if !is_ident_cont(c) {
                break;
            }
            out.push(c);
            self.bump();
        }
        Ok(out)
    }

    fn assign(&mut self, line: usize, key: &str, fields: &mut BlockFields) -> Result<(), String> {
        match key {
            "name" => {
                let dup = fields.name.is_some();
                fields.name = Some(self.taken_string(line, "name", dup)?);
            }
            "group" => {
                let dup = fields.group.is_some();
                fields.group = Some(self.taken_string(line, "group", dup)?);
            }
            "terms" => {
                let dup = fields.terms.is_some();
                fields.terms = Some(self.taken_list(line, "terms", "term", dup)?);
            }
            "paths" => {
                let dup = fields.paths.is_some();
                fields.paths = Some(self.taken_list(line, "paths", "path", dup)?);
            }
            _ => return Err(format!("line {line}: unknown key")),
        }
        Ok(())
    }

    fn taken_string(&mut self, line: usize, key: &str, dup: bool) -> Result<String, String> {
        if dup {
            return Err(format!("line {line}: duplicate key {key}"));
        }
        let value = self.string()?;
        if value.is_empty() {
            return Err(format!("line {line}: {key} is empty"));
        }
        if value.chars().any(char::is_control) {
            return Err(format!("line {line}: {key} contains a control character"));
        }
        Ok(value)
    }

    fn taken_list(
        &mut self,
        line: usize,
        key: &str,
        item: &str,
        dup: bool,
    ) -> Result<Vec<String>, String> {
        if dup {
            return Err(format!("line {line}: duplicate key {key}"));
        }
        let values = self.array()?;
        if values.iter().any(String::is_empty) {
            return Err(format!("line {line}: {item} is empty"));
        }
        Ok(values)
    }

    fn string(&mut self) -> Result<String, String> {
        match self.peek() {
            Some('"') => {
                self.bump();
                self.basic_string()
            }
            Some('\'') => {
                self.bump();
                self.literal_string()
            }
            _ => Err(self.err("expected a string")),
        }
    }

    fn basic_string(&mut self) -> Result<String, String> {
        let mut out = String::new();
        loop {
            let Some(c) = self.peek() else {
                return Err(self.err("unterminated string"));
            };
            if c == '"' {
                self.bump();
                return Ok(out);
            }
            if c == '\n' || c == '\r' {
                return Err(self.err("newline in string"));
            }
            self.bump();
            if c == '\\' {
                out.push(self.escape()?);
            } else {
                out.push(c);
            }
        }
    }

    fn literal_string(&mut self) -> Result<String, String> {
        let mut out = String::new();
        loop {
            let Some(c) = self.peek() else {
                return Err(self.err("unterminated string"));
            };
            if c == '\'' {
                self.bump();
                return Ok(out);
            }
            if c == '\n' || c == '\r' {
                return Err(self.err("newline in string"));
            }
            self.bump();
            out.push(c);
        }
    }

    fn escape(&mut self) -> Result<char, String> {
        let Some(c) = self.bump() else {
            return Err(self.err("unterminated escape"));
        };
        match c {
            'b' => Ok('\u{0008}'),
            't' => Ok('\t'),
            'n' => Ok('\n'),
            'f' => Ok('\u{000c}'),
            'r' => Ok('\r'),
            '"' => Ok('"'),
            '\\' => Ok('\\'),
            'u' => self.hex_char(4),
            'U' => self.hex_char(8),
            _ => Err(self.err("unknown string escape")),
        }
    }

    fn hex_char(&mut self, digits: usize) -> Result<char, String> {
        let mut value = 0u32;
        for _ in 0..digits {
            let Some(c) = self.bump() else {
                return Err(self.err("short unicode escape"));
            };
            let Some(dig) = c.to_digit(16) else {
                return Err(self.err("invalid unicode escape"));
            };
            value = value * 16 + dig;
        }
        char::from_u32(value).ok_or_else(|| self.err("invalid unicode escape"))
    }

    fn array(&mut self) -> Result<Vec<String>, String> {
        self.eat('[')?;
        let mut values = Vec::new();
        loop {
            self.skip();
            if self.peek() == Some(']') {
                self.bump();
                return Ok(values);
            }
            values.push(self.string()?);
            self.skip();
            if self.peek() == Some(',') {
                self.bump();
                continue;
            }
            if self.peek() == Some(']') {
                self.bump();
                return Ok(values);
            }
            return Err(self.err("expected ',' or ']'"));
        }
    }
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_ident_cont(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
# employers stay apart from clients
[[context]]
name = "north\u002dstudio"
group = "employers"
terms = [
  "Acme Corp",
  "acme.example", # domain
  "Acme \"Labs\"",
]
paths = ["Software/North/", "notes/north-"]

[[context]]
name = "south-labs" # labs
group = "employers"
terms = ["Globex", "globex.example"]
paths = ['Software/South/']

[[context]]
name = "east-wing"
group = "clients"
terms = ["Initech"]
paths = ["notes/east-"]
"#;

    fn sample() -> ContextSeparation {
        ContextSeparation::parse(SAMPLE).expect("sample config")
    }

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn write_temp(body: &str) -> Scratch {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ljos-policyd-context-{}-{n}.toml",
            std::process::id()
        ));
        std::fs::write(&path, body).expect("write temp config");
        Scratch(path)
    }

    #[test]
    fn parses_comments_escapes_multiline_arrays_and_groups() {
        let cfg = sample();
        assert_eq!(cfg.rules.len(), 3);
        assert_eq!(cfg.rules[0].name, "north-studio");
        assert_eq!(cfg.rules[0].group, "employers");
        assert_eq!(
            cfg.rules[0].terms,
            vec![
                "Acme Corp".to_string(),
                "acme.example".to_string(),
                "Acme \"Labs\"".to_string(),
            ]
        );
        assert_eq!(
            cfg.rules[0].paths,
            vec!["Software/North/".to_string(), "notes/north-".to_string()]
        );
        assert_eq!(cfg.rules[1].name, "south-labs");
        assert_eq!(cfg.rules[1].group, "employers");
        assert_eq!(cfg.rules[2].name, "east-wing");
        assert_eq!(cfg.rules[2].group, "clients");

        let bare =
            ContextSeparation::parse("[[context]]\nname = \"north-studio\"\n").expect("name only");
        assert_eq!(bare.rules[0].group, "default");
        assert!(bare.rules[0].terms.is_empty());

        let err = ContextSeparation::parse("[[context]]\nterms = [\"Acme\"]\n")
            .expect_err("missing name");
        assert!(err.contains("missing name"), "{err}");
        assert!(!err.contains("Acme"), "{err}");

        let err = ContextSeparation::parse("[[nope]]\nname = \"x\"\n").expect_err("bad table");
        assert!(err.contains("expected [[context]]"), "{err}");

        let escaped =
            ContextSeparation::parse("[[context]]\nname = \"a\\\\b\"\n").expect("backslash");
        assert_eq!(escaped.rules[0].name, "a\\b");
    }

    #[test]
    fn config_path_prefers_explicit_then_env_then_xdg_then_home() {
        let explicit = Path::new("/tmp/explicit.toml");
        let got = resolve_context_config_in(
            Some(explicit),
            Some("/env.toml"),
            Some("/xdg"),
            Some("/home/acme"),
        )
        .unwrap();
        assert_eq!(got.origin, ContextConfigOrigin::Explicit);
        assert_eq!(got.path.as_path(), explicit);

        let got =
            resolve_context_config_in(None, Some("/env.toml"), Some("/xdg"), Some("/home/acme"))
                .unwrap();
        assert_eq!(got.origin, ContextConfigOrigin::Env);
        assert_eq!(got.path, PathBuf::from("/env.toml"));

        let got = resolve_context_config_in(None, None, Some("/xdg"), Some("/home/acme")).unwrap();
        assert_eq!(got.origin, ContextConfigOrigin::Default);
        assert_eq!(
            got.path,
            PathBuf::from("/xdg/ljos-policyd/context-separation.toml")
        );

        let got = resolve_context_config_in(None, Some(""), Some(""), Some("/home/acme")).unwrap();
        assert_eq!(
            got.path,
            PathBuf::from("/home/acme/.config/ljos-policyd/context-separation.toml")
        );
        assert!(resolve_context_config_in(None, None, None, None).is_none());
        assert!(resolve_context_config_in(None, None, Some(""), Some("")).is_none());
    }

    #[test]
    fn missing_default_config_fails_open_and_explicit_missing_errors() {
        let missing = PathBuf::from("/no/such/ljos-policyd/context-separation.toml");
        let absent = load_context_config(&ContextConfigPath {
            path: missing.clone(),
            origin: ContextConfigOrigin::Default,
        });
        assert_eq!(absent, ContextConfigLoad::Absent);
        assert_eq!(
            verdict_of(absent, None, "Acme Corp and Globex"),
            ContextTextVerdict::Allow
        );
        let env_absent = load_context_config(&ContextConfigPath {
            path: missing.clone(),
            origin: ContextConfigOrigin::Env,
        });
        assert_eq!(env_absent, ContextConfigLoad::Absent);

        let err = load_context_config(&ContextConfigPath {
            path: missing.clone(),
            origin: ContextConfigOrigin::Explicit,
        });
        match err {
            ContextConfigLoad::Error(msg) => {
                assert!(msg.contains("not found"), "{msg}");
                assert!(!msg.contains("Acme"), "{msg}");
            }
            other => panic!("expected error, got {other:?}"),
        }
        let verdict = check_context_text(Some(missing.as_path()), None, "Acme Corp");
        assert!(matches!(verdict, ContextTextVerdict::Error(ref msg) if msg.contains("not found")));

        let scratch = write_temp("[[context]]\nterms = [\"Acme Corp\"]\n");
        let bad = load_context_config(&ContextConfigPath {
            path: scratch.0.clone(),
            origin: ContextConfigOrigin::Explicit,
        });
        match bad {
            ContextConfigLoad::Error(msg) => {
                assert!(msg.contains("missing name"), "{msg}");
                assert!(!msg.contains("Acme"), "{msg}");
            }
            other => panic!("expected malformed error, got {other:?}"),
        }
        let present = load_context_config(&ContextConfigPath {
            path: scratch.0.clone(),
            origin: ContextConfigOrigin::Default,
        });
        assert!(matches!(present, ContextConfigLoad::Error(_)));
    }

    #[test]
    fn cross_context_terms_deny_without_leaking_terms() {
        let cfg = sample();
        assert_eq!(cfg.violation("hello", None), None);
        assert_eq!(cfg.violation("only Acme Corp here", None), None);
        let reason = cfg
            .violation("line\nAcme Corp\nAcme Corp\nGlobex\n", None)
            .expect("mix");
        assert_eq!(
            reason,
            "group=employers contexts=north-studio,south-labs lines=2,4"
        );
        assert!(!reason.to_lowercase().contains("acme"));
        assert!(!reason.to_lowercase().contains("globex"));
        assert!(!reason.contains("Software"));
    }

    #[test]
    fn path_mismatch_names_contexts_and_not_the_path_or_terms() {
        let cfg = sample();
        let north = "work/Software/North/notes.md";
        assert_eq!(cfg.violation("Acme Corp only", Some(north)), None);
        let reason = cfg
            .violation("see Globex in the note", Some(north))
            .expect("intruder");
        assert_eq!(
            reason,
            "group=employers path=north-studio intrudes=south-labs line=1"
        );
        assert!(!reason.contains("Globex"));
        assert!(!reason.contains("Software"));
        assert!(!reason.contains("notes.md"));

        let both = cfg
            .violation("Acme Corp\nGlobex\n", Some(north))
            .expect("both rules");
        assert!(both.contains("contexts=north-studio,south-labs"), "{both}");
        assert!(
            both.contains("path=north-studio intrudes=south-labs"),
            "{both}"
        );

        let windows = "C:\\Software\\North\\file.txt";
        let reason = cfg
            .violation("Globex", Some(windows))
            .expect("backslash path");
        assert!(reason.contains("path=north-studio"), "{reason}");
        let folded = "repo/SOFTWARE/NORTH/file.txt";
        let reason = cfg.violation("GLOBEX", Some(folded)).expect("case");
        assert!(reason.contains("intrudes=south-labs"), "{reason}");
    }

    #[test]
    fn groups_do_not_share_hits_and_word_boundaries_hold() {
        let cfg = sample();
        assert_eq!(
            cfg.violation("Acme Corp meets Initech", None),
            None,
            "different groups"
        );
        assert_eq!(
            cfg.violation("Globex", Some("notes/east-wing.txt")),
            None,
            "path group is clients, term group is employers"
        );

        assert!(!term_in(&fold("spacemem"), &fold("acme")));
        assert!(!term_in(&fold("macme"), &fold("acme")));
        assert!(!term_in(&fold("acmes"), &fold("acme")));
        assert!(term_in(&fold("the ACME lab"), &fold("acme")));
        assert!(term_in(&fold("see acme.example"), &fold("acme")));
        assert!(term_in(&fold("say Acme Corp today"), &fold("Acme Corp")));
        assert!(!term_in(&fold("AcmeX Corp"), &fold("Acme Corp")));

        let words = ContextSeparation::parse(
            "[[context]]\nname = \"north-studio\"\ngroup = \"employers\"\nterms = [\"acme\"]\n\n\
             [[context]]\nname = \"south-labs\"\ngroup = \"employers\"\nterms = [\"globex\"]\n",
        )
        .expect("word config");
        assert_eq!(words.violation("spacemem and globex", None), None);
        assert_eq!(words.violation("macme and globex", None), None);
        assert_eq!(words.violation("acmes and globex", None), None);
        assert!(words.violation("acme and globex", None).is_some());
        assert!(words.violation("ACME and GLOBEX", None).is_some());
        assert!(words
            .violation("see acme.example and globex", None)
            .is_some());

        assert!(path_matches("repo/notes/north-studio/a.md", "notes/north-"));
        assert!(!path_matches(
            "repo/mynotes/north-studio/a.md",
            "notes/north-"
        ));
        assert!(path_matches("software\\north\\file", "Software/North/"));
        assert!(!path_matches("software/northern/file", "Software/North/"));
    }

    #[test]
    fn punctuation_anchors_and_unicode_letters_are_boundaries() {
        assert!(term_in(&fold("user@acme.example"), &fold("@acme.example")));
        assert!(term_in(&fold("mail.acme.example"), &fold(".acme.example")));
        assert!(term_in(&fold("user@employer.nl"), &fold("@employer.nl")));
        assert!(term_in(&fold("mail.employer.nl"), &fold(".employer.nl")));
        assert!(!term_in(
            &fold("user@acme.example2"),
            &fold("@acme.example")
        ));
        assert!(term_in(&fold("coördinatie"), &fold("coördinatie")));
        assert!(!term_in(&fold("coördinatie"), &fold("co")));
        assert!(!term_in(&fold("coördinatie"), &fold("din")));
        assert!(term_in(&fold("café"), &fold("café")));
        assert!(!term_in(&fold("café"), &fold("caf")));
        assert!(term_in(&fold("leiðarljós"), &fold("leiðarljós")));
        assert!(!term_in(&fold("leiðarljós"), &fold("lei")));
        assert!(!term_in(&fold("leiðarljós"), &fold("arlj")));
    }

    #[test]
    fn paths_collapse_slashes_dots_and_parents() {
        assert!(path_matches("Software//North/note.org", "Software/North/"));
        assert!(path_matches("Software/./North/note.org", "Software/North/"));
        assert!(path_matches("Software/North/../South/note.org", "South"));
        assert!(path_matches(
            "Software/North/../South/note.org",
            "Software/South/"
        ));
        assert!(!path_matches("Software/North/../South/note.org", "North"));
        assert!(!path_matches(
            "Software/North/../South/note.org",
            "Software/North/"
        ));
        assert!(path_matches(
            "Software/South/note.org",
            "Software/North/../South/"
        ));
        assert!(path_matches("Software/North/note.org", "Software//North/"));
        assert!(path_matches("Software/North/note.org", "Software/./North/"));
    }

    #[test]
    fn an_unknown_key_is_not_echoed() {
        let err = ContextSeparation::parse(
            "[[context]]\nname = \"north-studio\"\nsecret-term = \"Acme Corp\"\n",
        )
        .expect_err("unknown key");
        assert_eq!(err, "line 3: unknown key");
        assert!(!err.contains("secret"));
        assert!(!err.contains("Acme"));
    }
}
