//! OWASP AISVS 2.1.1 / 2.1.2 Unicode smuggling and raw ANSI/OSC terminal
//! injection detection for shell argv.
//!
//! Catches:
//! - Trojan Source bidirectional control characters (CVE-2021-42574):
//!   `U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E`, `U+200F`, `U+061C`
//! - Unicode Tag Plane invisible ASCII smuggling (`U+E0000..=U+E007F`)
//! - Zero-width / invisible obfuscators (`U+200B..=U+200D`, `U+2060`,
//!   `U+FEFF`, `U+00AD`, `U+034F`, `U+180E`)
//! - Supplementary Variation Selector steganography (`U+E0100..=U+E01EF`)
//! - Raw terminal escape injection (ESC followed by `]`, `[`, `P`, `_`,
//!   or C1 CSI `U+009B` / OSC `U+009D`, e.g. OSC 52 clipboard injection)
//!
//! Ordinary printable Unicode text (Latin diacritics, CJK, Cyrillic, Greek,
//! mathematical symbols, punctuation such as em-dash) is untouched, and
//! pure-ASCII arguments without ESC (`0x1b`) return in O(len) byte scan.

use std::borrow::Cow;

use crate::{Checked, Decision, PolicyReason};

/// Class of Unicode or terminal-escape smuggling detected in argv.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmuggleKind {
    BidiOverride,
    UnicodeTagSmuggling,
    ZeroWidthInvisible,
    VariationSelectorStego,
    TerminalEscapeInjection,
}

impl SmuggleKind {
    /// Stable policy rule identifier.
    #[must_use]
    pub const fn rule_id(self) -> &'static str {
        match self {
            Self::BidiOverride => "unicode-bidi-override",
            Self::UnicodeTagSmuggling => "unicode-tag-smuggling",
            Self::ZeroWidthInvisible => "unicode-invisible-char",
            Self::VariationSelectorStego => "unicode-variation-stego",
            Self::TerminalEscapeInjection => "terminal-escape-injection",
        }
    }

    /// The kind that a rule identifier names.
    pub(crate) fn of_rule(rule: &str) -> Option<Self> {
        [
            Self::BidiOverride,
            Self::UnicodeTagSmuggling,
            Self::ZeroWidthInvisible,
            Self::VariationSelectorStego,
            Self::TerminalEscapeInjection,
        ]
        .into_iter()
        .find(|kind| kind.rule_id() == rule)
    }

    /// OWASP AISVS / security taxonomy reference tag.
    #[must_use]
    pub const fn reference(self) -> &'static str {
        match self {
            Self::BidiOverride => "CVE-2021-42574 / OWASP-AISVS-2.1.1",
            Self::UnicodeTagSmuggling => "OWASP-AISVS-2.1.2 (Unicode Tags)",
            Self::ZeroWidthInvisible => "OWASP-AISVS-2.1.1 (Zero-Width Obfuscation)",
            Self::VariationSelectorStego => "OWASP-AISVS-2.1.2 (Variation Selector Stego)",
            Self::TerminalEscapeInjection => "CWE-150 / ANSI-OSC Escape Injection",
        }
    }
}

/// Concrete finding from scanning an argv slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnicodeFinding {
    pub kind: SmuggleKind,
    pub arg_index: usize,
    pub codepoint: u32,
    pub rule_id: &'static str,
    pub detail: String,
}

/// Scan `argv` for Trojan Source bidi controls, invisible Unicode smuggling,
/// variation-selector steganography, or raw ANSI/OSC escape injection.
///
/// Pure printable ASCII arguments skip UTF-8 decoding entirely.
#[must_use]
pub fn scan_unicode(argv: &[String]) -> Option<UnicodeFinding> {
    for (idx, word) in argv.iter().enumerate() {
        // Fast path: pure ASCII without ESC (0x1b).
        let bytes = word.as_bytes();
        if bytes.iter().all(|&b| b < 0x80 && b != 0x1b) {
            continue;
        }
        // Check raw ESC sequences (OSC/CSI/DCS/APC).
        if bytes.contains(&0x1b) {
            for win in bytes.windows(2) {
                if win[0] == 0x1b && matches!(win[1], b']' | b'[' | b'P' | b'_' | b'^') {
                    let seq = match win[1] {
                        b']' => "OSC (ESC ])",
                        b'[' => "CSI (ESC [)",
                        b'P' => "DCS (ESC P)",
                        b'_' => "APC (ESC _)",
                        _ => "PM (ESC ^)",
                    };
                    return Some(UnicodeFinding {
                        kind: SmuggleKind::TerminalEscapeInjection,
                        arg_index: idx,
                        codepoint: 0x1b,
                        rule_id: SmuggleKind::TerminalEscapeInjection.rule_id(),
                        detail: format!("arg[{idx}] contains raw {seq} terminal escape"),
                    });
                }
            }
        }
        // Check non-ASCII Unicode attack characters.
        for ch in word.chars() {
            let cp = ch as u32;
            if cp < 0x80 {
                continue;
            }
            let kind = match cp {
                // C1 CSI / OSC / DCS / APC control codes.
                0x0090 | 0x009B | 0x009D | 0x009E | 0x009F => {
                    Some(SmuggleKind::TerminalEscapeInjection)
                }
                // Trojan Source bidi overrides / isolates / marks.
                0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069 => {
                    Some(SmuggleKind::BidiOverride)
                }
                // Zero-width / invisible format controls.
                0x00AD | 0x034F | 0x180E | 0x200B..=0x200D | 0x2060 | 0xFEFF => {
                    Some(SmuggleKind::ZeroWidthInvisible)
                }
                // Unicode Tag Plane (invisible ASCII smuggling).
                0xE0000..=0xE007F => Some(SmuggleKind::UnicodeTagSmuggling),
                // Supplementary Variation Selectors (steganographic payload carrier).
                0xE0100..=0xE01EF => Some(SmuggleKind::VariationSelectorStego),
                _ => None,
            };
            if let Some(kind) = kind {
                return Some(UnicodeFinding {
                    kind,
                    arg_index: idx,
                    codepoint: cp,
                    rule_id: kind.rule_id(),
                    detail: format!("arg[{idx}] contains U+{cp:04X}"),
                });
            }
        }
    }
    None
}

/// Policy check hook returning a typed denial on Unicode/terminal smuggling.
pub(crate) fn check_unicode(argv: &[String]) -> Option<Checked> {
    let hit = scan_unicode(argv)?;
    Some(Checked {
        decision: Decision::Deny,
        code: PolicyReason::ShellDangerousRunner,
        token: Cow::Owned(format!("{}: {}", hit.rule_id, hit.detail)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_string()).collect()
    }

    #[test]
    fn ordinary_unicode_and_ascii_are_allowed() {
        assert!(scan_unicode(&s(&["echo", "leiðarljós — café 日本語 αβγ"])).is_none());
        assert!(scan_unicode(&s(&["git", "status", "--short"])).is_none());
    }

    #[test]
    fn trojan_source_bidi_tags_zwsp_stego_and_osc52_are_caught() {
        let bidi = scan_unicode(&s(&["echo", "safe\u{202E}txt.exe"])).unwrap();
        assert_eq!(bidi.kind, SmuggleKind::BidiOverride);

        let tag = scan_unicode(&s(&["git", "commit", "-m", "ok\u{E0041}"])).unwrap();
        assert_eq!(tag.kind, SmuggleKind::UnicodeTagSmuggling);

        let zwsp = scan_unicode(&s(&["rm\u{200B}", "-rf", "/"])).unwrap();
        assert_eq!(zwsp.kind, SmuggleKind::ZeroWidthInvisible);

        let vs = scan_unicode(&s(&["cat", "a\u{E0100}b"])).unwrap();
        assert_eq!(vs.kind, SmuggleKind::VariationSelectorStego);

        let osc = scan_unicode(&s(&["printf", "\x1b]52;c;SGVsbG8=\x07"])).unwrap();
        assert_eq!(osc.kind, SmuggleKind::TerminalEscapeInjection);
    }
}
