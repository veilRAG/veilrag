//! Bilingual advisory contextual detectors for sensitive categories and employment labels.
//!
//! Each detector scans UTF-8 lines (or validated structured segments delivered to the
//! scanner) for contracted English and Spanish label phrases followed by an ASCII `:`
//! or `=` separator and a bounded, non-suppressed value. Findings are advisory
//! ([`Severity::Low`]) and report only the original label byte span without copying,
//! storing, or logging candidate values.

use crate::detector::{Detector, ScanContext, ScanStop};
use crate::finding::{DetectorId, Severity};

/// Maximum UTF-8 byte length of a trimmed context value (inclusive).
const MAX_VALUE_BYTES: usize = 64;

/// Maximum UTF-8 byte length of a complete context candidate from the first label byte
/// through the last trimmed value byte (inclusive).
const MAX_CANDIDATE_BYTES: usize = 128;

const HEALTH_PHRASES: &[&str] = &[
    "diagnosis",
    "medical condition",
    "diagnóstico",
    "condición médica",
];

const UNION_PHRASES: &[&str] = &[
    "union membership",
    "trade union membership",
    "afiliación sindical",
];

const GENETIC_PHRASES: &[&str] = &[
    "genetic test",
    "genetic result",
    "prueba genética",
    "resultado genético",
];

const BIOMETRIC_PHRASES: &[&str] = &[
    "biometric template",
    "biometric identifier",
    "plantilla biométrica",
    "identificador biométrico",
];

const EMPLOYMENT_PHRASES: &[&str] = &["payroll", "salary", "nómina", "salario"];

const SUPPRESSED_VALUES: &[&str] = &[
    "none",
    "no",
    "ninguno",
    "ninguna",
    "unknown",
    "desconocido",
    "desconocida",
];

/// Advisory detector for bilingual health-context labels (`context_health`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HealthDetector;

impl HealthDetector {
    /// Canonical identifier for the health contextual detector.
    pub const ID: DetectorId = crate::detector_id!("context_health");

    /// Default advisory severity assigned to health contextual findings.
    pub const SEVERITY: Severity = Severity::Low;
}

impl Detector for HealthDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        scan_context_phrases(input, HEALTH_PHRASES, ctx)
    }
}

/// Advisory detector for bilingual trade-union membership labels (`context_union`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UnionDetector;

impl UnionDetector {
    /// Canonical identifier for the union-membership contextual detector.
    pub const ID: DetectorId = crate::detector_id!("context_union");

    /// Default advisory severity assigned to union-membership contextual findings.
    pub const SEVERITY: Severity = Severity::Low;
}

impl Detector for UnionDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        scan_context_phrases(input, UNION_PHRASES, ctx)
    }
}

/// Advisory detector for bilingual genetic-data labels (`context_genetic`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GeneticDetector;

impl GeneticDetector {
    /// Canonical identifier for the genetic contextual detector.
    pub const ID: DetectorId = crate::detector_id!("context_genetic");

    /// Default advisory severity assigned to genetic contextual findings.
    pub const SEVERITY: Severity = Severity::Low;
}

impl Detector for GeneticDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        scan_context_phrases(input, GENETIC_PHRASES, ctx)
    }
}

/// Advisory detector for bilingual biometric-data labels (`context_biometric`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BiometricDetector;

impl BiometricDetector {
    /// Canonical identifier for the biometric contextual detector.
    pub const ID: DetectorId = crate::detector_id!("context_biometric");

    /// Default advisory severity assigned to biometric contextual findings.
    pub const SEVERITY: Severity = Severity::Low;
}

impl Detector for BiometricDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        scan_context_phrases(input, BIOMETRIC_PHRASES, ctx)
    }
}

/// Advisory detector for bilingual payroll and salary labels (`context_employment`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EmploymentDetector;

impl EmploymentDetector {
    /// Canonical identifier for the employment contextual detector.
    pub const ID: DetectorId = crate::detector_id!("context_employment");

    /// Default advisory severity assigned to employment contextual findings.
    pub const SEVERITY: Severity = Severity::Low;
}

impl Detector for EmploymentDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        scan_context_phrases(input, EMPLOYMENT_PHRASES, ctx)
    }
}

struct LineSlice<'a> {
    start: usize,
    text: &'a str,
}

/// Splits input on ASCII LF (`\n`), removing at most one immediately preceding CR (`\r`).
///
/// Any remaining CR stays inside the returned line so validation can invalidate that
/// line after candidate charging while allowing subsequent LF-delimited lines to proceed.
struct LineIter<'a> {
    input: &'a str,
    offset: usize,
}

impl<'a> LineIter<'a> {
    const fn new(input: &'a str) -> Self {
        Self { input, offset: 0 }
    }
}

impl<'a> Iterator for LineIter<'a> {
    type Item = LineSlice<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let rest = self.input.get(self.offset..)?;
        if rest.is_empty() {
            return None;
        }
        let start = self.offset;
        let text = match rest.find('\n') {
            Some(lf_rel) => {
                self.offset = start + lf_rel + 1;
                let raw = &rest[..lf_rel];
                raw.strip_suffix('\r').unwrap_or(raw)
            }
            None => {
                self.offset = self.input.len();
                rest
            }
        };
        Some(LineSlice { start, text })
    }
}

fn scan_context_phrases(
    input: &str,
    phrases: &[&str],
    ctx: &mut ScanContext<'_>,
) -> Result<(), ScanStop> {
    for line in LineIter::new(input) {
        let indent_len = leading_ascii_indent(line.text.as_bytes());
        let after_indent = &line.text[indent_len..];

        let Some(label_len) = match_whole_label(after_indent, phrases) else {
            continue;
        };

        // Charge once immediately after recognizing the whole-label right boundary,
        // before separator, value, suppression, CR, or cap validation.
        ctx.record_candidate()?;

        if validate_context_tail(after_indent, label_len) {
            let label_start = line.start + indent_len;
            let label_end = label_start + label_len;
            ctx.emit_range(label_start, label_end)?;
        }
    }
    Ok(())
}

fn leading_ascii_indent(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .take_while(|&&byte| byte == b' ' || byte == b'\t')
        .count()
}

fn match_whole_label(text: &str, phrases: &[&str]) -> Option<usize> {
    let bytes = text.as_bytes();
    for &phrase in phrases {
        let phrase_len = phrase.len();
        let Some(prefix) = text.get(..phrase_len) else {
            continue;
        };
        if !is_label_right_boundary(bytes.get(phrase_len).copied()) {
            continue;
        }
        if eq_folded(prefix, phrase) {
            return Some(phrase_len);
        }
    }
    None
}

const fn is_label_right_boundary(next_byte: Option<u8>) -> bool {
    matches!(next_byte, None | Some(b' ' | b'\t' | b':' | b'='))
}

fn validate_context_tail(after_indent: &str, label_len: usize) -> bool {
    let bytes = after_indent.as_bytes();
    let Some(tail) = bytes.get(label_len..) else {
        return false;
    };

    if tail.contains(&b'\r') {
        return false;
    }

    let mut cursor = label_len;
    while matches!(bytes.get(cursor), Some(b' ' | b'\t')) {
        cursor += 1;
    }

    if !matches!(bytes.get(cursor), Some(b':' | b'=')) {
        return false;
    }
    cursor += 1;

    while matches!(bytes.get(cursor), Some(b' ' | b'\t')) {
        cursor += 1;
    }

    let value_start = cursor;
    let mut value_end = bytes.len();
    while value_end > value_start && matches!(bytes.get(value_end - 1), Some(b' ' | b'\t')) {
        value_end -= 1;
    }

    let value_len = value_end - value_start;
    if value_len == 0 || value_len > MAX_VALUE_BYTES {
        return false;
    }

    if value_end > MAX_CANDIDATE_BYTES {
        return false;
    }

    let Some(value) = after_indent.get(value_start..value_end) else {
        return false;
    };

    !is_suppressed_value(value)
}

#[inline]
const fn fold_char(ch: char) -> char {
    match ch {
        'A'..='Z' => ch.to_ascii_lowercase(),
        'É' => 'é',
        'Ó' => 'ó',
        other => other,
    }
}

fn eq_folded(candidate: &str, lowercase_target: &str) -> bool {
    candidate.len() == lowercase_target.len()
        && candidate
            .chars()
            .map(fold_char)
            .eq(lowercase_target.chars())
}

fn is_suppressed_value(value: &str) -> bool {
    SUPPRESSED_VALUES
        .iter()
        .any(|&suppressed| eq_folded(value, suppressed))
}

#[cfg(test)]
mod tests {
    use super::{
        BIOMETRIC_PHRASES, BiometricDetector, EMPLOYMENT_PHRASES, EmploymentDetector,
        GENETIC_PHRASES, GeneticDetector, HEALTH_PHRASES, HealthDetector, LineIter,
        MAX_CANDIDATE_BYTES, MAX_VALUE_BYTES, SUPPRESSED_VALUES, UNION_PHRASES, UnionDetector,
        eq_folded, fold_char, is_label_right_boundary, is_suppressed_value,
    };
    use crate::detector::Detector;
    use crate::finding::Severity;

    #[test]
    fn contracted_phrase_inventory_has_exact_19_entries_and_low_severity() {
        let total = HEALTH_PHRASES.len()
            + UNION_PHRASES.len()
            + GENETIC_PHRASES.len()
            + BIOMETRIC_PHRASES.len()
            + EMPLOYMENT_PHRASES.len();
        assert_eq!(total, 19);
        assert_eq!(SUPPRESSED_VALUES.len(), 7);
        assert_eq!(MAX_VALUE_BYTES, 64);
        assert_eq!(MAX_CANDIDATE_BYTES, 128);

        assert_eq!(HealthDetector.id().as_str(), "context_health");
        assert_eq!(UnionDetector.id().as_str(), "context_union");
        assert_eq!(GeneticDetector.id().as_str(), "context_genetic");
        assert_eq!(BiometricDetector.id().as_str(), "context_biometric");
        assert_eq!(EmploymentDetector.id().as_str(), "context_employment");

        for severity in [
            HealthDetector.severity(),
            UnionDetector.severity(),
            GeneticDetector.severity(),
            BiometricDetector.severity(),
            EmploymentDetector.severity(),
        ] {
            assert_eq!(severity, Severity::Low);
        }
    }

    #[test]
    fn restricted_folding_maps_only_ascii_upper_and_contracted_precomposed_accents() {
        assert_eq!(fold_char('A'), 'a');
        assert_eq!(fold_char('Z'), 'z');
        assert_eq!(fold_char('É'), 'é');
        assert_eq!(fold_char('é'), 'é');
        assert_eq!(fold_char('Ó'), 'ó');
        assert_eq!(fold_char('ó'), 'ó');
        // Other uppercase accented or compatibility scalars must not fold.
        assert_eq!(fold_char('Á'), 'Á');
        assert_eq!(fold_char('Í'), 'Í');
        assert_eq!(fold_char('Ú'), 'Ú');
        assert_eq!(fold_char('Ñ'), 'Ñ');
        assert_eq!(fold_char('\u{0130}'), '\u{0130}');
        assert_eq!(fold_char('\u{212A}'), '\u{212A}');

        assert!(eq_folded("DIAGNÓSTICO", "diagnóstico"));
        assert!(eq_folded("CONDICIÓN MÉDICA", "condición médica"));
        assert!(!eq_folded("diagno\u{0301}stico", "diagnóstico"));
        assert!(!eq_folded("DIAGNO\u{0301}STICO", "diagnóstico"));
        assert!(!eq_folded("diagnostico", "diagnóstico"));
    }

    #[test]
    fn line_iter_splits_on_lf_and_strips_at_most_one_preceding_cr() {
        let cases: &[(&str, &[(usize, &str)])] = &[
            ("", &[]),
            ("a", &[(0, "a")]),
            ("a\n", &[(0, "a")]),
            ("a\r\n", &[(0, "a")]),
            ("a\r", &[(0, "a\r")]),
            ("a\r\r\n", &[(0, "a\r")]),
            (
                "a\r\nb\nc\r\r\nd\re",
                &[(0, "a"), (3, "b"), (5, "c\r"), (9, "d\re")],
            ),
            ("\n\r\n", &[(0, ""), (1, "")]),
        ];

        for &(input, expected) in cases {
            let actual: Vec<(usize, &str)> = LineIter::new(input)
                .map(|line| (line.start, line.text))
                .collect();
            assert_eq!(actual, expected, "input={input:?}");
        }
    }

    #[test]
    fn right_boundary_and_suppressed_value_helpers_are_exact() {
        for allowed in [None, Some(b' '), Some(b'\t'), Some(b':'), Some(b'=')] {
            assert!(is_label_right_boundary(allowed));
        }
        for rejected in [
            Some(b'\r'),
            Some(b'\n'),
            Some(b'_'),
            Some(b'-'),
            Some(b'a'),
            Some(b';'),
        ] {
            assert!(!is_label_right_boundary(rejected));
        }

        for val in [
            "none",
            "NONE",
            "No",
            "ninguno",
            "NINGUNA",
            "UnKnOwN",
            "DESCONOCIDO",
            "Desconocida",
        ] {
            assert!(is_suppressed_value(val), "val={val:?}");
        }
        for val in ["none.", "no allergy", "unknown value", "nó", "ningun", ""] {
            assert!(!is_suppressed_value(val), "val={val:?}");
        }
    }
}
