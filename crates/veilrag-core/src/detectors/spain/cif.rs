//! Spanish entity NIF/CIF (Código de Identificación Fiscal) detection and control validation.
//!
//! The frozen `T08.2` contract accepts a compact uppercase entity token made of an
//! entity prefix, seven ASCII digits and one control character. This implementation
//! also accepts ASCII case-insensitive prefixes and controls and one optional ASCII
//! hyphen in each of the two NIE-style positions (after the prefix and before the
//! control character), as required by the architecture review. Token boundaries
//! use the shared Unicode alphanumeric run helpers, and no Unicode normalization
//! or non-ASCII case folding is performed.
//!
//! Candidate handling stays bounded: exactly one fixed-length parse is attempted at
//! each Unicode alphanumeric run start, and [`CifDetector`] calls
//! [`ScanContext::record_candidate`](crate::ScanContext::record_candidate) before
//! validating a control character so the scanner budgets bound all work early.

use crate::detector::{Detector, ScanContext, ScanStop};
use crate::detectors::spain::{AlnumRunStarts, es_vat_prefix_len, has_valid_right_boundary};
use crate::finding::{DetectorId, Severity};
use crate::span::Span;

/// Detector for Spanish entity NIF/CIF identifiers validated with a mod-10 control.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CifDetector;

impl CifDetector {
    /// Canonical identifier for the Spanish entity CIF detector.
    pub const ID: DetectorId = crate::detector_id!("cif");

    /// Default severity assigned to Spanish entity CIF findings.
    pub const SEVERITY: Severity = Severity::Medium;
}

impl Detector for CifDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        // A valid finding suppresses a later candidate that starts before its end,
        // mirroring the greedy within-detector overlap policy of the NIE detector.
        let mut min_next_start = 0usize;
        for candidate in iter_cif_candidates(input) {
            if candidate.start < min_next_start {
                continue;
            }
            ctx.record_candidate()?;
            if candidate.has_valid_control() {
                ctx.emit_range(candidate.start, candidate.end)?;
                min_next_start = candidate.end;
            }
        }
        Ok(())
    }
}

/// Number of ASCII digits in the entity body, with leading zeros preserved.
const BODY_DIGITS: usize = 7;

/// Alphabetic control mapping `JABCDEFGHI` for control values `0`–`9`.
const ALPHABETIC_CONTROLS: &[u8; 10] = b"JABCDEFGHI";

/// The three entity prefix control policies of the T08 scanner compatibility contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlPolicy {
    /// `A`, `B`, `E`, `H`: numeric control characters only.
    Numeric,
    /// `N`, `P`, `Q`, `R`, `S`, `W`: alphabetic control characters only.
    Alphabetic,
    /// `C`, `D`, `F`, `G`, `J`, `U`, `V`: either matching control form.
    Either,
}

impl ControlPolicy {
    const fn allows_numeric(self) -> bool {
        matches!(self, Self::Numeric | Self::Either)
    }

    const fn allows_alphabetic(self) -> bool {
        matches!(self, Self::Alphabetic | Self::Either)
    }
}

/// Maps an entity prefix byte to one of the three control policies, case-insensitively.
/// `None` means the byte is not a supported entity prefix.
fn entity_control_policy(prefix: u8) -> Option<ControlPolicy> {
    match prefix.to_ascii_uppercase() {
        b'A' | b'B' | b'E' | b'H' => Some(ControlPolicy::Numeric),
        b'N' | b'P' | b'Q' | b'R' | b'S' | b'W' => Some(ControlPolicy::Alphabetic),
        b'C' | b'D' | b'F' | b'G' | b'J' | b'U' | b'V' => Some(ControlPolicy::Either),
        _ => None,
    }
}

/// Computes the CIF mod-10 control value for exactly seven ASCII digits.
///
/// Digits in even 1-based positions are added unchanged; digits in odd 1-based
/// positions are doubled and their decimal digits are summed. The control value
/// is `(10 - (sum % 10)) % 10`, in `0..=9`. Returns `None` for any other input.
pub fn cif_control_value(digits: &str) -> Option<u8> {
    control_value_bytes(digits.as_bytes())
}

/// Returns the matching `(numeric, alphabetic)` control characters for the body.
///
/// Control value zero therefore maps to `('0', 'J')`. Returns `None` when the
/// body is not exactly seven ASCII decimal digits.
pub fn cif_check_characters(digits: &str) -> Option<(char, char)> {
    let index = usize::from(cif_control_value(digits)?);
    Some((
        char::from(b'0' + index as u8),
        char::from(ALPHABETIC_CONTROLS[index]),
    ))
}

fn control_value_bytes(bytes: &[u8]) -> Option<u8> {
    if bytes.len() != BODY_DIGITS {
        return None;
    }
    let mut sum = 0u32;
    for (index, &byte) in bytes.iter().enumerate() {
        if !byte.is_ascii_digit() {
            return None;
        }
        let digit = u32::from(byte - b'0');
        // Index parity is reversed: 0-based even indices are 1-based odd positions.
        let contribution = if index % 2 == 0 {
            let doubled = digit * 2;
            // Summing the decimal digits of `doubled` equals subtracting 9 above 9.
            if doubled > 9 { doubled - 9 } else { doubled }
        } else {
            digit
        };
        sum += contribution;
    }
    u8::try_from((10 - (sum % 10)) % 10).ok()
}

/// Lazily locates all boundary-valid syntactic entity CIF candidates in `input`.
///
/// A candidate is an optional attached ASCII `ES` VAT prefix, an entity prefix,
/// optional ASCII hyphen, seven ASCII digits, optional ASCII hyphen and one ASCII
/// alphanumeric control character, bounded on both sides by non-alphanumeric
/// Unicode characters (or string edges). Prefix and control case are
/// ASCII-insensitive. Control-value and policy validation is intentionally not
/// performed so callers can inspect syntactic candidates.
pub fn find_cif_candidates(input: &str) -> impl Iterator<Item = Span> + '_ {
    iter_cif_candidates(input)
        .filter_map(|candidate| Span::new(input, candidate.start, candidate.end).ok())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CifCandidate {
    start: usize,
    end: usize,
    control: u8,
    policy: ControlPolicy,
    expected: u8,
}

impl CifCandidate {
    fn has_valid_control(self) -> bool {
        let expected_index = usize::from(self.expected);
        if self.control.is_ascii_digit() {
            return self.policy.allows_numeric() && self.control == b'0' + self.expected;
        }
        if self.control.is_ascii_alphabetic() {
            return self.policy.allows_alphabetic()
                && self.control.to_ascii_uppercase() == ALPHABETIC_CONTROLS[expected_index];
        }
        false
    }
}

fn iter_cif_candidates(input: &str) -> impl Iterator<Item = CifCandidate> + '_ {
    AlnumRunStarts::new(input).filter_map(|start| match_cif_at(input, start))
}

fn match_cif_at(input: &str, start: usize) -> Option<CifCandidate> {
    let rest = input.as_bytes().get(start..)?;
    let mut cursor = es_vat_prefix_len(rest);
    let policy = entity_control_policy(*rest.get(cursor)?)?;

    cursor += 1;
    if *rest.get(cursor)? == b'-' {
        cursor += 1;
    }

    let digits_end = cursor.checked_add(BODY_DIGITS)?;
    let expected = control_value_bytes(rest.get(cursor..digits_end)?)?;
    cursor = digits_end;

    if *rest.get(cursor)? == b'-' {
        cursor += 1;
    }

    let control = *rest.get(cursor)?;
    if !(control.is_ascii_digit() || control.is_ascii_alphabetic()) {
        return None;
    }

    let end = start.checked_add(cursor)?.checked_add(1)?;
    if !has_valid_right_boundary(input, end) {
        return None;
    }

    Some(CifCandidate {
        start,
        end,
        control,
        policy,
        expected,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        ALPHABETIC_CONTROLS, CifDetector, ControlPolicy, cif_check_characters, cif_control_value,
        entity_control_policy, find_cif_candidates,
    };
    use crate::detector::{Detector, IncompleteReason};
    use crate::finding::Severity;
    use crate::scanner::{ScanBudget, ScanStatus, Scanner};

    /// Independent reference: double the 1-based odd positions and sum both decimal
    /// digits of each value explicitly, without the subtract-9 shortcut.
    fn reference_control(bytes: &[u8]) -> Option<u32> {
        if bytes.len() != 7 || !bytes.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let mut sum = 0u32;
        for (index, &byte) in bytes.iter().enumerate() {
            let digit = u32::from(byte - b'0');
            let value = if index % 2 == 0 { digit * 2 } else { digit };
            sum += value / 10 + value % 10;
        }
        Some((10 - (sum % 10)) % 10)
    }

    #[test]
    fn cif_control_value_matches_frozen_bodies_and_independent_reference() {
        assert_eq!(cif_control_value("1234567"), Some(4));
        assert_eq!(cif_control_value("0000124"), Some(8));
        assert_eq!(cif_control_value("0000000"), Some(0));

        // Deterministic exhaustive sweep of 10,000 seven-digit bodies.
        for number in 0..10_000u32 {
            let body = format!("{number:07}");
            assert_eq!(
                cif_control_value(&body).map(u32::from),
                reference_control(body.as_bytes()),
                "control mismatch for body {body}"
            );
        }
    }

    #[test]
    fn cif_control_value_rejects_invalid_bodies() {
        for invalid in ["", "123456", "12345678", "123456A", "1234-67", "١٢٣٤٥٦٧"] {
            assert_eq!(cif_control_value(invalid), None);
            assert_eq!(cif_check_characters(invalid), None);
        }
    }

    #[test]
    fn cif_check_characters_covers_all_ten_control_values() {
        assert_eq!(ALPHABETIC_CONTROLS, b"JABCDEFGHI");
        for number in 0..10_000u32 {
            let body = format!("{number:07}");
            let Some(value) = reference_control(body.as_bytes()) else {
                continue;
            };
            let index = usize::try_from(value).unwrap_or(0);
            assert_eq!(
                cif_check_characters(&body),
                Some((
                    char::from(b'0' + index as u8),
                    char::from(ALPHABETIC_CONTROLS[index])
                )),
                "control character mismatch for body {body}"
            );
        }
        assert_eq!(cif_check_characters("0000000"), Some(('0', 'J')));
        assert_eq!(cif_check_characters("0000124"), Some(('8', 'H')));
        assert_eq!(cif_check_characters("1234567"), Some(('4', 'D')));
    }

    #[test]
    fn entity_prefixes_map_to_exactly_three_policy_groups() {
        let groups: [(&[u8], ControlPolicy); 3] = [
            (b"ABEH", ControlPolicy::Numeric),
            (b"NPQRSW", ControlPolicy::Alphabetic),
            (b"CDFGJUV", ControlPolicy::Either),
        ];
        for (prefixes, expected) in groups {
            for prefix in prefixes.iter().copied() {
                assert_eq!(entity_control_policy(prefix), Some(expected));
                assert_eq!(
                    entity_control_policy(prefix.to_ascii_lowercase()),
                    Some(expected)
                );
            }
        }

        for unsupported in b"KLMXYZ0129".iter().copied().chain([0xC3u8, 0xA9]) {
            assert_eq!(entity_control_policy(unsupported), None);
        }

        assert!(ControlPolicy::Numeric.allows_numeric());
        assert!(!ControlPolicy::Numeric.allows_alphabetic());
        assert!(ControlPolicy::Alphabetic.allows_alphabetic());
        assert!(!ControlPolicy::Alphabetic.allows_numeric());
        assert!(ControlPolicy::Either.allows_numeric());
        assert!(ControlPolicy::Either.allows_alphabetic());
    }

    #[test]
    fn find_cif_candidates_matches_compact_case_hyphens_and_unicode_offsets() {
        type ExpectedCandidate<'a> = (usize, usize, &'a str);
        let cases: &[(&str, &[ExpectedCandidate<'_>])] = &[
            ("", &[]),
            ("A12345674", &[(0, 9, "A12345674")]),
            ("a12345674", &[(0, 9, "a12345674")]),
            ("N1234567d", &[(0, 9, "N1234567d")]),
            ("A-1234567-4", &[(0, 11, "A-1234567-4")]),
            ("A-12345674", &[(0, 10, "A-12345674")]),
            ("A1234567-4", &[(0, 10, "A1234567-4")]),
            ("CIF C0000124H", &[(4, 13, "C0000124H")]),
            ("(C-0000000-J)", &[(1, 12, "C-0000000-J")]),
            ("café A12345674", &[(6, 15, "A12345674")]),
            (
                "CIF A12345674 B12345674 E12345674 H12345674",
                &[
                    (4, 13, "A12345674"),
                    (14, 23, "B12345674"),
                    (24, 33, "E12345674"),
                    (34, 43, "H12345674"),
                ],
            ),
        ];

        for &(input, expected) in cases {
            let actual: Vec<(usize, usize, Option<&str>)> = find_cif_candidates(input)
                .map(|span| (span.start(), span.end(), span.slice(input)))
                .collect();
            let expected_vec: Vec<(usize, usize, Option<&str>)> = expected
                .iter()
                .map(|&(start, end, slice)| (start, end, Some(slice)))
                .collect();
            assert_eq!(actual, expected_vec, "candidate mismatch for {input}");
        }
    }

    #[test]
    fn find_cif_candidates_rejects_bad_boundaries_and_separators() {
        for input in [
            "XA12345674",
            "A12345674X",
            "0A12345674",
            "9A12345674",
            "A12345674Z0",
            "caféA12345674",
            "A12345674é",
            "١A12345674",
            "A12345674١",
            "A 1234567 4",
            "A.1234567.4",
            "A--1234567-4",
            "A-1234567--4",
            "A1234567",
            "A1234567-",
            "A-1234567-",
            "A1234567Ñ",
            "A1234567 ",
        ] {
            assert_eq!(
                find_cif_candidates(input).count(),
                0,
                "unexpected candidate in {input}"
            );
        }
    }

    #[test]
    fn cif_detector_validates_all_three_policy_groups() -> Result<(), Box<dyn std::error::Error>> {
        let detector = CifDetector;
        assert_eq!(detector.id(), CifDetector::ID);
        assert_eq!(detector.id().as_str(), "cif");
        assert_eq!(detector.severity(), Severity::Medium);

        let scanner = Scanner::builder().register(CifDetector).build()?;
        let input =
            "CIF A12345674 N1234567D C12345674 C1234567D A1234567D N12345674 C12345675 C1234567E";
        let report = scanner.scan(input)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 8);

        let actual: Vec<Option<&str>> = report
            .findings()
            .iter()
            .map(|finding| finding.span().slice(input))
            .collect();
        assert_eq!(
            actual,
            vec![
                Some("A12345674"),
                Some("N1234567D"),
                Some("C12345674"),
                Some("C1234567D"),
            ]
        );
        assert!(
            report
                .findings()
                .iter()
                .all(|finding| finding.detector_id() == CifDetector::ID
                    && finding.severity() == Severity::Medium)
        );

        // Case-insensitive and hyphenated forms of the frozen compact tokens.
        let variants = scanner.scan("CIF a-0000000-0 N0000000j C0000000J")?;
        assert!(variants.is_complete());
        let variant_slices: Vec<Option<&str>> = variants
            .findings()
            .iter()
            .map(|finding| finding.span().slice("CIF a-0000000-0 N0000000j C0000000J"))
            .collect();
        assert_eq!(
            variant_slices,
            vec![Some("a-0000000-0"), Some("N0000000j"), Some("C0000000J")]
        );
        Ok(())
    }

    #[test]
    fn cif_detector_suppresses_overlapping_valid_candidates()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(CifDetector).build()?;
        // `C-1234567-D` [0, 11) and `D-1234567-4` [10, 21) share the `D` byte.
        let report = scanner.scan("C-1234567-D-1234567-4")?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 1);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(report.findings()[0].span().as_range(), 0..11);
        Ok(())
    }

    #[test]
    fn cif_detector_recovers_after_invalid_chain_head_and_rejects_repeated_malformed_tokens()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(CifDetector).build()?;
        let report = scanner.scan("A-1234567-D-1234567-4")?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 2);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(report.findings()[0].span().as_range(), 10..21);

        let malformed = "A-".repeat(10_000);
        let report = scanner.scan(&malformed)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 0);
        assert!(report.findings().is_empty());
        Ok(())
    }

    #[test]
    fn cif_detector_enforces_candidate_and_result_budgets() -> Result<(), Box<dyn std::error::Error>>
    {
        let candidate_limited = Scanner::builder()
            .with_budget(ScanBudget::new(2, 10))
            .register(CifDetector)
            .build()?;
        let report = candidate_limited.scan("A1234567D N12345674 A12345674")?;
        assert_eq!(
            report.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(report.candidates_evaluated(), 2);
        assert!(report.findings().is_empty());

        let result_limited = Scanner::builder()
            .with_budget(ScanBudget::new(10, 1))
            .register(CifDetector)
            .build()?;
        let report = result_limited.scan("A12345674 B12345674")?;
        assert_eq!(
            report.status(),
            ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
        );
        assert_eq!(report.candidates_evaluated(), 2);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(report.findings()[0].span().as_range(), 0..9);
        Ok(())
    }

    #[test]
    fn cif_detector_debug_and_report_omit_raw_synthetic_identifier()
    -> Result<(), Box<dyn std::error::Error>> {
        let marker = "A12345674";
        let scanner = Scanner::builder().register(CifDetector).build()?;
        let report = scanner.scan(&format!("CIF {marker}"))?;

        assert_eq!(report.findings().len(), 1);
        assert!(!format!("{CifDetector:?}").contains(marker));
        assert!(!format!("{report:?}").contains(marker));
        assert!(!format!("{report:#?}").contains(marker));
        Ok(())
    }

    #[test]
    fn cif_detector_supports_attached_es_vat_prefix_and_rejects_invalid_variants()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(CifDetector).build()?;

        // Attached ES prefix (all ASCII case combinations, E/S prefixes, hyphens, leading zeros).
        let valid_cases = [
            ("ESA12345674", 0, 11, "ESA12345674"),
            ("esN1234567D", 0, 11, "esN1234567D"),
            ("EsC12345674", 0, 11, "EsC12345674"),
            ("eSC1234567D", 0, 11, "eSC1234567D"),
            ("ESE12345674", 0, 11, "ESE12345674"),
            ("ESS1234567D", 0, 11, "ESS1234567D"),
            ("ESA-1234567-4", 0, 13, "ESA-1234567-4"),
            ("ESA-12345674", 0, 12, "ESA-12345674"),
            ("ESA1234567-4", 0, 12, "ESA1234567-4"),
            ("esE-1234567-4", 0, 13, "esE-1234567-4"),
            ("EsS-1234567-D", 0, 13, "EsS-1234567-D"),
            ("ESC0000000J", 0, 11, "ESC0000000J"),
            ("ESA00000000", 0, 11, "ESA00000000"),
            ("(ESA12345674)", 1, 12, "ESA12345674"),
            ("Café esA12345674 €", 6, 17, "esA12345674"),
            ("cafe\u{0301}ESA12345674", 6, 17, "ESA12345674"),
            ("ESA12345674\u{0301}", 0, 11, "ESA12345674"),
            // Separated ES must NOT be absorbed.
            ("ES A12345674", 3, 12, "A12345674"),
            ("ES-A12345674", 3, 12, "A12345674"),
            ("es A-1234567-4", 3, 14, "A-1234567-4"),
        ];
        for (input, start, end, slice) in valid_cases {
            let report = scanner.scan(input)?;
            assert!(report.is_complete(), "input={input:?}");
            assert_eq!(report.findings().len(), 1, "input={input:?}");
            let span = report.findings()[0].span();
            assert_eq!((span.start(), span.end()), (start, end), "input={input:?}");
            assert_eq!(span.slice(input), Some(slice), "input={input:?}");
        }

        // Rejected boundary/prefix/separator/IBAN negatives (zero candidates).
        for negative in [
            "XESA12345674",
            "ESESA12345674",
            "FRA12345674",
            "éESA12345674",
            "caféESA12345674",
            "ESA12345674é",
            "ESA12345674X",
            "ESA123456740",
            "0ESA12345674",
            "١ESA12345674",
            "\u{0415}SA12345674",
            "ES-1234567-4",
            "ES9121000418450200051332",
        ] {
            assert_eq!(
                find_cif_candidates(negative).count(),
                0,
                "unexpected candidate in {negative:?}"
            );
            let report = scanner.scan(negative)?;
            assert_eq!(report.candidates_evaluated(), 0, "negative={negative:?}");
            assert!(report.findings().is_empty(), "negative={negative:?}");
        }

        // Invalid checksum or control type with ES prefix is evaluated as candidate and rejected.
        let bad_control = scanner.scan("ESA1234567D ESN12345674 ESC12345675 ESC1234567E")?;
        assert!(bad_control.is_complete());
        assert_eq!(bad_control.candidates_evaluated(), 4);
        assert!(bad_control.findings().is_empty());

        // Greedy overlap, chain recovery, fused chain, and candidate budget with ES prefix.
        let overlap = scanner.scan("ESC-1234567-D-1234567-4")?;
        assert_eq!(overlap.candidates_evaluated(), 1);
        assert_eq!(overlap.findings().len(), 1);
        assert_eq!(overlap.findings()[0].span().as_range(), 0..13);

        let recover = scanner.scan("ESA-1234567-D-1234567-4")?;
        assert_eq!(recover.candidates_evaluated(), 2);
        assert_eq!(recover.findings().len(), 1);
        assert_eq!(recover.findings()[0].span().as_range(), 12..23);

        let fused = scanner.scan("C-1234567-ESA12345674")?;
        assert_eq!(fused.candidates_evaluated(), 1);
        assert_eq!(fused.findings().len(), 1);
        assert_eq!(fused.findings()[0].span().as_range(), 10..21);

        let budget_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(2, 10))
            .register(CifDetector)
            .build()?;
        let limited = budget_scanner.scan("ESA1234567D ESN12345674 ESA12345674")?;
        assert_eq!(
            limited.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(limited.candidates_evaluated(), 2);
        assert!(limited.findings().is_empty());
        Ok(())
    }
}
