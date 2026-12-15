//! Spanish DNI (Documento Nacional de Identidad) detection and check-letter validation.

use crate::detector::{Detector, ScanContext, ScanStop};
use crate::detectors::spain::{
    AlnumRunStarts, has_valid_right_boundary, mod23_letter, parse_ascii_digits,
};
use crate::finding::{DetectorId, Severity};
use crate::span::Span;

/// Detector for Spanish DNI identifiers (`[0-9]{8}-?[A-Za-z]`) validated with mod-23.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DniDetector;

impl DniDetector {
    /// Canonical identifier for the Spanish DNI detector.
    pub const ID: DetectorId = crate::detector_id!("dni");

    /// Default severity assigned to Spanish DNI findings.
    pub const SEVERITY: Severity = Severity::High;
}

impl Detector for DniDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        for candidate in iter_dni_candidates(input) {
            ctx.record_candidate()?;
            let expected = mod23_letter(candidate.number);
            if candidate.letter.to_ascii_uppercase() == expected as u8 {
                ctx.emit_range(candidate.start, candidate.end)?;
            }
        }
        Ok(())
    }
}

/// Computes the expected uppercase Spanish DNI check letter for an 8-digit ASCII string.
///
/// Leading zeros are preserved. Returns `None` if `digits` does not consist of
/// exactly 8 ASCII decimal digits (`0`–`9`).
pub fn dni_check_letter(digits: &str) -> Option<char> {
    let bytes = digits.as_bytes();
    if bytes.len() != 8 {
        return None;
    }
    let value = parse_ascii_digits(bytes)?;
    Some(mod23_letter(value))
}

/// Lazily locates all boundary-valid syntactic DNI candidates in `input`.
///
/// Candidates match `[0-9]{8}-?[A-Za-z]` bounded on both sides by non-alphanumeric
/// Unicode characters (or string edges). Check-letter validation is intentionally
/// not performed so callers can inspect syntactic candidates directly.
pub fn find_dni_candidates(input: &str) -> impl Iterator<Item = Span> + '_ {
    iter_dni_candidates(input)
        .filter_map(|candidate| Span::new(input, candidate.start, candidate.end).ok())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DniCandidate {
    start: usize,
    end: usize,
    number: u32,
    letter: u8,
}

fn iter_dni_candidates(input: &str) -> impl Iterator<Item = DniCandidate> + '_ {
    AlnumRunStarts::new(input).filter_map(|start| match_dni_at(input, start))
}

fn match_dni_at(input: &str, start: usize) -> Option<DniCandidate> {
    let rest = input.as_bytes().get(start..)?;
    let number = parse_ascii_digits(rest.get(..8)?)?;
    let (letter_idx, letter) = match *rest.get(8)? {
        b'-' => (9, *rest.get(9)?),
        byte => (8, byte),
    };
    if !letter.is_ascii_alphabetic() {
        return None;
    }
    let end = start + letter_idx + 1;
    if !has_valid_right_boundary(input, end) {
        return None;
    }
    Some(DniCandidate {
        start,
        end,
        number,
        letter,
    })
}

#[cfg(test)]
mod tests {
    use super::{DniDetector, dni_check_letter, find_dni_candidates};
    use crate::detector::{Detector, IncompleteReason};
    use crate::finding::Severity;
    use crate::scanner::{ScanBudget, ScanStatus, Scanner};

    #[test]
    fn dni_check_letter_covers_all_23_remainders_and_boundaries() {
        let expected_table = [
            'T', 'R', 'W', 'A', 'G', 'M', 'Y', 'F', 'P', 'D', 'X', 'B', 'N', 'J', 'Z', 'S', 'Q',
            'V', 'H', 'L', 'C', 'K', 'E',
        ];
        for (remainder, &expected) in expected_table.iter().enumerate() {
            let digits = format!("{remainder:08}");
            assert_eq!(dni_check_letter(&digits), Some(expected));
        }

        // Wrap-around, leading zeros, standard synthetic example, and maximum 8-digit value.
        assert_eq!(dni_check_letter("00000023"), Some('T'));
        assert_eq!(dni_check_letter("00123456"), Some('S'));
        assert_eq!(dni_check_letter("12345678"), Some('Z'));
        assert_eq!(dni_check_letter("99999999"), Some('R'));
    }

    #[test]
    fn dni_check_letter_rejects_invalid_inputs() {
        for invalid in [
            "",
            "1234567",
            "123456789",
            "1234567A",
            "A2345678",
            "1234-678",
            "+1234567",
            "-1234567",
            "1234567 ",
            " 12345678",
            "١٢٣٤٥٦٧٨",
        ] {
            assert_eq!(dni_check_letter(invalid), None);
        }
    }

    #[test]
    fn find_dni_candidates_matches_valid_forms_boundaries_and_utf8_offsets() {
        type ExpectedCandidate<'a> = (usize, usize, &'a str);
        let cases: &[(&str, &[ExpectedCandidate<'_>])] = &[
            ("", &[]),
            ("12345678Z", &[(0, 9, "12345678Z")]),
            ("12345678z", &[(0, 9, "12345678z")]),
            ("12345678-Z", &[(0, 10, "12345678-Z")]),
            ("12345678-z", &[(0, 10, "12345678-z")]),
            (
                "Café 12345678Z € 00000000t",
                &[(6, 15, "12345678Z"), (20, 29, "00000000t")],
            ),
            ("(12345678Z)", &[(1, 10, "12345678Z")]),
            ("DNI=12345678Z", &[(4, 13, "12345678Z")]),
            ("DNI_12345678Z", &[(4, 13, "12345678Z")]),
            ("DNI:12345678-Z.", &[(4, 14, "12345678-Z")]),
            ("😀12345678Z😀", &[(4, 13, "12345678Z")]),
            ("00000010-12345678Z", &[(9, 18, "12345678Z")]),
            (
                "12345678Z-00000000T",
                &[(0, 9, "12345678Z"), (10, 19, "00000000T")],
            ),
            (
                "12345678-Z-12345678Z",
                &[(0, 10, "12345678-Z"), (11, 20, "12345678Z")],
            ),
            ("ID 12345678A", &[(3, 12, "12345678A")]),
        ];

        for &(input, expected) in cases {
            let actual: Vec<(usize, usize, Option<&str>)> = find_dni_candidates(input)
                .map(|span| (span.start(), span.end(), span.slice(input)))
                .collect();
            let expected_vec: Vec<(usize, usize, Option<&str>)> = expected
                .iter()
                .map(|&(start, end, slice)| (start, end, Some(slice)))
                .collect();
            assert_eq!(actual, expected_vec);
        }
    }

    #[test]
    fn find_dni_candidates_rejects_embedded_alphanumeric_and_bad_separators() {
        for input in [
            "A12345678Z",
            "012345678Z",
            "12345678Z9",
            "12345678ZA",
            "café12345678Z",
            "12345678Zé",
            "١12345678Z",
            "12345678Z١",
            "12345678 Z",
            "12345678--Z",
            "12.345.678Z",
            "12345678-",
            "12345678",
            "1234567",
            "12345678Ñ",
        ] {
            assert_eq!(find_dni_candidates(input).count(), 0);
        }
    }

    #[test]
    fn dni_detector_validates_checksum_and_rejects_wrong_or_excluded_letters()
    -> Result<(), Box<dyn std::error::Error>> {
        let detector = DniDetector;
        assert_eq!(detector.id(), DniDetector::ID);
        assert_eq!(detector.id().as_str(), "dni");
        assert_eq!(detector.severity(), Severity::High);

        let scanner = Scanner::builder().register(DniDetector).build()?;

        let valid_report = scanner.scan("Café 12345678Z 00123456-s 00000000t")?;
        assert!(valid_report.is_complete());
        assert_eq!(valid_report.candidates_evaluated(), 3);
        let ranges: Vec<(usize, usize)> = valid_report
            .findings()
            .iter()
            .map(|f| (f.span().start(), f.span().end()))
            .collect();
        assert_eq!(ranges, vec![(6, 15), (16, 26), (27, 36)]);
        assert!(
            valid_report
                .findings()
                .iter()
                .all(|f| f.detector_id() == DniDetector::ID && f.severity() == Severity::High)
        );

        // Wrong letter and excluded letters (I, O, U) are evaluated as candidates but not emitted.
        let invalid_report = scanner
            .scan("ID 12345678A 12345678I 12345678O 12345678U 12345678i 12345678o 12345678u")?;
        assert!(invalid_report.is_complete());
        assert_eq!(invalid_report.candidates_evaluated(), 7);
        assert!(invalid_report.findings().is_empty());
        Ok(())
    }

    #[test]
    fn dni_detector_enforces_candidate_and_result_budgets() -> Result<(), Box<dyn std::error::Error>>
    {
        // Invalid candidates consume candidate budget before reaching a later valid DNI.
        let candidate_limited = Scanner::builder()
            .with_budget(ScanBudget::new(2, 10))
            .register(DniDetector)
            .build()?;
        let report = candidate_limited.scan("12345678A 12345678B 12345678Z")?;
        assert_eq!(
            report.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(report.candidates_evaluated(), 2);
        assert!(report.findings().is_empty());

        // Result budget stops scanning when finding limit is exceeded.
        let result_limited = Scanner::builder()
            .with_budget(ScanBudget::new(10, 1))
            .register(DniDetector)
            .build()?;
        let report = result_limited.scan("12345678Z 00000000T")?;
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
    fn dni_detector_debug_and_report_omit_raw_synthetic_identifier()
    -> Result<(), Box<dyn std::error::Error>> {
        let marker = "12345678Z";
        let scanner = Scanner::builder().register(DniDetector).build()?;
        let report = scanner.scan(&format!("ID {marker}"))?;

        assert_eq!(report.findings().len(), 1);
        let detector_debug = format!("{DniDetector:?}");
        let report_debug = format!("{report:?}");
        let report_alt_debug = format!("{report:#?}");

        assert!(!detector_debug.contains(marker));
        assert!(!report_debug.contains(marker));
        assert!(!report_alt_debug.contains(marker));
        Ok(())
    }
}
