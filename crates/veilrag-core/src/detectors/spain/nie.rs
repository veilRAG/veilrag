//! Spanish NIE (Número de Identidad de Extranjero) detection and check-letter validation.

use crate::detector::{Detector, ScanContext, ScanStop};
use crate::detectors::spain::{
    AlnumRunStarts, es_vat_prefix_len, has_valid_right_boundary, mod23_letter, parse_ascii_digits,
};
use crate::finding::{DetectorId, Severity};
use crate::span::Span;

/// Detector for Spanish NIE identifiers (`(?:[Ee][Ss])?[XYZxyz]-?[0-9]{7}-?[A-Za-z]`) validated with mod-23.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NieDetector;

impl NieDetector {
    /// Canonical identifier for the Spanish NIE detector.
    pub const ID: DetectorId = crate::detector_id!("nie");

    /// Default severity assigned to Spanish NIE findings.
    pub const SEVERITY: Severity = Severity::High;
}

impl Detector for NieDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        let mut min_next_start = 0usize;
        for candidate in iter_nie_candidates(input) {
            if candidate.start < min_next_start {
                continue;
            }
            ctx.record_candidate()?;
            let expected = mod23_letter(candidate.number);
            if candidate.letter.to_ascii_uppercase() == expected as u8 {
                ctx.emit_range(candidate.start, candidate.end)?;
                min_next_start = candidate.end;
            }
        }
        Ok(())
    }
}

/// Normalizes a Spanish NIE prefix (`X`/`Y`/`Z`, case-insensitive) to its leading digit.
///
/// Maps `'X' | 'x' => '0'`, `'Y' | 'y' => '1'`, and `'Z' | 'z' => '2'`.
/// Returns `None` for any other character.
pub const fn normalize_nie_prefix(prefix: char) -> Option<char> {
    match prefix {
        'X' | 'x' => Some('0'),
        'Y' | 'y' => Some('1'),
        'Z' | 'z' => Some('2'),
        _ => None,
    }
}

const fn nie_prefix_digit(byte: u8) -> Option<u32> {
    match byte {
        b'X' | b'x' => Some(0),
        b'Y' | b'y' => Some(1),
        b'Z' | b'z' => Some(2),
        _ => None,
    }
}

/// Computes the expected uppercase Spanish NIE check letter for a prefix plus 7 ASCII digits.
///
/// Leading zeros are preserved after prefix normalization. Returns `None` if
/// `prefix_and_digits` is not an ASCII NIE prefix (`X`/`Y`/`Z`, case-insensitive)
/// followed by exactly 7 ASCII decimal digits.
pub fn nie_check_letter(prefix_and_digits: &str) -> Option<char> {
    let bytes = prefix_and_digits.as_bytes();
    if bytes.len() != 8 {
        return None;
    }
    let prefix_digit = nie_prefix_digit(*bytes.first()?)?;
    let tail = parse_ascii_digits(bytes.get(1..8)?)?;
    Some(mod23_letter(prefix_digit * 10_000_000 + tail))
}

/// Lazily locates all boundary-valid syntactic NIE candidates in `input`.
///
/// Candidates match `(?:[Ee][Ss])?[XYZxyz]-?[0-9]{7}-?[A-Za-z]` bounded on both sides by
/// non-alphanumeric Unicode characters (or string edges). Check-letter validation
/// is intentionally not performed so callers can inspect syntactic candidates directly.
///
/// On hyphen-chained inputs where a candidate's trailing letter is also a NIE prefix
/// (for example `"X-1234567-X-1234567-L"`), returned candidate spans may overlap by
/// that shared byte; [`NieDetector`] greedily skips overlapping candidates only after
/// emitting a checksum-valid finding.
pub fn find_nie_candidates(input: &str) -> impl Iterator<Item = Span> + '_ {
    iter_nie_candidates(input)
        .filter_map(|candidate| Span::new(input, candidate.start, candidate.end).ok())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NieCandidate {
    start: usize,
    end: usize,
    number: u32,
    letter: u8,
}

fn iter_nie_candidates(input: &str) -> impl Iterator<Item = NieCandidate> + '_ {
    AlnumRunStarts::new(input).filter_map(|start| match_nie_at(input, start))
}

fn match_nie_at(input: &str, start: usize) -> Option<NieCandidate> {
    let rest = input.as_bytes().get(start..)?;
    let mut cursor = es_vat_prefix_len(rest);
    let prefix_digit = nie_prefix_digit(*rest.get(cursor)?)?;

    cursor += 1;
    if *rest.get(cursor)? == b'-' {
        cursor += 1;
    }

    let digits_end = cursor.checked_add(7)?;
    let tail = parse_ascii_digits(rest.get(cursor..digits_end)?)?;
    cursor = digits_end;

    if *rest.get(cursor)? == b'-' {
        cursor += 1;
    }

    let letter = *rest.get(cursor)?;
    if !letter.is_ascii_alphabetic() {
        return None;
    }

    let end = start.checked_add(cursor)?.checked_add(1)?;
    if !has_valid_right_boundary(input, end) {
        return None;
    }

    Some(NieCandidate {
        start,
        end,
        number: prefix_digit * 10_000_000 + tail,
        letter,
    })
}

#[cfg(test)]
mod tests {
    use super::{NieDetector, find_nie_candidates, nie_check_letter, normalize_nie_prefix};
    use crate::detector::{Detector, IncompleteReason};
    use crate::detectors::spain::DniDetector;
    use crate::finding::Severity;
    use crate::scanner::{ScanBudget, ScanStatus, Scanner};

    #[test]
    fn normalize_nie_prefix_handles_supported_and_unsupported_chars() {
        assert_eq!(normalize_nie_prefix('X'), Some('0'));
        assert_eq!(normalize_nie_prefix('x'), Some('0'));
        assert_eq!(normalize_nie_prefix('Y'), Some('1'));
        assert_eq!(normalize_nie_prefix('y'), Some('1'));
        assert_eq!(normalize_nie_prefix('Z'), Some('2'));
        assert_eq!(normalize_nie_prefix('z'), Some('2'));

        for unsupported in ['A', 'W', 'K', 'L', 'M', '0', 'Ñ', ' '] {
            assert_eq!(normalize_nie_prefix(unsupported), None);
        }
    }

    #[test]
    fn nie_check_letter_covers_prefixes_leading_zeros_case_and_extremes() {
        // Leading zeros
        assert_eq!(nie_check_letter("X0000000"), Some('T'));
        assert_eq!(nie_check_letter("Y0000000"), Some('Z'));
        assert_eq!(nie_check_letter("Z0000000"), Some('M'));

        // Typical values
        assert_eq!(nie_check_letter("X1234567"), Some('L'));
        assert_eq!(nie_check_letter("Y1234567"), Some('X'));
        assert_eq!(nie_check_letter("Z1234567"), Some('R'));

        // Lowercase prefixes
        assert_eq!(nie_check_letter("x1234567"), Some('L'));
        assert_eq!(nie_check_letter("y1234567"), Some('X'));
        assert_eq!(nie_check_letter("z1234567"), Some('R'));

        // Maximum values
        assert_eq!(nie_check_letter("X9999999"), Some('J'));
        assert_eq!(nie_check_letter("Y9999999"), Some('G'));
        assert_eq!(nie_check_letter("Z9999999"), Some('H'));

        // Invalid lengths, prefixes, and digits
        for invalid in [
            "",
            "X123456",
            "X12345678",
            "W1234567",
            "A1234567",
            "01234567",
            "Ñ123456",
            "X123456A",
            "X-123456",
            "X١٢٣٤٥٦٧",
        ] {
            assert_eq!(nie_check_letter(invalid), None);
        }
    }

    #[test]
    fn find_nie_candidates_matches_valid_forms_boundaries_and_utf8_offsets() {
        type ExpectedCandidate<'a> = (usize, usize, &'a str);
        let cases: &[(&str, &[ExpectedCandidate<'_>])] = &[
            ("", &[]),
            ("X1234567L", &[(0, 9, "X1234567L")]),
            ("x1234567l", &[(0, 9, "x1234567l")]),
            ("X-1234567-L", &[(0, 11, "X-1234567-L")]),
            ("X-1234567L", &[(0, 10, "X-1234567L")]),
            ("X1234567-L", &[(0, 10, "X1234567-L")]),
            ("NIE_Y-1234567-x", &[(4, 15, "Y-1234567-x")]),
            ("(Z1234567-R)", &[(1, 11, "Z1234567-R")]),
            (
                "Café X1234567L € y-1234567-x",
                &[(6, 15, "X1234567L"), (20, 31, "y-1234567-x")],
            ),
            (
                "X-1234567-X-1234567-L",
                &[(0, 11, "X-1234567-X"), (10, 21, "X-1234567-L")],
            ),
            (
                "X-1234567-X-1234567L",
                &[(0, 11, "X-1234567-X"), (10, 20, "X-1234567L")],
            ),
            ("X-1234567-X1234567L", &[(10, 19, "X1234567L")]),
        ];

        for &(input, expected) in cases {
            let actual: Vec<(usize, usize, Option<&str>)> = find_nie_candidates(input)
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
    fn find_nie_candidates_rejects_invalid_boundaries_prefixes_and_separators() {
        for input in [
            "X--1234567-L",
            "X-1234567--L",
            "X 1234567 L",
            "X1234567 L",
            "W1234567L",
            "X12345678Z",
            "AX1234567L",
            "X1234567L0",
            "caféX1234567L",
            "X1234567Ló",
            "١X1234567L",
            "X-1234567-",
            "X-1234567",
            "X",
            "Ñ1234567L",
            "X1234567Ñ",
            "X-1234567-1",
            "X-1234567-12345678Z",
        ] {
            assert_eq!(find_nie_candidates(input).count(), 0);
        }
    }

    #[test]
    fn nie_detector_recovers_after_failed_chained_candidate_and_avoids_overlaps()
    -> Result<(), Box<dyn std::error::Error>> {
        let detector = NieDetector;
        assert_eq!(detector.id(), NieDetector::ID);
        assert_eq!(detector.id().as_str(), "nie");
        assert_eq!(detector.severity(), Severity::High);

        let scanner = Scanner::builder().register(NieDetector).build()?;

        // Failed first candidate X-1234567-X must not suppress valid X-1234567-L.
        let chained_a = scanner.scan("X-1234567-X-1234567-L")?;
        assert!(chained_a.is_complete());
        assert_eq!(chained_a.candidates_evaluated(), 2);
        assert_eq!(chained_a.findings().len(), 1);
        assert_eq!(chained_a.findings()[0].span().as_range(), 10..21);

        let chained_b = scanner.scan("X-1234567-X-1234567L")?;
        assert!(chained_b.is_complete());
        assert_eq!(chained_b.candidates_evaluated(), 2);
        assert_eq!(chained_b.findings().len(), 1);
        assert_eq!(chained_b.findings()[0].span().as_range(), 10..20);

        let chained_c = scanner.scan("X-1234567-X1234567L")?;
        assert!(chained_c.is_complete());
        assert_eq!(chained_c.candidates_evaluated(), 1);
        assert_eq!(chained_c.findings().len(), 1);
        assert_eq!(chained_c.findings()[0].span().as_range(), 10..19);

        // Two overlapping valid NIEs (Y-1234567-X and X-1234567-L share the middle 'X'):
        // only the first non-overlapping valid NIE is emitted.
        let overlapping = scanner.scan("Y-1234567-X-1234567-L")?;
        assert!(overlapping.is_complete());
        assert_eq!(overlapping.candidates_evaluated(), 1);
        assert_eq!(overlapping.findings().len(), 1);
        assert_eq!(overlapping.findings()[0].span().as_range(), 0..11);

        // 3-segment chain: Y-1234567-X (valid, [0, 11)) suppresses overlapping X-1234567-X
        // ([10, 21)), and then the disjoint valid X-1234567-L ([20, 31)) is still emitted.
        let triple_chain = scanner.scan("Y-1234567-X-1234567-X-1234567-L")?;
        assert!(triple_chain.is_complete());
        assert_eq!(triple_chain.candidates_evaluated(), 2);
        let triple_ranges: Vec<(usize, usize)> = triple_chain
            .findings()
            .iter()
            .map(|f| (f.span().start(), f.span().end()))
            .collect();
        assert_eq!(triple_ranges, vec![(0, 11), (20, 31)]);

        // Adjacent non-overlapping valid NIEs are both emitted.
        let adjacent = scanner.scan("Y-1234567-X-X-1234567-L")?;
        assert!(adjacent.is_complete());
        let ranges: Vec<(usize, usize)> = adjacent
            .findings()
            .iter()
            .map(|f| (f.span().start(), f.span().end()))
            .collect();
        assert_eq!(ranges, vec![(0, 11), (12, 23)]);
        Ok(())
    }

    #[test]
    fn nie_detector_rejects_wrong_letters_and_produces_no_extra_dni_finding()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder()
            .register(DniDetector)
            .register(NieDetector)
            .build()?;

        let valid_report = scanner.scan("Café X1234567L Y-1234567-X Z-1234567R x1234567-l")?;
        assert!(valid_report.is_complete());
        assert_eq!(valid_report.findings().len(), 4);
        assert!(
            valid_report
                .findings()
                .iter()
                .all(|f| f.detector_id() == NieDetector::ID && f.severity() == Severity::High)
        );

        let invalid_report = scanner.scan("X1234567A Y1234567I Z1234567O X1234567U")?;
        assert!(invalid_report.is_complete());
        assert_eq!(invalid_report.candidates_evaluated(), 4);
        assert!(invalid_report.findings().is_empty());
        Ok(())
    }

    #[test]
    fn nie_detector_enforces_budgets_and_omits_raw_identifier_in_debug()
    -> Result<(), Box<dyn std::error::Error>> {
        let candidate_limited = Scanner::builder()
            .with_budget(ScanBudget::new(2, 10))
            .register(NieDetector)
            .build()?;
        let report = candidate_limited.scan("X1234567A Y1234567A Z1234567R")?;
        assert_eq!(
            report.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(report.candidates_evaluated(), 2);
        assert!(report.findings().is_empty());

        let result_limited = Scanner::builder()
            .with_budget(ScanBudget::new(10, 1))
            .register(NieDetector)
            .build()?;
        let report = result_limited.scan("X1234567L Y1234567X")?;
        assert_eq!(
            report.status(),
            ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
        );
        assert_eq!(report.candidates_evaluated(), 2);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(report.findings()[0].span().as_range(), 0..9);

        let marker = "X1234567L";
        let scanner = Scanner::builder().register(NieDetector).build()?;
        let privacy_report = scanner.scan(&format!("NIE {marker}"))?;
        assert_eq!(privacy_report.findings().len(), 1);
        assert!(!format!("{NieDetector:?}").contains(marker));
        assert!(!format!("{privacy_report:?}").contains(marker));
        assert!(!format!("{privacy_report:#?}").contains(marker));
        Ok(())
    }

    #[test]
    fn nie_detector_supports_attached_es_vat_prefix_and_rejects_invalid_variants()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(NieDetector).build()?;

        let valid_cases = [
            ("ESX1234567L", 0, 11, "ESX1234567L"),
            ("esX1234567L", 0, 11, "esX1234567L"),
            ("EsY1234567X", 0, 11, "EsY1234567X"),
            ("eSZ1234567R", 0, 11, "eSZ1234567R"),
            ("ESX-1234567-L", 0, 13, "ESX-1234567-L"),
            ("esY-1234567x", 0, 12, "esY-1234567x"),
            ("EsZ1234567-r", 0, 12, "EsZ1234567-r"),
            ("ESX0000000T", 0, 11, "ESX0000000T"),
            ("ESY0000000Z", 0, 11, "ESY0000000Z"),
            ("ESZ0000000M", 0, 11, "ESZ0000000M"),
            ("(esX1234567L)", 1, 12, "esX1234567L"),
            ("Café esX1234567L €", 6, 17, "esX1234567L"),
            ("cafe\u{0301}ESX1234567L", 6, 17, "ESX1234567L"),
            ("ESX1234567L\u{0301}", 0, 11, "ESX1234567L"),
            // Separated ES must NOT be absorbed.
            ("ES X1234567L", 3, 12, "X1234567L"),
            ("ES-X1234567L", 3, 12, "X1234567L"),
            ("es X-1234567-L", 3, 14, "X-1234567-L"),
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
            "XESX1234567L",
            "ESESX1234567L",
            "FRX1234567L",
            "éESX1234567L",
            "caféESX1234567L",
            "ESX1234567Ló",
            "ESX1234567L0",
            "ESX1234567LA",
            "ESX12345678Z",
            "١ESX1234567L",
            "\u{0415}SX1234567L",
            "ES9121000418450200051332",
        ] {
            assert_eq!(
                find_nie_candidates(negative).count(),
                0,
                "unexpected candidate in {negative:?}"
            );
            let report = scanner.scan(negative)?;
            assert_eq!(report.candidates_evaluated(), 0, "negative={negative:?}");
            assert!(report.findings().is_empty(), "negative={negative:?}");
        }

        // Invalid checksum with ES prefix charges candidate budget and emits nothing.
        let invalid = scanner.scan("ESX1234567A ESY1234567I ESZ1234567O")?;
        assert!(invalid.is_complete());
        assert_eq!(invalid.candidates_evaluated(), 3);
        assert!(invalid.findings().is_empty());

        // Greedy overlap, chain recovery, fused chain, and candidate budget with ES prefix.
        let overlap = scanner.scan("ESY-1234567-X-1234567-L")?;
        assert_eq!(overlap.candidates_evaluated(), 1);
        assert_eq!(overlap.findings().len(), 1);
        assert_eq!(overlap.findings()[0].span().as_range(), 0..13);

        let recover = scanner.scan("ESX-1234567-X-1234567-L")?;
        assert_eq!(recover.candidates_evaluated(), 2);
        assert_eq!(recover.findings().len(), 1);
        assert_eq!(recover.findings()[0].span().as_range(), 12..23);

        let fused = scanner.scan("X-1234567-ESX1234567L")?;
        assert_eq!(fused.candidates_evaluated(), 1);
        assert_eq!(fused.findings().len(), 1);
        assert_eq!(fused.findings()[0].span().as_range(), 10..21);

        let budget_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(2, 10))
            .register(NieDetector)
            .build()?;
        let limited = budget_scanner.scan("ESX1234567A ESY1234567A ESZ1234567R")?;
        assert_eq!(
            limited.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(limited.candidates_evaluated(), 2);
        assert!(limited.findings().is_empty());
        Ok(())
    }
}
