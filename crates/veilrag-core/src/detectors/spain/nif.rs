//! Spanish personal NIF K/L/M detection and mod-23 check-letter validation.

use crate::detector::{Detector, ScanContext, ScanStop};
use crate::detectors::spain::{
    AlnumRunStarts, es_vat_prefix_len, has_valid_right_boundary, mod23_letter, parse_ascii_digits,
};
use crate::finding::{DetectorId, Severity};
use crate::span::Span;

/// Detector for Spanish personal NIF identifiers (`(?:[Ee][Ss])?[KLMklm]-?[0-9]{7}-?[A-Za-z]`)
/// validated with the personal mod-23 check letter.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NifDetector;

impl NifDetector {
    /// Canonical identifier for the Spanish personal NIF K/L/M detector.
    pub const ID: DetectorId = crate::detector_id!("nif");

    /// Default severity assigned to Spanish personal NIF K/L/M findings.
    pub const SEVERITY: Severity = Severity::High;
}

impl Detector for NifDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        let mut min_next_start = 0usize;
        for candidate in iter_nif_candidates(input) {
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

const fn nif_prefix_byte(byte: u8) -> bool {
    matches!(byte, b'K' | b'k' | b'L' | b'l' | b'M' | b'm')
}

/// Computes the expected uppercase Spanish personal NIF K/L/M check letter.
///
/// `prefix_and_digits` must be an ASCII `K`/`L`/`M` prefix (case-insensitive)
/// followed by exactly seven ASCII decimal digits. Leading zeros are preserved,
/// and the prefix contributes no numeric weight: the seven digits alone are
/// reduced modulo 23 against `TRWAGMYFPDXBNJZSQVHLCKE`.
pub fn nif_check_letter(prefix_and_digits: &str) -> Option<char> {
    let bytes = prefix_and_digits.as_bytes();
    if bytes.len() != 8 {
        return None;
    }
    if !nif_prefix_byte(*bytes.first()?) {
        return None;
    }
    let number = parse_ascii_digits(bytes.get(1..8)?)?;
    Some(mod23_letter(number))
}

/// Lazily locates all boundary-valid syntactic personal NIF K/L/M candidates in `input`.
///
/// Candidates match `(?:[Ee][Ss])?[KLMklm]-?[0-9]{7}-?[A-Za-z]` bounded on both sides by
/// non-alphanumeric Unicode characters (or string edges). Check-letter validation
/// is intentionally not performed so callers can inspect syntactic candidates directly.
///
/// On hyphen-chained inputs where a candidate's trailing letter is also a K/L/M
/// prefix (for example `"K-1234567-L-1234567-L"`), returned candidate spans may
/// overlap by that shared byte; [`NifDetector`] greedily skips overlapping
/// candidates only after emitting a checksum-valid finding.
pub fn find_nif_candidates(input: &str) -> impl Iterator<Item = Span> + '_ {
    iter_nif_candidates(input)
        .filter_map(|candidate| Span::new(input, candidate.start, candidate.end).ok())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NifCandidate {
    start: usize,
    end: usize,
    number: u32,
    letter: u8,
}

fn iter_nif_candidates(input: &str) -> impl Iterator<Item = NifCandidate> + '_ {
    AlnumRunStarts::new(input).filter_map(|start| match_nif_at(input, start))
}

fn match_nif_at(input: &str, start: usize) -> Option<NifCandidate> {
    let rest = input.as_bytes().get(start..)?;
    let mut cursor = es_vat_prefix_len(rest);
    if !nif_prefix_byte(*rest.get(cursor)?) {
        return None;
    }

    cursor += 1;
    if *rest.get(cursor)? == b'-' {
        cursor += 1;
    }

    let digits_end = cursor.checked_add(7)?;
    let number = parse_ascii_digits(rest.get(cursor..digits_end)?)?;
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

    Some(NifCandidate {
        start,
        end,
        number,
        letter,
    })
}

#[cfg(test)]
mod tests {
    use super::{NifDetector, find_nif_candidates, nif_check_letter};
    use crate::detector::{Detector, IncompleteReason};
    use crate::detectors::spain::{DniDetector, NieDetector};
    use crate::finding::Severity;
    use crate::scanner::{ScanBudget, ScanStatus, Scanner};

    #[test]
    fn nif_check_letter_covers_personal_mod23_remainders_prefixes_and_case() {
        let expected_table = [
            'T', 'R', 'W', 'A', 'G', 'M', 'Y', 'F', 'P', 'D', 'X', 'B', 'N', 'J', 'Z', 'S', 'Q',
            'V', 'H', 'L', 'C', 'K', 'E',
        ];
        for (remainder, &expected) in expected_table.iter().enumerate() {
            let digits = format!("{remainder:07}");
            for prefix in ['K', 'L', 'M', 'k', 'l', 'm'] {
                let value = format!("{prefix}{digits}");
                assert_eq!(nif_check_letter(&value), Some(expected), "input={value:?}");
            }
        }

        // Leading zeros, fixture bodies, and extreme seven-digit values.
        assert_eq!(nif_check_letter("K0000000"), Some('T'));
        assert_eq!(nif_check_letter("L0000000"), Some('T'));
        assert_eq!(nif_check_letter("M0000123"), Some('P'));
        assert_eq!(nif_check_letter("K1234567"), Some('L'));
        assert_eq!(nif_check_letter("L1234567"), Some('L'));
        assert_eq!(nif_check_letter("M1234567"), Some('L'));
        assert_eq!(nif_check_letter("K9999999"), Some('J'));

        for invalid in [
            "",
            "K123456",
            "K12345678",
            "A1234567",
            "T1234567",
            "X1234567",
            "I1234567",
            "01234567",
            "K123456A",
            "K-123456",
            "K١٢٣٤٥٦٧",
            "Ñ1234567",
        ] {
            assert_eq!(nif_check_letter(invalid), None, "input={invalid:?}");
        }
    }

    #[test]
    fn find_nif_candidates_matches_compact_hyphenated_lowercase_and_utf8_offsets() {
        type ExpectedCandidate<'a> = (usize, usize, &'a str);
        let cases: &[(&str, &[ExpectedCandidate<'_>])] = &[
            ("", &[]),
            ("K1234567L", &[(0, 9, "K1234567L")]),
            ("k1234567l", &[(0, 9, "k1234567l")]),
            ("L1234567-L", &[(0, 10, "L1234567-L")]),
            ("L-1234567L", &[(0, 10, "L-1234567L")]),
            ("M-1234567-L", &[(0, 11, "M-1234567-L")]),
            ("m-1234567-l", &[(0, 11, "m-1234567-l")]),
            (
                "NIF K1234567L L1234567L M1234567L",
                &[
                    (4, 13, "K1234567L"),
                    (14, 23, "L1234567L"),
                    (24, 33, "M1234567L"),
                ],
            ),
            ("(K1234567L)", &[(1, 10, "K1234567L")]),
            ("K1234567L-", &[(0, 9, "K1234567L")]),
            ("Café K1234567L €", &[(6, 15, "K1234567L")]),
            (
                "cafe\u{0301}K1234567L K1234567L\u{0301}",
                &[(6, 15, "K1234567L"), (16, 25, "K1234567L")],
            ),
            (
                "K-1234567-L-1234567-L",
                &[(0, 11, "K-1234567-L"), (10, 21, "L-1234567-L")],
            ),
        ];

        for &(input, expected) in cases {
            let actual: Vec<(usize, usize, Option<&str>)> = find_nif_candidates(input)
                .map(|span| (span.start(), span.end(), span.slice(input)))
                .collect();
            let expected_vec: Vec<(usize, usize, Option<&str>)> = expected
                .iter()
                .map(|&(start, end, slice)| (start, end, Some(slice)))
                .collect();
            assert_eq!(actual, expected_vec, "input={input:?}");
        }
    }

    #[test]
    fn find_nif_candidates_rejects_invalid_boundaries_prefixes_and_separators() {
        for input in [
            "XK1234567L",
            "K1234567L0",
            "1K1234567L",
            "K1234567LA",
            "K1234567LÑ",
            "AK1234567L",
            "K--1234567-L",
            "K-1234567--L",
            "K 1234567 L",
            "K.1234567.L",
            "K 1234567L",
            "K1234567 L",
            "K.1234567L",
            "K1234567.L",
            "A1234567L",
            "T1234567L",
            "X1234567A",
            "K123456",
            "K12345678L",
            "K123456A",
            "K1234567",
            "K1234567-",
            "K-1234567",
            "K12345674",
            "K-12345674",
            "caféK1234567L",
            "K1234567Lé",
            "١K1234567L",
            "K1234567L١",
            "Ñ1234567L",
            "K1234567Ñ",
            "K1234567_",
        ] {
            assert_eq!(find_nif_candidates(input).count(), 0, "input={input:?}");
        }
    }

    #[test]
    fn nif_detector_validates_checksums_prefixes_hyphens_and_severity()
    -> Result<(), Box<dyn std::error::Error>> {
        let detector = NifDetector;
        assert_eq!(detector.id(), NifDetector::ID);
        assert_eq!(detector.id().as_str(), "nif");
        assert_eq!(detector.severity(), Severity::High);

        let scanner = Scanner::builder().register(NifDetector).build()?;

        let compact = scanner.scan("NIF K1234567L L1234567L M1234567L")?;
        assert!(compact.is_complete());
        assert_eq!(compact.candidates_evaluated(), 3);
        assert_eq!(compact.findings().len(), 3);
        let compact_ranges: Vec<(usize, usize)> = compact
            .findings()
            .iter()
            .map(|finding| (finding.span().start(), finding.span().end()))
            .collect();
        assert_eq!(compact_ranges, vec![(4, 13), (14, 23), (24, 33)]);
        assert!(
            compact
                .findings()
                .iter()
                .all(|finding| finding.detector_id() == NifDetector::ID
                    && finding.severity() == Severity::High)
        );

        let leading_zeros = scanner.scan("NIF K0000123P L0000123P M0000123P")?;
        assert!(leading_zeros.is_complete());
        assert_eq!(leading_zeros.candidates_evaluated(), 3);
        assert_eq!(leading_zeros.findings().len(), 3);

        let zero_value = scanner.scan("NIF K0000000T L0000000T M0000000T")?;
        assert!(zero_value.is_complete());
        assert_eq!(zero_value.candidates_evaluated(), 3);
        assert_eq!(zero_value.findings().len(), 3);

        let hyphen_lowercase =
            scanner.scan("NIF k-1234567-l L-1234567-l m1234567-L M-1234567l K1234567l")?;
        assert!(hyphen_lowercase.is_complete());
        assert_eq!(hyphen_lowercase.candidates_evaluated(), 5);
        let hyphen_ranges: Vec<(usize, usize)> = hyphen_lowercase
            .findings()
            .iter()
            .map(|finding| (finding.span().start(), finding.span().end()))
            .collect();
        assert_eq!(
            hyphen_ranges,
            vec![(4, 15), (16, 27), (28, 38), (39, 49), (50, 59)]
        );

        let wrong_checksum = scanner.scan("NIF K1234567T L1234567A M1234567E")?;
        assert!(wrong_checksum.is_complete());
        assert_eq!(wrong_checksum.candidates_evaluated(), 3);
        assert!(wrong_checksum.findings().is_empty());

        let mutations =
            scanner.scan("NIF K1234567L K1234568L K1234567A L1234567L L1234568L M1234567E")?;
        assert!(mutations.is_complete());
        assert_eq!(mutations.candidates_evaluated(), 6);
        let mutation_ranges: Vec<(usize, usize)> = mutations
            .findings()
            .iter()
            .map(|finding| (finding.span().start(), finding.span().end()))
            .collect();
        assert_eq!(mutation_ranges, vec![(4, 13), (34, 43)]);

        let unicode = scanner.scan("cafe\u{0301}K1234567L K1234567L\u{0301}")?;
        assert!(unicode.is_complete());
        let unicode_ranges: Vec<(usize, usize)> = unicode
            .findings()
            .iter()
            .map(|finding| (finding.span().start(), finding.span().end()))
            .collect();
        assert_eq!(unicode_ranges, vec![(6, 15), (16, 25)]);

        let nfc_attached = scanner.scan("caféK1234567L K1234567Lé")?;
        assert!(nfc_attached.is_complete());
        assert_eq!(nfc_attached.candidates_evaluated(), 0);
        assert!(nfc_attached.findings().is_empty());
        Ok(())
    }

    #[test]
    fn nif_detector_greedily_suppresses_overlapping_valid_candidates()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(NifDetector).build()?;

        let overlapping = scanner.scan("K-1234567-L-1234567-L")?;
        assert!(overlapping.is_complete());
        assert_eq!(overlapping.candidates_evaluated(), 1);
        assert_eq!(overlapping.findings().len(), 1);
        assert_eq!(overlapping.findings()[0].span().as_range(), 0..11);

        let failed_first = scanner.scan("K-1234567-K-1234567-L")?;
        assert!(failed_first.is_complete());
        assert_eq!(failed_first.candidates_evaluated(), 2);
        assert_eq!(failed_first.findings().len(), 1);
        assert_eq!(failed_first.findings()[0].span().as_range(), 10..21);

        let triple = scanner.scan("K-1234567-L-1234567-L-1234567-L")?;
        assert!(triple.is_complete());
        assert_eq!(triple.candidates_evaluated(), 2);
        let triple_ranges: Vec<(usize, usize)> = triple
            .findings()
            .iter()
            .map(|finding| (finding.span().start(), finding.span().end()))
            .collect();
        assert_eq!(triple_ranges, vec![(0, 11), (20, 31)]);

        let adjacent = scanner.scan("K-1234567-L L-1234567-L")?;
        assert!(adjacent.is_complete());
        let adjacent_ranges: Vec<(usize, usize)> = adjacent
            .findings()
            .iter()
            .map(|finding| (finding.span().start(), finding.span().end()))
            .collect();
        assert_eq!(adjacent_ranges, vec![(0, 11), (12, 23)]);
        Ok(())
    }

    #[test]
    fn nif_detector_coexists_with_dni_and_nie_without_extra_findings()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder()
            .register(DniDetector)
            .register(NieDetector)
            .register(NifDetector)
            .build()?;

        let report = scanner.scan("NIF K1234567L L-1234567-l DNI 12345678Z X1234567L")?;
        assert!(report.is_complete());
        let finding_ids: Vec<(&str, usize, usize)> = report
            .findings()
            .iter()
            .map(|finding| {
                (
                    finding.detector_id().as_str(),
                    finding.span().start(),
                    finding.span().end(),
                )
            })
            .collect();
        assert_eq!(
            finding_ids,
            vec![
                ("nif", 4, 13),
                ("nif", 14, 25),
                ("dni", 30, 39),
                ("nie", 40, 49),
            ]
        );
        Ok(())
    }

    #[test]
    fn nif_detector_enforces_candidate_and_result_budgets() -> Result<(), Box<dyn std::error::Error>>
    {
        let candidate_limited = Scanner::builder()
            .with_budget(ScanBudget::new(2, 10))
            .register(NifDetector)
            .build()?;
        let report = candidate_limited.scan("K1234567T L1234567A M1234567E")?;
        assert_eq!(
            report.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(report.candidates_evaluated(), 2);
        assert!(report.findings().is_empty());

        let result_limited = Scanner::builder()
            .with_budget(ScanBudget::new(10, 1))
            .register(NifDetector)
            .build()?;
        let report = result_limited.scan("K1234567L L1234567L")?;
        assert_eq!(
            report.status(),
            ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
        );
        assert_eq!(report.candidates_evaluated(), 2);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(report.findings()[0].span().as_range(), 0..9);

        let benign = candidate_limited.scan("Hola mundo, texto sin identificadores.")?;
        assert_eq!(benign.status(), ScanStatus::Complete);
        assert_eq!(benign.candidates_evaluated(), 0);
        assert!(benign.findings().is_empty());
        Ok(())
    }

    #[test]
    fn nif_candidates_handle_repetitive_malformed_input_without_matches() {
        assert_eq!(find_nif_candidates(&"K--".repeat(10_000)).count(), 0);
        assert_eq!(find_nif_candidates(&"K".repeat(10_000)).count(), 0);
        assert_eq!(find_nif_candidates(&"K1234567".repeat(2_000)).count(), 0);
        assert_eq!(find_nif_candidates(&"A1234567L ".repeat(2_000)).count(), 0);
    }

    #[test]
    fn nif_detector_debug_and_report_omit_raw_synthetic_identifier()
    -> Result<(), Box<dyn std::error::Error>> {
        let marker = "K1234567L";
        let scanner = Scanner::builder().register(NifDetector).build()?;
        let report = scanner.scan(&format!("NIF {marker}"))?;

        assert_eq!(report.findings().len(), 1);
        let rendered = [
            format!("{NifDetector:?}"),
            format!("{report:?}"),
            format!("{report:#?}"),
        ];
        for text in rendered {
            assert!(!text.contains(marker));
        }
        for finding in report.findings() {
            assert!(!format!("{finding:?}").contains(marker));
            assert!(!format!("{finding:#?}").contains(marker));
        }
        Ok(())
    }

    #[test]
    fn nif_detector_supports_attached_es_vat_prefix_and_rejects_invalid_variants()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(NifDetector).build()?;

        let valid_cases = [
            ("ESK1234567L", 0, 11, "ESK1234567L"),
            ("esL1234567l", 0, 11, "esL1234567l"),
            ("EsM1234567L", 0, 11, "EsM1234567L"),
            ("eSK1234567L", 0, 11, "eSK1234567L"),
            ("ESK-1234567-L", 0, 13, "ESK-1234567-L"),
            ("esL-1234567L", 0, 12, "esL-1234567L"),
            ("EsM1234567-l", 0, 12, "EsM1234567-l"),
            ("ESK0000000T", 0, 11, "ESK0000000T"),
            ("ESL0000123P", 0, 11, "ESL0000123P"),
            ("ESM0000123P", 0, 11, "ESM0000123P"),
            ("(eSK1234567L)", 1, 12, "eSK1234567L"),
            ("Café eSK1234567L €", 6, 17, "eSK1234567L"),
            ("cafe\u{0301}ESK1234567L", 6, 17, "ESK1234567L"),
            ("ESK1234567L\u{0301}", 0, 11, "ESK1234567L"),
            // Separated ES must NOT be absorbed.
            ("ES K1234567L", 3, 12, "K1234567L"),
            ("ES-K1234567L", 3, 12, "K1234567L"),
            ("es M-1234567-L", 3, 14, "M-1234567-L"),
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
            "XESK1234567L",
            "ESESK1234567L",
            "FRK1234567L",
            "éESK1234567L",
            "caféESK1234567L",
            "ESK1234567Lé",
            "ESK1234567L0",
            "ESK1234567LA",
            "١ESK1234567L",
            "\u{0415}SK1234567L",
            "ES9121000418450200051332",
        ] {
            assert_eq!(
                find_nif_candidates(negative).count(),
                0,
                "unexpected candidate in {negative:?}"
            );
            let report = scanner.scan(negative)?;
            assert_eq!(report.candidates_evaluated(), 0, "negative={negative:?}");
            assert!(report.findings().is_empty(), "negative={negative:?}");
        }

        // Invalid checksum with ES prefix charges candidate budget and emits nothing.
        let invalid = scanner.scan("ESK1234567T ESL1234567A ESM1234567E")?;
        assert!(invalid.is_complete());
        assert_eq!(invalid.candidates_evaluated(), 3);
        assert!(invalid.findings().is_empty());

        // Greedy overlap, chain recovery, fused chain, and candidate budget with ES prefix.
        let overlap = scanner.scan("ESK-1234567-L-1234567-L")?;
        assert_eq!(overlap.candidates_evaluated(), 1);
        assert_eq!(overlap.findings().len(), 1);
        assert_eq!(overlap.findings()[0].span().as_range(), 0..13);

        let recover = scanner.scan("ESK-1234567-K-1234567-L")?;
        assert_eq!(recover.candidates_evaluated(), 2);
        assert_eq!(recover.findings().len(), 1);
        assert_eq!(recover.findings()[0].span().as_range(), 12..23);

        let fused = scanner.scan("K-1234567-ESK1234567L")?;
        assert_eq!(fused.candidates_evaluated(), 1);
        assert_eq!(fused.findings().len(), 1);
        assert_eq!(fused.findings()[0].span().as_range(), 10..21);

        let budget_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(2, 10))
            .register(NifDetector)
            .build()?;
        let limited = budget_scanner.scan("ESK1234567T ESL1234567A ESM1234567L")?;
        assert_eq!(
            limited.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(limited.candidates_evaluated(), 2);
        assert!(limited.findings().is_empty());
        Ok(())
    }
}
