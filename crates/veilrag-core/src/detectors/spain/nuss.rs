//! Spanish NUSS (Número de la Seguridad Social) detection and mod-97 control validation.

use crate::detector::{Detector, ScanContext, ScanStop};
use crate::detectors::boundary::{
    AlnumRunStarts, follows_ordinal_number, has_valid_left_boundary, has_valid_right_boundary,
    precedes_ordinal_number,
};
use crate::detectors::spain::parse_ascii_digits;
use crate::finding::{DetectorId, Severity};
use crate::span::Span;

/// Detector for Spanish NUSS identifiers (12 digits, compact or grouped at 2+8+2 boundaries)
/// validated by the TGSS code table and mod-97 control digits.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NussDetector;

impl NussDetector {
    /// Canonical identifier for the Spanish NUSS detector.
    pub const ID: DetectorId = crate::detector_id!("nuss");

    /// Default severity assigned to Spanish NUSS findings.
    pub const SEVERITY: Severity = Severity::High;
}

impl Detector for NussDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        for candidate in iter_nuss_candidates(input) {
            ctx.record_candidate()?;
            if !is_valid_nuss_code(candidate.code) {
                continue;
            }
            if candidate.control == expected_nuss_control(candidate.code, candidate.serial) {
                ctx.emit_range(candidate.start, candidate.end)?;
            }
        }
        Ok(())
    }
}

const SHORT_SERIAL_THRESHOLD: u32 = 10_000_000;
const SHORT_SERIAL_FACTOR: u64 = 10_000_000;
const LONG_SERIAL_FACTOR: u64 = 100_000_000;
const NUSS_MODULUS: u64 = 97;

/// TGSS first-affiliation codes: 01-53, 56, and 99. Code 00 is a missing-data value.
const fn is_valid_nuss_code(code: u32) -> bool {
    matches!(code, 1..=53 | 56 | 99)
}

const fn expected_nuss_control(code: u32, serial: u32) -> u32 {
    let factor = if serial < SHORT_SERIAL_THRESHOLD {
        SHORT_SERIAL_FACTOR
    } else {
        LONG_SERIAL_FACTOR
    };
    ((code as u64 * factor + serial as u64) % NUSS_MODULUS) as u32
}

/// Computes the expected two-digit numeric NUSS control value for a ten-digit
/// ASCII `code` (two digits) plus `serial` (eight digits).
///
/// Leading zeros are preserved. Returns `None` unless `code_and_serial` is
/// exactly ten ASCII decimal digits and the leading code is one of the TGSS
/// first-affiliation codes (01-53, 56, or 99).
pub fn nuss_check_control(code_and_serial: &str) -> Option<u32> {
    let bytes = code_and_serial.as_bytes();
    if bytes.len() != 10 {
        return None;
    }
    let code = parse_ascii_digits(bytes.get(..2)?)?;
    if !is_valid_nuss_code(code) {
        return None;
    }
    let serial = parse_ascii_digits(bytes.get(2..10)?)?;
    Some(expected_nuss_control(code, serial))
}

/// Lazily locates all boundary-valid syntactic NUSS candidates in `input`.
///
/// Candidates are twelve ASCII digits, either compact (`CCDDDDDDDDKK`) or grouped
/// at the 2+8+2 boundaries with a single separator (`' '`, `'-'`, `'/'`, U+00A0
/// no-break space, or U+202F narrow no-break space) at each boundary. Separators
/// may differ across the two boundaries. Both sides are bounded by
/// non-alphanumeric Unicode characters (or string edges), and candidates that
/// form part of a longer digit sequence are rejected. Code-table and
/// control-digit validation are intentionally not performed so callers can
/// inspect syntactic candidates directly.
pub fn find_nuss_candidates(input: &str) -> impl Iterator<Item = Span> + '_ {
    iter_nuss_candidates(input)
        .filter_map(|candidate| Span::new(input, candidate.start, candidate.end).ok())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NussCandidate {
    start: usize,
    end: usize,
    code: u32,
    serial: u32,
    control: u32,
}

fn iter_nuss_candidates(input: &str) -> impl Iterator<Item = NussCandidate> + '_ {
    AlnumRunStarts::new(input).filter_map(|start| match_nuss_at(input, start))
}

fn match_nuss_at(input: &str, start: usize) -> Option<NussCandidate> {
    let rest = input.as_bytes().get(start..)?;
    let mut digits = [0u8; 12];
    let (end, grouped) = match *rest.get(2)? {
        byte if byte.is_ascii_digit() => {
            let slice = rest.get(..12)?;
            if !slice.iter().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            digits.copy_from_slice(slice);
            (start.checked_add(12)?, false)
        }
        _ => {
            let sep1_len = group_separator_len(rest.get(2..)?)?;
            let serial_start = 2usize.checked_add(sep1_len)?;
            let second_sep_pos = serial_start.checked_add(8)?;
            let sep2_len = group_separator_len(rest.get(second_sep_pos..)?)?;
            let control_start = second_sep_pos.checked_add(sep2_len)?;
            let end_rel = control_start.checked_add(2)?;
            let code = rest.get(..2)?;
            let serial = rest.get(serial_start..second_sep_pos)?;
            let control = rest.get(control_start..end_rel)?;
            if !code.iter().all(|byte| byte.is_ascii_digit())
                || !serial.iter().all(|byte| byte.is_ascii_digit())
                || !control.iter().all(|byte| byte.is_ascii_digit())
            {
                return None;
            }
            digits.get_mut(..2)?.copy_from_slice(code);
            digits.get_mut(2..10)?.copy_from_slice(serial);
            digits.get_mut(10..12)?.copy_from_slice(control);
            (start.checked_add(end_rel)?, true)
        }
    };

    if !has_valid_left_boundary(input, start) || !has_valid_right_boundary(input, end) {
        return None;
    }
    if !passes_longer_digit_guard(input, start, end, grouped) {
        return None;
    }

    let code = parse_ascii_digits(digits.get(..2)?)?;
    let serial = parse_ascii_digits(digits.get(2..10)?)?;
    let control = parse_ascii_digits(digits.get(10..12)?)?;
    Some(NussCandidate {
        start,
        end,
        code,
        serial,
        control,
    })
}

/// Returns the UTF-8 byte length of a supported 2+8+2 group separator at the
/// start of `rest`, or `None` if no supported separator begins there.
fn group_separator_len(rest: &[u8]) -> Option<usize> {
    match rest {
        [b' ' | b'-' | b'/', ..] => Some(1),
        [0xC2, 0xA0, ..] => Some(2),       // U+00A0 no-break space
        [0xE2, 0x80, 0xAF, ..] => Some(3), // U+202F narrow no-break space
        _ => None,
    }
}

fn extends_digit_chain(mut chars: impl Iterator<Item = char>, grouped: bool) -> bool {
    let (Some(separator), Some(digit)) = (chars.next(), chars.next()) else {
        return false;
    };
    if !digit.is_ascii_digit() {
        return false;
    }
    match separator {
        '-' | '/' | '.' | ',' => true,
        '\u{00A0}' | '\u{202F}' => grouped,
        // A regular space can separate complete identifiers or numbers in prose.
        // Keep rejecting an ambiguous single digit appended to a grouped token.
        ' ' => grouped && chars.next().is_none_or(|next| !next.is_ascii_digit()),
        _ => false,
    }
}

fn passes_longer_digit_guard(input: &str, start: usize, end: usize, grouped: bool) -> bool {
    let preceded = input
        .get(..start)
        .is_some_and(|prefix| extends_digit_chain(prefix.chars().rev(), grouped))
        && !follows_ordinal_number(input, start);
    let followed = input
        .get(end..)
        .is_some_and(|suffix| extends_digit_chain(suffix.chars(), grouped))
        && !precedes_ordinal_number(input, end);
    !preceded && !followed
}

#[cfg(test)]
mod tests {
    use super::{NussDetector, find_nuss_candidates, nuss_check_control};
    use crate::detector::{Detector, IncompleteReason};
    use crate::finding::Severity;
    use crate::scanner::{ScanBudget, ScanStatus, Scanner};

    type ExpectedSpan<'a> = (usize, usize, &'a str);

    #[test]
    fn grouped_nuss_survives_adjacent_numbers_and_identifiers()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(NussDetector).build()?;
        for (input, expected) in [
            ("01 12345678 84 28 12345678 40", vec![(0, 14), (15, 29)]),
            ("01 12345678 84 2026", vec![(0, 14)]),
            ("2026 01 12345678 84", vec![(5, 19)]),
        ] {
            let report = scanner.scan(input)?;
            assert!(report.is_complete());
            let spans: Vec<_> = report
                .findings()
                .iter()
                .map(|finding| (finding.span().start(), finding.span().end()))
                .collect();
            assert_eq!(spans, expected);
        }
        Ok(())
    }

    fn assert_spans(input: &str, expected: &[ExpectedSpan<'_>]) {
        let actual: Vec<(usize, usize, Option<&str>)> = find_nuss_candidates(input)
            .map(|span| (span.start(), span.end(), span.slice(input)))
            .collect();
        let expected: Vec<(usize, usize, Option<&str>)> = expected
            .iter()
            .map(|&(start, end, text)| (start, end, Some(text)))
            .collect();
        assert_eq!(actual, expected, "input={input:?}");
    }

    fn assert_no_spans(input: &str) {
        let actual: Vec<(usize, usize)> = find_nuss_candidates(input)
            .map(|span| (span.start(), span.end()))
            .collect();
        assert!(
            actual.is_empty(),
            "input={input:?} unexpected spans={actual:?}"
        );
    }

    fn reference_control(code: u32, serial: u32) -> u32 {
        let factor = if serial < 10_000_000 {
            10_000_000u64
        } else {
            100_000_000u64
        };
        u32::try_from((u64::from(code) * factor + u64::from(serial)) % 97).unwrap_or(u32::MAX)
    }

    fn reference_token(code: u32, serial: u32) -> String {
        let control = reference_control(code, serial);
        format!("{code:02}{serial:08}{control:02}")
    }

    #[test]
    fn nuss_check_control_matches_independent_vectors_and_code_table() {
        // Frozen fixture vectors and independently computed short/long boundary vectors.
        assert_eq!(nuss_check_control("0112345678"), Some(84));
        assert_eq!(nuss_check_control("1234567890"), Some(2));
        assert_eq!(nuss_check_control("2812345678"), Some(40));
        assert_eq!(nuss_check_control("2809999999"), Some(69));
        assert_eq!(nuss_check_control("2810000000"), Some(16));

        // Leading zeros in the serial and zero-padded control.
        assert_eq!(nuss_check_control("0100000000"), Some(76));
        assert_eq!(nuss_check_control("0100000021"), Some(0));
        assert_eq!(nuss_check_control("9999999999"), Some(48));
        assert_eq!(nuss_check_control("5612345678"), Some(77));

        for code in (1..=53).chain([56, 99]) {
            for serial in [0, 1, 9_999_999, 10_000_000, 12_345_678, 99_999_999] {
                assert_eq!(
                    nuss_check_control(&format!("{code:02}{serial:08}")),
                    Some(reference_control(code, serial)),
                    "code={code} serial={serial}"
                );
            }
        }

        for code in [0, 54, 55, 57, 98] {
            for serial in [0, 9_999_999, 10_000_000, 99_999_999] {
                assert_eq!(
                    nuss_check_control(&format!("{code:02}{serial:08}")),
                    None,
                    "code={code} serial={serial}"
                );
            }
        }

        for invalid in [
            "",
            "123456789",
            "12345678901",
            "281234567A",
            "28 1234567",
            "28-1234567",
            "28.1234567",
            "281234567840",
            "٢٨١٢٣٤٥٦٧٨",
            "281234567８",
        ] {
            assert_eq!(nuss_check_control(invalid), None, "input={invalid:?}");
        }
    }

    #[test]
    fn find_nuss_candidates_matches_compact_grouped_forms_and_utf8_offsets() {
        let cases: &[(&str, &[ExpectedSpan<'_>])] = &[
            ("", &[]),
            ("011234567884", &[(0, 12, "011234567884")]),
            ("123456789002", &[(0, 12, "123456789002")]),
            ("281234567840", &[(0, 12, "281234567840")]),
            ("280999999969", &[(0, 12, "280999999969")]),
            ("281000000016", &[(0, 12, "281000000016")]),
            ("010000000076", &[(0, 12, "010000000076")]),
            ("010000002100", &[(0, 12, "010000002100")]),
            ("999999999948", &[(0, 12, "999999999948")]),
            ("01 12345678 84", &[(0, 14, "01 12345678 84")]),
            ("01-12345678-84", &[(0, 14, "01-12345678-84")]),
            ("01/12345678/84", &[(0, 14, "01/12345678/84")]),
            ("28/12345678-40", &[(0, 14, "28/12345678-40")]),
            (
                "01\u{00A0}12345678\u{00A0}84",
                &[(0, 16, "01\u{00A0}12345678\u{00A0}84")],
            ),
            (
                "01\u{202F}12345678\u{202F}84",
                &[(0, 18, "01\u{202F}12345678\u{202F}84")],
            ),
            ("28 09999999 69", &[(0, 14, "28 09999999 69")]),
            ("28 10000000 16", &[(0, 14, "28 10000000 16")]),
            ("01 00000000 76", &[(0, 14, "01 00000000 76")]),
            ("01 00000021 00", &[(0, 14, "01 00000021 00")]),
            ("(011234567884)", &[(1, 13, "011234567884")]),
            ("NUSS=01 12345678 84.", &[(5, 19, "01 12345678 84")]),
            ("NUSS:281234567840,", &[(5, 17, "281234567840")]),
            ("Café 01 12345678 84 €", &[(6, 20, "01 12345678 84")]),
            ("😀281234567840😀", &[(4, 16, "281234567840")]),
            (
                "011234567884 123456789002 281234567840",
                &[
                    (0, 12, "011234567884"),
                    (13, 25, "123456789002"),
                    (26, 38, "281234567840"),
                ],
            ),
            (
                "REF_01-12345678-84; 28 12345678 40.",
                &[(4, 18, "01-12345678-84"), (20, 34, "28 12345678 40")],
            ),
        ];

        for &(input, expected) in cases {
            assert_spans(input, expected);
        }
    }

    #[test]
    fn find_nuss_candidates_rejects_longer_digits_and_malformed_separators() {
        for input in [
            // Compact substrings of longer digit or alphanumeric runs.
            "0011234567884",
            "0112345678840",
            "011234567884123",
            "A011234567884",
            "Z011234567884",
            "011234567884A",
            "011234567884Z",
            "café011234567884",
            "011234567884é",
            "١011234567884",
            "011234567884١",
            "０11234567884",
            "011234567884９",
            // Compact tokens joined to neighbor digits through separators.
            "123-011234567884",
            "011234567884-123",
            "123/011234567884",
            "011234567884/123",
            "123.011234567884",
            "011234567884.123",
            "011234567884,0",
            // Grouped extensions of longer digit chains.
            "9 01 12345678 84",
            "01 12345678 84 9",
            "9-01 12345678 84",
            "01 12345678 84-9",
            "9/01 12345678 84",
            "01 12345678 84/9",
            "01 12345678 84.0",
            "01 12345678 84,0",
            "12\u{00A0}01 12345678 84",
            "01 12345678 84\u{202F}0",
            "9\u{00A0}01 12345678 84",
            "9\u{202F}01 12345678 84",
            "12\u{00A0}01\u{00A0}12345678\u{00A0}84",
            "12\u{202F}01\u{202F}12345678\u{202F}84",
            "01\u{00A0}12345678\u{00A0}84\u{00A0}0",
            "01\u{202F}12345678\u{202F}84\u{202F}0",
            "9 01\u{00A0}12345678\u{00A0}84",
            "9 01\u{202F}12345678\u{202F}84",
            "01\u{00A0}12345678\u{202F}84\u{00A0}9",
            "01\u{202F}12345678\u{00A0}84 9",
            // Malformed, doubled, missing, or non-standard separators.
            "01  12345678 84",
            "01 12345678  84",
            "01--12345678-84",
            "01-12345678--84",
            "01__12345678_84",
            "01.12345678.84",
            "01\t12345678\t84",
            "01\u{00A0}\u{00A0}12345678\u{00A0}84",
            "01\u{202F}\u{202F}12345678\u{202F}84",
            "01 \u{00A0}12345678 84",
            "01\u{00A0}12345678\u{00A0}\u{00A0}84",
            "01\u{00BF}12345678\u{00BF}84",
            "01\u{200F}12345678\u{200F}84",
            "01\u{202E}12345678\u{202E}84",
            "01\u{2009}12345678\u{2009}84",
            "01\u{00A0}1234567\u{00A0}84",
            "01\u{202F}123456789\u{202F}84",
            "01\u{00A0}12345678\u{00A0}8",
            "01\u{202F}12345678\u{202F}8",
            "01\u{00A0}12345678\u{00A0}844",
            "01\u{202F}12345678\u{202F}84A",
            "A01\u{00A0}12345678\u{00A0}84",
            "café01\u{202F}12345678\u{202F}84",
            "01\u{00A0}12345678\u{00A0}84Z",
            "01 1234567 844",
            "01 1234567 884",
            "01 123456789 84",
            "0112 3456 7884",
            "01 12345678 8",
            "01 12345678 844",
            "01 12345678 84A",
            "01 12345678 84é",
            "01 12345678 84١",
            "A01 12345678 84",
            "café01 12345678 84",
            "01 12345678 84Z",
            "01012345678A84",
            "01-12345678_84",
            "--",
        ] {
            assert_no_spans(input);
        }
    }

    #[test]
    fn find_nuss_candidates_accepts_mixed_unicode_grouping_and_reports_utf8_spans() {
        const SEPARATORS: [&str; 5] = [" ", "-", "/", "\u{00A0}", "\u{202F}"];
        for first in SEPARATORS {
            for second in SEPARATORS {
                let input = format!("01{first}12345678{second}84");
                let end = input.len();
                assert_spans(&input, &[(0, end, input.as_str())]);
            }
        }

        let cases: &[(&str, &[ExpectedSpan<'_>])] = &[
            (
                "01\u{00A0}12345678\u{00A0}84",
                &[(0, 16, "01\u{00A0}12345678\u{00A0}84")],
            ),
            (
                "01\u{202F}12345678\u{202F}84",
                &[(0, 18, "01\u{202F}12345678\u{202F}84")],
            ),
            ("01 12345678\u{00A0}84", &[(0, 15, "01 12345678\u{00A0}84")]),
            ("01\u{00A0}12345678 84", &[(0, 15, "01\u{00A0}12345678 84")]),
            (
                "01\u{00A0}12345678\u{202F}84",
                &[(0, 17, "01\u{00A0}12345678\u{202F}84")],
            ),
            (
                "01\u{202F}12345678\u{00A0}84",
                &[(0, 17, "01\u{202F}12345678\u{00A0}84")],
            ),
            ("28-12345678\u{00A0}40", &[(0, 15, "28-12345678\u{00A0}40")]),
            ("28\u{202F}12345678/40", &[(0, 16, "28\u{202F}12345678/40")]),
            (
                "Café\u{00A0}01\u{00A0}12345678\u{00A0}84",
                &[(7, 23, "01\u{00A0}12345678\u{00A0}84")],
            ),
            (
                "Café 01\u{202F}12345678\u{202F}84",
                &[(6, 24, "01\u{202F}12345678\u{202F}84")],
            ),
            (
                "😀01\u{202F}12345678\u{202F}84😀",
                &[(4, 22, "01\u{202F}12345678\u{202F}84")],
            ),
            (
                "😀01\u{00A0}12345678\u{00A0}84.",
                &[(4, 20, "01\u{00A0}12345678\u{00A0}84")],
            ),
            (
                "NUSS=01\u{202F}12345678\u{00A0}84.",
                &[(5, 22, "01\u{202F}12345678\u{00A0}84")],
            ),
            (
                "(28\u{00A0}09999999\u{202F}69)",
                &[(1, 18, "28\u{00A0}09999999\u{202F}69")],
            ),
        ];
        for &(input, expected) in cases {
            assert_spans(input, expected);
        }
    }

    #[test]
    fn nuss_detector_validates_unicode_grouped_forms_and_rejects_bad_controls()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(NussDetector).build()?;

        let accepted: &[(&str, usize, usize)] = &[
            ("01\u{00A0}12345678\u{00A0}84", 0, 16),
            ("01\u{202F}12345678\u{202F}84", 0, 18),
            ("01 12345678\u{00A0}84", 0, 15),
            ("28\u{00A0}12345678/40", 0, 15),
            ("28\u{202F}09999999\u{00A0}69", 0, 17),
            ("Café\u{202F}01\u{00A0}12345678\u{202F}84", 8, 25),
        ];
        for &(input, start, end) in accepted {
            let report = scanner.scan(input)?;
            assert!(report.is_complete(), "input={input:?}");
            assert_eq!(report.candidates_evaluated(), 1, "input={input:?}");
            assert_eq!(report.findings().len(), 1, "input={input:?}");
            assert_eq!(
                report.findings()[0].span().as_range(),
                start..end,
                "input={input:?}"
            );
            assert_eq!(report.findings()[0].detector_id(), NussDetector::ID);
            assert_eq!(report.findings()[0].severity(), Severity::High);
        }

        for rejected in [
            "01\u{00A0}12345678\u{00A0}85",
            "01\u{202F}12345678\u{202F}85",
            "01 12345678\u{00A0}85",
            "01\u{00A0}12345679\u{00A0}84",
            "28\u{00A0}09999999\u{202F}68",
            "28\u{202F}10000000\u{202F}40",
        ] {
            let report = scanner.scan(rejected)?;
            assert!(report.is_complete(), "input={rejected:?}");
            assert_eq!(report.candidates_evaluated(), 1, "input={rejected:?}");
            assert!(report.findings().is_empty(), "input={rejected:?}");
        }

        for code in [0u32, 54, 55, 57, 98] {
            let control = reference_control(code, 12_345_678);
            let input = format!("{code:02}\u{00A0}12345678\u{00A0}{control:02}");
            let report = scanner.scan(&input)?;
            assert!(report.is_complete(), "input={input:?}");
            assert_eq!(report.candidates_evaluated(), 1, "input={input:?}");
            assert!(report.findings().is_empty(), "input={input:?}");
        }

        // Malformed Unicode separators and preserved external continuation guards
        // must not yield candidates.
        for rejected in [
            "01\u{00A0}12345678\u{00A0}8",
            "01\u{202F}12345678\u{202F}8",
            "01\u{00A0}\u{00A0}12345678\u{00A0}84",
            "01 \u{00A0}12345678 84",
            "01\u{00BF}12345678\u{00BF}84",
            "01\u{200F}12345678\u{200F}84",
            "12\u{00A0}01\u{00A0}12345678\u{00A0}84",
            "01\u{202F}12345678\u{202F}84\u{202F}0",
        ] {
            let report = scanner.scan(rejected)?;
            assert!(report.is_complete(), "input={rejected:?}");
            assert_eq!(report.candidates_evaluated(), 0, "input={rejected:?}");
            assert!(report.findings().is_empty(), "input={rejected:?}");
        }
        Ok(())
    }

    #[test]
    fn nuss_detector_emits_high_findings_for_valid_controls_and_grouped_forms()
    -> Result<(), Box<dyn std::error::Error>> {
        let detector = NussDetector;
        assert_eq!(detector.id(), NussDetector::ID);
        assert_eq!(detector.id().as_str(), "nuss");
        assert_eq!(detector.severity(), Severity::High);

        let scanner = Scanner::builder().register(NussDetector).build()?;

        // Frozen valid_controls fixture content.
        let valid_fixture =
            "leading-province 011234567884\nleading-control 123456789002\nstandard 281234567840\n";
        let report = scanner.scan(valid_fixture)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 3);
        let ranges: Vec<(usize, usize)> = report
            .findings()
            .iter()
            .map(|finding| (finding.span().start(), finding.span().end()))
            .collect();
        assert_eq!(ranges, vec![(17, 29), (46, 58), (68, 80)]);
        assert!(
            report
                .findings()
                .iter()
                .all(|finding| finding.detector_id() == NussDetector::ID
                    && finding.severity() == Severity::High)
        );

        let valid_forms = [
            "011234567884",
            "01 12345678 84",
            "01-12345678-84",
            "01/12345678/84",
            "28/12345678-40",
            "280999999969",
            "28 09999999 69",
            "281000000016",
            "28 10000000 16",
            "010000000076",
            "01 00000000 76",
            "010000002100",
            "01 00000021 00",
            "561234567877",
            "999999999948",
        ];
        for form in valid_forms {
            let form_report = scanner.scan(form)?;
            assert!(form_report.is_complete(), "form={form}");
            assert_eq!(form_report.candidates_evaluated(), 1, "form={form}");
            assert_eq!(form_report.findings().len(), 1, "form={form}");
            assert_eq!(form_report.findings()[0].span().as_range(), 0..form.len());
            assert_eq!(
                form_report.findings()[0].detector_id(),
                NussDetector::ID,
                "form={form}"
            );
            assert_eq!(
                form_report.findings()[0].severity(),
                Severity::High,
                "form={form}"
            );
        }

        // Every TGSS first-affiliation code 01-53, 56, and 99 is accepted.
        let mut all_codes_input = String::new();
        for code in (1..=53).chain([56, 99]) {
            if !all_codes_input.is_empty() {
                all_codes_input.push(' ');
            }
            all_codes_input.push_str(&reference_token(code, 12_345_678));
        }
        let all_codes_report = scanner.scan(&all_codes_input)?;
        assert!(all_codes_report.is_complete());
        assert_eq!(all_codes_report.candidates_evaluated(), 55);
        assert_eq!(all_codes_report.findings().len(), 55);
        Ok(())
    }

    #[test]
    fn nuss_detector_rejects_mutations_invalid_codes_and_missing_code_00()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(NussDetector).build()?;

        // Frozen mutations fixture content: body, control tens, and control ones.
        let mutations_fixture =
            "body-mutation 021234567884\ncontrol-tens 011234567894\ncontrol-ones 011234567885\n";
        let mutations_report = scanner.scan(mutations_fixture)?;
        assert!(mutations_report.is_complete());
        assert_eq!(mutations_report.candidates_evaluated(), 3);
        assert_eq!(mutations_report.status(), ScanStatus::Complete);
        assert!(mutations_report.findings().is_empty());

        // Missing code 00, reserved 54/55/57-98, and other invalid codes are rejected
        // even when their control satisfies the arithmetic mod-97 formula.
        let mut invalid_codes = Vec::new();
        for code in [0, 54, 55, 57, 98] {
            for serial in [0, 9_999_999, 10_000_000, 12_345_678, 99_999_999] {
                invalid_codes.push(reference_token(code, serial));
            }
        }
        let invalid_codes_input = invalid_codes.join(" ");
        let invalid_codes_report = scanner.scan(&invalid_codes_input)?;
        assert!(invalid_codes_report.is_complete());
        assert_eq!(
            invalid_codes_report.candidates_evaluated(),
            invalid_codes.len()
        );
        assert!(invalid_codes_report.findings().is_empty());
        assert!(
            invalid_codes_input
                .split_whitespace()
                .all(|token| token.len() == 12)
        );

        // Explicit zero-code check with a matching checksum token "000000000000".
        let zero_code_report = scanner.scan("000000000000")?;
        assert!(zero_code_report.is_complete());
        assert_eq!(zero_code_report.candidates_evaluated(), 1);
        assert!(zero_code_report.findings().is_empty());
        Ok(())
    }

    #[test]
    fn nuss_detector_matches_independent_reference_for_single_digit_mutations()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(NussDetector).build()?;
        let seeds = [
            "011234567884",
            "123456789002",
            "281234567840",
            "280999999969",
            "281000000016",
            "010000000076",
            "010000002100",
        ];

        for seed in seeds {
            for index in 0..12usize {
                let mut mutated: Vec<u8> = seed.as_bytes().to_vec();
                let original = mutated.get(index).copied().unwrap_or(b'0');
                if !original.is_ascii_digit() {
                    continue;
                }
                let replacement = b'0' + ((original - b'0' + 1) % 10);
                if let Some(slot) = mutated.get_mut(index) {
                    *slot = replacement;
                }
                let Ok(token) = String::from_utf8(mutated) else {
                    continue;
                };
                let report = scanner.scan(&token)?;
                let code = token
                    .get(..2)
                    .and_then(|part| part.parse::<u32>().ok())
                    .unwrap_or(u32::MAX);
                let serial = token
                    .get(2..10)
                    .and_then(|part| part.parse::<u32>().ok())
                    .unwrap_or(u32::MAX);
                let control = token
                    .get(10..12)
                    .and_then(|part| part.parse::<u32>().ok())
                    .unwrap_or(u32::MAX);
                let code_valid = matches!(code, 1..=53 | 56 | 99);
                let should_match = code_valid
                    && serial != u32::MAX
                    && control != u32::MAX
                    && control == reference_control(code, serial);
                assert!(report.is_complete(), "token={token}");
                assert_eq!(report.candidates_evaluated(), 1, "token={token}");
                let expected_findings = if should_match { 1 } else { 0 };
                assert_eq!(
                    report.findings().len(),
                    expected_findings,
                    "seed={seed} index={index} token={token}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn nuss_detector_enforces_exact_candidate_and_result_budget_boundaries()
    -> Result<(), Box<dyn std::error::Error>> {
        let valid_a = "011234567884";
        let valid_b = "123456789002";
        let valid_c = "281234567840";
        let valid_d = "280999999969";
        let mutated_a = "021234567884";
        let mutated_b = "011234567894";
        let mutated_c = "011234567885";

        let candidate_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(3, 10))
            .register(NussDetector)
            .build()?;

        // limit - 1, exact limit, and limit + 1 for valid candidates.
        let two = candidate_scanner.scan(&format!("{valid_a} {valid_b}"))?;
        assert_eq!(two.status(), ScanStatus::Complete);
        assert_eq!(two.candidates_evaluated(), 2);
        assert_eq!(two.findings().len(), 2);

        let three = candidate_scanner.scan(&format!("{valid_a} {valid_b} {valid_c}"))?;
        assert_eq!(three.status(), ScanStatus::Complete);
        assert_eq!(three.candidates_evaluated(), 3);
        assert_eq!(three.findings().len(), 3);

        let four = candidate_scanner.scan(&format!("{valid_a} {valid_b} {valid_c} {valid_d}"))?;
        assert_eq!(
            four.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(four.candidates_evaluated(), 3);
        assert_eq!(four.findings().len(), 3);
        assert_eq!(four.findings()[0].span().as_range(), 0..12);
        assert_eq!(four.findings()[1].span().as_range(), 13..25);
        assert_eq!(four.findings()[2].span().as_range(), 26..38);

        // Candidate accounting happens before code and checksum validation:
        // invalid-control and invalid-code tokens consume the candidate budget.
        let invalid_exact =
            candidate_scanner.scan(&format!("{mutated_a} {mutated_b} {mutated_c}"))?;
        assert_eq!(invalid_exact.status(), ScanStatus::Complete);
        assert_eq!(invalid_exact.candidates_evaluated(), 3);
        assert!(invalid_exact.findings().is_empty());

        let invalid_over =
            candidate_scanner.scan(&format!("{mutated_a} {mutated_b} {mutated_c} {valid_a}"))?;
        assert_eq!(
            invalid_over.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(invalid_over.candidates_evaluated(), 3);
        assert!(invalid_over.findings().is_empty());

        let invalid_code_over =
            candidate_scanner.scan("000000000000 540000000030 011234567894 281234567840")?;
        assert_eq!(
            invalid_code_over.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(invalid_code_over.candidates_evaluated(), 3);
        assert!(invalid_code_over.findings().is_empty());

        let zero_budget_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(0, 10))
            .register(NussDetector)
            .build()?;
        let zero_budget = zero_budget_scanner.scan(valid_a)?;
        assert_eq!(
            zero_budget.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(zero_budget.candidates_evaluated(), 0);
        assert!(zero_budget.findings().is_empty());

        // Result budget boundary: limit - 1, exact limit, and limit + 1.
        let result_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(20, 3))
            .register(NussDetector)
            .build()?;

        let result_two = result_scanner.scan(&format!("{valid_a} {valid_b}"))?;
        assert_eq!(result_two.status(), ScanStatus::Complete);
        assert_eq!(result_two.candidates_evaluated(), 2);
        assert_eq!(result_two.findings().len(), 2);

        let result_three = result_scanner.scan(&format!("{valid_a} {valid_b} {valid_c}"))?;
        assert_eq!(result_three.status(), ScanStatus::Complete);
        assert_eq!(result_three.candidates_evaluated(), 3);
        assert_eq!(result_three.findings().len(), 3);

        let result_four =
            result_scanner.scan(&format!("{valid_a} {valid_b} {valid_c} {valid_d}"))?;
        assert_eq!(
            result_four.status(),
            ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
        );
        assert_eq!(result_four.candidates_evaluated(), 4);
        assert_eq!(result_four.findings().len(), 3);
        assert_eq!(result_four.findings()[0].span().as_range(), 0..12);
        assert_eq!(result_four.findings()[1].span().as_range(), 13..25);
        assert_eq!(result_four.findings()[2].span().as_range(), 26..38);

        let benign = candidate_scanner
            .scan("Hola mundo, año 2026, referencia 12345 y texto sin NUSS válido.")?;
        assert_eq!(benign.status(), ScanStatus::Complete);
        assert_eq!(benign.candidates_evaluated(), 0);
        assert!(benign.findings().is_empty());
        Ok(())
    }

    #[test]
    fn nuss_detector_debug_and_reports_omit_raw_identifiers()
    -> Result<(), Box<dyn std::error::Error>> {
        let marker = "281234567840";
        let grouped_marker = "28 12345678 40";
        let scanner = Scanner::builder().register(NussDetector).build()?;
        let input = format!("NUSS {marker} and {grouped_marker}");
        let report = scanner.scan(&input)?;

        assert_eq!(report.findings().len(), 2);
        for rendered in [
            format!("{NussDetector:?}"),
            format!("{scanner:?}"),
            format!("{report:?}"),
            format!("{report:#?}"),
        ] {
            assert!(!rendered.contains(marker));
            assert!(!rendered.contains(grouped_marker));
        }
        for finding in report.findings() {
            let debug = format!("{finding:?}");
            let alt_debug = format!("{finding:#?}");
            assert!(!debug.contains(marker));
            assert!(!debug.contains(grouped_marker));
            assert!(!alt_debug.contains(marker));
            assert!(!alt_debug.contains(grouped_marker));
        }
        Ok(())
    }

    #[test]
    fn find_nuss_candidates_stays_linear_on_repetitive_non_matching_input() {
        let long_digits = "01123456788".repeat(10_000);
        assert_eq!(find_nuss_candidates(&long_digits).count(), 0);

        let malformed_groups = "01 1234567 ".repeat(2_000);
        assert_eq!(find_nuss_candidates(&malformed_groups).count(), 0);

        let repeated_separators = "01--".repeat(5_000);
        assert_eq!(find_nuss_candidates(&repeated_separators).count(), 0);
    }

    #[test]
    fn nuss_rejects_decimal_comma_chains_and_preserves_controls()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(NussDetector).build()?;

        for rejected in [
            "0,011234567884",
            "0.011234567884",
            "011234567884,00",
            "011234567884.00",
            "123,011234567884",
            "011234567884,123",
            "ID0,011234567884",
            "ID0.011234567884",
            "0,01 12345678 84",
            "0.01 12345678 84",
            "01 12345678 84,00",
            "01 12345678 84.00",
            "011234567884,281234567840",
            "0,021234567884",
            "021234567884,00",
        ] {
            assert_no_spans(rejected);
            let report = scanner.scan(rejected)?;
            assert!(report.is_complete(), "{rejected:?}");
            assert_eq!(report.candidates_evaluated(), 0, "{rejected:?}");
            assert!(report.findings().is_empty(), "{rejected:?}");
        }

        let preserved: &[(&str, &[(usize, usize)])] = &[
            ("011234567884", &[(0, 12)]),
            ("label,011234567884", &[(6, 18)]),
            ("011234567884,", &[(0, 12)]),
            ("011234567884,.", &[(0, 12)]),
            ("011234567884, 281234567840", &[(0, 12), (14, 26)]),
            ("01 12345678 84, 28 12345678 40", &[(0, 14), (16, 30)]),
            ("011234567884,é", &[(0, 12)]),
        ];
        for &(input, expected) in preserved {
            let report = scanner.scan(input)?;
            assert!(report.is_complete(), "{input:?}");
            assert_eq!(report.candidates_evaluated(), expected.len(), "{input:?}");
            let actual: Vec<(usize, usize)> = report
                .findings()
                .iter()
                .map(|finding| (finding.span().start(), finding.span().end()))
                .collect();
            assert_eq!(actual, expected.to_vec(), "{input:?}");
        }

        let budget_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(1, 10))
            .register(NussDetector)
            .build()?;
        let skipped = budget_scanner.scan("0,011234567884 011234567884,00 281234567840")?;
        assert_eq!(skipped.status(), ScanStatus::Complete);
        assert_eq!(skipped.candidates_evaluated(), 1);
        assert_eq!(skipped.findings().len(), 1);
        assert_eq!(skipped.findings()[0].span().as_range(), 31..43);

        let invalid_budget = budget_scanner.scan("021234567884, 281234567840")?;
        assert_eq!(
            invalid_budget.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(invalid_budget.candidates_evaluated(), 1);
        assert!(invalid_budget.findings().is_empty());
        Ok(())
    }
}
