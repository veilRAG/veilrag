//! Payment card detection and Luhn validation.

use super::iban::{IBAN_MAX_LEN, find_iban_candidates, iban_mod97_is_valid};
use crate::detector::{Detector, ScanContext, ScanStop};
use crate::detectors::boundary::{has_valid_left_boundary, has_valid_right_boundary};
use crate::finding::{DetectorId, Severity};
use crate::span::Span;

/// Minimum supported payment card digit count (inclusive).
pub const PAYMENT_CARD_MIN_LEN: usize = 13;

/// Maximum supported payment card digit count (inclusive).
pub const PAYMENT_CARD_MAX_LEN: usize = 19;

const MIN_GROUPED_GROUPS: usize = 2;
const MAX_GROUPED_GROUPS: usize = 5;
const MIN_FIRST_GROUP_LEN: usize = 4;
const MAX_LEFT_CHAIN_SCAN: usize = 32;

/// Maximum original byte span of a valid IBAN: four contiguous prefix bytes
/// plus at most one ASCII separator before each remaining normalized character.
const MAX_RAW_IBAN_LEN: usize = IBAN_MAX_LEN + (IBAN_MAX_LEN - 4);

/// Trailing bytes needed to reproduce IBAN right-boundary and overlong-tail
/// checks at the end of a bounded overlap window.
const IBAN_WINDOW_TRAILING_CONTEXT: usize = 12;

/// Detector for payment card candidates validated with the Luhn mod-10 check.
///
/// Candidates may be compact or consistently grouped with single ASCII spaces
/// or hyphens. A card-length first digit run is treated as a standalone compact
/// whitespace-separated token, while a short first run may form a same-format
/// grouped chain that is rejected as a whole when overlong. Digit counts outside
/// 13..=19, candidates starting with `0`, and candidates overlapping a complete
/// country-length mod-97-valid IBAN are rejected before Luhn validation.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PaymentCardDetector;

impl PaymentCardDetector {
    /// Canonical identifier for the payment card detector.
    pub const ID: DetectorId = crate::detector_id!("payment_card");

    /// Default severity assigned to payment card findings.
    pub const SEVERITY: Severity = Severity::Critical;
}

impl Detector for PaymentCardDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        for span in find_payment_card_candidates(input) {
            ctx.record_candidate()?;
            if card_span_passes_luhn(input, span) {
                ctx.emit_span(span)?;
            }
        }
        Ok(())
    }
}

/// Validates `digits` with the ISO/IEC 7812 Luhn mod-10 check.
///
/// Accepts two or more ASCII decimal digits and rejects empty, single-digit,
/// non-ASCII or non-digit input.
pub fn luhn_is_valid(digits: &str) -> bool {
    let bytes = digits.as_bytes();
    if bytes.len() < 2 {
        return false;
    }

    let mut sum = 0u32;
    let mut double_digit = false;
    for &byte in bytes.iter().rev() {
        if !luhn_accumulate(&mut sum, &mut double_digit, byte) {
            return false;
        }
    }
    sum == 0
}

/// Lazily locates syntactic payment card candidates in `input` without running Luhn.
///
/// Candidates are non-overlapping half-open UTF-8 byte spans with 13..=19 ASCII
/// digits, a non-zero first digit, and either compact or consistently grouped
/// digits using single ASCII spaces or hyphens. Card-length first runs are
/// independent whitespace-separated tokens; boundary and full-IBAN overlap
/// guards reject embedded, overlong and longer-number substrings.
pub fn find_payment_card_candidates(input: &str) -> impl Iterator<Item = Span> + '_ {
    PaymentCardCandidates::new(input)
}

struct PaymentCardCandidates<'a> {
    input: &'a str,
    cursor: usize,
}

impl<'a> PaymentCardCandidates<'a> {
    const fn new(input: &'a str) -> Self {
        Self { input, cursor: 0 }
    }
}

impl Iterator for PaymentCardCandidates<'_> {
    type Item = Span;

    fn next(&mut self) -> Option<Self::Item> {
        let bytes = self.input.as_bytes();
        loop {
            let mut start = self.cursor;
            while let Some(&byte) = bytes.get(start) {
                if byte.is_ascii_digit() {
                    break;
                }
                start += 1;
            }
            if start >= bytes.len() {
                self.cursor = bytes.len();
                return None;
            }

            let run_end = digit_run_end(bytes, start);
            // Retry from the next digit run after a failed attempt so a short
            // prefix token cannot hide a later card-length token.
            self.cursor = run_end;
            if let Some(span) = candidate_at(self.input, start, run_end) {
                self.cursor = span.end();
                return Some(span);
            }
        }
    }
}

fn digit_run_end(bytes: &[u8], start: usize) -> usize {
    let mut cursor = start;
    while let Some(&byte) = bytes.get(cursor) {
        if !byte.is_ascii_digit() {
            break;
        }
        cursor += 1;
    }
    cursor
}

fn candidate_at(input: &str, start: usize, run_end: usize) -> Option<Span> {
    let bytes = input.as_bytes();
    let first_len = run_end - start;
    if bytes.get(start) == Some(&b'0') {
        return None;
    }

    if first_len >= PAYMENT_CARD_MIN_LEN {
        if first_len > PAYMENT_CARD_MAX_LEN {
            return None;
        }
        return validate_candidate(input, start, run_end, None);
    }

    let separator = *bytes.get(run_end)?;
    if separator != b' ' && separator != b'-' {
        return None;
    }
    let next_digit_start = run_end.checked_add(1)?;
    if !bytes
        .get(next_digit_start)
        .is_some_and(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    if let Some(guard) = left_separator_guard(input, start)
        && separator_continues_chain(guard, Some(separator))
    {
        return None;
    }

    let mut cursor = run_end;
    let mut digits = first_len;
    let mut groups = 1usize;
    while bytes.get(cursor) == Some(&separator)
        && bytes
            .get(cursor + 1)
            .is_some_and(|byte| byte.is_ascii_digit())
    {
        cursor += 1;
        let group_end = digit_run_end(bytes, cursor);
        let group_len = group_end - cursor;
        // A compact card-length group after whitespace is an independent token,
        // even when earlier short groups could otherwise be merged with it.
        if separator == b' ' && group_len >= PAYMENT_CARD_MIN_LEN {
            return None;
        }
        digits = digits.saturating_add(group_len);
        groups += 1;
        if digits > PAYMENT_CARD_MAX_LEN || groups > MAX_GROUPED_GROUPS {
            return None;
        }
        cursor = group_end;
    }

    if digits < PAYMENT_CARD_MIN_LEN {
        return None;
    }
    if !(MIN_GROUPED_GROUPS..=MAX_GROUPED_GROUPS).contains(&groups) {
        return None;
    }
    if first_len < MIN_FIRST_GROUP_LEN {
        return None;
    }

    validate_candidate(input, start, cursor, Some(separator))
}

fn validate_candidate(
    input: &str,
    start: usize,
    end: usize,
    separator: Option<u8>,
) -> Option<Span> {
    let bytes = input.as_bytes();
    if bytes.get(start) == Some(&b'0') {
        return None;
    }
    if overlaps_valid_iban(input, start, end) {
        return None;
    }

    if !has_valid_left_boundary(input, start) || !has_valid_right_boundary(input, end) {
        return None;
    }

    if let Some(guard) = left_separator_guard(input, start)
        && separator_continues_chain(guard, separator)
    {
        return None;
    }
    if let Some(guard) = right_separator_guard(input, end)
        && separator_continues_chain(guard, separator)
    {
        return None;
    }

    Span::new(input, start, end).ok()
}

fn overlaps_valid_iban(input: &str, card_start: usize, card_end: usize) -> bool {
    let Some(window_start) = iban_window_start(input, card_start) else {
        return false;
    };
    let window_end_limit = card_start
        .saturating_add(MAX_RAW_IBAN_LEN)
        .saturating_add(IBAN_WINDOW_TRAILING_CONTEXT)
        .min(input.len());
    let window_end = ceil_char_boundary(input, window_end_limit);
    let Some(window) = input.get(window_start..window_end) else {
        return false;
    };

    for candidate in find_iban_candidates(window) {
        let span = candidate.span();
        let (Some(abs_start), Some(abs_end)) = (
            window_start.checked_add(span.start()),
            window_start.checked_add(span.end()),
        ) else {
            continue;
        };
        if abs_end <= card_start || abs_start >= card_end {
            continue;
        }
        if !has_valid_left_boundary(input, abs_start) || !has_valid_right_boundary(input, abs_end) {
            continue;
        }
        if iban_mod97_is_valid(candidate.normalized()) {
            return true;
        }
    }
    false
}

fn iban_window_start(input: &str, card_start: usize) -> Option<usize> {
    let lower = floor_char_boundary(input, card_start.saturating_sub(MAX_RAW_IBAN_LEN));
    let upper = card_start.saturating_add(1).min(input.len());
    let mut index = lower;
    while index < upper {
        let ch = input.get(index..)?.chars().next()?;
        if !ch.is_alphanumeric() || has_valid_left_boundary(input, index) {
            return Some(index);
        }
        index = index.checked_add(ch.len_utf8())?;
    }
    None
}

fn floor_char_boundary(input: &str, mut index: usize) -> usize {
    index = index.min(input.len());
    while index > 0 && !input.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn ceil_char_boundary(input: &str, mut index: usize) -> usize {
    index = index.min(input.len());
    while index < input.len() && !input.is_char_boundary(index) {
        index += 1;
    }
    index
}

fn left_separator_guard(input: &str, start: usize) -> Option<u8> {
    let bytes = input.as_bytes();
    let prefix = input.get(..start)?;
    let (separator_index, separator_char) = prefix.char_indices().next_back()?;
    let separator = match separator_char {
        ' ' | '\u{00A0}' | '\u{202F}' => b' ',
        '-' => b'-',
        '.' => b'.',
        ',' => b',',
        _ => return None,
    };
    let mut cursor = separator_index.checked_sub(1)?;
    if !bytes.get(cursor).is_some_and(|byte| byte.is_ascii_digit()) {
        return None;
    }

    let mut scanned = 0usize;
    while scanned < MAX_LEFT_CHAIN_SCAN {
        let byte = *bytes.get(cursor)?;
        if !byte.is_ascii_digit() {
            let ch = input.get(..cursor.checked_add(1)?)?.chars().next_back()?;
            return if ch.is_alphanumeric() {
                None
            } else {
                Some(separator)
            };
        }
        if cursor == 0 {
            return Some(separator);
        }
        cursor -= 1;
        scanned += 1;
    }
    Some(separator)
}

fn right_separator_guard(input: &str, end: usize) -> Option<u8> {
    let mut chars = input.get(end..)?.chars();
    let separator = match chars.next()? {
        ' ' | '\u{00A0}' | '\u{202F}' => b' ',
        '-' => b'-',
        '.' => b'.',
        ',' => b',',
        _ => return None,
    };
    chars
        .next()
        .is_some_and(|ch| ch.is_ascii_digit())
        .then_some(separator)
}

fn separator_continues_chain(separator: u8, candidate_separator: Option<u8>) -> bool {
    // Whitespace after a compact or hyphen-grouped card starts a new token;
    // only the same grouping separator, a hyphen, a dot or a comma continues/embeds it.
    match candidate_separator {
        Some(chain_separator) => {
            separator == chain_separator || matches!(separator, b'-' | b'.' | b',')
        }
        None => matches!(separator, b'-' | b'.' | b','),
    }
}

fn luhn_accumulate(sum: &mut u32, double_digit: &mut bool, byte: u8) -> bool {
    if !byte.is_ascii_digit() {
        return false;
    }
    let mut digit = u32::from(byte - b'0');
    if *double_digit {
        digit *= 2;
        if digit > 9 {
            digit -= 9;
        }
    }
    *sum = (*sum + digit) % 10;
    *double_digit = !*double_digit;
    true
}

fn card_span_passes_luhn(input: &str, span: Span) -> bool {
    let Some(slice) = span.slice(input) else {
        return false;
    };

    let mut sum = 0u32;
    let mut double_digit = false;
    let mut digit_count = 0usize;
    for &byte in slice.as_bytes().iter().rev() {
        if byte == b' ' || byte == b'-' {
            continue;
        }
        if !luhn_accumulate(&mut sum, &mut double_digit, byte) {
            return false;
        }
        digit_count += 1;
    }
    digit_count >= 2 && sum == 0
}

#[cfg(test)]
mod tests {
    use super::{
        PAYMENT_CARD_MAX_LEN, PAYMENT_CARD_MIN_LEN, PaymentCardDetector,
        find_payment_card_candidates, luhn_is_valid,
    };
    use crate::detector::{Detector, IncompleteReason};
    use crate::finding::Severity;
    use crate::scanner::{ScanBudget, ScanStatus, Scanner};

    #[test]
    fn luhn_is_valid_handles_known_values_and_invalid_inputs() {
        for valid in [
            "18",
            "4000000000006",
            "4532015112830366",
            "378282246310005",
            "5555555555554444",
            "6011111111111117",
            "4000000000000000006",
            "400000000002",
            "40000000000000000002",
        ] {
            assert!(luhn_is_valid(valid), "expected valid Luhn: {valid}");
        }

        for invalid in [
            "",
            "0",
            "4",
            "4000000000007",
            "4532015112830367",
            "4532015112830368",
            "0000000000000001",
            "453201511283036a",
            "٤٥٣٢٠١٥١١٢٨٣٠٣٦٦",
            "4532 0151 1283 0366",
            "+4532015112830366",
        ] {
            assert!(!luhn_is_valid(invalid), "expected invalid Luhn: {invalid}");
        }
    }

    #[test]
    fn payment_card_detector_reports_valid_cards_in_supported_formats()
    -> Result<(), Box<dyn std::error::Error>> {
        let detector = PaymentCardDetector;
        assert_eq!(detector.id(), PaymentCardDetector::ID);
        assert_eq!(detector.id().as_str(), "payment_card");
        assert_eq!(detector.severity(), Severity::Critical);
        assert_eq!(PAYMENT_CARD_MIN_LEN, 13);
        assert_eq!(PAYMENT_CARD_MAX_LEN, 19);

        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        for valid in [
            "4532015112830366",
            "4532 0151 1283 0366",
            "4532-0151-1283-0366",
            "3782 822463 10005",
            "3782-822463-10005",
            "5555 5555 5555 4444",
            "6011 1111 1111 1117",
            "4000000000006",
            "4000000000000000006",
            "4000 0000 0000 0000 006",
        ] {
            let report = scanner.scan(valid)?;
            assert!(report.is_complete(), "scan incomplete for {valid}");
            assert_eq!(report.candidates_evaluated(), 1, "for {valid}");
            assert_eq!(report.findings().len(), 1, "for {valid}");
            assert_eq!(
                report.findings()[0].span().as_range(),
                0..valid.len(),
                "for {valid}"
            );
            assert_eq!(report.findings()[0].detector_id(), PaymentCardDetector::ID);
            assert_eq!(report.findings()[0].severity(), Severity::Critical);
        }

        let input = "Café 4532-0151-1283-0366.";
        let report = scanner.scan(input)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 1);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(report.findings()[0].span().as_range(), 6..25);
        assert_eq!(
            report.findings()[0].span().slice(input),
            Some("4532-0151-1283-0366")
        );
        Ok(())
    }

    #[test]
    fn find_payment_card_candidates_skips_luhn_but_yields_syntactic_formats() {
        for (input, expected) in [
            ("4532015112830366", Some((0, 16))),
            ("4532 0151 1283 0366", Some((0, 19))),
            ("4532-0151-1283-0366", Some((0, 19))),
            ("3782 822463 10005", Some((0, 17))),
            ("3782-822463-10005", Some((0, 17))),
            ("4000 000 000 006", Some((0, 16))),
            ("4000 0000 0000 6", Some((0, 16))),
            ("4000 0000 0000 0000 006", Some((0, 23))),
            ("4532 0151 1283 0367", Some((0, 19))),
            // A card-length compact run is its own whitespace-separated token.
            ("4532015112830366 1234", Some((0, 16))),
        ] {
            let spans: Vec<(usize, usize)> = find_payment_card_candidates(input)
                .map(|span| (span.start(), span.end()))
                .collect();
            assert_eq!(
                spans,
                expected.into_iter().collect::<Vec<_>>(),
                "input: {input:?}"
            );
        }

        for input in [
            "0000 0000 0000 0000",
            "0000000000000",
            "4532 0151-1283 0366",
            "4532  0151 1283 0366",
            "4532--0151-1283-0366",
            "4532.0151.1283.0366",
            "4532\t0151\t1283\t0366",
            "4532\n0151 1283 0366",
            "4532 0151 1283 0366 1234",
            "400 0000 0000 006",
            "4 000 0000 0000 006",
            "4000 0 0 0 0 00006",
        ] {
            assert_eq!(
                find_payment_card_candidates(input).count(),
                0,
                "unexpected card candidate in {input:?}"
            );
        }
    }

    #[test]
    fn find_payment_card_candidates_rejects_out_of_range_lengths_and_longer_chains() {
        for input in [
            "400000000002",
            "4000 0000 0002",
            "40000000000000000002",
            "4000 0000 0000 0000 0002",
            "45320151128303661234",
            "4532015112830366-12",
            "4532015112830366.50",
            "123-4532015112830366",
            "123.4532015112830366",
            "A4532015112830366",
            "4532015112830366Z",
            "ñ4532015112830366",
            "4532015112830366é",
            "4532015112830366ñ",
        ] {
            assert_eq!(
                find_payment_card_candidates(input).count(),
                0,
                "unexpected card candidate in {input:?}"
            );
        }

        let allowed = "CARD-4532015112830366";
        let spans: Vec<(usize, usize)> = find_payment_card_candidates(allowed)
            .map(|span| (span.start(), span.end()))
            .collect();
        assert_eq!(spans, vec![(5, 21)]);

        let unicode_input = "Café 4532 0151 1283 0366,";
        let spans: Vec<(usize, usize)> = find_payment_card_candidates(unicode_input)
            .map(|span| (span.start(), span.end()))
            .collect();
        assert_eq!(spans, vec![(6, 25)]);
    }

    #[test]
    fn payment_card_treats_whitespace_separated_card_tokens_independently()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        let cases: &[(&str, &[(usize, usize)])] = &[
            (
                "4532-0151-1283-0366 3782-822463-10005",
                &[(0, 19), (20, 37)],
            ),
            ("4532015112830366 378282246310005", &[(0, 16), (17, 32)]),
            ("2026 4532-0151-1283-0366", &[(5, 24)]),
            ("1 4532015112830366", &[(2, 18)]),
            ("612345678 4532-0151-1283-0366", &[(10, 29)]),
            ("4532-0151-1283-0366 2026", &[(0, 19)]),
            ("4532-0151-1283-0366 12", &[(0, 19)]),
            // A card-length compact token is complete even before a short token.
            ("4532015112830366 1234", &[(0, 16)]),
            // A short whitespace-separated prefix does not hide a compact card token
            // even when their combined digit count is within 19.
            ("2026 378282246310005", &[(5, 20)]),
            ("1234 378282246310005", &[(5, 20)]),
            ("12345 40000000000002", &[(6, 20)]),
            ("123456 4000000000006", &[(7, 20)]),
            ("2026 1 4000000000006", &[(7, 20)]),
            ("2026 3 4000000000006", &[(7, 20)]),
            ("2026 1 2 4000000000006", &[(9, 22)]),
            ("2026 1 4000000000000000006", &[(7, 26)]),
            ("2026 4532015112830366", &[(5, 21)]),
            ("2026 378282246310005 1234", &[(5, 20)]),
        ];

        for &(input, expected) in cases {
            let candidate_spans: Vec<(usize, usize)> = find_payment_card_candidates(input)
                .map(|span| (span.start(), span.end()))
                .collect();
            assert_eq!(candidate_spans, expected.to_vec(), "candidates: {input:?}");

            let report = scanner.scan(input)?;
            assert!(report.is_complete(), "scan incomplete: {input:?}");
            assert_eq!(report.candidates_evaluated(), expected.len(), "{input:?}");
            assert_eq!(report.findings().len(), expected.len(), "{input:?}");
            for (finding, &(start, end)) in report.findings().iter().zip(expected) {
                assert_eq!(finding.span().as_range(), start..end, "{input:?}");
            }
        }

        let invalid_luhn = "2026 1 4000000000007";
        let invalid_candidates: Vec<(usize, usize)> = find_payment_card_candidates(invalid_luhn)
            .map(|span| (span.start(), span.end()))
            .collect();
        assert_eq!(invalid_candidates, vec![(7, 20)]);
        assert!(scanner.scan(invalid_luhn)?.findings().is_empty());
        Ok(())
    }

    #[test]
    fn payment_card_rejects_single_overlong_grouped_chain_without_substring()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        for input in [
            // Luhn-valid 20-digit chain: reject the whole chain rather than a substring.
            "4000 0000 0000 0000 0002",
            "4000-0000-0000-0000-0002",
            "45320151128303661234",
            "4532015112830366-12",
            "4532 0151 1283 0366\u{00A0}1234",
            "4532 0151 1283 0366\u{202F}1234",
        ] {
            assert_eq!(
                find_payment_card_candidates(input).count(),
                0,
                "candidate: {input:?}"
            );
            let report = scanner.scan(input)?;
            assert!(report.is_complete(), "{input:?}");
            assert_eq!(report.candidates_evaluated(), 0, "{input:?}");
            assert!(report.findings().is_empty(), "{input:?}");
        }
        Ok(())
    }

    #[test]
    fn payment_card_rejects_candidates_overlapping_full_valid_ibans()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        for input in [
            "GB81 WEST 4000 0000 0000 02",
            "GB81-WEST-4000-0000-0000-02",
            "GB81WEST 4000 0000 0000 02",
            "GB81WEST-4000-0000-0000-02",
            "RO92 AAAA 4532 0151 1283 0366",
            "RO92-AAAA-4532-0151-1283-0366",
            "RO92AAAA 4532 0151 1283 0366",
            "RO92AA AA 4532 0151 1283 0366",
            "gb81 west 4000 0000 0000 02",
            "RO92 AAAA 4532015112830366",
            "FR30 1234 567A 3782 8224 6310 005",
            "IT78 X054 281A 3782 8224 6310 005",
            "CY34 0020 012A 4532 0151 1283 0366",
            "MT73 MALT 0110 0AAA 3782 8224 6310 005",
            "LC31 HEMM 0001 AAAA 4532 0151 1283 0366",
            "SC46 MCBL 0103 AAAA 3782 8224 6310 005",
            "GB92 NW BK 4000 0000 0000 02",
            "RO92 AA AA 4532 0151 1283 0366",
        ] {
            assert_eq!(
                find_payment_card_candidates(input).count(),
                0,
                "candidate: {input:?}"
            );
            let report = scanner.scan(input)?;
            assert!(report.is_complete(), "{input:?}");
            assert_eq!(report.candidates_evaluated(), 0, "{input:?}");
            assert!(report.findings().is_empty(), "{input:?}");
        }

        let control = "INV12 4532-0151-1283-0366";
        let report = scanner.scan(control)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 1);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(report.findings()[0].span().as_range(), 6..25);

        for input in [
            "ES01 VISA 4532 0151 1283 0366",
            "AB12 CD34 4532 0151 1283 0366",
            "DE89 VISA 4532 0151 1283 0366",
            "ID01 VISA 4532 0151 1283 0366",
        ] {
            let spans: Vec<(usize, usize)> = find_payment_card_candidates(input)
                .map(|span| (span.start(), span.end()))
                .collect();
            assert_eq!(spans, vec![(10, 29)], "candidates: {input:?}");
            let report = scanner.scan(input)?;
            assert!(report.is_complete(), "{input:?}");
            assert_eq!(report.candidates_evaluated(), 1, "{input:?}");
            assert_eq!(report.findings().len(), 1, "{input:?}");
            assert_eq!(report.findings()[0].span().as_range(), 10..29);
            assert_eq!(
                report.findings()[0].detector_id().as_str(),
                "payment_card",
                "{input:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn payment_card_iban_overlap_guard_handles_utf8_boundaries_and_long_prefixes()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        let prefix = "😀".repeat(80);

        let valid_iban = format!("{prefix} GB81WEST 4000 0000 0000 02");
        let report = scanner.scan(&valid_iban)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 0);
        assert!(report.findings().is_empty());

        let separate_card = format!("{prefix} 4532015112830366");
        let card_start = prefix.len() + 1;
        let report = scanner.scan(&separate_card)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 1);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(
            report.findings()[0].span().as_range(),
            card_start..separate_card.len()
        );
        Ok(())
    }

    #[test]
    fn payment_card_detector_enforces_budgets_and_luhn_validation()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        let invalid_report = scanner.scan("4532 0151 1283 0367, 4000 0000 0002")?;
        assert!(invalid_report.is_complete());
        assert_eq!(invalid_report.candidates_evaluated(), 1);
        assert!(invalid_report.findings().is_empty());

        let prose_report = scanner.scan("Café 2026 sin tarjetas")?;
        assert!(prose_report.is_complete());
        assert_eq!(prose_report.candidates_evaluated(), 0);
        assert!(prose_report.findings().is_empty());

        let candidate_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(1, 10))
            .register(PaymentCardDetector)
            .build()?;
        let candidate_report =
            candidate_scanner.scan("4532 0151 1283 0367, 4532-0151-1283-0366")?;
        assert_eq!(
            candidate_report.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(candidate_report.candidates_evaluated(), 1);
        assert!(candidate_report.findings().is_empty());

        let result_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(10, 1))
            .register(PaymentCardDetector)
            .build()?;
        let result_report = result_scanner.scan("4532015112830366, 378282246310005")?;
        assert_eq!(
            result_report.status(),
            ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
        );
        assert_eq!(result_report.candidates_evaluated(), 2);
        assert_eq!(result_report.findings().len(), 1);
        assert_eq!(result_report.findings()[0].span().as_range(), 0..16);
        Ok(())
    }

    #[test]
    fn payment_card_detector_debug_and_report_omit_raw_synthetic_card()
    -> Result<(), Box<dyn std::error::Error>> {
        let marker = "4532-0151-1283-0366";
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        let report = scanner.scan(&format!("Tarjeta: {marker}."))?;
        assert_eq!(report.findings().len(), 1);

        let detector_debug = format!("{PaymentCardDetector:?}");
        let report_debug = format!("{report:?}");
        let report_alt_debug = format!("{report:#?}");
        let finding_debug = format!("{:?}", report.findings()[0]);
        for text in [
            detector_debug,
            report_debug,
            report_alt_debug,
            finding_debug,
        ] {
            assert!(!text.contains(marker));
            assert!(!text.contains("4532"));
        }
        Ok(())
    }

    #[test]
    fn payment_card_rejects_decimal_comma_chains_and_preserves_controls()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;

        for rejected in [
            "0,4532015112830366",
            "0.4532015112830366",
            "4532015112830366,00",
            "4532015112830366.00",
            "4532015112830366,50",
            "123,4532015112830366",
            "0,4532 0151 1283 0366",
            "0.4532 0151 1283 0366",
            "4532 0151 1283 0366,00",
            "4532 0151 1283 0366.00",
            "0,4532-0151-1283-0366",
            "4532-0151-1283-0366,00",
            "€0,4532015112830366",
            "4532015112830366,378282246310005",
            "0,4532015112830367",
            "4532015112830367,00",
        ] {
            assert_eq!(
                find_payment_card_candidates(rejected).count(),
                0,
                "candidate: {rejected:?}"
            );
            let report = scanner.scan(rejected)?;
            assert!(report.is_complete(), "{rejected:?}");
            assert_eq!(report.candidates_evaluated(), 0, "{rejected:?}");
            assert!(report.findings().is_empty(), "{rejected:?}");
        }

        let preserved: &[(&str, &[(usize, usize)])] = &[
            ("4532015112830366", &[(0, 16)]),
            ("ID0,4532015112830366", &[(4, 20)]),
            ("ID0.4532015112830366", &[(4, 20)]),
            ("ID0,4532-0151-1283-0366", &[(4, 23)]),
            ("ID0.4532-0151-1283-0366", &[(4, 23)]),
            ("label,4532015112830366", &[(6, 22)]),
            ("4532015112830366,", &[(0, 16)]),
            ("4532015112830366,.", &[(0, 16)]),
            ("4532015112830366, 378282246310005", &[(0, 16), (18, 33)]),
            (
                "4532 0151 1283 0366, 3782 822463 10005",
                &[(0, 19), (21, 38)],
            ),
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
            .register(PaymentCardDetector)
            .build()?;
        let skipped =
            budget_scanner.scan("0,4532015112830366 4532015112830366,00 378282246310005")?;
        assert_eq!(skipped.status(), ScanStatus::Complete);
        assert_eq!(skipped.candidates_evaluated(), 1);
        assert_eq!(skipped.findings().len(), 1);
        assert_eq!(skipped.findings()[0].span().as_range(), 39..54);

        let invalid_budget = budget_scanner.scan("4532015112830367, 378282246310005")?;
        assert_eq!(
            invalid_budget.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(invalid_budget.candidates_evaluated(), 1);
        assert!(invalid_budget.findings().is_empty());
        Ok(())
    }
}
