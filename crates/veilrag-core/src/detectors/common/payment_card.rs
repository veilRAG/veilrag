//! Payment card detection and Luhn validation.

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

/// Detector for payment card candidates validated with the Luhn mod-10 check.
///
/// Candidates may be compact or consistently grouped with single ASCII spaces
/// or hyphens. Digit counts outside 13..=19 and candidates starting with `0`
/// are rejected before Luhn validation.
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
/// digits using single ASCII spaces or hyphens. Boundary guards reject embedded
/// and longer-number substrings.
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

            let chain = parse_digit_chain(bytes, start);
            self.cursor = chain.end;
            if let Some(span) = validate_chain(self.input, start, &chain) {
                return Some(span);
            }
        }
    }
}

struct DigitChain {
    end: usize,
    digits: usize,
    groups: usize,
    first_group_len: usize,
    separator: Option<u8>,
    mixed_separators: bool,
}

fn parse_digit_chain(bytes: &[u8], start: usize) -> DigitChain {
    let mut cursor = start;
    let mut digits = 0usize;
    let mut first_group_len = 0usize;

    while let Some(&byte) = bytes.get(cursor) {
        if byte.is_ascii_digit() {
            cursor += 1;
            digits += 1;
            first_group_len += 1;
        } else {
            break;
        }
    }

    let mut groups = 1usize;
    let mut separator: Option<u8> = None;
    let mut mixed_separators = false;

    while let Some(&candidate_separator) = bytes.get(cursor) {
        if candidate_separator != b' ' && candidate_separator != b'-' {
            break;
        }
        let Some(&next) = bytes.get(cursor + 1) else {
            break;
        };
        if !next.is_ascii_digit() {
            break;
        }

        match separator {
            None => separator = Some(candidate_separator),
            Some(existing) if existing != candidate_separator => mixed_separators = true,
            Some(_) => {}
        }

        cursor += 1;
        while let Some(&byte) = bytes.get(cursor) {
            if byte.is_ascii_digit() {
                cursor += 1;
                digits += 1;
            } else {
                break;
            }
        }
        groups += 1;
    }

    DigitChain {
        end: cursor,
        digits,
        groups,
        first_group_len,
        separator,
        mixed_separators,
    }
}

fn validate_chain(input: &str, start: usize, chain: &DigitChain) -> Option<Span> {
    let bytes = input.as_bytes();
    let end = chain.end;

    if chain.digits < PAYMENT_CARD_MIN_LEN || chain.digits > PAYMENT_CARD_MAX_LEN {
        return None;
    }
    if chain.mixed_separators {
        return None;
    }
    if bytes.get(start) == Some(&b'0') {
        return None;
    }

    if chain.separator.is_some() {
        if !(MIN_GROUPED_GROUPS..=MAX_GROUPED_GROUPS).contains(&chain.groups) {
            return None;
        }
        if chain.first_group_len < MIN_FIRST_GROUP_LEN
            || chain.first_group_len >= PAYMENT_CARD_MIN_LEN
        {
            return None;
        }
    }

    if !has_valid_left_boundary(input, start) || !has_valid_right_boundary(input, end) {
        return None;
    }

    if let Some(guard) = left_separator_guard(bytes, start)
        && separator_continues_chain(guard, chain.separator)
    {
        return None;
    }
    if let Some(guard) = right_separator_guard(bytes, end)
        && separator_continues_chain(guard, chain.separator)
    {
        return None;
    }

    Span::new(input, start, end).ok()
}

fn left_separator_guard(bytes: &[u8], start: usize) -> Option<u8> {
    let before_separator = bytes.get(start.checked_sub(2)?)?;
    if !before_separator.is_ascii_digit() {
        return None;
    }
    bytes.get(start - 1).copied()
}

fn right_separator_guard(bytes: &[u8], end: usize) -> Option<u8> {
    let separator = *bytes.get(end)?;
    let after_separator = bytes.get(end + 1)?;
    if after_separator.is_ascii_digit() {
        Some(separator)
    } else {
        None
    }
}

fn separator_continues_chain(separator: u8, candidate_separator: Option<u8>) -> bool {
    match candidate_separator {
        Some(chain_separator) => {
            separator == chain_separator
                || separator == b' '
                || separator == b'-'
                || separator == b'.'
        }
        None => separator == b'-' || separator == b'.',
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
            "4532015112830366 1234",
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
}
