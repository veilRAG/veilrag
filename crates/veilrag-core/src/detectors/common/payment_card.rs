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
/// or hyphens. A card-length first digit run is treated as a standalone compact
/// whitespace-separated token, while a short first run may form a same-format
/// grouped chain that is rejected as a whole when overlong. Digit counts outside
/// 13..=19, candidates starting with `0`, and card-like groups embedded after an
/// IBAN `CCdd<sep>AAAA<sep>` prefix (ASCII alphanumeric bank-code group) are
/// rejected before Luhn validation.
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
/// independent whitespace-separated tokens; boundary and IBAN-prefix guards
/// reject embedded, overlong and longer-number substrings.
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
    if !bytes
        .get(run_end + 1)
        .is_some_and(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    if let Some(guard) = left_separator_guard(bytes, start)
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
    let card_digits = input
        .as_bytes()
        .get(start..end)?
        .iter()
        .filter(|byte| byte.is_ascii_digit())
        .count();
    if preceded_by_iban_group_prefix(input, start, card_digits) {
        return None;
    }

    if !has_valid_left_boundary(input, start) || !has_valid_right_boundary(input, end) {
        return None;
    }

    if let Some(guard) = left_separator_guard(bytes, start)
        && separator_continues_chain(guard, separator)
    {
        return None;
    }
    if let Some(guard) = right_separator_guard(bytes, end)
        && separator_continues_chain(guard, separator)
    {
        return None;
    }

    Span::new(input, start, end).ok()
}

fn preceded_by_iban_group_prefix(input: &str, start: usize, card_digits: usize) -> bool {
    let bytes = input.as_bytes();
    let Some(prefix_start) = start.checked_sub(10) else {
        return false;
    };
    let Some(prefix) = bytes.get(prefix_start..start) else {
        return false;
    };
    let Ok(prefix) = <[u8; 10]>::try_from(prefix) else {
        return false;
    };
    let [
        country_high,
        country_low,
        check_high,
        check_low,
        first_separator,
        bank0,
        bank1,
        bank2,
        bank3,
        second_separator,
    ] = prefix;

    let separator_ok =
        matches!(first_separator, b' ' | b'-') && second_separator == first_separator;
    let country_bytes = [country_high, country_low];
    let country_ok = country_high.is_ascii_alphabetic() && country_low.is_ascii_alphabetic();
    let check_digits_ok = check_high.is_ascii_digit() && check_low.is_ascii_digit();
    let bank_code_ok = [bank0, bank1, bank2, bank3]
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric());
    let country_length_ok = std::str::from_utf8(&country_bytes)
        .ok()
        .and_then(super::iban::iban_country_length)
        .is_some_and(|length| length == 8 + card_digits);
    separator_ok
        && country_ok
        && check_digits_ok
        && bank_code_ok
        && country_length_ok
        && has_valid_left_boundary(input, prefix_start)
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
    // Whitespace after a compact or hyphen-grouped card starts a new token;
    // only the same grouping separator, a hyphen or a dot continues/embeds it.
    match candidate_separator {
        Some(chain_separator) => {
            separator == chain_separator || separator == b'-' || separator == b'.'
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
    fn payment_card_rejects_candidates_after_iban_group_prefix()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        for input in [
            "GB81 WEST 4000 0000 0000 02",
            "GB81-WEST-4000-0000-0000-02",
            "RO92 AAAA 4532 0151 1283 0366",
            "RO92-AAAA-4532-0151-1283-0366",
            "gb81 west 4000 0000 0000 02",
            "RO92 AAAA 4532015112830366",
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

        let non_iban = scanner.scan("ID01 VISA 4532 0151 1283 0366")?;
        assert!(non_iban.is_complete());
        assert_eq!(non_iban.findings().len(), 1);
        assert_eq!(
            non_iban.findings()[0].detector_id().as_str(),
            "payment_card"
        );
        assert_eq!(report.findings()[0].span().as_range(), 6..25);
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
}
