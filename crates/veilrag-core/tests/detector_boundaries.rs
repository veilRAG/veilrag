//! Independent public API regression coverage for issues #33, #34, #35, #36 and #38.
//!
//! Covers grouped payment-card short-neighbor and slash-token rules, IBAN
//! trailing amounts and card-suffix overlap, Spanish phone adjacent-token
//! boundaries, the U+0020/U+00A0/U+202F grouping-space class, and the narrow
//! compact `1`-prefix payment-card eligibility heuristic.
//!
//! All identifiers and timestamps are synthetic.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::error::Error;

use veilrag_core::detectors::common::{
    IbanDetector, PaymentCardDetector, iban_mod97_is_valid, luhn_is_valid, normalize_iban,
};
use veilrag_core::detectors::spain::{NussDetector, SpainPhoneDetector};
use veilrag_core::{
    DetectorId, Finding, IncompleteReason, ScanBudget, ScanReport, ScanStatus, Scanner, Severity,
    Span,
};

// First synthetic fixtures in tests/corpus/card/cases.txt, iban/cases.txt,
// phone/cases.txt, and the grouped form of the standard valid NUSS control.
const CARD_A: &str = "4532 0151 1283 0366";
const CARD_A_COMPACT: &str = "4532015112830366";
const CARD_A_HYPHENATED: &str = "4532-0151-1283-0366";
const IBAN_ES: &str = "ES91 2100 0418 4502 0005 1332";
const PHONE_GROUPED: &str = "612 345 678";
const PHONE_COMPACT: &str = "612345678";
const NUSS_GROUPED: &str = "28 12345678 40";

const NBSP: &str = "\u{00A0}";
const NNBSP: &str = "\u{202F}";

const LUHN_EPOCH_TRIO: [&str; 3] = ["1798070400054", "1798070400054000", "1798070400054000000"];

const ISSUE_EPOCH_EXAMPLES: [&str; 3] =
    ["1798070400000", "1798070400000000", "1798070400000000000"];

#[derive(Clone, Copy)]
struct ExpectedFinding {
    start: usize,
    end: usize,
    detector: DetectorId,
    severity: Severity,
}

impl ExpectedFinding {
    const fn new(start: usize, end: usize, detector: DetectorId, severity: Severity) -> Self {
        Self {
            start,
            end,
            detector,
            severity,
        }
    }
}

fn card_scanner() -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder().register(PaymentCardDetector).build()?)
}

fn iban_scanner() -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder().register(IbanDetector).build()?)
}

fn phone_scanner() -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder().register(SpainPhoneDetector).build()?)
}

fn nuss_scanner() -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder().register(NussDetector).build()?)
}

fn budget_card_scanner(
    max_candidates: usize,
    max_results: usize,
) -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder()
        .with_budget(ScanBudget::new(max_candidates, max_results))
        .register(PaymentCardDetector)
        .build()?)
}

fn financial_scanners() -> Result<(Scanner, Scanner), Box<dyn Error>> {
    let forward = Scanner::builder()
        .register(IbanDetector)
        .register(PaymentCardDetector)
        .build()?;
    let reverse = Scanner::builder()
        .register(PaymentCardDetector)
        .register(IbanDetector)
        .build()?;
    Ok((forward, reverse))
}

fn all_detector_scanners() -> Result<(Scanner, Scanner), Box<dyn Error>> {
    let forward = Scanner::builder()
        .register(SpainPhoneDetector)
        .register(IbanDetector)
        .register(NussDetector)
        .register(PaymentCardDetector)
        .build()?;
    let reverse = Scanner::builder()
        .register(PaymentCardDetector)
        .register(NussDetector)
        .register(IbanDetector)
        .register(SpainPhoneDetector)
        .build()?;
    Ok((forward, reverse))
}

fn budget_all_detector_scanner(
    max_candidates: usize,
    max_results: usize,
) -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder()
        .with_budget(ScanBudget::new(max_candidates, max_results))
        .register(SpainPhoneDetector)
        .register(IbanDetector)
        .register(NussDetector)
        .register(PaymentCardDetector)
        .build()?)
}

fn assert_findings(
    scanner: &Scanner,
    input: &str,
    expected: &[ExpectedFinding],
) -> Result<ScanReport, Box<dyn Error>> {
    let mut expected_findings = Vec::with_capacity(expected.len());
    for &item in expected {
        expected_findings.push(Finding::new(
            item.detector,
            Span::new(input, item.start, item.end)?,
            item.severity,
        ));
    }
    expected_findings.sort();

    let report = scanner.scan(input)?;
    assert_eq!(report.status(), ScanStatus::Complete, "input={input:?}");
    assert!(report.is_complete(), "input={input:?}");
    assert_eq!(
        report.incomplete_reason(),
        None,
        "input={input:?} incomplete reason"
    );
    assert_eq!(
        report.findings(),
        expected_findings.as_slice(),
        "input={input:?} findings"
    );
    Ok(report)
}

fn assert_no_findings(
    scanner: &Scanner,
    input: &str,
    expected_candidates: Option<usize>,
) -> Result<(), Box<dyn Error>> {
    let report = scanner.scan(input)?;
    assert_eq!(report.status(), ScanStatus::Complete, "input={input:?}");
    assert!(report.is_complete(), "input={input:?}");
    assert_eq!(report.incomplete_reason(), None, "input={input:?}");
    assert!(
        report.findings().is_empty(),
        "unexpected findings input={input:?}: {:?}",
        report.findings()
    );
    if let Some(candidates) = expected_candidates {
        assert_eq!(
            report.candidates_evaluated(),
            candidates,
            "input={input:?} candidate count"
        );
    }
    Ok(())
}

fn replace_spaces(input: &str, separator: &str) -> String {
    input.replace(' ', separator)
}

fn mix_grouping_spaces(input: &str) -> String {
    let mut output = String::new();
    let mut index = 0usize;
    for ch in input.chars() {
        if ch == ' ' {
            match index % 3 {
                0 => output.push(' '),
                1 => output.push_str(NBSP),
                _ => output.push_str(NNBSP),
            }
            index += 1;
        } else {
            output.push(ch);
        }
    }
    output
}

#[test]
fn financial_grouped_card_trailing_short_neighbors_keep_card_a_span() -> Result<(), Box<dyn Error>>
{
    let scanner = card_scanner()?;
    assert!(luhn_is_valid("453201511283036618"));

    let inputs = [
        format!("{CARD_A} 12/28"),
        format!("{CARD_A} 123"),
        format!("{CARD_A} 50 EUR"),
        format!("{CARD_A} 1"),
        format!("{CARD_A} 18"),
        format!("{CARD_A} 24/12/2026"),
    ];
    for input in inputs {
        let report = assert_findings(
            &scanner,
            &input,
            &[ExpectedFinding::new(
                0,
                19,
                PaymentCardDetector::ID,
                Severity::Critical,
            )],
        )?;
        let finding = report.findings().first().ok_or("missing card finding")?;
        assert_eq!(finding.span().slice(&input), Some(CARD_A));
        assert_eq!(finding.detector_id(), PaymentCardDetector::ID);
    }

    let double_luhn = format!("{CARD_A} 18");
    assert_eq!(double_luhn.len(), 22);
    let report = scanner.scan(&double_luhn)?;
    assert_eq!(report.findings().len(), 1);
    assert_eq!(report.findings()[0].span().as_range(), 0..19);
    assert_eq!(
        report.findings()[0].span().slice(&double_luhn),
        Some(CARD_A)
    );
    Ok(())
}

#[test]
fn financial_grouped_card_left_neighbors_keep_card_a_span() -> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;
    let cases = [
        (format!("12/28 {CARD_A}"), 6usize, 25usize),
        (format!("123 {CARD_A}"), 4, 23),
        (format!("50 {CARD_A}"), 3, 22),
        (format!("1 {CARD_A}"), 2, 21),
        (format!("18 {CARD_A}"), 3, 22),
        (format!("50 EUR {CARD_A}"), 7, 26),
        (format!("24/12/2026 {CARD_A}"), 11, 30),
    ];
    for (input, start, end) in cases {
        let report = assert_findings(
            &scanner,
            &input,
            &[ExpectedFinding::new(
                start,
                end,
                PaymentCardDetector::ID,
                Severity::Critical,
            )],
        )?;
        assert_eq!(
            report.findings()[0].span().slice(&input),
            Some(CARD_A),
            "input={input:?}"
        );
    }
    Ok(())
}

#[test]
fn financial_grouped_card_negatives_and_interior_substrings_are_preserved()
-> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;

    for input in [format!("{CARD_A} 2028"), format!("{CARD_A} 1234")] {
        assert_eq!(
            input.matches(|ch: char| ch.is_ascii_digit()).count(),
            20,
            "expected 20-digit grouped chain for {input:?}"
        );
        assert_no_findings(&scanner, &input, None)?;
    }

    for extra in [
        "1234",
        "12345",
        "123456",
        "1234567",
        "12345678",
        "123456789",
    ] {
        let input = format!("{CARD_A} {extra}");
        let digit_count = input.matches(|ch: char| ch.is_ascii_digit()).count();
        assert!((20..=25).contains(&digit_count));
        assert_no_findings(&scanner, &input, None)?;
    }

    for input in [
        format!("999{CARD_A_COMPACT}999"),
        format!("9999 {CARD_A} 9999"),
        format!("ID{CARD_A_COMPACT}"),
        format!("{CARD_A_COMPACT}Z"),
        format!("9999-{CARD_A}"),
    ] {
        assert_no_findings(&scanner, &input, None)?;
    }
    Ok(())
}

#[test]
fn financial_grouped_card_19_digit_card_with_invalid_16_digit_prefix_is_detected()
-> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;
    let card = "4532 0151 1283 0367 003";
    assert_eq!(card.len(), 23);
    assert!(luhn_is_valid("4532015112830367003"));
    assert!(!luhn_is_valid("4532015112830367"));

    assert_findings(
        &scanner,
        card,
        &[ExpectedFinding::new(
            0,
            23,
            PaymentCardDetector::ID,
            Severity::Critical,
        )],
    )?;
    Ok(())
}

#[test]
fn financial_grouped_card_candidate_budget_exhaustion_stops_before_fallback()
-> Result<(), Box<dyn Error>> {
    let scanner = budget_card_scanner(0, 10)?;
    for input in [
        format!("{CARD_A} 18"),
        format!("{CARD_A} 12/28"),
        format!("{CARD_A} 123"),
    ] {
        let report = scanner.scan(&input)?;
        assert_eq!(
            report.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted),
            "input={input:?}"
        );
        assert!(!report.is_complete(), "input={input:?}");
        assert_eq!(
            report.incomplete_reason(),
            Some(IncompleteReason::CandidateBudgetExhausted),
            "input={input:?}"
        );
        assert_eq!(report.candidates_evaluated(), 0, "input={input:?}");
        assert!(report.findings().is_empty(), "input={input:?}");
    }

    let grouped_19 = "4000 0000 0000 0000 006";
    assert_eq!(grouped_19.len(), 23);
    assert!(luhn_is_valid("4000000000000000006"));
    assert!(!luhn_is_valid("4000000000000000"));
    let one_candidate = budget_card_scanner(1, 10)?;
    let report = one_candidate.scan(grouped_19)?;
    assert_eq!(
        report.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
    );
    assert!(!report.is_complete());
    assert_eq!(
        report.incomplete_reason(),
        Some(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(report.candidates_evaluated(), 1);
    assert!(report.findings().is_empty());
    Ok(())
}

#[test]
fn financial_grouped_card_slash_token_boundaries_are_symmetric_and_complete()
-> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;
    let card_len = CARD_A.len();
    assert_eq!(card_len, 19);

    for space in [" ", NBSP, NNBSP] {
        let separator_len = space.len();

        // Complete slash-delimited digit tokens remain independent in either order.
        for token in ["12/28", "24/12/2026", "1234/56", "12/2028", "12/08"] {
            for (input, start) in [
                (format!("{CARD_A}{space}{token}"), 0usize),
                (
                    format!("{token}{space}{CARD_A}"),
                    token.len() + separator_len,
                ),
            ] {
                let report = assert_findings(
                    &scanner,
                    &input,
                    &[ExpectedFinding::new(
                        start,
                        start + card_len,
                        PaymentCardDetector::ID,
                        Severity::Critical,
                    )],
                )?;
                assert_eq!(report.candidates_evaluated(), 1, "input={input:?}");
            }
        }

        // Trailing punctuation and wrapped slash tokens preserve the card.
        for (input, start) in [
            (format!("{CARD_A}{space}12/28."), 0usize),
            (format!("(12/28){space}{CARD_A}"), 7 + separator_len),
            (format!("{CARD_A}{space}(12/28)"), 0),
            (format!("12/28.{space}{CARD_A}"), 6 + separator_len),
        ] {
            let report = assert_findings(
                &scanner,
                &input,
                &[ExpectedFinding::new(
                    start,
                    start + card_len,
                    PaymentCardDetector::ID,
                    Severity::Critical,
                )],
            )?;
            assert_eq!(report.candidates_evaluated(), 1, "input={input:?}");
        }

        // Non-digit, punctuation, and short/word neighbors detect the card in both orders.
        for token in [
            "a/0.", "12/.", "12/28.5.", "12/28é", "é12/28", "12/28a", "a12/28", "12/28/", "/12/28",
        ] {
            for (input, start) in [
                (format!("{CARD_A}{space}{token}"), 0usize),
                (
                    format!("{token}{space}{CARD_A}"),
                    token.len() + separator_len,
                ),
            ] {
                let report = assert_findings(
                    &scanner,
                    &input,
                    &[ExpectedFinding::new(
                        start,
                        start + card_len,
                        PaymentCardDetector::ID,
                        Severity::Critical,
                    )],
                )?;
                assert_eq!(report.candidates_evaluated(), 1, "input={input:?}");
            }
        }

        // A sentence period outside a malformed chain keeps a following or preceding card.
        for (input, start) in [
            (format!("{CARD_A}.{space}2028/12.5"), 0usize),
            (
                format!("2028/12.5.{space}{CARD_A}"),
                "2028/12.5.".len() + separator_len,
            ),
        ] {
            let report = assert_findings(
                &scanner,
                &input,
                &[ExpectedFinding::new(
                    start,
                    start + card_len,
                    PaymentCardDetector::ID,
                    Severity::Critical,
                )],
            )?;
            assert_eq!(report.candidates_evaluated(), 1, "input={input:?}");
        }
        assert_no_findings(&scanner, &format!("{CARD_A}{space}2028/12.5."), Some(0))?;

        // True four-digit-adjacent slash continuations reject in both directions.
        for input in [
            format!("{CARD_A}{space}2028/12.5"),
            format!("5.12/2028{space}{CARD_A}"),
            format!("2028/12.5{space}{CARD_A}"),
            format!("{CARD_A}{space}2028/12,5"),
            format!("5,12/2028{space}{CARD_A}"),
            format!("2028/12,5{space}{CARD_A}"),
            format!("{CARD_A}{space}2028/12-1"),
            format!("1-12/2028{space}{CARD_A}"),
            format!("2028/12-1{space}{CARD_A}"),
            format!("{CARD_A}{space}2028/12a"),
            format!("a12/2028{space}{CARD_A}"),
            format!("{CARD_A}{space}2028/12é"),
            format!("é12/2028{space}{CARD_A}"),
            format!("{CARD_A}{space}2028/12/"),
            format!("/12/2028{space}{CARD_A}"),
        ] {
            assert_no_findings(&scanner, &input, Some(0))?;
        }
    }

    let split_after = format!("{CARD_A} 12 / 28");
    let report = assert_findings(
        &scanner,
        &split_after,
        &[ExpectedFinding::new(
            0,
            card_len,
            PaymentCardDetector::ID,
            Severity::Critical,
        )],
    )?;
    assert_eq!(report.candidates_evaluated(), 1, "input={split_after:?}");

    let split_before = format!("12 / 28 {CARD_A}");
    let start = "12 / 28 ".len();
    let report = assert_findings(
        &scanner,
        &split_before,
        &[ExpectedFinding::new(
            start,
            start + card_len,
            PaymentCardDetector::ID,
            Severity::Critical,
        )],
    )?;
    assert_eq!(report.candidates_evaluated(), 1, "input={split_before:?}");

    let heavy = "12/".repeat(20_000);
    assert_no_findings(&scanner, &heavy, Some(0))?;
    let heavy_with_card = format!("{heavy} {CARD_A}");
    let card_start = heavy.len() + 1;
    let report = assert_findings(
        &scanner,
        &heavy_with_card,
        &[ExpectedFinding::new(
            card_start,
            card_start + card_len,
            PaymentCardDetector::ID,
            Severity::Critical,
        )],
    )?;
    assert_eq!(report.candidates_evaluated(), 1);
    let card_with_heavy = format!("{CARD_A} {heavy}");
    let report = assert_findings(
        &scanner,
        &card_with_heavy,
        &[ExpectedFinding::new(
            0,
            card_len,
            PaymentCardDetector::ID,
            Severity::Critical,
        )],
    )?;
    assert_eq!(report.candidates_evaluated(), 1);
    Ok(())
}

#[test]
fn financial_card_expiry_controls_keep_exact_card_spans_across_scanners()
-> Result<(), Box<dyn Error>> {
    let card_only = card_scanner()?;
    let (forward, reverse) = financial_scanners()?;

    let cases = [
        (format!("{CARD_A} exp 12/28"), 0usize, 19usize, CARD_A),
        (format!("12/28 exp {CARD_A}"), 10, 29, CARD_A),
        (format!("{CARD_A_COMPACT} 12/28"), 0, 16, CARD_A_COMPACT),
        (format!("12/28 {CARD_A_COMPACT}"), 6, 22, CARD_A_COMPACT),
        (
            format!("{CARD_A_HYPHENATED} 12/28"),
            0,
            19,
            CARD_A_HYPHENATED,
        ),
        (
            format!("12/28 {CARD_A_HYPHENATED}"),
            6,
            25,
            CARD_A_HYPHENATED,
        ),
    ];

    for (input, start, end, card) in cases {
        let expected = [ExpectedFinding::new(
            start,
            end,
            PaymentCardDetector::ID,
            Severity::Critical,
        )];
        for (label, scanner) in [
            ("card", &card_only),
            ("financial_forward", &forward),
            ("financial_reverse", &reverse),
        ] {
            let report = assert_findings(scanner, &input, &expected)?;
            assert_eq!(
                report.status(),
                ScanStatus::Complete,
                "scanner={label} input={input:?}"
            );
            let finding = report.findings().first().ok_or("missing card finding")?;
            assert_eq!(
                finding.span().as_range(),
                start..end,
                "scanner={label} input={input:?}"
            );
            assert_eq!(
                finding.span().slice(&input),
                Some(card),
                "scanner={label} input={input:?}"
            );
            assert_eq!(
                finding.detector_id(),
                PaymentCardDetector::ID,
                "scanner={label} input={input:?}"
            );
            assert_eq!(
                finding.severity(),
                Severity::Critical,
                "scanner={label} input={input:?}"
            );
            assert_eq!(
                report.candidates_evaluated(),
                1,
                "scanner={label} input={input:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn financial_iban_space_separated_numeric_tails_keep_full_iban_span() -> Result<(), Box<dyn Error>>
{
    let scanner = iban_scanner()?;
    let tails = ["500 EUR", "1.500,00 EUR", "2026", "12", "0000", "1"];
    for tail in tails {
        let input = format!("{IBAN_ES} {tail}");
        let report = assert_findings(
            &scanner,
            &input,
            &[ExpectedFinding::new(
                0,
                29,
                IbanDetector::ID,
                Severity::Critical,
            )],
        )?;
        assert_eq!(report.findings()[0].span().slice(&input), Some(IBAN_ES));
    }
    Ok(())
}

#[test]
fn financial_iban_negatives_and_normalize_trailing_amount_are_preserved()
-> Result<(), Box<dyn Error>> {
    let scanner = iban_scanner()?;
    for input in [
        String::from("ES91210004184502000513320"),
        String::from("ES91 2100 0418 4502 0005 13320"),
        format!("{IBAN_ES}-0000"),
        String::from("ES91-2100-0418-4502-0005-1332-0000"),
        String::from("ES92 2100 0418 4502 0005 1332"),
        String::from("XX91 2100 0418 4502 0005 1332"),
    ] {
        assert_no_findings(&scanner, &input, None)?;
    }

    for input in [
        format!("{IBAN_ES} 500 EUR"),
        format!("{IBAN_ES} 1.500,00 EUR"),
        format!("{IBAN_ES} 2026"),
        format!("{IBAN_ES} 12"),
        format!("{IBAN_ES} 0000"),
        format!("{IBAN_ES} 1"),
    ] {
        assert_eq!(normalize_iban(&input), None, "input={input:?}");
    }
    assert!(normalize_iban(IBAN_ES).is_some());
    Ok(())
}

#[test]
fn financial_iban_card_suffix_and_amount_emit_only_iban_in_both_orders()
-> Result<(), Box<dyn Error>> {
    let (forward, reverse) = financial_scanners()?;
    let card_suffix_iban = format!("RO92 AAAA {CARD_A}");
    assert!(iban_mod97_is_valid("RO92AAAA4532015112830366"));

    let count_suffix_iban = replace_spaces(&card_suffix_iban, NBSP);
    let count_suffix_iban_nnbsp = replace_spaces(&card_suffix_iban, NNBSP);

    let cases = [
        (
            format!("{IBAN_ES} 500 EUR"),
            0usize,
            29usize,
            IBAN_ES.to_owned(),
        ),
        (
            format!("{card_suffix_iban} 500 EUR"),
            0,
            29,
            card_suffix_iban.clone(),
        ),
        (
            format!("{card_suffix_iban}{NBSP}500 EUR"),
            0,
            29,
            card_suffix_iban.clone(),
        ),
        (
            format!("{card_suffix_iban}{NNBSP}500 EUR"),
            0,
            29,
            card_suffix_iban.clone(),
        ),
        (
            format!("{count_suffix_iban}{NBSP}500 EUR"),
            0,
            count_suffix_iban.len(),
            count_suffix_iban.clone(),
        ),
        (
            format!("{count_suffix_iban_nnbsp}{NNBSP}500 EUR"),
            0,
            count_suffix_iban_nnbsp.len(),
            count_suffix_iban_nnbsp.clone(),
        ),
    ];

    for (input, start, end, token) in cases {
        let expected = [ExpectedFinding::new(
            start,
            end,
            IbanDetector::ID,
            Severity::Critical,
        )];
        let forward_report = assert_findings(&forward, &input, &expected)?;
        let reverse_report = assert_findings(&reverse, &input, &expected)?;
        assert_eq!(forward_report, reverse_report, "input={input:?}");
        assert_eq!(
            forward_report.findings()[0].span().slice(&input),
            Some(token.as_str()),
            "input={input:?}"
        );
        assert!(
            forward_report
                .findings()
                .iter()
                .all(|finding| finding.detector_id() == IbanDetector::ID),
            "unexpected card finding input={input:?}"
        );
    }
    Ok(())
}

#[test]
fn financial_epoch_timestamps_are_luhn_valid_but_never_detected_as_cards()
-> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;
    for epoch in LUHN_EPOCH_TRIO {
        assert!(luhn_is_valid(epoch), "expected Luhn-valid epoch: {epoch}");
    }
    for epoch in ISSUE_EPOCH_EXAMPLES {
        assert!(
            !luhn_is_valid(epoch),
            "issue example must stay Luhn-invalid: {epoch}"
        );
    }

    for epoch in LUHN_EPOCH_TRIO.into_iter().chain(ISSUE_EPOCH_EXAMPLES) {
        assert_no_findings(&scanner, epoch, Some(0))?;
    }

    let plain = format!(
        "{} {} {} {} {} {}",
        LUHN_EPOCH_TRIO[0],
        LUHN_EPOCH_TRIO[1],
        LUHN_EPOCH_TRIO[2],
        ISSUE_EPOCH_EXAMPLES[0],
        ISSUE_EPOCH_EXAMPLES[1],
        ISSUE_EPOCH_EXAMPLES[2]
    );
    assert_no_findings(&scanner, &plain, Some(0))?;
    Ok(())
}

#[test]
fn financial_compact_one_prefix_eligibility_is_narrow() -> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;
    let allowed = [
        ("100000000000009", 15usize),
        ("194600000000003", 15),
        ("1946000000000005", 16),
        ("194600000000000005", 18),
        ("1946000000000000003", 19),
    ];
    for (card, expected_len) in allowed {
        assert_eq!(card.len(), expected_len, "card={card}");
        assert!(luhn_is_valid(card), "card={card}");
        assert_findings(
            &scanner,
            card,
            &[ExpectedFinding::new(
                0,
                card.len(),
                PaymentCardDetector::ID,
                Severity::Critical,
            )],
        )?;
    }

    let disallowed_1946 = [
        ("1946000000003", 13usize),
        ("19460000000005", 14),
        ("19460000000000003", 17),
    ];
    let disallowed_17 = [
        ("1700000000004", 13usize),
        ("17000000000001", 14),
        ("1700000000000001", 16),
        ("17000000000000004", 17),
        ("170000000000000001", 18),
        ("1700000000000000004", 19),
    ];
    let disallowed_18 = [
        ("1800000000002", 13usize),
        ("18000000000000", 14),
        ("1800000000000000", 16),
        ("18000000000000002", 17),
        ("180000000000000000", 18),
        ("1800000000000000002", 19),
    ];

    for (card, expected_len) in disallowed_1946
        .into_iter()
        .chain(disallowed_17)
        .chain(disallowed_18)
    {
        assert_eq!(card.len(), expected_len, "card={card}");
        assert!(
            luhn_is_valid(card),
            "disallowed card must be Luhn-valid: {card}"
        );
        assert_no_findings(&scanner, card, None)?;
    }
    Ok(())
}

#[test]
fn financial_timestamp_candidates_do_not_consume_budget_before_one_card()
-> Result<(), Box<dyn Error>> {
    let scanner = budget_card_scanner(1, 10)?;
    let timestamp_only = format!(
        "{} {} {} {} {} {}",
        LUHN_EPOCH_TRIO[0],
        LUHN_EPOCH_TRIO[1],
        LUHN_EPOCH_TRIO[2],
        ISSUE_EPOCH_EXAMPLES[0],
        ISSUE_EPOCH_EXAMPLES[1],
        ISSUE_EPOCH_EXAMPLES[2]
    );
    assert_no_findings(&scanner, &timestamp_only, Some(0))?;
    let timestamp_report = scanner.scan(&timestamp_only)?;
    assert_eq!(timestamp_report.status(), ScanStatus::Complete);
    assert_eq!(timestamp_report.candidates_evaluated(), 0);
    assert!(timestamp_report.findings().is_empty());

    let mut with_card = String::new();
    for epoch in LUHN_EPOCH_TRIO
        .into_iter()
        .chain(ISSUE_EPOCH_EXAMPLES)
        .cycle()
        .take(30)
    {
        with_card.push_str(epoch);
        with_card.push(' ');
    }
    with_card.push_str(CARD_A);
    let card_start = with_card.len() - CARD_A.len();
    let report = assert_findings(
        &scanner,
        &with_card,
        &[ExpectedFinding::new(
            card_start,
            with_card.len(),
            PaymentCardDetector::ID,
            Severity::Critical,
        )],
    )?;
    assert_eq!(report.candidates_evaluated(), 1);
    assert_eq!(report.findings()[0].span().slice(&with_card), Some(CARD_A));
    Ok(())
}

#[test]
fn financial_unicode_grouped_card_and_iban_raw_byte_spans() -> Result<(), Box<dyn Error>> {
    let card_scanner = card_scanner()?;
    let iban_scanner = iban_scanner()?;

    let card_nbsp = replace_spaces(CARD_A, NBSP);
    let card_nnbsp = replace_spaces(CARD_A, NNBSP);
    assert_eq!(card_nbsp.len(), 22);
    assert_eq!(card_nnbsp.len(), 25);
    assert_eq!(&card_nbsp.as_bytes()[4..6], b"\xC2\xA0");
    assert_eq!(&card_nnbsp.as_bytes()[4..7], b"\xE2\x80\xAF");

    let iban_nbsp = replace_spaces(IBAN_ES, NBSP);
    let iban_nnbsp = replace_spaces(IBAN_ES, NNBSP);
    assert_eq!(iban_nbsp.len(), 34);
    assert_eq!(iban_nnbsp.len(), 39);

    for token in [&card_nbsp, &card_nnbsp] {
        assert_findings(
            &card_scanner,
            token,
            &[ExpectedFinding::new(
                0,
                token.len(),
                PaymentCardDetector::ID,
                Severity::Critical,
            )],
        )?;
    }
    for token in [&iban_nbsp, &iban_nnbsp] {
        assert_findings(
            &iban_scanner,
            token,
            &[ExpectedFinding::new(
                0,
                token.len(),
                IbanDetector::ID,
                Severity::Critical,
            )],
        )?;
    }

    let mixed_card = mix_grouping_spaces(CARD_A);
    assert_eq!(mixed_card.len(), 22);
    let accented_card = format!("Café {mixed_card}");
    let card_start = "Café ".len();
    assert_eq!(card_start, 6);
    assert_findings(
        &card_scanner,
        &accented_card,
        &[ExpectedFinding::new(
            card_start,
            accented_card.len(),
            PaymentCardDetector::ID,
            Severity::Critical,
        )],
    )?;

    let mixed_iban = mix_grouping_spaces(IBAN_ES);
    assert_eq!(mixed_iban.len(), 33);
    let emoji_iban = format!("😀 {mixed_iban}");
    let iban_start = "😀 ".len();
    assert_eq!(iban_start, 5);
    assert_findings(
        &iban_scanner,
        &emoji_iban,
        &[ExpectedFinding::new(
            iban_start,
            emoji_iban.len(),
            IbanDetector::ID,
            Severity::Critical,
        )],
    )?;
    Ok(())
}

#[test]
fn financial_unicode_long_nnbsp_iban_with_card_suffix_emits_only_iban() -> Result<(), Box<dyn Error>>
{
    let (forward, reverse) = financial_scanners()?;
    let compact = "EG480000000004532015112830366";
    let nnbsp_iban = "EG48\u{202F}0\u{202F}0\u{202F}0\u{202F}0\u{202F}0\u{202F}0\u{202F}0\u{202F}0\u{202F}0\u{202F}4532\u{202F}0151\u{202F}1283\u{202F}0366";
    assert_eq!(compact.len(), 29);
    assert_eq!(nnbsp_iban.len(), 68);
    assert!(nnbsp_iban.len() > 64);
    assert!(iban_mod97_is_valid(compact));

    let expected = [ExpectedFinding::new(
        0,
        nnbsp_iban.len(),
        IbanDetector::ID,
        Severity::Critical,
    )];
    let forward_report = assert_findings(&forward, nnbsp_iban, &expected)?;
    let reverse_report = assert_findings(&reverse, nnbsp_iban, &expected)?;
    assert_eq!(forward_report, reverse_report);
    assert_eq!(forward_report.findings().len(), 1);
    assert_eq!(
        forward_report.findings()[0].span().slice(nnbsp_iban),
        Some(nnbsp_iban)
    );
    Ok(())
}

#[test]
fn financial_unicode_two_independent_cards_separated_by_nbsp_are_both_detected()
-> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;
    let card_nbsp = replace_spaces(CARD_A, NBSP);

    for first in [CARD_A, card_nbsp.as_str()] {
        let second_start = first.len() + NBSP.len();
        let input = format!("{first}{NBSP}{card_nbsp}");
        let expected = [
            ExpectedFinding::new(0, first.len(), PaymentCardDetector::ID, Severity::Critical),
            ExpectedFinding::new(
                second_start,
                second_start + card_nbsp.len(),
                PaymentCardDetector::ID,
                Severity::Critical,
            ),
        ];
        let report = assert_findings(&scanner, &input, &expected)?;
        assert_eq!(report.findings().len(), 2, "input={input:?}");
        assert_eq!(
            report.findings()[0].span().slice(&input),
            Some(first),
            "input={input:?}"
        );
        assert_eq!(
            report.findings()[1].span().slice(&input),
            Some(card_nbsp.as_str()),
            "input={input:?}"
        );
    }
    Ok(())
}

#[test]
fn phone_adjacent_tokens_keep_exact_spans() -> Result<(), Box<dyn Error>> {
    let scanner = phone_scanner()?;
    let cases = [
        (
            format!("{PHONE_GROUPED} {PHONE_GROUPED}"),
            vec![(0usize, 11usize), (12, 23)],
        ),
        (format!("{PHONE_GROUPED} 28013 Madrid"), vec![(0, 11)]),
        (format!("+34 {PHONE_GROUPED} 28013 Madrid"), vec![(0, 15)]),
        (format!("28013 {PHONE_GROUPED}"), vec![(6, 17)]),
        (format!("2026-12-24 {PHONE_GROUPED}"), vec![(11, 22)]),
        (format!("{PHONE_GROUPED} 2026-12-24"), vec![(0, 11)]),
        (
            format!("{PHONE_COMPACT}-{PHONE_COMPACT}"),
            vec![(0, 9), (10, 19)],
        ),
        (format!("Tel.{PHONE_COMPACT}"), vec![(4, 13)]),
        (String::from("Tel.612.345.678"), vec![(4, 15)]),
    ];

    for (input, spans) in cases {
        let expected: Vec<ExpectedFinding> = spans
            .into_iter()
            .map(|(start, end)| {
                ExpectedFinding::new(start, end, SpainPhoneDetector::ID, Severity::Medium)
            })
            .collect();
        let report = assert_findings(&scanner, &input, &expected)?;
        assert_eq!(report.findings().len(), expected.len(), "input={input:?}");
    }
    Ok(())
}

#[test]
fn phone_adjacent_token_and_letter_period_negatives_are_preserved() -> Result<(), Box<dyn Error>> {
    let scanner = phone_scanner()?;
    let inputs = [
        format!("123 {PHONE_GROUPED}"),
        format!("{PHONE_GROUPED} 901"),
        format!("{PHONE_GROUPED} 1234"),
        format!("+34 {PHONE_GROUPED} 9"),
        format!("{PHONE_GROUPED}-12"),
        format!("123-{PHONE_COMPACT}"),
        format!("{PHONE_COMPACT}-12"),
        format!(".{PHONE_COMPACT}"),
        format!("0.{PHONE_COMPACT}"),
        format!("€.{PHONE_COMPACT}"),
        format!("2026-13-45 {PHONE_GROUPED}"),
        format!("{PHONE_GROUPED} 280134"),
        format!("+33 {PHONE_GROUPED}"),
        format!("0033 {PHONE_GROUPED}"),
        format!("(+44) {PHONE_GROUPED}"),
        format!("0044 {PHONE_GROUPED}"),
        String::from("+34 512 345 678"),
        format!("+34 {PHONE_GROUPED} 9"),
        String::from("6123456789"),
    ];
    for input in inputs {
        assert_no_findings(&scanner, &input, None)?;
    }
    Ok(())
}

#[test]
fn phone_unicode_grouping_spaces_and_multibyte_prefixes_have_exact_spans()
-> Result<(), Box<dyn Error>> {
    let scanner = phone_scanner()?;

    let phone_nbsp = replace_spaces(PHONE_GROUPED, NBSP);
    let phone_nnbsp = replace_spaces(PHONE_GROUPED, NNBSP);
    assert_eq!(phone_nbsp.len(), 13);
    assert_eq!(phone_nnbsp.len(), 15);

    let international = format!("+34 {PHONE_GROUPED}");
    let international_nbsp = replace_spaces(&international, NBSP);
    let international_nnbsp = replace_spaces(&international, NNBSP);
    assert_eq!(international_nbsp.len(), 18);
    assert_eq!(international_nnbsp.len(), 21);

    let zero_prefixed = format!("0034 {PHONE_GROUPED}");
    let zero_prefixed_nbsp = replace_spaces(&zero_prefixed, NBSP);
    let zero_prefixed_nnbsp = replace_spaces(&zero_prefixed, NNBSP);
    assert_eq!(zero_prefixed_nbsp.len(), 19);
    assert_eq!(zero_prefixed_nnbsp.len(), 22);

    for token in [
        &phone_nbsp,
        &phone_nnbsp,
        &international_nbsp,
        &international_nnbsp,
        &zero_prefixed_nbsp,
        &zero_prefixed_nnbsp,
    ] {
        assert_findings(
            &scanner,
            token,
            &[ExpectedFinding::new(
                0,
                token.len(),
                SpainPhoneDetector::ID,
                Severity::Medium,
            )],
        )?;
    }

    let mixed_international = mix_grouping_spaces(&international);
    assert_eq!(mixed_international.len(), 18);
    let accented = format!("Café {mixed_international}");
    assert_eq!("Café ".len(), 6);
    assert_findings(
        &scanner,
        &accented,
        &[ExpectedFinding::new(
            6,
            accented.len(),
            SpainPhoneDetector::ID,
            Severity::Medium,
        )],
    )?;

    let emoji = format!("😀 {phone_nnbsp}");
    assert_eq!("😀 ".len(), 5);
    assert_findings(
        &scanner,
        &emoji,
        &[ExpectedFinding::new(
            5,
            emoji.len(),
            SpainPhoneDetector::ID,
            Severity::Medium,
        )],
    )?;
    Ok(())
}

#[test]
fn nuss_unicode_grouping_spaces_and_external_continuations() -> Result<(), Box<dyn Error>> {
    let scanner = nuss_scanner()?;

    let nuss_nbsp = replace_spaces(NUSS_GROUPED, NBSP);
    let nuss_nnbsp = replace_spaces(NUSS_GROUPED, NNBSP);
    assert_eq!(nuss_nbsp.len(), 16);
    assert_eq!(nuss_nnbsp.len(), 18);

    for token in [&nuss_nbsp, &nuss_nnbsp] {
        assert_findings(
            &scanner,
            token,
            &[ExpectedFinding::new(
                0,
                token.len(),
                NussDetector::ID,
                Severity::High,
            )],
        )?;
    }

    let mixed = mix_grouping_spaces(NUSS_GROUPED);
    assert_eq!(mixed.len(), 15);
    let accented = format!("Café {mixed}");
    assert_eq!("Café ".len(), 6);
    assert_findings(
        &scanner,
        &accented,
        &[ExpectedFinding::new(
            6,
            accented.len(),
            NussDetector::ID,
            Severity::High,
        )],
    )?;

    let emoji = format!("😀 {nuss_nbsp}");
    assert_eq!("😀 ".len(), 5);
    assert_findings(
        &scanner,
        &emoji,
        &[ExpectedFinding::new(
            5,
            emoji.len(),
            NussDetector::ID,
            Severity::High,
        )],
    )?;

    for (input, expected_start) in [
        (format!("{NUSS_GROUPED} 2026"), 0usize),
        (format!("2026 {NUSS_GROUPED}"), 5),
    ] {
        assert_findings(
            &scanner,
            &input,
            &[ExpectedFinding::new(
                expected_start,
                expected_start + 14,
                NussDetector::ID,
                Severity::High,
            )],
        )?;
    }

    for separator in [NBSP, NNBSP] {
        let grouped = replace_spaces(NUSS_GROUPED, separator);
        for input in [
            format!("12{separator}{grouped}"),
            format!("{grouped}{separator}0"),
            format!("{grouped}{separator}12"),
            format!("12{separator}{grouped}{separator}0"),
        ] {
            assert_no_findings(&scanner, &input, None)?;
        }
    }
    Ok(())
}

#[test]
fn combined_all_four_detectors_report_exact_order_without_duplicates() -> Result<(), Box<dyn Error>>
{
    let (forward, reverse) = all_detector_scanners()?;
    let card = replace_spaces(CARD_A, NBSP);
    let iban = replace_spaces(IBAN_ES, NNBSP);
    let phone = replace_spaces(PHONE_GROUPED, NBSP);
    let nuss = replace_spaces(NUSS_GROUPED, NNBSP);

    let input = format!("{card} | {iban} | {phone} | {nuss}");
    let card_start = 0usize;
    let card_end = card_start + card.len();
    let iban_start = card_end + 3;
    let iban_end = iban_start + iban.len();
    let phone_start = iban_end + 3;
    let phone_end = phone_start + phone.len();
    let nuss_start = phone_end + 3;
    let nuss_end = nuss_start + nuss.len();
    assert_eq!(nuss_end, input.len());

    let expected = [
        ExpectedFinding::new(
            card_start,
            card_end,
            PaymentCardDetector::ID,
            Severity::Critical,
        ),
        ExpectedFinding::new(iban_start, iban_end, IbanDetector::ID, Severity::Critical),
        ExpectedFinding::new(
            phone_start,
            phone_end,
            SpainPhoneDetector::ID,
            Severity::Medium,
        ),
        ExpectedFinding::new(nuss_start, nuss_end, NussDetector::ID, Severity::High),
    ];
    let forward_report = assert_findings(&forward, &input, &expected)?;
    let reverse_report = assert_findings(&reverse, &input, &expected)?;
    assert_eq!(forward_report, reverse_report);
    assert_eq!(forward_report.findings().len(), 4);

    let marker = "SYNTH_CONTENT_MARKER_COMBINED_ALPHA";
    let private_input = format!("{marker} {input}");
    let report = forward.scan(&private_input)?;
    assert_eq!(report.findings().len(), 4);
    for rendered in [
        format!("{forward:?}"),
        format!("{report:?}"),
        format!("{report:#?}"),
    ] {
        assert!(!rendered.contains(marker));
        assert!(!rendered.contains(card.as_str()));
        assert!(!rendered.contains(iban.as_str()));
        assert!(!rendered.contains(phone.as_str()));
        assert!(!rendered.contains(nuss.as_str()));
    }
    Ok(())
}

#[test]
fn combined_budget_exhaustion_across_all_four_detectors_is_incomplete() -> Result<(), Box<dyn Error>>
{
    let input = format!("{PHONE_GROUPED}; {IBAN_ES}; {NUSS_GROUPED}; {CARD_A}");

    let zero_budget = budget_all_detector_scanner(0, 10)?;
    let report = zero_budget.scan(&input)?;
    assert_eq!(
        report.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(report.candidates_evaluated(), 0);
    assert!(report.findings().is_empty());

    let result_budget = budget_all_detector_scanner(10, 2)?;
    let report = result_budget.scan(&input)?;
    assert_eq!(
        report.status(),
        ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
    );
    assert_eq!(report.findings().len(), 2);
    assert_eq!(
        report.findings()[0].detector_id(),
        SpainPhoneDetector::ID,
        "detector order must retain phone before IBAN"
    );
    assert_eq!(report.findings()[1].detector_id(), IbanDetector::ID);
    assert_eq!(
        report.findings()[0].span().slice(&input),
        Some(PHONE_GROUPED)
    );
    assert_eq!(report.findings()[1].span().slice(&input), Some(IBAN_ES));
    Ok(())
}
