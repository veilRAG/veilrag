//! Review follow-up regression coverage for detector boundary fixes.
//!
//! Uses synthetic identifiers only. Covers IBAN partial overlaps and contained
//! suffixes, slash-adjacent grouped cards and expiries, phone list recovery,
//! malformed hyphen continuations, calendar-valid date neighbors, the narrow
//! labelled `Tel.` postal-card exception, retained ambiguous Luhn-valid cards,
//! attached `ext.` extension-label rejection, and preserved budgets.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::error::Error;

use veilrag_core::detectors::common::{
    EmailDetector, IbanDetector, PaymentCardDetector, iban_mod97_is_valid, luhn_is_valid,
};
use veilrag_core::detectors::spain::{
    CifDetector, DniDetector, NieDetector, NifDetector, NussDetector, SpainPhoneDetector,
};
use veilrag_core::{
    DetectorId, Finding, IncompleteReason, ScanBudget, ScanReport, ScanStatus, Scanner, Severity,
    Span,
};

const CARD_A: &str = "4532 0151 1283 0366";
const CARD_B: &str = "4111 1111 1111 1111";
const IBAN_ES: &str = "ES91 2100 0418 4502 0005 1332";
const PHONE_GROUPED: &str = "612 345 678";

const NBSP: &str = "\u{00A0}";
const NNBSP: &str = "\u{202F}";
const GROUPING_SPACES: [&str; 3] = [" ", NBSP, NNBSP];

const CARD_A_GROUPS: [&str; 4] = ["4532", "0151", "1283", "0366"];
const CARD_B_GROUPS: [&str; 4] = ["4111", "1111", "1111", "1111"];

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

fn iban_scanner() -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder().register(IbanDetector).build()?)
}

fn card_scanner() -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder().register(PaymentCardDetector).build()?)
}

fn phone_scanner() -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder().register(SpainPhoneDetector).build()?)
}

fn all_detector_scanner() -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder()
        .register(DniDetector)
        .register(NieDetector)
        .register(CifDetector)
        .register(NifDetector)
        .register(EmailDetector)
        .register(SpainPhoneDetector)
        .register(IbanDetector)
        .register(PaymentCardDetector)
        .register(NussDetector)
        .build()?)
}

fn render_grouped_card(groups: [&str; 4], spaces: [&str; 3]) -> String {
    format!(
        "{}{}{}{}{}{}{}",
        groups[0], spaces[0], groups[1], spaces[1], groups[2], spaces[2], groups[3]
    )
}

fn assert_findings(
    scanner: &Scanner,
    case_id: &str,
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
    assert_eq!(report.status(), ScanStatus::Complete, "case={case_id}");
    assert!(report.is_complete(), "case={case_id}");
    assert_eq!(report.incomplete_reason(), None, "case={case_id}");
    assert_eq!(
        report.findings(),
        expected_findings.as_slice(),
        "case={case_id} input={input:?}"
    );
    Ok(report)
}

fn assert_no_findings(
    scanner: &Scanner,
    case_id: &str,
    input: &str,
) -> Result<ScanReport, Box<dyn Error>> {
    assert_findings(scanner, case_id, input, &[])
}

#[test]
fn iban_invoice_reference_reports_extending_span_for_all_years() -> Result<(), Box<dyn Error>> {
    let scanner = iban_scanner()?;
    assert!(
        iban_mod97_is_valid("DE2015IBANES9121000418"),
        "DE2015 prefix candidate must be independently mod-97 valid"
    );

    let mut years_checked = 0usize;
    for year in 2000..=2099 {
        let input = format!("Factura DE{year} IBAN {IBAN_ES}");
        assert_eq!(input.len(), 49);
        let case_id = format!("invoice_year_{year}");
        let expected = [ExpectedFinding::new(
            20,
            49,
            IbanDetector::ID,
            Severity::Critical,
        )];
        let report = assert_findings(&scanner, &case_id, &input, &expected)?;
        let finding = report.findings().first().ok_or("missing IBAN finding")?;
        assert_eq!(finding.span().slice(&input), Some(IBAN_ES), "year={year}");
        years_checked += 1;
    }
    assert_eq!(years_checked, 100);
    Ok(())
}

#[test]
fn iban_contained_suffix_controls_are_preserved() -> Result<(), Box<dyn Error>> {
    let scanner = iban_scanner()?;
    let valid_outer = [
        "FR8500000000 NO9386011117947",
        "FR160000000 BE68539007547034",
        "PL34 1090 1014 BE68539007547034",
    ];
    for input in valid_outer {
        let expected = [ExpectedFinding::new(
            0,
            input.len(),
            IbanDetector::ID,
            Severity::Critical,
        )];
        let report = assert_findings(&scanner, "valid_outer_iban", input, &expected)?;
        assert_eq!(report.findings()[0].span().slice(input), Some(input));
    }

    let corrupted_outer = [
        "FR8600000000 NO9386011117947",
        "FR170000000 BE68539007547034",
        "PL35 1090 1014 BE68539007547034",
    ];
    for input in corrupted_outer {
        assert_no_findings(&scanner, "corrupted_outer_iban", input)?;
    }
    Ok(())
}

#[test]
fn slash_adjacent_grouped_cards_report_both_raw_spans() -> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;
    let mut combination_count = 0usize;

    for first in GROUPING_SPACES {
        for second in GROUPING_SPACES {
            for third in GROUPING_SPACES {
                let spaces = [first, second, third];
                let card_a = render_grouped_card(CARD_A_GROUPS, spaces);
                let card_b = render_grouped_card(CARD_B_GROUPS, [third, second, first]);
                combination_count += 1;

                for (order, first_card, second_card) in [
                    ("ab", card_a.as_str(), card_b.as_str()),
                    ("ba", card_b.as_str(), card_a.as_str()),
                ] {
                    let input = format!("{first_card}/{second_card}");
                    let first_end = first_card.len();
                    let second_start = first_end + 1;
                    let expected = [
                        ExpectedFinding::new(
                            0,
                            first_end,
                            PaymentCardDetector::ID,
                            Severity::Critical,
                        ),
                        ExpectedFinding::new(
                            second_start,
                            input.len(),
                            PaymentCardDetector::ID,
                            Severity::Critical,
                        ),
                    ];
                    let case_id = format!("slash_cards_{order}_combo_{combination_count}");
                    let report = assert_findings(&scanner, &case_id, &input, &expected)?;
                    assert_eq!(
                        report.findings()[0].span().slice(&input),
                        Some(first_card),
                        "case={case_id}"
                    );
                    assert_eq!(
                        report.findings()[1].span().slice(&input),
                        Some(second_card),
                        "case={case_id}"
                    );
                }
            }
        }
    }
    assert_eq!(combination_count, 27);
    Ok(())
}

#[test]
fn attached_card_expiry_orders_report_exact_spans_for_all_grouping_spaces()
-> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;
    let mut combination_count = 0usize;

    for first in GROUPING_SPACES {
        for second in GROUPING_SPACES {
            for third in GROUPING_SPACES {
                let card = render_grouped_card(CARD_A_GROUPS, [first, second, third]);
                combination_count += 1;

                for (case_id, input, start) in [
                    (
                        format!("expiry_after_combo_{combination_count}"),
                        format!("{card}/12/28"),
                        0usize,
                    ),
                    (
                        format!("expiry_before_combo_{combination_count}"),
                        format!("12/28/{card}"),
                        6usize,
                    ),
                ] {
                    let expected = [ExpectedFinding::new(
                        start,
                        start + card.len(),
                        PaymentCardDetector::ID,
                        Severity::Critical,
                    )];
                    let report = assert_findings(&scanner, &case_id, &input, &expected)?;
                    assert_eq!(
                        report.findings()[0].span().slice(&input),
                        Some(card.as_str()),
                        "case={case_id}"
                    );
                }
            }
        }
    }
    assert_eq!(combination_count, 27);
    Ok(())
}

#[test]
fn malformed_slash_and_overlong_card_controls_are_preserved() -> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;
    for (case_id, input) in [
        ("malformed_slash_after", format!("{CARD_A} 2028/12.5")),
        ("malformed_slash_before", format!("2028/12.5 {CARD_A}")),
        ("overlong_20_digits", format!("{CARD_A} 2028")),
        ("overlong_25_digits", format!("{CARD_A} 123456789")),
        ("separated_slash_control", format!("{CARD_A} / {CARD_B}")),
    ] {
        let digit_count = input.matches(|ch: char| ch.is_ascii_digit()).count();
        if case_id == "separated_slash_control" {
            assert_eq!(digit_count, 32);
            let first_end = CARD_A.len();
            let second_start = input.find(CARD_B).ok_or("missing second card")?;
            let expected = [
                ExpectedFinding::new(0, first_end, PaymentCardDetector::ID, Severity::Critical),
                ExpectedFinding::new(
                    second_start,
                    input.len(),
                    PaymentCardDetector::ID,
                    Severity::Critical,
                ),
            ];
            let report = assert_findings(&scanner, case_id, &input, &expected)?;
            assert_eq!(report.findings()[0].span().slice(&input), Some(CARD_A));
            assert_eq!(report.findings()[1].span().slice(&input), Some(CARD_B));
        } else {
            assert!(
                (20..=25).contains(&digit_count),
                "case={case_id} digit_count={digit_count}"
            );
            assert_no_findings(&scanner, case_id, &input)?;
        }
    }
    Ok(())
}

#[test]
fn review_regression_paths_preserve_candidate_and_result_budgets() -> Result<(), Box<dyn Error>> {
    let zero_card_candidates = Scanner::builder()
        .with_budget(ScanBudget::new(0, 10))
        .register(PaymentCardDetector)
        .build()?;
    for (case_id, input) in [
        ("slash_cards", format!("{CARD_A}/{CARD_B}")),
        ("attached_expiry", format!("{CARD_A}/12/28")),
    ] {
        let report = zero_card_candidates.scan(&input)?;
        assert_eq!(
            report.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted),
            "case={case_id}"
        );
        assert_eq!(report.candidates_evaluated(), 0, "case={case_id}");
        assert!(report.findings().is_empty(), "case={case_id}");
    }

    let zero_card_results = Scanner::builder()
        .with_budget(ScanBudget::new(10, 0))
        .register(PaymentCardDetector)
        .build()?;
    let input = format!("{CARD_A}/{CARD_B}");
    let report = zero_card_results.scan(&input)?;
    assert_eq!(
        report.status(),
        ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
    );
    assert_eq!(report.candidates_evaluated(), 1);
    assert!(report.findings().is_empty());

    let zero_iban_candidates = Scanner::builder()
        .with_budget(ScanBudget::new(0, 10))
        .register(IbanDetector)
        .build()?;
    let invoice = format!("Factura DE2015 IBAN {IBAN_ES}");
    let report = zero_iban_candidates.scan(&invoice)?;
    assert_eq!(
        report.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(report.candidates_evaluated(), 0);
    assert!(report.findings().is_empty());

    let zero_phone_candidates = Scanner::builder()
        .with_budget(ScanBudget::new(0, 10))
        .register(SpainPhoneDetector)
        .build()?;
    let triple = "612 345 001 712 345 678 812 345 678";
    let report = zero_phone_candidates.scan(triple)?;
    assert_eq!(
        report.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(report.candidates_evaluated(), 0);
    assert!(report.findings().is_empty());
    Ok(())
}

#[test]
fn all_thousand_phone_triples_report_three_exact_spans() -> Result<(), Box<dyn Error>> {
    let scanner = phone_scanner()?;
    let expected = [
        ExpectedFinding::new(0, 11, SpainPhoneDetector::ID, Severity::Medium),
        ExpectedFinding::new(12, 23, SpainPhoneDetector::ID, Severity::Medium),
        ExpectedFinding::new(24, 35, SpainPhoneDetector::ID, Severity::Medium),
    ];
    for suffix in 0..1000u32 {
        let input = format!("612 345 {suffix:03} 712 345 678 812 345 678");
        let case_id = format!("triple_{suffix:03}");
        let report = assert_findings(&scanner, &case_id, &input, &expected)?;
        assert_eq!(report.findings().len(), 3, "case={case_id}");
        assert_eq!(
            report.findings()[0].span().slice(&input),
            input.get(0..11),
            "case={case_id}"
        );
        assert_eq!(
            report.findings()[1].span().slice(&input),
            Some("712 345 678"),
            "case={case_id}"
        );
        assert_eq!(
            report.findings()[2].span().slice(&input),
            Some("812 345 678"),
            "case={case_id}"
        );
    }
    Ok(())
}

#[test]
fn four_phone_lists_report_all_four_exact_spans() -> Result<(), Box<dyn Error>> {
    let scanner = phone_scanner()?;
    let cases = [
        (
            "four_grouped_prefix_001",
            String::from("612 345 001 712 345 678 812 345 678 912 345 678"),
            [(0usize, 11usize), (12, 23), (24, 35), (36, 47)],
        ),
        (
            "four_grouped_prefix_009",
            String::from("612 345 009 712 345 678 812 345 678 912 345 678"),
            [(0, 11), (12, 23), (24, 35), (36, 47)],
        ),
        (
            "four_compact_space_separated",
            String::from("612345678 712345678 812345678 912345678"),
            [(0, 9), (10, 19), (20, 29), (30, 39)],
        ),
    ];

    for (case_id, input, spans) in cases {
        let expected: Vec<ExpectedFinding> = spans
            .into_iter()
            .map(|(start, end)| {
                ExpectedFinding::new(start, end, SpainPhoneDetector::ID, Severity::Medium)
            })
            .collect();
        let report = assert_findings(&scanner, case_id, &input, &expected)?;
        assert_eq!(report.findings().len(), 4, "case={case_id}");
        for (finding, (start, end)) in report.findings().iter().zip(spans) {
            assert_eq!(
                finding.span().slice(&input),
                input.get(start..end),
                "case={case_id}"
            );
        }
    }
    Ok(())
}

#[test]
fn valid_phone_pairs_are_preserved() -> Result<(), Box<dyn Error>> {
    let scanner = phone_scanner()?;
    let cases = [
        (
            "grouped_pair",
            format!("{PHONE_GROUPED} {PHONE_GROUPED}"),
            [(0usize, 11usize), (12, 23)],
        ),
        (
            "compact_hyphen_pair",
            String::from("612345678-712345678"),
            [(0, 9), (10, 19)],
        ),
    ];
    for (case_id, input, spans) in cases {
        let expected: Vec<ExpectedFinding> = spans
            .into_iter()
            .map(|(start, end)| {
                ExpectedFinding::new(start, end, SpainPhoneDetector::ID, Severity::Medium)
            })
            .collect();
        let report = assert_findings(&scanner, case_id, &input, &expected)?;
        assert_eq!(report.findings().len(), 2, "case={case_id}");
    }
    Ok(())
}

#[test]
fn malformed_hyphen_continuations_are_rejected_at_both_ends() -> Result<(), Box<dyn Error>> {
    let scanner = phone_scanner()?;
    for (case_id, input) in [
        ("extra_left_group", "123-612345678-712345678"),
        ("extra_right_group", "612345678-712345678-12"),
    ] {
        assert_no_findings(&scanner, case_id, input)?;
    }
    Ok(())
}

#[test]
fn invalid_calendar_date_neighbors_are_rejected() -> Result<(), Box<dyn Error>> {
    let scanner = phone_scanner()?;
    for (case_id, input) in [
        ("april_31_after", "612 345 678 2026-04-31"),
        ("april_31_before", "2026-04-31 612 345 678"),
        ("non_leap_feb_29_after", "612 345 678 2026-02-29"),
        ("non_leap_feb_29_before", "2026-02-29 612 345 678"),
    ] {
        assert_no_findings(&scanner, case_id, input)?;
    }
    Ok(())
}

#[test]
fn calendar_valid_date_neighbors_are_preserved() -> Result<(), Box<dyn Error>> {
    let scanner = phone_scanner()?;
    for (case_id, input, start) in [
        ("leap_day_after", "612 345 678 2024-02-29", 0usize),
        ("leap_day_before", "2024-02-29 612 345 678", 11usize),
        ("april_30_after", "612 345 678 2026-04-30", 0),
        ("april_30_before", "2026-04-30 612 345 678", 11),
    ] {
        let expected = [ExpectedFinding::new(
            start,
            start + 11,
            SpainPhoneDetector::ID,
            Severity::Medium,
        )];
        let report = assert_findings(&scanner, case_id, input, &expected)?;
        assert_eq!(
            report.findings()[0].span().slice(input),
            Some(PHONE_GROUPED),
            "case={case_id}"
        );
    }
    Ok(())
}

#[test]
fn labelled_tel_postal_card_lookalike_is_suppressed_narrowly() -> Result<(), Box<dyn Error>> {
    let card_only = card_scanner()?;
    let all_detectors = all_detector_scanner()?;

    let labelled = format!("Tel. 612345678{NBSP}28018 Madrid");
    assert_no_findings(&card_only, "card_only_labelled_nbsp", &labelled)?;
    let unlabelled = format!("612345678{NBSP}28018 Madrid");
    assert!(luhn_is_valid("61234567828018"));
    let unlabelled_token = format!("612345678{NBSP}28018");
    let report = assert_findings(
        &card_only,
        "card_only_unlabelled_nbsp",
        &unlabelled,
        &[ExpectedFinding::new(
            0,
            9 + NBSP.len() + 5,
            PaymentCardDetector::ID,
            Severity::Critical,
        )],
    )?;
    assert_eq!(
        report.findings()[0].span().slice(&unlabelled),
        Some(unlabelled_token.as_str())
    );

    for gap in GROUPING_SPACES {
        let input = format!("Tel. 612345678{gap}28018 Madrid");
        let expected = [ExpectedFinding::new(
            5,
            14,
            SpainPhoneDetector::ID,
            Severity::Medium,
        )];
        let report = assert_findings(
            &all_detectors,
            &format!("labelled_postal_gap_{}", gap.len()),
            &input,
            &expected,
        )?;
        assert_eq!(
            report.findings()[0].span().slice(&input),
            Some("612345678"),
            "gap_len={}",
            gap.len()
        );
    }

    for (case_id, input) in [
        (
            "lowercase_label",
            format!("tel. 612345678{NBSP}28018 Madrid"),
        ),
        (
            "uppercase_label",
            format!("TEL. 612345678{NBSP}28018 Madrid"),
        ),
        (
            "tab_horizontal_space",
            format!("Tel.\t612345678{NBSP}28018 Madrid"),
        ),
        ("end_of_field", format!("Tel. 612345678{NBSP}28018")),
    ] {
        let expected = [ExpectedFinding::new(
            5,
            14,
            SpainPhoneDetector::ID,
            Severity::Medium,
        )];
        let report = assert_findings(&all_detectors, case_id, &input, &expected)?;
        assert_eq!(report.findings()[0].span().slice(&input), Some("612345678"));
    }

    let non_luhn = format!("Tel. 612345678{NBSP}28013 Madrid");
    assert!(!luhn_is_valid("61234567828013"));
    let expected = [ExpectedFinding::new(
        5,
        14,
        SpainPhoneDetector::ID,
        Severity::Medium,
    )];
    assert_findings(&all_detectors, "non_luhn_postal", &non_luhn, &expected)?;
    Ok(())
}

#[test]
fn ambiguous_luhn_valid_cards_and_unlabelled_lookalikes_are_preserved() -> Result<(), Box<dyn Error>>
{
    let all_detectors = all_detector_scanner()?;
    assert!(luhn_is_valid("61234567828018"));
    assert!(luhn_is_valid("612345678712345676"));

    for gap in GROUPING_SPACES {
        let unlabelled = format!("612345678{gap}28018 Madrid");
        let card_end = 9 + gap.len() + 5;
        let expected = [
            ExpectedFinding::new(0, 9, SpainPhoneDetector::ID, Severity::Medium),
            ExpectedFinding::new(0, card_end, PaymentCardDetector::ID, Severity::Critical),
        ];
        let report = assert_findings(
            &all_detectors,
            &format!("unlabelled_9_5_gap_{}", gap.len()),
            &unlabelled,
            &expected,
        )?;
        assert_eq!(
            report.findings()[0].span().slice(&unlabelled),
            Some("612345678")
        );
        let card_token = format!("612345678{gap}28018");
        assert_eq!(
            report.findings()[1].span().slice(&unlabelled),
            Some(card_token.as_str())
        );

        let two_phones = format!("612345678{gap}712345676");
        let second_start = 9 + gap.len();
        let end = 18 + gap.len();
        let expected = [
            ExpectedFinding::new(0, 9, SpainPhoneDetector::ID, Severity::Medium),
            ExpectedFinding::new(0, end, PaymentCardDetector::ID, Severity::Critical),
            ExpectedFinding::new(second_start, end, SpainPhoneDetector::ID, Severity::Medium),
        ];
        let report = assert_findings(
            &all_detectors,
            &format!("ambiguous_9_9_gap_{}", gap.len()),
            &two_phones,
            &expected,
        )?;
        assert_eq!(
            report.findings()[2].span().slice(&two_phones),
            Some("712345676")
        );
    }

    let cases = [
        (
            "labeled_9_9_still_keeps_card",
            format!("Tel. 612345678{NNBSP}712345676"),
            vec![
                ExpectedFinding::new(5, 14, SpainPhoneDetector::ID, Severity::Medium),
                ExpectedFinding::new(5, 26, PaymentCardDetector::ID, Severity::Critical),
                ExpectedFinding::new(17, 26, SpainPhoneDetector::ID, Severity::Medium),
            ],
        ),
        (
            "distant_label_keeps_card",
            format!("Tel. info 612345678{NBSP}28018 Madrid"),
            vec![
                ExpectedFinding::new(10, 19, SpainPhoneDetector::ID, Severity::Medium),
                ExpectedFinding::new(10, 26, PaymentCardDetector::ID, Severity::Critical),
            ],
        ),
        (
            "embedded_label_keeps_card",
            format!("Hotel. 612345678{NBSP}28018 Madrid"),
            vec![
                ExpectedFinding::new(7, 16, SpainPhoneDetector::ID, Severity::Medium),
                ExpectedFinding::new(7, 23, PaymentCardDetector::ID, Severity::Critical),
            ],
        ),
        (
            "newline_label_keeps_card",
            format!("Tel.\n612345678{NBSP}28018 Madrid"),
            vec![
                ExpectedFinding::new(5, 14, SpainPhoneDetector::ID, Severity::Medium),
                ExpectedFinding::new(5, 21, PaymentCardDetector::ID, Severity::Critical),
            ],
        ),
        (
            "ordinary_card_after_label",
            format!("Tel. {CARD_A}"),
            vec![ExpectedFinding::new(
                5,
                24,
                PaymentCardDetector::ID,
                Severity::Critical,
            )],
        ),
    ];
    for (case_id, input, expected) in cases {
        assert_findings(&all_detectors, case_id, &input, &expected)?;
    }
    Ok(())
}

#[test]
fn attached_ext_extension_labels_are_rejected() -> Result<(), Box<dyn Error>> {
    let scanner = phone_scanner()?;
    for (case_id, input) in [
        ("compact_lower", "ext.612345678"),
        ("compact_upper", "EXT.612345678"),
        ("dotted_mixed", "Ext.612.345.678"),
        ("grouped", "ext.612 345 678"),
        ("after_delimiter", "Info: ext.612345678"),
        ("parenthesized", "(ext.612345678)"),
    ] {
        assert_no_findings(&scanner, case_id, input)?;
    }
    Ok(())
}

#[test]
fn neighbouring_period_labels_keep_phone_findings() -> Result<(), Box<dyn Error>> {
    let scanner = phone_scanner()?;
    for (case_id, input, start, end) in [
        ("tel_attached", "Tel.612345678", 4usize, 13usize),
        ("tel_spaced", "Tel. 612345678", 5, 14),
        ("tel_accents", "Tél.612345678", 5, 14),
        ("text_embedded_ext", "text.612345678", 5, 14),
        ("myext_embedded_ext", "myext.612345678", 6, 15),
        ("spaced_ext", "ext. 612345678", 5, 14),
        ("tab_spaced_ext", "ext.\t612345678", 5, 14),
        ("spaced_dotted_ext", "EXT. 612.345.678", 5, 16),
    ] {
        let expected = [ExpectedFinding::new(
            start,
            end,
            SpainPhoneDetector::ID,
            Severity::Medium,
        )];
        assert_findings(&scanner, case_id, input, &expected)?;
    }
    Ok(())
}
