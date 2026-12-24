//! Independent public API coverage for issue #17: space-grouped payment card
//! chains must be partitioned at complete card boundaries, while compact and
//! hyphen-grouped neighbors across ASCII space remain independent tokens.
//!
//! All identifiers are synthetic and derived from public test card rules.

use std::error::Error;

use veilrag_core::detectors::common::{
    EmailDetector, IbanDetector, PAYMENT_CARD_MAX_LEN, PAYMENT_CARD_MIN_LEN, PaymentCardDetector,
    find_payment_card_candidates, luhn_is_valid,
};
use veilrag_core::detectors::spain::{DniDetector, NieDetector, SpainPhoneDetector};
use veilrag_core::{
    Finding, IncompleteReason, ScanBudget, ScanReport, ScanStatus, Scanner, Severity, Span,
};

const CARD_A: &str = "4532 0151 1283 0366";
const CARD_B: &str = "3782 822463 10005";
const CARD_A_COMPACT: &str = "4532015112830366";
const CARD_B_COMPACT: &str = "378282246310005";
const CARD_A_HYPHEN: &str = "4532-0151-1283-0366";
const CARD_B_HYPHEN: &str = "3782-822463-10005";

const CARD_A_INVALID: &str = "4532 0151 1283 0367";
const CARD_B_INVALID: &str = "3782 822463 10006";
const CARD_A_COMPACT_INVALID: &str = "4532015112830367";
const CARD_B_COMPACT_INVALID: &str = "378282246310006";
const CARD_A_HYPHEN_INVALID: &str = "4532-0151-1283-0367";
const CARD_B_HYPHEN_INVALID: &str = "3782-822463-10006";

type ExpectedSpan<'a> = (usize, usize, &'a str);
type ExpectedPartition<'a> = &'a [ExpectedSpan<'a>];
type ExpectedCase<'a> = (&'a str, ExpectedPartition<'a>);
type NeighborIndependenceCase<'a> = (&'a str, ExpectedPartition<'a>, ExpectedPartition<'a>);

fn card_scanner() -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder().register(PaymentCardDetector).build()?)
}

fn budget_card_scanner(
    candidate_limit: usize,
    result_limit: usize,
) -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder()
        .with_budget(ScanBudget::new(candidate_limit, result_limit))
        .register(PaymentCardDetector)
        .build()?)
}

fn candidate_spans(input: &str) -> Vec<(usize, usize)> {
    find_payment_card_candidates(input)
        .map(|span| (span.start(), span.end()))
        .collect()
}

fn assert_syntactic_cards(
    input: &str,
    expected: ExpectedPartition<'_>,
) -> Result<(), Box<dyn Error>> {
    let spans = candidate_spans(input);
    let expected_spans: Vec<(usize, usize)> = expected
        .iter()
        .map(|&(start, end, _)| (start, end))
        .collect();
    assert_eq!(
        spans, expected_spans,
        "syntactic partition spans input={input:?}"
    );
    for &(start, end, text) in expected {
        assert_eq!(
            input.get(start..end),
            Some(text),
            "syntactic slice input={input:?} span={start}..{end}"
        );
        let span = Span::new(input, start, end)?;
        assert_eq!(span.slice(input), Some(text));
    }
    Ok(())
}

fn assert_findings(
    scanner: &Scanner,
    input: &str,
    expected: ExpectedPartition<'_>,
) -> Result<ScanReport, Box<dyn Error>> {
    let mut expected_findings = Vec::with_capacity(expected.len());
    for &(start, end, text) in expected {
        let span = Span::new(input, start, end)?;
        assert_eq!(
            span.slice(input),
            Some(text),
            "finding slice input={input:?} span={start}..{end}"
        );
        expected_findings.push(Finding::new(
            PaymentCardDetector::ID,
            span,
            Severity::Critical,
        ));
    }
    expected_findings.sort();

    let report = scanner.scan(input)?;
    assert_eq!(report.status(), ScanStatus::Complete, "input={input:?}");
    assert!(report.is_complete(), "input={input:?}");
    assert_eq!(report.incomplete_reason(), None, "input={input:?}");
    assert_eq!(
        report.findings().len(),
        expected.len(),
        "finding count input={input:?}"
    );
    assert_eq!(
        report.findings(),
        expected_findings.as_slice(),
        "findings input={input:?}"
    );
    for (finding, &(_, _, text)) in report.findings().iter().zip(expected) {
        assert_eq!(
            finding.detector_id(),
            PaymentCardDetector::ID,
            "detector id input={input:?}"
        );
        assert_eq!(
            finding.severity(),
            Severity::Critical,
            "severity input={input:?}"
        );
        assert_eq!(
            finding.span().slice(input),
            Some(text),
            "finding span must slice input={input:?}"
        );
    }
    Ok(report)
}

fn assert_detected_cards(
    scanner: &Scanner,
    input: &str,
    expected: ExpectedPartition<'_>,
) -> Result<ScanReport, Box<dyn Error>> {
    assert_syntactic_cards(input, expected)?;
    let report = assert_findings(scanner, input, expected)?;
    assert_eq!(
        report.candidates_evaluated(),
        expected.len(),
        "candidate count input={input:?}"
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
    assert!(
        report.findings().is_empty(),
        "unexpected findings input={input:?}: {:?}",
        report.findings()
    );
    if let Some(candidates) = expected_candidates {
        assert_eq!(
            report.candidates_evaluated(),
            candidates,
            "candidate count input={input:?}"
        );
    }
    Ok(())
}

fn assert_rejected_without_candidates(
    scanner: &Scanner,
    input: &str,
) -> Result<(), Box<dyn Error>> {
    assert!(
        candidate_spans(input).is_empty(),
        "unexpected syntactic candidates input={input:?}"
    );
    assert_no_findings(scanner, input, Some(0))
}

fn six_detector_scanners() -> Result<(Scanner, Scanner), Box<dyn Error>> {
    let forward = Scanner::builder()
        .register(DniDetector)
        .register(NieDetector)
        .register(EmailDetector)
        .register(IbanDetector)
        .register(SpainPhoneDetector)
        .register(PaymentCardDetector)
        .build()?;
    let reverse = Scanner::builder()
        .register(PaymentCardDetector)
        .register(SpainPhoneDetector)
        .register(IbanDetector)
        .register(EmailDetector)
        .register(NieDetector)
        .register(DniDetector)
        .build()?;
    Ok((forward, reverse))
}

#[test]
fn public_constants_and_luhn_controls_match_synthetic_cards() {
    assert_eq!(PaymentCardDetector::ID.as_str(), "payment_card");
    assert_eq!(PaymentCardDetector::SEVERITY, Severity::Critical);
    assert_eq!(PAYMENT_CARD_MIN_LEN, 13);
    assert_eq!(PAYMENT_CARD_MAX_LEN, 19);

    assert!(luhn_is_valid(CARD_A_COMPACT));
    assert!(luhn_is_valid(CARD_B_COMPACT));
    assert!(!luhn_is_valid(CARD_A_COMPACT_INVALID));
    assert!(!luhn_is_valid(CARD_B_COMPACT_INVALID));
    assert!(luhn_is_valid("1034420768986"));
    assert!(!luhn_is_valid("89385736714284498"));
    assert!(luhn_is_valid("10344207689868938"));
    assert!(luhn_is_valid("5736714284498"));
    assert!(!luhn_is_valid("4000111122222"));
    assert!(!luhn_is_valid("33314440555066665"));
    assert!(luhn_is_valid("40001111222223331"));
    assert!(luhn_is_valid("4440555066665"));
}

#[test]
fn syntactic_helper_partitions_maximal_chains_without_luhn() -> Result<(), Box<dyn Error>> {
    let cases: &[ExpectedCase<'_>] = &[
        (CARD_A, &[(0, 19, CARD_A)]),
        (CARD_B, &[(0, 17, CARD_B)]),
        (
            "4532 0151 1283 0366 3782 822463 10005",
            &[(0, 19, CARD_A), (20, 37, CARD_B)],
        ),
        (
            "3782 822463 10005 4532 0151 1283 0366",
            &[(0, 17, CARD_B), (18, 37, CARD_A)],
        ),
        (
            "4532 0151 1283 0366 4532 0151 1283 0366",
            &[(0, 19, CARD_A), (20, 39, CARD_A)],
        ),
        (
            "4532 0151 1283 0366 4532 0151 1283 0366 4532 0151 1283 0366",
            &[(0, 19, CARD_A), (20, 39, CARD_A), (40, 59, CARD_A)],
        ),
        (CARD_A_INVALID, &[(0, 19, CARD_A_INVALID)]),
        (
            "4532 0151 1283 0367 3782 822463 10005",
            &[(0, 19, CARD_A_INVALID), (20, 37, CARD_B)],
        ),
        (
            "4532 0151 1283 0366 3782 822463 10006",
            &[(0, 19, CARD_A), (20, 37, CARD_B_INVALID)],
        ),
        (
            "4000 1111 22222 3331 4440 5550 66665",
            &[(0, 15, "4000 1111 22222"), (16, 36, "3331 4440 5550 66665")],
        ),
        (
            "1034 4207 68986 8938 5736 7142 84498",
            &[(0, 15, "1034 4207 68986"), (16, 36, "8938 5736 7142 84498")],
        ),
        (
            "4000 1111 22222 33333 4444 55555 66666 77777",
            &[
                (0, 21, "4000 1111 22222 33333"),
                (22, 44, "4444 55555 66666 77777"),
            ],
        ),
    ];

    for &(input, expected) in cases {
        assert_syntactic_cards(input, expected)?;
    }
    Ok(())
}

#[test]
fn syntactic_helper_partitions_compact_and_hyphen_neighbors() -> Result<(), Box<dyn Error>> {
    let cases: &[ExpectedCase<'_>] = &[
        (
            "4532 0151 1283 0366 378282246310005",
            &[(0, 19, CARD_A), (20, 35, CARD_B_COMPACT)],
        ),
        (
            "378282246310005 4532 0151 1283 0366",
            &[(0, 15, CARD_B_COMPACT), (16, 35, CARD_A)],
        ),
        (
            "4532 0151 1283 0366 3782-822463-10005",
            &[(0, 19, CARD_A), (20, 37, CARD_B_HYPHEN)],
        ),
        (
            "3782-822463-10005 4532 0151 1283 0366",
            &[(0, 17, CARD_B_HYPHEN), (18, 37, CARD_A)],
        ),
        (
            "4532-0151-1283-0366 3782 822463 10005",
            &[(0, 19, CARD_A_HYPHEN), (20, 37, CARD_B)],
        ),
        (
            "3782 822463 10005 4532-0151-1283-0366",
            &[(0, 17, CARD_B), (18, 37, CARD_A_HYPHEN)],
        ),
        (
            "4532-0151-1283-0366 378282246310005",
            &[(0, 19, CARD_A_HYPHEN), (20, 35, CARD_B_COMPACT)],
        ),
        (
            "378282246310005 4532-0151-1283-0366",
            &[(0, 15, CARD_B_COMPACT), (16, 35, CARD_A_HYPHEN)],
        ),
        (
            "4532-0151-1283-0366 4532-0151-1283-0366",
            &[(0, 19, CARD_A_HYPHEN), (20, 39, CARD_A_HYPHEN)],
        ),
        (
            "4532015112830366 378282246310005",
            &[(0, 16, CARD_A_COMPACT), (17, 32, CARD_B_COMPACT)],
        ),
        (
            "378282246310005 4532015112830366",
            &[(0, 15, CARD_B_COMPACT), (16, 32, CARD_A_COMPACT)],
        ),
        (
            "4532015112830366 4532 0151 1283 0366",
            &[(0, 16, CARD_A_COMPACT), (17, 36, CARD_A)],
        ),
        (
            "4532 0151 1283 0366 4532015112830366",
            &[(0, 19, CARD_A), (20, 36, CARD_A_COMPACT)],
        ),
        (
            "4532015112830366 4532 0151 1283 0366 3782 822463 10005",
            &[(0, 16, CARD_A_COMPACT), (17, 36, CARD_A), (37, 54, CARD_B)],
        ),
        (
            "4532 0151 1283 0366 3782 822463 10005 4532015112830366",
            &[(0, 19, CARD_A), (20, 37, CARD_B), (38, 54, CARD_A_COMPACT)],
        ),
    ];

    for &(input, expected) in cases {
        assert_syntactic_cards(input, expected)?;
    }
    Ok(())
}

#[test]
fn detector_reports_grouped_partition_spans_counts_and_severity() -> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;
    let cases: &[ExpectedCase<'_>] = &[
        (CARD_A, &[(0, 19, CARD_A)]),
        (CARD_B, &[(0, 17, CARD_B)]),
        (
            "4532 0151 1283 0366 3782 822463 10005",
            &[(0, 19, CARD_A), (20, 37, CARD_B)],
        ),
        (
            "3782 822463 10005 4532 0151 1283 0366",
            &[(0, 17, CARD_B), (18, 37, CARD_A)],
        ),
        (
            "4532 0151 1283 0366 4532 0151 1283 0366",
            &[(0, 19, CARD_A), (20, 39, CARD_A)],
        ),
        (
            "4532 0151 1283 0366 4532 0151 1283 0366 4532 0151 1283 0366",
            &[(0, 19, CARD_A), (20, 39, CARD_A), (40, 59, CARD_A)],
        ),
        (
            "4532 0151 1283 0366 3782 822463 10005 4532 0151 1283 0366",
            &[(0, 19, CARD_A), (20, 37, CARD_B), (38, 57, CARD_A)],
        ),
        (
            "Café 4532 0151 1283 0366 3782 822463 10005 €",
            &[(6, 25, CARD_A), (26, 43, CARD_B)],
        ),
        (
            "😀 4532 0151 1283 0366 3782 822463 10005.",
            &[(5, 24, CARD_A), (25, 42, CARD_B)],
        ),
    ];

    for &(input, expected) in cases {
        assert_detected_cards(&scanner, input, expected)?;
    }
    Ok(())
}

#[test]
fn compact_and_hyphen_neighbors_across_ascii_space_are_detected_in_both_orders()
-> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;
    let cases: &[ExpectedCase<'_>] = &[
        (
            "4532 0151 1283 0366 378282246310005",
            &[(0, 19, CARD_A), (20, 35, CARD_B_COMPACT)],
        ),
        (
            "378282246310005 4532 0151 1283 0366",
            &[(0, 15, CARD_B_COMPACT), (16, 35, CARD_A)],
        ),
        (
            "4532 0151 1283 0366 3782-822463-10005",
            &[(0, 19, CARD_A), (20, 37, CARD_B_HYPHEN)],
        ),
        (
            "3782-822463-10005 4532 0151 1283 0366",
            &[(0, 17, CARD_B_HYPHEN), (18, 37, CARD_A)],
        ),
        (
            "4532-0151-1283-0366 3782 822463 10005",
            &[(0, 19, CARD_A_HYPHEN), (20, 37, CARD_B)],
        ),
        (
            "3782 822463 10005 4532-0151-1283-0366",
            &[(0, 17, CARD_B), (18, 37, CARD_A_HYPHEN)],
        ),
        (
            "4532-0151-1283-0366 378282246310005",
            &[(0, 19, CARD_A_HYPHEN), (20, 35, CARD_B_COMPACT)],
        ),
        (
            "378282246310005 4532-0151-1283-0366",
            &[(0, 15, CARD_B_COMPACT), (16, 35, CARD_A_HYPHEN)],
        ),
        (
            "4532-0151-1283-0366 4532-0151-1283-0366",
            &[(0, 19, CARD_A_HYPHEN), (20, 39, CARD_A_HYPHEN)],
        ),
        (
            "4532015112830366 378282246310005",
            &[(0, 16, CARD_A_COMPACT), (17, 32, CARD_B_COMPACT)],
        ),
        (
            "378282246310005 4532015112830366",
            &[(0, 15, CARD_B_COMPACT), (16, 32, CARD_A_COMPACT)],
        ),
        (
            "4532015112830366 4532 0151 1283 0366",
            &[(0, 16, CARD_A_COMPACT), (17, 36, CARD_A)],
        ),
        (
            "4532 0151 1283 0366 4532015112830366",
            &[(0, 19, CARD_A), (20, 36, CARD_A_COMPACT)],
        ),
        (
            "4532015112830366 4532 0151 1283 0366 3782 822463 10005",
            &[(0, 16, CARD_A_COMPACT), (17, 36, CARD_A), (37, 54, CARD_B)],
        ),
        (
            "4532 0151 1283 0366 3782 822463 10005 4532015112830366",
            &[(0, 19, CARD_A), (20, 37, CARD_B), (38, 54, CARD_A_COMPACT)],
        ),
    ];

    for &(input, expected) in cases {
        assert_detected_cards(&scanner, input, expected)?;
    }
    Ok(())
}

#[test]
fn invalid_luhn_neighbors_do_not_suppress_independent_compact_or_hyphen_cards()
-> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;
    let cases: &[NeighborIndependenceCase<'_>] = &[
        (
            "4532 0151 1283 0367 378282246310005",
            &[(0, 19, CARD_A_INVALID), (20, 35, CARD_B_COMPACT)],
            &[(20, 35, CARD_B_COMPACT)],
        ),
        (
            "4532 0151 1283 0367 3782-822463-10005",
            &[(0, 19, CARD_A_INVALID), (20, 37, CARD_B_HYPHEN)],
            &[(20, 37, CARD_B_HYPHEN)],
        ),
        (
            "378282246310006 4532 0151 1283 0366",
            &[(0, 15, CARD_B_COMPACT_INVALID), (16, 35, CARD_A)],
            &[(16, 35, CARD_A)],
        ),
        (
            "3782-822463-10006 4532 0151 1283 0366",
            &[(0, 17, CARD_B_HYPHEN_INVALID), (18, 37, CARD_A)],
            &[(18, 37, CARD_A)],
        ),
        (
            "4532015112830367 378282246310005",
            &[(0, 16, CARD_A_COMPACT_INVALID), (17, 32, CARD_B_COMPACT)],
            &[(17, 32, CARD_B_COMPACT)],
        ),
    ];

    for &(input, syntactic, findings) in cases {
        assert_syntactic_cards(input, syntactic)?;
        assert_findings(&scanner, input, findings)?;
    }
    Ok(())
}

#[test]
fn invalid_luhn_cards_and_grouped_chains_emit_no_findings() -> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;
    for &(input, text) in &[
        (CARD_A_INVALID, CARD_A_INVALID),
        (CARD_B_INVALID, CARD_B_INVALID),
        (CARD_A_COMPACT_INVALID, CARD_A_COMPACT_INVALID),
        (CARD_B_COMPACT_INVALID, CARD_B_COMPACT_INVALID),
        (CARD_A_HYPHEN_INVALID, CARD_A_HYPHEN_INVALID),
        (CARD_B_HYPHEN_INVALID, CARD_B_HYPHEN_INVALID),
    ] {
        assert_syntactic_cards(input, &[(0, input.len(), text)])?;
        assert_no_findings(&scanner, input, Some(1))?;
    }

    for input in [
        "4532 0151 1283 0367 3782 822463 10005",
        "4532 0151 1283 0366 3782 822463 10006",
        "4532 0151 1283 0367 4532 0151 1283 0366",
        "4532 0151 1283 0366 4532 0151 1283 0367",
        "4532 0151 1283 0367 4532 0151 1283 0367",
        "4532 0151 1283 0366 4532 0151 1283 0367 4532 0151 1283 0366",
    ] {
        assert_no_findings(&scanner, input, None)?;
    }
    Ok(())
}

#[test]
fn detector_selects_earliest_complete_luhn_valid_partition_without_salvage()
-> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;

    let first_syntactic = "1034 4207 68986 8938 5736 7142 84498";
    assert_syntactic_cards(
        first_syntactic,
        &[(0, 15, "1034 4207 68986"), (16, 36, "8938 5736 7142 84498")],
    )?;
    assert_findings(
        &scanner,
        first_syntactic,
        &[(0, 20, "1034 4207 68986 8938"), (21, 36, "5736 7142 84498")],
    )?;

    let second_syntactic = "4000 1111 22222 3331 4440 5550 66665";
    assert_syntactic_cards(
        second_syntactic,
        &[(0, 15, "4000 1111 22222"), (16, 36, "3331 4440 5550 66665")],
    )?;
    assert_findings(
        &scanner,
        second_syntactic,
        &[(0, 20, "4000 1111 22222 3331"), (21, 36, "4440 5550 66665")],
    )?;

    let complete_only = "4000 1111 22222 33333 4444 55555 66666 77777";
    assert_syntactic_cards(
        complete_only,
        &[
            (0, 21, "4000 1111 22222 33333"),
            (22, 44, "4444 55555 66666 77777"),
        ],
    )?;
    assert_no_findings(&scanner, complete_only, None)?;
    Ok(())
}

#[test]
fn unambiguous_grouped_pair_budget_boundaries_are_atomic_and_ordered() -> Result<(), Box<dyn Error>>
{
    let input = "4532 0151 1283 0366 4532 0151 1283 0366";
    let expected = [(0, 19, CARD_A), (20, 39, CARD_A)];
    assert_syntactic_cards(input, &expected)?;

    let scanner = card_scanner()?;
    let complete = assert_detected_cards(&scanner, input, &expected)?;
    assert_eq!(complete.candidates_evaluated(), 2);
    assert_eq!(complete.findings().len(), 2);

    let candidate_limited = budget_card_scanner(1, 10)?.scan(input)?;
    assert_eq!(
        candidate_limited.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
    );
    assert!(!candidate_limited.is_complete());
    assert_eq!(
        candidate_limited.incomplete_reason(),
        Some(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(candidate_limited.candidates_evaluated(), 1);
    assert!(candidate_limited.findings().is_empty());

    for candidate_limit in [2, 3] {
        let report = budget_card_scanner(candidate_limit, 10)?.scan(input)?;
        assert_eq!(report.status(), ScanStatus::Complete);
        assert_eq!(report.candidates_evaluated(), 2);
        assert_eq!(report.findings().len(), 2);
        assert_eq!(
            report.findings()[0],
            Finding::new(
                PaymentCardDetector::ID,
                Span::new(input, 0, 19)?,
                Severity::Critical
            )
        );
        assert_eq!(
            report.findings()[1],
            Finding::new(
                PaymentCardDetector::ID,
                Span::new(input, 20, 39)?,
                Severity::Critical
            )
        );
    }

    let result_limited = budget_card_scanner(10, 1)?.scan(input)?;
    assert_eq!(
        result_limited.status(),
        ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
    );
    assert!(!result_limited.is_complete());
    assert_eq!(
        result_limited.incomplete_reason(),
        Some(IncompleteReason::ResultBudgetExhausted)
    );
    assert_eq!(result_limited.candidates_evaluated(), 2);
    assert_eq!(result_limited.findings().len(), 1);
    assert_eq!(
        result_limited.findings()[0],
        Finding::new(
            PaymentCardDetector::ID,
            Span::new(input, 0, 19)?,
            Severity::Critical
        )
    );
    assert_eq!(
        result_limited.findings()[0].span().slice(input),
        Some(CARD_A)
    );

    for result_limit in [2, 3] {
        let report = budget_card_scanner(10, result_limit)?.scan(input)?;
        assert_eq!(report.status(), ScanStatus::Complete);
        assert_eq!(report.candidates_evaluated(), 2);
        assert_eq!(report.findings().len(), 2);
    }
    Ok(())
}

#[test]
fn punctuation_separated_cards_remain_detected() -> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;
    let input = "4532 0151 1283 0366, 3782 822463 10005";
    assert_detected_cards(&scanner, input, &[(0, 19, CARD_A), (21, 38, CARD_B)])?;
    Ok(())
}

#[test]
fn decimal_guards_remain_rejected() -> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;
    for input in [
        "0,4532015112830366",
        "0.4532015112830366",
        "4532015112830366,00",
        "4532015112830366.00",
        "4532015112830366,50",
        "0,4532 0151 1283 0366",
        "0.4532 0151 1283 0366",
        "4532 0151 1283 0366,00",
        "4532 0151 1283 0366.00",
        "0,4532-0151-1283-0366",
        "4532-0151-1283-0366,00",
        "4532015112830366,378282246310005",
        "4532 0151 1283 0366,3782 822463 10005",
        "4532-0151-1283-0366,3782-822463-10005",
    ] {
        assert_rejected_without_candidates(&scanner, input)?;
    }
    Ok(())
}

#[test]
fn unicode_boundaries_and_digit_guards_remain_rejected() -> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;
    for input in [
        "ñ4532 0151 1283 0366",
        "4532 0151 1283 0366ñ",
        "é4532015112830366",
        "4532015112830366é",
        "A4532015112830366",
        "4532015112830366Z",
        "٤٥٣٢٠١٥١١٢٨٣٠٣٦٦",
        "4532 0151 1283 0366\u{00A0}1234",
        "4532 0151 1283 0366\u{202F}1234",
    ] {
        assert_rejected_without_candidates(&scanner, input)?;
    }
    Ok(())
}

#[test]
fn valid_iban_overlaps_remain_suppressed_for_card_candidates() -> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;
    for input in [
        "RO92 AAAA 4532 0151 1283 0366",
        "RO92-AAAA-4532-0151-1283-0366",
        "RO92AAAA 4532 0151 1283 0366",
        "GB81 WEST 4000 0000 0000 02",
        "GB81-WEST-4000-0000-0000-02",
        "GB81WEST 4000 0000 0000 02",
        "FR30 1234 567A 3782 8224 6310 005",
        "RO92 AAAA 4532015112830366",
    ] {
        assert_rejected_without_candidates(&scanner, input)?;
    }
    Ok(())
}

#[test]
fn overlong_20_to_25_digit_chains_remain_rejected_without_salvage() -> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;
    for extra in [
        "1234",
        "12345",
        "123456",
        "1234567",
        "12345678",
        "123456789",
    ] {
        let grouped = format!("{CARD_A} {extra}");
        assert_eq!(
            grouped.matches(|ch: char| ch.is_ascii_digit()).count(),
            16 + extra.len()
        );
        assert_rejected_without_candidates(&scanner, &grouped)?;

        let compact = format!("{CARD_A_COMPACT}{extra}");
        assert_eq!(compact.len(), 16 + extra.len());
        assert_rejected_without_candidates(&scanner, &compact)?;

        let hyphen = format!("{CARD_A_HYPHEN}-{extra}");
        assert_eq!(
            hyphen.matches(|ch: char| ch.is_ascii_digit()).count(),
            16 + extra.len()
        );
        assert_rejected_without_candidates(&scanner, &hyphen)?;
    }

    for input in [
        "4000 0000 0000 0000 0002",
        "4000-0000-0000-0000-0002",
        "40000000000000000002",
    ] {
        assert_rejected_without_candidates(&scanner, input)?;
    }
    Ok(())
}

#[test]
fn hyphen_chains_are_not_split_into_cards() -> Result<(), Box<dyn Error>> {
    let scanner = card_scanner()?;
    for input in [
        "4000-000-000-006-4000-000-000-006",
        "4532-0151-1283-0366-3782-822463-10005",
        "4532-0151-1283-0366-4532-0151-1283-0366",
    ] {
        assert_rejected_without_candidates(&scanner, input)?;
    }
    Ok(())
}

#[test]
fn six_detector_scans_include_grouped_card_pairs_and_preserve_order() -> Result<(), Box<dyn Error>>
{
    let (forward, reverse) = six_detector_scanners()?;

    let input = "dni 12345678Z; nie X1234567L; email alice@example.com; iban ES91 2100 0418 4502 0005 1332; phone +34 612 345 678; cards 4532 0151 1283 0366 3782 822463 10005.";
    let expected = vec![
        Finding::new(DniDetector::ID, Span::new(input, 4, 13)?, Severity::High),
        Finding::new(NieDetector::ID, Span::new(input, 19, 28)?, Severity::High),
        Finding::new(
            EmailDetector::ID,
            Span::new(input, 36, 53)?,
            Severity::Medium,
        ),
        Finding::new(
            IbanDetector::ID,
            Span::new(input, 60, 89)?,
            Severity::Critical,
        ),
        Finding::new(
            SpainPhoneDetector::ID,
            Span::new(input, 97, 112)?,
            Severity::Medium,
        ),
        Finding::new(
            PaymentCardDetector::ID,
            Span::new(input, 120, 139)?,
            Severity::Critical,
        ),
        Finding::new(
            PaymentCardDetector::ID,
            Span::new(input, 140, 157)?,
            Severity::Critical,
        ),
    ];
    let forward_report = forward.scan(input)?;
    let reverse_report = reverse.scan(input)?;
    assert_eq!(forward_report.status(), ScanStatus::Complete);
    assert_eq!(reverse_report.status(), ScanStatus::Complete);
    assert_eq!(forward_report, reverse_report);
    assert_eq!(forward_report.findings(), expected.as_slice());
    Ok(())
}

#[test]
fn six_detector_scans_preserve_iban_overlap_guard() -> Result<(), Box<dyn Error>> {
    let (forward, reverse) = six_detector_scanners()?;
    let input = "RO92 AAAA 4532 0151 1283 0366";
    let expected = vec![Finding::new(
        IbanDetector::ID,
        Span::new(input, 0, 29)?,
        Severity::Critical,
    )];
    let forward_report = forward.scan(input)?;
    let reverse_report = reverse.scan(input)?;
    assert_eq!(forward_report.status(), ScanStatus::Complete);
    assert_eq!(reverse_report.status(), ScanStatus::Complete);
    assert_eq!(forward_report, reverse_report);
    assert_eq!(forward_report.findings(), expected.as_slice());
    Ok(())
}

#[test]
fn six_detector_scans_detect_cards_independently_after_iban() -> Result<(), Box<dyn Error>> {
    let (forward, reverse) = six_detector_scanners()?;
    let input = "ES91 2100 0418 4502 0005 1332; 4532 0151 1283 0366 3782 822463 10005";
    let expected = vec![
        Finding::new(
            IbanDetector::ID,
            Span::new(input, 0, 29)?,
            Severity::Critical,
        ),
        Finding::new(
            PaymentCardDetector::ID,
            Span::new(input, 31, 50)?,
            Severity::Critical,
        ),
        Finding::new(
            PaymentCardDetector::ID,
            Span::new(input, 51, 68)?,
            Severity::Critical,
        ),
    ];
    let forward_report = forward.scan(input)?;
    let reverse_report = reverse.scan(input)?;
    assert_eq!(forward_report.status(), ScanStatus::Complete);
    assert_eq!(reverse_report.status(), ScanStatus::Complete);
    assert_eq!(forward_report, reverse_report);
    assert_eq!(forward_report.findings(), expected.as_slice());
    Ok(())
}
