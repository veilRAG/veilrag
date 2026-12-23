//! Independent public-API regression coverage for VeilRAG GitHub issue #18:
//! ASCII apostrophes in unquoted email local parts must preserve the complete
//! half-open UTF-8 span, including leading/trailing apostrophes, and an
//! overlong whole local part must never yield a suffix finding.

use std::error::Error;

use veilrag_core::detectors::common::{EmailDetector, find_email_candidates};
use veilrag_core::{
    Detector, Finding, IncompleteReason, ScanBudget, ScanStatus, Scanner, Severity, Span,
};

fn scanner_with_budget(budget: ScanBudget) -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder()
        .with_budget(budget)
        .register(EmailDetector)
        .build()?)
}

fn assert_email_report(
    scanner: &Scanner,
    input: &str,
    expected: &[(usize, usize, &str)],
    expected_candidates: usize,
) -> Result<(), Box<dyn Error>> {
    let actual_iterator: Vec<(usize, usize, Option<&str>)> = find_email_candidates(input)
        .map(|span| (span.start(), span.end(), span.slice(input)))
        .collect();
    let expected_iterator: Vec<(usize, usize, Option<&str>)> = expected
        .iter()
        .map(|&(start, end, slice)| (start, end, Some(slice)))
        .collect();
    assert_eq!(
        actual_iterator, expected_iterator,
        "iterator mismatch for input={input:?}"
    );

    let mut expected_findings = Vec::with_capacity(expected.len());
    for &(start, end, slice) in expected {
        let span = Span::new(input, start, end)?;
        assert_eq!(
            span.slice(input),
            Some(slice),
            "expected slice mismatch for input={input:?} span=[{start},{end})"
        );
        expected_findings.push(Finding::new(EmailDetector::ID, span, Severity::Medium));
    }
    expected_findings.sort();

    let report = scanner.scan(input)?;
    assert_eq!(
        report.status(),
        ScanStatus::Complete,
        "status mismatch for input={input:?}"
    );
    assert!(
        report.is_complete(),
        "report marked incomplete for input={input:?}"
    );
    assert_eq!(
        report.incomplete_reason(),
        None,
        "incomplete reason mismatch for input={input:?}"
    );
    assert_eq!(
        report.candidates_evaluated(),
        expected_candidates,
        "candidate count mismatch for input={input:?}"
    );
    assert_eq!(
        report.findings(),
        expected_findings.as_slice(),
        "findings mismatch for input={input:?}"
    );
    for finding in report.findings() {
        assert_eq!(finding.detector_id(), EmailDetector::ID);
        assert_eq!(finding.severity(), Severity::Medium);
    }
    Ok(())
}

#[test]
fn issue18_internal_and_trailing_apostrophe_preserve_exact_spans() -> Result<(), Box<dyn Error>> {
    assert_eq!(EmailDetector.id(), EmailDetector::ID);
    assert_eq!(EmailDetector.id().as_str(), "email");
    assert_eq!(EmailDetector.severity(), Severity::Medium);
    assert_eq!(EmailDetector::SEVERITY, Severity::Medium);

    let scanner = scanner_with_budget(ScanBudget::default())?;
    assert_email_report(
        &scanner,
        "test+unit@example.org",
        &[(0, 21, "test+unit@example.org")],
        1,
    )?;
    assert_email_report(
        &scanner,
        "test'unit@example.org",
        &[(0, 21, "test'unit@example.org")],
        1,
    )?;
    assert_email_report(
        &scanner,
        "test'@example.org",
        &[(0, 17, "test'@example.org")],
        1,
    )?;
    assert_email_report(
        &scanner,
        "'test@example.org",
        &[(0, 17, "'test@example.org")],
        1,
    )?;
    Ok(())
}

#[test]
fn issue18_leading_apostrophe_multibyte_prefix_and_punctuation_offsets()
-> Result<(), Box<dyn Error>> {
    let scanner = scanner_with_budget(ScanBudget::default())?;

    assert_email_report(
        &scanner,
        "Café 'test@example.org.",
        &[(6, 23, "'test@example.org")],
        1,
    )?;
    assert_email_report(
        &scanner,
        "Café test'unit@example.org.",
        &[(6, 27, "test'unit@example.org")],
        1,
    )?;
    assert_email_report(
        &scanner,
        "€😀 test'@example.org!",
        &[(8, 25, "test'@example.org")],
        1,
    )?;
    assert_email_report(
        &scanner,
        "(test'unit@example.org),",
        &[(1, 22, "test'unit@example.org")],
        1,
    )?;
    assert_email_report(
        &scanner,
        "mailto:test'@example.org;",
        &[(7, 24, "test'@example.org")],
        1,
    )?;
    Ok(())
}

#[test]
fn issue18_existing_and_apostrophe_adjacent_near_misses_stay_rejected() -> Result<(), Box<dyn Error>>
{
    let scanner = scanner_with_budget(ScanBudget::default())?;
    let rejected = [
        ("a..b@example.org", 1usize),
        ("test'unit..x@example.org", 1),
        (".test'unit@example.org", 1),
        ("test'unit.@example.org", 1),
        ("test'unit@example", 1),
        ("test'unit@example.c", 1),
        ("test'unit@example.123", 1),
        ("test'unit@example..org", 1),
        ("test'unit@example.org-", 1),
        ("user@localhost", 1),
        ("Café'test@example.org", 1),
        ("test'unit@-example.org", 0),
        ("test'unit@ example.org", 0),
        ("@example.org", 0),
        ("test'@", 0),
        ("test'@@example.org", 0),
    ];

    for (input, candidates) in rejected {
        assert_eq!(
            find_email_candidates(input).count(),
            0,
            "iterator unexpectedly matched near-miss {input:?}"
        );
        assert_email_report(&scanner, input, &[], candidates)?;
    }
    Ok(())
}

#[test]
fn issue18_overlong_local_with_apostrophe_is_rejected_in_entirety() -> Result<(), Box<dyn Error>> {
    let scanner = scanner_with_budget(ScanBudget::default())?;

    let x62 = "x".repeat(62);
    let issue_local = format!("{x62}'abc");
    assert_eq!(issue_local.len(), 66);
    let issue_input = format!("{issue_local}@example.org");
    assert_eq!(issue_input.len(), 78);
    assert_eq!(find_email_candidates(&issue_input).count(), 0);
    assert_email_report(&scanner, &issue_input, &[], 1)?;

    let local_64 = format!("{x62}'a");
    assert_eq!(local_64.len(), 64);
    let valid_64 = format!("{local_64}@example.org");
    assert_eq!(valid_64.len(), 76);
    assert_email_report(&scanner, &valid_64, &[(0, 76, valid_64.as_str())], 1)?;

    let local_65 = format!("{x62}'ab");
    assert_eq!(local_65.len(), 65);
    let overlong_65 = format!("{local_65}@example.org");
    assert_eq!(overlong_65.len(), 77);
    assert_email_report(&scanner, &overlong_65, &[], 1)?;

    let trailing_apostrophe_64 = format!("{}'", "x".repeat(63));
    assert_eq!(trailing_apostrophe_64.len(), 64);
    let valid_trailing_64 = format!("{trailing_apostrophe_64}@example.org");
    assert_eq!(valid_trailing_64.len(), 76);
    assert_email_report(
        &scanner,
        &valid_trailing_64,
        &[(0, 76, valid_trailing_64.as_str())],
        1,
    )?;

    let overlong_trailing = format!("{}'@example.org", "x".repeat(64));
    assert_eq!(overlong_trailing.len(), 77);
    assert_email_report(&scanner, &overlong_trailing, &[], 1)?;

    let malformed_scanner = scanner_with_budget(ScanBudget::new(1, 0))?;
    let rejected = malformed_scanner.scan(&issue_input)?;
    assert_eq!(rejected.status(), ScanStatus::Complete);
    assert_eq!(rejected.candidates_evaluated(), 1);
    assert!(rejected.findings().is_empty());
    Ok(())
}

#[test]
fn issue18_candidate_and_result_budget_outcomes() -> Result<(), Box<dyn Error>> {
    let internal = "test'unit@example.org";
    let trailing = "test'@example.org";
    let pair = format!("{internal} {trailing}");
    assert_eq!(pair.len(), 39);

    let zero_candidates = scanner_with_budget(ScanBudget::new(0, 10))?;
    let report = zero_candidates.scan(trailing)?;
    assert_eq!(
        report.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(
        report.incomplete_reason(),
        Some(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(report.candidates_evaluated(), 0);
    assert!(report.findings().is_empty());

    let one_candidate = scanner_with_budget(ScanBudget::new(1, 10))?;
    assert_email_report(&one_candidate, trailing, &[(0, 17, trailing)], 1)?;
    let report = one_candidate.scan(&pair)?;
    assert_eq!(
        report.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(report.candidates_evaluated(), 1);
    assert_eq!(
        report.findings(),
        &[Finding::new(
            EmailDetector::ID,
            Span::new(&pair, 0, 21)?,
            Severity::Medium
        )]
    );

    let two_candidates = scanner_with_budget(ScanBudget::new(2, 10))?;
    assert_email_report(
        &two_candidates,
        &pair,
        &[(0, 21, internal), (22, 39, trailing)],
        2,
    )?;

    let zero_results = scanner_with_budget(ScanBudget::new(10, 0))?;
    let report = zero_results.scan(trailing)?;
    assert_eq!(
        report.status(),
        ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
    );
    assert_eq!(
        report.incomplete_reason(),
        Some(IncompleteReason::ResultBudgetExhausted)
    );
    assert_eq!(report.candidates_evaluated(), 1);
    assert!(report.findings().is_empty());

    let one_result = scanner_with_budget(ScanBudget::new(10, 1))?;
    let report = one_result.scan(&pair)?;
    assert_eq!(
        report.status(),
        ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
    );
    assert_eq!(report.candidates_evaluated(), 2);
    assert_eq!(
        report.findings(),
        &[Finding::new(
            EmailDetector::ID,
            Span::new(&pair, 0, 21)?,
            Severity::Medium
        )]
    );

    let two_results = scanner_with_budget(ScanBudget::new(10, 2))?;
    assert_email_report(
        &two_results,
        &pair,
        &[(0, 21, internal), (22, 39, trailing)],
        2,
    )?;
    Ok(())
}

#[test]
fn issue18_finding_metadata_and_debug_omit_raw_synthetic_address() -> Result<(), Box<dyn Error>> {
    let scanner = scanner_with_budget(ScanBudget::default())?;
    let input = "Contact: test'unit@example.org.";
    let report = scanner.scan(input)?;
    assert_eq!(report.status(), ScanStatus::Complete);
    assert_eq!(report.findings().len(), 1);

    let finding = &report.findings()[0];
    assert_eq!(finding.detector_id(), EmailDetector::ID);
    assert_eq!(finding.severity(), Severity::Medium);
    assert_eq!(finding.span().as_range(), 9..30);
    assert_eq!(finding.span().slice(input), Some("test'unit@example.org"));

    let detector_debug = format!("{EmailDetector:?}");
    let scanner_debug = format!("{scanner:?}");
    let report_debug = format!("{report:?}");
    let report_alt_debug = format!("{report:#?}");
    let finding_debug = format!("{finding:?}");
    let finding_alt_debug = format!("{finding:#?}");
    let session_debug = format!("{:?}", scanner.scan_session());
    for text in [
        detector_debug,
        scanner_debug,
        report_debug,
        report_alt_debug,
        finding_debug,
        finding_alt_debug,
        session_debug,
    ] {
        assert!(!text.is_empty());
        assert!(!text.contains("test'unit"));
        assert!(!text.contains("example.org"));
        assert!(!text.contains("Contact:"));
    }
    Ok(())
}
