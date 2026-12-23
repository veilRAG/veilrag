use std::error::Error;

use veilrag_core::detectors::common::{EmailDetector, find_email_candidates};
use veilrag_core::{Finding, IncompleteReason, ScanBudget, ScanStatus, Scanner, Severity, Span};

fn assert_email_spans(
    scanner: &Scanner,
    input: &str,
    expected: &[(usize, usize)],
) -> Result<(), Box<dyn Error>> {
    let spans = expected
        .iter()
        .map(|&(start, end)| Span::new(input, start, end))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        find_email_candidates(input).collect::<Vec<_>>(),
        spans,
        "{input:?}"
    );

    let expected_findings: Vec<_> = spans
        .into_iter()
        .map(|span| Finding::new(EmailDetector::ID, span, Severity::Medium))
        .collect();
    let report = scanner.scan(input)?;
    assert_eq!(report.status(), ScanStatus::Complete);
    assert_eq!(report.findings(), expected_findings, "{input:?}");
    Ok(())
}

#[test]
fn apostrophes_preserve_the_full_local_part() -> Result<(), Box<dyn Error>> {
    let scanner = Scanner::builder().register(EmailDetector).build()?;
    for (input, start, end) in [
        ("test'unit@example.org", 0, 21),
        ("test'@example.org", 0, 17),
        ("'@example.org", 0, 13),
        ("'test@example.org'", 0, 17),
        ("Café 'test@example.org.", 6, 23),
        ("\"test'unit@example.org\"", 1, 22),
    ] {
        assert_email_spans(&scanner, input, &[(start, end)])?;
    }

    for input in [
        "café'test@example.org",
        "\u{200B}'test@example.org",
        "test@ex'ample.org",
    ] {
        assert_email_spans(&scanner, input, &[])?;
    }
    Ok(())
}

#[test]
fn apostrophes_count_toward_the_whole_address_limits() -> Result<(), Box<dyn Error>> {
    let scanner = Scanner::builder().register(EmailDetector).build()?;
    let local_64 = format!("{}'abc", "x".repeat(60));
    assert_email_spans(&scanner, &format!("{local_64}@example.org"), &[(0, 76)])?;
    for prefix_len in [61, 62] {
        assert_email_spans(
            &scanner,
            &format!("{}'abc@example.org", "x".repeat(prefix_len)),
            &[],
        )?;
    }

    let domain_189 = format!("{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(61));
    assert_email_spans(&scanner, &format!("{local_64}@{domain_189}"), &[(0, 254)])?;
    assert_email_spans(&scanner, &format!("{local_64}@{domain_189}c"), &[])?;
    Ok(())
}

#[test]
fn pre_at_apostrophe_counts_against_candidate_budget() -> Result<(), Box<dyn Error>> {
    let scanner = Scanner::builder()
        .with_budget(ScanBudget::new(0, 10))
        .register(EmailDetector)
        .build()?;
    let report = scanner.scan("test'@example.org")?;
    assert_eq!(
        report.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted),
    );
    assert!(report.findings().is_empty());
    Ok(())
}
