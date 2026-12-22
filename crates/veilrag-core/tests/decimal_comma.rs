//! Scanner regressions for issue #16: decimal commas must not trigger
//! Spanish phone, NUSS or payment card findings.

use std::error::Error;

use veilrag_core::detectors::common::PaymentCardDetector;
use veilrag_core::detectors::spain::{NussDetector, SpainPhoneDetector};
use veilrag_core::{Finding, IncompleteReason, ScanBudget, ScanStatus, Scanner, Severity, Span};

const PHONE: &str = "612345678";
const NUSS: &str = "281234567840";
const CARD: &str = "4532015112830366";

fn isolated_scanners(budget: ScanBudget) -> Result<[Scanner; 3], Box<dyn Error>> {
    Ok([
        Scanner::builder()
            .with_budget(budget)
            .register(SpainPhoneDetector)
            .build()?,
        Scanner::builder()
            .with_budget(budget)
            .register(NussDetector)
            .build()?,
        Scanner::builder()
            .with_budget(budget)
            .register(PaymentCardDetector)
            .build()?,
    ])
}

#[test]
fn decimal_comma_compact_amounts_are_ignored() -> Result<(), Box<dyn Error>> {
    let scanners = isolated_scanners(ScanBudget::default())?;
    let targets = [
        (&scanners[0], "es_phone", PHONE),
        (&scanners[1], "nuss", NUSS),
        (&scanners[2], "payment_card", CARD),
    ];
    for (scanner, name, d) in targets {
        for input in [
            format!("0,{d}"),
            format!("Importe 0,{d} total"),
            format!("{d},00"),
            format!("Café {d},00 euros"),
        ] {
            let report = scanner.scan(&input)?;
            assert_eq!(report.status(), ScanStatus::Complete, "{name}: {input:?}");
            assert_eq!(report.candidates_evaluated(), 0, "{name}: {input:?}");
            assert!(report.findings().is_empty(), "{name}: {input:?}");
        }
    }
    Ok(())
}

#[test]
fn decimal_period_compact_amounts_are_ignored() -> Result<(), Box<dyn Error>> {
    let scanners = isolated_scanners(ScanBudget::default())?;
    let targets = [
        (&scanners[0], "es_phone", PHONE),
        (&scanners[1], "nuss", NUSS),
        (&scanners[2], "payment_card", CARD),
    ];
    for (scanner, name, d) in targets {
        for input in [
            format!("0.{d}"),
            format!("Importe 0.{d} total"),
            format!("{d}.00"),
            format!("Café {d}.00 euros"),
        ] {
            let report = scanner.scan(&input)?;
            assert_eq!(report.status(), ScanStatus::Complete, "{name}: {input:?}");
            assert_eq!(report.candidates_evaluated(), 0, "{name}: {input:?}");
            assert!(report.findings().is_empty(), "{name}: {input:?}");
        }
    }
    Ok(())
}

#[test]
fn decimal_comma_does_not_exhaust_zero_candidate_budget() -> Result<(), Box<dyn Error>> {
    let scanners = isolated_scanners(ScanBudget::new(0, 10))?;
    let targets = [
        (&scanners[0], "es_phone", PHONE),
        (&scanners[1], "nuss", NUSS),
        (&scanners[2], "payment_card", CARD),
    ];
    for (scanner, name, d) in targets {
        for input in [format!("0,{d}"), format!("Café {d},00")] {
            let report = scanner.scan(&input)?;
            assert_eq!(report.status(), ScanStatus::Complete, "{name}: {input:?}");
            assert_eq!(report.candidates_evaluated(), 0, "{name}: {input:?}");
            assert!(report.findings().is_empty(), "{name}: {input:?}");
        }
    }
    Ok(())
}

#[test]
fn decimal_comma_tight_budgets_preserve_standalone_match() -> Result<(), Box<dyn Error>> {
    let candidate_tight = isolated_scanners(ScanBudget::new(1, 10))?;
    let result_tight = isolated_scanners(ScanBudget::new(10, 1))?;
    let targets = [
        (
            &candidate_tight[0],
            &result_tight[0],
            SpainPhoneDetector::ID,
            Severity::Medium,
            "es_phone",
            PHONE,
        ),
        (
            &candidate_tight[1],
            &result_tight[1],
            NussDetector::ID,
            Severity::High,
            "nuss",
            NUSS,
        ),
        (
            &candidate_tight[2],
            &result_tight[2],
            PaymentCardDetector::ID,
            Severity::Critical,
            "payment_card",
            CARD,
        ),
    ];
    for (candidate_scanner, result_scanner, detector, severity, name, d) in targets {
        let input = format!("0,{d} {d}");
        let start = d.len() + 3;
        let span = Span::new(&input, start, input.len())?;
        assert_eq!(span.slice(&input), Some(d), "{name}: {input:?}");
        let expected = [Finding::new(detector, span, severity)];
        for (budget, scanner) in [("candidate", candidate_scanner), ("result", result_scanner)] {
            let report = scanner.scan(&input)?;
            assert_eq!(report.status(), ScanStatus::Complete, "{name}/{budget}");
            assert_eq!(report.candidates_evaluated(), 1, "{name}/{budget}");
            assert_eq!(report.findings(), expected.as_slice(), "{name}/{budget}");
        }
    }
    Ok(())
}

#[test]
fn decimal_comma_positive_controls_keep_exact_utf8_spans() -> Result<(), Box<dyn Error>> {
    let scanners = isolated_scanners(ScanBudget::default())?;
    let targets = [
        (
            &scanners[0],
            SpainPhoneDetector::ID,
            Severity::Medium,
            "es_phone",
            "tel",
            PHONE,
        ),
        (
            &scanners[1],
            NussDetector::ID,
            Severity::High,
            "nuss",
            "NUSS",
            NUSS,
        ),
        (
            &scanners[2],
            PaymentCardDetector::ID,
            Severity::Critical,
            "payment_card",
            "ID",
            CARD,
        ),
    ];
    for (scanner, detector, severity, name, label, d) in targets {
        let label_prefix = format!("{label},");
        let label_start = label_prefix.len();
        let utf8_prefix = "Café ";
        let utf8_start = utf8_prefix.len();
        let cases = [
            (d.to_owned(), vec![(0, d.len())]),
            (
                format!("{label_prefix}{d}"),
                vec![(label_start, label_start + d.len())],
            ),
            (format!("{d},"), vec![(0, d.len())]),
            (format!("{d}."), vec![(0, d.len())]),
            (
                format!("{d}, {d}"),
                vec![(0, d.len()), (d.len() + 2, 2 * d.len() + 2)],
            ),
            (format!("0, {d}"), vec![(3, 3 + d.len())]),
            (
                format!("{utf8_prefix}{d}"),
                vec![(utf8_start, utf8_start + d.len())],
            ),
        ];
        for (input, ranges) in cases {
            let report = scanner.scan(&input)?;
            assert_eq!(report.status(), ScanStatus::Complete, "{name}: {input:?}");
            assert_eq!(
                report.candidates_evaluated(),
                ranges.len(),
                "{name}: {input:?}"
            );
            let mut expected = Vec::new();
            for &(start, end) in &ranges {
                let span = Span::new(&input, start, end)?;
                assert_eq!(span.slice(&input), Some(d), "{name}: {input:?}");
                expected.push(Finding::new(detector, span, severity));
            }
            assert_eq!(report.findings(), expected.as_slice(), "{name}: {input:?}");
        }
    }
    Ok(())
}

#[test]
fn grouped_controls_keep_exact_spans() -> Result<(), Box<dyn Error>> {
    let scanners = isolated_scanners(ScanBudget::default())?;
    let phone_grouped: &[&str] = &["612 345 678", "612-345-678"];
    let nuss_grouped: &[&str] = &["28 12345678 40", "28-12345678-40", "28/12345678/40"];
    let card_grouped: &[&str] = &["4532 0151 1283 0366", "4532-0151-1283-0366"];
    let targets = [
        (
            &scanners[0],
            SpainPhoneDetector::ID,
            Severity::Medium,
            "es_phone",
            "tel",
            phone_grouped,
        ),
        (
            &scanners[1],
            NussDetector::ID,
            Severity::High,
            "nuss",
            "NUSS",
            nuss_grouped,
        ),
        (
            &scanners[2],
            PaymentCardDetector::ID,
            Severity::Critical,
            "payment_card",
            "ID",
            card_grouped,
        ),
    ];
    for (scanner, detector, severity, name, label, grouped_forms) in targets {
        for grouped in grouped_forms {
            for (input, start) in [
                ((*grouped).to_owned(), 0usize),
                (format!("{label},{grouped}"), label.len() + 1),
                (format!("0, {grouped}"), 3),
            ] {
                let report = scanner.scan(&input)?;
                assert_eq!(report.status(), ScanStatus::Complete, "{name}: {input:?}");
                assert_eq!(report.candidates_evaluated(), 1, "{name}: {input:?}");
                let span = Span::new(&input, start, start + grouped.len())?;
                assert_eq!(span.slice(&input), Some(*grouped), "{name}: {input:?}");
                assert_eq!(
                    report.findings(),
                    &[Finding::new(detector, span, severity)],
                    "{name}: {input:?}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn explicit_plus34_phone_after_comma_remains_eligible() -> Result<(), Box<dyn Error>> {
    let scanner = Scanner::builder().register(SpainPhoneDetector).build()?;
    let cases = [
        ("0,", "+34612345678"),
        ("0,", "+34 612 345 678"),
        ("0,", "+34-612-345-678"),
        ("tel,", "+34612345678"),
        ("tel,", "+34 612 345 678"),
    ];
    for (prefix, number) in cases {
        let input = format!("{prefix}{number}");
        let start = prefix.len();
        let report = scanner.scan(&input)?;
        assert_eq!(report.status(), ScanStatus::Complete, "{input:?}");
        assert_eq!(report.candidates_evaluated(), 1, "{input:?}");
        let span = Span::new(&input, start, input.len())?;
        assert_eq!(span.slice(&input), Some(number), "{input:?}");
        assert_eq!(
            report.findings(),
            &[Finding::new(
                SpainPhoneDetector::ID,
                span,
                SpainPhoneDetector::SEVERITY
            )],
            "{input:?}"
        );
    }
    Ok(())
}

#[test]
fn card_label_ending_in_digit_keeps_comma_and_period_eligibility() -> Result<(), Box<dyn Error>> {
    let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
    for separator in [',', '.'] {
        let input = format!("ID0{separator}{CARD}");
        let start = 4;
        let report = scanner.scan(&input)?;
        assert_eq!(report.status(), ScanStatus::Complete, "{input:?}");
        assert_eq!(report.candidates_evaluated(), 1, "{input:?}");
        let span = Span::new(&input, start, input.len())?;
        assert_eq!(span.slice(&input), Some(CARD), "{input:?}");
        assert_eq!(
            report.findings(),
            &[Finding::new(
                PaymentCardDetector::ID,
                span,
                PaymentCardDetector::SEVERITY
            )],
            "{input:?}"
        );
    }
    Ok(())
}

#[test]
fn checksum_invalid_accounting_and_decimal_suppression() -> Result<(), Box<dyn Error>> {
    let scanners = isolated_scanners(ScanBudget::default())?;
    let zero_budget = isolated_scanners(ScanBudget::new(0, 10))?;
    let tight = isolated_scanners(ScanBudget::new(1, 10))?;
    let targets = [
        (
            &scanners[1],
            &zero_budget[1],
            &tight[1],
            NussDetector::ID,
            Severity::High,
            "nuss",
            NUSS,
            "281234567841",
        ),
        (
            &scanners[2],
            &zero_budget[2],
            &tight[2],
            PaymentCardDetector::ID,
            Severity::Critical,
            "payment_card",
            CARD,
            "4532015112830367",
        ),
    ];
    for (scanner, zero_budget_scanner, tight_scanner, detector, severity, name, valid, invalid) in
        targets
    {
        let report = scanner.scan(invalid)?;
        assert_eq!(report.status(), ScanStatus::Complete, "{name}: {invalid:?}");
        assert_eq!(report.candidates_evaluated(), 1, "{name}: {invalid:?}");
        assert!(report.findings().is_empty(), "{name}: {invalid:?}");

        let input = format!("{invalid} {valid}");
        let report = tight_scanner.scan(&input)?;
        assert_eq!(
            report.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted),
            "{name}: {input:?}"
        );
        assert_eq!(report.candidates_evaluated(), 1, "{name}: {input:?}");
        assert!(report.findings().is_empty(), "{name}: {input:?}");

        for input in [
            format!("0,{invalid}"),
            format!("Café {invalid},00 euros"),
            format!("0.{invalid}"),
            format!("Café {invalid}.00 euros"),
        ] {
            let report = zero_budget_scanner.scan(&input)?;
            assert_eq!(report.status(), ScanStatus::Complete, "{name}: {input:?}");
            assert_eq!(report.candidates_evaluated(), 0, "{name}: {input:?}");
            assert!(report.findings().is_empty(), "{name}: {input:?}");
        }

        let prefix = format!("0,{invalid}");
        let input = format!("{prefix} {valid}");
        let start = prefix.len() + 1;
        let report = tight_scanner.scan(&input)?;
        assert_eq!(report.status(), ScanStatus::Complete, "{name}: {input:?}");
        assert_eq!(report.candidates_evaluated(), 1, "{name}: {input:?}");
        let span = Span::new(&input, start, input.len())?;
        assert_eq!(span.slice(&input), Some(valid), "{name}: {input:?}");
        assert_eq!(
            report.findings(),
            &[Finding::new(detector, span, severity)],
            "{name}: {input:?}"
        );
    }
    Ok(())
}
