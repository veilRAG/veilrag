use std::error::Error;

#[allow(dead_code)]
mod common;

use common::load_corpus;
use veilrag_core::detectors::common::{
    EmailDetector, IbanDetector, PaymentCardDetector, find_iban_candidates,
};
use veilrag_core::detectors::spain::{DniDetector, NieDetector, SpainPhoneDetector};
use veilrag_core::{IncompleteReason, ScanBudget, ScanStatus, Scanner};

fn scanners() -> Result<(Scanner, Scanner), Box<dyn Error>> {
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
fn all_six_detectors_scan_through_public_scanner_in_canonical_order() -> Result<(), Box<dyn Error>>
{
    let (forward, reverse) = scanners()?;
    let cases = [
        ("dni", "12345678Z", 0, 9),
        ("nie", "X1234567L", 0, 9),
        ("email", "alice@example.com", 0, 17),
        ("iban", "ES91 2100 0418 4502 0005 1332", 0, 29),
        ("es_phone", "+34 612 345 678", 0, 15),
        ("payment_card", "4532 0151 1283 0366", 0, 19),
    ];

    for (detector, input, start, end) in cases {
        let report = forward.scan(input)?;
        assert_eq!(report.status(), ScanStatus::Complete, "{detector}");
        assert_eq!(
            report,
            reverse.scan(input)?,
            "registration order: {detector}"
        );
        assert_eq!(report.findings().len(), 1, "{detector}");
        let finding = &report.findings()[0];
        assert_eq!(finding.detector_id().as_str(), detector);
        assert_eq!((finding.span().start(), finding.span().end()), (start, end));
    }
    Ok(())
}

#[test]
fn six_detector_scan_keeps_utf8_offsets_and_omits_raw_values_from_debug()
-> Result<(), Box<dyn Error>> {
    let (scanner, _) = scanners()?;
    let input = "Café alice@example.com. €";
    let report = scanner.scan(input)?;
    assert_eq!(report.status(), ScanStatus::Complete);
    assert_eq!(report.findings().len(), 1);
    let email = &report.findings()[0];
    assert_eq!(email.detector_id().as_str(), "email");
    assert_eq!((email.span().start(), email.span().end()), (6, 23));
    assert!(!format!("{report:?}").contains("alice@example.com"));
    Ok(())
}

#[test]
fn common_detector_corpus_matches_independent_expected_spans() -> Result<(), Box<dyn Error>> {
    let corpus = load_corpus("tests/corpus/expected-results/common.json")?;
    let (forward, reverse) = scanners()?;
    for fixture in corpus.fixtures {
        assert!(fixture.provenance.starts_with("synthetic:t04."));
        assert_eq!(fixture.expected_completeness, "complete");
        let input = common::read_workspace_fixture(&fixture.path)?;
        assert!(!input.as_bytes().contains(&b'\r'));
        let report = forward.scan(&input)?;
        let reverse_report = reverse.scan(&input)?;
        assert_eq!(report.status(), ScanStatus::Complete, "{}", fixture.id);
        assert_eq!(
            reverse_report.status(),
            ScanStatus::Complete,
            "{}",
            fixture.id
        );
        assert_eq!(report, reverse_report, "{}", fixture.id);
        assert_eq!(
            report.findings().len(),
            fixture.findings.len(),
            "{}",
            fixture.id
        );
        let observed: Vec<(String, usize, usize)> = report
            .findings()
            .iter()
            .map(|finding| {
                (
                    finding.detector_id().as_str().to_owned(),
                    finding.span().start(),
                    finding.span().end(),
                )
            })
            .collect();
        let expected: Vec<(String, usize, usize)> = fixture
            .findings
            .iter()
            .map(|finding| (finding.detector.clone(), finding.start, finding.end))
            .collect();
        assert_eq!(observed, expected, "{}", fixture.id);
    }
    Ok(())
}

#[test]
fn iban_outer_suppresses_nested_suffix_without_double_counting_budget() -> Result<(), Box<dyn Error>>
{
    // Deterministic synthetic FR outer IBANs whose trailing BBAN suffix is a
    // separately mod-97-valid NO or BE IBAN candidate.
    let cases = [
        "FR8500000000 NO9386011117947",
        "FR160000000 BE68539007547034",
    ];
    let scanner = Scanner::builder().register(IbanDetector).build()?;
    let tight_scanner = Scanner::builder()
        .with_budget(ScanBudget::new(1, 10))
        .register(IbanDetector)
        .build()?;

    for input in cases {
        let syntactic: Vec<(usize, usize)> = find_iban_candidates(input)
            .map(|candidate| (candidate.span().start(), candidate.span().end()))
            .collect();
        assert_eq!(syntactic, vec![(0, input.len())]);

        for candidate_scanner in [&scanner, &tight_scanner] {
            let report = candidate_scanner.scan(input)?;
            assert_eq!(report.status(), ScanStatus::Complete);
            assert_eq!(report.candidates_evaluated(), 1);
            assert_eq!(report.findings().len(), 1);
            assert_eq!(report.findings()[0].detector_id(), IbanDetector::ID);
            assert_eq!(report.findings()[0].span().as_range(), 0..input.len());
        }
    }
    Ok(())
}

#[test]
fn email_hidden_marks_and_format_chars_are_rejected_without_matches() -> Result<(), Box<dyn Error>>
{
    let scanner = Scanner::builder().register(EmailDetector).build()?;
    let tight_scanner = Scanner::builder()
        .with_budget(ScanBudget::new(1, 0))
        .register(EmailDetector)
        .build()?;

    // Existing hidden format controls plus Unicode 17.0 General Category Mark
    // samples: Mn (U+0301, U+0E48, U+3099, U+1D167), Mc (U+1B44), Me (U+A670).
    let hidden = [
        '\u{00AD}',
        '\u{200B}',
        '\u{200D}',
        '\u{2060}',
        '\u{0301}',
        '\u{0E48}',
        '\u{3099}',
        '\u{1D167}',
        '\u{1B44}',
        '\u{A670}',
    ];
    for ch in hidden {
        let cases = [
            format!("te{ch}st@example.org"),
            format!("test@example.or{ch}g"),
            format!("{ch}test@example.org"),
            format!("test@example.org{ch}"),
        ];
        for input in cases {
            for candidate_scanner in [&scanner, &tight_scanner] {
                let report = candidate_scanner.scan(&input)?;
                assert_eq!(report.status(), ScanStatus::Complete, "input={input:?}");
                assert_eq!(report.candidates_evaluated(), 1, "input={input:?}");
                assert!(report.findings().is_empty(), "input={input:?}");
            }
        }
    }
    Ok(())
}

#[test]
fn email_scanner_preserves_offsets_for_mixed_valid_and_mark_rejected_input()
-> Result<(), Box<dyn Error>> {
    let scanner = Scanner::builder().register(EmailDetector).build()?;
    let input = "Café bob@example.org; ali\u{3099}ce@example.org; test@example.co\u{0E48}m; eve@example.net";
    let report = scanner.scan(input)?;
    assert_eq!(report.status(), ScanStatus::Complete);
    assert_eq!(report.candidates_evaluated(), 4);
    let observed: Vec<(usize, usize, Option<&str>)> = report
        .findings()
        .iter()
        .map(|finding| {
            assert_eq!(finding.detector_id(), EmailDetector::ID);
            (
                finding.span().start(),
                finding.span().end(),
                finding.span().slice(input),
            )
        })
        .collect();
    assert_eq!(
        observed,
        vec![
            (6, 21, Some("bob@example.org")),
            (66, 81, Some("eve@example.net")),
        ]
    );
    Ok(())
}

#[test]
fn email_mark_rejected_candidates_consume_candidate_budget() -> Result<(), Box<dyn Error>> {
    let scanner = Scanner::builder()
        .with_budget(ScanBudget::new(2, 10))
        .register(EmailDetector)
        .build()?;
    let input = "ali\u{3099}ce@example.org bob@example.com carol@example.net";
    let report = scanner.scan(input)?;
    assert_eq!(
        report.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(report.candidates_evaluated(), 2);
    assert_eq!(report.findings().len(), 1);
    let finding = &report.findings()[0];
    assert_eq!(finding.detector_id(), EmailDetector::ID);
    assert_eq!(finding.span().as_range(), 21..36);
    assert_eq!(finding.span().slice(input), Some("bob@example.com"));
    Ok(())
}

#[test]
fn email_mark_regression_leaves_spanish_mark_boundaries_unchanged() -> Result<(), Box<dyn Error>> {
    let scanner = Scanner::builder()
        .register(DniDetector)
        .register(EmailDetector)
        .build()?;
    let input = "cafe\u{0301}12345678Z\u{3099} ali\u{3099}ce@example.org";
    let report = scanner.scan(input)?;
    assert_eq!(report.status(), ScanStatus::Complete);
    assert_eq!(report.candidates_evaluated(), 2);
    assert_eq!(report.findings().len(), 1);
    let finding = &report.findings()[0];
    assert_eq!(finding.detector_id(), DniDetector::ID);
    assert_eq!(finding.span().as_range(), 6..15);
    assert_eq!(finding.span().slice(input), Some("12345678Z"));
    Ok(())
}
