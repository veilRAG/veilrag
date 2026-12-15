use std::error::Error;

#[allow(dead_code)]
mod common;

use common::load_corpus;
use veilrag_core::detectors::common::{EmailDetector, IbanDetector, PaymentCardDetector};
use veilrag_core::detectors::spain::{DniDetector, NieDetector, SpainPhoneDetector};
use veilrag_core::{ScanStatus, Scanner};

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
        assert!(
            report.findings().iter().any(|finding| {
                finding.detector_id().as_str() == detector
                    && finding.span().start() == start
                    && finding.span().end() == end
            }),
            "expected {detector} [{start}, {end})"
        );
    }
    Ok(())
}

#[test]
fn six_detector_scan_keeps_utf8_offsets_and_omits_raw_values_from_debug()
-> Result<(), Box<dyn Error>> {
    let (scanner, _) = scanners()?;
    let input = "Café alice@example.com. €";
    let report = scanner.scan(input)?;
    let email = report
        .findings()
        .iter()
        .find(|finding| finding.detector_id().as_str() == "email")
        .ok_or("expected email finding")?;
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
        assert_eq!(report, reverse.scan(&input)?, "{}", fixture.id);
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
