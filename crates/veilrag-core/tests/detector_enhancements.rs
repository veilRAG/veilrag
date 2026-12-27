//! Shared acceptance coverage for issues #39 (Spanish phone forms), #40
//! (attached `ES` VAT prefixes), and #41 (Unicode email letters).
//!
//! Expected spans are derived independently from the binding contract using
//! raw UTF-8 byte offsets; detector implementations are never used to derive
//! labels.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::error::Error;

use veilrag_core::detectors::common::{
    EmailDetector, IbanDetector, PaymentCardDetector, find_email_candidates,
};
use veilrag_core::detectors::spain::{
    CifDetector, DniDetector, NieDetector, NifDetector, NussDetector, SpainPhoneDetector,
    find_spain_phone_candidates,
};
use veilrag_core::{ScanStatus, Scanner, Severity, Span};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExpectedFinding<'a> {
    detector: &'a str,
    start: usize,
    end: usize,
    severity: Severity,
    slice: &'a str,
}

const fn expected<'a>(
    detector: &'a str,
    start: usize,
    end: usize,
    severity: Severity,
    slice: &'a str,
) -> ExpectedFinding<'a> {
    ExpectedFinding {
        detector,
        start,
        end,
        severity,
        slice,
    }
}

fn full_scanner() -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder()
        .register(DniDetector)
        .register(NieDetector)
        .register(CifDetector)
        .register(NifDetector)
        .register(NussDetector)
        .register(SpainPhoneDetector)
        .register(EmailDetector)
        .register(IbanDetector)
        .register(PaymentCardDetector)
        .build()?)
}

fn assert_findings(
    scanner: &Scanner,
    input: &str,
    expected_findings: &[ExpectedFinding<'_>],
) -> Result<(), Box<dyn Error>> {
    let report = scanner.scan(input)?;
    assert_eq!(report.status(), ScanStatus::Complete, "input={input:?}");

    let actual: Vec<(&str, usize, usize, Severity)> = report
        .findings()
        .iter()
        .map(|finding| {
            (
                finding.detector_id().as_str(),
                finding.span().start(),
                finding.span().end(),
                finding.severity(),
            )
        })
        .collect();
    let expected_rows: Vec<(&str, usize, usize, Severity)> = expected_findings
        .iter()
        .map(|finding| {
            (
                finding.detector,
                finding.start,
                finding.end,
                finding.severity,
            )
        })
        .collect();
    assert_eq!(actual, expected_rows, "input={input:?}");

    for finding in expected_findings {
        let span = Span::new(input, finding.start, finding.end)?;
        assert_eq!(span.slice(input), Some(finding.slice), "input={input:?}");
    }
    Ok(())
}

fn assert_single_finding(
    scanner: &Scanner,
    input: &str,
    finding: ExpectedFinding<'_>,
) -> Result<(), Box<dyn Error>> {
    assert_findings(scanner, input, &[finding])
}

fn assert_no_findings(scanner: &Scanner, input: &str) -> Result<(), Box<dyn Error>> {
    assert_findings(scanner, input, &[])
}

#[test]
fn issue_39_es_phone_accepts_bare_prefix_uri_and_area_code_forms() -> Result<(), Box<dyn Error>> {
    let scanner = Scanner::builder().register(SpainPhoneDetector).build()?;
    let cases = [
        expected("es_phone", 0, 11, Severity::Medium, "34612345678"),
        expected("es_phone", 0, 14, Severity::Medium, "34 612 345 678"),
        expected("es_phone", 0, 14, Severity::Medium, "34-612-345-678"),
        expected("es_phone", 4, 15, Severity::Medium, "34612345678"),
        expected("es_phone", 14, 25, Severity::Medium, "34612345678"),
        expected("es_phone", 0, 14, Severity::Medium, "(91) 234 56 78"),
        expected("es_phone", 0, 13, Severity::Medium, "(912) 345 678"),
        expected("es_phone", 0, 14, Severity::Medium, "(81) 234 56 78"),
        expected("es_phone", 0, 13, Severity::Medium, "(812) 345 678"),
    ];
    let inputs = [
        "34612345678",
        "34 612 345 678",
        "34-612-345-678",
        "tel:34612345678",
        "https://wa.me/34612345678",
        "(91) 234 56 78",
        "(912) 345 678",
        "(81) 234 56 78",
        "(812) 345 678",
    ];

    for (input, finding) in inputs.into_iter().zip(cases) {
        assert_single_finding(&scanner, input, finding)?;
        let iterator_spans: Vec<(usize, usize)> = find_spain_phone_candidates(input)
            .map(|span| (span.start(), span.end()))
            .collect();
        assert_eq!(
            iterator_spans.as_slice(),
            &[(finding.start, finding.end)],
            "input={input:?}"
        );
    }
    Ok(())
}

#[test]
fn issue_39_es_phone_preserves_nonzero_offsets_in_context() -> Result<(), Box<dyn Error>> {
    let scanner = Scanner::builder().register(SpainPhoneDetector).build()?;
    let input = "Llamar: tel:34612345678; WhatsApp https://wa.me/34612345678; fijo (91) 234 56 78.";
    assert_findings(
        &scanner,
        input,
        &[
            expected("es_phone", 12, 23, Severity::Medium, "34612345678"),
            expected("es_phone", 48, 59, Severity::Medium, "34612345678"),
            expected("es_phone", 66, 80, Severity::Medium, "(91) 234 56 78"),
        ],
    )
}

#[test]
fn issue_39_es_phone_rejects_invalid_prefix_separators_and_lengths() -> Result<(), Box<dyn Error>> {
    let scanner = Scanner::builder().register(SpainPhoneDetector).build()?;
    for input in [
        "34\u{00A0}612 345 678",
        "3461234567",
        "346123456789",
        "6123456789",
        "612345678901",
        "34 612 345 678 9",
        "(612) 345 678",
        "(0) 912 345 678",
        "+34 (0) 912 345 678",
        "+33 (91) 234 56 78",
        "0033 (912) 345 678",
        "(91).234.56.78",
        "(91) 234 56 78 90",
    ] {
        assert_no_findings(&scanner, input)?;
        let iterator_spans: Vec<Span> = find_spain_phone_candidates(input).collect();
        assert!(
            iterator_spans.is_empty(),
            "unexpected candidate spans={iterator_spans:?} input={input:?}"
        );
    }
    Ok(())
}

#[test]
fn issue_40_attached_es_vat_prefix_reports_full_span_for_each_identifier_family()
-> Result<(), Box<dyn Error>> {
    let scanner = full_scanner()?;
    let cases = [
        expected("cif", 0, 11, Severity::Medium, "ESA12345674"),
        expected("dni", 0, 11, Severity::High, "es12345678Z"),
        expected("nie", 0, 11, Severity::High, "EsX1234567L"),
        expected("nif", 0, 11, Severity::High, "eSK1234567L"),
        expected("cif", 0, 13, Severity::Medium, "ESA-1234567-4"),
        expected("dni", 0, 12, Severity::High, "ES12345678-Z"),
        expected("nie", 0, 13, Severity::High, "ESX-1234567-L"),
        expected("nif", 0, 13, Severity::High, "ESK-1234567-L"),
    ];
    let inputs = [
        "ESA12345674",
        "es12345678Z",
        "EsX1234567L",
        "eSK1234567L",
        "ESA-1234567-4",
        "ES12345678-Z",
        "ESX-1234567-L",
        "ESK-1234567-L",
    ];

    for (input, finding) in inputs.into_iter().zip(cases) {
        assert_single_finding(&scanner, input, finding)?;
    }
    Ok(())
}

#[test]
fn issue_40_separated_es_vat_prefix_reports_only_inner_identifier() -> Result<(), Box<dyn Error>> {
    let scanner = full_scanner()?;
    assert_single_finding(
        &scanner,
        "ES 12345678Z",
        expected("dni", 3, 12, Severity::High, "12345678Z"),
    )?;
    assert_single_finding(
        &scanner,
        "ES-12345678Z",
        expected("dni", 3, 12, Severity::High, "12345678Z"),
    )
}

#[test]
fn issue_40_rejects_embedded_bad_checksum_and_attached_suffix_es_forms()
-> Result<(), Box<dyn Error>> {
    let scanner = full_scanner()?;
    for input in [
        "XESA12345674",
        "ESESA12345674",
        "FRA12345674",
        "ESA12345675",
        "es12345678A",
        "EsX1234567A",
        "eSK1234567A",
        "ESA12345674X",
        "es12345678Z0",
        "EsX1234567LX",
        "eSK1234567L0",
    ] {
        assert_no_findings(&scanner, input)?;
    }
    Ok(())
}

#[test]
fn issue_40_compact_spanish_iban_reports_only_one_iban_finding() -> Result<(), Box<dyn Error>> {
    let scanner = full_scanner()?;
    let input = "ES9121000418450200051332";
    assert_single_finding(
        &scanner,
        input,
        expected("iban", 0, 24, Severity::Critical, input),
    )
}

#[test]
fn issue_41_email_accepts_unicode_letters_and_excludes_trailing_punctuation()
-> Result<(), Box<dyn Error>> {
    let scanner = Scanner::builder().register(EmailDetector).build()?;
    let cases = [
        expected("email", 0, 17, Severity::Medium, "josé@example.org"),
        expected("email", 0, 22, Severity::Medium, "ana.muñoz@example.org"),
        expected("email", 0, 20, Severity::Medium, "info@españa.example"),
        expected("email", 0, 22, Severity::Medium, "café'test@example.org"),
        expected("email", 0, 22, Severity::Medium, "niña@año.example.org"),
        expected("email", 0, 17, Severity::Medium, "ñ@é.example.org"),
        expected(
            "email",
            0,
            41,
            Severity::Medium,
            "δοκιμή@παράδειγμα.example",
        ),
        expected("email", 0, 21, Severity::Medium, "用户@例子.example"),
        expected("email", 0, 17, Severity::Medium, "josé@example.org"),
        expected("email", 1, 18, Severity::Medium, "josé@example.org"),
    ];
    let inputs = [
        "josé@example.org",
        "ana.muñoz@example.org",
        "info@españa.example",
        "café'test@example.org",
        "niña@año.example.org",
        "ñ@é.example.org",
        "δοκιμή@παράδειγμα.example",
        "用户@例子.example",
        "josé@example.org.",
        "(josé@example.org),",
    ];

    for (input, finding) in inputs.into_iter().zip(cases) {
        assert_single_finding(&scanner, input, finding)?;
        let candidate_spans: Vec<(usize, usize)> = find_email_candidates(input)
            .map(|span| (span.start(), span.end()))
            .collect();
        assert_eq!(
            candidate_spans.as_slice(),
            &[(finding.start, finding.end)],
            "input={input:?}"
        );
    }
    Ok(())
}

#[test]
fn issue_41_email_rejects_non_ascii_tld_marks_ordinals_and_digits() -> Result<(), Box<dyn Error>> {
    let scanner = Scanner::builder().register(EmailDetector).build()?;
    for input in [
        "alice@example.comé",
        "alice@example.é",
        "mªjose@example.org",
        "ali\u{0301}ce@example.com",
        "usuario١٢٣@example.org",
        "cliente@dominio١.example.org",
        "cliente@example.١٢٣",
        "user１２３@example.org",
        "user@example.１２３",
    ] {
        assert_no_findings(&scanner, input)?;
        let candidate_spans: Vec<Span> = find_email_candidates(input).collect();
        assert!(
            candidate_spans.is_empty(),
            "unexpected candidate spans={candidate_spans:?} input={input:?}"
        );
    }
    Ok(())
}
