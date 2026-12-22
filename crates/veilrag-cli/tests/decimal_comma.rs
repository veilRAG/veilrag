#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::ffi::OsString;

use common::{RunOutput, Summary, TempDir, assert_bytes_unchanged, run_veilrag};
use veilrag_core::detectors::common::{EmailDetector, IbanDetector, PaymentCardDetector};
use veilrag_core::detectors::spain::{
    CifDetector, DniDetector, NieDetector, NifDetector, NussDetector, SpainPhoneDetector,
};
use veilrag_core::{ScanStatus, Scanner, Severity, Span};
use veilrag_extract::{StructuredError, StructuredFormat, StructuredSegment, parse_structured};

#[derive(Clone, Copy)]
struct Fixture {
    id: &'static str,
    value: &'static str,
    detector: &'static str,
    severity: Severity,
}

const CARD_FIXTURE: Fixture = Fixture {
    id: "card",
    value: "4532015112830366",
    detector: "payment_card",
    severity: Severity::Critical,
};
const PHONE_FIXTURE: Fixture = Fixture {
    id: "phone",
    value: "612345678",
    detector: "es_phone",
    severity: Severity::Medium,
};
const NUSS_FIXTURE: Fixture = Fixture {
    id: "nuss",
    value: "281234567840",
    detector: "nuss",
    severity: Severity::High,
};
const FIXTURES: [Fixture; 3] = [CARD_FIXTURE, PHONE_FIXTURE, NUSS_FIXTURE];

const CONTENT_MARKER: &str = "SYNTH_DECIMAL_COMMA_CONTENT_MARKER_ISSUE16_A";
const FILENAME_MARKER: &str = "SYNTH_DECIMAL_COMMA_FILENAME_MARKER_ISSUE16_B";
const PARENT_MARKER: &str = "SYNTH_DECIMAL_COMMA_PARENT_MARKER_ISSUE16_C";
const SECOND_PHONE_VALUE: &str = "712345678";
const SPACED_PHONE: &str = "+34 612 345 678";
const COMPACT_PHONE: &str = "+34612345678";
const SECOND_SPACED_PHONE: &str = "+34 712 345 678";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct MappedFinding {
    start: usize,
    end: usize,
    detector: &'static str,
    severity: Severity,
}

struct StructuredResult {
    findings: Vec<MappedFinding>,
    parse_result: Result<(), StructuredError>,
    session_status: ScanStatus,
    segments: usize,
}

fn build_scanner() -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder()
        .register(DniDetector)
        .register(NieDetector)
        .register(SpainPhoneDetector)
        .register(EmailDetector)
        .register(IbanDetector)
        .register(PaymentCardDetector)
        .register(CifDetector)
        .register(NifDetector)
        .register(NussDetector)
        .build()?)
}

fn scan_structured_source(
    scanner: &Scanner,
    source: &str,
    format: StructuredFormat,
) -> StructuredResult {
    let mut session = scanner.scan_session();
    let mut findings = Vec::new();
    let mut segments = 0usize;
    let parse_result = {
        let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
            segments += 1;
            let report = session
                .scan_segment(segment.as_str())
                .map_err(|_| StructuredError::ConsumerStopped)?;
            let mut mapped = Vec::with_capacity(report.findings().len());
            for finding in report.findings() {
                let original = segment
                    .map_range(finding.span().as_range())
                    .ok_or(StructuredError::InvalidMapping)?;
                if Span::new(source, original.start, original.end).is_err() {
                    return Err(StructuredError::InvalidMapping);
                }
                mapped.push(MappedFinding {
                    start: original.start,
                    end: original.end,
                    detector: finding.detector_id().as_str(),
                    severity: finding.severity(),
                });
            }
            findings.extend(mapped);
            if report.is_complete() {
                Ok(())
            } else {
                Err(StructuredError::ConsumerStopped)
            }
        };
        parse_structured(format, source, false, &mut consumer)
    };
    StructuredResult {
        findings,
        parse_result,
        session_status: session.status(),
        segments,
    }
}

fn mapped(start: usize, end: usize, fixture: Fixture) -> MappedFinding {
    MappedFinding {
        start,
        end,
        detector: fixture.detector,
        severity: fixture.severity,
    }
}

fn assert_structured(result: &StructuredResult, case_id: &str, expected: &[MappedFinding]) {
    assert_eq!(result.parse_result, Ok(()), "parse failed in {case_id}");
    assert_eq!(
        result.session_status,
        ScanStatus::Complete,
        "session incomplete in {case_id}"
    );
    assert!(result.segments > 0, "no segments emitted in {case_id}");
    let mut actual = result.findings.clone();
    let mut expected = expected.to_vec();
    actual.sort();
    expected.sort();
    assert!(actual == expected, "mapped findings mismatch in {case_id}");
}

fn assert_structured_spans(
    result: &StructuredResult,
    source: &str,
    case_id: &str,
    expected: &[(usize, usize, Fixture, &str)],
) {
    let findings: Vec<MappedFinding> = expected
        .iter()
        .map(|&(start, end, fixture, _)| mapped(start, end, fixture))
        .collect();
    assert_structured(result, case_id, &findings);
    for &(start, end, _, value) in expected {
        assert!(
            source.get(start..end) == Some(value),
            "mapped slice mismatch in {case_id}"
        );
    }
}

fn check_structured_clean(
    scanner: &Scanner,
    source: &str,
    format: StructuredFormat,
    case_id: &str,
) {
    let result = scan_structured_source(scanner, source, format);
    assert_structured(&result, case_id, &[]);
}

fn check_structured_spans(
    scanner: &Scanner,
    source: &str,
    format: StructuredFormat,
    case_id: &str,
    expected: &[(usize, usize, Fixture, &str)],
) {
    let result = scan_structured_source(scanner, source, format);
    assert_structured_spans(&result, source, case_id, expected);
}

fn assert_structured_decimal_comma_zero(fixture: Fixture) -> Result<(), Box<dyn Error>> {
    let scanner = build_scanner()?;
    let value = fixture.value;
    let cases = [
        (
            "quoted_csv_zero_comma_value",
            StructuredFormat::Csv,
            format!("\"0,{value}\"\n"),
        ),
        (
            "quoted_csv_comma_trailing_zeros",
            StructuredFormat::Csv,
            format!("\"{value},00\"\n"),
        ),
        (
            "json_literal_zero_comma_value",
            StructuredFormat::Json,
            format!("{{\"amount\":\"0,{value}\"}}"),
        ),
        (
            "json_literal_comma_trailing_zeros",
            StructuredFormat::Json,
            format!("{{\"amount\":\"{value},00\"}}"),
        ),
        (
            "json_escaped_zero_comma_value",
            StructuredFormat::Json,
            format!("{{\"amount\":\"0\\u002c{value}\"}}"),
        ),
        (
            "json_escaped_comma_trailing_zeros",
            StructuredFormat::Json,
            format!("{{\"amount\":\"{value}\\u002c00\"}}"),
        ),
    ];
    for (suffix, format, source) in cases {
        let case_id = format!("{}_{}", fixture.id, suffix);
        check_structured_clean(&scanner, &source, format, &case_id);
    }
    Ok(())
}

#[test]
fn structured_card_decimal_comma_has_zero_findings() -> Result<(), Box<dyn Error>> {
    assert_structured_decimal_comma_zero(CARD_FIXTURE)
}

#[test]
fn structured_phone_decimal_comma_has_zero_findings() -> Result<(), Box<dyn Error>> {
    assert_structured_decimal_comma_zero(PHONE_FIXTURE)
}

#[test]
fn structured_nuss_decimal_comma_has_zero_findings() -> Result<(), Box<dyn Error>> {
    assert_structured_decimal_comma_zero(NUSS_FIXTURE)
}

#[test]
fn structured_period_controls_have_zero_findings() -> Result<(), Box<dyn Error>> {
    let scanner = build_scanner()?;
    for fixture in FIXTURES {
        let value = fixture.value;
        let cases = [
            (
                "quoted_csv_zero_period_value",
                StructuredFormat::Csv,
                format!("\"0.{value}\"\n"),
            ),
            (
                "quoted_csv_period_trailing_zeros",
                StructuredFormat::Csv,
                format!("\"{value}.00\"\n"),
            ),
            (
                "json_zero_period_value",
                StructuredFormat::Json,
                format!("{{\"amount\":\"0.{value}\"}}"),
            ),
            (
                "json_period_trailing_zeros",
                StructuredFormat::Json,
                format!("{{\"amount\":\"{value}.00\"}}"),
            ),
        ];
        for (suffix, format, source) in cases {
            let case_id = format!("{}_{}", fixture.id, suffix);
            check_structured_clean(&scanner, &source, format, &case_id);
        }
    }
    Ok(())
}

#[test]
fn structured_unquoted_csv_zero_comma_identifier_maps_second_cell() -> Result<(), Box<dyn Error>> {
    let scanner = build_scanner()?;
    for fixture in FIXTURES {
        let source = format!("0,{}\n", fixture.value);
        let result = scan_structured_source(&scanner, &source, StructuredFormat::Csv);
        let case_id = format!("unquoted_csv_zero_comma_{}", fixture.id);
        assert_eq!(
            result.segments, 2,
            "unexpected cell count in case={case_id}"
        );
        let start = 2usize;
        let end = start + fixture.value.len();
        assert_structured_spans(
            &result,
            &source,
            &case_id,
            &[(start, end, fixture, fixture.value)],
        );
    }
    Ok(())
}

#[test]
fn structured_standalone_and_comma_space_lists_map_each_identifier() -> Result<(), Box<dyn Error>> {
    let scanner = build_scanner()?;
    for fixture in FIXTURES {
        let value = fixture.value;
        let len = value.len();

        let source = format!("\"{value}\"\n");
        let case_id = format!("standalone_quoted_csv_{}", fixture.id);
        check_structured_spans(
            &scanner,
            &source,
            StructuredFormat::Csv,
            &case_id,
            &[(1, 1 + len, fixture, value)],
        );

        let prefix = "{\"value\":\"";
        let source = format!("{prefix}{value}\"}}");
        let case_id = format!("standalone_json_{}", fixture.id);
        let start = prefix.len();
        check_structured_spans(
            &scanner,
            &source,
            StructuredFormat::Json,
            &case_id,
            &[(start, start + len, fixture, value)],
        );

        let source = format!("\"{value}, {value}\"\n");
        let case_id = format!("comma_space_list_quoted_csv_{}", fixture.id);
        let second = 1 + len + 2;
        check_structured_spans(
            &scanner,
            &source,
            StructuredFormat::Csv,
            &case_id,
            &[
                (1, 1 + len, fixture, value),
                (second, second + len, fixture, value),
            ],
        );

        let prefix = "{\"list\":\"";
        let source = format!("{prefix}{value}\\u002c {value}\"}}");
        let case_id = format!("comma_space_list_json_escaped_comma_{}", fixture.id);
        let second = prefix.len() + len + 7;
        check_structured_spans(
            &scanner,
            &source,
            StructuredFormat::Json,
            &case_id,
            &[
                (prefix.len(), prefix.len() + len, fixture, value),
                (second, second + len, fixture, value),
            ],
        );
    }
    Ok(())
}

#[test]
fn structured_explicit_plus34_phone_remains_eligible() -> Result<(), Box<dyn Error>> {
    let scanner = build_scanner()?;
    for (name, form) in [("spaced", SPACED_PHONE), ("compact", COMPACT_PHONE)] {
        let source = format!("\"{form}\"\n");
        let case_id = format!("explicit_plus34_quoted_csv_{name}");
        let end = 1 + form.len();
        check_structured_spans(
            &scanner,
            &source,
            StructuredFormat::Csv,
            &case_id,
            &[(1, end, PHONE_FIXTURE, form)],
        );

        let prefix = "{\"phone\":\"";
        let source = format!("{prefix}{form}\"}}");
        let case_id = format!("explicit_plus34_json_{name}");
        let end = prefix.len() + form.len();
        check_structured_spans(
            &scanner,
            &source,
            StructuredFormat::Json,
            &case_id,
            &[(prefix.len(), end, PHONE_FIXTURE, form)],
        );
    }

    let prefix = "{\"phones\":\"";
    let source = format!("{prefix}{SPACED_PHONE}\\u002c {SECOND_SPACED_PHONE}\"}}");
    let case_id = "explicit_plus34_json_escaped_comma_list";
    let second = prefix.len() + SPACED_PHONE.len() + 7;
    check_structured_spans(
        &scanner,
        &source,
        StructuredFormat::Json,
        case_id,
        &[
            (
                prefix.len(),
                prefix.len() + SPACED_PHONE.len(),
                PHONE_FIXTURE,
                SPACED_PHONE,
            ),
            (
                second,
                second + SECOND_SPACED_PHONE.len(),
                PHONE_FIXTURE,
                SECOND_SPACED_PHONE,
            ),
        ],
    );
    Ok(())
}

fn summary(phone: usize, card: usize) -> String {
    Summary {
        discovered: 1,
        analyzed: 1,
        spanish_phone: phone,
        payment_card: card,
        total: phone + card,
        ..Summary::complete()
    }
    .render()
}

fn assert_private(case_id: &str, output: &RunOutput, path_text: &str, markers: &[&str]) {
    for (channel, rendered) in [
        ("stdout", output.stdout.as_str()),
        ("stderr", output.stderr.as_str()),
    ] {
        for (index, marker) in markers.iter().enumerate() {
            assert!(
                !rendered.contains(marker),
                "privacy leak in {case_id} channel={channel} marker_index={index}"
            );
        }
        assert!(
            !rendered.contains(path_text),
            "privacy leak in {case_id} channel={channel} marker=path"
        );
    }
}

fn exercise_cli_case(
    case_id: &str,
    extension: &str,
    content: &str,
    flags: &[&str],
    expected_code: i32,
    expected_stdout: &str,
    markers: &[&str],
) -> Result<(), Box<dyn Error>> {
    assert!(
        content.contains(CONTENT_MARKER),
        "test content missing marker in {case_id}"
    );
    let temp = TempDir::new(case_id)?;
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}_{case_id}.{extension}");
    let bytes = content.as_bytes();
    let path = temp.write(&relative, bytes)?;
    let path_text = path.to_string_lossy().into_owned();
    let mut args = vec![OsString::from("scan")];
    args.extend(flags.iter().map(OsString::from));
    args.push(path.as_os_str().to_os_string());
    let output = run_veilrag(args, None)?;
    assert_eq!(
        output.code,
        Some(expected_code),
        "exit mismatch in {case_id}"
    );
    assert!(
        output.stdout == expected_stdout,
        "stdout mismatch in {case_id}"
    );
    assert!(output.stderr.is_empty(), "stderr mismatch in {case_id}");
    let mut all_markers = vec![CONTENT_MARKER, FILENAME_MARKER, PARENT_MARKER];
    all_markers.extend_from_slice(markers);
    assert_private(case_id, &output, &path_text, &all_markers);
    assert_bytes_unchanged(case_id, &path, bytes)?;
    Ok(())
}

fn exercise_cli_zero(
    case_id: &str,
    extension: &str,
    content: &str,
    flags: &[&str],
    markers: &[&str],
) -> Result<(), Box<dyn Error>> {
    let zero = summary(0, 0);
    exercise_cli_case(case_id, extension, content, flags, 0, &zero, markers)
}

fn assert_cli_decimal_comma_zero(fixture: Fixture) -> Result<(), Box<dyn Error>> {
    let value = fixture.value;
    let severity = fixture.severity.as_str();
    let markers = [value];
    let text_prefix = format!("marker={CONTENT_MARKER}\n");
    let cases: [(&str, &str, String, Option<&str>); 4] = [
        (
            "text_zero_comma_value",
            "txt",
            format!("{text_prefix}0,{value}\n"),
            None,
        ),
        (
            "text_comma_trailing_zeros",
            "txt",
            format!("{text_prefix}{value},00\n"),
            Some(severity),
        ),
        (
            "quoted_csv_zero_comma_value",
            "csv",
            format!("\"{CONTENT_MARKER}\",\"0,{value}\"\n"),
            Some("low"),
        ),
        (
            "json_escaped_zero_comma_value",
            "json",
            format!("{{\"marker\":\"{CONTENT_MARKER}\",\"amount\":\"0\\u002c{value}\"}}"),
            Some(severity),
        ),
    ];
    for (suffix, extension, content, fail_on) in cases {
        let mut flags = Vec::new();
        if let Some(level) = fail_on {
            flags.extend(["--fail-on", level]);
        }
        let case_id = format!("cli_{}_{suffix}", fixture.id);
        exercise_cli_zero(&case_id, extension, &content, &flags, &markers)?;
    }
    Ok(())
}

#[test]
fn cli_card_decimal_comma_reports_zero_findings() -> Result<(), Box<dyn Error>> {
    assert_cli_decimal_comma_zero(CARD_FIXTURE)
}

#[test]
fn cli_phone_decimal_comma_reports_zero_findings() -> Result<(), Box<dyn Error>> {
    assert_cli_decimal_comma_zero(PHONE_FIXTURE)
}

#[test]
fn cli_nuss_decimal_comma_reports_zero_findings() -> Result<(), Box<dyn Error>> {
    assert_cli_decimal_comma_zero(NUSS_FIXTURE)
}

#[test]
fn cli_period_controls_report_zero_findings() -> Result<(), Box<dyn Error>> {
    for fixture in FIXTURES {
        let value = fixture.value;
        let content = format!("marker={CONTENT_MARKER}\n0.{value}\n");
        let case_id = format!("cli_{}_period_control", fixture.id);
        exercise_cli_zero(&case_id, "txt", &content, &["--fail-on", "low"], &[value])?;
    }
    Ok(())
}

#[test]
fn cli_unquoted_csv_zero_comma_identifier_reports_exact_count_and_threshold()
-> Result<(), Box<dyn Error>> {
    for (fixture, phone, card) in [(PHONE_FIXTURE, 1usize, 0usize), (CARD_FIXTURE, 0, 1)] {
        let content = format!("0,{},{CONTENT_MARKER}\n", fixture.value);
        let case_id = format!("cli_unquoted_csv_zero_comma_{}", fixture.id);
        let expected_stdout = summary(phone, card);
        exercise_cli_case(
            &case_id,
            "csv",
            &content,
            &["--fail-on", fixture.severity.as_str()],
            1,
            &expected_stdout,
            &[fixture.value],
        )?;
    }
    Ok(())
}

#[test]
fn cli_comma_space_lists_and_explicit_plus34_phone_report_counts_and_thresholds()
-> Result<(), Box<dyn Error>> {
    let value = PHONE_FIXTURE.value;
    let list_content = format!("marker={CONTENT_MARKER}\n{value}, {value}\n");
    let expected_two = summary(2, 0);
    let threshold_cases: [(&str, &[&str], i32); 5] = [
        ("none", &[], 0),
        ("low", &["--fail-on", "low"], 1),
        ("medium", &["--fail-on", "medium"], 1),
        ("high", &["--fail-on", "high"], 0),
        ("critical", &["--fail-on", "critical"], 0),
    ];
    for (label, flags, expected_code) in threshold_cases {
        exercise_cli_case(
            &format!("cli_comma_space_list_phone_{label}"),
            "txt",
            &list_content,
            flags,
            expected_code,
            &expected_two,
            &[value],
        )?;
    }

    let expected_one = summary(1, 0);
    for (case_id, form, fail_on, expected_code) in [
        ("cli_explicit_plus34_spaced", SPACED_PHONE, "medium", 1),
        ("cli_explicit_plus34_compact", COMPACT_PHONE, "critical", 0),
    ] {
        let content = format!("marker={CONTENT_MARKER}\n{form}\n");
        exercise_cli_case(
            case_id,
            "txt",
            &content,
            &["--fail-on", fail_on],
            expected_code,
            &expected_one,
            &[value, SPACED_PHONE, COMPACT_PHONE, SECOND_PHONE_VALUE],
        )?;
    }

    let explicit_list = format!("marker={CONTENT_MARKER}\n{SPACED_PHONE}, {SECOND_SPACED_PHONE}\n");
    exercise_cli_case(
        "cli_explicit_plus34_comma_space_list",
        "txt",
        &explicit_list,
        &["--fail-on", "medium"],
        1,
        &expected_two,
        &[
            value,
            SPACED_PHONE,
            COMPACT_PHONE,
            SECOND_SPACED_PHONE,
            SECOND_PHONE_VALUE,
        ],
    )?;
    Ok(())
}
