#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::ffi::OsString;
use std::path::Path;

use common::{RunOutput, Summary, TempDir, assert_bytes_unchanged, run_veilrag};
use veilrag_core::detectors::common::EmailDetector;
use veilrag_core::{ScanStatus, Scanner, Severity, Span};
use veilrag_extract::{StructuredError, StructuredFormat, StructuredSegment, parse_structured};

const CONTENT_MARKER_TXT: &str = "SYNTH_EMAIL_APOSTROPHE_CONTENT_MARKER_ISSUE18_TXT";
const CONTENT_MARKER_JSON: &str = "SYNTH_EMAIL_APOSTROPHE_CONTENT_MARKER_ISSUE18_JSON";
const PARENT_MARKER: &str = "SYNTH_EMAIL_APOSTROPHE_PARENT_MARKER_ISSUE18";
const FILENAME_MARKER: &str = "SYNTH_EMAIL_APOSTROPHE_FILENAME_MARKER_ISSUE18";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MappedEmail {
    start: usize,
    end: usize,
}

fn email_scanner() -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder().register(EmailDetector).build()?)
}

fn map_json_email_spans(
    scanner: &Scanner,
    source: &str,
) -> Result<Vec<MappedEmail>, Box<dyn Error>> {
    let mut session = scanner.scan_session();
    let mut findings = Vec::new();
    let mut segments = 0usize;
    let parse_result = {
        let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
            segments += 1;
            let report = session
                .scan_segment(segment.as_str())
                .map_err(|_| StructuredError::ConsumerStopped)?;
            for finding in report.findings() {
                if finding.detector_id() != EmailDetector::ID
                    || finding.severity() != Severity::Medium
                {
                    return Err(StructuredError::InvalidMapping);
                }
                let original = segment
                    .map_range(finding.span().as_range())
                    .ok_or(StructuredError::InvalidMapping)?;
                if Span::new(source, original.start, original.end).is_err() {
                    return Err(StructuredError::InvalidMapping);
                }
                findings.push(MappedEmail {
                    start: original.start,
                    end: original.end,
                });
            }
            if report.is_complete() {
                Ok(())
            } else {
                Err(StructuredError::ConsumerStopped)
            }
        };
        parse_structured(StructuredFormat::Json, source, false, &mut consumer)
    };
    assert_eq!(parse_result, Ok(()), "JSON mapping parse failed");
    assert_eq!(
        session.status(),
        ScanStatus::Complete,
        "JSON scan session incomplete"
    );
    assert!(segments > 0, "JSON mapping emitted no segments");
    Ok(findings)
}

fn assert_json_email_spans(
    source: &str,
    expected: &[(usize, usize)],
) -> Result<(), Box<dyn Error>> {
    let scanner = email_scanner()?;
    let actual = map_json_email_spans(&scanner, source)?;
    let expected: Vec<MappedEmail> = expected
        .iter()
        .map(|&(start, end)| MappedEmail { start, end })
        .collect();
    assert_eq!(
        actual, expected,
        "unexpected mapped email spans for source={source:?}"
    );
    for mapping in &actual {
        let span = Span::new(source, mapping.start, mapping.end)?;
        assert!(
            span.slice(source).is_some(),
            "mapped span does not slice source={source:?}"
        );
    }
    Ok(())
}

#[test]
fn structured_json_email_apostrophe_maps_original_source_spans() -> Result<(), Box<dyn Error>> {
    let escaped_inner = r#""test\u0027unit@example.org""#;
    assert_eq!(escaped_inner.len(), 28);
    assert_eq!(
        escaped_inner.get(1..27),
        Some(r"test\u0027unit@example.org")
    );
    assert!(
        escaped_inner
            .get(1..27)
            .is_some_and(|value| value.contains(r"\u0027"))
    );
    assert_json_email_spans(escaped_inner, &[(1, 27)])?;

    let escaped_before_at = r#""test\u0027@example.org""#;
    assert_eq!(escaped_before_at.len(), 24);
    assert_eq!(
        escaped_before_at.get(1..23),
        Some(r"test\u0027@example.org")
    );
    assert_json_email_spans(escaped_before_at, &[(1, 23)])?;

    let raw_inner = r#""test'unit@example.org""#;
    assert_eq!(raw_inner.len(), 23);
    assert_eq!(raw_inner.get(1..22), Some("test'unit@example.org"));
    assert_json_email_spans(raw_inner, &[(1, 22)])?;

    let object_field = r#"{"email":"test\u0027unit@example.org"}"#;
    assert_eq!(
        object_field.get(10..36),
        Some(r"test\u0027unit@example.org")
    );
    assert_json_email_spans(object_field, &[(10, 36)])?;
    Ok(())
}

#[test]
fn structured_json_email_length_boundary_counts_decoded_local_bytes() -> Result<(), Box<dyn Error>>
{
    let local_64 = format!("{}'", "x".repeat(63));
    assert_eq!(local_64.len(), 64);
    let raw_64 = format!(r#"{}\u0027@example.org"#, "x".repeat(63));
    let source_64 = format!("\"{raw_64}\"");
    assert_eq!(raw_64.len(), 81);
    assert_eq!(source_64.get(1..82), Some(raw_64.as_str()));
    assert_json_email_spans(&source_64, &[(1, 82)])?;

    let local_65 = format!("{}'", "x".repeat(64));
    assert_eq!(local_65.len(), 65);
    let source_65 = format!(r#""{}\u0027@example.org""#, "x".repeat(64));
    assert_json_email_spans(&source_65, &[])?;

    let overlong_suffix_local = format!("{}'abc", "z".repeat(62));
    assert_eq!(overlong_suffix_local.len(), 66);
    let overlong_suffix = format!(r#""{}\u0027abc@example.org""#, "z".repeat(62));
    assert_json_email_spans(&overlong_suffix, &[])?;
    Ok(())
}

#[test]
fn structured_json_email_fields_stay_isolated_across_apostrophe_boundaries()
-> Result<(), Box<dyn Error>> {
    for source in [
        r#"{"local":"test\u0027unit","domain":"@example.org"}"#,
        r#"{"head":"test\u0027unit@","tail":"example.org"}"#,
        r#"{"test\u0027unit":"@example.org"}"#,
        r#"["test\u0027unit@example","org"]"#,
        r#"{"parts":["test\u0027","unit@example","org"]}"#,
    ] {
        assert_json_email_spans(source, &[])?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct FlagPlacement<'a> {
    before: &'a [&'a str],
    after: &'a [&'a str],
}

const NO_FLAGS: FlagPlacement<'static> = FlagPlacement {
    before: &[],
    after: &[],
};

fn scan_with_args(path: &Path, flags: FlagPlacement<'_>) -> Result<RunOutput, Box<dyn Error>> {
    let mut args = Vec::with_capacity(1 + flags.before.len() + 1 + flags.after.len());
    args.push(OsString::from("scan"));
    args.extend(flags.before.iter().map(|flag| OsString::from(*flag)));
    args.push(path.as_os_str().to_os_string());
    args.extend(flags.after.iter().map(|flag| OsString::from(*flag)));
    run_veilrag(args, None)
}

fn assert_private_outputs(case_id: &str, output: &RunOutput, path_text: &str, markers: &[&str]) {
    for (channel, rendered) in [
        ("stdout", output.stdout.as_str()),
        ("stderr", output.stderr.as_str()),
    ] {
        for (index, marker) in markers.iter().enumerate() {
            assert!(
                !rendered.contains(marker),
                "sensitive marker disclosed in case={case_id} channel={channel} marker_index={index}"
            );
        }
        assert!(
            !rendered.contains(path_text),
            "scanned path disclosed in case={case_id} channel={channel}"
        );
    }
}

fn assert_cli_scan(
    case_id: &str,
    path: &Path,
    bytes: &[u8],
    flags: FlagPlacement<'_>,
    expected_code: i32,
    expected_email: usize,
    markers: &[&str],
) -> Result<(), Box<dyn Error>> {
    let output = scan_with_args(path, flags)?;
    let expected_stdout = Summary {
        discovered: 1,
        analyzed: 1,
        email: expected_email,
        total: expected_email,
        ..Summary::complete()
    }
    .render();

    assert_eq!(
        output.code,
        Some(expected_code),
        "unexpected exit code in case={case_id}"
    );
    assert!(
        output.stdout == expected_stdout,
        "unexpected stdout in case={case_id}"
    );
    assert!(
        output.stderr.is_empty(),
        "unexpected stderr in case={case_id}"
    );
    let path_text = path.to_string_lossy();
    assert_private_outputs(case_id, &output, path_text.as_ref(), markers);
    assert_bytes_unchanged(case_id, path, bytes)?;
    Ok(())
}

#[test]
fn cli_txt_email_apostrophe_reports_counts_thresholds_privacy_and_preserves_input()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("email-apostrophe-txt")?;
    let local_64 = format!("{}'", "y".repeat(63));
    let local_65 = format!("{}'", "y".repeat(64));
    let overlong_suffix_local = format!("{}'abc", "z".repeat(62));
    assert_eq!(local_64.len(), 64);
    assert_eq!(local_65.len(), 65);
    assert_eq!(overlong_suffix_local.len(), 66);

    let content = format!(
        concat!(
            "marker={}\n",
            "Email: test+unit@example.org\n",
            "Email: test'unit@example.org\n",
            "Email: test'@example.org\n",
            "Email: {}@example.org\n",
            "Email: {}@example.org\n",
            "Email: {}@example.org\n",
            "Email: test..unit@example.org\n",
        ),
        CONTENT_MARKER_TXT, local_64, local_65, overlong_suffix_local,
    );
    let bytes = content.as_bytes();
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}/issue18.txt");
    let path = temp.write(&relative, bytes)?;

    let local_64_address = format!("{local_64}@example.org");
    let local_65_address = format!("{local_65}@example.org");
    let overlong_address = format!("{overlong_suffix_local}@example.org");
    let markers = [
        CONTENT_MARKER_TXT,
        PARENT_MARKER,
        FILENAME_MARKER,
        "example.org",
        "test+unit@example.org",
        "test'unit@example.org",
        "test'@example.org",
        local_64_address.as_str(),
        local_65_address.as_str(),
        overlong_address.as_str(),
        "test..unit@example.org",
    ];

    assert_cli_scan(
        "txt_email_apostrophe_default",
        &path,
        bytes,
        NO_FLAGS,
        0,
        4,
        &markers,
    )?;
    assert_cli_scan(
        "txt_email_apostrophe_medium_before",
        &path,
        bytes,
        FlagPlacement {
            before: &["--fail-on", "medium"],
            after: &[],
        },
        1,
        4,
        &markers,
    )?;
    assert_cli_scan(
        "txt_email_apostrophe_medium_equals_after",
        &path,
        bytes,
        FlagPlacement {
            before: &[],
            after: &["--fail-on=MeDiUm"],
        },
        1,
        4,
        &markers,
    )?;
    assert_cli_scan(
        "txt_email_apostrophe_high_before",
        &path,
        bytes,
        FlagPlacement {
            before: &["--fail-on", "high"],
            after: &[],
        },
        0,
        4,
        &markers,
    )?;
    Ok(())
}

#[test]
fn cli_json_email_apostrophe_reports_counts_thresholds_privacy_and_preserves_input()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("email-apostrophe-json")?;
    let local_64 = format!("{}'", "y".repeat(63));
    let local_65 = format!("{}'", "y".repeat(64));
    let overlong_suffix_local = format!("{}'abc", "z".repeat(62));
    assert_eq!(local_64.len(), 64);
    assert_eq!(local_65.len(), 65);
    assert_eq!(overlong_suffix_local.len(), 66);

    let content = format!(
        concat!(
            "{{\n",
            "  \"marker\": \"{}\",\n",
            "  \"plus\": \"test+unit@example.org\",\n",
            "  \"raw_inner\": \"test'unit@example.org\",\n",
            "  \"escaped_inner\": \"test\\u0027unit@example.org\",\n",
            "  \"escaped_before_at\": \"test\\u0027@example.org\",\n",
            "  \"escaped_local_64\": \"{}\\u0027@example.org\",\n",
            "  \"escaped_local_65\": \"{}\\u0027@example.org\",\n",
            "  \"overlong_suffix\": \"{}\\u0027abc@example.org\",\n",
            "  \"split_local\": \"test\\u0027unit\",\n",
            "  \"split_at_domain\": \"@example.org\",\n",
            "  \"bad_dots\": \"test..unit@example.org\"\n",
            "}}\n",
        ),
        CONTENT_MARKER_JSON,
        "y".repeat(63),
        "y".repeat(64),
        "z".repeat(62),
    );
    let bytes = content.as_bytes();
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}/issue18.json");
    let path = temp.write(&relative, bytes)?;

    let local_64_address = format!("{local_64}@example.org");
    let local_65_address = format!("{local_65}@example.org");
    let overlong_address = format!("{overlong_suffix_local}@example.org");
    let escaped_local_64_address = format!(r#"{}\u0027@example.org"#, "y".repeat(63));
    let escaped_local_65_address = format!(r#"{}\u0027@example.org"#, "y".repeat(64));
    let escaped_overlong_address = format!(r#"{}\u0027abc@example.org"#, "z".repeat(62));
    let markers = [
        CONTENT_MARKER_JSON,
        PARENT_MARKER,
        FILENAME_MARKER,
        "example.org",
        "test+unit@example.org",
        "test'unit@example.org",
        "test'@example.org",
        r"test\u0027unit@example.org",
        r"test\u0027@example.org",
        local_64_address.as_str(),
        local_65_address.as_str(),
        overlong_address.as_str(),
        escaped_local_64_address.as_str(),
        escaped_local_65_address.as_str(),
        escaped_overlong_address.as_str(),
        "test..unit@example.org",
        r"test\u0027unit",
        "test'unit",
    ];

    assert_cli_scan(
        "json_email_apostrophe_default",
        &path,
        bytes,
        NO_FLAGS,
        0,
        5,
        &markers,
    )?;
    assert_cli_scan(
        "json_email_apostrophe_medium_before",
        &path,
        bytes,
        FlagPlacement {
            before: &["--fail-on", "medium"],
            after: &[],
        },
        1,
        5,
        &markers,
    )?;
    assert_cli_scan(
        "json_email_apostrophe_medium_equals_after",
        &path,
        bytes,
        FlagPlacement {
            before: &[],
            after: &["--fail-on=MeDiUm"],
        },
        1,
        5,
        &markers,
    )?;
    assert_cli_scan(
        "json_email_apostrophe_high_before",
        &path,
        bytes,
        FlagPlacement {
            before: &["--fail-on", "high"],
            after: &[],
        },
        0,
        5,
        &markers,
    )?;
    Ok(())
}
