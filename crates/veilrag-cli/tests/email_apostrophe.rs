#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::ffi::OsString;

use common::{Summary, TempDir, assert_bytes_unchanged, run_veilrag};
use veilrag_core::Scanner;
use veilrag_core::detectors::common::EmailDetector;
use veilrag_extract::{StructuredError, StructuredFormat, StructuredSegment, parse_structured};

fn assert_json_email_spans(
    source: &str,
    expected: &[(usize, usize)],
) -> Result<(), Box<dyn Error>> {
    let scanner = Scanner::builder().register(EmailDetector).build()?;
    let mut session = scanner.scan_session();
    let mut actual = Vec::new();
    let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
        let report = session
            .scan_segment(segment.as_str())
            .map_err(|_| StructuredError::ConsumerStopped)?;
        assert!(report.is_complete());
        for finding in report.findings() {
            let span = segment
                .map_range(finding.span().as_range())
                .ok_or(StructuredError::InvalidMapping)?;
            actual.push((span.start, span.end));
        }
        Ok(())
    };
    assert_eq!(
        parse_structured(StructuredFormat::Json, source, false, &mut consumer),
        Ok(())
    );
    assert_eq!(actual, expected, "{source:?}");
    Ok(())
}

#[test]
fn escaped_apostrophes_map_to_the_full_original_json_span() -> Result<(), Box<dyn Error>> {
    assert_json_email_spans(r#""test\u0027unit@example.org""#, &[(1, 27)])?;
    assert_json_email_spans(r#""test\u0027@example.org""#, &[(1, 23)])?;
    assert_json_email_spans(r#"{"email":"test\u0027unit@example.org"}"#, &[(10, 36)])?;
    assert_json_email_spans(r#"["test\u0027", "@example.org"]"#, &[])?;
    Ok(())
}

#[test]
fn escaped_apostrophes_count_as_one_decoded_byte() -> Result<(), Box<dyn Error>> {
    let valid = format!(r#""{}\u0027@example.org""#, "x".repeat(63));
    let invalid = format!(r#""{}\u0027@example.org""#, "x".repeat(64));
    let invalid_with_suffix = format!(r#""{}\u0027abc@example.org""#, "x".repeat(62));
    assert_json_email_spans(&valid, &[(1, 82)])?;
    assert_json_email_spans(&invalid, &[])?;
    assert_json_email_spans(&invalid_with_suffix, &[])?;
    Ok(())
}

#[test]
fn cli_reports_apostrophe_emails_without_printing_source() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("email-apostrophe")?;
    for (name, source, count, exit) in [
        (
            "contact.txt",
            "test'unit@example.org\ntest'@example.org",
            2,
            1,
        ),
        (
            "contact.json",
            r#"{"email":"test\u0027@example.org"}"#,
            1,
            1,
        ),
        ("split.json", r#"["test\u0027", "@example.org"]"#, 0, 0),
    ] {
        let path = temp.write(name, source.as_bytes())?;
        let args = ["scan", "--fail-on", "medium"]
            .map(OsString::from)
            .into_iter()
            .chain([path.as_os_str().to_os_string()]);
        let output = run_veilrag(args, None)?;
        let summary = Summary {
            discovered: 1,
            analyzed: 1,
            email: count,
            total: count,
            ..Summary::complete()
        };
        assert_eq!(output.code, Some(exit), "{name}");
        assert!(
            output.stdout == summary.render(),
            "unexpected stdout for {name}"
        );
        assert!(output.stderr.is_empty(), "unexpected stderr for {name}");
        assert_bytes_unchanged(name, &path, source.as_bytes())?;
    }
    Ok(())
}
