#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::ffi::OsString;
use std::path::Path;

use common::{RunOutput, Summary, TempDir, assert_bytes_unchanged, run_veilrag};

const CONTENT_MARKER: &str = "SYNTH_EMAIL_COMBINING_CONTENT_MARKER_ISSUE19_A";
const FILENAME_MARKER: &str = "SYNTH_EMAIL_COMBINING_FILENAME_MARKER_ISSUE19_B";
const PARENT_MARKER: &str = "SYNTH_EMAIL_COMBINING_PARENT_MARKER_ISSUE19_C";
const VALID_ADDRESS: &str = "alice@example.com";

fn run_scan(path: &Path, flags: &[&str]) -> Result<RunOutput, Box<dyn Error>> {
    let mut args = vec![OsString::from("scan")];
    args.extend(flags.iter().map(|flag| OsString::from(*flag)));
    args.push(path.as_os_str().to_os_string());
    run_veilrag(args, None)
}

fn assert_summary(case_id: &str, output: &RunOutput, expected_code: i32, expected_stdout: &str) {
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
}

fn assert_private(case_id: &str, output: &RunOutput, path_text: &str, markers: &[&str]) {
    let mut all_markers = vec![CONTENT_MARKER, FILENAME_MARKER, PARENT_MARKER];
    all_markers.extend_from_slice(markers);
    for (channel, rendered) in [
        ("stdout", output.stdout.as_str()),
        ("stderr", output.stderr.as_str()),
    ] {
        for (index, marker) in all_markers.iter().enumerate() {
            assert!(
                !rendered.contains(marker),
                "privacy leak in case={case_id} channel={channel} marker_index={index}"
            );
        }
        assert!(
            !rendered.contains(path_text),
            "privacy leak in case={case_id} channel={channel} marker=path"
        );
    }
}

fn expected_summary(email: usize) -> String {
    Summary {
        discovered: 1,
        analyzed: 1,
        email,
        total: email,
        ..Summary::complete()
    }
    .render()
}

#[test]
fn combining_marks_inside_addresses_report_zero_email_findings() -> Result<(), Box<dyn Error>> {
    let marks = [
        ("u0301", '\u{0301}'),
        ("u200b", '\u{200B}'),
        ("u3099", '\u{3099}'),
        ("u0e48", '\u{0E48}'),
        ("u1d167", '\u{1D167}'),
    ];
    let temp = TempDir::new("email-combining-marks")?;
    let expected = expected_summary(0);
    assert!(expected.contains("Email: 0\n"));
    assert!(expected.contains("Status: COMPLETE\n"));

    for (mark_name, mark) in marks {
        for (position, input) in [
            ("local", format!("te{mark}st@example.org")),
            ("domain", format!("test@example.or{mark}g")),
        ] {
            let case_id = format!("{mark_name}_{position}");
            let content = format!("marker={CONTENT_MARKER}\n{input}\n");
            let bytes = content.as_bytes();
            let path = temp.write(
                &format!("{PARENT_MARKER}/{FILENAME_MARKER}_{case_id}.txt"),
                bytes,
            )?;
            let path_text = path.to_string_lossy().into_owned();
            let output = run_scan(&path, &["--fail-on", "medium"])?;

            assert_summary(&case_id, &output, 0, &expected);
            assert_private(
                &case_id,
                &output,
                &path_text,
                &[input.as_str(), "example.org"],
            );
            assert_bytes_unchanged(&case_id, &path, bytes)?;
        }
    }
    Ok(())
}

#[test]
fn valid_punctuation_and_whitespace_delimiters_report_email_with_thresholds()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("email-delimiter-controls")?;
    let expected = expected_summary(1);
    assert!(expected.contains("Email: 1\n"));
    assert!(expected.contains("Status: COMPLETE\n"));

    let cases = [
        ("punctuation", format!("({VALID_ADDRESS}),")),
        ("whitespace", format!("\t{VALID_ADDRESS}\r\n")),
    ];
    for (case_name, body) in cases {
        let content = format!("marker={CONTENT_MARKER}\n{body}");
        let bytes = content.as_bytes();
        let path = temp.write(
            &format!("{PARENT_MARKER}/{FILENAME_MARKER}_{case_name}.txt"),
            bytes,
        )?;
        let path_text = path.to_string_lossy().into_owned();

        for (threshold, flags, expected_code) in [
            ("default", &[][..], 0),
            ("medium", &["--fail-on", "medium"][..], 1),
            ("high", &["--fail-on", "high"][..], 0),
        ] {
            let case_id = format!("{case_name}_{threshold}");
            let output = run_scan(&path, flags)?;
            assert_summary(&case_id, &output, expected_code, &expected);
            assert_private(
                &case_id,
                &output,
                &path_text,
                &[VALID_ADDRESS, "example.com"],
            );
            assert_bytes_unchanged(&case_id, &path, bytes)?;
        }
    }
    Ok(())
}
