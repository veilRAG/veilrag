#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::ffi::OsString;
use std::path::Path;

use common::{RunOutput, TempDir, assert_bytes_unchanged, run_veilrag};

const CONTENT_MARKER: &str = "SYNTH_DETECTOR_ENHANCEMENTS_CONTENT_MARKER_ISSUE39_41_A";
const FILENAME_MARKER: &str = "SYNTH_DETECTOR_ENHANCEMENTS_FILENAME_MARKER_ISSUE39_41_B";
const PARENT_MARKER: &str = "SYNTH_DETECTOR_ENHANCEMENTS_PARENT_MARKER_ISSUE39_41_C";

fn run_scan(path: &Path, threshold: Option<&str>) -> Result<RunOutput, Box<dyn Error>> {
    let mut args = vec![OsString::from("scan")];
    if let Some(level) = threshold {
        args.push(OsString::from("--fail-on"));
        args.push(OsString::from(level));
    }
    args.push(path.as_os_str().to_os_string());
    run_veilrag(args, None)
}

fn render_complete_summary(email: usize, phone: usize, cif: usize) -> String {
    let total = email + phone + cif;
    let mut rendered = format!(
        concat!(
            "Files discovered: 1\n",
            "Files analyzed: 1\n",
            "Files requiring review: 0\n",
            "Files unreadable: 0\n",
            "Files unsupported: 0\n",
            "Files truncated: 0\n",
            "DNI: 0\n",
            "Email: {email}\n",
            "Spanish phone: {phone}\n",
            "IBAN: 0\n",
            "NIE: 0\n",
            "Payment card: 0\n",
        ),
        email = email,
        phone = phone,
    );
    if cif != 0 {
        rendered.push_str(&format!("CIF: {cif}\n"));
    }
    rendered.push_str(&format!("Total findings: {total}\nStatus: COMPLETE\n"));
    rendered
}

fn assert_no_disclosures(
    case_id: &str,
    output: &RunOutput,
    path_text: &str,
    sensitive_markers: &[&str],
) {
    for (channel, rendered) in [
        ("stdout", output.stdout.as_str()),
        ("stderr", output.stderr.as_str()),
    ] {
        for (label, marker) in [
            ("content", CONTENT_MARKER),
            ("filename", FILENAME_MARKER),
            ("parent", PARENT_MARKER),
            ("path", path_text),
        ] {
            assert!(
                !rendered.contains(marker),
                "privacy leak in case={case_id} channel={channel} marker={label}"
            );
        }
        for (index, marker) in sensitive_markers.iter().enumerate() {
            assert!(
                !rendered.contains(*marker),
                "privacy leak in case={case_id} channel={channel} marker_index={index}"
            );
        }
    }
}

fn assert_scan_case(
    case_id: &str,
    body: &str,
    email: usize,
    phone: usize,
    cif: usize,
    sensitive_markers: &[&str],
) -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new(case_id)?;
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}_{case_id}.txt");
    let content = format!("marker={CONTENT_MARKER}\n{body}\n");
    let bytes = content.as_bytes();
    let path = temp.write(&relative, bytes)?;
    let path_text = path.to_string_lossy().into_owned();
    let expected_stdout = render_complete_summary(email, phone, cif);

    for (label, threshold, expected_code) in [
        ("default", None, 0),
        ("medium", Some("medium"), 1),
        ("high", Some("high"), 0),
    ] {
        let run_id = format!("{case_id}_{label}");
        let output = run_scan(&path, threshold)?;
        assert_eq!(
            output.code,
            Some(expected_code),
            "unexpected exit code in case={run_id}"
        );
        assert_eq!(
            output.stdout, expected_stdout,
            "unexpected stdout in case={run_id}"
        );
        assert!(
            output.stderr.is_empty(),
            "unexpected stderr in case={run_id}"
        );
        assert_no_disclosures(&run_id, &output, &path_text, sensitive_markers);
        assert_bytes_unchanged(&run_id, &path, bytes)?;
    }
    Ok(())
}

#[test]
fn issue_39_cli_phone_scan_thresholds_privacy_and_bytes() -> Result<(), Box<dyn Error>> {
    assert_scan_case(
        "issue_39_phone",
        "tel:34612345678\n(91) 234 56 78",
        0,
        2,
        0,
        &["tel:34612345678", "34612345678", "(91) 234 56 78"],
    )
}

#[test]
fn issue_40_cli_es_vat_prefix_scan_thresholds_privacy_and_bytes() -> Result<(), Box<dyn Error>> {
    assert_scan_case(
        "issue_40_es_vat_prefix",
        "ESA12345674",
        0,
        0,
        1,
        &["ESA12345674"],
    )
}

#[test]
fn issue_41_cli_unicode_email_scan_thresholds_privacy_and_bytes() -> Result<(), Box<dyn Error>> {
    assert_scan_case(
        "issue_41_unicode_email",
        "josé@example.org.\ninfo@españa.example",
        2,
        0,
        0,
        &[
            "josé@example.org.",
            "josé@example.org",
            "info@españa.example",
        ],
    )
}
