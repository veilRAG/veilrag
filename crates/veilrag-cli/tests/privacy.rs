#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::ffi::OsStr;

use common::{Summary, TempDir, assert_bytes_unchanged, run_veilrag};

const CONTENT_MARKER: &str = "SYNTH_CONTENT_MARKER_T064_PRIV_7A1C";
const FILENAME_MARKER: &str = "SYNTH_FILENAME_MARKER_T064_PRIV_9B2E";
const PARENT_MARKER: &str = "SYNTH_PARENTDIR_MARKER_T064_PRIV_4D8F";
const ROOT_MARKER: &str = "SYNTH_ROOTDIR_MARKER_T064_PRIV_8F1D";
const BINARY_MARKER: &str = "SYNTH_BINARY_MARKER_T064_PRIV_5E3B";
const UNSUPPORTED_MARKER: &str = "SYNTH_UNSUPPORTED_MARKER_T064_PRIV_6C4A";
const ARG_MARKER: &str = "SYNTH_ARG_MARKER_T064_PRIV_2C6A";
const DNI_MARKER: &str = "12345678Z";

fn assert_no_markers(case_id: &str, channel: &str, rendered: &str, markers: &[&str]) {
    for (index, marker) in markers.iter().enumerate() {
        assert!(
            !rendered.contains(marker),
            "privacy leak in case={case_id} channel={channel} marker_index={index}"
        );
    }
}

fn assert_stream_eq(case_id: &str, channel: &str, actual: &str, expected: &str) {
    assert!(
        actual == expected,
        "unexpected output in case={case_id} channel={channel}"
    );
}

fn assert_empty(case_id: &str, channel: &str, actual: &str) {
    assert!(
        actual.is_empty(),
        "expected empty output in case={case_id} channel={channel}"
    );
}

fn assert_non_empty(case_id: &str, channel: &str, actual: &str) {
    assert!(
        !actual.is_empty(),
        "expected non-empty output in case={case_id} channel={channel}"
    );
}

#[test]
fn complete_scan_output_omits_content_path_and_identifier_markers() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("privacy-complete")?;
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}.txt");
    let content = format!("marker={CONTENT_MARKER}\nID 12345678Z\n");
    let path = temp.write(&relative, content.as_bytes())?;
    let path_text = path.to_string_lossy().into_owned();

    let output = run_veilrag([OsStr::new("scan"), path.as_os_str()], None)?;
    let expected = Summary {
        discovered: 1,
        analyzed: 1,
        dni: 1,
        total: 1,
        ..Summary::complete()
    }
    .render();
    assert_eq!(
        output.code,
        Some(0),
        "unexpected exit code in case=privacy_complete"
    );
    assert_stream_eq("privacy_complete", "stdout", &output.stdout, &expected);
    assert_empty("privacy_complete", "stderr", &output.stderr);

    let markers = [
        CONTENT_MARKER,
        FILENAME_MARKER,
        PARENT_MARKER,
        DNI_MARKER,
        path_text.as_str(),
    ];
    assert_no_markers("privacy_complete", "stdout", &output.stdout, &markers);
    assert_no_markers("privacy_complete", "stderr", &output.stderr, &markers);
    assert_bytes_unchanged("privacy_complete", &path, content.as_bytes())?;
    Ok(())
}

#[test]
fn incomplete_unreadable_scan_output_omits_markers_in_summary_and_warning()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("privacy-unreadable")?;
    let root = temp.create_dir(&format!("{ROOT_MARKER}/root"))?;
    let root_text = root.to_string_lossy().into_owned();
    let ok_relative = format!("{ROOT_MARKER}/root/{FILENAME_MARKER}_ok.txt");
    let ok_content = format!("marker={CONTENT_MARKER}\nID 12345678Z\n");
    let ok_path = temp.write(&ok_relative, ok_content.as_bytes())?;
    let bad_relative = format!("{ROOT_MARKER}/root/{BINARY_MARKER}_bad.txt");
    let mut bad_content = format!("marker={CONTENT_MARKER}\n").into_bytes();
    bad_content.push(0xFF);
    let bad_path = temp.write(&bad_relative, &bad_content)?;

    let output = run_veilrag([OsStr::new("scan"), root.as_os_str()], None)?;
    let expected = Summary {
        discovered: 2,
        analyzed: 1,
        review: 1,
        unreadable: 1,
        dni: 1,
        total: 1,
        ..Summary::incomplete()
    }
    .render();
    assert_eq!(
        output.code,
        Some(3),
        "unexpected exit code in case=privacy_unreadable"
    );
    assert_stream_eq("privacy_unreadable", "stdout", &output.stdout, &expected);
    assert_stream_eq(
        "privacy_unreadable",
        "stderr",
        &output.stderr,
        "Warning: incomplete scan - unreadable file.\n",
    );

    let markers = [
        CONTENT_MARKER,
        FILENAME_MARKER,
        ROOT_MARKER,
        BINARY_MARKER,
        DNI_MARKER,
        root_text.as_str(),
    ];
    assert_no_markers("privacy_unreadable", "stdout", &output.stdout, &markers);
    assert_no_markers("privacy_unreadable", "stderr", &output.stderr, &markers);
    assert_bytes_unchanged("privacy_unreadable_ok", &ok_path, ok_content.as_bytes())?;
    assert_bytes_unchanged("privacy_unreadable_bad", &bad_path, &bad_content)?;
    Ok(())
}

#[test]
fn incomplete_unsupported_scan_output_omits_markers_in_warning() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("privacy-unsupported")?;
    let root = temp.create_dir(&format!("{ROOT_MARKER}/unsupported"))?;
    let root_text = root.to_string_lossy().into_owned();
    let relative = format!("{ROOT_MARKER}/unsupported/{UNSUPPORTED_MARKER}.bin");
    let content = format!("marker={CONTENT_MARKER}\nID 12345678Z\n");
    let path = temp.write(&relative, content.as_bytes())?;

    let output = run_veilrag([OsStr::new("scan"), root.as_os_str()], None)?;
    let expected = Summary {
        discovered: 1,
        analyzed: 0,
        review: 1,
        unsupported: 1,
        ..Summary::incomplete()
    }
    .render();
    assert_eq!(
        output.code,
        Some(3),
        "unexpected exit code in case=privacy_unsupported"
    );
    assert_stream_eq("privacy_unsupported", "stdout", &output.stdout, &expected);
    assert_stream_eq(
        "privacy_unsupported",
        "stderr",
        &output.stderr,
        "Warning: incomplete scan - unsupported file.\n",
    );

    let markers = [
        CONTENT_MARKER,
        UNSUPPORTED_MARKER,
        ROOT_MARKER,
        DNI_MARKER,
        root_text.as_str(),
    ];
    assert_no_markers("privacy_unsupported", "stdout", &output.stdout, &markers);
    assert_no_markers("privacy_unsupported", "stderr", &output.stderr, &markers);
    assert_bytes_unchanged("privacy_unsupported", &path, content.as_bytes())?;
    Ok(())
}

#[test]
fn complete_markdown_scan_output_omits_content_path_and_identifier_markers()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("privacy-markdown")?;
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}.md");
    let content = format!(
        "# {CONTENT_MARKER} ID 12345678Z\r\n\r\nPárrafo alice@example.com\r\n\r\n```text\r\nFence {CONTENT_MARKER}\r\n```\r\n"
    );
    let path = temp.write(&relative, content.as_bytes())?;
    let path_text = path.to_string_lossy().into_owned();

    let output = run_veilrag([OsStr::new("scan"), path.as_os_str()], None)?;
    let expected = Summary {
        discovered: 1,
        analyzed: 1,
        dni: 1,
        email: 1,
        total: 2,
        ..Summary::complete()
    }
    .render();
    assert_eq!(
        output.code,
        Some(0),
        "unexpected exit code in case=privacy_markdown"
    );
    assert_stream_eq("privacy_markdown", "stdout", &output.stdout, &expected);
    assert_empty("privacy_markdown", "stderr", &output.stderr);

    let markers = [
        CONTENT_MARKER,
        FILENAME_MARKER,
        PARENT_MARKER,
        DNI_MARKER,
        "alice@example.com",
        path_text.as_str(),
    ];
    assert_no_markers("privacy_markdown", "stdout", &output.stdout, &markers);
    assert_no_markers("privacy_markdown", "stderr", &output.stderr, &markers);
    assert_bytes_unchanged("privacy_markdown", &path, content.as_bytes())?;
    Ok(())
}

#[test]
fn syntax_and_invalid_root_failures_omit_argument_and_path_markers() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("privacy-failures")?;
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}.txt");
    let content = format!("marker={CONTENT_MARKER}\nID 12345678Z\n");
    let path = temp.write(&relative, content.as_bytes())?;
    let path_text = path.to_string_lossy().into_owned();
    let arg_flag = format!("--{ARG_MARKER}");

    let excess = run_veilrag(
        [
            OsStr::new("scan"),
            path.as_os_str(),
            OsStr::new(arg_flag.as_str()),
        ],
        None,
    )?;
    assert_eq!(
        excess.code,
        Some(2),
        "unexpected exit code in case=privacy_excess"
    );
    assert_empty("privacy_excess", "stdout", &excess.stdout);
    assert_non_empty("privacy_excess", "stderr", &excess.stderr);
    let markers = [
        CONTENT_MARKER,
        FILENAME_MARKER,
        PARENT_MARKER,
        ARG_MARKER,
        DNI_MARKER,
        path_text.as_str(),
    ];
    assert_no_markers("privacy_excess", "stdout", &excess.stdout, &markers);
    assert_no_markers("privacy_excess", "stderr", &excess.stderr, &markers);

    let unknown = run_veilrag(
        [
            OsStr::new("scan"),
            OsStr::new(arg_flag.as_str()),
            path.as_os_str(),
        ],
        None,
    )?;
    assert_eq!(
        unknown.code,
        Some(2),
        "unexpected exit code in case=privacy_unknown"
    );
    assert_empty("privacy_unknown", "stdout", &unknown.stdout);
    assert_non_empty("privacy_unknown", "stderr", &unknown.stderr);
    assert_no_markers("privacy_unknown", "stdout", &unknown.stdout, &markers);
    assert_no_markers("privacy_unknown", "stderr", &unknown.stderr, &markers);

    let missing = temp.join(&format!(
        "{PARENT_MARKER}/{ARG_MARKER}_{FILENAME_MARKER}_missing.txt"
    ));
    let missing_text = missing.to_string_lossy().into_owned();
    let invalid_root = run_veilrag([OsStr::new("scan"), missing.as_os_str()], None)?;
    assert_eq!(
        invalid_root.code,
        Some(2),
        "unexpected exit code in case=privacy_invalid_root"
    );
    assert_empty("privacy_invalid_root", "stdout", &invalid_root.stdout);
    assert_stream_eq(
        "privacy_invalid_root",
        "stderr",
        &invalid_root.stderr,
        "Error: invalid scan root.\n",
    );
    let root_markers = [
        CONTENT_MARKER,
        FILENAME_MARKER,
        PARENT_MARKER,
        ARG_MARKER,
        missing_text.as_str(),
    ];
    assert_no_markers(
        "privacy_invalid_root",
        "stdout",
        &invalid_root.stdout,
        &root_markers,
    );
    assert_no_markers(
        "privacy_invalid_root",
        "stderr",
        &invalid_root.stderr,
        &root_markers,
    );

    assert_bytes_unchanged("privacy_failures", &path, content.as_bytes())?;
    Ok(())
}
