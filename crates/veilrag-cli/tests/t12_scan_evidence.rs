#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::ffi::OsString;
use std::path::Path;

use common::{RunOutput, Summary, TempDir, assert_bytes_unchanged, run_veilrag};

const PARENT_MARKER: &str = "SYNTH_PARENT_MARKER_T122_BIN_4E2A";
const FILENAME_MARKER: &str = "SYNTH_FILENAME_MARKER_T122_BIN_8B1C";
const CONTENT_MARKER: &str = "SYNTH_CONTENT_MARKER_T122_BIN_6F9D";
const ESCAPED_JSON_DNI: &str = r"\u0031\u0032\u0033\u0034\u0035\u0036\u0037\u0038\u005A";
const FILE_BYTE_LIMIT: usize = 10 * 1024 * 1024;

fn scan_with_flags(path: &Path, flags: &[&str]) -> Result<RunOutput, Box<dyn Error>> {
    let mut args = Vec::with_capacity(flags.len() + 2);
    args.push(OsString::from("scan"));
    args.extend(flags.iter().map(OsString::from));
    args.push(path.as_os_str().to_os_string());
    run_veilrag(args, None)
}

fn assert_no_sensitive_markers(
    case_id: &str,
    output: &RunOutput,
    path_text: &str,
    extra_markers: &[&str],
) {
    let mut markers = vec![
        PARENT_MARKER,
        FILENAME_MARKER,
        CONTENT_MARKER,
        "12345678Z",
        "00123456S",
        "00000000T",
        "alice@example.com",
        ESCAPED_JSON_DNI,
    ];
    markers.extend_from_slice(extra_markers);
    if !path_text.is_empty() {
        markers.push(path_text);
    }
    for (index, marker) in markers.iter().enumerate() {
        assert!(
            !output.stdout.contains(marker),
            "stdout disclosed marker index={index} in case={case_id}"
        );
        assert!(
            !output.stderr.contains(marker),
            "stderr disclosed marker index={index} in case={case_id}"
        );
    }
}

#[test]
fn t12_2_binary_parity_escaped_repeated_and_threshold_boundaries() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t122-escaped-repeated")?;
    let dir_rel = format!("{PARENT_MARKER}/{FILENAME_MARKER}");
    let dir = temp.create_dir(&dir_rel)?;

    let json_bytes = format!(
        "{{\"note\":\"{CONTENT_MARKER} Caf\\u00E9 {ESCAPED_JSON_DNI}\",\"repeat\":[\"12345678Z\",\"12345678Z\"],\"mail\":\"alice@example.com\"}}"
    )
    .into_bytes();
    let csv_bytes =
        format!("col1,col2\r\n\"{CONTENT_MARKER} \"\"00123456S\"\"\r\n00000000T\",ok\r\n")
            .into_bytes();
    let env_bytes =
        format!("FIRST=\"{CONTENT_MARKER}\\n12345678Z\"\nSECOND='00123456S'\n").into_bytes();

    let json_path = temp.write(&format!("{dir_rel}/01_escaped.json"), &json_bytes)?;
    let csv_path = temp.write(&format!("{dir_rel}/02_quoted.csv"), &csv_bytes)?;
    let env_path = temp.write(&format!("{dir_rel}/03_vars.env"), &env_bytes)?;

    let expected_stdout = Summary {
        discovered: 3,
        analyzed: 3,
        dni: 7,
        email: 1,
        total: 8,
        ..Summary::complete()
    }
    .render();
    let dir_text = dir.to_string_lossy().into_owned();

    let cases: [(&str, &[&str], i32); 6] = [
        ("default", &[], 0),
        ("fail_on_low", &["--fail-on", "low"], 1),
        ("fail_on_medium", &["--fail-on", "medium"], 1),
        ("fail_on_high", &["--fail-on", "high"], 1),
        ("fail_on_critical", &["--fail-on", "critical"], 0),
        (
            "allow_incomplete_fail_on_high",
            &["--allow-incomplete", "--fail-on", "high"],
            1,
        ),
    ];

    for (case_id, flags, expected_code) in cases {
        let output = scan_with_flags(&dir, flags)?;
        assert_eq!(output.code, Some(expected_code), "case={case_id}");
        assert_eq!(output.stdout, expected_stdout, "case={case_id}");
        assert!(output.stderr.is_empty(), "case={case_id}");
        assert_no_sensitive_markers(case_id, &output, &dir_text, &[]);
    }

    assert_bytes_unchanged("t122_json", &json_path, &json_bytes)?;
    assert_bytes_unchanged("t122_csv", &csv_path, &csv_bytes)?;
    assert_bytes_unchanged("t122_env", &env_path, &env_bytes)?;
    Ok(())
}

#[test]
fn t12_2_binary_parity_malformed_tails_budget_exhaustion_and_allow_incomplete()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t122-malformed-budget")?;
    let dir_rel = format!("{PARENT_MARKER}/{FILENAME_MARKER}");
    let dir = temp.create_dir(&dir_rel)?;

    // 1. Malformed JSON retaining an escaped DNI before syntax failure.
    let malformed_json =
        format!("{{\"ok\":\"{ESCAPED_JSON_DNI}\",\"marker\":\"{CONTENT_MARKER}\",\"broken\":")
            .into_bytes();
    let p_json = temp.write(&format!("{dir_rel}/01_malformed.json"), &malformed_json)?;

    // 2. Document exceeding default 10,000 findings budget (10,001 repeated DNIs -> 10,000 retained).
    let over_budget = format!("{CONTENT_MARKER}\n{}", "12345678Z ".repeat(10_001)).into_bytes();
    let p_budget = temp.write(&format!("{dir_rel}/02_over_budget.txt"), &over_budget)?;

    // 3. Clean sibling file with medium-severity email.
    let clean_sibling = format!("{CONTENT_MARKER} alice@example.com\n").into_bytes();
    let p_clean = temp.write(&format!("{dir_rel}/03_clean.txt"), &clean_sibling)?;

    let expected_stdout = Summary {
        discovered: 3,
        analyzed: 1,
        review: 2,
        dni: 10_001,
        email: 1,
        total: 10_002,
        ..Summary::incomplete()
    }
    .render();
    let expected_stderr = concat!(
        "Warning: incomplete scan - structured syntax error.\n",
        "Warning: incomplete scan - result budget exhausted.\n",
    );
    let dir_text = dir.to_string_lossy().into_owned();

    let cases: [(&str, &[&str], i32); 6] = [
        ("default", &[], 3),
        ("fail_on_high", &["--fail-on", "high"], 3),
        ("fail_on_critical", &["--fail-on", "critical"], 3),
        ("allow_incomplete", &["--allow-incomplete"], 0),
        (
            "allow_incomplete_fail_on_high",
            &["--allow-incomplete", "--fail-on", "high"],
            1,
        ),
        (
            "allow_incomplete_fail_on_critical",
            &["--allow-incomplete", "--fail-on", "critical"],
            0,
        ),
    ];

    for (case_id, flags, expected_code) in cases {
        let output = scan_with_flags(&dir, flags)?;
        assert_eq!(output.code, Some(expected_code), "case={case_id}");
        assert_eq!(output.stdout, expected_stdout, "case={case_id}");
        assert_eq!(output.stderr, expected_stderr, "case={case_id}");
        assert_no_sensitive_markers(case_id, &output, &dir_text, &[]);
    }

    assert_bytes_unchanged("t122_malformed_json", &p_json, &malformed_json)?;
    assert_bytes_unchanged("t122_over_budget", &p_budget, &over_budget)?;
    assert_bytes_unchanged("t122_clean", &p_clean, &clean_sibling)?;
    Ok(())
}

#[test]
fn t12_2_binary_parity_truncated_structured_prefix_retains_prefix_finding()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t122-truncated-json-prefix")?;
    let rel = format!("{PARENT_MARKER}/{FILENAME_MARKER}/prefix.json");

    let mut bytes = Vec::with_capacity(FILE_BYTE_LIMIT + 1);
    bytes.extend_from_slice(br#"{"id":"12345678Z","pad":""#);
    bytes.resize(FILE_BYTE_LIMIT - 2, b'a');
    bytes.extend_from_slice(b"\"}\n");
    assert_eq!(bytes.len(), FILE_BYTE_LIMIT + 1);

    let path = temp.write(&rel, &bytes)?;
    let path_text = path.to_string_lossy().into_owned();
    let expected_stdout = Summary {
        discovered: 1,
        analyzed: 0,
        review: 1,
        truncated: 1,
        dni: 1,
        total: 1,
        ..Summary::incomplete()
    }
    .render();
    let expected_stderr = "Warning: incomplete scan - truncated file.\n";

    let default_run = scan_with_flags(&path, &[])?;
    assert_eq!(default_run.code, Some(3));
    assert_eq!(default_run.stdout, expected_stdout);
    assert_eq!(default_run.stderr, expected_stderr);
    assert_no_sensitive_markers("truncated_prefix_default", &default_run, &path_text, &[]);

    let allowed_hit = scan_with_flags(&path, &["--allow-incomplete", "--fail-on", "high"])?;
    assert_eq!(allowed_hit.code, Some(1));
    assert_eq!(allowed_hit.stdout, expected_stdout);
    assert_eq!(allowed_hit.stderr, expected_stderr);
    assert_no_sensitive_markers(
        "truncated_prefix_allowed_hit",
        &allowed_hit,
        &path_text,
        &[],
    );

    let allowed_miss = scan_with_flags(&path, &["--allow-incomplete", "--fail-on", "critical"])?;
    assert_eq!(allowed_miss.code, Some(0));
    assert_eq!(allowed_miss.stdout, expected_stdout);
    assert_eq!(allowed_miss.stderr, expected_stderr);
    assert_no_sensitive_markers(
        "truncated_prefix_allowed_miss",
        &allowed_miss,
        &path_text,
        &[],
    );

    assert_bytes_unchanged("t122_truncated_prefix", &path, &bytes)?;
    Ok(())
}
