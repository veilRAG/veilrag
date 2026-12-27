#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashMap;
use std::error::Error;
use std::ffi::OsString;
use std::path::Path;

use common::{RunOutput, TempDir, assert_bytes_unchanged, run_veilrag, workspace_fixture};

const PARENT_MARKER: &str = "SYNTH_PARENT_MARKER_T08_ACCEPTANCE_7A1C";
const FILENAME_MARKER: &str = "SYNTH_FILENAME_MARKER_T08_ACCEPTANCE_9B2E";
const ESCAPED_JSON_SOURCE: &str = r"\u0031\u0032\u0033\u0034\u0035\u0036\u0037\u0038\u005A";
const EXPORT_RAW_MARKER: &str = "SYNTH_RAW_PRIVACY_MARKER_ISSUE13_EXPORT";
const COMMITTED_CSV_DNI: &str = "12345678Z";
const PROVISIONAL_CSV_DNI: &str = "00123456S";
const SIBLING_CSV_DNI: &str = "00000000T";
const RAW_CSV_BARE_CR_MARKER: &str = "SYNTH_RAW_PRIVACY_MARKER_T08_CSV_BARE_CR_ISSUE21";
const CSV_SYNTAX_WARNING: &str = "Warning: incomplete scan - structured syntax error.\n";
const CSV_TRUNCATED_WARNING: &str = "Warning: incomplete scan - truncated file.\n";
const CSV_FILE_BYTE_LIMIT: usize = 10 * 1024 * 1024;

fn parse_summary(stdout: &str) -> Result<HashMap<String, String>, Box<dyn Error>> {
    let mut fields = HashMap::new();
    for line in stdout.lines() {
        let Some((key, value)) = line.split_once(": ") else {
            return Err("summary line missing expected separator".into());
        };
        if fields.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err("duplicate summary field".into());
        }
    }
    Ok(fields)
}

fn summary_usize(fields: &HashMap<String, String>, field: &str) -> Result<usize, Box<dyn Error>> {
    let value = fields
        .get(field)
        .ok_or_else(|| format!("missing summary field: {field}"))?;
    Ok(value.parse::<usize>()?)
}

fn summary_text<'a>(
    fields: &'a HashMap<String, String>,
    field: &str,
) -> Result<&'a str, Box<dyn Error>> {
    fields
        .get(field)
        .map(String::as_str)
        .ok_or_else(|| format!("missing summary field: {field}").into())
}

fn assert_exit_code(case_id: &str, output: &RunOutput, expected: i32) {
    assert_eq!(
        output.code,
        Some(expected),
        "unexpected exit code in case={case_id}"
    );
}

fn assert_no_markers(case_id: &str, channel: &str, rendered: &str, markers: &[&str]) {
    for (index, marker) in markers.iter().enumerate() {
        assert!(
            !rendered.contains(marker),
            "sensitive marker disclosed in case={case_id} channel={channel} marker_index={index}"
        );
    }
}

fn assert_private_outputs(case_id: &str, output: &RunOutput, path_text: &str, markers: &[&str]) {
    let mut all_markers: Vec<&str> = markers.to_vec();
    all_markers.push(path_text);
    assert_no_markers(case_id, "stdout", &output.stdout, &all_markers);
    assert_no_markers(case_id, "stderr", &output.stderr, &all_markers);
}

fn assert_detector_counts(
    fields: &HashMap<String, String>,
    detector_counts: &[(&str, usize)],
) -> Result<(), Box<dyn Error>> {
    let expected_count = |field: &str| {
        detector_counts
            .iter()
            .find(|(name, _)| *name == field)
            .map_or(0, |(_, value)| *value)
    };
    for field in [
        "DNI",
        "Email",
        "Spanish phone",
        "IBAN",
        "NIE",
        "Payment card",
    ] {
        assert_eq!(
            summary_usize(fields, field)?,
            expected_count(field),
            "unexpected summary field={field}"
        );
    }
    for field in ["CIF", "NIF", "NUSS"] {
        let expected = expected_count(field);
        match fields.get(field) {
            Some(rendered) => assert_eq!(
                rendered.parse::<usize>()?,
                expected,
                "unexpected summary field={field}"
            ),
            None => assert_eq!(
                expected, 0,
                "missing summary field={field} with nonzero expectation"
            ),
        }
    }
    Ok(())
}

fn assert_complete_counts(
    stdout: &str,
    expected: &[(&str, usize)],
    discovered: usize,
    analyzed: usize,
) -> Result<(), Box<dyn Error>> {
    let fields = parse_summary(stdout)?;
    let expected_fields = [
        ("Files discovered", discovered),
        ("Files analyzed", analyzed),
        ("Files requiring review", discovered - analyzed),
        ("Files unreadable", 0),
        ("Files unsupported", 0),
        ("Files truncated", 0),
    ];
    for (field, value) in expected_fields {
        assert_eq!(
            summary_usize(&fields, field)?,
            value,
            "unexpected summary field={field}"
        );
    }
    assert_detector_counts(&fields, expected)?;
    let total: usize = expected
        .iter()
        .find(|(field, _)| *field == "Total findings")
        .map_or(0, |(_, value)| *value);
    assert_eq!(
        summary_usize(&fields, "Total findings")?,
        total,
        "unexpected summary field=Total findings"
    );
    assert_eq!(
        summary_text(&fields, "Status")?,
        "COMPLETE",
        "unexpected summary field=Status"
    );
    Ok(())
}

fn assert_incomplete_counts(
    case_id: &str,
    stdout: &str,
    expected: &[(&str, usize)],
    discovered: usize,
    analyzed: usize,
) -> Result<(), Box<dyn Error>> {
    let fields = parse_summary(stdout)?;
    assert_eq!(
        summary_usize(&fields, "Files discovered")?,
        discovered,
        "unexpected discovered count in case={case_id}"
    );
    assert_eq!(
        summary_usize(&fields, "Files analyzed")?,
        analyzed,
        "unexpected analyzed count in case={case_id}"
    );
    assert_eq!(
        summary_usize(&fields, "Files requiring review")?,
        discovered - analyzed,
        "unexpected review count in case={case_id}"
    );
    for field in ["Files unreadable", "Files unsupported", "Files truncated"] {
        assert_eq!(
            summary_usize(&fields, field)?,
            0,
            "unexpected summary field={field} in case={case_id}"
        );
    }
    assert_detector_counts(&fields, expected)?;
    let total = expected
        .iter()
        .find(|(field, _)| *field == "Total findings")
        .map_or(0, |(_, value)| *value);
    assert_eq!(
        summary_usize(&fields, "Total findings")?,
        total,
        "unexpected total findings in case={case_id}"
    );
    assert_eq!(
        summary_text(&fields, "Status")?,
        "INCOMPLETE",
        "unexpected status in case={case_id}"
    );
    Ok(())
}

fn copy_fixture(
    temp: &TempDir,
    relative: &str,
    fixture_path: &str,
) -> Result<(std::path::PathBuf, Vec<u8>), Box<dyn Error>> {
    let bytes = workspace_fixture(fixture_path)?;
    let path = temp.write(relative, &bytes)?;
    Ok((path, bytes))
}

fn scan_path(path: &Path) -> Result<RunOutput, Box<dyn Error>> {
    run_veilrag(
        [OsString::from("scan"), path.as_os_str().to_os_string()],
        None,
    )
}

fn scan_with_flags(path: &Path, flags: &[&str]) -> Result<RunOutput, Box<dyn Error>> {
    let mut args = Vec::with_capacity(flags.len() + 2);
    args.push(OsString::from("scan"));
    args.extend(flags.iter().map(|flag| OsString::from(*flag)));
    args.push(path.as_os_str().to_os_string());
    run_veilrag(args, None)
}

fn assert_complete_fixture(
    case_id: &str,
    temp_label: &str,
    relative: &str,
    fixture_path: &str,
    expected: &[(&str, usize)],
    extra_markers: &[&str],
) -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new(temp_label)?;
    let (path, bytes) = copy_fixture(&temp, relative, fixture_path)?;
    let path_text = path.to_string_lossy().into_owned();
    let output = scan_path(&path)?;

    assert_exit_code(case_id, &output, 0);
    assert_complete_counts(&output.stdout, expected, 1, 1)?;
    assert!(
        output.stderr.is_empty(),
        "expected empty stderr in case={case_id}"
    );

    let mut markers = extra_markers.to_vec();
    markers.push(PARENT_MARKER);
    markers.push(FILENAME_MARKER);
    assert_private_outputs(case_id, &output, &path_text, &markers);
    assert_bytes_unchanged(case_id, &path, &bytes)?;
    Ok(())
}

fn assert_incomplete_fixture(
    case_id: &str,
    temp_label: &str,
    relative: &str,
    fixture_path: &str,
    expected: &[(&str, usize)],
    extra_markers: &[&str],
) -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new(temp_label)?;
    let (path, bytes) = copy_fixture(&temp, relative, fixture_path)?;
    let path_text = path.to_string_lossy().into_owned();
    let output = scan_path(&path)?;

    assert_exit_code(case_id, &output, 3);
    assert_incomplete_counts(case_id, &output.stdout, expected, 1, 0)?;
    assert!(
        !output.stderr.is_empty(),
        "expected incomplete warning in case={case_id}"
    );
    assert!(
        output.stderr.contains("Warning: incomplete scan - "),
        "missing static warning prefix in case={case_id}"
    );

    let mut markers = extra_markers.to_vec();
    markers.push(PARENT_MARKER);
    markers.push(FILENAME_MARKER);
    assert_private_outputs(case_id, &output, &path_text, &markers);
    assert_bytes_unchanged(case_id, &path, &bytes)?;

    let allowed = scan_with_flags(&path, &["--fail-on", "high", "--allow-incomplete"])?;
    assert_exit_code(case_id, &allowed, 1);
    assert_incomplete_counts(case_id, &allowed.stdout, expected, 1, 0)?;
    assert!(
        allowed.stderr == output.stderr,
        "allow-incomplete changed preserved warnings in case={case_id}"
    );
    assert_private_outputs(case_id, &allowed, &path_text, &markers);
    assert_bytes_unchanged(case_id, &path, &bytes)?;
    Ok(())
}

fn dotenv_export_dni_content(first_line: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut content = Vec::new();
    content.extend_from_slice(first_line.as_bytes());
    content.push(b'\n');
    content.extend_from_slice(b"NEXT=");
    content.extend_from_slice(&workspace_fixture("tests/corpus/dni/valid.txt")?);
    content.push(b'\n');
    Ok(content)
}

fn assert_complete_export_scan(case_id: &str, first_line: &str) -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t08-export-complete")?;
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}/issue13.env");
    let content = dotenv_export_dni_content(first_line)?;
    let path = temp.write(&relative, &content)?;
    let path_text = path.to_string_lossy().into_owned();
    let markers = [PARENT_MARKER, FILENAME_MARKER, "ID 12345678Z", "12345678Z"];

    for (flags_id, flags) in [
        ("fail_on_high", &["--fail-on", "high"][..]),
        (
            "allow_incomplete_fail_on_high",
            &["--allow-incomplete", "--fail-on", "high"][..],
        ),
    ] {
        let case = format!("{case_id}_{flags_id}");
        let output = scan_with_flags(&path, flags)?;
        let fields = parse_summary(&output.stdout)?;
        let observed = (
            output.code,
            summary_text(&fields, "Status")?.to_owned(),
            summary_usize(&fields, "DNI")?,
        );
        assert_eq!(
            observed,
            (Some(1), "COMPLETE".to_owned(), 1),
            "unexpected scan outcome in case={case}"
        );
        assert_complete_counts(&output.stdout, &[("DNI", 1), ("Total findings", 1)], 1, 1)?;
        assert!(
            output.stderr.is_empty(),
            "expected empty stderr in case={case}"
        );
        assert_private_outputs(&case, &output, &path_text, &markers);
        assert_bytes_unchanged(&case, &path, &content)?;
    }
    Ok(())
}

fn assert_invalid_export_retains_prior_value(
    case_id: &str,
    invalid_line: &str,
) -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t08-export-invalid")?;
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}/invalid_export.env");
    let content = format!("GOOD=12345678Z\n{invalid_line}\n");
    let path = temp.write(&relative, content.as_bytes())?;
    let path_text = path.to_string_lossy().into_owned();
    let markers = [
        PARENT_MARKER,
        FILENAME_MARKER,
        "12345678Z",
        "00123456S",
        EXPORT_RAW_MARKER,
    ];

    let output = scan_path(&path)?;
    assert_exit_code(case_id, &output, 3);
    assert_incomplete_counts(
        case_id,
        &output.stdout,
        &[("DNI", 1), ("Total findings", 1)],
        1,
        0,
    )?;
    assert!(
        output
            .stderr
            .contains("Warning: incomplete scan - structured syntax error."),
        "missing structured syntax warning in case={case_id}"
    );
    assert_private_outputs(case_id, &output, &path_text, &markers);
    assert_bytes_unchanged(case_id, &path, content.as_bytes())?;

    let allowed = scan_with_flags(&path, &["--allow-incomplete", "--fail-on", "high"])?;
    assert_exit_code(case_id, &allowed, 1);
    assert_incomplete_counts(
        case_id,
        &allowed.stdout,
        &[("DNI", 1), ("Total findings", 1)],
        1,
        0,
    )?;
    assert!(
        allowed.stderr == output.stderr,
        "allow-incomplete changed preserved warnings in case={case_id}"
    );
    assert_private_outputs(case_id, &allowed, &path_text, &markers);
    assert_bytes_unchanged(case_id, &path, content.as_bytes())?;
    Ok(())
}

#[test]
fn t08_markdown_binary_scans_headings_paragraphs_and_fenced_text_and_preserves_privacy()
-> Result<(), Box<dyn Error>> {
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}/coverage.md");
    assert_complete_fixture(
        "markdown_coverage",
        "t08-md",
        &relative,
        "tests/corpus/t08-acceptance/markdown/coverage.md",
        &[("DNI", 3), ("Total findings", 3)],
        &[
            "SYNTH_RAW_PRIVACY_MARKER_T08_MD",
            "12345678Z",
            "00123456S",
            "00000000T",
        ],
    )
}

#[test]
fn t08_csv_binary_scans_quoted_delimiters_and_multiline_fields() -> Result<(), Box<dyn Error>> {
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}/quoted_multiline.csv");
    assert_complete_fixture(
        "csv_quoted_multiline",
        "t08-csv",
        &relative,
        "tests/corpus/t08-acceptance/csv/quoted_multiline.csv",
        &[("DNI", 2), ("Total findings", 2)],
        &["SYNTH_RAW_PRIVACY_MARKER_T08_CSV", "12345678Z", "00123456S"],
    )
}

#[test]
fn t08_csv_binary_keeps_adjacent_fields_isolated() -> Result<(), Box<dyn Error>> {
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}/isolated_fields.csv");
    assert_complete_fixture(
        "csv_isolated_fields",
        "t08-csv-isolated",
        &relative,
        "tests/corpus/t08-acceptance/csv/isolated_fields.csv",
        &[("Total findings", 0)],
        &["SYNTH_RAW_PRIVACY_MARKER_T08_CSV_ISOLATED"],
    )
}

#[test]
fn t08_csv_malformed_partial_reports_incomplete_and_keeps_validated_findings()
-> Result<(), Box<dyn Error>> {
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}/malformed_partial.csv");
    assert_incomplete_fixture(
        "csv_malformed_partial",
        "t08-csv-malformed",
        &relative,
        "tests/corpus/t08-acceptance/csv/malformed_partial.csv",
        &[("DNI", 1), ("Total findings", 1)],
        &[
            "SYNTH_RAW_PRIVACY_MARKER_T08_CSV_MALFORMED",
            "00123456S",
            "12345678Z",
        ],
    )
}

fn assert_csv_bare_cr_syntax_incomplete(
    case_id: &str,
    malformed_file: &str,
    malformed_bytes: &[u8],
) -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t08-csv-bare-cr")?;
    let directory_relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}");
    let directory = temp.create_dir(&directory_relative)?;
    let malformed = temp.write(
        &format!("{directory_relative}/{malformed_file}"),
        malformed_bytes,
    )?;
    let sibling_content = format!("{RAW_CSV_BARE_CR_MARKER},{SIBLING_CSV_DNI}\r\n");
    let sibling = temp.write(
        &format!("{directory_relative}/healthy_sibling.csv"),
        sibling_content.as_bytes(),
    )?;
    let directory_text = directory.to_string_lossy().into_owned();
    let markers = [
        PARENT_MARKER,
        FILENAME_MARKER,
        RAW_CSV_BARE_CR_MARKER,
        COMMITTED_CSV_DNI,
        PROVISIONAL_CSV_DNI,
        SIBLING_CSV_DNI,
    ];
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

    for (variant, flags, expected_code) in cases {
        let variant_id = format!("{case_id}_{variant}");
        let output = scan_with_flags(&directory, flags)?;
        assert_exit_code(&variant_id, &output, expected_code);
        assert_incomplete_counts(
            &variant_id,
            &output.stdout,
            &[("DNI", 2), ("Total findings", 2)],
            2,
            1,
        )?;
        assert!(
            output.stderr == CSV_SYNTAX_WARNING,
            "unexpected warnings in case={variant_id}"
        );
        assert_private_outputs(&variant_id, &output, &directory_text, &markers);
        assert_bytes_unchanged(&variant_id, &malformed, malformed_bytes)?;
        assert_bytes_unchanged(&variant_id, &sibling, sibling_content.as_bytes())?;
    }
    Ok(())
}

#[test]
fn t08_csv_bare_cr_after_unquoted_field_at_true_eof_is_syntax_incomplete()
-> Result<(), Box<dyn Error>> {
    assert_csv_bare_cr_syntax_incomplete(
        "csv_bare_cr_unquoted_eof",
        "unquoted_tail.csv",
        b"12345678Z,00123456S\r",
    )
}

#[test]
fn t08_csv_bare_cr_after_unquoted_field_before_non_lf_is_syntax_incomplete()
-> Result<(), Box<dyn Error>> {
    assert_csv_bare_cr_syntax_incomplete(
        "csv_bare_cr_unquoted_non_lf",
        "unquoted_tail.csv",
        b"12345678Z,00123456S\rX\n",
    )
}

#[test]
fn t08_csv_bare_cr_after_quoted_tail_at_true_eof_is_syntax_incomplete() -> Result<(), Box<dyn Error>>
{
    assert_csv_bare_cr_syntax_incomplete(
        "csv_bare_cr_quoted_eof",
        "quoted_tail.csv",
        b"12345678Z,\"00123456S\"\r",
    )
}

#[test]
fn t08_csv_bare_cr_after_quoted_tail_before_non_lf_is_syntax_incomplete()
-> Result<(), Box<dyn Error>> {
    assert_csv_bare_cr_syntax_incomplete(
        "csv_bare_cr_quoted_non_lf",
        "quoted_tail.csv",
        b"12345678Z,\"00123456S\"\rX\n",
    )
}

#[test]
fn t08_csv_lf_crlf_and_embedded_quoted_line_breaks_remain_complete() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t08-csv-valid-line-endings")?;
    let directory_relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}");
    let directory = temp.create_dir(&directory_relative)?;
    let files: [(&str, Vec<u8>); 4] = [
        ("lf.csv", b"12345678Z\n".to_vec()),
        ("crlf.csv", b"12345678Z\r\n".to_vec()),
        ("quoted_crlf.csv", b"\"00123456S\"\r\n".to_vec()),
        (
            "quoted_line_breaks.csv",
            format!(
                "header,note\r\nrow,\"{RAW_CSV_BARE_CR_MARKER} 00000000T\nline 00123456S\r\nthird line\"\r\n"
            )
            .into_bytes(),
        ),
    ];
    let mut paths = Vec::with_capacity(files.len());
    for (name, bytes) in &files {
        paths.push(temp.write(&format!("{directory_relative}/{name}"), bytes)?);
    }
    let directory_text = directory.to_string_lossy().into_owned();
    let markers = [
        PARENT_MARKER,
        FILENAME_MARKER,
        RAW_CSV_BARE_CR_MARKER,
        COMMITTED_CSV_DNI,
        PROVISIONAL_CSV_DNI,
        SIBLING_CSV_DNI,
    ];
    let cases: [(&str, &[&str], i32); 2] = [
        ("default", &[], 0),
        ("fail_on_high", &["--fail-on", "high"], 1),
    ];

    for (variant, flags, expected_code) in cases {
        let variant_id = format!("csv_valid_line_endings_{variant}");
        let output = scan_with_flags(&directory, flags)?;
        assert_exit_code(&variant_id, &output, expected_code);
        assert_complete_counts(&output.stdout, &[("DNI", 5), ("Total findings", 5)], 4, 4)?;
        assert!(
            output.stderr.is_empty(),
            "expected empty stderr in case={variant_id}"
        );
        assert_private_outputs(&variant_id, &output, &directory_text, &markers);
        for ((_, bytes), path) in files.iter().zip(&paths) {
            assert_bytes_unchanged(&variant_id, path, bytes.as_slice())?;
        }
    }
    Ok(())
}

fn truncated_csv_prefix_bytes(quoted: bool) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(CSV_FILE_BYTE_LIMIT + 1);
    bytes.extend_from_slice(b"12345678Z,");
    if quoted {
        bytes.push(b'"');
    }
    bytes.extend_from_slice(b"00123456S");
    let suffix: &[u8] = if quoted { b"\"\r" } else { b"\r" };
    bytes.resize(CSV_FILE_BYTE_LIMIT - suffix.len(), b'a');
    bytes.extend_from_slice(suffix);
    bytes.push(b'\n');
    bytes
}

fn assert_truncated_csv_counts(
    case_id: &str,
    stdout: &str,
    expected_dni: usize,
) -> Result<(), Box<dyn Error>> {
    let fields = parse_summary(stdout)?;
    for (field, expected) in [
        ("Files discovered", 1),
        ("Files analyzed", 0),
        ("Files requiring review", 1),
        ("Files unreadable", 0),
        ("Files unsupported", 0),
        ("Files truncated", 1),
    ] {
        assert_eq!(
            summary_usize(&fields, field)?,
            expected,
            "unexpected summary field={field} in case={case_id}"
        );
    }
    assert_detector_counts(
        &fields,
        &[("DNI", expected_dni), ("Total findings", expected_dni)],
    )?;
    assert_eq!(
        summary_usize(&fields, "Total findings")?,
        expected_dni,
        "unexpected total findings in case={case_id}"
    );
    assert_eq!(
        summary_text(&fields, "Status")?,
        "INCOMPLETE",
        "unexpected status in case={case_id}"
    );
    Ok(())
}

#[test]
fn t08_csv_artificial_truncation_ending_in_cr_reports_truncated_not_syntax()
-> Result<(), Box<dyn Error>> {
    for (case_id, quoted) in [("unquoted", false), ("quoted", true)] {
        let bytes = truncated_csv_prefix_bytes(quoted);
        assert_eq!(
            bytes.len(),
            CSV_FILE_BYTE_LIMIT + 1,
            "unexpected truncation fixture length in case={case_id}"
        );
        let temp = TempDir::new("t08-csv-truncated-cr")?;
        let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}/{case_id}.csv");
        let path = temp.write(&relative, &bytes)?;
        let path_text = path.to_string_lossy().into_owned();
        let markers = [
            PARENT_MARKER,
            FILENAME_MARKER,
            COMMITTED_CSV_DNI,
            PROVISIONAL_CSV_DNI,
        ];
        let cases: [(&str, &[&str], i32); 2] = [
            ("default", &[], 3),
            (
                "allow_incomplete_fail_on_high",
                &["--allow-incomplete", "--fail-on", "high"],
                1,
            ),
        ];

        for (variant, flags, expected_code) in cases {
            let variant_id = format!("csv_truncated_cr_{case_id}_{variant}");
            let output = scan_with_flags(&path, flags)?;
            assert_exit_code(&variant_id, &output, expected_code);
            assert_truncated_csv_counts(&variant_id, &output.stdout, 1)?;
            assert!(
                output.stderr == CSV_TRUNCATED_WARNING,
                "unexpected warnings in case={variant_id}"
            );
            assert_private_outputs(&variant_id, &output, &path_text, &markers);
            assert_bytes_unchanged(&variant_id, &path, &bytes)?;
        }
    }
    Ok(())
}

#[test]
fn t08_json_binary_scans_keys_strings_escaped_values_and_numeric_lexemes()
-> Result<(), Box<dyn Error>> {
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}/coverage.json");
    assert_complete_fixture(
        "json_coverage",
        "t08-json",
        &relative,
        "tests/corpus/t08-acceptance/json/coverage.json",
        &[("DNI", 4), ("Spanish phone", 1), ("Total findings", 5)],
        &[
            "SYNTH_RAW_PRIVACY_MARKER_T08_JSON",
            "00123456S",
            "00000000T",
            "12345678Z",
            "612345678",
            ESCAPED_JSON_SOURCE,
        ],
    )
}

#[test]
fn t08_json_binary_keeps_adjacent_fields_isolated() -> Result<(), Box<dyn Error>> {
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}/isolated_fields.json");
    assert_complete_fixture(
        "json_isolated_fields",
        "t08-json-isolated",
        &relative,
        "tests/corpus/t08-acceptance/json/isolated_fields.json",
        &[("Total findings", 0)],
        &["SYNTH_RAW_PRIVACY_MARKER_T08_JSON_ISOLATED"],
    )
}

#[test]
fn t08_json_malformed_and_depth_limit_keep_prior_fields_and_report_incomplete()
-> Result<(), Box<dyn Error>> {
    let malformed_relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}/malformed_partial.json");
    assert_incomplete_fixture(
        "json_malformed_partial",
        "t08-json-malformed",
        &malformed_relative,
        "tests/corpus/t08-acceptance/json/malformed_partial.json",
        &[("DNI", 1), ("Total findings", 1)],
        &["SYNTH_RAW_PRIVACY_MARKER_T08_JSON_MALFORMED", "00123456S"],
    )?;

    let nesting_relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}/nesting_limit.json");
    assert_incomplete_fixture(
        "json_nesting_limit",
        "t08-json-depth",
        &nesting_relative,
        "tests/corpus/t08-acceptance/json/nesting_limit.json",
        &[("DNI", 1), ("Total findings", 1)],
        &["00123456S"],
    )
}

#[test]
fn t08_dotenv_binary_scans_literal_quoted_comments_and_ignores_comment_identifiers()
-> Result<(), Box<dyn Error>> {
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}/literal/.env");
    assert_complete_fixture(
        "dotenv_literal",
        "t08-dotenv",
        &relative,
        "tests/corpus/t08-acceptance/dotenv/literal/.env",
        &[("DNI", 3), ("Total findings", 3)],
        &[
            "SYNTH_RAW_PRIVACY_MARKER_T08_DOTENV_COMMENT",
            "12345678Z",
            "00123456S",
            "00000000T",
            "99999999R",
        ],
    )
}

#[test]
fn t08_dotenv_binary_recognizes_literal_suffix_and_priority_filenames() -> Result<(), Box<dyn Error>>
{
    let temp = TempDir::new("t08-dotenv-variants")?;
    let root = temp.create_dir(&format!("{PARENT_MARKER}/{FILENAME_MARKER}/root"))?;
    let root_text = root.to_string_lossy().into_owned();
    let fixtures = [
        (
            ".env",
            "tests/corpus/t08-acceptance/dotenv/variants/.env",
            "12345678Z",
        ),
        (
            "custom.env",
            "tests/corpus/t08-acceptance/dotenv/variants/custom.env",
            "00123456S",
        ),
        (
            ".env.local",
            "tests/corpus/t08-acceptance/dotenv/variants/.env.local",
            "00000000T",
        ),
        (
            ".env.json",
            "tests/corpus/t08-acceptance/dotenv/variants/.env.json",
            "99999999R",
        ),
    ];

    let mut records = Vec::new();
    for (name, fixture_path, token) in fixtures {
        let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}/root/{name}");
        let (path, bytes) = copy_fixture(&temp, &relative, fixture_path)?;
        records.push((path, bytes, token));
    }

    let output = scan_path(&root)?;
    assert_exit_code("dotenv_variants", &output, 0);
    assert_complete_counts(&output.stdout, &[("DNI", 4), ("Total findings", 4)], 4, 4)?;
    assert!(
        output.stderr.is_empty(),
        "expected empty stderr in case=dotenv_variants"
    );

    let mut markers = vec![PARENT_MARKER, FILENAME_MARKER];
    for (_, _, token) in &records {
        markers.push(token);
    }
    assert_private_outputs("dotenv_variants", &output, &root_text, &markers);
    for (path, bytes, _) in &records {
        assert_bytes_unchanged("dotenv_variants", path, bytes)?;
    }
    Ok(())
}

#[test]
fn t08_dotenv_binary_malformed_partial_reports_incomplete_and_keeps_validated_value()
-> Result<(), Box<dyn Error>> {
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}/malformed/.env");
    assert_incomplete_fixture(
        "dotenv_malformed_partial",
        "t08-dotenv-malformed",
        &relative,
        "tests/corpus/t08-acceptance/dotenv/malformed/.env",
        &[("DNI", 1), ("Total findings", 1)],
        &[
            "SYNTH_RAW_PRIVACY_MARKER_T08_DOTENV_MALFORMED",
            "12345678Z",
            "00123456S",
        ],
    )
}

#[test]
fn t08_dotenv_export_key_controls_and_prefixed_forms_scan_following_dni()
-> Result<(), Box<dyn Error>> {
    for (case_id, first_line) in [
        ("export_no_space", "export=ok"),
        ("export_empty_no_space", "export="),
        ("export_prefix_key_no_space", "export KEY=ok"),
        ("export_prefix_key_space", "export KEY = ok"),
        ("export_prefix_key_tab", "export\tKEY\t=\tok"),
        ("export_prefix_export_no_space", "export export=ok"),
        ("export_prefix_export_space", "export export = ok"),
        ("export_prefix_export_tab", "export export\t= ok"),
        ("export_prefix_export_empty", "export export="),
    ] {
        assert_complete_export_scan(case_id, first_line)?;
    }
    Ok(())
}

#[test]
fn t08_dotenv_export_key_space_before_equals_scans_following_dni() -> Result<(), Box<dyn Error>> {
    for (case_id, first_line) in [
        ("export_space_value", "export = ok"),
        ("export_space_empty_value", "export ="),
        ("export_mixed_whitespace_value", "export \t = ok"),
    ] {
        assert_complete_export_scan(case_id, first_line)?;
    }
    Ok(())
}

#[test]
fn t08_dotenv_export_key_tab_before_equals_scans_following_dni() -> Result<(), Box<dyn Error>> {
    for (case_id, first_line) in [
        ("export_tab_value", "export\t= ok"),
        ("export_tab_empty_value", "export\t="),
        ("export_tab_no_rhs_space", "export\t=ok"),
    ] {
        assert_complete_export_scan(case_id, first_line)?;
    }
    Ok(())
}

#[test]
fn t08_dotenv_export_invalid_declaration_retains_prior_value_and_privacy()
-> Result<(), Box<dyn Error>> {
    for (case_id, invalid_line) in [
        (
            "export_prefix_missing_equals",
            format!("export BROKEN 00123456S {EXPORT_RAW_MARKER}"),
        ),
        (
            "export_prefix_invalid_key",
            format!("export 1BAD=00123456S {EXPORT_RAW_MARKER}"),
        ),
        (
            "export_key_unterminated_quote",
            format!("export = \"unterminated 00123456S {EXPORT_RAW_MARKER}"),
        ),
    ] {
        assert_invalid_export_retains_prior_value(case_id, &invalid_line)?;
    }
    Ok(())
}

#[test]
fn t08_nuss_binary_accepts_valid_controls_with_leading_zeros() -> Result<(), Box<dyn Error>> {
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}/valid_controls.txt");
    assert_complete_fixture(
        "nuss_valid_controls",
        "t08-nuss-valid",
        &relative,
        "tests/corpus/t08-acceptance/nuss/valid_controls.txt",
        &[("NUSS", 3), ("Total findings", 3)],
        &["011234567884", "123456789002", "281234567840"],
    )
}

#[test]
fn t08_nuss_binary_rejects_single_digit_mutations() -> Result<(), Box<dyn Error>> {
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}/mutations.txt");
    assert_complete_fixture(
        "nuss_mutations",
        "t08-nuss-mutations",
        &relative,
        "tests/corpus/t08-acceptance/nuss/mutations.txt",
        &[("Total findings", 0)],
        &["021234567884", "011234567894", "011234567885"],
    )
}

#[test]
fn t08_personal_and_entity_nif_have_distinct_counts_and_thresholds() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t08-nif-thresholds")?;
    for (label, token, high_exit) in [("CIF", "A12345674", 0), ("NIF", "K1234567L", 1)] {
        let content = format!("Identifier {token}");
        let path = temp.write(&format!("{PARENT_MARKER}/{label}.txt"), content.as_bytes())?;
        for (threshold, exit) in [("medium", 1), ("high", high_exit)] {
            let output = scan_with_flags(&path, &["--fail-on", threshold])?;
            assert_exit_code(label, &output, exit);
            assert_complete_counts(&output.stdout, &[(label, 1), ("Total findings", 1)], 1, 1)?;
            assert_private_outputs(
                label,
                &output,
                &path.to_string_lossy(),
                &[token, PARENT_MARKER],
            );
        }
        assert_bytes_unchanged(label, &path, content.as_bytes())?;
    }
    Ok(())
}
