#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use common::{RunOutput, Summary, TempDir, assert_bytes_unchanged, run_veilrag};

const CONTENT_MARKER: &str = "SYNTH_CONTENT_MARKER_T076_EXIT_7A1C";
const FILENAME_MARKER: &str = "SYNTH_FILENAME_MARKER_T076_EXIT_9B2E";
const PARENT_MARKER: &str = "SYNTH_PARENTDIR_MARKER_T076_EXIT_4D8F";
const OPTION_MARKER: &str = "SYNTH_OPTION_MARKER_T076_EXIT_2C6A";
const INVALID_ROOT_ERROR: &str = "Error: invalid scan root.\n";

const SENSITIVE_MARKERS: [(&str, &str); 11] = [
    ("content", CONTENT_MARKER),
    ("filename", FILENAME_MARKER),
    ("parent", PARENT_MARKER),
    ("option", OPTION_MARKER),
    ("dni_value", "12345678Z"),
    ("dni_near_miss", "12345678A"),
    ("nie_value", "X1234567L"),
    ("email_value", "alice@example.com"),
    ("phone_value", "+34 612 345 678"),
    ("iban_value", "ES91 2100 0418 4502 0005 1332"),
    ("card_value", "4532 0151 1283 0366"),
];

type TreeSnapshot = Vec<(String, Option<Vec<u8>>)>;

fn assert_exit_code(case_id: &str, output: &RunOutput, expected: i32) {
    assert_eq!(
        output.code,
        Some(expected),
        "unexpected exit code in case={case_id}"
    );
}

fn assert_stream_eq(case_id: &str, channel: &str, actual: &str, expected: &str) {
    assert!(
        actual == expected,
        "unexpected output in case={case_id} channel={channel}"
    );
}

fn assert_stream_empty(case_id: &str, channel: &str, actual: &str) {
    assert!(
        actual.is_empty(),
        "expected empty output in case={case_id} channel={channel}"
    );
}

fn assert_no_markers(case_id: &str, channel: &str, rendered: &str, path_text: &str) {
    for (label, marker) in SENSITIVE_MARKERS {
        assert!(
            !rendered.contains(marker),
            "sensitive marker disclosed in case={case_id} channel={channel} marker={label}"
        );
    }
    if !path_text.is_empty() {
        assert!(
            !rendered.contains(path_text),
            "scanned path disclosed in case={case_id} channel={channel} marker=path"
        );
    }
}

fn args_with_path(prefix: &[&str], path: &Path, suffix: &[&str]) -> Vec<OsString> {
    let mut args = Vec::with_capacity(prefix.len() + suffix.len() + 2);
    args.push(OsString::from("scan"));
    args.extend(prefix.iter().map(|part| OsString::from(*part)));
    args.push(path.as_os_str().to_os_string());
    args.extend(suffix.iter().map(|part| OsString::from(*part)));
    args
}

fn scan_fixture(
    prefix: &[&str],
    path: &Path,
    suffix: &[&str],
) -> Result<RunOutput, Box<dyn Error>> {
    run_veilrag(args_with_path(prefix, path, suffix), None)
}

fn static_scan_usage() -> Result<String, Box<dyn Error>> {
    let output = run_veilrag([OsString::from("scan")], None)?;
    assert_exit_code("scan_missing_path", &output, 2);
    assert_stream_empty("scan_missing_path", "stdout", &output.stdout);
    assert!(
        !output.stderr.trim().is_empty(),
        "expected static usage on stderr for missing path"
    );
    assert!(
        output.stderr.contains("Usage"),
        "expected usage text on stderr for missing path"
    );
    assert!(
        output.stderr.contains("scan"),
        "expected scan command in static usage for missing path"
    );

    let repeated = run_veilrag([OsString::from("scan")], None)?;
    assert_exit_code("scan_missing_path_repeated", &repeated, 2);
    assert_stream_empty("scan_missing_path_repeated", "stdout", &repeated.stdout);
    assert_stream_eq(
        "scan_missing_path_repeated",
        "stderr",
        &repeated.stderr,
        &output.stderr,
    );
    Ok(output.stderr)
}

fn collect_snapshot(
    root: &Path,
    directory: &Path,
    entries: &mut TreeSnapshot,
) -> Result<(), Box<dyn Error>> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let relative = path.strip_prefix(root)?.to_string_lossy().into_owned();
        if entry.file_type()?.is_dir() {
            entries.push((relative, None));
            collect_snapshot(root, &path, entries)?;
        } else {
            entries.push((relative, Some(fs::read(&path)?)));
        }
    }
    Ok(())
}

fn snapshot_tree(root: &Path) -> Result<TreeSnapshot, Box<dyn Error>> {
    let mut entries = Vec::new();
    collect_snapshot(root, root, &mut entries)?;
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(entries)
}

fn assert_snapshot_eq(case_id: &str, before: &TreeSnapshot, after: &TreeSnapshot) {
    assert!(
        before == after,
        "input tree names or bytes changed in case={case_id}"
    );
}

struct CompleteFixture {
    temp: TempDir,
    path: PathBuf,
    path_text: String,
    bytes: Vec<u8>,
    before: TreeSnapshot,
}

fn build_complete_fixture(label: &str, body: &str) -> Result<CompleteFixture, Box<dyn Error>> {
    let temp = TempDir::new(label)?;
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}.txt");
    let bytes = format!("marker={CONTENT_MARKER}\n{body}").into_bytes();
    let path = temp.write(&relative, &bytes)?;
    let path_text = path.to_string_lossy().into_owned();
    let before = snapshot_tree(temp.path())?;
    Ok(CompleteFixture {
        temp,
        path,
        path_text,
        bytes,
        before,
    })
}

impl CompleteFixture {
    fn assert_unchanged(&self, case_id: &str) -> Result<(), Box<dyn Error>> {
        assert_bytes_unchanged(case_id, &self.path, &self.bytes)?;
        let after = snapshot_tree(self.temp.path())?;
        assert_snapshot_eq(case_id, &self.before, &after);
        Ok(())
    }
}

fn assert_complete_scan(
    case_id: &str,
    output: &RunOutput,
    expected_code: i32,
    expected_stdout: &str,
    path_text: &str,
) {
    assert_exit_code(case_id, output, expected_code);
    assert_stream_eq(case_id, "stdout", &output.stdout, expected_stdout);
    assert_stream_empty(case_id, "stderr", &output.stderr);
    assert_no_markers(case_id, "stdout", &output.stdout, path_text);
    assert_no_markers(case_id, "stderr", &output.stderr, path_text);
}

struct OptionFixture {
    temp: TempDir,
    valid: PathBuf,
    valid_text: String,
    before: TreeSnapshot,
}

fn build_option_fixture(label: &str) -> Result<OptionFixture, Box<dyn Error>> {
    let temp = TempDir::new(label)?;
    let valid = temp.write(
        &format!("{PARENT_MARKER}/{FILENAME_MARKER}.txt"),
        format!("marker={CONTENT_MARKER}\nID 12345678Z\n").as_bytes(),
    )?;
    let valid_text = valid.to_string_lossy().into_owned();
    let before = snapshot_tree(temp.path())?;
    Ok(OptionFixture {
        temp,
        valid,
        valid_text,
        before,
    })
}

impl OptionFixture {
    fn assert_unchanged(&self, case_id: &str) -> Result<(), Box<dyn Error>> {
        let after = snapshot_tree(self.temp.path())?;
        assert_snapshot_eq(case_id, &self.before, &after);
        Ok(())
    }
}

fn assert_usage_error(case_id: &str, output: &RunOutput, usage: &str, path_text: &str) {
    assert_exit_code(case_id, output, 2);
    assert_stream_empty(case_id, "stdout", &output.stdout);
    assert_stream_eq(case_id, "stderr", &output.stderr, usage);
    assert_no_markers(case_id, "stdout", &output.stdout, path_text);
    assert_no_markers(case_id, "stderr", &output.stderr, path_text);
}

#[test]
fn scan_help_and_separator_behavior_remains_standalone() -> Result<(), Box<dyn Error>> {
    let long = run_veilrag([OsString::from("scan"), OsString::from("--help")], None)?;
    let short = run_veilrag([OsString::from("scan"), OsString::from("-h")], None)?;
    for (case_id, output) in [("scan_help_long", &long), ("scan_help_short", &short)] {
        assert_exit_code(case_id, output, 0);
        assert_stream_empty(case_id, "stderr", &output.stderr);
        assert!(
            !output.stdout.is_empty(),
            "expected help output in case={case_id} channel=stdout"
        );
        assert!(
            output.stdout.contains("Usage"),
            "expected usage text in case={case_id} channel=stdout"
        );
        assert!(
            output.stdout.contains("scan"),
            "expected scan command in case={case_id} channel=stdout"
        );
        for format in [".txt", ".md", ".csv", ".json", ".env", "*.env", ".env.*"] {
            assert!(
                output.stdout.contains(format),
                "missing {format} in {case_id}"
            );
        }
        assert_no_markers(case_id, "stdout", &output.stdout, "");
        assert_no_markers(case_id, "stderr", &output.stderr, "");
    }
    assert!(
        long.stdout == short.stdout,
        "scan help flags must print identical usage"
    );

    let usage = static_scan_usage()?;
    let missing_after_separator =
        run_veilrag([OsString::from("scan"), OsString::from("--")], None)?;
    assert_exit_code("scan_separator_missing_path", &missing_after_separator, 2);
    assert_stream_empty(
        "scan_separator_missing_path",
        "stdout",
        &missing_after_separator.stdout,
    );
    assert_stream_eq(
        "scan_separator_missing_path",
        "stderr",
        &missing_after_separator.stderr,
        &usage,
    );

    let temp = TempDir::new("help-separator")?;
    let content = format!("marker={CONTENT_MARKER}\nID 12345678Z\n");
    let dash_name = format!("-{FILENAME_MARKER}.txt");
    let dash_path = temp.write(&dash_name, content.as_bytes())?;
    temp.write(&format!("--help/{FILENAME_MARKER}.txt"), content.as_bytes())?;
    let help_path = temp.join("--help");
    let before = snapshot_tree(temp.path())?;
    let expected = Summary {
        discovered: 1,
        analyzed: 1,
        dni: 1,
        total: 1,
        ..Summary::complete()
    }
    .render();

    let dash_args = vec![
        OsString::from("scan"),
        OsString::from("--fail-on"),
        OsString::from("high"),
        OsString::from("--"),
        OsString::from(dash_name.as_str()),
    ];
    let dash_output = run_veilrag(dash_args, Some(temp.path()))?;
    let dash_text = dash_path.to_string_lossy().into_owned();
    assert_complete_scan(
        "separator_with_fail_on_dash_path",
        &dash_output,
        1,
        &expected,
        &dash_text,
    );

    let help_output = run_veilrag(
        [
            OsString::from("scan"),
            OsString::from("--"),
            OsString::from("--help"),
        ],
        Some(temp.path()),
    )?;
    let help_text = help_path.to_string_lossy().into_owned();
    assert_complete_scan(
        "separator_help_named_path",
        &help_output,
        0,
        &expected,
        &help_text,
    );

    let after = snapshot_tree(temp.path())?;
    assert_snapshot_eq("help_separator_behavior", &before, &after);
    Ok(())
}

#[test]
fn scan_rejects_invalid_empty_and_malformed_fail_on_options() -> Result<(), Box<dyn Error>> {
    let fixture = build_option_fixture("invalid-fail-on-options")?;
    let usage = static_scan_usage()?;
    let marker_equals = format!("--fail-on={OPTION_MARKER}");
    let marker_flag = format!("--{OPTION_MARKER}");
    let non_ascii = "h\u{00ED}gh";
    let cases = [
        (
            "invalid_level_word_before",
            args_with_path(&["--fail-on", "bogus"], &fixture.valid, &[]),
        ),
        (
            "invalid_level_word_after",
            args_with_path(&[], &fixture.valid, &["--fail-on", "bogus"]),
        ),
        (
            "invalid_level_word_equals",
            args_with_path(&["--fail-on=bogus"], &fixture.valid, &[]),
        ),
        (
            "invalid_level_marker_before",
            args_with_path(&["--fail-on", OPTION_MARKER], &fixture.valid, &[]),
        ),
        (
            "invalid_level_equals_marker",
            args_with_path(&[marker_equals.as_str()], &fixture.valid, &[]),
        ),
        (
            "empty_level_separated_before",
            args_with_path(&["--fail-on", ""], &fixture.valid, &[]),
        ),
        (
            "empty_level_separated_after",
            args_with_path(&[], &fixture.valid, &["--fail-on", ""]),
        ),
        (
            "empty_level_equals",
            args_with_path(&["--fail-on="], &fixture.valid, &[]),
        ),
        (
            "invalid_level_trailing_space",
            args_with_path(&["--fail-on", "high "], &fixture.valid, &[]),
        ),
        (
            "invalid_level_leading_space",
            args_with_path(&["--fail-on", " high"], &fixture.valid, &[]),
        ),
        (
            "invalid_level_numeric",
            args_with_path(&["--fail-on", "0"], &fixture.valid, &[]),
        ),
        (
            "invalid_level_non_ascii",
            args_with_path(&["--fail-on", non_ascii], &fixture.valid, &[]),
        ),
        (
            "malformed_unknown_flag",
            args_with_path(&["--fail-on-high"], &fixture.valid, &[]),
        ),
        (
            "malformed_underscore_option",
            args_with_path(&["--fail_on=high"], &fixture.valid, &[]),
        ),
        (
            "malformed_short_flag",
            args_with_path(&["-f", "high"], &fixture.valid, &[]),
        ),
        (
            "malformed_double_equals",
            args_with_path(&["--fail-on==high"], &fixture.valid, &[]),
        ),
        (
            "malformed_extra_equals",
            args_with_path(&["--fail-on=high=extra"], &fixture.valid, &[]),
        ),
        (
            "malformed_option_marker",
            args_with_path(&[marker_flag.as_str()], &fixture.valid, &[]),
        ),
        (
            "malformed_allow_equals_value",
            args_with_path(&["--allow-incomplete=high"], &fixture.valid, &[]),
        ),
        (
            "missing_value_only_option",
            vec![OsString::from("scan"), OsString::from("--fail-on")],
        ),
        (
            "missing_value_after_path",
            args_with_path(&[], &fixture.valid, &["--fail-on"]),
        ),
        (
            "missing_value_before_allow_flag",
            args_with_path(&["--fail-on", "--allow-incomplete"], &fixture.valid, &[]),
        ),
        (
            "missing_value_before_separator",
            args_with_path(&["--fail-on", "--"], &fixture.valid, &[]),
        ),
        (
            "empty_path_plain",
            vec![OsString::from("scan"), OsString::from("")],
        ),
        (
            "empty_path_with_fail_on",
            args_with_path(&["--fail-on", "high"], Path::new(""), &[]),
        ),
        (
            "empty_path_after_separator",
            vec![
                OsString::from("scan"),
                OsString::from("--"),
                OsString::from(""),
            ],
        ),
        (
            "help_with_fail_on",
            vec![
                OsString::from("scan"),
                OsString::from("--help"),
                OsString::from("--fail-on"),
                OsString::from("high"),
            ],
        ),
        (
            "fail_on_with_help",
            vec![
                OsString::from("scan"),
                OsString::from("--fail-on=high"),
                OsString::from("--help"),
            ],
        ),
        (
            "path_with_help",
            args_with_path(&[], &fixture.valid, &["--help"]),
        ),
    ];

    for (case_id, args) in cases {
        let output = run_veilrag(args, None)?;
        assert_usage_error(case_id, &output, &usage, &fixture.valid_text);
    }
    fixture.assert_unchanged("invalid_fail_on_options")?;
    Ok(())
}

#[test]
fn scan_rejects_missing_path_duplicates_and_extra_options() -> Result<(), Box<dyn Error>> {
    let fixture = build_option_fixture("duplicate-fail-on-options")?;
    let usage = static_scan_usage()?;
    let cases = [
        (
            "missing_path_with_fail_on",
            vec![
                OsString::from("scan"),
                OsString::from("--fail-on"),
                OsString::from("high"),
            ],
        ),
        (
            "missing_path_with_equals",
            vec![OsString::from("scan"), OsString::from("--fail-on=high")],
        ),
        (
            "missing_path_with_allow",
            vec![OsString::from("scan"), OsString::from("--allow-incomplete")],
        ),
        (
            "extra_positional_after_option",
            args_with_path(&["--fail-on", "high"], &fixture.valid, &["extra"]),
        ),
        (
            "extra_positional_before_option",
            args_with_path(&[], &fixture.valid, &["extra", "--fail-on", "high"]),
        ),
        (
            "duplicate_fail_on_same_separated",
            args_with_path(
                &["--fail-on", "high", "--fail-on", "high"],
                &fixture.valid,
                &[],
            ),
        ),
        (
            "duplicate_fail_on_conflicting_separated",
            args_with_path(
                &["--fail-on", "high", "--fail-on", "low"],
                &fixture.valid,
                &[],
            ),
        ),
        (
            "duplicate_fail_on_equals",
            args_with_path(
                &["--fail-on=high", "--fail-on=critical"],
                &fixture.valid,
                &[],
            ),
        ),
        (
            "duplicate_fail_on_mixed_forms",
            args_with_path(&["--fail-on", "high", "--fail-on=low"], &fixture.valid, &[]),
        ),
        (
            "duplicate_fail_on_after_path",
            args_with_path(
                &[],
                &fixture.valid,
                &["--fail-on", "high", "--fail-on", "low"],
            ),
        ),
        (
            "duplicate_fail_on_straddling_path",
            args_with_path(&["--fail-on", "high"], &fixture.valid, &["--fail-on=low"]),
        ),
        (
            "duplicate_fail_on_with_allow",
            args_with_path(
                &["--allow-incomplete", "--fail-on", "high", "--fail-on=low"],
                &fixture.valid,
                &[],
            ),
        ),
        (
            "duplicate_allow_incomplete_before",
            args_with_path(
                &["--allow-incomplete", "--allow-incomplete"],
                &fixture.valid,
                &[],
            ),
        ),
        (
            "duplicate_allow_incomplete_after",
            args_with_path(
                &[],
                &fixture.valid,
                &["--allow-incomplete", "--allow-incomplete"],
            ),
        ),
        (
            "duplicate_allow_incomplete_straddling",
            args_with_path(
                &["--allow-incomplete"],
                &fixture.valid,
                &["--allow-incomplete"],
            ),
        ),
    ];

    for (case_id, args) in cases {
        let output = run_veilrag(args, None)?;
        assert_usage_error(case_id, &output, &usage, &fixture.valid_text);
    }
    fixture.assert_unchanged("missing_duplicate_extra_options")?;
    Ok(())
}

#[test]
fn scan_invalid_root_stays_exit_two_with_allow_incomplete_and_threshold()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("invalid-root-allow")?;
    let missing = temp.join(&format!("{PARENT_MARKER}/{FILENAME_MARKER}_missing.txt"));
    let missing_text = missing.to_string_lossy().into_owned();
    let before = snapshot_tree(temp.path())?;
    let cases = [
        ("without_allow", args_with_path(&[], &missing, &[])),
        (
            "allow_absent_before",
            args_with_path(&["--allow-incomplete"], &missing, &[]),
        ),
        (
            "allow_absent_after",
            args_with_path(&[], &missing, &["--allow-incomplete"]),
        ),
        (
            "allow_hit_before",
            args_with_path(&["--allow-incomplete", "--fail-on", "high"], &missing, &[]),
        ),
        (
            "allow_hit_before_reverse",
            args_with_path(&["--fail-on=HiGh", "--allow-incomplete"], &missing, &[]),
        ),
        (
            "allow_hit_after",
            args_with_path(&[], &missing, &["--allow-incomplete", "--fail-on", "high"]),
        ),
        (
            "allow_miss_before",
            args_with_path(
                &["--fail-on", "critical", "--allow-incomplete"],
                &missing,
                &[],
            ),
        ),
    ];

    for (name, args) in cases {
        let output = run_veilrag(args, None)?;
        let case_id = format!("invalid_root_{name}");
        assert_exit_code(&case_id, &output, 2);
        assert_stream_empty(&case_id, "stdout", &output.stdout);
        assert_stream_eq(&case_id, "stderr", &output.stderr, INVALID_ROOT_ERROR);
        assert_no_markers(&case_id, "stdout", &output.stdout, &missing_text);
        assert_no_markers(&case_id, "stderr", &output.stderr, &missing_text);
    }
    assert_snapshot_eq("invalid_root_allow", &before, &snapshot_tree(temp.path())?);
    Ok(())
}

#[test]
fn scan_complete_threshold_forms_positions_and_mixed_case_preserve_counts()
-> Result<(), Box<dyn Error>> {
    let fixture = build_complete_fixture("complete-threshold-forms", "ID 12345678Z\n")?;
    let expected = Summary {
        discovered: 1,
        analyzed: 1,
        dni: 1,
        total: 1,
        ..Summary::complete()
    }
    .render();
    let levels = [
        ("low", "lOw", 1),
        ("medium", "mEdIuM", 1),
        ("high", "hIgH", 1),
        ("critical", "cRiTiCaL", 0),
    ];

    let no_threshold = scan_fixture(&[], &fixture.path, &[])?;
    assert_complete_scan(
        "complete_dni_no_threshold",
        &no_threshold,
        0,
        &expected,
        &fixture.path_text,
    );

    let readme_path_first = scan_fixture(&[], &fixture.path, &["--fail-on", "high"])?;
    assert_complete_scan(
        "complete_dni_readme_path_first",
        &readme_path_first,
        1,
        &expected,
        &fixture.path_text,
    );

    let before_path = scan_fixture(&["--fail-on", "high"], &fixture.path, &[])?;
    assert_complete_scan(
        "complete_dni_before_path",
        &before_path,
        1,
        &expected,
        &fixture.path_text,
    );

    for (level, mixed, code) in levels {
        let before_separated = scan_fixture(&["--fail-on", mixed], &fixture.path, &[])?;
        assert_complete_scan(
            &format!("complete_dni_{level}_before_separated_mixed"),
            &before_separated,
            code,
            &expected,
            &fixture.path_text,
        );

        let equals_before = format!("--fail-on={mixed}");
        let before_equals = scan_fixture(&[equals_before.as_str()], &fixture.path, &[])?;
        assert_complete_scan(
            &format!("complete_dni_{level}_before_equals_mixed"),
            &before_equals,
            code,
            &expected,
            &fixture.path_text,
        );

        let after_separated = scan_fixture(&[], &fixture.path, &["--fail-on", mixed])?;
        assert_complete_scan(
            &format!("complete_dni_{level}_after_separated_mixed"),
            &after_separated,
            code,
            &expected,
            &fixture.path_text,
        );

        let equals_after = format!("--fail-on={mixed}");
        let after_equals = scan_fixture(&[], &fixture.path, &[equals_after.as_str()])?;
        assert_complete_scan(
            &format!("complete_dni_{level}_after_equals_mixed"),
            &after_equals,
            code,
            &expected,
            &fixture.path_text,
        );
    }

    fixture.assert_unchanged("complete_threshold_forms")?;
    Ok(())
}

#[test]
fn scan_complete_zero_findings_any_threshold_exits_zero_and_preserves_counts()
-> Result<(), Box<dyn Error>> {
    let fixture = build_complete_fixture("complete-zero-findings", "ID 12345678A\n")?;
    let expected = Summary {
        discovered: 1,
        analyzed: 1,
        ..Summary::complete()
    }
    .render();
    let cases = [
        ("no_threshold", args_with_path(&[], &fixture.path, &[]), 0),
        (
            "low_before",
            args_with_path(&["--fail-on", "low"], &fixture.path, &[]),
            0,
        ),
        (
            "low_equals_after",
            args_with_path(&[], &fixture.path, &["--fail-on=LoW"]),
            0,
        ),
        (
            "high_before_mixed",
            args_with_path(&["--fail-on", "hIgH"], &fixture.path, &[]),
            0,
        ),
        (
            "critical_after",
            args_with_path(&[], &fixture.path, &["--fail-on", "critical"]),
            0,
        ),
    ];

    for (name, args, code) in cases {
        let output = run_veilrag(args, None)?;
        let case_id = format!("complete_zero_{name}");
        assert_complete_scan(&case_id, &output, code, &expected, &fixture.path_text);
    }
    fixture.assert_unchanged("complete_zero_findings")?;
    Ok(())
}

#[test]
fn scan_complete_detector_severity_boundaries_preserve_counts() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("complete-severities")?;
    let levels = [
        ("low", "lOw"),
        ("medium", "mEdIuM"),
        ("high", "hIgH"),
        ("critical", "cRiTiCaL"),
    ];
    let layout: [(&str, &str, Summary, [i32; 4]); 6] = [
        (
            "dni",
            "DNI: 12345678Z\n",
            Summary {
                discovered: 1,
                analyzed: 1,
                dni: 1,
                total: 1,
                ..Summary::complete()
            },
            [1, 1, 1, 0],
        ),
        (
            "nie",
            "NIE: X1234567L\n",
            Summary {
                discovered: 1,
                analyzed: 1,
                nie: 1,
                total: 1,
                ..Summary::complete()
            },
            [1, 1, 1, 0],
        ),
        (
            "email",
            "Email: alice@example.com\n",
            Summary {
                discovered: 1,
                analyzed: 1,
                email: 1,
                total: 1,
                ..Summary::complete()
            },
            [1, 1, 0, 0],
        ),
        (
            "phone",
            "Phone: +34 612 345 678\n",
            Summary {
                discovered: 1,
                analyzed: 1,
                spanish_phone: 1,
                total: 1,
                ..Summary::complete()
            },
            [1, 1, 0, 0],
        ),
        (
            "iban",
            "IBAN: ES91 2100 0418 4502 0005 1332\n",
            Summary {
                discovered: 1,
                analyzed: 1,
                iban: 1,
                total: 1,
                ..Summary::complete()
            },
            [1, 1, 1, 1],
        ),
        (
            "card",
            "Card: 4532 0151 1283 0366\n",
            Summary {
                discovered: 1,
                analyzed: 1,
                payment_card: 1,
                total: 1,
                ..Summary::complete()
            },
            [1, 1, 1, 1],
        ),
    ];

    let mut fixtures = Vec::new();
    for (name, body, summary, codes) in layout {
        let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}_{name}.txt");
        let bytes = format!("marker={CONTENT_MARKER}\n{body}").into_bytes();
        let path = temp.write(&relative, &bytes)?;
        let path_text = path.to_string_lossy().into_owned();
        fixtures.push((name, path, path_text, bytes, summary.render(), codes));
    }
    let before = snapshot_tree(temp.path())?;

    for (name, path, path_text, bytes, expected_stdout, expected_codes) in &fixtures {
        for (index, &(level, mixed)) in levels.iter().enumerate() {
            let args = args_with_path(&["--fail-on", mixed], path, &[]);
            let output = run_veilrag(args, None)?;
            let case_id = format!("complete_severity_{name}_{level}");
            assert_complete_scan(
                &case_id,
                &output,
                expected_codes[index],
                expected_stdout,
                path_text,
            );
        }
        assert_bytes_unchanged("complete_severity_fixture", path, bytes)?;
    }
    let after = snapshot_tree(temp.path())?;
    assert_snapshot_eq("complete_severity_matrix", &before, &after);
    Ok(())
}

#[test]
fn scan_complete_with_allow_incomplete_preserves_summary_and_threshold_exit()
-> Result<(), Box<dyn Error>> {
    let fixture = build_complete_fixture("complete-allow-incomplete", "ID 12345678Z\n")?;
    let expected = Summary {
        discovered: 1,
        analyzed: 1,
        dni: 1,
        total: 1,
        ..Summary::complete()
    }
    .render();
    let cases = [
        (
            "allow_absent_before",
            args_with_path(&["--allow-incomplete"], &fixture.path, &[]),
            0,
        ),
        (
            "allow_absent_after",
            args_with_path(&[], &fixture.path, &["--allow-incomplete"]),
            0,
        ),
        (
            "allow_hit_before",
            args_with_path(
                &["--allow-incomplete", "--fail-on", "high"],
                &fixture.path,
                &[],
            ),
            1,
        ),
        (
            "allow_hit_before_reverse",
            args_with_path(
                &["--fail-on=HiGh", "--allow-incomplete"],
                &fixture.path,
                &[],
            ),
            1,
        ),
        (
            "allow_hit_after",
            args_with_path(
                &[],
                &fixture.path,
                &["--allow-incomplete", "--fail-on", "high"],
            ),
            1,
        ),
        (
            "allow_hit_after_reverse",
            args_with_path(
                &[],
                &fixture.path,
                &["--fail-on=HiGh", "--allow-incomplete"],
            ),
            1,
        ),
        (
            "allow_miss_critical",
            args_with_path(
                &["--allow-incomplete", "--fail-on", "critical"],
                &fixture.path,
                &[],
            ),
            0,
        ),
    ];

    for (name, args, code) in cases {
        let output = run_veilrag(args, None)?;
        let case_id = format!("complete_allow_{name}");
        assert_complete_scan(&case_id, &output, code, &expected, &fixture.path_text);
    }
    fixture.assert_unchanged("complete_allow_incomplete")?;
    Ok(())
}

#[derive(Clone, Copy)]
enum MixedSibling {
    Unsupported,
    InvalidUtf8,
}

struct MixedTree {
    temp: TempDir,
    root: PathBuf,
    root_text: String,
    expected_stdout: String,
    expected_stderr: &'static str,
}

impl MixedTree {
    fn snapshot(&self) -> Result<TreeSnapshot, Box<dyn Error>> {
        snapshot_tree(self.temp.path())
    }
}

fn build_mixed_tree(label: &str, sibling: MixedSibling) -> Result<MixedTree, Box<dyn Error>> {
    let temp = TempDir::new(label)?;
    let readable_relative = format!("{PARENT_MARKER}/root/readable/{FILENAME_MARKER}_hit.txt");
    let readable_bytes = format!("marker={CONTENT_MARKER}\nID 12345678Z\n").into_bytes();
    temp.write(&readable_relative, &readable_bytes)?;

    let (sibling_relative, sibling_bytes, unreadable, unsupported, warning) = match sibling {
        MixedSibling::Unsupported => (
            format!("{PARENT_MARKER}/root/unsupported/{FILENAME_MARKER}_notes.bin"),
            format!("marker={CONTENT_MARKER}\nID 00123456S\n").into_bytes(),
            0usize,
            1usize,
            "Warning: incomplete scan - unsupported file.\n",
        ),
        MixedSibling::InvalidUtf8 => {
            let mut bytes = format!("marker={CONTENT_MARKER}\nID 00123456S\n").into_bytes();
            bytes.push(0xFF);
            (
                format!("{PARENT_MARKER}/root/binary/{FILENAME_MARKER}_bad.txt"),
                bytes,
                1usize,
                0usize,
                "Warning: incomplete scan - unreadable file.\n",
            )
        }
    };
    temp.write(&sibling_relative, &sibling_bytes)?;

    let root = temp.join(&format!("{PARENT_MARKER}/root"));
    let root_text = root.to_string_lossy().into_owned();
    let expected_stdout = Summary {
        discovered: 2,
        analyzed: 1,
        review: 1,
        unreadable,
        unsupported,
        dni: 1,
        total: 1,
        ..Summary::incomplete()
    }
    .render();
    Ok(MixedTree {
        temp,
        root,
        root_text,
        expected_stdout,
        expected_stderr: warning,
    })
}

fn assert_mixed_scan(case_id: &str, output: &RunOutput, expected_code: i32, tree: &MixedTree) {
    assert_exit_code(case_id, output, expected_code);
    assert_stream_eq(case_id, "stdout", &output.stdout, &tree.expected_stdout);
    assert_stream_eq(case_id, "stderr", &output.stderr, tree.expected_stderr);
    assert_no_markers(case_id, "stdout", &output.stdout, &tree.root_text);
    assert_no_markers(case_id, "stderr", &output.stderr, &tree.root_text);
}

fn exercise_mixed_default(label: &str, sibling: MixedSibling) -> Result<(), Box<dyn Error>> {
    let tree = build_mixed_tree(label, sibling)?;
    let before = tree.snapshot()?;
    let cases = [
        ("default_absent", args_with_path(&[], &tree.root, &[]), 3),
        (
            "default_hit",
            args_with_path(&["--fail-on", "high"], &tree.root, &[]),
            3,
        ),
        (
            "default_hit_path_first",
            args_with_path(&[], &tree.root, &["--fail-on=HIGH"]),
            3,
        ),
        (
            "default_miss",
            args_with_path(&["--fail-on", "critical"], &tree.root, &[]),
            3,
        ),
        (
            "default_miss_path_first",
            args_with_path(&[], &tree.root, &["--fail-on=critical"]),
            3,
        ),
    ];
    for (name, args, code) in cases {
        let output = run_veilrag(args, None)?;
        let case_id = format!("{label}_{name}");
        assert_mixed_scan(&case_id, &output, code, &tree);
    }
    assert_snapshot_eq(label, &before, &tree.snapshot()?);
    Ok(())
}

fn exercise_mixed_allow_hit(label: &str, sibling: MixedSibling) -> Result<(), Box<dyn Error>> {
    let tree = build_mixed_tree(label, sibling)?;
    let before = tree.snapshot()?;
    let cases = [
        (
            "allow_hit_before_allow_first",
            args_with_path(
                &["--allow-incomplete", "--fail-on", "high"],
                &tree.root,
                &[],
            ),
            1,
        ),
        (
            "allow_hit_before_fail_first",
            args_with_path(
                &["--fail-on", "high", "--allow-incomplete"],
                &tree.root,
                &[],
            ),
            1,
        ),
        (
            "allow_hit_before_equals_mixed",
            args_with_path(&["--allow-incomplete", "--fail-on=HiGh"], &tree.root, &[]),
            1,
        ),
        (
            "allow_hit_before_reverse_equals_mixed",
            args_with_path(&["--fail-on=hIgH", "--allow-incomplete"], &tree.root, &[]),
            1,
        ),
        (
            "allow_hit_after_allow_first",
            args_with_path(
                &[],
                &tree.root,
                &["--allow-incomplete", "--fail-on", "high"],
            ),
            1,
        ),
        (
            "allow_hit_after_fail_first",
            args_with_path(
                &[],
                &tree.root,
                &["--fail-on", "high", "--allow-incomplete"],
            ),
            1,
        ),
        (
            "allow_hit_after_equals_mixed",
            args_with_path(&[], &tree.root, &["--fail-on=HIGH", "--allow-incomplete"]),
            1,
        ),
    ];
    for (name, args, code) in cases {
        let output = run_veilrag(args, None)?;
        let case_id = format!("{label}_{name}");
        assert_mixed_scan(&case_id, &output, code, &tree);
    }
    assert_snapshot_eq(label, &before, &tree.snapshot()?);
    Ok(())
}

fn exercise_mixed_allow_miss_and_absent(
    label: &str,
    sibling: MixedSibling,
) -> Result<(), Box<dyn Error>> {
    let tree = build_mixed_tree(label, sibling)?;
    let before = tree.snapshot()?;
    let cases = [
        (
            "allow_miss_before",
            args_with_path(
                &["--allow-incomplete", "--fail-on", "critical"],
                &tree.root,
                &[],
            ),
            0,
        ),
        (
            "allow_miss_before_reverse",
            args_with_path(
                &["--fail-on=CrItIcAl", "--allow-incomplete"],
                &tree.root,
                &[],
            ),
            0,
        ),
        (
            "allow_miss_before_equals_reverse",
            args_with_path(
                &["--allow-incomplete", "--fail-on=cRiTiCaL"],
                &tree.root,
                &[],
            ),
            0,
        ),
        (
            "allow_miss_after",
            args_with_path(
                &[],
                &tree.root,
                &["--allow-incomplete", "--fail-on", "critical"],
            ),
            0,
        ),
        (
            "allow_miss_after_reverse",
            args_with_path(
                &[],
                &tree.root,
                &["--fail-on=critical", "--allow-incomplete"],
            ),
            0,
        ),
        (
            "allow_absent_before",
            args_with_path(&["--allow-incomplete"], &tree.root, &[]),
            0,
        ),
        (
            "allow_absent_after",
            args_with_path(&[], &tree.root, &["--allow-incomplete"]),
            0,
        ),
    ];
    for (name, args, code) in cases {
        let output = run_veilrag(args, None)?;
        let case_id = format!("{label}_{name}");
        assert_mixed_scan(&case_id, &output, code, &tree);
    }
    assert_snapshot_eq(label, &before, &tree.snapshot()?);
    Ok(())
}

#[test]
fn scan_mixed_unsupported_directory_default_incomplete_overrides_threshold_hit_miss_and_absent()
-> Result<(), Box<dyn Error>> {
    exercise_mixed_default("mixed_unsupported_default", MixedSibling::Unsupported)
}

#[test]
fn scan_mixed_unsupported_directory_allow_incomplete_hit_returns_one() -> Result<(), Box<dyn Error>>
{
    exercise_mixed_allow_hit("mixed_unsupported_allow_hit", MixedSibling::Unsupported)
}

#[test]
fn scan_mixed_unsupported_directory_allow_incomplete_miss_and_absent_return_zero()
-> Result<(), Box<dyn Error>> {
    exercise_mixed_allow_miss_and_absent("mixed_unsupported_allow_miss", MixedSibling::Unsupported)
}

#[test]
fn scan_mixed_invalid_utf8_directory_default_incomplete_overrides_threshold_hit_miss_and_absent()
-> Result<(), Box<dyn Error>> {
    exercise_mixed_default("mixed_invalid_utf8_default", MixedSibling::InvalidUtf8)
}

#[test]
fn scan_mixed_invalid_utf8_directory_allow_incomplete_hit_returns_one() -> Result<(), Box<dyn Error>>
{
    exercise_mixed_allow_hit("mixed_invalid_utf8_allow_hit", MixedSibling::InvalidUtf8)
}

#[test]
fn scan_mixed_invalid_utf8_directory_allow_incomplete_miss_and_absent_return_zero()
-> Result<(), Box<dyn Error>> {
    exercise_mixed_allow_miss_and_absent("mixed_invalid_utf8_allow_miss", MixedSibling::InvalidUtf8)
}
