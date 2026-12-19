#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::any::Any;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use common::{RunOutput, TempDir, assert_bytes_unchanged, run_veilrag};

const TRUNCATION_LIMIT: usize = 10 * 1024 * 1024;

const SCAN_USAGE: &str =
    "Usage: veilrag scan [--fail-on <level>] [--allow-incomplete] [--] <path>\n";
const INVALID_ROOT_ERROR: &str = "Error: invalid scan root.\n";
const INTERNAL_ERROR: &str = "Error: internal failure.\n";
const WARNING_SYNTAX: &str = "Warning: incomplete scan - structured syntax error.\n";
const WARNING_DEPTH: &str = "Warning: incomplete scan - JSON nesting limit exceeded.\n";
const WARNING_TRUNCATED: &str = "Warning: incomplete scan - truncated file.\n";

const CSV_CONTENT_MARKER: &str = "SYNTH_CONTENT_MARKER_T094_PRIV_CSV_7A1C";
const JSON_CONTENT_MARKER: &str = "SYNTH_CONTENT_MARKER_T094_PRIV_JSON_8B2D";
const DOTENV_LITERAL_MARKER: &str = "SYNTH_CONTENT_MARKER_T094_PRIV_DOTENV_LITERAL_3C4E";
const DOTENV_SUFFIX_MARKER: &str = "SYNTH_CONTENT_MARKER_T094_PRIV_DOTENV_SUFFIX_6F5A";
const MALFORMED_CONTENT_MARKER: &str = "SYNTH_CONTENT_MARKER_T094_PRIV_MALFORMED_1D7B";
const MALFORMED_TAIL_MARKER: &str = "SYNTH_CONTENT_MARKER_T094_PRIV_MALFORMED_TAIL_9E2C";
const DEPTH_CONTENT_MARKER: &str = "SYNTH_CONTENT_MARKER_T094_PRIV_DEPTH_4A8D";
const DEPTH_TAIL_MARKER: &str = "SYNTH_CONTENT_MARKER_T094_PRIV_DEPTH_TAIL_2F6E";
const TRUNCATED_CONTENT_MARKER: &str = "SYNTH_CONTENT_MARKER_T094_PRIV_TRUNC_5C3A";
const TRUNCATED_TAIL_MARKER: &str = "SYNTH_CONTENT_MARKER_T094_PRIV_TRUNC_TAIL_8D1F";
const THRESHOLD_CONTENT_MARKER: &str = "SYNTH_CONTENT_MARKER_T094_PRIV_THRESHOLD_7E4B";
const DASH_CONTENT_MARKER: &str = "SYNTH_CONTENT_MARKER_T094_PRIV_DASH_2A9C";
const BARE_DASH_CONTENT_MARKER: &str = "SYNTH_CONTENT_MARKER_T094_PRIV_BARE_DASH_5F1D";
const ERROR_CONTENT_MARKER: &str = "SYNTH_CONTENT_MARKER_T094_PRIV_ERROR_6B3E";
const EXIT4_CONTENT_MARKER: &str = "SYNTH_CONTENT_MARKER_T094_PRIV_EXIT4_1C7D";
const FILENAME_MARKER: &str = "SYNTH_FILENAME_MARKER_T094_PRIV_9B2E";
const PARENT_MARKER: &str = "SYNTH_PARENT_MARKER_T094_PRIV_4D8F";
const ARG_MARKER: &str = "SYNTH_ARG_MARKER_T094_PRIV_2C6A";

const DNI_VALUE: &str = "12345678Z";
const NIE_VALUE: &str = "X1234567L";
const EMAIL_VALUE: &str = "alice@example.com";
const PHONE_VALUE: &str = "+34 612 345 678";
const IBAN_VALUE: &str = "ES91 2100 0418 4502 0005 1332";
const CARD_VALUE: &str = "4532 0151 1283 0366";
const CIF_VALUE: &str = "A12345674";
const NIF_VALUE: &str = "K1234567L";
const NUSS_VALUE: &str = "011234567884";
const DETECTOR_MARKERS: [&str; 9] = [
    DNI_VALUE,
    NIE_VALUE,
    EMAIL_VALUE,
    PHONE_VALUE,
    IBAN_VALUE,
    CARD_VALUE,
    CIF_VALUE,
    NIF_VALUE,
    NUSS_VALUE,
];

fn inline_all_nine() -> String {
    format!(
        "{DNI_VALUE}, {NIE_VALUE}, {EMAIL_VALUE}, {PHONE_VALUE}, {IBAN_VALUE}, {CARD_VALUE}, {CIF_VALUE}, {NIF_VALUE}, {NUSS_VALUE}"
    )
}

fn csv_all_nine(marker: &str) -> String {
    let inline = inline_all_nine();
    format!(
        "name,note\n\"marker\",\"{marker}\"\n\"ids\",\"{inline}\"\n\"multiline\",\"line one\nline two {marker}\"\n"
    )
}

fn json_all_nine(marker: &str) -> String {
    format!(
        "{{\n  \"{marker}_key\": \"{marker}\",\n  \"dni\": \"{DNI_VALUE}\",\n  \"nie\": \"{NIE_VALUE}\",\n  \"email\": \"{EMAIL_VALUE}\",\n  \"phone\": \"{PHONE_VALUE}\",\n  \"iban\": \"{IBAN_VALUE}\",\n  \"card\": \"{CARD_VALUE}\",\n  \"cif\": \"{CIF_VALUE}\",\n  \"nif\": \"{NIF_VALUE}\",\n  \"nuss\": \"{NUSS_VALUE}\"\n}}\n"
    )
}

fn dotenv_all_nine(marker: &str) -> String {
    format!(
        "# comment {marker}_COMMENT\nUNQUOTED={DNI_VALUE}\nQUOTED=\"{NIE_VALUE}, {EMAIL_VALUE}, {PHONE_VALUE}\"\nSINGLE='{IBAN_VALUE}, {CARD_VALUE}'\nENTITIES=\"{CIF_VALUE}, {NIF_VALUE}, {NUSS_VALUE}\"\nMARKER={marker}\nEMPTY=\n"
    )
}

fn expected_summary(
    discovered: usize,
    analyzed: usize,
    truncated: usize,
    per_detector: usize,
    complete: bool,
) -> String {
    let review = discovered.saturating_sub(analyzed);
    let total = per_detector * 9;
    let status = if complete { "COMPLETE" } else { "INCOMPLETE" };
    format!(
        concat!(
            "Files discovered: {}\n",
            "Files analyzed: {}\n",
            "Files requiring review: {}\n",
            "Files unreadable: 0\n",
            "Files unsupported: 0\n",
            "Files truncated: {}\n",
            "DNI: {}\n",
            "Email: {}\n",
            "Spanish phone: {}\n",
            "IBAN: {}\n",
            "NIE: {}\n",
            "Payment card: {}\n",
            "CIF: {}\n",
            "NIF: {}\n",
            "NUSS: {}\n",
            "Total findings: {}\n",
            "Status: {}\n",
        ),
        discovered,
        analyzed,
        review,
        truncated,
        per_detector,
        per_detector,
        per_detector,
        per_detector,
        per_detector,
        per_detector,
        per_detector,
        per_detector,
        per_detector,
        total,
        status,
    )
}

fn marker_list<'a>(content_marker: &'a str, extra: &[&'a str]) -> Vec<&'a str> {
    let mut markers = Vec::with_capacity(13 + extra.len());
    markers.push(content_marker);
    markers.push(FILENAME_MARKER);
    markers.push(PARENT_MARKER);
    markers.push(ARG_MARKER);
    markers.extend(DETECTOR_MARKERS);
    markers.extend_from_slice(extra);
    markers
}

fn assert_no_markers(case_id: &str, channel: &str, rendered: &str, markers: &[&str]) {
    for (index, marker) in markers.iter().enumerate() {
        assert!(
            !rendered.contains(marker),
            "privacy leak in case={case_id} channel={channel} marker_index={index}"
        );
    }
}

fn assert_private_streams(case_id: &str, output: &RunOutput, path_text: &str, markers: &[&str]) {
    let mut all_markers: Vec<&str> = markers.to_vec();
    if !path_text.is_empty() {
        all_markers.push(path_text);
    }
    assert_no_markers(case_id, "stdout", &output.stdout, &all_markers);
    assert_no_markers(case_id, "stderr", &output.stderr, &all_markers);
}

fn assert_exit_code(case_id: &str, output: &RunOutput, expected: i32) {
    assert!(
        output.code == Some(expected),
        "unexpected exit code in case={case_id}"
    );
}

fn assert_stream_eq(case_id: &str, channel: &str, actual: &str, expected: &str) {
    assert!(
        actual == expected,
        "unexpected output in case={case_id} channel={channel}"
    );
}

fn assert_scan_result(
    case_id: &str,
    output: &RunOutput,
    expected_code: i32,
    expected_stdout: &str,
    expected_stderr: &str,
    path_text: &str,
    markers: &[&str],
) {
    assert_exit_code(case_id, output, expected_code);
    assert_stream_eq(case_id, "stdout", &output.stdout, expected_stdout);
    assert_stream_eq(case_id, "stderr", &output.stderr, expected_stderr);
    assert_private_streams(case_id, output, path_text, markers);
}

type TreeSnapshot = Vec<(String, Option<Vec<u8>>)>;

fn collect_tree(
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
            collect_tree(root, &path, entries)?;
        } else {
            entries.push((relative, Some(fs::read(&path)?)));
        }
    }
    Ok(())
}

fn snapshot_tree(root: &Path) -> Result<TreeSnapshot, Box<dyn Error>> {
    let mut entries = Vec::new();
    collect_tree(root, root, &mut entries)?;
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(entries)
}

fn assert_tree_unchanged(
    case_id: &str,
    before: &TreeSnapshot,
    root: &Path,
) -> Result<(), Box<dyn Error>> {
    let after = snapshot_tree(root)?;
    assert!(
        before == &after,
        "input tree names or bytes changed in case={case_id}"
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn exercise_incomplete_file(
    case_id: &str,
    temp_label: &str,
    relative: &str,
    content: &str,
    content_marker: &str,
    extra_markers: &[&str],
    warning: &str,
    expected_stdout: &str,
) -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new(temp_label)?;
    let path = temp.write(relative, content.as_bytes())?;
    let path_text = path.to_string_lossy().into_owned();
    let before = snapshot_tree(temp.path())?;
    let markers = marker_list(content_marker, extra_markers);
    let path_os = path.as_os_str().to_os_string();
    let cases: [(&str, Vec<OsString>, i32); 4] = [
        ("default", vec![OsString::from("scan"), path_os.clone()], 3),
        (
            "threshold_without_allow",
            vec![
                OsString::from("scan"),
                OsString::from("--fail-on"),
                OsString::from("high"),
                path_os.clone(),
            ],
            3,
        ),
        (
            "allow_only",
            vec![
                OsString::from("scan"),
                OsString::from("--allow-incomplete"),
                path_os.clone(),
            ],
            0,
        ),
        (
            "allow_threshold_hit",
            vec![
                OsString::from("scan"),
                OsString::from("--allow-incomplete"),
                OsString::from("--fail-on=HiGh"),
                path_os,
            ],
            1,
        ),
    ];

    for (name, args, expected_code) in cases {
        let output = run_veilrag(args, None)?;
        let invocation_id = format!("{case_id}_{name}");
        assert_scan_result(
            &invocation_id,
            &output,
            expected_code,
            expected_stdout,
            warning,
            &path_text,
            &markers,
        );
        assert_bytes_unchanged(&invocation_id, &path, content.as_bytes())?;
        assert_tree_unchanged(&invocation_id, &before, temp.path())?;
    }
    Ok(())
}

fn panic_message(payload: &(dyn Any + Send)) -> Result<String, Box<dyn Error>> {
    if let Some(text) = payload.downcast_ref::<&str>() {
        return Ok((*text).to_owned());
    }
    if let Some(text) = payload.downcast_ref::<String>() {
        return Ok(text.clone());
    }
    Err("unexpected panic payload type".into())
}

fn run_with_unwritable_stdout<I, S>(
    input_path: &Path,
    sink_path: &Path,
    args: I,
) -> Result<RunOutput, Box<dyn Error>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut command = unwritable_stdout_command(input_path, sink_path, args)?;
    let mut child = command.stderr(Stdio::piped()).spawn()?;
    let mut stderr_bytes = Vec::new();
    if let Some(mut stderr) = child.stderr.take() {
        stderr.read_to_end(&mut stderr_bytes)?;
    }
    let status = child.wait()?;
    Ok(RunOutput {
        code: status.code(),
        stdout: String::new(),
        stderr: String::from_utf8(stderr_bytes)?,
    })
}

#[cfg(target_os = "linux")]
fn unwritable_stdout_command<I, S>(
    _input_path: &Path,
    _sink_path: &Path,
    args: I,
) -> Result<Command, Box<dyn Error>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    // Rust stdout treats EBADF as success, so a read-only file descriptor is
    // not enough on Unix. Writing to /dev/full fails with ENOSPC instead.
    let full_stdout = fs::OpenOptions::new().write(true).open("/dev/full")?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_veilrag"));
    command.args(args).stdout(Stdio::from(full_stdout));
    Ok(command)
}

#[cfg(windows)]
fn unwritable_stdout_command<I, S>(
    input_path: &Path,
    _sink_path: &Path,
    args: I,
) -> Result<Command, Box<dyn Error>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    // A read-only handle rejects writes with an access error on Windows and
    // keeps the fixture bytes unchanged.
    let read_only_stdout = fs::File::open(input_path)?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_veilrag"));
    command.args(args).stdout(Stdio::from(read_only_stdout));
    Ok(command)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn unwritable_stdout_command<I, S>(
    _input_path: &Path,
    sink_path: &Path,
    args: I,
) -> Result<Command, Box<dyn Error>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    if let Ok(full_stdout) = fs::OpenOptions::new().write(true).open("/dev/full") {
        let mut command = Command::new(env!("CARGO_BIN_EXE_veilrag"));
        command.args(args).stdout(Stdio::from(full_stdout));
        return Ok(command);
    }
    // Without /dev/full, ignore SIGXFSZ and cap the file size limit at zero so
    // the binary's stdout write fails with EFBIG instead of succeeding.
    let sink = fs::File::create(sink_path)?;
    let mut command = Command::new("/bin/sh");
    command
        .arg("-c")
        .arg("trap '' XFSZ; ulimit -f 0 || exit 125; exec \"$0\" \"$@\"")
        .arg(env!("CARGO_BIN_EXE_veilrag"))
        .args(args)
        .stdout(Stdio::from(sink));
    Ok(command)
}

#[test]
fn t09_valid_csv_scan_is_private_and_preserves_input() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t09-privacy-csv")?;
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}.csv");
    let content = csv_all_nine(CSV_CONTENT_MARKER);
    let path = temp.write(&relative, content.as_bytes())?;
    let path_text = path.to_string_lossy().into_owned();
    let before = snapshot_tree(temp.path())?;

    let output = run_veilrag([OsStr::new("scan"), path.as_os_str()], None)?;
    let expected = expected_summary(1, 1, 0, 1, true);
    let markers = marker_list(CSV_CONTENT_MARKER, &[]);
    assert_scan_result("valid_csv", &output, 0, &expected, "", &path_text, &markers);
    assert_bytes_unchanged("valid_csv", &path, content.as_bytes())?;
    assert_tree_unchanged("valid_csv", &before, temp.path())?;
    Ok(())
}

#[test]
fn t09_valid_json_scan_is_private_and_preserves_input() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t09-privacy-json")?;
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}.json");
    let content = json_all_nine(JSON_CONTENT_MARKER);
    let path = temp.write(&relative, content.as_bytes())?;
    let path_text = path.to_string_lossy().into_owned();
    let before = snapshot_tree(temp.path())?;

    let output = run_veilrag([OsStr::new("scan"), path.as_os_str()], None)?;
    let expected = expected_summary(1, 1, 0, 1, true);
    let markers = marker_list(JSON_CONTENT_MARKER, &[]);
    assert_scan_result(
        "valid_json",
        &output,
        0,
        &expected,
        "",
        &path_text,
        &markers,
    );
    assert_bytes_unchanged("valid_json", &path, content.as_bytes())?;
    assert_tree_unchanged("valid_json", &before, temp.path())?;
    Ok(())
}

#[test]
fn t09_valid_dotenv_scan_is_private_and_preserves_input() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t09-privacy-dotenv")?;
    let root = temp.create_dir(PARENT_MARKER)?;
    let root_text = root.to_string_lossy().into_owned();
    let literal_content = dotenv_all_nine(DOTENV_LITERAL_MARKER);
    let suffix_content = dotenv_all_nine(DOTENV_SUFFIX_MARKER);
    let literal_path = temp.write(&format!("{PARENT_MARKER}/.env"), literal_content.as_bytes())?;
    let suffix_path = temp.write(
        &format!("{PARENT_MARKER}/{FILENAME_MARKER}.env"),
        suffix_content.as_bytes(),
    )?;
    let suffix_text = suffix_path.to_string_lossy().into_owned();
    let before = snapshot_tree(temp.path())?;

    let output = run_veilrag([OsStr::new("scan"), root.as_os_str()], None)?;
    let expected = expected_summary(2, 2, 0, 2, true);
    let markers = marker_list(DOTENV_LITERAL_MARKER, &[DOTENV_SUFFIX_MARKER]);
    assert_scan_result(
        "valid_dotenv",
        &output,
        0,
        &expected,
        "",
        &root_text,
        &markers,
    );
    assert_private_streams("valid_dotenv_suffix_path", &output, &suffix_text, &markers);
    assert_bytes_unchanged(
        "valid_dotenv_literal",
        &literal_path,
        literal_content.as_bytes(),
    )?;
    assert_bytes_unchanged(
        "valid_dotenv_suffix",
        &suffix_path,
        suffix_content.as_bytes(),
    )?;
    assert_tree_unchanged("valid_dotenv", &before, temp.path())?;
    Ok(())
}

#[test]
fn t09_malformed_csv_scan_is_private_and_preserves_input() -> Result<(), Box<dyn Error>> {
    let inline = inline_all_nine();
    let content = format!(
        "keep,\"{MALFORMED_CONTENT_MARKER}\"\nids,\"{inline}\"\nbroken,\"unterminated {MALFORMED_TAIL_MARKER}\n"
    );
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}.csv");
    let expected = expected_summary(1, 0, 0, 1, false);
    exercise_incomplete_file(
        "malformed_csv",
        "t09-privacy-malformed-csv",
        &relative,
        &content,
        MALFORMED_CONTENT_MARKER,
        &[MALFORMED_TAIL_MARKER],
        WARNING_SYNTAX,
        &expected,
    )
}

#[test]
fn t09_malformed_json_scan_is_private_and_preserves_input() -> Result<(), Box<dyn Error>> {
    let inline = inline_all_nine();
    let content =
        format!("[\"{MALFORMED_CONTENT_MARKER}\", \"{inline}\", \"{MALFORMED_TAIL_MARKER}\", ]\n");
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}.json");
    let expected = expected_summary(1, 0, 0, 1, false);
    exercise_incomplete_file(
        "malformed_json",
        "t09-privacy-malformed-json",
        &relative,
        &content,
        MALFORMED_CONTENT_MARKER,
        &[MALFORMED_TAIL_MARKER],
        WARNING_SYNTAX,
        &expected,
    )
}

#[test]
fn t09_malformed_dotenv_scan_is_private_and_preserves_input() -> Result<(), Box<dyn Error>> {
    let inline = inline_all_nine();
    let content = format!(
        "GOOD=\"{MALFORMED_CONTENT_MARKER} {inline}\"\nBROKEN=\"unterminated {MALFORMED_TAIL_MARKER}\n"
    );
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}.env");
    let expected = expected_summary(1, 0, 0, 1, false);
    exercise_incomplete_file(
        "malformed_dotenv",
        "t09-privacy-malformed-dotenv",
        &relative,
        &content,
        MALFORMED_CONTENT_MARKER,
        &[MALFORMED_TAIL_MARKER],
        WARNING_SYNTAX,
        &expected,
    )
}

#[test]
fn t09_json_depth_limit_scan_is_private_and_preserves_input() -> Result<(), Box<dyn Error>> {
    let deep = format!(
        "{}\"{DEPTH_TAIL_MARKER}\"{}",
        "[".repeat(130),
        "]".repeat(130)
    );
    let content = format!(
        "{{\n  \"marker\": \"{DEPTH_CONTENT_MARKER}\",\n  \"dni\": \"{DNI_VALUE}\",\n  \"nie\": \"{NIE_VALUE}\",\n  \"email\": \"{EMAIL_VALUE}\",\n  \"phone\": \"{PHONE_VALUE}\",\n  \"iban\": \"{IBAN_VALUE}\",\n  \"card\": \"{CARD_VALUE}\",\n  \"cif\": \"{CIF_VALUE}\",\n  \"nif\": \"{NIF_VALUE}\",\n  \"nuss\": \"{NUSS_VALUE}\",\n  \"deep\": {deep}\n}}\n"
    );
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}.json");
    let expected = expected_summary(1, 0, 0, 1, false);
    exercise_incomplete_file(
        "json_depth_limit",
        "t09-privacy-json-depth",
        &relative,
        &content,
        DEPTH_CONTENT_MARKER,
        &[DEPTH_TAIL_MARKER],
        WARNING_DEPTH,
        &expected,
    )
}

#[test]
fn t09_json_truncated_file_scan_is_private_and_preserves_input() -> Result<(), Box<dyn Error>> {
    let mut bytes = json_all_nine(TRUNCATED_CONTENT_MARKER).into_bytes();
    assert!(
        bytes.len() < TRUNCATION_LIMIT,
        "fixture prefix unexpectedly large in case=json_truncated_setup"
    );
    bytes.resize(TRUNCATION_LIMIT + 64, b' ');
    bytes.extend_from_slice(TRUNCATED_TAIL_MARKER.as_bytes());
    bytes.push(b'\n');
    let temp = TempDir::new("t09-privacy-json-truncated")?;
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}.json");
    let path = temp.write(&relative, &bytes)?;
    let path_text = path.to_string_lossy().into_owned();
    let markers = marker_list(TRUNCATED_CONTENT_MARKER, &[TRUNCATED_TAIL_MARKER]);
    let expected = expected_summary(1, 0, 1, 1, false);
    let path_os = path.as_os_str().to_os_string();
    let cases: [(&str, Vec<OsString>, i32); 3] = [
        ("default", vec![OsString::from("scan"), path_os.clone()], 3),
        (
            "allow_only",
            vec![
                OsString::from("scan"),
                OsString::from("--allow-incomplete"),
                path_os.clone(),
            ],
            0,
        ),
        (
            "allow_threshold_hit",
            vec![
                OsString::from("scan"),
                OsString::from("--allow-incomplete"),
                OsString::from("--fail-on=high"),
                path_os,
            ],
            1,
        ),
    ];

    for (name, args, expected_code) in cases {
        let output = run_veilrag(args, None)?;
        let case_id = format!("json_truncated_{name}");
        assert_scan_result(
            &case_id,
            &output,
            expected_code,
            &expected,
            WARNING_TRUNCATED,
            &path_text,
            &markers,
        );
        assert_bytes_unchanged(&case_id, &path, &bytes)?;
    }
    Ok(())
}

#[test]
fn t09_threshold_exit_one_scan_is_private_and_preserves_input() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t09-privacy-threshold")?;
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}.csv");
    let content = csv_all_nine(THRESHOLD_CONTENT_MARKER);
    let path = temp.write(&relative, content.as_bytes())?;
    let path_text = path.to_string_lossy().into_owned();
    let before = snapshot_tree(temp.path())?;
    let expected = expected_summary(1, 1, 0, 1, true);
    let markers = marker_list(THRESHOLD_CONTENT_MARKER, &[]);
    let path_os = path.as_os_str().to_os_string();
    let cases: [(&str, Vec<OsString>); 2] = [
        (
            "separated_high",
            vec![
                OsString::from("scan"),
                OsString::from("--fail-on"),
                OsString::from("high"),
                path_os.clone(),
            ],
        ),
        (
            "equals_critical",
            vec![
                OsString::from("scan"),
                path_os,
                OsString::from("--fail-on=critical"),
            ],
        ),
    ];

    for (name, args) in cases {
        let output = run_veilrag(args, None)?;
        let case_id = format!("threshold_{name}");
        assert_scan_result(&case_id, &output, 1, &expected, "", &path_text, &markers);
        assert_bytes_unchanged(&case_id, &path, content.as_bytes())?;
        assert_tree_unchanged(&case_id, &before, temp.path())?;
    }
    Ok(())
}

#[test]
fn t09_invalid_fail_on_forms_are_private_and_do_not_scan() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t09-privacy-fail-on")?;
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}.txt");
    let content = format!("marker={ERROR_CONTENT_MARKER}\n{}\n", inline_all_nine());
    let path = temp.write(&relative, content.as_bytes())?;
    let path_text = path.to_string_lossy().into_owned();
    let before = snapshot_tree(temp.path())?;
    let markers = marker_list(ERROR_CONTENT_MARKER, &[]);
    let marker_equals = format!("--fail-on={ARG_MARKER}");
    let marker_flag = format!("--{ARG_MARKER}");
    let path_os = path.as_os_str().to_os_string();
    let cases: Vec<(&str, Vec<OsString>)> = vec![
        (
            "invalid_level_separated_marker",
            vec![
                OsString::from("scan"),
                OsString::from("--fail-on"),
                OsString::from(ARG_MARKER),
                path_os.clone(),
            ],
        ),
        (
            "invalid_level_equals_marker",
            vec![
                OsString::from("scan"),
                OsString::from(marker_equals.as_str()),
                path_os.clone(),
            ],
        ),
        (
            "invalid_level_path_first_marker",
            vec![
                OsString::from("scan"),
                path_os.clone(),
                OsString::from("--fail-on"),
                OsString::from(ARG_MARKER),
            ],
        ),
        (
            "unknown_flag_marker",
            vec![
                OsString::from("scan"),
                OsString::from(marker_flag.as_str()),
                path_os.clone(),
            ],
        ),
        (
            "empty_level_separated",
            vec![
                OsString::from("scan"),
                OsString::from("--fail-on"),
                OsString::from(""),
                path_os.clone(),
            ],
        ),
        (
            "empty_level_equals",
            vec![
                OsString::from("scan"),
                OsString::from("--fail-on="),
                path_os.clone(),
            ],
        ),
        (
            "unknown_level_word",
            vec![
                OsString::from("scan"),
                OsString::from("--fail-on"),
                OsString::from("bogus"),
                path_os.clone(),
            ],
        ),
        (
            "duplicate_fail_on",
            vec![
                OsString::from("scan"),
                OsString::from("--fail-on"),
                OsString::from("low"),
                OsString::from("--fail-on"),
                OsString::from("high"),
                path_os.clone(),
            ],
        ),
        (
            "malformed_extra_equals",
            vec![
                OsString::from("scan"),
                OsString::from("--fail-on=high=extra"),
                path_os.clone(),
            ],
        ),
        (
            "missing_level",
            vec![OsString::from("scan"), path_os, OsString::from("--fail-on")],
        ),
    ];

    for (name, args) in cases {
        let output = run_veilrag(args, None)?;
        let case_id = format!("invalid_fail_on_{name}");
        assert_scan_result(&case_id, &output, 2, "", SCAN_USAGE, &path_text, &markers);
        assert_bytes_unchanged(&case_id, &path, content.as_bytes())?;
        assert_tree_unchanged(&case_id, &before, temp.path())?;
    }
    Ok(())
}

#[test]
fn t09_error_arguments_and_invalid_root_are_private() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t09-privacy-errors")?;
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}.txt");
    let content = format!("marker={ERROR_CONTENT_MARKER}\n{}\n", inline_all_nine());
    let path = temp.write(&relative, content.as_bytes())?;
    let path_text = path.to_string_lossy().into_owned();
    let before = snapshot_tree(temp.path())?;
    let markers = marker_list(ERROR_CONTENT_MARKER, &[]);
    let missing = temp.join(&format!(
        "{PARENT_MARKER}/{FILENAME_MARKER}/{ARG_MARKER}_missing.txt"
    ));
    let missing_text = missing.to_string_lossy().into_owned();
    let marker_flag = format!("--{ARG_MARKER}");
    let path_os = path.as_os_str().to_os_string();

    let invalid_root = run_veilrag([OsStr::new("scan"), missing.as_os_str()], None)?;
    assert_scan_result(
        "invalid_root_missing",
        &invalid_root,
        2,
        "",
        INVALID_ROOT_ERROR,
        &missing_text,
        &markers,
    );

    let invalid_root_allow = run_veilrag(
        [
            OsString::from("scan"),
            OsString::from("--allow-incomplete"),
            OsString::from("--fail-on"),
            OsString::from("high"),
            missing.as_os_str().to_os_string(),
        ],
        None,
    )?;
    assert_scan_result(
        "invalid_root_allow_threshold",
        &invalid_root_allow,
        2,
        "",
        INVALID_ROOT_ERROR,
        &missing_text,
        &markers,
    );

    let usage_cases: [(&str, Vec<OsString>); 4] = [
        (
            "unknown_flag_before_path",
            vec![
                OsString::from("scan"),
                OsString::from(marker_flag.as_str()),
                path_os.clone(),
            ],
        ),
        (
            "unknown_flag_after_path",
            vec![
                OsString::from("scan"),
                path_os.clone(),
                OsString::from(marker_flag.as_str()),
            ],
        ),
        (
            "extra_positional_marker",
            vec![
                OsString::from("scan"),
                path_os.clone(),
                OsString::from(ARG_MARKER),
            ],
        ),
        (
            "missing_path_with_flag",
            vec![
                OsString::from("scan"),
                OsString::from("--fail-on"),
                OsString::from("high"),
            ],
        ),
    ];

    for (name, args) in usage_cases {
        let output = run_veilrag(args, None)?;
        let case_id = format!("error_arguments_{name}");
        assert_scan_result(&case_id, &output, 2, "", SCAN_USAGE, &path_text, &markers);
    }

    assert_bytes_unchanged("error_arguments_fixture", &path, content.as_bytes())?;
    assert_tree_unchanged("error_arguments", &before, temp.path())?;
    Ok(())
}

#[test]
fn t09_dash_operand_scan_is_private_and_preserves_input() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t09-privacy-dash")?;
    let cwd: PathBuf = temp.create_dir(PARENT_MARKER)?;
    let dash_name = format!("-{FILENAME_MARKER}.txt");
    let dash_content = format!("marker={DASH_CONTENT_MARKER}\n{}\n", inline_all_nine());
    let dash_path = temp.write(
        &format!("{PARENT_MARKER}/{dash_name}"),
        dash_content.as_bytes(),
    )?;
    let bare_content = format!("marker={BARE_DASH_CONTENT_MARKER}\n{}\n", inline_all_nine());
    let bare_path = temp.write(
        &format!("{PARENT_MARKER}/-/{FILENAME_MARKER}.txt"),
        bare_content.as_bytes(),
    )?;
    let dash_text = dash_path.to_string_lossy().into_owned();
    let bare_text = bare_path.to_string_lossy().into_owned();
    let before = snapshot_tree(temp.path())?;
    let expected = expected_summary(1, 1, 0, 1, true);
    let markers = marker_list(DASH_CONTENT_MARKER, &[BARE_DASH_CONTENT_MARKER]);

    let threshold_dash = run_veilrag(
        [
            OsString::from("scan"),
            OsString::from("--fail-on"),
            OsString::from("high"),
            OsString::from("--"),
            OsString::from(dash_name.as_str()),
        ],
        Some(cwd.as_path()),
    )?;
    assert_scan_result(
        "dash_after_separator",
        &threshold_dash,
        1,
        &expected,
        "",
        &dash_text,
        &markers,
    );
    assert_bytes_unchanged("dash_after_separator", &dash_path, dash_content.as_bytes())?;
    assert_tree_unchanged("dash_after_separator", &before, temp.path())?;

    let bare_dash = run_veilrag(
        [
            OsString::from("scan"),
            OsString::from("--"),
            OsString::from("-"),
        ],
        Some(cwd.as_path()),
    )?;
    assert_scan_result(
        "bare_dash_after_separator",
        &bare_dash,
        0,
        &expected,
        "",
        &bare_text,
        &markers,
    );
    assert_bytes_unchanged(
        "bare_dash_after_separator",
        &bare_path,
        bare_content.as_bytes(),
    )?;
    assert_tree_unchanged("bare_dash_after_separator", &before, temp.path())?;

    let rejected_dash = run_veilrag(
        [OsString::from("scan"), OsString::from(dash_name.as_str())],
        Some(cwd.as_path()),
    )?;
    assert_scan_result(
        "dash_without_separator",
        &rejected_dash,
        2,
        "",
        SCAN_USAGE,
        &dash_text,
        &markers,
    );
    assert_bytes_unchanged(
        "dash_without_separator",
        &dash_path,
        dash_content.as_bytes(),
    )?;
    assert_tree_unchanged("dash_without_separator", &before, temp.path())?;
    Ok(())
}

#[test]
fn t09_unwritable_stdout_internal_failure_exit_four_is_private() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t09-privacy-exit4")?;
    let relative = format!("{PARENT_MARKER}/{FILENAME_MARKER}.txt");
    let content = format!("marker={EXIT4_CONTENT_MARKER}\n{}\n", inline_all_nine());
    let path = temp.write(&relative, content.as_bytes())?;
    let path_text = path.to_string_lossy().into_owned();
    let stdout_sink = temp.join("stdout_sink");
    fs::write(&stdout_sink, b"")?;
    let before = snapshot_tree(temp.path())?;
    let markers = marker_list(EXIT4_CONTENT_MARKER, &[]);
    let path_os = path.as_os_str().to_os_string();
    let cases: [(&str, Vec<OsString>); 2] = [
        ("default", vec![OsString::from("scan"), path_os.clone()]),
        (
            "allow_incomplete",
            vec![
                OsString::from("scan"),
                OsString::from("--allow-incomplete"),
                OsString::from("--fail-on"),
                OsString::from("high"),
                path_os,
            ],
        ),
    ];

    for (name, args) in cases {
        let output = run_with_unwritable_stdout(&path, &stdout_sink, args)?;
        let case_id = format!("unwritable_stdout_{name}");
        assert_scan_result(
            &case_id,
            &output,
            4,
            "",
            INTERNAL_ERROR,
            &path_text,
            &markers,
        );
        assert_bytes_unchanged(&case_id, &path, content.as_bytes())?;
        assert_tree_unchanged(&case_id, &before, temp.path())?;
    }
    Ok(())
}

#[test]
fn t09_injected_marker_leaks_fail_with_safe_case_channel_index_only() -> Result<(), Box<dyn Error>>
{
    const CASE_ID: &str = "injected_leak_case";
    let markers = [
        "SYNTH_INJECTED_LEAK_MARKER_ALPHA_T094",
        "SYNTH_INJECTED_LEAK_MARKER_BETA_T094",
        "SYNTH_INJECTED_LEAK_MARKER_GAMMA_T094",
    ];

    for channel in ["stdout", "stderr"] {
        for (index, marker) in markers.iter().enumerate() {
            let rendered =
                format!("SYNTH_INJECTED_PREFIX_{index} {marker} SYNTH_INJECTED_SUFFIX_{index}");
            let outcome = std::panic::catch_unwind(|| {
                assert_no_markers(CASE_ID, channel, &rendered, &markers);
            });
            let payload = match outcome {
                Ok(()) => {
                    return Err(format!(
                        "injected leak did not fail case={CASE_ID} channel={channel} marker_index={index}"
                    )
                    .into());
                }
                Err(payload) => payload,
            };
            let message = panic_message(payload.as_ref())?;
            let expected =
                format!("privacy leak in case={CASE_ID} channel={channel} marker_index={index}");
            assert!(
                message == expected,
                "unexpected injected failure diagnostic case={CASE_ID} channel={channel} marker_index={index}"
            );
            assert!(
                !message.contains(marker)
                    && !message.contains("SYNTH_INJECTED_PREFIX")
                    && !message.contains("SYNTH_INJECTED_SUFFIX"),
                "injected failure diagnostic disclosed rendered content case={CASE_ID} channel={channel} marker_index={index}"
            );
        }
    }

    let rendered = format!("{} {}", markers[1], markers[2]);
    let outcome = std::panic::catch_unwind(|| {
        assert_no_markers(CASE_ID, "stdout", &rendered, &markers);
    });
    let payload = match outcome {
        Ok(()) => {
            return Err(
                "multi-marker injected leak did not fail case=injected_leak_case channel=stdout marker_index=1"
                    .into(),
            );
        }
        Err(payload) => payload,
    };
    let message = panic_message(payload.as_ref())?;
    assert!(
        message == format!("privacy leak in case={CASE_ID} channel=stdout marker_index=1"),
        "unexpected multi-marker failure diagnostic case={CASE_ID} channel=stdout marker_index=1"
    );

    let stdout_leak = RunOutput {
        code: Some(0),
        stdout: format!("safe prefix {}", markers[0]),
        stderr: "clean".to_owned(),
    };
    let outcome = std::panic::catch_unwind(|| {
        assert_private_streams(CASE_ID, &stdout_leak, "", &markers);
    });
    let payload = match outcome {
        Ok(()) => {
            return Err(
                "injected stdout leak did not fail case=injected_leak_case channel=stdout marker_index=0"
                    .into(),
            );
        }
        Err(payload) => payload,
    };
    let message = panic_message(payload.as_ref())?;
    assert!(
        message == format!("privacy leak in case={CASE_ID} channel=stdout marker_index=0"),
        "unexpected injected stdout failure diagnostic case={CASE_ID} channel=stdout marker_index=0"
    );

    let stderr_leak = RunOutput {
        code: Some(0),
        stdout: "clean".to_owned(),
        stderr: format!("safe prefix {}", markers[1]),
    };
    let outcome = std::panic::catch_unwind(|| {
        assert_private_streams(CASE_ID, &stderr_leak, "", &markers);
    });
    let payload = match outcome {
        Ok(()) => {
            return Err(
                "injected stderr leak did not fail case=injected_leak_case channel=stderr marker_index=1"
                    .into(),
            );
        }
        Err(payload) => payload,
    };
    let message = panic_message(payload.as_ref())?;
    assert!(
        message == format!("privacy leak in case={CASE_ID} channel=stderr marker_index=1"),
        "unexpected injected stderr failure diagnostic case={CASE_ID} channel=stderr marker_index=1"
    );

    Ok(())
}
