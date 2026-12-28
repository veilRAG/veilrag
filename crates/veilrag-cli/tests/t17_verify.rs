#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{RunOutput, TempDir, run_veilrag};

const USAGE_LINE: &str = "Usage: veilrag verify <inventory> --source <dir>\n";
const ERROR_INVENTORY: &str = "Error: invalid verification inventory.\n";
const ERROR_ROOT: &str = "Error: invalid verification root.\n";
const ERROR_UNSAFE: &str = "Error: unsafe verification path.\n";
const ERROR_FAILED: &str = "Error: verification failed.\n";

const MIB: usize = 1024 * 1024;
const ORIGINAL_BYTE_CAP: usize = 10 * MIB;
const ARTIFACT_CAP: usize = 64 * MIB;

// Frozen synthetic fixture bytes and independently computed SHA-256 digests.
const ALPHA: &[u8] = b"SYNTH_T172_ALPHA\n";
const SHA_ALPHA: &str = "a951e1f6cd2a40ecc91624945beb6bdf879c910bc6563e61b6a39c3119b0d8c3";
const BETA: &[u8] = b"# SYNTH_T172_BETA\r\nline\r\n";
const SHA_BETA: &str = "efa2a6af93bc7ccb46be0cd435610f39e6874851c5b908a6e1c8068b36612d89";
const GAMMA: &[u8] = b"{\"k\":\"SYNTH_T172_GAMMA\"}";
const SHA_GAMMA: &str = "c0de3a29173d1b208e8953b0c129b6c22bb97fecfb9fa5656284206cca53d590";
const EMPTY: &[u8] = b"";
const SHA_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const MULTIBYTE: &[u8] = "caf\u{e9} T172\n".as_bytes();
const SHA_MULTIBYTE: &str = "5984cef64c1ac1444febe30dab0fe2e58ebcc18824a159de3d65ad40ff128ff8";
const EXTRA: &[u8] = b"SYNTH_T172_EXTRA_IGNORED\n";
const SHA_PROCESSED_FAKE: &str = "d3f07b1d441410ec347949c525b8d2b510b25ca833ed6d8ea3e46341cfb222d3";
const DNI_CONTENT: &[u8] = b"ID 12345678Z\n";
const SHA_DNI: &str = "31dd2e5b600fa9e801d954f1401c41b2e4a5b3d54212ad32e66d3fe398f0082e";
const SECRET_CONTENT: &[u8] = b"AKIAABCDEFGHIJKLMNOP\n";
const SHA_SECRET: &str = "a3f4a04d51aef022ffb1bba3446dab35b98915c272e2197bd49bcb2fb49c1d40";
const SHA_ZERO_OVER_CAP: &str = "0c2725e0d4ae4ae669bdd6c88b253997198efb67d962d217c52e6cbfd318fe0c";

const CONTENT_MARKER: &str = "SYNTH_T172_ALPHA";
const PATH_MARKER: &str = "synth-t172-path-marker-7rk";
const TARGET_MARKER: &str = "target-t172-label-4pv";
const MALFORMED_MARKER: &str = "SYNTH_T172_MALFORMED_MARKER";
const ARGUMENT_MARKER: &str = "SYNTH_T172_ARG_MARKER";

fn summary(
    matched: usize,
    missing: usize,
    changed: usize,
    unsafe_count: usize,
    operational: usize,
) -> String {
    format!(
        "matched={matched} missing={missing} changed={changed} unsafe={unsafe_count} operational={operational}\n"
    )
}

fn json_string(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn optional_json_string(value: Option<&str>) -> String {
    match value {
        Some(text) => json_string(text),
        None => String::from("null"),
    }
}

fn scan_document(path: &str, format: &str, size_bytes: usize, sha_original: &str) -> String {
    format!(
        concat!(
            "{{\"metadata\":{{\"source_path\":{},\"processed_name\":null,\"format\":{},\"size_bytes\":{}}},",
            "\"integrity\":{{\"sha256_original\":{},\"sha256_sanitized\":null}},",
            "\"status\":\"complete\",\"risk_level\":null,\"disposition\":\"scanned\",\"reason\":null,",
            "\"advisory_review_required\":false,\"findings\":[]}}"
        ),
        json_string(path),
        json_string(format),
        size_bytes,
        json_string(sha_original),
    )
}

fn incomplete_scan_document(
    path: &str,
    format: &str,
    size_bytes: usize,
    sha_original: Option<&str>,
    reason: &str,
) -> String {
    format!(
        concat!(
            "{{\"metadata\":{{\"source_path\":{},\"processed_name\":null,\"format\":{},\"size_bytes\":{}}},",
            "\"integrity\":{{\"sha256_original\":{},\"sha256_sanitized\":null}},",
            "\"status\":\"incomplete\",\"risk_level\":null,\"disposition\":\"scanned\",\"reason\":{},",
            "\"advisory_review_required\":false,\"findings\":[]}}"
        ),
        json_string(path),
        json_string(format),
        size_bytes,
        optional_json_string(sha_original),
        json_string(reason),
    )
}

fn published_document(
    path: &str,
    format: &str,
    size_bytes: usize,
    sha_original: &str,
    processed_name: &str,
    sha_sanitized: &str,
) -> String {
    format!(
        concat!(
            "{{\"metadata\":{{\"source_path\":{},\"processed_name\":{},\"format\":{},\"size_bytes\":{}}},",
            "\"integrity\":{{\"sha256_original\":{},\"sha256_sanitized\":{}}},",
            "\"status\":\"complete\",\"risk_level\":null,\"disposition\":\"published\",\"reason\":null,",
            "\"advisory_review_required\":false,\"findings\":[]}}"
        ),
        json_string(path),
        json_string(processed_name),
        json_string(format),
        size_bytes,
        json_string(sha_original),
        json_string(sha_sanitized),
    )
}

fn withheld_document(
    path: &str,
    format: &str,
    size_bytes: usize,
    sha_original: Option<&str>,
    reason: &str,
) -> String {
    format!(
        concat!(
            "{{\"metadata\":{{\"source_path\":{},\"processed_name\":null,\"format\":{},\"size_bytes\":{}}},",
            "\"integrity\":{{\"sha256_original\":{},\"sha256_sanitized\":null}},",
            "\"status\":\"incomplete\",\"risk_level\":null,\"disposition\":\"withheld\",\"reason\":{},",
            "\"advisory_review_required\":false,\"findings\":[]}}"
        ),
        json_string(path),
        json_string(format),
        size_bytes,
        optional_json_string(sha_original),
        json_string(reason),
    )
}

fn private_inventory(
    kind: &str,
    coverage: &str,
    omitted_documents: usize,
    target_ai_system: Option<&str>,
    docs: &[String],
) -> String {
    let documents = docs.join(",");
    format!(
        concat!(
            "{{\"manifest_schema_version\":\"1.0\",\"engine_version\":{},",
            "\"artifact_kind\":{},\"coverage\":{},\"omitted_documents\":{},",
            "\"target_ai_system\":{},\"documents\":[{}]}}"
        ),
        json_string(env!("CARGO_PKG_VERSION")),
        json_string(kind),
        json_string(coverage),
        omitted_documents,
        optional_json_string(target_ai_system),
        documents,
    )
}

fn scan_inventory(docs: &[String]) -> String {
    private_inventory("scan_inventory", "complete", 0, None, docs)
}

fn processed_inventory(target_ai_system: Option<&str>, docs: &[String]) -> String {
    private_inventory("processed_inventory", "complete", 0, target_ai_system, docs)
}

fn redacted_report() -> String {
    let mut out = String::from("{\"manifest_schema_version\":\"1.0\",\"engine_version\":");
    out.push_str(&json_string(env!("CARGO_PKG_VERSION")));
    out.push_str(
        ",\"artifact_kind\":\"redacted_report\",\"coverage\":\"complete\",\"omitted_documents\":0,\"counts\":{\"formats\":{\"txt\":1},\"statuses\":{\"complete\":1},\"dispositions\":{\"scanned\":1},\"advisory_review_required\":0,\"detectors\":{\"dni\":1},\"severities\":{\"high\":1}}}",
    );
    out
}

fn replace_once(source: &str, from: &str, to: &str) -> String {
    assert!(source.contains(from), "fixture pattern missing");
    source.replacen(from, to, 1)
}

fn with_extra_top_level_field(json: &str, field: &str) -> String {
    assert!(json.ends_with('}'), "fixture must end with an object");
    let mut out = json.to_string();
    out.truncate(out.len() - 1);
    out.push(',');
    out.push_str(field);
    out.push('}');
    out
}

fn with_duplicate_schema_key(json: &str) -> String {
    assert!(
        json.starts_with("{\"manifest_schema_version\":\"1.0\""),
        "fixture must begin with the schema version"
    );
    let mut out = String::from("{\"manifest_schema_version\":\"1.0\",");
    out.push_str(&json[1..]);
    out
}

fn verify_args(inventory: &Path, source: &Path) -> Vec<OsString> {
    vec![
        OsString::from("verify"),
        inventory.as_os_str().to_os_string(),
        OsString::from("--source"),
        source.as_os_str().to_os_string(),
    ]
}

fn run_verify(inventory: &Path, source: &Path) -> Result<RunOutput, Box<dyn Error>> {
    run_veilrag(verify_args(inventory, source), None)
}

fn run_verify_in(
    inventory: &Path,
    source: &Path,
    current_dir: &Path,
) -> Result<RunOutput, Box<dyn Error>> {
    run_veilrag(verify_args(inventory, source), Some(current_dir))
}

fn run_verify_with_timeout(
    inventory: &Path,
    source: &Path,
    timeout: Duration,
) -> Result<RunOutput, Box<dyn Error>> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_veilrag"));
    command
        .args(verify_args(inventory, source))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn()?;
    let deadline = Instant::now() + timeout;
    loop {
        if child.try_wait()?.is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "verify command did not exit before timeout",
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output()?;
    Ok(RunOutput {
        code: output.status.code(),
        stdout: String::from_utf8(output.stdout)?,
        stderr: String::from_utf8(output.stderr)?,
    })
}

fn assert_batch(
    case_id: &str,
    output: &RunOutput,
    expected_code: i32,
    expected_stdout: &str,
    expected_stderr: &str,
) {
    assert_eq!(
        output.code,
        Some(expected_code),
        "unexpected exit code case={case_id}"
    );
    assert_eq!(
        output.stdout, expected_stdout,
        "unexpected stdout case={case_id}"
    );
    assert_eq!(
        output.stderr, expected_stderr,
        "unexpected stderr case={case_id}"
    );
}

fn assert_prerequisite_failure(case_id: &str, output: &RunOutput, expected_stderr: &str) {
    assert_batch(case_id, output, 2, "", expected_stderr);
}

fn assert_no_markers(case_id: &str, output: &RunOutput, markers: &[&str]) {
    for (index, marker) in markers.iter().enumerate() {
        assert!(
            !output.stdout.contains(marker),
            "stdout disclosed sensitive marker index={index} case={case_id}"
        );
        assert!(
            !output.stderr.contains(marker),
            "stderr disclosed sensitive marker index={index} case={case_id}"
        );
    }
}

fn basic_source(temp: &TempDir, relative_dir: &str) -> Result<PathBuf, Box<dyn Error>> {
    temp.write(&format!("{relative_dir}/nested/alpha.txt"), ALPHA)?;
    temp.write(&format!("{relative_dir}/beta.md"), BETA)?;
    temp.write(&format!("{relative_dir}/empty.txt"), EMPTY)?;
    Ok(temp.join(relative_dir))
}

fn metadata_mode(metadata: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode()
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        0
    }
}

#[derive(Debug, PartialEq, Eq)]
enum SnapshotEntry {
    Dir(u32),
    File(Vec<u8>, u32),
    Symlink(PathBuf),
    Other(u32),
}

fn snapshot_tree(root: &Path) -> Result<BTreeMap<PathBuf, SnapshotEntry>, Box<dyn Error>> {
    let mut entries = BTreeMap::new();
    let metadata = fs::symlink_metadata(root)?;
    entries.insert(
        PathBuf::from("."),
        SnapshotEntry::Dir(metadata_mode(&metadata)),
    );
    snapshot_children(root, root, &mut entries)?;
    Ok(entries)
}

fn snapshot_children(
    root: &Path,
    directory: &Path,
    entries: &mut BTreeMap<PathBuf, SnapshotEntry>,
) -> Result<(), Box<dyn Error>> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let relative = path.strip_prefix(root)?.to_path_buf();
        let metadata = fs::symlink_metadata(&path)?;
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            entries.insert(relative, SnapshotEntry::Symlink(fs::read_link(&path)?));
        } else if file_type.is_dir() {
            entries.insert(relative, SnapshotEntry::Dir(metadata_mode(&metadata)));
            snapshot_children(root, &path, entries)?;
        } else if file_type.is_file() {
            entries.insert(
                relative,
                SnapshotEntry::File(fs::read(&path)?, metadata_mode(&metadata)),
            );
        } else {
            entries.insert(relative, SnapshotEntry::Other(metadata_mode(&metadata)));
        }
    }
    Ok(())
}

fn assert_rejected_inventories(
    temp: &TempDir,
    source: &Path,
    cases: &[(&str, Vec<u8>)],
) -> Result<(), Box<dyn Error>> {
    let mut paths = Vec::with_capacity(cases.len());
    for (case_id, bytes) in cases {
        let path = temp.write(&format!("inventories/{case_id}.json"), bytes)?;
        paths.push((*case_id, path));
    }
    let before = snapshot_tree(temp.path())?;
    for (case_id, path) in &paths {
        let output = run_verify(path, source)?;
        assert_prerequisite_failure(case_id, &output, ERROR_INVENTORY);
    }
    let after = snapshot_tree(temp.path())?;
    assert!(
        before == after,
        "filesystem changed during rejected inventory cases"
    );
    Ok(())
}

#[cfg(unix)]
fn make_fifo(path: &Path) -> Result<(), Box<dyn Error>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let status = Command::new("mkfifo").arg(path).status()?;
    if !status.success() {
        return Err(io::Error::other("mkfifo failed").into());
    }
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn dev_full() -> Result<Stdio, Box<dyn Error>> {
    let file = fs::OpenOptions::new().write(true).open("/dev/full")?;
    Ok(Stdio::from(file))
}

#[cfg(target_os = "linux")]
fn run_verify_with_stdio(
    inventory: &Path,
    source: &Path,
    stdout: Stdio,
    stderr: Stdio,
) -> Result<RunOutput, Box<dyn Error>> {
    let output = Command::new(env!("CARGO_BIN_EXE_veilrag"))
        .args(verify_args(inventory, source))
        .stdout(stdout)
        .stderr(stderr)
        .spawn()?
        .wait_with_output()?;
    Ok(RunOutput {
        code: output.status.code(),
        stdout: String::from_utf8(output.stdout)?,
        stderr: String::from_utf8(output.stderr)?,
    })
}

#[test]
fn verify_help_flags_and_global_help_are_available() -> Result<(), Box<dyn Error>> {
    let global = run_veilrag(["--help"], None)?;
    assert_eq!(global.code, Some(0), "global help exit code");
    assert!(global.stderr.is_empty(), "global help stderr");
    assert!(
        global.stdout.contains("verify"),
        "global help must mention verify"
    );

    let long = run_veilrag(["verify", "--help"], None)?;
    let short = run_veilrag(["verify", "-h"], None)?;
    for (label, output) in [("verify --help", &long), ("verify -h", &short)] {
        assert_eq!(output.code, Some(0), "unexpected exit code for {label}");
        assert!(output.stderr.is_empty(), "unexpected stderr for {label}");
        assert!(output.stdout.contains("Usage"), "missing Usage for {label}");
        assert!(
            output.stdout.contains("verify"),
            "missing verify for {label}"
        );
        assert!(
            output.stdout.contains("--source"),
            "missing --source for {label}"
        );
        assert!(
            output.stdout.contains("inventory"),
            "missing inventory for {label}"
        );
    }
    assert_eq!(
        long.stdout, short.stdout,
        "verify help flags must print identical text"
    );
    Ok(())
}

#[test]
fn verify_invalid_arguments_emit_exact_usage_without_writes() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t17-invalid-args")?;
    let source = basic_source(&temp, "source")?;
    let inventory = temp.write(
        "inventory.json",
        scan_inventory(&[scan_document(
            "nested/alpha.txt",
            "txt",
            ALPHA.len(),
            SHA_ALPHA,
        )])
        .as_bytes(),
    )?;

    let inv = inventory.as_os_str().to_os_string();
    let src = source.as_os_str().to_os_string();
    let cases: Vec<(&str, Vec<OsString>)> = vec![
        ("missing_all", vec![OsString::from("verify")]),
        (
            "missing_source",
            vec![OsString::from("verify"), inv.clone()],
        ),
        (
            "missing_inventory",
            vec![
                OsString::from("verify"),
                OsString::from("--source"),
                src.clone(),
            ],
        ),
        (
            "missing_source_value",
            vec![
                OsString::from("verify"),
                inv.clone(),
                OsString::from("--source"),
            ],
        ),
        (
            "extra_operand",
            vec![
                OsString::from("verify"),
                inv.clone(),
                OsString::from("--source"),
                src.clone(),
                OsString::from("extra"),
            ],
        ),
        (
            "extra_before_source",
            vec![
                OsString::from("verify"),
                inv.clone(),
                OsString::from("extra"),
                OsString::from("--source"),
                src.clone(),
            ],
        ),
        (
            "unknown_option",
            vec![
                OsString::from("verify"),
                inv.clone(),
                OsString::from("--source"),
                src.clone(),
                OsString::from(format!("--bogus-{ARGUMENT_MARKER}")),
            ],
        ),
        (
            "scan_only_option",
            vec![
                OsString::from("verify"),
                inv.clone(),
                OsString::from("--source"),
                src.clone(),
                OsString::from("--allow-incomplete"),
            ],
        ),
        (
            "unknown_option_before_inventory",
            vec![
                OsString::from("verify"),
                OsString::from(format!("--{ARGUMENT_MARKER}")),
                inv.clone(),
                OsString::from("--source"),
                src.clone(),
            ],
        ),
    ];

    let before = snapshot_tree(temp.path())?;
    for (case_id, args) in cases {
        let output = run_veilrag(args, Some(temp.path()))?;
        assert_prerequisite_failure(case_id, &output, USAGE_LINE);
        assert_no_markers(case_id, &output, &[ARGUMENT_MARKER]);
    }
    let after = snapshot_tree(temp.path())?;
    assert!(
        before == after,
        "filesystem changed during invalid arguments"
    );
    Ok(())
}

#[test]
fn verify_rejects_missing_malformed_and_unsupported_inventories() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t17-invalid-inventory")?;
    let source = basic_source(&temp, "source")?;
    let valid = scan_inventory(&[scan_document(
        "nested/alpha.txt",
        "txt",
        ALPHA.len(),
        SHA_ALPHA,
    )]);
    let engine = format!("\"engine_version\":\"{}\"", env!("CARGO_PKG_VERSION"));
    let duplicate_nested = replace_once(
        &valid,
        "\"source_path\":\"nested/alpha.txt\"",
        "\"source_path\":\"nested/alpha.txt\",\"source_path\":\"nested/alpha.txt\"",
    );

    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty_file", Vec::new()),
        ("whitespace_only", b" \n\t ".to_vec()),
        ("truncated_object", b"{".to_vec()),
        (
            "malformed_marker",
            format!("{{\"{MALFORMED_MARKER}\":").into_bytes(),
        ),
        ("invalid_utf8", vec![b'{', 0xff, 0xfe, b'}']),
        ("scalar_json", b"42".to_vec()),
        ("array_json", b"[]".to_vec()),
        (
            "schema_1_1",
            replace_once(
                &valid,
                "\"manifest_schema_version\":\"1.0\"",
                "\"manifest_schema_version\":\"1.1\"",
            )
            .into_bytes(),
        ),
        (
            "schema_2_0",
            replace_once(
                &valid,
                "\"manifest_schema_version\":\"1.0\"",
                "\"manifest_schema_version\":\"2.0\"",
            )
            .into_bytes(),
        ),
        (
            "engine_version_noncanonical",
            replace_once(&valid, &engine, "\"engine_version\":\"v1\"").into_bytes(),
        ),
        (
            "unsupported_artifact_kind",
            replace_once(
                &valid,
                "\"artifact_kind\":\"scan_inventory\"",
                "\"artifact_kind\":\"other_inventory\"",
            )
            .into_bytes(),
        ),
        (
            "unknown_top_level_field",
            with_extra_top_level_field(&valid, "\"extra\":0").into_bytes(),
        ),
        (
            "duplicate_top_level_key",
            with_duplicate_schema_key(&valid).into_bytes(),
        ),
        ("duplicate_nested_key", duplicate_nested.into_bytes()),
        (
            "unknown_document_field",
            replace_once(&valid, "\"findings\":[]", "\"findings\":[],\"extra\":0").into_bytes(),
        ),
        (
            "unknown_format",
            replace_once(&valid, "\"format\":\"txt\"", "\"format\":\"pdf\"").into_bytes(),
        ),
        (
            "unknown_status",
            replace_once(&valid, "\"status\":\"complete\"", "\"status\":\"pending\"").into_bytes(),
        ),
        (
            "unknown_disposition",
            replace_once(
                &valid,
                "\"disposition\":\"scanned\"",
                "\"disposition\":\"verified\"",
            )
            .into_bytes(),
        ),
        (
            "invalid_target_label",
            private_inventory(
                "scan_inventory",
                "complete",
                0,
                Some("Bad_Target"),
                &[scan_document(
                    "nested/alpha.txt",
                    "txt",
                    ALPHA.len(),
                    SHA_ALPHA,
                )],
            )
            .into_bytes(),
        ),
        ("empty_documents", scan_inventory(&[]).into_bytes()),
    ];

    assert_rejected_inventories(&temp, &source, &cases)?;

    let missing = temp.join("absent-inventory.json");
    let output = run_verify(&missing, &source)?;
    assert_prerequisite_failure("missing_inventory_file", &output, ERROR_INVENTORY);

    let invalid = temp.join("inventories/empty_file.json");
    let output = run_verify(&invalid, &temp.join("absent-source-root"))?;
    assert_prerequisite_failure("inventory_checked_before_root", &output, ERROR_INVENTORY);

    Ok(())
}

#[test]
fn verify_rejects_empty_partial_redacted_and_ineligible_inventories() -> Result<(), Box<dyn Error>>
{
    let temp = TempDir::new("t17-ineligible-inventory")?;
    let source = basic_source(&temp, "source")?;
    let complete_scan = scan_document("nested/alpha.txt", "txt", ALPHA.len(), SHA_ALPHA);
    let complete_published = published_document(
        "nested/alpha.txt",
        "txt",
        ALPHA.len(),
        SHA_ALPHA,
        "00001.txt",
        SHA_PROCESSED_FAKE,
    );
    let unsupported_doc = replace_once(
        &complete_scan,
        "\"format\":\"txt\"",
        "\"format\":\"unsupported\"",
    );

    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "incomplete_coverage_scan",
            private_inventory(
                "scan_inventory",
                "incomplete",
                0,
                None,
                std::slice::from_ref(&complete_scan),
            )
            .into_bytes(),
        ),
        (
            "omitted_documents_scan",
            private_inventory(
                "scan_inventory",
                "complete",
                1,
                None,
                std::slice::from_ref(&complete_scan),
            )
            .into_bytes(),
        ),
        (
            "partial_scan_document",
            private_inventory(
                "scan_inventory",
                "incomplete",
                0,
                None,
                &[incomplete_scan_document(
                    "nested/alpha.txt",
                    "txt",
                    ALPHA.len(),
                    Some(SHA_ALPHA),
                    "incomplete_scan",
                )],
            )
            .into_bytes(),
        ),
        (
            "partial_scan_without_digest",
            private_inventory(
                "scan_inventory",
                "incomplete",
                0,
                None,
                &[incomplete_scan_document(
                    "nested/alpha.txt",
                    "txt",
                    ALPHA.len(),
                    None,
                    "incomplete_scan",
                )],
            )
            .into_bytes(),
        ),
        (
            "partial_processed_withheld",
            private_inventory(
                "processed_inventory",
                "incomplete",
                0,
                None,
                &[withheld_document(
                    "beta.md",
                    "md",
                    BETA.len(),
                    Some(SHA_BETA),
                    "limit_exceeded",
                )],
            )
            .into_bytes(),
        ),
        (
            "incomplete_coverage_processed_published",
            private_inventory(
                "processed_inventory",
                "incomplete",
                1,
                None,
                std::slice::from_ref(&complete_published),
            )
            .into_bytes(),
        ),
        (
            "complete_coverage_withheld",
            private_inventory(
                "processed_inventory",
                "complete",
                0,
                None,
                &[withheld_document(
                    "beta.md",
                    "md",
                    BETA.len(),
                    Some(SHA_BETA),
                    "limit_exceeded",
                )],
            )
            .into_bytes(),
        ),
        (
            "scan_inventory_with_published_doc",
            private_inventory(
                "scan_inventory",
                "complete",
                0,
                None,
                std::slice::from_ref(&complete_published),
            )
            .into_bytes(),
        ),
        (
            "processed_inventory_with_scanned_doc",
            private_inventory(
                "processed_inventory",
                "complete",
                0,
                None,
                std::slice::from_ref(&complete_scan),
            )
            .into_bytes(),
        ),
        (
            "unsupported_format_complete",
            private_inventory("scan_inventory", "complete", 0, None, &[unsupported_doc])
                .into_bytes(),
        ),
        ("redacted_report", redacted_report().into_bytes()),
    ];

    assert_rejected_inventories(&temp, &source, &cases)?;
    Ok(())
}

#[test]
fn verify_rejects_malformed_digests_and_incompatible_integrity_fields() -> Result<(), Box<dyn Error>>
{
    let temp = TempDir::new("t17-invalid-digests")?;
    let source = basic_source(&temp, "source")?;
    let valid_scan = scan_inventory(&[scan_document(
        "nested/alpha.txt",
        "txt",
        ALPHA.len(),
        SHA_ALPHA,
    )]);
    let valid_processed_doc = published_document(
        "nested/alpha.txt",
        "txt",
        ALPHA.len(),
        SHA_ALPHA,
        "00001.txt",
        SHA_PROCESSED_FAKE,
    );
    let valid_processed = processed_inventory(None, std::slice::from_ref(&valid_processed_doc));
    let uppercase = SHA_ALPHA.to_uppercase();
    let short = &SHA_ALPHA[..63];
    let nonhex = format!("{}g", &SHA_ALPHA[..63]);
    let duplicate_processed_name = processed_inventory(
        None,
        &[
            published_document(
                "empty.txt",
                "txt",
                EMPTY.len(),
                SHA_EMPTY,
                "00001.txt",
                SHA_PROCESSED_FAKE,
            ),
            published_document(
                "nested/alpha.txt",
                "txt",
                ALPHA.len(),
                SHA_ALPHA,
                "00001.txt",
                SHA_PROCESSED_FAKE,
            ),
        ],
    );

    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "uppercase_digest",
            replace_once(&valid_scan, SHA_ALPHA, &uppercase).into_bytes(),
        ),
        (
            "short_digest",
            replace_once(&valid_scan, SHA_ALPHA, short).into_bytes(),
        ),
        (
            "nonhex_digest",
            replace_once(&valid_scan, SHA_ALPHA, &nonhex).into_bytes(),
        ),
        (
            "missing_original_digest",
            replace_once(
                &valid_scan,
                &format!("\"sha256_original\":\"{SHA_ALPHA}\""),
                "\"sha256_original\":null",
            )
            .into_bytes(),
        ),
        (
            "scan_inventory_with_sanitized_digest",
            replace_once(
                &valid_scan,
                "\"sha256_sanitized\":null",
                &format!("\"sha256_sanitized\":\"{SHA_PROCESSED_FAKE}\""),
            )
            .into_bytes(),
        ),
        (
            "scan_inventory_with_processed_name",
            replace_once(
                &valid_scan,
                "\"processed_name\":null",
                "\"processed_name\":\"00001.txt\"",
            )
            .into_bytes(),
        ),
        (
            "scan_document_with_reason",
            replace_once(
                &valid_scan,
                "\"reason\":null",
                "\"reason\":\"incomplete_scan\"",
            )
            .into_bytes(),
        ),
        (
            "processed_published_missing_sanitized_digest",
            replace_once(
                &valid_processed,
                &format!("\"sha256_sanitized\":\"{SHA_PROCESSED_FAKE}\""),
                "\"sha256_sanitized\":null",
            )
            .into_bytes(),
        ),
        (
            "processed_published_missing_original_digest",
            replace_once(
                &valid_processed,
                &format!("\"sha256_original\":\"{SHA_ALPHA}\""),
                "\"sha256_original\":null",
            )
            .into_bytes(),
        ),
        (
            "processed_published_missing_name",
            replace_once(
                &valid_processed,
                "\"processed_name\":\"00001.txt\"",
                "\"processed_name\":null",
            )
            .into_bytes(),
        ),
        (
            "processed_wrong_suffix",
            published_document(
                "nested/alpha.txt",
                "txt",
                ALPHA.len(),
                SHA_ALPHA,
                "00001.md",
                SHA_PROCESSED_FAKE,
            )
            .into_bytes(),
        ),
        (
            "processed_uppercase_digest",
            replace_once(
                &valid_processed,
                SHA_PROCESSED_FAKE,
                &SHA_PROCESSED_FAKE.to_uppercase(),
            )
            .into_bytes(),
        ),
        (
            "duplicate_processed_name",
            duplicate_processed_name.into_bytes(),
        ),
    ];

    assert_rejected_inventories(&temp, &source, &cases)?;
    Ok(())
}

#[test]
fn verify_rejects_oversized_inventory_at_64_mib_plus_one() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t17-oversized-inventory")?;
    let source = basic_source(&temp, "source")?;
    let inventory_path = temp.join("oversized.json");
    let valid = scan_inventory(&[scan_document(
        "nested/alpha.txt",
        "txt",
        ALPHA.len(),
        SHA_ALPHA,
    )]);
    let target_size = ARTIFACT_CAP + 1;
    assert!(
        valid.len() < target_size,
        "valid fixture must fit under cap"
    );

    let mut file = File::create(&inventory_path)?;
    file.write_all(valid.as_bytes())?;
    let mut remaining = target_size - valid.len();
    let padding = vec![b' '; 64 * 1024];
    while remaining > 0 {
        let chunk = remaining.min(padding.len());
        file.write_all(&padding[..chunk])?;
        remaining -= chunk;
    }
    file.sync_all()?;
    drop(file);
    assert_eq!(fs::metadata(&inventory_path)?.len(), target_size as u64);

    let before = snapshot_tree(temp.path())?;
    let output = run_verify(&inventory_path, &source)?;
    assert_prerequisite_failure("oversized_inventory", &output, ERROR_INVENTORY);
    let after = snapshot_tree(temp.path())?;
    assert!(
        before == after,
        "filesystem changed during oversized inventory"
    );
    Ok(())
}

#[test]
fn verify_rejects_unsafe_inventory_paths_and_duplicate_identities() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t17-invalid-paths")?;
    let source = basic_source(&temp, "source")?;

    let mut deep_components: Vec<String> = (1..=32).map(|index| format!("d{index:02}")).collect();
    deep_components.push(String::from("leaf.txt"));
    let too_deep = deep_components.join("/");

    let invalid_paths: Vec<(&str, String)> = vec![
        ("empty_path", String::new()),
        ("parent_traversal", String::from("../outside.txt")),
        (
            "nested_parent_traversal",
            String::from("nested/../alpha.txt"),
        ),
        ("absolute_path", String::from("/absolute.txt")),
        ("dot_component", String::from("./alpha.txt")),
        ("double_slash", String::from("nested//alpha.txt")),
        ("trailing_slash", String::from("nested/alpha.txt/")),
        ("backslash_separator", String::from("nested\\alpha.txt")),
        ("colon_character", String::from("bad:name.txt")),
        ("asterisk_character", String::from("bad*name.txt")),
        ("question_character", String::from("bad?name.txt")),
        ("quote_character", String::from("bad\"name.txt")),
        ("angle_character", String::from("bad<name>.txt")),
        ("pipe_character", String::from("bad|name.txt")),
        ("newline_character", String::from("bad\nname.txt")),
        ("trailing_dot", String::from("trailing.")),
        ("trailing_space", String::from("trailing ")),
        ("reserved_con", String::from("CON")),
        ("reserved_nul", String::from("dir/NUL.txt")),
        ("reserved_com1", String::from("COM1.txt")),
        ("reserved_lpt9", String::from("LPT9")),
        ("reserved_conin", String::from("CONIN$")),
        ("too_many_components", too_deep),
    ];

    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    for (case_id, path) in &invalid_paths {
        cases.push((
            case_id,
            scan_inventory(&[scan_document(path, "txt", ALPHA.len(), SHA_ALPHA)]).into_bytes(),
        ));
    }
    cases.push((
        "duplicate_exact_path",
        scan_inventory(&[
            scan_document("nested/alpha.txt", "txt", ALPHA.len(), SHA_ALPHA),
            scan_document("nested/alpha.txt", "txt", ALPHA.len(), SHA_ALPHA),
        ])
        .into_bytes(),
    ));
    cases.push((
        "duplicate_casefold_path",
        scan_inventory(&[
            scan_document("Alpha.txt", "txt", ALPHA.len(), SHA_ALPHA),
            scan_document("alpha.txt", "txt", ALPHA.len(), SHA_ALPHA),
        ])
        .into_bytes(),
    ));
    cases.push((
        "component_prefix_conflict",
        scan_inventory(&[
            scan_document("dir", "txt", ALPHA.len(), SHA_ALPHA),
            scan_document("dir/file.txt", "txt", ALPHA.len(), SHA_ALPHA),
        ])
        .into_bytes(),
    ));

    assert_rejected_inventories(&temp, &source, &cases)?;

    let mut valid_deep_components: Vec<String> =
        (1..=31).map(|index| format!("d{index:02}")).collect();
    valid_deep_components.push(String::from("leaf.txt"));
    let valid_deep = valid_deep_components.join("/");
    let deep_dir = valid_deep
        .rsplit_once('/')
        .map(|(dir, _)| dir)
        .ok_or("deep fixture path missing separator")?;
    temp.write(&format!("source/{valid_deep}"), ALPHA)?;
    assert!(fs::metadata(source.join(deep_dir))?.is_dir());

    let inventory = temp.write(
        "deep-inventory.json",
        scan_inventory(&[scan_document(&valid_deep, "txt", ALPHA.len(), SHA_ALPHA)]).as_bytes(),
    )?;
    let output = run_verify(&inventory, &source)?;
    assert_batch(
        "valid_32_component_path",
        &output,
        0,
        &summary(1, 0, 0, 0, 0),
        "",
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn verify_path_matching_is_exact_case_and_ignores_unlisted_case_variants()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t17-case-parity")?;
    let source = temp.create_dir("source")?;
    temp.write("source/nested/alpha.txt", ALPHA)?;
    temp.write("source/nested/ALPHA.txt", BETA)?;

    let lower_inventory = temp.write(
        "lower.json",
        scan_inventory(&[scan_document(
            "nested/alpha.txt",
            "txt",
            ALPHA.len(),
            SHA_ALPHA,
        )])
        .as_bytes(),
    )?;
    let output = run_verify(&lower_inventory, &source)?;
    assert_batch("exact_case_match", &output, 0, &summary(1, 0, 0, 0, 0), "");

    let mixed_inventory = temp.write(
        "mixed.json",
        scan_inventory(&[scan_document(
            "nested/Alpha.txt",
            "txt",
            ALPHA.len(),
            SHA_ALPHA,
        )])
        .as_bytes(),
    )?;
    let output = run_verify(&mixed_inventory, &source)?;
    assert_batch(
        "case_mismatch_is_missing",
        &output,
        1,
        &summary(0, 1, 0, 0, 0),
        "",
    );
    Ok(())
}

#[test]
fn verify_reports_missing_changed_and_extra_originals_with_exact_summary()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t17-mismatch")?;
    let source = basic_source(&temp, "source")?;
    temp.write("source/extra/unlisted.txt", EXTRA)?;
    temp.write("source/nested/alpha-copy.txt", ALPHA)?;

    temp.write("source/beta.md", b"# SYNTH_T172_BETB\r\nline\r\n")?;

    let cases: Vec<(&str, Vec<u8>, i32, String)> = vec![
        (
            "missing_only",
            scan_inventory(&[scan_document("absent.txt", "txt", ALPHA.len(), SHA_ALPHA)])
                .into_bytes(),
            1,
            summary(0, 1, 0, 0, 0),
        ),
        (
            "changed_only",
            scan_inventory(&[scan_document("beta.md", "md", BETA.len(), SHA_BETA)]).into_bytes(),
            1,
            summary(0, 0, 1, 0, 0),
        ),
        (
            "matched_missing_changed_with_extras",
            scan_inventory(&[
                scan_document("absent.txt", "txt", ALPHA.len(), SHA_ALPHA),
                scan_document("beta.md", "md", BETA.len(), SHA_BETA),
                scan_document("nested/alpha.txt", "txt", ALPHA.len(), SHA_ALPHA),
            ])
            .into_bytes(),
            1,
            summary(1, 1, 1, 0, 0),
        ),
    ];

    let mut paths = Vec::new();
    for (case_id, bytes, _, _) in &cases {
        let path = temp.write(&format!("inventories/{case_id}.json"), bytes)?;
        paths.push((*case_id, path));
    }
    let before = snapshot_tree(temp.path())?;
    for ((case_id, _, code, expected_summary), (_, path)) in cases.iter().zip(paths.iter()) {
        let output = run_verify(path, &source)?;
        assert_batch(case_id, &output, *code, expected_summary, "");
        assert_no_markers(
            case_id,
            &output,
            &[
                CONTENT_MARKER,
                "nested/alpha.txt",
                "beta.md",
                SHA_ALPHA,
                SHA_BETA,
            ],
        );
    }
    let after = snapshot_tree(temp.path())?;
    assert!(before == after, "filesystem changed during mismatch checks");
    Ok(())
}

#[test]
fn verify_complete_scan_inventory_matches_ignoring_extra_files_without_writes()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t17-scan-inventory")?;
    let source = basic_source(&temp, "source")?;
    temp.write("source/extra/unlisted.txt", EXTRA)?;
    temp.write("source/caf\u{e9}.txt", MULTIBYTE)?;
    let inventory = temp.write(
        "inventory.json",
        scan_inventory(&[
            scan_document("beta.md", "md", BETA.len(), SHA_BETA),
            scan_document("caf\u{e9}.txt", "txt", MULTIBYTE.len(), SHA_MULTIBYTE),
            scan_document("empty.txt", "txt", EMPTY.len(), SHA_EMPTY),
            scan_document("nested/alpha.txt", "txt", ALPHA.len(), SHA_ALPHA),
        ])
        .as_bytes(),
    )?;

    let before = snapshot_tree(temp.path())?;
    let output = run_verify(&inventory, &source)?;
    assert_batch(
        "complete_scan_inventory",
        &output,
        0,
        &summary(4, 0, 0, 0, 0),
        "",
    );
    assert_no_markers(
        "complete_scan_inventory",
        &output,
        &[
            CONTENT_MARKER,
            "beta.md",
            "empty.txt",
            "nested/alpha.txt",
            "caf\u{e9}.txt",
            SHA_ALPHA,
            SHA_BETA,
            SHA_EMPTY,
            SHA_MULTIBYTE,
        ],
    );
    let after = snapshot_tree(temp.path())?;
    assert!(
        before == after,
        "filesystem changed during scan verification"
    );
    Ok(())
}

#[test]
fn verify_processed_inventory_ignores_copy_fields_and_checks_originals()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t17-processed-inventory")?;
    let source = basic_source(&temp, "source")?;
    // An extra published-copy-like file inside the source must not matter.
    temp.write("source/00001.txt", EXTRA)?;

    let first = temp.write(
        "first.json",
        processed_inventory(
            Some(TARGET_MARKER),
            &[
                published_document(
                    "beta.md",
                    "md",
                    BETA.len(),
                    SHA_BETA,
                    "00002.md",
                    SHA_PROCESSED_FAKE,
                ),
                published_document(
                    "nested/alpha.txt",
                    "txt",
                    ALPHA.len(),
                    SHA_ALPHA,
                    "00001.txt",
                    SHA_GAMMA,
                ),
            ],
        )
        .as_bytes(),
    )?;

    let before = snapshot_tree(temp.path())?;
    let output = run_verify(&first, &source)?;
    assert_batch(
        "processed_inventory_match",
        &output,
        0,
        &summary(2, 0, 0, 0, 0),
        "",
    );
    assert_no_markers(
        "processed_inventory_match",
        &output,
        &[
            TARGET_MARKER,
            "beta.md",
            "nested/alpha.txt",
            "00001.txt",
            "00002.md",
            SHA_ALPHA,
            SHA_BETA,
            SHA_PROCESSED_FAKE,
            SHA_GAMMA,
        ],
    );
    let after = snapshot_tree(temp.path())?;
    assert!(
        before == after,
        "filesystem changed during processed verification"
    );

    let changed_copy_fields = temp.write(
        "copy-fields-changed.json",
        processed_inventory(
            Some(TARGET_MARKER),
            &[
                published_document("beta.md", "md", BETA.len(), SHA_BETA, "00009.md", SHA_EMPTY),
                published_document(
                    "nested/alpha.txt",
                    "txt",
                    ALPHA.len(),
                    SHA_ALPHA,
                    "00008.txt",
                    SHA_PROCESSED_FAKE,
                ),
            ],
        )
        .as_bytes(),
    )?;
    let output = run_verify(&changed_copy_fields, &source)?;
    assert_batch(
        "processed_copy_fields_ignored",
        &output,
        0,
        &summary(2, 0, 0, 0, 0),
        "",
    );

    temp.write("source/nested/alpha.txt", b"SYNTH_T172_ALPHB\n")?;
    let before_changed = snapshot_tree(temp.path())?;
    let output = run_verify(&first, &source)?;
    assert_batch(
        "processed_inventory_changed_original",
        &output,
        1,
        &summary(1, 0, 1, 0, 0),
        "",
    );
    let after_changed = snapshot_tree(temp.path())?;
    assert!(
        before_changed == after_changed,
        "filesystem changed during changed-original verification"
    );
    Ok(())
}

#[test]
fn verify_does_not_run_detectors_or_sanitizer() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t17-no-detectors")?;
    let source = temp.create_dir("source")?;
    temp.write("source/dni.txt", DNI_CONTENT)?;
    temp.write("source/secret.txt", SECRET_CONTENT)?;
    let inventory = temp.write(
        "inventory.json",
        scan_inventory(&[
            scan_document("dni.txt", "txt", DNI_CONTENT.len(), SHA_DNI),
            scan_document("secret.txt", "txt", SECRET_CONTENT.len(), SHA_SECRET),
        ])
        .as_bytes(),
    )?;
    let before = snapshot_tree(temp.path())?;
    let output = run_verify(&inventory, &source)?;
    assert_batch(
        "no_detectors_or_sanitizer",
        &output,
        0,
        &summary(2, 0, 0, 0, 0),
        "",
    );
    assert_no_markers(
        "no_detectors_or_sanitizer",
        &output,
        &[
            "ID 12345678Z",
            "AKIAABCDEFGHIJKLMNOP",
            "dni.txt",
            "secret.txt",
            SHA_DNI,
            SHA_SECRET,
        ],
    );
    let after = snapshot_tree(temp.path())?;
    assert!(
        before == after,
        "filesystem changed during detector-free verification"
    );
    Ok(())
}

#[test]
fn verify_counts_over_cap_original_as_changed() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t17-over-cap")?;
    let source = temp.create_dir("source")?;
    let big = source.join("big.txt");
    let file = File::create(&big)?;
    file.set_len((ORIGINAL_BYTE_CAP + 1) as u64)?;
    drop(file);
    let inventory = temp.write(
        "inventory.json",
        scan_inventory(&[scan_document(
            "big.txt",
            "txt",
            ORIGINAL_BYTE_CAP + 1,
            SHA_ZERO_OVER_CAP,
        )])
        .as_bytes(),
    )?;
    let output = run_verify(&inventory, &source)?;
    assert_batch("over_cap_original", &output, 1, &summary(0, 0, 1, 0, 0), "");
    Ok(())
}

#[test]
fn verify_rejects_invalid_roots_and_accepts_safe_directory_roots() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t17-roots")?;
    let source = basic_source(&temp, "source")?;
    let inventory = temp.write(
        "inventory.json",
        scan_inventory(&[scan_document(
            "nested/alpha.txt",
            "txt",
            ALPHA.len(),
            SHA_ALPHA,
        )])
        .as_bytes(),
    )?;
    let file_root = temp.write("not-a-directory.txt", b"not a directory")?;

    let before = snapshot_tree(temp.path())?;
    let cases = [
        ("missing_root", temp.join("missing-root")),
        ("file_root", file_root.clone()),
        ("inventory_as_root", inventory.clone()),
    ];
    for (case_id, root) in &cases {
        let output = run_verify(&inventory, root)?;
        assert_prerequisite_failure(case_id, &output, ERROR_ROOT);
    }
    let after = snapshot_tree(temp.path())?;
    assert!(
        before == after,
        "filesystem changed during invalid root checks"
    );

    let absolute = run_verify(&inventory, &source)?;
    assert_batch("absolute_root", &absolute, 0, &summary(1, 0, 0, 0, 0), "");

    let trailing = PathBuf::from(format!(
        "{}{}",
        source.to_string_lossy(),
        std::path::MAIN_SEPARATOR
    ));
    let output = run_verify(&inventory, &trailing)?;
    assert_batch(
        "trailing_separator_root",
        &output,
        0,
        &summary(1, 0, 0, 0, 0),
        "",
    );

    let relative = run_verify_in(&inventory, Path::new("source"), temp.path())?;
    assert_batch("relative_root", &relative, 0, &summary(1, 0, 0, 0, 0), "");

    let relative_dot = run_verify_in(&inventory, Path::new("./source"), temp.path())?;
    assert_batch(
        "dot_relative_root",
        &relative_dot,
        0,
        &summary(1, 0, 0, 0, 0),
        "",
    );
    Ok(())
}

#[test]
fn verify_streams_contain_no_private_markers_and_writes_nothing() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t17-privacy-markers")?;
    let source = temp.create_dir("source")?;
    let source_file = format!("nested/{PATH_MARKER}.txt");
    temp.write(&format!("source/{source_file}"), ALPHA)?;
    let valid_inventory = temp.write(
        "inventory.json",
        scan_inventory(&[scan_document(&source_file, "txt", ALPHA.len(), SHA_ALPHA)]).as_bytes(),
    )?;
    let bad_inventory = temp.write("bad.json", format!("{{\"{MALFORMED_MARKER}\":").as_bytes())?;
    let temp_text = temp.path().to_string_lossy().into_owned();
    let markers = [
        CONTENT_MARKER,
        PATH_MARKER,
        TARGET_MARKER,
        MALFORMED_MARKER,
        SHA_ALPHA,
        temp_text.as_str(),
    ];

    let before = snapshot_tree(temp.path())?;

    let output = run_verify(&valid_inventory, &source)?;
    assert_batch("privacy_match", &output, 0, &summary(1, 0, 0, 0, 0), "");
    assert_no_markers("privacy_match", &output, &markers);

    let output = run_verify(&bad_inventory, &source)?;
    assert_prerequisite_failure("privacy_bad_inventory", &output, ERROR_INVENTORY);
    assert_no_markers("privacy_bad_inventory", &output, &markers);

    let missing_root = temp.join(&format!("missing-{PATH_MARKER}"));
    let output = run_verify(&valid_inventory, &missing_root)?;
    assert_prerequisite_failure("privacy_bad_root", &output, ERROR_ROOT);
    assert_no_markers("privacy_bad_root", &output, &markers);

    let after = snapshot_tree(temp.path())?;
    assert!(
        before == after,
        "filesystem changed during privacy verification runs"
    );

    temp.write(&format!("source/{source_file}"), BETA)?;
    let before_changed = snapshot_tree(temp.path())?;
    let output = run_verify(&valid_inventory, &source)?;
    assert_batch("privacy_changed", &output, 1, &summary(0, 0, 1, 0, 0), "");
    assert_no_markers("privacy_changed", &output, &markers);
    let after_changed = snapshot_tree(temp.path())?;
    assert!(
        before_changed == after_changed,
        "filesystem changed during changed privacy verification"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn verify_validates_complete_inventory_before_any_source_access() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t17-validate-first")?;
    let source = temp.create_dir("source")?;
    make_fifo(&source.join("blocked.txt"))?;
    let first = scan_document("blocked.txt", "txt", ALPHA.len(), SHA_ALPHA);
    let invalid_second = scan_document("nested/alpha.txt", "txt", ALPHA.len(), "not-a-digest");
    let inventory = temp.write(
        "inventory.json",
        private_inventory(
            "scan_inventory",
            "complete",
            0,
            None,
            &[first, invalid_second],
        )
        .as_bytes(),
    )?;

    let output = run_verify_with_timeout(&inventory, &source, Duration::from_secs(5))?;
    assert_prerequisite_failure(
        "invalid_inventory_before_fifo_access",
        &output,
        ERROR_INVENTORY,
    );

    let output = run_verify(&inventory, &temp.join("missing-root"))?;
    assert_prerequisite_failure(
        "invalid_inventory_before_root_check",
        &output,
        ERROR_INVENTORY,
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn verify_rejects_links_and_escape_resolution_as_unsafe() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new("t17-unsafe-links")?;
    let source = temp.create_dir("source")?;
    temp.write("source/nested/alpha.txt", ALPHA)?;
    let outside = temp.write("outside/target.txt", ALPHA)?;
    let outside_dir = temp.create_dir("outside-dir")?;
    fs::write(outside_dir.join("alpha.txt"), ALPHA)?;
    symlink(&outside, source.join("link-out.txt"))?;
    symlink("nested/alpha.txt", source.join("link-in.txt"))?;
    symlink("cycle.txt", source.join("cycle.txt"))?;
    symlink(&outside_dir, source.join("dirlink"))?;

    let timeout = Duration::from_secs(5);
    let inventory_link_out = temp.write(
        "link-out.json",
        scan_inventory(&[
            scan_document("link-out.txt", "txt", ALPHA.len(), SHA_ALPHA),
            scan_document("nested/alpha.txt", "txt", ALPHA.len(), SHA_ALPHA),
        ])
        .as_bytes(),
    )?;
    let inventory_link_in = temp.write(
        "link-in.json",
        scan_inventory(&[scan_document("link-in.txt", "txt", ALPHA.len(), SHA_ALPHA)]).as_bytes(),
    )?;
    let inventory_cycle = temp.write(
        "cycle.json",
        scan_inventory(&[scan_document("cycle.txt", "txt", ALPHA.len(), SHA_ALPHA)]).as_bytes(),
    )?;
    let inventory_dirlink = temp.write(
        "dirlink.json",
        scan_inventory(&[scan_document(
            "dirlink/alpha.txt",
            "txt",
            ALPHA.len(),
            SHA_ALPHA,
        )])
        .as_bytes(),
    )?;
    let inventory_unsafe_missing = temp.write(
        "unsafe-missing.json",
        scan_inventory(&[
            scan_document("absent.txt", "txt", ALPHA.len(), SHA_ALPHA),
            scan_document("link-out.txt", "txt", ALPHA.len(), SHA_ALPHA),
        ])
        .as_bytes(),
    )?;

    let before = snapshot_tree(temp.path())?;

    let output = run_verify_with_timeout(&inventory_link_out, &source, timeout)?;
    assert_batch(
        "symlink_escape_with_match",
        &output,
        2,
        &summary(1, 0, 0, 1, 0),
        ERROR_UNSAFE,
    );
    assert_no_markers(
        "symlink_escape_with_match",
        &output,
        &["link-out.txt", "nested/alpha.txt", SHA_ALPHA],
    );

    let output = run_verify_with_timeout(&inventory_link_in, &source, timeout)?;
    assert_batch(
        "symlink_inside_root",
        &output,
        2,
        &summary(0, 0, 0, 1, 0),
        ERROR_UNSAFE,
    );

    let output = run_verify_with_timeout(&inventory_cycle, &source, timeout)?;
    assert_batch(
        "symlink_cycle",
        &output,
        2,
        &summary(0, 0, 0, 1, 0),
        ERROR_UNSAFE,
    );

    let output = run_verify_with_timeout(&inventory_dirlink, &source, timeout)?;
    assert_batch(
        "symlinked_directory_component",
        &output,
        2,
        &summary(0, 0, 0, 1, 0),
        ERROR_UNSAFE,
    );

    let output = run_verify_with_timeout(&inventory_unsafe_missing, &source, timeout)?;
    assert_batch(
        "unsafe_precedes_missing",
        &output,
        2,
        &summary(0, 1, 0, 1, 0),
        ERROR_UNSAFE,
    );

    let after = snapshot_tree(temp.path())?;
    assert!(
        before == after,
        "filesystem changed during symlink verification"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn verify_denied_reads_and_precedence_yield_operational_status_4() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let temp = TempDir::new("t17-operational")?;
    let source = temp.create_dir("source")?;
    temp.write("source/nested/alpha.txt", ALPHA)?;
    let denied = temp.write("source/denied.txt", BETA)?;
    let denied_second = temp.write("source/denied-second.txt", GAMMA)?;
    let outside = temp.write("outside/target.txt", ALPHA)?;
    symlink(&outside, source.join("link-out.txt"))?;
    set_mode(&denied, 0o000)?;
    set_mode(&denied_second, 0o000)?;

    if File::open(&denied).is_ok() {
        set_mode(&denied, 0o600)?;
        set_mode(&denied_second, 0o600)?;
        return Ok(());
    }

    let before_mode = fs::symlink_metadata(&denied)?.permissions().mode() & 0o777;

    let inventory = temp.write(
        "denied-with-match.json",
        scan_inventory(&[
            scan_document("denied.txt", "txt", BETA.len(), SHA_BETA),
            scan_document("nested/alpha.txt", "txt", ALPHA.len(), SHA_ALPHA),
        ])
        .as_bytes(),
    )?;
    let output = run_verify(&inventory, &source)?;
    assert_batch(
        "operational_with_match",
        &output,
        4,
        &summary(1, 0, 0, 0, 1),
        ERROR_FAILED,
    );
    let after_mode = fs::symlink_metadata(&denied)?.permissions().mode() & 0o777;
    assert_eq!(before_mode, after_mode, "permissions changed during verify");

    let inventory = temp.write(
        "precedence-all.json",
        scan_inventory(&[
            scan_document("absent.txt", "txt", ALPHA.len(), SHA_ALPHA),
            scan_document("denied.txt", "txt", BETA.len(), SHA_BETA),
            scan_document("link-out.txt", "txt", ALPHA.len(), SHA_ALPHA),
            scan_document("nested/alpha.txt", "txt", ALPHA.len(), SHA_ALPHA),
        ])
        .as_bytes(),
    )?;
    let output = run_verify(&inventory, &source)?;
    assert_batch(
        "operational_over_unsafe_missing_and_match",
        &output,
        4,
        &summary(1, 1, 0, 1, 1),
        ERROR_FAILED,
    );

    let inventory = temp.write(
        "denied-with-missing.json",
        scan_inventory(&[
            scan_document("absent.txt", "txt", ALPHA.len(), SHA_ALPHA),
            scan_document("denied.txt", "txt", BETA.len(), SHA_BETA),
        ])
        .as_bytes(),
    )?;
    let output = run_verify(&inventory, &source)?;
    assert_batch(
        "operational_over_missing",
        &output,
        4,
        &summary(0, 1, 0, 0, 1),
        ERROR_FAILED,
    );

    let inventory = temp.write(
        "two-denied.json",
        scan_inventory(&[
            scan_document("denied-second.txt", "txt", GAMMA.len(), SHA_GAMMA),
            scan_document("denied.txt", "txt", BETA.len(), SHA_BETA),
        ])
        .as_bytes(),
    )?;
    let output = run_verify(&inventory, &source)?;
    assert_batch(
        "two_operational_failures",
        &output,
        4,
        &summary(0, 0, 0, 0, 2),
        ERROR_FAILED,
    );

    set_mode(&denied, 0o600)?;
    set_mode(&denied_second, 0o600)?;
    assert_eq!(fs::read(&denied)?, BETA, "denied source bytes changed");
    assert_eq!(
        fs::read(&denied_second)?,
        GAMMA,
        "second denied source bytes changed"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn verify_output_failures_return_status_4() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t17-output-failure")?;
    let source = basic_source(&temp, "source")?;
    let matching = temp.write(
        "matching.json",
        scan_inventory(&[scan_document(
            "nested/alpha.txt",
            "txt",
            ALPHA.len(),
            SHA_ALPHA,
        )])
        .as_bytes(),
    )?;
    let missing = temp.write(
        "missing.json",
        scan_inventory(&[scan_document("absent.txt", "txt", ALPHA.len(), SHA_ALPHA)]).as_bytes(),
    )?;

    let output = run_verify_with_stdio(&matching, &source, dev_full()?, Stdio::piped())?;
    assert_batch("stdout_full_on_match", &output, 4, "", ERROR_FAILED);

    let output = run_verify_with_stdio(&missing, &source, dev_full()?, Stdio::piped())?;
    assert_batch("stdout_full_on_mismatch", &output, 4, "", ERROR_FAILED);

    let usage_failure = Command::new(env!("CARGO_BIN_EXE_veilrag"))
        .arg("verify")
        .stdout(Stdio::piped())
        .stderr(dev_full()?)
        .spawn()?
        .wait_with_output()?;
    assert_eq!(
        usage_failure.status.code(),
        Some(4),
        "stderr output failure on usage must exit 4"
    );
    assert!(
        usage_failure.stdout.is_empty(),
        "usage output failure must not write stdout"
    );

    let invalid_inventory = temp.write("invalid.json", b"{".as_slice())?;
    let output = run_verify_with_stdio(&invalid_inventory, &source, Stdio::piped(), dev_full()?)?;
    assert_batch("stderr_full_on_invalid_inventory", &output, 4, "", "");

    let output = run_verify_with_stdio(&matching, &source, dev_full()?, dev_full()?)?;
    assert_batch("both_streams_full", &output, 4, "", "");
    Ok(())
}

#[test]
fn verify_does_not_create_or_modify_files_for_any_completed_or_rejected_run()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t17-no-writes")?;
    let source = basic_source(&temp, "source")?;
    temp.write("source/extra.txt", EXTRA)?;
    let inventory = temp.write(
        "inventory.json",
        scan_inventory(&[
            scan_document("absent.txt", "txt", ALPHA.len(), SHA_ALPHA),
            scan_document("nested/alpha.txt", "txt", ALPHA.len(), SHA_ALPHA),
        ])
        .as_bytes(),
    )?;
    let before = snapshot_tree(temp.path())?;
    let output = run_verify(&inventory, &source)?;
    assert_batch(
        "no_writes_status_1",
        &output,
        1,
        &summary(1, 1, 0, 0, 0),
        "",
    );
    let after = snapshot_tree(temp.path())?;
    assert!(before == after, "filesystem changed during verify status 1");

    let output = run_verify(&temp.join("missing-inventory.json"), &source)?;
    assert_prerequisite_failure("no_writes_missing_inventory", &output, ERROR_INVENTORY);
    let after = snapshot_tree(temp.path())?;
    assert!(before == after, "filesystem changed during verify status 2");
    Ok(())
}
