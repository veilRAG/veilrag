#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::ffi::OsStr;
use std::fs;

use common::{RunOutput, TempDir, run_veilrag};

const SOURCE_DIR_MARKER: &str = "PRIVATE_SOURCE_MARKER";
const DEST_DIR_MARKER: &str = "PRIVATE_DEST_MARKER";
const FILE_NAME_MARKER: &str = "PRIVATE_FILE_MARKER";
const DNI_MARKER: &str = "12345678Z";
const EMAIL_MARKER: &str = "private_marker@example.invalid";
const ADVISORY_VALUE_MARKER: &str = "PRIVATE_DIAGNOSIS_DETAIL";

fn assert_no_markers(output: &RunOutput, extra_markers: &[&str], case_id: &str) {
    let base_markers = [
        SOURCE_DIR_MARKER,
        DEST_DIR_MARKER,
        FILE_NAME_MARKER,
        DNI_MARKER,
        EMAIL_MARKER,
        ADVISORY_VALUE_MARKER,
        "00001.txt",
        "00002.txt",
        "00003.txt",
    ];
    for (index, marker) in base_markers.iter().chain(extra_markers.iter()).enumerate() {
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

#[cfg(target_os = "linux")]
#[test]
fn sanitize_never_discloses_markers_across_clean_advisory_withheld_and_error_channels()
-> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new("sanitize-privacy")?;
    let src = temp.create_dir(SOURCE_DIR_MARKER)?;
    let secret_marker = format!("ghp_{}", "A".repeat(36));

    // 1. Clean + advisory + secret run (exit 0 with stderr review warning).
    temp.write(
        &format!("{SOURCE_DIR_MARKER}/{FILE_NAME_MARKER}_1.txt"),
        format!(
            "id={DNI_MARKER}\nemail={EMAIL_MARKER}\ntoken={secret_marker}\ndiagnosis: {ADVISORY_VALUE_MARKER}\n"
        )
        .as_bytes(),
    )?;
    let dst_ok = temp.join(DEST_DIR_MARKER);
    let out_ok = run_veilrag(
        [
            OsStr::new("sanitize"),
            src.as_os_str(),
            OsStr::new("--output-dir"),
            dst_ok.as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out_ok.code, Some(0));
    assert_no_markers(&out_ok, &[secret_marker.as_str()], "advisory_and_secrets");

    // Verify no original filename or actionable marker leaks into emitted file names or bytes.
    let emitted = fs::read_to_string(dst_ok.join("00001.txt"))?;
    assert!(!emitted.contains(DNI_MARKER));
    assert!(!emitted.contains(EMAIL_MARKER));
    assert!(!emitted.contains(&secret_marker));
    for entry in fs::read_dir(&dst_ok)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        assert!(!name.contains(FILE_NAME_MARKER));
        assert!(!name.starts_with('.'));
    }

    // 2. Existing destination preflight error (exit 2).
    let out_exists = run_veilrag(
        [
            OsStr::new("sanitize"),
            src.as_os_str(),
            OsStr::new("--output-dir"),
            dst_ok.as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out_exists.code, Some(2));
    assert!(out_exists.stdout.is_empty());
    assert_no_markers(&out_exists, &[secret_marker.as_str()], "existing_dest");

    // 3. Usage error with sensitive argument markers (exit 2).
    let bad_flag = format!("--{FILE_NAME_MARKER}");
    let out_usage = run_veilrag(
        [
            OsStr::new("sanitize"),
            OsStr::new(&bad_flag),
            src.as_os_str(),
            OsStr::new("--output-dir"),
            temp.join(&format!("{DEST_DIR_MARKER}_unused")).as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out_usage.code, Some(2));
    assert!(out_usage.stdout.is_empty());
    assert_no_markers(&out_usage, &[secret_marker.as_str()], "usage_error");

    // 4. Incomplete run with malformed JSON, invalid UTF-8, forbidden key and symlink omission (exit 3).
    temp.write(
        &format!("{SOURCE_DIR_MARKER}/{FILE_NAME_MARKER}_bad.json"),
        format!("{{\"{DNI_MARKER}\":\"ok\"}}").as_bytes(),
    )?;
    temp.write(
        &format!("{SOURCE_DIR_MARKER}/{FILE_NAME_MARKER}_invalid.txt"),
        b"\xff\xfe",
    )?;
    let external = temp.write("external_secret.txt", DNI_MARKER.as_bytes())?;
    symlink(&external, src.join(format!("{FILE_NAME_MARKER}_link.txt")))?;
    let dst_incomplete = temp.join(&format!("{DEST_DIR_MARKER}_incomplete"));
    let out_inc = run_veilrag(
        [
            OsStr::new("sanitize"),
            src.as_os_str(),
            OsStr::new("--output-dir"),
            dst_incomplete.as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out_inc.code, Some(3));
    assert_no_markers(&out_inc, &[secret_marker.as_str()], "incomplete_run");

    // 5. Preflight invalid root with sensitive path name (exit 2).
    let missing = temp.join(&format!("{SOURCE_DIR_MARKER}_missing"));
    let out_missing = run_veilrag(
        [
            OsStr::new("sanitize"),
            missing.as_os_str(),
            OsStr::new("--output-dir"),
            temp.join(&format!("{DEST_DIR_MARKER}_missing")).as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out_missing.code, Some(2));
    assert!(out_missing.stdout.is_empty());
    assert_no_markers(&out_missing, &[secret_marker.as_str()], "missing_root");

    Ok(())
}
