#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::Path;

use common::{TempDir, assert_bytes_unchanged, run_veilrag};

const TEN_MIB: usize = 10 * 1024 * 1024;

fn expected_summary(published: usize, withheld: usize, review: usize, incomplete: bool) -> String {
    let flag = if incomplete { "yes" } else { "no" };
    format!(
        "Published: {published}\nWithheld: {withheld}\nReview required: {review}\nIncomplete: {flag}\n"
    )
}

fn snapshot_dir(dir: &Path) -> Result<BTreeMap<OsString, Vec<u8>>, Box<dyn Error>> {
    let mut map = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let bytes = fs::read(entry.path())?;
        map.insert(name, bytes);
    }
    Ok(map)
}

#[cfg(unix)]
fn assert_private_modes(dir: &Path) -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;

    let dir_mode = fs::symlink_metadata(dir)?.permissions().mode() & 0o7777;
    assert_eq!(dir_mode, 0o700, "output directory must be 0700");
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        assert!(meta.file_type().is_file(), "unexpected non-file in output");
        let file_mode = meta.permissions().mode() & 0o7777;
        assert_eq!(file_mode, 0o600, "published file must be 0600");
    }
    Ok(())
}

#[test]
fn sanitize_help_and_global_help_match_contract() -> Result<(), Box<dyn Error>> {
    let global = run_veilrag(["--help"], None)?;
    assert_eq!(global.code, Some(0));
    assert!(global.stderr.is_empty());
    assert!(global.stdout.contains("scan"));
    assert!(global.stdout.contains("sanitize"));

    let long = run_veilrag(["sanitize", "--help"], None)?;
    let short = run_veilrag(["sanitize", "-h"], None)?;
    assert_eq!(long.code, Some(0));
    assert_eq!(short.code, Some(0));
    assert!(long.stderr.is_empty());
    assert!(short.stderr.is_empty());
    assert_eq!(long.stdout, short.stdout);

    assert!(long.stdout.contains("--output-dir"));
    assert!(long.stdout.contains("--mode"));
    assert!(long.stdout.contains("mask"));
    assert!(long.stdout.contains("pseudonymize"));
    assert!(long.stdout.contains(".txt"));
    assert!(long.stdout.contains(".json"));
    assert!(long.stdout.contains(".env"));
    assert!(long.stdout.contains("review"));
    assert!(long.stdout.contains("stable"));

    for available in ["--manifest", "--target-ai", "--redact-paths"] {
        assert!(long.stdout.contains(available));
    }
    for unavailable in ["--allow-incomplete", "--fail-on"] {
        assert!(
            !long.stdout.contains(unavailable),
            "sanitize help must not advertise unavailable flag {unavailable}"
        );
    }

    Ok(())
}

#[test]
fn sanitize_rejects_unsupported_and_invalid_cli_arguments_without_mutating_fs()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("sanitize-invalid-args")?;
    let src = temp.create_dir("src")?;
    let sample = temp.write("src/a.txt", b"ID 12345678Z\n")?;
    let dst = temp.join("dst");

    let cases: Vec<Vec<OsString>> = vec![
        vec!["sanitize".into()],
        vec!["sanitize".into(), src.as_os_str().into()],
        vec![
            "sanitize".into(),
            "--output-dir".into(),
            dst.as_os_str().into(),
        ],
        vec!["sanitize".into(), "--allow-incomplete".into()],
        vec!["sanitize".into(), "--manifest".into()],
        vec!["sanitize".into(), "--redact-paths".into()],
        vec!["sanitize".into(), "--target-ai".into()],
        vec!["sanitize".into(), "--fail-on".into()],
        vec![
            "sanitize".into(),
            "--allow-incomplete".into(),
            "--output-dir".into(),
            dst.as_os_str().into(),
            src.as_os_str().into(),
        ],
        vec![
            "sanitize".into(),
            "--manifest".into(),
            temp.join("m.json").into(),
            "--manifest=duplicate".into(),
            "--output-dir".into(),
            dst.as_os_str().into(),
            src.as_os_str().into(),
        ],
        vec![
            "sanitize".into(),
            "--mode".into(),
            "bogus".into(),
            "--output-dir".into(),
            dst.as_os_str().into(),
            src.as_os_str().into(),
        ],
        vec![
            "sanitize".into(),
            "--mode=mask".into(),
            "--mode=pseudonymize".into(),
            "--output-dir".into(),
            dst.as_os_str().into(),
            src.as_os_str().into(),
        ],
        vec![
            "sanitize".into(),
            "--output-dir".into(),
            dst.as_os_str().into(),
            "--output-dir".into(),
            temp.join("dst2").into(),
            src.as_os_str().into(),
        ],
        vec![
            "sanitize".into(),
            "--output-dir=".into(),
            src.as_os_str().into(),
        ],
        vec![
            "sanitize".into(),
            "--output-dir".into(),
            dst.as_os_str().into(),
            src.as_os_str().into(),
            "extra".into(),
        ],
        vec!["sanitize".into(), "--help".into(), src.as_os_str().into()],
    ];

    for args in &cases {
        let output = run_veilrag(args, None)?;
        assert_eq!(output.code, Some(2), "expected exit 2 for {args:?}");
        assert!(
            output.stdout.is_empty(),
            "expected empty stdout for {args:?}"
        );
        assert!(!output.stderr.is_empty(), "expected stderr for {args:?}");
        assert!(
            !dst.exists(),
            "destination must not be created for {args:?}"
        );
    }

    assert_bytes_unchanged("invalid_args", &sample, b"ID 12345678Z\n")?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn sanitize_masks_all_five_formats_and_repeats_deterministically() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("sanitize-five-formats")?;
    let src = temp.create_dir("src")?;
    let fixtures: [(&str, &[u8]); 6] = [
        ("a.txt", b"ID 12345678Z\r\n"),
        ("b.md", b"**12345678Z**"),
        ("c.csv", b"\"a\n12345678Z\",ok\r\n"),
        ("d.json", b"{\"x\":\"12345678\\u005a\"}"),
        ("e.env", b"A=\"12345678Z\" # safe\n"),
        ("f.txt", b""),
    ];
    for (name, data) in fixtures {
        temp.write(&format!("src/{name}"), data)?;
    }
    let before_src = snapshot_dir(&src)?;

    let dst1 = temp.join("dst1");
    let out1 = run_veilrag(
        [
            OsStr::new("sanitize"),
            src.as_os_str(),
            OsStr::new("--output-dir"),
            dst1.as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out1.code, Some(0));
    assert_eq!(out1.stdout, expected_summary(6, 0, 0, false));
    assert!(out1.stderr.is_empty());
    assert_private_modes(&dst1)?;

    let expected: BTreeMap<OsString, Vec<u8>> = [
        (OsString::from("00001.txt"), b"ID [REDACTED]\r\n".to_vec()),
        (OsString::from("00002.md"), b"**[REDACTED]**".to_vec()),
        (
            OsString::from("00003.csv"),
            b"\"a\n[REDACTED]\",ok\r\n".to_vec(),
        ),
        (
            OsString::from("00004.json"),
            b"{\"x\":\"[REDACTED]\"}".to_vec(),
        ),
        (
            OsString::from("00005.env"),
            b"A=\"[REDACTED]\" # safe\n".to_vec(),
        ),
        (OsString::from("00006.txt"), b"".to_vec()),
    ]
    .into_iter()
    .collect();
    assert_eq!(snapshot_dir(&dst1)?, expected);
    assert_eq!(snapshot_dir(&src)?, before_src);

    // Repeat into a second fresh destination using `=` option form.
    let dst2 = temp.join("dst2");
    let mut out_arg = OsString::from("--output-dir=");
    out_arg.push(dst2.as_os_str());
    let out2 = run_veilrag(
        [
            OsStr::new("sanitize"),
            OsStr::new("--mode=mask"),
            out_arg.as_os_str(),
            src.as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out2.code, Some(0));
    assert_eq!(out2.stdout, out1.stdout);
    assert!(out2.stderr.is_empty());
    assert_eq!(snapshot_dir(&dst2)?, expected);
    assert_private_modes(&dst2)?;
    assert_eq!(snapshot_dir(&src)?, before_src);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn sanitize_pseudonymize_reserves_existing_tokens_and_resets_per_document()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("sanitize-pseudonymize")?;
    let src = temp.create_dir("src")?;
    temp.write("src/a.txt", b"[REDACTED_00001] 12345678Z 12345678Z")?;
    temp.write("src/b.txt", b"12345678Z")?;
    temp.write(
        "src/c.json",
        b"{\"keep\":\"[REDACTED_00001]\",\"v\":\"12345678\\u005a\",\"v2\":\"12345678Z\"}",
    )?;
    let dst = temp.join("dst");

    let out = run_veilrag(
        [
            OsStr::new("sanitize"),
            OsStr::new("--mode"),
            OsStr::new("pseudonymize"),
            OsStr::new("--output-dir"),
            dst.as_os_str(),
            src.as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out.code, Some(0));
    assert_eq!(out.stdout, expected_summary(3, 0, 0, false));
    assert!(out.stderr.is_empty());

    assert_eq!(
        fs::read(dst.join("00001.txt"))?,
        b"[REDACTED_00001] [REDACTED_00002] [REDACTED_00002]"
    );
    assert_eq!(fs::read(dst.join("00002.txt"))?, b"[REDACTED_00001]");
    assert_eq!(
        fs::read(dst.join("00003.json"))?,
        b"{\"keep\":\"[REDACTED_00001]\",\"v\":\"[REDACTED_00002]\",\"v2\":\"[REDACTED_00002]\"}"
    );
    assert_private_modes(&dst)?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn sanitize_withholds_forbidden_malformed_and_unsupported_siblings_and_continues()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("sanitize-mixed-withholding")?;
    let src = temp.create_dir("src")?;
    temp.write("src/a.json", b"{\"12345678Z\":\"ok\"}")?;
    temp.write("src/b.env", b"A=ok # 12345678Z\n")?;
    temp.write("src/c.csv", b"\"unfinished")?;
    temp.write("src/d.txt", b"12345678Z")?;
    temp.write("src/e.json", b"")?;
    temp.write("src/f.txt", b"\xff")?;
    temp.write("src/g.bin", b"unsupported payload")?;
    temp.write("src/h.env", b"12345678Z=ok\n")?;
    temp.write("src/i.md", b"")?;
    temp.write("src/j.csv", b"")?;
    temp.write("src/k.env", b"")?;
    let before = snapshot_dir(&src)?;

    let dst = temp.join("dst");
    let out = run_veilrag(
        [
            OsStr::new("sanitize"),
            src.as_os_str(),
            OsStr::new("--output-dir"),
            dst.as_os_str(),
        ],
        None,
    )?;

    assert_eq!(out.code, Some(3));
    assert_eq!(out.stdout, expected_summary(4, 7, 0, true));
    assert!(!out.stderr.is_empty());
    assert_private_modes(&dst)?;

    let expected: BTreeMap<OsString, Vec<u8>> = [
        (OsString::from("00001.txt"), b"[REDACTED]".to_vec()),
        (OsString::from("00002.md"), b"".to_vec()),
        (OsString::from("00003.csv"), b"".to_vec()),
        (OsString::from("00004.env"), b"".to_vec()),
    ]
    .into_iter()
    .collect();
    assert_eq!(snapshot_dir(&dst)?, expected);
    assert_eq!(snapshot_dir(&src)?, before);
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn sanitize_reports_advisory_review_once_per_copy_and_masks_secrets() -> Result<(), Box<dyn Error>>
{
    let temp = TempDir::new("sanitize-advisory-secrets")?;
    let src = temp.create_dir("src")?;
    temp.write("src/a.txt", b"diagnosis: synthetic\nsalary: sample\n")?;
    temp.write("src/b.txt", b"diagnosis: none\n")?;
    temp.write("src/c.txt", b"diagnosis: 12345678Z\n")?;
    let secret = format!("ghp_{}", "A".repeat(36));
    temp.write("src/d.txt", secret.as_bytes())?;
    let dst = temp.join("dst");

    let out = run_veilrag(
        [
            OsStr::new("sanitize"),
            src.as_os_str(),
            OsStr::new("--output-dir"),
            dst.as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out.code, Some(0));
    assert_eq!(out.stdout, expected_summary(4, 0, 2, false));
    assert!(out.stderr.contains("review the entire output batch"));

    assert_eq!(
        fs::read(dst.join("00001.txt"))?,
        b"diagnosis: synthetic\nsalary: sample\n"
    );
    assert_eq!(fs::read(dst.join("00002.txt"))?, b"diagnosis: none\n");
    assert_eq!(fs::read(dst.join("00003.txt"))?, b"diagnosis: [REDACTED]\n");
    assert_eq!(fs::read(dst.join("00004.txt"))?, b"[REDACTED]");
    assert_private_modes(&dst)?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn sanitize_rejects_an_unreadable_source_before_creating_output() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new("sanitize-unreadable-source")?;
    let src = temp.create_dir("src")?;
    temp.write("src/a.txt", b"ordinary\n")?;
    let dst = temp.join("dst");
    let permissions = fs::metadata(&src)?.permissions();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o000))?;
    let access = fs::read_dir(&src);
    let out = if access.is_err() {
        Some(run_veilrag(
            [
                OsStr::new("sanitize"),
                src.as_os_str(),
                OsStr::new("--output-dir"),
                dst.as_os_str(),
            ],
            None,
        ))
    } else {
        None
    };
    fs::set_permissions(&src, permissions)?;

    // Privileged test users can read the directory despite its mode.
    if let Some(out) = out {
        assert_eq!(
            access.err().map(|error| error.kind()),
            Some(std::io::ErrorKind::PermissionDenied)
        );
        let out = out?;
        assert_eq!(out.code, Some(2));
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
        assert!(!dst.exists());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn sanitize_preflight_rejects_bad_roots_overlaps_links_and_preserves_existing_dest()
-> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new("sanitize-preflight")?;
    let src = temp.create_dir("src")?;
    temp.write("src/a.txt", b"clean\n")?;

    // 1. Regular file as source root -> exit 2, dst not created.
    let regular = temp.write("single.txt", b"clean\n")?;
    let dst_reg = temp.join("dst_reg");
    let out = run_veilrag(
        [
            OsStr::new("sanitize"),
            regular.as_os_str(),
            OsStr::new("--output-dir"),
            dst_reg.as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out.code, Some(2));
    assert!(out.stdout.is_empty());
    assert!(!out.stderr.is_empty());
    assert!(!dst_reg.exists());

    // 2. Missing source root -> exit 2, dst not created.
    let missing = temp.join("missing");
    let dst_missing = temp.join("dst_missing");
    let out = run_veilrag(
        [
            OsStr::new("sanitize"),
            missing.as_os_str(),
            OsStr::new("--output-dir"),
            dst_missing.as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out.code, Some(2));
    assert!(out.stdout.is_empty());
    assert!(!dst_missing.exists());

    // 3. Symlink source root (bare and trailing slash) -> exit 2.
    let src_link = temp.join("src_link");
    symlink(&src, &src_link)?;
    let dst_link = temp.join("dst_link");
    let out = run_veilrag(
        [
            OsStr::new("sanitize"),
            src_link.as_os_str(),
            OsStr::new("--output-dir"),
            dst_link.as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out.code, Some(2));
    assert!(out.stdout.is_empty());
    assert!(!dst_link.exists());

    let mut trailing = src_link.as_os_str().to_os_string();
    trailing.push("/");
    let out = run_veilrag(
        [
            OsStr::new("sanitize"),
            trailing.as_os_str(),
            OsStr::new("--output-dir"),
            dst_link.as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out.code, Some(2));
    assert!(out.stdout.is_empty());
    assert!(!dst_link.exists());

    // 4. Existing destination directory is rejected and preserved intact.
    let existing_dir = temp.create_dir("existing_dir")?;
    let sentinel = temp.write("existing_dir/keep.txt", b"sentinel data")?;
    let out = run_veilrag(
        [
            OsStr::new("sanitize"),
            src.as_os_str(),
            OsStr::new("--output-dir"),
            existing_dir.as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out.code, Some(2));
    assert!(out.stdout.is_empty());
    assert_bytes_unchanged("existing_dir", &sentinel, b"sentinel data")?;

    // 5. Overlap in both directions and equal path.
    let inside_src = src.join("nested_out");
    let out = run_veilrag(
        [
            OsStr::new("sanitize"),
            src.as_os_str(),
            OsStr::new("--output-dir"),
            inside_src.as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out.code, Some(2));
    assert!(out.stdout.is_empty());
    assert!(!inside_src.exists());

    // Destination equal to source.
    let out = run_veilrag(
        [
            OsStr::new("sanitize"),
            src.as_os_str(),
            OsStr::new("--output-dir"),
            src.as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out.code, Some(2));
    assert!(out.stdout.is_empty());

    // Destination ancestor of source.
    let out = run_veilrag(
        [
            OsStr::new("sanitize"),
            src.as_os_str(),
            OsStr::new("--output-dir"),
            temp.path().as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out.code, Some(2));
    assert!(out.stdout.is_empty());

    // 6. Symlink output destination.
    let dst_symlink = temp.join("dst_symlink");
    symlink(temp.join("nonexistent_target"), &dst_symlink)?;
    let out = run_veilrag(
        [
            OsStr::new("sanitize"),
            src.as_os_str(),
            OsStr::new("--output-dir"),
            dst_symlink.as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out.code, Some(2));
    assert!(out.stdout.is_empty());

    // 7. Traversal omission (symlink inside source) sets Incomplete without inventing a document.
    let outside = temp.write("outside.txt", b"ID 12345678Z\n")?;
    symlink(&outside, src.join("escape.txt"))?;
    let dst_omission = temp.join("dst_omission");
    let out = run_veilrag(
        [
            OsStr::new("sanitize"),
            src.as_os_str(),
            OsStr::new("--output-dir"),
            dst_omission.as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out.code, Some(3));
    assert_eq!(out.stdout, expected_summary(1, 0, 0, true));
    assert!(!out.stderr.is_empty());
    assert_eq!(fs::read(dst_omission.join("00001.txt"))?, b"clean\n");
    assert_private_modes(&dst_omission)?;

    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn sanitize_handles_non_unicode_source_names_and_dash_prefixed_dir() -> Result<(), Box<dyn Error>> {
    use std::os::unix::ffi::OsStrExt;

    let temp = TempDir::new("sanitize-non-unicode")?;
    let dash_src = temp.create_dir("-dash-src")?;
    let non_utf8_name = OsStr::from_bytes(b"doc_\xff_name.txt");
    fs::write(dash_src.join(non_utf8_name), b"ID 12345678Z\n")?;

    let dst = temp.join("dst");
    let out = run_veilrag(
        [
            OsStr::new("sanitize"),
            OsStr::new("--output-dir"),
            dst.as_os_str(),
            OsStr::new("--"),
            dash_src.as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out.code, Some(0));
    assert_eq!(out.stdout, expected_summary(1, 0, 0, false));
    assert!(out.stderr.is_empty());
    assert_eq!(fs::read(dst.join("00001.txt"))?, b"ID [REDACTED]\n");
    assert_private_modes(&dst)?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn sanitize_enforces_ten_mib_boundaries_minus_one_exact_and_plus_one() -> Result<(), Box<dyn Error>>
{
    let temp = TempDir::new("sanitize-10mib")?;
    let src = temp.create_dir("src")?;

    // 1. 10 MiB - 1 with 9-byte DNI -> expands to exact 10 MiB -> published.
    let mut exact_after_mask = vec![b'a'; TEN_MIB - 1];
    exact_after_mask[..10].copy_from_slice(b"12345678Z ");
    temp.write("src/01_minus_one_masked.txt", &exact_after_mask)?;

    // 2. Exact 10 MiB clean -> published.
    let exact_clean = vec![b'b'; TEN_MIB];
    temp.write("src/02_exact_clean.txt", &exact_clean)?;

    // 3. Exact 10 MiB with 9-byte DNI -> expands to 10 MiB + 1 -> withheld.
    let mut overflow_after_mask = vec![b'c'; TEN_MIB];
    overflow_after_mask[..10].copy_from_slice(b"12345678Z ");
    temp.write("src/03_exact_overflow_mask.txt", &overflow_after_mask)?;

    // 4. 10 MiB + 1 clean -> truncated -> withheld.
    let over_limit = vec![b'd'; TEN_MIB + 1];
    temp.write("src/04_plus_one.txt", &over_limit)?;

    let dst = temp.join("dst");
    let out = run_veilrag(
        [
            OsStr::new("sanitize"),
            src.as_os_str(),
            OsStr::new("--output-dir"),
            dst.as_os_str(),
        ],
        None,
    )?;
    assert_eq!(out.code, Some(3));
    assert_eq!(out.stdout, expected_summary(2, 2, 0, true));
    assert!(!out.stderr.is_empty());

    let out1 = fs::read(dst.join("00001.txt"))?;
    assert_eq!(out1.len(), TEN_MIB);
    assert!(out1.starts_with(b"[REDACTED]"));

    let out2 = fs::read(dst.join("00002.txt"))?;
    assert_eq!(out2.len(), TEN_MIB);
    assert!(out2.iter().all(|&b| b == b'b'));

    assert!(!dst.join("00003.txt").exists());
    assert_private_modes(&dst)?;
    Ok(())
}
