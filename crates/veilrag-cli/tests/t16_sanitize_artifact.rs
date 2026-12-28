#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};

use common::{RunOutput, TempDir, assert_bytes_unchanged, run_veilrag};

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_hex(input: &[u8]) -> String {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = input.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut words = [0u32; 64];
        for (index, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            words[index] = u32::from_be_bytes(*word);
        }
        for index in 16..64 {
            let s0 = words[index - 15].rotate_right(7)
                ^ words[index - 15].rotate_right(18)
                ^ (words[index - 15] >> 3);
            let s1 = words[index - 2].rotate_right(17)
                ^ words[index - 2].rotate_right(19)
                ^ (words[index - 2] >> 10);
            words[index] = words[index - 16]
                .wrapping_add(s0)
                .wrapping_add(words[index - 7])
                .wrapping_add(s1);
        }

        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        let mut e = state[4];
        let mut f = state[5];
        let mut g = state[6];
        let mut h = state[7];
        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choose = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(choose)
                .wrapping_add(SHA256_K[index])
                .wrapping_add(words[index]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut output = String::with_capacity(64);
    for word in state {
        output.push_str(&format!("{word:08x}"));
    }
    output
}

fn expected_summary(published: usize, withheld: usize, review: usize, incomplete: bool) -> String {
    let flag = if incomplete { "yes" } else { "no" };
    format!(
        "Published: {published}\nWithheld: {withheld}\nReview required: {review}\nIncomplete: {flag}\n"
    )
}

fn sanitize_args(src: &Path, dst: &Path, manifest: Option<&Path>, extra: &[&str]) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![
        "sanitize".into(),
        src.as_os_str().into(),
        "--output-dir".into(),
        dst.as_os_str().into(),
    ];
    if let Some(manifest) = manifest {
        args.push("--manifest".into());
        args.push(manifest.as_os_str().into());
    }
    for value in extra {
        args.push((*value).into());
    }
    args
}

fn run_sanitize(
    src: &Path,
    dst: &Path,
    manifest: Option<&Path>,
    extra: &[&str],
) -> Result<RunOutput, Box<dyn Error>> {
    run_veilrag(sanitize_args(src, dst, manifest, extra), None)
}

fn snapshot_tree(root: &Path) -> Result<BTreeMap<PathBuf, Vec<u8>>, Box<dyn Error>> {
    fn visit(
        root: &Path,
        current: &Path,
        snapshot: &mut BTreeMap<PathBuf, Vec<u8>>,
    ) -> Result<(), Box<dyn Error>> {
        for entry in fs::read_dir(current)? {
            let entry = entry?;
            let path = entry.path();
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                visit(root, &path, snapshot)?;
            } else if file_type.is_file() {
                snapshot.insert(path.strip_prefix(root)?.to_path_buf(), fs::read(&path)?);
            } else {
                return Err("unexpected non-file entry in synthetic source tree".into());
            }
        }
        Ok(())
    }

    let mut snapshot = BTreeMap::new();
    visit(root, root, &mut snapshot)?;
    Ok(snapshot)
}

fn dir_entries(dir: &Path) -> Result<BTreeMap<OsString, Vec<u8>>, Box<dyn Error>> {
    let mut entries = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        assert!(
            entry.file_type()?.is_file(),
            "unexpected non-file entry in output directory"
        );
        entries.insert(entry.file_name(), fs::read(entry.path())?);
    }
    Ok(entries)
}

fn assert_private_file(path: &Path) -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = fs::symlink_metadata(path)?;
    assert!(
        metadata.file_type().is_file(),
        "artifact must be a regular file"
    );
    let mode = metadata.permissions().mode() & 0o7777;
    assert_eq!(mode, 0o600, "artifact file must be created with mode 0600");
    Ok(())
}

fn assert_private_output(dir: &Path) -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;

    let dir_mode = fs::symlink_metadata(dir)?.permissions().mode() & 0o7777;
    assert_eq!(
        dir_mode, 0o700,
        "output directory must be created with mode 0700"
    );
    for entry in fs::read_dir(dir)? {
        assert_private_file(&entry?.path())?;
    }
    Ok(())
}

fn assert_preflight_failure(output: &RunOutput) {
    assert_eq!(
        output.code,
        Some(2),
        "invalid manifest invocation must exit 2"
    );
    assert!(
        output.stdout.is_empty(),
        "preflight failures must not print a summary"
    );
    assert!(
        !output.stderr.is_empty(),
        "preflight failures must emit a diagnostic"
    );
}

#[test]
fn sha256_reference_matches_known_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"The quick brown fox jumps over the lazy dog"),
        "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
    );
}

#[test]
fn private_manifest_records_target_and_independent_digests() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t16-private-manifest")?;
    let src = temp.create_dir("src")?;
    let content = b"ID 12345678Z\n";
    let _source = temp.write("src/nested/intake.txt", content)?;
    let source_before = snapshot_tree(&src)?;
    let dst = temp.join("sanitized");
    let manifest = temp.join("processed.json");

    let output = run_sanitize(
        &src,
        &dst,
        Some(&manifest),
        &["--target-ai", "support-rag-v1"],
    )?;
    assert_eq!(output.code, Some(0), "private manifest run should succeed");
    assert_eq!(output.stdout, expected_summary(1, 0, 0, false));
    assert!(output.stderr.is_empty());
    assert_eq!(snapshot_tree(&src)?, source_before);

    for (index, marker) in [
        "nested/intake.txt",
        "intake.txt",
        "support-rag-v1",
        "12345678Z",
        "00001.txt",
    ]
    .iter()
    .enumerate()
    {
        assert!(
            !output.stdout.contains(marker),
            "stdout disclosed private marker index={index}"
        );
        assert!(
            !output.stderr.contains(marker),
            "stderr disclosed private marker index={index}"
        );
    }

    let published = fs::read(dst.join("00001.txt"))?;
    assert_eq!(published, b"ID [REDACTED]\n");
    let original_sha = sha256_hex(content);
    let published_sha = sha256_hex(&published);
    assert_ne!(original_sha, published_sha);

    let manifest_bytes = fs::read(&manifest)?;
    let expected = format!(
        concat!(
            "{{\"manifest_schema_version\":\"1.0\",",
            "\"engine_version\":\"{}\",",
            "\"artifact_kind\":\"processed_inventory\",",
            "\"coverage\":\"complete\",",
            "\"omitted_documents\":0,",
            "\"target_ai_system\":\"support-rag-v1\",",
            "\"documents\":[{{",
            "\"metadata\":{{\"source_path\":\"nested/intake.txt\",",
            "\"processed_name\":\"00001.txt\",",
            "\"format\":\"txt\",",
            "\"size_bytes\":{}}},",
            "\"integrity\":{{\"sha256_original\":\"{}\",",
            "\"sha256_sanitized\":\"{}\"}},",
            "\"status\":\"complete\",",
            "\"risk_level\":\"high\",",
            "\"disposition\":\"published\",",
            "\"reason\":null,",
            "\"advisory_review_required\":false,",
            "\"findings\":[{{\"detector_id\":\"dni\",",
            "\"start\":3,",
            "\"end\":12,",
            "\"severity\":\"high\"}}]",
            "}}]}}"
        ),
        env!("CARGO_PKG_VERSION"),
        content.len(),
        original_sha,
        published_sha
    );
    assert_eq!(manifest_bytes, expected.as_bytes());
    assert!(!manifest_bytes.ends_with(b"\n"));
    assert_eq!(
        dir_entries(&dst)?,
        [(OsString::from("00001.txt"), published)]
            .into_iter()
            .collect()
    );
    assert_private_output(&dst)?;
    assert_private_file(&manifest)?;
    Ok(())
}

#[test]
fn redacted_report_omits_private_fields_and_conflicting_flags_fail() -> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t16-redacted-manifest")?;
    let src = temp.create_dir("private-source-name")?;
    let source_bytes = b"ID 12345678Z\n";
    let _source = temp.write("private-source-name/private-file.txt", source_bytes)?;
    let source_before = snapshot_tree(&src)?;

    let private_dst = temp.join("private-output");
    let private_manifest = temp.join("private.json");
    let private = run_sanitize(
        &src,
        &private_dst,
        Some(&private_manifest),
        &["--target-ai", "private-target-label"],
    )?;
    assert_eq!(private.code, Some(0), "private manifest run should succeed");
    assert_eq!(private.stdout, expected_summary(1, 0, 0, false));
    assert!(private.stderr.is_empty());
    let private_text = fs::read_to_string(&private_manifest)?;
    assert!(private_text.contains("\"target_ai_system\":\"private-target-label\""));
    assert!(private_text.contains("\"source_path\":\"private-file.txt\""));
    assert!(private_text.contains("\"sha256_original\":\""));
    assert!(private_text.contains("\"sha256_sanitized\":\""));

    let redacted_dst = temp.join("redacted-output");
    let redacted_manifest = temp.join("redacted.json");
    let redacted = run_sanitize(
        &src,
        &redacted_dst,
        Some(&redacted_manifest),
        &["--redact-paths"],
    )?;
    assert_eq!(redacted.code, Some(0), "redacted run should succeed");
    assert_eq!(redacted.stdout, expected_summary(1, 0, 0, false));
    assert!(redacted.stderr.is_empty());

    let published = fs::read(redacted_dst.join("00001.txt"))?;
    assert_eq!(published, b"ID [REDACTED]\n");
    let original_sha = sha256_hex(source_bytes);
    let published_sha = sha256_hex(&published);
    let redacted_bytes = fs::read(&redacted_manifest)?;
    let expected = format!(
        concat!(
            "{{\"manifest_schema_version\":\"1.0\",",
            "\"engine_version\":\"{}\",",
            "\"artifact_kind\":\"redacted_report\",",
            "\"coverage\":\"complete\",",
            "\"omitted_documents\":0,",
            "\"counts\":{{",
            "\"formats\":{{\"txt\":1}},",
            "\"statuses\":{{\"complete\":1}},",
            "\"dispositions\":{{\"published\":1}},",
            "\"advisory_review_required\":0,",
            "\"detectors\":{{\"dni\":1}},",
            "\"severities\":{{\"high\":1}}",
            "}}}}"
        ),
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(redacted_bytes, expected.as_bytes());
    let redacted_text = std::str::from_utf8(&redacted_bytes)?;
    for (index, marker) in [
        "private-source-name",
        "private-file.txt",
        "private-target-label",
        "00001.txt",
        "12345678Z",
        "\"documents\"",
        "\"target_ai_system\"",
        "\"source_path\"",
        "\"processed_name\"",
        "\"sha256_original\"",
        "\"sha256_sanitized\"",
        "\"findings\"",
        "\"start\"",
        "\"end\"",
    ]
    .iter()
    .enumerate()
    {
        assert!(
            !redacted_text.contains(marker),
            "redacted report disclosed private marker index={index}"
        );
    }
    for (index, digest) in [&original_sha, &published_sha].iter().enumerate() {
        assert!(
            !redacted_text.contains(digest.as_str()),
            "redacted report disclosed digest index={index}"
        );
    }
    for (index, marker) in [
        "private-source-name",
        "private-file.txt",
        "private-target-label",
        "12345678Z",
    ]
    .iter()
    .enumerate()
    {
        for (stream_name, stream) in [
            ("private stdout", &private.stdout),
            ("private stderr", &private.stderr),
            ("redacted stdout", &redacted.stdout),
            ("redacted stderr", &redacted.stderr),
        ] {
            assert!(
                !stream.contains(marker),
                "{stream_name} disclosed marker index={index}"
            );
        }
    }
    assert_eq!(snapshot_tree(&src)?, source_before);
    assert_private_output(&private_dst)?;
    assert_private_output(&redacted_dst)?;
    assert_private_file(&private_manifest)?;
    assert_private_file(&redacted_manifest)?;

    let conflict_dst = temp.join("conflict-output");
    let conflict_manifest = temp.join("conflict.json");
    let conflict = run_sanitize(
        &src,
        &conflict_dst,
        Some(&conflict_manifest),
        &["--target-ai", "support-rag-v1", "--redact-paths"],
    )?;
    assert_preflight_failure(&conflict);
    assert!(!conflict_dst.exists());
    assert!(!conflict_manifest.exists());
    assert!(!conflict.stderr.contains("support-rag-v1"));

    let no_manifest_dst = temp.join("no-manifest-output");
    let no_manifest = run_veilrag(
        sanitize_args(
            &src,
            &no_manifest_dst,
            None,
            &["--target-ai", "support-rag-v1"],
        ),
        None,
    )?;
    assert_preflight_failure(&no_manifest);
    assert!(!no_manifest_dst.exists());

    let redacted_no_manifest_dst = temp.join("redacted-no-manifest-output");
    let redacted_no_manifest = run_veilrag(
        sanitize_args(&src, &redacted_no_manifest_dst, None, &["--redact-paths"]),
        None,
    )?;
    assert_preflight_failure(&redacted_no_manifest);
    assert!(!redacted_no_manifest_dst.exists());

    let invalid_target_dst = temp.join("invalid-target-output");
    let invalid_target_manifest = temp.join("invalid-target.json");
    let invalid_target = run_sanitize(
        &src,
        &invalid_target_dst,
        Some(&invalid_target_manifest),
        &["--target-ai", "Invalid_Target"],
    )?;
    assert_preflight_failure(&invalid_target);
    assert!(!invalid_target_dst.exists());
    assert!(!invalid_target_manifest.exists());
    assert!(!invalid_target.stderr.contains("Invalid_Target"));
    assert_eq!(snapshot_tree(&src)?, source_before);
    Ok(())
}

#[test]
fn mixed_batch_pairs_published_copies_and_withholds_without_processed_fields()
-> Result<(), Box<dyn Error>> {
    let temp = TempDir::new("t16-mixed-manifest")?;
    let src = temp.create_dir("src")?;
    let safe = b"ID 12345678Z\n";
    let bad_json = b"{\"x\":";
    let clean = b"clean note\n";
    let _safe_path = temp.write("src/01-safe.txt", safe)?;
    let _bad_path = temp.write("src/02-bad.json", bad_json)?;
    let _clean_path = temp.write("src/03-note.md", clean)?;
    let source_before = snapshot_tree(&src)?;

    let private_dst = temp.join("private-output");
    let private_manifest = temp.join("private-mixed.json");
    let private = run_sanitize(
        &src,
        &private_dst,
        Some(&private_manifest),
        &["--target-ai", "mixed-target-v1"],
    )?;
    assert_eq!(private.code, Some(3), "mixed batch must exit 3");
    assert_eq!(private.stdout, expected_summary(2, 1, 0, true));
    assert!(!private.stderr.is_empty());

    let published_safe = fs::read(private_dst.join("00001.txt"))?;
    let published_clean = fs::read(private_dst.join("00002.md"))?;
    assert_eq!(published_safe, b"ID [REDACTED]\n");
    assert_eq!(published_clean, clean);
    assert!(!private_dst.join("00002.json").exists());
    let safe_original_sha = sha256_hex(safe);
    let safe_published_sha = sha256_hex(&published_safe);
    let bad_original_sha = sha256_hex(bad_json);
    let clean_original_sha = sha256_hex(clean);
    let clean_published_sha = sha256_hex(&published_clean);

    let expected_private = format!(
        concat!(
            "{{\"manifest_schema_version\":\"1.0\",",
            "\"engine_version\":\"{}\",",
            "\"artifact_kind\":\"processed_inventory\",",
            "\"coverage\":\"incomplete\",",
            "\"omitted_documents\":0,",
            "\"target_ai_system\":\"mixed-target-v1\",",
            "\"documents\":[",
            "{{\"metadata\":{{\"source_path\":\"01-safe.txt\",",
            "\"processed_name\":\"00001.txt\",",
            "\"format\":\"txt\",",
            "\"size_bytes\":{}}},",
            "\"integrity\":{{\"sha256_original\":\"{}\",",
            "\"sha256_sanitized\":\"{}\"}},",
            "\"status\":\"complete\",",
            "\"risk_level\":\"high\",",
            "\"disposition\":\"published\",",
            "\"reason\":null,",
            "\"advisory_review_required\":false,",
            "\"findings\":[{{\"detector_id\":\"dni\",",
            "\"start\":3,",
            "\"end\":12,",
            "\"severity\":\"high\"}}]}},",
            "{{\"metadata\":{{\"source_path\":\"02-bad.json\",",
            "\"processed_name\":null,",
            "\"format\":\"json\",",
            "\"size_bytes\":{}}},",
            "\"integrity\":{{\"sha256_original\":\"{}\",",
            "\"sha256_sanitized\":null}},",
            "\"status\":\"incomplete\",",
            "\"risk_level\":null,",
            "\"disposition\":\"withheld\",",
            "\"reason\":\"invalid_syntax\",",
            "\"advisory_review_required\":false,",
            "\"findings\":[]}},",
            "{{\"metadata\":{{\"source_path\":\"03-note.md\",",
            "\"processed_name\":\"00002.md\",",
            "\"format\":\"md\",",
            "\"size_bytes\":{}}},",
            "\"integrity\":{{\"sha256_original\":\"{}\",",
            "\"sha256_sanitized\":\"{}\"}},",
            "\"status\":\"complete\",",
            "\"risk_level\":null,",
            "\"disposition\":\"published\",",
            "\"reason\":null,",
            "\"advisory_review_required\":false,",
            "\"findings\":[]}}",
            "]}}"
        ),
        env!("CARGO_PKG_VERSION"),
        safe.len(),
        safe_original_sha,
        safe_published_sha,
        bad_json.len(),
        bad_original_sha,
        clean.len(),
        clean_original_sha,
        clean_published_sha
    );
    assert_eq!(fs::read(&private_manifest)?, expected_private.as_bytes());
    assert_eq!(
        dir_entries(&private_dst)?,
        [
            (OsString::from("00001.txt"), published_safe.clone()),
            (OsString::from("00002.md"), published_clean.clone()),
        ]
        .into_iter()
        .collect()
    );

    let redacted_dst = temp.join("redacted-output");
    let redacted_manifest = temp.join("redacted-mixed.json");
    let redacted = run_sanitize(
        &src,
        &redacted_dst,
        Some(&redacted_manifest),
        &["--redact-paths"],
    )?;
    assert_eq!(redacted.code, Some(3), "redacted mixed batch must exit 3");
    assert_eq!(redacted.stdout, expected_summary(2, 1, 0, true));
    assert!(!redacted.stderr.is_empty());
    let expected_redacted = format!(
        concat!(
            "{{\"manifest_schema_version\":\"1.0\",",
            "\"engine_version\":\"{}\",",
            "\"artifact_kind\":\"redacted_report\",",
            "\"coverage\":\"incomplete\",",
            "\"omitted_documents\":0,",
            "\"counts\":{{",
            "\"formats\":{{\"json\":1,\"md\":1,\"txt\":1}},",
            "\"statuses\":{{\"complete\":2,\"incomplete\":1}},",
            "\"dispositions\":{{\"published\":2,\"withheld\":1}},",
            "\"advisory_review_required\":0,",
            "\"detectors\":{{\"dni\":1}},",
            "\"severities\":{{\"high\":1}}",
            "}}}}"
        ),
        env!("CARGO_PKG_VERSION")
    );
    let redacted_bytes = fs::read(&redacted_manifest)?;
    assert_eq!(redacted_bytes, expected_redacted.as_bytes());
    let redacted_text = std::str::from_utf8(&redacted_bytes)?;
    for (index, marker) in [
        "01-safe.txt",
        "02-bad.json",
        "03-note.md",
        "mixed-target-v1",
        "00001.txt",
        "00002.md",
        "12345678Z",
        "\"documents\"",
        "\"target_ai_system\"",
        "\"source_path\"",
        "\"processed_name\"",
        "\"sha256_original\"",
        "\"sha256_sanitized\"",
        "\"findings\"",
        "\"start\"",
        "\"end\"",
    ]
    .iter()
    .enumerate()
    {
        assert!(
            !redacted_text.contains(marker),
            "redacted mixed report disclosed private marker index={index}"
        );
    }
    for (index, digest) in [
        &safe_original_sha,
        &safe_published_sha,
        &bad_original_sha,
        &clean_original_sha,
        &clean_published_sha,
    ]
    .iter()
    .enumerate()
    {
        assert!(
            !redacted_text.contains(digest.as_str()),
            "redacted mixed report disclosed digest index={index}"
        );
    }
    for (index, marker) in [
        "01-safe.txt",
        "02-bad.json",
        "03-note.md",
        "mixed-target-v1",
        "12345678Z",
    ]
    .iter()
    .enumerate()
    {
        for (stream_name, stream) in [
            ("private stdout", &private.stdout),
            ("private stderr", &private.stderr),
            ("redacted stdout", &redacted.stdout),
            ("redacted stderr", &redacted.stderr),
        ] {
            assert!(
                !stream.contains(marker),
                "{stream_name} disclosed mixed marker index={index}"
            );
        }
    }
    assert_eq!(snapshot_tree(&src)?, source_before);
    assert_private_output(&private_dst)?;
    assert_private_output(&redacted_dst)?;
    assert_private_file(&private_manifest)?;
    assert_private_file(&redacted_manifest)?;
    Ok(())
}

#[test]
fn omitted_source_path_produces_no_copy_or_record_and_marks_incomplete()
-> Result<(), Box<dyn Error>> {
    use std::os::unix::ffi::OsStrExt;

    let temp = TempDir::new("t16-omitted-source-path")?;
    let src = temp.create_dir("src")?;
    let ok = b"ID 12345678Z\n";
    let _ok_path = temp.write("src/ok.txt", ok)?;
    let omitted_name = OsStr::from_bytes(b"doc_\xff_NAME.txt");
    let omitted_path = src.join(omitted_name);
    fs::write(&omitted_path, b"ID 12345678Z\n")?;
    let source_before = snapshot_tree(&src)?;
    let dst = temp.join("sanitized");
    let manifest = temp.join("processed.json");

    let output = run_sanitize(
        &src,
        &dst,
        Some(&manifest),
        &["--target-ai", "omission-target"],
    )?;
    assert_eq!(output.code, Some(3), "omitted path must exit 3");
    assert_eq!(output.stdout, expected_summary(1, 0, 0, true));
    assert!(!output.stderr.is_empty());
    for (index, marker) in [
        "ok.txt",
        "doc_",
        "NAME.txt",
        "omission-target",
        "12345678Z",
        "\u{fffd}",
    ]
    .iter()
    .enumerate()
    {
        for (stream_name, stream) in [("stdout", &output.stdout), ("stderr", &output.stderr)] {
            assert!(
                !stream.contains(marker),
                "{stream_name} disclosed omitted-path marker index={index}"
            );
        }
    }

    let published = fs::read(dst.join("00001.txt"))?;
    assert_eq!(published, b"ID [REDACTED]\n");
    let original_sha = sha256_hex(ok);
    let published_sha = sha256_hex(&published);
    let expected = format!(
        concat!(
            "{{\"manifest_schema_version\":\"1.0\",",
            "\"engine_version\":\"{}\",",
            "\"artifact_kind\":\"processed_inventory\",",
            "\"coverage\":\"incomplete\",",
            "\"omitted_documents\":1,",
            "\"target_ai_system\":\"omission-target\",",
            "\"documents\":[{{",
            "\"metadata\":{{\"source_path\":\"ok.txt\",",
            "\"processed_name\":\"00001.txt\",",
            "\"format\":\"txt\",",
            "\"size_bytes\":{}}},",
            "\"integrity\":{{\"sha256_original\":\"{}\",",
            "\"sha256_sanitized\":\"{}\"}},",
            "\"status\":\"complete\",",
            "\"risk_level\":\"high\",",
            "\"disposition\":\"published\",",
            "\"reason\":null,",
            "\"advisory_review_required\":false,",
            "\"findings\":[{{\"detector_id\":\"dni\",",
            "\"start\":3,",
            "\"end\":12,",
            "\"severity\":\"high\"}}]",
            "}}]}}"
        ),
        env!("CARGO_PKG_VERSION"),
        ok.len(),
        original_sha,
        published_sha
    );
    let manifest_bytes = fs::read(&manifest)?;
    assert_eq!(manifest_bytes, expected.as_bytes());
    let manifest_text = std::str::from_utf8(&manifest_bytes)?;
    for (index, marker) in ["doc_", "NAME.txt", "\u{fffd}"].iter().enumerate() {
        assert!(
            !manifest_text.contains(marker),
            "manifest disclosed omitted source path marker index={index}"
        );
    }
    assert_eq!(
        dir_entries(&dst)?,
        [(OsString::from("00001.txt"), published)]
            .into_iter()
            .collect()
    );
    assert_eq!(snapshot_tree(&src)?, source_before);
    assert_private_output(&dst)?;
    assert_private_file(&manifest)?;
    Ok(())
}

#[test]
fn many_omitted_non_unicode_paths_keep_late_safe_sibling_and_exact_count()
-> Result<(), Box<dyn Error>> {
    use std::os::unix::ffi::OsStringExt;

    let temp = TempDir::new("t16-many-omitted-source-paths")?;
    let src = temp.create_dir("src")?;
    let write_omitted = |index: usize| -> Result<(), Box<dyn Error>> {
        let mut name = format!("a_omit_{index:05}_").into_bytes();
        name.push(0xff);
        name.extend_from_slice(b".txt");
        fs::write(src.join(OsString::from_vec(name)), b"ID 12345678Z\n")?;
        Ok(())
    };
    for index in 0..10_000usize {
        write_omitted(index)?;
    }

    let dst_10k = temp.join("sanitized-10000");
    let manifest_10k = temp.join("processed-10000.json");
    let output_10k = run_sanitize(&src, &dst_10k, Some(&manifest_10k), &[])?;
    assert_eq!(output_10k.code, Some(3), "omitted paths must exit 3");
    assert_eq!(output_10k.stdout, expected_summary(0, 0, 0, true));
    assert!(!output_10k.stderr.is_empty());
    assert!(dir_entries(&dst_10k)?.is_empty());
    assert_private_output(&dst_10k)?;
    assert_private_file(&manifest_10k)?;
    let expected_10k = format!(
        concat!(
            "{{\"manifest_schema_version\":\"1.0\",",
            "\"engine_version\":\"{}\",",
            "\"artifact_kind\":\"processed_inventory\",",
            "\"coverage\":\"incomplete\",",
            "\"omitted_documents\":10000,",
            "\"target_ai_system\":null,",
            "\"documents\":[]}}"
        ),
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(fs::read(&manifest_10k)?, expected_10k.as_bytes());

    write_omitted(10_000)?;
    let safe = b"ID 12345678Z\n";
    let _safe = temp.write("src/z_safe.txt", safe)?;
    let dst_overflow = temp.join("sanitized-10001");
    let manifest_overflow = temp.join("processed-10001.json");
    let output_overflow = run_sanitize(&src, &dst_overflow, Some(&manifest_overflow), &[])?;
    assert_eq!(
        output_overflow.code,
        Some(3),
        "10,001 omitted paths plus one safe sibling must exit 3"
    );
    assert_eq!(
        output_overflow.stdout,
        expected_summary(1, 0, 0, true),
        "late-sorting safe sibling must still be published"
    );
    assert!(!output_overflow.stderr.is_empty());
    let published = fs::read(dst_overflow.join("00001.txt"))?;
    assert_eq!(published, b"ID [REDACTED]\n");
    assert_eq!(
        dir_entries(&dst_overflow)?,
        [(OsString::from("00001.txt"), published.clone())]
            .into_iter()
            .collect()
    );
    assert_private_output(&dst_overflow)?;
    assert_private_file(&manifest_overflow)?;

    let expected_overflow = format!(
        concat!(
            "{{\"manifest_schema_version\":\"1.0\",",
            "\"engine_version\":\"{}\",",
            "\"artifact_kind\":\"processed_inventory\",",
            "\"coverage\":\"incomplete\",",
            "\"omitted_documents\":10001,",
            "\"target_ai_system\":null,",
            "\"documents\":[{{",
            "\"metadata\":{{\"source_path\":\"z_safe.txt\",",
            "\"processed_name\":\"00001.txt\",",
            "\"format\":\"txt\",",
            "\"size_bytes\":{}}},",
            "\"integrity\":{{\"sha256_original\":\"{}\",",
            "\"sha256_sanitized\":\"{}\"}},",
            "\"status\":\"complete\",",
            "\"risk_level\":\"high\",",
            "\"disposition\":\"published\",",
            "\"reason\":null,",
            "\"advisory_review_required\":false,",
            "\"findings\":[{{\"detector_id\":\"dni\",",
            "\"start\":3,",
            "\"end\":12,",
            "\"severity\":\"high\"}}]",
            "}}]}}"
        ),
        env!("CARGO_PKG_VERSION"),
        safe.len(),
        sha256_hex(safe),
        sha256_hex(&published)
    );
    let manifest_bytes = fs::read(&manifest_overflow)?;
    assert_eq!(manifest_bytes, expected_overflow.as_bytes());
    let manifest_text = std::str::from_utf8(&manifest_bytes)?;
    for (index, marker) in ["a_omit", "\u{fffd}"].iter().enumerate() {
        assert!(
            !manifest_text.contains(marker),
            "manifest disclosed omitted source path marker index={index}"
        );
        for (stream_name, stream) in [
            ("10k stdout", &output_10k.stdout),
            ("10k stderr", &output_10k.stderr),
            ("10001 stdout", &output_overflow.stdout),
            ("10001 stderr", &output_overflow.stderr),
        ] {
            assert!(
                !stream.contains(marker),
                "{stream_name} disclosed omitted source path marker index={index}"
            );
        }
    }
    Ok(())
}

#[test]
fn invalid_overlapping_and_existing_manifest_outputs_are_rejected_without_writes()
-> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::symlink;

    let temp = TempDir::new("t16-manifest-preflight")?;
    let src = temp.create_dir("src")?;
    let _sample = temp.write("src/a.txt", b"ID 12345678Z\n")?;
    let source_before = snapshot_tree(&src)?;

    let control_dst = temp.join("control-output");
    let control_manifest = temp.join("control-manifest.json");
    let control = run_sanitize(&src, &control_dst, Some(&control_manifest), &[])?;
    assert_eq!(control.code, Some(0), "manifest feature must be available");
    assert_eq!(control.stdout, expected_summary(1, 0, 0, false));
    assert!(control.stderr.is_empty());
    assert!(control_manifest.exists());

    let inside_src_dst = temp.join("dst-manifest-in-src");
    let inside_src_manifest = src.join("manifest.json");
    let output = run_sanitize(&src, &inside_src_dst, Some(&inside_src_manifest), &[])?;
    assert_preflight_failure(&output);
    assert!(!inside_src_dst.exists());
    assert!(!inside_src_manifest.exists());
    assert_eq!(snapshot_tree(&src)?, source_before);

    let inside_dst = temp.join("dst-manifest-inside");
    let manifest_inside_dst = inside_dst.join("manifest.json");
    let output = run_sanitize(&src, &inside_dst, Some(&manifest_inside_dst), &[])?;
    assert_preflight_failure(&output);
    assert!(!inside_dst.exists());

    let equal_dst = temp.join("dst-manifest-equal");
    let output = run_sanitize(&src, &equal_dst, Some(&equal_dst), &[])?;
    assert_preflight_failure(&output);
    assert!(!equal_dst.exists());

    let nested_dst = src.join("nested-out");
    let outside_manifest = temp.join("outside.json");
    let output = run_sanitize(&src, &nested_dst, Some(&outside_manifest), &[])?;
    assert_preflight_failure(&output);
    assert!(!nested_dst.exists());
    assert!(!outside_manifest.exists());
    assert_eq!(snapshot_tree(&src)?, source_before);

    let existing_manifest = temp.write("existing-manifest.json", b"sentinel-inventory")?;
    let existing_dst = temp.join("dst-existing-manifest");
    let output = run_sanitize(&src, &existing_dst, Some(&existing_manifest), &[])?;
    assert_preflight_failure(&output);
    assert!(!existing_dst.exists());
    assert_bytes_unchanged(
        "existing_manifest",
        &existing_manifest,
        b"sentinel-inventory",
    )?;

    let symlink_target = temp.write("symlink-target.json", b"sentinel-target")?;
    let manifest_alias = temp.join("manifest-alias.json");
    symlink(&symlink_target, &manifest_alias)?;
    let alias_dst = temp.join("dst-manifest-alias");
    let output = run_sanitize(&src, &alias_dst, Some(&manifest_alias), &[])?;
    assert_preflight_failure(&output);
    assert!(!alias_dst.exists());
    assert_bytes_unchanged("symlink_target", &symlink_target, b"sentinel-target")?;
    assert_eq!(fs::read_link(&manifest_alias)?, symlink_target);

    let existing_directory = temp.create_dir("existing-manifest-dir")?;
    let directory_dst = temp.join("dst-directory-manifest");
    let output = run_sanitize(&src, &directory_dst, Some(&existing_directory), &[])?;
    assert_preflight_failure(&output);
    assert!(!directory_dst.exists());
    assert!(existing_directory.read_dir()?.next().is_none());
    assert_eq!(snapshot_tree(&src)?, source_before);
    Ok(())
}

#[test]
fn failed_manifest_publication_keeps_published_copy_without_partial_inventory()
-> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new("t16-manifest-publication-failure")?;
    let src = temp.create_dir("src")?;
    let _sample = temp.write("src/a.txt", b"ID 12345678Z\n")?;
    let source_before = snapshot_tree(&src)?;
    let blocked_parent = temp.create_dir("blocked-manifest-parent")?;
    fs::set_permissions(&blocked_parent, fs::Permissions::from_mode(0o500))?;
    let probe = blocked_parent.join("probe");
    let can_write = fs::write(&probe, b"x").is_ok();
    let _ = fs::remove_file(&probe);
    if can_write {
        fs::set_permissions(&blocked_parent, fs::Permissions::from_mode(0o700))?;
        // Privileged test users bypass the directory mode, so this failure cannot be injected safely.
        return Ok(());
    }

    let dst = temp.join("sanitized");
    let manifest = blocked_parent.join("processed.json");
    let run_result = run_sanitize(
        &src,
        &dst,
        Some(&manifest),
        &["--target-ai", "failure-target"],
    );
    fs::set_permissions(&blocked_parent, fs::Permissions::from_mode(0o700))?;
    let output = run_result?;
    assert_eq!(
        output.code,
        Some(4),
        "manifest publication failure must exit 4"
    );
    assert_eq!(output.stdout, expected_summary(1, 0, 0, true));
    assert!(!output.stderr.is_empty());
    assert!(!manifest.exists());
    assert!(blocked_parent.read_dir()?.next().is_none());

    let published = fs::read(dst.join("00001.txt"))?;
    assert_eq!(published, b"ID [REDACTED]\n");
    assert_eq!(
        dir_entries(&dst)?,
        [(OsString::from("00001.txt"), published)]
            .into_iter()
            .collect()
    );
    for (index, marker) in [
        "blocked-manifest-parent",
        "processed.json",
        "a.txt",
        "failure-target",
        "12345678Z",
        temp.path().to_string_lossy().as_ref(),
    ]
    .iter()
    .enumerate()
    {
        for (stream_name, stream) in [("stdout", &output.stdout), ("stderr", &output.stderr)] {
            assert!(
                !stream.contains(marker),
                "{stream_name} disclosed failure marker index={index}"
            );
        }
    }
    assert_eq!(snapshot_tree(&src)?, source_before);
    assert_private_output(&dst)?;
    Ok(())
}
