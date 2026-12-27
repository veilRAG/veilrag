#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::fs;
use std::path::PathBuf;

use common::TestDir;
use veilrag_extract::{
    DocumentFormat, ExtractionConfig, ExtractionOutcome, ReadConsistency, RootError,
    StructuredError, StructuredFormat, TraversalBudget, UnreadableReason, extract_file,
    extract_file_with_evidence, parse_structured, platform_file_identity_supported, traverse_root,
    visit_root, visit_root_with_evidence,
};

fn hex_to_digest(hex: &str) -> Result<[u8; 32], Box<dyn Error>> {
    if hex.len() != 64 {
        return Err("expected 64-character SHA-256 hex digest".into());
    }
    let mut out = [0u8; 32];
    for (index, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)?;
    }
    Ok(out)
}

fn digest_to_hex(digest: [u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in digest {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[test]
fn t12_1_independent_sha256_for_empty_crlf_utf8_invalid_utf8_and_malformed_json()
-> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;

    let cases: [(&str, &str, &[u8], DocumentFormat, &str); 5] = [
        (
            "empty",
            "01_empty.txt",
            b"",
            DocumentFormat::Text,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            "crlf",
            "02_crlf.txt",
            b"a\r\nb\r\n",
            DocumentFormat::Text,
            "58055bdcc73787eb88c78d36f0b4939e9c5dc1c3ad17e25cc85a6833cf1a0cab",
        ),
        (
            "utf8",
            "03_utf8.md",
            "é水".as_bytes(),
            DocumentFormat::Markdown,
            "20b6ad9e0bd578880a826ad076d61aae7d91db83417ebbebf543ccf0d12738b6",
        ),
        (
            "invalid_utf8",
            "04_invalid.txt",
            &[0xFF],
            DocumentFormat::Text,
            "a8100ae6aa1940d0b663bb31cd466142ebbdbd5187131b92d93818987832eb89",
        ),
        (
            "malformed_json",
            "05_malformed.json",
            b"{\"x\":",
            DocumentFormat::Json,
            "aced72cfd547c2dd97712b69b63ce653b7f867ca39c8f5d41723047bebb6a901",
        ),
    ];

    for (_, name, bytes, _, _) in cases {
        dir.write(&format!("root/{name}"), bytes)?;
    }
    let root = dir.path("root");

    // Verify direct file evidence for each fixture.
    for (case_id, name, bytes, expected_format, expected_hex) in cases {
        let path = root.join(name);
        let expected_digest = hex_to_digest(expected_hex)?;
        let evidence = extract_file_with_evidence(&path, ExtractionConfig::default());

        assert_eq!(evidence.format(), Some(expected_format), "case={case_id}");
        assert_eq!(evidence.bytes_read(), bytes.len(), "case={case_id}");

        if platform_file_identity_supported() {
            assert_eq!(
                evidence.read_consistency(),
                ReadConsistency::Consistent,
                "case={case_id}"
            );
            assert_eq!(evidence.sha256(), Some(expected_digest), "case={case_id}");
        } else {
            assert_eq!(
                evidence.read_consistency(),
                ReadConsistency::PlatformIdentityUnavailable,
                "case={case_id}"
            );
            assert_eq!(evidence.sha256(), None, "case={case_id}");
        }

        // Verify Debug omits digest hex and filename.
        let debug = format!("{evidence:?}");
        assert!(!debug.contains(expected_hex), "case={case_id}");
        assert!(!debug.contains(&expected_hex[..8]), "case={case_id}");
        assert!(!debug.contains(name), "case={case_id}");

        match case_id {
            "empty" => {
                assert_eq!(evidence.outcome(), &ExtractionOutcome::Empty);
                assert!(evidence.outcome().is_complete());
            }
            "crlf" => {
                assert_eq!(evidence.outcome().text(), Some("a\r\nb\r\n"));
                assert!(evidence.outcome().is_complete());
            }
            "utf8" => {
                assert_eq!(evidence.outcome().text(), Some("é水"));
                assert!(evidence.outcome().is_complete());
            }
            "invalid_utf8" => {
                assert_eq!(
                    evidence.outcome(),
                    &ExtractionOutcome::Unreadable(UnreadableReason::InvalidUtf8)
                );
                assert!(evidence.outcome().is_incomplete());
            }
            "malformed_json" => {
                let text = evidence
                    .outcome()
                    .text()
                    .ok_or("expected malformed JSON source text")?;
                assert_eq!(text, "{\"x\":");
                let mut seen = 0usize;
                let parse = parse_structured(StructuredFormat::Json, text, false, &mut |_| {
                    seen += 1;
                    Ok(())
                });
                assert_eq!(parse, Err(StructuredError::Syntax));
                assert_eq!(seen, 1);
            }
            _ => return Err("unexpected case".into()),
        }

        // Legacy file extraction behavior is preserved.
        assert_eq!(
            &extract_file(&path, ExtractionConfig::default()),
            evidence.outcome(),
            "case={case_id}"
        );
        assert_eq!(fs::read(&path)?, bytes, "case={case_id}");
    }

    // Verify traversal evidence matches direct file evidence in stable order.
    let mut visited = Vec::new();
    let summary = visit_root_with_evidence(
        &root,
        ExtractionConfig::default(),
        TraversalBudget::default(),
        |visit| {
            visited.push((
                visit.relative_path().to_path_buf(),
                visit.format(),
                visit.bytes_read(),
                visit.read_consistency(),
                visit.sha256(),
            ));
        },
    )?;

    assert_eq!(visited.len(), 5);
    assert_eq!(summary.counters().files_discovered(), 5);
    assert_eq!(summary.counters().files_empty(), 1);
    assert_eq!(summary.counters().files_extracted(), 3);
    assert_eq!(summary.counters().files_unreadable(), 1);
    assert!(summary.signals().unreadable_file);
    assert!(summary.is_incomplete());

    for (index, (case_id, name, bytes, expected_format, expected_hex)) in cases.iter().enumerate() {
        let expected_digest = hex_to_digest(expected_hex)?;
        let (rel, fmt, count, consistency, sha) = &visited[index];
        assert_eq!(rel, &PathBuf::from(name), "case={case_id}");
        assert_eq!(*fmt, Some(*expected_format), "case={case_id}");
        assert_eq!(*count, bytes.len(), "case={case_id}");
        if platform_file_identity_supported() {
            assert_eq!(*consistency, ReadConsistency::Consistent, "case={case_id}");
            assert_eq!(*sha, Some(expected_digest), "case={case_id}");
        } else {
            assert_eq!(
                *consistency,
                ReadConsistency::PlatformIdentityUnavailable,
                "case={case_id}"
            );
            assert_eq!(*sha, None, "case={case_id}");
        }
    }
    Ok(())
}

#[test]
fn t12_1_cap_boundaries_small_and_default_ten_mib_plus_one() -> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;

    // Small cap = 4: cap-1 (3), exact (4), cap+1 (5) for plain text and JSON.
    let small_cap = ExtractionConfig::new(4);
    let cap3_digest =
        hex_to_digest("9834876dcfb05cb167a5c24953eba58c4ac89b1adf57f28f2f9d09af107ee8f0")?;
    let cap4_digest =
        hex_to_digest("61be55a8e2f6b4e172338bddf184d6dbee29c98853e0a0485ecee7f27b9af0b4")?;

    let p3 = dir.write("small/cap3.txt", b"aaa")?;
    let p4 = dir.write("small/cap4.txt", b"aaaa")?;
    let p5 = dir.write("small/cap5.txt", b"aaaaa")?;
    let p5_json = dir.write("small/cap5.json", b"{\"a\":123}")?;

    let e3 = extract_file_with_evidence(&p3, small_cap);
    assert_eq!(e3.bytes_read(), 3);
    assert_eq!(e3.outcome().text(), Some("aaa"));

    let e4 = extract_file_with_evidence(&p4, small_cap);
    assert_eq!(e4.bytes_read(), 4);
    assert_eq!(e4.outcome().text(), Some("aaaa"));

    if platform_file_identity_supported() {
        assert_eq!(e3.read_consistency(), ReadConsistency::Consistent);
        assert_eq!(e3.sha256(), Some(cap3_digest));
        assert_eq!(e4.read_consistency(), ReadConsistency::Consistent);
        assert_eq!(e4.sha256(), Some(cap4_digest));
    } else {
        assert_eq!(
            e3.read_consistency(),
            ReadConsistency::PlatformIdentityUnavailable
        );
        assert_eq!(e3.sha256(), None);
        assert_eq!(
            e4.read_consistency(),
            ReadConsistency::PlatformIdentityUnavailable
        );
        assert_eq!(e4.sha256(), None);
    }

    let e5 = extract_file_with_evidence(&p5, small_cap);
    assert_eq!(e5.bytes_read(), 5);
    assert_eq!(e5.read_consistency(), ReadConsistency::Truncated);
    assert_eq!(e5.sha256(), None);
    assert_eq!(
        e5.outcome(),
        &ExtractionOutcome::Truncated {
            limit: 4,
            bytes_read: 5
        }
    );

    let e5_json = extract_file_with_evidence(&p5_json, small_cap);
    assert_eq!(e5_json.format(), Some(DocumentFormat::Json));
    assert_eq!(e5_json.bytes_read(), 5);
    assert_eq!(e5_json.read_consistency(), ReadConsistency::Truncated);
    assert_eq!(e5_json.sha256(), None);
    assert!(matches!(
        e5_json.outcome(),
        ExtractionOutcome::StructuredPrefix {
            format: StructuredFormat::Json,
            limit: 4,
            bytes_read: 5,
            ..
        }
    ));

    // Default 10 MiB cap: 10 MiB - 1, 10 MiB, 10 MiB + 1.
    let limit = ExtractionConfig::DEFAULT_MAX_FILE_BYTES;
    let mut payload = vec![b'a'; limit + 1];
    let over_path = dir.write("large/over.txt", &payload)?;
    payload.pop();
    let exact_path = dir.write("large/exact.txt", &payload)?;
    payload.pop();
    let below_path = dir.write("large/below.txt", &payload)?;

    let below_digest =
        hex_to_digest("519cd7ab04f8eec146385149912f88388f8d4db2eda89a0990e7e546c3485010")?;
    let exact_digest =
        hex_to_digest("b5eec3f68ef64d15e82dad91ff908582c5f081e61a62e22427af9bec2cd35f8d")?;

    let below = extract_file_with_evidence(&below_path, ExtractionConfig::default());
    assert_eq!(below.bytes_read(), limit - 1);
    assert!(below.outcome().is_complete());

    let exact = extract_file_with_evidence(&exact_path, ExtractionConfig::default());
    assert_eq!(exact.bytes_read(), limit);
    assert!(exact.outcome().is_complete());

    if platform_file_identity_supported() {
        assert_eq!(below.read_consistency(), ReadConsistency::Consistent);
        assert_eq!(below.sha256(), Some(below_digest));
        assert_eq!(exact.read_consistency(), ReadConsistency::Consistent);
        assert_eq!(exact.sha256(), Some(exact_digest));
    } else {
        assert_eq!(
            below.read_consistency(),
            ReadConsistency::PlatformIdentityUnavailable
        );
        assert_eq!(below.sha256(), None);
        assert_eq!(
            exact.read_consistency(),
            ReadConsistency::PlatformIdentityUnavailable
        );
        assert_eq!(exact.sha256(), None);
    }

    let over = extract_file_with_evidence(&over_path, ExtractionConfig::default());
    assert_eq!(over.bytes_read(), limit + 1);
    assert_eq!(over.read_consistency(), ReadConsistency::Truncated);
    assert_eq!(over.sha256(), None);
    assert_eq!(
        over.outcome(),
        &ExtractionOutcome::Truncated {
            limit,
            bytes_read: limit + 1
        }
    );
    Ok(())
}

#[test]
fn t12_1_traversal_evidence_covers_formats_unsupported_links_single_file_and_privacy()
-> Result<(), Box<dyn Error>> {
    const PARENT_MARKER: &str = "SYNTH_T12_1_PARENT_MARKER";
    const CONTENT_MARKER: &str = "SYNTH_T12_1_CONTENT_MARKER";
    const FILE_MARKER: &str = "SYNTH_T12_1_FILE_MARKER";

    let mut dir = TestDir::new()?;
    dir.create_dir(PARENT_MARKER)?;
    dir.create_dir("outside")?;
    let outside_secret = dir.write("outside/secret.txt", b"EXTERNAL_NEVER_READ")?;

    let root = dir.create_dir(&format!("{PARENT_MARKER}/root"))?;
    dir.write(
        &format!("{PARENT_MARKER}/root/01_{FILE_MARKER}.txt"),
        CONTENT_MARKER.as_bytes(),
    )?;
    dir.write(&format!("{PARENT_MARKER}/root/02_notes.md"), b"# Title\n")?;
    dir.write(&format!("{PARENT_MARKER}/root/03_table.csv"), b"a,b\n1,2\n")?;
    dir.write(
        &format!("{PARENT_MARKER}/root/04_data.json"),
        b"{\"k\":\"v\"}",
    )?;
    dir.write(&format!("{PARENT_MARKER}/root/05_app.env"), b"K=V\n")?;
    dir.write(
        &format!("{PARENT_MARKER}/root/06_skip.bin"),
        b"BINARY_UNSUPPORTED",
    )?;
    dir.write(&format!("{PARENT_MARKER}/root/nested/07_deep.txt"), b"deep")?;

    #[cfg(unix)]
    {
        dir.create_file_link(
            &format!("{PARENT_MARKER}/root/08_link_file.txt"),
            &outside_secret,
        )?;
        dir.create_dir_link(
            &format!("{PARENT_MARKER}/root/09_link_dir"),
            &dir.path("outside"),
        )?;
        dir.create_dir_link(&format!("{PARENT_MARKER}/root_link"), &root)?;
    }

    #[cfg(windows)]
    {
        dir.create_dir_link(
            &format!("{PARENT_MARKER}/root/09_link_dir"),
            &dir.path("outside"),
        )?;
        dir.create_dir_link(&format!("{PARENT_MARKER}/root_link"), &root)?;
    }

    let mut seen = Vec::new();
    let summary = visit_root_with_evidence(
        &root,
        ExtractionConfig::default(),
        TraversalBudget::default(),
        |visit| {
            let debug_visit = format!("{visit:?}");
            let debug_rel = format!("{:?}", visit.relative_path());
            let debug_ev = format!("{:?}", visit.evidence());
            for channel in [&debug_visit, &debug_rel, &debug_ev] {
                assert!(!channel.contains(PARENT_MARKER));
                assert!(!channel.contains(CONTENT_MARKER));
                assert!(!channel.contains(FILE_MARKER));
                assert!(!channel.contains("EXTERNAL_NEVER_READ"));
                assert!(!channel.contains("07_deep.txt"));
                if let Some(digest) = visit.sha256() {
                    let hex = digest_to_hex(digest);
                    assert!(!channel.contains(&hex));
                    assert!(!channel.contains(&hex[..12]));
                }
            }
            seen.push((
                visit.relative_path().to_path_buf(),
                visit.relative_path().is_utf8(),
                visit.format(),
                visit.read_consistency(),
                visit.sha256().is_some(),
            ));
        },
    )?;

    let expected_consistent = if platform_file_identity_supported() {
        ReadConsistency::Consistent
    } else {
        ReadConsistency::PlatformIdentityUnavailable
    };
    let expected_has_sha = platform_file_identity_supported();

    assert_eq!(
        seen,
        vec![
            (
                PathBuf::from(format!("01_{FILE_MARKER}.txt")),
                true,
                Some(DocumentFormat::Text),
                expected_consistent,
                expected_has_sha,
            ),
            (
                PathBuf::from("02_notes.md"),
                true,
                Some(DocumentFormat::Markdown),
                expected_consistent,
                expected_has_sha,
            ),
            (
                PathBuf::from("03_table.csv"),
                true,
                Some(DocumentFormat::Csv),
                expected_consistent,
                expected_has_sha,
            ),
            (
                PathBuf::from("04_data.json"),
                true,
                Some(DocumentFormat::Json),
                expected_consistent,
                expected_has_sha,
            ),
            (
                PathBuf::from("05_app.env"),
                true,
                Some(DocumentFormat::Dotenv),
                expected_consistent,
                expected_has_sha,
            ),
            (
                PathBuf::from("06_skip.bin"),
                true,
                None,
                ReadConsistency::NotRead,
                false,
            ),
            (
                PathBuf::from("nested").join("07_deep.txt"),
                true,
                Some(DocumentFormat::Text),
                expected_consistent,
                expected_has_sha,
            ),
        ]
    );

    // Parity with legacy traversal counters and signals.
    let legacy_report = traverse_root(
        &root,
        ExtractionConfig::default(),
        TraversalBudget::default(),
    )?;
    let mut legacy_count = 0usize;
    let (legacy_counters, legacy_signals) = visit_root(
        &root,
        ExtractionConfig::default(),
        TraversalBudget::default(),
        |_| legacy_count += 1,
    )?;
    assert_eq!(legacy_count, 7);
    assert_eq!(summary.counters(), legacy_report.counters());
    assert_eq!(summary.counters(), legacy_counters);
    assert_eq!(summary.signals(), legacy_report.signals());
    assert_eq!(summary.signals(), legacy_signals);
    assert_eq!(fs::read(&outside_secret)?, b"EXTERNAL_NEVER_READ");

    // Single-file root relative identity excludes parent directories.
    let single_file = root.join(format!("01_{FILE_MARKER}.txt"));
    let mut single_rel = Vec::new();
    let single_summary = visit_root_with_evidence(
        &single_file,
        ExtractionConfig::default(),
        TraversalBudget::default(),
        |visit| {
            assert_eq!(visit.relative_path().component_count(), 1);
            assert_eq!(
                visit.relative_path().as_utf8_components(),
                Some(vec![format!("01_{FILE_MARKER}.txt").as_str()])
            );
            single_rel.push(visit.relative_path().to_path_buf());
        },
    )?;
    assert_eq!(
        single_rel,
        vec![PathBuf::from(format!("01_{FILE_MARKER}.txt"))]
    );
    assert_eq!(single_summary.counters().files_discovered(), 1);

    // Root link rejection matches legacy RootError without invoking callback.
    #[cfg(any(unix, windows))]
    {
        let root_link = dir.path(&format!("{PARENT_MARKER}/root_link"));
        let mut called = false;
        let err = visit_root_with_evidence(
            &root_link,
            ExtractionConfig::default(),
            TraversalBudget::default(),
            |_| called = true,
        );
        assert_eq!(err, Err(RootError::RejectedLink));
        assert!(!called);

        let direct = extract_file_with_evidence(&root_link, ExtractionConfig::default());
        assert_eq!(
            direct.outcome(),
            &ExtractionOutcome::Unreadable(UnreadableReason::RejectedLink)
        );
        assert_eq!(direct.read_consistency(), ReadConsistency::NotRead);
        assert_eq!(direct.sha256(), None);
    }

    Ok(())
}

#[cfg(any(unix, windows))]
#[test]
fn t12_1_native_non_unicode_names_preserve_lossless_relative_identity_and_hash()
-> Result<(), Box<dyn Error>> {
    use std::ffi::OsString;

    #[cfg(unix)]
    fn non_unicode(prefix: &str, suffix: &str) -> OsString {
        use std::os::unix::ffi::OsStringExt;

        let mut bytes = prefix.as_bytes().to_vec();
        bytes.push(0xFF);
        bytes.extend_from_slice(suffix.as_bytes());
        OsString::from_vec(bytes)
    }

    #[cfg(windows)]
    fn non_unicode(prefix: &str, suffix: &str) -> OsString {
        use std::os::windows::ffi::OsStringExt;

        let units: Vec<u16> = prefix
            .encode_utf16()
            .chain([0xD800])
            .chain(suffix.encode_utf16())
            .collect();
        OsString::from_wide(&units)
    }

    let dir = TestDir::new()?;
    let root = dir.create_dir("SYNTH_NON_UTF8_ROOT")?;
    let sub_name = non_unicode("sub_", "");
    let file_name = non_unicode("doc_", ".txt");
    let unsupported_name = non_unicode("skip_", ".bin");

    let sub_dir = root.join(&sub_name);
    fs::create_dir(&sub_dir)?;
    let file_path = sub_dir.join(&file_name);
    fs::write(&file_path, "é水".as_bytes())?;
    let skip_path = root.join(&unsupported_name);
    fs::write(&skip_path, b"unsupported")?;

    let expected_digest =
        hex_to_digest("20b6ad9e0bd578880a826ad076d61aae7d91db83417ebbebf543ccf0d12738b6")?;

    let mut visited = Vec::new();
    let summary = visit_root_with_evidence(
        &root,
        ExtractionConfig::default(),
        TraversalBudget::default(),
        |visit| {
            let debug = format!("{visit:?}");
            assert!(!debug.contains("SYNTH_NON_UTF8_ROOT"));
            assert!(!debug.contains("doc_"));
            assert!(!debug.contains("sub_"));
            assert!(!debug.contains("20b6ad9e"));
            assert!(!visit.relative_path().is_utf8());
            assert_eq!(visit.relative_path().as_utf8_components(), None);
            visited.push((
                visit.relative_path().components().to_vec(),
                visit.relative_path().to_path_buf(),
                visit.format(),
                visit.bytes_read(),
                visit.read_consistency(),
                visit.sha256(),
            ));
        },
    )?;

    assert_eq!(visited.len(), 2);
    assert!(summary.signals().unsupported_file);

    let file_entry = visited
        .iter()
        .find(|(_, _, fmt, _, _, _)| *fmt == Some(DocumentFormat::Text))
        .ok_or("expected non-Unicode .txt entry")?;
    assert_eq!(file_entry.0, vec![sub_name.clone(), file_name.clone()]);
    assert_eq!(file_entry.1, PathBuf::from(&sub_name).join(&file_name));
    assert_eq!(file_entry.3, "é水".len());
    if platform_file_identity_supported() {
        assert_eq!(file_entry.4, ReadConsistency::Consistent);
        assert_eq!(file_entry.5, Some(expected_digest));
    } else {
        assert_eq!(file_entry.4, ReadConsistency::PlatformIdentityUnavailable);
        assert_eq!(file_entry.5, None);
    }

    let skip_entry = visited
        .iter()
        .find(|(_, _, fmt, _, _, _)| fmt.is_none())
        .ok_or("expected non-Unicode .bin entry")?;
    assert_eq!(skip_entry.0, vec![unsupported_name.clone()]);
    assert_eq!(skip_entry.4, ReadConsistency::NotRead);
    assert_eq!(skip_entry.5, None);
    Ok(())
}
