#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::error::Error;

use veilrag_core::Severity;
use veilrag_core::manifest::{
    ArtifactKind, BatchCoverage, CURRENT_ENGINE_VERSION, Disposition, DocumentStatus,
    EngineVersion, EngineVersionError, MAX_ARTIFACT_BYTES, MAX_DECODED_STRING_BYTES, MAX_DOCUMENTS,
    MAX_FINDINGS_PER_DOCUMENT, MAX_PATH_COMPONENTS, MAX_TOTAL_FINDINGS, ManifestArtifact,
    ManifestDocument, ManifestError, ManifestFinding, ManifestFormat, ManifestLimits,
    ManifestParseError, ManifestPathError, PrivateArtifactKind, PrivateInventory,
    PrivateInventoryBuilder, ProcessedName, ProcessedNameError, RedactedCounts, RedactedReport,
    RelativeManifestPath, Sha256Digest, Sha256DigestError, TargetAiSystem, TargetAiSystemError,
    VerifiableInventory, VerificationEligibilityError, WithholdReason, parse_manifest_bytes,
    parse_manifest_bytes_with_limits, parse_manifest_str, parse_manifest_str_with_limits,
    parse_verifiable_inventory_bytes, parse_verifiable_inventory_bytes_with_limits,
    parse_verifiable_inventory_str, parse_verifiable_inventory_str_with_limits,
};
use veilrag_core::registry::BuiltinDetector;

const HEX_1: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const HEX_2: &str = "0000000000000000000000000000000000000000000000000000000000000002";

fn sequential_digest(last_byte: u8) -> Sha256Digest {
    let mut bytes = [0u8; 32];
    bytes[31] = last_byte;
    Sha256Digest::from_bytes(bytes)
}

fn minimal_complete_scan_json() -> String {
    format!(
        r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"scan_inventory","coverage":"complete","omitted_documents":0,"target_ai_system":null,"documents":[{{"metadata":{{"source_path":"a/doc.txt","processed_name":null,"format":"txt","size_bytes":20}},"integrity":{{"sha256_original":"{HEX_1}","sha256_sanitized":null}},"status":"complete","risk_level":"high","disposition":"scanned","reason":null,"advisory_review_required":false,"findings":[{{"detector_id":"dni","start":0,"end":9,"severity":"high"}}]}}]}}"#
    )
}

fn minimal_complete_processed_json() -> String {
    format!(
        r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"processed_inventory","coverage":"complete","omitted_documents":0,"target_ai_system":"support-rag-v1","documents":[{{"metadata":{{"source_path":"a/doc.txt","processed_name":"00001.txt","format":"txt","size_bytes":20}},"integrity":{{"sha256_original":"{HEX_1}","sha256_sanitized":"{HEX_2}"}},"status":"complete","risk_level":"high","disposition":"published","reason":null,"advisory_review_required":true,"findings":[{{"detector_id":"dni","start":0,"end":9,"severity":"high"}}]}}]}}"#
    )
}

fn minimal_redacted_json() -> String {
    format!(
        r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"redacted_report","coverage":"complete","omitted_documents":0,"counts":{{"formats":{{"txt":1}},"statuses":{{"complete":1}},"dispositions":{{"scanned":1}},"advisory_review_required":0,"detectors":{{"dni":1}},"severities":{{"high":1}}}}}}"#
    )
}

#[test]
fn t16_2_round_trips_all_dispositions_and_redacted_reports() -> Result<(), Box<dyn Error>> {
    // 1. Mixed incomplete scan_inventory (clean, advisory, malformed with digest, truncated, unsupported).
    let scan_inv = PrivateInventory::new(
        PrivateArtifactKind::ScanInventory,
        BatchCoverage::Incomplete,
        2,
        Some(TargetAiSystem::new("support-rag-v1")?),
        vec![
            ManifestDocument::scanned_complete(
                RelativeManifestPath::new("01/clean.txt")?,
                ManifestFormat::Txt,
                42,
                sequential_digest(1),
                Vec::new(),
            )?,
            ManifestDocument::scanned_complete(
                RelativeManifestPath::new("02/advisory.md")?,
                ManifestFormat::Md,
                100,
                sequential_digest(2),
                vec![
                    ManifestFinding::new(BuiltinDetector::ContextHealth, 14, 23)?,
                    ManifestFinding::new(BuiltinDetector::Dni, 3, 12)?,
                ],
            )?,
            ManifestDocument::scanned_incomplete(
                RelativeManifestPath::new("03/malformed.json")?,
                ManifestFormat::Json,
                64,
                Some(sequential_digest(3)),
                vec![ManifestFinding::new(BuiltinDetector::Email, 10, 26)?],
            )?,
            ManifestDocument::scanned_incomplete(
                RelativeManifestPath::new("04/truncated.csv")?,
                ManifestFormat::Csv,
                128,
                None,
                Vec::new(),
            )?,
            ManifestDocument::scanned_incomplete(
                RelativeManifestPath::new("05/binary.bin")?,
                ManifestFormat::Unsupported,
                0,
                None,
                Vec::new(),
            )?,
        ],
    )?;

    let scan_json = scan_inv.to_json_bytes()?;
    let parsed_scan = parse_manifest_bytes(&scan_json)?;
    assert_eq!(parsed_scan, ManifestArtifact::Private(scan_inv.clone()));
    assert_eq!(parsed_scan.to_json_bytes()?, scan_json);

    // 2. Processed inventory covering published, staged-only advisory, and all 20 closed withhold reasons.
    let mut proc_docs = vec![
        ManifestDocument::published(
            RelativeManifestPath::new("00/pub.txt")?,
            ProcessedName::new(1, ManifestFormat::Txt)?,
            ManifestFormat::Txt,
            80,
            sequential_digest(10),
            sequential_digest(11),
            vec![ManifestFinding::new(BuiltinDetector::Dni, 3, 12)?],
            false,
        )?,
        ManifestDocument::published(
            RelativeManifestPath::new("01/staged-adv.env")?,
            ProcessedName::new(2, ManifestFormat::Env)?,
            ManifestFormat::Env,
            50,
            sequential_digest(12),
            sequential_digest(13),
            Vec::new(),
            true,
        )?,
    ];
    for (idx, reason) in WithholdReason::ALL.into_iter().enumerate() {
        let digest = (idx % 2 == 0).then(|| sequential_digest(20 + idx as u8));
        proc_docs.push(ManifestDocument::withheld(
            RelativeManifestPath::new(&format!("withheld/{idx:02}.json"))?,
            ManifestFormat::Json,
            60,
            digest,
            reason,
            Vec::new(),
        )?);
    }

    let proc_inv = PrivateInventory::new(
        PrivateArtifactKind::ProcessedInventory,
        BatchCoverage::Incomplete,
        0,
        None,
        proc_docs,
    )?;
    let proc_json = proc_inv.to_json_string()?;
    let parsed_proc = ManifestArtifact::from_json_str(&proc_json)?;
    assert_eq!(parsed_proc, ManifestArtifact::Private(proc_inv.clone()));
    assert_eq!(parsed_proc.to_json_string()?, proc_json);

    // 3. Redacted reports (empty, scan-derived, processed-derived).
    for report in [
        RedactedReport::new(BatchCoverage::Complete, 0, RedactedCounts::empty())?,
        scan_inv.to_redacted_report(),
        proc_inv.to_redacted_report(),
    ] {
        let json = report.to_json_string()?;
        let parsed = parse_manifest_str(&json)?;
        assert_eq!(parsed, ManifestArtifact::Redacted(report));
        assert_eq!(parsed.to_json_string()?, json);
    }

    // 4. Independent engine_version (distinct from current Cargo version) parses cleanly.
    let future_engine = PrivateInventory::new_with_version_and_limits(
        EngineVersion::new("0.2.0")?,
        PrivateArtifactKind::ScanInventory,
        BatchCoverage::Complete,
        0,
        None,
        vec![ManifestDocument::scanned_complete(
            RelativeManifestPath::new("file.txt")?,
            ManifestFormat::Txt,
            10,
            sequential_digest(1),
            Vec::new(),
        )?],
        ManifestLimits::default(),
    )?;
    let future_json = future_engine.to_json_string()?;
    let parsed_future = parse_manifest_str(&future_json)?;
    assert_eq!(parsed_future, ManifestArtifact::Private(future_engine));
    Ok(())
}

#[test]
fn t16_2_accepts_reordered_keys_unsorted_entries_and_rfc8259_whitespace_and_canonicalizes()
-> Result<(), Box<dyn Error>> {
    // Reordered top-level keys (`documents` before `artifact_kind`), pretty-printed with
    // spaces, tabs, CRLF, LF, unsorted documents (`z.txt` before `a.txt`), unsorted findings,
    // and escaped strings (`a\/b.txt`, `\u0064ni`).
    let pretty_private = format!(
        "  \t\r\n{{\n\
          \"documents\": [\n\
            {{\n\
              \"findings\": [\n\
                {{\"severity\": \"low\", \"end\": 23, \"start\": 14, \"detector_id\": \"context_health\"}},\n\
                {{\"detector_id\": \"d\\u006ei\", \"severity\": \"high\", \"end\": 12, \"start\": 3}}\n\
              ],\n\
              \"advisory_review_required\": true,\n\
              \"reason\": null,\n\
              \"disposition\": \"scanned\",\n\
              \"risk_level\": \"high\",\n\
              \"status\": \"complete\",\n\
              \"integrity\": {{\"sha256_sanitized\": null, \"sha256_original\": \"{HEX_2}\"}},\n\
              \"metadata\": {{\"size_bytes\": 30, \"format\": \"txt\", \"processed_name\": null, \"source_path\": \"z\\/last.txt\"}}\n\
            }},\n\
            {{\n\
              \"metadata\": {{\"source_path\": \"a\\/first.txt\", \"processed_name\": null, \"format\": \"md\", \"size_bytes\": 0}},\n\
              \"integrity\": {{\"sha256_original\": \"{HEX_1}\", \"sha256_sanitized\": null}},\n\
              \"status\": \"complete\",\n\
              \"risk_level\": null,\n\
              \"disposition\": \"scanned\",\n\
              \"reason\": null,\n\
              \"advisory_review_required\": false,\n\
              \"findings\": []\n\
            }}\n\
          ],\n\
          \"target_ai_system\": null,\n\
          \"omitted_documents\": 0,\n\
          \"coverage\": \"complete\",\n\
          \"artifact_kind\": \"scan_inventory\",\n\
          \"engine_version\": \"0.2.0\",\n\
          \"manifest_schema_version\": \"1.0\"\n\
        }}\r\n\t "
    );

    let artifact = parse_manifest_str(&pretty_private)?;
    let ManifestArtifact::Private(inv) = artifact else {
        return Err("expected private inventory".into());
    };
    assert_eq!(inv.documents().len(), 2);
    assert_eq!(
        inv.documents()[0].metadata().source_path().as_str(),
        "a/first.txt"
    );
    assert_eq!(
        inv.documents()[1].metadata().source_path().as_str(),
        "z/last.txt"
    );
    assert_eq!(
        inv.documents()[1].findings()[0].detector(),
        BuiltinDetector::Dni
    );
    assert_eq!(
        inv.documents()[1].findings()[1].detector(),
        BuiltinDetector::ContextHealth
    );

    // Reordered redacted report (`counts` before `artifact_kind`).
    let reordered_redacted = r#"{
        "counts": {
            "severities": {"high": 1},
            "detectors": {"dni": 1},
            "advisory_review_required": 0,
            "dispositions": {"scanned": 1},
            "statuses": {"complete": 1},
            "formats": {"txt": 1}
        },
        "omitted_documents": 0,
        "coverage": "complete",
        "artifact_kind": "redacted_report",
        "engine_version": "0.1.0",
        "manifest_schema_version": "1.0"
    }"#;
    let redacted = parse_manifest_str(reordered_redacted)?;
    assert_eq!(redacted.artifact_kind(), ArtifactKind::RedactedReport);
    Ok(())
}

#[test]
fn t16_2_enforces_byte_limit_minus_exact_plus_at_default_64_mib_and_tight_caps()
-> Result<(), Box<dyn Error>> {
    let compact = minimal_complete_scan_json();
    let exact_len = compact.len();
    let defaults = ManifestLimits::default();

    // Tight byte cap -1, exact, +1.
    assert_eq!(
        parse_manifest_bytes_with_limits(
            compact.as_bytes(),
            defaults.with_max_artifact_bytes(exact_len - 1)
        ),
        Err(ManifestParseError::ByteLimitExceeded)
    );
    assert!(
        parse_manifest_bytes_with_limits(
            compact.as_bytes(),
            defaults.with_max_artifact_bytes(exact_len)
        )
        .is_ok()
    );
    assert!(
        parse_manifest_bytes_with_limits(
            compact.as_bytes(),
            defaults.with_max_artifact_bytes(exact_len + 1)
        )
        .is_ok()
    );

    // Byte cap rejects immediately before UTF-8/JSON inspection.
    let invalid_over_cap = vec![0xFFu8; exact_len + 1];
    assert_eq!(
        parse_manifest_bytes_with_limits(
            &invalid_over_cap,
            defaults.with_max_artifact_bytes(exact_len)
        ),
        Err(ManifestParseError::ByteLimitExceeded)
    );

    // Default 64 MiB boundary: -1, exact, +1 using RFC 8259 space padding.
    let mut padded = vec![b' '; MAX_ARTIFACT_BYTES - 1];
    let start = padded.len() - compact.len();
    padded[start..].copy_from_slice(compact.as_bytes());
    assert!(parse_manifest_bytes(&padded).is_ok());

    padded.push(b' ');
    assert_eq!(padded.len(), MAX_ARTIFACT_BYTES);
    assert!(parse_manifest_bytes(&padded).is_ok());

    padded.push(b' ');
    assert_eq!(padded.len(), MAX_ARTIFACT_BYTES + 1);
    assert_eq!(
        parse_manifest_bytes(&padded),
        Err(ManifestParseError::ByteLimitExceeded)
    );
    Ok(())
}

#[test]
fn t16_2_enforces_nesting_depth_minus_exact_plus_and_rejects_hostile_nesting()
-> Result<(), Box<dyn Error>> {
    let defaults = ManifestLimits::default();
    let scan_with_finding = minimal_complete_scan_json(); // depth 5
    let redacted = minimal_redacted_json(); // depth 3

    // Private inventory with findings reaches depth 5: 4 fails, 5 and 6 pass.
    assert_eq!(
        parse_manifest_str_with_limits(&scan_with_finding, defaults.with_max_nesting_depth(4)),
        Err(ManifestParseError::NestingDepthExceeded)
    );
    assert!(
        parse_manifest_str_with_limits(&scan_with_finding, defaults.with_max_nesting_depth(5))
            .is_ok()
    );
    assert!(
        parse_manifest_str_with_limits(&scan_with_finding, defaults.with_max_nesting_depth(6))
            .is_ok()
    );

    // Redacted report reaches depth 3: 2 fails, 3 and 4 pass.
    assert_eq!(
        parse_manifest_str_with_limits(&redacted, defaults.with_max_nesting_depth(2)),
        Err(ManifestParseError::NestingDepthExceeded)
    );
    assert!(parse_manifest_str_with_limits(&redacted, defaults.with_max_nesting_depth(3)).is_ok());
    assert!(parse_manifest_str_with_limits(&redacted, defaults.with_max_nesting_depth(4)).is_ok());

    // Zero depth limit rejects root containers immediately.
    assert_eq!(
        parse_manifest_str_with_limits("{}", defaults.with_max_nesting_depth(0)),
        Err(ManifestParseError::NestingDepthExceeded)
    );
    assert_eq!(
        parse_manifest_str_with_limits("[]", defaults.with_max_nesting_depth(0)),
        Err(ManifestParseError::NestingDepthExceeded)
    );

    // Hostile deeply nested inputs (depth 17 and 1,000) fail safely without stack overflow.
    for depth in [17usize, 1_000] {
        let mut arrays = String::with_capacity(depth * 2);
        for _ in 0..depth {
            arrays.push('[');
        }
        for _ in 0..depth {
            arrays.push(']');
        }
        assert!(parse_manifest_str(&arrays).is_err());

        let mut objs = String::new();
        for _ in 0..depth {
            objs.push_str(r#"{"a":"#);
        }
        objs.push('0');
        for _ in 0..depth {
            objs.push('}');
        }
        assert!(parse_manifest_str(&objs).is_err());
    }
    Ok(())
}

#[test]
fn t16_2_enforces_decoded_string_cap_including_multibyte_and_escapes_minus_exact_plus()
-> Result<(), Box<dyn Error>> {
    let doc_with_path = |raw_json_path: &str| -> String {
        format!(
            r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"scan_inventory","coverage":"complete","omitted_documents":0,"target_ai_system":null,"documents":[{{"metadata":{{"source_path":"{raw_json_path}","processed_name":null,"format":"txt","size_bytes":1}},"integrity":{{"sha256_original":"{HEX_1}","sha256_sanitized":null}},"status":"complete","risk_level":null,"disposition":"scanned","reason":null,"advisory_review_required":false,"findings":[]}}]}}"#
        )
    };

    // 1. Plain ASCII path at 1023, 1024, 1025 bytes.
    assert!(parse_manifest_str(&doc_with_path(&"a".repeat(MAX_DECODED_STRING_BYTES - 1))).is_ok());
    assert!(parse_manifest_str(&doc_with_path(&"a".repeat(MAX_DECODED_STRING_BYTES))).is_ok());
    assert_eq!(
        parse_manifest_str(&doc_with_path(&"a".repeat(MAX_DECODED_STRING_BYTES + 1))),
        Err(ManifestParseError::StringLimitExceeded)
    );

    // 2. Escaped ASCII (`\u0061` = 6 encoded bytes -> 1 decoded byte): 1023, 1024, 1025 decoded bytes.
    assert!(
        parse_manifest_str(&doc_with_path(
            &r"\u0061".repeat(MAX_DECODED_STRING_BYTES - 1)
        ))
        .is_ok()
    );
    assert!(
        parse_manifest_str(&doc_with_path(&r"\u0061".repeat(MAX_DECODED_STRING_BYTES))).is_ok()
    );
    assert_eq!(
        parse_manifest_str(&doc_with_path(
            &r"\u0061".repeat(MAX_DECODED_STRING_BYTES + 1)
        )),
        Err(ManifestParseError::StringLimitExceeded)
    );

    // 3. Literal and escaped 2-byte UTF-8 (`é` / `\u00e9`): 512 * 2 = 1024 exact, + 'a' = 1025 fails.
    let literal_1024 = "é".repeat(MAX_DECODED_STRING_BYTES / 2);
    assert!(parse_manifest_str(&doc_with_path(&literal_1024)).is_ok());
    assert_eq!(
        parse_manifest_str(&doc_with_path(&format!("{literal_1024}a"))),
        Err(ManifestParseError::StringLimitExceeded)
    );
    let escaped_1024 = r"\u00e9".repeat(MAX_DECODED_STRING_BYTES / 2);
    assert!(parse_manifest_str(&doc_with_path(&escaped_1024)).is_ok());
    assert_eq!(
        parse_manifest_str(&doc_with_path(&format!("{escaped_1024}a"))),
        Err(ManifestParseError::StringLimitExceeded)
    );

    // 4. Escaped UTF-16 surrogate pair (`\uD83D\uDE00` = U+1F600 = 4 UTF-8 bytes):
    // 256 * 4 = 1024 exact passes; + 'a' = 1025 fails; 255 * 4 + 3 + 4 = 1027 fails.
    let surrogate_1024 = r"\uD83D\uDE00".repeat(MAX_DECODED_STRING_BYTES / 4);
    assert!(parse_manifest_str(&doc_with_path(&surrogate_1024)).is_ok());
    assert_eq!(
        parse_manifest_str(&doc_with_path(&format!("{surrogate_1024}a"))),
        Err(ManifestParseError::StringLimitExceeded)
    );
    let surrogate_1027 = format!(
        r"{}aaa\uD83D\uDE00",
        r"\uD83D\uDE00".repeat((MAX_DECODED_STRING_BYTES / 4) - 1)
    );
    assert_eq!(
        parse_manifest_str(&doc_with_path(&surrogate_1027)),
        Err(ManifestParseError::StringLimitExceeded)
    );

    // 5. Incremental stop: over-cap string followed by malformed escape `\z` stops at cap.
    let over_with_bad_escape = format!(r"{}\z", "a".repeat(MAX_DECODED_STRING_BYTES + 1));
    assert_eq!(
        parse_manifest_str(&doc_with_path(&over_with_bad_escape)),
        Err(ManifestParseError::StringLimitExceeded)
    );

    // 6. Key length cap at 23 (fail), 24 (pass), 25 (pass) for `"advisory_review_required"` (24 bytes),
    // including escaped key `"advisory_review_requir\u0065d"` (using redacted report whose longest
    // string is 24 bytes, whereas private inventories carry 64-byte hex digests).
    let defaults = ManifestLimits::default();
    let escaped_key_json = minimal_redacted_json().replace(
        "\"advisory_review_required\"",
        "\"advisory_review_requir\\u0065d\"",
    );
    assert_eq!(
        parse_manifest_str_with_limits(
            &escaped_key_json,
            defaults.with_max_decoded_string_bytes(23)
        ),
        Err(ManifestParseError::StringLimitExceeded)
    );
    assert!(
        parse_manifest_str_with_limits(
            &escaped_key_json,
            defaults.with_max_decoded_string_bytes(24)
        )
        .is_ok()
    );
    assert!(
        parse_manifest_str_with_limits(
            &escaped_key_json,
            defaults.with_max_decoded_string_bytes(25)
        )
        .is_ok()
    );
    // And on a private inventory with a 64-byte digest, 63 fails while 64 and 65 pass.
    let scan_compact = minimal_complete_scan_json();
    assert_eq!(
        parse_manifest_str_with_limits(&scan_compact, defaults.with_max_decoded_string_bytes(63)),
        Err(ManifestParseError::StringLimitExceeded)
    );
    assert!(
        parse_manifest_str_with_limits(&scan_compact, defaults.with_max_decoded_string_bytes(64))
            .is_ok()
    );
    assert!(
        parse_manifest_str_with_limits(&scan_compact, defaults.with_max_decoded_string_bytes(65))
            .is_ok()
    );

    // 7. Path component cap at 31, 32, 33.
    let path_31 = vec!["c"; MAX_PATH_COMPONENTS - 1].join("/");
    let path_32 = vec!["c"; MAX_PATH_COMPONENTS].join("/");
    let path_33 = vec!["c"; MAX_PATH_COMPONENTS + 1].join("/");
    assert!(parse_manifest_str(&doc_with_path(&path_31)).is_ok());
    assert!(parse_manifest_str(&doc_with_path(&path_32)).is_ok());
    assert_eq!(
        parse_manifest_str(&doc_with_path(&path_33)),
        Err(ManifestParseError::Validation(ManifestError::InvalidPath(
            ManifestPathError::TooManyComponents
        )))
    );

    // 8. TargetAiSystem length 62 / 63 / 64 and ProcessedName ordinal 00000 / 00001 / 99999 / 100000.
    let with_target = |label: &str| {
        minimal_complete_scan_json().replace(
            "\"target_ai_system\":null",
            &format!("\"target_ai_system\":\"{label}\""),
        )
    };
    assert!(parse_manifest_str(&with_target(&"a".repeat(62))).is_ok());
    assert!(parse_manifest_str(&with_target(&"a".repeat(63))).is_ok());
    assert_eq!(
        parse_manifest_str(&with_target(&"a".repeat(64))),
        Err(ManifestParseError::Validation(
            ManifestError::InvalidTargetAiSystem(TargetAiSystemError::TooLong)
        ))
    );

    let with_proc_name = |name: &str| {
        minimal_complete_processed_json().replace("\"00001.txt\"", &format!("\"{name}\""))
    };
    assert_eq!(
        parse_manifest_str(&with_proc_name("00000.txt")),
        Err(ManifestParseError::Validation(
            ManifestError::InvalidProcessedName(ProcessedNameError::InvalidOrdinal)
        ))
    );
    assert!(parse_manifest_str(&with_proc_name("00001.txt")).is_ok());
    assert!(parse_manifest_str(&with_proc_name("99999.txt")).is_ok());
    assert_eq!(
        parse_manifest_str(&with_proc_name("100000.txt")),
        Err(ManifestParseError::Validation(
            ManifestError::InvalidProcessedName(ProcessedNameError::InvalidFormat)
        ))
    );
    Ok(())
}

#[test]
fn t16_2_enforces_document_per_doc_finding_and_total_finding_caps_minus_exact_plus()
-> Result<(), Box<dyn Error>> {
    let d1 = sequential_digest(1);

    // 1. Tight incremental stop proof for max_documents: doc #2 is malformed, must fail with
    // DocumentLimitExceeded BEFORE parsing doc #2.
    let tight_docs_json = format!(
        r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"scan_inventory","coverage":"complete","omitted_documents":0,"target_ai_system":null,"documents":[{{"metadata":{{"source_path":"d0.txt","processed_name":null,"format":"txt","size_bytes":0}},"integrity":{{"sha256_original":"{HEX_1}","sha256_sanitized":null}},"status":"complete","risk_level":null,"disposition":"scanned","reason":null,"advisory_review_required":false,"findings":[]}},{{"malformed":true}}]}}"#
    );
    assert_eq!(
        parse_manifest_str_with_limits(
            &tight_docs_json,
            ManifestLimits::default().with_max_documents(1)
        ),
        Err(ManifestParseError::Validation(
            ManifestError::DocumentLimitExceeded
        ))
    );
    // max_documents == 0 allows empty documents array and rejects 1 document.
    let empty_docs_json = format!(
        r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"scan_inventory","coverage":"complete","omitted_documents":0,"target_ai_system":null,"documents":[]}}"#
    );
    assert!(
        parse_manifest_str_with_limits(
            &empty_docs_json,
            ManifestLimits::default().with_max_documents(0)
        )
        .is_ok()
    );
    assert_eq!(
        parse_manifest_str_with_limits(
            &minimal_complete_scan_json(),
            ManifestLimits::default().with_max_documents(0)
        ),
        Err(ManifestParseError::Validation(
            ManifestError::DocumentLimitExceeded
        ))
    );

    // 2. Tight incremental stop proof for per-document findings and total findings.
    let tight_findings_json = format!(
        r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"scan_inventory","coverage":"complete","omitted_documents":0,"target_ai_system":null,"documents":[{{"metadata":{{"source_path":"d0.txt","processed_name":null,"format":"txt","size_bytes":100}},"integrity":{{"sha256_original":"{HEX_1}","sha256_sanitized":null}},"status":"complete","risk_level":"high","disposition":"scanned","reason":null,"advisory_review_required":false,"findings":[{{"detector_id":"dni","start":0,"end":9,"severity":"high"}},{{"malformed":true}}]}}]}}"#
    );
    assert_eq!(
        parse_manifest_str_with_limits(
            &tight_findings_json,
            ManifestLimits::default().with_max_findings_per_document(1)
        ),
        Err(ManifestParseError::Validation(
            ManifestError::FindingsPerDocumentLimitExceeded
        ))
    );
    assert_eq!(
        parse_manifest_str_with_limits(
            &tight_findings_json,
            ManifestLimits::default().with_max_total_findings(1)
        ),
        Err(ManifestParseError::Validation(
            ManifestError::TotalFindingsLimitExceeded
        ))
    );

    // 3. Default MAX_DOCUMENTS = 10,000 (-1, exact, +1).
    let make_doc_json = |idx: usize| -> String {
        format!(
            r#"{{"metadata":{{"source_path":"d{idx:05}.txt","processed_name":null,"format":"txt","size_bytes":0}},"integrity":{{"sha256_original":"{HEX_1}","sha256_sanitized":null}},"status":"complete","risk_level":null,"disposition":"scanned","reason":null,"advisory_review_required":false,"findings":[]}}"#
        )
    };
    let build_docs_manifest = |count: usize| -> String {
        let mut out = format!(
            r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"scan_inventory","coverage":"complete","omitted_documents":0,"target_ai_system":null,"documents":["#
        );
        for i in 0..count {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&make_doc_json(i));
        }
        out.push_str("]}");
        out
    };
    let parsed_9999 = parse_manifest_str(&build_docs_manifest(MAX_DOCUMENTS - 1))?;
    let ManifestArtifact::Private(inv_9999) = parsed_9999 else {
        return Err("expected private inventory".into());
    };
    assert_eq!(inv_9999.documents().len(), MAX_DOCUMENTS - 1);

    let parsed_10000 = parse_manifest_str(&build_docs_manifest(MAX_DOCUMENTS))?;
    let ManifestArtifact::Private(inv_10000) = parsed_10000 else {
        return Err("expected private inventory".into());
    };
    assert_eq!(inv_10000.documents().len(), MAX_DOCUMENTS);

    assert_eq!(
        parse_manifest_str(&build_docs_manifest(MAX_DOCUMENTS + 1)),
        Err(ManifestParseError::Validation(
            ManifestError::DocumentLimitExceeded
        ))
    );

    // 4. Default MAX_FINDINGS_PER_DOCUMENT = 10,000 (-1, exact, +1).
    let build_findings_manifest = |count: usize| -> String {
        let mut out = format!(
            r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"scan_inventory","coverage":"complete","omitted_documents":0,"target_ai_system":null,"documents":[{{"metadata":{{"source_path":"f.txt","processed_name":null,"format":"txt","size_bytes":20000}},"integrity":{{"sha256_original":"{HEX_1}","sha256_sanitized":null}},"status":"complete","risk_level":"high","disposition":"scanned","reason":null,"advisory_review_required":false,"findings":["#
        );
        for i in 0..count {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                r#"{{"detector_id":"dni","start":{i},"end":{},"severity":"high"}}"#,
                i + 1
            ));
        }
        out.push_str("]}]}");
        out
    };
    let parsed_f_minus =
        parse_manifest_str(&build_findings_manifest(MAX_FINDINGS_PER_DOCUMENT - 1))?;
    let ManifestArtifact::Private(inv_f_minus) = parsed_f_minus else {
        return Err("expected private inventory".into());
    };
    assert_eq!(
        inv_f_minus.documents()[0].findings().len(),
        MAX_FINDINGS_PER_DOCUMENT - 1
    );

    let parsed_f_exact = parse_manifest_str(&build_findings_manifest(MAX_FINDINGS_PER_DOCUMENT))?;
    let ManifestArtifact::Private(inv_f_exact) = parsed_f_exact else {
        return Err("expected private inventory".into());
    };
    assert_eq!(
        inv_f_exact.documents()[0].findings().len(),
        MAX_FINDINGS_PER_DOCUMENT
    );

    assert_eq!(
        parse_manifest_str(&build_findings_manifest(MAX_FINDINGS_PER_DOCUMENT + 1)),
        Err(ManifestParseError::Validation(
            ManifestError::FindingsPerDocumentLimitExceeded
        ))
    );

    // 5. Default MAX_TOTAL_FINDINGS = 100,000 (-1, exact, +1) across 10/11 documents.
    let make_findings = |n: usize| -> Result<Vec<ManifestFinding>, Box<dyn Error>> {
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            out.push(ManifestFinding::new(
                BuiltinDetector::Dni,
                i as u64,
                (i + 1) as u64,
            )?);
        }
        Ok(out)
    };
    let full_10k = make_findings(MAX_FINDINGS_PER_DOCUMENT)?;
    let nine_999 = make_findings(MAX_FINDINGS_PER_DOCUMENT - 1)?;
    let mut base_builder = PrivateInventoryBuilder::new(PrivateArtifactKind::ScanInventory);
    for i in 0..9 {
        base_builder.push_document(ManifestDocument::scanned_complete(
            RelativeManifestPath::new(&format!("t{i:02}.txt"))?,
            ManifestFormat::Txt,
            20_000,
            d1,
            full_10k.clone(),
        )?)?;
    }

    let mut b_minus_1 = base_builder.clone();
    b_minus_1.push_document(ManifestDocument::scanned_complete(
        RelativeManifestPath::new("t09.txt")?,
        ManifestFormat::Txt,
        20_000,
        d1,
        nine_999,
    )?)?;
    let json_99_999 = b_minus_1.build()?.to_json_bytes()?;
    let parsed_99_999 = parse_manifest_bytes(&json_99_999)?;
    let ManifestArtifact::Private(inv_99_999) = parsed_99_999 else {
        return Err("expected private inventory".into());
    };
    assert_eq!(
        inv_99_999.to_redacted_report().counts().total_findings(),
        (MAX_TOTAL_FINDINGS - 1) as u64
    );

    base_builder.push_document(ManifestDocument::scanned_complete(
        RelativeManifestPath::new("t09.txt")?,
        ManifestFormat::Txt,
        20_000,
        d1,
        full_10k,
    )?)?;
    let json_100_000 = base_builder.build()?.to_json_string()?;
    let parsed_100_000 = parse_manifest_str(&json_100_000)?;
    let ManifestArtifact::Private(inv_100_000) = parsed_100_000 else {
        return Err("expected private inventory".into());
    };
    assert_eq!(
        inv_100_000.to_redacted_report().counts().total_findings(),
        MAX_TOTAL_FINDINGS as u64
    );

    // Append an 11th document with 1 finding to reach 100,001 total findings.
    let extra_doc = format!(
        r#",{{"metadata":{{"source_path":"t10.txt","processed_name":null,"format":"txt","size_bytes":20}},"integrity":{{"sha256_original":"{HEX_1}","sha256_sanitized":null}},"status":"complete","risk_level":"high","disposition":"scanned","reason":null,"advisory_review_required":false,"findings":[{{"detector_id":"dni","start":0,"end":1,"severity":"high"}}]}}]}}"#
    );
    let prefix = json_100_000
        .strip_suffix("]}")
        .ok_or("expected manifest ending with ]}")?;
    let json_100_001 = format!("{prefix}{extra_doc}");
    assert_eq!(
        parse_manifest_str(&json_100_001),
        Err(ManifestParseError::Validation(
            ManifestError::TotalFindingsLimitExceeded
        ))
    );
    Ok(())
}

#[test]
fn t16_2_rejects_duplicate_decoded_keys_at_every_object_depth() {
    let base_scan = minimal_complete_scan_json();
    let base_redacted = minimal_redacted_json();

    let duplicate_cases = [
        // Depth 1 (root private): literal and escaped.
        base_scan.replace(
            "\"coverage\":\"complete\"",
            "\"coverage\":\"complete\",\"coverage\":\"complete\"",
        ),
        base_scan.replace(
            "\"coverage\":\"complete\"",
            "\"coverage\":\"complete\",\"c\\u006fverage\":\"complete\"",
        ),
        base_scan.replace(
            "\"manifest_schema_version\":\"1.0\"",
            "\"manifest_schema_version\":\"1.0\",\"manifest_\\u0073chema_version\":\"1.0\"",
        ),
        // Depth 1 (root redacted).
        base_redacted.replace(
            "\"omitted_documents\":0",
            "\"omitted_documents\":0,\"omitted_\\u0064ocuments\":0",
        ),
        // Depth 2 (`counts` object).
        base_redacted.replace(
            "\"advisory_review_required\":0",
            "\"advisory_review_required\":0,\"advisory_review_\\u0072equired\":0",
        ),
        // Depth 3 (`counts.*` maps): formats, statuses, dispositions, detectors, severities.
        base_redacted.replace("\"txt\":1", "\"txt\":1,\"t\\u0078t\":1"),
        base_redacted.replace("\"complete\":1", "\"complete\":1,\"c\\u006fmplete\":1"),
        base_redacted.replace("\"scanned\":1", "\"scanned\":1,\"\\u0073canned\":1"),
        base_redacted.replace("\"dni\":1", "\"dni\":1,\"d\\u006ei\":1"),
        base_redacted.replace("\"high\":1", "\"high\":1,\"h\\u0069gh\":1"),
        // Depth 3 (`ManifestDocument`).
        base_scan.replace(
            "\"status\":\"complete\"",
            "\"status\":\"complete\",\"\\u0073tatus\":\"complete\"",
        ),
        // Depth 4 (`DocumentMetadata`).
        base_scan.replace(
            "\"source_path\":\"a/doc.txt\"",
            "\"source_path\":\"a/doc.txt\",\"\\u0073ource_path\":\"a/doc.txt\"",
        ),
        // Depth 4 (`DocumentIntegrity`).
        base_scan.replace(
            "\"sha256_sanitized\":null",
            "\"sha256_sanitized\":null,\"sha256_\\u0073anitized\":null",
        ),
        // Depth 5 (`ManifestFinding`).
        base_scan.replace(
            "\"detector_id\":\"dni\"",
            "\"detector_id\":\"dni\",\"\\u0064etector_id\":\"dni\"",
        ),
        base_scan.replace("\"start\":0", "\"start\":0,\"\\u0073tart\":0"),
    ];

    for (idx, payload) in duplicate_cases.iter().enumerate() {
        assert_eq!(
            parse_manifest_str(payload),
            Err(ManifestParseError::DuplicateKey),
            "case {idx} must reject duplicate decoded key"
        );
    }
}

#[test]
fn t16_2_rejects_duplicate_colliding_and_unsafe_paths_and_duplicate_processed_names() {
    let two_doc_scan = |p1: &str, p2: &str| -> String {
        format!(
            r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"scan_inventory","coverage":"complete","omitted_documents":0,"target_ai_system":null,"documents":[{{"metadata":{{"source_path":"{p1}","processed_name":null,"format":"txt","size_bytes":0}},"integrity":{{"sha256_original":"{HEX_1}","sha256_sanitized":null}},"status":"complete","risk_level":null,"disposition":"scanned","reason":null,"advisory_review_required":false,"findings":[]}},{{"metadata":{{"source_path":"{p2}","processed_name":null,"format":"txt","size_bytes":0}},"integrity":{{"sha256_original":"{HEX_2}","sha256_sanitized":null}},"status":"complete","risk_level":null,"disposition":"scanned","reason":null,"advisory_review_required":false,"findings":[]}}]}}"#
        )
    };

    // Exact duplicate (literal and via JSON escapes `\/` and `\u0062`).
    assert_eq!(
        parse_manifest_str(&two_doc_scan("a/b.txt", "a/b.txt")),
        Err(ManifestParseError::Validation(
            ManifestError::DuplicateSourcePath
        ))
    );
    assert_eq!(
        parse_manifest_str(&two_doc_scan(r"a\/b.txt", r"a/\u0062.txt")),
        Err(ManifestParseError::Validation(
            ManifestError::DuplicateSourcePath
        ))
    );

    // ASCII case-fold collision.
    assert_eq!(
        parse_manifest_str(&two_doc_scan("Dir/File.txt", "dir/file.txt")),
        Err(ManifestParseError::Validation(
            ManifestError::SourcePathCaseCollision
        ))
    );

    // Component-prefix conflicts (exact and ASCII case-folded, both directions).
    for (left, right) in [
        ("a/b", "a/b/c.txt"),
        ("a/b/c.txt", "a/b"),
        ("A/B", "a/b/c.txt"),
        ("a/b/c.txt", "A/B"),
    ] {
        assert_eq!(
            parse_manifest_str(&two_doc_scan(left, right)),
            Err(ManifestParseError::Validation(
                ManifestError::SourcePathPrefixConflict
            ))
        );
    }

    // Duplicate `processed_name` across published documents.
    let dup_proc = format!(
        r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"processed_inventory","coverage":"complete","omitted_documents":0,"target_ai_system":null,"documents":[{{"metadata":{{"source_path":"a.txt","processed_name":"00001.txt","format":"txt","size_bytes":0}},"integrity":{{"sha256_original":"{HEX_1}","sha256_sanitized":"{HEX_2}"}},"status":"complete","risk_level":null,"disposition":"published","reason":null,"advisory_review_required":false,"findings":[]}},{{"metadata":{{"source_path":"b.txt","processed_name":"00001.txt","format":"txt","size_bytes":0}},"integrity":{{"sha256_original":"{HEX_2}","sha256_sanitized":"{HEX_1}"}},"status":"complete","risk_level":null,"disposition":"published","reason":null,"advisory_review_required":false,"findings":[]}}]}}"#
    );
    assert_eq!(
        parse_manifest_str(&dup_proc),
        Err(ManifestParseError::Validation(
            ManifestError::DuplicateProcessedName
        ))
    );

    // Unsafe / nonportable relative paths including escaped traversal, NUL, and Windows reserved names.
    let single_doc = |raw_path: &str| {
        minimal_complete_scan_json().replace("\"a/doc.txt\"", &format!("\"{raw_path}\""))
    };
    for (raw_path, expected) in [
        ("", ManifestPathError::Empty),
        ("/abs.txt", ManifestPathError::InvalidSeparator),
        ("dir/", ManifestPathError::InvalidSeparator),
        ("a//b.txt", ManifestPathError::InvalidSeparator),
        (".", ManifestPathError::DotSegment),
        ("..", ManifestPathError::DotSegment),
        ("a/../b.txt", ManifestPathError::DotSegment),
        (r"a/\u002e\u002e/b.txt", ManifestPathError::DotSegment),
        (r"a\\b.txt", ManifestPathError::UnsafeCharacter),
        (r"a\u0000b.txt", ManifestPathError::UnsafeCharacter),
        (r"a\u001fb.txt", ManifestPathError::UnsafeCharacter),
        (r"a\u007fb.txt", ManifestPathError::UnsafeCharacter),
        ("a:b.txt", ManifestPathError::UnsafeCharacter),
        ("a?b.txt", ManifestPathError::UnsafeCharacter),
        ("a*b.txt", ManifestPathError::UnsafeCharacter),
        ("a|b.txt", ManifestPathError::UnsafeCharacter),
        ("a<b.txt", ManifestPathError::UnsafeCharacter),
        ("a>b.txt", ManifestPathError::UnsafeCharacter),
        ("dir/file ", ManifestPathError::TrailingSpaceOrDot),
        ("dir/file.", ManifestPathError::TrailingSpaceOrDot),
        ("CON", ManifestPathError::ReservedWindowsName),
        ("prn.txt", ManifestPathError::ReservedWindowsName),
        ("AUX .txt", ManifestPathError::ReservedWindowsName),
        ("nul.json", ManifestPathError::ReservedWindowsName),
        ("CONIN$.txt", ManifestPathError::ReservedWindowsName),
        ("CONOUT$.txt", ManifestPathError::ReservedWindowsName),
        ("CLOCK$.txt", ManifestPathError::ReservedWindowsName),
        ("COM1.txt", ManifestPathError::ReservedWindowsName),
        ("LPT9.csv", ManifestPathError::ReservedWindowsName),
        (r"COM\u00b9.txt", ManifestPathError::ReservedWindowsName),
        (r"LPT\u00b3.md", ManifestPathError::ReservedWindowsName),
    ] {
        assert_eq!(
            parse_manifest_str(&single_doc(raw_path)),
            Err(ManifestParseError::Validation(ManifestError::InvalidPath(
                expected
            ))),
            "path `{raw_path}` should fail with {expected:?}"
        );
    }
}

#[test]
fn t16_2_rejects_wrong_versions_unknown_missing_fields_trailing_data_and_invalid_digests() {
    let scan = minimal_complete_scan_json();
    let redacted = minimal_redacted_json();

    // 1. Wrong schema versions & invalid engine versions.
    for bad_schema in [
        "\"0.9\"",
        "\"1.1\"",
        "\"2.0\"",
        "\"1.0.0\"",
        "\"\"",
        "\"1.0 \"",
    ] {
        let json = scan.replace(
            "\"manifest_schema_version\":\"1.0\"",
            &format!("\"manifest_schema_version\":{bad_schema}"),
        );
        assert_eq!(
            parse_manifest_str(&json),
            Err(ManifestParseError::UnsupportedSchemaVersion)
        );
    }
    assert_eq!(
        parse_manifest_str(&scan.replace(
            "\"manifest_schema_version\":\"1.0\"",
            "\"manifest_schema_version\":1.0"
        )),
        Err(ManifestParseError::InvalidType)
    );

    for (bad_engine, expected) in [
        ("", EngineVersionError::Empty),
        ("0.1", EngineVersionError::InvalidFormat),
        ("v0.2.0", EngineVersionError::InvalidFormat),
        ("01.2.0", EngineVersionError::InvalidFormat),
        ("0.2.0-rc.1", EngineVersionError::InvalidFormat),
        ("0.2.0+meta", EngineVersionError::InvalidFormat),
    ] {
        let json = scan.replace(
            &format!("\"engine_version\":\"{CURRENT_ENGINE_VERSION}\""),
            &format!("\"engine_version\":\"{bad_engine}\""),
        );
        assert_eq!(
            parse_manifest_str(&json),
            Err(ManifestParseError::Validation(
                ManifestError::InvalidEngineVersion(expected)
            ))
        );
    }

    // Unsupported artifact_kind.
    assert_eq!(
        parse_manifest_str(&scan.replace(
            "\"artifact_kind\":\"scan_inventory\"",
            "\"artifact_kind\":\"unknown_inventory\""
        )),
        Err(ManifestParseError::UnsupportedArtifactKind)
    );

    // 2. Unknown fields at every object depth and cross-kind disallowed fields.
    let unknown_cases = [
        scan.replace(
            "\"omitted_documents\":0",
            "\"omitted_documents\":0,\"extra\":1",
        ),
        scan.replace(
            "\"omitted_documents\":0",
            "\"omitted_documents\":0,\"counts\":{}",
        ),
        // `counts` BEFORE `artifact_kind` in a private inventory.
        format!(
            r#"{{"counts":{{"formats":{{}},"statuses":{{}},"dispositions":{{}},"advisory_review_required":0,"detectors":{{}},"severities":{{}}}},"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"scan_inventory","coverage":"complete","omitted_documents":0,"target_ai_system":null,"documents":[]}}"#
        ),
        // `target_ai_system` or `documents` in a redacted report (both before and after `artifact_kind`).
        redacted.replace(
            "\"omitted_documents\":0",
            "\"omitted_documents\":0,\"target_ai_system\":null",
        ),
        redacted.replace(
            "\"omitted_documents\":0",
            "\"omitted_documents\":0,\"documents\":[]",
        ),
        format!(
            r#"{{"target_ai_system":null,"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"redacted_report","coverage":"complete","omitted_documents":0,"counts":{{"formats":{{}},"statuses":{{}},"dispositions":{{}},"advisory_review_required":0,"detectors":{{}},"severities":{{}}}}}}"#
        ),
        // Unknown fields inside nested objects.
        scan.replace("\"size_bytes\":20", "\"size_bytes\":20,\"extra\":true"),
        scan.replace(
            "\"sha256_sanitized\":null",
            "\"sha256_sanitized\":null,\"extra\":null",
        ),
        scan.replace(
            "\"advisory_review_required\":false",
            "\"advisory_review_required\":false,\"extra\":0",
        ),
        scan.replace(
            "\"severity\":\"high\"",
            "\"severity\":\"high\",\"snippet\":\"never\"",
        ),
        redacted.replace(
            "\"advisory_review_required\":0",
            "\"advisory_review_required\":0,\"extra\":0",
        ),
    ];
    for (idx, payload) in unknown_cases.iter().enumerate() {
        assert_eq!(
            parse_manifest_str(payload),
            Err(ManifestParseError::UnknownField),
            "unknown-field case {idx} should fail"
        );
    }

    // 3. Missing required fields (including omitted nullable fields) at every depth.
    let missing_cases = [
        "{}".to_owned(),
        scan.replace("\"manifest_schema_version\":\"1.0\",", ""),
        scan.replace(&format!("\"engine_version\":\"{CURRENT_ENGINE_VERSION}\","), ""),
        scan.replace("\"artifact_kind\":\"scan_inventory\",", ""),
        scan.replace("\"coverage\":\"complete\",", ""),
        scan.replace("\"omitted_documents\":0,", ""),
        scan.replace("\"target_ai_system\":null,", ""),
        scan.replace(",\"processed_name\":null", ""),
        scan.replace(",\"sha256_sanitized\":null", ""),
        scan.replace(",\"risk_level\":\"high\"", ""),
        scan.replace(",\"reason\":null", ""),
        scan.replace(",\"severity\":\"high\"", ""),
        redacted.replace(",\"severities\":{\"high\":1}", ""),
        redacted.replace(",\"counts\":{\"formats\":{\"txt\":1},\"statuses\":{\"complete\":1},\"dispositions\":{\"scanned\":1},\"advisory_review_required\":0,\"detectors\":{\"dni\":1},\"severities\":{\"high\":1}}", ""),
    ];
    for (idx, payload) in missing_cases.iter().enumerate() {
        assert_eq!(
            parse_manifest_str(payload),
            Err(ManifestParseError::MissingField),
            "missing-field case {idx} should fail"
        );
    }

    // 4. Trailing data after valid root object.
    for suffix in ["{}", " null", " 0", ",", "x", "\0", " /* comment */"] {
        assert_eq!(
            parse_manifest_str(&format!("{scan}{suffix}")),
            Err(ManifestParseError::TrailingData),
            "trailing suffix `{suffix:?}` must fail"
        );
    }

    // 5. Invalid digests (length 63, length 65, uppercase, non-hex) on original and sanitized.
    for (bad_hex, expected) in [
        ("0".repeat(63), Sha256DigestError::InvalidLength),
        ("0".repeat(65), Sha256DigestError::InvalidLength),
        (
            "000000000000000000000000000000000000000000000000000000000000000A".to_owned(),
            Sha256DigestError::InvalidHexDigit,
        ),
        (
            "000000000000000000000000000000000000000000000000000000000000000g".to_owned(),
            Sha256DigestError::InvalidHexDigit,
        ),
    ] {
        let bad_orig = scan.replace(HEX_1, &bad_hex);
        assert_eq!(
            parse_manifest_str(&bad_orig),
            Err(ManifestParseError::Validation(
                ManifestError::InvalidDigest(expected)
            ))
        );
        let bad_san = minimal_complete_processed_json().replace(HEX_2, &bad_hex);
        assert_eq!(
            parse_manifest_str(&bad_san),
            Err(ManifestParseError::Validation(
                ManifestError::InvalidDigest(expected)
            ))
        );
    }
}

#[test]
fn t16_2_rejects_hostile_malformed_json_and_numbers() {
    let scan = minimal_complete_scan_json();

    // Hostile numbers on integer fields.
    for (bad_num, expected) in [
        ("-0", ManifestParseError::InvalidNumber),
        ("-1", ManifestParseError::InvalidNumber),
        ("0.0", ManifestParseError::InvalidNumber),
        ("1.0", ManifestParseError::InvalidNumber),
        ("1.5", ManifestParseError::InvalidNumber),
        ("1e2", ManifestParseError::InvalidNumber),
        ("1E0", ManifestParseError::InvalidNumber),
        ("18446744073709551616", ManifestParseError::InvalidNumber),
        (&"9".repeat(120), ManifestParseError::InvalidNumber),
        ("00", ManifestParseError::InvalidJson),
        ("01", ManifestParseError::InvalidJson),
        ("-01", ManifestParseError::InvalidJson),
        ("+1", ManifestParseError::InvalidJson),
        ("0x10", ManifestParseError::InvalidJson),
        ("123abc", ManifestParseError::InvalidJson),
        ("NaN", ManifestParseError::InvalidJson),
        ("Infinity", ManifestParseError::InvalidJson),
        ("\"0\"", ManifestParseError::InvalidType),
        ("true", ManifestParseError::InvalidType),
        ("null", ManifestParseError::InvalidType),
    ] {
        let json = scan.replace(
            "\"omitted_documents\":0",
            &format!("\"omitted_documents\":{bad_num}"),
        );
        assert_eq!(
            parse_manifest_str(&json),
            Err(expected),
            "number `{bad_num}` should fail with {expected:?}"
        );
    }

    // Hostile malformed JSON documents.
    for bad in [
        b"".as_slice(),
        b"   \t\r\n  ".as_slice(),
        b"\xEF\xBB\xBF{}".as_slice(), // UTF-8 BOM
        b"/* comment */ {}".as_slice(),
        b"// comment\n{}".as_slice(),
        b"\x0B{}".as_slice(),     // vertical tab
        b"\x0C{}".as_slice(),     // form feed
        b"\xC2\xA0{}".as_slice(), // NBSP
        b"{,}".as_slice(),
        b"{\"a\":1,}".as_slice(),
        b"{'manifest_schema_version':'1.0'}".as_slice(),
        b"{manifest_schema_version:\"1.0\"}".as_slice(),
        b"{\"manifest_schema_version\" \"1.0\"}".as_slice(),
        b"{\"manifest_schema_version\"::\"1.0\"}".as_slice(),
        b"{]".as_slice(),
        b"{".as_slice(),
        b"\xFF\xFE".as_slice(),
    ] {
        assert!(
            parse_manifest_bytes(bad).is_err(),
            "hostile input {bad:?} must be rejected"
        );
    }

    // Trailing comma in documents/findings arrays.
    let trailing_doc_comma = scan.replace("]}]}", "]}],}");
    assert_eq!(
        parse_manifest_str(&trailing_doc_comma),
        Err(ManifestParseError::InvalidJson)
    );
    let trailing_finding_comma =
        scan.replace("\"severity\":\"high\"}]}", "\"severity\":\"high\"},]}");
    assert_eq!(
        parse_manifest_str(&trailing_finding_comma),
        Err(ManifestParseError::InvalidJson)
    );

    // Non-object root values.
    for root in ["[]", "null", "true", "false", "42", "\"hello\""] {
        assert_eq!(
            parse_manifest_str(root),
            Err(ManifestParseError::InvalidType),
            "non-object root `{root}` should fail with InvalidType"
        );
    }

    // Case-sensitive JSON literals and enum values.
    assert_eq!(
        parse_manifest_str(&scan.replace("false", "False")),
        Err(ManifestParseError::InvalidJson)
    );
    assert_eq!(
        parse_manifest_str(&scan.replace("null", "NULL")),
        Err(ManifestParseError::InvalidJson)
    );
    assert_eq!(
        parse_manifest_str(&scan.replace("\"severity\":\"high\"", "\"severity\":\"HIGH\"")),
        Err(ManifestParseError::InvalidEnumValue)
    );
    assert_eq!(
        parse_manifest_str(&scan.replace("\"risk_level\":\"high\"", "\"risk_level\":\"High\"")),
        Err(ManifestParseError::InvalidEnumValue)
    );
}

#[test]
fn t16_2_rejects_impossible_states_and_inconsistent_counts() {
    let scan = minimal_complete_scan_json();
    let proc = minimal_complete_processed_json();
    let redacted = minimal_redacted_json();

    // 1. Finding invariants: empty span, reversed span, out-of-bounds, unknown detector, wrong severity.
    assert_eq!(
        parse_manifest_str(&scan.replace("\"start\":0,\"end\":9", "\"start\":5,\"end\":5")),
        Err(ManifestParseError::Validation(
            ManifestError::InvalidFindingSpan
        ))
    );
    assert_eq!(
        parse_manifest_str(&scan.replace("\"start\":0,\"end\":9", "\"start\":9,\"end\":3")),
        Err(ManifestParseError::Validation(
            ManifestError::InvalidFindingSpan
        ))
    );
    assert_eq!(
        parse_manifest_str(&scan.replace("\"start\":0,\"end\":9", "\"start\":0,\"end\":21")),
        Err(ManifestParseError::Validation(
            ManifestError::FindingOutOfBounds
        ))
    );
    assert_eq!(
        parse_manifest_str(&scan.replace("\"detector_id\":\"dni\"", "\"detector_id\":\"custom\"")),
        Err(ManifestParseError::Validation(
            ManifestError::UnknownDetector
        ))
    );
    assert_eq!(
        parse_manifest_str(&scan.replace("\"severity\":\"high\"", "\"severity\":\"low\"")),
        Err(ManifestParseError::Validation(
            ManifestError::SeverityMismatch
        ))
    );

    // 2. Document state invariants.
    assert_eq!(
        parse_manifest_str(&scan.replace("\"risk_level\":\"high\"", "\"risk_level\":\"low\"")),
        Err(ManifestParseError::Validation(
            ManifestError::RiskLevelMismatch
        ))
    );
    assert_eq!(
        parse_manifest_str(&scan.replace("\"format\":\"txt\"", "\"format\":\"unsupported\"")),
        Err(ManifestParseError::Validation(
            ManifestError::UnsupportedFormatMustBeIncomplete
        ))
    );
    assert_eq!(
        parse_manifest_str(&scan.replace(
            &format!("\"sha256_original\":\"{HEX_1}\""),
            "\"sha256_original\":null"
        )),
        Err(ManifestParseError::Validation(
            ManifestError::MissingOriginalDigest
        ))
    );
    assert_eq!(
        parse_manifest_str(&scan.replace("\"reason\":null", "\"reason\":\"incomplete_scan\"")),
        Err(ManifestParseError::Validation(
            ManifestError::InvalidReasonForState
        ))
    );
    assert_eq!(
        parse_manifest_str(&scan.replace(
            "\"processed_name\":null",
            "\"processed_name\":\"00001.txt\""
        )),
        Err(ManifestParseError::Validation(
            ManifestError::UnexpectedProcessedFields
        ))
    );
    assert_eq!(
        parse_manifest_str(&scan.replace(
            "\"advisory_review_required\":false",
            "\"advisory_review_required\":true"
        )),
        Err(ManifestParseError::Validation(
            ManifestError::InvalidAdvisoryReviewFlag
        ))
    );
    assert_eq!(
        parse_manifest_str(&proc.replace("\"00001.txt\"", "\"00001.md\"")),
        Err(ManifestParseError::Validation(
            ManifestError::ProcessedNameFormatMismatch
        ))
    );
    assert_eq!(
        parse_manifest_str(&proc.replace(
            &format!("\"sha256_sanitized\":\"{HEX_2}\""),
            "\"sha256_sanitized\":null"
        )),
        Err(ManifestParseError::Validation(
            ManifestError::MissingProcessedFields
        ))
    );

    // 3. Batch-level invariants: disposition vs artifact_kind (including `documents` before `artifact_kind`).
    assert_eq!(
        parse_manifest_str(&proc.replace(
            "\"artifact_kind\":\"processed_inventory\"",
            "\"artifact_kind\":\"scan_inventory\""
        )),
        Err(ManifestParseError::Validation(
            ManifestError::DispositionArtifactKindMismatch
        ))
    );
    let docs_before_kind_mismatch = format!(
        r#"{{"documents":[{{"metadata":{{"source_path":"a.txt","processed_name":"00001.txt","format":"txt","size_bytes":20}},"integrity":{{"sha256_original":"{HEX_1}","sha256_sanitized":"{HEX_2}"}},"status":"complete","risk_level":null,"disposition":"published","reason":null,"advisory_review_required":false,"findings":[]}}],"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"scan_inventory","coverage":"complete","omitted_documents":0,"target_ai_system":null}}"#
    );
    assert_eq!(
        parse_manifest_str(&docs_before_kind_mismatch),
        Err(ManifestParseError::Validation(
            ManifestError::DispositionArtifactKindMismatch
        ))
    );

    // Complete coverage with omitted_documents > 0, incomplete scanned doc, or withheld doc.
    assert_eq!(
        parse_manifest_str(&scan.replace("\"omitted_documents\":0", "\"omitted_documents\":1")),
        Err(ManifestParseError::Validation(
            ManifestError::CoverageMustBeIncomplete
        ))
    );
    let complete_with_incomplete_doc = format!(
        r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"scan_inventory","coverage":"complete","omitted_documents":0,"target_ai_system":null,"documents":[{{"metadata":{{"source_path":"inc.txt","processed_name":null,"format":"txt","size_bytes":10}},"integrity":{{"sha256_original":null,"sha256_sanitized":null}},"status":"incomplete","risk_level":null,"disposition":"scanned","reason":"incomplete_scan","advisory_review_required":false,"findings":[]}}]}}"#
    );
    assert_eq!(
        parse_manifest_str(&complete_with_incomplete_doc),
        Err(ManifestParseError::Validation(
            ManifestError::CoverageMustBeIncomplete
        ))
    );
    let complete_with_withheld_doc = format!(
        r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"processed_inventory","coverage":"complete","omitted_documents":0,"target_ai_system":null,"documents":[{{"metadata":{{"source_path":"w.txt","processed_name":null,"format":"txt","size_bytes":10}},"integrity":{{"sha256_original":"{HEX_1}","sha256_sanitized":null}},"status":"incomplete","risk_level":null,"disposition":"withheld","reason":"truncated_input","advisory_review_required":false,"findings":[]}}]}}"#
    );
    assert_eq!(
        parse_manifest_str(&complete_with_withheld_doc),
        Err(ManifestParseError::Validation(
            ManifestError::CoverageMustBeIncomplete
        ))
    );

    // 4. Redacted report count invariants.
    assert_eq!(
        parse_manifest_str(&redacted.replace("\"txt\":1", "\"txt\":1,\"md\":0")),
        Err(ManifestParseError::Validation(
            ManifestError::ZeroCountEntry
        ))
    );
    assert_eq!(
        parse_manifest_str(&redacted.replace("\"high\":1", "\"low\":1")),
        Err(ManifestParseError::Validation(
            ManifestError::InconsistentCounts
        ))
    );
    assert_eq!(
        parse_manifest_str(&redacted.replace("\"dni\":1", "\"unknown_det\":1")),
        Err(ManifestParseError::Validation(
            ManifestError::UnknownDetector
        ))
    );
    assert_eq!(
        parse_manifest_str(&redacted.replace("\"omitted_documents\":0", "\"omitted_documents\":1")),
        Err(ManifestParseError::Validation(
            ManifestError::CoverageMustBeIncomplete
        ))
    );

    // Published-only redacted report with original advisory finding and advisory_review_required: 0
    // is impossible because published docs with original advisory findings must require review.
    let impossible_processed_redacted = format!(
        r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"redacted_report","coverage":"complete","omitted_documents":0,"counts":{{"formats":{{"txt":1}},"statuses":{{"complete":1}},"dispositions":{{"published":1}},"advisory_review_required":0,"detectors":{{"context_health":1}},"severities":{{"low":1}}}}}}"#
    );
    assert_eq!(
        parse_manifest_str(&impossible_processed_redacted),
        Err(ManifestParseError::Validation(
            ManifestError::InconsistentCounts
        ))
    );
    assert_eq!(
        RedactedCounts::from_parts(
            BTreeMap::from([(ManifestFormat::Txt, 1)]),
            BTreeMap::from([(DocumentStatus::Complete, 1)]),
            BTreeMap::from([(Disposition::Published, 1)]),
            0,
            BTreeMap::from([(BuiltinDetector::ContextHealth, 1)]),
            BTreeMap::from([(Severity::Low, 1)]),
        ),
        Err(ManifestError::InconsistentCounts)
    );
}

#[test]
fn t16_2_verification_eligibility_accepts_complete_nonempty_private_and_rejects_ineligible()
-> Result<(), Box<dyn Error>> {
    // 1. Accepts complete nonempty scan_inventory and processed_inventory.
    let scan_verifiable = parse_verifiable_inventory_str(&minimal_complete_scan_json())?;
    assert_eq!(scan_verifiable.len(), 1);
    assert!(!scan_verifiable.is_empty());
    let scan_entries: Vec<_> = scan_verifiable.entries().collect();
    assert_eq!(scan_entries.len(), 1);
    assert_eq!(scan_entries[0].source_path().as_str(), "a/doc.txt");
    assert_eq!(scan_entries[0].sha256_original(), sequential_digest(1));
    assert_eq!(scan_entries[0].size_bytes(), 20);

    let proc_verifiable = VerifiableInventory::from_json_str(&minimal_complete_processed_json())?;
    assert_eq!(proc_verifiable.len(), 1);
    assert_eq!(
        proc_verifiable.inventory().artifact_kind(),
        PrivateArtifactKind::ProcessedInventory
    );

    // Unsorted documents in complete private inventory are canonicalized in `entries()`.
    let unsorted_two = format!(
        r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"scan_inventory","coverage":"complete","omitted_documents":0,"target_ai_system":null,"documents":[{{"metadata":{{"source_path":"z/two.txt","processed_name":null,"format":"txt","size_bytes":22}},"integrity":{{"sha256_original":"{HEX_2}","sha256_sanitized":null}},"status":"complete","risk_level":null,"disposition":"scanned","reason":null,"advisory_review_required":false,"findings":[]}},{{"metadata":{{"source_path":"a/one.txt","processed_name":null,"format":"txt","size_bytes":11}},"integrity":{{"sha256_original":"{HEX_1}","sha256_sanitized":null}},"status":"complete","risk_level":null,"disposition":"scanned","reason":null,"advisory_review_required":false,"findings":[]}}]}}"#
    );
    let sorted_verifiable = parse_verifiable_inventory_str(&unsorted_two)?;
    let ordered: Vec<_> = sorted_verifiable
        .entries()
        .map(|e| {
            (
                e.source_path().as_str(),
                e.sha256_original(),
                e.size_bytes(),
            )
        })
        .collect();
    assert_eq!(
        ordered,
        vec![
            ("a/one.txt", sequential_digest(1), 11),
            ("z/two.txt", sequential_digest(2), 22),
        ]
    );

    // 2. Rejects redacted_report before any filesystem access.
    assert_eq!(
        parse_verifiable_inventory_str(&minimal_redacted_json()),
        Err(ManifestParseError::NotVerifiable(
            VerificationEligibilityError::RedactedReport
        ))
    );
    let parsed_redacted = parse_manifest_str(&minimal_redacted_json())?;
    assert_eq!(
        parsed_redacted.check_verification_eligibility(),
        Err(VerificationEligibilityError::RedactedReport)
    );
    assert_eq!(
        parsed_redacted.into_verifiable_inventory(),
        Err(VerificationEligibilityError::RedactedReport)
    );

    // 3. Rejects empty complete scan_inventory and processed_inventory.
    for kind in ["scan_inventory", "processed_inventory"] {
        let empty = format!(
            r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"{kind}","coverage":"complete","omitted_documents":0,"target_ai_system":null,"documents":[]}}"#
        );
        // General parser accepts empty inventories; verification eligibility rejects them.
        let artifact = parse_manifest_str(&empty)?;
        assert_eq!(
            artifact.check_verification_eligibility(),
            Err(VerificationEligibilityError::EmptyInventory)
        );
        assert_eq!(
            parse_verifiable_inventory_str(&empty),
            Err(ManifestParseError::NotVerifiable(
                VerificationEligibilityError::EmptyInventory
            ))
        );
    }

    // 4. Rejects incomplete scan_inventory and processed_inventory (traversal gap, omitted docs,
    // incomplete doc, or withheld doc).
    let incomplete_gap = minimal_complete_scan_json()
        .replace("\"coverage\":\"complete\"", "\"coverage\":\"incomplete\"");
    assert_eq!(
        parse_verifiable_inventory_str(&incomplete_gap),
        Err(ManifestParseError::NotVerifiable(
            VerificationEligibilityError::IncompleteCoverage
        ))
    );

    let incomplete_omitted = minimal_complete_scan_json()
        .replace("\"coverage\":\"complete\"", "\"coverage\":\"incomplete\"")
        .replace("\"omitted_documents\":0", "\"omitted_documents\":1");
    assert_eq!(
        parse_verifiable_inventory_bytes(incomplete_omitted.as_bytes()),
        Err(ManifestParseError::NotVerifiable(
            VerificationEligibilityError::IncompleteCoverage
        ))
    );

    let incomplete_withheld = format!(
        r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"processed_inventory","coverage":"incomplete","omitted_documents":0,"target_ai_system":null,"documents":[{{"metadata":{{"source_path":"w.txt","processed_name":null,"format":"txt","size_bytes":10}},"integrity":{{"sha256_original":"{HEX_1}","sha256_sanitized":null}},"status":"incomplete","risk_level":null,"disposition":"withheld","reason":"truncated_input","advisory_review_required":false,"findings":[]}}]}}"#
    );
    assert_eq!(
        parse_verifiable_inventory_str_with_limits(&incomplete_withheld, ManifestLimits::default()),
        Err(ManifestParseError::NotVerifiable(
            VerificationEligibilityError::IncompleteCoverage
        ))
    );

    // 5. Rejects oversized/malformed manifests with parse error directly.
    let compact = minimal_complete_scan_json();
    assert_eq!(
        parse_verifiable_inventory_bytes_with_limits(
            compact.as_bytes(),
            ManifestLimits::default().with_max_artifact_bytes(compact.len() - 1)
        ),
        Err(ManifestParseError::ByteLimitExceeded)
    );
    Ok(())
}

#[test]
fn t16_2_errors_and_verifiable_types_never_leak_sensitive_markers() -> Result<(), Box<dyn Error>> {
    let path_marker = "SYNTH_SECRET_PATH_MARKER_991";
    let target_marker = "synth-secret-target-992";
    let key_marker = "SYNTH_UNKNOWN_KEY_993";
    let digest_marker = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    // Valid VerifiableInventory and VerificationEntry Debug must never leak path, target, or digest.
    let valid = format!(
        r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"scan_inventory","coverage":"complete","omitted_documents":0,"target_ai_system":"{target_marker}","documents":[{{"metadata":{{"source_path":"{path_marker}/file.txt","processed_name":null,"format":"txt","size_bytes":10}},"integrity":{{"sha256_original":"{digest_marker}","sha256_sanitized":null}},"status":"complete","risk_level":null,"disposition":"scanned","reason":null,"advisory_review_required":false,"findings":[]}}]}}"#
    );
    let verifiable = parse_verifiable_inventory_str(&valid)?;
    let entry = verifiable
        .entries()
        .next()
        .ok_or("expected one verifiable entry")?;
    for rendered in [
        format!("{verifiable:?}"),
        format!("{verifiable:#?}"),
        format!("{entry:?}"),
        format!("{entry:#?}"),
    ] {
        assert!(!rendered.contains(path_marker));
        assert!(!rendered.contains(target_marker));
        assert!(!rendered.contains(digest_marker));
    }

    // Error Debug and Display across hostile inputs must never leak any marker.
    let error_inputs = [
        valid.replace(
            "\"omitted_documents\":0",
            &format!("\"omitted_documents\":0,\"{key_marker}\":1"),
        ),
        valid.replace(
            &format!("\"{path_marker}/file.txt\""),
            &format!("\"../{path_marker}\""),
        ),
        valid.replace(target_marker, &format!("BAD_{target_marker}")),
        valid.replace(digest_marker, &format!("BAD_{digest_marker}")),
        format!("{valid} {path_marker}"),
        minimal_redacted_json(),
    ];

    for input in &error_inputs {
        let Err(err) = parse_verifiable_inventory_str(input) else {
            return Err("expected verification parse error".into());
        };
        let display = err.to_string();
        let debug = format!("{err:?}");
        assert!(!display.is_empty());
        assert!(!debug.is_empty());
        for marker in [path_marker, target_marker, key_marker, digest_marker] {
            assert!(!display.contains(marker));
            assert!(!debug.contains(marker));
        }
    }
    Ok(())
}

#[test]
fn t16_2_redacted_report_rejects_counts_inconsistent_with_tightened_limits()
-> Result<(), Box<dyn Error>> {
    let redacted_two_findings = format!(
        r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"redacted_report","coverage":"complete","omitted_documents":0,"counts":{{"formats":{{"txt":1}},"statuses":{{"complete":1}},"dispositions":{{"scanned":1}},"advisory_review_required":0,"detectors":{{"dni":2}},"severities":{{"high":2}}}}}}"#
    );
    assert_eq!(
        parse_manifest_str_with_limits(
            &redacted_two_findings,
            ManifestLimits::default().with_max_findings_per_document(1),
        ),
        Err(ManifestParseError::Validation(
            ManifestError::InconsistentCounts
        ))
    );
    assert!(
        parse_manifest_str_with_limits(
            &redacted_two_findings,
            ManifestLimits::default().with_max_findings_per_document(2),
        )
        .is_ok()
    );
    Ok(())
}
