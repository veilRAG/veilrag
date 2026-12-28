#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::error::Error;

use veilrag_core::manifest::{
    ArtifactKind, BatchCoverage, CURRENT_ENGINE_VERSION, Disposition, DocumentIntegrity,
    DocumentMetadata, DocumentReason, DocumentStatus, EngineVersion, EngineVersionError,
    MANIFEST_SCHEMA_VERSION, MAX_ARTIFACT_BYTES, MAX_DECODED_STRING_BYTES, MAX_DOCUMENTS,
    MAX_FINDINGS_PER_DOCUMENT, MAX_NESTING_DEPTH, MAX_PATH_COMPONENTS, MAX_TOTAL_FINDINGS,
    ManifestArtifact, ManifestDocument, ManifestError, ManifestFinding, ManifestFormat,
    ManifestLimits, ManifestPathError, ManifestSerializeError, PrivateArtifactKind,
    PrivateInventory, PrivateInventoryBuilder, ProcessedName, ProcessedNameError, RedactedCounts,
    RedactedReport, RelativeManifestPath, Sha256Digest, Sha256DigestError, TargetAiSystem,
    TargetAiSystemError, WithholdReason,
};
use veilrag_core::registry::BuiltinDetector;
use veilrag_core::{DetectorId, Finding, Severity, Span};

fn digest_hex(fill_hex_pair: u8) -> Result<Sha256Digest, Box<dyn Error>> {
    Ok(Sha256Digest::from_bytes([fill_hex_pair; 32]))
}

fn sequential_digest(last_byte: u8) -> Sha256Digest {
    let mut bytes = [0u8; 32];
    bytes[31] = last_byte;
    Sha256Digest::from_bytes(bytes)
}

#[test]
fn t16_1_scanned_clean_malformed_truncated_and_unsupported_wire_format()
-> Result<(), Box<dyn Error>> {
    let clean_doc = ManifestDocument::scanned_complete(
        RelativeManifestPath::new("a/clean.txt")?,
        ManifestFormat::Txt,
        42,
        sequential_digest(0x01),
        Vec::new(),
    )?;

    let advisory_doc = ManifestDocument::scanned_complete(
        RelativeManifestPath::new("b/advisory.md")?,
        ManifestFormat::Md,
        100,
        sequential_digest(0x02),
        vec![
            ManifestFinding::new(BuiltinDetector::ContextHealth, 14, 23)?,
            ManifestFinding::new(BuiltinDetector::Dni, 3, 12)?,
        ],
    )?;

    // Malformed structured file with consistent full read keeps original digest and retained finding.
    let malformed_doc = ManifestDocument::scanned_incomplete(
        RelativeManifestPath::new("c/malformed.json")?,
        ManifestFormat::Json,
        64,
        Some(sequential_digest(0x03)),
        vec![ManifestFinding::new(BuiltinDetector::Email, 10, 26)?],
    )?;

    // Truncated file has no original digest.
    let truncated_doc = ManifestDocument::scanned_incomplete(
        RelativeManifestPath::new("d/truncated.csv")?,
        ManifestFormat::Csv,
        128,
        None,
        Vec::new(),
    )?;

    // Unsupported format is always incomplete.
    let unsupported_doc = ManifestDocument::scanned_incomplete(
        RelativeManifestPath::new("e/archive.bin")?,
        ManifestFormat::Unsupported,
        0,
        None,
        Vec::new(),
    )?;

    let inventory = PrivateInventory::new(
        PrivateArtifactKind::ScanInventory,
        BatchCoverage::Incomplete,
        1,
        None,
        vec![
            clean_doc,
            advisory_doc,
            malformed_doc,
            truncated_doc,
            unsupported_doc,
        ],
    )?;

    let json = inventory.to_json_string()?;
    assert!(!json.ends_with('\n'));
    assert!(!json.ends_with('\r'));
    assert_eq!(json, serde_json::to_string(&inventory)?);

    // Verify exact top-level ordered header and explicit null target_ai_system.
    let expected_prefix = format!(
        r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"scan_inventory","coverage":"incomplete","omitted_documents":1,"target_ai_system":null,"documents":["#
    );
    assert!(json.starts_with(&expected_prefix));

    // Verify exact document field ordering and explicit nulls for clean scanned doc.
    let expected_clean = r#"{"metadata":{"source_path":"a/clean.txt","processed_name":null,"format":"txt","size_bytes":42},"integrity":{"sha256_original":"0000000000000000000000000000000000000000000000000000000000000001","sha256_sanitized":null},"status":"complete","risk_level":null,"disposition":"scanned","reason":null,"advisory_review_required":false,"findings":[]}"#;
    assert!(json.contains(expected_clean));

    // Verify malformed scanned doc has original digest + reason "incomplete_scan".
    let expected_malformed = r#"{"metadata":{"source_path":"c/malformed.json","processed_name":null,"format":"json","size_bytes":64},"integrity":{"sha256_original":"0000000000000000000000000000000000000000000000000000000000000003","sha256_sanitized":null},"status":"incomplete","risk_level":"medium","disposition":"scanned","reason":"incomplete_scan","advisory_review_required":false,"findings":[{"detector_id":"email","start":10,"end":26,"severity":"medium"}]}"#;
    assert!(json.contains(expected_malformed));

    // Verify truncated scanned doc has null original digest and reason "incomplete_scan".
    let expected_truncated = r#"{"metadata":{"source_path":"d/truncated.csv","processed_name":null,"format":"csv","size_bytes":128},"integrity":{"sha256_original":null,"sha256_sanitized":null},"status":"incomplete","risk_level":null,"disposition":"scanned","reason":"incomplete_scan","advisory_review_required":false,"findings":[]}"#;
    assert!(json.contains(expected_truncated));

    // Verify unsupported format doc.
    let expected_unsupported = r#"{"metadata":{"source_path":"e/archive.bin","processed_name":null,"format":"unsupported","size_bytes":0},"integrity":{"sha256_original":null,"sha256_sanitized":null},"status":"incomplete","risk_level":null,"disposition":"scanned","reason":"incomplete_scan","advisory_review_required":false,"findings":[]}"#;
    assert!(json.contains(expected_unsupported));

    // Confirm parsed JSON validity and exact redacted projection.
    let parsed: serde_json::Value = serde_json::from_str(&json)?;
    assert_eq!(parsed["manifest_schema_version"], MANIFEST_SCHEMA_VERSION);
    assert_eq!(parsed["engine_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(parsed["documents"].as_array().map(Vec::len), Some(5));

    let redacted = inventory.to_redacted_report();
    let redacted_json = redacted.to_json_string()?;
    let expected_redacted = format!(
        r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"redacted_report","coverage":"incomplete","omitted_documents":1,"counts":{{"formats":{{"csv":1,"json":1,"md":1,"txt":1,"unsupported":1}},"statuses":{{"complete":2,"incomplete":3}},"dispositions":{{"scanned":5}},"advisory_review_required":1,"detectors":{{"context_health":1,"dni":1,"email":1}},"severities":{{"high":1,"low":1,"medium":1}}}}}}"#
    );
    assert_eq!(redacted_json, expected_redacted);
    Ok(())
}

#[test]
fn t16_1_published_original_and_staged_only_advisory_and_withheld_with_and_without_digest()
-> Result<(), Box<dyn Error>> {
    // 1. Published with original DNI + original advisory context.
    let published_original_adv = ManifestDocument::published(
        RelativeManifestPath::new("01/original-advisory.txt")?,
        ProcessedName::new(1, ManifestFormat::Txt)?,
        ManifestFormat::Txt,
        81,
        sequential_digest(0x01),
        sequential_digest(0x02),
        vec![
            ManifestFinding::new(BuiltinDetector::Dni, 3, 12)?,
            ManifestFinding::new(BuiltinDetector::ContextHealth, 14, 23)?,
        ],
        false,
    )?;
    assert!(published_original_adv.advisory_review_required());
    assert_eq!(published_original_adv.risk_level(), Some(Severity::High));

    // 2. Published with staged-only advisory: sets review flag alone, no fabricated original finding.
    let published_staged_adv = ManifestDocument::published(
        RelativeManifestPath::new("02/staged-only-advisory.env")?,
        ProcessedName::new(2, ManifestFormat::Env)?,
        ManifestFormat::Env,
        50,
        sequential_digest(0x03),
        sequential_digest(0x04),
        Vec::new(),
        true,
    )?;
    assert!(published_staged_adv.advisory_review_required());
    assert_eq!(published_staged_adv.risk_level(), None);
    assert!(published_staged_adv.findings().is_empty());

    // 3. Withheld WITH original digest (e.g. residual actionable finding after stable read)
    //    Even with an original advisory finding, withheld review flag MUST be false.
    let withheld_with_digest = ManifestDocument::withheld(
        RelativeManifestPath::new("03/withheld-digest.json")?,
        ManifestFormat::Json,
        90,
        Some(sequential_digest(0x05)),
        WithholdReason::ResidualActionableFinding,
        vec![
            ManifestFinding::new(BuiltinDetector::SecretOpenAi, 0, 56)?,
            ManifestFinding::new(BuiltinDetector::ContextUnion, 60, 76)?,
        ],
    )?;
    assert!(!withheld_with_digest.advisory_review_required());
    assert_eq!(withheld_with_digest.risk_level(), Some(Severity::Critical));
    assert_eq!(withheld_with_digest.status(), DocumentStatus::Incomplete);
    assert_eq!(
        withheld_with_digest.reason(),
        Some(DocumentReason::Withheld(
            WithholdReason::ResidualActionableFinding
        ))
    );

    // 4. Withheld WITHOUT original digest (e.g. truncated input).
    let withheld_without_digest = ManifestDocument::withheld(
        RelativeManifestPath::new("04/withheld-truncated.csv")?,
        ManifestFormat::Csv,
        32,
        None,
        WithholdReason::TruncatedInput,
        Vec::new(),
    )?;
    assert_eq!(withheld_without_digest.integrity().sha256_original(), None);
    assert_eq!(withheld_without_digest.integrity().sha256_sanitized(), None);
    assert_eq!(withheld_without_digest.metadata().processed_name(), None);
    assert!(!withheld_without_digest.advisory_review_required());

    let inventory = PrivateInventory::new(
        PrivateArtifactKind::ProcessedInventory,
        BatchCoverage::Incomplete,
        2,
        Some(TargetAiSystem::new("support-rag-v1")?),
        vec![
            published_original_adv,
            published_staged_adv,
            withheld_with_digest,
            withheld_without_digest,
        ],
    )?;

    let json = inventory.to_json_string()?;
    assert!(!json.ends_with('\n'));
    assert_eq!(json, serde_json::to_string(&inventory)?);

    // Verify staged-only advisory serialized with empty findings, null risk_level, and true flag.
    let expected_staged = r#"{"metadata":{"source_path":"02/staged-only-advisory.env","processed_name":"00002.env","format":"env","size_bytes":50},"integrity":{"sha256_original":"0000000000000000000000000000000000000000000000000000000000000003","sha256_sanitized":"0000000000000000000000000000000000000000000000000000000000000004"},"status":"complete","risk_level":null,"disposition":"published","reason":null,"advisory_review_required":true,"findings":[]}"#;
    assert!(json.contains(expected_staged));

    // Verify withheld with original digest has null processed fields and review false.
    let expected_withheld_digest = r#"{"metadata":{"source_path":"03/withheld-digest.json","processed_name":null,"format":"json","size_bytes":90},"integrity":{"sha256_original":"0000000000000000000000000000000000000000000000000000000000000005","sha256_sanitized":null},"status":"incomplete","risk_level":"critical","disposition":"withheld","reason":"residual_actionable_finding","advisory_review_required":false,"findings":[{"detector_id":"secret_openai","start":0,"end":56,"severity":"critical"},{"detector_id":"context_union","start":60,"end":76,"severity":"low"}]}"#;
    assert!(json.contains(expected_withheld_digest));

    // Verify mixed incomplete redacted report counts and strict UTF-8 map key ordering
    // (critical < high < low < medium; published < withheld).
    let redacted = inventory.to_redacted_report();
    let redacted_json = redacted.to_json_string()?;
    let expected_redacted = format!(
        r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"redacted_report","coverage":"incomplete","omitted_documents":2,"counts":{{"formats":{{"csv":1,"env":1,"json":1,"txt":1}},"statuses":{{"complete":2,"incomplete":2}},"dispositions":{{"published":2,"withheld":2}},"advisory_review_required":2,"detectors":{{"context_health":1,"context_union":1,"dni":1,"secret_openai":1}},"severities":{{"critical":1,"high":1,"low":2}}}}}}"#
    );
    assert_eq!(redacted_json, expected_redacted);
    Ok(())
}

#[test]
fn t16_1_empty_complete_and_empty_incomplete_redacted_reports() -> Result<(), Box<dyn Error>> {
    let empty_complete = RedactedReport::new(BatchCoverage::Complete, 0, RedactedCounts::empty())?;
    let complete_json = empty_complete.to_json_string()?;
    let expected_complete = format!(
        r#"{{"manifest_schema_version":"1.0","engine_version":"{CURRENT_ENGINE_VERSION}","artifact_kind":"redacted_report","coverage":"complete","omitted_documents":0,"counts":{{"formats":{{}},"statuses":{{}},"dispositions":{{}},"advisory_review_required":0,"detectors":{{}},"severities":{{}}}}}}"#
    );
    assert_eq!(complete_json, expected_complete);
    assert!(!complete_json.ends_with('\n'));

    // Empty incomplete due to traversal gap (omitted_documents == 0 still valid with incomplete).
    let empty_traversal_gap =
        RedactedReport::new(BatchCoverage::Incomplete, 0, RedactedCounts::empty())?;
    assert_eq!(empty_traversal_gap.coverage(), BatchCoverage::Incomplete);

    // Empty incomplete due to omitted documents.
    let empty_omitted = RedactedReport::new(BatchCoverage::Incomplete, 4, RedactedCounts::empty())?;
    assert!(
        empty_omitted
            .to_json_string()?
            .contains(r#""coverage":"incomplete","omitted_documents":4,"#)
    );

    // Omissions with complete coverage MUST fail.
    assert_eq!(
        RedactedReport::new(BatchCoverage::Complete, 1, RedactedCounts::empty()),
        Err(ManifestError::CoverageMustBeIncomplete)
    );
    Ok(())
}

#[test]
fn t16_1_compliance_mapping_illustrative_example_matches_frozen_wire_schema()
-> Result<(), Box<dyn Error>> {
    let doc = ManifestDocument::published(
        RelativeManifestPath::new("synthetic/intake.txt")?,
        ProcessedName::parse("00001.txt")?,
        ManifestFormat::Txt,
        81,
        sequential_digest(0x01),
        sequential_digest(0x02),
        vec![
            ManifestFinding::new(BuiltinDetector::Dni, 3, 12)?,
            ManifestFinding::new(BuiltinDetector::ContextHealth, 14, 23)?,
        ],
        false,
    )?;

    let inventory = PrivateInventory::new_with_version_and_limits(
        EngineVersion::new("0.2.0")?,
        PrivateArtifactKind::ProcessedInventory,
        BatchCoverage::Complete,
        0,
        Some(TargetAiSystem::new("support-rag-v1")?),
        vec![doc],
        ManifestLimits::default(),
    )?;

    let expected_private = r#"{"manifest_schema_version":"1.0","engine_version":"0.2.0","artifact_kind":"processed_inventory","coverage":"complete","omitted_documents":0,"target_ai_system":"support-rag-v1","documents":[{"metadata":{"source_path":"synthetic/intake.txt","processed_name":"00001.txt","format":"txt","size_bytes":81},"integrity":{"sha256_original":"0000000000000000000000000000000000000000000000000000000000000001","sha256_sanitized":"0000000000000000000000000000000000000000000000000000000000000002"},"status":"complete","risk_level":"high","disposition":"published","reason":null,"advisory_review_required":true,"findings":[{"detector_id":"dni","start":3,"end":12,"severity":"high"},{"detector_id":"context_health","start":14,"end":23,"severity":"low"}]}]}"#;
    assert_eq!(inventory.to_json_string()?, expected_private);

    let expected_redacted = r#"{"manifest_schema_version":"1.0","engine_version":"0.2.0","artifact_kind":"redacted_report","coverage":"complete","omitted_documents":0,"counts":{"formats":{"txt":1},"statuses":{"complete":1},"dispositions":{"published":1},"advisory_review_required":1,"detectors":{"context_health":1,"dni":1},"severities":{"high":1,"low":1}}}"#;
    assert_eq!(
        inventory.to_redacted_report().to_json_string()?,
        expected_redacted
    );

    // Unified ManifestArtifact enum produces byte-identical output.
    assert_eq!(
        ManifestArtifact::Private(inventory.clone()).to_json_string()?,
        expected_private
    );
    assert_eq!(
        ManifestArtifact::Redacted(inventory.to_redacted_report()).to_json_string()?,
        expected_redacted
    );
    assert_eq!(
        ManifestArtifact::Private(inventory.clone()).artifact_kind(),
        ArtifactKind::ProcessedInventory
    );
    assert_eq!(
        ManifestArtifact::Redacted(inventory.to_redacted_report()).artifact_kind(),
        ArtifactKind::RedactedReport
    );
    Ok(())
}

#[test]
fn t16_1_canonical_reversal_yields_byte_identical_private_and_redacted_json()
-> Result<(), Box<dyn Error>> {
    let f1 = ManifestFinding::new(BuiltinDetector::Dni, 2, 11)?;
    let f2 = ManifestFinding::new(BuiltinDetector::Cif, 2, 11)?;
    let f3 = ManifestFinding::new(BuiltinDetector::Email, 2, 20)?;
    let f4 = ManifestFinding::new(BuiltinDetector::ContextHealth, 30, 40)?;
    let f5 = ManifestFinding::new(BuiltinDetector::SecretStripe, 50, 90)?;

    let doc_a_fwd = ManifestDocument::scanned_complete(
        RelativeManifestPath::new("alpha/01.txt")?,
        ManifestFormat::Txt,
        120,
        sequential_digest(0x11),
        vec![f2, f1, f3, f4, f5],
    )?;
    let doc_a_rev = ManifestDocument::scanned_complete(
        RelativeManifestPath::new("alpha/01.txt")?,
        ManifestFormat::Txt,
        120,
        sequential_digest(0x11),
        vec![f5, f4, f3, f1, f2],
    )?;

    let doc_b = ManifestDocument::scanned_complete(
        RelativeManifestPath::new("beta/café.md")?,
        ManifestFormat::Md,
        64,
        sequential_digest(0x22),
        vec![ManifestFinding::new(BuiltinDetector::Iban, 0, 24)?],
    )?;

    let doc_c = ManifestDocument::scanned_incomplete(
        RelativeManifestPath::new("zeta/tail.json")?,
        ManifestFormat::Json,
        32,
        None,
        Vec::new(),
    )?;

    let fwd = PrivateInventory::new(
        PrivateArtifactKind::ScanInventory,
        BatchCoverage::Incomplete,
        0,
        Some(TargetAiSystem::new("canon-check-1")?),
        vec![doc_a_fwd, doc_b.clone(), doc_c.clone()],
    )?;

    let rev = PrivateInventory::new(
        PrivateArtifactKind::ScanInventory,
        BatchCoverage::Incomplete,
        0,
        Some(TargetAiSystem::new("canon-check-1")?),
        vec![doc_c.clone(), doc_b.clone(), doc_a_rev.clone()],
    )?;

    let mut builder = PrivateInventoryBuilder::new(PrivateArtifactKind::ScanInventory)
        .with_coverage(BatchCoverage::Incomplete)
        .with_target_ai_system(Some(TargetAiSystem::new("canon-check-1")?));
    builder.push_document(doc_c)?;
    builder.push_document(doc_a_rev)?;
    builder.push_document(doc_b)?;
    let built = builder.build()?;

    assert_eq!(fwd, rev);
    assert_eq!(fwd, built);
    assert_eq!(fwd.to_json_bytes()?, rev.to_json_bytes()?);
    assert_eq!(fwd.to_json_bytes()?, built.to_json_bytes()?);
    assert_eq!(
        fwd.to_redacted_report().to_json_bytes()?,
        rev.to_redacted_report().to_json_bytes()?
    );
    Ok(())
}

#[test]
fn t16_1_all_20_t15_3_withhold_reasons_serialize_as_mechanical_snake_case()
-> Result<(), Box<dyn Error>> {
    let expected = [
        (WithholdReason::TruncatedInput, "truncated_input"),
        (WithholdReason::UnsupportedInput, "unsupported_input"),
        (WithholdReason::UnreadableInput, "unreadable_input"),
        (WithholdReason::InconsistentRead, "inconsistent_read"),
        (
            WithholdReason::UnavailableOriginalEvidence,
            "unavailable_original_evidence",
        ),
        (WithholdReason::InvalidSyntax, "invalid_syntax"),
        (WithholdReason::LimitExceeded, "limit_exceeded"),
        (WithholdReason::InvalidMapping, "invalid_mapping"),
        (
            WithholdReason::ScannerBudgetExhausted,
            "scanner_budget_exhausted",
        ),
        (
            WithholdReason::ForbiddenActionableField,
            "forbidden_actionable_field",
        ),
        (
            WithholdReason::MappingLimitExceeded,
            "mapping_limit_exceeded",
        ),
        (WithholdReason::TokenExhausted, "token_exhausted"),
        (WithholdReason::ByteLimitExceeded, "byte_limit_exceeded"),
        (WithholdReason::StructureChanged, "structure_changed"),
        (WithholdReason::StageLimitExceeded, "stage_limit_exceeded"),
        (WithholdReason::CopyLimitExceeded, "copy_limit_exceeded"),
        (WithholdReason::InvalidStagedOutput, "invalid_staged_output"),
        (
            WithholdReason::StagedBudgetExhausted,
            "staged_budget_exhausted",
        ),
        (
            WithholdReason::ResidualActionableFinding,
            "residual_actionable_finding",
        ),
        (WithholdReason::OperationalFailure, "operational_failure"),
    ];

    assert_eq!(WithholdReason::ALL.len(), 20);
    assert_eq!(expected.len(), WithholdReason::ALL.len());

    for (index, (variant, wire)) in expected.into_iter().enumerate() {
        assert_eq!(WithholdReason::ALL[index], variant);
        assert_eq!(variant.as_str(), wire);
        assert_eq!(variant.to_string(), wire);
        assert_eq!(WithholdReason::parse(wire), Some(variant));
        assert_eq!(
            DocumentReason::parse(wire),
            Some(DocumentReason::Withheld(variant))
        );

        let doc = ManifestDocument::withheld(
            RelativeManifestPath::new("doc.txt")?,
            ManifestFormat::Txt,
            10,
            None,
            variant,
            Vec::new(),
        )?;
        let inv = PrivateInventory::new(
            PrivateArtifactKind::ProcessedInventory,
            BatchCoverage::Incomplete,
            0,
            None,
            vec![doc],
        )?;
        assert!(
            inv.to_json_string()?
                .contains(&format!(r#""reason":"{wire}""#))
        );
    }

    assert_eq!(
        DocumentReason::parse("incomplete_scan"),
        Some(DocumentReason::IncompleteScan)
    );
    assert_eq!(WithholdReason::parse("incomplete_scan"), None);
    assert_eq!(DocumentReason::parse("unknown_reason"), None);
    Ok(())
}

#[test]
fn t16_1_portable_path_rules_windows_names_superscripts_collisions_and_string_cap()
-> Result<(), Box<dyn Error>> {
    // Valid portable paths including dotfiles, UTF-8, non-device names, and exact 32 components.
    for valid in [
        "a.txt",
        ".env",
        ".env.local",
        "dir/sub/café_ñ.csv",
        "日本語/レポート.md",
        "COM10.txt",
        "LPT10.json",
        "console.txt",
        ".con",
        "file with spaces.txt",
    ] {
        let path = RelativeManifestPath::new(valid)?;
        assert_eq!(path.as_str(), valid);
    }

    // Component count boundaries: 31, 32 pass; 33 fails as unsafe path (not string cap).
    let path_31 = vec!["d"; MAX_PATH_COMPONENTS - 1].join("/");
    let path_32 = vec!["d"; MAX_PATH_COMPONENTS].join("/");
    let path_33 = vec!["d"; MAX_PATH_COMPONENTS + 1].join("/");
    assert_eq!(RelativeManifestPath::new(&path_31)?.component_count(), 31);
    assert_eq!(RelativeManifestPath::new(&path_32)?.component_count(), 32);
    let err_33 = RelativeManifestPath::new(&path_33).err();
    assert_eq!(err_33, Some(ManifestPathError::TooManyComponents));
    assert!(err_33.is_some_and(ManifestPathError::is_unsafe_path));
    assert!(!err_33.is_some_and(ManifestPathError::is_string_cap_exceeded));

    // Unsafe paths: separators, dots, control chars, forbidden Windows chars, trailing dot/space,
    // reserved Windows device names and superscript aliases.
    let unsafe_cases = [
        ("", ManifestPathError::Empty),
        ("/leading.txt", ManifestPathError::InvalidSeparator),
        ("trailing/", ManifestPathError::InvalidSeparator),
        ("a//b.txt", ManifestPathError::InvalidSeparator),
        (".", ManifestPathError::DotSegment),
        ("..", ManifestPathError::DotSegment),
        ("a/./b.txt", ManifestPathError::DotSegment),
        ("a/../b.txt", ManifestPathError::DotSegment),
        ("a\\b.txt", ManifestPathError::UnsafeCharacter),
        ("C:/file.txt", ManifestPathError::UnsafeCharacter),
        ("bad<name.txt", ManifestPathError::UnsafeCharacter),
        ("bad>name.txt", ManifestPathError::UnsafeCharacter),
        ("bad:name.txt", ManifestPathError::UnsafeCharacter),
        ("bad\"name.txt", ManifestPathError::UnsafeCharacter),
        ("bad|name.txt", ManifestPathError::UnsafeCharacter),
        ("bad?name.txt", ManifestPathError::UnsafeCharacter),
        ("bad*name.txt", ManifestPathError::UnsafeCharacter),
        ("bad\0name.txt", ManifestPathError::UnsafeCharacter),
        ("bad\nname.txt", ManifestPathError::UnsafeCharacter),
        ("bad\tname.txt", ManifestPathError::UnsafeCharacter),
        ("bad\x7fname.txt", ManifestPathError::UnsafeCharacter),
        ("bad\u{0085}name.txt", ManifestPathError::UnsafeCharacter),
        ("trailing_space ", ManifestPathError::TrailingSpaceOrDot),
        ("trailing_dot.", ManifestPathError::TrailingSpaceOrDot),
        ("dir /file.txt", ManifestPathError::TrailingSpaceOrDot),
        ("dir./file.txt", ManifestPathError::TrailingSpaceOrDot),
        ("CON", ManifestPathError::ReservedWindowsName),
        ("con.txt", ManifestPathError::ReservedWindowsName),
        ("con .txt", ManifestPathError::ReservedWindowsName),
        ("PRN.md", ManifestPathError::ReservedWindowsName),
        ("aux.json", ManifestPathError::ReservedWindowsName),
        ("NUL.csv", ManifestPathError::ReservedWindowsName),
        ("CONIN$.txt", ManifestPathError::ReservedWindowsName),
        ("conout$.env", ManifestPathError::ReservedWindowsName),
        ("CLOCK$.txt", ManifestPathError::ReservedWindowsName),
        ("COM0.txt", ManifestPathError::ReservedWindowsName),
        ("com1.txt", ManifestPathError::ReservedWindowsName),
        ("COM9.json", ManifestPathError::ReservedWindowsName),
        ("LPT0.md", ManifestPathError::ReservedWindowsName),
        ("lpt1.env", ManifestPathError::ReservedWindowsName),
        ("LPT9.csv", ManifestPathError::ReservedWindowsName),
        ("COM\u{00B9}", ManifestPathError::ReservedWindowsName),
        ("com\u{00B9}.txt", ManifestPathError::ReservedWindowsName),
        ("COM\u{00B2}.md", ManifestPathError::ReservedWindowsName),
        ("lpt\u{00B3} .env", ManifestPathError::ReservedWindowsName),
        (
            "dir/LPT\u{00B2}/a.txt",
            ManifestPathError::ReservedWindowsName,
        ),
        ("COM\u{2070}.txt", ManifestPathError::ReservedWindowsName),
        ("LPT\u{2074}.txt", ManifestPathError::ReservedWindowsName),
    ];

    for (bad, expected_err) in unsafe_cases {
        let actual = RelativeManifestPath::new(bad).err();
        assert_eq!(actual, Some(expected_err), "case {bad:?}");
        assert!(actual.is_some_and(ManifestPathError::is_unsafe_path));
        assert!(!actual.is_some_and(ManifestPathError::is_string_cap_exceeded));
    }

    // Otherwise valid path exceeding 1024-byte decoded string cap: fails with ExceedsMaxStringBytes
    // (NOT unsafe path omission), tested at 1023, 1024, and 1025 bytes (ASCII and UTF-8).
    let valid_1023 = "a".repeat(MAX_DECODED_STRING_BYTES - 1);
    let valid_1024 = "a".repeat(MAX_DECODED_STRING_BYTES);
    let over_1025 = "a".repeat(MAX_DECODED_STRING_BYTES + 1);
    assert_eq!(RelativeManifestPath::new(&valid_1023)?.as_str().len(), 1023);
    assert_eq!(RelativeManifestPath::new(&valid_1024)?.as_str().len(), 1024);
    let err_1025 = RelativeManifestPath::new(&over_1025).err();
    assert_eq!(err_1025, Some(ManifestPathError::ExceedsMaxStringBytes));
    assert!(err_1025.is_some_and(ManifestPathError::is_string_cap_exceeded));
    assert!(!err_1025.is_some_and(ManifestPathError::is_unsafe_path));

    // Multibyte UTF-8: 512 'é' = 1024 bytes (passes); 512 'é' + 'a' = 1025 bytes (fails).
    let utf8_1024 = "é".repeat(512);
    let utf8_1025 = format!("{utf8_1024}a");
    assert_eq!(RelativeManifestPath::new(&utf8_1024)?.as_str().len(), 1024);
    assert_eq!(
        RelativeManifestPath::new(&utf8_1025).err(),
        Some(ManifestPathError::ExceedsMaxStringBytes)
    );

    // Unsafe path that is ALSO > 1024 bytes still reports unsafe path (not string cap).
    let unsafe_long = format!("con/{}", "a".repeat(1200));
    let err_unsafe_long = RelativeManifestPath::new(&unsafe_long).err();
    assert_eq!(
        err_unsafe_long,
        Some(ManifestPathError::ReservedWindowsName)
    );
    assert!(err_unsafe_long.is_some_and(ManifestPathError::is_unsafe_path));

    // from_components tests.
    let joined = RelativeManifestPath::from_components(["dir", "sub", "file.txt"])?;
    assert_eq!(joined.as_str(), "dir/sub/file.txt");
    assert_eq!(joined.component_count(), 3);
    assert_eq!(
        RelativeManifestPath::from_components(["dir", "a/b"]).err(),
        Some(ManifestPathError::UnsafeCharacter)
    );
    assert_eq!(
        RelativeManifestPath::from_components(std::iter::empty::<&str>()).err(),
        Some(ManifestPathError::Empty)
    );

    // Batch-level collisions and prefix conflicts (including intervening hyphen sibling!).
    let make_doc = |p: &str| -> Result<ManifestDocument, Box<dyn Error>> {
        Ok(ManifestDocument::scanned_complete(
            RelativeManifestPath::new(p)?,
            ManifestFormat::Txt,
            1,
            sequential_digest(0x01),
            Vec::new(),
        )?)
    };

    // Exact duplicate.
    assert_eq!(
        PrivateInventory::new(
            PrivateArtifactKind::ScanInventory,
            BatchCoverage::Complete,
            0,
            None,
            vec![make_doc("a/b.txt")?, make_doc("a/b.txt")?],
        )
        .err(),
        Some(ManifestError::DuplicateSourcePath)
    );

    // ASCII case-fold collision.
    assert_eq!(
        PrivateInventory::new(
            PrivateArtifactKind::ScanInventory,
            BatchCoverage::Complete,
            0,
            None,
            vec![make_doc("Docs/Report.txt")?, make_doc("docs/report.txt")?],
        )
        .err(),
        Some(ManifestError::SourcePathCaseCollision)
    );

    // Prefix conflict even when "a/b-c" sorts between "a/b" and "a/b/d" in flat ASCII string order!
    assert_eq!(
        PrivateInventory::new(
            PrivateArtifactKind::ScanInventory,
            BatchCoverage::Complete,
            0,
            None,
            vec![make_doc("a/b")?, make_doc("a/b-c")?, make_doc("a/b/d.txt")?,],
        )
        .err(),
        Some(ManifestError::SourcePathPrefixConflict)
    );

    // ASCII-folded prefix conflict.
    assert_eq!(
        PrivateInventory::new(
            PrivateArtifactKind::ScanInventory,
            BatchCoverage::Complete,
            0,
            None,
            vec![make_doc("Docs/Sub")?, make_doc("docs/sub/file.txt")?],
        )
        .err(),
        Some(ManifestError::SourcePathPrefixConflict)
    );

    // Non-conflicting siblings sharing string prefix without component boundary MUST pass.
    let non_conflicting = PrivateInventory::new(
        PrivateArtifactKind::ScanInventory,
        BatchCoverage::Complete,
        0,
        None,
        vec![
            make_doc("a/b.txt")?,
            make_doc("a/b.txt.md")?,
            make_doc("a/b-c.txt")?,
        ],
    )?;
    assert_eq!(non_conflicting.documents().len(), 3);
    Ok(())
}

#[test]
fn t16_1_rejects_invalid_document_state_combinations_and_non_canonical_findings()
-> Result<(), Box<dyn Error>> {
    let path = RelativeManifestPath::new("file.txt")?;
    let d1 = sequential_digest(0x01);
    let d2 = sequential_digest(0x02);
    let p_txt = ProcessedName::new(1, ManifestFormat::Txt)?;
    let p_md = ProcessedName::new(1, ManifestFormat::Md)?;

    // Non-builtin detector & mismatched severity & empty/inverted span.
    let custom_id = DetectorId::new("custom_detector")?;
    assert_eq!(
        ManifestFinding::from_raw(custom_id, 0, 5, Severity::High),
        Err(ManifestError::UnknownDetector)
    );
    assert_eq!(
        ManifestFinding::from_raw(BuiltinDetector::Dni.id(), 0, 9, Severity::Low),
        Err(ManifestError::SeverityMismatch)
    );
    assert_eq!(
        ManifestFinding::new(BuiltinDetector::Dni, 5, 5),
        Err(ManifestError::InvalidFindingSpan)
    );
    assert_eq!(
        ManifestFinding::new(BuiltinDetector::Dni, 9, 5),
        Err(ManifestError::InvalidFindingSpan)
    );

    // Valid conversion from core Finding.
    let src = "ID 12345678Z";
    let finding = Finding::new(
        BuiltinDetector::Dni.id(),
        Span::new(src, 3, 12)?,
        Severity::High,
    );
    let mf = ManifestFinding::from_finding(finding)?;
    assert_eq!(mf.start(), 3);
    assert_eq!(mf.end(), 12);

    // Finding out of bounds of size_bytes.
    assert_eq!(
        ManifestDocument::scanned_complete(path.clone(), ManifestFormat::Txt, 11, d1, vec![mf]),
        Err(ManifestError::FindingOutOfBounds)
    );

    // Unsupported format cannot be complete.
    assert_eq!(
        ManifestDocument::scanned_complete(
            path.clone(),
            ManifestFormat::Unsupported,
            10,
            d1,
            Vec::new()
        ),
        Err(ManifestError::UnsupportedFormatMustBeIncomplete)
    );

    // Complete scanned missing original digest.
    assert_eq!(
        ManifestDocument::from_parts(
            DocumentMetadata::new(path.clone(), None, ManifestFormat::Txt, 10),
            DocumentIntegrity::new(None, None),
            DocumentStatus::Complete,
            None,
            Disposition::Scanned,
            None,
            false,
            Vec::new(),
        ),
        Err(ManifestError::MissingOriginalDigest)
    );

    // Complete scanned with reason or processed fields or wrong advisory flag.
    assert_eq!(
        ManifestDocument::from_parts(
            DocumentMetadata::new(path.clone(), None, ManifestFormat::Txt, 10),
            DocumentIntegrity::new(Some(d1), None),
            DocumentStatus::Complete,
            None,
            Disposition::Scanned,
            Some(DocumentReason::IncompleteScan),
            false,
            Vec::new(),
        ),
        Err(ManifestError::InvalidReasonForState)
    );
    assert_eq!(
        ManifestDocument::from_parts(
            DocumentMetadata::new(path.clone(), Some(p_txt), ManifestFormat::Txt, 10),
            DocumentIntegrity::new(Some(d1), None),
            DocumentStatus::Complete,
            None,
            Disposition::Scanned,
            None,
            false,
            Vec::new(),
        ),
        Err(ManifestError::UnexpectedProcessedFields)
    );
    assert_eq!(
        ManifestDocument::from_parts(
            DocumentMetadata::new(path.clone(), None, ManifestFormat::Txt, 10),
            DocumentIntegrity::new(Some(d1), None),
            DocumentStatus::Complete,
            None,
            Disposition::Scanned,
            None,
            true,
            Vec::new(),
        ),
        Err(ManifestError::InvalidAdvisoryReviewFlag)
    );

    // Incomplete scanned without incomplete_scan reason.
    assert_eq!(
        ManifestDocument::from_parts(
            DocumentMetadata::new(path.clone(), None, ManifestFormat::Txt, 10),
            DocumentIntegrity::new(None, None),
            DocumentStatus::Incomplete,
            None,
            Disposition::Scanned,
            None,
            false,
            Vec::new(),
        ),
        Err(ManifestError::InvalidReasonForState)
    );

    // Published invalid cases: incomplete, mismatched suffix, missing sanitized digest,
    // original advisory with review=false, non-null reason.
    assert_eq!(
        ManifestDocument::from_parts(
            DocumentMetadata::new(path.clone(), Some(p_txt), ManifestFormat::Txt, 10),
            DocumentIntegrity::new(Some(d1), Some(d2)),
            DocumentStatus::Incomplete,
            None,
            Disposition::Published,
            None,
            false,
            Vec::new(),
        ),
        Err(ManifestError::PublishedMustBeComplete)
    );
    assert_eq!(
        ManifestDocument::published(
            path.clone(),
            p_md,
            ManifestFormat::Txt,
            10,
            d1,
            d2,
            Vec::new(),
            false
        ),
        Err(ManifestError::ProcessedNameFormatMismatch)
    );
    assert_eq!(
        ManifestDocument::from_parts(
            DocumentMetadata::new(path.clone(), Some(p_txt), ManifestFormat::Txt, 20),
            DocumentIntegrity::new(Some(d1), Some(d2)),
            DocumentStatus::Complete,
            Some(Severity::Low),
            Disposition::Published,
            None,
            false,
            vec![ManifestFinding::new(BuiltinDetector::ContextHealth, 0, 9)?],
        ),
        Err(ManifestError::InvalidAdvisoryReviewFlag)
    );

    // Withheld invalid cases: complete, review=true, incomplete_scan reason, processed fields.
    assert_eq!(
        ManifestDocument::from_parts(
            DocumentMetadata::new(path.clone(), None, ManifestFormat::Txt, 10),
            DocumentIntegrity::new(Some(d1), None),
            DocumentStatus::Incomplete,
            None,
            Disposition::Withheld,
            Some(DocumentReason::Withheld(WithholdReason::InvalidSyntax)),
            true,
            Vec::new(),
        ),
        Err(ManifestError::InvalidAdvisoryReviewFlag)
    );
    assert_eq!(
        ManifestDocument::from_parts(
            DocumentMetadata::new(path.clone(), None, ManifestFormat::Txt, 10),
            DocumentIntegrity::new(Some(d1), None),
            DocumentStatus::Incomplete,
            None,
            Disposition::Withheld,
            Some(DocumentReason::IncompleteScan),
            false,
            Vec::new(),
        ),
        Err(ManifestError::InvalidReasonForState)
    );

    // Risk level mismatch.
    assert_eq!(
        ManifestDocument::from_parts(
            DocumentMetadata::new(path.clone(), None, ManifestFormat::Txt, 20),
            DocumentIntegrity::new(Some(d1), None),
            DocumentStatus::Complete,
            Some(Severity::Low),
            Disposition::Scanned,
            None,
            false,
            vec![mf],
        ),
        Err(ManifestError::RiskLevelMismatch)
    );

    // Duplicate processed_name and artifact_kind/disposition mismatches in PrivateInventory.
    let pub_a = ManifestDocument::published(
        RelativeManifestPath::new("a.txt")?,
        p_txt,
        ManifestFormat::Txt,
        10,
        d1,
        d2,
        Vec::new(),
        false,
    )?;
    let pub_b = ManifestDocument::published(
        RelativeManifestPath::new("b.txt")?,
        p_txt,
        ManifestFormat::Txt,
        10,
        d1,
        d2,
        Vec::new(),
        false,
    )?;
    assert_eq!(
        PrivateInventory::new(
            PrivateArtifactKind::ProcessedInventory,
            BatchCoverage::Complete,
            0,
            None,
            vec![pub_a.clone(), pub_b],
        ),
        Err(ManifestError::DuplicateProcessedName)
    );
    assert_eq!(
        PrivateInventory::new(
            PrivateArtifactKind::ScanInventory,
            BatchCoverage::Complete,
            0,
            None,
            vec![pub_a],
        ),
        Err(ManifestError::DispositionArtifactKindMismatch)
    );
    Ok(())
}

#[test]
fn t16_1_redacted_counts_validation_and_field_primitives() -> Result<(), Box<dyn Error>> {
    // Zero entry rejected.
    assert_eq!(
        RedactedCounts::from_parts(
            BTreeMap::from([(ManifestFormat::Txt, 0)]),
            BTreeMap::new(),
            BTreeMap::new(),
            0,
            BTreeMap::new(),
            BTreeMap::new(),
        ),
        Err(ManifestError::ZeroCountEntry)
    );

    // Detector/severity mismatch rejected (DNI is High, not Low).
    assert_eq!(
        RedactedCounts::from_parts(
            BTreeMap::from([(ManifestFormat::Txt, 1)]),
            BTreeMap::from([(DocumentStatus::Complete, 1)]),
            BTreeMap::from([(Disposition::Scanned, 1)]),
            0,
            BTreeMap::from([(BuiltinDetector::Dni, 1)]),
            BTreeMap::from([(Severity::Low, 1)]),
        ),
        Err(ManifestError::InconsistentCounts)
    );

    // Mixing scanned with published rejected.
    assert_eq!(
        RedactedCounts::from_parts(
            BTreeMap::from([(ManifestFormat::Txt, 2)]),
            BTreeMap::from([(DocumentStatus::Complete, 2)]),
            BTreeMap::from([(Disposition::Scanned, 1), (Disposition::Published, 1)]),
            0,
            BTreeMap::new(),
            BTreeMap::new(),
        ),
        Err(ManifestError::InconsistentCounts)
    );

    // Scanned with review=1 but zero advisory findings rejected.
    assert_eq!(
        RedactedCounts::from_parts(
            BTreeMap::from([(ManifestFormat::Txt, 1)]),
            BTreeMap::from([(DocumentStatus::Complete, 1)]),
            BTreeMap::from([(Disposition::Scanned, 1)]),
            1,
            BTreeMap::from([(BuiltinDetector::Dni, 1)]),
            BTreeMap::from([(Severity::High, 1)]),
        ),
        Err(ManifestError::InconsistentCounts)
    );

    // EngineVersion validation.
    assert_eq!(EngineVersion::current().as_str(), env!("CARGO_PKG_VERSION"));
    assert_eq!(EngineVersion::new("0.1.0")?.as_str(), "0.1.0");
    assert_eq!(EngineVersion::new("0.2.0")?.as_str(), "0.2.0");
    assert_eq!(EngineVersion::new(""), Err(EngineVersionError::Empty));
    for bad in [
        "v0.1.0",
        "0.1",
        "01.0.0",
        "0.2.0-rc1",
        "0.2.0+build",
        "a.b.c",
    ] {
        assert_eq!(
            EngineVersion::new(bad),
            Err(EngineVersionError::InvalidFormat)
        );
    }

    // TargetAiSystem validation: [a-z][a-z0-9-]{0,62} (1..=63 bytes).
    assert_eq!(TargetAiSystem::new("a")?.as_str(), "a");
    let max_target = format!("a{}", "b".repeat(62));
    assert_eq!(TargetAiSystem::new(&max_target)?.as_str().len(), 63);
    let over_target = format!("a{}", "b".repeat(63));
    assert_eq!(
        TargetAiSystem::new(&over_target),
        Err(TargetAiSystemError::TooLong)
    );
    assert_eq!(TargetAiSystem::new(""), Err(TargetAiSystemError::Empty));
    assert_eq!(
        TargetAiSystem::new("1rag"),
        Err(TargetAiSystemError::InvalidStartByte)
    );
    assert_eq!(
        TargetAiSystem::new("rag_v1"),
        Err(TargetAiSystemError::InvalidByte)
    );
    assert_eq!(
        TargetAiSystem::new("Rag-v1"),
        Err(TargetAiSystemError::InvalidStartByte)
    );

    // Sha256Digest strictly lowercase 64-hex.
    let lower = "0123456789abcdef".repeat(4);
    let upper = "0123456789ABCDEF".repeat(4);
    let parsed = Sha256Digest::from_hex(&lower)?;
    assert_eq!(parsed.to_hex(), lower);
    assert_eq!(
        Sha256Digest::from_hex(&upper),
        Err(Sha256DigestError::InvalidHexDigit)
    );
    assert_eq!(
        Sha256Digest::from_hex(&lower[..63]),
        Err(Sha256DigestError::InvalidLength)
    );
    assert_eq!(
        Sha256Digest::from_hex(&format!("{lower}0")),
        Err(Sha256DigestError::InvalidLength)
    );

    // ProcessedName ordinal boundaries 00000, 00001, 99999, 100000.
    assert_eq!(
        ProcessedName::new(0, ManifestFormat::Txt),
        Err(ProcessedNameError::InvalidOrdinal)
    );
    assert_eq!(
        ProcessedName::new(1, ManifestFormat::Txt)?.to_wire_string(),
        "00001.txt"
    );
    assert_eq!(
        ProcessedName::new(99_999, ManifestFormat::Env)?.to_wire_string(),
        "99999.env"
    );
    assert_eq!(
        ProcessedName::new(100_000, ManifestFormat::Txt),
        Err(ProcessedNameError::InvalidOrdinal)
    );
    assert_eq!(
        ProcessedName::new(1, ManifestFormat::Unsupported),
        Err(ProcessedNameError::InvalidFormatSuffix)
    );
    assert_eq!(
        ProcessedName::parse("00000.txt"),
        Err(ProcessedNameError::InvalidOrdinal)
    );
    assert_eq!(
        ProcessedName::parse("00001.TXT"),
        Err(ProcessedNameError::InvalidFormatSuffix)
    );
    assert_eq!(
        ProcessedName::parse("0001.txt"),
        Err(ProcessedNameError::InvalidFormat)
    );
    Ok(())
}

#[test]
fn t16_1_no_marker_leaks_in_debug_display_errors_and_redacted_output() -> Result<(), Box<dyn Error>>
{
    let path_marker = "SYNTH_PATH_SECRET_MARKER_77";
    let target_marker = "synth-target-marker-88";
    let orig_digest = digest_hex(0xab)?;
    let san_digest = digest_hex(0xcd)?;
    let orig_hex = orig_digest.to_hex();
    let san_hex = san_digest.to_hex();

    let path = RelativeManifestPath::new(&format!("folder/{path_marker}.txt"))?;
    let target = TargetAiSystem::new(target_marker)?;
    let doc = ManifestDocument::published(
        path.clone(),
        ProcessedName::new(1, ManifestFormat::Txt)?,
        ManifestFormat::Txt,
        64,
        orig_digest,
        san_digest,
        vec![ManifestFinding::new(BuiltinDetector::Dni, 5, 14)?],
        false,
    )?;

    let mut builder = PrivateInventoryBuilder::new(PrivateArtifactKind::ProcessedInventory)
        .with_target_ai_system(Some(target.clone()));
    builder.push_document(doc.clone())?;
    let builder_debug = format!("{builder:?} {builder:#?}");
    let inventory = builder.build()?;
    let redacted = inventory.to_redacted_report();
    let artifact = ManifestArtifact::Private(inventory.clone());

    let debug_channels = [
        format!("{path:?} {path:#?}"),
        format!("{target:?} {target:#?}"),
        format!("{orig_digest:?} {orig_digest:#?}"),
        format!("{san_digest:?} {san_digest:#?}"),
        format!("{doc:?} {doc:#?}"),
        builder_debug,
        format!("{inventory:?} {inventory:#?}"),
        format!("{artifact:?} {artifact:#?}"),
        format!("{redacted:?} {redacted:#?}"),
    ];

    for channel in &debug_channels {
        assert!(!channel.contains(path_marker));
        assert!(!channel.contains(target_marker));
        assert!(!channel.contains(&orig_hex));
        assert!(!channel.contains(&san_hex));
    }

    // Redacted report JSON must never contain path, target, digests, or spans.
    let redacted_json = redacted.to_json_string()?;
    assert!(!redacted_json.contains(path_marker));
    assert!(!redacted_json.contains(target_marker));
    assert!(!redacted_json.contains(&orig_hex));
    assert!(!redacted_json.contains(&san_hex));
    assert!(!redacted_json.contains(r#""target_ai_system""#));
    assert!(!redacted_json.contains(r#""documents""#));
    let redacted_value: serde_json::Value = serde_json::from_str(&redacted_json)?;
    assert!(redacted_value.get("target_ai_system").is_none());
    assert!(redacted_value.get("documents").is_none());

    // Private inventory JSON must contain each marker only once, in its documented field.
    let private_json = inventory.to_json_string()?;
    assert_eq!(private_json.matches(path_marker).count(), 1);
    assert_eq!(private_json.matches(target_marker).count(), 1);
    let private_value: serde_json::Value = serde_json::from_str(&private_json)?;
    assert_eq!(private_value["target_ai_system"], target_marker);
    assert_eq!(
        private_value["documents"][0]["metadata"]["source_path"],
        format!("folder/{path_marker}.txt")
    );

    // Error Debug and Display must never interpolate rejected markers.
    let bad_path_marker = "SYNTH_BAD_PATH_99";
    let bad_target_marker = "SYNTH_BAD_TARGET_99";
    let bad_digest_marker = "SYNTH_BAD_DIGEST_99";
    let bad_version_marker = "SYNTH_BAD_VER_99";
    let bad_name_marker = "SYNTH_BAD_NAME_99";

    let err_channels = [
        format!(
            "{:?} {}",
            RelativeManifestPath::new(&format!("CON/{bad_path_marker}")),
            RelativeManifestPath::new(&format!("CON/{bad_path_marker}"))
                .err()
                .map_or_else(String::new, |e| e.to_string())
        ),
        format!(
            "{:?} {}",
            TargetAiSystem::new(bad_target_marker),
            TargetAiSystem::new(bad_target_marker)
                .err()
                .map_or_else(String::new, |e| e.to_string())
        ),
        format!(
            "{:?} {}",
            Sha256Digest::from_hex(bad_digest_marker),
            Sha256Digest::from_hex(bad_digest_marker)
                .err()
                .map_or_else(String::new, |e| e.to_string())
        ),
        format!(
            "{:?} {}",
            EngineVersion::new(bad_version_marker),
            EngineVersion::new(bad_version_marker)
                .err()
                .map_or_else(String::new, |e| e.to_string())
        ),
        format!(
            "{:?} {}",
            ProcessedName::parse(bad_name_marker),
            ProcessedName::parse(bad_name_marker)
                .err()
                .map_or_else(String::new, |e| e.to_string())
        ),
    ];

    for (channel, marker) in err_channels.iter().zip([
        bad_path_marker,
        bad_target_marker,
        bad_digest_marker,
        bad_version_marker,
        bad_name_marker,
    ]) {
        assert!(!channel.contains(marker));
    }
    Ok(())
}

#[test]
fn t16_1_incremental_limits_minus_exact_plus_one() -> Result<(), Box<dyn Error>> {
    // Verify default contract constants explicitly.
    let defaults = ManifestLimits::default();
    assert_eq!(defaults.max_artifact_bytes(), MAX_ARTIFACT_BYTES);
    assert_eq!(defaults.max_nesting_depth(), MAX_NESTING_DEPTH);
    assert_eq!(defaults.max_documents(), MAX_DOCUMENTS);
    assert_eq!(
        defaults.max_findings_per_document(),
        MAX_FINDINGS_PER_DOCUMENT
    );
    assert_eq!(defaults.max_total_findings(), MAX_TOTAL_FINDINGS);
    assert_eq!(
        defaults.max_decoded_string_bytes(),
        MAX_DECODED_STRING_BYTES
    );

    let d1 = sequential_digest(0x01);

    // 1. Encoded byte cap +/- 1 on a real PrivateInventory and RedactedReport.
    let doc = ManifestDocument::scanned_complete(
        RelativeManifestPath::new("limit/doc.txt")?,
        ManifestFormat::Txt,
        20,
        d1,
        vec![ManifestFinding::new(BuiltinDetector::Dni, 0, 9)?],
    )?;
    let inv = PrivateInventory::new(
        PrivateArtifactKind::ScanInventory,
        BatchCoverage::Complete,
        0,
        None,
        vec![doc],
    )?;
    let exact_bytes = inv.to_json_bytes()?.len();
    assert_eq!(
        inv.to_json_bytes_with_limits(defaults.with_max_artifact_bytes(exact_bytes - 1)),
        Err(ManifestSerializeError::ByteLimitExceeded)
    );
    assert_eq!(
        inv.to_json_bytes_with_limits(defaults.with_max_artifact_bytes(exact_bytes))?
            .len(),
        exact_bytes
    );
    assert_eq!(
        inv.to_json_bytes_with_limits(defaults.with_max_artifact_bytes(exact_bytes + 1))?
            .len(),
        exact_bytes
    );

    // 2. Container nesting depth +/- 1 (root=1; inventory with findings reaches depth 5;
    //    redacted report reaches depth 3).
    assert_eq!(
        inv.to_json_bytes_with_limits(defaults.with_max_nesting_depth(4)),
        Err(ManifestSerializeError::NestingDepthExceeded)
    );
    assert!(
        inv.to_json_bytes_with_limits(defaults.with_max_nesting_depth(5))
            .is_ok()
    );
    assert!(
        inv.to_json_bytes_with_limits(defaults.with_max_nesting_depth(6))
            .is_ok()
    );

    let redacted = inv.to_redacted_report();
    assert_eq!(
        redacted.to_json_bytes_with_limits(defaults.with_max_nesting_depth(2)),
        Err(ManifestSerializeError::NestingDepthExceeded)
    );
    assert!(
        redacted
            .to_json_bytes_with_limits(defaults.with_max_nesting_depth(3))
            .is_ok()
    );

    // 3. Max findings per document at default 10,000 (-1, exact, +1).
    let make_findings = |n: usize| -> Result<Vec<ManifestFinding>, Box<dyn Error>> {
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let start = i as u64;
            out.push(ManifestFinding::new(
                BuiltinDetector::Dni,
                start,
                start + 1,
            )?);
        }
        Ok(out)
    };

    assert_eq!(
        ManifestDocument::scanned_complete(
            RelativeManifestPath::new("f9999.txt")?,
            ManifestFormat::Txt,
            20_000,
            d1,
            make_findings(MAX_FINDINGS_PER_DOCUMENT - 1)?,
        )?
        .findings()
        .len(),
        MAX_FINDINGS_PER_DOCUMENT - 1
    );
    assert_eq!(
        ManifestDocument::scanned_complete(
            RelativeManifestPath::new("f10000.txt")?,
            ManifestFormat::Txt,
            20_000,
            d1,
            make_findings(MAX_FINDINGS_PER_DOCUMENT)?,
        )?
        .findings()
        .len(),
        MAX_FINDINGS_PER_DOCUMENT
    );
    assert_eq!(
        ManifestDocument::scanned_complete(
            RelativeManifestPath::new("f10001.txt")?,
            ManifestFormat::Txt,
            20_000,
            d1,
            make_findings(MAX_FINDINGS_PER_DOCUMENT + 1)?,
        ),
        Err(ManifestError::FindingsPerDocumentLimitExceeded)
    );

    // 4. Max documents at default 10,000 (-1, exact, +1) via incremental builder.
    let mut doc_builder = PrivateInventoryBuilder::new(PrivateArtifactKind::ScanInventory);
    for i in 0..(MAX_DOCUMENTS - 1) {
        doc_builder.push_document(ManifestDocument::scanned_complete(
            RelativeManifestPath::new(&format!("d{i:05}.txt"))?,
            ManifestFormat::Txt,
            0,
            d1,
            Vec::new(),
        )?)?;
    }
    let inv_9999 = doc_builder.clone().build()?;
    assert_eq!(inv_9999.documents().len(), MAX_DOCUMENTS - 1);

    doc_builder.push_document(ManifestDocument::scanned_complete(
        RelativeManifestPath::new("d09999.txt")?,
        ManifestFormat::Txt,
        0,
        d1,
        Vec::new(),
    )?)?;
    let inv_10000 = doc_builder.clone().build()?;
    assert_eq!(inv_10000.documents().len(), MAX_DOCUMENTS);

    assert_eq!(
        doc_builder.push_document(ManifestDocument::scanned_complete(
            RelativeManifestPath::new("d10000.txt")?,
            ManifestFormat::Txt,
            0,
            d1,
            Vec::new(),
        )?),
        Err(ManifestError::DocumentLimitExceeded)
    );

    // 5. Max total findings at default 100,000 (-1, exact, +1) across 10 documents.
    let full_10k = make_findings(MAX_FINDINGS_PER_DOCUMENT)?;
    let nine_999 = make_findings(MAX_FINDINGS_PER_DOCUMENT - 1)?;
    let mut total_builder = PrivateInventoryBuilder::new(PrivateArtifactKind::ScanInventory);
    for i in 0..9 {
        total_builder.push_document(ManifestDocument::scanned_complete(
            RelativeManifestPath::new(&format!("t{i:02}.txt"))?,
            ManifestFormat::Txt,
            20_000,
            d1,
            full_10k.clone(),
        )?)?;
    }
    // 9 * 10,000 + 9,999 = 99,999 (limit - 1) passes.
    let mut b_minus_1 = total_builder.clone();
    b_minus_1.push_document(ManifestDocument::scanned_complete(
        RelativeManifestPath::new("t09.txt")?,
        ManifestFormat::Txt,
        20_000,
        d1,
        nine_999,
    )?)?;
    assert_eq!(
        b_minus_1
            .build()?
            .to_redacted_report()
            .counts()
            .total_findings(),
        (MAX_TOTAL_FINDINGS - 1) as u64
    );

    // 10 * 10,000 = 100,000 (exact limit) passes.
    total_builder.push_document(ManifestDocument::scanned_complete(
        RelativeManifestPath::new("t09.txt")?,
        ManifestFormat::Txt,
        20_000,
        d1,
        full_10k,
    )?)?;
    assert_eq!(
        total_builder
            .clone()
            .build()?
            .to_redacted_report()
            .counts()
            .total_findings(),
        MAX_TOTAL_FINDINGS as u64
    );

    // 100,001 (limit + 1) fails incrementally on push_document.
    assert_eq!(
        total_builder.push_document(ManifestDocument::scanned_complete(
            RelativeManifestPath::new("t10.txt")?,
            ManifestFormat::Txt,
            20_000,
            d1,
            vec![ManifestFinding::new(BuiltinDetector::Dni, 0, 1)?],
        )?),
        Err(ManifestError::TotalFindingsLimitExceeded)
    );

    // 6. Serialization enforces tighter string cap on keys/values as well.
    // Longest key in PrivateInventory is "advisory_review_required" (24 bytes).
    assert_eq!(
        inv.to_json_bytes_with_limits(defaults.with_max_decoded_string_bytes(23)),
        Err(ManifestSerializeError::StringLimitExceeded)
    );
    Ok(())
}

#[test]
fn t16_1_redacted_report_rejects_counts_inconsistent_with_tightened_limits()
-> Result<(), Box<dyn Error>> {
    let counts = RedactedCounts::from_parts(
        BTreeMap::from([(ManifestFormat::Txt, 1)]),
        BTreeMap::from([(DocumentStatus::Complete, 1)]),
        BTreeMap::from([(Disposition::Scanned, 1)]),
        0,
        BTreeMap::from([(BuiltinDetector::Dni, 2)]),
        BTreeMap::from([(Severity::High, 2)]),
    )?;

    let tight_per_document = ManifestLimits::default().with_max_findings_per_document(1);
    assert_eq!(
        RedactedCounts::from_parts_with_limits(
            BTreeMap::from([(ManifestFormat::Txt, 1)]),
            BTreeMap::from([(DocumentStatus::Complete, 1)]),
            BTreeMap::from([(Disposition::Scanned, 1)]),
            0,
            BTreeMap::from([(BuiltinDetector::Dni, 2)]),
            BTreeMap::from([(Severity::High, 2)]),
            tight_per_document,
        ),
        Err(ManifestError::InconsistentCounts)
    );
    assert_eq!(
        RedactedReport::new_with_version_and_limits(
            EngineVersion::current(),
            BatchCoverage::Complete,
            0,
            counts.clone(),
            tight_per_document,
        ),
        Err(ManifestError::InconsistentCounts)
    );

    let tight_documents = ManifestLimits::default().with_max_documents(0);
    assert_eq!(
        RedactedReport::new_with_version_and_limits(
            EngineVersion::current(),
            BatchCoverage::Complete,
            0,
            counts.clone(),
            tight_documents,
        ),
        Err(ManifestError::DocumentLimitExceeded)
    );

    let tight_total = ManifestLimits::default().with_max_total_findings(1);
    assert_eq!(
        RedactedReport::new_with_version_and_limits(
            EngineVersion::current(),
            BatchCoverage::Complete,
            0,
            counts.clone(),
            tight_total,
        ),
        Err(ManifestError::TotalFindingsLimitExceeded)
    );

    let report = RedactedReport::new_with_version_and_limits(
        EngineVersion::current(),
        BatchCoverage::Complete,
        0,
        counts,
        ManifestLimits::default().with_max_findings_per_document(2),
    )?;
    assert_eq!(
        report.to_json_bytes_with_limits(tight_per_document),
        Err(ManifestSerializeError::InconsistentCounts)
    );
    assert_eq!(
        report.to_json_string_with_limits(tight_per_document),
        Err(ManifestSerializeError::InconsistentCounts)
    );
    assert_eq!(
        report.to_json_bytes_with_limits(tight_documents),
        Err(ManifestSerializeError::DocumentLimitExceeded)
    );
    assert_eq!(
        report.to_json_bytes_with_limits(tight_total),
        Err(ManifestSerializeError::TotalFindingsLimitExceeded)
    );
    assert!(!report.to_json_bytes()?.is_empty());
    Ok(())
}
