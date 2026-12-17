#[allow(dead_code)]
mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs;
use std::path::Path;

use common::{
    ExpectedCorpus, ExpectedFixture, load_corpus, read_workspace_fixture, workspace_root,
};
use veilrag_core::Span;

const EXPECTED_RESULTS_DIR: &str = "tests/corpus/expected-results";
const DEVELOPMENT_MANIFEST: &str = "development-v1.json";
const EVALUATION_MANIFEST: &str = "evaluation-v1.json";
const DEVELOPMENT_VERSION: &str = "development-v1";
const EVALUATION_VERSION: &str = "evaluation-v1";
const LEGACY_VERSION: &str = "0.1.0-dev";

const EXPECTED_MANIFESTS: &[&str] = &[
    "common.json",
    "development-v1.json",
    "dni.json",
    "evaluation-v1.json",
    "nif.json",
    "t08-acceptance.json",
    "t08-identifiers.json",
];

const ALL_DETECTORS: &[&str] = &[
    "cif",
    "dni",
    "email",
    "es_phone",
    "iban",
    "nie",
    "nif",
    "nuss",
    "payment_card",
];

const ALLOWED_FORMATS: &[&str] = &["txt", "md", "csv", "json", "env"];

/// FNV-1a digest of the frozen `evaluation-v1.json` fixture IDs and label list.
/// Update only when replacing the evaluation set with a new independent version.
const EVALUATION_LABEL_DIGEST: u64 = 0xE9FC_A6AA_FC5C_8309;

struct DetectorCoverage {
    detector: &'static str,
    development_matching: &'static [&'static str],
    development_pure_negatives: &'static [&'static str],
    evaluation_matching: &'static [&'static str],
    evaluation_pure_negatives: &'static [&'static str],
}

const DETECTOR_COVERAGE: &[DetectorCoverage] = &[
    DetectorCoverage {
        detector: "cif",
        development_matching: &["cif_numeric_controls_valid"],
        development_pure_negatives: &["cif_wrong_checksum"],
        evaluation_matching: &["eval_v1_cif_matching_registry_ledger"],
        evaluation_pure_negatives: &["eval_v1_cif_negative_registry_garble"],
    },
    DetectorCoverage {
        detector: "dni",
        development_matching: &["dni_compact_valid"],
        development_pure_negatives: &["dni_wrong_letter"],
        evaluation_matching: &["eval_v1_dni_matching_badge_table"],
        evaluation_pure_negatives: &["eval_v1_dni_negative_scanner_garble"],
    },
    DetectorCoverage {
        detector: "email",
        development_matching: &["email_cases"],
        development_pure_negatives: &["email_negative_cases"],
        evaluation_matching: &["eval_v1_email_matching_contact_footer"],
        evaluation_pure_negatives: &["eval_v1_email_negative_contact_garble"],
    },
    DetectorCoverage {
        detector: "es_phone",
        development_matching: &["phone_cases"],
        development_pure_negatives: &["phone_negative_cases"],
        evaluation_matching: &["eval_v1_es_phone_matching_desk_directory"],
        evaluation_pure_negatives: &["eval_v1_es_phone_negative_desk_garble"],
    },
    DetectorCoverage {
        detector: "iban",
        development_matching: &["iban_cases"],
        development_pure_negatives: &["iban_negative_cases"],
        evaluation_matching: &["eval_v1_iban_matching_invoice_footer"],
        evaluation_pure_negatives: &["eval_v1_iban_negative_invoice_garble"],
    },
    DetectorCoverage {
        detector: "nie",
        development_matching: &["nie_compact_valid"],
        development_pure_negatives: &["identifier_negatives"],
        evaluation_matching: &["eval_v1_nie_matching_residency_label"],
        evaluation_pure_negatives: &["eval_v1_nie_negative_residency_garble"],
    },
    DetectorCoverage {
        detector: "nif",
        development_matching: &["nif_klm_compact_valid"],
        development_pure_negatives: &["nif_wrong_checksum"],
        evaluation_matching: &["eval_v1_nif_matching_payroll_header"],
        evaluation_pure_negatives: &["eval_v1_nif_negative_payroll_garble"],
    },
    DetectorCoverage {
        detector: "nuss",
        development_matching: &["nuss_valid_controls"],
        development_pure_negatives: &["nuss_mutations"],
        evaluation_matching: &["eval_v1_nuss_matching_affiliation_strip"],
        evaluation_pure_negatives: &["eval_v1_nuss_negative_affiliation_garble"],
    },
    DetectorCoverage {
        detector: "payment_card",
        development_matching: &["card_cases"],
        development_pure_negatives: &["card_negative_cases"],
        evaluation_matching: &["eval_v1_payment_card_matching_expense_stub"],
        evaluation_pure_negatives: &["eval_v1_payment_card_negative_expense_garble"],
    },
];

struct AuditedFixture {
    manifest: String,
    content: String,
    fixture: ExpectedFixture,
}

struct Audit {
    manifests: BTreeMap<String, ExpectedCorpus>,
    fixtures: BTreeMap<String, AuditedFixture>,
    paths: BTreeSet<String>,
}

fn expected_version_for_manifest(manifest_name: &str) -> Option<&'static str> {
    match manifest_name {
        EVALUATION_MANIFEST => Some(EVALUATION_VERSION),
        DEVELOPMENT_MANIFEST => Some(DEVELOPMENT_VERSION),
        "common.json"
        | "dni.json"
        | "nif.json"
        | "t08-acceptance.json"
        | "t08-identifiers.json" => Some(LEGACY_VERSION),
        _ => None,
    }
}

fn is_safe_fixture_id(id: &str) -> bool {
    let mut bytes = id.bytes();
    matches!(bytes.next(), Some(byte) if byte.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn is_valid_fixture_path(path: &str) -> bool {
    if path.is_empty()
        || path.contains('\\')
        || !path.starts_with("tests/corpus/")
        || path.starts_with("tests/corpus/expected-results/")
    {
        return false;
    }
    !path
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
}

fn discover_manifest_names(root: &Path) -> Result<Vec<String>, Box<dyn Error>> {
    let directory = root.join(EXPECTED_RESULTS_DIR);
    let mut names = Vec::new();
    for entry in
        fs::read_dir(&directory).map_err(|_| "failed to read expected-results directory")?
    {
        let entry = entry.map_err(|_| "failed to read expected-results directory entry")?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "corpus manifest filename is not valid UTF-8")?;
        if !entry.file_type()?.is_file() || !name.ends_with(".json") {
            return Err(
                format!("unexpected non-manifest entry in expected-results: {name}").into(),
            );
        }
        names.push(name);
    }
    names.sort();
    Ok(names)
}

fn collect_corpus_fixture_paths(
    directory: &Path,
    relative_prefix: &str,
    paths: &mut BTreeSet<String>,
) -> Result<(), Box<dyn Error>> {
    let mut entries = Vec::new();
    for entry in
        fs::read_dir(directory).map_err(|_| "failed to read tests/corpus fixture directory")?
    {
        entries.push(entry.map_err(|_| "failed to read tests/corpus fixture entry")?);
    }
    entries.sort_by_key(|entry| entry.file_name());

    for entry in entries {
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "corpus fixture name is not valid UTF-8")?;
        if relative_prefix == "tests/corpus" && name == "expected-results" {
            continue;
        }
        let relative_path = format!("{relative_prefix}/{name}");
        let file_type = entry
            .file_type()
            .map_err(|_| "failed to inspect corpus fixture entry type")?;
        if file_type.is_dir() {
            collect_corpus_fixture_paths(&entry.path(), &relative_path, paths)?;
        } else if file_type.is_file() {
            paths.insert(relative_path);
        } else {
            return Err("unsupported non-regular entry found under tests/corpus".into());
        }
    }
    Ok(())
}

fn audit_corpus() -> Result<Audit, Box<dyn Error>> {
    let root = workspace_root()?;
    let manifest_names = discover_manifest_names(&root)?;
    if manifest_names.len() != EXPECTED_MANIFESTS.len()
        || !manifest_names
            .iter()
            .zip(EXPECTED_MANIFESTS.iter())
            .all(|(actual, expected)| actual == expected)
    {
        return Err("corpus manifest inventory does not match the expected manifest set".into());
    }

    let mut manifests = BTreeMap::new();
    let mut fixtures = BTreeMap::new();
    let mut unique_ids = BTreeSet::new();
    let mut unique_paths = BTreeSet::new();

    for manifest_name in manifest_names {
        let manifest_path = format!("{EXPECTED_RESULTS_DIR}/{manifest_name}");
        let manifest_text = read_workspace_fixture(&manifest_path)?;
        if manifest_text.as_bytes().contains(&b'\r') {
            return Err(format!("manifest is not LF-only: {manifest_name}").into());
        }
        let expected_version = expected_version_for_manifest(&manifest_name)
            .ok_or("missing expected corpus version for manifest")?;
        let corpus = load_corpus(&manifest_path)?;
        if corpus.corpus_version != expected_version {
            return Err(format!(
                "unexpected corpus_version manifest={manifest_name} version={}",
                corpus.corpus_version
            )
            .into());
        }

        for fixture in &corpus.fixtures {
            if !is_safe_fixture_id(&fixture.id) {
                return Err(format!("invalid fixture id manifest={manifest_name}").into());
            }
            if !unique_ids.insert(fixture.id.clone()) {
                return Err(format!("duplicate fixture id fixture={}", fixture.id).into());
            }
            if !is_valid_fixture_path(&fixture.path) {
                return Err(format!(
                    "invalid fixture path fixture={} manifest={manifest_name}",
                    fixture.id
                )
                .into());
            }
            if !unique_paths.insert(fixture.path.clone()) {
                return Err(format!("duplicate fixture path fixture={}", fixture.id).into());
            }
            if fixture.id.is_empty()
                || fixture.path.is_empty()
                || fixture.provenance.is_empty()
                || !fixture.provenance.starts_with("synthetic:")
            {
                return Err(format!("invalid fixture metadata fixture={}", fixture.id).into());
            }
            if !ALLOWED_FORMATS.contains(&fixture.format.as_str()) {
                return Err(format!(
                    "unexpected fixture format fixture={} format={}",
                    fixture.id, fixture.format
                )
                .into());
            }
            if !matches!(
                fixture.expected_completeness.as_str(),
                "complete" | "incomplete"
            ) {
                return Err(format!(
                    "unexpected completeness label fixture={} label={}",
                    fixture.id, fixture.expected_completeness
                )
                .into());
            }

            if manifest_name == EVALUATION_MANIFEST {
                if !fixture.id.starts_with("eval_v1_")
                    || !fixture.path.starts_with("tests/corpus/evaluation-v1/")
                    || !fixture
                        .provenance
                        .starts_with("synthetic:t09.1-evaluation-v1-")
                    || fixture.format != "txt"
                    || fixture.expected_completeness != "complete"
                {
                    return Err(format!(
                        "evaluation fixture violates frozen metadata fixture={}",
                        fixture.id
                    )
                    .into());
                }
            } else if manifest_name == DEVELOPMENT_MANIFEST
                && (fixture.path.starts_with("tests/corpus/evaluation-v1/")
                    || !fixture
                        .provenance
                        .starts_with("synthetic:t09.1-development-v1-")
                    || fixture.format != "txt"
                    || fixture.expected_completeness != "complete")
            {
                return Err(format!(
                    "development-v1 fixture violates metadata contract fixture={}",
                    fixture.id
                )
                .into());
            }

            let content = read_workspace_fixture(&fixture.path)?;
            if content.is_empty() {
                return Err(format!("fixture content is empty fixture={}", fixture.id).into());
            }
            if content.as_bytes().contains(&b'\r') {
                return Err(format!("fixture is not LF-only fixture={}", fixture.id).into());
            }

            let mut previous_label: Option<(usize, usize, String)> = None;
            for finding in &fixture.findings {
                if !ALL_DETECTORS.contains(&finding.detector.as_str()) {
                    return Err(format!(
                        "unknown detector label fixture={} detector={}",
                        fixture.id, finding.detector
                    )
                    .into());
                }
                let span = match Span::new(&content, finding.start, finding.end) {
                    Ok(span) => span,
                    Err(_) => {
                        return Err(format!(
                            "invalid UTF-8 byte span fixture={} detector={} start={} end={}",
                            fixture.id, finding.detector, finding.start, finding.end
                        )
                        .into());
                    }
                };
                if span.slice(&content).is_none() {
                    return Err(format!(
                        "label span does not slice original fixture bytes fixture={} detector={}",
                        fixture.id, finding.detector
                    )
                    .into());
                }
                let current_label = (finding.start, finding.end, finding.detector.clone());
                if let Some(previous) = &previous_label
                    && !(previous < &current_label)
                {
                    return Err(format!(
                        "fixture labels are not canonical, unique and ordered fixture={}",
                        fixture.id
                    )
                    .into());
                }
                previous_label = Some(current_label);
            }

            let audited = AuditedFixture {
                manifest: manifest_name.clone(),
                content,
                fixture: fixture.clone(),
            };
            if fixtures.insert(fixture.id.clone(), audited).is_some() {
                return Err(format!("duplicate fixture id fixture={}", fixture.id).into());
            }
        }

        manifests.insert(manifest_name, corpus);
    }

    let mut actual_paths = BTreeSet::new();
    collect_corpus_fixture_paths(
        &root.join("tests/corpus"),
        "tests/corpus",
        &mut actual_paths,
    )?;
    let orphan_count = actual_paths
        .iter()
        .filter(|path| !unique_paths.contains(*path))
        .count();
    let missing_count = unique_paths
        .iter()
        .filter(|path| !actual_paths.contains(*path))
        .count();
    if orphan_count != 0 || missing_count != 0 {
        return Err(format!(
            "fixture inventory mismatch orphans={orphan_count} missing={missing_count}"
        )
        .into());
    }

    Ok(Audit {
        manifests,
        fixtures,
        paths: unique_paths,
    })
}

fn fixture_by_id<'a>(
    audit: &'a Audit,
    fixture_id: &str,
) -> Result<&'a AuditedFixture, Box<dyn Error>> {
    audit
        .fixtures
        .get(fixture_id)
        .ok_or_else(|| format!("coverage references missing fixture={fixture_id}").into())
}

fn parse_family_and_seed(provenance: &str) -> Option<(&str, &str)> {
    let (before_seed, seed) = provenance.rsplit_once("-seed=")?;
    let (_, family) = before_seed.rsplit_once("-family=")?;
    if family.is_empty()
        || !family.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
    {
        return None;
    }
    let hex_seed = seed.strip_prefix("0x")?;
    if hex_seed.is_empty() || !hex_seed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some((family, seed))
}

fn evaluation_label_digest(corpus: &ExpectedCorpus) -> u64 {
    let mut hash = 14_695_981_039_346_656_037u64;
    for fixture in &corpus.fixtures {
        hash = fnv1a_update(hash, fixture.id.as_bytes());
        hash = fnv1a_update(hash, b"|");
        for finding in &fixture.findings {
            hash = fnv1a_update(hash, finding.detector.as_bytes());
            hash = fnv1a_update(hash, b":");
            hash = fnv1a_update(hash, finding.start.to_string().as_bytes());
            hash = fnv1a_update(hash, b"-");
            hash = fnv1a_update(hash, finding.end.to_string().as_bytes());
            hash = fnv1a_update(hash, b";");
        }
        hash = fnv1a_update(hash, b"\n");
    }
    hash
}

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(1_099_511_628_211);
    }
    hash
}

#[test]
fn t09_1_corpus_inventory_manifests_metadata_labels_and_orphans_are_valid()
-> Result<(), Box<dyn Error>> {
    let audit = audit_corpus()?;
    assert_eq!(audit.manifests.len(), EXPECTED_MANIFESTS.len());
    assert!(!audit.fixtures.is_empty());
    assert!(!audit.paths.is_empty());
    assert_eq!(
        audit.manifests[EVALUATION_MANIFEST].corpus_version,
        EVALUATION_VERSION
    );
    assert_eq!(
        audit.manifests[DEVELOPMENT_MANIFEST].corpus_version,
        DEVELOPMENT_VERSION
    );
    Ok(())
}

#[test]
fn t09_1_every_detector_has_preferred_matching_and_pure_negative_coverage()
-> Result<(), Box<dyn Error>> {
    let audit = audit_corpus()?;

    assert_eq!(DETECTOR_COVERAGE.len(), ALL_DETECTORS.len());
    let coverage_detectors: BTreeSet<&str> = DETECTOR_COVERAGE
        .iter()
        .map(|coverage| coverage.detector)
        .collect();
    assert_eq!(coverage_detectors.len(), DETECTOR_COVERAGE.len());
    let expected_detectors: BTreeSet<&str> = ALL_DETECTORS.iter().copied().collect();
    assert_eq!(coverage_detectors, expected_detectors);

    let mut expected_evaluation_ids = BTreeSet::new();
    let mut expected_development_v1_ids = BTreeSet::new();

    for coverage in DETECTOR_COVERAGE {
        assert!(!coverage.development_matching.is_empty());
        assert!(!coverage.development_pure_negatives.is_empty());
        assert!(!coverage.evaluation_matching.is_empty());
        assert!(!coverage.evaluation_pure_negatives.is_empty());

        for fixture_id in coverage.development_matching {
            let audited = fixture_by_id(&audit, fixture_id)?;
            assert_ne!(audited.manifest, EVALUATION_MANIFEST);
            assert!(
                audited
                    .fixture
                    .findings
                    .iter()
                    .any(|finding| finding.detector == coverage.detector),
                "development matching coverage missing detector={} fixture={fixture_id}",
                coverage.detector
            );
        }
        for fixture_id in coverage.development_pure_negatives {
            let audited = fixture_by_id(&audit, fixture_id)?;
            assert_ne!(audited.manifest, EVALUATION_MANIFEST);
            assert!(
                audited.fixture.findings.is_empty(),
                "development pure negative has labels detector={} fixture={fixture_id}",
                coverage.detector
            );
            if audited.manifest == DEVELOPMENT_MANIFEST {
                assert!(
                    expected_development_v1_ids.insert(fixture_id.to_string()),
                    "duplicate development-v1 coverage fixture={fixture_id}"
                );
            }
        }
        for fixture_id in coverage.evaluation_matching {
            let audited = fixture_by_id(&audit, fixture_id)?;
            assert_eq!(audited.manifest, EVALUATION_MANIFEST);
            assert!(
                audited
                    .fixture
                    .findings
                    .iter()
                    .any(|finding| finding.detector == coverage.detector),
                "evaluation matching coverage missing detector={} fixture={fixture_id}",
                coverage.detector
            );
            assert!(
                expected_evaluation_ids.insert(fixture_id.to_string()),
                "duplicate evaluation coverage fixture={fixture_id}"
            );
        }
        for fixture_id in coverage.evaluation_pure_negatives {
            let audited = fixture_by_id(&audit, fixture_id)?;
            assert_eq!(audited.manifest, EVALUATION_MANIFEST);
            assert!(
                audited.fixture.findings.is_empty(),
                "evaluation pure negative has labels detector={} fixture={fixture_id}",
                coverage.detector
            );
            assert!(
                expected_evaluation_ids.insert(fixture_id.to_string()),
                "duplicate evaluation coverage fixture={fixture_id}"
            );
        }
    }

    let actual_evaluation_ids: BTreeSet<String> = audit.manifests[EVALUATION_MANIFEST]
        .fixtures
        .iter()
        .map(|fixture| fixture.id.clone())
        .collect();
    assert_eq!(
        actual_evaluation_ids, expected_evaluation_ids,
        "evaluation manifest fixtures must match explicit coverage matrix"
    );

    let actual_development_v1_ids: BTreeSet<String> = audit.manifests[DEVELOPMENT_MANIFEST]
        .fixtures
        .iter()
        .map(|fixture| fixture.id.clone())
        .collect();
    assert_eq!(
        actual_development_v1_ids, expected_development_v1_ids,
        "development-v1 fixtures must match explicit pure-negative coverage matrix"
    );

    Ok(())
}

#[test]
fn t09_1_evaluation_labels_are_frozen_and_independent() -> Result<(), Box<dyn Error>> {
    let audit = audit_corpus()?;
    let evaluation = &audit.manifests[EVALUATION_MANIFEST];
    let digest = evaluation_label_digest(evaluation);
    assert_eq!(
        digest, EVALUATION_LABEL_DIGEST,
        "evaluation-v1 labels changed after freeze; replace with a new independent evaluation set"
    );

    let mut families = BTreeSet::new();
    let mut seeds = BTreeSet::new();
    let mut development_contents = BTreeSet::new();
    let mut development_fixtures = Vec::new();

    for audited in audit.fixtures.values() {
        let is_structured_manifest =
            audited.manifest == EVALUATION_MANIFEST || audited.manifest == DEVELOPMENT_MANIFEST;
        match parse_family_and_seed(&audited.fixture.provenance) {
            Some((family, seed)) => {
                assert!(
                    families.insert(family.to_string()),
                    "duplicate template family fixture={}",
                    audited.fixture.id
                );
                assert!(
                    seeds.insert(seed.to_string()),
                    "duplicate generator seed fixture={}",
                    audited.fixture.id
                );
            }
            None if is_structured_manifest => {
                return Err(format!(
                    "fixture is missing template family or seed metadata fixture={}",
                    audited.fixture.id
                )
                .into());
            }
            None => {}
        }
        if audited.manifest == EVALUATION_MANIFEST {
            assert!(
                audited
                    .fixture
                    .provenance
                    .starts_with("synthetic:t09.1-evaluation-v1-family=")
            );
        } else {
            if audited.manifest == DEVELOPMENT_MANIFEST {
                assert!(
                    audited
                        .fixture
                        .provenance
                        .starts_with("synthetic:t09.1-development-v1-family=")
                );
            }
            if !development_contents.insert(audited.content.clone()) {
                return Err("duplicate development fixture content detected".into());
            }
            development_fixtures.push(audited);
        }
    }

    for fixture in &evaluation.fixtures {
        let audited = fixture_by_id(&audit, &fixture.id)?;
        if development_contents.contains(&audited.content) {
            return Err(format!(
                "evaluation fixture duplicates development content fixture={}",
                fixture.id
            )
            .into());
        }
        for finding in &fixture.findings {
            let span = Span::new(&audited.content, finding.start, finding.end).map_err(|_| {
                format!(
                    "invalid evaluation label span fixture={} detector={}",
                    fixture.id, finding.detector
                )
            })?;
            let slice = span.slice(&audited.content).ok_or_else(|| {
                format!(
                    "unrenderable evaluation label slice fixture={} detector={}",
                    fixture.id, finding.detector
                )
            })?;
            if development_fixtures
                .iter()
                .any(|development| development.content.contains(slice))
            {
                return Err(format!(
                    "evaluation labeled slice appears in development fixture fixture={} detector={}",
                    fixture.id, finding.detector
                )
                .into());
            }
        }
    }

    Ok(())
}
