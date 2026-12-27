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
const EVALUATION_V1_MANIFEST: &str = "evaluation-v1.json";
const EVALUATION_V2_MANIFEST: &str = "evaluation-v2.json";
const EVALUATION_V3_MANIFEST: &str = "evaluation-v3.json";
const DEVELOPMENT_VERSION: &str = "development-v1";
const EVALUATION_V1_VERSION: &str = "evaluation-v1";
const EVALUATION_V2_VERSION: &str = "evaluation-v2";
const EVALUATION_V3_VERSION: &str = "evaluation-v3";
const LEGACY_VERSION: &str = "0.1.0-dev";

const EXPECTED_MANIFESTS: &[&str] = &[
    "common.json",
    "detector-enhancements.json",
    "development-v1.json",
    "dni.json",
    "evaluation-v1.json",
    "evaluation-v2.json",
    "evaluation-v3.json",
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
/// Keep unchanged: `evaluation-v1` remains archived and historical.
const EVALUATION_V1_LABEL_DIGEST: u64 = 0xE9FC_A6AA_FC5C_8309;

/// FNV-1a digest of the frozen `evaluation-v2.json` fixture IDs and label list.
/// Update only when replacing the evaluation set with a new independent version.
const EVALUATION_V2_LABEL_DIGEST: u64 = 0xC1BC_8C29_FF22_7001;

/// FNV-1a digest of `evaluation-v1` fixture bytes in manifest order, with each
/// fixture prefixed by its byte length as an eight-byte big-endian integer.
/// This pins the archived v1 fixtures independently of the label-only digest.
const EVALUATION_V1_FIXTURE_BYTES_DIGEST: u64 = 0x3482_8B7A_730E_D445;

/// FNV-1a digest of `evaluation-v2` fixture bytes in manifest order, with each
/// fixture prefixed by its byte length as an eight-byte big-endian integer.
/// This pins the frozen v2 fixtures independently of the label-only digest.
const EVALUATION_V2_FIXTURE_BYTES_DIGEST: u64 = 0x1D3D_A639_DE28_30C5;

/// FNV-1a digest of the frozen `evaluation-v3.json` fixture IDs and label list.
const EVALUATION_V3_LABEL_DIGEST: u64 = 0x8C08_A802_64E9_DEC3;

/// FNV-1a digest of `evaluation-v3` fixture bytes in manifest order, with each
/// fixture prefixed by its byte length as an eight-byte big-endian integer.
const EVALUATION_V3_FIXTURE_BYTES_DIGEST: u64 = 0xAF49_5E62_D899_3798;

/// The only fixtures allowed to reuse archived `evaluation-v1` content, family
/// and seed metadata. Each pair maps a v1 ID to its explicit v2 carryover ID.
const EVALUATION_V2_CARRYOVERS: &[(&str, &str)] = &[
    (
        "eval_v1_dni_matching_badge_table",
        "eval_v2_dni_matching_badge_table",
    ),
    (
        "eval_v1_dni_negative_scanner_garble",
        "eval_v2_dni_negative_scanner_garble",
    ),
    (
        "eval_v1_nie_matching_residency_label",
        "eval_v2_nie_matching_residency_label",
    ),
    (
        "eval_v1_nie_negative_residency_garble",
        "eval_v2_nie_negative_residency_garble",
    ),
    (
        "eval_v1_cif_matching_registry_ledger",
        "eval_v2_cif_matching_registry_ledger",
    ),
    (
        "eval_v1_cif_negative_registry_garble",
        "eval_v2_cif_negative_registry_garble",
    ),
    (
        "eval_v1_nif_matching_payroll_header",
        "eval_v2_nif_matching_payroll_header",
    ),
    (
        "eval_v1_nif_negative_payroll_garble",
        "eval_v2_nif_negative_payroll_garble",
    ),
    (
        "eval_v1_nuss_matching_affiliation_strip",
        "eval_v2_nuss_matching_affiliation_strip",
    ),
    (
        "eval_v1_nuss_negative_affiliation_garble",
        "eval_v2_nuss_negative_affiliation_garble",
    ),
    (
        "eval_v1_email_matching_contact_footer",
        "eval_v2_email_matching_contact_footer",
    ),
    (
        "eval_v1_email_negative_contact_garble",
        "eval_v2_email_negative_contact_garble",
    ),
    (
        "eval_v1_iban_matching_invoice_footer",
        "eval_v2_iban_matching_invoice_footer",
    ),
    (
        "eval_v1_iban_negative_invoice_garble",
        "eval_v2_iban_negative_invoice_garble",
    ),
    (
        "eval_v1_es_phone_matching_desk_directory",
        "eval_v2_es_phone_matching_desk_directory",
    ),
    (
        "eval_v1_payment_card_matching_expense_stub",
        "eval_v2_payment_card_matching_expense_stub",
    ),
];

/// The two fresh v2 replacements for the historical phone/card collisions.
const EVALUATION_V2_REPLACEMENTS: &[&str] = &[
    "eval_v2_es_phone_negative_voicemail_fragments",
    "eval_v2_payment_card_negative_travel_fragments",
];

struct DetectorCoverage {
    detector: &'static str,
    development_matching: &'static [&'static str],
    development_pure_negatives: &'static [&'static str],
    evaluation_matching: &'static [&'static str],
    evaluation_pure_negatives: &'static [&'static str],
    evaluation_v2_matching: &'static [&'static str],
    evaluation_v2_pure_negatives: &'static [&'static str],
}

const DETECTOR_COVERAGE: &[DetectorCoverage] = &[
    DetectorCoverage {
        detector: "cif",
        development_matching: &["cif_numeric_controls_valid"],
        development_pure_negatives: &["cif_wrong_checksum"],
        evaluation_matching: &["eval_v1_cif_matching_registry_ledger"],
        evaluation_pure_negatives: &["eval_v1_cif_negative_registry_garble"],
        evaluation_v2_matching: &["eval_v2_cif_matching_registry_ledger"],
        evaluation_v2_pure_negatives: &["eval_v2_cif_negative_registry_garble"],
    },
    DetectorCoverage {
        detector: "dni",
        development_matching: &["dni_compact_valid"],
        development_pure_negatives: &["dni_wrong_letter"],
        evaluation_matching: &["eval_v1_dni_matching_badge_table"],
        evaluation_pure_negatives: &["eval_v1_dni_negative_scanner_garble"],
        evaluation_v2_matching: &["eval_v2_dni_matching_badge_table"],
        evaluation_v2_pure_negatives: &["eval_v2_dni_negative_scanner_garble"],
    },
    DetectorCoverage {
        detector: "email",
        development_matching: &["email_cases"],
        development_pure_negatives: &["email_negative_cases"],
        evaluation_matching: &["eval_v1_email_matching_contact_footer"],
        evaluation_pure_negatives: &["eval_v1_email_negative_contact_garble"],
        evaluation_v2_matching: &["eval_v2_email_matching_contact_footer"],
        evaluation_v2_pure_negatives: &["eval_v2_email_negative_contact_garble"],
    },
    DetectorCoverage {
        detector: "es_phone",
        development_matching: &["phone_cases"],
        development_pure_negatives: &["phone_negative_cases"],
        evaluation_matching: &["eval_v1_es_phone_matching_desk_directory"],
        evaluation_pure_negatives: &["eval_v1_es_phone_negative_desk_garble"],
        evaluation_v2_matching: &["eval_v2_es_phone_matching_desk_directory"],
        evaluation_v2_pure_negatives: &["eval_v2_es_phone_negative_voicemail_fragments"],
    },
    DetectorCoverage {
        detector: "iban",
        development_matching: &["iban_cases"],
        development_pure_negatives: &["iban_negative_cases"],
        evaluation_matching: &["eval_v1_iban_matching_invoice_footer"],
        evaluation_pure_negatives: &["eval_v1_iban_negative_invoice_garble"],
        evaluation_v2_matching: &["eval_v2_iban_matching_invoice_footer"],
        evaluation_v2_pure_negatives: &["eval_v2_iban_negative_invoice_garble"],
    },
    DetectorCoverage {
        detector: "nie",
        development_matching: &["nie_compact_valid"],
        development_pure_negatives: &["identifier_negatives"],
        evaluation_matching: &["eval_v1_nie_matching_residency_label"],
        evaluation_pure_negatives: &["eval_v1_nie_negative_residency_garble"],
        evaluation_v2_matching: &["eval_v2_nie_matching_residency_label"],
        evaluation_v2_pure_negatives: &["eval_v2_nie_negative_residency_garble"],
    },
    DetectorCoverage {
        detector: "nif",
        development_matching: &["nif_klm_compact_valid"],
        development_pure_negatives: &["nif_wrong_checksum"],
        evaluation_matching: &["eval_v1_nif_matching_payroll_header"],
        evaluation_pure_negatives: &["eval_v1_nif_negative_payroll_garble"],
        evaluation_v2_matching: &["eval_v2_nif_matching_payroll_header"],
        evaluation_v2_pure_negatives: &["eval_v2_nif_negative_payroll_garble"],
    },
    DetectorCoverage {
        detector: "nuss",
        development_matching: &["nuss_valid_controls"],
        development_pure_negatives: &["nuss_mutations"],
        evaluation_matching: &["eval_v1_nuss_matching_affiliation_strip"],
        evaluation_pure_negatives: &["eval_v1_nuss_negative_affiliation_garble"],
        evaluation_v2_matching: &["eval_v2_nuss_matching_affiliation_strip"],
        evaluation_v2_pure_negatives: &["eval_v2_nuss_negative_affiliation_garble"],
    },
    DetectorCoverage {
        detector: "payment_card",
        development_matching: &["card_cases"],
        development_pure_negatives: &["card_negative_cases"],
        evaluation_matching: &["eval_v1_payment_card_matching_expense_stub"],
        evaluation_pure_negatives: &["eval_v1_payment_card_negative_expense_garble"],
        evaluation_v2_matching: &["eval_v2_payment_card_matching_expense_stub"],
        evaluation_v2_pure_negatives: &["eval_v2_payment_card_negative_travel_fragments"],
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
        EVALUATION_V1_MANIFEST => Some(EVALUATION_V1_VERSION),
        EVALUATION_V2_MANIFEST => Some(EVALUATION_V2_VERSION),
        EVALUATION_V3_MANIFEST => Some(EVALUATION_V3_VERSION),
        DEVELOPMENT_MANIFEST => Some(DEVELOPMENT_VERSION),
        "common.json"
        | "detector-enhancements.json"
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

            if manifest_name == EVALUATION_V1_MANIFEST {
                if !fixture.id.starts_with("eval_v1_")
                    || !fixture.path.starts_with("tests/corpus/evaluation-v1/")
                    || !fixture
                        .provenance
                        .starts_with("synthetic:t09.1-evaluation-v1-")
                    || fixture.format != "txt"
                    || fixture.expected_completeness != "complete"
                {
                    return Err(format!(
                        "evaluation-v1 fixture violates frozen metadata fixture={}",
                        fixture.id
                    )
                    .into());
                }
            } else if manifest_name == EVALUATION_V2_MANIFEST {
                if !fixture.id.starts_with("eval_v2_")
                    || !fixture.path.starts_with("tests/corpus/evaluation-v2/")
                    || !fixture
                        .provenance
                        .starts_with("synthetic:t09.1-evaluation-v2-")
                    || fixture.format != "txt"
                    || fixture.expected_completeness != "complete"
                {
                    return Err(format!(
                        "evaluation-v2 fixture violates frozen metadata fixture={}",
                        fixture.id
                    )
                    .into());
                }
            } else if manifest_name == EVALUATION_V3_MANIFEST {
                if !fixture.id.starts_with("eval_v3_")
                    || !fixture.path.starts_with("tests/corpus/evaluation-v3/")
                    || !fixture
                        .provenance
                        .starts_with("synthetic:t09.1-evaluation-v3-")
                    || fixture.format != "txt"
                    || fixture.expected_completeness != "complete"
                    || !fixture.findings.is_empty()
                {
                    return Err(format!(
                        "evaluation-v3 fixture violates frozen metadata fixture={}",
                        fixture.id
                    )
                    .into());
                }
            } else if manifest_name == DEVELOPMENT_MANIFEST {
                if fixture.path.starts_with("tests/corpus/evaluation-v1/")
                    || fixture.path.starts_with("tests/corpus/evaluation-v2/")
                    || fixture.path.starts_with("tests/corpus/evaluation-v3/")
                    || !fixture
                        .provenance
                        .starts_with("synthetic:t09.1-development-v1-")
                    || fixture.format != "txt"
                    || fixture.expected_completeness != "complete"
                {
                    return Err(format!(
                        "development-v1 fixture violates metadata contract fixture={}",
                        fixture.id
                    )
                    .into());
                }
            } else if fixture.path.starts_with("tests/corpus/evaluation-v1/")
                || fixture.path.starts_with("tests/corpus/evaluation-v2/")
                || fixture.path.starts_with("tests/corpus/evaluation-v3/")
            {
                return Err(format!(
                    "development fixture references frozen evaluation path fixture={}",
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

fn ordered_fixture_bytes_digest(audit: &Audit, manifest_name: &str) -> Result<u64, Box<dyn Error>> {
    let manifest = audit
        .manifests
        .get(manifest_name)
        .ok_or("missing manifest for fixture byte digest")?;
    let mut hash = 14_695_981_039_346_656_037u64;
    for fixture in &manifest.fixtures {
        let audited = fixture_by_id(audit, &fixture.id)?;
        let length = u64::try_from(audited.content.len())
            .map_err(|_| "fixture byte length does not fit in u64")?;
        hash = fnv1a_update(hash, &length.to_be_bytes());
        hash = fnv1a_update(hash, audited.content.as_bytes());
    }
    Ok(hash)
}

fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(1_099_511_628_211);
    }
    hash
}

fn strip_one_descriptive_header(content: &str) -> &str {
    let bytes = content.as_bytes();
    let mut index = 0usize;
    while let Some(&byte) = bytes.get(index) {
        if byte == b':' {
            if index == 0 {
                return content;
            }
            return &content[index + 1..];
        }
        if byte == b'\n' || byte.is_ascii_digit() {
            return content;
        }
        index += 1;
    }
    content
}

fn canonical_template(content: &str) -> String {
    let without_header = strip_one_descriptive_header(content);
    let mut collapsed = String::new();
    for word in without_header.split_whitespace() {
        if !collapsed.is_empty() {
            collapsed.push(' ');
        }
        collapsed.push_str(word);
    }

    let mut canonical = String::with_capacity(collapsed.len());
    let mut chars = collapsed.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch.is_ascii_alphabetic() {
            while chars.peek().is_some_and(|next| next.is_ascii_alphabetic()) {
                chars.next();
            }
            canonical.push('A');
        } else if ch.is_ascii_digit() {
            canonical.push('0');
        } else {
            canonical.push(ch);
        }
    }
    canonical
}

fn templates_for_manifest(
    audit: &Audit,
    manifest_name: &str,
) -> Result<Vec<(String, String)>, Box<dyn Error>> {
    let manifest = audit
        .manifests
        .get(manifest_name)
        .ok_or("missing manifest for template comparison")?;
    let mut templates = Vec::with_capacity(manifest.fixtures.len());
    for fixture in &manifest.fixtures {
        let audited = fixture_by_id(audit, &fixture.id)?;
        templates.push((fixture.id.clone(), canonical_template(&audited.content)));
    }
    Ok(templates)
}

fn development_templates(audit: &Audit) -> Result<Vec<(String, String)>, Box<dyn Error>> {
    let mut templates = Vec::new();
    for manifest_name in audit.manifests.keys() {
        if manifest_name == EVALUATION_V1_MANIFEST
            || manifest_name == EVALUATION_V2_MANIFEST
            || manifest_name == EVALUATION_V3_MANIFEST
        {
            continue;
        }
        templates.extend(templates_for_manifest(audit, manifest_name)?);
    }
    templates.sort();
    Ok(templates)
}

fn template_collisions(
    evaluation: &[(String, String)],
    development: &[(String, String)],
) -> Vec<(String, String)> {
    let mut collisions = Vec::new();
    for (evaluation_id, evaluation_template) in evaluation {
        for (development_id, development_template) in development {
            if evaluation_template == development_template {
                collisions.push((evaluation_id.clone(), development_id.clone()));
            }
        }
    }
    collisions.sort();
    collisions
}

fn internal_template_collisions(templates: &[(String, String)]) -> Vec<(String, String)> {
    let mut collisions = Vec::new();
    for left in 0..templates.len() {
        for right in left + 1..templates.len() {
            if templates[left].1 == templates[right].1 {
                let pair = if templates[left].0 <= templates[right].0 {
                    (templates[left].0.clone(), templates[right].0.clone())
                } else {
                    (templates[right].0.clone(), templates[left].0.clone())
                };
                collisions.push(pair);
            }
        }
    }
    collisions.sort();
    collisions
}

#[test]
fn t09_1_corpus_inventory_manifests_metadata_labels_and_orphans_are_valid()
-> Result<(), Box<dyn Error>> {
    let audit = audit_corpus()?;
    assert_eq!(audit.manifests.len(), EXPECTED_MANIFESTS.len());
    assert!(!audit.fixtures.is_empty());
    assert!(!audit.paths.is_empty());
    assert_eq!(
        audit.manifests[EVALUATION_V1_MANIFEST].corpus_version,
        EVALUATION_V1_VERSION
    );
    assert_eq!(
        audit.manifests[EVALUATION_V2_MANIFEST].corpus_version,
        EVALUATION_V2_VERSION
    );
    assert_eq!(
        audit.manifests[EVALUATION_V3_MANIFEST].corpus_version,
        EVALUATION_V3_VERSION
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

    let mut expected_evaluation_v1_ids = BTreeSet::new();
    let mut expected_evaluation_v2_ids = BTreeSet::new();
    let mut expected_development_v1_ids = BTreeSet::new();

    for coverage in DETECTOR_COVERAGE {
        assert!(!coverage.development_matching.is_empty());
        assert!(!coverage.development_pure_negatives.is_empty());
        assert!(!coverage.evaluation_matching.is_empty());
        assert!(!coverage.evaluation_pure_negatives.is_empty());
        assert!(!coverage.evaluation_v2_matching.is_empty());
        assert!(!coverage.evaluation_v2_pure_negatives.is_empty());

        for fixture_id in coverage.development_matching {
            let audited = fixture_by_id(&audit, fixture_id)?;
            assert_ne!(audited.manifest, EVALUATION_V1_MANIFEST);
            assert_ne!(audited.manifest, EVALUATION_V2_MANIFEST);
            assert_ne!(audited.manifest, EVALUATION_V3_MANIFEST);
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
            assert_ne!(audited.manifest, EVALUATION_V1_MANIFEST);
            assert_ne!(audited.manifest, EVALUATION_V2_MANIFEST);
            assert_ne!(audited.manifest, EVALUATION_V3_MANIFEST);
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
            assert_eq!(audited.manifest, EVALUATION_V1_MANIFEST);
            assert!(
                audited
                    .fixture
                    .findings
                    .iter()
                    .any(|finding| finding.detector == coverage.detector),
                "evaluation-v1 matching coverage missing detector={} fixture={fixture_id}",
                coverage.detector
            );
            assert!(
                expected_evaluation_v1_ids.insert(fixture_id.to_string()),
                "duplicate evaluation-v1 coverage fixture={fixture_id}"
            );
        }
        for fixture_id in coverage.evaluation_pure_negatives {
            let audited = fixture_by_id(&audit, fixture_id)?;
            assert_eq!(audited.manifest, EVALUATION_V1_MANIFEST);
            assert!(
                audited.fixture.findings.is_empty(),
                "evaluation-v1 pure negative has labels detector={} fixture={fixture_id}",
                coverage.detector
            );
            assert!(
                expected_evaluation_v1_ids.insert(fixture_id.to_string()),
                "duplicate evaluation-v1 coverage fixture={fixture_id}"
            );
        }
        for fixture_id in coverage.evaluation_v2_matching {
            let audited = fixture_by_id(&audit, fixture_id)?;
            assert_eq!(audited.manifest, EVALUATION_V2_MANIFEST);
            assert!(
                audited
                    .fixture
                    .findings
                    .iter()
                    .any(|finding| finding.detector == coverage.detector),
                "evaluation-v2 matching coverage missing detector={} fixture={fixture_id}",
                coverage.detector
            );
            assert!(
                expected_evaluation_v2_ids.insert(fixture_id.to_string()),
                "duplicate evaluation-v2 coverage fixture={fixture_id}"
            );
        }
        for fixture_id in coverage.evaluation_v2_pure_negatives {
            let audited = fixture_by_id(&audit, fixture_id)?;
            assert_eq!(audited.manifest, EVALUATION_V2_MANIFEST);
            assert!(
                audited.fixture.findings.is_empty(),
                "evaluation-v2 pure negative has labels detector={} fixture={fixture_id}",
                coverage.detector
            );
            assert!(
                expected_evaluation_v2_ids.insert(fixture_id.to_string()),
                "duplicate evaluation-v2 coverage fixture={fixture_id}"
            );
        }
    }

    let actual_evaluation_v1_ids: BTreeSet<String> = audit.manifests[EVALUATION_V1_MANIFEST]
        .fixtures
        .iter()
        .map(|fixture| fixture.id.clone())
        .collect();
    assert_eq!(
        actual_evaluation_v1_ids, expected_evaluation_v1_ids,
        "evaluation-v1 manifest fixtures must match explicit coverage matrix"
    );

    let actual_evaluation_v2_ids: BTreeSet<String> = audit.manifests[EVALUATION_V2_MANIFEST]
        .fixtures
        .iter()
        .map(|fixture| fixture.id.clone())
        .collect();
    assert_eq!(
        actual_evaluation_v2_ids, expected_evaluation_v2_ids,
        "evaluation-v2 manifest fixtures must match explicit coverage matrix"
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
fn t20_evaluation_v1_bytes_are_pinned_and_v2_carryovers_are_explicit() -> Result<(), Box<dyn Error>>
{
    let audit = audit_corpus()?;
    assert_eq!(
        ordered_fixture_bytes_digest(&audit, EVALUATION_V1_MANIFEST)?,
        EVALUATION_V1_FIXTURE_BYTES_DIGEST,
        "evaluation-v1 fixture bytes changed after freeze; replace with a new independent evaluation set"
    );
    assert_eq!(
        ordered_fixture_bytes_digest(&audit, EVALUATION_V2_MANIFEST)?,
        EVALUATION_V2_FIXTURE_BYTES_DIGEST,
        "evaluation-v2 fixture bytes changed after freeze; replace with a new independent evaluation set"
    );

    let evaluation_v1 = &audit.manifests[EVALUATION_V1_MANIFEST];
    let evaluation_v2 = &audit.manifests[EVALUATION_V2_MANIFEST];

    assert_eq!(
        EVALUATION_V2_CARRYOVERS.len(),
        16,
        "evaluation-v2 must keep exactly 16 explicit carryovers"
    );
    assert_eq!(
        EVALUATION_V2_REPLACEMENTS.len(),
        2,
        "evaluation-v2 must provide exactly two replacements"
    );

    let mut carryover_v1_ids = BTreeSet::new();
    let mut carryover_v2_ids = BTreeSet::new();
    for &(v1_id, v2_id) in EVALUATION_V2_CARRYOVERS {
        assert!(
            carryover_v1_ids.insert(v1_id),
            "duplicate carryover source fixture={v1_id}"
        );
        assert!(
            carryover_v2_ids.insert(v2_id),
            "duplicate carryover target fixture={v2_id}"
        );

        let v1 = fixture_by_id(&audit, v1_id)?;
        let v2 = fixture_by_id(&audit, v2_id)?;
        assert_eq!(v1.manifest, EVALUATION_V1_MANIFEST);
        assert_eq!(v2.manifest, EVALUATION_V2_MANIFEST);
        assert_eq!(
            v2.content.as_bytes(),
            v1.content.as_bytes(),
            "evaluation-v2 carryover bytes differ fixture={v2_id}"
        );
        assert_eq!(
            v2.fixture.findings, v1.fixture.findings,
            "evaluation-v2 carryover labels differ fixture={v2_id}"
        );

        let v1_suffix = v1
            .fixture
            .provenance
            .strip_prefix("synthetic:t09.1-evaluation-v1-")
            .ok_or_else(|| format!("carryover source lacks v1 prefix fixture={v1_id}"))?;
        let expected_v2_provenance = format!("synthetic:t09.1-evaluation-v2-{v1_suffix}");
        assert_eq!(
            v2.fixture.provenance, expected_v2_provenance,
            "evaluation-v2 carryover provenance does not trace source family and seed fixture={v2_id}"
        );
        assert_eq!(
            parse_family_and_seed(&v2.fixture.provenance),
            parse_family_and_seed(&v1.fixture.provenance),
            "evaluation-v2 carryover family or seed differs fixture={v2_id}"
        );
    }

    let mut expected_v2_ids = BTreeSet::new();
    for fixture_id in carryover_v2_ids
        .iter()
        .copied()
        .chain(EVALUATION_V2_REPLACEMENTS.iter().copied())
    {
        assert!(
            expected_v2_ids.insert(fixture_id),
            "duplicate evaluation-v2 carryover or replacement fixture={fixture_id}"
        );
    }
    let actual_v2_ids: BTreeSet<&str> = evaluation_v2
        .fixtures
        .iter()
        .map(|fixture| fixture.id.as_str())
        .collect();
    assert_eq!(
        actual_v2_ids, expected_v2_ids,
        "evaluation-v2 fixtures must match explicit carryover and replacement plan"
    );

    let mut archived_contents = BTreeSet::new();
    let mut archived_families = BTreeSet::new();
    let mut archived_seeds = BTreeSet::new();
    for fixture in &evaluation_v1.fixtures {
        let audited = fixture_by_id(&audit, &fixture.id)?;
        archived_contents.insert(audited.content.as_bytes());
        let (family, seed) = parse_family_and_seed(&fixture.provenance).ok_or_else(|| {
            format!(
                "evaluation-v1 metadata lacks family or seed fixture={}",
                fixture.id
            )
        })?;
        archived_families.insert(family);
        archived_seeds.insert(seed);
    }

    for replacement_id in EVALUATION_V2_REPLACEMENTS {
        let replacement = fixture_by_id(&audit, replacement_id)?;
        assert_eq!(replacement.manifest, EVALUATION_V2_MANIFEST);
        assert!(
            replacement.fixture.findings.is_empty(),
            "evaluation-v2 replacement must be a pure negative fixture={replacement_id}"
        );
        assert!(
            !archived_contents.contains(replacement.content.as_bytes()),
            "evaluation-v2 replacement reuses archived evaluation content fixture={replacement_id}"
        );
        let (family, seed) =
            parse_family_and_seed(&replacement.fixture.provenance).ok_or_else(|| {
                format!("evaluation-v2 replacement lacks family or seed fixture={replacement_id}")
            })?;
        assert!(
            !archived_families.contains(family),
            "evaluation-v2 replacement reuses archived evaluation family fixture={replacement_id}"
        );
        assert!(
            !archived_seeds.contains(seed),
            "evaluation-v2 replacement reuses archived evaluation seed fixture={replacement_id}"
        );
    }

    Ok(())
}

#[test]
fn t09_1_evaluation_labels_are_frozen_and_independent() -> Result<(), Box<dyn Error>> {
    let audit = audit_corpus()?;
    let evaluation_v1 = &audit.manifests[EVALUATION_V1_MANIFEST];
    let evaluation_v2 = &audit.manifests[EVALUATION_V2_MANIFEST];
    let evaluation_v3 = &audit.manifests[EVALUATION_V3_MANIFEST];

    assert_eq!(
        evaluation_label_digest(evaluation_v1),
        EVALUATION_V1_LABEL_DIGEST,
        "evaluation-v1 labels changed after freeze; replace with a new independent evaluation set"
    );
    assert_eq!(
        evaluation_label_digest(evaluation_v2),
        EVALUATION_V2_LABEL_DIGEST,
        "evaluation-v2 labels changed after freeze; replace with a new independent evaluation set"
    );
    assert_eq!(
        evaluation_label_digest(evaluation_v3),
        EVALUATION_V3_LABEL_DIGEST,
        "evaluation-v3 labels changed after freeze; replace with a new independent evaluation set"
    );

    let mut carryover_v2_ids = BTreeSet::new();
    for &(_, v2_id) in EVALUATION_V2_CARRYOVERS {
        assert!(
            carryover_v2_ids.insert(v2_id),
            "duplicate carryover target fixture={v2_id}"
        );
    }

    let mut families = BTreeSet::new();
    let mut seeds = BTreeSet::new();
    let mut all_contents = BTreeSet::new();
    let mut development_contents = BTreeSet::new();
    let mut development_fixtures = Vec::new();

    for audited in audit.fixtures.values() {
        let is_structured_manifest = audited.manifest == EVALUATION_V1_MANIFEST
            || audited.manifest == EVALUATION_V2_MANIFEST
            || audited.manifest == EVALUATION_V3_MANIFEST
            || audited.manifest == DEVELOPMENT_MANIFEST;
        let is_v2_carryover = audited.manifest == EVALUATION_V2_MANIFEST
            && carryover_v2_ids.contains(audited.fixture.id.as_str());
        match parse_family_and_seed(&audited.fixture.provenance) {
            Some((family, seed)) => {
                if !is_v2_carryover {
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
        if audited.manifest == EVALUATION_V1_MANIFEST {
            assert!(
                audited
                    .fixture
                    .provenance
                    .starts_with("synthetic:t09.1-evaluation-v1-family=")
            );
        } else if audited.manifest == EVALUATION_V2_MANIFEST {
            assert!(
                audited
                    .fixture
                    .provenance
                    .starts_with("synthetic:t09.1-evaluation-v2-family=")
            );
        } else if audited.manifest == EVALUATION_V3_MANIFEST {
            assert!(
                audited
                    .fixture
                    .provenance
                    .starts_with("synthetic:t09.1-evaluation-v3-family=")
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
        if !is_v2_carryover && !all_contents.insert(audited.content.clone()) {
            return Err(format!("duplicate fixture content fixture={}", audited.fixture.id).into());
        }
    }

    let development_templates = development_templates(&audit)?;
    let v1_templates = templates_for_manifest(&audit, EVALUATION_V1_MANIFEST)?;
    let v2_templates = templates_for_manifest(&audit, EVALUATION_V2_MANIFEST)?;
    let v3_templates = templates_for_manifest(&audit, EVALUATION_V3_MANIFEST)?;

    let mut expected_v1_collisions = BTreeSet::new();
    expected_v1_collisions.insert((
        "eval_v1_es_phone_negative_desk_garble".to_string(),
        "phone_negative_cases".to_string(),
    ));
    expected_v1_collisions.insert((
        "eval_v1_payment_card_negative_expense_garble".to_string(),
        "card_negative_cases".to_string(),
    ));
    let v1_collisions: BTreeSet<(String, String)> =
        template_collisions(&v1_templates, &development_templates)
            .into_iter()
            .collect();
    assert_eq!(
        v1_collisions.len(),
        2,
        "expected exactly two historical evaluation-v1 cross-development collisions"
    );
    assert_eq!(
        v1_collisions, expected_v1_collisions,
        "historical evaluation-v1 cross-development collisions changed"
    );

    let v2_collisions = template_collisions(&v2_templates, &development_templates);
    assert!(
        v2_collisions.is_empty(),
        "evaluation-v2 cross-development template collisions={v2_collisions:?}"
    );
    let v2_internal_collisions = internal_template_collisions(&v2_templates);
    assert!(
        v2_internal_collisions.is_empty(),
        "evaluation-v2 internal template collisions={v2_internal_collisions:?}"
    );
    let v1_internal_collisions = internal_template_collisions(&v1_templates);
    assert!(
        v1_internal_collisions.is_empty(),
        "evaluation-v1 internal template collisions={v1_internal_collisions:?}"
    );

    let v3_development_collisions = template_collisions(&v3_templates, &development_templates);
    assert!(
        v3_development_collisions.is_empty(),
        "evaluation-v3 cross-development template collisions={v3_development_collisions:?}"
    );
    let v3_v1_collisions = template_collisions(&v3_templates, &v1_templates);
    assert!(
        v3_v1_collisions.is_empty(),
        "evaluation-v3 reuses archived evaluation-v1 template={v3_v1_collisions:?}"
    );
    let v3_v2_collisions = template_collisions(&v3_templates, &v2_templates);
    assert!(
        v3_v2_collisions.is_empty(),
        "evaluation-v3 reuses evaluation-v2 template={v3_v2_collisions:?}"
    );
    let v3_internal_collisions = internal_template_collisions(&v3_templates);
    assert!(
        v3_internal_collisions.is_empty(),
        "evaluation-v3 internal template collisions={v3_internal_collisions:?}"
    );

    for (fixture_id, template) in &v2_templates {
        if carryover_v2_ids.contains(fixture_id.as_str()) {
            continue;
        }
        assert!(
            !v1_templates
                .iter()
                .any(|(_, archived_template)| archived_template == template),
            "evaluation-v2 replacement reuses archived evaluation-v1 template fixture={fixture_id}"
        );
    }

    for (version_name, evaluation) in [
        (EVALUATION_V1_VERSION, evaluation_v1),
        (EVALUATION_V2_VERSION, evaluation_v2),
        (EVALUATION_V3_VERSION, evaluation_v3),
    ] {
        for fixture in &evaluation.fixtures {
            let audited = fixture_by_id(&audit, &fixture.id)?;
            if development_contents.contains(&audited.content) {
                return Err(format!(
                    "evaluation fixture duplicates development content version={version_name} fixture={}",
                    fixture.id
                )
                .into());
            }
            for finding in &fixture.findings {
                let span = Span::new(&audited.content, finding.start, finding.end).map_err(|_| {
                    format!(
                        "invalid evaluation label span version={version_name} fixture={} detector={}",
                        fixture.id, finding.detector
                    )
                })?;
                let slice = span.slice(&audited.content).ok_or_else(|| {
                    format!(
                        "unrenderable evaluation label slice version={version_name} fixture={} detector={}",
                        fixture.id, finding.detector
                    )
                })?;
                if development_fixtures
                    .iter()
                    .any(|development| development.content.contains(slice))
                {
                    return Err(format!(
                        "evaluation labeled slice appears in development fixture version={version_name} fixture={} detector={}",
                        fixture.id, finding.detector
                    )
                    .into());
                }
            }
        }
    }

    Ok(())
}

#[test]
fn t09_1_evaluation_v3_is_single_pure_negative_calibration_fixture() -> Result<(), Box<dyn Error>> {
    let audit = audit_corpus()?;
    let evaluation_v3 = &audit.manifests[EVALUATION_V3_MANIFEST];
    assert_eq!(evaluation_v3.corpus_version, EVALUATION_V3_VERSION);
    assert_eq!(evaluation_v3.fixtures.len(), 1);
    let fixture = &evaluation_v3.fixtures[0];
    assert_eq!(fixture.id, "eval_v3_es_phone_negative_calibration_log");
    assert_eq!(
        fixture.path,
        "tests/corpus/evaluation-v3/eval_v3_es_phone_negative_calibration_log.txt"
    );
    assert_eq!(fixture.format, "txt");
    assert_eq!(fixture.expected_completeness, "complete");
    assert!(fixture.id.starts_with("eval_v3_"));
    assert!(fixture.path.starts_with("tests/corpus/evaluation-v3/"));
    assert!(
        fixture
            .provenance
            .starts_with("synthetic:t09.1-evaluation-v3-")
    );
    assert!(fixture.findings.is_empty());

    let audited = fixture_by_id(&audit, &fixture.id)?;
    let (v3_family, v3_seed) = parse_family_and_seed(&fixture.provenance)
        .ok_or("evaluation-v3 fixture lacks template family or seed metadata")?;
    let v3_template = canonical_template(&audited.content);

    for archived_manifest in [EVALUATION_V1_MANIFEST, EVALUATION_V2_MANIFEST] {
        let archived = &audit.manifests[archived_manifest];
        for archived_fixture in &archived.fixtures {
            assert_ne!(archived_fixture.id, fixture.id);
            let archived_audited = fixture_by_id(&audit, &archived_fixture.id)?;
            assert_ne!(
                archived_audited.content.as_bytes(),
                audited.content.as_bytes(),
                "evaluation-v3 reuses archived evaluation content fixture={}",
                fixture.id
            );
            assert_ne!(
                canonical_template(&archived_audited.content),
                v3_template,
                "evaluation-v3 reuses archived evaluation template fixture={}",
                fixture.id
            );
            let (archived_family, archived_seed) = parse_family_and_seed(
                &archived_fixture.provenance,
            )
            .ok_or_else(|| {
                format!(
                    "archived evaluation fixture lacks template family or seed metadata fixture={}",
                    archived_fixture.id
                )
            })?;
            assert_ne!(
                archived_family, v3_family,
                "evaluation-v3 reuses archived evaluation family fixture={}",
                fixture.id
            );
            assert_ne!(
                archived_seed, v3_seed,
                "evaluation-v3 reuses archived evaluation seed fixture={}",
                fixture.id
            );
        }
    }

    assert_eq!(
        evaluation_label_digest(evaluation_v3),
        EVALUATION_V3_LABEL_DIGEST,
        "evaluation-v3 labels changed after freeze; replace with a new independent evaluation set"
    );
    assert_eq!(
        ordered_fixture_bytes_digest(&audit, EVALUATION_V3_MANIFEST)?,
        EVALUATION_V3_FIXTURE_BYTES_DIGEST,
        "evaluation-v3 fixture bytes changed after freeze; replace with a new independent evaluation set"
    );
    Ok(())
}

#[test]
fn t20_template_canonicalization_matches_frozen_normalization_rules() {
    assert_eq!(
        canonical_template("Tel descartes: +34 512 345 678"),
        "+00 000 000 000"
    );
    assert_eq!(
        canonical_template("Phone negatives: +34 512 345 678"),
        "+00 000 000 000"
    );
    assert_eq!(canonical_template("ID 12345678Z"), "A 00000000A");
    assert_eq!(canonical_template("ID 12345678Z: 42"), "A 00000000A: 00");
    assert_eq!(canonical_template("Header: Body: 12"), "A: 00");
    assert_eq!(canonical_template("Alpha\nbeta: 42"), "A A: 00");
    assert_eq!(canonical_template(": 42"), ": 00");
    assert_eq!(canonical_template("  Café-123 45\n\tX9  "), "Aé-000 00 A0");
}

#[test]
fn t20_template_collision_helpers_report_sorted_safe_id_pairs() {
    let evaluation = vec![
        ("eval_a".to_string(), canonical_template("One: 12 34")),
        ("eval_b".to_string(), canonical_template("Different: 9")),
        ("eval_c".to_string(), canonical_template("Same: 77-88")),
    ];
    let development = vec![
        ("dev_z".to_string(), canonical_template("Two: 56 78")),
        ("dev_y".to_string(), canonical_template("Same: 11-22")),
        ("dev_x".to_string(), canonical_template("Different: 0")),
    ];
    assert_eq!(
        template_collisions(&evaluation, &development),
        vec![
            ("eval_a".to_string(), "dev_z".to_string()),
            ("eval_b".to_string(), "dev_x".to_string()),
            ("eval_c".to_string(), "dev_y".to_string()),
        ]
    );

    let internal = vec![
        ("eval_b".to_string(), "template".to_string()),
        ("eval_a".to_string(), "template".to_string()),
    ];
    assert_eq!(
        internal_template_collisions(&internal),
        vec![("eval_a".to_string(), "eval_b".to_string())]
    );
}
