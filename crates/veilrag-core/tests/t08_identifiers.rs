#[allow(dead_code)]
mod common;

use std::collections::BTreeSet;
use std::error::Error;

use common::{load_corpus, read_workspace_fixture};
use veilrag_core::detectors::spain::{CifDetector, DniDetector, NieDetector, NifDetector};
use veilrag_core::{IncompleteReason, ScanBudget, ScanReport, ScanStatus, Scanner, Severity, Span};

const IDENTIFIER_LABEL_CORPORA: &[(&str, &str, usize, usize)] = &[
    (
        "tests/corpus/expected-results/t08-identifiers.json",
        "tests/corpus/t08-identifiers/",
        27,
        51,
    ),
    (
        "tests/corpus/expected-results/nif.json",
        "tests/corpus/nif/",
        12,
        20,
    ),
];
const LABELS_PATH: &str = "tests/corpus/expected-results/t08-acceptance.json";
const MARKDOWN_FIXTURE: &str = "tests/corpus/t08-acceptance/markdown/coverage.md";
const NUSS_VALID_FIXTURE: &str = "tests/corpus/t08-acceptance/nuss/valid_controls.txt";
const NUSS_MUTATIONS_FIXTURE: &str = "tests/corpus/t08-acceptance/nuss/mutations.txt";

const EXPECTED_FIXTURE_IDS: &[&str] = &[
    "markdown_headings_paragraphs_fenced",
    "csv_quoted_multiline",
    "csv_isolated_fields",
    "csv_malformed_partial",
    "json_nested_keys_values_numbers",
    "json_isolated_fields",
    "json_malformed_partial",
    "json_nesting_limit",
    "dotenv_literal_quoted_comments",
    "dotenv_variant_env",
    "dotenv_variant_suffix_env",
    "dotenv_variant_dotenv_suffix",
    "dotenv_variant_priority_json_extension",
    "dotenv_malformed_partial",
    "nuss_valid_controls",
    "nuss_mutations",
];

const ESCAPED_JSON_SOURCE: &str = r"\u0031\u0032\u0033\u0034\u0035\u0036\u0037\u0038\u005A";

type ExpectedLabelSlice = (&'static str, usize, usize, &'static str);
type ExpectedFixtureLabels = (&'static str, &'static [ExpectedLabelSlice]);

/// Hand-derived external label expectations `(fixture id, [(detector, start, end, raw source slice)])`.
const EXPECTED_LABEL_SLICES: &[ExpectedFixtureLabels] = &[
    (
        "markdown_headings_paragraphs_fenced",
        &[
            ("dni", 20, 29, "12345678Z"),
            ("dni", 51, 60, "00123456S"),
            ("dni", 120, 129, "00000000T"),
        ],
    ),
    (
        "csv_quoted_multiline",
        &[("dni", 43, 52, "12345678Z"), ("dni", 129, 138, "00123456S")],
    ),
    ("csv_isolated_fields", &[]),
    ("csv_malformed_partial", &[("dni", 5, 14, "00123456S")]),
    (
        "json_nested_keys_values_numbers",
        &[
            ("dni", 5, 14, "00123456S"),
            ("dni", 107, 116, "00000000T"),
            ("dni", 133, 142, "12345678Z"),
            ("dni", 166, 220, ESCAPED_JSON_SOURCE),
            ("es_phone", 235, 244, "612345678"),
        ],
    ),
    ("json_isolated_fields", &[]),
    ("json_malformed_partial", &[("dni", 2, 11, "00123456S")]),
    ("json_nesting_limit", &[("dni", 2, 11, "00123456S")]),
    (
        "dotenv_literal_quoted_comments",
        &[
            ("dni", 73, 82, "00123456S"),
            ("dni", 101, 110, "00000000T"),
            ("dni", 131, 140, "99999999R"),
        ],
    ),
    ("dotenv_variant_env", &[("dni", 3, 12, "12345678Z")]),
    ("dotenv_variant_suffix_env", &[("dni", 3, 12, "00123456S")]),
    (
        "dotenv_variant_dotenv_suffix",
        &[("dni", 3, 12, "00000000T")],
    ),
    (
        "dotenv_variant_priority_json_extension",
        &[("dni", 3, 12, "99999999R")],
    ),
    ("dotenv_malformed_partial", &[("dni", 5, 14, "12345678Z")]),
    (
        "nuss_valid_controls",
        &[
            ("nuss", 17, 29, "011234567884"),
            ("nuss", 46, 58, "123456789002"),
            ("nuss", 68, 80, "281234567840"),
        ],
    ),
    ("nuss_mutations", &[]),
];

const NUSS_VALID_TOKENS: &[(&str, u32)] = &[
    ("011234567884", 84),
    ("123456789002", 2),
    ("281234567840", 40),
];

const NUSS_MUTATION_TOKENS: &[(&str, u32)] = &[
    ("021234567884", 84),
    ("011234567894", 94),
    ("011234567885", 85),
];

fn parse_ascii_decimal(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut value = 0u64;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))?;
    }
    Some(value)
}

/// Independent mod-97 reference matching the frozen T08 NUSS formula: multiply
/// the two-digit province code by 10,000,000 when the eight-digit serial is
/// below 10,000,000, otherwise by 100,000,000, add the serial, and take mod 97.
fn expected_nuss_control(token: &str) -> Option<u32> {
    let bytes = token.as_bytes();
    if bytes.len() != 12 || !bytes.iter().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let province = parse_ascii_decimal(bytes.get(..2)?)?;
    let serial = parse_ascii_decimal(bytes.get(2..10)?)?;
    let factor = if serial < 10_000_000 {
        10_000_000
    } else {
        100_000_000
    };
    let combined = province.checked_mul(factor)?.checked_add(serial)?;
    u32::try_from(combined % 97).ok()
}

fn actual_nuss_control(token: &str) -> Option<u32> {
    let bytes = token.as_bytes();
    if bytes.len() != 12 {
        return None;
    }
    u32::try_from(parse_ascii_decimal(bytes.get(10..12)?)?).ok()
}

fn fixture_expected_spans(
    corpus: &common::ExpectedCorpus,
    fixture_id: &str,
) -> Result<Vec<(usize, usize)>, Box<dyn Error>> {
    let fixture = corpus
        .fixtures
        .iter()
        .find(|fixture| fixture.id == fixture_id)
        .ok_or_else(|| format!("missing fixture id in external labels: {fixture_id}"))?;
    Ok(fixture
        .findings
        .iter()
        .map(|finding| (finding.start, finding.end))
        .collect())
}

fn build_dni_scanner(budget: ScanBudget) -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder()
        .with_budget(budget)
        .register(DniDetector)
        .build()?)
}

fn build_identifier_scanner() -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder()
        .register(DniDetector)
        .register(NieDetector)
        .register(CifDetector)
        .register(NifDetector)
        .build()?)
}

fn expected_identifier_severity(detector: &str) -> Result<Severity, Box<dyn Error>> {
    match detector {
        "dni" | "nie" | "nif" => Ok(Severity::High),
        "cif" => Ok(Severity::Medium),
        other => Err(format!("unexpected identifier detector label: {other}").into()),
    }
}

fn assert_dni_report_spans(case_id: &str, report: &ScanReport, expected: &[(usize, usize)]) {
    assert_eq!(
        report.findings().len(),
        expected.len(),
        "unexpected finding count case={case_id}"
    );
    for (index, (finding, &(start, end))) in
        report.findings().iter().zip(expected.iter()).enumerate()
    {
        assert_eq!(
            finding.detector_id(),
            DniDetector::ID,
            "unexpected detector case={case_id} index={index}"
        );
        assert_eq!(
            finding.severity(),
            Severity::High,
            "unexpected severity case={case_id} index={index}"
        );
        assert_eq!(
            (finding.span().start(), finding.span().end()),
            (start, end),
            "unexpected span case={case_id} index={index}"
        );
    }
}

#[test]
fn t08_identifier_corpus_labels_match_closed_world_scanner_output() -> Result<(), Box<dyn Error>> {
    let scanner = build_identifier_scanner()?;
    let mut total_fixtures = 0usize;
    let mut total_findings = 0usize;

    for &(labels_path, fixture_prefix, expected_fixtures, expected_findings) in
        IDENTIFIER_LABEL_CORPORA
    {
        let corpus = load_corpus(labels_path)?;
        assert_eq!(
            corpus.corpus_version, "0.1.0-dev",
            "unexpected corpus version labels={labels_path}"
        );
        assert_eq!(
            corpus.fixtures.len(),
            expected_fixtures,
            "unexpected fixture count labels={labels_path}"
        );

        let mut corpus_findings = 0usize;
        let mut unique_ids = BTreeSet::new();
        let mut unique_paths = BTreeSet::new();
        for fixture in &corpus.fixtures {
            assert!(
                unique_ids.insert(fixture.id.as_str()),
                "duplicate fixture id={} labels={labels_path}",
                fixture.id
            );
            assert!(
                unique_paths.insert(fixture.path.as_str()),
                "duplicate fixture path={} labels={labels_path}",
                fixture.path
            );
            assert!(
                fixture.path.starts_with(fixture_prefix),
                "fixture path escaped identifier corpus: {}",
                fixture.id
            );
            assert_eq!(
                fixture.expected_completeness, "complete",
                "unexpected completeness label for fixture: {}",
                fixture.id
            );
            assert_eq!(
                fixture.format, "txt",
                "unexpected format label for fixture: {}",
                fixture.id
            );

            let content = read_workspace_fixture(&fixture.path)?;
            let report = scanner.scan(&content)?;
            assert_eq!(
                report.status(),
                ScanStatus::Complete,
                "closed-world scan was not complete for fixture={} labels={labels_path}",
                fixture.id
            );

            let mut expected = Vec::with_capacity(fixture.findings.len());
            for finding in &fixture.findings {
                let severity = expected_identifier_severity(&finding.detector)?;
                let span = Span::new(&content, finding.start, finding.end)?;
                assert!(
                    span.slice(&content).is_some(),
                    "label span does not slice fixture={} detector={}",
                    fixture.id,
                    finding.detector
                );
                expected.push((
                    finding.detector.as_str(),
                    finding.start,
                    finding.end,
                    severity,
                ));
            }

            let actual: Vec<(&str, usize, usize, Severity)> = report
                .findings()
                .iter()
                .map(|finding| {
                    (
                        finding.detector_id().as_str(),
                        finding.span().start(),
                        finding.span().end(),
                        finding.severity(),
                    )
                })
                .collect();
            assert_eq!(
                actual, expected,
                "closed-world finding mismatch fixture={} labels={labels_path}",
                fixture.id
            );
            corpus_findings += actual.len();
        }
        assert_eq!(
            corpus_findings, expected_findings,
            "unexpected finding count labels={labels_path}"
        );
        total_findings += corpus_findings;
        total_fixtures += corpus.fixtures.len();
    }

    assert_eq!(total_fixtures, 39);
    assert_eq!(total_findings, 71);
    Ok(())
}

#[test]
fn t08_acceptance_labels_match_hand_derived_source_slices() -> Result<(), Box<dyn Error>> {
    let corpus = load_corpus(LABELS_PATH)?;
    assert_eq!(corpus.corpus_version, "0.1.0-dev");

    let fixture_ids: Vec<&str> = corpus
        .fixtures
        .iter()
        .map(|fixture| fixture.id.as_str())
        .collect();
    assert_eq!(fixture_ids, EXPECTED_FIXTURE_IDS);

    let mut unique_ids = BTreeSet::new();
    let mut unique_paths = BTreeSet::new();
    for fixture in &corpus.fixtures {
        assert!(unique_ids.insert(fixture.id.as_str()));
        assert!(unique_paths.insert(fixture.path.as_str()));
        assert!(
            fixture.path.starts_with("tests/corpus/t08-acceptance/"),
            "fixture path escaped acceptance corpus: {}",
            fixture.id
        );
        assert!(
            fixture.provenance.starts_with("synthetic:t08."),
            "unexpected provenance for fixture: {}",
            fixture.id
        );
        assert!(
            matches!(
                fixture.expected_completeness.as_str(),
                "complete" | "incomplete"
            ),
            "unexpected completeness label for fixture: {}",
            fixture.id
        );
        assert!(
            matches!(
                fixture.format.as_str(),
                "md" | "csv" | "json" | "env" | "txt"
            ),
            "unexpected format label for fixture: {}",
            fixture.id
        );

        let expected_edges = EXPECTED_LABEL_SLICES
            .iter()
            .find(|(fixture_id, _)| *fixture_id == fixture.id)
            .map(|(_, edges)| *edges)
            .ok_or_else(|| format!("missing hand-derived expectation for {}", fixture.id))?;

        let content = read_workspace_fixture(&fixture.path)?;
        assert!(
            !content.as_bytes().contains(&b'\r'),
            "acceptance fixtures must be LF-only: {}",
            fixture.id
        );
        assert_eq!(
            fixture.findings.len(),
            expected_edges.len(),
            "finding count mismatch for fixture: {}",
            fixture.id
        );

        let mut previous_edge: Option<(usize, usize, &str)> = None;
        for (finding, &(expected_detector, expected_start, expected_end, expected_slice)) in
            fixture.findings.iter().zip(expected_edges.iter())
        {
            assert_eq!(finding.detector, expected_detector);
            assert_eq!((finding.start, finding.end), (expected_start, expected_end));
            assert!(
                matches!(finding.detector.as_str(), "dni" | "es_phone" | "nuss"),
                "unexpected detector label for fixture: {}",
                fixture.id
            );
            let span = Span::new(&content, finding.start, finding.end)?;
            assert_eq!(
                span.slice(&content),
                Some(expected_slice),
                "source slice mismatch for fixture={} detector={}",
                fixture.id,
                finding.detector
            );
            let current_edge = (finding.start, finding.end, finding.detector.as_str());
            if let Some(previous) = previous_edge {
                assert!(
                    previous < current_edge,
                    "finding labels must be sorted canonically for fixture: {}",
                    fixture.id
                );
            }
            previous_edge = Some(current_edge);
        }
    }

    Ok(())
}

#[test]
fn t08_nuss_fixture_controls_and_mutations_match_mod97_reference() -> Result<(), Box<dyn Error>> {
    let valid_content = read_workspace_fixture(NUSS_VALID_FIXTURE)?;
    for &(token, expected_control) in NUSS_VALID_TOKENS {
        assert_eq!(
            expected_nuss_control(token),
            Some(expected_control),
            "reference NUSS computation failed for valid token index"
        );
        assert_eq!(
            actual_nuss_control(token),
            Some(expected_control),
            "valid token control mismatch"
        );
        assert!(
            valid_content.contains(token),
            "valid NUSS fixture is missing a labeled token"
        );
    }

    let mutations_content = read_workspace_fixture(NUSS_MUTATIONS_FIXTURE)?;
    for &(token, provided_control) in NUSS_MUTATION_TOKENS {
        assert_ne!(
            expected_nuss_control(token),
            Some(provided_control),
            "mutated token unexpectedly passed the mod-97 reference"
        );
        assert_eq!(
            actual_nuss_control(token),
            Some(provided_control),
            "mutation fixture control digits were transcribed incorrectly"
        );
        assert!(
            mutations_content.contains(token),
            "mutation NUSS fixture is missing a labeled token"
        );
    }

    Ok(())
}

#[test]
fn t08_markdown_fixture_budget_boundaries_are_hand_derived() -> Result<(), Box<dyn Error>> {
    let content = read_workspace_fixture(MARKDOWN_FIXTURE)?;
    let corpus = load_corpus(LABELS_PATH)?;
    let expected = fixture_expected_spans(&corpus, "markdown_headings_paragraphs_fenced")?;
    assert_eq!(expected.len(), 3);

    // Candidate budget: limit - 1, exact limit and limit + 1.
    let below_candidates = build_dni_scanner(ScanBudget::new(2, 10))?.scan(&content)?;
    assert_eq!(
        below_candidates.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(below_candidates.candidates_evaluated(), 2);
    assert_dni_report_spans(
        "markdown_candidates_below",
        &below_candidates,
        &expected[..2],
    );

    let exact_candidates = build_dni_scanner(ScanBudget::new(3, 10))?.scan(&content)?;
    assert_eq!(exact_candidates.status(), ScanStatus::Complete);
    assert_eq!(exact_candidates.candidates_evaluated(), 3);
    assert_dni_report_spans("markdown_candidates_exact", &exact_candidates, &expected);

    let above_candidates = build_dni_scanner(ScanBudget::new(4, 10))?.scan(&content)?;
    assert_eq!(above_candidates.status(), ScanStatus::Complete);
    assert_eq!(above_candidates.candidates_evaluated(), 3);
    assert_dni_report_spans("markdown_candidates_above", &above_candidates, &expected);

    // Result budget: limit - 1, exact limit and limit + 1.
    let below_results = build_dni_scanner(ScanBudget::new(10, 2))?.scan(&content)?;
    assert_eq!(
        below_results.status(),
        ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
    );
    assert_eq!(below_results.candidates_evaluated(), 3);
    assert_dni_report_spans("markdown_results_below", &below_results, &expected[..2]);

    let exact_results = build_dni_scanner(ScanBudget::new(10, 3))?.scan(&content)?;
    assert_eq!(exact_results.status(), ScanStatus::Complete);
    assert_eq!(exact_results.candidates_evaluated(), 3);
    assert_dni_report_spans("markdown_results_exact", &exact_results, &expected);

    let above_results = build_dni_scanner(ScanBudget::new(10, 4))?.scan(&content)?;
    assert_eq!(above_results.status(), ScanStatus::Complete);
    assert_eq!(above_results.candidates_evaluated(), 3);
    assert_dni_report_spans("markdown_results_above", &above_results, &expected);

    Ok(())
}
