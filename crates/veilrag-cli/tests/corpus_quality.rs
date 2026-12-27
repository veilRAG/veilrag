#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "../../veilrag-core/tests/common/mod.rs"]
mod labels;

#[path = "common/quality.rs"]
mod quality;

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::Path;

use veilrag_core::detectors::common::{EmailDetector, IbanDetector, PaymentCardDetector};
use veilrag_core::detectors::spain::{
    CifDetector, DniDetector, NieDetector, NifDetector, NussDetector, SpainPhoneDetector,
};
use veilrag_core::{ScanStatus, Scanner, Span};
use veilrag_extract::{
    ExtractionConfig, ExtractionOutcome, StructuredError, StructuredFormat, StructuredSegment,
    extract_file, parse_structured,
};

const EXPECTED_RESULTS_DIR: &str = "tests/corpus/expected-results";
const EVALUATION_V1_MANIFEST: &str = "evaluation-v1.json";
const EVALUATION_V2_MANIFEST: &str = "evaluation-v2.json";
const EVALUATION_V3_MANIFEST: &str = "evaluation-v3.json";
const DEVELOPMENT_SET: &str = "development-v1";
const EVALUATION_V1_SET: &str = "evaluation-v1";
const EVALUATION_V2_SET: &str = "evaluation-v2";
const EVALUATION_V3_SET: &str = "evaluation-v3";
const ALL_DETECTORS: [&str; 9] = [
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MismatchKind {
    Missing,
    Extra,
    Duplicate,
}

impl MismatchKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Extra => "extra",
            Self::Duplicate => "duplicate",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Failure {
    Completeness {
        set: String,
        version: String,
        fixture_id: String,
        expected_complete: bool,
        actual_complete: bool,
    },
    Format {
        set: String,
        version: String,
        fixture_id: String,
        expected_format: String,
        actual_format: String,
    },
    InvalidCompletenessLabel {
        set: String,
        version: String,
        fixture_id: String,
        label: String,
    },
    UnknownDetector {
        set: String,
        version: String,
        fixture_id: String,
        detector: String,
    },
    Hit {
        set: String,
        version: String,
        kind: MismatchKind,
        hit: quality::Hit,
        expected_count: usize,
        actual_count: usize,
        count: usize,
    },
}

impl Failure {
    fn render(&self) -> String {
        match self {
            Self::Completeness {
                set,
                version,
                fixture_id,
                expected_complete,
                actual_complete,
            } => format!(
                "kind=completeness set={set} version={version} fixture_id={fixture_id} \
                 expected_complete={expected_complete} actual_complete={actual_complete}"
            ),
            Self::Format {
                set,
                version,
                fixture_id,
                expected_format,
                actual_format,
            } => format!(
                "kind=format set={set} version={version} fixture_id={fixture_id} \
                 expected_format={expected_format} actual_format={actual_format}"
            ),
            Self::InvalidCompletenessLabel {
                set,
                version,
                fixture_id,
                label,
            } => format!(
                "kind=completeness_label set={set} version={version} fixture_id={fixture_id} \
                 label={label}"
            ),
            Self::UnknownDetector {
                set,
                version,
                fixture_id,
                detector,
            } => format!(
                "kind=unknown_detector set={set} version={version} fixture_id={fixture_id} \
                 detector={detector}"
            ),
            Self::Hit {
                set,
                version,
                kind,
                hit,
                expected_count,
                actual_count,
                count,
            } => format!(
                "kind={} set={set} version={version} fixture_id={} detector={} start={} end={} \
                 expected_count={expected_count} actual_count={actual_count} count={count}",
                kind.as_str(),
                hit.file_id,
                hit.detector,
                hit.start,
                hit.end
            ),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct HitMismatch {
    kind: MismatchKind,
    hit: quality::Hit,
    expected_count: usize,
    actual_count: usize,
    count: usize,
}

#[derive(Debug, Default)]
struct SetReport {
    manifests: usize,
    fixtures: usize,
    expected_findings: usize,
    actual_findings: usize,
    fully_analyzed: usize,
    expected_hits: Vec<quality::Hit>,
    actual_hits: Vec<quality::Hit>,
}

struct FixtureScan {
    findings: Vec<quality::Hit>,
    complete: bool,
    format_matches: bool,
    actual_format: String,
}

fn build_scanner() -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder()
        .register(DniDetector)
        .register(NieDetector)
        .register(SpainPhoneDetector)
        .register(EmailDetector)
        .register(IbanDetector)
        .register(PaymentCardDetector)
        .register(CifDetector)
        .register(NifDetector)
        .register(NussDetector)
        .build()?)
}

fn discover_manifest_paths(workspace_root: &Path) -> Result<Vec<String>, Box<dyn Error>> {
    let directory = workspace_root.join(EXPECTED_RESULTS_DIR);
    let entries = fs::read_dir(&directory)
        .map_err(|_| "failed to read expected-results corpus manifest directory")?;
    let mut manifests = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| "failed to read expected-results corpus manifest entry")?;
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) != Some("json")
            || !path.is_file()
        {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            return Err("corpus manifest filename is not valid UTF-8".into());
        };
        manifests.push(name.to_owned());
    }
    manifests.sort();
    if manifests.is_empty() {
        return Err("no corpus expectation manifests discovered".into());
    }
    Ok(manifests)
}

fn classify_set(manifest_name: &str) -> &'static str {
    match manifest_name {
        EVALUATION_V1_MANIFEST => EVALUATION_V1_SET,
        EVALUATION_V2_MANIFEST => EVALUATION_V2_SET,
        EVALUATION_V3_MANIFEST => EVALUATION_V3_SET,
        _ => DEVELOPMENT_SET,
    }
}

fn structured_format_name(format: StructuredFormat) -> &'static str {
    match format {
        StructuredFormat::Csv => "csv",
        StructuredFormat::Json => "json",
        StructuredFormat::Dotenv => "env",
    }
}

fn expected_structured_format(label: &str) -> Option<StructuredFormat> {
    match label {
        "csv" => Some(StructuredFormat::Csv),
        "json" => Some(StructuredFormat::Json),
        "env" => Some(StructuredFormat::Dotenv),
        _ => None,
    }
}

fn scan_structured_source(
    scanner: &Scanner,
    fixture_id: &str,
    source: &str,
    format: StructuredFormat,
    truncated: bool,
    findings: &mut Vec<quality::Hit>,
) -> Result<bool, Box<dyn Error>> {
    let mut session = scanner.scan_session();
    let mut scan_error = false;
    let parse_result = {
        let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
            let report = match session.scan_segment(segment.as_str()) {
                Ok(report) => report,
                Err(_) => {
                    scan_error = true;
                    return Err(StructuredError::ConsumerStopped);
                }
            };
            let mut mapped = Vec::with_capacity(report.findings().len());
            for finding in report.findings() {
                let Some(original) = segment.map_range(finding.span().as_range()) else {
                    return Err(StructuredError::InvalidMapping);
                };
                if Span::new(source, original.start, original.end).is_err() {
                    return Err(StructuredError::InvalidMapping);
                }
                mapped.push(quality::Hit {
                    file_id: fixture_id.to_owned(),
                    detector: finding.detector_id().as_str().to_owned(),
                    start: original.start,
                    end: original.end,
                });
            }
            findings.extend(mapped);
            if report.is_complete() {
                Ok(())
            } else {
                Err(StructuredError::ConsumerStopped)
            }
        };
        parse_structured(format, source, truncated, &mut consumer)
    };
    if scan_error {
        return Err(format!("scanner session failed fixture={fixture_id}").into());
    }
    Ok(parse_result.is_ok() && session.status() == ScanStatus::Complete)
}

fn scan_fixture(
    scanner: &Scanner,
    workspace_root: &Path,
    fixture: &labels::ExpectedFixture,
) -> Result<FixtureScan, Box<dyn Error>> {
    let outcome = extract_file(
        &workspace_root.join(&fixture.path),
        ExtractionConfig::default(),
    );
    let mut findings = Vec::new();
    let expected_format = fixture.format.as_str();
    let format_known = matches!(expected_format, "txt" | "md" | "csv" | "json" | "env");

    let (complete, format_matches, actual_format) = match outcome {
        ExtractionOutcome::Extracted(text) => {
            let mut session = scanner.scan_session();
            let report = session.scan_segment(text.as_str())?;
            for finding in report.findings() {
                findings.push(quality::Hit {
                    file_id: fixture.id.clone(),
                    detector: finding.detector_id().as_str().to_owned(),
                    start: finding.span().start(),
                    end: finding.span().end(),
                });
            }
            let complete = report.is_complete() && session.status() == ScanStatus::Complete;
            (
                complete,
                matches!(expected_format, "txt" | "md"),
                "text".to_owned(),
            )
        }
        ExtractionOutcome::Structured { text, format } => {
            let complete = scan_structured_source(
                scanner,
                &fixture.id,
                text.as_str(),
                format,
                false,
                &mut findings,
            )?;
            let expected = expected_structured_format(expected_format);
            (
                complete,
                expected == Some(format),
                structured_format_name(format).to_owned(),
            )
        }
        ExtractionOutcome::StructuredPrefix { text, format, .. } => {
            scan_structured_source(
                scanner,
                &fixture.id,
                text.as_str(),
                format,
                true,
                &mut findings,
            )?;
            let expected = expected_structured_format(expected_format);
            (
                false,
                expected == Some(format),
                structured_format_name(format).to_owned(),
            )
        }
        ExtractionOutcome::Empty => (
            true,
            matches!(expected_format, "txt" | "md"),
            "empty".to_owned(),
        ),
        ExtractionOutcome::Truncated { .. } => (false, format_known, "truncated".to_owned()),
        ExtractionOutcome::Unsupported => (false, format_known, "unsupported".to_owned()),
        ExtractionOutcome::Unreadable(_) => (false, format_known, "unreadable".to_owned()),
    };

    Ok(FixtureScan {
        findings,
        complete,
        format_matches,
        actual_format,
    })
}

fn compare_hits(expected: &[quality::Hit], actual: &[quality::Hit]) -> Vec<HitMismatch> {
    let mut counts: BTreeMap<quality::Hit, (usize, usize)> = BTreeMap::new();
    for hit in expected {
        counts.entry(hit.clone()).or_insert((0, 0)).0 += 1;
    }
    for hit in actual {
        counts.entry(hit.clone()).or_insert((0, 0)).1 += 1;
    }

    let mut mismatches = Vec::new();
    for (hit, (expected_count, actual_count)) in counts {
        if expected_count > actual_count {
            mismatches.push(HitMismatch {
                kind: MismatchKind::Missing,
                hit: hit.clone(),
                expected_count,
                actual_count,
                count: expected_count - actual_count,
            });
        } else if actual_count > expected_count {
            let extra = actual_count - expected_count;
            mismatches.push(HitMismatch {
                kind: MismatchKind::Extra,
                hit: hit.clone(),
                expected_count,
                actual_count,
                count: extra,
            });
            let duplicate = actual_count.saturating_sub(expected_count.max(1));
            if duplicate > 0 {
                mismatches.push(HitMismatch {
                    kind: MismatchKind::Duplicate,
                    hit,
                    expected_count,
                    actual_count,
                    count: duplicate,
                });
            }
        }
    }
    mismatches
}

fn hit_failures(
    set: &str,
    version: &str,
    expected: &[quality::Hit],
    actual: &[quality::Hit],
) -> Vec<Failure> {
    compare_hits(expected, actual)
        .into_iter()
        .map(|mismatch| Failure::Hit {
            set: set.to_owned(),
            version: version.to_owned(),
            kind: mismatch.kind,
            hit: mismatch.hit,
            expected_count: mismatch.expected_count,
            actual_count: mismatch.actual_count,
            count: mismatch.count,
        })
        .collect()
}

fn completeness_failure(
    set: &str,
    version: &str,
    fixture_id: &str,
    expected_complete: bool,
    actual_complete: bool,
) -> Option<Failure> {
    (expected_complete != actual_complete).then(|| Failure::Completeness {
        set: set.to_owned(),
        version: version.to_owned(),
        fixture_id: fixture_id.to_owned(),
        expected_complete,
        actual_complete,
    })
}

fn parse_expected_completeness(label: &str) -> Option<bool> {
    match label {
        "complete" => Some(true),
        "incomplete" => Some(false),
        _ => None,
    }
}

fn format_metric(value: Option<f64>) -> String {
    match value {
        Some(value) => format!("{:.2}%", value * 100.0),
        None => "N/A".to_owned(),
    }
}

fn print_report(set: &str, version: &str, report: &SetReport) {
    let analyzed = if report.fixtures == 0 {
        format!("{}/0 (N/A)", report.fully_analyzed)
    } else {
        let fraction = report.fully_analyzed as f64 / report.fixtures as f64;
        format!(
            "{}/{} ({})",
            report.fully_analyzed,
            report.fixtures,
            format_metric(Some(fraction))
        )
    };
    println!(
        "corpus set={set} version={version} manifests={} fixtures={} expected_findings={} \
         actual_findings={} analyzed={analyzed} incomplete_files={}",
        report.manifests,
        report.fixtures,
        report.expected_findings,
        report.actual_findings,
        report.fixtures.saturating_sub(report.fully_analyzed)
    );

    let scores = quality::score(&report.expected_hits, &report.actual_hits);
    for detector in ALL_DETECTORS {
        let counts = scores.get(detector).copied().unwrap_or_default();
        println!(
            "  detector={detector} tp={} fp={} fn={} precision={} recall={}",
            counts.tp,
            counts.fp,
            counts.fn_,
            format_metric(counts.precision()),
            format_metric(counts.recall())
        );
    }
}

#[test]
fn t09_corpus_quality_report_and_comparison() -> Result<(), Box<dyn Error>> {
    let workspace_root = labels::workspace_root()?;
    let manifests = discover_manifest_paths(&workspace_root)?;
    let scanner = build_scanner()?;
    let mut reports: BTreeMap<(String, String), SetReport> = BTreeMap::new();
    let mut failures = Vec::new();

    for manifest_name in manifests {
        let manifest_path = format!("{EXPECTED_RESULTS_DIR}/{manifest_name}");
        let corpus = labels::load_corpus(&manifest_path)
            .map_err(|_| format!("failed to load corpus manifest {manifest_name}"))?;
        let set = classify_set(&manifest_name);
        let version = corpus.corpus_version.clone();
        let report = reports
            .entry((set.to_owned(), version.clone()))
            .or_default();
        report.manifests += 1;

        for fixture in &corpus.fixtures {
            report.fixtures += 1;
            let scan = scan_fixture(&scanner, &workspace_root, fixture)?;

            let mut expected_hits = Vec::with_capacity(fixture.findings.len());
            for finding in &fixture.findings {
                if !ALL_DETECTORS.contains(&finding.detector.as_str()) {
                    failures.push(Failure::UnknownDetector {
                        set: set.to_owned(),
                        version: version.clone(),
                        fixture_id: fixture.id.clone(),
                        detector: finding.detector.clone(),
                    });
                }
                expected_hits.push(quality::Hit {
                    file_id: fixture.id.clone(),
                    detector: finding.detector.clone(),
                    start: finding.start,
                    end: finding.end,
                });
            }

            match parse_expected_completeness(fixture.expected_completeness.as_str()) {
                Some(expected_complete) => {
                    if let Some(failure) = completeness_failure(
                        set,
                        &version,
                        &fixture.id,
                        expected_complete,
                        scan.complete,
                    ) {
                        failures.push(failure);
                    }
                }
                None => failures.push(Failure::InvalidCompletenessLabel {
                    set: set.to_owned(),
                    version: version.clone(),
                    fixture_id: fixture.id.clone(),
                    label: fixture.expected_completeness.clone(),
                }),
            }

            if !scan.format_matches {
                failures.push(Failure::Format {
                    set: set.to_owned(),
                    version: version.clone(),
                    fixture_id: fixture.id.clone(),
                    expected_format: fixture.format.clone(),
                    actual_format: scan.actual_format,
                });
            }

            failures.extend(hit_failures(set, &version, &expected_hits, &scan.findings));

            report.expected_findings += expected_hits.len();
            report.actual_findings += scan.findings.len();
            if scan.complete {
                report.fully_analyzed += 1;
            }
            report.expected_hits.extend(expected_hits);
            report.actual_hits.extend(scan.findings);
        }
    }

    for ((set, version), report) in &reports {
        print_report(set, version, report);
    }

    if failures.is_empty() {
        println!("corpus quality result: PASS failures=0");
        Ok(())
    } else {
        println!("corpus quality result: FAIL failures={}", failures.len());
        for failure in &failures {
            println!("failure {}", failure.render());
        }
        Err(format!(
            "corpus quality comparison failed with {} failure(s)",
            failures.len()
        )
        .into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(file_id: &str, detector: &str, start: usize, end: usize) -> quality::Hit {
        quality::Hit {
            file_id: file_id.to_owned(),
            detector: detector.to_owned(),
            start,
            end,
        }
    }

    #[test]
    fn injected_missing_expected_finding_is_reported() {
        let expected = [hit("fixture-a", "dni", 3, 12)];
        let actual: [quality::Hit; 0] = [];

        let failures = hit_failures("development-v1", "0.1.0-dev", &expected, &actual);

        assert_eq!(failures.len(), 1);
        assert!(matches!(
            &failures[0],
            Failure::Hit {
                kind: MismatchKind::Missing,
                hit,
                expected_count: 1,
                actual_count: 0,
                count: 1,
                ..
            } if hit.file_id == "fixture-a"
                && hit.detector == "dni"
                && hit.start == 3
                && hit.end == 12
        ));
    }

    #[test]
    fn injected_extra_actual_finding_is_reported() {
        let expected: [quality::Hit; 0] = [];
        let actual = [hit("fixture-a", "email", 20, 36)];

        let failures = hit_failures("development-v1", "0.1.0-dev", &expected, &actual);

        assert_eq!(failures.len(), 1);
        assert!(matches!(
            &failures[0],
            Failure::Hit {
                kind: MismatchKind::Extra,
                hit,
                expected_count: 0,
                actual_count: 1,
                count: 1,
                ..
            } if hit.detector == "email" && hit.start == 20 && hit.end == 36
        ));
    }

    #[test]
    fn injected_shifted_span_is_reported_as_missing_and_extra() {
        let expected = [hit("fixture-a", "dni", 3, 12)];
        let actual = [hit("fixture-a", "dni", 4, 12)];

        let failures = hit_failures("development-v1", "0.1.0-dev", &expected, &actual);

        assert_eq!(failures.len(), 2);
        assert!(failures.iter().any(|failure| matches!(
            failure,
            Failure::Hit {
                kind: MismatchKind::Missing,
                hit,
                expected_count: 1,
                actual_count: 0,
                count: 1,
                ..
            } if hit.start == 3 && hit.end == 12
        )));
        assert!(failures.iter().any(|failure| matches!(
            failure,
            Failure::Hit {
                kind: MismatchKind::Extra,
                hit,
                expected_count: 0,
                actual_count: 1,
                count: 1,
                ..
            } if hit.start == 4 && hit.end == 12
        )));
    }

    #[test]
    fn injected_duplicate_actual_finding_is_reported() {
        let expected = [hit("fixture-a", "dni", 3, 12)];
        let actual = [
            hit("fixture-a", "dni", 3, 12),
            hit("fixture-a", "dni", 3, 12),
        ];

        let failures = hit_failures("development-v1", "0.1.0-dev", &expected, &actual);

        assert!(failures.iter().any(|failure| matches!(
            failure,
            Failure::Hit {
                kind: MismatchKind::Duplicate,
                hit,
                expected_count: 1,
                actual_count: 2,
                count: 1,
                ..
            } if hit.detector == "dni" && hit.start == 3 && hit.end == 12
        )));
        assert!(failures.iter().any(|failure| matches!(
            failure,
            Failure::Hit {
                kind: MismatchKind::Extra,
                count: 1,
                ..
            }
        )));
    }

    #[test]
    fn repeated_labels_and_hits_are_retained_by_multiplicity() {
        let repeated = [
            hit("fixture-a", "dni", 3, 12),
            hit("fixture-a", "dni", 3, 12),
        ];
        assert!(compare_hits(&repeated, &repeated).is_empty());

        let failures = hit_failures(
            "development-v1",
            "0.1.0-dev",
            &repeated,
            &[hit("fixture-a", "dni", 3, 12)],
        );
        assert_eq!(failures.len(), 1);
        assert!(matches!(
            &failures[0],
            Failure::Hit {
                kind: MismatchKind::Missing,
                expected_count: 2,
                actual_count: 1,
                count: 1,
                ..
            }
        ));
    }

    #[test]
    fn injected_completeness_mismatch_is_reported() {
        assert!(
            completeness_failure("development-v1", "0.1.0-dev", "fixture-a", true, true).is_none()
        );
        let failure = completeness_failure("development-v1", "0.1.0-dev", "fixture-a", true, false);
        assert!(matches!(
            failure,
            Some(Failure::Completeness {
                expected_complete: true,
                actual_complete: false,
                ..
            })
        ));
    }

    #[test]
    fn evaluation_versions_and_development_are_classified_separately() {
        let evaluation_v1 = classify_set("evaluation-v1.json");
        let evaluation_v2 = classify_set("evaluation-v2.json");
        let evaluation_v3 = classify_set("evaluation-v3.json");
        let development = classify_set("development-v1.json");

        assert_eq!(evaluation_v1, "evaluation-v1");
        assert_eq!(evaluation_v2, "evaluation-v2");
        assert_eq!(evaluation_v3, "evaluation-v3");
        assert_eq!(development, "development-v1");
        assert_ne!(evaluation_v1, evaluation_v2);
        assert_ne!(evaluation_v1, evaluation_v3);
        assert_ne!(evaluation_v1, development);
        assert_ne!(evaluation_v2, evaluation_v3);
        assert_ne!(evaluation_v2, development);
        assert_ne!(evaluation_v3, development);
        assert_eq!(classify_set("common.json"), "development-v1");
        assert_eq!(classify_set("t08-acceptance.json"), "development-v1");
    }

    #[test]
    fn negative_only_evaluation_reports_zero_counts_and_na_metrics() {
        let expected: [quality::Hit; 0] = [];
        let actual: [quality::Hit; 0] = [];

        assert!(
            hit_failures("evaluation-v3", "0.1.0", &expected, &actual).is_empty(),
            "negative-only evaluation must have no mismatches"
        );

        let scores = quality::score(&expected, &actual);
        for detector in ALL_DETECTORS {
            let counts = scores.get(detector).copied().unwrap_or_default();
            assert_eq!(counts.tp, 0, "unexpected TP for {detector}");
            assert_eq!(counts.fp, 0, "unexpected FP for {detector}");
            assert_eq!(counts.fn_, 0, "unexpected FN for {detector}");
            assert_eq!(
                format_metric(counts.precision()),
                "N/A",
                "unexpected precision for {detector}"
            );
            assert_eq!(
                format_metric(counts.recall()),
                "N/A",
                "unexpected recall for {detector}"
            );
        }

        let false_positive = [hit(
            "eval_v3_es_phone_negative_calibration_log",
            "es_phone",
            10,
            22,
        )];
        let failures = hit_failures("evaluation-v3", "0.1.0", &expected, &false_positive);
        assert_eq!(failures.len(), 1);
        assert!(matches!(
            &failures[0],
            Failure::Hit {
                set,
                version,
                kind: MismatchKind::Extra,
                hit,
                expected_count: 0,
                actual_count: 1,
                count: 1,
            } if set == "evaluation-v3"
                && version == "0.1.0"
                && hit.file_id == "eval_v3_es_phone_negative_calibration_log"
                && hit.detector == "es_phone"
                && hit.start == 10
                && hit.end == 22
        ));

        let scores = quality::score(&expected, &false_positive);
        for detector in ALL_DETECTORS {
            let counts = scores.get(detector).copied().unwrap_or_default();
            if detector == "es_phone" {
                assert_eq!(counts.tp, 0);
                assert_eq!(counts.fp, 1);
                assert_eq!(counts.fn_, 0);
                assert_eq!(format_metric(counts.precision()), "0.00%");
                assert_eq!(format_metric(counts.recall()), "N/A");
            } else {
                assert_eq!(counts.tp, 0);
                assert_eq!(counts.fp, 0);
                assert_eq!(counts.fn_, 0);
                assert_eq!(format_metric(counts.precision()), "N/A");
                assert_eq!(format_metric(counts.recall()), "N/A");
            }
        }
    }

    #[test]
    fn rendered_failures_use_only_safe_ids_offsets_and_counts() {
        let failure = Failure::Hit {
            set: "development-v1".to_owned(),
            version: "0.1.0-dev".to_owned(),
            kind: MismatchKind::Missing,
            hit: hit("fixture-a", "dni", 3, 12),
            expected_count: 1,
            actual_count: 0,
            count: 1,
        };
        let rendered = failure.render();
        assert_eq!(
            rendered,
            "kind=missing set=development-v1 version=0.1.0-dev fixture_id=fixture-a \
             detector=dni start=3 end=12 expected_count=1 actual_count=0 count=1"
        );
    }
}
