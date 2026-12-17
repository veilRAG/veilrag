#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "../../veilrag-core/tests/common/mod.rs"]
mod labels;

use std::collections::BTreeSet;
use std::error::Error;

use veilrag_core::detectors::common::{EmailDetector, IbanDetector, PaymentCardDetector};
use veilrag_core::detectors::spain::{
    CifDetector, DniDetector, NieDetector, NifDetector, NussDetector, SpainPhoneDetector,
};
use veilrag_core::{ScanStatus, Scanner, Severity, Span};
use veilrag_extract::{
    ExtractionConfig, ExtractionOutcome, StructuredError, StructuredFormat, StructuredLimit,
    StructuredSegment, extract_file, parse_structured,
};

const ACCEPTANCE_LABELS: &str = "tests/corpus/expected-results/t08-acceptance.json";
const ESCAPED_JSON_SOURCE: &str = r"\u0031\u0032\u0033\u0034\u0035\u0036\u0037\u0038\u005A";
const REQUIRED_STRUCTURED_FIXTURES: &[&str] = &[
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
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct MappedFinding {
    start: usize,
    end: usize,
    detector: String,
    severity: Severity,
}

struct PipelineResult {
    findings: Vec<MappedFinding>,
    parse_result: Result<(), StructuredError>,
    session_status: ScanStatus,
    segments: usize,
}

fn expected_severity(detector: &str) -> Result<Severity, Box<dyn Error>> {
    match detector {
        "dni" | "nie" | "nif" | "nuss" => Ok(Severity::High),
        "cif" | "email" | "es_phone" => Ok(Severity::Medium),
        "iban" | "payment_card" => Ok(Severity::Critical),
        other => Err(format!("unexpected detector label: {other}").into()),
    }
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

fn scan_structured_source(
    scanner: &Scanner,
    source: &str,
    format: StructuredFormat,
) -> PipelineResult {
    let mut session = scanner.scan_session();
    let mut findings = Vec::new();
    let mut segments = 0usize;
    let parse_result = {
        let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
            segments += 1;
            let report = match session.scan_segment(segment.as_str()) {
                Ok(report) => report,
                Err(_) => return Err(StructuredError::ConsumerStopped),
            };
            let mut mapped = Vec::with_capacity(report.findings().len());
            for finding in report.findings() {
                let Some(original) = segment.map_range(finding.span().as_range()) else {
                    return Err(StructuredError::InvalidMapping);
                };
                if Span::new(source, original.start, original.end).is_err() {
                    return Err(StructuredError::InvalidMapping);
                }
                mapped.push(MappedFinding {
                    start: original.start,
                    end: original.end,
                    detector: finding.detector_id().as_str().to_owned(),
                    severity: finding.severity(),
                });
            }
            findings.extend(mapped);
            if report.is_complete() {
                Ok(())
            } else {
                Err(StructuredError::ConsumerStopped)
            }
        };
        parse_structured(format, source, false, &mut consumer)
    };
    PipelineResult {
        findings,
        parse_result,
        session_status: session.status(),
        segments,
    }
}

#[test]
fn t08_structured_fixtures_match_original_labels_through_public_pipeline()
-> Result<(), Box<dyn Error>> {
    let corpus = labels::load_corpus(ACCEPTANCE_LABELS)?;
    assert_eq!(corpus.corpus_version, "0.1.0-dev");
    let workspace_root = labels::workspace_root()?;
    let scanner = build_scanner()?;
    let mut seen_ids = BTreeSet::new();
    let mut structured_fixtures = 0usize;
    let mut complete_fixtures = 0usize;
    let mut incomplete_fixtures = 0usize;

    for fixture in &corpus.fixtures {
        let expected_format = match fixture.format.as_str() {
            "csv" => StructuredFormat::Csv,
            "json" => StructuredFormat::Json,
            "env" => StructuredFormat::Dotenv,
            "md" | "txt" => continue,
            other => return Err(format!("unexpected fixture format label: {other}").into()),
        };
        structured_fixtures += 1;
        seen_ids.insert(fixture.id.as_str());

        let fixture_path = workspace_root.join(&fixture.path);
        let outcome = extract_file(&fixture_path, ExtractionConfig::default());
        let (text, format) = match outcome {
            ExtractionOutcome::Structured { text, format } => (text, format),
            other => {
                return Err(format!(
                    "structured fixture did not extract as Structured: fixture={} outcome={other}",
                    fixture.id
                )
                .into());
            }
        };
        assert_eq!(
            format, expected_format,
            "extraction format mismatch fixture={}",
            fixture.id
        );
        let source = text.as_str();
        let pipeline = scan_structured_source(&scanner, source, format);
        assert_eq!(
            pipeline.session_status,
            ScanStatus::Complete,
            "scanner session did not complete fixture={}",
            fixture.id
        );
        assert!(
            pipeline.segments > 0,
            "structured pipeline emitted no segments fixture={}",
            fixture.id
        );

        let expected_complete = match fixture.expected_completeness.as_str() {
            "complete" => true,
            "incomplete" => false,
            other => return Err(format!("unexpected completeness label: {other}").into()),
        };
        let actual_complete =
            pipeline.parse_result.is_ok() && pipeline.session_status == ScanStatus::Complete;
        assert_eq!(
            actual_complete, expected_complete,
            "completeness mismatch fixture={} parse_result={:?}",
            fixture.id, pipeline.parse_result
        );
        if expected_complete {
            assert_eq!(
                pipeline.parse_result,
                Ok(()),
                "complete fixture returned parse error fixture={}",
                fixture.id
            );
            complete_fixtures += 1;
        } else {
            let expected_error = match fixture.id.as_str() {
                "csv_malformed_partial" | "json_malformed_partial" | "dotenv_malformed_partial" => {
                    StructuredError::Syntax
                }
                "json_nesting_limit" => StructuredError::Limit(StructuredLimit::JsonDepth),
                other => {
                    return Err(format!("missing expected error mapping fixture={other}").into());
                }
            };
            assert_eq!(
                pipeline.parse_result,
                Err(expected_error),
                "incomplete fixture error mismatch fixture={}",
                fixture.id
            );
            incomplete_fixtures += 1;
        }

        let mut actual = pipeline.findings;
        actual.sort();
        let mut expected = Vec::with_capacity(fixture.findings.len());
        for finding in &fixture.findings {
            expected.push(MappedFinding {
                start: finding.start,
                end: finding.end,
                detector: finding.detector.clone(),
                severity: expected_severity(&finding.detector)?,
            });
            let span = Span::new(source, finding.start, finding.end)?;
            assert!(
                span.slice(source).is_some(),
                "label span does not slice fixture={} detector={}",
                fixture.id,
                finding.detector
            );
        }
        expected.sort();
        assert_eq!(
            actual, expected,
            "mapped finding mismatch fixture={}",
            fixture.id
        );

        if fixture.id == "json_nested_keys_values_numbers" {
            let escaped = actual
                .iter()
                .find(|finding| {
                    finding.detector == "dni" && finding.start == 166 && finding.end == 220
                })
                .ok_or("missing escaped JSON label finding")?;
            assert_eq!(
                Span::new(source, escaped.start, escaped.end)?.slice(source),
                Some(ESCAPED_JSON_SOURCE),
                "escaped JSON finding did not map to its whole original escape"
            );
        }
        if matches!(
            fixture.id.as_str(),
            "csv_isolated_fields" | "json_isolated_fields"
        ) {
            assert!(
                actual.is_empty(),
                "cross-field fixture emitted a finding fixture={}",
                fixture.id
            );
        }
    }

    assert_eq!(structured_fixtures, 13);
    assert_eq!(complete_fixtures, 9);
    assert_eq!(incomplete_fixtures, 4);
    for required in REQUIRED_STRUCTURED_FIXTURES {
        assert!(
            seen_ids.contains(required),
            "structured fixture coverage missing fixture={required}"
        );
    }
    Ok(())
}
