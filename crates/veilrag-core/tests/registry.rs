#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use veilrag_core::detectors::common::OpenAiDetector;
use veilrag_core::policy::is_advisory;
use veilrag_core::registry::{
    BUILTIN_DETECTOR_COUNT, BuiltinDetector, builtin_metadata, builtin_scanner, is_builtin,
    register_builtins,
};
use veilrag_core::{
    DetectorId, IncompleteReason, RegistrationError, ScanBudget, ScanStatus, Scanner, Severity,
};

#[test]
fn registry_metadata_matches_scanner_detectors_and_policy_without_drift()
-> Result<(), Box<dyn Error>> {
    let scanner = builtin_scanner(ScanBudget::default())?;
    let scanner_meta: Vec<_> = scanner.detectors().collect();
    assert_eq!(scanner_meta.len(), 22);
    assert_eq!(scanner_meta.len(), BUILTIN_DETECTOR_COUNT);
    assert_eq!(scanner_meta.as_slice(), builtin_metadata());

    let mut advisory_ids = Vec::new();
    let mut secret_ids = Vec::new();
    let mut legacy_ids = Vec::new();

    for (idx, meta) in scanner_meta.iter().enumerate() {
        let builtin = BuiltinDetector::from_id(meta.id())
            .ok_or_else(|| format!("missing builtin for {}", meta.id()))?;
        assert_eq!(builtin.index(), idx);
        assert_eq!(builtin.id(), meta.id());
        assert_eq!(builtin.severity(), meta.severity());
        assert!(is_builtin(meta.id()));
        assert_eq!(builtin.is_advisory(), is_advisory(meta.id()));

        if builtin.is_advisory() {
            assert_eq!(meta.severity(), Severity::Low);
            advisory_ids.push(meta.id().as_str());
        } else if meta.id().as_str().starts_with("secret_") {
            secret_ids.push(meta.id().as_str());
        } else {
            legacy_ids.push(meta.id().as_str());
        }
    }

    assert_eq!(
        legacy_ids,
        vec![
            "cif",
            "dni",
            "email",
            "es_phone",
            "iban",
            "nie",
            "nif",
            "nuss",
            "payment_card",
        ]
    );
    assert_eq!(
        secret_ids,
        vec![
            "secret_anthropic",
            "secret_aws_access_key_id",
            "secret_connection_string",
            "secret_github",
            "secret_jwt",
            "secret_openai",
            "secret_pem_private_key",
            "secret_stripe",
        ]
    );
    assert_eq!(
        advisory_ids,
        vec![
            "context_biometric",
            "context_employment",
            "context_genetic",
            "context_health",
            "context_union",
        ]
    );

    for unknown in ["custom_id", "secret_custom", "context_custom", "jwt"] {
        let id = DetectorId::new(unknown)?;
        assert!(!is_builtin(id));
        assert_eq!(BuiltinDetector::from_id(id), None);
    }

    Ok(())
}

#[test]
fn registry_detects_every_one_of_the_22_builtin_detectors_with_exact_spans()
-> Result<(), Box<dyn Error>> {
    let openai = format!("sk-proj-{}", "a".repeat(48));
    let anthropic = format!("sk-ant-api03-{}", "b".repeat(80));
    let aws = "AKIAABCDEFGHIJKLMNOP";
    let stripe = format!("sk_test_{}", "c".repeat(24));
    let github = format!("ghp_{}", "d".repeat(36));
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123456";
    let pem = "-----BEGIN PRIVATE KEY-----\nQUJDREVGR0hJSktMTU5P\n-----END PRIVATE KEY-----";
    let conn = "postgres://user:pass@example.com/app";

    let samples: [(&str, String); 22] = [
        ("cif", "CIF A12345674".to_string()),
        ("dni", "DNI 12345678Z".to_string()),
        ("email", "alice@example.com".to_string()),
        ("es_phone", "+34 612 345 678".to_string()),
        ("iban", "ES91 2100 0418 4502 0005 1332".to_string()),
        ("nie", "NIE X1234567L".to_string()),
        ("nif", "NIF K1234567L".to_string()),
        ("nuss", "28 12345678 40".to_string()),
        ("payment_card", "4532 0151 1283 0366".to_string()),
        ("secret_openai", openai),
        ("secret_anthropic", anthropic),
        ("secret_aws_access_key_id", aws.to_string()),
        ("secret_stripe", stripe),
        ("secret_github", github),
        ("secret_jwt", jwt.to_string()),
        ("secret_pem_private_key", pem.to_string()),
        ("secret_connection_string", conn.to_string()),
        ("context_health", "diagnosis: synthetic sample".to_string()),
        (
            "context_union",
            "union membership: synthetic sample".to_string(),
        ),
        (
            "context_genetic",
            "genetic test: synthetic sample".to_string(),
        ),
        (
            "context_biometric",
            "biometric template: synthetic sample".to_string(),
        ),
        ("context_employment", "salary: synthetic sample".to_string()),
    ];

    let scanner = builtin_scanner(ScanBudget::default())?;
    let mut observed_ids = BTreeSet::new();

    for (expected_id, text) in &samples {
        let report = scanner.scan(text)?;
        assert!(report.is_complete(), "id={expected_id}");
        let matching: Vec<_> = report
            .findings()
            .iter()
            .filter(|finding| finding.detector_id().as_str() == *expected_id)
            .collect();
        assert_eq!(
            matching.len(),
            1,
            "expected exactly one {expected_id} finding"
        );
        let finding = matching[0];
        let builtin = BuiltinDetector::from_id(finding.detector_id())
            .ok_or_else(|| format!("unregistered id {}", finding.detector_id()))?;
        assert_eq!(finding.severity(), builtin.severity());
        assert!(finding.span().validate(text).is_ok());
        observed_ids.insert(*expected_id);
    }

    assert_eq!(observed_ids.len(), BUILTIN_DETECTOR_COUNT);
    Ok(())
}

#[test]
fn registry_preserves_canonical_order_for_overlapping_and_repeated_findings()
-> Result<(), Box<dyn Error>> {
    let scanner = builtin_scanner(ScanBudget::default())?;
    let input = "salary: postgres://user:pass@example.com/example\npayroll: sample\n";
    let report = scanner.scan(input)?;
    assert!(report.is_complete());

    let observed: Vec<(&str, usize, usize, Severity, Option<&str>)> = report
        .findings()
        .iter()
        .map(|f| {
            (
                f.detector_id().as_str(),
                f.span().start(),
                f.span().end(),
                f.severity(),
                f.span().slice(input),
            )
        })
        .collect();

    assert_eq!(
        observed,
        vec![
            ("context_employment", 0, 6, Severity::Low, Some("salary")),
            (
                "secret_connection_string",
                8,
                48,
                Severity::Critical,
                Some("postgres://user:pass@example.com/example"),
            ),
            ("email", 24, 40, Severity::Medium, Some("pass@example.com"),),
            ("context_employment", 49, 56, Severity::Low, Some("payroll")),
        ]
    );

    // Repeating the scan produces byte-for-byte identical findings.
    let second = scanner.scan(input)?;
    assert_eq!(report, second);
    Ok(())
}

#[test]
fn registry_shares_cumulative_candidate_and_result_budgets_across_detectors_and_segments()
-> Result<(), Box<dyn Error>> {
    // Result budget shared across isolated segments of different detector families.
    let result_scanner = builtin_scanner(ScanBudget::new(100, 2))?;
    let mut session = result_scanner.scan_session();

    let s1 = session.scan_segment("salary: synthetic")?;
    assert!(s1.is_complete());
    assert_eq!(s1.findings().len(), 1);
    assert_eq!(
        s1.findings()[0].detector_id().as_str(),
        "context_employment"
    );

    let s2 = session.scan_segment("AKIAABCDEFGHIJKLMNOP")?;
    assert!(s2.is_complete());
    assert_eq!(s2.findings().len(), 1);
    assert_eq!(
        s2.findings()[0].detector_id().as_str(),
        "secret_aws_access_key_id"
    );

    let s3 = session.scan_segment("ID 12345678Z")?;
    assert_eq!(
        s3.status(),
        ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
    );
    assert!(s3.findings().is_empty());
    assert_eq!(session.results_recorded(), 2);

    // Candidate budget shared across segments (including rejected candidates).
    let candidate_scanner = builtin_scanner(ScanBudget::new(2, 100))?;
    let mut cand_session = candidate_scanner.scan_session();

    let c1 = cand_session.scan_segment("salary: none")?; // 1 candidate, suppressed (0 findings)
    assert!(c1.is_complete());
    assert!(c1.findings().is_empty());
    assert_eq!(c1.candidates_evaluated(), 1);

    let c2 = cand_session.scan_segment("diagnosis: sample")?; // 2nd candidate, 1 finding
    assert!(c2.is_complete());
    assert_eq!(c2.findings().len(), 1);
    assert_eq!(c2.candidates_evaluated(), 2);

    let c3 = cand_session.scan_segment("ID 12345678Z")?; // 3rd candidate exceeds budget
    assert_eq!(
        c3.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
    );
    assert!(c3.findings().is_empty());
    assert_eq!(cand_session.candidates_evaluated(), 2);

    Ok(())
}

#[test]
fn register_builtins_detects_duplicate_secret_detector() {
    let duplicate = register_builtins(Scanner::builder())
        .register(OpenAiDetector)
        .build();
    assert_eq!(
        duplicate.err(),
        Some(RegistrationError::DuplicateDetector(OpenAiDetector::ID))
    );
}
