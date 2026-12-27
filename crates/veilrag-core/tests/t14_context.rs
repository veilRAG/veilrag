use veilrag_core::detectors::common::{EmailDetector, IbanDetector, PaymentCardDetector};
use veilrag_core::detectors::context::{
    BiometricDetector, EmploymentDetector, GeneticDetector, HealthDetector, UnionDetector,
};
use veilrag_core::detectors::spain::{
    CifDetector, DniDetector, NieDetector, NifDetector, NussDetector, SpainPhoneDetector,
};
use veilrag_core::policy::is_advisory;
use veilrag_core::{
    Detector, DetectorId, IncompleteReason, ScanBudget, ScanStatus, Scanner, Severity,
};

fn build_context_scanner(budget: ScanBudget) -> Result<Scanner, Box<dyn std::error::Error>> {
    Ok(Scanner::builder()
        .with_budget(budget)
        .register(HealthDetector)
        .register(UnionDetector)
        .register(GeneticDetector)
        .register(BiometricDetector)
        .register(EmploymentDetector)
        .build()?)
}

#[test]
fn all_19_bilingual_phrases_emit_exact_label_only_spans_and_low_severity()
-> Result<(), Box<dyn std::error::Error>> {
    let scanner = build_context_scanner(ScanBudget::default())?;

    let cases: &[(&str, &str)] = &[
        ("context_health", "diagnosis"),
        ("context_health", "medical condition"),
        ("context_health", "diagnóstico"),
        ("context_health", "condición médica"),
        ("context_union", "union membership"),
        ("context_union", "trade union membership"),
        ("context_union", "afiliación sindical"),
        ("context_genetic", "genetic test"),
        ("context_genetic", "genetic result"),
        ("context_genetic", "prueba genética"),
        ("context_genetic", "resultado genético"),
        ("context_biometric", "biometric template"),
        ("context_biometric", "biometric identifier"),
        ("context_biometric", "plantilla biométrica"),
        ("context_biometric", "identificador biométrico"),
        ("context_employment", "payroll"),
        ("context_employment", "salary"),
        ("context_employment", "nómina"),
        ("context_employment", "salario"),
    ];
    assert_eq!(cases.len(), 19);

    for &(expected_id, phrase) in cases {
        for sep in [":", "="] {
            let input = format!(" \t{phrase} \t{sep}\t synthetic-value-01 \t ");
            let report = scanner.scan(&input)?;
            assert!(report.is_complete(), "phrase={phrase:?} sep={sep:?}");
            assert_eq!(
                report.candidates_evaluated(),
                1,
                "phrase={phrase:?} sep={sep:?}"
            );
            assert_eq!(report.findings().len(), 1, "phrase={phrase:?} sep={sep:?}");

            let finding = report.findings()[0];
            assert_eq!(finding.detector_id().as_str(), expected_id);
            assert_eq!(finding.severity(), Severity::Low);
            assert!(is_advisory(finding.detector_id()));
            assert_eq!(finding.span().start(), 2);
            assert_eq!(finding.span().end(), 2 + phrase.len());
            assert_eq!(finding.span().slice(&input), Some(phrase));
        }
    }

    Ok(())
}

#[test]
fn restricted_case_folding_accepts_contracted_variants_and_rejects_uncontracted()
-> Result<(), Box<dyn std::error::Error>> {
    let scanner = build_context_scanner(ScanBudget::default())?;

    let accepted: &[(&str, &str)] = &[
        ("context_health", "DIAGNOSIS"),
        ("context_health", "dIaGnOsIs"),
        ("context_health", "Medical Condition"),
        ("context_health", "DIAGNÓSTICO"),
        ("context_health", "CONDICIÓN MÉDICA"),
        ("context_health", "CoNdIcIóN MéDiCa"),
        ("context_union", "Union Membership"),
        ("context_union", "TRADE UNION MEMBERSHIP"),
        ("context_union", "AFILIACIÓN SINDICAL"),
        ("context_genetic", "GENETIC TEST"),
        ("context_genetic", "Genetic Result"),
        ("context_genetic", "PRUEBA GENÉTICA"),
        ("context_genetic", "RESULTADO GENÉTICO"),
        ("context_biometric", "BIOMETRIC TEMPLATE"),
        ("context_biometric", "Biometric Identifier"),
        ("context_biometric", "PLANTILLA BIOMÉTRICA"),
        ("context_biometric", "IDENTIFICADOR BIOMÉTRICO"),
        ("context_employment", "PAYROLL"),
        ("context_employment", "Salary"),
        ("context_employment", "NÓMINA"),
        ("context_employment", "SALARIO"),
    ];

    for &(expected_id, label) in accepted {
        let input = format!("{label}: active");
        let report = scanner.scan(&input)?;
        assert!(report.is_complete(), "label={label:?}");
        assert_eq!(report.findings().len(), 1, "label={label:?}");
        assert_eq!(report.findings()[0].detector_id().as_str(), expected_id);
        assert_eq!(report.findings()[0].span().slice(&input), Some(label));
    }

    // Decomposed NFD accents, stripped accents, altered multiword spaces,
    // fullwidth/compatibility forms, and extra letters must never match.
    let rejected = [
        "diagno\u{0301}stico: asma",
        "DIAGNO\u{0301}STICO: asma",
        "condicio\u{0301}n me\u{0301}dica: asma",
        "no\u{0301}mina: 2000",
        "prueba gene\u{0301}tica: BRCA1",
        "diagnostico: asma",
        "condicion medica: asma",
        "afiliacion sindical: si",
        "prueba genetica: BRCA1",
        "resultado genetico: positivo",
        "plantilla biometrica: v1",
        "identificador biometrico: bio-1",
        "nomina: 2000",
        "nòmina: example",
        "medical  condition: asma",
        "medical\tcondition: asma",
        "medical\u{00A0}condition: asma",
        "\u{FF24}iagnosis: asthma",
        "d\u{0130}agnosis: asthma",
        "diagnosiss: asthma",
        "salary_band: L4",
        "salary2: 50000",
        "salary-: 50000",
        "salary;: 50000",
        "diagnosis\u{200B}: asthma",
    ];

    for input in rejected {
        let report = scanner.scan(input)?;
        assert!(report.is_complete(), "input={input:?}");
        assert_eq!(report.candidates_evaluated(), 0, "input={input:?}");
        assert!(report.findings().is_empty(), "input={input:?}");
    }

    Ok(())
}

#[test]
fn suppression_applies_only_to_entire_trimmed_values_under_contractual_folding()
-> Result<(), Box<dyn std::error::Error>> {
    let scanner = build_context_scanner(ScanBudget::default())?;

    let suppressed_values = [
        "none",
        "NONE",
        "  None \t",
        "no",
        "NO",
        "\tNo ",
        "ninguno",
        "NINGUNO",
        "ninguna",
        "Ninguna",
        "unknown",
        "UnKnOwN",
        "desconocido",
        "DESCONOCIDO",
        "desconocida",
        "Desconocida",
    ];

    for val in suppressed_values {
        let input = format!("diagnosis: {val}");
        let report = scanner.scan(&input)?;
        assert!(report.is_complete(), "val={val:?}");
        assert_eq!(report.candidates_evaluated(), 1, "val={val:?}");
        assert!(report.findings().is_empty(), "val={val:?}");
    }

    let non_suppressed_values = [
        "none.",
        "no known allergies",
        "ninguno registrado",
        "ninguna alergia",
        "unknown?",
        "desconocido (pendiente)",
        "\"none\"",
        "no\u{00A0}",
        "\u{FF2E}\u{FF2F}",
        "n\u{00F3}",
    ];

    for val in non_suppressed_values {
        let input = format!("diagnosis: {val}");
        let report = scanner.scan(&input)?;
        assert!(report.is_complete(), "val={val:?}");
        assert_eq!(report.candidates_evaluated(), 1, "val={val:?}");
        assert_eq!(report.findings().len(), 1, "val={val:?}");
        assert_eq!(report.findings()[0].span().slice(&input), Some("diagnosis"));
    }

    Ok(())
}

#[test]
fn bare_labels_and_right_boundaries_charge_immediately_and_propagate_budget_stop()
-> Result<(), Box<dyn std::error::Error>> {
    let scanner = build_context_scanner(ScanBudget::default())?;

    // Every recognized whole-label right boundary charges once even without emitting.
    for non_emitting in [
        "salary",
        "salary\n",
        "salary\r\n",
        "salary   ",
        "salary\t",
        "salary:",
        "salary=",
        "salary:   \t ",
        "salary extra: 50000",
        "salary is confidential",
        "  \tsalary",
    ] {
        let report = scanner.scan(non_emitting)?;
        assert!(report.is_complete(), "input={non_emitting:?}");
        assert_eq!(report.candidates_evaluated(), 1, "input={non_emitting:?}");
        assert!(report.findings().is_empty(), "input={non_emitting:?}");
    }

    // Zero candidate budget stops immediately on bare salary.
    let zero_budget = build_context_scanner(ScanBudget::new(0, 10))?;
    let report = zero_budget.scan("salary")?;
    assert_eq!(
        report.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(report.candidates_evaluated(), 0);
    assert!(report.findings().is_empty());

    // Candidate budget of 1 is consumed by bare salary, suppressed value, CR-invalid line,
    // or over-cap line before a following valid line can run.
    let one_candidate = build_context_scanner(ScanBudget::new(1, 10))?;
    let over_value_cap = format!("salary: {}\nsalary: 50000", "a".repeat(65));
    for input in [
        "salary\nsalary: 50000",
        "salary: none\nsalary: 50000",
        "salary: 50000\r\r\nsalary: 60000",
        "salary: 50000\rfoo\nsalary: 60000",
        over_value_cap.as_str(),
    ] {
        let report = one_candidate.scan(input)?;
        assert_eq!(
            report.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted),
            "input={input:?}"
        );
        assert_eq!(report.candidates_evaluated(), 1, "input={input:?}");
        assert!(report.findings().is_empty(), "input={input:?}");
    }

    // Result budget stops after retaining the first finding.
    let one_result = build_context_scanner(ScanBudget::new(10, 1))?;
    let report = one_result.scan("salary: 50000\npayroll: monthly")?;
    assert_eq!(
        report.status(),
        ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
    );
    assert_eq!(report.candidates_evaluated(), 2);
    assert_eq!(report.findings().len(), 1);
    assert_eq!(report.findings()[0].span().as_range(), 0..6);

    let mut session = one_result.scan_session();
    assert_eq!(session.scan_segment("salary: example")?.findings().len(), 1);
    for input in ["payroll: example", "salary: example"] {
        let report = session.scan_segment(input)?;
        assert_eq!(
            report.status(),
            ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
        );
        assert_eq!(report.candidates_evaluated(), 2);
        assert!(report.findings().is_empty());
    }

    Ok(())
}

#[test]
fn line_endings_and_lone_cr_invalidation_preserve_charging_and_subsequent_lines()
-> Result<(), Box<dyn std::error::Error>> {
    let scanner = build_context_scanner(ScanBudget::default())?;

    // Clean CRLF and LF lines both emit exact spans.
    let clean = "diagnosis: asthma\r\nsalary: 50000\npayroll: monthly\r\n";
    let report = scanner.scan(clean)?;
    assert!(report.is_complete());
    assert_eq!(report.candidates_evaluated(), 3);
    let hits: Vec<(&str, Option<&str>)> = report
        .findings()
        .iter()
        .map(|f| (f.detector_id().as_str(), f.span().slice(clean)))
        .collect();
    assert_eq!(
        hits,
        vec![
            ("context_health", Some("diagnosis")),
            ("context_employment", Some("salary")),
            ("context_employment", Some("payroll")),
        ]
    );

    // Remaining CR invalidates only its line; recognized candidates still charge,
    // and subsequent LF-delimited lines still match.
    let cr_cases = [
        "salary: 50000\r\r\npayroll: monthly",
        "salary: 50\r000\npayroll: monthly",
        "salary \r: 50000\npayroll: monthly",
        "salary: \r50000\npayroll: monthly",
        "salary: 50000 \r \npayroll: monthly",
    ];
    for input in cr_cases {
        let report = scanner.scan(input)?;
        assert!(report.is_complete(), "input={input:?}");
        assert_eq!(report.candidates_evaluated(), 2, "input={input:?}");
        assert_eq!(report.findings().len(), 1, "input={input:?}");
        assert_eq!(report.findings()[0].span().slice(input), Some("payroll"));
    }

    // Trailing lone CR without LF invalidates its line and still charges.
    let trailing_cr = scanner.scan("salary: 50000\r")?;
    assert!(trailing_cr.is_complete());
    assert_eq!(trailing_cr.candidates_evaluated(), 1);
    assert!(trailing_cr.findings().is_empty());

    // Lone CR does not act as a line separator or a whole-label right boundary.
    let mid_cr = scanner.scan("note\rdiagnosis: asthma")?;
    assert!(mid_cr.is_complete());
    assert_eq!(mid_cr.candidates_evaluated(), 0);
    assert!(mid_cr.findings().is_empty());

    let cr_after_label = scanner.scan("salary\r: 50000")?;
    assert!(cr_after_label.is_complete());
    assert_eq!(cr_after_label.candidates_evaluated(), 0);
    assert!(cr_after_label.findings().is_empty());

    Ok(())
}

#[test]
fn bom_and_non_ascii_whitespace_block_first_label_while_later_lines_match()
-> Result<(), Box<dyn std::error::Error>> {
    let scanner = build_context_scanner(ScanBudget::default())?;

    let bom_input = "\u{FEFF}diagnosis: asthma\nmedical condition: diabetes";
    let report = scanner.scan(bom_input)?;
    assert!(report.is_complete());
    assert_eq!(report.candidates_evaluated(), 1);
    assert_eq!(report.findings().len(), 1);
    let expected_start = "\u{FEFF}diagnosis: asthma\n".len();
    let expected_end = expected_start + "medical condition".len();
    assert_eq!(
        report.findings()[0].span().as_range(),
        expected_start..expected_end
    );
    assert_eq!(
        report.findings()[0].span().slice(bom_input),
        Some("medical condition")
    );

    // Leading space + BOM, NBSP, vertical tab, and form feed also block the first label.
    for prefix in [" \u{FEFF}", "\u{00A0}", "\u{000B}", "\u{000C}"] {
        let input = format!("{prefix}salary: 50000\r\nsalary: 60000");
        let report = scanner.scan(&input)?;
        assert!(report.is_complete(), "prefix={prefix:?}");
        assert_eq!(report.candidates_evaluated(), 1, "prefix={prefix:?}");
        assert_eq!(report.findings().len(), 1, "prefix={prefix:?}");
        assert_eq!(report.findings()[0].span().slice(&input), Some("salary"));
        assert!(report.findings()[0].span().start() > prefix.len());
    }

    Ok(())
}

#[test]
fn value_and_candidate_byte_caps_enforced_at_minus_one_exact_and_plus_one()
-> Result<(), Box<dyn std::error::Error>> {
    let scanner = build_context_scanner(ScanBudget::default())?;

    // ASCII trimmed value byte cap: 63, 64 accepted; 65 rejected.
    for (len, should_match) in [(1, true), (63, true), (64, true), (65, false)] {
        let input = format!("salary: {}   \t ", "a".repeat(len));
        let report = scanner.scan(&input)?;
        assert!(report.is_complete(), "len={len}");
        assert_eq!(report.candidates_evaluated(), 1, "len={len}");
        assert_eq!(
            report.findings().len(),
            usize::from(should_match),
            "len={len}"
        );
    }

    // Multibyte UTF-8 value byte cap: 32 * 'é' = 64 bytes accepted; +1 byte rejected.
    let mb_exact = format!("diagnosis: {}", "é".repeat(32));
    let mb_over = format!("diagnosis: {}a", "é".repeat(32));
    assert_eq!(scanner.scan(&mb_exact)?.findings().len(), 1);
    let over_report = scanner.scan(&mb_over)?;
    assert_eq!(over_report.candidates_evaluated(), 1);
    assert!(over_report.findings().is_empty());

    // Complete candidate byte cap (128 bytes inclusive), excluding leading indent and trailing spaces.
    // "identificador biométrico" is 25 UTF-8 bytes; ": " is 2 bytes; value is 64 bytes -> 91 bytes.
    // Adding 36, 37, 38 spaces between label and separator yields 127, 128, 129 bytes.
    for (gap, should_match) in [(36, true), (37, true), (38, false)] {
        let indent = " \t".repeat(100);
        let label = "identificador biométrico";
        let trailing = " \t".repeat(100);
        let input = format!(
            "{indent}{label}{}: {}{trailing}",
            " ".repeat(gap),
            "v".repeat(64)
        );
        let report = scanner.scan(&input)?;
        assert!(report.is_complete(), "gap={gap}");
        assert_eq!(report.candidates_evaluated(), 1, "gap={gap}");
        assert_eq!(
            report.findings().len(),
            usize::from(should_match),
            "gap={gap}"
        );
        if should_match {
            assert_eq!(
                report.findings()[0].span().as_range(),
                indent.len()..(indent.len() + label.len())
            );
            assert_eq!(report.findings()[0].span().slice(&input), Some(label));
        }
    }

    Ok(())
}

#[test]
fn validated_segments_admit_embedded_lf_crlf_without_inferring_cross_segment_pairs()
-> Result<(), Box<dyn std::error::Error>> {
    let scanner = build_context_scanner(ScanBudget::default())?;
    let mut session = scanner.scan_session();

    // Unpaired key and value segments never join into a synthetic pair.
    let key_seg = session.scan_segment("diagnosis")?;
    assert!(key_seg.is_complete());
    assert_eq!(key_seg.candidates_evaluated(), 1);
    assert!(key_seg.findings().is_empty());

    let val_seg = session.scan_segment("asthma")?;
    assert!(val_seg.is_complete());
    assert_eq!(val_seg.candidates_evaluated(), 1);
    assert!(val_seg.findings().is_empty());

    // A single validated segment independently admits embedded LF and CRLF line starts.
    let multiline = "header note\ndiagnosis: asthma\r\n  salario = 42000";
    let multi_report = session.scan_segment(multiline)?;
    assert!(multi_report.is_complete());
    assert_eq!(multi_report.candidates_evaluated(), 3);
    let hits: Vec<(&str, Option<&str>)> = multi_report
        .findings()
        .iter()
        .map(|f| (f.detector_id().as_str(), f.span().slice(multiline)))
        .collect();
    assert_eq!(
        hits,
        vec![
            ("context_health", Some("diagnosis")),
            ("context_employment", Some("salario")),
        ]
    );

    Ok(())
}

#[test]
fn mid_line_mentions_and_unrelated_neighbors_do_not_match() -> Result<(), Box<dyn std::error::Error>>
{
    let scanner = build_context_scanner(ScanBudget::default())?;

    let prose = "\
employee_id: 42
department: engineering
note: diagnosis: asthma
# medical condition: diabetes
- salary: 50000
discussion about union membership: informal
  salary: diagnosis: example
location: Madrid
";
    let report = scanner.scan(prose)?;
    assert!(report.is_complete());
    assert_eq!(report.candidates_evaluated(), 1);
    assert_eq!(report.findings().len(), 1);
    assert_eq!(
        report.findings()[0].detector_id().as_str(),
        "context_employment"
    );
    assert_eq!(report.findings()[0].span().slice(prose), Some("salary"));

    Ok(())
}

#[test]
fn benign_large_input_and_privacy_never_expose_candidate_values()
-> Result<(), Box<dyn std::error::Error>> {
    let scanner = build_context_scanner(ScanBudget::default())?;

    // Large benign single line (~1 MiB) and large multi-line benign text.
    let large_single = "benign_field=value ".repeat(60_000);
    let single_report = scanner.scan(&large_single)?;
    assert!(single_report.is_complete());
    assert_eq!(single_report.candidates_evaluated(), 0);
    assert!(single_report.findings().is_empty());

    let large_over_cap = format!("diagnosis: {}", "z".repeat(200_000));
    let over_report = scanner.scan(&large_over_cap)?;
    assert!(over_report.is_complete());
    assert_eq!(over_report.candidates_evaluated(), 1);
    assert!(over_report.findings().is_empty());

    // Privacy check: candidate values never appear in spans or Debug output.
    let secret_value = "SYNTH_T14_VALUE_MARKER_98765";
    let input = format!("diagnosis: {secret_value}");
    let report = scanner.scan(&input)?;
    assert!(report.is_complete());
    assert_eq!(report.findings().len(), 1);
    assert_eq!(report.findings()[0].span().slice(&input), Some("diagnosis"));

    let report_debug = format!("{report:?}");
    let report_alt_debug = format!("{report:#?}");
    let scanner_debug = format!("{scanner:?}");
    assert!(!report_debug.contains(secret_value));
    assert!(!report_alt_debug.contains(secret_value));
    assert!(!scanner_debug.contains(secret_value));

    Ok(())
}

#[test]
fn policy_is_advisory_matches_exact_five_contracted_context_ids()
-> Result<(), Box<dyn std::error::Error>> {
    let advisory_ids = [
        HealthDetector.id(),
        UnionDetector.id(),
        GeneticDetector.id(),
        BiometricDetector.id(),
        EmploymentDetector.id(),
    ];
    for id in advisory_ids {
        assert!(is_advisory(id), "expected advisory: {id}");
    }

    let non_advisory_ids = [
        DniDetector.id(),
        NieDetector.id(),
        NifDetector.id(),
        CifDetector.id(),
        NussDetector.id(),
        SpainPhoneDetector.id(),
        EmailDetector.id(),
        IbanDetector.id(),
        PaymentCardDetector.id(),
        DetectorId::new("secret_openai")?,
        DetectorId::new("secret_anthropic")?,
        DetectorId::new("secret_aws_access_key_id")?,
        DetectorId::new("secret_stripe")?,
        DetectorId::new("secret_github")?,
        DetectorId::new("secret_jwt")?,
        DetectorId::new("secret_pem_private_key")?,
        DetectorId::new("secret_connection_string")?,
        DetectorId::new("context_other")?,
        DetectorId::new("context_health_extra")?,
    ];
    for id in non_advisory_ids {
        assert!(!is_advisory(id), "expected non-advisory: {id}");
    }

    Ok(())
}
