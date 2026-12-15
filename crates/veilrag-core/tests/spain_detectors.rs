mod common;

use std::error::Error;

use common::{SplitMix64, load_dni_corpus, read_workspace_fixture};
use veilrag_core::detectors::spain::{
    DniDetector, NieDetector, dni_check_letter, find_dni_candidates, find_nie_candidates,
    nie_check_letter, normalize_nie_prefix,
};
use veilrag_core::{
    Finding, IncompleteReason, ScanBudget, ScanReport, ScanStatus, Scanner, Severity, Span,
};

/// Independent reference table for Spanish mod-23 check letters (excludes I, Ñ, O, U).
const MOD23_REFERENCE: &[u8; 23] = b"TRWAGMYFPDXBNJZSQVHLCKE";

fn ref_mod23_letter(number: u32) -> char {
    MOD23_REFERENCE[(number % 23) as usize] as char
}

fn build_combined_scanners(
    budget: Option<ScanBudget>,
) -> Result<(Scanner, Scanner), Box<dyn Error>> {
    let mut dn = Scanner::builder();
    let mut nd = Scanner::builder();
    if let Some(limit) = budget {
        dn = dn.with_budget(limit);
        nd = nd.with_budget(limit);
    }
    let scanner_dn = dn.register(DniDetector).register(NieDetector).build()?;
    let scanner_nd = nd.register(NieDetector).register(DniDetector).build()?;
    Ok((scanner_dn, scanner_nd))
}

fn scan_combined_invariant(
    scanner_dn: &Scanner,
    scanner_nd: &Scanner,
    input: &str,
) -> Result<ScanReport, Box<dyn Error>> {
    let report_dn = scanner_dn.scan(input)?;
    let report_nd = scanner_nd.scan(input)?;
    assert_eq!(
        report_dn, report_nd,
        "opposite registration orders produced different scan reports"
    );
    Ok(report_dn)
}

// ---------------------------------------------------------------------------
// T03.1 + T03.4 — DNI corpus integration test
// ---------------------------------------------------------------------------

#[test]
fn t03_4_dni_corpus_matches_expectations() -> Result<(), Box<dyn Error>> {
    let corpus = load_dni_corpus()?;
    assert!(!corpus.corpus_version.is_empty());

    let fixture_ids: Vec<&str> = corpus
        .fixtures
        .iter()
        .map(|fixture| fixture.id.as_str())
        .collect();
    assert_eq!(
        fixture_ids,
        vec!["dni_valid", "dni_wrong_letter", "dni_embedded"]
    );

    let dni_only = Scanner::builder().register(DniDetector).build()?;
    let (combined_dn, combined_nd) = build_combined_scanners(None)?;

    for fixture in &corpus.fixtures {
        assert_eq!(fixture.format, "txt");
        assert!(fixture.provenance.starts_with("synthetic:"));
        assert_eq!(fixture.expected_completeness, "complete");

        let content = read_workspace_fixture(&fixture.path)?;
        assert!(
            !content.as_bytes().contains(&b'\r'),
            "fixture {} must not contain CRLF",
            fixture.id
        );

        match fixture.id.as_str() {
            "dni_valid" => {
                assert_eq!(content.len(), 12);
                assert_eq!(content.as_bytes(), b"ID 12345678Z");
            }
            "dni_wrong_letter" => {
                assert_eq!(content.len(), 12);
                assert_eq!(content.as_bytes(), b"ID 12345678A");
            }
            "dni_embedded" => {
                assert!(!content.is_empty());
            }
            other => {
                return Err(format!("unexpected fixture id in dni.json: {other}").into());
            }
        }

        let mut expected_findings = Vec::with_capacity(fixture.findings.len());
        for expected in &fixture.findings {
            let detector_id = match expected.detector.as_str() {
                "dni" => DniDetector::ID,
                "nie" => NieDetector::ID,
                other => return Err(format!("unknown expected detector id: {other}").into()),
            };
            let span = Span::new(&content, expected.start, expected.end)?;
            expected_findings.push(Finding::new(detector_id, span, Severity::High));
        }
        expected_findings.sort();

        let dni_report = dni_only.scan(&content)?;
        let combined_report = scan_combined_invariant(&combined_dn, &combined_nd, &content)?;

        assert_eq!(dni_report.status(), ScanStatus::Complete);
        assert_eq!(combined_report.status(), ScanStatus::Complete);
        assert_eq!(dni_report.findings(), expected_findings.as_slice());
        assert_eq!(combined_report.findings(), expected_findings.as_slice());

        match fixture.id.as_str() {
            "dni_valid" => {
                assert_eq!(dni_report.findings().len(), 1);
                assert_eq!(dni_report.findings()[0].detector_id(), DniDetector::ID);
                assert_eq!(dni_report.findings()[0].severity(), Severity::High);
                assert_eq!(dni_report.findings()[0].span().as_range(), 3..12);
                assert_eq!(
                    dni_report.findings()[0].span().slice(&content),
                    Some("12345678Z")
                );
                assert_eq!(dni_report.candidates_evaluated(), 1);
                assert_eq!(combined_report.candidates_evaluated(), 1);
            }
            "dni_wrong_letter" => {
                assert!(dni_report.findings().is_empty());
                assert_eq!(dni_report.candidates_evaluated(), 1);
                assert_eq!(combined_report.candidates_evaluated(), 1);
            }
            "dni_embedded" => {
                assert!(dni_report.findings().is_empty());
                assert_eq!(dni_report.candidates_evaluated(), 0);
                assert_eq!(combined_report.candidates_evaluated(), 0);
            }
            _ => {}
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// T03.2 — DNI check-letter black-box tests
// ---------------------------------------------------------------------------

#[test]
fn t03_2_dni_check_letter_all_remainders_and_leading_zeros() {
    for (remainder, &expected_byte) in MOD23_REFERENCE.iter().enumerate() {
        let digits = format!("{remainder:08}");
        let expected = expected_byte as char;
        assert_eq!(dni_check_letter(&digits), Some(expected));
        assert!(!matches!(expected, 'I' | 'Ñ' | 'O' | 'U'));
    }

    assert_eq!(dni_check_letter("00000023"), Some('T'));
    assert_eq!(dni_check_letter("00123456"), Some('S'));
    assert_eq!(dni_check_letter("12345678"), Some('Z'));
    assert_eq!(dni_check_letter("99999999"), Some('R'));

    for invalid in [
        "",
        "1234567",
        "123456789",
        "1234567A",
        "A2345678",
        "1234-678",
        " 12345678",
        "12345678 ",
        "١٢٣٤٥٦٧٨",
        "１２３４５６７８",
    ] {
        assert_eq!(dni_check_letter(invalid), None);
    }
}

// ---------------------------------------------------------------------------
// T03.3 — DNI candidate boundary, lowercase, and UTF-8 offset tests
// ---------------------------------------------------------------------------

#[test]
fn t03_3_dni_candidates_boundaries_lowercase_and_utf8_offsets() {
    type ExpectedSpan<'a> = (usize, usize, &'a str);

    let positive_cases: &[(&str, &[ExpectedSpan<'_>])] = &[
        ("12345678z", &[(0, 9, "12345678z")]),
        ("12345678-Z", &[(0, 10, "12345678-Z")]),
        ("12345678-z", &[(0, 10, "12345678-z")]),
        ("DNI=12345678Z", &[(4, 13, "12345678Z")]),
        ("DNI_12345678Z", &[(4, 13, "12345678Z")]),
        ("(12345678Z)", &[(1, 10, "12345678Z")]),
        (
            "Café 12345678Z € 00000000t",
            &[(6, 15, "12345678Z"), (20, 29, "00000000t")],
        ),
        ("00000010-12345678Z", &[(9, 18, "12345678Z")]),
        ("ID 12345678A", &[(3, 12, "12345678A")]),
    ];

    for &(input, expected) in positive_cases {
        let actual: Vec<(usize, usize, Option<&str>)> = find_dni_candidates(input)
            .map(|span| (span.start(), span.end(), span.slice(input)))
            .collect();
        let expected_vec: Vec<(usize, usize, Option<&str>)> = expected
            .iter()
            .map(|&(start, end, token)| (start, end, Some(token)))
            .collect();
        assert_eq!(actual, expected_vec);
    }

    for rejected in [
        "A12345678Z",
        "012345678Z",
        "12345678Z9",
        "12345678ZA",
        "café12345678Z",
        "12345678Zé",
        "12345678 Z",
        "12345678--Z",
        "12.345.678Z",
        "12345678-",
    ] {
        assert_eq!(find_dni_candidates(rejected).count(), 0);
    }
}

// ---------------------------------------------------------------------------
// T03.5 — NIE prefix normalization, check letter, and candidate discovery
// ---------------------------------------------------------------------------

#[test]
fn t03_5_nie_prefix_normalization_and_check_letter() {
    assert_eq!(normalize_nie_prefix('X'), Some('0'));
    assert_eq!(normalize_nie_prefix('x'), Some('0'));
    assert_eq!(normalize_nie_prefix('Y'), Some('1'));
    assert_eq!(normalize_nie_prefix('y'), Some('1'));
    assert_eq!(normalize_nie_prefix('Z'), Some('2'));
    assert_eq!(normalize_nie_prefix('z'), Some('2'));

    for unsupported in ['A', 'W', 'K', 'L', 'M', '0', 'Ñ', ' '] {
        assert_eq!(normalize_nie_prefix(unsupported), None);
    }

    assert_eq!(nie_check_letter("X0000000"), Some('T'));
    assert_eq!(nie_check_letter("Y0000000"), Some('Z'));
    assert_eq!(nie_check_letter("Z0000000"), Some('M'));

    assert_eq!(nie_check_letter("X1234567"), Some('L'));
    assert_eq!(nie_check_letter("Y1234567"), Some('X'));
    assert_eq!(nie_check_letter("Z1234567"), Some('R'));

    assert_eq!(nie_check_letter("x0000000"), Some('T'));
    assert_eq!(nie_check_letter("y0000000"), Some('Z'));
    assert_eq!(nie_check_letter("z0000000"), Some('M'));
    assert_eq!(nie_check_letter("x1234567"), Some('L'));
    assert_eq!(nie_check_letter("y1234567"), Some('X'));
    assert_eq!(nie_check_letter("z1234567"), Some('R'));

    assert_eq!(nie_check_letter("X9999999"), Some('J'));
    assert_eq!(nie_check_letter("Y9999999"), Some('G'));
    assert_eq!(nie_check_letter("Z9999999"), Some('H'));

    for invalid in [
        "",
        "X123456",
        "X12345678",
        "W1234567",
        "K1234567",
        "A1234567",
        "01234567",
        "Ñ123456",
        "X123456A",
        "X-123456",
        "X١٢٣٤٥٦٧",
    ] {
        assert_eq!(nie_check_letter(invalid), None);
    }

    let utf8_sample = "Café X-1234567-L € z1234567r";
    let candidates: Vec<(usize, usize, Option<&str>)> = find_nie_candidates(utf8_sample)
        .map(|span| (span.start(), span.end(), span.slice(utf8_sample)))
        .collect();
    assert_eq!(
        candidates,
        vec![(6, 17, Some("X-1234567-L")), (22, 31, Some("z1234567r")),]
    );
}

// ---------------------------------------------------------------------------
// T03.6 — Combined DNI + NIE scanner and zero-double-counting invariants
// ---------------------------------------------------------------------------

#[test]
fn t03_6_nie_validation_produces_no_extra_dni_finding() -> Result<(), Box<dyn Error>> {
    let (scanner_dn, scanner_nd) = build_combined_scanners(None)?;

    let valid_nie_cases = [
        ("X1234567L", 0, 9),
        ("Y1234567X", 0, 9),
        ("Z1234567R", 0, 9),
        ("x1234567l", 0, 9),
        ("y1234567x", 0, 9),
        ("z1234567r", 0, 9),
        ("X0000000T", 0, 9),
        ("Y0000000Z", 0, 9),
        ("Z0000000M", 0, 9),
        ("X-1234567-L", 0, 11),
        ("Y-1234567X", 0, 10),
        ("Z1234567-R", 0, 10),
        ("nie_X1234567L", 4, 13),
    ];

    for (input, start, end) in valid_nie_cases {
        let report = scan_combined_invariant(&scanner_dn, &scanner_nd, input)?;
        assert_eq!(report.status(), ScanStatus::Complete);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(
            report.findings(),
            &[Finding::new(
                NieDetector::ID,
                Span::new(input, start, end)?,
                Severity::High,
            )]
        );
        assert_eq!(
            report
                .findings()
                .iter()
                .filter(|finding| finding.detector_id() == DniDetector::ID)
                .count(),
            0
        );
    }

    // Wrong-letter NIEs: evaluated as candidates, zero findings.
    let wrong_letters =
        scan_combined_invariant(&scanner_dn, &scanner_nd, "X1234567A Y1234567A Z1234567A")?;
    assert_eq!(wrong_letters.status(), ScanStatus::Complete);
    assert_eq!(wrong_letters.candidates_evaluated(), 3);
    assert!(wrong_letters.findings().is_empty());

    // Unsupported prefixes: ignored at candidate discovery.
    let unsupported_prefixes =
        scan_combined_invariant(&scanner_dn, &scanner_nd, "W1234567L K1234567L A1234567L")?;
    assert_eq!(unsupported_prefixes.status(), ScanStatus::Complete);
    assert_eq!(unsupported_prefixes.candidates_evaluated(), 0);
    assert!(unsupported_prefixes.findings().is_empty());

    // Embedded NIEs and 8-digit-after-X produce neither NIE nor DNI findings.
    for rejected in [
        "AX1234567L",
        "X1234567L0",
        "caféX1234567L",
        "X1234567Ló",
        "X12345678Z",
    ] {
        let report = scan_combined_invariant(&scanner_dn, &scanner_nd, rejected)?;
        assert_eq!(report.status(), ScanStatus::Complete);
        assert_eq!(report.candidates_evaluated(), 0);
        assert!(report.findings().is_empty());
    }

    // Mixed multibyte text: canonical span order (nie, dni, nie) with exact UTF-8 offsets.
    let mixed = "Café X1234567L y 12345678Z € Y-0000000-Z";
    let mixed_report = scan_combined_invariant(&scanner_dn, &scanner_nd, mixed)?;
    assert_eq!(mixed_report.status(), ScanStatus::Complete);
    assert_eq!(
        mixed_report.findings(),
        &[
            Finding::new(NieDetector::ID, Span::new(mixed, 6, 15)?, Severity::High),
            Finding::new(DniDetector::ID, Span::new(mixed, 18, 27)?, Severity::High),
            Finding::new(NieDetector::ID, Span::new(mixed, 32, 43)?, Severity::High),
        ]
    );
    assert_eq!(
        mixed_report.findings()[0].span().slice(mixed),
        Some("X1234567L")
    );
    assert_eq!(
        mixed_report.findings()[1].span().slice(mixed),
        Some("12345678Z")
    );
    assert_eq!(
        mixed_report.findings()[2].span().slice(mixed),
        Some("Y-0000000-Z")
    );

    // Adjacent hyphen-separated NIE and DNI.
    let adjacent = "X1234567L-12345678Z";
    let adjacent_report = scan_combined_invariant(&scanner_dn, &scanner_nd, adjacent)?;
    assert_eq!(adjacent_report.status(), ScanStatus::Complete);
    assert_eq!(
        adjacent_report.findings(),
        &[
            Finding::new(NieDetector::ID, Span::new(adjacent, 0, 9)?, Severity::High),
            Finding::new(
                DniDetector::ID,
                Span::new(adjacent, 10, 19)?,
                Severity::High
            ),
        ]
    );

    // Chained-hyphen recovery: invalid X-1234567-X must not hide valid X-1234567-L.
    let chained = "X-1234567-X-1234567-L";
    let chained_report = scan_combined_invariant(&scanner_dn, &scanner_nd, chained)?;
    assert_eq!(chained_report.status(), ScanStatus::Complete);
    assert_eq!(chained_report.candidates_evaluated(), 2);
    assert_eq!(
        chained_report.findings(),
        &[Finding::new(
            NieDetector::ID,
            Span::new(chained, 10, 21)?,
            Severity::High,
        )]
    );

    Ok(())
}

// ---------------------------------------------------------------------------
// T00.7 — Budget boundary tests (limit - 1, exact limit, limit + 1)
// ---------------------------------------------------------------------------

#[test]
fn t03_budget_max_candidates_boundaries_and_benign_prose() -> Result<(), Box<dyn Error>> {
    let limit = 3usize;
    let budget = ScanBudget::new(limit, 10);
    let dni_scanner = Scanner::builder()
        .with_budget(budget)
        .register(DniDetector)
        .build()?;
    let nie_scanner = Scanner::builder()
        .with_budget(budget)
        .register(NieDetector)
        .build()?;

    // Invalid-checksum DNI candidates at limit - 1, limit, and limit + 1.
    let dni_below = dni_scanner.scan("12345678A 12345678B")?;
    assert_eq!(dni_below.status(), ScanStatus::Complete);
    assert_eq!(dni_below.candidates_evaluated(), limit - 1);
    assert!(dni_below.findings().is_empty());

    let dni_exact = dni_scanner.scan("12345678A 12345678B 12345678C")?;
    assert_eq!(dni_exact.status(), ScanStatus::Complete);
    assert_eq!(dni_exact.candidates_evaluated(), limit);
    assert!(dni_exact.findings().is_empty());

    let dni_over = dni_scanner.scan("12345678A 12345678B 12345678C 12345678Z")?;
    assert_eq!(
        dni_over.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(dni_over.candidates_evaluated(), limit);
    assert!(dni_over.findings().is_empty());

    // Invalid-checksum NIE candidates at limit - 1, limit, and limit + 1.
    let nie_below = nie_scanner.scan("X1234567A Y1234567A")?;
    assert_eq!(nie_below.status(), ScanStatus::Complete);
    assert_eq!(nie_below.candidates_evaluated(), limit - 1);
    assert!(nie_below.findings().is_empty());

    let nie_exact = nie_scanner.scan("X1234567A Y1234567A Z1234567A")?;
    assert_eq!(nie_exact.status(), ScanStatus::Complete);
    assert_eq!(nie_exact.candidates_evaluated(), limit);
    assert!(nie_exact.findings().is_empty());

    let nie_over = nie_scanner.scan("X1234567A Y1234567A Z1234567A X1234567L")?;
    assert_eq!(
        nie_over.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(nie_over.candidates_evaluated(), limit);
    assert!(nie_over.findings().is_empty());

    // Benign prose far exceeding max_candidates words must complete with 0 candidates evaluated.
    let (combined_dn, combined_nd) = build_combined_scanners(Some(ScanBudget::new(limit, limit)))?;
    let benign_prose = "Xray Yellow Zebra alpha beta gamma delta epsilon zeta eta theta iota \
                        kappa lambda mu nu xi omicron pi rho sigma tau upsilon phi chi psi omega \
                        12345 1234567890 café español texto sin identificadores válidos";
    let prose_report = scan_combined_invariant(&combined_dn, &combined_nd, benign_prose)?;
    assert_eq!(prose_report.status(), ScanStatus::Complete);
    assert_eq!(prose_report.candidates_evaluated(), 0);
    assert!(prose_report.findings().is_empty());

    Ok(())
}

#[test]
fn t03_budget_max_results_boundaries_dni_and_nie() -> Result<(), Box<dyn Error>> {
    let limit = 3usize;
    let budget = ScanBudget::new(20, limit);
    let dni_scanner = Scanner::builder()
        .with_budget(budget)
        .register(DniDetector)
        .build()?;
    let nie_scanner = Scanner::builder()
        .with_budget(budget)
        .register(NieDetector)
        .build()?;

    // Valid DNI inputs at limit - 1, limit, and limit + 1.
    let dni_below = dni_scanner.scan("12345678Z 00123456S")?;
    assert_eq!(dni_below.status(), ScanStatus::Complete);
    assert_eq!(dni_below.findings().len(), limit - 1);
    assert_eq!(dni_below.candidates_evaluated(), limit - 1);

    let dni_exact = dni_scanner.scan("12345678Z 00123456S 00000000T")?;
    assert_eq!(dni_exact.status(), ScanStatus::Complete);
    assert_eq!(dni_exact.findings().len(), limit);
    assert_eq!(dni_exact.candidates_evaluated(), limit);

    let dni_plus_one_input = "12345678Z 00123456S 00000000T 99999999R";
    let dni_over = dni_scanner.scan(dni_plus_one_input)?;
    assert_eq!(
        dni_over.status(),
        ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
    );
    assert_eq!(dni_over.findings().len(), limit);
    assert_eq!(dni_over.candidates_evaluated(), limit + 1);
    assert_eq!(
        dni_over.findings(),
        &[
            Finding::new(
                DniDetector::ID,
                Span::new(dni_plus_one_input, 0, 9)?,
                Severity::High,
            ),
            Finding::new(
                DniDetector::ID,
                Span::new(dni_plus_one_input, 10, 19)?,
                Severity::High,
            ),
            Finding::new(
                DniDetector::ID,
                Span::new(dni_plus_one_input, 20, 29)?,
                Severity::High,
            ),
        ]
    );

    // Valid NIE inputs at limit - 1, limit, and limit + 1.
    let nie_below = nie_scanner.scan("X1234567L Y1234567X")?;
    assert_eq!(nie_below.status(), ScanStatus::Complete);
    assert_eq!(nie_below.findings().len(), limit - 1);
    assert_eq!(nie_below.candidates_evaluated(), limit - 1);

    let nie_exact = nie_scanner.scan("X1234567L Y1234567X Z1234567R")?;
    assert_eq!(nie_exact.status(), ScanStatus::Complete);
    assert_eq!(nie_exact.findings().len(), limit);
    assert_eq!(nie_exact.candidates_evaluated(), limit);

    let nie_plus_one_input = "X1234567L Y1234567X Z1234567R X0000000T";
    let nie_over = nie_scanner.scan(nie_plus_one_input)?;
    assert_eq!(
        nie_over.status(),
        ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
    );
    assert_eq!(nie_over.findings().len(), limit);
    assert_eq!(nie_over.candidates_evaluated(), limit + 1);
    assert_eq!(
        nie_over.findings(),
        &[
            Finding::new(
                NieDetector::ID,
                Span::new(nie_plus_one_input, 0, 9)?,
                Severity::High,
            ),
            Finding::new(
                NieDetector::ID,
                Span::new(nie_plus_one_input, 10, 19)?,
                Severity::High,
            ),
            Finding::new(
                NieDetector::ID,
                Span::new(nie_plus_one_input, 20, 29)?,
                Severity::High,
            ),
        ]
    );

    Ok(())
}

#[test]
fn t03_budget_combined_dni_and_nie_canonical_order_exhaustion() -> Result<(), Box<dyn Error>> {
    // Canonical detector execution order is lexicographical by DetectorId: "dni" runs before "nie".
    // With max_candidates == 3, DniDetector evaluates both DNIs (2), then NieDetector evaluates
    // only the first NIE (3) and exhausts on the second NIE (4) — regardless of registration order.
    let (scanner_dn, scanner_nd) = build_combined_scanners(Some(ScanBudget::new(3, 10)))?;
    let input = "X1234567L Y1234567X 12345678Z 00123456S";

    let report = scan_combined_invariant(&scanner_dn, &scanner_nd, input)?;
    assert_eq!(
        report.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(report.candidates_evaluated(), 3);
    assert_eq!(
        report.findings(),
        &[
            Finding::new(NieDetector::ID, Span::new(input, 0, 9)?, Severity::High),
            Finding::new(DniDetector::ID, Span::new(input, 20, 29)?, Severity::High),
            Finding::new(DniDetector::ID, Span::new(input, 30, 39)?, Severity::High),
        ]
    );

    Ok(())
}

// ---------------------------------------------------------------------------
// T00.7 — Privacy regression test
// ---------------------------------------------------------------------------

#[test]
fn t03_privacy_reports_and_debug_omit_raw_identifiers_and_markers() -> Result<(), Box<dyn Error>> {
    let sensitive_tokens = [
        "12345678Z",
        "00123456S",
        "X1234567L",
        "Y1234567X",
        "/srv/SYNTH_PRIVATE_DIR_T03/records.txt",
        "SYNTH_CONTENT_MARKER_T03",
    ];
    let input = format!(
        "path={} note={} ids={} {} {} {}",
        sensitive_tokens[4],
        sensitive_tokens[5],
        sensitive_tokens[0],
        sensitive_tokens[1],
        sensitive_tokens[2],
        sensitive_tokens[3],
    );

    let check_channel = |case_id: &str, channel: &str, rendered: &str| {
        assert!(
            !rendered.is_empty(),
            "{case_id}:{channel} must not be empty"
        );
        for (marker_idx, marker) in sensitive_tokens.iter().enumerate() {
            assert!(
                !rendered.contains(marker),
                "privacy leak in case={case_id} channel={channel} marker_index={marker_idx}"
            );
        }
    };

    let cases: &[(&str, Option<ScanBudget>, bool)] = &[
        ("complete_scan", None, true),
        (
            "candidate_budget_exhausted",
            Some(ScanBudget::new(2, 10)),
            false,
        ),
        (
            "result_budget_exhausted",
            Some(ScanBudget::new(10, 2)),
            false,
        ),
    ];

    for &(case_id, budget, expect_complete) in cases {
        let mut builder = Scanner::builder();
        if let Some(limit) = budget {
            builder = builder.with_budget(limit);
        }
        let scanner = builder
            .register(DniDetector)
            .register(NieDetector)
            .build()?;
        let report = scanner.scan(&input)?;
        assert_eq!(report.is_complete(), expect_complete);
        assert!(!report.findings().is_empty());

        check_channel(case_id, "scanner_debug", &format!("{scanner:?}"));
        check_channel(case_id, "report_debug", &format!("{report:?}"));
        check_channel(case_id, "report_alt_debug", &format!("{report:#?}"));
        for finding in report.findings() {
            check_channel(case_id, "finding_debug", &format!("{finding:?}"));
            check_channel(case_id, "finding_alt_debug", &format!("{finding:#?}"));
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// T00.3 / T00.9 — Seeded deterministic property test for DNI & NIE
// ---------------------------------------------------------------------------

fn pick_wrong_ascii_letter(rng: &mut SplitMix64, expected_upper: char) -> char {
    let offset = rng.next_u32(25) + 1;
    let base = u32::from((expected_upper as u8).saturating_sub(b'A'));
    let wrong_upper = (b'A' + u8::try_from((base + offset) % 26).unwrap_or(0)) as char;
    if rng.next_bool() {
        wrong_upper.to_ascii_lowercase()
    } else {
        wrong_upper
    }
}

#[test]
fn t03_prop_seeded_dni_and_nie_valid_and_mutated_cases() -> Result<(), Box<dyn Error>> {
    const SEED: u64 = 0x5430_3033_5350_4149;
    let mut rng = SplitMix64::new(SEED);

    let (scanner_dn, scanner_nd) = build_combined_scanners(None)?;

    let prefixes = ["", " ", "Café ", "€ ", "😀(", "ID=", "ref_", "—", "\n"];
    let suffixes = ["", " ", " €", ")😀", ".", ",", ";", "_end", "\n"];

    // 250 synthetic DNI cases: first 23 cover all mod-23 remainders, next 10 force leading zeros.
    for case_id in 0..250usize {
        let number = if case_id < 23 {
            let rem = u32::try_from(case_id).unwrap_or(0);
            let k = rng.next_u32(4_347_825);
            k * 23 + rem
        } else if case_id < 33 {
            rng.next_u32(100_000)
        } else {
            rng.next_u32(100_000_000)
        };

        let expected_upper = ref_mod23_letter(number);
        let valid_letter = if rng.next_bool() {
            expected_upper.to_ascii_lowercase()
        } else {
            expected_upper
        };
        let wrong_letter = pick_wrong_ascii_letter(&mut rng, expected_upper);
        let sep = if rng.next_bool() { "-" } else { "" };

        let prefix = prefixes[rng.next_usize(prefixes.len())];
        let suffix = suffixes[rng.next_usize(suffixes.len())];

        let valid_token = format!("{number:08}{sep}{valid_letter}");
        let valid_input = format!("{prefix}{valid_token}{suffix}");
        let expected_start = prefix.len();
        let expected_end = expected_start + valid_token.len();

        let valid_report = scan_combined_invariant(&scanner_dn, &scanner_nd, &valid_input)?;
        assert_eq!(
            valid_report.status(),
            ScanStatus::Complete,
            "seed={SEED:#x} kind=dni_valid case={case_id}"
        );
        assert_eq!(
            valid_report.candidates_evaluated(),
            1,
            "seed={SEED:#x} kind=dni_valid case={case_id}"
        );
        assert_eq!(
            valid_report.findings(),
            &[Finding::new(
                DniDetector::ID,
                Span::new(&valid_input, expected_start, expected_end)?,
                Severity::High,
            )],
            "seed={SEED:#x} kind=dni_valid case={case_id}"
        );

        let mutated_token = format!("{number:08}{sep}{wrong_letter}");
        let mutated_input = format!("{prefix}{mutated_token}{suffix}");
        let mutated_report = scan_combined_invariant(&scanner_dn, &scanner_nd, &mutated_input)?;
        assert_eq!(
            mutated_report.status(),
            ScanStatus::Complete,
            "seed={SEED:#x} kind=dni_mutated case={case_id}"
        );
        assert!(
            mutated_report.findings().is_empty(),
            "seed={SEED:#x} kind=dni_mutated case={case_id}"
        );
        assert_eq!(
            mutated_report.candidates_evaluated(),
            1,
            "seed={SEED:#x} kind=dni_mutated case={case_id}"
        );
    }

    // 250 synthetic NIE cases covering X/Y/Z prefixes, all 23 remainders, leading zeros, case, hyphens.
    let nie_prefixes = [('X', 0u32), ('Y', 1u32), ('Z', 2u32)];
    for case_id in 0..250usize {
        let (prefix_upper, prefix_digit) = nie_prefixes[case_id % 3];
        let tail = if case_id < 23 {
            let target_rem = u32::try_from(case_id).unwrap_or(0);
            let base_rem = (prefix_digit * 10_000_000) % 23;
            let needed = (target_rem + 23 - base_rem) % 23;
            let k = rng.next_u32(434_782);
            k * 23 + needed
        } else if case_id < 35 {
            rng.next_u32(10_000)
        } else {
            rng.next_u32(10_000_000)
        };

        let full_number = prefix_digit * 10_000_000 + tail;
        let expected_upper = ref_mod23_letter(full_number);
        let nie_prefix_char = if rng.next_bool() {
            prefix_upper.to_ascii_lowercase()
        } else {
            prefix_upper
        };
        let valid_letter = if rng.next_bool() {
            expected_upper.to_ascii_lowercase()
        } else {
            expected_upper
        };
        let wrong_letter = pick_wrong_ascii_letter(&mut rng, expected_upper);

        let sep1 = if rng.next_bool() { "-" } else { "" };
        let sep2 = if rng.next_bool() { "-" } else { "" };
        let prefix = prefixes[rng.next_usize(prefixes.len())];
        let suffix = suffixes[rng.next_usize(suffixes.len())];

        let valid_token = format!("{nie_prefix_char}{sep1}{tail:07}{sep2}{valid_letter}");
        let valid_input = format!("{prefix}{valid_token}{suffix}");
        let expected_start = prefix.len();
        let expected_end = expected_start + valid_token.len();

        let valid_report = scan_combined_invariant(&scanner_dn, &scanner_nd, &valid_input)?;
        assert_eq!(
            valid_report.status(),
            ScanStatus::Complete,
            "seed={SEED:#x} kind=nie_valid case={case_id}"
        );
        assert_eq!(
            valid_report.candidates_evaluated(),
            1,
            "seed={SEED:#x} kind=nie_valid case={case_id}: valid NIE must evaluate exactly 1 candidate across DNI+NIE"
        );
        assert_eq!(
            valid_report.findings(),
            &[Finding::new(
                NieDetector::ID,
                Span::new(&valid_input, expected_start, expected_end)?,
                Severity::High,
            )],
            "seed={SEED:#x} kind=nie_valid case={case_id}"
        );
        assert_eq!(
            valid_report
                .findings()
                .iter()
                .filter(|finding| finding.detector_id() == DniDetector::ID)
                .count(),
            0,
            "seed={SEED:#x} kind=nie_valid case={case_id}: NIE must never produce a DNI finding"
        );

        let mutated_token = format!("{nie_prefix_char}{sep1}{tail:07}{sep2}{wrong_letter}");
        let mutated_input = format!("{prefix}{mutated_token}{suffix}");
        let mutated_report = scan_combined_invariant(&scanner_dn, &scanner_nd, &mutated_input)?;
        assert_eq!(
            mutated_report.status(),
            ScanStatus::Complete,
            "seed={SEED:#x} kind=nie_mutated case={case_id}"
        );
        assert!(
            mutated_report.findings().is_empty(),
            "seed={SEED:#x} kind=nie_mutated case={case_id}"
        );
        assert_eq!(
            mutated_report.candidates_evaluated(),
            1,
            "seed={SEED:#x} kind=nie_mutated case={case_id}"
        );
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// T00.9 boundary coverage — Duplicate/repeated hits, cross-detector hyphen cases & adversarial inputs
// ---------------------------------------------------------------------------

#[test]
fn t03_duplicate_hits_and_cross_detector_hyphen_boundaries() -> Result<(), Box<dyn Error>> {
    let (scanner_dn, scanner_nd) = build_combined_scanners(None)?;

    // Repeated identical DNI (space-separated and mixed compact/hyphenated/lowercase).
    let repeated_dni = "12345678Z 12345678Z";
    let report = scan_combined_invariant(&scanner_dn, &scanner_nd, repeated_dni)?;
    assert_eq!(report.status(), ScanStatus::Complete);
    assert_eq!(report.candidates_evaluated(), 2);
    assert_eq!(
        report.findings(),
        &[
            Finding::new(
                DniDetector::ID,
                Span::new(repeated_dni, 0, 9)?,
                Severity::High
            ),
            Finding::new(
                DniDetector::ID,
                Span::new(repeated_dni, 10, 19)?,
                Severity::High
            ),
        ]
    );

    let repeated_dni_mixed = "12345678Z-12345678-z";
    let report = scan_combined_invariant(&scanner_dn, &scanner_nd, repeated_dni_mixed)?;
    assert_eq!(report.status(), ScanStatus::Complete);
    assert_eq!(report.candidates_evaluated(), 2);
    assert_eq!(
        report.findings(),
        &[
            Finding::new(
                DniDetector::ID,
                Span::new(repeated_dni_mixed, 0, 9)?,
                Severity::High
            ),
            Finding::new(
                DniDetector::ID,
                Span::new(repeated_dni_mixed, 10, 20)?,
                Severity::High
            ),
        ]
    );

    // Repeated identical NIE (space-separated and mixed compact/hyphenated/lowercase):
    // must emit distinct spans per occurrence and zero DNI findings.
    let repeated_nie = "X1234567L X1234567L";
    let report = scan_combined_invariant(&scanner_dn, &scanner_nd, repeated_nie)?;
    assert_eq!(report.status(), ScanStatus::Complete);
    assert_eq!(report.candidates_evaluated(), 2);
    assert_eq!(
        report.findings(),
        &[
            Finding::new(
                NieDetector::ID,
                Span::new(repeated_nie, 0, 9)?,
                Severity::High
            ),
            Finding::new(
                NieDetector::ID,
                Span::new(repeated_nie, 10, 19)?,
                Severity::High
            ),
        ]
    );

    let repeated_nie_mixed = "X1234567L-x-1234567-l";
    let report = scan_combined_invariant(&scanner_dn, &scanner_nd, repeated_nie_mixed)?;
    assert_eq!(report.status(), ScanStatus::Complete);
    assert_eq!(report.candidates_evaluated(), 2);
    assert_eq!(
        report.findings(),
        &[
            Finding::new(
                NieDetector::ID,
                Span::new(repeated_nie_mixed, 0, 9)?,
                Severity::High
            ),
            Finding::new(
                NieDetector::ID,
                Span::new(repeated_nie_mixed, 10, 21)?,
                Severity::High
            ),
        ]
    );

    // Cross-detector hyphen boundary: 00000010-X1234567L fails DNI right boundary after 'X'
    // and emits only the NIE.
    let digits_then_compact_nie = "00000010-X1234567L";
    let report = scan_combined_invariant(&scanner_dn, &scanner_nd, digits_then_compact_nie)?;
    assert_eq!(report.status(), ScanStatus::Complete);
    assert_eq!(report.candidates_evaluated(), 1);
    assert_eq!(
        report.findings(),
        &[Finding::new(
            NieDetector::ID,
            Span::new(digits_then_compact_nie, 9, 18)?,
            Severity::High,
        )]
    );

    // Cross-detector hyphen boundary: X-1234567-12345678Z fails NIE letter check and emits only DNI.
    let partial_nie_then_dni = "X-1234567-12345678Z";
    let report = scan_combined_invariant(&scanner_dn, &scanner_nd, partial_nie_then_dni)?;
    assert_eq!(report.status(), ScanStatus::Complete);
    assert_eq!(report.candidates_evaluated(), 1);
    assert_eq!(
        report.findings(),
        &[Finding::new(
            DniDetector::ID,
            Span::new(partial_nie_then_dni, 10, 19)?,
            Severity::High,
        )]
    );

    // Pin current independent-detector behavior on an explicitly fused hyphen chain where
    // byte 9 ('X') is both the valid check letter of DNI "00000010-X" and prefix of "X-1234567-L".
    let fused_chain = "00000010-X-1234567-L";
    let report = scan_combined_invariant(&scanner_dn, &scanner_nd, fused_chain)?;
    assert_eq!(report.status(), ScanStatus::Complete);
    assert_eq!(report.candidates_evaluated(), 2);
    assert_eq!(
        report.findings(),
        &[
            Finding::new(
                DniDetector::ID,
                Span::new(fused_chain, 0, 10)?,
                Severity::High
            ),
            Finding::new(
                NieDetector::ID,
                Span::new(fused_chain, 9, 20)?,
                Severity::High
            ),
        ]
    );

    Ok(())
}

#[test]
fn t03_empty_and_adversarial_non_matching_inputs_stay_linear_and_complete()
-> Result<(), Box<dyn Error>> {
    let (scanner_dn, scanner_nd) = build_combined_scanners(None)?;

    let empty_report = scan_combined_invariant(&scanner_dn, &scanner_nd, "")?;
    assert_eq!(empty_report.status(), ScanStatus::Complete);
    assert_eq!(empty_report.candidates_evaluated(), 0);
    assert!(empty_report.findings().is_empty());

    let repeated_dni_prefix = "12345678-".repeat(10_000);
    let dni_adv_report = scan_combined_invariant(&scanner_dn, &scanner_nd, &repeated_dni_prefix)?;
    assert_eq!(dni_adv_report.status(), ScanStatus::Complete);
    assert_eq!(dni_adv_report.candidates_evaluated(), 0);
    assert!(dni_adv_report.findings().is_empty());

    let repeated_nie_prefix = "X-".repeat(10_000);
    let nie_adv_report = scan_combined_invariant(&scanner_dn, &scanner_nd, &repeated_nie_prefix)?;
    assert_eq!(nie_adv_report.status(), ScanStatus::Complete);
    assert_eq!(nie_adv_report.candidates_evaluated(), 0);
    assert!(nie_adv_report.findings().is_empty());

    Ok(())
}
