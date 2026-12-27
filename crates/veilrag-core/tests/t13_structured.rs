use std::error::Error;

use veilrag_core::detectors::common::{
    ConnectionStringDetector, JwtDetector, PemPrivateKeyDetector,
};
use veilrag_core::{Detector, IncompleteReason, ScanBudget, ScanStatus, Scanner, Severity};

fn all_structured_scanners() -> Result<(Scanner, Scanner), Box<dyn Error>> {
    let forward = Scanner::builder()
        .register(JwtDetector)
        .register(PemPrivateKeyDetector)
        .register(ConnectionStringDetector)
        .build()?;
    let reverse = Scanner::builder()
        .register(ConnectionStringDetector)
        .register(PemPrivateKeyDetector)
        .register(JwtDetector)
        .build()?;
    Ok((forward, reverse))
}

type ScanOutcome = (Vec<(usize, usize)>, usize);

fn scan_single<D: Detector + 'static>(
    detector: D,
    input: &str,
) -> Result<ScanOutcome, Box<dyn Error>> {
    let scanner = Scanner::builder().register(detector).build()?;
    let report = scanner.scan(input)?;
    assert_eq!(report.status(), ScanStatus::Complete);
    let spans = report
        .findings()
        .iter()
        .map(|f| (f.span().start(), f.span().end()))
        .collect();
    Ok((spans, report.candidates_evaluated()))
}

#[test]
fn structured_detector_metadata_and_registration_order_invariance() -> Result<(), Box<dyn Error>> {
    assert_eq!(JwtDetector.id().as_str(), "secret_jwt");
    assert_eq!(JwtDetector.severity(), Severity::High);
    assert_eq!(
        PemPrivateKeyDetector.id().as_str(),
        "secret_pem_private_key"
    );
    assert_eq!(PemPrivateKeyDetector.severity(), Severity::Critical);
    assert_eq!(
        ConnectionStringDetector.id().as_str(),
        "secret_connection_string"
    );
    assert_eq!(ConnectionStringDetector.severity(), Severity::Critical);

    let jwt = "eyJ.AAA.BBB";
    let pem = "-----BEGIN PRIVATE KEY-----\nQQ==\n-----END PRIVATE KEY-----";
    let uri = "redis://u:p@h:6379/0";
    let input = format!("{jwt}\n{pem}\n{uri}");

    let (forward, reverse) = all_structured_scanners()?;
    let report_fwd = forward.scan(&input)?;
    let report_rev = reverse.scan(&input)?;

    assert_eq!(report_fwd.status(), ScanStatus::Complete);
    assert_eq!(report_fwd, report_rev, "case=registration_order");
    assert_eq!(report_fwd.findings().len(), 3, "case=combined_count");

    let pem_start = jwt.len() + 1;
    let uri_start = pem_start + pem.len() + 1;
    let observed: Vec<(&str, Severity, usize, usize)> = report_fwd
        .findings()
        .iter()
        .map(|f| {
            (
                f.detector_id().as_str(),
                f.severity(),
                f.span().start(),
                f.span().end(),
            )
        })
        .collect();
    assert_eq!(
        observed,
        vec![
            ("secret_jwt", Severity::High, 0, jwt.len()),
            (
                "secret_pem_private_key",
                Severity::Critical,
                pem_start,
                pem_start + pem.len()
            ),
            (
                "secret_connection_string",
                Severity::Critical,
                uri_start,
                uri_start + uri.len()
            ),
        ],
        "case=combined_exact_spans"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// JWT (`secret_jwt`)
// ---------------------------------------------------------------------------

#[test]
fn jwt_positive_shapes_wrapper_and_exact_length_caps() -> Result<(), Box<dyn Error>> {
    let valid_cases = [
        ("minimal_valid", "eyJ.AA.AA"),
        ("all_b64url_classes", "eyJ_0-9a-zA-.a_b-c0.Z9-_"),
        ("mod4_zero_two_three", "eyJA.AA.AAA"),
    ];
    for (case_id, token) in valid_cases {
        let (spans, candidates) = scan_single(JwtDetector, token)?;
        assert_eq!(spans, vec![(0, token.len())], "case={case_id}");
        assert_eq!(candidates, 1, "case={case_id}_candidates");
    }

    // Single-line positive wrapper: `é(` (3 UTF-8 bytes) and `),`.
    let wrapped_token = "eyJ.AAA.BBB";
    let wrapped = format!("é({wrapped_token}),");
    let (spans, candidates) = scan_single(JwtDetector, &wrapped)?;
    assert_eq!(
        spans,
        vec![(3, 3 + wrapped_token.len())],
        "case=jwt_utf8_wrapper"
    );
    assert_eq!(candidates, 1, "case=jwt_utf8_wrapper_candidates");

    // Exact length caps: 8191 accept, 8192 accept, 8193 independent syntax reject.
    let len_8191 = format!("eyJ.AAA.{}", "A".repeat(8183));
    assert_eq!(len_8191.len(), 8191);
    let (spans, candidates) = scan_single(JwtDetector, &len_8191)?;
    assert_eq!(spans, vec![(0, 8191)], "case=jwt_len_8191");
    assert_eq!(candidates, 1, "case=jwt_len_8191_candidates");

    let len_8192 = format!("eyJ.AAA.{}", "A".repeat(8184));
    assert_eq!(len_8192.len(), 8192);
    let (spans, candidates) = scan_single(JwtDetector, &len_8192)?;
    assert_eq!(spans, vec![(0, 8192)], "case=jwt_len_8192");
    assert_eq!(candidates, 1, "case=jwt_len_8192_candidates");

    let len_8193 = format!("eyJA.AAA.{}", "A".repeat(8184));
    assert_eq!(len_8193.len(), 8193);
    let (spans, candidates) = scan_single(JwtDetector, &len_8193)?;
    assert!(spans.is_empty(), "case=jwt_len_8193");
    assert_eq!(candidates, 1, "case=jwt_len_8193_candidates");

    Ok(())
}

#[test]
fn jwt_rejects_malformed_shapes_boundaries_and_padding() -> Result<(), Box<dyn Error>> {
    // Boundary-qualified `eyJ` candidates that fail validation (1 candidate each).
    let charged_rejects = [
        ("only_header", "eyJ"),
        ("two_segments", "eyJ.AAA"),
        ("four_segments", "eyJ.AAA.BBB.CCC"),
        ("five_segments_nested_eyj", "eyJ.AAA.eyJ.BBB.CCC"),
        ("empty_payload", "eyJ..BBB"),
        ("empty_signature", "eyJ.AAA."),
        ("header_len_1mod4", "eyJAA.AAA.BBB"),
        ("payload_len_1mod4_1", "eyJ.A.BBB"),
        ("payload_len_1mod4_5", "eyJ.AAAAA.BBB"),
        ("sig_len_1mod4_1", "eyJ.AAA.B"),
        ("sig_len_1mod4_5", "eyJ.AAA.BBBBB"),
        ("trailing_eq", "eyJ.AAA.BBB="),
        ("trailing_double_eq", "eyJ.AAA.BBB=="),
        ("header_padding", "eyJ=.AAA.BBB"),
        ("payload_padding", "eyJ.AA=.BBB"),
        ("sig_internal_eq", "eyJ.AAA.BB=B"),
        ("nested_after_eq", "eyJ.AAA=eyJ.BBB.CCC"),
        ("plus_splits_before_third", "eyJ.AAA+BBB.CCC"),
    ];
    for (case_id, input) in charged_rejects {
        let (spans, candidates) = scan_single(JwtDetector, input)?;
        assert!(spans.is_empty(), "case={case_id}");
        assert_eq!(candidates, 1, "case={case_id}_candidates");
    }

    // Not boundary-qualified or wrong prefix case (0 candidates charged).
    let uncharged_rejects = [
        ("leading_dot", ".eyJ.AAA.BBB"),
        ("leading_eq", "=eyJ.AAA.BBB"),
        ("leading_alpha", "aeyJ.AAA.BBB"),
        ("leading_digit", "9eyJ.AAA.BBB"),
        ("leading_underscore", "_eyJ.AAA.BBB"),
        ("leading_hyphen", "-eyJ.AAA.BBB"),
        ("wrong_case_lower", "eyj.AAA.BBB"),
        ("wrong_case_title", "EyJ.AAA.BBB"),
        ("wrong_case_upper", "EYJ.AAA.BBB"),
        ("empty_input", ""),
    ];
    for (case_id, input) in uncharged_rejects {
        let (spans, candidates) = scan_single(JwtDetector, input)?;
        assert!(spans.is_empty(), "case={case_id}");
        assert_eq!(candidates, 0, "case={case_id}_candidates");
    }

    // Resumes cleanly after delimiter following malformed or oversize JWT run.
    let over = format!("eyJA.AAA.{}", "A".repeat(8184));
    let tail = "eyJ.CCC.DDD";
    let with_comma = format!("{over},{tail}");
    let (spans, candidates) = scan_single(JwtDetector, &with_comma)?;
    assert_eq!(
        spans,
        vec![(over.len() + 1, over.len() + 1 + tail.len())],
        "case=jwt_resume_after_oversize_comma"
    );
    assert_eq!(candidates, 2, "case=jwt_resume_after_oversize_candidates");

    Ok(())
}

#[test]
fn jwt_budget_limits_and_stop_propagation() -> Result<(), Box<dyn Error>> {
    let input = "eyJ.bad eyJ.AAA.BBB eyJ.CCC.DDD";
    // Three boundary-qualified `eyJ` candidates, two valid findings.
    for (max_candidates, expected_status, expected_candidates, expected_findings) in [
        (
            0,
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted),
            0,
            0,
        ),
        (
            1,
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted),
            1,
            0,
        ),
        (
            2,
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted),
            2,
            1,
        ),
        (3, ScanStatus::Complete, 3, 2),
        (4, ScanStatus::Complete, 3, 2),
    ] {
        let scanner = Scanner::builder()
            .with_budget(ScanBudget::new(max_candidates, 10))
            .register(JwtDetector)
            .build()?;
        let report = scanner.scan(input)?;
        assert_eq!(
            report.status(),
            expected_status,
            "case=jwt_cand_budget_{max_candidates}"
        );
        assert_eq!(
            report.candidates_evaluated(),
            expected_candidates,
            "case=jwt_cand_count_{max_candidates}"
        );
        assert_eq!(
            report.findings().len(),
            expected_findings,
            "case=jwt_cand_findings_{max_candidates}"
        );
    }

    for (max_results, expected_status, expected_findings) in [
        (
            0,
            ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted),
            0,
        ),
        (
            1,
            ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted),
            1,
        ),
        (2, ScanStatus::Complete, 2),
    ] {
        let scanner = Scanner::builder()
            .with_budget(ScanBudget::new(10, max_results))
            .register(JwtDetector)
            .build()?;
        let report = scanner.scan(input)?;
        assert_eq!(
            report.status(),
            expected_status,
            "case=jwt_res_budget_{max_results}"
        );
        assert_eq!(
            report.findings().len(),
            expected_findings,
            "case=jwt_res_findings_{max_results}"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// PEM (`secret_pem_private_key`)
// ---------------------------------------------------------------------------

#[test]
fn pem_all_five_labels_line_endings_and_closing_newline_exclusion() -> Result<(), Box<dyn Error>> {
    let labels = [
        "PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
    ];

    for label in labels {
        let begin = format!("-----BEGIN {label}-----");
        let end = format!("-----END {label}-----");

        let variants = [
            ("lf_eof", format!("{begin}\nQQ==\n{end}"), 0),
            ("lf_trailing", format!("{begin}\nQQ==\n{end}\n"), 1),
            ("crlf_eof", format!("{begin}\r\nQQ==\r\n{end}"), 0),
            ("crlf_trailing", format!("{begin}\r\nQQ==\r\n{end}\r\n"), 2),
            ("mixed_lf_crlf", format!("{begin}\nQQ==\r\n{end}\n"), 1),
            ("mixed_crlf_lf", format!("{begin}\r\nQQ==\n{end}\r\n"), 2),
        ];

        for (variant_id, input, trailing_nl_bytes) in variants {
            let expected_end = input.len() - trailing_nl_bytes;
            let (spans, candidates) = scan_single(PemPrivateKeyDetector, &input)?;
            assert_eq!(
                spans,
                vec![(0, expected_end)],
                "case=pem_{label}_{variant_id}"
            );
            assert_eq!(candidates, 1, "case=pem_{label}_{variant_id}_candidates");
        }
    }

    // Multiline standard base64 alphabet (+, /, digits, upper/lower, single `=` padding)
    // preceded by multibyte UTF-8 line.
    let prefix = "é\n";
    let block = "-----BEGIN PRIVATE KEY-----\nABCD+/09\nefgh123=\n-----END PRIVATE KEY-----";
    let input = format!("{prefix}{block}\n");
    let (spans, candidates) = scan_single(PemPrivateKeyDetector, &input)?;
    assert_eq!(
        spans,
        vec![(prefix.len(), prefix.len() + block.len())],
        "case=pem_multiline_utf8_prefix"
    );
    assert_eq!(candidates, 1, "case=pem_multiline_utf8_prefix_candidates");
    Ok(())
}

#[test]
fn malformed_pem_opening_does_not_hide_later_key() -> Result<(), Box<dyn Error>> {
    let malformed = "-----BEGIN PRIVATE KEY----- (example)\n";
    let valid = "-----BEGIN EC PRIVATE KEY-----\nQQ==\n-----END EC PRIVATE KEY-----";
    let input = format!("{malformed}{valid}");
    let (spans, candidates) = scan_single(PemPrivateKeyDetector, &input)?;
    assert_eq!(spans, vec![(malformed.len(), input.len())]);
    assert_eq!(candidates, 1);
    Ok(())
}

#[test]
fn pem_exact_size_boundaries_16383_16384_16385() -> Result<(), Box<dyn Error>> {
    let begin = "-----BEGIN PRIVATE KEY-----";
    let end = "-----END PRIVATE KEY-----";
    let body = "A".repeat(16_328);

    // PRIVATE KEY + two CRLF + 16,328 A body = 27 + 2 + 16328 + 2 + 25 = 16,384 (accept)
    let len_16384 = format!("{begin}\r\n{body}\r\n{end}\r\n");
    assert_eq!(len_16384.len() - 2, 16_384);
    let (spans, candidates) = scan_single(PemPrivateKeyDetector, &len_16384)?;
    assert_eq!(spans, vec![(0, 16_384)], "case=pem_16384");
    assert_eq!(candidates, 1, "case=pem_16384_candidates");

    // First CRLF changed to LF = 16,383 (accept)
    let len_16383 = format!("{begin}\n{body}\r\n{end}\n");
    assert_eq!(len_16383.len() - 1, 16_383);
    let (spans, candidates) = scan_single(PemPrivateKeyDetector, &len_16383)?;
    assert_eq!(spans, vec![(0, 16_383)], "case=pem_16383");
    assert_eq!(candidates, 1, "case=pem_16383_candidates");

    // Split body after 4 bytes with LF = 16,385 (reject)
    let len_16385 = format!("{begin}\r\nAAAA\n{}\r\n{end}\r\n", "A".repeat(16_324));
    assert_eq!(len_16385.len() - 2, 16_385);
    let (spans, candidates) = scan_single(PemPrivateKeyDetector, &len_16385)?;
    assert!(spans.is_empty(), "case=pem_16385");
    assert_eq!(candidates, 1, "case=pem_16385_candidates");

    Ok(())
}

#[test]
fn pem_rejects_lone_cr_headers_blank_lines_padding_public_and_mismatches()
-> Result<(), Box<dyn Error>> {
    // Anchored supported BEGIN lines that must be charged once and rejected.
    let charged_rejects = [
        (
            "lone_cr_in_body",
            "-----BEGIN PRIVATE KEY-----\nQQ==\rQQ==\n-----END PRIVATE KEY-----",
        ),
        (
            "double_cr_before_lf_in_body",
            "-----BEGIN PRIVATE KEY-----\nQQ==\r\r\n-----END PRIVATE KEY-----",
        ),
        (
            "lone_cr_after_end",
            "-----BEGIN PRIVATE KEY-----\nQQ==\n-----END PRIVATE KEY-----\r",
        ),
        (
            "proc_type_header",
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nQQ==\n-----END RSA PRIVATE KEY-----",
        ),
        (
            "dek_info_header",
            "-----BEGIN RSA PRIVATE KEY-----\nDEK-Info: AES-128-CBC,00\nQQ==\n-----END RSA PRIVATE KEY-----",
        ),
        (
            "blank_line_before_body",
            "-----BEGIN PRIVATE KEY-----\n\nQQ==\n-----END PRIVATE KEY-----",
        ),
        (
            "blank_line_inside_body",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n\nQQ==\n-----END PRIVATE KEY-----",
        ),
        (
            "blank_line_after_body",
            "-----BEGIN PRIVATE KEY-----\nQQ==\n\n-----END PRIVATE KEY-----",
        ),
        (
            "empty_body",
            "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----",
        ),
        (
            "space_in_body",
            "-----BEGIN PRIVATE KEY-----\nQQ ==\n-----END PRIVATE KEY-----",
        ),
        (
            "tab_in_body",
            "-----BEGIN PRIVATE KEY-----\n\tQQ==\n-----END PRIVATE KEY-----",
        ),
        (
            "trailing_space_on_end",
            "-----BEGIN PRIVATE KEY-----\nQQ==\n-----END PRIVATE KEY----- ",
        ),
        (
            "leading_space_on_end",
            "-----BEGIN PRIVATE KEY-----\nQQ==\n -----END PRIVATE KEY-----",
        ),
        (
            "base64url_chars_rejected",
            "-----BEGIN PRIVATE KEY-----\nAA-_\n-----END PRIVATE KEY-----",
        ),
        (
            "body_not_mod4",
            "-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----",
        ),
        (
            "padding_before_data",
            "-----BEGIN PRIVATE KEY-----\n=AAA\n-----END PRIVATE KEY-----",
        ),
        (
            "padding_in_middle",
            "-----BEGIN PRIVATE KEY-----\nA=AA\n-----END PRIVATE KEY-----",
        ),
        (
            "padding_before_last_data",
            "-----BEGIN PRIVATE KEY-----\nAA=A\n-----END PRIVATE KEY-----",
        ),
        (
            "three_padding_chars",
            "-----BEGIN PRIVATE KEY-----\nA===\n-----END PRIVATE KEY-----",
        ),
        (
            "four_padding_chars",
            "-----BEGIN PRIVATE KEY-----\n====\n-----END PRIVATE KEY-----",
        ),
        (
            "padding_on_non_final_line",
            "-----BEGIN PRIVATE KEY-----\nQQ==\nAAAA\n-----END PRIVATE KEY-----",
        ),
        (
            "padding_split_across_lines",
            "-----BEGIN PRIVATE KEY-----\nQQ=\n=\n-----END PRIVATE KEY-----",
        ),
        (
            "mismatched_end_label",
            "-----BEGIN PRIVATE KEY-----\nQQ==\n-----END RSA PRIVATE KEY-----",
        ),
        ("unclosed_begin_only", "-----BEGIN PRIVATE KEY-----"),
        ("unclosed_with_body", "-----BEGIN PRIVATE KEY-----\nQQ==\n"),
    ];

    for (case_id, input) in charged_rejects {
        let (spans, candidates) = scan_single(PemPrivateKeyDetector, input)?;
        assert!(spans.is_empty(), "case={case_id}");
        assert_eq!(candidates, 1, "case={case_id}_candidates");
    }

    // Unsupported, public, unanchored, or lone-CR BEGIN lines (0 candidates charged).
    let uncharged_rejects = [
        (
            "public_key",
            "-----BEGIN PUBLIC KEY-----\nQQ==\n-----END PUBLIC KEY-----",
        ),
        (
            "rsa_public_key",
            "-----BEGIN RSA PUBLIC KEY-----\nQQ==\n-----END RSA PUBLIC KEY-----",
        ),
        (
            "certificate",
            "-----BEGIN CERTIFICATE-----\nQQ==\n-----END CERTIFICATE-----",
        ),
        (
            "dsa_private_key_unsupported",
            "-----BEGIN DSA PRIVATE KEY-----\nQQ==\n-----END DSA PRIVATE KEY-----",
        ),
        (
            "lowercase_label",
            "-----BEGIN private key-----\nQQ==\n-----END private key-----",
        ),
        (
            "leading_space_on_begin",
            " -----BEGIN PRIVATE KEY-----\nQQ==\n-----END PRIVATE KEY-----",
        ),
        (
            "trailing_space_on_begin",
            "-----BEGIN PRIVATE KEY----- \nQQ==\n-----END PRIVATE KEY-----",
        ),
        (
            "lone_cr_delimiters_only",
            "-----BEGIN PRIVATE KEY-----\rQQ==\r-----END PRIVATE KEY-----",
        ),
        (
            "lone_cr_before_begin",
            "prefix\r-----BEGIN PRIVATE KEY-----\nQQ==\n-----END PRIVATE KEY-----",
        ),
        ("stray_end_only", "-----END PRIVATE KEY-----"),
    ];

    for (case_id, input) in uncharged_rejects {
        let (spans, candidates) = scan_single(PemPrivateKeyDetector, input)?;
        assert!(spans.is_empty(), "case={case_id}");
        assert_eq!(candidates, 0, "case={case_id}_candidates");
    }

    Ok(())
}

#[test]
fn pem_nested_suppression_mismatched_close_and_unclosed_outer() -> Result<(), Box<dyn Error>> {
    // Frozen case: BEGIN private / BEGIN RSA private / QQ== / END RSA private / END private /
    // BEGIN EC private / QQ== / END EC private -> ONLY EC finding.
    let nested_prefix = "\
-----BEGIN PRIVATE KEY-----\n\
-----BEGIN RSA PRIVATE KEY-----\n\
QQ==\n\
-----END RSA PRIVATE KEY-----\n\
-----END PRIVATE KEY-----\n";
    let ec_block = "\
-----BEGIN EC PRIVATE KEY-----\n\
QQ==\n\
-----END EC PRIVATE KEY-----";
    let frozen = format!("{nested_prefix}{ec_block}\n");
    let (spans, candidates) = scan_single(PemPrivateKeyDetector, &frozen)?;
    assert_eq!(
        spans,
        vec![(nested_prefix.len(), nested_prefix.len() + ec_block.len())],
        "case=pem_frozen_nested"
    );
    assert_eq!(candidates, 2, "case=pem_frozen_nested_candidates");

    // Invalid line before nested inner block still tracks depth until outer ends.
    let invalid_then_nested = "\
-----BEGIN PRIVATE KEY-----\n\
Proc-Type: 4,ENCRYPTED\n\
-----BEGIN RSA PRIVATE KEY-----\n\
QQ==\n\
-----END RSA PRIVATE KEY-----\n\
-----END PRIVATE KEY-----\n";
    let input = format!("{invalid_then_nested}{ec_block}");
    let (spans, candidates) = scan_single(PemPrivateKeyDetector, &input)?;
    assert_eq!(
        spans,
        vec![(
            invalid_then_nested.len(),
            invalid_then_nested.len() + ec_block.len()
        )],
        "case=pem_invalid_then_nested"
    );
    assert_eq!(candidates, 2, "case=pem_invalid_then_nested_candidates");

    // Mismatched closing marker invalidates and closes current level, so following block succeeds.
    let mismatched_prefix = "\
-----BEGIN PRIVATE KEY-----\n\
QQ==\n\
-----END RSA PRIVATE KEY-----\n";
    let input = format!("{mismatched_prefix}{ec_block}");
    let (spans, candidates) = scan_single(PemPrivateKeyDetector, &input)?;
    assert_eq!(
        spans,
        vec![(
            mismatched_prefix.len(),
            mismatched_prefix.len() + ec_block.len()
        )],
        "case=pem_mismatched_closes_level"
    );
    assert_eq!(candidates, 2, "case=pem_mismatched_closes_level_candidates");

    // Mismatched inner closing marker closes inner level (depth 2 -> 1), then outer closes (1 -> 0).
    let mismatched_inner = "\
-----BEGIN PRIVATE KEY-----\n\
-----BEGIN RSA PRIVATE KEY-----\n\
QQ==\n\
-----END OPENSSH PRIVATE KEY-----\n\
-----END PRIVATE KEY-----\n";
    let input = format!("{mismatched_inner}{ec_block}");
    let (spans, candidates) = scan_single(PemPrivateKeyDetector, &input)?;
    assert_eq!(
        spans,
        vec![(
            mismatched_inner.len(),
            mismatched_inner.len() + ec_block.len()
        )],
        "case=pem_mismatched_inner_close"
    );
    assert_eq!(candidates, 2, "case=pem_mismatched_inner_close_candidates");

    // Unclosed outer suppresses nested valid blocks through EOF.
    let unclosed_outer = "\
-----BEGIN PRIVATE KEY-----\n\
-----BEGIN RSA PRIVATE KEY-----\n\
QQ==\n\
-----END RSA PRIVATE KEY-----\n\
-----BEGIN EC PRIVATE KEY-----\n\
QQ==\n\
-----END EC PRIVATE KEY-----\n";
    let (spans, candidates) = scan_single(PemPrivateKeyDetector, unclosed_outer)?;
    assert!(spans.is_empty(), "case=pem_unclosed_outer_suppresses_eof");
    assert_eq!(
        candidates, 1,
        "case=pem_unclosed_outer_suppresses_eof_candidates"
    );

    // Oversize outer containing nested valid block suppresses inner and resumes after outer ends.
    let oversize_nested = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----BEGIN RSA PRIVATE KEY-----\nQQ==\n-----END RSA PRIVATE KEY-----\n-----END PRIVATE KEY-----\n",
        "A".repeat(16_400)
    );
    let input = format!("{oversize_nested}{ec_block}");
    let (spans, candidates) = scan_single(PemPrivateKeyDetector, &input)?;
    assert_eq!(
        spans,
        vec![(
            oversize_nested.len(),
            oversize_nested.len() + ec_block.len()
        )],
        "case=pem_oversize_nested"
    );
    assert_eq!(candidates, 2, "case=pem_oversize_nested_candidates");

    Ok(())
}

#[test]
fn pem_budget_limits_and_stop_propagation() -> Result<(), Box<dyn Error>> {
    let input = "\
-----BEGIN PRIVATE KEY-----\n\
Proc-Type: 4,ENCRYPTED\n\
-----END PRIVATE KEY-----\n\
-----BEGIN EC PRIVATE KEY-----\n\
QQ==\n\
-----END EC PRIVATE KEY-----\n\
-----BEGIN RSA PRIVATE KEY-----\n\
QQ==\n\
-----END RSA PRIVATE KEY-----\n";

    let scanner = Scanner::builder()
        .with_budget(ScanBudget::new(1, 10))
        .register(PemPrivateKeyDetector)
        .build()?;
    let report = scanner.scan(input)?;
    assert_eq!(
        report.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted),
        "case=pem_cand_budget_1"
    );
    assert_eq!(report.candidates_evaluated(), 1);
    assert!(report.findings().is_empty());

    let scanner = Scanner::builder()
        .with_budget(ScanBudget::new(10, 1))
        .register(PemPrivateKeyDetector)
        .build()?;
    let report = scanner.scan(input)?;
    assert_eq!(
        report.status(),
        ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted),
        "case=pem_res_budget_1"
    );
    assert_eq!(report.findings().len(), 1);
    Ok(())
}

// ---------------------------------------------------------------------------
// Connection Strings (`secret_connection_string`)
// ---------------------------------------------------------------------------

#[test]
fn connection_string_all_seven_schemes_wrapper_ports_and_length_caps() -> Result<(), Box<dyn Error>>
{
    let schemes = [
        "postgres",
        "postgresql",
        "mysql",
        "mongodb",
        "mongodb+srv",
        "redis",
        "rediss",
    ];
    let body = "://u%3A:p%40@h:12345/a%20b?q=?@#f?";
    for scheme in schemes {
        let uri = format!("{scheme}{body}");
        let (spans, candidates) = scan_single(ConnectionStringDetector, &uri)?;
        assert_eq!(spans, vec![(0, uri.len())], "case=scheme_{scheme}");
        assert_eq!(candidates, 1, "case=scheme_{scheme}_candidates");

        // Single-line positive wrapper: `é(` (3 UTF-8 bytes) and `),`.
        let wrapped = format!("é({uri}),");
        let (spans, candidates) = scan_single(ConnectionStringDetector, &wrapped)?;
        assert_eq!(
            spans,
            vec![(3, 3 + uri.len())],
            "case=scheme_{scheme}_wrapper"
        );
        assert_eq!(candidates, 1, "case=scheme_{scheme}_wrapper_candidates");
    }

    // Single `h` host and ports 0 / 00000 / 65536 / 99999, optional suffixes & empty query/fragment.
    let valid_variants = [
        ("single_h", "redis://u:p@h"),
        ("port_0", "redis://u:p@h:0"),
        ("port_00000", "redis://u:p@h:00000"),
        ("port_65536", "redis://u:p@h:65536"),
        ("port_99999", "redis://u:p@h:99999"),
        ("path_only", "redis://u:p@h/db/0"),
        ("query_only", "redis://u:p@h?a=1&b=2+3"),
        ("query_empty", "redis://u:p@h?"),
        ("fragment_only", "redis://u:p@h#frag"),
        ("fragment_empty", "redis://u:p@h#"),
        ("empty_query_and_frag", "redis://u:p@h?#"),
        ("path_empty_query_frag", "redis://u:p@h/?#"),
        ("hex_lower_upper", "redis://u%0a:p%Ff@h/a%AF?q=%09#f%00"),
        ("userinfo_unreserved", "redis://u-._~1:p-._~2@h-1.local"),
        ("question_in_frag", "redis://u:p@h#a?b?c"),
    ];
    for (case_id, uri) in valid_variants {
        let (spans, candidates) = scan_single(ConnectionStringDetector, uri)?;
        assert_eq!(spans, vec![(0, uri.len())], "case={case_id}");
        assert_eq!(candidates, 1, "case={case_id}_candidates");
    }

    // Length cap: pad `redis://u:p@h/` with `A` for totals 2047, 2048, 2049.
    let base = "redis://u:p@h/";
    let len_2047 = format!("{base}{}", "A".repeat(2047 - base.len()));
    let len_2048 = format!("{base}{}", "A".repeat(2048 - base.len()));
    let len_2049 = format!("{base}{}", "A".repeat(2049 - base.len()));
    assert_eq!(len_2047.len(), 2047);
    assert_eq!(len_2048.len(), 2048);
    assert_eq!(len_2049.len(), 2049);

    assert_eq!(
        scan_single(ConnectionStringDetector, &len_2047)?.0,
        vec![(0, 2047)],
        "case=uri_2047"
    );
    assert_eq!(
        scan_single(ConnectionStringDetector, &len_2048)?.0,
        vec![(0, 2048)],
        "case=uri_2048"
    );
    let (spans, candidates) = scan_single(ConnectionStringDetector, &len_2049)?;
    assert!(spans.is_empty(), "case=uri_2049");
    assert_eq!(candidates, 1, "case=uri_2049_candidates");

    Ok(())
}

#[test]
fn connection_string_rejects_malformed_components_and_consumes_maximal_token()
-> Result<(), Box<dyn Error>> {
    let charged_rejects = [
        ("empty_after_scheme", "redis://"),
        ("missing_userinfo", "redis://h"),
        ("missing_password_colon", "redis://u@h"),
        ("empty_username", "redis://:p@h"),
        ("empty_password", "redis://u:@h"),
        ("empty_both_creds", "redis://:@h"),
        ("empty_host", "redis://u:p@"),
        ("empty_host_with_path", "redis://u:p@/db"),
        ("empty_host_with_port", "redis://u:p@:6379"),
        ("empty_port", "redis://u:p@h:"),
        ("empty_port_with_path", "redis://u:p@h:/db"),
        ("six_digit_port", "redis://u:p@h:123456"),
        ("six_digit_port_with_path", "redis://u:p@h:123456/db"),
        ("non_digit_port", "redis://u:p@h:63a9"),
        ("second_colon_in_hostport", "redis://u:p@h:12:34"),
        ("second_authority_at", "redis://u:p@a@h"),
        ("second_userinfo_at", "redis://u@x:p@h"),
        ("second_userinfo_colon", "redis://u:p:x@h"),
        ("disallowed_plus_in_user", "redis://u+1:p@h"),
        ("disallowed_amp_in_pass", "redis://u:p&1@h"),
        ("disallowed_eq_in_pass", "redis://u:p=1@h"),
        ("disallowed_underscore_host", "redis://u:p@h_1"),
        ("disallowed_tilde_host", "redis://u:p@h~1"),
        ("percent_in_host", "redis://u:p@h%20"),
        ("second_raw_hash", "redis://u:p@h#a#b"),
        ("double_raw_hash", "redis://u:p@h##"),
        ("second_raw_hash_after_query", "redis://u:p@h/p?q=1#a#b"),
        ("malformed_pct_user_trunc1", "redis://u%:p@h"),
        ("malformed_pct_user_trunc2", "redis://u%2:p@h"),
        ("malformed_pct_user_hex", "redis://u%2G:p@h"),
        ("malformed_pct_user_double", "redis://u%%20:p@h"),
        ("malformed_pct_pass_trunc", "redis://u:p%2@h"),
        ("malformed_pct_pass_hex", "redis://u:p%0g@h"),
        ("malformed_pct_path_trunc", "redis://u:p@h/a%2"),
        ("malformed_pct_path_hex", "redis://u:p@h/a%G0"),
        ("malformed_pct_query_trunc", "redis://u:p@h?q=%"),
        ("malformed_pct_query_hex", "redis://u:p@h?q=%0z"),
        ("malformed_pct_frag_trunc", "redis://u:p@h#f%1"),
        ("malformed_pct_frag_hex", "redis://u:p@h#f%ZZ"),
        // Nested scheme in same maximal run cannot restart.
        ("nested_after_slash", "redis://bad/redis://u:p@h"),
        ("nested_after_hash", "redis://u:p@h#bad#redis://u:p@h"),
        ("nested_after_bad_pct", "redis://u:p@h/a%ZZ/redis://u:p@h"),
    ];

    for (case_id, input) in charged_rejects {
        let (spans, candidates) = scan_single(ConnectionStringDetector, input)?;
        assert!(spans.is_empty(), "case={case_id}");
        assert_eq!(candidates, 1, "case={case_id}_candidates");
    }

    // Oversize with nested scheme in same run cannot restart.
    let over_nested = format!("redis://u:p@h/{}/redis://u:p@h", "A".repeat(2040));
    let (spans, candidates) = scan_single(ConnectionStringDetector, &over_nested)?;
    assert!(spans.is_empty(), "case=uri_oversize_nested_same_run");
    assert_eq!(
        candidates, 1,
        "case=uri_oversize_nested_same_run_candidates"
    );

    // Comma or space delimiter ends malformed/oversize run and yields later valid URI only.
    let valid_tail = "redis://u:p@h";
    for (case_id, prefix) in [
        ("comma_after_malformed", "redis://bad,"),
        ("space_after_malformed", "redis://bad "),
        ("comma_after_bad_pct", "redis://u:p@h/a%ZZ,"),
    ] {
        let input = format!("{prefix}{valid_tail}");
        let (spans, candidates) = scan_single(ConnectionStringDetector, &input)?;
        assert_eq!(
            spans,
            vec![(prefix.len(), prefix.len() + valid_tail.len())],
            "case={case_id}"
        );
        assert_eq!(candidates, 2, "case={case_id}_candidates");
    }

    let over_prefix = format!("redis://u:p@h/{},", "A".repeat(2040));
    let input = format!("{over_prefix}{valid_tail}");
    let (spans, candidates) = scan_single(ConnectionStringDetector, &input)?;
    assert_eq!(
        spans,
        vec![(over_prefix.len(), over_prefix.len() + valid_tail.len())],
        "case=uri_oversize_comma_resume"
    );
    assert_eq!(candidates, 2, "case=uri_oversize_comma_resume_candidates");

    // Unsupported schemes, wrong case, and forbidden left word boundaries charge 0 candidates.
    let uncharged_rejects = [
        ("upper_scheme", "REDIS://u:p@h"),
        ("mixed_scheme", "Postgres://u:p@h"),
        ("mixed_srv", "mongodb+SRV://u:p@h"),
        ("http_scheme", "http://u:p@h"),
        ("amqp_scheme", "amqp://u:p@h"),
        ("left_alpha", "xredis://u:p@h"),
        ("left_digit", "9redis://u:p@h"),
        ("left_underscore", "_redis://u:p@h"),
        ("left_hyphen", "-redis://u:p@h"),
    ];
    for (case_id, input) in uncharged_rejects {
        let (spans, candidates) = scan_single(ConnectionStringDetector, input)?;
        assert!(spans.is_empty(), "case={case_id}");
        assert_eq!(candidates, 0, "case={case_id}_candidates");
    }

    Ok(())
}

#[test]
fn connection_string_budget_limits_and_stop_propagation() -> Result<(), Box<dyn Error>> {
    let input = "redis://bad redis://u:p@h mysql://u:p@h";
    let scanner = Scanner::builder()
        .with_budget(ScanBudget::new(1, 10))
        .register(ConnectionStringDetector)
        .build()?;
    let report = scanner.scan(input)?;
    assert_eq!(
        report.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted),
        "case=uri_cand_budget_1"
    );
    assert_eq!(report.candidates_evaluated(), 1);
    assert!(report.findings().is_empty());

    let scanner = Scanner::builder()
        .with_budget(ScanBudget::new(10, 1))
        .register(ConnectionStringDetector)
        .build()?;
    let report = scanner.scan(input)?;
    assert_eq!(
        report.status(),
        ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted),
        "case=uri_res_budget_1"
    );
    assert_eq!(report.findings().len(), 1);
    Ok(())
}

// ---------------------------------------------------------------------------
// Privacy & Metadata-Only Guarantees (A04 / T00.7)
// ---------------------------------------------------------------------------

#[test]
fn structured_findings_and_reports_never_expose_raw_or_decoded_markers()
-> Result<(), Box<dyn Error>> {
    // Synthetic base64/percent payloads whose decoded forms are distinct markers:
    // - JWT header `eyJTWU5USF9KV1Q` -> `{"SYNTH_JWT`
    // - PEM body `U1lOVEhfUEVN` -> `SYNTH_PEM`
    // - URI userinfo `%53%59%4E%54%48` -> `SYNTH`
    let raw_jwt_marker = "TWU5USF9KV1Q";
    let raw_pem_marker = "U1lOVEhfUEVN";
    let raw_uri_marker = "SYNTH_URI_PASS_99";
    let decoded_markers = ["SYNTH_JWT", "SYNTH_PEM", "SYNTH"];

    let input = format!(
        "eyJ{raw_jwt_marker}.AAA.BBB\n\
         -----BEGIN PRIVATE KEY-----\n\
         {raw_pem_marker}\n\
         -----END PRIVATE KEY-----\n\
         postgres://%53%59%4E%54%48:{raw_uri_marker}@db.example:5432/app\n"
    );

    let (scanner, _) = all_structured_scanners()?;
    let report = scanner.scan(&input)?;
    assert_eq!(report.status(), ScanStatus::Complete, "case=privacy_status");
    assert_eq!(report.findings().len(), 3, "case=privacy_count");

    let channels = [
        ("report_debug", format!("{report:?}")),
        ("report_alt_debug", format!("{report:#?}")),
        ("finding0_debug", format!("{:?}", report.findings()[0])),
        ("finding1_debug", format!("{:?}", report.findings()[1])),
        ("finding2_debug", format!("{:?}", report.findings()[2])),
        ("jwt_detector_debug", format!("{JwtDetector:?}")),
        ("pem_detector_debug", format!("{PemPrivateKeyDetector:?}")),
        (
            "uri_detector_debug",
            format!("{ConnectionStringDetector:?}"),
        ),
    ];

    for (channel_id, text) in channels {
        for (marker_id, marker) in [
            ("raw_jwt", raw_jwt_marker),
            ("raw_pem", raw_pem_marker),
            ("raw_uri", raw_uri_marker),
            ("decoded_jwt", decoded_markers[0]),
            ("decoded_pem", decoded_markers[1]),
            ("decoded_uri", decoded_markers[2]),
        ] {
            assert!(
                !text.contains(marker),
                "leak detected: channel={channel_id} marker={marker_id}"
            );
        }
    }

    Ok(())
}
