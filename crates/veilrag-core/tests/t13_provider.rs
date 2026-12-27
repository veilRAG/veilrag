use std::error::Error;

use veilrag_core::detectors::common::{
    AnthropicDetector, AwsAccessKeyIdDetector, GithubDetector, OpenAiDetector, StripeDetector,
};
use veilrag_core::{Detector, IncompleteReason, ScanBudget, ScanStatus, Scanner, Severity};

#[derive(Clone, Copy)]
struct ProviderCase {
    label: &'static str,
    id: &'static str,
    severity: Severity,
    prefixes: &'static [&'static str],
    min_len: usize,
    max_len: usize,
    valid_charges: usize,
    narrow_alphabet: bool,
}

const PROVIDERS: [ProviderCase; 5] = [
    ProviderCase {
        label: "openai",
        id: "secret_openai",
        severity: Severity::Critical,
        prefixes: &["sk-proj-"],
        min_len: 48,
        max_len: 256,
        valid_charges: 2,
        narrow_alphabet: false,
    },
    ProviderCase {
        label: "anthropic",
        id: "secret_anthropic",
        severity: Severity::Critical,
        prefixes: &["sk-ant-api03-"],
        min_len: 80,
        max_len: 128,
        valid_charges: 2,
        narrow_alphabet: false,
    },
    ProviderCase {
        label: "aws_access_key_id",
        id: "secret_aws_access_key_id",
        severity: Severity::High,
        prefixes: &["AKIA", "ASIA"],
        min_len: 16,
        max_len: 16,
        valid_charges: 1,
        narrow_alphabet: true,
    },
    ProviderCase {
        label: "stripe",
        id: "secret_stripe",
        severity: Severity::Critical,
        prefixes: &["sk_live_", "sk_test_"],
        min_len: 24,
        max_len: 128,
        valid_charges: 2,
        narrow_alphabet: true,
    },
    ProviderCase {
        label: "github",
        id: "secret_github",
        severity: Severity::Critical,
        prefixes: &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"],
        min_len: 36,
        max_len: 36,
        valid_charges: 2,
        narrow_alphabet: true,
    },
];

fn all_providers_scanner() -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder()
        .register(OpenAiDetector)
        .register(AnthropicDetector)
        .register(AwsAccessKeyIdDetector)
        .register(StripeDetector)
        .register(GithubDetector)
        .build()?)
}

fn all_providers_scanner_reverse() -> Result<Scanner, Box<dyn Error>> {
    Ok(Scanner::builder()
        .register(GithubDetector)
        .register(StripeDetector)
        .register(AwsAccessKeyIdDetector)
        .register(AnthropicDetector)
        .register(OpenAiDetector)
        .build()?)
}

fn single_detector_scanner(label: &str, budget: ScanBudget) -> Result<Scanner, Box<dyn Error>> {
    let builder = Scanner::builder().with_budget(budget);
    let builder = match label {
        "openai" => builder.register(OpenAiDetector),
        "anthropic" => builder.register(AnthropicDetector),
        "aws_access_key_id" => builder.register(AwsAccessKeyIdDetector),
        "stripe" => builder.register(StripeDetector),
        "github" => builder.register(GithubDetector),
        _ => return Err("unknown provider test label".into()),
    };
    Ok(builder.build()?)
}

fn runtime_a_token(prefix: &str, suffix_len: usize) -> String {
    let mut token = String::with_capacity(prefix.len() + suffix_len);
    token.push_str(prefix);
    token.push_str(&"A".repeat(suffix_len));
    token
}

fn runtime_pattern_token(prefix: &str, pattern: &str, suffix_len: usize) -> String {
    let mut token = String::with_capacity(prefix.len() + suffix_len);
    token.push_str(prefix);
    let pattern_bytes = pattern.as_bytes();
    for i in 0..suffix_len {
        let ch = pattern_bytes[i % pattern_bytes.len()] as char;
        token.push(ch);
    }
    token
}

#[test]
fn detector_ids_severities_and_registration_order_match_contract() -> Result<(), Box<dyn Error>> {
    assert_eq!(OpenAiDetector.id(), OpenAiDetector::ID);
    assert_eq!(OpenAiDetector.id().as_str(), "secret_openai");
    assert_eq!(OpenAiDetector.severity(), Severity::Critical);

    assert_eq!(AnthropicDetector.id(), AnthropicDetector::ID);
    assert_eq!(AnthropicDetector.id().as_str(), "secret_anthropic");
    assert_eq!(AnthropicDetector.severity(), Severity::Critical);

    assert_eq!(AwsAccessKeyIdDetector.id(), AwsAccessKeyIdDetector::ID);
    assert_eq!(
        AwsAccessKeyIdDetector.id().as_str(),
        "secret_aws_access_key_id"
    );
    assert_eq!(AwsAccessKeyIdDetector.severity(), Severity::High);

    assert_eq!(StripeDetector.id(), StripeDetector::ID);
    assert_eq!(StripeDetector.id().as_str(), "secret_stripe");
    assert_eq!(StripeDetector.severity(), Severity::Critical);

    assert_eq!(GithubDetector.id(), GithubDetector::ID);
    assert_eq!(GithubDetector.id().as_str(), "secret_github");
    assert_eq!(GithubDetector.severity(), Severity::Critical);

    let forward = all_providers_scanner()?;
    let reverse = all_providers_scanner_reverse()?;
    let parts: Vec<String> = PROVIDERS
        .iter()
        .map(|case| runtime_a_token(case.prefixes[0], case.min_len))
        .collect();
    let combined = parts.join(" ");

    let fwd_report = forward.scan(&combined)?;
    let rev_report = reverse.scan(&combined)?;
    assert_eq!(fwd_report, rev_report);
    assert_eq!(fwd_report.status(), ScanStatus::Complete);
    assert_eq!(fwd_report.findings().len(), 5);
    assert_eq!(fwd_report.candidates_evaluated(), 9);
    Ok(())
}

#[test]
fn all_prefixes_validate_inclusive_limits_and_reject_short_or_oversize()
-> Result<(), Box<dyn Error>> {
    let scanner = all_providers_scanner()?;

    for case in PROVIDERS {
        for (prefix_idx, &prefix) in case.prefixes.iter().enumerate() {
            // Bare prefix (zero-length suffix): invalid, charges 1.
            let bare_report = scanner.scan(prefix)?;
            assert_eq!(
                bare_report.status(),
                ScanStatus::Complete,
                "case={} prefix_idx={prefix_idx} bare",
                case.label
            );
            assert!(
                bare_report.findings().is_empty(),
                "case={} prefix_idx={prefix_idx} bare",
                case.label
            );
            assert_eq!(
                bare_report.candidates_evaluated(),
                1,
                "case={} prefix_idx={prefix_idx} bare",
                case.label
            );

            // One shorter than minimum: invalid, charges 1.
            let short = runtime_a_token(prefix, case.min_len - 1);
            let short_report = scanner.scan(&short)?;
            assert_eq!(
                short_report.status(),
                ScanStatus::Complete,
                "case={} prefix_idx={prefix_idx} min_minus_1",
                case.label
            );
            assert!(
                short_report.findings().is_empty(),
                "case={} prefix_idx={prefix_idx} min_minus_1",
                case.label
            );
            assert_eq!(
                short_report.candidates_evaluated(),
                1,
                "case={} prefix_idx={prefix_idx} min_minus_1",
                case.label
            );

            // Exact minimum and exact maximum (deduplicated when equal).
            let valid_lengths: &[usize] = if case.min_len == case.max_len {
                &[case.min_len]
            } else {
                &[case.min_len, case.max_len]
            };
            for &len in valid_lengths {
                let token = runtime_a_token(prefix, len);
                let report = scanner.scan(&token)?;
                assert_eq!(
                    report.status(),
                    ScanStatus::Complete,
                    "case={} prefix_idx={prefix_idx} len={len}",
                    case.label
                );
                assert_eq!(
                    report.candidates_evaluated(),
                    case.valid_charges,
                    "case={} prefix_idx={prefix_idx} len={len}",
                    case.label
                );
                assert_eq!(
                    report.findings().len(),
                    1,
                    "case={} prefix_idx={prefix_idx} len={len}",
                    case.label
                );
                let finding = &report.findings()[0];
                assert_eq!(
                    finding.detector_id().as_str(),
                    case.id,
                    "case={} prefix_idx={prefix_idx} len={len}",
                    case.label
                );
                assert_eq!(
                    finding.severity(),
                    case.severity,
                    "case={} prefix_idx={prefix_idx} len={len}",
                    case.label
                );
                assert_eq!(
                    finding.span().as_range(),
                    0..token.len(),
                    "case={} prefix_idx={prefix_idx} len={len}",
                    case.label
                );
            }

            // One longer than maximum: invalid, rejected whole, charges 1.
            let oversize = runtime_a_token(prefix, case.max_len + 1);
            let oversize_report = scanner.scan(&oversize)?;
            assert_eq!(
                oversize_report.status(),
                ScanStatus::Complete,
                "case={} prefix_idx={prefix_idx} max_plus_1",
                case.label
            );
            assert!(
                oversize_report.findings().is_empty(),
                "case={} prefix_idx={prefix_idx} max_plus_1",
                case.label
            );
            assert_eq!(
                oversize_report.candidates_evaluated(),
                1,
                "case={} prefix_idx={prefix_idx} max_plus_1",
                case.label
            );
        }
    }
    Ok(())
}

#[test]
fn multibyte_wrappers_and_repeated_space_separated_matches_preserve_exact_spans()
-> Result<(), Box<dyn Error>> {
    let scanner = all_providers_scanner()?;

    for case in PROVIDERS {
        for (prefix_idx, &prefix) in case.prefixes.iter().enumerate() {
            let token = runtime_a_token(prefix, case.min_len);
            let wrapped = format!("é({token}),");
            let wrapped_report = scanner.scan(&wrapped)?;
            assert_eq!(
                wrapped_report.status(),
                ScanStatus::Complete,
                "case={} prefix_idx={prefix_idx} wrapped",
                case.label
            );
            assert_eq!(
                wrapped_report.candidates_evaluated(),
                case.valid_charges,
                "case={} prefix_idx={prefix_idx} wrapped",
                case.label
            );
            assert_eq!(
                wrapped_report.findings().len(),
                1,
                "case={} prefix_idx={prefix_idx} wrapped",
                case.label
            );
            let first = &wrapped_report.findings()[0];
            assert_eq!(first.detector_id().as_str(), case.id);
            assert_eq!(first.severity(), case.severity);
            assert_eq!(first.span().start(), 3);
            assert_eq!(first.span().end(), 3 + token.len());
            assert!(
                first.span().slice(&wrapped) == Some(token.as_str()),
                "case={} prefix_idx={prefix_idx} wrapped slice mismatch",
                case.label
            );

            // Repeat separated by space after `),`.
            let repeated = format!("é({token}), {token}");
            let second_start = 3 + token.len() + 3;
            let second_end = second_start + token.len();
            let repeated_report = scanner.scan(&repeated)?;
            assert_eq!(
                repeated_report.status(),
                ScanStatus::Complete,
                "case={} prefix_idx={prefix_idx} repeated",
                case.label
            );
            assert_eq!(
                repeated_report.candidates_evaluated(),
                case.valid_charges * 2,
                "case={} prefix_idx={prefix_idx} repeated",
                case.label
            );
            assert_eq!(
                repeated_report.findings().len(),
                2,
                "case={} prefix_idx={prefix_idx} repeated",
                case.label
            );
            assert_eq!(
                repeated_report.findings()[0].span().as_range(),
                3..(3 + token.len())
            );
            assert_eq!(
                repeated_report.findings()[1].span().as_range(),
                second_start..second_end
            );
            for finding in repeated_report.findings() {
                assert_eq!(finding.detector_id().as_str(), case.id);
                assert_eq!(finding.severity(), case.severity);
            }
        }
    }
    Ok(())
}

#[test]
fn rejects_left_word_adjacencies_and_wrong_case_prefixes_without_charging()
-> Result<(), Box<dyn Error>> {
    let scanner = all_providers_scanner()?;

    for case in PROVIDERS {
        for (prefix_idx, &prefix) in case.prefixes.iter().enumerate() {
            let token = runtime_a_token(prefix, case.min_len);
            for left in ['x', '_', '-', '0', 'Z'] {
                let embedded = format!("{left}{token}");
                let report = scanner.scan(&embedded)?;
                assert_eq!(
                    report.status(),
                    ScanStatus::Complete,
                    "case={} prefix_idx={prefix_idx} left={left}",
                    case.label
                );
                assert!(
                    report.findings().is_empty(),
                    "case={} prefix_idx={prefix_idx} left={left}",
                    case.label
                );
                assert_eq!(
                    report.candidates_evaluated(),
                    0,
                    "case={} prefix_idx={prefix_idx} left={left}",
                    case.label
                );
            }
        }
    }

    let wrong_case_cases: [(&str, &str, usize); 11] = [
        ("openai_upper", "SK-PROJ-", 48),
        ("openai_mixed", "sk-Proj-", 48),
        ("anthropic_upper", "SK-ANT-API03-", 80),
        ("anthropic_mixed", "sk-ant-API03-", 80),
        ("aws_akia_lower", "akia", 16),
        ("aws_akia_mixed", "Akia", 16),
        ("aws_asia_lower", "asia", 16),
        ("stripe_live_upper", "SK_LIVE_", 24),
        ("stripe_test_mixed", "sk_Test_", 24),
        ("github_ghp_upper", "GHP_", 36),
        ("github_ghr_mixed", "ghR_", 36),
    ];

    for (case_id, bad_prefix, len) in wrong_case_cases {
        let token = runtime_a_token(bad_prefix, len);
        let report = scanner.scan(&token)?;
        assert_eq!(report.status(), ScanStatus::Complete, "{case_id}");
        assert!(report.findings().is_empty(), "{case_id}");
        assert_eq!(report.candidates_evaluated(), 0, "{case_id}");
    }
    Ok(())
}

#[test]
fn rejects_lowercase_aws_embedded_and_trailing_separators_for_narrow_classes()
-> Result<(), Box<dyn Error>> {
    let scanner = all_providers_scanner()?;

    // Lowercase in AWS suffix is rejected whole and charges 1.
    for prefix in ["AKIA", "ASIA"] {
        for (variant, suffix) in [
            ("all_lower", "a".repeat(16)),
            ("trailing_lower", format!("{}a", "A".repeat(15))),
            ("leading_lower", format!("a{}", "A".repeat(15))),
            (
                "middle_lower",
                format!("{}a{}", "A".repeat(7), "A".repeat(8)),
            ),
        ] {
            let token = format!("{prefix}{suffix}");
            let report = scanner.scan(&token)?;
            assert_eq!(report.status(), ScanStatus::Complete, "aws_{variant}");
            assert!(report.findings().is_empty(), "aws_{variant}");
            assert_eq!(report.candidates_evaluated(), 1, "aws_{variant}");
        }

        // Valid AWS with mixed uppercase letters and digits.
        let valid_mixed = format!("{prefix}A0B1C2D3E4F5G6H7");
        let report = scanner.scan(&valid_mixed)?;
        assert_eq!(report.status(), ScanStatus::Complete);
        assert_eq!(report.candidates_evaluated(), 1);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(
            report.findings()[0].detector_id().as_str(),
            "secret_aws_access_key_id"
        );
        assert_eq!(report.findings()[0].severity(), Severity::High);
    }

    // Embedded `_` and `-` in Stripe and GitHub (both within-length and after valid-length prefix).
    for case in PROVIDERS.iter().filter(|c| c.narrow_alphabet) {
        for (prefix_idx, &prefix) in case.prefixes.iter().enumerate() {
            let half = case.min_len / 2;
            let rest = case.min_len - half - 1;
            let embedded_cases = [
                (
                    "embedded_underscore_same_len",
                    format!("{prefix}{}_{}", "A".repeat(half), "B".repeat(rest)),
                ),
                (
                    "embedded_hyphen_same_len",
                    format!("{prefix}{}-{}", "A".repeat(half), "B".repeat(rest)),
                ),
                (
                    "embedded_underscore_after_valid",
                    format!("{prefix}{}_{}", "A".repeat(case.min_len), "B".repeat(4)),
                ),
                (
                    "embedded_hyphen_after_valid",
                    format!("{prefix}{}-{}", "A".repeat(case.min_len), "B".repeat(4)),
                ),
                (
                    "trailing_underscore_at_min_len",
                    format!("{prefix}{}_", "A".repeat(case.min_len - 1)),
                ),
                (
                    "trailing_hyphen_at_min_len",
                    format!("{prefix}{}-", "A".repeat(case.min_len - 1)),
                ),
                (
                    "trailing_underscore_after_valid",
                    format!("{prefix}{}_", "A".repeat(case.min_len)),
                ),
                (
                    "trailing_hyphen_after_valid",
                    format!("{prefix}{}-", "A".repeat(case.min_len)),
                ),
            ];

            for (variant, input) in embedded_cases {
                let report = scanner.scan(&input)?;
                assert_eq!(
                    report.status(),
                    ScanStatus::Complete,
                    "case={} prefix_idx={prefix_idx} variant={variant}",
                    case.label
                );
                assert!(
                    report.findings().is_empty(),
                    "case={} prefix_idx={prefix_idx} variant={variant}",
                    case.label
                );
                assert_eq!(
                    report.candidates_evaluated(),
                    1,
                    "case={} prefix_idx={prefix_idx} variant={variant}",
                    case.label
                );
            }
        }
    }

    // Stripe and GitHub accept mixed lowercase, uppercase, and digits.
    for (label, prefix, len, expected_id) in [
        ("stripe_live_mixed", "sk_live_", 24, "secret_stripe"),
        ("stripe_test_mixed", "sk_test_", 128, "secret_stripe"),
        ("github_ghp_mixed", "ghp_", 36, "secret_github"),
        ("github_ghs_mixed", "ghs_", 36, "secret_github"),
    ] {
        let token = runtime_pattern_token(prefix, "aZ09bY18", len);
        let report = scanner.scan(&token)?;
        assert_eq!(report.status(), ScanStatus::Complete, "{label}");
        assert_eq!(report.candidates_evaluated(), 2, "{label}");
        assert_eq!(report.findings().len(), 1, "{label}");
        assert_eq!(report.findings()[0].detector_id().as_str(), expected_id);
        assert_eq!(report.findings()[0].span().as_range(), 0..token.len());
    }
    Ok(())
}

#[test]
fn openai_and_anthropic_accept_internal_underscores_and_hyphens() -> Result<(), Box<dyn Error>> {
    let scanner = all_providers_scanner()?;

    let cases = [
        ("openai_min_mixed", "sk-proj-", 48, "secret_openai"),
        ("openai_max_mixed", "sk-proj-", 256, "secret_openai"),
        (
            "anthropic_min_mixed",
            "sk-ant-api03-",
            80,
            "secret_anthropic",
        ),
        (
            "anthropic_max_mixed",
            "sk-ant-api03-",
            128,
            "secret_anthropic",
        ),
    ];

    for (label, prefix, len, expected_id) in cases {
        let token = runtime_pattern_token(prefix, "Ab0_Cd1-Ef2", len);
        let report = scanner.scan(&token)?;
        assert_eq!(report.status(), ScanStatus::Complete, "{label}");
        assert_eq!(report.candidates_evaluated(), 2, "{label}");
        assert_eq!(report.findings().len(), 1, "{label}");
        assert_eq!(report.findings()[0].detector_id().as_str(), expected_id);
        assert_eq!(report.findings()[0].severity(), Severity::Critical);
        assert_eq!(report.findings()[0].span().as_range(), 0..token.len());
    }
    Ok(())
}

#[test]
fn rejected_maximal_runs_skip_monotonically_without_matching_embedded_suffix()
-> Result<(), Box<dyn Error>> {
    let scanner = all_providers_scanner()?;

    let valid_openai = runtime_a_token("sk-proj-", 48);
    let valid_stripe = runtime_a_token("sk_live_", 24);
    let valid_aws = runtime_a_token("AKIA", 16);
    let valid_github = runtime_a_token("ghp_", 36);

    let cases = [
        (
            "oversize_openai_containing_openai",
            format!("sk-proj-{}-{valid_openai}", "A".repeat(250)),
            1,
        ),
        (
            "narrow_stripe_containing_stripe",
            format!("sk_live_short_{valid_stripe}"),
            1,
        ),
        (
            "narrow_aws_containing_aws",
            format!("AKIAbad_{valid_aws}"),
            1,
        ),
        (
            "narrow_github_containing_github",
            format!("ghp_short_{valid_github}"),
            1,
        ),
        (
            "malformed_aws_fused_with_openai",
            format!("AKIAshort-{valid_openai}"),
            1,
        ),
    ];

    for (case_id, input, expected_charges) in cases {
        let report = scanner.scan(&input)?;
        assert_eq!(report.status(), ScanStatus::Complete, "{case_id}");
        assert!(report.findings().is_empty(), "{case_id}");
        assert_eq!(report.candidates_evaluated(), expected_charges, "{case_id}");
    }

    // Valid token immediately after a rejected maximal run and separator is still found.
    let mixed = format!("sk-proj-short; {valid_openai}");
    let report = scanner.scan(&mixed)?;
    assert_eq!(report.status(), ScanStatus::Complete);
    assert_eq!(report.candidates_evaluated(), 3);
    assert_eq!(report.findings().len(), 1);
    assert_eq!(
        report.findings()[0].span().as_range(),
        15..(15 + valid_openai.len())
    );
    Ok(())
}

#[test]
fn budgets_match_contract_for_openai_other_entropy_classes_aws_and_invalid_shapes()
-> Result<(), Box<dyn Error>> {
    // OpenAI candidate budget limits 0, 1, 2 on one valid token.
    let openai_valid = runtime_a_token("sk-proj-", 48);

    let budget_0 =
        single_detector_scanner("openai", ScanBudget::new(0, 10))?.scan(&openai_valid)?;
    assert_eq!(
        budget_0.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
    );
    assert!(budget_0.findings().is_empty());
    assert_eq!(budget_0.candidates_evaluated(), 0);

    let budget_1 =
        single_detector_scanner("openai", ScanBudget::new(1, 10))?.scan(&openai_valid)?;
    assert_eq!(
        budget_1.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(budget_1.findings().len(), 1);
    assert_eq!(
        budget_1.findings()[0].span().as_range(),
        0..openai_valid.len()
    );
    assert_eq!(budget_1.candidates_evaluated(), 1);

    let budget_2 =
        single_detector_scanner("openai", ScanBudget::new(2, 10))?.scan(&openai_valid)?;
    assert_eq!(budget_2.status(), ScanStatus::Complete);
    assert_eq!(budget_2.findings().len(), 1);
    assert_eq!(
        budget_2.findings()[0].span().as_range(),
        0..openai_valid.len()
    );
    assert_eq!(budget_2.candidates_evaluated(), 2);

    // Zero result budget stops immediately on emission without extra entropy charge.
    for case in PROVIDERS {
        let token = runtime_a_token(case.prefixes[0], case.min_len);
        let report = single_detector_scanner(case.label, ScanBudget::new(10, 0))?.scan(&token)?;
        assert_eq!(
            report.status(),
            ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted),
            "zero_result_budget:{}",
            case.label
        );
        assert!(
            report.findings().is_empty(),
            "zero_result_budget:{}",
            case.label
        );
        assert_eq!(
            report.candidates_evaluated(),
            1,
            "zero_result_budget:{}",
            case.label
        );
    }

    // Anthropic, Stripe, and GitHub follow the same 0/1/2 candidate budget transitions.
    for case in PROVIDERS.iter().filter(|c| c.valid_charges == 2) {
        let token = runtime_a_token(case.prefixes[0], case.min_len);
        let r1 = single_detector_scanner(case.label, ScanBudget::new(1, 10))?.scan(&token)?;
        assert_eq!(
            r1.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted),
            "budget_1:{}",
            case.label
        );
        assert_eq!(r1.findings().len(), 1, "budget_1:{}", case.label);
        assert_eq!(r1.candidates_evaluated(), 1, "budget_1:{}", case.label);

        let r2 = single_detector_scanner(case.label, ScanBudget::new(2, 10))?.scan(&token)?;
        assert_eq!(r2.status(), ScanStatus::Complete, "budget_2:{}", case.label);
        assert_eq!(r2.findings().len(), 1, "budget_2:{}", case.label);
        assert_eq!(r2.candidates_evaluated(), 2, "budget_2:{}", case.label);
    }

    // AWS valid token only charges 1.
    let aws_valid = runtime_a_token("AKIA", 16);
    let aws_budget_1 =
        single_detector_scanner("aws_access_key_id", ScanBudget::new(1, 10))?.scan(&aws_valid)?;
    assert_eq!(aws_budget_1.status(), ScanStatus::Complete);
    assert_eq!(aws_budget_1.findings().len(), 1);
    assert_eq!(aws_budget_1.candidates_evaluated(), 1);

    // Invalid shapes only charge 1.
    for case in PROVIDERS {
        let invalid = runtime_a_token(case.prefixes[0], case.min_len - 1);
        let report = single_detector_scanner(case.label, ScanBudget::new(1, 10))?.scan(&invalid)?;
        assert_eq!(
            report.status(),
            ScanStatus::Complete,
            "invalid:{}",
            case.label
        );
        assert!(report.findings().is_empty(), "invalid:{}", case.label);
        assert_eq!(report.candidates_evaluated(), 1, "invalid:{}", case.label);
    }

    // Result budget 1 on two valid OpenAI tokens emits first (2 charges), charges 1 for second, then stops.
    let two_openai = format!("{openai_valid} {openai_valid}");
    let res_1 = single_detector_scanner("openai", ScanBudget::new(10, 1))?.scan(&two_openai)?;
    assert_eq!(
        res_1.status(),
        ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
    );
    assert_eq!(res_1.findings().len(), 1);
    assert_eq!(res_1.candidates_evaluated(), 3);
    Ok(())
}

#[test]
fn debug_and_report_outputs_omit_synthetic_secret_markers() -> Result<(), Box<dyn Error>> {
    let scanner = all_providers_scanner()?;
    let detector_debugs = [
        ("openai_detector_debug", format!("{OpenAiDetector:?}")),
        ("anthropic_detector_debug", format!("{AnthropicDetector:?}")),
        ("aws_detector_debug", format!("{AwsAccessKeyIdDetector:?}")),
        ("stripe_detector_debug", format!("{StripeDetector:?}")),
        ("github_detector_debug", format!("{GithubDetector:?}")),
    ];

    for (idx, case) in PROVIDERS.iter().enumerate() {
        let marker = format!("SYNTHMARK{idx}XYZ");
        let suffix = if case.label == "aws_access_key_id" {
            let mut s = marker.clone();
            while s.len() < case.min_len {
                s.push('9');
            }
            s.truncate(case.min_len);
            s
        } else {
            let mut s = marker.clone();
            while s.len() < case.min_len {
                s.push('Q');
            }
            s
        };
        let token = format!("{}{suffix}", case.prefixes[0]);
        let input = format!("token={token};");
        let report = scanner.scan(&input)?;
        assert_eq!(report.status(), ScanStatus::Complete, "case={}", case.label);
        assert_eq!(report.findings().len(), 1, "case={}", case.label);

        let channels = [
            ("report_debug", format!("{report:?}")),
            ("report_alt_debug", format!("{report:#?}")),
            ("finding_debug", format!("{:?}", report.findings()[0])),
        ];

        for (channel_name, text) in channels.iter().chain(detector_debugs.iter()) {
            assert!(
                !text.contains(&token),
                "full token disclosed in case={} channel={channel_name}",
                case.label
            );
            assert!(
                !text.contains(&marker),
                "marker disclosed in case={} channel={channel_name}",
                case.label
            );
            assert!(
                !text.contains(case.prefixes[0]),
                "prefix disclosed in case={} channel={channel_name}",
                case.label
            );
        }
    }
    Ok(())
}

#[test]
fn scan_session_keeps_segments_isolated_and_shares_budget() -> Result<(), Box<dyn Error>> {
    let scanner = single_detector_scanner("openai", ScanBudget::new(2, 10))?;
    let mut session = scanner.scan_session();

    // Split token across two segments must not join into a finding.
    let seg1 = session.scan_segment("sk-proj-AAAA")?;
    assert_eq!(seg1.status(), ScanStatus::Complete);
    assert!(seg1.findings().is_empty());
    assert_eq!(seg1.candidates_evaluated(), 1);

    let seg2 = session.scan_segment(&"A".repeat(44))?;
    assert_eq!(seg2.status(), ScanStatus::Complete);
    assert!(seg2.findings().is_empty());
    assert_eq!(seg2.candidates_evaluated(), 1);

    // Next valid OpenAI token only has 1 candidate left: emits primary, stops before entropy.
    let valid = runtime_a_token("sk-proj-", 48);
    let seg3 = session.scan_segment(&valid)?;
    assert_eq!(
        seg3.status(),
        ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(seg3.findings().len(), 1);
    assert_eq!(seg3.candidates_evaluated(), 2);
    Ok(())
}

#[test]
fn empty_prose_unrecognized_prefixes_and_punctuation_delimiters() -> Result<(), Box<dyn Error>> {
    let scanner = all_providers_scanner()?;

    for (case_id, input) in [
        ("empty", String::new()),
        ("prose_utf8", "Café sin secretos técnicos 2026.".to_owned()),
        ("unrecognized_openai_like", runtime_a_token("sk-live-", 48)),
        ("unrecognized_stripe_like", runtime_a_token("sk_proj_", 24)),
        (
            "unrecognized_anthropic_like",
            runtime_a_token("sk-ant-api02-", 80),
        ),
        ("unrecognized_aws_like", runtime_a_token("ABIA", 16)),
        ("unrecognized_github_like", runtime_a_token("ghx_", 36)),
        ("unrecognized_github_dash", runtime_a_token("ghp-", 36)),
    ] {
        let report = scanner.scan(&input)?;
        assert_eq!(report.status(), ScanStatus::Complete, "{case_id}");
        assert!(report.findings().is_empty(), "{case_id}");
        assert_eq!(report.candidates_evaluated(), 0, "{case_id}");
    }

    let aws = runtime_a_token("AKIA", 16);
    let stripe = runtime_a_token("sk_test_", 24);
    for (sep_id, sep) in [
        ("dot", "."),
        ("semicolon", ";"),
        ("equals", "="),
        ("slash", "/"),
        ("quote", "\""),
        ("lf", "\n"),
        ("crlf", "\r\n"),
    ] {
        let input = format!("{aws}{sep}{stripe}");
        let report = scanner.scan(&input)?;
        assert_eq!(report.status(), ScanStatus::Complete, "sep={sep_id}");
        assert_eq!(report.candidates_evaluated(), 3, "sep={sep_id}");
        assert_eq!(report.findings().len(), 2, "sep={sep_id}");
        assert_eq!(report.findings()[0].span().as_range(), 0..aws.len());
        let second_start = aws.len() + sep.len();
        assert_eq!(
            report.findings()[1].span().as_range(),
            second_start..(second_start + stripe.len())
        );
    }
    Ok(())
}
