//! Provider technical-secret syntax detectors.
//!
//! Each detector scans borrowed ASCII bytes for bounded, token-delimited
//! provider key shapes without storing credential text, logging matches, or
//! calling any external service.

use crate::detector::{Detector, ScanContext, ScanStop};
use crate::detectors::common::entropy;
use crate::finding::{DetectorId, Severity};

#[derive(Clone, Copy)]
enum SuffixAlphabet {
    /// ASCII letters (`A-Z`, `a-z`), ASCII digits (`0-9`), `_`, or `-`.
    Word,
    /// ASCII letters (`A-Z`, `a-z`) or ASCII digits (`0-9`).
    AsciiAlphanumeric,
    /// Uppercase ASCII letters (`A-Z`) or ASCII digits (`0-9`).
    AsciiUpperAlphanumeric,
}

#[derive(Clone, Copy)]
struct ProviderSpec {
    first_byte: u8,
    prefixes: &'static [&'static [u8]],
    min_suffix_len: usize,
    max_suffix_len: usize,
    suffix_alphabet: SuffixAlphabet,
    entropy_class: Option<entropy::Class>,
}

const OPENAI_SPEC: ProviderSpec = ProviderSpec {
    first_byte: b's',
    prefixes: &[b"sk-proj-"],
    min_suffix_len: 48,
    max_suffix_len: 256,
    suffix_alphabet: SuffixAlphabet::Word,
    entropy_class: Some(entropy::Class::OpenAi),
};

const ANTHROPIC_SPEC: ProviderSpec = ProviderSpec {
    first_byte: b's',
    prefixes: &[b"sk-ant-api03-"],
    min_suffix_len: 80,
    max_suffix_len: 128,
    suffix_alphabet: SuffixAlphabet::Word,
    entropy_class: Some(entropy::Class::Anthropic),
};

const AWS_ACCESS_KEY_ID_SPEC: ProviderSpec = ProviderSpec {
    first_byte: b'A',
    prefixes: &[b"AKIA", b"ASIA"],
    min_suffix_len: 16,
    max_suffix_len: 16,
    suffix_alphabet: SuffixAlphabet::AsciiUpperAlphanumeric,
    entropy_class: None,
};

const STRIPE_SPEC: ProviderSpec = ProviderSpec {
    first_byte: b's',
    prefixes: &[b"sk_live_", b"sk_test_"],
    min_suffix_len: 24,
    max_suffix_len: 128,
    suffix_alphabet: SuffixAlphabet::AsciiAlphanumeric,
    entropy_class: Some(entropy::Class::Stripe),
};

const GITHUB_SPEC: ProviderSpec = ProviderSpec {
    first_byte: b'g',
    prefixes: &[b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_"],
    min_suffix_len: 36,
    max_suffix_len: 36,
    suffix_alphabet: SuffixAlphabet::AsciiAlphanumeric,
    entropy_class: Some(entropy::Class::Github),
};

/// Detector for OpenAI project API key syntax (`sk-proj-` + 48..=256 word bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct OpenAiDetector;

impl OpenAiDetector {
    /// Canonical identifier for the OpenAI secret detector.
    pub const ID: DetectorId = crate::detector_id!("secret_openai");

    /// Default severity assigned to OpenAI secret findings.
    pub const SEVERITY: Severity = Severity::Critical;
}

impl Detector for OpenAiDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        scan_provider(input, &OPENAI_SPEC, ctx)
    }
}

/// Detector for Anthropic API key syntax (`sk-ant-api03-` + 80..=128 word bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AnthropicDetector;

impl AnthropicDetector {
    /// Canonical identifier for the Anthropic secret detector.
    pub const ID: DetectorId = crate::detector_id!("secret_anthropic");

    /// Default severity assigned to Anthropic secret findings.
    pub const SEVERITY: Severity = Severity::Critical;
}

impl Detector for AnthropicDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        scan_provider(input, &ANTHROPIC_SPEC, ctx)
    }
}

/// Detector for AWS access key ID syntax (`AKIA` or `ASIA` + 16 uppercase ASCII alphanumerics).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct AwsAccessKeyIdDetector;

impl AwsAccessKeyIdDetector {
    /// Canonical identifier for the AWS access key ID detector.
    pub const ID: DetectorId = crate::detector_id!("secret_aws_access_key_id");

    /// Default severity assigned to AWS access key ID findings.
    pub const SEVERITY: Severity = Severity::High;
}

impl Detector for AwsAccessKeyIdDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        scan_provider(input, &AWS_ACCESS_KEY_ID_SPEC, ctx)
    }
}

/// Detector for Stripe secret key syntax (`sk_live_` or `sk_test_` + 24..=128 ASCII alphanumerics).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StripeDetector;

impl StripeDetector {
    /// Canonical identifier for the Stripe secret detector.
    pub const ID: DetectorId = crate::detector_id!("secret_stripe");

    /// Default severity assigned to Stripe secret findings.
    pub const SEVERITY: Severity = Severity::Critical;
}

impl Detector for StripeDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        scan_provider(input, &STRIPE_SPEC, ctx)
    }
}

/// Detector for GitHub token syntax (`ghp_`, `gho_`, `ghu_`, `ghs_` or `ghr_` + 36 ASCII alphanumerics).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GithubDetector;

impl GithubDetector {
    /// Canonical identifier for the GitHub secret detector.
    pub const ID: DetectorId = crate::detector_id!("secret_github");

    /// Default severity assigned to GitHub secret findings.
    pub const SEVERITY: Severity = Severity::Critical;
}

impl Detector for GithubDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        scan_provider(input, &GITHUB_SPEC, ctx)
    }
}

const fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

fn strip_recognized_prefix<'a>(
    token: &'a [u8],
    first_byte: u8,
    prefixes: &[&[u8]],
) -> Option<&'a [u8]> {
    if token.first() != Some(&first_byte) {
        return None;
    }
    for prefix in prefixes {
        if let Some(suffix) = token.strip_prefix(*prefix) {
            return Some(suffix);
        }
    }
    None
}

fn is_valid_suffix(suffix: &[u8], spec: &ProviderSpec) -> bool {
    let len = suffix.len();
    if len < spec.min_suffix_len || len > spec.max_suffix_len {
        return false;
    }
    match spec.suffix_alphabet {
        // Every byte in the maximal ASCII word already satisfies `is_word_byte`.
        SuffixAlphabet::Word => true,
        SuffixAlphabet::AsciiAlphanumeric => suffix.iter().all(u8::is_ascii_alphanumeric),
        SuffixAlphabet::AsciiUpperAlphanumeric => suffix
            .iter()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit()),
    }
}

fn scan_provider(
    input: &str,
    spec: &ProviderSpec,
    ctx: &mut ScanContext<'_>,
) -> Result<(), ScanStop> {
    scan_provider_with(input, spec, ctx, entropy::supports)
}

fn scan_provider_with<F>(
    input: &str,
    spec: &ProviderSpec,
    ctx: &mut ScanContext<'_>,
    mut on_entropy: F,
) -> Result<(), ScanStop>
where
    F: FnMut(entropy::Class, &[u8]) -> bool,
{
    let bytes = input.as_bytes();
    let mut index = 0usize;

    while index < bytes.len() {
        while let Some(&byte) = bytes.get(index) {
            if is_word_byte(byte) {
                break;
            }
            index += 1;
        }
        if index >= bytes.len() {
            break;
        }

        let start = index;
        while let Some(&byte) = bytes.get(index) {
            if !is_word_byte(byte) {
                break;
            }
            index += 1;
        }
        let end = index;
        let Some(token) = bytes.get(start..end) else {
            break;
        };

        let Some(suffix) = strip_recognized_prefix(token, spec.first_byte, spec.prefixes) else {
            continue;
        };

        // Charge once before full validation for every boundary-qualified
        // recognized prefix, including malformed and oversized shapes.
        ctx.record_candidate()?;

        if !is_valid_suffix(suffix, spec) {
            continue;
        }

        ctx.emit_range(start, end)?;

        if let Some(class) = spec.entropy_class {
            ctx.record_candidate()?;
            let _supported = on_entropy(class, suffix);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        ANTHROPIC_SPEC, AWS_ACCESS_KEY_ID_SPEC, AnthropicDetector, AwsAccessKeyIdDetector,
        GITHUB_SPEC, GithubDetector, OPENAI_SPEC, OpenAiDetector, ProviderSpec, STRIPE_SPEC,
        StripeDetector, scan_provider_with,
    };
    use crate::detector::{IncompleteReason, ScanContext, ScanStop};
    use crate::detectors::common::entropy;
    use crate::finding::{DetectorId, Severity};
    use crate::scanner::{DetectorMetadata, ScanBudget};

    const fn class_tag(class: entropy::Class) -> u8 {
        match class {
            entropy::Class::OpenAi => 1,
            entropy::Class::Anthropic => 2,
            entropy::Class::Stripe => 3,
            entropy::Class::Github => 4,
        }
    }

    fn make_token(prefix: &str, suffix_len: usize) -> String {
        let mut out = String::with_capacity(prefix.len() + suffix_len);
        out.push_str(prefix);
        for _ in 0..suffix_len {
            out.push('A');
        }
        out
    }

    #[test]
    fn provider_specs_have_consistent_first_bytes_and_prefix_bounds() {
        let specs: [(&str, &ProviderSpec); 5] = [
            ("openai", &OPENAI_SPEC),
            ("anthropic", &ANTHROPIC_SPEC),
            ("aws", &AWS_ACCESS_KEY_ID_SPEC),
            ("stripe", &STRIPE_SPEC),
            ("github", &GITHUB_SPEC),
        ];
        for (label, spec) in specs {
            assert!(!spec.prefixes.is_empty(), "{label}");
            assert!(spec.min_suffix_len > 0, "{label}");
            assert!(spec.min_suffix_len <= spec.max_suffix_len, "{label}");
            for prefix in spec.prefixes {
                assert_eq!(prefix.first(), Some(&spec.first_byte), "{label}");
            }
        }
    }

    #[test]
    fn entropy_callback_receives_only_suffix_and_never_changes_primary_finding() {
        let cases: [(&str, DetectorId, Severity, &ProviderSpec, &str, usize, u8); 4] = [
            (
                "openai",
                OpenAiDetector::ID,
                OpenAiDetector::SEVERITY,
                &OPENAI_SPEC,
                "sk-proj-",
                48,
                1,
            ),
            (
                "anthropic",
                AnthropicDetector::ID,
                AnthropicDetector::SEVERITY,
                &ANTHROPIC_SPEC,
                "sk-ant-api03-",
                80,
                2,
            ),
            (
                "stripe",
                StripeDetector::ID,
                StripeDetector::SEVERITY,
                &STRIPE_SPEC,
                "sk_live_",
                24,
                3,
            ),
            (
                "github",
                GithubDetector::ID,
                GithubDetector::SEVERITY,
                &GITHUB_SPEC,
                "ghp_",
                36,
                4,
            ),
        ];

        for return_value in [false, true] {
            for (label, id, severity, spec, prefix, suffix_len, expected_tag) in cases {
                let token = make_token(prefix, suffix_len);
                let input = format!("é({token}),");
                let mut findings = Vec::new();
                let mut ctx = ScanContext::new(
                    &input,
                    DetectorMetadata::new(id, severity),
                    ScanBudget::new(10, 10),
                    0,
                    &mut findings,
                );
                let mut seen: Vec<(u8, usize, bool)> = Vec::new();
                let res = scan_provider_with(&input, spec, &mut ctx, |class, suffix| {
                    let starts_with_prefix = suffix.starts_with(prefix.as_bytes());
                    seen.push((class_tag(class), suffix.len(), starts_with_prefix));
                    return_value
                });
                assert_eq!(res, Ok(()), "{label}");
                assert_eq!(ctx.candidates_evaluated(), 2, "{label}");
                assert_eq!(findings.len(), 1, "{label}");
                assert_eq!(
                    findings[0].span().as_range(),
                    3..(3 + token.len()),
                    "{label}"
                );
                assert_eq!(seen, vec![(expected_tag, suffix_len, false)], "{label}");
            }
        }
    }

    #[test]
    fn entropy_callback_skipped_for_aws_invalid_shapes_and_exhausted_budgets() {
        // AWS valid: never calls entropy and charges only 1.
        let aws_token = make_token("AKIA", 16);
        let mut findings = Vec::new();
        let mut ctx = ScanContext::new(
            &aws_token,
            DetectorMetadata::new(AwsAccessKeyIdDetector::ID, AwsAccessKeyIdDetector::SEVERITY),
            ScanBudget::new(1, 10),
            0,
            &mut findings,
        );
        let mut calls = 0usize;
        let res = scan_provider_with(&aws_token, &AWS_ACCESS_KEY_ID_SPEC, &mut ctx, |_, _| {
            calls += 1;
            true
        });
        assert_eq!(res, Ok(()));
        assert_eq!(calls, 0);
        assert_eq!(ctx.candidates_evaluated(), 1);
        assert_eq!(findings.len(), 1);

        // OpenAI invalid (short): charges 1, emits 0, never calls entropy.
        let short_openai = make_token("sk-proj-", 47);
        findings.clear();
        let mut ctx = ScanContext::new(
            &short_openai,
            DetectorMetadata::new(OpenAiDetector::ID, OpenAiDetector::SEVERITY),
            ScanBudget::new(10, 10),
            0,
            &mut findings,
        );
        let res = scan_provider_with(&short_openai, &OPENAI_SPEC, &mut ctx, |_, _| {
            calls += 1;
            true
        });
        assert_eq!(res, Ok(()));
        assert_eq!(calls, 0);
        assert_eq!(ctx.candidates_evaluated(), 1);
        assert!(findings.is_empty());

        // OpenAI valid with candidate budget 1: emits primary, stops BEFORE entropy.
        let valid_openai = make_token("sk-proj-", 48);
        findings.clear();
        let mut ctx = ScanContext::new(
            &valid_openai,
            DetectorMetadata::new(OpenAiDetector::ID, OpenAiDetector::SEVERITY),
            ScanBudget::new(1, 10),
            0,
            &mut findings,
        );
        let res = scan_provider_with(&valid_openai, &OPENAI_SPEC, &mut ctx, |_, _| {
            calls += 1;
            true
        });
        assert_eq!(
            res,
            Err(ScanStop::BudgetExhausted(
                IncompleteReason::CandidateBudgetExhausted
            ))
        );
        assert_eq!(calls, 0);
        assert_eq!(ctx.candidates_evaluated(), 1);
        assert_eq!(findings.len(), 1);

        // OpenAI valid with result budget 0: charges 1, stops on emit, never calls entropy.
        findings.clear();
        let mut ctx = ScanContext::new(
            &valid_openai,
            DetectorMetadata::new(OpenAiDetector::ID, OpenAiDetector::SEVERITY),
            ScanBudget::new(10, 0),
            0,
            &mut findings,
        );
        let res = scan_provider_with(&valid_openai, &OPENAI_SPEC, &mut ctx, |_, _| {
            calls += 1;
            true
        });
        assert_eq!(
            res,
            Err(ScanStop::BudgetExhausted(
                IncompleteReason::ResultBudgetExhausted
            ))
        );
        assert_eq!(calls, 0);
        assert_eq!(ctx.candidates_evaluated(), 1);
        assert!(findings.is_empty());
    }
}
