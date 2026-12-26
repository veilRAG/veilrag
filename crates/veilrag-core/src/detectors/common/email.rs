//! Syntactic email address detection.

mod unicode_marks;

use crate::detector::{Detector, ScanContext, ScanStop};
use crate::detectors::boundary::{
    follows_ordinal_indicator, has_valid_left_boundary, has_valid_right_boundary,
    precedes_ordinal_indicator,
};
use crate::finding::{DetectorId, Severity};
use crate::span::Span;

const MAX_LOCAL_LEN: usize = 64;
const MAX_DOMAIN_LEN: usize = 253;
const MAX_ADDRESS_LEN: usize = 254;
const MAX_LABEL_LEN: usize = 63;

/// Detector for syntactically valid email addresses.
///
/// Validation is purely lexical: it checks local-part and domain structure,
/// length limits and label syntax without DNS or mailbox verification. Trailing
/// sentence periods are excluded from the reported span.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EmailDetector;

impl EmailDetector {
    /// Canonical identifier for the email detector.
    pub const ID: DetectorId = crate::detector_id!("email");

    /// Default severity assigned to email findings.
    pub const SEVERITY: Severity = Severity::Medium;
}

impl Detector for EmailDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        for (at, _) in input.match_indices('@') {
            if !is_email_trigger(input, at) {
                continue;
            }
            ctx.record_candidate()?;
            if let Some(span) = match_email_at(input, at) {
                ctx.emit_span(span)?;
            }
        }
        Ok(())
    }
}

/// Lazily locates syntactically valid email address spans in `input`.
///
/// Returned spans are non-overlapping half-open UTF-8 byte ranges in the
/// original input, with trailing sentence periods excluded. Every `@` with
/// adjacent candidate characters is evaluated, including malformed candidates
/// that are discarded before yielding.
pub fn find_email_candidates(input: &str) -> impl Iterator<Item = Span> + '_ {
    input
        .match_indices('@')
        .filter_map(move |(at, _)| match_email_at(input, at))
}

const fn is_ordinal_indicator(ch: char) -> bool {
    matches!(ch, '\u{00AA}' | '\u{00BA}')
}

/// Returns whether `ch` is an allowed email alphanumeric character: ASCII
/// digits or Unicode letters, excluding ordinal indicators and combining or
/// hidden format characters.
fn is_email_alnum(ch: char) -> bool {
    if ch.is_ascii() {
        ch.is_ascii_alphanumeric()
    } else {
        ch.is_alphabetic() && !is_ordinal_indicator(ch) && !is_invisible_format_or_combining(ch)
    }
}

/// Returns whether `ch` is an unquoted local-part character.
///
/// ASCII apostrophe is treated as an ordinary local-part character at every
/// position rather than as a paired quote wrapper.
fn is_local_char(ch: char) -> bool {
    is_email_alnum(ch) || matches!(ch, '.' | '_' | '%' | '+' | '-' | '\'')
}

fn is_domain_char(ch: char) -> bool {
    is_email_alnum(ch) || matches!(ch, '.' | '-')
}

/// Existing email adjacency exclusions, retained verbatim to preserve legacy
/// format/control, reserved, and non-Mark exclusions.
fn is_legacy_invisible_format_or_combining(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{0300}'..='\u{036F}'
            | '\u{0483}'..='\u{0489}'
            | '\u{0591}'..='\u{05BD}'
            | '\u{05BF}'
            | '\u{05C1}'..='\u{05C2}'
            | '\u{05C4}'..='\u{05C5}'
            | '\u{05C7}'
            | '\u{0610}'..='\u{061C}'
            | '\u{064B}'..='\u{065F}'
            | '\u{0670}'
            | '\u{06D6}'..='\u{06DC}'
            | '\u{06DF}'..='\u{06E4}'
            | '\u{06E7}'..='\u{06E8}'
            | '\u{06EA}'..='\u{06ED}'
            | '\u{0711}'
            | '\u{0730}'..='\u{074A}'
            | '\u{07A6}'..='\u{07B0}'
            | '\u{07EB}'..='\u{07F3}'
            | '\u{0816}'..='\u{082D}'
            | '\u{0859}'..='\u{085B}'
            | '\u{08D3}'..='\u{0903}'
            | '\u{093A}'..='\u{094F}'
            | '\u{0951}'..='\u{0957}'
            | '\u{0962}'..='\u{0963}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FE20}'..='\u{FE2F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Existing exclusions plus exact Unicode 17.0 General Category Mark scalars.
fn is_invisible_format_or_combining(ch: char) -> bool {
    is_legacy_invisible_format_or_combining(ch) || unicode_marks::is_mark(ch)
}

fn has_hidden_left_adjacency(input: &str, start: usize) -> bool {
    let Some(prefix) = input.get(..start) else {
        return true;
    };
    match prefix.char_indices().next_back() {
        Some((offset, ch)) => {
            is_invisible_format_or_combining(ch) && !(offset == 0 && ch == '\u{FEFF}')
        }
        None => false,
    }
}

fn has_hidden_right_adjacency(input: &str, end: usize) -> bool {
    input.get(end..).is_none_or(|tail| {
        tail.chars()
            .next()
            .is_some_and(is_invisible_format_or_combining)
    })
}

fn is_disallowed_control(ch: char) -> bool {
    ch.is_control() && !ch.is_whitespace()
}

fn has_disallowed_control_left_adjacency(input: &str, start: usize) -> bool {
    input.get(..start).is_none_or(|prefix| {
        prefix
            .chars()
            .next_back()
            .is_some_and(is_disallowed_control)
    })
}

fn has_disallowed_control_right_adjacency(input: &str, end: usize) -> bool {
    input
        .get(end..)
        .is_none_or(|tail| tail.chars().next().is_some_and(is_disallowed_control))
}

fn is_email_trigger(input: &str, at: usize) -> bool {
    if input.as_bytes().get(at) != Some(&b'@') {
        return false;
    }
    let Some(left) = input.get(..at).and_then(|head| head.chars().next_back()) else {
        return false;
    };
    let Some(right) = at
        .checked_add(1)
        .and_then(|next| input.get(next..))
        .and_then(|tail| tail.chars().next())
    else {
        return false;
    };
    is_local_char(left) && is_email_alnum(right)
}

fn match_email_at(input: &str, at: usize) -> Option<Span> {
    if !is_email_trigger(input, at) {
        return None;
    }

    // Walk backward along UTF-8 char boundaries up to MAX_LOCAL_LEN bytes so
    // overlong runs are rejected without slicing a valid-looking suffix or
    // landing mid-codepoint.
    let prefix = input.get(..at)?;
    let mut local_start = at;
    for (offset, ch) in prefix.char_indices().rev() {
        if !is_local_char(ch) {
            break;
        }
        local_start = offset;
        if at - local_start > MAX_LOCAL_LEN {
            return None;
        }
    }

    let local_len = at - local_start;
    if local_len == 0 || local_len > MAX_LOCAL_LEN {
        return None;
    }
    // Ordinal indicators stay letters here: `mªjose@` is not the address `jose@`.
    if !has_valid_left_boundary(input, local_start) || follows_ordinal_indicator(input, local_start)
    {
        return None;
    }
    if has_hidden_left_adjacency(input, local_start) {
        return None;
    }
    if has_disallowed_control_left_adjacency(input, local_start) {
        return None;
    }
    if matches!(
        input
            .get(..local_start)
            .and_then(|head| head.chars().next_back()),
        Some('.' | '@')
    ) {
        return None;
    }

    let local = input.get(local_start..at)?;
    if !is_valid_local(local) {
        return None;
    }

    let domain_start = at.checked_add(1)?;
    let domain_tail = input.get(domain_start..)?;
    let mut raw_end = domain_start;
    let mut domain_end = domain_start;
    for (offset, ch) in domain_tail.char_indices() {
        if !is_domain_char(ch) {
            break;
        }
        let char_end = domain_start
            .checked_add(offset)?
            .checked_add(ch.len_utf8())?;
        raw_end = char_end;
        if ch != '.' {
            domain_end = char_end;
            if domain_end - domain_start > MAX_DOMAIN_LEN {
                return None;
            }
        }
    }

    if domain_end <= domain_start {
        return None;
    }
    if !has_valid_right_boundary(input, raw_end) || precedes_ordinal_indicator(input, raw_end) {
        return None;
    }
    if has_hidden_right_adjacency(input, raw_end) {
        return None;
    }
    if has_disallowed_control_right_adjacency(input, raw_end) {
        return None;
    }
    if input.get(raw_end..).and_then(|tail| tail.chars().next()) == Some('@') {
        return None;
    }

    let domain = input.get(domain_start..domain_end)?;
    if domain.len() > MAX_DOMAIN_LEN {
        return None;
    }
    let total_len = local_len.checked_add(1)?.checked_add(domain.len())?;
    if total_len > MAX_ADDRESS_LEN || !is_valid_domain(domain) {
        return None;
    }

    Span::new(input, local_start, domain_end).ok()
}

fn is_valid_local(local: &str) -> bool {
    if local.is_empty() || local.starts_with('.') || local.ends_with('.') {
        return false;
    }

    let mut previous_dot = false;
    for ch in local.chars() {
        if !is_local_char(ch) {
            return false;
        }
        if ch == '.' {
            if previous_dot {
                return false;
            }
            previous_dot = true;
        } else {
            previous_dot = false;
        }
    }
    true
}

fn is_valid_domain(domain: &str) -> bool {
    let mut label_count = 0usize;
    let mut last_label = "";

    for label in domain.split('.') {
        if !is_valid_label(label) {
            return false;
        }
        label_count += 1;
        last_label = label;
    }

    label_count >= 2 && is_valid_tld(last_label)
}

fn is_valid_label(label: &str) -> bool {
    if label.is_empty() || label.len() > MAX_LABEL_LEN {
        return false;
    }
    let Some(first) = label.chars().next() else {
        return false;
    };
    let Some(last) = label.chars().next_back() else {
        return false;
    };
    if !is_email_alnum(first) || !is_email_alnum(last) {
        return false;
    }
    label.chars().all(|ch| is_email_alnum(ch) || ch == '-')
}

fn is_valid_tld(tld: &str) -> bool {
    let bytes = tld.as_bytes();
    if bytes.len() < 2 {
        return false;
    }
    if bytes.iter().all(|&byte| byte.is_ascii_alphabetic()) {
        return true;
    }
    let Some(prefix) = bytes.get(..4) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case(b"xn--") {
        return false;
    }
    let Some(suffix) = bytes.get(4..) else {
        return false;
    };
    (2..=59).contains(&suffix.len())
        && suffix
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::{EmailDetector, find_email_candidates};
    use crate::detector::{Detector, IncompleteReason};
    use crate::finding::Severity;
    use crate::scanner::{ScanBudget, ScanStatus, Scanner};

    #[test]
    fn find_email_candidates_extracts_valid_addresses_and_punctuation_boundaries()
    -> Result<(), Box<dyn std::error::Error>> {
        type ExpectedRange<'a> = (usize, usize, &'a str);
        let cases: &[(&str, &[ExpectedRange<'_>])] = &[
            ("alice@example.com", &[(0, 17, "alice@example.com")]),
            (
                "first.last+tag_1-2@sub.example.co.uk",
                &[(0, 36, "first.last+tag_1-2@sub.example.co.uk")],
            ),
            ("Café alice@example.com. €", &[(6, 23, "alice@example.com")]),
            (
                "(alice@example.com), bob@example.org;",
                &[(1, 18, "alice@example.com"), (21, 36, "bob@example.org")],
            ),
            (
                "mailto:alice@example.com?!",
                &[(7, 24, "alice@example.com")],
            ),
            ("alice@example.com...", &[(0, 17, "alice@example.com")]),
            ("\"alice@example.com\":", &[(1, 18, "alice@example.com")]),
            (
                "<alice@example.com> [bob@example.org]",
                &[(1, 18, "alice@example.com"), (21, 36, "bob@example.org")],
            ),
            ("€😀«alice@example.com»", &[(9, 26, "alice@example.com")]),
            (
                "line1\r\nCafé alice@example.com.\r\nline3",
                &[(13, 30, "alice@example.com")],
            ),
            (
                "alice@example.com. a@b.com",
                &[(0, 17, "alice@example.com"), (19, 26, "a@b.com")],
            ),
        ];

        for &(input, expected) in cases {
            let actual: Vec<(usize, usize, Option<&str>)> = find_email_candidates(input)
                .map(|span| (span.start(), span.end(), span.slice(input)))
                .collect();
            let expected_vec: Vec<(usize, usize, Option<&str>)> = expected
                .iter()
                .map(|&(start, end, slice)| (start, end, Some(slice)))
                .collect();
            assert_eq!(actual, expected_vec, "input: {input:?}");
        }
        Ok(())
    }

    #[test]
    fn find_email_candidates_handles_apostrophe_before_and_after_dots() {
        for input in [
            "a'.b@example.com",
            "a.'b@example.com",
            "a'.'b@example.com",
            "'.a@example.com",
            "a.'@example.com",
        ] {
            let spans: Vec<(usize, usize, Option<&str>)> = find_email_candidates(input)
                .map(|span| (span.start(), span.end(), span.slice(input)))
                .collect();
            assert_eq!(
                spans,
                vec![(0, input.len(), Some(input))],
                "input: {input:?}"
            );
        }

        for input in [
            "a..'b@example.com",
            "a'..b@example.com",
            "'a..b@example.com",
            "a'..'b@example.com",
            ".'a@example.com",
            ".a'@example.com",
            "a'.@example.com",
            "'a.@example.com",
            "a.'..b@example.com",
            "a..'.b@example.com",
        ] {
            assert_eq!(
                find_email_candidates(input).count(),
                0,
                "unexpected email candidate in {input:?}"
            );
        }
    }

    #[test]
    fn find_email_candidates_rejects_near_misses_and_boundary_violations() {
        let local_65 = format!("{}@example.com", "a".repeat(65));
        let local_64 = format!("{}@example.com", "a".repeat(64));
        let domain_190 = format!("{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(62));
        let total_255 = format!("{}@{domain_190}", "a".repeat(64));
        let domain_189 = format!("{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(61));
        let total_254 = format!("{}@{domain_189}", "a".repeat(64));

        assert_eq!(find_email_candidates(&local_64).count(), 1);
        assert_eq!(find_email_candidates(&total_254).count(), 1);
        assert_eq!(find_email_candidates(&local_65).count(), 0);
        assert_eq!(find_email_candidates(&total_255).count(), 0);

        for input in [
            "",
            "plain text without addresses",
            "@example.com",
            "alice@",
            "alice@localhost",
            "a..b@example.com",
            ".alice@example.com",
            "alice.@example.com",
            "alice@-example.com",
            "alice@example-.com",
            "alice@example..com",
            "alice@example.c",
            "pkg@1.2.3",
            "alice@example.123",
            "alice@.com",
            "alice@example.com@",
            "a@b@example.com",
            "alice@example.com@bar.com",
            "alice@example.é",
            "alice@example.comé",
            "alice@example.com.a",
            "alice@example.com.é",
            "alice@@example.com",
            "alice@example.com-",
            "alice@example.xn--",
            "alice@example.xn--a",
            "alice@example.xn---",
        ] {
            assert_eq!(
                find_email_candidates(input).count(),
                0,
                "unexpected email candidate in {input:?}"
            );
        }
    }

    #[test]
    fn find_email_candidates_accepts_punycode_tlds_and_unicode_wrappers() {
        for input in [
            "alice@example.xn--p1ai",
            "alice@example.XN--P1AI",
            "alice@example.xn--ab",
            "€alice@example.com",
            "😀first.last+tag@sub.example.org!",
        ] {
            assert_eq!(
                find_email_candidates(input).count(),
                1,
                "expected email candidate in {input:?}"
            );
        }
    }

    #[test]
    fn find_email_candidates_rejects_hidden_unicode_adjacency() {
        // Legacy exclusions plus Unicode 17.0 General Category Mark samples:
        // U+3099, U+0E48 and U+1D167 (Mn), U+1B44 (Mc), and U+A670 (Me).
        for hidden in [
            '\u{00AD}',
            '\u{0301}',
            '\u{200B}',
            '\u{200C}',
            '\u{200D}',
            '\u{202E}',
            '\u{3099}',
            '\u{0E48}',
            '\u{1D167}',
            '\u{1B44}',
            '\u{A670}',
        ] {
            for input in [
                format!("alice@example.co{hidden}m"),
                format!("alice@example.co{hidden}"),
                format!("ali{hidden}ce@example.com"),
                format!("{hidden}alice@example.com"),
                format!("alice@example.com{hidden}"),
                format!("alice@example.com.{hidden}"),
            ] {
                assert_eq!(
                    find_email_candidates(&input).count(),
                    0,
                    "unexpected email candidate in {input:?}"
                );
            }
        }
    }

    #[test]
    fn find_email_candidates_rejects_non_whitespace_control_truncation() {
        for control in ['\0', '\u{0007}', '\u{001B}', '\u{007F}', '\u{0090}'] {
            for input in [
                format!("alice@example.co{control}m"),
                format!("ali{control}ce@example.com"),
                format!("{control}alice@example.com"),
                format!("alice@example.com{control}evil"),
                format!("alice@example.com{control}"),
                format!("alice@example.com.{control}evil"),
            ] {
                assert_eq!(
                    find_email_candidates(&input).count(),
                    0,
                    "unexpected email candidate in {input:?}"
                );
            }
        }
    }

    #[test]
    fn find_email_candidates_preserves_whitespace_control_delimiters() {
        for separator in ["\t", "\n", "\r\n", "\u{000B}", "\u{000C}", "\u{0085}"] {
            let input = format!("alice@example.com{separator}evil");
            let spans: Vec<(usize, usize, Option<&str>)> = find_email_candidates(&input)
                .map(|span| (span.start(), span.end(), span.slice(&input)))
                .collect();
            assert_eq!(
                spans,
                vec![(0, 17, Some("alice@example.com"))],
                "input: {input:?}"
            );
        }
    }

    #[test]
    fn find_email_candidates_allows_bom_only_at_input_start()
    -> Result<(), Box<dyn std::error::Error>> {
        let input = "\u{FEFF}alice@example.com";
        let spans: Vec<(usize, usize, Option<&str>)> = find_email_candidates(input)
            .map(|span| (span.start(), span.end(), span.slice(input)))
            .collect();
        assert_eq!(spans, vec![(3, 20, Some("alice@example.com"))]);

        for input in [
            "x\u{FEFF}alice@example.com",
            "alice@example.com\u{FEFF}",
            "\u{FEFF}\u{FEFF}alice@example.com",
        ] {
            assert_eq!(
                find_email_candidates(input).count(),
                0,
                "unexpected email candidate in {input:?}"
            );
        }

        let scanner = Scanner::builder().register(EmailDetector).build()?;
        let report = scanner.scan("alice@example.co\u{200B}m ali\u{0301}ce@example.com")?;
        assert!(report.is_complete());
        assert!(report.findings().is_empty());
        Ok(())
    }

    #[test]
    fn email_detector_reports_valid_addresses_through_scanner()
    -> Result<(), Box<dyn std::error::Error>> {
        let detector = EmailDetector;
        assert_eq!(detector.id(), EmailDetector::ID);
        assert_eq!(detector.id().as_str(), "email");
        assert_eq!(detector.severity(), Severity::Medium);

        let scanner = Scanner::builder().register(EmailDetector).build()?;
        let input = "Café alice@example.com. (bob@example.org), a..b@example.com";
        let report = scanner.scan(input)?;

        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 3);
        let findings: Vec<(usize, usize, Option<&str>)> = report
            .findings()
            .iter()
            .map(|finding| {
                (
                    finding.span().start(),
                    finding.span().end(),
                    finding.span().slice(input),
                )
            })
            .collect();
        assert_eq!(
            findings,
            vec![
                (6, 23, Some("alice@example.com")),
                (26, 41, Some("bob@example.org")),
            ]
        );
        assert!(
            report
                .findings()
                .iter()
                .all(|finding| finding.detector_id() == EmailDetector::ID
                    && finding.severity() == Severity::Medium)
        );

        let near_miss_report = scanner.scan("user@localhost a..b@example.com")?;
        assert!(near_miss_report.is_complete());
        assert_eq!(near_miss_report.candidates_evaluated(), 2);
        assert!(near_miss_report.findings().is_empty());

        let prose_report = scanner.scan("Café 2026 sin direcciones")?;
        assert!(prose_report.is_complete());
        assert_eq!(prose_report.candidates_evaluated(), 0);
        assert!(prose_report.findings().is_empty());
        Ok(())
    }

    #[test]
    fn email_detector_enforces_candidate_and_result_budgets()
    -> Result<(), Box<dyn std::error::Error>> {
        let candidate_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(2, 10))
            .register(EmailDetector)
            .build()?;
        let report = candidate_scanner.scan("user@localhost a..b@example.com alice@example.com")?;
        assert_eq!(
            report.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(report.candidates_evaluated(), 2);
        assert!(report.findings().is_empty());

        let exact_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(3, 10))
            .register(EmailDetector)
            .build()?;
        let exact = exact_scanner.scan("user@localhost a..b@example.com alice@example.com")?;
        assert!(exact.is_complete());
        assert_eq!(exact.candidates_evaluated(), 3);
        assert_eq!(exact.findings().len(), 1);
        assert_eq!(exact.findings()[0].span().as_range(), 32..49);

        let result_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(10, 1))
            .register(EmailDetector)
            .build()?;
        let result_report = result_scanner.scan("alice@example.com bob@example.org")?;
        assert_eq!(
            result_report.status(),
            ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
        );
        assert_eq!(result_report.candidates_evaluated(), 2);
        assert_eq!(result_report.findings().len(), 1);
        assert_eq!(result_report.findings()[0].span().as_range(), 0..17);
        Ok(())
    }

    #[test]
    fn email_detector_debug_and_report_omit_raw_synthetic_address()
    -> Result<(), Box<dyn std::error::Error>> {
        let marker = "synthetic.person+tag@example.com";
        let scanner = Scanner::builder().register(EmailDetector).build()?;
        let report = scanner.scan(&format!("Contact: {marker}."))?;
        assert_eq!(report.findings().len(), 1);

        let detector_debug = format!("{EmailDetector:?}");
        let report_debug = format!("{report:?}");
        let report_alt_debug = format!("{report:#?}");
        let finding_debug = format!("{:?}", report.findings()[0]);
        for text in [
            detector_debug,
            report_debug,
            report_alt_debug,
            finding_debug,
        ] {
            assert!(!text.contains(marker));
            assert!(!text.contains("synthetic.person"));
        }
        Ok(())
    }

    #[test]
    fn find_email_candidates_accepts_unicode_letters_in_local_and_nonfinal_domain_labels() {
        let exact_cases = [
            "josé@example.com",
            "caféalice@example.com",
            "café'test@example.org",
            "ana.muñoz@example.org",
            "info@españa.example",
            "niña@año.example.org",
            "ñ@é.example.org",
            "JOSÉ.MUÑOZ@ESPAÑA.EXAMPLE",
            "josé@münchen.españa.example.org",
            "info@españa.xn--p1ai",
            "αλφα@παράδειγμα.example",
            "иван@пример.example",
            "иван@пример.xn--p1ai",
            "太郎@例え.example",
            "홍길동@예시.example",
            "مستخدم@مثال.example",
            "משתמש@דוגמה.example",
        ];

        for input in exact_cases {
            let actual: Vec<(usize, usize, Option<&str>)> = find_email_candidates(input)
                .map(|span| (span.start(), span.end(), span.slice(input)))
                .collect();
            assert_eq!(
                actual,
                vec![(0, input.len(), Some(input))],
                "input: {input:?}"
            );
        }

        let mixed = "Contacto: ana.muñoz@example.org, info@españa.example. (niña@año.example.org)!";
        let mixed_actual: Vec<Option<&str>> = find_email_candidates(mixed)
            .map(|span| span.slice(mixed))
            .collect();
        assert_eq!(
            mixed_actual,
            vec![
                Some("ana.muñoz@example.org"),
                Some("info@españa.example"),
                Some("niña@año.example.org"),
            ]
        );

        let wrapped = "«josé@münchen.españa.example.org»";
        let wrapped_actual: Vec<(usize, usize, Option<&str>)> = find_email_candidates(wrapped)
            .map(|span| (span.start(), span.end(), span.slice(wrapped)))
            .collect();
        assert_eq!(
            wrapped_actual,
            vec![(
                '«'.len_utf8(),
                wrapped.len() - '»'.len_utf8(),
                Some("josé@münchen.españa.example.org")
            )]
        );

        let bom = "\u{FEFF}josé@españa.example";
        let bom_actual: Vec<(usize, usize, Option<&str>)> = find_email_candidates(bom)
            .map(|span| (span.start(), span.end(), span.slice(bom)))
            .collect();
        assert_eq!(
            bom_actual,
            vec![(3, bom.len(), Some("josé@españa.example"))]
        );
    }

    #[test]
    fn find_email_candidates_enforces_unicode_exclusions_and_ascii_tld() {
        // Verify Rust classifies these combining marks as alphabetic so the
        // explicit mark exclusion is genuinely exercised.
        for mark in ['\u{0345}', '\u{093E}', '\u{0E31}'] {
            assert!(mark.is_alphabetic(), "expected alphabetic mark {mark:?}");
        }

        for rejected in [
            // Ordinal indicators (#37)
            "mªjose@example.org",
            "mºjose@example.org",
            "ªjosé@example.org",
            "joséª@example.org",
            "josé@españª.example",
            "josé@españa.exampleª",
            "josé@españa.exampleº",
            // Decomposed NFD and alphabetic combining marks (#19)
            "ali\u{0301}ce@example.com",
            "jose\u{0301}@example.com",
            "info@espan\u{0303}a.example",
            "alice@example.co\u{0301}m",
            "\u{0301}josé@example.com",
            "josé@example.com\u{0301}",
            "ali\u{0345}ce@example.com",
            "alice\u{0345}@example.com",
            "alice@\u{0345}example.com",
            "alice@ex\u{0345}ample.com",
            "ali\u{093E}ce@example.com",
            "alice@ex\u{093E}ample.com",
            "ali\u{0E31}ce@example.com",
            // BOM not at input start
            "x\u{FEFF}josé@example.com",
            "josé@example.com\u{FEFF}",
            "\u{FEFF}\u{FEFF}josé@example.com",
            // Non-ASCII digits
            "ali٢ce@example.com",
            "٢alice@example.com",
            "alice٢@example.com",
            "alice@ex٢ample.com",
            "alice@٢example.com",
            "alice@example.com٢",
            "ali२ce@example.com",
            "alice@example.com２",
            "alice²@example.com",
            "alice@example.com²",
            // Non-ASCII TLD / malformed Unicode labels
            "alice@example.é",
            "alice@example.comé",
            "alice@example.com.é",
            "josé@españa.españa",
            "alice@example.xn--é",
            "alice@-españa.example",
            "alice@españa-.example",
            "alice@españa..example",
        ] {
            assert_eq!(
                find_email_candidates(rejected).count(),
                0,
                "unexpected email candidate in {rejected:?}"
            );
        }

        let separated = "nº josé@españa.example";
        let actual: Vec<Option<&str>> = find_email_candidates(separated)
            .map(|span| span.slice(separated))
            .collect();
        assert_eq!(actual, vec![Some("josé@españa.example")]);
    }

    #[test]
    fn find_email_candidates_enforces_multibyte_utf8_byte_limits_and_suffix_suppression()
    -> Result<(), Box<dyn std::error::Error>> {
        // Local part 63/64/65 UTF-8 bytes
        let local_63 = format!("{}a@example.com", "é".repeat(31));
        let local_64 = format!("{}@example.com", "é".repeat(32));
        let local_64_three_byte = format!("{}a@example.com", "あ".repeat(21));
        let local_65_prefix_ascii = format!("a{}@example.com", "é".repeat(32));
        let local_65_suffix_ascii = format!("{}a@example.com", "é".repeat(32));
        let local_65_mid_codepoint = format!("é{}@example.com", "a".repeat(63));
        let local_66_mid_codepoint = format!("abé{}@example.com", "a".repeat(62));
        let local_65_three_byte = format!("あ{}@example.com", "a".repeat(62));
        let local_66_two_byte = format!("{}@example.com", "é".repeat(33));

        for valid in [&local_63, &local_64, &local_64_three_byte] {
            let actual: Vec<(usize, usize, Option<&str>)> = find_email_candidates(valid)
                .map(|span| (span.start(), span.end(), span.slice(valid)))
                .collect();
            assert_eq!(actual, vec![(0, valid.len(), Some(valid.as_str()))]);
        }

        // Non-local multibyte prefixes immediately before a 64-byte local part
        let euro_prefixed = format!("€{}@example.com", "é".repeat(32));
        let euro_actual: Vec<(usize, usize, Option<&str>)> = find_email_candidates(&euro_prefixed)
            .map(|span| (span.start(), span.end(), span.slice(&euro_prefixed)))
            .collect();
        assert_eq!(
            euro_actual,
            vec![(
                '€'.len_utf8(),
                euro_prefixed.len(),
                Some(&euro_prefixed['€'.len_utf8()..])
            )]
        );

        let emoji_prefixed = format!("😀{}@example.com", "a".repeat(64));
        let emoji_actual: Vec<(usize, usize, Option<&str>)> =
            find_email_candidates(&emoji_prefixed)
                .map(|span| (span.start(), span.end(), span.slice(&emoji_prefixed)))
                .collect();
        assert_eq!(
            emoji_actual,
            vec![(
                '😀'.len_utf8(),
                emoji_prefixed.len(),
                Some(&emoji_prefixed['😀'.len_utf8()..])
            )]
        );

        // Domain label 62/63/64 UTF-8 bytes
        let label_62 = format!("alice@{}.com", "é".repeat(31));
        let label_63 = format!("alice@a{}.com", "é".repeat(31));
        let label_63_three_byte = format!("alice@{}.com", "あ".repeat(21));
        let label_64 = format!("alice@{}.com", "é".repeat(32));
        let label_64_mixed = format!("alice@ab{}.com", "é".repeat(31));
        let label_64_three_byte = format!("alice@{}a.com", "あ".repeat(21));

        for valid in [&label_62, &label_63, &label_63_three_byte] {
            let actual: Vec<(usize, usize, Option<&str>)> = find_email_candidates(valid)
                .map(|span| (span.start(), span.end(), span.slice(valid)))
                .collect();
            assert_eq!(actual, vec![(0, valid.len(), Some(valid.as_str()))]);
        }

        // Full address 253/254/255 UTF-8 bytes and overlong domain
        let domain_189 = format!("a{}.b{}.{}", "é".repeat(31), "ñ".repeat(31), "c".repeat(61));
        assert_eq!(domain_189.len(), 189);
        let addr_253 = format!("{}a@{domain_189}", "é".repeat(31));
        let addr_254 = format!("{}@{domain_189}", "é".repeat(32));
        let addr_254_with_period = format!("{addr_254}.");
        let addr_255 = format!("{}@{domain_189}c", "é".repeat(32));
        // 251/252/253/254-byte multibyte domains with 1-byte and 2-byte local parts
        let domain_251 = format!(
            "a{}.b{}.c{}.d{}.com",
            "é".repeat(30),
            "ñ".repeat(30),
            "ü".repeat(30),
            "ö".repeat(30)
        );
        let domain_252 = format!(
            "ab{}.b{}.c{}.d{}.com",
            "é".repeat(30),
            "ñ".repeat(30),
            "ü".repeat(30),
            "ö".repeat(30)
        );
        let domain_253 = format!(
            "ab{}.bc{}.c{}.d{}.com",
            "é".repeat(30),
            "ñ".repeat(30),
            "ü".repeat(30),
            "ö".repeat(30)
        );
        let domain_254 = format!(
            "ab{}.bc{}.cd{}.d{}.com",
            "é".repeat(30),
            "ñ".repeat(30),
            "ü".repeat(30),
            "ö".repeat(30)
        );
        assert_eq!(domain_251.len(), 251);
        assert_eq!(domain_252.len(), 252);
        assert_eq!(domain_253.len(), 253);
        assert_eq!(domain_254.len(), 254);
        let n_local_addr_254 = format!("ñ@{domain_251}");
        let n_local_addr_255 = format!("ñ@{domain_252}");
        let a_local_addr_254 = format!("a@{domain_252}");
        let a_local_addr_255 = format!("a@{domain_253}");
        let overlong_domain = format!("a@{domain_254}");
        assert_eq!(addr_253.len(), 253);
        assert_eq!(addr_254.len(), 254);
        assert_eq!(addr_255.len(), 255);
        assert_eq!(n_local_addr_254.len(), 254);
        assert_eq!(n_local_addr_255.len(), 255);
        assert_eq!(a_local_addr_254.len(), 254);
        assert_eq!(a_local_addr_255.len(), 255);

        for valid in [&addr_253, &addr_254, &n_local_addr_254, &a_local_addr_254] {
            let actual: Vec<(usize, usize, Option<&str>)> = find_email_candidates(valid)
                .map(|span| (span.start(), span.end(), span.slice(valid)))
                .collect();
            assert_eq!(actual, vec![(0, valid.len(), Some(valid.as_str()))]);
        }
        let trailing_period_actual: Vec<(usize, usize, Option<&str>)> =
            find_email_candidates(&addr_254_with_period)
                .map(|span| (span.start(), span.end(), span.slice(&addr_254_with_period)))
                .collect();
        assert_eq!(
            trailing_period_actual,
            vec![(0, addr_254.len(), Some(addr_254.as_str()))]
        );

        let scanner = Scanner::builder().register(EmailDetector).build()?;
        for rejected in [
            &local_65_prefix_ascii,
            &local_65_suffix_ascii,
            &local_65_mid_codepoint,
            &local_66_mid_codepoint,
            &local_65_three_byte,
            &local_66_two_byte,
            &label_64,
            &label_64_mixed,
            &label_64_three_byte,
            &addr_255,
            &n_local_addr_255,
            &a_local_addr_255,
            &overlong_domain,
        ] {
            assert_eq!(
                find_email_candidates(rejected).count(),
                0,
                "unexpected candidate for len={} input",
                rejected.len()
            );
            let report = scanner.scan(rejected)?;
            assert!(report.is_complete());
            assert!(report.findings().is_empty());
        }
        Ok(())
    }

    #[test]
    fn email_detector_enforces_unicode_candidate_budgets_at_zero_and_one()
    -> Result<(), Box<dyn std::error::Error>> {
        let zero_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(0, 10))
            .register(EmailDetector)
            .build()?;
        for input in ["josé@example.com", "ñ@é.example.org"] {
            let report = zero_scanner.scan(input)?;
            assert_eq!(
                report.status(),
                ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted),
                "input: {input:?}"
            );
            assert_eq!(report.candidates_evaluated(), 0);
            assert!(report.findings().is_empty());
        }

        let one_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(1, 10))
            .register(EmailDetector)
            .build()?;

        let single = one_scanner.scan("ñ@é.example.org")?;
        assert!(single.is_complete());
        assert_eq!(single.candidates_evaluated(), 1);
        assert_eq!(single.findings().len(), 1);
        assert_eq!(
            single.findings()[0].span().slice("ñ@é.example.org"),
            Some("ñ@é.example.org")
        );

        let two_valid = "josé@example.com info@españa.example";
        let report_two = one_scanner.scan(two_valid)?;
        assert_eq!(
            report_two.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(report_two.candidates_evaluated(), 1);
        assert_eq!(report_two.findings().len(), 1);
        assert_eq!(
            report_two.findings()[0].span().slice(two_valid),
            Some("josé@example.com")
        );

        for leading_invalid in [
            "mªjose@example.org josé@example.com",
            "josé@españa info@españa.example",
        ] {
            let report = one_scanner.scan(leading_invalid)?;
            assert_eq!(
                report.status(),
                ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted),
                "input: {leading_invalid:?}"
            );
            assert_eq!(report.candidates_evaluated(), 1);
            assert!(report.findings().is_empty());
        }
        Ok(())
    }
}
