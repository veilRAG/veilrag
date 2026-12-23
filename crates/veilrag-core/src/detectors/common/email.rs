//! Syntactic email address detection.

use crate::detector::{Detector, ScanContext, ScanStop};
use crate::detectors::boundary::{has_valid_left_boundary, has_valid_right_boundary};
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
        let bytes = input.as_bytes();
        for (at, &byte) in bytes.iter().enumerate() {
            if byte != b'@' || !is_email_trigger(bytes, at) {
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
    let bytes = input.as_bytes();
    bytes.iter().enumerate().filter_map(move |(at, &byte)| {
        if byte != b'@' {
            return None;
        }
        match_email_at(input, at)
    })
}

/// Returns whether `byte` is an unquoted local-part byte.
///
/// ASCII apostrophe is treated as an ordinary local-part byte at every
/// position rather than as a paired quote wrapper.
fn is_local_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'%' | b'+' | b'-' | b'\'')
}

fn is_domain_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')
}

fn is_invisible_format_or_combining(ch: char) -> bool {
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

fn is_email_trigger(bytes: &[u8], at: usize) -> bool {
    if bytes.get(at) != Some(&b'@') {
        return false;
    }
    let Some(left) = at.checked_sub(1).and_then(|index| bytes.get(index)) else {
        return false;
    };
    let Some(right) = at.checked_add(1).and_then(|index| bytes.get(index)) else {
        return false;
    };
    is_local_byte(*left) && right.is_ascii_alphanumeric()
}

fn match_email_at(input: &str, at: usize) -> Option<Span> {
    let bytes = input.as_bytes();
    if !is_email_trigger(bytes, at) {
        return None;
    }

    // Bound the backward scan to one byte beyond the maximum local-part length
    // so overlong runs are rejected without slicing a valid-looking suffix.
    let min_start = at.saturating_sub(MAX_LOCAL_LEN + 1);
    let mut local_start = at;
    while local_start > min_start {
        let Some(&previous) = bytes.get(local_start - 1) else {
            break;
        };
        if !is_local_byte(previous) {
            break;
        }
        local_start -= 1;
    }

    let local_len = at - local_start;
    if local_len == 0 || local_len > MAX_LOCAL_LEN {
        return None;
    }
    if !has_valid_left_boundary(input, local_start) {
        return None;
    }
    if has_hidden_left_adjacency(input, local_start) {
        return None;
    }
    if has_disallowed_control_left_adjacency(input, local_start) {
        return None;
    }
    if local_start > 0 && matches!(bytes.get(local_start - 1), Some(b'.' | b'@')) {
        return None;
    }

    let local = bytes.get(local_start..at)?;
    if !is_valid_local(local) {
        return None;
    }

    let domain_start = at.checked_add(1)?;
    let mut cursor = domain_start;
    let mut last_non_dot_end = domain_start;
    while let Some(&byte) = bytes.get(cursor) {
        if !is_domain_byte(byte) {
            break;
        }
        cursor += 1;
        if byte != b'.' {
            last_non_dot_end = cursor;
        }
    }

    let raw_end = cursor;
    let domain_end = last_non_dot_end;
    if domain_end <= domain_start {
        return None;
    }
    if !has_valid_right_boundary(input, raw_end) {
        return None;
    }
    if has_hidden_right_adjacency(input, raw_end) {
        return None;
    }
    if has_disallowed_control_right_adjacency(input, raw_end) {
        return None;
    }
    if bytes.get(raw_end) == Some(&b'@') {
        return None;
    }

    let domain = bytes.get(domain_start..domain_end)?;
    if domain.len() > MAX_DOMAIN_LEN {
        return None;
    }
    let total_len = local_len.checked_add(1)?.checked_add(domain.len())?;
    if total_len > MAX_ADDRESS_LEN || !is_valid_domain(domain) {
        return None;
    }

    Span::new(input, local_start, domain_end).ok()
}

fn is_valid_local(local: &[u8]) -> bool {
    let Some(&first) = local.first() else {
        return false;
    };
    let Some(&last) = local.last() else {
        return false;
    };
    if first == b'.' || last == b'.' {
        return false;
    }

    let mut previous_dot = false;
    for &byte in local {
        if !is_local_byte(byte) {
            return false;
        }
        if byte == b'.' {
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

fn is_valid_domain(domain: &[u8]) -> bool {
    let mut label_count = 0usize;
    let mut label_start = 0usize;

    for (index, &byte) in domain.iter().enumerate() {
        if byte == b'.' {
            let Some(label) = domain.get(label_start..index) else {
                return false;
            };
            if !is_valid_label(label) {
                return false;
            }
            label_count += 1;
            label_start = index + 1;
        }
    }

    let Some(last_label) = domain.get(label_start..) else {
        return false;
    };
    if !is_valid_label(last_label) {
        return false;
    }
    label_count += 1;

    label_count >= 2 && is_valid_tld(last_label)
}

fn is_valid_label(label: &[u8]) -> bool {
    if label.is_empty() || label.len() > MAX_LABEL_LEN {
        return false;
    }
    let Some(&first) = label.first() else {
        return false;
    };
    let Some(&last) = label.last() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
        return false;
    }
    label
        .iter()
        .all(|&byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn is_valid_tld(tld: &[u8]) -> bool {
    if tld.len() < 2 {
        return false;
    }
    if tld.iter().all(|&byte| byte.is_ascii_alphabetic()) {
        return true;
    }
    let Some(prefix) = tld.get(..4) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case(b"xn--") {
        return false;
    }
    let Some(suffix) = tld.get(4..) else {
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
    fn find_email_candidates_treats_apostrophe_as_unquoted_local_byte() {
        let cases = [
            ("o'brien@example.com", 0, 19, "o'brien@example.com"),
            ("john'mary@example.com", 0, 21, "john'mary@example.com"),
            ("alice'@example.com", 0, 18, "alice'@example.com"),
            ("'@example.com", 0, 13, "'@example.com"),
            ("'alice@example.com", 0, 18, "'alice@example.com"),
            ("'alice@example.com'", 0, 18, "'alice@example.com"),
            ("'alice'@example.com", 0, 19, "'alice'@example.com"),
            ("\"o'brien@example.com\"", 1, 20, "o'brien@example.com"),
            ("\"'alice@example.com'\"", 1, 19, "'alice@example.com"),
            ("(o'brien@example.com),", 1, 20, "o'brien@example.com"),
            ("o'brien@example.com.", 0, 19, "o'brien@example.com"),
            ("'alice@example.com'.", 0, 18, "'alice@example.com"),
            ("\"alice@example.com\"", 1, 18, "alice@example.com"),
        ];

        for (input, start, end, expected) in cases {
            let actual: Vec<_> = find_email_candidates(input)
                .map(|span| (span.start(), span.end(), span.slice(input)))
                .collect();
            assert_eq!(actual, [(start, end, Some(expected))], "input: {input:?}");
        }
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
    fn find_email_candidates_enforces_apostrophe_aware_length_limits() {
        let local_63 = format!("{}'abc", "a".repeat(59));
        let local_64 = format!("{}'abc", "a".repeat(60));
        let local_65 = format!("{}'abc", "a".repeat(61));
        let local_66 = format!("{}'abc", "a".repeat(62));

        for (local, expected_len) in [(&local_63, 63usize), (&local_64, 64usize)] {
            let input = format!("{local}@example.com");
            let expected_end = expected_len + 1 + "example.com".len();
            let spans: Vec<(usize, usize, Option<&str>)> = find_email_candidates(&input)
                .map(|span| (span.start(), span.end(), span.slice(&input)))
                .collect();
            assert_eq!(
                spans,
                vec![(0, expected_end, Some(input.as_str()))],
                "local len: {expected_len}"
            );
        }

        for (local, len) in [(&local_65, 65usize), (&local_66, 66usize)] {
            let input = format!("{local}@example.com");
            assert_eq!(
                find_email_candidates(&input).count(),
                0,
                "unexpected suffix match for {len}-byte local"
            );
        }

        let pre_at_64 = format!("{}'@example.com", "a".repeat(63));
        let pre_at_65 = format!("{}'@example.com", "a".repeat(64));
        let spans: Vec<(usize, usize, Option<&str>)> = find_email_candidates(&pre_at_64)
            .map(|span| (span.start(), span.end(), span.slice(&pre_at_64)))
            .collect();
        assert_eq!(spans, vec![(0, pre_at_64.len(), Some(pre_at_64.as_str()))]);
        assert_eq!(find_email_candidates(&pre_at_65).count(), 0);

        let domain_190 = format!("{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(62));
        let domain_189 = format!("{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(61));

        let total_254 = format!("{local_63}@{domain_190}");
        assert_eq!(total_254.len(), 254);
        let spans: Vec<(usize, usize, Option<&str>)> = find_email_candidates(&total_254)
            .map(|span| (span.start(), span.end(), span.slice(&total_254)))
            .collect();
        assert_eq!(spans, vec![(0, total_254.len(), Some(total_254.as_str()))]);

        let total_254_64_local = format!("{local_64}@{domain_189}");
        assert_eq!(total_254_64_local.len(), 254);
        let spans: Vec<(usize, usize, Option<&str>)> = find_email_candidates(&total_254_64_local)
            .map(|span| (span.start(), span.end(), span.slice(&total_254_64_local)))
            .collect();
        assert_eq!(
            spans,
            vec![(
                0,
                total_254_64_local.len(),
                Some(total_254_64_local.as_str())
            )]
        );

        let total_255 = format!("{local_64}@{domain_190}");
        assert_eq!(total_255.len(), 255);
        assert_eq!(
            find_email_candidates(&total_255).count(),
            0,
            "unexpected suffix match for 255-byte address"
        );
    }

    #[test]
    fn find_email_candidates_preserves_boundaries_with_apostrophe_locals() {
        for input in [
            "café'o@example.com",
            "café'@example.com",
            "\u{200B}'alice@example.com",
            "\u{0301}'alice@example.com",
            "\0'alice@example.com",
        ] {
            assert_eq!(
                find_email_candidates(input).count(),
                0,
                "unexpected email candidate in {input:?}"
            );
        }

        let input = "foo'alice@example.com";
        let spans: Vec<(usize, usize, Option<&str>)> = find_email_candidates(input)
            .map(|span| (span.start(), span.end(), span.slice(input)))
            .collect();
        assert_eq!(spans, vec![(0, input.len(), Some(input))]);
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
            "caféalice@example.com",
            "josé@example.com",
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
        for hidden in [
            '\u{00AD}', '\u{0301}', '\u{200B}', '\u{200C}', '\u{200D}', '\u{202E}',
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
    fn email_detector_accounts_for_apostrophe_candidates_within_budget()
    -> Result<(), Box<dyn std::error::Error>> {
        let input = "o'brien@example.com alice'@example.com 'alice@example.com' a..'b@example.com";
        let scanner = Scanner::builder().register(EmailDetector).build()?;
        let report = scanner.scan(input)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 4);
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
                (0, 19, Some("o'brien@example.com")),
                (20, 38, Some("alice'@example.com")),
                (39, 57, Some("'alice@example.com")),
            ]
        );

        let bounded_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(3, 10))
            .register(EmailDetector)
            .build()?;
        let bounded = bounded_scanner.scan(input)?;
        assert_eq!(
            bounded.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(bounded.candidates_evaluated(), 3);
        assert_eq!(bounded.findings().len(), 3);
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
}
