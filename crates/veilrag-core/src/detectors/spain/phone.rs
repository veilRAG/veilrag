//! Spanish phone number detection (local and international forms).

use crate::detector::{Detector, ScanContext, ScanStop};
use crate::detectors::boundary::{
    follows_ordinal_indicator, follows_ordinal_number, has_valid_left_boundary,
    has_valid_right_boundary, is_grouping_space, precedes_ordinal_number,
};
use crate::finding::{DetectorId, Severity};
use crate::span::Span;

/// Detector for Spanish phone numbers in local and international formats.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SpainPhoneDetector;

impl SpainPhoneDetector {
    /// Canonical identifier for the Spanish phone detector.
    pub const ID: DetectorId = crate::detector_id!("es_phone");

    /// Default severity assigned to Spanish phone findings.
    pub const SEVERITY: Severity = Severity::Medium;
}

impl Detector for SpainPhoneDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        for candidate in iter_phone_candidates(input) {
            ctx.record_candidate()?;
            if candidate.valid_leading {
                ctx.emit_range(candidate.start, candidate.end)?;
            }
        }
        Ok(())
    }
}

const NSN_DIGITS: usize = 9;

/// Validates a standalone Spanish phone string and returns its canonical E.164 form.
///
/// The entire input must match one supported local or international Spanish format.
/// The returned value is always `+34` followed by the nine NSN digits.
pub fn normalize_spain_phone(raw: &str) -> Option<String> {
    let candidate = parse_phone_at(raw, 0)?;
    if candidate.end != raw.len() || !candidate.valid_leading {
        return None;
    }
    let mut normalized = String::with_capacity(12);
    normalized.push_str("+34");
    for &digit in &candidate.digits {
        normalized.push(char::from(digit));
    }
    Some(normalized)
}

/// Lazily locates non-overlapping valid Spanish phone spans in `input`.
///
/// Supports compact and consistently grouped 9-digit NSN forms, parenthesized
/// 2- or 3-digit landline area codes starting with `8` or `9`, optional `+34`,
/// `(+34)`, `0034`, `00 34`, `00-34` and bare `34` prefixes, UTF-8 byte
/// boundaries, and guards against substrings of longer numbers and foreign
/// international prefixes.
pub fn find_spain_phone_candidates(input: &str) -> impl Iterator<Item = Span> + '_ {
    iter_phone_candidates(input)
        .filter(|candidate| candidate.valid_leading)
        .filter_map(|candidate| Span::new(input, candidate.start, candidate.end).ok())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PhoneMatch {
    start: usize,
    end: usize,
    digits: [u8; NSN_DIGITS],
    valid_leading: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PhoneSep {
    Space,
    Hyphen,
    Dot,
}

#[derive(Debug, Clone, Copy)]
struct RawPhone {
    start: usize,
    end: usize,
    digits: [u8; NSN_DIGITS],
    nsn_sep: Option<PhoneSep>,
    prefixed: bool,
    is_plus: bool,
    is_bare34: bool,
}

impl RawPhone {
    fn has_valid_leading(self) -> bool {
        self.digits
            .first()
            .is_some_and(|byte| matches!(*byte, b'6'..=b'9'))
    }
}

#[derive(Debug, Clone, Copy)]
struct NsnParse {
    end: usize,
    sep: Option<PhoneSep>,
    digits: [u8; NSN_DIGITS],
}

#[derive(Debug, Clone, Copy)]
struct CompactHyphenChain {
    start: usize,
    end: usize,
    valid: bool,
}

struct PhoneCandidateIter<'a> {
    input: &'a str,
    pos: usize,
    last_valid_phone_end: Option<usize>,
    compact_hyphen_chain: Option<CompactHyphenChain>,
}

impl<'a> PhoneCandidateIter<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            pos: 0,
            last_valid_phone_end: None,
            compact_hyphen_chain: None,
        }
    }
}

impl Iterator for PhoneCandidateIter<'_> {
    type Item = PhoneMatch;

    fn next(&mut self) -> Option<Self::Item> {
        let bytes = self.input.as_bytes();
        loop {
            let start = self.pos;
            let &byte = bytes.get(start)?;
            if matches!(byte, b'+' | b'(' | b'0'..=b'9')
                && let Some(candidate) = parse_phone_at_with_state(
                    self.input,
                    start,
                    self.last_valid_phone_end,
                    &mut self.compact_hyphen_chain,
                )
            {
                if candidate.valid_leading {
                    self.last_valid_phone_end = Some(candidate.end);
                }
                self.pos = candidate.end;
                return Some(candidate);
            }
            self.pos = start.saturating_add(1);
        }
    }
}

fn iter_phone_candidates(input: &str) -> PhoneCandidateIter<'_> {
    PhoneCandidateIter::new(input)
}

fn parse_raw_phone_at(input: &str, start: usize) -> Option<RawPhone> {
    let byte = *input.as_bytes().get(start)?;
    match byte {
        b'+' => parse_plus34(input, start),
        b'(' => parse_parenthesized_led(input, start),
        b'0'..=b'9' => parse_digit_led(input, start),
        _ => None,
    }
}

fn parse_phone_at(input: &str, start: usize) -> Option<PhoneMatch> {
    let mut chain = None;
    parse_phone_at_with_state(input, start, None, &mut chain)
}

fn parse_phone_at_with_state(
    input: &str,
    start: usize,
    last_valid_phone_end: Option<usize>,
    compact_hyphen_chain: &mut Option<CompactHyphenChain>,
) -> Option<PhoneMatch> {
    let raw = parse_raw_phone_at(input, start)?;
    validate_raw(input, raw, last_valid_phone_end, compact_hyphen_chain)
}

fn parse_nsn_or_parenthesized_landline(input: &str, start: usize) -> Option<NsnParse> {
    if input.as_bytes().get(start) == Some(&b'(') {
        parse_parenthesized_area_code(input, start)
    } else {
        parse_nsn(input, start)
    }
}

fn parse_plus34(input: &str, start: usize) -> Option<RawPhone> {
    if !input.get(start..)?.starts_with("+34") {
        return None;
    }
    let mut cursor = start + 3;
    let mut prefix_sep = None;
    let mut prefix_sep_ascii = true;
    if let Some((sep, sep_len)) = parse_separator_at(input, cursor) {
        prefix_sep = Some(sep);
        prefix_sep_ascii = sep_len == 1;
        cursor += sep_len;
    }
    let nsn = if prefix_sep_ascii {
        parse_nsn_or_parenthesized_landline(input, cursor)?
    } else {
        parse_nsn(input, cursor)?
    };
    // A dot joining "+34" to the NSN is only accepted when the NSN itself uses dots.
    if prefix_sep == Some(PhoneSep::Dot) && nsn.sep != Some(PhoneSep::Dot) {
        return None;
    }
    Some(RawPhone {
        start,
        end: nsn.end,
        digits: nsn.digits,
        nsn_sep: nsn.sep,
        prefixed: true,
        is_plus: true,
        is_bare34: false,
    })
}

fn parse_parenthesized_led(input: &str, start: usize) -> Option<RawPhone> {
    if let Some(raw) = parse_parenthesized34(input, start) {
        return Some(raw);
    }
    let nsn = parse_parenthesized_area_code(input, start)?;
    Some(RawPhone {
        start,
        end: nsn.end,
        digits: nsn.digits,
        nsn_sep: nsn.sep,
        prefixed: false,
        is_plus: false,
        is_bare34: false,
    })
}

fn parse_parenthesized34(input: &str, start: usize) -> Option<RawPhone> {
    if !input.get(start..)?.starts_with("(+34)") {
        return None;
    }
    let mut cursor = start + 5;
    let mut prefix_sep_ascii = true;
    if let Some((sep, sep_len)) = parse_separator_at(input, cursor)
        && matches!(sep, PhoneSep::Space | PhoneSep::Hyphen)
    {
        prefix_sep_ascii = sep_len == 1;
        cursor += sep_len;
    }
    let nsn = if prefix_sep_ascii {
        parse_nsn_or_parenthesized_landline(input, cursor)?
    } else {
        parse_nsn(input, cursor)?
    };
    Some(RawPhone {
        start,
        end: nsn.end,
        digits: nsn.digits,
        nsn_sep: nsn.sep,
        prefixed: true,
        is_plus: false,
        is_bare34: false,
    })
}

fn parse_digit_led(input: &str, start: usize) -> Option<RawPhone> {
    if let Some(raw) = parse_00_prefix(input, start) {
        return Some(raw);
    }
    if let Some(raw) = parse_bare34(input, start) {
        return Some(raw);
    }
    let nsn = parse_nsn(input, start)?;
    Some(RawPhone {
        start,
        end: nsn.end,
        digits: nsn.digits,
        nsn_sep: nsn.sep,
        prefixed: false,
        is_plus: false,
        is_bare34: false,
    })
}

fn parse_bare34(input: &str, start: usize) -> Option<RawPhone> {
    let rest = input.as_bytes().get(start..)?;
    if !rest.starts_with(b"34") {
        return None;
    }
    let mut cursor = 2usize;
    let mut prefix_sep = None;
    if let Some(&byte) = rest.get(cursor)
        && matches!(byte, b' ' | b'-')
    {
        prefix_sep = Some(if byte == b' ' {
            PhoneSep::Space
        } else {
            PhoneSep::Hyphen
        });
        cursor += 1;
    }
    let nsn = match prefix_sep {
        None => {
            let nsn = parse_nsn(input, start + cursor)?;
            if nsn.sep.is_some() {
                return None;
            }
            nsn
        }
        Some(sep) => {
            let nsn = parse_nsn_or_parenthesized_landline(input, start + cursor)?;
            if nsn.sep.is_some_and(|nsn_sep| nsn_sep != sep) {
                return None;
            }
            nsn
        }
    };
    Some(RawPhone {
        start,
        end: nsn.end,
        digits: nsn.digits,
        nsn_sep: nsn.sep,
        prefixed: false,
        is_plus: false,
        is_bare34: true,
    })
}

fn parse_00_prefix(input: &str, start: usize) -> Option<RawPhone> {
    if !input.get(start..)?.starts_with("00") {
        return None;
    }
    let after_00 = start + 2;
    let after_34 = if input.get(after_00..)?.starts_with("34") {
        after_00 + 2
    } else {
        let (sep, sep_len) = parse_separator_at(input, after_00)?;
        if !matches!(sep, PhoneSep::Space | PhoneSep::Hyphen) {
            return None;
        }
        let digit_pos = after_00 + sep_len;
        if !input.get(digit_pos..)?.starts_with("34") {
            return None;
        }
        digit_pos + 2
    };

    let mut cursor = after_34;
    let mut prefix_sep = None;
    let mut prefix_sep_ascii = true;
    if let Some((sep, sep_len)) = parse_separator_at(input, cursor) {
        prefix_sep = Some(sep);
        prefix_sep_ascii = sep_len == 1;
        cursor += sep_len;
    }
    let nsn = if prefix_sep_ascii {
        parse_nsn_or_parenthesized_landline(input, cursor)?
    } else {
        parse_nsn(input, cursor)?
    };
    match nsn.sep {
        Some(sep) => {
            if prefix_sep.is_some_and(|psep| psep != sep) {
                return None;
            }
        }
        None => {
            if prefix_sep == Some(PhoneSep::Dot) {
                return None;
            }
        }
    }
    Some(RawPhone {
        start,
        end: nsn.end,
        digits: nsn.digits,
        nsn_sep: nsn.sep,
        prefixed: true,
        is_plus: false,
        is_bare34: false,
    })
}

fn validate_raw(
    input: &str,
    raw: RawPhone,
    last_valid_phone_end: Option<usize>,
    compact_hyphen_chain: &mut Option<CompactHyphenChain>,
) -> Option<PhoneMatch> {
    let bytes = input.as_bytes();
    // One fixed lookback window, measured from the first national digit. Every
    // prefix check below shares it; none of them starts a new lookback.
    let min = prefix_lookback_start(input, raw.start);
    if !has_valid_left_boundary(input, raw.start) {
        return None;
    }
    if has_attached_ext_prefix(input, raw.start)
        || (!raw.prefixed && has_attached_ext_bare34_prefix(input, raw.start))
    {
        return None;
    }
    if raw.is_plus && raw.start.checked_sub(1).and_then(|index| bytes.get(index)) == Some(&b'+') {
        return None;
    }
    if has_plus_prefix_within(input, min, raw.start) {
        return None;
    }
    if !raw.prefixed && has_preceding_dot_without_alpha(input, raw.start) {
        return None;
    }
    if !has_valid_right_boundary(input, raw.end) {
        return None;
    }
    let guard = passes_longer_number_guard(input, raw, last_valid_phone_end, compact_hyphen_chain);
    if !guard.passed {
        return None;
    }
    let preceded_by_complete_phone = !raw.prefixed
        && (guard.preceded_by_phone
            || (raw.nsn_sep.is_none()
                && digit_before_number_separator(input, raw.start).is_some_and(
                    |(sep, neighbor_end)| {
                        sep == PhoneSep::Space && last_valid_phone_end == Some(neighbor_end)
                    },
                )));
    if !raw.prefixed
        && !preceded_by_complete_phone
        && (has_international_prefix_within(input, min, raw.start)
            || has_disqualifying_prefix_within(input, min, raw.start)
            || has_round_wrapper_prefix_within(input, min, raw.start, raw.is_bare34))
    {
        return None;
    }
    let valid_leading = raw.has_valid_leading();
    Some(PhoneMatch {
        start: raw.start,
        end: raw.end,
        digits: raw.digits,
        valid_leading,
    })
}

fn parse_parenthesized_area_code(input: &str, start: usize) -> Option<NsnParse> {
    let bytes = input.as_bytes();
    let rest = bytes.get(start..)?;
    if rest.first() != Some(&b'(') {
        return None;
    }
    let area_len = digit_run_len(rest, 1, 4);
    if area_len != 2 && area_len != 3 {
        return None;
    }
    if !matches!(rest.get(1), Some(b'8' | b'9')) {
        return None;
    }
    let close_idx = 1 + area_len;
    if rest.get(close_idx) != Some(&b')') {
        return None;
    }
    let mut pos = close_idx + 1;
    let mut after_paren_sep = None;
    if let Some(&byte) = rest.get(pos)
        && matches!(byte, b' ' | b'-')
    {
        after_paren_sep = Some(byte);
        pos += 1;
    }

    let tail_sep = if area_len == 2 {
        match digit_run_len(rest, pos, 8) {
            7 => {
                pos += 7;
                None
            }
            3 => {
                let sep = *rest.get(pos + 3)?;
                if !matches!(sep, b' ' | b'-') {
                    return None;
                }
                if after_paren_sep == Some(b'-') && sep != b'-' {
                    return None;
                }
                pos += 4;
                match digit_run_len(rest, pos, 5) {
                    4 => {
                        pos += 4;
                    }
                    2 => {
                        pos += 2;
                        if *rest.get(pos)? != sep {
                            return None;
                        }
                        pos += 1;
                        if digit_run_len(rest, pos, 3) != 2 {
                            return None;
                        }
                        pos += 2;
                    }
                    _ => return None,
                }
                Some(sep)
            }
            _ => return None,
        }
    } else {
        match digit_run_len(rest, pos, 7) {
            6 => {
                pos += 6;
                None
            }
            3 => {
                let sep = *rest.get(pos + 3)?;
                if !matches!(sep, b' ' | b'-') {
                    return None;
                }
                if after_paren_sep == Some(b'-') && sep != b'-' {
                    return None;
                }
                pos += 4;
                if digit_run_len(rest, pos, 4) != 3 {
                    return None;
                }
                pos += 3;
                Some(sep)
            }
            2 => {
                let sep = *rest.get(pos + 2)?;
                if !matches!(sep, b' ' | b'-') {
                    return None;
                }
                if after_paren_sep == Some(b'-') && sep != b'-' {
                    return None;
                }
                pos += 3;
                if digit_run_len(rest, pos, 3) != 2 {
                    return None;
                }
                pos += 2;
                if *rest.get(pos)? != sep {
                    return None;
                }
                pos += 1;
                if digit_run_len(rest, pos, 3) != 2 {
                    return None;
                }
                pos += 2;
                Some(sep)
            }
            _ => return None,
        }
    };

    let end = start + pos;
    let digits = extract_parenthesized_digits(bytes, start, end)?;
    let sep = tail_sep.or(after_paren_sep).map(|byte| {
        if byte == b' ' {
            PhoneSep::Space
        } else {
            PhoneSep::Hyphen
        }
    });
    Some(NsnParse { end, sep, digits })
}

fn extract_parenthesized_digits(
    bytes: &[u8],
    start: usize,
    end: usize,
) -> Option<[u8; NSN_DIGITS]> {
    let slice = bytes.get(start..end)?;
    let mut digits = [0u8; NSN_DIGITS];
    let mut index = 0usize;
    for &byte in slice {
        if byte.is_ascii_digit() {
            if index >= NSN_DIGITS {
                return None;
            }
            digits[index] = byte;
            index += 1;
        } else if !matches!(byte, b'(' | b')' | b' ' | b'-') {
            return None;
        }
    }
    if index != NSN_DIGITS {
        return None;
    }
    Some(digits)
}

fn parse_nsn(input: &str, start: usize) -> Option<NsnParse> {
    let bytes = input.as_bytes();
    let first_len = digit_run_len(bytes, start, 10);
    if first_len == NSN_DIGITS {
        let end = start + NSN_DIGITS;
        let digits = extract_digits(input, start, end)?;
        return Some(NsnParse {
            end,
            sep: None,
            digits,
        });
    }
    if first_len != 2 && first_len != 3 {
        return None;
    }
    let (sep, sep_len) = parse_separator_at(input, start + first_len)?;
    let mut pos = start + first_len + sep_len;
    if first_len == 3 {
        let second_len = digit_run_len(bytes, pos, 8);
        match second_len {
            6 if sep != PhoneSep::Dot => {
                pos += 6;
            }
            3 => {
                pos = consume_expected_sep(input, pos + 3, sep)?;
                if !has_digits(bytes, pos, 3) {
                    return None;
                }
                pos += 3;
            }
            2 => {
                pos = consume_expected_sep(input, pos + 2, sep)?;
                if !has_digits(bytes, pos, 2) {
                    return None;
                }
                pos = consume_expected_sep(input, pos + 2, sep)?;
                if !has_digits(bytes, pos, 2) {
                    return None;
                }
                pos += 2;
            }
            _ => return None,
        }
    } else {
        if sep == PhoneSep::Dot {
            return None;
        }
        if !has_digits(bytes, pos, 3) {
            return None;
        }
        pos = consume_expected_sep(input, pos + 3, sep)?;
        match digit_run_len(bytes, pos, 5) {
            4 => {
                pos += 4;
            }
            2 => {
                pos = consume_expected_sep(input, pos + 2, sep)?;
                if !has_digits(bytes, pos, 2) {
                    return None;
                }
                pos += 2;
            }
            _ => return None,
        }
    }
    let digits = extract_digits(input, start, pos)?;
    Some(NsnParse {
        end: pos,
        sep: Some(sep),
        digits,
    })
}

fn extract_digits(input: &str, start: usize, end: usize) -> Option<[u8; NSN_DIGITS]> {
    let slice = input.get(start..end)?;
    let mut digits = [0u8; NSN_DIGITS];
    let mut index = 0usize;
    for ch in slice.chars() {
        if ch.is_ascii_digit() {
            if index >= NSN_DIGITS {
                return None;
            }
            digits[index] = ch as u8;
            index += 1;
        } else if !(is_grouping_space(ch) || matches!(ch, '-' | '.')) {
            return None;
        }
    }
    if index != NSN_DIGITS {
        return None;
    }
    Some(digits)
}

fn digit_run_len(bytes: &[u8], start: usize, limit: usize) -> usize {
    bytes.get(start..).map_or(0, |tail| {
        tail.iter()
            .take(limit)
            .take_while(|byte| byte.is_ascii_digit())
            .count()
    })
}

fn has_digits(bytes: &[u8], start: usize, count: usize) -> bool {
    let Some(end) = start.checked_add(count) else {
        return false;
    };
    bytes
        .get(start..end)
        .is_some_and(|slice| slice.iter().all(|byte| byte.is_ascii_digit()))
}

fn parse_separator_at(input: &str, pos: usize) -> Option<(PhoneSep, usize)> {
    let ch = input.get(pos..)?.chars().next()?;
    let sep = match ch {
        ch if is_grouping_space(ch) => PhoneSep::Space,
        '-' => PhoneSep::Hyphen,
        '.' => PhoneSep::Dot,
        _ => return None,
    };
    Some((sep, ch.len_utf8()))
}

fn prev_separator_before(input: &str, pos: usize) -> Option<(PhoneSep, usize)> {
    let (offset, ch) = input.get(..pos)?.char_indices().next_back()?;
    let sep = match ch {
        ch if is_grouping_space(ch) => PhoneSep::Space,
        '-' => PhoneSep::Hyphen,
        '.' => PhoneSep::Dot,
        _ => return None,
    };
    Some((sep, offset))
}

fn consume_expected_sep(input: &str, pos: usize, expected: PhoneSep) -> Option<usize> {
    let (sep, len) = parse_separator_at(input, pos)?;
    (sep == expected).then_some(pos + len)
}

#[derive(Debug, Clone, Copy)]
struct LongerNumberCheck {
    passed: bool,
    preceded_by_phone: bool,
}

fn has_digit_comma_before(bytes: &[u8], start: usize) -> bool {
    start >= 2
        && bytes.get(start).is_some_and(u8::is_ascii_digit)
        && bytes.get(start - 1) == Some(&b',')
        && bytes.get(start - 2).is_some_and(u8::is_ascii_digit)
}

fn has_comma_digit_after(bytes: &[u8], end: usize) -> bool {
    end.checked_add(1).is_some_and(|following| {
        bytes.get(end) == Some(&b',') && bytes.get(following).is_some_and(u8::is_ascii_digit)
    })
}

fn has_preceding_dot_without_alpha(input: &str, start: usize) -> bool {
    let Some(before) = input.get(..start) else {
        return false;
    };
    let mut chars = before.chars().rev();
    if chars.next() != Some('.') {
        return false;
    }
    !chars.next().is_some_and(char::is_alphabetic)
}

fn has_attached_ext_prefix(input: &str, start: usize) -> bool {
    let Some(ext_start) = start.checked_sub(4) else {
        return false;
    };
    let Some(prefix) = input.get(ext_start..start) else {
        return false;
    };
    prefix.eq_ignore_ascii_case("ext.") && has_valid_left_boundary(input, ext_start)
}

fn has_attached_ext_bare34_prefix(input: &str, start: usize) -> bool {
    let Some(bare34_start) = start.checked_sub(3) else {
        return false;
    };
    let Some(prefix) = input.get(bare34_start..start) else {
        return false;
    };
    matches!(prefix, "34 " | "34-") && has_attached_ext_prefix(input, bare34_start)
}

fn has_digit_hyphen_before(bytes: &[u8], start: usize) -> bool {
    start >= 2
        && bytes.get(start - 1) == Some(&b'-')
        && bytes.get(start - 2).is_some_and(u8::is_ascii_digit)
}

fn has_hyphen_digit_after(bytes: &[u8], end: usize) -> bool {
    end.checked_add(1).is_some_and(|following| {
        bytes.get(end) == Some(&b'-') && bytes.get(following).is_some_and(u8::is_ascii_digit)
    })
}

fn has_dot_digit_after(bytes: &[u8], end: usize) -> bool {
    end.checked_add(1).is_some_and(|following| {
        bytes.get(end) == Some(&b'.') && bytes.get(following).is_some_and(u8::is_ascii_digit)
    })
}

fn passes_longer_number_guard(
    input: &str,
    raw: RawPhone,
    last_valid_phone_end: Option<usize>,
    compact_hyphen_chain: &mut Option<CompactHyphenChain>,
) -> LongerNumberCheck {
    let bytes = input.as_bytes();
    if raw.end.checked_add(1).is_none() {
        return LongerNumberCheck {
            passed: false,
            preceded_by_phone: false,
        };
    }
    if has_digit_comma_before(bytes, raw.start) || has_comma_digit_after(bytes, raw.end) {
        return LongerNumberCheck {
            passed: false,
            preceded_by_phone: false,
        };
    }
    match raw.nsn_sep {
        Some(_) => {
            let prefixed_start = raw.prefixed
                && bytes
                    .get(raw.start)
                    .is_some_and(|byte| matches!(*byte, b'+' | b'('));
            let mut preceded_by_phone = false;
            let preceded = if prefixed_start || follows_ordinal_number(input, raw.start) {
                false
            } else if let Some((sep, neighbor_end)) =
                digit_before_number_separator(input, raw.start)
            {
                if sep == PhoneSep::Space {
                    if last_valid_phone_end == Some(neighbor_end) {
                        preceded_by_phone = true;
                        false
                    } else {
                        !(is_iso_date_ending_at(input, neighbor_end)
                            || is_standalone_five_digit_ending_at(input, neighbor_end))
                    }
                } else {
                    true
                }
            } else {
                false
            };
            if preceded {
                return LongerNumberCheck {
                    passed: false,
                    preceded_by_phone: false,
                };
            }
            let followed = if let Some((sep, neighbor_start)) =
                number_separator_before_digit(input, raw.end)
            {
                !(sep == PhoneSep::Space
                    && (precedes_ordinal_number(input, raw.end)
                        || is_allowed_grouped_right_neighbor(input, neighbor_start)))
            } else {
                false
            };
            LongerNumberCheck {
                passed: !followed,
                preceded_by_phone,
            }
        }
        None => {
            let has_dot_before = raw.start >= 2
                && bytes.get(raw.start - 1) == Some(&b'.')
                && bytes.get(raw.start - 2).is_some_and(u8::is_ascii_digit);
            if has_dot_before || has_dot_digit_after(bytes, raw.end) {
                return LongerNumberCheck {
                    passed: false,
                    preceded_by_phone: false,
                };
            }
            let nbsp_before = if !follows_ordinal_number(input, raw.start)
                && let Some(neighbor_end) = digit_before_non_breaking_space(input, raw.start)
            {
                !(last_valid_phone_end == Some(neighbor_end)
                    || is_iso_date_ending_at(input, neighbor_end)
                    || is_standalone_five_digit_ending_at(input, neighbor_end))
            } else {
                false
            };
            let nbsp_after = if !precedes_ordinal_number(input, raw.end)
                && let Some(neighbor_start) = non_breaking_space_before_digit(input, raw.end)
            {
                !is_allowed_grouped_right_neighbor(input, neighbor_start)
            } else {
                false
            };
            if nbsp_before || nbsp_after {
                return LongerNumberCheck {
                    passed: false,
                    preceded_by_phone: false,
                };
            }
            let hyphen_before = has_digit_hyphen_before(bytes, raw.start);
            let hyphen_after = has_hyphen_digit_after(bytes, raw.end);
            let passed = if hyphen_before || hyphen_after {
                let allow_compact_pair = !raw.prefixed
                    && !raw.is_bare34
                    && raw.has_valid_leading()
                    && bytes.get(raw.start).is_some_and(u8::is_ascii_digit);
                allow_compact_pair
                    && is_valid_compact_hyphen_chain(
                        input,
                        raw,
                        last_valid_phone_end,
                        compact_hyphen_chain,
                    )
            } else {
                true
            };
            LongerNumberCheck {
                passed,
                preceded_by_phone: false,
            }
        }
    }
}

fn is_non_breaking_grouping_space(ch: char) -> bool {
    matches!(ch, '\u{00A0}' | '\u{202F}')
}

fn digit_before_non_breaking_space(input: &str, start: usize) -> Option<usize> {
    let prefix = input.get(..start)?;
    let (sep_start, sep_ch) = prefix.char_indices().next_back()?;
    if !is_non_breaking_grouping_space(sep_ch) {
        return None;
    }
    let prev_ch = prefix.get(..sep_start)?.chars().next_back()?;
    prev_ch.is_ascii_digit().then_some(sep_start)
}

fn non_breaking_space_before_digit(input: &str, end: usize) -> Option<usize> {
    let suffix = input.get(end..)?;
    let sep_ch = suffix.chars().next()?;
    if !is_non_breaking_grouping_space(sep_ch) {
        return None;
    }
    let next_start = end + sep_ch.len_utf8();
    let next_ch = input.get(next_start..)?.chars().next()?;
    next_ch.is_ascii_digit().then_some(next_start)
}

fn digit_before_number_separator(input: &str, start: usize) -> Option<(PhoneSep, usize)> {
    let (sep, sep_start) = prev_separator_before(input, start)?;
    let prev_ch = input.get(..sep_start)?.chars().next_back()?;
    prev_ch.is_ascii_digit().then_some((sep, sep_start))
}

fn number_separator_before_digit(input: &str, end: usize) -> Option<(PhoneSep, usize)> {
    let (sep, sep_len) = parse_separator_at(input, end)?;
    let next_start = end + sep_len;
    let next_ch = input.get(next_start..)?.chars().next()?;
    next_ch.is_ascii_digit().then_some((sep, next_start))
}

fn is_allowed_grouped_right_neighbor(input: &str, start: usize) -> bool {
    is_valid_spanish_phone_starting_at(input, start)
        || is_iso_date_starting_at(input, start)
        || is_standalone_five_digit_starting_at(input, start)
}

fn is_iso_date_slice(bytes: &[u8]) -> bool {
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    if !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let year = u16::from(bytes[0] - b'0') * 1000
        + u16::from(bytes[1] - b'0') * 100
        + u16::from(bytes[2] - b'0') * 10
        + u16::from(bytes[3] - b'0');
    let month = (bytes[5] - b'0') * 10 + (bytes[6] - b'0');
    let day = (bytes[8] - b'0') * 10 + (bytes[9] - b'0');
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    (1..=max_day).contains(&day)
}

fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn has_valid_numeric_outer_left_boundary(
    input: &str,
    start: usize,
    reject_space_digit: bool,
) -> bool {
    if !has_valid_left_boundary(input, start) {
        return false;
    }
    let Some(before) = input.get(..start) else {
        return false;
    };
    let mut chars = before.chars().rev();
    let Some(prev) = chars.next() else {
        return true;
    };
    if prev == '+' {
        return false;
    }
    if matches!(prev, '-' | '.' | ',' | '/') || (reject_space_digit && is_grouping_space(prev)) {
        return !chars.next().is_some_and(|ch| ch.is_ascii_digit());
    }
    true
}

fn has_valid_numeric_outer_right_boundary(
    input: &str,
    end: usize,
    reject_space_digit: bool,
) -> bool {
    if !has_valid_right_boundary(input, end) {
        return false;
    }
    let Some(after) = input.get(end..) else {
        return false;
    };
    let mut chars = after.chars();
    let Some(next) = chars.next() else {
        return true;
    };
    if matches!(next, '-' | '.' | ',' | '/') || (reject_space_digit && is_grouping_space(next)) {
        return !chars.next().is_some_and(|ch| ch.is_ascii_digit());
    }
    true
}

fn is_iso_date_ending_at(input: &str, end: usize) -> bool {
    let Some(start) = end.checked_sub(10) else {
        return false;
    };
    let Some(slice) = input.as_bytes().get(start..end) else {
        return false;
    };
    is_iso_date_slice(slice) && has_valid_numeric_outer_left_boundary(input, start, false)
}

fn is_iso_date_starting_at(input: &str, start: usize) -> bool {
    let Some(end) = start.checked_add(10) else {
        return false;
    };
    let Some(slice) = input.as_bytes().get(start..end) else {
        return false;
    };
    is_iso_date_slice(slice) && has_valid_numeric_outer_right_boundary(input, end, false)
}

fn is_standalone_five_digit_ending_at(input: &str, end: usize) -> bool {
    let Some(start) = end.checked_sub(5) else {
        return false;
    };
    has_digits(input.as_bytes(), start, 5)
        && has_valid_numeric_outer_left_boundary(input, start, true)
}

fn is_standalone_five_digit_starting_at(input: &str, start: usize) -> bool {
    let Some(end) = start.checked_add(5) else {
        return false;
    };
    has_digits(input.as_bytes(), start, 5)
        && has_valid_numeric_outer_right_boundary(input, end, true)
}

fn is_valid_compact_hyphen_chain(
    input: &str,
    raw: RawPhone,
    last_valid_phone_end: Option<usize>,
    cache: &mut Option<CompactHyphenChain>,
) -> bool {
    if let Some(cached) = *cache
        && cached.start <= raw.start
        && raw.end <= cached.end
    {
        return cached.valid;
    }

    let bytes = input.as_bytes();
    let mut chain_start = raw.start;
    while has_digit_hyphen_before(bytes, chain_start) {
        let mut cursor = chain_start - 1;
        while cursor > 0 && bytes.get(cursor - 1).is_some_and(u8::is_ascii_digit) {
            cursor -= 1;
        }
        chain_start = cursor;
    }

    let mut all_segments_valid = true;
    let mut cursor = chain_start;
    let mut segments = 0usize;
    loop {
        let seg_start = cursor;
        while bytes.get(cursor).is_some_and(u8::is_ascii_digit) {
            cursor += 1;
        }
        let seg_len = cursor - seg_start;
        segments += 1;
        if seg_len != NSN_DIGITS
            || !bytes
                .get(seg_start)
                .is_some_and(|byte| matches!(*byte, b'6'..=b'9'))
        {
            all_segments_valid = false;
        }
        if has_hyphen_digit_after(bytes, cursor) {
            cursor += 1;
        } else {
            break;
        }
    }
    let chain_end = cursor;

    let valid = segments >= 2
        && all_segments_valid
        && has_valid_compact_chain_outer_left(input, chain_start, last_valid_phone_end)
        && has_valid_compact_chain_outer_right(input, chain_end);

    *cache = Some(CompactHyphenChain {
        start: chain_start,
        end: chain_end,
        valid,
    });
    valid
}

fn has_valid_compact_chain_outer_left(
    input: &str,
    chain_start: usize,
    last_valid_phone_end: Option<usize>,
) -> bool {
    let bytes = input.as_bytes();
    if !has_valid_left_boundary(input, chain_start)
        || has_attached_ext_prefix(input, chain_start)
        || has_digit_comma_before(bytes, chain_start)
        || has_preceding_dot_without_alpha(input, chain_start)
    {
        return false;
    }
    let min = prefix_lookback_start(input, chain_start);
    if has_plus_prefix_within(input, min, chain_start) {
        return false;
    }
    let preceded_by_complete_phone =
        digit_before_number_separator(input, chain_start).is_some_and(|(sep, neighbor_end)| {
            sep == PhoneSep::Space && last_valid_phone_end == Some(neighbor_end)
        });
    if preceded_by_complete_phone {
        return true;
    }
    !has_international_prefix_within(input, min, chain_start)
        && !has_disqualifying_prefix_within(input, min, chain_start)
        && !has_round_wrapper_prefix_within(input, min, chain_start, false)
}

fn has_valid_compact_chain_outer_right(input: &str, chain_end: usize) -> bool {
    let bytes = input.as_bytes();
    has_valid_right_boundary(input, chain_end)
        && !has_comma_digit_after(bytes, chain_end)
        && !has_dot_digit_after(bytes, chain_end)
}

fn is_valid_spanish_phone_starting_at(input: &str, start: usize) -> bool {
    let Some(raw) = parse_raw_phone_at(input, start) else {
        return false;
    };
    if !raw.has_valid_leading() {
        return false;
    }
    let bytes = input.as_bytes();
    if !has_valid_right_boundary(input, raw.end) || has_comma_digit_after(bytes, raw.end) {
        return false;
    }
    if let Some((sep, _)) = number_separator_before_digit(input, raw.end)
        && matches!(sep, PhoneSep::Hyphen | PhoneSep::Dot)
    {
        return false;
    }
    true
}

const MAX_PREFIX_LOOKBACK: usize = 64;
const MAX_PREFIX_CHAIN_TOKENS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParenthesizedPrefix {
    Prefix,
    Trunk,
    Other,
}

fn prefix_lookback_start(input: &str, start: usize) -> usize {
    let mut min = start.saturating_sub(MAX_PREFIX_LOOKBACK);
    while min < start && !input.is_char_boundary(min) {
        min += 1;
    }
    if let Some((offset, separator)) = input.get(min..start).and_then(|window| {
        window
            .char_indices()
            .rev()
            .find(|(_, ch)| is_vertical_separator(*ch))
    }) {
        min += offset + separator.len_utf8();
    }
    min
}

fn parse_parenthesized_prefix_group(input: &str, min: usize, end: usize) -> Option<(usize, usize)> {
    let (close, ch) = prev_prefix_char(input, min, end)?;
    if ch != ')' {
        return None;
    }
    let mut cursor = close;
    while let Some((index, ch)) = prev_prefix_char(input, min, cursor) {
        match ch {
            '(' => return Some((index, close)),
            ')' => return None,
            ch if ch.is_ascii_digit() || ch == '+' || is_prefix_gap_char(ch) => {
                cursor = index;
            }
            _ => return None,
        }
    }
    None
}

fn classify_parenthesized_prefix(input: &str, open: usize, close: usize) -> ParenthesizedPrefix {
    let Some(interior) = input.get(open + 1..close) else {
        return ParenthesizedPrefix::Other;
    };
    let mut chars = interior.chars().skip_while(|&ch| is_prefix_gap_char(ch));
    let Some(first) = chars.next() else {
        return ParenthesizedPrefix::Other;
    };
    if first == '+' {
        let mut has_digit = false;
        for ch in chars {
            if is_prefix_gap_char(ch) {
                continue;
            }
            if !ch.is_ascii_digit() {
                return ParenthesizedPrefix::Other;
            }
            has_digit = true;
        }
        return if has_digit {
            ParenthesizedPrefix::Prefix
        } else {
            ParenthesizedPrefix::Other
        };
    }

    let mut digit_count = 0usize;
    let mut first_digit = None;
    let mut second_digit = None;
    let mut all_zeros = true;
    for ch in std::iter::once(first).chain(chars) {
        if is_prefix_gap_char(ch) {
            continue;
        }
        if !ch.is_ascii_digit() {
            return ParenthesizedPrefix::Other;
        }
        let byte = ch as u8;
        match digit_count {
            0 => first_digit = Some(byte),
            1 => second_digit = Some(byte),
            _ => {}
        }
        digit_count += 1;
        if byte != b'0' {
            all_zeros = false;
        }
    }
    if digit_count == 0 {
        return ParenthesizedPrefix::Other;
    }
    if all_zeros {
        return ParenthesizedPrefix::Trunk;
    }
    if digit_count >= 3 && first_digit == Some(b'0') && second_digit == Some(b'0') {
        return ParenthesizedPrefix::Prefix;
    }
    ParenthesizedPrefix::Other
}

fn has_international_prefix_within(input: &str, min: usize, start: usize) -> bool {
    let bytes = input.as_bytes();
    let cursor = skip_prefix_gaps_back_chars(input, min, start);
    if let Some((open, close)) = parse_parenthesized_prefix_group(input, min, cursor) {
        return match classify_parenthesized_prefix(input, open, close) {
            ParenthesizedPrefix::Prefix => true,
            ParenthesizedPrefix::Trunk => {
                let before = skip_prefix_gaps_back_chars(input, min, open);
                has_country_prefix_ending_at(input, min, before)
            }
            ParenthesizedPrefix::Other => false,
        };
    }
    let mut zero_start = cursor;
    while zero_start > min && bytes.get(zero_start - 1) == Some(&b'0') {
        zero_start -= 1;
    }
    if (1..=2).contains(&(cursor - zero_start)) {
        let before = skip_prefix_gaps_back_chars(input, min, zero_start);
        if before < zero_start {
            return has_country_prefix_ending_at(input, min, before);
        }
    }
    has_country_prefix_ending_at(input, min, cursor)
}

fn has_country_prefix_ending_at(input: &str, min: usize, end: usize) -> bool {
    country_code_ending_at(input, min, end).is_some()
}

/// The country-code digits of a recognized international prefix ending at `end`.
///
/// `len` is the full digit count; `digits` holds the first three. This keeps the
/// existing acceptance of longer prefix groups while allowing the Spanish
/// country code (`34`) to be distinguished from a foreign one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CountryCode {
    digits: [u8; 3],
    len: usize,
}

impl CountryCode {
    fn from_digits(digits: &[u8]) -> Option<Self> {
        if digits.is_empty() || digits.len() > 3 {
            return None;
        }
        if !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let mut code = [0u8; 3];
        let copy = digits.len().min(code.len());
        code[..copy].copy_from_slice(&digits[..copy]);
        Some(Self {
            digits: code,
            len: digits.len(),
        })
    }

    fn is_spanish(self) -> bool {
        self.len == 2 && self.digits[0] == b'3' && self.digits[1] == b'4'
    }
}

fn country_code_in_group(interior: &str) -> Option<CountryCode> {
    let mut collected = [0u8; 8];
    let mut count = 0usize;
    let mut saw_plus = false;
    for ch in interior.chars() {
        if is_prefix_gap_char(ch) {
            continue;
        }
        if ch == '+' {
            saw_plus = true;
            continue;
        }
        if !ch.is_ascii_digit() {
            return None;
        }
        if count < collected.len() {
            collected[count] = ch as u8;
        }
        count += 1;
    }
    let start = if saw_plus {
        0
    } else {
        if count < 2 || collected[0] != b'0' || collected[1] != b'0' {
            return None;
        }
        2
    };
    let len = count - start;
    if len == 0 {
        return None;
    }
    let mut digits = [0u8; 3];
    let copy = len.min(digits.len());
    digits[..copy].copy_from_slice(&collected[start..start + copy]);
    Some(CountryCode { digits, len })
}

fn country_code_ending_at(input: &str, min: usize, end: usize) -> Option<CountryCode> {
    let bytes = input.as_bytes();
    if end <= min {
        return None;
    }
    if let Some((open, close)) = parse_parenthesized_prefix_group(input, min, end) {
        return match classify_parenthesized_prefix(input, open, close) {
            ParenthesizedPrefix::Prefix => country_code_in_group(input.get(open + 1..close)?),
            ParenthesizedPrefix::Trunk | ParenthesizedPrefix::Other => None,
        };
    }

    let mut cursor = end;
    let mut plus_digits = 0usize;
    while plus_digits < 3
        && cursor > min
        && bytes
            .get(cursor - 1)
            .is_some_and(|byte| byte.is_ascii_digit())
    {
        cursor -= 1;
        plus_digits += 1;
    }
    if (1..=3).contains(&plus_digits) && cursor > min && bytes.get(cursor - 1) == Some(&b'+') {
        return CountryCode::from_digits(bytes.get(cursor..end)?);
    }

    let mut cursor = end;
    let mut zero_digits = 0usize;
    while zero_digits < 6
        && cursor > min
        && bytes
            .get(cursor - 1)
            .is_some_and(|byte| byte.is_ascii_digit())
    {
        cursor -= 1;
        zero_digits += 1;
    }
    if (3..=5).contains(&zero_digits)
        && bytes
            .get(cursor..end)
            .is_some_and(|digits| digits.starts_with(b"00"))
        && can_start_prefix(input, cursor)
    {
        return CountryCode::from_digits(bytes.get(cursor + 2..end)?);
    }

    let mut cursor = end;
    let mut spaced_digits = 0usize;
    while spaced_digits < 3
        && cursor > min
        && bytes
            .get(cursor - 1)
            .is_some_and(|byte| byte.is_ascii_digit())
    {
        cursor -= 1;
        spaced_digits += 1;
    }
    if (1..=3).contains(&spaced_digits) {
        let join_end = cursor;
        let join_start = skip_prefix_gaps_back_chars(input, min, join_end);
        if join_start < join_end
            && let Some(zero_start) = join_start.checked_sub(2)
            && zero_start >= min
            && bytes.get(zero_start..join_start) == Some(b"00".as_slice())
            && can_start_prefix(input, zero_start)
        {
            return CountryCode::from_digits(bytes.get(join_end..end)?);
        }
    }
    None
}

/// Returns whether digits at `start` can be an international prefix. The number
/// in `nº001` counts something else, so it never disqualifies the phone after it.
fn can_start_prefix(input: &str, start: usize) -> bool {
    has_valid_left_boundary(input, start) && !follows_ordinal_indicator(input, start)
}

fn is_prefix_gap_char(ch: char) -> bool {
    (ch.is_whitespace() && !is_vertical_separator(ch))
        || matches!(ch, '/' | '-' | '.' | '\u{200B}' | '\u{2010}'..='\u{2014}')
}

fn is_vertical_separator(ch: char) -> bool {
    matches!(
        ch,
        '\n' | '\r' | '\u{000B}' | '\u{000C}' | '\u{0085}' | '\u{2028}' | '\u{2029}'
    )
}

fn prev_prefix_char(input: &str, min: usize, cursor: usize) -> Option<(usize, char)> {
    if cursor <= min {
        return None;
    }
    let prefix = input.get(min..cursor)?;
    let (offset, ch) = prefix.char_indices().next_back()?;
    Some((min + offset, ch))
}

fn skip_prefix_gaps_back_chars(input: &str, min: usize, mut cursor: usize) -> usize {
    while let Some((index, ch)) = prev_prefix_char(input, min, cursor) {
        if !is_prefix_gap_char(ch) {
            break;
        }
        cursor = index;
    }
    cursor
}

fn has_plus_prefix_within(input: &str, min: usize, start: usize) -> bool {
    let cursor = skip_prefix_gaps_back_chars(input, min, start);
    prev_prefix_char(input, min, cursor).is_some_and(|(_, ch)| ch == '+')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrefixGroupKind {
    Prefix,
    Trunk,
    Other,
}

fn find_matching_prefix_open(
    input: &str,
    min: usize,
    close_index: usize,
    open: char,
    close: char,
) -> Option<usize> {
    let mut cursor = close_index.checked_add(close.len_utf8())?;
    let mut depth = 0usize;
    while let Some((index, ch)) = prev_prefix_char(input, min, cursor) {
        if ch == close {
            depth = depth.checked_add(1)?;
        } else if ch == open {
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                return Some(index);
            }
        }
        cursor = index;
    }
    None
}

fn classify_prefix_group_interior(interior: &str) -> PrefixGroupKind {
    let mut saw_plus = false;
    let mut digit_count = 0usize;
    let mut first_digit = None;
    let mut second_digit = None;
    let mut all_zeros = true;
    for ch in interior.chars() {
        if is_prefix_gap_char(ch) || matches!(ch, '(' | ')' | '[' | ']' | '{' | '}') {
            continue;
        }
        if ch == '+' {
            saw_plus = true;
            continue;
        }
        if !ch.is_ascii_digit() {
            return PrefixGroupKind::Other;
        }
        let byte = ch as u8;
        if digit_count == 0 {
            first_digit = Some(byte);
        } else if digit_count == 1 {
            second_digit = Some(byte);
        }
        digit_count += 1;
        if byte != b'0' {
            all_zeros = false;
        }
    }
    if digit_count == 0 {
        return PrefixGroupKind::Other;
    }
    if saw_plus {
        return PrefixGroupKind::Prefix;
    }
    if all_zeros {
        return PrefixGroupKind::Trunk;
    }
    if digit_count >= 3 && first_digit == Some(b'0') && second_digit == Some(b'0') {
        return PrefixGroupKind::Prefix;
    }
    PrefixGroupKind::Other
}

fn has_disqualifying_prefix_within(input: &str, min: usize, start: usize) -> bool {
    let mut cursor = start;
    let mut chain_tokens = 0usize;
    loop {
        cursor = skip_prefix_gaps_back_chars(input, min, cursor);
        let Some((index, ch)) = prev_prefix_char(input, min, cursor) else {
            return false;
        };
        match ch {
            '+' => return true,
            ')' => {
                if chain_tokens >= MAX_PREFIX_CHAIN_TOKENS {
                    return false;
                }
                if let Some(open) = find_matching_prefix_open(input, min, index, '(', ')') {
                    let Some(interior) = input.get((open + 1)..index) else {
                        return false;
                    };
                    match classify_prefix_group_interior(interior) {
                        PrefixGroupKind::Prefix | PrefixGroupKind::Trunk => return true,
                        PrefixGroupKind::Other => {
                            chain_tokens += 1;
                            cursor = open;
                        }
                    }
                } else {
                    cursor = index;
                }
            }
            ']' => {
                if chain_tokens >= MAX_PREFIX_CHAIN_TOKENS {
                    return false;
                }
                if let Some(open) = find_matching_prefix_open(input, min, index, '[', ']') {
                    let Some(interior) = input.get((open + 1)..index) else {
                        return false;
                    };
                    match classify_prefix_group_interior(interior) {
                        PrefixGroupKind::Prefix | PrefixGroupKind::Trunk => return true,
                        PrefixGroupKind::Other => {
                            chain_tokens += 1;
                            cursor = open;
                        }
                    }
                } else {
                    cursor = index;
                }
            }
            '}' => {
                if chain_tokens >= MAX_PREFIX_CHAIN_TOKENS {
                    return false;
                }
                if let Some(open) = find_matching_prefix_open(input, min, index, '{', '}') {
                    let Some(interior) = input.get((open + 1)..index) else {
                        return false;
                    };
                    match classify_prefix_group_interior(interior) {
                        PrefixGroupKind::Prefix | PrefixGroupKind::Trunk => return true,
                        PrefixGroupKind::Other => {
                            chain_tokens += 1;
                            cursor = open;
                        }
                    }
                } else {
                    cursor = index;
                }
            }
            '0'..='9' => {
                let mut token_start = index;
                while let Some((previous_index, previous_ch)) =
                    prev_prefix_char(input, min, token_start)
                    && previous_ch.is_ascii_digit()
                {
                    token_start = previous_index;
                }
                let Some(token) = input.get(token_start..cursor) else {
                    return false;
                };
                if token.len() > 5 {
                    return false;
                }
                if !can_start_prefix(input, token_start) {
                    return false;
                }
                if token.starts_with("00") {
                    return true;
                }
                if chain_tokens >= MAX_PREFIX_CHAIN_TOKENS {
                    return false;
                }
                chain_tokens += 1;
                cursor = token_start;
            }
            _ => return false,
        }
    }
}

/// Suppresses the local fallback for a phone inside round parentheses when the
/// wrapper follows a recognized international prefix (any prefix when
/// `reject_spanish_prefix` is set, or a foreign prefix otherwise).
///
/// `min` is the one fixed window start computed from the candidate start.
/// Opening wrappers are skipped backwards strictly inside that window, and the
/// shared prefix checks reuse `min`; no lookback is restarted at a wrapper.
/// Square and curly NSN wrappers are deliberately left alone.
fn has_round_wrapper_prefix_within(
    input: &str,
    min: usize,
    start: usize,
    reject_spanish_prefix: bool,
) -> bool {
    let mut cursor = start;
    let mut wrappers = 0usize;
    loop {
        cursor = skip_prefix_gaps_back_chars(input, min, cursor);
        let Some((index, ch)) = prev_prefix_char(input, min, cursor) else {
            return false;
        };
        if ch != '(' {
            break;
        }
        wrappers += 1;
        cursor = index;
    }
    if wrappers == 0 {
        return false;
    }
    if reject_spanish_prefix {
        let end = skip_prefix_gaps_back_chars(input, min, cursor);
        has_international_prefix_within(input, min, end)
            || has_disqualifying_prefix_within(input, min, end)
    } else {
        has_foreign_prefix_ending_at(input, min, cursor)
    }
}

/// A Spanish country prefix directly before a wrapper keeps the inner NSN as a
/// local finding; any other recognized prefix or trunk delimiter disqualifies it.
fn has_foreign_prefix_ending_at(input: &str, min: usize, end: usize) -> bool {
    let end = skip_prefix_gaps_back_chars(input, min, end);
    if country_code_ending_at(input, min, end).is_some_and(CountryCode::is_spanish) {
        return false;
    }
    has_international_prefix_within(input, min, end)
        || has_disqualifying_prefix_within(input, min, end)
}

#[cfg(test)]
mod tests {
    use super::{SpainPhoneDetector, find_spain_phone_candidates, normalize_spain_phone};
    use crate::detector::{Detector, IncompleteReason};
    use crate::finding::Severity;
    use crate::scanner::{ScanBudget, ScanStatus, Scanner};

    fn assert_spans(input: &str, expected: &[(usize, usize, &str)]) {
        let actual: Vec<(usize, usize, Option<&str>)> = find_spain_phone_candidates(input)
            .map(|span| (span.start(), span.end(), span.slice(input)))
            .collect();
        let expected: Vec<(usize, usize, Option<&str>)> = expected
            .iter()
            .map(|&(start, end, text)| (start, end, Some(text)))
            .collect();
        assert_eq!(actual, expected, "input={input:?}");
    }

    fn assert_no_spans(input: &str) {
        let actual: Vec<(usize, usize)> = find_spain_phone_candidates(input)
            .map(|span| (span.start(), span.end()))
            .collect();
        assert!(
            actual.is_empty(),
            "input={input:?} unexpected spans={actual:?}"
        );
    }

    type ExpectedSpan<'a> = (usize, usize, &'a str);

    #[test]
    fn find_spain_phone_candidates_matches_supported_formats_and_utf8_offsets() {
        let cases: &[(&str, &[ExpectedSpan<'_>])] = &[
            ("", &[]),
            ("612345678", &[(0, 9, "612345678")]),
            ("712 345 678", &[(0, 11, "712 345 678")]),
            ("812-345-678", &[(0, 11, "812-345-678")]),
            ("91 234 56 78", &[(0, 12, "91 234 56 78")]),
            ("91-234-56-78", &[(0, 12, "91-234-56-78")]),
            ("612 34 56 78", &[(0, 12, "612 34 56 78")]),
            ("612-34-56-78", &[(0, 12, "612-34-56-78")]),
            ("91 234 5678", &[(0, 11, "91 234 5678")]),
            ("91-234-5678", &[(0, 11, "91-234-5678")]),
            ("912 345678", &[(0, 10, "912 345678")]),
            ("912-345678", &[(0, 10, "912-345678")]),
            ("612.345.678", &[(0, 11, "612.345.678")]),
            ("612.34.56.78", &[(0, 12, "612.34.56.78")]),
            ("+34 612 345 678", &[(0, 15, "+34 612 345 678")]),
            ("+34612345678", &[(0, 12, "+34612345678")]),
            ("+34-612-345-678", &[(0, 15, "+34-612-345-678")]),
            ("+34 91 234 56 78", &[(0, 16, "+34 91 234 56 78")]),
            ("+34 612345678", &[(0, 13, "+34 612345678")]),
            ("+34.612.345.678", &[(0, 15, "+34.612.345.678")]),
            ("+34-612345678", &[(0, 13, "+34-612345678")]),
            ("(+34) 612 345 678", &[(0, 17, "(+34) 612 345 678")]),
            ("(+34)612345678", &[(0, 14, "(+34)612345678")]),
            ("(+34) 91 234 56 78", &[(0, 18, "(+34) 91 234 56 78")]),
            ("(+34)-612-345-678", &[(0, 17, "(+34)-612-345-678")]),
            ("(+34 612 345 678)", &[(1, 16, "+34 612 345 678")]),
            ("0034612345678", &[(0, 13, "0034612345678")]),
            ("0034 612 345 678", &[(0, 16, "0034 612 345 678")]),
            ("0034-612-345-678", &[(0, 16, "0034-612-345-678")]),
            ("0034.612.345.678", &[(0, 16, "0034.612.345.678")]),
            ("00 34 612 345 678", &[(0, 17, "00 34 612 345 678")]),
            ("00-34-612-345-678", &[(0, 17, "00-34-612-345-678")]),
            ("00 34-612-345-678", &[(0, 17, "00 34-612-345-678")]),
            ("00-34 612 345 678", &[(0, 17, "00-34 612 345 678")]),
            ("Café Tel: +34 612 345 678.", &[(11, 26, "+34 612 345 678")]),
            ("😀612345678😀", &[(4, 13, "612345678")]),
            ("ID=612345678.", &[(3, 12, "612345678")]),
            ("(612 345 678).", &[(1, 12, "612 345 678")]),
            ("612.345.678.", &[(0, 11, "612.345.678")]),
            ("REF-612345678", &[(4, 13, "612345678")]),
            ("TEL=612345678", &[(4, 13, "612345678")]),
            (
                "612345678 912345678",
                &[(0, 9, "612345678"), (10, 19, "912345678")],
            ),
            (
                "TEL=612345678 REF-612345678",
                &[(4, 13, "612345678"), (18, 27, "612345678")],
            ),
            (
                "Café 612 345 678 € 91 234 56 78",
                &[(6, 17, "612 345 678"), (22, 34, "91 234 56 78")],
            ),
        ];

        for &(input, expected) in cases {
            assert_spans(input, expected);
        }
    }

    #[test]
    fn find_spain_phone_candidates_rejects_near_misses_prefix_bleed_and_longer_numbers() {
        for input in [
            "0612345678",
            "61234567",
            "6123456789",
            "512345678",
            "212345678",
            "512 345 678",
            "+33 612 345 678",
            "+44 712 345 678",
            "+1 612 345 678",
            "0033 612 345 678",
            "0044-712-345-678",
            "00 33 612 345 678",
            "00-33-612-345-678",
            "(+44) 712 345 678",
            "(+44)712345678",
            "91.234.56.78",
            "612.3456.78",
            "612.345678",
            "91.234.5678",
            "612 345-678",
            "612-345 678",
            "612..345.678",
            "612  345 678",
            "612--345--678",
            "6 1 2 3 4 5 6 7 8",
            "123 612 345 678",
            "123-612 345 678",
            "2026-612 345 678",
            "612 345 678 901",
            "612 345 678-12",
            "612 345 678.50",
            "612-345-678-0",
            "+34 612 345 678 9",
            "123-612345678",
            "612345678-12",
            "612345678.50",
            "0.612345678",
            "2026-612345678",
            "612.345.678.901",
            "123.612.345.678",
            "A612345678",
            "612345678Z",
            "café612345678",
            "612345678é",
            "١612345678",
            "612345678١",
            "+346123456789",
            "++34 612 345 678",
            "1+34 612 345 678",
            "x+34 612345678",
            "(+34).612345678",
            "+34.612345678",
            "0034-612 345 678",
            "0034 612.345.678",
        ] {
            assert_no_spans(input);
        }
    }

    #[test]
    fn find_spain_phone_candidates_rejects_prefix_variants_and_decimal_forms() {
        for input in [
            "+33 (0) 612 345 678",
            "+44 (0) 712 345 678",
            "+33 (0) 612345678",
            "(0033) 612 345 678",
            "(0033)612345678",
            "(00 33) 612 345 678",
            "(00-33) 612 345 678",
            "(00/33) 612 345 678",
            "(+44)  612 345 678",
            "+33  612 345 678",
            "+33\t612 345 678",
            "+33/612 345 678",
            "+33 \t/ 612 345 678",
            "0033  612 345 678",
            "0033\t612 345 678",
            "0033/612 345 678",
            "00 33  612 345 678",
            "00\t33/612 345 678",
            "+34  612 345 678",
            "+34\t612 345 678",
            "+34/612 345 678",
            "+34 (0) 612 345 678",
            "+33 0 612345678",
            "+44 00 612345678",
            "+34 0 612345678",
            "(0034) 612 345 678",
            "(0034)612345678",
            "(00 34) 612 345 678",
            "612.345.678,00",
            "€612.345.678,50",
            "612.345.678,0",
            "612.34.56.78,00",
            ".612345678",
            ".612 345 678",
            "€.612345678",
        ] {
            assert_no_spans(input);
            assert_eq!(normalize_spain_phone(input), None, "input={input:?}");
        }
    }

    #[test]
    fn find_spain_phone_candidates_rejects_foreign_e164_and_malformed_spanish_prefix_leaks() {
        for input in [
            "+612345678",
            "+61 234 5678",
            "+712345678",
            "+812345678",
            "+912345678",
            "+91-234-5678",
            "+0034612345678",
            "+0034 612 345 678",
            "+ 0034 612345678",
            "+34) 612345678",
            "+34)612345678",
            "0034) 612345678",
            "0034)612345678",
            "((+34)) 612345678",
            "((+34))612345678",
            "((0034)) 612345678",
            "00 (34) 612345678",
            "00 (34) 612 345 678",
            "+ 612345678",
            "00 (33) 612345678",
            "00 (33) 612 345 678",
            "00 (33)612345678",
            "00(33) 612345678",
            "+33\u{00A0}612345678",
            "+33\u{00A0}612 345 678",
            "+33\u{00A0}(0)\u{00A0}612345678",
            "0033\u{00A0}612345678",
            "00\u{00A0}33 612345678",
            "+33 [0] 612345678",
            "+44 [0] 712345678",
            "0033 [0] 612345678",
            "+34 [0] 612345678",
            "[0] 612345678",
            "[0]612345678",
        ] {
            assert_no_spans(input);
            assert_eq!(normalize_spain_phone(input), None, "input={input:?}");
        }
    }

    #[test]
    fn find_spain_phone_candidates_preserves_actual_spanish_prefixed_forms() {
        for input in [
            "0034612345678",
            "0034 612 345 678",
            "0034-612-345-678",
            "0034.612.345.678",
            "+34612345678",
            "+34 612 345 678",
            "+34-612-345-678",
            "+34.612.345.678",
            "(+34)612345678",
            "(+34) 612 345 678",
            "(+34)-612-345-678",
            "00 34 612 345 678",
            "00-34-612-345-678",
            "00 34-612-345-678",
            "00-34 612 345 678",
            "+34\u{00A0}612345678",
            "+34\u{00A0}612 345 678",
            "0034\u{00A0}612345678",
        ] {
            let spans: Vec<(usize, usize, Option<&str>)> = find_spain_phone_candidates(input)
                .map(|span| (span.start(), span.end(), span.slice(input)))
                .collect();
            assert_eq!(
                spans,
                vec![(0, input.len(), Some(input))],
                "input={input:?}"
            );
        }

        for input in [
            "Tel 0034 612 345 678",
            "Tel +34 612 345 678",
            "Tel (+34) 612 345 678",
            "Tel 00 34 612 345 678",
        ] {
            assert_eq!(
                find_spain_phone_candidates(input).count(),
                1,
                "input={input:?}"
            );
        }

        let adjacent_cases: &[(&str, (usize, usize, &str))] = &[
            ("+34 612 345 678 912345678", (16, 25, "912345678")),
            ("612 345 678 912345678", (12, 21, "912345678")),
            ("(+34) 612 345 678 912345678", (18, 27, "912345678")),
        ];
        for &(input, expected) in adjacent_cases {
            let spans: Vec<(usize, usize, Option<&str>)> = find_spain_phone_candidates(input)
                .map(|span| (span.start(), span.end(), span.slice(input)))
                .collect();
            assert!(
                spans.contains(&(expected.0, expected.1, Some(expected.2))),
                "input={input:?} spans={spans:?}"
            );
        }
    }

    #[test]
    fn normalize_spain_phone_returns_canonical_e164_for_standalone_forms() {
        let cases = [
            ("612345678", "+34612345678"),
            ("712 345 678", "+34712345678"),
            ("812-345-678", "+34812345678"),
            ("91 234 56 78", "+34912345678"),
            ("612.345.678", "+34612345678"),
            ("+34 612 345 678", "+34612345678"),
            ("+34612345678", "+34612345678"),
            ("(+34) 91 234 56 78", "+34912345678"),
            ("(+34)612345678", "+34612345678"),
            ("0034 612 345 678", "+34612345678"),
            ("00 34 612 345 678", "+34612345678"),
            ("00-34 612 345 678", "+34612345678"),
            ("912 345678", "+34912345678"),
            ("91 234 5678", "+34912345678"),
            ("+34.612.345.678", "+34612345678"),
        ];

        for (input, expected) in cases {
            assert_eq!(
                normalize_spain_phone(input).as_deref(),
                Some(expected),
                "input={input:?}"
            );
            assert_eq!(expected.len(), 12);
        }

        for invalid in [
            "",
            " 612345678",
            "612345678 ",
            "612345678.",
            "612345678 912345678",
            "512345678",
            "61234567",
            "+33 612 345 678",
            "0033 612 345 678",
            "91.234.56.78",
            "0612345678",
            "612 345-678",
            "+34 612 345 678 9",
            "123 612 345 678",
            "612345678Z",
            "café612345678",
            "612345678é",
            "++34 612 345 678",
            "612345678-12",
            "123-612345678",
        ] {
            assert_eq!(normalize_spain_phone(invalid), None, "input={invalid:?}");
        }
    }

    #[test]
    fn spain_phone_detector_emits_medium_findings_without_inner_duplicates()
    -> Result<(), Box<dyn std::error::Error>> {
        let detector = SpainPhoneDetector;
        assert_eq!(detector.id(), SpainPhoneDetector::ID);
        assert_eq!(detector.id().as_str(), "es_phone");
        assert_eq!(detector.severity(), Severity::Medium);

        let scanner = Scanner::builder().register(SpainPhoneDetector).build()?;

        let international = scanner.scan("+34 612 345 678")?;
        assert!(international.is_complete());
        assert_eq!(international.candidates_evaluated(), 1);
        assert_eq!(international.findings().len(), 1);
        assert_eq!(
            international.findings()[0].detector_id(),
            SpainPhoneDetector::ID
        );
        assert_eq!(international.findings()[0].severity(), Severity::Medium);
        assert_eq!(international.findings()[0].span().as_range(), 0..15);

        let prefixed = scanner.scan("(+34) 612 345 678; 0034 712 345 678; 00 34 812 345 678")?;
        assert!(prefixed.is_complete());
        assert_eq!(prefixed.candidates_evaluated(), 3);
        let ranges: Vec<(usize, usize)> = prefixed
            .findings()
            .iter()
            .map(|finding| (finding.span().start(), finding.span().end()))
            .collect();
        assert_eq!(ranges, vec![(0, 17), (19, 35), (37, 54)]);

        let mixed = scanner.scan("Café Tel: +34 612 345 678. Móvil 612 345 678; 91.234.56.78")?;
        assert!(mixed.is_complete());
        assert_eq!(mixed.candidates_evaluated(), 2);
        let mixed_ranges: Vec<(usize, usize)> = mixed
            .findings()
            .iter()
            .map(|finding| (finding.span().start(), finding.span().end()))
            .collect();
        assert_eq!(mixed_ranges, vec![(11, 26), (35, 46)]);

        let near_misses =
            scanner.scan("512345678 0612345678 61234567 2026 91.234.56.78 +33 612 345 678")?;
        assert!(near_misses.is_complete());
        assert_eq!(near_misses.candidates_evaluated(), 1);
        assert!(near_misses.findings().is_empty());
        Ok(())
    }

    #[test]
    fn spain_phone_detector_enforces_candidate_and_result_budgets()
    -> Result<(), Box<dyn std::error::Error>> {
        let candidate_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(3, 10))
            .register(SpainPhoneDetector)
            .build()?;

        let two = candidate_scanner.scan("612345678 712345678")?;
        assert_eq!(two.status(), ScanStatus::Complete);
        assert_eq!(two.candidates_evaluated(), 2);
        assert_eq!(two.findings().len(), 2);

        let three = candidate_scanner.scan("612345678 712345678 812345678")?;
        assert_eq!(three.status(), ScanStatus::Complete);
        assert_eq!(three.candidates_evaluated(), 3);
        assert_eq!(three.findings().len(), 3);

        let four = candidate_scanner.scan("612345678 712345678 812345678 912345678")?;
        assert_eq!(
            four.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(four.candidates_evaluated(), 3);
        assert_eq!(four.findings().len(), 3);

        // Invalid-leading-digit nine-digit near-misses consume candidate budget before validation.
        let invalid_candidates =
            candidate_scanner.scan("512345678 512345678 512345678 612345678")?;
        assert_eq!(
            invalid_candidates.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(invalid_candidates.candidates_evaluated(), 3);
        assert!(invalid_candidates.findings().is_empty());

        let result_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(20, 3))
            .register(SpainPhoneDetector)
            .build()?;

        let result_two = result_scanner.scan("612345678 712345678")?;
        assert_eq!(result_two.status(), ScanStatus::Complete);
        assert_eq!(result_two.candidates_evaluated(), 2);
        assert_eq!(result_two.findings().len(), 2);

        let result_three = result_scanner.scan("612345678 712345678 812345678")?;
        assert_eq!(result_three.status(), ScanStatus::Complete);
        assert_eq!(result_three.candidates_evaluated(), 3);
        assert_eq!(result_three.findings().len(), 3);

        let result_four = result_scanner.scan("612345678 712345678 812345678 912345678")?;
        assert_eq!(
            result_four.status(),
            ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
        );
        assert_eq!(result_four.candidates_evaluated(), 4);
        assert_eq!(result_four.findings().len(), 3);

        let benign = candidate_scanner
            .scan("Hola mundo, texto sin teléfonos válidos. Año 2026, referencia 12345.")?;
        assert_eq!(benign.status(), ScanStatus::Complete);
        assert_eq!(benign.candidates_evaluated(), 0);
        assert!(benign.findings().is_empty());
        Ok(())
    }

    #[test]
    fn spain_phone_detector_debug_and_report_omit_raw_numbers()
    -> Result<(), Box<dyn std::error::Error>> {
        let marker = "+34 612 345 678";
        let scanner = Scanner::builder().register(SpainPhoneDetector).build()?;
        let report = scanner.scan(&format!("TEL {marker}"))?;

        assert_eq!(report.findings().len(), 1);
        let rendered = [
            format!("{SpainPhoneDetector:?}"),
            format!("{report:?}"),
            format!("{report:#?}"),
        ];
        for text in rendered {
            assert!(!text.contains(marker));
            assert!(!text.contains("612345678"));
        }
        for finding in report.findings() {
            let debug = format!("{finding:?}");
            let alt_debug = format!("{finding:#?}");
            assert!(!debug.contains(marker));
            assert!(!debug.contains("612345678"));
            assert!(!alt_debug.contains(marker));
            assert!(!alt_debug.contains("612345678"));
        }
        Ok(())
    }

    #[test]
    fn spain_phone_candidates_stay_linear_on_repetitive_non_matching_input() {
        let plus_prefixes = "+34 ".repeat(10_000);
        assert_eq!(find_spain_phone_candidates(&plus_prefixes).count(), 0);

        let foreign_prefixes = "+33 ".repeat(10_000);
        assert_eq!(find_spain_phone_candidates(&foreign_prefixes).count(), 0);

        let long_digits = "6123456780".repeat(10_000);
        assert_eq!(find_spain_phone_candidates(&long_digits).count(), 0);

        let malformed_prefixes = "+34) 612345678 ".repeat(2_000);
        assert_eq!(find_spain_phone_candidates(&malformed_prefixes).count(), 0);

        let foreign_e164 = "+612345678 ".repeat(2_000);
        assert_eq!(find_spain_phone_candidates(&foreign_e164).count(), 0);
    }

    #[test]
    fn prefixed_phone_boundaries_and_embedded_zero_tokens_are_handled() {
        for (input, expected) in [
            ("612345678 +34 91 234 56 78", 2),
            ("Year 2026 +34 612 345 678", 1),
            ("Tel 1 (+34) 612 345 678", 1),
            ("INV001 612345678", 1),
            ("REF0033 612345678", 1),
        ] {
            assert_eq!(
                find_spain_phone_candidates(input).count(),
                expected,
                "{input}"
            );
        }

        for input in [
            "0.0034612345678",
            "123-0034-612-345-678",
            "123 0034 612 345 678",
            "612 345 678-12",
            "612 345 678.50",
            "++34 612345678",
            "1+34 612345678",
            "0034-612 345 678",
            "0034.612345678",
        ] {
            assert_eq!(find_spain_phone_candidates(input).count(), 0, "{input}");
        }
    }

    #[test]
    fn prefix_lookback_does_not_cross_vertical_whitespace() {
        for line_break in [
            "\n", "\r", "\r\n", "\u{000B}", "\u{000C}", "\u{0085}", "\u{2028}", "\u{2029}",
        ] {
            for (prefix, token, phone) in [
                ("C++", "+34 612 345 678", "+34 612 345 678"),
                ("Score: 10+", "612345678", "612345678"),
                ("Code: 001", "612345678", "612345678"),
                ("Item [0]", "612345678", "612345678"),
            ] {
                let input = format!("{prefix}{line_break}{token}");
                let start = prefix.len() + line_break.len();
                let end = start + phone.len();
                let spans: Vec<(usize, usize)> = find_spain_phone_candidates(&input)
                    .map(|span| (span.start(), span.end()))
                    .collect();
                assert_eq!(spans, vec![(start, end)], "{input:?}");
            }
        }

        assert_eq!(
            find_spain_phone_candidates("+44\u{00A0}612345678").count(),
            0
        );
        assert_eq!(find_spain_phone_candidates("+44\t612345678").count(), 0);
        let trunk = "+44 (\n0) 612345678";
        assert_eq!(find_spain_phone_candidates(trunk).count(), 1);
    }

    #[test]
    fn foreign_parenthesized_nsn_does_not_fall_back_to_a_local_phone() {
        for input in [
            "+33 (612 345 678)",
            "+33 (612345678)",
            "0033 (612345678)",
            "0033 (612 345 678)",
            "+33 (0) (612345678)",
            "+33 (0) (612 345 678)",
            "(+33) (612 345 678)",
            "(0033) (612345678)",
            "(00 33) (612345678)",
            "00 33 (612 345 678)",
            "00-33-(612-345-678)",
            "+33 ((612345678))",
            "+33 (((612 345 678)))",
            "+33 (0) ((612345678))",
            "+33\u{00A0}(612345678)",
            "+33/ (612 345 678)",
            "+33 [0] (612345678)",
        ] {
            assert_no_spans(input);
            assert_eq!(normalize_spain_phone(input), None, "input={input:?}");
        }
    }

    #[test]
    fn parenthesized_nsn_positive_controls_keep_their_local_spans() {
        assert_spans("(612 345 678)", &[(1, 12, "612 345 678")]);
        assert_spans("(612345678)", &[(1, 10, "612345678")]);
        assert_spans("+34 (612 345 678)", &[(5, 16, "612 345 678")]);
        assert_spans("+34 (612345678)", &[(5, 14, "612345678")]);
        assert_spans("0034 (612345678)", &[(6, 15, "612345678")]);
        assert_spans("0034 (612 345 678)", &[(6, 17, "612 345 678")]);
        assert_spans("(+34) (612345678)", &[(7, 16, "612345678")]);
        assert_spans("00 34 (612345678)", &[(7, 16, "612345678")]);
        assert_spans("+34 612 345 678", &[(0, 15, "+34 612 345 678")]);
    }

    #[test]
    fn foreign_wrapper_check_keeps_delimiters_and_out_of_scope_wrappers() {
        for input in [
            "+34 (0) (612345678)",
            "0034 (0) (612 345 678)",
            "(0) (612345678)",
            "+33 (0) 612 345 678",
            "+34 (0) 612 345 678",
        ] {
            assert_no_spans(input);
        }

        // Square and curly NSN wrappers are out of scope; the local span is unchanged.
        assert_spans("+33 [612345678]", &[(5, 14, "612345678")]);
        assert_spans("+33 {612 345 678}", &[(5, 16, "612 345 678")]);
    }

    #[test]
    fn foreign_wrapper_lookback_uses_one_fixed_window_with_utf8_and_vertical_boundaries() {
        // "+33" + 60 spaces + "(" is exactly 64 bytes before the first national digit.
        let at_limit = format!("+33{}(612345678)", " ".repeat(60));
        assert_no_spans(&at_limit);

        // One byte past the window hides the prefix: the lookback must not restart at "(".
        let beyond_limit = format!("+33{}(612345678)", " ".repeat(61));
        let start = 3 + 61 + 1;
        assert_spans(&beyond_limit, &[(start, start + 9, "612345678")]);

        // A long wrapper chain stays bounded and keeps the local span.
        let long_wrappers = format!("+33{}612345678", "(".repeat(10_000));
        let wrapped_start = 3 + 10_000;
        assert_spans(
            &long_wrappers,
            &[(wrapped_start, wrapped_start + 9, "612345678")],
        );

        // A vertical separator ends the window; a local number on a new line is independent.
        assert_spans("+33\n(612345678)", &[(5, 14, "612345678")]);
        assert_spans("+33\u{2028}(612345678)", &[(7, 16, "612345678")]);

        // The window start is a UTF-8 char boundary inside a multibyte gap run.
        let multibyte = format!("+33{}(612345678)", "\u{00A0}".repeat(32));
        let multibyte_start = 3 + 64 + 1;
        assert_spans(
            &multibyte,
            &[(multibyte_start, multibyte_start + 9, "612345678")],
        );
    }

    #[test]
    fn spain_phone_detector_ignores_foreign_wrapped_nsn_without_leaking_markers()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(SpainPhoneDetector).build()?;
        let report = scanner.scan("Tel +33 (612 345 678); Móvil 612 345 678")?;
        assert!(report.is_complete());
        assert_eq!(report.findings().len(), 1);
        assert_eq!(report.findings()[0].severity(), Severity::Medium);
        assert_eq!(report.findings()[0].span().as_range(), 30..41);
        let debug = format!("{report:?}");
        assert!(!debug.contains("612 345 678"));
        assert!(!debug.contains("612345678"));
        Ok(())
    }

    #[test]
    fn longer_number_and_foreign_prefix_guards_cover_unicode_gaps() {
        for input in [
            "123\u{00A0}612 345 678",
            "612 345 678\u{00A0}999",
            "34\u{00A0}612 345 678",
            "0\u{00A0}612 345 678",
            "612 345 678\u{00A0}0",
            "123\u{202F}612 345 678",
            "612 345 678\u{202F}9",
            "(0) 612 345 678",
            "(0)612345678",
            "{0} 612 345 678",
            "+33 {0} 612 345 678",
            "+34 {0} 612 345 678",
            "{+33} 612 345 678",
            "{+34} 612 345 678",
            "+33} 612 345 678",
            "+34} 612 345 678",
            "+33\u{2010}612 345 678",
            "+33\u{2011}612 345 678",
            "+33\u{2012}612 345 678",
            "+33\u{2013}612 345 678",
            "+33\u{2014}612 345 678",
            "+33\u{200B}612 345 678",
        ] {
            assert_no_spans(input);
        }

        assert_spans(
            "Bonjour\u{00A0}+34 612 345 678",
            &[(9, 24, "+34 612 345 678")],
        );
        assert_spans("x 612 345 678", &[(2, 13, "612 345 678")]);
    }

    #[test]
    fn spain_phone_rejects_digit_comma_adjacency_and_preserves_controls()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(SpainPhoneDetector).build()?;

        for rejected in [
            "0,612345678",
            "0.612345678",
            "612345678,00",
            "612345678.00",
            "123,612345678",
            "612345678,123",
            "ID0,612345678",
            "ID0.612345678",
            "0,612 345 678",
            "612 345 678,00",
            "0,0034612345678",
            "0.0034612345678",
            "0,0034 612 345 678",
            "0034612345678,00",
            "0034 612 345 678,00",
            "+34612345678,00",
            "+34 612 345 678,00",
            "612345678,712345678",
            "0,512345678",
            "512345678,00",
            ".612345678",
            "€.612345678",
        ] {
            assert_no_spans(rejected);
            assert_eq!(normalize_spain_phone(rejected), None, "{rejected:?}");
            let report = scanner.scan(rejected)?;
            assert!(report.is_complete(), "{rejected:?}");
            assert_eq!(report.candidates_evaluated(), 0, "{rejected:?}");
            assert!(report.findings().is_empty(), "{rejected:?}");
        }

        let preserved: &[(&str, &[(usize, usize)])] = &[
            ("612345678", &[(0, 9)]),
            (",612345678", &[(1, 10)]),
            ("label,612345678", &[(6, 15)]),
            ("label,0034612345678", &[(6, 19)]),
            ("612345678,", &[(0, 9)]),
            ("612345678,.", &[(0, 9)]),
            ("612345678, 712345678", &[(0, 9), (11, 20)]),
            ("612 345 678, 91 234 56 78", &[(0, 11), (13, 25)]),
            ("0034 612 345 678, 612 345 678", &[(0, 16), (18, 29)]),
            ("0,+34612345678", &[(2, 14)]),
            ("0,+34 612 345 678", &[(2, 17)]),
            ("0,+34-612-345-678", &[(2, 17)]),
            ("0,+34.612.345.678", &[(2, 17)]),
            ("612345678,+34712345678", &[(0, 9), (10, 22)]),
            ("612345678,+34 712 345 678", &[(0, 9), (10, 25)]),
            ("0,(+34)612345678", &[(2, 16)]),
            ("0,(+34) 612 345 678", &[(2, 19)]),
            ("café,612345678", &[(6, 15)]),
            ("612.345.678.", &[(0, 11)]),
        ];
        for &(input, expected) in preserved {
            let report = scanner.scan(input)?;
            assert!(report.is_complete(), "{input:?}");
            assert_eq!(report.candidates_evaluated(), expected.len(), "{input:?}");
            let actual: Vec<(usize, usize)> = report
                .findings()
                .iter()
                .map(|finding| (finding.span().start(), finding.span().end()))
                .collect();
            assert_eq!(actual, expected.to_vec(), "{input:?}");
        }

        let budget_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(1, 10))
            .register(SpainPhoneDetector)
            .build()?;
        let skipped = budget_scanner.scan("0,612345678\n612345678,00\n712345678")?;
        assert_eq!(skipped.status(), ScanStatus::Complete);
        assert_eq!(skipped.candidates_evaluated(), 1);
        assert_eq!(skipped.findings().len(), 1);
        assert_eq!(skipped.findings()[0].span().as_range(), 25..34);

        let invalid_budget = budget_scanner.scan("512345678, 712345678")?;
        assert_eq!(
            invalid_budget.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(invalid_budget.candidates_evaluated(), 1);
        assert!(invalid_budget.findings().is_empty());
        Ok(())
    }

    #[test]
    fn bare_34_prefix_matches_compact_grouped_uri_and_normalizes() {
        let cases: &[(&str, &[ExpectedSpan<'_>])] = &[
            ("34612345678", &[(0, 11, "34612345678")]),
            ("34712345678", &[(0, 11, "34712345678")]),
            ("34812345678", &[(0, 11, "34812345678")]),
            ("34912345678", &[(0, 11, "34912345678")]),
            ("tel:34612345678", &[(4, 15, "34612345678")]),
            ("https://wa.me/34612345678", &[(14, 25, "34612345678")]),
            (
                "https://wa.me/34612345678?text=hola",
                &[(14, 25, "34612345678")],
            ),
            (
                "https://api.whatsapp.com/send?phone=34612345678",
                &[(36, 47, "34612345678")],
            ),
            ("34 612 345 678", &[(0, 14, "34 612 345 678")]),
            ("34 712 345 678", &[(0, 14, "34 712 345 678")]),
            ("34 812 345 678", &[(0, 14, "34 812 345 678")]),
            ("34 912 345 678", &[(0, 14, "34 912 345 678")]),
            ("34 91 234 56 78", &[(0, 15, "34 91 234 56 78")]),
            ("34 91 234 5678", &[(0, 14, "34 91 234 5678")]),
            ("34 912 345678", &[(0, 13, "34 912 345678")]),
            ("34 612 34 56 78", &[(0, 15, "34 612 34 56 78")]),
            ("34 612345678", &[(0, 12, "34 612345678")]),
            ("34-612-345-678", &[(0, 14, "34-612-345-678")]),
            ("34-91-234-56-78", &[(0, 15, "34-91-234-56-78")]),
            ("34-91-234-5678", &[(0, 14, "34-91-234-5678")]),
            ("34-912-345678", &[(0, 13, "34-912-345678")]),
            ("34-612-34-56-78", &[(0, 15, "34-612-34-56-78")]),
            ("34-612345678", &[(0, 12, "34-612345678")]),
            ("Café 34 612 345 678.", &[(6, 20, "34 612 345 678")]),
            ("😀34612345678😀", &[(4, 15, "34612345678")]),
            ("nº34612345678", &[(3, 14, "34612345678")]),
            ("nº12 34 612 345 678", &[(6, 20, "34 612 345 678")]),
            ("34 612 345 678 2ª", &[(0, 14, "34 612 345 678")]),
            ("nº001 34 612 345 678", &[(7, 21, "34 612 345 678")]),
            ("34º 612 345 678", &[(5, 16, "612 345 678")]),
            (
                "34612345678 34712345678",
                &[(0, 11, "34612345678"), (12, 23, "34712345678")],
            ),
        ];

        for &(input, expected) in cases {
            assert_spans(input, expected);
        }

        for (raw, expected) in [
            ("34612345678", "+34612345678"),
            ("34 612 345 678", "+34612345678"),
            ("34-612-345-678", "+34612345678"),
            ("34 91 234 56 78", "+34912345678"),
            ("34-91-234-56-78", "+34912345678"),
            ("34 612345678", "+34612345678"),
            ("34-612345678", "+34612345678"),
            ("34 812 345 678", "+34812345678"),
        ] {
            assert_eq!(
                normalize_spain_phone(raw).as_deref(),
                Some(expected),
                "raw={raw:?}"
            );
        }
    }

    #[test]
    fn bare_34_prefix_rejects_nbsp_dots_mixed_near_misses_and_foreign_prefixes() {
        for input in [
            "34\u{00A0}612 345 678",
            "34\u{202F}612 345 678",
            "34\u{00A0}612345678",
            "34\u{202F}612345678",
            "34.612.345.678",
            "34.612345678",
            "34 612.345.678",
            "34-612.345.678",
            "34612 345 678",
            "34612-345-678",
            "34 612-345-678",
            "34-612 345 678",
            "3461234567",
            "346123456789",
            "134612345678",
            "034612345678",
            "34 612 345 67",
            "34 612 345 6789",
            "33612345678",
            "35612345678",
            "34512345678",
            "34012345678",
            "34 512 345 678",
            "A34612345678",
            "34612345678Z",
            "café34612345678",
            "34612345678é",
            "١34612345678",
            "34612345678١",
            "123 34 612 345 678",
            "34 612 345 678 90",
            "123-34-612-345-678",
            "34-612-345-678-90",
            "123-34612345678",
            "34612345678-12",
            "34612345678.50",
            "0.34612345678",
            ".34612345678",
            "0,34612345678",
            "34612345678,00",
            "+33 34612345678",
            "0033 34612345678",
            "+33 (34612345678)",
            "+34 (34612345678)",
            "0034 (34612345678)",
            "00/34 612 345 678",
            "(0) 34612345678",
            "+ 34 612 345 678",
        ] {
            assert_no_spans(input);
            assert_eq!(normalize_spain_phone(input), None, "input={input:?}");
        }

        // Under Issue #36, NBSP between `00` and `34` matches the full `00 34`
        // international phone rather than falling through to bare `34`.
        assert_spans(
            "00\u{00A0}34 612 345 678",
            &[(0, 18, "00\u{00A0}34 612 345 678")],
        );
        assert_eq!(
            normalize_spain_phone("00\u{00A0}34 612 345 678").as_deref(),
            Some("+34612345678")
        );

        for non_standalone in [
            "34\u{00A0}612345678",
            "34\u{202F}612345678",
            "tel:34612345678",
            "https://wa.me/34612345678",
        ] {
            assert_eq!(
                normalize_spain_phone(non_standalone),
                None,
                "input={non_standalone:?}"
            );
        }
    }

    #[test]
    fn parenthesized_landline_area_codes_match_and_normalize() {
        let cases: &[(&str, &[ExpectedSpan<'_>])] = &[
            ("(91) 234 56 78", &[(0, 14, "(91) 234 56 78")]),
            ("(91) 234 5678", &[(0, 13, "(91) 234 5678")]),
            ("(91) 234-56-78", &[(0, 14, "(91) 234-56-78")]),
            ("(91) 234-5678", &[(0, 13, "(91) 234-5678")]),
            ("(91)-234-56-78", &[(0, 14, "(91)-234-56-78")]),
            ("(91)-234-5678", &[(0, 13, "(91)-234-5678")]),
            ("(91)2345678", &[(0, 11, "(91)2345678")]),
            ("(91) 2345678", &[(0, 12, "(91) 2345678")]),
            ("(91)-2345678", &[(0, 12, "(91)-2345678")]),
            ("(91)234 56 78", &[(0, 13, "(91)234 56 78")]),
            ("(91)234-56-78", &[(0, 13, "(91)234-56-78")]),
            ("(912) 345 678", &[(0, 13, "(912) 345 678")]),
            ("(912) 34 56 78", &[(0, 14, "(912) 34 56 78")]),
            ("(912) 345-678", &[(0, 13, "(912) 345-678")]),
            ("(912) 34-56-78", &[(0, 14, "(912) 34-56-78")]),
            ("(912)-345-678", &[(0, 13, "(912)-345-678")]),
            ("(912)-34-56-78", &[(0, 14, "(912)-34-56-78")]),
            ("(912)345678", &[(0, 11, "(912)345678")]),
            ("(912) 345678", &[(0, 12, "(912) 345678")]),
            ("(912)-345678", &[(0, 12, "(912)-345678")]),
            ("(81) 234 56 78", &[(0, 14, "(81) 234 56 78")]),
            ("(812) 345 678", &[(0, 13, "(812) 345 678")]),
            ("(81)-234-56-78", &[(0, 14, "(81)-234-56-78")]),
            ("(812)345678", &[(0, 11, "(812)345678")]),
            ("+34 (91) 234 56 78", &[(0, 18, "+34 (91) 234 56 78")]),
            ("+34 (912) 345 678", &[(0, 17, "+34 (912) 345 678")]),
            ("(+34) (91) 234 56 78", &[(0, 20, "(+34) (91) 234 56 78")]),
            ("0034 (91) 234 56 78", &[(0, 19, "0034 (91) 234 56 78")]),
            ("34 (91) 234 56 78", &[(0, 17, "34 (91) 234 56 78")]),
            ("Café (91) 234 56 78.", &[(6, 20, "(91) 234 56 78")]),
            ("((91) 234 56 78)", &[(1, 15, "(91) 234 56 78")]),
            ("nº12 (91) 234 56 78", &[(6, 20, "(91) 234 56 78")]),
            ("(91) 234 56 78 2ª", &[(0, 14, "(91) 234 56 78")]),
            ("nº001 (91) 234 56 78", &[(7, 21, "(91) 234 56 78")]),
            ("nº(91) 234 56 78", &[(3, 17, "(91) 234 56 78")]),
            (
                "(91)2345678 (81)2345678",
                &[(0, 11, "(91)2345678"), (12, 23, "(81)2345678")],
            ),
        ];

        for &(input, expected) in cases {
            assert_spans(input, expected);
        }

        for (raw, expected) in [
            ("(91) 234 56 78", "+34912345678"),
            ("(91)2345678", "+34912345678"),
            ("(91)-234-56-78", "+34912345678"),
            ("(91) 234-56-78", "+34912345678"),
            ("(91) 234 5678", "+34912345678"),
            ("(912) 345 678", "+34912345678"),
            ("(912)345678", "+34912345678"),
            ("(912)-345-678", "+34912345678"),
            ("(81) 234 56 78", "+34812345678"),
            ("(812) 345 678", "+34812345678"),
            ("+34 (91) 234 56 78", "+34912345678"),
            ("(+34) (91) 234 56 78", "+34912345678"),
            ("0034 (91) 234 56 78", "+34912345678"),
            ("34 (91) 234 56 78", "+34912345678"),
        ] {
            assert_eq!(
                normalize_spain_phone(raw).as_deref(),
                Some(expected),
                "raw={raw:?}"
            );
        }
    }

    #[test]
    fn parenthesized_landline_rejects_mobiles_trunks_dots_malformed_and_foreign_prefixes() {
        for input in [
            "(612) 345 678",
            "(712) 345 678",
            "(61) 234 56 78",
            "(71) 234 56 78",
            "(51) 234 56 78",
            "(512) 345 678",
            "+34 (612) 345 678",
            "34 (712) 345 678",
            "(0) 91 234 56 78",
            "+34 (0) 91 234 56 78",
            "+34 (0) (91) 234 56 78",
            "(0) (91) 234 56 78",
            "(91).234.56.78",
            "(91) 234.56.78",
            "(912).345.678",
            "(912) 345.678",
            "+34.(91).234.56.78",
            "(91)-234 56 78",
            "(91) 234-56 78",
            "(91) 234 56-78",
            "(912)-345 678",
            "(91)  234 56 78",
            "(91)--234-56-78",
            "(91)\u{00A0}234 56 78",
            "( 91 ) 234 56 78",
            "((91)) 234 56 78",
            "(91)) 234 56 78",
            "(91) (234) 56 78",
            "(9) 123 456 78",
            "(9123) 456 78",
            "(91 234) 56 78",
            "(91) 234 56 7",
            "(91) 234 56 789",
            "(912) 345 67",
            "(912) 345 6789",
            "(91)234567",
            "(91)23456789",
            "A(91) 234 56 78",
            "1(91) 234 56 78",
            "(91) 234 56 78Z",
            "(91) 234 56 78é",
            "(91) 234 56 78 90",
            "123 (91) 234 56 78",
            "123-(91)-234-56-78",
            "(91) 234 56 78-90",
            "(91) 234 56 78.50",
            "(91) 234 56 78,00",
            "123\u{00A0}(91) 234 56 78",
            "(91) 234 56 78\u{202F}9",
            "123-(91)2345678",
            "(91)2345678-90",
            "0.(91)2345678",
            "+33 (91) 234 56 78",
            "0033 (912) 345 678",
            "+44 (81) 234 56 78",
            "(+33) (91) 234 56 78",
            "(0033) (912) 345 678",
            "00 33 (91) 234 56 78",
            "+33 (0) (91) 234 56 78",
            "+33\u{00A0}(91) 234 56 78",
            "+33 ((91) 234 56 78)",
            "+34\u{00A0}(91) 234 56 78",
            "34\u{00A0}(91) 234 56 78",
            "34(91)2345678",
            "123 34 (91) 234 56 78",
        ] {
            assert_no_spans(input);
            assert_eq!(normalize_spain_phone(input), None, "input={input:?}");
        }

        // Fixed 64-byte lookback window for parenthesized landline area codes.
        let at_limit = format!("+33{}(91) 234 56 78", " ".repeat(61));
        assert_no_spans(&at_limit);

        let beyond_limit = format!("+33{}(91) 234 56 78", " ".repeat(62));
        let start = 3 + 62;
        assert_spans(&beyond_limit, &[(start, start + 14, "(91) 234 56 78")]);

        // Vertical separator isolates a parenthesized landline from a foreign prefix.
        assert_spans("+33\n(91) 234 56 78", &[(4, 18, "(91) 234 56 78")]);

        // Linear-time behavior on repetitive non-matching bare-34 and area-code inputs.
        let bare_34_repeat = "34 ".repeat(10_000);
        assert_eq!(find_spain_phone_candidates(&bare_34_repeat).count(), 0);
        let paren_area_repeat = "(91) ".repeat(10_000);
        assert_eq!(find_spain_phone_candidates(&paren_area_repeat).count(), 0);
    }

    #[test]
    fn spain_phone_detector_scans_bare_34_and_parenthesized_area_codes_with_budget_and_redaction()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(SpainPhoneDetector).build()?;

        let bare = scanner.scan("https://wa.me/34612345678")?;
        assert!(bare.is_complete());
        assert_eq!(bare.candidates_evaluated(), 1);
        assert_eq!(bare.findings().len(), 1);
        assert_eq!(bare.findings()[0].detector_id(), SpainPhoneDetector::ID);
        assert_eq!(bare.findings()[0].severity(), Severity::Medium);
        assert_eq!(bare.findings()[0].span().as_range(), 14..25);
        let bare_debug = format!("{bare:?}");
        assert!(!bare_debug.contains("34612345678"));
        assert!(!bare_debug.contains("612345678"));

        let paren = scanner.scan("Tel: (91) 234 56 78; Fax: (912) 345 678")?;
        assert!(paren.is_complete());
        assert_eq!(paren.candidates_evaluated(), 2);
        let ranges: Vec<(usize, usize)> = paren
            .findings()
            .iter()
            .map(|finding| (finding.span().start(), finding.span().end()))
            .collect();
        assert_eq!(ranges, vec![(5, 19), (26, 39)]);
        for finding in paren.findings() {
            assert_eq!(finding.severity(), Severity::Medium);
        }
        let paren_debug = format!("{paren:?}");
        assert!(!paren_debug.contains("234 56 78"));
        assert!(!paren_debug.contains("345 678"));

        let rejected = scanner.scan("+33 (91) 234 56 78; (612) 345 678; 34\u{00A0}612 345 678")?;
        assert!(rejected.is_complete());
        assert_eq!(rejected.candidates_evaluated(), 0);
        assert!(rejected.findings().is_empty());

        let budget_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(2, 10))
            .register(SpainPhoneDetector)
            .build()?;
        let limited = budget_scanner.scan("34612345678; (91) 234 56 78; 34 712 345 678")?;
        assert_eq!(
            limited.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(limited.candidates_evaluated(), 2);
        assert_eq!(limited.findings().len(), 2);
        Ok(())
    }

    #[test]
    fn issue_36_utf8_space_class_symmetry_covers_layouts_prefixes_and_lookback()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(SpainPhoneDetector).build()?;

        let accepted_standalone = [
            ("912\u{00A0}345678", "+34912345678"),
            ("912\u{202F}345678", "+34912345678"),
            ("612\u{00A0}345\u{00A0}678", "+34612345678"),
            ("612\u{202F}345\u{202F}678", "+34612345678"),
            ("612\u{00A0}345\u{202F}678", "+34612345678"),
            ("612 345\u{00A0}678", "+34612345678"),
            ("612\u{202F}345 678", "+34612345678"),
            ("612\u{00A0}34\u{202F}56 78", "+34612345678"),
            ("91\u{00A0}234\u{202F}5678", "+34912345678"),
            ("91\u{202F}234\u{00A0}56 78", "+34912345678"),
            ("+34\u{00A0}612345678", "+34612345678"),
            ("+34\u{202F}612345678", "+34612345678"),
            ("+34\u{00A0}612\u{00A0}345\u{00A0}678", "+34612345678"),
            ("+34\u{202F}612\u{00A0}345 678", "+34612345678"),
            ("+34 612\u{202F}345\u{00A0}678", "+34612345678"),
            ("+34\u{00A0}91\u{202F}234 56\u{00A0}78", "+34912345678"),
            ("+34\u{00A0}612-345-678", "+34612345678"),
            ("(+34)\u{00A0}612345678", "+34612345678"),
            ("(+34)\u{202F}612\u{00A0}345\u{202F}678", "+34612345678"),
            ("0034\u{00A0}612345678", "+34612345678"),
            ("0034\u{202F}612345678", "+34612345678"),
            ("0034\u{00A0}612\u{00A0}345\u{00A0}678", "+34612345678"),
            ("0034\u{202F}612\u{00A0}345 678", "+34612345678"),
            (
                "00\u{00A0}34\u{00A0}612\u{00A0}345\u{00A0}678",
                "+34612345678",
            ),
            ("00\u{202F}34\u{202F}612\u{00A0}345 678", "+34612345678"),
            ("00\u{00A0}34\u{00A0}612345678", "+34612345678"),
            ("00\u{00A0}34-612-345-678", "+34612345678"),
            ("00-34\u{00A0}612\u{202F}345 678", "+34612345678"),
        ];

        for (input, canonical) in accepted_standalone {
            assert_eq!(
                normalize_spain_phone(input).as_deref(),
                Some(canonical),
                "normalize input={input:?}"
            );
            assert_spans(input, &[(0, input.len(), input)]);
            let report = scanner.scan(input)?;
            assert!(report.is_complete(), "input={input:?}");
            assert_eq!(report.candidates_evaluated(), 1, "input={input:?}");
            assert_eq!(report.findings().len(), 1, "input={input:?}");
            assert_eq!(
                report.findings()[0].span().as_range(),
                0..input.len(),
                "input={input:?}"
            );
        }

        // Wrapped Spanish prefixes keep inner local spans across NBSP/NNBSP.
        assert_spans("+34\u{00A0}(612 345 678)", &[(6, 17, "612 345 678")]);
        assert_spans(
            "+34\u{202F}(612\u{00A0}345\u{202F}678)",
            &[(7, 21, "612\u{00A0}345\u{202F}678")],
        );
        assert_spans(
            "00\u{00A0}34\u{00A0}(612 345 678)",
            &[(9, 20, "612 345 678")],
        );
        assert_spans(
            "00\u{202F}34\u{00A0}(612\u{00A0}345\u{00A0}678)",
            &[(10, 23, "612\u{00A0}345\u{00A0}678")],
        );

        // Foreign prefixes, punctuation mismatches, and longer numbers stay rejected.
        for rejected in [
            "00\u{00A0}33\u{00A0}612\u{00A0}345\u{00A0}678",
            "00\u{202F}33\u{202F}612\u{202F}345\u{202F}678",
            "00\u{00A0}33\u{00A0}(612 345 678)",
            "(00\u{00A0}33)\u{00A0}(612 345 678)",
            "+33\u{00A0}(612\u{00A0}345\u{00A0}678)",
            "+34\u{00A0}(0)\u{00A0}612\u{00A0}345\u{00A0}678",
            "00\u{00A0}34\u{00A0}(0)\u{00A0}612\u{00A0}345\u{00A0}678",
            "00\u{00A0}34\u{00A0} 612 345 678",
            "0034-612\u{00A0}345\u{00A0}678",
            "0034\u{00A0}612.345.678",
            "+34.612\u{00A0}345\u{00A0}678",
            "(+34).612\u{00A0}345\u{00A0}678",
            "612\u{00A0}345-678",
            "612\u{00A0}\u{00A0}345 678",
            "123\u{00A0}612\u{00A0}345\u{00A0}678",
            "612\u{00A0}345\u{00A0}678\u{202F}9",
            "512\u{00A0}345\u{00A0}678",
        ] {
            assert_no_spans(rejected);
            assert_eq!(normalize_spain_phone(rejected), None, "input={rejected:?}");
        }
        Ok(())
    }

    #[test]
    fn issue_35_adjacent_phones_dates_postal_codes_compact_pairs_and_abbr_periods() {
        let positive_cases: &[(&str, &[ExpectedSpan<'_>])] = &[
            // Grouped phone adjacent to another complete valid Spanish phone.
            (
                "612 345 678 712 345 678",
                &[(0, 11, "612 345 678"), (12, 23, "712 345 678")],
            ),
            (
                "+34 612 345 678 712 345 678",
                &[(0, 15, "+34 612 345 678"), (16, 27, "712 345 678")],
            ),
            (
                "0034 612 345 678 712 345 678",
                &[(0, 16, "0034 612 345 678"), (17, 28, "712 345 678")],
            ),
            (
                "00 34 612 345 678 712 345 678",
                &[(0, 17, "00 34 612 345 678"), (18, 29, "712 345 678")],
            ),
            (
                "(+34) 612 345 678 712 345 678",
                &[(0, 17, "(+34) 612 345 678"), (18, 29, "712 345 678")],
            ),
            (
                "612 345 678 0034 712 345 678",
                &[(0, 11, "612 345 678"), (12, 28, "0034 712 345 678")],
            ),
            (
                "+34 612 345 678 0034 712 345 678",
                &[(0, 15, "+34 612 345 678"), (16, 32, "0034 712 345 678")],
            ),
            (
                "612 345 678 912345678",
                &[(0, 11, "612 345 678"), (12, 21, "912345678")],
            ),
            (
                "912345678 612 345 678",
                &[(0, 9, "912345678"), (10, 21, "612 345 678")],
            ),
            (
                "+34612345678 612 345 678",
                &[(0, 12, "+34612345678"), (13, 24, "612 345 678")],
            ),
            (
                "612 345 001 712 345 678",
                &[(0, 11, "612 345 001"), (12, 23, "712 345 678")],
            ),
            (
                "612\u{00A0}345\u{00A0}678\u{202F}712\u{202F}345\u{00A0}678",
                &[
                    (0, 13, "612\u{00A0}345\u{00A0}678"),
                    (16, 30, "712\u{202F}345\u{00A0}678"),
                ],
            ),
            // Complete ISO dates on either side.
            ("2026-12-24 612 345 678", &[(11, 22, "612 345 678")]),
            ("612 345 678 2026-12-24", &[(0, 11, "612 345 678")]),
            ("+34 612 345 678 2026-12-24", &[(0, 15, "+34 612 345 678")]),
            (
                "2026-12-24 0034 612 345 678",
                &[(11, 27, "0034 612 345 678")],
            ),
            (
                "2026-12-24\u{00A0}612\u{00A0}345\u{00A0}678",
                &[(12, 25, "612\u{00A0}345\u{00A0}678")],
            ),
            // Exact 5-digit standalone tokens on either side.
            ("612 345 678 28013 Madrid", &[(0, 11, "612 345 678")]),
            (
                "+34 612 345 678 28013 Madrid",
                &[(0, 15, "+34 612 345 678")],
            ),
            ("28013 612 345 678", &[(6, 17, "612 345 678")]),
            ("Madrid, 28013 612 345 678", &[(14, 25, "612 345 678")]),
            ("612 345 678\u{202F}28013 Madrid", &[(0, 11, "612 345 678")]),
            ("28013\u{00A0}612 345 678", &[(7, 18, "612 345 678")]),
            // Compact phone pairs across one ASCII hyphen.
            (
                "612345678-712345678",
                &[(0, 9, "612345678"), (10, 19, "712345678")],
            ),
            (
                "612345678-712345678-812345678",
                &[
                    (0, 9, "612345678"),
                    (10, 19, "712345678"),
                    (20, 29, "812345678"),
                ],
            ),
            (
                "Tel.612345678-712345678",
                &[(4, 13, "612345678"), (14, 23, "712345678")],
            ),
            // Leading period after alphabetic character across all supported national layouts.
            ("Tel.612345678", &[(4, 13, "612345678")]),
            ("Tel.612.345.678", &[(4, 15, "612.345.678")]),
            ("Tel.612.34.56.78", &[(4, 16, "612.34.56.78")]),
            ("Tel.612 345 678", &[(4, 15, "612 345 678")]),
            ("Tel.612-345-678", &[(4, 15, "612-345-678")]),
            ("Tel.91 234 56 78", &[(4, 16, "91 234 56 78")]),
            ("Tel.91 234 5678", &[(4, 15, "91 234 5678")]),
            ("Tel.912 345678", &[(4, 14, "912 345678")]),
            ("Tél.612345678", &[(5, 14, "612345678")]),
            ("Móv.612.345.678", &[(5, 16, "612.345.678")]),
            ("Tel.612 345 678 28013 Madrid", &[(4, 15, "612 345 678")]),
        ];

        for &(input, expected) in positive_cases {
            assert_spans(input, expected);
        }

        for rejected in [
            // Pinned adjacent-number negatives.
            "123 612 345 678",
            "612 345 678 901",
            "612 345 678 1234",
            "+34 612 345 678 9",
            "612 345 678-12",
            "12-612 345 678",
            "123-612345678",
            "612345678-12",
            // Malformed or invalid neighbor phones.
            "+33 612 345 678 712 345 678",
            "0033 612 345 678 712 345 678",
            "+34 (0) 612 345 678 712 345 678",
            "612 345 678 0033 712 345 678",
            "1612 345 678 712 345 678",
            "612 345 678 712 345 6789",
            "612 345 712 345 678",
            "612 345 678 712 345",
            "512 345 678 712 345 678",
            "612 345 678 512 345 678",
            "612-345-678-712-345-678",
            "612 345 678-712 345 678",
            // Malformed dates.
            "2026-13-45 612 345 678",
            "2026-00-15 612 345 678",
            "2026-12-00 612 345 678",
            "2026-12-32 612 345 678",
            "12345-12-24 612 345 678",
            "612 345 678 2026-13-45",
            "612 345 678 2026-12-245",
            "612 345 678 2026-12-24-01",
            "01-2026-12-24 612 345 678",
            "2026/12/24 612 345 678",
            "2026-12-24-612 345 678",
            // Non-standalone 5-digit runs and 00xxx international prefix.
            "612 345 678 280134",
            "128013 612 345 678",
            "612 345 678 28013-9",
            "9-28013 612 345 678",
            "612 345 678 28013.5",
            "612 345 678 28013,5",
            "612 345 678 28013 9",
            "9 28013 612 345 678",
            "00331 612 345 678",
            // Compact pair negatives.
            "512345678-612345678",
            "612345678-512345678",
            "612345678-6123456789",
            "1612345678-612345678",
            "612345678.712345678",
            "+33 612345678-712345678",
            "0.612345678-712345678",
            "0,612345678-712345678",
            "612345678-712345678,00",
            "612345678-712345678.50",
            // Leading-period negatives.
            ".612345678",
            ".612 345 678",
            ".612.345.678",
            "0.612345678",
            "0.612.345.678",
            "€.612345678",
            "€.612.345.678",
            "Tel..612345678",
            "ID0.612345678",
            "Tel.91.234.56.78",
            "Tel.612.345.678.901",
            "Tel.612.345.678,00",
            "+34.612345678",
            "(+34).612345678",
        ] {
            assert_no_spans(rejected);
        }
    }

    #[test]
    fn issue_35_chained_neighbors_stay_linear() {
        let compact_chain = std::iter::repeat_n("612345678", 10_000)
            .collect::<Vec<_>>()
            .join("-");
        assert_eq!(find_spain_phone_candidates(&compact_chain).count(), 10_000);

        let malformed_left = format!("123-{compact_chain}");
        assert_eq!(find_spain_phone_candidates(&malformed_left).count(), 0);

        let malformed_right = format!("{compact_chain}-12");
        assert_eq!(find_spain_phone_candidates(&malformed_right).count(), 0);

        let grouped_chain = std::iter::repeat_n("612 345 678", 10_000)
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(find_spain_phone_candidates(&grouped_chain).count(), 10_000);
    }

    #[test]
    fn review_followup_phone_triples_and_four_phone_lists_are_recovered()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(SpainPhoneDetector).build()?;

        for suffix in 0..1_000u32 {
            let first = format!("612 345 {suffix:03}");
            let input = format!("{first} 712 345 678 812 345 678");
            assert_spans(
                &input,
                &[
                    (0, 11, first.as_str()),
                    (12, 23, "712 345 678"),
                    (24, 35, "812 345 678"),
                ],
            );
        }

        let lists: &[(&str, &[ExpectedSpan<'_>])] = &[
            (
                "612 345 001 712 345 678 812 345 678 912 345 678",
                &[
                    (0, 11, "612 345 001"),
                    (12, 23, "712 345 678"),
                    (24, 35, "812 345 678"),
                    (36, 47, "912 345 678"),
                ],
            ),
            (
                "612 345 009 712 345 000 812 345 002 912 345 003",
                &[
                    (0, 11, "612 345 009"),
                    (12, 23, "712 345 000"),
                    (24, 35, "812 345 002"),
                    (36, 47, "912 345 003"),
                ],
            ),
            (
                "+34 612 345 001 712 345 678 812 345 678",
                &[
                    (0, 15, "+34 612 345 001"),
                    (16, 27, "712 345 678"),
                    (28, 39, "812 345 678"),
                ],
            ),
            (
                "0034 612 345 001 712 345 678 812 345 678",
                &[
                    (0, 16, "0034 612 345 001"),
                    (17, 28, "712 345 678"),
                    (29, 40, "812 345 678"),
                ],
            ),
            (
                "612 345 001\u{00A0}712 345 678\u{202F}812 345 678",
                &[
                    (0, 11, "612 345 001"),
                    (13, 24, "712 345 678"),
                    (27, 38, "812 345 678"),
                ],
            ),
            (
                "612345678 712345678 812345678 912345678",
                &[
                    (0, 9, "612345678"),
                    (10, 19, "712345678"),
                    (20, 29, "812345678"),
                    (30, 39, "912345678"),
                ],
            ),
        ];
        for &(input, expected) in lists {
            assert_spans(input, expected);
        }

        // Invalid leading or prefixed first phones still reject following grouped phones.
        for rejected in [
            "123 612 345 678 712 345 678",
            "+33 612 345 678 712 345 678",
            "512 345 678 712 345 678",
            "ext.612 345 678 712 345 678",
        ] {
            assert_no_spans(rejected);
        }

        // Candidate budget exhaustion stops cleanly before emitting any triple phone.
        let zero_budget = Scanner::builder()
            .with_budget(ScanBudget::new(0, 10))
            .register(SpainPhoneDetector)
            .build()?;
        let report = zero_budget.scan("612 345 001 712 345 678 812 345 678")?;
        assert_eq!(
            report.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(report.candidates_evaluated(), 0);
        assert!(report.findings().is_empty());

        let complete = scanner.scan("612 345 001 712 345 678 812 345 678")?;
        assert_eq!(complete.candidates_evaluated(), 3);
        assert_eq!(complete.findings().len(), 3);
        Ok(())
    }

    #[test]
    fn review_followup_compact_hyphen_chains_reject_malformed_ends_and_preserve_valid_chains()
    -> Result<(), Box<dyn std::error::Error>> {
        for rejected in [
            "123-612345678-712345678",
            "612345678-712345678-12",
            "123-612345678-712345678-12",
            "123-612345678-712345678-812345678",
            "612345678-712345678-812345678-12",
            "612345678-12-712345678",
            "612345678-512345678-712345678",
            "1612345678-612345678-712345678",
            "612345678-712345678-6123456789",
            "+33 612345678-712345678-812345678",
            "ext.612345678-712345678",
            "0.612345678-712345678-812345678",
            "0,612345678-712345678-812345678",
            "612345678-712345678-812345678.50",
            "612345678-712345678-812345678,00",
        ] {
            assert_no_spans(rejected);
        }

        assert_spans(
            "612345678-712345678 812345678-912345678",
            &[
                (0, 9, "612345678"),
                (10, 19, "712345678"),
                (20, 29, "812345678"),
                (30, 39, "912345678"),
            ],
        );
        assert_spans(
            "text.612345678-712345678",
            &[(5, 14, "612345678"), (15, 24, "712345678")],
        );
        assert_spans(
            "ext. 612345678-712345678",
            &[(5, 14, "612345678"), (15, 24, "712345678")],
        );

        let scanner = Scanner::builder()
            .with_budget(ScanBudget::new(0, 10))
            .register(SpainPhoneDetector)
            .build()?;
        for rejected in ["123-612345678-712345678", "612345678-712345678-12"] {
            let report = scanner.scan(rejected)?;
            assert_eq!(report.status(), ScanStatus::Complete, "input={rejected:?}");
            assert_eq!(report.candidates_evaluated(), 0, "input={rejected:?}");
            assert!(report.findings().is_empty(), "input={rejected:?}");
        }
        Ok(())
    }

    #[test]
    fn review_followup_calendar_date_neighbors_enforce_gregorian_validity() {
        for invalid_date in [
            "2026-04-31",
            "2026-06-31",
            "2026-09-31",
            "2026-11-31",
            "2026-02-29",
            "2024-02-30",
            "1900-02-29",
            "2100-02-29",
        ] {
            assert_no_spans(&format!("612 345 678 {invalid_date}"));
            assert_no_spans(&format!("{invalid_date} 612 345 678"));
        }

        for valid_date in [
            "2024-02-29",
            "2000-02-29",
            "2026-02-28",
            "2026-04-30",
            "2026-06-30",
            "2026-09-30",
            "2026-11-30",
            "2026-01-31",
            "2026-12-31",
        ] {
            let after = format!("612 345 678 {valid_date}");
            assert_spans(&after, &[(0, 11, "612 345 678")]);
            let before = format!("{valid_date} 612 345 678");
            assert_spans(&before, &[(11, 22, "612 345 678")]);
        }
    }

    #[test]
    fn review_followup_attached_ext_labels_are_rejected_without_breaking_controls()
    -> Result<(), Box<dyn std::error::Error>> {
        for rejected in [
            "ext.612345678",
            "EXT.612345678",
            "Ext.612.345.678",
            "eXt.612 345 678",
            "ext.612-345-678",
            "ext.91 234 56 78",
            "ext.0034612345678",
            "ext.0034 612 345 678",
            "ext.+34 612 345 678",
            "ext.(+34) 612 345 678",
            "ext.34612345678",
            "ext.34 612345678",
            "EXT.34 612345678",
            "ext.34 612 345 678",
            "ext.34-612-345-678",
            "ext.34 (91) 234 56 78",
            "ext.(91) 234 56 78",
            "Info: ext.612345678",
            "(ext.612345678)",
            "foo_ext.612345678",
            "Café ext.612345678",
            "😀ext.612345678",
        ] {
            assert_no_spans(rejected);
        }

        let preserved: &[(&str, &[ExpectedSpan<'_>])] = &[
            ("Tel.612345678", &[(4, 13, "612345678")]),
            ("Tel. 612345678", &[(5, 14, "612345678")]),
            ("Tél.612345678", &[(5, 14, "612345678")]),
            ("text.612345678", &[(5, 14, "612345678")]),
            ("Text.612345678", &[(5, 14, "612345678")]),
            ("myext.612345678", &[(6, 15, "612345678")]),
            ("éext.612345678", &[(6, 15, "612345678")]),
            ("1ext.612345678", &[(5, 14, "612345678")]),
            ("ext. 612345678", &[(5, 14, "612345678")]),
            ("ext.\t612345678", &[(5, 14, "612345678")]),
            ("ext.\u{00A0}612345678", &[(6, 15, "612345678")]),
            ("EXT. 612.345.678", &[(5, 16, "612.345.678")]),
            ("ext. 34 612345678", &[(5, 17, "34 612345678")]),
            ("Tel.34 612345678", &[(4, 16, "34 612345678")]),
            ("ext. (91) 234 56 78", &[(5, 19, "(91) 234 56 78")]),
            ("Tel.(91) 234 56 78", &[(4, 18, "(91) 234 56 78")]),
            ("612 345 678 ext.712345678", &[(0, 11, "612 345 678")]),
        ];
        for &(input, expected) in preserved {
            assert_spans(input, expected);
        }

        let scanner = Scanner::builder()
            .with_budget(ScanBudget::new(0, 10))
            .register(SpainPhoneDetector)
            .build()?;
        let report = scanner.scan("ext.612345678")?;
        assert_eq!(report.status(), ScanStatus::Complete);
        assert_eq!(report.candidates_evaluated(), 0);
        assert!(report.findings().is_empty());
        Ok(())
    }
}
