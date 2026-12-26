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

#[derive(Debug, Clone, Copy)]
struct RawPhone {
    start: usize,
    end: usize,
    digits: [u8; NSN_DIGITS],
    nsn_sep: Option<u8>,
    prefixed: bool,
    is_plus: bool,
    is_bare34: bool,
}

#[derive(Debug, Clone, Copy)]
struct NsnParse {
    end: usize,
    sep: Option<u8>,
    digits: [u8; NSN_DIGITS],
}

struct PhoneCandidateIter<'a> {
    input: &'a str,
    pos: usize,
}

impl<'a> PhoneCandidateIter<'a> {
    fn new(input: &'a str) -> Self {
        Self { input, pos: 0 }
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
                && let Some(candidate) = parse_phone_at(self.input, start)
            {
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

fn parse_phone_at(input: &str, start: usize) -> Option<PhoneMatch> {
    let byte = *input.as_bytes().get(start)?;
    let raw = match byte {
        b'+' => parse_plus34(input, start)?,
        b'(' => parse_parenthesized_led(input, start)?,
        b'0'..=b'9' => parse_digit_led(input, start)?,
        _ => return None,
    };
    validate_raw(input, raw)
}

fn parse_nsn_or_parenthesized_landline(input: &str, start: usize) -> Option<NsnParse> {
    if input.as_bytes().get(start) == Some(&b'(') {
        parse_parenthesized_area_code(input, start)
    } else {
        parse_nsn(input, start)
    }
}

fn parse_plus34(input: &str, start: usize) -> Option<RawPhone> {
    let rest = input.as_bytes().get(start..)?;
    if !rest.starts_with(b"+34") {
        return None;
    }
    let mut cursor = 3usize;
    let mut prefix_sep = None;
    if let Some(&byte) = rest.get(cursor)
        && is_separator(byte)
    {
        prefix_sep = Some(byte);
        cursor += 1;
    }
    let nsn = parse_nsn_or_parenthesized_landline(input, start + cursor)?;
    // A dot joining "+34" to the NSN is only accepted when the NSN itself uses dots.
    if prefix_sep == Some(b'.') && nsn.sep != Some(b'.') {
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
    let rest = input.as_bytes().get(start..)?;
    if !rest.starts_with(b"(+34)") {
        return None;
    }
    let mut cursor = 5usize;
    if let Some(&byte) = rest.get(cursor)
        && matches!(byte, b' ' | b'-')
    {
        cursor += 1;
    }
    let nsn = parse_nsn_or_parenthesized_landline(input, start + cursor)?;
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
    for prefix in [b"0034".as_slice(), b"00 34", b"00-34"] {
        if let Some(raw) = parse_00_prefix(input, start, prefix) {
            return Some(raw);
        }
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
        prefix_sep = Some(byte);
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
            if nsn.sep.is_some_and(|byte| byte != sep) {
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

fn parse_00_prefix(input: &str, start: usize, prefix: &[u8]) -> Option<RawPhone> {
    let rest = input.as_bytes().get(start..)?;
    if !rest.starts_with(prefix) {
        return None;
    }
    let mut cursor = prefix.len();
    let mut prefix_sep = None;
    if let Some(&byte) = rest.get(cursor)
        && is_separator(byte)
    {
        prefix_sep = Some(byte);
        cursor += 1;
    }
    let nsn = parse_nsn_or_parenthesized_landline(input, start + cursor)?;
    match nsn.sep {
        Some(sep) => {
            if prefix_sep.is_some_and(|byte| byte != sep) {
                return None;
            }
        }
        None => {
            if prefix_sep == Some(b'.') {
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

fn validate_raw(input: &str, raw: RawPhone) -> Option<PhoneMatch> {
    let bytes = input.as_bytes();
    // One fixed lookback window, measured from the first national digit. Every
    // prefix check below shares it; none of them starts a new lookback.
    let min = prefix_lookback_start(input, raw.start);
    if !has_valid_left_boundary(input, raw.start) {
        return None;
    }
    if raw.is_plus && raw.start.checked_sub(1).and_then(|index| bytes.get(index)) == Some(&b'+') {
        return None;
    }
    if has_plus_prefix_within(input, min, raw.start) {
        return None;
    }
    if !raw.prefixed
        && raw.start > 0
        && bytes.get(raw.start).is_some_and(u8::is_ascii_digit)
        && bytes.get(raw.start - 1) == Some(&b'.')
    {
        return None;
    }
    if !has_valid_right_boundary(input, raw.end) {
        return None;
    }
    let explicit_prefix_symbol = raw.prefixed
        && bytes
            .get(raw.start)
            .is_some_and(|byte| matches!(*byte, b'+' | b'('));
    if !passes_longer_number_guard(
        input,
        raw.start,
        raw.end,
        raw.nsn_sep,
        explicit_prefix_symbol,
    ) {
        return None;
    }
    if !raw.prefixed
        && (has_international_prefix_within(input, min, raw.start)
            || has_disqualifying_prefix_within(input, min, raw.start)
            || has_round_wrapper_prefix_within(input, min, raw.start, raw.is_bare34))
    {
        return None;
    }
    let valid_leading = raw
        .digits
        .first()
        .is_some_and(|byte| matches!(*byte, b'6'..=b'9'));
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
    Some(NsnParse {
        end,
        sep: tail_sep.or(after_paren_sep),
        digits,
    })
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
    let rest = bytes.get(start..)?;
    let first_len = digit_run_len(rest, 0, 10);
    if first_len == NSN_DIGITS {
        let end = start + NSN_DIGITS;
        let digits = extract_digits(bytes, start, end)?;
        return Some(NsnParse {
            end,
            sep: None,
            digits,
        });
    }
    if first_len != 2 && first_len != 3 {
        return None;
    }
    let sep = *rest.get(first_len)?;
    if !is_separator(sep) {
        return None;
    }
    let mut pos = first_len + 1;
    if first_len == 3 {
        let second_len = digit_run_len(rest, pos, 8);
        match second_len {
            6 if sep != b'.' => {
                pos += 6;
            }
            3 => {
                if *rest.get(pos + 3)? != sep {
                    return None;
                }
                pos += 4;
                if !has_digits(rest, pos, 3) {
                    return None;
                }
                pos += 3;
            }
            2 => {
                if *rest.get(pos + 2)? != sep {
                    return None;
                }
                pos += 3;
                if !has_digits(rest, pos, 2) {
                    return None;
                }
                pos += 2;
                if *rest.get(pos)? != sep {
                    return None;
                }
                pos += 1;
                if !has_digits(rest, pos, 2) {
                    return None;
                }
                pos += 2;
            }
            _ => return None,
        }
    } else {
        if sep == b'.' {
            return None;
        }
        if !has_digits(rest, pos, 3) {
            return None;
        }
        pos += 3;
        if *rest.get(pos)? != sep {
            return None;
        }
        pos += 1;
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
                if !has_digits(rest, pos, 2) {
                    return None;
                }
                pos += 2;
            }
            _ => return None,
        }
    }
    let end = start + pos;
    let digits = extract_digits(bytes, start, end)?;
    Some(NsnParse {
        end,
        sep: Some(sep),
        digits,
    })
}

fn extract_digits(bytes: &[u8], start: usize, end: usize) -> Option<[u8; NSN_DIGITS]> {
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
        } else if !is_separator(byte) {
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

fn is_separator(byte: u8) -> bool {
    matches!(byte, b' ' | b'-' | b'.')
}

fn passes_longer_number_guard(
    input: &str,
    start: usize,
    end: usize,
    nsn_sep: Option<u8>,
    explicit_prefix_symbol: bool,
) -> bool {
    let bytes = input.as_bytes();
    let Some(following) = end.checked_add(1) else {
        return false;
    };
    if start >= 2
        && bytes.get(start).is_some_and(|byte| byte.is_ascii_digit())
        && bytes.get(start - 1) == Some(&b',')
        && bytes
            .get(start - 2)
            .is_some_and(|byte| byte.is_ascii_digit())
    {
        return false;
    }
    if bytes.get(end) == Some(&b',')
        && bytes
            .get(following)
            .is_some_and(|byte| byte.is_ascii_digit())
    {
        return false;
    }
    match nsn_sep {
        Some(_) => {
            let preceded = !explicit_prefix_symbol
                && has_digit_before_number_separator(input, start)
                && !follows_ordinal_number(input, start);
            let followed = has_number_separator_before_digit(input, end)
                && !precedes_ordinal_number(input, end);
            !preceded && !followed
        }
        None => {
            let preceded = (start >= 2
                && bytes
                    .get(start - 2)
                    .is_some_and(|byte| byte.is_ascii_digit())
                && bytes
                    .get(start - 1)
                    .is_some_and(|byte| matches!(*byte, b'-' | b'.')))
                || (has_digit_before_non_breaking_space(input, start)
                    && !follows_ordinal_number(input, start));
            let followed = (bytes
                .get(end)
                .is_some_and(|byte| matches!(*byte, b'-' | b'.'))
                && bytes
                    .get(following)
                    .is_some_and(|byte| byte.is_ascii_digit()))
                || (has_non_breaking_space_before_digit(input, end)
                    && !precedes_ordinal_number(input, end));
            !preceded && !followed
        }
    }
}

fn is_non_breaking_grouping_space(ch: char) -> bool {
    matches!(ch, '\u{00A0}' | '\u{202F}')
}

fn has_digit_before_non_breaking_space(input: &str, start: usize) -> bool {
    input
        .get(..start)
        .and_then(|prefix| prefix.strip_suffix(is_non_breaking_grouping_space))
        .and_then(|head| head.chars().next_back())
        .is_some_and(|ch| ch.is_ascii_digit())
}

fn has_non_breaking_space_before_digit(input: &str, end: usize) -> bool {
    input
        .get(end..)
        .and_then(|suffix| suffix.strip_prefix(is_non_breaking_grouping_space))
        .and_then(|tail| tail.chars().next())
        .is_some_and(|ch| ch.is_ascii_digit())
}

fn has_digit_before_number_separator(input: &str, start: usize) -> bool {
    let Some(prefix) = input.get(..start) else {
        return false;
    };
    let mut chars = prefix.chars().rev();
    let Some(separator) = chars.next() else {
        return false;
    };
    let separator_is_valid = is_grouping_space(separator) || matches!(separator, '-' | '.');
    separator_is_valid && chars.next().is_some_and(|ch| ch.is_ascii_digit())
}

fn has_number_separator_before_digit(input: &str, end: usize) -> bool {
    let Some(suffix) = input.get(end..) else {
        return false;
    };
    let mut chars = suffix.chars();
    let Some(separator) = chars.next() else {
        return false;
    };
    let separator_is_valid = is_grouping_space(separator) || matches!(separator, '-' | '.');
    separator_is_valid && chars.next().is_some_and(|ch| ch.is_ascii_digit())
}

const MAX_PREFIX_LOOKBACK: usize = 64;
const MAX_PREFIX_CHAIN_TOKENS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParenthesizedPrefix {
    Prefix,
    Trunk,
    Other,
}

fn is_prefix_gap(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'/' | b'-' | b'.')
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

fn skip_prefix_gaps_back(bytes: &[u8], min: usize, mut cursor: usize) -> usize {
    while cursor > min
        && bytes
            .get(cursor - 1)
            .is_some_and(|&byte| is_prefix_gap(byte))
    {
        cursor -= 1;
    }
    cursor
}

fn parse_parenthesized_prefix_group(
    bytes: &[u8],
    min: usize,
    end: usize,
) -> Option<(usize, usize)> {
    if end <= min || bytes.get(end - 1) != Some(&b')') {
        return None;
    }
    let close = end - 1;
    let mut cursor = close;
    while cursor > min {
        cursor -= 1;
        match bytes.get(cursor)? {
            b'(' => return Some((cursor, close)),
            b')' => return None,
            byte if byte.is_ascii_digit() || matches!(byte, b'+') || is_prefix_gap(*byte) => {}
            _ => return None,
        }
    }
    None
}

fn classify_parenthesized_prefix(bytes: &[u8], open: usize, close: usize) -> ParenthesizedPrefix {
    let Some(interior) = bytes.get(open + 1..close) else {
        return ParenthesizedPrefix::Other;
    };
    let mut index = 0usize;
    while interior.get(index).is_some_and(|&byte| is_prefix_gap(byte)) {
        index += 1;
    }
    let Some(&first) = interior.get(index) else {
        return ParenthesizedPrefix::Other;
    };
    if first == b'+' {
        let mut has_digit = false;
        for &byte in &interior[index + 1..] {
            if is_prefix_gap(byte) {
                continue;
            }
            if !byte.is_ascii_digit() {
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
    for &byte in interior {
        if is_prefix_gap(byte) {
            continue;
        }
        if !byte.is_ascii_digit() {
            return ParenthesizedPrefix::Other;
        }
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
    let cursor = skip_prefix_gaps_back(bytes, min, start);
    if let Some((open, close)) = parse_parenthesized_prefix_group(bytes, min, cursor) {
        return match classify_parenthesized_prefix(bytes, open, close) {
            ParenthesizedPrefix::Prefix => true,
            ParenthesizedPrefix::Trunk => {
                let before = skip_prefix_gaps_back(bytes, min, open);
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
        let before = skip_prefix_gaps_back(bytes, min, zero_start);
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

fn country_code_in_group(interior: &[u8]) -> Option<CountryCode> {
    let mut collected = [0u8; 8];
    let mut count = 0usize;
    let mut saw_plus = false;
    for &byte in interior {
        if is_prefix_gap(byte) {
            continue;
        }
        if byte == b'+' {
            saw_plus = true;
            continue;
        }
        if !byte.is_ascii_digit() {
            return None;
        }
        if count < collected.len() {
            collected[count] = byte;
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
    if let Some((open, close)) = parse_parenthesized_prefix_group(bytes, min, end) {
        return match classify_parenthesized_prefix(bytes, open, close) {
            ParenthesizedPrefix::Prefix => country_code_in_group(bytes.get(open + 1..close)?),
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
        let join_start = skip_prefix_gaps_back(bytes, min, join_end);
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
            "+34\u{00A0}612345678",
            "+34\u{00A0}612 345 678",
            "0034\u{00A0}612345678",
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
            "00\u{00A0}34 612 345 678",
            "(0) 34612345678",
            "+ 34 612 345 678",
        ] {
            assert_no_spans(input);
            assert_eq!(normalize_spain_phone(input), None, "input={input:?}");
        }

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
}
