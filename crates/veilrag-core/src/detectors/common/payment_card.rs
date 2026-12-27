//! Payment card detection and Luhn validation.

use super::iban::{IBAN_MAX_RAW_LEN, find_iban_candidates, iban_mod97_is_valid, is_grouping_space};
use crate::detector::{Detector, ScanContext, ScanStop};
use crate::detectors::boundary::{
    follows_ordinal_indicator, has_valid_left_boundary, has_valid_right_boundary,
    precedes_ordinal_indicator, precedes_ordinal_number,
};
use crate::finding::{DetectorId, Severity};
use crate::span::Span;

/// Minimum supported payment card digit count (inclusive).
pub const PAYMENT_CARD_MIN_LEN: usize = 13;

/// Maximum supported payment card digit count (inclusive).
pub const PAYMENT_CARD_MAX_LEN: usize = 19;

const MIN_GROUPED_GROUPS: usize = 2;
const MAX_GROUPED_GROUPS: usize = 5;
const MIN_FIRST_GROUP_LEN: usize = 4;
const MIN_OVERLONG_PARTITION_DIGITS: usize = PAYMENT_CARD_MIN_LEN * 2;
const MAX_EDGE_OFFSET_COUNT: usize = MAX_GROUPED_GROUPS - MIN_GROUPED_GROUPS + 1;
const MAX_LEFT_CHAIN_SCAN: usize = 32;

/// Longest number read as an ordinal (`2ª`, `123º`) rather than as a card group
/// that an ordinal indicator touches.
const MAX_ORDINAL_NUMBER_LEN: usize = 3;

/// Trailing bytes needed to reproduce IBAN right-boundary and overlong-tail
/// checks at the end of a bounded overlap window.
const IBAN_WINDOW_TRAILING_CONTEXT: usize = 16;

/// Detector for payment card candidates validated with the Luhn mod-10 check.
///
/// Candidates may be compact (13..=19 ASCII digits with prefix-dependent
/// length eligibility: prefix `0` excluded, `1946` eligible at 15/16/18/19,
/// other `1`-prefixed runs eligible at 15 only, `2`–`9` eligible at 13..=19)
/// or consistently grouped with single grouping spaces (`U+0020`, `U+00A0`,
/// `U+202F`) or hyphens (13..=19 digits, 2..=5 groups, first group length in
/// 4..=12, non-zero first digit). Compact digit runs of 13 or more digits,
/// consistently hyphen-grouped syntactic card tokens, and exterior
/// slash-connected digit tokens (`<digits>(/<digits>)+`) are treated as
/// independent tokens across a single grouping space in either order with
/// space-grouped chains; hyphen chains are never split internally.
/// Space-grouped cards joined directly by `/` to another syntactic card or a
/// standalone `MM/YY` / `MM/YYYY` expiry token in either direction preserve
/// their exact raw spans while malformed slash continuations remain rejected.
/// A standalone ASCII case-insensitive same-field `Tel.` label followed by a
/// horizontal whitespace gap, a valid 9-digit compact Spanish phone, a single
/// grouping space, and a standalone 5-digit group is narrowly suppressed as a
/// phone+postal lookalike without suppressing unlabelled or ambiguous forms.
///
/// Maximal chains of short digit runs separated by single grouping spaces are
/// treated as a unit:
/// - 13..=19 digits produce one candidate when syntactic guards pass; when a
///   single exterior 1..=3-digit group sits beside a `4-4-4-4` card, the
///   `4-4-4-4` span is preferred and an eligible trailing whole-chain
///   interpretation (e.g., 19-digit `4-4-4-4-3`) is evaluated as a fallback if
///   the preferred `4-4-4-4` span fails Luhn.
/// - 20..=25 digits are rejected with zero candidates and zero Luhn checks.
/// - 26 or more digits require a complete partition into valid Luhn-passing
///   card segments (no partial salvage).
///
/// Single grouping spaces between short digit runs are ambiguous. The detector
/// searches the chain's syntactic DAG iteratively (earliest feasible next
/// boundary recursively) for a complete Luhn-valid partition, so its validated
/// spans may differ from [`find_payment_card_candidates`] when an earlier
/// syntactic split fails Luhn and a later split passes. Every distinct Luhn
/// evaluation charges [`ScanContext::record_candidate`] before checking Luhn,
/// including rejected alternatives and fallbacks, and each candidate edge is
/// evaluated at most once. If the candidate budget expires before a complete
/// partition is confirmed, no findings from the unresolved chain are retained;
/// if the result budget expires while emitting a confirmed partition, earlier
/// emitted spans and prior findings are preserved. Existing decimal, Unicode,
/// alphanumeric-prefix, mixed-separator, and complete mod-97-valid IBAN overlap
/// guards reject invalid spans before Luhn validation.
///
/// Ordinal indicators delimit a chain. An ordinal number (`2ª`) never joins one,
/// and the number after an indicator (`nº1234`) opens one only when the groups
/// that follow it are not a candidate on their own.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PaymentCardDetector;

impl PaymentCardDetector {
    /// Canonical identifier for the payment card detector.
    pub const ID: DetectorId = crate::detector_id!("payment_card");

    /// Default severity assigned to payment card findings.
    pub const SEVERITY: Severity = Severity::Critical;
}

impl Detector for PaymentCardDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        let mut cursor = 0usize;
        while let Some(item) = next_token(input, &mut cursor) {
            match item {
                NextItem::Single(span) => {
                    ctx.record_candidate()?;
                    if card_span_passes_luhn(input, span) {
                        ctx.emit_span(span)?;
                    }
                }
                NextItem::SingleWithFallback(preferred, fallback) => {
                    ctx.record_candidate()?;
                    if card_span_passes_luhn(input, preferred) {
                        ctx.emit_span(preferred)?;
                    } else {
                        ctx.record_candidate()?;
                        if card_span_passes_luhn(input, fallback) {
                            ctx.emit_span(fallback)?;
                        }
                    }
                }
                NextItem::SpaceChain(chain) => {
                    scan_space_chain_with_luhn(input, chain, ctx)?;
                }
            }
        }
        Ok(())
    }
}

/// Validates `digits` with the ISO/IEC 7812 Luhn mod-10 check.
///
/// Accepts two or more ASCII decimal digits and rejects empty, single-digit,
/// non-ASCII or non-digit input.
pub fn luhn_is_valid(digits: &str) -> bool {
    let bytes = digits.as_bytes();
    if bytes.len() < 2 {
        return false;
    }

    let mut sum = 0u32;
    let mut double_digit = false;
    for &byte in bytes.iter().rev() {
        if !luhn_accumulate(&mut sum, &mut double_digit, byte) {
            return false;
        }
    }
    sum == 0
}

/// Lazily locates syntactic payment card candidates in `input` without running Luhn.
///
/// Candidates are non-overlapping half-open UTF-8 byte spans with 13..=19 ASCII
/// digits, a non-zero first digit, and either eligible compact runs or
/// consistently grouped digits using single grouping spaces (`U+0020`,
/// `U+00A0`, `U+202F`) or hyphens. Compact runs of 13 or more digits,
/// consistently hyphen-grouped syntactic card tokens, and exterior
/// slash-connected digit tokens (`<digits>(/<digits>)+`) are treated as
/// independent tokens across a single grouping space in either order with
/// space-grouped chains; hyphen chains are never split internally.
///
/// For a maximal space-grouped chain of short digit runs:
/// - 13..=19 digits yield one preferred syntactic candidate when guards pass
///   (preferring the `4-4-4-4` span when accompanied by a single exterior
///   1..=3-digit group).
/// - 20..=25 digits yield zero candidates.
/// - 26 or more digits yield a complete syntactic partition choosing the
///   earliest feasible next boundary recursively, or zero candidates if no
///   complete partition exists.
///
/// Because single grouping spaces are syntactically ambiguous and this helper
/// is checksum-free, its spans can differ from the validated spans emitted by
/// [`PaymentCardDetector::scan`], which requires every emitted span to pass
/// Luhn and may therefore select a fallback or later feasible split.
/// Independent tokens and single-card chains stream in `O(1)` auxiliary state;
/// only the current overlong space-grouped chain allocates `O(m)` linear state
/// for its `m` groups without recursion or repeated suffix scanning. Boundary,
/// decimal, mixed-separator, and full-IBAN overlap guards reject embedded,
/// overlong, and longer-number substrings.
pub fn find_payment_card_candidates(input: &str) -> impl Iterator<Item = Span> + '_ {
    PaymentCardCandidates::new(input)
}

struct PaymentCardCandidates<'a> {
    input: &'a str,
    cursor: usize,
    pending: Vec<Span>,
}

impl<'a> PaymentCardCandidates<'a> {
    const fn new(input: &'a str) -> Self {
        Self {
            input,
            cursor: 0,
            pending: Vec::new(),
        }
    }
}

impl Iterator for PaymentCardCandidates<'_> {
    type Item = Span;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(span) = self.pending.pop() {
            return Some(span);
        }

        while let Some(item) = next_token(self.input, &mut self.cursor) {
            match item {
                NextItem::Single(span) | NextItem::SingleWithFallback(span, _) => {
                    return Some(span);
                }
                NextItem::SpaceChain(chain) => {
                    let mut spans = syntactic_partition(self.input, &chain);
                    if !spans.is_empty() {
                        spans.reverse();
                        self.pending = spans;
                        return self.pending.pop();
                    }
                }
            }
        }
        None
    }
}

enum NextItem {
    Single(Span),
    SingleWithFallback(Span, Span),
    SpaceChain(SpaceChain),
}

/// Syntactic DAG for one maximal overlong space-grouped chain (`>= 26` digits).
///
/// `adj_mask[i]` stores a 4-bit mask where bit `d` indicates edge
/// `(i, i + MIN_GROUPED_GROUPS + d)` is syntactically valid and can reach
/// `groups.len()` via syntactically valid edges.
struct SpaceChain {
    groups: Vec<(usize, usize)>,
    adj_mask: Vec<u8>,
}

enum SpaceChainOutcome {
    Skip(usize),
    Single(usize, Span),
    SingleWithFallback(usize, Span, Span),
    Partitionable(usize, SpaceChain),
}

fn is_eligible_compact_card(digits: &[u8]) -> bool {
    let len = digits.len();
    match digits.first().copied() {
        Some(b'0') | None => false,
        Some(b'1') => {
            if digits.starts_with(b"1946") {
                matches!(len, 15 | 16 | 18 | 19)
            } else {
                len == 15
            }
        }
        Some(b'2'..=b'9') => (PAYMENT_CARD_MIN_LEN..=PAYMENT_CARD_MAX_LEN).contains(&len),
        _ => false,
    }
}

fn grouping_space_at(input: &str, index: usize) -> Option<usize> {
    let ch = input.get(index..)?.chars().next()?;
    is_grouping_space(ch).then_some(ch.len_utf8())
}

fn digits_start_before(bytes: &[u8], end: usize) -> Option<usize> {
    let mut cursor = end;
    while let Some(prev) = cursor.checked_sub(1) {
        if !bytes.get(prev).is_some_and(u8::is_ascii_digit) {
            break;
        }
        cursor = prev;
    }
    (cursor < end).then_some(cursor)
}

/// Returns the end of a complete slash-delimited digit token starting at
/// `start` (`<digits>(/<digits>)+`) when its exterior right boundary is valid.
///
/// A trailing slash, an attached digit/separator continuation, or an attached
/// alphanumeric character disqualifies the token. Trailing whitespace,
/// end-of-input, a comma or period not followed by a digit, and closing
/// punctuation are allowed.
fn slash_token_end(input: &str, start: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    if !bytes.get(start).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let mut cursor = digit_run_end(bytes, start);
    let mut slash_seen = false;
    while bytes.get(cursor) == Some(&b'/') {
        let next = cursor.checked_add(1)?;
        if !bytes.get(next).is_some_and(u8::is_ascii_digit) {
            return None;
        }
        slash_seen = true;
        cursor = digit_run_end(bytes, next);
    }
    if !slash_seen {
        return None;
    }
    if !has_valid_right_boundary(input, cursor) {
        return None;
    }
    if right_separator_guard(input, cursor)
        .is_some_and(|guard| separator_continues_chain(guard, None))
    {
        return None;
    }
    Some(cursor)
}

/// Returns the start of a complete slash-delimited digit token ending at
/// `end` (`<digits>(/<digits>)+`) when its exterior left boundary is valid.
///
/// A leading slash, an attached digit/separator continuation, or an attached
/// alphanumeric character disqualifies the token.
fn slash_token_start(input: &str, end: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut cursor = digits_start_before(bytes, end)?;
    let mut slash_seen = false;
    while cursor > 0 && bytes.get(cursor - 1) == Some(&b'/') {
        let slash_index = cursor - 1;
        cursor = digits_start_before(bytes, slash_index)?;
        slash_seen = true;
    }
    if !slash_seen {
        return None;
    }
    if !has_valid_left_boundary(input, cursor) {
        return None;
    }
    if left_separator_guard(input, cursor)
        .is_some_and(|guard| separator_continues_chain(guard, None))
    {
        return None;
    }
    Some(cursor)
}

const MAX_SLASH_CARD_DEPTH: u8 = 1;
const SPANISH_PHONE_COMPACT_LEN: usize = 9;
const STANDALONE_POSTAL_LEN: usize = 5;

fn is_valid_expiry_month(bytes: &[u8]) -> bool {
    matches!(bytes, [b'0', b'1'..=b'9'] | [b'1', b'0'..=b'2'])
}

/// Returns the end of a standalone `MM/YY` or `MM/YYYY` expiry token starting
/// at `start` (immediately after `/`).
fn expiry_token_end(input: &str, start: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let month_end = start.checked_add(2)?;
    if !bytes
        .get(start..month_end)
        .is_some_and(is_valid_expiry_month)
    {
        return None;
    }
    if bytes.get(month_end) != Some(&b'/') {
        return None;
    }
    let year_start = month_end.checked_add(1)?;
    let year_end = digit_run_end(bytes, year_start);
    let year_len = year_end - year_start;
    if year_len != 2 && year_len != 4 {
        return None;
    }
    if bytes.get(year_end) == Some(&b'/') {
        return None;
    }
    if !has_valid_right_boundary(input, year_end) {
        return None;
    }
    if right_separator_guard(input, year_end)
        .is_some_and(|guard| separator_continues_chain(guard, None))
    {
        return None;
    }
    Some(year_end)
}

/// Returns the start of a standalone `MM/YY` or `MM/YYYY` expiry token ending
/// at `end` (immediately before `/`).
fn expiry_token_start(input: &str, end: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let year_start = digits_start_before(bytes, end)?;
    let year_len = end - year_start;
    if year_len != 2 && year_len != 4 {
        return None;
    }
    let slash_index = year_start.checked_sub(1)?;
    if bytes.get(slash_index) != Some(&b'/') {
        return None;
    }
    let month_start = digits_start_before(bytes, slash_index)?;
    if slash_index - month_start != 2
        || !bytes
            .get(month_start..slash_index)
            .is_some_and(is_valid_expiry_month)
    {
        return None;
    }
    if month_start > 0 && bytes.get(month_start - 1) == Some(&b'/') {
        return None;
    }
    if !has_valid_left_boundary(input, month_start) {
        return None;
    }
    if left_separator_guard(input, month_start)
        .is_some_and(|guard| separator_continues_chain(guard, None))
    {
        return None;
    }
    Some(month_start)
}

/// Returns the end of a syntactically complete card starting at `start`
/// immediately after `/`.
fn slash_adjacent_card_end_at(input: &str, start: usize, slash_depth: u8) -> Option<usize> {
    let bytes = input.as_bytes();
    let first_end = digit_run_end(bytes, start);
    let first_len = first_end - start;
    if first_len == 0 {
        return None;
    }

    if first_len >= PAYMENT_CARD_MIN_LEN {
        if !bytes
            .get(start..first_end)
            .is_some_and(is_eligible_compact_card)
            || !has_valid_right_boundary(input, first_end)
            || right_separator_guard(input, first_end)
                .is_some_and(|guard| separator_continues_chain(guard, None))
        {
            return None;
        }
        if bytes.get(first_end) == Some(&b'/')
            && first_end
                .checked_add(1)
                .and_then(|idx| bytes.get(idx))
                .is_some_and(u8::is_ascii_digit)
            && !is_valid_slash_right_neighbor_with_depth(input, first_end, slash_depth)
        {
            return None;
        }
        return Some(first_end);
    }

    if let Some(hyphen_end) = hyphen_card_end_at(input, start) {
        if bytes.get(hyphen_end) == Some(&b'/')
            && hyphen_end
                .checked_add(1)
                .and_then(|idx| bytes.get(idx))
                .is_some_and(u8::is_ascii_digit)
            && !is_valid_slash_right_neighbor_with_depth(input, hyphen_end, slash_depth)
        {
            return None;
        }
        return Some(hyphen_end);
    }

    if bytes.get(start) == Some(&b'0') || first_len < MIN_FIRST_GROUP_LEN {
        return None;
    }

    let mut groups = 1usize;
    let mut digits = first_len;
    let mut last_end = first_end;
    let mut stopped_at_independent = false;

    while let Some(sep_len) = grouping_space_at(input, last_end) {
        let Some(group_start) = last_end.checked_add(sep_len) else {
            break;
        };
        if !bytes.get(group_start).is_some_and(u8::is_ascii_digit) {
            break;
        }
        let group_end = digit_run_end(bytes, group_start);
        let group_len = group_end - group_start;
        let completes_slash_card = bytes.get(group_end) == Some(&b'/')
            && digits < PAYMENT_CARD_MIN_LEN
            && (PAYMENT_CARD_MIN_LEN..=PAYMENT_CARD_MAX_LEN)
                .contains(&digits.saturating_add(group_len))
            && (MIN_GROUPED_GROUPS..=MAX_GROUPED_GROUPS).contains(&groups.saturating_add(1))
            && is_valid_slash_right_neighbor_with_depth(input, group_end, slash_depth);
        if !completes_slash_card && is_independent_token_after_space(input, group_start) {
            stopped_at_independent = true;
            break;
        }
        digits = digits.saturating_add(group_len);
        groups = groups.saturating_add(1);
        if groups > MAX_GROUPED_GROUPS || digits > PAYMENT_CARD_MAX_LEN {
            return None;
        }
        last_end = group_end;
    }

    if !(MIN_GROUPED_GROUPS..=MAX_GROUPED_GROUPS).contains(&groups)
        || !(PAYMENT_CARD_MIN_LEN..=PAYMENT_CARD_MAX_LEN).contains(&digits)
    {
        return None;
    }

    let right_ok = stopped_at_independent
        || (has_valid_right_boundary(input, last_end)
            && !right_separator_guard(input, last_end)
                .is_some_and(|guard| separator_continues_chain(guard, Some(b' ')))
            && (bytes.get(last_end) != Some(&b'/')
                || !last_end
                    .checked_add(1)
                    .and_then(|idx| bytes.get(idx))
                    .is_some_and(u8::is_ascii_digit)
                || is_valid_slash_right_neighbor_with_depth(input, last_end, slash_depth)));
    right_ok.then_some(last_end)
}

/// Returns the start of a syntactically complete card ending at `end`
/// immediately before `/`.
fn slash_adjacent_card_start_before(input: &str, end: usize, slash_depth: u8) -> Option<usize> {
    let bytes = input.as_bytes();
    let tail_start = digits_start_before(bytes, end)?;
    let tail_len = end - tail_start;

    if tail_len >= PAYMENT_CARD_MIN_LEN {
        if !bytes
            .get(tail_start..end)
            .is_some_and(is_eligible_compact_card)
            || !has_valid_left_boundary(input, tail_start)
            || left_separator_guard(input, tail_start)
                .is_some_and(|guard| separator_continues_chain(guard, None))
        {
            return None;
        }
        if tail_start >= 2
            && bytes.get(tail_start - 1) == Some(&b'/')
            && bytes.get(tail_start - 2).is_some_and(u8::is_ascii_digit)
            && !is_valid_slash_left_neighbor_with_depth(input, tail_start - 1, slash_depth)
        {
            return None;
        }
        return Some(tail_start);
    }

    if let Some(hyphen_start) = hyphen_card_start_before(input, end) {
        if hyphen_start >= 2
            && bytes.get(hyphen_start - 1) == Some(&b'/')
            && bytes.get(hyphen_start - 2).is_some_and(u8::is_ascii_digit)
            && !is_valid_slash_left_neighbor_with_depth(input, hyphen_start - 1, slash_depth)
        {
            return None;
        }
        return Some(hyphen_start);
    }

    let mut cursor = end;
    let mut digits = 0usize;
    let mut groups = 0usize;
    let mut first_len;
    let mut stopped_at_independent = false;

    loop {
        let group_start = digits_start_before(bytes, cursor)?;
        let group_len = cursor - group_start;
        if group_len >= PAYMENT_CARD_MIN_LEN {
            return None;
        }
        digits = digits.saturating_add(group_len);
        groups = groups.saturating_add(1);
        if groups > MAX_GROUPED_GROUPS || digits > PAYMENT_CARD_MAX_LEN {
            return None;
        }
        first_len = group_len;
        cursor = group_start;

        let Some((space_index, space_char)) = input
            .get(..cursor)
            .and_then(|head| head.char_indices().next_back())
        else {
            break;
        };
        if !is_grouping_space(space_char) {
            break;
        }
        if !space_index
            .checked_sub(1)
            .and_then(|idx| bytes.get(idx))
            .is_some_and(u8::is_ascii_digit)
        {
            break;
        }
        let completes_left_slash_card =
            digits_start_before(bytes, space_index).is_some_and(|prev_start| {
                let prev_len = space_index - prev_start;
                prev_start >= 2
                    && bytes.get(prev_start - 1) == Some(&b'/')
                    && bytes.get(prev_start - 2).is_some_and(u8::is_ascii_digit)
                    && digits < PAYMENT_CARD_MIN_LEN
                    && (PAYMENT_CARD_MIN_LEN..=PAYMENT_CARD_MAX_LEN)
                        .contains(&digits.saturating_add(prev_len))
                    && (MIN_GROUPED_GROUPS..=MAX_GROUPED_GROUPS).contains(&groups.saturating_add(1))
                    && is_valid_slash_left_neighbor_with_depth(input, prev_start - 1, slash_depth)
            });
        if !completes_left_slash_card && is_independent_token_ending_at(input, space_index) {
            stopped_at_independent = true;
            break;
        }
        if left_separator_guard(input, cursor).is_none() {
            break;
        }
        cursor = space_index;
    }

    if bytes.get(cursor) == Some(&b'0')
        || first_len < MIN_FIRST_GROUP_LEN
        || !(MIN_GROUPED_GROUPS..=MAX_GROUPED_GROUPS).contains(&groups)
        || !(PAYMENT_CARD_MIN_LEN..=PAYMENT_CARD_MAX_LEN).contains(&digits)
    {
        return None;
    }
    if !has_valid_left_boundary(input, cursor) {
        return None;
    }
    if !stopped_at_independent && left_space_guard_blocks(input, cursor) {
        return None;
    }
    if cursor >= 2
        && bytes.get(cursor - 1) == Some(&b'/')
        && bytes.get(cursor - 2).is_some_and(u8::is_ascii_digit)
        && !is_valid_slash_left_neighbor_with_depth(input, cursor - 1, slash_depth)
    {
        return None;
    }
    Some(cursor)
}

fn is_valid_slash_right_neighbor_with_depth(
    input: &str,
    slash_pos: usize,
    slash_depth: u8,
) -> bool {
    if slash_depth == 0 {
        return true;
    }
    let Some(next) = slash_pos.checked_add(1) else {
        return false;
    };
    expiry_token_end(input, next).is_some()
        || slash_adjacent_card_end_at(input, next, slash_depth - 1).is_some()
}

fn is_valid_slash_right_neighbor(input: &str, slash_pos: usize) -> bool {
    let Some(next) = slash_pos.checked_add(1) else {
        return false;
    };
    expiry_token_end(input, next).is_some()
        || slash_adjacent_card_end_at(input, next, MAX_SLASH_CARD_DEPTH).is_some()
}

fn is_valid_slash_left_neighbor_with_depth(input: &str, slash_pos: usize, slash_depth: u8) -> bool {
    if slash_depth == 0 {
        return true;
    }
    expiry_token_start(input, slash_pos).is_some()
        || slash_adjacent_card_start_before(input, slash_pos, slash_depth - 1).is_some()
}

fn is_valid_slash_left_neighbor(input: &str, slash_pos: usize) -> bool {
    expiry_token_start(input, slash_pos).is_some()
        || slash_adjacent_card_start_before(input, slash_pos, MAX_SLASH_CARD_DEPTH).is_some()
}

fn is_horizontal_gap_char(ch: char) -> bool {
    ch.is_whitespace()
        && !matches!(
            ch,
            '\n' | '\r' | '\u{000B}' | '\u{000C}' | '\u{0085}' | '\u{2028}' | '\u{2029}'
        )
}

/// Narrowly suppresses a 2-group space-separated `9 + 5` card lookalike when
/// immediately preceded in the same line/field by a standalone ASCII
/// case-insensitive `Tel.` label and a horizontal whitespace gap, where the
/// first group is a valid compact Spanish phone (`[6-9][0-9]{8}`) and the
/// second is a standalone 5-digit group.
fn is_labelled_tel_phone_and_postal_card(
    input: &str,
    first_group: (usize, usize),
    second_group: (usize, usize),
) -> bool {
    let bytes = input.as_bytes();
    if first_group.1 - first_group.0 != SPANISH_PHONE_COMPACT_LEN
        || second_group.1 - second_group.0 != STANDALONE_POSTAL_LEN
    {
        return false;
    }
    if !bytes
        .get(first_group.0)
        .is_some_and(|byte| matches!(*byte, b'6'..=b'9'))
    {
        return false;
    }
    if bytes.get(second_group.1) == Some(&b'/') {
        return false;
    }

    let Some(before_phone) = input.get(..first_group.0) else {
        return false;
    };
    let mut label_end = first_group.0;
    for (idx, ch) in before_phone.char_indices().rev() {
        if is_horizontal_gap_char(ch) {
            label_end = idx;
        } else {
            break;
        }
    }
    if label_end == first_group.0 {
        return false;
    }

    let Some(label_start) = label_end.checked_sub(4) else {
        return false;
    };
    if !bytes
        .get(label_start..label_end)
        .is_some_and(|slice| slice.eq_ignore_ascii_case(b"tel."))
    {
        return false;
    }
    input.get(..label_start).is_some_and(|head| {
        head.chars()
            .next_back()
            .is_none_or(|ch| !ch.is_alphanumeric() && ch != '_')
    })
}

fn is_four_group_card(groups: &[(usize, usize); 4]) -> bool {
    groups.iter().all(|&(start, end)| end - start == 4)
}

fn next_token(input: &str, cursor: &mut usize) -> Option<NextItem> {
    let bytes = input.as_bytes();
    loop {
        let mut start = *cursor;
        while let Some(&byte) = bytes.get(start) {
            if byte.is_ascii_digit() {
                break;
            }
            start += 1;
        }
        if start >= bytes.len() {
            *cursor = bytes.len();
            return None;
        }

        let run_end = digit_run_end(bytes, start);
        let first_len = run_end - start;

        // Compact card-length (or longer) digit run: independent whitespace token.
        if first_len >= PAYMENT_CARD_MIN_LEN {
            *cursor = run_end;
            if bytes
                .get(start..run_end)
                .is_some_and(is_eligible_compact_card)
                && let Some(span) = validate_candidate(input, start, run_end, None)
            {
                return Some(NextItem::Single(span));
            }
            continue;
        }

        // Preserve alphanumeric prefixes like `INV12 4532...` or `ID1-4532-...`
        // by skipping only the attached digit tail. After an ordinal indicator,
        // `nº1234 4532...` is skipped too, but `Nº4532...` opens the card.
        if !has_valid_left_boundary(input, start)
            || (follows_ordinal_indicator(input, start)
                && !opens_grouped_candidate(input, start, run_end))
        {
            *cursor = run_end;
            continue;
        }

        let Some(separator_char) = input.get(run_end..).and_then(|tail| tail.chars().next()) else {
            *cursor = run_end;
            return None;
        };

        if separator_char == '-' {
            let next_is_digit = run_end
                .checked_add(1)
                .and_then(|idx| bytes.get(idx))
                .is_some_and(u8::is_ascii_digit);
            if !next_is_digit {
                *cursor = run_end;
                continue;
            }
            let (chain_end, span) = scan_hyphen_chain(input, start, run_end);
            *cursor = chain_end;
            if let Some(span) = span {
                return Some(NextItem::Single(span));
            }
            continue;
        }

        if !is_grouping_space(separator_char) {
            *cursor = run_end;
            continue;
        }

        let Some(next_start) = run_end.checked_add(separator_char.len_utf8()) else {
            *cursor = run_end;
            return None;
        };
        if !bytes.get(next_start).is_some_and(u8::is_ascii_digit) {
            *cursor = run_end;
            continue;
        }

        // Exclude exterior left-slash-connected digit groups (e.g., `12/28 A`,
        // `24/12/2026 A`, `12/CARD`, `12.5/CARD`) unless `/` separates this
        // space-grouped card from a valid attached expiry or adjacent card.
        let attached_digit_slash_left = first_len >= MIN_FIRST_GROUP_LEN
            && start >= 2
            && bytes.get(start - 1) == Some(&b'/')
            && bytes.get(start - 2).is_some_and(u8::is_ascii_digit);
        if attached_digit_slash_left {
            let valid_slash_boundary = is_valid_slash_left_neighbor(input, start - 1)
                && slash_adjacent_card_end_at(input, start, MAX_SLASH_CARD_DEPTH).is_some();
            if !valid_slash_boundary {
                *cursor = run_end;
                continue;
            }
        } else if slash_token_start(input, run_end).is_some() {
            *cursor = run_end;
            continue;
        }

        if is_independent_token_after_space(input, next_start) {
            *cursor = run_end;
            continue;
        }

        match scan_space_chain(input, start, run_end) {
            SpaceChainOutcome::Skip(chain_end) => {
                *cursor = chain_end;
            }
            SpaceChainOutcome::Single(chain_end, span) => {
                *cursor = chain_end;
                return Some(NextItem::Single(span));
            }
            SpaceChainOutcome::SingleWithFallback(chain_end, preferred, fallback) => {
                *cursor = chain_end;
                return Some(NextItem::SingleWithFallback(preferred, fallback));
            }
            SpaceChainOutcome::Partitionable(chain_end, chain) => {
                *cursor = chain_end;
                return Some(NextItem::SpaceChain(chain));
            }
        }
    }
}

fn digit_run_end(bytes: &[u8], start: usize) -> usize {
    let mut cursor = start;
    while let Some(&byte) = bytes.get(cursor) {
        if !byte.is_ascii_digit() {
            break;
        }
        cursor += 1;
    }
    cursor
}

/// Returns whether the digit run at `start` is the first group of a candidate
/// and the groups after it are not a candidate on their own.
fn opens_grouped_candidate(input: &str, start: usize, run_end: usize) -> bool {
    let next_start = run_end + 1;
    let next_end = digit_run_end(input.as_bytes(), next_start);
    is_grouped_candidate(input, start, run_end)
        && !is_grouped_candidate(input, next_start, next_end)
}

fn is_grouped_candidate(input: &str, start: usize, first_end: usize) -> bool {
    match input.as_bytes().get(first_end) {
        Some(b'-') => scan_hyphen_chain(input, start, first_end).1.is_some(),
        Some(b' ') => !matches!(
            scan_space_chain(input, start, first_end),
            SpaceChainOutcome::Skip(_)
        ),
        _ => false,
    }
}

fn is_ordinal_number(input: &str, start: usize, end: usize) -> bool {
    end - start <= MAX_ORDINAL_NUMBER_LEN && precedes_ordinal_indicator(input, end)
}

fn scan_hyphen_chain(input: &str, start: usize, first_end: usize) -> (usize, Option<Span>) {
    let bytes = input.as_bytes();
    let first_len = first_end - start;
    let mut cursor = first_end;
    let mut digits = first_len;
    let mut groups = 1usize;

    while bytes.get(cursor) == Some(&b'-')
        && cursor
            .checked_add(1)
            .and_then(|idx| bytes.get(idx))
            .is_some_and(u8::is_ascii_digit)
    {
        let group_start = cursor + 1;
        let group_end = digit_run_end(bytes, group_start);
        if is_ordinal_number(input, group_start, group_end) {
            break;
        }
        digits = digits.saturating_add(group_end - group_start);
        groups = groups.saturating_add(1);
        cursor = group_end;
    }

    let shape_ok = bytes.get(start) != Some(&b'0')
        && first_len >= MIN_FIRST_GROUP_LEN
        && (MIN_GROUPED_GROUPS..=MAX_GROUPED_GROUPS).contains(&groups)
        && (PAYMENT_CARD_MIN_LEN..=PAYMENT_CARD_MAX_LEN).contains(&digits);
    let span = shape_ok
        .then(|| validate_candidate(input, start, cursor, Some(b'-')))
        .flatten();
    (cursor, span)
}

fn scan_space_chain(input: &str, first_start: usize, first_end: usize) -> SpaceChainOutcome {
    let bytes = input.as_bytes();
    let first_len = first_end - first_start;
    let left_ok = !left_space_guard_blocks(input, first_start);
    let first_eligible =
        left_ok && bytes.get(first_start) != Some(&b'0') && first_len >= MIN_FIRST_GROUP_LEN;
    let may_have_leading_exterior = left_ok && (1..MIN_FIRST_GROUP_LEN).contains(&first_len);

    let mut fixed_groups = [(0usize, 0usize); MAX_GROUPED_GROUPS];
    fixed_groups[0] = (first_start, first_end);
    let mut heap_groups: Option<Vec<(usize, usize)>> = None;
    let mut group_count = 1usize;
    let mut total_digits = first_len;
    let mut last_end = first_end;
    let mut stopped_at_independent = false;

    while let Some(sep_len) = grouping_space_at(input, last_end) {
        let Some(group_start) = last_end.checked_add(sep_len) else {
            break;
        };
        if !bytes.get(group_start).is_some_and(u8::is_ascii_digit) {
            break;
        }
        let group_end = digit_run_end(bytes, group_start);
        if is_ordinal_number(input, group_start, group_end) {
            stopped_at_independent = true;
            break;
        }
        let group_len = group_end - group_start;
        let completes_slash_card = bytes.get(group_end) == Some(&b'/')
            && first_eligible
            && total_digits < PAYMENT_CARD_MIN_LEN
            && (PAYMENT_CARD_MIN_LEN..=PAYMENT_CARD_MAX_LEN)
                .contains(&total_digits.saturating_add(group_len))
            && (MIN_GROUPED_GROUPS..=MAX_GROUPED_GROUPS).contains(&group_count.saturating_add(1))
            && is_valid_slash_right_neighbor(input, group_end);
        if !completes_slash_card && is_independent_token_after_space(input, group_start) {
            stopped_at_independent = true;
            break;
        }
        total_digits = total_digits.saturating_add(group_len);
        last_end = group_end;

        if first_eligible || may_have_leading_exterior {
            if let Some(groups) = heap_groups.as_mut() {
                groups.push((group_start, group_end));
            } else if let Some(slot) = fixed_groups.get_mut(group_count) {
                *slot = (group_start, group_end);
            } else if first_eligible {
                let mut groups = Vec::with_capacity(MAX_GROUPED_GROUPS + 1);
                groups.extend_from_slice(&fixed_groups);
                groups.push((group_start, group_end));
                heap_groups = Some(groups);
            }
        }
        group_count = group_count.saturating_add(1);
    }

    if (!first_eligible && !may_have_leading_exterior) || total_digits < PAYMENT_CARD_MIN_LEN {
        return SpaceChainOutcome::Skip(last_end);
    }

    let right_slash_ok = stopped_at_independent
        || bytes.get(last_end) != Some(&b'/')
        || !last_end
            .checked_add(1)
            .and_then(|idx| bytes.get(idx))
            .is_some_and(u8::is_ascii_digit)
        || is_valid_slash_right_neighbor(input, last_end);
    let right_ok = stopped_at_independent
        || (has_valid_right_boundary(input, last_end)
            && !right_separator_guard(input, last_end)
                .is_some_and(|guard| separator_continues_chain(guard, Some(b' '))));
    if !right_ok {
        return SpaceChainOutcome::Skip(last_end);
    }

    if !first_eligible {
        if right_slash_ok
            && total_digits <= PAYMENT_CARD_MAX_LEN
            && group_count == MAX_GROUPED_GROUPS
        {
            let [_, g1, g2, g3, g4] = fixed_groups;
            if is_four_group_card(&[g1, g2, g3, g4])
                && bytes.get(g1.0) != Some(&b'0')
                && !overlaps_valid_iban(input, g1.0, g4.1)
                && let Ok(span) = Span::new(input, g1.0, g4.1)
            {
                return SpaceChainOutcome::Single(last_end, span);
            }
        }
        return SpaceChainOutcome::Skip(last_end);
    }

    if total_digits <= PAYMENT_CARD_MAX_LEN {
        if !(MIN_GROUPED_GROUPS..=MAX_GROUPED_GROUPS).contains(&group_count) {
            return SpaceChainOutcome::Skip(last_end);
        }
        if group_count == MAX_GROUPED_GROUPS {
            let [g0, g1, g2, g3, g4] = fixed_groups;
            if is_four_group_card(&[g0, g1, g2, g3])
                && (1..MIN_FIRST_GROUP_LEN).contains(&(g4.1 - g4.0))
            {
                let preferred = (!overlaps_valid_iban(input, g0.0, g3.1))
                    .then(|| Span::new(input, g0.0, g3.1).ok())
                    .flatten();
                let fallback = (right_slash_ok
                    && !overlaps_valid_iban(input, first_start, last_end))
                .then(|| Span::new(input, first_start, last_end).ok())
                .flatten();
                return match (preferred, fallback) {
                    (Some(preferred), Some(fallback)) => {
                        SpaceChainOutcome::SingleWithFallback(last_end, preferred, fallback)
                    }
                    (Some(span), None) | (None, Some(span)) => {
                        SpaceChainOutcome::Single(last_end, span)
                    }
                    (None, None) => SpaceChainOutcome::Skip(last_end),
                };
            }
        }
        if !right_slash_ok {
            return SpaceChainOutcome::Skip(last_end);
        }
        if group_count == 2
            && is_labelled_tel_phone_and_postal_card(input, fixed_groups[0], fixed_groups[1])
        {
            return SpaceChainOutcome::Skip(last_end);
        }
        if overlaps_valid_iban(input, first_start, last_end) {
            return SpaceChainOutcome::Skip(last_end);
        }
        return match Span::new(input, first_start, last_end) {
            Ok(span) => SpaceChainOutcome::Single(last_end, span),
            Err(_) => SpaceChainOutcome::Skip(last_end),
        };
    }

    if !right_slash_ok {
        return SpaceChainOutcome::Skip(last_end);
    }

    // 20..=25 grouped digits can neither form one card (<= 19) nor partition
    // into at least two cards (>= 26).
    if total_digits < MIN_OVERLONG_PARTITION_DIGITS {
        return SpaceChainOutcome::Skip(last_end);
    }

    let groups = match heap_groups {
        Some(groups) => groups,
        None => fixed_groups
            .get(..group_count)
            .map(<[(usize, usize)]>::to_vec)
            .unwrap_or_default(),
    };
    match build_space_chain(input, groups) {
        Some(chain) => SpaceChainOutcome::Partitionable(last_end, chain),
        None => SpaceChainOutcome::Skip(last_end),
    }
}

fn build_space_chain(input: &str, groups: Vec<(usize, usize)>) -> Option<SpaceChain> {
    let bytes = input.as_bytes();
    let m = groups.len();
    let chain_start = groups.first().map(|&(start, _)| start)?;

    let mut prefix_digits = Vec::with_capacity(m.saturating_add(1));
    prefix_digits.push(0usize);
    let mut running = 0usize;
    for &(start, end) in &groups {
        running = running.saturating_add(end - start);
        prefix_digits.push(running);
    }

    let mut adj_mask = vec![0u8; m];
    for i in (0..m).rev() {
        let &(g_start, g_end) = groups.get(i)?;
        if bytes.get(g_start) == Some(&b'0') || g_end - g_start < MIN_FIRST_GROUP_LEN {
            continue;
        }
        let start_digits = *prefix_digits.get(i)?;
        // Every character in the chain is an ASCII digit or grouping space, so
        // any valid IBAN overlapping `groups[i..j]` must begin before `chain_start`.
        let check_iban = g_start.saturating_sub(chain_start) < IBAN_MAX_RAW_LEN;
        let mut mask = 0u8;

        for offset in 0usize..MAX_EDGE_OFFSET_COUNT {
            let j = i.saturating_add(MIN_GROUPED_GROUPS).saturating_add(offset);
            if j > m {
                break;
            }
            let digits = prefix_digits.get(j)?.saturating_sub(start_digits);
            if digits < PAYMENT_CARD_MIN_LEN {
                continue;
            }
            if digits > PAYMENT_CARD_MAX_LEN {
                break;
            }
            let target_can_reach = j == m || adj_mask.get(j).copied().unwrap_or(0) != 0;
            if !target_can_reach {
                continue;
            }
            let &(_, seg_end) = j.checked_sub(1).and_then(|idx| groups.get(idx))?;
            if check_iban && overlaps_valid_iban(input, g_start, seg_end) {
                continue;
            }
            mask |= 1u8 << offset;
        }

        if let Some(slot) = adj_mask.get_mut(i) {
            *slot = mask;
        }
    }

    if adj_mask.first().copied().unwrap_or(0) == 0 {
        return None;
    }
    Some(SpaceChain { groups, adj_mask })
}

fn lowest_set_offset(mask: u8) -> Option<usize> {
    (0usize..MAX_EDGE_OFFSET_COUNT).find(|&offset| (mask & (1u8 << offset)) != 0)
}

fn syntactic_partition(input: &str, chain: &SpaceChain) -> Vec<Span> {
    let mut spans = Vec::new();
    let m = chain.groups.len();
    let mut current = 0usize;

    while current < m {
        let mask = chain.adj_mask.get(current).copied().unwrap_or(0);
        let Some(offset) = lowest_set_offset(mask) else {
            break;
        };
        let next = current
            .saturating_add(MIN_GROUPED_GROUPS)
            .saturating_add(offset);
        let Some(&(start, _)) = chain.groups.get(current) else {
            break;
        };
        let Some(&(_, end)) = next.checked_sub(1).and_then(|idx| chain.groups.get(idx)) else {
            break;
        };
        if let Ok(span) = Span::new(input, start, end) {
            spans.push(span);
        }
        current = next;
    }
    spans
}

fn scan_space_chain_with_luhn(
    input: &str,
    mut chain: SpaceChain,
    ctx: &mut ScanContext<'_>,
) -> Result<(), ScanStop> {
    let m = chain.groups.len();
    let mut path: Vec<(usize, Span)> = Vec::new();
    let mut current = 0usize;

    loop {
        if current == m {
            for (_, span) in path {
                ctx.emit_span(span)?;
            }
            return Ok(());
        }

        let mask = chain.adj_mask.get(current).copied().unwrap_or(0);
        let Some(offset) = lowest_set_offset(mask) else {
            // Every feasible outgoing edge from `current` is exhausted; leaving
            // `adj_mask[current] == 0` permanently prunes this node so later
            // converging paths never re-evaluate its suffix.
            if let Some((prev, _)) = path.pop() {
                current = prev;
                continue;
            }
            return Ok(());
        };
        if let Some(slot) = chain.adj_mask.get_mut(current) {
            *slot &= !(1u8 << offset);
        }

        let next = current
            .saturating_add(MIN_GROUPED_GROUPS)
            .saturating_add(offset);
        if next != m && chain.adj_mask.get(next).copied().unwrap_or(0) == 0 {
            continue;
        }

        let Some(&(start, _)) = chain.groups.get(current) else {
            return Ok(());
        };
        let Some(&(_, end)) = next.checked_sub(1).and_then(|idx| chain.groups.get(idx)) else {
            return Ok(());
        };
        let span = Span::new(input, start, end)?;
        // Charge every distinct Luhn evaluation before checking Luhn, including
        // alternatives rejected during backtracking.
        ctx.record_candidate()?;
        if !card_span_passes_luhn(input, span) {
            continue;
        }

        path.push((current, span));
        current = next;
    }
}

fn is_independent_token_after_space(input: &str, start: usize) -> bool {
    let bytes = input.as_bytes();
    let end = digit_run_end(bytes, start);
    compact_run_is_independent(input, start, end)
        || hyphen_card_end_at(input, start).is_some()
        || slash_token_end(input, start).is_some()
}

fn is_independent_token_ending_at(input: &str, end: usize) -> bool {
    let Some(prefix) = input.get(..end) else {
        return false;
    };
    let bytes = prefix.as_bytes();
    let digits = bytes
        .iter()
        .rev()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let start = end - digits;
    compact_run_is_independent(input, start, end)
        || slash_token_start(input, end).is_some()
        || hyphen_card_start_before(input, end).is_some()
}

fn compact_run_is_independent(input: &str, start: usize, end: usize) -> bool {
    end - start >= PAYMENT_CARD_MIN_LEN
        && !left_separator_guard(input, start)
            .is_some_and(|guard| separator_continues_chain(guard, None))
        && !right_separator_guard(input, end)
            .is_some_and(|guard| separator_continues_chain(guard, None))
}

fn hyphen_card_end_at(input: &str, start: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    if bytes.get(start) == Some(&b'0') {
        return None;
    }
    let first_end = digit_run_end(bytes, start);
    let first_len = first_end - start;
    if !(MIN_FIRST_GROUP_LEN..PAYMENT_CARD_MIN_LEN).contains(&first_len) {
        return None;
    }
    if bytes.get(first_end) != Some(&b'-')
        || !first_end
            .checked_add(1)
            .and_then(|idx| bytes.get(idx))
            .is_some_and(u8::is_ascii_digit)
    {
        return None;
    }

    let mut cursor = first_end;
    let mut digits = first_len;
    let mut groups = 1usize;
    while bytes.get(cursor) == Some(&b'-')
        && cursor
            .checked_add(1)
            .and_then(|idx| bytes.get(idx))
            .is_some_and(u8::is_ascii_digit)
    {
        if groups >= MAX_GROUPED_GROUPS {
            return None;
        }
        let group_start = cursor + 1;
        let max_group_len = PAYMENT_CARD_MAX_LEN.saturating_sub(digits);
        let mut group_end = group_start;
        let mut group_len = 0usize;
        while bytes.get(group_end).is_some_and(u8::is_ascii_digit) {
            group_len += 1;
            if group_len > max_group_len {
                return None;
            }
            group_end += 1;
        }
        digits = digits.saturating_add(group_len);
        groups += 1;
        cursor = group_end;
    }

    if !(MIN_GROUPED_GROUPS..=MAX_GROUPED_GROUPS).contains(&groups)
        || !(PAYMENT_CARD_MIN_LEN..=PAYMENT_CARD_MAX_LEN).contains(&digits)
    {
        return None;
    }
    if !has_valid_left_boundary(input, start) || !has_valid_right_boundary(input, cursor) {
        return None;
    }
    if left_separator_guard(input, start)
        .is_some_and(|guard| separator_continues_chain(guard, Some(b'-')))
        || right_separator_guard(input, cursor)
            .is_some_and(|guard| separator_continues_chain(guard, Some(b'-')))
    {
        return None;
    }
    Some(cursor)
}

fn hyphen_card_start_before(input: &str, end: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut cursor = end;
    let mut digits = 0usize;
    let mut groups = 0usize;
    let mut first_len;

    loop {
        if groups >= MAX_GROUPED_GROUPS {
            return None;
        }
        let max_group_len = PAYMENT_CARD_MAX_LEN.saturating_sub(digits);
        let mut group_start = cursor;
        let mut group_len = 0usize;
        while let Some(prev) = group_start.checked_sub(1) {
            if !bytes.get(prev).is_some_and(u8::is_ascii_digit) {
                break;
            }
            group_len += 1;
            if group_len > max_group_len {
                return None;
            }
            group_start = prev;
        }
        if group_len == 0 {
            return None;
        }
        digits = digits.saturating_add(group_len);
        groups += 1;
        first_len = group_len;
        cursor = group_start;

        let Some(sep_idx) = cursor.checked_sub(1) else {
            break;
        };
        if bytes.get(sep_idx) == Some(&b'-')
            && sep_idx
                .checked_sub(1)
                .and_then(|idx| bytes.get(idx))
                .is_some_and(u8::is_ascii_digit)
            && left_separator_guard(input, cursor) == Some(b'-')
        {
            cursor = sep_idx;
            continue;
        }
        break;
    }

    if bytes.get(cursor) == Some(&b'0')
        || !(MIN_FIRST_GROUP_LEN..PAYMENT_CARD_MIN_LEN).contains(&first_len)
        || !(MIN_GROUPED_GROUPS..=MAX_GROUPED_GROUPS).contains(&groups)
        || !(PAYMENT_CARD_MIN_LEN..=PAYMENT_CARD_MAX_LEN).contains(&digits)
    {
        return None;
    }
    if !has_valid_left_boundary(input, cursor) || !has_valid_right_boundary(input, end) {
        return None;
    }
    if left_separator_guard(input, cursor)
        .is_some_and(|guard| separator_continues_chain(guard, Some(b'-')))
        || right_separator_guard(input, end)
            .is_some_and(|guard| separator_continues_chain(guard, Some(b'-')))
    {
        return None;
    }
    Some(cursor)
}

fn left_space_guard_blocks(input: &str, start: usize) -> bool {
    let Some(guard) = left_separator_guard(input, start) else {
        return false;
    };
    if !separator_continues_chain(guard, Some(b' ')) {
        return false;
    }
    if guard != b' ' {
        return true;
    }
    let Some((space_index, space_char)) = input
        .get(..start)
        .and_then(|head| head.char_indices().next_back())
    else {
        return true;
    };
    if !is_grouping_space(space_char) {
        return true;
    }
    !is_independent_token_ending_at(input, space_index)
}

fn validate_candidate(
    input: &str,
    start: usize,
    end: usize,
    separator: Option<u8>,
) -> Option<Span> {
    let bytes = input.as_bytes();
    if bytes.get(start) == Some(&b'0') {
        return None;
    }
    if overlaps_valid_iban(input, start, end) {
        return None;
    }

    if !has_valid_left_boundary(input, start) || !has_valid_right_boundary(input, end) {
        return None;
    }

    if let Some(guard) = left_separator_guard(input, start)
        && separator_continues_chain(guard, separator)
    {
        return None;
    }
    if let Some(guard) = right_separator_guard(input, end)
        && separator_continues_chain(guard, separator)
    {
        return None;
    }

    Span::new(input, start, end).ok()
}

fn overlaps_valid_iban(input: &str, card_start: usize, card_end: usize) -> bool {
    let Some(window_start) = iban_window_start(input, card_start) else {
        return false;
    };
    let window_end_limit = card_end
        .saturating_add(IBAN_MAX_RAW_LEN.saturating_mul(2))
        .saturating_add(IBAN_WINDOW_TRAILING_CONTEXT)
        .min(input.len());
    let window_end = ceil_char_boundary(input, window_end_limit);
    let Some(window) = input.get(window_start..window_end) else {
        return false;
    };

    let mut pending: Option<(usize, usize)> = None;
    for candidate in find_iban_candidates(window) {
        let span = candidate.span();
        let (Some(abs_start), Some(abs_end)) = (
            window_start.checked_add(span.start()),
            window_start.checked_add(span.end()),
        ) else {
            continue;
        };
        if let Some((prev_start, prev_end)) = pending
            && abs_start >= prev_end
        {
            if prev_end > card_start && prev_start < card_end {
                return true;
            }
            pending = None;
        }
        if !has_valid_left_boundary(input, abs_start) || !has_valid_right_boundary(input, abs_end) {
            continue;
        }
        if iban_mod97_is_valid(candidate.normalized()) {
            pending = Some((abs_start, abs_end));
        }
    }
    if let Some((prev_start, prev_end)) = pending
        && prev_end > card_start
        && prev_start < card_end
    {
        return true;
    }
    false
}

fn iban_window_start(input: &str, card_start: usize) -> Option<usize> {
    let lower = floor_char_boundary(input, card_start.saturating_sub(IBAN_MAX_RAW_LEN));
    let upper = card_start.saturating_add(1).min(input.len());
    let mut index = lower;
    while index < upper {
        let ch = input.get(index..)?.chars().next()?;
        if !ch.is_alphanumeric() || has_valid_left_boundary(input, index) {
            return Some(index);
        }
        index = index.checked_add(ch.len_utf8())?;
    }
    None
}

fn floor_char_boundary(input: &str, mut index: usize) -> usize {
    index = index.min(input.len());
    while index > 0 && !input.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn ceil_char_boundary(input: &str, mut index: usize) -> usize {
    index = index.min(input.len());
    while index < input.len() && !input.is_char_boundary(index) {
        index += 1;
    }
    index
}

fn left_separator_guard(input: &str, start: usize) -> Option<u8> {
    let bytes = input.as_bytes();
    let prefix = input.get(..start)?;
    let (separator_index, separator_char) = prefix.char_indices().next_back()?;
    let separator = match separator_char {
        ' ' | '\u{00A0}' | '\u{202F}' => b' ',
        '-' => b'-',
        '.' => b'.',
        ',' => b',',
        _ => return None,
    };
    let mut cursor = separator_index.checked_sub(1)?;
    if !bytes.get(cursor).is_some_and(|byte| byte.is_ascii_digit()) {
        return None;
    }

    let mut scanned = 0usize;
    while scanned < MAX_LEFT_CHAIN_SCAN {
        let byte = *bytes.get(cursor)?;
        if !byte.is_ascii_digit() {
            let ch = input.get(..cursor.checked_add(1)?)?.chars().next_back()?;
            return if ch.is_alphanumeric() {
                None
            } else {
                Some(separator)
            };
        }
        if cursor == 0 {
            return Some(separator);
        }
        cursor -= 1;
        scanned += 1;
    }
    Some(separator)
}

fn right_separator_guard(input: &str, end: usize) -> Option<u8> {
    if precedes_ordinal_number(input, end) {
        return None;
    }
    let mut chars = input.get(end..)?.chars();
    let separator = match chars.next()? {
        ' ' | '\u{00A0}' | '\u{202F}' => b' ',
        '-' => b'-',
        '.' => b'.',
        ',' => b',',
        _ => return None,
    };
    chars
        .next()
        .is_some_and(|ch| ch.is_ascii_digit())
        .then_some(separator)
}

fn separator_continues_chain(separator: u8, candidate_separator: Option<u8>) -> bool {
    // Whitespace after a compact or hyphen-grouped card starts a new token;
    // only the same grouping separator, a hyphen, a dot or a comma continues/embeds it.
    match candidate_separator {
        Some(chain_separator) => {
            separator == chain_separator || matches!(separator, b'-' | b'.' | b',')
        }
        None => matches!(separator, b'-' | b'.' | b','),
    }
}

fn luhn_accumulate(sum: &mut u32, double_digit: &mut bool, byte: u8) -> bool {
    if !byte.is_ascii_digit() {
        return false;
    }
    let mut digit = u32::from(byte - b'0');
    if *double_digit {
        digit *= 2;
        if digit > 9 {
            digit -= 9;
        }
    }
    *sum = (*sum + digit) % 10;
    *double_digit = !*double_digit;
    true
}

fn card_span_passes_luhn(input: &str, span: Span) -> bool {
    let Some(slice) = span.slice(input) else {
        return false;
    };

    let mut sum = 0u32;
    let mut double_digit = false;
    let mut digit_count = 0usize;
    for ch in slice.chars().rev() {
        if is_grouping_space(ch) || ch == '-' {
            continue;
        }
        if !ch.is_ascii_digit() {
            return false;
        }
        let Ok(byte) = u8::try_from(ch) else {
            return false;
        };
        if !luhn_accumulate(&mut sum, &mut double_digit, byte) {
            return false;
        }
        digit_count += 1;
    }
    digit_count >= 2 && sum == 0
}

#[cfg(test)]
mod tests {
    use super::super::iban::{IBAN_MAX_RAW_LEN, IbanDetector};
    use super::{
        PAYMENT_CARD_MAX_LEN, PAYMENT_CARD_MIN_LEN, PaymentCardDetector,
        find_payment_card_candidates, luhn_is_valid,
    };
    use crate::detector::{Detector, IncompleteReason};
    use crate::finding::Severity;
    use crate::scanner::{ScanBudget, ScanStatus, Scanner};

    #[test]
    fn luhn_is_valid_handles_known_values_and_invalid_inputs() {
        for valid in [
            "18",
            "4000000000006",
            "4532015112830366",
            "378282246310005",
            "5555555555554444",
            "6011111111111117",
            "4000000000000000006",
            "400000000002",
            "40000000000000000002",
        ] {
            assert!(luhn_is_valid(valid), "expected valid Luhn: {valid}");
        }

        for invalid in [
            "",
            "0",
            "4",
            "4000000000007",
            "4532015112830367",
            "4532015112830368",
            "0000000000000001",
            "453201511283036a",
            "٤٥٣٢٠١٥١١٢٨٣٠٣٦٦",
            "4532 0151 1283 0366",
            "+4532015112830366",
        ] {
            assert!(!luhn_is_valid(invalid), "expected invalid Luhn: {invalid}");
        }
    }

    #[test]
    fn payment_card_detector_reports_valid_cards_in_supported_formats()
    -> Result<(), Box<dyn std::error::Error>> {
        let detector = PaymentCardDetector;
        assert_eq!(detector.id(), PaymentCardDetector::ID);
        assert_eq!(detector.id().as_str(), "payment_card");
        assert_eq!(detector.severity(), Severity::Critical);
        assert_eq!(PAYMENT_CARD_MIN_LEN, 13);
        assert_eq!(PAYMENT_CARD_MAX_LEN, 19);

        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        for (valid, expected_candidates) in [
            ("4532015112830366", 1),
            ("4532 0151 1283 0366", 1),
            ("4532-0151-1283-0366", 1),
            ("3782 822463 10005", 1),
            ("3782-822463-10005", 1),
            ("5555 5555 5555 4444", 1),
            ("6011 1111 1111 1117", 1),
            ("4000000000006", 1),
            ("4000000000000000006", 1),
            ("4000 0000 0000 0000 006", 2),
        ] {
            let report = scanner.scan(valid)?;
            assert!(report.is_complete(), "scan incomplete for {valid}");
            assert_eq!(
                report.candidates_evaluated(),
                expected_candidates,
                "for {valid}"
            );
            assert_eq!(report.findings().len(), 1, "for {valid}");
            assert_eq!(
                report.findings()[0].span().as_range(),
                0..valid.len(),
                "for {valid}"
            );
            assert_eq!(report.findings()[0].detector_id(), PaymentCardDetector::ID);
            assert_eq!(report.findings()[0].severity(), Severity::Critical);
        }

        let input = "Café 4532-0151-1283-0366.";
        let report = scanner.scan(input)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 1);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(report.findings()[0].span().as_range(), 6..25);
        assert_eq!(
            report.findings()[0].span().slice(input),
            Some("4532-0151-1283-0366")
        );
        Ok(())
    }

    #[test]
    fn find_payment_card_candidates_skips_luhn_but_yields_syntactic_formats() {
        for (input, expected) in [
            ("4532015112830366", Some((0, 16))),
            ("4532 0151 1283 0366", Some((0, 19))),
            ("4532-0151-1283-0366", Some((0, 19))),
            ("3782 822463 10005", Some((0, 17))),
            ("3782-822463-10005", Some((0, 17))),
            ("4000 000 000 006", Some((0, 16))),
            ("4000 0000 0000 6", Some((0, 16))),
            ("4000 0000 0000 0000 006", Some((0, 19))),
            ("4532 0151 1283 0367", Some((0, 19))),
            // A card-length compact run is its own whitespace-separated token.
            ("4532015112830366 1234", Some((0, 16))),
        ] {
            let spans: Vec<(usize, usize)> = find_payment_card_candidates(input)
                .map(|span| (span.start(), span.end()))
                .collect();
            assert_eq!(
                spans,
                expected.into_iter().collect::<Vec<_>>(),
                "input: {input:?}"
            );
        }

        for input in [
            "0000 0000 0000 0000",
            "0000000000000",
            "4532 0151-1283 0366",
            "4532  0151 1283 0366",
            "4532--0151-1283-0366",
            "4532.0151.1283.0366",
            "4532\t0151\t1283\t0366",
            "4532\n0151 1283 0366",
            "4532 0151 1283 0366 1234",
            "400 0000 0000 006",
            "4 000 0000 0000 006",
            "4000 0 0 0 0 00006",
        ] {
            assert_eq!(
                find_payment_card_candidates(input).count(),
                0,
                "unexpected card candidate in {input:?}"
            );
        }
    }

    #[test]
    fn find_payment_card_candidates_rejects_out_of_range_lengths_and_longer_chains() {
        for input in [
            "400000000002",
            "4000 0000 0002",
            "40000000000000000002",
            "4000 0000 0000 0000 0002",
            "45320151128303661234",
            "4532015112830366-12",
            "4532015112830366.50",
            "123-4532015112830366",
            "123.4532015112830366",
            "A4532015112830366",
            "4532015112830366Z",
            "ñ4532015112830366",
            "4532015112830366é",
            "4532015112830366ñ",
        ] {
            assert_eq!(
                find_payment_card_candidates(input).count(),
                0,
                "unexpected card candidate in {input:?}"
            );
        }

        let allowed = "CARD-4532015112830366";
        let spans: Vec<(usize, usize)> = find_payment_card_candidates(allowed)
            .map(|span| (span.start(), span.end()))
            .collect();
        assert_eq!(spans, vec![(5, 21)]);

        let unicode_input = "Café 4532 0151 1283 0366,";
        let spans: Vec<(usize, usize)> = find_payment_card_candidates(unicode_input)
            .map(|span| (span.start(), span.end()))
            .collect();
        assert_eq!(spans, vec![(6, 25)]);
    }

    #[test]
    fn payment_card_treats_whitespace_separated_card_tokens_independently()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        let cases: &[(&str, &[(usize, usize)])] = &[
            (
                "4532-0151-1283-0366 3782-822463-10005",
                &[(0, 19), (20, 37)],
            ),
            ("4532015112830366 378282246310005", &[(0, 16), (17, 32)]),
            ("2026 4532-0151-1283-0366", &[(5, 24)]),
            ("1 4532015112830366", &[(2, 18)]),
            ("612345678 4532-0151-1283-0366", &[(10, 29)]),
            ("4532-0151-1283-0366 2026", &[(0, 19)]),
            ("4532-0151-1283-0366 12", &[(0, 19)]),
            // A card-length compact token is complete even before a short token.
            ("4532015112830366 1234", &[(0, 16)]),
            // A short whitespace-separated prefix does not hide a compact card token
            // even when their combined digit count is within 19.
            ("2026 378282246310005", &[(5, 20)]),
            ("1234 378282246310005", &[(5, 20)]),
            ("12345 40000000000002", &[(6, 20)]),
            ("123456 4000000000006", &[(7, 20)]),
            ("2026 1 4000000000006", &[(7, 20)]),
            ("2026 3 4000000000006", &[(7, 20)]),
            ("2026 1 2 4000000000006", &[(9, 22)]),
            ("2026 1 4000000000000000006", &[(7, 26)]),
            ("2026 4532015112830366", &[(5, 21)]),
            ("2026 378282246310005 1234", &[(5, 20)]),
        ];

        for &(input, expected) in cases {
            let candidate_spans: Vec<(usize, usize)> = find_payment_card_candidates(input)
                .map(|span| (span.start(), span.end()))
                .collect();
            assert_eq!(candidate_spans, expected.to_vec(), "candidates: {input:?}");

            let report = scanner.scan(input)?;
            assert!(report.is_complete(), "scan incomplete: {input:?}");
            assert_eq!(report.candidates_evaluated(), expected.len(), "{input:?}");
            assert_eq!(report.findings().len(), expected.len(), "{input:?}");
            for (finding, &(start, end)) in report.findings().iter().zip(expected) {
                assert_eq!(finding.span().as_range(), start..end, "{input:?}");
            }
        }

        let invalid_luhn = "2026 1 4000000000007";
        let invalid_candidates: Vec<(usize, usize)> = find_payment_card_candidates(invalid_luhn)
            .map(|span| (span.start(), span.end()))
            .collect();
        assert_eq!(invalid_candidates, vec![(7, 20)]);
        assert!(scanner.scan(invalid_luhn)?.findings().is_empty());
        Ok(())
    }

    #[test]
    fn payment_card_rejects_single_overlong_grouped_chain_without_substring()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        for input in [
            // Luhn-valid 20-digit chain: reject the whole chain rather than a substring.
            "4000 0000 0000 0000 0002",
            "4000-0000-0000-0000-0002",
            "45320151128303661234",
            "4532015112830366-12",
            "4532 0151 1283 0366\u{00A0}1234",
            "4532 0151 1283 0366\u{202F}1234",
        ] {
            assert_eq!(
                find_payment_card_candidates(input).count(),
                0,
                "candidate: {input:?}"
            );
            let report = scanner.scan(input)?;
            assert!(report.is_complete(), "{input:?}");
            assert_eq!(report.candidates_evaluated(), 0, "{input:?}");
            assert!(report.findings().is_empty(), "{input:?}");
        }
        Ok(())
    }

    #[test]
    fn payment_card_rejects_candidates_overlapping_full_valid_ibans()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        for input in [
            "GB81 WEST 4000 0000 0000 02",
            "GB81-WEST-4000-0000-0000-02",
            "GB81WEST 4000 0000 0000 02",
            "GB81WEST-4000-0000-0000-02",
            "RO92 AAAA 4532 0151 1283 0366",
            "RO92-AAAA-4532-0151-1283-0366",
            "RO92AAAA 4532 0151 1283 0366",
            "RO92AA AA 4532 0151 1283 0366",
            "gb81 west 4000 0000 0000 02",
            "RO92 AAAA 4532015112830366",
            "FR30 1234 567A 3782 8224 6310 005",
            "IT78 X054 281A 3782 8224 6310 005",
            "CY34 0020 012A 4532 0151 1283 0366",
            "MT73 MALT 0110 0AAA 3782 8224 6310 005",
            "LC31 HEMM 0001 AAAA 4532 0151 1283 0366",
            "SC46 MCBL 0103 AAAA 3782 8224 6310 005",
            "GB92 NW BK 4000 0000 0000 02",
            "RO92 AA AA 4532 0151 1283 0366",
        ] {
            assert_eq!(
                find_payment_card_candidates(input).count(),
                0,
                "candidate: {input:?}"
            );
            let report = scanner.scan(input)?;
            assert!(report.is_complete(), "{input:?}");
            assert_eq!(report.candidates_evaluated(), 0, "{input:?}");
            assert!(report.findings().is_empty(), "{input:?}");
        }

        let control = "INV12 4532-0151-1283-0366";
        let report = scanner.scan(control)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 1);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(report.findings()[0].span().as_range(), 6..25);

        for input in [
            "ES01 VISA 4532 0151 1283 0366",
            "AB12 CD34 4532 0151 1283 0366",
            "DE89 VISA 4532 0151 1283 0366",
            "ID01 VISA 4532 0151 1283 0366",
        ] {
            let spans: Vec<(usize, usize)> = find_payment_card_candidates(input)
                .map(|span| (span.start(), span.end()))
                .collect();
            assert_eq!(spans, vec![(10, 29)], "candidates: {input:?}");
            let report = scanner.scan(input)?;
            assert!(report.is_complete(), "{input:?}");
            assert_eq!(report.candidates_evaluated(), 1, "{input:?}");
            assert_eq!(report.findings().len(), 1, "{input:?}");
            assert_eq!(report.findings()[0].span().as_range(), 10..29);
            assert_eq!(
                report.findings()[0].detector_id().as_str(),
                "payment_card",
                "{input:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn payment_card_iban_overlap_guard_handles_utf8_boundaries_and_long_prefixes()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        let prefix = "😀".repeat(80);

        let valid_iban = format!("{prefix} GB81WEST 4000 0000 0000 02");
        let report = scanner.scan(&valid_iban)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 0);
        assert!(report.findings().is_empty());

        let separate_card = format!("{prefix} 4532015112830366");
        let card_start = prefix.len() + 1;
        let report = scanner.scan(&separate_card)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 1);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(
            report.findings()[0].span().as_range(),
            card_start..separate_card.len()
        );
        Ok(())
    }

    #[test]
    fn payment_card_detector_enforces_budgets_and_luhn_validation()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        let invalid_report = scanner.scan("4532 0151 1283 0367, 4000 0000 0002")?;
        assert!(invalid_report.is_complete());
        assert_eq!(invalid_report.candidates_evaluated(), 1);
        assert!(invalid_report.findings().is_empty());

        let prose_report = scanner.scan("Café 2026 sin tarjetas")?;
        assert!(prose_report.is_complete());
        assert_eq!(prose_report.candidates_evaluated(), 0);
        assert!(prose_report.findings().is_empty());

        let candidate_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(1, 10))
            .register(PaymentCardDetector)
            .build()?;
        let candidate_report =
            candidate_scanner.scan("4532 0151 1283 0367, 4532-0151-1283-0366")?;
        assert_eq!(
            candidate_report.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(candidate_report.candidates_evaluated(), 1);
        assert!(candidate_report.findings().is_empty());

        let result_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(10, 1))
            .register(PaymentCardDetector)
            .build()?;
        let result_report = result_scanner.scan("4532015112830366, 378282246310005")?;
        assert_eq!(
            result_report.status(),
            ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
        );
        assert_eq!(result_report.candidates_evaluated(), 2);
        assert_eq!(result_report.findings().len(), 1);
        assert_eq!(result_report.findings()[0].span().as_range(), 0..16);
        Ok(())
    }

    #[test]
    fn payment_card_detector_debug_and_report_omit_raw_synthetic_card()
    -> Result<(), Box<dyn std::error::Error>> {
        let marker = "4532-0151-1283-0366";
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        let report = scanner.scan(&format!("Tarjeta: {marker}."))?;
        assert_eq!(report.findings().len(), 1);

        let detector_debug = format!("{PaymentCardDetector:?}");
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
            assert!(!text.contains("4532"));
        }
        Ok(())
    }

    #[test]
    fn payment_card_rejects_decimal_comma_chains_and_preserves_controls()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;

        for rejected in [
            "0,4532015112830366",
            "0.4532015112830366",
            "4532015112830366,00",
            "4532015112830366.00",
            "4532015112830366,50",
            "123,4532015112830366",
            "0,4532 0151 1283 0366",
            "0.4532 0151 1283 0366",
            "4532 0151 1283 0366,00",
            "4532 0151 1283 0366.00",
            "0,4532-0151-1283-0366",
            "4532-0151-1283-0366,00",
            "€0,4532015112830366",
            "4532015112830366,378282246310005",
            "0,4532015112830367",
            "4532015112830367,00",
        ] {
            assert_eq!(
                find_payment_card_candidates(rejected).count(),
                0,
                "candidate: {rejected:?}"
            );
            let report = scanner.scan(rejected)?;
            assert!(report.is_complete(), "{rejected:?}");
            assert_eq!(report.candidates_evaluated(), 0, "{rejected:?}");
            assert!(report.findings().is_empty(), "{rejected:?}");
        }

        let preserved: &[(&str, &[(usize, usize)])] = &[
            ("4532015112830366", &[(0, 16)]),
            ("ID0,4532015112830366", &[(4, 20)]),
            ("ID0.4532015112830366", &[(4, 20)]),
            ("ID0,4532-0151-1283-0366", &[(4, 23)]),
            ("ID0.4532-0151-1283-0366", &[(4, 23)]),
            ("label,4532015112830366", &[(6, 22)]),
            ("4532015112830366,", &[(0, 16)]),
            ("4532015112830366,.", &[(0, 16)]),
            ("4532015112830366, 378282246310005", &[(0, 16), (18, 33)]),
            (
                "4532 0151 1283 0366, 3782 822463 10005",
                &[(0, 19), (21, 38)],
            ),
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
            .register(PaymentCardDetector)
            .build()?;
        let skipped =
            budget_scanner.scan("0,4532015112830366 4532015112830366,00 378282246310005")?;
        assert_eq!(skipped.status(), ScanStatus::Complete);
        assert_eq!(skipped.candidates_evaluated(), 1);
        assert_eq!(skipped.findings().len(), 1);
        assert_eq!(skipped.findings()[0].span().as_range(), 39..54);

        let invalid_budget = budget_scanner.scan("4532015112830367, 378282246310005")?;
        assert_eq!(
            invalid_budget.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(invalid_budget.candidates_evaluated(), 1);
        assert!(invalid_budget.findings().is_empty());
        Ok(())
    }

    fn luhn_check_digit(payload: &str) -> char {
        let mut sum = 0u32;
        let mut double_digit = true;
        for &byte in payload.as_bytes().iter().rev() {
            let mut digit = u32::from(byte - b'0');
            if double_digit {
                digit *= 2;
                if digit > 9 {
                    digit -= 9;
                }
            }
            sum = (sum + digit) % 10;
            double_digit = !double_digit;
        }
        char::from(b'0' + u8::try_from((10 - sum) % 10).unwrap_or(0))
    }

    fn flip_last_digit(value: &str) -> String {
        let mut out = value.to_owned();
        if let Some(last) = out.pop() {
            let next = if last == '9' {
                '0'
            } else {
                char::from((last as u8) + 1)
            };
            out.push(next);
        }
        out
    }

    fn make_valid_with_check(prefix_without_last: &str) -> String {
        let mut out = prefix_without_last.to_owned();
        out.push(luhn_check_digit(prefix_without_last));
        out
    }

    /// Deterministically searches for a 7-group chain with lengths `[4, 5, 4, 4, 4, 5, 4]`
    /// (total 30 digits; feasible splits `0->3->7` [13+17] and `0->4->7` [17+13])
    /// whose four feasible edges match `(want_03, want_37, want_04, want_47)`.
    fn build_ambiguous_chain(
        want_03: bool,
        want_37: bool,
        want_04: bool,
        want_47: bool,
    ) -> Option<(String, usize, usize)> {
        let g0 = "4111";
        let g1 = "22222";
        let g2_prefix = "333";
        let g4 = "5555";
        let g5 = "66666";
        let g6_prefix = "777";
        let g6_valid = format!(
            "{g6_prefix}{}",
            luhn_check_digit(&format!("{g4}{g5}{g6_prefix}"))
        );
        let g6 = if want_47 {
            g6_valid
        } else {
            flip_last_digit(&g6_valid)
        };

        let g2_valid = format!(
            "{g2_prefix}{}",
            luhn_check_digit(&format!("{g0}{g1}{g2_prefix}"))
        );
        let g2 = if want_03 {
            g2_valid
        } else {
            flip_last_digit(&g2_valid)
        };

        for lead3 in '1'..='9' {
            for d3_1 in '0'..='9' {
                let g3_prefix = format!("{lead3}{d3_1}1");
                let g3_valid = format!(
                    "{g3_prefix}{}",
                    luhn_check_digit(&format!("{g0}{g1}{g2}{g3_prefix}"))
                );
                let g3 = if want_04 {
                    g3_valid
                } else {
                    flip_last_digit(&g3_valid)
                };
                if luhn_is_valid(&format!("{g3}{g4}{g5}{g6}")) == want_37 {
                    let text = format!("{g0} {g1} {g2} {g3} {g4} {g5} {g6}");
                    let end_03 = g0.len() + 1 + g1.len() + 1 + g2.len();
                    let end_04 = end_03 + 1 + g3.len();
                    return Some((text, end_03, end_04));
                }
            }
        }
        None
    }

    #[test]
    fn space_grouped_pairs_and_independent_tokens_across_ascii_space()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        let a = "4532 0151 1283 0366";
        let b = "3782 822463 10005";
        let a_compact = "4532015112830366";
        let b_compact = "378282246310005";
        let a_hyphen = "4532-0151-1283-0366";
        let b_hyphen = "3782-822463-10005";
        let a_bad = "4532 0151 1283 0367";
        let a_compact_bad = "4532015112830367";
        let a_hyphen_bad = "4532-0151-1283-0367";

        let both_cases = [
            (format!("{a} {b}"), vec![(0, 19), (20, 37)]),
            (format!("{b} {a}"), vec![(0, 17), (18, 37)]),
            (format!("{a} {a}"), vec![(0, 19), (20, 39)]),
            (format!("{a}\t{a}"), vec![(0, 19), (20, 39)]),
            (format!("{a}  {a}"), vec![(0, 19), (21, 40)]),
            (format!("{a} {a_compact}"), vec![(0, 19), (20, 36)]),
            (format!("{a_compact} {a}"), vec![(0, 16), (17, 36)]),
            (format!("{b} {b_compact}"), vec![(0, 17), (18, 33)]),
            (format!("{b_compact} {b}"), vec![(0, 15), (16, 33)]),
            (format!("{a} {a_hyphen}"), vec![(0, 19), (20, 39)]),
            (format!("{a_hyphen} {a}"), vec![(0, 19), (20, 39)]),
            (format!("{b} {b_hyphen}"), vec![(0, 17), (18, 35)]),
            (format!("{b_hyphen} {b}"), vec![(0, 17), (18, 35)]),
            (format!("{a} {b_hyphen}"), vec![(0, 19), (20, 37)]),
            (format!("{b_hyphen} {a}"), vec![(0, 17), (18, 37)]),
            (format!("{a} {b_compact}"), vec![(0, 19), (20, 35)]),
            (format!("{b_compact} {a}"), vec![(0, 15), (16, 35)]),
            (format!("{a_compact} {a_hyphen}"), vec![(0, 16), (17, 36)]),
            (format!("{a_hyphen} {a_compact}"), vec![(0, 19), (20, 36)]),
            (format!("{a_hyphen} {a_hyphen}"), vec![(0, 19), (20, 39)]),
            (format!("{a_compact} {a_compact}"), vec![(0, 16), (17, 33)]),
        ];

        for (input, expected) in &both_cases {
            let candidates: Vec<(usize, usize)> = find_payment_card_candidates(input)
                .map(|span| (span.start(), span.end()))
                .collect();
            assert_eq!(candidates, *expected, "candidates for {input:?}");

            let report = scanner.scan(input)?;
            assert!(report.is_complete(), "{input:?}");
            assert_eq!(report.candidates_evaluated(), 2, "{input:?}");
            let findings: Vec<(usize, usize)> = report
                .findings()
                .iter()
                .map(|f| (f.span().start(), f.span().end()))
                .collect();
            assert_eq!(findings, *expected, "findings for {input:?}");
        }

        // Mixed chain of five tokens in varied orders.
        let mixed = format!("{a_hyphen} {a} {b_compact} {b} {a_compact}");
        let expected_mixed = vec![(0, 19), (20, 39), (40, 55), (56, 73), (74, 90)];
        let candidates: Vec<(usize, usize)> = find_payment_card_candidates(&mixed)
            .map(|span| (span.start(), span.end()))
            .collect();
        assert_eq!(candidates, expected_mixed);
        let report = scanner.scan(&mixed)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 5);
        assert_eq!(
            report
                .findings()
                .iter()
                .map(|f| (f.span().start(), f.span().end()))
                .collect::<Vec<_>>(),
            expected_mixed
        );

        // Space-grouped card beside invalid compact or hyphen token remains independent.
        for (input, expected_candidates, expected_findings) in [
            (
                format!("{a} {a_compact_bad}"),
                vec![(0, 19), (20, 36)],
                vec![(0, 19)],
            ),
            (
                format!("{a_compact_bad} {a}"),
                vec![(0, 16), (17, 36)],
                vec![(17, 36)],
            ),
            (
                format!("{a} {a_hyphen_bad}"),
                vec![(0, 19), (20, 39)],
                vec![(0, 19)],
            ),
            (
                format!("{a_hyphen_bad} {a}"),
                vec![(0, 19), (20, 39)],
                vec![(20, 39)],
            ),
        ] {
            let candidates: Vec<(usize, usize)> = find_payment_card_candidates(&input)
                .map(|span| (span.start(), span.end()))
                .collect();
            assert_eq!(candidates, expected_candidates, "candidates: {input:?}");
            let report = scanner.scan(&input)?;
            assert!(report.is_complete(), "{input:?}");
            assert_eq!(report.candidates_evaluated(), 2, "{input:?}");
            let findings: Vec<(usize, usize)> = report
                .findings()
                .iter()
                .map(|f| (f.span().start(), f.span().end()))
                .collect();
            assert_eq!(findings, expected_findings, "findings: {input:?}");
        }

        // Invalid space-grouped card in a space-grouped chain prevents salvage.
        let bad_first = format!("{a_bad} {a}");
        assert_eq!(find_payment_card_candidates(&bad_first).count(), 2);
        let report = scanner.scan(&bad_first)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 1);
        assert!(report.findings().is_empty());

        let bad_second = format!("{a} {a_bad}");
        assert_eq!(find_payment_card_candidates(&bad_second).count(), 2);
        let report = scanner.scan(&bad_second)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 2);
        assert!(report.findings().is_empty());
        Ok(())
    }

    #[test]
    fn ambiguous_space_grouped_chain_prefers_earliest_valid_split_and_charges_every_check()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;

        // Case 1: all four feasible edges valid -> earliest syntactic split [(0,3), (3,7)]
        // using exactly 2 Luhn evaluations.
        let (input_all, end_03, _) = build_ambiguous_chain(true, true, true, true)
            .ok_or("case 1 ambiguous chain not found")?;
        let split_a = vec![(0, end_03), (end_03 + 1, input_all.len())];
        assert_eq!(
            find_payment_card_candidates(&input_all)
                .map(|s| (s.start(), s.end()))
                .collect::<Vec<_>>(),
            split_a
        );
        let r_all = scanner.scan(&input_all)?;
        assert!(r_all.is_complete());
        assert_eq!(r_all.candidates_evaluated(), 2);
        assert_eq!(
            r_all
                .findings()
                .iter()
                .map(|f| (f.span().start(), f.span().end()))
                .collect::<Vec<_>>(),
            split_a
        );

        // Case 2: (0,3) valid, (3,7) invalid, (0,4) valid, (4,7) valid -> syntactic
        // helper stays on Split A, scanner switches to Split B with 4 evaluations.
        let (input_switch, sw_03, sw_04) = build_ambiguous_chain(true, false, true, true)
            .ok_or("case 2 ambiguous chain not found")?;
        let split_b = vec![(0, sw_04), (sw_04 + 1, input_switch.len())];
        assert_eq!(
            find_payment_card_candidates(&input_switch)
                .map(|s| (s.start(), s.end()))
                .collect::<Vec<_>>(),
            vec![(0, sw_03), (sw_03 + 1, input_switch.len())]
        );
        let r_switch = scanner.scan(&input_switch)?;
        assert!(r_switch.is_complete());
        assert_eq!(r_switch.candidates_evaluated(), 4);
        assert_eq!(
            r_switch
                .findings()
                .iter()
                .map(|f| (f.span().start(), f.span().end()))
                .collect::<Vec<_>>(),
            split_b
        );

        // Candidate budget 3 stops before (4,7) is verified: zero chain findings.
        let cand3 = Scanner::builder()
            .with_budget(ScanBudget::new(3, 10))
            .register(PaymentCardDetector)
            .build()?;
        let r3 = cand3.scan(&input_switch)?;
        assert_eq!(
            r3.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(r3.candidates_evaluated(), 3);
        assert!(r3.findings().is_empty());

        // Candidate budget 4 and result budget 1 retains only (0,4).
        let res1 = Scanner::builder()
            .with_budget(ScanBudget::new(4, 1))
            .register(PaymentCardDetector)
            .build()?;
        let r_res1 = res1.scan(&input_switch)?;
        assert_eq!(
            r_res1.status(),
            ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
        );
        assert_eq!(r_res1.candidates_evaluated(), 4);
        assert_eq!(
            r_res1
                .findings()
                .iter()
                .map(|f| (f.span().start(), f.span().end()))
                .collect::<Vec<_>>(),
            vec![(0, sw_04)]
        );

        // Case 3: (0,3) invalid, (0,4) valid, (4,7) valid -> 3 evaluations.
        let (input_c3, _, c3_04) = build_ambiguous_chain(false, false, true, true)
            .ok_or("case 3 ambiguous chain not found")?;
        let r_c3 = scanner.scan(&input_c3)?;
        assert!(r_c3.is_complete());
        assert_eq!(r_c3.candidates_evaluated(), 3);
        assert_eq!(
            r_c3.findings()
                .iter()
                .map(|f| (f.span().start(), f.span().end()))
                .collect::<Vec<_>>(),
            vec![(0, c3_04), (c3_04 + 1, input_c3.len())]
        );

        // Case 4: (0,3) valid, (3,7) invalid, (0,4) valid, (4,7) invalid -> 4 checks, 0 findings.
        let (input_c4, _, _) = build_ambiguous_chain(true, false, true, false)
            .ok_or("case 4 ambiguous chain not found")?;
        let r_c4 = scanner.scan(&input_c4)?;
        assert!(r_c4.is_complete());
        assert_eq!(r_c4.candidates_evaluated(), 4);
        assert!(r_c4.findings().is_empty());

        // Case 5: Converging diamond (all four edges valid) followed by an invalid
        // tail card. The dead tail (7,11) is evaluated once; (4,7) is skipped
        // without charging because node 7 is already pruned.
        let bad_tail = "4532 0151 1283 0367";
        let diamond_dead = format!("{input_all} {bad_tail}");
        let r_diamond = scanner.scan(&diamond_dead)?;
        assert!(r_diamond.is_complete());
        assert_eq!(r_diamond.candidates_evaluated(), 4);
        assert!(r_diamond.findings().is_empty());

        // Case 6: 200-gadget ambiguous chain with an unreachable bypass over the
        // final invalid tail remains linear and evaluates every edge at most once.
        let mut long_diamond = String::new();
        for _ in 0..200 {
            if !long_diamond.is_empty() {
                long_diamond.push(' ');
            }
            long_diamond.push_str(&input_all);
        }
        long_diamond.push(' ');
        long_diamond.push_str(bad_tail);
        let r_long = scanner.scan(&long_diamond)?;
        assert!(r_long.is_complete());
        assert!(r_long.findings().is_empty());
        assert!(r_long.candidates_evaluated() <= (200 * 7 + 4) * 4);
        Ok(())
    }

    #[test]
    fn space_grouped_budgets_and_prior_findings_on_unambiguous_pair()
    -> Result<(), Box<dyn std::error::Error>> {
        let a = "4532 0151 1283 0366";
        let b = "3782 822463 10005";
        let prior = "4532015112830366";
        let input = format!("{a} {b}");

        let cand1 = Scanner::builder()
            .with_budget(ScanBudget::new(1, 10))
            .register(PaymentCardDetector)
            .build()?;
        let r1 = cand1.scan(&input)?;
        assert_eq!(
            r1.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(r1.candidates_evaluated(), 1);
        assert!(r1.findings().is_empty());

        let res1 = Scanner::builder()
            .with_budget(ScanBudget::new(10, 1))
            .register(PaymentCardDetector)
            .build()?;
        let r2 = res1.scan(&input)?;
        assert_eq!(
            r2.status(),
            ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
        );
        assert_eq!(r2.candidates_evaluated(), 2);
        assert_eq!(
            r2.findings()
                .iter()
                .map(|f| (f.span().start(), f.span().end()))
                .collect::<Vec<_>>(),
            vec![(0, 19)]
        );

        // Prior findings before the chain are preserved under both budget stops.
        let with_prior = format!("{prior} {a} {b}");
        let cand2 = Scanner::builder()
            .with_budget(ScanBudget::new(2, 10))
            .register(PaymentCardDetector)
            .build()?;
        let rp1 = cand2.scan(&with_prior)?;
        assert_eq!(
            rp1.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(rp1.candidates_evaluated(), 2);
        assert_eq!(
            rp1.findings()
                .iter()
                .map(|f| (f.span().start(), f.span().end()))
                .collect::<Vec<_>>(),
            vec![(0, 16)]
        );

        let res2 = Scanner::builder()
            .with_budget(ScanBudget::new(10, 2))
            .register(PaymentCardDetector)
            .build()?;
        let rp2 = res2.scan(&with_prior)?;
        assert_eq!(
            rp2.status(),
            ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
        );
        assert_eq!(rp2.candidates_evaluated(), 3);
        assert_eq!(
            rp2.findings()
                .iter()
                .map(|f| (f.span().start(), f.span().end()))
                .collect::<Vec<_>>(),
            vec![(0, 16), (17, 36)]
        );
        Ok(())
    }

    #[test]
    fn space_grouped_length_bounds_guards_and_no_salvage() -> Result<(), Box<dyn std::error::Error>>
    {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;

        // 20..=25 grouped digits, invalid leading/trailing groups, mixed separators,
        // overlong hyphen chains, decimals, NBSP/NNBSP, and Unicode boundaries.
        for rejected in [
            "4532 0151 1283 0366 1234",                     // 20 digits
            "4532 0151 1283 0366 12345",                    // 21 digits
            "4000 0000 0000 6 4000 0000 000",               // 24 digits
            "4000 0000 0000 6 4000 0000 0000",              // 25 digits
            "4532 0151 1283 0366 123456789012",             // 28 digits unpartitionable
            "4532 0151 1283 0366 4532 0151 1283 0366 1234", // 36 digits trailing short
            "0000 0000 0000 0000 4532 0151 1283 0366",      // 32 digits leading zero group
            "123 4532 0151 1283 0366 3782 822463 10005",    // leading short group (<4)
            "4532 0151 1283 0366 0000 0000 0000 0000",      // trailing zero-prefixed card
            "0,4532 0151 1283 0366 3782 822463 10005",      // decimal comma left
            "4532 0151 1283 0366 3782 822463 10005,00",     // decimal comma right
            "4532 0151 1283 0366 3782 822463 10005.50",     // decimal dot right
            "123-4532 0151 1283 0366 3782 822463 10005",    // hyphen left
            "4532 0151 1283 0366 3782 822463 10005-12",     // hyphen right
            "4532 0151 1283 0366 3782 822463 10005é",       // Unicode letter right
            "٤4532 0151 1283 0366",                         // Unicode digit left
            "4532 0151 1283 0366٤",                         // Unicode digit right
            "4532 0151 1283 0366\u{202F}1234",              // NNBSP tail
            "4532-0151 1283 0366 4532 0151",                // mixed separator left
            "4532 0151 1283 0366 4532-0151",                // mixed separator right
            "4532 0151-1283 0366",                          // mixed separator middle
            "4532 0151 1283 0366-12",                       // mixed separator tail
            "4532-0151-1283-0366-1234",                     // overlong hyphen chain
            "4532-0151-1283-0366-4532-0151-1283-0366",      // 32-digit hyphen chain
            "4532-0151-1283-0366-1234 4532 0151 1283 0366", // overlong hyphen before space card
            "4532 0151 1283 0366 4532-0151-1283-0366-1234", // space card before overlong hyphen
            "0000-1234567890123 3782 822463 10005",
            "4532-0151-1283-0366-4532015112830366 3782 822463 10005",
            "123-4532015112830366 3782 822463 10005",
            "0,4532015112830366 3782 822463 10005",
            "3782 822463 10005 4532015112830366-123",
            "3782 822463 10005 4532015112830366,00",
            "4532 0151 1283 0366 4532-0151-1283-0366,00", // decimal on hyphen neighbor
            "RO92 AAAA 4532 0151 1283 0366 12345 12345 12345", // IBAN overlap on first chain card
        ] {
            assert_eq!(
                find_payment_card_candidates(rejected).count(),
                0,
                "unexpected candidate in {rejected:?}"
            );
            let report = scanner.scan(rejected)?;
            assert!(report.is_complete(), "{rejected:?}");
            assert_eq!(report.candidates_evaluated(), 0, "{rejected:?}");
            assert!(report.findings().is_empty(), "{rejected:?}");
        }

        // Exact 26-digit (13+13), 4-group 28-digit (14+14), and 38-digit (19+19) partitions.
        let card14 = make_valid_with_check("4000000000000");
        let g14 = format!("{} {}", &card14[..4], &card14[4..]);
        let two_14 = format!("{g14} {g14}");
        for (input, expected) in [
            ("4000 0000 0000 6 4000 0000 0000 6", vec![(0, 16), (17, 33)]),
            (two_14.as_str(), vec![(0, 15), (16, 31)]),
            (
                "4000 0000 0000 0000 006 4000 0000 0000 0000 006",
                vec![(0, 23), (24, 47)],
            ),
            // Overlong compact or overlong space chain beside valid independent token.
            ("45320151128303661234 4532 0151 1283 0366", vec![(21, 40)]),
            ("4532 0151 1283 0366 45320151128303661234", vec![(0, 19)]),
            ("4532 0151 1283 0366 1234 4532015112830366", vec![(25, 41)]),
            ("4532015112830366 4532 0151 1283 0366 1234", vec![(0, 16)]),
            (
                "4532 0151 1283 0366 1234 4532-0151-1283-0366",
                vec![(25, 44)],
            ),
            (
                "4532-0151-1283-0366 4532 0151 1283 0366 1234",
                vec![(0, 19)],
            ),
            (
                "INV12 4532 0151 1283 0366 3782 822463 10005",
                vec![(6, 25), (26, 43)],
            ),
            (
                "ID1-4532-0151-1283-0366 4532 0151 1283 0366",
                vec![(4, 23), (24, 43)],
            ),
            (
                "CARD-4532-0151-1283-0366 4532 0151 1283 0366",
                vec![(5, 24), (25, 44)],
            ),
            (
                "RO92-AAAA-4532-0151-1283-0366 4532 0151 1283 0366",
                vec![(30, 49)],
            ),
            (
                "RO92 AAAA 4532 0151 1283 0366 4532015112830366",
                vec![(30, 46)],
            ),
            (
                "4532 0151 1283 0366\u{00A0}4532015112830366",
                vec![(0, 19), (21, 37)],
            ),
            (
                "4532015112830366\u{00A0}4532 0151 1283 0366",
                vec![(0, 16), (18, 37)],
            ),
            (
                "4532 0151 1283 0366\u{00A0}4532-0151-1283-0366",
                vec![(0, 19), (21, 40)],
            ),
            (
                "4532-0151-1283-0366\u{00A0}4532 0151 1283 0366",
                vec![(0, 19), (21, 40)],
            ),
            (
                "4532 0151 1283 0366\u{202F}4532015112830366",
                vec![(0, 19), (22, 38)],
            ),
            (
                "4532015112830366\u{202F}4532 0151 1283 0366",
                vec![(0, 16), (19, 38)],
            ),
            (
                "4532 0151 1283 0366\u{202F}4532-0151-1283-0366",
                vec![(0, 19), (22, 41)],
            ),
            (
                "4532-0151-1283-0366\u{202F}4532 0151 1283 0366",
                vec![(0, 19), (22, 41)],
            ),
            (
                "Café 4532 0151 1283 0366 3782 822463 10005.",
                vec![(6, 25), (26, 43)],
            ),
        ] {
            let candidates: Vec<(usize, usize)> = find_payment_card_candidates(input)
                .map(|s| (s.start(), s.end()))
                .collect();
            assert_eq!(candidates, expected, "candidates: {input:?}");
            let report = scanner.scan(input)?;
            assert!(report.is_complete(), "{input:?}");
            assert_eq!(report.candidates_evaluated(), expected.len(), "{input:?}");
            assert_eq!(
                report
                    .findings()
                    .iter()
                    .map(|f| (f.span().start(), f.span().end()))
                    .collect::<Vec<_>>(),
                expected,
                "findings: {input:?}"
            );
        }

        // Long repetitions and long failing chains remain linear without stack overflow.
        let repeat_count = 150usize;
        let repeated = std::iter::repeat_n("4532 0151 1283 0366", repeat_count)
            .collect::<Vec<_>>()
            .join(" ");
        let report = scanner.scan(&repeated)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), repeat_count);
        assert_eq!(report.findings().len(), repeat_count);

        let repeated_hyphen = std::iter::repeat_n("4532-0151-1283-0366", repeat_count)
            .collect::<Vec<_>>()
            .join(" ");
        let report_h = scanner.scan(&repeated_hyphen)?;
        assert!(report_h.is_complete());
        assert_eq!(report_h.candidates_evaluated(), repeat_count);
        assert_eq!(report_h.findings().len(), repeat_count);

        let long_unpartitionable = std::iter::repeat_n("4532", 500)
            .chain(std::iter::repeat_n("0000", 5))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            find_payment_card_candidates(&long_unpartitionable).count(),
            0
        );
        let report_u = scanner.scan(&long_unpartitionable)?;
        assert!(report_u.is_complete());
        assert_eq!(report_u.candidates_evaluated(), 0);
        assert!(report_u.findings().is_empty());

        let long_hyphen = std::iter::repeat_n("4532", 500)
            .collect::<Vec<_>>()
            .join("-");
        assert_eq!(find_payment_card_candidates(&long_hyphen).count(), 0);
        let report_lh = scanner.scan(&long_hyphen)?;
        assert!(report_lh.is_complete());
        assert_eq!(report_lh.candidates_evaluated(), 0);
        assert!(report_lh.findings().is_empty());
        Ok(())
    }

    #[test]
    fn compact_card_eligibility_rejects_unix_timestamps_and_preserves_allowed_prefixes()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;

        // Issue #38 timestamps and confirmed Luhn-valid trio.
        let issue_timestamps = ["1798070400000", "1798070400000000", "1798070400000000000"];
        let luhn_valid_trio = ["1798070400054", "1798070400054000", "1798070400054000000"];
        for valid_luhn in luhn_valid_trio {
            assert!(
                luhn_is_valid(valid_luhn),
                "expected Luhn-valid timestamp control: {valid_luhn}"
            );
        }

        // Disallowed compact lengths for 1946 (13/14/17) and 17../18.. (13/14/16/17/18/19),
        // plus 0-prefixed compact runs across 13..=19.
        let mut rejected_compact: Vec<String> = issue_timestamps
            .into_iter()
            .chain(luhn_valid_trio)
            .map(str::to_owned)
            .collect();
        for len in [13usize, 14, 17] {
            let prefix = format!("1946{}", "0".repeat(len - 5));
            let card = make_valid_with_check(&prefix);
            assert_eq!(card.len(), len);
            assert!(luhn_is_valid(&card));
            rejected_compact.push(card);
        }
        for lead in ["17", "18"] {
            for len in [13usize, 14, 16, 17, 18, 19] {
                let prefix = format!("{lead}{}", "0".repeat(len - 3));
                let card = make_valid_with_check(&prefix);
                assert_eq!(card.len(), len);
                assert!(luhn_is_valid(&card));
                rejected_compact.push(card);
            }
        }
        for len in 13usize..=19 {
            let prefix = "0".repeat(len - 1);
            let zero_card = make_valid_with_check(&prefix);
            assert_eq!(zero_card.len(), len);
            assert!(luhn_is_valid(&zero_card));
            rejected_compact.push(zero_card);
        }

        for rejected in &rejected_compact {
            assert_eq!(
                find_payment_card_candidates(rejected).count(),
                0,
                "unexpected candidate: {rejected}"
            );
            let report = scanner.scan(rejected)?;
            assert!(report.is_complete(), "{rejected}");
            assert_eq!(report.candidates_evaluated(), 0, "{rejected}");
            assert!(report.findings().is_empty(), "{rejected}");
        }

        // Zero candidate consumption on timestamp-only input even with zero budget.
        let zero_budget = Scanner::builder()
            .with_budget(ScanBudget::new(0, 10))
            .register(PaymentCardDetector)
            .build()?;
        let ts_only = format!(
            "{} {} {} {} {} {}",
            issue_timestamps[0],
            issue_timestamps[1],
            issue_timestamps[2],
            luhn_valid_trio[0],
            luhn_valid_trio[1],
            luhn_valid_trio[2]
        );
        let ts_report = zero_budget.scan(&ts_only)?;
        assert_eq!(ts_report.status(), ScanStatus::Complete);
        assert_eq!(ts_report.candidates_evaluated(), 0);
        assert!(ts_report.findings().is_empty());

        // Timestamp-heavy input preceding one genuine card succeeds with a 1-candidate budget.
        let one_cand = Scanner::builder()
            .with_budget(ScanBudget::new(1, 10))
            .register(PaymentCardDetector)
            .build()?;
        let genuine = "4532 0151 1283 0366";
        let ts_prefix =
            std::iter::repeat_n("1798070400054000 1798070400054 1798070400054000000", 50)
                .collect::<Vec<_>>()
                .join(" ");
        let heavy_input = format!("{ts_prefix} {genuine}");
        let heavy_report = one_cand.scan(&heavy_input)?;
        assert_eq!(heavy_report.status(), ScanStatus::Complete);
        assert_eq!(heavy_report.candidates_evaluated(), 1);
        assert_eq!(heavy_report.findings().len(), 1);
        assert_eq!(
            heavy_report.findings()[0].span().slice(&heavy_input),
            Some(genuine)
        );
        assert_eq!(heavy_report.findings()[0].severity(), Severity::Critical);

        // Excluded timestamps remain independent tokens across all grouping spaces in both orders.
        for space in [" ", "\u{00A0}", "\u{202F}"] {
            for ts in luhn_valid_trio {
                let before = format!("{ts}{space}{genuine}");
                let before_start = ts.len() + space.len();
                let rb = one_cand.scan(&before)?;
                assert_eq!(rb.status(), ScanStatus::Complete, "{before:?}");
                assert_eq!(rb.candidates_evaluated(), 1, "{before:?}");
                assert_eq!(rb.findings().len(), 1, "{before:?}");
                assert_eq!(
                    rb.findings()[0].span().as_range(),
                    before_start..before.len(),
                    "{before:?}"
                );

                let after = format!("{genuine}{space}{ts}");
                let ra = one_cand.scan(&after)?;
                assert_eq!(ra.status(), ScanStatus::Complete, "{after:?}");
                assert_eq!(ra.candidates_evaluated(), 1, "{after:?}");
                assert_eq!(ra.findings().len(), 1, "{after:?}");
                assert_eq!(
                    ra.findings()[0].span().as_range(),
                    0..genuine.len(),
                    "{after:?}"
                );
            }
        }

        // Allowed 1-prefix/length pairs: 15-digit UATP and 1946 at 15/16/18/19.
        let mut allowed_compact = vec![
            make_valid_with_check("12345678901234"),
            make_valid_with_check("17000000000000"),
            make_valid_with_check("18000000000000"),
        ];
        for len in [15usize, 16, 18, 19] {
            let prefix = format!("1946{}", "0".repeat(len - 5));
            allowed_compact.push(make_valid_with_check(&prefix));
        }
        // Surviving 2..=9 prefixes across 13..=19.
        for (idx, lead) in ('2'..='9').enumerate() {
            let len =
                PAYMENT_CARD_MIN_LEN + (idx % (PAYMENT_CARD_MAX_LEN - PAYMENT_CARD_MIN_LEN + 1));
            let prefix = format!("{lead}{}", "0".repeat(len - 2));
            allowed_compact.push(make_valid_with_check(&prefix));
        }

        for card in &allowed_compact {
            assert!(luhn_is_valid(card), "control must pass Luhn: {card}");
            let candidates: Vec<(usize, usize)> = find_payment_card_candidates(card)
                .map(|s| (s.start(), s.end()))
                .collect();
            assert_eq!(candidates, vec![(0, card.len())], "candidate: {card}");

            let report = scanner.scan(card)?;
            assert!(report.is_complete(), "{card}");
            assert_eq!(report.candidates_evaluated(), 1, "{card}");
            assert_eq!(report.findings().len(), 1, "{card}");
            assert_eq!(report.findings()[0].span().as_range(), 0..card.len());
            assert_eq!(report.findings()[0].severity(), Severity::Critical);

            // Checksum-free helper still yields eligible syntactic candidates with invalid Luhn.
            let bad = flip_last_digit(card);
            assert!(!luhn_is_valid(&bad));
            let bad_candidates: Vec<(usize, usize)> = find_payment_card_candidates(&bad)
                .map(|s| (s.start(), s.end()))
                .collect();
            assert_eq!(bad_candidates, vec![(0, bad.len())], "bad candidate: {bad}");
            let bad_report = scanner.scan(&bad)?;
            assert!(bad_report.is_complete(), "{bad}");
            assert_eq!(bad_report.candidates_evaluated(), 1, "{bad}");
            assert!(bad_report.findings().is_empty(), "{bad}");
        }

        // Grouped synthetic cards starting with 1 remain eligible.
        let grouped_one = "1034 4207 68986";
        assert_eq!(
            find_payment_card_candidates(grouped_one)
                .map(|s| (s.start(), s.end()))
                .collect::<Vec<_>>(),
            vec![(0, grouped_one.len())]
        );
        let grouped_report = scanner.scan(grouped_one)?;
        assert!(grouped_report.is_complete());
        assert_eq!(grouped_report.candidates_evaluated(), 1);
        assert_eq!(grouped_report.findings().len(), 1);
        assert_eq!(
            grouped_report.findings()[0].span().as_range(),
            0..grouped_one.len()
        );
        Ok(())
    }

    #[test]
    fn space_grouped_exterior_short_groups_and_slash_tokens_preserve_card_boundaries()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        let a = "4532 0151 1283 0366";
        let a_bad = "4532 0151 1283 0367";
        assert!(luhn_is_valid("453201511283036618"));

        // Leading and trailing 1..=3-digit exterior groups beside 4-4-4-4 card,
        // plus symmetric slash-connected tokens.
        let expected_cases = [
            (format!("1 {a}"), 2usize, 21usize),
            (format!("0 {a}"), 2, 21),
            (format!("18 {a}"), 3, 22),
            (format!("50 {a}"), 3, 22),
            (format!("123 {a}"), 4, 23),
            (format!("{a} 1"), 0, 19),
            (format!("{a} 18"), 0, 19),
            (format!("{a} 50 EUR"), 0, 19),
            (format!("{a} 123"), 0, 19),
            (format!("{a} 12/28"), 0, 19),
            (format!("12/28 {a}"), 6, 25),
            (format!("24/12/2026 {a}"), 11, 30),
            (format!("{a} 24/12/2026"), 0, 19),
            (format!("12/28 {a} 12/28"), 6, 25),
            (format!("12/28 {a} 18"), 6, 25),
            (format!("1 {a} 12/28"), 2, 21),
            (format!("{a}\u{00A0}12/28"), 0, 19),
            (format!("12/28\u{00A0}{a}"), 7, 26),
            (format!("{a}\u{202F}12/28"), 0, 19),
            (format!("12/28\u{202F}{a}"), 8, 27),
            (format!("1\u{202F}{a}"), 4, 23),
            (format!("{a}\u{202F}18"), 0, 19),
        ];

        for (input, start, end) in &expected_cases {
            let candidates: Vec<(usize, usize)> = find_payment_card_candidates(input)
                .map(|s| (s.start(), s.end()))
                .collect();
            assert_eq!(candidates, vec![(*start, *end)], "candidates: {input:?}");

            let report = scanner.scan(input)?;
            assert!(report.is_complete(), "{input:?}");
            assert_eq!(report.candidates_evaluated(), 1, "{input:?}");
            assert_eq!(report.findings().len(), 1, "{input:?}");
            assert_eq!(
                report.findings()[0].span().as_range(),
                *start..*end,
                "{input:?}"
            );
            assert_eq!(
                report.findings()[0].span().slice(input),
                Some(a),
                "{input:?}"
            );
        }

        // Fallback to eligible whole chain when preferred 4-4-4-4 fails Luhn (17, 18, 19 digits).
        let fallback_17 = format!(
            "4000 0000 0000 0000 {}",
            luhn_check_digit("4000000000000000")
        );
        let fallback_18 = format!(
            "4000 0000 0000 0000 0{}",
            luhn_check_digit("40000000000000000")
        );
        let fallback_19 = "4000 0000 0000 0000 006".to_owned();
        for fallback_card in [&fallback_17, &fallback_18, &fallback_19] {
            assert_eq!(
                find_payment_card_candidates(fallback_card)
                    .map(|s| (s.start(), s.end()))
                    .collect::<Vec<_>>(),
                vec![(0, 19)],
                "syntactic preferred span: {fallback_card:?}"
            );
            let report = scanner.scan(fallback_card)?;
            assert!(report.is_complete(), "{fallback_card:?}");
            assert_eq!(report.candidates_evaluated(), 2, "{fallback_card:?}");
            assert_eq!(report.findings().len(), 1, "{fallback_card:?}");
            assert_eq!(
                report.findings()[0].span().as_range(),
                0..fallback_card.len(),
                "{fallback_card:?}"
            );
        }

        // Budget exhaustion stops cleanly before evaluating the fallback.
        let one_cand = Scanner::builder()
            .with_budget(ScanBudget::new(1, 10))
            .register(PaymentCardDetector)
            .build()?;
        let budget_stop = one_cand.scan(&fallback_19)?;
        assert_eq!(
            budget_stop.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(budget_stop.candidates_evaluated(), 1);
        assert!(budget_stop.findings().is_empty());

        let two_cand = Scanner::builder()
            .with_budget(ScanBudget::new(2, 10))
            .register(PaymentCardDetector)
            .build()?;
        let budget_ok = two_cand.scan(&fallback_19)?;
        assert_eq!(budget_ok.status(), ScanStatus::Complete);
        assert_eq!(budget_ok.candidates_evaluated(), 2);
        assert_eq!(budget_ok.findings().len(), 1);
        assert_eq!(budget_ok.findings()[0].span().as_range(), 0..23);

        // Leading 1-digit exterior group has no whole-chain fallback when 4-4-4-4 fails Luhn.
        let leading_bad = format!("1 {a_bad}");
        assert_eq!(
            find_payment_card_candidates(&leading_bad)
                .map(|s| (s.start(), s.end()))
                .collect::<Vec<_>>(),
            vec![(2, 21)]
        );
        let leading_bad_report = scanner.scan(&leading_bad)?;
        assert!(leading_bad_report.is_complete());
        assert_eq!(leading_bad_report.candidates_evaluated(), 1);
        assert!(leading_bad_report.findings().is_empty());

        // Trailing exterior group with both preferred and fallback invalid evaluates both.
        let trailing_bad = format!("{a_bad} 19");
        assert!(!luhn_is_valid("453201511283036719"));
        let trailing_bad_report = scanner.scan(&trailing_bad)?;
        assert!(trailing_bad_report.is_complete());
        assert_eq!(trailing_bad_report.candidates_evaluated(), 2);
        assert!(trailing_bad_report.findings().is_empty());

        // Preserved rejections: 20..=25 chains, slash non-equivalents, interior slash,
        // dual exterior groups, leading zero on card, decimal/comma/hyphen guards.
        for rejected in [
            format!("{a} 2028"),
            format!("{a} 1234"),
            format!("2028 {a}"),
            format!("1234 {a}"),
            format!("{a} 2028/"),
            format!("{a} 2028 / 12"),
            format!("{a} 2028/ 12"),
            format!("{a} 2028:12"),
            format!("{a} 2028;12"),
            format!("/2028 {a}"),
            format!("12 / 2028 {a}"),
            format!("12/ 2028 {a}"),
            format!("12:2028 {a}"),
            "4532 0151 12/28 1283 0366".to_owned(),
            format!("{a}/12"),
            format!("12/{a}"),
            format!("1 {a} 1"),
            "1 0532 0151 1283 0366".to_owned(),
            format!("0,1 {a}"),
            format!("{a} 18,00"),
            format!("{a} 18.00"),
            format!("{a} 18-99"),
            format!("18-99 {a}"),
            format!("{a} 2028 12/28"),
            format!("12/28 2028 {a}"),
        ] {
            assert_eq!(
                find_payment_card_candidates(&rejected).count(),
                0,
                "unexpected candidate: {rejected:?}"
            );
            let report = scanner.scan(&rejected)?;
            assert!(report.is_complete(), "{rejected:?}");
            assert_eq!(report.candidates_evaluated(), 0, "{rejected:?}");
            assert!(report.findings().is_empty(), "{rejected:?}");
        }

        // Linear-time O(n) adversarial chains complete without quadratic rescanning.
        let ones = "1 ".repeat(50_000);
        assert_eq!(find_payment_card_candidates(&ones).count(), 0);
        let ones_report = scanner.scan(&ones)?;
        assert!(ones_report.is_complete());
        assert_eq!(ones_report.candidates_evaluated(), 0);
        assert!(ones_report.findings().is_empty());

        let fours = "4000 ".repeat(50_000);
        let fours_report = scanner.scan(&fours)?;
        assert!(fours_report.is_complete());
        assert!(fours_report.findings().is_empty());
        Ok(())
    }

    #[test]
    fn payment_card_utf8_grouping_space_symmetry_and_iban_overlap_suppression()
    -> Result<(), Box<dyn std::error::Error>> {
        let forward = Scanner::builder()
            .register(IbanDetector)
            .register(PaymentCardDetector)
            .build()?;
        let reverse = Scanner::builder()
            .register(PaymentCardDetector)
            .register(IbanDetector)
            .build()?;

        // NBSP, NNBSP, and mixed grouping spaces within a card and across card pairs.
        let nbsp_card = "4532\u{00A0}0151\u{00A0}1283\u{00A0}0366";
        let nnbsp_card = "4532\u{202F}0151\u{202F}1283\u{202F}0366";
        let mixed_card = "4532\u{00A0}0151\u{202F}1283 0366";
        for card in [nbsp_card, nnbsp_card, mixed_card] {
            let report = forward.scan(card)?;
            assert_eq!(report, reverse.scan(card)?, "{card:?}");
            assert!(report.is_complete(), "{card:?}");
            assert_eq!(report.findings().len(), 1, "{card:?}");
            assert_eq!(report.findings()[0].detector_id(), PaymentCardDetector::ID);
            assert_eq!(
                report.findings()[0].span().as_range(),
                0..card.len(),
                "{card:?}"
            );
            assert_eq!(report.findings()[0].span().slice(card), Some(card));
        }

        // Mixed space + hyphen and repeated spaces remain rejected.
        for rejected in [
            "4532\u{00A0}0151-1283\u{00A0}0366",
            "4532\u{202F}0151-1283\u{202F}0366",
            "4532\u{00A0} 0151 1283 0366",
            "4532 \u{202F}0151 1283 0366",
            "4532\u{00A0}\u{00A0}0151 1283 0366",
            "4532\u{202F}\u{202F}0151 1283 0366",
        ] {
            assert_eq!(
                find_payment_card_candidates(rejected).count(),
                0,
                "{rejected:?}"
            );
        }

        // Pair of space-grouped cards separated by NBSP/NNBSP partitions cleanly.
        for space in ["\u{00A0}", "\u{202F}"] {
            let pair = format!("{nbsp_card}{space}{nnbsp_card}");
            let second_start = nbsp_card.len() + space.len();
            let report = forward.scan(&pair)?;
            assert_eq!(report, reverse.scan(&pair)?, "{pair:?}");
            assert_eq!(report.findings().len(), 2, "{pair:?}");
            assert_eq!(report.findings()[0].span().as_range(), 0..nbsp_card.len());
            assert_eq!(
                report.findings()[1].span().as_range(),
                second_start..pair.len()
            );
        }

        // Valid IBAN overlap suppression with multibyte separators, trailing amounts,
        // and reversed detector registration order.
        let iban_cases = [
            "RO92\u{00A0}AAAA\u{00A0}4532\u{00A0}0151\u{00A0}1283\u{00A0}0366",
            "RO92\u{202F}AAAA\u{202F}4532\u{202F}0151\u{202F}1283\u{202F}0366",
            "RO92\u{00A0}AAAA\u{202F}4532 0151\u{00A0}1283\u{202F}0366",
            "RO92 AAAA 4532 0151 1283 0366 500 EUR",
            "RO92\u{00A0}AAAA\u{202F}4532\u{00A0}0151\u{202F}1283\u{00A0}0366\u{202F}500\u{00A0}EUR",
            "GB81\u{202F}WEST\u{00A0}4000\u{202F}0000\u{00A0}0000\u{202F}02 500 EUR",
        ];
        for input in iban_cases {
            assert_eq!(
                find_payment_card_candidates(input).count(),
                0,
                "card must be suppressed by valid IBAN: {input:?}"
            );
            let fwd = forward.scan(input)?;
            let rev = reverse.scan(input)?;
            assert_eq!(fwd, rev, "registration order mismatch: {input:?}");
            assert!(fwd.is_complete(), "{input:?}");
            assert_eq!(fwd.findings().len(), 1, "{input:?}");
            assert_eq!(
                fwd.findings()[0].detector_id(),
                IbanDetector::ID,
                "{input:?}"
            );
        }

        // Long raw IBAN layout (> 64 bytes, with > 64 bytes before the embedded card)
        // still suppresses the embedded payment card across NBSP/NNBSP separators.
        let bban_prefix = "AAAAAAAAAAAAAAAA"; // 16 chars
        let card13 = "4000000000006"; // 13 digits, Luhn-valid
        let rearranged = format!("{bban_prefix}{card13}RU00");
        let mut remainder = 0u32;
        for byte in rearranged.bytes() {
            if byte.is_ascii_digit() {
                remainder = (remainder * 10 + u32::from(byte - b'0')) % 97;
            } else {
                let value = u32::from(byte - b'A' + 10);
                remainder = (remainder * 100 + value) % 97;
            }
        }
        let check = 98 - remainder;
        let mut long_iban = format!("RU{check:02}");
        for ch in bban_prefix.chars() {
            long_iban.push('\u{202F}');
            long_iban.push(ch);
        }
        long_iban.push('\u{202F}');
        let card_offset = long_iban.len();
        long_iban.push_str("4000\u{202F}0000\u{202F}0000\u{202F}6");
        assert!(card_offset > 64, "prefix bytes before card: {card_offset}");
        assert!(long_iban.len() > 64 && long_iban.len() <= IBAN_MAX_RAW_LEN);

        let long_with_amount = format!("{long_iban} 500 EUR");
        assert_eq!(find_payment_card_candidates(&long_with_amount).count(), 0);
        let fwd = forward.scan(&long_with_amount)?;
        let rev = reverse.scan(&long_with_amount)?;
        assert_eq!(fwd, rev);
        assert!(fwd.is_complete());
        assert_eq!(fwd.findings().len(), 1);
        assert_eq!(fwd.findings()[0].detector_id(), IbanDetector::ID);
        assert_eq!(fwd.findings()[0].span().as_range(), 0..long_iban.len());
        Ok(())
    }

    #[test]
    fn slash_token_boundaries_are_complete_and_symmetric() -> Result<(), Box<dyn std::error::Error>>
    {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        let a = "4532 0151 1283 0366";
        assert_eq!(a.len(), 19);

        for space in [" ", "\u{00A0}", "\u{202F}"] {
            let separator_len = space.len();

            // Complete slash-delimited digit tokens remain independent in either order.
            for token in ["12/28", "24/12/2026", "1234/56", "12/2028", "12/08"] {
                for (input, expected_start) in [
                    (format!("{a}{space}{token}"), 0usize),
                    (format!("{token}{space}{a}"), token.len() + separator_len),
                ] {
                    let candidates: Vec<(usize, usize)> = find_payment_card_candidates(&input)
                        .map(|span| (span.start(), span.end()))
                        .collect();
                    assert_eq!(
                        candidates,
                        vec![(expected_start, expected_start + a.len())],
                        "candidates: {input:?}"
                    );
                    let report = scanner.scan(&input)?;
                    assert!(report.is_complete(), "{input:?}");
                    assert_eq!(report.candidates_evaluated(), 1, "{input:?}");
                    assert_eq!(report.findings().len(), 1, "{input:?}");
                    assert_eq!(
                        report.findings()[0].span().as_range(),
                        expected_start..expected_start + a.len(),
                        "{input:?}"
                    );
                }
            }

            // Trailing punctuation and wrapped slash tokens preserve the card.
            for (input, expected_start) in [
                (format!("{a}{space}12/28."), 0usize),
                (format!("(12/28){space}{a}"), 7 + separator_len),
                (format!("{a}{space}(12/28)"), 0),
                (format!("12/28.{space}{a}"), 6 + separator_len),
            ] {
                let candidates: Vec<(usize, usize)> = find_payment_card_candidates(&input)
                    .map(|span| (span.start(), span.end()))
                    .collect();
                assert_eq!(
                    candidates,
                    vec![(expected_start, expected_start + a.len())],
                    "candidates: {input:?}"
                );
                let report = scanner.scan(&input)?;
                assert!(report.is_complete(), "{input:?}");
                assert_eq!(report.candidates_evaluated(), 1, "{input:?}");
                assert_eq!(report.findings().len(), 1, "{input:?}");
                assert_eq!(
                    report.findings()[0].span().as_range(),
                    expected_start..expected_start + a.len(),
                    "{input:?}"
                );
            }

            // Non-digit, punctuation, and short/word neighbors detect the card in both orders.
            for token in [
                "a/0.", "12/.", "12/28.5.", "12/28é", "é12/28", "12/28a", "a12/28", "12/28/",
                "/12/28",
            ] {
                for (input, expected_start) in [
                    (format!("{a}{space}{token}"), 0usize),
                    (format!("{token}{space}{a}"), token.len() + separator_len),
                ] {
                    let candidates: Vec<(usize, usize)> = find_payment_card_candidates(&input)
                        .map(|span| (span.start(), span.end()))
                        .collect();
                    assert_eq!(
                        candidates,
                        vec![(expected_start, expected_start + a.len())],
                        "candidates: {input:?}"
                    );
                    let report = scanner.scan(&input)?;
                    assert!(report.is_complete(), "{input:?}");
                    assert_eq!(report.candidates_evaluated(), 1, "{input:?}");
                    assert_eq!(report.findings().len(), 1, "{input:?}");
                    assert_eq!(
                        report.findings()[0].span().as_range(),
                        expected_start..expected_start + a.len(),
                        "{input:?}"
                    );
                }
            }

            // A sentence period outside a malformed chain keeps a following or preceding card.
            for (input, expected_start) in [
                (format!("{a}.{space}2028/12.5"), 0usize),
                (
                    format!("2028/12.5.{space}{a}"),
                    "2028/12.5.".len() + separator_len,
                ),
            ] {
                let report = scanner.scan(&input)?;
                assert!(report.is_complete(), "{input:?}");
                assert_eq!(report.candidates_evaluated(), 1, "{input:?}");
                assert_eq!(report.findings().len(), 1, "{input:?}");
                assert_eq!(
                    report.findings()[0].span().as_range(),
                    expected_start..expected_start + a.len(),
                    "{input:?}"
                );
            }
            let rejected_sentence = format!("{a}{space}2028/12.5.");
            assert_eq!(
                find_payment_card_candidates(&rejected_sentence).count(),
                0,
                "unexpected candidate: {rejected_sentence:?}"
            );
            let rejected_report = scanner.scan(&rejected_sentence)?;
            assert!(rejected_report.is_complete(), "{rejected_sentence:?}");
            assert_eq!(
                rejected_report.candidates_evaluated(),
                0,
                "{rejected_sentence:?}"
            );
            assert!(
                rejected_report.findings().is_empty(),
                "{rejected_sentence:?}"
            );

            // True four-digit-adjacent slash continuations reject in both directions.
            for input in [
                format!("{a}{space}2028/12.5"),
                format!("5.12/2028{space}{a}"),
                format!("2028/12.5{space}{a}"),
                format!("{a}{space}2028/12,5"),
                format!("5,12/2028{space}{a}"),
                format!("2028/12,5{space}{a}"),
                format!("{a}{space}2028/12-1"),
                format!("1-12/2028{space}{a}"),
                format!("2028/12-1{space}{a}"),
                format!("{a}{space}2028/12a"),
                format!("a12/2028{space}{a}"),
                format!("{a}{space}2028/12é"),
                format!("é12/2028{space}{a}"),
                format!("{a}{space}2028/12/"),
                format!("/12/2028{space}{a}"),
            ] {
                assert_eq!(
                    find_payment_card_candidates(&input).count(),
                    0,
                    "unexpected candidate: {input:?}"
                );
                let report = scanner.scan(&input)?;
                assert!(report.is_complete(), "{input:?}");
                assert_eq!(report.candidates_evaluated(), 0, "{input:?}");
                assert!(report.findings().is_empty(), "{input:?}");
            }
        }

        // Preserve the existing split-slash spacing contract in both orders.
        for (input, expected_start) in [
            (format!("{a} 12 / 28"), 0usize),
            (format!("12 / 28 {a}"), 8),
        ] {
            let candidates: Vec<(usize, usize)> = find_payment_card_candidates(&input)
                .map(|span| (span.start(), span.end()))
                .collect();
            assert_eq!(
                candidates,
                vec![(expected_start, expected_start + a.len())],
                "candidates: {input:?}"
            );
            let report = scanner.scan(&input)?;
            assert!(report.is_complete(), "{input:?}");
            assert_eq!(report.candidates_evaluated(), 1, "{input:?}");
            assert_eq!(report.findings().len(), 1, "{input:?}");
            assert_eq!(
                report.findings()[0].span().as_range(),
                expected_start..expected_start + a.len(),
                "{input:?}"
            );
        }

        // Repeated malformed slash tokens scan in linear time and do not hide
        // independent cards before or after the chain.
        let heavy = "12/".repeat(50_000);
        assert_eq!(find_payment_card_candidates(&heavy).count(), 0);
        let heavy_report = scanner.scan(&heavy)?;
        assert!(heavy_report.is_complete());
        assert_eq!(heavy_report.candidates_evaluated(), 0);
        assert!(heavy_report.findings().is_empty());

        let heavy_with_card = format!("{heavy} {a}");
        let card_start = heavy.len() + 1;
        let candidates: Vec<(usize, usize)> = find_payment_card_candidates(&heavy_with_card)
            .map(|span| (span.start(), span.end()))
            .collect();
        assert_eq!(candidates, vec![(card_start, card_start + a.len())]);
        let heavy_card_report = scanner.scan(&heavy_with_card)?;
        assert!(heavy_card_report.is_complete());
        assert_eq!(heavy_card_report.candidates_evaluated(), 1);
        assert_eq!(heavy_card_report.findings().len(), 1);
        assert_eq!(
            heavy_card_report.findings()[0].span().as_range(),
            card_start..card_start + a.len()
        );

        let card_with_heavy = format!("{a} {heavy}");
        let report = scanner.scan(&card_with_heavy)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 1);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(report.findings()[0].span().as_range(), 0..a.len());
        Ok(())
    }

    #[test]
    fn slash_joined_cards_and_attached_expiries_recover_exact_spans_and_preserve_controls()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        let a = "4532 0151 1283 0366";
        let b = "4111 1111 1111 1111";
        let amex = "3782 822463 10005";

        // Two and three slash-joined cards, mixed lengths, and attached expiries in both orders.
        let positive_cases: Vec<(String, Vec<(usize, usize)>)> = vec![
            (format!("{a}/{b}"), vec![(0, 19), (20, 39)]),
            (format!("{b}/{a}"), vec![(0, 19), (20, 39)]),
            (format!("{a}/{amex}"), vec![(0, 19), (20, 37)]),
            (format!("{amex}/{a}"), vec![(0, 17), (18, 37)]),
            (format!("{a}/{b}/{a}"), vec![(0, 19), (20, 39), (40, 59)]),
            (format!("{a}/12/28"), vec![(0, 19)]),
            (format!("12/28/{a}"), vec![(6, 25)]),
            (format!("{a}/06/2028"), vec![(0, 19)]),
            (format!("06/2028/{a}"), vec![(8, 27)]),
            (format!("12/28/{a}/12/28"), vec![(6, 25)]),
            (format!("12/28/{a}/{b}/12/28"), vec![(6, 25), (26, 45)]),
            (format!("{a}/12/28 {b}"), vec![(0, 19), (26, 45)]),
            (format!("12/12/2026 {a}"), vec![(11, 30)]),
            (format!("Café {a}/{b}."), vec![(6, 25), (26, 45)]),
        ];
        for (input, expected) in &positive_cases {
            let candidates: Vec<(usize, usize)> = find_payment_card_candidates(input)
                .map(|span| (span.start(), span.end()))
                .collect();
            assert_eq!(candidates, *expected, "candidates: {input:?}");

            let report = scanner.scan(input)?;
            assert!(report.is_complete(), "{input:?}");
            assert_eq!(report.candidates_evaluated(), expected.len(), "{input:?}");
            let spans: Vec<(usize, usize)> = report
                .findings()
                .iter()
                .map(|f| (f.span().start(), f.span().end()))
                .collect();
            assert_eq!(spans, *expected, "findings: {input:?}");
        }

        // Malformed attached expiries, non-card slash fragments, and overlong chains stay rejected.
        for rejected in [
            format!("{a}/12"),
            format!("12/{a}"),
            format!("{a}/12/28.5"),
            format!("{a}/12/28,5"),
            format!("{a}/12/28-1"),
            format!("{a}/12/28/"),
            format!("{a}/12/28a"),
            format!("{a}/13/28"),
            format!("{a}/00/28"),
            format!("{a}/12/285"),
            format!("12.5/28/{a}"),
            format!("12,5/28/{a}"),
            format!("1-12/28/{a}"),
            format!("/12/28/{a}"),
            format!("a12/28/{a}"),
            format!("13/28/{a}"),
            format!("24/12/28/{a}"),
            format!("{a}/4111 1111 1111"),
            format!("4532 0151 1283/{b}"),
            format!("{b}/{a} 2028"),
            format!("{a} 2028/12.5"),
            format!("2028/12.5 {a}"),
            format!("{a} 2028"),
            format!("{a} 123456789"),
        ] {
            assert_eq!(
                find_payment_card_candidates(&rejected).count(),
                0,
                "unexpected candidate: {rejected:?}"
            );
            let report = scanner.scan(&rejected)?;
            assert!(report.is_complete(), "{rejected:?}");
            assert_eq!(report.candidates_evaluated(), 0, "{rejected:?}");
            assert!(report.findings().is_empty(), "{rejected:?}");
        }

        // Repeated slash-joined cards remain linear.
        let slash_heavy = format!("{a}/").repeat(2_000);
        let heavy_report = scanner.scan(&slash_heavy)?;
        assert!(heavy_report.is_complete());
        assert!(!heavy_report.findings().is_empty());
        Ok(())
    }

    #[test]
    fn narrow_tel_postal_suppression_preserves_unlabelled_ambiguous_and_ordinary_cards()
    -> Result<(), Box<dyn std::error::Error>> {
        let card_scanner = Scanner::builder().register(PaymentCardDetector).build()?;
        assert!(luhn_is_valid("61234567828018"));
        assert!(luhn_is_valid("71234567828016"));
        assert!(luhn_is_valid("51234567828010"));

        // Suppressed: standalone ASCII case-insensitive Tel. + horizontal gap + valid
        // compact Spanish phone ([6-9][0-9]{8}) + single grouping space + 5-digit group.
        for suppressed in [
            "Tel. 612345678 28018 Madrid",
            "Tel. 612345678\u{00A0}28018 Madrid",
            "Tel. 612345678\u{202F}28018 Madrid",
            "tel. 612345678\u{00A0}28018 Madrid",
            "TEL. 612345678\u{00A0}28018 Madrid",
            "tEl.\t612345678\u{00A0}28018 Madrid",
            "Tel.\u{00A0}612345678\u{202F}28018",
            "Field: Tel.  712345678\u{00A0}28016",
        ] {
            assert_eq!(
                find_payment_card_candidates(suppressed).count(),
                0,
                "unexpected candidate: {suppressed:?}"
            );
            let report = card_scanner.scan(suppressed)?;
            assert!(report.is_complete(), "{suppressed:?}");
            assert_eq!(report.candidates_evaluated(), 0, "{suppressed:?}");
            assert!(report.findings().is_empty(), "{suppressed:?}");
        }

        // Preserved: unlabelled 9+5, 9+9, non-Spanish prefix, zero gap, newline,
        // non-ASCII label, embedded label, underscore-attached, distant label,
        // hyphen-grouped, and ordinary 4-4-4-4 cards.
        for (preserved, expected_slice) in [
            ("612345678\u{00A0}28018 Madrid", "612345678\u{00A0}28018"),
            (
                "Tel. 612345678\u{202F}712345676",
                "612345678\u{202F}712345676",
            ),
            (
                "Tel. 512345678\u{00A0}28010 Madrid",
                "512345678\u{00A0}28010",
            ),
            (
                "Tel.612345678\u{00A0}28018 Madrid",
                "612345678\u{00A0}28018",
            ),
            (
                "Tel.\n612345678\u{00A0}28018 Madrid",
                "612345678\u{00A0}28018",
            ),
            (
                "Tel.\r\n612345678\u{00A0}28018 Madrid",
                "612345678\u{00A0}28018",
            ),
            (
                "Tél. 612345678\u{00A0}28018 Madrid",
                "612345678\u{00A0}28018",
            ),
            (
                "Tel: 612345678\u{00A0}28018 Madrid",
                "612345678\u{00A0}28018",
            ),
            (
                "Hotel. 612345678\u{00A0}28018 Madrid",
                "612345678\u{00A0}28018",
            ),
            (
                "my_tel. 612345678\u{00A0}28018 Madrid",
                "612345678\u{00A0}28018",
            ),
            (
                "Tel. info 612345678\u{00A0}28018 Madrid",
                "612345678\u{00A0}28018",
            ),
            ("Tel. 612345678-28018 Madrid", "612345678-28018"),
            ("Tel. 4532 0151 1283 0366", "4532 0151 1283 0366"),
        ] {
            let report = card_scanner.scan(preserved)?;
            assert!(report.is_complete(), "{preserved:?}");
            assert_eq!(report.findings().len(), 1, "{preserved:?}");
            assert_eq!(
                report.findings()[0].span().slice(preserved),
                Some(expected_slice),
                "{preserved:?}"
            );
        }

        // Extending valid IBAN after an invoice prefix still suppresses its embedded card.
        let both = Scanner::builder()
            .register(IbanDetector)
            .register(PaymentCardDetector)
            .build()?;
        let invoice_card_iban = "Factura DE2026 IBAN RO92 AAAA 4532 0151 1283 0366";
        let report = both.scan(invoice_card_iban)?;
        assert!(report.is_complete());
        assert_eq!(report.findings().len(), 1);
        assert_eq!(report.findings()[0].detector_id(), IbanDetector::ID);
        assert_eq!(
            report.findings()[0].span().slice(invoice_card_iban),
            Some("RO92 AAAA 4532 0151 1283 0366")
        );
        Ok(())
    }
}
