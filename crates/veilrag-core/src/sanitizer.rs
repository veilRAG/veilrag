//! Deterministic in-memory sanitization planning for VeilRAG.
//!
//! Plans fixed-mask and per-document pseudonymization edits over borrowed
//! source text and decoded views without copying sensitive values or
//! retaining reverse mappings.

use std::collections::HashMap;
use std::error::Error;
use std::fmt;
use std::ops::Range;

use crate::span::Span;

const MAX_DOCUMENT_BYTES: usize = 10 * 1024 * 1024;
const MAX_ACTIONS: usize = 10_000;
const MAX_MAPPINGS: usize = 10_000;
const MAX_DECODED_VIEWS: usize = 100_000;
const FIXED_TOKEN_LEN: usize = 10;
const NUMBERED_TOKEN_LEN: usize = 16;
const NUMBERED_PREFIX: &str = "[REDACTED_";
const MIN_ORDINAL: u32 = 1;
const MAX_ORDINAL: u32 = 99_999;
const BITSET_WORDS: usize = (MAX_ORDINAL as usize).div_ceil(64);

/// Replacement strategy for actionable matches in a single document.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// Replace every actionable span with the fixed `[REDACTED]` token.
    Mask,
    /// Assign deterministic per-document `[REDACTED_00001]`–`[REDACTED_99999]`
    /// tokens to isolated spans by exact decoded value, and fixed `[REDACTED]`
    /// to overlapping span unions.
    Pseudonymize,
}

/// Replacement token selected for one output edit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Token {
    /// Fixed mask token `[REDACTED]` (10 ASCII bytes).
    Mask,
    /// Per-document numbered pseudonym `[REDACTED_00001]`–`[REDACTED_99999]` (16 ASCII bytes).
    Numbered(u32),
}

impl Token {
    const fn encoded_len(self) -> usize {
        match self {
            Self::Mask => FIXED_TOKEN_LEN,
            Self::Numbered(_) => NUMBERED_TOKEN_LEN,
        }
    }
}

/// Privacy-safe failure category returned by [`plan`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlanError {
    /// Caller supplied an invalid range, empty decoded value, conflicting
    /// duplicate range, or excess decoded view count.
    InvalidInput,
    /// Action count or active pseudonym mapping count exceeded 10,000.
    MappingLimit,
    /// No free numbered pseudonym ordinal remained in `1..=99_999`.
    TokenExhausted,
    /// Original source, decoded views, decoded match, or planned output
    /// exceeded the inclusive 10 MiB byte limit.
    ByteLimit,
    /// Fallible heap allocation failed while building the plan.
    AllocationFailed,
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidInput => f.write_str("invalid sanitization input"),
            Self::MappingLimit => f.write_str("sanitization mapping limit exceeded"),
            Self::TokenExhausted => f.write_str("sanitization pseudonym ordinals exhausted"),
            Self::ByteLimit => f.write_str("sanitization byte limit exceeded"),
            Self::AllocationFailed => f.write_str("sanitization allocation failed"),
        }
    }
}

impl Error for PlanError {}

/// Borrowed actionable match to plan against the original source bytes.
#[derive(Clone, Eq, PartialEq)]
pub struct Action<'a> {
    /// Half-open UTF-8 byte range in the original source document.
    pub range: Range<usize>,
    /// Borrowed decoded text corresponding to `range` (exact bytes for pseudonymization).
    pub decoded: &'a str,
}

impl fmt::Debug for Action<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Action")
            .field("range", &self.range)
            .finish_non_exhaustive()
    }
}

/// One validated non-overlapping replacement edit in ascending source order.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Edit {
    start: usize,
    end: usize,
    token: Token,
}

impl Edit {
    /// Returns the half-open UTF-8 byte range in the original source.
    pub const fn range(&self) -> Range<usize> {
        self.start..self.end
    }

    /// Returns the replacement token for this edit.
    pub const fn token(&self) -> Token {
        self.token
    }
}

impl fmt::Debug for Edit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Edit")
            .field("range", &self.range())
            .field("token", &self.token)
            .finish()
    }
}

/// Deterministic, privacy-safe replacement plan for a single document.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plan {
    edits: Vec<Edit>,
    output_len: usize,
    mapping_count: usize,
}

impl Plan {
    /// Returns strictly non-overlapping edits sorted in ascending source order.
    pub fn edits(&self) -> &[Edit] {
        &self.edits
    }

    /// Returns the exact UTF-8 byte length of the sanitized document.
    pub const fn output_len(&self) -> usize {
        self.output_len
    }

    /// Returns the number of distinct decoded values assigned numbered tokens.
    pub const fn mapping_count(&self) -> usize {
        self.mapping_count
    }
}

#[derive(Clone, Copy)]
struct PlanLimits {
    max_document_bytes: usize,
    max_actions: usize,
    max_mappings: usize,
    max_decoded_views: usize,
}

impl PlanLimits {
    const DEFAULT: Self = Self {
        max_document_bytes: MAX_DOCUMENT_BYTES,
        max_actions: MAX_ACTIONS,
        max_mappings: MAX_MAPPINGS,
        max_decoded_views: MAX_DECODED_VIEWS,
    };
}

#[derive(Clone, Copy)]
struct Candidate<'a> {
    start: usize,
    end: usize,
    decoded: Option<&'a str>,
}

struct ReservedOrdinals {
    words: Vec<u64>,
    next_index: usize,
}

impl ReservedOrdinals {
    fn try_new() -> Result<Self, PlanError> {
        let mut words = Vec::new();
        words
            .try_reserve_exact(BITSET_WORDS)
            .map_err(|_| PlanError::AllocationFailed)?;
        words.resize(BITSET_WORDS, 0u64);
        Ok(Self {
            words,
            next_index: 0,
        })
    }

    fn mark(&mut self, ordinal: u32) {
        if !(MIN_ORDINAL..=MAX_ORDINAL).contains(&ordinal) {
            return;
        }
        let idx = (ordinal - 1) as usize;
        let word = idx / 64;
        let bit = idx % 64;
        if let Some(slot) = self.words.get_mut(word) {
            *slot |= 1u64 << bit;
        }
    }

    fn allocate_next(&mut self) -> Result<u32, PlanError> {
        while self.next_index < MAX_ORDINAL as usize {
            let word_idx = self.next_index / 64;
            let bit_offset = self.next_index % 64;
            let Some(&word) = self.words.get(word_idx) else {
                return Err(PlanError::TokenExhausted);
            };
            let masked = word | ((1u64 << bit_offset) - 1);
            if masked == u64::MAX {
                self.next_index = (word_idx + 1).saturating_mul(64);
                continue;
            }
            let free_bit = masked.trailing_ones() as usize;
            let found_idx = word_idx * 64 + free_bit;
            if found_idx >= MAX_ORDINAL as usize {
                return Err(PlanError::TokenExhausted);
            }
            self.next_index = found_idx + 1;
            let ordinal = u32::try_from(found_idx + 1).map_err(|_| PlanError::TokenExhausted)?;
            return Ok(ordinal);
        }
        Err(PlanError::TokenExhausted)
    }
}

/// Builds a deterministic replacement [`Plan`] for one document.
///
/// Plain-text callers pass `&[]` for `decoded_views`; structured callers pass
/// the complete decoded segment views so escaped existing numbered placeholders
/// are reserved before allocation. All lookup state is released before return.
pub fn plan(
    source: &str,
    decoded_views: &[&str],
    actions: &[Action<'_>],
    mode: Mode,
) -> Result<Plan, PlanError> {
    plan_with_limits(source, decoded_views, actions, mode, PlanLimits::DEFAULT)
}

fn plan_with_limits(
    source: &str,
    decoded_views: &[&str],
    actions: &[Action<'_>],
    mode: Mode,
    limits: PlanLimits,
) -> Result<Plan, PlanError> {
    if source.len() > limits.max_document_bytes {
        return Err(PlanError::ByteLimit);
    }
    validate_decoded_views(decoded_views, limits)?;
    if actions.len() > limits.max_actions {
        return Err(PlanError::MappingLimit);
    }

    if actions.is_empty() {
        return Ok(Plan {
            edits: Vec::new(),
            output_len: source.len(),
            mapping_count: 0,
        });
    }

    let mut candidates = Vec::new();
    candidates
        .try_reserve_exact(actions.len())
        .map_err(|_| PlanError::AllocationFailed)?;

    for action in actions {
        let span = Span::new(source, action.range.start, action.range.end)
            .map_err(|_| PlanError::InvalidInput)?;
        if action.decoded.is_empty() {
            return Err(PlanError::InvalidInput);
        }
        if action.decoded.len() > limits.max_document_bytes {
            return Err(PlanError::ByteLimit);
        }
        candidates.push(Candidate {
            start: span.start(),
            end: span.end(),
            decoded: Some(action.decoded),
        });
    }

    // In-place unstable sort avoids auxiliary heap allocation while keeping
    // all identical `(start, end)` ranges contiguous for conflict checking.
    candidates.sort_unstable_by_key(|candidate| (candidate.start, candidate.end));

    for pair in candidates.windows(2) {
        let [prev, curr] = pair else {
            continue;
        };
        if prev.start == curr.start && prev.end == curr.end && prev.decoded != curr.decoded {
            return Err(PlanError::InvalidInput);
        }
    }

    let has_isolated = merge_overlapping_in_place(&mut candidates);

    let mut edits = Vec::new();
    edits
        .try_reserve_exact(candidates.len())
        .map_err(|_| PlanError::AllocationFailed)?;

    let mapping_count = match mode {
        Mode::Mask => {
            push_all_masks(&candidates, &mut edits);
            0
        }
        Mode::Pseudonymize if !has_isolated => {
            push_all_masks(&candidates, &mut edits);
            0
        }
        Mode::Pseudonymize => {
            assign_pseudonyms(source, decoded_views, &candidates, limits, &mut edits)?
        }
    };

    drop(candidates);
    let output_len = compute_output_len(source.len(), &edits, limits.max_document_bytes)?;

    Ok(Plan {
        edits,
        output_len,
        mapping_count,
    })
}

fn validate_decoded_views(decoded_views: &[&str], limits: PlanLimits) -> Result<(), PlanError> {
    if decoded_views.len() > limits.max_decoded_views {
        return Err(PlanError::InvalidInput);
    }
    let mut total_bytes = 0usize;
    for view in decoded_views {
        total_bytes = total_bytes
            .checked_add(view.len())
            .ok_or(PlanError::ByteLimit)?;
        if total_bytes > limits.max_document_bytes {
            return Err(PlanError::ByteLimit);
        }
    }
    Ok(())
}

fn merge_overlapping_in_place(candidates: &mut Vec<Candidate<'_>>) -> bool {
    let mut write = 0usize;
    let mut read = 0usize;
    let mut has_isolated = false;

    while read < candidates.len() {
        let start = candidates[read].start;
        let mut end = candidates[read].end;
        let first_decoded = candidates[read].decoded;
        let mut overlapped = false;
        read += 1;

        while read < candidates.len() && candidates[read].start < end {
            overlapped = true;
            if candidates[read].end > end {
                end = candidates[read].end;
            }
            read += 1;
        }

        let decoded = if overlapped {
            None
        } else {
            has_isolated = true;
            first_decoded
        };
        candidates[write] = Candidate {
            start,
            end,
            decoded,
        };
        write += 1;
    }

    candidates.truncate(write);
    has_isolated
}

fn push_all_masks(candidates: &[Candidate<'_>], edits: &mut Vec<Edit>) {
    for candidate in candidates {
        edits.push(Edit {
            start: candidate.start,
            end: candidate.end,
            token: Token::Mask,
        });
    }
}

fn assign_pseudonyms(
    source: &str,
    decoded_views: &[&str],
    candidates: &[Candidate<'_>],
    limits: PlanLimits,
    edits: &mut Vec<Edit>,
) -> Result<usize, PlanError> {
    let mut reserved = ReservedOrdinals::try_new()?;
    reserve_placeholders_in(source, &mut reserved);
    for view in decoded_views {
        reserve_placeholders_in(view, &mut reserved);
    }

    let mut mappings: HashMap<&str, u32> = HashMap::new();
    for candidate in candidates {
        let token = match candidate.decoded {
            None => Token::Mask,
            Some(decoded) => {
                if let Some(&ordinal) = mappings.get(decoded) {
                    Token::Numbered(ordinal)
                } else {
                    if mappings.len() >= limits.max_mappings {
                        return Err(PlanError::MappingLimit);
                    }
                    let ordinal = reserved.allocate_next()?;
                    mappings
                        .try_reserve(1)
                        .map_err(|_| PlanError::AllocationFailed)?;
                    mappings.insert(decoded, ordinal);
                    Token::Numbered(ordinal)
                }
            }
        };
        edits.push(Edit {
            start: candidate.start,
            end: candidate.end,
            token,
        });
    }

    Ok(mappings.len())
}

fn reserve_placeholders_in(text: &str, reserved: &mut ReservedOrdinals) {
    let bytes = text.as_bytes();
    let mut offset = 0usize;
    while let Some(rel) = text
        .get(offset..)
        .and_then(|tail| tail.find(NUMBERED_PREFIX))
    {
        let Some(match_start) = offset.checked_add(rel) else {
            break;
        };
        let Some(digits_start) = match_start.checked_add(NUMBERED_PREFIX.len()) else {
            break;
        };
        let Some(token_end) = digits_start.checked_add(6) else {
            break;
        };
        let Some(suffix) = bytes.get(digits_start..token_end) else {
            break;
        };
        if let Some(ordinal) = parse_numbered_suffix(suffix) {
            if ordinal >= MIN_ORDINAL {
                reserved.mark(ordinal);
            }
            offset = token_end;
        } else {
            offset = digits_start;
        }
    }
}

fn parse_numbered_suffix(suffix: &[u8]) -> Option<u32> {
    let &[d0, d1, d2, d3, d4, b']'] = suffix else {
        return None;
    };
    let mut value = 0u32;
    for byte in [d0, d1, d2, d3, d4] {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u32::from(byte - b'0');
    }
    Some(value)
}

fn compute_output_len(
    source_len: usize,
    edits: &[Edit],
    max_document_bytes: usize,
) -> Result<usize, PlanError> {
    let mut cursor = 0usize;
    let mut total = 0usize;

    for edit in edits {
        let untouched = edit
            .start
            .checked_sub(cursor)
            .ok_or(PlanError::InvalidInput)?;
        total = total.checked_add(untouched).ok_or(PlanError::ByteLimit)?;
        total = total
            .checked_add(edit.token.encoded_len())
            .ok_or(PlanError::ByteLimit)?;
        if total > max_document_bytes {
            return Err(PlanError::ByteLimit);
        }
        cursor = edit.end;
    }

    let tail = source_len
        .checked_sub(cursor)
        .ok_or(PlanError::InvalidInput)?;
    total = total.checked_add(tail).ok_or(PlanError::ByteLimit)?;
    if total > max_document_bytes {
        return Err(PlanError::ByteLimit);
    }

    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::{
        Action, MAX_ORDINAL, Mode, PlanError, PlanLimits, ReservedOrdinals, Token,
        parse_numbered_suffix, plan_with_limits, reserve_placeholders_in,
    };

    #[test]
    fn parse_numbered_suffix_validates_exact_five_ascii_digits_and_bracket() {
        assert_eq!(parse_numbered_suffix(b"00000]"), Some(0));
        assert_eq!(parse_numbered_suffix(b"00001]"), Some(1));
        assert_eq!(parse_numbered_suffix(b"99999]"), Some(99_999));
        assert_eq!(parse_numbered_suffix(b"00001"), None);
        assert_eq!(parse_numbered_suffix(b"00001]]"), None);
        assert_eq!(parse_numbered_suffix(b"0001a]"), None);
        assert_eq!(parse_numbered_suffix(b"00001["), None);
        assert_eq!(parse_numbered_suffix(b" 0001]"), None);
    }

    #[test]
    fn reserve_placeholders_handles_nested_prefix_fragments_and_zero_ordinal()
    -> Result<(), PlanError> {
        let mut reserved = ReservedOrdinals::try_new()?;
        let text = concat!(
            "[REDACTED_00000]",
            "[REDACTED_[REDACTED_00001]]",
            "[REDACTED_0000[REDACTED_00002]",
            "[REDACTED_00000[REDACTED_00003]",
            "[REDACTED_00004",
            "[REDACTED_000005]",
            "[redacted_00006]",
            "[REDACTED]"
        );
        reserve_placeholders_in(text, &mut reserved);

        assert_eq!(reserved.allocate_next()?, 4);
        assert_eq!(reserved.allocate_next()?, 5);
        assert_eq!(reserved.allocate_next()?, 6);
        Ok(())
    }

    #[test]
    fn bitset_crosses_word_boundaries_and_stops_at_max_ordinal() -> Result<(), PlanError> {
        let mut reserved = ReservedOrdinals::try_new()?;
        for ord in 1..=65 {
            reserved.mark(ord);
        }
        assert_eq!(reserved.allocate_next()?, 66);

        let mut near_end = ReservedOrdinals::try_new()?;
        for ord in 1..MAX_ORDINAL {
            near_end.mark(ord);
        }
        assert_eq!(near_end.allocate_next()?, MAX_ORDINAL);
        assert_eq!(near_end.allocate_next(), Err(PlanError::TokenExhausted));
        Ok(())
    }

    #[test]
    fn active_mapping_limit_enforced_independently_of_action_limit() -> Result<(), PlanError> {
        let source = "a b c d";
        let limits = PlanLimits {
            max_document_bytes: 1024,
            max_actions: 10,
            max_mappings: 2,
            max_decoded_views: 10,
        };
        let repeated_two_unique = [
            Action {
                range: 0..1,
                decoded: "a",
            },
            Action {
                range: 2..3,
                decoded: "b",
            },
            Action {
                range: 4..5,
                decoded: "a",
            },
        ];
        let plan = plan_with_limits(
            source,
            &[],
            &repeated_two_unique,
            Mode::Pseudonymize,
            limits,
        )?;
        assert_eq!(plan.mapping_count(), 2);
        assert_eq!(plan.edits().len(), 3);
        assert_eq!(plan.edits()[0].token(), Token::Numbered(1));
        assert_eq!(plan.edits()[1].token(), Token::Numbered(2));
        assert_eq!(plan.edits()[2].token(), Token::Numbered(1));

        let three_unique = [
            Action {
                range: 0..1,
                decoded: "a",
            },
            Action {
                range: 2..3,
                decoded: "b",
            },
            Action {
                range: 4..5,
                decoded: "c",
            },
        ];
        assert_eq!(
            plan_with_limits(source, &[], &three_unique, Mode::Pseudonymize, limits),
            Err(PlanError::MappingLimit)
        );
        Ok(())
    }

    #[test]
    fn plan_error_display_and_debug_are_nonempty_and_safe() {
        let errors = [
            PlanError::InvalidInput,
            PlanError::MappingLimit,
            PlanError::TokenExhausted,
            PlanError::ByteLimit,
            PlanError::AllocationFailed,
        ];
        for err in errors {
            assert!(!err.to_string().is_empty());
            assert!(!format!("{err:?}").is_empty());
        }
    }
}
