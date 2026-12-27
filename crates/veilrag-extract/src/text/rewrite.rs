//! Format-preserving, verified sanitization rewriter for VeilRAG.
//!
//! [`prepare`] parses a complete UTF-8 source document using the crate's
//! bounded grammars, borrows untouched field text directly where possible, and
//! retains decoded escape sequences in wipe-backed storage alongside bounded
//! mapping metadata. [`Document::rewrite`] independently validates every edit
//! range and token, splices original bytes into a wipe-backed [`SensitiveText`],
//! and reparses the result to verify unchanged structure and expected decoded
//! field values before returning it.

use core::fmt;
use core::mem::size_of;
use core::ops::Range;

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::buffer::SensitiveBuffer;
use crate::text::{
    CsvTerminator, DotenvQuoting, InputEnd, LimitKind, LineEnding, ParseError, ParseLimits,
    ParseResult, SegmentKind, SegmentSink, StructureEvent, csv, dotenv, json,
};
use crate::{DocumentFormat, SensitiveText};

const MAX_DOCUMENT_BYTES: usize = 10 * 1024 * 1024;
const MAX_EDITS: usize = 10_000;
const FIXED_TOKEN: &[u8] = b"[REDACTED]";
const FIXED_TOKEN_LEN: usize = FIXED_TOKEN.len();
const NUMBERED_PREFIX: &[u8] = b"[REDACTED_";
const NUMBERED_TOKEN_LEN: usize = 16;
const MIN_ORDINAL: u32 = 1;
const MAX_ORDINAL: u32 = 99_999;

/// Fixed logical metadata charge for one retained field entry.
const LOGICAL_FIELD_BYTES: usize = 28;
/// Fixed logical metadata charge for one retained escape checkpoint.
const LOGICAL_CHECKPOINT_BYTES: usize = 32;

const PHYSICAL_FIELD_BYTES: usize = size_of::<FieldEntry>();
const PHYSICAL_CHECKPOINT_BYTES: usize = size_of::<Checkpoint>();

const _: () = assert!(PHYSICAL_FIELD_BYTES > 0 && PHYSICAL_FIELD_BYTES <= LOGICAL_FIELD_BYTES);
const _: () =
    assert!(PHYSICAL_CHECKPOINT_BYTES > 0 && PHYSICAL_CHECKPOINT_BYTES <= LOGICAL_CHECKPOINT_BYTES);

/// Structural role of one field emitted by [`Document::fields`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FieldKind {
    Text,
    CsvCell,
    JsonKey,
    JsonString,
    JsonNumber,
    DotenvKey,
    DotenvValue,
    DotenvComment,
}

impl FieldKind {
    const fn is_editable(self) -> bool {
        matches!(
            self,
            Self::Text | Self::CsvCell | Self::JsonString | Self::DotenvValue
        )
    }

    const fn from_segment(kind: SegmentKind) -> Self {
        match kind {
            SegmentKind::CsvCell => Self::CsvCell,
            SegmentKind::JsonKey => Self::JsonKey,
            SegmentKind::JsonString => Self::JsonString,
            SegmentKind::JsonNumber => Self::JsonNumber,
            SegmentKind::DotenvKey => Self::DotenvKey,
            SegmentKind::DotenvValue => Self::DotenvValue,
            SegmentKind::DotenvComment => Self::DotenvComment,
        }
    }
}

/// Fixed-format replacement token applied by [`Document::rewrite`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Replacement {
    Mask,
    Numbered(u32),
}

/// Original-byte edit request for [`Document::rewrite`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Edit {
    pub range: Range<usize>,
    pub replacement: Replacement,
}

/// Privacy-safe failure category returned by [`prepare`] and [`Document::rewrite`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RewriteError {
    Syntax,
    Limit,
    InvalidMapping,
    UnsafeField,
    InvalidToken,
    StructureChanged,
    AllocationFailed,
}

impl fmt::Display for RewriteError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Syntax => formatter.write_str("invalid document syntax"),
            Self::Limit => formatter.write_str("document rewrite limit exceeded"),
            Self::InvalidMapping => formatter.write_str("invalid edit source mapping"),
            Self::UnsafeField => formatter.write_str("edit targets a non-editable field"),
            Self::InvalidToken => formatter.write_str("invalid replacement token ordinal"),
            Self::StructureChanged => formatter.write_str("rewritten document structure changed"),
            Self::AllocationFailed => formatter.write_str("document rewrite allocation failed"),
        }
    }
}

impl std::error::Error for RewriteError {}

#[derive(Clone, Copy)]
struct RewriteLimits {
    max_document_bytes: usize,
    max_edits: usize,
    parse: ParseLimits,
}

impl Default for RewriteLimits {
    fn default() -> Self {
        Self {
            max_document_bytes: MAX_DOCUMENT_BYTES,
            max_edits: MAX_EDITS,
            parse: ParseLimits::default(),
        }
    }
}

#[derive(Clone, Copy)]
struct FieldEntry {
    kind: FieldKind,
    has_decoded: bool,
    source_start: u32,
    source_end: u32,
    decoded_start: u32,
    decoded_end: u32,
    cp_start: u32,
    cp_len: u32,
}

impl FieldEntry {
    const fn source_range(self) -> Range<usize> {
        (self.source_start as usize)..(self.source_end as usize)
    }

    const fn checkpoint_range(self) -> Range<usize> {
        let start = self.cp_start as usize;
        start..(start + self.cp_len as usize)
    }
}

#[derive(Clone, Copy)]
struct Checkpoint {
    decoded_start: u32,
    decoded_end: u32,
    source_start: u32,
    source_end: u32,
}

/// Prepared document view ready for field inspection and verified rewriting.
pub struct Document<'s> {
    format: DocumentFormat,
    source: &'s str,
    fields: Vec<FieldEntry>,
    checkpoints: Vec<Checkpoint>,
    decoded: SensitiveBuffer,
    total_decoded_bytes: usize,
    structure_digest: [u8; 32],
    limits: RewriteLimits,
}

impl fmt::Debug for Document<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Document")
            .field("format", &self.format)
            .field("source_len", &self.source.len())
            .field("field_count", &self.fields.len())
            .field("checkpoint_count", &self.checkpoints.len())
            .field("decoded_bytes", &self.total_decoded_bytes)
            .finish()
    }
}

/// Borrowed handle to one parsed field inside a [`Document`].
#[derive(Clone, Copy)]
pub struct Field<'a> {
    kind: FieldKind,
    text: &'a str,
    source_start: usize,
    source_end: usize,
    checkpoints: &'a [Checkpoint],
}

impl fmt::Debug for Field<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Field")
            .field("kind", &self.kind)
            .field("source_range", &(self.source_start..self.source_end))
            .field("decoded_len", &self.text.len())
            .field("checkpoint_count", &self.checkpoints.len())
            .finish()
    }
}

impl<'a> Field<'a> {
    /// Returns the structural role of this field.
    pub fn kind(self) -> FieldKind {
        self.kind
    }

    /// Returns the decoded UTF-8 text of this field.
    pub fn as_str(self) -> &'a str {
        self.text
    }

    /// Returns the original-byte range of this field's content, excluding
    /// surrounding quotes and structural delimiters.
    pub fn source_range(self) -> Range<usize> {
        self.source_start..self.source_end
    }

    /// Maps a nonempty decoded UTF-8 range inside this field to the original
    /// source range covering complete escape atoms.
    pub fn map_range(self, decoded: Range<usize>) -> Option<Range<usize>> {
        if decoded.start >= decoded.end || decoded.end > self.text.len() {
            return None;
        }
        if !self.text.is_char_boundary(decoded.start) || !self.text.is_char_boundary(decoded.end) {
            return None;
        }
        let start = map_decoded_pos(self.source_start, self.checkpoints, decoded.start)?;
        let end = map_decoded_pos(self.source_start, self.checkpoints, decoded.end)?;
        (start < end && end <= self.source_end).then_some(start..end)
    }
}

struct FieldsIter<'a> {
    source: &'a str,
    decoded_str: &'a str,
    checkpoints: &'a [Checkpoint],
    entries: core::slice::Iter<'a, FieldEntry>,
}

impl<'a> Iterator for FieldsIter<'a> {
    type Item = Field<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let entry = *self.entries.next()?;
        Some(make_field(
            self.source,
            self.decoded_str,
            self.checkpoints,
            entry,
        ))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.entries.len();
        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for FieldsIter<'_> {
    fn len(&self) -> usize {
        self.entries.len()
    }
}

fn make_field<'a>(
    source: &'a str,
    decoded_str: &'a str,
    checkpoints: &'a [Checkpoint],
    entry: FieldEntry,
) -> Field<'a> {
    let source_range = entry.source_range();
    let text = if entry.has_decoded {
        let range = (entry.decoded_start as usize)..(entry.decoded_end as usize);
        decoded_str.get(range).unwrap_or_default()
    } else {
        source.get(source_range.clone()).unwrap_or_default()
    };
    let cp_range = entry.checkpoint_range();
    let field_checkpoints = checkpoints.get(cp_range).unwrap_or_default();
    Field {
        kind: entry.kind,
        text,
        source_start: source_range.start,
        source_end: source_range.end,
        checkpoints: field_checkpoints,
    }
}

/// Parses a complete UTF-8 source document in `format` and prepares borrowed
/// and wipe-backed field views for verified rewriting.
pub fn prepare(format: DocumentFormat, source: &str) -> Result<Document<'_>, RewriteError> {
    prepare_with_limits(format, source, RewriteLimits::default())
}

fn prepare_with_limits(
    format: DocumentFormat,
    source: &str,
    limits: RewriteLimits,
) -> Result<Document<'_>, RewriteError> {
    #[cfg(test)]
    return prepare_internal(format, source, limits, None, None, None);

    #[cfg(not(test))]
    prepare_internal(format, source, limits)
}

#[cfg(test)]
struct AllocFault {
    remaining: usize,
}

#[cfg(test)]
impl AllocFault {
    fn check(&mut self) -> Result<(), ()> {
        if self.remaining == 0 {
            return Err(());
        }
        self.remaining -= 1;
        Ok(())
    }
}

fn prepare_internal<'s>(
    format: DocumentFormat,
    source: &'s str,
    limits: RewriteLimits,
    #[cfg(test)] decoded_drop_observer: Option<crate::buffer::FullDropObserver>,
    #[cfg(test)] decoded_growth_observer: Option<crate::buffer::GrowthObserver>,
    #[cfg(test)] alloc_fault: Option<&mut AllocFault>,
) -> Result<Document<'s>, RewriteError> {
    if source.len() > limits.max_document_bytes {
        return Err(RewriteError::Limit);
    }

    let mut sink = PrepareSink::new(
        source,
        limits,
        #[cfg(test)]
        decoded_drop_observer,
        #[cfg(test)]
        decoded_growth_observer,
        #[cfg(test)]
        alloc_fault,
    );

    let parse_result = match format {
        DocumentFormat::Text | DocumentFormat::Markdown => sink.prepare_plain_text(),
        DocumentFormat::Csv => csv::parse(source, InputEnd::Eof, limits.parse, &mut sink),
        DocumentFormat::Json => json::parse(source, InputEnd::Eof, limits.parse, &mut sink),
        DocumentFormat::Dotenv => {
            dotenv::parse_all_fields(source, InputEnd::Eof, limits.parse, &mut sink)
        }
    };

    if let Err(error) = parse_result {
        return Err(map_prepare_error(error));
    }
    if sink.active.is_some() {
        return Err(RewriteError::InvalidMapping);
    }
    if core::str::from_utf8(sink.decoded.as_bytes()).is_err() {
        return Err(RewriteError::InvalidMapping);
    }

    let structure_digest: [u8; 32] = sink.structure_hasher.finalize().into();

    Ok(Document {
        format,
        source,
        fields: sink.fields,
        checkpoints: sink.checkpoints,
        decoded: sink.decoded,
        total_decoded_bytes: sink.total_decoded_bytes,
        structure_digest,
        limits,
    })
}

fn map_prepare_error(error: ParseError) -> RewriteError {
    match error {
        ParseError::Syntax => RewriteError::Syntax,
        ParseError::Limit(LimitKind::Allocation) => RewriteError::AllocationFailed,
        ParseError::Limit(_) => RewriteError::Limit,
        ParseError::InvalidMapping | ParseError::ConsumerStopped => RewriteError::InvalidMapping,
    }
}

struct ActiveField {
    kind: FieldKind,
    source_start: usize,
    source_cursor: usize,
    decoded_len: usize,
    has_escape: bool,
    decoded_buf_start: usize,
    cp_start: usize,
}

struct PrepareSink<'s, 'f> {
    source: &'s str,
    limits: RewriteLimits,
    fields: Vec<FieldEntry>,
    checkpoints: Vec<Checkpoint>,
    decoded: SensitiveBuffer,
    total_decoded_bytes: usize,
    started_fields: usize,
    active: Option<ActiveField>,
    structure_hasher: Sha256,
    #[cfg(test)]
    alloc_fault: Option<&'f mut AllocFault>,
    #[cfg(not(test))]
    _phantom: core::marker::PhantomData<&'f ()>,
}

impl<'s, 'f> PrepareSink<'s, 'f> {
    fn new(
        source: &'s str,
        limits: RewriteLimits,
        #[cfg(test)] decoded_drop_observer: Option<crate::buffer::FullDropObserver>,
        #[cfg(test)] decoded_growth_observer: Option<crate::buffer::GrowthObserver>,
        #[cfg(test)] alloc_fault: Option<&'f mut AllocFault>,
    ) -> Self {
        #[cfg(test)]
        let mut decoded = SensitiveBuffer::new();
        #[cfg(not(test))]
        let decoded = SensitiveBuffer::new();
        #[cfg(test)]
        {
            decoded.set_observers(None, decoded_growth_observer, None);
            decoded.set_full_drop_observer(decoded_drop_observer);
        }
        Self {
            source,
            limits,
            fields: Vec::new(),
            checkpoints: Vec::new(),
            decoded,
            total_decoded_bytes: 0,
            started_fields: 0,
            active: None,
            structure_hasher: Sha256::new(),
            #[cfg(test)]
            alloc_fault,
            #[cfg(not(test))]
            _phantom: core::marker::PhantomData,
        }
    }

    fn check_alloc_fault(&mut self) -> ParseResult {
        #[cfg(test)]
        if let Some(fault) = self.alloc_fault.as_deref_mut()
            && fault.check().is_err()
        {
            return Err(ParseError::Limit(LimitKind::Allocation));
        }
        Ok(())
    }

    fn prepare_plain_text(&mut self) -> ParseResult {
        let len = self.source.len();
        self.begin_field(FieldKind::Text, 0)?;
        if len > 0 {
            self.charge_decoded(len)?;
            if let Some(active) = self.active.as_mut() {
                active.source_cursor = len;
                active.decoded_len = len;
            }
        }
        self.end(len)
    }

    fn charge_decoded(&mut self, additional: usize) -> ParseResult {
        let next = self
            .total_decoded_bytes
            .checked_add(additional)
            .ok_or(ParseError::Limit(LimitKind::DecodedBytes))?;
        if next > self.limits.parse.max_decoded_bytes {
            return Err(ParseError::Limit(LimitKind::DecodedBytes));
        }
        self.total_decoded_bytes = next;
        Ok(())
    }

    fn check_logical_metadata(&self, field_count: usize, cp_count: usize) -> ParseResult {
        let field_bytes = field_count
            .checked_mul(LOGICAL_FIELD_BYTES)
            .ok_or(ParseError::Limit(LimitKind::MetadataBytes))?;
        let cp_bytes = cp_count
            .checked_mul(LOGICAL_CHECKPOINT_BYTES)
            .ok_or(ParseError::Limit(LimitKind::MetadataBytes))?;
        let total = field_bytes
            .checked_add(cp_bytes)
            .ok_or(ParseError::Limit(LimitKind::MetadataBytes))?;
        if total > self.limits.parse.max_metadata_bytes {
            return Err(ParseError::Limit(LimitKind::MetadataBytes));
        }
        Ok(())
    }

    fn ensure_fields_capacity(&mut self, required: usize) -> ParseResult {
        if self.fields.capacity() >= required {
            return Ok(());
        }
        self.check_alloc_fault()?;

        let max_meta = self.limits.parse.max_metadata_bytes;
        let cp_logical = self
            .checkpoints
            .len()
            .checked_mul(LOGICAL_CHECKPOINT_BYTES)
            .ok_or(ParseError::Limit(LimitKind::MetadataBytes))?;
        let logical_remaining = max_meta
            .checked_sub(cp_logical)
            .ok_or(ParseError::Limit(LimitKind::MetadataBytes))?;
        let max_by_logical = logical_remaining / LOGICAL_FIELD_BYTES;

        let mut cp_physical = self
            .checkpoints
            .capacity()
            .checked_mul(PHYSICAL_CHECKPOINT_BYTES)
            .ok_or(ParseError::Limit(LimitKind::MetadataBytes))?;
        let needed_physical = required
            .checked_mul(PHYSICAL_FIELD_BYTES)
            .ok_or(ParseError::Limit(LimitKind::MetadataBytes))?;
        if cp_physical.saturating_add(needed_physical) > max_meta {
            self.checkpoints.shrink_to_fit();
            cp_physical = self
                .checkpoints
                .capacity()
                .checked_mul(PHYSICAL_CHECKPOINT_BYTES)
                .ok_or(ParseError::Limit(LimitKind::MetadataBytes))?;
        }
        let physical_remaining = max_meta
            .checked_sub(cp_physical)
            .ok_or(ParseError::Limit(LimitKind::MetadataBytes))?;
        let max_by_physical = physical_remaining / PHYSICAL_FIELD_BYTES;

        let max_cap = max_by_logical
            .min(max_by_physical)
            .min(self.limits.parse.max_segments);
        if required > max_cap {
            return Err(ParseError::Limit(LimitKind::MetadataBytes));
        }
        let target = self
            .fields
            .capacity()
            .saturating_mul(2)
            .max(required)
            .min(max_cap);
        self.fields
            .try_reserve_exact(target - self.fields.len())
            .map_err(|_| ParseError::Limit(LimitKind::Allocation))?;

        let actual_physical = self
            .fields
            .capacity()
            .checked_mul(PHYSICAL_FIELD_BYTES)
            .and_then(|bytes| bytes.checked_add(cp_physical));
        if self.fields.capacity() > max_cap || actual_physical.is_none_or(|bytes| bytes > max_meta)
        {
            self.fields = Vec::new();
            return Err(ParseError::Limit(LimitKind::MetadataBytes));
        }
        Ok(())
    }

    fn ensure_checkpoints_capacity(&mut self, required: usize) -> ParseResult {
        if self.checkpoints.capacity() >= required {
            return Ok(());
        }
        self.check_alloc_fault()?;

        let max_meta = self.limits.parse.max_metadata_bytes;
        let field_logical = self
            .started_fields
            .checked_mul(LOGICAL_FIELD_BYTES)
            .ok_or(ParseError::Limit(LimitKind::MetadataBytes))?;
        let logical_remaining = max_meta
            .checked_sub(field_logical)
            .ok_or(ParseError::Limit(LimitKind::MetadataBytes))?;
        let max_by_logical = logical_remaining / LOGICAL_CHECKPOINT_BYTES;

        let mut field_physical = self
            .fields
            .capacity()
            .checked_mul(PHYSICAL_FIELD_BYTES)
            .ok_or(ParseError::Limit(LimitKind::MetadataBytes))?;
        let needed_physical = required
            .checked_mul(PHYSICAL_CHECKPOINT_BYTES)
            .ok_or(ParseError::Limit(LimitKind::MetadataBytes))?;
        if field_physical.saturating_add(needed_physical) > max_meta {
            self.fields.shrink_to_fit();
            field_physical = self
                .fields
                .capacity()
                .checked_mul(PHYSICAL_FIELD_BYTES)
                .ok_or(ParseError::Limit(LimitKind::MetadataBytes))?;
        }
        let physical_remaining = max_meta
            .checked_sub(field_physical)
            .ok_or(ParseError::Limit(LimitKind::MetadataBytes))?;
        let max_by_physical = physical_remaining / PHYSICAL_CHECKPOINT_BYTES;

        let max_cap = max_by_logical
            .min(max_by_physical)
            .min(self.limits.parse.max_checkpoints);
        if required > max_cap {
            return Err(ParseError::Limit(LimitKind::MetadataBytes));
        }
        let target = self
            .checkpoints
            .capacity()
            .saturating_mul(2)
            .max(required)
            .min(max_cap);
        self.checkpoints
            .try_reserve_exact(target - self.checkpoints.len())
            .map_err(|_| ParseError::Limit(LimitKind::Allocation))?;

        let actual_physical = self
            .checkpoints
            .capacity()
            .checked_mul(PHYSICAL_CHECKPOINT_BYTES)
            .and_then(|bytes| bytes.checked_add(field_physical));
        if self.checkpoints.capacity() > max_cap
            || actual_physical.is_none_or(|bytes| bytes > max_meta)
        {
            self.checkpoints = Vec::new();
            return Err(ParseError::Limit(LimitKind::MetadataBytes));
        }
        Ok(())
    }

    fn push_decoded_slice(&mut self, bytes: &[u8]) -> ParseResult {
        if bytes.is_empty() {
            return Ok(());
        }
        #[cfg(test)]
        if self.decoded.len().saturating_add(bytes.len()) > self.decoded.allocation_len() {
            self.check_alloc_fault()?;
        }
        self.decoded
            .try_push_from_slice(bytes)
            .map_err(|()| ParseError::Limit(LimitKind::Allocation))
    }

    fn push_decoded_char(&mut self, scalar: char) -> ParseResult {
        #[cfg(test)]
        if self.decoded.len().saturating_add(scalar.len_utf8()) > self.decoded.allocation_len() {
            self.check_alloc_fault()?;
        }
        self.decoded
            .try_push_char(scalar)
            .map_err(|()| ParseError::Limit(LimitKind::Allocation))
    }

    fn begin_field(&mut self, kind: FieldKind, start: usize) -> ParseResult {
        if self.active.is_some()
            || start > self.source.len()
            || !self.source.is_char_boundary(start)
        {
            return Err(ParseError::InvalidMapping);
        }
        if let Some(last) = self.fields.last()
            && start < (last.source_end as usize)
        {
            return Err(ParseError::InvalidMapping);
        }
        let next_fields = self
            .started_fields
            .checked_add(1)
            .ok_or(ParseError::Limit(LimitKind::Segments))?;
        if next_fields > self.limits.parse.max_segments {
            return Err(ParseError::Limit(LimitKind::Segments));
        }
        self.check_logical_metadata(next_fields, self.checkpoints.len())?;
        self.started_fields = next_fields;
        self.active = Some(ActiveField {
            kind,
            source_start: start,
            source_cursor: start,
            decoded_len: 0,
            has_escape: false,
            decoded_buf_start: 0,
            cp_start: self.checkpoints.len(),
        });
        Ok(())
    }
}

impl SegmentSink for PrepareSink<'_, '_> {
    fn begin(&mut self, kind: SegmentKind, start: usize) -> ParseResult {
        hash_segment_kind(&mut self.structure_hasher, kind);
        self.begin_field(FieldKind::from_segment(kind), start)
    }

    fn borrowed(&mut self, source: Range<usize>) -> ParseResult {
        let Some(text) = self.source.get(source.clone()) else {
            return Err(ParseError::InvalidMapping);
        };
        let (cursor, has_escape) = match self.active.as_ref() {
            Some(active) => (active.source_cursor, active.has_escape),
            None => return Err(ParseError::InvalidMapping),
        };
        if source.start != cursor {
            return Err(ParseError::InvalidMapping);
        }
        if source.is_empty() {
            return Ok(());
        }
        self.charge_decoded(source.len())?;
        if has_escape {
            self.push_decoded_slice(text.as_bytes())?;
        }
        if let Some(active) = self.active.as_mut() {
            active.source_cursor = source.end;
            active.decoded_len = active
                .decoded_len
                .checked_add(source.len())
                .ok_or(ParseError::Limit(LimitKind::DecodedBytes))?;
        }
        Ok(())
    }

    fn decoded(&mut self, scalar: char, source: Range<usize>) -> ParseResult {
        if source.start >= source.end || self.source.get(source.clone()).is_none() {
            return Err(ParseError::InvalidMapping);
        }
        let (field_start, cursor, has_escape, decoded_start) = match self.active.as_ref() {
            Some(active) => (
                active.source_start,
                active.source_cursor,
                active.has_escape,
                active.decoded_len,
            ),
            None => return Err(ParseError::InvalidMapping),
        };
        if source.start != cursor {
            return Err(ParseError::InvalidMapping);
        }

        let next_cp_count = self
            .checkpoints
            .len()
            .checked_add(1)
            .ok_or(ParseError::Limit(LimitKind::Checkpoints))?;
        if next_cp_count > self.limits.parse.max_checkpoints {
            return Err(ParseError::Limit(LimitKind::Checkpoints));
        }
        self.check_logical_metadata(self.started_fields, next_cp_count)?;
        self.charge_decoded(scalar.len_utf8())?;
        self.ensure_checkpoints_capacity(next_cp_count)?;

        if !has_escape {
            let buf_start = self.decoded.len();
            if field_start < cursor {
                let prefix = self
                    .source
                    .get(field_start..cursor)
                    .ok_or(ParseError::InvalidMapping)?;
                self.push_decoded_slice(prefix.as_bytes())?;
            }
            if let Some(active) = self.active.as_mut() {
                active.has_escape = true;
                active.decoded_buf_start = buf_start;
            }
        }

        self.push_decoded_char(scalar)?;
        let decoded_end = decoded_start
            .checked_add(scalar.len_utf8())
            .ok_or(ParseError::Limit(LimitKind::DecodedBytes))?;

        let checkpoint = Checkpoint {
            decoded_start: u32::try_from(decoded_start)
                .map_err(|_| ParseError::Limit(LimitKind::DecodedBytes))?,
            decoded_end: u32::try_from(decoded_end)
                .map_err(|_| ParseError::Limit(LimitKind::DecodedBytes))?,
            source_start: u32::try_from(source.start)
                .map_err(|_| ParseError::Limit(LimitKind::FileBytes))?,
            source_end: u32::try_from(source.end)
                .map_err(|_| ParseError::Limit(LimitKind::FileBytes))?,
        };
        self.checkpoints.push(checkpoint);
        if let Some(active) = self.active.as_mut() {
            active.source_cursor = source.end;
            active.decoded_len = decoded_end;
        }
        Ok(())
    }

    fn end(&mut self, end: usize) -> ParseResult {
        let Some(active) = self.active.take() else {
            return Err(ParseError::InvalidMapping);
        };
        if end < active.source_start
            || end != active.source_cursor
            || end > self.source.len()
            || !self.source.is_char_boundary(end)
        {
            return Err(ParseError::InvalidMapping);
        }

        let next_fields = self
            .fields
            .len()
            .checked_add(1)
            .ok_or(ParseError::Limit(LimitKind::Segments))?;
        self.ensure_fields_capacity(next_fields)?;

        let (decoded_start, decoded_end, cp_start, cp_len) = if active.has_escape {
            let decoded_end = self.decoded.len();
            let cp_len = self.checkpoints.len().saturating_sub(active.cp_start);
            (
                u32::try_from(active.decoded_buf_start)
                    .map_err(|_| ParseError::Limit(LimitKind::DecodedBytes))?,
                u32::try_from(decoded_end)
                    .map_err(|_| ParseError::Limit(LimitKind::DecodedBytes))?,
                u32::try_from(active.cp_start)
                    .map_err(|_| ParseError::Limit(LimitKind::Checkpoints))?,
                u32::try_from(cp_len).map_err(|_| ParseError::Limit(LimitKind::Checkpoints))?,
            )
        } else {
            (0, 0, 0, 0)
        };

        let entry = FieldEntry {
            kind: active.kind,
            has_decoded: active.has_escape,
            source_start: u32::try_from(active.source_start)
                .map_err(|_| ParseError::Limit(LimitKind::FileBytes))?,
            source_end: u32::try_from(end).map_err(|_| ParseError::Limit(LimitKind::FileBytes))?,
            decoded_start,
            decoded_end,
            cp_start,
            cp_len,
        };
        self.fields.push(entry);
        Ok(())
    }

    fn structure(&mut self, event: StructureEvent) -> ParseResult {
        hash_structure_event(&mut self.structure_hasher, event);
        Ok(())
    }
}

struct PlannedEdit {
    field_index: usize,
    decoded_start: usize,
    decoded_end: usize,
    replacement: Replacement,
}

impl<'s> Document<'s> {
    /// Iterates parsed fields in source order without allocating a second collection.
    pub fn fields(&self) -> impl ExactSizeIterator<Item = Field<'_>> + '_ {
        let decoded_str = core::str::from_utf8(self.decoded.as_bytes()).unwrap_or_default();
        FieldsIter {
            source: self.source,
            decoded_str,
            checkpoints: &self.checkpoints,
            entries: self.fields.iter(),
        }
    }

    /// Validates all edits, splices replacements into wipe-backed output, and
    /// reparses the result to verify structure and expected decoded field values.
    pub fn rewrite(&self, edits: &[Edit]) -> Result<SensitiveText, RewriteError> {
        #[cfg(test)]
        return self.rewrite_internal(edits, None, None, None, None);

        #[cfg(not(test))]
        self.rewrite_internal(edits)
    }

    fn rewrite_internal(
        &self,
        edits: &[Edit],
        #[cfg(test)] output_drop_observer: Option<crate::buffer::FullDropObserver>,
        #[cfg(test)] output_growth_observer: Option<crate::buffer::GrowthObserver>,
        #[cfg(test)] mut alloc_fault: Option<&mut AllocFault>,
        #[cfg(test)] corrupt_output: Option<&dyn Fn(&mut SensitiveBuffer)>,
    ) -> Result<SensitiveText, RewriteError> {
        if edits.len() > self.limits.max_edits {
            return Err(RewriteError::Limit);
        }

        let decoded_str = core::str::from_utf8(self.decoded.as_bytes())
            .map_err(|_| RewriteError::InvalidMapping)?;

        let mut planned = Vec::new();
        if !edits.is_empty() {
            #[cfg(test)]
            if let Some(fault) = alloc_fault.as_mut()
                && fault.check().is_err()
            {
                return Err(RewriteError::AllocationFailed);
            }
            planned
                .try_reserve_exact(edits.len())
                .map_err(|_| RewriteError::AllocationFailed)?;
        }

        let mut prev_end = 0usize;
        let mut field_cursor = 0usize;
        let mut output_len = 0usize;

        for edit in edits {
            let start = edit.range.start;
            let end = edit.range.end;
            if start >= end || end > self.source.len() || start < prev_end {
                return Err(RewriteError::InvalidMapping);
            }
            if !self.source.is_char_boundary(start) || !self.source.is_char_boundary(end) {
                return Err(RewriteError::InvalidMapping);
            }

            let rel_idx =
                self.fields[field_cursor..].partition_point(|f| (f.source_end as usize) <= start);
            field_cursor += rel_idx;
            let Some(&entry) = self.fields.get(field_cursor) else {
                return Err(RewriteError::InvalidMapping);
            };
            let field_range = entry.source_range();
            if start < field_range.start || end > field_range.end {
                return Err(RewriteError::InvalidMapping);
            }

            let checkpoints = &self.checkpoints[entry.checkpoint_range()];
            let dec_start = map_source_pos(field_range.start, checkpoints, start)
                .ok_or(RewriteError::InvalidMapping)?;
            let dec_end = map_source_pos(field_range.start, checkpoints, end)
                .ok_or(RewriteError::InvalidMapping)?;
            let field = make_field(self.source, decoded_str, &self.checkpoints, entry);
            if dec_start >= dec_end
                || dec_end > field.as_str().len()
                || !field.as_str().is_char_boundary(dec_start)
                || !field.as_str().is_char_boundary(dec_end)
            {
                return Err(RewriteError::InvalidMapping);
            }

            if !entry.kind.is_editable() {
                return Err(RewriteError::UnsafeField);
            }

            let rep_len = validated_replacement_len(edit.replacement)?;

            output_len = output_len
                .checked_add(start - prev_end)
                .and_then(|len| len.checked_add(rep_len))
                .ok_or(RewriteError::Limit)?;

            planned.push(PlannedEdit {
                field_index: field_cursor,
                decoded_start: dec_start,
                decoded_end: dec_end,
                replacement: edit.replacement,
            });
            prev_end = end;
        }

        output_len = output_len
            .checked_add(self.source.len() - prev_end)
            .ok_or(RewriteError::Limit)?;
        if output_len > self.limits.max_document_bytes {
            return Err(RewriteError::Limit);
        }

        let mut output = SensitiveBuffer::new();
        #[cfg(test)]
        {
            output.set_observers(None, output_growth_observer, None);
            output.set_full_drop_observer(output_drop_observer);
        }
        if output_len > 0 {
            #[cfg(test)]
            if let Some(fault) = alloc_fault
                && fault.check().is_err()
            {
                return Err(RewriteError::AllocationFailed);
            }
            output
                .try_reserve_exact(output_len)
                .map_err(|()| RewriteError::AllocationFailed)?;
        }

        let src_bytes = self.source.as_bytes();
        let mut cursor = 0usize;
        for edit in edits {
            if cursor < edit.range.start {
                output
                    .try_push_from_slice(&src_bytes[cursor..edit.range.start])
                    .map_err(|()| RewriteError::AllocationFailed)?;
            }
            let mut token_buf = [0u8; NUMBERED_TOKEN_LEN];
            let token = format_replacement(edit.replacement, &mut token_buf);
            output
                .try_push_from_slice(token)
                .map_err(|()| RewriteError::AllocationFailed)?;
            cursor = edit.range.end;
        }
        if cursor < src_bytes.len() {
            output
                .try_push_from_slice(&src_bytes[cursor..])
                .map_err(|()| RewriteError::AllocationFailed)?;
        }

        #[cfg(test)]
        if let Some(corrupt) = corrupt_output {
            corrupt(&mut output);
        }

        self.verify_rewritten(output.as_bytes(), decoded_str, &planned)?;

        output
            .into_text()
            .map_err(|_| RewriteError::StructureChanged)
    }

    fn verify_rewritten(
        &self,
        rewritten_bytes: &[u8],
        decoded_str: &str,
        planned: &[PlannedEdit],
    ) -> Result<(), RewriteError> {
        let rewritten =
            core::str::from_utf8(rewritten_bytes).map_err(|_| RewriteError::StructureChanged)?;

        match self.format {
            DocumentFormat::Text | DocumentFormat::Markdown => {
                if self.fields.len() != 1 {
                    return Err(RewriteError::StructureChanged);
                }
                let orig = make_field(self.source, decoded_str, &self.checkpoints, self.fields[0]);
                let mut cursor = ExpectedFieldCursor::new(orig.as_str().as_bytes(), planned);
                if !cursor.consume(rewritten.as_bytes()) || !cursor.is_finished() {
                    return Err(RewriteError::StructureChanged);
                }
                Ok(())
            }
            DocumentFormat::Csv | DocumentFormat::Json | DocumentFormat::Dotenv => {
                let mut sink = VerifySink {
                    doc: self,
                    decoded_str,
                    rewritten,
                    planned,
                    field_index: 0,
                    plan_cursor: 0,
                    active: None,
                    structure_hasher: Sha256::new(),
                };
                let parse_result = match self.format {
                    DocumentFormat::Csv => {
                        csv::parse(rewritten, InputEnd::Eof, self.limits.parse, &mut sink)
                    }
                    DocumentFormat::Json => {
                        json::parse(rewritten, InputEnd::Eof, self.limits.parse, &mut sink)
                    }
                    DocumentFormat::Dotenv => dotenv::parse_all_fields(
                        rewritten,
                        InputEnd::Eof,
                        self.limits.parse,
                        &mut sink,
                    ),
                    DocumentFormat::Text | DocumentFormat::Markdown => Ok(()),
                };
                if let Err(error) = parse_result {
                    return match error {
                        ParseError::Limit(LimitKind::Allocation) => {
                            Err(RewriteError::AllocationFailed)
                        }
                        _ => Err(RewriteError::StructureChanged),
                    };
                }
                if sink.active.is_some()
                    || sink.field_index != self.fields.len()
                    || sink.plan_cursor != planned.len()
                {
                    return Err(RewriteError::StructureChanged);
                }
                let digest: [u8; 32] = sink.structure_hasher.finalize().into();
                if digest != self.structure_digest {
                    return Err(RewriteError::StructureChanged);
                }
                Ok(())
            }
        }
    }
}

struct VerifySink<'a, 's> {
    doc: &'a Document<'s>,
    decoded_str: &'a str,
    rewritten: &'a str,
    planned: &'a [PlannedEdit],
    field_index: usize,
    plan_cursor: usize,
    active: Option<ExpectedFieldCursor<'a>>,
    structure_hasher: Sha256,
}

impl SegmentSink for VerifySink<'_, '_> {
    fn begin(&mut self, kind: SegmentKind, _start: usize) -> ParseResult {
        if self.active.is_some() {
            return Err(ParseError::InvalidMapping);
        }
        hash_segment_kind(&mut self.structure_hasher, kind);
        let Some(&entry) = self.doc.fields.get(self.field_index) else {
            return Err(ParseError::Syntax);
        };
        if FieldKind::from_segment(kind) != entry.kind {
            return Err(ParseError::Syntax);
        }
        let plan_start = self.plan_cursor;
        while self
            .planned
            .get(self.plan_cursor)
            .is_some_and(|edit| edit.field_index == self.field_index)
        {
            self.plan_cursor += 1;
        }
        let field = make_field(
            self.doc.source,
            self.decoded_str,
            &self.doc.checkpoints,
            entry,
        );
        self.active = Some(ExpectedFieldCursor::new(
            field.as_str().as_bytes(),
            &self.planned[plan_start..self.plan_cursor],
        ));
        Ok(())
    }

    fn borrowed(&mut self, source: Range<usize>) -> ParseResult {
        let Some(bytes) = self.rewritten.as_bytes().get(source) else {
            return Err(ParseError::InvalidMapping);
        };
        let Some(cursor) = self.active.as_mut() else {
            return Err(ParseError::InvalidMapping);
        };
        if !cursor.consume(bytes) {
            return Err(ParseError::InvalidMapping);
        }
        Ok(())
    }

    fn decoded(&mut self, scalar: char, _source: Range<usize>) -> ParseResult {
        let Some(cursor) = self.active.as_mut() else {
            return Err(ParseError::InvalidMapping);
        };
        let mut encoded = [0u8; 4];
        let bytes = scalar.encode_utf8(&mut encoded).as_bytes();
        let matched = cursor.consume(bytes);
        encoded.zeroize();
        if !matched {
            return Err(ParseError::InvalidMapping);
        }
        Ok(())
    }

    fn end(&mut self, _end: usize) -> ParseResult {
        let Some(mut cursor) = self.active.take() else {
            return Err(ParseError::InvalidMapping);
        };
        if !cursor.is_finished() {
            return Err(ParseError::InvalidMapping);
        }
        self.field_index += 1;
        Ok(())
    }

    fn structure(&mut self, event: StructureEvent) -> ParseResult {
        hash_structure_event(&mut self.structure_hasher, event);
        Ok(())
    }
}

/// Streaming zero-allocation comparator over the expected decoded bytes of one
/// field (interleaving untouched slices of `orig` with replacement tokens).
struct ExpectedFieldCursor<'a> {
    orig: &'a [u8],
    edits: &'a [PlannedEdit],
    edit_index: usize,
    orig_pos: usize,
    in_token: bool,
    token_buf: [u8; NUMBERED_TOKEN_LEN],
    token_len: usize,
    token_pos: usize,
}

impl<'a> ExpectedFieldCursor<'a> {
    fn new(orig: &'a [u8], edits: &'a [PlannedEdit]) -> Self {
        Self {
            orig,
            edits,
            edit_index: 0,
            orig_pos: 0,
            in_token: false,
            token_buf: [0u8; NUMBERED_TOKEN_LEN],
            token_len: 0,
            token_pos: 0,
        }
    }

    fn consume(&mut self, mut actual: &[u8]) -> bool {
        while !actual.is_empty() {
            let chunk = self.next_chunk();
            if chunk.is_empty() {
                return false;
            }
            let take = actual.len().min(chunk.len());
            if actual[..take] != chunk[..take] {
                return false;
            }
            actual = &actual[take..];
            self.advance(take);
        }
        true
    }

    fn is_finished(&mut self) -> bool {
        self.next_chunk().is_empty()
    }

    fn next_chunk(&mut self) -> &[u8] {
        loop {
            if self.in_token {
                if self.token_pos < self.token_len {
                    return &self.token_buf[self.token_pos..self.token_len];
                }
                self.in_token = false;
                self.token_pos = 0;
                self.token_len = 0;
            }

            if let Some(edit) = self.edits.get(self.edit_index) {
                if self.orig_pos < edit.decoded_start {
                    return &self.orig[self.orig_pos..edit.decoded_start];
                }
                let token = format_replacement(edit.replacement, &mut self.token_buf);
                self.token_len = token.len();
                self.token_pos = 0;
                self.in_token = true;
                self.orig_pos = edit.decoded_end;
                self.edit_index += 1;
                continue;
            }

            if self.orig_pos < self.orig.len() {
                return &self.orig[self.orig_pos..];
            }
            return &[];
        }
    }

    fn advance(&mut self, count: usize) {
        if self.in_token {
            self.token_pos += count;
        } else {
            self.orig_pos += count;
        }
    }
}

fn validated_replacement_len(replacement: Replacement) -> Result<usize, RewriteError> {
    match replacement {
        Replacement::Mask => Ok(FIXED_TOKEN_LEN),
        Replacement::Numbered(ordinal) if (MIN_ORDINAL..=MAX_ORDINAL).contains(&ordinal) => {
            Ok(NUMBERED_TOKEN_LEN)
        }
        Replacement::Numbered(_) => Err(RewriteError::InvalidToken),
    }
}

fn format_replacement(replacement: Replacement, buf: &mut [u8; NUMBERED_TOKEN_LEN]) -> &[u8] {
    match replacement {
        Replacement::Mask => {
            buf[..FIXED_TOKEN_LEN].copy_from_slice(FIXED_TOKEN);
            &buf[..FIXED_TOKEN_LEN]
        }
        Replacement::Numbered(ordinal) => {
            buf[..NUMBERED_PREFIX.len()].copy_from_slice(NUMBERED_PREFIX);
            let mut value = ordinal;
            for slot in buf[NUMBERED_PREFIX.len()..NUMBERED_PREFIX.len() + 5]
                .iter_mut()
                .rev()
            {
                *slot = b'0' + (value % 10) as u8;
                value /= 10;
            }
            buf[NUMBERED_TOKEN_LEN - 1] = b']';
            &buf[..NUMBERED_TOKEN_LEN]
        }
    }
}

fn map_decoded_pos(
    source_start: usize,
    checkpoints: &[Checkpoint],
    offset: usize,
) -> Option<usize> {
    let completed = checkpoints.partition_point(|cp| (cp.decoded_end as usize) <= offset);
    if let Some(next) = checkpoints.get(completed)
        && offset > (next.decoded_start as usize)
        && offset < (next.decoded_end as usize)
    {
        return None;
    }
    if let Some(prev) = completed
        .checked_sub(1)
        .and_then(|idx| checkpoints.get(idx))
    {
        (prev.source_end as usize).checked_add(offset.checked_sub(prev.decoded_end as usize)?)
    } else {
        source_start.checked_add(offset)
    }
}

fn map_source_pos(source_start: usize, checkpoints: &[Checkpoint], offset: usize) -> Option<usize> {
    let completed = checkpoints.partition_point(|cp| (cp.source_end as usize) <= offset);
    if let Some(next) = checkpoints.get(completed)
        && offset > (next.source_start as usize)
    {
        // Strictly inside an escape atom (`source_start < offset < source_end`).
        return None;
    }
    if let Some(prev) = completed
        .checked_sub(1)
        .and_then(|idx| checkpoints.get(idx))
    {
        (prev.decoded_end as usize).checked_add(offset.checked_sub(prev.source_end as usize)?)
    } else {
        offset.checked_sub(source_start)
    }
}

fn hash_segment_kind(hasher: &mut Sha256, kind: SegmentKind) {
    let tag = match kind {
        SegmentKind::CsvCell => 1u8,
        SegmentKind::JsonKey => 2,
        SegmentKind::JsonString => 3,
        SegmentKind::JsonNumber => 4,
        SegmentKind::DotenvKey => 5,
        SegmentKind::DotenvValue => 6,
        SegmentKind::DotenvComment => 7,
    };
    hasher.update([0x01, tag]);
}

fn hash_structure_event(hasher: &mut Sha256, event: StructureEvent) {
    match event {
        StructureEvent::Bom(has_bom) => hasher.update([0x02, u8::from(has_bom)]),
        StructureEvent::CsvCell { quoted, terminator } => {
            let term = match terminator {
                CsvTerminator::Comma => 1u8,
                CsvTerminator::Lf => 2,
                CsvTerminator::CrLf => 3,
                CsvTerminator::Eof => 4,
            };
            hasher.update([0x03, u8::from(quoted), term]);
        }
        StructureEvent::JsonOpenArray => hasher.update([0x10]),
        StructureEvent::JsonCloseArray => hasher.update([0x11]),
        StructureEvent::JsonOpenObject => hasher.update([0x12]),
        StructureEvent::JsonCloseObject => hasher.update([0x13]),
        StructureEvent::JsonLiteralTrue => hasher.update([0x14]),
        StructureEvent::JsonLiteralFalse => hasher.update([0x15]),
        StructureEvent::JsonLiteralNull => hasher.update([0x16]),
        StructureEvent::DotenvBlankLine(ending) => hasher.update([0x20, line_ending_tag(ending)]),
        StructureEvent::DotenvCommentLine(ending) => {
            hasher.update([0x21, line_ending_tag(ending)]);
        }
        StructureEvent::DotenvAssignment {
            exported,
            quoting,
            inline_comment,
            ending,
        } => {
            let quote = match quoting {
                DotenvQuoting::Empty => 1u8,
                DotenvQuoting::Unquoted => 2,
                DotenvQuoting::Single => 3,
                DotenvQuoting::Double => 4,
            };
            hasher.update([
                0x22,
                u8::from(exported),
                quote,
                u8::from(inline_comment),
                line_ending_tag(ending),
            ]);
        }
    }
}

const fn line_ending_tag(ending: LineEnding) -> u8 {
    match ending {
        LineEnding::Lf => 1,
        LineEnding::CrLf => 2,
        LineEnding::Eof => 3,
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use super::*;
    use crate::buffer::{FullDropObserver, GrowthObserver};

    fn mask(start: usize, end: usize) -> Edit {
        Edit {
            range: start..end,
            replacement: Replacement::Mask,
        }
    }

    fn record_full_drops(log: Rc<RefCell<Vec<(usize, usize, bool)>>>) -> FullDropObserver {
        Box::new(move |all_bytes: &[u8], logical_len: usize| {
            log.borrow_mut().push((
                all_bytes.len(),
                logical_len,
                all_bytes.iter().all(|&b| b == 0),
            ));
        })
    }

    fn record_growths(log: Rc<RefCell<Vec<(usize, usize, bool)>>>) -> GrowthObserver {
        Box::new(move |old_bytes: &[u8], old_len: usize| {
            log.borrow_mut()
                .push((old_bytes.len(), old_len, old_bytes.iter().all(|&b| b == 0)));
        })
    }

    #[test]
    fn unescaped_documents_borrow_directly_without_allocating_decoded_storage()
    -> Result<(), RewriteError> {
        for (format, source) in [
            (DocumentFormat::Text, "plain text"),
            (DocumentFormat::Markdown, "# heading\nbody\n"),
            (DocumentFormat::Csv, "a,b\nc,d\n"),
            (DocumentFormat::Json, r#"{"k":"v","n":42}"#),
            (DocumentFormat::Dotenv, "#c\nA=1\nB='raw\\n'\n"),
        ] {
            let doc = prepare(format, source)?;
            assert_eq!(doc.decoded.allocation_len(), 0);
            assert_eq!(doc.decoded.len(), 0);
        }
        Ok(())
    }

    #[test]
    fn wipe_observers_cover_success_drop_growth_malformed_tail_and_failed_rewrite()
    -> Result<(), RewriteError> {
        // 1. Successful prepare with growth + successful rewrite + drop of both.
        let decoded_drops = Rc::new(RefCell::new(Vec::new()));
        let decoded_growths = Rc::new(RefCell::new(Vec::new()));
        let output_drops = Rc::new(RefCell::new(Vec::new()));
        let output_growths = Rc::new(RefCell::new(Vec::new()));

        let source = r#"{"a":"SYNTH_WIPEMARK_1\n","b":"SYNTH_WIPEMARK_2\u0041tail"}"#;
        {
            let doc = prepare_internal(
                DocumentFormat::Json,
                source,
                RewriteLimits::default(),
                Some(record_full_drops(Rc::clone(&decoded_drops))),
                Some(record_growths(Rc::clone(&decoded_growths))),
                None,
            )?;
            assert!(!doc.decoded.is_empty());
            let out = doc.rewrite_internal(
                &[mask(6, 22)],
                Some(record_full_drops(Rc::clone(&output_drops))),
                Some(record_growths(Rc::clone(&output_growths))),
                None,
                None,
            )?;
            assert!(out.as_str().contains("[REDACTED]"));
            drop(out);
        }
        let d_drops = decoded_drops.borrow();
        assert_eq!(d_drops.len(), 1);
        assert!(d_drops[0].0 > d_drops[0].1 && d_drops[0].1 > 0 && d_drops[0].2);
        let d_growths = decoded_growths.borrow();
        assert!(!d_growths.is_empty());
        assert!(
            d_growths
                .iter()
                .all(|&(cap, len, zeroed)| cap >= len && zeroed)
        );
        let o_drops = output_drops.borrow();
        assert_eq!(o_drops.len(), 1);
        assert!(o_drops[0].0 >= o_drops[0].1 && o_drops[0].1 > 0 && o_drops[0].2);
        // Output pre-reserves exact length once so only initial 0->exact growth happens.
        assert!(output_growths.borrow().iter().all(|&(_, _, z)| z));

        // 2. Malformed tail after decoded escapes wipes decoded buffer on Syntax error.
        for (format, bad_source) in [
            (DocumentFormat::Json, r#"["SYNTH_TAIL_A\n","bad\q"]"#),
            (DocumentFormat::Csv, "\"SYNTH_TAIL_B\"\"x\",\"unterminated"),
            (
                DocumentFormat::Dotenv,
                "A=\"SYNTH_TAIL_C\\n\"\nB=\"bad\\q\"\n",
            ),
        ] {
            let drops = Rc::new(RefCell::new(Vec::new()));
            let res = prepare_internal(
                format,
                bad_source,
                RewriteLimits::default(),
                Some(record_full_drops(Rc::clone(&drops))),
                None,
                None,
            );
            assert_eq!(res.err(), Some(RewriteError::Syntax));
            let entries = drops.borrow();
            assert_eq!(entries.len(), 1);
            assert!(entries[0].0 >= entries[0].1 && entries[0].1 > 0 && entries[0].2);
        }

        // 3. Failed rewrite (StructureChanged) wipes output buffer including spare capacity.
        let out_drops = Rc::new(RefCell::new(Vec::new()));
        let doc = prepare(DocumentFormat::Json, r#"{"a":"SYNTH_SECRET_VAL"}"#)?;
        let res = doc.rewrite_internal(
            &[mask(6, 22)],
            Some(record_full_drops(Rc::clone(&out_drops))),
            None,
            None,
            Some(&|buf: &mut SensitiveBuffer| {
                // Append extra garbage to trigger StructureChanged and test spare wiping.
                let _ = buf.try_push_from_slice(b"junk");
            }),
        );
        assert_eq!(res.err(), Some(RewriteError::StructureChanged));
        let entries = out_drops.borrow();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].0 > entries[0].1 && entries[0].1 > 0 && entries[0].2);

        // 4. Early return on invalid edit before output allocation does not leak.
        let early_doc = prepare(DocumentFormat::Json, r#"{"a":"SYNTH_EARLY\n"}"#)?;
        assert_eq!(
            early_doc.rewrite(&[mask(2, 3)]).err(),
            Some(RewriteError::UnsafeField)
        );
        Ok(())
    }

    #[test]
    fn allocation_faults_return_allocation_failed_and_wipe_buffers() -> Result<(), RewriteError> {
        let source = r#"{"a":"x\ny","b":"z\u0041w"}"#;
        // Inject allocation faults sequentially during prepare.
        let mut saw_alloc_fail = false;
        for fail_at in 0..16 {
            let drops = Rc::new(RefCell::new(Vec::new()));
            let mut fault = AllocFault { remaining: fail_at };
            match prepare_internal(
                DocumentFormat::Json,
                source,
                RewriteLimits::default(),
                Some(record_full_drops(Rc::clone(&drops))),
                None,
                Some(&mut fault),
            ) {
                Err(RewriteError::AllocationFailed) => {
                    saw_alloc_fail = true;
                    let entries = drops.borrow();
                    assert_eq!(entries.len(), 1);
                    assert!(entries[0].2, "buffer must be wiped on AllocationFailed");
                }
                Ok(doc) => {
                    drop(doc);
                    let entries = drops.borrow();
                    assert_eq!(entries.len(), 1);
                    assert!(entries[0].2);
                    break;
                }
                Err(other) => return Err(other),
            }
        }
        assert!(saw_alloc_fail);

        // Inject allocation faults sequentially during rewrite.
        let doc = prepare(DocumentFormat::Json, source)?;
        let mut saw_rewrite_fail = false;
        for fail_at in 0..8 {
            let drops = Rc::new(RefCell::new(Vec::new()));
            let mut fault = AllocFault { remaining: fail_at };
            match doc.rewrite_internal(
                &[mask(6, 10)],
                Some(record_full_drops(Rc::clone(&drops))),
                None,
                Some(&mut fault),
                None,
            ) {
                Err(RewriteError::AllocationFailed) => {
                    saw_rewrite_fail = true;
                    assert!(drops.borrow().iter().all(|&(_, _, z)| z));
                }
                Ok(out) => {
                    assert_eq!(out.as_str(), r#"{"a":"[REDACTED]","b":"z\u0041w"}"#);
                    drop(out);
                    assert!(drops.borrow().iter().all(|&(_, _, z)| z));
                    break;
                }
                Err(other) => return Err(other),
            }
        }
        assert!(saw_rewrite_fail);
        Ok(())
    }

    #[test]
    fn custom_limits_enforce_minus_one_exact_and_plus_one_boundaries() -> Result<(), RewriteError> {
        // 1. Metadata bound combining FieldEntry (28B) and Checkpoint (32B).
        // One JSON string with one escape requires 28 + 32 = 60 logical metadata bytes.
        let src = r#""a\nb""#;
        let exact = RewriteLimits {
            parse: ParseLimits {
                max_metadata_bytes: 60,
                ..ParseLimits::default()
            },
            ..RewriteLimits::default()
        };
        let below = RewriteLimits {
            parse: ParseLimits {
                max_metadata_bytes: 59,
                ..ParseLimits::default()
            },
            ..RewriteLimits::default()
        };
        assert!(prepare_with_limits(DocumentFormat::Json, src, exact).is_ok());
        assert_eq!(
            prepare_with_limits(DocumentFormat::Json, src, below).err(),
            Some(RewriteError::Limit)
        );

        // 2. Cumulative decoded bytes across multiple fields.
        let csv_src = "abc,de";
        let dec_exact = RewriteLimits {
            parse: ParseLimits {
                max_decoded_bytes: 5,
                ..ParseLimits::default()
            },
            ..RewriteLimits::default()
        };
        let dec_below = RewriteLimits {
            parse: ParseLimits {
                max_decoded_bytes: 4,
                ..ParseLimits::default()
            },
            ..RewriteLimits::default()
        };
        assert!(prepare_with_limits(DocumentFormat::Csv, csv_src, dec_exact).is_ok());
        assert_eq!(
            prepare_with_limits(DocumentFormat::Csv, csv_src, dec_below).err(),
            Some(RewriteError::Limit)
        );

        // 3. Cumulative checkpoints across multiple fields.
        let multi_cp = r#"["a\nb","c\nd"]"#;
        let cp_exact = RewriteLimits {
            parse: ParseLimits {
                max_checkpoints: 2,
                ..ParseLimits::default()
            },
            ..RewriteLimits::default()
        };
        let cp_below = RewriteLimits {
            parse: ParseLimits {
                max_checkpoints: 1,
                ..ParseLimits::default()
            },
            ..RewriteLimits::default()
        };
        assert!(prepare_with_limits(DocumentFormat::Json, multi_cp, cp_exact).is_ok());
        assert_eq!(
            prepare_with_limits(DocumentFormat::Json, multi_cp, cp_below).err(),
            Some(RewriteError::Limit)
        );

        // 4. Max edits exact vs +1.
        let edit_limits = RewriteLimits {
            max_edits: 2,
            ..RewriteLimits::default()
        };
        let doc = prepare_with_limits(DocumentFormat::Text, "abc", edit_limits)?;
        assert!(doc.rewrite(&[mask(0, 1), mask(1, 2)]).is_ok());
        assert_eq!(
            doc.rewrite(&[mask(0, 1), mask(1, 2), mask(2, 3)]).err(),
            Some(RewriteError::Limit)
        );

        // 5. Output bytes -1 / exact / +1 via 1-byte Mask (+9 bytes).
        let out_limits = RewriteLimits {
            max_document_bytes: 12,
            ..RewriteLimits::default()
        };
        let doc_minus_1 = prepare_with_limits(DocumentFormat::Text, "ab", out_limits)?; // 2 + 9 = 11
        let doc_exact = prepare_with_limits(DocumentFormat::Text, "abc", out_limits)?; // 3 + 9 = 12
        let doc_plus_1 = prepare_with_limits(DocumentFormat::Text, "abcd", out_limits)?; // 4 + 9 = 13
        assert_eq!(doc_minus_1.rewrite(&[mask(0, 1)])?.len(), 11);
        assert_eq!(doc_exact.rewrite(&[mask(0, 1)])?.len(), 12);
        assert_eq!(
            doc_plus_1.rewrite(&[mask(0, 1)]).err(),
            Some(RewriteError::Limit)
        );
        Ok(())
    }

    #[test]
    fn post_rewrite_verifier_detects_structural_and_value_mutations_across_all_formats()
    -> Result<(), RewriteError> {
        let cases: &[(DocumentFormat, &str, &[u8])] = &[
            (DocumentFormat::Text, "abc", b"abd"),
            (DocumentFormat::Markdown, "# a\nb", b"# a\nc"),
            // CSV: changed row boundary, changed quoting, changed unaffected cell, missing BOM
            (DocumentFormat::Csv, "a,b\nc,d\n", b"a,b,c,d\n"),
            (DocumentFormat::Csv, "\"a\",b\n", b"a,b\n"),
            (DocumentFormat::Csv, "a,b\n", b"a,x\n"),
            (DocumentFormat::Csv, "\u{FEFF}a,b\n", b"a,b\n"),
            // JSON: changed literal, changed number spelling, changed container, trailing syntax
            (DocumentFormat::Json, r#"{"a":true}"#, br#"{"a":false}"#),
            (DocumentFormat::Json, r#"{"n":1.0}"#, br#"{"n":1.00}"#),
            (DocumentFormat::Json, r#"{"k":"v"}"#, br#"["k","v"]"#),
            (DocumentFormat::Json, r#"{"k":"v"}"#, br#"{"k":"v",}"#),
            // Dotenv: changed quoting, dropped export, changed comment, changed CRLF->LF
            (DocumentFormat::Dotenv, "A=\"x\"\n", b"A='x'\n"),
            (DocumentFormat::Dotenv, "export A=x\n", b"A=x\n"),
            (DocumentFormat::Dotenv, "A=x #c1\n", b"A=x #c2\n"),
            (DocumentFormat::Dotenv, "A=x\r\n", b"A=x\n"),
            // Invalid UTF-8
            (DocumentFormat::Text, "abc", &[0xFF, b'b', b'c']),
        ];

        for &(format, source, mutated) in cases {
            let doc = prepare(format, source)?;
            let decoded_str = core::str::from_utf8(doc.decoded.as_bytes()).unwrap_or_default();
            assert_eq!(
                doc.verify_rewritten(mutated, decoded_str, &[]).err(),
                Some(RewriteError::StructureChanged),
                "format={format:?} source={source:?}"
            );
        }
        Ok(())
    }
}
