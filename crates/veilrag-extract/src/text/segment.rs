use core::fmt;
use core::mem::size_of;
use core::ops::Range;

use crate::buffer::SensitiveBuffer;
use crate::text::{
    LimitKind, ParseError, ParseLimits, ParseResult, SegmentKind, SegmentSink, StructuredError,
};

/// Fixed charge for one escape checkpoint, independent of the target's
/// pointer width. Parsers charge the same 32 logical bytes on every target.
const LOGICAL_CHECKPOINT_BYTES: usize = 32;

/// One committed decoded field and its mapping back to original source bytes.
/// The decoded text wipes itself when the field is reset or dropped; mapping
/// metadata stores escape offsets only so unchanged borrowed runs require no
/// per-run checkpoint allocation.
pub struct StructuredSegment {
    text: SensitiveBuffer,
    source: Range<usize>,
    checkpoints: Vec<MappingCheckpoint>,
}

impl StructuredSegment {
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.text.as_bytes()).unwrap_or_default()
    }

    pub fn source_range(&self) -> Range<usize> {
        self.source.clone()
    }

    /// Maps a decoded UTF-8 byte range to the smallest original source range
    /// covering it. Escape atoms are included in full, including surrogate pairs.
    pub fn map_range(&self, decoded: Range<usize>) -> Option<Range<usize>> {
        if decoded.start >= decoded.end || decoded.end > self.text.len() {
            return None;
        }
        // The sink validates UTF-8 before publication. Checking the boundary
        // bytes avoids revalidating the whole field for each finding.
        let bytes = self.text.as_bytes();
        if [decoded.start, decoded.end]
            .into_iter()
            .any(|offset| bytes.get(offset).is_some_and(|byte| byte & 0xC0 == 0x80))
        {
            return None;
        }
        let start = self.map_position(decoded.start)?;
        let end = self.map_position(decoded.end)?;
        (start <= end).then_some(start..end)
    }

    fn map_position(&self, offset: usize) -> Option<usize> {
        let completed = self
            .checkpoints
            .partition_point(|checkpoint| checkpoint.decoded.end <= offset);
        if let Some(next) = self.checkpoints.get(completed)
            && offset > next.decoded.start
            && offset < next.decoded.end
        {
            return None;
        }
        if let Some(previous) = completed
            .checked_sub(1)
            .and_then(|index| self.checkpoints.get(index))
        {
            previous
                .source
                .end
                .checked_add(offset.checked_sub(previous.decoded.end)?)
        } else {
            self.source.start.checked_add(offset)
        }
    }

    fn reset(&mut self) {
        self.text.wipe_and_clear();
        self.checkpoints.clear();
        self.source = 0..0;
    }
}

impl fmt::Debug for StructuredSegment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StructuredSegment")
            .field("decoded_len", &self.text.len())
            .field("source", &self.source)
            .field("escape_checkpoints", &self.checkpoints.len())
            .finish()
    }
}

#[derive(Debug)]
struct MappingCheckpoint {
    decoded: Range<usize>,
    source: Range<usize>,
}

/// Physical size on this target: two `Range<usize>` pairs, so 32 bytes on
/// 64-bit targets and 16 bytes on 32-bit targets. It must be nonzero and
/// never exceed the logical charge, so physical allocation is bounded by
/// the metadata budget whenever the slot count is clamped to that charge.
const PHYSICAL_CHECKPOINT_BYTES: usize = size_of::<MappingCheckpoint>();
const _: () =
    assert!(PHYSICAL_CHECKPOINT_BYTES > 0 && PHYSICAL_CHECKPOINT_BYTES <= LOGICAL_CHECKPOINT_BYTES);

pub(super) struct MappingSink<'a, 'b> {
    source: &'a str,
    limits: ParseLimits,
    consumer: &'b mut dyn FnMut(&StructuredSegment) -> Result<(), StructuredError>,
    segment: StructuredSegment,
    active: bool,
    start: usize,
    source_cursor: usize,
    segments: usize,
}

impl<'a, 'b> MappingSink<'a, 'b> {
    pub(super) fn new(
        source: &'a str,
        limits: ParseLimits,
        consumer: &'b mut dyn FnMut(&StructuredSegment) -> Result<(), StructuredError>,
    ) -> Self {
        Self {
            source,
            limits,
            consumer,
            segment: StructuredSegment {
                text: SensitiveBuffer::new(),
                source: 0..0,
                checkpoints: Vec::new(),
            },
            active: false,
            start: 0,
            source_cursor: 0,
            segments: 0,
        }
    }

    fn reset_active(&mut self) {
        self.segment.reset();
        self.active = false;
        self.start = 0;
        self.source_cursor = 0;
    }

    fn invalid_mapping(&mut self) -> ParseError {
        self.reset_active();
        ParseError::InvalidMapping
    }

    fn charge_decoded(&self, additional: usize) -> ParseResult {
        let decoded = self
            .segment
            .text
            .len()
            .checked_add(additional)
            .ok_or(ParseError::Limit(LimitKind::DecodedBytes))?;
        if decoded > self.limits.max_decoded_bytes {
            return Err(ParseError::Limit(LimitKind::DecodedBytes));
        }
        Ok(())
    }

    /// Grows the checkpoint vector geometrically. The slot count is clamped
    /// by the fixed logical charge (not the smaller physical size) and by
    /// `max_checkpoints`, so five logical checkpoints cannot reserve eight
    /// physical slots on a 32-bit target under a 160-byte budget. Because a
    /// reserve may round the allocation up, recheck both the slot count and
    /// the actual bytes afterwards and discard an over-large allocation.
    fn ensure_checkpoint_capacity(&mut self, required: usize) -> ParseResult {
        let checkpoints = &mut self.segment.checkpoints;
        let capacity = checkpoints.capacity();
        if capacity >= required {
            return Ok(());
        }
        let max_capacity = (self.limits.max_metadata_bytes / LOGICAL_CHECKPOINT_BYTES)
            .min(self.limits.max_checkpoints);
        if required > max_capacity {
            return Err(ParseError::Limit(LimitKind::MetadataBytes));
        }
        let target = capacity.saturating_mul(2).max(required).min(max_capacity);
        checkpoints
            .try_reserve_exact(target - checkpoints.len())
            .map_err(|_| ParseError::Limit(LimitKind::Allocation))?;
        let physical_bytes = checkpoints
            .capacity()
            .checked_mul(PHYSICAL_CHECKPOINT_BYTES);
        if checkpoints.capacity() > max_capacity
            || physical_bytes.is_none_or(|bytes| bytes > self.limits.max_metadata_bytes)
        {
            *checkpoints = Vec::new();
            return Err(ParseError::Limit(LimitKind::MetadataBytes));
        }
        Ok(())
    }

    /// Charges the fixed 32 logical bytes per live checkpoint with overflow
    /// checked arithmetic, then bounds the resulting physical allocation.
    fn charge_escape_metadata(&mut self, required: usize) -> ParseResult {
        let logical_bytes = required
            .checked_mul(LOGICAL_CHECKPOINT_BYTES)
            .ok_or(ParseError::Limit(LimitKind::MetadataBytes))?;
        if logical_bytes > self.limits.max_metadata_bytes {
            return Err(ParseError::Limit(LimitKind::MetadataBytes));
        }
        self.ensure_checkpoint_capacity(required)
    }

    #[cfg(test)]
    pub(super) fn set_buffer_observers(
        &mut self,
        drop_observer: Option<crate::buffer::DropObserver>,
        growth_observer: Option<crate::buffer::GrowthObserver>,
        reset_observer: Option<crate::buffer::ResetObserver>,
    ) {
        self.segment
            .text
            .set_observers(drop_observer, growth_observer, reset_observer);
    }
}

impl Drop for MappingSink<'_, '_> {
    fn drop(&mut self) {
        self.reset_active();
    }
}

impl SegmentSink for MappingSink<'_, '_> {
    fn begin(&mut self, _kind: SegmentKind, start: usize) -> ParseResult {
        if self.active || start > self.source.len() || !self.source.is_char_boundary(start) {
            return Err(self.invalid_mapping());
        }
        if self.segments >= self.limits.max_segments {
            return Err(ParseError::Limit(LimitKind::Segments));
        }
        self.segments = self
            .segments
            .checked_add(1)
            .ok_or(ParseError::Limit(LimitKind::Segments))?;
        self.segment.reset();
        self.active = true;
        self.start = start;
        self.source_cursor = start;
        Ok(())
    }

    fn borrowed(&mut self, source: Range<usize>) -> ParseResult {
        let Some(text) = self.source.get(source.clone()) else {
            return Err(self.invalid_mapping());
        };
        if !self.active || source.start != self.source_cursor {
            return Err(self.invalid_mapping());
        }
        if source.is_empty() {
            self.source_cursor = source.end;
            return Ok(());
        }
        if let Err(error) = self.charge_decoded(source.len()) {
            self.reset_active();
            return Err(error);
        }
        if self
            .segment
            .text
            .try_push_from_slice(text.as_bytes())
            .is_err()
        {
            self.reset_active();
            return Err(ParseError::Limit(LimitKind::Allocation));
        }
        self.source_cursor = source.end;
        Ok(())
    }

    fn decoded(&mut self, scalar: char, source: Range<usize>) -> ParseResult {
        if source.start >= source.end || self.source.get(source.clone()).is_none() {
            return Err(self.invalid_mapping());
        }
        if !self.active || source.start != self.source_cursor {
            return Err(self.invalid_mapping());
        }
        let checkpoint_count = match self.segment.checkpoints.len().checked_add(1) {
            Some(count) => count,
            None => {
                self.reset_active();
                return Err(ParseError::Limit(LimitKind::MetadataBytes));
            }
        };
        if checkpoint_count > self.limits.max_checkpoints {
            self.reset_active();
            return Err(ParseError::Limit(LimitKind::Checkpoints));
        }
        if let Err(error) = self.charge_decoded(scalar.len_utf8()) {
            self.reset_active();
            return Err(error);
        }
        if let Err(error) = self.charge_escape_metadata(checkpoint_count) {
            self.reset_active();
            return Err(error);
        }
        let decoded_start = self.segment.text.len();
        if self.segment.text.try_push_char(scalar).is_err() {
            self.reset_active();
            return Err(ParseError::Limit(LimitKind::Allocation));
        }
        let decoded_end = self.segment.text.len();
        let source_end = source.end;
        self.segment.checkpoints.push(MappingCheckpoint {
            decoded: decoded_start..decoded_end,
            source,
        });
        self.source_cursor = source_end;
        Ok(())
    }

    fn end(&mut self, end: usize) -> ParseResult {
        if !self.active {
            return Err(self.invalid_mapping());
        }
        let start = self.start;
        if end < start
            || end != self.source_cursor
            || end > self.source.len()
            || !self.source.is_char_boundary(end)
        {
            return Err(self.invalid_mapping());
        }
        if core::str::from_utf8(self.segment.text.as_bytes()).is_err() {
            return Err(self.invalid_mapping());
        }
        self.segment.source = start..end;
        self.active = false;
        let result = (self.consumer)(&self.segment);
        self.reset_active();
        result.map_err(ParseError::from)
    }
}

#[cfg(test)]
mod tests {
    use core::mem::size_of;
    use core::ops::Range;
    use std::cell::RefCell;
    use std::error::Error;
    use std::rc::Rc;

    use super::{
        LOGICAL_CHECKPOINT_BYTES, MappingCheckpoint, MappingSink, PHYSICAL_CHECKPOINT_BYTES,
        StructuredSegment,
    };
    use crate::buffer::{DropObserver, GrowthObserver, ResetObserver};
    use crate::text::{
        InputEnd, LimitKind, ParseError, ParseLimits, SegmentKind, SegmentSink, StructuredError,
        json,
    };

    #[derive(Debug, PartialEq, Eq)]
    struct Observed {
        text: String,
        source: Range<usize>,
        checkpoints: usize,
        checkpoint_capacity: usize,
        text_ptr: usize,
        text_capacity: usize,
        queries: Vec<(Range<usize>, Option<Range<usize>>)>,
        debug: String,
    }

    fn single_range(range: Range<usize>) -> [Range<usize>; 1] {
        [range]
    }

    fn observe_segment(segment: &StructuredSegment, queries: &[Range<usize>]) -> Observed {
        Observed {
            text: segment.as_str().to_owned(),
            source: segment.source_range(),
            checkpoints: segment.checkpoints.len(),
            checkpoint_capacity: segment.checkpoints.capacity(),
            text_ptr: segment.text.allocation_ptr(),
            text_capacity: segment.text.allocation_capacity(),
            queries: queries
                .iter()
                .map(|query| (query.clone(), segment.map_range(query.clone())))
                .collect(),
            debug: format!("{segment:?}"),
        }
    }

    #[test]
    fn mapping_preserves_original_spans_and_whole_escape_atoms() -> Result<(), Box<dyn Error>> {
        let source = r#"{"k":"a\nb\u00e9\uD83D\uDE00"}"#;
        let queries = vec![
            0..1,
            1..2,
            2..3,
            3..5,
            5..9,
            0..9,
            2..9,
            0..0,
            4..5,
            8..9,
            0..10,
        ];
        let observed = RefCell::new(Vec::new());
        let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
            observed
                .borrow_mut()
                .push(observe_segment(segment, &queries));
            Ok(())
        };
        let mut sink = MappingSink::new(source, ParseLimits::default(), &mut consumer);
        sink.begin(SegmentKind::JsonString, 6)?;
        sink.borrowed(6..7)?;
        sink.decoded('\n', 7..9)?;
        sink.borrowed(9..10)?;
        sink.decoded('\u{e9}', 10..16)?;
        sink.decoded('\u{1F600}', 16..28)?;
        sink.end(28)?;
        drop(sink);
        let observed = observed.into_inner();
        let segment = observed.first().ok_or("missing segment")?;
        assert_eq!(segment.text, "a\nb\u{e9}\u{1F600}");
        assert_eq!(segment.source, 6..28);
        assert_eq!(segment.checkpoints, 3);
        assert_eq!(segment.checkpoint_capacity, 4);
        assert_eq!(
            segment.queries,
            vec![
                (0..1, Some(6..7)),
                (1..2, Some(7..9)),
                (2..3, Some(9..10)),
                (3..5, Some(10..16)),
                (5..9, Some(16..28)),
                (0..9, Some(6..28)),
                (2..9, Some(9..28)),
                (0..0, None),
                (4..5, None),
                (8..9, None),
                (0..10, None),
            ]
        );
        assert!(!segment.debug.contains("a\nb\u{e9}\u{1F600}"));
        assert!(!segment.debug.contains("12345678"));
        // The production const assertion enforces 0 < physical <= 32 here;
        // this keeps the observed size tied to the constant used by the sink.
        assert_eq!(size_of::<MappingCheckpoint>(), PHYSICAL_CHECKPOINT_BYTES);
        assert!(
            segment.checkpoint_capacity * PHYSICAL_CHECKPOINT_BYTES
                <= ParseLimits::default().max_metadata_bytes
        );
        Ok(())
    }

    #[test]
    fn mapping_rejects_boundaries_inside_unchanged_utf8() -> Result<(), Box<dyn Error>> {
        let source = "aé😀z";
        let mut consumer = |segment: &StructuredSegment| {
            assert_eq!(segment.map_range(1..7), Some(1..7));
            assert_eq!(segment.map_range(2..7), None);
            assert_eq!(segment.map_range(1..5), None);
            Ok(())
        };
        let mut sink = MappingSink::new(source, ParseLimits::default(), &mut consumer);
        sink.begin(SegmentKind::CsvCell, 0)?;
        sink.borrowed(0..source.len())?;
        sink.end(source.len())?;
        Ok(())
    }

    #[test]
    fn checkpoint_growth_is_geometric_and_clamped_to_exact_cap() -> Result<(), Box<dyn Error>> {
        // On a 32-bit target five logical checkpoints could otherwise reserve
        // eight 16-byte slots (128 bytes) under this 160-byte budget. Growth
        // is clamped to the logical charge so the sequence is portable.
        let source = "\\n".repeat(6);
        let limits = ParseLimits {
            max_metadata_bytes: 5 * LOGICAL_CHECKPOINT_BYTES,
            ..ParseLimits::default()
        };
        let max_capacity = limits.max_metadata_bytes / LOGICAL_CHECKPOINT_BYTES;
        assert_eq!(max_capacity, 5);
        let mut consumer = |_: &StructuredSegment| Ok(());
        let mut sink = MappingSink::new(&source, limits, &mut consumer);
        sink.begin(SegmentKind::JsonString, 0)?;
        for (index, capacity) in [1, 2, 4, 4, 5].into_iter().enumerate() {
            sink.decoded('\n', index * 2..index * 2 + 2)?;
            assert_eq!(sink.segment.checkpoints.capacity(), capacity);
            assert_eq!(sink.segment.checkpoints.len(), index + 1);
            assert!(capacity <= max_capacity);
            assert!(capacity * PHYSICAL_CHECKPOINT_BYTES <= limits.max_metadata_bytes);
        }
        // A sixth escape charges 6 * 32 = 192 logical bytes and is rejected.
        assert_eq!(
            sink.decoded('\n', 10..12),
            Err(ParseError::Limit(LimitKind::MetadataBytes))
        );
        assert!(sink.segment.text.is_empty());
        assert!(sink.segment.checkpoints.is_empty());
        let capacity = sink.segment.checkpoints.capacity();
        assert!(capacity <= max_capacity);
        assert!(capacity * PHYSICAL_CHECKPOINT_BYTES <= limits.max_metadata_bytes);
        Ok(())
    }

    #[test]
    fn escape_metadata_boundaries_follow_fixed_logical_charge() -> Result<(), Box<dyn Error>> {
        for (cap, allowed) in [
            (0usize, 0usize),
            (31, 0),
            (32, 1),
            (33, 1),
            (63, 1),
            (64, 2),
        ] {
            let limits = ParseLimits {
                max_metadata_bytes: cap,
                ..ParseLimits::default()
            };
            let source = "\\n".repeat(allowed + 1);
            let mut consumer = |_: &StructuredSegment| Ok(());
            let mut sink = MappingSink::new(&source, limits, &mut consumer);
            sink.begin(SegmentKind::JsonString, 0)?;
            for index in 0..allowed {
                sink.decoded('\n', index * 2..index * 2 + 2)?;
                let capacity = sink.segment.checkpoints.capacity();
                assert!(capacity > index);
                assert!(capacity <= cap / LOGICAL_CHECKPOINT_BYTES);
                assert!(capacity <= limits.max_checkpoints);
                assert!(capacity * PHYSICAL_CHECKPOINT_BYTES <= cap);
            }
            assert_eq!(
                sink.decoded('\n', allowed * 2..allowed * 2 + 2),
                Err(ParseError::Limit(LimitKind::MetadataBytes))
            );
            assert!(sink.segment.text.is_empty());
            assert!(sink.segment.checkpoints.is_empty());
            let capacity = sink.segment.checkpoints.capacity();
            assert!(capacity <= cap / LOGICAL_CHECKPOINT_BYTES);
            assert!(capacity * PHYSICAL_CHECKPOINT_BYTES <= cap);
            assert_eq!(sink.end(source.len()), Err(ParseError::InvalidMapping));
            drop(sink);
        }
        Ok(())
    }

    #[test]
    fn checkpoint_reserve_is_clamped_to_logical_and_physical_bounds() -> Result<(), Box<dyn Error>>
    {
        for (metadata, checkpoints, max_capacity) in [
            (0usize, 8usize, 0usize),
            (31, 8, 0),
            (32, 8, 1),
            (33, 8, 1),
            (63, 8, 1),
            (64, 8, 2),
            (160, 8, 5),
            (160, 3, 3),
            (4 * 1024 * 1024, 3, 3),
        ] {
            let limits = ParseLimits {
                max_metadata_bytes: metadata,
                max_checkpoints: checkpoints,
                ..ParseLimits::default()
            };
            let mut consumer = |_: &StructuredSegment| Ok(());
            let mut sink = MappingSink::new("", limits, &mut consumer);
            let by_metadata = metadata / LOGICAL_CHECKPOINT_BYTES;
            assert_eq!(max_capacity, by_metadata.min(checkpoints));
            for required in 1..=max_capacity {
                sink.ensure_checkpoint_capacity(required)?;
                let capacity = sink.segment.checkpoints.capacity();
                assert!(capacity >= required);
                assert!(capacity <= max_capacity);
                assert!(capacity <= by_metadata);
                assert!(capacity <= checkpoints);
                assert!(capacity * PHYSICAL_CHECKPOINT_BYTES <= metadata);
            }
            if max_capacity < checkpoints {
                assert_eq!(
                    sink.ensure_checkpoint_capacity(max_capacity + 1),
                    Err(ParseError::Limit(LimitKind::MetadataBytes))
                );
            }
            let capacity = sink.segment.checkpoints.capacity();
            assert!(capacity <= max_capacity);
            assert!(capacity * PHYSICAL_CHECKPOINT_BYTES <= metadata);
        }
        Ok(())
    }

    #[test]
    fn five_escapes_map_to_original_source_and_sixth_is_rejected() -> Result<(), Box<dyn Error>> {
        let source = "\\n".repeat(6);
        let limits = ParseLimits {
            max_metadata_bytes: 5 * LOGICAL_CHECKPOINT_BYTES,
            ..ParseLimits::default()
        };
        let queries = (0..5).map(|index| index..index + 1).collect::<Vec<_>>();
        let observed = RefCell::new(Vec::new());
        let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
            observed
                .borrow_mut()
                .push(observe_segment(segment, &queries));
            Ok(())
        };
        let mut sink = MappingSink::new(&source, limits, &mut consumer);
        sink.begin(SegmentKind::JsonString, 0)?;
        for index in 0..5 {
            sink.decoded('\n', index * 2..index * 2 + 2)?;
        }
        sink.end(10)?;
        drop(sink);
        let observed = observed.into_inner();
        let segment = observed.first().ok_or("missing committed segment")?;
        assert_eq!(segment.text, "\n\n\n\n\n");
        assert_eq!(segment.source, 0..10);
        assert_eq!(segment.checkpoints, 5);
        assert!(segment.checkpoint_capacity <= 5);
        assert!(
            segment.checkpoint_capacity * PHYSICAL_CHECKPOINT_BYTES <= limits.max_metadata_bytes
        );
        assert_eq!(
            segment.queries,
            (0..5)
                .map(|index| (index..index + 1, Some(index * 2..index * 2 + 2)))
                .collect::<Vec<_>>()
        );
        assert!(!segment.debug.contains("\n\n\n\n\n"));

        let resets = Rc::new(RefCell::new(Vec::<(usize, bool)>::new()));
        let reset_log = Rc::clone(&resets);
        let reset_observer: ResetObserver = Box::new(move |bytes: &[u8]| {
            reset_log
                .borrow_mut()
                .push((bytes.len(), bytes.iter().all(|byte| *byte == 0)));
        });
        let commits = RefCell::new(0usize);
        let mut consumer = |_: &StructuredSegment| -> Result<(), StructuredError> {
            *commits.borrow_mut() += 1;
            Ok(())
        };
        let mut sink = MappingSink::new(&source, limits, &mut consumer);
        sink.set_buffer_observers(None, None, Some(reset_observer));
        sink.begin(SegmentKind::JsonString, 0)?;
        for index in 0..5 {
            sink.decoded('\n', index * 2..index * 2 + 2)?;
        }
        assert_eq!(
            sink.decoded('\n', 10..12),
            Err(ParseError::Limit(LimitKind::MetadataBytes))
        );
        assert_eq!(sink.end(12), Err(ParseError::InvalidMapping));
        assert!(sink.segment.text.is_empty());
        assert!(sink.segment.checkpoints.is_empty());
        let capacity = sink.segment.checkpoints.capacity();
        assert!(capacity <= 5);
        assert!(capacity * PHYSICAL_CHECKPOINT_BYTES <= limits.max_metadata_bytes);
        drop(sink);
        assert_eq!(*commits.borrow(), 0);
        let resets = resets.borrow();
        assert!(resets.iter().any(|&(len, zeroed)| len == 5 && zeroed));
        assert!(resets.iter().all(|&(_, zeroed)| zeroed));
        Ok(())
    }

    #[test]
    fn max_checkpoints_still_caps_escapes_and_clamps_growth() -> Result<(), Box<dyn Error>> {
        let source = "\\n".repeat(4);
        let limits = ParseLimits {
            max_checkpoints: 3,
            ..ParseLimits::default()
        };
        let queries = [0..1, 1..2, 2..3, 0..3];
        let observed = RefCell::new(Vec::new());
        let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
            observed
                .borrow_mut()
                .push(observe_segment(segment, &queries));
            Ok(())
        };
        let mut sink = MappingSink::new(&source, limits, &mut consumer);
        sink.begin(SegmentKind::JsonString, 0)?;
        for index in 0..3 {
            sink.decoded('\n', index * 2..index * 2 + 2)?;
            let capacity = sink.segment.checkpoints.capacity();
            assert!(capacity <= 3);
            assert!(capacity * PHYSICAL_CHECKPOINT_BYTES <= limits.max_metadata_bytes);
        }
        sink.end(6)?;
        assert_eq!(sink.decoded('\n', 6..8), Err(ParseError::InvalidMapping));
        drop(sink);
        let observed = observed.into_inner();
        let segment = observed.first().ok_or("missing committed segment")?;
        assert_eq!(segment.checkpoints, 3);
        assert!(segment.checkpoint_capacity <= 3);
        assert_eq!(
            segment.queries,
            vec![
                (0..1, Some(0..2)),
                (1..2, Some(2..4)),
                (2..3, Some(4..6)),
                (0..3, Some(0..6)),
            ]
        );

        let limited = ParseLimits {
            max_checkpoints: 2,
            ..ParseLimits::default()
        };
        let mut consumer = |_: &StructuredSegment| Ok(());
        let mut sink = MappingSink::new(&source, limited, &mut consumer);
        sink.begin(SegmentKind::JsonString, 0)?;
        sink.decoded('\n', 0..2)?;
        sink.decoded('\n', 2..4)?;
        assert_eq!(
            sink.decoded('\n', 4..6),
            Err(ParseError::Limit(LimitKind::Checkpoints))
        );
        assert!(sink.segment.text.is_empty());
        assert!(sink.segment.checkpoints.is_empty());
        assert!(sink.segment.checkpoints.capacity() <= 2);
        assert!(
            sink.segment.checkpoints.capacity() * PHYSICAL_CHECKPOINT_BYTES
                <= limited.max_metadata_bytes
        );

        let zero = ParseLimits {
            max_checkpoints: 0,
            ..ParseLimits::default()
        };
        let mut consumer = |_: &StructuredSegment| Ok(());
        let mut sink = MappingSink::new(&source, zero, &mut consumer);
        sink.begin(SegmentKind::JsonString, 0)?;
        assert_eq!(
            sink.decoded('\n', 0..2),
            Err(ParseError::Limit(LimitKind::Checkpoints))
        );
        assert_eq!(sink.segment.checkpoints.capacity(), 0);
        Ok(())
    }

    #[test]
    fn metadata_below_32_succeeds_without_escapes() -> Result<(), Box<dyn Error>> {
        for cap in [0usize, 1, 31] {
            let limits = ParseLimits {
                max_metadata_bytes: cap,
                ..ParseLimits::default()
            };
            let observed = RefCell::new(Vec::new());
            let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
                observed
                    .borrow_mut()
                    .push(observe_segment(segment, &[0..3, 3..6, 0..6]));
                Ok(())
            };
            let mut sink = MappingSink::new("abc123", limits, &mut consumer);
            sink.begin(SegmentKind::JsonString, 0)?;
            sink.borrowed(0..3)?;
            sink.borrowed(3..6)?;
            sink.end(6)?;
            drop(sink);
            let observed = observed.into_inner();
            let segment = observed.first().ok_or("missing segment")?;
            assert_eq!(segment.text, "abc123");
            assert_eq!(segment.checkpoints, 0);
            assert_eq!(segment.checkpoint_capacity, 0);
            assert_eq!(
                segment.queries,
                vec![(0..3, Some(0..3)), (3..6, Some(3..6)), (0..6, Some(0..6))]
            );
        }
        Ok(())
    }

    #[test]
    fn metadata_cap_exactly_32_allows_escape_plus_trailing_unchanged_text()
    -> Result<(), Box<dyn Error>> {
        let source = "\\n12345678Z";
        let limits = ParseLimits {
            max_metadata_bytes: 32,
            ..ParseLimits::default()
        };
        let observed = RefCell::new(Vec::new());
        let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
            observed
                .borrow_mut()
                .push(observe_segment(segment, &[0..1, 1..10, 0..10]));
            Ok(())
        };
        let mut sink = MappingSink::new(source, limits, &mut consumer);
        sink.begin(SegmentKind::JsonString, 0)?;
        sink.decoded('\n', 0..2)?;
        sink.borrowed(2..11)?;
        sink.end(11)?;
        drop(sink);
        let observed = observed.into_inner();
        let segment = observed.first().ok_or("missing segment")?;
        assert_eq!(segment.text, "\n12345678Z");
        assert_eq!(segment.source, 0..11);
        assert_eq!(segment.checkpoints, 1);
        assert_eq!(segment.checkpoint_capacity, 1);
        assert_eq!(
            segment.queries,
            vec![
                (0..1, Some(0..2)),
                (1..10, Some(2..11)),
                (0..10, Some(0..11))
            ]
        );
        assert!(!segment.debug.contains("12345678Z"));
        Ok(())
    }

    #[test]
    fn metadata_below_32_rejects_one_escape_and_wipes_provisional() -> Result<(), Box<dyn Error>> {
        let source = "\\n12345678Z";
        let observed = RefCell::new(Vec::new());
        let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
            observed.borrow_mut().push(segment.as_str().to_owned());
            Ok(())
        };
        let limits = ParseLimits {
            max_metadata_bytes: 31,
            ..ParseLimits::default()
        };
        let mut sink = MappingSink::new(source, limits, &mut consumer);
        sink.begin(SegmentKind::JsonString, 0)?;
        sink.borrowed(0..0)?;
        assert_eq!(
            sink.decoded('\n', 0..2),
            Err(ParseError::Limit(LimitKind::MetadataBytes))
        );
        assert_eq!(sink.end(11), Err(ParseError::InvalidMapping));
        assert!(sink.segment.text.is_empty());
        assert!(sink.segment.checkpoints.is_empty());
        drop(sink);
        assert!(observed.into_inner().is_empty());
        Ok(())
    }

    #[test]
    fn metadata_plus_one_and_overflow_remain_strictly_per_escape() -> Result<(), Box<dyn Error>> {
        let plus_one = ParseLimits {
            max_metadata_bytes: 33,
            ..ParseLimits::default()
        };
        let observed = RefCell::new(Vec::new());
        let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
            observed
                .borrow_mut()
                .push(observe_segment(segment, &single_range(0..1)));
            Ok(())
        };
        let mut sink = MappingSink::new("\\n", plus_one, &mut consumer);
        sink.begin(SegmentKind::JsonString, 0)?;
        sink.decoded('\n', 0..2)?;
        sink.end(2)?;
        drop(sink);
        let observed = observed.into_inner();
        let segment = observed.first().ok_or("missing segment")?;
        assert_eq!(segment.text, "\n");
        assert_eq!(segment.checkpoint_capacity, 1);
        assert_eq!(segment.queries, vec![(0..1, Some(0..2))]);

        let exact_two = ParseLimits {
            max_metadata_bytes: 64,
            ..ParseLimits::default()
        };
        let observed = RefCell::new(Vec::new());
        let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
            observed
                .borrow_mut()
                .push(observe_segment(segment, &single_range(0..2)));
            Ok(())
        };
        let mut sink = MappingSink::new("\\n\\n", exact_two, &mut consumer);
        sink.begin(SegmentKind::JsonString, 0)?;
        sink.decoded('\n', 0..2)?;
        sink.decoded('\n', 2..4)?;
        sink.end(4)?;
        drop(sink);
        let observed = observed.into_inner();
        let segment = observed.first().ok_or("missing segment")?;
        assert_eq!(segment.text, "\n\n");
        assert_eq!(segment.checkpoints, 2);
        assert_eq!(segment.checkpoint_capacity, 2);
        assert_eq!(segment.queries, vec![(0..2, Some(0..4))]);

        let over = ParseLimits {
            max_metadata_bytes: 32,
            ..ParseLimits::default()
        };
        let observed = RefCell::new(Vec::new());
        let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
            observed.borrow_mut().push(segment.as_str().to_owned());
            Ok(())
        };
        let mut sink = MappingSink::new("\\n\\n", over, &mut consumer);
        sink.begin(SegmentKind::JsonString, 0)?;
        sink.decoded('\n', 0..2)?;
        assert_eq!(
            sink.decoded('\n', 2..4),
            Err(ParseError::Limit(LimitKind::MetadataBytes))
        );
        assert_eq!(sink.end(4), Err(ParseError::InvalidMapping));
        assert!(sink.segment.text.is_empty());
        assert!(sink.segment.checkpoints.is_empty());
        assert_eq!(sink.segment.checkpoints.capacity(), 1);
        drop(sink);
        assert!(observed.into_inner().is_empty());
        Ok(())
    }

    #[test]
    fn many_fields_reuse_scratch_and_checkpoint_allocations_under_exact_cap()
    -> Result<(), Box<dyn Error>> {
        let source = "a\\nb";
        let limits = ParseLimits {
            max_metadata_bytes: 32,
            ..ParseLimits::default()
        };
        let resets = Rc::new(RefCell::new(Vec::<(usize, bool)>::new()));
        let reset_log = Rc::clone(&resets);
        let reset_observer: ResetObserver = Box::new(move |bytes: &[u8]| {
            reset_log
                .borrow_mut()
                .push((bytes.len(), bytes.iter().all(|byte| *byte == 0)));
        });
        let growths = Rc::new(RefCell::new(Vec::<(usize, bool)>::new()));
        let growth_log = Rc::clone(&growths);
        let growth_observer: GrowthObserver = Box::new(move |old: &[u8], _old_len: usize| {
            growth_log
                .borrow_mut()
                .push((old.len(), old.iter().all(|byte| *byte == 0)));
        });
        let observed = RefCell::new(Vec::new());
        let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
            observed
                .borrow_mut()
                .push(observe_segment(segment, &[0..1, 1..2, 2..3, 0..3]));
            Ok(())
        };
        let mut sink = MappingSink::new(source, limits, &mut consumer);
        sink.set_buffer_observers(None, Some(growth_observer), Some(reset_observer));
        for _ in 0..64 {
            sink.begin(SegmentKind::JsonString, 0)?;
            sink.borrowed(0..1)?;
            sink.decoded('\n', 1..3)?;
            sink.borrowed(3..4)?;
            sink.end(4)?;
        }
        drop(sink);
        let observed = observed.into_inner();
        assert_eq!(observed.len(), 64);
        let first = observed.first().ok_or("missing segment")?;
        assert_eq!(first.text, "a\nb");
        assert_eq!(first.source, 0..4);
        assert_eq!(first.checkpoints, 1);
        assert_eq!(first.checkpoint_capacity, 1);
        assert_eq!(
            first.queries,
            vec![
                (0..1, Some(0..1)),
                (1..2, Some(1..3)),
                (2..3, Some(3..4)),
                (0..3, Some(0..4)),
            ]
        );
        for segment in &observed {
            assert_eq!(segment.text_ptr, first.text_ptr);
            assert_eq!(segment.text_capacity, first.text_capacity);
            assert_eq!(segment.checkpoints, 1);
            assert_eq!(segment.checkpoint_capacity, 1);
            assert!(segment.checkpoint_capacity * PHYSICAL_CHECKPOINT_BYTES <= 32);
            assert!(segment.checkpoint_capacity <= 32 / LOGICAL_CHECKPOINT_BYTES);
        }
        let growths = growths.borrow();
        assert!(!growths.is_empty());
        assert!(growths.len() <= 3);
        assert!(growths.iter().all(|&(_, zeroed)| zeroed));
        let resets = resets.borrow();
        assert_eq!(
            resets
                .iter()
                .filter(|&&(len, zeroed)| len == 3 && zeroed)
                .count(),
            64
        );
        assert!(resets.iter().all(|&(_, zeroed)| zeroed));
        Ok(())
    }

    #[test]
    fn many_borrowed_fields_do_not_allocate_metadata_or_grow_scratch() -> Result<(), Box<dyn Error>>
    {
        let limits = ParseLimits {
            max_metadata_bytes: 0,
            ..ParseLimits::default()
        };
        let growths = Rc::new(RefCell::new(0usize));
        let growth_log = Rc::clone(&growths);
        let growth_observer: GrowthObserver = Box::new(move |old: &[u8], _old_len: usize| {
            assert!(old.iter().all(|byte| *byte == 0));
            *growth_log.borrow_mut() += 1;
        });
        let observed = RefCell::new(Vec::new());
        let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
            observed
                .borrow_mut()
                .push(observe_segment(segment, &single_range(0..3)));
            Ok(())
        };
        let mut sink = MappingSink::new("abc", limits, &mut consumer);
        sink.set_buffer_observers(None, Some(growth_observer), None);
        for _ in 0..32 {
            sink.begin(SegmentKind::CsvCell, 0)?;
            sink.borrowed(0..3)?;
            sink.end(3)?;
        }
        drop(sink);
        let observed = observed.into_inner();
        assert_eq!(observed.len(), 32);
        let first = observed.first().ok_or("missing segment")?;
        assert_eq!(first.checkpoints, 0);
        assert_eq!(first.checkpoint_capacity, 0);
        assert!(
            observed
                .iter()
                .all(|segment| segment.text_ptr == first.text_ptr)
        );
        assert_eq!(*growths.borrow(), 1);
        Ok(())
    }

    #[test]
    fn max_segments_is_enforced_at_begin_including_empty_segments() -> Result<(), Box<dyn Error>> {
        let source = "abc";
        let limits = ParseLimits {
            max_segments: 2,
            ..ParseLimits::default()
        };
        let observed = RefCell::new(Vec::new());
        let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
            observed.borrow_mut().push(segment.as_str().to_owned());
            Ok(())
        };
        let mut sink = MappingSink::new(source, limits, &mut consumer);
        sink.begin(SegmentKind::CsvCell, 0)?;
        sink.end(0)?;
        sink.begin(SegmentKind::CsvCell, 1)?;
        sink.borrowed(1..2)?;
        sink.end(2)?;
        assert_eq!(
            sink.begin(SegmentKind::CsvCell, 2),
            Err(ParseError::Limit(LimitKind::Segments))
        );
        assert_eq!(sink.end(2), Err(ParseError::InvalidMapping));
        drop(sink);
        assert_eq!(observed.into_inner(), vec!["".to_owned(), "b".to_owned()]);

        let zero = ParseLimits {
            max_segments: 0,
            ..ParseLimits::default()
        };
        let observed = RefCell::new(Vec::new());
        let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
            observed.borrow_mut().push(segment.as_str().to_owned());
            Ok(())
        };
        let mut sink = MappingSink::new(source, zero, &mut consumer);
        assert_eq!(
            sink.begin(SegmentKind::JsonString, 0),
            Err(ParseError::Limit(LimitKind::Segments))
        );
        drop(sink);
        assert!(observed.into_inner().is_empty());
        Ok(())
    }

    #[test]
    fn invalid_mapping_resets_active_field_and_seals_publication() -> Result<(), Box<dyn Error>> {
        let source = "\u{e9}";
        let observed = RefCell::new(Vec::new());
        let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
            observed.borrow_mut().push(segment.as_str().to_owned());
            Ok(())
        };
        let mut sink = MappingSink::new(source, ParseLimits::default(), &mut consumer);
        assert_eq!(
            sink.begin(SegmentKind::JsonString, 1),
            Err(ParseError::InvalidMapping)
        );
        sink.begin(SegmentKind::JsonString, 0)?;
        assert_eq!(
            sink.begin(SegmentKind::JsonString, 0),
            Err(ParseError::InvalidMapping)
        );
        assert_eq!(sink.end(2), Err(ParseError::InvalidMapping));
        sink.begin(SegmentKind::JsonString, 0)?;
        assert_eq!(sink.borrowed(0..3), Err(ParseError::InvalidMapping));
        assert_eq!(sink.end(2), Err(ParseError::InvalidMapping));
        sink.begin(SegmentKind::JsonString, 0)?;
        assert_eq!(sink.borrowed(0..1), Err(ParseError::InvalidMapping));
        assert_eq!(sink.end(2), Err(ParseError::InvalidMapping));
        sink.begin(SegmentKind::JsonString, 0)?;
        assert_eq!(sink.decoded('\n', 1..2), Err(ParseError::InvalidMapping));
        assert_eq!(sink.end(2), Err(ParseError::InvalidMapping));
        sink.begin(SegmentKind::JsonString, 0)?;
        sink.borrowed(0..2)?;
        assert_eq!(sink.borrowed(1..2), Err(ParseError::InvalidMapping));
        sink.begin(SegmentKind::JsonString, 0)?;
        sink.borrowed(0..2)?;
        assert_eq!(sink.decoded('\n', 2..2), Err(ParseError::InvalidMapping));
        assert_eq!(sink.decoded('\n', 1..2), Err(ParseError::InvalidMapping));
        sink.begin(SegmentKind::JsonString, 0)?;
        sink.borrowed(0..2)?;
        assert_eq!(sink.end(1), Err(ParseError::InvalidMapping));
        assert_eq!(sink.end(2), Err(ParseError::InvalidMapping));
        drop(sink);
        assert!(observed.into_inner().is_empty());
        Ok(())
    }

    #[test]
    fn consumer_stop_propagates_and_reset_and_drop_wipe_decoded_data() -> Result<(), Box<dyn Error>>
    {
        let resets = Rc::new(RefCell::new(Vec::<(usize, bool)>::new()));
        let reset_log = Rc::clone(&resets);
        let reset_observer: ResetObserver = Box::new(move |bytes: &[u8]| {
            reset_log
                .borrow_mut()
                .push((bytes.len(), bytes.iter().all(|byte| *byte == 0)));
        });
        let drops = Rc::new(RefCell::new(Vec::<(usize, bool)>::new()));
        let drop_log = Rc::clone(&drops);
        let drop_observer: DropObserver = Box::new(move |bytes: &[u8]| {
            drop_log
                .borrow_mut()
                .push((bytes.len(), bytes.iter().all(|byte| *byte == 0)));
        });
        let stopped = RefCell::new(0usize);
        let mut consumer = |_segment: &StructuredSegment| -> Result<(), StructuredError> {
            *stopped.borrow_mut() += 1;
            Err(StructuredError::ConsumerStopped)
        };
        let mut sink = MappingSink::new("ab", ParseLimits::default(), &mut consumer);
        sink.set_buffer_observers(Some(drop_observer), None, Some(reset_observer));
        sink.begin(SegmentKind::JsonString, 0)?;
        sink.borrowed(0..2)?;
        assert_eq!(sink.end(2), Err(ParseError::ConsumerStopped));
        assert_eq!(*stopped.borrow(), 1);
        assert_eq!(sink.end(2), Err(ParseError::InvalidMapping));
        assert_eq!(*stopped.borrow(), 1);
        assert!(
            resets
                .borrow()
                .iter()
                .any(|&(len, zeroed)| len == 2 && zeroed)
        );

        sink.begin(SegmentKind::JsonString, 0)?;
        sink.borrowed(0..2)?;
        drop(sink);
        assert!(
            resets
                .borrow()
                .iter()
                .any(|&(len, zeroed)| len == 2 && zeroed)
        );
        assert!(drops.borrow().iter().all(|&(_, zeroed)| zeroed));
        Ok(())
    }

    #[test]
    fn parser_failure_preserves_committed_fields_and_wipes_provisional_on_drop()
    -> Result<(), Box<dyn Error>> {
        let source = r#"["ok","\u0031"#;
        let resets = Rc::new(RefCell::new(Vec::<(usize, bool)>::new()));
        let reset_log = Rc::clone(&resets);
        let reset_observer: ResetObserver = Box::new(move |bytes: &[u8]| {
            reset_log
                .borrow_mut()
                .push((bytes.len(), bytes.iter().all(|byte| *byte == 0)));
        });
        let observed = RefCell::new(Vec::new());
        let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
            observed
                .borrow_mut()
                .push(observe_segment(segment, &single_range(0..2)));
            Ok(())
        };
        let mut sink = MappingSink::new(source, ParseLimits::default(), &mut consumer);
        sink.set_buffer_observers(None, None, Some(reset_observer));
        let result = json::parse(source, InputEnd::Eof, ParseLimits::default(), &mut sink);
        assert_eq!(result, Err(ParseError::Syntax));
        assert_eq!(sink.segment.text.len(), 1);
        drop(sink);
        let observed = observed.into_inner();
        let segment = observed.first().ok_or("missing committed segment")?;
        assert_eq!(segment.text, "ok");
        assert_eq!(segment.source, 2..4);
        assert_eq!(segment.queries, vec![(0..2, Some(2..4))]);
        assert!(
            resets
                .borrow()
                .iter()
                .any(|&(len, zeroed)| len == 1 && zeroed)
        );
        Ok(())
    }
}
