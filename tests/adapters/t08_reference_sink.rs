//! Standalone T08 comparison reference sink.
//!
//! This file is intentionally outside automatic production compilation. To use
//! it against a candidate parser implementation, overlay it test-only inside
//! `crates/veilrag-extract/src/text/mod.rs` (do not commit it to production
//! sources):
//!
//! ```ignore
//! #[cfg(test)]
//! #[path = "../../../../tests/adapters/t08_reference_sink.rs"]
//! pub(crate) mod t08_reference_sink;
//!
//! #[cfg(test)]
//! #[path = "../../../../tests/adapters/t08_parser_comparison.rs"]
//! mod t08_parser_comparison;
//! ```
//!
//! The module expects the shared contract names (`InputEnd`, `LimitKind`,
//! `ParseError`, `ParseLimits`, `ParseResult`, `SegmentKind`, `SegmentSink`)
//! and parser modules `csv`, `json`, and `dotenv` to be visible as siblings
//! under `text` exactly as frozen in `docs/t08-task-report.md`.

#![allow(dead_code)]

use std::ops::Range;

use super::{ParseError, ParseLimits, ParseResult, SegmentKind, SegmentSink};

pub(crate) const DEFAULT_PARSE_LIMITS: ParseLimits = ParseLimits {
    max_json_depth: 128,
    max_segments: 100_000,
    max_checkpoints: 65_536,
    max_decoded_bytes: 10 * 1024 * 1024,
    max_metadata_bytes: 4 * 1024 * 1024,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecordedSegment {
    pub kind: SegmentKind,
    pub start: usize,
    pub end: usize,
    pub decoded: String,
    pub pieces: Vec<RecordedPiece>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RecordedPiece {
    Borrowed(Range<usize>),
    Decoded { scalar: char, source: Range<usize> },
}

impl RecordedPiece {
    fn source_range(&self) -> Range<usize> {
        match self {
            Self::Borrowed(source) => source.clone(),
            Self::Decoded { source, .. } => source.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallbackKind {
    Begin,
    Borrowed,
    Decoded,
    End,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FailureInjection {
    pub at_call: usize,
    pub error: ParseError,
}

struct ActiveSegment {
    kind: SegmentKind,
    start: usize,
    decoded: String,
    pieces: Vec<RecordedPiece>,
}

/// Reference `SegmentSink` that records canonical decoded segments, validates
/// that source runs partition each field's content, and can inject a sink error
/// on any callback.
pub(crate) struct ReferenceSink<'a> {
    source: &'a str,
    segments: Vec<RecordedSegment>,
    active: Option<ActiveSegment>,
    events: Vec<CallbackKind>,
    end_calls: Vec<usize>,
    callbacks: usize,
    failure: Option<FailureInjection>,
    failed: bool,
    calls_after_failure: usize,
}

impl<'a> ReferenceSink<'a> {
    pub(crate) fn new(source: &'a str) -> Self {
        Self {
            source,
            segments: Vec::new(),
            active: None,
            events: Vec::new(),
            end_calls: Vec::new(),
            callbacks: 0,
            failure: None,
            failed: false,
            calls_after_failure: 0,
        }
    }

    pub(crate) fn with_failure(source: &'a str, failure: FailureInjection) -> Self {
        let mut sink = Self::new(source);
        sink.failure = Some(failure);
        sink
    }

    pub(crate) fn committed(&self) -> &[RecordedSegment] {
        &self.segments
    }

    pub(crate) fn events(&self) -> &[CallbackKind] {
        &self.events
    }

    pub(crate) fn end_calls(&self) -> &[usize] {
        &self.end_calls
    }

    pub(crate) fn called_after_failure(&self) -> bool {
        self.calls_after_failure > 0
    }

    fn register_call(&mut self, kind: CallbackKind) -> ParseResult {
        self.callbacks = self.callbacks.saturating_add(1);
        self.events.push(kind);
        if self.failed {
            self.calls_after_failure = self.calls_after_failure.saturating_add(1);
            let error = self
                .failure
                .map_or(ParseError::ConsumerStopped, |failure| failure.error);
            return Err(error);
        }
        if let Some(failure) = self.failure
            && failure.at_call == self.callbacks
        {
            self.failed = true;
            return Err(failure.error);
        }
        Ok(())
    }
}

impl SegmentSink for ReferenceSink<'_> {
    fn begin(&mut self, kind: SegmentKind, start: usize) -> ParseResult {
        self.register_call(CallbackKind::Begin)?;
        if self.active.is_some()
            || start > self.source.len()
            || !self.source.is_char_boundary(start)
        {
            return Err(ParseError::InvalidMapping);
        }
        self.active = Some(ActiveSegment {
            kind,
            start,
            decoded: String::new(),
            pieces: Vec::new(),
        });
        Ok(())
    }

    fn borrowed(&mut self, source: Range<usize>) -> ParseResult {
        self.register_call(CallbackKind::Borrowed)?;
        let Some(slice) = self.source.get(source.clone()) else {
            return Err(ParseError::InvalidMapping);
        };
        let Some(active) = self.active.as_mut() else {
            return Err(ParseError::InvalidMapping);
        };
        active.decoded.push_str(slice);
        active.pieces.push(RecordedPiece::Borrowed(source));
        Ok(())
    }

    fn decoded(&mut self, scalar: char, source: Range<usize>) -> ParseResult {
        self.register_call(CallbackKind::Decoded)?;
        if source.start >= source.end || self.source.get(source.clone()).is_none() {
            return Err(ParseError::InvalidMapping);
        }
        let Some(active) = self.active.as_mut() else {
            return Err(ParseError::InvalidMapping);
        };
        active.decoded.push(scalar);
        active
            .pieces
            .push(RecordedPiece::Decoded { scalar, source });
        Ok(())
    }

    fn end(&mut self, end: usize) -> ParseResult {
        self.register_call(CallbackKind::End)?;
        let Some(active) = self.active.take() else {
            return Err(ParseError::InvalidMapping);
        };
        if end < active.start
            || end > self.source.len()
            || !self.source.is_char_boundary(end)
            || !pieces_partition(&active.pieces, active.start, end)
        {
            return Err(ParseError::InvalidMapping);
        }
        let pieces = canonicalize_pieces(active.pieces);
        self.segments.push(RecordedSegment {
            kind: active.kind,
            start: active.start,
            end,
            decoded: active.decoded,
            pieces,
        });
        self.end_calls.push(self.callbacks);
        Ok(())
    }
}

fn pieces_partition(pieces: &[RecordedPiece], start: usize, end: usize) -> bool {
    let mut cursor = start;
    for piece in pieces {
        let source = piece.source_range();
        if source.start != cursor || source.end < source.start || source.end > end {
            return false;
        }
        cursor = source.end;
    }
    cursor == end
}

fn canonicalize_pieces(pieces: Vec<RecordedPiece>) -> Vec<RecordedPiece> {
    let mut canonical = Vec::with_capacity(pieces.len());
    for piece in pieces {
        match piece {
            RecordedPiece::Borrowed(source) if source.start == source.end => {}
            RecordedPiece::Borrowed(source) => {
                if let Some(RecordedPiece::Borrowed(previous)) = canonical.last_mut()
                    && previous.end == source.start
                {
                    previous.end = source.end;
                } else {
                    canonical.push(RecordedPiece::Borrowed(source));
                }
            }
            other => canonical.push(other),
        }
    }
    canonical
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_contiguous_borrowed_runs_and_preserves_decoded_mappings() -> ParseResult {
        let source = "ab\"ef";
        let mut sink = ReferenceSink::new(source);
        sink.begin(SegmentKind::CsvCell, 0)?;
        sink.borrowed(0..1)?;
        sink.borrowed(1..2)?;
        sink.decoded('"', 2..3)?;
        sink.borrowed(3..5)?;
        sink.end(5)?;

        let expected = RecordedSegment {
            kind: SegmentKind::CsvCell,
            start: 0,
            end: 5,
            decoded: "ab\"ef".to_owned(),
            pieces: vec![
                RecordedPiece::Borrowed(0..2),
                RecordedPiece::Decoded {
                    scalar: '"',
                    source: 2..3,
                },
                RecordedPiece::Borrowed(3..5),
            ],
        };
        assert_eq!(sink.committed(), &[expected]);
        assert_eq!(
            sink.events(),
            &[
                CallbackKind::Begin,
                CallbackKind::Borrowed,
                CallbackKind::Borrowed,
                CallbackKind::Decoded,
                CallbackKind::Borrowed,
                CallbackKind::End,
            ]
        );
        assert!(!sink.called_after_failure());
        Ok(())
    }

    #[test]
    fn rejects_non_partitioning_mappings_and_tracks_injected_failures() -> ParseResult {
        let source = "abcdef";
        let mut gap_sink = ReferenceSink::new(source);
        gap_sink.begin(SegmentKind::CsvCell, 0)?;
        gap_sink.borrowed(0..2)?;
        gap_sink.borrowed(3..4)?;
        assert_eq!(gap_sink.end(4), Err(ParseError::InvalidMapping));
        assert!(gap_sink.committed().is_empty());

        let mut failing_sink = ReferenceSink::with_failure(
            source,
            FailureInjection {
                at_call: 2,
                error: ParseError::ConsumerStopped,
            },
        );
        assert_eq!(failing_sink.begin(SegmentKind::CsvCell, 0), Ok(()));
        assert_eq!(
            failing_sink.borrowed(0..1),
            Err(ParseError::ConsumerStopped)
        );
        assert_eq!(failing_sink.end(1), Err(ParseError::ConsumerStopped));
        assert!(failing_sink.called_after_failure());
        assert!(failing_sink.committed().is_empty());
        Ok(())
    }
}
