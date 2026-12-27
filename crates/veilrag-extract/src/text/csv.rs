//! Bounded CSV cell scanner for T08 structured extraction.
//!
//! Cells are streamed to a [`SegmentSink`](super::SegmentSink) using source
//! ranges into the original UTF-8 input. Quoted syntax, delimiters and record
//! terminators are excluded from the mapped cell content; doubled quotes map
//! one decoded quote to the two original quote bytes. Outside quoted fields a
//! carriage return is valid only as the first half of CRLF: a bare CR is a
//! syntax error, while a truncated input cut just after CR waits for its LF.

use super::{
    CsvTerminator, InputEnd, LimitKind, ParseError, ParseLimits, ParseResult, SegmentKind,
    SegmentSink, StructureEvent,
};

/// Scans a CSV document and emits each cell as a `CsvCell` segment.
pub(crate) fn parse<S: SegmentSink + ?Sized>(
    source: &str,
    input_end: InputEnd,
    limits: ParseLimits,
    sink: &mut S,
) -> ParseResult {
    let mut parser = CsvParser {
        input_end,
        limits,
        sink,
        segments: 0,
    };
    parser.parse_document(source.as_bytes())
}

struct CsvParser<'a, S: SegmentSink + ?Sized> {
    input_end: InputEnd,
    limits: ParseLimits,
    sink: &'a mut S,
    segments: usize,
}

enum CellOutcome {
    Next { pos: usize, at_record_start: bool },
    Finished,
}

impl<S: SegmentSink + ?Sized> CsvParser<'_, S> {
    fn parse_document(&mut self, bytes: &[u8]) -> ParseResult {
        let len = bytes.len();
        let has_bom = bytes.starts_with(&[0xEF, 0xBB, 0xBF]);
        self.sink.structure(StructureEvent::Bom(has_bom))?;
        let mut pos = if has_bom { 3 } else { 0 };
        let mut at_record_start = true;

        loop {
            if pos >= len {
                if at_record_start {
                    return self.end_of_input();
                }
                return match self.input_end {
                    InputEnd::Truncated => Err(ParseError::Limit(LimitKind::FileBytes)),
                    InputEnd::Eof => {
                        self.begin_segment(SegmentKind::CsvCell, pos)?;
                        self.sink.structure(StructureEvent::CsvCell {
                            quoted: false,
                            terminator: CsvTerminator::Eof,
                        })?;
                        self.sink.end(pos)
                    }
                };
            }

            let outcome = if bytes[pos] == b'"' {
                self.parse_quoted_cell(bytes, pos)?
            } else {
                self.parse_unquoted_cell(bytes, pos)?
            };
            match outcome {
                CellOutcome::Next {
                    pos: next,
                    at_record_start: next_record_start,
                } => {
                    pos = next;
                    at_record_start = next_record_start;
                }
                CellOutcome::Finished => return Ok(()),
            }
        }
    }

    fn parse_quoted_cell(
        &mut self,
        bytes: &[u8],
        quote_pos: usize,
    ) -> Result<CellOutcome, ParseError> {
        let len = bytes.len();
        let content_start = quote_pos + 1;
        self.begin_segment(SegmentKind::CsvCell, content_start)?;

        let mut i = content_start;
        let mut run_start = i;
        let mut decoded = 0usize;
        let mut checkpoints = 0usize;

        loop {
            if i >= len {
                return match self.input_end {
                    InputEnd::Truncated => Err(ParseError::Limit(LimitKind::FileBytes)),
                    InputEnd::Eof => Err(ParseError::Syntax),
                };
            }

            let byte = bytes[i];
            if byte != b'"' {
                self.add_decoded(&mut decoded, 1)?;
                i += 1;
                continue;
            }

            if i + 1 < len && bytes[i + 1] == b'"' {
                self.reserve_checkpoint(&mut checkpoints)?;
                self.add_decoded(&mut decoded, 1)?;
                if run_start < i {
                    self.sink.borrowed(run_start..i)?;
                }
                self.sink.decoded('"', i..i + 2)?;
                i += 2;
                run_start = i;
                continue;
            }

            if i + 1 >= len && self.input_end == InputEnd::Truncated {
                return Err(ParseError::Limit(LimitKind::FileBytes));
            }

            let cell_end = i;
            let after_quote = i + 1;
            if after_quote >= len {
                if run_start < cell_end {
                    self.sink.borrowed(run_start..cell_end)?;
                }
                self.sink.structure(StructureEvent::CsvCell {
                    quoted: true,
                    terminator: CsvTerminator::Eof,
                })?;
                self.sink.end(cell_end)?;
                return Ok(CellOutcome::Finished);
            }

            let next = bytes[after_quote];
            let (next_pos, next_record_start, terminator) = match next {
                b',' => (after_quote + 1, false, CsvTerminator::Comma),
                b'\n' => (after_quote + 1, true, CsvTerminator::Lf),
                b'\r' => (
                    self.crlf_tail(bytes, after_quote)?,
                    true,
                    CsvTerminator::CrLf,
                ),
                _ => return Err(ParseError::Syntax),
            };

            if run_start < cell_end {
                self.sink.borrowed(run_start..cell_end)?;
            }
            self.sink.structure(StructureEvent::CsvCell {
                quoted: true,
                terminator,
            })?;
            self.sink.end(cell_end)?;
            return Ok(CellOutcome::Next {
                pos: next_pos,
                at_record_start: next_record_start,
            });
        }
    }

    fn parse_unquoted_cell(
        &mut self,
        bytes: &[u8],
        start: usize,
    ) -> Result<CellOutcome, ParseError> {
        let len = bytes.len();
        self.begin_segment(SegmentKind::CsvCell, start)?;
        let mut i = start;
        let mut decoded = 0usize;

        loop {
            if i >= len {
                return match self.input_end {
                    InputEnd::Truncated => Err(ParseError::Limit(LimitKind::FileBytes)),
                    InputEnd::Eof => {
                        if start < i {
                            self.sink.borrowed(start..i)?;
                        }
                        self.sink.structure(StructureEvent::CsvCell {
                            quoted: false,
                            terminator: CsvTerminator::Eof,
                        })?;
                        self.sink.end(i)?;
                        Ok(CellOutcome::Finished)
                    }
                };
            }

            match bytes[i] {
                b',' => {
                    if start < i {
                        self.sink.borrowed(start..i)?;
                    }
                    self.sink.structure(StructureEvent::CsvCell {
                        quoted: false,
                        terminator: CsvTerminator::Comma,
                    })?;
                    self.sink.end(i)?;
                    return Ok(CellOutcome::Next {
                        pos: i + 1,
                        at_record_start: false,
                    });
                }
                b'\n' => {
                    if start < i {
                        self.sink.borrowed(start..i)?;
                    }
                    self.sink.structure(StructureEvent::CsvCell {
                        quoted: false,
                        terminator: CsvTerminator::Lf,
                    })?;
                    self.sink.end(i)?;
                    return Ok(CellOutcome::Next {
                        pos: i + 1,
                        at_record_start: true,
                    });
                }
                b'\r' => {
                    // Validate the CR tail before committing any provisional
                    // field or charging the decoded budget for it.
                    let next = self.crlf_tail(bytes, i)?;
                    if start < i {
                        self.sink.borrowed(start..i)?;
                    }
                    self.sink.structure(StructureEvent::CsvCell {
                        quoted: false,
                        terminator: CsvTerminator::CrLf,
                    })?;
                    self.sink.end(i)?;
                    return Ok(CellOutcome::Next {
                        pos: next,
                        at_record_start: true,
                    });
                }
                b'"' => return Err(ParseError::Syntax),
                _ => {
                    self.add_decoded(&mut decoded, 1)?;
                    i += 1;
                }
            }
        }
    }

    /// Resolves a CR outside a quoted field. Only CRLF is a valid record
    /// terminator; a bare CR is malformed, while a CR at a truncated endpoint
    /// cannot yet be classified and is reported as a byte limit.
    fn crlf_tail(&self, bytes: &[u8], cr: usize) -> Result<usize, ParseError> {
        match bytes.get(cr + 1) {
            Some(b'\n') => Ok(cr + 2),
            Some(_) => Err(ParseError::Syntax),
            None if self.input_end == InputEnd::Truncated => {
                Err(ParseError::Limit(LimitKind::FileBytes))
            }
            None => Err(ParseError::Syntax),
        }
    }

    fn end_of_input(&self) -> ParseResult {
        match self.input_end {
            InputEnd::Eof => Ok(()),
            InputEnd::Truncated => Err(ParseError::Limit(LimitKind::FileBytes)),
        }
    }

    fn begin_segment(&mut self, kind: SegmentKind, start: usize) -> ParseResult {
        if self.segments >= self.limits.max_segments {
            return Err(ParseError::Limit(LimitKind::Segments));
        }
        self.sink.begin(kind, start)?;
        self.segments = self.segments.saturating_add(1);
        Ok(())
    }

    fn add_decoded(&self, decoded: &mut usize, bytes: usize) -> ParseResult {
        let next = decoded.saturating_add(bytes);
        if next > self.limits.max_decoded_bytes {
            return Err(ParseError::Limit(LimitKind::DecodedBytes));
        }
        *decoded = next;
        Ok(())
    }

    fn reserve_checkpoint(&self, checkpoints: &mut usize) -> ParseResult {
        let next = checkpoints.saturating_add(1);
        if next > self.limits.max_checkpoints {
            return Err(ParseError::Limit(LimitKind::Checkpoints));
        }
        if next.saturating_mul(32) > self.limits.max_metadata_bytes {
            return Err(ParseError::Limit(LimitKind::MetadataBytes));
        }
        *checkpoints = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: ParseLimits = ParseLimits {
        max_json_depth: 128,
        max_segments: 100_000,
        max_checkpoints: 65_536,
        max_decoded_bytes: 10 * 1024 * 1024,
        max_metadata_bytes: 4 * 1024 * 1024,
    };

    #[derive(Debug, PartialEq, Eq)]
    struct Piece {
        decoded: Option<char>,
        start: usize,
        end: usize,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Segment {
        kind: SegmentKind,
        start: usize,
        end: usize,
        text: String,
        pieces: Vec<Piece>,
    }

    struct RecordingSink<'a> {
        source: &'a str,
        segments: Vec<Segment>,
        active: Option<Segment>,
        fail_at: Option<usize>,
        calls: usize,
    }

    impl<'a> RecordingSink<'a> {
        fn new(source: &'a str) -> Self {
            Self {
                source,
                segments: Vec::new(),
                active: None,
                fail_at: None,
                calls: 0,
            }
        }

        fn call(&mut self) -> ParseResult {
            self.calls += 1;
            if self.fail_at == Some(self.calls) {
                return Err(ParseError::ConsumerStopped);
            }
            Ok(())
        }
    }

    impl SegmentSink for RecordingSink<'_> {
        fn begin(&mut self, kind: SegmentKind, start: usize) -> ParseResult {
            self.call()?;
            if self.active.is_some() {
                return Err(ParseError::InvalidMapping);
            }
            self.active = Some(Segment {
                kind,
                start,
                end: start,
                text: String::new(),
                pieces: Vec::new(),
            });
            Ok(())
        }

        fn borrowed(&mut self, source: core::ops::Range<usize>) -> ParseResult {
            self.call()?;
            let Some(text) = self.source.get(source.clone()) else {
                return Err(ParseError::InvalidMapping);
            };
            let Some(active) = self.active.as_mut() else {
                return Err(ParseError::InvalidMapping);
            };
            if active.pieces.last().map_or(active.start, |piece| piece.end) != source.start {
                return Err(ParseError::InvalidMapping);
            }
            active.text.push_str(text);
            active.pieces.push(Piece {
                decoded: None,
                start: source.start,
                end: source.end,
            });
            Ok(())
        }

        fn decoded(&mut self, scalar: char, source: core::ops::Range<usize>) -> ParseResult {
            self.call()?;
            if self.source.get(source.clone()).is_none() {
                return Err(ParseError::InvalidMapping);
            }
            let Some(active) = self.active.as_mut() else {
                return Err(ParseError::InvalidMapping);
            };
            if active.pieces.last().map_or(active.start, |piece| piece.end) != source.start {
                return Err(ParseError::InvalidMapping);
            }
            active.text.push(scalar);
            active.pieces.push(Piece {
                decoded: Some(scalar),
                start: source.start,
                end: source.end,
            });
            Ok(())
        }

        fn end(&mut self, end: usize) -> ParseResult {
            self.call()?;
            let Some(mut active) = self.active.take() else {
                return Err(ParseError::InvalidMapping);
            };
            if active.pieces.last().map_or(active.start, |piece| piece.end) != end
                || end > self.source.len()
                || !self.source.is_char_boundary(end)
            {
                return Err(ParseError::InvalidMapping);
            }
            active.end = end;
            self.segments.push(active);
            Ok(())
        }
    }

    fn cell(start: usize, end: usize, text: &str, pieces: &[(usize, usize)]) -> Segment {
        Segment {
            kind: SegmentKind::CsvCell,
            start,
            end,
            text: text.to_owned(),
            pieces: pieces
                .iter()
                .map(|&(start, end)| Piece {
                    decoded: None,
                    start,
                    end,
                })
                .collect(),
        }
    }

    #[test]
    fn csv_parses_quoted_delimiters_multiline_and_bom_offsets() -> ParseResult {
        let source = "\u{FEFF}id,\"quoted, value\",tail\r\n\"line1\nline2\",,\"a\"\"b\"\n";
        let mut sink = RecordingSink::new(source);
        parse(source, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(
            sink.segments,
            vec![
                cell(3, 5, "id", &[(3, 5)]),
                cell(7, 20, "quoted, value", &[(7, 20)]),
                cell(22, 26, "tail", &[(22, 26)]),
                cell(29, 40, "line1\nline2", &[(29, 40)]),
                cell(42, 42, "", &[]),
                Segment {
                    kind: SegmentKind::CsvCell,
                    start: 44,
                    end: 48,
                    text: "a\"b".to_owned(),
                    pieces: vec![
                        Piece {
                            decoded: None,
                            start: 44,
                            end: 45,
                        },
                        Piece {
                            decoded: Some('"'),
                            start: 45,
                            end: 47,
                        },
                        Piece {
                            decoded: None,
                            start: 47,
                            end: 48,
                        },
                    ],
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn csv_keeps_ragged_empty_and_crlf_boundaries() -> ParseResult {
        let source = "a,,b,\r\nc,d\r\n";
        let mut sink = RecordingSink::new(source);
        parse(source, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(
            sink.segments,
            vec![
                cell(0, 1, "a", &[(0, 1)]),
                cell(2, 2, "", &[]),
                cell(3, 4, "b", &[(3, 4)]),
                cell(5, 5, "", &[]),
                cell(7, 8, "c", &[(7, 8)]),
                cell(9, 10, "d", &[(9, 10)]),
            ]
        );
        Ok(())
    }

    #[test]
    fn csv_commits_valid_prefix_discards_provisional_and_distinguishes_truncation() -> ParseResult {
        let source = "ok,\"bad\"x,tail";
        let mut sink = RecordingSink::new(source);
        assert_eq!(
            parse(source, InputEnd::Eof, LIMITS, &mut sink),
            Err(ParseError::Syntax)
        );
        assert_eq!(sink.segments, vec![cell(0, 2, "ok", &[(0, 2)])]);

        let truncated = "ok,\"tail";
        let mut sink = RecordingSink::new(truncated);
        assert_eq!(
            parse(truncated, InputEnd::Truncated, LIMITS, &mut sink),
            Err(ParseError::Limit(LimitKind::FileBytes))
        );
        assert_eq!(sink.segments, vec![cell(0, 2, "ok", &[(0, 2)])]);

        let established = "ok,\"tail\"junk";
        let mut sink = RecordingSink::new(established);
        assert_eq!(
            parse(established, InputEnd::Truncated, LIMITS, &mut sink),
            Err(ParseError::Syntax)
        );
        assert_eq!(sink.segments, vec![cell(0, 2, "ok", &[(0, 2)])]);
        Ok(())
    }

    #[test]
    fn csv_quoted_cell_requires_complete_crlf() {
        let source = "ok,\"tail\"\r";
        for (end, error) in [
            (InputEnd::Eof, ParseError::Syntax),
            (InputEnd::Truncated, ParseError::Limit(LimitKind::FileBytes)),
        ] {
            let mut sink = RecordingSink::new(source);
            assert_eq!(parse(source, end, LIMITS, &mut sink), Err(error));
            assert_eq!(sink.segments, vec![cell(0, 2, "ok", &[(0, 2)])]);
        }
    }

    #[test]
    fn csv_enforces_limits_and_stops_on_consumer_error() -> ParseResult {
        let source = "\"a\"\"b\"";
        let mut exact = RecordingSink::new(source);
        let limits = ParseLimits {
            max_decoded_bytes: 3,
            max_checkpoints: 1,
            max_metadata_bytes: 32,
            ..LIMITS
        };
        parse(source, InputEnd::Eof, limits, &mut exact)?;
        assert_eq!(exact.segments.len(), 1);

        let mut metadata = RecordingSink::new(source);
        assert_eq!(
            parse(
                source,
                InputEnd::Eof,
                ParseLimits {
                    max_metadata_bytes: 31,
                    ..LIMITS
                },
                &mut metadata
            ),
            Err(ParseError::Limit(LimitKind::MetadataBytes))
        );
        assert!(metadata.segments.is_empty());

        for fail_at in 1..=5 {
            let mut sink = RecordingSink::new(source);
            sink.fail_at = Some(fail_at);
            assert_eq!(
                parse(source, InputEnd::Eof, LIMITS, &mut sink),
                Err(ParseError::ConsumerStopped)
            );
            assert_eq!(sink.calls, fail_at);
            assert!(sink.active.is_none() || sink.segments.is_empty());
        }
        Ok(())
    }

    #[test]
    fn csv_valid_lf_crlf_and_ordinary_eof_keep_offsets_and_maps() -> ParseResult {
        let source = "a,b\r\nc,d\nlast";
        let mut sink = RecordingSink::new(source);
        parse(source, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(
            sink.segments,
            vec![
                cell(0, 1, "a", &[(0, 1)]),
                cell(2, 3, "b", &[(2, 3)]),
                cell(5, 6, "c", &[(5, 6)]),
                cell(7, 8, "d", &[(7, 8)]),
                cell(9, 13, "last", &[(9, 13)]),
            ]
        );

        let short = "a,b\r\nc,d";
        let mut sink = RecordingSink::new(short);
        assert_eq!(
            parse(short, InputEnd::Truncated, LIMITS, &mut sink),
            Err(ParseError::Limit(LimitKind::FileBytes))
        );
        assert_eq!(
            sink.segments,
            vec![
                cell(0, 1, "a", &[(0, 1)]),
                cell(2, 3, "b", &[(2, 3)]),
                cell(5, 6, "c", &[(5, 6)]),
            ]
        );

        let mut sink = RecordingSink::new("");
        parse("", InputEnd::Eof, LIMITS, &mut sink)?;
        assert!(sink.segments.is_empty());
        Ok(())
    }

    #[test]
    fn csv_preserves_cr_and_lf_inside_quoted_fields() -> ParseResult {
        let source = "\"a\rb\",c\r\n\"d\ne\"";
        let mut sink = RecordingSink::new(source);
        parse(source, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(
            sink.segments,
            vec![
                cell(1, 4, "a\rb", &[(1, 4)]),
                cell(6, 7, "c", &[(6, 7)]),
                cell(10, 13, "d\ne", &[(10, 13)]),
            ]
        );

        let mapped = "\"a\r\nb\"\"c\",d";
        let mut sink = RecordingSink::new(mapped);
        parse(mapped, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(
            sink.segments,
            vec![
                Segment {
                    kind: SegmentKind::CsvCell,
                    start: 1,
                    end: 8,
                    text: "a\r\nb\"c".to_owned(),
                    pieces: vec![
                        Piece {
                            decoded: None,
                            start: 1,
                            end: 5,
                        },
                        Piece {
                            decoded: Some('"'),
                            start: 5,
                            end: 7,
                        },
                        Piece {
                            decoded: None,
                            start: 7,
                            end: 8,
                        },
                    ],
                },
                cell(10, 11, "d", &[(10, 11)]),
            ]
        );
        Ok(())
    }

    #[test]
    fn csv_rejects_bare_cr_before_non_lf_or_at_true_eof() {
        let ok = || vec![cell(0, 2, "ok", &[(0, 2)])];
        let a = || vec![cell(0, 1, "a", &[(0, 1)])];
        let a_b = || vec![cell(0, 1, "a", &[(0, 1)]), cell(2, 3, "b", &[(2, 3)])];
        for (source, committed) in [
            ("\r", vec![]),
            ("a\r", vec![]),
            ("a\rb", vec![]),
            ("a\r,", vec![]),
            ("a\rc,d", vec![]),
            ("a,b\rc", a()),
            ("a,b\n\rc", a_b()),
            ("a\r\n\r", a()),
            ("a\r\n\rb", a()),
            ("ok,\"tail\"\rX", ok()),
            ("ok,\"tail\"\r", ok()),
        ] {
            let mut sink = RecordingSink::new(source);
            assert_eq!(
                parse(source, InputEnd::Eof, LIMITS, &mut sink),
                Err(ParseError::Syntax)
            );
            assert_eq!(sink.segments, committed);
            assert!(
                sink.active
                    .as_ref()
                    .is_none_or(|segment| segment.text.is_empty())
            );
        }
    }

    #[test]
    fn csv_rejects_bare_cr_before_non_lf_when_truncated() {
        let ok = || vec![cell(0, 2, "ok", &[(0, 2)])];
        let a_b = || vec![cell(0, 1, "a", &[(0, 1)]), cell(2, 3, "b", &[(2, 3)])];
        for (source, committed) in [
            ("\rX", vec![]),
            ("a\rb", vec![]),
            ("a\r,", vec![]),
            ("ok,bad\rx", ok()),
            ("a,b\r\nc\rd", a_b()),
            ("ok,\"tail\"\rX", ok()),
        ] {
            let mut sink = RecordingSink::new(source);
            assert_eq!(
                parse(source, InputEnd::Truncated, LIMITS, &mut sink),
                Err(ParseError::Syntax)
            );
            assert_eq!(sink.segments, committed);
            assert!(
                sink.active
                    .as_ref()
                    .is_none_or(|segment| segment.text.is_empty())
            );
        }
    }

    #[test]
    fn csv_truncated_just_after_cr_waits_for_lf() -> ParseResult {
        let ok = || vec![cell(0, 2, "ok", &[(0, 2)])];
        let a_b = || vec![cell(0, 1, "a", &[(0, 1)]), cell(2, 3, "b", &[(2, 3)])];
        for (source, committed) in [
            ("\r", vec![]),
            ("a\r", vec![]),
            ("a,b\r\nc\r", a_b()),
            ("ok,\"tail\"\r", ok()),
        ] {
            let mut sink = RecordingSink::new(source);
            assert_eq!(
                parse(source, InputEnd::Truncated, LIMITS, &mut sink),
                Err(ParseError::Limit(LimitKind::FileBytes))
            );
            assert_eq!(sink.segments, committed);
            assert!(
                sink.active
                    .as_ref()
                    .is_none_or(|segment| segment.text.is_empty())
            );
        }

        let completed = "\r\n";
        let mut sink = RecordingSink::new(completed);
        parse(completed, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(sink.segments, vec![cell(0, 0, "", &[])]);

        let completed = "a,b\r\nc\r\n";
        let mut sink = RecordingSink::new(completed);
        parse(completed, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(
            sink.segments,
            vec![
                cell(0, 1, "a", &[(0, 1)]),
                cell(2, 3, "b", &[(2, 3)]),
                cell(5, 6, "c", &[(5, 6)]),
            ]
        );

        let completed = "ok,\"tail\"\r\n";
        let mut sink = RecordingSink::new(completed);
        parse(completed, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(
            sink.segments,
            vec![cell(0, 2, "ok", &[(0, 2)]), cell(4, 8, "tail", &[(4, 8)])]
        );
        Ok(())
    }

    #[test]
    fn csv_invalid_cr_does_not_charge_decoded_budget() -> ParseResult {
        let one_byte = ParseLimits {
            max_decoded_bytes: 1,
            ..LIMITS
        };
        for (source, committed) in [
            ("a\rX", vec![]),
            ("a\r", vec![]),
            ("a\r,", vec![]),
            ("a,b\rc", vec![cell(0, 1, "a", &[(0, 1)])]),
        ] {
            let mut sink = RecordingSink::new(source);
            assert_eq!(
                parse(source, InputEnd::Eof, one_byte, &mut sink),
                Err(ParseError::Syntax)
            );
            assert_eq!(sink.segments, committed);
        }

        let mut sink = RecordingSink::new("a\r");
        assert_eq!(
            parse("a\r", InputEnd::Truncated, one_byte, &mut sink),
            Err(ParseError::Limit(LimitKind::FileBytes))
        );
        assert!(sink.segments.is_empty());

        let mut sink = RecordingSink::new("a\r\n");
        parse("a\r\n", InputEnd::Eof, one_byte, &mut sink)?;
        assert_eq!(sink.segments, vec![cell(0, 1, "a", &[(0, 1)])]);

        let mut sink = RecordingSink::new("ab\rX");
        assert_eq!(
            parse("ab\rX", InputEnd::Eof, one_byte, &mut sink),
            Err(ParseError::Limit(LimitKind::DecodedBytes))
        );
        assert!(sink.segments.is_empty());
        Ok(())
    }

    #[test]
    fn csv_crlf_paths_preserve_limits_and_consumer_errors() {
        for fail_at in 1..=3 {
            let source = "a\r\n";
            let mut sink = RecordingSink::new(source);
            sink.fail_at = Some(fail_at);
            assert_eq!(
                parse(source, InputEnd::Eof, LIMITS, &mut sink),
                Err(ParseError::ConsumerStopped)
            );
            assert_eq!(sink.calls, fail_at);
            assert!(sink.segments.is_empty());
        }

        let source = "a,b\r\n";
        let mut sink = RecordingSink::new(source);
        assert_eq!(
            parse(
                source,
                InputEnd::Eof,
                ParseLimits {
                    max_segments: 1,
                    ..LIMITS
                },
                &mut sink
            ),
            Err(ParseError::Limit(LimitKind::Segments))
        );
        assert_eq!(sink.segments, vec![cell(0, 1, "a", &[(0, 1)])]);

        let source = "ab\r\n";
        let mut sink = RecordingSink::new(source);
        assert_eq!(
            parse(
                source,
                InputEnd::Eof,
                ParseLimits {
                    max_decoded_bytes: 1,
                    ..LIMITS
                },
                &mut sink
            ),
            Err(ParseError::Limit(LimitKind::DecodedBytes))
        );
        assert!(sink.segments.is_empty());
    }
}
