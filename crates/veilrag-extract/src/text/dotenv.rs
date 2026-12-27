//! Bounded dotenv value scanner for T08 structured extraction.
//!
//! Values are streamed to a [`SegmentSink`](super::SegmentSink) using original
//! source offsets. Keys, comments, optional `export`, quotes and horizontal
//! whitespace around `=` are syntax and are excluded from mapped value content.
//! Expansion and command execution are intentionally not implemented.

use super::{
    DotenvQuoting, InputEnd, LimitKind, LineEnding, ParseError, ParseLimits, ParseResult,
    SegmentKind, SegmentSink, StructureEvent,
};

#[derive(Clone, Copy, Eq, PartialEq)]
enum DotenvMode {
    ValuesOnly,
    AllFields,
}

/// Scans a dotenv document and emits each assignment value as `DotenvValue`.
pub(crate) fn parse<S: SegmentSink + ?Sized>(
    source: &str,
    input_end: InputEnd,
    limits: ParseLimits,
    sink: &mut S,
) -> ParseResult {
    parse_with_mode(source, input_end, limits, DotenvMode::ValuesOnly, sink)
}

/// Scans a dotenv document and emits keys, values and comments in source order.
pub(crate) fn parse_all_fields<S: SegmentSink + ?Sized>(
    source: &str,
    input_end: InputEnd,
    limits: ParseLimits,
    sink: &mut S,
) -> ParseResult {
    parse_with_mode(source, input_end, limits, DotenvMode::AllFields, sink)
}

fn parse_with_mode<S: SegmentSink + ?Sized>(
    source: &str,
    input_end: InputEnd,
    limits: ParseLimits,
    mode: DotenvMode,
    sink: &mut S,
) -> ParseResult {
    let mut parser = DotenvParser {
        input_end,
        limits,
        mode,
        sink,
        segments: 0,
    };
    parser.parse_document(source.as_bytes())
}

struct DotenvParser<'a, S: SegmentSink + ?Sized> {
    input_end: InputEnd,
    limits: ParseLimits,
    mode: DotenvMode,
    sink: &'a mut S,
    segments: usize,
}

enum LineOutcome {
    NextLine(usize),
    Finished,
}

fn is_horizontal_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

fn is_ident_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

fn is_ident_continue(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

impl<S: SegmentSink + ?Sized> DotenvParser<'_, S> {
    fn parse_document(&mut self, bytes: &[u8]) -> ParseResult {
        let len = bytes.len();
        let has_bom = bytes.starts_with(&[0xEF, 0xBB, 0xBF]);
        self.sink.structure(StructureEvent::Bom(has_bom))?;
        let mut pos = if has_bom { 3 } else { 0 };

        'lines: loop {
            if pos >= len {
                return self.end_of_input();
            }

            let line_start = pos;
            while pos < len && is_horizontal_whitespace(bytes[pos]) {
                pos += 1;
            }
            if pos >= len {
                self.end_of_input()?;
                if pos > line_start {
                    self.sink
                        .structure(StructureEvent::DotenvBlankLine(LineEnding::Eof))?;
                }
                return Ok(());
            }

            if bytes[pos] == b'\n' {
                self.sink
                    .structure(StructureEvent::DotenvBlankLine(LineEnding::Lf))?;
                pos += 1;
                continue 'lines;
            }
            if bytes[pos] == b'\r' {
                pos = self.crlf_end(bytes, pos)?;
                self.sink
                    .structure(StructureEvent::DotenvBlankLine(LineEnding::CrLf))?;
                continue 'lines;
            }

            if bytes[pos] == b'#' {
                let comment_start = pos + 1;
                let mut i = comment_start;
                loop {
                    if i >= len {
                        self.end_of_input()?;
                        if self.mode == DotenvMode::AllFields {
                            self.emit_simple_segment(
                                SegmentKind::DotenvComment,
                                comment_start,
                                len,
                            )?;
                        }
                        self.sink
                            .structure(StructureEvent::DotenvCommentLine(LineEnding::Eof))?;
                        return Ok(());
                    }
                    if bytes[i] == b'\n' {
                        if self.mode == DotenvMode::AllFields {
                            self.emit_simple_segment(SegmentKind::DotenvComment, comment_start, i)?;
                        }
                        self.sink
                            .structure(StructureEvent::DotenvCommentLine(LineEnding::Lf))?;
                        pos = i + 1;
                        continue 'lines;
                    }
                    if bytes[i] == b'\r' {
                        let next = self.crlf_end(bytes, i)?;
                        if self.mode == DotenvMode::AllFields {
                            self.emit_simple_segment(SegmentKind::DotenvComment, comment_start, i)?;
                        }
                        self.sink
                            .structure(StructureEvent::DotenvCommentLine(LineEnding::CrLf))?;
                        pos = next;
                        continue 'lines;
                    }
                    i += 1;
                }
            }

            let mut exported = false;
            if bytes[pos..].starts_with(b"export")
                && pos + 6 < len
                && is_horizontal_whitespace(bytes[pos + 6])
            {
                let mut next = pos + 6;
                while next < len && is_horizontal_whitespace(bytes[next]) {
                    next += 1;
                }
                if next >= len {
                    return self.incomplete_line();
                }
                // `export` is also a valid key; only treat it as a prefix
                // when the next non-whitespace byte is not `=`.
                if bytes[next] != b'=' {
                    pos = next;
                    exported = true;
                }
            }

            if !is_ident_start(bytes[pos]) {
                return Err(ParseError::Syntax);
            }
            let key_start = pos;
            pos += 1;
            while pos < len && is_ident_continue(bytes[pos]) {
                pos += 1;
            }
            let key_end = pos;
            while pos < len && is_horizontal_whitespace(bytes[pos]) {
                pos += 1;
            }
            if pos >= len {
                return self.incomplete_line();
            }
            if bytes[pos] != b'=' {
                return Err(ParseError::Syntax);
            }
            pos += 1;
            while pos < len && is_horizontal_whitespace(bytes[pos]) {
                pos += 1;
            }

            if self.mode == DotenvMode::AllFields {
                self.emit_simple_segment(SegmentKind::DotenvKey, key_start, key_end)?;
            }

            if pos >= len {
                return match self.input_end {
                    InputEnd::Truncated => Err(ParseError::Limit(LimitKind::FileBytes)),
                    InputEnd::Eof => {
                        self.begin_segment(SegmentKind::DotenvValue, pos)?;
                        self.sink.end(pos)?;
                        self.sink.structure(StructureEvent::DotenvAssignment {
                            exported,
                            quoting: DotenvQuoting::Empty,
                            inline_comment: false,
                            ending: LineEnding::Eof,
                        })
                    }
                };
            }

            let first = bytes[pos];
            if first == b'\n' {
                self.begin_segment(SegmentKind::DotenvValue, pos)?;
                self.sink.end(pos)?;
                self.sink.structure(StructureEvent::DotenvAssignment {
                    exported,
                    quoting: DotenvQuoting::Empty,
                    inline_comment: false,
                    ending: LineEnding::Lf,
                })?;
                pos += 1;
                continue 'lines;
            }
            if first == b'\r' {
                let next = self.crlf_end(bytes, pos)?;
                self.begin_segment(SegmentKind::DotenvValue, pos)?;
                self.sink.end(pos)?;
                self.sink.structure(StructureEvent::DotenvAssignment {
                    exported,
                    quoting: DotenvQuoting::Empty,
                    inline_comment: false,
                    ending: LineEnding::CrLf,
                })?;
                pos = next;
                continue 'lines;
            }

            let outcome = if first == b'"' || first == b'\'' {
                self.parse_quoted_value(bytes, pos, first, exported)?
            } else {
                self.parse_unquoted_value(bytes, pos, exported)?
            };
            match outcome {
                LineOutcome::NextLine(next) => pos = next,
                LineOutcome::Finished => return Ok(()),
            }
        }
    }

    fn parse_quoted_value(
        &mut self,
        bytes: &[u8],
        quote_pos: usize,
        quote: u8,
        exported: bool,
    ) -> Result<LineOutcome, ParseError> {
        let len = bytes.len();
        let content_start = quote_pos + 1;
        let quoting = if quote == b'\'' {
            DotenvQuoting::Single
        } else {
            DotenvQuoting::Double
        };
        self.begin_segment(SegmentKind::DotenvValue, content_start)?;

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
            if quote == b'\'' {
                if byte == b'\'' {
                    let value_end = i;
                    if run_start < value_end {
                        self.sink.borrowed(run_start..value_end)?;
                    }
                    return self.finish_quoted_tail(bytes, value_end, i + 1, exported, quoting);
                }
                if byte == b'\n' {
                    return Err(ParseError::Syntax);
                }
                if byte == b'\r' {
                    self.crlf_end(bytes, i)?;
                    return Err(ParseError::Syntax);
                }
                self.add_decoded(&mut decoded, 1)?;
                i += 1;
                continue;
            }

            if byte == b'"' {
                let value_end = i;
                if run_start < value_end {
                    self.sink.borrowed(run_start..value_end)?;
                }
                return self.finish_quoted_tail(bytes, value_end, i + 1, exported, quoting);
            }
            if byte == b'\\' {
                if i + 1 >= len {
                    return match self.input_end {
                        InputEnd::Truncated => Err(ParseError::Limit(LimitKind::FileBytes)),
                        InputEnd::Eof => Err(ParseError::Syntax),
                    };
                }
                let scalar = match bytes[i + 1] {
                    b'\\' => '\\',
                    b'"' => '"',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    _ => return Err(ParseError::Syntax),
                };
                self.reserve_checkpoint(&mut checkpoints)?;
                self.add_decoded(&mut decoded, scalar.len_utf8())?;
                if run_start < i {
                    self.sink.borrowed(run_start..i)?;
                }
                self.sink.decoded(scalar, i..i + 2)?;
                i += 2;
                run_start = i;
                continue;
            }
            if byte == b'\n' {
                return Err(ParseError::Syntax);
            }
            if byte == b'\r' {
                self.crlf_end(bytes, i)?;
                return Err(ParseError::Syntax);
            }
            self.add_decoded(&mut decoded, 1)?;
            i += 1;
        }
    }

    fn finish_quoted_tail(
        &mut self,
        bytes: &[u8],
        value_end: usize,
        after_quote: usize,
        exported: bool,
        quoting: DotenvQuoting,
    ) -> Result<LineOutcome, ParseError> {
        let len = bytes.len();
        let mut j = after_quote;
        while j < len && is_horizontal_whitespace(bytes[j]) {
            j += 1;
        }
        if j >= len {
            return match self.input_end {
                InputEnd::Truncated => Err(ParseError::Limit(LimitKind::FileBytes)),
                InputEnd::Eof => {
                    self.sink.end(value_end)?;
                    self.sink.structure(StructureEvent::DotenvAssignment {
                        exported,
                        quoting,
                        inline_comment: false,
                        ending: LineEnding::Eof,
                    })?;
                    Ok(LineOutcome::Finished)
                }
            };
        }

        if bytes[j] == b'#' {
            let comment_start = j + 1;
            let mut k = comment_start;
            loop {
                if k >= len {
                    return match self.input_end {
                        InputEnd::Truncated => Err(ParseError::Limit(LimitKind::FileBytes)),
                        InputEnd::Eof => {
                            self.sink.end(value_end)?;
                            if self.mode == DotenvMode::AllFields {
                                self.emit_simple_segment(
                                    SegmentKind::DotenvComment,
                                    comment_start,
                                    len,
                                )?;
                            }
                            self.sink.structure(StructureEvent::DotenvAssignment {
                                exported,
                                quoting,
                                inline_comment: true,
                                ending: LineEnding::Eof,
                            })?;
                            Ok(LineOutcome::Finished)
                        }
                    };
                }
                if bytes[k] == b'\n' {
                    self.sink.end(value_end)?;
                    if self.mode == DotenvMode::AllFields {
                        self.emit_simple_segment(SegmentKind::DotenvComment, comment_start, k)?;
                    }
                    self.sink.structure(StructureEvent::DotenvAssignment {
                        exported,
                        quoting,
                        inline_comment: true,
                        ending: LineEnding::Lf,
                    })?;
                    return Ok(LineOutcome::NextLine(k + 1));
                }
                if bytes[k] == b'\r' {
                    let next = self.crlf_end(bytes, k)?;
                    self.sink.end(value_end)?;
                    if self.mode == DotenvMode::AllFields {
                        self.emit_simple_segment(SegmentKind::DotenvComment, comment_start, k)?;
                    }
                    self.sink.structure(StructureEvent::DotenvAssignment {
                        exported,
                        quoting,
                        inline_comment: true,
                        ending: LineEnding::CrLf,
                    })?;
                    return Ok(LineOutcome::NextLine(next));
                }
                k += 1;
            }
        }

        if bytes[j] == b'\n' {
            self.sink.end(value_end)?;
            self.sink.structure(StructureEvent::DotenvAssignment {
                exported,
                quoting,
                inline_comment: false,
                ending: LineEnding::Lf,
            })?;
            return Ok(LineOutcome::NextLine(j + 1));
        }
        if bytes[j] == b'\r' {
            let next = self.crlf_end(bytes, j)?;
            self.sink.end(value_end)?;
            self.sink.structure(StructureEvent::DotenvAssignment {
                exported,
                quoting,
                inline_comment: false,
                ending: LineEnding::CrLf,
            })?;
            return Ok(LineOutcome::NextLine(next));
        }
        Err(ParseError::Syntax)
    }

    fn parse_unquoted_value(
        &mut self,
        bytes: &[u8],
        start: usize,
        exported: bool,
    ) -> Result<LineOutcome, ParseError> {
        let len = bytes.len();
        self.begin_segment(SegmentKind::DotenvValue, start)?;
        let mut value_end = start;
        let mut i = start;

        loop {
            if i >= len {
                return match self.input_end {
                    InputEnd::Truncated => Err(ParseError::Limit(LimitKind::FileBytes)),
                    InputEnd::Eof => {
                        self.commit_value(start, value_end)?;
                        self.sink.structure(StructureEvent::DotenvAssignment {
                            exported,
                            quoting: DotenvQuoting::Unquoted,
                            inline_comment: false,
                            ending: LineEnding::Eof,
                        })?;
                        Ok(LineOutcome::Finished)
                    }
                };
            }

            let byte = bytes[i];
            if byte == b'\n' {
                self.commit_value(start, value_end)?;
                self.sink.structure(StructureEvent::DotenvAssignment {
                    exported,
                    quoting: DotenvQuoting::Unquoted,
                    inline_comment: false,
                    ending: LineEnding::Lf,
                })?;
                return Ok(LineOutcome::NextLine(i + 1));
            }
            if byte == b'\r' {
                let next = self.crlf_end(bytes, i)?;
                self.commit_value(start, value_end)?;
                self.sink.structure(StructureEvent::DotenvAssignment {
                    exported,
                    quoting: DotenvQuoting::Unquoted,
                    inline_comment: false,
                    ending: LineEnding::CrLf,
                })?;
                return Ok(LineOutcome::NextLine(next));
            }

            if byte == b'#' && (i == start || is_horizontal_whitespace(bytes[i - 1])) {
                let comment_start = i + 1;
                let mut j = comment_start;
                loop {
                    if j >= len {
                        return match self.input_end {
                            InputEnd::Truncated => Err(ParseError::Limit(LimitKind::FileBytes)),
                            InputEnd::Eof => {
                                self.commit_value(start, value_end)?;
                                if self.mode == DotenvMode::AllFields {
                                    self.emit_simple_segment(
                                        SegmentKind::DotenvComment,
                                        comment_start,
                                        len,
                                    )?;
                                }
                                self.sink.structure(StructureEvent::DotenvAssignment {
                                    exported,
                                    quoting: DotenvQuoting::Unquoted,
                                    inline_comment: true,
                                    ending: LineEnding::Eof,
                                })?;
                                Ok(LineOutcome::Finished)
                            }
                        };
                    }
                    if bytes[j] == b'\n' {
                        self.commit_value(start, value_end)?;
                        if self.mode == DotenvMode::AllFields {
                            self.emit_simple_segment(SegmentKind::DotenvComment, comment_start, j)?;
                        }
                        self.sink.structure(StructureEvent::DotenvAssignment {
                            exported,
                            quoting: DotenvQuoting::Unquoted,
                            inline_comment: true,
                            ending: LineEnding::Lf,
                        })?;
                        return Ok(LineOutcome::NextLine(j + 1));
                    }
                    if bytes[j] == b'\r' {
                        let next = self.crlf_end(bytes, j)?;
                        self.commit_value(start, value_end)?;
                        if self.mode == DotenvMode::AllFields {
                            self.emit_simple_segment(SegmentKind::DotenvComment, comment_start, j)?;
                        }
                        self.sink.structure(StructureEvent::DotenvAssignment {
                            exported,
                            quoting: DotenvQuoting::Unquoted,
                            inline_comment: true,
                            ending: LineEnding::CrLf,
                        })?;
                        return Ok(LineOutcome::NextLine(next));
                    }
                    j += 1;
                }
            }

            if !is_horizontal_whitespace(byte) {
                let new_end = i + 1;
                self.check_decoded_len(new_end - start)?;
                value_end = new_end;
            }
            i += 1;
        }
    }

    fn emit_simple_segment(&mut self, kind: SegmentKind, start: usize, end: usize) -> ParseResult {
        self.begin_segment(kind, start)?;
        self.check_decoded_len(end.saturating_sub(start))?;
        if start < end {
            self.sink.borrowed(start..end)?;
        }
        self.sink.end(end)
    }

    fn commit_value(&mut self, start: usize, end: usize) -> ParseResult {
        if start < end {
            self.sink.borrowed(start..end)?;
        }
        self.sink.end(end)
    }

    fn crlf_end(&self, bytes: &[u8], cr: usize) -> Result<usize, ParseError> {
        match bytes.get(cr + 1) {
            Some(b'\n') => Ok(cr + 2),
            None if self.input_end == InputEnd::Truncated => {
                Err(ParseError::Limit(LimitKind::FileBytes))
            }
            _ => Err(ParseError::Syntax),
        }
    }

    fn end_of_input(&self) -> ParseResult {
        match self.input_end {
            InputEnd::Eof => Ok(()),
            InputEnd::Truncated => Err(ParseError::Limit(LimitKind::FileBytes)),
        }
    }

    fn incomplete_line(&self) -> ParseResult {
        match self.input_end {
            InputEnd::Eof => Err(ParseError::Syntax),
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

    fn check_decoded_len(&self, len: usize) -> ParseResult {
        if len > self.limits.max_decoded_bytes {
            return Err(ParseError::Limit(LimitKind::DecodedBytes));
        }
        Ok(())
    }

    fn reserve_checkpoint(&self, checkpoints: &mut usize) -> ParseResult {
        let next = checkpoints
            .checked_add(1)
            .ok_or(ParseError::Limit(LimitKind::Checkpoints))?;
        if next > self.limits.max_checkpoints {
            return Err(ParseError::Limit(LimitKind::Checkpoints));
        }
        let metadata_bytes = next
            .checked_mul(32)
            .ok_or(ParseError::Limit(LimitKind::MetadataBytes))?;
        if metadata_bytes > self.limits.max_metadata_bytes {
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

    fn value(
        start: usize,
        end: usize,
        text: &str,
        pieces: &[(usize, usize, Option<char>)],
    ) -> Segment {
        Segment {
            kind: SegmentKind::DotenvValue,
            start,
            end,
            text: text.to_owned(),
            pieces: pieces
                .iter()
                .map(|&(start, end, decoded)| Piece {
                    decoded,
                    start,
                    end,
                })
                .collect(),
        }
    }

    #[test]
    fn dotenv_parses_comments_export_quotes_escapes_bom_and_empty_values() -> ParseResult {
        let source = "\u{FEFF}# ID 12345678Z\nA = plain\nexport B=\"a\\nb\\t\\r\\\\\\\"c\"\r\nC='single \\n'\nD=  # ignored\n";
        let mut sink = RecordingSink::new(source);
        parse(source, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(
            sink.segments,
            vec![
                value(22, 27, "plain", &[(22, 27, None)]),
                Segment {
                    kind: SegmentKind::DotenvValue,
                    start: 38,
                    end: 51,
                    text: "a\nb\t\r\\\"c".to_owned(),
                    pieces: vec![
                        Piece {
                            decoded: None,
                            start: 38,
                            end: 39,
                        },
                        Piece {
                            decoded: Some('\n'),
                            start: 39,
                            end: 41,
                        },
                        Piece {
                            decoded: None,
                            start: 41,
                            end: 42,
                        },
                        Piece {
                            decoded: Some('\t'),
                            start: 42,
                            end: 44,
                        },
                        Piece {
                            decoded: Some('\r'),
                            start: 44,
                            end: 46,
                        },
                        Piece {
                            decoded: Some('\\'),
                            start: 46,
                            end: 48,
                        },
                        Piece {
                            decoded: Some('"'),
                            start: 48,
                            end: 50,
                        },
                        Piece {
                            decoded: None,
                            start: 50,
                            end: 51,
                        },
                    ],
                },
                value(57, 66, "single \\n", &[(57, 66, None)]),
                value(72, 72, "", &[]),
            ]
        );
        Ok(())
    }

    #[test]
    fn dotenv_commits_only_through_line_end_or_true_eof_and_stops_on_errors() -> ParseResult {
        let source = "A=ok\nB=partial";
        let mut sink = RecordingSink::new(source);
        assert_eq!(
            parse(source, InputEnd::Truncated, LIMITS, &mut sink),
            Err(ParseError::Limit(LimitKind::FileBytes))
        );
        assert_eq!(sink.segments, vec![value(2, 4, "ok", &[(2, 4, None)])]);

        let mut sink = RecordingSink::new(source);
        parse(source, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(
            sink.segments,
            vec![
                value(2, 4, "ok", &[(2, 4, None)]),
                value(7, 14, "partial", &[(7, 14, None)]),
            ]
        );

        let malformed = "A=ok\nB=\"bad\\x\"\nC=never";
        let mut sink = RecordingSink::new(malformed);
        assert_eq!(
            parse(malformed, InputEnd::Eof, LIMITS, &mut sink),
            Err(ParseError::Syntax)
        );
        assert_eq!(sink.segments, vec![value(2, 4, "ok", &[(2, 4, None)])]);

        let junk = "A=ok\nB=\"x\"junk";
        let mut sink = RecordingSink::new(junk);
        assert_eq!(
            parse(junk, InputEnd::Truncated, LIMITS, &mut sink),
            Err(ParseError::Syntax)
        );
        assert_eq!(sink.segments, vec![value(2, 4, "ok", &[(2, 4, None)])]);
        Ok(())
    }

    #[test]
    fn dotenv_rejects_unterminated_and_unsupported_escapes_but_keeps_truncated_prefix()
    -> ParseResult {
        let unterminated = "A=ok\nB=\"open";
        let mut sink = RecordingSink::new(unterminated);
        assert_eq!(
            parse(unterminated, InputEnd::Eof, LIMITS, &mut sink),
            Err(ParseError::Syntax)
        );
        assert_eq!(sink.segments, vec![value(2, 4, "ok", &[(2, 4, None)])]);

        let mut sink = RecordingSink::new(unterminated);
        assert_eq!(
            parse(unterminated, InputEnd::Truncated, LIMITS, &mut sink),
            Err(ParseError::Limit(LimitKind::FileBytes))
        );
        assert_eq!(sink.segments, vec![value(2, 4, "ok", &[(2, 4, None)])]);

        let syntax = "A=ok\nB=\"bad\\x";
        let mut sink = RecordingSink::new(syntax);
        assert_eq!(
            parse(syntax, InputEnd::Truncated, LIMITS, &mut sink),
            Err(ParseError::Syntax)
        );
        assert_eq!(sink.segments, vec![value(2, 4, "ok", &[(2, 4, None)])]);
        Ok(())
    }

    #[test]
    fn dotenv_lone_carriage_return_is_a_syntax_error_in_every_line_context() {
        for line in [
            "\r",
            "# comment\rB=ignored",
            "B=\r",
            "B=ok\r# comment",
            "B=\"a\rb\"",
            "B='a\rb'",
            "B=\"ok\"\r",
            "B=\"ok\" # comment\rB=ignored",
            "B=ok # comment\rB=ignored",
        ] {
            let source = format!("A=1\r\n{line}");
            let mut sink = RecordingSink::new(&source);
            assert_eq!(
                parse(&source, InputEnd::Eof, LIMITS, &mut sink),
                Err(ParseError::Syntax)
            );
            assert_eq!(sink.segments, vec![value(2, 3, "1", &[(2, 3, None)])]);
        }
    }

    #[test]
    fn dotenv_truncated_comment_and_crlf_require_a_validated_line_boundary() {
        for suffix in ["B=\"ok\" # part", "B=ok # part", "B=\"ok\"\r", "\r"] {
            let source = format!("A=1\n{suffix}");
            let mut sink = RecordingSink::new(&source);
            assert_eq!(
                parse(&source, InputEnd::Truncated, LIMITS, &mut sink),
                Err(ParseError::Limit(LimitKind::FileBytes))
            );
            assert_eq!(sink.segments, vec![value(2, 3, "1", &[(2, 3, None)])]);
        }
    }

    #[test]
    fn dotenv_enforces_limits_and_stops_on_consumer_error() -> ParseResult {
        let source = "A=\"a\\nb\"";
        let exact = ParseLimits {
            max_decoded_bytes: 3,
            max_checkpoints: 1,
            max_metadata_bytes: 32,
            ..LIMITS
        };
        let mut sink = RecordingSink::new(source);
        parse(source, InputEnd::Eof, exact, &mut sink)?;
        assert_eq!(sink.segments.len(), 1);

        let mut sink = RecordingSink::new(source);
        assert_eq!(
            parse(
                source,
                InputEnd::Eof,
                ParseLimits {
                    max_metadata_bytes: 31,
                    ..LIMITS
                },
                &mut sink
            ),
            Err(ParseError::Limit(LimitKind::MetadataBytes))
        );
        assert!(sink.segments.is_empty());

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
    fn dotenv_export_key_before_equals_stays_a_key_across_spacing_quotes_and_values() -> ParseResult
    {
        let source = "export = ok\nNEXT=value";
        let mut sink = RecordingSink::new(source);
        parse(source, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(
            sink.segments,
            vec![
                value(9, 11, "ok", &[(9, 11, None)]),
                value(17, 22, "value", &[(17, 22, None)]),
            ]
        );

        let source = "export=ok";
        let mut sink = RecordingSink::new(source);
        parse(source, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(sink.segments, vec![value(7, 9, "ok", &[(7, 9, None)])]);

        let source = "export\t=\ttwo";
        let mut sink = RecordingSink::new(source);
        parse(source, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(sink.segments, vec![value(9, 12, "two", &[(9, 12, None)])]);

        let source = "export\texport = value";
        let mut sink = RecordingSink::new(source);
        parse(source, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(
            sink.segments,
            vec![value(16, 21, "value", &[(16, 21, None)])]
        );

        let source = "export = \"quoted\"";
        let mut sink = RecordingSink::new(source);
        parse(source, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(
            sink.segments,
            vec![value(10, 16, "quoted", &[(10, 16, None)])]
        );

        let source = "export = 'single'";
        let mut sink = RecordingSink::new(source);
        parse(source, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(
            sink.segments,
            vec![value(10, 16, "single", &[(10, 16, None)])]
        );

        let source = "export = ";
        let mut sink = RecordingSink::new(source);
        parse(source, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(sink.segments, vec![value(9, 9, "", &[])]);

        let source = "export =\n";
        let mut sink = RecordingSink::new(source);
        parse(source, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(sink.segments, vec![value(8, 8, "", &[])]);

        let source = "export = \"\"";
        let mut sink = RecordingSink::new(source);
        parse(source, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(sink.segments, vec![value(10, 10, "", &[])]);
        Ok(())
    }

    #[test]
    fn dotenv_export_ambiguity_retains_prior_values_and_distinguishes_truncation() -> ParseResult {
        let source = "A=1\nexport = ok\nNEXT=part";
        let mut sink = RecordingSink::new(source);
        assert_eq!(
            parse(source, InputEnd::Truncated, LIMITS, &mut sink),
            Err(ParseError::Limit(LimitKind::FileBytes))
        );
        assert_eq!(
            sink.segments,
            vec![
                value(2, 3, "1", &[(2, 3, None)]),
                value(13, 15, "ok", &[(13, 15, None)]),
            ]
        );

        let mut sink = RecordingSink::new(source);
        parse(source, InputEnd::Eof, LIMITS, &mut sink)?;
        assert_eq!(
            sink.segments,
            vec![
                value(2, 3, "1", &[(2, 3, None)]),
                value(13, 15, "ok", &[(13, 15, None)]),
                value(21, 25, "part", &[(21, 25, None)]),
            ]
        );

        let malformed = "A=1\nexport = ok\nB=\"bad\\x\"\nC=never";
        let mut sink = RecordingSink::new(malformed);
        assert_eq!(
            parse(malformed, InputEnd::Eof, LIMITS, &mut sink),
            Err(ParseError::Syntax)
        );
        assert_eq!(
            sink.segments,
            vec![
                value(2, 3, "1", &[(2, 3, None)]),
                value(13, 15, "ok", &[(13, 15, None)]),
            ]
        );

        let syntax_before_truncated = "A=1\nexport = ok\nB=\"bad\\x";
        let mut sink = RecordingSink::new(syntax_before_truncated);
        assert_eq!(
            parse(
                syntax_before_truncated,
                InputEnd::Truncated,
                LIMITS,
                &mut sink
            ),
            Err(ParseError::Syntax)
        );
        assert_eq!(
            sink.segments,
            vec![
                value(2, 3, "1", &[(2, 3, None)]),
                value(13, 15, "ok", &[(13, 15, None)]),
            ]
        );

        for source in ["export", "export ", "export\t", "export  \t "] {
            let mut sink = RecordingSink::new(source);
            assert_eq!(
                parse(source, InputEnd::Eof, LIMITS, &mut sink),
                Err(ParseError::Syntax)
            );
            assert!(sink.segments.is_empty());

            let mut sink = RecordingSink::new(source);
            assert_eq!(
                parse(source, InputEnd::Truncated, LIMITS, &mut sink),
                Err(ParseError::Limit(LimitKind::FileBytes))
            );
            assert!(sink.segments.is_empty());
        }

        for (source, len) in [("export =", 8), ("export = ", 9), ("export\t=\t", 9)] {
            let mut sink = RecordingSink::new(source);
            parse(source, InputEnd::Eof, LIMITS, &mut sink)?;
            assert_eq!(sink.segments, vec![value(len, len, "", &[])]);

            let mut sink = RecordingSink::new(source);
            assert_eq!(
                parse(source, InputEnd::Truncated, LIMITS, &mut sink),
                Err(ParseError::Limit(LimitKind::FileBytes))
            );
            assert!(sink.segments.is_empty());
        }

        let truncated_value = "export = ok";
        let mut sink = RecordingSink::new(truncated_value);
        assert_eq!(
            parse(truncated_value, InputEnd::Truncated, LIMITS, &mut sink),
            Err(ParseError::Limit(LimitKind::FileBytes))
        );
        assert!(sink.segments.is_empty());

        let truncated_quote = "export = \"ok";
        let mut sink = RecordingSink::new(truncated_quote);
        assert_eq!(
            parse(truncated_quote, InputEnd::Truncated, LIMITS, &mut sink),
            Err(ParseError::Limit(LimitKind::FileBytes))
        );
        assert!(sink.segments.is_empty());

        let mut sink = RecordingSink::new(truncated_quote);
        assert_eq!(
            parse(truncated_quote, InputEnd::Eof, LIMITS, &mut sink),
            Err(ParseError::Syntax)
        );
        assert!(sink.segments.is_empty());

        for source in [
            "export foo",
            "export foo bar=baz",
            "export \nA=1",
            "export - = ok",
        ] {
            let mut sink = RecordingSink::new(source);
            assert_eq!(
                parse(source, InputEnd::Eof, LIMITS, &mut sink),
                Err(ParseError::Syntax)
            );
            assert!(sink.segments.is_empty());
        }

        let incomplete = "export foo";
        let mut sink = RecordingSink::new(incomplete);
        assert_eq!(
            parse(incomplete, InputEnd::Truncated, LIMITS, &mut sink),
            Err(ParseError::Limit(LimitKind::FileBytes))
        );
        assert!(sink.segments.is_empty());

        let established = "export foo bar";
        let mut sink = RecordingSink::new(established);
        assert_eq!(
            parse(established, InputEnd::Truncated, LIMITS, &mut sink),
            Err(ParseError::Syntax)
        );
        assert!(sink.segments.is_empty());
        Ok(())
    }
}
