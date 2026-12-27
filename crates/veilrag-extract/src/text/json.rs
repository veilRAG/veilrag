use crate::text::{
    InputEnd, LimitKind, ParseError, ParseLimits, ParseResult, SegmentKind, SegmentSink,
    StructureEvent,
};

const ESCAPE_CHECKPOINT_BYTES: usize = 32;

#[derive(Clone, Copy, Debug)]
enum ArrayState {
    FirstValueOrEnd,
    Value,
    CommaOrEnd,
}

#[derive(Clone, Copy, Debug)]
enum ObjectState {
    FirstKeyOrEnd,
    Key,
    Value,
    CommaOrEnd,
}

#[derive(Clone, Copy, Debug)]
enum Frame {
    Array(ArrayState),
    Object(ObjectState),
}

#[derive(Clone, Copy, Debug)]
enum ValueContext {
    Root,
    Array,
    Object,
}

struct Parser<'a, 'b, S: SegmentSink + ?Sized> {
    source: &'a str,
    input_end: InputEnd,
    limits: ParseLimits,
    sink: &'b mut S,
    position: usize,
    root_done: bool,
    stack: Vec<Frame>,
    segments: usize,
}

pub(crate) fn parse<S: SegmentSink + ?Sized>(
    source: &str,
    input_end: InputEnd,
    limits: ParseLimits,
    sink: &mut S,
) -> ParseResult {
    let has_bom = source.starts_with('\u{FEFF}');
    sink.structure(StructureEvent::Bom(has_bom))?;
    let position = usize::from(has_bom) * '\u{FEFF}'.len_utf8();
    Parser {
        source,
        input_end,
        limits,
        sink,
        position,
        root_done: false,
        stack: Vec::new(),
        segments: 0,
    }
    .run()
}

impl<S: SegmentSink + ?Sized> Parser<'_, '_, S> {
    fn run(&mut self) -> ParseResult {
        loop {
            if self.stack.is_empty() {
                if self.root_done {
                    self.skip_whitespace();
                    return if self.position == self.source.len() {
                        match self.input_end {
                            InputEnd::Eof => Ok(()),
                            InputEnd::Truncated => Err(ParseError::Limit(LimitKind::FileBytes)),
                        }
                    } else {
                        Err(ParseError::Syntax)
                    };
                }
                self.root_done = true;
                self.parse_value(ValueContext::Root)?;
                continue;
            }

            let frame = match self.stack.last() {
                Some(frame) => *frame,
                None => return Err(ParseError::Syntax),
            };
            match frame {
                Frame::Array(ArrayState::FirstValueOrEnd) => {
                    self.skip_whitespace();
                    if self.consume_closer(b']')? {
                        self.sink.structure(StructureEvent::JsonCloseArray)?;
                        let _ = self.stack.pop();
                    } else {
                        self.set_last(Frame::Array(ArrayState::CommaOrEnd))?;
                        self.parse_value(ValueContext::Array)?;
                    }
                }
                Frame::Array(ArrayState::Value) => {
                    self.set_last(Frame::Array(ArrayState::CommaOrEnd))?;
                    self.parse_value(ValueContext::Array)?;
                }
                Frame::Array(ArrayState::CommaOrEnd) => {
                    self.array_comma_or_end()?;
                }
                Frame::Object(ObjectState::FirstKeyOrEnd) => {
                    self.skip_whitespace();
                    if self.consume_closer(b'}')? {
                        self.sink.structure(StructureEvent::JsonCloseObject)?;
                        let _ = self.stack.pop();
                    } else {
                        self.parse_key()?;
                    }
                }
                Frame::Object(ObjectState::Key) => self.parse_key()?,
                Frame::Object(ObjectState::Value) => {
                    self.set_last(Frame::Object(ObjectState::CommaOrEnd))?;
                    self.parse_value(ValueContext::Object)?;
                }
                Frame::Object(ObjectState::CommaOrEnd) => {
                    self.object_comma_or_end()?;
                }
            }
        }
    }

    fn parse_value(&mut self, context: ValueContext) -> ParseResult {
        self.skip_whitespace();
        let Some(byte) = self.byte(self.position) else {
            return Err(self.end_error());
        };
        match byte {
            b'[' => self.open(Frame::Array(ArrayState::FirstValueOrEnd)),
            b'{' => self.open(Frame::Object(ObjectState::FirstKeyOrEnd)),
            b'"' => self.parse_string_value(context),
            b't' => self.parse_literal(context, b"true", StructureEvent::JsonLiteralTrue),
            b'f' => self.parse_literal(context, b"false", StructureEvent::JsonLiteralFalse),
            b'n' => self.parse_literal(context, b"null", StructureEvent::JsonLiteralNull),
            b'-' | b'0'..=b'9' => self.parse_number(context),
            _ => Err(ParseError::Syntax),
        }
    }

    fn open(&mut self, frame: Frame) -> ParseResult {
        if self.stack.len() >= self.limits.max_json_depth {
            return Err(ParseError::Limit(LimitKind::JsonDepth));
        }
        self.stack
            .try_reserve(1)
            .map_err(|_| ParseError::Limit(LimitKind::Allocation))?;
        self.position += 1;
        self.stack.push(frame);
        let event = match frame {
            Frame::Array(_) => StructureEvent::JsonOpenArray,
            Frame::Object(_) => StructureEvent::JsonOpenObject,
        };
        self.sink.structure(event)
    }

    fn parse_key(&mut self) -> ParseResult {
        self.skip_whitespace();
        if self.byte(self.position) != Some(b'"') {
            return match self.byte(self.position) {
                Some(_) => Err(ParseError::Syntax),
                None => Err(self.end_error()),
            };
        }
        let content_end = self.scan_string(SegmentKind::JsonKey)?;
        self.skip_whitespace();
        match self.byte(self.position) {
            Some(b':') => {}
            Some(_) => return Err(ParseError::Syntax),
            None => return Err(self.end_error()),
        }
        self.sink.end(content_end)?;
        self.position += 1;
        self.set_last(Frame::Object(ObjectState::Value))
    }

    fn parse_string_value(&mut self, context: ValueContext) -> ParseResult {
        let content_end = self.scan_string(SegmentKind::JsonString)?;
        self.confirm_scalar_boundary(context)?;
        self.sink.end(content_end)
    }

    fn parse_number(&mut self, context: ValueContext) -> ParseResult {
        let start = self.position;
        let end = self.lex_number()?;
        self.position = end;
        self.confirm_scalar_boundary(context)?;
        self.start_segment(SegmentKind::JsonNumber, start)?;
        self.charge_decoded_bytes(end - start)?;
        self.sink.borrowed(start..end)?;
        self.sink.end(end)
    }

    fn parse_literal(
        &mut self,
        context: ValueContext,
        literal: &[u8],
        event: StructureEvent,
    ) -> ParseResult {
        let start = self.position;
        for (offset, expected) in literal.iter().enumerate() {
            let position = start + offset;
            match self.byte(position) {
                Some(actual) if actual == *expected => {}
                Some(_) => return Err(ParseError::Syntax),
                None => return Err(self.end_error()),
            }
        }
        self.position = start + literal.len();
        self.confirm_scalar_boundary(context)?;
        self.sink.structure(event)
    }

    fn confirm_scalar_boundary(&mut self, context: ValueContext) -> ParseResult {
        self.skip_whitespace();
        let Some(byte) = self.byte(self.position) else {
            return match (context, self.input_end) {
                (ValueContext::Root, InputEnd::Eof) => Ok(()),
                (_, InputEnd::Truncated) => Err(ParseError::Limit(LimitKind::FileBytes)),
                _ => Err(ParseError::Syntax),
            };
        };
        let legal = match context {
            ValueContext::Root => false,
            ValueContext::Array => matches!(byte, b',' | b']'),
            ValueContext::Object => matches!(byte, b',' | b'}'),
        };
        if legal {
            Ok(())
        } else {
            Err(ParseError::Syntax)
        }
    }

    fn array_comma_or_end(&mut self) -> ParseResult {
        self.skip_whitespace();
        match self.byte(self.position) {
            Some(b']') => {
                self.position += 1;
                self.sink.structure(StructureEvent::JsonCloseArray)?;
                let _ = self.stack.pop();
                Ok(())
            }
            Some(b',') => {
                self.position += 1;
                self.set_last(Frame::Array(ArrayState::Value))
            }
            Some(_) => Err(ParseError::Syntax),
            None => Err(self.end_error()),
        }
    }

    fn object_comma_or_end(&mut self) -> ParseResult {
        self.skip_whitespace();
        match self.byte(self.position) {
            Some(b'}') => {
                self.position += 1;
                self.sink.structure(StructureEvent::JsonCloseObject)?;
                let _ = self.stack.pop();
                Ok(())
            }
            Some(b',') => {
                self.position += 1;
                self.set_last(Frame::Object(ObjectState::Key))
            }
            Some(_) => Err(ParseError::Syntax),
            None => Err(self.end_error()),
        }
    }

    fn consume_closer(&mut self, closer: u8) -> Result<bool, ParseError> {
        match self.byte(self.position) {
            Some(byte) if byte == closer => {
                self.position += 1;
                Ok(true)
            }
            Some(_) => Ok(false),
            None => Err(self.end_error()),
        }
    }

    fn set_last(&mut self, frame: Frame) -> ParseResult {
        let Some(last) = self.stack.last_mut() else {
            return Err(ParseError::Syntax);
        };
        *last = frame;
        Ok(())
    }

    fn scan_string(&mut self, kind: SegmentKind) -> Result<usize, ParseError> {
        let quote = self.position;
        let content_start = quote + 1;
        self.start_segment(kind, content_start)?;

        let mut position = content_start;
        let mut run_start = content_start;
        let mut decoded_bytes = 0usize;
        let mut checkpoints = 0usize;
        loop {
            let Some(byte) = self.byte(position) else {
                return Err(self.end_error());
            };
            match byte {
                b'"' => {
                    self.emit_borrowed(run_start..position, &mut decoded_bytes)?;
                    self.position = position + 1;
                    return Ok(position);
                }
                b'\\' => {
                    self.emit_borrowed(run_start..position, &mut decoded_bytes)?;
                    let (scalar, source_end) = self.decode_escape(position)?;
                    self.emit_decoded(
                        scalar,
                        position..source_end,
                        &mut decoded_bytes,
                        &mut checkpoints,
                    )?;
                    position = source_end;
                    run_start = position;
                }
                0x00..=0x1f => return Err(ParseError::Syntax),
                _ => position += 1,
            }
        }
    }

    fn decode_escape(&self, start: usize) -> Result<(char, usize), ParseError> {
        let Some(escape) = self.byte(start + 1) else {
            return Err(self.end_error());
        };
        let simple = match escape {
            b'"' => Some('"'),
            b'\\' => Some('\\'),
            b'/' => Some('/'),
            b'b' => Some('\u{0008}'),
            b'f' => Some('\u{000c}'),
            b'n' => Some('\n'),
            b'r' => Some('\r'),
            b't' => Some('\t'),
            b'u' => None,
            _ => return Err(ParseError::Syntax),
        };
        if let Some(scalar) = simple {
            return Ok((scalar, start + 2));
        }

        let (first, after_first) = self.decode_hex(start + 2)?;
        if (0xd800..=0xdbff).contains(&first) {
            match self.byte(after_first) {
                Some(b'\\') => {}
                Some(_) => return Err(ParseError::Syntax),
                None => return Err(self.end_error()),
            }
            match self.byte(after_first + 1) {
                Some(b'u') => {}
                Some(_) => return Err(ParseError::Syntax),
                None => return Err(self.end_error()),
            }
            let (second, after_second) = self.decode_hex(after_first + 2)?;
            if !(0xdc00..=0xdfff).contains(&second) {
                return Err(ParseError::Syntax);
            }
            let codepoint = 0x1_0000 + ((first - 0xd800) << 10) + (second - 0xdc00);
            let scalar = char::from_u32(codepoint).ok_or(ParseError::Syntax)?;
            return Ok((scalar, after_second));
        }
        if (0xdc00..=0xdfff).contains(&first) {
            return Err(ParseError::Syntax);
        }
        let scalar = char::from_u32(first).ok_or(ParseError::Syntax)?;
        Ok((scalar, after_first))
    }

    fn decode_hex(&self, start: usize) -> Result<(u32, usize), ParseError> {
        let mut value = 0u32;
        for offset in 0..4 {
            let position = start + offset;
            let Some(byte) = self.byte(position) else {
                return Err(self.end_error());
            };
            let Some(digit) = hex_value(byte) else {
                return Err(ParseError::Syntax);
            };
            value = (value << 4) | u32::from(digit);
        }
        Ok((value, start + 4))
    }

    fn start_segment(&mut self, kind: SegmentKind, start: usize) -> ParseResult {
        if self.segments >= self.limits.max_segments {
            return Err(ParseError::Limit(LimitKind::Segments));
        }
        self.segments = self
            .segments
            .checked_add(1)
            .ok_or(ParseError::Limit(LimitKind::Segments))?;
        self.sink.begin(kind, start)
    }

    fn emit_borrowed(
        &mut self,
        source: core::ops::Range<usize>,
        decoded_bytes: &mut usize,
    ) -> ParseResult {
        if source.is_empty() {
            return Ok(());
        }
        charge_decoded(*decoded_bytes, source.len(), self.limits)?;
        self.sink.borrowed(source.clone())?;
        *decoded_bytes += source.len();
        Ok(())
    }

    fn emit_decoded(
        &mut self,
        scalar: char,
        source: core::ops::Range<usize>,
        decoded_bytes: &mut usize,
        checkpoints: &mut usize,
    ) -> ParseResult {
        charge_decoded(*decoded_bytes, scalar.len_utf8(), self.limits)?;
        if *checkpoints >= self.limits.max_checkpoints {
            return Err(ParseError::Limit(LimitKind::Checkpoints));
        }
        let next = checkpoints
            .checked_add(1)
            .ok_or(ParseError::Limit(LimitKind::Checkpoints))?;
        let metadata = next
            .checked_mul(ESCAPE_CHECKPOINT_BYTES)
            .ok_or(ParseError::Limit(LimitKind::MetadataBytes))?;
        if metadata > self.limits.max_metadata_bytes {
            return Err(ParseError::Limit(LimitKind::MetadataBytes));
        }
        self.sink.decoded(scalar, source)?;
        *decoded_bytes += scalar.len_utf8();
        *checkpoints = next;
        Ok(())
    }

    fn charge_decoded_bytes(&self, bytes: usize) -> ParseResult {
        charge_decoded(0, bytes, self.limits)
    }

    fn lex_number(&self) -> Result<usize, ParseError> {
        let start = self.position;
        let bytes = self.source.as_bytes();
        let mut position = start;
        if bytes.get(position) == Some(&b'-') {
            position += 1;
            if position == bytes.len() {
                return Err(self.end_error());
            }
        }

        match bytes.get(position) {
            Some(b'0') => {
                position += 1;
                if bytes.get(position).is_some_and(u8::is_ascii_digit) {
                    return Err(ParseError::Syntax);
                }
            }
            Some(b'1'..=b'9') => {
                position += 1;
                while bytes.get(position).is_some_and(u8::is_ascii_digit) {
                    position += 1;
                }
            }
            Some(_) => return Err(ParseError::Syntax),
            None => return Err(self.end_error()),
        }

        if bytes.get(position) == Some(&b'.') {
            position += 1;
            if position == bytes.len() {
                return Err(self.end_error());
            }
            if !bytes.get(position).is_some_and(u8::is_ascii_digit) {
                return Err(ParseError::Syntax);
            }
            while bytes.get(position).is_some_and(u8::is_ascii_digit) {
                position += 1;
            }
        }

        if matches!(bytes.get(position), Some(b'e' | b'E')) {
            position += 1;
            if matches!(bytes.get(position), Some(b'+' | b'-')) {
                position += 1;
            }
            if position == bytes.len() {
                return Err(self.end_error());
            }
            if !bytes.get(position).is_some_and(u8::is_ascii_digit) {
                return Err(ParseError::Syntax);
            }
            while bytes.get(position).is_some_and(u8::is_ascii_digit) {
                position += 1;
            }
        }
        Ok(position)
    }

    fn skip_whitespace(&mut self) {
        while self
            .byte(self.position)
            .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
        {
            self.position += 1;
        }
    }

    fn byte(&self, position: usize) -> Option<u8> {
        self.source.as_bytes().get(position).copied()
    }

    fn end_error(&self) -> ParseError {
        match self.input_end {
            InputEnd::Eof => ParseError::Syntax,
            InputEnd::Truncated => ParseError::Limit(LimitKind::FileBytes),
        }
    }
}

fn charge_decoded(current: usize, additional: usize, limits: ParseLimits) -> ParseResult {
    let decoded = current
        .checked_add(additional)
        .ok_or(ParseError::Limit(LimitKind::DecodedBytes))?;
    if decoded > limits.max_decoded_bytes {
        return Err(ParseError::Limit(LimitKind::DecodedBytes));
    }
    Ok(())
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::parse;
    use crate::text::t08_parser_tests::t08_reference_sink::{
        DEFAULT_PARSE_LIMITS, FailureInjection, RecordedSegment, ReferenceSink,
    };
    use crate::text::{
        InputEnd, LimitKind, ParseError, ParseLimits, ParseResult, SegmentKind, SegmentSink,
    };

    fn run(
        source: &str,
        input_end: InputEnd,
        limits: ParseLimits,
    ) -> (ParseResult, Vec<RecordedSegment>) {
        let mut sink = ReferenceSink::new(source);
        let result = parse(source, input_end, limits, &mut sink);
        (result, sink.committed().to_vec())
    }

    #[test]
    fn strict_number_grammar_and_root_boundaries() {
        let (result, segments) = run(" -12.3e+4 \r\n", InputEnd::Eof, DEFAULT_PARSE_LIMITS);
        assert_eq!(result, Ok(()));
        assert_eq!(segments.len(), 1);
        assert_eq!(segments[0].kind, SegmentKind::JsonNumber);
        assert_eq!(segments[0].start, 1);
        assert_eq!(segments[0].end, 9);

        for source in ["01", "1.", "1e+", "-", "1 2", "1x", "+1", ".1"] {
            let (result, segments) = run(source, InputEnd::Eof, DEFAULT_PARSE_LIMITS);
            assert_eq!(result, Err(ParseError::Syntax), "source={source}");
            assert!(segments.is_empty(), "source={source}");
        }
        for source in ["123", "[123.", "[123e+"] {
            let (result, segments) = run(source, InputEnd::Truncated, DEFAULT_PARSE_LIMITS);
            assert_eq!(result, Err(ParseError::Limit(LimitKind::FileBytes)));
            assert!(segments.is_empty());
        }
    }

    #[test]
    fn invalid_escapes_discard_only_the_current_string() {
        for source in [
            r#"["ok","\uD800x"]"#,
            r#"["ok","\uDC00"]"#,
            r#"["ok","\uD800\u0041"]"#,
            r#"["ok","\x"]"#,
            "[\"ok\",\"line\nfeed\"]",
        ] {
            let (result, segments) = run(source, InputEnd::Eof, DEFAULT_PARSE_LIMITS);
            assert_eq!(result, Err(ParseError::Syntax), "source={source}");
            assert_eq!(segments.len(), 1, "source={source}");
            assert_eq!(segments[0].decoded, "ok");
        }
    }

    #[test]
    fn complete_containers_and_truncated_complete_prefix_have_distinct_results() {
        for source in ["{}", "[]", "{\"a\":[]}", "[{},true,false,null]"] {
            let (result, _) = run(source, InputEnd::Eof, DEFAULT_PARSE_LIMITS);
            assert_eq!(result, Ok(()), "source={source}");
            let (truncated, _) = run(source, InputEnd::Truncated, DEFAULT_PARSE_LIMITS);
            assert_eq!(
                truncated,
                Err(ParseError::Limit(LimitKind::FileBytes)),
                "source={source}"
            );
        }
        for source in ["", "[", "{", "[1", "{\"a\":1", "true false"] {
            let (result, _) = run(source, InputEnd::Eof, DEFAULT_PARSE_LIMITS);
            assert_eq!(result, Err(ParseError::Syntax), "source={source}");
        }
    }

    #[test]
    fn metadata_limit_is_charged_per_escape_checkpoint() {
        let exact = ParseLimits {
            max_metadata_bytes: 32,
            ..DEFAULT_PARSE_LIMITS
        };
        let (result, _) = run(r#""\n""#, InputEnd::Eof, exact);
        assert_eq!(result, Ok(()));
        let (result, segments) = run(r#"["a\nb","c\nd"]"#, InputEnd::Eof, exact);
        assert_eq!(result, Ok(()));
        assert_eq!(segments.len(), 2);
        let below = ParseLimits {
            max_metadata_bytes: 31,
            ..DEFAULT_PARSE_LIMITS
        };
        let (result, segments) = run(r#""\n""#, InputEnd::Eof, below);
        assert_eq!(result, Err(ParseError::Limit(LimitKind::MetadataBytes)));
        assert!(segments.is_empty());
    }

    #[test]
    fn iterative_depth_limit_retains_fields_before_the_limit() {
        let source = format!("[\"12345678Z\",{}]", "[".repeat(129));
        let (result, segments) = run(&source, InputEnd::Eof, DEFAULT_PARSE_LIMITS);
        assert_eq!(result, Err(ParseError::Limit(LimitKind::JsonDepth)));
        assert_eq!(segments.len(), 1);
        assert_eq!(segments[0].decoded, "12345678Z");
    }

    #[test]
    fn every_json_sink_error_stops_callbacks_immediately() -> Result<(), Box<dyn Error>> {
        let source = r#"{"k":"a\n\u00e9"}"#;
        let mut normal = ReferenceSink::new(source);
        parse(source, InputEnd::Eof, DEFAULT_PARSE_LIMITS, &mut normal)?;
        let event_count = normal.events().len();
        let committed = normal.committed().to_vec();
        let end_calls = normal.end_calls().to_vec();
        for at_call in 1..=event_count {
            for error in [
                ParseError::ConsumerStopped,
                ParseError::InvalidMapping,
                ParseError::Syntax,
                ParseError::Limit(LimitKind::MetadataBytes),
                ParseError::Limit(LimitKind::Allocation),
            ] {
                let mut sink =
                    ReferenceSink::with_failure(source, FailureInjection { at_call, error });
                let result = parse(source, InputEnd::Eof, DEFAULT_PARSE_LIMITS, &mut sink);
                assert_eq!(result, Err(error), "at_call={at_call}");
                assert_eq!(sink.events().len(), at_call, "at_call={at_call}");
                assert!(!sink.called_after_failure(), "at_call={at_call}");
                let committed_count = end_calls
                    .iter()
                    .filter(|&&end_call| end_call < at_call)
                    .count();
                assert_eq!(sink.committed(), &committed[..committed_count]);
            }
        }
        Ok(())
    }

    #[test]
    fn direct_sink_contract_accepts_empty_segment_without_borrowed_callback()
    -> Result<(), Box<dyn Error>> {
        struct EmptySink;
        impl SegmentSink for EmptySink {
            fn begin(&mut self, _kind: SegmentKind, _start: usize) -> ParseResult {
                Ok(())
            }
            fn borrowed(&mut self, _source: core::ops::Range<usize>) -> ParseResult {
                Err(ParseError::InvalidMapping)
            }
            fn decoded(&mut self, _scalar: char, _source: core::ops::Range<usize>) -> ParseResult {
                Err(ParseError::InvalidMapping)
            }
            fn end(&mut self, _end: usize) -> ParseResult {
                Ok(())
            }
        }
        parse("\"\"", InputEnd::Eof, DEFAULT_PARSE_LIMITS, &mut EmptySink)?;
        Ok(())
    }
}
