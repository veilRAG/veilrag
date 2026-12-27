use core::fmt;
use core::ops::Range;

use crate::read::StructuredFormat;

pub(crate) mod csv;
pub(crate) mod dotenv;
pub(crate) mod json;
pub mod rewrite;
mod segment;
#[cfg(test)]
mod t08_parser_tests;

pub use segment::StructuredSegment;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InputEnd {
    Eof,
    Truncated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SegmentKind {
    CsvCell,
    JsonKey,
    JsonString,
    JsonNumber,
    DotenvKey,
    DotenvValue,
    DotenvComment,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CsvTerminator {
    Comma,
    Lf,
    CrLf,
    Eof,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LineEnding {
    Lf,
    CrLf,
    Eof,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DotenvQuoting {
    Empty,
    Unquoted,
    Single,
    Double,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StructureEvent {
    Bom(bool),
    CsvCell {
        quoted: bool,
        terminator: CsvTerminator,
    },
    JsonOpenArray,
    JsonCloseArray,
    JsonOpenObject,
    JsonCloseObject,
    JsonLiteralTrue,
    JsonLiteralFalse,
    JsonLiteralNull,
    DotenvBlankLine(LineEnding),
    DotenvCommentLine(LineEnding),
    DotenvAssignment {
        exported: bool,
        quoting: DotenvQuoting,
        inline_comment: bool,
        ending: LineEnding,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LimitKind {
    FileBytes,
    JsonDepth,
    Segments,
    Checkpoints,
    DecodedBytes,
    MetadataBytes,
    Allocation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ParseError {
    Syntax,
    Limit(LimitKind),
    ConsumerStopped,
    InvalidMapping,
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for ParseError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ParseLimits {
    pub max_json_depth: usize,
    pub max_segments: usize,
    pub max_checkpoints: usize,
    pub max_decoded_bytes: usize,
    pub max_metadata_bytes: usize,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_json_depth: 128,
            max_segments: 100_000,
            max_checkpoints: 65_536,
            max_decoded_bytes: 10 * 1024 * 1024,
            max_metadata_bytes: 4 * 1024 * 1024,
        }
    }
}

pub(crate) type ParseResult = Result<(), ParseError>;

pub(crate) trait SegmentSink {
    fn begin(&mut self, kind: SegmentKind, start: usize) -> ParseResult;
    fn borrowed(&mut self, source: Range<usize>) -> ParseResult;
    fn decoded(&mut self, scalar: char, source: Range<usize>) -> ParseResult;
    fn end(&mut self, end: usize) -> ParseResult;
    fn structure(&mut self, _event: StructureEvent) -> ParseResult {
        Ok(())
    }
}

/// Privacy-safe structured parsing failure category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StructuredError {
    Syntax,
    Limit(StructuredLimit),
    ConsumerStopped,
    InvalidMapping,
}

/// Privacy-safe structured resource limit category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StructuredLimit {
    FileBytes,
    JsonDepth,
    Segments,
    Checkpoints,
    DecodedBytes,
    MetadataBytes,
    Allocation,
}

impl From<ParseError> for StructuredError {
    fn from(error: ParseError) -> Self {
        match error {
            ParseError::Syntax => Self::Syntax,
            ParseError::Limit(limit) => Self::Limit(limit.into()),
            ParseError::ConsumerStopped => Self::ConsumerStopped,
            ParseError::InvalidMapping => Self::InvalidMapping,
        }
    }
}

impl From<LimitKind> for StructuredLimit {
    fn from(limit: LimitKind) -> Self {
        match limit {
            LimitKind::FileBytes => Self::FileBytes,
            LimitKind::JsonDepth => Self::JsonDepth,
            LimitKind::Segments => Self::Segments,
            LimitKind::Checkpoints => Self::Checkpoints,
            LimitKind::DecodedBytes => Self::DecodedBytes,
            LimitKind::MetadataBytes => Self::MetadataBytes,
            LimitKind::Allocation => Self::Allocation,
        }
    }
}

impl From<StructuredError> for ParseError {
    fn from(error: StructuredError) -> Self {
        match error {
            StructuredError::Syntax => Self::Syntax,
            StructuredError::Limit(limit) => Self::Limit(limit.into()),
            StructuredError::ConsumerStopped => Self::ConsumerStopped,
            StructuredError::InvalidMapping => Self::InvalidMapping,
        }
    }
}

impl From<StructuredLimit> for LimitKind {
    fn from(limit: StructuredLimit) -> Self {
        match limit {
            StructuredLimit::FileBytes => Self::FileBytes,
            StructuredLimit::JsonDepth => Self::JsonDepth,
            StructuredLimit::Segments => Self::Segments,
            StructuredLimit::Checkpoints => Self::Checkpoints,
            StructuredLimit::DecodedBytes => Self::DecodedBytes,
            StructuredLimit::MetadataBytes => Self::MetadataBytes,
            StructuredLimit::Allocation => Self::Allocation,
        }
    }
}

/// Parses one original structured source and commits isolated, self-wiping
/// decoded segments to `consumer`. No segment is committed after an error.
pub fn parse_structured(
    format: StructuredFormat,
    source: &str,
    truncated: bool,
    consumer: &mut dyn FnMut(&StructuredSegment) -> Result<(), StructuredError>,
) -> Result<(), StructuredError> {
    let input_end = if truncated {
        InputEnd::Truncated
    } else {
        InputEnd::Eof
    };
    let limits = ParseLimits::default();
    let mut sink = segment::MappingSink::new(source, limits, consumer);
    let result = match format {
        StructuredFormat::Json => json::parse(source, input_end, limits, &mut sink),
        StructuredFormat::Csv => csv::parse(source, input_end, limits, &mut sink),
        StructuredFormat::Dotenv => dotenv::parse(source, input_end, limits, &mut sink),
    };
    result.map_err(StructuredError::from)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::{StructuredError, StructuredLimit, StructuredSegment, parse_structured};
    use crate::read::StructuredFormat;

    #[test]
    fn production_dispatch_enables_all_selected_parsers() -> Result<(), StructuredError> {
        let observed = RefCell::new(Vec::new());
        let mut consumer = |segment: &StructuredSegment| -> Result<(), StructuredError> {
            observed.borrow_mut().push((
                segment.as_str().to_owned(),
                segment.source_range(),
                segment.map_range(0..segment.as_str().len()),
            ));
            Ok(())
        };
        parse_structured(
            StructuredFormat::Csv,
            "a,\"b\"\"c\"\n",
            false,
            &mut consumer,
        )?;
        assert_eq!(
            observed.borrow().as_slice(),
            &[
                ("a".to_owned(), 0..1, Some(0..1)),
                ("b\"c".to_owned(), 3..7, Some(3..7)),
            ]
        );
        observed.borrow_mut().clear();
        parse_structured(
            StructuredFormat::Json,
            r#"["ok","\u0031"]"#,
            false,
            &mut consumer,
        )?;
        assert_eq!(
            observed.borrow().as_slice(),
            &[
                ("ok".to_owned(), 2..4, Some(2..4)),
                ("1".to_owned(), 7..13, Some(7..13)),
            ]
        );
        observed.borrow_mut().clear();
        parse_structured(StructuredFormat::Dotenv, "A=\"ok\"\n", false, &mut consumer)?;
        assert_eq!(
            observed.borrow().as_slice(),
            &[("ok".to_owned(), 3..5, Some(3..5))]
        );
        assert_eq!(
            parse_structured(StructuredFormat::Json, "\"tail", true, &mut consumer),
            Err(StructuredError::Limit(StructuredLimit::FileBytes))
        );
        Ok(())
    }
}
