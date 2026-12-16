//! Test-only wiring for the frozen standalone T08 parser comparison harness.

use super::{
    InputEnd, LimitKind, ParseError, ParseLimits, ParseResult, SegmentKind, SegmentSink, csv,
    dotenv, json,
};

#[path = "../../../../tests/adapters/t08_reference_sink.rs"]
pub(super) mod t08_reference_sink;

#[path = "../../../../tests/adapters/t08_parser_comparison.rs"]
mod t08_parser_comparison;
