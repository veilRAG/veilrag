//! Test-only wiring for the frozen standalone T08 parser comparison harness.
//!
//! `json.rs` already mounts the frozen reference sink for its own parser tests;
//! the standalone comparison harness expects that sink as a sibling, so this
//! test-only mount is intentionally a second module instance of the frozen file.

#![allow(clippy::duplicate_mod)]

use super::{
    InputEnd, LimitKind, ParseError, ParseLimits, ParseResult, SegmentKind, SegmentSink, csv,
    dotenv, json,
};

#[path = "../../../../tests/adapters/t08_reference_sink.rs"]
mod t08_reference_sink;

#[path = "../../../../tests/adapters/t08_parser_comparison.rs"]
mod t08_parser_comparison;
