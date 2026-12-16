//! Standalone T08 parser/sink comparison overlay.
//!
//! This module is intentionally outside automatic production compilation. It is
//! written against the frozen contract in `docs/t08-task-report.md` and is meant
//! to be included test-only beside candidate `csv`, `json`, and `dotenv` parser
//! modules. See `t08_reference_sink.rs` for the two-line temporary overlay.
//!
//! The overlay does not require or impose a candidate mapping backend. It
//! compares each parser's committed segments, decoded values, original source
//! mappings, limits, truncation, malformed tails, and sink-error propagation
//! against hand-derived expectations.

#![allow(dead_code)]

use super::t08_reference_sink::{
    CallbackKind, DEFAULT_PARSE_LIMITS, FailureInjection, RecordedPiece, RecordedSegment,
    ReferenceSink,
};
use super::{
    InputEnd, LimitKind, ParseError, ParseLimits, ParseResult, SegmentKind, csv, dotenv, json,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Parser {
    Csv,
    Json,
    Dotenv,
}

impl Parser {
    fn parse(
        self,
        source: &str,
        input_end: InputEnd,
        limits: ParseLimits,
        sink: &mut ReferenceSink<'_>,
    ) -> ParseResult {
        match self {
            Self::Csv => csv::parse(source, input_end, limits, sink),
            Self::Json => json::parse(source, input_end, limits, sink),
            Self::Dotenv => dotenv::parse(source, input_end, limits, sink),
        }
    }
}

struct ParseCase<'a> {
    id: &'a str,
    parser: Parser,
    source: &'a str,
    input_end: InputEnd,
    limits: ParseLimits,
    expected_result: ParseResult,
    segments: Vec<RecordedSegment>,
}

impl ParseCase<'_> {
    fn with_limits(mut self, limits: ParseLimits) -> Self {
        self.limits = limits;
        self
    }
}

fn borrowed(start: usize, end: usize) -> RecordedPiece {
    RecordedPiece::Borrowed(start..end)
}

fn decoded(scalar: char, start: usize, end: usize) -> RecordedPiece {
    RecordedPiece::Decoded {
        scalar,
        source: start..end,
    }
}

fn segment(
    kind: SegmentKind,
    start: usize,
    end: usize,
    decoded_text: &str,
    pieces: Vec<RecordedPiece>,
) -> RecordedSegment {
    RecordedSegment {
        kind,
        start,
        end,
        decoded: decoded_text.to_owned(),
        pieces,
    }
}

fn cell(start: usize, end: usize, text: &str, pieces: Vec<RecordedPiece>) -> RecordedSegment {
    segment(SegmentKind::CsvCell, start, end, text, pieces)
}

fn key(start: usize, end: usize, text: &str) -> RecordedSegment {
    segment(
        SegmentKind::JsonKey,
        start,
        end,
        text,
        vec![borrowed(start, end)],
    )
}

fn string(start: usize, end: usize, text: &str) -> RecordedSegment {
    segment(
        SegmentKind::JsonString,
        start,
        end,
        text,
        vec![borrowed(start, end)],
    )
}

fn number(start: usize, end: usize, text: &str) -> RecordedSegment {
    segment(
        SegmentKind::JsonNumber,
        start,
        end,
        text,
        vec![borrowed(start, end)],
    )
}

fn value(start: usize, end: usize, text: &str, pieces: Vec<RecordedPiece>) -> RecordedSegment {
    segment(SegmentKind::DotenvValue, start, end, text, pieces)
}

fn ok_case<'a>(
    id: &'a str,
    parser: Parser,
    source: &'a str,
    input_end: InputEnd,
    segments: Vec<RecordedSegment>,
) -> ParseCase<'a> {
    ParseCase {
        id,
        parser,
        source,
        input_end,
        limits: DEFAULT_PARSE_LIMITS,
        expected_result: Ok(()),
        segments,
    }
}

fn error_case<'a>(
    id: &'a str,
    parser: Parser,
    source: &'a str,
    input_end: InputEnd,
    error: ParseError,
    segments: Vec<RecordedSegment>,
) -> ParseCase<'a> {
    ParseCase {
        id,
        parser,
        source,
        input_end,
        limits: DEFAULT_PARSE_LIMITS,
        expected_result: Err(error),
        segments,
    }
}

fn assert_parse_case(case: ParseCase<'_>) {
    let mut sink = ReferenceSink::new(case.source);
    let result = case
        .parser
        .parse(case.source, case.input_end, case.limits, &mut sink);
    assert_eq!(
        result, case.expected_result,
        "parser result mismatch case={}",
        case.id
    );
    assert_eq!(
        sink.committed(),
        case.segments.as_slice(),
        "committed segment mismatch case={}",
        case.id
    );
    assert!(
        !sink.called_after_failure(),
        "unexpected sink failure state case={}",
        case.id
    );
}

fn run_cases(cases: Vec<ParseCase<'_>>) {
    for case in cases {
        assert_parse_case(case);
    }
}

#[test]
fn t08_csv_parser_matches_reference_sink_overlay() {
    let cases = vec![
        ok_case(
            "csv_lf_rows",
            Parser::Csv,
            "a,b\nc,d",
            InputEnd::Eof,
            vec![
                cell(0, 1, "a", vec![borrowed(0, 1)]),
                cell(2, 3, "b", vec![borrowed(2, 3)]),
                cell(4, 5, "c", vec![borrowed(4, 5)]),
                cell(6, 7, "d", vec![borrowed(6, 7)]),
            ],
        ),
        ok_case(
            "csv_crlf_rows",
            Parser::Csv,
            "a,b\r\nc,d",
            InputEnd::Eof,
            vec![
                cell(0, 1, "a", vec![borrowed(0, 1)]),
                cell(2, 3, "b", vec![borrowed(2, 3)]),
                cell(5, 6, "c", vec![borrowed(5, 6)]),
                cell(7, 8, "d", vec![borrowed(7, 8)]),
            ],
        ),
        ok_case(
            "csv_empty_and_trailing_cells",
            Parser::Csv,
            "a,,b,",
            InputEnd::Eof,
            vec![
                cell(0, 1, "a", vec![borrowed(0, 1)]),
                cell(2, 2, "", vec![]),
                cell(3, 4, "b", vec![borrowed(3, 4)]),
                cell(5, 5, "", vec![]),
            ],
        ),
        ok_case(
            "csv_variable_row_widths",
            Parser::Csv,
            "a,b\nc,d,e",
            InputEnd::Eof,
            vec![
                cell(0, 1, "a", vec![borrowed(0, 1)]),
                cell(2, 3, "b", vec![borrowed(2, 3)]),
                cell(4, 5, "c", vec![borrowed(4, 5)]),
                cell(6, 7, "d", vec![borrowed(6, 7)]),
                cell(8, 9, "e", vec![borrowed(8, 9)]),
            ],
        ),
        ok_case(
            "csv_doubled_quote_mapping",
            Parser::Csv,
            "\"a\"\"b\",c",
            InputEnd::Eof,
            vec![
                cell(
                    1,
                    5,
                    "a\"b",
                    vec![borrowed(1, 2), decoded('"', 2, 4), borrowed(4, 5)],
                ),
                cell(7, 8, "c", vec![borrowed(7, 8)]),
            ],
        ),
        ok_case(
            "csv_multiline_lf",
            Parser::Csv,
            "\"a\nb\",c",
            InputEnd::Eof,
            vec![
                cell(1, 4, "a\nb", vec![borrowed(1, 4)]),
                cell(6, 7, "c", vec![borrowed(6, 7)]),
            ],
        ),
        ok_case(
            "csv_multiline_crlf",
            Parser::Csv,
            "\"a\r\nb\",c",
            InputEnd::Eof,
            vec![
                cell(1, 5, "a\r\nb", vec![borrowed(1, 5)]),
                cell(7, 8, "c", vec![borrowed(7, 8)]),
            ],
        ),
        error_case(
            "csv_junk_after_closing_quote",
            Parser::Csv,
            "ok,\"bad\"x,tail",
            InputEnd::Eof,
            ParseError::Syntax,
            vec![cell(0, 2, "ok", vec![borrowed(0, 2)])],
        ),
        error_case(
            "csv_bare_quote_in_unquoted_cell",
            Parser::Csv,
            "a,b\"c,d",
            InputEnd::Eof,
            ParseError::Syntax,
            vec![cell(0, 1, "a", vec![borrowed(0, 1)])],
        ),
        error_case(
            "csv_truncated_open_quote_discards_current_cell",
            Parser::Csv,
            "a,b\n\"c",
            InputEnd::Truncated,
            ParseError::Limit(LimitKind::FileBytes),
            vec![
                cell(0, 1, "a", vec![borrowed(0, 1)]),
                cell(2, 3, "b", vec![borrowed(2, 3)]),
            ],
        ),
        error_case(
            "csv_syntax_before_truncated_endpoint",
            Parser::Csv,
            "a,b\"c",
            InputEnd::Truncated,
            ParseError::Syntax,
            vec![cell(0, 1, "a", vec![borrowed(0, 1)])],
        ),
        error_case(
            "csv_truncated_unquoted_tail_waits_for_true_boundary",
            Parser::Csv,
            "a,b",
            InputEnd::Truncated,
            ParseError::Limit(LimitKind::FileBytes),
            vec![cell(0, 1, "a", vec![borrowed(0, 1)])],
        ),
        ok_case(
            "csv_segments_limit_exact",
            Parser::Csv,
            "a,b",
            InputEnd::Eof,
            vec![
                cell(0, 1, "a", vec![borrowed(0, 1)]),
                cell(2, 3, "b", vec![borrowed(2, 3)]),
            ],
        )
        .with_limits(ParseLimits {
            max_segments: 2,
            ..DEFAULT_PARSE_LIMITS
        }),
        error_case(
            "csv_segments_limit_below",
            Parser::Csv,
            "a,b",
            InputEnd::Eof,
            ParseError::Limit(LimitKind::Segments),
            vec![cell(0, 1, "a", vec![borrowed(0, 1)])],
        )
        .with_limits(ParseLimits {
            max_segments: 1,
            ..DEFAULT_PARSE_LIMITS
        }),
        ok_case(
            "csv_decoded_bytes_exact",
            Parser::Csv,
            "\"a\"\"b\"",
            InputEnd::Eof,
            vec![cell(
                1,
                5,
                "a\"b",
                vec![borrowed(1, 2), decoded('"', 2, 4), borrowed(4, 5)],
            )],
        )
        .with_limits(ParseLimits {
            max_decoded_bytes: 3,
            max_checkpoints: 1,
            ..DEFAULT_PARSE_LIMITS
        }),
        error_case(
            "csv_decoded_bytes_below",
            Parser::Csv,
            "\"a\"\"b\"",
            InputEnd::Eof,
            ParseError::Limit(LimitKind::DecodedBytes),
            vec![],
        )
        .with_limits(ParseLimits {
            max_decoded_bytes: 2,
            ..DEFAULT_PARSE_LIMITS
        }),
        error_case(
            "csv_checkpoints_below",
            Parser::Csv,
            "\"a\"\"b\"",
            InputEnd::Eof,
            ParseError::Limit(LimitKind::Checkpoints),
            vec![],
        )
        .with_limits(ParseLimits {
            max_checkpoints: 0,
            ..DEFAULT_PARSE_LIMITS
        }),
    ];
    run_cases(cases);
}

#[test]
fn t08_json_parser_matches_reference_sink_overlay() {
    let cases = vec![
        ok_case(
            "json_nested_values_and_literals",
            Parser::Json,
            "{\"k\":\"v\",\"arr\":[\"x\",-12.3e+4,true,null]}",
            InputEnd::Eof,
            vec![
                key(2, 3, "k"),
                string(6, 7, "v"),
                key(10, 13, "arr"),
                string(17, 18, "x"),
                number(20, 28, "-12.3e+4"),
            ],
        ),
        ok_case(
            "json_empty_string_key_and_value",
            Parser::Json,
            "{\"\":\"\"}",
            InputEnd::Eof,
            vec![
                segment(SegmentKind::JsonKey, 2, 2, "", vec![]),
                segment(SegmentKind::JsonString, 5, 5, "", vec![]),
            ],
        ),
        ok_case(
            "json_escape_and_surrogate_pair_mapping",
            Parser::Json,
            r#"{"e":"a\nb\u00e9\uD83D\uDE00"}"#,
            InputEnd::Eof,
            vec![
                key(2, 3, "e"),
                segment(
                    SegmentKind::JsonString,
                    6,
                    28,
                    "a\nb\u{00e9}\u{1F600}",
                    vec![
                        borrowed(6, 7),
                        decoded('\n', 7, 9),
                        borrowed(9, 10),
                        decoded('\u{00e9}', 10, 16),
                        decoded('\u{1F600}', 16, 28),
                    ],
                ),
            ],
        ),
        ok_case(
            "json_bom_retains_original_offsets",
            Parser::Json,
            "\u{FEFF}{\"k\":\"v\"}",
            InputEnd::Eof,
            vec![key(5, 6, "k"), string(9, 10, "v")],
        ),
        ok_case(
            "json_literals_are_validated_without_emission",
            Parser::Json,
            "[true,false,null]",
            InputEnd::Eof,
            vec![],
        ),
        error_case(
            "json_empty_input_is_malformed",
            Parser::Json,
            "",
            InputEnd::Eof,
            ParseError::Syntax,
            vec![],
        ),
        error_case(
            "json_number_commits_before_malformed_tail",
            Parser::Json,
            "[123,",
            InputEnd::Eof,
            ParseError::Syntax,
            vec![number(1, 4, "123")],
        ),
        error_case(
            "json_missing_nested_boundary_discards_number",
            Parser::Json,
            "[123",
            InputEnd::Eof,
            ParseError::Syntax,
            vec![],
        ),
        error_case(
            "json_truncated_after_comma_keeps_number",
            Parser::Json,
            "[123,",
            InputEnd::Truncated,
            ParseError::Limit(LimitKind::FileBytes),
            vec![number(1, 4, "123")],
        ),
        error_case(
            "json_truncated_without_boundary_discards_number",
            Parser::Json,
            "[123",
            InputEnd::Truncated,
            ParseError::Limit(LimitKind::FileBytes),
            vec![],
        ),
        error_case(
            "json_syntax_before_truncated_endpoint",
            Parser::Json,
            "[123,]",
            InputEnd::Truncated,
            ParseError::Syntax,
            vec![number(1, 4, "123")],
        ),
        error_case(
            "json_key_commits_after_colon_before_truncation",
            Parser::Json,
            "{\"key\":",
            InputEnd::Truncated,
            ParseError::Limit(LimitKind::FileBytes),
            vec![key(2, 5, "key")],
        ),
        error_case(
            "json_malformed_object_trailing_comma_keeps_prior_fields",
            Parser::Json,
            "{\"k\":\"v\",}",
            InputEnd::Eof,
            ParseError::Syntax,
            vec![key(2, 3, "k"), string(6, 7, "v")],
        ),
        ok_case(
            "json_depth_limit_exact",
            Parser::Json,
            "[[]]",
            InputEnd::Eof,
            vec![],
        )
        .with_limits(ParseLimits {
            max_json_depth: 2,
            ..DEFAULT_PARSE_LIMITS
        }),
        error_case(
            "json_depth_limit_below",
            Parser::Json,
            "[[]]",
            InputEnd::Eof,
            ParseError::Limit(LimitKind::JsonDepth),
            vec![],
        )
        .with_limits(ParseLimits {
            max_json_depth: 1,
            ..DEFAULT_PARSE_LIMITS
        }),
        error_case(
            "json_depth_limit_above",
            Parser::Json,
            "[[[]]]",
            InputEnd::Eof,
            ParseError::Limit(LimitKind::JsonDepth),
            vec![],
        )
        .with_limits(ParseLimits {
            max_json_depth: 2,
            ..DEFAULT_PARSE_LIMITS
        }),
        ok_case(
            "json_segments_limit_exact",
            Parser::Json,
            "{\"a\":\"1\",\"b\":\"2\"}",
            InputEnd::Eof,
            vec![
                key(2, 3, "a"),
                string(6, 7, "1"),
                key(10, 11, "b"),
                string(14, 15, "2"),
            ],
        )
        .with_limits(ParseLimits {
            max_segments: 4,
            ..DEFAULT_PARSE_LIMITS
        }),
        error_case(
            "json_segments_limit_below",
            Parser::Json,
            "{\"a\":\"1\",\"b\":\"2\"}",
            InputEnd::Eof,
            ParseError::Limit(LimitKind::Segments),
            vec![key(2, 3, "a"), string(6, 7, "1"), key(10, 11, "b")],
        )
        .with_limits(ParseLimits {
            max_segments: 3,
            ..DEFAULT_PARSE_LIMITS
        }),
        ok_case(
            "json_decoded_bytes_exact",
            Parser::Json,
            "\"abcd\"",
            InputEnd::Eof,
            vec![string(1, 5, "abcd")],
        )
        .with_limits(ParseLimits {
            max_decoded_bytes: 4,
            ..DEFAULT_PARSE_LIMITS
        }),
        error_case(
            "json_decoded_bytes_below",
            Parser::Json,
            "\"abcd\"",
            InputEnd::Eof,
            ParseError::Limit(LimitKind::DecodedBytes),
            vec![],
        )
        .with_limits(ParseLimits {
            max_decoded_bytes: 3,
            ..DEFAULT_PARSE_LIMITS
        }),
        ok_case(
            "json_checkpoints_limit_exact",
            Parser::Json,
            r#""a\nb""#,
            InputEnd::Eof,
            vec![segment(
                SegmentKind::JsonString,
                1,
                5,
                "a\nb",
                vec![borrowed(1, 2), decoded('\n', 2, 4), borrowed(4, 5)],
            )],
        )
        .with_limits(ParseLimits {
            max_checkpoints: 1,
            ..DEFAULT_PARSE_LIMITS
        }),
        error_case(
            "json_checkpoints_limit_below",
            Parser::Json,
            r#""a\nb""#,
            InputEnd::Eof,
            ParseError::Limit(LimitKind::Checkpoints),
            vec![],
        )
        .with_limits(ParseLimits {
            max_checkpoints: 0,
            ..DEFAULT_PARSE_LIMITS
        }),
    ];
    run_cases(cases);
}

#[test]
fn t08_dotenv_parser_matches_reference_sink_overlay() {
    let cases = vec![
        ok_case(
            "dotenv_basic_values_comments_export_quotes_and_empty",
            Parser::Dotenv,
            "# 12345678Z\nA=plain\nexport B=two\nC=\"quoted value\"\nD='single \\n'\nEMPTY=\n",
            InputEnd::Eof,
            vec![
                value(14, 19, "plain", vec![borrowed(14, 19)]),
                value(29, 32, "two", vec![borrowed(29, 32)]),
                value(36, 48, "quoted value", vec![borrowed(36, 48)]),
                value(53, 62, "single \\n", vec![borrowed(53, 62)]),
                value(70, 70, "", vec![]),
            ],
        ),
        ok_case(
            "dotenv_horizontal_whitespace_around_equals",
            Parser::Dotenv,
            "A = value\nB\t=\ttwo",
            InputEnd::Eof,
            vec![
                value(4, 9, "value", vec![borrowed(4, 9)]),
                value(14, 17, "two", vec![borrowed(14, 17)]),
            ],
        ),
        ok_case(
            "dotenv_crlf_and_bom_offsets",
            Parser::Dotenv,
            "\u{FEFF}A=one\r\nB=two\r\n",
            InputEnd::Eof,
            vec![
                value(5, 8, "one", vec![borrowed(5, 8)]),
                value(12, 15, "two", vec![borrowed(12, 15)]),
            ],
        ),
        ok_case(
            "dotenv_double_quote_escape_mapping",
            Parser::Dotenv,
            r#"K="a\nb\t\r\\\"c""#,
            InputEnd::Eof,
            vec![value(
                3,
                16,
                "a\nb\t\r\\\"c",
                vec![
                    borrowed(3, 4),
                    decoded('\n', 4, 6),
                    borrowed(6, 7),
                    decoded('\t', 7, 9),
                    decoded('\r', 9, 11),
                    decoded('\\', 11, 13),
                    decoded('"', 13, 15),
                    borrowed(15, 16),
                ],
            )],
        ),
        error_case(
            "dotenv_unsupported_escape_keeps_prior_value",
            Parser::Dotenv,
            "A=ok\nB=\"bad\\x\"\nC=never",
            InputEnd::Eof,
            ParseError::Syntax,
            vec![value(2, 4, "ok", vec![borrowed(2, 4)])],
        ),
        error_case(
            "dotenv_unterminated_double_quote_eof",
            Parser::Dotenv,
            "A=ok\nB=\"oops",
            InputEnd::Eof,
            ParseError::Syntax,
            vec![value(2, 4, "ok", vec![borrowed(2, 4)])],
        ),
        error_case(
            "dotenv_unterminated_single_quote_eof",
            Parser::Dotenv,
            "A=ok\nB='oops",
            InputEnd::Eof,
            ParseError::Syntax,
            vec![value(2, 4, "ok", vec![borrowed(2, 4)])],
        ),
        error_case(
            "dotenv_junk_after_closing_quote",
            Parser::Dotenv,
            "A=ok\nB=\"x\"junk\n",
            InputEnd::Eof,
            ParseError::Syntax,
            vec![value(2, 4, "ok", vec![borrowed(2, 4)])],
        ),
        error_case(
            "dotenv_truncated_quoted_tail_keeps_prior_value",
            Parser::Dotenv,
            "A=ok\nB=\"partial",
            InputEnd::Truncated,
            ParseError::Limit(LimitKind::FileBytes),
            vec![value(2, 4, "ok", vec![borrowed(2, 4)])],
        ),
        error_case(
            "dotenv_truncated_unquoted_tail_waits_for_true_boundary",
            Parser::Dotenv,
            "A=ok\nB=part",
            InputEnd::Truncated,
            ParseError::Limit(LimitKind::FileBytes),
            vec![value(2, 4, "ok", vec![borrowed(2, 4)])],
        ),
        error_case(
            "dotenv_syntax_before_truncated_endpoint",
            Parser::Dotenv,
            "A=ok\nB=\"bad\\x",
            InputEnd::Truncated,
            ParseError::Syntax,
            vec![value(2, 4, "ok", vec![borrowed(2, 4)])],
        ),
        ok_case(
            "dotenv_eof_commits_unquoted_value",
            Parser::Dotenv,
            "A=ok\nB=part",
            InputEnd::Eof,
            vec![
                value(2, 4, "ok", vec![borrowed(2, 4)]),
                value(7, 11, "part", vec![borrowed(7, 11)]),
            ],
        ),
        ok_case(
            "dotenv_empty_quoted_and_unquoted_values",
            Parser::Dotenv,
            "A=\"\"\nB=\n",
            InputEnd::Eof,
            vec![value(3, 3, "", vec![]), value(7, 7, "", vec![])],
        ),
        ok_case(
            "dotenv_key_is_not_emitted",
            Parser::Dotenv,
            "ID12345678Z=value",
            InputEnd::Eof,
            vec![value(12, 17, "value", vec![borrowed(12, 17)])],
        ),
        ok_case(
            "dotenv_segments_limit_exact",
            Parser::Dotenv,
            "A=1\nB=2",
            InputEnd::Eof,
            vec![
                value(2, 3, "1", vec![borrowed(2, 3)]),
                value(6, 7, "2", vec![borrowed(6, 7)]),
            ],
        )
        .with_limits(ParseLimits {
            max_segments: 2,
            ..DEFAULT_PARSE_LIMITS
        }),
        error_case(
            "dotenv_segments_limit_below",
            Parser::Dotenv,
            "A=1\nB=2",
            InputEnd::Eof,
            ParseError::Limit(LimitKind::Segments),
            vec![value(2, 3, "1", vec![borrowed(2, 3)])],
        )
        .with_limits(ParseLimits {
            max_segments: 1,
            ..DEFAULT_PARSE_LIMITS
        }),
        ok_case(
            "dotenv_decoded_bytes_exact",
            Parser::Dotenv,
            "A=\"a\\nb\"",
            InputEnd::Eof,
            vec![value(
                3,
                7,
                "a\nb",
                vec![borrowed(3, 4), decoded('\n', 4, 6), borrowed(6, 7)],
            )],
        )
        .with_limits(ParseLimits {
            max_decoded_bytes: 3,
            ..DEFAULT_PARSE_LIMITS
        }),
        error_case(
            "dotenv_decoded_bytes_below",
            Parser::Dotenv,
            "A=\"a\\nb\"",
            InputEnd::Eof,
            ParseError::Limit(LimitKind::DecodedBytes),
            vec![],
        )
        .with_limits(ParseLimits {
            max_decoded_bytes: 2,
            ..DEFAULT_PARSE_LIMITS
        }),
        ok_case(
            "dotenv_checkpoints_limit_exact",
            Parser::Dotenv,
            "A=\"a\\nb\"",
            InputEnd::Eof,
            vec![value(
                3,
                7,
                "a\nb",
                vec![borrowed(3, 4), decoded('\n', 4, 6), borrowed(6, 7)],
            )],
        )
        .with_limits(ParseLimits {
            max_checkpoints: 1,
            ..DEFAULT_PARSE_LIMITS
        }),
        error_case(
            "dotenv_checkpoints_limit_below",
            Parser::Dotenv,
            "A=\"a\\nb\"",
            InputEnd::Eof,
            ParseError::Limit(LimitKind::Checkpoints),
            vec![],
        )
        .with_limits(ParseLimits {
            max_checkpoints: 0,
            ..DEFAULT_PARSE_LIMITS
        }),
    ];
    run_cases(cases);
}

fn assert_injection_sweep(case_id: &str, parser: Parser, source: &str) {
    let mut normal_sink = ReferenceSink::new(source);
    let normal_result = parser.parse(
        source,
        InputEnd::Eof,
        DEFAULT_PARSE_LIMITS,
        &mut normal_sink,
    );
    assert_eq!(
        normal_result,
        Ok(()),
        "normal parse failed before injection sweep case={case_id}"
    );
    let normal_segments = normal_sink.committed().to_vec();
    let normal_events = normal_sink.events().to_vec();
    let end_calls = normal_sink.end_calls().to_vec();
    assert!(
        !normal_sink.called_after_failure(),
        "unexpected sink failure without injection case={case_id}"
    );
    for required in [
        CallbackKind::Begin,
        CallbackKind::Borrowed,
        CallbackKind::Decoded,
        CallbackKind::End,
    ] {
        assert!(
            normal_events.contains(&required),
            "rich injection case must use callback {required:?} case={case_id}"
        );
    }

    let errors = [
        ParseError::ConsumerStopped,
        ParseError::InvalidMapping,
        ParseError::Syntax,
        ParseError::Limit(LimitKind::MetadataBytes),
        ParseError::Limit(LimitKind::Allocation),
    ];

    for at_call in 1..=normal_events.len() {
        for error in errors {
            let mut sink = ReferenceSink::with_failure(source, FailureInjection { at_call, error });
            let result = parser.parse(source, InputEnd::Eof, DEFAULT_PARSE_LIMITS, &mut sink);
            assert_eq!(
                result,
                Err(error),
                "sink error was not propagated case={case_id} at_call={at_call}"
            );
            assert_eq!(
                sink.events().len(),
                at_call,
                "parser continued after sink error case={case_id} at_call={at_call}"
            );
            assert!(
                !sink.called_after_failure(),
                "parser invoked sink after failure case={case_id} at_call={at_call}"
            );
            let committed_count = end_calls
                .iter()
                .filter(|&&end_call| end_call < at_call)
                .count();
            assert_eq!(
                sink.committed(),
                &normal_segments[..committed_count],
                "committed prefix changed under sink failure case={case_id} at_call={at_call}"
            );
        }
    }
}

#[test]
fn t08_injected_sink_failures_stop_each_parser_immediately() {
    assert_injection_sweep("csv_injection", Parser::Csv, "\"a\"\"b\",c");
    assert_injection_sweep("json_injection", Parser::Json, r#"{"k":"a\n\u00e9"}"#);
    assert_injection_sweep("dotenv_injection", Parser::Dotenv, "K=\"a\\nb\"");
}
