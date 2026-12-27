#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::fs;
use std::ops::Range;
use std::path::Path;

use common::TestDir;
use veilrag_extract::{
    ExtractionConfig, ExtractionOutcome, StructuredError, StructuredFormat, StructuredLimit,
    StructuredSegment, extract_file, parse_structured,
};

const ESCAPED_JSON_SOURCE: &str = r"\u0031\u0032\u0033\u0034\u0035\u0036\u0037\u0038\u005A";

fn workspace_fixture(relative: &str) -> Result<String, Box<dyn Error>> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("failed to resolve workspace root from CARGO_MANIFEST_DIR")?;
    let bytes = fs::read(root.join(relative))?;
    assert!(
        !bytes.contains(&b'\r'),
        "acceptance fixture must use LF line endings"
    );
    Ok(String::from_utf8(bytes)?)
}

fn assert_slice(content: &str, start: usize, end: usize, expected: &str) {
    assert_eq!(
        content.get(start..end),
        Some(expected),
        "hand-derived source span mismatch at [{start}, {end})"
    );
}

#[test]
fn t08_markdown_and_csv_fixtures_keep_sections_boundaries_and_partial_tail_expectations()
-> Result<(), Box<dyn Error>> {
    let markdown = workspace_fixture("tests/corpus/t08-acceptance/markdown/coverage.md")?;
    assert_slice(&markdown, 20, 29, "12345678Z");
    assert_slice(&markdown, 51, 60, "00123456S");
    assert_slice(&markdown, 120, 129, "00000000T");
    assert!(markdown.starts_with("# Synthetic heading "));
    assert!(markdown.contains("\n\nSynthetic paragraph 00123456S with "));
    assert!(markdown.contains("```text\nfenced code 00000000T\n```\n"));
    assert!(markdown.contains("SYNTH_RAW_PRIVACY_MARKER_T08_MD"));
    assert_eq!(markdown.matches("```").count(), 2);

    let csv = workspace_fixture("tests/corpus/t08-acceptance/csv/quoted_multiline.csv")?;
    assert_slice(&csv, 43, 52, "12345678Z");
    assert_slice(&csv, 129, 138, "00123456S");
    assert!(csv.contains("\"quoted, comma field ID 12345678Z"));
    assert!(csv.contains("\"multiline field\nsecond line ID 00123456S\nthird line\""));
    assert!(csv.contains("SYNTH_RAW_PRIVACY_MARKER_T08_CSV"));
    assert_eq!(csv.matches('\n').count(), 5);

    let isolated = workspace_fixture("tests/corpus/t08-acceptance/csv/isolated_fields.csv")?;
    assert!(isolated.contains("\n12345678,Z,"));
    assert!(isolated.contains("\n00123456,S,"));
    assert!(!isolated.contains("12345678Z"));
    assert!(!isolated.contains("00123456S"));

    let malformed = workspace_fixture("tests/corpus/t08-acceptance/csv/malformed_partial.csv")?;
    assert_slice(&malformed, 5, 14, "00123456S");
    assert_slice(&malformed, 68, 77, "12345678Z");
    assert!(malformed.starts_with("keep,00123456S,\"bad "));
    assert!(malformed.contains("\"junk,12345678Z\n"));
    assert!(malformed.contains("SYNTH_RAW_PRIVACY_MARKER_T08_CSV_MALFORMED"));

    Ok(())
}

#[test]
fn t08_json_fixtures_map_keys_strings_escapes_numbers_and_isolation_to_original_offsets()
-> Result<(), Box<dyn Error>> {
    let coverage = workspace_fixture("tests/corpus/t08-acceptance/json/coverage.json")?;
    assert_slice(&coverage, 5, 14, "00123456S");
    assert_slice(&coverage, 107, 116, "00000000T");
    assert_slice(&coverage, 133, 142, "12345678Z");
    assert_slice(&coverage, 166, 220, ESCAPED_JSON_SOURCE);
    assert_slice(&coverage, 235, 244, "612345678");
    assert_eq!(ESCAPED_JSON_SOURCE.len(), 54);
    assert_eq!(ESCAPED_JSON_SOURCE.matches("\\u").count(), 9);
    assert!(coverage.contains("\"escaped\": \"ID \\u0031"));
    assert!(coverage.contains("\"number\": 612345678"));
    assert!(coverage.contains("SYNTH_RAW_PRIVACY_MARKER_T08_JSON"));

    let isolated = workspace_fixture("tests/corpus/t08-acceptance/json/isolated_fields.json")?;
    assert!(isolated.contains("\"left\": \"12345678\","));
    assert!(isolated.contains("\"right\": \"Z\","));
    assert!(isolated.contains("\"array\": [\"00123456\", \"S\"]"));
    assert!(!isolated.contains("12345678Z"));
    assert!(!isolated.contains("00123456S"));
    assert!(!isolated.contains("612345678"));

    let malformed = workspace_fixture("tests/corpus/t08-acceptance/json/malformed_partial.json")?;
    assert_slice(&malformed, 2, 11, "00123456S");
    assert!(malformed.starts_with("[\"00123456S\", "));
    assert!(malformed.ends_with(", ]\n"));
    assert!(malformed.contains("SYNTH_RAW_PRIVACY_MARKER_T08_JSON_MALFORMED"));

    let nesting = workspace_fixture("tests/corpus/t08-acceptance/json/nesting_limit.json")?;
    assert_slice(&nesting, 2, 11, "00123456S");
    assert!(nesting.starts_with("[\"00123456S\", "));
    assert_eq!(nesting.matches('[').count(), 129);
    assert_eq!(nesting.matches(']').count(), 129);

    Ok(())
}

#[test]
fn t08_dotenv_fixtures_keep_comments_quotes_variants_and_partial_tail_locations()
-> Result<(), Box<dyn Error>> {
    let literal = workspace_fixture("tests/corpus/t08-acceptance/dotenv/literal/.env")?;
    assert!(literal.starts_with("# comment 12345678Z "));
    assert_slice(&literal, 10, 19, "12345678Z");
    assert_slice(&literal, 73, 82, "00123456S");
    assert_slice(&literal, 101, 110, "00000000T");
    assert_slice(&literal, 131, 140, "99999999R");
    assert!(literal.contains("\nUNQUOTED=00123456S\n"));
    assert!(literal.contains("\nQUOTED=\"quoted ID 00000000T\"\n"));
    assert!(literal.contains("\nSINGLE='literal ID 99999999R'\n"));
    assert!(literal.contains("\nEMPTY=\n"));
    assert!(literal.contains("SYNTH_RAW_PRIVACY_MARKER_T08_DOTENV_COMMENT"));

    let variants = [
        (
            "tests/corpus/t08-acceptance/dotenv/variants/.env",
            "12345678Z",
        ),
        (
            "tests/corpus/t08-acceptance/dotenv/variants/custom.env",
            "00123456S",
        ),
        (
            "tests/corpus/t08-acceptance/dotenv/variants/.env.local",
            "00000000T",
        ),
        (
            "tests/corpus/t08-acceptance/dotenv/variants/.env.json",
            "99999999R",
        ),
    ];
    for (path, token) in variants {
        let content = workspace_fixture(path)?;
        let expected = format!("ID={token}\n");
        assert_eq!(content, expected, "dotenv variant content mismatch");
        assert_slice(&content, 3, 12, token);
    }

    let malformed = workspace_fixture("tests/corpus/t08-acceptance/dotenv/malformed/.env")?;
    assert_slice(&malformed, 5, 14, "12345678Z");
    assert_slice(&malformed, 36, 45, "00123456S");
    assert!(malformed.starts_with("GOOD=12345678Z\nBROKEN=\"unterminated "));
    assert!(malformed.ends_with("SYNTH_RAW_PRIVACY_MARKER_T08_DOTENV_MALFORMED"));
    assert_eq!(malformed.matches('"').count(), 1);
    assert!(!malformed.ends_with('\n'));

    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ObservedCell {
    text: String,
    source: Range<usize>,
    mapped: Option<Range<usize>>,
}

fn expected_cell(text: &str, start: usize, end: usize) -> ObservedCell {
    ObservedCell {
        text: text.to_owned(),
        source: start..end,
        mapped: Some(start..end),
    }
}

fn parse_csv_cells(
    source: &str,
    truncated: bool,
) -> (Result<(), StructuredError>, Vec<ObservedCell>) {
    let mut cells = Vec::new();
    let result = parse_structured(
        StructuredFormat::Csv,
        source,
        truncated,
        &mut |segment: &StructuredSegment| {
            let text = segment.as_str();
            cells.push(ObservedCell {
                text: text.to_owned(),
                source: segment.source_range(),
                mapped: segment.map_range(0..text.len()),
            });
            Ok(())
        },
    );
    (result, cells)
}

fn assert_csv_cells(source: &str, observed: &[ObservedCell], expected: &[ObservedCell]) {
    assert_eq!(
        observed, expected,
        "committed CSV cells or original byte maps mismatch"
    );
    for cell in observed {
        assert_eq!(
            source.get(cell.source.clone()),
            Some(cell.text.as_str()),
            "original byte range must slice to the decoded cell"
        );
        assert_eq!(
            cell.mapped.as_ref(),
            Some(&cell.source),
            "whole-cell decoded range must map to its original source range"
        );
    }
}

#[test]
fn t08_csv_unquoted_bare_cr_at_true_eof_is_syntax_and_keeps_prior_cells()
-> Result<(), Box<dyn Error>> {
    let cases = [
        ("ok,tail\r", vec![expected_cell("ok", 0, 2)]),
        (
            "Café 😀,ok,tail\r",
            vec![expected_cell("Café 😀", 0, 10), expected_cell("ok", 11, 13)],
        ),
    ];
    for (source, expected) in cases {
        let (result, observed) = parse_csv_cells(source, false);
        assert_eq!(
            result,
            Err(StructuredError::Syntax),
            "unquoted bare CR at true EOF must be a syntax error"
        );
        assert_csv_cells(source, &observed, &expected);
    }
    Ok(())
}

#[test]
fn t08_csv_unquoted_bare_cr_before_non_lf_is_syntax() -> Result<(), Box<dyn Error>> {
    let source = "ok,tail\rnext";
    let (result, observed) = parse_csv_cells(source, false);
    assert_eq!(
        result,
        Err(StructuredError::Syntax),
        "unquoted bare CR before a non-LF byte must be a syntax error"
    );
    assert_csv_cells(source, &observed, &[expected_cell("ok", 0, 2)]);
    Ok(())
}

#[test]
fn t08_csv_truncated_unquoted_bare_cr_with_successor_is_syntax() -> Result<(), Box<dyn Error>> {
    let source = "Café 😀,ok,tail\rnext";
    let (result, observed) = parse_csv_cells(source, true);
    assert_eq!(
        result,
        Err(StructuredError::Syntax),
        "established bare CR syntax must take precedence over truncation"
    );
    assert_csv_cells(
        source,
        &observed,
        &[expected_cell("Café 😀", 0, 10), expected_cell("ok", 11, 13)],
    );
    Ok(())
}

#[test]
fn t08_csv_truncated_unquoted_bare_cr_at_cutoff_is_file_bytes_limit() -> Result<(), Box<dyn Error>>
{
    let cutoff_cases = [
        ("ok,tail\r", vec![expected_cell("ok", 0, 2)]),
        (
            "Café 😀,ok,tail\r",
            vec![expected_cell("Café 😀", 0, 10), expected_cell("ok", 11, 13)],
        ),
    ];
    for (source, expected) in cutoff_cases {
        let (result, observed) = parse_csv_cells(source, true);
        assert_eq!(
            result,
            Err(StructuredError::Limit(StructuredLimit::FileBytes)),
            "a trailing CR at the truncation cutoff could still be followed by LF"
        );
        assert_csv_cells(source, &observed, &expected);
    }

    let source = "Café 😀,ok,tail\r\n";
    let (result, observed) = parse_csv_cells(source, true);
    assert_eq!(
        result,
        Err(StructuredError::Limit(StructuredLimit::FileBytes))
    );
    assert_csv_cells(
        source,
        &observed,
        &[
            expected_cell("Café 😀", 0, 10),
            expected_cell("ok", 11, 13),
            expected_cell("tail", 14, 18),
        ],
    );
    Ok(())
}

#[test]
fn t08_csv_lf_crlf_and_quoted_cr_controls_preserve_unicode_byte_maps() -> Result<(), Box<dyn Error>>
{
    let cases = [
        (
            "Café 😀,ok\nnext,row",
            vec![
                expected_cell("Café 😀", 0, 10),
                expected_cell("ok", 11, 13),
                expected_cell("next", 14, 18),
                expected_cell("row", 19, 22),
            ],
        ),
        (
            "Café 😀,ok\r\nnext,row",
            vec![
                expected_cell("Café 😀", 0, 10),
                expected_cell("ok", 11, 13),
                expected_cell("next", 15, 19),
                expected_cell("row", 20, 23),
            ],
        ),
        (
            "Café 😀,\"a\rb\nc\r\nd\",tail\r\n",
            vec![
                expected_cell("Café 😀", 0, 10),
                expected_cell("a\rb\nc\r\nd", 12, 20),
                expected_cell("tail", 22, 26),
            ],
        ),
    ];
    for (source, expected) in cases {
        let (result, observed) = parse_csv_cells(source, false);
        assert_eq!(
            result,
            Ok(()),
            "LF, CRLF and embedded quoted CR controls must remain valid"
        );
        assert_csv_cells(source, &observed, &expected);
    }
    Ok(())
}

#[test]
fn t08_csv_extraction_prefix_cut_immediately_after_bare_cr_reports_file_bytes_limit()
-> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    let bytes: &[u8] = b"ok,tail\rnext\n";
    let path = dir.write("bare_cr_cutoff.csv", bytes)?;
    let outcome = extract_file(&path, ExtractionConfig::new(8));
    let (text, format, limit, bytes_read) = match &outcome {
        ExtractionOutcome::StructuredPrefix {
            text,
            format,
            limit,
            bytes_read,
        } => (text, format, limit, bytes_read),
        other => return Err(format!("expected StructuredPrefix, got {other}").into()),
    };
    assert_eq!(*format, StructuredFormat::Csv);
    assert_eq!(*limit, 8);
    assert_eq!(*bytes_read, 9);
    assert_eq!(text.as_str(), "ok,tail\r");
    assert_eq!(text.as_bytes(), b"ok,tail\r");
    assert!(outcome.is_incomplete());
    assert_eq!(outcome.text(), None);

    let (result, observed) = parse_csv_cells(text.as_str(), true);
    assert_eq!(
        result,
        Err(StructuredError::Limit(StructuredLimit::FileBytes))
    );
    assert_csv_cells(text.as_str(), &observed, &[expected_cell("ok", 0, 2)]);
    assert_eq!(fs::read(&path)?, bytes);
    Ok(())
}

#[test]
fn t08_csv_extraction_prefix_with_bare_cr_successor_reports_syntax() -> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    let bytes: &[u8] = b"ok,tail\rnext\n";
    let path = dir.write("bare_cr_successor.csv", bytes)?;
    let outcome = extract_file(&path, ExtractionConfig::new(9));
    let text = match &outcome {
        ExtractionOutcome::StructuredPrefix {
            text,
            format,
            limit,
            bytes_read,
        } => {
            assert_eq!(*format, StructuredFormat::Csv);
            assert_eq!(*limit, 9);
            assert_eq!(*bytes_read, 10);
            text
        }
        other => return Err(format!("expected StructuredPrefix, got {other}").into()),
    };
    assert_eq!(text.as_str(), "ok,tail\rn");
    assert_eq!(text.as_bytes(), b"ok,tail\rn");
    assert!(outcome.is_incomplete());
    assert_eq!(outcome.text(), None);

    let (result, observed) = parse_csv_cells(text.as_str(), true);
    assert_eq!(result, Err(StructuredError::Syntax));
    assert_csv_cells(text.as_str(), &observed, &[expected_cell("ok", 0, 2)]);
    assert_eq!(fs::read(&path)?, bytes);
    Ok(())
}
