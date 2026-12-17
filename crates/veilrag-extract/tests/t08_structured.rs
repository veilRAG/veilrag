#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::fs;
use std::path::Path;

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
