#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::error::Error;
use std::fs;
use std::io::{self, ErrorKind, Read};

use common::TestDir;
use veilrag_extract::{
    ExtractionConfig, ExtractionOutcome, UnreadableReason, extract_file, extract_reader,
};

struct RecordingReader {
    bytes: Vec<u8>,
    position: usize,
    requests: Vec<usize>,
    delivered: usize,
}

impl RecordingReader {
    fn new(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
            position: 0,
            requests: Vec::new(),
            delivered: 0,
        }
    }
}

impl Read for RecordingReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.requests.push(output.len());
        if self.position >= self.bytes.len() {
            return Ok(0);
        }
        let count = (self.bytes.len() - self.position).min(output.len());
        output[..count].copy_from_slice(&self.bytes[self.position..self.position + count]);
        self.position += count;
        self.delivered += count;
        Ok(count)
    }
}

#[test]
fn t05_1_file_outcomes_distinguish_empty_extracted_unsupported_truncated_and_unreadable()
-> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;

    let empty = dir.write("empty.txt", b"")?;
    let outcome = extract_file(&empty, ExtractionConfig::default());
    assert_eq!(outcome, ExtractionOutcome::Empty);
    assert!(outcome.is_complete());

    let valid = dir.write("valid.txt", b"synthetic-safe-text")?;
    let outcome = extract_file(&valid, ExtractionConfig::default());
    assert_eq!(outcome.text(), Some("synthetic-safe-text"));
    assert!(outcome.is_complete());
    assert!(outcome.extracted_text().is_some());
    assert!(!outcome.is_incomplete());

    let unsupported_path = dir.write("unsupported.bin", b"SYNTHETIC_MARKER_CONTENT")?;
    let outcome = extract_file(&unsupported_path, ExtractionConfig::default());
    assert_eq!(outcome, ExtractionOutcome::Unsupported);
    assert!(outcome.is_incomplete());
    let debug = format!("{outcome:?}");
    let display = format!("{outcome}");
    assert!(!debug.contains("SYNTHETIC_MARKER_CONTENT"));
    assert!(!debug.contains("unsupported.bin"));
    assert!(!display.contains("SYNTHETIC_MARKER_CONTENT"));
    assert!(!display.contains("unsupported.bin"));

    let over_limit_path = dir.write("over.txt", b"12345")?;
    let outcome = extract_file(&over_limit_path, ExtractionConfig::new(4));
    assert_eq!(
        outcome,
        ExtractionOutcome::Truncated {
            limit: 4,
            bytes_read: 5
        }
    );
    assert!(outcome.is_incomplete());
    assert_eq!(outcome.text(), None);

    let missing_path = dir.path("SYNTHETIC_PARENT_MARKER/missing.txt");
    let outcome = extract_file(&missing_path, ExtractionConfig::default());
    assert!(matches!(
        outcome,
        ExtractionOutcome::Unreadable(UnreadableReason::Io(ErrorKind::NotFound))
    ));
    assert!(outcome.is_incomplete());
    let debug = format!("{outcome:?}");
    let display = format!("{outcome}");
    assert!(!debug.contains("SYNTHETIC_PARENT_MARKER"));
    assert!(!display.contains("SYNTHETIC_PARENT_MARKER"));

    let directory_path = dir.create_dir("directory.txt")?;
    let outcome = extract_file(&directory_path, ExtractionConfig::default());
    assert_eq!(
        outcome,
        ExtractionOutcome::Unreadable(UnreadableReason::NonRegular)
    );
    assert!(outcome.is_incomplete());

    let invalid_path = dir.write("invalid.txt", b"SYNTHETIC_PREFIX_\xFF")?;
    let outcome = extract_file(&invalid_path, ExtractionConfig::default());
    assert_eq!(
        outcome,
        ExtractionOutcome::Unreadable(UnreadableReason::InvalidUtf8)
    );
    assert!(outcome.is_incomplete());
    let debug = format!("{outcome:?}");
    assert!(!debug.contains("SYNTHETIC_PREFIX"));

    Ok(())
}

#[test]
fn t05_2_file_and_reader_limits_at_below_and_above_boundaries() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        ExtractionConfig::default().max_file_bytes(),
        10 * 1024 * 1024
    );
    let dir = TestDir::new()?;
    let config = ExtractionConfig::new(4);

    let below = dir.write("below.txt", b"abc")?;
    assert_eq!(extract_file(&below, config).text(), Some("abc"));

    let exact = dir.write("exact.txt", b"abcd")?;
    let outcome = extract_file(&exact, config);
    assert_eq!(outcome.text(), Some("abcd"));
    assert!(outcome.is_complete());

    let above = dir.write("above.txt", b"abcde")?;
    let outcome = extract_file(&above, config);
    assert_eq!(
        outcome,
        ExtractionOutcome::Truncated {
            limit: 4,
            bytes_read: 5
        }
    );
    assert_eq!(outcome.text(), None);

    let mut exact_reader = RecordingReader::new(b"abcd");
    let outcome = extract_reader(&mut exact_reader, config);
    assert_eq!(outcome.text(), Some("abcd"));
    assert_eq!(exact_reader.delivered, 4);
    assert!(exact_reader.requests.iter().all(|request| *request <= 5));

    let mut unknown_length = RecordingReader::new(&[b'z'; 128]);
    let outcome = extract_reader(&mut unknown_length, config);
    assert_eq!(
        outcome,
        ExtractionOutcome::Truncated {
            limit: 4,
            bytes_read: 5
        }
    );
    assert_eq!(unknown_length.delivered, 5);
    assert_eq!(unknown_length.requests.len(), 1);
    assert!(unknown_length.requests.iter().all(|request| *request <= 5));

    Ok(())
}

#[test]
fn t05_4_txt_extension_utf8_line_endings_bom_and_byte_offsets_are_exact()
-> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;

    let upper = dir.write("UPPER.TXT", b"upper")?;
    assert_eq!(
        extract_file(&upper, ExtractionConfig::default()).text(),
        Some("upper")
    );
    let mixed = dir.write("Mixed.TxT", b"mixed")?;
    assert_eq!(
        extract_file(&mixed, ExtractionConfig::default()).text(),
        Some("mixed")
    );
    let hidden = dir.write(".hidden.txt", b"hidden")?;
    assert_eq!(
        extract_file(&hidden, ExtractionConfig::default()).text(),
        Some("hidden")
    );

    let line_endings = b"line1\r\nline2\r\nline3\n";
    let line_path = dir.write("line-endings.txt", line_endings)?;
    let outcome = extract_file(&line_path, ExtractionConfig::default());
    let text = outcome
        .extracted_text()
        .ok_or("expected extracted line-ending text")?;
    assert_eq!(text.as_bytes(), line_endings);
    let source_offset = line_endings
        .windows(5)
        .position(|window| window == b"line2");
    assert_eq!(text.as_str().find("line2"), source_offset);
    assert_eq!(text.as_str().find("line2"), Some(7));

    let bom_bytes = b"\xEF\xBB\xBFID 12345678Z\r\n";
    let bom_path = dir.write("bom.txt", bom_bytes)?;
    let outcome = extract_file(&bom_path, ExtractionConfig::default());
    let bom_text = outcome
        .extracted_text()
        .ok_or("expected extracted BOM text")?;
    assert_eq!(bom_text.as_bytes(), bom_bytes);
    assert!(bom_text.as_bytes().starts_with(b"\xEF\xBB\xBF"));
    assert_eq!(bom_text.as_str().find("ID"), Some(3));
    assert_eq!(bom_text.len(), bom_bytes.len());

    let invalid = dir.write("invalid.txt", b"SYNTHETIC_INVALID_\xF0\x28\x8C\x28")?;
    let outcome = extract_file(&invalid, ExtractionConfig::default());
    assert_eq!(
        outcome,
        ExtractionOutcome::Unreadable(UnreadableReason::InvalidUtf8)
    );
    assert!(outcome.is_incomplete());
    assert_eq!(outcome.text(), None);

    Ok(())
}

#[test]
fn t08_4_markdown_preserves_headings_paragraphs_fenced_text_crlf_and_unicode_offsets()
-> Result<(), Box<dyn Error>> {
    let dir = TestDir::new()?;
    let markdown = "# Título 12345678Z\r\n\r\nPárrafo con Email: alice@example.com\r\n\r\n```text\r\nID 00123456S\r\n```\r\n";
    let expected = markdown.as_bytes();
    let path = dir.write("notes.md", expected)?;

    let outcome = extract_file(&path, ExtractionConfig::default());
    let text = outcome.text().ok_or("expected extracted Markdown text")?;
    assert_eq!(text.as_bytes(), expected);
    assert_eq!(text.len(), 92);
    assert!(outcome.is_complete());
    assert_eq!(text.find("# Título"), Some(0));
    assert_eq!(text.find("12345678Z"), Some(10));
    assert_eq!(text.find("Párrafo"), Some(23));
    assert_eq!(text.find("alice@example.com"), Some(43));
    assert_eq!(text.find("```text"), Some(64));
    assert_eq!(text.find("00123456S"), Some(76));
    assert_eq!(text.rfind("```"), Some(87));
    assert_eq!(fs::read(&path)?, expected);

    for name in ["UPPER.MD", "Mixed.Md", ".hidden.md"] {
        let variant = dir.write(name, b"# Heading\r\n")?;
        let outcome = extract_file(&variant, ExtractionConfig::default());
        assert_eq!(outcome.text(), Some("# Heading\r\n"));
        assert_eq!(fs::read(&variant)?, b"# Heading\r\n");
    }

    Ok(())
}

#[test]
fn t08_4_markdown_empty_invalid_utf8_and_limits_follow_txt_behavior() -> Result<(), Box<dyn Error>>
{
    let dir = TestDir::new()?;

    let empty = dir.write("empty.md", b"")?;
    let outcome = extract_file(&empty, ExtractionConfig::default());
    assert_eq!(outcome, ExtractionOutcome::Empty);
    assert!(outcome.is_complete());

    let invalid = dir.write("invalid.md", b"# Heading \xFF")?;
    let outcome = extract_file(&invalid, ExtractionConfig::default());
    assert_eq!(
        outcome,
        ExtractionOutcome::Unreadable(UnreadableReason::InvalidUtf8)
    );
    assert!(outcome.is_incomplete());
    assert_eq!(outcome.text(), None);

    let bytes = b"# Limit\r\n";
    let limited = dir.write("limited.md", bytes)?;
    let exact = extract_file(&limited, ExtractionConfig::new(bytes.len()));
    assert_eq!(exact.text(), Some("# Limit\r\n"));
    assert!(exact.is_complete());
    let truncated = extract_file(&limited, ExtractionConfig::new(bytes.len() - 1));
    assert_eq!(
        truncated,
        ExtractionOutcome::Truncated {
            limit: bytes.len() - 1,
            bytes_read: bytes.len()
        }
    );
    assert!(truncated.is_incomplete());
    assert_eq!(truncated.text(), None);
    assert_eq!(fs::read(&limited)?, bytes);

    Ok(())
}
