//! Bounded syntactic detector for exact line-anchored private PEM blocks.

use crate::detector::{Detector, ScanContext, ScanStop};
use crate::finding::{DetectorId, Severity};

/// Maximum inclusive length in UTF-8 bytes for a complete PEM block (16 KiB).
const PEM_MAX_LEN: usize = 16 * 1024;

/// Supported case-sensitive private key PEM labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PemLabel {
    Pkcs8,
    EncryptedPkcs8,
    Rsa,
    Ec,
    OpenSsh,
}

/// Detector for exact line-anchored private PEM blocks.
///
/// Accepts only `PRIVATE KEY`, `ENCRYPTED PRIVATE KEY`, `RSA PRIVATE KEY`,
/// `EC PRIVATE KEY`, and `OPENSSH PRIVATE KEY` markers with exact line anchors,
/// LF/CRLF line endings (no lone CR), a nonempty standard-base64 body with no
/// PEM headers or blank lines, optional `=` padding only in the final 1–2
/// positions of the final body line, total body length a positive multiple of
/// 4, and complete block length (excluding the closing newline) at most 16,384
/// bytes. Never decodes key material.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PemPrivateKeyDetector;

impl PemPrivateKeyDetector {
    /// Canonical identifier for the private PEM key detector.
    pub const ID: DetectorId = crate::detector_id!("secret_pem_private_key");

    /// Default severity assigned to private PEM key findings.
    pub const SEVERITY: Severity = Severity::Critical;
}

impl Detector for PemPrivateKeyDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        let bytes = input.as_bytes();
        let mut lines = LineIter::new(bytes);

        while let Some(open_line) = lines.next() {
            let Some(outer_label) = parse_supported_begin(open_line.content(bytes)) else {
                continue;
            };

            ctx.record_candidate()?;

            let block_start = open_line.start;
            let mut depth = 1usize;
            let mut valid = true;
            let mut body_bytes = 0usize;
            let mut seen_padding = false;

            while depth > 0 {
                let Some(line) = lines.next() else {
                    // Unclosed outer block suppresses any nested content through EOF.
                    break;
                };
                let content = line.content(bytes);

                if parse_supported_begin(content).is_some() {
                    valid = false;
                    depth = depth.saturating_add(1);
                    continue;
                }

                if let Some(end_label) = parse_supported_end(content) {
                    if depth == 1 {
                        if end_label != outer_label {
                            valid = false;
                        }
                        depth = 0;

                        let block_end = line.content_end;
                        if valid
                            && body_bytes > 0
                            && body_bytes.is_multiple_of(4)
                            && block_end - block_start <= PEM_MAX_LEN
                        {
                            ctx.emit_range(block_start, block_end)?;
                        }
                    } else {
                        // Nested block is already invalid; close the inner level.
                        valid = false;
                        depth -= 1;
                    }
                    continue;
                }

                if valid {
                    if line.content_end - block_start > PEM_MAX_LEN
                        || !validate_base64_body_line(content, &mut seen_padding)
                    {
                        valid = false;
                    } else {
                        body_bytes += content.len();
                    }
                }
            }
        }

        Ok(())
    }
}

/// A single line delimited strictly by LF (`\n`) or CRLF (`\r\n`), or EOF.
///
/// Lone CR bytes remain inside `start..content_end` and are not treated as
/// line endings.
#[derive(Debug, Clone, Copy)]
struct Line {
    start: usize,
    content_end: usize,
}

impl Line {
    #[inline]
    fn content(self, bytes: &[u8]) -> &[u8] {
        &bytes[self.start..self.content_end]
    }
}

/// Zero-allocation line iterator over UTF-8 bytes honoring only LF and CRLF.
struct LineIter<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> LineIter<'a> {
    #[inline]
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
}

impl Iterator for LineIter<'_> {
    type Item = Line;

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.bytes.len() {
            return None;
        }

        let start = self.pos;
        let rest = &self.bytes[start..];
        if let Some(rel_lf) = rest.iter().position(|&b| b == b'\n') {
            let lf_pos = start + rel_lf;
            let content_end = if lf_pos > start && self.bytes[lf_pos - 1] == b'\r' {
                lf_pos - 1
            } else {
                lf_pos
            };
            self.pos = lf_pos + 1;
            Some(Line { start, content_end })
        } else {
            let content_end = self.bytes.len();
            self.pos = content_end;
            Some(Line { start, content_end })
        }
    }
}

fn parse_supported_begin(line: &[u8]) -> Option<PemLabel> {
    match line {
        b"-----BEGIN PRIVATE KEY-----" => Some(PemLabel::Pkcs8),
        b"-----BEGIN ENCRYPTED PRIVATE KEY-----" => Some(PemLabel::EncryptedPkcs8),
        b"-----BEGIN RSA PRIVATE KEY-----" => Some(PemLabel::Rsa),
        b"-----BEGIN EC PRIVATE KEY-----" => Some(PemLabel::Ec),
        b"-----BEGIN OPENSSH PRIVATE KEY-----" => Some(PemLabel::OpenSsh),
        _ => None,
    }
}

fn parse_supported_end(line: &[u8]) -> Option<PemLabel> {
    match line {
        b"-----END PRIVATE KEY-----" => Some(PemLabel::Pkcs8),
        b"-----END ENCRYPTED PRIVATE KEY-----" => Some(PemLabel::EncryptedPkcs8),
        b"-----END RSA PRIVATE KEY-----" => Some(PemLabel::Rsa),
        b"-----END EC PRIVATE KEY-----" => Some(PemLabel::Ec),
        b"-----END OPENSSH PRIVATE KEY-----" => Some(PemLabel::OpenSsh),
        _ => None,
    }
}

#[inline]
const fn is_standard_base64_data_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'+' || byte == b'/'
}

/// Validates a single PEM body line.
///
/// Rejects empty lines, any line after a prior line contained `=` padding,
/// non-base64 bytes, `=` before data bytes, and more than two `=` bytes.
fn validate_base64_body_line(line: &[u8], seen_padding: &mut bool) -> bool {
    if line.is_empty() || *seen_padding {
        return false;
    }

    let mut padding_count = 0usize;
    for &byte in line {
        if byte == b'=' {
            padding_count += 1;
            if padding_count > 2 {
                return false;
            }
        } else if padding_count == 0 && is_standard_base64_data_byte(byte) {
            // Valid standard base64 data byte prior to any trailing padding.
        } else {
            return false;
        }
    }

    if padding_count > 0 {
        *seen_padding = true;
    }
    true
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::{PEM_MAX_LEN, PemPrivateKeyDetector};
    use crate::{ScanStatus, Scanner};

    type ScanOutcome = (Vec<(usize, usize)>, usize);

    fn scan_pem(input: &str) -> Result<ScanOutcome, Box<dyn Error>> {
        let scanner = Scanner::builder().register(PemPrivateKeyDetector).build()?;
        let report = scanner.scan(input)?;
        assert_eq!(report.status(), ScanStatus::Complete);
        let spans = report
            .findings()
            .iter()
            .map(|f| (f.span().start(), f.span().end()))
            .collect();
        Ok((spans, report.candidates_evaluated()))
    }

    #[test]
    fn pem_exact_size_boundaries() -> Result<(), Box<dyn Error>> {
        let begin = "-----BEGIN PRIVATE KEY-----";
        let end = "-----END PRIVATE KEY-----";
        let body = "A".repeat(16_328);

        let exact_16384 = format!("{begin}\r\n{body}\r\n{end}");
        assert_eq!(exact_16384.len(), PEM_MAX_LEN);
        let (spans, candidates) = scan_pem(&exact_16384)?;
        assert_eq!(spans, vec![(0, 16_384)], "case=pem_16384");
        assert_eq!(candidates, 1, "case=pem_16384_candidates");

        let exact_16383 = format!("{begin}\n{body}\r\n{end}");
        assert_eq!(exact_16383.len(), PEM_MAX_LEN - 1);
        let (spans, _) = scan_pem(&exact_16383)?;
        assert_eq!(spans, vec![(0, 16_383)], "case=pem_16383");

        let over_16385 = format!("{begin}\r\nAAAA\n{}\r\n{end}", "A".repeat(16_324));
        assert_eq!(over_16385.len(), PEM_MAX_LEN + 1);
        let (spans, candidates) = scan_pem(&over_16385)?;
        assert!(spans.is_empty(), "case=pem_16385");
        assert_eq!(candidates, 1, "case=pem_16385_candidates");
        Ok(())
    }

    #[test]
    fn pem_frozen_nested_suppression_emits_only_following_ec() -> Result<(), Box<dyn Error>> {
        let prefix = "\
-----BEGIN PRIVATE KEY-----\n\
-----BEGIN RSA PRIVATE KEY-----\n\
QQ==\n\
-----END RSA PRIVATE KEY-----\n\
-----END PRIVATE KEY-----\n";
        let ec = "\
-----BEGIN EC PRIVATE KEY-----\n\
QQ==\n\
-----END EC PRIVATE KEY-----";
        let input = format!("{prefix}{ec}\n");
        let (spans, candidates) = scan_pem(&input)?;
        assert_eq!(spans, vec![(prefix.len(), prefix.len() + ec.len())]);
        assert_eq!(candidates, 2);
        Ok(())
    }

    #[test]
    fn pem_unclosed_outer_suppresses_nested_through_eof() -> Result<(), Box<dyn Error>> {
        let input = "\
-----BEGIN PRIVATE KEY-----\n\
-----BEGIN RSA PRIVATE KEY-----\n\
QQ==\n\
-----END RSA PRIVATE KEY-----\n\
-----BEGIN EC PRIVATE KEY-----\n\
QQ==\n\
-----END EC PRIVATE KEY-----\n";
        let (spans, candidates) = scan_pem(input)?;
        assert!(spans.is_empty(), "case=unclosed_outer");
        assert_eq!(candidates, 1, "case=unclosed_outer_candidates");
        Ok(())
    }
}
