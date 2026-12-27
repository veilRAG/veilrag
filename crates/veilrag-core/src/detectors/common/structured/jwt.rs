//! Bounded syntactic detector for three-segment unpadded JWT shapes.

use super::is_ascii_token_word_byte;
use crate::detector::{Detector, ScanContext, ScanStop};
use crate::finding::{DetectorId, Severity};

/// Maximum inclusive length in UTF-8 bytes for a complete JWT candidate (8 KiB).
const JWT_MAX_LEN: usize = 8 * 1024;

/// Required case-sensitive header prefix for JWT candidates.
const JWT_HEADER_PREFIX: &[u8] = b"eyJ";

/// Detector for syntactically valid three-segment unpadded JWT shapes.
///
/// Matches three nonempty ASCII base64url segments separated by exactly two `.`
/// characters, with the header beginning `eyJ`, no `=` padding, no segment of
/// length `1 mod 4`, total length at most 8,192 bytes, and ASCII token
/// boundaries excluding adjacent `.` and `=`. Never decodes segments or
/// validates against any service.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct JwtDetector;

impl JwtDetector {
    /// Canonical identifier for the JWT detector.
    pub const ID: DetectorId = crate::detector_id!("secret_jwt");

    /// Default severity assigned to JWT findings.
    pub const SEVERITY: Severity = Severity::High;
}

impl Detector for JwtDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        let bytes = input.as_bytes();
        let mut index = 0;

        while index < bytes.len() {
            if !is_jwt_run_byte(bytes[index]) {
                index += 1;
                continue;
            }

            let start = index;
            // The byte preceding a maximal `is_jwt_run_byte` run (if any) is
            // guaranteed not to be an ASCII word byte, `.`, or `=`, so `start`
            // satisfies the left boundary rule.
            if bytes[start..].starts_with(JWT_HEADER_PREFIX) {
                ctx.record_candidate()?;
                let (end, valid) = consume_and_validate_jwt_run(bytes, start);
                if valid {
                    ctx.emit_range(start, end)?;
                }
                index = end;
            } else {
                while index < bytes.len() && is_jwt_run_byte(bytes[index]) {
                    index += 1;
                }
            }
        }

        Ok(())
    }
}

/// Returns whether `byte` belongs to a maximal JWT token run.
///
/// This byte set equals the union of base64url characters, `.`, and `=`, which
/// is also the exact set of bytes forbidden immediately adjacent to a valid JWT.
#[inline]
const fn is_jwt_run_byte(byte: u8) -> bool {
    is_ascii_token_word_byte(byte) || byte == b'.' || byte == b'='
}

/// Consumes the maximal JWT-character run starting at `start` (which already
/// begins with `eyJ`) and returns `(end, is_valid)`.
fn consume_and_validate_jwt_run(bytes: &[u8], start: usize) -> (usize, bool) {
    let mut index = start;
    let mut valid = true;
    let mut dot_count = 0u8;
    let mut segment_len = 0usize;

    while index < bytes.len() && is_jwt_run_byte(bytes[index]) {
        let byte = bytes[index];
        if byte == b'.' {
            if segment_len == 0 || segment_len % 4 == 1 || dot_count >= 2 {
                valid = false;
            }
            dot_count = dot_count.saturating_add(1);
            segment_len = 0;
        } else if byte == b'=' {
            valid = false;
        } else {
            segment_len += 1;
        }
        index += 1;
    }

    let end = index;
    if dot_count != 2 || segment_len == 0 || segment_len % 4 == 1 || end - start > JWT_MAX_LEN {
        valid = false;
    }

    (end, valid)
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::{JWT_MAX_LEN, JwtDetector};
    use crate::{IncompleteReason, ScanBudget, ScanStatus, Scanner};

    fn scan_jwt(input: &str) -> Result<Vec<(usize, usize)>, Box<dyn Error>> {
        let scanner = Scanner::builder().register(JwtDetector).build()?;
        let report = scanner.scan(input)?;
        assert_eq!(report.status(), ScanStatus::Complete);
        Ok(report
            .findings()
            .iter()
            .map(|f| (f.span().start(), f.span().end()))
            .collect())
    }

    #[test]
    fn jwt_exact_length_boundaries() -> Result<(), Box<dyn Error>> {
        let len_8191 = format!("eyJ.AAA.{}", "A".repeat(8183));
        assert_eq!(len_8191.len(), JWT_MAX_LEN - 1);
        assert_eq!(scan_jwt(&len_8191)?, vec![(0, 8191)], "case=jwt_8191");

        let len_8192 = format!("eyJ.AAA.{}", "A".repeat(8184));
        assert_eq!(len_8192.len(), JWT_MAX_LEN);
        assert_eq!(scan_jwt(&len_8192)?, vec![(0, 8192)], "case=jwt_8192");

        let len_8193 = format!("eyJA.AAA.{}", "A".repeat(8184));
        assert_eq!(len_8193.len(), JWT_MAX_LEN + 1);
        assert!(scan_jwt(&len_8193)?.is_empty(), "case=jwt_8193");
        Ok(())
    }

    #[test]
    fn jwt_rejects_malformed_segments_padding_and_adjacent_delimiters() -> Result<(), Box<dyn Error>>
    {
        let cases = [
            ("missing_two", "eyJ"),
            ("missing_one", "eyJ.AAA"),
            ("extra_segment", "eyJ.AAA.BBB.CCC"),
            ("empty_mid", "eyJ..BBB"),
            ("empty_tail", "eyJ.AAA."),
            ("leading_dot", ".eyJ.AAA.BBB"),
            ("leading_eq", "=eyJ.AAA.BBB"),
            ("trailing_eq", "eyJ.AAA.BBB="),
            ("internal_eq", "eyJ.AAA=.BBB"),
            ("seg0_1mod4", "eyJAA.AAA.BBB"),
            ("seg1_1mod4", "eyJ.A.BBB"),
            ("seg2_1mod4", "eyJ.AAA.BBBBB"),
            ("wrong_case", "eyj.AAA.BBB"),
            ("word_left", "xeyJ.AAA.BBB"),
            ("nested_after_dot", "eyJ.AAA.eyJ.BBB.CCC"),
            ("nested_after_eq", "eyJ.AAA=eyJ.BBB.CCC"),
        ];

        for (case_id, input) in cases {
            assert!(scan_jwt(input)?.is_empty(), "case={case_id}");
        }
        Ok(())
    }

    #[test]
    fn jwt_charges_boundary_qualified_prefix_and_stops_on_budget() -> Result<(), Box<dyn Error>> {
        let input = "eyJ.bad eyJ.AAA.BBB";
        let scanner = Scanner::builder()
            .with_budget(ScanBudget::new(1, 10))
            .register(JwtDetector)
            .build()?;
        let report = scanner.scan(input)?;
        assert_eq!(
            report.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(report.candidates_evaluated(), 1);
        assert!(report.findings().is_empty());
        Ok(())
    }
}
