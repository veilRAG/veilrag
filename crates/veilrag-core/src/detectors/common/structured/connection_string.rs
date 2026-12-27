//! Bounded syntactic detector for credential-bearing connection strings.

use super::is_ascii_token_word_byte;
use crate::detector::{Detector, ScanContext, ScanStop};
use crate::finding::{DetectorId, Severity};

/// Maximum inclusive length in UTF-8 bytes for a complete connection string (2 KiB).
const CONNECTION_STRING_MAX_LEN: usize = 2 * 1024;

/// Detector for single-line ASCII connection strings containing embedded credentials.
///
/// Supports `postgres`, `postgresql`, `mysql`, `mongodb`, `mongodb+srv`,
/// `redis`, and `rediss` followed by `://`, an authority with `username:password@host`
/// (and optional 1–5 digit port), and ordered optional path, query, and
/// fragment components. Validates percent escapes syntactically without
/// decoding or contacting any service.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionStringDetector;

impl ConnectionStringDetector {
    /// Canonical identifier for the connection string detector.
    pub const ID: DetectorId = crate::detector_id!("secret_connection_string");

    /// Default severity assigned to connection string findings.
    pub const SEVERITY: Severity = Severity::Critical;
}

impl Detector for ConnectionStringDetector {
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
            if !matches!(bytes[index], b'p' | b'm' | b'r') {
                index += 1;
                continue;
            }

            if index > 0 && is_ascii_token_word_byte(bytes[index - 1]) {
                index += 1;
                continue;
            }

            let Some(scheme_prefix_len) = match_scheme_prefix(&bytes[index..]) else {
                index += 1;
                continue;
            };

            ctx.record_candidate()?;

            let start = index;
            let mut end = start + scheme_prefix_len;
            while end < bytes.len() && is_uri_token_byte(bytes[end]) {
                end += 1;
            }

            // Every forbidden right-boundary byte (`A-Za-z0-9_-`) is in
            // `is_uri_token_byte`, so `end` automatically satisfies the right
            // token boundary. Consume the entire maximal token and resume at
            // the first disallowed byte regardless of validity or length.
            if validate_connection_string(&bytes[start..end], scheme_prefix_len) {
                ctx.emit_range(start, end)?;
            }

            index = end;
        }

        Ok(())
    }
}

/// Returns the byte length of `<scheme>://` if `slice` starts with one of the
/// seven exact case-sensitive supported schemes immediately followed by `://`.
fn match_scheme_prefix(slice: &[u8]) -> Option<usize> {
    const SCHEMES: &[&[u8]] = &[
        b"postgresql://",
        b"postgres://",
        b"mysql://",
        b"mongodb+srv://",
        b"mongodb://",
        b"rediss://",
        b"redis://",
    ];

    for scheme in SCHEMES {
        if slice.starts_with(scheme) {
            return Some(scheme.len());
        }
    }
    None
}

/// Returns whether `byte` belongs to the maximal connection-string token
/// alphabet after the scheme: ASCII alphanumerics plus `-._~/:?#@&=+%`.
#[inline]
const fn is_uri_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'/'
                | b':'
                | b'?'
                | b'#'
                | b'@'
                | b'&'
                | b'='
                | b'+'
                | b'%'
        )
}

/// Validates a complete maximal connection-string candidate whose prefix
/// `token[..scheme_prefix_len]` is already a supported `<scheme>://`.
fn validate_connection_string(token: &[u8], scheme_prefix_len: usize) -> bool {
    if token.len() > CONNECTION_STRING_MAX_LEN {
        return false;
    }

    let rest = &token[scheme_prefix_len..];
    let authority_end = rest
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());

    let authority = &rest[..authority_end];
    let suffix = &rest[authority_end..];

    validate_authority(authority) && validate_suffix(suffix)
}

fn validate_authority(authority: &[u8]) -> bool {
    let Some(at_pos) = authority.iter().position(|&b| b == b'@') else {
        return false;
    };
    let userinfo = &authority[..at_pos];
    let hostport = &authority[at_pos + 1..];

    validate_userinfo(userinfo) && validate_hostport(hostport)
}

fn validate_userinfo(userinfo: &[u8]) -> bool {
    let Some(colon_pos) = userinfo.iter().position(|&b| b == b':') else {
        return false;
    };
    let username = &userinfo[..colon_pos];
    let password = &userinfo[colon_pos + 1..];

    !username.is_empty()
        && !password.is_empty()
        && validate_userinfo_part(username)
        && validate_userinfo_part(password)
}

/// Validates username or password bytes: ASCII alphanumerics, `-._~`, and
/// valid `%HH` escapes only. Rejects raw `:`, `@`, and all other bytes.
fn validate_userinfo_part(bytes: &[u8]) -> bool {
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            if !has_valid_percent_escape(bytes, index) {
                return false;
            }
            index += 3;
        } else if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            index += 1;
        } else {
            return false;
        }
    }
    true
}

/// Validates `host[:port]` where `host` is nonempty ASCII `[A-Za-z0-9.-]+`
/// and optional `port` is 1–5 ASCII decimal digits.
fn validate_hostport(hostport: &[u8]) -> bool {
    let (host, port) = match hostport.iter().position(|&b| b == b':') {
        Some(colon_pos) => (&hostport[..colon_pos], Some(&hostport[colon_pos + 1..])),
        None => (hostport, None),
    };

    if host.is_empty()
        || !host
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return false;
    }

    if let Some(port_bytes) = port
        && (!(1..=5).contains(&port_bytes.len()) || !port_bytes.iter().all(u8::is_ascii_digit))
    {
        return false;
    }

    true
}

/// Validates the ordered optional suffix: `[path][?query][#fragment]`.
fn validate_suffix(mut rem: &[u8]) -> bool {
    if rem.starts_with(b"/") {
        let path_end = rem
            .iter()
            .position(|&b| matches!(b, b'?' | b'#'))
            .unwrap_or(rem.len());
        if !validate_component_bytes(&rem[..path_end], false) {
            return false;
        }
        rem = &rem[path_end..];
    }

    if let Some(after_q) = rem.strip_prefix(b"?") {
        let query_end = after_q
            .iter()
            .position(|&b| b == b'#')
            .unwrap_or(after_q.len());
        if !validate_component_bytes(&after_q[..query_end], true) {
            return false;
        }
        rem = &after_q[query_end..];
    }

    if let Some(after_hash) = rem.strip_prefix(b"#") {
        if !validate_component_bytes(after_hash, true) {
            return false;
        }
        rem = b"";
    }

    rem.is_empty()
}

/// Validates bytes within path, query, or fragment components.
///
/// Admits ASCII alphanumerics, `-._~/:@&=+`, valid `%HH` escapes, and `?` when
/// `allow_question` is `true` (query and fragment). Rejects raw `#` and any
/// malformed `%` escape.
fn validate_component_bytes(bytes: &[u8], allow_question: bool) -> bool {
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            if !has_valid_percent_escape(bytes, index) {
                return false;
            }
            index += 3;
        } else if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'.' | b'_' | b'~' | b'/' | b':' | b'@' | b'&' | b'=' | b'+'
            )
            || (allow_question && byte == b'?')
        {
            index += 1;
        } else {
            return false;
        }
    }
    true
}

#[inline]
fn has_valid_percent_escape(bytes: &[u8], index: usize) -> bool {
    matches!(
        bytes.get(index + 1..index + 3),
        Some([hi, lo]) if hi.is_ascii_hexdigit() && lo.is_ascii_hexdigit()
    )
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::{CONNECTION_STRING_MAX_LEN, ConnectionStringDetector};
    use crate::{ScanStatus, Scanner};

    type ScanOutcome = (Vec<(usize, usize)>, usize);

    fn scan_uri(input: &str) -> Result<ScanOutcome, Box<dyn Error>> {
        let scanner = Scanner::builder()
            .register(ConnectionStringDetector)
            .build()?;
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
    fn connection_string_length_boundaries() -> Result<(), Box<dyn Error>> {
        let base = "redis://u:p@h/";
        let len_2047 = format!("{base}{}", "A".repeat(2047 - base.len()));
        let len_2048 = format!("{base}{}", "A".repeat(2048 - base.len()));
        let len_2049 = format!("{base}{}", "A".repeat(2049 - base.len()));

        assert_eq!(len_2047.len(), CONNECTION_STRING_MAX_LEN - 1);
        assert_eq!(len_2048.len(), CONNECTION_STRING_MAX_LEN);
        assert_eq!(len_2049.len(), CONNECTION_STRING_MAX_LEN + 1);

        assert_eq!(scan_uri(&len_2047)?.0, vec![(0, 2047)], "case=uri_2047");
        assert_eq!(scan_uri(&len_2048)?.0, vec![(0, 2048)], "case=uri_2048");
        let (spans, candidates) = scan_uri(&len_2049)?;
        assert!(spans.is_empty(), "case=uri_2049");
        assert_eq!(candidates, 1, "case=uri_2049_candidates");
        Ok(())
    }

    #[test]
    fn connection_string_consumes_maximal_token_and_resumes_at_delimiter()
    -> Result<(), Box<dyn Error>> {
        let (spans, candidates) = scan_uri("redis://bad/redis://u:p@h")?;
        assert!(spans.is_empty(), "case=nested_same_run");
        assert_eq!(candidates, 1, "case=nested_same_run_candidates");

        let (spans, candidates) = scan_uri("redis://bad,redis://u:p@h")?;
        assert_eq!(spans, vec![(12, 25)], "case=comma_resume");
        assert_eq!(candidates, 2, "case=comma_resume_candidates");

        let (spans, candidates) = scan_uri("redis://bad redis://u:p@h")?;
        assert_eq!(spans, vec![(12, 25)], "case=space_resume");
        assert_eq!(candidates, 2, "case=space_resume_candidates");
        Ok(())
    }
}
