//! IBAN syntactic normalization, country lengths and ISO 7064 mod-97 validation.
//!
//! Candidate discovery and [`normalize_iban`] perform syntactic validation
//! only (country code, check-digit shape, ASCII alphanumeric BBAN and exact
//! country length), preserving the original span across separators. Checksum
//! validation and reporting are provided by [`iban_mod97_is_valid`] and
//! [`IbanDetector`].

use std::fmt;

use crate::detector::{Detector, ScanContext, ScanStop};
use crate::detectors::boundary::{
    AlnumRunStarts, has_valid_left_boundary, has_valid_right_boundary,
};
use crate::finding::{DetectorId, Severity};
use crate::span::Span;

/// Minimum IBAN length in the ISO 13616 / SWIFT registry.
pub const IBAN_MIN_LEN: usize = 15;

/// Maximum IBAN length permitted by ISO 13616.
pub const IBAN_MAX_LEN: usize = 34;

/// Maximum original byte span of a valid IBAN: four contiguous ASCII prefix
/// bytes plus at most one supported grouping space (up to 3 UTF-8 bytes for
/// `U+202F`) before each remaining normalized character.
pub(super) const IBAN_MAX_RAW_LEN: usize = IBAN_MAX_LEN + 3 * (IBAN_MAX_LEN - 4);

#[derive(Clone, Copy, PartialEq, Eq)]
enum IbanSeparator {
    Space,
    Hyphen,
}

pub(super) const fn is_grouping_space(ch: char) -> bool {
    matches!(ch, ' ' | '\u{00A0}' | '\u{202F}')
}

/// Authoritative ISO 13616 / SWIFT IBAN Registry country lengths.
///
/// Sorted by uppercase ISO 3166-1 alpha-2 country code so the table can be
/// queried with binary search. Current registry entries have lengths within
/// `IBAN_MIN_LEN..=IBAN_MAX_LEN` (SWIFT IBAN Registry Release 99, December 2024).
const IBAN_COUNTRY_LENGTHS: &[(&str, usize)] = &[
    ("AD", 24),
    ("AE", 23),
    ("AL", 28),
    ("AT", 20),
    ("AZ", 28),
    ("BA", 20),
    ("BE", 16),
    ("BG", 22),
    ("BH", 22),
    ("BI", 27),
    ("BR", 29),
    ("BY", 28),
    ("CH", 21),
    ("CR", 22),
    ("CY", 28),
    ("CZ", 24),
    ("DE", 22),
    ("DJ", 27),
    ("DK", 18),
    ("DO", 28),
    ("EE", 20),
    ("EG", 29),
    ("ES", 24),
    ("FI", 18),
    ("FK", 18),
    ("FO", 18),
    ("FR", 27),
    ("GB", 22),
    ("GE", 22),
    ("GI", 23),
    ("GL", 18),
    ("GR", 27),
    ("GT", 28),
    ("HN", 28),
    ("HR", 21),
    ("HU", 28),
    ("IE", 22),
    ("IL", 23),
    ("IQ", 23),
    ("IS", 26),
    ("IT", 27),
    ("JO", 30),
    ("KW", 30),
    ("KZ", 20),
    ("LB", 28),
    ("LC", 32),
    ("LI", 21),
    ("LT", 20),
    ("LU", 20),
    ("LV", 21),
    ("LY", 25),
    ("MC", 27),
    ("MD", 24),
    ("ME", 22),
    ("MK", 19),
    ("MN", 20),
    ("MR", 27),
    ("MT", 31),
    ("MU", 30),
    ("NI", 28),
    ("NL", 18),
    ("NO", 15),
    ("OM", 23),
    ("PK", 24),
    ("PL", 28),
    ("PS", 29),
    ("PT", 25),
    ("QA", 29),
    ("RO", 24),
    ("RS", 22),
    ("RU", 33),
    ("SA", 24),
    ("SC", 31),
    ("SD", 18),
    ("SE", 24),
    ("SI", 19),
    ("SK", 24),
    ("SM", 27),
    ("SO", 23),
    ("ST", 25),
    ("SV", 28),
    ("TL", 23),
    ("TN", 24),
    ("TR", 26),
    ("UA", 29),
    ("VA", 22),
    ("VG", 24),
    ("XK", 20),
    ("YE", 30),
];

/// Returns the required IBAN length for a two-ASCII-letter country code.
///
/// Lookup is case-insensitive. Returns `None` for unknown country codes,
/// non-ASCII input, or strings whose byte length is not exactly two.
pub fn iban_country_length(country_code: &str) -> Option<usize> {
    let [first, second] = country_code.as_bytes() else {
        return None;
    };
    if !first.is_ascii_alphabetic() || !second.is_ascii_alphabetic() {
        return None;
    }
    lookup_uppercase_country([first.to_ascii_uppercase(), second.to_ascii_uppercase()])
}

fn lookup_uppercase_country(code: [u8; 2]) -> Option<usize> {
    IBAN_COUNTRY_LENGTHS
        .binary_search_by(|&(entry_code, _)| entry_code.as_bytes().cmp(code.as_slice()))
        .ok()
        .and_then(|index| IBAN_COUNTRY_LENGTHS.get(index).map(|&(_, len)| len))
}

/// A syntactically valid IBAN candidate with its original UTF-8 byte span.
///
/// The normalized form is stored stack-backed with no heap allocation so the
/// scan hot path remains allocation-free. `Debug` never reveals the BBAN or the
/// normalized account characters.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IbanCandidate {
    span: Span,
    bytes: [u8; IBAN_MAX_LEN],
    len: u8,
}

impl IbanCandidate {
    /// Returns the original half-open UTF-8 byte span, including interior separators.
    pub const fn span(&self) -> Span {
        self.span
    }

    /// Returns the uppercase compact ASCII alphanumeric IBAN.
    pub fn normalized(&self) -> &str {
        self.bytes
            .get(..usize::from(self.len))
            .and_then(|slice| std::str::from_utf8(slice).ok())
            .unwrap_or("")
    }

    /// Returns the two uppercase ASCII letters of the country code.
    pub fn country_code(&self) -> &str {
        self.normalized().get(..2).unwrap_or("")
    }
}

impl fmt::Debug for IbanCandidate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IbanCandidate")
            .field("span", &self.span)
            .field("country_code", &self.country_code())
            .field("normalized_len", &usize::from(self.len))
            .finish()
    }
}

/// Normalizes a standalone raw IBAN string if the entire input is one valid
/// syntactic IBAN with its country's exact length.
///
/// Accepts compact, single-grouping-space (`U+0020`, `U+00A0`, `U+202F`), and
/// single-hyphen-grouped forms. Leading or trailing whitespace, punctuation or
/// any other surrounding text causes `None` to be returned.
pub fn normalize_iban(raw: &str) -> Option<String> {
    let candidate = parse_iban_at(raw, 0)?;
    if candidate.span().end() != raw.len() {
        return None;
    }
    Some(candidate.normalized().to_owned())
}

/// Detector for IBAN candidates validated with the ISO 7064 mod-97 check.
///
/// Candidate discovery suppresses syntactic IBANs that are entirely contained
/// within an earlier syntactic candidate's span before budgeting, even when
/// that outer candidate later fails mod-97 validation. Remaining candidates
/// (including strictly extending partial overlaps) are budgeted and validated
/// with [`iban_mod97_is_valid`]; when two mod-97-valid candidates partially
/// overlap, only the strictly extending valid IBAN is emitted.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IbanDetector;

impl IbanDetector {
    /// Canonical identifier for the IBAN detector.
    pub const ID: DetectorId = crate::detector_id!("iban");

    /// Default severity assigned to IBAN findings.
    pub const SEVERITY: Severity = Severity::Critical;
}

impl Detector for IbanDetector {
    fn id(&self) -> DetectorId {
        Self::ID
    }

    fn severity(&self) -> Severity {
        Self::SEVERITY
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        let mut pending: Option<IbanCandidate> = None;
        for candidate in find_iban_candidates(input) {
            if let Some(previous) = pending
                && candidate.span().start() >= previous.span().end()
            {
                ctx.emit_span(previous.span())?;
                pending = None;
            }
            ctx.record_candidate()?;
            if iban_mod97_is_valid(candidate.normalized()) {
                // Either `pending` was already flushed because `candidate` is
                // disjoint, or `candidate` partially overlaps and strictly
                // extends `previous`, so `candidate` supersedes it.
                pending = Some(candidate);
            }
        }
        if let Some(remaining) = pending {
            ctx.emit_span(remaining.span())?;
        }
        Ok(())
    }
}

/// Validates a compact IBAN with ISO 7064 mod-97 and country exact length.
///
/// Letters in the country code are matched case-insensitively; ASCII letters
/// in the BBAN are also accepted in either case. Input must be compact ASCII
/// alphanumeric with a registered two-letter country code and that country's
/// exact registered length. Check digits `00`, `01` and `99` are rejected even
/// if the mod-97 remainder would otherwise equal one. The remainder is computed
/// digit by digit without integer overflow.
pub fn iban_mod97_is_valid(iban: &str) -> bool {
    let bytes = iban.as_bytes();
    if !(IBAN_MIN_LEN..=IBAN_MAX_LEN).contains(&bytes.len()) {
        return false;
    }
    let [first, second, check_high, check_low] = match bytes {
        [first, second, check_high, check_low, ..] => [*first, *second, *check_high, *check_low],
        _ => return false,
    };
    if !first.is_ascii_alphabetic()
        || !second.is_ascii_alphabetic()
        || !check_high.is_ascii_digit()
        || !check_low.is_ascii_digit()
    {
        return false;
    }

    let country = [first.to_ascii_uppercase(), second.to_ascii_uppercase()];
    let Some(expected_len) = lookup_uppercase_country(country) else {
        return false;
    };
    if bytes.len() != expected_len {
        return false;
    }

    let check_digits = u32::from(check_high - b'0') * 10 + u32::from(check_low - b'0');
    if !(2..=98).contains(&check_digits) {
        return false;
    }

    let Some((prefix, bban)) = bytes.split_at_checked(4) else {
        return false;
    };
    let mut remainder = 0u32;
    for &byte in bban.iter().chain(prefix) {
        if byte.is_ascii_digit() {
            remainder = (remainder * 10 + u32::from(byte - b'0')) % 97;
        } else if byte.is_ascii_alphabetic() {
            let value = u32::from(byte.to_ascii_uppercase() - b'A' + 10);
            remainder = (remainder * 100 + value) % 97;
        } else {
            return false;
        }
    }
    remainder == 1
}

/// Lazily locates boundary-valid syntactic IBAN candidates in `input`.
///
/// Each candidate begins at an alphanumeric run with a contiguous
/// `[A-Za-z]{2}[0-9]{2}` prefix followed by a consistent optional single
/// grouping space (`U+0020`, `U+00A0`, `U+202F`) or hyphen separator. The
/// normalized i.e. compact uppercase form must have exactly the country's
/// registered length. Check digits are not verified with mod-97 here.
/// Candidates entirely contained within an earlier syntactic candidate's span
/// are skipped before checksum validation, so a nested suffix inside a grouped
/// outer IBAN is not yielded even when the outer checksum is invalid. Later
/// syntactic candidates that partially overlap and strictly extend past all
/// earlier candidates are yielded so callers can resolve the overlap.
pub fn find_iban_candidates(input: &str) -> impl Iterator<Item = IbanCandidate> + '_ {
    IbanCandidates {
        input,
        run_starts: AlnumRunStarts::new(input),
        max_end: 0,
    }
}

struct IbanCandidates<'a> {
    input: &'a str,
    run_starts: AlnumRunStarts<'a>,
    max_end: usize,
}

impl Iterator for IbanCandidates<'_> {
    type Item = IbanCandidate;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let start = self.run_starts.next()?;
            let Some(candidate) = parse_iban_at(self.input, start) else {
                continue;
            };
            let end = candidate.span().end();
            if end <= self.max_end {
                continue;
            }
            self.max_end = end;
            return Some(candidate);
        }
    }
}

fn parse_iban_at(input: &str, start: usize) -> Option<IbanCandidate> {
    if !has_valid_left_boundary(input, start) {
        return None;
    }

    let bytes = input.as_bytes();
    let prefix_end = start.checked_add(4)?;
    let prefix_slice = bytes.get(start..prefix_end)?;
    let [first, second, check_high, check_low] = <[u8; 4]>::try_from(prefix_slice).ok()?;

    if !first.is_ascii_alphabetic()
        || !second.is_ascii_alphabetic()
        || !check_high.is_ascii_digit()
        || !check_low.is_ascii_digit()
    {
        return None;
    }

    let country = [first.to_ascii_uppercase(), second.to_ascii_uppercase()];
    let expected_len = lookup_uppercase_country(country)?;
    if !(IBAN_MIN_LEN..=IBAN_MAX_LEN).contains(&expected_len) {
        return None;
    }

    let mut normalized = [0u8; IBAN_MAX_LEN];
    normalized[0] = country[0];
    normalized[1] = country[1];
    normalized[2] = check_high;
    normalized[3] = check_low;

    let mut pos = prefix_end;
    let mut normalized_len = 4usize;
    let mut separator: Option<IbanSeparator> = None;

    while normalized_len < expected_len {
        let ch = input.get(pos..)?.chars().next()?;
        let alphanumeric = if is_grouping_space(ch) || ch == '-' {
            let sep_kind = if ch == '-' {
                IbanSeparator::Hyphen
            } else {
                IbanSeparator::Space
            };
            match separator {
                Some(existing) if existing != sep_kind => return None,
                Some(_) => {}
                None => separator = Some(sep_kind),
            }
            pos = pos.checked_add(ch.len_utf8())?;
            let next = *bytes.get(pos)?;
            if !next.is_ascii_alphanumeric() {
                return None;
            }
            next
        } else if ch.is_ascii_alphanumeric() {
            *bytes.get(pos)?
        } else {
            return None;
        };

        normalized[normalized_len] = alphanumeric.to_ascii_uppercase();
        normalized_len = normalized_len.checked_add(1)?;
        pos = pos.checked_add(1)?;
    }

    let end = pos;
    if !has_valid_right_boundary(input, end) {
        return None;
    }

    if rejects_overlong_tail(input, end, separator) {
        return None;
    }

    let span = Span::new(input, start, end).ok()?;
    let len = u8::try_from(expected_len).ok()?;
    Some(IbanCandidate {
        span,
        bytes: normalized,
        len,
    })
}

fn rejects_overlong_tail(input: &str, end: usize, separator: Option<IbanSeparator>) -> bool {
    let bytes = input.as_bytes();
    if bytes.get(end) != Some(&b'-') {
        return false;
    }
    let Some(&next) = end.checked_add(1).and_then(|idx| bytes.get(idx)) else {
        return false;
    };
    match separator {
        Some(IbanSeparator::Hyphen) => next.is_ascii_alphanumeric(),
        Some(IbanSeparator::Space) | None => next.is_ascii_digit(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        IBAN_COUNTRY_LENGTHS, IBAN_MAX_LEN, IBAN_MAX_RAW_LEN, IBAN_MIN_LEN, IbanCandidate,
        IbanDetector, find_iban_candidates, iban_country_length, iban_mod97_is_valid,
        normalize_iban,
    };
    use crate::detector::{Detector, IncompleteReason};
    use crate::finding::Severity;
    use crate::scanner::{ScanBudget, ScanStatus, Scanner};

    const ES_NORMALIZED: &str = "ES9121000418450200051332";

    #[test]
    fn iban_country_length_covers_registry_and_rejects_invalid_codes() {
        assert_eq!(IBAN_COUNTRY_LENGTHS.len(), 89);
        assert!(
            IBAN_COUNTRY_LENGTHS
                .windows(2)
                .all(|pair| pair[0].0 < pair[1].0)
        );
        assert!(
            IBAN_COUNTRY_LENGTHS
                .iter()
                .all(|&(_, len)| (IBAN_MIN_LEN..=IBAN_MAX_LEN).contains(&len))
        );

        let required = [
            ("NO", 15),
            ("BE", 16),
            ("DK", 18),
            ("FI", 18),
            ("NL", 18),
            ("MK", 19),
            ("SI", 19),
            ("AT", 20),
            ("EE", 20),
            ("LT", 20),
            ("LU", 20),
            ("CH", 21),
            ("HR", 21),
            ("LI", 21),
            ("LV", 21),
            ("BG", 22),
            ("DE", 22),
            ("GB", 22),
            ("IE", 22),
            ("RS", 22),
            ("AE", 23),
            ("GI", 23),
            ("IL", 23),
            ("AD", 24),
            ("CZ", 24),
            ("ES", 24),
            ("MD", 24),
            ("RO", 24),
            ("SA", 24),
            ("SE", 24),
            ("SK", 24),
            ("TN", 24),
            ("PT", 25),
            ("IS", 26),
            ("TR", 26),
            ("FR", 27),
            ("GR", 27),
            ("IT", 27),
            ("MC", 27),
            ("SM", 27),
            ("AL", 28),
            ("CY", 28),
            ("HU", 28),
            ("PL", 28),
            ("BR", 29),
            ("EG", 29),
            ("UA", 29),
            ("KW", 30),
            ("JO", 30),
            ("MT", 31),
            ("SC", 31),
            ("LC", 32),
            ("RU", 33),
        ];
        for (code, expected) in required {
            assert_eq!(iban_country_length(code), Some(expected));
            assert_eq!(
                iban_country_length(&code.to_ascii_lowercase()),
                Some(expected)
            );
        }
        assert_eq!(iban_country_length("es"), Some(24));
        assert_eq!(iban_country_length("Es"), Some(24));

        for invalid in [
            "", "E", "ESP", "E1", "1S", "  ", "ES ", " US", "US", "ZZ", "XX", "EU", "ÉS", "EÉ",
            "€€", "e s", "１２",
        ] {
            assert_eq!(iban_country_length(invalid), None);
        }
    }

    #[test]
    fn normalize_iban_accepts_compact_grouped_and_case_variants() {
        let grouped = "ES91 2100 0418 4502 0005 1332";
        assert_eq!(normalize_iban(grouped), Some(ES_NORMALIZED.to_owned()));
        assert_eq!(
            normalize_iban(ES_NORMALIZED),
            Some(ES_NORMALIZED.to_owned())
        );
        assert_eq!(
            normalize_iban("es91-2100-0418-4502-0005-1332"),
            Some(ES_NORMALIZED.to_owned())
        );
        assert_eq!(
            normalize_iban("ES91 2100 0418 45 0200051332"),
            Some(ES_NORMALIZED.to_owned())
        );
        assert_eq!(
            normalize_iban("gb82 west 1234 5698 7654 32"),
            Some("GB82WEST12345698765432".to_owned())
        );
        assert_eq!(
            normalize_iban("NO93 8601 1117 947"),
            Some("NO9386011117947".to_owned())
        );
    }

    #[test]
    fn normalize_iban_requires_the_entire_input_to_be_one_iban() {
        for invalid in [
            " ES9121000418450200051332",
            "ES9121000418450200051332 ",
            "ES9121000418450200051332.",
            "prefix ES9121000418450200051332",
            "ES9121000418450200051332 suffix",
            "ES91 2100 0418 4502 0005 1332 12345678Z",
            "ES91 2100 0418 4502 0005 1332-",
            "ES9121000418450200051332\n",
        ] {
            assert_eq!(normalize_iban(invalid), None);
        }
    }

    #[test]
    fn find_iban_candidates_preserves_original_spans_and_normalized_forms() {
        type ExpectedCandidate<'a> = (usize, usize, &'a str, &'a str);
        let cases: &[(&str, &[ExpectedCandidate<'_>])] = &[
            ("", &[]),
            (
                "ES91 2100 0418 4502 0005 1332",
                &[(0, 29, ES_NORMALIZED, "ES")],
            ),
            (
                "es91-2100-0418-4502-0005-1332",
                &[(0, 29, ES_NORMALIZED, "ES")],
            ),
            ("ES9121000418450200051332", &[(0, 24, ES_NORMALIZED, "ES")]),
            (
                "ES91 2100 0418 45 0200051332",
                &[(0, 28, ES_NORMALIZED, "ES")],
            ),
            (
                "DE89 3704 0044 0532 0130 00",
                &[(0, 27, "DE89370400440532013000", "DE")],
            ),
            (
                "FR76 3000 6000 0112 3456 7890 189",
                &[(0, 33, "FR7630006000011234567890189", "FR")],
            ),
            (
                "GB82 WEST 1234 5698 7654 32",
                &[(0, 27, "GB82WEST12345698765432", "GB")],
            ),
            ("NO93 8601 1117 947", &[(0, 18, "NO9386011117947", "NO")]),
            (
                "Café ES91 2100 0418 4502 0005 1332.",
                &[(6, 35, ES_NORMALIZED, "ES")],
            ),
            (
                "(ES9121000418450200051332)",
                &[(1, 25, ES_NORMALIZED, "ES")],
            ),
            (
                "😀ES91-2100-0418-4502-0005-1332😀",
                &[(4, 33, ES_NORMALIZED, "ES")],
            ),
            (
                "IDs: ES9121000418450200051332 / NO93 8601 1117 947 / GB82 WEST 1234 5698 7654 32",
                &[
                    (5, 29, ES_NORMALIZED, "ES"),
                    (32, 50, "NO9386011117947", "NO"),
                    (53, 80, "GB82WEST12345698765432", "GB"),
                ],
            ),
        ];

        for &(input, expected) in cases {
            let actual: Vec<(usize, usize, String, String)> = find_iban_candidates(input)
                .map(|candidate| {
                    (
                        candidate.span().start(),
                        candidate.span().end(),
                        candidate.normalized().to_owned(),
                        candidate.country_code().to_owned(),
                    )
                })
                .collect();
            let expected_owned: Vec<(usize, usize, String, String)> = expected
                .iter()
                .map(|&(start, end, normalized, country)| {
                    (start, end, normalized.to_owned(), country.to_owned())
                })
                .collect();
            assert_eq!(actual, expected_owned);
        }
    }

    #[test]
    fn find_iban_candidates_rejects_unknown_countries_and_invalid_lengths() {
        for input in [
            "ZZ91 2100 0418 4502 0005 1332",
            "US91 2100 0418 4502 0005 1332",
            "XX91 2100 0418 4502 0005 1332",
            "ES91 2100 0418 4502 0005 133",
            "ES91 2100 0418 4502 0005 13320",
            "ES912100041845020005133200",
            "ES91210004184502000513320",
            "ES9121000418450200051332é",
            "DE89 3704 0044 0532 0130 0012",
            "ES91-2100-0418-4502-0005-1332-0000",
            "ES91-2100-0418-4502-0005-1332-ref",
            "ES91 2100 0418 4502 0005 1332-0000",
            "ES9121000418450200051332-0000",
        ] {
            assert_eq!(
                find_iban_candidates(input).count(),
                0,
                "unexpected IBAN candidate in {input:?}"
            );
        }

        for &(code, len) in IBAN_COUNTRY_LENGTHS {
            let compact = format!("{code}91{}", "0".repeat(len - 4));
            let expected_normalized = format!("{code}91{}", "0".repeat(len - 4));
            assert_eq!(normalize_iban(&compact), Some(expected_normalized));
            assert_eq!(find_iban_candidates(&compact).count(), 1);

            let too_short = format!("{code}91{}", "0".repeat(len - 5));
            assert_eq!(normalize_iban(&too_short), None);
            assert_eq!(find_iban_candidates(&too_short).count(), 0);

            let too_long = format!("{code}91{}", "0".repeat(len - 3));
            assert_eq!(normalize_iban(&too_long), None);
            assert_eq!(find_iban_candidates(&too_long).count(), 0);
        }
    }

    #[test]
    fn find_iban_candidates_rejects_bad_separators_and_prefixes() {
        for input in [
            "ES 91 2100 0418 4502 0005 1332",
            "ES91  2100 0418 4502 0005 1332",
            "ES91--2100-0418-4502-0005-1332",
            "ES91 2100-0418 4502 0005 1332",
            "ES91-2100 0418-4502-0005-1332",
            "ES91\t2100 0418 4502 0005 1332",
            "ES91\n2100 0418 4502 0005 1332",
            "ES91.2100.0418.4502.0005.1332",
            "ES91_2100_0418_4502_0005_1332",
            "ES٩١ 2100 0418 4502 0005 1332",
            "ES91 2100 0418 4502 0005 1332X",
            "AES9121000418450200051332",
            "caféES9121000418450200051332",
            "ES9121000418450200051332ñ",
            " E S91 2100 0418 4502 0005 1332",
        ] {
            assert_eq!(
                find_iban_candidates(input).count(),
                0,
                "unexpected IBAN candidate in {input:?}"
            );
        }
    }

    #[test]
    fn grouped_iban_allows_following_words_and_eight_digit_identifiers() {
        for (input, expected_end) in [
            ("ES91 2100 0418 4502 0005 1332 is active", 29),
            ("ES91 2100 0418 4502 0005 1332 12345678Z", 29),
            ("ES91 2100 0418 4502 0005 1332.", 29),
        ] {
            let candidates: Vec<IbanCandidate> = find_iban_candidates(input).collect();
            assert_eq!(candidates.len(), 1);
            assert_eq!(candidates[0].span().as_range(), 0..expected_end);
            assert_eq!(candidates[0].normalized(), ES_NORMALIZED);
            assert_eq!(
                candidates[0].span().slice(input).map(|raw| raw.len()),
                Some(expected_end)
            );
        }
    }

    #[test]
    fn iban_candidate_debug_omits_bban_and_normalized_identifier()
    -> Result<(), Box<dyn std::error::Error>> {
        let input = "ES91 2100 0418 4502 0005 1332";
        let candidate = find_iban_candidates(input)
            .next()
            .ok_or("synthetic IBAN must produce a candidate")?;
        let debug = format!("{candidate:?}");
        let alt_debug = format!("{candidate:#?}");

        for output in [&debug, &alt_debug] {
            assert!(output.contains("IbanCandidate"));
            assert!(output.contains("span"));
            assert!(output.contains("country_code"));
            assert!(output.contains("normalized_len"));
            assert!(!output.contains(ES_NORMALIZED));
            assert!(!output.contains("21000418450200051332"));
            assert!(!output.contains(input));
        }
        Ok(())
    }

    #[test]
    fn adversarial_grouped_prefixes_remain_bounded_and_linear() {
        let input = "ES91 ".repeat(2_000);
        let candidates: Vec<IbanCandidate> = find_iban_candidates(&input).collect();
        assert!(!candidates.is_empty());
        assert!(candidates.iter().all(|candidate| {
            candidate.normalized().len() == 24
                && candidate.span().start() < candidate.span().end()
                && candidate.span().end() <= input.len()
        }));

        let long_alnum = format!("ES91{}", "A".repeat(4_000));
        assert_eq!(find_iban_candidates(&long_alnum).count(), 0);
    }

    #[test]
    fn standalone_normalization_rejects_long_leading_input_without_scanning_it() {
        let input = format!("{}{}", " ".repeat(1_000_000), ES_NORMALIZED);
        assert_eq!(normalize_iban(&input), None);
    }

    #[test]
    fn compact_and_hyphenated_iban_allow_non_iban_following_tokens() {
        for input in [
            "IBAN ES9121000418450200051332 2026",
            "ES9121000418450200051332 100 EUR",
            "es91-2100-0418-4502-0005-1332 2026",
            "ES91 2100 0418 4502 0005 1332-ref",
            "ES9121000418450200051332-ref",
            "ES91 2100 0418 4502 0005 1332 1234Z",
            "ES91 2100 0418 4502 0005 1332 0000",
            "ES91 2100 0418 4502 0005 1332\u{00A0}9999",
            "ES91 2100 0418 4502 0005 1332\u{202F}9999",
        ] {
            assert_eq!(find_iban_candidates(input).count(), 1, "{input:?}");
        }
        for rejected in [
            "ES91-2100-0418-4502-0005-1332-0000",
            "ES91-2100-0418-4502-0005-1332-ref",
            "ES91 2100 0418 4502 0005 1332-0000",
            "ES91 2100 0418 4502 0005 1332-1",
            "ES9121000418450200051332-0000",
        ] {
            assert_eq!(find_iban_candidates(rejected).count(), 0, "{rejected:?}");
        }
    }

    #[test]
    fn space_grouped_iban_accepts_following_numeric_tokens_across_grouping_spaces()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(IbanDetector).build()?;
        let base = "ES91 2100 0418 4502 0005 1332";

        for space in [" ", "\u{00A0}", "\u{202F}"] {
            for suffix in ["1", "1.500,00 EUR", "500 EUR", "2026", "12", "0000", "1234"] {
                let input = format!("{base}{space}{suffix}");
                let candidates: Vec<IbanCandidate> = find_iban_candidates(&input).collect();
                assert_eq!(candidates.len(), 1, "candidates: {input:?}");
                assert_eq!(candidates[0].span().as_range(), 0..base.len(), "{input:?}");
                assert_eq!(candidates[0].normalized(), ES_NORMALIZED, "{input:?}");
                assert_eq!(normalize_iban(&input), None, "normalize_iban: {input:?}");

                let report = scanner.scan(&input)?;
                assert!(report.is_complete(), "{input:?}");
                assert_eq!(report.candidates_evaluated(), 1, "{input:?}");
                assert_eq!(report.findings().len(), 1, "{input:?}");
                assert_eq!(
                    report.findings()[0].span().as_range(),
                    0..base.len(),
                    "{input:?}"
                );
            }
        }

        let de_with_tail = "DE89 3704 0044 0532 0130 00 12";
        let report = scanner.scan(de_with_tail)?;
        assert!(report.is_complete());
        assert_eq!(report.findings().len(), 1);
        assert_eq!(report.findings()[0].span().as_range(), 0..27);

        // Direct numeric hyphen continuations and contiguous excess characters remain rejected.
        for rejected in [
            "ES91 2100 0418 4502 0005 1332-0000",
            "ES91\u{00A0}2100\u{00A0}0418\u{00A0}4502\u{00A0}0005\u{00A0}1332-0000",
            "ES91\u{202F}2100\u{202F}0418\u{202F}4502\u{202F}0005\u{202F}1332-0000",
            "ES9121000418450200051332-0000",
            "ES91-2100-0418-4502-0005-1332-0000",
            "ES91-2100-0418-4502-0005-1332-ref",
            "ES91210004184502000513320",
            "ES91 2100 0418 4502 0005 13320",
        ] {
            assert_eq!(find_iban_candidates(rejected).count(), 0, "{rejected:?}");
            let report = scanner.scan(rejected)?;
            assert!(report.is_complete(), "{rejected:?}");
            assert_eq!(report.candidates_evaluated(), 0, "{rejected:?}");
            assert!(report.findings().is_empty(), "{rejected:?}");
        }
        Ok(())
    }

    #[test]
    fn iban_supports_utf8_grouping_spaces_and_preserves_nested_suppression()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(IBAN_MAX_RAW_LEN, 124);
        let scanner = Scanner::builder().register(IbanDetector).build()?;

        let nbsp = "ES91\u{00A0}2100\u{00A0}0418\u{00A0}4502\u{00A0}0005\u{00A0}1332";
        let nnbsp = "ES91\u{202F}2100\u{202F}0418\u{202F}4502\u{202F}0005\u{202F}1332";
        let mixed = "ES91\u{00A0}2100\u{202F}0418 4502\u{00A0}0005\u{202F}1332";
        for grouped in [nbsp, nnbsp, mixed] {
            assert_eq!(
                normalize_iban(grouped),
                Some(ES_NORMALIZED.to_owned()),
                "{grouped:?}"
            );
            let report = scanner.scan(grouped)?;
            assert!(report.is_complete(), "{grouped:?}");
            assert_eq!(report.candidates_evaluated(), 1, "{grouped:?}");
            assert_eq!(report.findings().len(), 1, "{grouped:?}");
            assert_eq!(
                report.findings()[0].span().as_range(),
                0..grouped.len(),
                "{grouped:?}"
            );
            assert_eq!(
                report.findings()[0].span().slice(grouped),
                Some(grouped),
                "{grouped:?}"
            );
        }

        // Mixed space + hyphen and repeated grouping spaces are rejected.
        for rejected in [
            "ES91\u{00A0}2100-0418\u{00A0}4502\u{00A0}0005\u{00A0}1332",
            "ES91\u{202F}2100-0418\u{202F}4502\u{202F}0005\u{202F}1332",
            "ES91\u{00A0} 2100 0418 4502 0005 1332",
            "ES91 \u{202F}2100 0418 4502 0005 1332",
            "ES91\u{00A0}\u{00A0}2100 0418 4502 0005 1332",
            "ES91\u{202F}\u{202F}2100 0418 4502 0005 1332",
            "ES\u{00A0}91 2100 0418 4502 0005 1332",
            "ES\u{202F}91 2100 0418 4502 0005 1332",
        ] {
            assert_eq!(normalize_iban(rejected), None, "{rejected:?}");
            assert_eq!(find_iban_candidates(rejected).count(), 0, "{rejected:?}");
        }

        // Nested syntactic suppression holds with NBSP and NNBSP outer separators.
        let valid_outer = "PL34\u{202F}1090\u{00A0}1014 BE68539007547034";
        let report = scanner.scan(valid_outer)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 1);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(report.findings()[0].span().as_range(), 0..valid_outer.len());

        let corrupted_outer = "PL35\u{202F}1090\u{00A0}1014 BE68539007547034";
        let report = scanner.scan(corrupted_outer)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 1);
        assert!(report.findings().is_empty());
        Ok(())
    }

    #[test]
    fn candidate_iterator_is_lazy() {
        assert_eq!(
            find_iban_candidates("ES91 2100 0418 4502 0005 1332")
                .take(3)
                .count(),
            1
        );
    }

    #[test]
    fn iban_mod97_is_valid_accepts_registry_examples_and_rejects_mutations() {
        for valid in [
            "ES9121000418450200051332",
            "DE89370400440532013000",
            "GB82WEST12345698765432",
            "FR7630006000011234567890189",
            "NO9386011117947",
            "NL91ABNA0417164300",
            "CH9300762011623852957",
            "AT611904300234573201",
            "IT60X0542811101000000123456",
            "es9121000418450200051332",
        ] {
            assert!(iban_mod97_is_valid(valid), "expected valid IBAN: {valid}");
        }

        for invalid in [
            "ES9221000418450200051332",
            "ES8121000418450200051332",
            "ES9121000418450200051331",
            "ES9121000418450200051333",
            "ES9121000418450200051330",
            "DE89370400440532013001",
            "GB82WEST12345698765433",
            "FR7630006000011234567890188",
            "NO9386011117948",
            "IT60X0542811101000000123457",
        ] {
            assert!(
                !iban_mod97_is_valid(invalid),
                "expected mutated IBAN rejection: {invalid}"
            );
        }
    }

    #[test]
    fn iban_mod97_is_valid_rejects_check_digits_00_01_99_and_malformed_inputs() {
        // These synthetic BBANs give remainder one with bad check digits, so
        // rejection must come from the explicit 02..=98 check-digit rule.
        for disallowed in [
            "ES0000000000000000000021",
            "ES0100000000000000000003",
            "ES9900000000000000000082",
        ] {
            assert!(
                !iban_mod97_is_valid(disallowed),
                "disallowed check digits accepted: {disallowed}"
            );
        }

        let overlong = format!("DE89{}", "0".repeat(10_000));
        for invalid in [
            "",
            "ES",
            "ES91",
            "ES912100041845020005133",
            "ES91210004184502000513320",
            "ZZ9121000418450200051332",
            "US9121000418450200051332",
            "ES91 2100 0418 4502 0005 1332",
            "ES91-2100-0418-4502-0005-1332",
            "ES91\t2100 0418 4502 0005 1332",
            "ES91_2100_0418_4502_0005_1332",
            "ES9A21000418450200051332",
            "ESA12100041845020005133",
            "ES912100041845020005133é",
            "ES91٢١٠٠٠٤١٨٤٥٠٢٠٠٠٥١٣٣٢",
            "ES9121000418450200051332X",
            overlong.as_str(),
        ] {
            assert!(
                !iban_mod97_is_valid(invalid),
                "expected malformed IBAN rejection: {invalid:?}"
            );
        }
    }

    #[test]
    fn iban_mod97_is_valid_covers_every_registry_country_length_exactly() {
        fn synthetic_iban(country: &str, length: usize) -> String {
            let bban = "0".repeat(length - 4);
            let rearranged = format!("{bban}{country}00");
            let mut remainder = 0u32;
            for byte in rearranged.bytes() {
                if byte.is_ascii_digit() {
                    remainder = (remainder * 10 + u32::from(byte - b'0')) % 97;
                } else {
                    let value = u32::from(byte - b'A' + 10);
                    remainder = (remainder * 100 + value) % 97;
                }
            }
            let check_digits = 98 - remainder;
            format!("{country}{check_digits:02}{bban}")
        }

        for &(country, length) in IBAN_COUNTRY_LENGTHS {
            let valid = synthetic_iban(country, length);
            assert_eq!(valid.len(), length);
            assert!(
                iban_mod97_is_valid(&valid),
                "synthetic valid IBAN rejected for {country}"
            );

            let too_short = valid.get(..length - 1).unwrap_or("");
            assert!(!iban_mod97_is_valid(too_short));

            let too_long = format!("{valid}0");
            assert!(!iban_mod97_is_valid(&too_long));

            let mut mutated = valid.into_bytes();
            let last = mutated.last().copied().unwrap_or(b'0');
            if let Some(byte) = mutated.last_mut() {
                *byte = if last == b'0' { b'1' } else { b'0' };
            }
            let mutated = String::from_utf8(mutated).unwrap_or_default();
            assert!(!iban_mod97_is_valid(&mutated));
        }
    }

    #[test]
    fn iban_detector_reports_valid_candidates_with_original_spans()
    -> Result<(), Box<dyn std::error::Error>> {
        let detector = IbanDetector;
        assert_eq!(detector.id(), IbanDetector::ID);
        assert_eq!(detector.id().as_str(), "iban");
        assert_eq!(detector.severity(), Severity::Critical);

        let scanner = Scanner::builder().register(IbanDetector).build()?;
        let grouped = "ES91 2100 0418 4502 0005 1332";
        for valid in [
            grouped,
            "ES9121000418450200051332",
            "es91-2100-0418-4502-0005-1332",
            "ES91 2100 0418 45 0200051332",
            "DE89 3704 0044 0532 0130 00",
            "GB82 WEST 1234 5698 7654 32",
            "FR76 3000 6000 0112 3456 7890 189",
            "NO93 8601 1117 947",
        ] {
            let report = scanner.scan(valid)?;
            assert!(report.is_complete(), "scan incomplete for {valid}");
            assert_eq!(report.candidates_evaluated(), 1, "for {valid}");
            assert_eq!(report.findings().len(), 1, "for {valid}");
            assert_eq!(
                report.findings()[0].span().as_range(),
                0..valid.len(),
                "for {valid}"
            );
            assert_eq!(report.findings()[0].detector_id(), IbanDetector::ID);
            assert_eq!(report.findings()[0].severity(), Severity::Critical);
        }

        let input = "Café ES91 2100 0418 4502 0005 1332.";
        let report = scanner.scan(input)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 1);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(report.findings()[0].span().as_range(), 6..35);
        assert_eq!(
            report.findings()[0].span().slice(input),
            Some("ES91 2100 0418 4502 0005 1332")
        );

        let multi = "Café es91-2100-0418-4502-0005-1332 / NO93 8601 1117 947. 🇪🇸";
        let report = scanner.scan(multi)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 2);
        assert_eq!(report.findings().len(), 2);
        assert_eq!(report.findings()[0].span().as_range(), 6..35);
        assert_eq!(
            report.findings()[0].span().slice(multi),
            Some("es91-2100-0418-4502-0005-1332")
        );
        assert_eq!(report.findings()[1].span().as_range(), 38..56);
        assert_eq!(
            report.findings()[1].span().slice(multi),
            Some("NO93 8601 1117 947")
        );
        Ok(())
    }

    #[test]
    fn iban_detector_rejects_invalid_checksums_and_syntactically_invalid_inputs()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(IbanDetector).build()?;

        let mutations = [
            "ES92 2100 0418 4502 0005 1332",
            "ES8121000418450200051332",
            "ES9121000418450200051333",
            "ES0000000000000000000021",
            "ES0100000000000000000003",
            "ES9900000000000000000082",
            "DE89370400440532013001",
        ]
        .join(", ");
        let report = scanner.scan(&mutations)?;
        assert!(report.is_complete());
        assert_eq!(report.candidates_evaluated(), 7);
        assert!(report.findings().is_empty());

        for input in [
            "ZZ91 2100 0418 4502 0005 1332",
            "ES91 2100 0418 4502 0005 133",
            "ES91 2100 0418 4502 0005 13320",
            "ES91  2100 0418 4502 0005 1332",
            "ES91.2100.0418.4502.0005.1332",
        ] {
            let report = scanner.scan(input)?;
            assert!(report.is_complete());
            assert_eq!(report.candidates_evaluated(), 0, "for {input:?}");
            assert!(report.findings().is_empty(), "for {input:?}");
        }

        let prose = scanner.scan("Café 2026 sin IBAN ni cuentas.")?;
        assert!(prose.is_complete());
        assert_eq!(prose.candidates_evaluated(), 0);
        assert!(prose.findings().is_empty());
        Ok(())
    }

    #[test]
    fn iban_detector_applies_candidate_budget_before_checksum_and_enforces_results()
    -> Result<(), Box<dyn std::error::Error>> {
        let candidate_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(1, 10))
            .register(IbanDetector)
            .build()?;
        let invalid_candidate_report =
            candidate_scanner.scan("ES9221000418450200051332, DE89370400440532013001")?;
        assert_eq!(
            invalid_candidate_report.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(invalid_candidate_report.candidates_evaluated(), 1);
        assert!(invalid_candidate_report.findings().is_empty());

        let mixed_report = candidate_scanner.scan("ES9121000418450200051332, NO9386011117947")?;
        assert_eq!(
            mixed_report.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(mixed_report.candidates_evaluated(), 1);
        assert_eq!(mixed_report.findings().len(), 1);
        assert_eq!(mixed_report.findings()[0].span().as_range(), 0..24);

        let result_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(10, 1))
            .register(IbanDetector)
            .build()?;
        let result_report =
            result_scanner.scan("ES91 2100 0418 4502 0005 1332, NO93 8601 1117 947")?;
        assert_eq!(
            result_report.status(),
            ScanStatus::Incomplete(IncompleteReason::ResultBudgetExhausted)
        );
        assert_eq!(result_report.candidates_evaluated(), 2);
        assert_eq!(result_report.findings().len(), 1);
        assert_eq!(result_report.findings()[0].span().as_range(), 0..29);
        Ok(())
    }

    #[test]
    fn iban_candidates_and_detector_suppress_nested_suffixes_inside_grouped_outer()
    -> Result<(), Box<dyn std::error::Error>> {
        // Synthetic grouped outer IBANs whose trailing BBAN suffix is itself an
        // independently mod-97-valid IBAN must yield only the outer candidate.
        let valid_outer_cases = [
            (
                "FR8500000000 NO9386011117947",
                "FR8500000000NO9386011117947",
            ),
            (
                "FR160000000 BE68539007547034",
                "FR160000000BE68539007547034",
            ),
            (
                "PL34 1090 1014 BE68539007547034",
                "PL3410901014BE68539007547034",
            ),
        ];
        assert!(iban_mod97_is_valid("NO9386011117947"));
        assert!(iban_mod97_is_valid("BE68539007547034"));
        for &(_, outer_normalized) in &valid_outer_cases {
            assert!(iban_mod97_is_valid(outer_normalized));
        }

        let scanner = Scanner::builder().register(IbanDetector).build()?;
        let tight_candidate_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(1, 10))
            .register(IbanDetector)
            .build()?;
        let tight_result_scanner = Scanner::builder()
            .with_budget(ScanBudget::new(10, 1))
            .register(IbanDetector)
            .build()?;
        let syntactic = |input: &str| -> Vec<(usize, usize, String)> {
            find_iban_candidates(input)
                .map(|candidate| {
                    (
                        candidate.span().start(),
                        candidate.span().end(),
                        candidate.normalized().to_owned(),
                    )
                })
                .collect()
        };

        for &(input, outer_normalized) in &valid_outer_cases {
            assert_eq!(
                syntactic(input),
                vec![(0, input.len(), outer_normalized.to_owned())],
                "syntactic candidates: {input:?}"
            );

            let report = scanner.scan(input)?;
            assert_eq!(report.status(), ScanStatus::Complete);
            assert_eq!(report.candidates_evaluated(), 1);
            assert_eq!(report.findings().len(), 1);
            assert_eq!(report.findings()[0].span().as_range(), 0..input.len());
            assert_eq!(report.findings()[0].span().slice(input), Some(input));

            let tight_candidate_report = tight_candidate_scanner.scan(input)?;
            assert_eq!(tight_candidate_report.status(), ScanStatus::Complete);
            assert_eq!(tight_candidate_report.candidates_evaluated(), 1);
            assert_eq!(tight_candidate_report.findings().len(), 1);
            assert_eq!(
                tight_candidate_report.findings()[0].span().as_range(),
                0..input.len()
            );

            let tight_result_report = tight_result_scanner.scan(input)?;
            assert_eq!(tight_result_report.status(), ScanStatus::Complete);
            assert_eq!(tight_result_report.candidates_evaluated(), 1);
            assert_eq!(tight_result_report.findings().len(), 1);
            assert_eq!(
                tight_result_report.findings()[0].span().as_range(),
                0..input.len()
            );
        }

        // A corrupted outer checksum still owns its grouped span: inner NO/BE
        // candidates are suppressed before checksum validation and budgeting.
        let corrupted_outer_cases = [
            (
                "FR8600000000 NO9386011117947",
                "FR8600000000NO9386011117947",
            ),
            (
                "FR170000000 BE68539007547034",
                "FR170000000BE68539007547034",
            ),
            (
                "PL35 1090 1014 BE68539007547034",
                "PL3510901014BE68539007547034",
            ),
            (
                "PL63 1090 1014 A NO9386011117947",
                "PL6310901014ANO9386011117947",
            ),
        ];
        for &(input, outer_normalized) in &corrupted_outer_cases {
            assert!(!iban_mod97_is_valid(outer_normalized));
            assert_eq!(
                syntactic(input),
                vec![(0, input.len(), outer_normalized.to_owned())],
                "syntactic candidates: {input:?}"
            );

            let report = scanner.scan(input)?;
            assert_eq!(report.status(), ScanStatus::Complete, "{input:?}");
            assert_eq!(report.candidates_evaluated(), 1, "{input:?}");
            assert!(report.findings().is_empty(), "{input:?}");

            let tight_candidate_report = tight_candidate_scanner.scan(input)?;
            assert_eq!(
                tight_candidate_report.status(),
                ScanStatus::Complete,
                "{input:?}"
            );
            assert_eq!(tight_candidate_report.candidates_evaluated(), 1);
            assert!(tight_candidate_report.findings().is_empty(), "{input:?}");

            let tight_result_report = tight_result_scanner.scan(input)?;
            assert_eq!(
                tight_result_report.status(),
                ScanStatus::Complete,
                "{input:?}"
            );
            assert_eq!(tight_result_report.candidates_evaluated(), 1);
            assert!(tight_result_report.findings().is_empty(), "{input:?}");
        }

        // A malformed outer token is not a candidate, so a compact valid inner
        // IBAN stays eligible, as does a compact valid token after a corrupted
        // outer candidate's span.
        let malformed_outer = "FR86 0000 NO9386011117947";
        assert_eq!(
            syntactic(malformed_outer),
            vec![(10, 25, "NO9386011117947".to_owned())]
        );
        let report = scanner.scan(malformed_outer)?;
        assert_eq!(report.status(), ScanStatus::Complete);
        assert_eq!(report.candidates_evaluated(), 1);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(report.findings()[0].span().as_range(), 10..25);

        let corrupted_outer = corrupted_outer_cases[0].0;
        let with_following_compact = format!("{corrupted_outer} NO9386011117947");
        let following_start = corrupted_outer.len() + 1;
        assert_eq!(
            syntactic(&with_following_compact),
            vec![
                (
                    0,
                    corrupted_outer.len(),
                    corrupted_outer_cases[0].1.to_owned(),
                ),
                (
                    following_start,
                    with_following_compact.len(),
                    "NO9386011117947".to_owned(),
                ),
            ]
        );
        let report = scanner.scan(&with_following_compact)?;
        assert_eq!(report.status(), ScanStatus::Complete);
        assert_eq!(report.candidates_evaluated(), 2);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(
            report.findings()[0].span().as_range(),
            following_start..with_following_compact.len()
        );

        // Two independent outer IBANs each suppress their nested suffix without overlap.
        let paired = format!("{} / {}", valid_outer_cases[0].0, valid_outer_cases[1].0);
        let paired_report = scanner.scan(&paired)?;
        assert_eq!(paired_report.status(), ScanStatus::Complete);
        assert_eq!(paired_report.candidates_evaluated(), 2);
        assert_eq!(paired_report.findings().len(), 2);
        assert!(
            paired_report
                .findings()
                .windows(2)
                .all(|pair| pair[0].span().end() <= pair[1].span().start())
        );
        assert_eq!(paired_report.findings()[0].span().as_range(), 0..28);
        assert_eq!(paired_report.findings()[1].span().as_range(), 31..59);
        Ok(())
    }

    #[test]
    fn iban_partial_overlap_prefers_extending_valid_iban_and_preserves_controls()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = Scanner::builder().register(IbanDetector).build()?;

        // Both DE2015 IBAN ES91 2100 0418 and ES91 2100 0418 4502 0005 1332 are
        // mod-97 valid; only the strictly extending valid IBAN must be emitted.
        assert!(iban_mod97_is_valid("DE2015IBANES9121000418"));
        assert!(iban_mod97_is_valid(ES_NORMALIZED));

        for year in [2000u32, 2015, 2026, 2099] {
            let input = format!("Factura DE{year} IBAN ES91 2100 0418 4502 0005 1332");
            let report = scanner.scan(&input)?;
            assert_eq!(report.status(), ScanStatus::Complete, "year={year}");
            assert_eq!(report.candidates_evaluated(), 2, "year={year}");
            assert_eq!(report.findings().len(), 1, "year={year}");
            assert_eq!(
                report.findings()[0].span().as_range(),
                20..49,
                "year={year}"
            );
            assert_eq!(
                report.findings()[0].span().slice(&input),
                Some("ES91 2100 0418 4502 0005 1332"),
                "year={year}"
            );
        }

        // Mixed UTF-8 grouping spaces and trailing amount still emit only the extending IBAN.
        let unicode_invoice = "Factura DE2015\u{00A0}IBAN\u{202F}ES91\u{00A0}2100\u{202F}0418 4502\u{00A0}0005\u{202F}1332 500 EUR";
        let expected_iban = "ES91\u{00A0}2100\u{202F}0418 4502\u{00A0}0005\u{202F}1332";
        let iban_start = unicode_invoice
            .find("ES91")
            .ok_or("missing ES91 prefix in unicode invoice")?;
        let report = scanner.scan(unicode_invoice)?;
        assert_eq!(report.status(), ScanStatus::Complete);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(
            report.findings()[0].span().as_range(),
            iban_start..iban_start + expected_iban.len()
        );
        assert_eq!(
            report.findings()[0].span().slice(unicode_invoice),
            Some(expected_iban)
        );

        // When an earlier valid IBAN is partially overlapped by a mod-97-invalid
        // extending candidate, the earlier valid IBAN is preserved.
        let valid_earlier_invalid_extending = "Factura DE2015 IBAN ES91 2100 0418 4502 0005 1333";
        assert!(!iban_mod97_is_valid("ES9121000418450200051333"));
        let report = scanner.scan(valid_earlier_invalid_extending)?;
        assert_eq!(report.status(), ScanStatus::Complete);
        assert_eq!(report.candidates_evaluated(), 2);
        assert_eq!(report.findings().len(), 1);
        assert_eq!(report.findings()[0].span().as_range(), 8..34);
        assert_eq!(
            report.findings()[0]
                .span()
                .slice(valid_earlier_invalid_extending),
            Some("DE2015 IBAN ES91 2100 0418")
        );

        // Budgets on two checksum-valid overlapping candidates:
        // - 0 candidates stops before evaluation.
        // - 1 candidate stops without emitting the unresolved superseded prefix.
        // - 2 candidates + 1 result completes cleanly with only the extending IBAN.
        let double_valid = "Factura DE2015 IBAN ES91 2100 0418 4502 0005 1332";
        let zero_cand = Scanner::builder()
            .with_budget(ScanBudget::new(0, 10))
            .register(IbanDetector)
            .build()?;
        let r0 = zero_cand.scan(double_valid)?;
        assert_eq!(
            r0.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(r0.candidates_evaluated(), 0);
        assert!(r0.findings().is_empty());

        let one_cand = Scanner::builder()
            .with_budget(ScanBudget::new(1, 10))
            .register(IbanDetector)
            .build()?;
        let r1 = one_cand.scan(double_valid)?;
        assert_eq!(
            r1.status(),
            ScanStatus::Incomplete(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(r1.candidates_evaluated(), 1);
        assert!(r1.findings().is_empty());

        let exact_budget = Scanner::builder()
            .with_budget(ScanBudget::new(2, 1))
            .register(IbanDetector)
            .build()?;
        let r2 = exact_budget.scan(double_valid)?;
        assert_eq!(r2.status(), ScanStatus::Complete);
        assert_eq!(r2.candidates_evaluated(), 2);
        assert_eq!(r2.findings().len(), 1);
        assert_eq!(r2.findings()[0].span().as_range(), 20..49);
        Ok(())
    }

    #[test]
    fn iban_detector_debug_and_report_omit_raw_synthetic_iban()
    -> Result<(), Box<dyn std::error::Error>> {
        let marker = "ES91 2100 0418 4502 0005 1332";
        let compact_bban = "21000418450200051332";
        let scanner = Scanner::builder().register(IbanDetector).build()?;
        let report = scanner.scan(&format!("Cuenta: {marker}."))?;
        assert_eq!(report.findings().len(), 1);

        let detector_debug = format!("{IbanDetector:?}");
        let report_debug = format!("{report:?}");
        let report_alt_debug = format!("{report:#?}");
        let finding_debug = format!("{:?}", report.findings()[0]);
        for text in [
            detector_debug,
            report_debug,
            report_alt_debug,
            finding_debug,
        ] {
            assert!(!text.contains(marker));
            assert!(!text.contains(compact_bban));
            assert!(!text.contains("2100041845"));
        }
        Ok(())
    }
}
