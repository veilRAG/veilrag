//! IBAN syntactic normalization, original-span preservation and country lengths.
//!
//! This module intentionally performs only syntactic validation (country code,
//! check-digit shape, ASCII alphanumeric BBAN and exact country length). The
//! ISO 7064 mod-97 check digits are validated separately in T04.3.

use std::fmt;

use crate::detectors::boundary::{
    AlnumRunStarts, has_valid_left_boundary, has_valid_right_boundary,
};
use crate::span::Span;

/// Minimum IBAN length in the ISO 13616 / SWIFT registry.
pub const IBAN_MIN_LEN: usize = 15;

/// Maximum IBAN length permitted by ISO 13616.
pub const IBAN_MAX_LEN: usize = 34;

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
/// Accepts compact, single-space-grouped and single-hyphen-grouped forms.
/// Leading or trailing whitespace, punctuation or any other surrounding text
/// causes `None` to be returned.
pub fn normalize_iban(raw: &str) -> Option<String> {
    let candidate = parse_iban_at(raw, 0)?;
    if candidate.span().end() != raw.len() {
        return None;
    }
    Some(candidate.normalized().to_owned())
}

/// Lazily locates boundary-valid syntactic IBAN candidates in `input`.
///
/// Each candidate begins at an alphanumeric run with a contiguous
/// `[A-Za-z]{2}[0-9]{2}` prefix followed by a consistent optional single ASCII
/// space or hyphen separator. The normalized i.e. compact uppercase form must
/// have exactly the country's registered length. Check digits are not verified
/// with mod-97 here.
pub fn find_iban_candidates(input: &str) -> impl Iterator<Item = IbanCandidate> + '_ {
    IbanCandidates {
        input,
        run_starts: AlnumRunStarts::new(input),
    }
}

struct IbanCandidates<'a> {
    input: &'a str,
    run_starts: AlnumRunStarts<'a>,
}

impl Iterator for IbanCandidates<'_> {
    type Item = IbanCandidate;

    fn next(&mut self) -> Option<Self::Item> {
        self.run_starts
            .by_ref()
            .find_map(|start| parse_iban_at(self.input, start))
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
    let mut separator: Option<u8> = None;

    while normalized_len < expected_len {
        let byte = *bytes.get(pos)?;
        let alphanumeric = if byte == b' ' || byte == b'-' {
            match separator {
                Some(existing) if existing != byte => return None,
                Some(_) => {}
                None => separator = Some(byte),
            }
            pos = pos.checked_add(1)?;
            let next = *bytes.get(pos)?;
            if !next.is_ascii_alphanumeric() {
                return None;
            }
            next
        } else if byte.is_ascii_alphanumeric() {
            byte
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

fn rejects_overlong_tail(input: &str, end: usize, separator: Option<u8>) -> bool {
    let bytes = input.as_bytes();
    match separator {
        Some(b'-') => {
            bytes.get(end) == Some(&b'-')
                && bytes
                    .get(end + 1)
                    .is_some_and(|byte| byte.is_ascii_alphanumeric())
        }
        Some(b' ') => {
            if bytes.get(end) != Some(&b' ') {
                return false;
            }
            let mut digits = 0usize;
            while digits < 4 {
                match bytes.get(end + 1 + digits) {
                    Some(byte) if byte.is_ascii_digit() => digits += 1,
                    _ => break,
                }
            }
            if digits == 0 {
                return false;
            }
            let group_end = end + 1 + digits;
            has_valid_right_boundary(input, group_end)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        IBAN_COUNTRY_LENGTHS, IBAN_MAX_LEN, IBAN_MIN_LEN, IbanCandidate, find_iban_candidates,
        iban_country_length, normalize_iban,
    };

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
            "ES91 2100 0418 4502 0005 1332 0000",
            "ES91 2100 0418 4502 0005 1332 12",
            "ES91 2100 0418 4502 0005 1332 1234",
            "DE89 3704 0044 0532 0130 0012",
            "DE89 3704 0044 0532 0130 00 12",
            "ES91-2100-0418-4502-0005-1332-0000",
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
        ] {
            assert_eq!(find_iban_candidates(input).count(), 1, "{input}");
        }
        assert_eq!(
            find_iban_candidates("ES91 2100 0418 4502 0005 1332 1234Z").count(),
            1
        );
        assert_eq!(
            find_iban_candidates("ES91 2100 0418 4502 0005 1332 0000").count(),
            0
        );
        assert_eq!(
            find_iban_candidates("ES91-2100-0418-4502-0005-1332-0000").count(),
            0
        );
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
}
