//! Spanish personal identifier detectors (DNI and NIE).

mod dni;
mod nie;

pub use dni::{DniDetector, dni_check_letter, find_dni_candidates};
pub use nie::{NieDetector, find_nie_candidates, nie_check_letter, normalize_nie_prefix};

use std::str::CharIndices;

/// Official Spanish Ministry of Interior mod-23 check-letter table.
///
/// Contains 23 uppercase ASCII letters and excludes `I`, `Ñ`, `O`, and `U`.
const MOD23_TABLE: &[u8; 23] = b"TRWAGMYFPDXBNJZSQVHLCKE";

/// Computes the official Spanish mod-23 check letter for `number`.
pub(crate) const fn mod23_letter(number: u32) -> char {
    MOD23_TABLE[(number % 23) as usize] as char
}

/// Parses a slice of ASCII decimal digits into `u32`, returning `None` if any
/// byte is not an ASCII digit or on arithmetic overflow.
pub(crate) fn parse_ascii_digits(bytes: &[u8]) -> Option<u32> {
    let mut value = 0u32;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u32::from(byte - b'0'))?;
    }
    Some(value)
}

/// Returns `true` if `end` is at the end of `input` or followed by a non-alphanumeric character.
pub(crate) fn has_valid_right_boundary(input: &str, end: usize) -> bool {
    input
        .get(end..)
        .is_some_and(|tail| tail.chars().next().is_none_or(|ch| !ch.is_alphanumeric()))
}

/// Single-pass zero-allocation iterator over the start byte offset of every
/// maximal `char::is_alphanumeric()` run in `input`.
pub(crate) struct AlnumRunStarts<'a> {
    chars: CharIndices<'a>,
    in_alnum: bool,
}

impl<'a> AlnumRunStarts<'a> {
    /// Creates an iterator over alphanumeric run start offsets in `input`.
    pub(crate) fn new(input: &'a str) -> Self {
        Self {
            chars: input.char_indices(),
            in_alnum: false,
        }
    }
}

impl Iterator for AlnumRunStarts<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<Self::Item> {
        for (byte_offset, ch) in self.chars.by_ref() {
            if ch.is_alphanumeric() {
                if !self.in_alnum {
                    self.in_alnum = true;
                    return Some(byte_offset);
                }
            } else {
                self.in_alnum = false;
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{AlnumRunStarts, has_valid_right_boundary, mod23_letter, parse_ascii_digits};

    #[test]
    fn helpers_handle_boundaries_overflow_and_unicode_runs() {
        assert_eq!(mod23_letter(0), 'T');
        assert_eq!(mod23_letter(22), 'E');
        assert_eq!(mod23_letter(23), 'T');

        assert_eq!(parse_ascii_digits(b"00123456"), Some(123_456));
        assert_eq!(parse_ascii_digits(b"12a4"), None);
        assert_eq!(parse_ascii_digits(b"9999999999"), None);
        assert_eq!(parse_ascii_digits(b"4294967296"), None);

        let sample = "Café-123";
        // 'é' spans bytes 3..5; byte 4 is mid-character.
        assert!(!has_valid_right_boundary(sample, 4));
        assert!(!has_valid_right_boundary(sample, sample.len() + 1));
        assert!(has_valid_right_boundary(sample, 5));
        assert!(has_valid_right_boundary(sample, sample.len()));
        assert!(!has_valid_right_boundary(sample, 0));

        let starts: Vec<usize> = AlnumRunStarts::new("Café_123-😀A").collect();
        assert_eq!(starts, vec![0, 6, 14]);
    }
}
