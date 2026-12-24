//! Shared Unicode-aware token boundary helpers.

use std::str::CharIndices;

/// Returns whether `ch` is `ª` (U+00AA) or `º` (U+00BA).
///
/// Unicode classifies both as letters, but Spanish text attaches them to
/// abbreviations and numbers (`Nº`, `2ª`), so they delimit an identifier.
const fn is_ordinal_indicator(ch: char) -> bool {
    matches!(ch, '\u{00AA}' | '\u{00BA}')
}

fn continues_token(ch: char) -> bool {
    ch.is_alphanumeric() && !is_ordinal_indicator(ch)
}

pub(crate) fn has_valid_left_boundary(input: &str, start: usize) -> bool {
    input.get(..start).is_some_and(|head| {
        head.chars()
            .next_back()
            .is_none_or(|ch| !continues_token(ch))
    })
}

pub(crate) fn has_valid_right_boundary(input: &str, end: usize) -> bool {
    input
        .get(end..)
        .is_some_and(|tail| tail.chars().next().is_none_or(|ch| !continues_token(ch)))
}

/// Returns whether an ordinal indicator ends at `start`, as before `12` in `nº12`.
///
/// The indicator is a valid boundary, but the number after it can stand on its
/// own instead of belonging to a nearby identifier.
pub(crate) fn follows_ordinal_indicator(input: &str, start: usize) -> bool {
    input
        .get(..start)
        .and_then(|head| head.chars().next_back())
        .is_some_and(is_ordinal_indicator)
}

/// Returns whether an ordinal indicator starts at `end`, as after `2` in `2ª`.
pub(crate) fn precedes_ordinal_indicator(input: &str, end: usize) -> bool {
    input
        .get(end..)
        .and_then(|tail| tail.chars().next())
        .is_some_and(is_ordinal_indicator)
}

/// Returns whether `ch` is a space that can join the groups of a number.
pub(crate) fn is_grouping_space(ch: char) -> bool {
    matches!(ch, ' ' | '\u{00A0}' | '\u{202F}')
}

/// Returns whether an ordinal number such as `nº12` and one space end at `start`.
/// That number does not extend the identifier after it.
pub(crate) fn follows_ordinal_number(input: &str, start: usize) -> bool {
    input
        .get(..start)
        .and_then(|head| head.strip_suffix(is_grouping_space))
        .is_some_and(|head| {
            let before = head.trim_end_matches(|ch: char| ch.is_ascii_digit());
            before.len() < head.len() && before.ends_with(is_ordinal_indicator)
        })
}

/// Returns whether one space and an ordinal number such as `2ª` start at `end`.
/// That number does not extend the identifier before it.
pub(crate) fn precedes_ordinal_number(input: &str, end: usize) -> bool {
    input
        .get(end..)
        .and_then(|tail| tail.strip_prefix(is_grouping_space))
        .is_some_and(|tail| {
            let after = tail.trim_start_matches(|ch: char| ch.is_ascii_digit());
            after.len() < tail.len() && after.starts_with(is_ordinal_indicator)
        })
}

pub(crate) struct AlnumRunStarts<'a> {
    chars: CharIndices<'a>,
    in_alnum: bool,
}

impl<'a> AlnumRunStarts<'a> {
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
        for (offset, ch) in self.chars.by_ref() {
            if continues_token(ch) {
                if !self.in_alnum {
                    self.in_alnum = true;
                    return Some(offset);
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
    use super::{
        AlnumRunStarts, follows_ordinal_indicator, follows_ordinal_number, has_valid_left_boundary,
        has_valid_right_boundary, precedes_ordinal_indicator, precedes_ordinal_number,
    };

    #[test]
    fn ordinal_indicators_delimit_tokens_and_other_letters_do_not() {
        for (ch, is_ordinal) in [('ª', true), ('º', true), ('é', false), ('ñ', false)] {
            // Two-byte neighbors on both sides of `12`, which spans bytes 3..5.
            let input = format!("N{ch}12{ch}");
            let starts: Vec<usize> = AlnumRunStarts::new(&input).collect();
            let expected: &[usize] = if is_ordinal { &[0, 3] } else { &[0] };
            assert_eq!(starts, expected, "ch={ch:?}");
            assert_eq!(has_valid_left_boundary(&input, 3), is_ordinal, "ch={ch:?}");
            assert_eq!(has_valid_right_boundary(&input, 5), is_ordinal, "ch={ch:?}");
            assert_eq!(follows_ordinal_indicator(&input, 3), is_ordinal);
            assert_eq!(precedes_ordinal_indicator(&input, 5), is_ordinal);
        }
        // Input edges, a byte inside a character and an offset out of range.
        for offset in [0, 1, 9] {
            assert!(!follows_ordinal_indicator("º12", offset));
        }
        for offset in [3, 4, 9] {
            assert!(!precedes_ordinal_indicator("12º", offset));
        }
    }

    #[test]
    fn ordinal_numbers_need_one_space_digits_and_an_indicator() {
        for input in ["nº12 ", "Mª2\u{00A0}", "º1\u{202F}"] {
            assert!(follows_ordinal_number(input, input.len()), "{input:?}");
        }
        for input in [
            "", " ", "nº12", "nº12-", "nº12  ", "nº ", "2ª ", "n12 ", "12 ",
        ] {
            assert!(!follows_ordinal_number(input, input.len()), "{input:?}");
        }
        for input in [" 2ª", "\u{00A0}12º piso", "\u{202F}1234ª"] {
            assert!(precedes_ordinal_number(input, 0), "{input:?}");
        }
        for input in ["", " ", "2ª", "-2ª", "  2ª", " ª", " nº2", " 2a", " 2"] {
            assert!(!precedes_ordinal_number(input, 0), "{input:?}");
        }
    }
}
