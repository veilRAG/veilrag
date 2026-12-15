//! Shared Unicode-aware token boundary helpers.

use std::str::CharIndices;

pub(crate) fn has_valid_left_boundary(input: &str, start: usize) -> bool {
    input.get(..start).is_some_and(|head| {
        head.chars()
            .next_back()
            .is_none_or(|ch| !ch.is_alphanumeric())
    })
}

pub(crate) fn has_valid_right_boundary(input: &str, end: usize) -> bool {
    input
        .get(end..)
        .is_some_and(|tail| tail.chars().next().is_none_or(|ch| !ch.is_alphanumeric()))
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
            if ch.is_alphanumeric() {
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
