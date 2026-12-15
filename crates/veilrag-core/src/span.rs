use std::error::Error;
use std::fmt;
use std::ops::Range;

/// Validated non-empty half-open UTF-8 byte span `[start, end)` within a source string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Span {
    start: usize,
    end: usize,
}

impl Span {
    /// Constructs a validated non-empty half-open byte span `[start, end)` against `source`.
    pub fn new(source: &str, start: usize, end: usize) -> Result<Self, SpanError> {
        if start > end {
            return Err(SpanError::InvalidRange { start, end });
        }
        if end > source.len() {
            return Err(SpanError::OutOfBounds {
                start,
                end,
                input_len: source.len(),
            });
        }
        if !source.is_char_boundary(start) {
            return Err(SpanError::InvalidUtf8Boundary { offset: start });
        }
        if !source.is_char_boundary(end) {
            return Err(SpanError::InvalidUtf8Boundary { offset: end });
        }
        if start == end {
            return Err(SpanError::Empty { offset: start });
        }

        Ok(Self { start, end })
    }

    /// Re-validates this span against `source`.
    pub fn validate(self, source: &str) -> Result<Self, SpanError> {
        Self::new(source, self.start, self.end)
    }

    /// Returns the inclusive start byte offset.
    pub const fn start(self) -> usize {
        self.start
    }

    /// Returns the exclusive end byte offset.
    pub const fn end(self) -> usize {
        self.end
    }

    /// Returns the byte length of the span.
    pub const fn len(self) -> usize {
        self.end.saturating_sub(self.start)
    }

    /// Returns `true` if the span has zero length.
    pub const fn is_empty(self) -> bool {
        self.start == self.end
    }

    /// Returns this span as a half-open `Range<usize>`.
    pub const fn as_range(self) -> Range<usize> {
        self.start..self.end
    }

    /// Safely slices `source` using this span, returning `None` if invalid for `source`.
    pub fn slice(self, source: &str) -> Option<&str> {
        source.get(self.as_range())
    }
}

/// Error returned when a byte span is invalid for a given UTF-8 input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpanError {
    /// `start` is strictly greater than `end`.
    InvalidRange { start: usize, end: usize },
    /// `end` exceeds the input byte length.
    OutOfBounds {
        start: usize,
        end: usize,
        input_len: usize,
    },
    /// A span endpoint does not lie on a UTF-8 character boundary.
    InvalidUtf8Boundary { offset: usize },
    /// `start` equals `end`.
    Empty { offset: usize },
}

impl fmt::Display for SpanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidRange { start, end } => {
                write!(f, "invalid byte span: start ({start}) > end ({end})")
            }
            Self::OutOfBounds {
                start,
                end,
                input_len,
            } => write!(
                f,
                "byte span [{start}, {end}) exceeds input length ({input_len})"
            ),
            Self::InvalidUtf8Boundary { offset } => {
                write!(f, "byte offset {offset} is not a UTF-8 character boundary")
            }
            Self::Empty { offset } => {
                write!(f, "empty byte span at offset {offset}")
            }
        }
    }
}

impl Error for SpanError {}

#[cfg(test)]
mod tests {
    use super::{Span, SpanError};

    #[test]
    fn valid_accented_text_span_matches_utf8_byte_offsets() -> Result<(), SpanError> {
        let input = "Café 12345678Z";
        // "Café " is 6 bytes ('C'=1, 'a'=1, 'f'=1, 'é'=2, ' '=1), "12345678Z" is 9 bytes.
        let span = Span::new(input, 6, 15)?;
        assert_eq!(span.start(), 6);
        assert_eq!(span.end(), 15);
        assert_eq!(span.len(), 9);
        assert!(!span.is_empty());
        assert_eq!(span.as_range(), 6..15);
        assert_eq!(span.slice(input), Some("12345678Z"));
        assert_eq!(span.validate(input)?, span);
        Ok(())
    }

    #[test]
    fn valid_three_and_four_byte_utf8_span() -> Result<(), SpanError> {
        let input = "€😀TOKEN";
        // '€' = 3 bytes [0, 3), '😀' = 4 bytes [3, 7), "TOKEN" = 5 bytes [7, 12)
        let euro = Span::new(input, 0, 3)?;
        let emoji = Span::new(input, 3, 7)?;
        let token = Span::new(input, 7, 12)?;

        assert_eq!(euro.slice(input), Some("€"));
        assert_eq!(emoji.slice(input), Some("😀"));
        assert_eq!(token.slice(input), Some("TOKEN"));
        Ok(())
    }

    #[test]
    fn rejects_invalid_ranges_bounds_boundaries_and_empty_spans() {
        let input = "Café €😀";

        assert_eq!(
            Span::new(input, 5, 3),
            Err(SpanError::InvalidRange { start: 5, end: 3 })
        );
        assert_eq!(
            Span::new(input, 0, input.len() + 1),
            Err(SpanError::OutOfBounds {
                start: 0,
                end: input.len() + 1,
                input_len: input.len(),
            })
        );
        // 'é' occupies bytes 3..5; byte 4 is inside 'é'.
        assert_eq!(
            Span::new(input, 4, 5),
            Err(SpanError::InvalidUtf8Boundary { offset: 4 })
        );
        // '€' occupies bytes 6..9; byte 8 is inside '€'.
        assert_eq!(
            Span::new(input, 6, 8),
            Err(SpanError::InvalidUtf8Boundary { offset: 8 })
        );
        // '😀' occupies bytes 9..13; byte 11 is inside '😀'.
        assert_eq!(
            Span::new(input, 11, 13),
            Err(SpanError::InvalidUtf8Boundary { offset: 11 })
        );
        assert_eq!(Span::new(input, 0, 0), Err(SpanError::Empty { offset: 0 }));
        assert_eq!(Span::new("", 0, 0), Err(SpanError::Empty { offset: 0 }));
        // Non-char boundary check precedes empty check.
        assert_eq!(
            Span::new(input, 4, 4),
            Err(SpanError::InvalidUtf8Boundary { offset: 4 })
        );
    }

    #[test]
    fn validate_rejects_span_against_shorter_or_different_utf8_source() -> Result<(), SpanError> {
        let original = "abcdef";
        let span = Span::new(original, 1, 4)?;
        assert_eq!(
            span.validate("ab"),
            Err(SpanError::OutOfBounds {
                start: 1,
                end: 4,
                input_len: 2,
            })
        );
        assert_eq!(span.slice("ab"), None);
        // "€a" has length 4, byte 1 is mid-'€'.
        assert_eq!(
            span.validate("€a"),
            Err(SpanError::InvalidUtf8Boundary { offset: 1 })
        );
        assert_eq!(span.slice("€a"), None);
        Ok(())
    }

    #[test]
    fn span_error_diagnostics_omit_source_text() {
        let marker = "SYNTH_MARKER_SECRET_999";
        let input = format!("€{marker}");
        let errors = [
            Span::new(&input, 10, 2),
            Span::new(&input, 0, input.len() + 5),
            Span::new(&input, 1, 3),
            Span::new(&input, 0, 0),
        ];

        for result in errors {
            let Err(err) = result else {
                assert!(result.is_err());
                continue;
            };
            let display = err.to_string();
            let debug = format!("{err:?}");
            assert!(!display.is_empty());
            assert!(!debug.is_empty());
            assert!(!display.contains(marker));
            assert!(!debug.contains(marker));
        }
    }
}
