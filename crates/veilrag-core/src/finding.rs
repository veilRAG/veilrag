use std::cmp::Ordering;
use std::error::Error;
use std::fmt;
use std::str::FromStr;

use crate::span::Span;

/// Validated static identifier for a detector matching `[a-z][a-z0-9_-]*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DetectorId(&'static str);

impl DetectorId {
    /// Validates and constructs a [`DetectorId`] at compile time or runtime.
    pub const fn new(id: &'static str) -> Result<Self, DetectorIdError> {
        let Some((&first, mut rest)) = id.as_bytes().split_first() else {
            return Err(DetectorIdError::Empty);
        };
        if !first.is_ascii_lowercase() {
            return Err(DetectorIdError::InvalidStartByte);
        }

        let mut index = 1usize;
        while let Some((&byte, next)) = rest.split_first() {
            if !(byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-')
            {
                return Err(DetectorIdError::InvalidByte { index });
            }
            rest = next;
            index += 1;
        }

        Ok(Self(id))
    }

    /// Returns the underlying identifier string.
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

impl fmt::Display for DetectorId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// Validates a static detector identifier at compile time.
///
/// Evaluation occurs strictly inside a `const` block so invalid static IDs fail
/// compilation and can never panic at runtime.
macro_rules! detector_id {
    ($lit:literal) => {
        const {
            match $crate::finding::DetectorId::new($lit) {
                ::core::result::Result::Ok(id) => id,
                ::core::result::Result::Err($crate::finding::DetectorIdError::Empty) => {
                    ::core::panic!("detector identifier must not be empty")
                }
                ::core::result::Result::Err($crate::finding::DetectorIdError::InvalidStartByte) => {
                    ::core::panic!("detector identifier must start with an ASCII lowercase letter")
                }
                ::core::result::Result::Err($crate::finding::DetectorIdError::InvalidByte {
                    ..
                }) => {
                    ::core::panic!("detector identifier contains an invalid byte")
                }
            }
        }
    };
}

pub(crate) use detector_id;

/// Error returned when a detector identifier violates `[a-z][a-z0-9_-]*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectorIdError {
    /// The identifier is empty.
    Empty,
    /// The first byte is not an ASCII lowercase letter (`a`–`z`).
    InvalidStartByte,
    /// A subsequent byte is not in `[a-z0-9_-]`.
    InvalidByte { index: usize },
}

impl fmt::Display for DetectorIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Empty => f.write_str("detector identifier must not be empty"),
            Self::InvalidStartByte => {
                f.write_str("detector identifier must start with an ASCII lowercase letter")
            }
            Self::InvalidByte { index } => {
                write!(
                    f,
                    "detector identifier contains an invalid byte at index {index}"
                )
            }
        }
    }
}

impl Error for DetectorIdError {}

/// Severity level assigned to a finding, ordered from lowest to highest risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Returns the canonical lowercase name of the severity.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing a [`Severity`] from a string fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseSeverityError;

impl fmt::Display for ParseSeverityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid severity; expected one of: low, medium, high, critical")
    }
}

impl Error for ParseSeverityError {}

impl FromStr for Severity {
    type Err = ParseSeverityError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.eq_ignore_ascii_case("low") {
            Ok(Self::Low)
        } else if value.eq_ignore_ascii_case("medium") {
            Ok(Self::Medium)
        } else if value.eq_ignore_ascii_case("high") {
            Ok(Self::High)
        } else if value.eq_ignore_ascii_case("critical") {
            Ok(Self::Critical)
        } else {
            Err(ParseSeverityError)
        }
    }
}

/// Privacy-safe detection finding holding only metadata and byte offsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Finding {
    detector_id: DetectorId,
    span: Span,
    severity: Severity,
}

impl Finding {
    /// Constructs a new finding from validated metadata and span.
    pub const fn new(detector_id: DetectorId, span: Span, severity: Severity) -> Self {
        Self {
            detector_id,
            span,
            severity,
        }
    }

    /// Returns the identifier of the detector that produced this finding.
    pub const fn detector_id(self) -> DetectorId {
        self.detector_id
    }

    /// Returns the half-open UTF-8 byte span of this finding.
    pub const fn span(self) -> Span {
        self.span
    }

    /// Returns the severity of this finding.
    pub const fn severity(self) -> Severity {
        self.severity
    }
}

impl Ord for Finding {
    fn cmp(&self, other: &Self) -> Ordering {
        self.span
            .cmp(&other.span)
            .then_with(|| self.detector_id.cmp(&other.detector_id))
            .then_with(|| self.severity.cmp(&other.severity))
    }
}

impl PartialOrd for Finding {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::{DetectorId, DetectorIdError, Finding, ParseSeverityError, Severity};
    use crate::span::Span;

    #[test]
    fn detector_id_macro_constructs_const_identifier() {
        const DNI: DetectorId = detector_id!("dni");
        const COMPLEX: DetectorId = detector_id!("es_dni-v1");
        assert_eq!(DNI.as_str(), "dni");
        assert_eq!(COMPLEX.as_str(), "es_dni-v1");
    }

    #[test]
    fn detector_id_validation_accepts_valid_and_rejects_invalid() -> Result<(), DetectorIdError> {
        const VALID: Result<DetectorId, DetectorIdError> = DetectorId::new("dni_v1-es");
        let id = VALID?;
        assert_eq!(id.as_str(), "dni_v1-es");
        assert_eq!(id.to_string(), "dni_v1-es");

        assert_eq!(DetectorId::new(""), Err(DetectorIdError::Empty));
        assert_eq!(
            DetectorId::new("1dni"),
            Err(DetectorIdError::InvalidStartByte)
        );
        assert_eq!(
            DetectorId::new("Dni"),
            Err(DetectorIdError::InvalidStartByte)
        );
        assert_eq!(
            DetectorId::new("_dni"),
            Err(DetectorIdError::InvalidStartByte)
        );
        assert_eq!(
            DetectorId::new("dni.es"),
            Err(DetectorIdError::InvalidByte { index: 3 })
        );
        assert_eq!(
            DetectorId::new("dniA"),
            Err(DetectorIdError::InvalidByte { index: 3 })
        );
        assert_eq!(
            DetectorId::new("dnié"),
            Err(DetectorIdError::InvalidByte { index: 3 })
        );

        let secret_marker = "SECRET_BAD_ID";
        for bad_input in ["", "SECRET_BAD_ID", "a_SECRET_BAD_ID"] {
            let Err(err) = DetectorId::new(bad_input) else {
                assert!(DetectorId::new(bad_input).is_err());
                continue;
            };
            let display = err.to_string();
            let debug = format!("{err:?}");
            assert!(!display.is_empty());
            assert!(!debug.is_empty());
            assert!(!display.contains(secret_marker));
            assert!(!debug.contains(secret_marker));
        }
        Ok(())
    }

    #[test]
    fn severity_ordering_and_case_insensitive_parsing() -> Result<(), ParseSeverityError> {
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::High < Severity::Critical);

        assert_eq!(Severity::from_str("low")?, Severity::Low);
        assert_eq!(Severity::from_str("MeDiUm")?, Severity::Medium);
        assert_eq!(Severity::from_str("HIGH")?, Severity::High);
        assert_eq!(Severity::from_str("Critical")?, Severity::Critical);

        assert_eq!(Severity::Low.as_str(), "low");
        assert_eq!(Severity::Medium.to_string(), "medium");
        assert_eq!(Severity::High.as_str(), "high");
        assert_eq!(Severity::Critical.to_string(), "critical");

        let raw_bad = "SYNTH_SECRET_LEVEL";
        let Err(err) = Severity::from_str(raw_bad) else {
            assert!(Severity::from_str(raw_bad).is_err());
            return Ok(());
        };
        assert_eq!(err, ParseSeverityError);
        assert!(!err.to_string().contains(raw_bad));
        assert!(!format!("{err:?}").contains(raw_bad));
        Ok(())
    }

    #[test]
    fn finding_ordering_and_privacy_safe_debug() -> Result<(), Box<dyn std::error::Error>> {
        let content_marker = "SYNTH_CONTENT_TOKEN_42";
        let path_marker = "SYNTH_PRIVATE_PATH_SEGMENT";
        let source = format!("prefix {content_marker} suffix");
        let span_a = Span::new(&source, 7, 29)?;
        let span_b = Span::new(&source, 7, 30)?;
        let alpha = DetectorId::new("alpha")?;
        let beta = DetectorId::new("beta")?;

        let f1 = Finding::new(alpha, span_a, Severity::Low);
        let f2 = Finding::new(alpha, span_a, Severity::High);
        let f3 = Finding::new(beta, span_a, Severity::Low);
        let f4 = Finding::new(alpha, span_b, Severity::Low);

        assert!(f1 < f2);
        assert!(f2 < f3);
        assert!(f3 < f4);

        let debug = format!("{f1:?}");
        let alt_debug = format!("{f1:#?}");
        assert!(!debug.contains(content_marker));
        assert!(!alt_debug.contains(content_marker));
        assert!(!debug.contains(path_marker));
        assert!(!alt_debug.contains(path_marker));
        Ok(())
    }
}
