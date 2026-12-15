#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

//! Core in-memory scanning primitives for VeilRAG.

mod detector;
mod finding;
mod scanner;
mod span;

pub use detector::{Detector, IncompleteReason, ScanContext, ScanStop};
pub use finding::{DetectorId, DetectorIdError, Finding, ParseSeverityError, Severity};
pub use scanner::{
    DetectorMetadata, RegistrationError, ScanBudget, ScanError, ScanReport, ScanStatus, Scanner,
    ScannerBuilder,
};
pub use span::{Span, SpanError};
