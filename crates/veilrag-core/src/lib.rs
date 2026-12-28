#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

//! Core in-memory scanning primitives for VeilRAG.

mod detector;
pub mod detectors;
mod finding;
pub mod manifest;
pub mod policy;
pub mod registry;
pub mod sanitizer;
mod scanner;
mod span;

pub use detector::{Detector, IncompleteReason, ScanContext, ScanStop};
pub(crate) use finding::detector_id;
pub use finding::{DetectorId, DetectorIdError, Finding, ParseSeverityError, Severity};
pub use scanner::{
    DetectorMetadata, RegistrationError, ScanBudget, ScanError, ScanReport, ScanSession,
    ScanStatus, Scanner, ScannerBuilder,
};
pub use span::{Span, SpanError};
