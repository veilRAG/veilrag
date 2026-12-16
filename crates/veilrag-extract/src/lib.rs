#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

//! Document extraction library for VeilRAG.
//!
//! The public API keeps extraction independent from `veilrag-core` until the
//! CLI integration task. It returns owned sensitive text buffers that wipe
//! themselves on drop and never exposes a lossy or unwiped extraction path.
//!
//! # Sensitive buffer residual risk
//!
//! Owned extracted text, temporary read scratch buffers and the recovered
//! buffer from invalid UTF-8 conversion are wiped on drop using `zeroize`.
//! Wiping covers the current application-controlled allocation, including
//! initialized bytes and spare capacity. It cannot guarantee erasure of copies
//! made by compiler stack moves or register spills, earlier `Vec` reallocations
//! that may have left old heap blocks, OS page cache or swap, crash dumps, or
//! copies made by callers after borrowing the text. The crate forbids unsafe
//! code and therefore does not pin buffers or lock memory. Traversal rejects
//! static symbolic links, Windows junctions/reparse points and non-regular
//! entries before open, but a concurrent path replacement between the metadata
//! check and open/walk remains a documented TOCTOU residual risk.

mod buffer;
mod fs;
mod read;
mod text;
mod traverse;

pub use buffer::SensitiveText;
pub use fs::extract_file;
pub use read::{
    ExtractionConfig, ExtractionOutcome, StructuredFormat, UnreadableReason, extract_reader,
};
pub use text::{StructuredError, StructuredLimit, StructuredSegment, parse_structured};
pub use traverse::{
    IncompletenessSignals, RootError, TraversalBudget, TraversalCounters, TraversalReport,
    traverse_root, visit_root,
};
