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
//!
//! # Stable-root assumption and original-byte evidence limits
//!
//! Evidence-carrying reads ([`extract_file_with_evidence`] and
//! [`visit_root_with_evidence`]) require a stable source root and directories
//! not modified by untrusted concurrent actors for the duration of the
//! operation. Within that assumption, each supported regular file is opened at
//! most once: path and opened-handle metadata and reliable platform file
//! identity are checked before reading, at most `max_file_bytes + 1` bytes are
//! read through that same handle while incrementally computing SHA-256, and
//! handle and path metadata/identity plus the read byte count are rechecked
//! afterwards. Files are never reopened for their scan digest, and partial,
//! truncated, failed, inconsistent or platform-identity-unavailable reads never
//! emit a digest.
//!
//! These checks detect only some concurrent changes. In-place modification with
//! restored metadata, coarse timestamp resolution, unverified network or
//! overlay filesystem behavior, path swaps outside the checked windows or
//! writes after checking can remain undetected. No race-proof guarantee is
//! claimed. On platforms where safe standard-library metadata does not expose
//! reliable file identity (non-Unix targets under `#![forbid(unsafe_code)]`),
//! evidence-carrying reads explicitly report
//! [`ReadConsistency::PlatformIdentityUnavailable`] with no digest while legacy
//! extraction and traversal APIs remain unchanged.
//!
//! [`verify_originals`] likewise requires a stable source root and stable
//! directories beneath it. It prevalidates the complete portable relative
//! path list before opening the root, checks root ancestors, root, listed
//! ancestor directories and each leaf identity/type/containment before and
//! after a single bounded raw-byte read through one checked handle, and never
//! writes or enumerates directories. Its checks detect only some concurrent
//! changes (restored metadata, coarse timestamps, unverified network or overlay
//! filesystems, path swaps outside checked windows and later writes may remain
//! undetected); no race-proof guarantee is claimed. Existing roots and files
//! with unavailable reliable native identity yield operational results.

mod buffer;
mod fs;
mod output;
mod read;
mod text;
mod traverse;
mod verify;

pub use buffer::SensitiveText;
pub use fs::{extract_file, extract_file_with_evidence, platform_file_identity_supported};
pub use output::{
    ArtifactDestination, ArtifactOutputConfig, CommittedReceipt, CommittedState, OutputDirectory,
    OutputDirectoryConfig, OutputPreflightError, OutputRuntimeError, OutputRuntimeErrorKind,
    PreflightedOutputDir, PublishedOutput, StagedOutput,
};
pub use read::{
    DocumentEvidence, DocumentFormat, ExtractionConfig, ExtractionOutcome, InconsistencyReason,
    ReadConsistency, StructuredFormat, UnreadableReason, extract_reader,
};
pub use text::{StructuredError, StructuredLimit, StructuredSegment, parse_structured, rewrite};
pub use traverse::{
    DocumentVisit, EvidenceTraversalSummary, IncompletenessSignals, RelativeDocumentPath,
    RootError, TraversalBudget, TraversalCounters, TraversalReport, traverse_root, visit_root,
    visit_root_paths, visit_root_with_evidence, visit_root_with_evidence_filtered,
};
pub use verify::{VerifyError, VerifySummary, verify_originals};
