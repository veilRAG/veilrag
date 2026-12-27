use core::fmt;
#[cfg(test)]
use std::ffi::OsString;
#[cfg(test)]
use std::path::PathBuf;

use veilrag_extract::{CommittedReceipt, DocumentFormat, ReadConsistency, RelativeDocumentPath};

#[cfg(test)]
use crate::scan::evidence::EvidenceLimits;
use crate::scan::evidence::{DocumentFinding, SourceEvidence};

/// Final per-document sanitization disposition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SanitizeDisposition {
    /// Staged bytes passed reparsing and rescanning and were exclusively committed.
    Published,
    /// Document could not be safely validated or published; no copy was emitted.
    Withheld,
}

/// Privacy-safe reason explaining why a document was withheld.
///
/// `Debug` and `Display` never interpolate paths, filenames, snippets,
/// digests, detector payloads, or OS error strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WithholdReason {
    TruncatedInput,
    UnsupportedInput,
    UnreadableInput,
    InconsistentRead,
    UnavailableOriginalEvidence,
    InvalidSyntax,
    LimitExceeded,
    InvalidMapping,
    ScannerBudgetExhausted,
    ForbiddenActionableField,
    MappingLimitExceeded,
    TokenExhausted,
    ByteLimitExceeded,
    StructureChanged,
    StageLimitExceeded,
    CopyLimitExceeded,
    InvalidStagedOutput,
    StagedBudgetExhausted,
    ResidualActionableFinding,
    OperationalFailure,
}

impl fmt::Display for WithholdReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::TruncatedInput => "truncated input",
            Self::UnsupportedInput => "unsupported input",
            Self::UnreadableInput => "unreadable input",
            Self::InconsistentRead => "inconsistent original read",
            Self::UnavailableOriginalEvidence => "unavailable original evidence",
            Self::InvalidSyntax => "invalid document syntax",
            Self::LimitExceeded => "document limit exceeded",
            Self::InvalidMapping => "invalid source span mapping",
            Self::ScannerBudgetExhausted => "scanner budget exhausted",
            Self::ForbiddenActionableField => "actionable match in non-editable field",
            Self::MappingLimitExceeded => "sanitization mapping limit exceeded",
            Self::TokenExhausted => "sanitization pseudonym ordinals exhausted",
            Self::ByteLimitExceeded => "sanitization byte limit exceeded",
            Self::StructureChanged => "rewritten document structure changed",
            Self::StageLimitExceeded => "staged output byte limit exceeded",
            Self::CopyLimitExceeded => "batch copy limit exceeded",
            Self::InvalidStagedOutput => "staged output failed validation",
            Self::StagedBudgetExhausted => "staged rescan budget exhausted",
            Self::ResidualActionableFinding => "residual actionable finding in staged output",
            Self::OperationalFailure => "operational publication failure",
        };
        formatter.write_str(label)
    }
}

/// Borrowed neutral output filename paired with the committed T12.3 receipt.
///
/// `Debug` omits the filename and digest bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct PublishedCopy<'a> {
    neutral_name: &'a str,
    receipt: CommittedReceipt,
}

#[allow(dead_code)]
impl<'a> PublishedCopy<'a> {
    pub(crate) const fn new(neutral_name: &'a str, receipt: CommittedReceipt) -> Self {
        Self {
            neutral_name,
            receipt,
        }
    }

    pub(crate) const fn neutral_name(&self) -> &'a str {
        self.neutral_name
    }

    pub(crate) const fn receipt(&self) -> CommittedReceipt {
        self.receipt
    }
}

impl fmt::Debug for PublishedCopy<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PublishedCopy")
            .field("bytes_written", &self.receipt.bytes_written())
            .finish_non_exhaustive()
    }
}

/// Privacy-safe error returned by a [`SanitizeObserver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum SanitizeObserverError {
    /// Observer retention bound was exceeded.
    CapacityExceeded,
    /// Observer encountered an internal or output failure.
    Internal,
}

impl fmt::Display for SanitizeObserverError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CapacityExceeded => formatter.write_str("sanitize observer capacity exceeded"),
            Self::Internal => formatter.write_str("sanitize observer failed"),
        }
    }
}

impl std::error::Error for SanitizeObserverError {}

/// Per-document sanitization evidence delivered synchronously to a bounded
/// T16.4-ready observer as each document finishes.
///
/// Invariants enforced at construction:
/// - `Published` has `published_copy = Some(_)` and `withhold_reason = None`.
/// - `Withheld` has `published_copy = None`, `withhold_reason = Some(_)`, and
///   `requires_advisory_review = false`.
///
/// `Debug` omits paths, generated filenames, digest bytes and raw content.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct SanitizeDocumentEvidence<'a> {
    source: SourceEvidence<'a>,
    disposition: SanitizeDisposition,
    withhold_reason: Option<WithholdReason>,
    original_findings: &'a [DocumentFinding],
    requires_advisory_review: bool,
    published_copy: Option<PublishedCopy<'a>>,
}

#[allow(dead_code)]
impl<'a> SanitizeDocumentEvidence<'a> {
    pub(crate) fn published(
        source: SourceEvidence<'a>,
        original_findings: &'a [DocumentFinding],
        requires_advisory_review: bool,
        published_copy: PublishedCopy<'a>,
    ) -> Self {
        Self {
            source,
            disposition: SanitizeDisposition::Published,
            withhold_reason: None,
            original_findings,
            requires_advisory_review,
            published_copy: Some(published_copy),
        }
    }

    pub(crate) fn withheld(
        source: SourceEvidence<'a>,
        withhold_reason: WithholdReason,
        original_findings: &'a [DocumentFinding],
    ) -> Self {
        Self {
            source,
            disposition: SanitizeDisposition::Withheld,
            withhold_reason: Some(withhold_reason),
            original_findings,
            requires_advisory_review: false,
            published_copy: None,
        }
    }

    pub(crate) const fn source(&self) -> &SourceEvidence<'a> {
        &self.source
    }

    pub(crate) const fn relative_path(&self) -> RelativeDocumentPath<'a> {
        self.source.relative_path()
    }

    pub(crate) const fn format(&self) -> Option<DocumentFormat> {
        self.source.format()
    }

    pub(crate) const fn bytes_read(&self) -> usize {
        self.source.bytes_read()
    }

    pub(crate) const fn read_consistency(&self) -> ReadConsistency {
        self.source.read_consistency()
    }

    pub(crate) const fn original_sha256(&self) -> Option<[u8; 32]> {
        self.source.sha256()
    }

    pub(crate) const fn disposition(&self) -> SanitizeDisposition {
        self.disposition
    }

    pub(crate) const fn is_published(&self) -> bool {
        matches!(self.disposition, SanitizeDisposition::Published)
    }

    pub(crate) const fn withhold_reason(&self) -> Option<WithholdReason> {
        self.withhold_reason
    }

    pub(crate) const fn original_findings(&self) -> &'a [DocumentFinding] {
        self.original_findings
    }

    pub(crate) const fn requires_advisory_review(&self) -> bool {
        self.requires_advisory_review
    }

    pub(crate) const fn published_copy(&self) -> Option<PublishedCopy<'a>> {
        self.published_copy
    }
}

impl fmt::Debug for SanitizeDocumentEvidence<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SanitizeDocumentEvidence")
            .field("source", &self.source)
            .field("disposition", &self.disposition)
            .field("withhold_reason", &self.withhold_reason)
            .field("original_finding_count", &self.original_findings.len())
            .field("requires_advisory_review", &self.requires_advisory_review)
            .field("published_copy", &self.published_copy)
            .finish()
    }
}

/// Final batch-level counts and coverage for stdout rendering and observer completion.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SanitizeBatchSummary {
    pub(crate) published: usize,
    pub(crate) withheld: usize,
    pub(crate) review_required: usize,
    pub(crate) incomplete: bool,
}

/// Bounded synchronous observer seam for T16.4 manifest integration.
///
/// Receives each finalized document in stable traversal order and exactly one
/// [`on_batch_complete`] notification after all known outcomes are established.
pub(crate) trait SanitizeObserver {
    fn on_document(
        &mut self,
        evidence: &SanitizeDocumentEvidence<'_>,
    ) -> Result<(), SanitizeObserverError>;

    fn on_batch_complete(
        &mut self,
        summary: &SanitizeBatchSummary,
    ) -> Result<(), SanitizeObserverError>;
}

/// Production no-op observer for plain `veilrag sanitize` runs without manifests.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct NoopSanitizeObserver;

impl SanitizeObserver for NoopSanitizeObserver {
    fn on_document(
        &mut self,
        _evidence: &SanitizeDocumentEvidence<'_>,
    ) -> Result<(), SanitizeObserverError> {
        Ok(())
    }

    fn on_batch_complete(
        &mut self,
        _summary: &SanitizeBatchSummary,
    ) -> Result<(), SanitizeObserverError> {
        Ok(())
    }
}

/// Owned per-document snapshot captured by [`BoundedSanitizeRecorder`] for
/// verifying observer ordering, bounds and field semantics.
///
/// `Debug` omits path components, generated names, digests and raw text.
#[cfg(test)]
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RecordedSanitizeDocument {
    pub(crate) relative_components: Vec<OsString>,
    pub(crate) format: Option<DocumentFormat>,
    pub(crate) bytes_read: usize,
    pub(crate) read_consistency: ReadConsistency,
    pub(crate) original_sha256: Option<[u8; 32]>,
    pub(crate) disposition: SanitizeDisposition,
    pub(crate) withhold_reason: Option<WithholdReason>,
    pub(crate) original_findings: Vec<DocumentFinding>,
    pub(crate) requires_advisory_review: bool,
    pub(crate) neutral_name: Option<String>,
    pub(crate) receipt: Option<CommittedReceipt>,
}

#[cfg(test)]
#[allow(dead_code)]
impl RecordedSanitizeDocument {
    pub(crate) fn from_borrowed(evidence: &SanitizeDocumentEvidence<'_>) -> Self {
        Self {
            relative_components: evidence.relative_path().components().to_vec(),
            format: evidence.format(),
            bytes_read: evidence.bytes_read(),
            read_consistency: evidence.read_consistency(),
            original_sha256: evidence.original_sha256(),
            disposition: evidence.disposition(),
            withhold_reason: evidence.withhold_reason(),
            original_findings: evidence.original_findings().to_vec(),
            requires_advisory_review: evidence.requires_advisory_review(),
            neutral_name: evidence
                .published_copy()
                .map(|copy| copy.neutral_name().to_owned()),
            receipt: evidence.published_copy().map(|copy| copy.receipt()),
        }
    }

    pub(crate) fn relative_path_buf(&self) -> PathBuf {
        let mut path = PathBuf::new();
        for component in &self.relative_components {
            path.push(component);
        }
        path
    }
}

#[cfg(test)]
impl fmt::Debug for RecordedSanitizeDocument {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecordedSanitizeDocument")
            .field("relative_components", &self.relative_components.len())
            .field("format", &self.format)
            .field("bytes_read", &self.bytes_read)
            .field("read_consistency", &self.read_consistency)
            .field("has_original_sha256", &self.original_sha256.is_some())
            .field("disposition", &self.disposition)
            .field("withhold_reason", &self.withhold_reason)
            .field("original_findings", &self.original_findings.len())
            .field("requires_advisory_review", &self.requires_advisory_review)
            .field("has_receipt", &self.receipt.is_some())
            .finish()
    }
}

/// Bounded recording observer used in tests to verify ordering, receipt
/// preservation, completion counts and failure handling.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct BoundedSanitizeRecorder {
    limits: EvidenceLimits,
    records: Vec<RecordedSanitizeDocument>,
    total_findings: usize,
    completed: usize,
    last_summary: Option<SanitizeBatchSummary>,
    fail_on_document_visit: Option<usize>,
    fail_on_complete: bool,
}

#[cfg(test)]
#[allow(dead_code)]
impl BoundedSanitizeRecorder {
    pub(crate) fn new(limits: EvidenceLimits) -> Self {
        Self {
            limits,
            records: Vec::new(),
            total_findings: 0,
            completed: 0,
            last_summary: None,
            fail_on_document_visit: None,
            fail_on_complete: false,
        }
    }

    pub(crate) fn with_fail_on_complete(mut self, fail: bool) -> Self {
        self.fail_on_complete = fail;
        self
    }

    pub(crate) fn with_fail_on_document_visit(mut self, visit: Option<usize>) -> Self {
        self.fail_on_document_visit = visit;
        self
    }

    pub(crate) fn records(&self) -> &[RecordedSanitizeDocument] {
        &self.records
    }

    pub(crate) fn completed(&self) -> usize {
        self.completed
    }

    pub(crate) fn last_summary(&self) -> Option<SanitizeBatchSummary> {
        self.last_summary
    }
}

#[cfg(test)]
impl Default for BoundedSanitizeRecorder {
    fn default() -> Self {
        Self::new(EvidenceLimits::default())
    }
}

#[cfg(test)]
impl SanitizeObserver for BoundedSanitizeRecorder {
    fn on_document(
        &mut self,
        evidence: &SanitizeDocumentEvidence<'_>,
    ) -> Result<(), SanitizeObserverError> {
        let visit_index = self.records.len() + 1;
        if self.fail_on_document_visit == Some(visit_index) {
            return Err(SanitizeObserverError::Internal);
        }
        if self.records.len() >= self.limits.max_documents() {
            return Err(SanitizeObserverError::CapacityExceeded);
        }
        let Some(next_findings) = self
            .total_findings
            .checked_add(evidence.original_findings().len())
        else {
            return Err(SanitizeObserverError::CapacityExceeded);
        };
        if next_findings > self.limits.max_total_findings() {
            return Err(SanitizeObserverError::CapacityExceeded);
        }
        self.records
            .push(RecordedSanitizeDocument::from_borrowed(evidence));
        self.total_findings = next_findings;
        Ok(())
    }

    fn on_batch_complete(
        &mut self,
        summary: &SanitizeBatchSummary,
    ) -> Result<(), SanitizeObserverError> {
        self.completed += 1;
        self.last_summary = Some(*summary);
        if self.fail_on_complete {
            Err(SanitizeObserverError::Internal)
        } else {
            Ok(())
        }
    }
}
