pub(crate) mod evidence;

use core::fmt;
use std::ops::Range;
use std::path::Path;

use veilrag_core::policy::is_advisory;
use veilrag_core::registry::{
    BUILTIN_DETECTOR_COUNT, BuiltinDetector, builtin_scanner, is_builtin,
};
use veilrag_core::{DetectorId, IncompleteReason, ScanBudget, ScanStatus, Scanner, Severity, Span};
use veilrag_extract::{
    ExtractionConfig, ExtractionOutcome, IncompletenessSignals, RelativeDocumentPath,
    StructuredError, StructuredFormat, StructuredLimit, StructuredSegment, TraversalBudget,
    TraversalCounters, UnreadableReason, parse_structured, visit_root,
    visit_root_with_evidence_filtered,
};

#[allow(unused_imports)]
pub(crate) use evidence::{
    BoundedEvidenceCollector, CollectedDocumentEvidence, ConsumerError, DocumentEvidenceConsumer,
    DocumentFinding, DocumentScanEvidence, DocumentScanStatus, EvidenceLimits, EvidenceScanOutcome,
    SourceEvidence,
};

/// Per-detector finding counts indexed directly by [`BuiltinDetector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DetectorCounts {
    counts: [usize; BUILTIN_DETECTOR_COUNT],
}

impl Default for DetectorCounts {
    fn default() -> Self {
        Self {
            counts: [0; BUILTIN_DETECTOR_COUNT],
        }
    }
}

impl DetectorCounts {
    pub(crate) const fn get(&self, detector: BuiltinDetector) -> usize {
        self.counts[detector.index()]
    }

    pub(crate) fn increment(&mut self, detector: BuiltinDetector) -> Result<(), ScanFailure> {
        let slot = &mut self.counts[detector.index()];
        let next = slot.checked_add(1).ok_or(ScanFailure::Internal)?;
        *slot = next;
        Ok(())
    }

    pub(crate) fn total(&self) -> u128 {
        self.counts.iter().map(|&count| count as u128).sum()
    }

    #[cfg(test)]
    pub(crate) fn set(&mut self, detector: BuiltinDetector, count: usize) {
        self.counts[detector.index()] = count;
    }
}

/// Counts shown in the English scan summary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Summary {
    pub(crate) discovered: usize,
    pub(crate) analyzed: usize,
    pub(crate) advisory_review: usize,
    pub(crate) unreadable: usize,
    pub(crate) unsupported: usize,
    pub(crate) truncated: usize,
    pub(crate) findings: DetectorCounts,
    pub(crate) incomplete: bool,
}

impl Summary {
    pub(crate) const fn detector_count(&self, detector: BuiltinDetector) -> usize {
        self.findings.get(detector)
    }

    pub(crate) fn total_findings(&self) -> u128 {
        self.findings.total()
    }
}

/// Active incompleteness reasons in contractual warning order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct IncompleteReasons {
    pub(crate) omitted_paths: bool,
    pub(crate) missing_digest: bool,
    pub(crate) truncated_file: bool,
    pub(crate) unreadable_file: bool,
    pub(crate) unsupported_file: bool,
    pub(crate) rejected_link: bool,
    pub(crate) skipped_non_regular: bool,
    pub(crate) directory_read_failure: bool,
    pub(crate) containment_violation: bool,
    pub(crate) directory_cycle: bool,
    pub(crate) max_files_exceeded: bool,
    pub(crate) max_depth_exceeded: bool,
    pub(crate) max_directory_entries_exceeded: bool,
    pub(crate) structured_syntax: bool,
    pub(crate) json_depth_exceeded: bool,
    pub(crate) segments_exceeded: bool,
    pub(crate) checkpoints_exceeded: bool,
    pub(crate) decoded_bytes_exceeded: bool,
    pub(crate) metadata_bytes_exceeded: bool,
    pub(crate) allocation_exceeded: bool,
    pub(crate) invalid_mapping: bool,
    pub(crate) candidate_budget_exhausted: bool,
    pub(crate) result_budget_exhausted: bool,
}

impl IncompleteReasons {
    fn merge(&mut self, other: Self) {
        self.omitted_paths |= other.omitted_paths;
        self.missing_digest |= other.missing_digest;
        self.truncated_file |= other.truncated_file;
        self.unreadable_file |= other.unreadable_file;
        self.unsupported_file |= other.unsupported_file;
        self.rejected_link |= other.rejected_link;
        self.skipped_non_regular |= other.skipped_non_regular;
        self.directory_read_failure |= other.directory_read_failure;
        self.containment_violation |= other.containment_violation;
        self.directory_cycle |= other.directory_cycle;
        self.max_files_exceeded |= other.max_files_exceeded;
        self.max_depth_exceeded |= other.max_depth_exceeded;
        self.max_directory_entries_exceeded |= other.max_directory_entries_exceeded;
        self.structured_syntax |= other.structured_syntax;
        self.json_depth_exceeded |= other.json_depth_exceeded;
        self.segments_exceeded |= other.segments_exceeded;
        self.checkpoints_exceeded |= other.checkpoints_exceeded;
        self.decoded_bytes_exceeded |= other.decoded_bytes_exceeded;
        self.metadata_bytes_exceeded |= other.metadata_bytes_exceeded;
        self.allocation_exceeded |= other.allocation_exceeded;
        self.invalid_mapping |= other.invalid_mapping;
        self.candidate_budget_exhausted |= other.candidate_budget_exhausted;
        self.result_budget_exhausted |= other.result_budget_exhausted;
    }

    fn apply_signals(&mut self, signals: IncompletenessSignals) {
        self.truncated_file |= signals.truncated_file;
        self.unreadable_file |= signals.unreadable_file;
        self.unsupported_file |= signals.unsupported_file;
        self.rejected_link |= signals.rejected_link;
        self.skipped_non_regular |= signals.skipped_non_regular;
        self.directory_read_failure |= signals.directory_read_failure;
        self.containment_violation |= signals.containment_violation;
        self.directory_cycle |= signals.directory_cycle;
        self.max_files_exceeded |= signals.max_files_exceeded;
        self.max_depth_exceeded |= signals.max_depth_exceeded;
        self.max_directory_entries_exceeded |= signals.max_directory_entries_exceeded;
    }

    fn mark_scanner_reason(&mut self, reason: IncompleteReason) {
        match reason {
            IncompleteReason::CandidateBudgetExhausted => self.candidate_budget_exhausted = true,
            IncompleteReason::ResultBudgetExhausted => self.result_budget_exhausted = true,
        }
    }

    fn mark_structured_reason(&mut self, error: StructuredError) {
        match error {
            StructuredError::Syntax => self.structured_syntax = true,
            StructuredError::Limit(StructuredLimit::FileBytes) => self.truncated_file = true,
            StructuredError::Limit(StructuredLimit::JsonDepth) => self.json_depth_exceeded = true,
            StructuredError::Limit(StructuredLimit::Segments) => self.segments_exceeded = true,
            StructuredError::Limit(StructuredLimit::Checkpoints) => {
                self.checkpoints_exceeded = true;
            }
            StructuredError::Limit(StructuredLimit::DecodedBytes) => {
                self.decoded_bytes_exceeded = true;
            }
            StructuredError::Limit(StructuredLimit::MetadataBytes) => {
                self.metadata_bytes_exceeded = true;
            }
            StructuredError::Limit(StructuredLimit::Allocation) => {
                self.allocation_exceeded = true;
            }
            StructuredError::InvalidMapping => self.invalid_mapping = true,
            StructuredError::ConsumerStopped => {}
        }
    }

    pub(crate) fn warnings(&self) -> impl Iterator<Item = &'static str> {
        [
            (
                self.omitted_paths,
                "unrepresentable or conflicting source paths omitted",
            ),
            (self.missing_digest, "original digest unavailable"),
            (self.truncated_file, "truncated file"),
            (self.unreadable_file, "unreadable file"),
            (self.unsupported_file, "unsupported file"),
            (self.rejected_link, "rejected link"),
            (self.skipped_non_regular, "skipped non-regular entry"),
            (self.directory_read_failure, "directory read failure"),
            (self.containment_violation, "containment violation"),
            (self.directory_cycle, "directory cycle"),
            (self.max_files_exceeded, "file limit exceeded"),
            (self.max_depth_exceeded, "depth limit exceeded"),
            (
                self.max_directory_entries_exceeded,
                "directory entry limit exceeded",
            ),
            (self.structured_syntax, "structured syntax error"),
            (self.json_depth_exceeded, "JSON nesting limit exceeded"),
            (self.segments_exceeded, "segment limit exceeded"),
            (
                self.checkpoints_exceeded,
                "escape checkpoint limit exceeded",
            ),
            (self.decoded_bytes_exceeded, "decoded byte limit exceeded"),
            (
                self.metadata_bytes_exceeded,
                "mapping metadata limit exceeded",
            ),
            (
                self.allocation_exceeded,
                "structured allocation limit exceeded",
            ),
            (self.invalid_mapping, "invalid structured mapping"),
            (
                self.candidate_budget_exhausted,
                "candidate budget exhausted",
            ),
            (self.result_budget_exhausted, "result budget exhausted"),
        ]
        .into_iter()
        .filter_map(|(active, label)| active.then_some(label))
    }

    pub(crate) fn is_incomplete(&self) -> bool {
        self.warnings().next().is_some()
    }
}

/// Successful scan totals and warnings for output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ScanOutcome {
    pub(crate) summary: Summary,
    pub(crate) reasons: IncompleteReasons,
    pub(crate) max_severity: Option<Severity>,
}

impl ScanOutcome {
    /// Returns whether a configured threshold is met by the retained findings.
    pub(crate) fn meets_threshold(&self, threshold: Option<Severity>) -> bool {
        let Some(threshold) = threshold else {
            return false;
        };
        self.max_severity
            .is_some_and(|max_severity| max_severity >= threshold)
    }
}

/// Scan-level failure categories safe to map to CLI exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanFailure {
    InvalidRoot,
    Internal,
}

impl fmt::Display for ScanFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRoot => formatter.write_str("invalid scan root"),
            Self::Internal => formatter.write_str("internal failure"),
        }
    }
}

impl std::error::Error for ScanFailure {}

/// Maps a scan result to the contractual CLI status, preserving `--allow-incomplete`
/// and mapping internal/consumer failures to [`crate::status::Status::Internal`] (4).
#[allow(dead_code)]
pub(crate) fn scan_status(
    result: &Result<ScanOutcome, ScanFailure>,
    fail_on: Option<Severity>,
    allow_incomplete: bool,
) -> crate::status::Status {
    use crate::status::{Status, resolve};

    match result {
        Ok(outcome) => {
            let threshold = if outcome.meets_threshold(fail_on) {
                Status::Threshold
            } else {
                Status::Success
            };
            let completeness = if outcome.summary.incomplete && !allow_incomplete {
                Status::Incomplete
            } else {
                Status::Success
            };
            resolve(completeness, threshold)
        }
        Err(ScanFailure::InvalidRoot) => Status::Usage,
        Err(ScanFailure::Internal) => Status::Internal,
    }
}

fn build_scanner(budget: ScanBudget) -> Result<Scanner, ScanFailure> {
    builtin_scanner(budget).map_err(|_| ScanFailure::Internal)
}

/// Scans one local file or directory with the standard limits using the legacy
/// traversal path so normal CLI behavior is preserved on every platform.
pub(crate) fn scan_root(root: &Path) -> Result<ScanOutcome, ScanFailure> {
    let scanner = build_scanner(ScanBudget::default())?;
    scan_root_with_scanner(
        root,
        ExtractionConfig::default(),
        TraversalBudget::default(),
        &scanner,
    )
}

/// Scans one local file or directory through T12.1 evidence-carrying traversal,
/// delivering per-document evidence to `consumer` strictly before batch
/// aggregation.
///
/// Any consumer error immediately aborts scanning and maps to
/// [`ScanFailure::Internal`] (exit status 4) without advertising successful
/// evidence.
#[allow(dead_code)]
pub(crate) fn scan_root_with_evidence<C: DocumentEvidenceConsumer>(
    root: &Path,
    consumer: &mut C,
) -> Result<EvidenceScanOutcome, ScanFailure> {
    let scanner = build_scanner(ScanBudget::default())?;
    scan_root_with_evidence_and_scanner(
        root,
        ExtractionConfig::default(),
        TraversalBudget::default(),
        &scanner,
        consumer,
    )
}

#[allow(dead_code)]
pub(crate) fn scan_root_with_evidence_and_scanner<C: DocumentEvidenceConsumer>(
    root: &Path,
    extraction: ExtractionConfig,
    budget: TraversalBudget,
    scanner: &Scanner,
    consumer: &mut C,
) -> Result<EvidenceScanOutcome, ScanFailure> {
    scan_root_with_evidence_filtered_and_scanner(
        root,
        extraction,
        budget,
        scanner,
        |_| true,
        consumer,
    )
}

pub(crate) fn scan_root_with_evidence_filtered<C, P>(
    root: &Path,
    filter: P,
    consumer: &mut C,
) -> Result<EvidenceScanOutcome, ScanFailure>
where
    C: DocumentEvidenceConsumer,
    P: FnMut(&RelativeDocumentPath<'_>) -> bool,
{
    let scanner = build_scanner(ScanBudget::default())?;
    scan_root_with_evidence_filtered_and_scanner(
        root,
        ExtractionConfig::default(),
        TraversalBudget::default(),
        &scanner,
        filter,
        consumer,
    )
}

fn scan_root_with_evidence_filtered_and_scanner<C, P>(
    root: &Path,
    extraction: ExtractionConfig,
    budget: TraversalBudget,
    scanner: &Scanner,
    filter: P,
    consumer: &mut C,
) -> Result<EvidenceScanOutcome, ScanFailure>
where
    C: DocumentEvidenceConsumer,
    P: FnMut(&RelativeDocumentPath<'_>) -> bool,
{
    let mut accumulator = BatchAccumulator::default();
    let mut internal_failure = false;

    let traversal = visit_root_with_evidence_filtered(root, extraction, budget, filter, |visit| {
        if internal_failure {
            drop(visit);
            return;
        }
        let source = match SourceEvidence::from_visit(&visit) {
            Ok(source) => source,
            Err(_) => {
                internal_failure = true;
                drop(visit);
                return;
            }
        };
        let counted_analyzed = is_traversal_analyzed(visit.outcome());
        let scanned = scan_extraction_outcome(scanner, visit.outcome());
        // Drop owned `DocumentEvidence` / `SensitiveText` before invoking the
        // consumer so extracted text is wiped immediately.
        drop(visit);

        let scanned = match scanned {
            Ok(scanned) => scanned,
            Err(_) => {
                internal_failure = true;
                return;
            }
        };
        if deliver_and_aggregate(
            source,
            scanned,
            counted_analyzed,
            consumer,
            &mut accumulator,
        )
        .is_err()
        {
            internal_failure = true;
        }
    });

    if internal_failure {
        return Err(ScanFailure::Internal);
    }
    let traversal = traversal.map_err(|_| ScanFailure::InvalidRoot)?;
    let scan = accumulator.finish(traversal.counters(), traversal.signals())?;
    Ok(EvidenceScanOutcome { scan, traversal })
}

#[allow(dead_code)]
fn process_document_visit<C: DocumentEvidenceConsumer>(
    scanner: &Scanner,
    source: SourceEvidence<'_>,
    outcome: &ExtractionOutcome,
    consumer: &mut C,
    accumulator: &mut BatchAccumulator,
) -> Result<(), ScanFailure> {
    let counted_analyzed = is_traversal_analyzed(outcome);
    let scanned = scan_extraction_outcome(scanner, outcome)?;
    deliver_and_aggregate(source, scanned, counted_analyzed, consumer, accumulator)
}

#[allow(dead_code)]
fn deliver_and_aggregate<C: DocumentEvidenceConsumer>(
    source: SourceEvidence<'_>,
    scanned: ScannedDocument,
    counted_analyzed: bool,
    consumer: &mut C,
    accumulator: &mut BatchAccumulator,
) -> Result<(), ScanFailure> {
    let evidence = DocumentScanEvidence::new(
        source,
        scanned.status,
        scanned.reasons,
        scanned.findings,
        scanned.candidates_evaluated,
    )?;
    // Deliver per-document evidence strictly BEFORE aggregating into batch totals.
    consumer
        .consume(&evidence)
        .map_err(|_| ScanFailure::Internal)?;
    accumulator.aggregate_document(
        evidence.status(),
        evidence.reasons(),
        evidence.findings(),
        counted_analyzed,
    )
}

fn scan_root_with_scanner(
    root: &Path,
    extraction: ExtractionConfig,
    budget: TraversalBudget,
    scanner: &Scanner,
) -> Result<ScanOutcome, ScanFailure> {
    let mut accumulator = BatchAccumulator::default();
    let mut internal_failure = false;

    let traversal = visit_root(root, extraction, budget, |outcome| {
        if internal_failure {
            drop(outcome);
            return;
        }
        let counted_analyzed = is_traversal_analyzed(&outcome);
        let scanned = scan_extraction_outcome(scanner, &outcome);
        drop(outcome);

        let scanned = match scanned {
            Ok(scanned) => scanned,
            Err(_) => {
                internal_failure = true;
                return;
            }
        };
        if accumulator
            .aggregate_document(
                scanned.status,
                scanned.reasons,
                &scanned.findings,
                counted_analyzed,
            )
            .is_err()
        {
            internal_failure = true;
        }
    });

    if internal_failure {
        return Err(ScanFailure::Internal);
    }
    let (counters, signals) = traversal.map_err(|_| ScanFailure::InvalidRoot)?;
    accumulator.finish(counters, signals)
}

fn is_traversal_analyzed(outcome: &ExtractionOutcome) -> bool {
    matches!(
        outcome,
        ExtractionOutcome::Extracted(_) | ExtractionOutcome::Structured { .. }
    )
}

#[derive(Default)]
struct BatchAccumulator {
    summary: Summary,
    reasons: IncompleteReasons,
    scanner_incomplete_files: usize,
    complete_documents: usize,
    documents_delivered: usize,
    total_findings: u128,
    max_severity: Option<Severity>,
}

impl BatchAccumulator {
    fn aggregate_document(
        &mut self,
        status: DocumentScanStatus,
        doc_reasons: IncompleteReasons,
        findings: &[DocumentFinding],
        counted_analyzed: bool,
    ) -> Result<(), ScanFailure> {
        self.documents_delivered = self
            .documents_delivered
            .checked_add(1)
            .ok_or(ScanFailure::Internal)?;
        let mut has_advisory = false;
        for finding in findings {
            record_finding(
                &mut self.summary,
                &mut self.max_severity,
                finding.detector_id(),
                finding.severity(),
            )?;
            has_advisory |= is_advisory(finding.detector_id());
            self.total_findings = self
                .total_findings
                .checked_add(1)
                .ok_or(ScanFailure::Internal)?;
        }
        if has_advisory {
            self.summary.advisory_review = self
                .summary
                .advisory_review
                .checked_add(1)
                .ok_or(ScanFailure::Internal)?;
        }
        self.reasons.merge(doc_reasons);
        match status {
            DocumentScanStatus::Complete => {
                self.complete_documents = self
                    .complete_documents
                    .checked_add(1)
                    .ok_or(ScanFailure::Internal)?;
            }
            DocumentScanStatus::Incomplete => {
                if counted_analyzed {
                    self.scanner_incomplete_files = self
                        .scanner_incomplete_files
                        .checked_add(1)
                        .ok_or(ScanFailure::Internal)?;
                }
            }
        }
        Ok(())
    }

    fn finish(
        mut self,
        counters: TraversalCounters,
        signals: IncompletenessSignals,
    ) -> Result<ScanOutcome, ScanFailure> {
        self.reasons.apply_signals(signals);
        if self.documents_delivered != counters.files_discovered() {
            return Err(ScanFailure::Internal);
        }
        self.summary.discovered = counters.files_discovered();
        self.summary.unreadable = counters.files_unreadable();
        self.summary.unsupported = counters.files_unsupported();
        self.summary.truncated = counters.files_truncated();
        self.summary.analyzed = counters
            .files_analyzed()
            .checked_sub(self.scanner_incomplete_files)
            .ok_or(ScanFailure::Internal)?;
        if self.summary.analyzed != self.complete_documents {
            return Err(ScanFailure::Internal);
        }
        if self.summary.advisory_review > self.summary.discovered {
            return Err(ScanFailure::Internal);
        }
        if self.summary.total_findings() != self.total_findings {
            return Err(ScanFailure::Internal);
        }
        self.summary.incomplete = self.reasons.is_incomplete();
        Ok(ScanOutcome {
            summary: self.summary,
            reasons: self.reasons,
            max_severity: self.max_severity,
        })
    }
}

struct ScannedDocument {
    status: DocumentScanStatus,
    reasons: IncompleteReasons,
    findings: Vec<DocumentFinding>,
    candidates_evaluated: usize,
}

fn scan_extraction_outcome(
    scanner: &Scanner,
    outcome: &ExtractionOutcome,
) -> Result<ScannedDocument, ScanFailure> {
    match outcome {
        ExtractionOutcome::Extracted(text) => {
            let source = text.as_str();
            let report = scanner.scan(source).map_err(|_| ScanFailure::Internal)?;
            if report.findings().len() > scanner.budget().max_results() {
                return Err(ScanFailure::Internal);
            }
            let mut findings = Vec::with_capacity(report.findings().len());
            for finding in report.findings() {
                if !is_builtin(finding.detector_id()) {
                    return Err(ScanFailure::Internal);
                }
                let span = finding
                    .span()
                    .validate(source)
                    .map_err(|_| ScanFailure::Internal)?;
                findings.push(DocumentFinding::new(
                    finding.detector_id(),
                    span,
                    finding.severity(),
                ));
            }
            findings.sort();

            let mut reasons = IncompleteReasons::default();
            let status = match report.status() {
                ScanStatus::Complete => DocumentScanStatus::Complete,
                ScanStatus::Incomplete(reason) => {
                    reasons.mark_scanner_reason(reason);
                    DocumentScanStatus::Incomplete
                }
            };
            Ok(ScannedDocument {
                status,
                reasons,
                findings,
                candidates_evaluated: report.candidates_evaluated(),
            })
        }
        ExtractionOutcome::Structured { text, format } => {
            scan_structured(scanner, text.as_str(), *format, false)
        }
        ExtractionOutcome::StructuredPrefix { text, format, .. } => {
            scan_structured(scanner, text.as_str(), *format, true)
        }
        ExtractionOutcome::Empty => Ok(ScannedDocument {
            status: DocumentScanStatus::Complete,
            reasons: IncompleteReasons::default(),
            findings: Vec::new(),
            candidates_evaluated: 0,
        }),
        ExtractionOutcome::Truncated { .. } => Ok(ScannedDocument {
            status: DocumentScanStatus::Incomplete,
            reasons: IncompleteReasons {
                truncated_file: true,
                ..IncompleteReasons::default()
            },
            findings: Vec::new(),
            candidates_evaluated: 0,
        }),
        ExtractionOutcome::Unsupported => Ok(ScannedDocument {
            status: DocumentScanStatus::Incomplete,
            reasons: IncompleteReasons {
                unsupported_file: true,
                ..IncompleteReasons::default()
            },
            findings: Vec::new(),
            candidates_evaluated: 0,
        }),
        ExtractionOutcome::Unreadable(reason) => Ok(ScannedDocument {
            status: DocumentScanStatus::Incomplete,
            reasons: IncompleteReasons {
                unreadable_file: true,
                rejected_link: matches!(reason, UnreadableReason::RejectedLink),
                ..IncompleteReasons::default()
            },
            findings: Vec::new(),
            candidates_evaluated: 0,
        }),
    }
}

fn scan_structured(
    scanner: &Scanner,
    source: &str,
    format: StructuredFormat,
    truncated: bool,
) -> Result<ScannedDocument, ScanFailure> {
    scan_structured_with(scanner, source, truncated, |source, truncated, consumer| {
        parse_structured(format, source, truncated, &mut |segment| consumer(segment))
    })
}

trait SegmentView {
    fn decoded(&self) -> &str;
    fn map_range(&self, decoded: Range<usize>) -> Option<Range<usize>>;
}

impl SegmentView for StructuredSegment {
    fn decoded(&self) -> &str {
        self.as_str()
    }

    fn map_range(&self, decoded: Range<usize>) -> Option<Range<usize>> {
        StructuredSegment::map_range(self, decoded)
    }
}

fn scan_structured_with<P>(
    scanner: &Scanner,
    source: &str,
    truncated: bool,
    parse: P,
) -> Result<ScannedDocument, ScanFailure>
where
    P: FnOnce(
        &str,
        bool,
        &mut dyn FnMut(&dyn SegmentView) -> Result<(), StructuredError>,
    ) -> Result<(), StructuredError>,
{
    let mut session = scanner.scan_session();
    let mut findings = Vec::new();
    let mut segment_findings = Vec::new();
    let mut internal_failure = None;
    let max_results = scanner.budget().max_results();

    let result = {
        let mut consumer = |segment: &dyn SegmentView| {
            let report = match session.scan_segment(segment.decoded()) {
                Ok(report) => report,
                Err(_) => {
                    internal_failure = Some(ScanFailure::Internal);
                    return Err(StructuredError::ConsumerStopped);
                }
            };
            // Reject unrecognized detector IDs before span mapping so internal
            // registry errors (status 4) always take precedence over invalid
            // mapping incompleteness (status 3).
            segment_findings.clear();
            for finding in report.findings() {
                if !is_builtin(finding.detector_id()) {
                    segment_findings.clear();
                    internal_failure = Some(ScanFailure::Internal);
                    return Err(StructuredError::ConsumerStopped);
                }
            }
            // Validate the complete field mapping before making any of its
            // findings visible, so an invalid atom discards the whole field.
            for finding in report.findings() {
                let Some(original) = segment.map_range(finding.span().as_range()) else {
                    segment_findings.clear();
                    return Err(StructuredError::InvalidMapping);
                };
                let Ok(span) = Span::new(source, original.start, original.end) else {
                    segment_findings.clear();
                    return Err(StructuredError::InvalidMapping);
                };
                segment_findings.push(DocumentFinding::new(
                    finding.detector_id(),
                    span,
                    finding.severity(),
                ));
            }
            let Some(next_len) = findings.len().checked_add(segment_findings.len()) else {
                segment_findings.clear();
                internal_failure = Some(ScanFailure::Internal);
                return Err(StructuredError::ConsumerStopped);
            };
            if next_len > max_results {
                segment_findings.clear();
                internal_failure = Some(ScanFailure::Internal);
                return Err(StructuredError::ConsumerStopped);
            }
            findings.append(&mut segment_findings);
            if report.is_complete() {
                Ok(())
            } else {
                Err(StructuredError::ConsumerStopped)
            }
        };
        parse(source, truncated, &mut consumer)
    };

    if let Some(failure) = internal_failure {
        return Err(failure);
    }

    let mut reasons = IncompleteReasons::default();
    if truncated {
        reasons.truncated_file = true;
    }

    let status = match (result, session.status()) {
        (Ok(()), ScanStatus::Complete) if !truncated => DocumentScanStatus::Complete,
        (Err(StructuredError::ConsumerStopped), ScanStatus::Incomplete(reason)) => {
            reasons.mark_scanner_reason(reason);
            DocumentScanStatus::Incomplete
        }
        (Err(StructuredError::ConsumerStopped), ScanStatus::Complete) => {
            return Err(ScanFailure::Internal);
        }
        (Err(error), status) => {
            reasons.mark_structured_reason(error);
            if let ScanStatus::Incomplete(reason) = status {
                reasons.mark_scanner_reason(reason);
            }
            DocumentScanStatus::Incomplete
        }
        (Ok(()), ScanStatus::Incomplete(_)) | (Ok(()), ScanStatus::Complete) => {
            return Err(ScanFailure::Internal);
        }
    };

    findings.sort();
    Ok(ScannedDocument {
        status,
        reasons,
        findings,
        candidates_evaluated: session.candidates_evaluated(),
    })
}

fn record_finding(
    summary: &mut Summary,
    max_severity: &mut Option<Severity>,
    detector_id: DetectorId,
    severity: Severity,
) -> Result<(), ScanFailure> {
    let detector = BuiltinDetector::from_id(detector_id).ok_or(ScanFailure::Internal)?;
    summary.findings.increment(detector)?;
    *max_severity = Some(match *max_severity {
        Some(current) => current.max(severity),
        None => severity,
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::fs;
    use std::ops::Range;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{
        BatchAccumulator, DocumentFinding, DocumentScanStatus, IncompleteReasons, ScanFailure,
        ScanOutcome, SegmentView, Summary, build_scanner, record_finding, scan_root_with_scanner,
        scan_structured_with,
    };
    use veilrag_core::registry::{BUILTIN_DETECTOR_COUNT, BuiltinDetector};
    use veilrag_core::{
        Detector, DetectorId, ScanBudget, ScanContext, ScanStop, Scanner, Severity, Span,
    };
    use veilrag_extract::{ExtractionConfig, StructuredError, StructuredLimit, TraversalBudget};

    static NEXT_ID: AtomicUsize = AtomicUsize::new(1);

    struct TempTree {
        path: PathBuf,
    }

    impl TempTree {
        fn new(label: &str) -> Result<Self, Box<dyn Error>> {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "veilrag-scan-unit-{label}-{}-{id}",
                std::process::id()
            ));
            if path.exists() {
                fs::remove_dir_all(&path)?;
            }
            fs::create_dir_all(&path)?;
            Ok(Self { path })
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn write(&self, relative: &str, bytes: &[u8]) -> Result<PathBuf, Box<dyn Error>> {
            let path = self.path.join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&path, bytes)?;
            Ok(path)
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[cfg(unix)]
    #[test]
    fn artifact_round_trip_and_redacted_projection() -> Result<(), Box<dyn Error>> {
        use crate::manifest::ArtifactOptions;
        use std::os::unix::fs::PermissionsExt;
        use veilrag_core::manifest::{TargetAiSystem, parse_manifest_bytes};

        let tree = TempTree::new("artifacts")?;
        tree.write("source/path-marker.txt", b"content-marker@example.org")?;
        tree.write("source/con.txt", b"omitted")?;
        let root = tree.path().join("source");
        for redact in [false, true] {
            let output = tree
                .path()
                .join(if redact { "report" } else { "inventory" });
            let options = ArtifactOptions {
                output: output.clone(),
                redact,
                target: if redact {
                    None
                } else {
                    Some(TargetAiSystem::new("label-marker")?)
                },
            };
            let destination = options.preflight(&root).map_err(|_| "preflight failed")?;
            let scan = options.publish(&root, destination)?;
            assert!(scan.summary.incomplete && scan.reasons.omitted_paths);
            assert!(scan.meets_threshold(Some(Severity::Medium)));
            assert_eq!(fs::metadata(&output)?.permissions().mode() & 0o777, 0o600);
            let wire = fs::read_to_string(output)?;
            assert_eq!(
                parse_manifest_bytes(wire.as_bytes())?.to_json_string()?,
                wire
            );
            assert!(wire.contains(r#""omitted_documents":1"#));
            assert!(!wire.contains("content-marker") && !wire.contains("con.txt"));
            for field in [
                "path-marker",
                "label-marker",
                "sha256_original",
                r#""documents""#,
                r#""start""#,
            ] {
                assert_eq!(wire.contains(field), !redact);
            }
        }
        Ok(())
    }

    struct FixedDetector {
        id: DetectorId,
        bad_span: bool,
        severity: Severity,
    }

    impl Detector for FixedDetector {
        fn id(&self) -> DetectorId {
            self.id
        }

        fn severity(&self) -> Severity {
            self.severity
        }

        fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
            if input.is_empty() {
                return Ok(());
            }
            if self.bad_span {
                ctx.emit_range(0, input.len().saturating_add(1))
            } else {
                ctx.emit_range(0, 1)
            }
        }
    }

    struct StubSegment<'a> {
        decoded: &'a str,
        source_start: usize,
    }

    impl SegmentView for StubSegment<'_> {
        fn decoded(&self) -> &str {
            self.decoded
        }

        fn map_range(&self, decoded: Range<usize>) -> Option<Range<usize>> {
            let start = self.source_start.checked_add(decoded.start)?;
            let end = self.source_start.checked_add(decoded.end)?;
            Some(start..end)
        }
    }

    fn run_with_scanner(root: &Path, scanner: &Scanner) -> Result<super::ScanOutcome, ScanFailure> {
        scan_root_with_scanner(
            root,
            ExtractionConfig::default(),
            TraversalBudget::default(),
            scanner,
        )
    }

    #[test]
    fn default_scanner_registers_all_builtins_once() -> Result<(), Box<dyn Error>> {
        let scanner = build_scanner(ScanBudget::default())?;
        let ids: Vec<&str> = scanner
            .detectors()
            .map(|metadata| metadata.id().as_str())
            .collect();
        assert_eq!(
            ids,
            vec![
                "cif",
                "context_biometric",
                "context_employment",
                "context_genetic",
                "context_health",
                "context_union",
                "dni",
                "email",
                "es_phone",
                "iban",
                "nie",
                "nif",
                "nuss",
                "payment_card",
                "secret_anthropic",
                "secret_aws_access_key_id",
                "secret_connection_string",
                "secret_github",
                "secret_jwt",
                "secret_openai",
                "secret_pem_private_key",
                "secret_stripe",
            ]
        );
        Ok(())
    }

    #[test]
    fn builtin_detectors_have_exact_severity_mapping_and_cardinality() -> Result<(), Box<dyn Error>>
    {
        let scanner = build_scanner(ScanBudget::default())?;
        let detectors: Vec<(&str, Severity)> = scanner
            .detectors()
            .map(|metadata| (metadata.id().as_str(), metadata.severity()))
            .collect();

        assert_eq!(
            detectors,
            vec![
                ("cif", Severity::Medium),
                ("context_biometric", Severity::Low),
                ("context_employment", Severity::Low),
                ("context_genetic", Severity::Low),
                ("context_health", Severity::Low),
                ("context_union", Severity::Low),
                ("dni", Severity::High),
                ("email", Severity::Medium),
                ("es_phone", Severity::Medium),
                ("iban", Severity::Critical),
                ("nie", Severity::High),
                ("nif", Severity::High),
                ("nuss", Severity::High),
                ("payment_card", Severity::Critical),
                ("secret_anthropic", Severity::Critical),
                ("secret_aws_access_key_id", Severity::High),
                ("secret_connection_string", Severity::Critical),
                ("secret_github", Severity::Critical),
                ("secret_jwt", Severity::High),
                ("secret_openai", Severity::Critical),
                ("secret_pem_private_key", Severity::Critical),
                ("secret_stripe", Severity::Critical),
            ]
        );
        assert_eq!(detectors.len(), BUILTIN_DETECTOR_COUNT);
        Ok(())
    }

    #[test]
    fn severity_levels_are_strictly_ordered() {
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::High < Severity::Critical);
    }

    fn outcome_with_max_severity(max_severity: Option<Severity>) -> ScanOutcome {
        ScanOutcome {
            summary: Summary::default(),
            reasons: IncompleteReasons::default(),
            max_severity,
        }
    }

    #[test]
    fn meets_threshold_handles_absent_and_all_severity_boundaries() {
        let severities = [
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ];

        let no_findings = outcome_with_max_severity(None);
        assert!(!no_findings.meets_threshold(None));
        for threshold in severities {
            assert!(
                !no_findings.meets_threshold(Some(threshold)),
                "no findings must not meet {threshold:?}"
            );
        }

        for max_severity in severities {
            let outcome = outcome_with_max_severity(Some(max_severity));
            assert!(!outcome.meets_threshold(None));
            for threshold in severities {
                assert_eq!(
                    outcome.meets_threshold(Some(threshold)),
                    max_severity >= threshold,
                    "max={max_severity:?}, threshold={threshold:?}"
                );
            }
        }
    }

    #[test]
    fn empty_file_counts_as_analyzed() -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("empty")?;
        let file = tree.write("empty.txt", b"")?;
        let scanner = build_scanner(ScanBudget::default())?;

        let outcome = run_with_scanner(&file, &scanner)?;

        assert_eq!(
            outcome.summary,
            Summary {
                discovered: 1,
                analyzed: 1,
                ..Summary::default()
            }
        );
        assert!(!outcome.summary.incomplete);
        assert_eq!(outcome.max_severity, None);
        assert!(!outcome.meets_threshold(None));
        assert!(!outcome.meets_threshold(Some(Severity::Low)));
        assert_eq!(outcome.reasons, IncompleteReasons::default());
        assert_eq!(outcome.reasons.warnings().count(), 0);
        Ok(())
    }

    #[test]
    fn candidate_budget_marks_incomplete_and_retains_prior_findings() -> Result<(), Box<dyn Error>>
    {
        let tree = TempTree::new("candidate-budget")?;
        let file = tree.write("two-dni.txt", b"ID 12345678Z ID 12345678Z")?;
        let scanner = build_scanner(ScanBudget::new(1, 100))?;

        let outcome = run_with_scanner(&file, &scanner)?;

        assert_eq!(outcome.summary.discovered, 1);
        assert_eq!(outcome.summary.analyzed, 0);
        assert_eq!(outcome.summary.detector_count(BuiltinDetector::Dni), 1);
        assert_eq!(outcome.max_severity, Some(Severity::High));
        assert!(!outcome.meets_threshold(None));
        assert!(outcome.meets_threshold(Some(Severity::Low)));
        assert!(outcome.meets_threshold(Some(Severity::Medium)));
        assert!(outcome.meets_threshold(Some(Severity::High)));
        assert!(!outcome.meets_threshold(Some(Severity::Critical)));
        assert!(outcome.summary.incomplete);
        assert!(outcome.reasons.candidate_budget_exhausted);
        assert!(!outcome.reasons.result_budget_exhausted);
        let warnings: Vec<&str> = outcome.reasons.warnings().collect();
        assert_eq!(warnings, vec!["candidate budget exhausted"]);
        Ok(())
    }

    #[test]
    fn result_budget_marks_incomplete_and_retains_prior_findings() -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("result-budget")?;
        let file = tree.write("two-dni.txt", b"ID 12345678Z ID 12345678Z")?;
        let scanner = build_scanner(ScanBudget::new(100, 1))?;

        let outcome = run_with_scanner(&file, &scanner)?;

        assert_eq!(outcome.summary.discovered, 1);
        assert_eq!(outcome.summary.analyzed, 0);
        assert_eq!(outcome.summary.detector_count(BuiltinDetector::Dni), 1);
        assert_eq!(outcome.max_severity, Some(Severity::High));
        assert!(!outcome.meets_threshold(None));
        assert!(outcome.meets_threshold(Some(Severity::Low)));
        assert!(outcome.meets_threshold(Some(Severity::Medium)));
        assert!(outcome.meets_threshold(Some(Severity::High)));
        assert!(!outcome.meets_threshold(Some(Severity::Critical)));
        assert!(outcome.summary.incomplete);
        assert!(!outcome.reasons.candidate_budget_exhausted);
        assert!(outcome.reasons.result_budget_exhausted);
        let warnings: Vec<&str> = outcome.reasons.warnings().collect();
        assert_eq!(warnings, vec!["result budget exhausted"]);
        Ok(())
    }

    #[test]
    fn controlled_structured_producer_retains_prefix_findings_and_stops_on_shared_budget()
    -> Result<(), Box<dyn Error>> {
        let scanner = build_scanner(ScanBudget::new(100, 1))?;
        let source = "12345678Z 12345678Z trailing";
        let mut produced = 0usize;

        let doc = scan_structured_with(&scanner, source, false, |_, _, consumer| {
            produced += 1;
            consumer(&StubSegment {
                decoded: "12345678Z",
                source_start: 0,
            })?;
            produced += 1;
            consumer(&StubSegment {
                decoded: "12345678Z",
                source_start: 10,
            })?;
            produced += 1;
            Ok(())
        })?;

        assert!(doc.status.is_incomplete());
        assert_eq!(produced, 2);
        assert_eq!(doc.findings.len(), 1);
        assert_eq!(doc.findings[0].detector_id().as_str(), "dni");
        assert_eq!(doc.findings[0].range(), 0..9);
        assert_eq!(doc.findings[0].severity(), Severity::High);
        assert!(doc.reasons.result_budget_exhausted);
        assert!(!doc.reasons.structured_syntax);
        Ok(())
    }

    #[test]
    fn controlled_structured_producer_distinguishes_syntax_limits_and_mapping_failures()
    -> Result<(), Box<dyn Error>> {
        let scanner = build_scanner(ScanBudget::default())?;
        let source = "12345678Z";

        let doc = scan_structured_with(&scanner, source, false, |_, _, consumer| {
            consumer(&StubSegment {
                decoded: "12345678Z",
                source_start: 0,
            })?;
            Err(StructuredError::Syntax)
        })?;
        assert!(doc.status.is_incomplete());
        assert_eq!(doc.findings.len(), 1);
        assert_eq!(doc.findings[0].range(), 0..9);
        assert!(doc.reasons.structured_syntax);

        let doc = scan_structured_with(
            &scanner,
            source,
            false,
            |_, _, _: &mut dyn FnMut(&dyn SegmentView) -> Result<(), StructuredError>| {
                Err(StructuredError::Limit(StructuredLimit::JsonDepth))
            },
        )?;
        assert!(doc.status.is_incomplete());
        assert!(doc.reasons.json_depth_exceeded);

        let doc = scan_structured_with(&scanner, source, false, |_, _, consumer| {
            consumer(&StubSegment {
                decoded: "12345678Z",
                source_start: usize::MAX,
            })
        })?;
        assert!(doc.status.is_incomplete());
        assert!(doc.findings.is_empty());
        assert!(doc.reasons.invalid_mapping);
        Ok(())
    }

    #[test]
    fn field_atomic_mapping_discards_entire_bad_field_while_retaining_prior_fields()
    -> Result<(), Box<dyn Error>> {
        struct PartialBadSegment<'a> {
            decoded: &'a str,
            valid_prefix_len: usize,
            source_start: usize,
            bad_range: Option<Range<usize>>,
        }

        impl SegmentView for PartialBadSegment<'_> {
            fn decoded(&self) -> &str {
                self.decoded
            }

            fn map_range(&self, decoded: Range<usize>) -> Option<Range<usize>> {
                if decoded.end <= self.valid_prefix_len {
                    let start = self.source_start.checked_add(decoded.start)?;
                    let end = self.source_start.checked_add(decoded.end)?;
                    Some(start..end)
                } else {
                    self.bad_range.clone()
                }
            }
        }

        let scanner = build_scanner(ScanBudget::default())?;
        // Include multibyte 'é' (2 bytes at 10..12) to test UTF-8 boundary rejection too.
        let source = "12345678Z é 00123456S 00000000T";

        // Case 1: second finding in field 2 returns None from map_range -> whole field 2 discarded.
        let doc_none = scan_structured_with(&scanner, source, false, |_, _, consumer| {
            consumer(&StubSegment {
                decoded: "12345678Z",
                source_start: 0,
            })?;
            consumer(&PartialBadSegment {
                decoded: "00123456S 00000000T",
                valid_prefix_len: 9,
                source_start: 13,
                bad_range: None,
            })
        })?;
        assert!(doc_none.status.is_incomplete());
        assert!(doc_none.reasons.invalid_mapping);
        assert_eq!(doc_none.findings.len(), 1);
        assert_eq!(doc_none.findings[0].range(), 0..9);

        // Case 2: second finding in field 2 maps into middle of UTF-8 'é' (byte 11) -> whole field 2 discarded.
        let doc_mid_utf8 = scan_structured_with(&scanner, source, false, |_, _, consumer| {
            consumer(&StubSegment {
                decoded: "12345678Z",
                source_start: 0,
            })?;
            consumer(&PartialBadSegment {
                decoded: "00123456S 00000000T",
                valid_prefix_len: 9,
                source_start: 13,
                bad_range: Some(11..22),
            })
        })?;
        assert!(doc_mid_utf8.status.is_incomplete());
        assert!(doc_mid_utf8.reasons.invalid_mapping);
        assert_eq!(doc_mid_utf8.findings.len(), 1);
        assert_eq!(doc_mid_utf8.findings[0].range(), 0..9);

        // Case 3: field hits budget exhaustion AND invalid mapping in the same segment -> both reasons recorded, field discarded.
        let tiny_scanner = build_scanner(ScanBudget::new(100, 2))?;
        let doc_combined = scan_structured_with(&tiny_scanner, source, false, |_, _, consumer| {
            consumer(&StubSegment {
                decoded: "12345678Z",
                source_start: 0,
            })?;
            consumer(&PartialBadSegment {
                decoded: "00123456S 00000000T",
                valid_prefix_len: 0,
                source_start: 13,
                bad_range: None,
            })
        })?;
        assert!(doc_combined.status.is_incomplete());
        assert!(doc_combined.reasons.invalid_mapping);
        assert!(doc_combined.reasons.result_budget_exhausted);
        assert_eq!(doc_combined.findings.len(), 1);
        assert_eq!(doc_combined.findings[0].range(), 0..9);
        Ok(())
    }

    #[test]
    fn directory_scan_combines_traversal_and_scanner_signals() -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("combined-signals")?;
        tree.write("a.txt", b"ID 12345678Z ID 12345678Z")?;
        tree.write("b.bin", b"ID 12345678Z")?;
        let scanner = build_scanner(ScanBudget::new(1, 100))?;

        let outcome = run_with_scanner(tree.path(), &scanner)?;

        assert_eq!(outcome.summary.discovered, 2);
        assert_eq!(outcome.summary.analyzed, 0);
        assert_eq!(outcome.summary.unsupported, 1);
        assert_eq!(outcome.summary.unreadable, 0);
        assert_eq!(outcome.summary.truncated, 0);
        assert_eq!(outcome.summary.detector_count(BuiltinDetector::Dni), 1);
        assert_eq!(outcome.max_severity, Some(Severity::High));
        assert!(outcome.meets_threshold(Some(Severity::High)));
        assert!(!outcome.meets_threshold(Some(Severity::Critical)));
        assert!(outcome.summary.incomplete);
        assert!(outcome.reasons.unsupported_file);
        assert!(outcome.reasons.candidate_budget_exhausted);
        let warnings: Vec<&str> = outcome.reasons.warnings().collect();
        assert_eq!(
            warnings,
            vec!["unsupported file", "candidate budget exhausted"]
        );
        Ok(())
    }

    #[test]
    fn complete_scans_track_max_severity_and_threshold_boundaries() -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("complete-thresholds")?;
        let email = tree.write("email.txt", b"Email: alice@example.com")?;
        let scanner = build_scanner(ScanBudget::default())?;

        let email_outcome = run_with_scanner(&email, &scanner)?;
        assert!(!email_outcome.summary.incomplete);
        assert_eq!(
            email_outcome.summary.detector_count(BuiltinDetector::Email),
            1
        );
        assert_eq!(email_outcome.max_severity, Some(Severity::Medium));
        assert!(!email_outcome.meets_threshold(None));
        assert!(email_outcome.meets_threshold(Some(Severity::Low)));
        assert!(email_outcome.meets_threshold(Some(Severity::Medium)));
        assert!(!email_outcome.meets_threshold(Some(Severity::High)));
        assert!(!email_outcome.meets_threshold(Some(Severity::Critical)));

        let mixed = TempTree::new("mixed-thresholds")?;
        mixed.write("a-medium.txt", b"Email: alice@example.com")?;
        mixed.write("b-high.txt", b"ID 12345678Z")?;
        mixed.write("c-critical.txt", b"IBAN: ES91 2100 0418 4502 0005 1332")?;
        let mixed_outcome = run_with_scanner(mixed.path(), &scanner)?;
        assert!(!mixed_outcome.summary.incomplete);
        assert_eq!(
            mixed_outcome.summary.detector_count(BuiltinDetector::Email),
            1
        );
        assert_eq!(
            mixed_outcome.summary.detector_count(BuiltinDetector::Dni),
            1
        );
        assert_eq!(
            mixed_outcome.summary.detector_count(BuiltinDetector::Iban),
            1
        );
        assert_eq!(mixed_outcome.max_severity, Some(Severity::Critical));
        assert!(!mixed_outcome.meets_threshold(None));
        for threshold in [
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ] {
            assert!(mixed_outcome.meets_threshold(Some(threshold)));
        }
        Ok(())
    }

    #[test]
    fn max_severity_keeps_retained_maximum_regardless_of_finding_order()
    -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("max-order")?;
        let file = tree.write("text.txt", b"abc")?;
        let scanner = Scanner::builder()
            .register(FixedDetector {
                id: DetectorId::new("dni")?,
                bad_span: false,
                severity: Severity::Critical,
            })
            .register(FixedDetector {
                id: DetectorId::new("iban")?,
                bad_span: false,
                severity: Severity::Low,
            })
            .build()?;

        let outcome = run_with_scanner(&file, &scanner)?;

        assert_eq!(outcome.max_severity, Some(Severity::Critical));
        assert!(outcome.meets_threshold(Some(Severity::Critical)));
        assert!(!outcome.meets_threshold(None));
        Ok(())
    }

    #[test]
    fn missing_root_is_invalid_root() -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("missing-root")?;
        let scanner = build_scanner(ScanBudget::default())?;

        let result = run_with_scanner(&tree.path().join("missing.txt"), &scanner);

        assert_eq!(result, Err(ScanFailure::InvalidRoot));
        Ok(())
    }

    #[test]
    fn unrecognized_detector_id_is_internal_failure() -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("unknown-id")?;
        let file = tree.write("text.txt", b"abc")?;
        let scanner = Scanner::builder()
            .register(FixedDetector {
                id: DetectorId::new("unknown")?,
                bad_span: false,
                severity: Severity::High,
            })
            .build()?;

        let result = run_with_scanner(&file, &scanner);

        assert_eq!(result.err(), Some(ScanFailure::Internal));
        Ok(())
    }

    #[test]
    fn invalid_detector_span_is_internal_failure() -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("bad-span")?;
        let file = tree.write("text.txt", b"abc")?;
        let scanner = Scanner::builder()
            .register(FixedDetector {
                id: DetectorId::new("dni")?,
                bad_span: true,
                severity: Severity::High,
            })
            .build()?;

        let result = run_with_scanner(&file, &scanner);

        assert_eq!(result.err(), Some(ScanFailure::Internal));
        Ok(())
    }

    #[test]
    fn checked_addition_overflow_is_internal_failure() -> Result<(), Box<dyn Error>> {
        let mut summary = Summary::default();
        summary.findings.set(BuiltinDetector::Dni, usize::MAX);
        let mut max_severity = Some(Severity::Low);

        let result = record_finding(
            &mut summary,
            &mut max_severity,
            DetectorId::new("dni")?,
            Severity::High,
        );

        assert_eq!(result.err(), Some(ScanFailure::Internal));
        assert_eq!(summary.detector_count(BuiltinDetector::Dni), usize::MAX);
        assert_eq!(max_severity, Some(Severity::Low));

        // Overflow on a T14 advisory detector count or per-document advisory_review counter
        // also maps cleanly to ScanFailure::Internal (status 4).
        let mut adv_summary = Summary::default();
        adv_summary
            .findings
            .set(BuiltinDetector::ContextHealth, usize::MAX);
        let mut adv_max = None;
        let adv_result = record_finding(
            &mut adv_summary,
            &mut adv_max,
            DetectorId::new("context_health")?,
            Severity::Low,
        );
        assert_eq!(adv_result, Err(ScanFailure::Internal));
        assert_eq!(adv_max, None);

        let mut acc = BatchAccumulator::default();
        acc.summary.advisory_review = usize::MAX;
        let source = "salary: sample";
        let finding = DocumentFinding::new(
            BuiltinDetector::ContextEmployment.id(),
            Span::new(source, 0, 6)?,
            Severity::Low,
        );
        let acc_result = acc.aggregate_document(
            DocumentScanStatus::Complete,
            IncompleteReasons::default(),
            &[finding],
            true,
        );
        assert_eq!(acc_result, Err(ScanFailure::Internal));
        Ok(())
    }

    #[test]
    fn unknown_detector_id_in_structured_scan_overrides_invalid_mapping_with_internal()
    -> Result<(), Box<dyn Error>> {
        let scanner = Scanner::builder()
            .register(FixedDetector {
                id: DetectorId::new("unknown_structured")?,
                bad_span: false,
                severity: Severity::High,
            })
            .build()?;

        // Even when mapping would return None (invalid mapping -> status 3),
        // unrecognized detector ID must return ScanFailure::Internal (status 4).
        let result = scan_structured_with(&scanner, "abc", false, |_, _, consumer| {
            consumer(&StubSegment {
                decoded: "abc",
                source_start: usize::MAX,
            })
        });
        assert_eq!(result.err(), Some(ScanFailure::Internal));
        Ok(())
    }

    #[test]
    fn advisory_review_counts_once_per_document_including_incomplete_and_low_threshold()
    -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("advisory-batch")?;
        tree.write(
            "01_multi_advisory.txt",
            b"salary: synthetic\npayroll: synthetic\ndiagnosis: synthetic\n",
        )?;
        tree.write(
            "02_incomplete_advisory.json",
            br#"{"a":"salary: synthetic","b":"diagnosis: synthetic","broken":"#,
        )?;
        tree.write("03_secret_only.txt", b"AKIAABCDEFGHIJKLMNOP\n")?;
        let scanner = build_scanner(ScanBudget::default())?;

        let outcome = run_with_scanner(tree.path(), &scanner)?;
        assert_eq!(outcome.summary.discovered, 3);
        assert_eq!(outcome.summary.analyzed, 2);
        assert_eq!(outcome.summary.advisory_review, 2);
        assert_eq!(
            outcome
                .summary
                .detector_count(BuiltinDetector::ContextEmployment),
            3
        );
        assert_eq!(
            outcome
                .summary
                .detector_count(BuiltinDetector::ContextHealth),
            2
        );
        assert_eq!(
            outcome
                .summary
                .detector_count(BuiltinDetector::SecretAwsAccessKeyId),
            1
        );
        assert_eq!(outcome.summary.total_findings(), 6);
        assert!(outcome.summary.incomplete);
        assert_eq!(outcome.max_severity, Some(Severity::High));

        // Advisory-only single file sets max_severity = Low and meets only Low threshold.
        let adv_only = tree.write("04_advisory_only.txt", b"salario = ejemplo\n")?;
        let adv_outcome = run_with_scanner(&adv_only, &scanner)?;
        assert!(!adv_outcome.summary.incomplete);
        assert_eq!(adv_outcome.summary.advisory_review, 1);
        assert_eq!(adv_outcome.max_severity, Some(Severity::Low));
        assert!(adv_outcome.meets_threshold(Some(Severity::Low)));
        assert!(!adv_outcome.meets_threshold(Some(Severity::Medium)));
        Ok(())
    }
}
