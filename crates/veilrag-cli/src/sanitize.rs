mod artifact;
pub(crate) mod evidence;
mod output;
#[cfg(test)]
pub(crate) mod test_support;

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use veilrag_core::registry::{BuiltinDetector, builtin_scanner};
use veilrag_core::sanitizer::{self, Action, Mode, PlanError, Token};
use veilrag_core::{ScanBudget, ScanStatus, Scanner, Span};
use veilrag_extract::rewrite::{self, FieldKind, Replacement, RewriteError};
use veilrag_extract::{
    DocumentFormat, DocumentVisit, ExtractionConfig, ExtractionOutcome, OutputDirectory,
    OutputDirectoryConfig, OutputPreflightError, PreflightedOutputDir, ReadConsistency,
    SensitiveText, StructuredFormat, TraversalBudget, visit_root_with_evidence_filtered,
};

use self::evidence::{
    NoopSanitizeObserver, PublishedCopy, SanitizeBatchSummary, SanitizeDocumentEvidence,
    SanitizeObserver, WithholdCause, WithholdReason,
};
use self::output::{OutputPublisher, StageBeginError, StagePublishError, StageWriteError};
use crate::scan::evidence::{DocumentFinding, SourceEvidence};
use crate::status::{Status, resolve};
use crate::summary;

const INCOMPLETE_WARNING: &str =
    "Warning: sanitize batch is incomplete; one or more inputs were withheld or omitted.";
const REVIEW_WARNING: &str = "Warning: advisory context findings require human review; review the entire output batch before downstream ingestion.";
const OPERATIONAL_ERROR: &str = "Error: operational failure.";

const PREFLIGHT_UNSUPPORTED_ERROR: &str =
    "Error: private output publication is unavailable on this platform or environment.";
const PREFLIGHT_INVALID_SOURCE_ERROR: &str = "Error: invalid sanitize source directory.";
const PREFLIGHT_DESTINATION_EXISTS_ERROR: &str = "Error: output directory already exists.";
const PREFLIGHT_OVERLAPPING_ERROR: &str =
    "Error: output directory must be disjoint from the source directory.";
const PREFLIGHT_LINK_ERROR: &str =
    "Error: symbolic links are not permitted in source or output paths.";
const PREFLIGHT_INVALID_DESTINATION_ERROR: &str = "Error: invalid or unsafe output destination.";

/// Privacy-safe preflight rejection mapped to CLI exit status `2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SanitizePreflightError {
    UnsupportedPlatform,
    InvalidSource,
    DestinationExists,
    OverlappingDestination,
    RejectedLink,
    InvalidDestination,
}

impl SanitizePreflightError {
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::UnsupportedPlatform => PREFLIGHT_UNSUPPORTED_ERROR,
            Self::InvalidSource => PREFLIGHT_INVALID_SOURCE_ERROR,
            Self::DestinationExists => PREFLIGHT_DESTINATION_EXISTS_ERROR,
            Self::OverlappingDestination => PREFLIGHT_OVERLAPPING_ERROR,
            Self::RejectedLink => PREFLIGHT_LINK_ERROR,
            Self::InvalidDestination => PREFLIGHT_INVALID_DESTINATION_ERROR,
        }
    }
}

impl core::fmt::Display for SanitizePreflightError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(self.message())
    }
}

impl std::error::Error for SanitizePreflightError {}

impl From<OutputPreflightError> for SanitizePreflightError {
    fn from(error: OutputPreflightError) -> Self {
        match error {
            OutputPreflightError::UnsupportedPlatform => Self::UnsupportedPlatform,
            OutputPreflightError::DestinationExists => Self::DestinationExists,
            OutputPreflightError::OverlappingDestination => Self::OverlappingDestination,
            OutputPreflightError::RejectedLink => Self::RejectedLink,
            OutputPreflightError::InvalidProtectedRoot => Self::InvalidSource,
            OutputPreflightError::InvalidPath
            | OutputPreflightError::TraversalRejected
            | OutputPreflightError::ParentNotFound
            | OutputPreflightError::InvalidDestination
            | OutputPreflightError::PermissionDenied
            | OutputPreflightError::Io(_) => Self::InvalidDestination,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct SanitizeExecutionConfig {
    pub(crate) mode: Mode,
    pub(crate) extraction: ExtractionConfig,
    pub(crate) traversal: TraversalBudget,
}

impl SanitizeExecutionConfig {
    pub(crate) fn new(mode: Mode) -> Self {
        Self {
            mode,
            extraction: ExtractionConfig::default(),
            traversal: TraversalBudget::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SanitizeBatchOutcome {
    pub(crate) summary: SanitizeBatchSummary,
    pub(crate) status: Status,
}

pub(crate) trait ScannerPair {
    fn source_scanner(&self, visit_index: usize) -> &Scanner;
    fn staged_scanner(&self, visit_index: usize) -> &Scanner;
}

struct SharedScanner(Scanner);

impl ScannerPair for SharedScanner {
    fn source_scanner(&self, _visit_index: usize) -> &Scanner {
        &self.0
    }

    fn staged_scanner(&self, _visit_index: usize) -> &Scanner {
        &self.0
    }
}

/// Executes the `veilrag sanitize` command end-to-end against `stdout` and `stderr`.
pub(crate) fn run_command<W: Write, E: Write>(
    source: &Path,
    output_dir: &Path,
    mode: Mode,
    artifact: Option<crate::manifest::ArtifactOptions>,
    stdout: &mut W,
    stderr: &mut E,
) -> Status {
    let preflighted = match preflight_sanitize(source, output_dir, OutputDirectoryConfig::default())
    {
        Ok(preflighted) => preflighted,
        Err(err) => {
            return write_stderr_line_status(stderr, err.message(), Status::Usage);
        }
    };

    let config = SanitizeExecutionConfig::new(mode);
    let mut observer: Box<dyn SanitizeObserver> = if let Some(options) = artifact {
        let Ok(destination) = options.preflight(source) else {
            return write_stderr_line_status(
                stderr,
                PREFLIGHT_INVALID_DESTINATION_ERROR,
                Status::Usage,
            );
        };
        if destination
            .ensure_disjoint_from_preflighted_dir(&preflighted)
            .is_err()
        {
            return write_stderr_line_status(
                stderr,
                PREFLIGHT_INVALID_DESTINATION_ERROR,
                Status::Usage,
            );
        }
        let Ok(inventory) =
            artifact::Inventory::prepare(source, config.traversal, options, destination)
        else {
            return emit_operational_error(stderr);
        };
        Box::new(inventory)
    } else {
        Box::new(NoopSanitizeObserver)
    };

    let Ok(scanner) = builtin_scanner(ScanBudget::default()) else {
        return emit_operational_error(stderr);
    };

    let mut output_directory = match preflighted.create() {
        Ok(dir) => dir,
        Err(_) => {
            return emit_operational_error(stderr);
        }
    };

    let scanners = SharedScanner(scanner);
    let outcome = execute_sanitize_pipeline(
        source,
        config,
        &scanners,
        &mut output_directory,
        observer.as_mut(),
    );

    emit_sanitize_streams(&outcome, stdout, stderr)
}

/// Validates platform support, disjoint fresh destination, and readable
/// non-link source directory before creating any output on disk.
pub(crate) fn preflight_sanitize(
    source: &Path,
    output_dir: &Path,
    output_config: OutputDirectoryConfig,
) -> Result<PreflightedOutputDir, SanitizePreflightError> {
    let preflighted = OutputDirectory::preflight(output_dir, &[source], output_config)?;
    preflight_source_directory(source)?;
    Ok(preflighted)
}

fn preflight_source_directory(source: &Path) -> Result<(), SanitizePreflightError> {
    if source.as_os_str().is_empty() || source.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(SanitizePreflightError::InvalidSource);
    }

    if let Some(probe) = source_link_probe_path(source)
        && let Ok(meta) = fs::symlink_metadata(&probe)
        && is_link_metadata(&meta)
    {
        return Err(SanitizePreflightError::RejectedLink);
    }

    let meta = fs::symlink_metadata(source).map_err(|_| SanitizePreflightError::InvalidSource)?;
    if is_link_metadata(&meta) {
        return Err(SanitizePreflightError::RejectedLink);
    }
    if !meta.file_type().is_dir() {
        return Err(SanitizePreflightError::InvalidSource);
    }

    fs::canonicalize(source).map_err(|_| SanitizePreflightError::InvalidSource)?;
    fs::read_dir(source).map_err(|_| SanitizePreflightError::InvalidSource)?;
    Ok(())
}

#[cfg(windows)]
fn is_link_metadata(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_link_metadata(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

#[cfg(unix)]
fn source_link_probe_path(path: &Path) -> Option<PathBuf> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let bytes = path.as_os_str().as_bytes();
    let mut end = bytes.len();
    loop {
        while end > 0 && bytes[end - 1] == b'/' {
            end -= 1;
        }
        if end >= 2 && bytes[end - 1] == b'.' && bytes[end - 2] == b'/' {
            end -= 2;
            continue;
        }
        break;
    }
    if end == 0 || end == bytes.len() {
        return None;
    }
    Some(PathBuf::from(OsStr::from_bytes(&bytes[..end])))
}

#[cfg(not(unix))]
fn source_link_probe_path(_path: &Path) -> Option<PathBuf> {
    None
}

/// Core synchronous sanitization pipeline shared by production CLI and fault tests.
pub(crate) fn execute_sanitize_pipeline<S, P, O>(
    source: &Path,
    config: SanitizeExecutionConfig,
    scanners: &S,
    publisher: &mut P,
    observer: &mut O,
) -> SanitizeBatchOutcome
where
    S: ScannerPair,
    P: OutputPublisher,
    O: SanitizeObserver + ?Sized,
{
    let mut state = BatchState::default();
    let discovery = observer.discovery_plan();
    if discovery.is_incomplete() || discovery.omitted() > 0 {
        state.incomplete = true;
        state.status = resolve(state.status, Status::Incomplete);
    }

    let traversal = visit_root_with_evidence_filtered(
        source,
        config.extraction,
        config.traversal,
        |path| discovery.accepts(path),
        |visit| {
            if state.stop_processing {
                drop(visit);
                return;
            }
            state.visit_index = state.visit_index.saturating_add(1);
            let visit_index = state.visit_index;
            match observer.before_document(visit.relative_path()) {
                Ok(true) => {}
                Ok(false) => {
                    state.omitted += 1;
                    state.incomplete = true;
                    state.status = resolve(state.status, Status::Incomplete);
                    return;
                }
                Err(_) => {
                    state.incomplete = true;
                    state.status = Status::Internal;
                    state.stop_processing = true;
                    return;
                }
            }
            process_visit(
                visit,
                visit_index,
                config.mode,
                scanners,
                publisher,
                observer,
                &mut state,
            );
        },
    );

    match traversal {
        Ok(summary) => {
            if summary.is_incomplete() {
                state.incomplete = true;
                state.status = resolve(state.status, Status::Incomplete);
            }
            if !state.stop_processing {
                let accounted = state
                    .published
                    .checked_add(state.withheld)
                    .and_then(|n| n.checked_add(state.omitted));
                if accounted != Some(summary.counters().files_discovered()) {
                    state.incomplete = true;
                    state.status = resolve(state.status, Status::Internal);
                }
            }
        }
        Err(_) => {
            state.incomplete = true;
            state.status = resolve(state.status, Status::Internal);
        }
    }

    let mut summary = SanitizeBatchSummary {
        published: state.published,
        withheld: state.withheld,
        review_required: state.review_required,
        incomplete: state.incomplete,
    };

    if observer.on_batch_complete(&summary).is_err() {
        summary.incomplete = true;
        state.status = resolve(state.status, Status::Internal);
    }

    SanitizeBatchOutcome {
        summary,
        status: state.status,
    }
}

struct BatchState {
    next_ordinal: u32,
    visit_index: usize,
    omitted: usize,
    published: usize,
    withheld: usize,
    review_required: usize,
    incomplete: bool,
    status: Status,
    stop_processing: bool,
}

impl Default for BatchState {
    fn default() -> Self {
        Self {
            next_ordinal: 1,
            visit_index: 0,
            omitted: 0,
            published: 0,
            withheld: 0,
            review_required: 0,
            incomplete: false,
            status: Status::Success,
            stop_processing: false,
        }
    }
}

impl BatchState {
    fn record_published(
        &mut self,
        source: SourceEvidence<'_>,
        original_findings: &[DocumentFinding],
        review_required: bool,
        published_copy: PublishedCopy<'_>,
        observer: &mut (impl SanitizeObserver + ?Sized),
        late_operational_error: bool,
    ) {
        let Some(next_ordinal) = self.next_ordinal.checked_add(1) else {
            self.incomplete = true;
            self.status = resolve(self.status, Status::Internal);
            self.stop_processing = true;
            return;
        };
        let Some(next_published) = self.published.checked_add(1) else {
            self.incomplete = true;
            self.status = resolve(self.status, Status::Internal);
            self.stop_processing = true;
            return;
        };
        self.next_ordinal = next_ordinal;
        self.published = next_published;
        if review_required {
            if let Some(next_review) = self.review_required.checked_add(1) {
                self.review_required = next_review;
            } else {
                self.incomplete = true;
                self.status = resolve(self.status, Status::Internal);
                self.stop_processing = true;
            }
        }

        let evidence = SanitizeDocumentEvidence::published(
            source,
            original_findings,
            review_required,
            published_copy,
        );
        if observer.on_document(&evidence).is_err() {
            self.incomplete = true;
            self.status = resolve(self.status, Status::Internal);
            self.stop_processing = true;
        }
        if late_operational_error {
            self.incomplete = true;
            self.status = resolve(self.status, Status::Internal);
            self.stop_processing = true;
        }
    }

    fn record_withheld(
        &mut self,
        source: SourceEvidence<'_>,
        reason: impl Into<WithholdCause>,
        original_findings: &[DocumentFinding],
        observer: &mut (impl SanitizeObserver + ?Sized),
        operational: bool,
    ) {
        if let Some(next_withheld) = self.withheld.checked_add(1) {
            self.withheld = next_withheld;
        } else {
            self.incomplete = true;
            self.status = resolve(self.status, Status::Internal);
            self.stop_processing = true;
            return;
        }
        self.incomplete = true;
        if operational {
            self.status = resolve(self.status, Status::Internal);
            self.stop_processing = true;
        } else {
            self.status = resolve(self.status, Status::Incomplete);
        }

        let evidence = SanitizeDocumentEvidence::withheld(source, reason.into(), original_findings);
        if observer.on_document(&evidence).is_err() {
            self.incomplete = true;
            self.status = resolve(self.status, Status::Internal);
            self.stop_processing = true;
        }
    }
}

enum OriginalPhaseResult {
    Ready {
        format: DocumentFormat,
        rewritten: SensitiveText,
        original_findings: Vec<DocumentFinding>,
        source_advisory: bool,
    },
    Withhold {
        reason: WithholdReason,
        original_findings: Vec<DocumentFinding>,
    },
    SourceBudget {
        reason: veilrag_core::IncompleteReason,
        original_findings: Vec<DocumentFinding>,
    },
    Operational {
        original_findings: Vec<DocumentFinding>,
    },
}

fn process_visit<S, P, O>(
    visit: DocumentVisit<'_>,
    visit_index: usize,
    mode: Mode,
    scanners: &S,
    publisher: &mut P,
    observer: &mut O,
    state: &mut BatchState,
) where
    S: ScannerPair,
    P: OutputPublisher,
    O: SanitizeObserver + ?Sized,
{
    let source_evidence = match SourceEvidence::from_visit(&visit) {
        Ok(evidence) => evidence,
        Err(_) => {
            drop(visit);
            state.incomplete = true;
            state.status = resolve(state.status, Status::Internal);
            state.stop_processing = true;
            return;
        }
    };

    let original_result = run_original_phase(
        &visit,
        source_evidence,
        mode,
        scanners.source_scanner(visit_index),
    );
    // Drop owned original extraction buffer immediately so original bytes are
    // zeroized before staging or observer notification.
    drop(visit);

    let (format, rewritten, original_findings, source_advisory) = match original_result {
        OriginalPhaseResult::Ready {
            format,
            rewritten,
            original_findings,
            source_advisory,
        } => (format, rewritten, original_findings, source_advisory),
        OriginalPhaseResult::Withhold {
            reason,
            original_findings,
        } => {
            state.record_withheld(source_evidence, reason, &original_findings, observer, false);
            return;
        }
        OriginalPhaseResult::SourceBudget {
            reason,
            original_findings,
        } => {
            state.record_withheld(
                source_evidence,
                WithholdCause::SourceBudget(reason),
                &original_findings,
                observer,
                false,
            );
            return;
        }
        OriginalPhaseResult::Operational { original_findings } => {
            state.record_withheld(
                source_evidence,
                WithholdReason::OperationalFailure,
                &original_findings,
                observer,
                true,
            );
            return;
        }
    };

    let neutral_name = format_neutral_name(state.next_ordinal, format);
    let mut staged = match publisher.begin_stage(&neutral_name, format, visit_index) {
        Ok(staged) => staged,
        Err(StageBeginError::CopyLimit) => {
            drop(rewritten);
            state.record_withheld(
                source_evidence,
                WithholdReason::CopyLimitExceeded,
                &original_findings,
                observer,
                false,
            );
            return;
        }
        Err(StageBeginError::Operational) => {
            drop(rewritten);
            state.record_withheld(
                source_evidence,
                WithholdReason::OperationalFailure,
                &original_findings,
                observer,
                true,
            );
            return;
        }
    };

    let write_result = staged.write_staged(rewritten.as_str().as_bytes());
    // Release and zeroize the pre-stage rewrite buffer before inspecting or
    // validating the actual staged bytes.
    drop(rewritten);

    if let Err(err) = write_result {
        let abort_result = staged.abort();
        match (err, abort_result) {
            (StageWriteError::StageLimit, Ok(())) => {
                state.record_withheld(
                    source_evidence,
                    WithholdReason::StageLimitExceeded,
                    &original_findings,
                    observer,
                    false,
                );
            }
            _ => {
                state.record_withheld(
                    source_evidence,
                    WithholdReason::OperationalFailure,
                    &original_findings,
                    observer,
                    true,
                );
            }
        }
        return;
    }

    let validation = validate_staged_bytes(
        format,
        staged.staged_bytes(),
        scanners.staged_scanner(visit_index),
    );

    let staged_advisory = match validation {
        StagedValidation::Valid { staged_advisory } => staged_advisory,
        StagedValidation::Withhold(reason) => {
            let abort_result = staged.abort();
            let operational = abort_result.is_err();
            let final_reason = if operational {
                WithholdReason::OperationalFailure
            } else {
                reason
            };
            state.record_withheld(
                source_evidence,
                final_reason,
                &original_findings,
                observer,
                operational,
            );
            return;
        }
        StagedValidation::Operational => {
            let _ = staged.abort();
            state.record_withheld(
                source_evidence,
                WithholdReason::OperationalFailure,
                &original_findings,
                observer,
                true,
            );
            return;
        }
    };

    let review_required = source_advisory || staged_advisory;
    match staged.publish() {
        Ok(published) => {
            state.record_published(
                source_evidence,
                &original_findings,
                review_required,
                PublishedCopy::new(&neutral_name, published.receipt()),
                observer,
                false,
            );
        }
        Err(StagePublishError::CommittedOperational { receipt }) => {
            state.record_published(
                source_evidence,
                &original_findings,
                review_required,
                PublishedCopy::new(&neutral_name, receipt),
                observer,
                true,
            );
        }
        Err(StagePublishError::PrecommitOperational) => {
            state.record_withheld(
                source_evidence,
                WithholdReason::OperationalFailure,
                &original_findings,
                observer,
                true,
            );
        }
    }
}

fn run_original_phase(
    visit: &DocumentVisit<'_>,
    source_evidence: SourceEvidence<'_>,
    mode: Mode,
    scanner: &Scanner,
) -> OriginalPhaseResult {
    if !source_evidence.is_consistent() {
        let reason = classify_non_consistent_withhold(visit.outcome(), visit.read_consistency());
        return OriginalPhaseResult::Withhold {
            reason,
            original_findings: Vec::new(),
        };
    }

    let (format, source_text) = match (visit.outcome(), visit.format()) {
        (ExtractionOutcome::Extracted(text), Some(format))
            if format.structured_format().is_none() =>
        {
            (format, text.as_str())
        }
        (ExtractionOutcome::Structured { text, format }, Some(doc_format))
            if doc_format.structured_format() == Some(*format) =>
        {
            (doc_format, text.as_str())
        }
        (ExtractionOutcome::Empty, Some(format)) => (format, ""),
        (ExtractionOutcome::StructuredPrefix { .. } | ExtractionOutcome::Truncated { .. }, _) => {
            return OriginalPhaseResult::Withhold {
                reason: WithholdReason::TruncatedInput,
                original_findings: Vec::new(),
            };
        }
        (ExtractionOutcome::Unsupported, _) => {
            return OriginalPhaseResult::Withhold {
                reason: WithholdReason::UnsupportedInput,
                original_findings: Vec::new(),
            };
        }
        (ExtractionOutcome::Unreadable(_), _) => {
            return OriginalPhaseResult::Withhold {
                reason: WithholdReason::UnreadableInput,
                original_findings: Vec::new(),
            };
        }
        _ => {
            return OriginalPhaseResult::Operational {
                original_findings: Vec::new(),
            };
        }
    };

    let doc = match rewrite::prepare(format, source_text) {
        Ok(doc) => doc,
        Err(RewriteError::Syntax) => {
            return OriginalPhaseResult::Withhold {
                reason: WithholdReason::InvalidSyntax,
                original_findings: Vec::new(),
            };
        }
        Err(RewriteError::Limit) => {
            return OriginalPhaseResult::Withhold {
                reason: WithholdReason::LimitExceeded,
                original_findings: Vec::new(),
            };
        }
        Err(RewriteError::InvalidMapping) => {
            return OriginalPhaseResult::Withhold {
                reason: WithholdReason::InvalidMapping,
                original_findings: Vec::new(),
            };
        }
        Err(
            RewriteError::AllocationFailed
            | RewriteError::UnsafeField
            | RewriteError::InvalidToken
            | RewriteError::StructureChanged,
        ) => {
            return OriginalPhaseResult::Operational {
                original_findings: Vec::new(),
            };
        }
    };

    let is_structured = format.structured_format().is_some();
    let max_results = scanner.budget().max_results();
    let mut session = scanner.scan_session();
    let mut decoded_views: Vec<&str> = Vec::new();
    if is_structured && decoded_views.try_reserve(doc.fields().len()).is_err() {
        return OriginalPhaseResult::Operational {
            original_findings: Vec::new(),
        };
    }

    let mut original_findings: Vec<DocumentFinding> = Vec::new();
    let mut field_findings: Vec<DocumentFinding> = Vec::new();
    let mut actions: Vec<Action<'_>> = Vec::new();
    let mut source_advisory = false;
    let mut forbidden_actionable_field = false;
    let mut invalid_mapping = false;

    for field in doc.fields() {
        let decoded = field.as_str();
        if is_structured {
            decoded_views.push(decoded);
        }

        let report = match session.scan_segment(decoded) {
            Ok(report) => report,
            Err(_) => {
                return OriginalPhaseResult::Operational { original_findings };
            }
        };

        // Validate every detector ID before mapping spans so unknown-detector
        // internal failures (status 4) always take precedence over status 3.
        for finding in report.findings() {
            if BuiltinDetector::from_id(finding.detector_id()).is_none() {
                return OriginalPhaseResult::Operational { original_findings };
            }
        }

        field_findings.clear();
        let mut field_actions: Vec<Action<'_>> = Vec::new();
        let mut field_advisory = false;
        let mut field_forbidden = false;

        for finding in report.findings() {
            let Some(detector) = BuiltinDetector::from_id(finding.detector_id()) else {
                return OriginalPhaseResult::Operational { original_findings };
            };
            let Some(mapped) = field.map_range(finding.span().as_range()) else {
                invalid_mapping = true;
                break;
            };
            let Ok(span) = Span::new(source_text, mapped.start, mapped.end) else {
                invalid_mapping = true;
                break;
            };
            field_findings.push(DocumentFinding::new(
                finding.detector_id(),
                span,
                finding.severity(),
            ));

            if detector.is_advisory() {
                field_advisory = true;
            } else if is_editable_field(field.kind()) {
                let Some(decoded_slice) = decoded.get(finding.span().as_range()) else {
                    return OriginalPhaseResult::Operational { original_findings };
                };
                field_actions.push(Action {
                    range: span.as_range(),
                    decoded: decoded_slice,
                });
            } else {
                field_forbidden = true;
            }
        }

        if invalid_mapping {
            break;
        }

        let Some(next_total) = original_findings.len().checked_add(field_findings.len()) else {
            return OriginalPhaseResult::Operational { original_findings };
        };
        if next_total > max_results {
            return OriginalPhaseResult::Operational { original_findings };
        }
        original_findings.append(&mut field_findings);
        source_advisory |= field_advisory;
        forbidden_actionable_field |= field_forbidden;
        if !forbidden_actionable_field {
            actions.append(&mut field_actions);
        }

        if !report.is_complete() {
            break;
        }
    }

    original_findings.sort();

    if invalid_mapping {
        return OriginalPhaseResult::Withhold {
            reason: WithholdReason::InvalidMapping,
            original_findings,
        };
    }

    if let ScanStatus::Incomplete(reason) = session.status() {
        return OriginalPhaseResult::SourceBudget {
            reason,
            original_findings,
        };
    }

    if forbidden_actionable_field {
        return OriginalPhaseResult::Withhold {
            reason: WithholdReason::ForbiddenActionableField,
            original_findings,
        };
    }

    let plan = match sanitizer::plan(source_text, &decoded_views, &actions, mode) {
        Ok(plan) => plan,
        Err(PlanError::AllocationFailed) => {
            return OriginalPhaseResult::Operational { original_findings };
        }
        Err(PlanError::InvalidInput) => {
            return OriginalPhaseResult::Withhold {
                reason: WithholdReason::InvalidMapping,
                original_findings,
            };
        }
        Err(PlanError::MappingLimit) => {
            return OriginalPhaseResult::Withhold {
                reason: WithholdReason::MappingLimitExceeded,
                original_findings,
            };
        }
        Err(PlanError::TokenExhausted) => {
            return OriginalPhaseResult::Withhold {
                reason: WithholdReason::TokenExhausted,
                original_findings,
            };
        }
        Err(PlanError::ByteLimit) => {
            return OriginalPhaseResult::Withhold {
                reason: WithholdReason::ByteLimitExceeded,
                original_findings,
            };
        }
    };

    drop(actions);
    drop(decoded_views);

    let mut rewrite_edits = Vec::new();
    if rewrite_edits.try_reserve_exact(plan.edits().len()).is_err() {
        return OriginalPhaseResult::Operational { original_findings };
    }
    for edit in plan.edits() {
        let replacement = match edit.token() {
            Token::Mask => Replacement::Mask,
            Token::Numbered(ordinal) => Replacement::Numbered(ordinal),
        };
        rewrite_edits.push(rewrite::Edit {
            range: edit.range(),
            replacement,
        });
    }

    let rewritten = match doc.rewrite(&rewrite_edits) {
        Ok(rewritten) => rewritten,
        Err(RewriteError::AllocationFailed | RewriteError::InvalidToken) => {
            return OriginalPhaseResult::Operational { original_findings };
        }
        Err(RewriteError::Syntax) => {
            return OriginalPhaseResult::Withhold {
                reason: WithholdReason::InvalidSyntax,
                original_findings,
            };
        }
        Err(RewriteError::Limit) => {
            return OriginalPhaseResult::Withhold {
                reason: WithholdReason::LimitExceeded,
                original_findings,
            };
        }
        Err(RewriteError::InvalidMapping) => {
            return OriginalPhaseResult::Withhold {
                reason: WithholdReason::InvalidMapping,
                original_findings,
            };
        }
        Err(RewriteError::UnsafeField) => {
            return OriginalPhaseResult::Withhold {
                reason: WithholdReason::ForbiddenActionableField,
                original_findings,
            };
        }
        Err(RewriteError::StructureChanged) => {
            return OriginalPhaseResult::Withhold {
                reason: WithholdReason::StructureChanged,
                original_findings,
            };
        }
    };

    if rewritten.as_str().len() != plan.output_len() {
        return OriginalPhaseResult::Operational { original_findings };
    }

    OriginalPhaseResult::Ready {
        format,
        rewritten,
        original_findings,
        source_advisory,
    }
}

enum StagedValidation {
    Valid { staged_advisory: bool },
    Withhold(WithholdReason),
    Operational,
}

fn validate_staged_bytes(
    format: DocumentFormat,
    staged_bytes: &[u8],
    scanner: &Scanner,
) -> StagedValidation {
    let Ok(staged_str) = core::str::from_utf8(staged_bytes) else {
        return StagedValidation::Withhold(WithholdReason::InvalidStagedOutput);
    };

    let staged_doc = match rewrite::prepare(format, staged_str) {
        Ok(doc) => doc,
        Err(RewriteError::AllocationFailed) => return StagedValidation::Operational,
        Err(_) => return StagedValidation::Withhold(WithholdReason::InvalidStagedOutput),
    };

    let max_results = scanner.budget().max_results();
    let mut session = scanner.scan_session();
    let mut staged_advisory = false;
    let mut has_residual_actionable = false;
    let mut total_findings = 0usize;

    for field in staged_doc.fields() {
        let report = match session.scan_segment(field.as_str()) {
            Ok(report) => report,
            Err(_) => return StagedValidation::Operational,
        };

        for finding in report.findings() {
            if BuiltinDetector::from_id(finding.detector_id()).is_none() {
                return StagedValidation::Operational;
            }
        }

        let Some(next_total) = total_findings.checked_add(report.findings().len()) else {
            return StagedValidation::Operational;
        };
        if next_total > max_results {
            return StagedValidation::Operational;
        }
        total_findings = next_total;

        for finding in report.findings() {
            let Some(detector) = BuiltinDetector::from_id(finding.detector_id()) else {
                return StagedValidation::Operational;
            };
            let Some(mapped) = field.map_range(finding.span().as_range()) else {
                return StagedValidation::Withhold(WithholdReason::InvalidStagedOutput);
            };
            if Span::new(staged_str, mapped.start, mapped.end).is_err() {
                return StagedValidation::Withhold(WithholdReason::InvalidStagedOutput);
            }
            if detector.is_advisory() {
                staged_advisory = true;
            } else {
                has_residual_actionable = true;
            }
        }

        if !report.is_complete() {
            return StagedValidation::Withhold(WithholdReason::StagedBudgetExhausted);
        }
    }

    if !matches!(session.status(), ScanStatus::Complete) {
        return StagedValidation::Withhold(WithholdReason::StagedBudgetExhausted);
    }

    if has_residual_actionable {
        return StagedValidation::Withhold(WithholdReason::ResidualActionableFinding);
    }

    StagedValidation::Valid { staged_advisory }
}

const fn is_editable_field(kind: FieldKind) -> bool {
    matches!(
        kind,
        FieldKind::Text | FieldKind::CsvCell | FieldKind::JsonString | FieldKind::DotenvValue
    )
}

fn classify_non_consistent_withhold(
    outcome: &ExtractionOutcome,
    consistency: ReadConsistency,
) -> WithholdReason {
    match outcome {
        ExtractionOutcome::StructuredPrefix { .. } | ExtractionOutcome::Truncated { .. } => {
            WithholdReason::TruncatedInput
        }
        ExtractionOutcome::Unsupported => WithholdReason::UnsupportedInput,
        ExtractionOutcome::Unreadable(_) => match consistency {
            ReadConsistency::Inconsistent(_) => WithholdReason::InconsistentRead,
            _ => WithholdReason::UnreadableInput,
        },
        ExtractionOutcome::Extracted(_)
        | ExtractionOutcome::Structured { .. }
        | ExtractionOutcome::Empty => match consistency {
            ReadConsistency::PlatformIdentityUnavailable => {
                WithholdReason::UnavailableOriginalEvidence
            }
            ReadConsistency::Inconsistent(_) => WithholdReason::InconsistentRead,
            ReadConsistency::Truncated => WithholdReason::TruncatedInput,
            ReadConsistency::IoError(_) | ReadConsistency::NotRead => {
                WithholdReason::UnreadableInput
            }
            ReadConsistency::Consistent => WithholdReason::OperationalFailure,
        },
    }
}

fn format_neutral_name(ordinal: u32, format: DocumentFormat) -> String {
    let ext = match format {
        DocumentFormat::Text => "txt",
        DocumentFormat::Markdown => "md",
        DocumentFormat::Csv => "csv",
        DocumentFormat::Json => "json",
        DocumentFormat::Dotenv => "env",
    };
    format!("{ordinal:05}.{ext}")
}

/// Emits the frozen sanitize stdout summary and fixed stderr warnings/errors,
/// mapping any stream write or flush failure to [`Status::Internal`] (4) while
/// preserving already established batch coverage facts.
pub(crate) fn emit_sanitize_streams<W: Write, E: Write>(
    outcome: &SanitizeBatchOutcome,
    stdout: &mut W,
    stderr: &mut E,
) -> Status {
    let stdout_result =
        summary::render_sanitize(&mut *stdout, &outcome.summary).and_then(|()| stdout.flush());
    if stdout_result.is_err() {
        let _ = write_stderr_line(stderr, OPERATIONAL_ERROR);
        return resolve(Status::Internal, outcome.status);
    }

    let stderr_result = emit_sanitize_stderr(outcome, stderr);
    match stderr_result {
        Ok(()) => outcome.status,
        Err(_) => {
            let _ = write_stderr_line(stderr, OPERATIONAL_ERROR);
            resolve(Status::Internal, outcome.status)
        }
    }
}

fn emit_sanitize_stderr<E: Write>(
    outcome: &SanitizeBatchOutcome,
    stderr: &mut E,
) -> io::Result<()> {
    let mut wrote = false;
    if outcome.summary.incomplete {
        writeln!(stderr, "{INCOMPLETE_WARNING}")?;
        wrote = true;
    }
    if outcome.summary.review_required > 0 {
        writeln!(stderr, "{REVIEW_WARNING}")?;
        wrote = true;
    }
    if outcome.status == Status::Internal {
        writeln!(stderr, "{OPERATIONAL_ERROR}")?;
        wrote = true;
    }
    if wrote {
        stderr.flush()?;
    }
    Ok(())
}

fn write_stderr_line(stderr: &mut impl Write, message: &str) -> io::Result<()> {
    writeln!(stderr, "{message}")?;
    stderr.flush()
}

fn write_stderr_line_status(stderr: &mut impl Write, message: &str, status: Status) -> Status {
    match write_stderr_line(stderr, message) {
        Ok(()) => status,
        Err(_) => emit_operational_error(stderr),
    }
}

fn emit_operational_error(stderr: &mut impl Write) -> Status {
    let _ = write_stderr_line(stderr, OPERATIONAL_ERROR);
    Status::Internal
}

#[allow(dead_code)]
fn _check_structured_format_alignment(_: StructuredFormat) {}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use veilrag_core::{
        Detector, DetectorId, ScanBudget, ScanContext, ScanStop, Scanner, Severity, sanitizer::Mode,
    };
    use veilrag_extract::{
        DocumentFormat, ExtractionConfig, OutputDirectory, OutputDirectoryConfig, TraversalBudget,
    };

    use super::evidence::{BoundedSanitizeRecorder, SanitizeDisposition, WithholdReason};
    use super::test_support::{Fault, exercise};
    use super::{
        SanitizeExecutionConfig, ScannerPair, execute_sanitize_pipeline, format_neutral_name,
        preflight_sanitize,
    };
    use crate::status::{Status, resolve};

    static NEXT_TEST_ID: AtomicUsize = AtomicUsize::new(1);

    struct TempTree {
        path: PathBuf,
    }

    impl TempTree {
        fn new(label: &str) -> Result<Self, Box<dyn Error>> {
            let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "veilrag-sanitize-unit-{label}-{}-{id}",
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

    fn list_names(dir: &Path) -> Result<Vec<String>, Box<dyn Error>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        Ok(names)
    }

    #[test]
    fn sanitize_status_pairs_cover_all_16_ordered_pairs_and_never_return_threshold() {
        use Status::{Incomplete, Internal, Success, Usage};

        let cases = [
            (Success, Success, Success),
            (Success, Incomplete, Incomplete),
            (Success, Usage, Usage),
            (Success, Internal, Internal),
            (Incomplete, Success, Incomplete),
            (Incomplete, Incomplete, Incomplete),
            (Incomplete, Usage, Usage),
            (Incomplete, Internal, Internal),
            (Usage, Success, Usage),
            (Usage, Incomplete, Usage),
            (Usage, Usage, Usage),
            (Usage, Internal, Internal),
            (Internal, Success, Internal),
            (Internal, Incomplete, Internal),
            (Internal, Usage, Internal),
            (Internal, Internal, Internal),
        ];

        assert_eq!(cases.len(), 16);
        for (a, b, expected) in cases {
            let actual = resolve(a, b);
            assert_eq!(actual, expected, "a={a:?}, b={b:?}");
            assert_ne!(actual, Status::Threshold, "sanitize must never return 1");
            assert_ne!(actual.code(), 1);
        }
    }

    #[test]
    fn neutral_names_use_five_digit_ordinals_and_exact_extensions() {
        assert_eq!(format_neutral_name(1, DocumentFormat::Text), "00001.txt");
        assert_eq!(format_neutral_name(2, DocumentFormat::Markdown), "00002.md");
        assert_eq!(format_neutral_name(3, DocumentFormat::Csv), "00003.csv");
        assert_eq!(format_neutral_name(4, DocumentFormat::Json), "00004.json");
        assert_eq!(format_neutral_name(5, DocumentFormat::Dotenv), "00005.env");
        assert_eq!(
            format_neutral_name(10_000, DocumentFormat::Text),
            "10000.txt"
        );
    }

    #[test]
    fn fault_seam_exercises_every_contracted_fault_and_verifies_filesystem_cleanup()
    -> Result<(), Box<dyn Error>> {
        // 1. None, clean TXT
        {
            let tree = TempTree::new("fault-none")?;
            let src = tree.path().join("src");
            let dst = tree.path().join("dst");
            fs::create_dir(&src)?;
            fs::write(src.join("a.txt"), b"hello world\n")?;
            let obs = exercise(&src, &dst, Fault::None, 1);
            assert_eq!(obs.code, 0);
            assert_eq!((obs.published, obs.withheld, obs.review), (1, 0, 0));
            assert!(!obs.incomplete);
            assert_eq!(obs.completed, 1);
            assert_eq!(obs.records.len(), 1);
            assert!(obs.records[0].published);
            assert!(obs.records[0].original_digest);
            assert!(obs.records[0].receipt);
            assert!(!obs.records[0].review);
            assert_eq!(obs.records[0].original_findings, 0);
            assert_eq!(list_names(&dst)?, vec!["00001.txt"]);
        }

        // 2. StageLimit, nonempty TXT
        {
            let tree = TempTree::new("fault-stage-limit")?;
            let src = tree.path().join("src");
            let dst = tree.path().join("dst");
            fs::create_dir(&src)?;
            fs::write(src.join("a.txt"), b"nonempty\n")?;
            let obs = exercise(&src, &dst, Fault::StageLimit, 1);
            assert_eq!(obs.code, 3);
            assert_eq!((obs.published, obs.withheld, obs.review), (0, 1, 0));
            assert!(obs.incomplete);
            assert_eq!(obs.completed, 1);
            assert_eq!(obs.records.len(), 1);
            assert!(!obs.records[0].published);
            assert!(obs.records[0].original_digest);
            assert!(!obs.records[0].receipt);
            assert!(list_names(&dst)?.is_empty());
        }

        // 3. CopyLimit, second of two clean files
        {
            let tree = TempTree::new("fault-copy-limit")?;
            let src = tree.path().join("src");
            let dst = tree.path().join("dst");
            fs::create_dir(&src)?;
            fs::write(src.join("a.txt"), b"first\n")?;
            fs::write(src.join("b.txt"), b"second\n")?;
            let obs = exercise(&src, &dst, Fault::CopyLimit, 2);
            assert_eq!(obs.code, 3);
            assert_eq!((obs.published, obs.withheld, obs.review), (1, 1, 0));
            assert!(obs.incomplete);
            assert_eq!(obs.completed, 1);
            assert_eq!(obs.records.len(), 2);
            assert!(obs.records[0].published && obs.records[0].receipt);
            assert!(!obs.records[1].published && !obs.records[1].receipt);
            assert_eq!(list_names(&dst)?, vec!["00001.txt"]);
        }

        // 4. Residual, clean TXT
        {
            let tree = TempTree::new("fault-residual")?;
            let src = tree.path().join("src");
            let dst = tree.path().join("dst");
            fs::create_dir(&src)?;
            fs::write(src.join("a.txt"), b"clean text\n")?;
            let obs = exercise(&src, &dst, Fault::Residual, 1);
            assert_eq!(obs.code, 3);
            assert_eq!((obs.published, obs.withheld, obs.review), (0, 1, 0));
            assert!(obs.incomplete);
            assert_eq!(obs.completed, 1);
            assert!(list_names(&dst)?.is_empty());
        }

        // 5. InvalidStagedSyntax, valid JSON
        {
            let tree = TempTree::new("fault-invalid-staged-syntax")?;
            let src = tree.path().join("src");
            let dst = tree.path().join("dst");
            fs::create_dir(&src)?;
            fs::write(src.join("a.json"), b"{\"ok\":true}")?;
            let obs = exercise(&src, &dst, Fault::InvalidStagedSyntax, 1);
            assert_eq!(obs.code, 3);
            assert_eq!((obs.published, obs.withheld, obs.review), (0, 1, 0));
            assert!(obs.incomplete);
            assert_eq!(obs.completed, 1);
            assert!(list_names(&dst)?.is_empty());
        }

        // 6. StagedAdvisory, clean TXT
        {
            let tree = TempTree::new("fault-staged-advisory")?;
            let src = tree.path().join("src");
            let dst = tree.path().join("dst");
            fs::create_dir(&src)?;
            fs::write(src.join("a.txt"), b"clean text\n")?;
            let obs = exercise(&src, &dst, Fault::StagedAdvisory, 1);
            assert_eq!(obs.code, 0);
            assert_eq!((obs.published, obs.withheld, obs.review), (1, 0, 1));
            assert!(!obs.incomplete);
            assert_eq!(obs.completed, 1);
            assert_eq!(obs.records.len(), 1);
            assert!(obs.records[0].published);
            assert!(obs.records[0].receipt);
            assert!(obs.records[0].review);
            assert_eq!(obs.records[0].original_findings, 0);
            assert_eq!(list_names(&dst)?, vec!["00001.txt"]);
        }

        // 7. SourceBudget, actionable TXT
        {
            let tree = TempTree::new("fault-source-budget")?;
            let src = tree.path().join("src");
            let dst = tree.path().join("dst");
            fs::create_dir(&src)?;
            fs::write(src.join("a.txt"), b"ID 12345678Z\n")?;
            let obs = exercise(&src, &dst, Fault::SourceBudget, 1);
            assert_eq!(obs.code, 3);
            assert_eq!((obs.published, obs.withheld, obs.review), (0, 1, 0));
            assert!(obs.incomplete);
            assert_eq!(obs.completed, 1);
            assert!(list_names(&dst)?.is_empty());
        }

        // 8. StagedBudget, candidate-bearing advisory TXT
        {
            let tree = TempTree::new("fault-staged-budget")?;
            let src = tree.path().join("src");
            let dst = tree.path().join("dst");
            fs::create_dir(&src)?;
            fs::write(src.join("a.txt"), b"diagnosis: synthetic\n")?;
            let obs = exercise(&src, &dst, Fault::StagedBudget, 1);
            assert_eq!(obs.code, 3);
            assert_eq!((obs.published, obs.withheld, obs.review), (0, 1, 0));
            assert!(obs.incomplete);
            assert_eq!(obs.completed, 1);
            assert!(list_names(&dst)?.is_empty());
        }

        // 9. Write, second of two files
        {
            let tree = TempTree::new("fault-write")?;
            let src = tree.path().join("src");
            let dst = tree.path().join("dst");
            fs::create_dir(&src)?;
            fs::write(src.join("a.txt"), b"first\n")?;
            fs::write(src.join("b.txt"), b"second\n")?;
            let obs = exercise(&src, &dst, Fault::Write, 2);
            assert_eq!(obs.code, 4);
            assert_eq!((obs.published, obs.withheld, obs.review), (1, 1, 0));
            assert!(obs.incomplete);
            assert_eq!(obs.completed, 1);
            assert_eq!(obs.records.len(), 2);
            assert!(obs.records[0].published && obs.records[0].receipt);
            assert!(!obs.records[1].published && !obs.records[1].receipt);
            assert_eq!(list_names(&dst)?, vec!["00001.txt"]);
        }

        // 10. BeforeCommit, second of two files (and third unvisited is not fabricated)
        {
            let tree = TempTree::new("fault-before-commit")?;
            let src = tree.path().join("src");
            let dst = tree.path().join("dst");
            fs::create_dir(&src)?;
            fs::write(src.join("a.txt"), b"first\n")?;
            fs::write(src.join("b.txt"), b"second\n")?;
            fs::write(src.join("c.txt"), b"third\n")?;
            let obs = exercise(&src, &dst, Fault::BeforeCommit, 2);
            assert_eq!(obs.code, 4);
            assert_eq!((obs.published, obs.withheld, obs.review), (1, 1, 0));
            assert!(obs.incomplete);
            assert_eq!(obs.completed, 1);
            assert_eq!(obs.records.len(), 2);
            assert!(obs.records[0].published && obs.records[0].receipt);
            assert!(!obs.records[1].published && !obs.records[1].receipt);
            assert_eq!(list_names(&dst)?, vec!["00001.txt"]);
        }

        // 11. AbortCleanup, clean TXT
        {
            let tree = TempTree::new("fault-abort-cleanup")?;
            let src = tree.path().join("src");
            let dst = tree.path().join("dst");
            fs::create_dir(&src)?;
            fs::write(src.join("a.txt"), b"clean\n")?;
            let obs = exercise(&src, &dst, Fault::AbortCleanup, 1);
            assert_eq!(obs.code, 4);
            assert_eq!((obs.published, obs.withheld, obs.review), (0, 1, 0));
            assert!(obs.incomplete);
            assert_eq!(obs.completed, 1);
            assert!(list_names(&dst)?.is_empty());
        }

        // 12. AfterCommit, second of two clean files
        {
            let tree = TempTree::new("fault-after-commit")?;
            let src = tree.path().join("src");
            let dst = tree.path().join("dst");
            fs::create_dir(&src)?;
            fs::write(src.join("a.txt"), b"first\n")?;
            fs::write(src.join("b.txt"), b"second\n")?;
            let obs = exercise(&src, &dst, Fault::AfterCommit, 2);
            assert_eq!(obs.code, 4);
            assert_eq!((obs.published, obs.withheld, obs.review), (2, 0, 0));
            assert!(obs.incomplete);
            assert_eq!(obs.completed, 1);
            assert_eq!(obs.records.len(), 2);
            assert!(obs.records[0].published && obs.records[0].receipt);
            assert!(obs.records[1].published && obs.records[1].receipt);
            assert_eq!(list_names(&dst)?, vec!["00001.txt", "00002.txt"]);
        }

        // 13. Observer failure on completion, clean TXT
        {
            let tree = TempTree::new("fault-observer")?;
            let src = tree.path().join("src");
            let dst = tree.path().join("dst");
            fs::create_dir(&src)?;
            fs::write(src.join("a.txt"), b"clean\n")?;
            let obs = exercise(&src, &dst, Fault::Observer, 1);
            assert_eq!(obs.code, 4);
            assert_eq!((obs.published, obs.withheld, obs.review), (1, 0, 0));
            assert!(obs.incomplete);
            assert_eq!(obs.completed, 1);
            assert_eq!(list_names(&dst)?, vec!["00001.txt"]);
        }

        // 14. Stdout failure, clean TXT
        {
            let tree = TempTree::new("fault-stdout")?;
            let src = tree.path().join("src");
            let dst = tree.path().join("dst");
            fs::create_dir(&src)?;
            fs::write(src.join("a.txt"), b"clean\n")?;
            let obs = exercise(&src, &dst, Fault::Stdout, 1);
            assert_eq!(obs.code, 4);
            assert_eq!((obs.published, obs.withheld, obs.review), (1, 0, 0));
            assert!(!obs.incomplete);
            assert_eq!(obs.completed, 1);
            assert_eq!(list_names(&dst)?, vec!["00001.txt"]);
        }

        // 15. Stderr failure, advisory TXT
        {
            let tree = TempTree::new("fault-stderr")?;
            let src = tree.path().join("src");
            let dst = tree.path().join("dst");
            fs::create_dir(&src)?;
            fs::write(src.join("a.txt"), b"diagnosis: synthetic\n")?;
            let obs = exercise(&src, &dst, Fault::Stderr, 1);
            assert_eq!(obs.code, 4);
            assert_eq!((obs.published, obs.withheld, obs.review), (1, 0, 1));
            assert!(!obs.incomplete);
            assert_eq!(obs.completed, 1);
            assert_eq!(list_names(&dst)?, vec!["00001.txt"]);
        }

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn processed_inventory_preserves_receipts_and_rejects_late_clobber()
    -> Result<(), Box<dyn Error>> {
        use crate::manifest::ArtifactOptions;
        use veilrag_core::manifest::{BatchCoverage, Disposition, ManifestArtifact};
        for fault in [
            Fault::BeforeCommit,
            Fault::AfterCommit,
            Fault::StagedAdvisory,
            Fault::None,
        ] {
            let tree = TempTree::new("processed")?;
            let src = tree.path().join("src");
            let dst = tree.path().join("dst");
            let output = tree.path().join("private.json");
            fs::create_dir(&src)?;
            tree.write("src/a.txt", b"first\n")?;
            tree.write("src/b.txt", b"second\n")?;
            tree.write("src/c.txt", b"third\n")?;
            let options = ArtifactOptions {
                output: output.clone(),
                target: None,
                redact: false,
            };
            let config = SanitizeExecutionConfig::new(Mode::Mask);
            let destination = options.preflight(&src).map_err(|_| "preflight failed")?;
            let mut observer =
                super::artifact::Inventory::prepare(&src, config.traversal, options, destination)?;
            let dir = preflight_sanitize(&src, &dst, OutputDirectoryConfig::default())?.create()?;
            let mut publisher = super::test_support::fault_publisher(dir, fault, 2);
            if matches!(fault, Fault::None) {
                // A competing file arrives after preflight but before publication.
                fs::write(&output, b"prior inventory")?;
            }
            let scanners = super::SharedScanner(veilrag_core::registry::builtin_scanner(
                ScanBudget::default(),
            )?);
            let outcome =
                execute_sanitize_pipeline(&src, config, &scanners, &mut publisher, &mut observer);
            assert_eq!(fs::read(dst.join("00001.txt"))?, b"first\n");
            let advisory = matches!(fault, Fault::StagedAdvisory);
            assert_eq!(outcome.summary.incomplete, !advisory);
            assert_eq!(
                outcome.status,
                if advisory {
                    Status::Success
                } else {
                    Status::Internal
                }
            );
            if matches!(fault, Fault::None) {
                assert_eq!(fs::read(&output)?, b"prior inventory");
                assert_eq!(list_names(tree.path())?.len(), 3);
                continue;
            }
            let ManifestArtifact::Private(inventory) =
                ManifestArtifact::from_json_bytes(&fs::read(&output)?)?
            else {
                return Err("expected private inventory".into());
            };
            assert_eq!(inventory.coverage() == BatchCoverage::Complete, advisory);
            let docs = inventory.documents();
            assert_eq!(docs.len(), if advisory { 3 } else { 2 });
            assert!(docs[0].integrity().sha256_sanitized().is_some());
            let second = &docs[1];
            assert_eq!(second.advisory_review_required(), advisory);
            assert!(second.findings().is_empty());
            let committed = !matches!(fault, Fault::BeforeCommit);
            assert_eq!(second.disposition() == Disposition::Published, committed);
            assert_eq!(second.integrity().sha256_sanitized().is_some(), committed);
            assert_eq!(dst.join("00002.txt").exists(), committed);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn processed_inventory_filters_aliases_before_publication() -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("aliases")?;
        let src = tree.path().join("src");
        let dst = tree.path().join("dst");
        let output = tree.path().join("inventory");
        fs::create_dir_all(src.join("A.txt"))?;
        for name in ["a.txt", "A.txt/nested.txt", "NUL.txt", "sibling.txt"] {
            fs::write(src.join(name), name)?;
        }
        let options = crate::manifest::ArtifactOptions {
            output: output.clone(),
            target: None,
            redact: false,
        };
        let mut stderr = Vec::new();
        let status = super::run_command(
            &src,
            &dst,
            Mode::Mask,
            Some(options),
            &mut Vec::new(),
            &mut stderr,
        );
        assert_eq!(status, Status::Incomplete);
        assert_eq!(list_names(&dst)?, ["00001.txt"]);
        assert_eq!(fs::read(dst.join("00001.txt"))?, b"sibling.txt");
        assert!(fs::read_to_string(output)?.contains("\"omitted_documents\":3"));
        assert!(!stderr.is_empty());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn processed_inventory_distinguishes_search_and_result_limits_at_the_same_count()
    -> Result<(), Box<dyn Error>> {
        use veilrag_core::manifest::{BatchCoverage, Disposition, ManifestArtifact};
        for (search_only, extra) in [
            (false, "12345678Z\n".to_owned()),
            (true, "12345678A\n".repeat(90_001)),
        ] {
            let tree = TempTree::new("source-budget")?;
            let src = tree.path().join("src");
            fs::create_dir(&src)?;
            let input = "12345678Z\n".repeat(10_000) + &extra;
            fs::write(src.join("synthetic.txt"), input)?;
            for redact in [false, true] {
                let output = tree.path().join(format!("inventory-{redact}"));
                let dst = tree.path().join(format!("copies-{redact}"));
                let options = crate::manifest::ArtifactOptions {
                    output: output.clone(),
                    target: None,
                    redact,
                };
                let status = super::run_command(
                    &src,
                    &dst,
                    Mode::Mask,
                    Some(options),
                    &mut Vec::new(),
                    &mut Vec::new(),
                );
                assert!(list_names(&dst)?.is_empty());
                if !search_only {
                    assert_eq!(status, Status::Internal);
                    assert!(!output.exists());
                    continue;
                }
                assert_eq!(status, Status::Incomplete);
                match ManifestArtifact::from_json_bytes(&fs::read(output)?)? {
                    ManifestArtifact::Private(inventory) => {
                        assert!(!redact);
                        assert_eq!(inventory.coverage(), BatchCoverage::Incomplete);
                        assert_eq!(inventory.documents().len(), 1);
                        let doc = &inventory.documents()[0];
                        assert_eq!(doc.disposition(), Disposition::Withheld);
                        assert_eq!(doc.findings().len(), 10_000);
                        assert!(doc.integrity().sha256_sanitized().is_none());
                    }
                    ManifestArtifact::Redacted(report) => {
                        assert!(redact);
                        assert_eq!(report.coverage(), BatchCoverage::Incomplete);
                        assert_eq!(
                            report.counts().dispositions().get(&Disposition::Withheld),
                            Some(&1)
                        );
                        assert_eq!(report.counts().detectors().values().sum::<u64>(), 10_000);
                    }
                }
            }
        }
        Ok(())
    }

    struct UnknownDetector;

    impl Detector for UnknownDetector {
        fn id(&self) -> DetectorId {
            DetectorId::new("custom_unknown")
                .unwrap_or(veilrag_core::registry::BuiltinDetector::Dni.id())
        }

        fn severity(&self) -> Severity {
            Severity::High
        }

        fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
            if let Some(pos) = input.find("MARKER") {
                ctx.record_candidate()?;
                ctx.emit_range(pos, pos + 6)?;
            }
            Ok(())
        }
    }

    struct CustomScannerPair(Scanner);

    impl ScannerPair for CustomScannerPair {
        fn source_scanner(&self, _visit_index: usize) -> &Scanner {
            &self.0
        }

        fn staged_scanner(&self, _visit_index: usize) -> &Scanner {
            &self.0
        }
    }

    #[test]
    fn unknown_detector_id_is_rejected_as_internal_failure_status_four()
    -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("unknown-detector")?;
        let src = tree.path().join("src");
        let dst = tree.path().join("dst");
        fs::create_dir(&src)?;
        tree.write("src/a.txt", b"has MARKER here\n")?;

        let scanner = Scanner::builder()
            .with_budget(ScanBudget::default())
            .register(UnknownDetector)
            .build()?;
        let preflighted = preflight_sanitize(&src, &dst, OutputDirectoryConfig::default())?;
        let mut dir: OutputDirectory = preflighted.create()?;
        let mut recorder = BoundedSanitizeRecorder::default();

        let outcome = execute_sanitize_pipeline(
            &src,
            SanitizeExecutionConfig {
                mode: Mode::Mask,
                extraction: ExtractionConfig::default(),
                traversal: TraversalBudget::default(),
            },
            &CustomScannerPair(scanner),
            &mut dir,
            &mut recorder,
        );

        assert_eq!(outcome.status, Status::Internal);
        assert_eq!(outcome.summary.published, 0);
        assert_eq!(outcome.summary.withheld, 1);
        assert!(outcome.summary.incomplete);
        assert_eq!(recorder.completed(), 1);
        assert_eq!(recorder.records().len(), 1);
        assert_eq!(
            recorder.records()[0].disposition,
            SanitizeDisposition::Withheld
        );
        assert_eq!(
            recorder.records()[0].withhold_reason,
            Some(WithholdReason::OperationalFailure)
        );
        assert!(list_names(&dst)?.is_empty());
        Ok(())
    }

    #[test]
    fn observer_document_failure_stops_further_publication_and_preserves_prior_receipt()
    -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("observer-doc-fail")?;
        let src = tree.path().join("src");
        let dst = tree.path().join("dst");
        fs::create_dir(&src)?;
        tree.write("src/a.txt", b"first\n")?;
        tree.write("src/b.txt", b"second\n")?;

        let scanner = veilrag_core::registry::builtin_scanner(ScanBudget::default())?;
        let preflighted = preflight_sanitize(&src, &dst, OutputDirectoryConfig::default())?;
        let mut dir = preflighted.create()?;
        let mut recorder = BoundedSanitizeRecorder::default().with_fail_on_document_visit(Some(1));

        let outcome = execute_sanitize_pipeline(
            &src,
            SanitizeExecutionConfig::new(Mode::Mask),
            &CustomScannerPair(scanner),
            &mut dir,
            &mut recorder,
        );

        assert_eq!(outcome.status, Status::Internal);
        assert_eq!(outcome.summary.published, 1);
        assert_eq!(outcome.summary.withheld, 0);
        assert!(outcome.summary.incomplete);
        assert_eq!(recorder.completed(), 1);
        assert_eq!(list_names(&dst)?, vec!["00001.txt"]);
        Ok(())
    }
}
