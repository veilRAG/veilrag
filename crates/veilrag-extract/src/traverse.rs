use core::fmt;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use crate::fs::{
    DirectoryListing, EntryKind, EntryMetadata, FileSystem, StdFileSystem, extract_regular_file,
    extract_regular_file_with_evidence, has_supported_extension, root_metadata,
};
use crate::read::{
    DocumentEvidence, DocumentFormat, ExtractionConfig, ExtractionOutcome, ReadConsistency,
    UnreadableReason,
};

/// Budgets that bound directory traversal work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraversalBudget {
    max_files: usize,
    max_depth: usize,
    max_directory_entries: usize,
}

impl TraversalBudget {
    /// Default maximum number of regular candidate files recorded.
    pub const DEFAULT_MAX_FILES: usize = 10_000;
    /// Default maximum directory depth (root/direct child files have depth 0).
    pub const DEFAULT_MAX_DEPTH: usize = 32;
    /// Default maximum total directory entries retained from listings across the
    /// entire traversal (including entries later discarded because a listing
    /// overflowed or failed). This is a global bound, not a per-directory or
    /// per-depth allowance; at most one additional non-retained lookahead entry
    /// per traversal may probe for overflow.
    pub const DEFAULT_MAX_DIRECTORY_ENTRIES: usize = 50_000;

    /// Constructs traversal budgets with explicit limits.
    pub const fn new(max_files: usize, max_depth: usize, max_directory_entries: usize) -> Self {
        Self {
            max_files,
            max_depth,
            max_directory_entries,
        }
    }

    /// Returns a copy of these budgets with a new candidate-file limit.
    pub const fn with_max_files(mut self, max_files: usize) -> Self {
        self.max_files = max_files;
        self
    }

    /// Returns a copy of these budgets with a new depth limit.
    pub const fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth;
        self
    }

    /// Returns a copy of these budgets with a new global loaded directory-entry
    /// limit.
    pub const fn with_max_directory_entries(mut self, max_directory_entries: usize) -> Self {
        self.max_directory_entries = max_directory_entries;
        self
    }

    /// Returns the maximum number of regular candidate files recorded.
    pub const fn max_files(self) -> usize {
        self.max_files
    }

    /// Returns the maximum directory depth traversed.
    pub const fn max_depth(self) -> usize {
        self.max_depth
    }

    /// Returns the maximum total number of directory entries loaded across the
    /// traversal.
    pub const fn max_directory_entries(self) -> usize {
        self.max_directory_entries
    }
}

impl Default for TraversalBudget {
    fn default() -> Self {
        Self::new(
            Self::DEFAULT_MAX_FILES,
            Self::DEFAULT_MAX_DEPTH,
            Self::DEFAULT_MAX_DIRECTORY_ENTRIES,
        )
    }
}

/// Error establishing the root input, reported separately from per-file outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootError {
    /// Root metadata, canonicalization or root directory listing failed.
    Io(ErrorKind),
    /// The root itself is a symbolic link, junction or other reparse point.
    RejectedLink,
    /// The root is neither a regular file nor a directory.
    NonRegular,
}

impl fmt::Display for RootError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(kind) => write!(formatter, "root input could not be read ({kind:?})"),
            Self::RejectedLink => {
                formatter.write_str("root input is a symbolic link or reparse point")
            }
            Self::NonRegular => {
                formatter.write_str("root input is not a regular file or directory")
            }
        }
    }
}

impl std::error::Error for RootError {}

/// Explicit reasons a traversal cannot claim complete coverage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IncompletenessSignals {
    /// At least one regular candidate file exceeded the read limit.
    pub truncated_file: bool,
    /// At least one regular candidate file was unreadable.
    pub unreadable_file: bool,
    /// At least one regular candidate file used an unsupported format.
    pub unsupported_file: bool,
    /// At least one symbolic link, junction or reparse point was rejected.
    pub rejected_link: bool,
    /// At least one non-regular special entry was skipped before open.
    pub skipped_non_regular: bool,
    /// At least one directory read, canonicalization or entry check failed.
    /// Entries read from a partially failing listing are charged and the
    /// incomplete listing is discarded without processing.
    pub directory_read_failure: bool,
    /// A directory canonical path escaped the canonical root.
    pub containment_violation: bool,
    /// A directory was skipped because its canonical path was already visited.
    pub directory_cycle: bool,
    /// Traversal stopped because another regular candidate file exceeded the file budget.
    pub max_files_exceeded: bool,
    /// At least one subdirectory exceeded the depth budget and was not descended.
    pub max_depth_exceeded: bool,
    /// Directory listing exceeded the global entry budget available across the
    /// traversal (including entries still buffered in parent listings); its
    /// retained entries were charged and the incomplete listing was discarded.
    pub max_directory_entries_exceeded: bool,
}

impl IncompletenessSignals {
    /// Returns `true` when any incompleteness signal is set.
    pub const fn is_incomplete(&self) -> bool {
        self.truncated_file
            || self.unreadable_file
            || self.unsupported_file
            || self.rejected_link
            || self.skipped_non_regular
            || self.directory_read_failure
            || self.containment_violation
            || self.directory_cycle
            || self.max_files_exceeded
            || self.max_depth_exceeded
            || self.max_directory_entries_exceeded
    }

    /// Returns `true` when no incompleteness signal is set.
    pub const fn is_complete(&self) -> bool {
        !self.is_incomplete()
    }
}

/// Reconciled traversal totals and activity counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TraversalCounters {
    files_discovered: usize,
    files_extracted: usize,
    files_empty: usize,
    files_truncated: usize,
    files_unreadable: usize,
    files_unsupported: usize,
    files_analyzed: usize,
    directories_visited: usize,
    directory_entries: usize,
    skipped_symlinks: usize,
    skipped_non_regular: usize,
    failed_directories: usize,
    rejected_directories: usize,
    failed_entries: usize,
    skipped_over_depth: usize,
    skipped_over_file_limit: usize,
}

impl TraversalCounters {
    /// Regular candidate files recorded as outcomes (includes unsupported files).
    pub const fn files_discovered(&self) -> usize {
        self.files_discovered
    }

    /// Regular candidate files with extracted text.
    pub const fn files_extracted(&self) -> usize {
        self.files_extracted
    }

    /// Complete empty regular candidate files.
    pub const fn files_empty(&self) -> usize {
        self.files_empty
    }

    /// Regular candidate files that exceeded the byte limit.
    pub const fn files_truncated(&self) -> usize {
        self.files_truncated
    }

    /// Regular candidate files that were unreadable or rejected.
    pub const fn files_unreadable(&self) -> usize {
        self.files_unreadable
    }

    /// Regular candidate files with unsupported formats.
    pub const fn files_unsupported(&self) -> usize {
        self.files_unsupported
    }

    /// Regular candidate files with complete content (`extracted + empty`).
    pub const fn files_analyzed(&self) -> usize {
        self.files_analyzed
    }

    /// Directories entered, including the root directory when it is a directory.
    pub const fn directories_visited(&self) -> usize {
        self.directories_visited
    }

    /// Directory entries retained from listings and charged against the global
    /// entry budget. Includes entries still buffered, processed, or later
    /// discarded because a listing overflowed or hit a terminal read error,
    /// but not the single optional non-retained lookahead probe. It never
    /// exceeds the configured budget.
    pub const fn directory_entries(&self) -> usize {
        self.directory_entries
    }

    /// Symbolic link, junction or reparse point entries rejected before open.
    pub const fn skipped_symlinks(&self) -> usize {
        self.skipped_symlinks
    }

    /// Special non-regular entries skipped before open.
    pub const fn skipped_non_regular(&self) -> usize {
        self.skipped_non_regular
    }

    /// Child directories whose canonicalization or listing failed.
    pub const fn failed_directories(&self) -> usize {
        self.failed_directories
    }

    /// Child directories rejected for containment or cycle reasons.
    pub const fn rejected_directories(&self) -> usize {
        self.rejected_directories
    }

    /// Directory entries whose metadata could not be read.
    pub const fn failed_entries(&self) -> usize {
        self.failed_entries
    }

    /// Subdirectories skipped because they exceeded the depth budget.
    pub const fn skipped_over_depth(&self) -> usize {
        self.skipped_over_depth
    }

    /// Regular files skipped because the file budget was exhausted.
    pub const fn skipped_over_file_limit(&self) -> usize {
        self.skipped_over_file_limit
    }
}

/// Borrowed lossless relative path identity of a traversed document.
///
/// Stores only native path components beneath the traversal root (or the
/// single file's own filename when the root is a regular file). It never
/// includes parent directories above the root and never performs lossy UTF-8
/// conversion. `Debug` omits all path components.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelativeDocumentPath<'a> {
    components: &'a [OsString],
}

impl<'a> RelativeDocumentPath<'a> {
    pub(crate) const fn new(components: &'a [OsString]) -> Self {
        Self { components }
    }

    /// Returns the lossless native path components relative to the root.
    pub const fn components(&self) -> &'a [OsString] {
        self.components
    }

    /// Returns the number of relative path components.
    pub const fn component_count(&self) -> usize {
        self.components.len()
    }

    /// Returns `true` when no relative component was available.
    pub const fn is_empty(&self) -> bool {
        self.components.is_empty()
    }

    /// Returns `true` when every native component is valid UTF-8.
    pub fn is_utf8(&self) -> bool {
        self.components
            .iter()
            .all(|component| component.to_str().is_some())
    }

    /// Returns borrowed UTF-8 component slices when every component is lossless
    /// UTF-8, or `None` if any component contains non-Unicode units.
    pub fn as_utf8_components(&self) -> Option<Vec<&'a str>> {
        self.components
            .iter()
            .map(|component| component.to_str())
            .collect()
    }

    /// Builds a lossless relative [`PathBuf`] from the borrowed components.
    pub fn to_path_buf(&self) -> PathBuf {
        let mut path = PathBuf::new();
        for component in self.components {
            path.push(component);
        }
        path
    }
}

impl fmt::Debug for RelativeDocumentPath<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RelativeDocumentPath")
            .field("component_count", &self.components.len())
            .field("is_utf8", &self.is_utf8())
            .finish()
    }
}

/// One traversed document delivered to an evidence-carrying visitor callback.
///
/// Borrows the lossless relative path identity from traversal and owns the
/// [`DocumentEvidence`] so the callback can drop it to wipe extracted text
/// before the next file is opened. `Debug` omits paths, content and digests.
#[derive(PartialEq, Eq)]
pub struct DocumentVisit<'a> {
    relative_path: RelativeDocumentPath<'a>,
    evidence: DocumentEvidence,
}

impl<'a> DocumentVisit<'a> {
    pub(crate) const fn new(
        relative_path: RelativeDocumentPath<'a>,
        evidence: DocumentEvidence,
    ) -> Self {
        Self {
            relative_path,
            evidence,
        }
    }

    /// Borrows the lossless relative path identity of this document.
    pub const fn relative_path(&self) -> RelativeDocumentPath<'a> {
        self.relative_path
    }

    /// Borrows the document evidence record.
    pub const fn evidence(&self) -> &DocumentEvidence {
        &self.evidence
    }

    /// Returns the classified document format, if supported.
    pub const fn format(&self) -> Option<DocumentFormat> {
        self.evidence.format()
    }

    /// Borrows the extraction outcome.
    pub const fn outcome(&self) -> &ExtractionOutcome {
        self.evidence.outcome()
    }

    /// Returns the number of original bytes read from the opened handle.
    pub const fn bytes_read(&self) -> usize {
        self.evidence.bytes_read()
    }

    /// Returns the explicit read-consistency status.
    pub const fn read_consistency(&self) -> ReadConsistency {
        self.evidence.read_consistency()
    }

    /// Returns the optional SHA-256 digest of the complete consistent bytes.
    pub const fn sha256(&self) -> Option<[u8; 32]> {
        self.evidence.sha256()
    }

    /// Consumes this visit and returns the owned [`DocumentEvidence`].
    pub fn into_evidence(self) -> DocumentEvidence {
        self.evidence
    }

    /// Consumes this visit and returns the owned [`ExtractionOutcome`].
    pub fn into_outcome(self) -> ExtractionOutcome {
        self.evidence.into_outcome()
    }
}

impl fmt::Debug for DocumentVisit<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DocumentVisit")
            .field("relative_path", &self.relative_path)
            .field("evidence", &self.evidence)
            .finish()
    }
}

/// Reconciled traversal counters, signals and original-byte evidence totals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EvidenceTraversalSummary {
    counters: TraversalCounters,
    signals: IncompletenessSignals,
    consistent_files: usize,
    inconsistent_files: usize,
    unavailable_evidence_files: usize,
}

impl EvidenceTraversalSummary {
    /// Reconciled traversal totals.
    pub const fn counters(&self) -> TraversalCounters {
        self.counters
    }

    /// Traversal incompleteness signals.
    pub const fn signals(&self) -> IncompletenessSignals {
        self.signals
    }

    /// Number of candidate files whose raw read passed all consistency checks
    /// and yielded a SHA-256 digest.
    pub const fn consistent_files(&self) -> usize {
        self.consistent_files
    }

    /// Number of candidate files that failed pre- or post-read consistency checks.
    pub const fn inconsistent_files(&self) -> usize {
        self.inconsistent_files
    }

    /// Number of candidate files whose raw read completed without observable
    /// drift but lacked reliable platform file identity.
    pub const fn unavailable_evidence_files(&self) -> usize {
        self.unavailable_evidence_files
    }

    /// Returns `true` only when traversal signals are complete and no file
    /// failed consistency checks or lacked reliable platform identity.
    pub const fn is_complete(&self) -> bool {
        self.signals.is_complete()
            && self.inconsistent_files == 0
            && self.unavailable_evidence_files == 0
    }

    /// Returns `true` when any traversal signal or evidence check is incomplete.
    pub const fn is_incomplete(&self) -> bool {
        !self.is_complete()
    }
}

/// Deterministic result of traversing a root file or directory.
#[derive(Debug, PartialEq, Eq)]
pub struct TraversalReport {
    outcomes: Vec<ExtractionOutcome>,
    counters: TraversalCounters,
    signals: IncompletenessSignals,
}

impl TraversalReport {
    /// Outcomes in stable sorted depth-first order.
    pub fn outcomes(&self) -> &[ExtractionOutcome] {
        &self.outcomes
    }

    /// Reconciled traversal totals.
    pub const fn counters(&self) -> TraversalCounters {
        self.counters
    }

    /// Incompleteness signals.
    pub const fn signals(&self) -> IncompletenessSignals {
        self.signals
    }

    /// Returns `true` when traversal completed with no incompleteness signal.
    pub const fn is_complete(&self) -> bool {
        self.signals.is_complete()
    }

    /// Returns `true` when any incompleteness signal is set.
    pub const fn is_incomplete(&self) -> bool {
        self.signals.is_incomplete()
    }
}

/// Traverses a root regular file or directory in stable sorted depth-first order.
///
/// Root discovery checks the final meaningful component of the supplied root
/// spelling before trailing redundant separators or `.` components can hide a
/// link/reparse point, then evaluates the original spelling so file-versus-
/// directory path semantics remain unchanged. Root discovery errors are
/// returned as [`RootError`] without storing paths or OS error strings.
/// Symbolic links, Windows junctions/reparse points and non-regular entries
/// are rejected before open. See the crate report for the documented concurrent
/// path-replacement TOCTOU residual risk.
///
/// `budget.max_directory_entries()` is one global cap on directory entries
/// retained from listings across the entire recursive traversal. Each listing
/// receives only the unspent remainder before it is read, and every returned
/// entry is charged before it is stored or processed, including partial entries
/// returned with a terminal directory read error. Buffered parent listings,
/// partially failing directories and nested lookups therefore cannot multiply
/// the cap with depth or retry the same remainder. A listing that overflows the
/// remaining allowance or ends with a terminal read error after returning
/// entries is marked incomplete and its retained entries are discarded without
/// processing, opening or descending, so observable results do not depend on OS
/// enumeration order. A root directory listing error (including a terminal
/// error after partial entries) is returned as [`RootError::Io`]. To detect
/// overflow, the filesystem adapter may inspect at most one additional
/// non-retained lookahead entry per traversal; once overflow is detected,
/// remaining subdirectories are not probed or descended.
pub fn traverse_root(
    root: &Path,
    extraction: ExtractionConfig,
    budget: TraversalBudget,
) -> Result<TraversalReport, RootError> {
    traverse_root_with_fs(&StdFileSystem, root, extraction, budget)
}

/// Traverses a root regular file or directory in stable sorted depth-first
/// order, handing each file outcome to `visit` as soon as it is produced.
///
/// The callback takes ownership of the [`ExtractionOutcome`] and runs before
/// traversal opens any subsequent candidate file, so a caller can drop the
/// outcome immediately to wipe extracted text. Outcomes are not retained by
/// the traversal. Root discovery and root directory listing errors are
/// returned as [`RootError`] without invoking `visit`. Ordering, policies,
/// limits, counters and incompleteness signals match [`traverse_root`].
pub fn visit_root(
    root: &Path,
    extraction: ExtractionConfig,
    budget: TraversalBudget,
    visit: impl FnMut(ExtractionOutcome),
) -> Result<(TraversalCounters, IncompletenessSignals), RootError> {
    visit_root_with_fs(&StdFileSystem, root, extraction, budget, visit)
}

/// Traverses a root regular file or directory in stable sorted depth-first
/// order, handing each file outcome together with its borrowed lossless
/// relative identity and original-byte evidence to `visit`.
///
/// # Stable-root assumption and detection limits
///
/// Operators must supply a stable source root and directories not modified by
/// untrusted concurrent actors for the duration of the traversal. Each
/// supported regular file is opened at most once, checked against path and
/// opened-handle metadata and reliable platform identity before and after a
/// single bounded read of at most `extraction.max_file_bytes() + 1` bytes, and
/// never reopened for its digest. Partial, truncated, failed, inconsistent or
/// platform-identity-unavailable reads never emit a SHA-256 digest. These
/// checks detect only some concurrent modifications (in-place changes with
/// restored metadata, coarse timestamp resolution, unverified network/overlay
/// filesystems, swaps outside checked windows or later writes can remain
/// undetected); no race-proof guarantee is claimed.
///
/// Each [`DocumentVisit`] owns its [`DocumentEvidence`] and runs before
/// traversal opens any subsequent candidate file, so dropping it wipes
/// extracted text immediately. Traversal order, budgets, link/reparse
/// rejection, canonical containment, cycle detection and error continuation
/// match [`visit_root`].
pub fn visit_root_with_evidence(
    root: &Path,
    extraction: ExtractionConfig,
    budget: TraversalBudget,
    visit: impl FnMut(DocumentVisit<'_>),
) -> Result<EvidenceTraversalSummary, RootError> {
    visit_root_with_evidence_and_fs(&StdFileSystem, root, extraction, budget, visit)
}

/// Traverses a root regular file or directory without opening file content,
/// handing each regular candidate file's lossless relative identity to `visit`.
///
/// Root discovery, link/reparse rejection, canonical containment, cycle,
/// depth, directory-entry and file budgets, counters and incompleteness signals
/// match [`visit_root`]. Because content is never opened, outcome totals other
/// than `files_discovered` are not classified.
pub fn visit_root_paths(
    root: &Path,
    budget: TraversalBudget,
    visit: impl FnMut(RelativeDocumentPath<'_>),
) -> Result<(TraversalCounters, IncompletenessSignals), RootError> {
    visit_root_paths_with_fs(&StdFileSystem, root, budget, visit)
}

/// Traverses a root regular file or directory like
/// [`visit_root_with_evidence`], consulting `filter` with each regular
/// candidate file's lossless relative identity before opening it.
///
/// Files rejected by `filter` are not opened, not classified and not counted in
/// the returned traversal counters or signals. Retained files keep the same
/// single-open, metadata/identity and bounded-read guarantees as
/// [`visit_root_with_evidence`].
pub fn visit_root_with_evidence_filtered<P, V>(
    root: &Path,
    extraction: ExtractionConfig,
    budget: TraversalBudget,
    filter: P,
    visit: V,
) -> Result<EvidenceTraversalSummary, RootError>
where
    P: FnMut(&RelativeDocumentPath<'_>) -> bool,
    V: FnMut(DocumentVisit<'_>),
{
    visit_root_with_evidence_filtered_and_fs(
        &StdFileSystem,
        root,
        extraction,
        budget,
        filter,
        visit,
    )
}

fn traverse_root_with_fs<F: FileSystem>(
    fs: &F,
    root: &Path,
    extraction: ExtractionConfig,
    budget: TraversalBudget,
) -> Result<TraversalReport, RootError> {
    let mut outcomes = Vec::new();
    let mut visit = |outcome| outcomes.push(outcome);
    let (counters, signals) = traverse_with_fs(fs, root, extraction, budget, &mut visit)?;
    Ok(TraversalReport {
        outcomes,
        counters,
        signals,
    })
}

fn visit_root_with_fs<F: FileSystem, V: FnMut(ExtractionOutcome)>(
    fs: &F,
    root: &Path,
    extraction: ExtractionConfig,
    budget: TraversalBudget,
    mut visit: V,
) -> Result<(TraversalCounters, IncompletenessSignals), RootError> {
    traverse_with_fs(fs, root, extraction, budget, &mut visit)
}

fn visit_root_with_evidence_and_fs<F: FileSystem, V: FnMut(DocumentVisit<'_>)>(
    fs: &F,
    root: &Path,
    extraction: ExtractionConfig,
    budget: TraversalBudget,
    visit: V,
) -> Result<EvidenceTraversalSummary, RootError> {
    visit_root_with_evidence_filtered_and_fs(fs, root, extraction, budget, |_| true, visit)
}

fn visit_root_paths_with_fs<F: FileSystem, V: FnMut(RelativeDocumentPath<'_>)>(
    fs: &F,
    root: &Path,
    budget: TraversalBudget,
    visit: V,
) -> Result<(TraversalCounters, IncompletenessSignals), RootError> {
    let mut handler = PathFileHandler { visit };
    run_traversal_with_fs(fs, root, ExtractionConfig::default(), budget, &mut handler)
}

fn visit_root_with_evidence_filtered_and_fs<
    F: FileSystem,
    P: FnMut(&RelativeDocumentPath<'_>) -> bool,
    V: FnMut(DocumentVisit<'_>),
>(
    fs: &F,
    root: &Path,
    extraction: ExtractionConfig,
    budget: TraversalBudget,
    filter: P,
    visit: V,
) -> Result<EvidenceTraversalSummary, RootError> {
    let mut handler = FilteredEvidenceFileHandler {
        filter,
        visit,
        consistent_files: 0,
        inconsistent_files: 0,
        unavailable_evidence_files: 0,
    };
    let (counters, signals) = run_traversal_with_fs(fs, root, extraction, budget, &mut handler)?;
    Ok(EvidenceTraversalSummary {
        counters,
        signals,
        consistent_files: handler.consistent_files,
        inconsistent_files: handler.inconsistent_files,
        unavailable_evidence_files: handler.unavailable_evidence_files,
    })
}

fn traverse_with_fs<F: FileSystem, V: FnMut(ExtractionOutcome)>(
    fs: &F,
    root: &Path,
    extraction: ExtractionConfig,
    budget: TraversalBudget,
    visit: &mut V,
) -> Result<(TraversalCounters, IncompletenessSignals), RootError> {
    let mut handler = LegacyFileHandler { visit };
    run_traversal_with_fs(fs, root, extraction, budget, &mut handler)
}

trait FileHandler<F: FileSystem> {
    fn accept_file(&mut self, _relative_components: &[OsString]) -> bool {
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_file(
        &mut self,
        fs: &F,
        path: &Path,
        metadata: EntryMetadata,
        is_root: bool,
        extraction: ExtractionConfig,
        relative_components: &[OsString],
        counters: &mut TraversalCounters,
        signals: &mut IncompletenessSignals,
    );
}

struct LegacyFileHandler<'a, V: FnMut(ExtractionOutcome)> {
    visit: &'a mut V,
}

impl<F: FileSystem, V: FnMut(ExtractionOutcome)> FileHandler<F> for LegacyFileHandler<'_, V> {
    fn handle_file(
        &mut self,
        fs: &F,
        path: &Path,
        _metadata: EntryMetadata,
        _is_root: bool,
        extraction: ExtractionConfig,
        _relative_components: &[OsString],
        counters: &mut TraversalCounters,
        signals: &mut IncompletenessSignals,
    ) {
        let outcome = if has_supported_extension(path) {
            extract_regular_file(fs, path, extraction)
        } else {
            ExtractionOutcome::Unsupported
        };
        record_outcome_totals(counters, signals, &outcome);
        (self.visit)(outcome);
    }
}

struct PathFileHandler<V: FnMut(RelativeDocumentPath<'_>)> {
    visit: V,
}

impl<F: FileSystem, V: FnMut(RelativeDocumentPath<'_>)> FileHandler<F> for PathFileHandler<V> {
    fn handle_file(
        &mut self,
        _fs: &F,
        _path: &Path,
        _metadata: EntryMetadata,
        _is_root: bool,
        _extraction: ExtractionConfig,
        relative_components: &[OsString],
        counters: &mut TraversalCounters,
        _signals: &mut IncompletenessSignals,
    ) {
        counters.files_discovered += 1;
        (self.visit)(RelativeDocumentPath::new(relative_components));
    }
}

struct FilteredEvidenceFileHandler<P, V> {
    filter: P,
    visit: V,
    consistent_files: usize,
    inconsistent_files: usize,
    unavailable_evidence_files: usize,
}

impl<F: FileSystem, P: FnMut(&RelativeDocumentPath<'_>) -> bool, V: FnMut(DocumentVisit<'_>)>
    FileHandler<F> for FilteredEvidenceFileHandler<P, V>
{
    fn accept_file(&mut self, relative_components: &[OsString]) -> bool {
        (self.filter)(&RelativeDocumentPath::new(relative_components))
    }

    fn handle_file(
        &mut self,
        fs: &F,
        path: &Path,
        metadata: EntryMetadata,
        is_root: bool,
        extraction: ExtractionConfig,
        relative_components: &[OsString],
        counters: &mut TraversalCounters,
        signals: &mut IncompletenessSignals,
    ) {
        let relative_path = RelativeDocumentPath::new(relative_components);
        let evidence = extract_regular_file_with_evidence(fs, path, metadata, is_root, extraction);
        record_outcome_totals(counters, signals, evidence.outcome());
        match evidence.read_consistency() {
            ReadConsistency::Consistent => self.consistent_files += 1,
            ReadConsistency::Inconsistent(_) => self.inconsistent_files += 1,
            ReadConsistency::PlatformIdentityUnavailable => self.unavailable_evidence_files += 1,
            ReadConsistency::Truncated | ReadConsistency::IoError(_) | ReadConsistency::NotRead => {
            }
        }
        (self.visit)(DocumentVisit::new(relative_path, evidence));
    }
}

fn record_outcome_totals(
    counters: &mut TraversalCounters,
    signals: &mut IncompletenessSignals,
    outcome: &ExtractionOutcome,
) {
    counters.files_discovered += 1;
    match outcome {
        ExtractionOutcome::Extracted(_) | ExtractionOutcome::Structured { .. } => {
            counters.files_extracted += 1;
            counters.files_analyzed += 1;
        }
        ExtractionOutcome::StructuredPrefix { .. } => {
            counters.files_truncated += 1;
            signals.truncated_file = true;
        }
        ExtractionOutcome::Empty => {
            counters.files_empty += 1;
            counters.files_analyzed += 1;
        }
        ExtractionOutcome::Truncated { .. } => {
            counters.files_truncated += 1;
            signals.truncated_file = true;
        }
        ExtractionOutcome::Unsupported => {
            counters.files_unsupported += 1;
            signals.unsupported_file = true;
        }
        ExtractionOutcome::Unreadable(reason) => {
            counters.files_unreadable += 1;
            signals.unreadable_file = true;
            if matches!(reason, UnreadableReason::RejectedLink) {
                signals.rejected_link = true;
            }
        }
    }
}

fn run_traversal_with_fs<F: FileSystem, H: FileHandler<F>>(
    fs: &F,
    root: &Path,
    extraction: ExtractionConfig,
    budget: TraversalBudget,
    handler: &mut H,
) -> Result<(TraversalCounters, IncompletenessSignals), RootError> {
    let metadata = root_metadata(fs, root).map_err(|error| RootError::Io(error.kind()))?;

    match metadata.kind {
        EntryKind::LinkOrReparse => Err(RootError::RejectedLink),
        EntryKind::Special => Err(RootError::NonRegular),
        EntryKind::File => {
            let mut state = TraversalState::new(fs, extraction, budget, PathBuf::new(), handler);
            if let Some(name) = root.file_name() {
                state.relative_components.push(name.to_os_string());
            }
            if state.handler.accept_file(&state.relative_components) {
                if budget.max_files == 0 {
                    state.signals.max_files_exceeded = true;
                    state.counters.skipped_over_file_limit = 1;
                } else {
                    state.visit_file(root, metadata, true);
                }
            }
            state.relative_components.clear();
            Ok(state.into_totals())
        }
        EntryKind::Directory => {
            let canonical_root = fs
                .canonicalize(root)
                .map_err(|error| RootError::Io(error.kind()))?;
            let mut state =
                TraversalState::new(fs, extraction, budget, canonical_root.clone(), handler);
            state.visited.insert(canonical_root);
            let listing = state
                .read_listing(root)
                .map_err(|error| RootError::Io(error.kind()))?;
            if let Some(kind) = listing.terminal_error {
                return Err(RootError::Io(kind));
            }
            state.counters.directories_visited += 1;
            state.process_listing(0, listing);
            Ok(state.into_totals())
        }
    }
}

struct TraversalState<'a, F: FileSystem, H: FileHandler<F>> {
    fs: &'a F,
    extraction: ExtractionConfig,
    budget: TraversalBudget,
    canonical_root: PathBuf,
    visited: BTreeSet<PathBuf>,
    relative_components: Vec<OsString>,
    handler: &'a mut H,
    counters: TraversalCounters,
    signals: IncompletenessSignals,
    stop: bool,
}

impl<'a, F: FileSystem, H: FileHandler<F>> TraversalState<'a, F, H> {
    fn new(
        fs: &'a F,
        extraction: ExtractionConfig,
        budget: TraversalBudget,
        canonical_root: PathBuf,
        handler: &'a mut H,
    ) -> Self {
        Self {
            fs,
            extraction,
            budget,
            canonical_root,
            visited: BTreeSet::new(),
            relative_components: Vec::new(),
            handler,
            counters: TraversalCounters::default(),
            signals: IncompletenessSignals::default(),
            stop: false,
        }
    }

    fn into_totals(self) -> (TraversalCounters, IncompletenessSignals) {
        (self.counters, self.signals)
    }

    fn visit_file(&mut self, path: &Path, metadata: EntryMetadata, is_root: bool) {
        self.handler.handle_file(
            self.fs,
            path,
            metadata,
            is_root,
            self.extraction,
            &self.relative_components,
            &mut self.counters,
            &mut self.signals,
        );
    }

    /// Reads one directory with only the unspent portion of the global entry
    /// budget, sorts complete listings deterministically, defensively enforces
    /// the allowance, and charges every returned entry before returning the
    /// listing. Retained entries from an overflowing or terminally failing
    /// listing are charged and then discarded so callers cannot process an
    /// OS-order-dependent incomplete listing.
    fn read_listing(&mut self, path: &Path) -> io::Result<DirectoryListing> {
        let remaining = self
            .budget
            .max_directory_entries
            .saturating_sub(self.counters.directory_entries);
        let mut listing = self.fs.read_directory(path, remaining)?;
        if listing.entries.len() > remaining {
            listing.entries.truncate(remaining);
            listing.over_limit = true;
        }
        let incomplete = listing.over_limit || listing.terminal_error.is_some();
        if !incomplete {
            listing
                .entries
                .sort_by(|left, right| left.name.cmp(&right.name));
        }
        self.counters.directory_entries += listing.entries.len();
        if listing.over_limit {
            self.signals.max_directory_entries_exceeded = true;
        }
        if incomplete {
            listing.entries = Vec::new();
        }
        Ok(listing)
    }

    fn process_listing(&mut self, depth: usize, listing: DirectoryListing) {
        // Entries were sorted and charged by `read_listing` before this
        // listing was stored on the traversal stack.
        for entry in listing.entries {
            if self.stop {
                return;
            }

            let metadata = match self.fs.symlink_metadata(&entry.path) {
                Ok(metadata) => metadata,
                Err(_) => {
                    self.counters.failed_entries += 1;
                    self.signals.directory_read_failure = true;
                    continue;
                }
            };

            match metadata.kind {
                EntryKind::LinkOrReparse => {
                    self.counters.skipped_symlinks += 1;
                    self.signals.rejected_link = true;
                }
                EntryKind::Special => {
                    self.counters.skipped_non_regular += 1;
                    self.signals.skipped_non_regular = true;
                }
                EntryKind::File => {
                    self.relative_components.push(entry.name);
                    if !self.handler.accept_file(&self.relative_components) {
                        self.relative_components.pop();
                        continue;
                    }
                    if self.counters.files_discovered >= self.budget.max_files {
                        self.relative_components.pop();
                        self.signals.max_files_exceeded = true;
                        self.counters.skipped_over_file_limit += 1;
                        self.stop = true;
                        return;
                    }
                    self.visit_file(&entry.path, metadata, false);
                    self.relative_components.pop();
                }
                EntryKind::Directory => {
                    if self.signals.max_directory_entries_exceeded {
                        // The global budget is already exhausted or overflowed;
                        // do not probe or descend into further subdirectories.
                        continue;
                    }
                    let child_depth = match depth.checked_add(1) {
                        Some(child_depth) => child_depth,
                        None => {
                            self.signals.max_depth_exceeded = true;
                            self.counters.skipped_over_depth += 1;
                            continue;
                        }
                    };
                    if child_depth > self.budget.max_depth {
                        self.signals.max_depth_exceeded = true;
                        self.counters.skipped_over_depth += 1;
                        continue;
                    }

                    let canonical = match self.fs.canonicalize(&entry.path) {
                        Ok(canonical) => canonical,
                        Err(_) => {
                            self.counters.failed_directories += 1;
                            self.signals.directory_read_failure = true;
                            continue;
                        }
                    };
                    if !canonical.starts_with(&self.canonical_root) {
                        self.signals.containment_violation = true;
                        self.counters.rejected_directories += 1;
                        continue;
                    }
                    if !self.visited.insert(canonical) {
                        self.signals.directory_cycle = true;
                        self.counters.rejected_directories += 1;
                        continue;
                    }

                    match self.read_listing(&entry.path) {
                        Err(_) => {
                            self.counters.failed_directories += 1;
                            self.signals.directory_read_failure = true;
                            continue;
                        }
                        Ok(child_listing) => {
                            if child_listing.terminal_error.is_some() {
                                self.counters.failed_directories += 1;
                                self.signals.directory_read_failure = true;
                                continue;
                            }
                            self.counters.directories_visited += 1;
                            self.relative_components.push(entry.name);
                            self.process_listing(child_depth, child_listing);
                            self.relative_components.pop();
                            if self.stop {
                                return;
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::error::Error;
    use std::ffi::OsString;
    use std::io::{self, Cursor, ErrorKind, Read};
    use std::path::{Path, PathBuf};

    use super::{
        ExtractionConfig, ExtractionOutcome, RootError, TraversalBudget, UnreadableReason,
        traverse_root_with_fs, visit_root_paths_with_fs, visit_root_with_evidence_filtered_and_fs,
        visit_root_with_fs,
    };
    use crate::fs::{
        DirectoryEntry, DirectoryListing, EntryKind, EntryMetadata, FileSystem, FileTimestamps,
        OpenedFile, PlatformFileIdentity,
    };

    struct FakeOpenedFile {
        cursor: Cursor<Vec<u8>>,
        metadata: EntryMetadata,
    }

    impl Read for FakeOpenedFile {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.cursor.read(buf)
        }
    }

    impl OpenedFile for FakeOpenedFile {
        fn metadata(&self) -> io::Result<EntryMetadata> {
            Ok(self.metadata)
        }
    }

    enum FakeNode {
        File {
            content: Vec<u8>,
            open_error: Option<ErrorKind>,
        },
        Directory {
            children: Vec<PathBuf>,
            read_error: Option<ErrorKind>,
            iteration_error: Option<ErrorKind>,
        },
        Link,
        Special,
    }

    #[derive(Default)]
    struct FakeState {
        nodes: BTreeMap<PathBuf, FakeNode>,
        raw_metadata: BTreeMap<OsString, Result<EntryKind, ErrorKind>>,
        canonical: BTreeMap<PathBuf, PathBuf>,
        opened: Vec<PathBuf>,
        read_dirs: Vec<PathBuf>,
        entries_returned: usize,
        entries_read: usize,
        lookahead_probes: usize,
        canonicalized: Vec<PathBuf>,
    }

    struct FakeFs {
        state: RefCell<FakeState>,
    }

    impl FakeFs {
        fn new() -> Self {
            Self {
                state: RefCell::new(FakeState::default()),
            }
        }

        fn path(value: &str) -> PathBuf {
            PathBuf::from(value)
        }

        fn add_file(&mut self, path: &str, content: &[u8], open_error: Option<ErrorKind>) {
            self.state.get_mut().nodes.insert(
                Self::path(path),
                FakeNode::File {
                    content: content.to_vec(),
                    open_error,
                },
            );
        }

        fn add_dir(&mut self, path: &str, children: &[&str]) {
            let children = children.iter().map(|child| Self::path(child)).collect();
            self.state.get_mut().nodes.insert(
                Self::path(path),
                FakeNode::Directory {
                    children,
                    read_error: None,
                    iteration_error: None,
                },
            );
        }

        fn add_dir_with_error(&mut self, path: &str, children: &[&str], kind: ErrorKind) {
            let children = children.iter().map(|child| Self::path(child)).collect();
            self.state.get_mut().nodes.insert(
                Self::path(path),
                FakeNode::Directory {
                    children,
                    read_error: Some(kind),
                    iteration_error: None,
                },
            );
        }

        fn add_dir_with_iteration_error(&mut self, path: &str, children: &[&str], kind: ErrorKind) {
            let children = children.iter().map(|child| Self::path(child)).collect();
            self.state.get_mut().nodes.insert(
                Self::path(path),
                FakeNode::Directory {
                    children,
                    read_error: None,
                    iteration_error: Some(kind),
                },
            );
        }

        fn add_link(&mut self, path: &str) {
            self.state
                .get_mut()
                .nodes
                .insert(Self::path(path), FakeNode::Link);
        }

        fn add_special(&mut self, path: &str) {
            self.state
                .get_mut()
                .nodes
                .insert(Self::path(path), FakeNode::Special);
        }

        fn set_raw_metadata(&mut self, path: &Path, result: Result<EntryKind, ErrorKind>) {
            self.state
                .get_mut()
                .raw_metadata
                .insert(path.as_os_str().to_os_string(), result);
        }

        fn set_canonical(&mut self, path: &str, canonical: &str) {
            self.state
                .get_mut()
                .canonical
                .insert(Self::path(path), Self::path(canonical));
        }

        fn opened(&self) -> Vec<PathBuf> {
            self.state.borrow().opened.clone()
        }

        fn read_dirs(&self) -> Vec<PathBuf> {
            self.state.borrow().read_dirs.clone()
        }

        fn entries_returned(&self) -> usize {
            self.state.borrow().entries_returned
        }

        fn entries_read(&self) -> usize {
            self.state.borrow().entries_read
        }

        fn lookahead_probes(&self) -> usize {
            self.state.borrow().lookahead_probes
        }

        fn canonicalized(&self) -> Vec<PathBuf> {
            self.state.borrow().canonicalized.clone()
        }
    }

    impl FileSystem for FakeFs {
        fn symlink_metadata(&self, path: &Path) -> io::Result<EntryMetadata> {
            let state = self.state.borrow();
            if let Some(result) = state.raw_metadata.get(path.as_os_str()) {
                return match result {
                    Ok(kind) => Ok(EntryMetadata::simple(*kind)),
                    Err(kind) => Err((*kind).into()),
                };
            }
            let Some((index, (_, node))) = state
                .nodes
                .iter()
                .enumerate()
                .find(|(_, (candidate, _))| candidate.as_path() == path)
            else {
                return Err(ErrorKind::NotFound.into());
            };
            let (kind, len) = match node {
                FakeNode::File { content, .. } => (EntryKind::File, content.len() as u64),
                FakeNode::Directory { .. } => (EntryKind::Directory, 0),
                FakeNode::Link => (EntryKind::LinkOrReparse, 0),
                FakeNode::Special => (EntryKind::Special, 0),
            };
            Ok(EntryMetadata {
                kind,
                len,
                identity: Some(PlatformFileIdentity {
                    device: 1,
                    inode: (index as u64) + 1,
                }),
                timestamps: FileTimestamps::synthetic(100, 0),
            })
        }

        fn read_directory(&self, path: &Path, max_entries: usize) -> io::Result<DirectoryListing> {
            let mut state = self.state.borrow_mut();
            state.read_dirs.push(path.to_path_buf());
            let mut entries = Vec::new();
            let mut over_limit = false;
            let mut terminal_error = None;
            let mut entries_read = 0usize;
            let mut probes = 0usize;
            {
                let Some(node) = state.nodes.get(path) else {
                    return Err(ErrorKind::NotFound.into());
                };
                let FakeNode::Directory {
                    children,
                    read_error,
                    iteration_error,
                } = node
                else {
                    return Err(ErrorKind::NotADirectory.into());
                };
                if let Some(kind) = read_error {
                    return Err((*kind).into());
                }
                for child in children {
                    entries_read += 1;
                    if entries.len() < max_entries {
                        entries.push(DirectoryEntry {
                            name: child.file_name().map(OsString::from).unwrap_or_default(),
                            path: child.clone(),
                        });
                    } else {
                        probes += 1;
                        over_limit = true;
                        break;
                    }
                }
                if !over_limit {
                    terminal_error = *iteration_error;
                }
            }
            state.entries_returned += entries.len();
            state.entries_read += entries_read;
            state.lookahead_probes += probes;
            Ok(DirectoryListing {
                entries,
                over_limit,
                terminal_error,
            })
        }

        fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
            let mut state = self.state.borrow_mut();
            state.canonicalized.push(path.to_path_buf());
            if let Some(canonical) = state.canonical.get(path) {
                return Ok(canonical.clone());
            }
            if state.nodes.contains_key(path) {
                Ok(path.to_path_buf())
            } else {
                Err(ErrorKind::NotFound.into())
            }
        }

        fn open_file(&self, path: &Path) -> io::Result<Box<dyn OpenedFile>> {
            let mut state = self.state.borrow_mut();
            state.opened.push(path.to_path_buf());
            let Some((index, (_, node))) = state
                .nodes
                .iter()
                .enumerate()
                .find(|(_, (candidate, _))| candidate.as_path() == path)
            else {
                return Err(ErrorKind::NotFound.into());
            };
            let FakeNode::File {
                content,
                open_error,
            } = node
            else {
                return Err(ErrorKind::PermissionDenied.into());
            };
            if let Some(kind) = open_error {
                return Err((*kind).into());
            }
            let metadata = EntryMetadata {
                kind: EntryKind::File,
                len: content.len() as u64,
                identity: Some(PlatformFileIdentity {
                    device: 1,
                    inode: (index as u64) + 1,
                }),
                timestamps: FileTimestamps::synthetic(100, 0),
            };
            Ok(Box::new(FakeOpenedFile {
                cursor: Cursor::new(content.clone()),
                metadata,
            }))
        }
    }

    fn run(
        fs: &FakeFs,
        root: &str,
        budget: TraversalBudget,
    ) -> Result<super::TraversalReport, RootError> {
        traverse_root_with_fs(fs, Path::new(root), ExtractionConfig::default(), budget)
    }

    #[test]
    fn t05_1_root_file_outcomes_and_errors_are_separate() -> Result<(), Box<dyn Error>> {
        let mut fs = FakeFs::new();
        fs.add_file("root.txt", b"ok", None);
        let report = run(&fs, "root.txt", TraversalBudget::default())?;
        assert_eq!(report.outcomes().len(), 1);
        assert_eq!(report.outcomes()[0].text(), Some("ok"));
        assert!(report.is_complete());
        assert_eq!(report.counters().files_discovered(), 1);
        assert_eq!(report.counters().files_analyzed(), 1);

        fs.add_file("unsupported.bin", b"marker", None);
        let report = run(&fs, "unsupported.bin", TraversalBudget::default())?;
        assert_eq!(report.outcomes(), &[ExtractionOutcome::Unsupported]);
        assert!(report.is_incomplete());
        assert!(report.signals().unsupported_file);
        assert_eq!(report.counters().files_unsupported(), 1);
        assert_eq!(fs.opened(), vec![FakeFs::path("root.txt")]);

        fs.add_link("link-root");
        assert_eq!(
            run(&fs, "link-root", TraversalBudget::default()),
            Err(RootError::RejectedLink)
        );

        fs.add_special("special-root");
        assert_eq!(
            run(&fs, "special-root", TraversalBudget::default()),
            Err(RootError::NonRegular)
        );

        assert_eq!(
            run(&fs, "missing-root", TraversalBudget::default()),
            Err(RootError::Io(ErrorKind::NotFound))
        );
        Ok(())
    }

    #[test]
    fn t08_structured_complete_and_prefix_outcomes_have_distinct_coverage_counts()
    -> Result<(), Box<dyn Error>> {
        let mut fs = FakeFs::new();
        fs.add_file("root.json", b"[\"12345678Z\"]", None);

        let complete = run(&fs, "root.json", TraversalBudget::default())?;
        assert!(matches!(
            complete.outcomes(),
            [ExtractionOutcome::Structured { .. }]
        ));
        assert_eq!(complete.counters().files_extracted(), 1);
        assert_eq!(complete.counters().files_analyzed(), 1);
        assert_eq!(complete.counters().files_truncated(), 0);

        let prefix = traverse_root_with_fs(
            &fs,
            Path::new("root.json"),
            ExtractionConfig::new(6),
            TraversalBudget::default(),
        )?;
        assert!(matches!(
            prefix.outcomes(),
            [ExtractionOutcome::StructuredPrefix { .. }]
        ));
        assert_eq!(prefix.counters().files_discovered(), 1);
        assert_eq!(prefix.counters().files_extracted(), 0);
        assert_eq!(prefix.counters().files_analyzed(), 0);
        assert_eq!(prefix.counters().files_truncated(), 1);
        assert!(prefix.signals().truncated_file);
        Ok(())
    }

    #[test]
    fn t05_5_depth_first_sorted_order_and_unsupported_totals_reconcile()
    -> Result<(), Box<dyn Error>> {
        let mut fs = FakeFs::new();
        fs.add_file("root/b.txt", b"b", None);
        fs.add_dir(
            "root/sub",
            &["root/sub/z.txt", "root/sub/a.bin", "root/sub/deep"],
        );
        fs.add_file("root/a.txt", b"a", None);
        fs.add_file("root/.hidden.txt", b"h", None);
        fs.add_file("root/sub/z.txt", b"z", None);
        fs.add_file("root/sub/a.bin", b"bin", None);
        fs.add_dir("root/sub/deep", &["root/sub/deep/m.txt"]);
        fs.add_file("root/sub/deep/m.txt", b"m", None);
        fs.add_dir(
            "root",
            &["root/sub", "root/b.txt", "root/a.txt", "root/.hidden.txt"],
        );

        let report = run(&fs, "root", TraversalBudget::default())?;
        let texts: Vec<Option<&str>> = report.outcomes().iter().map(|o| o.text()).collect();
        assert_eq!(
            texts,
            vec![Some("h"), Some("a"), Some("b"), None, Some("m"), Some("z")]
        );
        assert_eq!(report.outcomes()[3], ExtractionOutcome::Unsupported);
        let counters = report.counters();
        assert_eq!(counters.files_discovered(), 6);
        assert_eq!(counters.files_extracted(), 5);
        assert_eq!(counters.files_empty(), 0);
        assert_eq!(counters.files_truncated(), 0);
        assert_eq!(counters.files_unreadable(), 0);
        assert_eq!(counters.files_unsupported(), 1);
        assert_eq!(counters.files_analyzed(), 5);
        assert_eq!(
            counters.files_discovered(),
            counters.files_extracted()
                + counters.files_empty()
                + counters.files_truncated()
                + counters.files_unreadable()
                + counters.files_unsupported()
        );
        assert_eq!(
            counters.files_analyzed(),
            counters.files_extracted() + counters.files_empty()
        );
        assert!(report.is_incomplete());
        assert!(report.signals().unsupported_file);
        let opened = fs.opened();
        assert_eq!(opened.len(), 5);
        assert!(!opened.contains(&FakeFs::path("root/sub/a.bin")));
        Ok(())
    }

    #[test]
    fn t05_6_links_are_rejected_without_open_canonicalize_or_descend() -> Result<(), Box<dyn Error>>
    {
        let mut fs = FakeFs::new();
        fs.add_dir(
            "root",
            &["root/outside_link", "root/cycle_link", "root/inside.txt"],
        );
        fs.add_link("root/outside_link");
        fs.add_link("root/cycle_link");
        fs.add_file("root/inside.txt", b"inside", None);

        let report = run(&fs, "root", TraversalBudget::default())?;
        assert_eq!(report.outcomes().len(), 1);
        assert_eq!(report.outcomes()[0].text(), Some("inside"));
        assert!(report.signals().rejected_link);
        assert_eq!(report.counters().skipped_symlinks(), 2);
        assert!(report.is_incomplete());
        assert_eq!(fs.opened(), vec![FakeFs::path("root/inside.txt")]);
        assert_eq!(fs.read_dirs(), vec![FakeFs::path("root")]);
        assert_eq!(fs.canonicalized(), vec![FakeFs::path("root")]);
        Ok(())
    }

    #[test]
    fn t05_6_root_policy_checks_final_component_before_trailing_suffix()
    -> Result<(), Box<dyn Error>> {
        let separator = std::path::MAIN_SEPARATOR;
        let link = Path::new("root_link");
        let variants = [
            PathBuf::from(format!("root_link{separator}")),
            PathBuf::from(format!("root_link{separator}.")),
            PathBuf::from(format!("root_link{separator}.{separator}")),
            PathBuf::from(format!("root_link{separator}{separator}")),
        ];
        for variant in variants {
            let mut fs = FakeFs::new();
            fs.set_raw_metadata(link, Ok(EntryKind::LinkOrReparse));
            // Simulate an OS metadata lookup that follows a terminal link when
            // the supplied root spelling ends in redundant suffixes.
            fs.set_raw_metadata(&variant, Ok(EntryKind::Directory));

            assert_eq!(
                traverse_root_with_fs(
                    &fs,
                    &variant,
                    ExtractionConfig::default(),
                    TraversalBudget::default(),
                ),
                Err(RootError::RejectedLink),
                "variant={variant:?}"
            );

            let mut visited = Vec::new();
            assert_eq!(
                visit_root_with_fs(
                    &fs,
                    &variant,
                    ExtractionConfig::default(),
                    TraversalBudget::default(),
                    |outcome| visited.push(outcome),
                ),
                Err(RootError::RejectedLink),
                "visit variant={variant:?}"
            );
            assert!(visited.is_empty());
            assert!(fs.opened().is_empty());
            assert!(fs.read_dirs().is_empty());
            assert!(fs.canonicalized().is_empty());
        }
        Ok(())
    }

    #[test]
    fn t05_6_containment_and_visited_directory_cycle_are_enforced() -> Result<(), Box<dyn Error>> {
        let mut fs = FakeFs::new();
        fs.add_dir("root", &["root/escape", "root/a", "root/b"]);
        fs.add_dir("root/escape", &["root/escape/secret.txt"]);
        fs.add_file("root/escape/secret.txt", b"outside", None);
        fs.set_canonical("root/escape", "outside/escape");

        fs.add_dir("root/a", &["root/a/one.txt"]);
        fs.add_file("root/a/one.txt", b"one", None);
        fs.set_canonical("root/a", "root/a");
        fs.add_dir("root/b", &["root/b/two.txt"]);
        fs.add_file("root/b/two.txt", b"two", None);
        fs.set_canonical("root/b", "root/a");

        let report = run(&fs, "root", TraversalBudget::default())?;
        assert_eq!(report.outcomes().len(), 1);
        assert_eq!(report.outcomes()[0].text(), Some("one"));
        assert!(report.signals().containment_violation);
        assert!(report.signals().directory_cycle);
        assert_eq!(report.counters().rejected_directories(), 2);
        assert!(report.is_incomplete());
        assert_eq!(fs.opened(), vec![FakeFs::path("root/a/one.txt")]);
        let read_dirs = fs.read_dirs();
        assert!(!read_dirs.contains(&FakeFs::path("root/escape")));
        assert!(!read_dirs.contains(&FakeFs::path("root/b")));
        Ok(())
    }

    #[test]
    fn t05_7_file_count_boundary_and_over_limit_skip_without_open() -> Result<(), Box<dyn Error>> {
        let mut fs = FakeFs::new();
        fs.add_dir("root", &["root/a.txt", "root/b.txt", "root/c.txt"]);
        fs.add_file("root/a.txt", b"a", None);
        fs.add_file("root/b.txt", b"b", None);
        fs.add_file("root/c.txt", b"c", None);

        let at_limit = run(&fs, "root", TraversalBudget::default().with_max_files(3))?;
        assert!(at_limit.is_complete());
        assert_eq!(at_limit.outcomes().len(), 3);

        let mut over_fs = FakeFs::new();
        over_fs.add_dir("root", &["root/c.txt", "root/a.txt", "root/b.txt"]);
        over_fs.add_file("root/a.txt", b"a", None);
        over_fs.add_file("root/b.txt", b"b", None);
        over_fs.add_file("root/c.txt", b"c", None);
        let over = run(
            &over_fs,
            "root",
            TraversalBudget::default().with_max_files(2),
        )?;
        assert!(over.is_incomplete());
        assert!(over.signals().max_files_exceeded);
        assert_eq!(over.outcomes().len(), 2);
        assert_eq!(over.counters().skipped_over_file_limit(), 1);
        assert!(!over_fs.opened().contains(&FakeFs::path("root/c.txt")));
        Ok(())
    }

    #[test]
    fn t05_7_depth_boundary_uses_depth_zero_for_direct_children() -> Result<(), Box<dyn Error>> {
        let mut fs = FakeFs::new();
        fs.add_dir("root", &["root/direct.txt", "root/d1"]);
        fs.add_file("root/direct.txt", b"d0", None);
        fs.add_dir("root/d1", &["root/d1/d2", "root/d1/one.txt"]);
        fs.add_dir("root/d1/d2", &["root/d1/d2/deep.txt"]);
        fs.add_file("root/d1/one.txt", b"d1", None);
        fs.add_file("root/d1/d2/deep.txt", b"d2", None);

        let depth_zero = run(&fs, "root", TraversalBudget::default().with_max_depth(0))?;
        assert_eq!(depth_zero.outcomes().len(), 1);
        assert_eq!(depth_zero.outcomes()[0].text(), Some("d0"));
        assert!(depth_zero.signals().max_depth_exceeded);
        assert_eq!(depth_zero.counters().skipped_over_depth(), 1);
        assert!(!fs.read_dirs().contains(&FakeFs::path("root/d1")));
        assert!(!fs.opened().contains(&FakeFs::path("root/d1/one.txt")));

        let mut fs2 = FakeFs::new();
        fs2.add_dir("root", &["root/d1"]);
        fs2.add_dir("root/d1", &["root/d1/one.txt", "root/d1/d2"]);
        fs2.add_dir("root/d1/d2", &["root/d1/d2/deep.txt"]);
        fs2.add_file("root/d1/one.txt", b"d1", None);
        fs2.add_file("root/d1/d2/deep.txt", b"d2", None);
        let depth_one = run(&fs2, "root", TraversalBudget::default().with_max_depth(1))?;
        assert_eq!(depth_one.outcomes().len(), 1);
        assert_eq!(depth_one.outcomes()[0].text(), Some("d1"));
        assert!(depth_one.signals().max_depth_exceeded);

        let mut fs3 = FakeFs::new();
        fs3.add_dir("root", &["root/d1"]);
        fs3.add_dir("root/d1", &["root/d1/d2"]);
        fs3.add_dir("root/d1/d2", &["root/d1/d2/deep.txt"]);
        fs3.add_file("root/d1/d2/deep.txt", b"d2", None);
        let depth_two = run(&fs3, "root", TraversalBudget::default().with_max_depth(2))?;
        assert_eq!(depth_two.outcomes().len(), 1);
        assert_eq!(depth_two.outcomes()[0].text(), Some("d2"));
        assert!(depth_two.is_complete());
        Ok(())
    }

    #[test]
    fn t05_7_directory_entry_cap_boundary_and_wide_empty_tree() -> Result<(), Box<dyn Error>> {
        let mut fs = FakeFs::new();
        fs.add_dir("root", &["root/a.txt", "root/b.txt", "root/c.txt"]);
        fs.add_file("root/a.txt", b"a", None);
        fs.add_file("root/b.txt", b"b", None);
        fs.add_file("root/c.txt", b"c", None);

        let at_limit = run(
            &fs,
            "root",
            TraversalBudget::default().with_max_directory_entries(3),
        )?;
        assert!(at_limit.is_complete());
        assert_eq!(at_limit.outcomes().len(), 3);

        let mut over_fs = FakeFs::new();
        over_fs.add_dir("root", &["root/a.txt", "root/b.txt", "root/c.txt"]);
        over_fs.add_file("root/a.txt", b"a", None);
        over_fs.add_file("root/b.txt", b"b", None);
        over_fs.add_file("root/c.txt", b"c", None);
        let over = run(
            &over_fs,
            "root",
            TraversalBudget::default().with_max_directory_entries(2),
        )?;
        assert!(over.is_incomplete());
        assert!(over.signals().max_directory_entries_exceeded);
        // An overflowing listing is discarded entirely: retained entries are
        // charged but none is processed or opened, independent of OS order.
        assert!(over.outcomes().is_empty());
        assert!(over_fs.opened().is_empty());
        assert_eq!(over.counters().directory_entries(), 2);
        assert_eq!(over_fs.entries_returned(), 2);
        assert_eq!(over_fs.entries_read(), 3);
        assert_eq!(over_fs.lookahead_probes(), 1);
        assert!(!over_fs.opened().contains(&FakeFs::path("root/c.txt")));

        let mut wide = FakeFs::new();
        wide.add_dir("root", &["root/d1", "root/d2", "root/d3", "root/d4"]);
        wide.add_dir("root/d1", &[]);
        wide.add_dir("root/d2", &[]);
        wide.add_dir("root/d3", &[]);
        wide.add_dir("root/d4", &[]);
        let fixed = run(
            &wide,
            "root",
            TraversalBudget::default().with_max_directory_entries(3),
        )?;
        assert!(fixed.is_incomplete());
        assert!(fixed.signals().max_directory_entries_exceeded);
        assert_eq!(fixed.outcomes().len(), 0);
        assert_eq!(fixed.counters().directory_entries(), 3);
        assert_eq!(wide.read_dirs(), vec![FakeFs::path("root")]);
        assert_eq!(wide.entries_returned(), 3);
        assert_eq!(wide.entries_read(), 4);
        assert_eq!(wide.lookahead_probes(), 1);
        Ok(())
    }

    #[test]
    fn t05_7_nested_directory_entry_budget_is_global_and_does_not_amplify_with_depth()
    -> Result<(), Box<dyn Error>> {
        let cap = 10;
        let mut returned_by_depth = Vec::new();
        for depth in [2usize, 4, 8] {
            let mut fs = FakeFs::new();
            let mut level_paths = vec![String::from("root")];
            for index in 1..depth {
                let parent = &level_paths[index - 1];
                level_paths.push(format!("{parent}/00"));
            }
            for (index, path) in level_paths.iter().enumerate() {
                let mut children = Vec::new();
                if index + 1 < depth {
                    children.push(format!("{path}/00"));
                }
                for file_index in 1..=3 {
                    let file_path = format!("{path}/z{file_index}.txt");
                    fs.add_file(&file_path, b"x", None);
                    children.push(file_path);
                }
                let child_refs: Vec<&str> = children.iter().map(String::as_str).collect();
                fs.add_dir(path, &child_refs);
            }

            let report = run(
                &fs,
                "root",
                TraversalBudget::default().with_max_directory_entries(cap),
            )?;
            let returned = fs.entries_returned();
            let read = fs.entries_read();
            let probes = fs.lookahead_probes();
            assert!(
                returned <= cap,
                "depth {depth} returned {returned} entries for cap {cap}"
            );
            assert_eq!(returned, report.counters().directory_entries());
            assert_eq!(read, returned + probes);
            assert!(
                read <= cap + 1,
                "depth {depth} read {read} entries for cap {cap}"
            );
            returned_by_depth.push(returned);
            if depth == 2 {
                assert!(report.is_complete());
                assert_eq!(probes, 0);
                assert_eq!(read, 7);
            } else {
                assert!(report.is_incomplete());
                assert!(report.signals().max_directory_entries_exceeded);
                assert_eq!(report.counters().directory_entries(), cap);
                assert_eq!(probes, 1);
                assert_eq!(read, cap + 1);
            }
        }
        assert_eq!(returned_by_depth, vec![7, cap, cap]);

        let mut fit_fs = FakeFs::new();
        fit_fs.add_dir("root", &["root/a", "root/z.txt"]);
        fit_fs.add_file("root/z.txt", b"z", None);
        fit_fs.add_dir("root/a", &["root/a/b", "root/a/y.txt"]);
        fit_fs.add_file("root/a/y.txt", b"y", None);
        fit_fs.add_dir("root/a/b", &["root/a/b/x.txt"]);
        fit_fs.add_file("root/a/b/x.txt", b"x", None);

        let fit = run(
            &fit_fs,
            "root",
            TraversalBudget::default().with_max_directory_entries(5),
        )?;
        let fit_texts: Vec<Option<&str>> = fit.outcomes().iter().map(|o| o.text()).collect();
        assert_eq!(fit_texts, vec![Some("x"), Some("y"), Some("z")]);
        assert!(fit.is_complete());
        assert_eq!(fit_fs.entries_returned(), 5);
        assert_eq!(fit_fs.entries_read(), 5);
        assert_eq!(fit_fs.lookahead_probes(), 0);
        assert_eq!(fit.counters().directory_entries(), 5);

        let mut short_fs = FakeFs::new();
        short_fs.add_dir("root", &["root/a", "root/z.txt"]);
        short_fs.add_file("root/z.txt", b"z", None);
        short_fs.add_dir("root/a", &["root/a/b", "root/a/y.txt"]);
        short_fs.add_file("root/a/y.txt", b"y", None);
        short_fs.add_dir("root/a/b", &["root/a/b/x.txt"]);
        short_fs.add_file("root/a/b/x.txt", b"x", None);

        let short = run(
            &short_fs,
            "root",
            TraversalBudget::default().with_max_directory_entries(4),
        )?;
        let short_texts: Vec<Option<&str>> = short.outcomes().iter().map(|o| o.text()).collect();
        assert_eq!(short_texts, vec![Some("y"), Some("z")]);
        assert!(short.is_incomplete());
        assert!(short.signals().max_directory_entries_exceeded);
        assert_eq!(short_fs.entries_returned(), 4);
        assert_eq!(short_fs.entries_read(), 5);
        assert_eq!(short_fs.lookahead_probes(), 1);
        assert_eq!(short.counters().directory_entries(), 4);
        Ok(())
    }

    #[test]
    fn t05_7_partially_failing_sibling_directories_charge_entries_and_stop_retries()
    -> Result<(), Box<dyn Error>> {
        let cap = 8;
        let mut fs = FakeFs::new();
        fs.add_dir("root", &["root/d1", "root/d2", "root/d3", "root/d4"]);
        for dir in ["root/d1", "root/d2", "root/d3", "root/d4"] {
            let a = format!("{dir}/a.txt");
            let b = format!("{dir}/b.txt");
            fs.add_file(&a, b"x", None);
            fs.add_file(&b, b"x", None);
            fs.add_dir_with_iteration_error(
                dir,
                &[a.as_str(), b.as_str()],
                ErrorKind::PermissionDenied,
            );
        }

        let report = run(
            &fs,
            "root",
            TraversalBudget::default().with_max_directory_entries(cap),
        )?;
        assert!(report.is_incomplete());
        assert!(report.signals().directory_read_failure);
        assert!(report.signals().max_directory_entries_exceeded);
        assert!(report.outcomes().is_empty());
        assert!(fs.opened().is_empty());
        let counters = report.counters();
        assert_eq!(counters.directory_entries(), cap);
        assert_eq!(counters.failed_directories(), 2);
        assert_eq!(fs.entries_returned(), cap);
        assert_eq!(fs.entries_read(), cap + 1);
        assert_eq!(fs.lookahead_probes(), 1);
        assert_eq!(
            fs.read_dirs(),
            vec![
                FakeFs::path("root"),
                FakeFs::path("root/d1"),
                FakeFs::path("root/d2"),
                FakeFs::path("root/d3"),
            ]
        );
        Ok(())
    }

    #[test]
    fn t05_7_nested_partially_failing_directories_charge_entries_without_amplification()
    -> Result<(), Box<dyn Error>> {
        let cap = 8;
        let mut fs = FakeFs::new();
        fs.add_dir("root", &["root/a"]);
        fs.add_dir("root/a", &["root/a/b1", "root/a/b2", "root/a/b3"]);
        for dir in ["root/a/b1", "root/a/b2", "root/a/b3"] {
            let a = format!("{dir}/a.txt");
            let b = format!("{dir}/b.txt");
            fs.add_file(&a, b"x", None);
            fs.add_file(&b, b"x", None);
            fs.add_dir_with_iteration_error(
                dir,
                &[a.as_str(), b.as_str()],
                ErrorKind::PermissionDenied,
            );
        }

        let report = run(
            &fs,
            "root",
            TraversalBudget::default().with_max_directory_entries(cap),
        )?;
        assert!(report.is_incomplete());
        assert!(report.signals().directory_read_failure);
        assert!(report.signals().max_directory_entries_exceeded);
        assert!(report.outcomes().is_empty());
        assert!(fs.opened().is_empty());
        let counters = report.counters();
        assert_eq!(counters.directory_entries(), cap);
        assert_eq!(counters.failed_directories(), 2);
        assert_eq!(fs.entries_returned(), cap);
        assert_eq!(fs.entries_read(), cap + 1);
        assert_eq!(fs.lookahead_probes(), 1);
        assert_eq!(
            fs.read_dirs(),
            vec![
                FakeFs::path("root"),
                FakeFs::path("root/a"),
                FakeFs::path("root/a/b1"),
                FakeFs::path("root/a/b2"),
                FakeFs::path("root/a/b3"),
            ]
        );
        Ok(())
    }

    #[test]
    fn t05_7_unsorted_over_limit_listings_are_discarded_deterministically()
    -> Result<(), Box<dyn Error>> {
        let orders: [&[&str]; 3] = [
            &["root/a.txt", "root/b.txt", "root/c.txt", "root/d.txt"],
            &["root/d.txt", "root/b.txt", "root/c.txt", "root/a.txt"],
            &["root/c.txt", "root/a.txt", "root/d.txt", "root/b.txt"],
        ];
        let mut root_baseline: Option<super::TraversalReport> = None;
        let mut nested_baseline: Option<super::TraversalReport> = None;
        for order in orders {
            for _ in 0..3 {
                let mut root_fs = FakeFs::new();
                root_fs.add_dir("root", order);
                for child in order {
                    root_fs.add_file(child, b"x", None);
                }
                let root_report = run(
                    &root_fs,
                    "root",
                    TraversalBudget::default().with_max_directory_entries(3),
                )?;
                assert!(root_report.is_incomplete());
                assert!(root_report.signals().max_directory_entries_exceeded);
                assert!(root_report.outcomes().is_empty());
                assert_eq!(root_report.counters().directory_entries(), 3);
                assert_eq!(root_fs.entries_returned(), 3);
                assert_eq!(root_fs.entries_read(), 4);
                assert_eq!(root_fs.lookahead_probes(), 1);
                assert!(root_fs.opened().is_empty());
                if let Some(expected) = &root_baseline {
                    assert_eq!(&root_report, expected);
                } else {
                    root_baseline = Some(root_report);
                }

                let mut nested_fs = FakeFs::new();
                nested_fs.add_dir("root", &["root/sub", "root/z.txt"]);
                nested_fs.add_dir("root/sub", order);
                for child in order {
                    nested_fs.add_file(child.replace("root/", "root/sub/").as_str(), b"x", None);
                }
                nested_fs.add_file("root/z.txt", b"z", None);
                let nested_report = run(
                    &nested_fs,
                    "root",
                    TraversalBudget::default().with_max_directory_entries(5),
                )?;
                assert!(nested_report.is_incomplete());
                assert!(nested_report.signals().max_directory_entries_exceeded);
                assert_eq!(nested_report.outcomes().len(), 1);
                assert_eq!(nested_report.outcomes()[0].text(), Some("z"));
                assert_eq!(nested_report.counters().directory_entries(), 5);
                assert_eq!(nested_fs.entries_returned(), 5);
                assert_eq!(nested_fs.entries_read(), 6);
                assert_eq!(nested_fs.lookahead_probes(), 1);
                assert_eq!(nested_fs.opened(), vec![FakeFs::path("root/z.txt")]);
                if let Some(expected) = &nested_baseline {
                    assert_eq!(&nested_report, expected);
                } else {
                    nested_baseline = Some(nested_report);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn t05_8_directory_listing_preserves_partial_entries_and_terminal_error()
    -> Result<(), Box<dyn Error>> {
        let mut fs = FakeFs::new();
        fs.add_dir_with_iteration_error(
            "root",
            &["root/b.txt", "root/a.txt"],
            ErrorKind::PermissionDenied,
        );
        let listing = FileSystem::read_directory(&fs, Path::new("root"), 4)?;
        assert_eq!(listing.entries.len(), 2);
        assert!(!listing.over_limit);
        assert_eq!(listing.terminal_error, Some(ErrorKind::PermissionDenied));
        assert_eq!(fs.entries_returned(), 2);
        assert_eq!(fs.entries_read(), 2);
        assert_eq!(fs.lookahead_probes(), 0);
        Ok(())
    }

    #[test]
    fn t05_8_file_open_error_is_isolated_and_readable_siblings_are_scanned()
    -> Result<(), Box<dyn Error>> {
        let mut fs = FakeFs::new();
        fs.add_dir("root", &["root/c.txt", "root/a.txt", "root/b.txt"]);
        fs.add_file("root/a.txt", b"aaa", None);
        fs.add_file("root/b.txt", b"bbb", Some(ErrorKind::PermissionDenied));
        fs.add_file("root/c.txt", b"ccc", None);

        let report = run(&fs, "root", TraversalBudget::default())?;
        assert_eq!(report.outcomes().len(), 3);
        assert_eq!(report.outcomes()[0].text(), Some("aaa"));
        assert_eq!(
            report.outcomes()[1],
            ExtractionOutcome::Unreadable(UnreadableReason::Io(ErrorKind::PermissionDenied))
        );
        assert_eq!(report.outcomes()[2].text(), Some("ccc"));
        let counters = report.counters();
        assert_eq!(counters.files_discovered(), 3);
        assert_eq!(counters.files_extracted(), 2);
        assert_eq!(counters.files_unreadable(), 1);
        assert_eq!(counters.files_analyzed(), 2);
        assert_eq!(
            counters.files_discovered(),
            counters.files_extracted()
                + counters.files_empty()
                + counters.files_truncated()
                + counters.files_unreadable()
                + counters.files_unsupported()
        );
        assert!(report.is_incomplete());
        assert!(report.signals().unreadable_file);
        assert_eq!(fs.opened().len(), 3);
        Ok(())
    }

    #[test]
    fn t05_8_directory_error_continues_with_sibling_and_special_entries_are_separate()
    -> Result<(), Box<dyn Error>> {
        let mut fs = FakeFs::new();
        fs.add_dir(
            "root",
            &[
                "root/a.txt",
                "root/broken",
                "root/special",
                "root/link",
                "root/z.txt",
            ],
        );
        fs.add_file("root/a.txt", b"a", None);
        fs.add_dir_with_error("root/broken", &[], ErrorKind::PermissionDenied);
        fs.add_special("root/special");
        fs.add_link("root/link");
        fs.add_file("root/z.txt", b"z", None);

        let report = run(&fs, "root", TraversalBudget::default())?;
        assert_eq!(report.outcomes().len(), 2);
        assert_eq!(report.outcomes()[0].text(), Some("a"));
        assert_eq!(report.outcomes()[1].text(), Some("z"));
        let counters = report.counters();
        assert_eq!(counters.failed_directories(), 1);
        assert_eq!(counters.skipped_non_regular(), 1);
        assert_eq!(counters.skipped_symlinks(), 1);
        assert_eq!(counters.files_discovered(), 2);
        assert_eq!(counters.files_extracted(), 2);
        assert!(report.signals().directory_read_failure);
        assert!(report.signals().skipped_non_regular);
        assert!(report.signals().rejected_link);
        assert!(report.is_incomplete());
        assert!(!fs.opened().contains(&FakeFs::path("root/broken")));
        assert!(!fs.opened().contains(&FakeFs::path("root/special")));
        assert!(!fs.opened().contains(&FakeFs::path("root/link")));
        Ok(())
    }

    #[test]
    fn t05_1_root_directory_read_error_is_reported_separately() -> Result<(), Box<dyn Error>> {
        let mut fs = FakeFs::new();
        fs.add_dir_with_error("SYNTHETIC_ROOT_MARKER", &[], ErrorKind::PermissionDenied);
        let error = run(&fs, "SYNTHETIC_ROOT_MARKER", TraversalBudget::default());
        assert_eq!(error, Err(RootError::Io(ErrorKind::PermissionDenied)));
        if let Err(error) = error {
            let debug = format!("{error:?}");
            let display = format!("{error}");
            assert!(!debug.contains("SYNTHETIC_ROOT_MARKER"));
            assert!(!display.contains("SYNTHETIC_ROOT_MARKER"));
        }
        Ok(())
    }

    #[test]
    fn t05_7_defaults_and_root_file_zero_budget_are_safe() -> Result<(), Box<dyn Error>> {
        assert_eq!(TraversalBudget::default().max_files(), 10_000);
        assert_eq!(TraversalBudget::default().max_depth(), 32);
        assert_eq!(TraversalBudget::default().max_directory_entries(), 50_000);

        let mut fs = FakeFs::new();
        fs.add_file("root.txt", b"a", None);
        let report = run(
            &fs,
            "root.txt",
            TraversalBudget::default().with_max_files(0),
        )?;
        assert!(report.outcomes().is_empty());
        assert!(report.signals().max_files_exceeded);
        assert_eq!(report.counters().skipped_over_file_limit(), 1);
        assert!(fs.opened().is_empty());
        Ok(())
    }

    fn assert_visit_parity(
        fs: &FakeFs,
        root: &str,
        budget: TraversalBudget,
    ) -> Result<(), Box<dyn Error>> {
        assert_visit_parity_with_config(fs, root, ExtractionConfig::default(), budget)
    }

    fn assert_visit_parity_with_config(
        fs: &FakeFs,
        root: &str,
        extraction: ExtractionConfig,
        budget: TraversalBudget,
    ) -> Result<(), Box<dyn Error>> {
        let expected = traverse_root_with_fs(fs, Path::new(root), extraction, budget);
        let mut visited = Vec::new();
        let actual = visit_root_with_fs(fs, Path::new(root), extraction, budget, |outcome| {
            visited.push(outcome)
        });
        match (expected, actual) {
            (Ok(report), Ok((counters, signals))) => {
                assert_eq!(visited, report.outcomes());
                assert_eq!(counters, report.counters());
                assert_eq!(signals, report.signals());
                Ok(())
            }
            (Err(expected), Err(actual)) => {
                assert_eq!(expected, actual);
                assert!(visited.is_empty());
                Ok(())
            }
            (Ok(_), Err(actual)) => {
                Err(format!("expected traversal success, visit returned {actual:?}").into())
            }
            (Err(expected), Ok(_)) => {
                Err(format!("expected traversal error {expected:?}, visit succeeded").into())
            }
        }
    }

    #[test]
    fn t06_5_visit_root_parity_covers_root_files_and_errors() -> Result<(), Box<dyn Error>> {
        let mut fs = FakeFs::new();
        fs.add_file("ok.txt", b"ok", None);
        fs.add_file("empty.txt", b"", None);
        fs.add_file("unsupported.bin", b"unsupported", None);
        fs.add_file("invalid.txt", &[0xFF, 0xFE], None);
        fs.add_file(
            "unreadable.txt",
            b"synthetic",
            Some(ErrorKind::PermissionDenied),
        );
        fs.add_file("truncated.txt", b"abcdef", None);
        fs.add_link("link-root");
        fs.add_special("special-root");
        fs.add_dir_with_error("broken-root", &[], ErrorKind::PermissionDenied);
        fs.add_dir_with_iteration_error(
            "partial-root",
            &["partial-root/a.txt"],
            ErrorKind::PermissionDenied,
        );
        fs.add_file("partial-root/a.txt", b"a", None);

        assert_visit_parity(&fs, "ok.txt", TraversalBudget::default())?;
        assert_visit_parity(&fs, "empty.txt", TraversalBudget::default())?;
        assert_visit_parity(&fs, "unsupported.bin", TraversalBudget::default())?;
        assert_visit_parity(&fs, "invalid.txt", TraversalBudget::default())?;
        assert_visit_parity(&fs, "unreadable.txt", TraversalBudget::default())?;
        assert_visit_parity_with_config(
            &fs,
            "truncated.txt",
            ExtractionConfig::new(2),
            TraversalBudget::default(),
        )?;
        assert_visit_parity(&fs, "link-root", TraversalBudget::default())?;
        assert_visit_parity(&fs, "special-root", TraversalBudget::default())?;
        assert_visit_parity(&fs, "missing-root", TraversalBudget::default())?;
        assert_visit_parity(&fs, "broken-root", TraversalBudget::default())?;
        assert_visit_parity(&fs, "partial-root", TraversalBudget::default())?;

        let mut empty_fs = FakeFs::new();
        empty_fs.add_dir("empty-root", &[]);
        assert_visit_parity(&empty_fs, "empty-root", TraversalBudget::default())?;
        Ok(())
    }

    #[test]
    fn t06_5_visit_root_parity_covers_nested_order_failures_links_and_cycles()
    -> Result<(), Box<dyn Error>> {
        let mut fs = FakeFs::new();
        fs.add_dir(
            "root",
            &[
                "root/z.txt",
                "root/sub",
                "root/b.bin",
                "root/special",
                "root/link",
                "root/broken",
                "root/inside.txt",
                "root/broken.txt",
            ],
        );
        fs.add_file("root/inside.txt", b"inside", None);
        fs.add_file("root/z.txt", b"z", None);
        fs.add_file("root/b.bin", b"bin", None);
        fs.add_file("root/broken.txt", b"x", Some(ErrorKind::PermissionDenied));
        fs.add_link("root/link");
        fs.add_special("root/special");
        fs.add_dir_with_error("root/broken", &[], ErrorKind::PermissionDenied);
        fs.add_dir("root/sub", &["root/sub/deep.txt", "root/sub/bad.txt"]);
        fs.add_file("root/sub/deep.txt", b"deep", None);
        fs.add_file("root/sub/bad.txt", b"bad", None);
        assert_visit_parity(&fs, "root", TraversalBudget::default())?;

        let mut cycle_fs = FakeFs::new();
        cycle_fs.add_dir("root", &["root/escape", "root/a", "root/b"]);
        cycle_fs.add_dir("root/escape", &["root/escape/secret.txt"]);
        cycle_fs.add_file("root/escape/secret.txt", b"outside", None);
        cycle_fs.set_canonical("root/escape", "outside/escape");
        cycle_fs.add_dir("root/a", &["root/a/one.txt"]);
        cycle_fs.add_file("root/a/one.txt", b"one", None);
        cycle_fs.set_canonical("root/a", "root/a");
        cycle_fs.add_dir("root/b", &["root/b/two.txt"]);
        cycle_fs.add_file("root/b/two.txt", b"two", None);
        cycle_fs.set_canonical("root/b", "root/a");
        assert_visit_parity(&cycle_fs, "root", TraversalBudget::default())?;
        Ok(())
    }

    #[test]
    fn t06_5_visit_root_parity_covers_budgets_and_limits() -> Result<(), Box<dyn Error>> {
        let mut fs = FakeFs::new();
        fs.add_dir(
            "root",
            &["root/a.txt", "root/b.txt", "root/c.txt", "root/sub"],
        );
        fs.add_file("root/a.txt", b"a", None);
        fs.add_file("root/b.txt", b"b", None);
        fs.add_file("root/c.txt", b"c", None);
        fs.add_dir("root/sub", &["root/sub/deep.txt"]);
        fs.add_file("root/sub/deep.txt", b"deep", None);
        let defaults = TraversalBudget::default();

        assert_visit_parity(&fs, "root/a.txt", defaults.with_max_files(0))?;
        assert_visit_parity(&fs, "root", defaults.with_max_files(3))?;
        assert_visit_parity(&fs, "root", defaults.with_max_files(4))?;
        assert_visit_parity(&fs, "root", defaults.with_max_depth(0))?;
        assert_visit_parity(&fs, "root", defaults.with_max_depth(1))?;
        assert_visit_parity(&fs, "root", defaults.with_max_depth(2))?;
        assert_visit_parity(&fs, "root", defaults.with_max_directory_entries(3))?;
        assert_visit_parity(&fs, "root", defaults.with_max_directory_entries(4))?;
        assert_visit_parity(&fs, "root", defaults.with_max_directory_entries(5))?;
        assert_visit_parity_with_config(&fs, "root", ExtractionConfig::new(2), defaults)?;

        let mut partial_fs = FakeFs::new();
        partial_fs.add_dir("root", &["root/d1", "root/d2"]);
        partial_fs.add_dir_with_iteration_error(
            "root/d1",
            &["root/d1/a.txt"],
            ErrorKind::PermissionDenied,
        );
        partial_fs.add_file("root/d1/a.txt", b"a", None);
        partial_fs.add_dir_with_iteration_error(
            "root/d2",
            &["root/d2/b.txt"],
            ErrorKind::PermissionDenied,
        );
        partial_fs.add_file("root/d2/b.txt", b"b", None);
        assert_visit_parity(&partial_fs, "root", defaults.with_max_directory_entries(2))?;
        assert_visit_parity(&partial_fs, "root", defaults.with_max_directory_entries(3))?;
        Ok(())
    }

    #[test]
    fn t06_5_visit_callback_runs_before_subsequent_file_open() -> Result<(), Box<dyn Error>> {
        let mut fs = FakeFs::new();
        fs.add_dir("root", &["root/z.txt", "root/sub", "root/b.bin"]);
        fs.add_dir("root/sub", &["root/sub/one.txt"]);
        fs.add_file("root/sub/one.txt", b"one", None);
        fs.add_file("root/b.bin", b"unsupported", None);
        fs.add_file("root/z.txt", b"z", None);

        let mut visits = Vec::new();
        let (counters, signals) = visit_root_with_fs(
            &fs,
            Path::new("root"),
            ExtractionConfig::default(),
            TraversalBudget::default(),
            |outcome| {
                let opened_before = fs.opened();
                let text = outcome.text().map(str::to_owned);
                visits.push((opened_before, text));
                drop(outcome);
            },
        )?;

        let one = FakeFs::path("root/sub/one.txt");
        let z = FakeFs::path("root/z.txt");
        assert_eq!(
            visits,
            vec![
                (vec![], None),
                (vec![one.clone()], Some(String::from("one"))),
                (vec![one.clone(), z.clone()], Some(String::from("z"))),
            ]
        );
        assert_eq!(fs.opened(), vec![one, z]);
        assert_eq!(counters.files_discovered(), 3);
        assert_eq!(counters.files_extracted(), 2);
        assert_eq!(counters.files_unsupported(), 1);
        assert!(signals.unsupported_file);
        Ok(())
    }

    #[test]
    fn t12_1_path_planning_and_preopen_filter_do_not_open_rejected_content()
    -> Result<(), Box<dyn Error>> {
        let mut fs = FakeFs::new();
        fs.add_dir(
            "root",
            &[
                "root/bad:name.txt",
                "root/safe.txt",
                "root/sub",
                "root/zz_bad.txt",
            ],
        );
        fs.add_file("root/bad:name.txt", b"bad", None);
        fs.add_file("root/safe.txt", b"safe", None);
        fs.add_dir("root/sub", &["root/sub/child.txt"]);
        fs.add_file("root/sub/child.txt", b"child", None);
        fs.add_file("root/zz_bad.txt", b"bad", None);

        let mut planned = Vec::new();
        let (counters, signals) =
            visit_root_paths_with_fs(&fs, Path::new("root"), TraversalBudget::default(), |path| {
                planned.push(path.to_path_buf())
            })?;
        assert_eq!(
            planned,
            vec![
                PathBuf::from("bad:name.txt"),
                PathBuf::from("safe.txt"),
                PathBuf::from("sub/child.txt"),
                PathBuf::from("zz_bad.txt"),
            ]
        );
        assert_eq!(counters.files_discovered(), 4);
        assert!(signals.is_complete());
        assert!(
            fs.opened().is_empty(),
            "path planning must not open file content"
        );

        let mut visits = Vec::new();
        let summary = visit_root_with_evidence_filtered_and_fs(
            &fs,
            Path::new("root"),
            ExtractionConfig::default(),
            TraversalBudget::default().with_max_files(2),
            |path| {
                !matches!(
                    path.to_path_buf().to_str(),
                    Some("bad:name.txt" | "zz_bad.txt")
                )
            },
            |visit| visits.push(visit.relative_path().to_path_buf()),
        )?;
        assert_eq!(
            visits,
            vec![PathBuf::from("safe.txt"), PathBuf::from("sub/child.txt")]
        );
        assert_eq!(
            fs.opened(),
            vec![
                FakeFs::path("root/safe.txt"),
                FakeFs::path("root/sub/child.txt")
            ]
        );
        assert_eq!(summary.counters().files_discovered(), 2);
        assert_eq!(summary.counters().files_analyzed(), 2);
        assert!(!summary.signals().max_files_exceeded);
        assert!(summary.signals().is_complete());
        Ok(())
    }

    mod evidence_tests {
        use std::cell::RefCell;
        use std::collections::{BTreeMap, VecDeque};
        use std::error::Error;
        use std::ffi::OsString;
        use std::io::{self, ErrorKind, Read};
        use std::path::{Path, PathBuf};
        use std::rc::Rc;

        use super::super::{
            ExtractionConfig, RootError, TraversalBudget, visit_root_with_evidence_and_fs,
            visit_root_with_fs,
        };
        use crate::fs::{
            DirectoryEntry, DirectoryListing, EntryKind, EntryMetadata, FileSystem, FileTimestamps,
            OpenedFile, PlatformFileIdentity,
        };
        use crate::read::{DocumentFormat, InconsistencyReason, ReadConsistency};

        struct FileScript {
            path_metadata: VecDeque<Result<EntryMetadata, ErrorKind>>,
            handle_metadata: VecDeque<Result<EntryMetadata, ErrorKind>>,
            chunks: VecDeque<io::Result<Vec<u8>>>,
            open_error: Option<ErrorKind>,
        }

        struct ScriptHandle {
            chunks: VecDeque<io::Result<Vec<u8>>>,
            pending: Vec<u8>,
            handle_metadata: VecDeque<Result<EntryMetadata, ErrorKind>>,
        }

        impl Read for ScriptHandle {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.pending.is_empty() {
                    let Some(step) = self.chunks.pop_front() else {
                        return Ok(0);
                    };
                    self.pending = step?;
                    if self.pending.is_empty() {
                        return Ok(0);
                    }
                }
                let take = self.pending.len().min(buf.len());
                buf[..take].copy_from_slice(&self.pending[..take]);
                self.pending.drain(..take);
                Ok(take)
            }
        }

        struct SharedHandle(Rc<RefCell<ScriptHandle>>);

        impl Read for SharedHandle {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0.borrow_mut().read(buf)
            }
        }

        impl OpenedFile for SharedHandle {
            fn metadata(&self) -> io::Result<EntryMetadata> {
                match self.0.borrow_mut().handle_metadata.pop_front() {
                    Some(Ok(metadata)) => Ok(metadata),
                    Some(Err(kind)) => Err(kind.into()),
                    None => Err(ErrorKind::Other.into()),
                }
            }
        }

        enum ScriptNode {
            File(FileScript),
            Directory(Vec<PathBuf>),
            Link,
        }

        #[derive(Default)]
        struct ScriptFsState {
            nodes: BTreeMap<PathBuf, ScriptNode>,
            opened: Vec<PathBuf>,
        }

        struct ScriptFs {
            state: RefCell<ScriptFsState>,
        }

        impl ScriptFs {
            fn new() -> Self {
                Self {
                    state: RefCell::new(ScriptFsState::default()),
                }
            }

            fn add_dir(&mut self, path: &str, children: &[&str]) {
                self.state.get_mut().nodes.insert(
                    PathBuf::from(path),
                    ScriptNode::Directory(children.iter().map(PathBuf::from).collect()),
                );
            }

            fn add_link(&mut self, path: &str) {
                self.state
                    .get_mut()
                    .nodes
                    .insert(PathBuf::from(path), ScriptNode::Link);
            }

            fn add_stable_file(&mut self, path: &str, inode: Option<u64>, bytes: &[u8]) {
                let meta = file_meta(bytes.len() as u64, inode, 100);
                self.state.get_mut().nodes.insert(
                    PathBuf::from(path),
                    ScriptNode::File(FileScript {
                        path_metadata: VecDeque::from([Ok(meta), Ok(meta)]),
                        handle_metadata: VecDeque::from([Ok(meta), Ok(meta)]),
                        chunks: VecDeque::from([Ok(bytes.to_vec())]),
                        open_error: None,
                    }),
                );
            }

            fn add_scripted_file(&mut self, path: &str, script: FileScript) {
                self.state
                    .get_mut()
                    .nodes
                    .insert(PathBuf::from(path), ScriptNode::File(script));
            }

            fn opened(&self) -> Vec<PathBuf> {
                self.state.borrow().opened.clone()
            }
        }

        fn file_meta(len: u64, inode: Option<u64>, secs: i64) -> EntryMetadata {
            EntryMetadata {
                kind: EntryKind::File,
                len,
                identity: inode.map(|inode| PlatformFileIdentity { device: 3, inode }),
                timestamps: FileTimestamps::synthetic(secs, 0),
            }
        }

        impl FileSystem for ScriptFs {
            fn symlink_metadata(&self, path: &Path) -> io::Result<EntryMetadata> {
                let mut state = self.state.borrow_mut();
                match state.nodes.get_mut(path) {
                    Some(ScriptNode::File(script)) => match script.path_metadata.pop_front() {
                        Some(Ok(meta)) => Ok(meta),
                        Some(Err(kind)) => Err(kind.into()),
                        None => Err(ErrorKind::NotFound.into()),
                    },
                    Some(ScriptNode::Directory(_)) => {
                        Ok(EntryMetadata::simple(EntryKind::Directory))
                    }
                    Some(ScriptNode::Link) => Ok(EntryMetadata::simple(EntryKind::LinkOrReparse)),
                    None => Err(ErrorKind::NotFound.into()),
                }
            }

            fn read_directory(
                &self,
                path: &Path,
                max_entries: usize,
            ) -> io::Result<DirectoryListing> {
                let state = self.state.borrow();
                let Some(ScriptNode::Directory(children)) = state.nodes.get(path) else {
                    return Err(ErrorKind::NotADirectory.into());
                };
                let mut entries = Vec::new();
                let mut over_limit = false;
                for child in children {
                    if entries.len() < max_entries {
                        entries.push(DirectoryEntry {
                            name: child.file_name().map(OsString::from).unwrap_or_default(),
                            path: child.clone(),
                        });
                    } else {
                        over_limit = true;
                        break;
                    }
                }
                Ok(DirectoryListing {
                    entries,
                    over_limit,
                    terminal_error: None,
                })
            }

            fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
                if self.state.borrow().nodes.contains_key(path) {
                    Ok(path.to_path_buf())
                } else {
                    Err(ErrorKind::NotFound.into())
                }
            }

            fn open_file(&self, path: &Path) -> io::Result<Box<dyn OpenedFile>> {
                let mut state = self.state.borrow_mut();
                state.opened.push(path.to_path_buf());
                let Some(ScriptNode::File(script)) = state.nodes.get_mut(path) else {
                    return Err(ErrorKind::PermissionDenied.into());
                };
                if let Some(kind) = script.open_error {
                    return Err(kind.into());
                }
                let handle = Rc::new(RefCell::new(ScriptHandle {
                    chunks: core::mem::take(&mut script.chunks),
                    pending: Vec::new(),
                    handle_metadata: core::mem::take(&mut script.handle_metadata),
                }));
                Ok(Box::new(SharedHandle(handle)))
            }
        }

        #[test]
        fn t12_1_evidence_traversal_continues_siblings_opens_once_and_hides_paths_and_digests()
        -> Result<(), Box<dyn Error>> {
            let mut fs = ScriptFs::new();
            fs.add_dir(
                "SYNTH_PARENT/root",
                &[
                    "SYNTH_PARENT/root/1_drift.txt",
                    "SYNTH_PARENT/root/2_premature.txt",
                    "SYNTH_PARENT/root/3_io_err.txt",
                    "SYNTH_PARENT/root/4_link.txt",
                    "SYNTH_PARENT/root/5_skip.bin",
                    "SYNTH_PARENT/root/6_invalid.txt",
                    "SYNTH_PARENT/root/sub",
                ],
            );
            fs.add_dir("SYNTH_PARENT/root/sub", &["SYNTH_PARENT/root/sub/7_ok.md"]);
            fs.add_link("SYNTH_PARENT/root/4_link.txt");
            fs.add_stable_file("SYNTH_PARENT/root/5_skip.bin", Some(50), b"ignored");
            fs.add_stable_file("SYNTH_PARENT/root/6_invalid.txt", Some(60), &[0xFF]);
            fs.add_stable_file("SYNTH_PARENT/root/sub/7_ok.md", Some(70), b"a\r\nb\r\n");

            // 1_drift.txt: post-read path identity changes.
            let m1 = file_meta(4, Some(10), 100);
            let m1_swapped = file_meta(4, Some(11), 100);
            fs.add_scripted_file(
                "SYNTH_PARENT/root/1_drift.txt",
                FileScript {
                    path_metadata: VecDeque::from([Ok(m1), Ok(m1_swapped)]),
                    handle_metadata: VecDeque::from([Ok(m1), Ok(m1)]),
                    chunks: VecDeque::from([Ok(b"aaaa".to_vec())]),
                    open_error: None,
                },
            );

            // 2_premature.txt: metadata says 8 bytes, handle yields 3 then EOF.
            let m2 = file_meta(8, Some(20), 100);
            fs.add_scripted_file(
                "SYNTH_PARENT/root/2_premature.txt",
                FileScript {
                    path_metadata: VecDeque::from([Ok(m2), Ok(m2)]),
                    handle_metadata: VecDeque::from([Ok(m2), Ok(m2)]),
                    chunks: VecDeque::from([Ok(b"abc".to_vec())]),
                    open_error: None,
                },
            );

            // 3_io_err.txt: read error after 2 bytes.
            let m3 = file_meta(4, Some(30), 100);
            fs.add_scripted_file(
                "SYNTH_PARENT/root/3_io_err.txt",
                FileScript {
                    path_metadata: VecDeque::from([Ok(m3), Ok(m3)]),
                    handle_metadata: VecDeque::from([Ok(m3), Ok(m3)]),
                    chunks: VecDeque::from([
                        Ok(b"ab".to_vec()),
                        Err(ErrorKind::PermissionDenied.into()),
                    ]),
                    open_error: None,
                },
            );

            let mut records = Vec::new();
            let summary = visit_root_with_evidence_and_fs(
                &fs,
                Path::new("SYNTH_PARENT/root"),
                ExtractionConfig::default(),
                TraversalBudget::default(),
                |visit| {
                    let debug = format!("{visit:?}");
                    assert!(!debug.contains("SYNTH_PARENT"));
                    assert!(!debug.contains("1_drift.txt"));
                    assert!(!debug.contains("7_ok.md"));
                    assert!(!debug.contains("58055bdc"));
                    assert!(!debug.contains("a8100ae6"));
                    records.push((
                        visit.relative_path().to_path_buf(),
                        visit.format(),
                        visit.bytes_read(),
                        visit.read_consistency(),
                        visit.sha256().is_some(),
                        visit.outcome().is_complete(),
                    ));
                    drop(visit);
                },
            )?;

            assert_eq!(
                records,
                vec![
                    (
                        PathBuf::from("1_drift.txt"),
                        Some(DocumentFormat::Text),
                        4,
                        ReadConsistency::Inconsistent(InconsistencyReason::IdentityChanged),
                        false,
                        false,
                    ),
                    (
                        PathBuf::from("2_premature.txt"),
                        Some(DocumentFormat::Text),
                        3,
                        ReadConsistency::Inconsistent(InconsistencyReason::LengthMismatch),
                        false,
                        false,
                    ),
                    (
                        PathBuf::from("3_io_err.txt"),
                        Some(DocumentFormat::Text),
                        2,
                        ReadConsistency::IoError(ErrorKind::PermissionDenied),
                        false,
                        false,
                    ),
                    (
                        PathBuf::from("5_skip.bin"),
                        None,
                        0,
                        ReadConsistency::NotRead,
                        false,
                        false,
                    ),
                    (
                        PathBuf::from("6_invalid.txt"),
                        Some(DocumentFormat::Text),
                        1,
                        ReadConsistency::Consistent,
                        true,
                        false,
                    ),
                    (
                        PathBuf::from("sub").join("7_ok.md"),
                        Some(DocumentFormat::Markdown),
                        6,
                        ReadConsistency::Consistent,
                        true,
                        true,
                    ),
                ]
            );
            // Each supported regular file opened exactly once; link and .bin never opened.
            assert_eq!(
                fs.opened(),
                vec![
                    PathBuf::from("SYNTH_PARENT/root/1_drift.txt"),
                    PathBuf::from("SYNTH_PARENT/root/2_premature.txt"),
                    PathBuf::from("SYNTH_PARENT/root/3_io_err.txt"),
                    PathBuf::from("SYNTH_PARENT/root/6_invalid.txt"),
                    PathBuf::from("SYNTH_PARENT/root/sub/7_ok.md"),
                ]
            );
            assert_eq!(summary.consistent_files(), 2);
            assert_eq!(summary.inconsistent_files(), 2);
            assert_eq!(summary.unavailable_evidence_files(), 0);
            assert_eq!(summary.counters().skipped_symlinks(), 1);
            assert!(summary.signals().rejected_link);
            assert!(summary.signals().unsupported_file);
            assert!(summary.signals().unreadable_file);
            assert!(summary.is_incomplete());
            Ok(())
        }

        #[test]
        fn t12_1_evidence_traversal_reports_unavailable_identity_and_preserves_legacy_visit()
        -> Result<(), Box<dyn Error>> {
            let mut evidence_fs = ScriptFs::new();
            evidence_fs.add_dir("root", &["root/a.txt"]);
            evidence_fs.add_stable_file("root/a.txt", None, b"hello");

            let mut seen = Vec::new();
            let summary = visit_root_with_evidence_and_fs(
                &evidence_fs,
                Path::new("root"),
                ExtractionConfig::default(),
                TraversalBudget::default(),
                |visit| {
                    seen.push((
                        visit.relative_path().to_path_buf(),
                        visit.read_consistency(),
                        visit.sha256(),
                        visit.outcome().text().map(str::to_owned),
                    ));
                },
            )?;
            assert_eq!(
                seen,
                vec![(
                    PathBuf::from("a.txt"),
                    ReadConsistency::PlatformIdentityUnavailable,
                    None,
                    Some(String::from("hello")),
                )]
            );
            assert_eq!(summary.consistent_files(), 0);
            assert_eq!(summary.inconsistent_files(), 0);
            assert_eq!(summary.unavailable_evidence_files(), 1);
            assert!(summary.signals().is_complete());
            assert!(summary.is_incomplete());

            // Legacy visit_root succeeds with complete signals on the same platform-identity-less FS.
            let mut legacy_fs = ScriptFs::new();
            legacy_fs.add_dir("root", &["root/a.txt"]);
            legacy_fs.add_stable_file("root/a.txt", None, b"hello");
            let mut legacy_outcomes = Vec::new();
            let (counters, signals) = visit_root_with_fs(
                &legacy_fs,
                Path::new("root"),
                ExtractionConfig::default(),
                TraversalBudget::default(),
                |outcome| legacy_outcomes.push(outcome),
            )?;
            assert_eq!(legacy_outcomes.len(), 1);
            assert_eq!(legacy_outcomes[0].text(), Some("hello"));
            assert_eq!(counters.files_analyzed(), 1);
            assert!(signals.is_complete());

            // Single-file root exposes only basename, never parent directory, and honors RootError.
            let mut single_fs = ScriptFs::new();
            single_fs.add_stable_file("SYNTH_SECRET_PARENT/single.json", Some(99), b"{\"x\":");
            let mut single_rel = Vec::new();
            let single_summary = visit_root_with_evidence_and_fs(
                &single_fs,
                Path::new("SYNTH_SECRET_PARENT/single.json"),
                ExtractionConfig::default(),
                TraversalBudget::default(),
                |visit| {
                    single_rel.push((
                        visit.relative_path().to_path_buf(),
                        visit.format(),
                        visit.read_consistency(),
                        visit.sha256().is_some(),
                    ));
                },
            )?;
            assert_eq!(
                single_rel,
                vec![(
                    PathBuf::from("single.json"),
                    Some(DocumentFormat::Json),
                    ReadConsistency::Consistent,
                    true,
                )]
            );
            assert!(single_summary.is_complete());

            let mut link_root_fs = ScriptFs::new();
            link_root_fs.add_link("link_root");
            let err = visit_root_with_evidence_and_fs(
                &link_root_fs,
                Path::new("link_root"),
                ExtractionConfig::default(),
                TraversalBudget::default(),
                |_| {},
            );
            assert_eq!(err, Err(RootError::RejectedLink));

            let mut bad_single = ScriptFs::new();
            bad_single.add_stable_file("SYNTH_SECRET_PARENT/a.txt", Some(1), b"a");
            let mut called = false;
            let zero_budget = visit_root_with_evidence_and_fs(
                &bad_single,
                Path::new("SYNTH_SECRET_PARENT/a.txt"),
                ExtractionConfig::default(),
                TraversalBudget::default().with_max_files(0),
                |_| called = true,
            )?;
            assert!(!called);
            assert!(zero_budget.signals().max_files_exceeded);
            assert_eq!(
                bad_single.opened(),
                Vec::<PathBuf>::new(),
                "max_files=0 must not open single file root"
            );
            Ok(())
        }
    }
}
