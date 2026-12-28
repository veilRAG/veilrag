//! Declared-lineage manifest schema types, invariants, canonicalization,
//! incremental bounded compact JSON serialization (T16.1), and incremental
//! bounded parsing and verification eligibility validation (T16.2).
//!
//! This module is synchronous, filesystem-free, and privacy-safe: `Debug` and
//! `Display` implementations never interpolate source paths, declared target
//! labels, SHA-256 digests, or raw document content.

mod de;
mod error;
mod path;
mod ser;
mod types;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::finding::Severity;
use crate::registry::BuiltinDetector;

pub use error::{
    EngineVersionError, ManifestError, ManifestParseError, ManifestPathError,
    ManifestSerializeError, ProcessedNameError, Sha256DigestError, TargetAiSystemError,
    VerificationEligibilityError,
};
pub use path::RelativeManifestPath;
pub use types::{
    ArtifactKind, BatchCoverage, Disposition, DocumentIntegrity, DocumentMetadata, DocumentReason,
    DocumentStatus, EngineVersion, ManifestDocument, ManifestFinding, ManifestFormat,
    PrivateArtifactKind, ProcessedName, Sha256Digest, TargetAiSystem, WithholdReason,
};

use path::{IncrementalPathIndex, validate_sorted_path_set};
use ser::{serialize_to_string_bounded, serialize_to_vec_bounded};

/// Wire schema version for declared-lineage manifests, versioned independently
/// from [`CURRENT_ENGINE_VERSION`].
pub const MANIFEST_SCHEMA_VERSION: &str = "1.0";

/// Actual Cargo package version emitted as `engine_version` by default.
pub const CURRENT_ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Maximum encoded JSON artifact byte length (64 MiB).
pub const MAX_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;

/// Maximum JSON container nesting depth (root container = depth 1).
pub const MAX_NESTING_DEPTH: usize = 16;

/// Maximum number of documents per manifest batch.
pub const MAX_DOCUMENTS: usize = 10_000;

/// Maximum number of findings per document.
pub const MAX_FINDINGS_PER_DOCUMENT: usize = 10_000;

/// Maximum total number of findings across a manifest batch.
pub const MAX_TOTAL_FINDINGS: usize = 100_000;

/// Maximum decoded UTF-8 byte length per JSON object key or string value.
pub const MAX_DECODED_STRING_BYTES: usize = 1_024;

/// Maximum number of `/`-separated components in a portable relative source path.
pub const MAX_PATH_COMPONENTS: usize = 32;

/// Maximum ASCII byte length of a declared `target_ai_system` label (`[a-z][a-z0-9-]{0,62}`).
pub const MAX_TARGET_AI_SYSTEM_BYTES: usize = 63;

/// Minimum five-digit neutral output ordinal (`00001`).
pub const MIN_PROCESSED_ORDINAL: u32 = 1;

/// Maximum five-digit neutral output ordinal (`99999`).
pub const MAX_PROCESSED_ORDINAL: u32 = 99_999;

/// Incremental resource limits enforced during manifest construction and
/// bounded compact JSON serialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestLimits {
    max_artifact_bytes: usize,
    max_nesting_depth: usize,
    max_documents: usize,
    max_findings_per_document: usize,
    max_total_findings: usize,
    max_decoded_string_bytes: usize,
}

impl ManifestLimits {
    /// Constructs an explicit [`ManifestLimits`] configuration.
    pub const fn new(
        max_artifact_bytes: usize,
        max_nesting_depth: usize,
        max_documents: usize,
        max_findings_per_document: usize,
        max_total_findings: usize,
        max_decoded_string_bytes: usize,
    ) -> Self {
        Self {
            max_artifact_bytes,
            max_nesting_depth,
            max_documents,
            max_findings_per_document,
            max_total_findings,
            max_decoded_string_bytes,
        }
    }

    /// Returns a copy with an updated encoded artifact byte limit.
    #[must_use]
    pub const fn with_max_artifact_bytes(mut self, max_artifact_bytes: usize) -> Self {
        self.max_artifact_bytes = max_artifact_bytes;
        self
    }

    /// Returns a copy with an updated container nesting depth limit (root = 1).
    #[must_use]
    pub const fn with_max_nesting_depth(mut self, max_nesting_depth: usize) -> Self {
        self.max_nesting_depth = max_nesting_depth;
        self
    }

    /// Returns a copy with an updated per-batch document limit.
    #[must_use]
    pub const fn with_max_documents(mut self, max_documents: usize) -> Self {
        self.max_documents = max_documents;
        self
    }

    /// Returns a copy with an updated per-document finding limit.
    #[must_use]
    pub const fn with_max_findings_per_document(
        mut self,
        max_findings_per_document: usize,
    ) -> Self {
        self.max_findings_per_document = max_findings_per_document;
        self
    }

    /// Returns a copy with an updated total findings limit.
    #[must_use]
    pub const fn with_max_total_findings(mut self, max_total_findings: usize) -> Self {
        self.max_total_findings = max_total_findings;
        self
    }

    /// Returns a copy with an updated decoded string byte limit per key/value.
    #[must_use]
    pub const fn with_max_decoded_string_bytes(mut self, max_decoded_string_bytes: usize) -> Self {
        self.max_decoded_string_bytes = max_decoded_string_bytes;
        self
    }

    /// Maximum encoded JSON artifact byte length.
    pub const fn max_artifact_bytes(self) -> usize {
        self.max_artifact_bytes
    }

    /// Maximum JSON container nesting depth (root = 1).
    pub const fn max_nesting_depth(self) -> usize {
        self.max_nesting_depth
    }

    /// Maximum number of documents per manifest batch.
    pub const fn max_documents(self) -> usize {
        self.max_documents
    }

    /// Maximum number of findings per document.
    pub const fn max_findings_per_document(self) -> usize {
        self.max_findings_per_document
    }

    /// Maximum total findings across a manifest batch.
    pub const fn max_total_findings(self) -> usize {
        self.max_total_findings
    }

    /// Maximum decoded UTF-8 byte length per JSON object key or string value.
    pub const fn max_decoded_string_bytes(self) -> usize {
        self.max_decoded_string_bytes
    }
}

impl Default for ManifestLimits {
    fn default() -> Self {
        Self::new(
            MAX_ARTIFACT_BYTES,
            MAX_NESTING_DEPTH,
            MAX_DOCUMENTS,
            MAX_FINDINGS_PER_DOCUMENT,
            MAX_TOTAL_FINDINGS,
            MAX_DECODED_STRING_BYTES,
        )
    }
}

/// Canonical UTF-8 key order for [`Severity`] in serialized count maps:
/// `"critical"`, `"high"`, `"low"`, `"medium"`.
const SEVERITIES_UTF8_ORDER: [Severity; 4] = [
    Severity::Critical,
    Severity::High,
    Severity::Low,
    Severity::Medium,
];

/// Aggregate sparse positive counts for a [`RedactedReport`].
///
/// Every map omits zero entries and iterates in strict UTF-8 wire key order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedCounts {
    formats: BTreeMap<ManifestFormat, u64>,
    statuses: BTreeMap<DocumentStatus, u64>,
    dispositions: BTreeMap<Disposition, u64>,
    advisory_review_required: u64,
    detectors: BTreeMap<BuiltinDetector, u64>,
    severities: [u64; 4], // indexed by SEVERITIES_UTF8_ORDER: Critical, High, Low, Medium
}

impl RedactedCounts {
    /// Returns an empty [`RedactedCounts`] representing zero documents and zero findings.
    pub fn empty() -> Self {
        Self {
            formats: BTreeMap::new(),
            statuses: BTreeMap::new(),
            dispositions: BTreeMap::new(),
            advisory_review_required: 0,
            detectors: BTreeMap::new(),
            severities: [0; 4],
        }
    }

    /// Derives canonical sparse positive counts from a validated slice of [`ManifestDocument`].
    pub(crate) fn from_documents(documents: &[ManifestDocument]) -> Self {
        let mut formats: BTreeMap<ManifestFormat, u64> = BTreeMap::new();
        let mut statuses: BTreeMap<DocumentStatus, u64> = BTreeMap::new();
        let mut dispositions: BTreeMap<Disposition, u64> = BTreeMap::new();
        let mut advisory_review_required = 0u64;
        let mut detectors: BTreeMap<BuiltinDetector, u64> = BTreeMap::new();
        let mut severities = [0u64; 4];

        for document in documents {
            *formats.entry(document.metadata().format()).or_insert(0) += 1;
            *statuses.entry(document.status()).or_insert(0) += 1;
            *dispositions.entry(document.disposition()).or_insert(0) += 1;
            if document.advisory_review_required() {
                advisory_review_required += 1;
            }
            for finding in document.findings() {
                *detectors.entry(finding.detector()).or_insert(0) += 1;
                severities[severity_utf8_slot(finding.severity())] += 1;
            }
        }

        Self {
            formats,
            statuses,
            dispositions,
            advisory_review_required,
            detectors,
            severities,
        }
    }

    /// Validates explicit aggregate count maps against the default limits and
    /// cross-category reconciliation invariants.
    pub fn from_parts(
        formats: BTreeMap<ManifestFormat, u64>,
        statuses: BTreeMap<DocumentStatus, u64>,
        dispositions: BTreeMap<Disposition, u64>,
        advisory_review_required: u64,
        detectors: BTreeMap<BuiltinDetector, u64>,
        severities: BTreeMap<Severity, u64>,
    ) -> Result<Self, ManifestError> {
        Self::from_parts_with_limits(
            formats,
            statuses,
            dispositions,
            advisory_review_required,
            detectors,
            severities,
            ManifestLimits::default(),
        )
    }

    /// Validates explicit aggregate count maps against custom [`ManifestLimits`]
    /// and cross-category reconciliation invariants.
    pub fn from_parts_with_limits(
        formats: BTreeMap<ManifestFormat, u64>,
        statuses: BTreeMap<DocumentStatus, u64>,
        dispositions: BTreeMap<Disposition, u64>,
        advisory_review_required: u64,
        detectors: BTreeMap<BuiltinDetector, u64>,
        severities: BTreeMap<Severity, u64>,
        limits: ManifestLimits,
    ) -> Result<Self, ManifestError> {
        if formats.values().any(|&v| v == 0)
            || statuses.values().any(|&v| v == 0)
            || dispositions.values().any(|&v| v == 0)
            || detectors.values().any(|&v| v == 0)
            || severities.values().any(|&v| v == 0)
        {
            return Err(ManifestError::ZeroCountEntry);
        }

        let mut actual_severities = [0u64; 4];
        for (&severity, &count) in &severities {
            actual_severities[severity_utf8_slot(severity)] = count;
        }
        let counts = Self {
            formats,
            statuses,
            dispositions,
            advisory_review_required,
            detectors,
            severities: actual_severities,
        };
        counts.validate_with_limits(limits)?;
        Ok(counts)
    }

    /// Validates these aggregate counts against [`ManifestLimits`] and
    /// cross-category reconciliation invariants. Shared by count construction,
    /// parser validation, report creation, and bounded serialization.
    pub(crate) fn validate_with_limits(&self, limits: ManifestLimits) -> Result<(), ManifestError> {
        if self.formats.values().any(|&v| v == 0)
            || self.statuses.values().any(|&v| v == 0)
            || self.dispositions.values().any(|&v| v == 0)
            || self.detectors.values().any(|&v| v == 0)
        {
            return Err(ManifestError::ZeroCountEntry);
        }

        let total_formats = checked_sum(self.formats.values().copied())?;
        let total_statuses = checked_sum(self.statuses.values().copied())?;
        let total_dispositions = checked_sum(self.dispositions.values().copied())?;

        if total_formats != total_statuses || total_formats != total_dispositions {
            return Err(ManifestError::InconsistentCounts);
        }
        let total_documents = total_formats;
        if total_documents > limits.max_documents() as u64 {
            return Err(ManifestError::DocumentLimitExceeded);
        }

        let total_detectors = checked_sum(self.detectors.values().copied())?;
        let total_severities = checked_sum(self.severities.iter().copied())?;
        if total_detectors != total_severities {
            return Err(ManifestError::InconsistentCounts);
        }
        let total_findings = total_detectors;
        if total_findings > limits.max_total_findings() as u64 {
            return Err(ManifestError::TotalFindingsLimitExceeded);
        }

        let max_possible_findings = u128::from(total_documents)
            .saturating_mul(u128::from(limits.max_findings_per_document() as u64));
        if u128::from(total_findings) > max_possible_findings {
            return Err(ManifestError::InconsistentCounts);
        }

        // Canonical detector -> severity reconciliation.
        let mut expected_severities = [0u64; 4];
        for (&detector, &count) in &self.detectors {
            let slot = severity_utf8_slot(detector.severity());
            expected_severities[slot] = expected_severities[slot]
                .checked_add(count)
                .ok_or(ManifestError::InconsistentCounts)?;
        }
        if self.severities != expected_severities {
            return Err(ManifestError::InconsistentCounts);
        }

        let scanned = self
            .dispositions
            .get(&Disposition::Scanned)
            .copied()
            .unwrap_or(0);
        let published = self
            .dispositions
            .get(&Disposition::Published)
            .copied()
            .unwrap_or(0);
        let withheld = self
            .dispositions
            .get(&Disposition::Withheld)
            .copied()
            .unwrap_or(0);
        let complete = self
            .statuses
            .get(&DocumentStatus::Complete)
            .copied()
            .unwrap_or(0);
        let incomplete = self
            .statuses
            .get(&DocumentStatus::Incomplete)
            .copied()
            .unwrap_or(0);
        let unsupported = self
            .formats
            .get(&ManifestFormat::Unsupported)
            .copied()
            .unwrap_or(0);

        if scanned > 0 && (published > 0 || withheld > 0) {
            return Err(ManifestError::InconsistentCounts);
        }
        if published > complete || withheld > incomplete {
            return Err(ManifestError::InconsistentCounts);
        }
        if scanned == 0 && (complete != published || incomplete != withheld) {
            return Err(ManifestError::InconsistentCounts);
        }
        if unsupported > incomplete {
            return Err(ManifestError::InconsistentCounts);
        }

        let review_eligible = total_documents.saturating_sub(withheld);
        if self.advisory_review_required > review_eligible {
            return Err(ManifestError::InconsistentCounts);
        }

        let advisory_findings = self
            .detectors
            .iter()
            .filter(|(detector, _)| detector.is_advisory())
            .try_fold(0u64, |total, (_, &count)| {
                total
                    .checked_add(count)
                    .ok_or(ManifestError::InconsistentCounts)
            })?;
        if scanned > 0 {
            if advisory_findings == 0 {
                if self.advisory_review_required != 0 {
                    return Err(ManifestError::InconsistentCounts);
                }
            } else {
                let max_advisory_from_flagged = u128::from(self.advisory_review_required)
                    .saturating_mul(u128::from(limits.max_findings_per_document() as u64));
                if self.advisory_review_required == 0
                    || self.advisory_review_required > advisory_findings
                    || u128::from(advisory_findings) > max_advisory_from_flagged
                {
                    return Err(ManifestError::InconsistentCounts);
                }
            }
        } else if advisory_findings > 0 {
            let docs_able_to_hold_advisory =
                u128::from(self.advisory_review_required).saturating_add(u128::from(withheld));
            let max_advisory = docs_able_to_hold_advisory
                .saturating_mul(u128::from(limits.max_findings_per_document() as u64));
            if u128::from(advisory_findings) > max_advisory {
                return Err(ManifestError::InconsistentCounts);
            }
        }

        Ok(())
    }

    /// Returns the total document count represented by these counts.
    pub fn total_documents(&self) -> u64 {
        self.formats.values().copied().sum()
    }

    /// Returns the total finding count represented by these counts.
    pub fn total_findings(&self) -> u64 {
        self.detectors.values().copied().sum()
    }

    /// Returns the number of documents requiring advisory review.
    pub const fn advisory_review_required(&self) -> u64 {
        self.advisory_review_required
    }

    /// Returns the sparse positive format count map in UTF-8 key order.
    pub const fn formats(&self) -> &BTreeMap<ManifestFormat, u64> {
        &self.formats
    }

    /// Returns the sparse positive status count map in UTF-8 key order.
    pub const fn statuses(&self) -> &BTreeMap<DocumentStatus, u64> {
        &self.statuses
    }

    /// Returns the sparse positive disposition count map in UTF-8 key order.
    pub const fn dispositions(&self) -> &BTreeMap<Disposition, u64> {
        &self.dispositions
    }

    /// Returns the sparse positive detector count map in UTF-8 key order.
    pub const fn detectors(&self) -> &BTreeMap<BuiltinDetector, u64> {
        &self.detectors
    }

    /// Iterates sparse positive format counts in canonical UTF-8 wire key order.
    pub fn formats_iter(&self) -> impl Iterator<Item = (ManifestFormat, u64)> + '_ {
        self.formats.iter().map(|(&k, &v)| (k, v))
    }

    /// Iterates sparse positive status counts in canonical UTF-8 wire key order.
    pub fn statuses_iter(&self) -> impl Iterator<Item = (DocumentStatus, u64)> + '_ {
        self.statuses.iter().map(|(&k, &v)| (k, v))
    }

    /// Iterates sparse positive disposition counts in canonical UTF-8 wire key order.
    pub fn dispositions_iter(&self) -> impl Iterator<Item = (Disposition, u64)> + '_ {
        self.dispositions.iter().map(|(&k, &v)| (k, v))
    }

    /// Iterates sparse positive detector counts in canonical UTF-8 wire key order.
    pub fn detectors_iter(&self) -> impl Iterator<Item = (BuiltinDetector, u64)> + '_ {
        self.detectors.iter().map(|(&k, &v)| (k, v))
    }

    /// Iterates sparse positive severity counts in canonical UTF-8 wire key order
    /// (`"critical"`, `"high"`, `"low"`, `"medium"`).
    pub fn severities_iter(&self) -> impl Iterator<Item = (Severity, u64)> + '_ {
        SEVERITIES_UTF8_ORDER
            .into_iter()
            .enumerate()
            .filter_map(|(index, severity)| {
                let count = self.severities[index];
                (count > 0).then_some((severity, count))
            })
    }

    pub(crate) fn has_incomplete_or_withheld(&self) -> bool {
        self.statuses
            .get(&DocumentStatus::Incomplete)
            .copied()
            .unwrap_or(0)
            > 0
            || self
                .dispositions
                .get(&Disposition::Withheld)
                .copied()
                .unwrap_or(0)
                > 0
    }
}

const fn severity_utf8_slot(severity: Severity) -> usize {
    match severity {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::Low => 2,
        Severity::Medium => 3,
    }
}

fn checked_sum<I: IntoIterator<Item = u64>>(iter: I) -> Result<u64, ManifestError> {
    let mut total = 0u64;
    for value in iter {
        total = total
            .checked_add(value)
            .ok_or(ManifestError::InconsistentCounts)?;
    }
    Ok(total)
}

/// Incremental builder for a validated, canonically ordered [`PrivateInventory`].
///
/// Enforces document count, per-document finding count, cumulative total finding
/// count, decoded string length, disposition compatibility, `processed_name`
/// uniqueness, and path collision/prefix conflicts incrementally as documents
/// are added.
#[derive(Clone)]
pub struct PrivateInventoryBuilder {
    engine_version: EngineVersion,
    artifact_kind: PrivateArtifactKind,
    coverage: BatchCoverage,
    omitted_documents: u64,
    target_ai_system: Option<TargetAiSystem>,
    limits: ManifestLimits,
    documents: Vec<ManifestDocument>,
    path_index: IncrementalPathIndex,
    processed_names: BTreeSet<ProcessedName>,
    total_findings: usize,
    any_incomplete_or_withheld: bool,
}

impl PrivateInventoryBuilder {
    /// Starts a new [`PrivateInventoryBuilder`] using [`EngineVersion::current()`]
    /// and default [`ManifestLimits`].
    pub fn new(artifact_kind: PrivateArtifactKind) -> Self {
        Self::new_with_limits(artifact_kind, ManifestLimits::default())
    }

    /// Starts a new [`PrivateInventoryBuilder`] with explicit [`ManifestLimits`].
    pub fn new_with_limits(artifact_kind: PrivateArtifactKind, limits: ManifestLimits) -> Self {
        Self {
            engine_version: EngineVersion::current(),
            artifact_kind,
            coverage: BatchCoverage::Complete,
            omitted_documents: 0,
            target_ai_system: None,
            limits,
            documents: Vec::new(),
            path_index: IncrementalPathIndex::default(),
            processed_names: BTreeSet::new(),
            total_findings: 0,
            any_incomplete_or_withheld: false,
        }
    }

    /// Overrides the engine version (defaults to [`EngineVersion::current()`]).
    #[must_use]
    pub fn with_engine_version(mut self, engine_version: EngineVersion) -> Self {
        self.engine_version = engine_version;
        self
    }

    /// Sets the batch coverage explicitly (validated at [`Self::build`]).
    #[must_use]
    pub fn with_coverage(mut self, coverage: BatchCoverage) -> Self {
        self.coverage = coverage;
        self
    }

    /// Records the number of omitted documents (nonzero requires `incomplete` coverage).
    #[must_use]
    pub fn with_omitted_documents(mut self, omitted_documents: u64) -> Self {
        self.omitted_documents = omitted_documents;
        self
    }

    /// Sets the optional declared `target_ai_system` label.
    #[must_use]
    pub fn with_target_ai_system(mut self, target_ai_system: Option<TargetAiSystem>) -> Self {
        self.target_ai_system = target_ai_system;
        self
    }

    /// Incrementally validates and appends one [`ManifestDocument`].
    pub fn push_document(&mut self, document: ManifestDocument) -> Result<(), ManifestError> {
        if self.documents.len() >= self.limits.max_documents() {
            return Err(ManifestError::DocumentLimitExceeded);
        }
        if document.metadata().source_path().as_str().len() > self.limits.max_decoded_string_bytes()
        {
            return Err(ManifestError::StringLimitExceeded);
        }
        if document.findings().len() > self.limits.max_findings_per_document() {
            return Err(ManifestError::FindingsPerDocumentLimitExceeded);
        }
        let next_total_findings = self
            .total_findings
            .checked_add(document.findings().len())
            .ok_or(ManifestError::TotalFindingsLimitExceeded)?;
        if next_total_findings > self.limits.max_total_findings() {
            return Err(ManifestError::TotalFindingsLimitExceeded);
        }

        validate_disposition_for_kind(self.artifact_kind, document.disposition())?;

        if let Some(processed_name) = document.metadata().processed_name()
            && self.processed_names.contains(&processed_name)
        {
            return Err(ManifestError::DuplicateProcessedName);
        }

        self.path_index.insert(document.metadata().source_path())?;

        if let Some(processed_name) = document.metadata().processed_name() {
            self.processed_names.insert(processed_name);
        }
        if document.status() == DocumentStatus::Incomplete
            || document.disposition() == Disposition::Withheld
        {
            self.any_incomplete_or_withheld = true;
        }
        self.total_findings = next_total_findings;
        self.documents.push(document);
        Ok(())
    }

    /// Finalizes, validates batch-level coverage and string limits, sorts
    /// documents by UTF-8 `source_path`, and returns a [`PrivateInventory`].
    pub fn build(mut self) -> Result<PrivateInventory, ManifestError> {
        validate_header_string_caps(
            &self.engine_version,
            self.target_ai_system.as_ref(),
            self.limits,
        )?;
        if self.coverage == BatchCoverage::Complete
            && (self.omitted_documents > 0 || self.any_incomplete_or_withheld)
        {
            return Err(ManifestError::CoverageMustBeIncomplete);
        }

        self.documents.sort_by(|left, right| {
            left.metadata()
                .source_path()
                .cmp(right.metadata().source_path())
        });

        Ok(PrivateInventory {
            engine_version: self.engine_version,
            artifact_kind: self.artifact_kind,
            coverage: self.coverage,
            omitted_documents: self.omitted_documents,
            target_ai_system: self.target_ai_system,
            documents: self.documents,
        })
    }
}

impl fmt::Debug for PrivateInventoryBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateInventoryBuilder")
            .field("engine_version", &self.engine_version)
            .field("artifact_kind", &self.artifact_kind)
            .field("coverage", &self.coverage)
            .field("omitted_documents", &self.omitted_documents)
            .field("has_target_ai_system", &self.target_ai_system.is_some())
            .field("document_count", &self.documents.len())
            .field("total_findings", &self.total_findings)
            .finish()
    }
}

/// Validated, canonically ordered private inventory (`scan_inventory` or
/// `processed_inventory`).
///
/// `Debug` omits `target_ai_system` text, document paths, and SHA-256 digests.
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateInventory {
    engine_version: EngineVersion,
    artifact_kind: PrivateArtifactKind,
    coverage: BatchCoverage,
    omitted_documents: u64,
    target_ai_system: Option<TargetAiSystem>,
    documents: Vec<ManifestDocument>,
}

impl PrivateInventory {
    /// Starts an incremental [`PrivateInventoryBuilder`].
    pub fn builder(artifact_kind: PrivateArtifactKind) -> PrivateInventoryBuilder {
        PrivateInventoryBuilder::new(artifact_kind)
    }

    /// Validates, canonicalizes, and constructs a [`PrivateInventory`] using
    /// [`EngineVersion::current()`] and default [`ManifestLimits`].
    pub fn new(
        artifact_kind: PrivateArtifactKind,
        coverage: BatchCoverage,
        omitted_documents: u64,
        target_ai_system: Option<TargetAiSystem>,
        documents: Vec<ManifestDocument>,
    ) -> Result<Self, ManifestError> {
        Self::new_with_version_and_limits(
            EngineVersion::current(),
            artifact_kind,
            coverage,
            omitted_documents,
            target_ai_system,
            documents,
            ManifestLimits::default(),
        )
    }

    /// Validates, canonicalizes, and constructs a [`PrivateInventory`] with an
    /// explicit [`EngineVersion`] and [`ManifestLimits`].
    pub fn new_with_version_and_limits(
        engine_version: EngineVersion,
        artifact_kind: PrivateArtifactKind,
        coverage: BatchCoverage,
        omitted_documents: u64,
        target_ai_system: Option<TargetAiSystem>,
        mut documents: Vec<ManifestDocument>,
        limits: ManifestLimits,
    ) -> Result<Self, ManifestError> {
        validate_header_string_caps(&engine_version, target_ai_system.as_ref(), limits)?;

        if documents.len() > limits.max_documents() {
            return Err(ManifestError::DocumentLimitExceeded);
        }

        let mut total_findings = 0usize;
        let mut any_incomplete_or_withheld = false;
        let mut processed_names: BTreeSet<ProcessedName> = BTreeSet::new();

        for document in &documents {
            if document.metadata().source_path().as_str().len() > limits.max_decoded_string_bytes()
            {
                return Err(ManifestError::StringLimitExceeded);
            }
            if document.findings().len() > limits.max_findings_per_document() {
                return Err(ManifestError::FindingsPerDocumentLimitExceeded);
            }
            total_findings = total_findings
                .checked_add(document.findings().len())
                .ok_or(ManifestError::TotalFindingsLimitExceeded)?;
            if total_findings > limits.max_total_findings() {
                return Err(ManifestError::TotalFindingsLimitExceeded);
            }

            validate_disposition_for_kind(artifact_kind, document.disposition())?;

            if let Some(processed_name) = document.metadata().processed_name()
                && !processed_names.insert(processed_name)
            {
                return Err(ManifestError::DuplicateProcessedName);
            }

            if document.status() == DocumentStatus::Incomplete
                || document.disposition() == Disposition::Withheld
            {
                any_incomplete_or_withheld = true;
            }
        }

        if coverage == BatchCoverage::Complete
            && (omitted_documents > 0 || any_incomplete_or_withheld)
        {
            return Err(ManifestError::CoverageMustBeIncomplete);
        }

        documents.sort_by(|left, right| {
            left.metadata()
                .source_path()
                .cmp(right.metadata().source_path())
        });

        let sorted_paths: Vec<&RelativeManifestPath> = documents
            .iter()
            .map(|doc| doc.metadata().source_path())
            .collect();
        validate_sorted_path_set(&sorted_paths)?;

        Ok(Self {
            engine_version,
            artifact_kind,
            coverage,
            omitted_documents,
            target_ai_system,
            documents,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_validated_parsed(
        engine_version: EngineVersion,
        artifact_kind: PrivateArtifactKind,
        coverage: BatchCoverage,
        omitted_documents: u64,
        target_ai_system: Option<TargetAiSystem>,
        mut documents: Vec<ManifestDocument>,
        any_incomplete_or_withheld: bool,
        limits: ManifestLimits,
    ) -> Result<Self, ManifestError> {
        validate_header_string_caps(&engine_version, target_ai_system.as_ref(), limits)?;
        if coverage == BatchCoverage::Complete
            && (omitted_documents > 0 || any_incomplete_or_withheld)
        {
            return Err(ManifestError::CoverageMustBeIncomplete);
        }

        documents.sort_by(|left, right| {
            left.metadata()
                .source_path()
                .cmp(right.metadata().source_path())
        });

        Ok(Self {
            engine_version,
            artifact_kind,
            coverage,
            omitted_documents,
            target_ai_system,
            documents,
        })
    }

    /// Checks whether this private inventory is eligible for independent
    /// source verification without consuming it.
    pub fn check_verification_eligibility(&self) -> Result<(), VerificationEligibilityError> {
        validate_private_inventory_for_verification(self).map(|_| ())
    }

    /// Converts this private inventory into a [`VerifiableInventory`] if it is
    /// complete, nonempty, and every listed document carries an original digest.
    pub fn into_verifiable(self) -> Result<VerifiableInventory, VerificationEligibilityError> {
        VerifiableInventory::from_private_inventory(self)
    }

    /// Returns the independent manifest schema version (`"1.0"`).
    pub const fn manifest_schema_version(&self) -> &'static str {
        MANIFEST_SCHEMA_VERSION
    }

    /// Returns the canonical engine version.
    pub const fn engine_version(&self) -> &EngineVersion {
        &self.engine_version
    }

    /// Returns the private artifact kind (`scan_inventory` or `processed_inventory`).
    pub const fn artifact_kind(&self) -> PrivateArtifactKind {
        self.artifact_kind
    }

    /// Returns the batch coverage.
    pub const fn coverage(&self) -> BatchCoverage {
        self.coverage
    }

    /// Returns the number of omitted documents.
    pub const fn omitted_documents(&self) -> u64 {
        self.omitted_documents
    }

    /// Returns the optional declared target AI system label.
    pub const fn target_ai_system(&self) -> Option<&TargetAiSystem> {
        self.target_ai_system.as_ref()
    }

    /// Returns the canonically sorted documents slice.
    pub fn documents(&self) -> &[ManifestDocument] {
        &self.documents
    }

    /// Derives the equivalent aggregate-only [`RedactedReport`], stripping all
    /// per-document records, paths, labels, digests, and byte ranges.
    pub fn to_redacted_report(&self) -> RedactedReport {
        RedactedReport {
            engine_version: self.engine_version.clone(),
            coverage: self.coverage,
            omitted_documents: self.omitted_documents,
            counts: RedactedCounts::from_documents(&self.documents),
        }
    }

    /// Serializes this private inventory as compact JSON with no trailing
    /// newline under default [`ManifestLimits`].
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, ManifestSerializeError> {
        self.to_json_bytes_with_limits(ManifestLimits::default())
    }

    /// Serializes this private inventory as compact JSON string with no trailing
    /// newline under default [`ManifestLimits`].
    pub fn to_json_string(&self) -> Result<String, ManifestSerializeError> {
        self.to_json_string_with_limits(ManifestLimits::default())
    }

    /// Serializes this private inventory as compact JSON bytes with incremental
    /// enforcement of explicit [`ManifestLimits`].
    pub fn to_json_bytes_with_limits(
        &self,
        limits: ManifestLimits,
    ) -> Result<Vec<u8>, ManifestSerializeError> {
        self.check_structural_limits(limits)?;
        serialize_to_vec_bounded(self, limits)
    }

    /// Serializes this private inventory as a compact JSON string with
    /// incremental enforcement of explicit [`ManifestLimits`].
    pub fn to_json_string_with_limits(
        &self,
        limits: ManifestLimits,
    ) -> Result<String, ManifestSerializeError> {
        self.check_structural_limits(limits)?;
        serialize_to_string_bounded(self, limits)
    }

    fn check_structural_limits(
        &self,
        limits: ManifestLimits,
    ) -> Result<(), ManifestSerializeError> {
        if self.documents.len() > limits.max_documents() {
            return Err(ManifestSerializeError::DocumentLimitExceeded);
        }
        let mut total_findings = 0usize;
        for document in &self.documents {
            if document.findings().len() > limits.max_findings_per_document() {
                return Err(ManifestSerializeError::FindingsPerDocumentLimitExceeded);
            }
            total_findings = total_findings
                .checked_add(document.findings().len())
                .ok_or(ManifestSerializeError::TotalFindingsLimitExceeded)?;
            if total_findings > limits.max_total_findings() {
                return Err(ManifestSerializeError::TotalFindingsLimitExceeded);
            }
        }
        Ok(())
    }
}

impl fmt::Debug for PrivateInventory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateInventory")
            .field("manifest_schema_version", &MANIFEST_SCHEMA_VERSION)
            .field("engine_version", &self.engine_version)
            .field("artifact_kind", &self.artifact_kind)
            .field("coverage", &self.coverage)
            .field("omitted_documents", &self.omitted_documents)
            .field("has_target_ai_system", &self.target_ai_system.is_some())
            .field("document_count", &self.documents.len())
            .finish()
    }
}

/// Validated aggregate-only redacted report (`artifact_kind: "redacted_report"`).
///
/// Omits `target_ai_system` and `documents` entirely and includes only
/// reconciled sparse positive `counts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedReport {
    engine_version: EngineVersion,
    coverage: BatchCoverage,
    omitted_documents: u64,
    counts: RedactedCounts,
}

impl RedactedReport {
    /// Validates and constructs a [`RedactedReport`] using [`EngineVersion::current()`]
    /// and default [`ManifestLimits`].
    pub fn new(
        coverage: BatchCoverage,
        omitted_documents: u64,
        counts: RedactedCounts,
    ) -> Result<Self, ManifestError> {
        Self::new_with_version_and_limits(
            EngineVersion::current(),
            coverage,
            omitted_documents,
            counts,
            ManifestLimits::default(),
        )
    }

    /// Validates and constructs a [`RedactedReport`] with explicit [`EngineVersion`]
    /// and [`ManifestLimits`].
    pub fn new_with_version_and_limits(
        engine_version: EngineVersion,
        coverage: BatchCoverage,
        omitted_documents: u64,
        counts: RedactedCounts,
        limits: ManifestLimits,
    ) -> Result<Self, ManifestError> {
        validate_header_string_caps(&engine_version, None, limits)?;
        counts.validate_with_limits(limits)?;
        if coverage == BatchCoverage::Complete
            && (omitted_documents > 0 || counts.has_incomplete_or_withheld())
        {
            return Err(ManifestError::CoverageMustBeIncomplete);
        }

        Ok(Self {
            engine_version,
            coverage,
            omitted_documents,
            counts,
        })
    }

    /// Returns the independent manifest schema version (`"1.0"`).
    pub const fn manifest_schema_version(&self) -> &'static str {
        MANIFEST_SCHEMA_VERSION
    }

    /// Returns the canonical engine version.
    pub const fn engine_version(&self) -> &EngineVersion {
        &self.engine_version
    }

    /// Returns [`ArtifactKind::RedactedReport`].
    pub const fn artifact_kind(&self) -> ArtifactKind {
        ArtifactKind::RedactedReport
    }

    /// Returns the batch coverage.
    pub const fn coverage(&self) -> BatchCoverage {
        self.coverage
    }

    /// Returns the number of omitted documents.
    pub const fn omitted_documents(&self) -> u64 {
        self.omitted_documents
    }

    /// Returns the validated sparse aggregate counts.
    pub const fn counts(&self) -> &RedactedCounts {
        &self.counts
    }

    /// Serializes this redacted report as compact JSON bytes with no trailing
    /// newline under default [`ManifestLimits`].
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, ManifestSerializeError> {
        self.to_json_bytes_with_limits(ManifestLimits::default())
    }

    /// Serializes this redacted report as a compact JSON string with no trailing
    /// newline under default [`ManifestLimits`].
    pub fn to_json_string(&self) -> Result<String, ManifestSerializeError> {
        self.to_json_string_with_limits(ManifestLimits::default())
    }

    /// Serializes this redacted report as compact JSON bytes with incremental
    /// enforcement of explicit [`ManifestLimits`].
    pub fn to_json_bytes_with_limits(
        &self,
        limits: ManifestLimits,
    ) -> Result<Vec<u8>, ManifestSerializeError> {
        self.check_structural_limits(limits)?;
        serialize_to_vec_bounded(self, limits)
    }

    /// Serializes this redacted report as a compact JSON string with incremental
    /// enforcement of explicit [`ManifestLimits`].
    pub fn to_json_string_with_limits(
        &self,
        limits: ManifestLimits,
    ) -> Result<String, ManifestSerializeError> {
        self.check_structural_limits(limits)?;
        serialize_to_string_bounded(self, limits)
    }

    fn check_structural_limits(
        &self,
        limits: ManifestLimits,
    ) -> Result<(), ManifestSerializeError> {
        self.counts
            .validate_with_limits(limits)
            .map_err(serialization_validation_error)
    }
}

fn serialization_validation_error(error: ManifestError) -> ManifestSerializeError {
    match error {
        ManifestError::DocumentLimitExceeded => ManifestSerializeError::DocumentLimitExceeded,
        ManifestError::FindingsPerDocumentLimitExceeded => {
            ManifestSerializeError::FindingsPerDocumentLimitExceeded
        }
        ManifestError::TotalFindingsLimitExceeded => {
            ManifestSerializeError::TotalFindingsLimitExceeded
        }
        ManifestError::StringLimitExceeded => ManifestSerializeError::StringLimitExceeded,
        _ => ManifestSerializeError::InconsistentCounts,
    }
}

/// Unified manifest artifact enum covering both private inventories and
/// redacted reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestArtifact {
    Private(PrivateInventory),
    Redacted(RedactedReport),
}

impl ManifestArtifact {
    /// Parses and validates a manifest artifact from JSON bytes under default
    /// [`ManifestLimits`].
    pub fn from_json_bytes(input: &[u8]) -> Result<Self, ManifestParseError> {
        parse_manifest_bytes(input)
    }

    /// Parses and validates a manifest artifact from JSON bytes under explicit
    /// [`ManifestLimits`].
    pub fn from_json_bytes_with_limits(
        input: &[u8],
        limits: ManifestLimits,
    ) -> Result<Self, ManifestParseError> {
        parse_manifest_bytes_with_limits(input, limits)
    }

    /// Parses and validates a manifest artifact from a JSON string under default
    /// [`ManifestLimits`].
    pub fn from_json_str(input: &str) -> Result<Self, ManifestParseError> {
        parse_manifest_str(input)
    }

    /// Parses and validates a manifest artifact from a JSON string under explicit
    /// [`ManifestLimits`].
    pub fn from_json_str_with_limits(
        input: &str,
        limits: ManifestLimits,
    ) -> Result<Self, ManifestParseError> {
        parse_manifest_str_with_limits(input, limits)
    }

    /// Checks whether this artifact is eligible for independent source
    /// verification (must be a complete, nonempty private inventory).
    pub fn check_verification_eligibility(&self) -> Result<(), VerificationEligibilityError> {
        match self {
            Self::Private(inventory) => inventory.check_verification_eligibility(),
            Self::Redacted(_) => Err(VerificationEligibilityError::RedactedReport),
        }
    }

    /// Converts this artifact into a [`VerifiableInventory`] if it is a
    /// complete, nonempty private inventory.
    pub fn into_verifiable_inventory(
        self,
    ) -> Result<VerifiableInventory, VerificationEligibilityError> {
        VerifiableInventory::from_artifact(self)
    }

    /// Returns the top-level [`ArtifactKind`].
    pub const fn artifact_kind(&self) -> ArtifactKind {
        match self {
            Self::Private(inventory) => inventory.artifact_kind().artifact_kind(),
            Self::Redacted(_) => ArtifactKind::RedactedReport,
        }
    }

    /// Serializes this artifact as compact JSON bytes with no trailing newline.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, ManifestSerializeError> {
        self.to_json_bytes_with_limits(ManifestLimits::default())
    }

    /// Serializes this artifact as a compact JSON string with no trailing newline.
    pub fn to_json_string(&self) -> Result<String, ManifestSerializeError> {
        self.to_json_string_with_limits(ManifestLimits::default())
    }

    /// Serializes this artifact as compact JSON bytes with explicit [`ManifestLimits`].
    pub fn to_json_bytes_with_limits(
        &self,
        limits: ManifestLimits,
    ) -> Result<Vec<u8>, ManifestSerializeError> {
        match self {
            Self::Private(inventory) => inventory.to_json_bytes_with_limits(limits),
            Self::Redacted(report) => report.to_json_bytes_with_limits(limits),
        }
    }

    /// Serializes this artifact as a compact JSON string with explicit [`ManifestLimits`].
    pub fn to_json_string_with_limits(
        &self,
        limits: ManifestLimits,
    ) -> Result<String, ManifestSerializeError> {
        match self {
            Self::Private(inventory) => inventory.to_json_string_with_limits(limits),
            Self::Redacted(report) => report.to_json_string_with_limits(limits),
        }
    }
}

/// Borrowed verification target for one listed original document.
///
/// `Debug` omits `source_path` text and SHA-256 digest bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VerificationEntry<'a> {
    source_path: &'a RelativeManifestPath,
    sha256_original: Sha256Digest,
    size_bytes: u64,
}

impl<'a> VerificationEntry<'a> {
    /// Returns the validated portable relative source path.
    pub const fn source_path(&self) -> &'a RelativeManifestPath {
        self.source_path
    }

    /// Returns the expected original-byte SHA-256 digest.
    pub const fn sha256_original(&self) -> Sha256Digest {
        self.sha256_original
    }

    /// Returns the recorded original byte length.
    pub const fn size_bytes(&self) -> u64 {
        self.size_bytes
    }
}

impl fmt::Debug for VerificationEntry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerificationEntry")
            .field("source_path", self.source_path)
            .field("size_bytes", &self.size_bytes)
            .finish_non_exhaustive()
    }
}

/// A parsed, validated, complete, nonempty [`PrivateInventory`] that satisfied
/// all verification eligibility checks before any filesystem access (T16.2).
///
/// Rejects redacted reports, incomplete inventories, and empty inventories.
/// `Debug` omits paths, target labels, and digests.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiableInventory {
    inventory: PrivateInventory,
    original_digests: Vec<Sha256Digest>,
}

impl VerifiableInventory {
    /// Parses, validates, and checks verification eligibility from raw JSON
    /// bytes under default [`ManifestLimits`].
    pub fn from_json_bytes(input: &[u8]) -> Result<Self, ManifestParseError> {
        parse_verifiable_inventory_bytes(input)
    }

    /// Parses, validates, and checks verification eligibility from raw JSON
    /// bytes under explicit [`ManifestLimits`].
    pub fn from_json_bytes_with_limits(
        input: &[u8],
        limits: ManifestLimits,
    ) -> Result<Self, ManifestParseError> {
        parse_verifiable_inventory_bytes_with_limits(input, limits)
    }

    /// Parses, validates, and checks verification eligibility from a JSON
    /// string under default [`ManifestLimits`].
    pub fn from_json_str(input: &str) -> Result<Self, ManifestParseError> {
        parse_verifiable_inventory_str(input)
    }

    /// Parses, validates, and checks verification eligibility from a JSON
    /// string under explicit [`ManifestLimits`].
    pub fn from_json_str_with_limits(
        input: &str,
        limits: ManifestLimits,
    ) -> Result<Self, ManifestParseError> {
        parse_verifiable_inventory_str_with_limits(input, limits)
    }

    /// Validates that a parsed [`ManifestArtifact`] is eligible for
    /// verification (complete, nonempty private inventory).
    pub fn from_artifact(artifact: ManifestArtifact) -> Result<Self, VerificationEligibilityError> {
        match artifact {
            ManifestArtifact::Private(inventory) => Self::from_private_inventory(inventory),
            ManifestArtifact::Redacted(_) => Err(VerificationEligibilityError::RedactedReport),
        }
    }

    /// Validates that a [`PrivateInventory`] is eligible for verification
    /// (complete, nonempty, and every listed document carries an original digest).
    pub fn from_private_inventory(
        inventory: PrivateInventory,
    ) -> Result<Self, VerificationEligibilityError> {
        let original_digests = validate_private_inventory_for_verification(&inventory)?;
        Ok(Self {
            inventory,
            original_digests,
        })
    }

    /// Returns a reference to the underlying validated [`PrivateInventory`].
    pub const fn inventory(&self) -> &PrivateInventory {
        &self.inventory
    }

    /// Consumes this wrapper and returns the underlying [`PrivateInventory`].
    pub fn into_inner(self) -> PrivateInventory {
        self.inventory
    }

    /// Returns the number of verifiable documents (always at least 1).
    pub fn len(&self) -> usize {
        self.inventory.documents().len()
    }

    /// Always returns `false` because empty inventories are rejected at construction.
    pub fn is_empty(&self) -> bool {
        self.inventory.documents().is_empty()
    }

    /// Iterates over verifiable document targets in canonical UTF-8 `source_path` order.
    pub fn entries(&self) -> impl ExactSizeIterator<Item = VerificationEntry<'_>> + '_ {
        self.inventory
            .documents()
            .iter()
            .zip(self.original_digests.iter().copied())
            .map(|(document, sha256_original)| VerificationEntry {
                source_path: document.metadata().source_path(),
                sha256_original,
                size_bytes: document.metadata().size_bytes(),
            })
    }
}

impl fmt::Debug for VerifiableInventory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiableInventory")
            .field("inventory", &self.inventory)
            .finish()
    }
}

/// Parses and validates any declared-lineage manifest artifact (`scan_inventory`,
/// `processed_inventory`, or `redacted_report`) from JSON bytes under default
/// [`ManifestLimits`].
pub fn parse_manifest_bytes(input: &[u8]) -> Result<ManifestArtifact, ManifestParseError> {
    parse_manifest_bytes_with_limits(input, ManifestLimits::default())
}

/// Parses and validates any declared-lineage manifest artifact from JSON bytes
/// with incremental enforcement of explicit [`ManifestLimits`].
pub fn parse_manifest_bytes_with_limits(
    input: &[u8],
    limits: ManifestLimits,
) -> Result<ManifestArtifact, ManifestParseError> {
    de::parse_manifest_bytes_with_limits(input, limits)
}

/// Parses and validates any declared-lineage manifest artifact from a JSON
/// string under default [`ManifestLimits`].
pub fn parse_manifest_str(input: &str) -> Result<ManifestArtifact, ManifestParseError> {
    parse_manifest_bytes(input.as_bytes())
}

/// Parses and validates any declared-lineage manifest artifact from a JSON
/// string with incremental enforcement of explicit [`ManifestLimits`].
pub fn parse_manifest_str_with_limits(
    input: &str,
    limits: ManifestLimits,
) -> Result<ManifestArtifact, ManifestParseError> {
    parse_manifest_bytes_with_limits(input.as_bytes(), limits)
}

/// Parses, validates, and verifies verification eligibility of a manifest from
/// JSON bytes under default [`ManifestLimits`], rejecting empty, incomplete,
/// and redacted artifacts strictly before any filesystem access.
pub fn parse_verifiable_inventory_bytes(
    input: &[u8],
) -> Result<VerifiableInventory, ManifestParseError> {
    parse_verifiable_inventory_bytes_with_limits(input, ManifestLimits::default())
}

/// Parses, validates, and verifies verification eligibility of a manifest from
/// JSON bytes under explicit [`ManifestLimits`], rejecting empty, incomplete,
/// and redacted artifacts strictly before any filesystem access.
pub fn parse_verifiable_inventory_bytes_with_limits(
    input: &[u8],
    limits: ManifestLimits,
) -> Result<VerifiableInventory, ManifestParseError> {
    let artifact = parse_manifest_bytes_with_limits(input, limits)?;
    VerifiableInventory::from_artifact(artifact).map_err(ManifestParseError::from)
}

/// Parses, validates, and verifies verification eligibility of a manifest from
/// a JSON string under default [`ManifestLimits`].
pub fn parse_verifiable_inventory_str(
    input: &str,
) -> Result<VerifiableInventory, ManifestParseError> {
    parse_verifiable_inventory_bytes(input.as_bytes())
}

/// Parses, validates, and verifies verification eligibility of a manifest from
/// a JSON string under explicit [`ManifestLimits`].
pub fn parse_verifiable_inventory_str_with_limits(
    input: &str,
    limits: ManifestLimits,
) -> Result<VerifiableInventory, ManifestParseError> {
    parse_verifiable_inventory_bytes_with_limits(input.as_bytes(), limits)
}

fn validate_private_inventory_for_verification(
    inventory: &PrivateInventory,
) -> Result<Vec<Sha256Digest>, VerificationEligibilityError> {
    if inventory.coverage() != BatchCoverage::Complete || inventory.omitted_documents() > 0 {
        return Err(VerificationEligibilityError::IncompleteCoverage);
    }
    if inventory.documents().is_empty() {
        return Err(VerificationEligibilityError::EmptyInventory);
    }
    let mut digests = Vec::with_capacity(inventory.documents().len());
    for document in inventory.documents() {
        if document.status() != DocumentStatus::Complete
            || document.disposition() == Disposition::Withheld
        {
            return Err(VerificationEligibilityError::IncompleteCoverage);
        }
        let Some(digest) = document.integrity().sha256_original() else {
            return Err(VerificationEligibilityError::MissingOriginalDigest);
        };
        digests.push(digest);
    }
    Ok(digests)
}

fn validate_disposition_for_kind(
    kind: PrivateArtifactKind,
    disposition: Disposition,
) -> Result<(), ManifestError> {
    let valid = match kind {
        PrivateArtifactKind::ScanInventory => matches!(disposition, Disposition::Scanned),
        PrivateArtifactKind::ProcessedInventory => {
            matches!(disposition, Disposition::Published | Disposition::Withheld)
        }
    };
    if valid {
        Ok(())
    } else {
        Err(ManifestError::DispositionArtifactKindMismatch)
    }
}

fn validate_header_string_caps(
    engine_version: &EngineVersion,
    target_ai_system: Option<&TargetAiSystem>,
    limits: ManifestLimits,
) -> Result<(), ManifestError> {
    let cap = limits.max_decoded_string_bytes();
    if MANIFEST_SCHEMA_VERSION.len() > cap || engine_version.as_str().len() > cap {
        return Err(ManifestError::StringLimitExceeded);
    }
    if let Some(target) = target_ai_system
        && target.as_str().len() > cap
    {
        return Err(ManifestError::StringLimitExceeded);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_core::ser::{SerializeSeq, SerializeStruct};
    use serde_core::{Serialize, Serializer};

    use super::ser::{BoundedJsonSerializer, JsonSink};
    use super::{
        MAX_ARTIFACT_BYTES, MAX_DECODED_STRING_BYTES, MAX_NESTING_DEPTH, ManifestLimits,
        ManifestSerializeError,
    };

    struct CountingSink(usize);

    impl JsonSink for CountingSink {
        fn write_bytes(&mut self, bytes: &[u8]) {
            self.0 += bytes.len();
        }
    }

    struct NestedArrays(usize);

    impl Serialize for NestedArrays {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut seq = serializer.serialize_seq(Some(usize::from(self.0 > 1)))?;
            if self.0 > 1 {
                seq.serialize_element(&NestedArrays(self.0 - 1))?;
            }
            seq.end()
        }
    }

    struct RepeatedFixedStrings {
        count: usize,
        chunk: &'static str,
    }

    impl Serialize for RepeatedFixedStrings {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut seq = serializer.serialize_seq(Some(self.count))?;
            for _ in 0..self.count {
                seq.serialize_element(self.chunk)?;
            }
            seq.end()
        }
    }

    struct KeyLenStruct(&'static str);

    impl Serialize for KeyLenStruct {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut st = serializer.serialize_struct("KeyLenStruct", 1)?;
            st.serialize_field(self.0, &1u64)?;
            st.end()
        }
    }

    #[test]
    fn bounded_serializer_enforces_default_nesting_depth_16_minus_exact_plus() {
        for (depth, should_pass) in [
            (MAX_NESTING_DEPTH - 1, true),
            (MAX_NESTING_DEPTH, true),
            (MAX_NESTING_DEPTH + 1, false),
        ] {
            let mut out = Vec::new();
            let mut ser = BoundedJsonSerializer::new(&mut out, ManifestLimits::default());
            let result = NestedArrays(depth).serialize(&mut ser);
            let written = ser.bytes_written();
            if should_pass {
                assert_eq!(result, Ok(()), "depth {depth} should succeed");
                assert_eq!(written, depth * 2);
                assert_eq!(out.len(), depth * 2);
            } else {
                assert_eq!(
                    result,
                    Err(ManifestSerializeError::NestingDepthExceeded),
                    "depth {depth} should fail"
                );
            }
        }
    }

    #[test]
    fn bounded_serializer_enforces_default_64_mib_byte_cap_minus_exact_plus() {
        // Each element in RepeatedFixedStrings is 1024-byte string + 2 quotes + 1 comma = 1027 bytes
        // except the first which has no leading comma, plus '[' and ']'.
        // Use a single 1000-byte chunk so total bytes are easy to adjust to exact 64 MiB +/- 1.
        struct ExactBytesPayload {
            target_bytes: usize,
        }

        impl Serialize for ExactBytesPayload {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                // Emits ["aaa...","aaa...",...] with exact total byte length `self.target_bytes`.
                // Overhead for `[` + `]` = 2 bytes.
                const CHUNK_LEN: usize = 1000;
                const CHUNK_BYTES: [u8; CHUNK_LEN] = [b'a'; CHUNK_LEN];
                const CHUNK: &str = match core::str::from_utf8(&CHUNK_BYTES) {
                    Ok(s) => s,
                    Err(_) => panic!("valid ascii"),
                };
                let mut seq = serializer.serialize_seq(None)?;
                let mut remaining = self.target_bytes.saturating_sub(2);
                let mut first = true;
                while remaining > 0 {
                    let comma = usize::from(!first);
                    first = false;
                    // Max element with quotes and optional comma:
                    let full_elem = comma + 2 + CHUNK_LEN;
                    if remaining >= full_elem + 3 {
                        seq.serialize_element(CHUNK)?;
                        remaining -= full_elem;
                    } else {
                        let content_len = remaining.saturating_sub(comma + 2);
                        seq.serialize_element(&CHUNK[..content_len])?;
                        remaining = 0;
                    }
                }
                seq.end()
            }
        }

        for (target, expected_ok) in [
            (MAX_ARTIFACT_BYTES - 1, true),
            (MAX_ARTIFACT_BYTES, true),
            (MAX_ARTIFACT_BYTES + 1, false),
        ] {
            let mut sink = CountingSink(0);
            let mut ser = BoundedJsonSerializer::new(&mut sink, ManifestLimits::default());
            let result = ExactBytesPayload {
                target_bytes: target,
            }
            .serialize(&mut ser);
            let written = ser.bytes_written();
            if expected_ok {
                assert_eq!(result, Ok(()), "target {target} bytes should succeed");
                assert_eq!(written, target);
                assert_eq!(sink.0, target);
            } else {
                assert_eq!(
                    result,
                    Err(ManifestSerializeError::ByteLimitExceeded),
                    "target {target} bytes should fail"
                );
                assert!(sink.0 <= MAX_ARTIFACT_BYTES);
            }
        }
    }

    #[test]
    fn bounded_serializer_enforces_1024_decoded_bytes_on_keys_and_values() {
        const KEY_1023_BYTES: [u8; MAX_DECODED_STRING_BYTES - 1] =
            [b'k'; MAX_DECODED_STRING_BYTES - 1];
        const KEY_1024_BYTES: [u8; MAX_DECODED_STRING_BYTES] = [b'k'; MAX_DECODED_STRING_BYTES];
        const KEY_1025_BYTES: [u8; MAX_DECODED_STRING_BYTES + 1] =
            [b'k'; MAX_DECODED_STRING_BYTES + 1];
        const KEY_1023: &str = match core::str::from_utf8(&KEY_1023_BYTES) {
            Ok(s) => s,
            Err(_) => panic!("valid ascii"),
        };
        const KEY_1024: &str = match core::str::from_utf8(&KEY_1024_BYTES) {
            Ok(s) => s,
            Err(_) => panic!("valid ascii"),
        };
        const KEY_1025: &str = match core::str::from_utf8(&KEY_1025_BYTES) {
            Ok(s) => s,
            Err(_) => panic!("valid ascii"),
        };

        for (key, ok) in [(KEY_1023, true), (KEY_1024, true), (KEY_1025, false)] {
            let mut out = Vec::new();
            let mut ser = BoundedJsonSerializer::new(&mut out, ManifestLimits::default());
            let res = KeyLenStruct(key).serialize(&mut ser);
            assert_eq!(res.is_ok(), ok);
            if !ok {
                assert_eq!(res, Err(ManifestSerializeError::StringLimitExceeded));
            }
        }

        // Multibyte UTF-8 value: 512 'é' = 1024 bytes (passes); 512 'é' + 'a' = 1025 bytes (fails).
        let exact_utf8 = "é".repeat(512);
        assert_eq!(exact_utf8.len(), 1024);
        let over_utf8 = format!("{exact_utf8}a");
        assert_eq!(over_utf8.len(), 1025);

        let mut out = Vec::new();
        let mut ser = BoundedJsonSerializer::new(&mut out, ManifestLimits::default());
        assert_eq!(exact_utf8.serialize(&mut ser), Ok(()));

        let mut out2 = Vec::new();
        let mut ser2 = BoundedJsonSerializer::new(&mut out2, ManifestLimits::default());
        assert_eq!(
            over_utf8.serialize(&mut ser2),
            Err(ManifestSerializeError::StringLimitExceeded)
        );
    }

    #[test]
    fn bounded_serializer_escapes_control_and_quote_characters_like_serde_json()
    -> Result<(), Box<dyn std::error::Error>> {
        let sample = "a\"b\\c\x08\x0c\n\r\t\x00\x1f€";
        let mut out = Vec::new();
        let mut ser = BoundedJsonSerializer::new(&mut out, ManifestLimits::default());
        sample.serialize(&mut ser)?;
        let actual = String::from_utf8(out)?;
        let expected = serde_json::to_string(sample)?;
        assert_eq!(actual, expected);
        assert!(!actual.ends_with('\n'));
        Ok(())
    }

    #[test]
    fn bounded_serializer_stops_incrementally_without_exceeding_byte_limit() {
        // With a tiny byte cap, RepeatedFixedStrings fails immediately on the first element
        // that would cross the cap and leaves output strictly within cap.
        let mut out = Vec::new();
        let limits = ManifestLimits::default().with_max_artifact_bytes(32);
        let mut ser = BoundedJsonSerializer::new(&mut out, limits);
        let res = RepeatedFixedStrings {
            count: 100,
            chunk: "0123456789",
        }
        .serialize(&mut ser);
        assert_eq!(res, Err(ManifestSerializeError::ByteLimitExceeded));
        assert!(out.len() <= 32);
    }
}
