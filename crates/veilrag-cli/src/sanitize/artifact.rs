use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::Path;

use veilrag_core::IncompleteReason;
use veilrag_core::manifest::{
    BatchCoverage, MAX_DOCUMENTS, ManifestDocument, PrivateArtifactKind, PrivateInventoryBuilder,
    ProcessedName, RelativeManifestPath, Sha256Digest,
};
use veilrag_extract::{
    ArtifactDestination, RelativeDocumentPath, TraversalBudget, visit_root_paths,
};

use super::evidence::{
    SanitizeBatchSummary, SanitizeDiscoveryPlan, SanitizeDocumentEvidence, SanitizeObserver,
    SanitizeObserverError, SanitizeObserverError::Internal,
};
use crate::manifest::{ArtifactOptions, manifest_findings, manifest_format, portable_paths};

type PlannedEntry = (Vec<OsString>, RelativeManifestPath);

pub(super) struct Inventory {
    destination: ArtifactDestination,
    redact: bool,
    remaining: std::vec::IntoIter<PlannedEntry>,
    current: Option<RelativeManifestPath>,
    builder: Option<PrivateInventoryBuilder>,
    discovery_incomplete: bool,
    omitted: usize,
    retained_keys: BTreeSet<Vec<OsString>>,
}

impl Inventory {
    pub(super) fn prepare(
        root: &Path,
        budget: TraversalBudget,
        options: ArtifactOptions,
        destination: ArtifactDestination,
    ) -> Result<Self, SanitizeObserverError> {
        // Discover identities only. Reading contents here would break the one-open
        // contract, and streaming copies before discovery could publish an alias.
        // Planning is bounded by the traversal entry cap and opens no content;
        // execution later filters to retained identities before opening anything.
        let planning_budget = budget.with_max_files(TraversalBudget::DEFAULT_MAX_DIRECTORY_ENTRIES);
        let mut entries = Vec::new();
        let (plan_counters, plan_signals) = visit_root_paths(root, planning_budget, |path| {
            entries.push(path.components().to_vec())
        })
        .map_err(|_| Internal)?;
        if plan_signals.max_files_exceeded {
            return Err(SanitizeObserverError::CapacityExceeded);
        }
        if plan_counters.files_discovered() != entries.len() {
            return Err(Internal);
        }
        let total_planned = entries.len();
        let paths = portable_paths(entries.iter().map(Vec::as_slice)).map_err(|_| Internal)?;
        let mut omitted = 0usize;
        let mut retained_entries = Vec::new();
        let mut retained_keys = BTreeSet::new();
        for (components, path) in entries.into_iter().zip(paths) {
            match path {
                Some(path) => {
                    if retained_entries.len() >= MAX_DOCUMENTS {
                        return Err(SanitizeObserverError::CapacityExceeded);
                    }
                    retained_keys.insert(components.clone());
                    retained_entries.push((components, path));
                }
                None => {
                    omitted = omitted.checked_add(1).ok_or(Internal)?;
                }
            }
        }
        if retained_entries
            .len()
            .checked_add(omitted)
            .ok_or(Internal)?
            != total_planned
        {
            return Err(Internal);
        }
        let omitted_documents = u64::try_from(omitted).map_err(|_| Internal)?;
        let builder = PrivateInventoryBuilder::new(PrivateArtifactKind::ProcessedInventory)
            .with_target_ai_system(options.target)
            .with_omitted_documents(omitted_documents);
        Ok(Self {
            destination,
            redact: options.redact,
            remaining: retained_entries.into_iter(),
            current: None,
            builder: Some(builder),
            discovery_incomplete: plan_signals.is_incomplete() || omitted > 0,
            omitted,
            retained_keys,
        })
    }
}

impl SanitizeObserver for Inventory {
    fn discovery_plan(&self) -> SanitizeDiscoveryPlan {
        SanitizeDiscoveryPlan::filtered(
            self.retained_keys.clone(),
            self.omitted,
            self.discovery_incomplete,
        )
    }

    fn before_document(
        &mut self,
        path: RelativeDocumentPath<'_>,
    ) -> Result<bool, SanitizeObserverError> {
        let Some((expected, planned)) = self.remaining.next() else {
            self.builder = None;
            return Err(Internal);
        };
        if expected != path.components() {
            self.builder = None;
            return Err(Internal);
        }
        self.current = Some(planned);
        Ok(true)
    }

    fn on_document(
        &mut self,
        evidence: &SanitizeDocumentEvidence<'_>,
    ) -> Result<(), SanitizeObserverError> {
        // Take the builder so a rejected record can never yield a clipped artifact.
        let mut builder = self.builder.take().ok_or(Internal)?;
        let path = self.current.take().ok_or(Internal)?;
        let document = processed_document(path, evidence)?;
        builder.push_document(document).map_err(|_| Internal)?;
        self.builder = Some(builder);
        Ok(())
    }

    fn on_batch_complete(
        &mut self,
        summary: &SanitizeBatchSummary,
    ) -> Result<(), SanitizeObserverError> {
        if self.current.is_some()
            || (!summary.incomplete && (self.discovery_incomplete || self.remaining.len() != 0))
        {
            return Err(Internal);
        }
        let coverage = if summary.incomplete {
            BatchCoverage::Incomplete
        } else {
            BatchCoverage::Complete
        };
        let inventory = self
            .builder
            .take()
            .ok_or(Internal)?
            .with_coverage(coverage)
            .build()
            .map_err(|_| Internal)?;
        let bytes = if self.redact {
            inventory.to_redacted_report().to_json_bytes()
        } else {
            inventory.to_json_bytes()
        }
        .map_err(|_| Internal)?;
        self.destination
            .stage_and_publish(&bytes)
            .map_err(|_| Internal)?;
        Ok(())
    }
}

fn processed_document(
    path: RelativeManifestPath,
    evidence: &SanitizeDocumentEvidence<'_>,
) -> Result<ManifestDocument, SanitizeObserverError> {
    let format = manifest_format(evidence.format());
    let size = evidence.bytes_read() as u64;
    let original = evidence.original_sha256().map(Sha256Digest::from_bytes);
    if evidence.source_budget_stop() == Some(IncompleteReason::ResultBudgetExhausted) {
        return Err(SanitizeObserverError::CapacityExceeded);
    }
    let findings = manifest_findings(evidence.original_findings()).map_err(|_| Internal)?;
    match evidence.published_copy() {
        Some(copy) => ManifestDocument::published(
            path,
            ProcessedName::parse(copy.neutral_name()).map_err(|_| Internal)?,
            format,
            size,
            original.ok_or(Internal)?,
            Sha256Digest::from_bytes(*copy.receipt().sha256()),
            findings,
            evidence.requires_advisory_review(),
        ),
        None => ManifestDocument::withheld(
            path,
            format,
            size,
            original,
            evidence.withhold_reason().ok_or(Internal)?,
            findings,
        ),
    }
    .map_err(|_| Internal)
}
