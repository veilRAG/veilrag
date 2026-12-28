use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use veilrag_core::manifest::{
    BatchCoverage, MAX_DOCUMENTS, ManifestDocument, ManifestFinding, ManifestFormat,
    ManifestPathError, PrivateArtifactKind, PrivateInventory, RelativeManifestPath, Sha256Digest,
    TargetAiSystem,
};
use veilrag_core::registry::BuiltinDetector;
use veilrag_extract::{
    ArtifactDestination, ArtifactOutputConfig, DocumentFormat, TraversalBudget, visit_root_paths,
};

use crate::scan::{
    self, BoundedEvidenceCollector, CollectedDocumentEvidence, ScanFailure, ScanOutcome,
};
use ScanFailure::Internal;

#[derive(PartialEq, Eq)]
pub(crate) struct ArtifactOptions {
    pub(crate) output: PathBuf,
    pub(crate) target: Option<TargetAiSystem>,
    pub(crate) redact: bool,
}

impl ArtifactOptions {
    pub(crate) fn preflight(&self, root: &Path) -> Result<ArtifactDestination, ()> {
        if !root.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            return Err(());
        }
        ArtifactDestination::preflight(&self.output, &[root], ArtifactOutputConfig::default())
            .map_err(|_| ())
    }

    pub(crate) fn publish(
        self,
        root: &Path,
        mut destination: ArtifactDestination,
    ) -> Result<ScanOutcome, ScanFailure> {
        // Plan portable paths and collisions before opening any content or
        // charging schema caps. Omitted entries never consume scanner or
        // artifact finding budgets.
        let mut planned_components = Vec::new();
        let planning_budget = TraversalBudget::default()
            .with_max_files(TraversalBudget::DEFAULT_MAX_DIRECTORY_ENTRIES);
        let (plan_counters, plan_signals) = visit_root_paths(root, planning_budget, |path| {
            planned_components.push(path.components().to_vec());
        })
        .map_err(|_| ScanFailure::InvalidRoot)?;
        if plan_signals.max_files_exceeded
            || plan_counters.files_discovered() != planned_components.len()
        {
            return Err(Internal);
        }
        let total_planned = planned_components.len();
        let planned_paths = portable_paths(planned_components.iter().map(Vec::as_slice))?;
        let mut retained: BTreeMap<Vec<OsString>, RelativeManifestPath> = BTreeMap::new();
        let mut omitted = 0usize;
        for (components, path) in planned_components.into_iter().zip(planned_paths) {
            if let Some(path) = path {
                if retained.len() >= MAX_DOCUMENTS {
                    return Err(Internal);
                }
                retained.insert(components, path);
            } else {
                omitted = omitted.checked_add(1).ok_or(Internal)?;
            }
        }
        if retained.len().checked_add(omitted).ok_or(Internal)? != total_planned {
            return Err(Internal);
        }

        let mut collector = BoundedEvidenceCollector::default();
        let mut outcome = scan::scan_root_with_evidence_filtered(
            root,
            |path| retained.contains_key(path.components()),
            &mut collector,
        )?
        .scan;
        // The traversal and scanner limits coincide with the schema limits.
        // Never publish an inventory silently clipped to either limit.
        if outcome.reasons.max_files_exceeded || outcome.reasons.result_budget_exhausted {
            return Err(Internal);
        }
        let records = collector.records().map_err(|_| Internal)?;
        if records.len() != retained.len() {
            return Err(Internal);
        }
        let mut documents = Vec::with_capacity(records.len());
        for record in records {
            let path = retained
                .get(record.relative_components())
                .ok_or(Internal)?
                .clone();
            if record.is_complete() && record.sha256().is_none() {
                outcome.reasons.missing_digest = true;
            }
            documents.push(scanned_document(record, path)?);
        }
        outcome.reasons.omitted_paths = omitted != 0;
        outcome.summary.discovered = outcome
            .summary
            .discovered
            .checked_add(omitted)
            .ok_or(Internal)?;
        outcome.summary.incomplete |= outcome.reasons.is_incomplete();
        let omitted_documents = u64::try_from(omitted).map_err(|_| Internal)?;
        let coverage = if outcome.summary.incomplete {
            BatchCoverage::Incomplete
        } else {
            BatchCoverage::Complete
        };
        let inventory = PrivateInventory::new(
            PrivateArtifactKind::ScanInventory,
            coverage,
            omitted_documents,
            self.target,
            documents,
        )
        .map_err(|_| Internal)?;
        let bytes = if self.redact {
            inventory.to_redacted_report().to_json_bytes()
        } else {
            inventory.to_json_bytes()
        }
        .map_err(|_| Internal)?;
        destination
            .stage_and_publish(&bytes)
            .map_err(|_| Internal)?;
        Ok(outcome)
    }
}

// Keep the full set of folded identities until all ancestors have been checked.
// Removing a collision early could leave a third alias or descendant in the batch.
pub(crate) fn portable_paths<'a>(
    entries: impl Iterator<Item = &'a [OsString]>,
) -> Result<Vec<Option<RelativeManifestPath>>, ScanFailure> {
    let mut paths = Vec::new();
    let mut identities = BTreeMap::new();
    for components in entries {
        let Some(parts) = components
            .iter()
            .map(|part| part.to_str())
            .collect::<Option<Vec<_>>>()
        else {
            paths.push(None);
            continue;
        };
        match RelativeManifestPath::from_components(parts) {
            Ok(path) => {
                let key = path.as_str().to_ascii_lowercase();
                if let Some(previous) = identities.insert(key, paths.len()) {
                    paths[previous] = None;
                    paths.push(None);
                } else {
                    paths.push(Some(path));
                }
            }
            Err(ManifestPathError::ExceedsMaxStringBytes) => return Err(Internal),
            Err(_) => paths.push(None),
        }
    }
    for (key, &index) in &identities {
        for (end, _) in key.match_indices('/') {
            if let Some(&ancestor) = identities.get(&key[..end]) {
                paths[ancestor] = None;
                paths[index] = None;
            }
        }
    }
    Ok(paths)
}

pub(crate) fn manifest_format(format: Option<DocumentFormat>) -> ManifestFormat {
    match format {
        Some(DocumentFormat::Text) => ManifestFormat::Txt,
        Some(DocumentFormat::Markdown) => ManifestFormat::Md,
        Some(DocumentFormat::Csv) => ManifestFormat::Csv,
        Some(DocumentFormat::Json) => ManifestFormat::Json,
        Some(DocumentFormat::Dotenv) => ManifestFormat::Env,
        None => ManifestFormat::Unsupported,
    }
}

pub(crate) fn manifest_findings(
    findings: &[crate::scan::evidence::DocumentFinding],
) -> Result<Vec<ManifestFinding>, ScanFailure> {
    findings
        .iter()
        .map(|finding| {
            let detector = BuiltinDetector::from_id(finding.detector_id()).ok_or(Internal)?;
            ManifestFinding::new(detector, finding.start() as u64, finding.end() as u64)
                .map_err(|_| Internal)
        })
        .collect()
}

fn scanned_document(
    record: &CollectedDocumentEvidence,
    path: RelativeManifestPath,
) -> Result<ManifestDocument, ScanFailure> {
    let format = manifest_format(record.format());
    let findings = manifest_findings(record.findings())?;
    let size = record.bytes_read() as u64;
    let digest = record.sha256().map(Sha256Digest::from_bytes);
    match (record.is_complete(), digest) {
        (true, Some(hash)) => {
            ManifestDocument::scanned_complete(path, format, size, hash, findings)
        }
        _ => ManifestDocument::scanned_incomplete(path, format, size, digest, findings),
    }
    .map_err(|_| Internal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omit_every_conflicting_identity_even_with_multiple_ancestors() -> Result<(), ScanFailure> {
        let names = [
            "A", "a", "a/B", "A/b/c", "A/c", "D", "d", "d", "ok/x", "ok/x1", "aux.txt",
        ];
        let components = names.map(|s| s.split('/').map(OsString::from).collect::<Vec<_>>());
        let paths = portable_paths(components.iter().map(Vec::as_slice))?;
        let retained: Vec<_> = paths
            .iter()
            .flatten()
            .map(RelativeManifestPath::as_str)
            .collect();
        assert_eq!(retained, ["ok/x", "ok/x1"]);
        Ok(())
    }

    #[test]
    fn distinguish_schema_overflow_from_unsafe_components() -> Result<(), ScanFailure> {
        let mut parts = vec![OsString::from("a".repeat(204)); 5];
        let check = |parts: &[OsString]| portable_paths(std::iter::once(parts));
        assert!(check(&parts)?[0].is_some());
        parts[0].push("b");
        assert_eq!(check(&parts), Err(Internal));
        parts.push("NUL".into());
        assert_eq!(check(&parts)?, [None]);
        assert_eq!(check(&vec![OsString::from("a"); 33])?, [None]);
        Ok(())
    }
}
