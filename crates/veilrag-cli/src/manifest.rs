use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use veilrag_core::manifest::{
    BatchCoverage, ManifestDocument, ManifestFinding, ManifestFormat, ManifestPathError,
    PrivateArtifactKind, PrivateInventory, RelativeManifestPath, Sha256Digest, TargetAiSystem,
};
use veilrag_core::registry::BuiltinDetector;
use veilrag_extract::{ArtifactDestination, ArtifactOutputConfig, DocumentFormat};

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
        let mut collector = BoundedEvidenceCollector::default();
        let mut outcome = scan::scan_root_with_evidence(root, &mut collector)?.scan;
        // The traversal and scanner limits coincide with the schema limits.
        // Never publish an inventory silently clipped to either limit.
        if outcome.reasons.max_files_exceeded || outcome.reasons.result_budget_exhausted {
            return Err(Internal);
        }
        let records = collector.records().map_err(|_| Internal)?;
        let paths = portable_paths(records.iter().map(|record| record.relative_components()))?;
        let mut documents = Vec::with_capacity(records.len());
        for (record, path) in records.iter().zip(paths) {
            if let Some(path) = path {
                if record.is_complete() && record.sha256().is_none() {
                    outcome.reasons.missing_digest = true;
                }
                documents.push(scanned_document(record, path)?);
            }
        }
        let omitted = records.len() - documents.len();
        outcome.reasons.omitted_paths = omitted != 0;
        outcome.summary.incomplete |= outcome.reasons.is_incomplete();
        let coverage = if outcome.summary.incomplete {
            BatchCoverage::Incomplete
        } else {
            BatchCoverage::Complete
        };
        let inventory = PrivateInventory::new(
            PrivateArtifactKind::ScanInventory,
            coverage,
            omitted as u64,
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
