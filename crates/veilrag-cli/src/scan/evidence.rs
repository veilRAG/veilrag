use core::fmt;
use std::ffi::OsString;
use std::ops::Range;
use std::path::PathBuf;

use veilrag_core::policy::is_advisory;
use veilrag_core::registry::is_builtin;
use veilrag_core::{DetectorId, Severity, Span};
use veilrag_extract::{
    DocumentFormat, DocumentVisit, EvidenceTraversalSummary, ReadConsistency, RelativeDocumentPath,
};

use super::{IncompleteReasons, ScanFailure, ScanOutcome};

/// Coverage status for scanning a single document, kept separate from raw
/// original-byte read consistency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DocumentScanStatus {
    /// The document was completely read, decoded, parsed and scanned within
    /// every configured budget.
    Complete,
    /// Document scan coverage is incomplete; see fixed reasons.
    Incomplete,
}

impl DocumentScanStatus {
    #[allow(dead_code)]
    pub(crate) const fn is_complete(self) -> bool {
        matches!(self, Self::Complete)
    }

    pub(crate) const fn is_incomplete(self) -> bool {
        matches!(self, Self::Incomplete)
    }
}

/// One validated finding mapped to an original half-open UTF-8 byte range.
///
/// Ordering matches `veilrag_core::Finding`: `(span, detector_id, severity)`.
/// `Debug` contains only detector metadata and byte offsets, never raw text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct DocumentFinding {
    span: Span,
    detector_id: DetectorId,
    severity: Severity,
}

impl DocumentFinding {
    pub(crate) const fn new(detector_id: DetectorId, span: Span, severity: Severity) -> Self {
        Self {
            span,
            detector_id,
            severity,
        }
    }

    pub(crate) const fn detector_id(self) -> DetectorId {
        self.detector_id
    }

    #[allow(dead_code)]
    pub(crate) const fn span(self) -> Span {
        self.span
    }

    #[allow(dead_code)]
    pub(crate) const fn start(self) -> usize {
        self.span.start()
    }

    #[allow(dead_code)]
    pub(crate) const fn end(self) -> usize {
        self.span.end()
    }

    #[allow(dead_code)]
    pub(crate) const fn range(self) -> Range<usize> {
        self.span.as_range()
    }

    pub(crate) const fn severity(self) -> Severity {
        self.severity
    }
}

/// Original-byte source evidence delivered by T12.1 traversal, kept separate
/// from per-document scan coverage.
///
/// `sha256()` is `Some` if and only if `read_consistency()` is
/// [`ReadConsistency::Consistent`]. `Debug` omits path components, file content
/// and digest bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct SourceEvidence<'a> {
    relative_path: RelativeDocumentPath<'a>,
    format: Option<DocumentFormat>,
    bytes_read: usize,
    read_consistency: ReadConsistency,
    sha256: Option<[u8; 32]>,
}

#[allow(dead_code)]
impl<'a> SourceEvidence<'a> {
    pub(crate) fn new(
        relative_path: RelativeDocumentPath<'a>,
        format: Option<DocumentFormat>,
        bytes_read: usize,
        read_consistency: ReadConsistency,
        sha256: Option<[u8; 32]>,
    ) -> Result<Self, ScanFailure> {
        if read_consistency.is_consistent() != sha256.is_some() {
            return Err(ScanFailure::Internal);
        }
        Ok(Self {
            relative_path,
            format,
            bytes_read,
            read_consistency,
            sha256,
        })
    }

    pub(crate) fn from_visit(visit: &DocumentVisit<'a>) -> Result<Self, ScanFailure> {
        Self::new(
            visit.relative_path(),
            visit.format(),
            visit.bytes_read(),
            visit.read_consistency(),
            visit.sha256(),
        )
    }

    pub(crate) const fn relative_path(&self) -> RelativeDocumentPath<'a> {
        self.relative_path
    }

    pub(crate) const fn format(&self) -> Option<DocumentFormat> {
        self.format
    }

    pub(crate) const fn bytes_read(&self) -> usize {
        self.bytes_read
    }

    pub(crate) const fn read_consistency(&self) -> ReadConsistency {
        self.read_consistency
    }

    pub(crate) const fn sha256(&self) -> Option<[u8; 32]> {
        self.sha256
    }

    pub(crate) const fn is_consistent(&self) -> bool {
        self.read_consistency.is_consistent() && self.sha256.is_some()
    }
}

impl fmt::Debug for SourceEvidence<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SourceEvidence")
            .field("relative_path", &self.relative_path)
            .field("format", &self.format)
            .field("bytes_read", &self.bytes_read)
            .field("read_consistency", &self.read_consistency)
            .field("has_sha256", &self.sha256.is_some())
            .finish()
    }
}

/// Per-document scan evidence delivered to a bounded consumer before batch
/// aggregation.
///
/// Read consistency (`source().read_consistency()`) and scan coverage
/// (`status()`, `reasons()`) are intentionally separate:
/// - A document may have consistent raw bytes (`ReadConsistency::Consistent`
///   with a SHA-256 digest) while scan coverage is `Incomplete` (for example
///   invalid UTF-8, a malformed structured tail or scanner budget exhaustion).
/// - On platforms without reliable file identity, raw read consistency is
///   `ReadConsistency::PlatformIdentityUnavailable` (with no digest) while
///   scan coverage can still be `Complete`.
///
/// `Debug` omits raw content, path components and digest bytes.
#[derive(PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct DocumentScanEvidence<'a> {
    source: SourceEvidence<'a>,
    status: DocumentScanStatus,
    reasons: IncompleteReasons,
    findings: Vec<DocumentFinding>,
    max_severity: Option<Severity>,
    requires_advisory_review: bool,
    candidates_evaluated: usize,
}

#[allow(dead_code)]
impl<'a> DocumentScanEvidence<'a> {
    pub(crate) fn new(
        source: SourceEvidence<'a>,
        status: DocumentScanStatus,
        reasons: IncompleteReasons,
        findings: Vec<DocumentFinding>,
        candidates_evaluated: usize,
    ) -> Result<Self, ScanFailure> {
        let expected_status = if reasons.is_incomplete() {
            DocumentScanStatus::Incomplete
        } else {
            DocumentScanStatus::Complete
        };
        if status != expected_status {
            return Err(ScanFailure::Internal);
        }
        if findings
            .iter()
            .any(|finding| !is_builtin(finding.detector_id()))
        {
            return Err(ScanFailure::Internal);
        }
        let max_severity = findings.iter().map(|finding| finding.severity()).max();
        let requires_advisory_review = findings
            .iter()
            .any(|finding| is_advisory(finding.detector_id()));
        Ok(Self {
            source,
            status,
            reasons,
            findings,
            max_severity,
            requires_advisory_review,
            candidates_evaluated,
        })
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

    pub(crate) const fn sha256(&self) -> Option<[u8; 32]> {
        self.source.sha256()
    }

    pub(crate) const fn status(&self) -> DocumentScanStatus {
        self.status
    }

    pub(crate) const fn is_complete(&self) -> bool {
        self.status.is_complete()
    }

    pub(crate) const fn is_incomplete(&self) -> bool {
        self.status.is_incomplete()
    }

    pub(crate) const fn reasons(&self) -> IncompleteReasons {
        self.reasons
    }

    pub(crate) fn warning_labels(&self) -> impl Iterator<Item = &'static str> {
        self.reasons.warnings()
    }

    pub(crate) fn findings(&self) -> &[DocumentFinding] {
        &self.findings
    }

    pub(crate) const fn max_severity(&self) -> Option<Severity> {
        self.max_severity
    }

    pub(crate) const fn requires_advisory_review(&self) -> bool {
        self.requires_advisory_review
    }

    pub(crate) const fn candidates_evaluated(&self) -> usize {
        self.candidates_evaluated
    }
}

impl fmt::Debug for DocumentScanEvidence<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DocumentScanEvidence")
            .field("source", &self.source)
            .field("status", &self.status)
            .field("reasons", &self.reasons)
            .field("finding_count", &self.findings.len())
            .field("max_severity", &self.max_severity)
            .field("requires_advisory_review", &self.requires_advisory_review)
            .field("candidates_evaluated", &self.candidates_evaluated)
            .finish()
    }
}

/// Privacy-safe error returned by a bounded document evidence consumer.
///
/// Any consumer failure aborts evidence delivery and maps to
/// [`ScanFailure::Internal`] (CLI exit status 4) without advertising
/// successful evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum ConsumerError {
    /// The consumer's explicit document or finding retention bound was exceeded.
    CapacityExceeded,
    /// The consumer encountered an internal or output failure.
    Internal,
}

impl fmt::Display for ConsumerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CapacityExceeded => {
                formatter.write_str("document evidence consumer capacity exceeded")
            }
            Self::Internal => formatter.write_str("document evidence consumer failed"),
        }
    }
}

impl std::error::Error for ConsumerError {}

/// Bounded per-document consumer notified before each document is aggregated
/// into batch totals.
#[allow(dead_code)]
pub(crate) trait DocumentEvidenceConsumer {
    /// Consumes one document's scan evidence before aggregation.
    ///
    /// Returning `Err(_)` aborts evidence scanning with
    /// [`ScanFailure::Internal`] (exit status 4), skips aggregation of this
    /// document and prevents delivery of any subsequent document.
    fn consume(&mut self, evidence: &DocumentScanEvidence<'_>) -> Result<(), ConsumerError>;
}

impl<F> DocumentEvidenceConsumer for F
where
    F: FnMut(&DocumentScanEvidence<'_>) -> Result<(), ConsumerError>,
{
    fn consume(&mut self, evidence: &DocumentScanEvidence<'_>) -> Result<(), ConsumerError> {
        self(evidence)
    }
}

/// Retention bounds for [`BoundedEvidenceCollector`], matching the v0.2.0
/// inventory caps by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct EvidenceLimits {
    max_documents: usize,
    max_total_findings: usize,
}

#[allow(dead_code)]
impl EvidenceLimits {
    /// Default maximum number of documents retained per batch (v0.2.0 contract).
    pub(crate) const DEFAULT_MAX_DOCUMENTS: usize = 10_000;
    /// Default maximum total findings retained across a batch (v0.2.0 contract).
    pub(crate) const DEFAULT_MAX_TOTAL_FINDINGS: usize = 100_000;

    pub(crate) const fn new(max_documents: usize, max_total_findings: usize) -> Self {
        Self {
            max_documents,
            max_total_findings,
        }
    }

    pub(crate) const fn max_documents(self) -> usize {
        self.max_documents
    }

    pub(crate) const fn max_total_findings(self) -> usize {
        self.max_total_findings
    }
}

impl Default for EvidenceLimits {
    fn default() -> Self {
        Self::new(
            Self::DEFAULT_MAX_DOCUMENTS,
            Self::DEFAULT_MAX_TOTAL_FINDINGS,
        )
    }
}

/// Owned per-document evidence snapshot retained by [`BoundedEvidenceCollector`].
///
/// Stores lossless native relative path components without lossy UTF-8
/// conversion. `Debug` omits path components, content and digest bytes.
#[derive(Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct CollectedDocumentEvidence {
    relative_components: Vec<OsString>,
    format: Option<DocumentFormat>,
    bytes_read: usize,
    read_consistency: ReadConsistency,
    sha256: Option<[u8; 32]>,
    status: DocumentScanStatus,
    reasons: IncompleteReasons,
    findings: Vec<DocumentFinding>,
    max_severity: Option<Severity>,
    requires_advisory_review: bool,
    candidates_evaluated: usize,
}

#[allow(dead_code)]
impl CollectedDocumentEvidence {
    pub(crate) fn from_borrowed(evidence: &DocumentScanEvidence<'_>) -> Self {
        Self {
            relative_components: evidence.relative_path().components().to_vec(),
            format: evidence.format(),
            bytes_read: evidence.bytes_read(),
            read_consistency: evidence.read_consistency(),
            sha256: evidence.sha256(),
            status: evidence.status(),
            reasons: evidence.reasons(),
            findings: evidence.findings().to_vec(),
            max_severity: evidence.max_severity(),
            requires_advisory_review: evidence.requires_advisory_review(),
            candidates_evaluated: evidence.candidates_evaluated(),
        }
    }

    pub(crate) fn relative_components(&self) -> &[OsString] {
        &self.relative_components
    }

    pub(crate) fn relative_path_buf(&self) -> PathBuf {
        let mut path = PathBuf::new();
        for component in &self.relative_components {
            path.push(component);
        }
        path
    }

    pub(crate) fn is_utf8_path(&self) -> bool {
        self.relative_components
            .iter()
            .all(|component| component.to_str().is_some())
    }

    pub(crate) const fn format(&self) -> Option<DocumentFormat> {
        self.format
    }

    pub(crate) const fn bytes_read(&self) -> usize {
        self.bytes_read
    }

    pub(crate) const fn read_consistency(&self) -> ReadConsistency {
        self.read_consistency
    }

    pub(crate) const fn sha256(&self) -> Option<[u8; 32]> {
        self.sha256
    }

    pub(crate) const fn status(&self) -> DocumentScanStatus {
        self.status
    }

    pub(crate) const fn is_complete(&self) -> bool {
        self.status.is_complete()
    }

    pub(crate) const fn is_incomplete(&self) -> bool {
        self.status.is_incomplete()
    }

    pub(crate) const fn reasons(&self) -> IncompleteReasons {
        self.reasons
    }

    pub(crate) fn findings(&self) -> &[DocumentFinding] {
        &self.findings
    }

    pub(crate) const fn max_severity(&self) -> Option<Severity> {
        self.max_severity
    }

    pub(crate) const fn requires_advisory_review(&self) -> bool {
        self.requires_advisory_review
    }

    pub(crate) const fn candidates_evaluated(&self) -> usize {
        self.candidates_evaluated
    }
}

impl fmt::Debug for CollectedDocumentEvidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollectedDocumentEvidence")
            .field("relative_path_components", &self.relative_components.len())
            .field("is_utf8", &self.is_utf8_path())
            .field("format", &self.format)
            .field("bytes_read", &self.bytes_read)
            .field("read_consistency", &self.read_consistency)
            .field("has_sha256", &self.sha256.is_some())
            .field("status", &self.status)
            .field("reasons", &self.reasons)
            .field("finding_count", &self.findings.len())
            .field("max_severity", &self.max_severity)
            .field("requires_advisory_review", &self.requires_advisory_review)
            .field("candidates_evaluated", &self.candidates_evaluated)
            .finish()
    }
}

/// Bounded in-memory collector implementing [`DocumentEvidenceConsumer`].
///
/// If a retention bound is exceeded, the collector clears any previously
/// collected records and latches [`ConsumerError::CapacityExceeded`] so a
/// caller can never read partial evidence as successful.
#[derive(Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct BoundedEvidenceCollector {
    limits: EvidenceLimits,
    records: Vec<CollectedDocumentEvidence>,
    total_findings: usize,
    failed: Option<ConsumerError>,
}

#[allow(dead_code)]
impl BoundedEvidenceCollector {
    pub(crate) const fn new(limits: EvidenceLimits) -> Self {
        Self {
            limits,
            records: Vec::new(),
            total_findings: 0,
            failed: None,
        }
    }

    pub(crate) const fn limits(&self) -> EvidenceLimits {
        self.limits
    }

    pub(crate) const fn total_findings(&self) -> usize {
        self.total_findings
    }

    pub(crate) const fn has_failed(&self) -> bool {
        self.failed.is_some()
    }

    pub(crate) fn records(&self) -> Result<&[CollectedDocumentEvidence], ConsumerError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        Ok(&self.records)
    }

    pub(crate) fn into_records(self) -> Result<Vec<CollectedDocumentEvidence>, ConsumerError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        Ok(self.records)
    }

    fn fail(&mut self, error: ConsumerError) -> ConsumerError {
        self.records.clear();
        self.total_findings = 0;
        self.failed = Some(error);
        error
    }
}

impl Default for BoundedEvidenceCollector {
    fn default() -> Self {
        Self::new(EvidenceLimits::default())
    }
}

impl DocumentEvidenceConsumer for BoundedEvidenceCollector {
    fn consume(&mut self, evidence: &DocumentScanEvidence<'_>) -> Result<(), ConsumerError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        if self.records.len() >= self.limits.max_documents {
            return Err(self.fail(ConsumerError::CapacityExceeded));
        }
        let Some(next_findings) = self.total_findings.checked_add(evidence.findings().len()) else {
            return Err(self.fail(ConsumerError::CapacityExceeded));
        };
        if next_findings > self.limits.max_total_findings {
            return Err(self.fail(ConsumerError::CapacityExceeded));
        }
        self.records
            .push(CollectedDocumentEvidence::from_borrowed(evidence));
        self.total_findings = next_findings;
        Ok(())
    }
}

impl fmt::Debug for BoundedEvidenceCollector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BoundedEvidenceCollector")
            .field("limits", &self.limits)
            .field("documents_collected", &self.records.len())
            .field("findings_collected", &self.total_findings)
            .field("failed", &self.failed)
            .finish()
    }
}

/// Reconciled batch scan outcome paired with T12.1 original-byte evidence
/// traversal totals.
///
/// `scan` holds legacy-compatible scan coverage totals, warnings and threshold
/// state (separate from [`ReadConsistency::PlatformIdentityUnavailable`]).
/// `traversal` holds reconciled T12.1 read-consistency counts separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct EvidenceScanOutcome {
    pub(crate) scan: ScanOutcome,
    pub(crate) traversal: EvidenceTraversalSummary,
}

#[allow(dead_code)]
impl EvidenceScanOutcome {
    pub(crate) const fn scan(&self) -> &ScanOutcome {
        &self.scan
    }

    pub(crate) const fn traversal(&self) -> &EvidenceTraversalSummary {
        &self.traversal
    }

    pub(crate) const fn is_scan_complete(&self) -> bool {
        !self.scan.summary.incomplete
    }

    pub(crate) const fn is_source_evidence_complete(&self) -> bool {
        self.traversal.is_complete()
    }

    pub(crate) fn meets_threshold(&self, threshold: Option<Severity>) -> bool {
        self.scan.meets_threshold(threshold)
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::fs;
    use std::io::ErrorKind;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use veilrag_core::registry::BuiltinDetector;
    use veilrag_core::{
        Detector, DetectorId, ScanBudget, ScanContext, ScanStop, Scanner, Severity, Span,
    };
    use veilrag_extract::{
        DocumentFormat, ExtractionConfig, ExtractionOutcome, InconsistencyReason, ReadConsistency,
        TraversalBudget, UnreadableReason, platform_file_identity_supported,
        visit_root_with_evidence,
    };

    use super::{
        BoundedEvidenceCollector, ConsumerError, DocumentEvidenceConsumer, DocumentFinding,
        DocumentScanEvidence, DocumentScanStatus, EvidenceLimits, SourceEvidence,
    };
    use crate::scan::{
        BatchAccumulator, IncompleteReasons, ScanFailure, ScanOutcome, Summary, build_scanner,
        process_document_visit, scan_root, scan_root_with_evidence,
        scan_root_with_evidence_and_scanner, scan_root_with_scanner, scan_status,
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
                "veilrag-evidence-unit-{label}-{}-{id}",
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

    fn hex_to_digest(hex: &str) -> Result<[u8; 32], Box<dyn Error>> {
        if hex.len() != 64 {
            return Err("expected 64-character SHA-256 hex digest".into());
        }
        let mut out = [0u8; 32];
        for (index, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)?;
        }
        Ok(out)
    }

    fn digest_to_hex(digest: [u8; 32]) -> String {
        let mut out = String::with_capacity(64);
        for byte in digest {
            use core::fmt::Write as _;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    fn assert_expected_consistency(
        consistency: ReadConsistency,
        sha256: Option<[u8; 32]>,
        expected_hex: Option<&str>,
    ) -> Result<(), Box<dyn Error>> {
        if platform_file_identity_supported() {
            assert_eq!(consistency, ReadConsistency::Consistent);
            let digest = sha256.ok_or("expected SHA-256 digest on supported platform")?;
            if let Some(expected_hex) = expected_hex {
                assert_eq!(digest, hex_to_digest(expected_hex)?);
            }
        } else {
            assert_eq!(consistency, ReadConsistency::PlatformIdentityUnavailable);
            assert_eq!(sha256, None);
        }
        Ok(())
    }

    #[test]
    fn t12_2_escaped_text_and_multibyte_exact_original_byte_spans_across_formats()
    -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("escaped-spans")?;

        // 1. Plain text with multibyte UTF-8 and CRLF.
        let txt_source = "Caf\u{00E9} \u{20AC}\r\n12345678Z\r\n";
        // "Caf" (3) + "é" (2) + " " (1) + "€" (3) + "\r\n" (2) = 11..20
        tree.write("01_plain.txt", txt_source.as_bytes())?;

        // 2. Markdown with fenced block and multibyte prefix.
        let md_source = "# T\u{00ED}tulo\n\n```\n00123456S\n```\n";
        let md_start = md_source
            .find("00123456S")
            .ok_or("missing md fixture token")?;
        tree.write("02_doc.md", md_source.as_bytes())?;

        // 3. JSON with Unicode-escaped DNI and multibyte prefix inside string.
        let escaped_dni = r"\u0031\u0032\u0033\u0034\u0035\u0036\u0037\u0038\u005A";
        let json_source = format!("{{\"note\":\"Caf\\u00E9 {escaped_dni}\",\"id\":\"00000000T\"}}");
        let json_escaped_start = json_source
            .find(escaped_dni)
            .ok_or("missing escaped json token")?;
        let json_plain_start = json_source
            .find("00000000T")
            .ok_or("missing plain json token")?;
        tree.write("03_escaped.json", json_source.as_bytes())?;

        // 4. CSV with doubled quotes and multiline CRLF cell.
        let csv_source = "col1,col2\r\n\"note \"\"12345678Z\"\"\r\n00123456S\",ok\r\n";
        let csv_dni1_start = csv_source.find("12345678Z").ok_or("missing csv dni 1")?;
        let csv_dni2_start = csv_source.find("00123456S").ok_or("missing csv dni 2")?;
        tree.write("04_quoted.csv", csv_source.as_bytes())?;

        // 5. Dotenv with double-quoted escape and single-quoted literal.
        let env_source = "FIRST=\"line\\n12345678Z\"\nSECOND='00123456S'\n";
        let env_dni1_start = env_source.find("12345678Z").ok_or("missing env dni 1")?;
        let env_dni2_start = env_source.find("00123456S").ok_or("missing env dni 2")?;
        tree.write("05_vars.env", env_source.as_bytes())?;

        let mut collector = BoundedEvidenceCollector::default();
        let outcome = scan_root_with_evidence(tree.path(), &mut collector)?;
        let legacy = scan_root(tree.path())?;
        assert_eq!(outcome.scan, legacy);
        assert!(outcome.is_scan_complete());
        assert_eq!(outcome.scan.summary.discovered, 5);
        assert_eq!(outcome.scan.summary.analyzed, 5);
        assert_eq!(outcome.scan.summary.detector_count(BuiltinDetector::Dni), 8);
        assert_eq!(outcome.scan.summary.total_findings(), 8);

        let records = collector.records()?;
        assert_eq!(records.len(), 5);

        // Check 01_plain.txt
        assert_eq!(
            records[0].relative_path_buf(),
            PathBuf::from("01_plain.txt")
        );
        assert_eq!(records[0].format(), Some(DocumentFormat::Text));
        assert!(records[0].is_complete());
        assert_expected_consistency(records[0].read_consistency(), records[0].sha256(), None)?;
        assert_eq!(records[0].findings().len(), 1);
        assert_eq!(records[0].findings()[0].detector_id().as_str(), "dni");
        assert_eq!(records[0].findings()[0].severity(), Severity::High);
        assert_eq!(records[0].findings()[0].range(), 11..20);
        assert_eq!(&txt_source[records[0].findings()[0].range()], "12345678Z");

        // Check 02_doc.md
        assert_eq!(records[1].format(), Some(DocumentFormat::Markdown));
        assert!(records[1].is_complete());
        assert_eq!(records[1].findings().len(), 1);
        assert_eq!(records[1].findings()[0].range(), md_start..md_start + 9);
        assert_eq!(&md_source[records[1].findings()[0].range()], "00123456S");

        // Check 03_escaped.json
        assert_eq!(records[2].format(), Some(DocumentFormat::Json));
        assert!(records[2].is_complete());
        assert_eq!(records[2].findings().len(), 2);
        assert_eq!(
            records[2].findings()[0].range(),
            json_escaped_start..json_escaped_start + escaped_dni.len()
        );
        assert_eq!(&json_source[records[2].findings()[0].range()], escaped_dni);
        assert_eq!(
            records[2].findings()[1].range(),
            json_plain_start..json_plain_start + 9
        );
        assert_eq!(&json_source[records[2].findings()[1].range()], "00000000T");

        // Check 04_quoted.csv
        assert_eq!(records[3].format(), Some(DocumentFormat::Csv));
        assert!(records[3].is_complete());
        assert_eq!(records[3].findings().len(), 2);
        assert_eq!(
            records[3].findings()[0].range(),
            csv_dni1_start..csv_dni1_start + 9
        );
        assert_eq!(
            records[3].findings()[1].range(),
            csv_dni2_start..csv_dni2_start + 9
        );

        // Check 05_vars.env
        assert_eq!(records[4].format(), Some(DocumentFormat::Dotenv));
        assert!(records[4].is_complete());
        assert_eq!(records[4].findings().len(), 2);
        assert_eq!(
            records[4].findings()[0].range(),
            env_dni1_start..env_dni1_start + 9
        );
        assert_eq!(
            records[4].findings()[1].range(),
            env_dni2_start..env_dni2_start + 9
        );

        Ok(())
    }

    #[test]
    fn t12_2_repeated_matches_and_colocated_detectors_preserve_canonical_order()
    -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("repeated-matches")?;
        let repeated_txt = "12345678Z 12345678Z 12345678Z";
        tree.write("01_repeat.txt", repeated_txt.as_bytes())?;
        let repeated_json = r#"["12345678Z","12345678Z","12345678Z"]"#;
        tree.write("02_repeat.json", repeated_json.as_bytes())?;

        let mut collector = BoundedEvidenceCollector::default();
        let outcome = scan_root_with_evidence(tree.path(), &mut collector)?;
        assert!(outcome.is_scan_complete());
        assert_eq!(outcome.scan.summary.detector_count(BuiltinDetector::Dni), 6);
        assert_eq!(outcome.scan.summary.total_findings(), 6);

        let records = collector.records()?;
        assert_eq!(records.len(), 2);
        let txt_ranges: Vec<_> = records[0].findings().iter().map(|f| f.range()).collect();
        assert_eq!(txt_ranges, vec![0..9, 10..19, 20..29]);

        let json_ranges: Vec<_> = records[1].findings().iter().map(|f| f.range()).collect();
        assert_eq!(json_ranges, vec![2..11, 14..23, 26..35]);
        for range in json_ranges {
            assert_eq!(&repeated_json[range], "12345678Z");
        }

        // Verify deterministic ordering when multiple detectors match the exact same span.
        struct SameSpanDetector {
            id: DetectorId,
            severity: Severity,
        }
        impl Detector for SameSpanDetector {
            fn id(&self) -> DetectorId {
                self.id
            }
            fn severity(&self) -> Severity {
                self.severity
            }
            fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
                if input.len() >= 3 {
                    ctx.emit_range(0, 3)?;
                }
                Ok(())
            }
        }
        let custom_scanner = Scanner::builder()
            .register(SameSpanDetector {
                id: DetectorId::new("nif")?,
                severity: Severity::High,
            })
            .register(SameSpanDetector {
                id: DetectorId::new("dni")?,
                severity: Severity::High,
            })
            .register(SameSpanDetector {
                id: DetectorId::new("iban")?,
                severity: Severity::Critical,
            })
            .build()?;
        let single = tree.write("03_same_span.txt", b"abcdef")?;
        let mut custom_collector = BoundedEvidenceCollector::default();
        let custom_outcome = scan_root_with_evidence_and_scanner(
            &single,
            ExtractionConfig::default(),
            TraversalBudget::default(),
            &custom_scanner,
            &mut custom_collector,
        )?;
        assert_eq!(custom_outcome.scan.max_severity, Some(Severity::Critical));
        let custom_records = custom_collector.records()?;
        let ids: Vec<(&str, std::ops::Range<usize>, Severity)> = custom_records[0]
            .findings()
            .iter()
            .map(|f| (f.detector_id().as_str(), f.range(), f.severity()))
            .collect();
        assert_eq!(
            ids,
            vec![
                ("dni", 0..3, Severity::High),
                ("iban", 0..3, Severity::Critical),
                ("nif", 0..3, Severity::High),
            ]
        );
        Ok(())
    }

    #[test]
    fn t12_2_malformed_tails_and_structured_prefixes_retain_partial_findings_with_exact_reasons()
    -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("malformed-and-prefixes")?;

        // 1. Malformed JSON tail with consistent read and retained prefix finding.
        let malformed_json = r#"{"ok":"12345678Z","bad":"#;
        tree.write("01_malformed.json", malformed_json.as_bytes())?;

        // 2. Malformed CSV tail (bare CR) retaining first field finding.
        let malformed_csv = b"12345678Z,00123456S\r";
        tree.write("02_malformed.csv", malformed_csv)?;

        // 3. Malformed dotenv tail retaining first value finding.
        let malformed_env = b"A=12345678Z\nB=\"unterminated";
        tree.write("03_malformed.env", malformed_env)?;

        // 4. Clean sibling file stays complete.
        let healthy = b"ID 00000000T";
        tree.write("04_healthy.txt", healthy)?;

        let mut collector = BoundedEvidenceCollector::default();
        let outcome = scan_root_with_evidence(tree.path(), &mut collector)?;
        let legacy = scan_root(tree.path())?;
        assert_eq!(outcome.scan, legacy);

        assert_eq!(outcome.scan.summary.discovered, 4);
        assert_eq!(outcome.scan.summary.analyzed, 1);
        assert_eq!(outcome.scan.summary.detector_count(BuiltinDetector::Dni), 4);
        assert!(outcome.scan.summary.incomplete);
        assert_eq!(
            outcome.scan.reasons.warnings().collect::<Vec<_>>(),
            vec!["structured syntax error"]
        );

        let records = collector.records()?;
        assert_eq!(records.len(), 4);

        // Malformed JSON: read is Consistent (with SHA-256 on Unix), scan is Incomplete.
        assert_expected_consistency(records[0].read_consistency(), records[0].sha256(), None)?;
        assert_eq!(records[0].status(), DocumentScanStatus::Incomplete);
        assert!(records[0].reasons().structured_syntax);
        assert_eq!(records[0].findings().len(), 1);
        assert_eq!(records[0].findings()[0].range(), 7..16);

        // Malformed CSV: read is Consistent, scan is Incomplete, first field retained.
        assert_expected_consistency(records[1].read_consistency(), records[1].sha256(), None)?;
        assert_eq!(records[1].status(), DocumentScanStatus::Incomplete);
        assert!(records[1].reasons().structured_syntax);
        assert_eq!(records[1].findings().len(), 1);
        assert_eq!(records[1].findings()[0].range(), 0..9);

        // Malformed dotenv: read is Consistent, scan is Incomplete, first value retained.
        assert_expected_consistency(records[2].read_consistency(), records[2].sha256(), None)?;
        assert_eq!(records[2].status(), DocumentScanStatus::Incomplete);
        assert!(records[2].reasons().structured_syntax);
        assert_eq!(records[2].findings().len(), 1);
        assert_eq!(records[2].findings()[0].range(), 2..11);

        // Healthy sibling: Complete.
        assert_expected_consistency(records[3].read_consistency(), records[3].sha256(), None)?;
        assert_eq!(records[3].status(), DocumentScanStatus::Complete);
        assert!(!records[3].reasons().is_incomplete());
        assert_eq!(records[3].findings().len(), 1);
        assert_eq!(records[3].findings()[0].range(), 3..12);

        // Now test truncated structured prefixes (small cap = 24 bytes).
        let prefix_tree = TempTree::new("structured-prefixes")?;
        let json_over = r#"{"a":"12345678Z","b":"00123456S"}"#;
        let csv_over = "12345678Z,00123456S,extra_padding_bytes\n";
        let env_over = "A=12345678Z\nB=00123456S_extra_padding\n";
        let txt_over = "12345678Z 00123456S extra_padding_bytes";
        prefix_tree.write("01_prefix.json", json_over.as_bytes())?;
        prefix_tree.write("02_prefix.csv", csv_over.as_bytes())?;
        prefix_tree.write("03_prefix.env", env_over.as_bytes())?;
        prefix_tree.write("04_over.txt", txt_over.as_bytes())?;

        let scanner = build_scanner(ScanBudget::default())?;
        let small_cap = ExtractionConfig::new(24);
        let mut prefix_collector = BoundedEvidenceCollector::default();
        let prefix_outcome = scan_root_with_evidence_and_scanner(
            prefix_tree.path(),
            small_cap,
            TraversalBudget::default(),
            &scanner,
            &mut prefix_collector,
        )?;
        let prefix_legacy = scan_root_with_scanner(
            prefix_tree.path(),
            small_cap,
            TraversalBudget::default(),
            &scanner,
        )?;
        assert_eq!(prefix_outcome.scan, prefix_legacy);
        assert_eq!(prefix_outcome.scan.summary.discovered, 4);
        assert_eq!(prefix_outcome.scan.summary.analyzed, 0);
        assert_eq!(prefix_outcome.scan.summary.truncated, 4);
        assert_eq!(
            prefix_outcome
                .scan
                .summary
                .detector_count(BuiltinDetector::Dni),
            4
        );
        assert_eq!(
            prefix_outcome.scan.reasons.warnings().collect::<Vec<_>>(),
            vec!["truncated file"]
        );

        let p_records = prefix_collector.records()?;
        assert_eq!(p_records.len(), 4);
        for record in p_records {
            assert_eq!(record.read_consistency(), ReadConsistency::Truncated);
            assert_eq!(record.sha256(), None);
            assert_eq!(record.status(), DocumentScanStatus::Incomplete);
            assert!(record.reasons().truncated_file);
            assert!(!record.reasons().structured_syntax);
        }
        assert_eq!(p_records[0].findings().len(), 1);
        assert_eq!(p_records[0].findings()[0].range(), 6..15);
        assert_eq!(p_records[1].findings().len(), 2);
        assert_eq!(p_records[1].findings()[0].range(), 0..9);
        assert_eq!(p_records[1].findings()[1].range(), 10..19);
        assert_eq!(p_records[2].findings().len(), 1);
        assert_eq!(p_records[2].findings()[0].range(), 2..11);
        // Plain text truncated drops all text -> 0 findings.
        assert!(p_records[3].findings().is_empty());

        // Structured prefix with budget exhaustion BEFORE truncation records BOTH reasons.
        let tiny_budget = build_scanner(ScanBudget::new(100, 1))?;
        let over_two_dnis = prefix_tree.write(
            "05_prefix_budget.json",
            br#"["12345678Z","00123456S","00000000T","extra_padding"]"#,
        )?;
        let mut both_collector = BoundedEvidenceCollector::default();
        let both_outcome = scan_root_with_evidence_and_scanner(
            &over_two_dnis,
            ExtractionConfig::new(36),
            TraversalBudget::default(),
            &tiny_budget,
            &mut both_collector,
        )?;
        let both_records = both_collector.records()?;
        assert_eq!(both_records.len(), 1);
        assert_eq!(
            both_records[0].read_consistency(),
            ReadConsistency::Truncated
        );
        assert_eq!(both_records[0].sha256(), None);
        assert!(both_records[0].reasons().truncated_file);
        assert!(both_records[0].reasons().result_budget_exhausted);
        assert_eq!(both_records[0].findings().len(), 1);
        assert_eq!(both_records[0].findings()[0].range(), 2..11);
        assert_eq!(
            both_outcome.scan.reasons.warnings().collect::<Vec<_>>(),
            vec!["truncated file", "result budget exhausted"]
        );

        // Structured prefix with a syntax error BEFORE truncation records BOTH reasons.
        let malformed_over = prefix_tree.write(
            "06_prefix_syntax.json",
            br#"{"a":"12345678Z",broken_token_padding_beyond_cap}"#,
        )?;
        let mut syntax_prefix_collector = BoundedEvidenceCollector::default();
        let syntax_prefix_outcome = scan_root_with_evidence_and_scanner(
            &malformed_over,
            ExtractionConfig::new(28),
            TraversalBudget::default(),
            &scanner,
            &mut syntax_prefix_collector,
        )?;
        let sp_records = syntax_prefix_collector.records()?;
        assert_eq!(sp_records.len(), 1);
        assert_eq!(sp_records[0].read_consistency(), ReadConsistency::Truncated);
        assert_eq!(sp_records[0].sha256(), None);
        assert!(sp_records[0].reasons().truncated_file);
        assert!(sp_records[0].reasons().structured_syntax);
        assert_eq!(sp_records[0].findings().len(), 1);
        assert_eq!(sp_records[0].findings()[0].range(), 6..15);
        assert_eq!(
            syntax_prefix_outcome
                .scan
                .reasons
                .warnings()
                .collect::<Vec<_>>(),
            vec!["truncated file", "structured syntax error"]
        );

        Ok(())
    }

    #[test]
    fn t12_2_budget_defaults_and_cumulative_exhaustion_boundaries() -> Result<(), Box<dyn Error>> {
        // Verify contractual default budgets: 100,000 candidates / 10,000 findings.
        assert_eq!(ScanBudget::default().max_candidates(), 100_000);
        assert_eq!(ScanBudget::default().max_results(), 10_000);
        assert_eq!(EvidenceLimits::default().max_documents(), 10_000);
        assert_eq!(EvidenceLimits::default().max_total_findings(), 100_000);

        let tree = TempTree::new("budget-boundaries")?;

        // Cumulative structured result budget at limit-1 (1), exact (2), limit+1 (3) with max_results = 2.
        let one_dni = tree.write("01_one.json", br#"["12345678Z"]"#)?;
        let two_dnis = tree.write("02_two.json", br#"["12345678Z","00123456S"]"#)?;
        let three_dnis =
            tree.write("03_three.json", br#"["12345678Z","00123456S","00000000T"]"#)?;
        let scanner_two_results = build_scanner(ScanBudget::new(100, 2))?;

        let mut c1 = BoundedEvidenceCollector::default();
        let o1 = scan_root_with_evidence_and_scanner(
            &one_dni,
            ExtractionConfig::default(),
            TraversalBudget::default(),
            &scanner_two_results,
            &mut c1,
        )?;
        assert!(o1.is_scan_complete());
        assert_eq!(c1.records()?[0].findings().len(), 1);

        let mut c2 = BoundedEvidenceCollector::default();
        let o2 = scan_root_with_evidence_and_scanner(
            &two_dnis,
            ExtractionConfig::default(),
            TraversalBudget::default(),
            &scanner_two_results,
            &mut c2,
        )?;
        assert!(o2.is_scan_complete());
        assert_eq!(c2.records()?[0].findings().len(), 2);

        let mut c3 = BoundedEvidenceCollector::default();
        let o3 = scan_root_with_evidence_and_scanner(
            &three_dnis,
            ExtractionConfig::default(),
            TraversalBudget::default(),
            &scanner_two_results,
            &mut c3,
        )?;
        assert!(!o3.is_scan_complete());
        assert!(o3.scan.reasons.result_budget_exhausted);
        assert_eq!(o3.scan.summary.analyzed, 0);
        assert_eq!(o3.scan.summary.detector_count(BuiltinDetector::Dni), 2);
        let r3 = &c3.records()?[0];
        assert!(r3.is_incomplete());
        assert!(r3.reasons().result_budget_exhausted);
        assert_eq!(r3.findings().len(), 2);
        assert_eq!(r3.findings()[0].range(), 2..11);
        assert_eq!(r3.findings()[1].range(), 14..23);
        // Raw read was still Consistent even though scanner budget was exhausted.
        assert_expected_consistency(r3.read_consistency(), r3.sha256(), None)?;

        // Cumulative candidate budget boundaries at limit-1 (1), exact (2), limit+1 (3) with max_candidates = 2.
        let scanner_two_candidates = build_scanner(ScanBudget::new(2, 100))?;
        let mut cc1 = BoundedEvidenceCollector::default();
        let co1 = scan_root_with_evidence_and_scanner(
            &one_dni,
            ExtractionConfig::default(),
            TraversalBudget::default(),
            &scanner_two_candidates,
            &mut cc1,
        )?;
        assert!(co1.is_scan_complete());
        assert_eq!(cc1.records()?[0].findings().len(), 1);

        let mut cc2 = BoundedEvidenceCollector::default();
        let co2 = scan_root_with_evidence_and_scanner(
            &two_dnis,
            ExtractionConfig::default(),
            TraversalBudget::default(),
            &scanner_two_candidates,
            &mut cc2,
        )?;
        assert!(co2.is_scan_complete());
        assert_eq!(cc2.records()?[0].findings().len(), 2);

        let mut cc3 = BoundedEvidenceCollector::default();
        let co3 = scan_root_with_evidence_and_scanner(
            &three_dnis,
            ExtractionConfig::default(),
            TraversalBudget::default(),
            &scanner_two_candidates,
            &mut cc3,
        )?;
        assert!(!co3.is_scan_complete());
        assert!(co3.scan.reasons.candidate_budget_exhausted);
        assert_eq!(co3.scan.summary.detector_count(BuiltinDetector::Dni), 2);
        assert_eq!(cc3.records()?[0].findings().len(), 2);
        assert!(cc3.records()?[0].reasons().candidate_budget_exhausted);

        // Cumulative candidate budget across structured segments + per-document reset across files.
        let dir_tree = TempTree::new("budget-per-doc")?;
        dir_tree.write("01_exhaust.json", br#"["12345678Z","00123456S"]"#)?;
        dir_tree.write("02_clean_sibling.json", br#"["00000000T"]"#)?;
        let scanner_one_candidate = build_scanner(ScanBudget::new(1, 100))?;
        let mut dir_collector = BoundedEvidenceCollector::default();
        let dir_outcome = scan_root_with_evidence_and_scanner(
            dir_tree.path(),
            ExtractionConfig::default(),
            TraversalBudget::default(),
            &scanner_one_candidate,
            &mut dir_collector,
        )?;
        assert_eq!(dir_outcome.scan.summary.discovered, 2);
        assert_eq!(dir_outcome.scan.summary.analyzed, 1);
        assert_eq!(
            dir_outcome
                .scan
                .summary
                .detector_count(BuiltinDetector::Dni),
            2
        );
        assert!(dir_outcome.scan.reasons.candidate_budget_exhausted);
        let dir_records = dir_collector.records()?;
        assert!(dir_records[0].is_incomplete());
        assert!(dir_records[0].reasons().candidate_budget_exhausted);
        assert_eq!(dir_records[0].findings().len(), 1);
        assert!(dir_records[1].is_complete());
        assert_eq!(dir_records[1].findings().len(), 1);

        // Actual default 10,000 result budget boundary: 10,000 completes, 10,001 exhausts with 10,000 retained.
        let default_tree = TempTree::new("default-10k-results")?;
        let exact_10k = "12345678Z ".repeat(10_000);
        let over_10k = "12345678Z ".repeat(10_001);
        let f_exact = default_tree.write("exact.txt", exact_10k.as_bytes())?;
        let f_over = default_tree.write("over.txt", over_10k.as_bytes())?;

        let mut c_exact = BoundedEvidenceCollector::default();
        let o_exact = scan_root_with_evidence(&f_exact, &mut c_exact)?;
        assert!(o_exact.is_scan_complete());
        assert_eq!(o_exact.scan.summary.analyzed, 1);
        assert_eq!(
            o_exact.scan.summary.detector_count(BuiltinDetector::Dni),
            10_000
        );
        assert_eq!(c_exact.records()?[0].findings().len(), 10_000);

        let mut c_over = BoundedEvidenceCollector::default();
        let o_over = scan_root_with_evidence(&f_over, &mut c_over)?;
        assert!(!o_over.is_scan_complete());
        assert!(o_over.scan.reasons.result_budget_exhausted);
        assert_eq!(o_over.scan.summary.analyzed, 0);
        assert_eq!(
            o_over.scan.summary.detector_count(BuiltinDetector::Dni),
            10_000
        );
        assert_eq!(c_over.records()?[0].findings().len(), 10_000);
        assert!(c_over.records()?[0].reasons().result_budget_exhausted);

        Ok(())
    }

    #[test]
    fn t12_2_separates_read_consistency_from_scan_coverage() -> Result<(), Box<dyn Error>> {
        let scanner = build_scanner(ScanBudget::default())?;
        let sim_tree = TempTree::new("read-consistency-sep")?;
        let sample_file = sim_tree.write("sample.txt", b"ID 12345678Z")?;

        // 1. PlatformIdentityUnavailable (no digest) + Complete scan coverage (e.g. non-Unix),
        //    plus Inconsistent (no digest) + Incomplete scan coverage, plus invariant checks.
        let mut inner_result: Result<(), ScanFailure> = Ok(());
        let mut collector = BoundedEvidenceCollector::default();
        let mut accumulator = BatchAccumulator::default();
        let mut inc_collector = BoundedEvidenceCollector::default();
        let mut inc_acc = BatchAccumulator::default();

        let _ = visit_root_with_evidence(
            &sample_file,
            ExtractionConfig::default(),
            TraversalBudget::default(),
            |visit| {
                let rel = visit.relative_path();

                // PlatformIdentityUnavailable + Complete extracted content.
                let source_unavailable = match SourceEvidence::new(
                    rel,
                    visit.format(),
                    visit.bytes_read(),
                    ReadConsistency::PlatformIdentityUnavailable,
                    None,
                ) {
                    Ok(source) => source,
                    Err(err) => {
                        inner_result = Err(err);
                        return;
                    }
                };
                if let Err(err) = process_document_visit(
                    &scanner,
                    source_unavailable,
                    visit.outcome(),
                    &mut collector,
                    &mut accumulator,
                ) {
                    inner_result = Err(err);
                    return;
                }

                // Inconsistent read (no digest) + Incomplete scan coverage (Unreadable).
                let source_inconsistent = match SourceEvidence::new(
                    rel,
                    visit.format(),
                    visit.bytes_read(),
                    ReadConsistency::Inconsistent(InconsistencyReason::MetadataChanged),
                    None,
                ) {
                    Ok(source) => source,
                    Err(err) => {
                        inner_result = Err(err);
                        return;
                    }
                };
                let unreadable =
                    ExtractionOutcome::Unreadable(UnreadableReason::Io(ErrorKind::InvalidData));
                if let Err(err) = process_document_visit(
                    &scanner,
                    source_inconsistent,
                    &unreadable,
                    &mut inc_collector,
                    &mut inc_acc,
                ) {
                    inner_result = Err(err);
                    return;
                }

                // SourceEvidence invariant rejects Consistent without digest and non-Consistent with digest.
                assert_eq!(
                    SourceEvidence::new(
                        rel,
                        Some(DocumentFormat::Text),
                        0,
                        ReadConsistency::Consistent,
                        None,
                    ),
                    Err(ScanFailure::Internal)
                );
                assert_eq!(
                    SourceEvidence::new(
                        rel,
                        Some(DocumentFormat::Text),
                        0,
                        ReadConsistency::PlatformIdentityUnavailable,
                        Some([0u8; 32]),
                    ),
                    Err(ScanFailure::Internal)
                );

                // DocumentScanEvidence invariant rejects Complete with active reasons or Incomplete without reasons.
                assert_eq!(
                    DocumentScanEvidence::new(
                        source_unavailable,
                        DocumentScanStatus::Complete,
                        IncompleteReasons {
                            structured_syntax: true,
                            ..IncompleteReasons::default()
                        },
                        Vec::new(),
                        0,
                    ),
                    Err(ScanFailure::Internal)
                );
                assert_eq!(
                    DocumentScanEvidence::new(
                        source_unavailable,
                        DocumentScanStatus::Incomplete,
                        IncompleteReasons::default(),
                        Vec::new(),
                        0,
                    ),
                    Err(ScanFailure::Internal)
                );
            },
        )?;
        inner_result?;

        let records = collector.records()?;
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].read_consistency(),
            ReadConsistency::PlatformIdentityUnavailable
        );
        assert_eq!(records[0].sha256(), None);
        assert_eq!(records[0].status(), DocumentScanStatus::Complete);
        assert!(!records[0].reasons().is_incomplete());
        assert_eq!(records[0].findings().len(), 1);
        assert_eq!(records[0].findings()[0].range(), 3..12);
        assert_eq!(accumulator.complete_documents, 1);
        assert!(!accumulator.reasons.is_incomplete());

        let inc_records = inc_collector.records()?;
        assert_eq!(
            inc_records[0].read_consistency(),
            ReadConsistency::Inconsistent(InconsistencyReason::MetadataChanged)
        );
        assert_eq!(inc_records[0].sha256(), None);
        assert_eq!(inc_records[0].status(), DocumentScanStatus::Incomplete);
        assert!(inc_records[0].reasons().unreadable_file);
        assert!(inc_records[0].findings().is_empty());
        assert_eq!(inc_acc.complete_documents, 0);

        // 2. Consistent (with SHA-256) + Incomplete scan coverage (InvalidUtf8).
        let invalid_file = sim_tree.write("invalid.txt", &[0xFF])?;
        let mut utf8_collector = BoundedEvidenceCollector::default();
        let utf8_outcome = scan_root_with_evidence(&invalid_file, &mut utf8_collector)?;
        assert_eq!(utf8_outcome.scan.summary.discovered, 1);
        assert_eq!(utf8_outcome.scan.summary.analyzed, 0);
        assert_eq!(utf8_outcome.scan.summary.unreadable, 1);
        assert!(utf8_outcome.scan.summary.incomplete);
        assert!(utf8_outcome.scan.reasons.unreadable_file);
        let utf8_record = &utf8_collector.records()?[0];
        assert_expected_consistency(
            utf8_record.read_consistency(),
            utf8_record.sha256(),
            Some("a8100ae6aa1940d0b663bb31cd466142ebbdbd5187131b92d93818987832eb89"),
        )?;
        assert_eq!(utf8_record.status(), DocumentScanStatus::Incomplete);
        assert!(utf8_record.reasons().unreadable_file);
        assert!(utf8_record.findings().is_empty());

        Ok(())
    }

    #[test]
    fn t12_2_consumer_error_aborts_before_aggregation_maps_to_internal_four_and_hides_partial_evidence()
    -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("consumer-error")?;
        tree.write("01_first.txt", b"ID 12345678Z")?;
        tree.write("02_second.txt", b"ID 00123456S")?;
        tree.write("03_third.txt", b"ID 00000000T")?;

        // Fail on document 2: document 3 must never be delivered, and scan must return Internal (4).
        let mut seen = Vec::new();
        let result = scan_root_with_evidence(tree.path(), &mut |doc: &DocumentScanEvidence<'_>| {
            seen.push(doc.relative_path().to_path_buf());
            if seen.len() == 2 {
                Err(ConsumerError::Internal)
            } else {
                Ok(())
            }
        });
        assert_eq!(result, Err(ScanFailure::Internal));
        assert_eq!(
            seen,
            vec![
                PathBuf::from("01_first.txt"),
                PathBuf::from("02_second.txt")
            ]
        );

        // Map ScanFailure::Internal to Status::Internal (4) regardless of threshold or --allow-incomplete.
        let as_scan_result: Result<ScanOutcome, ScanFailure> = result.map(|e| e.scan);
        for fail_on in [
            None,
            Some(Severity::Low),
            Some(Severity::Medium),
            Some(Severity::High),
            Some(Severity::Critical),
        ] {
            for allow_incomplete in [false, true] {
                let status = scan_status(&as_scan_result, fail_on, allow_incomplete);
                assert_eq!(status, Status::Internal);
                assert_eq!(status.code(), 4);
            }
        }

        // BoundedEvidenceCollector max_documents boundary: exact (3) succeeds, cap (2) fails and clears records.
        let mut exact_docs = BoundedEvidenceCollector::new(EvidenceLimits::new(3, 100));
        let ok_outcome = scan_root_with_evidence(tree.path(), &mut exact_docs)?;
        assert_eq!(ok_outcome.scan.summary.discovered, 3);
        assert_eq!(exact_docs.records()?.len(), 3);

        let mut capped_docs = BoundedEvidenceCollector::new(EvidenceLimits::new(2, 100));
        let capped_result = scan_root_with_evidence(tree.path(), &mut capped_docs);
        assert_eq!(capped_result, Err(ScanFailure::Internal));
        assert!(capped_docs.has_failed());
        assert_eq!(capped_docs.records(), Err(ConsumerError::CapacityExceeded));
        assert_eq!(
            capped_docs.into_records(),
            Err(ConsumerError::CapacityExceeded)
        );

        // BoundedEvidenceCollector max_total_findings boundary: exact (3) succeeds, cap (2) fails and clears records.
        let mut exact_findings = BoundedEvidenceCollector::new(EvidenceLimits::new(100, 3));
        assert!(scan_root_with_evidence(tree.path(), &mut exact_findings).is_ok());
        assert_eq!(exact_findings.total_findings(), 3);

        let mut capped_findings = BoundedEvidenceCollector::new(EvidenceLimits::new(100, 2));
        let capped_findings_result = scan_root_with_evidence(tree.path(), &mut capped_findings);
        assert_eq!(capped_findings_result, Err(ScanFailure::Internal));
        assert!(capped_findings.has_failed());
        assert_eq!(
            capped_findings.records(),
            Err(ConsumerError::CapacityExceeded)
        );
        assert_eq!(capped_findings.total_findings(), 0);

        // Missing root still maps to InvalidRoot (Usage / 2) without invoking consumer.
        let mut invoked = false;
        let missing = scan_root_with_evidence(
            &tree.path().join("does-not-exist"),
            &mut |_: &DocumentScanEvidence<'_>| {
                invoked = true;
                Ok(())
            },
        );
        assert_eq!(missing, Err(ScanFailure::InvalidRoot));
        assert!(!invoked);
        assert_eq!(
            scan_status(&missing.map(|e| e.scan), Some(Severity::Low), true),
            Status::Usage
        );

        // Directly verify that a failing consumer prevents batch aggregation of that document.
        let scanner = build_scanner(ScanBudget::default())?;
        let single_file = tree.path().join("01_first.txt");
        let mut direct_acc = BatchAccumulator::default();
        let mut direct_err = Ok(());
        let _ = visit_root_with_evidence(
            &single_file,
            ExtractionConfig::default(),
            TraversalBudget::default(),
            |visit| {
                if let Ok(source) = SourceEvidence::from_visit(&visit) {
                    direct_err = process_document_visit(
                        &scanner,
                        source,
                        visit.outcome(),
                        &mut |_: &DocumentScanEvidence<'_>| Err(ConsumerError::Internal),
                        &mut direct_acc,
                    );
                }
            },
        )?;
        assert_eq!(direct_err, Err(ScanFailure::Internal));
        assert_eq!(direct_acc.documents_delivered, 0);
        assert_eq!(direct_acc.complete_documents, 0);
        assert_eq!(direct_acc.total_findings, 0);
        assert_eq!(direct_acc.summary, Summary::default());
        assert_eq!(direct_acc.max_severity, None);

        Ok(())
    }

    #[test]
    fn t12_2_preserves_all_25_legacy_ordered_status_pairs_and_allow_incomplete() {
        use Status::{Incomplete, Internal, Success, Threshold, Usage};

        let ordered_pairs = [
            (Success, Success, Success),
            (Success, Threshold, Threshold),
            (Success, Usage, Usage),
            (Success, Incomplete, Incomplete),
            (Success, Internal, Internal),
            (Threshold, Success, Threshold),
            (Threshold, Threshold, Threshold),
            (Threshold, Usage, Usage),
            (Threshold, Incomplete, Incomplete),
            (Threshold, Internal, Internal),
            (Usage, Success, Usage),
            (Usage, Threshold, Usage),
            (Usage, Usage, Usage),
            (Usage, Incomplete, Usage),
            (Usage, Internal, Internal),
            (Incomplete, Success, Incomplete),
            (Incomplete, Threshold, Incomplete),
            (Incomplete, Usage, Usage),
            (Incomplete, Incomplete, Incomplete),
            (Incomplete, Internal, Internal),
            (Internal, Success, Internal),
            (Internal, Threshold, Internal),
            (Internal, Usage, Internal),
            (Internal, Incomplete, Internal),
            (Internal, Internal, Internal),
        ];
        assert_eq!(ordered_pairs.len(), 25);
        for (first, second, expected) in ordered_pairs {
            assert_eq!(resolve(first, second), expected);
        }

        // Verify scan_status for complete/threshold/incomplete + --allow-incomplete.
        let mut complete_high_summary = Summary {
            discovered: 1,
            analyzed: 1,
            incomplete: false,
            ..Summary::default()
        };
        complete_high_summary.findings.set(BuiltinDetector::Dni, 1);
        let complete_high = Ok(ScanOutcome {
            summary: complete_high_summary,
            reasons: IncompleteReasons::default(),
            max_severity: Some(Severity::High),
        });
        assert_eq!(scan_status(&complete_high, None, false), Success);
        assert_eq!(
            scan_status(&complete_high, Some(Severity::Critical), false),
            Success
        );
        assert_eq!(
            scan_status(&complete_high, Some(Severity::High), false),
            Threshold
        );
        assert_eq!(
            scan_status(&complete_high, Some(Severity::Low), true),
            Threshold
        );

        let mut incomplete_high_summary = Summary {
            discovered: 1,
            analyzed: 0,
            incomplete: true,
            ..Summary::default()
        };
        incomplete_high_summary
            .findings
            .set(BuiltinDetector::Dni, 1);
        let incomplete_high = Ok(ScanOutcome {
            summary: incomplete_high_summary,
            reasons: IncompleteReasons {
                structured_syntax: true,
                ..IncompleteReasons::default()
            },
            max_severity: Some(Severity::High),
        });
        assert_eq!(scan_status(&incomplete_high, None, false), Incomplete);
        assert_eq!(
            scan_status(&incomplete_high, Some(Severity::High), false),
            Incomplete
        );
        assert_eq!(scan_status(&incomplete_high, None, true), Success);
        assert_eq!(
            scan_status(&incomplete_high, Some(Severity::Critical), true),
            Success
        );
        assert_eq!(
            scan_status(&incomplete_high, Some(Severity::High), true),
            Threshold
        );
        assert_eq!(
            scan_status(&Err(ScanFailure::InvalidRoot), Some(Severity::Low), true),
            Usage
        );
        assert_eq!(
            scan_status(&Err(ScanFailure::Internal), Some(Severity::Low), true),
            Internal
        );
    }

    #[test]
    fn t12_2_reconciled_totals_and_legacy_parity_across_mixed_directory()
    -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("mixed-reconciliation")?;
        tree.write("01_empty.txt", b"")?;
        tree.write("02_plain.txt", b"ID 12345678Z\nEmail: alice@example.com\n")?;
        tree.write(
            "03_nested/doc.md",
            b"# Heading\nIBAN ES91 2100 0418 4502 0005 1332\n",
        )?;
        tree.write(
            "04_escaped.json",
            br#"{"dni":"\u0030\u0030\u0031\u0032\u0033\u0034\u0035\u0036\u0053"}"#,
        )?;
        tree.write("05_malformed.json", br#"{"dni":"00000000T","broken":"#)?;
        tree.write("06_invalid_utf8.txt", &[0xFF, 0xFE])?;
        tree.write("07_unsupported.bin", b"ID 12345678Z")?;

        let mut collector = BoundedEvidenceCollector::default();
        let evidence_outcome = scan_root_with_evidence(tree.path(), &mut collector)?;
        let legacy_outcome = scan_root(tree.path())?;

        // Exact parity with legacy scan_root.
        assert_eq!(evidence_outcome.scan, legacy_outcome);

        // Reconcile consumer records against aggregated Summary.
        let records = collector.records()?;
        assert_eq!(records.len(), evidence_outcome.scan.summary.discovered);
        assert_eq!(records.len(), 7);

        let complete_count = records.iter().filter(|r| r.is_complete()).count();
        assert_eq!(complete_count, evidence_outcome.scan.summary.analyzed);
        assert_eq!(complete_count, 4);

        let total_delivered_findings: u128 =
            records.iter().map(|r| r.findings().len() as u128).sum();
        assert_eq!(
            total_delivered_findings,
            evidence_outcome.scan.summary.total_findings()
        );
        assert_eq!(total_delivered_findings, 5);

        let mut dni = 0usize;
        let mut email = 0usize;
        let mut iban = 0usize;
        for record in records {
            for finding in record.findings() {
                match finding.detector_id().as_str() {
                    "dni" => dni += 1,
                    "email" => email += 1,
                    "iban" => iban += 1,
                    other => return Err(format!("unexpected detector {other}").into()),
                }
            }
        }
        assert_eq!(
            dni,
            evidence_outcome
                .scan
                .summary
                .detector_count(BuiltinDetector::Dni)
        );
        assert_eq!(
            email,
            evidence_outcome
                .scan
                .summary
                .detector_count(BuiltinDetector::Email)
        );
        assert_eq!(
            iban,
            evidence_outcome
                .scan
                .summary
                .detector_count(BuiltinDetector::Iban)
        );

        // Verify empty file SHA-256 independently.
        assert_expected_consistency(
            records[0].read_consistency(),
            records[0].sha256(),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        )?;

        Ok(())
    }

    #[test]
    fn t12_2_debug_and_display_omit_raw_content_paths_and_digests() -> Result<(), Box<dyn Error>> {
        const PARENT_MARKER: &str = "SYNTH_PARENT_T122_PRIV_8A1B";
        const FILE_MARKER: &str = "SYNTH_FILE_T122_PRIV_7C2D";
        const CONTENT_MARKER: &str = "SYNTH_CONTENT_T122_PRIV_9E3F";
        const DNI_MARKER: &str = "12345678Z";

        let tree = TempTree::new("privacy-debug")?;
        let relative = format!("{PARENT_MARKER}/{FILE_MARKER}.txt");
        let content = format!("{CONTENT_MARKER} {DNI_MARKER}\n");
        tree.write(&relative, content.as_bytes())?;

        let mut collector = BoundedEvidenceCollector::default();
        let mut live_debugs = Vec::new();
        let outcome =
            scan_root_with_evidence(tree.path(), &mut |doc: &DocumentScanEvidence<'_>| {
                live_debugs.push(format!("{doc:?}"));
                live_debugs.push(format!("{doc:#?}"));
                live_debugs.push(format!("{:?}", doc.source()));
                for finding in doc.findings() {
                    live_debugs.push(format!("{finding:?}"));
                }
                collector.consume(doc)
            })?;

        let records = collector.records()?;
        let digest_hex = records[0].sha256().map(digest_to_hex);

        let mut samples = live_debugs;
        samples.push(format!("{outcome:?}"));
        samples.push(format!("{outcome:#?}"));
        samples.push(format!("{collector:?}"));
        samples.push(format!("{:?}", records[0]));
        samples.push(format!("{:#?}", records[0]));
        samples.push(format!("{:?}", ConsumerError::CapacityExceeded));
        samples.push(format!("{}", ConsumerError::CapacityExceeded));
        samples.push(format!("{:?}", ConsumerError::Internal));
        samples.push(format!("{}", ConsumerError::Internal));
        samples.push(format!("{:?}", ScanFailure::InvalidRoot));
        samples.push(format!("{}", ScanFailure::InvalidRoot));
        samples.push(format!("{:?}", ScanFailure::Internal));
        samples.push(format!("{}", ScanFailure::Internal));

        let mut markers = vec![PARENT_MARKER, FILE_MARKER, CONTENT_MARKER, DNI_MARKER];
        let digest_prefix;
        if let Some(ref hex) = digest_hex {
            markers.push(hex.as_str());
            digest_prefix = &hex[..16];
            markers.push(digest_prefix);
        }

        for (sample_idx, sample) in samples.iter().enumerate() {
            for (marker_idx, marker) in markers.iter().enumerate() {
                assert!(
                    !sample.contains(marker),
                    "raw marker disclosed in sample={sample_idx} marker_index={marker_idx}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn t12_2_document_finding_accessors_match_validated_span() -> Result<(), Box<dyn Error>> {
        let source = "prefix 12345678Z suffix";
        let span = Span::new(source, 7, 16)?;
        let finding = DocumentFinding::new(DetectorId::new("dni")?, span, Severity::High);
        assert_eq!(finding.detector_id().as_str(), "dni");
        assert_eq!(finding.span(), span);
        assert_eq!(finding.start(), 7);
        assert_eq!(finding.end(), 16);
        assert_eq!(finding.range(), 7..16);
        assert_eq!(finding.severity(), Severity::High);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn t12_2_non_unicode_filename_preserves_lossless_identity_and_legacy_parity()
    -> Result<(), Box<dyn Error>> {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let tree = TempTree::new("non-unicode-evidence")?;
        let mut raw_name = b"SYNTH_NONUTF8_".to_vec();
        raw_name.push(0xFF);
        raw_name.extend_from_slice(b".json");
        let name = OsString::from_vec(raw_name);
        let path = tree.path().join(&name);
        let body = br#"{"id":"12345678Z"}"#;
        fs::write(&path, body)?;

        let mut collector = BoundedEvidenceCollector::default();
        let evidence_outcome = scan_root_with_evidence(tree.path(), &mut collector)?;
        let legacy_outcome = scan_root(tree.path())?;
        assert_eq!(evidence_outcome.scan, legacy_outcome);
        assert!(evidence_outcome.is_scan_complete());

        let records = collector.records()?;
        assert_eq!(records.len(), 1);
        assert!(!records[0].is_utf8_path());
        assert_eq!(records[0].relative_components(), &[name]);
        assert_eq!(records[0].format(), Some(DocumentFormat::Json));
        assert_expected_consistency(records[0].read_consistency(), records[0].sha256(), None)?;
        assert_eq!(records[0].findings().len(), 1);
        assert_eq!(records[0].findings()[0].range(), 7..16);
        assert!(!format!("{:?}", records[0]).contains("SYNTH_NONUTF8_"));
        Ok(())
    }

    #[test]
    fn t14_2_advisory_provenance_escape_mapping_and_borrowed_collected_flags_across_five_formats()
    -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("t142-provenance-five-formats")?;

        // 1. TXT with overlapping connection string + email + two advisory employment lines.
        let txt_source = "salary: postgres://user:pass@example.com/example\npayroll: sample\n";
        tree.write("01_overlap.txt", txt_source.as_bytes())?;

        // 2. Markdown with CRLF and leading space before accented Spanish label.
        let md_source = "heading\r\n diagn\u{00F3}stico: sample\r\n";
        let md_label = "diagn\u{00F3}stico";
        let md_start = md_source.find(md_label).ok_or("missing md label")?;
        tree.write("02_doc.md", md_source.as_bytes())?;

        // 3. CSV with quoted multiline CRLF cell containing Spanish biometric label.
        let csv_source = "\"heading\r\nplantilla biom\u{00E9}trica: sample\",memo\r\n";
        let csv_label = "plantilla biom\u{00E9}trica";
        let csv_start = csv_source.find(csv_label).ok_or("missing csv label")?;
        tree.write("03_cells.csv", csv_source.as_bytes())?;

        // 4. JSON with embedded \n and Unicode escape \u00e9 inside Spanish genetic label,
        //    plus a malformed tail in another file to verify incomplete advisory retention.
        let json_label_raw = r"prueba gen\u00e9tica";
        let json_source = format!(r#"{{"cell":"first\n{json_label_raw}: sample"}}"#);
        let json_start = json_source
            .find(json_label_raw)
            .ok_or("missing json label")?;
        tree.write("04_escaped.json", json_source.as_bytes())?;

        // 5. Dotenv with double-quoted embedded \n and uppercase accented union label.
        let env_label = "Afiliaci\u{00F3}n sindical";
        let env_source = format!("NOTE=\"first\\n{env_label}: sample\"\nSALARY=unpaired\n");
        let env_start = env_source.find(env_label).ok_or("missing env label")?;
        tree.write("05_vars.env", env_source.as_bytes())?;

        // 6. Malformed JSON retaining an advisory finding before syntax error.
        let partial_json = r#"{"note":"salary: sample","repeat":"diagnosis: ok","broken":"#;
        tree.write("06_partial.json", partial_json.as_bytes())?;

        // 7. Secret-only file (must NOT set requires_advisory_review).
        let secret_txt = "AKIAABCDEFGHIJKLMNOP\n";
        tree.write("07_secret.txt", secret_txt.as_bytes())?;

        let mut borrowed_flags = Vec::new();
        let mut collector = BoundedEvidenceCollector::default();
        let outcome =
            scan_root_with_evidence(tree.path(), &mut |evidence: &DocumentScanEvidence<'_>| {
                borrowed_flags.push((
                    evidence.relative_path().to_path_buf(),
                    evidence.requires_advisory_review(),
                    evidence.is_complete(),
                ));
                collector.consume(evidence)
            })?;
        let legacy = scan_root(tree.path())?;
        assert_eq!(outcome.scan, legacy);

        // 6 of 7 documents have advisory findings (including incomplete 06_partial.json);
        // 07_secret.txt does not.
        assert_eq!(outcome.scan.summary.discovered, 7);
        assert_eq!(outcome.scan.summary.analyzed, 6);
        assert_eq!(outcome.scan.summary.advisory_review, 6);
        assert_eq!(
            borrowed_flags,
            vec![
                (PathBuf::from("01_overlap.txt"), true, true),
                (PathBuf::from("02_doc.md"), true, true),
                (PathBuf::from("03_cells.csv"), true, true),
                (PathBuf::from("04_escaped.json"), true, true),
                (PathBuf::from("05_vars.env"), true, true),
                (PathBuf::from("06_partial.json"), true, false),
                (PathBuf::from("07_secret.txt"), false, true),
            ]
        );

        let records = collector.records()?;
        assert_eq!(records.len(), 7);
        for (record, (_, expected_advisory, expected_complete)) in
            records.iter().zip(borrowed_flags.iter())
        {
            assert_eq!(record.requires_advisory_review(), *expected_advisory);
            assert_eq!(record.is_complete(), *expected_complete);
        }

        // Exact original-byte spans for 01_overlap.txt (canonical sort, all overlaps retained).
        let overlap_actual: Vec<(&str, &str, Severity)> = records[0]
            .findings()
            .iter()
            .map(|f| {
                (
                    f.detector_id().as_str(),
                    &txt_source[f.range()],
                    f.severity(),
                )
            })
            .collect();
        assert_eq!(
            overlap_actual,
            vec![
                ("context_employment", "salary", Severity::Low),
                (
                    "secret_connection_string",
                    "postgres://user:pass@example.com/example",
                    Severity::Critical,
                ),
                ("email", "pass@example.com", Severity::Medium),
                ("context_employment", "payroll", Severity::Low),
            ]
        );

        // Exact original-byte label-only spans in .md, .csv, .json (escaped), .env.
        assert_eq!(records[1].findings().len(), 1);
        assert_eq!(
            records[1].findings()[0].range(),
            md_start..md_start + md_label.len()
        );
        assert_eq!(&md_source[records[1].findings()[0].range()], md_label);

        assert_eq!(records[2].findings().len(), 1);
        assert_eq!(
            records[2].findings()[0].range(),
            csv_start..csv_start + csv_label.len()
        );
        assert_eq!(&csv_source[records[2].findings()[0].range()], csv_label);

        assert_eq!(records[3].findings().len(), 1);
        assert_eq!(
            records[3].findings()[0].range(),
            json_start..json_start + json_label_raw.len()
        );
        assert_eq!(
            &json_source[records[3].findings()[0].range()],
            json_label_raw
        );

        assert_eq!(records[4].findings().len(), 1);
        assert_eq!(
            records[4].findings()[0].range(),
            env_start..env_start + env_label.len()
        );
        assert_eq!(&env_source[records[4].findings()[0].range()], env_label);

        // Incomplete 06_partial.json retains both label spans and sets requires_advisory_review.
        let partial_actual: Vec<(&str, &str)> = records[5]
            .findings()
            .iter()
            .map(|f| (f.detector_id().as_str(), &partial_json[f.range()]))
            .collect();
        assert_eq!(
            partial_actual,
            vec![
                ("context_employment", "salary"),
                ("context_health", "diagnosis"),
            ]
        );
        assert!(records[5].requires_advisory_review());
        assert!(records[5].reasons().structured_syntax);

        // Secret-only file has AWS finding and requires_advisory_review == false.
        assert_eq!(records[6].findings().len(), 1);
        assert_eq!(
            records[6].findings()[0].detector_id().as_str(),
            "secret_aws_access_key_id"
        );
        assert_eq!(records[6].findings()[0].severity(), Severity::High);
        assert!(!records[6].requires_advisory_review());
        Ok(())
    }

    #[test]
    fn t14_2_cumulative_mixed_detector_limits_retain_partial_advisory_evidence()
    -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("t142-cumulative-limits")?;
        // Three JSON segments: suppressed context (1 candidate, 0 findings),
        // matched advisory (1 candidate, 1 finding), secret AWS key (1 candidate, 1 finding).
        let mixed_json = br#"["salary: none","diagnosis: sample","AKIAABCDEFGHIJKLMNOP"]"#;
        let path = tree.write("mixed.json", mixed_json)?;

        // Candidate limit = 2: segment 1 (1 cand) + segment 2 (2nd cand, 1 finding) succeed,
        // segment 3 exhausts candidate budget while retaining the advisory finding.
        let cand_scanner = build_scanner(ScanBudget::new(2, 100))?;
        let mut cand_collector = BoundedEvidenceCollector::default();
        let cand_outcome = scan_root_with_evidence_and_scanner(
            &path,
            ExtractionConfig::default(),
            TraversalBudget::default(),
            &cand_scanner,
            &mut cand_collector,
        )?;
        assert!(!cand_outcome.is_scan_complete());
        assert!(cand_outcome.scan.reasons.candidate_budget_exhausted);
        assert_eq!(cand_outcome.scan.summary.advisory_review, 1);
        assert_eq!(
            cand_outcome
                .scan
                .summary
                .detector_count(BuiltinDetector::ContextHealth),
            1
        );
        assert_eq!(
            cand_outcome
                .scan
                .summary
                .detector_count(BuiltinDetector::SecretAwsAccessKeyId),
            0
        );
        assert_eq!(cand_outcome.scan.max_severity, Some(Severity::Low));
        let cand_records = cand_collector.records()?;
        assert!(cand_records[0].is_incomplete());
        assert!(cand_records[0].requires_advisory_review());
        assert_eq!(cand_records[0].findings().len(), 1);
        assert_eq!(cand_records[0].candidates_evaluated(), 2);

        // Result limit = 1: segment 1 (0 findings) + segment 2 (1 finding) succeed,
        // segment 3 exhausts result budget while retaining the advisory finding.
        let res_scanner = build_scanner(ScanBudget::new(100, 1))?;
        let mut res_collector = BoundedEvidenceCollector::default();
        let res_outcome = scan_root_with_evidence_and_scanner(
            &path,
            ExtractionConfig::default(),
            TraversalBudget::default(),
            &res_scanner,
            &mut res_collector,
        )?;
        assert!(!res_outcome.is_scan_complete());
        assert!(res_outcome.scan.reasons.result_budget_exhausted);
        assert_eq!(res_outcome.scan.summary.advisory_review, 1);
        assert_eq!(res_outcome.scan.max_severity, Some(Severity::Low));
        let res_records = res_collector.records()?;
        assert!(res_records[0].requires_advisory_review());
        assert_eq!(res_records[0].findings().len(), 1);

        // Candidate limit = 3 & result limit = 2: exact fit completes cleanly.
        let exact_scanner = build_scanner(ScanBudget::new(3, 2))?;
        let mut exact_collector = BoundedEvidenceCollector::default();
        let exact_outcome = scan_root_with_evidence_and_scanner(
            &path,
            ExtractionConfig::default(),
            TraversalBudget::default(),
            &exact_scanner,
            &mut exact_collector,
        )?;
        assert!(exact_outcome.is_scan_complete());
        assert_eq!(exact_outcome.scan.summary.advisory_review, 1);
        assert_eq!(exact_outcome.scan.summary.total_findings(), 2);
        assert_eq!(exact_outcome.scan.max_severity, Some(Severity::High));
        assert!(exact_collector.records()?[0].requires_advisory_review());
        Ok(())
    }

    #[test]
    fn t14_2_document_scan_evidence_rejects_unknown_detector_id() -> Result<(), Box<dyn Error>> {
        let tree = TempTree::new("t142-unknown-evidence-id")?;
        let sample = tree.write("sample.txt", b"abc")?;
        let mut check_result = Ok(());
        let _ = visit_root_with_evidence(
            &sample,
            ExtractionConfig::default(),
            TraversalBudget::default(),
            |visit| {
                if let Ok(source) = SourceEvidence::from_visit(&visit)
                    && let Ok(unknown_id) = DetectorId::new("unknown_id")
                    && let Ok(span) = Span::new("abc", 0, 3)
                {
                    let bad_finding = DocumentFinding::new(unknown_id, span, Severity::Low);
                    check_result = DocumentScanEvidence::new(
                        source,
                        DocumentScanStatus::Complete,
                        IncompleteReasons::default(),
                        vec![bad_finding],
                        1,
                    )
                    .map(|_| ());
                }
            },
        )?;
        assert_eq!(check_result, Err(ScanFailure::Internal));
        Ok(())
    }
}
