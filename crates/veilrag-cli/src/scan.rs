use core::fmt;
use std::path::Path;

use veilrag_core::detectors::common::{EmailDetector, IbanDetector, PaymentCardDetector};
use veilrag_core::detectors::spain::{
    CifDetector, DniDetector, NieDetector, NifDetector, NussDetector, SpainPhoneDetector,
};
use veilrag_core::{DetectorId, IncompleteReason, ScanBudget, ScanStatus, Scanner, Severity};
use veilrag_extract::{
    ExtractionConfig, ExtractionOutcome, IncompletenessSignals, TraversalBudget, visit_root,
};

/// Counts shown in the English scan summary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Summary {
    pub(crate) discovered: usize,
    pub(crate) analyzed: usize,
    pub(crate) unreadable: usize,
    pub(crate) unsupported: usize,
    pub(crate) truncated: usize,
    pub(crate) dni: usize,
    pub(crate) email: usize,
    pub(crate) es_phone: usize,
    pub(crate) iban: usize,
    pub(crate) nie: usize,
    pub(crate) payment_card: usize,
    pub(crate) cif: usize,
    pub(crate) nif: usize,
    pub(crate) nuss: usize,
    pub(crate) incomplete: bool,
}

/// Active incompleteness reasons in contractual warning order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct IncompleteReasons {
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
    pub(crate) candidate_budget_exhausted: bool,
    pub(crate) result_budget_exhausted: bool,
}

impl IncompleteReasons {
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

    pub(crate) fn warnings(&self) -> impl Iterator<Item = &'static str> {
        [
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
            (
                self.candidate_budget_exhausted,
                "candidate budget exhausted",
            ),
            (self.result_budget_exhausted, "result budget exhausted"),
        ]
        .into_iter()
        .filter_map(|(active, label)| active.then_some(label))
    }

    fn is_incomplete(&self) -> bool {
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

fn build_scanner(budget: ScanBudget) -> Result<Scanner, ScanFailure> {
    Scanner::builder()
        .with_budget(budget)
        .register(DniDetector)
        .register(NieDetector)
        .register(SpainPhoneDetector)
        .register(EmailDetector)
        .register(IbanDetector)
        .register(PaymentCardDetector)
        .register(CifDetector)
        .register(NifDetector)
        .register(NussDetector)
        .build()
        .map_err(|_| ScanFailure::Internal)
}

/// Scans one local file or directory with the standard limits.
pub(crate) fn scan_root(root: &Path) -> Result<ScanOutcome, ScanFailure> {
    let scanner = build_scanner(ScanBudget::default())?;
    scan_root_with_scanner(
        root,
        ExtractionConfig::default(),
        TraversalBudget::default(),
        &scanner,
    )
}

fn scan_root_with_scanner(
    root: &Path,
    extraction: ExtractionConfig,
    budget: TraversalBudget,
    scanner: &Scanner,
) -> Result<ScanOutcome, ScanFailure> {
    let mut summary = Summary::default();
    let mut reasons = IncompleteReasons::default();
    let mut scanner_incomplete_files = 0usize;
    let mut max_severity = None;
    let mut internal_failure = false;

    let traversal = visit_root(root, extraction, budget, |outcome| {
        if internal_failure {
            return;
        }
        if record_outcome(
            scanner,
            &mut summary,
            &mut reasons,
            &mut scanner_incomplete_files,
            &mut max_severity,
            outcome,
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
    reasons.apply_signals(signals);
    summary.discovered = counters.files_discovered();
    summary.unreadable = counters.files_unreadable();
    summary.unsupported = counters.files_unsupported();
    summary.truncated = counters.files_truncated();
    summary.analyzed = counters
        .files_analyzed()
        .checked_sub(scanner_incomplete_files)
        .ok_or(ScanFailure::Internal)?;
    summary.incomplete = reasons.is_incomplete();
    Ok(ScanOutcome {
        summary,
        reasons,
        max_severity,
    })
}

fn record_outcome(
    scanner: &Scanner,
    summary: &mut Summary,
    reasons: &mut IncompleteReasons,
    scanner_incomplete_files: &mut usize,
    max_severity: &mut Option<Severity>,
    outcome: ExtractionOutcome,
) -> Result<(), ScanFailure> {
    let scan_result = match &outcome {
        ExtractionOutcome::Extracted(text) => Some(scanner.scan(text.as_str())),
        ExtractionOutcome::Empty
        | ExtractionOutcome::Truncated { .. }
        | ExtractionOutcome::Unsupported
        | ExtractionOutcome::Unreadable(_) => None,
    };
    drop(outcome);
    let Some(scan_result) = scan_result else {
        return Ok(());
    };

    let report = scan_result.map_err(|_| ScanFailure::Internal)?;
    for finding in report.findings() {
        record_finding(
            summary,
            max_severity,
            finding.detector_id(),
            finding.severity(),
        )?;
    }
    if let ScanStatus::Incomplete(reason) = report.status() {
        *scanner_incomplete_files = scanner_incomplete_files
            .checked_add(1)
            .ok_or(ScanFailure::Internal)?;
        reasons.mark_scanner_reason(reason);
    }
    Ok(())
}

fn record_finding(
    summary: &mut Summary,
    max_severity: &mut Option<Severity>,
    detector_id: DetectorId,
    severity: Severity,
) -> Result<(), ScanFailure> {
    let field = match detector_id.as_str() {
        "dni" => &mut summary.dni,
        "email" => &mut summary.email,
        "es_phone" => &mut summary.es_phone,
        "iban" => &mut summary.iban,
        "nie" => &mut summary.nie,
        "payment_card" => &mut summary.payment_card,
        "cif" => &mut summary.cif,
        "nif" => &mut summary.nif,
        "nuss" => &mut summary.nuss,
        _ => return Err(ScanFailure::Internal),
    };
    let next = field.checked_add(1).ok_or(ScanFailure::Internal)?;
    *field = next;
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
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{
        IncompleteReasons, ScanFailure, ScanOutcome, Summary, build_scanner, record_finding,
        scan_root_with_scanner,
    };
    use veilrag_core::{
        Detector, DetectorId, ScanBudget, ScanContext, ScanStop, Scanner, Severity,
    };
    use veilrag_extract::{ExtractionConfig, TraversalBudget};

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
                "dni",
                "email",
                "es_phone",
                "iban",
                "nie",
                "nif",
                "nuss",
                "payment_card",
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
                ("dni", Severity::High),
                ("email", Severity::Medium),
                ("es_phone", Severity::Medium),
                ("iban", Severity::Critical),
                ("nie", Severity::High),
                ("nif", Severity::High),
                ("nuss", Severity::High),
                ("payment_card", Severity::Critical),
            ]
        );
        assert_eq!(detectors.len(), 9);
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
        assert_eq!(outcome.summary.dni, 1);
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
        assert_eq!(outcome.summary.dni, 1);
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
        assert_eq!(outcome.summary.dni, 1);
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
        assert_eq!(email_outcome.summary.email, 1);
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
        assert_eq!(mixed_outcome.summary.email, 1);
        assert_eq!(mixed_outcome.summary.dni, 1);
        assert_eq!(mixed_outcome.summary.iban, 1);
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

        assert_eq!(result, Err(ScanFailure::Internal));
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

        assert_eq!(result, Err(ScanFailure::Internal));
        Ok(())
    }

    #[test]
    fn checked_addition_overflow_is_internal_failure() -> Result<(), Box<dyn Error>> {
        let mut summary = Summary {
            dni: usize::MAX,
            ..Summary::default()
        };
        let mut max_severity = Some(Severity::Low);

        let result = record_finding(
            &mut summary,
            &mut max_severity,
            DetectorId::new("dni")?,
            Severity::High,
        );

        assert_eq!(result, Err(ScanFailure::Internal));
        assert_eq!(summary.dni, usize::MAX);
        assert_eq!(max_severity, Some(Severity::Low));
        Ok(())
    }
}
