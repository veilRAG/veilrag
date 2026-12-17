use std::error::Error;
use std::fmt;

use crate::detector::{Detector, IncompleteReason, ScanContext, ScanStop};
use crate::finding::{DetectorId, Finding, Severity};
use crate::span::SpanError;

/// Execution caps that keep an in-memory scan bounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanBudget {
    max_candidates: usize,
    max_results: usize,
}

impl ScanBudget {
    /// Default maximum number of candidate evaluations per scan.
    pub const DEFAULT_MAX_CANDIDATES: usize = 100_000;

    /// Default maximum number of findings recorded per scan.
    pub const DEFAULT_MAX_RESULTS: usize = 10_000;

    /// Constructs a scan budget with explicit candidate and result limits.
    #[must_use]
    pub const fn new(max_candidates: usize, max_results: usize) -> Self {
        Self {
            max_candidates,
            max_results,
        }
    }

    /// Returns a copy of this budget with a new candidate evaluation limit.
    #[must_use]
    pub const fn with_max_candidates(mut self, max_candidates: usize) -> Self {
        self.max_candidates = max_candidates;
        self
    }

    /// Returns a copy of this budget with a new finding result limit.
    #[must_use]
    pub const fn with_max_results(mut self, max_results: usize) -> Self {
        self.max_results = max_results;
        self
    }

    /// Returns the maximum number of candidate evaluations allowed per scan.
    pub const fn max_candidates(self) -> usize {
        self.max_candidates
    }

    /// Returns the maximum number of findings allowed per scan.
    pub const fn max_results(self) -> usize {
        self.max_results
    }
}

impl Default for ScanBudget {
    fn default() -> Self {
        Self::new(Self::DEFAULT_MAX_CANDIDATES, Self::DEFAULT_MAX_RESULTS)
    }
}

/// Completion outcome of an in-memory scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanStatus {
    /// All registered detectors finished within configured budgets.
    Complete,
    /// Scanning stopped early because a budget limit was exhausted.
    Incomplete(IncompleteReason),
}

/// Deterministic result returned by [`Scanner::scan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanReport {
    findings: Vec<Finding>,
    status: ScanStatus,
    candidates_evaluated: usize,
}

impl ScanReport {
    /// Returns findings sorted canonically by `(span, detector_id, severity)`.
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// Returns the completion status of the scan.
    pub const fn status(&self) -> ScanStatus {
        self.status
    }

    /// Returns `true` if the scan completed without hitting any budget limit.
    pub const fn is_complete(&self) -> bool {
        matches!(self.status, ScanStatus::Complete)
    }

    /// Returns the incompleteness reason when the scan stopped early.
    pub const fn incomplete_reason(&self) -> Option<IncompleteReason> {
        match self.status {
            ScanStatus::Complete => None,
            ScanStatus::Incomplete(reason) => Some(reason),
        }
    }

    /// Returns the total number of candidate evaluations recorded during the scan.
    pub const fn candidates_evaluated(&self) -> usize {
        self.candidates_evaluated
    }
}

/// Read-only metadata describing a registered detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectorMetadata {
    id: DetectorId,
    severity: Severity,
}

impl DetectorMetadata {
    pub(crate) const fn new(id: DetectorId, severity: Severity) -> Self {
        Self { id, severity }
    }

    /// Returns the detector's unique identifier.
    pub const fn id(self) -> DetectorId {
        self.id
    }

    /// Returns the detector's severity.
    pub const fn severity(self) -> Severity {
        self.severity
    }
}

/// Error returned when building a [`Scanner`] with invalid detector registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationError {
    /// Two or more registered detectors share the same [`DetectorId`].
    DuplicateDetector(DetectorId),
}

impl fmt::Display for RegistrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::DuplicateDetector(id) => write!(f, "duplicate detector registration: {id}"),
        }
    }
}

impl Error for RegistrationError {}

/// Error returned when a detector violates scanner invariants during [`Scanner::scan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanError {
    /// A detector produced or emitted an invalid UTF-8 byte span.
    InvalidDetectorSpan {
        detector_id: DetectorId,
        source: SpanError,
    },
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidDetectorSpan {
                detector_id,
                source,
            } => write!(
                f,
                "detector '{detector_id}' produced invalid span: {source}"
            ),
        }
    }
}

impl Error for ScanError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidDetectorSpan { source, .. } => Some(source),
        }
    }
}

/// Builder for constructing a validated, deterministic [`Scanner`].
#[derive(Default)]
pub struct ScannerBuilder {
    budget: ScanBudget,
    detectors: Vec<Box<dyn Detector>>,
}

impl fmt::Debug for ScannerBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScannerBuilder")
            .field("budget", &self.budget)
            .field("detector_count", &self.detectors.len())
            .finish()
    }
}

struct RegisteredDetector {
    metadata: DetectorMetadata,
    detector: Box<dyn Detector>,
}

struct RegisteredDetectorsDebug<'a>(&'a [RegisteredDetector]);

impl fmt::Debug for RegisteredDetectorsDebug<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|entry| &entry.metadata))
            .finish()
    }
}

impl ScannerBuilder {
    /// Configures the execution budget for the built scanner.
    #[must_use]
    pub fn with_budget(mut self, budget: ScanBudget) -> Self {
        self.budget = budget;
        self
    }

    /// Registers a concrete detector implementation.
    #[must_use]
    pub fn register(mut self, detector: impl Detector + 'static) -> Self {
        self.detectors.push(Box::new(detector));
        self
    }

    /// Registers a boxed detector trait object.
    #[must_use]
    pub fn register_boxed(mut self, detector: Box<dyn Detector>) -> Self {
        self.detectors.push(detector);
        self
    }

    /// Canonicalizes detector order by [`DetectorId`] and rejects duplicate IDs.
    pub fn build(self) -> Result<Scanner, RegistrationError> {
        let mut detectors: Vec<RegisteredDetector> = self
            .detectors
            .into_iter()
            .map(|detector| RegisteredDetector {
                metadata: DetectorMetadata::new(detector.id(), detector.severity()),
                detector,
            })
            .collect();

        detectors.sort_by_key(|entry| entry.metadata.id());
        for pair in detectors.windows(2) {
            if let [left, right] = pair
                && left.metadata.id() == right.metadata.id()
            {
                return Err(RegistrationError::DuplicateDetector(left.metadata.id()));
            }
        }

        Ok(Scanner {
            budget: self.budget,
            detectors,
        })
    }
}

/// Synchronous, bounded, deterministic in-memory text scanner.
pub struct Scanner {
    budget: ScanBudget,
    detectors: Vec<RegisteredDetector>,
}

impl fmt::Debug for Scanner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scanner")
            .field("budget", &self.budget)
            .field("detectors", &RegisteredDetectorsDebug(&self.detectors))
            .finish()
    }
}

impl Scanner {
    /// Creates a new [`ScannerBuilder`] with default budgets and no detectors.
    #[must_use]
    pub fn builder() -> ScannerBuilder {
        ScannerBuilder::default()
    }

    /// Returns the configured [`ScanBudget`].
    pub const fn budget(&self) -> ScanBudget {
        self.budget
    }

    /// Iterates over registered detector metadata in canonical [`DetectorId`] order.
    pub fn detectors(&self) -> impl Iterator<Item = DetectorMetadata> + '_ {
        self.detectors.iter().map(|entry| entry.metadata)
    }

    /// Scans `input` synchronously across all registered detectors in canonical order.
    ///
    /// Precedence: an invalid detector span (`ScanError::InvalidDetectorSpan`, corresponding
    /// to internal error status 4) always takes precedence over a budget exhaustion stop
    /// (`ScanStatus::Incomplete`, corresponding to status 3), even if a detector first
    /// triggers a budget latch and then explicitly returns `Err(ScanStop::InvalidSpan(_))`.
    pub fn scan(&self, input: &str) -> Result<ScanReport, ScanError> {
        self.scan_with_state(input, 0, 0)
    }

    /// Starts a per-file session whose candidate and result budgets are shared
    /// by every isolated segment scanned through it.
    pub fn scan_session(&self) -> ScanSession<'_> {
        ScanSession {
            scanner: self,
            candidates_evaluated: 0,
            results_recorded: 0,
            status: ScanStatus::Complete,
        }
    }

    fn scan_with_state(
        &self,
        input: &str,
        initial_candidates: usize,
        initial_results: usize,
    ) -> Result<ScanReport, ScanError> {
        let mut findings = Vec::new();
        let mut status = ScanStatus::Complete;
        let mut candidates_evaluated = initial_candidates;
        let segment_budget = ScanBudget::new(
            self.budget.max_candidates,
            self.budget.max_results.saturating_sub(initial_results),
        );

        for entry in &self.detectors {
            let mut ctx = ScanContext::new(
                input,
                entry.metadata,
                segment_budget,
                candidates_evaluated,
                &mut findings,
            );
            let result = entry.detector.scan(input, &mut ctx);
            candidates_evaluated = ctx.candidates_evaluated();

            let stop = match (ctx.stop(), result.err()) {
                (Some(ScanStop::InvalidSpan(source)), _)
                | (_, Some(ScanStop::InvalidSpan(source))) => Some(ScanStop::InvalidSpan(source)),
                (Some(stop), _) | (None, Some(stop)) => Some(stop),
                (None, None) => None,
            };

            match stop {
                Some(ScanStop::InvalidSpan(source)) => {
                    return Err(ScanError::InvalidDetectorSpan {
                        detector_id: entry.metadata.id(),
                        source,
                    });
                }
                Some(ScanStop::BudgetExhausted(reason)) => {
                    status = ScanStatus::Incomplete(reason);
                    break;
                }
                None => {}
            }
        }

        findings.sort();

        Ok(ScanReport {
            findings,
            status,
            candidates_evaluated,
        })
    }
}

/// Stateful per-file scanner for isolated structured segments.
///
/// Each report contains only the current segment's findings and spans, while
/// candidate evaluation and result limits are cumulative across the session.
pub struct ScanSession<'a> {
    scanner: &'a Scanner,
    candidates_evaluated: usize,
    results_recorded: usize,
    status: ScanStatus,
}

impl fmt::Debug for ScanSession<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ScanSession")
            .field("candidates_evaluated", &self.candidates_evaluated)
            .field("results_recorded", &self.results_recorded)
            .field("status", &self.status)
            .finish()
    }
}

impl ScanSession<'_> {
    /// Scans one isolated segment, or returns the latched incomplete status
    /// without invoking detectors again after a budget stop.
    pub fn scan_segment(&mut self, input: &str) -> Result<ScanReport, ScanError> {
        if let ScanStatus::Incomplete(reason) = self.status {
            return Ok(ScanReport {
                findings: Vec::new(),
                status: ScanStatus::Incomplete(reason),
                candidates_evaluated: self.candidates_evaluated,
            });
        }

        let report = self.scanner.scan_with_state(
            input,
            self.candidates_evaluated,
            self.results_recorded,
        )?;
        self.candidates_evaluated = report.candidates_evaluated;
        self.results_recorded = self.results_recorded.saturating_add(report.findings.len());
        self.status = report.status;
        Ok(report)
    }

    pub const fn status(&self) -> ScanStatus {
        self.status
    }

    pub const fn candidates_evaluated(&self) -> usize {
        self.candidates_evaluated
    }

    pub const fn results_recorded(&self) -> usize {
        self.results_recorded
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{RegistrationError, ScanBudget, ScanError, ScanStatus, Scanner};
    use crate::detector::{Detector, IncompleteReason, ScanContext, ScanStop};
    use crate::finding::{DetectorId, Severity};
    use crate::span::SpanError;

    struct LiteralDetector {
        id: DetectorId,
        severity: Severity,
        needle: &'static str,
        evaluated: Option<Arc<AtomicUsize>>,
    }

    impl Detector for LiteralDetector {
        fn id(&self) -> DetectorId {
            self.id
        }

        fn severity(&self) -> Severity {
            self.severity
        }

        fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
            for (offset, _) in input.match_indices(self.needle) {
                ctx.record_candidate()?;
                if let Some(counter) = &self.evaluated {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                ctx.emit_range(offset, offset + self.needle.len())?;
            }
            Ok(())
        }
    }

    struct BadSpanDetector {
        id: DetectorId,
    }

    impl Detector for BadSpanDetector {
        fn id(&self) -> DetectorId {
            self.id
        }

        fn severity(&self) -> Severity {
            Severity::High
        }

        fn scan(&self, _input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
            ctx.emit_range(1, 2)
        }
    }

    struct BudgetThenInvalidSpanDetector {
        id: DetectorId,
    }

    impl Detector for BudgetThenInvalidSpanDetector {
        fn id(&self) -> DetectorId {
            self.id
        }

        fn severity(&self) -> Severity {
            Severity::Critical
        }

        fn scan(&self, _input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
            // Trigger candidate budget exhaustion latch on ctx, then return InvalidSpan.
            let _ = ctx.record_candidate();
            Err(ScanStop::InvalidSpan(SpanError::InvalidRange {
                start: 5,
                end: 2,
            }))
        }
    }

    #[test]
    fn empty_scanner_completes_cleanly() -> Result<(), Box<dyn Error>> {
        let builder = Scanner::builder().with_budget(
            ScanBudget::default()
                .with_max_candidates(500)
                .with_max_results(50),
        );
        assert!(!format!("{builder:?}").is_empty());

        let scanner = builder.build()?;
        assert_eq!(scanner.budget(), ScanBudget::new(500, 50));
        assert_eq!(scanner.detectors().count(), 0);
        assert!(!format!("{scanner:?}").is_empty());

        let report = scanner.scan("Café 12345678Z")?;
        assert!(report.is_complete());
        assert_eq!(report.status(), ScanStatus::Complete);
        assert_eq!(report.incomplete_reason(), None);
        assert_eq!(report.candidates_evaluated(), 0);
        assert!(report.findings().is_empty());
        Ok(())
    }

    #[test]
    fn rejects_duplicate_detector_id_including_non_adjacent() -> Result<(), Box<dyn Error>> {
        let dup = DetectorId::new("dup_det")?;
        let other = DetectorId::new("middle_det")?;
        let res = Scanner::builder()
            .register(LiteralDetector {
                id: dup,
                severity: Severity::Low,
                needle: "a",
                evaluated: None,
            })
            .register(LiteralDetector {
                id: other,
                severity: Severity::Medium,
                needle: "m",
                evaluated: None,
            })
            .register(LiteralDetector {
                id: dup,
                severity: Severity::High,
                needle: "b",
                evaluated: None,
            })
            .build();

        let Err(reg_err) = res else {
            assert!(res.is_err());
            return Ok(());
        };
        assert_eq!(reg_err, RegistrationError::DuplicateDetector(dup));
        assert!(!reg_err.to_string().is_empty());
        assert!(!format!("{reg_err:?}").is_empty());
        Ok(())
    }

    #[test]
    fn canonicalizes_detector_metadata_and_surfaces_invalid_span() -> Result<(), Box<dyn Error>> {
        let alpha = DetectorId::new("alpha")?;
        let beta = DetectorId::new("beta")?;

        let scanner = Scanner::builder()
            .register(LiteralDetector {
                id: beta,
                severity: Severity::Medium,
                needle: "x",
                evaluated: None,
            })
            .register(BadSpanDetector { id: alpha })
            .build()?;

        let metas: Vec<(DetectorId, Severity)> = scanner
            .detectors()
            .map(|meta| (meta.id(), meta.severity()))
            .collect();
        assert_eq!(
            metas,
            vec![(alpha, Severity::High), (beta, Severity::Medium)]
        );
        assert!(!format!("{scanner:?}").is_empty());

        let err = scanner.scan("€x");
        assert_eq!(
            err,
            Err(ScanError::InvalidDetectorSpan {
                detector_id: alpha,
                source: SpanError::InvalidUtf8Boundary { offset: 1 },
            })
        );
        if let Err(scan_err) = err {
            assert!(scan_err.source().is_some());
            assert!(!scan_err.to_string().is_empty());
            assert!(!format!("{scan_err:?}").is_empty());
        }
        Ok(())
    }

    #[test]
    fn invalid_span_takes_precedence_over_budget_latch() -> Result<(), Box<dyn Error>> {
        let det = DetectorId::new("bad_after_budget")?;
        let scanner = Scanner::builder()
            .with_budget(ScanBudget::new(0, 10))
            .register(BudgetThenInvalidSpanDetector { id: det })
            .build()?;

        let res = scanner.scan("abc");
        assert_eq!(
            res,
            Err(ScanError::InvalidDetectorSpan {
                detector_id: det,
                source: SpanError::InvalidRange { start: 5, end: 2 },
            })
        );
        Ok(())
    }

    #[test]
    fn stops_work_when_candidate_budget_exhausted() -> Result<(), Box<dyn Error>> {
        let alpha = DetectorId::new("alpha")?;
        let beta = DetectorId::new("beta")?;
        let beta_counter = Arc::new(AtomicUsize::new(0));

        let scanner = Scanner::builder()
            .with_budget(ScanBudget::default().with_max_candidates(2))
            .register(LiteralDetector {
                id: alpha,
                severity: Severity::High,
                needle: "TOK",
                evaluated: None,
            })
            .register(LiteralDetector {
                id: beta,
                severity: Severity::Low,
                needle: "TOK",
                evaluated: Some(Arc::clone(&beta_counter)),
            })
            .build()?;

        let report = scanner.scan("TOK TOK TOK")?;
        assert!(!report.is_complete());
        assert_eq!(
            report.incomplete_reason(),
            Some(IncompleteReason::CandidateBudgetExhausted)
        );
        assert_eq!(report.candidates_evaluated(), 2);
        assert_eq!(report.findings().len(), 2);
        assert_eq!(beta_counter.load(Ordering::Relaxed), 0);
        Ok(())
    }

    #[test]
    fn structured_session_shares_candidate_budget_and_latches_consumer_stop()
    -> Result<(), Box<dyn Error>> {
        let alpha = DetectorId::new("alpha")?;
        let evaluated = Arc::new(AtomicUsize::new(0));
        let scanner = Scanner::builder()
            .with_budget(ScanBudget::new(1, 10))
            .register(LiteralDetector {
                id: alpha,
                severity: Severity::High,
                needle: "TOK",
                evaluated: Some(Arc::clone(&evaluated)),
            })
            .build()?;
        let mut session = scanner.scan_session();

        let first = session.scan_segment("TOK")?;
        assert!(first.is_complete());
        assert_eq!(first.findings().len(), 1);
        assert_eq!(first.candidates_evaluated(), 1);
        let second = session.scan_segment("TOK")?;
        assert_eq!(
            second.incomplete_reason(),
            Some(IncompleteReason::CandidateBudgetExhausted)
        );
        assert!(second.findings().is_empty());
        assert_eq!(session.results_recorded(), 1);
        assert_eq!(evaluated.load(Ordering::Relaxed), 1);

        let third = session.scan_segment("TOK")?;
        assert_eq!(third.status(), second.status());
        assert_eq!(third.candidates_evaluated(), 1);
        assert_eq!(evaluated.load(Ordering::Relaxed), 1);
        assert!(!format!("{session:?}").contains("TOK"));
        Ok(())
    }

    #[test]
    fn structured_session_shares_result_budget_without_joining_fields() -> Result<(), Box<dyn Error>>
    {
        let alpha = DetectorId::new("alpha")?;
        let scanner = Scanner::builder()
            .with_budget(ScanBudget::new(10, 1))
            .register(LiteralDetector {
                id: alpha,
                severity: Severity::High,
                needle: "TOK",
                evaluated: None,
            })
            .build()?;
        let mut session = scanner.scan_session();

        assert_eq!(session.scan_segment("TO")?.findings().len(), 0);
        let first = session.scan_segment("TOK")?;
        assert_eq!(first.findings().len(), 1);
        assert!(first.is_complete());
        let second = session.scan_segment("K TOK")?;
        assert_eq!(
            second.incomplete_reason(),
            Some(IncompleteReason::ResultBudgetExhausted)
        );
        assert_eq!(session.results_recorded(), 1);
        assert_eq!(session.candidates_evaluated(), 2);
        Ok(())
    }
}
