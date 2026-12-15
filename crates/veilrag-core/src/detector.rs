use std::fmt;

use crate::finding::{DetectorId, Finding, Severity};
use crate::scanner::{DetectorMetadata, ScanBudget};
use crate::span::{Span, SpanError};

/// Reason a scan stopped before evaluating all detectors and candidates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncompleteReason {
    /// The configured maximum candidate evaluation budget was exhausted.
    CandidateBudgetExhausted,
    /// The configured maximum finding result budget was exhausted.
    ResultBudgetExhausted,
}

impl fmt::Display for IncompleteReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::CandidateBudgetExhausted => f.write_str("candidate evaluation budget exhausted"),
            Self::ResultBudgetExhausted => f.write_str("finding result budget exhausted"),
        }
    }
}

/// Control-flow stop signal returned by [`Detector::scan`] and [`ScanContext`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanStop {
    /// Scanning stopped because a budget limit was reached.
    BudgetExhausted(IncompleteReason),
    /// A detector attempted to emit or construct an invalid byte span.
    InvalidSpan(SpanError),
}

impl fmt::Display for ScanStop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::BudgetExhausted(reason) => write!(f, "scan stopped: {reason}"),
            Self::InvalidSpan(err) => write!(f, "scan stopped: {err}"),
        }
    }
}

impl From<SpanError> for ScanStop {
    fn from(error: SpanError) -> Self {
        Self::InvalidSpan(error)
    }
}

/// Object-safe synchronous detector interface over in-memory UTF-8 text.
pub trait Detector: Send + Sync {
    /// Returns the detector's unique canonical identifier.
    fn id(&self) -> DetectorId;

    /// Returns the default severity assigned to findings from this detector.
    fn severity(&self) -> Severity;

    /// Scans `input` and reports candidates and findings via `ctx`.
    ///
    /// Detectors should call [`ScanContext::record_candidate`] once per candidate
    /// before validating or emitting a span so candidate budgets bound work early.
    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop>;
}

/// Bounded per-scan execution context shared across detectors during a single scan.
pub struct ScanContext<'a> {
    input: &'a str,
    detector_id: DetectorId,
    severity: Severity,
    budget: ScanBudget,
    candidates_evaluated: usize,
    findings: &'a mut Vec<Finding>,
    stop: Option<ScanStop>,
}

impl fmt::Debug for ScanContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanContext")
            .field("input_len", &self.input.len())
            .field("detector_id", &self.detector_id)
            .field("severity", &self.severity)
            .field("budget", &self.budget)
            .field("candidates_evaluated", &self.candidates_evaluated)
            .field("findings_count", &self.findings.len())
            .field("stop", &self.stop)
            .finish()
    }
}

impl<'a> ScanContext<'a> {
    pub(crate) fn new(
        input: &'a str,
        metadata: DetectorMetadata,
        budget: ScanBudget,
        candidates_evaluated: usize,
        findings: &'a mut Vec<Finding>,
    ) -> Self {
        Self {
            input,
            detector_id: metadata.id(),
            severity: metadata.severity(),
            budget,
            candidates_evaluated,
            findings,
            stop: None,
        }
    }

    pub(crate) const fn stop(&self) -> Option<ScanStop> {
        self.stop
    }

    /// Records evaluation of one candidate against the candidate budget.
    pub fn record_candidate(&mut self) -> Result<(), ScanStop> {
        if let Some(stop) = self.stop {
            return Err(stop);
        }
        if self.candidates_evaluated >= self.budget.max_candidates() {
            let stop = ScanStop::BudgetExhausted(IncompleteReason::CandidateBudgetExhausted);
            self.stop = Some(stop);
            return Err(stop);
        }
        self.candidates_evaluated = self.candidates_evaluated.saturating_add(1);
        Ok(())
    }

    /// Re-validates `span` against the active input and records a finding if within result budget.
    pub fn emit_span(&mut self, span: Span) -> Result<(), ScanStop> {
        if let Some(stop) = self.stop {
            return Err(stop);
        }
        let valid_span = match span.validate(self.input) {
            Ok(valid) => valid,
            Err(err) => {
                let stop = ScanStop::InvalidSpan(err);
                self.stop = Some(stop);
                return Err(stop);
            }
        };
        self.push_validated_span(valid_span)
    }

    /// Validates `[start, end)` against the active input and records a finding if within result budget.
    pub fn emit_range(&mut self, start: usize, end: usize) -> Result<(), ScanStop> {
        if let Some(stop) = self.stop {
            return Err(stop);
        }
        let valid_span = match Span::new(self.input, start, end) {
            Ok(valid) => valid,
            Err(err) => {
                let stop = ScanStop::InvalidSpan(err);
                self.stop = Some(stop);
                return Err(stop);
            }
        };
        self.push_validated_span(valid_span)
    }

    /// Returns the number of candidates evaluated so far in this scan.
    pub const fn candidates_evaluated(&self) -> usize {
        self.candidates_evaluated
    }

    /// Returns the number of findings recorded so far in this scan.
    pub fn findings_count(&self) -> usize {
        self.findings.len()
    }

    /// Returns the active budget for this scan.
    pub const fn budget(&self) -> ScanBudget {
        self.budget
    }

    fn push_validated_span(&mut self, span: Span) -> Result<(), ScanStop> {
        if self.findings.len() >= self.budget.max_results() {
            let stop = ScanStop::BudgetExhausted(IncompleteReason::ResultBudgetExhausted);
            self.stop = Some(stop);
            return Err(stop);
        }
        self.findings
            .push(Finding::new(self.detector_id, span, self.severity));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{IncompleteReason, ScanContext, ScanStop};
    use crate::finding::{DetectorId, Severity};
    use crate::scanner::{DetectorMetadata, ScanBudget};
    use crate::span::{Span, SpanError};

    #[test]
    fn context_latches_candidate_budget_and_ignores_further_mutations()
    -> Result<(), Box<dyn std::error::Error>> {
        let input = "Café 12345678Z";
        let metadata = DetectorMetadata::new(DetectorId::new("test_det")?, Severity::High);
        let budget = ScanBudget::new(2, 10);
        let mut findings = Vec::new();
        let mut ctx = ScanContext::new(input, metadata, budget, 0, &mut findings);

        assert_eq!(ctx.budget(), budget);
        assert_eq!(ctx.record_candidate(), Ok(()));
        assert_eq!(ctx.record_candidate(), Ok(()));
        assert_eq!(ctx.candidates_evaluated(), 2);

        let third = ctx.record_candidate();
        assert_eq!(
            third,
            Err(ScanStop::BudgetExhausted(
                IncompleteReason::CandidateBudgetExhausted
            ))
        );
        // Subsequent emit_range sees the latched stop and does not push findings.
        let after = ctx.emit_range(6, 15);
        assert_eq!(
            after,
            Err(ScanStop::BudgetExhausted(
                IncompleteReason::CandidateBudgetExhausted
            ))
        );
        assert_eq!(ctx.candidates_evaluated(), 2);
        assert_eq!(ctx.findings_count(), 0);
        assert!(findings.is_empty());
        Ok(())
    }

    #[test]
    fn context_latches_result_budget_and_retains_prior_findings()
    -> Result<(), Box<dyn std::error::Error>> {
        let input = "aa bb cc";
        let metadata = DetectorMetadata::new(DetectorId::new("test_det")?, Severity::Medium);
        let mut findings = Vec::new();
        let mut ctx = ScanContext::new(input, metadata, ScanBudget::new(10, 2), 0, &mut findings);

        assert_eq!(ctx.emit_range(0, 2), Ok(()));
        let second = Span::new(input, 3, 5)?;
        assert_eq!(ctx.emit_span(second), Ok(()));
        assert_eq!(ctx.findings_count(), 2);

        let third = ctx.emit_range(6, 8);
        assert_eq!(
            third,
            Err(ScanStop::BudgetExhausted(
                IncompleteReason::ResultBudgetExhausted
            ))
        );
        assert_eq!(ctx.findings_count(), 2);
        assert_eq!(findings.len(), 2);
        Ok(())
    }

    #[test]
    fn context_revalidates_foreign_span_out_of_bounds_and_latches()
    -> Result<(), Box<dyn std::error::Error>> {
        let foreign_span = Span::new("0123456789", 5, 10)?;
        let metadata = DetectorMetadata::new(DetectorId::new("test_det")?, Severity::Low);
        let mut findings = Vec::new();
        let mut ctx = ScanContext::new("abc", metadata, ScanBudget::default(), 0, &mut findings);

        let expected = ScanStop::InvalidSpan(SpanError::OutOfBounds {
            start: 5,
            end: 10,
            input_len: 3,
        });
        assert_eq!(ctx.emit_span(foreign_span), Err(expected));
        // Latched stop blocks subsequent valid emissions and candidate recordings.
        assert_eq!(ctx.emit_range(0, 1), Err(expected));
        assert_eq!(ctx.record_candidate(), Err(expected));
        assert!(findings.is_empty());
        Ok(())
    }

    #[test]
    fn context_revalidates_foreign_span_invalid_utf8_boundary_and_latches()
    -> Result<(), Box<dyn std::error::Error>> {
        let foreign_span = Span::new("abcd", 1, 3)?;
        let metadata = DetectorMetadata::new(DetectorId::new("test_det")?, Severity::Low);
        let mut findings = Vec::new();
        let mut ctx = ScanContext::new("€a", metadata, ScanBudget::default(), 0, &mut findings);

        let expected = ScanStop::InvalidSpan(SpanError::InvalidUtf8Boundary { offset: 1 });
        assert_eq!(ctx.emit_span(foreign_span), Err(expected));
        // Latched stop blocks subsequent valid emissions and candidate recordings.
        assert_eq!(ctx.emit_range(0, 3), Err(expected));
        assert_eq!(ctx.record_candidate(), Err(expected));
        assert!(findings.is_empty());
        Ok(())
    }

    #[test]
    fn context_debug_and_stop_diagnostics_are_non_empty_and_omit_input()
    -> Result<(), Box<dyn std::error::Error>> {
        let marker = "SYNTH_CTX_SECRET_TOKEN";
        let input = format!("€{marker}");
        let metadata = DetectorMetadata::new(DetectorId::new("test_det")?, Severity::Low);
        let mut findings = Vec::new();
        let ctx = ScanContext::new(&input, metadata, ScanBudget::default(), 0, &mut findings);

        let debug_text = format!("{ctx:?}");
        assert!(!debug_text.is_empty());
        assert!(!debug_text.contains(marker));

        for reason in [
            IncompleteReason::CandidateBudgetExhausted,
            IncompleteReason::ResultBudgetExhausted,
        ] {
            let display = reason.to_string();
            let debug = format!("{reason:?}");
            assert!(!display.is_empty());
            assert!(!debug.is_empty());
            let stop = ScanStop::BudgetExhausted(reason);
            assert!(!stop.to_string().is_empty());
            assert!(!format!("{stop:?}").is_empty());
        }

        let invalid_stop = ScanStop::from(SpanError::InvalidUtf8Boundary { offset: 1 });
        assert!(!invalid_stop.to_string().is_empty());
        assert!(!format!("{invalid_stop:?}").is_empty());
        Ok(())
    }
}
