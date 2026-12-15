use std::error::Error;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use veilrag_core::{
    Detector, DetectorId, DetectorIdError, DetectorMetadata, Finding, IncompleteReason,
    ParseSeverityError, RegistrationError, ScanBudget, ScanContext, ScanError, ScanReport,
    ScanStatus, ScanStop, Scanner, Severity, Span, SpanError,
};

/// Deterministic SplitMix64 PRNG for reproducible property tests without external crates.
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive == 0 {
            return 0;
        }
        let bound = u64::try_from(upper_exclusive).unwrap_or(u64::MAX);
        usize::try_from(self.next_u64() % bound).unwrap_or(0)
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.next_usize(i + 1);
            items.swap(i, j);
        }
    }
}

/// Synthetic substring detector for integration tests.
struct SubstringDetector {
    id: DetectorId,
    severity: Severity,
    needle: &'static str,
    candidate_hits: Option<Arc<AtomicUsize>>,
    emit_hits: Option<Arc<AtomicUsize>>,
}

impl SubstringDetector {
    fn new(id: DetectorId, severity: Severity, needle: &'static str) -> Self {
        Self {
            id,
            severity,
            needle,
            candidate_hits: None,
            emit_hits: None,
        }
    }

    fn with_counters(
        mut self,
        candidate_hits: Arc<AtomicUsize>,
        emit_hits: Arc<AtomicUsize>,
    ) -> Self {
        self.candidate_hits = Some(candidate_hits);
        self.emit_hits = Some(emit_hits);
        self
    }
}

impl Detector for SubstringDetector {
    fn id(&self) -> DetectorId {
        self.id
    }

    fn severity(&self) -> Severity {
        self.severity
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        if self.needle.is_empty() {
            return Ok(());
        }
        let mut cursor = 0usize;
        while let Some(tail) = input.get(cursor..) {
            let Some(rel) = tail.find(self.needle) else {
                break;
            };
            let start = cursor + rel;
            let end = start + self.needle.len();
            ctx.record_candidate()?;
            if let Some(counter) = &self.candidate_hits {
                counter.fetch_add(1, Ordering::Relaxed);
            }
            ctx.emit_range(start, end)?;
            if let Some(counter) = &self.emit_hits {
                counter.fetch_add(1, Ordering::Relaxed);
            }
            cursor = start + self.needle.len();
        }
        Ok(())
    }
}

/// Candidate-heavy detector: evaluates every token word as a candidate, emits only matching ones.
struct CandidateHeavyDetector {
    id: DetectorId,
    severity: Severity,
    emit_token: &'static str,
    evaluated_after_budget: Arc<AtomicUsize>,
}

impl Detector for CandidateHeavyDetector {
    fn id(&self) -> DetectorId {
        self.id
    }

    fn severity(&self) -> Severity {
        self.severity
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        let mut start: Option<usize> = None;
        for (idx, ch) in input.char_indices() {
            if ch.is_whitespace() {
                if let Some(token_start) = start.take() {
                    ctx.record_candidate()?;
                    self.evaluated_after_budget.fetch_add(1, Ordering::Relaxed);
                    if input.get(token_start..idx) == Some(self.emit_token) {
                        ctx.emit_range(token_start, idx)?;
                    }
                }
            } else if start.is_none() {
                start = Some(idx);
            }
        }
        if let Some(token_start) = start {
            ctx.record_candidate()?;
            self.evaluated_after_budget.fetch_add(1, Ordering::Relaxed);
            if input.get(token_start..input.len()) == Some(self.emit_token) {
                ctx.emit_range(token_start, input.len())?;
            }
        }
        Ok(())
    }
}

/// Detector that emits fixed byte ranges (optionally via `Span::new` or `ctx.emit_range`).
struct FixedRangeDetector {
    id: DetectorId,
    severity: Severity,
    ranges: Vec<(usize, usize)>,
    via_span_new: bool,
}

impl Detector for FixedRangeDetector {
    fn id(&self) -> DetectorId {
        self.id
    }

    fn severity(&self) -> Severity {
        self.severity
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        for &(start, end) in &self.ranges {
            ctx.record_candidate()?;
            if self.via_span_new {
                let span = Span::new(input, start, end)?;
                ctx.emit_span(span)?;
            } else {
                ctx.emit_range(start, end)?;
            }
        }
        Ok(())
    }
}

/// Adversarial detector that deliberately ignores all `Err(ScanStop)` responses and returns `Ok(())`.
struct AdversarialIgnoringDetector {
    id: DetectorId,
    severity: Severity,
    attempts: usize,
    emit_invalid_at_end: bool,
}

impl Detector for AdversarialIgnoringDetector {
    fn id(&self) -> DetectorId {
        self.id
    }

    fn severity(&self) -> Severity {
        self.severity
    }

    fn scan(&self, input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        for _ in 0..self.attempts {
            let _ = ctx.record_candidate();
            if !input.is_empty() {
                let first_end = input
                    .char_indices()
                    .nth(1)
                    .map_or(input.len(), |(idx, _)| idx);
                let _ = ctx.emit_range(0, first_end);
            }
        }
        if self.emit_invalid_at_end {
            let _ = ctx.emit_range(input.len() + 1, input.len() + 2);
        }
        Ok(())
    }
}

/// Detector that constructs a valid `Span` from a foreign string and emits it via `ctx.emit_span`.
struct ForeignSpanDetector {
    id: DetectorId,
    foreign_span: Span,
}

impl Detector for ForeignSpanDetector {
    fn id(&self) -> DetectorId {
        self.id
    }

    fn severity(&self) -> Severity {
        Severity::High
    }

    fn scan(&self, _input: &str, ctx: &mut ScanContext<'_>) -> Result<(), ScanStop> {
        ctx.emit_span(self.foreign_span)
    }
}

// ---------------------------------------------------------------------------
// T02.1 — Span validation & UTF-8 boundary tests
// ---------------------------------------------------------------------------

#[test]
fn t02_1_span_accepts_accented_and_multibyte_utf8_and_rejects_invalid_boundaries()
-> Result<(), Box<dyn Error>> {
    let accented = "Café 12345678Z";
    let token_span = Span::new(accented, 6, 15)?;
    assert_eq!(token_span.start(), 6);
    assert_eq!(token_span.end(), 15);
    assert_eq!(token_span.len(), 9);
    assert!(!token_span.is_empty());
    assert_eq!(token_span.as_range(), 6..15);
    assert_eq!(token_span.slice(accented), Some("12345678Z"));
    assert_eq!(token_span.validate(accented)?, token_span);

    let multibyte = "€😀TOKEN";
    assert_eq!(Span::new(multibyte, 0, 3)?.slice(multibyte), Some("€"));
    assert_eq!(Span::new(multibyte, 3, 7)?.slice(multibyte), Some("😀"));
    assert_eq!(Span::new(multibyte, 7, 12)?.slice(multibyte), Some("TOKEN"));

    // Mid-UTF-8 start and end rejections across 2-, 3-, and 4-byte characters.
    assert_eq!(
        Span::new(accented, 4, 6),
        Err(SpanError::InvalidUtf8Boundary { offset: 4 })
    );
    assert_eq!(
        Span::new(accented, 3, 4),
        Err(SpanError::InvalidUtf8Boundary { offset: 4 })
    );
    assert_eq!(
        Span::new(multibyte, 1, 3),
        Err(SpanError::InvalidUtf8Boundary { offset: 1 })
    );
    assert_eq!(
        Span::new(multibyte, 0, 2),
        Err(SpanError::InvalidUtf8Boundary { offset: 2 })
    );
    assert_eq!(
        Span::new(multibyte, 4, 7),
        Err(SpanError::InvalidUtf8Boundary { offset: 4 })
    );
    assert_eq!(
        Span::new(multibyte, 3, 6),
        Err(SpanError::InvalidUtf8Boundary { offset: 6 })
    );

    // Out-of-bounds, inverted range, and empty span rejections.
    assert_eq!(
        Span::new(multibyte, 0, multibyte.len() + 1),
        Err(SpanError::OutOfBounds {
            start: 0,
            end: multibyte.len() + 1,
            input_len: multibyte.len(),
        })
    );
    assert_eq!(
        Span::new(multibyte, 7, 3),
        Err(SpanError::InvalidRange { start: 7, end: 3 })
    );
    assert_eq!(
        Span::new(multibyte, 3, 3),
        Err(SpanError::Empty { offset: 3 })
    );

    // Privacy: SpanError Display and Debug must never disclose source text.
    let secret_marker = "SYNTH_SOURCE_SECRET_MARKER_01";
    let input = format!("€{secret_marker}");
    for candidate in [
        Span::new(&input, 9, 2),
        Span::new(&input, 0, input.len() + 10),
        Span::new(&input, 1, 3),
        Span::new(&input, 0, 0),
    ] {
        let Err(err) = candidate else {
            assert!(candidate.is_err());
            continue;
        };
        assert!(!err.to_string().contains(secret_marker));
        assert!(!format!("{err:?}").contains(secret_marker));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// T02.2 — Finding, DetectorId & Severity tests
// ---------------------------------------------------------------------------

#[test]
fn t02_2_finding_privacy_detector_id_and_severity_contract() -> Result<(), Box<dyn Error>> {
    let content_marker = "SYNTH_PRIVATE_CONTENT_ABC123";
    let path_marker = "/srv/SYNTH_PRIVATE_DIR_XYZ987/doc.txt";
    let input = format!("path={path_marker} payload={content_marker} tail");
    let content_start = input
        .find(content_marker)
        .ok_or("content marker must exist in synthetic input")?;
    let span = Span::new(&input, content_start, content_start + content_marker.len())?;

    let id = DetectorId::new("synthetic_id-1")?;
    assert_eq!(id.as_str(), "synthetic_id-1");
    assert_eq!(id.to_string(), "synthetic_id-1");

    assert_eq!(DetectorId::new(""), Err(DetectorIdError::Empty));
    assert_eq!(
        DetectorId::new("9abc"),
        Err(DetectorIdError::InvalidStartByte)
    );
    assert_eq!(
        DetectorId::new("-abc"),
        Err(DetectorIdError::InvalidStartByte)
    );
    assert_eq!(
        DetectorId::new("Abc"),
        Err(DetectorIdError::InvalidStartByte)
    );
    assert_eq!(
        DetectorId::new("ab/c"),
        Err(DetectorIdError::InvalidByte { index: 2 })
    );

    assert!(Severity::Low < Severity::Medium);
    assert!(Severity::Medium < Severity::High);
    assert!(Severity::High < Severity::Critical);
    assert_eq!("LOW".parse::<Severity>()?, Severity::Low);
    assert_eq!("medium".parse::<Severity>()?, Severity::Medium);
    assert_eq!("HiGh".parse::<Severity>()?, Severity::High);
    assert_eq!("CRITICAL".parse::<Severity>()?, Severity::Critical);

    let bad_severity = "SYNTH_SECRET_SEVERITY_INPUT";
    let Err(parse_err) = bad_severity.parse::<Severity>() else {
        assert!(bad_severity.parse::<Severity>().is_err());
        return Ok(());
    };
    assert_eq!(parse_err, ParseSeverityError);
    assert!(!parse_err.to_string().is_empty());
    assert!(!parse_err.to_string().contains(bad_severity));
    assert!(!format!("{parse_err:?}").contains(bad_severity));

    let finding = Finding::new(id, span, Severity::Critical);
    assert_eq!(finding.detector_id(), id);
    assert_eq!(finding.span(), span);
    assert_eq!(finding.severity(), Severity::Critical);

    let assert_omits_markers = |text: &str| {
        assert!(!text.is_empty());
        assert!(!text.contains(content_marker));
        assert!(!text.contains(path_marker));
    };

    assert_omits_markers(&format!("{finding:?}"));
    assert_omits_markers(&format!("{finding:#?}"));

    // Matching complete scan report privacy check.
    let complete_scanner = Scanner::builder()
        .register(SubstringDetector::new(id, Severity::High, content_marker))
        .build()?;
    let complete_report = complete_scanner.scan(&input)?;
    assert!(complete_report.is_complete());
    assert_eq!(complete_report.findings().len(), 1);
    assert_omits_markers(&format!("{complete_report:?}"));
    assert_omits_markers(&format!("{complete_report:#?}"));

    // Incomplete scan report privacy check.
    let incomplete_scanner = Scanner::builder()
        .with_budget(ScanBudget::new(10, 0))
        .register(SubstringDetector::new(id, Severity::High, content_marker))
        .build()?;
    let incomplete_report = incomplete_scanner.scan(&input)?;
    assert!(!incomplete_report.is_complete());
    assert_omits_markers(&format!("{incomplete_report:?}"));
    assert_omits_markers(&format!("{incomplete_report:#?}"));

    // InvalidDetectorSpan error privacy check.
    let err_input = format!("€{path_marker} {content_marker}");
    let err_scanner = Scanner::builder()
        .register(FixedRangeDetector {
            id,
            severity: Severity::High,
            ranges: vec![(1, 3)],
            via_span_new: false,
        })
        .build()?;
    let Err(scan_err) = err_scanner.scan(&err_input) else {
        assert!(err_scanner.scan(&err_input).is_err());
        return Ok(());
    };
    assert_omits_markers(&scan_err.to_string());
    assert_omits_markers(&format!("{scan_err:?}"));
    assert_omits_markers(&format!("{scan_err:#?}"));

    Ok(())
}

// ---------------------------------------------------------------------------
// T02.3 — Detector trait on empty, non-matching, and matching inputs
// ---------------------------------------------------------------------------

#[test]
fn t02_3_detector_on_empty_non_matching_and_accented_matching_inputs() -> Result<(), Box<dyn Error>>
{
    let detector_id = DetectorId::new("synthetic_dni")?;
    let boxed: Box<dyn Detector> = Box::new(SubstringDetector::new(
        detector_id,
        Severity::High,
        "12345678Z",
    ));
    let scanner = Scanner::builder().register_boxed(boxed).build()?;

    let empty_report = scanner.scan("")?;
    assert!(empty_report.is_complete());
    assert_eq!(empty_report.status(), ScanStatus::Complete);
    assert_eq!(empty_report.candidates_evaluated(), 0);
    assert!(empty_report.findings().is_empty());

    let clean_report = scanner.scan("Café sin coincidencias €😀")?;
    assert!(clean_report.is_complete());
    assert_eq!(clean_report.candidates_evaluated(), 0);
    assert!(clean_report.findings().is_empty());

    let accented = "Café 12345678Z";
    let match_report = scanner.scan(accented)?;
    assert!(match_report.is_complete());
    assert_eq!(match_report.candidates_evaluated(), 1);
    assert_eq!(
        match_report.findings(),
        &[Finding::new(
            detector_id,
            Span::new(accented, 6, 15)?,
            Severity::High
        )]
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// T02.4 — Registration order invariance, duplicate rejection, invalid span error
// ---------------------------------------------------------------------------

#[test]
fn t02_4_opposite_registration_order_produces_identical_reports() -> Result<(), Box<dyn Error>> {
    let alpha = DetectorId::new("alpha")?;
    let beta = DetectorId::new("beta")?;
    let input = "Café ALPHA_BETA_TOKEN €😀";
    // Interleaved, overlapping same-start, and identical spans across two detectors.
    let alpha_ranges = vec![(17, 22), (6, 11), (6, 16), (0, 5)];
    let beta_ranges = vec![(6, 16), (6, 11), (12, 16), (23, 26)];

    let scanner_ab = Scanner::builder()
        .register(FixedRangeDetector {
            id: alpha,
            severity: Severity::Medium,
            ranges: alpha_ranges.clone(),
            via_span_new: false,
        })
        .register(FixedRangeDetector {
            id: beta,
            severity: Severity::High,
            ranges: beta_ranges.clone(),
            via_span_new: true,
        })
        .build()?;

    let scanner_ba = Scanner::builder()
        .register(FixedRangeDetector {
            id: beta,
            severity: Severity::High,
            ranges: beta_ranges,
            via_span_new: true,
        })
        .register(FixedRangeDetector {
            id: alpha,
            severity: Severity::Medium,
            ranges: alpha_ranges,
            via_span_new: false,
        })
        .build()?;

    let report_ab = scanner_ab.scan(input)?;
    let report_ba = scanner_ba.scan(input)?;
    assert_eq!(report_ab, report_ba);
    assert!(report_ab.is_complete());
    assert_eq!(report_ab.findings().len(), 8);

    // Confirm canonical sort order: (span.start, span.end, detector_id, severity).
    for pair in report_ab.findings().windows(2) {
        if let [left, right] = pair {
            assert!(left <= right);
        }
    }

    // Identical spans [6, 11) and [6, 16) must place alpha before beta.
    let expected = vec![
        Finding::new(alpha, Span::new(input, 0, 5)?, Severity::Medium),
        Finding::new(alpha, Span::new(input, 6, 11)?, Severity::Medium),
        Finding::new(beta, Span::new(input, 6, 11)?, Severity::High),
        Finding::new(alpha, Span::new(input, 6, 16)?, Severity::Medium),
        Finding::new(beta, Span::new(input, 6, 16)?, Severity::High),
        Finding::new(beta, Span::new(input, 12, 16)?, Severity::High),
        Finding::new(alpha, Span::new(input, 17, 22)?, Severity::Medium),
        Finding::new(beta, Span::new(input, 23, 26)?, Severity::High),
    ];
    assert_eq!(report_ab.findings(), expected.as_slice());
    Ok(())
}

#[test]
fn t02_4_duplicate_registration_and_invalid_detector_spans_are_rejected()
-> Result<(), Box<dyn Error>> {
    let dup = DetectorId::new("duplicate_detector")?;
    let other = DetectorId::new("other_detector")?;
    let build_err = Scanner::builder()
        .register(SubstringDetector::new(dup, Severity::Low, "a"))
        .register(SubstringDetector::new(dup, Severity::Critical, "b"))
        .build();
    assert_eq!(
        build_err.err(),
        Some(RegistrationError::DuplicateDetector(dup))
    );

    // Non-adjacent duplicate detector registration `[dup, other, dup]` must also fail.
    let non_adj_err = Scanner::builder()
        .register(SubstringDetector::new(dup, Severity::Low, "a"))
        .register(SubstringDetector::new(other, Severity::Medium, "m"))
        .register(SubstringDetector::new(dup, Severity::High, "b"))
        .build();
    assert_eq!(
        non_adj_err.err(),
        Some(RegistrationError::DuplicateDetector(dup))
    );

    // Invalid span via ctx.emit_range.
    let bad_emit = DetectorId::new("bad_emit")?;
    let scanner_emit = Scanner::builder()
        .register(FixedRangeDetector {
            id: bad_emit,
            severity: Severity::High,
            ranges: vec![(1, 3)],
            via_span_new: false,
        })
        .build()?;
    let err_emit = scanner_emit.scan("€abc");
    assert_eq!(
        err_emit,
        Err(ScanError::InvalidDetectorSpan {
            detector_id: bad_emit,
            source: SpanError::InvalidUtf8Boundary { offset: 1 },
        })
    );

    // Invalid span returned directly via Span::new(...)?.
    let bad_span_new = DetectorId::new("bad_span_new")?;
    let scanner_new = Scanner::builder()
        .register(FixedRangeDetector {
            id: bad_span_new,
            severity: Severity::High,
            ranges: vec![(2, 1)],
            via_span_new: true,
        })
        .build()?;
    let err_new = scanner_new.scan("abc");
    assert_eq!(
        err_new,
        Err(ScanError::InvalidDetectorSpan {
            detector_id: bad_span_new,
            source: SpanError::InvalidRange { start: 2, end: 1 },
        })
    );

    // Valid Span built from a foreign string and emitted via ctx.emit_span must be re-validated.
    let foreign_id = DetectorId::new("foreign_span_det")?;
    let foreign_oob = Span::new("0123456789", 5, 10)?;
    let scanner_foreign_oob = Scanner::builder()
        .register(ForeignSpanDetector {
            id: foreign_id,
            foreign_span: foreign_oob,
        })
        .build()?;
    assert_eq!(
        scanner_foreign_oob.scan("abc"),
        Err(ScanError::InvalidDetectorSpan {
            detector_id: foreign_id,
            source: SpanError::OutOfBounds {
                start: 5,
                end: 10,
                input_len: 3,
            },
        })
    );

    let foreign_utf8 = Span::new("abcd", 1, 3)?;
    let scanner_foreign_utf8 = Scanner::builder()
        .register(ForeignSpanDetector {
            id: foreign_id,
            foreign_span: foreign_utf8,
        })
        .build()?;
    assert_eq!(
        scanner_foreign_utf8.scan("€a"),
        Err(ScanError::InvalidDetectorSpan {
            detector_id: foreign_id,
            source: SpanError::InvalidUtf8Boundary { offset: 1 },
        })
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// T02.5 — Exact budget boundaries, zero budgets, adversarial detectors, order invariance
// ---------------------------------------------------------------------------

#[test]
fn t02_5_candidate_budget_exact_boundaries_limit_minus_one_exact_plus_one()
-> Result<(), Box<dyn Error>> {
    let det_id = DetectorId::new("cand_boundary")?;
    let limit = 4usize;

    // limit - 1 candidates (3 words) -> Complete.
    let counter_below = Arc::new(AtomicUsize::new(0));
    let scanner_below = Scanner::builder()
        .with_budget(ScanBudget::new(limit, 100))
        .register(CandidateHeavyDetector {
            id: det_id,
            severity: Severity::Medium,
            emit_token: "HIT",
            evaluated_after_budget: Arc::clone(&counter_below),
        })
        .build()?;
    let report_below = scanner_below.scan("w1 HIT w3")?;
    assert!(report_below.is_complete());
    assert_eq!(report_below.candidates_evaluated(), limit - 1);
    assert_eq!(counter_below.load(Ordering::Relaxed), limit - 1);
    assert_eq!(report_below.findings().len(), 1);

    // Exact limit candidates (4 words) -> Complete.
    let counter_exact = Arc::new(AtomicUsize::new(0));
    let scanner_exact = Scanner::builder()
        .with_budget(ScanBudget::new(limit, 100))
        .register(CandidateHeavyDetector {
            id: det_id,
            severity: Severity::Medium,
            emit_token: "HIT",
            evaluated_after_budget: Arc::clone(&counter_exact),
        })
        .build()?;
    let report_exact = scanner_exact.scan("w1 HIT w3 HIT")?;
    assert!(report_exact.is_complete());
    assert_eq!(report_exact.candidates_evaluated(), limit);
    assert_eq!(counter_exact.load(Ordering::Relaxed), limit);
    assert_eq!(report_exact.findings().len(), 2);

    // Exact limit + 1 candidates (5 words) -> Incomplete.
    let counter_plus_one = Arc::new(AtomicUsize::new(0));
    let scanner_plus_one = Scanner::builder()
        .with_budget(ScanBudget::new(limit, 100))
        .register(CandidateHeavyDetector {
            id: det_id,
            severity: Severity::Medium,
            emit_token: "HIT",
            evaluated_after_budget: Arc::clone(&counter_plus_one),
        })
        .build()?;
    let report_plus_one = scanner_plus_one.scan("w1 HIT w3 HIT HIT")?;
    assert!(!report_plus_one.is_complete());
    assert_eq!(
        report_plus_one.incomplete_reason(),
        Some(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(report_plus_one.candidates_evaluated(), limit);
    assert_eq!(counter_plus_one.load(Ordering::Relaxed), limit);
    assert_eq!(report_plus_one.findings().len(), 2);

    // Beyond limit + 1 candidates (7 words) -> proves work halts immediately at limit.
    let counter_over = Arc::new(AtomicUsize::new(0));
    let scanner_over = Scanner::builder()
        .with_budget(ScanBudget::new(limit, 100))
        .register(CandidateHeavyDetector {
            id: det_id,
            severity: Severity::Medium,
            emit_token: "HIT",
            evaluated_after_budget: Arc::clone(&counter_over),
        })
        .build()?;
    let report_over = scanner_over.scan("w1 HIT w3 HIT HIT w6 w7")?;
    assert!(!report_over.is_complete());
    assert_eq!(
        report_over.incomplete_reason(),
        Some(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(report_over.candidates_evaluated(), limit);
    assert_eq!(counter_over.load(Ordering::Relaxed), limit);
    assert_eq!(report_over.findings().len(), 2);
    Ok(())
}

#[test]
fn t02_5_result_budget_exact_boundaries_limit_minus_one_exact_plus_one()
-> Result<(), Box<dyn Error>> {
    let det_id = DetectorId::new("res_boundary")?;
    let limit = 3usize;

    let make_scanner =
        || -> Result<(Scanner, Arc<AtomicUsize>, Arc<AtomicUsize>), RegistrationError> {
            let cand_hits = Arc::new(AtomicUsize::new(0));
            let emit_hits = Arc::new(AtomicUsize::new(0));
            let scanner = Scanner::builder()
                .with_budget(ScanBudget::new(100, limit))
                .register(
                    SubstringDetector::new(det_id, Severity::High, "TOK")
                        .with_counters(Arc::clone(&cand_hits), Arc::clone(&emit_hits)),
                )
                .build()?;
            Ok((scanner, cand_hits, emit_hits))
        };

    // limit - 1 (2 matches) -> Complete.
    let (scanner, _, emit_hits) = make_scanner()?;
    let r_below = scanner.scan("TOK TOK")?;
    assert!(r_below.is_complete());
    assert_eq!(r_below.findings().len(), limit - 1);
    assert_eq!(emit_hits.load(Ordering::Relaxed), limit - 1);

    // Exact limit (3 matches) -> Complete.
    let (scanner, _, emit_hits) = make_scanner()?;
    let r_exact = scanner.scan("TOK TOK TOK")?;
    assert!(r_exact.is_complete());
    assert_eq!(r_exact.findings().len(), limit);
    assert_eq!(emit_hits.load(Ordering::Relaxed), limit);

    // Exact limit + 1 (4 matches) -> Incomplete, prior 3 retained.
    let (scanner, cand_hits, emit_hits) = make_scanner()?;
    let input_plus_one = "TOK TOK TOK TOK";
    let r_plus_one = scanner.scan(input_plus_one)?;
    assert!(!r_plus_one.is_complete());
    assert_eq!(
        r_plus_one.incomplete_reason(),
        Some(IncompleteReason::ResultBudgetExhausted)
    );
    assert_eq!(r_plus_one.findings().len(), limit);
    assert_eq!(emit_hits.load(Ordering::Relaxed), limit);
    assert_eq!(cand_hits.load(Ordering::Relaxed), limit + 1);
    assert_eq!(r_plus_one.candidates_evaluated(), limit + 1);
    assert_eq!(
        r_plus_one.findings(),
        &[
            Finding::new(det_id, Span::new(input_plus_one, 0, 3)?, Severity::High),
            Finding::new(det_id, Span::new(input_plus_one, 4, 7)?, Severity::High),
            Finding::new(det_id, Span::new(input_plus_one, 8, 11)?, Severity::High),
        ]
    );

    // Beyond limit + 1 (6 matches) -> proves early stop before 5th/6th match.
    let (scanner, cand_hits, emit_hits) = make_scanner()?;
    let input = "TOK TOK TOK TOK TOK TOK";
    let r_over = scanner.scan(input)?;
    assert!(!r_over.is_complete());
    assert_eq!(
        r_over.incomplete_reason(),
        Some(IncompleteReason::ResultBudgetExhausted)
    );
    assert_eq!(r_over.findings().len(), limit);
    assert_eq!(emit_hits.load(Ordering::Relaxed), limit);
    // 4th candidate triggered the result limit and stopped before 5th/6th.
    assert_eq!(cand_hits.load(Ordering::Relaxed), limit + 1);
    assert_eq!(r_over.candidates_evaluated(), limit + 1);
    assert_eq!(
        r_over.findings(),
        &[
            Finding::new(det_id, Span::new(input, 0, 3)?, Severity::High),
            Finding::new(det_id, Span::new(input, 4, 7)?, Severity::High),
            Finding::new(det_id, Span::new(input, 8, 11)?, Severity::High),
        ]
    );
    Ok(())
}

#[test]
fn t02_5_zero_budget_boundaries_and_huge_max_results_no_prealloc() -> Result<(), Box<dyn Error>> {
    let det_id = DetectorId::new("zero_test")?;

    // Zero candidate budget: clean input completes; 1st candidate exhausts.
    let zero_cand = Scanner::builder()
        .with_budget(ScanBudget::new(0, 10))
        .register(SubstringDetector::new(det_id, Severity::Low, "TOK"))
        .build()?;
    let clean = zero_cand.scan("nothing here")?;
    assert!(clean.is_complete());
    assert_eq!(clean.candidates_evaluated(), 0);
    assert!(clean.findings().is_empty());

    let hit = zero_cand.scan("TOK")?;
    assert!(!hit.is_complete());
    assert_eq!(
        hit.incomplete_reason(),
        Some(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(hit.candidates_evaluated(), 0);
    assert!(hit.findings().is_empty());

    // Zero result budget: clean input completes; 1st finding exhausts.
    let zero_res = Scanner::builder()
        .with_budget(ScanBudget::new(10, 0))
        .register(SubstringDetector::new(det_id, Severity::Low, "TOK"))
        .build()?;
    let clean_res = zero_res.scan("nothing here")?;
    assert!(clean_res.is_complete());
    assert!(clean_res.findings().is_empty());

    let hit_res = zero_res.scan("TOK")?;
    assert!(!hit_res.is_complete());
    assert_eq!(
        hit_res.incomplete_reason(),
        Some(IncompleteReason::ResultBudgetExhausted)
    );
    assert_eq!(hit_res.candidates_evaluated(), 1);
    assert!(hit_res.findings().is_empty());

    // Invalid span takes precedence over max_results == 0 (status 4 > status 3).
    let invalid_under_zero_res = Scanner::builder()
        .with_budget(ScanBudget::new(10, 0))
        .register(FixedRangeDetector {
            id: det_id,
            severity: Severity::High,
            ranges: vec![(1, 3)],
            via_span_new: false,
        })
        .build()?;
    assert_eq!(
        invalid_under_zero_res.scan("€abc"),
        Err(ScanError::InvalidDetectorSpan {
            detector_id: det_id,
            source: SpanError::InvalidUtf8Boundary { offset: 1 },
        })
    );

    // Huge max_results must not attempt to pre-allocate usize::MAX elements.
    let huge_budget = Scanner::builder()
        .with_budget(ScanBudget::new(100, usize::MAX))
        .register(SubstringDetector::new(det_id, Severity::Low, "TOK"))
        .build()?;
    let huge_report = huge_budget.scan("TOK")?;
    assert!(huge_report.is_complete());
    assert_eq!(huge_report.findings().len(), 1);
    Ok(())
}

#[test]
fn t02_5_result_budget_halts_subsequent_detectors_and_two_detector_cumulative_caps()
-> Result<(), Box<dyn Error>> {
    let alpha = DetectorId::new("alpha")?;
    let beta = DetectorId::new("beta")?;

    // Result budget exhaustion in alpha must prevent beta from running at all.
    let beta_cand = Arc::new(AtomicUsize::new(0));
    let beta_emit = Arc::new(AtomicUsize::new(0));
    let halt_scanner = Scanner::builder()
        .with_budget(ScanBudget::new(100, 2))
        .register(SubstringDetector::new(alpha, Severity::High, "AA"))
        .register(
            SubstringDetector::new(beta, Severity::Medium, "BB")
                .with_counters(Arc::clone(&beta_cand), Arc::clone(&beta_emit)),
        )
        .build()?;
    let halt_report = halt_scanner.scan("AA AA AA BB BB")?;
    assert_eq!(
        halt_report.incomplete_reason(),
        Some(IncompleteReason::ResultBudgetExhausted)
    );
    assert_eq!(halt_report.findings().len(), 2);
    assert_eq!(beta_cand.load(Ordering::Relaxed), 0);
    assert_eq!(beta_emit.load(Ordering::Relaxed), 0);

    // Two-detector cumulative candidate budget exhaustion: alpha uses 2, beta exhausts on 4th.
    let input = "BB AA BB AA BB";
    let cum_cand_scanner = Scanner::builder()
        .with_budget(ScanBudget::new(3, 100))
        .register(SubstringDetector::new(alpha, Severity::High, "AA"))
        .register(SubstringDetector::new(beta, Severity::Low, "BB"))
        .build()?;
    let cum_cand_report = cum_cand_scanner.scan(input)?;
    assert_eq!(
        cum_cand_report.incomplete_reason(),
        Some(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(cum_cand_report.candidates_evaluated(), 3);
    assert_eq!(
        cum_cand_report.findings(),
        &[
            Finding::new(beta, Span::new(input, 0, 2)?, Severity::Low),
            Finding::new(alpha, Span::new(input, 3, 5)?, Severity::High),
            Finding::new(alpha, Span::new(input, 9, 11)?, Severity::High),
        ]
    );

    // Two-detector cumulative result budget exhaustion: alpha emits 2, beta emits 1 and exhausts on 4th.
    let cum_res_scanner = Scanner::builder()
        .with_budget(ScanBudget::new(100, 3))
        .register(SubstringDetector::new(alpha, Severity::High, "AA"))
        .register(SubstringDetector::new(beta, Severity::Low, "BB"))
        .build()?;
    let cum_res_report = cum_res_scanner.scan(input)?;
    assert_eq!(
        cum_res_report.incomplete_reason(),
        Some(IncompleteReason::ResultBudgetExhausted)
    );
    assert_eq!(cum_res_report.candidates_evaluated(), 4);
    assert_eq!(
        cum_res_report.findings(),
        &[
            Finding::new(beta, Span::new(input, 0, 2)?, Severity::Low),
            Finding::new(alpha, Span::new(input, 3, 5)?, Severity::High),
            Finding::new(alpha, Span::new(input, 9, 11)?, Severity::High),
        ]
    );
    Ok(())
}

#[test]
fn t02_5_incomplete_scan_sorts_out_of_order_findings_canonically() -> Result<(), Box<dyn Error>> {
    let det_id = DetectorId::new("reverse_emitter")?;
    let input = "0123456789";
    let scanner = Scanner::builder()
        .with_budget(ScanBudget::new(100, 3))
        .register(FixedRangeDetector {
            id: det_id,
            severity: Severity::Medium,
            // Emits out of order and exceeds result budget on 4th span.
            ranges: vec![(8, 10), (2, 4), (5, 7), (0, 2)],
            via_span_new: false,
        })
        .build()?;

    let report = scanner.scan(input)?;
    assert_eq!(
        report.incomplete_reason(),
        Some(IncompleteReason::ResultBudgetExhausted)
    );
    assert_eq!(
        report.findings(),
        &[
            Finding::new(det_id, Span::new(input, 2, 4)?, Severity::Medium),
            Finding::new(det_id, Span::new(input, 5, 7)?, Severity::Medium),
            Finding::new(det_id, Span::new(input, 8, 10)?, Severity::Medium),
        ]
    );
    for pair in report.findings().windows(2) {
        if let [left, right] = pair {
            assert!(left <= right);
        }
    }
    Ok(())
}

#[test]
fn public_types_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<Scanner>();
    assert_send_sync::<ScanReport>();
    assert_send_sync::<Finding>();
    assert_send_sync::<Span>();
    assert_send_sync::<DetectorId>();
    assert_send_sync::<Severity>();
    assert_send_sync::<ScanBudget>();
    assert_send_sync::<ScanError>();
    assert_send_sync::<RegistrationError>();
    assert_send_sync::<DetectorMetadata>();
    assert_send_sync::<SpanError>();
    assert_send_sync::<DetectorIdError>();
    assert_send_sync::<ParseSeverityError>();
    assert_send_sync::<IncompleteReason>();
    assert_send_sync::<ScanStop>();
    assert_send_sync::<ScanStatus>();
}

#[test]
fn t02_5_adversarial_detector_ignoring_stop_is_still_bounded_and_marked_incomplete()
-> Result<(), Box<dyn Error>> {
    let adv_id = DetectorId::new("adversarial")?;
    let next_id = DetectorId::new("z_never_runs")?;
    let next_counter = Arc::new(AtomicUsize::new(0));
    let next_emit_counter = Arc::new(AtomicUsize::new(0));

    // Candidate budget exhaustion ignored by adversarial detector.
    let cand_scanner = Scanner::builder()
        .with_budget(ScanBudget::new(2, 100))
        .register(AdversarialIgnoringDetector {
            id: adv_id,
            severity: Severity::High,
            attempts: 25,
            emit_invalid_at_end: false,
        })
        .register(
            SubstringDetector::new(next_id, Severity::Low, "a")
                .with_counters(Arc::clone(&next_counter), Arc::clone(&next_emit_counter)),
        )
        .build()?;
    let cand_report = cand_scanner.scan("aaaa")?;
    assert!(!cand_report.is_complete());
    assert_eq!(
        cand_report.incomplete_reason(),
        Some(IncompleteReason::CandidateBudgetExhausted)
    );
    assert_eq!(cand_report.candidates_evaluated(), 2);
    assert_eq!(cand_report.findings().len(), 2);
    assert_eq!(next_counter.load(Ordering::Relaxed), 0);

    // Result budget exhaustion ignored by adversarial detector.
    let res_scanner = Scanner::builder()
        .with_budget(ScanBudget::new(100, 3))
        .register(AdversarialIgnoringDetector {
            id: adv_id,
            severity: Severity::High,
            attempts: 25,
            emit_invalid_at_end: false,
        })
        .build()?;
    let res_report = res_scanner.scan("aaaa")?;
    assert!(!res_report.is_complete());
    assert_eq!(
        res_report.incomplete_reason(),
        Some(IncompleteReason::ResultBudgetExhausted)
    );
    assert_eq!(res_report.findings().len(), 3);
    assert_eq!(res_report.candidates_evaluated(), 4);

    // Invalid span ignored by adversarial detector still returns Err(ScanError::InvalidDetectorSpan).
    let invalid_scanner = Scanner::builder()
        .with_budget(ScanBudget::new(100, 100))
        .register(AdversarialIgnoringDetector {
            id: adv_id,
            severity: Severity::High,
            attempts: 1,
            emit_invalid_at_end: true,
        })
        .build()?;
    let invalid_res = invalid_scanner.scan("ab");
    assert_eq!(
        invalid_res,
        Err(ScanError::InvalidDetectorSpan {
            detector_id: adv_id,
            source: SpanError::OutOfBounds {
                start: 3,
                end: 4,
                input_len: 2,
            },
        })
    );
    Ok(())
}

#[test]
fn t02_5_opposite_registration_orders_yield_identical_partial_reports_under_tight_budgets()
-> Result<(), Box<dyn Error>> {
    let alpha = DetectorId::new("alpha")?;
    let beta = DetectorId::new("beta")?;
    let input = "TOK TOK TOK TOK";

    for budget in [ScanBudget::new(3, 100), ScanBudget::new(100, 3)] {
        let ab = Scanner::builder()
            .with_budget(budget)
            .register(SubstringDetector::new(alpha, Severity::Medium, "TOK"))
            .register(SubstringDetector::new(beta, Severity::High, "TOK"))
            .build()?;

        let ba = Scanner::builder()
            .with_budget(budget)
            .register(SubstringDetector::new(beta, Severity::High, "TOK"))
            .register(SubstringDetector::new(alpha, Severity::Medium, "TOK"))
            .build()?;

        let report_ab = ab.scan(input)?;
        let report_ba = ba.scan(input)?;
        assert_eq!(report_ab, report_ba);
        assert!(!report_ab.is_complete());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// T00.9 — Seeded deterministic property tests
// ---------------------------------------------------------------------------

fn generate_utf8_string(rng: &mut SplitMix64, char_count: usize) -> String {
    const ALPHABET: &[char] = &[
        'a', 'Z', '0', '9', ' ', '-', '_', 'é', 'ñ', 'ü', '€', '中', '😀', '🦀',
    ];
    let mut out = String::new();
    for _ in 0..char_count {
        let idx = rng.next_usize(ALPHABET.len());
        if let Some(&ch) = ALPHABET.get(idx) {
            out.push(ch);
        }
    }
    out
}

#[test]
fn prop_span_validation_matches_utf8_char_boundaries() {
    const SEED: u64 = 0x5645_494C_0002_0001;
    let mut rng = SplitMix64::new(SEED);

    for case_id in 0..550usize {
        let char_count = rng.next_usize(18);
        let input = generate_utf8_string(&mut rng, char_count);
        let max_probe = input.len() + 2;

        for probe in 0..12usize {
            let start = rng.next_usize(max_probe + 1);
            let end = rng.next_usize(max_probe + 1);
            let actual = Span::new(&input, start, end);

            let expected = if start > end {
                Err(SpanError::InvalidRange { start, end })
            } else if end > input.len() {
                Err(SpanError::OutOfBounds {
                    start,
                    end,
                    input_len: input.len(),
                })
            } else if !input.is_char_boundary(start) {
                Err(SpanError::InvalidUtf8Boundary { offset: start })
            } else if !input.is_char_boundary(end) {
                Err(SpanError::InvalidUtf8Boundary { offset: end })
            } else if start == end {
                Err(SpanError::Empty { offset: start })
            } else {
                Ok((start, end))
            };

            let actual_bounds = actual.map(|span| (span.start(), span.end()));
            assert_eq!(
                actual_bounds, expected,
                "seed={SEED:#x} case={case_id} probe={probe}"
            );
            if let Ok(span) = actual {
                assert_eq!(
                    span.len(),
                    span.end() - span.start(),
                    "seed={SEED:#x} case={case_id} probe={probe}"
                );
                assert!(
                    !span.is_empty(),
                    "seed={SEED:#x} case={case_id} probe={probe}"
                );
                assert_eq!(
                    span.slice(&input),
                    input.get(span.start()..span.end()),
                    "seed={SEED:#x} case={case_id} probe={probe}"
                );
                assert_eq!(
                    span.validate(&input),
                    Ok(span),
                    "seed={SEED:#x} case={case_id} probe={probe}"
                );
            }
        }
    }
}

#[test]
fn prop_scanner_ordering_invariant_across_detector_permutations() -> Result<(), Box<dyn Error>> {
    const SEED: u64 = 0x5645_494C_0002_0002;
    let mut rng = SplitMix64::new(SEED);

    let detector_specs = [
        (DetectorId::new("det_a")?, Severity::Low),
        (DetectorId::new("det_b")?, Severity::Medium),
        (DetectorId::new("det_c")?, Severity::High),
        (DetectorId::new("det_d")?, Severity::Critical),
    ];

    #[derive(Clone)]
    struct DetectorRangeSpec {
        id: DetectorId,
        severity: Severity,
        ranges: Vec<(usize, usize)>,
    }

    for case_id in 0..220usize {
        let char_count = 1 + rng.next_usize(24);
        let input = generate_utf8_string(&mut rng, char_count);
        let mut boundaries: Vec<usize> = input.char_indices().map(|(idx, _)| idx).collect();
        boundaries.push(input.len());

        let mut per_detector_ranges: Vec<DetectorRangeSpec> = Vec::new();
        for &(id, severity) in &detector_specs {
            let count = rng.next_usize(6);
            let mut ranges = Vec::new();
            for _ in 0..count {
                if boundaries.len() >= 2 {
                    let a = rng.next_usize(boundaries.len() - 1);
                    let b = a + 1 + rng.next_usize(boundaries.len() - 1 - a);
                    if let (Some(&start), Some(&end)) = (boundaries.get(a), boundaries.get(b)) {
                        ranges.push((start, end));
                    }
                }
            }
            per_detector_ranges.push(DetectorRangeSpec {
                id,
                severity,
                ranges,
            });
        }

        let mut baseline_builder = Scanner::builder();
        for spec in &per_detector_ranges {
            baseline_builder = baseline_builder.register(FixedRangeDetector {
                id: spec.id,
                severity: spec.severity,
                ranges: spec.ranges.clone(),
                via_span_new: false,
            });
        }
        let baseline_report = baseline_builder.build()?.scan(&input)?;

        // Verify findings are sorted and every span validates against input.
        for pair in baseline_report.findings().windows(2) {
            if let [left, right] = pair {
                assert!(
                    left <= right,
                    "seed={SEED:#x} case={case_id}: unsorted findings"
                );
            }
        }
        for finding in baseline_report.findings() {
            assert!(
                finding.span().validate(&input).is_ok(),
                "seed={SEED:#x} case={case_id}: invalid finding span"
            );
            assert!(
                finding.span().slice(&input).is_some(),
                "seed={SEED:#x} case={case_id}: unslicable finding span"
            );
        }

        // Compare against two shuffled detector registration orders.
        for perm_id in 0..2usize {
            let mut perm = per_detector_ranges.clone();
            rng.shuffle(&mut perm);
            let mut perm_builder = Scanner::builder();
            for spec in perm {
                perm_builder = perm_builder.register(FixedRangeDetector {
                    id: spec.id,
                    severity: spec.severity,
                    ranges: spec.ranges,
                    via_span_new: perm_id == 1,
                });
            }
            let perm_report = perm_builder.build()?.scan(&input)?;
            assert_eq!(
                perm_report, baseline_report,
                "seed={SEED:#x} case={case_id} perm={perm_id}: registration order changed output"
            );
        }
    }

    Ok(())
}

#[test]
fn prop_budget_caps_and_completeness_invariant() -> Result<(), Box<dyn Error>> {
    const SEED: u64 = 0x5645_494C_0002_0003;
    let mut rng = SplitMix64::new(SEED);

    let detector_specs = [
        (DetectorId::new("p_alpha")?, Severity::Low, "aa"),
        (DetectorId::new("p_beta")?, Severity::Medium, "€"),
        (DetectorId::new("p_gamma")?, Severity::High, "😀"),
        (DetectorId::new("p_delta")?, Severity::Critical, "a"),
    ];

    for case_id in 0..220usize {
        let char_count = rng.next_usize(40);
        let input = generate_utf8_string(&mut rng, char_count);
        let max_candidates = rng.next_usize(15);
        let max_results = rng.next_usize(15);
        let budget = ScanBudget::new(max_candidates, max_results);

        // Compute unbounded total matches across all detectors for exact completeness verification.
        let mut unbounded_builder = Scanner::builder();
        for &(id, severity, needle) in &detector_specs {
            unbounded_builder =
                unbounded_builder.register(SubstringDetector::new(id, severity, needle));
        }
        let unbounded = unbounded_builder.build()?.scan(&input)?;
        let total_matches = unbounded.findings().len();

        let mut canonical_builder = Scanner::builder().with_budget(budget);
        for &(id, severity, needle) in &detector_specs {
            canonical_builder =
                canonical_builder.register(SubstringDetector::new(id, severity, needle));
        }
        let report = canonical_builder.build()?.scan(&input)?;

        assert!(
            report.findings().len() <= max_results,
            "seed={SEED:#x} case={case_id}: findings exceeded max_results"
        );
        assert!(
            report.candidates_evaluated() <= max_candidates,
            "seed={SEED:#x} case={case_id}: candidates exceeded max_candidates"
        );
        for pair in report.findings().windows(2) {
            if let [left, right] = pair {
                assert!(
                    left <= right,
                    "seed={SEED:#x} case={case_id}: findings not canonically sorted"
                );
            }
        }

        let expected_complete = total_matches <= max_candidates && total_matches <= max_results;
        assert_eq!(
            report.is_complete(),
            expected_complete,
            "seed={SEED:#x} case={case_id}: unexpected completeness (total={total_matches}, max_cand={max_candidates}, max_res={max_results})"
        );
        if expected_complete {
            assert_eq!(
                report.status(),
                ScanStatus::Complete,
                "seed={SEED:#x} case={case_id}"
            );
            assert_eq!(
                report.findings(),
                unbounded.findings(),
                "seed={SEED:#x} case={case_id}"
            );
        } else {
            let expected_reason = if max_candidates <= max_results {
                IncompleteReason::CandidateBudgetExhausted
            } else {
                IncompleteReason::ResultBudgetExhausted
            };
            assert_eq!(
                report.incomplete_reason(),
                Some(expected_reason),
                "seed={SEED:#x} case={case_id}: unexpected incomplete reason (total={total_matches}, max_cand={max_candidates}, max_res={max_results})"
            );
        }

        // Verify registration-order invariance even under tight/incomplete budgets.
        let mut shuffled = detector_specs.to_vec();
        rng.shuffle(&mut shuffled);
        let mut shuffled_builder = Scanner::builder().with_budget(budget);
        for (id, severity, needle) in shuffled {
            shuffled_builder =
                shuffled_builder.register(SubstringDetector::new(id, severity, needle));
        }
        let shuffled_report = shuffled_builder.build()?.scan(&input)?;
        assert_eq!(
            shuffled_report, report,
            "seed={SEED:#x} case={case_id}: shuffled registration changed bounded report"
        );
    }

    Ok(())
}
