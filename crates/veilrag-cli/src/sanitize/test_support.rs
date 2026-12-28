use std::io::{self, Write};
use std::path::Path;

use veilrag_core::sanitizer::Mode;
use veilrag_core::{ScanBudget, Scanner, registry::builtin_scanner};
use veilrag_extract::{
    DocumentFormat, ExtractionConfig, OutputDirectory, OutputDirectoryConfig, PublishedOutput,
    StagedOutput, TraversalBudget,
};

use super::evidence::{BoundedSanitizeRecorder, SanitizeDisposition};
use super::output::{
    OutputPublisher, StageBeginError, StageHandle, StagePublishError, StageWriteError,
    classify_begin_error, classify_publish_error, classify_write_error,
};
use super::{
    SanitizeExecutionConfig, ScannerPair, emit_sanitize_streams, execute_sanitize_pipeline,
};
use crate::status::Status;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Fault {
    None,
    StageLimit,
    CopyLimit,
    Residual,
    InvalidStagedSyntax,
    StagedAdvisory,
    SourceBudget,
    StagedBudget,
    Write,
    AbortCleanup,
    BeforeCommit,
    AfterCommit,
    Observer,
    Stdout,
    Stderr,
}

#[derive(Debug)]
pub(crate) struct Observation {
    pub code: u8,
    pub published: usize,
    pub withheld: usize,
    pub review: usize,
    pub incomplete: bool,
    pub completed: usize,
    pub records: Vec<Record>,
}

#[derive(Debug)]
pub(crate) struct Record {
    pub published: bool,
    pub original_digest: bool,
    pub receipt: bool,
    pub review: bool,
    pub original_findings: usize,
}

struct FailingWriter;

impl Write for FailingWriter {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "synthetic stream failure",
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "synthetic stream flush failure",
        ))
    }
}

struct FaultPublisher {
    inner: OutputDirectory,
    fault: Fault,
    target_visit: usize,
}

struct FaultStageHandle<'a> {
    inner: StagedOutput<'a>,
    fault: Fault,
    active: bool,
    format: DocumentFormat,
}

fn synthetic_residual_bytes(format: DocumentFormat) -> &'static [u8] {
    match format {
        DocumentFormat::Text | DocumentFormat::Markdown => b"12345678Z\n",
        DocumentFormat::Csv => b"12345678Z,ok\n",
        DocumentFormat::Json => b"{\"x\":\"12345678Z\"}",
        DocumentFormat::Dotenv => b"A=\"12345678Z\"\n",
    }
}

fn synthetic_invalid_syntax_bytes(format: DocumentFormat) -> &'static [u8] {
    match format {
        DocumentFormat::Text | DocumentFormat::Markdown => b"\xff",
        DocumentFormat::Csv => b"\"unterminated",
        DocumentFormat::Json => b"{\"broken\"",
        DocumentFormat::Dotenv => b"NOT A VALID LINE",
    }
}

fn synthetic_advisory_bytes(format: DocumentFormat) -> &'static [u8] {
    match format {
        DocumentFormat::Text | DocumentFormat::Markdown => b"diagnosis: synthetic\n",
        DocumentFormat::Csv => b"\"diagnosis: synthetic\",ok\n",
        DocumentFormat::Json => b"{\"note\":\"diagnosis: synthetic\"}",
        DocumentFormat::Dotenv => b"NOTE=\"diagnosis: synthetic\"\n",
    }
}

impl StageHandle for FaultStageHandle<'_> {
    fn write_staged(&mut self, bytes: &[u8]) -> Result<(), StageWriteError> {
        if self.active {
            match self.fault {
                Fault::StageLimit if !bytes.is_empty() => {
                    // When visit == 1, `OutputDirectoryConfig` already has
                    // `max_file_bytes == 0` so real T12 returns
                    // `StageLimitExceeded`. For visit > 1, trigger the
                    // identical production classification branch.
                    return match self.inner.write_staged(bytes) {
                        Err(err) => Err(classify_write_error(err)),
                        Ok(()) => Err(StageWriteError::StageLimit),
                    };
                }
                Fault::Write => {
                    return Err(StageWriteError::Operational);
                }
                Fault::Residual | Fault::AbortCleanup => {
                    return self
                        .inner
                        .write_staged(synthetic_residual_bytes(self.format))
                        .map_err(classify_write_error);
                }
                Fault::InvalidStagedSyntax => {
                    return self
                        .inner
                        .write_staged(synthetic_invalid_syntax_bytes(self.format))
                        .map_err(classify_write_error);
                }
                Fault::StagedAdvisory => {
                    return self
                        .inner
                        .write_staged(synthetic_advisory_bytes(self.format))
                        .map_err(classify_write_error);
                }
                _ => {}
            }
        }
        self.inner.write_staged(bytes).map_err(classify_write_error)
    }

    fn staged_bytes(&self) -> &[u8] {
        self.inner.staged_bytes()
    }

    fn abort(self: Box<Self>) -> Result<(), ()> {
        let real_result = self.inner.abort().map_err(|_| ());
        if self.active && matches!(self.fault, Fault::AbortCleanup) {
            return Err(());
        }
        real_result
    }

    fn publish(self: Box<Self>) -> Result<PublishedOutput, StagePublishError> {
        if self.active {
            match self.fault {
                Fault::BeforeCommit => {
                    let _ = self.inner.abort();
                    return Err(StagePublishError::PrecommitOperational);
                }
                Fault::AfterCommit => {
                    let published = self.inner.publish().map_err(classify_publish_error)?;
                    return Err(StagePublishError::CommittedOperational {
                        receipt: published.receipt(),
                    });
                }
                _ => {}
            }
        }
        self.inner.publish().map_err(classify_publish_error)
    }
}

impl OutputPublisher for FaultPublisher {
    fn begin_stage(
        &mut self,
        file_name: &str,
        format: DocumentFormat,
        visit_index: usize,
    ) -> Result<Box<dyn StageHandle + '_>, StageBeginError> {
        let staged = OutputDirectory::begin_stage(&mut self.inner, file_name)
            .map_err(classify_begin_error)?;
        Ok(Box::new(FaultStageHandle {
            inner: staged,
            fault: self.fault,
            active: visit_index == self.target_visit,
            format,
        }))
    }
}

struct FaultScanners {
    default_scanner: Scanner,
    reduced_scanner: Scanner,
    fault: Fault,
    target_visit: usize,
}

impl ScannerPair for FaultScanners {
    fn source_scanner(&self, visit_index: usize) -> &Scanner {
        if matches!(self.fault, Fault::SourceBudget) && visit_index == self.target_visit {
            &self.reduced_scanner
        } else {
            &self.default_scanner
        }
    }

    fn staged_scanner(&self, visit_index: usize) -> &Scanner {
        if matches!(self.fault, Fault::StagedBudget) && visit_index == self.target_visit {
            &self.reduced_scanner
        } else {
            &self.default_scanner
        }
    }
}

pub(crate) fn exercise(
    source: &Path,
    destination: &Path,
    fault: Fault,
    visit: usize,
) -> Observation {
    let mut output_config = OutputDirectoryConfig::default();
    if matches!(fault, Fault::CopyLimit) {
        output_config = output_config.with_max_files(visit.saturating_sub(1));
    } else if matches!(fault, Fault::StageLimit)
        && visit == 1
        && std::fs::read_dir(source).is_ok_and(|entries| entries.take(2).count() <= 1)
    {
        output_config = output_config.with_max_file_bytes(0);
    }

    let preflighted = match super::preflight_sanitize(source, destination, output_config) {
        Ok(preflighted) => preflighted,
        Err(_) => {
            return Observation {
                code: Status::Usage.code(),
                published: 0,
                withheld: 0,
                review: 0,
                incomplete: false,
                completed: 0,
                records: Vec::new(),
            };
        }
    };

    let Ok(default_scanner) = builtin_scanner(ScanBudget::default()) else {
        return Observation {
            code: Status::Internal.code(),
            published: 0,
            withheld: 0,
            review: 0,
            incomplete: false,
            completed: 0,
            records: Vec::new(),
        };
    };
    let Ok(reduced_scanner) = builtin_scanner(ScanBudget::new(0, 0)) else {
        return Observation {
            code: Status::Internal.code(),
            published: 0,
            withheld: 0,
            review: 0,
            incomplete: false,
            completed: 0,
            records: Vec::new(),
        };
    };

    let output_dir = match preflighted.create() {
        Ok(dir) => dir,
        Err(_) => {
            return Observation {
                code: Status::Internal.code(),
                published: 0,
                withheld: 0,
                review: 0,
                incomplete: false,
                completed: 0,
                records: Vec::new(),
            };
        }
    };

    let mut publisher = FaultPublisher {
        inner: output_dir,
        fault,
        target_visit: visit,
    };
    let scanners = FaultScanners {
        default_scanner,
        reduced_scanner,
        fault,
        target_visit: visit,
    };
    let mut recorder =
        BoundedSanitizeRecorder::default().with_fail_on_complete(matches!(fault, Fault::Observer));

    let exec_config = SanitizeExecutionConfig {
        mode: Mode::Mask,
        extraction: ExtractionConfig::default(),
        traversal: TraversalBudget::default(),
    };

    let outcome = execute_sanitize_pipeline(
        source,
        exec_config,
        &scanners,
        &mut publisher,
        &mut recorder,
    );

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let final_status = match fault {
        Fault::Stdout => {
            let mut failing_stdout = FailingWriter;
            emit_sanitize_streams(&outcome, &mut failing_stdout, &mut stderr_buf)
        }
        Fault::Stderr => {
            let mut failing_stderr = FailingWriter;
            emit_sanitize_streams(&outcome, &mut stdout_buf, &mut failing_stderr)
        }
        _ => emit_sanitize_streams(&outcome, &mut stdout_buf, &mut stderr_buf),
    };

    let records = recorder
        .records()
        .iter()
        .map(|rec| Record {
            published: matches!(rec.disposition, SanitizeDisposition::Published),
            original_digest: rec.original_sha256.is_some(),
            receipt: rec.receipt.is_some(),
            review: rec.requires_advisory_review,
            original_findings: rec.original_findings.len(),
        })
        .collect();

    Observation {
        code: final_status.code(),
        published: outcome.summary.published,
        withheld: outcome.summary.withheld,
        review: outcome.summary.review_required,
        incomplete: outcome.summary.incomplete,
        completed: recorder.completed(),
        records,
    }
}

pub(super) fn fault_publisher(
    inner: OutputDirectory,
    fault: Fault,
    target_visit: usize,
) -> impl OutputPublisher {
    FaultPublisher {
        inner,
        fault,
        target_visit,
    }
}
