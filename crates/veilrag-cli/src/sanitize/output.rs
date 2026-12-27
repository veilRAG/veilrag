use veilrag_extract::{
    CommittedReceipt, DocumentFormat, OutputDirectory, OutputRuntimeError, OutputRuntimeErrorKind,
    PublishedOutput, StagedOutput,
};

/// Classified error from starting a new stage in the output directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StageBeginError {
    /// Batch copy limit reached before commitment with no cleanup error.
    CopyLimit,
    /// Operational failure (I/O, containment, permission, cleanup, or invariant).
    Operational,
}

/// Classified error from appending rewritten bytes into an active stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StageWriteError {
    /// Staged output byte limit reached before commitment with no cleanup error.
    StageLimit,
    /// Operational failure (allocation, write, or cleanup failure).
    Operational,
}

/// Classified error from publishing a validated staged copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StagePublishError {
    /// Failure occurred before exclusive commitment; no copy was published.
    PrecommitOperational,
    /// Copy was exclusively committed before a subsequent cleanup or sync failure.
    CommittedOperational { receipt: CommittedReceipt },
}

/// Classifies a T12.3 runtime error from `begin_stage` under the T15.3 contract:
/// `CopyLimitExceeded` maps to withholding (3) only if uncommitted and cleanup
/// succeeded; every other runtime error maps to operational failure (4).
pub(crate) fn classify_begin_error(err: OutputRuntimeError) -> StageBeginError {
    if matches!(err.kind(), OutputRuntimeErrorKind::CopyLimitExceeded { .. })
        && !err.is_committed()
        && err.cleanup_error().is_none()
    {
        StageBeginError::CopyLimit
    } else {
        StageBeginError::Operational
    }
}

/// Classifies a T12.3 runtime error from `write_staged` under the T15.3 contract:
/// `StageLimitExceeded` maps to withholding (3) only if uncommitted and cleanup
/// succeeded; every other runtime error maps to operational failure (4).
pub(crate) fn classify_write_error(err: OutputRuntimeError) -> StageWriteError {
    if matches!(
        err.kind(),
        OutputRuntimeErrorKind::StageLimitExceeded { .. }
    ) && !err.is_committed()
        && err.cleanup_error().is_none()
    {
        StageWriteError::StageLimit
    } else {
        StageWriteError::Operational
    }
}

/// Classifies a T12.3 runtime error from `publish`, preserving any committed
/// receipt so committed copies are never retracted or forgotten.
pub(crate) fn classify_publish_error(err: OutputRuntimeError) -> StagePublishError {
    match err.committed_receipt() {
        Some(receipt) => StagePublishError::CommittedOperational { receipt },
        None => StagePublishError::PrecommitOperational,
    }
}

/// Active staging session for one candidate output copy.
pub(crate) trait StageHandle {
    fn write_staged(&mut self, bytes: &[u8]) -> Result<(), StageWriteError>;
    fn staged_bytes(&self) -> &[u8];
    fn abort(self: Box<Self>) -> Result<(), ()>;
    fn publish(self: Box<Self>) -> Result<PublishedOutput, StagePublishError>;
}

/// Anchored output publisher owning private staging and exclusive publication.
pub(crate) trait OutputPublisher {
    fn begin_stage(
        &mut self,
        file_name: &str,
        format: DocumentFormat,
        visit_index: usize,
    ) -> Result<Box<dyn StageHandle + '_>, StageBeginError>;
}

pub(crate) struct RealStageHandle<'a>(StagedOutput<'a>);

impl StageHandle for RealStageHandle<'_> {
    fn write_staged(&mut self, bytes: &[u8]) -> Result<(), StageWriteError> {
        self.0.write_staged(bytes).map_err(classify_write_error)
    }

    fn staged_bytes(&self) -> &[u8] {
        self.0.staged_bytes()
    }

    fn abort(self: Box<Self>) -> Result<(), ()> {
        self.0.abort().map_err(|_| ())
    }

    fn publish(self: Box<Self>) -> Result<PublishedOutput, StagePublishError> {
        self.0.publish().map_err(classify_publish_error)
    }
}

impl OutputPublisher for OutputDirectory {
    fn begin_stage(
        &mut self,
        file_name: &str,
        _format: DocumentFormat,
        _visit_index: usize,
    ) -> Result<Box<dyn StageHandle + '_>, StageBeginError> {
        let staged = OutputDirectory::begin_stage(self, file_name).map_err(classify_begin_error)?;
        Ok(Box::new(RealStageHandle(staged)))
    }
}
