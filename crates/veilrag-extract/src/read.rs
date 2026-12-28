use core::fmt;
use std::io::{ErrorKind, Read};

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

#[cfg(test)]
use crate::buffer::DropObserver;
use crate::buffer::{SensitiveBuffer, SensitiveText};

const SCRATCH_LEN: usize = 8 * 1024;

/// Limits applied while reading a single input file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractionConfig {
    max_file_bytes: usize,
}

impl ExtractionConfig {
    /// Default maximum number of source bytes read from one file (10 MiB).
    pub const DEFAULT_MAX_FILE_BYTES: usize = 10 * 1024 * 1024;

    /// Constructs a read limit with an explicit maximum byte count.
    pub const fn new(max_file_bytes: usize) -> Self {
        Self { max_file_bytes }
    }

    /// Returns a copy of this configuration with a new maximum byte count.
    pub const fn with_max_file_bytes(mut self, max_file_bytes: usize) -> Self {
        self.max_file_bytes = max_file_bytes;
        self
    }

    /// Returns the configured maximum byte count.
    pub const fn max_file_bytes(self) -> usize {
        self.max_file_bytes
    }
}

impl Default for ExtractionConfig {
    fn default() -> Self {
        Self::new(Self::DEFAULT_MAX_FILE_BYTES)
    }
}

/// Safe reason for an unreadable input without retaining paths or OS messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnreadableReason {
    /// An I/O failure represented only by its category.
    Io(ErrorKind),
    /// Input bytes were not valid UTF-8.
    InvalidUtf8,
    /// A symbolic link, junction or other reparse point was rejected before open.
    RejectedLink,
    /// The input was not a regular file.
    NonRegular,
}

/// Supported document format classified from the native filename.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DocumentFormat {
    /// Plain text (`.txt`).
    Text,
    /// Markdown (`.md`).
    Markdown,
    /// Comma-separated values (`.csv`).
    Csv,
    /// JSON (`.json`).
    Json,
    /// Dotenv (`.env`, `*.env`, `.env.*`).
    Dotenv,
}

impl DocumentFormat {
    /// Returns the structured grammar when this format uses structured parsing.
    pub const fn structured_format(self) -> Option<StructuredFormat> {
        match self {
            Self::Text | Self::Markdown => None,
            Self::Csv => Some(StructuredFormat::Csv),
            Self::Json => Some(StructuredFormat::Json),
            Self::Dotenv => Some(StructuredFormat::Dotenv),
        }
    }
}

/// Reason a bounded file read did not establish consistent original-byte evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InconsistencyReason {
    /// The opened handle or post-read path was no longer a regular file.
    NonRegular,
    /// Reliable platform file identity changed between path and handle checks.
    IdentityChanged,
    /// File length or timestamp metadata changed across the read.
    MetadataChanged,
    /// Actual byte count read through the handle did not match checked length.
    LengthMismatch,
    /// Pre- or post-read handle or path metadata verification failed.
    VerificationIo(ErrorKind),
}

impl fmt::Display for InconsistencyReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonRegular => formatter.write_str("entry was no longer a regular file"),
            Self::IdentityChanged => formatter.write_str("file identity changed across read"),
            Self::MetadataChanged => formatter.write_str("file metadata changed across read"),
            Self::LengthMismatch => {
                formatter.write_str("read byte count did not match checked file length")
            }
            Self::VerificationIo(kind) => {
                write!(formatter, "metadata verification I/O error ({kind:?})")
            }
        }
    }
}

/// Explicit consistency status for a document's original-byte evidence.
///
/// Evidence checks assume a stable source root not modified by untrusted
/// concurrent actors. They detect only some concurrent changes and do not
/// claim a race-proof guarantee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadConsistency {
    /// Complete bounded read through one handle passed pre- and post-read
    /// path/handle metadata and reliable platform identity checks.
    Consistent,
    /// Read completed within the byte cap without observable drift, but
    /// reliable platform file identity is unavailable on this platform.
    PlatformIdentityUnavailable,
    /// Input exceeded the configured byte cap; no complete digest is emitted.
    Truncated,
    /// Pre- or post-read verification detected drift, non-regular state,
    /// length mismatch or a metadata verification I/O error.
    Inconsistent(InconsistencyReason),
    /// Opening or reading the file failed with an I/O error.
    IoError(ErrorKind),
    /// File was not opened due to pre-open policy (unsupported, link or non-regular).
    NotRead,
}

impl ReadConsistency {
    /// Returns `true` only when original-byte evidence passed consistency checks.
    pub const fn is_consistent(self) -> bool {
        matches!(self, Self::Consistent)
    }

    /// Returns `true` when reliable platform file identity was unavailable.
    pub const fn is_unavailable(self) -> bool {
        matches!(self, Self::PlatformIdentityUnavailable)
    }

    /// Returns `true` when pre- or post-read verification detected drift.
    pub const fn is_inconsistent(self) -> bool {
        matches!(self, Self::Inconsistent(_))
    }
}

impl fmt::Display for ReadConsistency {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Consistent => formatter.write_str("consistent"),
            Self::PlatformIdentityUnavailable => {
                formatter.write_str("platform file identity unavailable")
            }
            Self::Truncated => formatter.write_str("truncated at byte limit"),
            Self::Inconsistent(reason) => write!(formatter, "inconsistent read: {reason}"),
            Self::IoError(kind) => write!(formatter, "read I/O error ({kind:?})"),
            Self::NotRead => formatter.write_str("not read"),
        }
    }
}

/// Extraction outcome paired with bounded original-byte evidence.
///
/// `sha256()` is `Some` if and only if `read_consistency()` is
/// [`ReadConsistency::Consistent`]. Even when the raw read is consistent and
/// hashed, decoding or structured parsing may still be incomplete (for example
/// invalid UTF-8 or malformed JSON).
///
/// `Debug` omits file content, paths and digest bytes.
#[derive(PartialEq, Eq)]
pub struct DocumentEvidence {
    format: Option<DocumentFormat>,
    outcome: ExtractionOutcome,
    bytes_read: usize,
    read_consistency: ReadConsistency,
    sha256: Option<[u8; 32]>,
}

impl DocumentEvidence {
    pub(crate) fn new(
        format: Option<DocumentFormat>,
        outcome: ExtractionOutcome,
        bytes_read: usize,
        read_consistency: ReadConsistency,
        sha256: Option<[u8; 32]>,
    ) -> Self {
        debug_assert_eq!(read_consistency.is_consistent(), sha256.is_some());
        Self {
            format,
            outcome,
            bytes_read,
            read_consistency,
            sha256,
        }
    }

    /// Returns the supported format classified from the native filename, if any.
    pub const fn format(&self) -> Option<DocumentFormat> {
        self.format
    }

    /// Borrows the extraction outcome.
    pub const fn outcome(&self) -> &ExtractionOutcome {
        &self.outcome
    }

    /// Returns the number of original bytes read from the opened handle.
    pub const fn bytes_read(&self) -> usize {
        self.bytes_read
    }

    /// Returns the explicit read-consistency status for this read.
    pub const fn read_consistency(&self) -> ReadConsistency {
        self.read_consistency
    }

    /// Returns the SHA-256 digest of the complete original bytes when the read
    /// was consistent, or `None` on partial, inconsistent, unread or
    /// platform-identity-unavailable reads.
    pub const fn sha256(&self) -> Option<[u8; 32]> {
        self.sha256
    }

    /// Consumes this evidence record and returns its extraction outcome.
    pub fn into_outcome(self) -> ExtractionOutcome {
        self.outcome
    }
}

impl fmt::Debug for DocumentEvidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DocumentEvidence")
            .field("format", &self.format)
            .field("outcome", &self.outcome)
            .field("bytes_read", &self.bytes_read)
            .field("read_consistency", &self.read_consistency)
            .field("has_sha256", &self.sha256.is_some())
            .finish()
    }
}

/// Structured grammar selected from the input filename.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructuredFormat {
    Csv,
    Json,
    Dotenv,
}

/// Outcome of attempting to extract one local input.
#[derive(Debug, PartialEq, Eq)]
pub enum ExtractionOutcome {
    /// A complete, non-empty UTF-8 file was extracted.
    Extracted(SensitiveText),
    /// A complete structured UTF-8 file, including an empty structured file.
    Structured {
        text: SensitiveText,
        format: StructuredFormat,
    },
    /// A valid UTF-8 prefix of a structured file that exceeded the byte cap.
    StructuredPrefix {
        text: SensitiveText,
        format: StructuredFormat,
        limit: usize,
        bytes_read: usize,
    },
    /// A complete, empty unstructured file was read successfully.
    Empty,
    /// Input exceeded the configured limit; no text is returned.
    Truncated {
        /// Configured maximum byte count.
        limit: usize,
        /// Observed byte count that exceeded the limit (at most `limit + 1`
        /// when the arithmetic is representable).
        bytes_read: usize,
    },
    /// The path is not a supported `.txt` input and was not opened.
    Unsupported,
    /// Extraction failed or the input was rejected.
    Unreadable(UnreadableReason),
}

impl ExtractionOutcome {
    /// Returns `true` only for complete extractions and empty files.
    pub fn is_complete(&self) -> bool {
        matches!(
            self,
            Self::Extracted(_) | Self::Structured { .. } | Self::Empty
        )
    }

    /// Returns `true` for every outcome that leaves scan coverage incomplete.
    pub fn is_incomplete(&self) -> bool {
        !self.is_complete()
    }

    /// Borrows the extracted sensitive text when this outcome is `Extracted`.
    pub fn extracted_text(&self) -> Option<&SensitiveText> {
        match self {
            Self::Extracted(text) | Self::Structured { text, .. } => Some(text),
            Self::StructuredPrefix { .. }
            | Self::Empty
            | Self::Truncated { .. }
            | Self::Unsupported
            | Self::Unreadable(_) => None,
        }
    }

    /// Borrows the extracted UTF-8 text when this outcome is `Extracted`.
    pub fn text(&self) -> Option<&str> {
        self.extracted_text().map(SensitiveText::as_str)
    }
}

impl fmt::Display for ExtractionOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Extracted(text) | Self::Structured { text, .. } => {
                write!(formatter, "extracted {} bytes", text.len())
            }
            Self::StructuredPrefix {
                limit, bytes_read, ..
            }
            | Self::Truncated { limit, bytes_read } => {
                write!(formatter, "truncated at {limit} bytes (read {bytes_read})")
            }
            Self::Empty => formatter.write_str("empty file"),
            Self::Unsupported => formatter.write_str("unsupported format"),
            Self::Unreadable(reason) => write!(formatter, "unreadable input: {reason:?}"),
        }
    }
}

struct ScratchBuffer {
    bytes: [u8; SCRATCH_LEN],
    #[cfg(test)]
    observer: Option<DropObserver>,
}

impl ScratchBuffer {
    #[cfg(not(test))]
    fn new() -> Self {
        Self {
            bytes: [0; SCRATCH_LEN],
            #[cfg(test)]
            observer: None,
        }
    }

    #[cfg(test)]
    fn new_observed(observer: Option<DropObserver>) -> Self {
        Self {
            bytes: [0; SCRATCH_LEN],
            observer,
        }
    }
}

impl Drop for ScratchBuffer {
    fn drop(&mut self) {
        self.bytes.zeroize();
        #[cfg(test)]
        if let Some(mut observer) = self.observer.take() {
            observer(&self.bytes);
        }
    }
}

struct ReadHooks {
    #[cfg(test)]
    output: Option<DropObserver>,
    #[cfg(test)]
    scratch: Option<DropObserver>,
}

impl ReadHooks {
    fn none() -> Self {
        Self {
            #[cfg(test)]
            output: None,
            #[cfg(test)]
            scratch: None,
        }
    }

    fn make_buffer(&mut self) -> SensitiveBuffer {
        #[cfg(test)]
        {
            SensitiveBuffer::new_observed(self.output.take())
        }
        #[cfg(not(test))]
        {
            let _ = self;
            SensitiveBuffer::new()
        }
    }

    fn make_scratch(&mut self) -> ScratchBuffer {
        #[cfg(test)]
        {
            ScratchBuffer::new_observed(self.scratch.take())
        }
        #[cfg(not(test))]
        {
            let _ = self;
            ScratchBuffer::new()
        }
    }
}

pub(crate) enum BoundedReadResult {
    Complete {
        outcome: ExtractionOutcome,
        bytes_read: usize,
        sha256: Option<[u8; 32]>,
    },
    Truncated {
        outcome: ExtractionOutcome,
        bytes_read: usize,
    },
    IoError {
        kind: ErrorKind,
        bytes_read: usize,
    },
}

/// Raw bounded-read outcome for SHA-256 verification without content decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RawDigestResult {
    Complete { digest: [u8; 32], bytes_read: usize },
    Truncated { bytes_read: usize },
    IoError { kind: ErrorKind, bytes_read: usize },
}

impl BoundedReadResult {
    fn into_outcome(self) -> ExtractionOutcome {
        match self {
            Self::Complete { outcome, .. } | Self::Truncated { outcome, .. } => outcome,
            Self::IoError { kind, .. } => ExtractionOutcome::Unreadable(UnreadableReason::Io(kind)),
        }
    }
}

/// Reads UTF-8 text from a reader with a hard byte cap of `limit + 1`.
///
/// The implementation never preallocates from file metadata, retries
/// `Interrupted`, handles short reads, wipes its fixed scratch buffer and
/// returns no text when the input exceeds the configured limit.
pub fn extract_reader<R: Read>(reader: R, config: ExtractionConfig) -> ExtractionOutcome {
    read_outcome(reader, config, ReadHooks::none())
}

pub(crate) fn extract_structured_reader<R: Read>(
    reader: R,
    config: ExtractionConfig,
    format: StructuredFormat,
) -> ExtractionOutcome {
    read_outcome_inner(reader, config, ReadHooks::none(), Some(format))
}

pub(crate) fn extract_bounded_with_digest<R: Read>(
    reader: R,
    config: ExtractionConfig,
    format: Option<StructuredFormat>,
) -> BoundedReadResult {
    read_bounded_inner(reader, config, ReadHooks::none(), format, true)
}

fn read_outcome<R: Read>(
    reader: R,
    config: ExtractionConfig,
    hooks: ReadHooks,
) -> ExtractionOutcome {
    read_outcome_inner(reader, config, hooks, None)
}

fn read_outcome_inner<R: Read>(
    reader: R,
    config: ExtractionConfig,
    hooks: ReadHooks,
    format: Option<StructuredFormat>,
) -> ExtractionOutcome {
    read_bounded_inner(reader, config, hooks, format, false).into_outcome()
}

/// Reads raw bytes through one reader into SHA-256 with a fixed wiped scratch
/// buffer and a hard bound of `limit + 1` bytes read.
pub(crate) fn digest_bounded_reader<R: Read>(reader: R, limit: usize) -> RawDigestResult {
    digest_bounded_reader_inner(reader, limit, fresh_scratch())
}

fn fresh_scratch() -> ScratchBuffer {
    #[cfg(test)]
    {
        ScratchBuffer::new_observed(None)
    }
    #[cfg(not(test))]
    {
        ScratchBuffer::new()
    }
}

#[cfg(test)]
fn digest_bounded_reader_observed<R: Read>(
    reader: R,
    limit: usize,
    observer: Option<DropObserver>,
) -> RawDigestResult {
    digest_bounded_reader_inner(reader, limit, ScratchBuffer::new_observed(observer))
}

fn digest_bounded_reader_inner<R: Read>(
    mut reader: R,
    limit: usize,
    mut scratch: ScratchBuffer,
) -> RawDigestResult {
    let hard_cap = limit.checked_add(1);
    let mut total = 0usize;
    let mut hasher = Sha256::new();

    loop {
        let remaining = match hard_cap {
            Some(cap) => match cap.checked_sub(total) {
                Some(0) | None => break,
                Some(remaining) => remaining,
            },
            None => SCRATCH_LEN,
        };
        let request = remaining.min(SCRATCH_LEN);
        match reader.read(&mut scratch.bytes[..request]) {
            Ok(0) => break,
            Ok(read) => {
                if read > request {
                    return RawDigestResult::IoError {
                        kind: ErrorKind::InvalidData,
                        bytes_read: total,
                    };
                }
                let Some(new_total) = total.checked_add(read) else {
                    return RawDigestResult::IoError {
                        kind: ErrorKind::InvalidData,
                        bytes_read: total,
                    };
                };
                total = new_total;
                if total > limit {
                    return RawDigestResult::Truncated { bytes_read: total };
                }
                hasher.update(&scratch.bytes[..read]);
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => {
                return RawDigestResult::IoError {
                    kind: error.kind(),
                    bytes_read: total,
                };
            }
        }
    }

    RawDigestResult::Complete {
        digest: hasher.finalize().into(),
        bytes_read: total,
    }
}

fn read_bounded_inner<R: Read>(
    mut reader: R,
    config: ExtractionConfig,
    mut hooks: ReadHooks,
    format: Option<StructuredFormat>,
    compute_digest: bool,
) -> BoundedReadResult {
    let mut buffer = hooks.make_buffer();
    let mut scratch = hooks.make_scratch();
    let mut hasher = compute_digest.then(Sha256::new);

    let limit = config.max_file_bytes;
    let hard_cap = limit.checked_add(1);
    let mut total = 0usize;

    loop {
        let remaining = match hard_cap {
            Some(cap) => match cap.checked_sub(total) {
                Some(0) | None => {
                    return BoundedReadResult::Truncated {
                        outcome: truncated_outcome(buffer, format, limit, total),
                        bytes_read: total,
                    };
                }
                Some(remaining) => remaining,
            },
            // With `limit == usize::MAX`, a representable in-memory buffer cannot
            // exceed the limit; keep reading fixed-size chunks until EOF.
            None => SCRATCH_LEN,
        };

        let request = remaining.min(SCRATCH_LEN);
        match reader.read(&mut scratch.bytes[..request]) {
            Ok(0) => break,
            Ok(read) => {
                if read > request {
                    return BoundedReadResult::IoError {
                        kind: ErrorKind::InvalidData,
                        bytes_read: total,
                    };
                }
                let Some(new_total) = total.checked_add(read) else {
                    return BoundedReadResult::IoError {
                        kind: ErrorKind::InvalidData,
                        bytes_read: total,
                    };
                };
                total = new_total;
                if total > limit {
                    if format.is_some() {
                        let accepted = read.saturating_sub(total - limit);
                        if buffer
                            .try_push_from_slice(&scratch.bytes[..accepted])
                            .is_err()
                        {
                            return BoundedReadResult::IoError {
                                kind: ErrorKind::OutOfMemory,
                                bytes_read: total,
                            };
                        }
                    }
                    return BoundedReadResult::Truncated {
                        outcome: truncated_outcome(buffer, format, limit, total),
                        bytes_read: total,
                    };
                }
                if let Some(hasher) = hasher.as_mut() {
                    hasher.update(&scratch.bytes[..read]);
                }
                if buffer.try_push_from_slice(&scratch.bytes[..read]).is_err() {
                    return BoundedReadResult::IoError {
                        kind: ErrorKind::OutOfMemory,
                        bytes_read: total,
                    };
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => {
                return BoundedReadResult::IoError {
                    kind: error.kind(),
                    bytes_read: total,
                };
            }
        }
    }

    let sha256 = hasher.map(|hasher| -> [u8; 32] { hasher.finalize().into() });

    let outcome = if buffer.is_empty() && format.is_none() {
        ExtractionOutcome::Empty
    } else {
        match buffer.into_text() {
            Ok(text) => match format {
                Some(format) => ExtractionOutcome::Structured { text, format },
                None => ExtractionOutcome::Extracted(text),
            },
            Err(invalid) => {
                drop(invalid);
                ExtractionOutcome::Unreadable(UnreadableReason::InvalidUtf8)
            }
        }
    };

    BoundedReadResult::Complete {
        outcome,
        bytes_read: total,
        sha256,
    }
}

fn truncated_outcome(
    buffer: SensitiveBuffer,
    format: Option<StructuredFormat>,
    limit: usize,
    bytes_read: usize,
) -> ExtractionOutcome {
    let Some(format) = format else {
        return ExtractionOutcome::Truncated { limit, bytes_read };
    };
    match buffer.into_prefix_text() {
        Ok(text) => ExtractionOutcome::StructuredPrefix {
            text,
            format,
            limit,
            bytes_read,
        },
        Err(invalid) => {
            drop(invalid);
            ExtractionOutcome::Unreadable(UnreadableReason::InvalidUtf8)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::io::{self, ErrorKind, Read};
    use std::rc::Rc;

    use super::{
        ExtractionConfig, ExtractionOutcome, RawDigestResult, ReadHooks, StructuredFormat,
        UnreadableReason, digest_bounded_reader, digest_bounded_reader_observed, read_outcome,
        read_outcome_inner,
    };
    use crate::buffer::SensitiveBuffer;
    use crate::read::extract_reader;

    #[derive(Clone)]
    enum ReadStep {
        Data(Vec<u8>),
        Interrupted,
        Error(ErrorKind),
        Eof,
        InvalidCount(usize),
    }

    struct ScriptedState {
        steps: VecDeque<ReadStep>,
        pending: Vec<u8>,
        requested_lengths: Vec<usize>,
        delivered_bytes: usize,
        read_calls: usize,
    }

    struct ScriptedReader {
        state: Rc<RefCell<ScriptedState>>,
    }

    impl ScriptedReader {
        fn new(steps: Vec<ReadStep>) -> (Self, Rc<RefCell<ScriptedState>>) {
            let state = Rc::new(RefCell::new(ScriptedState {
                steps: steps.into(),
                pending: Vec::new(),
                requested_lengths: Vec::new(),
                delivered_bytes: 0,
                read_calls: 0,
            }));
            (
                Self {
                    state: Rc::clone(&state),
                },
                state,
            )
        }
    }

    impl Read for ScriptedReader {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            let mut state = self.state.borrow_mut();
            state.read_calls += 1;
            state.requested_lengths.push(output.len());
            if state.pending.is_empty() {
                let Some(step) = state.steps.pop_front() else {
                    return Ok(0);
                };
                match step {
                    ReadStep::Data(data) => state.pending = data,
                    ReadStep::Interrupted => return Err(ErrorKind::Interrupted.into()),
                    ReadStep::Error(kind) => return Err(kind.into()),
                    ReadStep::Eof => return Ok(0),
                    ReadStep::InvalidCount(count) => return Ok(count),
                }
            }
            let take = state.pending.len().min(output.len());
            output[..take].copy_from_slice(&state.pending[..take]);
            state.pending.drain(..take);
            state.delivered_bytes += take;
            Ok(take)
        }
    }

    fn data(value: &[u8]) -> ReadStep {
        ReadStep::Data(value.to_vec())
    }

    #[test]
    fn t05_1_public_outcomes_distinguish_all_five_states() {
        let config = ExtractionConfig::new(8);

        let (mut empty, _) = ScriptedReader::new(vec![ReadStep::Eof]);
        let empty = extract_reader(&mut empty, config);
        assert_eq!(empty, ExtractionOutcome::Empty);
        assert!(empty.is_complete());

        let (mut text, _) = ScriptedReader::new(vec![data(b"synth"), ReadStep::Eof]);
        let text = extract_reader(&mut text, config);
        assert_eq!(text.text(), Some("synth"));
        assert!(text.is_complete());

        let (mut over, _) = ScriptedReader::new(vec![data(b"123456789")]);
        let over = extract_reader(&mut over, config);
        assert_eq!(
            over,
            ExtractionOutcome::Truncated {
                limit: 8,
                bytes_read: 9
            }
        );
        assert!(over.is_incomplete());
        assert_eq!(over.text(), None);

        let (mut invalid, _) = ScriptedReader::new(vec![data(&[0xFF, 0xFE])]);
        let invalid = extract_reader(&mut invalid, config);
        assert!(matches!(
            invalid,
            ExtractionOutcome::Unreadable(super::UnreadableReason::InvalidUtf8)
        ));
        assert!(invalid.is_incomplete());

        let unsupported = ExtractionOutcome::Unsupported;
        assert!(unsupported.is_incomplete());
    }

    #[test]
    fn t05_2_reader_limit_below_exact_above_and_unknown_length() {
        let below = ExtractionConfig::new(4);
        let (mut reader, state) = ScriptedReader::new(vec![data(b"abc"), ReadStep::Eof]);
        assert_eq!(extract_reader(&mut reader, below).text(), Some("abc"));
        assert_eq!(state.borrow().delivered_bytes, 3);
        assert!(state.borrow().requested_lengths.iter().all(|len| *len <= 5));

        let (mut reader, state) = ScriptedReader::new(vec![data(b"abcd"), ReadStep::Eof]);
        assert_eq!(extract_reader(&mut reader, below).text(), Some("abcd"));
        assert_eq!(state.borrow().delivered_bytes, 4);

        let (mut reader, state) = ScriptedReader::new(vec![
            data(b"abcde"),
            data(b"trailing-bytes-must-not-be-read"),
        ]);
        let outcome = extract_reader(&mut reader, below);
        assert_eq!(
            outcome,
            ExtractionOutcome::Truncated {
                limit: 4,
                bytes_read: 5
            }
        );
        let state = state.borrow();
        assert_eq!(state.delivered_bytes, 5);
        assert_eq!(state.read_calls, 1);
        assert!(state.requested_lengths.iter().all(|len| *len <= 5));

        // Unknown-length reader: a single chunk larger than the limit is
        // observed only up to limit + 1 and no second read is attempted.
        let (mut reader, state) = ScriptedReader::new(vec![data(&[b'x'; 100])]);
        let outcome = extract_reader(&mut reader, ExtractionConfig::new(6));
        assert_eq!(
            outcome,
            ExtractionOutcome::Truncated {
                limit: 6,
                bytes_read: 7
            }
        );
        let state = state.borrow();
        assert_eq!(state.delivered_bytes, 7);
        assert_eq!(state.read_calls, 1);
        assert!(state.requested_lengths.iter().all(|len| *len <= 7));
    }

    #[test]
    fn t05_2_zero_limit_and_max_limit_overflow_are_safe() {
        let zero = ExtractionConfig::new(0);
        let (mut empty, _) = ScriptedReader::new(vec![ReadStep::Eof]);
        assert_eq!(extract_reader(&mut empty, zero), ExtractionOutcome::Empty);

        let (mut one, _) = ScriptedReader::new(vec![data(b"a")]);
        assert_eq!(
            extract_reader(&mut one, zero),
            ExtractionOutcome::Truncated {
                limit: 0,
                bytes_read: 1
            }
        );

        let huge = ExtractionConfig::new(usize::MAX);
        let (mut text, _) = ScriptedReader::new(vec![data(b"abc"), ReadStep::Eof]);
        assert_eq!(extract_reader(&mut text, huge).text(), Some("abc"));
    }

    #[test]
    fn t05_2_short_reads_interrupted_retry_and_read_failure() {
        let config = ExtractionConfig::new(5);
        let (mut reader, state) = ScriptedReader::new(vec![
            ReadStep::Interrupted,
            data(b"ab"),
            data(b"cd"),
            ReadStep::Interrupted,
            data(b"e"),
            ReadStep::Eof,
        ]);
        let outcome = extract_reader(&mut reader, config);
        assert_eq!(outcome.text(), Some("abcde"));
        assert_eq!(state.borrow().delivered_bytes, 5);
        assert!(state.borrow().read_calls >= 6);

        let (mut failed, state) = ScriptedReader::new(vec![
            data(b"ab"),
            ReadStep::Error(ErrorKind::PermissionDenied),
        ]);
        let outcome = extract_reader(&mut failed, config);
        assert!(matches!(
            outcome,
            ExtractionOutcome::Unreadable(super::UnreadableReason::Io(ErrorKind::PermissionDenied))
        ));
        assert_eq!(state.borrow().delivered_bytes, 2);

        let (mut invalid_count, _) = ScriptedReader::new(vec![ReadStep::InvalidCount(100)]);
        let outcome = extract_reader(&mut invalid_count, config);
        assert!(matches!(
            outcome,
            ExtractionOutcome::Unreadable(super::UnreadableReason::Io(ErrorKind::InvalidData))
        ));
    }

    #[test]
    fn t05_4_exact_text_preserves_line_endings_and_bom_and_rejects_invalid_utf8()
    -> Result<(), Box<dyn std::error::Error>> {
        let bytes = b"\xEF\xBB\xBFl1\r\nl2\nl3\r\n";
        let (mut reader, _) = ScriptedReader::new(vec![data(bytes), ReadStep::Eof]);
        let outcome = extract_reader(&mut reader, ExtractionConfig::new(64));
        let text = outcome.extracted_text().ok_or("expected extracted text")?;
        assert_eq!(text.as_bytes(), bytes);
        assert_eq!(text.as_str().as_bytes(), bytes);
        assert_eq!(text.as_str().find("l2"), Some(7));

        let (mut invalid, _) = ScriptedReader::new(vec![data(&[b'a', 0xFF, b'b']), ReadStep::Eof]);
        let outcome = extract_reader(&mut invalid, ExtractionConfig::new(64));
        assert!(matches!(
            outcome,
            ExtractionOutcome::Unreadable(super::UnreadableReason::InvalidUtf8)
        ));
        assert_eq!(outcome.text(), None);
        Ok(())
    }

    #[test]
    fn t05_1_debug_and_display_never_include_content_or_paths() {
        let marker = "SYNTHETIC_MARKER_CONTENT_7f3a";
        let (mut reader, _) = ScriptedReader::new(vec![data(marker.as_bytes()), ReadStep::Eof]);
        let outcome = extract_reader(&mut reader, ExtractionConfig::new(128));
        let debug = format!("{outcome:?}");
        let display = format!("{outcome}");
        assert!(!debug.contains(marker));
        assert!(!display.contains(marker));
        assert!(debug.contains("len"));
    }

    struct ObservedLog {
        entries: Vec<(usize, bool)>,
    }

    fn observer(log: Rc<RefCell<ObservedLog>>) -> crate::buffer::DropObserver {
        Box::new(move |bytes: &[u8]| {
            let all_zero = bytes.iter().all(|byte| *byte == 0);
            log.borrow_mut().entries.push((bytes.len(), all_zero));
        })
    }

    fn run_with_hooks(
        reader: ScriptedReader,
        config: ExtractionConfig,
    ) -> (
        ExtractionOutcome,
        Rc<RefCell<ObservedLog>>,
        Rc<RefCell<ObservedLog>>,
    ) {
        let output_log = Rc::new(RefCell::new(ObservedLog {
            entries: Vec::new(),
        }));
        let scratch_log = Rc::new(RefCell::new(ObservedLog {
            entries: Vec::new(),
        }));
        let hooks = ReadHooks {
            output: Some(observer(Rc::clone(&output_log))),
            scratch: Some(observer(Rc::clone(&scratch_log))),
        };
        let mut reader = reader;
        let outcome = read_outcome(&mut reader, config, hooks);
        (outcome, output_log, scratch_log)
    }

    fn assert_observed_zero(log: &Rc<RefCell<ObservedLog>>, expected_len: usize) {
        let log = log.borrow();
        assert_eq!(log.entries.len(), 1);
        assert_eq!(log.entries[0], (expected_len, true));
    }

    #[test]
    fn t05_3_drop_hook_observes_zeroed_buffers_on_success() {
        let (mut reader, _) =
            ScriptedReader::new(vec![data("synthetic-ñ".as_bytes()), ReadStep::Eof]);
        let output_log = Rc::new(RefCell::new(ObservedLog {
            entries: Vec::new(),
        }));
        let scratch_log = Rc::new(RefCell::new(ObservedLog {
            entries: Vec::new(),
        }));
        let hooks = ReadHooks {
            output: Some(observer(Rc::clone(&output_log))),
            scratch: Some(observer(Rc::clone(&scratch_log))),
        };
        let outcome = read_outcome(&mut reader, ExtractionConfig::new(64), hooks);
        assert_eq!(outcome.text(), Some("synthetic-ñ"));
        // Scratch was dropped at extraction return and observed zeroed.
        assert_observed_zero(&scratch_log, super::SCRATCH_LEN);
        // Output buffer is still owned by the outcome, so it has not fired yet.
        assert!(output_log.borrow().entries.is_empty());
        drop(outcome);
        assert_observed_zero(&output_log, "synthetic-ñ".len());
    }

    #[test]
    fn t05_3_drop_hook_observes_zeroed_buffers_on_early_io_return() {
        let (reader, _) = ScriptedReader::new(vec![
            data(b"partial"),
            ReadStep::Error(ErrorKind::PermissionDenied),
        ]);
        let (outcome, output_log, scratch_log) = run_with_hooks(reader, ExtractionConfig::new(64));
        assert!(matches!(outcome, ExtractionOutcome::Unreadable(_)));
        assert_observed_zero(&output_log, 7);
        assert_observed_zero(&scratch_log, super::SCRATCH_LEN);
    }

    #[test]
    fn t05_3_drop_hook_observes_zeroed_buffers_on_truncation() {
        let (reader, _) = ScriptedReader::new(vec![data(b"abcd"), data(b"efghi")]);
        let (outcome, output_log, scratch_log) = run_with_hooks(reader, ExtractionConfig::new(8));
        assert!(matches!(
            outcome,
            ExtractionOutcome::Truncated {
                limit: 8,
                bytes_read: 9
            }
        ));
        assert_observed_zero(&output_log, 4);
        assert_observed_zero(&scratch_log, super::SCRATCH_LEN);
    }

    #[test]
    fn t05_3_drop_hook_observes_zeroed_buffers_on_invalid_utf8() {
        let (reader, _) = ScriptedReader::new(vec![data(&[b'a', 0xFF, b'b']), ReadStep::Eof]);
        let (outcome, output_log, scratch_log) = run_with_hooks(reader, ExtractionConfig::new(64));
        assert!(matches!(
            outcome,
            ExtractionOutcome::Unreadable(super::UnreadableReason::InvalidUtf8)
        ));
        assert_observed_zero(&output_log, 3);
        assert_observed_zero(&scratch_log, super::SCRATCH_LEN);
    }

    #[test]
    fn t08_growth_and_drop_wipe_protected_buffers() -> Result<(), Box<dyn std::error::Error>> {
        let mut reader = ScriptedReader::new(vec![
            data(b"0123456789abcdef"),
            data(b"ghijklmnopqrstuv"),
            ReadStep::Eof,
        ])
        .0;
        let log = Rc::new(RefCell::new(ObservedLog {
            entries: Vec::new(),
        }));
        let scratch_log = Rc::new(RefCell::new(ObservedLog {
            entries: Vec::new(),
        }));
        let hooks = ReadHooks {
            output: Some(observer(Rc::clone(&log))),
            scratch: Some(observer(Rc::clone(&scratch_log))),
        };
        let outcome = read_outcome_inner(&mut reader, ExtractionConfig::new(64), hooks, None);
        assert_eq!(outcome.text(), Some("0123456789abcdefghijklmnopqrstuv"));
        assert!(log.borrow().entries.is_empty());
        drop(outcome);
        assert_observed_zero(&log, 32);
        assert_observed_zero(&scratch_log, super::SCRATCH_LEN);
        Ok(())
    }

    #[test]
    fn t08_structured_prefix_trims_only_incomplete_final_utf8_and_wipes_on_drop()
    -> Result<(), Box<dyn std::error::Error>> {
        let prefix = b"[\"12345678Z\",";
        let mut bytes = prefix.to_vec();
        bytes.extend_from_slice("😀]".as_bytes());
        let limit = prefix.len() + 2;
        let output_log = Rc::new(RefCell::new(ObservedLog {
            entries: Vec::new(),
        }));
        let scratch_log = Rc::new(RefCell::new(ObservedLog {
            entries: Vec::new(),
        }));
        let hooks = ReadHooks {
            output: Some(observer(Rc::clone(&output_log))),
            scratch: Some(observer(Rc::clone(&scratch_log))),
        };
        let (mut reader, _) = ScriptedReader::new(vec![data(&bytes)]);
        let outcome = read_outcome_inner(
            &mut reader,
            ExtractionConfig::new(limit),
            hooks,
            Some(StructuredFormat::Json),
        );
        match &outcome {
            ExtractionOutcome::StructuredPrefix {
                text,
                format,
                limit: actual_limit,
                bytes_read,
            } => {
                assert_eq!(*format, StructuredFormat::Json);
                assert_eq!(*actual_limit, limit);
                assert_eq!(*bytes_read, limit + 1);
                assert_eq!(text.as_bytes(), prefix);
            }
            other => return Err(format!("unexpected structured prefix outcome: {other:?}").into()),
        }
        assert_observed_zero(&scratch_log, super::SCRATCH_LEN);
        assert!(output_log.borrow().entries.is_empty());
        drop(outcome);
        assert_observed_zero(&output_log, prefix.len());

        let (mut empty, _) = ScriptedReader::new(vec![ReadStep::Eof]);
        let empty = super::extract_structured_reader(
            &mut empty,
            ExtractionConfig::default(),
            StructuredFormat::Json,
        );
        match empty {
            ExtractionOutcome::Structured { text, format } => {
                assert!(text.is_empty());
                assert_eq!(format, StructuredFormat::Json);
            }
            other => return Err(format!("unexpected empty structured outcome: {other:?}").into()),
        }

        let (mut invalid, _) = ScriptedReader::new(vec![data(b"[\"\xFFx")]);
        let invalid = super::extract_structured_reader(
            &mut invalid,
            ExtractionConfig::new(3),
            StructuredFormat::Json,
        );
        assert!(matches!(
            invalid,
            ExtractionOutcome::Unreadable(UnreadableReason::InvalidUtf8)
        ));
        Ok(())
    }

    #[test]
    fn t05_3_sensitive_buffer_drop_wipe_uses_hook_before_deallocation() {
        // Keep a separate observer log so this test also covers direct drops.
        let log = Rc::new(RefCell::new(ObservedLog {
            entries: Vec::new(),
        }));
        let mut buffer = SensitiveBuffer::new_observed(Some(observer(Rc::clone(&log))));
        buffer.push_from_slice(b"synthetic-secret");
        drop(buffer);
        let log = log.borrow();
        assert_eq!(log.entries.len(), 1);
        assert_eq!(log.entries[0], (16, true));
    }

    fn hex_to_digest(hex: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
        if hex.len() != 64 {
            return Err("expected 64 hex chars".into());
        }
        let mut out = [0u8; 32];
        for (index, slot) in out.iter_mut().enumerate() {
            let pair = &hex[index * 2..index * 2 + 2];
            *slot = u8::from_str_radix(pair, 16)?;
        }
        Ok(out)
    }

    #[test]
    fn t12_1_bounded_digest_matches_independent_vectors_for_empty_crlf_utf8_invalid_and_malformed_json()
    -> Result<(), Box<dyn std::error::Error>> {
        let cases: [(&str, &[u8], Option<StructuredFormat>, &str); 5] = [
            (
                "empty",
                b"",
                None,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                "crlf",
                b"a\r\nb\r\n",
                None,
                "58055bdcc73787eb88c78d36f0b4939e9c5dc1c3ad17e25cc85a6833cf1a0cab",
            ),
            (
                "utf8",
                "é水".as_bytes(),
                None,
                "20b6ad9e0bd578880a826ad076d61aae7d91db83417ebbebf543ccf0d12738b6",
            ),
            (
                "invalid_utf8",
                &[0xFF],
                None,
                "a8100ae6aa1940d0b663bb31cd466142ebbdbd5187131b92d93818987832eb89",
            ),
            (
                "malformed_json",
                b"{\"x\":",
                Some(StructuredFormat::Json),
                "aced72cfd547c2dd97712b69b63ce653b7f867ca39c8f5d41723047bebb6a901",
            ),
        ];

        for (case_id, bytes, format, expected_hex) in cases {
            let expected = hex_to_digest(expected_hex)?;
            let (mut reader, _) = ScriptedReader::new(vec![data(bytes), ReadStep::Eof]);
            match super::extract_bounded_with_digest(
                &mut reader,
                ExtractionConfig::default(),
                format,
            ) {
                super::BoundedReadResult::Complete {
                    outcome,
                    bytes_read,
                    sha256,
                } => {
                    assert_eq!(bytes_read, bytes.len(), "case={case_id}");
                    assert_eq!(sha256, Some(expected), "case={case_id}");
                    match case_id {
                        "empty" => assert_eq!(outcome, ExtractionOutcome::Empty),
                        "crlf" => assert_eq!(outcome.text(), Some("a\r\nb\r\n")),
                        "utf8" => assert_eq!(outcome.text(), Some("é水")),
                        "invalid_utf8" => {
                            assert_eq!(
                                outcome,
                                ExtractionOutcome::Unreadable(UnreadableReason::InvalidUtf8)
                            );
                            assert!(outcome.is_incomplete());
                        }
                        "malformed_json" => {
                            assert!(matches!(
                                outcome,
                                ExtractionOutcome::Structured {
                                    format: StructuredFormat::Json,
                                    ..
                                }
                            ));
                            assert_eq!(outcome.text(), Some("{\"x\":"));
                        }
                        _ => return Err("unexpected case".into()),
                    }
                }
                _ => return Err(format!("expected complete read for {case_id}").into()),
            }
        }
        Ok(())
    }

    #[test]
    fn t12_1_bounded_digest_handles_short_chunks_cap_boundaries_and_wipes_on_errors()
    -> Result<(), Box<dyn std::error::Error>> {
        let crlf_expected =
            hex_to_digest("58055bdcc73787eb88c78d36f0b4939e9c5dc1c3ad17e25cc85a6833cf1a0cab")?;
        let (mut short_reader, state) = ScriptedReader::new(vec![
            ReadStep::Interrupted,
            data(b"a"),
            data(b"\r"),
            ReadStep::Interrupted,
            data(b"\nb"),
            data(b"\r\n"),
            ReadStep::Eof,
        ]);
        match super::extract_bounded_with_digest(&mut short_reader, ExtractionConfig::new(16), None)
        {
            super::BoundedReadResult::Complete {
                outcome,
                bytes_read,
                sha256,
            } => {
                assert_eq!(outcome.text(), Some("a\r\nb\r\n"));
                assert_eq!(bytes_read, 6);
                assert_eq!(sha256, Some(crlf_expected));
                assert_eq!(state.borrow().delivered_bytes, 6);
            }
            _ => return Err("expected complete short-chunk read".into()),
        }

        let cap = ExtractionConfig::new(4);
        let cap3_expected =
            hex_to_digest("9834876dcfb05cb167a5c24953eba58c4ac89b1adf57f28f2f9d09af107ee8f0")?;
        let cap4_expected =
            hex_to_digest("61be55a8e2f6b4e172338bddf184d6dbee29c98853e0a0485ecee7f27b9af0b4")?;

        let (mut r3, _) = ScriptedReader::new(vec![data(b"aaa"), ReadStep::Eof]);
        match super::extract_bounded_with_digest(&mut r3, cap, None) {
            super::BoundedReadResult::Complete {
                bytes_read, sha256, ..
            } => {
                assert_eq!(bytes_read, 3);
                assert_eq!(sha256, Some(cap3_expected));
            }
            _ => return Err("expected cap-1 complete".into()),
        }

        let (mut r4, _) = ScriptedReader::new(vec![data(b"aaaa"), ReadStep::Eof]);
        match super::extract_bounded_with_digest(&mut r4, cap, None) {
            super::BoundedReadResult::Complete {
                bytes_read, sha256, ..
            } => {
                assert_eq!(bytes_read, 4);
                assert_eq!(sha256, Some(cap4_expected));
            }
            _ => return Err("expected exact cap complete".into()),
        }

        let (mut r5, state5) = ScriptedReader::new(vec![data(b"aaaaa"), data(b"never-read")]);
        match super::extract_bounded_with_digest(&mut r5, cap, None) {
            super::BoundedReadResult::Truncated {
                outcome,
                bytes_read,
            } => {
                assert_eq!(
                    outcome,
                    ExtractionOutcome::Truncated {
                        limit: 4,
                        bytes_read: 5
                    }
                );
                assert_eq!(bytes_read, 5);
                assert_eq!(state5.borrow().delivered_bytes, 5);
                assert_eq!(state5.borrow().read_calls, 1);
            }
            _ => return Err("expected cap+1 truncated".into()),
        }

        let (mut r5_json, state5_json) = ScriptedReader::new(vec![data(b"{\"a\":123}")]);
        match super::extract_bounded_with_digest(&mut r5_json, cap, Some(StructuredFormat::Json)) {
            super::BoundedReadResult::Truncated {
                outcome,
                bytes_read,
            } => {
                assert!(matches!(
                    outcome,
                    ExtractionOutcome::StructuredPrefix {
                        format: StructuredFormat::Json,
                        limit: 4,
                        bytes_read: 5,
                        ..
                    }
                ));
                assert_eq!(bytes_read, 5);
                assert_eq!(state5_json.borrow().delivered_bytes, 5);
                assert_eq!(state5_json.borrow().read_calls, 1);
            }
            _ => return Err("expected structured cap+1 truncated".into()),
        }

        let output_log = Rc::new(RefCell::new(ObservedLog {
            entries: Vec::new(),
        }));
        let scratch_log = Rc::new(RefCell::new(ObservedLog {
            entries: Vec::new(),
        }));
        let hooks = ReadHooks {
            output: Some(observer(Rc::clone(&output_log))),
            scratch: Some(observer(Rc::clone(&scratch_log))),
        };
        let (mut io_fail, _) =
            ScriptedReader::new(vec![data(b"ab"), ReadStep::Error(ErrorKind::BrokenPipe)]);
        match super::read_bounded_inner(&mut io_fail, cap, hooks, None, true) {
            super::BoundedReadResult::IoError { kind, bytes_read } => {
                assert_eq!(kind, ErrorKind::BrokenPipe);
                assert_eq!(bytes_read, 2);
            }
            _ => return Err("expected io error".into()),
        }
        assert_observed_zero(&output_log, 2);
        assert_observed_zero(&scratch_log, super::SCRATCH_LEN);
        Ok(())
    }

    #[test]
    fn t12_1_document_evidence_debug_excludes_content_paths_and_digest_bytes()
    -> Result<(), Box<dyn std::error::Error>> {
        let digest_hex = "58055bdcc73787eb88c78d36f0b4939e9c5dc1c3ad17e25cc85a6833cf1a0cab";
        let digest = hex_to_digest(digest_hex)?;
        let marker = "SYNTH_EVIDENCE_SECRET_MARKER";
        let (mut reader, _) = ScriptedReader::new(vec![data(marker.as_bytes()), ReadStep::Eof]);
        let outcome = extract_reader(&mut reader, ExtractionConfig::new(128));
        let evidence = super::DocumentEvidence::new(
            Some(super::DocumentFormat::Text),
            outcome,
            marker.len(),
            super::ReadConsistency::Consistent,
            Some(digest),
        );
        let debug = format!("{evidence:?}");
        assert!(debug.contains("has_sha256: true"));
        assert!(!debug.contains(marker));
        assert!(!debug.contains(digest_hex));
        assert!(!debug.contains("58055bdc"));
        assert!(!debug.contains("[88, 5, 91"));
        assert_eq!(evidence.sha256(), Some(digest));
        assert_eq!(
            format!("{}", super::ReadConsistency::PlatformIdentityUnavailable),
            "platform file identity unavailable"
        );
        assert_eq!(
            format!(
                "{}",
                super::ReadConsistency::Inconsistent(super::InconsistencyReason::LengthMismatch)
            ),
            "inconsistent read: read byte count did not match checked file length"
        );
        Ok(())
    }

    #[test]
    fn t17_1_raw_digest_streams_exact_hashes_without_decoding()
    -> Result<(), Box<dyn std::error::Error>> {
        let cases: [(&str, &[u8], &str); 4] = [
            (
                "empty",
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                "crlf",
                b"a\r\nb\r\n",
                "58055bdcc73787eb88c78d36f0b4939e9c5dc1c3ad17e25cc85a6833cf1a0cab",
            ),
            (
                "utf8",
                "é水".as_bytes(),
                "20b6ad9e0bd578880a826ad076d61aae7d91db83417ebbebf543ccf0d12738b6",
            ),
            (
                "invalid_utf8",
                &[0xFF],
                "a8100ae6aa1940d0b663bb31cd466142ebbdbd5187131b92d93818987832eb89",
            ),
        ];
        for (case_id, bytes, expected_hex) in cases {
            let (mut reader, state) = ScriptedReader::new(vec![data(bytes), ReadStep::Eof]);
            let result = digest_bounded_reader(&mut reader, 64);
            assert_eq!(
                result,
                RawDigestResult::Complete {
                    digest: hex_to_digest(expected_hex)?,
                    bytes_read: bytes.len(),
                },
                "case={case_id}"
            );
            assert_eq!(state.borrow().delivered_bytes, bytes.len());
        }
        Ok(())
    }

    #[test]
    fn t17_1_raw_digest_bounds_cap_minus_exact_plus_and_short_chunks()
    -> Result<(), Box<dyn std::error::Error>> {
        let digest3 =
            hex_to_digest("9834876dcfb05cb167a5c24953eba58c4ac89b1adf57f28f2f9d09af107ee8f0")?;
        let digest4 =
            hex_to_digest("61be55a8e2f6b4e172338bddf184d6dbee29c98853e0a0485ecee7f27b9af0b4")?;

        let (mut short, _) = ScriptedReader::new(vec![
            ReadStep::Interrupted,
            data(b"a"),
            data(b"a"),
            ReadStep::Interrupted,
            data(b"a"),
            ReadStep::Eof,
        ]);
        assert_eq!(
            digest_bounded_reader(&mut short, 4),
            RawDigestResult::Complete {
                digest: digest3,
                bytes_read: 3,
            }
        );

        let (mut exact, _) = ScriptedReader::new(vec![data(b"aaaa"), ReadStep::Eof]);
        assert_eq!(
            digest_bounded_reader(&mut exact, 4),
            RawDigestResult::Complete {
                digest: digest4,
                bytes_read: 4,
            }
        );

        let (mut over, state) = ScriptedReader::new(vec![data(b"aaaaa"), data(b"must-not-read")]);
        assert_eq!(
            digest_bounded_reader(&mut over, 4),
            RawDigestResult::Truncated { bytes_read: 5 }
        );
        assert_eq!(state.borrow().delivered_bytes, 5);
        assert_eq!(state.borrow().read_calls, 1);
        assert!(state.borrow().requested_lengths.iter().all(|len| *len <= 5));

        let (mut large_chunk, state) = ScriptedReader::new(vec![data(&[b'x'; 100])]);
        assert_eq!(
            digest_bounded_reader(&mut large_chunk, 6),
            RawDigestResult::Truncated { bytes_read: 7 }
        );
        assert_eq!(state.borrow().delivered_bytes, 7);
        assert_eq!(state.borrow().read_calls, 1);
        assert_eq!(state.borrow().requested_lengths, vec![7]);

        let (mut failed, state) = ScriptedReader::new(vec![
            data(b"ab"),
            ReadStep::Error(ErrorKind::PermissionDenied),
        ]);
        assert_eq!(
            digest_bounded_reader(&mut failed, 10),
            RawDigestResult::IoError {
                kind: ErrorKind::PermissionDenied,
                bytes_read: 2,
            }
        );
        assert_eq!(state.borrow().delivered_bytes, 2);

        let (mut invalid, _) = ScriptedReader::new(vec![ReadStep::InvalidCount(100)]);
        assert_eq!(
            digest_bounded_reader(&mut invalid, 10),
            RawDigestResult::IoError {
                kind: ErrorKind::InvalidData,
                bytes_read: 0,
            }
        );

        let (mut zero, _) = ScriptedReader::new(vec![ReadStep::Eof]);
        assert_eq!(
            digest_bounded_reader(&mut zero, 0),
            RawDigestResult::Complete {
                digest: hex_to_digest(
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                )?,
                bytes_read: 0,
            }
        );
        let (mut zero_over, _) = ScriptedReader::new(vec![data(b"x")]);
        assert_eq!(
            digest_bounded_reader(&mut zero_over, 0),
            RawDigestResult::Truncated { bytes_read: 1 }
        );
        Ok(())
    }

    #[test]
    fn t17_1_raw_digest_wipes_scratch_on_success_truncation_and_error() {
        let (mut success, _) = ScriptedReader::new(vec![data(b"raw"), ReadStep::Eof]);
        let log = Rc::new(RefCell::new(ObservedLog {
            entries: Vec::new(),
        }));
        let result =
            digest_bounded_reader_observed(&mut success, 16, Some(observer(Rc::clone(&log))));
        assert!(matches!(
            result,
            RawDigestResult::Complete { bytes_read: 3, .. }
        ));
        assert_observed_zero(&log, super::SCRATCH_LEN);

        let (mut truncated, _) = ScriptedReader::new(vec![data(b"12345")]);
        let log = Rc::new(RefCell::new(ObservedLog {
            entries: Vec::new(),
        }));
        let result =
            digest_bounded_reader_observed(&mut truncated, 4, Some(observer(Rc::clone(&log))));
        assert_eq!(result, RawDigestResult::Truncated { bytes_read: 5 });
        assert_observed_zero(&log, super::SCRATCH_LEN);

        let (mut failed, _) =
            ScriptedReader::new(vec![data(b"ab"), ReadStep::Error(ErrorKind::BrokenPipe)]);
        let log = Rc::new(RefCell::new(ObservedLog {
            entries: Vec::new(),
        }));
        let result =
            digest_bounded_reader_observed(&mut failed, 8, Some(observer(Rc::clone(&log))));
        assert!(matches!(
            result,
            RawDigestResult::IoError {
                kind: ErrorKind::BrokenPipe,
                bytes_read: 2,
            }
        ));
        assert_observed_zero(&log, super::SCRATCH_LEN);
    }
}
