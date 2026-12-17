use core::fmt;
use std::io::{ErrorKind, Read};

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

fn read_outcome<R: Read>(
    reader: R,
    config: ExtractionConfig,
    hooks: ReadHooks,
) -> ExtractionOutcome {
    read_outcome_inner(reader, config, hooks, None)
}

fn read_outcome_inner<R: Read>(
    mut reader: R,
    config: ExtractionConfig,
    mut hooks: ReadHooks,
    format: Option<StructuredFormat>,
) -> ExtractionOutcome {
    let mut buffer = hooks.make_buffer();
    let mut scratch = hooks.make_scratch();

    let limit = config.max_file_bytes;
    let hard_cap = limit.checked_add(1);
    let mut total = 0usize;

    loop {
        let remaining = match hard_cap {
            Some(cap) => match cap.checked_sub(total) {
                Some(0) => {
                    return truncated_outcome(buffer, format, limit, total);
                }
                Some(remaining) => remaining,
                None => {
                    return truncated_outcome(buffer, format, limit, total);
                }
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
                    return ExtractionOutcome::Unreadable(UnreadableReason::Io(
                        ErrorKind::InvalidData,
                    ));
                }
                let Some(new_total) = total.checked_add(read) else {
                    return ExtractionOutcome::Unreadable(UnreadableReason::Io(
                        ErrorKind::InvalidData,
                    ));
                };
                total = new_total;
                if total > limit {
                    if format.is_some() {
                        let accepted = read.saturating_sub(total - limit);
                        if buffer
                            .try_push_from_slice(&scratch.bytes[..accepted])
                            .is_err()
                        {
                            return ExtractionOutcome::Unreadable(UnreadableReason::Io(
                                ErrorKind::OutOfMemory,
                            ));
                        }
                    }
                    return truncated_outcome(buffer, format, limit, total);
                }
                if buffer.try_push_from_slice(&scratch.bytes[..read]).is_err() {
                    return ExtractionOutcome::Unreadable(UnreadableReason::Io(
                        ErrorKind::OutOfMemory,
                    ));
                }
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => {
                return ExtractionOutcome::Unreadable(UnreadableReason::Io(error.kind()));
            }
        }
    }

    if buffer.is_empty() && format.is_none() {
        return ExtractionOutcome::Empty;
    }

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
        ExtractionConfig, ExtractionOutcome, ReadHooks, StructuredFormat, UnreadableReason,
        read_outcome, read_outcome_inner,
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
}
