//! Contained, directory-anchored private staging and exclusive no-clobber
//! publication for VeilRAG v0.2.0 outputs.
//!
//! # Platform support and security model
//!
//! Safe output publication requires exclusive file/directory creation with
//! restrictive permissions at creation (`0600` for files, `0700` for newly
//! created output directories), directory-anchored mutation and cleanup, and
//! atomic no-clobber publication (`hard_link` into the retained directory
//! handle followed by anchored staging unlink).
//!
//! Under the workspace's `#![forbid(unsafe_code)]` policy, this module
//! provides a verified Linux implementation using retained `O_DIRECTORY |
//! O_NOFOLLOW | O_CLOEXEC` directory file handles and a validated `/proc/self/fd`
//! procfs mount. Windows and platforms or environments where equivalent
//! guarantees are not verified are rejected at preflight with exit status `2`.
//!
//! All public error and handle types omit raw paths, filenames, OS error
//! strings, and staged bytes from `Debug` and `Display`.

mod backend;
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
))]
mod linux;
mod path;
#[cfg(test)]
mod tests;

use core::fmt;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

use crate::buffer::SensitiveBuffer;
#[cfg(all(
    test,
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64",
    )
))]
use crate::buffer::{DropObserver, GrowthObserver, ResetObserver};

use backend::{
    AnchoredDir, CreatedStage, DirEntryKind, FileIdentity, OutputBackend, StageFile,
    SystemOutputBackend, WalkError,
};
use path::{
    DestinationKind, STAGE_FILE_PREFIX, parse_destination_path, paths_overlap,
    validate_child_file_name,
};

const REQUIRED_FILE_MODE: u32 = 0o600;
const REQUIRED_DIR_MODE: u32 = 0o700;
const MODE_BITS_MASK: u32 = 0o7777;
const MAX_STAGE_NAME_ATTEMPTS: usize = 16;
const WRITE_CHUNK_BYTES: usize = 16 * 1024;

static NEXT_STAGE_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Preflight failure rejecting an invalid, unsafe, colliding, or unsupported
/// output destination before any filesystem mutation occurs.
///
/// Maps to CLI exit status `2`. `Debug` and `Display` never include raw paths,
/// filenames, staged data, or OS error strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputPreflightError {
    /// Platform or environment does not support verified private directory-anchored publication.
    UnsupportedPlatform,
    /// Destination path is empty, root-only, contains NUL/reserved prefix, or has invalid syntax.
    InvalidPath,
    /// Destination path contains parent directory traversal (`..`).
    TraversalRejected,
    /// Destination, one of its ancestors, or a protected root is a symbolic link or reparse point.
    RejectedLink,
    /// Destination equals, aliases, contains, or lies inside a protected root or sibling destination.
    OverlappingDestination,
    /// Destination already exists; preflight requires a fresh output location.
    DestinationExists,
    /// Immediate parent directory of the destination does not exist.
    ParentNotFound,
    /// Destination parent is not a directory or could not be validated.
    InvalidDestination,
    /// A required protected root is missing, empty, or not a regular file or directory.
    InvalidProtectedRoot,
    /// Access to a protected root or destination parent was denied at preflight.
    PermissionDenied,
    /// Another I/O error prevented preflight validation.
    Io(ErrorKind),
}

impl OutputPreflightError {
    /// Returns the contract CLI exit code (`2`) for invalid or unsupported preflight.
    pub const fn exit_code(self) -> u8 {
        2
    }
}

impl fmt::Display for OutputPreflightError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform => formatter.write_str(
                "private directory-anchored output publication is unsupported on this platform or environment",
            ),
            Self::InvalidPath => formatter.write_str("output destination path is invalid"),
            Self::TraversalRejected => {
                formatter.write_str("output destination path contains parent traversal")
            }
            Self::RejectedLink => {
                formatter.write_str("output destination or protected root traverses a symbolic link")
            }
            Self::OverlappingDestination => {
                formatter.write_str("output destination is not disjoint from protected roots")
            }
            Self::DestinationExists => {
                formatter.write_str("output destination already exists")
            }
            Self::ParentNotFound => {
                formatter.write_str("output destination parent directory does not exist")
            }
            Self::InvalidDestination => {
                formatter.write_str("output destination parent is not a valid directory")
            }
            Self::InvalidProtectedRoot => {
                formatter.write_str("protected root is missing or invalid")
            }
            Self::PermissionDenied => {
                formatter.write_str("permission denied while validating output destination")
            }
            Self::Io(kind) => write!(
                formatter,
                "output destination preflight failed ({kind:?})"
            ),
        }
    }
}

impl std::error::Error for OutputPreflightError {}

/// Immutable digest and size receipt for bytes actually committed to disk.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CommittedReceipt {
    bytes_written: usize,
    sha256: [u8; 32],
}

impl CommittedReceipt {
    /// Returns the exact number of bytes emitted to the committed file.
    pub const fn bytes_written(self) -> usize {
        self.bytes_written
    }

    /// Returns the SHA-256 digest of the exact emitted bytes.
    pub const fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// Returns the lowercase 64-hex SHA-256 digest of the emitted bytes.
    pub fn sha256_hex(&self) -> String {
        encode_hex_lower(&self.sha256)
    }
}

impl fmt::Debug for CommittedReceipt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CommittedReceipt")
            .field("bytes_written", &self.bytes_written)
            .finish_non_exhaustive()
    }
}

/// Explicitly distinguishes whether an operational failure occurred before or
/// after exclusive publication committed the final output on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommittedState {
    /// Final output was not published.
    NotCommitted,
    /// Final output was exclusively published and remains retained on disk.
    Committed(CommittedReceipt),
}

impl CommittedState {
    /// Returns `true` when the target output was already committed on disk.
    pub const fn is_committed(self) -> bool {
        matches!(self, Self::Committed(_))
    }

    /// Returns the committed output receipt when already committed.
    pub const fn receipt(self) -> Option<CommittedReceipt> {
        match self {
            Self::NotCommitted => None,
            Self::Committed(receipt) => Some(receipt),
        }
    }
}

/// Category of runtime operational failure during directory creation, staging,
/// publication, or cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputRuntimeErrorKind {
    /// Exclusive creation of a fresh private output directory failed.
    DirectoryCreateFailed(ErrorKind),
    /// Exclusive creation of a private staging file failed.
    StageCreateFailed(ErrorKind),
    /// Writing staged bytes to the staging file failed.
    WriteFailed(ErrorKind),
    /// Flushing or syncing the staging file or output directory failed.
    FlushFailed(ErrorKind),
    /// Exclusive no-clobber publication (`hard_link`) failed.
    PublicationFailed(ErrorKind),
    /// Removing a temporary staging file or failed directory failed.
    CleanupFailed(ErrorKind),
    /// Destination state or containment changed after preflight.
    DestinationChanged,
    /// Required private creation permissions (`0600`/`0700`) or ownership could not be verified.
    PermissionEnforcementFailed,
    /// Staged output exceeded the configured byte limit.
    StageLimitExceeded { limit: usize },
    /// Output directory reached its configured published copy limit.
    CopyLimitExceeded { limit: usize },
    /// Requested output file name inside the output directory is unsafe or invalid.
    InvalidFileName,
    /// Requested output file name was already committed in this output directory.
    DuplicateFileName,
    /// Single-file artifact destination has already been committed and cannot be republished.
    AlreadyCommitted,
    /// Protected staging memory allocation failed.
    AllocationFailed,
    /// Retained directory anchor is no longer usable.
    AnchorUnavailable,
}

/// Runtime operational failure during output creation, staging, publication, or
/// cleanup.
///
/// Maps to CLI exit status `4` and explicitly reports whether publication had
/// already committed the target output on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputRuntimeError {
    kind: OutputRuntimeErrorKind,
    committed: CommittedState,
    cleanup_error: Option<ErrorKind>,
}

impl OutputRuntimeError {
    const fn uncommitted(kind: OutputRuntimeErrorKind) -> Self {
        Self {
            kind,
            committed: CommittedState::NotCommitted,
            cleanup_error: None,
        }
    }

    const fn uncommitted_with_cleanup(
        kind: OutputRuntimeErrorKind,
        cleanup_error: Option<ErrorKind>,
    ) -> Self {
        Self {
            kind,
            committed: CommittedState::NotCommitted,
            cleanup_error,
        }
    }

    const fn committed_failure(
        kind: OutputRuntimeErrorKind,
        receipt: CommittedReceipt,
        cleanup_error: Option<ErrorKind>,
    ) -> Self {
        Self {
            kind,
            committed: CommittedState::Committed(receipt),
            cleanup_error,
        }
    }

    /// Returns the contract CLI exit code (`4`) for operational output failures.
    pub const fn exit_code(&self) -> u8 {
        4
    }

    /// Returns the specific operational failure category.
    pub const fn kind(&self) -> OutputRuntimeErrorKind {
        self.kind
    }

    /// Reports whether the target output was already committed before the failure.
    pub const fn committed_state(&self) -> CommittedState {
        self.committed
    }

    /// Returns `true` when the target output was already committed and retained on disk.
    pub const fn is_committed(&self) -> bool {
        self.committed.is_committed()
    }

    /// Returns the receipt of the committed output if publication succeeded
    /// before a subsequent cleanup or directory-sync failure.
    pub const fn committed_receipt(&self) -> Option<CommittedReceipt> {
        self.committed.receipt()
    }

    /// Returns any secondary staging cleanup error category encountered while
    /// handling this failure.
    pub const fn cleanup_error(&self) -> Option<ErrorKind> {
        self.cleanup_error
    }
}

impl fmt::Display for OutputRuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            OutputRuntimeErrorKind::DirectoryCreateFailed(kind) => {
                write!(
                    formatter,
                    "failed to create private output directory ({kind:?})"
                )
            }
            OutputRuntimeErrorKind::StageCreateFailed(kind) => {
                write!(
                    formatter,
                    "failed to create private staging file ({kind:?})"
                )
            }
            OutputRuntimeErrorKind::WriteFailed(kind) => {
                write!(formatter, "failed to write staged output ({kind:?})")
            }
            OutputRuntimeErrorKind::FlushFailed(kind) => {
                write!(formatter, "failed to flush or sync output ({kind:?})")
            }
            OutputRuntimeErrorKind::PublicationFailed(kind) => {
                write!(formatter, "failed to publish output exclusively ({kind:?})")
            }
            OutputRuntimeErrorKind::CleanupFailed(kind) => {
                write!(formatter, "failed to clean up staging artifact ({kind:?})")
            }
            OutputRuntimeErrorKind::DestinationChanged => {
                formatter.write_str("output destination changed after preflight")
            }
            OutputRuntimeErrorKind::PermissionEnforcementFailed => {
                formatter.write_str("private output permission or ownership check failed")
            }
            OutputRuntimeErrorKind::StageLimitExceeded { limit } => {
                write!(formatter, "staged output exceeded byte limit ({limit})")
            }
            OutputRuntimeErrorKind::CopyLimitExceeded { limit } => {
                write!(formatter, "output directory exceeded file limit ({limit})")
            }
            OutputRuntimeErrorKind::InvalidFileName => {
                formatter.write_str("output file name is invalid")
            }
            OutputRuntimeErrorKind::DuplicateFileName => {
                formatter.write_str("output file name was already committed")
            }
            OutputRuntimeErrorKind::AlreadyCommitted => {
                formatter.write_str("artifact destination was already committed")
            }
            OutputRuntimeErrorKind::AllocationFailed => {
                formatter.write_str("failed to allocate staging memory")
            }
            OutputRuntimeErrorKind::AnchorUnavailable => {
                formatter.write_str("directory anchor is no longer available")
            }
        }?;

        if self.is_committed() {
            formatter.write_str(" (output already committed and retained)")?;
        }
        Ok(())
    }
}

impl std::error::Error for OutputRuntimeError {}

/// Successful publication result for one exclusively committed file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishedOutput {
    receipt: CommittedReceipt,
}

impl PublishedOutput {
    /// Returns the immutable receipt for the committed output.
    pub const fn receipt(&self) -> CommittedReceipt {
        self.receipt
    }

    /// Returns the exact number of emitted bytes.
    pub const fn bytes_written(&self) -> usize {
        self.receipt.bytes_written()
    }

    /// Returns the SHA-256 digest of the emitted bytes.
    pub const fn sha256(&self) -> &[u8; 32] {
        self.receipt.sha256()
    }

    /// Returns the lowercase 64-hex SHA-256 digest of the emitted bytes.
    pub fn sha256_hex(&self) -> String {
        self.receipt.sha256_hex()
    }
}

/// Resource bounds applied to an [`OutputDirectory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputDirectoryConfig {
    max_file_bytes: usize,
    max_files: usize,
}

impl OutputDirectoryConfig {
    /// Default staged byte limit per processed copy (10 MiB).
    pub const DEFAULT_MAX_FILE_BYTES: usize = 10 * 1024 * 1024;
    /// Default maximum number of published copies per batch (10,000).
    pub const DEFAULT_MAX_FILES: usize = 10_000;

    /// Constructs explicit output directory bounds.
    pub const fn new(max_file_bytes: usize, max_files: usize) -> Self {
        Self {
            max_file_bytes,
            max_files,
        }
    }

    /// Returns a copy with a new per-file staged byte limit.
    pub const fn with_max_file_bytes(mut self, max_file_bytes: usize) -> Self {
        self.max_file_bytes = max_file_bytes;
        self
    }

    /// Returns a copy with a new maximum committed file count.
    pub const fn with_max_files(mut self, max_files: usize) -> Self {
        self.max_files = max_files;
        self
    }

    /// Returns the configured staged byte limit per file.
    pub const fn max_file_bytes(self) -> usize {
        self.max_file_bytes
    }

    /// Returns the configured maximum committed file count.
    pub const fn max_files(self) -> usize {
        self.max_files
    }
}

impl Default for OutputDirectoryConfig {
    fn default() -> Self {
        Self::new(Self::DEFAULT_MAX_FILE_BYTES, Self::DEFAULT_MAX_FILES)
    }
}

/// Resource bounds applied to a single [`ArtifactDestination`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactOutputConfig {
    max_bytes: usize,
}

impl ArtifactOutputConfig {
    /// Default maximum encoded artifact size (64 MiB).
    pub const DEFAULT_MAX_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;

    /// Constructs an artifact output configuration with an explicit byte limit.
    pub const fn new(max_bytes: usize) -> Self {
        Self { max_bytes }
    }

    /// Returns a copy with a new maximum byte limit.
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Returns the configured maximum artifact byte count.
    pub const fn max_bytes(self) -> usize {
        self.max_bytes
    }
}

impl Default for ArtifactOutputConfig {
    fn default() -> Self {
        Self::new(Self::DEFAULT_MAX_ARTIFACT_BYTES)
    }
}

/// Validated, not-yet-created output directory preflight handle.
///
/// Holding this value guarantees preflight checks passed without mutating the
/// filesystem, allowing callers with multiple outputs (such as `--output-dir`
/// plus `--manifest`) to validate all destinations and verify mutual
/// disjointness before creating anything on disk.
pub struct PreflightedOutputDir {
    backend: Arc<dyn OutputBackend>,
    expected_uid: u32,
    parent_dir: AnchoredDir,
    parent_identity: FileIdentity,
    canonical_parent_path: PathBuf,
    dir_name: OsString,
    planned_canonical_path: PathBuf,
    config: OutputDirectoryConfig,
}

impl fmt::Debug for PreflightedOutputDir {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreflightedOutputDir")
            .field("max_file_bytes", &self.config.max_file_bytes)
            .field("max_files", &self.config.max_files)
            .finish()
    }
}

impl PreflightedOutputDir {
    /// Verifies that this planned output directory is disjoint from a
    /// preflighted single-file [`ArtifactDestination`].
    pub fn ensure_disjoint_from_artifact(
        &self,
        artifact: &ArtifactDestination,
    ) -> Result<(), OutputPreflightError> {
        if paths_overlap(
            &self.planned_canonical_path,
            &artifact.planned_canonical_path,
        ) || (self.parent_identity == artifact.parent_identity
            && self.dir_name == artifact.file_name)
        {
            return Err(OutputPreflightError::OverlappingDestination);
        }
        Ok(())
    }

    /// Exclusively creates the fresh output directory with mode `0700` at
    /// creation, verifies ownership and permissions without post-creation
    /// `chmod`, and retains an anchored directory handle.
    pub fn create(self) -> Result<OutputDirectory, OutputRuntimeError> {
        verify_dir_integrity(
            self.backend.as_ref(),
            &self.parent_dir,
            &self.canonical_parent_path,
            self.expected_uid,
            false,
        )?;

        let created_id = match self
            .backend
            .create_private_dir_in_dir(&self.parent_dir, &self.dir_name)
        {
            Ok(identity) => identity,
            Err(err) if err.kind == ErrorKind::AlreadyExists => {
                return Err(OutputRuntimeError::uncommitted_with_cleanup(
                    OutputRuntimeErrorKind::DestinationChanged,
                    err.cleanup_error,
                ));
            }
            Err(err) => {
                return Err(OutputRuntimeError::uncommitted_with_cleanup(
                    OutputRuntimeErrorKind::DirectoryCreateFailed(err.kind),
                    err.cleanup_error,
                ));
            }
        };

        let dir_handle = match self
            .backend
            .open_child_dir(&self.parent_dir, &self.dir_name)
        {
            Ok(handle) => {
                if handle.identity() != created_id {
                    drop(handle);
                    let cleanup_error = cleanup_created_dir(
                        self.backend.as_ref(),
                        &self.parent_dir,
                        &self.dir_name,
                        created_id,
                    );
                    return Err(OutputRuntimeError::uncommitted_with_cleanup(
                        OutputRuntimeErrorKind::DestinationChanged,
                        cleanup_error,
                    ));
                }
                handle
            }
            Err(walk_error) => {
                let kind = match walk_error {
                    WalkError::RejectedLink | WalkError::NotADirectory | WalkError::NotFound => {
                        OutputRuntimeErrorKind::DestinationChanged
                    }
                    WalkError::PermissionDenied => {
                        OutputRuntimeErrorKind::DirectoryCreateFailed(ErrorKind::PermissionDenied)
                    }
                    WalkError::Io(kind) => OutputRuntimeErrorKind::DirectoryCreateFailed(kind),
                };
                let cleanup_error = cleanup_created_dir(
                    self.backend.as_ref(),
                    &self.parent_dir,
                    &self.dir_name,
                    created_id,
                );
                return Err(OutputRuntimeError::uncommitted_with_cleanup(
                    kind,
                    cleanup_error,
                ));
            }
        };

        let dir_stat = match self.backend.dir_stat(&dir_handle) {
            Ok(stat) => stat,
            Err(_) => {
                drop(dir_handle);
                let cleanup_error = cleanup_created_dir(
                    self.backend.as_ref(),
                    &self.parent_dir,
                    &self.dir_name,
                    created_id,
                );
                return Err(OutputRuntimeError::uncommitted_with_cleanup(
                    OutputRuntimeErrorKind::AnchorUnavailable,
                    cleanup_error,
                ));
            }
        };

        if dir_stat.kind != DirEntryKind::Directory || dir_stat.identity != created_id {
            drop(dir_handle);
            let cleanup_error = cleanup_created_dir(
                self.backend.as_ref(),
                &self.parent_dir,
                &self.dir_name,
                created_id,
            );
            return Err(OutputRuntimeError::uncommitted_with_cleanup(
                OutputRuntimeErrorKind::DestinationChanged,
                cleanup_error,
            ));
        }

        if dir_stat.uid != self.expected_uid
            || (dir_stat.mode & MODE_BITS_MASK) != REQUIRED_DIR_MODE
        {
            drop(dir_handle);
            let cleanup_error = cleanup_created_dir(
                self.backend.as_ref(),
                &self.parent_dir,
                &self.dir_name,
                created_id,
            );
            return Err(OutputRuntimeError::uncommitted_with_cleanup(
                OutputRuntimeErrorKind::PermissionEnforcementFailed,
                cleanup_error,
            ));
        }

        let canonical_dir_path = match self.backend.canonical_dir_path(&dir_handle) {
            Ok(path) => path,
            Err(_) => {
                drop(dir_handle);
                let cleanup_error = cleanup_created_dir(
                    self.backend.as_ref(),
                    &self.parent_dir,
                    &self.dir_name,
                    created_id,
                );
                return Err(OutputRuntimeError::uncommitted_with_cleanup(
                    OutputRuntimeErrorKind::AnchorUnavailable,
                    cleanup_error,
                ));
            }
        };
        if canonical_dir_path != self.planned_canonical_path {
            drop(dir_handle);
            let cleanup_error = cleanup_created_dir(
                self.backend.as_ref(),
                &self.parent_dir,
                &self.dir_name,
                created_id,
            );
            return Err(OutputRuntimeError::uncommitted_with_cleanup(
                OutputRuntimeErrorKind::DestinationChanged,
                cleanup_error,
            ));
        }

        // Best-effort sync of the parent directory so the new directory entry
        // is durable; if syncing fails here we still own the empty directory we
        // created and must remove it before reporting the runtime failure.
        if let Err(err) = self.backend.sync_dir(&self.parent_dir) {
            drop(dir_handle);
            let cleanup_error = cleanup_created_dir(
                self.backend.as_ref(),
                &self.parent_dir,
                &self.dir_name,
                created_id,
            );
            return Err(OutputRuntimeError::uncommitted_with_cleanup(
                OutputRuntimeErrorKind::FlushFailed(err.kind()),
                cleanup_error,
            ));
        }

        Ok(OutputDirectory {
            backend: self.backend,
            expected_uid: self.expected_uid,
            dir: dir_handle,
            canonical_dir_path,
            config: self.config,
            published_names: BTreeSet::new(),
        })
    }
}

/// Anchored fresh private (`0700`) output directory that owns private staging
/// and exclusive no-clobber publication for emitted files.
pub struct OutputDirectory {
    backend: Arc<dyn OutputBackend>,
    expected_uid: u32,
    dir: AnchoredDir,
    canonical_dir_path: PathBuf,
    config: OutputDirectoryConfig,
    published_names: BTreeSet<OsString>,
}

impl fmt::Debug for OutputDirectory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutputDirectory")
            .field("published_count", &self.published_names.len())
            .field("max_file_bytes", &self.config.max_file_bytes)
            .field("max_files", &self.config.max_files)
            .finish()
    }
}

impl OutputDirectory {
    /// Preflights a fresh output directory destination against one or more
    /// protected roots without mutating the filesystem.
    pub fn preflight(
        destination_dir: &Path,
        protected_roots: &[&Path],
        config: OutputDirectoryConfig,
    ) -> Result<PreflightedOutputDir, OutputPreflightError> {
        let backend: Arc<dyn OutputBackend> = Arc::new(SystemOutputBackend);
        Self::preflight_with_backend(backend, destination_dir, protected_roots, config)
    }

    pub(crate) fn preflight_with_backend(
        backend: Arc<dyn OutputBackend>,
        destination_dir: &Path,
        protected_roots: &[&Path],
        config: OutputDirectoryConfig,
    ) -> Result<PreflightedOutputDir, OutputPreflightError> {
        let preflight = preflight_destination(
            backend.as_ref(),
            destination_dir,
            DestinationKind::Directory,
            protected_roots,
        )?;

        Ok(PreflightedOutputDir {
            backend,
            expected_uid: preflight.expected_uid,
            parent_dir: preflight.parent_dir,
            parent_identity: preflight.parent_identity,
            canonical_parent_path: preflight.canonical_parent_path,
            dir_name: preflight.final_name,
            planned_canonical_path: preflight.planned_canonical_path,
            config,
        })
    }

    /// Returns the number of committed files recorded in this output directory.
    pub fn published_count(&self) -> usize {
        self.published_names.len()
    }

    /// Returns `true` if `file_name` was already committed in this directory.
    pub fn has_committed(&self, file_name: &str) -> bool {
        self.published_names
            .contains(std::ffi::OsStr::new(file_name))
    }

    /// Begins private staging for one new file inside this output directory.
    ///
    /// Rejects invalid file names, duplicate names, batch copy-limit overflow,
    /// preexisting entries at `file_name`, or weakened directory permissions.
    pub fn begin_stage(&mut self, file_name: &str) -> Result<StagedOutput<'_>, OutputRuntimeError> {
        let target_name = validate_child_file_name(file_name).map_err(|()| {
            OutputRuntimeError::uncommitted(OutputRuntimeErrorKind::InvalidFileName)
        })?;

        if self.published_names.contains(&target_name) {
            return Err(OutputRuntimeError::uncommitted(
                OutputRuntimeErrorKind::DuplicateFileName,
            ));
        }

        if self.published_names.len() >= self.config.max_files {
            return Err(OutputRuntimeError::uncommitted(
                OutputRuntimeErrorKind::CopyLimitExceeded {
                    limit: self.config.max_files,
                },
            ));
        }

        verify_dir_integrity(
            self.backend.as_ref(),
            &self.dir,
            &self.canonical_dir_path,
            self.expected_uid,
            true,
        )?;

        ensure_target_absent(self.backend.as_ref(), &self.dir, &target_name)?;

        let stage =
            create_verified_stage_file(self.backend.as_ref(), &self.dir, self.expected_uid)?;

        Ok(StagedOutput {
            backend: Arc::clone(&self.backend),
            expected_uid: self.expected_uid,
            dir: &self.dir,
            canonical_dir_path: &self.canonical_dir_path,
            require_private_dir_mode: true,
            target_name,
            max_bytes: self.config.max_file_bytes,
            staging_memory: SensitiveBuffer::new(),
            stage_name: stage.stage_name,
            stage_file: Some(stage.file),
            stage_identity: stage.identity,
            commit_sink: CommitSink::Directory(&mut self.published_names),
            state: StageState::Active,
        })
    }
}

/// Anchored single-file destination (such as a scan inventory, processed
/// inventory, or redacted report) validated at preflight without mutating the
/// filesystem.
pub struct ArtifactDestination {
    backend: Arc<dyn OutputBackend>,
    expected_uid: u32,
    parent_dir: AnchoredDir,
    parent_identity: FileIdentity,
    canonical_parent_path: PathBuf,
    file_name: OsString,
    planned_canonical_path: PathBuf,
    config: ArtifactOutputConfig,
    committed: Option<CommittedReceipt>,
}

impl fmt::Debug for ArtifactDestination {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ArtifactDestination")
            .field("max_bytes", &self.config.max_bytes)
            .field("committed", &self.committed.is_some())
            .finish()
    }
}

impl ArtifactDestination {
    /// Preflights a fresh single-file artifact destination against one or more
    /// protected roots without mutating the filesystem.
    pub fn preflight(
        destination_file: &Path,
        protected_roots: &[&Path],
        config: ArtifactOutputConfig,
    ) -> Result<Self, OutputPreflightError> {
        let backend: Arc<dyn OutputBackend> = Arc::new(SystemOutputBackend);
        Self::preflight_with_backend(backend, destination_file, protected_roots, config)
    }

    pub(crate) fn preflight_with_backend(
        backend: Arc<dyn OutputBackend>,
        destination_file: &Path,
        protected_roots: &[&Path],
        config: ArtifactOutputConfig,
    ) -> Result<Self, OutputPreflightError> {
        let preflight = preflight_destination(
            backend.as_ref(),
            destination_file,
            DestinationKind::File,
            protected_roots,
        )?;

        Ok(Self {
            backend,
            expected_uid: preflight.expected_uid,
            parent_dir: preflight.parent_dir,
            parent_identity: preflight.parent_identity,
            canonical_parent_path: preflight.canonical_parent_path,
            file_name: preflight.final_name,
            planned_canonical_path: preflight.planned_canonical_path,
            config,
            committed: None,
        })
    }

    /// Verifies that this artifact file is disjoint from a preflighted,
    /// not-yet-created output directory.
    pub fn ensure_disjoint_from_preflighted_dir(
        &self,
        dir: &PreflightedOutputDir,
    ) -> Result<(), OutputPreflightError> {
        dir.ensure_disjoint_from_artifact(self)
    }

    /// Verifies that this artifact file is disjoint from an already-created
    /// output directory.
    pub fn ensure_disjoint_from_output_dir(
        &self,
        dir: &OutputDirectory,
    ) -> Result<(), OutputPreflightError> {
        if paths_overlap(&self.planned_canonical_path, &dir.canonical_dir_path) {
            return Err(OutputPreflightError::OverlappingDestination);
        }
        let ancestors = self
            .backend
            .ancestor_identities(&self.parent_dir)
            .map_err(|err| OutputPreflightError::Io(err.kind()))?;
        if ancestors.contains(&dir.dir.identity()) {
            return Err(OutputPreflightError::OverlappingDestination);
        }
        Ok(())
    }

    /// Returns `true` when this destination has already committed its output.
    pub const fn is_committed(&self) -> bool {
        self.committed.is_some()
    }

    /// Returns the receipt of the committed artifact when already committed.
    pub const fn committed_receipt(&self) -> Option<CommittedReceipt> {
        self.committed
    }

    /// Begins private `0600` staging for this single-file artifact destination.
    ///
    /// Rejects any attempt to republish after the destination has already
    /// committed.
    pub fn begin_stage(&mut self) -> Result<StagedOutput<'_>, OutputRuntimeError> {
        if let Some(receipt) = self.committed {
            return Err(OutputRuntimeError::committed_failure(
                OutputRuntimeErrorKind::AlreadyCommitted,
                receipt,
                None,
            ));
        }

        verify_dir_integrity(
            self.backend.as_ref(),
            &self.parent_dir,
            &self.canonical_parent_path,
            self.expected_uid,
            false,
        )?;

        ensure_target_absent(self.backend.as_ref(), &self.parent_dir, &self.file_name)?;

        let stage =
            create_verified_stage_file(self.backend.as_ref(), &self.parent_dir, self.expected_uid)?;

        Ok(StagedOutput {
            backend: Arc::clone(&self.backend),
            expected_uid: self.expected_uid,
            dir: &self.parent_dir,
            canonical_dir_path: &self.canonical_parent_path,
            require_private_dir_mode: false,
            target_name: self.file_name.clone(),
            max_bytes: self.config.max_bytes,
            staging_memory: SensitiveBuffer::new(),
            stage_name: stage.stage_name,
            stage_file: Some(stage.file),
            stage_identity: stage.identity,
            commit_sink: CommitSink::SingleArtifact(&mut self.committed),
            state: StageState::Active,
        })
    }

    /// Convenience helper that stages `bytes`, writes and flushes them to a
    /// private `0600` staging file, exclusively publishes without clobbering,
    /// cleans up the staging file, and wipes staging memory.
    pub fn stage_and_publish(
        &mut self,
        bytes: &[u8],
    ) -> Result<PublishedOutput, OutputRuntimeError> {
        let mut staged = self.begin_stage()?;
        staged.write_staged(bytes)?;
        staged.publish()
    }
}

enum CommitSink<'a> {
    Directory(&'a mut BTreeSet<OsString>),
    SingleArtifact(&'a mut Option<CommittedReceipt>),
}

impl CommitSink<'_> {
    fn record_commit(&mut self, target_name: &OsString, receipt: CommittedReceipt) {
        match self {
            Self::Directory(published_names) => {
                published_names.insert(target_name.clone());
            }
            Self::SingleArtifact(slot) => {
                **slot = Some(receipt);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StageState {
    Active,
    Finished,
}

/// Owned private staging session anchored to a retained directory handle.
///
/// Staged bytes are held in a self-wiping `SensitiveBuffer` so callers can
/// inspect, reparse, and rescan them before publication. Calling [`publish`]
/// writes, flushes, verifies private `0600` permissions, and performs an
/// exclusive no-clobber publication. Calling [`abort`] or dropping the handle
/// before publication wipes owned staging memory and unlinks the temporary
/// staging file through the retained directory handle.
pub struct StagedOutput<'a> {
    backend: Arc<dyn OutputBackend>,
    expected_uid: u32,
    dir: &'a AnchoredDir,
    canonical_dir_path: &'a Path,
    require_private_dir_mode: bool,
    target_name: OsString,
    max_bytes: usize,
    staging_memory: SensitiveBuffer,
    stage_name: OsString,
    stage_file: Option<Box<dyn StageFile>>,
    stage_identity: FileIdentity,
    commit_sink: CommitSink<'a>,
    state: StageState,
}

impl fmt::Debug for StagedOutput<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StagedOutput")
            .field("staged_len", &self.staging_memory.len())
            .field("max_bytes", &self.max_bytes)
            .field("state", &self.state)
            .finish()
    }
}

impl StagedOutput<'_> {
    /// Appends `bytes` into the owned, self-wiping staging buffer while
    /// enforcing the configured byte limit.
    pub fn write_staged(&mut self, bytes: &[u8]) -> Result<(), OutputRuntimeError> {
        let Some(new_len) = self.staging_memory.len().checked_add(bytes.len()) else {
            return Err(OutputRuntimeError::uncommitted(
                OutputRuntimeErrorKind::StageLimitExceeded {
                    limit: self.max_bytes,
                },
            ));
        };
        if new_len > self.max_bytes {
            return Err(OutputRuntimeError::uncommitted(
                OutputRuntimeErrorKind::StageLimitExceeded {
                    limit: self.max_bytes,
                },
            ));
        }
        self.staging_memory
            .try_push_from_slice(bytes)
            .map_err(|()| OutputRuntimeError::uncommitted(OutputRuntimeErrorKind::AllocationFailed))
    }

    /// Borrows the currently staged bytes for validation, reparsing, or
    /// rescanning before publication.
    pub fn staged_bytes(&self) -> &[u8] {
        self.staging_memory.as_bytes()
    }

    /// Returns the number of currently staged bytes.
    pub fn staged_len(&self) -> usize {
        self.staging_memory.len()
    }

    #[cfg(all(
        test,
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64",
            target_arch = "riscv32",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "s390x",
            target_arch = "loongarch64",
        )
    ))]
    pub(crate) fn set_staging_observers(
        &mut self,
        drop_observer: Option<DropObserver>,
        growth_observer: Option<GrowthObserver>,
        reset_observer: Option<ResetObserver>,
    ) {
        self.staging_memory
            .set_observers(drop_observer, growth_observer, reset_observer);
    }

    /// Explicitly withholds this staged output, wipes owned staging memory,
    /// and removes the temporary staging file through the retained directory
    /// handle.
    pub fn abort(mut self) -> Result<(), OutputRuntimeError> {
        self.state = StageState::Finished;
        self.staging_memory.wipe_and_clear();
        drop(self.stage_file.take());
        match self
            .backend
            .unlink_file_in_dir(self.dir, &self.stage_name, self.stage_identity)
        {
            Ok(()) => Ok(()),
            Err(err) => Err(OutputRuntimeError::uncommitted_with_cleanup(
                OutputRuntimeErrorKind::CleanupFailed(err.kind()),
                Some(err.kind()),
            )),
        }
    }

    /// Writes, flushes, syncs, re-verifies private permissions and identity,
    /// and exclusively publishes the staged output without clobbering any
    /// preexisting entry.
    ///
    /// If exclusive publication succeeds and subsequent staging cleanup or
    /// directory synchronization fails, the committed output is retained on
    /// disk and the returned error reports [`CommittedState::Committed`] with
    /// exit code `4`.
    pub fn publish(mut self) -> Result<PublishedOutput, OutputRuntimeError> {
        if let Err(err) = verify_dir_integrity(
            self.backend.as_ref(),
            self.dir,
            self.canonical_dir_path,
            self.expected_uid,
            self.require_private_dir_mode,
        ) {
            return Err(self.fail_uncommitted(err.kind(), true));
        }

        let Some(mut file) = self.stage_file.take() else {
            return Err(self.fail_uncommitted(OutputRuntimeErrorKind::AnchorUnavailable, true));
        };

        if let Err(kind) =
            verify_stage_handle(file.as_ref(), self.stage_identity, self.expected_uid, 0)
        {
            drop(file);
            return Err(self.fail_uncommitted(kind, true));
        }

        let mut hasher = Sha256::new();
        let bytes = self.staging_memory.as_bytes();
        let total_len = bytes.len();
        let mut offset = 0;
        while offset < total_len {
            let end = (offset + WRITE_CHUNK_BYTES).min(total_len);
            let chunk = &bytes[offset..end];
            match file.write_chunk(chunk) {
                Ok(0) => {
                    drop(file);
                    return Err(self.fail_uncommitted(
                        OutputRuntimeErrorKind::WriteFailed(ErrorKind::WriteZero),
                        true,
                    ));
                }
                Ok(written) => {
                    let count = written.min(chunk.len());
                    hasher.update(&chunk[..count]);
                    offset += count;
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => {
                    drop(file);
                    return Err(self
                        .fail_uncommitted(OutputRuntimeErrorKind::WriteFailed(err.kind()), true));
                }
            }
        }

        if let Err(err) = flush_and_sync_stage(file.as_mut()) {
            drop(file);
            return Err(
                self.fail_uncommitted(OutputRuntimeErrorKind::FlushFailed(err.kind()), true)
            );
        }

        if let Err(kind) = verify_stage_handle(
            file.as_ref(),
            self.stage_identity,
            self.expected_uid,
            total_len as u64,
        ) {
            drop(file);
            return Err(self.fail_uncommitted(kind, true));
        }

        drop(file);

        // Re-verify directory integrity and entry identities right before
        // exclusive publication.
        if let Err(err) = verify_dir_integrity(
            self.backend.as_ref(),
            self.dir,
            self.canonical_dir_path,
            self.expected_uid,
            self.require_private_dir_mode,
        ) {
            return Err(self.fail_uncommitted(err.kind(), true));
        }

        match self.backend.symlink_stat_in_dir(self.dir, &self.stage_name) {
            Ok(stat) => {
                if stat.kind != DirEntryKind::File
                    || stat.identity != self.stage_identity
                    || stat.nlink != 1
                    || stat.len != total_len as u64
                {
                    return Err(
                        self.fail_uncommitted(OutputRuntimeErrorKind::DestinationChanged, false)
                    );
                }
                if stat.uid != self.expected_uid
                    || (stat.mode & MODE_BITS_MASK) != REQUIRED_FILE_MODE
                {
                    return Err(self.fail_uncommitted(
                        OutputRuntimeErrorKind::PermissionEnforcementFailed,
                        true,
                    ));
                }
            }
            Err(_) => {
                return Err(
                    self.fail_uncommitted(OutputRuntimeErrorKind::DestinationChanged, false)
                );
            }
        }

        if let Err(err) = ensure_target_absent(self.backend.as_ref(), self.dir, &self.target_name) {
            return Err(self.fail_uncommitted(err.kind(), true));
        }

        // Atomic exclusive no-clobber publication within the retained directory handle.
        if let Err(err) =
            self.backend
                .hard_link_in_dir(self.dir, &self.stage_name, &self.target_name)
        {
            let kind = if err.kind() == ErrorKind::AlreadyExists {
                OutputRuntimeErrorKind::DestinationChanged
            } else {
                OutputRuntimeErrorKind::PublicationFailed(err.kind())
            };
            return Err(self.fail_uncommitted(kind, true));
        }

        // Publication committed: record commit immediately and wipe staging
        // memory unconditionally before cleaning up the temporary link.
        let digest_bytes: [u8; 32] = hasher.finalize().into();
        let receipt = CommittedReceipt {
            bytes_written: total_len,
            sha256: digest_bytes,
        };
        self.commit_sink.record_commit(&self.target_name, receipt);
        self.staging_memory.wipe_and_clear();
        self.state = StageState::Finished;

        if let Err(err) =
            self.backend
                .unlink_file_in_dir(self.dir, &self.stage_name, self.stage_identity)
        {
            return Err(OutputRuntimeError::committed_failure(
                OutputRuntimeErrorKind::CleanupFailed(err.kind()),
                receipt,
                Some(err.kind()),
            ));
        }

        if let Err(err) = self.backend.sync_dir(self.dir) {
            return Err(OutputRuntimeError::committed_failure(
                OutputRuntimeErrorKind::FlushFailed(err.kind()),
                receipt,
                None,
            ));
        }

        Ok(PublishedOutput { receipt })
    }

    fn fail_uncommitted(
        &mut self,
        kind: OutputRuntimeErrorKind,
        attempt_unlink: bool,
    ) -> OutputRuntimeError {
        self.state = StageState::Finished;
        self.staging_memory.wipe_and_clear();
        drop(self.stage_file.take());
        let cleanup_error = if attempt_unlink {
            self.backend
                .unlink_file_in_dir(self.dir, &self.stage_name, self.stage_identity)
                .err()
                .map(|err| err.kind())
        } else {
            None
        };
        OutputRuntimeError::uncommitted_with_cleanup(kind, cleanup_error)
    }
}

impl Drop for StagedOutput<'_> {
    fn drop(&mut self) {
        self.staging_memory.wipe_and_clear();
        drop(self.stage_file.take());
        if self.state == StageState::Active {
            self.state = StageState::Finished;
            let _ =
                self.backend
                    .unlink_file_in_dir(self.dir, &self.stage_name, self.stage_identity);
        }
    }
}

struct PreflightResult {
    expected_uid: u32,
    parent_dir: AnchoredDir,
    parent_identity: FileIdentity,
    canonical_parent_path: PathBuf,
    final_name: OsString,
    planned_canonical_path: PathBuf,
}

fn preflight_destination(
    backend: &dyn OutputBackend,
    destination: &Path,
    kind: DestinationKind,
    protected_roots: &[&Path],
) -> Result<PreflightResult, OutputPreflightError> {
    let platform = backend.verify_platform()?;

    if protected_roots.is_empty() {
        return Err(OutputPreflightError::InvalidProtectedRoot);
    }

    let parts = parse_destination_path(destination, kind)?;

    let mut roots: Vec<(PathBuf, FileIdentity)> = Vec::with_capacity(protected_roots.len());
    for root in protected_roots {
        roots.push(backend.inspect_protected_root(root)?);
    }

    let parent_dir = backend
        .open_dir_walk(parts.is_absolute, &parts.parent_components)
        .map_err(walk_error_to_preflight)?;

    let canonical_parent_path = backend
        .canonical_dir_path(&parent_dir)
        .map_err(|err| match err.kind() {
            ErrorKind::PermissionDenied => OutputPreflightError::PermissionDenied,
            ErrorKind::NotFound => OutputPreflightError::ParentNotFound,
            kind => OutputPreflightError::Io(kind),
        })?;

    let planned_canonical_path = canonical_parent_path.join(&parts.final_name);
    let parent_identity = backend.dir_identity(&parent_dir);

    let parent_ancestors =
        backend
            .ancestor_identities(&parent_dir)
            .map_err(|err| match err.kind() {
                ErrorKind::PermissionDenied => OutputPreflightError::PermissionDenied,
                kind => OutputPreflightError::Io(kind),
            })?;

    // Check disjointness via both canonical path containment and kernel
    // `(dev, ino)` ancestor identity (which also detects bind-mount aliases).
    for (root_canonical, root_identity) in &roots {
        if paths_overlap(&planned_canonical_path, root_canonical)
            || parent_ancestors.contains(root_identity)
        {
            return Err(OutputPreflightError::OverlappingDestination);
        }
    }

    match backend.symlink_stat_in_dir(&parent_dir, &parts.final_name) {
        Ok(stat) => {
            if stat.kind == DirEntryKind::Symlink {
                return Err(OutputPreflightError::RejectedLink);
            }
            return Err(OutputPreflightError::DestinationExists);
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            return Err(OutputPreflightError::PermissionDenied);
        }
        Err(err) => return Err(OutputPreflightError::Io(err.kind())),
    }

    Ok(PreflightResult {
        expected_uid: platform.expected_uid,
        parent_dir,
        parent_identity,
        canonical_parent_path,
        final_name: parts.final_name,
        planned_canonical_path,
    })
}

fn walk_error_to_preflight(error: WalkError) -> OutputPreflightError {
    match error {
        WalkError::RejectedLink => OutputPreflightError::RejectedLink,
        WalkError::NotFound => OutputPreflightError::ParentNotFound,
        WalkError::NotADirectory => OutputPreflightError::InvalidDestination,
        WalkError::PermissionDenied => OutputPreflightError::PermissionDenied,
        WalkError::Io(ErrorKind::Unsupported) => OutputPreflightError::UnsupportedPlatform,
        WalkError::Io(kind) => OutputPreflightError::Io(kind),
    }
}

fn verify_dir_integrity(
    backend: &dyn OutputBackend,
    dir: &AnchoredDir,
    canonical_path: &Path,
    expected_uid: u32,
    require_private_mode: bool,
) -> Result<(), OutputRuntimeError> {
    backend
        .verify_dir_anchor(dir)
        .map_err(|_| OutputRuntimeError::uncommitted(OutputRuntimeErrorKind::AnchorUnavailable))?;

    let stat = backend
        .dir_stat(dir)
        .map_err(|_| OutputRuntimeError::uncommitted(OutputRuntimeErrorKind::AnchorUnavailable))?;

    if stat.kind != DirEntryKind::Directory || stat.identity != dir.identity() || stat.nlink == 0 {
        return Err(OutputRuntimeError::uncommitted(
            OutputRuntimeErrorKind::DestinationChanged,
        ));
    }

    if require_private_mode
        && (stat.uid != expected_uid || (stat.mode & MODE_BITS_MASK) != REQUIRED_DIR_MODE)
    {
        return Err(OutputRuntimeError::uncommitted(
            OutputRuntimeErrorKind::PermissionEnforcementFailed,
        ));
    }

    let components = canonical_absolute_components(canonical_path).ok_or_else(|| {
        OutputRuntimeError::uncommitted(OutputRuntimeErrorKind::DestinationChanged)
    })?;
    let reopened = backend
        .open_dir_walk(true, &components)
        .map_err(|_| OutputRuntimeError::uncommitted(OutputRuntimeErrorKind::DestinationChanged))?;
    if reopened.identity() != dir.identity() {
        return Err(OutputRuntimeError::uncommitted(
            OutputRuntimeErrorKind::DestinationChanged,
        ));
    }

    Ok(())
}

fn canonical_absolute_components(path: &Path) -> Option<Vec<OsString>> {
    let mut is_abs = false;
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir => is_abs = true,
            Component::Normal(part) => parts.push(part.to_os_string()),
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    if !is_abs {
        return None;
    }
    Some(parts)
}

fn cleanup_created_dir(
    backend: &dyn OutputBackend,
    parent_dir: &AnchoredDir,
    dir_name: &OsString,
    created_id: FileIdentity,
) -> Option<ErrorKind> {
    backend
        .remove_dir_in_dir(parent_dir, dir_name, created_id)
        .err()
        .map(|err| err.kind())
}

fn ensure_target_absent(
    backend: &dyn OutputBackend,
    dir: &AnchoredDir,
    target_name: &OsString,
) -> Result<(), OutputRuntimeError> {
    match backend.symlink_stat_in_dir(dir, target_name) {
        Ok(_) => Err(OutputRuntimeError::uncommitted(
            OutputRuntimeErrorKind::DestinationChanged,
        )),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(OutputRuntimeError::uncommitted(
            OutputRuntimeErrorKind::PublicationFailed(err.kind()),
        )),
    }
}

struct CreatedStageFile {
    stage_name: OsString,
    file: Box<dyn StageFile>,
    identity: FileIdentity,
}

fn create_verified_stage_file(
    backend: &dyn OutputBackend,
    dir: &AnchoredDir,
    expected_uid: u32,
) -> Result<CreatedStageFile, OutputRuntimeError> {
    let pid = std::process::id();
    let sequence = NEXT_STAGE_SEQUENCE.fetch_add(1, Ordering::Relaxed);

    for attempt in 0..MAX_STAGE_NAME_ATTEMPTS {
        let stage_name =
            OsString::from(format!("{STAGE_FILE_PREFIX}{pid}-{sequence}-{attempt}.tmp"));
        let CreatedStage { file, identity } =
            match backend.create_private_stage_file(dir, &stage_name) {
                Ok(stage) => stage,
                Err(err) if err.kind == ErrorKind::AlreadyExists && err.cleanup_error.is_none() => {
                    continue;
                }
                Err(err) => {
                    return Err(OutputRuntimeError::uncommitted_with_cleanup(
                        OutputRuntimeErrorKind::StageCreateFailed(err.kind),
                        err.cleanup_error,
                    ));
                }
            };

        let stat = match file.stat() {
            Ok(stat) => stat,
            Err(err) => {
                drop(file);
                let cleanup_error = backend
                    .unlink_file_in_dir(dir, &stage_name, identity)
                    .err()
                    .map(|cleanup| cleanup.kind());
                return Err(OutputRuntimeError::uncommitted_with_cleanup(
                    OutputRuntimeErrorKind::StageCreateFailed(err.kind()),
                    cleanup_error,
                ));
            }
        };

        if stat.kind != DirEntryKind::File
            || stat.identity != identity
            || stat.nlink != 1
            || stat.len != 0
        {
            drop(file);
            let cleanup_error = backend
                .unlink_file_in_dir(dir, &stage_name, identity)
                .err()
                .map(|err| err.kind());
            return Err(OutputRuntimeError::uncommitted_with_cleanup(
                OutputRuntimeErrorKind::DestinationChanged,
                cleanup_error,
            ));
        }

        if stat.uid != expected_uid || (stat.mode & MODE_BITS_MASK) != REQUIRED_FILE_MODE {
            drop(file);
            let cleanup_error = backend
                .unlink_file_in_dir(dir, &stage_name, identity)
                .err()
                .map(|err| err.kind());
            return Err(OutputRuntimeError::uncommitted_with_cleanup(
                OutputRuntimeErrorKind::PermissionEnforcementFailed,
                cleanup_error,
            ));
        }

        return Ok(CreatedStageFile {
            stage_name,
            file,
            identity,
        });
    }

    Err(OutputRuntimeError::uncommitted(
        OutputRuntimeErrorKind::StageCreateFailed(ErrorKind::AlreadyExists),
    ))
}

fn verify_stage_handle(
    file: &dyn StageFile,
    expected_identity: FileIdentity,
    expected_uid: u32,
    expected_len: u64,
) -> Result<(), OutputRuntimeErrorKind> {
    let stat = file
        .stat()
        .map_err(|_| OutputRuntimeErrorKind::AnchorUnavailable)?;
    if stat.kind != DirEntryKind::File
        || stat.identity != expected_identity
        || stat.nlink != 1
        || stat.len != expected_len
    {
        return Err(OutputRuntimeErrorKind::DestinationChanged);
    }
    if stat.uid != expected_uid || (stat.mode & MODE_BITS_MASK) != REQUIRED_FILE_MODE {
        return Err(OutputRuntimeErrorKind::PermissionEnforcementFailed);
    }
    Ok(())
}

fn flush_and_sync_stage(file: &mut dyn StageFile) -> std::io::Result<()> {
    loop {
        match file.flush() {
            Ok(()) => break,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    loop {
        match file.sync_all() {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

fn encode_hex_lower(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
