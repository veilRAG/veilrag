mod path;
#[cfg(test)]
mod tests;

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};

#[cfg(test)]
use crate::buffer::DropObserver;
use crate::fs::{
    EntryKind, EntryMetadata, OpenNoFollowError, PlatformFileIdentity, entry_metadata, entry_nlink,
    open_file_no_follow, partial_read_length_mismatch, platform_file_identity_supported,
};
#[cfg(test)]
use crate::read::hash_reader_bounded_observed;
use crate::read::{BoundedHashResult, ExtractionConfig, hash_reader_bounded};

use path::{ValidatedEntry, build_root_prefixes, prevalidate_entries};

const MAX_FILE_BYTES: usize = ExtractionConfig::DEFAULT_MAX_FILE_BYTES;

/// Reconciled per-entry outcome counts returned by [`verify_originals`].
///
/// Every requested entry is counted exactly once across the five fields.
/// An entry is counted in `matched` only when its root, ancestors, leaf
/// metadata, platform identity, single-link status, containment, complete
/// bounded same-handle raw read, and SHA-256 comparison all succeeded with no
/// collision or drift.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VerifySummary {
    pub matched: usize,
    pub missing: usize,
    pub changed: usize,
    pub unsafe_entries: usize,
    pub operational: usize,
}

/// Privacy-safe error returned before [`verify_originals`] can produce a
/// per-entry summary.
///
/// `Debug` and `Display` never interpolate paths, digests, or OS error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// The entry list violated count, prefix, portability, duplicate, or prefix-conflict rules.
    InvalidEntries,
    /// The supplied root or one of its ancestors was empty, missing, non-directory, or linked.
    InvalidRoot,
    /// Reliable platform file identity was unavailable or a root metadata/permission/I/O error occurred.
    Operational,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEntries => formatter.write_str("verification entry list is invalid"),
            Self::InvalidRoot => formatter.write_str("verification source root is invalid"),
            Self::Operational => {
                formatter.write_str("verification failed due to an operational error")
            }
        }
    }
}

impl std::error::Error for VerifyError {}

/// Verifies listed relative originals beneath `root` by comparing raw-byte
/// SHA-256 digests against the caller-supplied expectations.
///
/// The entire `entries` iterator is prevalidated before `root` or any entry is
/// inspected on the filesystem. No directory enumeration, extension filtering,
/// content decoding, scanning, sanitization, or writes are performed.
///
/// # Stable-root assumption and detection limits
///
/// Callers must supply a stable source root and directories not modified by
/// untrusted concurrent actors for the duration of verification. Within that
/// assumption, every root ancestor is checked without following links, each
/// candidate regular file is opened at most once (using
/// `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` on supported Linux targets), and
/// root, ancestor, path, and opened-handle metadata, reliable platform
/// identity, single-link count, and containment are checked before and after a
/// single bounded raw read of at most `10 MiB + 1` bytes through that handle
/// using a zeroized fixed scratch buffer.
///
/// These checks detect only some concurrent changes. In-place modifications
/// with restored metadata, coarse timestamp resolution, unverified network or
/// overlay filesystem behavior, path swaps outside checked windows, or writes
/// after checking can remain undetected. No race-proof guarantee is claimed.
/// On platforms where safe standard-library metadata does not provide reliable
/// file identity (including Windows under `#![forbid(unsafe_code)]`), this
/// function fails closed with [`VerifyError::Operational`] after prevalidating
/// `entries`.
pub fn verify_originals<'a>(
    root: &Path,
    entries: impl IntoIterator<Item = (&'a str, [u8; 32])>,
) -> Result<VerifySummary, VerifyError> {
    verify_originals_with_fs(&StdVerifyFileSystem, root, entries, MAX_FILE_BYTES)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VerifyMetadata {
    pub(crate) entry: EntryMetadata,
    pub(crate) nlink: Option<u64>,
}

pub(crate) trait VerifyOpenedFile: Read {
    fn metadata(&self) -> io::Result<VerifyMetadata>;
}

/// Narrow private filesystem seam for verification. Intentionally omits
/// directory listing so verification cannot enumerate directories.
pub(crate) trait VerifyFileSystem {
    fn identity_supported(&self) -> bool;
    fn symlink_metadata(&self, path: &Path) -> io::Result<VerifyMetadata>;
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf>;
    fn open_file_no_follow(
        &self,
        path: &Path,
    ) -> Result<Box<dyn VerifyOpenedFile>, OpenNoFollowError>;
    #[cfg(test)]
    fn take_scratch_observer(&self) -> Option<DropObserver> {
        None
    }
}

struct StdVerifyFileSystem;

struct StdVerifyOpenedFile(File);

impl Read for StdVerifyOpenedFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl VerifyOpenedFile for StdVerifyOpenedFile {
    fn metadata(&self) -> io::Result<VerifyMetadata> {
        self.0.metadata().map(|meta| VerifyMetadata {
            entry: entry_metadata(&meta),
            nlink: entry_nlink(&meta),
        })
    }
}

impl VerifyFileSystem for StdVerifyFileSystem {
    fn identity_supported(&self) -> bool {
        platform_file_identity_supported()
    }

    fn symlink_metadata(&self, path: &Path) -> io::Result<VerifyMetadata> {
        std::fs::symlink_metadata(path).map(|meta| VerifyMetadata {
            entry: entry_metadata(&meta),
            nlink: entry_nlink(&meta),
        })
    }

    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        std::fs::canonicalize(path)
    }

    fn open_file_no_follow(
        &self,
        path: &Path,
    ) -> Result<Box<dyn VerifyOpenedFile>, OpenNoFollowError> {
        open_file_no_follow(path)
            .map(|file| Box::new(StdVerifyOpenedFile(file)) as Box<dyn VerifyOpenedFile>)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryOutcome {
    Matched,
    Missing,
    Changed,
    Unsafe,
    Operational,
}

impl EntryOutcome {
    const fn rank(self) -> u8 {
        match self {
            Self::Matched => 0,
            Self::Missing => 1,
            Self::Changed => 2,
            Self::Unsafe => 3,
            Self::Operational => 4,
        }
    }
}

fn upgrade_outcome(slot: &mut EntryOutcome, next: EntryOutcome) {
    if next.rank() > slot.rank() {
        *slot = next;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CheckedRootPath {
    path: PathBuf,
    identity: PlatformFileIdentity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RootLoss {
    Unsafe,
    Operational,
}

impl RootLoss {
    const fn into_outcome(self) -> EntryOutcome {
        match self {
            Self::Unsafe => EntryOutcome::Unsafe,
            Self::Operational => EntryOutcome::Operational,
        }
    }
}

struct RootAnchor {
    canonical_root: PathBuf,
    checked_paths: Vec<CheckedRootPath>,
    ancestor_identities: BTreeSet<PlatformFileIdentity>,
}

pub(crate) fn verify_originals_with_fs<'a, F: VerifyFileSystem>(
    fs: &F,
    root: &Path,
    entries: impl IntoIterator<Item = (&'a str, [u8; 32])>,
    max_file_bytes: usize,
) -> Result<VerifySummary, VerifyError> {
    let validated = prevalidate_entries(entries)?;

    if !fs.identity_supported() {
        return Err(VerifyError::Operational);
    }

    let root_anchor = establish_root(fs, root)?;
    let mut verifier = Verifier::new(fs, root_anchor, validated.len(), max_file_bytes);

    for (entry_idx, entry) in validated.iter().enumerate() {
        verifier.verify_entry(entry_idx, *entry);
    }

    Ok(verifier.into_summary())
}

fn establish_root<F: VerifyFileSystem>(fs: &F, root: &Path) -> Result<RootAnchor, VerifyError> {
    let supplied_prefixes = build_root_prefixes(root)?;

    let mut checked_paths: Vec<CheckedRootPath> = Vec::new();
    let mut seen_checked: BTreeMap<PathBuf, PlatformFileIdentity> = BTreeMap::new();
    let mut last_supplied_id = None;

    for prefix in &supplied_prefixes {
        let id = inspect_root_dir(fs, prefix)?;
        record_checked_root_path(&mut checked_paths, &mut seen_checked, prefix, id)?;
        last_supplied_id = Some(id);
    }
    let last_supplied_id = last_supplied_id.ok_or(VerifyError::InvalidRoot)?;

    if supplied_prefixes.last().map(PathBuf::as_path) != Some(root) {
        let original_id = inspect_root_dir(fs, root)?;
        if original_id != last_supplied_id {
            return Err(VerifyError::Operational);
        }
        record_checked_root_path(&mut checked_paths, &mut seen_checked, root, original_id)?;
    }

    let canonical_root = fs
        .canonicalize(root)
        .map_err(|error| classify_root_io_error(&error))?;
    let canonical_prefixes = build_root_prefixes(&canonical_root)?;
    let mut ancestor_identities = BTreeSet::new();
    let mut last_canonical_id = None;

    for prefix in &canonical_prefixes {
        let id = inspect_root_dir(fs, prefix)?;
        ancestor_identities.insert(id);
        record_checked_root_path(&mut checked_paths, &mut seen_checked, prefix, id)?;
        last_canonical_id = Some(id);
    }
    let last_canonical_id = last_canonical_id.ok_or(VerifyError::InvalidRoot)?;

    if last_supplied_id != last_canonical_id {
        return Err(VerifyError::Operational);
    }

    Ok(RootAnchor {
        canonical_root,
        checked_paths,
        ancestor_identities,
    })
}

fn inspect_root_dir<F: VerifyFileSystem>(
    fs: &F,
    path: &Path,
) -> Result<PlatformFileIdentity, VerifyError> {
    let meta = fs
        .symlink_metadata(path)
        .map_err(|error| classify_root_io_error(&error))?;
    if meta.entry.kind != EntryKind::Directory {
        return Err(VerifyError::InvalidRoot);
    }
    meta.entry.identity.ok_or(VerifyError::Operational)
}

fn record_checked_root_path(
    checked_paths: &mut Vec<CheckedRootPath>,
    seen_checked: &mut BTreeMap<PathBuf, PlatformFileIdentity>,
    path: &Path,
    identity: PlatformFileIdentity,
) -> Result<(), VerifyError> {
    if let Some(existing) = seen_checked.get(path).copied() {
        if existing != identity {
            return Err(VerifyError::Operational);
        }
        return Ok(());
    }
    let owned = path.to_path_buf();
    seen_checked.insert(owned.clone(), identity);
    checked_paths.push(CheckedRootPath {
        path: owned,
        identity,
    });
    Ok(())
}

fn is_path_shape_io_error(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        ErrorKind::NotFound | ErrorKind::NotADirectory | ErrorKind::InvalidInput
    ) {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        const ELOOP_ERRNO: i32 = 40;
        const ENOTDIR_ERRNO: i32 = 20;
        if matches!(error.raw_os_error(), Some(ELOOP_ERRNO | ENOTDIR_ERRNO)) {
            return true;
        }
    }
    false
}

fn classify_root_io_error(error: &io::Error) -> VerifyError {
    if is_path_shape_io_error(error) {
        VerifyError::InvalidRoot
    } else {
        VerifyError::Operational
    }
}

fn classify_post_io_error(error: &io::Error) -> EntryOutcome {
    if is_path_shape_io_error(error) {
        EntryOutcome::Unsafe
    } else {
        EntryOutcome::Operational
    }
}

struct Verifier<'a, F: VerifyFileSystem> {
    fs: &'a F,
    root: RootAnchor,
    max_file_bytes: usize,
    outcomes: Vec<EntryOutcome>,
    root_loss: Option<RootLoss>,
    dir_identity_by_prefix: BTreeMap<&'a str, PlatformFileIdentity>,
    dir_prefixes_by_identity: BTreeMap<PlatformFileIdentity, BTreeSet<&'a str>>,
    poisoned_dir_prefixes: BTreeSet<&'a str>,
    poisoned_dir_identities: BTreeSet<PlatformFileIdentity>,
    dir_entries_by_prefix: BTreeMap<&'a str, Vec<usize>>,
    absent_dir_prefixes: BTreeSet<&'a str>,
    leaf_entries_by_identity: BTreeMap<PlatformFileIdentity, BTreeSet<usize>>,
    poisoned_leaf_identities: BTreeSet<PlatformFileIdentity>,
}

impl<'a, F: VerifyFileSystem> Verifier<'a, F> {
    fn new(fs: &'a F, root: RootAnchor, entry_count: usize, max_file_bytes: usize) -> Self {
        Self {
            fs,
            root,
            max_file_bytes,
            outcomes: vec![EntryOutcome::Matched; entry_count],
            root_loss: None,
            dir_identity_by_prefix: BTreeMap::new(),
            dir_prefixes_by_identity: BTreeMap::new(),
            poisoned_dir_prefixes: BTreeSet::new(),
            poisoned_dir_identities: BTreeSet::new(),
            dir_entries_by_prefix: BTreeMap::new(),
            absent_dir_prefixes: BTreeSet::new(),
            leaf_entries_by_identity: BTreeMap::new(),
            poisoned_leaf_identities: BTreeSet::new(),
        }
    }

    fn into_summary(self) -> VerifySummary {
        let mut summary = VerifySummary::default();
        for outcome in self.outcomes {
            match outcome {
                EntryOutcome::Matched => summary.matched += 1,
                EntryOutcome::Missing => summary.missing += 1,
                EntryOutcome::Changed => summary.changed += 1,
                EntryOutcome::Unsafe => summary.unsafe_entries += 1,
                EntryOutcome::Operational => summary.operational += 1,
            }
        }
        summary
    }

    fn recheck_root(&mut self) -> Option<RootLoss> {
        if let Some(loss) = self.root_loss {
            return Some(loss);
        }

        for checked in &self.root.checked_paths {
            match self.fs.symlink_metadata(&checked.path) {
                Ok(meta) => {
                    if meta.entry.kind != EntryKind::Directory {
                        self.root_loss = Some(RootLoss::Unsafe);
                        return Some(RootLoss::Unsafe);
                    }
                    match meta.entry.identity {
                        Some(id) if id == checked.identity => {}
                        Some(_) => {
                            self.root_loss = Some(RootLoss::Unsafe);
                            return Some(RootLoss::Unsafe);
                        }
                        None => {
                            self.root_loss = Some(RootLoss::Operational);
                            return Some(RootLoss::Operational);
                        }
                    }
                }
                Err(error) => {
                    let loss = if is_path_shape_io_error(&error) {
                        RootLoss::Unsafe
                    } else {
                        RootLoss::Operational
                    };
                    self.root_loss = Some(loss);
                    return Some(loss);
                }
            }
        }

        match self.fs.canonicalize(&self.root.canonical_root) {
            Ok(canonical) if canonical == self.root.canonical_root => None,
            Ok(_) => {
                self.root_loss = Some(RootLoss::Unsafe);
                Some(RootLoss::Unsafe)
            }
            Err(error) => {
                let loss = if is_path_shape_io_error(&error) {
                    RootLoss::Unsafe
                } else {
                    RootLoss::Operational
                };
                self.root_loss = Some(loss);
                Some(loss)
            }
        }
    }

    fn mark_dir_entries_unsafe(&mut self, dir_prefix: &'a str) {
        if let Some(indices) = self.dir_entries_by_prefix.get(dir_prefix) {
            for &idx in indices {
                upgrade_outcome(&mut self.outcomes[idx], EntryOutcome::Unsafe);
            }
        }
    }

    fn mark_leaf_entries_unsafe(&mut self, identity: PlatformFileIdentity) {
        if let Some(indices) = self.leaf_entries_by_identity.get(&identity) {
            for &idx in indices {
                upgrade_outcome(&mut self.outcomes[idx], EntryOutcome::Unsafe);
            }
        }
    }

    fn poison_dir_prefix(&mut self, dir_prefix: &'a str) {
        if self.poisoned_dir_prefixes.insert(dir_prefix) {
            self.mark_dir_entries_unsafe(dir_prefix);
        }
    }

    fn poison_leaf_entries(&mut self, identity: PlatformFileIdentity) {
        if self.poisoned_leaf_identities.insert(identity) {
            self.mark_leaf_entries_unsafe(identity);
        }
    }

    fn poison_dir_identity(&mut self, identity: PlatformFileIdentity) {
        if self.poisoned_dir_identities.insert(identity) {
            let prefixes: Vec<&'a str> = self
                .dir_prefixes_by_identity
                .get(&identity)
                .map(|prefixes| prefixes.iter().copied().collect())
                .unwrap_or_default();
            for prefix in prefixes {
                self.poison_dir_prefix(prefix);
            }
        }
        self.poison_leaf_entries(identity);
    }

    fn record_dir_entry(&mut self, dir_prefix: &'a str, entry_idx: usize) {
        self.dir_entries_by_prefix
            .entry(dir_prefix)
            .or_default()
            .push(entry_idx);
    }

    fn record_directory_identity(
        &mut self,
        dir_prefix: &'a str,
        dir_id: PlatformFileIdentity,
        entry_idx: usize,
        walked_dir_ids: &BTreeSet<PlatformFileIdentity>,
        outcome: &mut EntryOutcome,
    ) {
        self.record_dir_entry(dir_prefix, entry_idx);

        if self.absent_dir_prefixes.contains(dir_prefix) {
            self.poison_dir_prefix(dir_prefix);
        }
        if self.poisoned_dir_prefixes.contains(dir_prefix) {
            upgrade_outcome(outcome, EntryOutcome::Unsafe);
        }

        match self.dir_identity_by_prefix.get(dir_prefix).copied() {
            Some(previous_id) if previous_id != dir_id => {
                self.poison_dir_prefix(dir_prefix);
                upgrade_outcome(outcome, EntryOutcome::Unsafe);
            }
            None => {
                self.dir_identity_by_prefix.insert(dir_prefix, dir_id);
            }
            Some(_) => {}
        }

        if self.root.ancestor_identities.contains(&dir_id) || walked_dir_ids.contains(&dir_id) {
            self.poison_dir_prefix(dir_prefix);
            upgrade_outcome(outcome, EntryOutcome::Unsafe);
            return;
        }

        if self.poisoned_dir_identities.contains(&dir_id) {
            self.poison_dir_prefix(dir_prefix);
            upgrade_outcome(outcome, EntryOutcome::Unsafe);
        } else {
            let collides = {
                let prefixes = self.dir_prefixes_by_identity.entry(dir_id).or_default();
                prefixes.insert(dir_prefix) && prefixes.len() > 1
            };
            if collides {
                self.poison_dir_identity(dir_id);
                self.poison_dir_prefix(dir_prefix);
                upgrade_outcome(outcome, EntryOutcome::Unsafe);
            }
        }

        if self.leaf_entries_by_identity.contains_key(&dir_id) {
            self.poison_dir_identity(dir_id);
            self.poison_dir_prefix(dir_prefix);
            upgrade_outcome(outcome, EntryOutcome::Unsafe);
        }
    }

    fn record_leaf_identity(
        &mut self,
        leaf_id: PlatformFileIdentity,
        entry_idx: usize,
        outcome: &mut EntryOutcome,
    ) {
        let (multiple_leaf_entries, already_poisoned) = {
            let entries = self.leaf_entries_by_identity.entry(leaf_id).or_default();
            entries.insert(entry_idx);
            (
                entries.len() > 1,
                self.poisoned_leaf_identities.contains(&leaf_id),
            )
        };
        let collides_with_root = self.root.ancestor_identities.contains(&leaf_id);
        let collides_with_dir = self.dir_prefixes_by_identity.contains_key(&leaf_id)
            || self.poisoned_dir_identities.contains(&leaf_id);

        if multiple_leaf_entries || already_poisoned || collides_with_root || collides_with_dir {
            self.poison_dir_identity(leaf_id);
            upgrade_outcome(outcome, EntryOutcome::Unsafe);
        }
    }

    fn is_contained_exact(&self, canonical: &Path, expected: &Path) -> bool {
        canonical.starts_with(&self.root.canonical_root)
            && canonical != self.root.canonical_root
            && canonical == expected
    }

    fn recheck_walked_and_root(
        &mut self,
        walked_dirs: &[(&'a str, PathBuf, PlatformFileIdentity)],
        outcome: &mut EntryOutcome,
    ) {
        for (dir_prefix, dir_path, expected_id) in walked_dirs {
            match self.fs.symlink_metadata(dir_path) {
                Ok(meta) => {
                    if meta.entry.kind != EntryKind::Directory {
                        self.mark_dir_entries_unsafe(dir_prefix);
                        upgrade_outcome(outcome, EntryOutcome::Unsafe);
                        continue;
                    }
                    match meta.entry.identity {
                        Some(id) if id == *expected_id => {}
                        Some(_) => {
                            self.mark_dir_entries_unsafe(dir_prefix);
                            upgrade_outcome(outcome, EntryOutcome::Unsafe);
                            continue;
                        }
                        None => {
                            upgrade_outcome(outcome, EntryOutcome::Operational);
                            continue;
                        }
                    }
                }
                Err(error) => {
                    let next = classify_post_io_error(&error);
                    if next == EntryOutcome::Unsafe {
                        self.mark_dir_entries_unsafe(dir_prefix);
                    }
                    upgrade_outcome(outcome, next);
                    continue;
                }
            }

            match self.fs.canonicalize(dir_path) {
                Ok(canonical) if self.is_contained_exact(&canonical, dir_path) => {}
                Ok(_) => {
                    self.mark_dir_entries_unsafe(dir_prefix);
                    upgrade_outcome(outcome, EntryOutcome::Unsafe);
                }
                Err(error) => {
                    let next = classify_post_io_error(&error);
                    if next == EntryOutcome::Unsafe {
                        self.mark_dir_entries_unsafe(dir_prefix);
                    }
                    upgrade_outcome(outcome, next);
                }
            }
        }

        if let Some(loss) = self.recheck_root() {
            upgrade_outcome(outcome, loss.into_outcome());
        }
    }

    fn check_leaf_snapshot(
        &mut self,
        meta: &VerifyMetadata,
        expected_id: PlatformFileIdentity,
        entry_idx: usize,
        outcome: &mut EntryOutcome,
    ) {
        if meta.entry.kind != EntryKind::File {
            upgrade_outcome(outcome, EntryOutcome::Unsafe);
            return;
        }
        let Some(actual_id) = meta.entry.identity else {
            upgrade_outcome(outcome, EntryOutcome::Operational);
            return;
        };
        if actual_id != expected_id {
            upgrade_outcome(outcome, EntryOutcome::Unsafe);
            self.record_leaf_identity(actual_id, entry_idx, outcome);
        }
        match meta.nlink {
            Some(1) => {}
            Some(_) => upgrade_outcome(outcome, EntryOutcome::Unsafe),
            None => upgrade_outcome(outcome, EntryOutcome::Operational),
        }
    }

    fn finish_entry(&mut self, entry_idx: usize, outcome: EntryOutcome) {
        upgrade_outcome(&mut self.outcomes[entry_idx], outcome);
    }

    fn verify_entry(&mut self, entry_idx: usize, entry: ValidatedEntry<'a>) {
        if let Some(loss) = self.root_loss {
            self.finish_entry(entry_idx, loss.into_outcome());
            return;
        }

        if let Some(loss) = self.recheck_root() {
            self.finish_entry(entry_idx, loss.into_outcome());
            return;
        }

        let mut outcome = EntryOutcome::Matched;
        let mut current_path = self.root.canonical_root.clone();
        let mut walked_dirs: Vec<(&'a str, PathBuf, PlatformFileIdentity)> = Vec::new();
        let mut walked_dir_ids: BTreeSet<PlatformFileIdentity> = BTreeSet::new();
        let mut byte_pos = 0usize;
        let mut leaf_component = "";

        for (comp_idx, component) in entry.raw.split('/').enumerate() {
            let is_leaf = comp_idx + 1 == entry.component_count;
            if is_leaf {
                leaf_component = component;
                break;
            }

            let prefix_end = byte_pos + component.len();
            let dir_prefix = &entry.raw[..prefix_end];
            byte_pos = prefix_end.saturating_add(1);
            current_path.push(component);

            let meta = match self.fs.symlink_metadata(&current_path) {
                Ok(meta) => meta,
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    self.record_dir_entry(dir_prefix, entry_idx);
                    if self.poisoned_dir_prefixes.contains(dir_prefix) {
                        upgrade_outcome(&mut outcome, EntryOutcome::Unsafe);
                    } else if self.dir_identity_by_prefix.contains_key(dir_prefix) {
                        self.poison_dir_prefix(dir_prefix);
                        upgrade_outcome(&mut outcome, EntryOutcome::Unsafe);
                    } else {
                        self.absent_dir_prefixes.insert(dir_prefix);
                        upgrade_outcome(&mut outcome, EntryOutcome::Missing);
                    }
                    self.recheck_walked_and_root(&walked_dirs, &mut outcome);
                    self.finish_entry(entry_idx, outcome);
                    return;
                }
                Err(_) => {
                    self.record_dir_entry(dir_prefix, entry_idx);
                    upgrade_outcome(&mut outcome, EntryOutcome::Operational);
                    self.recheck_walked_and_root(&walked_dirs, &mut outcome);
                    self.finish_entry(entry_idx, outcome);
                    return;
                }
            };

            if meta.entry.kind != EntryKind::Directory {
                self.record_dir_entry(dir_prefix, entry_idx);
                self.poison_dir_prefix(dir_prefix);
                upgrade_outcome(&mut outcome, EntryOutcome::Unsafe);
                self.recheck_walked_and_root(&walked_dirs, &mut outcome);
                self.finish_entry(entry_idx, outcome);
                return;
            }

            let Some(dir_id) = meta.entry.identity else {
                self.record_dir_entry(dir_prefix, entry_idx);
                upgrade_outcome(&mut outcome, EntryOutcome::Operational);
                self.recheck_walked_and_root(&walked_dirs, &mut outcome);
                self.finish_entry(entry_idx, outcome);
                return;
            };

            match self.fs.canonicalize(&current_path) {
                Ok(canonical) if self.is_contained_exact(&canonical, &current_path) => {}
                Ok(_) => {
                    self.record_dir_entry(dir_prefix, entry_idx);
                    self.poison_dir_prefix(dir_prefix);
                    upgrade_outcome(&mut outcome, EntryOutcome::Unsafe);
                    self.recheck_walked_and_root(&walked_dirs, &mut outcome);
                    self.finish_entry(entry_idx, outcome);
                    return;
                }
                Err(error) => {
                    self.record_dir_entry(dir_prefix, entry_idx);
                    let next = classify_post_io_error(&error);
                    if next == EntryOutcome::Unsafe {
                        self.poison_dir_prefix(dir_prefix);
                    }
                    upgrade_outcome(&mut outcome, next);
                    self.recheck_walked_and_root(&walked_dirs, &mut outcome);
                    self.finish_entry(entry_idx, outcome);
                    return;
                }
            }

            self.record_directory_identity(
                dir_prefix,
                dir_id,
                entry_idx,
                &walked_dir_ids,
                &mut outcome,
            );
            if outcome.rank() >= EntryOutcome::Unsafe.rank() {
                self.recheck_walked_and_root(&walked_dirs, &mut outcome);
                self.finish_entry(entry_idx, outcome);
                return;
            }

            walked_dir_ids.insert(dir_id);
            walked_dirs.push((dir_prefix, current_path.clone(), dir_id));
        }

        current_path.push(leaf_component);

        let pre_path = match self.fs.symlink_metadata(&current_path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                upgrade_outcome(&mut outcome, EntryOutcome::Missing);
                self.recheck_walked_and_root(&walked_dirs, &mut outcome);
                self.finish_entry(entry_idx, outcome);
                return;
            }
            Err(_) => {
                upgrade_outcome(&mut outcome, EntryOutcome::Operational);
                self.recheck_walked_and_root(&walked_dirs, &mut outcome);
                self.finish_entry(entry_idx, outcome);
                return;
            }
        };

        if pre_path.entry.kind != EntryKind::File {
            upgrade_outcome(&mut outcome, EntryOutcome::Unsafe);
            self.recheck_walked_and_root(&walked_dirs, &mut outcome);
            self.finish_entry(entry_idx, outcome);
            return;
        }

        match self.fs.canonicalize(&current_path) {
            Ok(canonical) if self.is_contained_exact(&canonical, &current_path) => {}
            Ok(_) => {
                upgrade_outcome(&mut outcome, EntryOutcome::Unsafe);
                self.recheck_walked_and_root(&walked_dirs, &mut outcome);
                self.finish_entry(entry_idx, outcome);
                return;
            }
            Err(error) => {
                upgrade_outcome(&mut outcome, classify_post_io_error(&error));
                self.recheck_walked_and_root(&walked_dirs, &mut outcome);
                self.finish_entry(entry_idx, outcome);
                return;
            }
        }

        let Some(pre_path_id) = pre_path.entry.identity else {
            upgrade_outcome(&mut outcome, EntryOutcome::Operational);
            self.recheck_walked_and_root(&walked_dirs, &mut outcome);
            self.finish_entry(entry_idx, outcome);
            return;
        };
        self.record_leaf_identity(pre_path_id, entry_idx, &mut outcome);

        match pre_path.nlink {
            Some(1) => {}
            Some(_) => upgrade_outcome(&mut outcome, EntryOutcome::Unsafe),
            None => upgrade_outcome(&mut outcome, EntryOutcome::Operational),
        }

        if outcome.rank() >= EntryOutcome::Unsafe.rank() {
            self.recheck_walked_and_root(&walked_dirs, &mut outcome);
            self.finish_entry(entry_idx, outcome);
            return;
        }

        let mut handle = match self.fs.open_file_no_follow(&current_path) {
            Ok(handle) => handle,
            Err(OpenNoFollowError::RejectedLink) => {
                upgrade_outcome(&mut outcome, EntryOutcome::Unsafe);
                self.recheck_walked_and_root(&walked_dirs, &mut outcome);
                self.finish_entry(entry_idx, outcome);
                return;
            }
            Err(OpenNoFollowError::Io(error)) => {
                upgrade_outcome(&mut outcome, classify_post_io_error(&error));
                self.recheck_walked_and_root(&walked_dirs, &mut outcome);
                self.finish_entry(entry_idx, outcome);
                return;
            }
        };

        let pre_handle = match handle.metadata() {
            Ok(meta) => meta,
            Err(_) => {
                upgrade_outcome(&mut outcome, EntryOutcome::Operational);
                self.recheck_walked_and_root(&walked_dirs, &mut outcome);
                self.finish_entry(entry_idx, outcome);
                return;
            }
        };

        self.check_leaf_snapshot(&pre_handle, pre_path_id, entry_idx, &mut outcome);
        if pre_path.entry.len != pre_handle.entry.len
            || pre_path.entry.timestamps != pre_handle.entry.timestamps
        {
            upgrade_outcome(&mut outcome, EntryOutcome::Changed);
        }

        if outcome.rank() >= EntryOutcome::Unsafe.rank() {
            self.recheck_walked_and_root(&walked_dirs, &mut outcome);
            self.finish_entry(entry_idx, outcome);
            return;
        }

        #[cfg(test)]
        let read_result = match self.fs.take_scratch_observer() {
            Some(observer) => {
                hash_reader_bounded_observed(&mut *handle, self.max_file_bytes, observer)
            }
            None => hash_reader_bounded(&mut *handle, self.max_file_bytes),
        };
        #[cfg(not(test))]
        let read_result = hash_reader_bounded(&mut *handle, self.max_file_bytes);

        match handle.metadata() {
            Ok(post_handle) => {
                self.check_leaf_snapshot(&post_handle, pre_path_id, entry_idx, &mut outcome);
                if post_handle.entry.len != pre_handle.entry.len
                    || post_handle.entry.timestamps != pre_handle.entry.timestamps
                    || post_handle.entry.len != pre_path.entry.len
                    || post_handle.entry.timestamps != pre_path.entry.timestamps
                {
                    upgrade_outcome(&mut outcome, EntryOutcome::Changed);
                }
            }
            Err(_) => {
                upgrade_outcome(&mut outcome, EntryOutcome::Operational);
            }
        }

        match self.fs.symlink_metadata(&current_path) {
            Ok(post_path) => {
                self.check_leaf_snapshot(&post_path, pre_path_id, entry_idx, &mut outcome);
                if post_path.entry.len != pre_handle.entry.len
                    || post_path.entry.timestamps != pre_handle.entry.timestamps
                {
                    upgrade_outcome(&mut outcome, EntryOutcome::Changed);
                }
            }
            Err(error) => {
                upgrade_outcome(&mut outcome, classify_post_io_error(&error));
            }
        }

        match self.fs.canonicalize(&current_path) {
            Ok(canonical) if self.is_contained_exact(&canonical, &current_path) => {}
            Ok(_) => {
                upgrade_outcome(&mut outcome, EntryOutcome::Unsafe);
            }
            Err(error) => {
                upgrade_outcome(&mut outcome, classify_post_io_error(&error));
            }
        }

        self.recheck_walked_and_root(&walked_dirs, &mut outcome);

        match read_result {
            BoundedHashResult::IoError => {
                upgrade_outcome(&mut outcome, EntryOutcome::Operational);
            }
            BoundedHashResult::Truncated { bytes_read } => {
                if outcome == EntryOutcome::Matched
                    && partial_read_length_mismatch(bytes_read, pre_handle.entry.len)
                {
                    upgrade_outcome(&mut outcome, EntryOutcome::Operational);
                } else {
                    upgrade_outcome(&mut outcome, EntryOutcome::Changed);
                }
            }
            BoundedHashResult::Complete { bytes_read, sha256 } => {
                if outcome == EntryOutcome::Matched {
                    if u64::try_from(bytes_read).ok() != Some(pre_handle.entry.len) {
                        upgrade_outcome(&mut outcome, EntryOutcome::Operational);
                    } else if sha256 != entry.digest {
                        upgrade_outcome(&mut outcome, EntryOutcome::Changed);
                    }
                }
            }
        }

        self.finish_entry(entry_idx, outcome);
    }
}
