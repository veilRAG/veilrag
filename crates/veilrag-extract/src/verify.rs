//! Independent verification of listed original files against SHA-256 digests.
//!
//! Verification accepts only validated portable relative paths, prevalidates
//! the complete list before any filesystem access, never enumerates
//! directories, and reads each listed original through a single checked handle
//! into SHA-256 using raw bytes and a fixed wiped scratch buffer. It performs
//! no content decoding, extension classification, scanning, sanitization or
//! writes.
//!
//! # Stable-root assumption and detection limits
//!
//! Operators must supply a stable source root and source directories that are
//! not modified by untrusted concurrent actors for the duration of the
//! operation. Path and opened-handle metadata, reliable native file identity
//! and canonical containment are checked before and after each bounded read.
//! These checks detect only some concurrent changes. In-place modification
//! with restored metadata, coarse timestamp resolution, unverified network or
//! overlay filesystem behavior, path swaps outside the checked windows or
//! writes after checking can remain undetected. No race-proof guarantee is
//! claimed. On platforms where safe standard-library metadata does not expose
//! reliable file identity (including non-Unix targets), existing roots and
//! files produce operational failures instead of verified matches.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use crate::fs::{EntryKind, EntryMetadata, FileSystem, PlatformFileIdentity, StdFileSystem};
use crate::read::{ExtractionConfig, RawDigestResult, digest_bounded_reader};

const MAX_ENTRIES: usize = 10_000;
const MAX_PATH_COMPONENTS: usize = 32;
const MAX_PATH_BYTES: usize = 1_024;
const MAX_LISTED_COMPONENT_PREFIXES: usize = 50_000;
const MAX_FILE_BYTES: usize = ExtractionConfig::DEFAULT_MAX_FILE_BYTES;

/// Counts for one verified request list.
///
/// Every listed entry contributes to exactly one category. `matched` counts
/// only entries whose complete raw bytes matched the requested SHA-256 digest
/// after all checks passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifySummary {
    /// Listed originals verified with a matching SHA-256 digest.
    pub matched: usize,
    /// Listed originals with an initially absent leaf or parent directory.
    pub missing: usize,
    /// Stable listed originals whose digest mismatched, metadata drifted on the
    /// same file, or whose size demonstrably exceeded the byte cap.
    pub changed: usize,
    /// Unsafe path entries, rejected links/specials, cycles, multiply linked
    /// files, native identity collisions or identity/type/containment drift.
    pub unsafe_entries: usize,
    /// Operational failures such as denied access, I/O/metadata errors,
    /// unexplained short reads or unavailable reliable identity evidence.
    pub operational: usize,
}

/// Privacy-safe error establishing verification input or the source root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// The entry list was empty, exceeded 10,000 actual entries, contained an
    /// invalid/non-portable path, or had duplicate, case-fold or prefix conflicts.
    InvalidEntries,
    /// The source root or one of its ancestors was missing, non-directory or a
    /// link/reparse point.
    InvalidRoot,
    /// Root validation or reliable platform identity was unavailable, or root
    /// metadata/canonicalization failed operationally.
    Operational,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEntries => formatter.write_str("invalid verification entries"),
            Self::InvalidRoot => formatter.write_str("invalid verification root"),
            Self::Operational => formatter.write_str("verification operational failure"),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Verifies listed original files under `root` against their SHA-256 digests.
///
/// The complete entry list is validated before any source-root access. The
/// list must contain 1 to 10,000 actual items regardless of iterator size hints.
/// Every path must satisfy the same portable relative-path rules as the
/// declared-lineage manifest schema: 1 to 32 `/`-separated UTF-8 components,
/// at most 1,024 decoded bytes, no empty/`.`/`..` components, no control or
/// forbidden Windows characters, no trailing spaces or dots, and no Windows
/// reserved device names or superscript aliases. Exact duplicates, ASCII
/// case-fold collisions and component-prefix conflicts in either order are
/// rejected, and at most 50,000 distinct listed component prefixes are
/// accepted. All such failures return [`VerifyError::InvalidEntries`].
///
/// The source root and every lexical ancestor of the supplied root spelling
/// are checked without following links, including trailing separators and `.`
/// components. Missing, non-directory, link or reparse-point roots return
/// [`VerifyError::InvalidRoot`]. Denied root access, unavailable reliable
/// native identity and other root metadata/canonicalization failures return
/// [`VerifyError::Operational`].
///
/// Each listed path is resolved only beneath the source root without directory
/// enumeration. Existing directory leaves, non-directory intermediates,
/// special entries, links/reparse points, cycles, multiply linked regular
/// files, native identity collisions and identity/type/containment drift are
/// counted as unsafe entries. Initially absent listed leaves or parents are
/// missing. A stable digest mismatch, demonstrable byte-cap overrun, or
/// same-file length/time drift counts as changed. Denied reads, read or
/// metadata errors, unexplained short reads and missing identity evidence
/// count as operational. A higher failure takes precedence over a byte-cap
/// truncation. Siblings independent of a failed entry continue; loss of the
/// shared root invalidates further resolution.
///
/// Each original is read at most once through one checked handle and at most
/// `10 MiB + 1` raw bytes are streamed into SHA-256 through a fixed wiped
/// scratch buffer. No writes are performed.
///
/// # Stable-root limitation
///
/// The supplied root and directories beneath it must remain stable and not be
/// modified by untrusted concurrent actors during verification. The
/// before/after identity, metadata and containment checks detect only some
/// concurrent changes; in-place edits with restored metadata, coarse timestamp
/// resolution, unverified network/overlay filesystem behavior, path swaps
/// outside checked windows and writes after checking may remain undetected. No
/// race-proof guarantee is claimed.
pub fn verify_originals<'a>(
    root: &Path,
    entries: impl IntoIterator<Item = (&'a str, [u8; 32])>,
) -> Result<VerifySummary, VerifyError> {
    verify_originals_with_fs(&StdFileSystem, root, entries)
}

pub(crate) fn verify_originals_with_fs<'a, F: FileSystem>(
    fs: &F,
    root: &Path,
    entries: impl IntoIterator<Item = (&'a str, [u8; 32])>,
) -> Result<VerifySummary, VerifyError> {
    let listed = validate_entries(entries)?;
    verify_validated(fs, root, &listed)
}

struct ListedEntry {
    components: Vec<String>,
    digest: [u8; 32],
}

fn validate_entries<'a>(
    entries: impl IntoIterator<Item = (&'a str, [u8; 32])>,
) -> Result<Vec<ListedEntry>, VerifyError> {
    let mut listed = Vec::new();
    let mut folded_paths: BTreeSet<String> = BTreeSet::new();
    let mut folded_dir_prefixes: BTreeSet<String> = BTreeSet::new();

    for (path, digest) in entries {
        if listed.len() >= MAX_ENTRIES {
            return Err(VerifyError::InvalidEntries);
        }
        let components = validate_portable_path(path)?;
        let folded = fold_components(&components);

        if folded_paths.contains(&folded) || folded_dir_prefixes.contains(&folded) {
            return Err(VerifyError::InvalidEntries);
        }

        let mut new_proper_prefixes = Vec::new();
        let mut end = 0usize;
        for (index, component) in components.iter().enumerate() {
            if index > 0 {
                end += 1;
            }
            end += component.len();
            if index + 1 < components.len() {
                let prefix = &folded[..end];
                if folded_paths.contains(prefix) {
                    return Err(VerifyError::InvalidEntries);
                }
                if !folded_dir_prefixes.contains(prefix) {
                    new_proper_prefixes.push(prefix.to_owned());
                }
            }
        }

        let distinct_after = folded_paths
            .len()
            .saturating_add(folded_dir_prefixes.len())
            .saturating_add(new_proper_prefixes.len())
            .saturating_add(1);
        if distinct_after > MAX_LISTED_COMPONENT_PREFIXES {
            return Err(VerifyError::InvalidEntries);
        }

        for prefix in new_proper_prefixes {
            folded_dir_prefixes.insert(prefix);
        }
        folded_paths.insert(folded);
        listed.push(ListedEntry { components, digest });
    }

    if listed.is_empty() {
        return Err(VerifyError::InvalidEntries);
    }
    Ok(listed)
}

fn fold_components(components: &[String]) -> String {
    let mut folded = String::new();
    for (index, component) in components.iter().enumerate() {
        if index > 0 {
            folded.push('/');
        }
        for ch in component.chars() {
            folded.push(ch.to_ascii_lowercase());
        }
    }
    folded
}

fn validate_portable_path(path: &str) -> Result<Vec<String>, VerifyError> {
    if path.is_empty() || path.starts_with('/') || path.ends_with('/') {
        return Err(VerifyError::InvalidEntries);
    }
    let mut components = Vec::new();
    for component in path.split('/') {
        if components.len() >= MAX_PATH_COMPONENTS {
            return Err(VerifyError::InvalidEntries);
        }
        validate_portable_component(component)?;
        components.push(component.to_owned());
    }
    if path.len() > MAX_PATH_BYTES {
        return Err(VerifyError::InvalidEntries);
    }
    Ok(components)
}

fn validate_portable_component(component: &str) -> Result<(), VerifyError> {
    if component.is_empty() || component == "." || component == ".." {
        return Err(VerifyError::InvalidEntries);
    }
    for ch in component.chars() {
        if ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
            return Err(VerifyError::InvalidEntries);
        }
    }
    if component.ends_with(' ') || component.ends_with('.') {
        return Err(VerifyError::InvalidEntries);
    }

    let stem = match component.split_once('.') {
        Some((prefix, _)) => prefix,
        None => component,
    };
    let stem = stem.trim_end_matches(' ');
    if is_windows_reserved_device_name(stem) {
        return Err(VerifyError::InvalidEntries);
    }
    Ok(())
}

fn is_windows_reserved_device_name(stem: &str) -> bool {
    if stem.eq_ignore_ascii_case("con")
        || stem.eq_ignore_ascii_case("prn")
        || stem.eq_ignore_ascii_case("aux")
        || stem.eq_ignore_ascii_case("nul")
        || stem.eq_ignore_ascii_case("conin$")
        || stem.eq_ignore_ascii_case("conout$")
        || stem.eq_ignore_ascii_case("clock$")
    {
        return true;
    }

    let bytes = stem.as_bytes();
    if bytes.len() > 3
        && (bytes[..3].eq_ignore_ascii_case(b"com") || bytes[..3].eq_ignore_ascii_case(b"lpt"))
    {
        let mut suffix_chars = stem[3..].chars();
        if let (Some(ch), None) = (suffix_chars.next(), suffix_chars.next()) {
            return matches!(
                ch,
                '0'..='9'
                    | '\u{00B9}'
                    | '\u{00B2}'
                    | '\u{00B3}'
                    | '\u{2070}'
                    | '\u{2074}'..='\u{2079}'
            );
        }
    }
    false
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
    const fn priority(self) -> u8 {
        match self {
            Self::Matched => 0,
            Self::Missing => 1,
            Self::Changed => 2,
            Self::Unsafe => 3,
            Self::Operational => 4,
        }
    }

    const fn higher(self, other: Self) -> Self {
        if self.priority() >= other.priority() {
            self
        } else {
            other
        }
    }
}

#[derive(Clone)]
struct RootSnapshot {
    path: PathBuf,
    metadata: EntryMetadata,
}

struct RootChain {
    snapshots: Vec<RootSnapshot>,
    root_path: PathBuf,
    canonical_root: PathBuf,
    root_identity: PlatformFileIdentity,
}

#[derive(Clone)]
struct DirBaseline {
    metadata: EntryMetadata,
    canonical: PathBuf,
}

#[derive(Clone)]
struct DirCheck {
    path: PathBuf,
    metadata: EntryMetadata,
    canonical: PathBuf,
}

struct PreparedLeaf {
    leaf_path: PathBuf,
    leaf_metadata: EntryMetadata,
    leaf_canonical: PathBuf,
    leaf_identity: PlatformFileIdentity,
    parent_canonical: PathBuf,
    parent_dirs: Vec<DirCheck>,
}

#[derive(Clone)]
enum IdentityOwner {
    Directory(Vec<String>),
    File(usize),
}

struct VerifyState<'a, F: FileSystem> {
    fs: &'a F,
    root: RootChain,
    entries: &'a [ListedEntry],
    outcomes: Vec<Option<EntryOutcome>>,
    dirs: BTreeMap<Vec<String>, DirBaseline>,
    identity_owners: BTreeMap<(u64, u64), IdentityOwner>,
    collided_dirs: BTreeSet<Vec<String>>,
    root_loss: Option<EntryOutcome>,
}

fn verify_validated<F: FileSystem>(
    fs: &F,
    root: &Path,
    entries: &[ListedEntry],
) -> Result<VerifySummary, VerifyError> {
    let root = establish_root(fs, root)?;
    let mut identity_owners = BTreeMap::new();
    identity_owners.insert(
        (root.root_identity.device, root.root_identity.inode),
        IdentityOwner::Directory(Vec::new()),
    );
    let mut outcomes = Vec::new();
    outcomes.resize(entries.len(), None);
    let state = VerifyState {
        fs,
        root,
        entries,
        outcomes,
        dirs: BTreeMap::new(),
        identity_owners,
        collided_dirs: BTreeSet::new(),
        root_loss: None,
    };
    state.run()
}

fn identity_key(metadata: &EntryMetadata) -> Result<PlatformFileIdentity, VerifyError> {
    metadata.identity.ok_or(VerifyError::Operational)
}

impl<F: FileSystem> VerifyState<'_, F> {
    fn run(mut self) -> Result<VerifySummary, VerifyError> {
        for index in 0..self.entries.len() {
            let outcome = if let Some(loss) = self.root_loss {
                loss
            } else {
                match self.check_root() {
                    Ok(()) => self.verify_entry(index),
                    Err(loss) => {
                        self.note_root_loss(loss);
                        loss
                    }
                }
            };
            if let Some(slot) = self.outcomes.get_mut(index) {
                *slot = Some(outcome);
            }
        }
        Ok(self.summarize())
    }

    fn summarize(&self) -> VerifySummary {
        let mut summary = VerifySummary {
            matched: 0,
            missing: 0,
            changed: 0,
            unsafe_entries: 0,
            operational: 0,
        };
        for outcome in &self.outcomes {
            match outcome {
                Some(EntryOutcome::Matched) => summary.matched += 1,
                Some(EntryOutcome::Missing) => summary.missing += 1,
                Some(EntryOutcome::Changed) => summary.changed += 1,
                Some(EntryOutcome::Unsafe) => summary.unsafe_entries += 1,
                Some(EntryOutcome::Operational) | None => summary.operational += 1,
            }
        }
        summary
    }

    fn note_root_loss(&mut self, loss: EntryOutcome) {
        if !matches!(loss, EntryOutcome::Unsafe | EntryOutcome::Operational) {
            return;
        }
        self.root_loss = Some(match self.root_loss {
            Some(existing) => existing.higher(loss),
            None => loss,
        });
    }

    fn check_root(&self) -> Result<(), EntryOutcome> {
        let Some((root_snapshot, ancestors)) = self.root.snapshots.split_last() else {
            return Err(EntryOutcome::Unsafe);
        };
        let mut failure: Option<EntryOutcome> = None;
        for snapshot in ancestors {
            if let Err(outcome) = self.check_root_ancestor(snapshot) {
                failure = Some(match failure {
                    Some(existing) => existing.higher(outcome),
                    None => outcome,
                });
            }
        }
        if let Err(outcome) = self.check_root_snapshot(root_snapshot) {
            failure = Some(match failure {
                Some(existing) => existing.higher(outcome),
                None => outcome,
            });
        }
        match failure {
            Some(outcome) => Err(outcome),
            None => Ok(()),
        }
    }

    fn check_root_ancestor(&self, snapshot: &RootSnapshot) -> Result<(), EntryOutcome> {
        let metadata = match self.fs.symlink_metadata(&snapshot.path) {
            Ok(metadata) => metadata,
            Err(error) if is_missing_or_not_directory(error.kind()) => {
                return Err(EntryOutcome::Unsafe);
            }
            Err(_) => return Err(EntryOutcome::Operational),
        };
        if metadata.kind != EntryKind::Directory {
            return Err(EntryOutcome::Unsafe);
        }
        let Some(identity) = metadata.identity else {
            return Err(EntryOutcome::Operational);
        };
        let Some(expected) = snapshot.metadata.identity else {
            return Err(EntryOutcome::Operational);
        };
        if identity != expected {
            return Err(EntryOutcome::Unsafe);
        }
        Ok(())
    }

    fn check_root_snapshot(&self, snapshot: &RootSnapshot) -> Result<(), EntryOutcome> {
        let metadata = match self.fs.symlink_metadata(&snapshot.path) {
            Ok(metadata) => metadata,
            Err(error) if is_missing_or_not_directory(error.kind()) => {
                return Err(EntryOutcome::Unsafe);
            }
            Err(_) => return Err(EntryOutcome::Operational),
        };
        if metadata.kind != EntryKind::Directory {
            return Err(EntryOutcome::Unsafe);
        }
        let Some(identity) = metadata.identity else {
            return Err(EntryOutcome::Operational);
        };
        let Some(expected) = snapshot.metadata.identity else {
            return Err(EntryOutcome::Operational);
        };
        if identity != expected {
            return Err(EntryOutcome::Unsafe);
        }
        if metadata.len != snapshot.metadata.len
            || metadata.timestamps != snapshot.metadata.timestamps
        {
            return Err(EntryOutcome::Unsafe);
        }
        let canonical = match self.fs.canonicalize(&snapshot.path) {
            Ok(canonical) => canonical,
            Err(error) if is_missing_or_not_directory(error.kind()) => {
                return Err(EntryOutcome::Unsafe);
            }
            Err(_) => return Err(EntryOutcome::Operational),
        };
        if canonical != self.root.canonical_root {
            return Err(EntryOutcome::Unsafe);
        }
        Ok(())
    }

    fn finish_early(&mut self, base: EntryOutcome) -> EntryOutcome {
        let mut outcome = base;
        match self.check_root() {
            Ok(()) => {}
            Err(loss) => {
                self.note_root_loss(loss);
                outcome = outcome.higher(loss);
            }
        }
        outcome
    }

    fn verify_entry(&mut self, index: usize) -> EntryOutcome {
        let (components, expected_digest) = {
            let entry = &self.entries[index];
            (entry.components.clone(), entry.digest)
        };

        if self.matches_collided_dir(&components) {
            return self.finish_early(EntryOutcome::Unsafe);
        }

        let (parent_dirs, parent_canonical) = match self.resolve_parent_dirs(&components) {
            Ok(resolved) => resolved,
            Err(outcome) => return self.finish_early(outcome),
        };

        let mut leaf_path = self.root.root_path.clone();
        for component in &components {
            leaf_path.push(component);
        }

        let leaf_metadata = match self.fs.symlink_metadata(&leaf_path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return self.finish_early(EntryOutcome::Missing);
            }
            Err(error) if error.kind() == ErrorKind::NotADirectory => {
                return self.finish_early(EntryOutcome::Unsafe);
            }
            Err(_) => return self.finish_early(EntryOutcome::Operational),
        };
        if leaf_metadata.kind != EntryKind::File {
            return self.finish_early(EntryOutcome::Unsafe);
        }
        match self.fs.hard_link_count(&leaf_path) {
            Ok(1) => {}
            Ok(_) => return self.finish_early(EntryOutcome::Unsafe),
            Err(_) => return self.finish_early(EntryOutcome::Operational),
        }
        let Some(leaf_identity) = leaf_metadata.identity else {
            return self.finish_early(EntryOutcome::Operational);
        };

        if let Err(outcome) = self.claim_file_identity(index, leaf_identity) {
            return self.finish_early(outcome);
        }

        let leaf_canonical = match self.fs.canonicalize(&leaf_path) {
            Ok(canonical) => canonical,
            Err(error) if is_missing_or_not_directory(error.kind()) => {
                return self.finish_early(EntryOutcome::Unsafe);
            }
            Err(_) => return self.finish_early(EntryOutcome::Operational),
        };
        if leaf_canonical.parent() != Some(parent_canonical.as_path())
            || !leaf_canonical.starts_with(&self.root.canonical_root)
        {
            return self.finish_early(EntryOutcome::Unsafe);
        }

        let prepared = PreparedLeaf {
            leaf_path,
            leaf_metadata,
            leaf_canonical,
            leaf_identity,
            parent_canonical,
            parent_dirs,
        };

        let mut file = match self.fs.open_file(&prepared.leaf_path) {
            Ok(file) => file,
            Err(_) => return self.finish_early(EntryOutcome::Operational),
        };
        let pre_handle = match file.metadata() {
            Ok(metadata) => metadata,
            Err(_) => return self.finish_early(EntryOutcome::Operational),
        };
        match file.hard_link_count() {
            Ok(1) => {}
            Ok(_) => return self.finish_early(EntryOutcome::Unsafe),
            Err(_) => return self.finish_early(EntryOutcome::Operational),
        }
        match check_pre_handle(&prepared, &pre_handle) {
            Ok(()) => {}
            Err(outcome) => return self.finish_early(outcome),
        }

        let read_result = digest_bounded_reader(&mut *file, MAX_FILE_BYTES);
        let mut operational = false;
        let mut unsafe_found = false;
        let mut changed = false;
        let mut length_drift = false;

        match file.metadata() {
            Ok(post_handle) => {
                check_post_file_snapshot(
                    &post_handle,
                    &pre_handle,
                    &mut unsafe_found,
                    &mut operational,
                    &mut changed,
                    &mut length_drift,
                );
            }
            Err(_) => operational = true,
        }
        match file.hard_link_count() {
            Ok(1) => {}
            Ok(_) => unsafe_found = true,
            Err(_) => operational = true,
        }

        match self.fs.symlink_metadata(&prepared.leaf_path) {
            Ok(post_path) => {
                check_post_file_snapshot(
                    &post_path,
                    &pre_handle,
                    &mut unsafe_found,
                    &mut operational,
                    &mut changed,
                    &mut length_drift,
                );
            }
            Err(_) => operational = true,
        }
        match self.fs.hard_link_count(&prepared.leaf_path) {
            Ok(1) => {}
            Ok(_) => unsafe_found = true,
            Err(_) => operational = true,
        }

        match self.fs.canonicalize(&prepared.leaf_path) {
            Ok(post_canonical) => {
                if post_canonical != prepared.leaf_canonical
                    || post_canonical.parent() != Some(prepared.parent_canonical.as_path())
                    || !post_canonical.starts_with(&self.root.canonical_root)
                {
                    unsafe_found = true;
                }
            }
            Err(_) => operational = true,
        }

        for parent in &prepared.parent_dirs {
            if let Err(outcome) = check_dir_post(self.fs, &self.root.canonical_root, parent) {
                match outcome {
                    EntryOutcome::Operational => operational = true,
                    _ => unsafe_found = true,
                }
            }
        }

        match self.check_root() {
            Ok(()) => {}
            Err(loss) => {
                self.note_root_loss(loss);
                match loss {
                    EntryOutcome::Operational => operational = true,
                    _ => unsafe_found = true,
                }
            }
        }

        match read_result {
            RawDigestResult::Complete { digest, bytes_read } => {
                let length_matches = u64::try_from(bytes_read).ok() == Some(pre_handle.len);
                if !length_matches {
                    if length_drift {
                        changed = true;
                    } else {
                        operational = true;
                    }
                }
                if digest != expected_digest {
                    changed = true;
                }
            }
            RawDigestResult::Truncated { .. } => {
                changed = true;
            }
            RawDigestResult::IoError { .. } => {
                operational = true;
            }
        }

        if operational {
            EntryOutcome::Operational
        } else if unsafe_found {
            EntryOutcome::Unsafe
        } else if changed {
            EntryOutcome::Changed
        } else {
            EntryOutcome::Matched
        }
    }

    fn resolve_parent_dirs(
        &mut self,
        components: &[String],
    ) -> Result<(Vec<DirCheck>, PathBuf), EntryOutcome> {
        if components.len() <= 1 {
            return Ok((Vec::new(), self.root.canonical_root.clone()));
        }

        let mut current_path = self.root.root_path.clone();
        let mut key: Vec<String> = Vec::new();
        let mut snapshots = Vec::new();
        let mut parent_canonical = self.root.canonical_root.clone();

        for component in &components[..components.len() - 1] {
            current_path.push(component);
            key.push(component.clone());

            if self.matches_collided_dir(&key) {
                return Err(EntryOutcome::Unsafe);
            }

            let baseline_existed = self.dirs.contains_key(&key);
            let metadata = match self.fs.symlink_metadata(&current_path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    return Err(if baseline_existed {
                        EntryOutcome::Unsafe
                    } else {
                        EntryOutcome::Missing
                    });
                }
                Err(error) if error.kind() == ErrorKind::NotADirectory => {
                    return Err(EntryOutcome::Unsafe);
                }
                Err(_) => return Err(EntryOutcome::Operational),
            };
            if metadata.kind != EntryKind::Directory {
                return Err(EntryOutcome::Unsafe);
            }
            let Some(identity) = metadata.identity else {
                return Err(EntryOutcome::Operational);
            };
            let identity_map_key = (identity.device, identity.inode);

            if let Some(owner) = self.identity_owners.get(&identity_map_key).cloned() {
                match owner {
                    IdentityOwner::Directory(owner_key) if owner_key == key => {}
                    IdentityOwner::Directory(owner_key) => {
                        self.record_dir_collision(&owner_key, &key);
                        return Err(EntryOutcome::Unsafe);
                    }
                    IdentityOwner::File(prior) => {
                        self.escalate_prior_unsafe(prior);
                        self.mark_dir_collided(&key);
                        return Err(EntryOutcome::Unsafe);
                    }
                }
            }

            if let Some(baseline) = self.dirs.get(&key)
                && (metadata.kind != baseline.metadata.kind
                    || metadata.identity != baseline.metadata.identity
                    || metadata.len != baseline.metadata.len
                    || metadata.timestamps != baseline.metadata.timestamps)
            {
                return Err(EntryOutcome::Unsafe);
            }

            let canonical = match self.fs.canonicalize(&current_path) {
                Ok(canonical) => canonical,
                Err(error) if is_missing_or_not_directory(error.kind()) => {
                    return Err(EntryOutcome::Unsafe);
                }
                Err(_) => return Err(EntryOutcome::Operational),
            };
            if !canonical.starts_with(&self.root.canonical_root) {
                return Err(EntryOutcome::Unsafe);
            }

            let baseline = if let Some(existing) = self.dirs.get(&key) {
                if canonical != existing.canonical {
                    return Err(EntryOutcome::Unsafe);
                }
                existing.clone()
            } else {
                let baseline = DirBaseline {
                    metadata,
                    canonical: canonical.clone(),
                };
                self.dirs.insert(key.clone(), baseline.clone());
                baseline
            };

            self.identity_owners
                .entry(identity_map_key)
                .or_insert_with(|| IdentityOwner::Directory(key.clone()));

            parent_canonical = canonical;
            snapshots.push(DirCheck {
                path: current_path.clone(),
                metadata: baseline.metadata,
                canonical: baseline.canonical,
            });
        }

        Ok((snapshots, parent_canonical))
    }

    fn claim_file_identity(
        &mut self,
        index: usize,
        identity: PlatformFileIdentity,
    ) -> Result<(), EntryOutcome> {
        let map_key = (identity.device, identity.inode);
        match self.identity_owners.get(&map_key).cloned() {
            None => {
                self.identity_owners
                    .insert(map_key, IdentityOwner::File(index));
                Ok(())
            }
            Some(IdentityOwner::File(prior)) if prior == index => Ok(()),
            Some(IdentityOwner::File(prior)) => {
                self.escalate_prior_unsafe(prior);
                Err(EntryOutcome::Unsafe)
            }
            Some(IdentityOwner::Directory(dir_key)) => {
                self.mark_dir_collided(&dir_key);
                Err(EntryOutcome::Unsafe)
            }
        }
    }

    fn matches_collided_dir(&self, components: &[String]) -> bool {
        self.collided_dirs.iter().any(|prefix| {
            components.len() >= prefix.len() && components[..prefix.len()] == prefix[..]
        })
    }

    fn record_dir_collision(&mut self, left: &[String], right: &[String]) {
        self.mark_dir_collided(left);
        self.mark_dir_collided(right);
    }

    fn mark_dir_collided(&mut self, key: &[String]) {
        if !self.collided_dirs.insert(key.to_vec()) {
            return;
        }
        let mut affected = Vec::new();
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.components.len() >= key.len() && entry.components[..key.len()] == key[..] {
                affected.push(index);
            }
        }
        for index in affected {
            self.escalate_prior_unsafe(index);
        }
    }

    fn escalate_prior_unsafe(&mut self, index: usize) {
        if let Some(Some(outcome)) = self.outcomes.get_mut(index)
            && *outcome != EntryOutcome::Operational
        {
            *outcome = EntryOutcome::Unsafe;
        }
    }
}

fn establish_root<F: FileSystem>(fs: &F, root: &Path) -> Result<RootChain, VerifyError> {
    let Some(probe_paths) = root_probe_paths(root) else {
        return Err(VerifyError::InvalidRoot);
    };

    let mut snapshots = Vec::new();
    for path in probe_paths {
        let metadata = match fs.symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if is_missing_or_not_directory(error.kind()) => {
                return Err(VerifyError::InvalidRoot);
            }
            Err(_) => return Err(VerifyError::Operational),
        };
        if metadata.kind != EntryKind::Directory {
            return Err(VerifyError::InvalidRoot);
        }
        if metadata.identity.is_none() {
            return Err(VerifyError::Operational);
        }
        snapshots.push(RootSnapshot { path, metadata });
    }

    let Some(root_snapshot) = snapshots.last() else {
        return Err(VerifyError::InvalidRoot);
    };
    let root_path = root_snapshot.path.clone();
    let root_identity = identity_key(&root_snapshot.metadata)?;

    let canonical_root = match fs.canonicalize(&root_path) {
        Ok(canonical) => canonical,
        Err(error) if is_missing_or_not_directory(error.kind()) => {
            return Err(VerifyError::InvalidRoot);
        }
        Err(_) => return Err(VerifyError::Operational),
    };

    Ok(RootChain {
        snapshots,
        root_path,
        canonical_root,
        root_identity,
    })
}

fn root_probe_paths(root: &Path) -> Option<Vec<PathBuf>> {
    let components: Vec<Component<'_>> = root.components().collect();
    if components.is_empty() {
        return None;
    }

    let absolute = matches!(
        components.first(),
        Some(Component::Prefix(_) | Component::RootDir)
    );
    let mut probes = Vec::new();
    let mut current = PathBuf::new();

    if !absolute {
        current.push(".");
        probes.push(current.clone());
    }

    for component in components {
        match component {
            Component::Prefix(prefix) => {
                current.push(prefix.as_os_str());
            }
            Component::RootDir => {
                current.push(Component::RootDir.as_os_str());
                probes.push(current.clone());
            }
            Component::CurDir => {
                if probes.is_empty() {
                    current.push(".");
                    probes.push(current.clone());
                }
            }
            Component::ParentDir => {
                current.push("..");
                probes.push(current.clone());
            }
            Component::Normal(part) => {
                current.push(part);
                probes.push(current.clone());
            }
        }
    }

    if probes.is_empty() {
        None
    } else {
        Some(probes)
    }
}

fn is_missing_or_not_directory(kind: ErrorKind) -> bool {
    matches!(kind, ErrorKind::NotFound | ErrorKind::NotADirectory)
}

fn check_pre_handle(
    prepared: &PreparedLeaf,
    pre_handle: &EntryMetadata,
) -> Result<(), EntryOutcome> {
    if pre_handle.kind != EntryKind::File {
        return Err(EntryOutcome::Unsafe);
    }
    let Some(identity) = pre_handle.identity else {
        return Err(EntryOutcome::Operational);
    };
    if identity != prepared.leaf_identity {
        return Err(EntryOutcome::Unsafe);
    }
    if pre_handle.len != prepared.leaf_metadata.len
        || pre_handle.timestamps != prepared.leaf_metadata.timestamps
    {
        return Err(EntryOutcome::Changed);
    }
    Ok(())
}

fn check_post_file_snapshot(
    snapshot: &EntryMetadata,
    pre_handle: &EntryMetadata,
    unsafe_found: &mut bool,
    operational: &mut bool,
    changed: &mut bool,
    length_drift: &mut bool,
) {
    if snapshot.kind != EntryKind::File {
        *unsafe_found = true;
        return;
    }
    let Some(identity) = snapshot.identity else {
        *operational = true;
        return;
    };
    let Some(pre_identity) = pre_handle.identity else {
        *operational = true;
        return;
    };
    if identity != pre_identity {
        *unsafe_found = true;
        return;
    }
    if snapshot.len != pre_handle.len {
        *length_drift = true;
        *changed = true;
    }
    if snapshot.timestamps != pre_handle.timestamps {
        *changed = true;
    }
}

fn check_dir_post<F: FileSystem>(
    fs: &F,
    canonical_root: &Path,
    check: &DirCheck,
) -> Result<(), EntryOutcome> {
    let metadata = match fs.symlink_metadata(&check.path) {
        Ok(metadata) => metadata,
        Err(error) if is_missing_or_not_directory(error.kind()) => {
            return Err(EntryOutcome::Unsafe);
        }
        Err(_) => return Err(EntryOutcome::Operational),
    };
    if metadata.kind != EntryKind::Directory {
        return Err(EntryOutcome::Unsafe);
    }
    let Some(identity) = metadata.identity else {
        return Err(EntryOutcome::Operational);
    };
    let Some(expected_identity) = check.metadata.identity else {
        return Err(EntryOutcome::Operational);
    };
    if identity != expected_identity {
        return Err(EntryOutcome::Unsafe);
    }
    if metadata.len != check.metadata.len || metadata.timestamps != check.metadata.timestamps {
        return Err(EntryOutcome::Unsafe);
    }
    let canonical = match fs.canonicalize(&check.path) {
        Ok(canonical) => canonical,
        Err(error) if is_missing_or_not_directory(error.kind()) => {
            return Err(EntryOutcome::Unsafe);
        }
        Err(_) => return Err(EntryOutcome::Operational),
    };
    if canonical != check.canonical || !canonical.starts_with(canonical_root) {
        return Err(EntryOutcome::Unsafe);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::{BTreeMap, VecDeque};
    use std::error::Error;
    use std::io::{self, ErrorKind, Read};
    use std::path::{Path, PathBuf};
    use std::rc::Rc;

    use super::{
        EntryKind, EntryMetadata, FileSystem, MAX_FILE_BYTES, MAX_LISTED_COMPONENT_PREFIXES,
        PlatformFileIdentity, VerifyError, VerifySummary, root_probe_paths, validate_entries,
        validate_portable_path, verify_originals_with_fs,
    };
    use crate::fs::{DirectoryListing, FileTimestamps, OpenedFile};

    const EMPTY_DIGEST: [u8; 32] = [
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9,
        0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52,
        0xb8, 0x55,
    ];

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    struct Counters {
        metadata_calls: usize,
        canonical_calls: usize,
        open_calls: usize,
        read_calls: usize,
        delivered_bytes: usize,
        max_read_request: usize,
        directory_calls: usize,
    }

    enum ReadStep {
        Data(Vec<u8>),
        Interrupted,
        Error(ErrorKind),
        InvalidCount(usize),
    }

    struct OpenPlan {
        default_meta: EntryMetadata,
        meta_steps: RefCell<VecDeque<Result<EntryMetadata, ErrorKind>>>,
        default_links: u64,
        link_steps: RefCell<VecDeque<Result<u64, ErrorKind>>>,
        data_steps: VecDeque<ReadStep>,
        default_data: Vec<u8>,
        default_offset: usize,
    }

    impl OpenPlan {
        fn clean(meta: EntryMetadata, data: Vec<u8>) -> Self {
            Self {
                default_meta: meta,
                meta_steps: RefCell::new(VecDeque::new()),
                default_links: 1,
                link_steps: RefCell::new(VecDeque::new()),
                data_steps: VecDeque::new(),
                default_data: data,
                default_offset: 0,
            }
        }

        fn with_meta_steps(
            default_meta: EntryMetadata,
            meta_steps: Vec<Result<EntryMetadata, ErrorKind>>,
            data: Vec<u8>,
        ) -> Self {
            Self {
                default_meta,
                meta_steps: RefCell::new(meta_steps.into()),
                default_links: 1,
                link_steps: RefCell::new(VecDeque::new()),
                data_steps: VecDeque::new(),
                default_data: data,
                default_offset: 0,
            }
        }

        fn with_link_steps(
            default_meta: EntryMetadata,
            link_steps: Vec<Result<u64, ErrorKind>>,
            data: Vec<u8>,
        ) -> Self {
            Self {
                default_meta,
                meta_steps: RefCell::new(VecDeque::new()),
                default_links: 1,
                link_steps: RefCell::new(link_steps.into()),
                data_steps: VecDeque::new(),
                default_data: data,
                default_offset: 0,
            }
        }

        fn with_data_steps(default_meta: EntryMetadata, data_steps: Vec<ReadStep>) -> Self {
            Self {
                default_meta,
                meta_steps: RefCell::new(VecDeque::new()),
                default_links: 1,
                link_steps: RefCell::new(VecDeque::new()),
                data_steps: data_steps.into(),
                default_data: Vec::new(),
                default_offset: 0,
            }
        }
    }

    struct FakeOpened {
        plan: OpenPlan,
        pending: Vec<u8>,
        pending_offset: usize,
        shared: Rc<RefCell<Shared>>,
    }

    impl Read for FakeOpened {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            {
                let mut shared = self.shared.borrow_mut();
                shared.counters.read_calls += 1;
                shared.counters.max_read_request = shared.counters.max_read_request.max(buf.len());
            }
            if buf.is_empty() {
                return Ok(0);
            }
            loop {
                if self.pending_offset < self.pending.len() {
                    let take = (self.pending.len() - self.pending_offset).min(buf.len());
                    let start = self.pending_offset;
                    buf[..take].copy_from_slice(&self.pending[start..start + take]);
                    self.pending_offset += take;
                    if self.pending_offset == self.pending.len() {
                        self.pending.clear();
                        self.pending_offset = 0;
                    }
                    self.shared.borrow_mut().counters.delivered_bytes += take;
                    return Ok(take);
                }
                match self.plan.data_steps.pop_front() {
                    Some(ReadStep::Data(bytes)) => {
                        self.pending = bytes;
                        self.pending_offset = 0;
                        continue;
                    }
                    Some(ReadStep::Interrupted) => {
                        return Err(ErrorKind::Interrupted.into());
                    }
                    Some(ReadStep::Error(kind)) => return Err(kind.into()),
                    Some(ReadStep::InvalidCount(count)) => return Ok(count),
                    None => {}
                }
                if self.plan.default_offset < self.plan.default_data.len() {
                    let start = self.plan.default_offset;
                    let take = (self.plan.default_data.len() - start).min(buf.len());
                    buf[..take].copy_from_slice(&self.plan.default_data[start..start + take]);
                    self.plan.default_offset += take;
                    self.shared.borrow_mut().counters.delivered_bytes += take;
                    return Ok(take);
                }
                return Ok(0);
            }
        }
    }

    impl OpenedFile for FakeOpened {
        fn metadata(&self) -> io::Result<EntryMetadata> {
            match self.plan.meta_steps.borrow_mut().pop_front() {
                Some(Ok(metadata)) => Ok(metadata),
                Some(Err(kind)) => Err(kind.into()),
                None => Ok(self.plan.default_meta),
            }
        }

        fn hard_link_count(&self) -> io::Result<u64> {
            match self.plan.link_steps.borrow_mut().pop_front() {
                Some(Ok(count)) => Ok(count),
                Some(Err(kind)) => Err(kind.into()),
                None => Ok(self.plan.default_links),
            }
        }
    }

    struct Shared {
        metadata_default: BTreeMap<PathBuf, EntryMetadata>,
        metadata_script: BTreeMap<PathBuf, VecDeque<Result<EntryMetadata, ErrorKind>>>,
        canonical_default: BTreeMap<PathBuf, PathBuf>,
        canonical_script: BTreeMap<PathBuf, VecDeque<Result<PathBuf, ErrorKind>>>,
        link_count_default: BTreeMap<PathBuf, u64>,
        link_count_script: BTreeMap<PathBuf, VecDeque<Result<u64, ErrorKind>>>,
        opens: BTreeMap<PathBuf, VecDeque<Result<OpenPlan, ErrorKind>>>,
        counters: Counters,
    }

    #[derive(Clone)]
    struct FakeFs {
        shared: Rc<RefCell<Shared>>,
    }

    impl FakeFs {
        fn new() -> Self {
            Self {
                shared: Rc::new(RefCell::new(Shared {
                    metadata_default: BTreeMap::new(),
                    metadata_script: BTreeMap::new(),
                    canonical_default: BTreeMap::new(),
                    canonical_script: BTreeMap::new(),
                    link_count_default: BTreeMap::new(),
                    link_count_script: BTreeMap::new(),
                    opens: BTreeMap::new(),
                    counters: Counters::default(),
                })),
            }
        }

        fn set_meta_path(&self, path: &Path, metadata: EntryMetadata) {
            self.shared
                .borrow_mut()
                .metadata_default
                .insert(path.to_path_buf(), metadata);
        }

        fn push_meta_path(&self, path: &Path, result: Result<EntryMetadata, ErrorKind>) {
            self.shared
                .borrow_mut()
                .metadata_script
                .entry(path.to_path_buf())
                .or_default()
                .push_back(result);
        }

        fn set_canonical_path(&self, path: &Path, canonical: &Path) {
            self.shared
                .borrow_mut()
                .canonical_default
                .insert(path.to_path_buf(), canonical.to_path_buf());
        }

        fn push_canonical_path(&self, path: &Path, result: Result<PathBuf, ErrorKind>) {
            self.shared
                .borrow_mut()
                .canonical_script
                .entry(path.to_path_buf())
                .or_default()
                .push_back(result);
        }

        fn push_open_path(&self, path: &Path, result: Result<OpenPlan, ErrorKind>) {
            self.shared
                .borrow_mut()
                .opens
                .entry(path.to_path_buf())
                .or_default()
                .push_back(result);
        }

        fn set_link_count_path(&self, path: &Path, count: u64) {
            self.shared
                .borrow_mut()
                .link_count_default
                .insert(path.to_path_buf(), count);
        }

        fn push_link_count_path(&self, path: &Path, result: Result<u64, ErrorKind>) {
            self.shared
                .borrow_mut()
                .link_count_script
                .entry(path.to_path_buf())
                .or_default()
                .push_back(result);
        }

        fn counters(&self) -> Counters {
            self.shared.borrow().counters
        }
    }

    impl FileSystem for FakeFs {
        fn symlink_metadata(&self, path: &Path) -> io::Result<EntryMetadata> {
            let mut shared = self.shared.borrow_mut();
            shared.counters.metadata_calls += 1;
            if let Some(queue) = shared.metadata_script.get_mut(path)
                && let Some(result) = queue.pop_front()
            {
                return result.map_err(Into::into);
            }
            match shared.metadata_default.get(path) {
                Some(metadata) => Ok(*metadata),
                None => Err(ErrorKind::NotFound.into()),
            }
        }

        fn read_directory(
            &self,
            _path: &Path,
            _max_entries: usize,
        ) -> io::Result<DirectoryListing> {
            self.shared.borrow_mut().counters.directory_calls += 1;
            Err(ErrorKind::Unsupported.into())
        }

        fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
            let mut shared = self.shared.borrow_mut();
            shared.counters.canonical_calls += 1;
            if let Some(queue) = shared.canonical_script.get_mut(path)
                && let Some(result) = queue.pop_front()
            {
                return result.map_err(Into::into);
            }
            match shared.canonical_default.get(path) {
                Some(canonical) => Ok(canonical.clone()),
                None => Err(ErrorKind::NotFound.into()),
            }
        }

        fn open_file(&self, path: &Path) -> io::Result<Box<dyn OpenedFile>> {
            let result = {
                let mut shared = self.shared.borrow_mut();
                shared.counters.open_calls += 1;
                match shared.opens.get_mut(path) {
                    Some(queue) => queue.pop_front(),
                    None => None,
                }
            };
            match result {
                Some(Ok(plan)) => Ok(Box::new(FakeOpened {
                    plan,
                    pending: Vec::new(),
                    pending_offset: 0,
                    shared: Rc::clone(&self.shared),
                })),
                Some(Err(kind)) => Err(kind.into()),
                None => Err(ErrorKind::NotFound.into()),
            }
        }

        fn hard_link_count(&self, path: &Path) -> io::Result<u64> {
            let mut shared = self.shared.borrow_mut();
            if let Some(queue) = shared.link_count_script.get_mut(path)
                && let Some(result) = queue.pop_front()
            {
                return result.map_err(Into::into);
            }
            Ok(shared.link_count_default.get(path).copied().unwrap_or(1))
        }
    }

    fn platform_identity(inode: u64) -> Option<PlatformFileIdentity> {
        Some(PlatformFileIdentity { device: 1, inode })
    }

    fn dir_meta(inode: u64, secs: i64) -> EntryMetadata {
        EntryMetadata {
            kind: EntryKind::Directory,
            len: 0,
            identity: platform_identity(inode),
            timestamps: FileTimestamps::synthetic(secs, 0),
        }
    }

    fn file_meta(inode: u64, len: u64, secs: i64) -> EntryMetadata {
        EntryMetadata {
            kind: EntryKind::File,
            len,
            identity: platform_identity(inode),
            timestamps: FileTimestamps::synthetic(secs, 0),
        }
    }

    fn linked_meta(kind: EntryKind, inode: u64, secs: i64) -> EntryMetadata {
        EntryMetadata {
            kind,
            len: 0,
            identity: platform_identity(inode),
            timestamps: FileTimestamps::synthetic(secs, 0),
        }
    }

    fn test_root() -> &'static Path {
        Path::new("verify-root")
    }

    fn root_path() -> PathBuf {
        root_probe_paths(test_root())
            .and_then(|probes| probes.last().cloned())
            .unwrap_or_default()
    }

    fn probes_for(root: &Path) -> Vec<PathBuf> {
        root_probe_paths(root).unwrap_or_default()
    }

    fn path_for(relative: &str) -> PathBuf {
        let mut path = root_path();
        for component in relative.split('/') {
            path.push(component);
        }
        path
    }

    fn setup_root(fs: &FakeFs) {
        let probes = probes_for(test_root());
        for (index, probe) in probes.iter().enumerate() {
            fs.set_meta_path(probe, dir_meta((index as u64) + 1, 2));
        }
        let root = root_path();
        fs.set_canonical_path(&root, &root);
    }

    fn add_dir(fs: &FakeFs, relative: &str, inode: u64) {
        let path = path_for(relative);
        fs.set_meta_path(&path, dir_meta(inode, 10));
        fs.set_canonical_path(&path, &path);
    }

    fn add_file(fs: &FakeFs, relative: &str, inode: u64, content: &[u8]) {
        let path = path_for(relative);
        let metadata = file_meta(inode, content.len() as u64, 10);
        fs.set_meta_path(&path, metadata);
        fs.set_canonical_path(&path, &path);
        fs.push_open_path(&path, Ok(OpenPlan::clean(metadata, content.to_vec())));
    }

    fn verify_fake(
        fs: &FakeFs,
        entries: &[(&str, [u8; 32])],
    ) -> Result<VerifySummary, VerifyError> {
        verify_originals_with_fs(fs, test_root(), entries.iter().copied())
    }

    fn expected_summary(
        matched: usize,
        missing: usize,
        changed: usize,
        unsafe_entries: usize,
        operational: usize,
    ) -> VerifySummary {
        VerifySummary {
            matched,
            missing,
            changed,
            unsafe_entries,
            operational,
        }
    }

    fn hex_to_digest(hex: &str) -> Result<[u8; 32], Box<dyn Error>> {
        if hex.len() != 64 {
            return Err("expected 64 hex characters".into());
        }
        let mut digest = [0u8; 32];
        for (index, slot) in digest.iter_mut().enumerate() {
            let pair = hex
                .get(index * 2..index * 2 + 2)
                .ok_or("missing hex pair")?;
            *slot = u8::from_str_radix(pair, 16)?;
        }
        Ok(digest)
    }

    fn digest_abc() -> Result<[u8; 32], Box<dyn Error>> {
        hex_to_digest("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    }

    fn digest_abcd() -> Result<[u8; 32], Box<dyn Error>> {
        hex_to_digest("88d4266fd4e6338d13b845fcf289579d209c897823b9217da3e161936f031589")
    }

    fn validate_paths(paths: &[&str]) -> Result<Vec<super::ListedEntry>, VerifyError> {
        let owned: Vec<(&str, [u8; 32])> = paths.iter().map(|path| (*path, [0u8; 32])).collect();
        validate_entries(owned)
    }

    struct MisleadingHint<I> {
        inner: I,
        hint: (usize, Option<usize>),
    }

    impl<I: Iterator> Iterator for MisleadingHint<I> {
        type Item = I::Item;

        fn next(&mut self) -> Option<Self::Item> {
            self.inner.next()
        }

        fn size_hint(&self) -> (usize, Option<usize>) {
            self.hint
        }
    }

    fn assert_public_traits<T: Clone + Copy + std::fmt::Debug + PartialEq + Eq>() {}

    #[test]
    fn t17_1_public_types_and_portable_path_parity() -> Result<(), Box<dyn Error>> {
        assert_public_traits::<VerifySummary>();
        assert_public_traits::<VerifyError>();
        assert_eq!(
            format!("{:?}", VerifyError::InvalidEntries),
            "InvalidEntries"
        );
        assert_eq!(format!("{:?}", VerifyError::Operational), "Operational");

        let long_valid = "a".repeat(1024);
        let long_invalid = "a".repeat(1025);
        let components_32 = vec!["a"; 32].join("/");
        let components_33 = vec!["a"; 33].join("/");
        let valid = [
            "a.txt",
            "sub/nested/file.bin",
            "café/日本.txt",
            "COM10",
            "COM¹x",
            "lpt³suffix",
            components_32.as_str(),
            long_valid.as_str(),
        ];
        for path in valid {
            assert!(validate_portable_path(path).is_ok(), "path={path}");
        }

        let invalid_owned = [
            String::new(),
            "/absolute".to_owned(),
            "trailing/".to_owned(),
            "empty//component".to_owned(),
            ".".to_owned(),
            "..".to_owned(),
            "a/./b".to_owned(),
            "a/../b".to_owned(),
            "a\\b".to_owned(),
            "a:b".to_owned(),
            "a*".to_owned(),
            "a?".to_owned(),
            "a\"".to_owned(),
            "a<".to_owned(),
            "a>".to_owned(),
            "a|".to_owned(),
            "a\nb".to_owned(),
            "a\u{0000}b".to_owned(),
            "a\u{007f}b".to_owned(),
            "a\u{0085}b".to_owned(),
            "trailing ".to_owned(),
            "trailing.".to_owned(),
            "CON".to_owned(),
            "con.txt".to_owned(),
            "con .txt".to_owned(),
            "PRN".to_owned(),
            "AUX".to_owned(),
            "NUL".to_owned(),
            "CONIN$".to_owned(),
            "conout$".to_owned(),
            "CLOCK$".to_owned(),
            "COM0".to_owned(),
            "com9.txt".to_owned(),
            "LPT0".to_owned(),
            "lpt9".to_owned(),
            "COM¹".to_owned(),
            "com².txt".to_owned(),
            "LPT³".to_owned(),
            "lpt⁰".to_owned(),
            "LPT⁴".to_owned(),
            "lpt⁹".to_owned(),
            components_33,
            long_invalid,
        ];
        for path in &invalid_owned {
            assert!(validate_portable_path(path).is_err(), "path={path}");
        }
        assert_eq!(validate_paths(&["ok"]).map(|entries| entries.len()), Ok(1));
        Ok(())
    }

    #[test]
    fn t17_1_prevalidation_conflicts_prefix_cap_and_hints_before_root() -> Result<(), Box<dyn Error>>
    {
        let fs = FakeFs::new();
        assert_eq!(
            verify_originals_with_fs(
                &fs,
                Path::new("missing-root"),
                std::iter::empty::<(&str, [u8; 32])>(),
            ),
            Err(VerifyError::InvalidEntries)
        );
        assert_eq!(fs.counters(), Counters::default());

        let duplicates: [&[&str]; 6] = [
            &["a", "a"],
            &["A", "a"],
            &["a", "a/b"],
            &["a/b", "a"],
            &["A/b", "a"],
            &["a", "A/b"],
        ];
        for paths in duplicates {
            assert_eq!(
                validate_paths(paths).map(|entries| entries.len()),
                Err(VerifyError::InvalidEntries)
            );
        }
        assert_eq!(
            validate_paths(&["a/b", "a/c"]).map(|entries| entries.len()),
            Ok(2)
        );
        assert_eq!(
            validate_paths(&["foo", "foobar"]).map(|entries| entries.len()),
            Ok(2)
        );
        assert_eq!(
            validate_paths(&["Ä", "ä"]).map(|entries| entries.len()),
            Ok(2)
        );

        let mut exact_prefixes = Vec::new();
        for index in 0..10_000 {
            exact_prefixes.push((format!("r{index:05}/a/b/c/d"), [0u8; 32]));
        }
        let validated = validate_entries(
            exact_prefixes
                .iter()
                .map(|(path, digest)| (path.as_str(), *digest)),
        )?;
        assert_eq!(validated.len(), 10_000);
        assert_eq!(exact_prefixes.len() * 5, MAX_LISTED_COMPONENT_PREFIXES);

        let mut over_prefixes = exact_prefixes;
        over_prefixes.pop();
        over_prefixes.push((String::from("r09999/a/b/c/d/e"), [0u8; 32]));
        assert_eq!(
            validate_entries(
                over_prefixes
                    .iter()
                    .map(|(path, digest)| (path.as_str(), *digest)),
            )
            .map(|entries| entries.len()),
            Err(VerifyError::InvalidEntries)
        );

        let mut too_many = Vec::new();
        for index in 0..10_001 {
            too_many.push(format!("f{index}"));
        }
        let hinted = MisleadingHint {
            inner: too_many.iter().map(|path| (path.as_str(), [0u8; 32])),
            hint: (1, Some(1)),
        };
        assert_eq!(
            validate_entries(hinted).map(|entries| entries.len()),
            Err(VerifyError::InvalidEntries)
        );
        let empty_hinted = MisleadingHint {
            inner: std::iter::empty::<(&str, [u8; 32])>(),
            hint: (1, Some(1)),
        };
        assert_eq!(
            validate_entries(empty_hinted).map(|entries| entries.len()),
            Err(VerifyError::InvalidEntries)
        );

        assert_eq!(
            verify_originals_with_fs(&fs, Path::new("missing-root"), [("bad/../path", [0u8; 32])],),
            Err(VerifyError::InvalidEntries)
        );
        assert_eq!(fs.counters(), Counters::default());
        assert_eq!(fs.counters().directory_calls, 0);
        Ok(())
    }

    #[test]
    fn t17_1_root_ancestors_trailing_spellings_and_root_errors() {
        let fs = FakeFs::new();
        setup_root(&fs);
        let root = root_path();
        let anchor = probes_for(test_root())
            .into_iter()
            .next()
            .unwrap_or_default();

        // Root probe paths strip trailing separators and trailing dot spellings.
        let probe_spelling = probes_for(Path::new("verify-root/"));
        assert_eq!(probe_spelling, probes_for(test_root()));
        let probe_dot = probes_for(Path::new("verify-root/."));
        assert_eq!(probe_dot, probes_for(test_root()));
        let probe_dot_slash = probes_for(Path::new("verify-root/./"));
        assert_eq!(probe_dot_slash, probes_for(test_root()));
        assert_eq!(probe_dot_slash.last(), Some(&root));

        for spelling in [
            Path::new("verify-root/"),
            Path::new("verify-root/."),
            Path::new("verify-root/./"),
            Path::new("./verify-root"),
        ] {
            fs.push_meta_path(&root, Ok(linked_meta(EntryKind::LinkOrReparse, 900, 20)));
            assert_eq!(
                verify_originals_with_fs(&fs, spelling, [("a", EMPTY_DIGEST)]),
                Err(VerifyError::InvalidRoot),
                "spelling={spelling:?}"
            );
        }
        // Drain any remaining queued root link entries not consumed by the
        // equivalent normalized spelling.
        fs.shared.borrow_mut().metadata_script.remove(&root);
        fs.set_meta_path(&root, dir_meta(2, 2));

        // Missing root, non-directory root and linked ancestor root.
        let missing_fs = FakeFs::new();
        setup_root(&missing_fs);
        let missing_root = root_path();
        missing_fs.push_meta_path(&missing_root, Err(ErrorKind::NotFound));
        assert_eq!(
            verify_originals_with_fs(&missing_fs, test_root(), [("a", EMPTY_DIGEST)]),
            Err(VerifyError::InvalidRoot)
        );

        let file_root_fs = FakeFs::new();
        setup_root(&file_root_fs);
        file_root_fs.push_meta_path(&root, Ok(file_meta(901, 0, 20)));
        assert_eq!(
            verify_originals_with_fs(&file_root_fs, test_root(), [("a", EMPTY_DIGEST)]),
            Err(VerifyError::InvalidRoot)
        );

        let linked_ancestor_fs = FakeFs::new();
        setup_root(&linked_ancestor_fs);
        linked_ancestor_fs
            .push_meta_path(&anchor, Ok(linked_meta(EntryKind::LinkOrReparse, 902, 20)));
        assert_eq!(
            verify_originals_with_fs(&linked_ancestor_fs, test_root(), [("a", EMPTY_DIGEST)]),
            Err(VerifyError::InvalidRoot)
        );

        // Operational root failures preserve permitted/invalid distinctions.
        let denied_fs = FakeFs::new();
        setup_root(&denied_fs);
        denied_fs.push_meta_path(&root, Err(ErrorKind::PermissionDenied));
        assert_eq!(
            verify_originals_with_fs(&denied_fs, test_root(), [("a", EMPTY_DIGEST)]),
            Err(VerifyError::Operational)
        );

        let no_identity_fs = FakeFs::new();
        setup_root(&no_identity_fs);
        let mut no_identity = dir_meta(902, 2);
        no_identity.identity = None;
        no_identity_fs.push_meta_path(&root, Ok(no_identity));
        assert_eq!(
            verify_originals_with_fs(&no_identity_fs, test_root(), [("a", EMPTY_DIGEST)]),
            Err(VerifyError::Operational)
        );

        let no_ancestor_identity_fs = FakeFs::new();
        setup_root(&no_ancestor_identity_fs);
        let mut no_ancestor_identity = dir_meta(1, 2);
        no_ancestor_identity.identity = None;
        no_ancestor_identity_fs.push_meta_path(&anchor, Ok(no_ancestor_identity));
        assert_eq!(
            verify_originals_with_fs(&no_ancestor_identity_fs, test_root(), [("a", EMPTY_DIGEST)]),
            Err(VerifyError::Operational)
        );

        let canonical_denied_fs = FakeFs::new();
        setup_root(&canonical_denied_fs);
        canonical_denied_fs.push_canonical_path(&root, Err(ErrorKind::PermissionDenied));
        assert_eq!(
            verify_originals_with_fs(&canonical_denied_fs, test_root(), [("a", EMPTY_DIGEST)]),
            Err(VerifyError::Operational)
        );

        let canonical_missing_fs = FakeFs::new();
        setup_root(&canonical_missing_fs);
        canonical_missing_fs.push_canonical_path(&root, Err(ErrorKind::NotFound));
        assert_eq!(
            verify_originals_with_fs(&canonical_missing_fs, test_root(), [("a", EMPTY_DIGEST)]),
            Err(VerifyError::InvalidRoot)
        );

        for fs_case in [
            &fs,
            &missing_fs,
            &file_root_fs,
            &linked_ancestor_fs,
            &denied_fs,
            &no_identity_fs,
            &canonical_denied_fs,
        ] {
            assert_eq!(fs_case.counters().directory_calls, 0);
        }
    }

    #[test]
    fn t17_1_clean_digest_mismatch_missing_and_extra_files() -> Result<(), Box<dyn Error>> {
        let fs = FakeFs::new();
        setup_root(&fs);
        add_file(&fs, "a.txt", 20, b"abc");
        add_file(&fs, "sub/other.bin", 21, b"hello");
        add_dir(&fs, "sub", 10);
        fs.set_meta_path(&path_for("zero.txt"), file_meta(22, 0, 10));
        fs.set_canonical_path(&path_for("zero.txt"), &path_for("zero.txt"));
        fs.push_open_path(
            &path_for("zero.txt"),
            Ok(OpenPlan::clean(file_meta(22, 0, 10), Vec::new())),
        );

        let summary = verify_fake(
            &fs,
            &[
                ("a.txt", digest_abc()?),
                (
                    "sub/other.bin",
                    hex_to_digest(
                        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
                    )?,
                ),
                ("zero.txt", EMPTY_DIGEST),
            ],
        )?;
        assert_eq!(summary, expected_summary(3, 0, 0, 0, 0));
        assert_eq!(fs.counters().open_calls, 3);
        assert_eq!(fs.counters().directory_calls, 0);

        // Extra unlisted files, directories, links and special entries do not matter.
        let extra_fs = FakeFs::new();
        setup_root(&extra_fs);
        add_file(&extra_fs, "a.txt", 20, b"abc");
        add_file(&extra_fs, "extra.txt", 30, b"abc");
        let summary = verify_fake(&extra_fs, &[("a.txt", digest_abc()?)])?;
        assert_eq!(summary, expected_summary(1, 0, 0, 0, 0));
        assert_eq!(extra_fs.counters().open_calls, 1);

        let changed_fs = FakeFs::new();
        setup_root(&changed_fs);
        add_file(&changed_fs, "changed.txt", 23, b"abd");
        let summary = verify_fake(&changed_fs, &[("changed.txt", digest_abc()?)])?;
        assert_eq!(summary, expected_summary(0, 0, 1, 0, 0));

        let missing_fs = FakeFs::new();
        setup_root(&missing_fs);
        add_file(&missing_fs, "a.txt", 20, b"abc");
        let summary = verify_fake(
            &missing_fs,
            &[("missing.txt", digest_abc()?), ("a.txt", digest_abc()?)],
        )?;
        assert_eq!(summary, expected_summary(1, 1, 0, 0, 0));

        let missing_parent_fs = FakeFs::new();
        setup_root(&missing_parent_fs);
        add_file(&missing_parent_fs, "a.txt", 20, b"abc");
        let summary = verify_fake(
            &missing_parent_fs,
            &[
                ("absent-dir/leaf.txt", digest_abc()?),
                ("a.txt", digest_abc()?),
            ],
        )?;
        assert_eq!(summary, expected_summary(1, 1, 0, 0, 0));
        assert_eq!(missing_parent_fs.counters().directory_calls, 0);
        Ok(())
    }

    #[test]
    fn t17_1_byte_cap_exact_plus_one_and_read_bounds() -> Result<(), Box<dyn Error>> {
        let exact_digest =
            hex_to_digest("e5b844cc57f57094ea4585e235f36c78c1cd222262bb89d53c94dcb4d6b3e55d")?;
        let fs = FakeFs::new();
        setup_root(&fs);
        let exact_bytes = vec![0u8; MAX_FILE_BYTES];
        add_file(&fs, "exact.bin", 20, &exact_bytes);
        let summary = verify_fake(&fs, &[("exact.bin", exact_digest)])?;
        assert_eq!(summary, expected_summary(1, 0, 0, 0, 0));
        assert_eq!(fs.counters().open_calls, 1);
        assert_eq!(fs.counters().delivered_bytes, MAX_FILE_BYTES);
        assert!(fs.counters().max_read_request <= 8 * 1024);

        let over_fs = FakeFs::new();
        setup_root(&over_fs);
        let over_bytes = vec![0u8; MAX_FILE_BYTES + 1];
        add_file(&over_fs, "over.bin", 21, &over_bytes);
        let summary = verify_fake(&over_fs, &[("over.bin", exact_digest)])?;
        assert_eq!(summary, expected_summary(0, 0, 1, 0, 0));
        assert_eq!(over_fs.counters().open_calls, 1);
        assert_eq!(over_fs.counters().delivered_bytes, MAX_FILE_BYTES + 1);
        assert!(over_fs.counters().max_read_request <= 8 * 1024);
        Ok(())
    }

    #[test]
    fn t17_1_metadata_drift_short_reads_and_read_errors() -> Result<(), Box<dyn Error>> {
        // Same-file timestamp drift after a digest-matching read is changed.
        let drift_fs = FakeFs::new();
        setup_root(&drift_fs);
        let path = path_for("drift.txt");
        let pre = file_meta(20, 4, 10);
        let post = file_meta(20, 4, 11);
        drift_fs.set_meta_path(&path, pre);
        drift_fs.set_canonical_path(&path, &path);
        drift_fs.push_meta_path(&path, Ok(pre));
        drift_fs.push_meta_path(&path, Ok(post));
        drift_fs.push_open_path(
            &path,
            Ok(OpenPlan::with_meta_steps(
                pre,
                vec![Ok(pre), Ok(post)],
                b"abcd".to_vec(),
            )),
        );
        let summary = verify_fake(&drift_fs, &[("drift.txt", digest_abcd()?)])?;
        assert_eq!(summary, expected_summary(0, 0, 1, 0, 0));

        // Pre-handle length/time drift is changed and never reads content.
        let pre_drift_fs = FakeFs::new();
        setup_root(&pre_drift_fs);
        let path = path_for("pre-drift.txt");
        let pre = file_meta(21, 4, 10);
        let handle = file_meta(21, 4, 11);
        pre_drift_fs.set_meta_path(&path, pre);
        pre_drift_fs.set_canonical_path(&path, &path);
        pre_drift_fs.push_open_path(
            &path,
            Ok(OpenPlan::with_meta_steps(
                handle,
                vec![Ok(handle)],
                b"abcd".to_vec(),
            )),
        );
        let summary = verify_fake(&pre_drift_fs, &[("pre-drift.txt", digest_abcd()?)])?;
        assert_eq!(summary, expected_summary(0, 0, 1, 0, 0));
        assert_eq!(pre_drift_fs.counters().read_calls, 0);

        // Unexplained short read is operational.
        let short_fs = FakeFs::new();
        setup_root(&short_fs);
        let path = path_for("short.txt");
        let meta = file_meta(22, 4, 10);
        short_fs.set_meta_path(&path, meta);
        short_fs.set_canonical_path(&path, &path);
        short_fs.push_open_path(&path, Ok(OpenPlan::clean(meta, b"abc".to_vec())));
        let summary = verify_fake(&short_fs, &[("short.txt", digest_abcd()?)])?;
        assert_eq!(summary, expected_summary(0, 0, 0, 0, 1));

        // Short read explained by same-file length drift is changed.
        let shrink_fs = FakeFs::new();
        setup_root(&shrink_fs);
        let path = path_for("shrink.txt");
        let pre = file_meta(23, 4, 10);
        let post = file_meta(23, 3, 11);
        shrink_fs.set_meta_path(&path, pre);
        shrink_fs.set_canonical_path(&path, &path);
        shrink_fs.push_meta_path(&path, Ok(pre));
        shrink_fs.push_meta_path(&path, Ok(post));
        shrink_fs.push_open_path(
            &path,
            Ok(OpenPlan::with_meta_steps(
                pre,
                vec![Ok(pre), Ok(post)],
                b"abc".to_vec(),
            )),
        );
        let summary = verify_fake(&shrink_fs, &[("shrink.txt", digest_abcd()?)])?;
        assert_eq!(summary, expected_summary(0, 0, 1, 0, 0));

        // Read error is operational after post-check evidence.
        let read_error_fs = FakeFs::new();
        setup_root(&read_error_fs);
        let path = path_for("io-error.txt");
        let meta = file_meta(24, 4, 10);
        read_error_fs.set_meta_path(&path, meta);
        read_error_fs.set_canonical_path(&path, &path);
        read_error_fs.push_open_path(
            &path,
            Ok(OpenPlan::with_data_steps(
                meta,
                vec![
                    ReadStep::Data(b"ab".to_vec()),
                    ReadStep::Error(ErrorKind::PermissionDenied),
                ],
            )),
        );
        let summary = verify_fake(&read_error_fs, &[("io-error.txt", digest_abcd()?)])?;
        assert_eq!(summary, expected_summary(0, 0, 0, 0, 1));

        // Interrupted reads are retried, and malformed reader counts are operational.
        let interrupted_fs = FakeFs::new();
        setup_root(&interrupted_fs);
        let path = path_for("interrupted.txt");
        let meta = file_meta(25, 3, 10);
        interrupted_fs.set_meta_path(&path, meta);
        interrupted_fs.set_canonical_path(&path, &path);
        interrupted_fs.push_open_path(
            &path,
            Ok(OpenPlan::with_data_steps(
                meta,
                vec![
                    ReadStep::Interrupted,
                    ReadStep::Data(b"a".to_vec()),
                    ReadStep::Data(b"bc".to_vec()),
                ],
            )),
        );
        let summary = verify_fake(&interrupted_fs, &[("interrupted.txt", digest_abc()?)])?;
        assert_eq!(summary, expected_summary(1, 0, 0, 0, 0));

        let invalid_count_fs = FakeFs::new();
        setup_root(&invalid_count_fs);
        let path = path_for("invalid-count.txt");
        let meta = file_meta(26, 1, 10);
        invalid_count_fs.set_meta_path(&path, meta);
        invalid_count_fs.set_canonical_path(&path, &path);
        invalid_count_fs.push_open_path(
            &path,
            Ok(OpenPlan::with_data_steps(
                meta,
                vec![ReadStep::InvalidCount(9)],
            )),
        );
        let summary = verify_fake(&invalid_count_fs, &[("invalid-count.txt", digest_abc()?)])?;
        assert_eq!(summary, expected_summary(0, 0, 0, 0, 1));

        // Missing reliable identity or open/metadata failures are operational.
        let no_id_fs = FakeFs::new();
        setup_root(&no_id_fs);
        let path = path_for("no-id.txt");
        let mut no_id = file_meta(27, 3, 10);
        no_id.identity = None;
        no_id_fs.set_meta_path(&path, no_id);
        no_id_fs.set_canonical_path(&path, &path);
        let summary = verify_fake(&no_id_fs, &[("no-id.txt", digest_abc()?)])?;
        assert_eq!(summary, expected_summary(0, 0, 0, 0, 1));
        assert_eq!(no_id_fs.counters().open_calls, 0);

        let open_error_fs = FakeFs::new();
        setup_root(&open_error_fs);
        let path = path_for("denied.txt");
        let meta = file_meta(28, 3, 10);
        open_error_fs.set_meta_path(&path, meta);
        open_error_fs.set_canonical_path(&path, &path);
        open_error_fs.push_open_path(&path, Err(ErrorKind::PermissionDenied));
        let summary = verify_fake(&open_error_fs, &[("denied.txt", digest_abc()?)])?;
        assert_eq!(summary, expected_summary(0, 0, 0, 0, 1));

        let handle_meta_error_fs = FakeFs::new();
        setup_root(&handle_meta_error_fs);
        let path = path_for("handle-meta-error.txt");
        let meta = file_meta(29, 3, 10);
        handle_meta_error_fs.set_meta_path(&path, meta);
        handle_meta_error_fs.set_canonical_path(&path, &path);
        handle_meta_error_fs.push_open_path(
            &path,
            Ok(OpenPlan::with_meta_steps(
                meta,
                vec![Err(ErrorKind::PermissionDenied)],
                b"abc".to_vec(),
            )),
        );
        let summary = verify_fake(
            &handle_meta_error_fs,
            &[("handle-meta-error.txt", digest_abc()?)],
        )?;
        assert_eq!(summary, expected_summary(0, 0, 0, 0, 1));
        Ok(())
    }

    #[test]
    fn t17_1_safety_links_directories_specials_cycles_and_hardlinks() -> Result<(), Box<dyn Error>>
    {
        let root = root_path();
        let anchor = probes_for(test_root())
            .into_iter()
            .next()
            .unwrap_or_default();

        // Existing directory leaf and non-directory intermediate are unsafe.
        let fs = FakeFs::new();
        setup_root(&fs);
        add_dir(&fs, "dir", 10);
        add_file(&fs, "file.txt", 20, b"abc");
        let summary = verify_fake(
            &fs,
            &[
                ("dir", EMPTY_DIGEST),
                ("file.txt/child", EMPTY_DIGEST),
                ("a.txt", digest_abc()?),
            ],
        )?;
        assert_eq!(summary, expected_summary(0, 1, 0, 2, 0));
        assert_eq!(fs.counters().open_calls, 0);

        // Leaf and intermediate links/reparse points and special entries are unsafe.
        let link_fs = FakeFs::new();
        setup_root(&link_fs);
        add_dir(&link_fs, "parent", 10);
        for (relative, kind) in [
            ("leaf-link.txt", EntryKind::LinkOrReparse),
            ("special.txt", EntryKind::Special),
        ] {
            let path = path_for(relative);
            link_fs.set_meta_path(&path, linked_meta(kind, 50, 10));
            link_fs.set_canonical_path(&path, &path);
        }
        let link_parent = path_for("parent");
        link_fs.set_meta_path(&link_parent, linked_meta(EntryKind::LinkOrReparse, 51, 10));
        let summary = verify_fake(
            &link_fs,
            &[
                ("leaf-link.txt", EMPTY_DIGEST),
                ("special.txt", EMPTY_DIGEST),
                ("parent/child.txt", EMPTY_DIGEST),
            ],
        )?;
        assert_eq!(summary, expected_summary(0, 0, 0, 3, 0));
        assert_eq!(link_fs.counters().open_calls, 0);

        // Multiply linked regular files are unsafe before open.
        let hardlink_fs = FakeFs::new();
        setup_root(&hardlink_fs);
        let path = path_for("hard.txt");
        hardlink_fs.set_meta_path(&path, file_meta(60, 3, 10));
        hardlink_fs.set_canonical_path(&path, &path);
        hardlink_fs.set_link_count_path(&path, 2);
        let summary = verify_fake(&hardlink_fs, &[("hard.txt", digest_abc()?)])?;
        assert_eq!(summary, expected_summary(0, 0, 0, 1, 0));
        assert_eq!(hardlink_fs.counters().open_calls, 0);

        // Two distinct listed paths with the same native identity are both unsafe.
        let collision_fs = FakeFs::new();
        setup_root(&collision_fs);
        add_file(&collision_fs, "one.txt", 61, b"abc");
        let two_path = path_for("two.txt");
        let two_meta = file_meta(61, 3, 10);
        collision_fs.set_meta_path(&two_path, two_meta);
        collision_fs.set_canonical_path(&two_path, &two_path);
        collision_fs.push_open_path(&two_path, Ok(OpenPlan::clean(two_meta, b"abc".to_vec())));
        let summary = verify_fake(
            &collision_fs,
            &[("one.txt", digest_abc()?), ("two.txt", digest_abc()?)],
        )?;
        assert_eq!(summary, expected_summary(0, 0, 0, 2, 0));
        assert_eq!(collision_fs.counters().open_calls, 1);

        // A directory identity repeating an ancestor/root is a cycle/collision.
        let cycle_fs = FakeFs::new();
        setup_root(&cycle_fs);
        let root_meta = cycle_fs
            .shared
            .borrow()
            .metadata_default
            .get(&root)
            .copied()
            .unwrap_or_else(|| dir_meta(999, 2));
        let root_identity = root_meta
            .identity
            .map(|identity| identity.inode)
            .unwrap_or(999);
        let cycle_dir = path_for("loop");
        cycle_fs.set_meta_path(&cycle_dir, dir_meta(root_identity, 10));
        cycle_fs.set_canonical_path(&cycle_dir, &cycle_dir);
        let summary = verify_fake(&cycle_fs, &[("loop/file.txt", digest_abc()?)])?;
        assert_eq!(summary, expected_summary(0, 0, 0, 1, 0));
        assert_eq!(cycle_fs.counters().open_calls, 0);
        assert_eq!(cycle_fs.counters().directory_calls, 0);

        // A linked root ancestor is invalid rather than an entry verdict.
        let ancestor_fs = FakeFs::new();
        setup_root(&ancestor_fs);
        ancestor_fs.set_meta_path(&anchor, dir_meta(700, 2));
        ancestor_fs.push_meta_path(&anchor, Ok(linked_meta(EntryKind::LinkOrReparse, 701, 20)));
        assert_eq!(
            verify_fake(&ancestor_fs, &[("a.txt", digest_abc()?)]),
            Err(VerifyError::InvalidRoot)
        );
        Ok(())
    }

    #[test]
    fn t17_1_post_read_races_precedence_and_post_metadata_errors() -> Result<(), Box<dyn Error>> {
        // Post-read path identity substitution is unsafe.
        let post_id_fs = FakeFs::new();
        setup_root(&post_id_fs);
        let path = path_for("swap.txt");
        let pre = file_meta(20, 3, 10);
        post_id_fs.set_meta_path(&path, pre);
        post_id_fs.set_canonical_path(&path, &path);
        post_id_fs.push_meta_path(&path, Ok(pre));
        post_id_fs.push_meta_path(&path, Ok(file_meta(21, 3, 10)));
        post_id_fs.push_open_path(&path, Ok(OpenPlan::clean(pre, b"abc".to_vec())));
        assert_eq!(
            verify_fake(&post_id_fs, &[("swap.txt", digest_abc()?)]),
            Ok(expected_summary(0, 0, 0, 1, 0))
        );

        // Post-read handle identity substitution is unsafe.
        let handle_id_fs = FakeFs::new();
        setup_root(&handle_id_fs);
        let path = path_for("handle-swap.txt");
        let pre = file_meta(22, 3, 10);
        handle_id_fs.set_meta_path(&path, pre);
        handle_id_fs.set_canonical_path(&path, &path);
        handle_id_fs.push_open_path(
            &path,
            Ok(OpenPlan::with_meta_steps(
                pre,
                vec![Ok(pre), Ok(file_meta(23, 3, 10))],
                b"abc".to_vec(),
            )),
        );
        assert_eq!(
            verify_fake(&handle_id_fs, &[("handle-swap.txt", digest_abc()?)]),
            Ok(expected_summary(0, 0, 0, 1, 0))
        );

        // Post-read path type substitution to a link is unsafe.
        let type_fs = FakeFs::new();
        setup_root(&type_fs);
        let path = path_for("type-swap.txt");
        let pre = file_meta(24, 3, 10);
        type_fs.set_meta_path(&path, pre);
        type_fs.set_canonical_path(&path, &path);
        type_fs.push_meta_path(&path, Ok(pre));
        type_fs.push_meta_path(&path, Ok(linked_meta(EntryKind::LinkOrReparse, 25, 10)));
        type_fs.push_open_path(&path, Ok(OpenPlan::clean(pre, b"abc".to_vec())));
        assert_eq!(
            verify_fake(&type_fs, &[("type-swap.txt", digest_abc()?)]),
            Ok(expected_summary(0, 0, 0, 1, 0))
        );

        // Released hardlink count after open is unsafe.
        let links_fs = FakeFs::new();
        setup_root(&links_fs);
        let path = path_for("links.txt");
        let pre = file_meta(26, 3, 10);
        links_fs.set_meta_path(&path, pre);
        links_fs.set_canonical_path(&path, &path);
        links_fs.push_open_path(
            &path,
            Ok(OpenPlan::with_link_steps(
                pre,
                vec![Ok(1), Ok(2)],
                b"abc".to_vec(),
            )),
        );
        assert_eq!(
            verify_fake(&links_fs, &[("links.txt", digest_abc()?)]),
            Ok(expected_summary(0, 0, 0, 1, 0))
        );

        // A path link-count change after read is also unsafe.
        let path_links_fs = FakeFs::new();
        setup_root(&path_links_fs);
        let path = path_for("path-links.txt");
        let pre = file_meta(261, 3, 10);
        path_links_fs.set_meta_path(&path, pre);
        path_links_fs.set_canonical_path(&path, &path);
        path_links_fs.push_link_count_path(&path, Ok(1));
        path_links_fs.push_link_count_path(&path, Ok(2));
        path_links_fs.push_open_path(&path, Ok(OpenPlan::clean(pre, b"abc".to_vec())));
        assert_eq!(
            verify_fake(&path_links_fs, &[("path-links.txt", digest_abc()?)]),
            Ok(expected_summary(0, 0, 0, 1, 0))
        );

        // Post-read containment/canonical drift is unsafe.
        let containment_fs = FakeFs::new();
        setup_root(&containment_fs);
        add_dir(&containment_fs, "parent", 10);
        let path = path_for("parent/leaf.txt");
        let pre = file_meta(27, 3, 10);
        containment_fs.set_meta_path(&path, pre);
        containment_fs.set_canonical_path(&path, &path);
        let parent_path = path_for("parent");
        containment_fs.push_canonical_path(&parent_path, Ok(parent_path.clone()));
        let mut outside = root_path();
        outside.push("outside");
        containment_fs.push_canonical_path(&parent_path, Ok(outside));
        containment_fs.push_open_path(&path, Ok(OpenPlan::clean(pre, b"abc".to_vec())));
        assert_eq!(
            verify_fake(&containment_fs, &[("parent/leaf.txt", digest_abc()?)]),
            Ok(expected_summary(0, 0, 0, 1, 0))
        );

        // Post-read metadata failures are operational and beat digest mismatch.
        let post_path_error_fs = FakeFs::new();
        setup_root(&post_path_error_fs);
        let path = path_for("post-path-error.txt");
        let pre = file_meta(28, 3, 10);
        post_path_error_fs.set_meta_path(&path, pre);
        post_path_error_fs.set_canonical_path(&path, &path);
        post_path_error_fs.push_meta_path(&path, Ok(pre));
        post_path_error_fs.push_meta_path(&path, Err(ErrorKind::PermissionDenied));
        post_path_error_fs.push_open_path(&path, Ok(OpenPlan::clean(pre, b"abd".to_vec())));
        assert_eq!(
            verify_fake(
                &post_path_error_fs,
                &[("post-path-error.txt", digest_abc()?)]
            ),
            Ok(expected_summary(0, 0, 0, 0, 1))
        );

        let post_handle_error_fs = FakeFs::new();
        setup_root(&post_handle_error_fs);
        let path = path_for("post-handle-error.txt");
        let pre = file_meta(29, 3, 10);
        post_handle_error_fs.set_meta_path(&path, pre);
        post_handle_error_fs.set_canonical_path(&path, &path);
        post_handle_error_fs.push_open_path(
            &path,
            Ok(OpenPlan::with_meta_steps(
                pre,
                vec![Ok(pre), Err(ErrorKind::PermissionDenied)],
                b"abd".to_vec(),
            )),
        );
        assert_eq!(
            verify_fake(
                &post_handle_error_fs,
                &[("post-handle-error.txt", digest_abc()?)]
            ),
            Ok(expected_summary(0, 0, 0, 0, 1))
        );

        // Higher failures take precedence over byte-cap truncation.
        let over_unsafe_fs = FakeFs::new();
        setup_root(&over_unsafe_fs);
        let path = path_for("over-unsafe.bin");
        let pre = file_meta(30, (MAX_FILE_BYTES + 1) as u64, 10);
        over_unsafe_fs.set_meta_path(&path, pre);
        over_unsafe_fs.set_canonical_path(&path, &path);
        over_unsafe_fs.push_meta_path(&path, Ok(pre));
        over_unsafe_fs.push_meta_path(&path, Ok(file_meta(31, (MAX_FILE_BYTES + 1) as u64, 10)));
        over_unsafe_fs.push_open_path(
            &path,
            Ok(OpenPlan::clean(pre, vec![0u8; MAX_FILE_BYTES + 1])),
        );
        assert_eq!(
            verify_fake(&over_unsafe_fs, &[("over-unsafe.bin", digest_abcd()?)]),
            Ok(expected_summary(0, 0, 0, 1, 0))
        );

        let over_operational_fs = FakeFs::new();
        setup_root(&over_operational_fs);
        let path = path_for("over-operational.bin");
        let pre = file_meta(32, (MAX_FILE_BYTES + 1) as u64, 10);
        over_operational_fs.set_meta_path(&path, pre);
        over_operational_fs.set_canonical_path(&path, &path);
        over_operational_fs.push_open_path(
            &path,
            Ok(OpenPlan::with_meta_steps(
                pre,
                vec![Ok(pre), Err(ErrorKind::PermissionDenied)],
                vec![0u8; MAX_FILE_BYTES + 1],
            )),
        );
        assert_eq!(
            verify_fake(
                &over_operational_fs,
                &[("over-operational.bin", digest_abcd()?)]
            ),
            Ok(expected_summary(0, 0, 0, 0, 1))
        );
        Ok(())
    }

    #[test]
    fn t17_1_sibling_continuation_and_shared_root_loss_poisoning() -> Result<(), Box<dyn Error>> {
        // Independent siblings continue after missing, changed, unsafe and operational failures.
        let fs = FakeFs::new();
        setup_root(&fs);
        add_file(&fs, "ok1.txt", 20, b"abc");
        add_file(&fs, "changed.txt", 21, b"abd");
        add_file(&fs, "ok2.txt", 22, b"abc");
        add_dir(&fs, "dir", 10);
        let denied = path_for("denied.txt");
        let denied_meta = file_meta(23, 3, 10);
        fs.set_meta_path(&denied, denied_meta);
        fs.set_canonical_path(&denied, &denied);
        fs.push_open_path(&denied, Err(ErrorKind::PermissionDenied));
        let summary = verify_fake(
            &fs,
            &[
                ("missing.txt", digest_abc()?),
                ("ok1.txt", digest_abc()?),
                ("changed.txt", digest_abc()?),
                ("dir", EMPTY_DIGEST),
                ("denied.txt", digest_abc()?),
                ("ok2.txt", digest_abc()?),
            ],
        )?;
        assert_eq!(summary, expected_summary(2, 1, 1, 1, 1));
        assert_eq!(
            summary.matched
                + summary.missing
                + summary.changed
                + summary.unsafe_entries
                + summary.operational,
            6
        );
        assert_eq!(fs.counters().directory_calls, 0);

        // A directory that disappears after an earlier entry only invalidates paths under it.
        let drift_fs = FakeFs::new();
        setup_root(&drift_fs);
        add_dir(&drift_fs, "sub", 10);
        add_dir(&drift_fs, "other", 11);
        add_file(&drift_fs, "sub/first.txt", 20, b"abc");
        add_file(&drift_fs, "sub/second.txt", 21, b"abc");
        add_file(&drift_fs, "other/third.txt", 22, b"abc");
        let sub = path_for("sub");
        // resolve pre, post check, then resolve failure for the second sibling.
        drift_fs.push_meta_path(&sub, Ok(dir_meta(10, 10)));
        drift_fs.push_meta_path(&sub, Ok(dir_meta(10, 10)));
        drift_fs.push_meta_path(&sub, Err(ErrorKind::NotFound));
        let summary = verify_fake(
            &drift_fs,
            &[
                ("sub/first.txt", digest_abc()?),
                ("sub/second.txt", digest_abc()?),
                ("other/third.txt", digest_abc()?),
            ],
        )?;
        assert_eq!(summary, expected_summary(2, 0, 0, 1, 0));

        // Post-read root metadata drift marks the current entry unsafe, poisons
        // every later entry without further resolution, and never produces a match.
        let root_loss_fs = FakeFs::new();
        setup_root(&root_loss_fs);
        add_file(&root_loss_fs, "first.txt", 20, b"abc");
        add_file(&root_loss_fs, "second.txt", 21, b"abc");
        let root = root_path();
        let base_root = root_loss_fs
            .shared
            .borrow()
            .metadata_default
            .get(&root)
            .copied()
            .unwrap_or_else(|| dir_meta(999, 2));
        let drifted_root = dir_meta(
            base_root
                .identity
                .map(|identity| identity.inode)
                .unwrap_or(999),
            99,
        );
        root_loss_fs.push_meta_path(&root, Ok(base_root));
        root_loss_fs.push_meta_path(&root, Ok(base_root));
        root_loss_fs.push_meta_path(&root, Ok(drifted_root));
        let summary = verify_fake(
            &root_loss_fs,
            &[("first.txt", digest_abc()?), ("second.txt", digest_abc()?)],
        )?;
        assert_eq!(summary, expected_summary(0, 0, 0, 2, 0));
        assert_eq!(root_loss_fs.counters().open_calls, 1);

        // A root ancestor identity change after the first read also invalidates
        // subsequent resolution.
        let ancestor_loss_fs = FakeFs::new();
        setup_root(&ancestor_loss_fs);
        add_file(&ancestor_loss_fs, "first.txt", 22, b"abc");
        add_file(&ancestor_loss_fs, "second.txt", 23, b"abc");
        let anchor = probes_for(test_root())
            .into_iter()
            .next()
            .unwrap_or_default();
        let base_anchor = dir_meta(1, 2);
        let changed_anchor = dir_meta(801, 2);
        // setup, pre check, post check -> changed identity on post.
        ancestor_loss_fs.push_meta_path(&anchor, Ok(base_anchor));
        ancestor_loss_fs.push_meta_path(&anchor, Ok(base_anchor));
        ancestor_loss_fs.push_meta_path(&anchor, Ok(changed_anchor));
        let summary = verify_fake(
            &ancestor_loss_fs,
            &[("first.txt", digest_abc()?), ("second.txt", digest_abc()?)],
        )?;
        assert_eq!(summary, expected_summary(0, 0, 0, 2, 0));
        assert_eq!(ancestor_loss_fs.counters().open_calls, 1);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn t17_1_real_filesystem_smoke_hashes_spellings_links_and_cleanup() -> Result<(), Box<dyn Error>>
    {
        use std::fs;
        use std::sync::atomic::{AtomicU64, Ordering};

        static NEXT_ID: AtomicU64 = AtomicU64::new(0);

        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("veilrag-verify-unit-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root)?;
        let _cleanup = Cleanup(root.clone());

        fs::create_dir(root.join("sub"))?;
        fs::write(root.join("a.txt"), b"abc")?;
        fs::write(root.join("sub/empty.bin"), b"")?;
        let abc = digest_abc()?;

        assert_eq!(
            super::verify_originals(&root, [("a.txt", abc), ("sub/empty.bin", EMPTY_DIGEST)])?,
            expected_summary(2, 0, 0, 0, 0)
        );

        let trailing = PathBuf::from(format!("{}/", root.display()));
        assert_eq!(
            super::verify_originals(&trailing, [("a.txt", abc)])?,
            expected_summary(1, 0, 0, 0, 0)
        );
        let dotted = root.join(".");
        assert_eq!(
            super::verify_originals(&dotted, [("a.txt", abc)])?,
            expected_summary(1, 0, 0, 0, 0)
        );
        let parent_spelling = root.join("sub").join("..");
        assert_eq!(
            super::verify_originals(&parent_spelling, [("a.txt", abc)])?,
            expected_summary(1, 0, 0, 0, 0)
        );

        fs::write(root.join("changed.txt"), b"abd")?;
        assert_eq!(
            super::verify_originals(&root, [("changed.txt", abc)])?,
            expected_summary(0, 0, 1, 0, 0)
        );
        assert_eq!(
            super::verify_originals(&root, [("a.txt", abc)])?,
            expected_summary(1, 0, 0, 0, 0)
        );
        assert_eq!(
            super::verify_originals(&root, [("missing.txt", abc)])?,
            expected_summary(0, 1, 0, 0, 0)
        );

        std::os::unix::fs::symlink(root.join("a.txt"), root.join("link.txt"))?;
        assert_eq!(
            super::verify_originals(&root, [("link.txt", abc)])?,
            expected_summary(0, 0, 0, 1, 0)
        );

        fs::hard_link(root.join("a.txt"), root.join("hard.txt"))?;
        assert_eq!(
            super::verify_originals(&root, [("hard.txt", abc), ("a.txt", abc)])?,
            expected_summary(0, 0, 0, 2, 0)
        );

        let link_root = std::env::temp_dir().join(format!(
            "veilrag-verify-root-link-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_file(&link_root);
        std::os::unix::fs::symlink(&root, &link_root)?;
        let result = super::verify_originals(&link_root, [("a.txt", abc)]);
        let _ = fs::remove_file(&link_root);
        assert_eq!(result, Err(VerifyError::InvalidRoot));
        Ok(())
    }
}
