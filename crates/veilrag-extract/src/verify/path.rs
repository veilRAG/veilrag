use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use super::VerifyError;

pub(crate) const MAX_ENTRIES: usize = 10_000;
pub(crate) const MAX_PREFIXES: usize = 50_000;
pub(crate) const MAX_PATH_COMPONENTS: usize = 32;
pub(crate) const MAX_PATH_BYTES: usize = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ValidatedEntry<'a> {
    pub(crate) raw: &'a str,
    pub(crate) component_count: usize,
    pub(crate) digest: [u8; 32],
}

#[derive(Default)]
struct TrieNode {
    is_leaf: bool,
    children: BTreeMap<Box<str>, usize>,
}

struct FoldedPathTrie {
    nodes: Vec<TrieNode>,
}

impl FoldedPathTrie {
    fn new() -> Self {
        Self {
            nodes: vec![TrieNode::default()],
        }
    }

    fn insert(&mut self, path: &str, component_count: usize) -> Result<(), VerifyError> {
        let mut current = 0usize;
        for (index, component) in path.split('/').enumerate() {
            let is_last = index + 1 == component_count;
            let folded = component.to_ascii_lowercase();
            let existing = self.nodes[current].children.get(folded.as_str()).copied();

            if is_last {
                if existing.is_some() {
                    return Err(VerifyError::InvalidEntries);
                }
                let child_id = self.nodes.len();
                self.nodes.push(TrieNode {
                    is_leaf: true,
                    children: BTreeMap::new(),
                });
                self.nodes[current]
                    .children
                    .insert(folded.into_boxed_str(), child_id);
            } else if let Some(child_id) = existing {
                if self.nodes[child_id].is_leaf {
                    return Err(VerifyError::InvalidEntries);
                }
                current = child_id;
            } else {
                let child_id = self.nodes.len();
                self.nodes.push(TrieNode::default());
                self.nodes[current]
                    .children
                    .insert(folded.into_boxed_str(), child_id);
                current = child_id;
            }
        }
        Ok(())
    }
}

/// Validates every requested entry before any root or filesystem inspection.
///
/// Counts actual yielded items independently of `Iterator::size_hint`,
/// enforces `1..=10_000` entries and `<= 50_000` distinct listed component
/// prefixes, enforces exact portable path parity with
/// `veilrag_core::manifest::RelativeManifestPath`, and rejects exact
/// duplicates, ASCII case-fold collisions, and exact or ASCII-folded
/// component-prefix conflicts in either order.
pub(crate) fn prevalidate_entries<'a>(
    entries: impl IntoIterator<Item = (&'a str, [u8; 32])>,
) -> Result<Vec<ValidatedEntry<'a>>, VerifyError> {
    let mut validated = Vec::new();
    let mut trie = FoldedPathTrie::new();
    let mut exact_prefixes: BTreeSet<&'a str> = BTreeSet::new();

    for (raw, digest) in entries {
        if validated.len() >= MAX_ENTRIES {
            return Err(VerifyError::InvalidEntries);
        }
        let component_count = validate_portable_path(raw)?;
        trie.insert(raw, component_count)?;

        let mut slash_pos = 0usize;
        for component in raw.split('/') {
            let prefix_end = slash_pos + component.len();
            let prefix = &raw[..prefix_end];
            if exact_prefixes.insert(prefix) && exact_prefixes.len() > MAX_PREFIXES {
                return Err(VerifyError::InvalidEntries);
            }
            slash_pos = prefix_end.saturating_add(1);
        }

        validated.push(ValidatedEntry {
            raw,
            component_count,
            digest,
        });
    }

    if validated.is_empty() {
        return Err(VerifyError::InvalidEntries);
    }

    Ok(validated)
}

/// Validates a portable relative UTF-8 path with exact parity to
/// `crates/veilrag-core/src/manifest/path.rs`.
pub(crate) fn validate_portable_path(path: &str) -> Result<usize, VerifyError> {
    if path.is_empty() || path.len() > MAX_PATH_BYTES {
        return Err(VerifyError::InvalidEntries);
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(VerifyError::InvalidEntries);
    }

    let mut component_count = 0usize;
    for component in path.split('/') {
        component_count += 1;
        if component_count > MAX_PATH_COMPONENTS {
            return Err(VerifyError::InvalidEntries);
        }
        validate_component(component)?;
    }

    Ok(component_count)
}

fn validate_component(component: &str) -> Result<(), VerifyError> {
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
                    | '\u{00B9}' // ¹ SUPERSCRIPT ONE
                    | '\u{00B2}' // ² SUPERSCRIPT TWO
                    | '\u{00B3}' // ³ SUPERSCRIPT THREE
                    | '\u{2070}' // ⁰ SUPERSCRIPT ZERO
                    | '\u{2074}'..='\u{2079}' // ⁴–⁹ SUPERSCRIPT FOUR..NINE
            );
        }
    }

    false
}

/// Builds every sequential ancestor prefix of `root` without lexically
/// collapsing `..` components or retaining trailing separators or trailing
/// `.` components that could cause `symlink_metadata` to dereference a
/// terminal symbolic link.
pub(crate) fn build_root_prefixes(root: &Path) -> Result<Vec<PathBuf>, VerifyError> {
    let encoded = root.as_os_str().as_encoded_bytes();
    if encoded.is_empty() || encoded.contains(&0) {
        return Err(VerifyError::InvalidRoot);
    }

    let mut prefixes = Vec::new();
    let mut current = PathBuf::new();
    let mut saw_anchor = false;

    for component in root.components() {
        match component {
            Component::Prefix(prefix) => {
                saw_anchor = true;
                current.push(prefix.as_os_str());
            }
            Component::RootDir => {
                saw_anchor = true;
                current.push(component.as_os_str());
                prefixes.push(current.clone());
            }
            Component::CurDir => {
                if !saw_anchor {
                    saw_anchor = true;
                    current.push(component.as_os_str());
                    prefixes.push(current.clone());
                }
            }
            Component::ParentDir | Component::Normal(_) => {
                if !saw_anchor {
                    saw_anchor = true;
                    prefixes.push(PathBuf::from("."));
                }
                current.push(component.as_os_str());
                prefixes.push(current.clone());
            }
        }
    }

    if prefixes.is_empty() {
        return Err(VerifyError::InvalidRoot);
    }

    Ok(prefixes)
}
