use std::fmt;

use super::error::{ManifestError, ManifestPathError};
use super::{MAX_DECODED_STRING_BYTES, MAX_PATH_COMPONENTS};

/// Validated, portable UTF-8 relative path with 1 to 32 `/`-separated components.
///
/// Rejects empty paths, leading/trailing/consecutive separators, backslashes,
/// `.` and `..` segments, control characters, forbidden Windows characters
/// (`< > : " / \ | ? *`), trailing spaces or dots on any component, and
/// Windows reserved device names including superscript aliases (`COM¹`–`COM³`,
/// `LPT¹`–`LPT³`, etc.). Never performs lossy UTF-8 conversion.
///
/// `Debug` omits the path text and prints only structural counts.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelativeManifestPath {
    inner: String,
    component_count: usize,
}

impl RelativeManifestPath {
    /// Validates and constructs a [`RelativeManifestPath`] using the default
    /// 1024-byte decoded string cap.
    pub fn new(path: &str) -> Result<Self, ManifestPathError> {
        Self::new_with_max_bytes(path, MAX_DECODED_STRING_BYTES)
    }

    /// Validates and constructs a [`RelativeManifestPath`] with an explicit
    /// decoded string byte cap.
    ///
    /// Safety, portability, and the 32-component cap are validated before the
    /// decoded byte cap so callers can distinguish unsafe paths (which CLI
    /// omits) from otherwise valid paths exceeding the schema string cap
    /// (which fail with status 4).
    pub fn new_with_max_bytes(
        path: &str,
        max_decoded_string_bytes: usize,
    ) -> Result<Self, ManifestPathError> {
        if path.is_empty() {
            return Err(ManifestPathError::Empty);
        }
        if path.starts_with('/') || path.ends_with('/') {
            return Err(ManifestPathError::InvalidSeparator);
        }

        let mut component_count = 0usize;
        for component in path.split('/') {
            component_count += 1;
            if component_count > MAX_PATH_COMPONENTS {
                return Err(ManifestPathError::TooManyComponents);
            }
            if component.is_empty() {
                return Err(ManifestPathError::InvalidSeparator);
            }
            validate_component(component)?;
        }

        if path.len() > max_decoded_string_bytes {
            return Err(ManifestPathError::ExceedsMaxStringBytes);
        }

        Ok(Self {
            inner: path.to_owned(),
            component_count,
        })
    }

    /// Validates and joins lossless UTF-8 path components using `/` under the
    /// default 1024-byte decoded string cap.
    pub fn from_components<'a, I>(components: I) -> Result<Self, ManifestPathError>
    where
        I: IntoIterator<Item = &'a str>,
    {
        Self::from_components_with_max_bytes(components, MAX_DECODED_STRING_BYTES)
    }

    /// Validates and joins lossless UTF-8 path components using `/` with an
    /// explicit decoded string byte cap.
    pub fn from_components_with_max_bytes<'a, I>(
        components: I,
        max_decoded_string_bytes: usize,
    ) -> Result<Self, ManifestPathError>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut validated: Vec<&'a str> = Vec::new();
        let mut total_bytes = 0usize;

        for component in components {
            if validated.len() >= MAX_PATH_COMPONENTS {
                return Err(ManifestPathError::TooManyComponents);
            }
            validate_component(component)?;
            if !validated.is_empty() {
                total_bytes = total_bytes.saturating_add(1);
            }
            total_bytes = total_bytes.saturating_add(component.len());
            validated.push(component);
        }

        if validated.is_empty() {
            return Err(ManifestPathError::Empty);
        }
        if total_bytes > max_decoded_string_bytes {
            return Err(ManifestPathError::ExceedsMaxStringBytes);
        }

        let mut inner = String::with_capacity(total_bytes);
        for (index, component) in validated.iter().enumerate() {
            if index > 0 {
                inner.push('/');
            }
            inner.push_str(component);
        }

        Ok(Self {
            inner,
            component_count: validated.len(),
        })
    }

    /// Returns the canonical `/`-separated UTF-8 relative path string.
    pub fn as_str(&self) -> &str {
        &self.inner
    }

    /// Returns the number of path components (`1..=32`).
    pub const fn component_count(&self) -> usize {
        self.component_count
    }

    /// Iterates over the validated path components.
    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.inner.split('/')
    }

    pub(crate) fn ascii_folded_components(&self) -> Vec<String> {
        self.components().map(str::to_ascii_lowercase).collect()
    }
}

impl fmt::Debug for RelativeManifestPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelativeManifestPath")
            .field("component_count", &self.component_count)
            .field("byte_len", &self.inner.len())
            .finish()
    }
}

fn validate_component(component: &str) -> Result<(), ManifestPathError> {
    if component.is_empty() {
        return Err(ManifestPathError::EmptyComponent);
    }
    if component == "." || component == ".." {
        return Err(ManifestPathError::DotSegment);
    }
    for ch in component.chars() {
        if ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
            return Err(ManifestPathError::UnsafeCharacter);
        }
    }
    if component.ends_with(' ') || component.ends_with('.') {
        return Err(ManifestPathError::TrailingSpaceOrDot);
    }

    let stem = match component.split_once('.') {
        Some((prefix, _)) => prefix,
        None => component,
    };
    let stem = stem.trim_end_matches(' ');
    if is_windows_reserved_device_name(stem) {
        return Err(ManifestPathError::ReservedWindowsName);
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

/// Validates that a slice of sorted [`RelativeManifestPath`] values contains no
/// exact duplicates, no ASCII case-fold collisions, and no exact or ASCII-folded
/// component-prefix conflicts.
pub(crate) fn validate_sorted_path_set(
    sorted_paths: &[&RelativeManifestPath],
) -> Result<(), ManifestError> {
    for pair in sorted_paths.windows(2) {
        if let [left, right] = pair
            && left.as_str() == right.as_str()
        {
            return Err(ManifestError::DuplicateSourcePath);
        }
    }

    let mut folded: Vec<Vec<String>> = sorted_paths
        .iter()
        .map(|path| path.ascii_folded_components())
        .collect();
    folded.sort();

    for pair in folded.windows(2) {
        if let [left, right] = pair {
            if left == right {
                return Err(ManifestError::SourcePathCaseCollision);
            }
            if right.len() > left.len() && right[..left.len()] == left[..] {
                return Err(ManifestError::SourcePathPrefixConflict);
            }
        }
    }

    Ok(())
}

/// Incremental `O(k log N)` index for exact duplicate, ASCII case-fold
/// collision, and exact or ASCII-folded component-prefix conflict checks.
#[derive(Clone, Default)]
pub(crate) struct IncrementalPathIndex {
    exact_paths: std::collections::BTreeSet<String>,
    folded_paths: std::collections::BTreeSet<Vec<String>>,
    folded_dir_prefixes: std::collections::BTreeSet<Vec<String>>,
}

impl IncrementalPathIndex {
    pub(crate) fn insert(&mut self, candidate: &RelativeManifestPath) -> Result<(), ManifestError> {
        if self.exact_paths.contains(candidate.as_str()) {
            return Err(ManifestError::DuplicateSourcePath);
        }

        let candidate_folded = candidate.ascii_folded_components();
        if self.folded_paths.contains(&candidate_folded) {
            return Err(ManifestError::SourcePathCaseCollision);
        }
        if self.folded_dir_prefixes.contains(&candidate_folded) {
            return Err(ManifestError::SourcePathPrefixConflict);
        }
        for prefix_len in 1..candidate_folded.len() {
            if self.folded_paths.contains(&candidate_folded[..prefix_len]) {
                return Err(ManifestError::SourcePathPrefixConflict);
            }
        }

        for prefix_len in 1..candidate_folded.len() {
            self.folded_dir_prefixes
                .insert(candidate_folded[..prefix_len].to_vec());
        }
        self.exact_paths.insert(candidate.as_str().to_owned());
        self.folded_paths.insert(candidate_folded);
        Ok(())
    }
}
