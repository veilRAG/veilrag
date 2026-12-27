use std::ffi::{OsStr, OsString};
use std::path::{Component, Path};

use super::OutputPreflightError;

pub(crate) const STAGE_FILE_PREFIX: &str = ".veilrag-stage-";

/// Lexical decomposition of a destination path that contains no traversal
/// (`..`) and ends in a validated single normal component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DestinationPathParts {
    pub(crate) is_absolute: bool,
    pub(crate) parent_components: Vec<OsString>,
    pub(crate) final_name: OsString,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DestinationKind {
    File,
    Directory,
}

/// Validates and splits a destination path without consulting the filesystem.
///
/// Rejects empty paths, embedded NUL bytes, parent traversal (`..`), trailing
/// `.` or `..` components, trailing separators on file destinations, root-only
/// paths, and final names colliding with VeilRAG's reserved staging prefix.
pub(crate) fn parse_destination_path(
    path: &Path,
    kind: DestinationKind,
) -> Result<DestinationPathParts, OutputPreflightError> {
    let raw = path.as_os_str().as_encoded_bytes();
    if raw.is_empty() || raw.contains(&0) {
        return Err(OutputPreflightError::InvalidPath);
    }

    match kind {
        DestinationKind::File => {
            if ends_with_separator(raw) {
                return Err(OutputPreflightError::InvalidPath);
            }
            if ends_with_dot_segment(raw) {
                return Err(OutputPreflightError::InvalidPath);
            }
        }
        DestinationKind::Directory => {
            let trimmed = trim_trailing_separators(raw);
            if trimmed.is_empty() {
                return Err(OutputPreflightError::InvalidPath);
            }
            if ends_with_dot_segment(trimmed) {
                return Err(OutputPreflightError::InvalidPath);
            }
        }
    }

    let mut is_absolute = false;
    let mut normals: Vec<OsString> = Vec::new();

    for component in path.components() {
        match component {
            Component::Prefix(_) => return Err(OutputPreflightError::InvalidPath),
            Component::RootDir => is_absolute = true,
            Component::CurDir => {}
            Component::ParentDir => return Err(OutputPreflightError::TraversalRejected),
            Component::Normal(part) => {
                validate_raw_component(part)?;
                normals.push(part.to_os_string());
            }
        }
    }

    let Some(final_name) = normals.pop() else {
        return Err(OutputPreflightError::InvalidPath);
    };

    if has_reserved_stage_prefix(&final_name) {
        return Err(OutputPreflightError::InvalidPath);
    }

    Ok(DestinationPathParts {
        is_absolute,
        parent_components: normals,
        final_name,
    })
}

/// Validates a single child file name inside an already-anchored output
/// directory.
pub(crate) fn validate_child_file_name(name: &str) -> Result<OsString, ()> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(());
    }
    if name.starts_with(STAGE_FILE_PREFIX) {
        return Err(());
    }
    if name
        .bytes()
        .any(|byte| byte == b'/' || byte == b'\\' || byte == 0 || byte < 0x20 || byte == 0x7f)
    {
        return Err(());
    }
    Ok(OsString::from(name))
}

/// Validates that a single OS component contains no separators, NUL bytes,
/// or dot-directory names.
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
pub(crate) fn validate_single_os_name(name: &OsStr) -> Result<(), ()> {
    let bytes = name.as_encoded_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." {
        return Err(());
    }
    if bytes.contains(&b'/') || bytes.contains(&0) {
        return Err(());
    }
    Ok(())
}

/// Returns `true` when two canonical paths refer to the same entry or one is
/// contained inside the other.
pub(crate) fn paths_overlap(left: &Path, right: &Path) -> bool {
    left == right || left.starts_with(right) || right.starts_with(left)
}

/// Removes trailing redundant separators and trailing `.` segments from a
/// protected root path so `symlink_metadata` inspects a terminal symlink
/// instead of dereferencing it through a trailing `/` or `/.`.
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
pub(crate) fn protected_root_probe_path(path: &Path) -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let bytes = path.as_os_str().as_bytes();
    let mut end = bytes.len();
    loop {
        if end == 0 {
            break;
        }
        let mut without_sep = end;
        while without_sep > 0 && bytes[without_sep - 1] == b'/' {
            without_sep -= 1;
        }
        if without_sep != end {
            let candidate = Path::new(OsStr::from_bytes(&bytes[..without_sep]));
            if candidate
                .components()
                .any(|component| !matches!(component, Component::RootDir))
            {
                end = without_sep;
                continue;
            }
            break;
        }
        if end > 1 && bytes[end - 1] == b'.' && bytes[end - 2] == b'/' {
            end -= 1;
            continue;
        }
        break;
    }

    if end == bytes.len() {
        None
    } else {
        Some(std::path::PathBuf::from(OsString::from_vec(
            bytes[..end].to_vec(),
        )))
    }
}

fn validate_raw_component(part: &OsStr) -> Result<(), OutputPreflightError> {
    let bytes = part.as_encoded_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&0) {
        return Err(OutputPreflightError::InvalidPath);
    }
    if bytes.contains(&b'/') {
        return Err(OutputPreflightError::InvalidPath);
    }
    Ok(())
}

fn has_reserved_stage_prefix(name: &OsStr) -> bool {
    name.as_encoded_bytes()
        .starts_with(STAGE_FILE_PREFIX.as_bytes())
}

fn ends_with_separator(bytes: &[u8]) -> bool {
    matches!(bytes.last(), Some(b'/' | b'\\'))
}

fn trim_trailing_separators(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 && matches!(bytes[end - 1], b'/' | b'\\') {
        end -= 1;
    }
    &bytes[..end]
}

fn ends_with_dot_segment(bytes: &[u8]) -> bool {
    bytes == b"."
        || bytes == b".."
        || bytes.ends_with(b"/.")
        || bytes.ends_with(b"\\.")
        || bytes.ends_with(b"/..")
        || bytes.ends_with(b"\\..")
}
