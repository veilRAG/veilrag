use std::error::Error;
use std::fmt;

/// Privacy-safe error returned when validating a canonical [`super::EngineVersion`].
///
/// `Debug` and `Display` never interpolate raw version input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineVersionError {
    /// The version string is empty.
    Empty,
    /// The version string does not match canonical `MAJOR.MINOR.PATCH` format.
    InvalidFormat,
    /// The version string exceeds the maximum decoded string byte limit.
    ExceedsMaxStringBytes,
}

impl fmt::Display for EngineVersionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Empty => f.write_str("engine version must not be empty"),
            Self::InvalidFormat => {
                f.write_str("engine version must be canonical MAJOR.MINOR.PATCH")
            }
            Self::ExceedsMaxStringBytes => {
                f.write_str("engine version exceeds the maximum decoded string byte limit")
            }
        }
    }
}

impl Error for EngineVersionError {}

/// Privacy-safe error returned when validating a declared [`super::TargetAiSystem`] label.
///
/// `Debug` and `Display` never interpolate the raw label text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetAiSystemError {
    /// The label is empty.
    Empty,
    /// The label exceeds the 63-byte maximum length.
    TooLong,
    /// The first byte is not an ASCII lowercase letter (`a`–`z`).
    InvalidStartByte,
    /// A subsequent byte is not in `[a-z0-9-]`.
    InvalidByte,
}

impl fmt::Display for TargetAiSystemError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Empty => f.write_str("target AI system label must not be empty"),
            Self::TooLong => f.write_str("target AI system label exceeds 63 bytes"),
            Self::InvalidStartByte => {
                f.write_str("target AI system label must start with an ASCII lowercase letter")
            }
            Self::InvalidByte => {
                f.write_str("target AI system label contains an invalid character")
            }
        }
    }
}

impl Error for TargetAiSystemError {}

/// Privacy-safe error returned when parsing a lowercase 64-hex [`super::Sha256Digest`].
///
/// `Debug` and `Display` never interpolate the raw digest input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sha256DigestError {
    /// The hex string is not exactly 64 ASCII bytes.
    InvalidLength,
    /// A byte is not a lowercase ASCII hexadecimal digit (`0`–`9`, `a`–`f`).
    InvalidHexDigit,
}

impl fmt::Display for Sha256DigestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidLength => f.write_str("SHA-256 digest must be exactly 64 hex characters"),
            Self::InvalidHexDigit => {
                f.write_str("SHA-256 digest must contain only lowercase hexadecimal digits")
            }
        }
    }
}

impl Error for Sha256DigestError {}

/// Privacy-safe error returned when validating a [`super::ProcessedName`].
///
/// `Debug` and `Display` never interpolate the raw filename input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessedNameError {
    /// The numeric ordinal is outside `00001..=99999`.
    InvalidOrdinal,
    /// The format suffix is missing, unsupported, or not lowercase.
    InvalidFormatSuffix,
    /// The name does not match `<five-digit-ordinal>.<format-suffix>`.
    InvalidFormat,
}

impl fmt::Display for ProcessedNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidOrdinal => {
                f.write_str("processed name ordinal must be between 00001 and 99999")
            }
            Self::InvalidFormatSuffix => {
                f.write_str("processed name must end with a supported lowercase format suffix")
            }
            Self::InvalidFormat => {
                f.write_str("processed name must be a five-digit ordinal with a format suffix")
            }
        }
    }
}

impl Error for ProcessedNameError {}

/// Privacy-safe error returned when validating a portable [`super::RelativeManifestPath`].
///
/// Distinguishes unsafe/nonportable paths (which artifact-mode CLI omits with
/// incomplete coverage) from otherwise valid paths that exceed the decoded
/// string byte cap (which fail with schema-cap status 4).
///
/// `Debug` and `Display` never interpolate raw path text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestPathError {
    /// The path is empty.
    Empty,
    /// The path has a leading, trailing, or consecutive `/` separator.
    InvalidSeparator,
    /// A component is empty.
    EmptyComponent,
    /// The path exceeds the 32-component cap.
    TooManyComponents,
    /// A component is `.` or `..`.
    DotSegment,
    /// A component contains a control character, backslash, or forbidden Windows character.
    UnsafeCharacter,
    /// A component ends with an ASCII space or `.`.
    TrailingSpaceOrDot,
    /// A component matches a Windows reserved device name or superscript alias.
    ReservedWindowsName,
    /// The path is otherwise portable and within 32 components, but exceeds the decoded string byte cap.
    ExceedsMaxStringBytes,
}

impl ManifestPathError {
    /// Returns `true` if this error indicates an unsafe or nonportable path
    /// (including exceeding the 32-component cap) rather than a string byte-cap failure.
    pub const fn is_unsafe_path(self) -> bool {
        !matches!(self, Self::ExceedsMaxStringBytes)
    }

    /// Returns `true` if the path was otherwise valid and portable but exceeded
    /// the decoded string byte cap.
    pub const fn is_string_cap_exceeded(self) -> bool {
        matches!(self, Self::ExceedsMaxStringBytes)
    }
}

impl fmt::Display for ManifestPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Empty => f.write_str("manifest source path must not be empty"),
            Self::InvalidSeparator => {
                f.write_str("manifest source path contains an invalid path separator")
            }
            Self::EmptyComponent => f.write_str("manifest source path contains an empty component"),
            Self::TooManyComponents => {
                f.write_str("manifest source path exceeds the 32-component limit")
            }
            Self::DotSegment => {
                f.write_str("manifest source path must not contain '.' or '..' components")
            }
            Self::UnsafeCharacter => {
                f.write_str("manifest source path contains an unsafe or nonportable character")
            }
            Self::TrailingSpaceOrDot => {
                f.write_str("manifest source path component must not end with a space or '.'")
            }
            Self::ReservedWindowsName => {
                f.write_str("manifest source path contains a reserved Windows device name")
            }
            Self::ExceedsMaxStringBytes => {
                f.write_str("manifest source path exceeds the maximum decoded string byte limit")
            }
        }
    }
}

impl Error for ManifestPathError {}

/// Privacy-safe error returned when validating or building manifest domain values.
///
/// `Debug` and `Display` never interpolate paths, labels, digests, or raw document text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestError {
    /// A finding detector identifier is not in the canonical built-in registry.
    UnknownDetector,
    /// A finding severity does not match the canonical registry severity for its detector.
    SeverityMismatch,
    /// A finding span is empty (`start >= end`).
    InvalidFindingSpan,
    /// A finding span extends past the document's `size_bytes`.
    FindingOutOfBounds,
    /// A document's `risk_level` does not match the maximum original finding severity.
    RiskLevelMismatch,
    /// An `unsupported` format document was marked `complete`.
    UnsupportedFormatMustBeIncomplete,
    /// A complete `scanned` document requires `sha256_original`.
    MissingOriginalDigest,
    /// A `published` document requires `sha256_sanitized` and `processed_name`.
    MissingProcessedFields,
    /// A `scanned` or `withheld` document must not set `processed_name` or `sha256_sanitized`.
    UnexpectedProcessedFields,
    /// A `published` document's `processed_name` suffix does not match its `format`.
    ProcessedNameFormatMismatch,
    /// A `published` document must have `status: "complete"`.
    PublishedMustBeComplete,
    /// A `withheld` document must have `status: "incomplete"`.
    WithheldMustBeIncomplete,
    /// A document's `reason` is missing or incompatible with its disposition and status.
    InvalidReasonForState,
    /// A document's `advisory_review_required` flag violates its disposition or finding rules.
    InvalidAdvisoryReviewFlag,
    /// A document's disposition is incompatible with the inventory's `artifact_kind`.
    DispositionArtifactKindMismatch,
    /// Two documents share the exact same `source_path`.
    DuplicateSourcePath,
    /// Two documents collide under ASCII case folding of `source_path`.
    SourcePathCaseCollision,
    /// One document's `source_path` is a directory prefix of another (exact or ASCII-folded).
    SourcePathPrefixConflict,
    /// Two published documents share the same `processed_name`.
    DuplicateProcessedName,
    /// Batch coverage cannot be `complete` when omissions, incomplete docs, or withheld docs exist.
    CoverageMustBeIncomplete,
    /// A sparse count map contains a zero entry.
    ZeroCountEntry,
    /// Redacted counts do not reconcile across document totals, findings, severities, or dispositions.
    InconsistentCounts,
    /// Document count exceeds the configured limit.
    DocumentLimitExceeded,
    /// Per-document finding count exceeds the configured limit.
    FindingsPerDocumentLimitExceeded,
    /// Batch total finding count exceeds the configured limit.
    TotalFindingsLimitExceeded,
    /// A decoded string field exceeds the configured byte limit.
    StringLimitExceeded,
    /// Invalid limit configuration (for example a zero cap where required).
    InvalidLimits,
    /// A portable source path failed validation.
    InvalidPath(ManifestPathError),
    /// A processed neutral name failed validation.
    InvalidProcessedName(ProcessedNameError),
    /// A SHA-256 digest failed validation.
    InvalidDigest(Sha256DigestError),
    /// A declared target AI system label failed validation.
    InvalidTargetAiSystem(TargetAiSystemError),
    /// An engine version failed validation.
    InvalidEngineVersion(EngineVersionError),
}

impl From<ManifestPathError> for ManifestError {
    fn from(error: ManifestPathError) -> Self {
        Self::InvalidPath(error)
    }
}

impl From<ProcessedNameError> for ManifestError {
    fn from(error: ProcessedNameError) -> Self {
        Self::InvalidProcessedName(error)
    }
}

impl From<Sha256DigestError> for ManifestError {
    fn from(error: Sha256DigestError) -> Self {
        Self::InvalidDigest(error)
    }
}

impl From<TargetAiSystemError> for ManifestError {
    fn from(error: TargetAiSystemError) -> Self {
        Self::InvalidTargetAiSystem(error)
    }
}

impl From<EngineVersionError> for ManifestError {
    fn from(error: EngineVersionError) -> Self {
        Self::InvalidEngineVersion(error)
    }
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::UnknownDetector => {
                f.write_str("finding detector is not in the canonical built-in registry")
            }
            Self::SeverityMismatch => {
                f.write_str("finding severity does not match the canonical detector severity")
            }
            Self::InvalidFindingSpan => {
                f.write_str("finding span must be a non-empty half-open byte range")
            }
            Self::FindingOutOfBounds => {
                f.write_str("finding span extends beyond document size_bytes")
            }
            Self::RiskLevelMismatch => {
                f.write_str("document risk_level does not match maximum original finding severity")
            }
            Self::UnsupportedFormatMustBeIncomplete => {
                f.write_str("unsupported format documents must have incomplete status")
            }
            Self::MissingOriginalDigest => {
                f.write_str("complete scanned and published documents require sha256_original")
            }
            Self::MissingProcessedFields => {
                f.write_str("published documents require processed_name and sha256_sanitized")
            }
            Self::UnexpectedProcessedFields => f.write_str(
                "scanned and withheld documents must have null processed_name and sha256_sanitized",
            ),
            Self::ProcessedNameFormatMismatch => {
                f.write_str("processed_name suffix must match document format")
            }
            Self::PublishedMustBeComplete => {
                f.write_str("published documents must have complete status")
            }
            Self::WithheldMustBeIncomplete => {
                f.write_str("withheld documents must have incomplete status")
            }
            Self::InvalidReasonForState => {
                f.write_str("document reason is incompatible with its disposition and status")
            }
            Self::InvalidAdvisoryReviewFlag => {
                f.write_str("advisory_review_required violates disposition or finding invariants")
            }
            Self::DispositionArtifactKindMismatch => {
                f.write_str("document disposition is incompatible with artifact_kind")
            }
            Self::DuplicateSourcePath => {
                f.write_str("inventory contains duplicate document source_path entries")
            }
            Self::SourcePathCaseCollision => {
                f.write_str("inventory contains ASCII case-folding source_path collisions")
            }
            Self::SourcePathPrefixConflict => {
                f.write_str("inventory contains conflicting directory/file source_path prefixes")
            }
            Self::DuplicateProcessedName => {
                f.write_str("inventory contains duplicate processed_name entries")
            }
            Self::CoverageMustBeIncomplete => f.write_str(
                "batch coverage must be incomplete when omissions, incomplete docs, or withheld docs are present",
            ),
            Self::ZeroCountEntry => {
                f.write_str("redacted count maps must be sparse and omit zero entries")
            }
            Self::InconsistentCounts => {
                f.write_str("redacted report counts do not reconcile across totals and categories")
            }
            Self::DocumentLimitExceeded => {
                f.write_str("manifest exceeds the maximum document count limit")
            }
            Self::FindingsPerDocumentLimitExceeded => {
                f.write_str("document exceeds the maximum per-document finding limit")
            }
            Self::TotalFindingsLimitExceeded => {
                f.write_str("manifest exceeds the maximum total finding limit")
            }
            Self::StringLimitExceeded => {
                f.write_str("manifest string exceeds the maximum decoded string byte limit")
            }
            Self::InvalidLimits => f.write_str("manifest limits configuration is invalid"),
            Self::InvalidPath(err) => fmt::Display::fmt(&err, f),
            Self::InvalidProcessedName(err) => fmt::Display::fmt(&err, f),
            Self::InvalidDigest(err) => fmt::Display::fmt(&err, f),
            Self::InvalidTargetAiSystem(err) => fmt::Display::fmt(&err, f),
            Self::InvalidEngineVersion(err) => fmt::Display::fmt(&err, f),
        }
    }
}

impl Error for ManifestError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidPath(err) => Some(err),
            Self::InvalidProcessedName(err) => Some(err),
            Self::InvalidDigest(err) => Some(err),
            Self::InvalidTargetAiSystem(err) => Some(err),
            Self::InvalidEngineVersion(err) => Some(err),
            _ => None,
        }
    }
}

/// Privacy-safe error returned during incremental bounded JSON serialization.
///
/// `Debug` and `Display` never interpolate serialized content, paths, labels,
/// digests, or underlying OS error messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestSerializeError {
    /// Encoded JSON output would exceed `max_artifact_bytes`.
    ByteLimitExceeded,
    /// Container nesting depth would exceed `max_nesting_depth` (root = 1).
    NestingDepthExceeded,
    /// A JSON object key or string value exceeded `max_decoded_string_bytes`.
    StringLimitExceeded,
    /// Document count exceeded `max_documents`.
    DocumentLimitExceeded,
    /// Per-document finding count exceeded `max_findings_per_document`.
    FindingsPerDocumentLimitExceeded,
    /// Total finding count exceeded `max_total_findings`.
    TotalFindingsLimitExceeded,
    /// An unsupported serde value or internal serialization invariant was encountered.
    UnsupportedValue,
}

impl fmt::Display for ManifestSerializeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ByteLimitExceeded => {
                f.write_str("serialized manifest exceeds maximum encoded byte limit")
            }
            Self::NestingDepthExceeded => {
                f.write_str("serialized manifest exceeds maximum container nesting depth")
            }
            Self::StringLimitExceeded => {
                f.write_str("serialized manifest key or string exceeds maximum decoded byte limit")
            }
            Self::DocumentLimitExceeded => {
                f.write_str("manifest exceeds maximum document count limit")
            }
            Self::FindingsPerDocumentLimitExceeded => {
                f.write_str("manifest document exceeds maximum per-document finding limit")
            }
            Self::TotalFindingsLimitExceeded => {
                f.write_str("manifest exceeds maximum total finding limit")
            }
            Self::UnsupportedValue => {
                f.write_str("manifest serialization encountered an unsupported value")
            }
        }
    }
}

impl Error for ManifestSerializeError {}
