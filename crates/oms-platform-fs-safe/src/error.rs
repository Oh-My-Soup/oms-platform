//! The error type of this crate.

use std::{fmt, io};

/// Error returned by confined filesystem and archive-extraction operations.
#[derive(Debug)]
pub enum FsSafeError {
    /// Lexical path validation failed (empty, NUL/control bytes, backslash,
    /// `.` component, reserved device name, excessive length/depth, etc.).
    InvalidPath { path: String, reason: String },
    /// An absolute path or drive-prefixed path was supplied where a relative
    /// path is required.
    AbsolutePathNotAllowed { path: String },
    /// A `..` parent-traversal component was detected.
    PathTraversal { path: String },
    /// An archive attempted to extract a reserved host/store metadata path.
    ReservedMetadataPath { path: String },
    /// A link was encountered and rejected: a symlink, a Linux magic link, or a Windows junction
    /// or other reparse point that stands for another file.
    SymlinkBlocked { path: String },
    /// A path would leave the confined root (`EXDEV` from Linux `openat2(2)`), or a name opened
    /// a file with another name (a Windows short name).
    PathEscape { path: String },
    /// The target resolved to a non-regular file (directory, FIFO, device,
    /// socket, symlink).
    NotARegularFile { path: String, kind: String },
    /// Expected a directory, found another entry type.
    NotADirectory { path: String },
    /// Entry does not exist under the confined root.
    NotFound { path: String },
    /// Target path already exists and is never opened or replaced.
    AlreadyExists { path: String },
    /// OS denied access to the requested entry.
    PermissionDenied { path: String },
    /// Archive contained a disallowed entry type (symlink, hardlink, FIFO,
    /// character/block device, sparse, or unknown typeflag).
    UnsupportedEntryType { path: String, kind: String },
    /// Archive declared the same path more than once.
    DuplicateArchivePath { path: String },
    /// Archive declared two paths that collide under Unicode case-folding.
    CaseCollision {
        existing: String,
        conflicting: String,
    },
    /// Archive declared conflicting file and directory paths at the same prefix.
    PathConflict {
        existing: String,
        conflicting: String,
    },
    /// Archive exceeded an entry count, file size, total byte, or stream budget.
    ArchiveLimitExceeded {
        limit: &'static str,
        max: u64,
        observed: u64,
    },
    /// Archive framing, checksum, PAX metadata, or gzip stream is malformed.
    InvalidArchive { reason: String },
    /// Underlying OS I/O error.
    Io { context: String, source: io::Error },
}

impl fmt::Display for FsSafeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath { path, reason } => {
                write!(f, "invalid relative path '{path}': {reason}")
            }
            Self::AbsolutePathNotAllowed { path } => {
                write!(f, "absolute or drive-prefixed path not allowed: '{path}'")
            }
            Self::PathTraversal { path } => {
                write!(f, "parent directory traversal ('..') not allowed: '{path}'")
            }
            Self::ReservedMetadataPath { path } => {
                write!(f, "reserved metadata path not allowed: '{path}'")
            }
            Self::SymlinkBlocked { path } => {
                write!(f, "symlink or magiclink blocked at '{path}'")
            }
            Self::PathEscape { path } => {
                write!(f, "path escape beneath confined root blocked at '{path}'")
            }
            Self::NotARegularFile { path, kind } => {
                write!(f, "expected regular file at '{path}', found {kind}")
            }
            Self::NotADirectory { path } => {
                write!(f, "expected directory at '{path}'")
            }
            Self::NotFound { path } => {
                write!(f, "path not found under confined root: '{path}'")
            }
            Self::AlreadyExists { path } => {
                write!(f, "path already exists under confined root: '{path}'")
            }
            Self::PermissionDenied { path } => {
                write!(f, "permission denied at '{path}'")
            }
            Self::UnsupportedEntryType { path, kind } => {
                write!(f, "unsupported archive entry type '{kind}' at '{path}'")
            }
            Self::DuplicateArchivePath { path } => {
                write!(f, "duplicate archive path: '{path}'")
            }
            Self::CaseCollision {
                existing,
                conflicting,
            } => {
                write!(
                    f,
                    "case-insensitive archive path collision: '{conflicting}' conflicts with '{existing}'"
                )
            }
            Self::PathConflict {
                existing,
                conflicting,
            } => {
                write!(
                    f,
                    "archive file/directory path conflict: '{conflicting}' conflicts with '{existing}'"
                )
            }
            Self::ArchiveLimitExceeded {
                limit,
                max,
                observed,
            } => {
                write!(
                    f,
                    "archive limit '{limit}' exceeded: observed {observed} > max {max}"
                )
            }
            Self::InvalidArchive { reason } => {
                write!(f, "invalid tar.gz archive: {reason}")
            }
            Self::Io { context, source } => {
                write!(f, "filesystem error ({context}): {source}")
            }
        }
    }
}

impl std::error::Error for FsSafeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Fails if `observed` is more than the maximum `max` of the limit `limit`.
pub(crate) fn check_limit(limit: &'static str, max: u64, observed: u64) -> Result<(), FsSafeError> {
    if observed > max {
        return Err(FsSafeError::ArchiveLimitExceeded {
            limit,
            max,
            observed,
        });
    }
    Ok(())
}
