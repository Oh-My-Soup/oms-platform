//! Instance-scoped, race-resistant, directory-handle-confined filesystem and
//! archive-extraction library for OMS (`oms-runtime` Host Capability Broker and
//! `oms-store` safe archive installer).
//!
//! All filesystem operations resolve strictly relative to an open [`ConfinedRoot`]
//! `OwnedFd` via Linux `openat2(2)` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
//! RESOLVE_NO_MAGICLINKS`), falling back to `O_NOFOLLOW` component-by-component
//! `openat(2)` traversal where `openat2(2)` is unavailable.
//!
//! [`WorkspaceBoundary`] is separate: it only checks that a path stays inside a
//! workspace, for tools that pass the path on instead of opening it here.
//!
//! `unsafe` code is denied across the entire crate except inside the minimal,
//! audited syscall wrapper module [`openat2`].

#![deny(unsafe_code)]

mod error;
mod extract;
mod openat2;
mod path;
mod root;
mod tar_archive;
mod workspace_root;

#[cfg(test)]
mod tests;

pub use error::FsSafeError;
pub use extract::{
    ArchiveLimits, ExtractLimits, ExtractReport, TarEntryMeta, extract_tar_gz_confined,
    inspect_tar_gz_entries_bounded,
};
pub use path::{
    CaseCollisionTracker, MAX_COMPONENT_BYTES, MAX_PATH_BYTES, MAX_PATH_DEPTH,
    RESERVED_METADATA_NAMES, RESERVED_METADATA_PREFIX, is_reserved_metadata_component,
    normalize_case_fold_key, validate_relative_path,
};
pub use root::{BoundedDirListing, BoundedRead, ConfinedRoot, DirEntryInfo, EntryKind};
pub use workspace_root::{
    ContainedPath, WorkspaceBoundary, WorkspacePathError, check_path_text, normalize_without_parent,
};
