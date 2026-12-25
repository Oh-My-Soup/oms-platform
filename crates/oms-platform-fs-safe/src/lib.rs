//! Instance-scoped, race-resistant, directory-handle-confined filesystem and
//! archive-extraction library for OMS (`oms-runtime` Host Capability Broker and
//! `oms-store` safe archive installer).
//!
//! All filesystem operations resolve strictly relative to an open [`ConfinedRoot`], one name at a
//! time and without following links, on Linux, macOS and Windows.
//!
//! [`WorkspaceBoundary`] is separate: it only checks that a path stays inside a
//! workspace, for tools that pass the path on instead of opening it here.
//!
//! [`names`] says which names mean the same file on some system.
//!
//! `unsafe` code is denied across the crate except inside the system modules below `handle`.

#![deny(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

mod collisions;
mod error;
mod extract;
mod gzip_stream;
mod handle;
pub mod names;
mod path;
mod root;
mod tar_archive;
pub mod walk;
mod workspace_root;

#[cfg(test)]
mod tests;

pub use collisions::{CaseCollisionTracker, normalize_case_fold_key};
pub use error::FsSafeError;
pub use extract::{
    ArchiveLimits, ExtractLimits, ExtractReport, TarEntryMeta, extract_tar_gz_confined,
    inspect_tar_gz_entries_bounded,
};
pub use path::{
    MAX_COMPONENT_BYTES, MAX_PATH_BYTES, MAX_PATH_DEPTH, RESERVED_METADATA_NAMES,
    RESERVED_METADATA_PREFIX, is_reserved_metadata_component, validate_relative_path,
};
pub use root::{BoundedDirListing, BoundedRead, ConfinedRoot, DirEntryInfo, EntryKind};
pub use walk::{
    DEFAULT_WALK_MAX_DEPTH, DEFAULT_WALK_MAX_ENTRIES, MAX_GLOB_MATCH_STEPS, MAX_WALK_PROBLEMS,
    SafeDir, WalkConfig, WalkEntry, WalkLimitReason, WalkProblem, WalkProblemReason, WalkReport,
    glob_match, walk_confined, walk_confined_from,
};
pub use workspace_root::{
    ContainedPath, WorkspaceBoundary, WorkspacePathError, check_path_text,
    normalize_without_parent, slash_text,
};
