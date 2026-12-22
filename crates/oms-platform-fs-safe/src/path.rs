use std::collections::HashMap;

use crate::{
    error::FsSafeError,
    names::{
        has_windows_special_character, is_git_dir_name, is_portable_name, is_windows_device_name,
        name_key,
    },
};

/// Maximum UTF-8 byte length of any single path component.
pub const MAX_COMPONENT_BYTES: usize = 255;

/// Default maximum path component depth accepted by [`validate_relative_path`].
pub const MAX_PATH_DEPTH: usize = 64;

/// Default maximum overall relative path length accepted by [`validate_relative_path`].
pub const MAX_PATH_BYTES: usize = 4096;

/// Reserved host/store/VCS metadata component names rejected during archive
/// extraction (matched case-insensitively). Names that start with
/// [`RESERVED_METADATA_PREFIX`] are rejected too.
pub const RESERVED_METADATA_NAMES: &[&str] = &[".git", ".oms"];

/// Prefix of the reserved host metadata component names, such as `.oms-meta.json`
/// (matched case-insensitively).
pub const RESERVED_METADATA_PREFIX: &str = ".oms-";

/// Strictly validates a relative path according to OMS lexical containment rules.
///
/// Rejects:
/// - Empty paths
/// - NUL (`\0`) or ASCII control characters (`0x00..=0x1F`, `0x7F`)
/// - Leading or trailing `/` and consecutive `//`
/// - Backslashes (`\`) and UNC/drive prefixes (`C:`, `C:foo`, etc.)
/// - Current-directory (`.`) and parent-directory (`..`) components
/// - Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`,
///   `COM1`..`COM9`, `LPT1`..`LPT9`, with or without extensions)
/// - Components ending in trailing space or trailing dot (cross-platform hazard)
/// - On Windows: components with `:`, which starts a data stream name, or `< > " | ? *`
/// - Components longer than [`MAX_COMPONENT_BYTES`], depth > [`MAX_PATH_DEPTH`],
///   or total byte length > [`MAX_PATH_BYTES`]
pub fn validate_relative_path(rel: &str) -> Result<Vec<String>, FsSafeError> {
    if rel.is_empty() {
        return Err(FsSafeError::InvalidPath {
            path: rel.to_owned(),
            reason: "path must not be empty".to_owned(),
        });
    }
    if rel.len() > MAX_PATH_BYTES {
        return Err(FsSafeError::InvalidPath {
            path: rel.to_owned(),
            reason: format!("path exceeds maximum length of {MAX_PATH_BYTES} bytes"),
        });
    }
    if rel.as_bytes().contains(&0) {
        return Err(FsSafeError::InvalidPath {
            path: rel.replace('\0', "\\0"),
            reason: "path must not contain NUL bytes".to_owned(),
        });
    }
    if rel
        .as_bytes()
        .iter()
        .any(|&byte| byte < 0x20 || byte == 0x7f)
    {
        return Err(FsSafeError::InvalidPath {
            path: rel.to_owned(),
            reason: "path must not contain ASCII control characters".to_owned(),
        });
    }
    if rel.starts_with('/') {
        return Err(FsSafeError::AbsolutePathNotAllowed {
            path: rel.to_owned(),
        });
    }
    if rel.contains('\\') {
        return Err(FsSafeError::InvalidPath {
            path: rel.to_owned(),
            reason: "backslashes are not allowed in relative paths".to_owned(),
        });
    }
    if has_windows_drive_prefix(rel) {
        return Err(FsSafeError::AbsolutePathNotAllowed {
            path: rel.to_owned(),
        });
    }
    if rel.ends_with('/') {
        return Err(FsSafeError::InvalidPath {
            path: rel.to_owned(),
            reason: "trailing slash is not allowed".to_owned(),
        });
    }

    let mut components = Vec::new();
    for segment in rel.split('/') {
        if segment.is_empty() {
            return Err(FsSafeError::InvalidPath {
                path: rel.to_owned(),
                reason: "empty path component ('//') is not allowed".to_owned(),
            });
        }
        if segment == "." {
            return Err(FsSafeError::InvalidPath {
                path: rel.to_owned(),
                reason: "current-directory component '.' is not allowed".to_owned(),
            });
        }
        if segment == ".." {
            return Err(FsSafeError::PathTraversal {
                path: rel.to_owned(),
            });
        }
        if segment.len() > MAX_COMPONENT_BYTES {
            return Err(FsSafeError::InvalidPath {
                path: rel.to_owned(),
                reason: format!(
                    "component '{segment}' exceeds maximum length of {MAX_COMPONENT_BYTES} bytes"
                ),
            });
        }
        if segment.ends_with(' ') || segment.ends_with('.') {
            return Err(FsSafeError::InvalidPath {
                path: rel.to_owned(),
                reason: format!("component '{segment}' must not end with a trailing space or dot"),
            });
        }
        if is_windows_device_name(segment) {
            return Err(FsSafeError::InvalidPath {
                path: rel.to_owned(),
                reason: format!("component '{segment}' is a reserved device name"),
            });
        }
        if cfg!(windows) && has_windows_special_character(segment) {
            return Err(FsSafeError::InvalidPath {
                path: rel.to_owned(),
                reason: format!("component '{segment}' has a character that Windows reserves"),
            });
        }
        components.push(segment.to_owned());
    }

    if components.len() > MAX_PATH_DEPTH {
        return Err(FsSafeError::InvalidPath {
            path: rel.to_owned(),
            reason: format!("path depth exceeds maximum of {MAX_PATH_DEPTH}"),
        });
    }

    Ok(components)
}

/// Like [`validate_relative_path`], and every component must be a name that means the same file on
/// every system, so an archive is accepted or refused no matter where it is unpacked.
pub(crate) fn validate_archive_path(rel: &str) -> Result<Vec<String>, FsSafeError> {
    let components = validate_relative_path(rel)?;
    if let Some(name) = components.iter().find(|name| !is_portable_name(name)) {
        return Err(FsSafeError::InvalidPath {
            path: rel.to_owned(),
            reason: format!("component '{name}' is not a valid file name on every system"),
        });
    }
    Ok(components)
}

/// Returns `true` if `component` matches any entry in [`RESERVED_METADATA_NAMES`]
/// or starts with [`RESERVED_METADATA_PREFIX`], in any spelling that some file system accepts.
///
/// Refuses every name that `is_builtin_reserved_name` in `oms-store-kernel` refuses. That one
/// compares ASCII letters only.
#[must_use]
pub fn is_reserved_metadata_component(component: &str) -> bool {
    let key = name_key(component);
    RESERVED_METADATA_NAMES.contains(&key.as_str())
        || key.starts_with(RESERVED_METADATA_PREFIX)
        || is_git_dir_name(component)
}

/// Computes the lookup key of a validated component list: the [`name_key`] of every component,
/// joined by `/`, for collision detection in archive manifests.
#[must_use]
pub fn normalize_case_fold_key(components: &[String]) -> String {
    let mut out = String::new();
    for (idx, comp) in components.iter().enumerate() {
        if idx > 0 {
            out.push('/');
        }
        out.push_str(&name_key(comp));
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrackedNodeKind {
    File,
    ImplicitDir,
    ExplicitDir,
}

#[derive(Debug, Clone)]
struct TrackedNode {
    original: String,
    kind: TrackedNodeKind,
}

/// Case-fold duplicate and file/directory prefix collision detector for archive
/// manifests and extraction plans.
#[derive(Debug, Default, Clone)]
pub struct CaseCollisionTracker {
    nodes: HashMap<String, TrackedNode>,
}

impl CaseCollisionTracker {
    /// Creates an empty collision tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates `rel` like [`validate_relative_path`], also requires
    /// [portable names](crate::names::is_portable_name), and registers it as a unique file path, rejecting exact duplicates, case-folded collisions (including on
    /// parent directory components), and file/directory prefix conflicts.
    pub fn insert_path(&mut self, rel: &str) -> Result<Vec<String>, FsSafeError> {
        let components = validate_archive_path(rel)?;
        self.insert_file(&components)?;
        Ok(components)
    }

    /// Registers a validated regular-file path and its implied ancestor directories.
    pub fn insert_file(&mut self, components: &[String]) -> Result<(), FsSafeError> {
        let Some((_, ancestors)) = components.split_last() else {
            return Err(FsSafeError::InvalidPath {
                path: String::new(),
                reason: "path components must not be empty".to_owned(),
            });
        };
        self.register_ancestors(ancestors)?;

        let canonical = components.join("/");
        let folded = normalize_case_fold_key(components);
        if let Some(existing) = self.nodes.get(&folded) {
            if existing.original != canonical {
                return Err(FsSafeError::CaseCollision {
                    existing: existing.original.clone(),
                    conflicting: canonical,
                });
            }
            return match existing.kind {
                TrackedNodeKind::File => Err(FsSafeError::DuplicateArchivePath { path: canonical }),
                TrackedNodeKind::ImplicitDir | TrackedNodeKind::ExplicitDir => {
                    Err(FsSafeError::PathConflict {
                        existing: existing.original.clone(),
                        conflicting: canonical,
                    })
                }
            };
        }

        self.nodes.insert(
            folded,
            TrackedNode {
                original: canonical,
                kind: TrackedNodeKind::File,
            },
        );
        Ok(())
    }

    /// Registers a validated explicit directory path and its implied ancestor
    /// directories.
    pub fn insert_dir(&mut self, components: &[String]) -> Result<(), FsSafeError> {
        let Some((_, ancestors)) = components.split_last() else {
            return Err(FsSafeError::InvalidPath {
                path: String::new(),
                reason: "path components must not be empty".to_owned(),
            });
        };
        self.register_ancestors(ancestors)?;

        let canonical = components.join("/");
        let folded = normalize_case_fold_key(components);
        if let Some(existing) = self.nodes.get_mut(&folded) {
            if existing.original != canonical {
                return Err(FsSafeError::CaseCollision {
                    existing: existing.original.clone(),
                    conflicting: canonical,
                });
            }
            return match existing.kind {
                TrackedNodeKind::File => Err(FsSafeError::PathConflict {
                    existing: existing.original.clone(),
                    conflicting: canonical,
                }),
                TrackedNodeKind::ExplicitDir => {
                    Err(FsSafeError::DuplicateArchivePath { path: canonical })
                }
                TrackedNodeKind::ImplicitDir => {
                    // Archive emitted child before explicit parent dir with identical casing.
                    existing.kind = TrackedNodeKind::ExplicitDir;
                    Ok(())
                }
            };
        }

        self.nodes.insert(
            folded,
            TrackedNode {
                original: canonical,
                kind: TrackedNodeKind::ExplicitDir,
            },
        );
        Ok(())
    }

    fn register_ancestors(&mut self, ancestors: &[String]) -> Result<(), FsSafeError> {
        for depth in 1..=ancestors.len() {
            #[expect(
                clippy::indexing_slicing,
                reason = "the loop range keeps depth at or below ancestors.len()"
            )]
            let prefix = &ancestors[..depth];
            let canonical = prefix.join("/");
            let folded = normalize_case_fold_key(prefix);
            if let Some(existing) = self.nodes.get(&folded) {
                if existing.original != canonical {
                    return Err(FsSafeError::CaseCollision {
                        existing: existing.original.clone(),
                        conflicting: canonical,
                    });
                }
                if existing.kind == TrackedNodeKind::File {
                    return Err(FsSafeError::PathConflict {
                        existing: existing.original.clone(),
                        conflicting: canonical,
                    });
                }
            } else {
                self.nodes.insert(
                    folded,
                    TrackedNode {
                        original: canonical,
                        kind: TrackedNodeKind::ImplicitDir,
                    },
                );
            }
        }
        Ok(())
    }
}

fn has_windows_drive_prefix(rel: &str) -> bool {
    matches!(rel.as_bytes(), [drive, b':', ..] if drive.is_ascii_alphabetic())
}
