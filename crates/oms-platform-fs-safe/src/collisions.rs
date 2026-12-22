//! Finds names in an archive that would mean the same file on some supported system.

use std::collections::{HashMap, hash_map::Entry};

use crate::{error::FsSafeError, names::name_key, path::validate_archive_path};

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
    /// A directory that has no entry of its own yet, only entries below it.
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

    /// Validates `rel` like [`validate_relative_path`](crate::validate_relative_path), also
    /// requires [portable names](crate::names::is_portable_name), and registers it as a unique file
    /// path. Rejects exact duplicates, case-folded collisions (including on parent directory
    /// components), and file/directory prefix conflicts.
    pub fn insert_path(&mut self, rel: &str) -> Result<Vec<String>, FsSafeError> {
        let components = validate_archive_path(rel)?;
        self.insert_file(&components)?;
        Ok(components)
    }

    /// Registers a validated regular-file path and its implied ancestor directories.
    pub fn insert_file(&mut self, components: &[String]) -> Result<(), FsSafeError> {
        self.insert(components, TrackedNodeKind::File)
    }

    /// Registers a validated explicit directory path and its implied ancestor
    /// directories.
    pub fn insert_dir(&mut self, components: &[String]) -> Result<(), FsSafeError> {
        self.insert(components, TrackedNodeKind::ExplicitDir)
    }

    fn insert(&mut self, components: &[String], kind: TrackedNodeKind) -> Result<(), FsSafeError> {
        if components.is_empty() {
            return Err(FsSafeError::InvalidPath {
                path: String::new(),
                reason: "path components must not be empty".to_owned(),
            });
        }
        for ancestor in (1..components.len()).filter_map(|depth| components.get(..depth)) {
            self.register(ancestor, TrackedNodeKind::ImplicitDir)?;
        }
        self.register(components, kind)
    }

    /// Registers one path without its ancestors.
    fn register(
        &mut self,
        components: &[String],
        kind: TrackedNodeKind,
    ) -> Result<(), FsSafeError> {
        use TrackedNodeKind::{ExplicitDir, File, ImplicitDir};

        let path = components.join("/");
        let mut node = match self.nodes.entry(normalize_case_fold_key(components)) {
            Entry::Vacant(vacant) => {
                vacant.insert(TrackedNode {
                    original: path,
                    kind,
                });
                return Ok(());
            }
            Entry::Occupied(occupied) => occupied,
        };
        let existing = node.get_mut();
        if existing.original != path {
            return Err(FsSafeError::CaseCollision {
                existing: existing.original.clone(),
                conflicting: path,
            });
        }
        match (existing.kind, kind) {
            (ImplicitDir | ExplicitDir, ImplicitDir) => Ok(()),
            // An archive may name a directory after the entries in it.
            (ImplicitDir, ExplicitDir) => {
                existing.kind = ExplicitDir;
                Ok(())
            }
            (File, File) | (ExplicitDir, ExplicitDir) => {
                Err(FsSafeError::DuplicateArchivePath { path })
            }
            (File, ImplicitDir | ExplicitDir) | (ImplicitDir | ExplicitDir, File) => {
                Err(FsSafeError::PathConflict {
                    existing: path.clone(),
                    conflicting: path,
                })
            }
        }
    }
}
