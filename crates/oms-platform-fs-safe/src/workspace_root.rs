//! Lexical and symlink containment of paths below a workspace directory.
//!
//! The checks look at the filesystem but open nothing, so a symlink that changes afterwards is not
//! noticed. Use [`ConfinedRoot`](crate::ConfinedRoot) to read files without that gap.

use std::{
    borrow::Cow,
    error::Error,
    fmt, fs, io,
    path::{Component, Path, PathBuf},
};

/// Why a workspace root or a path below it was rejected.
///
/// The `Display` text is the bare reason, without the rejected input.
#[derive(Debug)]
pub enum WorkspacePathError {
    /// The workspace root is not an absolute path.
    RootNotAbsolute { root: PathBuf },
    /// The path is empty or only whitespace.
    Empty,
    /// The path contains a NUL byte or a backslash.
    ForbiddenCharacter,
    /// The path starts with `~`.
    HomeDirectory,
    /// The path contains a `..` component.
    ParentTraversal,
    /// The normalized path is not below the workspace root.
    OutsideRoot { path: PathBuf, root: PathBuf },
    /// `path` exists and resolves to `target`, which is outside the workspace.
    SymlinkEscape { path: PathBuf, target: PathBuf },
    /// `path` exists but cannot be resolved, for example because it is a dangling symlink.
    Unresolvable {
        path: PathBuf,
        is_symlink: bool,
        source: io::Error,
    },
    /// The metadata of `path` could not be read.
    Inspection { path: PathBuf, source: io::Error },
}

impl fmt::Display for WorkspacePathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootNotAbsolute { root } => {
                write!(
                    f,
                    "workspace_root `{}` must be an absolute path",
                    root.display()
                )
            }
            Self::Empty => f.write_str("path must not be empty"),
            Self::ForbiddenCharacter => f.write_str("NUL byte or backslash is forbidden"),
            Self::HomeDirectory => f.write_str("home-directory tilde paths are outside workspace"),
            Self::ParentTraversal => f.write_str("parent directory traversal `..` is forbidden"),
            Self::OutsideRoot { path, root } => {
                write!(
                    f,
                    "resolved path `{}` is outside workspace root `{}`",
                    path.display(),
                    root.display()
                )
            }
            Self::SymlinkEscape { path, target } => {
                write!(
                    f,
                    "symlink escapes workspace root (`{}` -> `{}`)",
                    path.display(),
                    target.display()
                )
            }
            Self::Unresolvable {
                path,
                is_symlink,
                source,
            } => {
                let kind = if *is_symlink {
                    "dangling or unresolvable symlink"
                } else {
                    "failed canonicalizing path"
                };
                write!(f, "{kind} `{}`: {source}", path.display())
            }
            Self::Inspection { path, source } => {
                write!(f, "failed inspecting path `{}`: {source}", path.display())
            }
        }
    }
}

impl Error for WorkspacePathError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Unresolvable { source, .. } | Self::Inspection { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// A path that [`WorkspaceBoundary::resolve`] accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainedPath {
    /// Absolute path below the root as it was given to [`WorkspaceBoundary::new`], also if the
    /// input used the canonical spelling of the root.
    pub absolute: PathBuf,
    /// Path relative to the root, empty for the root itself.
    pub relative: PathBuf,
}

/// A workspace directory that paths must not leave, neither lexically nor through symlinks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceBoundary {
    lexical_root: PathBuf,
    canonical_root: Option<PathBuf>,
}

impl WorkspaceBoundary {
    /// Create a boundary for an absolute directory path. The directory may be created later.
    ///
    /// # Errors
    ///
    /// Returns [`WorkspacePathError::RootNotAbsolute`] or [`WorkspacePathError::ParentTraversal`].
    pub fn new(root: &Path) -> Result<Self, WorkspacePathError> {
        if !root.is_absolute() {
            return Err(WorkspacePathError::RootNotAbsolute {
                root: root.to_path_buf(),
            });
        }
        let lexical_root = normalize_without_parent(root)?;
        let canonical_root = fs::canonicalize(&lexical_root).ok();
        Ok(Self {
            lexical_root,
            canonical_root,
        })
    }

    /// Lexical absolute path of the workspace root.
    pub fn as_path(&self) -> &Path {
        &self.lexical_root
    }

    /// Canonical path of the workspace root, looked up again if the directory did not exist when
    /// the boundary was created. `None` if it still does not exist.
    pub fn canonical_root(&self) -> Option<Cow<'_, Path>> {
        match &self.canonical_root {
            Some(root) => Some(Cow::Borrowed(root.as_path())),
            None => fs::canonicalize(&self.lexical_root).ok().map(Cow::Owned),
        }
    }

    /// Resolve a relative or absolute path inside the workspace. The path does not have to exist.
    ///
    /// Input text from a model or a peer must pass [`check_path_text`] first.
    ///
    /// # Errors
    ///
    /// Rejects `..`, a path outside the root, and a path with an existing part that is a symlink
    /// out of the workspace or cannot be resolved. If the workspace directory does not exist, there
    /// are no symlinks to check.
    pub fn resolve(&self, path: &Path) -> Result<ContainedPath, WorkspacePathError> {
        let normalized = normalize_without_parent(path)?;
        let candidate = if path.is_absolute() {
            normalized
        } else {
            self.lexical_root.join(normalized)
        };

        let canonical_root = self.canonical_root();
        let canonical_root = canonical_root.as_deref();

        // `strip_prefix` compares whole path components.
        let (root, relative) = if let Ok(relative) = candidate.strip_prefix(&self.lexical_root) {
            (self.lexical_root.as_path(), relative)
        } else if let Some(found) =
            canonical_root.and_then(|root| Some((root, candidate.strip_prefix(root).ok()?)))
        {
            found
        } else {
            return Err(WorkspacePathError::OutsideRoot {
                path: candidate,
                root: self.lexical_root.clone(),
            });
        };

        if let Some(canonical_root) = canonical_root {
            verify_no_symlink_escape(&candidate, root, canonical_root)?;
        }

        Ok(ContainedPath {
            absolute: if relative.as_os_str().is_empty() {
                self.lexical_root.clone()
            } else {
                self.lexical_root.join(relative)
            },
            relative: relative.to_path_buf(),
        })
    }
}

/// Check path text before it is parsed as a path or a URI, and return it without surrounding
/// whitespace.
///
/// # Errors
///
/// Returns [`WorkspacePathError::Empty`], [`WorkspacePathError::ForbiddenCharacter`] or
/// [`WorkspacePathError::HomeDirectory`], checked in this order.
pub fn check_path_text(raw: &str) -> Result<&str, WorkspacePathError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(WorkspacePathError::Empty);
    }
    if trimmed.contains(['\0', '\\']) {
        return Err(WorkspacePathError::ForbiddenCharacter);
    }
    if trimmed.starts_with('~') {
        return Err(WorkspacePathError::HomeDirectory);
    }
    Ok(trimmed)
}

/// Remove `.` components and repeated slashes without looking at the filesystem.
///
/// # Errors
///
/// Returns [`WorkspacePathError::ParentTraversal`] if the path contains `..`.
pub fn normalize_without_parent(path: &Path) -> Result<PathBuf, WorkspacePathError> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::Normal(_) => normalized.push(component),
            Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                return Err(WorkspacePathError::ParentTraversal);
            }
        }
    }
    Ok(normalized)
}

/// Check every existing part of `candidate` below its root, from the full path upwards.
fn verify_no_symlink_escape(
    candidate: &Path,
    root: &Path,
    canonical_root: &Path,
) -> Result<(), WorkspacePathError> {
    for ancestor in candidate.ancestors() {
        if ancestor == root || ancestor == canonical_root {
            break;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) => {
                let target = fs::canonicalize(ancestor).map_err(|source| {
                    WorkspacePathError::Unresolvable {
                        path: ancestor.to_path_buf(),
                        is_symlink: metadata.file_type().is_symlink(),
                        source,
                    }
                })?;
                if !target.starts_with(canonical_root) {
                    return Err(WorkspacePathError::SymlinkEscape {
                        path: ancestor.to_path_buf(),
                        target,
                    });
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(WorkspacePathError::Inspection {
                    path: ancestor.to_path_buf(),
                    source,
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::tests::TempTestDir;

    #[test]
    fn path_text_is_checked_and_trimmed() {
        assert_eq!(check_path_text("  src/a.rs \n").unwrap(), "src/a.rs");
        assert!(matches!(
            check_path_text(" \t"),
            Err(WorkspacePathError::Empty)
        ));
        for raw in ["a\0b", "a\\b", "~\\a"] {
            assert!(matches!(
                check_path_text(raw),
                Err(WorkspacePathError::ForbiddenCharacter)
            ));
        }
        assert!(matches!(
            check_path_text("~/a"),
            Err(WorkspacePathError::HomeDirectory)
        ));
    }

    #[test]
    fn root_must_be_absolute_without_parent_components() {
        assert!(matches!(
            WorkspaceBoundary::new(Path::new("relative")),
            Err(WorkspacePathError::RootNotAbsolute { .. })
        ));
        assert!(matches!(
            WorkspaceBoundary::new(Path::new("/work/../etc")),
            Err(WorkspacePathError::ParentTraversal)
        ));
    }

    #[test]
    fn paths_inside_are_normalized_and_paths_outside_are_rejected() {
        let boundary = WorkspaceBoundary::new(Path::new("/oms-no-such-dir/work")).unwrap();

        for raw in ["./src//a.rs", "/oms-no-such-dir/work/./src/a.rs"] {
            let contained = boundary.resolve(Path::new(raw)).unwrap();
            assert_eq!(
                contained.absolute.to_str(),
                Some("/oms-no-such-dir/work/src/a.rs")
            );
            assert_eq!(contained.relative.to_str(), Some("src/a.rs"));
        }
        let root = boundary.resolve(Path::new(".")).unwrap();
        assert_eq!(root.absolute.to_str(), Some("/oms-no-such-dir/work"));
        assert_eq!(root.relative.to_str(), Some(""));

        assert!(matches!(
            boundary.resolve(Path::new("src/../../etc")),
            Err(WorkspacePathError::ParentTraversal)
        ));
        for raw in ["/etc/passwd", "/oms-no-such-dir/work-evil/a"] {
            assert!(matches!(
                boundary.resolve(Path::new(raw)),
                Err(WorkspacePathError::OutsideRoot { .. })
            ));
        }
    }

    #[test]
    fn symlinks_may_stay_inside_but_not_leave_or_dangle() {
        let dir = TempTestDir::new("workspace-symlinks");
        let base = fs::canonicalize(dir.path()).unwrap();
        let root = base.join("work");
        // Created before the directory exists, so the canonical root is looked up later.
        let boundary = WorkspaceBoundary::new(&root).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir(base.join("outside")).unwrap();
        symlink(root.join("src"), root.join("inside")).unwrap();
        symlink(base.join("outside"), root.join("escape")).unwrap();
        symlink(root.join("missing"), root.join("dangling")).unwrap();

        let contained = boundary.resolve(Path::new("inside/new.rs")).unwrap();
        assert_eq!(contained.absolute, root.join("inside/new.rs"));

        let error = boundary.resolve(Path::new("escape/new.rs")).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "symlink escapes workspace root (`{}` -> `{}`)",
                root.join("escape").display(),
                base.join("outside").display()
            )
        );
        assert!(matches!(
            boundary.resolve(Path::new("dangling")),
            Err(WorkspacePathError::Unresolvable {
                is_symlink: true,
                ..
            })
        ));
    }

    #[test]
    fn canonical_spelling_of_the_root_maps_to_the_lexical_one() {
        let dir = TempTestDir::new("workspace-alias");
        let base = fs::canonicalize(dir.path()).unwrap();
        let real = base.join("real");
        let alias = base.join("alias");
        fs::create_dir(&real).unwrap();
        symlink(&real, &alias).unwrap();

        let boundary = WorkspaceBoundary::new(&alias).unwrap();
        let contained = boundary.resolve(&real.join("a.rs")).unwrap();
        assert_eq!(contained.absolute, alias.join("a.rs"));
        assert_eq!(contained.relative, Path::new("a.rs"));
    }
}
