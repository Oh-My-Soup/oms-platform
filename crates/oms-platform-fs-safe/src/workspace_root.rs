//! Lexical and symlink containment of paths below a workspace directory.
//!
//! The checks look at the filesystem but open nothing, so a symlink that changes afterwards is not
//! noticed. Use [`ConfinedRoot`](crate::ConfinedRoot) to read files without that gap.

#[cfg(unix)]
use std::fs::canonicalize;
use std::{
    borrow::Cow,
    error::Error,
    fmt, fs, io,
    path::{Component, Path, PathBuf, Prefix},
};

#[cfg(windows)]
use oms_platform_user::canonicalize;

use crate::names::is_portable_name;

/// Why a workspace root or a path below it was rejected.
///
/// The `Display` text is the bare reason, without the rejected input.
#[derive(Debug)]
pub enum WorkspacePathError {
    /// The workspace root is not an absolute path.
    RootNotAbsolute { root: PathBuf },
    /// The path is empty or only whitespace.
    Empty,
    /// The path contains a NUL byte, or a backslash on a system where `/` is the only separator.
    ForbiddenCharacter,
    /// The path starts with `~`.
    HomeDirectory,
    /// The path contains a `..` component.
    ParentTraversal,
    /// A Windows path that does not start with a drive and a separator: a network or device path,
    /// or one relative to the current directory of a drive such as `C:src`.
    UnsupportedPrefix { path: PathBuf },
    /// A name that Windows does not take literally: with a data stream (`a.txt:b`), of a device
    /// (`NUL`), or with a trailing dot or space.
    ForbiddenName { name: String },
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
            Self::UnsupportedPrefix { path } => {
                write!(
                    f,
                    "path `{}` must be relative or start with a drive such as `C:\\`",
                    path.display()
                )
            }
            Self::ForbiddenName { name } => {
                write!(f, "`{name}` is not a plain file name on Windows")
            }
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
    /// Returns [`WorkspacePathError::RootNotAbsolute`] or an error of [`normalize_without_parent`].
    pub fn new(root: &Path) -> Result<Self, WorkspacePathError> {
        if !root.is_absolute() {
            return Err(WorkspacePathError::RootNotAbsolute {
                root: root.to_path_buf(),
            });
        }
        let lexical_root = normalize_without_parent(root)?;
        let canonical_root = canonicalize(&lexical_root).ok();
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
    /// the boundary was created. `None` if it still does not exist. On Windows it has no `\\?\`
    /// prefix.
    pub fn canonical_root(&self) -> Option<Cow<'_, Path>> {
        self.find_canonical_root().ok().flatten()
    }

    /// Like [`Self::canonical_root`], but only a missing directory gives `None`. After any other
    /// error the symlinks below the root cannot be checked, so the caller must refuse the path.
    fn find_canonical_root(&self) -> Result<Option<Cow<'_, Path>>, WorkspacePathError> {
        if let Some(root) = &self.canonical_root {
            return Ok(Some(Cow::Borrowed(root)));
        }
        match canonicalize(&self.lexical_root) {
            Ok(root) => Ok(Some(Cow::Owned(root))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(WorkspacePathError::Unresolvable {
                path: self.lexical_root.clone(),
                is_symlink: self.lexical_root.is_symlink(),
                source,
            }),
        }
    }

    /// Resolve a relative or absolute path inside the workspace. The path does not have to exist.
    ///
    /// Input text from a model or a peer must pass [`check_path_text`] first.
    ///
    /// # Errors
    ///
    /// Rejects what [`normalize_without_parent`] rejects, a path outside the root, and a path with
    /// an existing part that is a symlink out of the workspace or cannot be resolved. If the
    /// workspace directory does not exist, there are no symlinks to check. If it cannot be resolved
    /// for another reason, every path is rejected.
    pub fn resolve(&self, path: &Path) -> Result<ContainedPath, WorkspacePathError> {
        let canonical_root = self.find_canonical_root()?;
        let canonical_root = canonical_root.as_deref();
        let (root, relative) = self.locate(path, canonical_root)?;

        if let Some(canonical_root) = canonical_root {
            verify_no_symlink_escape(&root.join(&relative), root, canonical_root)?;
        }

        Ok(ContainedPath {
            absolute: if relative.as_os_str().is_empty() {
                self.lexical_root.clone()
            } else {
                self.lexical_root.join(&relative)
            },
            relative,
        })
    }

    /// The path relative to the workspace, empty for the workspace itself, without a check for
    /// symlinks. [`Self::resolve`] must still check it before the path is used.
    ///
    /// # Errors
    ///
    /// Rejects what [`normalize_without_parent`] rejects, and a path outside the root.
    pub fn relative_without_io(&self, path: &Path) -> Result<PathBuf, WorkspacePathError> {
        self.locate(path, self.canonical_root().as_deref())
            .map(|(_, relative)| relative)
    }

    /// The spelling of the root that `path` uses, and the path relative to it.
    fn locate<'a>(
        &'a self,
        path: &Path,
        canonical_root: Option<&'a Path>,
    ) -> Result<(&'a Path, PathBuf), WorkspacePathError> {
        let normalized = normalize_without_parent(path)?;
        // On Windows `\\src` is relative, but joining it leaves the workspace.
        let candidate = if path.is_absolute() {
            normalized
        } else {
            self.lexical_root.join(normalized)
        };
        for root in [Some(self.lexical_root.as_path()), canonical_root]
            .into_iter()
            .flatten()
        {
            if let Some(relative) = below(&candidate, root) {
                return Ok((root, relative.to_path_buf()));
            }
        }
        Err(WorkspacePathError::OutsideRoot {
            path: candidate,
            root: self.lexical_root.clone(),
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
    if trimmed.contains('\0') || (!cfg!(windows) && trimmed.contains('\\')) {
        return Err(WorkspacePathError::ForbiddenCharacter);
    }
    if trimmed.starts_with('~') {
        return Err(WorkspacePathError::HomeDirectory);
    }
    Ok(trimmed)
}

/// Remove `.` components and repeated separators without looking at the filesystem.
///
/// A Windows drive path loses its `\\?\` prefix.
///
/// # Errors
///
/// Returns [`WorkspacePathError::ParentTraversal`] if the path contains `..`. On Windows also
/// [`WorkspacePathError::UnsupportedPrefix`] and [`WorkspacePathError::ForbiddenName`].
pub fn normalize_without_parent(path: &Path) -> Result<PathBuf, WorkspacePathError> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(name)
                if cfg!(windows) && !name.to_str().is_some_and(is_portable_name) =>
            {
                return Err(WorkspacePathError::ForbiddenName {
                    name: name.to_string_lossy().into_owned(),
                });
            }
            Component::RootDir | Component::Normal(_) => normalized.push(component),
            Component::CurDir => {}
            Component::ParentDir => return Err(WorkspacePathError::ParentTraversal),
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) if path.has_root() => {
                    let letter = char::from(letter.to_ascii_uppercase());
                    normalized.push(format!("{letter}:\\"));
                }
                _ => {
                    return Err(WorkspacePathError::UnsupportedPrefix {
                        path: path.to_path_buf(),
                    });
                }
            },
        }
    }
    Ok(normalized)
}

/// The path as text with `/` between the names on every system. `None` if it is not valid Unicode.
pub fn slash_text(path: &Path) -> Option<String> {
    let text = path.to_str()?;
    Some(if cfg!(windows) {
        text.replace('\\', "/")
    } else {
        text.to_owned()
    })
}

/// The part of `path` below `root`, compared by whole components.
///
/// Windows drives ignore case, so a root in another case is the same directory. The caller joins
/// the result to `root` and checks where that leads.
fn below<'a>(path: &'a Path, root: &Path) -> Option<&'a Path> {
    let mut components = path.components();
    for expected in root.components() {
        let found = components.next()?;
        let is_same = found == expected
            || (cfg!(windows) && found.as_os_str().eq_ignore_ascii_case(expected.as_os_str()));
        if !is_same {
            return None;
        }
    }
    Some(components.as_path())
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
                let target =
                    canonicalize(ancestor).map_err(|source| WorkspacePathError::Unresolvable {
                        path: ancestor.to_path_buf(),
                        is_symlink: metadata.file_type().is_symlink(),
                        source,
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
    use super::*;
    use crate::tests::{TempTestDir, link_dir};

    /// An absolute path on this system.
    fn absolute(path: &str) -> PathBuf {
        PathBuf::from(if cfg!(windows) {
            format!("C:{}", path.replace('/', "\\"))
        } else {
            path.to_owned()
        })
    }

    #[test]
    fn path_text_is_checked_and_trimmed() {
        assert_eq!(check_path_text("  src/a.rs \n").unwrap(), "src/a.rs");
        assert!(matches!(
            check_path_text(" \t"),
            Err(WorkspacePathError::Empty)
        ));
        assert!(matches!(
            check_path_text("a\0b"),
            Err(WorkspacePathError::ForbiddenCharacter)
        ));
        for raw in ["a\\b", "~\\a"] {
            let checked = check_path_text(raw);
            if cfg!(unix) {
                assert!(matches!(
                    checked,
                    Err(WorkspacePathError::ForbiddenCharacter)
                ));
            } else {
                assert_eq!(checked.is_ok(), raw.starts_with('a'));
            }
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
            WorkspaceBoundary::new(&absolute("/work/../etc")),
            Err(WorkspacePathError::ParentTraversal)
        ));
    }

    #[test]
    fn paths_inside_are_normalized_and_paths_outside_are_rejected() {
        let boundary = WorkspaceBoundary::new(&absolute("/oms-no-such-dir/work")).unwrap();

        for raw in [
            PathBuf::from("./src//a.rs"),
            absolute("/oms-no-such-dir/work/./src/a.rs"),
        ] {
            let contained = boundary.resolve(&raw).unwrap();
            assert_eq!(
                contained.absolute.as_os_str(),
                absolute("/oms-no-such-dir/work/src/a.rs").as_os_str()
            );
            assert_eq!(slash_text(&contained.relative).unwrap(), "src/a.rs");
            assert_eq!(
                boundary.relative_without_io(&raw).unwrap(),
                contained.relative
            );
        }
        let root = boundary.resolve(Path::new(".")).unwrap();
        assert_eq!(
            root.absolute.as_os_str(),
            absolute("/oms-no-such-dir/work").as_os_str()
        );
        assert_eq!(root.relative.to_str(), Some(""));

        assert!(matches!(
            boundary.resolve(Path::new("src/../../etc")),
            Err(WorkspacePathError::ParentTraversal)
        ));
        for raw in [
            absolute("/etc/passwd"),
            absolute("/oms-no-such-dir/work-evil/a"),
            PathBuf::from("/etc/passwd"),
        ] {
            assert!(matches!(
                boundary.resolve(&raw),
                Err(WorkspacePathError::OutsideRoot { .. })
            ));
        }
    }

    #[test]
    fn symlinks_may_stay_inside_but_not_leave_or_dangle() {
        let dir = TempTestDir::new("workspace-symlinks");
        let base = canonicalize(dir.path()).unwrap();
        let root = base.join("work");
        // Created before the directory exists, so the canonical root is looked up later.
        let boundary = WorkspaceBoundary::new(&root).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir(base.join("outside")).unwrap();
        if !link_dir(&root.join("src"), &root.join("inside")) {
            return;
        }
        assert!(link_dir(&base.join("outside"), &root.join("escape")));
        assert!(link_dir(&root.join("missing"), &root.join("dangling")));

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
    fn nothing_is_resolved_below_a_root_that_cannot_be_checked() {
        let dir = TempTestDir::new("workspace-loop");
        let root = canonicalize(dir.path()).unwrap().join("work");
        let boundary = WorkspaceBoundary::new(&root).unwrap();
        // A missing workspace has no symlinks, so its paths are accepted.
        boundary.resolve(Path::new("a.rs")).unwrap();
        // A link to itself exists, but does not lead to a directory.
        if !link_dir(&root, &root) {
            return;
        }
        let refused = boundary.resolve(Path::new("a.rs"));
        assert!(
            matches!(
                refused,
                Err(WorkspacePathError::Unresolvable {
                    is_symlink: true,
                    ..
                })
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn canonical_spelling_of_the_root_maps_to_the_lexical_one() {
        let dir = TempTestDir::new("workspace-alias");
        let base = canonicalize(dir.path()).unwrap();
        let real = base.join("real");
        let alias = base.join("alias");
        fs::create_dir(&real).unwrap();
        if !link_dir(&real, &alias) {
            return;
        }

        let boundary = WorkspaceBoundary::new(&alias).unwrap();
        let contained = boundary.resolve(&real.join("a.rs")).unwrap();
        assert_eq!(contained.absolute, alias.join("a.rs"));
        assert_eq!(contained.relative, Path::new("a.rs"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_drives_ignore_case_and_other_path_forms_are_refused() {
        let boundary = WorkspaceBoundary::new(Path::new(r"\\?\c:\oms-no-such-dir\Work")).unwrap();
        assert_eq!(boundary.as_path().as_os_str(), r"C:\oms-no-such-dir\Work");
        for raw in [
            r"C:\oms-no-such-dir\Work\src\a.rs",
            r"c:/OMS-no-such-dir/work/src/a.rs",
            r"\\?\C:\oms-no-such-dir\Work\src\a.rs",
            r"src\a.rs",
        ] {
            let contained = boundary.resolve(Path::new(raw)).unwrap();
            assert_eq!(
                contained.absolute.as_os_str(),
                r"C:\oms-no-such-dir\Work\src\a.rs",
                "{raw}"
            );
        }
        for raw in [
            r"C:src\a.rs",
            r"\\server\share\a.rs",
            r"\\?\UNC\server\share\a.rs",
            r"\\.\C:\oms-no-such-dir\Work\a.rs",
            r"\\?\GLOBALROOT\a.rs",
        ] {
            assert!(
                matches!(
                    boundary.resolve(Path::new(raw)),
                    Err(WorkspacePathError::UnsupportedPrefix { .. })
                ),
                "{raw}"
            );
        }
        for raw in [
            r"src\a.rs:hidden",
            "NUL",
            r"src.\a.rs",
            "a.rs ",
            "a.rs::$DATA",
        ] {
            assert!(
                matches!(
                    boundary.resolve(Path::new(raw)),
                    Err(WorkspacePathError::ForbiddenName { .. })
                ),
                "{raw}"
            );
        }
    }
}
