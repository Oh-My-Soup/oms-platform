use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

use crate::{
    error::FsSafeError,
    handle::DirHandle,
    path::{is_reserved_metadata_component, validate_relative_path},
};

static ATOMIC_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempFileCleanupGuard<'a> {
    dir: &'a DirHandle,
    name: String,
    armed: bool,
}

impl<'a> TempFileCleanupGuard<'a> {
    const fn new(dir: &'a DirHandle, name: String) -> Self {
        Self {
            dir,
            name,
            armed: true,
        }
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileCleanupGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort temporary file cleanup on drop"
            )]
            let _ = self.dir.remove(&self.name, false);
        }
    }
}

/// Result of a bounded regular-file read beneath a [`ConfinedRoot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedRead {
    /// Bytes read from the file (`bytes.len() <= max_bytes`).
    pub bytes: Vec<u8>,
    /// File size at open time.
    pub total_size_bytes: u64,
    /// `true` if the file contained more than `max_bytes` bytes (verified by
    /// reading at most `max_bytes + 1` bytes).
    pub truncated: bool,
}

/// Filesystem entry kind classified without dereferencing symlinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

/// Metadata for a single entry returned by directory listing or `stat_entry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntryInfo {
    /// Single component name relative to the listed directory.
    pub name: String,
    /// Entry classification of the entry itself, not of the target of a link.
    pub kind: EntryKind,
    /// File size in bytes when `kind == EntryKind::File`, otherwise `None`.
    pub size_bytes: Option<u64>,
}

/// Bounded directory listing result including whether additional entries existed
/// beyond `max_entries`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedDirListing {
    pub entries: Vec<DirEntryInfo>,
    pub truncated: bool,
}

/// An open directory that confines all relative file operations beneath it.
///
/// Every path is resolved one name at a time, relative to the open parent directory, and no link
/// is followed:
///
/// - Linux: `openat2(2)` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, or
///   `openat(2)` with `O_NOFOLLOW` on kernels without it.
/// - macOS: `openat(2)` with `O_NOFOLLOW`.
/// - Windows: `NtCreateFile` relative to the parent handle. Symlinks, junctions and other reparse
///   points that stand for another file are refused, and so is a name that is only an alias, such
///   as the short name `SECRET~1`. Files that a cloud provider keeps online are opened normally.
#[derive(Debug)]
pub struct ConfinedRoot {
    directory: DirHandle,
}

impl ConfinedRoot {
    /// Opens `root_dir` as a confined directory.
    ///
    /// Rejects non-directories and links at `root_dir` itself.
    pub fn open(root_dir: &Path) -> Result<Self, FsSafeError> {
        Ok(Self {
            directory: DirHandle::open_root(root_dir)?,
        })
    }

    /// Test-only constructor forcing the `O_NOFOLLOW` `openat(2)` fallback path
    /// so security tests exercise both `openat2` and fallback traversal on Linux.
    #[cfg(all(test, unix))]
    pub(crate) fn open_with_fallback(root_dir: &Path) -> Result<Self, FsSafeError> {
        Ok(Self {
            directory: DirHandle::open_root_with_fallback(root_dir)?,
        })
    }

    pub(crate) fn directory(&self) -> &DirHandle {
        &self.directory
    }

    /// Opens a regular file at `rel` strictly beneath this root in read-only mode.
    ///
    /// Verifies lexical path containment, resolves every component without following links or
    /// escaping the root, never blocks on a FIFO, and verifies on the opened handle that it is a
    /// regular file.
    pub fn open_file_readonly(&self, rel: &str) -> Result<File, FsSafeError> {
        let (file, _) = self.open_file_readonly_with_stat(rel)?;
        Ok(file)
    }

    /// Reads at most `max_bytes` from the regular file at `rel` beneath this root.
    ///
    /// Reads at most `max_bytes + 1` bytes so [`BoundedRead::truncated`] accurately
    /// reports whether additional data remained without loading oversized files
    /// into memory.
    pub fn read_file_bounded(
        &self,
        rel: &str,
        max_bytes: usize,
    ) -> Result<BoundedRead, FsSafeError> {
        let (file, total_size_bytes) = self.open_file_readonly_with_stat(rel)?;
        let read_cap = (max_bytes as u64).saturating_add(1);
        let initial_cap = usize::try_from(total_size_bytes.min(max_bytes as u64))
            .unwrap_or(0)
            .min(64 * 1024);
        let mut bytes = Vec::with_capacity(initial_cap);

        file.take(read_cap)
            .read_to_end(&mut bytes)
            .map_err(|source| FsSafeError::Io {
                context: format!("read '{rel}'"),
                source,
            })?;

        let truncated = bytes.len() > max_bytes;
        if truncated {
            bytes.truncate(max_bytes);
        }

        Ok(BoundedRead {
            bytes,
            total_size_bytes,
            truncated,
        })
    }

    /// Lists up to `max_entries` entries of directory `rel` relative to this root.
    ///
    /// Passing `""` lists the confined root directory itself; any non-empty `rel`
    /// must satisfy [`validate_relative_path`]. Entries are sorted by name and
    /// links are reported as such.
    pub fn list_dir_bounded(
        &self,
        rel: &str,
        max_entries: usize,
    ) -> Result<Vec<DirEntryInfo>, FsSafeError> {
        self.list_dir_page_bounded(rel, max_entries)
            .map(|page| page.entries)
    }

    /// Lists up to `max_entries` entries of directory `rel`, also reporting
    /// whether the directory contained additional entries beyond `max_entries`.
    pub fn list_dir_page_bounded(
        &self,
        rel: &str,
        max_entries: usize,
    ) -> Result<BoundedDirListing, FsSafeError> {
        let directory = if rel.is_empty() {
            self.directory.reopen("")?
        } else {
            let components = validate_relative_path(rel)?;
            self.traverse_dirs(&components, rel)?
        };

        let (entries, truncated) = directory.into_entries(max_entries, rel)?;
        Ok(BoundedDirListing { entries, truncated })
    }

    /// Inspects metadata for a single path `rel` beneath this root without
    /// following symlinks at any component (including the leaf).
    pub fn stat_entry(&self, rel: &str) -> Result<DirEntryInfo, FsSafeError> {
        let (parent, leaf) = self.open_parent(rel)?;
        let stat = parent
            .as_ref()
            .unwrap_or(&self.directory)
            .stat(&leaf, rel)?;
        Ok(DirEntryInfo {
            name: leaf,
            kind: stat.kind,
            size_bytes: (stat.kind == EntryKind::File).then_some(stat.size_bytes),
        })
    }

    /// Names of the alternate data streams of the file or directory `rel`, without the default
    /// stream `::$DATA`. `""` is the root itself.
    ///
    /// Only Windows has them. A listing does not show them, so code that checks a whole directory
    /// tree must ask for every entry.
    pub fn alternate_streams(&self, rel: &str) -> Result<Vec<String>, FsSafeError> {
        if rel.is_empty() {
            return self.directory.alternate_streams(None, rel);
        }
        let (parent, leaf) = self.open_parent(rel)?;
        parent
            .as_ref()
            .unwrap_or(&self.directory)
            .alternate_streams(Some(&leaf), rel)
    }

    /// Atomically writes `content` to a regular file at `rel` strictly beneath this root.
    ///
    /// Works identically across Linux, macOS, and Windows:
    /// - Lexically validates `rel` and rejects reserved metadata components (`.git`, `.oms`, `.oms-*`).
    /// - Resolves (and optionally creates when `create_parents` is `true`) parent directories one
    ///   component at a time relative to the held [`DirHandle`] without following links.
    /// - Rejects symlinks, directories, FIFOs, and special files at `rel`.
    /// - Writes to a freshly created exclusive sibling temporary file, calls `sync_all()`,
    ///   preserves regular Unix permission bits (`mode & 0o777`) when overwriting an existing file,
    ///   and atomically renames it into place. Unlinks the temporary file on any prior error.
    pub fn write_file_atomic(
        &self,
        rel: &str,
        content: &[u8],
        create_parents: bool,
        overwrite: bool,
    ) -> Result<(), FsSafeError> {
        let components = validate_relative_path(rel)?;
        reject_reserved_components(&components, rel)?;
        let (leaf, parents) = components.split_last().ok_or_else(|| empty_path(rel))?;

        let parent_dir = if parents.is_empty() {
            None
        } else {
            Some(self.traverse_or_create_dirs(parents, rel, create_parents)?)
        };
        let parent_ref = parent_dir.as_ref().unwrap_or(&self.directory);

        let existing_unix_mode = match parent_ref.stat(leaf, rel) {
            Ok(existing) => {
                if existing.kind == EntryKind::Symlink {
                    return Err(FsSafeError::SymlinkBlocked {
                        path: rel.to_owned(),
                    });
                }
                if existing.kind != EntryKind::File {
                    return Err(FsSafeError::NotARegularFile {
                        path: rel.to_owned(),
                        kind: existing.kind_label.to_owned(),
                    });
                }
                if !overwrite {
                    return Err(FsSafeError::AlreadyExists {
                        path: rel.to_owned(),
                    });
                }
                existing.unix_mode
            }
            Err(FsSafeError::NotFound { .. }) => None,
            Err(other) => return Err(other),
        };

        let pid = std::process::id();
        let mut created: Option<(String, File)> = None;
        for _ in 0..32 {
            let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            // Must not start with `.oms-` (reserved host metadata prefix).
            let tmp_name = format!(".tmp-write-{pid}-{seq}.part");
            match parent_ref.create_temp_file_for_write(&tmp_name, existing_unix_mode, rel) {
                Ok(file) => {
                    created = Some((tmp_name, file));
                    break;
                }
                Err(FsSafeError::AlreadyExists { .. }) => {}
                Err(other) => return Err(other),
            }
        }
        let (tmp_name, mut tmp_file) = created.ok_or_else(|| FsSafeError::Io {
            context: format!("allocate temporary file for '{rel}'"),
            source: std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "exhausted temporary filename attempts",
            ),
        })?;

        let mut cleanup = TempFileCleanupGuard::new(parent_ref, tmp_name.clone());
        tmp_file
            .write_all(content)
            .map_err(|source| FsSafeError::Io {
                context: format!("write temporary file for '{rel}'"),
                source,
            })?;
        tmp_file.sync_all().map_err(|source| FsSafeError::Io {
            context: format!("sync temporary file for '{rel}'"),
            source,
        })?;
        drop(tmp_file);

        parent_ref.rename_entry(&tmp_name, parent_ref, leaf, overwrite, rel, rel)?;
        cleanup.disarm();
        parent_ref.sync_dir_best_effort();
        Ok(())
    }

    /// Removes a regular file at `rel` strictly beneath this root.
    ///
    /// Rejects symlinks, directories, special files, and reserved metadata paths.
    pub fn remove_file(&self, rel: &str) -> Result<(), FsSafeError> {
        let components = validate_relative_path(rel)?;
        reject_reserved_components(&components, rel)?;
        let (leaf, parents) = components.split_last().ok_or_else(|| empty_path(rel))?;

        let parent_dir = if parents.is_empty() {
            None
        } else {
            Some(self.traverse_dirs(parents, rel)?)
        };
        let parent_ref = parent_dir.as_ref().unwrap_or(&self.directory);

        let existing = parent_ref.stat(leaf, rel)?;
        if existing.kind == EntryKind::Symlink {
            return Err(FsSafeError::SymlinkBlocked {
                path: rel.to_owned(),
            });
        }
        if existing.kind != EntryKind::File {
            return Err(FsSafeError::NotARegularFile {
                path: rel.to_owned(),
                kind: existing.kind_label.to_owned(),
            });
        }

        parent_ref.remove_file_checked(leaf, rel)?;
        parent_ref.sync_dir_best_effort();
        Ok(())
    }

    /// Atomically renames/moves a regular file from `from_rel` to `to_rel` strictly beneath this
    /// root.
    ///
    /// Rejects symlinks, directories, special files, and reserved metadata paths at both source
    /// and destination. When `overwrite` is `false`, fails with [`FsSafeError::AlreadyExists`] if
    /// `to_rel` exists.
    pub fn rename_file(
        &self,
        from_rel: &str,
        to_rel: &str,
        create_parents: bool,
        overwrite: bool,
    ) -> Result<(), FsSafeError> {
        let from_components = validate_relative_path(from_rel)?;
        let to_components = validate_relative_path(to_rel)?;
        reject_reserved_components(&from_components, from_rel)?;
        reject_reserved_components(&to_components, to_rel)?;

        let (from_leaf, from_parents) = from_components
            .split_last()
            .ok_or_else(|| empty_path(from_rel))?;
        let (to_leaf, to_parents) = to_components
            .split_last()
            .ok_or_else(|| empty_path(to_rel))?;

        let from_parent_dir = if from_parents.is_empty() {
            None
        } else {
            Some(self.traverse_dirs(from_parents, from_rel)?)
        };
        let from_parent_ref = from_parent_dir.as_ref().unwrap_or(&self.directory);

        let src_stat = from_parent_ref.stat(from_leaf, from_rel)?;
        if src_stat.kind == EntryKind::Symlink {
            return Err(FsSafeError::SymlinkBlocked {
                path: from_rel.to_owned(),
            });
        }
        if src_stat.kind != EntryKind::File {
            return Err(FsSafeError::NotARegularFile {
                path: from_rel.to_owned(),
                kind: src_stat.kind_label.to_owned(),
            });
        }

        if from_components == to_components {
            return Ok(());
        }

        let to_parent_dir = if to_parents.is_empty() {
            None
        } else {
            Some(self.traverse_or_create_dirs(to_parents, to_rel, create_parents)?)
        };
        let to_parent_ref = to_parent_dir.as_ref().unwrap_or(&self.directory);

        match to_parent_ref.stat(to_leaf, to_rel) {
            Ok(dst_stat) => {
                if dst_stat.kind == EntryKind::Symlink {
                    return Err(FsSafeError::SymlinkBlocked {
                        path: to_rel.to_owned(),
                    });
                }
                if dst_stat.kind != EntryKind::File {
                    return Err(FsSafeError::NotARegularFile {
                        path: to_rel.to_owned(),
                        kind: dst_stat.kind_label.to_owned(),
                    });
                }
                if !overwrite {
                    return Err(FsSafeError::AlreadyExists {
                        path: to_rel.to_owned(),
                    });
                }
            }
            Err(FsSafeError::NotFound { .. }) => {}
            Err(other) => return Err(other),
        }

        from_parent_ref.rename_entry(
            from_leaf,
            to_parent_ref,
            to_leaf,
            overwrite,
            from_rel,
            to_rel,
        )?;
        to_parent_ref.sync_dir_best_effort();
        from_parent_ref.sync_dir_best_effort();
        Ok(())
    }

    fn open_file_readonly_with_stat(&self, rel: &str) -> Result<(File, u64), FsSafeError> {
        let (parent, leaf) = self.open_parent(rel)?;
        parent
            .as_ref()
            .unwrap_or(&self.directory)
            .open_file(&leaf, rel)
    }

    /// The opened parent directory of `rel`, `None` for the root, and the last name of `rel`.
    fn open_parent(&self, rel: &str) -> Result<(Option<DirHandle>, String), FsSafeError> {
        let mut components = validate_relative_path(rel)?;
        let leaf = components.pop().ok_or_else(|| empty_path(rel))?;
        let parent = if components.is_empty() {
            None
        } else {
            Some(self.traverse_dirs(&components, rel)?)
        };
        Ok((parent, leaf))
    }

    fn traverse_dirs(
        &self,
        components: &[String],
        full_path: &str,
    ) -> Result<DirHandle, FsSafeError> {
        let mut current: Option<DirHandle> = None;
        for component in components {
            let parent = current.as_ref().unwrap_or(&self.directory);
            current = Some(parent.open_dir(component, full_path)?);
        }
        current.ok_or_else(|| empty_path(full_path))
    }

    fn traverse_or_create_dirs(
        &self,
        components: &[String],
        full_path: &str,
        create_parents: bool,
    ) -> Result<DirHandle, FsSafeError> {
        if !create_parents {
            return self.traverse_dirs(components, full_path);
        }
        let mut current: Option<DirHandle> = None;
        for component in components {
            let parent = current.as_ref().unwrap_or(&self.directory);
            let next = match parent.open_dir(component, full_path) {
                Ok(dir) => dir,
                Err(FsSafeError::NotFound { .. }) => {
                    match parent.create_dir_workspace(component, full_path) {
                        Ok(dir) => dir,
                        Err(FsSafeError::AlreadyExists { .. }) => {
                            parent.open_dir(component, full_path)?
                        }
                        Err(other) => return Err(other),
                    }
                }
                Err(other) => return Err(other),
            };
            current = Some(next);
        }
        current.ok_or_else(|| empty_path(full_path))
    }
}

fn reject_reserved_components(components: &[String], full_path: &str) -> Result<(), FsSafeError> {
    for component in components {
        if is_reserved_metadata_component(component) {
            return Err(FsSafeError::ReservedMetadataPath {
                path: full_path.to_owned(),
            });
        }
    }
    Ok(())
}

fn empty_path(path: &str) -> FsSafeError {
    FsSafeError::InvalidPath {
        path: path.to_owned(),
        reason: "path must not be empty".to_owned(),
    }
}
