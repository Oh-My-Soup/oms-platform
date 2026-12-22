use std::{fs::File, io::Read, path::Path};

use crate::{error::FsSafeError, handle::DirHandle, path::validate_relative_path};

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
}

fn empty_path(path: &str) -> FsSafeError {
    FsSafeError::InvalidPath {
        path: path.to_owned(),
        reason: "path must not be empty".to_owned(),
    }
}
