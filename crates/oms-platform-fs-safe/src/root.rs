use std::{
    fs::File,
    io::Read,
    os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd},
    path::Path,
};

use crate::{
    error::FsSafeError,
    openat2::{
        OpenStrategy, fstat_fd, fstatat_nofollow, open_component_confined, open_root_dir,
        open_self_dir_dup, read_dir_fd_bounded,
    },
    path::validate_relative_path,
};

/// Result of a bounded regular-file read beneath a [`ConfinedRoot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedRead {
    /// Bytes read from the file (`bytes.len() <= max_bytes`).
    pub bytes: Vec<u8>,
    /// File size reported by `fstat(2)` at open time.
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
    /// Entry classification (via `fstatat(..., AT_SYMLINK_NOFOLLOW)`).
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

/// An open directory-handle (`OwnedFd`) confining all relative filesystem
/// operations strictly beneath a single root directory.
///
/// Every traversal resolves component-by-component relative to the held
/// `OwnedFd` via Linux `openat2(2)` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
/// RESOLVE_NO_MAGICLINKS`), with automatic fallback to `O_NOFOLLOW`
/// component-by-component `openat(2)`.
#[derive(Debug)]
pub struct ConfinedRoot {
    fd: OwnedFd,
    strategy: OpenStrategy,
}

impl ConfinedRoot {
    /// Opens `root_dir` as a confined directory handle.
    ///
    /// Rejects non-directories and symlinks at `root_dir` itself.
    pub fn open(root_dir: &Path) -> Result<Self, FsSafeError> {
        let fd = open_root_dir(root_dir)?;
        Ok(Self {
            fd,
            strategy: OpenStrategy::Auto,
        })
    }

    /// Test-only constructor forcing the `O_NOFOLLOW` `openat(2)` fallback path
    /// so security tests exercise both `openat2` and fallback traversal on Linux.
    #[cfg(test)]
    pub(crate) fn open_with_fallback(root_dir: &Path) -> Result<Self, FsSafeError> {
        let fd = open_root_dir(root_dir)?;
        Ok(Self {
            fd,
            strategy: OpenStrategy::ForceOpenatFallback,
        })
    }

    /// Borrows the underlying open directory file descriptor.
    #[must_use]
    pub fn root_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Returns the raw file descriptor number for diagnostics/auditing.
    #[must_use]
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Opens a regular file at `rel` strictly beneath this root in read-only mode.
    ///
    /// Verifies lexical path containment, resolves every component without
    /// following symlinks or escaping the root, opens with `O_NONBLOCK` so
    /// malicious FIFOs cannot hang the caller, and verifies via `fstat(2)` that
    /// the opened descriptor is strictly a regular file (`S_IFREG`).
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
    /// classified via `AT_SYMLINK_NOFOLLOW`.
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
        let dir_fd = if rel.is_empty() {
            open_self_dir_dup(self.fd.as_fd(), "", self.strategy)?
        } else {
            let components = validate_relative_path(rel)?;
            self.traverse_dirs(&components, rel)?
        };

        let (entries, truncated) = read_dir_fd_bounded(dir_fd, max_entries, rel)?;
        Ok(BoundedDirListing { entries, truncated })
    }

    /// Inspects metadata for a single path `rel` beneath this root without
    /// following symlinks at any component (including the leaf).
    pub fn stat_entry(&self, rel: &str) -> Result<DirEntryInfo, FsSafeError> {
        let components = validate_relative_path(rel)?;
        let (leaf, parents) = components
            .split_last()
            .ok_or_else(|| FsSafeError::InvalidPath {
                path: rel.to_owned(),
                reason: "path must not be empty".to_owned(),
            })?;

        let parent_fd = if parents.is_empty() {
            None
        } else {
            Some(self.traverse_dirs(parents, rel)?)
        };
        let parent_ref = parent_fd
            .as_ref()
            .map_or_else(|| self.fd.as_fd(), AsFd::as_fd);
        let stat = fstatat_nofollow(parent_ref, leaf, rel)?;
        Ok(DirEntryInfo {
            name: leaf.clone(),
            kind: stat.kind,
            size_bytes: (stat.kind == EntryKind::File).then_some(stat.size_bytes),
        })
    }

    pub(crate) fn strategy(&self) -> OpenStrategy {
        self.strategy
    }

    fn open_file_readonly_with_stat(&self, rel: &str) -> Result<(File, u64), FsSafeError> {
        let components = validate_relative_path(rel)?;
        let (leaf, parents) = components
            .split_last()
            .ok_or_else(|| FsSafeError::InvalidPath {
                path: rel.to_owned(),
                reason: "path must not be empty".to_owned(),
            })?;

        let parent_fd = if parents.is_empty() {
            None
        } else {
            Some(self.traverse_dirs(parents, rel)?)
        };
        let parent_ref = parent_fd
            .as_ref()
            .map_or_else(|| self.fd.as_fd(), AsFd::as_fd);

        // Open with O_NONBLOCK so a FIFO raced into place returns immediately
        // instead of hanging forever before fstat(2) rejects it. Regular files
        // ignore O_NONBLOCK for subsequent reads.
        let leaf_fd = open_component_confined(
            parent_ref,
            leaf,
            libc::O_RDONLY | libc::O_NONBLOCK,
            0,
            rel,
            self.strategy,
        )?;
        let stat = fstat_fd(leaf_fd.as_fd(), rel)?;
        if stat.kind != EntryKind::File {
            return Err(FsSafeError::NotARegularFile {
                path: rel.to_owned(),
                kind: stat.kind_label.to_owned(),
            });
        }

        Ok((File::from(leaf_fd), stat.size_bytes))
    }

    fn traverse_dirs(
        &self,
        components: &[String],
        full_path: &str,
    ) -> Result<OwnedFd, FsSafeError> {
        let mut current: Option<OwnedFd> = None;
        for comp in components {
            let parent = current
                .as_ref()
                .map_or_else(|| self.fd.as_fd(), AsFd::as_fd);
            let next = open_component_confined(
                parent,
                comp,
                libc::O_RDONLY | libc::O_DIRECTORY,
                0,
                full_path,
                self.strategy,
            )?;
            let stat = fstat_fd(next.as_fd(), full_path)?;
            if stat.kind != EntryKind::Directory {
                return Err(FsSafeError::NotADirectory {
                    path: full_path.to_owned(),
                });
            }
            current = Some(next);
        }
        current.ok_or_else(|| FsSafeError::InvalidPath {
            path: full_path.to_owned(),
            reason: "path must not be empty".to_owned(),
        })
    }
}
