//! Changes below a confined root: atomic writes, removals and renames of regular files.

use std::{
    fs::File,
    io::{self, Write},
    process,
    sync::atomic::{AtomicU64, Ordering},
};

use super::{ConfinedDir, ConfinedRoot, EntryKind, split_leaf};
use crate::{
    error::FsSafeError,
    handle::{DirHandle, StatInfo},
    path::is_reserved_metadata_component,
};

/// Attempts to find a name for a temporary file. A crashed process with the same process ID can
/// have left some behind.
const TEMP_NAME_ATTEMPTS: usize = 32;

static NEXT_TEMP_FILE: AtomicU64 = AtomicU64::new(1);

impl ConfinedRoot {
    /// Atomically writes `content` to a regular file at `rel` strictly beneath this root.
    ///
    /// Works identically across Linux, macOS, and Windows:
    /// - Lexically validates `rel` and rejects reserved metadata components (`.git`, `.oms`,
    ///   `.oms-*`).
    /// - Resolves (and optionally creates when `create_parents` is `true`) parent directories one
    ///   component at a time relative to the open parent directory, without following links.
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
        let (parents, leaf) = split_changeable(rel)?;
        let parent = self.open_or_create_dirs(&parents, rel, create_parents)?;
        let existing = find_replaceable(&parent, &leaf, rel, overwrite)?;
        let existing_unix_mode = existing.and_then(|existing| existing.unix_mode);

        let (temporary, mut file) = TempFile::create(&parent, existing_unix_mode, rel)?;
        file.write_all(content).map_err(|source| FsSafeError::Io {
            context: format!("write temporary file for '{rel}'"),
            source,
        })?;
        file.sync_all().map_err(|source| FsSafeError::Io {
            context: format!("sync temporary file for '{rel}'"),
            source,
        })?;
        // Windows does not rename an open file.
        drop(file);

        temporary.rename_to(&leaf, overwrite, rel)?;
        parent.sync_dir_best_effort();
        Ok(())
    }

    /// Removes a regular file at `rel` strictly beneath this root.
    ///
    /// Rejects symlinks, directories, special files, and reserved metadata paths.
    pub fn remove_file(&self, rel: &str) -> Result<(), FsSafeError> {
        let (parents, leaf) = split_changeable(rel)?;
        let parent = self.open_dirs(&parents, rel)?;
        require_regular_file(&parent.stat(&leaf, rel)?, rel)?;
        parent.remove_file_checked(&leaf, rel)?;
        parent.sync_dir_best_effort();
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
        let (from_parents, from_leaf) = split_changeable(from_rel)?;
        let (to_parents, to_leaf) = split_changeable(to_rel)?;

        let from_parent = self.open_dirs(&from_parents, from_rel)?;
        require_regular_file(&from_parent.stat(&from_leaf, from_rel)?, from_rel)?;
        if from_rel == to_rel {
            return Ok(());
        }

        let to_parent = self.open_or_create_dirs(&to_parents, to_rel, create_parents)?;
        find_replaceable(&to_parent, &to_leaf, to_rel, overwrite)?;
        from_parent.rename_entry(
            &from_leaf, &to_parent, &to_leaf, overwrite, from_rel, to_rel,
        )?;
        to_parent.sync_dir_best_effort();
        from_parent.sync_dir_best_effort();
        Ok(())
    }

    /// Opens the directory `components`, and creates what is missing of it if `create` is set.
    fn open_or_create_dirs(
        &self,
        components: &[String],
        full_path: &str,
        create: bool,
    ) -> Result<ConfinedDir<'_>, FsSafeError> {
        if !create {
            return self.open_dirs(components, full_path);
        }
        let mut current = self.as_dir();
        for component in components {
            let next = match current.open_dir(component, full_path) {
                Err(FsSafeError::NotFound { .. }) => {
                    match current.create_dir_workspace(component, full_path) {
                        // Another program created it in between.
                        Err(FsSafeError::AlreadyExists { .. }) => {
                            current.open_dir(component, full_path)?
                        }
                        created => created?,
                    }
                }
                opened => opened?,
            };
            current = ConfinedDir::Below(next);
        }
        Ok(current)
    }
}

/// Splits a path that is going to be changed, and refuses reserved metadata.
fn split_changeable(rel: &str) -> Result<(Vec<String>, String), FsSafeError> {
    let (parents, leaf) = split_leaf(rel)?;
    if parents
        .iter()
        .chain([&leaf])
        .any(|name| is_reserved_metadata_component(name))
    {
        return Err(FsSafeError::ReservedMetadataPath {
            path: rel.to_owned(),
        });
    }
    Ok((parents, leaf))
}

fn require_regular_file(stat: &StatInfo, rel: &str) -> Result<(), FsSafeError> {
    match stat.kind {
        EntryKind::File => Ok(()),
        EntryKind::Symlink => Err(FsSafeError::SymlinkBlocked {
            path: rel.to_owned(),
        }),
        EntryKind::Directory | EntryKind::Other => Err(FsSafeError::NotARegularFile {
            path: rel.to_owned(),
            kind: stat.kind_label.to_owned(),
        }),
    }
}

/// The file at the target `rel` that would be replaced, `None` if there is nothing. Fails if there
/// is something that must stay.
fn find_replaceable(
    parent: &DirHandle,
    leaf: &str,
    rel: &str,
    overwrite: bool,
) -> Result<Option<StatInfo>, FsSafeError> {
    let existing = match parent.stat(leaf, rel) {
        Err(FsSafeError::NotFound { .. }) => return Ok(None),
        existing => existing?,
    };
    require_regular_file(&existing, rel)?;
    if !overwrite {
        return Err(FsSafeError::AlreadyExists {
            path: rel.to_owned(),
        });
    }
    Ok(Some(existing))
}

/// A new file next to its target. Dropping it removes the file, unless it was renamed.
struct TempFile<'dir> {
    parent: &'dir DirHandle,
    name: String,
    renamed: bool,
}

impl<'dir> TempFile<'dir> {
    fn create(
        parent: &'dir DirHandle,
        unix_mode: Option<u32>,
        rel: &str,
    ) -> Result<(Self, File), FsSafeError> {
        for _ in 0..TEMP_NAME_ATTEMPTS {
            // The prefix `.oms-` is reserved, so this name does not start with it.
            let name = format!(
                ".tmp-write-{}-{}.part",
                process::id(),
                NEXT_TEMP_FILE.fetch_add(1, Ordering::Relaxed)
            );
            match parent.create_temp_file_for_write(&name, unix_mode, rel) {
                Err(FsSafeError::AlreadyExists { .. }) => {}
                created => {
                    let file = created?;
                    let temporary = Self {
                        parent,
                        name,
                        renamed: false,
                    };
                    return Ok((temporary, file));
                }
            }
        }
        Err(FsSafeError::Io {
            context: format!("allocate temporary file for '{rel}'"),
            source: io::Error::new(
                io::ErrorKind::AlreadyExists,
                "exhausted temporary filename attempts",
            ),
        })
    }

    fn rename_to(mut self, leaf: &str, overwrite: bool, rel: &str) -> Result<(), FsSafeError> {
        self.parent
            .rename_entry(&self.name, self.parent, leaf, overwrite, rel, rel)?;
        self.renamed = true;
        Ok(())
    }
}

impl Drop for TempFile<'_> {
    fn drop(&mut self) {
        if !self.renamed {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup; the write error is returned"
            )]
            let _ = self.parent.remove(&self.name, false);
        }
    }
}
