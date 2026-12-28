//! Replaces a file in one step, so that readers see the old or the new content.

use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{self, ErrorKind, Write},
    path::{Path, PathBuf},
    process,
    sync::atomic::{AtomicU64, Ordering},
};

use crate::{
    paths::{hard_link, remove_file, rename, sync_directory},
    private,
};

/// Start of the names of the temporary files that [`private::replace_file`],
/// [`private::create_file_if_absent`], and [`replace_public_file`] publish into place. A crash can
/// leave such a file behind.
pub const TEMP_FILE_PREFIX: &str = ".tmp-";

/// Windows `FILE_ATTRIBUTE_REPARSE_POINT` bitmask (`0x0400`), covering symlinks, directory
/// junctions, and volume mount points.
#[cfg(any(windows, test))]
pub(crate) const WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

static NEXT_TEMP_FILE: AtomicU64 = AtomicU64::new(1);

/// Stable parent directory context used by [`commit_staged_file`].
#[derive(Clone, Copy)]
pub(crate) struct CommitParentDir<'a> {
    pub(crate) path: &'a Path,
    #[cfg(unix)]
    pub(crate) handle: &'a File,
}

/// Defect detected while validating Windows directory components for reparse points.
#[cfg(windows)]
pub(crate) enum DirComponentDefect {
    ReparsePoint(PathBuf),
    NotADirectory(PathBuf),
}

/// Like [`private::replace_file`], but other users can read the file: mode `0644` on Unix, the
/// access rules of the directory on Windows.
pub fn replace_public_file(path: &Path, content: &[u8]) -> io::Result<()> {
    replace(path, content, private::create_public_file)
}

pub(crate) fn replace(
    path: &Path,
    content: &[u8],
    create: fn(&Path) -> io::Result<File>,
) -> io::Result<()> {
    let (parent, file_name) = target_parts(path)?;
    refuse_link(parent)?;
    refuse_link(path)?;

    let (file, temp_path) = create_temp_file(parent, file_name, create)?;
    let published = publish(file, &temp_path, path, content);
    if published.is_err() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup; the write error is returned"
        )]
        let _ = remove_file(&temp_path);
    }
    published?;
    sync_directory(parent)
}

/// Writes `content` to a private temporary file, flushes it, and atomically publishes it at `path`
/// only if `path` does not already exist.
///
/// Returns `Ok(true)` if `path` was created, or `Ok(false)` if an entry already existed at `path`
/// (leaving the existing entry untouched and removing the temporary file).
pub(crate) fn create_if_absent(
    path: &Path,
    content: &[u8],
    create: fn(&Path) -> io::Result<File>,
) -> io::Result<bool> {
    let (parent, file_name) = target_parts(path)?;
    refuse_link(parent)?;
    refuse_link(path)?;

    let (file, temp_path) = create_temp_file(parent, file_name, create)?;
    let published = publish_if_absent(file, &temp_path, path, content);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort cleanup of the temporary file after hard-link publish or failure"
    )]
    let _ = remove_file(&temp_path);
    let created = published?;
    if created {
        sync_directory(parent)?;
    }
    Ok(created)
}

fn target_parts(path: &Path) -> io::Result<(&Path, &OsStr)> {
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "the path has no file name"))?;
    Ok((parent, file_name))
}

/// Creates a file next to the target that no other writer uses.
fn create_temp_file(
    parent: &Path,
    file_name: &OsStr,
    create: fn(&Path) -> io::Result<File>,
) -> io::Result<(File, PathBuf)> {
    loop {
        let sequence = NEXT_TEMP_FILE.fetch_add(1, Ordering::Relaxed);
        let mut name = OsString::from(TEMP_FILE_PREFIX);
        name.push(file_name);
        name.push(format!("-{}-{sequence}", process::id()));
        let temp_path = parent.join(name);
        match create(&temp_path) {
            Ok(file) => return Ok((file, temp_path)),
            // Left by a crashed process with the same process ID.
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
}

fn publish(mut file: File, temp_path: &Path, target: &Path, content: &[u8]) -> io::Result<()> {
    file.write_all(content)?;
    file.sync_all()?;
    drop(file);
    // A link can have appeared while the content was written.
    refuse_link(target)?;
    rename(temp_path, target)
}

fn publish_if_absent(
    mut file: File,
    temp_path: &Path,
    target: &Path,
    content: &[u8],
) -> io::Result<bool> {
    file.write_all(content)?;
    file.sync_all()?;
    drop(file);
    // A link can have appeared while the content was written.
    refuse_link(target)?;
    match hard_link(temp_path, target) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(error),
    }
}

/// Flushes a verified, privately staged file and commits it into `target`.
///
/// The caller must already have written and verified the contents of `file` at `staged_path` and
/// applied any target permissions on the open handle.
///
/// On Unix, commit runs strictly through the stable directory handle in `parent`: it re-verifies
/// ownership, private mode, single-link count, and exact `(dev, ino)` identity between `file` and
/// `staged_path`'s directory entry inside `parent`, then publishes directly from the open `file`
/// inode straight into an absent `target` with no intermediate temporary commit file and no
/// name-based `renameat(2)`:
/// - On Linux, directly links `/proc/self/fd/<fd>` to `target` via `linkat(2)`.
/// - On macOS, directly clones `file`'s vnode to `target` via `fclonefileat(2)`.
/// - Neither platform provides an unprivileged syscall that atomically replaces an existing target
///   while binding the source to an open descriptor. Existing targets are therefore left
///   byte-for-byte intact and rejected with `ErrorKind::Unsupported`; commit never creates a
///   visibility gap by unlinking first and never falls back to an attacker-replaceable named
///   source.
/// - Whenever an exact inode-bound publication primitive is unavailable on the host filesystem or
///   OS, commit fails closed with `ErrorKind::Unsupported`.
/// - Finally syncs `parent`'s descriptor before releasing the lock and closing `file`.
///
/// On Windows, every directory component of `parent`, as well as `staged_path` and `target`, is
/// checked for symlinks and `FILE_ATTRIBUTE_REPARSE_POINT` (junctions / mount points) before and
/// after `sync_all()`, and the lock is released and handle closed right before `rename()` because
/// Windows forbids renaming an open file.
pub(crate) fn commit_staged_file(
    parent: CommitParentDir<'_>,
    file: File,
    staged_path: &Path,
    target: &Path,
) -> io::Result<()> {
    let (target_parent, target_name) = target_parts(target)?;
    let (staged_parent, staged_name) = target_parts(staged_path)?;
    if target_parent != parent.path || staged_parent != parent.path {
        drop(file.unlock());
        drop(file);
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "staged file and target must reside in the verified parent directory",
        ));
    }
    if staged_name == target_name {
        drop(file.unlock());
        drop(file);
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "staged and target file names must differ",
        ));
    }

    #[cfg(unix)]
    {
        crate::unix::commit_verified_file_in_dir(
            parent.handle,
            file,
            staged_name,
            target_name,
            staged_path,
            target,
        )
    }
    #[cfg(not(unix))]
    {
        #[cfg(windows)]
        refuse_windows_reparse_ancestors(parent.path)?;
        refuse_link(parent.path)?;
        refuse_link(target)?;
        refuse_link(staged_path)?;

        file.sync_all()?;

        // A link or junction can have appeared while the staged file was being flushed.
        #[cfg(windows)]
        refuse_windows_reparse_ancestors(parent.path)?;
        refuse_link(parent.path)?;
        refuse_link(target)?;
        refuse_link(staged_path)?;

        drop(file.unlock());
        drop(file);
        rename(staged_path, target)?;
        sync_directory(parent.path)
    }
}

/// Returns `true` when raw Windows file attributes include `FILE_ATTRIBUTE_REPARSE_POINT`.
#[cfg(any(windows, test))]
pub(crate) const fn has_windows_reparse_point_attr(file_attributes: u32) -> bool {
    file_attributes & WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Returns `true` if `meta` represents a symlink or, on Windows, any reparse point (including
/// directory junctions and volume mount points).
pub(crate) fn is_link_or_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;

        meta.file_type().is_symlink() || has_windows_reparse_point_attr(meta.file_attributes())
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Returns `true` if `path` exists as a symlink or, on Windows, a reparse point.
pub(crate) fn is_path_link_or_reparse_point(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| is_link_or_reparse_point(&meta))
}

/// Inspects every existing normal directory component of `dir` on Windows, reporting the first
/// component that has `FILE_ATTRIBUTE_REPARSE_POINT` (or is a symlink) or is not a directory.
#[cfg(windows)]
pub(crate) fn check_dir_components_no_reparse(
    dir: &Path,
) -> io::Result<Option<DirComponentDefect>> {
    use std::path::Component;

    let mut current = PathBuf::new();
    for component in dir.components() {
        current.push(component.as_os_str());
        if !matches!(component, Component::Normal(_)) {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_link_or_reparse_point(&meta) {
                    return Ok(Some(DirComponentDefect::ReparsePoint(current)));
                }
                if !meta.is_dir() {
                    return Ok(Some(DirComponentDefect::NotADirectory(current)));
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => break,
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}

#[cfg(windows)]
fn refuse_windows_reparse_ancestors(dir: &Path) -> io::Result<()> {
    match check_dir_components_no_reparse(dir)? {
        None => Ok(()),
        Some(DirComponentDefect::ReparsePoint(path)) => Err(symlink_refused(&path)),
        Some(DirComponentDefect::NotADirectory(path)) => Err(io::Error::new(
            ErrorKind::NotADirectory,
            format!("`{}` is not a directory", path.display()),
        )),
    }
}

/// Fails if `path` is a symlink or, on Windows, a reparse point (including a directory junction).
pub(crate) fn refuse_link(path: &Path) -> io::Result<()> {
    if is_path_link_or_reparse_point(path) {
        return Err(symlink_refused(path));
    }
    Ok(())
}

pub(crate) fn symlink_refused(path: &Path) -> io::Error {
    io::Error::new(
        ErrorKind::InvalidInput,
        format!("`{}` is a symlink", path.display()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_reparse_point_attribute_bitmask_matches_junction_flags() {
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
        const FILE_ATTRIBUTE_NORMAL: u32 = 0x0080;

        #[cfg(windows)]
        assert_eq!(
            WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT,
            windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
        );

        assert!(has_windows_reparse_point_attr(
            WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT
        ));
        assert!(has_windows_reparse_point_attr(
            FILE_ATTRIBUTE_DIRECTORY | WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT
        ));
        assert!(!has_windows_reparse_point_attr(FILE_ATTRIBUTE_DIRECTORY));
        assert!(!has_windows_reparse_point_attr(FILE_ATTRIBUTE_NORMAL));
        assert!(!has_windows_reparse_point_attr(0));
    }

    #[cfg(unix)]
    #[test]
    fn commit_staged_file_rejects_source_inode_swap_unlink_hardlink_and_symlink_target() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        use tempfile::TempDir;

        let root = TempDir::new().unwrap();
        let parent_dir = root.path().join("stage");
        private::create_trusted_dir(&parent_dir).unwrap();
        let parent_handle = crate::unix::open_dir_nofollow(&parent_dir).unwrap();

        // 1. Source `.part` replaced with another private regular file before commit -> rejected.
        let target = parent_dir.join("artifact.bin");
        private::replace_file(&target, b"trusted-old").unwrap();
        let staged_name = OsStr::new("artifact.bin.part");
        let staged = parent_dir.join(staged_name);
        let mut verified =
            crate::unix::create_new_private_file_at(&parent_handle, staged_name, true).unwrap();
        verified.try_lock().unwrap();
        verified.write_all(b"verified-new").unwrap();
        verified.flush().unwrap();

        fs::rename(&staged, parent_dir.join("artifact.bin.part.moved")).unwrap();
        fs::write(&staged, b"unverified-evil").unwrap();
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o600)).unwrap();

        let err = commit_staged_file(
            CommitParentDir {
                path: &parent_dir,
                handle: &parent_handle,
            },
            verified,
            &staged,
            &target,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(fs::read(&target).unwrap(), b"trusted-old");
        fs::remove_file(&staged).unwrap();
        fs::remove_file(parent_dir.join("artifact.bin.part.moved")).unwrap();

        // 2. Source `.part` unlinked before commit -> rejected.
        let mut unlinked =
            crate::unix::create_new_private_file_at(&parent_handle, staged_name, true).unwrap();
        unlinked.try_lock().unwrap();
        unlinked.write_all(b"verified-unlinked").unwrap();
        fs::remove_file(&staged).unwrap();

        let err = commit_staged_file(
            CommitParentDir {
                path: &parent_dir,
                handle: &parent_handle,
            },
            unlinked,
            &staged,
            &target,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert_eq!(fs::read(&target).unwrap(), b"trusted-old");

        // 3. Source `.part` hard-linked (nlink > 1) before commit -> rejected.
        let mut aliased =
            crate::unix::create_new_private_file_at(&parent_handle, staged_name, true).unwrap();
        aliased.try_lock().unwrap();
        aliased.write_all(b"verified-aliased").unwrap();
        let alias = parent_dir.join("artifact.bin.alias");
        fs::hard_link(&staged, &alias).unwrap();

        let err = commit_staged_file(
            CommitParentDir {
                path: &parent_dir,
                handle: &parent_handle,
            },
            aliased,
            &staged,
            &target,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        assert_eq!(fs::read(&target).unwrap(), b"trusted-old");
        fs::remove_file(&alias).unwrap();
        fs::remove_file(&staged).unwrap();

        // 4. Target replaced by symlink before commit -> rejected without touching symlink target.
        let outside = root.path().join("outside-secret");
        fs::write(&outside, b"outside-untouched").unwrap();
        let linked_target = parent_dir.join("linked-target");
        symlink(&outside, &linked_target).unwrap();
        let mut good =
            crate::unix::create_new_private_file_at(&parent_handle, staged_name, true).unwrap();
        good.try_lock().unwrap();
        good.write_all(b"verified-bytes").unwrap();

        let err = commit_staged_file(
            CommitParentDir {
                path: &parent_dir,
                handle: &parent_handle,
            },
            good,
            &staged,
            &linked_target,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(err.to_string().contains("is a symlink"));
        assert_eq!(fs::read(&outside).unwrap(), b"outside-untouched");
        fs::remove_file(&linked_target).unwrap();
        fs::remove_file(&staged).unwrap();

        // 5. Replacing an existing target fails closed and preserves its exact bytes because
        // Unix has no descriptor-bound atomic replacement primitive.
        let mut replacement =
            crate::unix::create_new_private_file_at(&parent_handle, staged_name, true).unwrap();
        replacement.try_lock().unwrap();
        replacement.write_all(b"verified-replacement").unwrap();
        let err = commit_staged_file(
            CommitParentDir {
                path: &parent_dir,
                handle: &parent_handle,
            },
            replacement,
            &staged,
            &target,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
        assert_eq!(fs::read(&target).unwrap(), b"trusted-old");
        fs::remove_file(&staged).unwrap();

        // 6. Publishing to an absent destination remains descriptor-bound and atomic.
        fs::remove_file(&target).unwrap();
        let mut intact =
            crate::unix::create_new_private_file_at(&parent_handle, staged_name, true).unwrap();
        intact.try_lock().unwrap();
        intact.write_all(b"verified-final").unwrap();
        commit_staged_file(
            CommitParentDir {
                path: &parent_dir,
                handle: &parent_handle,
            },
            intact,
            &staged,
            &target,
        )
        .unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"verified-final");
        assert!(!staged.exists());
    }
}
