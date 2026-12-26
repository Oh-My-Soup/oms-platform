//! Replaces a file in one step, so that readers see the old or the new content.

use std::{
    ffi::{OsStr, OsString},
    fs::File,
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

static NEXT_TEMP_FILE: AtomicU64 = AtomicU64::new(1);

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

/// Flushes a verified, privately staged file and atomically replaces `target` with it.
///
/// The caller must already have written and verified the contents of `file` at `staged_path` and
/// applied any target permissions on the open handle. On Unix, the descriptor (and any exclusive
/// OS file lock held on it) stays live across `sync_all()` and `rename()`, closing only after
/// `rename()` completes so concurrent openers cannot mutate `staged_path` between flush and
/// commit. On Windows, the lock is released and the handle closed right after `sync_all()` because
/// Windows forbids renaming an open file.
///
/// Both `staged_path` and `target` must reside in the same parent directory. Fails without modifying
/// `target` if the parent directory, `staged_path`, or `target` is a symlink.
pub(crate) fn commit_staged_file(file: File, staged_path: &Path, target: &Path) -> io::Result<()> {
    let (parent, _file_name) = target_parts(target)?;
    refuse_link(parent)?;
    refuse_link(target)?;
    refuse_link(staged_path)?;

    file.sync_all()?;

    // A link can have appeared while the staged file was being flushed.
    refuse_link(parent)?;
    refuse_link(target)?;
    refuse_link(staged_path)?;

    #[cfg(unix)]
    {
        let renamed = rename(staged_path, target);
        drop(file.unlock());
        drop(file);
        renamed?;
    }
    #[cfg(not(unix))]
    {
        drop(file.unlock());
        drop(file);
        rename(staged_path, target)?;
    }

    sync_directory(parent)
}

/// Fails if `path` is a symlink or, on Windows, a junction.
pub(crate) fn refuse_link(path: &Path) -> io::Result<()> {
    if path.is_symlink() {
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
