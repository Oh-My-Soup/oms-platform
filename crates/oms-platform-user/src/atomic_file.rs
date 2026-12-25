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
    paths::{rename, sync_directory},
    private,
};

/// Start of the names of the temporary files that [`private::replace_file`] and
/// [`replace_public_file`] rename into place. A crash can leave such a file behind.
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
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "the path has no file name"))?;
    refuse_link(parent)?;
    refuse_link(path)?;

    let (file, temp_path) = create_temp_file(parent, file_name, create)?;
    let published = publish(file, &temp_path, path, content);
    if published.is_err() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup; the write error is returned"
        )]
        let _ = fs::remove_file(&temp_path);
    }
    published?;
    sync_directory(parent)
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
