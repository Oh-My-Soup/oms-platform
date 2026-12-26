//! Differences between the file systems in paths, renames and directory flushes.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::{
    fs, io,
    path::{Path, PathBuf},
};

#[cfg(unix)]
use self::unix as system;
#[cfg(windows)]
use self::windows as system;
#[cfg(windows)]
pub use self::windows::{retry_while_open, wide_path};

/// Resolves links like [`fs::canonicalize`], and removes the `\\?\` prefix with [`shell_path`].
///
/// Use it for every path that is shown, stored, hashed or given to another program.
pub fn canonicalize(path: &Path) -> io::Result<PathBuf> {
    fs::canonicalize(path).map(|resolved| shell_path(&resolved))
}

/// Removes the `\\?\` prefix that Windows puts before canonical paths: `\\?\C:\work` becomes
/// `C:\work`, and `\\?\UNC\server\share` becomes `\\server\share`. This does not access the file
/// system.
///
/// The prefix stays if the path means something else without it, for example if a part of it ends
/// in a dot. On other systems the path is returned unchanged.
#[must_use]
pub fn shell_path(path: &Path) -> PathBuf {
    system::shell_path(path)
}

/// Renames a file or directory like [`fs::rename`].
///
/// Windows refuses this while another program, such as a virus scanner, has a file open. It is
/// then tried again for up to about one second, which blocks the thread.
pub fn rename(from: &Path, to: &Path) -> io::Result<()> {
    system::rename(from, to)
}

pub(crate) fn hard_link(from: &Path, to: &Path) -> io::Result<()> {
    system::hard_link(from, to)
}

pub(crate) fn remove_file(path: &Path) -> io::Result<()> {
    system::remove_file(path)
}

/// Flushes the entries of a directory to disk, so that a rename in it survives a power failure.
///
/// Does nothing on Windows, where NTFS keeps such changes in its journal and a directory cannot be
/// flushed.
pub fn sync_directory(dir: &Path) -> io::Result<()> {
    system::sync_directory(dir)
}
