//! Files and directories that only the current user can access.
//!
//! On Unix they have mode `0600` or `0700`. On Windows they belong to the user, and their access
//! rules admit only the user and the system account and ignore the rules of the parent directory.
//! Both apply from the moment of creation.

mod sqlite;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::{
    fs::{self, File},
    io::{self, ErrorKind},
    path::Path,
};

pub use self::sqlite::{harden_sqlite_db_files, prepare_private_sqlite_file};
#[cfg(unix)]
use self::unix as system;
#[cfg(windows)]
use self::windows as system;
#[cfg(windows)]
pub use self::windows::OwnerOnlyDescriptor;
use crate::atomic_file;

/// Creates `dir` as a private directory, unless it exists.
///
/// Missing parents get the default permissions. An existing directory is left as it is, see
/// [`create_trusted_dir`] and [`restrict_existing`]. Fails if `dir` is a symlink or not a
/// directory.
pub fn create_dir_all(dir: &Path) -> io::Result<()> {
    match check_real_dir(dir) {
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        checked => return checked,
    }
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent)?;
    }
    match system::create_dir(dir) {
        Err(error) if error.kind() == ErrorKind::AlreadyExists => check_real_dir(dir),
        created => created,
    }
}

fn check_real_dir(dir: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if atomic_file::is_link_or_reparse_point(&meta) {
        return Err(atomic_file::symlink_refused(dir));
    }
    if !meta.file_type().is_dir() {
        return Err(io::Error::new(
            ErrorKind::NotADirectory,
            format!("`{}` is not a directory", dir.display()),
        ));
    }
    Ok(())
}

/// Creates `dir` as a private directory, or checks with [`check_owner_only`] that an existing one
/// can be trusted.
///
/// On Unix, write permission for the group, which some systems give by default, is removed from an
/// existing directory.
pub fn create_trusted_dir(dir: &Path) -> io::Result<()> {
    create_dir_all(dir)?;
    system::trust_dir(dir)
}

/// Creates a private file and opens it for writing. Fails if the path exists, also as a symlink.
pub fn create_new_file(path: &Path) -> io::Result<File> {
    system::create_new_file(path)
}

/// Creates a private file and opens it for reading and writing. Fails if the path exists, also as a
/// symlink.
#[cfg(not(any(unix, windows)))]
pub(crate) fn create_new_read_write_file(path: &Path) -> io::Result<File> {
    system::create_new_read_write_file(path)
}

#[cfg(windows)]
pub(crate) fn check_private_handle(file: &File) -> io::Result<()> {
    system::check_private_handle(file)
}

pub(crate) fn create_public_file(path: &Path) -> io::Result<File> {
    system::create_public_file(path)
}

/// Opens a file for reading and writing, and creates it as a private file if it is missing. An
/// existing file keeps its content and permissions.
pub fn open_or_create_file(path: &Path) -> io::Result<File> {
    system::open_or_create_file(path)
}

/// Makes an existing file or directory private. Files in a directory keep their own permissions,
/// except for rules that they inherited from it on Windows.
///
/// Fails if the path is a symlink or belongs to another user.
pub fn restrict_existing(path: &Path) -> io::Result<()> {
    system::restrict_existing(path)
}

/// Checks that other users cannot have changed a file or directory: it belongs to the current user,
/// and not everyone can write to it. The error says which of the two failed.
///
/// Fails if the path is a symlink or, on Windows, a junction, because the target can have other
/// permissions. Other users may be able to read it. On Unix a group with write permission is
/// accepted. On Windows no other account may have a right to change it, except for administrators
/// and the system account, which can take over every file anyway.
pub fn check_owner_only(path: &Path) -> io::Result<()> {
    system::check_owner_only(path)
}
/// Checks that a file or directory is private: it has a trusted owner and no other user can read
/// or change it. Administrative accounts and the system account are trusted on Windows.
///
/// Fails if the path is a symlink or, on Windows, a junction, because the target can have other
/// permissions. On macOS, access control lists are not checked.
pub fn check_private(path: &Path) -> io::Result<()> {
    system::check_private(path)
}

/// Whether the file or directory belongs to the current user, or on Windows to the administrators
/// or the system account. A symlink is not followed.
pub fn is_owned_by_user(path: &Path) -> io::Result<bool> {
    system::is_owned_by_user(path)
}

/// Writes `content` to a private temporary file, flushes it and renames it to `path`. The content
/// survives a power failure once this returns.
///
/// The parent directory must exist. Fails without a change if it or `path` is a symlink. The names
/// of the temporary files start with [`TEMP_FILE_PREFIX`](crate::TEMP_FILE_PREFIX).
pub fn replace_file(path: &Path, content: &[u8]) -> io::Result<()> {
    atomic_file::replace(path, content, create_new_file)
}

/// Writes `content` to a private temporary file, flushes it, and atomically publishes it at `path`
/// only if `path` does not already exist.
///
/// Returns `Ok(true)` if this call created `path`, or `Ok(false)` if an entry already existed at
/// `path` (leaving the existing entry untouched). The parent directory must exist; fails without a
/// change if it or `path` is a symlink.
pub fn create_file_if_absent(path: &Path, content: &[u8]) -> io::Result<bool> {
    atomic_file::create_if_absent(path, content, create_new_file)
}
