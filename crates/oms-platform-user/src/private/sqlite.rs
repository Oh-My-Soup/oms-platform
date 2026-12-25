//! Shared private-file preparation and hardening helpers for SQLite databases (`CS-85`).

use std::{
    fs,
    io::{self, ErrorKind},
    path::Path,
    sync::{Mutex, PoisonError},
};

use crate::{atomic_file::refuse_link, canonicalize, home_dir, private};

/// Held while [`create_private_sqlite_file`] has a database file open.
///
/// Closing any file descriptor of a file drops all POSIX `fcntl` locks that this process holds on
/// it, including those of a SQLite connection opened on another thread. Holding this mutex until
/// the descriptor is closed prevents concurrent callers from racing a fresh `open`+`close` against
/// an active SQLite transaction.
static CREATE_LOCK: Mutex<()> = Mutex::new(());

/// Prepares a private path for opening a SQLite database at `path`.
///
/// - Fails closed with [`ErrorKind::InvalidInput`] if `path` or its parent directory is a symlink.
/// - Creates a missing parent directory privately (`0700` on Unix, owner-only ACL on Windows).
///   Missing directories above it get the default permissions.
/// - On Unix, tightens an existing non-shared parent directory owned by the current user to
///   `0700`. Shared directories (`/`, `/tmp`, `/var/tmp`, `/dev/shm`, `/private/tmp`,
///   `/private/var/tmp`, and [`home_dir`]) keep their existing permissions.
/// - Creates a missing database file with private permissions (`0600` on Unix, owner-only ACL on
///   Windows) before SQLite opens it, closing the descriptor while holding the process-wide
///   creation lock so POSIX locks on concurrent SQLite connections are never disturbed.
pub fn prepare_private_sqlite_file(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing to open symlinked SQLite database `{}`",
                        path.display()
                    ),
                ));
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let existed = match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "refusing SQLite database inside symlinked directory `{}`",
                            parent.display()
                        ),
                    ));
                }
                true
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                private::create_dir_all(parent)?;
                false
            }
            Err(error) => return Err(error),
        };

        if existed && !is_shared_dir(parent) {
            restrict_own_dir(parent)?;
        }
    }

    create_private_sqlite_file(path)
}

/// Hardens the SQLite database file at `path` and any existing regular (non-symlink) `-wal` and
/// `-shm` sidecar files. Fails if one of them stays open to other users.
///
/// Uses [`private::restrict_existing`], which refuses symlinks and preserves POSIX `fcntl` locks
/// held by active SQLite connections in this process.
pub fn harden_sqlite_db_files(path: &Path) -> io::Result<()> {
    private::restrict_existing(path)?;

    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        restrict_sidecar(Path::new(&sidecar))?;
    }
    Ok(())
}

fn restrict_sidecar(path: &Path) -> io::Result<()> {
    if !fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()) {
        return Ok(());
    }

    match private::restrict_existing(path) {
        // SQLite may remove a sidecar between the stat and the permission change.
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        restricted => restricted,
    }
}

/// Whether other programs also use `dir`, so its permissions must stay intact.
fn is_shared_dir(dir: &Path) -> bool {
    const SHARED_DIRS: [&str; 6] = [
        "/",
        "/tmp",
        "/var/tmp",
        "/dev/shm",
        // `/tmp` and `/var` are symlinks on macOS.
        "/private/tmp",
        "/private/var/tmp",
    ];
    let resolved = canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    resolved
        .to_str()
        .is_some_and(|path| SHARED_DIRS.contains(&path))
        || home_dir().is_some_and(|home| {
            let resolved_home = canonicalize(&home).unwrap_or(home);
            resolved_home == resolved
        })
}

/// Closes an existing directory of this user to everyone else on Unix.
///
/// Windows would also alter inherited permissions on other files inside the directory, so on
/// Windows only the database files themselves are restricted.
fn restrict_own_dir(dir: &Path) -> io::Result<()> {
    if cfg!(windows) || !private::is_owned_by_user(dir).unwrap_or(false) {
        return Ok(());
    }
    private::restrict_existing(dir)
}

/// Creates a missing database file privately before SQLite opens it.
///
/// SQLite itself creates missing files with default permissions, which would expose the file to
/// other users until a subsequent chmod.
fn create_private_sqlite_file(path: &Path) -> io::Result<()> {
    let _guard = CREATE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    // Close the file before releasing `CREATE_LOCK`.
    let created = private::create_new_file(path).map(drop);
    match created {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => refuse_link(path),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_directory_detection_protects_system_temp_and_home_directories() {
        #[cfg(unix)]
        for shared in [
            "/",
            "/tmp",
            "/var/tmp",
            "/dev/shm",
            "/private/tmp",
            "/private/var/tmp",
        ] {
            assert!(
                is_shared_dir(Path::new(shared)),
                "expected `{shared}` to be classified as shared"
            );
        }
        if let Some(home) = home_dir() {
            assert!(
                is_shared_dir(&home),
                "expected home directory `{}` to be classified as shared",
                home.display()
            );
        }
    }
}
