//! Unix sockets with mode `0600` in a directory with mode `0700`.

use std::{
    ffi::OsString,
    fs::{self, File, Metadata, Permissions, TryLockError},
    io::{self, ErrorKind},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::UnixStream as StdUnixStream,
    },
    path::{Path, PathBuf},
};

use oms_platform_user::{private, unix::effective_user_id};
use tokio::net::{UnixListener, UnixStream, unix::UCred};

use crate::Peer;

pub(crate) type Stream = UnixStream;

/// Size of `sockaddr_un.sun_path`, which includes a closing null byte.
const ADDRESS_BYTES: usize = if cfg!(target_os = "linux") { 108 } else { 104 };
/// Bounded retries if a previous listener unlinks its lock file while we open it.
const LOCK_ACQUIRE_ATTEMPTS: usize = 8;

/// Device and inode pair identifying a specific filesystem entry across unlink/recreate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileId {
    dev: u64,
    ino: u64,
}

impl FileId {
    fn of(meta: &Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }
}

/// Exclusive sibling lock file held for the lifetime of a [`Listener`].
///
/// Serializes stale-socket replacement and rejects concurrent listeners on the same path.
#[derive(Debug)]
struct LockFile {
    path: PathBuf,
    id: FileId,
    /// Dropped after `LockFile::drop` unlinks `self.path`, so the lock remains held until removal.
    _file: File,
}

impl LockFile {
    fn acquire(socket_path: &Path) -> io::Result<Self> {
        let lock_path = lock_path_for(socket_path)?;
        let current_user = effective_user_id();
        for _ in 0..LOCK_ACQUIRE_ATTEMPTS {
            match fs::symlink_metadata(&lock_path) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                    return Err(io::Error::new(
                        ErrorKind::AlreadyExists,
                        format!(
                            "refusing to use `{}`, which is not a regular lock file",
                            lock_path.display()
                        ),
                    ));
                }
                Ok(_) => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(io::Error::new(
                        error.kind(),
                        format!(
                            "cannot inspect lock file `{}`: {error}",
                            lock_path.display()
                        ),
                    ));
                }
            }

            let file = private::open_or_create_file(&lock_path).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("cannot open lock file `{}`: {error}", lock_path.display()),
                )
            })?;
            match file.try_lock() {
                Ok(()) => {}
                Err(TryLockError::WouldBlock) => {
                    return Err(io::Error::new(
                        ErrorKind::AddrInUse,
                        format!("another process listens at `{}`", socket_path.display()),
                    ));
                }
                Err(TryLockError::Error(error)) => {
                    return Err(io::Error::new(
                        error.kind(),
                        format!("cannot lock `{}`: {error}", lock_path.display()),
                    ));
                }
            }

            let open_meta = file.metadata()?;
            if open_meta.uid() != current_user {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "lock file `{}` belongs to another user",
                        lock_path.display()
                    ),
                ));
            }
            let id = FileId::of(&open_meta);
            // Verify the lock file was not unlinked and replaced while we acquired the lock.
            if let Ok(path_meta) = fs::symlink_metadata(&lock_path)
                && !path_meta.file_type().is_symlink()
                && path_meta.is_file()
                && FileId::of(&path_meta) == id
            {
                return Ok(Self {
                    path: lock_path,
                    id,
                    _file: file,
                });
            }
        }
        Err(io::Error::new(
            ErrorKind::AddrInUse,
            format!("another process is updating `{}`", socket_path.display()),
        ))
    }
}

impl Drop for LockFile {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort cleanup: bind recreates or reuses the lock file"
    )]
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|meta| FileId::of(&meta) == self.id) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[derive(Debug)]
pub(crate) struct Listener {
    socket: UnixListener,
    path: PathBuf,
    socket_id: FileId,
    /// Declared last so `Listener::drop` removes the socket and `socket` closes before `_lock`
    /// unlinks the lock file and releases the exclusive lock.
    _lock: LockFile,
}

impl Listener {
    pub(crate) fn bind(path: &Path) -> io::Result<Self> {
        check_length(path)?;
        prepare_parent(path)?;
        let lock = LockFile::acquire(path)?;
        remove_old_socket(path)?;
        let socket = UnixListener::bind(path).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("cannot create socket `{}`: {error}", path.display()),
            )
        })?;
        let socket_id = fs::symlink_metadata(path)
            .map(|meta| FileId::of(&meta))
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("cannot inspect socket `{}`: {error}", path.display()),
                )
            })?;
        // Removes the socket if the next step fails.
        let listener = Self {
            socket,
            path: path.to_path_buf(),
            socket_id,
            _lock: lock,
        };
        fs::set_permissions(path, Permissions::from_mode(0o600)).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("cannot make socket `{}` private: {error}", path.display()),
            )
        })?;
        Ok(listener)
    }

    pub(crate) async fn accept(&mut self) -> io::Result<(Stream, Peer)> {
        loop {
            let (stream, _address) = self.socket.accept().await?;
            // The credentials are only missing if the client is already gone.
            if let Ok(credentials) = stream.peer_cred()
                && is_current_user(&credentials)
            {
                let process_id = credentials.pid().and_then(|pid| u32::try_from(pid).ok());
                return Ok((stream, Peer { process_id }));
            }
        }
    }
}

impl Drop for Listener {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort cleanup: bind removes a leftover socket"
    )]
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|meta| FileId::of(&meta) == self.socket_id) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(crate) async fn connect(path: &Path) -> io::Result<Stream> {
    check_length(path)?;
    let stream = UnixStream::connect(path).await?;
    if !is_current_user(&stream.peer_cred()?) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "another user listens on this socket",
        ));
    }
    Ok(stream)
}

fn is_current_user(credentials: &UCred) -> bool {
    credentials.uid() == effective_user_id()
}

fn lock_path_for(path: &Path) -> io::Result<PathBuf> {
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "the path has no file name"))?;
    let mut lock_name = OsString::from(".");
    lock_name.push(file_name);
    lock_name.push(".lock");
    Ok(path.with_file_name(lock_name))
}

fn check_length(path: &Path) -> io::Result<()> {
    let length = path.as_os_str().len();
    let longest = ADDRESS_BYTES - 1;
    if length > longest {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!(
                "socket path `{}` has {length} bytes, but this system allows at most {longest}; choose a shorter one",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn prepare_parent(path: &Path) -> io::Result<()> {
    let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) else {
        return Ok(());
    };
    private::create_dir_all(parent)
        .and_then(|()| private::restrict_existing(parent))
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "cannot use `{}` as private socket directory: {error}",
                    parent.display()
                ),
            )
        })
}

/// Removes the socket that an ended listener left behind. Refuses a live listener or anything
/// that is not a socket.
fn remove_old_socket(path: &Path) -> io::Result<()> {
    let file_type = match fs::symlink_metadata(path) {
        Ok(meta) => meta.file_type(),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(io::Error::new(
                error.kind(),
                format!("cannot inspect socket path `{}`: {error}", path.display()),
            ));
        }
    };
    if !file_type.is_socket() {
        return Err(io::Error::new(
            ErrorKind::AlreadyExists,
            format!(
                "refusing to replace `{}`, which is not a socket",
                path.display()
            ),
        ));
    }
    // A live listener started outside `LocalListener` holds no lock file, so probe the socket
    // before unlinking it.
    match StdUnixStream::connect(path) {
        Ok(_) => {
            return Err(io::Error::new(
                ErrorKind::AddrInUse,
                format!("another process listens at `{}`", path.display()),
            ));
        }
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::ConnectionRefused | ErrorKind::NotFound
            ) => {}
        Err(error) if error.kind() == ErrorKind::WouldBlock => {
            return Err(io::Error::new(
                ErrorKind::AddrInUse,
                format!("another process listens at `{}`", path.display()),
            ));
        }
        Err(error) => {
            return Err(io::Error::new(
                error.kind(),
                format!("cannot probe existing socket `{}`: {error}", path.display()),
            ));
        }
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io::Error::new(
            error.kind(),
            format!("cannot remove old socket `{}`: {error}", path.display()),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_length_limit_leaves_room_for_the_null_byte() {
        let longest = PathBuf::from("x".repeat(ADDRESS_BYTES - 1));
        assert!(check_length(&longest).is_ok());
        assert!(std::os::unix::net::SocketAddr::from_pathname(&longest).is_ok());

        let too_long = PathBuf::from("x".repeat(ADDRESS_BYTES));
        let error = check_length(&too_long).unwrap_err().to_string();
        assert!(
            error.contains(&format!("at most {}", ADDRESS_BYTES - 1)),
            "{error}"
        );
        assert!(std::os::unix::net::SocketAddr::from_pathname(&too_long).is_err());
    }
}
