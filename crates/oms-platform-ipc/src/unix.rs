//! Unix sockets with mode `0600` in a directory with mode `0700`.

use std::{
    ffi::OsString,
    fs::{self, File, Metadata, Permissions, TryLockError},
    io::{self, ErrorKind},
    mem,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            ffi::OsStrExt,
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    ptr,
};

use oms_platform_user::{private, unix::effective_user_id};
use tokio::net::{UnixListener, UnixStream, unix::UCred};

use crate::Peer;

pub(crate) type Stream = UnixStream;

/// Size of `sockaddr_un.sun_path`, which includes a closing null byte.
const ADDRESS_BYTES: usize = if cfg!(target_os = "linux") { 108 } else { 104 };
/// Bounded retries if a previous listener unlinks its lock file while we open it.
const LOCK_ACQUIRE_ATTEMPTS: usize = 8;
/// Bounded retries if a non-blocking `connect(2)` probe is interrupted by a signal.
const CONNECT_EINTR_ATTEMPTS: usize = 4;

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

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
#[expect(
    unsafe_code,
    reason = "creates a non-blocking, close-on-exec AF_UNIX socket via socket(2)"
)]
fn create_nonblocking_unix_socket() -> io::Result<OwnedFd> {
    // SAFETY: `socket` takes only integer arguments and accesses no caller memory.
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` was just returned by `socket(2)` and is exclusively owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)))]
#[expect(
    unsafe_code,
    reason = "creates an AF_UNIX socket and sets FD_CLOEXEC and O_NONBLOCK via socket(2) and fcntl(2)"
)]
fn create_nonblocking_unix_socket() -> io::Result<OwnedFd> {
    // SAFETY: `socket` takes only integer arguments and accesses no caller memory.
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` was just returned by `socket(2)` and is exclusively owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: `F_SETFD` takes a single integer argument and accesses no caller memory.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `F_GETFL` takes no extra arguments and accesses no caller memory.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `F_SETFL` takes a single integer argument and accesses no caller memory.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Probes `path` with a non-blocking `AF_UNIX` `SOCK_STREAM` `connect(2)` so a saturated listener
/// backlog fails immediately with `EAGAIN`/`WouldBlock` or `EINPROGRESS` instead of blocking.
#[expect(
    unsafe_code,
    reason = "populates sockaddr_un and calls non-blocking connect(2) on an AF_UNIX socket"
)]
fn connect_nonblocking(path: &Path) -> io::Result<OwnedFd> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "socket path is empty",
        ));
    }
    if bytes.contains(&0) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("socket path `{}` contains a null byte", path.display()),
        ));
    }

    // SAFETY: `libc::sockaddr_un` is a C struct of integer fields where all-zero bytes are valid.
    let mut addr: libc::sockaddr_un = unsafe { mem::zeroed() };
    if bytes.len() >= addr.sun_path.len() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("socket path `{}` exceeds sun_path capacity", path.display()),
        ));
    }
    addr.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX)
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "AF_UNIX does not fit sa_family_t"))?;
    // SAFETY: `bytes.len() < addr.sun_path.len()`, leaving a trailing NUL byte from `zeroed()`.
    // `u8` and `libc::c_char` both have size 1 and alignment 1, and the regions do not overlap.
    unsafe {
        ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            addr.sun_path.as_mut_ptr().cast::<u8>(),
            bytes.len(),
        );
    }

    let path_offset = mem::offset_of!(libc::sockaddr_un, sun_path);
    let addr_len = path_offset
        .checked_add(bytes.len())
        .and_then(|len| len.checked_add(1))
        .and_then(|len| libc::socklen_t::try_from(len).ok())
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "socket address length overflow"))?;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        addr.sun_len = u8::try_from(addr_len)
            .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "sun_len overflow"))?;
    }

    let fd = create_nonblocking_unix_socket()?;
    for _ in 0..CONNECT_EINTR_ATTEMPTS {
        // SAFETY: `fd` is an open Unix socket owned here, and `addr` is an initialized
        // `sockaddr_un` with at least `addr_len` readable bytes.
        let ret = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        if ret == 0 {
            return Ok(fd);
        }
        let error = io::Error::last_os_error();
        if error.kind() != ErrorKind::Interrupted {
            return Err(error);
        }
    }
    Err(io::Error::new(
        ErrorKind::Interrupted,
        "non-blocking connect repeatedly interrupted",
    ))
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
    // with a non-blocking connect before unlinking it.
    match connect_nonblocking(path) {
        Ok(_probe) => {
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
        Err(error)
            if error.kind() == ErrorKind::WouldBlock
                || matches!(
                    error.raw_os_error(),
                    Some(libc::EINPROGRESS | libc::EALREADY | libc::EISCONN)
                ) =>
        {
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
    use std::os::unix::net::UnixListener as StdUnixListener;

    use tempfile::TempDir;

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

        let empty_error = connect_nonblocking(Path::new("")).unwrap_err();
        assert_eq!(empty_error.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn connect_nonblocking_distinguishes_live_and_stale_external_sockets() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("probe.sock");
        let external = StdUnixListener::bind(&path).unwrap();

        let probe = connect_nonblocking(&path);
        assert!(
            probe.is_ok()
                || probe.as_ref().is_err_and(|error| {
                    error.kind() == ErrorKind::WouldBlock
                        || error.raw_os_error() == Some(libc::EINPROGRESS)
                }),
            "expected live listener probe to connect or be in progress, got {probe:?}"
        );
        drop(probe);
        drop(external);

        let stale = connect_nonblocking(&path).unwrap_err();
        assert_eq!(stale.kind(), ErrorKind::ConnectionRefused);
    }

    // On Linux, a blocking connect(2) to a saturated AF_UNIX listen backlog sleeps indefinitely in
    // `unix_wait_for_peer`, whereas a non-blocking connect(2) returns `EAGAIN` immediately. (On
    // BSD/macOS, `unp_connect` returns `ECONNREFUSED` rather than blocking when the queue fills.)
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn binding_does_not_block_on_saturated_external_listener() {
        use std::time::Duration;

        const MAX_QUEUE_PROBES: usize = 256;

        let root = TempDir::new().unwrap();
        let path = root.path().join("saturated.sock");
        let external = StdUnixListener::bind(&path).unwrap();

        // Shrink the backlog to 1 so saturating the queue needs only a few file descriptors.
        #[expect(
            unsafe_code,
            reason = "sets a small listen backlog on the test UnixListener to saturate it deterministically"
        )]
        // SAFETY: `external` is a valid listening socket and `listen` takes only integers.
        let listen_ret = unsafe { libc::listen(external.as_raw_fd(), 1) };
        assert_eq!(listen_ret, 0, "listen(1): {}", io::Error::last_os_error());

        let mut queued = Vec::new();
        let mut saturated = false;
        for _ in 0..MAX_QUEUE_PROBES {
            match connect_nonblocking(&path) {
                Ok(client) => queued.push(client),
                Err(error)
                    if error.kind() == ErrorKind::WouldBlock
                        || error.raw_os_error() == Some(libc::EINPROGRESS) =>
                {
                    saturated = true;
                    break;
                }
                Err(error) => panic!("unexpected error while saturating backlog: {error}"),
            }
        }
        assert!(saturated, "failed to saturate external listener backlog");

        let probe_path = path.clone();
        let bind_task =
            tokio::task::spawn_blocking(move || crate::LocalListener::bind(&probe_path));
        let result = match tokio::time::timeout(Duration::from_secs(2), bind_task).await {
            Ok(joined) => joined.unwrap(),
            Err(elapsed) => {
                // Unblock any wedged connect(2) before failing so the test runner can exit.
                drop(queued);
                drop(external);
                panic!("LocalListener::bind blocked on saturated external listener: {elapsed}");
            }
        };

        let error = result.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::AddrInUse);
        assert!(
            fs::symlink_metadata(&path).is_ok(),
            "saturated external socket must not be unlinked"
        );
        assert!(
            !lock_path_for(&path).unwrap().exists(),
            "failed bind must clean up its sibling lock file"
        );

        drop(queued);
        drop(external);

        // Once the external listener closes, binding replaces the now-stale socket cleanly.
        drop(crate::LocalListener::bind(&path).unwrap());
    }
}
