//! Named pipes that only the current user can open.
//!
//! Pipe names are global, and any user can create one first. The name therefore contains the user,
//! the listener insists on being the first with it, and the client checks who owns the pipe.

#![expect(unsafe_code, reason = "wraps the Windows named pipe and token API")]

use std::{
    ffi::c_void,
    fmt::Write as _,
    fs,
    io::{self, ErrorKind, IoSlice},
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    path::{Path, PathBuf},
    pin::Pin,
    process, ptr,
    task::{Context, Poll},
    time::Duration,
};

use oms_platform_user::{
    private::{self, OwnerOnlyDescriptor},
    windows::{Sid, object_owner},
};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions},
    time::sleep,
};
use windows_sys::Win32::{
    Foundation::ERROR_PIPE_BUSY,
    Security::{RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_QUERY},
    System::{
        Pipes::{GetNamedPipeClientProcessId, ImpersonateNamedPipeClient},
        Threading::{GetCurrentThread, OpenThreadToken},
    },
};

use crate::Peer;

/// Between two clients there is a moment without a free pipe instance. A client then tries again
/// for up to five seconds.
const BUSY_RETRY_DELAY: Duration = Duration::from_millis(10);
const BUSY_RETRIES: u32 = 500;

#[derive(Debug)]
pub(crate) struct Listener {
    pipe_name: String,
    /// The instance for the next client. Missing only after it could not be created.
    waiting: Option<NamedPipeServer>,
}

impl Listener {
    pub(crate) fn bind(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            private::create_dir_all(parent).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "cannot use `{}` as socket directory: {error}",
                        parent.display()
                    ),
                )
            })?;
        }
        if fs::symlink_metadata(path).is_ok() {
            return Err(io::Error::new(
                ErrorKind::AlreadyExists,
                format!("a file exists at the socket path `{}`", path.display()),
            ));
        }
        let pipe_name = pipe_name(path)?;
        let first = create_instance(&pipe_name, true).map_err(|error| {
            if error.kind() == ErrorKind::PermissionDenied {
                io::Error::new(
                    ErrorKind::AddrInUse,
                    format!("another process listens at `{}`", path.display()),
                )
            } else {
                error
            }
        })?;
        Ok(Self {
            pipe_name,
            waiting: Some(first),
        })
    }

    pub(crate) async fn accept(&mut self) -> io::Result<(Stream, Peer)> {
        loop {
            let instance = match &mut self.waiting {
                Some(instance) => instance,
                empty => empty.insert(create_instance(&self.pipe_name, false)?),
            };
            let connected = instance.connect().await;
            // The next instance must exist before this one can close. Otherwise the name would be
            // free for a moment. If it cannot be created, the next call tries again and reports it.
            let next = create_instance(&self.pipe_name, false).ok();
            let Some(pipe) = std::mem::replace(&mut self.waiting, next) else {
                continue;
            };
            connected?;
            // The check only fails without a foreign user if the client is already gone.
            if client_user(&pipe).is_ok_and(|user| is_current_user(&user)) {
                let peer = Peer {
                    process_id: client_process_id(&pipe),
                };
                return Ok((Stream::Accepted(pipe), peer));
            }
        }
    }
}

/// An open end of a pipe.
#[derive(Debug)]
pub(crate) enum Stream {
    Accepted(NamedPipeServer),
    Connected(NamedPipeClient),
}

pub(crate) async fn connect(path: &Path) -> io::Result<Stream> {
    let pipe_name = pipe_name(path)?;
    let mut retries = 0..BUSY_RETRIES;
    let pipe = loop {
        // Tokio opens the pipe so that the listener can identify this process, but not act as it.
        match ClientOptions::new().open(&pipe_name) {
            Err(error)
                if error.raw_os_error() == Some(ERROR_PIPE_BUSY.cast_signed())
                    && retries.next().is_some() =>
            {
                sleep(BUSY_RETRY_DELAY).await;
            }
            opened => break opened?,
        }
    };
    if !is_current_user(&object_owner(pipe.as_handle())?) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "another user listens on this pipe",
        ));
    }
    Ok(Stream::Connected(pipe))
}

fn is_current_user(user: &Sid) -> bool {
    Sid::current_user().is_ok_and(|current| current == *user)
}

/// The name for a socket path. Different spellings of one path give the same name. The parent
/// directory must exist.
fn pipe_name(path: &Path) -> io::Result<String> {
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "the path has no file name"))?;
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let resolved: PathBuf = fs::canonicalize(parent)?.join(file_name);
    let resolved = resolved.to_str().ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            "the socket path is not valid Unicode",
        )
    })?;
    let mut name = format!(r"\\.\pipe\oms-{}-", Sid::current_user()?);
    for byte in Sha256::digest(resolved.to_lowercase()) {
        write!(name, "{byte:02x}").map_err(io::Error::other)?;
    }
    Ok(name)
}

/// Creates a pipe instance that rejects other computers and other users.
fn create_instance(pipe_name: &str, first: bool) -> io::Result<NamedPipeServer> {
    let descriptor = OwnerOnlyDescriptor::new_file()?;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the structure has 24 bytes"
    )]
    let length = size_of::<SECURITY_ATTRIBUTES>() as u32;
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: length,
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: 0,
    };
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true);
    // SAFETY: the pointer is a valid SECURITY_ATTRIBUTES. It points to `descriptor`, which lives
    // until the end of this function.
    let instance = unsafe {
        options
            .create_with_security_attributes_raw(pipe_name, (&raw mut attributes).cast::<c_void>())
    }?;
    // Without an open instance, another user could have taken the name. A later instance then
    // belongs to that pipe and has its rules.
    if !first && !is_current_user(&object_owner(instance.as_handle())?) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "another user took the pipe name",
        ));
    }
    Ok(instance)
}

fn client_process_id(pipe: &NamedPipeServer) -> Option<u32> {
    let mut process_id = 0;
    // SAFETY: the pipe is open, and `process_id` is writable.
    let status = unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &raw mut process_id) };
    (status != 0).then_some(process_id)
}

/// The user that the client had when it opened the pipe. Its process ID could belong to another
/// process by now, so the token is read through the pipe.
fn client_user(pipe: &NamedPipeServer) -> io::Result<Sid> {
    let impersonation = Impersonation::of_client(pipe.as_handle())?;
    let mut token = ptr::null_mut();
    // SAFETY: the function takes no arguments and returns a pseudo handle that is always valid.
    let thread = unsafe { GetCurrentThread() };
    // The token is opened with the rights of this process, because the client allows no more than
    // to be identified.
    // SAFETY: `thread` is valid, and `token` is writable.
    if unsafe { OpenThreadToken(thread, TOKEN_QUERY, 1, &raw mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenThreadToken succeeded, so `token` is an open handle that nothing else owns.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    drop(impersonation);
    Sid::of_token(token.as_handle())
}

/// While it exists, this thread acts as the client of a pipe.
struct Impersonation(());

impl Impersonation {
    fn of_client(pipe: BorrowedHandle<'_>) -> io::Result<Self> {
        // SAFETY: the pipe is open. The guard ends the impersonation on this thread, because the
        // caller holds it in a function without `await`.
        if unsafe { ImpersonateNamedPipeClient(pipe.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(()))
    }
}

impl Drop for Impersonation {
    fn drop(&mut self) {
        // SAFETY: the function has no arguments and affects only the token of this thread.
        if unsafe { RevertToSelf() } == 0 {
            // The thread would go on with the identity of the client.
            process::abort();
        }
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Accepted(pipe) => Pin::new(pipe).poll_read(cx, buf),
            Self::Connected(pipe) => Pin::new(pipe).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Accepted(pipe) => Pin::new(pipe).poll_write(cx, buf),
            Self::Connected(pipe) => Pin::new(pipe).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Accepted(pipe) => Pin::new(pipe).poll_flush(cx),
            Self::Connected(pipe) => Pin::new(pipe).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Accepted(pipe) => Pin::new(pipe).poll_shutdown(cx),
            Self::Connected(pipe) => Pin::new(pipe).poll_shutdown(cx),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Accepted(pipe) => Pin::new(pipe).poll_write_vectored(cx, bufs),
            Self::Connected(pipe) => Pin::new(pipe).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Accepted(pipe) => pipe.is_write_vectored(),
            Self::Connected(pipe) => pipe.is_write_vectored(),
        }
    }
}

#[cfg(test)]
mod tests {
    use oms_platform_user::windows::LocalDescriptor;
    use tempfile::TempDir;
    use windows_sys::Win32::Foundation::ERROR_INVALID_OWNER;

    use super::*;

    /// Wine 10 ignores the flag for the first instance.
    fn refuses_second_first_instance() -> bool {
        !Path::new(r"C:\windows\system32\winecfg.exe").exists()
    }

    /// Creates a pipe that everyone may use, with the administrators as owner. Only an
    /// administrator can do this, as which CI and Wine run.
    fn create_foreign_pipe(pipe_name: &str) -> io::Result<NamedPipeServer> {
        let descriptor = LocalDescriptor::parse("O:BAD:P(A;;FA;;;WD)").unwrap();
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: 24,
            lpSecurityDescriptor: descriptor.as_ptr(),
            bInheritHandle: 0,
        };
        // SAFETY: the attributes and the descriptor live until the end of this function.
        unsafe {
            ServerOptions::new().create_with_security_attributes_raw(
                pipe_name,
                (&raw mut attributes).cast::<c_void>(),
            )
        }
    }

    #[tokio::test]
    async fn a_pipe_of_another_owner_is_refused() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("test.sock");
        let name = pipe_name(&path).unwrap();
        let _foreign = match create_foreign_pipe(&name) {
            Err(error) if error.raw_os_error() == Some(ERROR_INVALID_OWNER.cast_signed()) => return,
            created => created.unwrap(),
        };

        let error = connect(&path).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), "another user listens on this pipe");
        if refuses_second_first_instance() {
            assert!(Listener::bind(&path).is_err());
        }
        let error = create_instance(&name, false).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    }

    #[tokio::test]
    async fn a_client_is_identified_by_its_token() {
        let root = TempDir::new().unwrap();
        let path = root.path().join("test.sock");
        let instance = create_instance(&pipe_name(&path).unwrap(), true).unwrap();
        let client = connect(&path).await.unwrap();
        instance.connect().await.unwrap();
        assert_eq!(
            client_user(&instance).unwrap(),
            Sid::current_user().unwrap()
        );
        assert_eq!(client_process_id(&instance), Some(process::id()));
        drop(client);
    }
}
