//! Local connections between programs of the same user: a Unix socket on Linux and macOS, a named
//! pipe on Windows.
//!
//! Both sides refuse a program of another user. The listener checks each client before
//! [`LocalListener::accept`] returns it, and [`LocalStream::connect`] checks who runs the listener.

#![deny(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::{
    io::{self, IoSlice},
    path::Path,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(unix)]
use self::unix as system;
#[cfg(windows)]
use self::windows as system;

/// Accepts connections from programs of the current user.
///
/// Dropping it removes the socket file.
#[derive(Debug)]
pub struct LocalListener(system::Listener);

impl LocalListener {
    /// Listens at `path`.
    ///
    /// The parent directory is created if it is missing, and must not be a symlink. Fails if
    /// `path` exists and is not a socket, or with [`io::ErrorKind::AddrInUse`] while another
    /// listener is active at `path`.
    ///
    /// On Unix the parent directory is made private, also if it existed, and a stale socket left
    /// behind by an ended listener is replaced. On Windows nothing is created at `path`; it only
    /// gives the pipe its name.
    ///
    /// Must be called inside a Tokio runtime with I/O enabled.
    pub fn bind(path: &Path) -> io::Result<Self> {
        system::Listener::bind(path).map(Self)
    }

    /// Waits for the next client. Clients of other users are disconnected without a word.
    ///
    /// An error concerns one connection or a lack of resources. The listener can still be used.
    /// Dropping the future before it is ready loses no client.
    pub async fn accept(&mut self) -> io::Result<(LocalStream, Peer)> {
        let (stream, peer) = self.0.accept().await?;
        Ok((LocalStream(stream), peer))
    }
}

/// The other side of an accepted connection. It always runs as the current user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    process_id: Option<u32>,
}

impl Peer {
    /// Process ID of the client when it connected. It can have ended since, so do not base access
    /// decisions on it.
    #[must_use]
    pub fn process_id(self) -> Option<u32> {
        self.process_id
    }
}

/// A connection between two programs of the same user.
///
/// Dropping it closes it in both directions. Use [`tokio::io::split`] to read and write
/// independently. A named pipe cannot be closed in one direction, so
/// [`shutdown`](tokio::io::AsyncWriteExt::shutdown) tells the other side nothing on Windows.
#[derive(Debug)]
pub struct LocalStream(system::Stream);

impl LocalStream {
    /// Connects to the [`LocalListener`] at `path`.
    ///
    /// Fails with [`io::ErrorKind::PermissionDenied`] if another user runs it.
    pub async fn connect(path: &Path) -> io::Result<Self> {
        system::connect(path).await.map(Self)
    }
}

impl AsyncRead for LocalStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buf)
    }
}

impl AsyncWrite for LocalStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }
}
