//! Reads the output of a child in a task.

use std::io;

use tokio::{
    io::{AsyncRead, AsyncReadExt},
    task::JoinHandle,
};

/// A piped output stream.
pub(super) trait OutputPipe: AsyncRead + Unpin + Send + 'static {}

impl<Pipe: AsyncRead + Unpin + Send + 'static> OutputPipe for Pipe {}

/// A task that reads until the pipe is closed. Dropping this value does not stop it.
pub(super) struct Drain(JoinHandle<()>);

impl Drain {
    /// Give everything that comes out of `pipe` to `keep`.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "same signature as on Windows, where it can fail"
    )]
    pub(super) fn start(
        mut pipe: impl OutputPipe,
        mut keep: impl FnMut(&[u8]) + Send + 'static,
    ) -> io::Result<Self> {
        Ok(Self(tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            while let Ok(length) = pipe.read(&mut buffer).await {
                match buffer.get(..length) {
                    Some(chunk) if !chunk.is_empty() => keep(chunk),
                    _ => break,
                }
            }
        })))
    }

    /// Wait until the pipe is closed.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the task is not cancelled here and does not panic"
    )]
    pub(super) async fn finished(self) {
        let _ = self.0.await;
    }

    pub(super) fn abort(self) {
        self.0.abort();
    }
}
