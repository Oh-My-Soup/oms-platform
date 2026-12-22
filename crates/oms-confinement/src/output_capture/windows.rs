//! Reads the output of a child in a thread.
//!
//! Tokio reads the pipes of a child with blocking calls, and a runtime waits for those before it
//! ends. A background process that keeps the pipe open would so keep OMS from ending. Nothing waits
//! for this thread.

use std::{
    fs::File,
    io::{self, Read},
    os::windows::io::OwnedHandle,
    thread,
};

use tokio::{
    process::{ChildStderr, ChildStdout},
    sync::oneshot,
};

/// A piped output stream.
pub(super) trait OutputPipe {
    fn into_handle(self) -> io::Result<OwnedHandle>;
}

impl OutputPipe for ChildStdout {
    fn into_handle(self) -> io::Result<OwnedHandle> {
        self.into_owned_handle()
    }
}

impl OutputPipe for ChildStderr {
    fn into_handle(self) -> io::Result<OwnedHandle> {
        self.into_owned_handle()
    }
}

/// A thread that reads until the pipe is closed. Dropping this value does not stop it.
pub(super) struct Drain(oneshot::Receiver<()>);

impl Drain {
    /// Give everything that comes out of `pipe` to `keep`.
    pub(super) fn start(
        pipe: impl OutputPipe,
        mut keep: impl FnMut(&[u8]) + Send + 'static,
    ) -> io::Result<Self> {
        let mut pipe = File::from(pipe.into_handle()?);
        let (closed, receiver) = oneshot::channel();
        thread::Builder::new()
            .name("oms-output-capture".to_owned())
            .spawn(move || {
                let mut buffer = [0u8; 4096];
                while let Ok(length) = pipe.read(&mut buffer) {
                    match buffer.get(..length) {
                        Some(chunk) if !chunk.is_empty() => keep(chunk),
                        _ => break,
                    }
                }
                drop::<oneshot::Sender<()>>(closed);
            })?;
        Ok(Self(receiver))
    }

    /// Wait until the pipe is closed.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the thread only drops the sender, which is reported as an error"
    )]
    pub(super) async fn finished(self) {
        let _ = self.0.await;
    }

    /// The thread ends when the pipe does, which is soon after the tree was killed.
    #[expect(clippy::unused_self, reason = "same signature as on Unix")]
    pub(super) fn abort(self) {}
}
