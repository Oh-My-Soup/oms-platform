//! Bounded capture of a child's output until it exits, times out or is cancelled.

use std::{
    future::Future,
    io, mem,
    process::ExitStatus,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt},
    task::JoinHandle,
};

use crate::process_group::ProcessGroupChild;

/// How long each stream may still deliver buffered bytes after the child exited.
const DRAIN_WINDOW: Duration = Duration::from_millis(200);

/// Why [`capture_output`] stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureEnd {
    /// The child exited by itself.
    Exited {
        status: ExitStatus,
        /// Another process, such as a background job, still held an output pipe open when the
        /// collection stopped.
        output_incomplete: bool,
    },
    /// The timeout passed and the process group was killed.
    TimedOut,
    /// The cancellation future completed and the process group was killed.
    Cancelled,
}

/// Output collected by [`capture_output`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Bytes read from stdout, including the bytes that did not fit in the limit.
    pub stdout_seen_bytes: u64,
    /// Bytes read from stderr, including the bytes that did not fit in the limit.
    pub stderr_seen_bytes: u64,
    /// Whether bytes were dropped because of the limit.
    pub truncated: bool,
    pub end: CaptureEnd,
}

/// Collect the piped stdout and stderr of `child` until it exits, `timeout` passes or `cancelled`
/// completes. On timeout and cancellation the whole process group is killed.
///
/// `child` is a [`ProcessGroupChild`] or a [`ConfinedChild`](crate::ConfinedChild). It is dropped at
/// the end, so background processes of a confined child are killed and those of a clean child keep
/// running. Their later output is read and discarded, so that they are not stopped by a closed pipe.
///
/// At most `max_output_bytes` are kept for both streams together. Streams that are not piped, or
/// that were taken before, stay empty. Must be called inside a Tokio runtime.
///
/// # Errors
///
/// Fails only if waiting for the child fails.
pub async fn capture_output<Child, Cancelled>(
    mut child: Child,
    timeout: Duration,
    max_output_bytes: usize,
    cancelled: Cancelled,
) -> io::Result<CapturedOutput>
where
    Child: AsMut<ProcessGroupChild>,
    Cancelled: Future<Output = ()>,
{
    let group = child.as_mut();
    let capture = Arc::new(Mutex::new(BoundedCapture::new(max_output_bytes)));
    let stdout_task = group
        .take_stdout()
        .map(|reader| tokio::spawn(drain_stream(reader, Arc::clone(&capture), Stream::Stdout)));
    let stderr_task = group
        .take_stderr()
        .map(|reader| tokio::spawn(drain_stream(reader, Arc::clone(&capture), Stream::Stderr)));

    let exit_or_interrupt = tokio::select! {
        status = group.wait() => Ok(status?),
        () = tokio::time::sleep(timeout) => Err(CaptureEnd::TimedOut),
        () = cancelled => Err(CaptureEnd::Cancelled),
    };

    let end = match exit_or_interrupt {
        Ok(status) => {
            let stdout_complete = finish_drain(stdout_task).await;
            let stderr_complete = finish_drain(stderr_task).await;
            CaptureEnd::Exited {
                status,
                output_incomplete: !(stdout_complete && stderr_complete),
            }
        }
        Err(interrupt) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the result is already decided, and dropping the child retries the kill"
            )]
            let _ = group.kill_group().await;
            for task in [stdout_task, stderr_task].into_iter().flatten() {
                task.abort();
            }
            interrupt
        }
    };

    let output = lock(&capture).take_output(end);
    Ok(output)
}

#[derive(Debug, Clone, Copy)]
enum Stream {
    Stdout,
    Stderr,
}

#[derive(Debug, Default)]
struct StreamBuffer {
    kept: Vec<u8>,
    seen_bytes: u64,
}

/// Capture buffer that both drain tasks write to.
#[derive(Debug)]
struct BoundedCapture {
    remaining: usize,
    truncated: bool,
    stdout: StreamBuffer,
    stderr: StreamBuffer,
}

impl BoundedCapture {
    fn new(limit: usize) -> Self {
        Self {
            remaining: limit,
            truncated: false,
            stdout: StreamBuffer::default(),
            stderr: StreamBuffer::default(),
        }
    }

    fn push(&mut self, chunk: &[u8], stream: Stream) {
        let buffer = match stream {
            Stream::Stdout => &mut self.stdout,
            Stream::Stderr => &mut self.stderr,
        };
        buffer.seen_bytes = buffer.seen_bytes.saturating_add(chunk.len() as u64);
        let (kept, dropped) = chunk.split_at(self.remaining.min(chunk.len()));
        buffer.kept.extend_from_slice(kept);
        self.remaining -= kept.len();
        self.truncated |= !dropped.is_empty();
    }

    /// Move the output out. A drain task that is still running keeps no further bytes.
    fn take_output(&mut self, end: CaptureEnd) -> CapturedOutput {
        self.remaining = 0;
        CapturedOutput {
            stdout: mem::take(&mut self.stdout.kept),
            stderr: mem::take(&mut self.stderr.kept),
            stdout_seen_bytes: self.stdout.seen_bytes,
            stderr_seen_bytes: self.stderr.seen_bytes,
            truncated: self.truncated,
            end,
        }
    }
}

fn lock(capture: &Mutex<BoundedCapture>) -> MutexGuard<'_, BoundedCapture> {
    capture.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn drain_stream<R: AsyncRead + Unpin>(
    mut reader: R,
    capture: Arc<Mutex<BoundedCapture>>,
    stream: Stream,
) {
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                #[expect(
                    clippy::indexing_slicing,
                    reason = "a read never reports more bytes than the buffer holds"
                )]
                let chunk = &buf[..n];
                lock(&capture).push(chunk, stream);
            }
        }
    }
}

/// Gives a drain task a short grace window to finish buffered pipe bytes after the child exited.
/// Returns `false` if another process still held the pipe open when the window ended.
async fn finish_drain(task: Option<JoinHandle<()>>) -> bool {
    match task {
        Some(task) => tokio::time::timeout(DRAIN_WINDOW, task).await.is_ok(),
        None => true,
    }
}
