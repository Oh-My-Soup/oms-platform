//! The standard streams of a sandboxed program.

#![expect(unsafe_code, reason = "marks handles as inheritable")]

use std::{
    fs::OpenOptions,
    io,
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle, RawHandle},
    process, ptr,
    sync::MutexGuard,
};

use tokio::process::{ChildStderr, ChildStdin, ChildStdout};
use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};

use crate::{
    policy::{StdioConfig, StdioMode},
    process_tree::{Leader, lock_process_creation},
};

/// The ends of the program, and those of the host for piped streams.
///
/// The program inherits only its ends, and only while [`InheritableStreams`] exists.
pub(super) struct Streams {
    child_stdin: Option<OwnedHandle>,
    child_stdout: Option<OwnedHandle>,
    child_stderr: Option<OwnedHandle>,
    host_stdin: Option<OwnedHandle>,
    host_stdout: Option<OwnedHandle>,
    host_stderr: Option<OwnedHandle>,
}

impl Streams {
    pub(super) fn open(config: StdioConfig) -> io::Result<Self> {
        let (stdin, stdout, stderr) = match config {
            StdioConfig::Piped => (StdioMode::Piped, StdioMode::Piped, StdioMode::Piped),
            StdioConfig::NullStdinPipedOutputs => {
                (StdioMode::Null, StdioMode::Piped, StdioMode::Piped)
            }
            StdioConfig::Custom {
                stdin,
                stdout,
                stderr,
            } => (stdin, stdout, stderr),
        };
        let (child_stdin, host_stdin) = open_input(stdin)?;
        let (child_stdout, host_stdout) = open_output(stdout, io::stdout().as_handle())?;
        let (child_stderr, host_stderr) = open_output(stderr, io::stderr().as_handle())?;
        Ok(Self {
            child_stdin,
            child_stdout,
            child_stderr,
            host_stdin,
            host_stdout,
            host_stderr,
        })
    }

    /// Let the next process inherit the ends of the program, until the result is dropped.
    pub(super) fn make_inheritable(&self) -> io::Result<InheritableStreams<'_>> {
        let guard = InheritableStreams {
            streams: self,
            _creation: lock_process_creation(),
        };
        for handle in self.inheritable() {
            set_inheritable(handle, true)?;
        }
        Ok(guard)
    }

    /// The handles for the program to inherit, each one once. Valid as long as `self`.
    pub(super) fn inheritable(&self) -> Vec<RawHandle> {
        [&self.child_stdin, &self.child_stdout, &self.child_stderr]
            .into_iter()
            .flatten()
            .map(AsRawHandle::as_raw_handle)
            .collect()
    }

    /// Input, output and error output of the program, null for a stream that does not exist.
    pub(super) fn standard_handles(&self) -> [RawHandle; 3] {
        [&self.child_stdin, &self.child_stdout, &self.child_stderr].map(|stream| {
            stream
                .as_ref()
                .map_or(ptr::null_mut(), AsRawHandle::as_raw_handle)
        })
    }

    /// Close the ends of the program and give those of the host to `leader`.
    pub(super) fn attach_to(self, leader: &mut Leader) -> io::Result<()> {
        leader.stdin = self
            .host_stdin
            .map(|handle| ChildStdin::from_std(process::ChildStdin::from(handle)))
            .transpose()?;
        leader.stdout = self
            .host_stdout
            .map(|handle| ChildStdout::from_std(process::ChildStdout::from(handle)))
            .transpose()?;
        leader.stderr = self
            .host_stderr
            .map(|handle| ChildStderr::from_std(process::ChildStderr::from(handle)))
            .transpose()?;
        Ok(())
    }
}

/// While this exists, a new process can inherit the ends of the program. No [`ProcessTree`] is
/// started at the same time, because an unconfined child inherits everything it can.
///
/// What remains are children that other code starts directly with the standard library or Tokio.
/// Their own lock is private, so one that is started in the moment of `CreateProcessW` can still
/// get these handles.
///
/// [`ProcessTree`]: crate::ProcessTree
pub(super) struct InheritableStreams<'streams> {
    streams: &'streams Streams,
    _creation: MutexGuard<'static, ()>,
}

impl Drop for InheritableStreams<'_> {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "clearing the flag of an open handle does not fail, and drop could not report it"
    )]
    fn drop(&mut self) {
        for handle in self.streams.inheritable() {
            let _ = set_inheritable(handle, false);
        }
    }
}

/// `handle` must be open.
fn set_inheritable(handle: RawHandle, inheritable: bool) -> io::Result<()> {
    let flags = if inheritable { HANDLE_FLAG_INHERIT } else { 0 };
    // SAFETY: the call reads no memory, and a number that is no handle only gives an error.
    if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, flags) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The end of the program and the one of the host.
type StreamEnds = (Option<OwnedHandle>, Option<OwnedHandle>);

fn open_input(mode: StdioMode) -> io::Result<StreamEnds> {
    Ok(match mode {
        StdioMode::Piped => {
            let (reader, writer) = io::pipe()?;
            (Some(reader.into()), Some(writer.into()))
        }
        StdioMode::Null => (Some(open_null()?), None),
        StdioMode::Inherit => (duplicate(io::stdin().as_handle())?, None),
    })
}

fn open_output(mode: StdioMode, inherited: BorrowedHandle<'_>) -> io::Result<StreamEnds> {
    Ok(match mode {
        StdioMode::Piped => {
            let (reader, writer) = io::pipe()?;
            (Some(writer.into()), Some(reader.into()))
        }
        StdioMode::Null => (Some(open_null()?), None),
        StdioMode::Inherit => (duplicate(inherited)?, None),
    })
}

fn open_null() -> io::Result<OwnedHandle> {
    let file = OpenOptions::new().read(true).write(true).open("NUL")?;
    Ok(file.into())
}

/// A copy of a stream of this program, or `None` if it has none.
fn duplicate(stream: BorrowedHandle<'_>) -> io::Result<Option<OwnedHandle>> {
    if stream.as_raw_handle().is_null() {
        return Ok(None);
    }
    stream.try_clone_to_owned().map(Some)
}
