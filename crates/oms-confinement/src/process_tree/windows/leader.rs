//! The first process of a tree: its pipes, its end and its exit code.

#![expect(
    unsafe_code,
    reason = "wraps the process and wait functions of Windows"
)]

use std::{
    ffi::c_void,
    io,
    os::windows::{
        io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
        process::ExitStatusExt,
    },
    process::{self, ExitStatus},
    ptr,
    sync::Arc,
};

use tokio::{
    process::{ChildStderr, ChildStdin, ChildStdout},
    sync::Notify,
};
use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::Threading::{
        GetExitCodeProcess, INFINITE, OpenProcess, PROCESS_SYNCHRONIZE,
        RegisterWaitForSingleObject, ResumeThread, TerminateProcess, UnregisterWaitEx,
        WT_EXECUTEINWAITTHREAD, WT_EXECUTEONLYONCE, WaitForSingleObject,
    },
};

/// Exit code of a leader that is killed.
const KILLED_EXIT_CODE: u32 = 1;

/// A started process and the ends of its pipes.
#[derive(Debug)]
pub(crate) struct Leader {
    pub(crate) stdin: Option<ChildStdin>,
    pub(crate) stdout: Option<ChildStdout>,
    pub(crate) stderr: Option<ChildStderr>,
    pid: u32,
    /// Set once the end was seen. From then on the process counts as reaped, as on Unix.
    status: Option<ExitStatus>,
    /// Dropped before `process`, because it waits for that handle.
    watch: Option<ExitWatch>,
    process: OwnedHandle,
}

impl Leader {
    pub(super) fn from_child(mut child: process::Child) -> io::Result<Self> {
        let stdin = child.stdin.take().map(ChildStdin::from_std).transpose()?;
        let stdout = child.stdout.take().map(ChildStdout::from_std).transpose()?;
        let stderr = child.stderr.take().map(ChildStderr::from_std).transpose()?;
        let pid = child.id();
        Ok(Self {
            stdin,
            stdout,
            stderr,
            ..Self::new(OwnedHandle::from(child), pid)
        })
    }

    /// The process `pid`, without pipes. The handle needs the rights to wait, to query and to
    /// terminate.
    pub(crate) fn new(process: OwnedHandle, pid: u32) -> Self {
        Self {
            stdin: None,
            stdout: None,
            stderr: None,
            pid,
            status: None,
            watch: None,
            process,
        }
    }

    pub(crate) fn id(&self) -> Option<u32> {
        self.status.is_none().then_some(self.pid)
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.status.is_none() && has_ended(&self.process)? {
            let mut code = 0;
            // SAFETY: the process handle is open, and `code` is writable.
            if unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &raw mut code) } == 0 {
                return Err(io::Error::last_os_error());
            }
            self.watch = None;
            self.status = Some(ExitStatus::from_raw(code));
        }
        Ok(self.status)
    }

    pub(crate) async fn wait(&mut self) -> io::Result<ExitStatus> {
        // As `tokio::process::Child` does, so that a child that reads to the end of stdin exits.
        drop(self.stdin.take());
        loop {
            if let Some(status) = self.try_wait()? {
                return Ok(status);
            }
            let ended = if let Some(watch) = &self.watch {
                Arc::clone(&watch.ended)
            } else {
                let watch = ExitWatch::new(&self.process)?;
                Arc::clone(&self.watch.insert(watch).ended)
            };
            ended.notified().await;
        }
    }

    pub(crate) fn start_kill(&mut self) -> io::Result<()> {
        // SAFETY: the process handle is open.
        if unsafe { TerminateProcess(self.process.as_raw_handle(), KILLED_EXIT_CODE) } != 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        // Access is denied while the process is already ending, for example because its job was
        // terminated.
        if error.kind() == io::ErrorKind::PermissionDenied {
            return Ok(());
        }
        Err(error)
    }
}

/// Tells a task when a process has ended, without a thread for each process.
#[derive(Debug)]
struct ExitWatch {
    ended: Arc<Notify>,
    /// A reference to `ended` that belongs to the registration.
    context: *const Notify,
    registration: HANDLE,
}

// SAFETY: the registration can be ended from any thread, and `Notify` can be shared.
unsafe impl Send for ExitWatch {}
// SAFETY: as above, and shared access only clones the `Arc`.
unsafe impl Sync for ExitWatch {}

impl ExitWatch {
    /// `process` must stay open while the result exists.
    fn new(process: &OwnedHandle) -> io::Result<Self> {
        let ended = Arc::new(Notify::new());
        let context = Arc::into_raw(Arc::clone(&ended));
        let mut registration = ptr::null_mut();
        // SAFETY: the process handle is open and stays open until the registration ends, `context`
        // is a reference that is given back only after that, and `registration` is writable.
        let status = unsafe {
            RegisterWaitForSingleObject(
                &raw mut registration,
                process.as_raw_handle(),
                Some(notify_ended),
                context.cast::<c_void>(),
                INFINITE,
                WT_EXECUTEINWAITTHREAD | WT_EXECUTEONLYONCE,
            )
        };
        if status == 0 {
            let error = io::Error::last_os_error();
            // SAFETY: there is no registration, so the reference from `into_raw` is unused.
            drop(unsafe { Arc::from_raw(context) });
            return Err(error);
        }
        Ok(Self {
            ended,
            context,
            registration,
        })
    }
}

impl Drop for ExitWatch {
    fn drop(&mut self) {
        // SAFETY: the registration is ended once, here. INVALID_HANDLE_VALUE makes the call wait
        // for a callback that is running.
        let status = unsafe { UnregisterWaitEx(self.registration, INVALID_HANDLE_VALUE) };
        if status != 0 {
            // SAFETY: the registration has ended and no callback runs, so nothing else uses the
            // reference from `into_raw`. After a failure it is leaked, because one still could.
            drop(unsafe { Arc::from_raw(self.context) });
        }
    }
}

/// # Safety
///
/// `context` must point to a live [`Notify`].
unsafe extern "system" fn notify_ended(context: *mut c_void, _timed_out: bool) {
    // SAFETY: guaranteed by the caller. The registration owns a reference while this can run.
    unsafe { &*context.cast::<Notify>() }.notify_one();
}

/// Whether the process has ended. The handle needs the right to wait.
fn has_ended(process: &impl AsRawHandle) -> io::Result<bool> {
    // SAFETY: the handle is open, because it is borrowed.
    match unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err(io::Error::last_os_error()),
    }
}

pub(crate) fn is_running(pid: u32) -> bool {
    // SAFETY: the call takes only integers.
    let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        return false;
    }
    // SAFETY: OpenProcess succeeded, so this is an open handle that nothing else owns.
    let process = unsafe { OwnedHandle::from_raw_handle(handle) };
    has_ended(&process).is_ok_and(|ended| !ended)
}

/// Let a process run whose first thread was created suspended.
pub(crate) fn resume_thread(thread: BorrowedHandle<'_>) -> io::Result<()> {
    // SAFETY: the thread handle is open, because it is borrowed.
    if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
