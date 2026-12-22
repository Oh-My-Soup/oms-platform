//! Job objects.

#![expect(unsafe_code, reason = "wraps the job object functions of Windows")]

use std::{
    ffi::c_void,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
};

use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_LIMIT_PROCESS_TIME,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};

/// Exit code of every process that [`Job::terminate`] ends.
const KILLED_EXIT_CODE: u32 = 1;

/// Windows counts processor time in units of 100 nanoseconds.
const TIME_UNITS_PER_SECOND: u64 = 10_000_000;

/// What the processes in a job may use. The default has no limits.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct JobLimits {
    /// Processes at the same time.
    pub(crate) active_processes: Option<u32>,
    /// Memory that one process may commit.
    pub(crate) process_memory_bytes: Option<usize>,
    /// Processor time in user mode of one process.
    pub(crate) process_cpu_seconds: Option<u64>,
    /// End a process that crashes at once, without an error window or a dump.
    pub(crate) die_on_crash: bool,
}

/// A job object. Closing it, also because this program ended, kills the processes in it.
#[derive(Debug)]
pub(crate) struct Job(OwnedHandle);

impl Job {
    pub(crate) fn new(limits: &JobLimits) -> io::Result<Self> {
        // SAFETY: both pointers may be null, for default security that is not inherited and for a
        // job without a name.
        let handle = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateJobObjectW succeeded, so this is an open handle that nothing else owns.
        let job = Self(unsafe { OwnedHandle::from_raw_handle(handle) });

        let mut extended = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let basic = &mut extended.BasicLimitInformation;
        basic.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if let Some(count) = limits.active_processes {
            basic.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            basic.ActiveProcessLimit = count;
        }
        if let Some(seconds) = limits.process_cpu_seconds {
            basic.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_TIME;
            basic.PerProcessUserTimeLimit =
                i64::try_from(seconds.saturating_mul(TIME_UNITS_PER_SECOND)).unwrap_or(i64::MAX);
        }
        if limits.die_on_crash {
            basic.LimitFlags |= JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        }
        if let Some(bytes) = limits.process_memory_bytes {
            extended.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            extended.ProcessMemoryLimit = bytes;
        }
        job.set_limits(&extended)?;
        Ok(job)
    }

    fn set_limits(&self, limits: &JOBOBJECT_EXTENDED_LIMIT_INFORMATION) -> io::Result<()> {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the structure has less than 200 bytes"
        )]
        let size = size_of_val(limits) as u32;
        // SAFETY: the job is open, and `limits` is the structure that belongs to this class and has
        // `size` readable bytes.
        check(unsafe {
            SetInformationJobObject(
                self.0.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                ptr::from_ref(limits).cast::<c_void>(),
                size,
            )
        })
    }

    /// Put a process into the job.
    pub(super) fn assign(&self, process: &impl AsRawHandle) -> io::Result<()> {
        // SAFETY: both handles are open, because they are borrowed.
        check(unsafe { AssignProcessToJobObject(self.0.as_raw_handle(), process.as_raw_handle()) })
    }

    /// Whether the process is in this job.
    pub(crate) fn contains(&self, process: &impl AsRawHandle) -> io::Result<bool> {
        let mut result = 0;
        // SAFETY: both handles are open, because they are borrowed, and `result` is writable.
        check(unsafe {
            IsProcessInJob(
                process.as_raw_handle(),
                self.0.as_raw_handle(),
                &raw mut result,
            )
        })?;
        Ok(result != 0)
    }

    /// Kill every process in the job. Succeeds if there is none.
    pub(super) fn terminate(&self) -> io::Result<()> {
        // SAFETY: the job is open.
        check(unsafe { TerminateJobObject(self.0.as_raw_handle(), KILLED_EXIT_CODE) })
    }

    /// Take the limits away, so that closing the job kills nothing.
    pub(super) fn keep_running_after_close(&self) -> io::Result<()> {
        self.set_limits(&JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default())
    }
}

impl AsRawHandle for Job {
    fn as_raw_handle(&self) -> std::os::windows::io::RawHandle {
        self.0.as_raw_handle()
    }
}

fn check(status: windows_sys::core::BOOL) -> io::Result<()> {
    if status == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
