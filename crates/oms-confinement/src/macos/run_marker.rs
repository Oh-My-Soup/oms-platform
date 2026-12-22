//! Finds the processes of one sandbox that left its process group.
//!
//! `posix_spawn` can start a process in a new session, and Seatbelt has no rule for its flags. Such
//! a process still has the profile of the sandbox. The profile therefore allows a few services with
//! random names that do not exist, and `sandbox_check_by_audit_token` tells which processes have
//! these rights. The technique is that of Microsoft's MXC (`run_marker.rs` in
//! <https://github.com/microsoft/mxc>), which tests it on macOS 15 to 27.
//!
//! The functions are private or recent (`proc_signal_with_audittoken` is in macOS since 14.4), so
//! they are looked up when they are needed. Without them, only a policy that allows subprocesses is
//! refused.

#![expect(
    unsafe_code,
    reason = "wraps dlsym(3), getentropy(2), libproc and sandbox_check_by_audit_token"
)]

use std::{
    collections::HashSet,
    ffi::{CStr, CString, c_char, c_int, c_void},
    fmt, io, mem, ptr, thread,
    time::{Duration, Instant},
};

use crate::error::ConfinementError;

/// Every profile denies the names with this prefix, except the markers of its own sandbox.
const NAME_PREFIX: &str = "com.oh-my-soup.run.";
/// Names that only this sandbox allows.
const MARKERS: usize = 8;
/// Names that no profile allows. An unrelated sandbox that allows everything is told apart by them.
const CONTROLS: usize = 24;
const NAME_BYTES: usize = 8;

/// Passes without a member that end the search. A member can start another process and end while
/// one pass runs.
const QUIET_PASSES: usize = 2;
const SEARCH_TIMEOUT: Duration = Duration::from_secs(5);

const SANDBOX_FILTER_NONE: c_int = 0;
const SANDBOX_FILTER_GLOBAL_NAME: c_int = 2;
const PROC_PIDUNIQIDENTIFIERINFO: c_int = 17;
const SPARE_ENTRIES: usize = 128;

/// `audit_token_t`. The kernel reads only the process ID and its version from it here.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct AuditToken {
    values: [u32; 8],
}

/// `struct proc_uniqidentifierinfo` from `sys/proc_info.h`.
#[repr(C)]
#[derive(Default)]
struct UniqueIdentifierInfo {
    uuid: [u8; 16],
    unique_id: u64,
    parent_unique_id: u64,
    pid_version: i32,
    original_parent_pid_version: i32,
    reserved: [u64; 2],
}

type SandboxCheck = unsafe extern "C" fn(AuditToken, *const c_char, c_int, ...) -> c_int;
type SignalWithToken = unsafe extern "C" fn(*mut AuditToken, c_int) -> c_int;

/// The functions that `libSystem` may lack.
#[derive(Clone, Copy)]
struct SystemCalls {
    sandbox_check: SandboxCheck,
    signal: SignalWithToken,
    /// Flag that keeps the checks out of the system log.
    no_report: c_int,
}

impl SystemCalls {
    fn find() -> Option<Self> {
        let check = find_symbol(c"sandbox_check_by_audit_token")?;
        let signal = find_symbol(c"proc_signal_with_audittoken")?;
        let no_report = find_symbol(c"SANDBOX_CHECK_NO_REPORT")?;
        // SAFETY: the symbol is a function with this signature, `int
        // sandbox_check_by_audit_token(audit_token_t, const char *, enum sandbox_filter_type, ...)`.
        let sandbox_check = unsafe { mem::transmute::<*mut c_void, SandboxCheck>(check) };
        // SAFETY: the symbol is a function with this signature, `int
        // proc_signal_with_audittoken(audit_token_t *, int)`, declared in `libproc.h`.
        let signal = unsafe { mem::transmute::<*mut c_void, SignalWithToken>(signal) };
        // SAFETY: the symbol is a constant `enum sandbox_filter_type`, which has the size of an
        // `int`, and it lives as long as the program.
        let no_report = unsafe { no_report.cast::<c_int>().read() };
        Some(Self {
            sandbox_check,
            signal,
            no_report,
        })
    }
}

fn find_symbol(name: &CStr) -> Option<*mut c_void> {
    // SAFETY: `name` is NUL-terminated and outlives the call.
    let symbol = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) };
    (!symbol.is_null()).then_some(symbol)
}

/// A process that cannot be confused with a later one that has the same process ID.
///
/// The token is only valid until the process replaces its program with `exec`, which gives it a
/// new version. The unique ID stays the same.
#[derive(Debug, Clone, Copy)]
struct Process {
    pid: libc::pid_t,
    pid_version: i32,
    /// Never reused, and higher for processes that started later.
    unique_id: u64,
}

impl Process {
    /// Returns `None` if there is no such process, if it ended, or if it is still being created.
    fn find(pid: libc::pid_t) -> Option<Self> {
        let mut info = UniqueIdentifierInfo::default();
        let size = c_int::try_from(size_of_val(&info)).ok()?;
        // SAFETY: `info` is live and writable for the whole call, and `size` is its size.
        let written = unsafe {
            libc::proc_pidinfo(
                pid,
                PROC_PIDUNIQIDENTIFIERINFO,
                0,
                (&raw mut info).cast(),
                size,
            )
        };
        (written == size && info.pid_version != 0).then_some(Self {
            pid,
            pid_version: info.pid_version,
            unique_id: info.unique_id,
        })
    }

    fn token(self) -> AuditToken {
        let (pid, version) = (self.pid.cast_unsigned(), self.pid_version.cast_unsigned());
        AuditToken {
            values: [0, 0, 0, 0, 0, pid, 0, version],
        }
    }

    /// The same process with its new version, if it replaced its program since it was found.
    fn after_exec(self) -> Option<Self> {
        Self::find(self.pid)
            .filter(|now| now.unique_id == self.unique_id && now.pid_version != self.pid_version)
    }
}

/// Names that identify the processes of one sandbox.
pub(super) struct RunMarker {
    markers: Vec<CString>,
    controls: Vec<CString>,
    calls: SystemCalls,
}

impl fmt::Debug for RunMarker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunMarker")
            .field("markers", &self.markers)
            .finish_non_exhaustive()
    }
}

impl RunMarker {
    /// Choose random names.
    ///
    /// # Errors
    ///
    /// Returns an error if this system lacks a function that the search needs.
    pub(super) fn new() -> Result<Self, ConfinementError> {
        let unavailable = |source| ConfinementError::Unavailable {
            feature: "the search for the processes of a sandbox",
            source,
        };
        let calls = SystemCalls::find().ok_or_else(|| {
            unavailable(io::Error::new(
                io::ErrorKind::Unsupported,
                "a sandboxed program that may start others needs macOS 14.4 or later",
            ))
        })?;
        // SAFETY: `getpid` takes no arguments and accesses no caller memory.
        let own_pid = unsafe { libc::getpid() };
        if Process::find(own_pid).is_none() {
            return Err(unavailable(io::Error::new(
                io::ErrorKind::Unsupported,
                "macOS does not identify processes",
            )));
        }

        let mut bytes = [0_u8; (MARKERS + CONTROLS) * NAME_BYTES];
        // SAFETY: `bytes` is live and writable, and its 256 bytes are the most that one call fills.
        if unsafe { libc::getentropy(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
            return Err(unavailable(io::Error::last_os_error()));
        }
        let mut names = Vec::with_capacity(MARKERS + CONTROLS);
        for random in bytes.as_chunks::<NAME_BYTES>().0 {
            let name = format!("{NAME_PREFIX}{:016x}", u64::from_ne_bytes(*random));
            names.push(CString::new(name).map_err(|error| unavailable(error.into()))?);
        }
        let controls = names.split_off(MARKERS);
        Ok(Self {
            markers: names,
            controls,
            calls,
        })
    }

    /// The rule for the end of the profile. It grants nothing, because no such service exists.
    pub(super) fn rule(&self) -> String {
        let names: Vec<_> = self
            .markers
            .iter()
            .map(|name| name.to_string_lossy())
            .collect();
        // This filter takes several names, and one match is enough.
        format!(
            "(deny mach-lookup (global-name-prefix \"{NAME_PREFIX}\"))\n(allow mach-lookup (global-name \"{}\"))",
            names.join("\" \"")
        )
    }

    /// Kill the processes of this sandbox that started after the process `earlier`.
    ///
    /// # Errors
    ///
    /// Returns why a process could not be killed, or a timeout, if there are still processes after
    /// some seconds. The kernel can also refuse a signal because the process is just ending or
    /// replacing its program, so a refusal alone is no error.
    pub(super) fn kill_members(&self, earlier: u32) -> io::Result<()> {
        let earlier = libc::pid_t::try_from(earlier)
            .ok()
            .and_then(Process::find)
            .map_or(0, |process| process.unique_id);
        let started = Instant::now();
        let mut unclear = HashSet::new();
        let mut refused = HashSet::new();
        let mut quiet_passes = 0_usize;
        while quiet_passes < QUIET_PASSES {
            let mut members = Vec::new();
            let mut is_quiet = true;
            let processes = list_processes()?.into_iter().filter_map(Process::find);
            for process in processes.filter(|process| process.unique_id > earlier) {
                match self.membership(process) {
                    Some(true) => members.push(process),
                    Some(false) => {}
                    // It was a member before, and has to be gone before the search ends.
                    None if refused.contains(&process.unique_id) => members.push(process),
                    // Asked once more in the next pass.
                    None => is_quiet &= !unclear.insert(process.unique_id),
                }
            }
            // A member that was killed is found until it is gone. Before that, it can still be
            // about to finish a fork, and the new process cannot be found yet.
            if members.is_empty() && is_quiet {
                quiet_passes = quiet_passes.saturating_add(1);
                continue;
            }
            quiet_passes = 0;
            let mut first_error = None;
            // All are stopped first, so that none can replace another that was killed.
            for signal in [libc::SIGSTOP, libc::SIGKILL] {
                for process in &members {
                    if let Err(error) = self.signal(*process, signal) {
                        refused.insert(process.unique_id);
                        first_error.get_or_insert(error);
                    }
                }
            }
            if started.elapsed() >= SEARCH_TIMEOUT {
                return Err(first_error.unwrap_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "processes of the sandboxed program are still running",
                    )
                }));
            }
            thread::yield_now();
        }
        Ok(())
    }

    /// Whether the process belongs to this sandbox. Returns `None` if that cannot be told, for
    /// example because it is about to end.
    fn membership(&self, mut process: Process) -> Option<bool> {
        loop {
            let answer = self.check(process.token());
            // An answer for the version before an `exec` says nothing about the process.
            match process.after_exec() {
                Some(now) => process = now,
                None => return answer,
            }
        }
    }

    fn check(&self, token: AuditToken) -> Option<bool> {
        let answer = |code: c_int| match code {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        };
        // SAFETY: without a filter type the function reads no further argument, and a null
        // operation asks whether the process has a sandbox.
        let sandboxed =
            unsafe { (self.calls.sandbox_check)(token, ptr::null(), SANDBOX_FILTER_NONE) };
        if !answer(sandboxed)? {
            return Some(false);
        }
        for (names, expected) in [(&self.markers, false), (&self.controls, true)] {
            for name in names {
                // SAFETY: this filter type takes one more argument, a NUL-terminated name. Both
                // strings outlive the call.
                let denied = unsafe {
                    (self.calls.sandbox_check)(
                        token,
                        c"mach-lookup".as_ptr(),
                        SANDBOX_FILTER_GLOBAL_NAME | self.calls.no_report,
                        name.as_ptr(),
                    )
                };
                if answer(denied)? != expected {
                    return Some(false);
                }
            }
        }
        Some(true)
    }

    /// Send a signal, also if the process replaces its program at this moment. It is not an error
    /// if the process already ended.
    fn signal(&self, mut process: Process, signal: c_int) -> io::Result<()> {
        loop {
            let mut token = process.token();
            // SAFETY: `token` is live and writable for the whole call.
            match unsafe { (self.calls.signal)(&raw mut token, signal) } {
                0 => return Ok(()),
                libc::ESRCH => match process.after_exec() {
                    Some(now) => process = now,
                    None => return Ok(()),
                },
                error => return Err(io::Error::from_raw_os_error(error)),
            }
        }
    }
}

/// The IDs of all processes.
fn list_processes() -> io::Result<Vec<libc::pid_t>> {
    // SAFETY: a null buffer of size 0 only asks for the number of processes.
    let count = unsafe { libc::proc_listallpids(ptr::null_mut(), 0) };
    let mut capacity = usize::try_from(count)
        .unwrap_or(0)
        .saturating_add(SPARE_ENTRIES);
    loop {
        let mut pids: Vec<libc::pid_t> = vec![0; capacity];
        let size = c_int::try_from(size_of_val(pids.as_slice())).map_err(io::Error::other)?;
        // SAFETY: `pids` is live and writable for the whole call, and `size` is its size in bytes.
        let listed = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), size) };
        // This process is always in the list.
        if listed <= 0 {
            return Err(io::Error::last_os_error());
        }
        let listed = usize::try_from(listed).map_err(io::Error::other)?;
        // A full list may be cut off.
        if listed < capacity {
            pids.truncate(listed);
            return Ok(pids);
        }
        capacity = capacity.saturating_mul(2);
    }
}

#[cfg(test)]
mod tests {
    use std::{
        process::{self, Child, Command},
        sync::atomic::{AtomicUsize, Ordering},
    };

    use super::*;

    /// Refuses a signal like the kernel does when the process replaces its program between two
    /// steps of the call.
    extern "C" fn refuse(_token: *mut AuditToken, _signal: c_int) -> c_int {
        libc::EPERM
    }

    extern "C" fn refuse_at_first(token: *mut AuditToken, signal: c_int) -> c_int {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        if CALLS.fetch_add(1, Ordering::Relaxed) < 4 {
            return refuse(token, signal);
        }
        let calls = SystemCalls::find().expect("system functions");
        // SAFETY: the caller passes a token that is live and writable for the whole call.
        unsafe { (calls.signal)(token, signal) }
    }

    /// A program in a sandbox with a marker, whose signals go through `signal`.
    fn start(signal: SignalWithToken) -> (RunMarker, Child) {
        let mut marker = RunMarker::new().expect("marker");
        marker.calls.signal = signal;
        let profile = format!("(version 1)\n(allow default)\n{}", marker.rule());
        let child = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &profile, "/bin/sleep", "300"])
            .spawn()
            .expect("start");
        let pid = libc::pid_t::try_from(child.id()).expect("process ID");
        let started = Instant::now();
        while Process::find(pid).and_then(|process| marker.membership(process)) != Some(true) {
            assert!(started.elapsed() < Duration::from_secs(30), "no sandbox");
            thread::sleep(Duration::from_millis(5));
        }
        (marker, child)
    }

    #[test]
    fn a_refused_signal_is_no_error_once_the_process_is_gone() {
        let (marker, mut child) = start(refuse_at_first);
        marker.kill_members(process::id()).expect("killed");
        assert!(!child.wait().expect("wait").success());
    }

    #[test]
    fn a_process_that_cannot_be_killed_is_an_error() {
        let (marker, mut child) = start(refuse);
        let result = marker.kill_members(process::id());
        let still_running = child.try_wait().expect("wait").is_none();
        child.kill().expect("clean up");
        child.wait().expect("clean up");
        assert!(still_running);
        assert_eq!(
            result.expect_err("it survived").raw_os_error(),
            Some(libc::EPERM)
        );
    }
}
