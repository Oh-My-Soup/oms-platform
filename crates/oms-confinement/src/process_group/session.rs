//! Kill of every process in a session, for confined children that may form more process groups.

#![expect(
    unsafe_code,
    reason = "sends signals with the pidfd_send_signal(2) system call"
)]

use std::{
    collections::HashSet,
    fs::{self, File},
    io,
    os::fd::{AsRawFd, RawFd},
};

/// The fields of `/proc/<pid>/stat` that identify a process and its session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcessStat {
    session: u32,
    /// Start time in clock ticks. Together with the pid it names one process.
    start_time: u64,
}

/// Send `SIGKILL` to every process in the session led by `leader_pid`.
///
/// The members must not be able to leave the session. The kernel keeps its number only as long as
/// a member exists. If `leader_reaped` is set and a process has the pid of the leader, the number
/// was given to another session, and nothing is killed.
///
/// # Errors
///
/// Every process is tried. Returns the first error, such as an unreadable `/proc`.
pub(super) fn kill_session(leader_pid: u32, leader_reaped: bool) -> io::Result<()> {
    if leader_reaped && fs::exists(format!("/proc/{leader_pid}"))? {
        return Ok(());
    }

    let mut signalled = HashSet::new();
    let mut first_error = None;
    // A process that got SIGKILL cannot fork anymore, so a pass that finds only such processes
    // ends the search.
    loop {
        let known = signalled.len();
        for entry in fs::read_dir("/proc")? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(pid) = name.to_str().and_then(|name| name.parse::<u32>().ok()) else {
                continue;
            };
            // The open directory names this process even if its pid is reused later.
            let Ok(process) = File::open(entry.path()) else {
                continue;
            };
            let Some(stat) = read_stat(process.as_raw_fd()) else {
                continue;
            };
            if stat.session != leader_pid || !signalled.insert((pid, stat.start_time)) {
                continue;
            }
            if let Err(error) = kill_process(process.as_raw_fd()) {
                first_error.get_or_insert(error);
            }
        }
        if signalled.len() == known {
            break;
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// Read the stat of the process whose `/proc` directory is open as `process`. Returns `None` if the
/// process is gone.
fn read_stat(process: RawFd) -> Option<ProcessStat> {
    parse_stat(&fs::read(format!("/proc/self/fd/{process}/stat")).ok()?)
}

/// Parse the content of `/proc/<pid>/stat`. The second field is the program name in parentheses,
/// which can contain anything, so fields are counted from the last parenthesis.
fn parse_stat(stat: &[u8]) -> Option<ProcessStat> {
    let after_name = stat.rsplit(|byte| *byte == b')').next()?;
    let mut fields = str::from_utf8(after_name).ok()?.split_ascii_whitespace();
    // State, parent and group come before the session, and 15 more fields before the start time.
    let session = fields.nth(3)?.parse().ok()?;
    let start_time = fields.nth(15)?.parse().ok()?;
    Some(ProcessStat {
        session,
        start_time,
    })
}

/// Send `SIGKILL` to the process whose `/proc` directory is open as `process`. It is not an error
/// if the process already ended.
fn kill_process(process: RawFd) -> io::Result<()> {
    // SAFETY: with a null info pointer the call takes only integers and accesses no caller memory.
    // The caller keeps `process` open.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            process,
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0u32,
        )
    };
    if ret != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_is_parsed_after_the_last_parenthesis() {
        let stat = b"77 (a) S 1 2 (x) S 10 20 30 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 98765 1 2\n";
        assert_eq!(
            parse_stat(stat),
            Some(ProcessStat {
                session: 30,
                start_time: 98765,
            })
        );
        assert_eq!(parse_stat(b"77 (a) S 1"), None);
        assert_eq!(parse_stat(b""), None);
    }
}
