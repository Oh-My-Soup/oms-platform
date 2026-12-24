//! Kill of every process in a session, for confined children that may form more process groups.

#![expect(
    unsafe_code,
    reason = "sends signals with pidfd_send_signal(2), killpg(3) and getpgrp(2)"
)]

use std::{
    collections::HashSet,
    fs::{self, File},
    io,
    os::fd::{AsRawFd, RawFd},
    thread,
    time::{Duration, Instant},
};

/// Maximum time to wait for session members to exit after stopping and killing them.
const SEARCH_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum open `/proc/<pid>` directory descriptors held in a single pass.
const MAX_OPEN_MEMBERS: usize = 256;
/// Maximum distinct process groups tracked for `SIGKILL` in a single pass.
const MAX_TRACKED_GROUPS: usize = 1024;

/// The fields of `/proc/<pid>/stat` that identify whether a process still has live threads, along
/// with its group and session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ProcessStat {
    pub(super) dead: bool,
    pgrp: u32,
    session: u32,
}

/// Send `SIGKILL` to every process in the session led by `leader_pid`.
///
/// The members must not be able to leave the session. The kernel keeps its number only as long as
/// a member exists. If `leader_reaped` is set and a process has the pid of the leader, the number
/// was given to another session, and nothing is killed.
///
/// Discovered process groups and individual processes are first frozen with `SIGSTOP` before
/// `SIGKILL` is delivered, so forking members cannot outrun `/proc` enumeration.
///
/// # Errors
///
/// Returns an I/O error if `/proc` cannot be read, or if session members still survive after
/// [`SEARCH_TIMEOUT`] (reporting the first signal error if any occurred, otherwise
/// [`io::ErrorKind::TimedOut`]).
pub(super) fn kill_session(leader_pid: u32, leader_reaped: bool) -> io::Result<()> {
    kill_session_with(
        leader_pid,
        leader_reaped,
        SEARCH_TIMEOUT,
        signal_process,
        signal_process_group,
    )
}

fn kill_session_with(
    leader_pid: u32,
    leader_reaped: bool,
    timeout: Duration,
    mut signal_pid: impl FnMut(RawFd, libc::c_int) -> io::Result<()>,
    mut signal_group: impl FnMut(u32, libc::c_int) -> io::Result<()>,
) -> io::Result<()> {
    // SAFETY: `getpgrp` takes no arguments and accesses no caller memory.
    let own_pgrp = u32::try_from(unsafe { libc::getpgrp() }).unwrap_or(0);
    let started = Instant::now();
    let mut groups = HashSet::new();
    let mut members = Vec::new();

    loop {
        if leader_reaped && fs::exists(format!("/proc/{leader_pid}"))? {
            return Ok(());
        }

        groups.clear();
        members.clear();
        let mut found_live = false;
        let mut first_error = None;

        for entry in fs::read_dir("/proc")? {
            let entry = entry?;
            let name = entry.file_name();
            if name
                .to_str()
                .is_none_or(|digits| digits.parse::<u32>().is_err())
            {
                continue;
            }
            // The open directory names this process even if its pid is reused later.
            let Ok(process) = File::open(entry.path()) else {
                continue;
            };
            let Some(stat) = read_stat(process.as_raw_fd()) else {
                continue;
            };
            if stat.session != leader_pid || stat.dead {
                continue;
            }
            found_live = true;

            // Freeze the process and its whole process group before killing so members cannot
            // fork faster than `/proc` is scanned.
            if let Err(error) = signal_pid(process.as_raw_fd(), libc::SIGSTOP) {
                first_error.get_or_insert(error);
            }
            if stat.pgrp > 1 && stat.pgrp != own_pgrp && !groups.contains(&stat.pgrp) {
                if groups.len() < MAX_TRACKED_GROUPS {
                    groups.insert(stat.pgrp);
                }
                if let Err(error) = signal_group(stat.pgrp, libc::SIGSTOP) {
                    first_error.get_or_insert(error);
                }
            }
            if members.len() < MAX_OPEN_MEMBERS {
                members.push(process);
            } else if let Err(error) = signal_pid(process.as_raw_fd(), libc::SIGKILL) {
                first_error.get_or_insert(error);
            }
        }

        if !found_live {
            return Ok(());
        }

        for &pgrp in &groups {
            if let Err(error) = signal_group(pgrp, libc::SIGKILL) {
                first_error.get_or_insert(error);
            }
        }
        for process in members.drain(..) {
            if let Err(error) = signal_pid(process.as_raw_fd(), libc::SIGKILL) {
                first_error.get_or_insert(error);
            }
        }

        if started.elapsed() >= timeout {
            return Err(first_error.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "processes of the confined session are still running",
                )
            }));
        }
        thread::yield_now();
    }
}

/// Read the stat of the process whose `/proc` directory is open as `process`. Returns `None` if the
/// process is gone.
fn read_stat(process: RawFd) -> Option<ProcessStat> {
    parse_stat(&fs::read(format!("/proc/self/fd/{process}/stat")).ok()?)
}

/// Parse the content of `/proc/<pid>/stat`. The second field is the program name in parentheses,
/// which can contain anything, so fields are counted from the last parenthesis.
///
/// A multithreaded process whose main thread exited via `pthread_exit` / `exit(2)` reports state
/// `Z` while worker threads remain alive (`num_threads > 1`). Such a process is still live until
/// `num_threads <= 1`.
pub(super) fn parse_stat(stat: &[u8]) -> Option<ProcessStat> {
    let after_name = stat.rsplit(|byte| *byte == b')').next()?;
    let mut fields = str::from_utf8(after_name).ok()?.split_ascii_whitespace();
    let state = fields.next()?;
    let _parent = fields.next()?;
    let pgrp = fields.next()?.parse().ok()?;
    let session = fields.next()?.parse().ok()?;
    // Field 20 (`num_threads`): fields 3..=6 were consumed above, so skip fields 7..=19.
    let num_threads: u32 = fields.nth(13)?.parse().ok()?;
    Some(ProcessStat {
        dead: matches!(state, "Z" | "X" | "x") && num_threads <= 1,
        pgrp,
        session,
    })
}

/// Send `signal` to the process whose `/proc` directory is open as `process`. It is not an error
/// if the process already ended.
fn signal_process(process: RawFd, signal: libc::c_int) -> io::Result<()> {
    // SAFETY: with a null info pointer the call takes only integers and accesses no caller memory.
    // The caller keeps `process` open.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            process,
            signal,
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

/// Send `signal` to every process in process group `pgrp`. It is not an error if the group has
/// already ended.
fn signal_process_group(pgrp: u32, signal: libc::c_int) -> io::Result<()> {
    let Ok(group) = libc::pid_t::try_from(pgrp) else {
        return Ok(());
    };
    if group <= 1 {
        return Ok(());
    }
    // SAFETY: `killpg` takes two integers and accesses no caller memory.
    let ret = unsafe { libc::killpg(group, signal) };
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
    use std::{
        os::unix::process::CommandExt,
        process::{Child, Command, Stdio},
    };

    use super::*;

    fn spawn_session_sleeper() -> Child {
        let mut command = Command::new("/bin/sleep");
        command
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: `setsid` is async-signal-safe and accesses no caller memory.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command.spawn().expect("spawn session sleeper")
    }

    #[test]
    fn stat_is_parsed_after_the_last_parenthesis() {
        let stat = b"77 (a) S 1 2 (x) S 10 20 30 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 98765 1 2\n";
        assert_eq!(
            parse_stat(stat),
            Some(ProcessStat {
                dead: false,
                pgrp: 20,
                session: 30,
            })
        );
        assert_eq!(
            parse_stat(b"77 (zombie) Z 10 20 30 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 98765\n"),
            Some(ProcessStat {
                dead: true,
                pgrp: 20,
                session: 30,
            })
        );
        assert_eq!(
            parse_stat(b"77 (zombie) Z 10 20 30 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 0 0 98765\n"),
            Some(ProcessStat {
                dead: true,
                pgrp: 20,
                session: 30,
            })
        );
        // Main thread exited with live worker thread(s): state is `Z` but `num_threads > 1`.
        assert_eq!(
            parse_stat(b"77 (zombie) Z 10 20 30 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 2 0 98765\n"),
            Some(ProcessStat {
                dead: false,
                pgrp: 20,
                session: 30,
            })
        );
        assert_eq!(
            parse_stat(b"77 (dead) X 10 20 30 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 98765\n"),
            Some(ProcessStat {
                dead: true,
                pgrp: 20,
                session: 30,
            })
        );
        assert_eq!(
            parse_stat(b"77 (dead) x 10 20 30 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 98765\n"),
            Some(ProcessStat {
                dead: true,
                pgrp: 20,
                session: 30,
            })
        );
        assert_eq!(
            parse_stat(b"77 (dead) X 10 20 30 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 2 0 98765\n"),
            Some(ProcessStat {
                dead: false,
                pgrp: 20,
                session: 30,
            })
        );
        assert_eq!(parse_stat(b"77 (zombie) Z 10 20 30 0\n"), None);
        assert_eq!(parse_stat(b"77 (a) S 1"), None);
        assert_eq!(parse_stat(b""), None);
    }

    #[test]
    fn persistent_session_member_times_out_instead_of_looping() {
        let mut child = spawn_session_sleeper();
        let pid = child.id();

        let started = Instant::now();
        let error = kill_session_with(
            pid,
            false,
            Duration::from_millis(40),
            |_, _| Ok(()),
            |_, _| Ok(()),
        )
        .expect_err("surviving process must time out");
        let elapsed = started.elapsed();

        child.kill().expect("clean up");
        child.wait().expect("clean up");

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(elapsed < Duration::from_secs(2), "took {elapsed:?}");
    }

    #[test]
    fn refused_signal_returns_error_when_session_member_survives() {
        let mut child = spawn_session_sleeper();
        let pid = child.id();

        let error = kill_session_with(
            pid,
            false,
            Duration::from_millis(40),
            |_, _| Err(io::Error::from_raw_os_error(libc::EPERM)),
            |_, _| Ok(()),
        )
        .expect_err("refused signal must return an error");

        child.kill().expect("clean up");
        child.wait().expect("clean up");

        assert_eq!(error.raw_os_error(), Some(libc::EPERM));
    }

    #[test]
    fn session_cleanup_stops_before_killing_groups_and_members() {
        let mut child = spawn_session_sleeper();
        let pid = child.id();
        let mut pid_signals = Vec::new();
        let mut group_signals = Vec::new();

        kill_session_with(
            pid,
            false,
            SEARCH_TIMEOUT,
            |fd, sig| {
                pid_signals.push(sig);
                signal_process(fd, sig)
            },
            |pgrp, sig| {
                group_signals.push((pgrp, sig));
                signal_process_group(pgrp, sig)
            },
        )
        .expect("kill session");

        let status = child.wait().expect("wait");
        assert!(!status.success());
        assert_eq!(pid_signals.first().copied(), Some(libc::SIGSTOP));
        assert!(pid_signals.contains(&libc::SIGKILL));
        assert_eq!(group_signals.first().copied(), Some((pid, libc::SIGSTOP)));
        assert!(group_signals.contains(&(pid, libc::SIGKILL)));
    }
}
