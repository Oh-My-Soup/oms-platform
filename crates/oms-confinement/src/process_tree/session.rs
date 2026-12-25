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

/// Maximum time to spend chasing newly appearing unsignalled session members.
const SEARCH_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum open `/proc/<pid>` directory descriptors held in a single pass.
const MAX_OPEN_MEMBERS: usize = 256;
/// Maximum distinct process groups tracked for `SIGKILL` in a single pass.
const MAX_TRACKED_GROUPS: usize = 1024;

/// The fields of `/proc/<pid>/stat` that identify whether a process still has live threads, along
/// with its group, session and start time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ProcessStat {
    pub(super) dead: bool,
    pgrp: u32,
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
/// Discovered process groups and individual processes are first frozen with `SIGSTOP` before
/// `SIGKILL` is delivered, so forking members cannot outrun `/proc` enumeration. A process that
/// already received `SIGKILL` cannot fork anymore, even if stuck in uninterruptible I/O, so the
/// loop stops as soon as a pass finds no unsignalled live member.
///
/// # Errors
///
/// Returns an I/O error if `/proc` cannot be read, if signalling a member failed, or if newly
/// appearing unsignalled members keep the search running past [`SEARCH_TIMEOUT`] (reporting the
/// first signal error if any occurred, otherwise [`io::ErrorKind::TimedOut`]).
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
    let mut signalled = HashSet::new();
    let mut groups = HashSet::new();
    let mut members = Vec::new();
    let mut first_error = None;

    // A process that already received `SIGKILL` cannot fork anymore, even if it stays stuck in
    // uninterruptible I/O. Stop as soon as a pass finds no unsignalled live member.
    loop {
        if leader_reaped && fs::exists(format!("/proc/{leader_pid}"))? {
            break;
        }

        groups.clear();
        members.clear();
        let mut found_unsignalled = false;

        for entry in fs::read_dir("/proc")? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(pid) = name.to_str().and_then(|digits| digits.parse::<u32>().ok()) else {
                continue;
            };
            // The open directory names this process even if its pid is reused later.
            let Ok(process) = File::open(entry.path()) else {
                continue;
            };
            let Some(stat) = read_stat(process.as_raw_fd()) else {
                continue;
            };
            if stat.session != leader_pid || stat.dead || !signalled.insert((pid, stat.start_time))
            {
                continue;
            }
            found_unsignalled = true;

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

        if !found_unsignalled {
            break;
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

    first_error.map_or(Ok(()), Err)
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
    // Field 22 (`starttime`): skip field 21 (`itrealvalue`).
    let start_time: u64 = fields.nth(1)?.parse().ok()?;
    Some(ProcessStat {
        dead: matches!(state, "Z" | "X" | "x") && num_threads <= 1,
        pgrp,
        session,
        start_time,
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
                start_time: 98765,
            })
        );
        assert_eq!(
            parse_stat(b"77 (zombie) Z 10 20 30 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 98765\n"),
            Some(ProcessStat {
                dead: true,
                pgrp: 20,
                session: 30,
                start_time: 98765,
            })
        );
        assert_eq!(
            parse_stat(b"77 (zombie) Z 10 20 30 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 0 0 98765\n"),
            Some(ProcessStat {
                dead: true,
                pgrp: 20,
                session: 30,
                start_time: 98765,
            })
        );
        // Main thread exited with live worker thread(s): state is `Z` but `num_threads > 1`.
        assert_eq!(
            parse_stat(b"77 (zombie) Z 10 20 30 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 2 0 98765\n"),
            Some(ProcessStat {
                dead: false,
                pgrp: 20,
                session: 30,
                start_time: 98765,
            })
        );
        assert_eq!(
            parse_stat(b"77 (dead) X 10 20 30 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 98765\n"),
            Some(ProcessStat {
                dead: true,
                pgrp: 20,
                session: 30,
                start_time: 98765,
            })
        );
        assert_eq!(
            parse_stat(b"77 (dead) x 10 20 30 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 98765\n"),
            Some(ProcessStat {
                dead: true,
                pgrp: 20,
                session: 30,
                start_time: 98765,
            })
        );
        assert_eq!(
            parse_stat(b"77 (dead) X 10 20 30 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 2 0 98765\n"),
            Some(ProcessStat {
                dead: false,
                pgrp: 20,
                session: 30,
                start_time: 98765,
            })
        );
        assert_eq!(
            parse_stat(b"77 (missing-start) S 10 20 30 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0\n"),
            None
        );
        assert_eq!(parse_stat(b"77 (zombie) Z 10 20 30 0\n"), None);
        assert_eq!(parse_stat(b"77 (a) S 1"), None);
        assert_eq!(parse_stat(b""), None);
    }

    #[test]
    fn surviving_signalled_session_member_stops_after_signalling_once() {
        let mut child = spawn_session_sleeper();
        let pid = child.id();
        let mut pid_signals = Vec::new();
        let mut group_signals = Vec::new();

        let started = Instant::now();
        let result = kill_session_with(
            pid,
            false,
            SEARCH_TIMEOUT,
            |_, sig| {
                pid_signals.push(sig);
                Ok(())
            },
            |pgrp, sig| {
                group_signals.push((pgrp, sig));
                Ok(())
            },
        );
        let elapsed = started.elapsed();

        child.kill().expect("clean up");
        child.wait().expect("clean up");

        result.expect("surviving member already signalled must return Ok");
        assert!(
            elapsed < Duration::from_secs(1),
            "took {elapsed:?}; should stop as soon as no unsignalled process remains"
        );
        assert_eq!(pid_signals, [libc::SIGSTOP, libc::SIGKILL]);
        assert_eq!(group_signals, [(pid, libc::SIGSTOP), (pid, libc::SIGKILL)]);
    }

    #[test]
    fn session_cleanup_times_out_when_budget_expires_after_signalling_new_members() {
        let mut child = spawn_session_sleeper();
        let pid = child.id();

        let error = kill_session_with(pid, false, Duration::ZERO, |_, _| Ok(()), |_, _| Ok(()))
            .expect_err("exhausted timeout before clean confirmation pass must return TimedOut");

        child.kill().expect("clean up");
        child.wait().expect("clean up");

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn refused_signal_returns_error_promptly_when_session_member_survives() {
        let mut child = spawn_session_sleeper();
        let pid = child.id();

        let started = Instant::now();
        let error = kill_session_with(
            pid,
            false,
            SEARCH_TIMEOUT,
            |_, _| Err(io::Error::from_raw_os_error(libc::EPERM)),
            |_, _| Ok(()),
        )
        .expect_err("refused signal must return an error");
        let elapsed = started.elapsed();

        child.kill().expect("clean up");
        child.wait().expect("clean up");

        assert_eq!(error.raw_os_error(), Some(libc::EPERM));
        assert!(elapsed < Duration::from_secs(1), "took {elapsed:?}");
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
