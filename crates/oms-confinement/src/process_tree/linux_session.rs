//! Kill of every process in a session, for confined children that may form more process groups.

#![expect(
    unsafe_code,
    reason = "sends signals with pidfd_send_signal(2)/killpg(3) and inspects sessions via getsid(2)/getpgid(2)/fcntl(2)"
)]

use std::{
    collections::HashSet,
    fs::{self, File},
    io::{self, ErrorKind},
    iter,
    os::{
        fd::{AsRawFd, RawFd},
        unix::net::UnixDatagram,
    },
    path::Path,
    thread,
    time::{Duration, Instant},
};

/// Maximum time to spend chasing newly appearing unsignalled session members.
const SEARCH_TIMEOUT: Duration = Duration::from_secs(5);
/// Fast `getsid` sweep window after a clean `/proc` pass to catch relay-forking processes whose
/// members exit faster than `/proc/<pid>/stat` can be opened.
const FAST_SWEEP_WINDOW: Duration = Duration::from_millis(25);
/// PIDs checked behind `/proc/loadavg`'s `last_pid` at the start of a fast sweep.
const SWEEP_LOOKBACK: u32 = 256;
/// Maximum PIDs inspected per step of a fast sweep when PIDs advance rapidly.
const MAX_SWEEP_SPAN: u32 = 4096;
/// Fallback ceiling when `/proc/sys/kernel/pid_max` cannot be read.
const DEFAULT_PID_MAX: u32 = 4_194_304;

/// The fields of `/proc/<pid>/stat` that identify whether a process still has live threads, along
/// with its group, session and start time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ProcessStat {
    pub(super) dead: bool,
    pgrp: u32,
    pub(super) session: u32,
    /// Start time in clock ticks. Together with the pid it names one process.
    start_time: u64,
}

/// Send `SIGKILL` to every process in the session led by `leader_pid`.
///
/// The members must not be able to leave the session. The kernel keeps its number only as long as
/// a member exists. If `leader_reaped` is set and a process has the pid of the leader, the number
/// was given to another session, and nothing is killed.
///
/// Discovered members and their process groups receive `SIGKILL` immediately during `/proc`
/// enumeration. After a `/proc` pass finds no unsignalled live member, a fast `getsid` sweep over
/// newly allocated PIDs catches relay-forking chains whose members exit before `/proc/<pid>/stat`
/// can be opened. Once `leader_reaped` is set, `fcntl(F_SETOWN)` verifies whether the kernel still
/// holds `leader_pid` for any member; cleanup only stops with a still-existing session when the
/// pass saw an already-signalled member or dead (zombie) members that had already been observed in
/// an earlier pass (so newly appearing zombies from an active forking chain keep cleanup running,
/// while a persistent unreaped orphan zombie does not block termination). Otherwise it keeps
/// sweeping until the session empties or fails with an error on timeout.
///
/// # Errors
///
/// Returns an I/O error if `/proc` cannot be read, if signalling a member failed, or if members
/// remain alive in the session past [`SEARCH_TIMEOUT`] (reporting the first error if any occurred,
/// otherwise [`io::ErrorKind::TimedOut`]).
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
    let started = Instant::now();
    let pid_max = read_pid_max();
    let mut signalled = HashSet::new();
    let mut signalled_pids = HashSet::new();
    let mut seen_dead = HashSet::new();
    let mut first_error = None;

    // A process that already received `SIGKILL` cannot fork anymore, even if it stays stuck in
    // uninterruptible I/O.
    loop {
        if leader_reaped && fs::exists(format!("/proc/{leader_pid}"))? {
            break;
        }
        let pass_start_last_pid = read_last_pid();

        let mut found_unsignalled = false;
        let mut found_new_dead = false;
        let mut saw_dead_or_signalled_member = false;
        let mut dead_pids = HashSet::new();

        for entry in fs::read_dir("/proc")? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(pid) = name.to_str().and_then(|digits| digits.parse::<u32>().ok()) else {
                continue;
            };
            let (process, stat) = match open_member(&entry.path(), pid, leader_pid) {
                Ok(Some(member)) => member,
                Ok(None) => continue,
                Err(error) => {
                    first_error.get_or_insert(error);
                    continue;
                }
            };
            if stat.dead {
                dead_pids.insert(pid);
                found_new_dead |= seen_dead.insert((pid, stat.start_time));
                // A persistent dead (zombie) member explains why the kernel still holds the
                // session ID, whereas a newly observed zombie may belong to an active forking
                // chain and requires another confirmation pass.
                saw_dead_or_signalled_member = true;
                continue;
            }
            if !signalled.insert((pid, stat.start_time)) {
                saw_dead_or_signalled_member = true;
                continue;
            }
            signalled_pids.insert(pid);
            found_unsignalled = true;

            // Kill the whole process group and the process immediately; `SIGKILL` cannot be
            // undone by peers (unlike `SIGSTOP`/`SIGCONT`) and stops further forking.
            if stat.pgrp > 1 {
                record_error(signal_group(stat.pgrp, libc::SIGKILL), &mut first_error);
            }
            record_error(
                signal_pid(process.as_raw_fd(), libc::SIGKILL),
                &mut first_error,
            );
        }

        if found_unsignalled {
            if started.elapsed() >= timeout {
                return Err(first_error.unwrap_or_else(session_timeout_error));
            }
            thread::yield_now();
            continue;
        }

        if leader_reaped {
            if fs::exists(format!("/proc/{leader_pid}"))? {
                break;
            }
            match session_still_exists(leader_pid) {
                Ok(false) => break,
                Ok(true) => {}
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }

        let remaining = timeout.saturating_sub(started.elapsed());
        let sweep = SweepTarget {
            leader_pid,
            leader_reaped,
            pid_max,
            window: FAST_SWEEP_WINDOW.min(remaining),
        };
        let found_in_sweep = sweep_recent_pids(
            sweep,
            pass_start_last_pid,
            &mut signalled_pids,
            &mut dead_pids,
            &mut signal_group,
            &mut first_error,
        );
        if found_in_sweep {
            if started.elapsed() >= timeout {
                return Err(first_error.unwrap_or_else(session_timeout_error));
            }
            continue;
        }

        if !leader_reaped {
            break;
        }
        if fs::exists(format!("/proc/{leader_pid}"))? {
            break;
        }
        match session_still_exists(leader_pid) {
            Ok(false) => break,
            Ok(true) if saw_dead_or_signalled_member && !found_new_dead => break,
            Ok(true) => {
                if started.elapsed() >= timeout {
                    return Err(first_error.unwrap_or_else(session_timeout_error));
                }
                thread::yield_now();
            }
            Err(error) => {
                first_error.get_or_insert(error);
                break;
            }
        }
    }

    first_error.map_or(Ok(()), Err)
}

fn session_timeout_error() -> io::Error {
    io::Error::new(
        ErrorKind::TimedOut,
        "processes of the confined session are still running",
    )
}

fn is_process_gone(error: &io::Error) -> bool {
    error.kind() == ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH)
}

/// Keep the error of `result` if it is the first one.
fn record_error(result: io::Result<()>, first_error: &mut Option<io::Error>) {
    if let Err(error) = result {
        first_error.get_or_insert(error);
    }
}

/// Open the `/proc` directory `path` of the process `pid` and read its stat. Returns `Ok(None)` if
/// the process is gone or not a member of the session led by `leader_pid`.
///
/// The open directory names this process even if its pid is reused later.
fn open_member(path: &Path, pid: u32, leader_pid: u32) -> io::Result<Option<(File, ProcessStat)>> {
    let opened = File::open(path).and_then(|process| {
        let stat = read_stat(process.as_raw_fd())?;
        Ok((process, stat))
    });

    match opened {
        Ok((process, Some(stat))) if stat.session == leader_pid => Ok(Some((process, stat))),
        Ok(_) => Ok(None),
        Err(error) if can_skip_unreadable(&error, pid, leader_pid) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Whether `error` from reading the `/proc` entry of `pid` says nothing about the session led by
/// `leader_pid`.
///
/// With `/proc` mounted `hidepid=1`, entries of other users cannot be opened, but neither can those
/// of members that are not dumpable. `getsid` needs no access to `/proc`, so it tells them apart
/// and the failure to read a member is still reported.
fn can_skip_unreadable(error: &io::Error, pid: u32, leader_pid: u32) -> bool {
    if is_process_gone(error) {
        return true;
    }

    error.kind() == ErrorKind::PermissionDenied && session_of(pid) != Some(leader_pid)
}

/// The session of the process `pid`, or `None` if the process is gone.
fn session_of(pid: u32) -> Option<u32> {
    let raw_pid = libc::pid_t::try_from(pid).ok()?;
    // SAFETY: `getsid` takes one integer and accesses no caller memory.
    let session = unsafe { libc::getsid(raw_pid) };
    u32::try_from(session).ok()
}

#[derive(Clone, Copy)]
struct SweepTarget {
    leader_pid: u32,
    leader_reaped: bool,
    pid_max: u32,
    window: Duration,
}

/// Check newly allocated PIDs with `getsid(2)` for up to `target.window` to catch relay-forking
/// chains whose members exit faster than `/proc/<pid>/stat` can be opened. Returns `true` if a new
/// session member was discovered and signalled.
fn sweep_recent_pids(
    target: SweepTarget,
    start_last_pid: Option<u32>,
    signalled_pids: &mut HashSet<u32>,
    dead_pids: &mut HashSet<u32>,
    signal_group: &mut impl FnMut(u32, libc::c_int) -> io::Result<()>,
    first_error: &mut Option<io::Error>,
) -> bool {
    let Some(initial_pid) = start_last_pid.or_else(read_last_pid) else {
        return false;
    };
    let sweep_started = Instant::now();
    let mut cursor = wrap_sub_pid(initial_pid, SWEEP_LOOKBACK, target.pid_max);

    loop {
        if target.leader_reaped && matches!(session_still_exists(target.leader_pid), Ok(false)) {
            return false;
        }
        let Some(newest) = read_last_pid() else {
            return false;
        };
        let distance = pid_distance(cursor, newest, target.pid_max);
        let first = if distance > MAX_SWEEP_SPAN {
            wrap_sub_pid(newest, MAX_SWEEP_SPAN, target.pid_max)
        } else {
            cursor
        };

        for pid in pids_through(first, newest, target.pid_max) {
            if pid <= 1 || signalled_pids.contains(&pid) || dead_pids.contains(&pid) {
                continue;
            }
            if session_of(pid) != Some(target.leader_pid) {
                continue;
            }

            record_error(kill_member(pid, signal_group), first_error);
            signalled_pids.insert(pid);
            if !is_pid_dead(pid) {
                return true;
            }
            dead_pids.insert(pid);
        }

        cursor = newest;
        if sweep_started.elapsed() >= target.window {
            return false;
        }
        thread::yield_now();
    }
}

/// The PIDs from `first` through `last` in allocation order, wrapping after `pid_max`.
fn pids_through(first: u32, last: u32, pid_max: u32) -> impl Iterator<Item = u32> {
    let steps = pid_distance(first, last, pid_max);
    iter::successors(Some(first), move |&pid| {
        (pid != last).then(|| next_pid(pid, pid_max))
    })
    .zip(0..=steps)
    .map(|(pid, _)| pid)
}

/// Send `SIGKILL` to the process group of `pid` and to `pid` itself. Both are tried, and the first
/// error is returned. It is not an error if the process already ended.
fn kill_member(
    pid: u32,
    signal_group: &mut impl FnMut(u32, libc::c_int) -> io::Result<()>,
) -> io::Result<()> {
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return Ok(());
    };
    // SAFETY: `getpgid` takes one integer and accesses no caller memory.
    let raw_group = unsafe { libc::getpgid(raw_pid) };
    let group_result = match u32::try_from(raw_group) {
        Ok(group) if group > 1 => signal_group(group, libc::SIGKILL),
        _ => Ok(()),
    };

    // SAFETY: `kill` takes two integers and accesses no caller memory.
    let ret = unsafe { libc::kill(raw_pid, libc::SIGKILL) };
    if ret == 0 {
        return group_result;
    }

    let error = io::Error::last_os_error();
    if is_process_gone(&error) {
        return group_result;
    }
    group_result.and(Err(error))
}

fn is_pid_dead(pid: u32) -> bool {
    fs::read(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|bytes| parse_stat(&bytes))
        .is_some_and(|stat| stat.dead)
}

/// Whether the kernel still holds `leader_pid` in the PID namespace (for example as the session ID
/// of a surviving process after the leader itself was reaped).
fn session_still_exists(leader_pid: u32) -> io::Result<bool> {
    let raw_pid = libc::c_int::try_from(leader_pid)
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "session leader PID out of range"))?;
    let probe = UnixDatagram::unbound()?;
    // SAFETY: `F_SETOWN` takes a single integer PID and accesses no caller memory.
    let ret = unsafe { libc::fcntl(probe.as_raw_fd(), libc::F_SETOWN, raw_pid) };
    if ret == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        return Ok(false);
    }
    Err(error)
}

fn read_last_pid() -> Option<u32> {
    fs::read_to_string("/proc/loadavg")
        .ok()?
        .split_ascii_whitespace()
        .nth(4)?
        .parse()
        .ok()
}

fn read_pid_max() -> u32 {
    fs::read_to_string("/proc/sys/kernel/pid_max")
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok())
        .filter(|&limit| limit > 1)
        .unwrap_or(DEFAULT_PID_MAX)
}

fn next_pid(pid: u32, pid_max: u32) -> u32 {
    if pid >= pid_max {
        1
    } else {
        pid.saturating_add(1)
    }
}

fn wrap_sub_pid(pid: u32, delta: u32, pid_max: u32) -> u32 {
    let clamped = pid.clamp(1, pid_max);
    let offset = delta.checked_rem(pid_max).unwrap_or(0);
    if clamped > offset {
        clamped.saturating_sub(offset)
    } else {
        pid_max.saturating_sub(offset.saturating_sub(clamped))
    }
}

fn pid_distance(from: u32, to: u32, pid_max: u32) -> u32 {
    let from = from.clamp(1, pid_max);
    let to = to.clamp(1, pid_max);
    if to >= from {
        to.saturating_sub(from)
    } else {
        pid_max.saturating_sub(from).saturating_add(to)
    }
}

/// Read the stat of the process whose `/proc` directory is open as `process`. Returns `Ok(None)` if
/// the process ended before its `stat` file could be read, and `Err` for unexpected I/O failures
/// such as file descriptor exhaustion (`EMFILE`).
fn read_stat(process: RawFd) -> io::Result<Option<ProcessStat>> {
    match fs::read(format!("/proc/self/fd/{process}/stat")) {
        Ok(bytes) => Ok(parse_stat(&bytes)),
        Err(error) if is_process_gone(&error) => Ok(None),
        Err(error) => Err(error),
    }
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
        assert_eq!(pid_signals, [libc::SIGKILL]);
        assert_eq!(group_signals, [(pid, libc::SIGKILL)]);
    }

    #[test]
    fn session_cleanup_times_out_when_budget_expires_after_signalling_new_members() {
        let mut child = spawn_session_sleeper();
        let pid = child.id();

        let error = kill_session_with(pid, false, Duration::ZERO, |_, _| Ok(()), |_, _| Ok(()))
            .expect_err("exhausted timeout before clean confirmation pass must return TimedOut");

        child.kill().expect("clean up");
        child.wait().expect("clean up");

        assert_eq!(error.kind(), ErrorKind::TimedOut);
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
    fn unreadable_proc_entry_is_an_error_only_for_session_members() {
        let mut child = spawn_session_sleeper();
        let pid = child.id();
        let outsider = std::process::id();
        let can_skip =
            |code, entry| can_skip_unreadable(&io::Error::from_raw_os_error(code), entry, pid);

        // `hidepid=1` refuses entries of other users with these errors.
        let skips_outsider = [libc::EPERM, libc::EACCES].map(|code| can_skip(code, outsider));
        let skips_member = [libc::EPERM, libc::EACCES].map(|code| can_skip(code, pid));
        let skips_exhaustion = [libc::EMFILE, libc::ENFILE].map(|code| can_skip(code, outsider));
        let skips_ended = [libc::ENOENT, libc::ESRCH].map(|code| can_skip(code, pid));

        child.kill().expect("clean up");
        child.wait().expect("clean up");

        assert_eq!(skips_outsider, [true, true]);
        assert_eq!(skips_member, [false, false]);
        assert_eq!(skips_exhaustion, [false, false]);
        assert_eq!(skips_ended, [true, true]);
    }

    #[test]
    fn swept_pids_end_at_the_newest_and_wrap() {
        assert_eq!(pids_through(7, 7, 100).collect::<Vec<_>>(), [7]);
        assert_eq!(pids_through(7, 9, 100).collect::<Vec<_>>(), [7, 8, 9]);
        assert_eq!(
            pids_through(99, 2, 100).collect::<Vec<_>>(),
            [99, 100, 1, 2]
        );
    }

    #[test]
    fn session_cleanup_kills_groups_and_members_directly_and_verifies_empty_session() {
        let mut child = spawn_session_sleeper();
        let pid = child.id();
        let mut pid_signals = Vec::new();
        let mut group_signals = Vec::new();

        assert!(session_still_exists(pid).expect("probe live session"));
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
        assert_eq!(pid_signals, [libc::SIGKILL]);
        assert_eq!(group_signals, [(pid, libc::SIGKILL)]);
        assert!(!session_still_exists(pid).expect("probe reaped empty session"));
    }

    #[test]
    fn zombie_session_leader_within_sweep_window_does_not_loop_or_time_out() {
        let mut child = spawn_session_sleeper();
        let pid = child.id();

        signal_process_group(pid, libc::SIGKILL).expect("kill session leader group");
        let wait_zombie = Instant::now();
        while !is_pid_dead(pid) {
            assert!(
                wait_zombie.elapsed() < Duration::from_secs(2),
                "leader {pid} never became a zombie"
            );
            thread::sleep(Duration::from_millis(5));
        }

        let started = Instant::now();
        kill_session(pid, false).expect("zombie leader must not trigger sweep timeout");
        let elapsed = started.elapsed();

        let status = child.wait().expect("reap zombie leader");
        assert!(!status.success());
        assert!(
            elapsed < Duration::from_secs(1),
            "kill_session on zombie leader took {elapsed:?}"
        );
    }

    #[test]
    fn unreaped_orphan_zombie_under_subreaper_does_not_block_post_reap_session_kill() {
        use std::io::{BufRead, BufReader};

        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg(
                "exec 3<&0; \
                 setsid -w /bin/sh -c 'read _ <&3 >/dev/null & echo \"$$ $!\"'; \
                 exec 3<&-; \
                 echo reaped; \
                 exec /bin/sleep 30 </dev/null >/dev/null",
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        // SAFETY: `prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)` is async-signal-safe and accesses
        // no caller memory.
        unsafe {
            command.pre_exec(|| {
                if libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut subreaper = command.spawn().expect("spawn subreaper helper");
        let stdin = subreaper.stdin.take().expect("subreaper stdin");
        let stdout = subreaper.stdout.take().expect("subreaper stdout");
        let mut reader = BufReader::new(stdout);

        let mut pids_line = String::new();
        reader.read_line(&mut pids_line).expect("read pids line");
        let mut parts = pids_line.split_whitespace();
        let leader_pid: u32 = parts
            .next()
            .expect("leader pid")
            .parse()
            .expect("parse leader pid");
        let orphan_pid: u32 = parts
            .next()
            .expect("orphan pid")
            .parse()
            .expect("parse orphan pid");

        let mut reaped_line = String::new();
        reader
            .read_line(&mut reaped_line)
            .expect("read reaped marker");
        assert_eq!(reaped_line.trim(), "reaped");

        // Wait until the subreaper has exec'd `/bin/sleep` before releasing the orphan; otherwise
        // `/bin/sh` can reap the exiting orphan itself before `exec` completes.
        let subreaper_comm = format!("/proc/{}/comm", subreaper.id());
        let wait_exec = Instant::now();
        while fs::read_to_string(&subreaper_comm).map_or(true, |comm| comm.trim() != "sleep") {
            assert!(
                wait_exec.elapsed() < Duration::from_secs(2),
                "subreaper {} never exec'd /bin/sleep",
                subreaper.id()
            );
            thread::sleep(Duration::from_millis(5));
        }

        // Closing the pipe lets the orphan exit while the subreaper is in `/bin/sleep` and never
        // reaps it, leaving an unreaped zombie holding `leader_pid`'s session open.
        drop(stdin);
        let wait_zombie = Instant::now();
        while !is_pid_dead(orphan_pid) || fs::exists(format!("/proc/{leader_pid}")).unwrap_or(true)
        {
            assert!(
                wait_zombie.elapsed() < Duration::from_secs(2),
                "orphan {orphan_pid} never became a zombie or leader {leader_pid} was not reaped"
            );
            thread::sleep(Duration::from_millis(5));
        }
        assert!(
            session_still_exists(leader_pid).expect("probe session held by orphan zombie"),
            "session {leader_pid} should still exist while orphan zombie {orphan_pid} is unreaped"
        );

        let started = Instant::now();
        let result = kill_session(leader_pid, true);
        let elapsed = started.elapsed();

        subreaper.kill().expect("kill subreaper helper");
        subreaper.wait().expect("reap subreaper helper");

        result.expect("unreaped orphan zombie must not cause post-reap kill_session to time out");
        assert!(
            elapsed < Duration::from_secs(1),
            "post-reap kill_session with unreaped orphan zombie took {elapsed:?}"
        );
    }

    #[test]
    fn pid_ring_arithmetic_wraps_across_pid_max() {
        assert_eq!(wrap_sub_pid(10, 15, 100), 95);
        assert_eq!(wrap_sub_pid(50, 20, 100), 30);
        assert_eq!(pid_distance(95, 10, 100), 15);
        assert_eq!(pid_distance(30, 50, 100), 20);
        assert_eq!(next_pid(100, 100), 1);
    }
}
