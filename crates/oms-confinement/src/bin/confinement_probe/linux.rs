//! Subcommands that need Linux system calls.

use std::{ffi::CString, fs, io, os::unix::ffi::OsStrExt, path::Path, process};

use crate::{errno, format_io_err};

pub(crate) fn run(name: &str, args: &[String]) -> bool {
    match name {
        "dangerous-syscalls" => dangerous_syscalls(),
        "sysv-ipc" => sysv_ipc(),
        "scheduling-priority" => scheduling_priority(args),
        "fork-in-new-group" => fork_in_new_group(),
        "relay-fork-in-new-group" => relay_fork_in_new_group(false),
        "relay-fork-in-new-group-live-leader" => relay_fork_in_new_group(true),
        "pthread-exit-in-new-group" => pthread_exit_in_new_group(),
        _ => return false,
    }
    true
}

/// Print the numbers of the mode bits, filters and flags in `/proc/self/status`.
pub(crate) fn print_proc_status() {
    match fs::read_to_string("/proc/self/status") {
        Ok(status) => {
            let mut nnp = "MISSING".to_owned();
            let mut seccomp = "MISSING".to_owned();
            let mut seccomp_filters = "MISSING".to_owned();
            for line in status.lines() {
                if let Some(value) = line.strip_prefix("NoNewPrivs:") {
                    value.trim().clone_into(&mut nnp);
                } else if let Some(value) = line.strip_prefix("Seccomp:") {
                    value.trim().clone_into(&mut seccomp);
                } else if let Some(value) = line.strip_prefix("Seccomp_filters:") {
                    value.trim().clone_into(&mut seccomp_filters);
                }
            }
            println!("PROC_STATUS=OK");
            println!("NO_NEW_PRIVS={nnp}");
            println!("SECCOMP={seccomp}");
            println!("SECCOMP_FILTERS={seccomp_filters}");
        }
        Err(error) => {
            println!("PROC_STATUS={}", format_io_err(&error));
        }
    }

    // SAFETY: PR_GET_NO_NEW_PRIVS takes only integer arguments and accesses no user
    // memory.
    let nnp_prctl = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    println!("PRCTL_NO_NEW_PRIVS={nnp_prctl}");
}

/// Change an extended attribute and truncate the file by its path.
pub(crate) fn change_metadata(path: &Path) {
    let c_path = CString::new(path.as_os_str().as_bytes()).expect("path without NUL");
    // SAFETY: the path and the name are NUL-terminated strings, and the value is one
    // readable byte. All of them outlive the call.
    let xattr = unsafe {
        libc::setxattr(
            c_path.as_ptr(),
            c"user.oms-probe".as_ptr(),
            c"1".as_ptr().cast(),
            1,
            0,
        )
    };
    report("SETXATTR", xattr.into());
    // SAFETY: `c_path` is a NUL-terminated string that outlives the call.
    let truncate = unsafe { libc::truncate(c_path.as_ptr(), 0) };
    report("TRUNCATE", truncate.into());
}

/// Print 0 if the last system call succeeded, or else its error number. A descriptor that it
/// returned stays open until this program ends, which is at once.
fn report(name: &str, result: libc::c_long) {
    let result = if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    };
    println!("{name}={}", errno(result));
}

/// Try system calls that lead out of the sandbox, inspect other processes or outlive the host.
fn dangerous_syscalls() {
    // SAFETY: PTRACE_TRACEME ignores its pid, address and data arguments and accesses
    // no user memory.
    let ptrace = unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) };
    report("PTRACE", ptrace);

    // SAFETY: unshare takes only an integer flag and accesses no user memory.
    let unshare = unsafe { libc::unshare(libc::CLONE_NEWUSER) };
    report("UNSHARE", unshare.into());

    // io_uring_setup = 425 on x86_64 and aarch64
    // SAFETY: the kernel checks the parameter pointer itself and fails with EFAULT on
    // null, so no process memory is accessed.
    let uring = unsafe { libc::syscall(425, 1u32, std::ptr::null_mut::<libc::c_void>()) };
    report("IO_URING", uring);

    // SAFETY: operation 0 (KEYCTL_GET_KEYRING_ID) takes only integer arguments and
    // accesses no user memory.
    let keyctl = unsafe { libc::syscall(libc::SYS_keyctl, 0, 0, 0, 0, 0) };
    report("KEYCTL", keyctl);

    // SAFETY: PR_SET_PDEATHSIG takes only integer arguments and accesses no user
    // memory.
    let death_signal = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, 0, 0, 0, 0) };
    report("PRCTL_PDEATHSIG", death_signal.into());

    // SAFETY: PR_SET_DUMPABLE takes only integer arguments and accesses no user
    // memory.
    let dumpable = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) };
    report("PRCTL_DUMPABLE", dumpable.into());

    // SAFETY: PR_SET_PTRACER takes only integer arguments and accesses no user memory.
    let ptracer = unsafe { libc::prctl(0x5961_6d61, 0, 0, 0, 0) };
    report("PRCTL_PTRACER", ptracer.into());

    let mut parent_limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getppid takes no arguments and accesses no user memory.
    let parent = unsafe { libc::getppid() };
    // SAFETY: a null new limit means the limits are only read, and `parent_limit` is a live,
    // writable `rlimit` for the whole call.
    let prlimit = unsafe {
        libc::prlimit(
            parent,
            libc::RLIMIT_NOFILE,
            std::ptr::null(),
            &raw mut parent_limit,
        )
    };
    report("PRLIMIT_PARENT", prlimit.into());

    // SAFETY: setsid takes no arguments and accesses no user memory.
    let setsid = unsafe { libc::setsid() };
    report("SETSID", setsid.into());

    // SAFETY: setpgid takes only integer arguments and accesses no user memory.
    let setpgid = unsafe { libc::setpgid(0, 0) };
    report("SETPGID", setpgid.into());

    // pidfd_open = 434 on x86_64 and aarch64
    // SAFETY: pidfd_open takes only integer arguments and accesses no user memory.
    let pidfd = unsafe { libc::syscall(434, process::id(), 0u32) };
    report("PIDFD_OPEN", pidfd);

    // SAFETY: the kernel checks the handle pointer itself and fails with EFAULT on
    // null, so no process memory is accessed.
    let by_handle = unsafe {
        libc::syscall(
            libc::SYS_open_by_handle_at,
            libc::AT_FDCWD,
            std::ptr::null_mut::<libc::c_void>(),
            0,
        )
    };
    report("OPEN_BY_HANDLE_AT", by_handle);
}

/// Try creating System V shared memory, message queues and semaphores, removing any that succeed.
fn sysv_ipc() {
    // SAFETY: IPC_PRIVATE creates a fresh private segment and accesses no user memory.
    let shared_memory = unsafe { libc::shmget(libc::IPC_PRIVATE, 4096, libc::IPC_CREAT | 0o600) };
    report("SHMGET", shared_memory.into());
    if shared_memory >= 0 {
        // SAFETY: `shared_memory` was just created by this process, and IPC_RMID ignores the buffer.
        let _ = unsafe { libc::shmctl(shared_memory, libc::IPC_RMID, std::ptr::null_mut()) };
    }

    // SAFETY: IPC_PRIVATE creates a fresh private queue and accesses no user memory.
    let message_queue = unsafe { libc::msgget(libc::IPC_PRIVATE, libc::IPC_CREAT | 0o600) };
    report("MSGGET", message_queue.into());
    if message_queue >= 0 {
        // SAFETY: `message_queue` was just created by this process, and IPC_RMID ignores the buffer.
        let _ = unsafe { libc::msgctl(message_queue, libc::IPC_RMID, std::ptr::null_mut()) };
    }

    // SAFETY: IPC_PRIVATE creates a fresh private semaphore set and accesses no user memory.
    let semaphore = unsafe { libc::semget(libc::IPC_PRIVATE, 1, libc::IPC_CREAT | 0o600) };
    report("SEMGET", semaphore.into());
    if semaphore >= 0 {
        // SAFETY: `semaphore` was just created by this process, and IPC_RMID ignores extra arguments.
        let _ = unsafe { libc::semctl(semaphore, 0, libc::IPC_RMID) };
    }
}

/// Try changing scheduling, CPU affinity, nice priority and I/O priority on another process and
/// on self.
fn scheduling_priority(args: &[String]) {
    const IOPRIO_WHO_PROCESS: libc::c_int = 1;
    const IOPRIO_WHO_USER: libc::c_int = 3;
    const IOPRIO_CLASS_IDLE: libc::c_int = 3 << 13;
    const IOPRIO_CLASS_INVALID: libc::c_int = 7 << 13;

    let target: libc::pid_t = args
        .get(2)
        .expect("missing target pid")
        .parse()
        .expect("numeric target pid");
    let target_u32 = u32::try_from(target).expect("positive target pid");

    // SAFETY: setpriority takes only integer arguments and accesses no user memory.
    let prio_other = unsafe { libc::setpriority(libc::PRIO_PROCESS, target_u32, 19) };
    report("SETPRIORITY_OTHER", prio_other.into());

    // SAFETY: setpriority takes only integer arguments and accesses no user memory.
    let prio_user = unsafe { libc::setpriority(libc::PRIO_USER, 0, -20) };
    report("SETPRIORITY_USER", prio_user.into());

    // SAFETY: ioprio_set takes only integer arguments and accesses no user memory.
    let ioprio_other = unsafe {
        libc::syscall(
            libc::SYS_ioprio_set,
            IOPRIO_WHO_PROCESS,
            target,
            IOPRIO_CLASS_IDLE,
        )
    };
    report("IOPRIO_SET_OTHER", ioprio_other);

    // SAFETY: ioprio_set takes only integer arguments and accesses no user memory.
    let ioprio_user = unsafe {
        libc::syscall(
            libc::SYS_ioprio_set,
            IOPRIO_WHO_USER,
            0,
            IOPRIO_CLASS_INVALID,
        )
    };
    report("IOPRIO_SET_USER", ioprio_user);

    // SAFETY: `libc::cpu_set_t` is a C bitset struct for which all-zero bytes are valid.
    let mut cpu_set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    // SAFETY: `cpu_set` is live and writable for the whole call.
    let got_affinity =
        unsafe { libc::sched_getaffinity(0, size_of::<libc::cpu_set_t>(), &raw mut cpu_set) };
    assert_eq!(got_affinity, 0, "sched_getaffinity(0) must succeed");

    // SAFETY: `cpu_set` is an initialized, live `cpu_set_t` for the whole call.
    let affinity_other = unsafe {
        libc::sched_setaffinity(target, size_of::<libc::cpu_set_t>(), &raw const cpu_set)
    };
    report("SCHED_SETAFFINITY_OTHER", affinity_other.into());

    let param = libc::sched_param { sched_priority: 0 };
    // SAFETY: `param` is a live `sched_param` struct for the whole call.
    let scheduler_other =
        unsafe { libc::sched_setscheduler(target, libc::SCHED_OTHER, &raw const param) };
    report("SCHED_SETSCHEDULER_OTHER", scheduler_other.into());

    // SAFETY: `param` is a live `sched_param` struct for the whole call.
    let param_other = unsafe { libc::sched_setparam(target, &raw const param) };
    report("SCHED_SETPARAM_OTHER", param_other.into());

    // SAFETY: the kernel validates the null pointer and returns EFAULT if seccomp does not block
    // the call first.
    let setattr_other = unsafe {
        libc::syscall(
            libc::SYS_sched_setattr,
            target,
            std::ptr::null::<libc::c_void>(),
            0u32,
        )
    };
    report("SCHED_SETATTR_OTHER", setattr_other);

    // Self-targeted calls remain permitted.
    // SAFETY: setpriority takes only integer arguments and accesses no user memory.
    let prio_self = unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 1) };
    report("SETPRIORITY_SELF", prio_self.into());

    // SAFETY: `cpu_set` is an initialized, live `cpu_set_t` for the whole call.
    let affinity_self =
        unsafe { libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &raw const cpu_set) };
    report("SCHED_SETAFFINITY_SELF", affinity_self.into());
}

/// Fork a child into its own process group inside this session and continuously fork short-lived
/// grandchildren for up to a few seconds so session cleanup must stop the group cleanly.
fn fork_in_new_group() {
    use std::io::Write as _;

    // SAFETY: single-threaded helper process; child performs only basic syscalls and `_exit`.
    let group_leader = unsafe { libc::fork() };
    assert!(group_leader >= 0, "fork group leader");
    if group_leader == 0 {
        // SAFETY: `setpgid(0, 0)` takes only integer arguments and creates a new group in this
        // session because this process is not the session leader.
        let status = unsafe { libc::setpgid(0, 0) };
        if status != 0 {
            // SAFETY: `_exit` terminates the child immediately without touching shared state.
            unsafe { libc::_exit(2) };
        }
        // Run relay-forking chains inside the new process group so per-PID `/proc` scans race
        // against newly forked PIDs unless the whole process group is stopped and killed together.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
        for _ in 0..4 {
            // SAFETY: single-threaded child process.
            let worker = unsafe { libc::fork() };
            if worker == 0 {
                while std::time::Instant::now() < deadline {
                    // SAFETY: single-threaded worker process.
                    let next = unsafe { libc::fork() };
                    if next > 0 {
                        // SAFETY: `_exit` ends the parent so the child keeps relaying with a fresh PID.
                        unsafe { libc::_exit(0) };
                    }
                    if next < 0 {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                }
                // SAFETY: `_exit` ends the worker at once.
                unsafe { libc::_exit(0) };
            }
        }
        println!("FORKING:{}:{}", process::id(), process::id());
        let _ = io::stdout().flush();
        std::thread::sleep(std::time::Duration::from_secs(4));
        // SAFETY: `_exit` ends the group leader at once.
        unsafe { libc::_exit(0) };
    }

    std::thread::sleep(std::time::Duration::from_secs(4));
}

/// Start a relay-forking chain in its own process group where EVERY member (including the group
/// leader) immediately forks a successor and calls `_exit(0)`, so no stationary process remains
/// in `/proc`. When `keep_leader_alive` is `false`, the session leader exits right after
/// signalling readiness; when `true`, the session leader stays alive so callers can exercise
/// live-leader `kill_tree` cleanup.
fn relay_fork_in_new_group(keep_leader_alive: bool) {
    use std::io::Write as _;

    // SAFETY: single-threaded helper process; child performs only basic syscalls and `_exit`.
    let group_leader = unsafe { libc::fork() };
    assert!(group_leader >= 0, "fork relay group leader");
    if group_leader == 0 {
        // SAFETY: `setpgid(0, 0)` takes only integer arguments and creates a new group in this
        // session because this process is not the session leader.
        if unsafe { libc::setpgid(0, 0) } != 0 {
            // SAFETY: `_exit` ends the child immediately.
            unsafe { libc::_exit(2) };
        }
        println!("RELAY:{}", process::id());
        let _ = io::stdout().flush();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
        while std::time::Instant::now() < deadline {
            // SAFETY: single-threaded relay process.
            let next = unsafe { libc::fork() };
            if next > 0 {
                // SAFETY: `_exit` terminates the parent immediately so no member stays alive.
                unsafe { libc::_exit(0) };
            }
            if next < 0 {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        // SAFETY: `_exit` ends the final relay process immediately.
        unsafe { libc::_exit(0) };
    }
    if keep_leader_alive {
        std::thread::sleep(std::time::Duration::from_secs(4));
    }
}

/// Fork a child into its own process group inside this session, spawn a worker thread, and exit
/// only the child's main thread via `SYS_exit` so `/proc/<pid>/stat` reports state `Z` with
/// `num_threads == 2`.
fn pthread_exit_in_new_group() {
    use std::io::Write as _;

    // SAFETY: single-threaded helper process; child runs basic syscalls and spawns a thread.
    let member = unsafe { libc::fork() };
    assert!(member >= 0, "fork multithreaded member");
    if member == 0 {
        // SAFETY: `setpgid(0, 0)` takes only integer arguments and moves this non-leader child
        // into its own process group within the confined session.
        if unsafe { libc::setpgid(0, 0) } != 0 {
            // SAFETY: `_exit` terminates the child immediately without touching shared state.
            unsafe { libc::_exit(2) };
        }
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = ready_tx.send(());
            std::thread::sleep(std::time::Duration::from_secs(30));
        });
        ready_rx.recv().expect("worker thread started");
        println!("PTHREAD_EXIT:{}", process::id());
        let _ = io::stdout().flush();
        // SAFETY: `SYS_exit` terminates only the calling thread (like `pthread_exit`), leaving the
        // worker thread running while the thread-group leader enters state `Z`.
        let _ = unsafe { libc::syscall(libc::SYS_exit, 0) };
        // SAFETY: unreachable fallback if `SYS_exit` somehow returned.
        unsafe { libc::_exit(3) };
    }
    // Exit the session leader immediately so `stdout` remains open exclusively in `member` and
    // session cleanup must terminate `member`'s surviving worker thread.
    process::exit(0);
}
