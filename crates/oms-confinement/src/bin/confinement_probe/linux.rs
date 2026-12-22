//! Subcommands that need Linux system calls.

use std::{ffi::CString, fs, io, os::unix::ffi::OsStrExt, path::Path};

use crate::{errno, format_io_err};

pub(crate) fn run(name: &str, _args: &[String]) -> bool {
    match name {
        "dangerous-syscalls" => dangerous_syscalls(),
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
    let xattr_ret = unsafe {
        libc::setxattr(
            c_path.as_ptr(),
            c"user.oms-probe".as_ptr(),
            c"1".as_ptr().cast(),
            1,
            0,
        )
    };
    let xattr = if xattr_ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    };
    println!("SETXATTR={}", errno(xattr));
    // SAFETY: `c_path` is a NUL-terminated string that outlives the call.
    let truncate_ret = unsafe { libc::truncate(c_path.as_ptr(), 0) };
    let truncate = if truncate_ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    };
    println!("TRUNCATE={}", errno(truncate));
}

fn dangerous_syscalls() {
    // SAFETY: PTRACE_TRACEME ignores its pid, address and data arguments and accesses
    // no user memory.
    let ptrace_ret = unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) };
    let ptrace_err = if ptrace_ret < 0 {
        io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    } else {
        0
    };
    println!("PTRACE={ptrace_err}");

    // SAFETY: unshare takes only an integer flag and accesses no user memory.
    let unshare_ret = unsafe { libc::unshare(libc::CLONE_NEWUSER) };
    let unshare_err = if unshare_ret < 0 {
        io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    } else {
        0
    };
    println!("UNSHARE={unshare_err}");

    // io_uring_setup = 425 on x86_64 and aarch64
    // SAFETY: the kernel checks the parameter pointer itself and fails with EFAULT on
    // null, so no process memory is accessed.
    let uring_ret = unsafe { libc::syscall(425, 1u32, std::ptr::null_mut::<libc::c_void>()) };
    let uring_err = if uring_ret < 0 {
        io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    } else {
        0
    };
    println!("IO_URING={uring_err}");

    // SAFETY: operation 0 (KEYCTL_GET_KEYRING_ID) takes only integer arguments and
    // accesses no user memory.
    let keyctl_ret = unsafe { libc::syscall(libc::SYS_keyctl, 0, 0, 0, 0, 0) };
    let keyctl_err = if keyctl_ret < 0 {
        io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    } else {
        0
    };
    println!("KEYCTL={keyctl_err}");

    // T1-C3 hardened escape/lifecycle syscalls
    // SAFETY: PR_SET_PDEATHSIG takes only integer arguments and accesses no user
    // memory.
    let pdeath_ret = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, 0, 0, 0, 0) };
    let pdeath_err = if pdeath_ret < 0 {
        io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    } else {
        0
    };
    println!("PRCTL_PDEATHSIG={pdeath_err}");

    // SAFETY: PR_SET_DUMPABLE takes only integer arguments and accesses no user
    // memory.
    let dumpable_ret = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) };
    let dumpable_err = if dumpable_ret < 0 {
        io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    } else {
        0
    };
    println!("PRCTL_DUMPABLE={dumpable_err}");

    // SAFETY: PR_SET_PTRACER takes only integer arguments and accesses no user memory.
    let set_ptracer_ret = unsafe { libc::prctl(0x5961_6d61, 0, 0, 0, 0) };
    let set_ptracer_err = if set_ptracer_ret < 0 {
        io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    } else {
        0
    };
    println!("PRCTL_PTRACER={set_ptracer_err}");

    let mut parent_limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getppid takes no arguments, a null new limit means the limits are only
    // read, and `parent_limit` is a live, writable `rlimit` for the whole call.
    let prlimit_ret = unsafe {
        libc::prlimit(
            libc::getppid(),
            libc::RLIMIT_NOFILE,
            std::ptr::null(),
            &raw mut parent_limit,
        )
    };
    let prlimit_err = if prlimit_ret < 0 {
        io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    } else {
        0
    };
    println!("PRLIMIT_PARENT={prlimit_err}");

    // SAFETY: setsid takes no arguments and accesses no user memory.
    let setsid_ret = unsafe { libc::setsid() };
    let setsid_err = if setsid_ret < 0 {
        io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    } else {
        0
    };
    println!("SETSID={setsid_err}");

    // SAFETY: setpgid takes only integer arguments and accesses no user memory.
    let setpgid_ret = unsafe { libc::setpgid(0, 0) };
    let setpgid_err = if setpgid_ret < 0 {
        io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    } else {
        0
    };
    println!("SETPGID={setpgid_err}");

    // pidfd_open = 434 on x86_64 and aarch64
    // SAFETY: getpid and pidfd_open take only integer arguments and access no user
    // memory.
    let pidfd_ret = unsafe { libc::syscall(434, libc::getpid(), 0u32) };
    let pidfd_err = if pidfd_ret < 0 {
        io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    } else {
        let pidfd = i32::try_from(pidfd_ret).expect("pidfd fits in i32");
        // SAFETY: `pidfd` was just returned by pidfd_open, has no other owner and is
        // not used again.
        unsafe { libc::close(pidfd) };
        0
    };
    println!("PIDFD_OPEN={pidfd_err}");

    // SAFETY: the kernel checks the handle pointer itself and fails with EFAULT on
    // null, so no process memory is accessed.
    let open_handle_ret = unsafe {
        libc::syscall(
            libc::SYS_open_by_handle_at,
            libc::AT_FDCWD,
            std::ptr::null_mut::<libc::c_void>(),
            0,
        )
    };
    let open_handle_err = if open_handle_ret < 0 {
        io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    } else {
        let opened_fd = i32::try_from(open_handle_ret).expect("descriptor fits in i32");
        // SAFETY: `opened_fd` was just returned by open_by_handle_at, has no other
        // owner and is not used again.
        unsafe { libc::close(opened_fd) };
        0
    };
    println!("OPEN_BY_HANDLE_AT={open_handle_err}");
}
