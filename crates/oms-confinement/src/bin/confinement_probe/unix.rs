//! Subcommands that need Unix system calls.

use std::{
    fs, io,
    os::unix::net::{UnixListener, UnixStream},
    time::SystemTime,
};

use crate::{errno, format_io_err};

pub(crate) fn run(name: &str, args: &[String]) -> bool {
    match name {
        "change-metadata" => change_metadata(args),
        "unix-connect" => unix_connect(args),
        "unix-bind" => unix_bind(args),
        "fork" => fork(),
        _ => return false,
    }
    true
}

/// Number of the process group of this process.
pub(crate) fn process_group() -> i32 {
    // SAFETY: getpgrp takes no arguments and accesses no user memory.
    unsafe { libc::getpgrp() }
}

fn change_metadata(args: &[String]) {
    let path = args.get(2).expect("missing path");
    let permissions = fs::metadata(path).expect("stat").permissions();
    println!(
        "CHMOD={}",
        errno(fs::set_permissions(path, permissions.clone()))
    );
    println!(
        "CHOWN={}",
        errno(std::os::unix::fs::chown(path, None, None))
    );
    let file = fs::File::open(path).expect("open for reading");
    println!("FCHMOD={}", errno(file.set_permissions(permissions)));
    println!("UTIME={}", errno(file.set_modified(SystemTime::now())));
    #[cfg(target_os = "linux")]
    crate::linux::change_metadata(path.as_ref());
}

fn unix_connect(args: &[String]) {
    let path = args.get(2).expect("missing unix socket path");
    match UnixStream::connect(path) {
        Ok(_) => println!("OK"),
        Err(error) => println!("{}", format_io_err(&error)),
    }
}

fn unix_bind(args: &[String]) {
    let path = args.get(2).expect("missing unix socket path");
    match UnixListener::bind(path) {
        Ok(_) => println!("OK"),
        Err(error) => println!("{}", format_io_err(&error)),
    }
}

fn fork() {
    // SAFETY: this process has only its main thread here, and the child calls nothing
    // but the async-signal-safe `_exit`.
    let pid = unsafe { libc::fork() };
    match pid {
        0 => {
            // SAFETY: `_exit` ends the forked child at once and accesses no user
            // memory.
            unsafe { libc::_exit(0) };
        }
        ..0 => {
            let error = io::Error::last_os_error();
            println!("{}", format_io_err(&error));
        }
        _ => {
            let mut status = 0;
            // SAFETY: `status` is a live, writable `c_int` for the whole call.
            unsafe { libc::waitpid(pid, &raw mut status, 0) };
            println!("OK");
        }
    }
}

/// Print whether the descriptor `check_fd` is open, and the limits for core dumps and open files.
pub(crate) fn print_descriptor_and_limits(check_fd: &str) {
    let check_fd: i32 = check_fd.parse().expect("invalid fd");
    // SAFETY: F_GETFD accesses no user memory, and a closed descriptor only gives
    // EBADF.
    let fd_ret = unsafe { libc::fcntl(check_fd, libc::F_GETFD) };
    if fd_ret < 0 {
        let error = io::Error::last_os_error();
        println!("EXTRA_FD=CLOSED:{}", error.raw_os_error().unwrap_or(-1));
    } else {
        println!("EXTRA_FD=LEAKED:{fd_ret}");
    }
    let mut rl_core = libc::rlimit {
        rlim_cur: 999,
        rlim_max: 999,
    };
    // SAFETY: `rl_core` is a live, writable `rlimit` for the whole call.
    if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &raw mut rl_core) } == 0 {
        println!("RLIMIT_CORE={}:{}", rl_core.rlim_cur, rl_core.rlim_max);
    }
    let mut rl_nofile = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `rl_nofile` is a live, writable `rlimit` for the whole call.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut rl_nofile) } == 0 {
        println!(
            "RLIMIT_NOFILE={}:{}",
            rl_nofile.rlim_cur, rl_nofile.rlim_max
        );
    }
}
