//! Subcommands that need macOS system calls. Results are error numbers, and 0 for success.

use std::{
    env,
    ffi::{CStr, CString, c_char, c_int},
    fs,
    future::pending,
    io::{self, Write},
    os::unix::net::UnixStream,
    ptr,
};

use oms_confinement::{ConfinementPolicy, StdioConfig, spawn_confined_with_stdio};
use tokio::io::{AsyncBufReadExt, BufReader};

use crate::errno;

/// From `sys/spawn.h`. `libc` does not have it.
const POSIX_SPAWN_SETSID: c_int = 0x0400;

unsafe extern "C" {
    static bootstrap_port: libc::mach_port_t;

    fn bootstrap_look_up(
        bootstrap: libc::mach_port_t,
        service: *const c_char,
        port: *mut libc::mach_port_t,
    ) -> c_int;
}

pub(crate) fn run(name: &str, args: &[String]) -> bool {
    let argument = |index: usize| args.get(index).expect("missing argument").as_str();
    match name {
        "leave-group" => leave_group(),
        "inspect-process" => inspect_process(argument(2).parse().expect("process ID")),
        "replace-in-new-session" => {
            // Prints READY if it works, because this program is then replaced.
            let result = spawn_in_new_session(argument(2), libc::POSIX_SPAWN_SETEXEC);
            println!("REPLACE={}", errno(result));
        }
        "spawn-in-new-session" => {
            spawn_in_new_session(argument(2), 0).expect("spawn in a new session");
        }
        "hard-link" => println!("LINK={}", errno(fs::hard_link(argument(2), argument(3)))),
        "clone-file" => println!("CLONE={}", errno(clone_file(argument(2), argument(3)))),
        "make-fifo" => println!("FIFO={}", errno(make_fifo(argument(2)))),
        "remove-dir" => println!("REMOVE={}", errno(fs::remove_dir(argument(2)))),
        "look-up-service" => look_up_service(argument(2)),
        "attack-watcher" => attack_watcher(),
        "plain-program" => plain_program(),
        "hold-confined" => hold_confined(argument(2)),
        _ => return false,
    }
    true
}

fn check(result: c_int) -> io::Result<()> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn leave_group() {
    // SAFETY: ptrace with PT_TRACE_ME ignores the other arguments and accesses no user memory.
    let trace = unsafe { libc::ptrace(libc::PT_TRACE_ME, 0, ptr::null_mut(), 0) };
    println!("PTRACE={}", errno(check(trace)));
    // SAFETY: setpgid takes only integers and accesses no user memory.
    println!("SETPGID={}", errno(check(unsafe { libc::setpgid(0, 0) })));
    // SAFETY: setsid takes no arguments and accesses no user memory.
    println!("SETSID={}", errno(check(unsafe { libc::setsid() })));
}

/// Try to signal another process and to read its state and its arguments and environment.
fn inspect_process(pid: libc::pid_t) {
    // SAFETY: signal 0 only checks whether a signal could be sent.
    println!("SIGNAL={}", errno(check(unsafe { libc::kill(pid, 0) })));

    let mut buffer = vec![0_u8; 64 * 1024];
    let size = c_int::try_from(buffer.len()).expect("small buffer");
    // SAFETY: `buffer` is live and writable for the whole call, and `size` is its size.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            buffer.as_mut_ptr().cast(),
            size,
        )
    };
    println!("STATE={}", if written > 0 { "READ" } else { "DENIED" });

    let mut name = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut length = buffer.len();
    // SAFETY: `name` has the three entries that are announced, `buffer` is writable for `length`
    // bytes, and nothing is set.
    let read = unsafe {
        libc::sysctl(
            name.as_mut_ptr(),
            3,
            buffer.as_mut_ptr().cast(),
            &raw mut length,
            ptr::null_mut(),
            0,
        )
    };
    println!("ARGUMENTS={}", if read == 0 { "READ" } else { "DENIED" });
}

/// Start `program` as `sleep-forever` in a session of its own, without `setsid`.
fn spawn_in_new_session(program: &str, extra_flags: c_int) -> io::Result<()> {
    let to_result = |code: c_int| match code {
        0 => Ok(()),
        code => Err(io::Error::from_raw_os_error(code)),
    };
    let program = CString::new(program)?;
    let mut arguments = [
        program.as_ptr().cast_mut(),
        c"sleep-forever".as_ptr().cast_mut(),
        ptr::null_mut(),
    ];
    let mut environment = [ptr::null_mut()];
    let flags =
        libc::c_short::try_from(POSIX_SPAWN_SETSID | extra_flags).map_err(io::Error::other)?;
    let mut attributes: libc::posix_spawnattr_t = ptr::null_mut();
    let mut pid = 0;
    // SAFETY: `attributes` is live and writable for the whole call.
    to_result(unsafe { libc::posix_spawnattr_init(&raw mut attributes) })?;
    // SAFETY: `attributes` was initialized above.
    let flags_set = unsafe { libc::posix_spawnattr_setflags(&raw mut attributes, flags) };
    let result = to_result(flags_set).and_then(|()| {
        // SAFETY: `attributes` was initialized above. All strings are NUL-terminated, both lists
        // end with a null pointer, and all outlive the call.
        to_result(unsafe {
            libc::posix_spawn(
                &raw mut pid,
                program.as_ptr(),
                ptr::null(),
                &raw const attributes,
                arguments.as_mut_ptr(),
                environment.as_mut_ptr(),
            )
        })
    });
    // SAFETY: `attributes` was initialized above and is not used again.
    unsafe { libc::posix_spawnattr_destroy(&raw mut attributes) };
    result
}

fn clone_file(source: &str, target: &str) -> io::Result<()> {
    let (source, target) = (CString::new(source)?, CString::new(target)?);
    // SAFETY: both strings are NUL-terminated and outlive the call.
    check(unsafe { libc::clonefile(source.as_ptr(), target.as_ptr(), 0) })
}

fn make_fifo(path: &str) -> io::Result<()> {
    let path = CString::new(path)?;
    // SAFETY: `path` is NUL-terminated and outlives the call.
    check(unsafe { libc::mkfifo(path.as_ptr(), 0o600) })
}

/// 0 if the service was found, 1100 if the sandbox denies it.
fn look_up_service(name: &str) {
    let name = CString::new(name).expect("name without NUL");
    let mut port = 0;
    // SAFETY: `bootstrap_port` is set before `main`, `name` is NUL-terminated, and `port` is live
    // and writable for the whole call.
    let code = unsafe { bootstrap_look_up(bootstrap_port, name.as_ptr(), &raw mut port) };
    println!("SERVICE={code}");
}

/// Try to end or stop the process that leads the group, then keep running.
fn attack_watcher() {
    // SAFETY: ignoring a signal installs no handler, and the call accesses no user memory.
    unsafe { libc::signal(libc::SIGTERM, libc::SIG_IGN) };
    // SAFETY: kill takes only integers. Group 0 is the own group, which ignores the signal here.
    let group = errno(check(unsafe { libc::kill(0, libc::SIGTERM) }));
    // SAFETY: getpgrp takes no arguments and accesses no user memory.
    let watcher = unsafe { libc::getpgrp() };
    assert_ne!(u32::try_from(watcher), Ok(std::process::id()));
    // SAFETY: kill takes only integers, and `watcher` is another process.
    let [stop, end] = [libc::SIGSTOP, libc::SIGKILL]
        .map(|signal| errno(check(unsafe { libc::kill(watcher, signal) })));
    println!("GROUP={group} STOP={stop} KILL={end}");
    io::stdout().flush().expect("flush");
    loop {
        std::thread::park();
    }
}

/// What an ordinary program does: user record, random numbers, system facts and connected sockets.
fn plain_program() {
    // SAFETY: getuid takes no arguments and accesses no user memory.
    let user = unsafe { libc::getuid() };
    // SAFETY: getpwuid takes an integer. This program has one thread here, so nothing else changes
    // the static record that it returns.
    let record = unsafe { libc::getpwuid(user) };
    // SAFETY: the record is null or valid, and stays unchanged as said above.
    let has_name = unsafe { record.as_ref() }.is_some_and(|record| {
        // SAFETY: a valid record has a NUL-terminated name.
        !unsafe { CStr::from_ptr(record.pw_name) }.is_empty()
    });
    println!("USER={has_name}");
    let mut random = [0_u8; 32];
    // SAFETY: `random` is live and writable for its whole length.
    let filled = unsafe { libc::getentropy(random.as_mut_ptr().cast(), random.len()) };
    println!("RANDOM={}", errno(check(filled)));
    println!(
        "PROCESSORS={}",
        errno(std::thread::available_parallelism().map(drop))
    );
    println!("SOCKETPAIR={}", errno(UnixStream::pair()));
    println!("CWD={}", errno(env::current_dir()));
    println!(
        "EXE={}",
        errno(env::current_exe().and_then(fs::canonicalize))
    );
}

/// Without a sandbox: start a confined `attack-watcher`, print its ID and its results, and wait to
/// be killed.
fn hold_confined(program: &str) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let policy = ConfinementPolicy::new(program, "hold-confined");
        let mut child = spawn_confined_with_stdio(
            &policy,
            ["attack-watcher"],
            StdioConfig::NullStdinPipedOutputs,
        )
        .expect("spawn confined probe");
        let mut results = String::new();
        BufReader::new(child.take_stdout().expect("piped stdout"))
            .read_line(&mut results)
            .await
            .expect("read the results");
        println!(
            "CONFINED:{}:{}",
            child.id().expect("child ID"),
            results.trim()
        );
        io::stdout().flush().expect("flush");
        pending::<()>().await;
    });
}
