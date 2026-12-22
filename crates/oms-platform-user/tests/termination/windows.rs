//! A console event reaches a whole process group, so a child process in its own group gets it.

use std::{
    env,
    io::{self, BufRead, BufReader, Read},
    os::windows::process::CommandExt,
    path::Path,
    process::{Command, Stdio},
};

use oms_platform_user::Termination;
use windows_sys::Win32::System::{
    Console::{CTRL_BREAK_EVENT, GenerateConsoleCtrlEvent},
    Threading::CREATE_NEW_PROCESS_GROUP,
};

const CHILD_VARIABLE: &str = "OMS_TEST_TERMINATION_CHILD";
const READY: &str = "listening";

#[test]
fn ctrl_break_ends_the_wait() {
    if env::var_os(CHILD_VARIABLE).is_some() {
        wait_as_child();
        return;
    }
    // Wine 10 ends a thread of the receiver instead of calling its handlers.
    if is_wine() {
        return;
    }
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["ctrl_break_ends_the_wait", "--nocapture"])
        .env(CHILD_VARIABLE, "1")
        .creation_flags(CREATE_NEW_PROCESS_GROUP)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let ready = output
        .by_ref()
        .lines()
        .any(|line| line.is_ok_and(|text| text.contains(READY)));
    assert!(ready);
    // SAFETY: the function only takes numbers. The child is the leader of its process group.
    let sent = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, child.id()) };
    if sent == 0 {
        let error = io::Error::last_os_error();
        child.kill().unwrap();
        child.wait().unwrap();
        panic!("cannot send the console event: {error}");
    }
    // The test harness of the child fails if it cannot write its result.
    let mut rest = String::new();
    output.read_to_string(&mut rest).unwrap();
    assert!(child.wait().unwrap().success(), "{rest}");
}

fn is_wine() -> bool {
    Path::new(r"C:\windows\system32\winecfg.exe").exists()
}

#[expect(clippy::print_stdout, reason = "tells the parent process to go on")]
fn wait_as_child() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut termination = Termination::listen().unwrap();
        println!("{READY}");
        termination.received().await;
    });
}
