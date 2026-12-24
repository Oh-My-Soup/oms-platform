//! Kill, drop, output capture and revocation of confined children, on every system.

#![allow(clippy::expect_used, reason = "test code")]

#[path = "support/wine.rs"]
mod wine;

use std::{future::pending, path::Path, sync::Arc, time::Duration};

use oms_confinement::{
    CaptureEnd, ChildSlot, ConfinementPolicy, RevocableChildren, Revoked, StdioConfig,
    capture_output, process_is_running, spawn_clean_env, spawn_confined, spawn_confined_with_stdio,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::ChildStdout,
    sync::Mutex,
};

const PROBE: &str = env!("CARGO_BIN_EXE_confinement_probe");
const LONG_TIMEOUT: Duration = Duration::from_secs(30);

async fn stops(pid: u32) -> bool {
    for _ in 0..500 {
        if !process_is_running(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

/// Read one line and return the pid in its last `:` separated field.
async fn read_pid(stdout: Option<ChildStdout>) -> u32 {
    let mut reader = BufReader::new(stdout.expect("piped stdout"));
    let mut line = String::new();
    tokio::time::timeout(LONG_TIMEOUT, reader.read_line(&mut line))
        .await
        .expect("timed out waiting for the pid")
        .expect("read the pid");
    line.trim()
        .rsplit(':')
        .next()
        .and_then(|pid| pid.parse().ok())
        .expect("line ends with a pid")
}

#[tokio::test]
async fn dropping_a_reaped_confined_child_kills_its_orphans() {
    if wine::has_no_sandbox() {
        return;
    }
    let policy = ConfinementPolicy::new(PROBE, "domain-reaped-drop").with_allow_subprocess(true);
    // On Windows the program runs from a copy, whose path it finds itself.
    let args = ["spawn-orphan-grandchild", PROBE];
    let args = args
        .get(..if cfg!(windows) { 1 } else { 2 })
        .expect("in range");
    let mut child = spawn_confined(&policy, args).expect("spawn confined probe");
    let orphan = read_pid(child.take_stdout()).await;
    assert!(child.wait().await.expect("wait for leader").success());
    assert!(process_is_running(orphan));

    drop(child);
    assert!(stops(orphan).await, "orphan survived the drop");
}

/// The process group in `/proc/<pid>/stat` of a program whose name has no space.
#[cfg(target_os = "linux")]
fn process_group_of(pid: u32) -> u32 {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .expect("read stat")
        .split_ascii_whitespace()
        .nth(4)
        .and_then(|group| group.parse().ok())
        .expect("numeric process group")
}

/// Only Linux has a session that no process can leave. The script and `timeout` are those of Linux.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn process_groups_of_a_confined_child_are_killed_with_it() {
    let policy = ConfinementPolicy::new("/bin/sh", "domain-groups")
        .with_executable_paths(["/usr", "/bin", "/lib"].map(std::path::PathBuf::from))
        .with_allow_subprocess(true)
        .with_allow_process_groups(true)
        .with_allow_standard_devices(true)
        .with_env("PATH", "/usr/local/bin:/usr/bin:/bin");
    // `timeout` moves itself and its command to a new group before it starts the command.
    let script = "timeout 300 sh -c 'echo $$; exec sleep 300' & read -r line; exit 0";
    let mut child = spawn_confined(&policy, ["-c", script]).expect("spawn confined shell");
    let leader = child.id().expect("leader pid");
    let grouped = read_pid(child.take_stdout()).await;
    assert_ne!(process_group_of(grouped), leader);

    drop(child.take_stdin());
    assert!(child.wait().await.expect("wait for shell").success());
    assert!(
        process_is_running(grouped),
        "the test needs a process to kill"
    );
    child.kill_tree().await.expect("kill the session");
    assert!(stops(grouped).await, "the other process group survived");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn killing_a_session_stops_a_forking_process_group() {
    let policy = ConfinementPolicy::new(PROBE, "domain-forking-group")
        .with_allow_subprocess(true)
        .with_allow_process_groups(true);
    let mut child = spawn_confined(&policy, ["fork-in-new-group"]).expect("spawn confined probe");
    let leader = child.id().expect("leader pid");
    let group_leader = read_pid(child.take_stdout()).await;
    assert_ne!(group_leader, leader);
    assert_eq!(process_group_of(group_leader), group_leader);

    let started = std::time::Instant::now();
    let killed = child.kill_tree().await.expect("kill_tree");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "kill_tree took {:?}; session cleanup looped against the forking process group",
        started.elapsed()
    );
    assert!(!killed.success());
    assert!(stops(group_leader).await, "forking group leader survived");

    // Verify no live processes remain in the confined session.
    for entry in std::fs::read_dir("/proc").expect("read /proc") {
        let entry = entry.expect("proc entry");
        let name = entry.file_name();
        if name
            .to_str()
            .is_none_or(|digits| digits.parse::<u32>().is_err())
        {
            continue;
        }
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some(after) = stat.rsplit(')').next() else {
            continue;
        };
        let mut fields = after.split_ascii_whitespace();
        let state = fields.next();
        let session = fields.nth(2).and_then(|val| val.parse::<u32>().ok());
        assert!(
            session != Some(leader) || matches!(state, Some("Z" | "X" | "x")),
            "session {leader} still has live process: {stat}"
        );
    }
}

#[tokio::test]
async fn a_confined_child_dies_with_the_program_that_started_it() {
    if wine::has_no_sandbox() {
        return;
    }
    let mut host = spawn_clean_env(
        Path::new(PROBE),
        ["start-sandboxed-and-exit", PROBE],
        None,
        &[],
        StdioConfig::NullStdinPipedOutputs,
    )
    .expect("spawn host");
    let sleeper = read_pid(host.take_stdout()).await;
    assert!(host.wait().await.expect("wait for host").success());
    assert!(stops(sleeper).await, "the confined child survived its host");
}

#[tokio::test]
async fn capture_works_for_confined_children() {
    if wine::has_no_sandbox() {
        return;
    }
    let policy = ConfinementPolicy::new(PROBE, "domain-capture");

    let denied = spawn_confined_with_stdio(
        &policy,
        ["read", concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")],
        StdioConfig::NullStdinPipedOutputs,
    )
    .expect("spawn confined probe");
    let captured = capture_output(denied, LONG_TIMEOUT, 1024, pending())
        .await
        .expect("capture");
    assert!(
        captured.stdout.starts_with(b"ERR:PermissionDenied:"),
        "{captured:?}"
    );
    assert!(matches!(
        captured.end,
        CaptureEnd::Exited {
            output_incomplete: false,
            ..
        }
    ));

    let sleeper = spawn_confined_with_stdio(
        &policy,
        ["sleep-forever"],
        StdioConfig::NullStdinPipedOutputs,
    )
    .expect("spawn confined probe");
    let leader = sleeper.id().expect("leader pid");
    let captured = capture_output(sleeper, Duration::from_millis(200), 1024, pending())
        .await
        .expect("capture");
    assert_eq!(captured.end, CaptureEnd::TimedOut);
    assert!(stops(leader).await, "confined child survived the timeout");
}

fn confined_sleeper() -> (ChildSlot, u32) {
    let policy = ConfinementPolicy::new(PROBE, "domain-revocation");
    let child = spawn_confined(&policy, ["sleep-forever"]).expect("spawn confined probe");
    let pid = child.id().expect("child pid");
    (Arc::new(Mutex::new(Some(child))), pid)
}

#[tokio::test]
async fn revocation_kills_attached_children_and_later_ones() {
    if wine::has_no_sandbox() {
        return;
    }
    let children = RevocableChildren::new();
    let (first, first_pid) = confined_sleeper();
    let (second, second_pid) = confined_sleeper();
    for slot in [&first, &second] {
        children
            .attach(Arc::clone(slot))
            .await
            .expect("attach before the revocation");
    }
    assert!(!children.is_revoked());

    let statuses = children.revoke().await.expect("revoke");
    assert_eq!(statuses.len(), 2);
    assert!(children.is_revoked());
    assert!(first.lock().await.is_none());
    assert!(second.lock().await.is_none());
    assert!(stops(first_pid).await);
    assert!(stops(second_pid).await);
    assert_eq!(
        children.revoke().await.expect("second revoke"),
        [] as [std::process::ExitStatus; 0]
    );

    let (late, late_pid) = confined_sleeper();
    assert_eq!(children.attach(Arc::clone(&late)).await, Err(Revoked));
    assert!(late.lock().await.is_none());
    assert!(stops(late_pid).await, "late child survived");
}
