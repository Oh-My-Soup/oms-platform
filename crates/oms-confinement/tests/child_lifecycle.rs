//! Kill, drop, output capture and revocation of clean-environment and confined children.

#![allow(clippy::expect_used, clippy::panic, reason = "test code")]

use std::{
    fs,
    future::{pending, ready},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use oms_confinement::{
    CaptureEnd, ChildSlot, ConfinedChild, ConfinementPolicy, GroupSlot, ProcessGroupChild,
    RevocableChildren, Revoked, StdioConfig, capture_output, kill_process_group, spawn_clean_env,
    spawn_confined, spawn_confined_with_stdio,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::ChildStdout,
    sync::Mutex,
};

const LONG_TIMEOUT: Duration = Duration::from_secs(30);

fn probe_bin() -> PathBuf {
    fs::canonicalize(env!("CARGO_BIN_EXE_confinement_probe")).expect("canonicalize probe binary")
}

fn spawn_shell(script: &str) -> ProcessGroupChild {
    spawn_clean_env(
        Path::new("/bin/sh"),
        ["-c", script],
        Some(Path::new("/")),
        &[("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned())],
        StdioConfig::NullStdinPipedOutputs,
    )
    .expect("spawn shell")
}

fn is_running(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .is_ok_and(|status| !status.contains("State:\tZ") && !status.contains("State:\tX"))
}

async fn stops(pid: u32) -> bool {
    for _ in 0..500 {
        if !is_running(pid) {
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
    tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
        .await
        .expect("timed out waiting for the pid")
        .expect("read the pid");
    parse_pid(&line)
}

fn parse_pid(line: &str) -> u32 {
    line.trim()
        .rsplit(':')
        .next()
        .and_then(|pid| pid.parse().ok())
        .expect("line ends with a pid")
}

#[tokio::test]
async fn killing_or_dropping_a_running_clean_child_kills_its_group() {
    for kill_first in [true, false] {
        let mut child = spawn_shell("sleep 300 >/dev/null 2>&1 & echo $!; wait");
        let leader = child.id().expect("leader pid");
        let background = read_pid(child.take_stdout()).await;
        assert!(is_running(background));

        if kill_first {
            let status = child.kill_group().await.expect("kill group");
            assert!(!status.success());
            assert_eq!(child.id(), None);
            assert_eq!(child.kill_group().await.expect("second kill"), status);
        }
        drop(child);

        assert!(stops(leader).await, "leader survived");
        assert!(stops(background).await, "descendant survived");
    }
}

#[tokio::test]
async fn background_process_of_a_reaped_clean_child_survives_kill_and_drop() {
    let mut child = spawn_shell("sleep 300 >/dev/null 2>&1 & echo $!");
    let leader = child.id().expect("leader pid");
    let background = read_pid(child.take_stdout()).await;
    assert!(child.wait().await.expect("wait for shell").success());

    child.start_kill_group().expect("start kill after reap");
    child.kill_group().await.expect("kill after reap");
    drop(child);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let survived = is_running(background);

    kill_process_group(leader).expect("clean up the background process");
    assert!(survived, "a reaped leader must not take its group down");
    assert!(stops(background).await);
}

#[tokio::test]
async fn dropping_a_reaped_confined_child_kills_its_orphans() {
    let exe = probe_bin();
    let policy = ConfinementPolicy::new(&exe, "domain-reaped-drop").with_allow_subprocess(true);
    let args = [
        "spawn-orphan-grandchild",
        exe.to_str().expect("UTF-8 probe path"),
    ];
    let mut child = spawn_confined(&policy, args).expect("spawn confined probe");
    let orphan = read_pid(child.take_stdout()).await;
    assert!(child.wait().await.expect("wait for leader").success());
    assert!(is_running(orphan));

    drop(child);
    assert!(stops(orphan).await, "orphan survived the drop");
}

/// The process group in `/proc/<pid>/stat` of a program whose name has no space.
fn process_group_of(pid: u32) -> u32 {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .expect("read stat")
        .split_ascii_whitespace()
        .nth(4)
        .and_then(|group| group.parse().ok())
        .expect("numeric process group")
}

#[tokio::test]
async fn process_groups_of_a_confined_child_are_killed_with_it() {
    let policy = ConfinementPolicy::new("/bin/sh", "domain-groups")
        .with_executable_paths(["/usr", "/bin", "/lib"].map(PathBuf::from))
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
    assert!(is_running(grouped), "the test needs a process to kill");
    child.kill_tree().await.expect("kill the session");
    assert!(stops(grouped).await, "the other process group survived");
}

#[tokio::test]
async fn capture_returns_output_status_and_byte_counts() {
    let script = "printf abcdef; printf XYZ >&2; exit 3";

    let complete = capture_output(spawn_shell(script), LONG_TIMEOUT, 9, pending())
        .await
        .expect("capture");
    assert_eq!(complete.stdout, b"abcdef");
    assert_eq!(complete.stderr, b"XYZ");
    assert!(!complete.truncated, "output of exactly the limit fits");
    let CaptureEnd::Exited {
        status,
        output_incomplete,
    } = complete.end
    else {
        panic!("unexpected end {:?}", complete.end);
    };
    assert_eq!(status.code(), Some(3));
    assert!(!output_incomplete);

    let truncated = capture_output(spawn_shell(script), LONG_TIMEOUT, 4, pending())
        .await
        .expect("capture");
    assert_eq!(truncated.stdout.len() + truncated.stderr.len(), 4);
    assert_eq!(truncated.stdout_seen_bytes, 6);
    assert_eq!(truncated.stderr_seen_bytes, 3);
    assert!(truncated.truncated);
}

#[tokio::test]
async fn capture_kills_the_group_on_timeout_and_keeps_earlier_output() {
    let child = spawn_shell("sleep 300 & echo $!; wait");
    let leader = child.id().expect("leader pid");
    let captured = capture_output(child, Duration::from_secs(1), 1024, pending())
        .await
        .expect("capture");

    assert_eq!(captured.end, CaptureEnd::TimedOut);
    let background = parse_pid(&String::from_utf8_lossy(&captured.stdout));
    assert!(stops(leader).await, "leader survived the timeout");
    assert!(stops(background).await, "descendant survived the timeout");
}

#[tokio::test]
async fn capture_kills_the_child_on_cancellation() {
    let child = spawn_shell("sleep 300; true");
    let leader = child.id().expect("leader pid");
    let captured = capture_output(child, LONG_TIMEOUT, 1024, ready(()))
        .await
        .expect("capture");

    assert_eq!(captured.end, CaptureEnd::Cancelled);
    assert!(stops(leader).await, "leader survived the cancellation");
}

#[tokio::test]
async fn capture_reports_output_held_open_by_a_background_process() {
    let child = spawn_shell("sleep 300 & echo $!");
    let leader = child.id().expect("leader pid");
    let captured = capture_output(child, LONG_TIMEOUT, 1024, pending())
        .await
        .expect("capture");
    let background = parse_pid(&String::from_utf8_lossy(&captured.stdout));
    let survived = is_running(background);
    kill_process_group(leader).expect("clean up the background process");

    assert!(
        matches!(
            captured.end,
            CaptureEnd::Exited {
                status,
                output_incomplete: true,
            } if status.success()
        ),
        "unexpected end {:?}",
        captured.end
    );
    assert!(survived, "a normal exit must not kill background processes");
}

#[tokio::test]
async fn capture_works_for_confined_children() {
    let policy = ConfinementPolicy::new(probe_bin(), "domain-capture");

    let denied = spawn_confined_with_stdio(
        &policy,
        ["read", "/etc/passwd"],
        StdioConfig::NullStdinPipedOutputs,
    )
    .expect("spawn confined probe");
    let captured = capture_output(denied, LONG_TIMEOUT, 1024, pending())
        .await
        .expect("capture");
    assert!(captured.stdout.starts_with(b"ERR:PermissionDenied:"));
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
    let policy = ConfinementPolicy::new(probe_bin(), "domain-revocation");
    let child: ConfinedChild =
        spawn_confined(&policy, ["sleep-forever"]).expect("spawn confined probe");
    let pid = child.id().expect("child pid");
    (Arc::new(Mutex::new(Some(child))), pid)
}

#[tokio::test]
async fn revocation_kills_attached_children_and_later_ones() {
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

#[tokio::test]
async fn revocation_kills_children_without_a_sandbox() {
    let children = RevocableChildren::new();
    let mut child = spawn_shell("sleep 300 >/dev/null 2>&1 & echo $!; wait");
    let background = read_pid(child.take_stdout()).await;
    let slot: GroupSlot = Arc::new(Mutex::new(Some(child)));
    children
        .attach_group(Arc::clone(&slot))
        .await
        .expect("attach before the revocation");
    let (confined, confined_pid) = confined_sleeper();
    children.attach(confined).await.expect("attach confined");

    assert_eq!(children.revoke().await.expect("revoke").len(), 2);
    assert!(slot.lock().await.is_none());
    assert!(stops(background).await, "descendant survived");
    assert!(stops(confined_pid).await, "confined child survived");

    let late = spawn_shell("sleep 300");
    let late_pid = late.id().expect("child pid");
    let late: GroupSlot = Arc::new(Mutex::new(Some(late)));
    assert_eq!(children.attach_group(late).await, Err(Revoked));
    assert!(stops(late_pid).await, "late child survived");
}
