//! Process trees without a sandbox: kill, drop, detach, output capture and revocation. All of it
//! works the same on every system.

#![allow(clippy::expect_used, clippy::panic, reason = "test code")]

use std::{
    future::{pending, ready},
    path::Path,
    sync::Arc,
    time::Duration,
};

use oms_confinement::{
    CaptureEnd, ProcessTree, RevocableChildren, Revoked, StdioConfig, TreeSlot, capture_output,
    process_is_running, spawn_clean_env,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::ChildStdout,
    sync::Mutex,
};

const PROBE: &str = env!("CARGO_BIN_EXE_confinement_probe");
const LONG_TIMEOUT: Duration = Duration::from_secs(30);

fn spawn_probe<const N: usize>(args: [&str; N]) -> ProcessTree {
    spawn_with_streams(args, StdioConfig::NullStdinPipedOutputs)
}

fn spawn_with_streams<const N: usize>(args: [&str; N], streams: StdioConfig) -> ProcessTree {
    spawn_clean_env(Path::new(PROBE), args, None, &[], streams).expect("spawn probe")
}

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
    parse_pid(&line)
}

fn parse_pid(line: &str) -> u32 {
    line.trim()
        .rsplit(':')
        .next()
        .and_then(|pid| pid.parse().ok())
        .expect("line ends with a pid")
}

/// End a process that a test left running on purpose.
#[cfg(unix)]
fn clean_up_group_of(leader: u32) {
    oms_confinement::kill_process_group(leader).expect("clean up the background process");
}

/// The process ends by itself after a minute, and nothing waits for it.
#[cfg(windows)]
fn clean_up_group_of(_leader: u32) {}

#[tokio::test]
async fn killing_or_dropping_a_running_tree_kills_all_of_it() {
    for kill_first in [true, false] {
        let mut tree = spawn_probe(["spawn-grandchild", PROBE]);
        let leader = tree.id().expect("leader pid");
        let background = read_pid(tree.take_stdout()).await;
        assert!(process_is_running(leader));
        assert!(process_is_running(background));

        if kill_first {
            let status = tree.kill().await.expect("kill tree");
            assert!(!status.success());
            assert_eq!(tree.id(), None);
            assert_eq!(tree.kill().await.expect("second kill"), status);
        }
        drop(tree);

        assert!(stops(leader).await, "leader survived");
        assert!(stops(background).await, "descendant survived");
    }
}

#[tokio::test]
async fn background_process_of_a_reaped_leader_survives_kill_and_drop() {
    let mut tree = spawn_probe(["spawn-orphan-grandchild", PROBE]);
    let leader = tree.id().expect("leader pid");
    let background = read_pid(tree.take_stdout()).await;
    assert!(tree.wait().await.expect("wait for leader").success());

    tree.start_kill().expect("start kill after reap");
    tree.kill().await.expect("kill after reap");
    drop(tree);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let survived = process_is_running(background);

    clean_up_group_of(leader);
    assert!(survived, "a reaped leader must not take its tree down");
}

#[tokio::test]
async fn a_detached_tree_keeps_running() {
    let mut tree = spawn_with_streams(["sleep-forever"], StdioConfig::Piped);
    let leader = tree.id().expect("leader pid");
    assert_eq!(read_pid_of_ready_line(tree.take_stdout()).await, leader);
    let mut stdin = tree.take_stdin().expect("piped stdin");

    tree.detach().expect("detach");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(process_is_running(leader), "detach ended the leader");

    stdin.write_all(b"end\n").await.expect("write");
    stdin.flush().await.expect("flush");
    assert!(stops(leader).await, "the probe ends after some input");
}

/// The line `READY:<pid>:<group>`.
async fn read_pid_of_ready_line(stdout: Option<ChildStdout>) -> u32 {
    let mut line = String::new();
    BufReader::new(stdout.expect("piped stdout"))
        .read_line(&mut line)
        .await
        .expect("read the line");
    line.split(':')
        .nth(1)
        .and_then(|pid| pid.parse().ok())
        .expect("the second field is a pid")
}

#[tokio::test]
async fn an_interrupted_wait_can_be_repeated() {
    let mut tree = spawn_with_streams(["sleep-forever"], StdioConfig::Piped);
    let mut stdin = tree.take_stdin().expect("piped stdin");
    for _ in 0..2 {
        tokio::time::timeout(Duration::from_millis(20), tree.wait())
            .await
            .expect_err("the probe still runs");
        assert_eq!(tree.try_wait().expect("try to wait"), None);
    }
    stdin.write_all(b"end\n").await.expect("write");
    stdin.flush().await.expect("flush");
    let status = tokio::time::timeout(LONG_TIMEOUT, tree.wait())
        .await
        .expect("timed out waiting for the probe")
        .expect("wait");
    assert!(status.success());
    assert_eq!(tree.try_wait().expect("try to wait"), Some(status));
}

#[tokio::test]
async fn capture_returns_output_status_and_byte_counts() {
    let args = ["print", "abcdef", "XYZ", "3"];

    let complete = capture_output(spawn_probe(args), LONG_TIMEOUT, 9, pending())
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

    let truncated = capture_output(spawn_probe(args), LONG_TIMEOUT, 4, pending())
        .await
        .expect("capture");
    assert_eq!(truncated.stdout.len() + truncated.stderr.len(), 4);
    assert_eq!(truncated.stdout_seen_bytes, 6);
    assert_eq!(truncated.stderr_seen_bytes, 3);
    assert!(truncated.truncated);
}

#[tokio::test]
async fn capture_kills_the_tree_on_timeout_and_keeps_earlier_output() {
    let tree = spawn_probe(["spawn-grandchild", PROBE]);
    let leader = tree.id().expect("leader pid");
    let captured = capture_output(tree, Duration::from_secs(2), 1024, pending())
        .await
        .expect("capture");

    assert_eq!(captured.end, CaptureEnd::TimedOut);
    let background = parse_pid(&String::from_utf8_lossy(&captured.stdout));
    assert!(stops(leader).await, "leader survived the timeout");
    assert!(stops(background).await, "descendant survived the timeout");
}

#[tokio::test]
async fn capture_kills_the_child_on_cancellation() {
    let tree = spawn_probe(["sleep-forever"]);
    let leader = tree.id().expect("leader pid");
    let captured = capture_output(tree, LONG_TIMEOUT, 1024, ready(()))
        .await
        .expect("capture");

    assert_eq!(captured.end, CaptureEnd::Cancelled);
    assert!(stops(leader).await, "leader survived the cancellation");
}

#[tokio::test]
async fn capture_reports_output_held_open_by_a_background_process() {
    let tree = spawn_probe(["leave-output-open", PROBE]);
    let leader = tree.id().expect("leader pid");
    let captured = capture_output(tree, LONG_TIMEOUT, 1024, pending())
        .await
        .expect("capture");
    let output = String::from_utf8_lossy(&captured.stdout);
    let background = output
        .lines()
        .find_map(|line| line.strip_prefix("HOLDER:"))
        .and_then(|pid| pid.parse().ok())
        .expect("the pid of the background process");
    let survived = process_is_running(background);
    clean_up_group_of(leader);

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
async fn revocation_kills_attached_trees_and_later_ones() {
    let children = RevocableChildren::new();
    let mut tree = spawn_probe(["spawn-grandchild", PROBE]);
    let background = read_pid(tree.take_stdout()).await;
    let slot: TreeSlot = Arc::new(Mutex::new(Some(tree)));
    children
        .attach_tree(Arc::clone(&slot))
        .await
        .expect("attach before the revocation");

    assert_eq!(children.revoke().await.expect("revoke").len(), 1);
    assert!(slot.lock().await.is_none());
    assert!(stops(background).await, "descendant survived");

    let late = spawn_probe(["sleep-forever"]);
    let late_pid = late.id().expect("child pid");
    let late: TreeSlot = Arc::new(Mutex::new(Some(late)));
    assert_eq!(children.attach_tree(late).await, Err(Revoked));
    assert!(stops(late_pid).await, "late child survived");
}
