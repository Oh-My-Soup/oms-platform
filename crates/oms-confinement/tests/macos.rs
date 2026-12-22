//! The macOS sandbox, tested with real processes: what it must deny, and what programs need.
//! Nothing is skipped, so a system that cannot enforce the sandbox fails these tests.
#![cfg(target_os = "macos")]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used,
    reason = "test code"
)]
#![expect(
    unsafe_code,
    reason = "calls libc pipe and kill to prepare descriptors and end a process"
)]

use std::{
    collections::HashMap,
    fs,
    future::pending,
    io,
    net::TcpListener,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{PermissionsExt, symlink},
            net::UnixListener,
        },
    },
    path::{Path, PathBuf},
    process::{self, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use oms_confinement::{
    CaptureEnd, ConfinedChild, ConfinementBackend, ConfinementError, ConfinementPolicy, Guarantee,
    GuaranteeStatus, ResourceLimits, StdioConfig, capture_output, probe_confinement_support,
    process_is_running, spawn_confined, spawn_confined_with_stdio,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::ChildStdout,
};

const TIMEOUT: Duration = Duration::from_secs(30);
const DENIED: &str = "ERR:PermissionDenied:1";
const EPERM: &str = "1";

/// A folder that is removed after the test. Its path has no links.
struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "oms-seatbelt-{}-{}",
            process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        fs::create_dir_all(&path).expect("create test folder");
        Self(fs::canonicalize(path).expect("resolve test folder"))
    }

    fn file(&self, name: &str, content: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, content).expect("write test file");
        path
    }
}

impl Drop for TestDir {
    #[expect(clippy::let_underscore_must_use, reason = "best effort cleanup")]
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn text(path: &Path) -> &str {
    path.to_str().expect("UTF-8 path")
}

fn probe_bin() -> PathBuf {
    fs::canonicalize(env!("CARGO_BIN_EXE_confinement_probe")).expect("resolve probe")
}

fn probe_policy() -> ConfinementPolicy {
    ConfinementPolicy::new(probe_bin(), "macos-tests")
}

/// A shell that can start system programs.
fn shell_policy() -> ConfinementPolicy {
    ConfinementPolicy::new("/bin/sh", "macos-tests")
        .with_executable_paths(["/bin", "/usr/bin"].map(PathBuf::from))
        .with_allow_subprocess(true)
        .with_allow_standard_devices(true)
        .with_env("PATH", "/usr/bin:/bin")
}

struct Finished {
    stdout: String,
    stderr: String,
    code: Option<i32>,
}

async fn run(policy: &ConfinementPolicy, args: &[&str]) -> Finished {
    let child = spawn_confined_with_stdio(policy, args, StdioConfig::NullStdinPipedOutputs)
        .expect("spawn in the sandbox");
    let captured = capture_output(child, TIMEOUT, 64 * 1024, pending())
        .await
        .expect("capture");
    let CaptureEnd::Exited { status, .. } = captured.end else {
        panic!("{args:?} did not end: {:?}", captured.end);
    };
    Finished {
        stdout: String::from_utf8_lossy(&captured.stdout).trim().to_owned(),
        stderr: String::from_utf8_lossy(&captured.stderr).into_owned(),
        code: status.code(),
    }
}

/// Runs the probe, which must end normally, and returns its output.
async fn probe(policy: &ConfinementPolicy, args: &[&str]) -> String {
    let finished = run(policy, args).await;
    assert_eq!(finished.code, Some(0), "{args:?}: {}", finished.stderr);
    finished.stdout
}

fn fields(stdout: &str) -> HashMap<&str, &str> {
    stdout
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect()
}

/// Reads one line and returns the number in its field `index`.
async fn read_pid(stdout: Option<ChildStdout>, index: usize) -> u32 {
    let mut line = String::new();
    tokio::time::timeout(
        TIMEOUT,
        BufReader::new(stdout.expect("piped stdout")).read_line(&mut line),
    )
    .await
    .expect("a line in time")
    .expect("read a line");
    line.trim()
        .split(':')
        .nth(index)
        .and_then(|field| field.parse().ok())
        .unwrap_or_else(|| panic!("no process ID in {line:?}"))
}

async fn assert_stops(pid: u32) {
    let stopped = async {
        while process_is_running(pid) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(TIMEOUT, stopped)
        .await
        .unwrap_or_else(|_| panic!("process {pid} is still running"));
}

#[test]
fn the_report_names_the_missing_memory_limit() {
    let capabilities = probe_confinement_support().expect("Seatbelt must work here");
    assert_eq!(capabilities.backend, ConfinementBackend::Seatbelt);
    for (guarantee, status) in capabilities.guarantees {
        let expected = if guarantee == Guarantee::MemoryLimit {
            GuaranteeStatus::NotAvailable
        } else {
            GuaranteeStatus::Enforced
        };
        assert_eq!(status, expected, "{guarantee:?}");
    }
}

#[tokio::test]
async fn only_granted_files_can_be_read() {
    let granted = TestDir::new();
    let hidden = TestDir::new();
    let file = granted.file("file", "content");
    let secret = hidden.file("secret", "secret");
    let link = granted.0.join("link");
    symlink(&secret, &link).unwrap();
    let policy = probe_policy().with_read_only_path(&granted.0);

    assert_eq!(probe(&policy, &["read", text(&file)]).await, "OK:content");
    for path in [
        text(&secret),
        text(&link),
        "/private/etc/passwd",
        "/private/etc/hosts",
    ] {
        assert_eq!(probe(&policy, &["read", path]).await, DENIED, "{path}");
    }

    // The folder behind a link is granted, and a name with characters of the profile language.
    let odd = granted.0.join("a \"b\") (allow default) ;=\\");
    fs::create_dir(&odd).unwrap();
    fs::write(odd.join("file"), "odd").unwrap();
    let alias = hidden.0.join("alias");
    symlink(&odd, &alias).unwrap();
    let policy = probe_policy().with_read_only_path(&alias);
    assert_eq!(
        probe(&policy, &["read", text(&alias.join("file"))]).await,
        "OK:odd"
    );
    assert_eq!(probe(&policy, &["read", text(&file)]).await, DENIED);
}

#[tokio::test]
async fn only_write_paths_can_be_changed() {
    let readable = TestDir::new();
    let writable = TestDir::new();
    let file = readable.file("file", "content");
    let policy = probe_policy()
        .with_read_only_path(&readable.0)
        .with_read_write_path(&writable.0);

    let new = writable.0.join("new");
    assert_eq!(probe(&policy, &["write", text(&new), "text"]).await, "OK");
    assert_eq!(fs::read_to_string(&new).unwrap(), "text");
    for path in [file.clone(), readable.0.join("new")] {
        assert_eq!(probe(&policy, &["write", text(&path)]).await, DENIED);
    }
    assert_eq!(fs::read_to_string(&file).unwrap(), "content");
    assert!(!readable.0.join("new").exists());

    let folder = writable.0.join("folder");
    fs::create_dir(&folder).unwrap();
    assert_eq!(
        probe(&policy, &["remove-dir", text(&folder)]).await,
        "REMOVE=0"
    );
    let empty = TestDir::new();
    let policy = probe_policy().with_read_write_path(&empty.0);
    assert_eq!(
        probe(&policy, &["remove-dir", text(&empty.0)]).await,
        "REMOVE=1"
    );
}

#[tokio::test]
async fn metadata_changes_need_a_write_path() {
    let dir = TestDir::new();
    let file = dir.file("file", "content");
    let args = ["change-metadata", text(&file)];
    let read_only = probe_policy().with_read_only_path(&dir.0);
    assert_eq!(
        probe(&read_only, &args).await,
        "CHMOD=1\nCHOWN=1\nFCHMOD=1\nUTIME=1"
    );
    let writing = probe_policy().with_read_write_path(&dir.0);
    assert_eq!(
        probe(&writing, &args).await,
        "CHMOD=0\nCHOWN=0\nFCHMOD=0\nUTIME=0"
    );

    // Unlike on Linux, a write path does not allow changes elsewhere.
    let elsewhere = TestDir::new();
    let policy = read_only.with_read_write_path(&elsewhere.0);
    assert_eq!(
        probe(&policy, &args).await,
        "CHMOD=1\nCHOWN=1\nFCHMOD=1\nUTIME=1"
    );
}

#[tokio::test]
async fn links_and_clones_give_no_access_to_other_files() {
    let hidden = TestDir::new();
    let readable = TestDir::new();
    let writable = TestDir::new();
    let secret = hidden.file("secret", "secret");
    let input = readable.file("input", "input");
    let own = writable.file("own", "own");
    let policy = probe_policy()
        .with_read_only_path(&readable.0)
        .with_read_write_path(&writable.0);
    let target = |name: &str| writable.0.join(name);

    for (command, source, name, expected) in [
        ("hard-link", &secret, "secret-link", "LINK=1"),
        ("hard-link", &input, "input-link", "LINK=1"),
        ("hard-link", &own, "own-link", "LINK=0"),
        ("clone-file", &secret, "secret-clone", "CLONE=1"),
        ("clone-file", &input, "input-clone", "CLONE=0"),
        ("clone-file", &own, "own-clone", "CLONE=0"),
    ] {
        let target = target(name);
        assert_eq!(
            probe(&policy, &[command, text(source), text(&target)]).await,
            expected,
            "{name}"
        );
        assert_eq!(target.exists(), expected.ends_with('0'), "{name}");
    }

    let fifo = target("fifo");
    let args = ["make-fifo", text(&fifo)];
    assert_eq!(probe(&policy, &args).await, "FIFO=1");
    let policy = policy.with_allow_subprocess(true);
    assert_eq!(probe(&policy, &args).await, "FIFO=0");
}

#[tokio::test]
async fn the_network_needs_the_permission() {
    let dir = TestDir::new();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = tcp.local_addr().unwrap().to_string();
    let socket = dir.0.join("socket");
    let _listener = UnixListener::bind(&socket).unwrap();
    let new_socket = dir.0.join("new");
    let connect = ["tcp-connect", address.as_str()];
    let bind = ["udp-bind", "127.0.0.1:0"];
    let connect_local = ["unix-connect", text(&socket)];
    let bind_local = ["unix-bind", text(&new_socket)];

    let denied = probe_policy().with_read_write_path(&dir.0);
    for args in [connect, bind, connect_local, bind_local] {
        assert_eq!(probe(&denied, &args).await, DENIED, "{args:?}");
    }

    let internet = denied
        .with_allow_network(true)
        .with_allow_unix_sockets(false);
    for (args, expected) in [
        (connect, "OK"),
        (bind, "OK"),
        (connect_local, DENIED),
        (bind_local, DENIED),
    ] {
        assert_eq!(probe(&internet, &args).await, expected, "{args:?}");
    }

    let everything = internet.with_allow_unix_sockets(true);
    assert_eq!(probe(&everything, &connect_local).await, "OK");
    // As on Linux, no permission lets a program create a socket file.
    assert_eq!(probe(&everything, &bind_local).await, DENIED);
}

#[tokio::test]
async fn processes_need_the_permission() {
    let exe = probe_bin();
    let denied = probe_policy();
    assert_eq!(probe(&denied, &["fork"]).await, DENIED);
    assert_eq!(
        probe(&denied, &["spawn-cmd", "/usr/bin/true"]).await,
        DENIED
    );
    // Replacing the program could change the group without a new process.
    assert_eq!(
        probe(&denied, &["replace-in-new-session", text(&exe)]).await,
        "REPLACE=1"
    );

    let allowed = probe_policy().with_allow_subprocess(true);
    assert_eq!(probe(&allowed, &["fork"]).await, "OK");
    // Only granted programs run.
    assert_eq!(
        probe(&allowed, &["spawn-cmd", "/usr/bin/true"]).await,
        DENIED
    );
    let allowed = allowed.with_executable_paths([PathBuf::from("/usr/bin/true")]);
    assert_eq!(
        probe(&allowed, &["spawn-cmd", "/usr/bin/true"]).await,
        "OK:0"
    );
}

#[tokio::test]
async fn a_process_stays_in_its_group() {
    let groups = probe_policy()
        .with_allow_subprocess(true)
        .with_allow_process_groups(true);
    for (policy, group) in [(probe_policy(), EPERM), (groups, "0")] {
        let stdout = probe(&policy, &["leave-group"]).await;
        let fields = fields(&stdout);
        assert_eq!(fields["PTRACE"], EPERM);
        assert_eq!(fields["SETPGID"], group);
        assert_eq!(fields["SETSID"], EPERM);
    }
}

#[tokio::test]
async fn other_processes_cannot_be_reached() {
    let mut outside = Command::new("/bin/sleep").arg("300").spawn().unwrap();
    let mut other = spawn_confined(&probe_policy(), ["sleep-forever"]).unwrap();
    let other_pid = read_pid(other.take_stdout(), 1).await;
    for pid in [outside.id(), process::id(), other_pid] {
        for policy in [probe_policy(), probe_policy().with_allow_subprocess(true)] {
            assert_eq!(
                probe(&policy, &["inspect-process", &pid.to_string()]).await,
                "SIGNAL=1\nSTATE=DENIED\nARGUMENTS=DENIED"
            );
        }
    }
    outside.kill().unwrap();
    outside.wait().unwrap();

    // A shell can signal the processes that it started.
    let script = "sleep 300 & kill $!; wait $!; echo $?; kill -0 $PPID 2>/dev/null || echo no";
    let finished = run(&shell_policy(), &["-c", script]).await;
    assert_eq!(finished.stdout, "143\nno", "{}", finished.stderr);
}

#[tokio::test]
async fn services_outside_the_sandbox_cannot_be_reached() {
    for (service, reachable) in [
        ("com.apple.system.opendirectoryd.libinfo", true),
        ("com.apple.bsd.dirhelper", false),
        ("com.apple.SecurityServer", false),
        ("com.apple.cfprefsd.daemon", false),
        ("com.apple.logd", false),
    ] {
        let args = ["look-up-service", service];
        let outside = Command::new(probe_bin()).args(args).output().unwrap();
        assert_eq!(outside.stdout, b"SERVICE=0\n", "{service} must exist");
        let found = probe(&probe_policy(), &args).await == "SERVICE=0";
        assert_eq!(found, reachable, "{service}");
    }

    // Programs that start others through launchd or LaunchServices, and setuid programs.
    let dir = TestDir::new();
    let marker = dir.0.join("marker");
    let label = format!("oms-seatbelt-test-{}", process::id());
    let submit = format!(
        "/bin/launchctl submit -l {label} -- /usr/bin/touch '{}'",
        marker.display()
    );
    run(&shell_policy(), &["-c", &submit]).await;
    for command in [
        "/usr/bin/open -g -a TextEdit",
        "/usr/bin/osascript -e 'tell application \"Finder\" to get name'",
        "/bin/ps",
        "/usr/bin/sudo -n true",
    ] {
        let finished = run(&shell_policy(), &["-c", command]).await;
        assert_ne!(finished.code, Some(0), "{command}: {}", finished.stdout);
    }
    let listed = Command::new("/bin/launchctl")
        .args(["list", &label])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!listed.success(), "a job was submitted");
    assert!(!marker.exists());
}

#[tokio::test]
async fn a_plain_program_works_without_grants() {
    assert_eq!(
        probe(&probe_policy(), &["plain-program"]).await,
        "USER=true\nRANDOM=0\nPROCESSORS=0\nSOCKETPAIR=0\nCWD=0\nEXE=0"
    );

    let mut child = spawn_confined(&probe_policy(), ["tokio-check"]).unwrap();
    let applied = child.applied_confinement();
    assert_eq!(applied.backend, ConfinementBackend::Seatbelt);
    assert!(applied.is_enforced(Guarantee::FileAccess));
    assert_eq!(
        applied.guarantees[&Guarantee::MemoryLimit],
        GuaranteeStatus::NotAvailable
    );
    let mut stdin = child.take_stdin().unwrap();
    stdin.write_all(b"ping\n").await.unwrap();
    drop(stdin);
    let captured = capture_output(child, TIMEOUT, 4096, pending())
        .await
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&captured.stdout),
        "TOKIO_OK:42:ping\n",
        "{}",
        String::from_utf8_lossy(&captured.stderr)
    );
}

#[tokio::test]
async fn environment_descriptors_and_limits_are_set() {
    let mut descriptors = [0; 2];
    // SAFETY: `descriptors` is a live, writable array of the two integers that pipe fills in.
    assert_eq!(unsafe { libc::pipe(descriptors.as_mut_ptr()) }, 0);
    // SAFETY: pipe succeeded, so both are new open descriptors without another owner.
    let [reader, _writer] = descriptors.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });

    let policy = probe_policy().with_env("ALLOWED_TEST_VAR", "given");
    // Cargo sets this variable for tests.
    let stdout = probe(
        &policy,
        &[
            "inspect-env-fd",
            "CARGO_MANIFEST_DIR",
            &reader.as_raw_fd().to_string(),
        ],
    )
    .await;
    let fields = fields(&stdout);
    for (name, value) in [
        ("SECRET_ENV", "ABSENT"),
        ("ALLOWED_ENV", "PRESENT:given"),
        ("EXTRA_FD", "CLOSED:9"),
        ("CWD", "/"),
        ("RLIMIT_CORE", "0:0"),
        ("RLIMIT_NOFILE", "64:64"),
    ] {
        assert_eq!(fields.get(name), Some(&value), "{stdout}");
    }

    // The loop ends through the limit, with SIGXCPU or SIGKILL.
    let limited = shell_policy().with_rlimits(ResourceLimits {
        max_cpu_seconds: Some(1),
        ..ResourceLimits::default()
    });
    assert_eq!(
        run(&limited, &["-c", "while :; do :; done"]).await.code,
        None
    );

    let dir = TestDir::new();
    let small = probe_policy()
        .with_read_write_path(&dir.0)
        .with_rlimits(ResourceLimits::read_write_default(4));
    let file = dir.0.join("large");
    let finished = run(&small, &["write", text(&file), "more than four bytes"]).await;
    assert_ne!(finished.stdout, "OK");
    assert!(fs::metadata(&file).unwrap().len() <= 4);
}

#[tokio::test]
async fn a_shell_runs_scripts_from_executable_paths_only() {
    let dir = TestDir::new();
    let tool = dir.file("tool", "#!/bin/sh\necho ran\n");
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    let script = format!(
        "'{}'; echo changed 2>/dev/null >'{}' || echo refused",
        tool.display(),
        dir.0.join("new").display()
    );
    let args = ["-c", script.as_str()];
    let policy = ConfinementPolicy::new("/bin/sh", "macos-tests")
        .with_allow_subprocess(true)
        .with_allow_standard_devices(true);

    let executable = policy.clone().with_executable_paths([dir.0.clone()]);
    let finished = run(&executable, &args).await;
    assert_eq!(finished.stdout, "ran\nrefused", "{}", finished.stderr);
    let readable = policy.with_read_only_path(&dir.0);
    assert_eq!(run(&readable, &args).await.stdout, "refused");
}

#[tokio::test]
async fn standard_devices_need_the_permission() {
    let args = ["-c", "echo x >/dev/null && echo written"];
    let policy = ConfinementPolicy::new("/bin/sh", "macos-tests");
    let allowed = policy.clone().with_allow_standard_devices(true);
    let finished = run(&allowed, &args).await;
    assert_eq!(finished.stdout, "written", "{}", finished.stderr);
    assert_ne!(run(&policy, &args).await.code, Some(0));
}

/// Starts a process that leaves the group with a flag of `posix_spawn`. The first process ends.
async fn child_with_detached_process() -> (ConfinedChild, u32) {
    let exe = probe_bin();
    let policy = probe_policy().with_allow_subprocess(true);
    let mut child = spawn_confined_with_stdio(
        &policy,
        ["spawn-in-new-session", text(&exe)],
        StdioConfig::NullStdinPipedOutputs,
    )
    .unwrap();
    let detached = read_pid(child.take_stdout(), 1).await;
    assert!(child.wait().await.unwrap().success());
    assert!(process_is_running(detached));
    (child, detached)
}

#[tokio::test]
async fn processes_outside_the_group_are_killed_with_the_sandbox() {
    let (mut killed, first) = child_with_detached_process().await;
    let (dropped, second) = child_with_detached_process().await;

    killed.kill_tree().await.unwrap();
    assert_stops(first).await;
    assert!(process_is_running(second), "another sandbox was killed");
    drop(dropped);
    assert_stops(second).await;
}

#[tokio::test]
async fn jobs_of_a_shell_with_their_own_groups_are_killed_with_it() {
    let policy = shell_policy().with_allow_process_groups(true);
    // Job control gives the background job a group of its own. The shell waits for its input.
    let script = "set -m; sleep 300 >/dev/null & echo $!; read -r line";
    let mut shell = spawn_confined(&policy, ["-c", script]).unwrap();
    let job = read_pid(shell.take_stdout(), 0).await;
    drop(shell.take_stdin());
    shell.wait().await.unwrap();
    assert!(process_is_running(job));
    shell.kill_tree().await.unwrap();
    assert_stops(job).await;
}

/// The job gets a new identity in the kernel when its shell replaces itself with `sleep`. The kill
/// comes at about that moment.
#[tokio::test]
async fn jobs_that_just_start_their_program_are_killed() {
    let policy = shell_policy().with_allow_process_groups(true);
    let script = "set -m; sleep 300 >/dev/null & echo $!; read -r line";
    let mut jobs = Vec::new();
    for _ in 0..100 {
        let mut shell = spawn_confined(&policy, ["-c", script]).unwrap();
        jobs.push(read_pid(shell.take_stdout(), 0).await);
        shell.kill_tree().await.unwrap();
    }
    for job in jobs {
        assert_stops(job).await;
    }
}

#[tokio::test]
async fn kill_and_drop_end_the_whole_group() {
    let exe = probe_bin();
    let policy = probe_policy().with_allow_subprocess(true);
    for kill_first in [true, false] {
        let mut running = spawn_confined(&policy, ["spawn-grandchild", text(&exe)]).unwrap();
        let leader = running.id().unwrap();
        let grandchild = read_pid(running.take_stdout(), 3).await;
        let mut ended = spawn_confined(&policy, ["spawn-orphan-grandchild", text(&exe)]).unwrap();
        let orphan = read_pid(ended.take_stdout(), 3).await;
        assert!(ended.wait().await.unwrap().success());
        assert!(process_is_running(grandchild) && process_is_running(orphan));

        if kill_first {
            let status = running.kill_tree().await.unwrap();
            assert_eq!(running.kill_tree().await.unwrap(), status);
            ended.kill_tree().await.unwrap();
        } else {
            drop((running, ended));
        }
        for pid in [leader, grandchild, orphan] {
            assert_stops(pid).await;
        }
    }
}

#[tokio::test]
async fn the_sandbox_cannot_stop_the_watcher_and_ends_when_its_host_is_killed() {
    let exe = probe_bin();
    let mut host = Command::new(&exe)
        .args(["hold-confined", text(&exe)])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    io::BufRead::read_line(
        &mut io::BufReader::new(host.stdout.take().unwrap()),
        &mut line,
    )
    .unwrap();
    let (confined, results) = line
        .trim()
        .strip_prefix("CONFINED:")
        .and_then(|line| line.split_once(':'))
        .unwrap();
    // The signal to the group reaches the program itself, so it is no error.
    assert_eq!(results, "GROUP=0 STOP=1 KILL=1");
    let confined: u32 = confined.parse().unwrap();
    assert!(process_is_running(confined));

    // This is SIGKILL, so the host cannot clean up.
    host.kill().unwrap();
    host.wait().unwrap();
    assert_stops(confined).await;
}

#[tokio::test]
async fn the_report_tells_which_programs_can_outlive_the_host() {
    for (policy, status) in [
        (probe_policy(), GuaranteeStatus::Enforced),
        (
            probe_policy().with_allow_subprocess(true),
            GuaranteeStatus::NotAvailable,
        ),
        (
            probe_policy().with_allow_process_groups(true),
            GuaranteeStatus::NotAvailable,
        ),
    ] {
        let child = spawn_confined(&policy, ["sleep-forever"]).unwrap();
        let guarantees = &child.applied_confinement().guarantees;
        assert_eq!(guarantees[&Guarantee::DiesWithHost], status);
    }
}

#[test]
fn invalid_policies_are_refused() {
    let dir = TestDir::new();
    let not_executable = dir.file("file", "");
    for program in [Path::new("/nonexistent/program"), &not_executable, &dir.0] {
        assert!(matches!(
            spawn_confined(&ConfinementPolicy::new(program, "macos-tests"), [""; 0]),
            Err(ConfinementError::InvalidExecPath { .. })
        ));
    }
    let missing = probe_policy().with_read_only_path(dir.0.join("missing"));
    assert!(matches!(
        spawn_confined(&missing, [""; 0]),
        Err(ConfinementError::SetupFailed { .. })
    ));
    let device = probe_policy().with_read_only_path("/dev/null");
    assert!(matches!(
        spawn_confined(&device, [""; 0]),
        Err(ConfinementError::InvalidPolicy { .. })
    ));
}
