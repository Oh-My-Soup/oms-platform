//! The Windows sandbox. On Windows every test must pass. Under Wine each one only checks that a
//! sandbox is refused.
#![cfg(windows)]
#![allow(clippy::expect_used, reason = "test code")]
#![expect(unsafe_code, reason = "makes a handle inheritable")]

#[path = "support/wine.rs"]
mod wine;

use std::{
    env,
    fs::{self, File},
    net::TcpListener,
    os::windows::io::AsRawHandle,
    path::PathBuf,
    process,
    time::Duration,
};

use oms_confinement::{
    ConfinementBackend, ConfinementError, ConfinementPolicy, Guarantee, GuaranteeStatus,
    ResourceLimits, StdioConfig, probe_confinement_support, spawn_confined,
    spawn_confined_with_stdio,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};

const PROBE: &str = env!("CARGO_BIN_EXE_confinement_probe");
const TIMEOUT: Duration = Duration::from_secs(60);

fn policy(domain: &str) -> ConfinementPolicy {
    ConfinementPolicy::new(PROBE, domain)
}

/// Run the probe to its end. Returns what it printed and whether it succeeded.
async fn run(policy: &ConfinementPolicy, args: &[&str]) -> (String, bool) {
    let mut child = spawn_confined_with_stdio(policy, args, StdioConfig::NullStdinPipedOutputs)
        .expect("spawn confined probe");
    let mut stdout = child.take_stdout().expect("piped stdout");
    let mut stderr = child.take_stderr().expect("piped stderr");
    let (mut output, mut errors) = (String::new(), String::new());
    let status = tokio::time::timeout(TIMEOUT, async {
        stdout.read_to_string(&mut output).await.expect("read");
        stderr.read_to_string(&mut errors).await.expect("read");
        child.wait().await.expect("wait")
    })
    .await
    .expect("timed out waiting for the probe");
    if !status.success() {
        output = format!("{output} {status} {errors}");
    }
    (output.trim().to_owned(), status.success())
}

async fn output(policy: &ConfinementPolicy, args: &[&str]) -> String {
    let (output, success) = run(policy, args).await;
    assert!(success, "{args:?}: {output}");
    output
}

/// A file with a secret in the folder for temporary files, removed at the end.
struct SecretFile(PathBuf);

impl SecretFile {
    fn new(name: &str) -> Self {
        let path = env::temp_dir().join(format!("oms-secret-{name}-{}", process::id()));
        fs::write(&path, "secret").expect("write the secret");
        Self(path)
    }

    fn path(&self) -> &str {
        self.0.to_str().expect("UTF-8 path")
    }
}

impl Drop for SecretFile {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a leftover file does not matter"
        )]
        let _ = fs::remove_file(&self.0);
    }
}

#[test]
fn the_sandbox_is_available() {
    if wine::has_no_sandbox() {
        spawn_confined(&policy("wine"), ["print", "a", "b", "0"]).expect_err("must be refused");
        return;
    }
    let found = probe_confinement_support().expect("Windows must have a sandbox");
    assert_eq!(found.backend, ConfinementBackend::AppContainer);
    for (guarantee, status) in found.guarantees {
        let expected = match guarantee {
            Guarantee::KernelInterfacesReduced
            | Guarantee::FileSizeLimit
            | Guarantee::OpenFilesLimit => GuaranteeStatus::NotAvailable,
            _ => GuaranteeStatus::Enforced,
        };
        assert_eq!(status, expected, "{guarantee:?}");
    }
}

#[tokio::test]
async fn files_of_the_user_are_out_of_reach() {
    if wine::has_no_sandbox() {
        return;
    }
    let policy = policy("files");
    let secret = SecretFile::new("files");
    assert_eq!(
        output(&policy, &["read", secret.path()]).await,
        "ERR:PermissionDenied:5"
    );
    assert_eq!(
        output(&policy, &["write", secret.path(), "changed"]).await,
        "ERR:PermissionDenied:5"
    );
    assert_eq!(fs::read_to_string(&secret.0).expect("read"), "secret");
    let new_file = format!("{}-new", secret.path());
    assert_eq!(
        output(&policy, &["write", &new_file]).await,
        "ERR:PermissionDenied:5"
    );
    // The program can use the folder of its container.
    assert_eq!(output(&policy, &["write-own-folder"]).await, "OK");
}

#[tokio::test]
async fn the_network_is_out_of_reach() {
    if wine::has_no_sandbox() {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").expect("listen");
    let address = listener.local_addr().expect("address").to_string();
    let open = process::Command::new(PROBE)
        .args(["tcp-connect", &address])
        .output()
        .expect("run the probe without a sandbox");
    assert_eq!(String::from_utf8_lossy(&open.stdout).trim(), "OK");

    // Windows may already refuse to load the socket library, which ends the probe.
    let (result, success) = run(&policy("network"), &["tcp-connect", &address]).await;
    assert!(!success || result.starts_with("ERR:"), "{result}");
}

#[tokio::test]
async fn other_processes_are_out_of_reach() {
    if wine::has_no_sandbox() {
        return;
    }
    let own_pid = process::id().to_string();
    assert_eq!(
        output(&policy("processes"), &["open-process", &own_pid]).await,
        "ERR:PermissionDenied:5"
    );
}

#[tokio::test]
async fn child_processes_need_the_policy_switch() {
    if wine::has_no_sandbox() {
        return;
    }
    let args = ["spawn-cmd", r"C:\Windows\System32\whoami.exe"];
    let result = output(&policy("subprocess"), &args).await;
    assert!(result.starts_with("ERR:"), "{result}");

    let allowed = policy("subprocess-allowed").with_allow_subprocess(true);
    let result = output(&allowed, &args).await;
    assert!(result.contains("OK:"), "{result}");
}

#[tokio::test]
async fn environment_and_working_directory_are_clean() {
    if wine::has_no_sandbox() {
        return;
    }
    // Every program has this variable, and the sandbox does not pass it on.
    assert!(env::var_os("PATH").is_some());
    let policy = policy("environment").with_env("ALLOWED_TEST_VAR", "permitted");
    let result = output(&policy, &["inspect-env-fd", "PATH"]).await;
    let system_root = env::var("SystemRoot").expect("SystemRoot");
    let lines: Vec<&str> = result.lines().collect();
    assert!(lines.contains(&"SECRET_ENV=ABSENT"), "{result}");
    assert!(lines.contains(&"ALLOWED_ENV=PRESENT:permitted"), "{result}");
    assert!(
        result
            .to_lowercase()
            .contains(&format!("cwd={}", system_root.to_lowercase())),
        "{result}"
    );
}

#[tokio::test]
async fn handles_are_not_inherited() {
    if wine::has_no_sandbox() {
        return;
    }
    let secret = SecretFile::new("handles");
    let file = File::open(&secret.0).expect("open the secret");
    let handle = file.as_raw_handle();
    // SAFETY: the handle is open, because `file` owns it.
    let status = unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
    assert_ne!(status, 0);
    let number = handle.addr().to_string();
    let inherited = process::Command::new(PROBE)
        .args(["read-handle", &number])
        .output()
        .expect("run the probe without a sandbox");
    assert_eq!(
        String::from_utf8_lossy(&inherited.stdout).trim(),
        "OK:secret"
    );

    // Windows ends a program in a container that uses a handle it does not have. The number can
    // also belong to another handle of the probe.
    let (result, success) = run(&policy("handles"), &["read-handle", &number]).await;
    assert!(!result.contains("secret"), "{result}");
    assert!(success || result.contains("0xc0000008"), "{result}");
}

#[tokio::test]
async fn memory_and_processor_time_are_limited() {
    if wine::has_no_sandbox() {
        return;
    }
    let policy = policy("limits").with_rlimits(ResourceLimits {
        max_cpu_seconds: Some(1),
        ..ResourceLimits::default()
    });
    let megabyte = 1024 * 1024;
    let little = megabyte.to_string();
    assert_eq!(output(&policy, &["commit-memory", &little]).await, "OK");
    let too_much = (1024 * megabyte).to_string();
    let result = output(&policy, &["commit-memory", &too_much]).await;
    assert!(result.starts_with("ERR:"), "{result}");

    let (_, success) = run(&policy, &["spin"]).await;
    assert!(!success, "an endless loop must be ended");
}

#[tokio::test]
async fn a_tokio_program_works() {
    if wine::has_no_sandbox() {
        return;
    }
    let mut child = spawn_confined(&policy("tokio"), ["tokio-check"]).expect("spawn tokio-check");
    let applied = child.applied_confinement();
    assert!(applied.is_enforced(Guarantee::FileAccess));
    assert!(applied.is_enforced(Guarantee::NetworkDenied));
    assert_eq!(
        applied.guarantees.get(&Guarantee::CpuTimeLimit),
        Some(&GuaranteeStatus::NotRequested)
    );

    let mut stdin = child.take_stdin().expect("piped stdin");
    stdin.write_all(b"rpc-frame-ping\n").await.expect("write");
    stdin.shutdown().await.expect("close stdin");
    let (mut output, mut errors) = (String::new(), String::new());
    let (mut stdout, mut stderr) = (
        child.take_stdout().expect("piped stdout"),
        child.take_stderr().expect("piped stderr"),
    );
    stdout.read_to_string(&mut output).await.expect("read");
    stderr.read_to_string(&mut errors).await.expect("read");
    let status = child.wait().await.expect("wait");
    assert!(status.success(), "{status}: {errors}");
    assert_eq!(output.trim(), "TOKIO_OK:42:rpc-frame-ping");
}

#[test]
fn what_cannot_be_enforced_is_refused() {
    let dir = env::temp_dir();
    let policies = [
        policy("refused").with_read_only_path(&dir),
        policy("refused").with_executable_paths([dir.clone()]),
        policy("refused").with_read_write_path(&dir),
        policy("refused").with_working_dir(&dir),
        policy("refused").with_include_system_libs(false),
    ];
    for policy in policies {
        let refused = spawn_confined(&policy, ["print", "a", "b", "0"]);
        assert!(
            matches!(refused, Err(ConfinementError::UnsupportedPolicy { .. })),
            "{refused:?}"
        );
    }
}

#[test]
fn scripts_cannot_run() {
    let script = env::temp_dir().join(format!("oms-script-{}.cmd", process::id()));
    fs::write(&script, "exit 0").expect("write the script");
    let refused = spawn_confined(&ConfinementPolicy::new(&script, "script"), [""; 0]);
    fs::remove_file(&script).expect("remove the script");
    assert!(
        matches!(refused, Err(ConfinementError::InvalidExecPath { .. })),
        "{refused:?}"
    );
}
