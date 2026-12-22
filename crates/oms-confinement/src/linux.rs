//! Linux backend: Landlock, seccomp and resource limits, applied between `fork` and `execve`.

mod fd_hygiene;
mod landlock;
mod seccomp;
mod start;

use std::{ffi::OsString, io};

use self::start::{Confinement, prepare_start};
use crate::{
    applied::{
        AppliedConfinement, ConfinementBackend, ConfinementCapabilities, Guarantee,
        GuaranteeStatus, guarantees,
    },
    child::ConfinedChild,
    error::ConfinementError,
    policy::{ConfinementPolicy, StdioConfig},
    process_tree::{ProcessTree, Tree},
    rlimits,
};

/// Check for Landlock (ABI >= 1) and seccomp-BPF (`SECCOMP_RET_ERRNO` and
/// `SECCOMP_RET_KILL_PROCESS`).
pub(crate) fn probe() -> Result<ConfinementCapabilities, ConfinementError> {
    let abi_version = landlock::probe_abi_version()?;
    seccomp::probe_seccomp_support()?;
    Ok(ConfinementCapabilities {
        backend: ConfinementBackend::Landlock { abi_version },
        guarantees: guarantees(|_| GuaranteeStatus::Enforced),
    })
}

pub(crate) fn spawn(
    policy: &ConfinementPolicy,
    args: &[OsString],
    stdio: StdioConfig,
) -> Result<ConfinedChild, ConfinementError> {
    spawn_with_landlock_abi(policy, args, stdio, landlock::probe_abi_version()?)
}

/// Spawn a confined child with the Landlock rights of `landlock_abi`, which can be lower than what
/// the kernel supports. The seccomp filter covers what that version lacks.
fn spawn_with_landlock_abi(
    policy: &ConfinementPolicy,
    args: &[OsString],
    stdio: StdioConfig,
    landlock_abi: u32,
) -> Result<ConfinedChild, ConfinementError> {
    // 1. Verify kernel confinement primitives before spawning (fail closed).
    seccomp::probe_seccomp_support()?;
    let prepared_landlock = landlock::PreparedLandlock::prepare(policy, landlock_abi)?;
    let prepared_seccomp = seccomp::PreparedSeccomp::build(policy, landlock_abi)?;
    let prepared_rlimits = rlimits::PreparedRlimits::prepare(&policy.rlimits)?;

    let landlock_abi_version = prepared_landlock.abi_version();
    let canonical_exec_path = prepared_landlock.canonical_exec_path().to_path_buf();
    let leads_session = policy.allow_process_groups;

    // 2. Build tokio::process::Command with clean env, controlled CWD, and requested stdio.
    let (stdin_cfg, stdout_cfg, stderr_cfg) = stdio.into_triplet();
    let mut cmd = tokio::process::Command::new(&canonical_exec_path);
    // Programs such as busybox, and shells started as `sh`, act on the name they are run by.
    cmd.arg0(&policy.exec_path);
    cmd.args(args);
    cmd.stdin(stdin_cfg);
    cmd.stdout(stdout_cfg);
    cmd.stderr(stderr_cfg);

    // Clear all inherited environment variables and apply explicit allowlist only.
    cmd.env_clear();
    for (key, value) in &policy.allowed_env {
        cmd.env(key, value);
    }

    // Prevent leaking host CWD unless explicitly configured.
    match &policy.working_dir {
        Some(dir) => {
            cmd.current_dir(dir);
        }
        None => {
            cmd.current_dir("/");
        }
    }

    // 3. Let the child lock itself in between `fork` and `execve`.
    prepare_start(
        &mut cmd,
        Confinement {
            ruleset_fd: prepared_landlock.raw_fd(),
            allow_proc_self_status: prepared_landlock.allow_proc_self_status(),
            limits: prepared_rlimits,
            seccomp: prepared_seccomp,
            leads_session,
        },
    );

    // 4. Spawn child while `prepared_landlock` keeps the parent's `ruleset_fd` alive
    //    across `fork()` + `pre_exec` + `execve()`.
    let spawn_result = cmd.spawn();
    drop(prepared_landlock);

    let child = spawn_result.map_err(|source| ConfinementError::SpawnFailed { source })?;
    let pid = child.id().ok_or_else(|| ConfinementError::SpawnFailed {
        source: io::Error::other("spawned confined child did not report a PID"),
    })?;
    let tree = if leads_session {
        Tree::session(pid)
    } else {
        Tree::group(pid)
    };
    let applied = AppliedConfinement {
        authorization_domain_id: policy.authorization_domain_id.clone(),
        exec_path: canonical_exec_path,
        pid,
        allow_network: policy.allow_network,
        allow_subprocess: policy.allow_subprocess,
        backend: ConfinementBackend::Landlock {
            abi_version: landlock_abi_version,
        },
        guarantees: guarantees(|guarantee| policy_status(policy, guarantee)),
    };
    Ok(ConfinedChild::new(ProcessTree::new(child, tree), applied))
}

/// What the finished sandbox enforces. All of it was applied, or the child would not run.
///
/// The kernel sends the signal for the death of the host only to the program itself, not to the
/// processes that it started.
fn policy_status(policy: &ConfinementPolicy, guarantee: Guarantee) -> GuaranteeStatus {
    if !policy.requests(guarantee) {
        GuaranteeStatus::NotRequested
    } else if guarantee == Guarantee::DiesWithHost && policy.allow_subprocess {
        GuaranteeStatus::NotAvailable
    } else {
        GuaranteeStatus::Enforced
    }
}

#[cfg(test)]
mod tests {
    use std::{future::pending, time::Duration};

    use super::*;
    use crate::output_capture::{CaptureEnd, capture_output};

    /// Runs `script` as on a kernel with Landlock `landlock_abi`. Returns the output and the exit
    /// code, or `None` if this kernel has no Landlock.
    async fn run_shell(script: &str, landlock_abi: u32) -> Option<(String, Option<i32>)> {
        let abi = landlock::probe_abi_version().ok()?.min(landlock_abi);
        let policy = ConfinementPolicy::new("/bin/sh", "old-landlock").with_allow_subprocess(true);
        let child = spawn_with_landlock_abi(
            &policy,
            &["-c", script].map(OsString::from),
            StdioConfig::NullStdinPipedOutputs,
            abi,
        )
        .expect("spawn confined shell");
        let captured = capture_output(child, Duration::from_secs(30), 4096, pending())
            .await
            .expect("capture");
        let CaptureEnd::Exited { status, .. } = captured.end else {
            panic!("unexpected end {:?}", captured.end);
        };
        Some((
            String::from_utf8_lossy(&captured.stdout).into_owned(),
            status.code(),
        ))
    }

    #[tokio::test]
    async fn signals_do_not_leave_the_sandbox_without_landlock_scopes() {
        // Signal 0 only checks whether a signal could be sent.
        let script =
            "kill -0 $PPID && echo parent; kill -0 $$ && echo self; kill -0 0 && echo group";
        for abi in [1, 5] {
            if let Some((stdout, _)) = run_shell(script, abi).await {
                assert_eq!(stdout, "self\ngroup\n", "ABI {abi}");
            }
        }
    }

    #[test]
    fn descendants_can_outlive_the_host() {
        let policy = ConfinementPolicy::new("/bin/sh", "host-death");
        let status = |policy: &_| policy_status(policy, Guarantee::DiesWithHost);
        assert_eq!(status(&policy), GuaranteeStatus::Enforced);
        assert_eq!(
            status(&policy.with_allow_subprocess(true)),
            GuaranteeStatus::NotAvailable
        );
    }

    #[tokio::test]
    async fn a_shell_still_runs_with_the_filter_for_old_kernels() {
        let script = "sh_version=ok; (exit 3); echo $? $sh_version | { read -r line; echo \"$line\"; }; exit 7";
        if let Some(result) = run_shell(script, 1).await {
            assert_eq!(result, ("3 ok\n".to_owned(), Some(7)));
        }
    }
}
