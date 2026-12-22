//! Start of a confined child process.

use std::ffi::OsStr;
#[cfg(target_os = "linux")]
use std::io;

use crate::{
    child::ConfinedChild,
    error::ConfinementError,
    policy::{ConfinementPolicy, StdioConfig},
};
#[cfg(target_os = "linux")]
use crate::{
    fd_hygiene, landlock, policy::AppliedConfinement, process_group::ProcessGroupChild, rlimits,
    seccomp,
};

/// Spawn a confined child process with piped `stdin`, `stdout`, and `stderr`.
///
/// Convenience wrapper around [`spawn_confined_with_stdio`] using [`StdioConfig::Piped`],
/// suitable for driving `oms-wire` Protobuf RPC over stdio from `oms-runtime` and `oms-store`.
///
/// # Note on `PR_SET_PDEATHSIG`
/// On Linux, `PR_SET_PDEATHSIG(SIGKILL)` fires when the spawning *OS thread* exits.
/// Call `spawn_confined` from a long-lived thread (e.g. a Tokio worker thread or main thread)
/// rather than a short-lived thread that terminates while the child is expected to keep running.
pub fn spawn_confined<I, S>(
    policy: &ConfinementPolicy,
    args: I,
) -> Result<ConfinedChild, ConfinementError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    spawn_confined_with_stdio(policy, args, StdioConfig::Piped)
}

/// Spawn a confined child process with explicit [`StdioConfig`].
///
/// Fail-closed: validates `policy`, verifies Landlock and seccomp kernel support,
/// constructs all Landlock rules / seccomp BPF instructions / clamped rlimits prior
/// to `fork()`, and enforces all restrictions atomically inside `pre_exec` before `execve()`.
pub fn spawn_confined_with_stdio<I, S>(
    policy: &ConfinementPolicy,
    args: I,
    stdio: StdioConfig,
) -> Result<ConfinedChild, ConfinementError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (policy, args, stdio);
        return Err(ConfinementError::UnsupportedPlatform {
            platform: std::env::consts::OS,
        });
    }

    #[cfg(target_os = "linux")]
    {
        policy.validate()?;

        // 1. Verify kernel confinement primitives before spawning (fail closed).
        seccomp::probe_seccomp_support()?;
        let prepared_landlock = landlock::PreparedLandlock::prepare(policy)?;
        let prepared_seccomp =
            seccomp::PreparedSeccomp::build(policy.allow_network, policy.allow_subprocess)?;
        let prepared_rlimits = rlimits::PreparedRlimits::prepare(&policy.rlimits)?;

        let ruleset_fd = prepared_landlock.raw_fd();
        let landlock_abi_version = prepared_landlock.abi_version();
        let allow_proc_self_status = prepared_landlock.allow_proc_self_status();
        let canonical_exec_path = prepared_landlock.canonical_exec_path().to_path_buf();
        let fallback_max_fd = prepared_rlimits.parent_nofile_fallback_cap();
        #[expect(unsafe_code, reason = "calls getpid(2) through libc")]
        // SAFETY: `getpid` takes no arguments, accesses no caller memory and cannot fail.
        let parent_pid = unsafe { libc::getpid() };

        // 2. Build tokio::process::Command with clean env, controlled CWD, and requested stdio.
        let (stdin_cfg, stdout_cfg, stderr_cfg) = stdio.into_triplet();
        let mut cmd = tokio::process::Command::new(&canonical_exec_path);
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

        // 3. Install async-signal-safe, zero-allocation confinement sequence in `pre_exec`.
        #[expect(
            unsafe_code,
            reason = "installs the pre_exec hook that applies setpgid, prctl, setrlimit, Landlock and seccomp"
        )]
        // SAFETY: Every operation inside this closure uses precomputed values and raw Linux
        // syscalls with zero heap allocations and zero mutex acquisitions.
        unsafe {
            cmd.pre_exec(move || {
                // Create a dedicated process group so the host can reliably kill the entire tree.
                if libc::setpgid(0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }

                // Ensure the child dies with SIGKILL if the parent thread/process dies.
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                // Close the fork-to-prctl race window: if parent already died, abort before exec.
                if libc::getppid() != parent_pid {
                    return Err(io::Error::from_raw_os_error(libc::EPIPE));
                }

                // Mark all inherited FDs >= 3 as FD_CLOEXEC so nothing above stdio survives execve,
                // while keeping Rust's internal CLOEXEC error pipe intact until execve.
                fd_hygiene::mark_fds_above_stdio_cloexec_in_pre_exec(fallback_max_fd)?;

                // Apply non-NOFILE resource limits (CORE, FSIZE, AS, CPU, NPROC).
                prepared_rlimits.apply_pre_in_pre_exec()?;

                // Enforce and verify PR_SET_NO_NEW_PRIVS (required for unprivileged Landlock + seccomp).
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1 {
                    return Err(io::Error::from_raw_os_error(libc::EPERM));
                }

                // Enforce Landlock filesystem (+ ABI v4+ net, ABI v6 scope) ruleset and close ruleset_fd.
                landlock::enforce_in_pre_exec(ruleset_fd, allow_proc_self_status)?;

                // Now that ruleset_fd is closed, enforce RLIMIT_NOFILE.
                prepared_rlimits.apply_nofile_in_pre_exec()?;

                // Install seccomp-BPF filter last, immediately before execve().
                seccomp::install_in_pre_exec(prepared_seccomp.as_slice())?;

                Ok(())
            });
        }

        // 4. Spawn child while `prepared_landlock` keeps the parent's `ruleset_fd` alive
        //    across `fork()` + `pre_exec` + `execve()`.
        let spawn_result = cmd.spawn();
        drop(prepared_landlock);

        let child = spawn_result.map_err(|source| ConfinementError::SpawnFailed { source })?;
        let pid = child.id().ok_or_else(|| ConfinementError::SpawnFailed {
            source: io::Error::other("spawned confined child did not report a PID"),
        })?;
        let process_group = i32::try_from(pid).map_err(|_| ConfinementError::SpawnFailed {
            source: io::Error::other(format!("spawned child PID {pid} exceeds i32::MAX")),
        })?;

        let applied = AppliedConfinement {
            authorization_domain_id: policy.authorization_domain_id.clone(),
            exec_path: canonical_exec_path,
            pid,
            pgid: process_group,
            landlock_abi_version,
            seccomp_installed: true,
            no_new_privs: true,
            pdeathsig_installed: true,
            allow_network: policy.allow_network,
            allow_subprocess: policy.allow_subprocess,
        };

        Ok(ConfinedChild::new(
            ProcessGroupChild::new(child, pid),
            applied,
        ))
    }
}
