//! macOS backend: Seatbelt, resource limits and a process group with a watcher.
//!
//! The program is started through `/usr/bin/sandbox-exec`, a program with one thread that applies
//! the profile to itself and then replaces itself with the target. The alternative is a helper of
//! our own that calls `sandbox_init_with_parameters`. It would have to be installed next to every
//! program that uses this library, and to be found by `cargo test`, and it would rely on the same
//! deprecated interface. Calling that interface in the forked child of a program with several
//! threads is not safe, because it allocates memory and compiles the profile.
//!
//! If a step of `sandbox-exec` fails, it ends with an error and the target does not run.
//!
//! macOS has no limit on memory that can be enforced: `RLIMIT_AS` fails as soon as the process
//! already uses more, and the shared system libraries alone take more. It is reported as
//! [`GuaranteeStatus::NotAvailable`].
//!
//! Before the first start, a trial checks that this version of macOS enforces the profile. If it
//! does not, every start is refused.

mod descriptors;
mod profile;
mod run_marker;
mod sandboxed_tree;
mod self_check;
mod start;

use std::{ffi::OsString, io, path::Path, sync::OnceLock};

use tokio::process::Command;

pub(crate) use self::sandboxed_tree::SandboxedTree;
use self::{
    profile::{Profile, resolve_program},
    run_marker::RunMarker,
    self_check::check_sandbox,
    start::prepare_start,
};
use crate::{
    applied::{
        AppliedConfinement, ConfinementBackend, ConfinementCapabilities, Guarantee,
        GuaranteeStatus, guarantees,
    },
    child::ConfinedChild,
    error::ConfinementError,
    policy::{ConfinementPolicy, StdioConfig},
    process_tree::{ProcessTree, Tree},
    rlimits::PreparedRlimits,
};

const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// Check that macOS enforces the sandbox. This fails if this program itself runs in one.
pub(crate) fn probe() -> Result<ConfinementCapabilities, ConfinementError> {
    // Only a success is kept, so a failure for a passing reason does not last.
    static CHECKED: OnceLock<()> = OnceLock::new();
    if CHECKED.get().is_none() {
        check_sandbox()?;
        CHECKED.get_or_init(|| ());
    }
    Ok(ConfinementCapabilities {
        backend: ConfinementBackend::Seatbelt,
        guarantees: guarantees(|guarantee| match guarantee {
            Guarantee::MemoryLimit => GuaranteeStatus::NotAvailable,
            _ => GuaranteeStatus::Enforced,
        }),
    })
}

/// The profile of `policy`, and the marker in it that finds processes outside the process group.
/// A program that cannot start others cannot leave the group either, so it needs no marker.
fn profile_and_marker(
    policy: &ConfinementPolicy,
    exec_path: &Path,
) -> Result<(Profile, Option<RunMarker>), ConfinementError> {
    let mut profile = Profile::for_policy(policy, exec_path)?;
    let marker = if policy.allow_subprocess {
        let marker = RunMarker::new()?;
        profile.add_rule(&marker.rule());
        Some(marker)
    } else {
        None
    };
    Ok((profile, marker))
}

pub(crate) fn spawn(
    policy: &ConfinementPolicy,
    args: &[OsString],
    streams: StdioConfig,
) -> Result<ConfinedChild, ConfinementError> {
    let spawn_failed = |source| ConfinementError::SpawnFailed { source };
    probe()?;
    let exec_path = resolve_program(&policy.exec_path)?;
    let (profile, marker) = profile_and_marker(policy, &exec_path)?;
    let limits = PreparedRlimits::prepare(&policy.rlimits)?;

    let mut command = Command::new(SANDBOX_EXEC);
    command.args(profile.into_arguments());
    // Shells started as `sh`, and programs such as busybox, act on the name they are run by. If a
    // link in this path changes now, the profile denies the other program.
    command.arg(if policy.exec_path.is_absolute() {
        &policy.exec_path
    } else {
        &exec_path
    });
    let (stdin, stdout, stderr) = streams.into_triplet();
    command
        .args(args)
        .stdin(stdin)
        .stdout(stdout)
        .stderr(stderr)
        .env_clear()
        .envs(policy.allowed_env.iter().map(|(name, value)| (name, value)))
        .current_dir(policy.working_dir.as_deref().unwrap_or(Path::new("/")));
    prepare_start(&mut command, Some(limits));

    let tree = SandboxedTree::start(marker).map_err(spawn_failed)?;
    let group =
        i32::try_from(tree.group()).map_err(|error| spawn_failed(io::Error::other(error)))?;
    let child = command.process_group(group).spawn().map_err(spawn_failed)?;
    let pid = child.id().ok_or_else(|| {
        spawn_failed(io::Error::other(
            "spawned confined child did not report a PID",
        ))
    })?;

    let applied = AppliedConfinement {
        authorization_domain_id: policy.authorization_domain_id.clone(),
        exec_path,
        pid,
        allow_network: policy.allow_network,
        allow_subprocess: policy.allow_subprocess,
        backend: ConfinementBackend::Seatbelt,
        guarantees: guarantees(|guarantee| policy_status(policy, guarantee)),
    };
    let tree = ProcessTree::new(child, Tree::sandboxed(tree));
    Ok(ConfinedChild::new(tree, applied))
}

/// What the finished sandbox enforces. All of it is applied before the program runs.
fn policy_status(policy: &ConfinementPolicy, guarantee: Guarantee) -> GuaranteeStatus {
    if !policy.requests(guarantee) {
        return GuaranteeStatus::NotRequested;
    }
    // The watcher only reaches its own process group.
    let can_leave_group = policy.allow_subprocess || policy.allow_process_groups;
    match guarantee {
        Guarantee::MemoryLimit => GuaranteeStatus::NotAvailable,
        Guarantee::DiesWithHost if can_leave_group => GuaranteeStatus::NotAvailable,
        _ => GuaranteeStatus::Enforced,
    }
}
