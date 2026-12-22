//! Start of a confined child process.

use std::ffi::{OsStr, OsString};

use crate::{
    applied::ConfinementCapabilities,
    backend,
    child::ConfinedChild,
    error::ConfinementError,
    policy::{ConfinementPolicy, StdioConfig},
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
/// Fail-closed: validates `policy`, checks that this system can enforce it, and applies the whole
/// sandbox before any code of the program runs. If a step fails, the program is not started.
pub fn spawn_confined_with_stdio<I, S>(
    policy: &ConfinementPolicy,
    args: I,
    stdio: StdioConfig,
) -> Result<ConfinedChild, ConfinementError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    policy.validate()?;
    let args: Vec<OsString> = args
        .into_iter()
        .map(|arg| arg.as_ref().to_os_string())
        .collect();
    backend::spawn(policy, &args, stdio)
}

/// Check whether this machine can enforce everything that a [`ConfinementPolicy`] needs.
///
/// Limits that the operating system does not have are reported as
/// [`NotAvailable`](crate::GuaranteeStatus::NotAvailable).
///
/// # Errors
///
/// Returns the reason why every spawn would be refused here.
pub fn probe_confinement_support() -> Result<ConfinementCapabilities, ConfinementError> {
    backend::probe()
}
