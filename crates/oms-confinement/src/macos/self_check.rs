//! A trial of the sandbox on this machine, because Apple documents neither the profile language
//! nor its changes between versions of macOS.

use std::{
    io,
    net::{Ipv4Addr, TcpListener},
    process::{Command, Stdio},
};

use super::{SANDBOX_EXEC, profile::Profile, run_marker::RunMarker};
use crate::{error::ConfinementError, policy::ConfinementPolicy};

const SHELL: &str = "/bin/bash";
/// Readable for every user and always there.
const HIDDEN_FILE: &str = "/private/etc/passwd";

/// Everything that the trial can print. Only commands of the shell itself are used. Starting a
/// process comes last, because the shell may stop when that fails.
fn script(port: u16) -> String {
    format!(
        "{{ read -r line; }} <{HIDDEN_FILE} && echo file\n\
         {{ :; }} 3<>/dev/tcp/127.0.0.1/{port} && echo network\n\
         kill -0 $PPID && echo signal\n\
         echo ready\n\
         ( : ) && echo process\n"
    )
}

/// Check that a policy without permissions denies files, the network, signals and processes, and
/// that the same actions work with permissions. Together the two policies contain every rule. The
/// marker is left out on a system that lacks it, because only some policies need it.
///
/// # Errors
///
/// Returns an error if one result is different, or if this program itself runs in a sandbox.
pub(super) fn check_sandbox() -> Result<(), ConfinementError> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(unavailable)?;
    let port = listener.local_addr().map_err(unavailable)?.port();
    let script = script(port);

    let strict = ConfinementPolicy::new(SHELL, "self-check");
    let open = strict
        .clone()
        .with_read_only_path(HIDDEN_FILE)
        .with_read_write_path(SHELL)
        .with_allow_network(true)
        .with_allow_subprocess(true)
        .with_allow_process_groups(true)
        .with_allow_standard_devices(true);
    expect_output(&open, &script, "file\nnetwork\nready\nprocess\n")?;
    expect_output(&strict, &script, "ready\n")
}

fn expect_output(
    policy: &ConfinementPolicy,
    script: &str,
    expected: &str,
) -> Result<(), ConfinementError> {
    let mut profile = Profile::for_policy(policy, &policy.exec_path)?;
    if policy.allow_subprocess {
        if let Ok(marker) = RunMarker::new() {
            profile.add_rule(&marker.rule());
        }
    }
    let output = Command::new(SANDBOX_EXEC)
        .args(profile.into_arguments())
        .args([SHELL, "-c", script])
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .output()
        .map_err(unavailable)?;
    if output.stdout == expected.as_bytes() {
        return Ok(());
    }
    Err(unavailable(io::Error::other(format!(
        "a trial of the sandbox gave {:?} instead of {expected:?} ({}): {}",
        String::from_utf8_lossy(&output.stdout),
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    ))))
}

fn unavailable(source: io::Error) -> ConfinementError {
    ConfinementError::Unavailable {
        feature: "Seatbelt",
        source,
    }
}
