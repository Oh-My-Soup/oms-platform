//! Backend for operating systems without a sandbox: it refuses everything.

use std::{env::consts::OS, ffi::OsString};

use crate::{
    applied::ConfinementCapabilities,
    child::ConfinedChild,
    error::ConfinementError,
    policy::{ConfinementPolicy, StdioConfig},
};

pub(crate) fn probe() -> Result<ConfinementCapabilities, ConfinementError> {
    Err(ConfinementError::UnsupportedPlatform { platform: OS })
}

pub(crate) fn spawn(
    _policy: &ConfinementPolicy,
    _args: &[OsString],
    _stdio: StdioConfig,
) -> Result<ConfinedChild, ConfinementError> {
    Err(ConfinementError::UnsupportedPlatform { platform: OS })
}
