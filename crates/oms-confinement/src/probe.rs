//! Check for the kernel features that confinement needs.

use crate::{error::ConfinementError, policy::ConfinementCapabilities};
#[cfg(target_os = "linux")]
use crate::{fd_hygiene, landlock, seccomp};

/// Probe whether the running host kernel supports all mandatory fail-closed confinement primitives.
///
/// Returns `Ok(ConfinementCapabilities)` only when both Landlock (ABI >= 1) and
/// seccomp-BPF (`SECCOMP_RET_ERRNO` and `SECCOMP_RET_KILL_PROCESS`) are available.
pub fn probe_confinement_support() -> Result<ConfinementCapabilities, ConfinementError> {
    #[cfg(not(target_os = "linux"))]
    {
        Err(ConfinementError::UnsupportedPlatform {
            platform: std::env::consts::OS,
        })
    }

    #[cfg(target_os = "linux")]
    {
        let landlock_abi_version = landlock::probe_abi_version()?;
        seccomp::probe_seccomp_support()?;
        let close_range_supported = fd_hygiene::probe_close_range_support();
        Ok(ConfinementCapabilities {
            landlock_abi_version,
            seccomp_filter_supported: true,
            close_range_supported,
        })
    }
}
