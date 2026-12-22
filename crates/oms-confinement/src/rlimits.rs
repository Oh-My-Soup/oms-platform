//! Resource limits: computed in the host, and set by the child between `fork` and `exec`.

#![expect(
    unsafe_code,
    reason = "wraps the getrlimit(2) and setrlimit(2) libc calls"
)]

use std::io;

use crate::{error::ConfinementError, policy::ResourceLimits};

#[cfg(target_os = "linux")]
type Resource = libc::__rlimit_resource_t;
#[cfg(target_os = "macos")]
type Resource = libc::c_int;

/// The limits of a child, computed before the fork because the child must not allocate memory.
///
/// `RLIMIT_NOFILE` is separate, because on Linux the child still opens descriptors after it has set
/// the others.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PreparedRlimits {
    entries: [Option<(Resource, libc::rlimit)>; 5],
    open_files: Option<libc::rlimit>,
}

impl PreparedRlimits {
    pub(crate) fn prepare(limits: &ResourceLimits) -> Result<Self, ConfinementError> {
        let requested_limits = [
            (
                libc::RLIMIT_CORE,
                "RLIMIT_CORE",
                limits.disable_core_dumps.then_some(0),
            ),
            (
                libc::RLIMIT_FSIZE,
                "RLIMIT_FSIZE",
                limits.max_file_size_bytes,
            ),
            // macOS refuses a limit below what the process already uses, so it has no such limit.
            #[cfg(target_os = "linux")]
            (libc::RLIMIT_AS, "RLIMIT_AS", limits.max_address_space_bytes),
            (libc::RLIMIT_CPU, "RLIMIT_CPU", limits.max_cpu_seconds),
            (libc::RLIMIT_NPROC, "RLIMIT_NPROC", limits.max_processes),
        ];
        let mut entries = [None; 5];
        for (entry, (resource, name, requested)) in entries.iter_mut().zip(requested_limits) {
            if let Some(requested) = requested {
                *entry = Some((resource, clamped_limit(resource, name, requested)?));
            }
        }
        let open_files = limits
            .max_open_files
            .map(|requested| clamped_limit(libc::RLIMIT_NOFILE, "RLIMIT_NOFILE", requested))
            .transpose()?;
        Ok(Self {
            entries,
            open_files,
        })
    }

    /// Set every limit except the one for open files on the calling process.
    ///
    /// Only system calls and no allocation, so this can run between `fork` and `exec`.
    pub(crate) fn apply_all_but_open_files(&self) -> io::Result<()> {
        self.entries
            .iter()
            .flatten()
            .try_for_each(|(resource, limit)| set_limit(*resource, limit))
    }

    /// Set the limit for open files on the calling process.
    ///
    /// Only a system call and no allocation, so this can run between `fork` and `exec`.
    pub(crate) fn apply_open_files(&self) -> io::Result<()> {
        self.open_files
            .iter()
            .try_for_each(|limit| set_limit(libc::RLIMIT_NOFILE, limit))
    }
}

fn set_limit(resource: Resource, limit: &libc::rlimit) -> io::Result<()> {
    // SAFETY: `limit` borrows an initialized `rlimit` that stays alive for the call, and setrlimit
    // only reads it.
    if unsafe { libc::setrlimit(resource, limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn query_limit(resource: Resource, name: &'static str) -> Result<libc::rlimit, ConfinementError> {
    let mut cur = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `cur` is a live, writable `rlimit` on this stack frame, which is all getrlimit
    // writes to.
    if unsafe { libc::getrlimit(resource, &raw mut cur) } != 0 {
        return Err(ConfinementError::RlimitQueryFailed {
            resource: name,
            source: io::Error::last_os_error(),
        });
    }
    Ok(cur)
}

fn clamp_to_current(current: libc::rlimit, requested: u64) -> libc::rlimit {
    let req = requested as libc::rlim_t;
    // Never attempt to raise rlim_max above the parent's existing hard limit (would fail with EPERM).
    let clamped = if current.rlim_max == libc::RLIM_INFINITY {
        req
    } else {
        req.min(current.rlim_max)
    };
    libc::rlimit {
        rlim_cur: clamped,
        rlim_max: clamped,
    }
}

fn clamped_limit(
    resource: Resource,
    name: &'static str,
    requested: u64,
) -> Result<libc::rlimit, ConfinementError> {
    let current = query_limit(resource, name)?;
    Ok(clamp_to_current(current, requested))
}
