//! Fail-closed OS confinement for OMS `ConfinedNative` subprocesses (RFC-0001 §4.3).
//!
//! Enforces a coordinated Linux confinement boundary before `execve`:
//! - **Landlock LSM (ABI v1–v6)**: default-deny filesystem visibility (explicitly allowing only
//!   the canonical executable, optional system dynamic-linker paths, and caller-authorized
//!   `read_only_paths` / `executable_paths` / `read_write_paths`), plus ABI v4+ TCP bind/connect
//!   denial when `!allow_network` and ABI v6 IPC/signal domain scoping.
//! - **`PR_SET_NO_NEW_PRIVS`**: enabled and verified via `PR_GET_NO_NEW_PRIVS`.
//! - **seccomp-BPF**: architecture + x32 ABI validation, unconditional denial of dangerous
//!   kernel/escape syscalls (`ptrace`, `mount`, `unshare`, `setns`, `bpf`, `io_uring_*`,
//!   `userfaultfd`, `keyctl`, module/kexec syscalls, namespace `clone` flags, `prlimit64` on
//!   another process, etc.), default-deny network syscalls (`!allow_network`), and default-deny
//!   subprocess spawning (`!allow_subprocess`, while permitting OS threads via
//!   `clone(CLONE_THREAD)`). It also covers what Landlock does not: metadata changes when there
//!   are no `read_write_paths`, truncation below ABI v3 and signals to other processes below
//!   ABI v6.
//! - **Resource limits (`setrlimit`)**: `RLIMIT_CORE = 0`, `RLIMIT_FSIZE`, `RLIMIT_AS`,
//!   `RLIMIT_NOFILE`, and optional `RLIMIT_CPU` / `RLIMIT_NPROC`.
//! - **Descriptor & environment hygiene**: `env_clear()` + explicit allowlist, working directory
//!   reset to `/` by default, and `close_range(3, u32::MAX, CLOSE_RANGE_CLOEXEC)` (with fallback)
//!   so no parent FD > 2 leaks across `execve`.
//! - **Process-tree lifecycle**: `setpgid(0, 0)` + `PR_SET_PDEATHSIG(SIGKILL)` + whole-group
//!   `SIGKILL` cleanup via [`ConfinedChild::kill_tree`] and [`Drop`]. With
//!   `allow_process_groups`, `setsid()` replaces `setpgid` and the cleanup covers the session.
//!
//! **Fail-closed guarantee**: if any required OS confinement primitive is unsupported or fails,
//! spawning fails with [`ConfinementError`] and never silently downgrades.

mod child;
mod error;
mod output_capture;
mod policy;
mod probe;
mod process_group;
mod revocation;
mod spawn;

#[cfg(target_os = "linux")]
mod fd_hygiene;
#[cfg(target_os = "linux")]
mod landlock;
#[cfg(target_os = "linux")]
mod rlimits;
#[cfg(target_os = "linux")]
mod seccomp;

pub use crate::{
    child::ConfinedChild,
    error::ConfinementError,
    output_capture::{CaptureEnd, CapturedOutput, capture_output},
    policy::{
        AppliedConfinement, ConfinementCapabilities, ConfinementPolicy,
        DEFAULT_MAX_ADDRESS_SPACE_BYTES, DEFAULT_MAX_OPEN_FILES, DEFAULT_WRITE_MAX_FILE_SIZE_BYTES,
        MIN_OPEN_FILES, ResourceLimits, StdioConfig, StdioMode,
    },
    probe::probe_confinement_support,
    process_group::{ProcessGroupChild, kill_process_group, spawn_clean_env},
    revocation::{ChildSlot, GroupSlot, RevocableChildren, Revoked},
    spawn::{spawn_confined, spawn_confined_with_stdio},
};
