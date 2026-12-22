//! Fail-closed OS confinement for OMS `ConfinedNative` subprocesses (RFC-0001 §4.3).
//!
//! [`spawn_confined`] starts a program in the sandbox that a [`ConfinementPolicy`] describes. Each
//! operating system has its own backend, and [`AppliedConfinement`] reports in the same terms what
//! each of them enforces:
//!
//! - Linux: Landlock, seccomp and resource limits, see below.
//! - macOS: a Seatbelt profile that denies by default, applied by `/usr/bin/sandbox-exec`, resource
//!   limits, and a process group whose leader is a watcher that kills it when this program ends.
//!   There is no memory limit.
//! - Windows: a less privileged `AppContainer`, a job object and process mitigation policies.
//!   Policies that grant paths or set a working directory are refused, and there is no limit for
//!   the size of files or the number of handles. The program can read the folders of Windows and of
//!   installed programs, and has one folder of its own that it can write to.
//!
//! On Linux these are enforced before `execve`:
//!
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
//! spawning fails with [`ConfinementError`] and never silently downgrades. Only a limit that the
//! operating system does not have, such as a memory limit on macOS, is reported as not available
//! instead.
//!
//! [`ProcessTree`] and [`spawn_clean_env`] are for programs without a sandbox that still have to be
//! stopped as a whole.

#![deny(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

mod applied;
mod backend;
mod child;
mod child_env;
mod error;
mod output_capture;
mod policy;
mod process_tree;
mod revocation;
mod spawn;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod rlimits;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod unsupported;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use crate::process_tree::kill_process_group;
pub use crate::{
    applied::{
        AppliedConfinement, ConfinementBackend, ConfinementCapabilities, Guarantee,
        GuaranteeStatus, Guarantees,
    },
    child::ConfinedChild,
    child_env::{CHILD_LOCALE, default_search_path, system_variables},
    error::ConfinementError,
    output_capture::{CaptureEnd, CapturedOutput, capture_output},
    policy::{
        ConfinementPolicy, DEFAULT_MAX_ADDRESS_SPACE_BYTES, DEFAULT_MAX_OPEN_FILES,
        DEFAULT_WRITE_MAX_FILE_SIZE_BYTES, MIN_OPEN_FILES, ResourceLimits, StdioConfig, StdioMode,
    },
    process_tree::{ProcessTree, process_is_running, spawn_clean_env},
    revocation::{ChildSlot, RevocableChildren, Revoked, TreeSlot},
    spawn::{probe_confinement_support, spawn_confined, spawn_confined_with_stdio},
};
