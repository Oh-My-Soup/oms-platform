//! What a confined program may do, and how its streams are connected.

use std::{path::PathBuf, process::Stdio};

use serde::{Deserialize, Serialize};

use crate::{applied::Guarantee, error::ConfinementError};

/// Default maximum number of open file descriptors (`RLIMIT_NOFILE`).
pub const DEFAULT_MAX_OPEN_FILES: u64 = 64;

/// Default maximum virtual address space (`RLIMIT_AS`: 512 MiB).
///
/// Accommodates dynamically linked Rust binaries running Tokio's runtime and
/// glibc virtual arena reservations while capping unbounded memory growth.
pub const DEFAULT_MAX_ADDRESS_SPACE_BYTES: u64 = 512 * 1024 * 1024;

/// Default maximum file write size (`RLIMIT_FSIZE`: 64 MiB) when write paths are
/// explicitly enabled via [`ConfinementPolicy::with_read_write_path`].
pub const DEFAULT_WRITE_MAX_FILE_SIZE_BYTES: u64 = 64 * 1024 * 1024;

/// Minimum allowable `RLIMIT_NOFILE` so stdio (0, 1, 2) and runtime internals can operate.
pub const MIN_OPEN_FILES: u64 = 8;

/// Kernel resource limits enforced via `setrlimit` before `execve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// Maximum number of open file descriptors (`RLIMIT_NOFILE`). Default: `Some(64)`.
    pub max_open_files: Option<u64>,
    /// Maximum size in bytes of files the process may create or extend (`RLIMIT_FSIZE`).
    ///
    /// Defaults to `Some(0)` so read-only / zero-FS confined tools cannot create
    /// or grow regular files even if an FD were somehow obtained.
    pub max_file_size_bytes: Option<u64>,
    /// Maximum virtual address space in bytes (`RLIMIT_AS`). Default: `Some(512 MiB)`.
    pub max_address_space_bytes: Option<u64>,
    /// When `true` (default), sets `RLIMIT_CORE = 0` to prevent core dumps leaking memory.
    pub disable_core_dumps: bool,
    /// Optional CPU time cap in seconds (`RLIMIT_CPU`). Default: `None`.
    pub max_cpu_seconds: Option<u64>,
    /// Optional process/thread cap (`RLIMIT_NPROC`).
    ///
    /// Note: on Linux `RLIMIT_NPROC` is accounted per real UID across the entire user,
    /// so this defaults to `None` while subprocess creation is blocked via seccomp-BPF.
    pub max_processes: Option<u64>,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self::read_only_default()
    }
}

impl ResourceLimits {
    /// Default limits for read-only / broker-only confined processes (`RLIMIT_FSIZE = 0`).
    pub fn read_only_default() -> Self {
        Self {
            max_open_files: Some(DEFAULT_MAX_OPEN_FILES),
            max_file_size_bytes: Some(0),
            max_address_space_bytes: Some(DEFAULT_MAX_ADDRESS_SPACE_BYTES),
            disable_core_dumps: true,
            max_cpu_seconds: None,
            max_processes: None,
        }
    }

    /// Default limits for confined processes with explicit read-write paths.
    pub fn read_write_default(max_file_size_bytes: u64) -> Self {
        Self {
            max_open_files: Some(DEFAULT_MAX_OPEN_FILES),
            max_file_size_bytes: Some(max_file_size_bytes),
            max_address_space_bytes: Some(DEFAULT_MAX_ADDRESS_SPACE_BYTES),
            disable_core_dumps: true,
            max_cpu_seconds: None,
            max_processes: None,
        }
    }
}

/// How an individual stdio stream (`stdin`, `stdout`, `stderr`) is configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdioMode {
    Piped,
    Null,
    Inherit,
}

impl StdioMode {
    pub(crate) fn to_stdio(self) -> Stdio {
        match self {
            Self::Piped => Stdio::piped(),
            Self::Null => Stdio::null(),
            Self::Inherit => Stdio::inherit(),
        }
    }
}

/// Standard I/O configuration for [`crate::spawn_confined_with_stdio`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StdioConfig {
    /// Pipe stdin, stdout, and stderr (default for Protobuf RPC tools and brokers).
    #[default]
    Piped,
    /// Attach stdin to `/dev/null`, pipe stdout and stderr.
    NullStdinPipedOutputs,
    /// Explicit per-stream stdio configuration.
    Custom {
        stdin: StdioMode,
        stdout: StdioMode,
        stderr: StdioMode,
    },
}

impl StdioConfig {
    pub(crate) fn into_triplet(self) -> (Stdio, Stdio, Stdio) {
        match self {
            Self::Piped => (Stdio::piped(), Stdio::piped(), Stdio::piped()),
            Self::NullStdinPipedOutputs => (Stdio::null(), Stdio::piped(), Stdio::piped()),
            Self::Custom {
                stdin,
                stdout,
                stderr,
            } => (stdin.to_stdio(), stdout.to_stdio(), stderr.to_stdio()),
        }
    }
}

/// Fail-closed OS confinement policy for an OMS `ConfinedNative` subprocess (RFC-0001 §4.3).
///
/// Defaults are strictly minimal:
/// - `read_only_paths`: empty (zero workspace filesystem access; tools use Host Capability Broker)
/// - `executable_paths`: empty
/// - `read_write_paths`: empty (metadata changes are denied too)
/// - `allow_network`: `false` (seccomp-BPF + Landlock ABI v4+ TCP denial)
/// - `allow_subprocess`: `false` (seccomp-BPF denies `fork`/`vfork`/`execveat`/non-thread `clone`)
/// - `allowed_env`: empty (`env_clear()`)
/// - `rlimits`: `RLIMIT_NOFILE=64`, `RLIMIT_FSIZE=0`, `RLIMIT_AS=512 MiB`, `RLIMIT_CORE=0`
/// - `working_dir`: `None` (child starts in `/` so parent CWD is never leaked)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "public serialized fields, each an independent permission switch"
)]
pub struct ConfinementPolicy {
    /// Executable binary to launch. Automatically added to the Landlock
    /// read+execute allowlist after canonicalization.
    pub exec_path: PathBuf,
    /// Explicitly authorized read-only filesystem roots or files (empty by default).
    pub read_only_paths: Vec<PathBuf>,
    /// Filesystem roots or files that may be read and executed (empty by default). A path that is
    /// also in `read_write_paths` gets all three rights.
    #[serde(default)]
    pub executable_paths: Vec<PathBuf>,
    /// Explicitly authorized read-write filesystem roots or files (empty by default).
    ///
    /// While it is empty, all changes of mode, owner, timestamps and extended attributes are
    /// denied. Otherwise Landlock cannot limit such changes to these paths, so the process can
    /// make them wherever the user can. macOS limits them to these paths.
    pub read_write_paths: Vec<PathBuf>,
    /// Whether network socket syscalls are permitted (default `false`).
    pub allow_network: bool,
    /// Whether `allow_network` also permits local `AF_UNIX` sockets (default `true`). Local
    /// services such as D-Bus can start programs outside the sandbox. macOS always allows the
    /// socket of `mDNSResponder`, which resolves names. Windows denies loopback connections and
    /// sockets outside the sandbox in any case.
    ///
    /// This covers connecting only. On Linux and macOS a program cannot create a socket file.
    #[serde(default = "default_true")]
    pub allow_unix_sockets: bool,
    /// Whether spawning child processes is permitted (default `false`).
    ///
    /// Such a process may also use named pipes in its writable directories and connected socket
    /// pairs.
    pub allow_subprocess: bool,
    /// Whether the processes may form process groups of their own (default `false`), as
    /// `timeout` and job control do. The child then leads a new session, and killing it kills
    /// every process in that session.
    #[serde(default)]
    pub allow_process_groups: bool,
    /// Whether `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random` and `/dev/urandom` can be read
    /// and written (default `false`).
    #[serde(default)]
    pub allow_standard_devices: bool,
    /// Process resource limits enforced via `setrlimit`.
    pub rlimits: ResourceLimits,
    /// Explicit environment variable allowlist; all parent env vars are cleared first.
    pub allowed_env: Vec<(String, String)>,
    /// Non-empty authorization domain identifier preventing process pools from
    /// reusing a confined process across incompatible authorization domains (RFC-0001 B5).
    pub authorization_domain_id: String,
    /// Digest of the program, if the caller knows it. On Windows the sandbox is named after it and
    /// the authorization domain, so that two versions of a program share nothing.
    #[serde(default)]
    pub artifact_digest: Option<String>,
    /// Optional working directory for the confined child. Defaults to `/` when `None`, and to the
    /// system folder on Windows.
    pub working_dir: Option<PathBuf>,
    /// Automatically include standard Linux dynamic-linker/shared-library paths
    /// (`/lib`, `/lib64`, `/usr/lib`, `/usr/lib64`, `/etc/ld.so.cache`, `/etc/ld.so.conf`,
    /// `/etc/ld.so.conf.d`) in the Landlock read+exec allowlist (default `true`). On macOS these are
    /// the system libraries, the frameworks and the loader. On Windows they can always be read, so
    /// `false` is refused.
    pub include_system_libs: bool,
    /// Allow read-only access strictly to the child's own `/proc/self/status` pseudo-file
    /// (for self-verification of `NoNewPrivs`/`Seccomp` without granting `/proc` or
    /// `/proc/self/environ`/`maps`). Default: `true`. No effect on macOS and Windows.
    pub allow_proc_self_status: bool,
}

const fn default_true() -> bool {
    true
}

impl ConfinementPolicy {
    /// Construct a minimal fail-closed confinement policy for `exec_path` bound to
    /// `authorization_domain_id`.
    pub fn new(exec_path: impl Into<PathBuf>, authorization_domain_id: impl Into<String>) -> Self {
        Self {
            exec_path: exec_path.into(),
            read_only_paths: Vec::new(),
            executable_paths: Vec::new(),
            read_write_paths: Vec::new(),
            allow_network: false,
            allow_unix_sockets: true,
            allow_subprocess: false,
            allow_process_groups: false,
            allow_standard_devices: false,
            rlimits: ResourceLimits::default(),
            allowed_env: Vec::new(),
            authorization_domain_id: authorization_domain_id.into(),
            artifact_digest: None,
            working_dir: None,
            include_system_libs: true,
            allow_proc_self_status: true,
        }
    }

    /// Authorize an additional read-only file or directory hierarchy.
    pub fn with_read_only_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.read_only_paths.push(path.into());
        self
    }

    /// Authorize multiple read-only files or directory hierarchies.
    pub fn with_read_only_paths(mut self, paths: impl IntoIterator<Item = PathBuf>) -> Self {
        self.read_only_paths.extend(paths);
        self
    }

    /// Authorize files or directory hierarchies that may be read and executed.
    pub fn with_executable_paths(mut self, paths: impl IntoIterator<Item = PathBuf>) -> Self {
        self.executable_paths.extend(paths);
        self
    }

    /// Authorize an additional read-write file or directory hierarchy.
    ///
    /// If `rlimits.max_file_size_bytes` is still at the read-only default `Some(0)`,
    /// this raises it to `Some(DEFAULT_WRITE_MAX_FILE_SIZE_BYTES)` so authorized writes
    /// are not immediately rejected with `EFBIG`.
    pub fn with_read_write_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.read_write_paths.push(path.into());
        if self.rlimits.max_file_size_bytes == Some(0) {
            self.rlimits.max_file_size_bytes = Some(DEFAULT_WRITE_MAX_FILE_SIZE_BYTES);
        }
        self
    }

    /// Authorize multiple read-write files or directory hierarchies.
    pub fn with_read_write_paths(mut self, paths: impl IntoIterator<Item = PathBuf>) -> Self {
        let mut added = false;
        for path in paths {
            self.read_write_paths.push(path);
            added = true;
        }
        if added && self.rlimits.max_file_size_bytes == Some(0) {
            self.rlimits.max_file_size_bytes = Some(DEFAULT_WRITE_MAX_FILE_SIZE_BYTES);
        }
        self
    }

    /// Configure whether network syscalls are permitted.
    pub fn with_allow_network(mut self, allow: bool) -> Self {
        self.allow_network = allow;
        self
    }

    /// Configure whether network access includes local `AF_UNIX` sockets.
    pub fn with_allow_unix_sockets(mut self, allow: bool) -> Self {
        self.allow_unix_sockets = allow;
        self
    }

    /// Configure whether subprocess spawning syscalls are permitted.
    pub fn with_allow_subprocess(mut self, allow: bool) -> Self {
        self.allow_subprocess = allow;
        self
    }

    /// Configure whether the processes may form process groups of their own.
    pub fn with_allow_process_groups(mut self, allow: bool) -> Self {
        self.allow_process_groups = allow;
        self
    }

    /// Configure whether the standard devices, such as `/dev/null`, can be used.
    pub fn with_allow_standard_devices(mut self, allow: bool) -> Self {
        self.allow_standard_devices = allow;
        self
    }

    /// Override kernel resource limits.
    pub fn with_rlimits(mut self, rlimits: ResourceLimits) -> Self {
        self.rlimits = rlimits;
        self
    }

    /// Add one explicitly allowed environment variable.
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.allowed_env.push((key.into(), value.into()));
        self
    }

    /// Extend the explicit environment variable allowlist.
    pub fn with_allowed_env(mut self, env: impl IntoIterator<Item = (String, String)>) -> Self {
        self.allowed_env.extend(env);
        self
    }

    /// Name the program by the digest of its artifact.
    pub fn with_artifact_digest(mut self, digest: impl Into<String>) -> Self {
        self.artifact_digest = Some(digest.into());
        self
    }

    /// Set the child's working directory.
    pub fn with_working_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.working_dir = Some(dir.into());
        self
    }

    /// Toggle automatic Landlock inclusion of system dynamic-linker/library directories.
    pub fn with_include_system_libs(mut self, include: bool) -> Self {
        self.include_system_libs = include;
        self
    }

    /// Toggle read-only Landlock allowance for the child's own `/proc/self/status`.
    pub fn with_allow_proc_self_status(mut self, allow: bool) -> Self {
        self.allow_proc_self_status = allow;
        self
    }

    /// Validate policy invariants prior to spawning (fail closed).
    pub fn validate(&self) -> Result<(), ConfinementError> {
        if self.authorization_domain_id.trim().is_empty() {
            return Err(ConfinementError::InvalidPolicy {
                reason: "authorization_domain_id must be non-empty".to_owned(),
            });
        }

        if self.exec_path.as_os_str().is_empty() {
            return Err(ConfinementError::InvalidExecPath {
                path: self.exec_path.clone(),
                reason: "exec_path must not be empty".to_owned(),
            });
        }

        if let Some(nofile) = self.rlimits.max_open_files {
            if nofile < MIN_OPEN_FILES {
                return Err(ConfinementError::InvalidPolicy {
                    reason: format!("max_open_files ({nofile}) must be at least {MIN_OPEN_FILES}"),
                });
            }
        }

        for (key, value) in &self.allowed_env {
            if key.is_empty() || key.contains('=') || key.contains('\0') {
                return Err(ConfinementError::InvalidPolicy {
                    reason: format!("invalid environment variable key '{key}'"),
                });
            }
            if value.contains('\0') {
                return Err(ConfinementError::InvalidPolicy {
                    reason: format!(
                        "environment variable '{key}' value must not contain NUL bytes"
                    ),
                });
            }
        }

        if let Some(ref wd) = self.working_dir {
            let meta = std::fs::metadata(wd).map_err(|error| ConfinementError::InvalidPolicy {
                reason: format!("working_dir '{}' is not accessible: {error}", wd.display()),
            })?;
            if !meta.is_dir() {
                return Err(ConfinementError::InvalidPolicy {
                    reason: format!("working_dir '{}' is not a directory", wd.display()),
                });
            }
        }

        Ok(())
    }

    /// Whether this policy asks for `guarantee`. Everything that no field turns off is always
    /// asked for.
    pub(crate) fn requests(&self, guarantee: Guarantee) -> bool {
        match guarantee {
            Guarantee::NetworkDenied => !self.allow_network,
            Guarantee::SubprocessesDenied => !self.allow_subprocess,
            Guarantee::MemoryLimit => self.rlimits.max_address_space_bytes.is_some(),
            Guarantee::CpuTimeLimit => self.rlimits.max_cpu_seconds.is_some(),
            Guarantee::FileSizeLimit => self.rlimits.max_file_size_bytes.is_some(),
            Guarantee::OpenFilesLimit => self.rlimits.max_open_files.is_some(),
            Guarantee::ProcessCountLimit => self.rlimits.max_processes.is_some(),
            Guarantee::CoreDumpsDisabled => self.rlimits.disable_core_dumps,
            Guarantee::FileAccess
            | Guarantee::OtherProcessesProtected
            | Guarantee::KernelInterfacesReduced
            | Guarantee::PrivilegeGainDenied
            | Guarantee::TreeCleanup
            | Guarantee::DiesWithHost
            | Guarantee::CleanEnvironment
            | Guarantee::CleanHandles => true,
        }
    }

    /// Returns `true` iff two policies share the exact same `authorization_domain_id`
    /// and identical confinement boundaries, permitting process-pool reuse without
    /// crossing authorization domains (RFC-0001 §4.3, B5).
    pub fn is_domain_compatible(&self, other: &Self) -> bool {
        !self.authorization_domain_id.trim().is_empty() && self == other
    }
}
