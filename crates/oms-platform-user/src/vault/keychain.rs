//! OS keychain master-key store with explicit fail-closed or documented fallback policy.

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::process::{Child, Command, Output, Stdio};
#[cfg(target_os = "linux")]
use std::{
    ffi::OsStr,
    fs,
    io::Read as _,
    os::unix::fs::FileTypeExt as _,
    thread,
    time::{Duration, Instant},
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use zeroize::Zeroize;

use super::{
    MasterKeyBytes, MasterKeyStore, PrivateFileKeyStore, VaultBackendKind, VaultError, VaultPolicy,
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::{decode_key_hex, encode_key_hex, validate_identifier};

/// Default master-key store alias pointing to [`OsKeychainKeyStore`].
pub type DefaultMasterKeyStore = OsKeychainKeyStore;

/// Master-key store that probes the host OS keychain and enforces an explicit [`VaultPolicy`].
///
/// - On Linux, probes `secret-tool` (Freedesktop Secret Service over D-Bus) and passes secrets
///   strictly over `stdin` rather than command-line arguments.
/// - On macOS, probes `/usr/bin/security` and writes secrets over `stdin` (`security -i`) rather
///   than command-line arguments.
/// - On Windows, seals keys using Windows DPAPI (`CryptProtectData` / `CryptUnprotectData` with
///   `CRYPTPROTECT_UI_FORBIDDEN`) stored atomically inside a verified owner-only private directory.
///
/// When [`VaultPolicy::RequireOsKeychain`] is requested, this store fails closed with
/// [`VaultError::KeychainUnavailable`] if the OS keychain is unavailable and never downgrades to
/// plain private-file storage.
#[derive(Debug, Clone)]
pub struct OsKeychainKeyStore {
    backend: ActiveBackend,
}

#[derive(Debug, Clone)]
enum ActiveBackend {
    #[cfg(target_os = "linux")]
    LinuxSecretTool(LinuxSecretToolBackend),
    #[cfg(target_os = "macos")]
    MacOsSecurity(MacOsSecurityBackend),
    #[cfg(windows)]
    WindowsDpapi(WindowsDpapiBackend),
    PrivateFile(PrivateFileKeyStore),
}

impl OsKeychainKeyStore {
    /// Probes whether the current host has a usable OS keychain backend.
    pub fn probe_os_keychain() -> Result<VaultBackendKind, VaultError> {
        #[cfg(target_os = "linux")]
        {
            LinuxSecretToolBackend::probe()?;
            Ok(VaultBackendKind::LinuxSecretService)
        }
        #[cfg(target_os = "macos")]
        {
            MacOsSecurityBackend::probe()?;
            Ok(VaultBackendKind::MacOsKeychain)
        }
        #[cfg(windows)]
        {
            Ok(VaultBackendKind::WindowsDpapi)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            Err(VaultError::KeychainUnavailable {
                reason: "no OS keychain backend is implemented for this platform".to_owned(),
            })
        }
    }

    /// Constructs an [`OsKeychainKeyStore`] enforcing `policy`.
    ///
    /// - [`VaultPolicy::RequireOsKeychain`]: probes the OS keychain and fails closed with
    ///   [`VaultError::KeychainUnavailable`] if unavailable. On Windows, `fallback_dir` (or
    ///   `<data_home>/oms/vault-dpapi` when `None`) holds the DPAPI-encrypted blobs.
    /// - [`VaultPolicy::PreferOsKeychainWithFileFallback`]: requires `fallback_dir: Some(...)` so
    ///   fallback location is explicit and never guessed in a shared temp directory.
    /// - [`VaultPolicy::PrivateFileOnly`]: requires `fallback_dir: Some(...)` and skips OS
    ///   keychain probing completely.
    pub fn new(policy: VaultPolicy, fallback_dir: Option<PathBuf>) -> Result<Self, VaultError> {
        match policy {
            VaultPolicy::PrivateFileOnly => {
                let dir = require_fallback_dir(fallback_dir)?;
                Ok(Self {
                    backend: ActiveBackend::PrivateFile(PrivateFileKeyStore::new(dir)),
                })
            }
            VaultPolicy::RequireOsKeychain => Self::open_os_backend(fallback_dir.as_deref()),
            VaultPolicy::PreferOsKeychainWithFileFallback => {
                let dir = require_fallback_dir(fallback_dir)?;
                match Self::open_os_backend(Some(&dir)) {
                    Ok(store) => Ok(store),
                    Err(VaultError::KeychainUnavailable { .. }) => Ok(Self {
                        backend: ActiveBackend::PrivateFile(PrivateFileKeyStore::new(dir)),
                    }),
                    Err(other) => Err(other),
                }
            }
        }
    }

    /// Convenience constructor enforcing [`VaultPolicy::RequireOsKeychain`] with fail-closed
    /// behavior.
    pub fn require_os_keychain() -> Result<Self, VaultError> {
        Self::new(VaultPolicy::RequireOsKeychain, None)
    }

    /// Convenience constructor preferring the OS keychain with explicit fallback to a
    /// [`PrivateFileKeyStore`] at `fallback_dir`.
    pub fn with_fallback(fallback_dir: PathBuf) -> Result<Self, VaultError> {
        Self::new(
            VaultPolicy::PreferOsKeychainWithFileFallback,
            Some(fallback_dir),
        )
    }

    /// Reports which concrete storage backend is active.
    #[must_use]
    pub const fn active_backend(&self) -> VaultBackendKind {
        match &self.backend {
            #[cfg(target_os = "linux")]
            ActiveBackend::LinuxSecretTool(_) => VaultBackendKind::LinuxSecretService,
            #[cfg(target_os = "macos")]
            ActiveBackend::MacOsSecurity(_) => VaultBackendKind::MacOsKeychain,
            #[cfg(windows)]
            ActiveBackend::WindowsDpapi(_) => VaultBackendKind::WindowsDpapi,
            ActiveBackend::PrivateFile(_) => VaultBackendKind::PrivateFile,
        }
    }

    fn open_os_backend(fallback_dir: Option<&Path>) -> Result<Self, VaultError> {
        #[cfg(target_os = "linux")]
        {
            let _ = fallback_dir;
            let backend = LinuxSecretToolBackend::probe()?;
            Ok(Self {
                backend: ActiveBackend::LinuxSecretTool(backend),
            })
        }
        #[cfg(target_os = "macos")]
        {
            let _ = fallback_dir;
            let backend = MacOsSecurityBackend::probe()?;
            Ok(Self {
                backend: ActiveBackend::MacOsSecurity(backend),
            })
        }
        #[cfg(windows)]
        {
            let dir = match fallback_dir {
                Some(dir) => dir.to_path_buf(),
                None => crate::data_home()
                    .ok_or_else(|| VaultError::KeychainUnavailable {
                        reason: "unable to determine user data directory for Windows DPAPI vault"
                            .to_owned(),
                    })?
                    .join("oms")
                    .join("vault-dpapi"),
            };
            Ok(Self {
                backend: ActiveBackend::WindowsDpapi(WindowsDpapiBackend::new(dir)),
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = fallback_dir;
            Err(VaultError::KeychainUnavailable {
                reason: "no OS keychain backend is implemented for this platform".to_owned(),
            })
        }
    }
}

impl MasterKeyStore for OsKeychainKeyStore {
    fn load_key(&self, service: &str, account: &str) -> Result<Option<MasterKeyBytes>, VaultError> {
        match &self.backend {
            #[cfg(target_os = "linux")]
            ActiveBackend::LinuxSecretTool(backend) => backend.load_key(service, account),
            #[cfg(target_os = "macos")]
            ActiveBackend::MacOsSecurity(backend) => backend.load_key(service, account),
            #[cfg(windows)]
            ActiveBackend::WindowsDpapi(backend) => backend.load_key(service, account),
            ActiveBackend::PrivateFile(store) => store.load_key(service, account),
        }
    }

    fn store_key(
        &self,
        service: &str,
        account: &str,
        key: &MasterKeyBytes,
    ) -> Result<(), VaultError> {
        match &self.backend {
            #[cfg(target_os = "linux")]
            ActiveBackend::LinuxSecretTool(backend) => backend.store_key(service, account, key),
            #[cfg(target_os = "macos")]
            ActiveBackend::MacOsSecurity(backend) => backend.store_key(service, account, key),
            #[cfg(windows)]
            ActiveBackend::WindowsDpapi(backend) => backend.store_key(service, account, key),
            ActiveBackend::PrivateFile(store) => store.store_key(service, account, key),
        }
    }

    fn delete_key(&self, service: &str, account: &str) -> Result<bool, VaultError> {
        match &self.backend {
            #[cfg(target_os = "linux")]
            ActiveBackend::LinuxSecretTool(backend) => backend.delete_key(service, account),
            #[cfg(target_os = "macos")]
            ActiveBackend::MacOsSecurity(backend) => backend.delete_key(service, account),
            #[cfg(windows)]
            ActiveBackend::WindowsDpapi(backend) => backend.delete_key(service, account),
            ActiveBackend::PrivateFile(store) => store.delete_key(service, account),
        }
    }

    fn load_or_create_key(
        &self,
        service: &str,
        account: &str,
    ) -> Result<MasterKeyBytes, VaultError> {
        match &self.backend {
            #[cfg(target_os = "linux")]
            ActiveBackend::LinuxSecretTool(backend) => backend.load_or_create_key(service, account),
            #[cfg(target_os = "macos")]
            ActiveBackend::MacOsSecurity(backend) => backend.load_or_create_key(service, account),
            #[cfg(windows)]
            ActiveBackend::WindowsDpapi(backend) => backend.load_or_create_key(service, account),
            ActiveBackend::PrivateFile(store) => store.load_or_create_key(service, account),
        }
    }
}

fn require_fallback_dir(fallback_dir: Option<PathBuf>) -> Result<PathBuf, VaultError> {
    fallback_dir.ok_or_else(|| VaultError::InsecureStorage {
        path: PathBuf::new(),
        reason: "an explicit private fallback directory is required for this vault policy"
            .to_owned(),
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn has_non_whitespace(bytes: &[u8]) -> bool {
    bytes.iter().any(|byte| !byte.is_ascii_whitespace())
}

/// Writes `secret` to `child`'s stdin, zeroizes `secret`, and ALWAYS reaps `child` so failed
/// writes (such as `EPIPE`) never leak a zombie child process.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn write_secret_and_reap(
    mut child: Child,
    secret: &mut String,
    backend: &'static str,
    write_context: &'static str,
    wait_context: &'static str,
) -> Result<Output, VaultError> {
    let write_result = match child.stdin.take() {
        Some(mut stdin) => {
            let result = stdin.write_all(secret.as_bytes());
            // Explicitly drop stdin so the child observes EOF before wait.
            drop(stdin);
            result.map_err(|source| VaultError::Io {
                context: write_context,
                source,
            })
        }
        None => Err(VaultError::KeychainBackend {
            backend,
            reason: "stdin pipe was unavailable".to_owned(),
        }),
    };
    secret.zeroize();

    if let Err(write_error) = write_result {
        let is_broken_pipe = matches!(
            &write_error,
            VaultError::Io { source, .. } if source.kind() == ErrorKind::BrokenPipe
        );
        if !is_broken_pipe {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort termination before reaping child after stdin write error"
            )]
            let _ = child.kill();
        }
        if let Ok(mut output) = child.wait_with_output() {
            output.stdout.zeroize();
            output.stderr.zeroize();
            if !output.status.success() {
                return Err(VaultError::KeychainBackend {
                    backend,
                    reason: format!("store exited with status {}", output.status),
                });
            }
        }
        return Err(write_error);
    }

    child.wait_with_output().map_err(|source| VaultError::Io {
        context: wait_context,
        source,
    })
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
struct LinuxSecretToolBackend {
    executable: PathBuf,
    lock_dir: Option<PathBuf>,
}

#[cfg(target_os = "linux")]
impl LinuxSecretToolBackend {
    const MAX_PROBE_STDERR_BYTES: u64 = 4_096;
    const PROBE_POLL_INTERVAL: Duration = Duration::from_millis(10);
    /// Bounded wait for the live `org.freedesktop.secrets` probe before treating it as
    /// unavailable (`CS-37`).
    const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

    fn probe() -> Result<Self, VaultError> {
        let executable = find_secret_tool().ok_or_else(|| VaultError::KeychainUnavailable {
            reason: "executable `secret-tool` binary was not found in PATH".to_owned(),
        })?;
        if !has_session_dbus() {
            return Err(VaultError::KeychainUnavailable {
                reason: "no active user D-Bus session bus for Secret Service".to_owned(),
            });
        }
        Self::probe_executable(executable, Self::PROBE_TIMEOUT)
    }

    fn probe_executable(executable: PathBuf, timeout: Duration) -> Result<Self, VaultError> {
        if !crate::unix::is_executable_file(&executable) {
            return Err(VaultError::KeychainUnavailable {
                reason: "`secret-tool` candidate is not an executable regular file".to_owned(),
            });
        }

        let mut child = Command::new(&executable)
            .args(["lookup", "--", "oms-vault-probe", "health-check"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|source| VaultError::KeychainUnavailable {
                reason: format!("failed to spawn secret-tool probe: {source}"),
            })?;

        let deadline = Instant::now().checked_add(timeout);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if deadline.is_none_or(|limit| Instant::now() >= limit) {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort cleanup of timed-out probe process"
                        )]
                        let _ = child.kill();
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort reap of timed-out probe process"
                        )]
                        let _ = child.wait();
                        return Err(VaultError::KeychainUnavailable {
                            reason: "timed out waiting for org.freedesktop.secrets via secret-tool"
                                .to_owned(),
                        });
                    }
                    thread::sleep(Self::PROBE_POLL_INTERVAL);
                }
                Err(source) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort cleanup after try_wait error"
                    )]
                    let _ = child.kill();
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort reap after try_wait error"
                    )]
                    let _ = child.wait();
                    return Err(VaultError::KeychainUnavailable {
                        reason: format!("secret-tool probe failed while waiting: {source}"),
                    });
                }
            }
        };

        let mut stderr = Vec::new();
        if let Some(err_pipe) = child.stderr.take() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort bounded stderr inspection after child exited"
            )]
            let _ = err_pipe
                .take(Self::MAX_PROBE_STDERR_BYTES)
                .read_to_end(&mut stderr);
        }

        // `secret-tool lookup` exits 0 if found, or exits 1 with empty stderr if the service is
        // live and the entry simply does not exist. Any stderr output (e.g. ServiceUnknown) or
        // other exit code indicates no working `org.freedesktop.secrets` service.
        if status.success() || (status.code() == Some(1) && !has_non_whitespace(&stderr)) {
            return Ok(Self {
                executable,
                lock_dir: None,
            });
        }
        Err(VaultError::KeychainUnavailable {
            reason: format!(
                "org.freedesktop.secrets is unavailable (secret-tool probe exited with status {status})"
            ),
        })
    }

    fn load_key(&self, service: &str, account: &str) -> Result<Option<MasterKeyBytes>, VaultError> {
        validate_identifier("service", service)?;
        validate_identifier("account", account)?;

        let mut output = Command::new(&self.executable)
            .args([
                "lookup",
                "--",
                "oms-service",
                service,
                "oms-account",
                account,
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|source| VaultError::Io {
                context: "invoke secret-tool lookup",
                source,
            })?;

        if output.status.success() {
            let decoded = std::str::from_utf8(&output.stdout)
                .map_err(|_| VaultError::InvalidKeyMaterial {
                    reason: "secret-tool returned non-UTF-8 key material",
                })
                .and_then(decode_key_hex);
            output.stdout.zeroize();
            output.stderr.zeroize();
            return decoded.map(Some);
        }

        let has_stderr = has_non_whitespace(&output.stderr);
        output.stdout.zeroize();
        output.stderr.zeroize();
        // `secret-tool lookup` exits with code 1 and empty stderr when the entry does not exist.
        if output.status.code() == Some(1) && !has_stderr {
            return Ok(None);
        }
        Err(VaultError::KeychainBackend {
            backend: "secret-tool",
            reason: format!("lookup exited with status {}", output.status),
        })
    }

    fn store_key(
        &self,
        service: &str,
        account: &str,
        key: &MasterKeyBytes,
    ) -> Result<(), VaultError> {
        validate_identifier("service", service)?;
        validate_identifier("account", account)?;

        let label = format!("OMS Master Key ({service}/{account})");
        let child = Command::new(&self.executable)
            .args([
                "store",
                "--label",
                &label,
                "--",
                "oms-service",
                service,
                "oms-account",
                account,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|source| VaultError::Io {
                context: "spawn secret-tool store",
                source,
            })?;

        let mut hex = encode_key_hex(key);
        let mut output = write_secret_and_reap(
            child,
            &mut hex,
            "secret-tool",
            "write secret-tool stdin",
            "wait secret-tool store",
        )?;
        output.stdout.zeroize();
        output.stderr.zeroize();
        if !output.status.success() {
            return Err(VaultError::KeychainBackend {
                backend: "secret-tool",
                reason: format!("store exited with status {}", output.status),
            });
        }
        Ok(())
    }

    fn entry_exists(&self, service: &str, account: &str) -> Result<bool, VaultError> {
        let mut output = Command::new(&self.executable)
            .args([
                "lookup",
                "--",
                "oms-service",
                service,
                "oms-account",
                account,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|source| VaultError::Io {
                context: "invoke secret-tool lookup",
                source,
            })?;
        let has_stderr = has_non_whitespace(&output.stderr);
        output.stderr.zeroize();
        if output.status.success() {
            return Ok(true);
        }
        if output.status.code() == Some(1) && !has_stderr {
            return Ok(false);
        }
        Err(VaultError::KeychainBackend {
            backend: "secret-tool",
            reason: format!("lookup exited with status {}", output.status),
        })
    }

    fn delete_key(&self, service: &str, account: &str) -> Result<bool, VaultError> {
        validate_identifier("service", service)?;
        validate_identifier("account", account)?;

        if !self.entry_exists(service, account)? {
            return Ok(false);
        }
        let status = Command::new(&self.executable)
            .args([
                "clear",
                "--",
                "oms-service",
                service,
                "oms-account",
                account,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|source| VaultError::Io {
                context: "invoke secret-tool clear",
                source,
            })?;
        if !status.success() {
            return Err(VaultError::KeychainBackend {
                backend: "secret-tool",
                reason: format!("clear exited with status {status}"),
            });
        }
        Ok(true)
    }

    fn load_or_create_key(
        &self,
        service: &str,
        account: &str,
    ) -> Result<MasterKeyBytes, VaultError> {
        if let Some(existing) = self.load_key(service, account)? {
            return Ok(existing);
        }
        let _in_process = super::lock_in_process_creation()?;
        if let Some(existing) = self.load_key(service, account)? {
            return Ok(existing);
        }
        let lock_dir = match &self.lock_dir {
            Some(dir) => dir.clone(),
            None => default_secret_tool_lock_dir()?,
        };
        let _cross_process =
            super::private_file::acquire_exclusive_lock_file(&lock_dir, "secret-tool-create.lock")?;
        if let Some(existing) = self.load_key(service, account)? {
            return Ok(existing);
        }
        let created = MasterKeyBytes::generate()?;
        self.store_key(service, account, &created)?;
        Ok(created)
    }
}

#[cfg(target_os = "linux")]
fn default_secret_tool_lock_dir() -> Result<PathBuf, VaultError> {
    if let Some(base) = crate::data_home() {
        return Ok(base.join("oms").join("vault-locks"));
    }
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        let path = PathBuf::from(runtime_dir);
        if path.is_absolute() {
            return Ok(path.join("oms-vault-locks"));
        }
    }
    Err(VaultError::InsecureStorage {
        path: PathBuf::new(),
        reason: "unable to determine an absolute private user directory for keychain lock"
            .to_owned(),
    })
}

#[cfg(target_os = "linux")]
fn find_secret_tool() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    find_secret_tool_in_paths(&path_var)
}

#[cfg(target_os = "linux")]
fn find_secret_tool_in_paths(path_var: &OsStr) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_var) {
        if !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join("secret-tool");
        if crate::unix::is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn has_session_dbus() -> bool {
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|addr| !addr.is_empty()) {
        return true;
    }
    if std::env::var_os("XDG_RUNTIME_DIR")
        .is_some_and(|dir| is_unix_socket(&PathBuf::from(dir).join("bus")))
    {
        return true;
    }
    let uid = crate::unix::effective_user_id();
    is_unix_socket(&PathBuf::from(format!("/run/user/{uid}/bus")))
}

#[cfg(target_os = "linux")]
fn is_unix_socket(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.file_type().is_socket())
}

#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
#[derive(Debug, Clone)]
struct MacOsSecurityBackend {
    executable: PathBuf,
}

#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
impl MacOsSecurityBackend {
    const ERR_SEC_ITEM_NOT_FOUND: i32 = 44;
    #[cfg(target_os = "macos")]
    const SECURITY_PATH: &str = "/usr/bin/security";

    #[cfg(target_os = "macos")]
    fn probe() -> Result<Self, VaultError> {
        Self::probe_executable(PathBuf::from(Self::SECURITY_PATH))
    }

    fn probe_executable(executable: PathBuf) -> Result<Self, VaultError> {
        if !crate::unix::is_executable_file(&executable) {
            return Err(VaultError::KeychainUnavailable {
                reason: "`/usr/bin/security` executable was not found".to_owned(),
            });
        }
        let status = Command::new(&executable)
            .arg("default-keychain")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|source| VaultError::Io {
                context: "probe macOS keychain",
                source,
            })?;
        if !status.success() {
            return Err(VaultError::KeychainUnavailable {
                reason: format!("default-keychain probe exited with status {status}"),
            });
        }
        Ok(Self { executable })
    }

    fn load_key(&self, service: &str, account: &str) -> Result<Option<MasterKeyBytes>, VaultError> {
        validate_identifier("service", service)?;
        validate_identifier("account", account)?;

        let mut output = Command::new(&self.executable)
            .args(["find-generic-password", "-s", service, "-a", account, "-w"])
            .stdin(Stdio::null())
            .output()
            .map_err(|source| VaultError::Io {
                context: "invoke security find-generic-password",
                source,
            })?;

        if output.status.success() {
            let decoded = std::str::from_utf8(&output.stdout)
                .map_err(|_| VaultError::InvalidKeyMaterial {
                    reason: "macOS Keychain returned non-UTF-8 key material",
                })
                .and_then(decode_key_hex);
            output.stdout.zeroize();
            output.stderr.zeroize();
            return decoded.map(Some);
        }

        output.stdout.zeroize();
        output.stderr.zeroize();
        if output.status.code() == Some(Self::ERR_SEC_ITEM_NOT_FOUND) {
            return Ok(None);
        }
        Err(VaultError::KeychainBackend {
            backend: "security",
            reason: format!("find-generic-password exited with status {}", output.status),
        })
    }

    fn store_key(
        &self,
        service: &str,
        account: &str,
        key: &MasterKeyBytes,
    ) -> Result<(), VaultError> {
        self.store_key_with_mode(service, account, key, true)
            .map(|_| ())
    }

    fn store_key_with_mode(
        &self,
        service: &str,
        account: &str,
        key: &MasterKeyBytes,
        replace: bool,
    ) -> Result<MasterKeyBytes, VaultError> {
        validate_identifier("service", service)?;
        validate_identifier("account", account)?;

        // Use interactive `-i` mode so the hex secret is transmitted over stdin instead of `argv`.
        let child = Command::new(&self.executable)
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|source| VaultError::Io {
                context: "spawn security -i",
                source,
            })?;

        let mut hex = encode_key_hex(key);
        let update_flag = if replace { "-U " } else { "" };
        let mut script =
            format!("add-generic-password {update_flag}-s {service} -a {account} -w {hex}\n");
        hex.zeroize();

        let mut output = write_secret_and_reap(
            child,
            &mut script,
            "security",
            "write security -i stdin",
            "wait security -i",
        )?;
        // In `-i` interactive mode, `/usr/bin/security` exits 0 on EOF even when
        // `add-generic-password` fails (e.g. locked keychain / `errSecInteractionNotAllowed`, or
        // `errSecDuplicateItem` when `replace` is false) and reports errors only on stderr. Fail
        // closed on any non-empty stderr AND verify persistence by reading back the stored key.
        // Never embed raw stderr in the error message in case `security -i` echoed the command
        // line containing the hex secret.
        let has_stderr = has_non_whitespace(&output.stderr);
        output.stdout.zeroize();
        output.stderr.zeroize();

        if !output.status.success() || has_stderr {
            if !replace && let Some(existing) = self.load_key(service, account)? {
                return Ok(existing);
            }
            let reason = if output.status.success() {
                "add-generic-password reported an error on stderr".to_owned()
            } else {
                format!("add-generic-password exited with status {}", output.status)
            };
            return Err(VaultError::KeychainBackend {
                backend: "security",
                reason,
            });
        }

        match self.load_key(service, account)? {
            Some(stored) if stored == *key => Ok(stored),
            Some(existing) if !replace => Ok(existing),
            Some(_) => Err(VaultError::KeychainBackend {
                backend: "security",
                reason: "stored master key failed read-back verification".to_owned(),
            }),
            None => Err(VaultError::KeychainBackend {
                backend: "security",
                reason: "add-generic-password did not persist master key".to_owned(),
            }),
        }
    }

    fn load_or_create_key(
        &self,
        service: &str,
        account: &str,
    ) -> Result<MasterKeyBytes, VaultError> {
        if let Some(existing) = self.load_key(service, account)? {
            return Ok(existing);
        }
        let _in_process = super::lock_in_process_creation()?;
        if let Some(existing) = self.load_key(service, account)? {
            return Ok(existing);
        }
        let created = MasterKeyBytes::generate()?;
        self.store_key_with_mode(service, account, &created, false)
    }

    fn delete_key(&self, service: &str, account: &str) -> Result<bool, VaultError> {
        validate_identifier("service", service)?;
        validate_identifier("account", account)?;

        let status = Command::new(&self.executable)
            .args(["delete-generic-password", "-s", service, "-a", account])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|source| VaultError::Io {
                context: "invoke security delete-generic-password",
                source,
            })?;

        if status.success() {
            return Ok(true);
        }
        if status.code() == Some(Self::ERR_SEC_ITEM_NOT_FOUND) {
            return Ok(false);
        }
        Err(VaultError::KeychainBackend {
            backend: "security",
            reason: format!("delete-generic-password exited with status {status}"),
        })
    }
}

#[cfg(windows)]
#[derive(Debug, Clone)]
struct WindowsDpapiBackend {
    storage: PrivateFileKeyStore,
}

#[cfg(windows)]
impl WindowsDpapiBackend {
    /// Maximum accepted DPAPI-sealed ciphertext size for a 32-byte master key.
    const MAX_CIPHERTEXT_BYTES: usize = 64 * 1024;

    const fn new(dir: PathBuf) -> Self {
        Self {
            storage: PrivateFileKeyStore::new(dir),
        }
    }

    fn blob_path(&self, service: &str, account: &str) -> Result<PathBuf, VaultError> {
        let name = super::entry_file_name(service, account, "dpapi")?;
        Ok(self.storage.root_dir().join(name))
    }

    fn entropy(service: &str, account: &str) -> Vec<u8> {
        format!("oms-master-key-v1:{service}:{account}").into_bytes()
    }

    fn load_key(&self, service: &str, account: &str) -> Result<Option<MasterKeyBytes>, VaultError> {
        let path = self.blob_path(service, account)?;
        let Some(ciphertext) = self
            .storage
            .read_private_blob(&path, Self::MAX_CIPHERTEXT_BYTES)?
        else {
            return Ok(None);
        };
        let entropy = Self::entropy(service, account);
        let mut plaintext =
            crate::windows::dpapi_unprotect(&ciphertext, &entropy).map_err(|_| {
                VaultError::KeychainBackend {
                    backend: "windows-dpapi",
                    reason: "CryptUnprotectData failed".to_owned(),
                }
            })?;
        let key = MasterKeyBytes::from_slice(&plaintext);
        zeroize::Zeroize::zeroize(&mut plaintext);
        key.map(Some)
    }

    fn store_key(
        &self,
        service: &str,
        account: &str,
        key: &MasterKeyBytes,
    ) -> Result<(), VaultError> {
        let path = self.blob_path(service, account)?;
        let entropy = Self::entropy(service, account);
        let ciphertext = crate::windows::dpapi_protect(key.as_bytes(), &entropy).map_err(|_| {
            VaultError::KeychainBackend {
                backend: "windows-dpapi",
                reason: "CryptProtectData failed".to_owned(),
            }
        })?;
        self.storage.write_private_blob(&path, &ciphertext)
    }

    fn delete_key(&self, service: &str, account: &str) -> Result<bool, VaultError> {
        let path = self.blob_path(service, account)?;
        self.storage.delete_private_blob(&path)
    }

    fn load_or_create_key(
        &self,
        service: &str,
        account: &str,
    ) -> Result<MasterKeyBytes, VaultError> {
        if let Some(existing) = self.load_key(service, account)? {
            return Ok(existing);
        }
        let _in_process = super::lock_in_process_creation()?;
        if let Some(existing) = self.load_key(service, account)? {
            return Ok(existing);
        }
        let path = self.blob_path(service, account)?;
        let created = MasterKeyBytes::generate()?;
        let entropy = Self::entropy(service, account);
        let ciphertext =
            crate::windows::dpapi_protect(created.as_bytes(), &entropy).map_err(|_| {
                VaultError::KeychainBackend {
                    backend: "windows-dpapi",
                    reason: "CryptProtectData failed".to_owned(),
                }
            })?;
        for _ in 0..super::MAX_CREATE_RETRIES {
            if self
                .storage
                .create_private_blob_if_absent(&path, &ciphertext)?
            {
                return Ok(created);
            }
            if let Some(existing) = self.load_key(service, account)? {
                return Ok(existing);
            }
        }
        Err(VaultError::Io {
            context: "create Windows DPAPI vault master key",
            source: std::io::Error::other("concurrent modification prevented master key creation"),
        })
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
