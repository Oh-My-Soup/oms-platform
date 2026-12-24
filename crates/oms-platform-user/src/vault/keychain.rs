//! OS keychain master-key store with explicit fail-closed or documented fallback policy.

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::process::{Command, Stdio};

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
}

fn require_fallback_dir(fallback_dir: Option<PathBuf>) -> Result<PathBuf, VaultError> {
    fallback_dir.ok_or_else(|| VaultError::InsecureStorage {
        path: PathBuf::new(),
        reason: "an explicit private fallback directory is required for this vault policy"
            .to_owned(),
    })
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
struct LinuxSecretToolBackend {
    executable: PathBuf,
}

#[cfg(target_os = "linux")]
impl LinuxSecretToolBackend {
    fn probe() -> Result<Self, VaultError> {
        let executable = find_secret_tool().ok_or_else(|| VaultError::KeychainUnavailable {
            reason: "`secret-tool` executable was not found in PATH".to_owned(),
        })?;
        if !has_session_dbus() {
            return Err(VaultError::KeychainUnavailable {
                reason: "no active user D-Bus session bus for Secret Service".to_owned(),
            });
        }
        Ok(Self { executable })
    }

    fn load_key(&self, service: &str, account: &str) -> Result<Option<MasterKeyBytes>, VaultError> {
        validate_identifier("service", service)?;
        validate_identifier("account", account)?;

        let mut output = Command::new(&self.executable)
            .args(["lookup", "oms-service", service, "oms-account", account])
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
            return decoded.map(Some);
        }

        output.stdout.zeroize();
        // `secret-tool lookup` exits with code 1 and empty stderr when the entry does not exist.
        if output.status.code() == Some(1) && output.stderr.is_empty() {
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
        let mut child = Command::new(&self.executable)
            .args([
                "store",
                "--label",
                &label,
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
        let write_result = child.stdin.take().map_or_else(
            || {
                Err(VaultError::KeychainBackend {
                    backend: "secret-tool",
                    reason: "stdin pipe was unavailable".to_owned(),
                })
            },
            |mut stdin| {
                stdin
                    .write_all(hex.as_bytes())
                    .map_err(|source| VaultError::Io {
                        context: "write secret-tool stdin",
                        source,
                    })
            },
        );
        hex.zeroize();
        write_result?;

        let output = child.wait_with_output().map_err(|source| VaultError::Io {
            context: "wait secret-tool store",
            source,
        })?;
        if !output.status.success() {
            return Err(VaultError::KeychainBackend {
                backend: "secret-tool",
                reason: format!("store exited with status {}", output.status),
            });
        }
        Ok(())
    }

    fn delete_key(&self, service: &str, account: &str) -> Result<bool, VaultError> {
        validate_identifier("service", service)?;
        validate_identifier("account", account)?;

        let existed = self.load_key(service, account)?.is_some();
        if !existed {
            return Ok(false);
        }
        let status = Command::new(&self.executable)
            .args(["clear", "oms-service", service, "oms-account", account])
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
}

#[cfg(target_os = "linux")]
fn find_secret_tool() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join("secret-tool");
        if candidate.is_file() {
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
    let uid = crate::unix::effective_user_id();
    PathBuf::from(format!("/run/user/{uid}/bus")).exists()
}

#[cfg(target_os = "macos")]
#[derive(Debug, Clone)]
struct MacOsSecurityBackend {
    executable: PathBuf,
}

#[cfg(target_os = "macos")]
impl MacOsSecurityBackend {
    const ERR_SEC_ITEM_NOT_FOUND: i32 = 44;
    const SECURITY_PATH: &str = "/usr/bin/security";

    fn probe() -> Result<Self, VaultError> {
        let executable = PathBuf::from(Self::SECURITY_PATH);
        if !executable.is_file() {
            return Err(VaultError::KeychainUnavailable {
                reason: "`/usr/bin/security` was not found".to_owned(),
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
            return decoded.map(Some);
        }

        output.stdout.zeroize();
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
        validate_identifier("service", service)?;
        validate_identifier("account", account)?;

        // Use interactive `-i` mode so the hex secret is transmitted over stdin instead of `argv`.
        let mut child = Command::new(&self.executable)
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
        let mut script = format!("add-generic-password -U -s {service} -a {account} -w {hex}\n");
        hex.zeroize();

        let write_result = child.stdin.take().map_or_else(
            || {
                Err(VaultError::KeychainBackend {
                    backend: "security",
                    reason: "stdin pipe was unavailable".to_owned(),
                })
            },
            |mut stdin| {
                stdin
                    .write_all(script.as_bytes())
                    .map_err(|source| VaultError::Io {
                        context: "write security -i stdin",
                        source,
                    })
            },
        );
        script.zeroize();
        write_result?;

        let output = child.wait_with_output().map_err(|source| VaultError::Io {
            context: "wait security -i",
            source,
        })?;
        if !output.status.success() {
            return Err(VaultError::KeychainBackend {
                backend: "security",
                reason: format!("add-generic-password exited with status {}", output.status),
            });
        }
        Ok(())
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
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt as _};

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn linux_secret_tool_backend_round_trips_secret_via_stdin_without_argv_exposure() {
        let dir = TempDir::new().unwrap();
        let data_file = dir.path().join("stored.hex");
        let argv_log = dir.path().join("argv.log");
        let script = dir.path().join("fake-secret-tool");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> '{}'\n\
                 cmd=\"$1\"\n\
                 case \"$cmd\" in\n\
                   store)\n\
                     cat > '{}'\n\
                     exit 0\n\
                     ;;\n\
                   lookup)\n\
                     if [ -f '{}' ]; then\n\
                       cat '{}'\n\
                       exit 0\n\
                     fi\n\
                     exit 1\n\
                     ;;\n\
                   clear)\n\
                     rm -f '{}'\n\
                     exit 0\n\
                     ;;\n\
                   *)\n\
                     exit 2\n\
                     ;;\n\
                 esac\n",
                argv_log.display(),
                data_file.display(),
                data_file.display(),
                data_file.display(),
                data_file.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();

        let backend = LinuxSecretToolBackend { executable: script };
        assert_eq!(backend.load_key("oms.auth", "default").unwrap(), None);

        let key = MasterKeyBytes::from_array([0xAB; 32]);
        backend.store_key("oms.auth", "default", &key).unwrap();
        assert_eq!(
            backend.load_key("oms.auth", "default").unwrap(),
            Some(key.clone())
        );

        // Verify the hex secret was NEVER passed in command-line arguments.
        let logged_argv = fs::read_to_string(&argv_log).unwrap();
        assert!(!logged_argv.contains("abababab"));

        assert!(backend.delete_key("oms.auth", "default").unwrap());
        assert!(!backend.delete_key("oms.auth", "default").unwrap());
        assert_eq!(backend.load_key("oms.auth", "default").unwrap(), None);
    }
}
