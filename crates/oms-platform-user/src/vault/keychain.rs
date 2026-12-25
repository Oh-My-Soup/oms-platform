//! OS keychain master-key store with explicit fail-closed or documented fallback policy.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
mod macos;
mod marker;
#[cfg(windows)]
mod windows;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::process::{Child, Output};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use zeroize::Zeroize;

#[cfg(target_os = "linux")]
use self::linux::LinuxSecretToolBackend;
#[cfg(target_os = "macos")]
use self::macos::MacOsSecurityBackend;
#[cfg(windows)]
use self::windows::WindowsDpapiBackend;
use super::{
    MasterKeyBytes, MasterKeyStore, PrivateFileKeyStore, VaultBackendKind, VaultError, VaultPolicy,
    lock::acquire_vault_lock, validate_identifier,
};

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
///
/// When [`VaultPolicy::PreferOsKeychainWithFileFallback`] is requested, fallback is only allowed
/// before a key exists; once a key is stored, the active backend is recorded atomically inside
/// `fallback_dir` under the vault file lock so later starts never silently diverge onto a second
/// backend.
#[derive(Debug, Clone)]
pub struct OsKeychainKeyStore {
    backend: ActiveBackend,
    /// Directory hosting `.vault.lock` for cross-process key creation/rotation serialization.
    lock_dir: Option<PathBuf>,
    /// Private fallback store tracking `.vault-backend` under
    /// [`VaultPolicy::PreferOsKeychainWithFileFallback`].
    marker_store: Option<PrivateFileKeyStore>,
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
    ///   fallback location is explicit and never guessed in a shared temp directory. Once a key
    ///   exists, the active backend is persisted in a private marker file inside `fallback_dir`;
    ///   later starts fail closed with [`VaultError::KeychainUnavailable`] if a keychain-pinned
    ///   vault cannot reach the OS keychain.
    /// - [`VaultPolicy::PrivateFileOnly`]: requires `fallback_dir: Some(...)` and skips OS
    ///   keychain probing completely.
    pub fn new(policy: VaultPolicy, fallback_dir: Option<PathBuf>) -> Result<Self, VaultError> {
        Self::new_with_os_opener(policy, fallback_dir, Self::open_os_backend)
    }

    fn new_with_os_opener<OpenFn>(
        policy: VaultPolicy,
        fallback_dir: Option<PathBuf>,
        open_os: OpenFn,
    ) -> Result<Self, VaultError>
    where
        OpenFn: FnOnce(Option<&Path>) -> Result<ActiveBackend, VaultError>,
    {
        match policy {
            VaultPolicy::PrivateFileOnly => {
                let dir = require_fallback_dir(fallback_dir)?;
                Ok(Self {
                    backend: ActiveBackend::PrivateFile(PrivateFileKeyStore::new(dir.clone())),
                    lock_dir: Some(dir),
                    marker_store: None,
                })
            }
            VaultPolicy::RequireOsKeychain => {
                let backend = open_os(fallback_dir.as_deref())?;
                let lock_dir = resolve_os_lock_dir(&backend, fallback_dir);
                Ok(Self {
                    backend,
                    lock_dir,
                    marker_store: None,
                })
            }
            VaultPolicy::PreferOsKeychainWithFileFallback => {
                let dir = require_fallback_dir(fallback_dir)?;
                let marker_store = PrivateFileKeyStore::new(dir.clone());
                match marker::read_backend_marker(&marker_store)? {
                    Some(VaultBackendKind::PrivateFile) => Ok(Self {
                        backend: ActiveBackend::PrivateFile(marker_store.clone()),
                        lock_dir: Some(dir),
                        marker_store: Some(marker_store),
                    }),
                    Some(pinned) => {
                        let backend = open_os(Some(&dir)).map_err(|error| match error {
                            VaultError::KeychainUnavailable { reason } => {
                                VaultError::KeychainUnavailable {
                                    reason: format!(
                                        "vault is pinned to OS keychain ({pinned:?}) and cannot fall back to private-file storage: {reason}"
                                    ),
                                }
                            }
                            other => other,
                        })?;
                        Ok(Self {
                            backend,
                            lock_dir: Some(dir),
                            marker_store: Some(marker_store),
                        })
                    }
                    None => {
                        if marker::has_existing_private_file_keys(&marker_store)? {
                            return Ok(Self {
                                backend: ActiveBackend::PrivateFile(marker_store.clone()),
                                lock_dir: Some(dir),
                                marker_store: Some(marker_store),
                            });
                        }
                        match open_os(Some(&dir)) {
                            Ok(backend) => Ok(Self {
                                backend,
                                lock_dir: Some(dir),
                                marker_store: Some(marker_store),
                            }),
                            Err(VaultError::KeychainUnavailable { .. }) => Ok(Self {
                                backend: ActiveBackend::PrivateFile(marker_store.clone()),
                                lock_dir: Some(dir),
                                marker_store: Some(marker_store),
                            }),
                            Err(other) => Err(other),
                        }
                    }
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

    fn open_os_backend(fallback_dir: Option<&Path>) -> Result<ActiveBackend, VaultError> {
        #[cfg(target_os = "linux")]
        {
            let _ = fallback_dir;
            let backend = LinuxSecretToolBackend::probe()?;
            Ok(ActiveBackend::LinuxSecretTool(backend))
        }
        #[cfg(target_os = "macos")]
        {
            let _ = fallback_dir;
            let backend = MacOsSecurityBackend::probe()?;
            Ok(ActiveBackend::MacOsSecurity(backend))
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
                    .join(crate::SHARED_DIR_NAME)
                    .join("vault-dpapi"),
            };
            Ok(ActiveBackend::WindowsDpapi(WindowsDpapiBackend::new(dir)))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = fallback_dir;
            Err(VaultError::KeychainUnavailable {
                reason: "no OS keychain backend is implemented for this platform".to_owned(),
            })
        }
    }

    fn load_key_raw(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<MasterKeyBytes>, VaultError> {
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

    fn store_key_raw(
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

    fn create_key_if_absent_raw(
        &self,
        service: &str,
        account: &str,
        created: MasterKeyBytes,
    ) -> Result<MasterKeyBytes, VaultError> {
        match &self.backend {
            #[cfg(target_os = "linux")]
            ActiveBackend::LinuxSecretTool(backend) => {
                backend.store_key(service, account, &created)?;
                Ok(created)
            }
            #[cfg(target_os = "macos")]
            ActiveBackend::MacOsSecurity(backend) => {
                backend.create_key_if_absent(service, account, &created)
            }
            #[cfg(windows)]
            ActiveBackend::WindowsDpapi(backend) => {
                backend.create_key_if_absent(service, account, created)
            }
            ActiveBackend::PrivateFile(store) => {
                store.create_key_if_absent_locked(service, account, created)
            }
        }
    }

    fn delete_key_raw(&self, service: &str, account: &str) -> Result<bool, VaultError> {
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

    /// The recorded backend. Fails if it is not the kind that this store uses.
    ///
    /// A caller that writes something because of the result must hold the vault lock.
    fn ensure_marker_consistent(&self) -> Result<Option<VaultBackendKind>, VaultError> {
        let Some(marker_store) = &self.marker_store else {
            return Ok(None);
        };
        let recorded = marker::read_backend_marker(marker_store)?;
        if let Some(pinned) = recorded {
            let active = self.active_backend();
            if marker::is_os_keychain_backend(pinned) != marker::is_os_keychain_backend(active) {
                if marker::is_os_keychain_backend(pinned) {
                    return Err(VaultError::KeychainUnavailable {
                        reason: format!(
                            "vault backend marker was pinned to OS keychain ({pinned:?}) by another process; refusing private-file fallback"
                        ),
                    });
                }
                return Err(VaultError::InsecureStorage {
                    path: marker_store
                        .root_dir()
                        .join(marker::BACKEND_MARKER_FILE_NAME),
                    reason:
                        "vault backend marker was pinned to private-file storage by another process"
                            .to_owned(),
                });
            }
        }
        Ok(recorded)
    }

    fn persist_marker_if_needed_locked(
        &self,
        recorded: Option<VaultBackendKind>,
    ) -> Result<(), VaultError> {
        if recorded.is_none()
            && let Some(marker_store) = &self.marker_store
        {
            marker::write_backend_marker(marker_store, self.active_backend())?;
        }
        Ok(())
    }
}

fn resolve_os_lock_dir(backend: &ActiveBackend, fallback_dir: Option<PathBuf>) -> Option<PathBuf> {
    #[cfg(windows)]
    if let ActiveBackend::WindowsDpapi(dpapi) = backend {
        return Some(dpapi.root_dir().to_path_buf());
    }
    #[cfg(not(windows))]
    let _ = backend;

    let dir = fallback_dir
        .or_else(|| crate::data_home().map(|base| base.join(crate::SHARED_DIR_NAME).join("vault")));
    #[cfg(target_os = "linux")]
    {
        dir.or_else(fallback_runtime_lock_dir)
    }
    #[cfg(not(target_os = "linux"))]
    {
        dir
    }
}

#[cfg(target_os = "linux")]
fn fallback_runtime_lock_dir() -> Option<PathBuf> {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")?;
    let path = PathBuf::from(runtime_dir);
    path.is_absolute().then(|| path.join("oms-vault-locks"))
}

impl MasterKeyStore for OsKeychainKeyStore {
    fn load_key(&self, service: &str, account: &str) -> Result<Option<MasterKeyBytes>, VaultError> {
        let loaded = self.load_key_raw(service, account)?;
        if loaded.is_none() || self.marker_store.is_none() {
            return Ok(loaded);
        }

        // Another process can have recorded the other backend after this store was opened.
        if self.ensure_marker_consistent()?.is_none() {
            let _vault_lock = acquire_vault_lock(self.lock_dir.as_deref())?;
            let recorded = self.ensure_marker_consistent()?;
            self.persist_marker_if_needed_locked(recorded)?;
        }

        Ok(loaded)
    }

    fn store_key(
        &self,
        service: &str,
        account: &str,
        key: &MasterKeyBytes,
    ) -> Result<(), VaultError> {
        validate_identifier("service", service)?;
        validate_identifier("account", account)?;
        let _vault_lock = acquire_vault_lock(self.lock_dir.as_deref())?;
        let recorded = self.ensure_marker_consistent()?;
        self.store_key_raw(service, account, key)?;
        self.persist_marker_if_needed_locked(recorded)
    }

    fn delete_key(&self, service: &str, account: &str) -> Result<bool, VaultError> {
        self.delete_key_raw(service, account)
    }

    fn load_or_create_key(
        &self,
        service: &str,
        account: &str,
    ) -> Result<MasterKeyBytes, VaultError> {
        if let Some(existing) = self.load_key(service, account)? {
            return Ok(existing);
        }
        let _vault_lock = acquire_vault_lock(self.lock_dir.as_deref())?;
        let recorded = self.ensure_marker_consistent()?;
        if let Some(existing) = self.load_key_raw(service, account)? {
            self.persist_marker_if_needed_locked(recorded)?;
            return Ok(existing);
        }
        let created = MasterKeyBytes::generate()?;
        let persisted = self.create_key_if_absent_raw(service, account, created)?;
        self.persist_marker_if_needed_locked(recorded)?;
        Ok(persisted)
    }

    fn rotate_key(&self, service: &str, account: &str) -> Result<MasterKeyBytes, VaultError> {
        validate_identifier("service", service)?;
        validate_identifier("account", account)?;
        let _vault_lock = acquire_vault_lock(self.lock_dir.as_deref())?;
        let recorded = self.ensure_marker_consistent()?;
        let rotated = MasterKeyBytes::generate()?;
        self.store_key_raw(service, account, &rotated)?;
        self.persist_marker_if_needed_locked(recorded)?;
        Ok(rotated)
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
            drop(child.kill());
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

#[cfg(all(test, target_os = "linux"))]
mod tests;
