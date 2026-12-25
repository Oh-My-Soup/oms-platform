//! Private backend-selection marker for [`super::VaultPolicy::PreferOsKeychainWithFileFallback`].
//!
//! Once a key exists in either the host OS keychain or the private-file fallback store, the chosen
//! backend is recorded atomically inside `fallback_dir` under the vault file lock. Subsequent
//! starts fail closed with [`super::VaultError::KeychainUnavailable`] instead of silently falling
//! back to a second, empty backend and minting a diverging master key.

use std::{fs, io::ErrorKind, path::Path};

use super::{PrivateFileKeyStore, VaultBackendKind, VaultError};

/// Filename of the private backend marker inside `fallback_dir`.
pub(super) const BACKEND_MARKER_FILE_NAME: &str = ".vault-backend";

/// Maximum accepted byte length for the backend marker file.
const MAX_MARKER_BYTES: usize = 64;

const TAG_LINUX_SECRET_SERVICE: &str = "linux-secret-service";
const TAG_MACOS_KEYCHAIN: &str = "macos-keychain";
const TAG_WINDOWS_DPAPI: &str = "windows-dpapi";
const TAG_PRIVATE_FILE: &str = "private-file";

/// Returns `true` when `kind` is an OS keychain backend rather than the plain private-file store.
pub(super) const fn is_os_keychain_backend(kind: VaultBackendKind) -> bool {
    !matches!(kind, VaultBackendKind::PrivateFile)
}

/// Reads the persisted backend marker from `store`, returning `Ok(None)` if no marker exists yet.
///
/// Fails closed with [`VaultError::InsecureStorage`] if the marker is a symlink, has loose
/// permissions, or contains unrecognized contents.
pub(super) fn read_backend_marker(
    store: &PrivateFileKeyStore,
) -> Result<Option<VaultBackendKind>, VaultError> {
    let marker_path = store.root_dir().join(BACKEND_MARKER_FILE_NAME);
    let Some(bytes) = store.read_private_blob(&marker_path, MAX_MARKER_BYTES)? else {
        return Ok(None);
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| VaultError::InsecureStorage {
        path: marker_path.clone(),
        reason: "vault backend marker is not valid UTF-8".to_owned(),
    })?;
    let parsed = parse_backend_tag(text.trim()).ok_or_else(|| VaultError::InsecureStorage {
        path: marker_path,
        reason: "vault backend marker contains an unrecognized backend identifier".to_owned(),
    })?;
    Ok(Some(parsed))
}

/// Atomically writes the active backend marker inside `store`.
///
/// Callers must hold the vault file lock while calling this function.
pub(super) fn write_backend_marker(
    store: &PrivateFileKeyStore,
    kind: VaultBackendKind,
) -> Result<(), VaultError> {
    let marker_path = store.root_dir().join(BACKEND_MARKER_FILE_NAME);
    let payload = format!("{}\n", backend_tag(kind));
    store.write_private_blob(&marker_path, payload.as_bytes())
}

/// Returns `true` if `store.root_dir()` already exists and holds at least one `v1-*.key` file.
///
/// Used when no marker file exists yet so vaults created before backend markers were introduced
/// keep using private-file storage instead of silently switching to an empty OS keychain.
pub(super) fn has_existing_private_file_keys(
    store: &PrivateFileKeyStore,
) -> Result<bool, VaultError> {
    if !store.verify_existing_dir()? {
        return Ok(false);
    }
    let entries = match fs::read_dir(store.root_dir()) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(source) => {
            return Err(VaultError::Io {
                context: "inspect fallback vault directory for existing keys",
                source,
            });
        }
    };
    for entry in entries {
        let entry = entry.map_err(|source| VaultError::Io {
            context: "read fallback vault directory entry",
            source,
        })?;
        let name = entry.file_name();
        if let Some(text) = name.to_str()
            && text.starts_with("v1-")
            && Path::new(text)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("key"))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

const fn backend_tag(kind: VaultBackendKind) -> &'static str {
    match kind {
        VaultBackendKind::LinuxSecretService => TAG_LINUX_SECRET_SERVICE,
        VaultBackendKind::MacOsKeychain => TAG_MACOS_KEYCHAIN,
        VaultBackendKind::WindowsDpapi => TAG_WINDOWS_DPAPI,
        VaultBackendKind::PrivateFile => TAG_PRIVATE_FILE,
    }
}

fn parse_backend_tag(tag: &str) -> Option<VaultBackendKind> {
    match tag {
        TAG_LINUX_SECRET_SERVICE => Some(VaultBackendKind::LinuxSecretService),
        TAG_MACOS_KEYCHAIN => Some(VaultBackendKind::MacOsKeychain),
        TAG_WINDOWS_DPAPI => Some(VaultBackendKind::WindowsDpapi),
        TAG_PRIVATE_FILE => Some(VaultBackendKind::PrivateFile),
        _ => None,
    }
}
