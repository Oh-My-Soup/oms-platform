//! Hardened private-file master-key store (`0600` files inside a verified `0700` directory on
//! Unix; owner-only ACLs on Windows).

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt as _;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Read},
    path::{Path, PathBuf},
};

use zeroize::Zeroize;

use super::{MASTER_KEY_LEN, MasterKeyBytes, MasterKeyStore, VaultError, entry_file_name};
use crate::{data_home, private, sync_directory};

/// File-backed [`MasterKeyStore`] storing 32-byte keys atomically inside a verified private user
/// directory.
///
/// Fails closed with [`VaultError::InsecureStorage`] whenever:
/// - the vault directory or key file is a symlink or junction,
/// - the vault directory is not a regular directory or is accessible by other users (must be
///   `0700` on Unix / owner-only ACL on Windows),
/// - an existing key file is not a regular file or is accessible by other users (must be `0600`
///   on Unix / owner-only ACL on Windows), or
/// - ownership does not match the current user (or administrative/system accounts on Windows).
#[derive(Debug, Clone)]
pub struct PrivateFileKeyStore {
    root_dir: PathBuf,
}

impl PrivateFileKeyStore {
    /// Creates a [`PrivateFileKeyStore`] rooted at `root_dir`.
    ///
    /// Does not create `root_dir` immediately; directory creation and strict permission checks
    /// run on first access and before every read, write, or delete.
    #[must_use]
    pub const fn new(root_dir: PathBuf) -> Self {
        Self { root_dir }
    }

    /// Creates a [`PrivateFileKeyStore`] under `<data_home>/<app_dir>/vault`.
    pub fn in_user_data_dir(app_dir: &str) -> Result<Self, VaultError> {
        super::validate_identifier("app_dir", app_dir)?;
        let base = data_home().ok_or_else(|| VaultError::InsecureStorage {
            path: PathBuf::new(),
            reason: "unable to determine an absolute user data directory".to_owned(),
        })?;
        Ok(Self {
            root_dir: base.join(app_dir).join("vault"),
        })
    }

    /// Returns the vault root directory path.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Resolves the exact file path for `(service, account)` beneath `self.root_dir`.
    pub fn key_path(&self, service: &str, account: &str) -> Result<PathBuf, VaultError> {
        let name = entry_file_name(service, account, "key")?;
        Ok(self.root_dir.join(name))
    }

    /// Verifies an existing `root_dir` is a real directory with strictly private permissions.
    ///
    /// Returns `Ok(false)` if `root_dir` does not exist yet.
    pub(crate) fn verify_existing_dir(&self) -> Result<bool, VaultError> {
        let meta = match fs::symlink_metadata(&self.root_dir) {
            Ok(meta) => meta,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
            Err(source) => {
                return Err(VaultError::Io {
                    context: "inspect vault directory",
                    source,
                });
            }
        };
        if meta.file_type().is_symlink() {
            return Err(VaultError::InsecureStorage {
                path: self.root_dir.clone(),
                reason: "vault directory must not be a symlink".to_owned(),
            });
        }
        if !meta.is_dir() {
            return Err(VaultError::InsecureStorage {
                path: self.root_dir.clone(),
                reason: "vault path is not a directory".to_owned(),
            });
        }
        check_private_strict(&self.root_dir)?;
        Ok(true)
    }

    /// Ensures `root_dir` exists as a private directory (`0700` / owner-only ACL) and verifies
    /// its permissions strictly before returning.
    pub(crate) fn ensure_private_dir(&self) -> Result<(), VaultError> {
        private::create_dir_all(&self.root_dir)
            .map_err(|error| map_storage_error(&self.root_dir, "create vault directory", error))?;
        let exists = self.verify_existing_dir()?;
        if !exists {
            return Err(VaultError::InsecureStorage {
                path: self.root_dir.clone(),
                reason: "vault directory vanished after creation".to_owned(),
            });
        }
        Ok(())
    }

    /// Stores arbitrary private bytes atomically at `path` inside the verified vault directory.
    pub(crate) fn write_private_blob(&self, path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
        self.ensure_private_dir()?;
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                verify_existing_file_meta(path, &meta)?;
                check_private_strict(path)?;
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(source) => {
                return Err(VaultError::Io {
                    context: "inspect existing vault key file",
                    source,
                });
            }
        }
        private::replace_file(path, bytes)
            .map_err(|error| map_storage_error(path, "write vault key file", error))
    }

    /// Atomically creates a new private file at `path` with `bytes` only if `path` does not
    /// already exist.
    ///
    /// Returns `Ok(true)` if this call created `path`, or `Ok(false)` if an entry already existed
    /// at `path` (leaving it untouched).
    pub(crate) fn create_private_blob_if_absent(
        &self,
        path: &Path,
        bytes: &[u8],
    ) -> Result<bool, VaultError> {
        self.ensure_private_dir()?;
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                verify_existing_file_meta(path, &meta)?;
                check_private_strict(path)?;
                return Ok(false);
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(source) => {
                return Err(VaultError::Io {
                    context: "inspect existing vault key file",
                    source,
                });
            }
        }
        private::create_file_if_absent(path, bytes)
            .map_err(|error| map_storage_error(path, "create vault key file", error))
    }

    fn load_or_create_key_with<F>(
        &self,
        service: &str,
        account: &str,
        before_create: F,
    ) -> Result<MasterKeyBytes, VaultError>
    where
        F: FnOnce(),
    {
        if let Some(existing) = self.load_key(service, account)? {
            return Ok(existing);
        }
        let _creation_guard = super::lock_in_process_creation()?;
        if let Some(existing) = self.load_key(service, account)? {
            return Ok(existing);
        }
        let path = self.key_path(service, account)?;
        let created = MasterKeyBytes::generate()?;
        before_create();
        for _ in 0..super::MAX_CREATE_RETRIES {
            if self.create_private_blob_if_absent(&path, created.as_bytes())? {
                return Ok(created);
            }
            if let Some(existing) = self.load_key(service, account)? {
                return Ok(existing);
            }
        }
        Err(VaultError::Io {
            context: "create vault master key",
            source: io::Error::other("concurrent modification prevented master key creation"),
        })
    }

    /// Reads up to `max_bytes` from a verified private regular file at `path`, returning `Ok(None)`
    /// when absent or failing closed if permissions/ownership/symlink checks fail or the file
    /// exceeds `max_bytes`.
    pub(crate) fn read_private_blob(
        &self,
        path: &Path,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, VaultError> {
        if !self.verify_existing_dir()? {
            return Ok(None);
        }
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(VaultError::Io {
                    context: "inspect vault key file",
                    source,
                });
            }
        };
        verify_existing_file_meta(path, &meta)?;
        check_private_strict(path)?;

        let file = open_regular_nofollow(path)?;
        verify_opened_file(path, &file)?;

        let read_limit = u64::try_from(max_bytes)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let mut buffer = Vec::with_capacity(max_bytes.min(1024));
        file.take(read_limit)
            .read_to_end(&mut buffer)
            .map_err(|source| VaultError::Io {
                context: "read vault key file",
                source,
            })?;
        if buffer.len() > max_bytes {
            buffer.zeroize();
            return Err(VaultError::InvalidKeyMaterial {
                reason: "vault key file exceeds maximum permitted byte length",
            });
        }
        Ok(Some(buffer))
    }

    /// Deletes a verified private file at `path` inside the verified vault directory.
    pub(crate) fn delete_private_blob(&self, path: &Path) -> Result<bool, VaultError> {
        if !self.verify_existing_dir()? {
            return Ok(false);
        }
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
            Err(source) => {
                return Err(VaultError::Io {
                    context: "inspect vault key file for deletion",
                    source,
                });
            }
        };
        verify_existing_file_meta(path, &meta)?;
        check_private_strict(path)?;

        match fs::remove_file(path) {
            Ok(()) => {
                sync_directory(&self.root_dir).map_err(|source| VaultError::Io {
                    context: "sync vault directory after delete",
                    source,
                })?;
                Ok(true)
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
            Err(source) => Err(VaultError::Io {
                context: "remove vault key file",
                source,
            }),
        }
    }
}

impl MasterKeyStore for PrivateFileKeyStore {
    fn load_key(&self, service: &str, account: &str) -> Result<Option<MasterKeyBytes>, VaultError> {
        let path = self.key_path(service, account)?;
        let Some(mut bytes) = self.read_private_blob(&path, MASTER_KEY_LEN)? else {
            return Ok(None);
        };
        let key = MasterKeyBytes::from_slice(&bytes);
        bytes.zeroize();
        key.map(Some)
    }

    fn store_key(
        &self,
        service: &str,
        account: &str,
        key: &MasterKeyBytes,
    ) -> Result<(), VaultError> {
        let path = self.key_path(service, account)?;
        self.write_private_blob(&path, key.as_bytes())
    }

    fn delete_key(&self, service: &str, account: &str) -> Result<bool, VaultError> {
        let path = self.key_path(service, account)?;
        self.delete_private_blob(&path)
    }

    fn load_or_create_key(
        &self,
        service: &str,
        account: &str,
    ) -> Result<MasterKeyBytes, VaultError> {
        self.load_or_create_key_with(service, account, || {})
    }
}

/// Opens (or creates) a hardened `0600` lock file inside a verified `0700` directory and acquires
/// an exclusive OS file lock (`flock`) on it for cross-process creation serialization.
#[cfg(target_os = "linux")]
pub(crate) fn acquire_exclusive_lock_file(dir: &Path, file_name: &str) -> Result<File, VaultError> {
    let store = PrivateFileKeyStore::new(dir.to_path_buf());
    store.ensure_private_dir()?;
    let lock_path = dir.join(file_name);
    match fs::symlink_metadata(&lock_path) {
        Ok(meta) => {
            verify_existing_file_meta(&lock_path, &meta)?;
            check_private_strict(&lock_path)?;
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(source) => {
            return Err(VaultError::Io {
                context: "inspect vault creation lock file",
                source,
            });
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .map_err(|error| {
            if error.raw_os_error() == Some(libc::ELOOP) {
                return VaultError::InsecureStorage {
                    path: lock_path.clone(),
                    reason: "refused symlink while opening vault creation lock file".to_owned(),
                };
            }
            map_storage_error(&lock_path, "open vault creation lock file", error)
        })?;
    verify_opened_file(&lock_path, &file)?;
    file.lock().map_err(|source| VaultError::Io {
        context: "lock vault creation lock file",
        source,
    })?;
    Ok(file)
}

fn verify_existing_file_meta(path: &Path, meta: &fs::Metadata) -> Result<(), VaultError> {
    if meta.file_type().is_symlink() {
        return Err(VaultError::InsecureStorage {
            path: path.to_path_buf(),
            reason: "vault key file must not be a symlink".to_owned(),
        });
    }
    if !meta.is_file() {
        return Err(VaultError::InsecureStorage {
            path: path.to_path_buf(),
            reason: "vault key path must be a regular file".to_owned(),
        });
    }
    Ok(())
}

fn check_private_strict(path: &Path) -> Result<(), VaultError> {
    private::check_private(path)
        .map_err(|error| map_storage_error(path, "verify private permissions", error))
}

fn open_regular_nofollow(path: &Path) -> Result<File, VaultError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    #[cfg(windows)]
    options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);

    options.open(path).map_err(|error| {
        #[cfg(unix)]
        if error.raw_os_error() == Some(libc::ELOOP) {
            return VaultError::InsecureStorage {
                path: path.to_path_buf(),
                reason: "refused symlink while opening vault key file".to_owned(),
            };
        }
        map_storage_error(path, "open vault key file", error)
    })
}

fn verify_opened_file(path: &Path, file: &File) -> Result<(), VaultError> {
    let meta = file.metadata().map_err(|source| VaultError::Io {
        context: "stat opened vault key file",
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(VaultError::InsecureStorage {
            path: path.to_path_buf(),
            reason: "opened vault target is not a regular file".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        const ACCESSIBLE_BY_OTHERS: u32 = 0o077;
        let expected_uid = crate::unix::effective_user_id();
        if meta.uid() != expected_uid {
            return Err(VaultError::InsecureStorage {
                path: path.to_path_buf(),
                reason: format!(
                    "opened vault key file belongs to user {}, not {expected_uid}",
                    meta.uid()
                ),
            });
        }
        if meta.mode() & ACCESSIBLE_BY_OTHERS != 0 {
            return Err(VaultError::InsecureStorage {
                path: path.to_path_buf(),
                reason: "opened vault key file is accessible by other users".to_owned(),
            });
        }
    }
    Ok(())
}

fn map_storage_error(path: &Path, context: &'static str, error: io::Error) -> VaultError {
    match error.kind() {
        ErrorKind::PermissionDenied | ErrorKind::InvalidInput | ErrorKind::NotADirectory => {
            VaultError::InsecureStorage {
                path: path.to_path_buf(),
                reason: error.to_string(),
            }
        }
        _ => VaultError::Io {
            context,
            source: error,
        },
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn load_or_create_converges_without_clobbering_when_another_process_creates_key_first() {
        let temp = TempDir::new().unwrap();
        let vault_dir = temp.path().join("vault");
        let process_a = PrivateFileKeyStore::new(vault_dir.clone());
        let process_b = PrivateFileKeyStore::new(vault_dir);
        let winner_key = MasterKeyBytes::from_array([0x42; MASTER_KEY_LEN]);
        let key_path = process_a.key_path("oms.auth", "raced").unwrap();

        // Simulate Process B observing `load_key == None` and generating its own candidate key,
        // while Process A wins and publishes `winner_key` right before Process B publishes.
        let returned_by_b = process_b
            .load_or_create_key_with("oms.auth", "raced", || {
                assert!(
                    process_a
                        .create_private_blob_if_absent(&key_path, winner_key.as_bytes())
                        .unwrap()
                );
            })
            .unwrap();

        assert_eq!(returned_by_b, winner_key);
        assert_eq!(
            process_a.load_key("oms.auth", "raced").unwrap(),
            Some(winner_key)
        );
    }
}
