//! Process-wide and cross-process OS file locking for vault key creation, rotation, and backend
//! marker persistence.

use std::{
    fs::File,
    io,
    path::Path,
    sync::{Mutex, MutexGuard},
};

use super::{PrivateFileKeyStore, VaultError};

/// Private lock file placed inside the vault / fallback directory to serialize key creation and
/// rotation across processes via [`File::lock`].
pub(crate) const VAULT_LOCK_FILE_NAME: &str = ".vault.lock";

/// Serializes vault mutations across threads within this process before acquiring any OS file
/// lock, guaranteeing consistent lock ordering across all store instances.
static PROCESS_VAULT_LOCK: Mutex<()> = Mutex::new(());

/// RAII guard holding the in-process vault mutex and (when backed by a directory) an exclusive OS
/// file lock on `.vault.lock`.
pub(crate) struct VaultLockGuard {
    file: Option<File>,
    _process_guard: MutexGuard<'static, ()>,
}

impl Drop for VaultLockGuard {
    fn drop(&mut self) {
        if let Some(file) = self.file.take() {
            // Release the OS file lock and close the descriptor before releasing the process mutex.
            drop(file.unlock());
            drop(file);
        }
    }
}

/// Acquires only the in-process vault lock (for custom [`super::MasterKeyStore`] implementations
/// that have no filesystem directory).
pub(crate) fn acquire_process_lock() -> Result<VaultLockGuard, VaultError> {
    let process_guard = PROCESS_VAULT_LOCK.lock().map_err(|_| VaultError::Io {
        context: "lock vault master-key operation",
        source: io::Error::other("vault master-key lock is poisoned"),
    })?;
    Ok(VaultLockGuard {
        file: None,
        _process_guard: process_guard,
    })
}

/// Acquires the process-wide vault mutex and, when `lock_dir` is `Some`, an exclusive OS file
/// lock (`File::lock`) on `<lock_dir>/.vault.lock`.
pub(crate) fn acquire_vault_lock(lock_dir: Option<&Path>) -> Result<VaultLockGuard, VaultError> {
    let process_guard = PROCESS_VAULT_LOCK.lock().map_err(|_| VaultError::Io {
        context: "lock vault master-key operation",
        source: io::Error::other("vault master-key lock is poisoned"),
    })?;

    let file = match lock_dir {
        Some(dir) => {
            let store = PrivateFileKeyStore::new(dir.to_path_buf());
            let lock_file = store.open_private_lock_file(VAULT_LOCK_FILE_NAME)?;
            lock_file.lock().map_err(|source| VaultError::Io {
                context: "acquire exclusive OS lock on vault lock file",
                source,
            })?;
            Some(lock_file)
        }
        None => None,
    };

    Ok(VaultLockGuard {
        file,
        _process_guard: process_guard,
    })
}
