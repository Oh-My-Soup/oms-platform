//! Process-wide and cross-process OS file locking for vault key creation, rotation, and backend
//! marker persistence.

use std::{
    fs::{File, TryLockError},
    io,
    path::Path,
    sync::{Mutex, MutexGuard},
    thread,
    time::{Duration, Instant},
};

use super::{PrivateFileKeyStore, VaultError};

/// Private lock file placed inside the vault / fallback directory to serialize key creation and
/// rotation across processes via non-blocking [`File::try_lock`] with a bounded deadline (`CS-37`).
pub(crate) const VAULT_LOCK_FILE_NAME: &str = ".vault.lock";

/// Maximum duration to wait for an exclusive cross-process vault file lock before failing closed
/// with `ErrorKind::TimedOut` (`CS-37`).
const VAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Polling interval while waiting for another process to release `.vault.lock`.
const VAULT_LOCK_POLL_INTERVAL: Duration = Duration::from_millis(10);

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
/// lock on `<lock_dir>/.vault.lock` within [`VAULT_LOCK_TIMEOUT`].
pub(crate) fn acquire_vault_lock(lock_dir: Option<&Path>) -> Result<VaultLockGuard, VaultError> {
    let process_guard = PROCESS_VAULT_LOCK.lock().map_err(|_| VaultError::Io {
        context: "lock vault master-key operation",
        source: io::Error::other("vault master-key lock is poisoned"),
    })?;

    let file = match lock_dir {
        Some(dir) => {
            let store = PrivateFileKeyStore::new(dir.to_path_buf());
            let lock_file = store.open_private_lock_file(VAULT_LOCK_FILE_NAME)?;
            let lock_path = dir.join(VAULT_LOCK_FILE_NAME);
            try_lock_with_deadline(&lock_file, &lock_path, VAULT_LOCK_TIMEOUT)?;
            Some(lock_file)
        }
        None => None,
    };

    Ok(VaultLockGuard {
        file,
        _process_guard: process_guard,
    })
}

fn try_lock_with_deadline(
    lock_file: &File,
    lock_path: &Path,
    timeout: Duration,
) -> Result<(), VaultError> {
    let started = Instant::now();
    loop {
        match lock_file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => {
                let elapsed = started.elapsed();
                if elapsed >= timeout {
                    return Err(VaultError::Io {
                        context: "acquire exclusive OS lock on vault lock file",
                        source: io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!(
                                "timed out after {timeout:?} waiting for vault lock `{}`",
                                lock_path.display()
                            ),
                        ),
                    });
                }
                let remaining = timeout.saturating_sub(elapsed);
                thread::sleep(remaining.min(VAULT_LOCK_POLL_INTERVAL));
            }
            Err(TryLockError::Error(source)) => {
                return Err(VaultError::Io {
                    context: "acquire exclusive OS lock on vault lock file",
                    source,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn try_lock_with_deadline_times_out_while_held_and_succeeds_after_release() {
        let dir = TempDir::new().unwrap();
        let lock_path = dir.path().join(VAULT_LOCK_FILE_NAME);
        let holder = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        let contender = File::options()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();

        holder.try_lock().unwrap();
        let err =
            try_lock_with_deadline(&contender, &lock_path, Duration::from_millis(30)).unwrap_err();
        match err {
            VaultError::Io { source, .. } => assert_eq!(source.kind(), io::ErrorKind::TimedOut),
            other => panic!("expected TimedOut VaultError::Io, got {other:?}"),
        }

        holder.unlock().unwrap();
        drop(holder);

        try_lock_with_deadline(&contender, &lock_path, Duration::from_millis(100)).unwrap();
        contender.unlock().unwrap();
    }
}
