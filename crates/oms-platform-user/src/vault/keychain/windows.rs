//! Windows DPAPI master-key backend backed by owner-only encrypted blob files.

use std::path::{Path, PathBuf};

use zeroize::Zeroize as _;

use crate::vault::{MasterKeyBytes, PrivateFileKeyStore, VaultError, entry_file_name};

#[derive(Debug, Clone)]
pub(super) struct WindowsDpapiBackend {
    storage: PrivateFileKeyStore,
}

impl WindowsDpapiBackend {
    /// Maximum accepted DPAPI-sealed ciphertext size for a 32-byte master key.
    const MAX_CIPHERTEXT_BYTES: usize = 64 * 1024;

    pub(super) const fn new(dir: PathBuf) -> Self {
        Self {
            storage: PrivateFileKeyStore::new(dir),
        }
    }

    pub(super) fn root_dir(&self) -> &Path {
        self.storage.root_dir()
    }

    fn blob_path(&self, service: &str, account: &str) -> Result<PathBuf, VaultError> {
        let name = entry_file_name(service, account, "dpapi")?;
        Ok(self.storage.root_dir().join(name))
    }

    fn entropy(service: &str, account: &str) -> Vec<u8> {
        format!("oms-master-key-v1:{service}:{account}").into_bytes()
    }

    pub(super) fn load_key(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<MasterKeyBytes>, VaultError> {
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
        plaintext.zeroize();
        key.map(Some)
    }

    pub(super) fn store_key(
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

    pub(super) fn delete_key(&self, service: &str, account: &str) -> Result<bool, VaultError> {
        let path = self.blob_path(service, account)?;
        self.storage.delete_private_blob(&path)
    }

    pub(super) fn create_key_if_absent(
        &self,
        service: &str,
        account: &str,
        created: MasterKeyBytes,
    ) -> Result<MasterKeyBytes, VaultError> {
        let path = self.blob_path(service, account)?;
        let entropy = Self::entropy(service, account);
        let ciphertext =
            crate::windows::dpapi_protect(created.as_bytes(), &entropy).map_err(|_| {
                VaultError::KeychainBackend {
                    backend: "windows-dpapi",
                    reason: "CryptProtectData failed".to_owned(),
                }
            })?;
        for _ in 0..crate::vault::MAX_CREATE_RETRIES {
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
