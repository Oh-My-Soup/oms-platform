//! macOS Keychain master-key backend via `/usr/bin/security`.

use std::{
    path::PathBuf,
    process::{Command, Stdio},
};

use zeroize::Zeroize;

use super::{has_non_whitespace, write_secret_and_reap};
use crate::vault::{
    MasterKeyBytes, VaultError, decode_key_hex, encode_key_hex, validate_identifier,
};

#[derive(Debug, Clone)]
pub(super) struct MacOsSecurityBackend {
    pub(super) executable: PathBuf,
}

impl MacOsSecurityBackend {
    const ERR_SEC_ITEM_NOT_FOUND: i32 = 44;
    #[cfg(target_os = "macos")]
    const SECURITY_PATH: &str = "/usr/bin/security";

    #[cfg(target_os = "macos")]
    pub(super) fn probe() -> Result<Self, VaultError> {
        Self::probe_executable(PathBuf::from(Self::SECURITY_PATH))
    }

    pub(super) fn probe_executable(executable: PathBuf) -> Result<Self, VaultError> {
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

    pub(super) fn load_key(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<MasterKeyBytes>, VaultError> {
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

    pub(super) fn store_key(
        &self,
        service: &str,
        account: &str,
        key: &MasterKeyBytes,
    ) -> Result<(), VaultError> {
        self.store_key_with_mode(service, account, key, true)
            .map(|_| ())
    }

    pub(super) fn create_key_if_absent(
        &self,
        service: &str,
        account: &str,
        key: &MasterKeyBytes,
    ) -> Result<MasterKeyBytes, VaultError> {
        self.store_key_with_mode(service, account, key, false)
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

    pub(super) fn delete_key(&self, service: &str, account: &str) -> Result<bool, VaultError> {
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
