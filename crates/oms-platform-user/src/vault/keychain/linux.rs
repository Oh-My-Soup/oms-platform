//! Linux Secret Service master-key backend via `secret-tool`.

use std::{
    ffi::OsStr,
    fs,
    io::Read as _,
    os::unix::fs::FileTypeExt as _,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use zeroize::Zeroize;

use super::{has_non_whitespace, write_secret_and_reap};
use crate::vault::{
    MasterKeyBytes, VaultError, decode_key_hex, encode_key_hex, validate_identifier,
};

enum LookupOutcome {
    Found(MasterKeyBytes),
    EmptyExitOne,
}

#[derive(Debug, Clone)]
pub(super) struct LinuxSecretToolBackend {
    pub(super) executable: PathBuf,
}

impl LinuxSecretToolBackend {
    const MAX_PROBE_STDERR_BYTES: u64 = 4_096;
    const PROBE_POLL_INTERVAL: Duration = Duration::from_millis(10);
    /// Bounded wait for the live `org.freedesktop.secrets` probe before treating it as
    /// unavailable (`CS-37`).
    const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

    pub(super) fn probe() -> Result<Self, VaultError> {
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

    pub(super) fn probe_executable(
        executable: PathBuf,
        timeout: Duration,
    ) -> Result<Self, VaultError> {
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
                        drop(child.kill());
                        drop(child.wait());
                        return Err(VaultError::KeychainUnavailable {
                            reason: "timed out waiting for org.freedesktop.secrets via secret-tool"
                                .to_owned(),
                        });
                    }
                    thread::sleep(Self::PROBE_POLL_INTERVAL);
                }
                Err(source) => {
                    drop(child.kill());
                    drop(child.wait());
                    return Err(VaultError::KeychainUnavailable {
                        reason: format!("secret-tool probe failed while waiting: {source}"),
                    });
                }
            }
        };

        let mut stderr = Vec::new();
        if let Some(err_pipe) = child.stderr.take() {
            drop(
                err_pipe
                    .take(Self::MAX_PROBE_STDERR_BYTES)
                    .read_to_end(&mut stderr),
            );
        }

        // `secret-tool lookup` exits 0 if found, or exits 1 with empty stderr if the service is
        // live and the entry simply does not exist. Any stderr output (e.g. ServiceUnknown) or
        // other exit code indicates no working `org.freedesktop.secrets` service.
        if status.success() || (status.code() == Some(1) && !has_non_whitespace(&stderr)) {
            return Ok(Self { executable });
        }
        Err(VaultError::KeychainUnavailable {
            reason: format!(
                "org.freedesktop.secrets is unavailable (secret-tool probe exited with status {status})"
            ),
        })
    }

    pub(super) fn load_key(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<MasterKeyBytes>, VaultError> {
        validate_identifier("service", service)?;
        validate_identifier("account", account)?;

        match self.lookup_once(service, account)? {
            LookupOutcome::Found(key) => Ok(Some(key)),
            LookupOutcome::EmptyExitOne => self.verify_absent_or_retry_lookup(service, account),
        }
    }

    fn lookup_once(&self, service: &str, account: &str) -> Result<LookupOutcome, VaultError> {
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
            return decoded.map(LookupOutcome::Found);
        }

        let has_stdout = has_non_whitespace(&output.stdout);
        let has_stderr = has_non_whitespace(&output.stderr);
        output.stdout.zeroize();
        output.stderr.zeroize();
        // `secret-tool lookup` exits with code 1 and empty output both when the entry does not
        // exist and when it exists in a locked keyring whose unlock prompt was dismissed.
        if output.status.code() == Some(1) && !has_stdout && !has_stderr {
            return Ok(LookupOutcome::EmptyExitOne);
        }
        Err(VaultError::KeychainBackend {
            backend: "secret-tool",
            reason: format!("lookup exited with status {}", output.status),
        })
    }

    fn verify_absent_or_retry_lookup(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<MasterKeyBytes>, VaultError> {
        let mut search_output = Command::new(&self.executable)
            .args([
                "search",
                "--",
                "oms-service",
                service,
                "oms-account",
                account,
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|source| VaultError::Io {
                context: "invoke secret-tool search",
                source,
            })?;
        let decision = classify_secret_tool_search_output(
            search_output.status.code(),
            &search_output.stdout,
            &search_output.stderr,
        );
        search_output.stdout.zeroize();
        search_output.stderr.zeroize();
        match decision {
            Ok(()) => Ok(None),
            Err(search_err) => {
                // Another process may have stored the key between our initial `lookup` and
                // `search`. Retry `lookup` once before reporting a locked keyring so concurrent
                // first-time starts return the newly created key instead of failing spuriously.
                if let LookupOutcome::Found(key) = self.lookup_once(service, account)? {
                    return Ok(Some(key));
                }
                Err(search_err)
            }
        }
    }

    pub(super) fn store_key(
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

    fn lookup_presence_once(
        &self,
        service: &str,
        account: &str,
    ) -> Result<Option<bool>, VaultError> {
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
            return Ok(Some(true));
        }
        if output.status.code() == Some(1) && !has_stderr {
            return Ok(None);
        }
        Err(VaultError::KeychainBackend {
            backend: "secret-tool",
            reason: format!("lookup exited with status {}", output.status),
        })
    }

    fn entry_exists(&self, service: &str, account: &str) -> Result<bool, VaultError> {
        if let Some(present) = self.lookup_presence_once(service, account)? {
            return Ok(present);
        }
        let mut search_output = Command::new(&self.executable)
            .args([
                "search",
                "--",
                "oms-service",
                service,
                "oms-account",
                account,
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|source| VaultError::Io {
                context: "invoke secret-tool search",
                source,
            })?;
        let decision = classify_secret_tool_search_output(
            search_output.status.code(),
            &search_output.stdout,
            &search_output.stderr,
        );
        search_output.stdout.zeroize();
        search_output.stderr.zeroize();
        match decision {
            Ok(()) => Ok(false),
            Err(search_err) => {
                if self.lookup_presence_once(service, account)? == Some(true) {
                    return Ok(true);
                }
                Err(search_err)
            }
        }
    }

    pub(super) fn delete_key(&self, service: &str, account: &str) -> Result<bool, VaultError> {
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
}

/// Classifies `secret-tool search` (invoked without `--unlock`) output when `lookup` exited 1
/// with empty output.
///
/// Only confirms absence (`Ok(())`) when `search` exits 0 or 1 with empty stdout and stderr. Any
/// printed attributes (on stdout or stderr, as `libsecret` prints item metadata to stderr) or any
/// non-empty/error output fails closed so a locked keyring entry can never be overwritten (`CS-34`).
pub(super) fn classify_secret_tool_search_output(
    exit_code: Option<i32>,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<(), VaultError> {
    let has_stdout = has_non_whitespace(stdout);
    let has_stderr = has_non_whitespace(stderr);
    if !has_stdout && !has_stderr && matches!(exit_code, Some(0 | 1)) {
        return Ok(());
    }
    if search_output_indicates_existing_entry(stdout)
        || search_output_indicates_existing_entry(stderr)
    {
        return Err(VaultError::KeychainBackend {
            backend: "secret-tool",
            reason: "master key exists in Secret Service (keyring may be locked); refusing to treat entry as absent"
                .to_owned(),
        });
    }
    let status_label = exit_code.map_or_else(
        || "terminated by signal".to_owned(),
        |code| format!("exit code {code}"),
    );
    Err(VaultError::KeychainBackend {
        backend: "secret-tool",
        reason: format!("secret-tool search could not confirm entry absence ({status_label})"),
    })
}

fn search_output_indicates_existing_entry(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    text.lines().any(|line| {
        let trimmed = line.trim();
        (trimmed.starts_with('[') && trimmed.ends_with(']'))
            || trimmed.starts_with("attribute.")
            || trimmed.starts_with("label =")
            || trimmed.starts_with("schema =")
            || trimmed.starts_with("created =")
            || trimmed.starts_with("modified =")
    })
}

fn find_secret_tool() -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    find_secret_tool_in_paths(&path_var)
}

pub(super) fn find_secret_tool_in_paths(path_var: &OsStr) -> Option<PathBuf> {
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

fn is_unix_socket(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.file_type().is_socket())
}
