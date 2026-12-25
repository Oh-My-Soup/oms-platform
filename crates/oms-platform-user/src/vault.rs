//! Cross-platform master-key vault primitives for OMS credential stores (`oms-auth`).
//!
//! Provides:
//! - [`MasterKeyBytes`]: fixed 32-byte key wrapper with redacted [`fmt::Debug`] output
//!   (`"<redacted>"`), constant-time equality, and automatic memory zeroization on [`Drop`].
//! - [`MasterKeyStore`]: uniform trait for loading, storing, creating, rotating, and deleting
//!   master keys keyed by validated `(service, account)` pairs.
//! - [`PrivateFileKeyStore`]: hardened private-file backend storing `0600` (Unix) / owner-only ACL
//!   (Windows) key files atomically inside a verified `0700` / owner-only private directory,
//!   failing closed on loose permissions, foreign ownership, or symlinks.
//! - [`OsKeychainKeyStore`] (aliased as [`DefaultMasterKeyStore`]): probes the host OS keychain
//!   (`secret-tool` on Linux, `/usr/bin/security` on macOS, DPAPI on Windows) with explicit
//!   [`VaultPolicy`] enforcement — never downgrading silently when
//!   [`VaultPolicy::RequireOsKeychain`] is selected.
//!
//! This module and its submodules contain zero `unsafe` code.

mod keychain;
mod private_file;

use std::{
    error::Error,
    fmt, io,
    path::PathBuf,
    sync::{Mutex, MutexGuard},
};

use zeroize::{Zeroize, ZeroizeOnDrop};

pub use self::{
    keychain::{DefaultMasterKeyStore, OsKeychainKeyStore},
    private_file::PrivateFileKeyStore,
};

/// Exact byte length of an OMS master key (256 bits).
pub const MASTER_KEY_LEN: usize = 32;

/// Maximum UTF-8 byte length of a `service` or `account` vault identifier.
///
/// Bounded to `96` bytes so that `entry_file_name` (`v1-{len}-{service}-{account}.{ext}`) plus
/// the `.tmp-<name>-<pid>-<seq>` atomic replacement wrapper always fits within the 255-byte
/// `NAME_MAX` filesystem component limit across Linux, macOS, and Windows.
pub const MAX_VAULT_IDENTIFIER_LEN: usize = 96;

/// Standard single-component filename limit (`NAME_MAX`) across Linux, macOS, and Windows.
const MAX_FS_COMPONENT_BYTES: usize = 255;

/// Worst-case byte overhead added by `private::replace_file` (`.tmp-` + `-<u32 pid>-<u64 seq>`).
const MAX_TEMP_WRAPPER_OVERHEAD: usize = crate::TEMP_FILE_PREFIX
    .len()
    .saturating_add(1)
    .saturating_add(10)
    .saturating_add(1)
    .saturating_add(20);

/// Fixed byte overhead of `v1-<2-digit-len>-<service>-<account>.dpapi`.
const MAX_ENTRY_FILE_OVERHEAD: usize = 3 + 2 + 1 + 1 + 1 + 5;

const _: () = assert!(
    MAX_VAULT_IDENTIFIER_LEN
        .saturating_mul(2)
        .saturating_add(MAX_ENTRY_FILE_OVERHEAD)
        .saturating_add(MAX_TEMP_WRAPPER_OVERHEAD)
        <= MAX_FS_COMPONENT_BYTES
);

/// Serializes the create path across every store instance in this process.
///
/// Existing keys use the lock-free fast path. Creation is rare, and one process-wide lock avoids
/// an unbounded per-entry lock registry while covering distinct store instances that share a
/// backend.
static LOAD_OR_CREATE_LOCK: Mutex<()> = Mutex::new(());

/// Maximum retries when atomic create-if-absent races with a concurrent deletion before reload.
pub(crate) const MAX_CREATE_RETRIES: usize = 8;

/// Acquires the process-wide vault creation lock so threads inside one process do not duplicate
/// key generation work.
pub(crate) fn lock_in_process_creation() -> Result<MutexGuard<'static, ()>, VaultError> {
    LOAD_OR_CREATE_LOCK.lock().map_err(|_| VaultError::Io {
        context: "lock vault master-key creation",
        source: io::Error::other("vault master-key creation lock is poisoned"),
    })
}

/// Fixed 32-byte master key wrapper with redacted debugging and automatic zeroization on drop.
///
/// Key bytes are never printed in [`fmt::Debug`] (which always formats as `"<redacted>"`),
/// compared in constant time via [`PartialEq`], and wiped from memory using [`zeroize`] on
/// [`Drop`].
#[derive(Clone)]
pub struct MasterKeyBytes {
    bytes: [u8; MASTER_KEY_LEN],
}

impl MasterKeyBytes {
    /// Generates a fresh 256-bit master key from the operating system's cryptographic RNG.
    pub fn generate() -> Result<Self, VaultError> {
        let mut bytes = [0_u8; MASTER_KEY_LEN];
        getrandom::fill(&mut bytes).map_err(|error| VaultError::EntropyUnavailable {
            reason: error.to_string(),
        })?;
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(VaultError::EntropyUnavailable {
                reason: "OS RNG produced an all-zero master key".to_owned(),
            });
        }
        Ok(Self { bytes })
    }

    /// Wraps an existing 32-byte array as a [`MasterKeyBytes`].
    #[must_use]
    pub const fn from_array(bytes: [u8; MASTER_KEY_LEN]) -> Self {
        Self { bytes }
    }

    /// Validates that `slice` has exact length [`MASTER_KEY_LEN`] and copies it into a
    /// [`MasterKeyBytes`].
    pub fn from_slice(slice: &[u8]) -> Result<Self, VaultError> {
        let array: [u8; MASTER_KEY_LEN] =
            slice
                .try_into()
                .map_err(|_| VaultError::InvalidKeyMaterial {
                    reason: "master key must be exactly 32 bytes",
                })?;
        Ok(Self { bytes: array })
    }

    /// Borrows the raw 32-byte key material.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        &self.bytes
    }
}

impl fmt::Debug for MasterKeyBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl PartialEq for MasterKeyBytes {
    fn eq(&self, other: &Self) -> bool {
        let mut diff = 0_u8;
        for (left, right) in self.bytes.iter().zip(other.bytes.iter()) {
            diff |= left ^ right;
        }
        diff == 0
    }
}

impl Eq for MasterKeyBytes {}

impl Drop for MasterKeyBytes {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl ZeroizeOnDrop for MasterKeyBytes {}

/// Policy controlling OS keychain enforcement vs explicit private-file fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultPolicy {
    /// Fail closed if the host OS keychain is unavailable or returns an error.
    ///
    /// Never silently downgrades to file-backed key storage.
    RequireOsKeychain,
    /// Use the host OS keychain when available, and fall back to [`PrivateFileKeyStore`] only when
    /// no OS keychain service is available on the host.
    PreferOsKeychainWithFileFallback,
    /// Always use [`PrivateFileKeyStore`] without probing OS keychain services.
    PrivateFileOnly,
}

/// Concrete storage backend selected by an [`OsKeychainKeyStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultBackendKind {
    /// Linux Secret Service via `secret-tool`.
    LinuxSecretService,
    /// macOS Keychain via `/usr/bin/security`.
    MacOsKeychain,
    /// Windows DPAPI-sealed key files stored inside a private user directory.
    WindowsDpapi,
    /// Hardened `0600`/`0700` (or owner-only ACL) private-file store.
    PrivateFile,
}

/// Errors returned by [`MasterKeyStore`] implementations.
///
/// Error messages never contain raw or hex-encoded key material.
#[derive(Debug)]
pub enum VaultError {
    /// `service` or `account` identifier failed strict validation.
    InvalidIdentifier {
        field: &'static str,
        reason: &'static str,
    },
    /// Key material read from storage or supplied by the caller was malformed or wrong length.
    InvalidKeyMaterial { reason: &'static str },
    /// Storage directory or key file failed permission, ownership, or symlink hardening checks.
    InsecureStorage { path: PathBuf, reason: String },
    /// OS keychain was required by [`VaultPolicy::RequireOsKeychain`] but is unavailable.
    KeychainUnavailable { reason: String },
    /// Host OS keychain command or API returned an operational error.
    KeychainBackend {
        backend: &'static str,
        reason: String,
    },
    /// Operating system cryptographic RNG failed while generating key material.
    EntropyUnavailable { reason: String },
    /// Underlying filesystem or process I/O error.
    Io {
        context: &'static str,
        source: io::Error,
    },
}

impl fmt::Display for VaultError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier { field, reason } => {
                write!(formatter, "invalid vault {field} identifier: {reason}")
            }
            Self::InvalidKeyMaterial { reason } => {
                write!(formatter, "invalid vault key material: {reason}")
            }
            Self::InsecureStorage { path, reason } => write!(
                formatter,
                "refusing insecure vault storage at `{}`: {reason}",
                path.display()
            ),
            Self::KeychainUnavailable { reason } => {
                write!(formatter, "OS keychain unavailable: {reason}")
            }
            Self::KeychainBackend { backend, reason } => {
                write!(
                    formatter,
                    "OS keychain backend ({backend}) failed: {reason}"
                )
            }
            Self::EntropyUnavailable { reason } => {
                write!(formatter, "failed to generate master key entropy: {reason}")
            }
            Self::Io { context, source } => {
                write!(formatter, "vault I/O error ({context}): {source}")
            }
        }
    }
}

impl Error for VaultError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::InvalidIdentifier { .. }
            | Self::InvalidKeyMaterial { .. }
            | Self::InsecureStorage { .. }
            | Self::KeychainUnavailable { .. }
            | Self::KeychainBackend { .. }
            | Self::EntropyUnavailable { .. } => None,
        }
    }
}

/// Cross-platform master-key storage contract for OMS credential vaults.
pub trait MasterKeyStore: Send + Sync {
    /// Loads the stored master key for `(service, account)`, returning `Ok(None)` if absent.
    fn load_key(&self, service: &str, account: &str) -> Result<Option<MasterKeyBytes>, VaultError>;

    /// Atomically stores `key` for `(service, account)`, replacing any previous value.
    fn store_key(
        &self,
        service: &str,
        account: &str,
        key: &MasterKeyBytes,
    ) -> Result<(), VaultError>;

    /// Deletes the master key for `(service, account)`.
    ///
    /// Returns `Ok(true)` if a key was removed, or `Ok(false)` if none existed.
    fn delete_key(&self, service: &str, account: &str) -> Result<bool, VaultError>;

    /// Loads the existing master key for `(service, account)`, or generates, stores, and returns a
    /// new 256-bit key if none exists yet.
    ///
    /// Concurrent callers in this process are serialized only after the initial lookup misses.
    /// File-backed and OS keychain implementations ([`PrivateFileKeyStore`],
    /// [`OsKeychainKeyStore`]) additionally synchronize across OS processes so concurrent creators
    /// converge on a single winning key without clobbering it.
    fn load_or_create_key(
        &self,
        service: &str,
        account: &str,
    ) -> Result<MasterKeyBytes, VaultError> {
        if let Some(existing) = self.load_key(service, account)? {
            return Ok(existing);
        }
        let _creation_guard = lock_in_process_creation()?;
        if let Some(existing) = self.load_key(service, account)? {
            return Ok(existing);
        }
        let created = MasterKeyBytes::generate()?;
        self.store_key(service, account, &created)?;
        Ok(created)
    }

    /// Generates a new 256-bit master key, atomically stores it for `(service, account)`, and
    /// returns the new key.
    fn rotate_key(&self, service: &str, account: &str) -> Result<MasterKeyBytes, VaultError> {
        let rotated = MasterKeyBytes::generate()?;
        self.store_key(service, account, &rotated)?;
        Ok(rotated)
    }
}

/// Strictly validates a vault `service` or `account` identifier against traversal and injection.
pub(crate) fn validate_identifier(field: &'static str, value: &str) -> Result<(), VaultError> {
    if value.is_empty() {
        return Err(VaultError::InvalidIdentifier {
            field,
            reason: "identifier must not be empty",
        });
    }
    if value.len() > MAX_VAULT_IDENTIFIER_LEN {
        return Err(VaultError::InvalidIdentifier {
            field,
            reason: "identifier exceeds maximum length of 96 bytes",
        });
    }
    if value.starts_with('-') {
        return Err(VaultError::InvalidIdentifier {
            field,
            reason: "identifier must not start with '-'",
        });
    }
    if value.starts_with('.') || value.ends_with('.') || value.contains("..") {
        return Err(VaultError::InvalidIdentifier {
            field,
            reason: "identifier must not start/end with '.' or contain '..'",
        });
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(VaultError::InvalidIdentifier {
            field,
            reason: "identifier may contain only ASCII alphanumeric, '-', '_', and '.'",
        });
    }
    Ok(())
}

/// Builds a collision-free, single-component filename for `(service, account)` beneath a vault dir.
pub(crate) fn entry_file_name(
    service: &str,
    account: &str,
    extension: &str,
) -> Result<String, VaultError> {
    validate_identifier("service", service)?;
    validate_identifier("account", account)?;
    let name = format!("v1-{}-{service}-{account}.{extension}", service.len());
    if name.len().saturating_add(MAX_TEMP_WRAPPER_OVERHEAD) > MAX_FS_COMPONENT_BYTES {
        return Err(VaultError::InvalidIdentifier {
            field: "account",
            reason: "combined vault filename exceeds 255-byte filesystem component limit",
        });
    }
    Ok(name)
}

/// Encodes `key` into a lowercase 64-character ASCII hex string.
///
/// Callers must zeroize the returned `String` promptly after use.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
pub(crate) fn encode_key_hex(key: &MasterKeyBytes) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(MASTER_KEY_LEN.saturating_mul(2));
    for byte in key.as_bytes() {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 0x0F);
        if let Some(&hi_ch) = HEX.get(high) {
            output.push(char::from(hi_ch));
        }
        if let Some(&lo_ch) = HEX.get(low) {
            output.push(char::from(lo_ch));
        }
    }
    output
}

/// Decodes a trimmed 64-character hex string into [`MasterKeyBytes`].
#[cfg(any(target_os = "linux", target_os = "macos", test))]
pub(crate) fn decode_key_hex(raw: &str) -> Result<MasterKeyBytes, VaultError> {
    let trimmed = raw.trim();
    if trimmed.len() != MASTER_KEY_LEN.saturating_mul(2) {
        return Err(VaultError::InvalidKeyMaterial {
            reason: "hex-encoded master key must be exactly 64 hex characters",
        });
    }
    let mut bytes = [0_u8; MASTER_KEY_LEN];
    let (pairs, remainder) = trimmed.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(VaultError::InvalidKeyMaterial {
            reason: "hex-encoded master key must have even length",
        });
    }
    for (slot, &[hi_raw, lo_raw]) in bytes.iter_mut().zip(pairs) {
        let high = hex_nibble(hi_raw).ok_or(VaultError::InvalidKeyMaterial {
            reason: "master key contains non-hexadecimal characters",
        })?;
        let low = hex_nibble(lo_raw).ok_or(VaultError::InvalidKeyMaterial {
            reason: "master key contains non-hexadecimal characters",
        })?;
        *slot = high.wrapping_shl(4) | low;
    }
    let key = MasterKeyBytes::from_array(bytes);
    bytes.zeroize();
    Ok(key)
}

#[cfg(any(target_os = "linux", target_os = "macos", test))]
const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.saturating_sub(b'0')),
        b'a'..=b'f' => Some(byte.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(byte.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_key_hex_round_trip_accepts_uppercase_and_rejects_malformed_input() {
        let mut raw = [0_u8; MASTER_KEY_LEN];
        for (index, slot) in raw.iter_mut().enumerate() {
            *slot = u8::try_from(index).unwrap().wrapping_mul(7);
        }
        let key = MasterKeyBytes::from_array(raw);
        let hex = encode_key_hex(&key);
        assert_eq!(hex.len(), MASTER_KEY_LEN * 2);
        assert_eq!(decode_key_hex(&hex).unwrap(), key);
        assert_eq!(
            decode_key_hex(&format!("  {}\n", hex.to_uppercase())).unwrap(),
            key
        );

        assert!(matches!(
            decode_key_hex("deadbeef"),
            Err(VaultError::InvalidKeyMaterial { .. })
        ));
        assert!(matches!(
            decode_key_hex(&"zz".repeat(MASTER_KEY_LEN)),
            Err(VaultError::InvalidKeyMaterial { .. })
        ));
    }
}
