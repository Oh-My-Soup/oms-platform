//! Behavior-named integration tests for `oms_platform_user::vault`.

use std::{
    fs, io,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc, Barrier, Mutex, MutexGuard,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use oms_platform_user::vault::{
    DefaultMasterKeyStore, MASTER_KEY_LEN, MAX_VAULT_IDENTIFIER_LEN, MasterKeyBytes,
    MasterKeyStore, OsKeychainKeyStore, PrivateFileKeyStore, VaultBackendKind, VaultError,
    VaultPolicy,
};
use tempfile::TempDir;

#[derive(Clone)]
struct RacingKeyStore {
    key: Arc<Mutex<Option<MasterKeyBytes>>>,
    first_loads: Arc<AtomicUsize>,
    first_load_barrier: Arc<Barrier>,
}

impl RacingKeyStore {
    fn new() -> Self {
        Self {
            key: Arc::new(Mutex::new(None)),
            first_loads: Arc::new(AtomicUsize::new(0)),
            first_load_barrier: Arc::new(Barrier::new(2)),
        }
    }

    fn locked_key(&self) -> Result<MutexGuard<'_, Option<MasterKeyBytes>>, VaultError> {
        self.key.lock().map_err(|_| VaultError::Io {
            context: "lock racing test key store",
            source: io::Error::other("racing test key store lock is poisoned"),
        })
    }
}

impl MasterKeyStore for RacingKeyStore {
    fn load_key(&self, _: &str, _: &str) -> Result<Option<MasterKeyBytes>, VaultError> {
        if self.first_loads.fetch_add(1, Ordering::Relaxed) < 2 {
            self.first_load_barrier.wait();
        }
        Ok(self.locked_key()?.clone())
    }

    fn store_key(&self, _: &str, _: &str, key: &MasterKeyBytes) -> Result<(), VaultError> {
        *self.locked_key()? = Some(key.clone());
        Ok(())
    }

    fn delete_key(&self, _: &str, _: &str) -> Result<bool, VaultError> {
        Ok(self.locked_key()?.take().is_some())
    }
}

#[test]
fn concurrent_load_or_create_callers_receive_the_persisted_key() {
    let store = RacingKeyStore::new();
    let left_store = store.clone();
    let right_store = store.clone();
    let left = thread::spawn(move || {
        left_store
            .load_or_create_key("oms.auth", "concurrent")
            .unwrap()
    });
    let right = thread::spawn(move || {
        right_store
            .load_or_create_key("oms.auth", "concurrent")
            .unwrap()
    });

    let left = left.join().unwrap();
    let right = right.join().unwrap();
    let persisted = store.load_key("oms.auth", "concurrent").unwrap().unwrap();
    assert_eq!(left, persisted);
    assert_eq!(right, persisted);
}

#[test]
fn master_key_debug_redacts_secret_material() {
    let key = MasterKeyBytes::from_array([0x5A; MASTER_KEY_LEN]);
    let debug = format!("{key:?}");
    assert_eq!(debug, "<redacted>");
    assert!(!debug.contains("5a"));
    assert!(!debug.contains("90"));
}

#[test]
fn master_key_generate_produces_distinct_keys_and_validates_slice_length() {
    let first = MasterKeyBytes::generate().unwrap();
    let second = MasterKeyBytes::generate().unwrap();
    assert_ne!(first, second);
    assert_eq!(first.as_bytes().len(), MASTER_KEY_LEN);

    let err = MasterKeyBytes::from_slice(&[1_u8; 31]).unwrap_err();
    assert!(matches!(err, VaultError::InvalidKeyMaterial { .. }));
    let err = MasterKeyBytes::from_slice(&[1_u8; 33]).unwrap_err();
    assert!(matches!(err, VaultError::InvalidKeyMaterial { .. }));
}

#[test]
fn private_file_key_store_supports_create_load_rotate_and_delete_round_trip() {
    let temp = TempDir::new().unwrap();
    let vault_dir = temp.path().join("vault");
    let store = PrivateFileKeyStore::new(vault_dir.clone());

    assert_eq!(store.load_key("oms.auth", "primary").unwrap(), None);

    let created = store.load_or_create_key("oms.auth", "primary").unwrap();
    let loaded = store.load_key("oms.auth", "primary").unwrap().unwrap();
    assert_eq!(created, loaded);

    // Calling load_or_create_key again returns the identical persisted key.
    let same = store.load_or_create_key("oms.auth", "primary").unwrap();
    assert_eq!(created, same);

    // Rotating atomically replaces the key with a fresh distinct 32-byte key.
    let rotated = store.rotate_key("oms.auth", "primary").unwrap();
    assert_ne!(rotated, created);
    assert_eq!(
        store.load_key("oms.auth", "primary").unwrap(),
        Some(rotated.clone())
    );

    // Distinct (service, account) pairs do not collide even with shared substrings.
    let sibling = MasterKeyBytes::from_array([0x33; MASTER_KEY_LEN]);
    store.store_key("oms", "auth-primary", &sibling).unwrap();
    assert_eq!(
        store.load_key("oms.auth", "primary").unwrap(),
        Some(rotated)
    );
    assert_eq!(
        store.load_key("oms", "auth-primary").unwrap(),
        Some(sibling)
    );

    // Delete removes only the targeted entry and reports absence cleanly.
    assert!(store.delete_key("oms.auth", "primary").unwrap());
    assert!(!store.delete_key("oms.auth", "primary").unwrap());
    assert_eq!(store.load_key("oms.auth", "primary").unwrap(), None);
    assert!(store.load_key("oms", "auth-primary").unwrap().is_some());

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let dir_mode = fs::symlink_metadata(&vault_dir).unwrap().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        let key_file = store.key_path("oms", "auth-primary").unwrap();
        let file_mode = fs::symlink_metadata(&key_file).unwrap().mode() & 0o777;
        assert_eq!(file_mode, 0o600);
    }
}

#[test]
fn private_file_key_store_rejects_traversal_and_malformed_identifiers() {
    let temp = TempDir::new().unwrap();
    let store = PrivateFileKeyStore::new(temp.path().join("vault"));

    for bad in [
        "",
        "../escape",
        "a/b",
        "a\\b",
        ".hidden",
        "trail.",
        "a b",
        "bad\0id",
        "-",
        "-x",
        "--label",
        "-w",
    ] {
        assert!(
            matches!(
                store.load_key(bad, "account"),
                Err(VaultError::InvalidIdentifier {
                    field: "service",
                    ..
                })
            ),
            "expected InvalidIdentifier for service {bad:?}"
        );
        assert!(
            matches!(
                store.load_key("service", bad),
                Err(VaultError::InvalidIdentifier {
                    field: "account",
                    ..
                })
            ),
            "expected InvalidIdentifier for account {bad:?}"
        );
    }

    let overlong = "a".repeat(MAX_VAULT_IDENTIFIER_LEN + 1);
    assert!(matches!(
        store.load_key(&overlong, "account"),
        Err(VaultError::InvalidIdentifier {
            field: "service",
            ..
        })
    ));
    assert!(matches!(
        store.load_key("service", &overlong),
        Err(VaultError::InvalidIdentifier {
            field: "account",
            ..
        })
    ));
}

#[test]
fn private_file_key_store_persists_max_length_identifiers_within_name_max() {
    let temp = TempDir::new().unwrap();
    let store = PrivateFileKeyStore::new(temp.path().join("vault"));
    let max_service = "s".repeat(MAX_VAULT_IDENTIFIER_LEN);
    let max_account = "a".repeat(MAX_VAULT_IDENTIFIER_LEN);

    let key_path = store.key_path(&max_service, &max_account).unwrap();
    let file_name = key_path.file_name().unwrap().to_str().unwrap();
    assert!(
        file_name.len() + oms_platform_user::TEMP_FILE_PREFIX.len() + 32 <= 255,
        "vault key filename + temp suffix exceeds NAME_MAX: len={}",
        file_name.len()
    );

    let created = store
        .load_or_create_key(&max_service, &max_account)
        .unwrap();
    assert_eq!(
        store.load_key(&max_service, &max_account).unwrap(),
        Some(created.clone())
    );
    let rotated = store.rotate_key(&max_service, &max_account).unwrap();
    assert_ne!(rotated, created);
    assert!(store.delete_key(&max_service, &max_account).unwrap());
}

#[cfg(unix)]
#[test]
fn private_file_key_store_fails_closed_on_loose_file_and_directory_permissions() {
    use std::os::unix::fs::PermissionsExt as _;

    let temp = TempDir::new().unwrap();
    let vault_dir = temp.path().join("vault");
    let store = PrivateFileKeyStore::new(vault_dir.clone());
    let key = store.load_or_create_key("oms.auth", "default").unwrap();
    let key_file = store.key_path("oms.auth", "default").unwrap();

    // Loosen key file permissions to 0644: load, store, and delete must all fail closed.
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        store.load_key("oms.auth", "default"),
        Err(VaultError::InsecureStorage { .. })
    ));
    assert!(matches!(
        store.store_key("oms.auth", "default", &key),
        Err(VaultError::InsecureStorage { .. })
    ));
    assert!(matches!(
        store.delete_key("oms.auth", "default"),
        Err(VaultError::InsecureStorage { .. })
    ));

    // Restore file to 0600, loosen directory to 0755: must fail closed as well.
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&vault_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        store.load_key("oms.auth", "default"),
        Err(VaultError::InsecureStorage { .. })
    ));
    assert!(matches!(
        store.store_key("oms.auth", "default", &key),
        Err(VaultError::InsecureStorage { .. })
    ));

    // Restoring 0700 permits loading the intact key again.
    fs::set_permissions(&vault_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(store.load_key("oms.auth", "default").unwrap(), Some(key));
}

#[cfg(unix)]
#[test]
fn private_file_key_store_fails_closed_on_symlink_target_and_symlink_directory() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let temp = TempDir::new().unwrap();
    let vault_dir = temp.path().join("vault");
    let store = PrivateFileKeyStore::new(vault_dir.clone());
    let outside_secret = temp.path().join("outside-secret");
    fs::write(&outside_secret, [0x99_u8; MASTER_KEY_LEN]).unwrap();
    fs::set_permissions(&outside_secret, fs::Permissions::from_mode(0o600)).unwrap();

    // Create private vault dir and plant a symlink at the target key path.
    fs::create_dir(&vault_dir).unwrap();
    fs::set_permissions(&vault_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let key_file = store.key_path("oms.auth", "link").unwrap();
    symlink(&outside_secret, &key_file).unwrap();

    assert!(matches!(
        store.load_key("oms.auth", "link"),
        Err(VaultError::InsecureStorage { .. })
    ));
    assert!(matches!(
        store.store_key("oms.auth", "link", &MasterKeyBytes::from_array([0x11; 32])),
        Err(VaultError::InsecureStorage { .. })
    ));
    assert!(matches!(
        store.delete_key("oms.auth", "link"),
        Err(VaultError::InsecureStorage { .. })
    ));
    assert_eq!(
        fs::read(&outside_secret).unwrap(),
        vec![0x99_u8; MASTER_KEY_LEN]
    );

    // Plant a symlink as the vault root directory itself.
    let real_dir = temp.path().join("real-dir");
    fs::create_dir(&real_dir).unwrap();
    fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let dir_link = temp.path().join("vault-link");
    symlink(&real_dir, &dir_link).unwrap();
    let link_store = PrivateFileKeyStore::new(dir_link);

    assert!(matches!(
        link_store.load_key("oms.auth", "any"),
        Err(VaultError::InsecureStorage { .. })
    ));
    assert!(matches!(
        link_store.store_key("oms.auth", "any", &MasterKeyBytes::from_array([0x22; 32])),
        Err(VaultError::InsecureStorage { .. })
    ));
}

#[test]
fn private_file_key_store_rejects_corrupted_key_length() {
    let temp = TempDir::new().unwrap();
    let store = PrivateFileKeyStore::new(temp.path().join("vault"));
    let _ = store.load_or_create_key("oms.auth", "corrupt").unwrap();
    let key_file = store.key_path("oms.auth", "corrupt").unwrap();
    oms_platform_user::private::replace_file(&key_file, b"too-short").unwrap();

    assert!(matches!(
        store.load_key("oms.auth", "corrupt"),
        Err(VaultError::InvalidKeyMaterial { .. })
    ));
}

#[test]
fn os_keychain_store_respects_policy_without_silent_downgrade() {
    let temp = TempDir::new().unwrap();
    let fallback_dir = temp.path().join("fallback-vault");

    // PrivateFileOnly never depends on OS keychain availability.
    let file_only =
        DefaultMasterKeyStore::new(VaultPolicy::PrivateFileOnly, Some(fallback_dir.clone()))
            .unwrap();
    assert_eq!(file_only.active_backend(), VaultBackendKind::PrivateFile);
    let key = file_only
        .load_or_create_key("oms.auth", "file-only")
        .unwrap();
    assert_eq!(
        file_only.load_key("oms.auth", "file-only").unwrap(),
        Some(key)
    );

    // PreferOsKeychainWithFileFallback requires an explicit fallback directory.
    assert!(matches!(
        OsKeychainKeyStore::new(VaultPolicy::PreferOsKeychainWithFileFallback, None),
        Err(VaultError::InsecureStorage { .. })
    ));

    // When OS keychain probe fails, RequireOsKeychain MUST fail closed and NEVER touch fallback.
    if OsKeychainKeyStore::probe_os_keychain().is_err() {
        let unused_dir = temp.path().join("must-not-be-created");
        assert!(matches!(
            OsKeychainKeyStore::new(VaultPolicy::RequireOsKeychain, Some(unused_dir.clone())),
            Err(VaultError::KeychainUnavailable { .. })
        ));
        assert!(!unused_dir.exists());

        // Explicit fallback policy selects PrivateFile transparently.
        let fallback_store =
            OsKeychainKeyStore::with_fallback(temp.path().join("explicit-fb")).unwrap();
        assert_eq!(
            fallback_store.active_backend(),
            VaultBackendKind::PrivateFile
        );
        let created = fallback_store
            .load_or_create_key("oms.auth", "fallback")
            .unwrap();
        assert_eq!(
            fallback_store.load_key("oms.auth", "fallback").unwrap(),
            Some(created)
        );
    }
}

const MULTIPROCESS_VAULT_DIR_ENV: &str = "OMS_TEST_VAULT_RACE_DIR";
const MULTIPROCESS_READY_FILE_ENV: &str = "OMS_TEST_VAULT_READY_FILE";
const MULTIPROCESS_GO_FILE_ENV: &str = "OMS_TEST_VAULT_GO_FILE";
const MULTIPROCESS_OUT_FILE_ENV: &str = "OMS_TEST_VAULT_OUT_FILE";
const MULTIPROCESS_ROTATE_DIR_ENV: &str = "OMS_TEST_VAULT_ROTATE_DIR";
const MULTIPROCESS_ROTATE_OUT_ENV: &str = "OMS_TEST_VAULT_ROTATE_OUT";

#[test]
fn cross_process_load_or_create_key_child_helper() {
    let Some(vault_dir) = std::env::var_os(MULTIPROCESS_VAULT_DIR_ENV) else {
        return;
    };
    let ready_file = PathBuf::from(std::env::var_os(MULTIPROCESS_READY_FILE_ENV).unwrap());
    let go_file = PathBuf::from(std::env::var_os(MULTIPROCESS_GO_FILE_ENV).unwrap());
    let out_file = PathBuf::from(std::env::var_os(MULTIPROCESS_OUT_FILE_ENV).unwrap());

    fs::write(&ready_file, b"ready").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !go_file.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for parent race go signal"
        );
        thread::sleep(Duration::from_millis(2));
    }

    let store = PrivateFileKeyStore::new(PathBuf::from(vault_dir));
    let key = store
        .load_or_create_key("oms.auth", "multiprocess-race")
        .unwrap();
    fs::write(&out_file, key.as_bytes()).unwrap();
}

#[test]
fn cross_process_load_or_create_key_serializes_concurrent_processes() {
    let test_exe = std::env::current_exe().unwrap();

    for round in 0..4_u32 {
        let temp = TempDir::new().unwrap();
        let vault_dir = temp.path().join("vault");
        let go_file = temp.path().join("go");
        let ready_a = temp.path().join("ready-a");
        let ready_b = temp.path().join("ready-b");
        let out_a = temp.path().join("key-a.bin");
        let out_b = temp.path().join("key-b.bin");

        let spawn_child = |ready: &PathBuf, out: &PathBuf| {
            Command::new(&test_exe)
                .args([
                    "--exact",
                    "cross_process_load_or_create_key_child_helper",
                    "--nocapture",
                ])
                .env(MULTIPROCESS_VAULT_DIR_ENV, &vault_dir)
                .env(MULTIPROCESS_READY_FILE_ENV, ready)
                .env(MULTIPROCESS_GO_FILE_ENV, &go_file)
                .env(MULTIPROCESS_OUT_FILE_ENV, out)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        };

        let child_a = spawn_child(&ready_a, &out_a);
        let child_b = spawn_child(&ready_b, &out_b);

        let ready_deadline = Instant::now() + Duration::from_secs(10);
        while !ready_a.exists() || !ready_b.exists() {
            assert!(
                Instant::now() < ready_deadline,
                "round {round}: child processes did not become ready in time"
            );
            thread::sleep(Duration::from_millis(5));
        }

        // Release both child processes simultaneously so they race on `load_or_create_key`.
        fs::write(&go_file, b"go").unwrap();

        let status_a = child_a.wait_with_output().unwrap();
        let status_b = child_b.wait_with_output().unwrap();
        assert!(
            status_a.status.success(),
            "round {round}: child A failed: {}",
            String::from_utf8_lossy(&status_a.stderr)
        );
        assert!(
            status_b.status.success(),
            "round {round}: child B failed: {}",
            String::from_utf8_lossy(&status_b.stderr)
        );

        let key_a = MasterKeyBytes::from_slice(&fs::read(&out_a).unwrap()).unwrap();
        let key_b = MasterKeyBytes::from_slice(&fs::read(&out_b).unwrap()).unwrap();
        let persisted = PrivateFileKeyStore::new(vault_dir)
            .load_key("oms.auth", "multiprocess-race")
            .unwrap()
            .unwrap();

        assert_eq!(
            key_a, persisted,
            "round {round}: child A diverged from persisted key"
        );
        assert_eq!(
            key_b, persisted,
            "round {round}: child B diverged from persisted key"
        );
    }
}

#[test]
fn cross_process_rotate_key_child_helper() {
    let Some(vault_dir) = std::env::var_os(MULTIPROCESS_ROTATE_DIR_ENV) else {
        return;
    };
    let out_file = PathBuf::from(std::env::var_os(MULTIPROCESS_ROTATE_OUT_ENV).unwrap());
    let store = PrivateFileKeyStore::new(PathBuf::from(vault_dir));
    let rotated = store.rotate_key("oms.auth", "rotate-lock").unwrap();
    fs::write(&out_file, rotated.as_bytes()).unwrap();
}

#[test]
fn cross_process_rotate_key_waits_for_exclusive_vault_file_lock() {
    let temp = TempDir::new().unwrap();
    let vault_dir = temp.path().join("vault");
    let store = PrivateFileKeyStore::new(vault_dir.clone());
    let initial = store.load_or_create_key("oms.auth", "rotate-lock").unwrap();

    // Hold the exclusive OS lock on `.vault.lock` in the parent process.
    let lock_path = vault_dir.join(".vault.lock");
    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .unwrap();
    lock_file.lock().unwrap();

    let out_file = temp.path().join("rotated.bin");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "cross_process_rotate_key_child_helper",
            "--nocapture",
        ])
        .env(MULTIPROCESS_ROTATE_DIR_ENV, &vault_dir)
        .env(MULTIPROCESS_ROTATE_OUT_ENV, &out_file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // While parent holds `.vault.lock`, child's `rotate_key` must remain blocked and must not
    // overwrite the stored key.
    thread::sleep(Duration::from_millis(120));
    assert!(
        child.try_wait().unwrap().is_none(),
        "rotate_key completed while another process held the exclusive vault file lock"
    );
    assert_eq!(
        store.load_key("oms.auth", "rotate-lock").unwrap(),
        Some(initial.clone())
    );

    // Release the OS lock; the child should promptly finish rotating the key.
    lock_file.unlock().unwrap();
    drop(lock_file);

    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "rotate child failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rotated = MasterKeyBytes::from_slice(&fs::read(&out_file).unwrap()).unwrap();
    assert_ne!(rotated, initial);
    assert_eq!(
        store.load_key("oms.auth", "rotate-lock").unwrap(),
        Some(rotated)
    );
}

#[cfg(windows)]
#[test]
fn windows_dpapi_require_os_keychain_round_trips_and_deletes_master_key() {
    let temp = TempDir::new().unwrap();
    let dpapi_dir = temp.path().join("dpapi-vault");
    let store =
        OsKeychainKeyStore::new(VaultPolicy::RequireOsKeychain, Some(dpapi_dir.clone())).unwrap();
    assert_eq!(store.active_backend(), VaultBackendKind::WindowsDpapi);

    assert_eq!(store.load_key("oms.auth", "dpapi-roundtrip").unwrap(), None);

    let created = store
        .load_or_create_key("oms.auth", "dpapi-roundtrip")
        .unwrap();
    let loaded = store.load_key("oms.auth", "dpapi-roundtrip").unwrap();
    assert_eq!(loaded.as_ref(), Some(&created));

    // Verify the persisted DPAPI blob is sealed ciphertext rather than raw plaintext key bytes.
    let blobs: Vec<PathBuf> = fs::read_dir(&dpapi_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("dpapi"))
        })
        .collect();
    assert_eq!(blobs.len(), 1);
    let ciphertext = fs::read(&blobs[0]).unwrap();
    assert_ne!(ciphertext.as_slice(), created.as_bytes());

    let rotated = store.rotate_key("oms.auth", "dpapi-roundtrip").unwrap();
    assert_ne!(rotated, created);
    assert_eq!(
        store.load_key("oms.auth", "dpapi-roundtrip").unwrap(),
        Some(rotated)
    );

    assert!(store.delete_key("oms.auth", "dpapi-roundtrip").unwrap());
    assert!(!store.delete_key("oms.auth", "dpapi-roundtrip").unwrap());
    assert_eq!(store.load_key("oms.auth", "dpapi-roundtrip").unwrap(), None);
}

#[test]
fn cross_process_load_or_create_converges_on_one_persisted_key() {
    const ENV_VAULT_DIR: &str = "OMS_TEST_CROSS_PROC_VAULT_DIR";
    const ENV_READY_FILE: &str = "OMS_TEST_CROSS_PROC_READY_FILE";
    const ENV_START_FILE: &str = "OMS_TEST_CROSS_PROC_START_FILE";
    const ENV_OUT_FILE: &str = "OMS_TEST_CROSS_PROC_OUT_FILE";
    const ENV_ACCOUNT: &str = "OMS_TEST_CROSS_PROC_ACCOUNT";
    const ENV_MODE: &str = "OMS_TEST_CROSS_PROC_MODE";

    if let Ok(vault_dir) = std::env::var(ENV_VAULT_DIR) {
        let ready_file = PathBuf::from(std::env::var(ENV_READY_FILE).unwrap());
        let start_file = PathBuf::from(std::env::var(ENV_START_FILE).unwrap());
        let out_file = PathBuf::from(std::env::var(ENV_OUT_FILE).unwrap());
        let account = std::env::var(ENV_ACCOUNT).unwrap();
        let mode = std::env::var(ENV_MODE).unwrap();

        fs::write(&ready_file, b"ready").unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !start_file.exists() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for parent start signal"
            );
            thread::sleep(Duration::from_millis(1));
        }

        let key = match mode.as_str() {
            "private-file" => PrivateFileKeyStore::new(PathBuf::from(vault_dir))
                .load_or_create_key("oms.auth", &account)
                .unwrap(),
            "os-private-only" => OsKeychainKeyStore::new(
                VaultPolicy::PrivateFileOnly,
                Some(PathBuf::from(vault_dir)),
            )
            .unwrap()
            .load_or_create_key("oms.auth", &account)
            .unwrap(),
            other => panic!("unexpected mode: {other}"),
        };
        fs::write(&out_file, key.as_bytes()).unwrap();
        return;
    }

    let exe = std::env::current_exe().unwrap();
    let worker_count = 6_usize;

    for (round, mode) in [
        ("r0", "private-file"),
        ("r1", "private-file"),
        ("r2", "os-private-only"),
        ("r3", "os-private-only"),
    ] {
        let temp = TempDir::new().unwrap();
        let vault_dir = temp.path().join("vault");
        let ready_dir = temp.path().join("ready");
        let out_dir = temp.path().join("out");
        let start_file = temp.path().join("start");
        fs::create_dir(&ready_dir).unwrap();
        fs::create_dir(&out_dir).unwrap();

        let mut children = Vec::with_capacity(worker_count);
        let mut ready_files = Vec::with_capacity(worker_count);
        let mut out_files = Vec::with_capacity(worker_count);
        for index in 0..worker_count {
            let ready_file = ready_dir.join(format!("worker-{index}"));
            let out_file = out_dir.join(format!("key-{index}.bin"));
            let child = Command::new(&exe)
                .args([
                    "--exact",
                    "cross_process_load_or_create_converges_on_one_persisted_key",
                    "--nocapture",
                ])
                .env(ENV_VAULT_DIR, &vault_dir)
                .env(ENV_READY_FILE, &ready_file)
                .env(ENV_START_FILE, &start_file)
                .env(ENV_OUT_FILE, &out_file)
                .env(ENV_ACCOUNT, round)
                .env(ENV_MODE, mode)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            children.push(child);
            ready_files.push(ready_file);
            out_files.push(out_file);
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready_files.iter().all(|path| path.exists()) {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for worker processes in round {round}"
            );
            thread::sleep(Duration::from_millis(2));
        }
        // Release all child OS processes simultaneously to race on creating the new vault key.
        fs::write(&start_file, b"go").unwrap();

        for (index, child) in children.into_iter().enumerate() {
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "worker {index} failed in round {round}: stderr={}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let persisted = PrivateFileKeyStore::new(vault_dir)
            .load_key("oms.auth", round)
            .unwrap()
            .expect("winning master key must be persisted on disk");
        for (index, out_file) in out_files.iter().enumerate() {
            let observed = MasterKeyBytes::from_slice(&fs::read(out_file).unwrap()).unwrap();
            assert_eq!(
                observed, persisted,
                "worker {index} in round {round} ({mode}) diverged from persisted key"
            );
        }
    }
}
