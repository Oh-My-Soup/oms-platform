//! Behavior-named unit tests for OS keychain backends, probes, and child reaping.

use std::{
    ffi::OsString,
    fs,
    os::unix::fs::{PermissionsExt as _, symlink},
    path::Path,
    process::{Command, Stdio},
    sync::Mutex,
    thread,
    time::Duration,
};

use tempfile::TempDir;

use super::{
    linux::{
        LinuxSecretToolBackend, classify_secret_tool_search_output, find_secret_tool_in_paths,
    },
    macos::MacOsSecurityBackend,
    marker::BACKEND_MARKER_FILE_NAME,
    *,
};

/// Serializes unit tests that write executable shell scripts and spawn child processes,
/// preventing concurrent `fork()` calls from briefly inheriting a writable script fd (`ETXTBSY`).
static SCRIPT_EXEC_LOCK: Mutex<()> = Mutex::new(());

fn lock_script_exec() -> std::sync::MutexGuard<'static, ()> {
    SCRIPT_EXEC_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write_script(path: &Path, body: &str, mode: u32) -> std::io::Result<()> {
    fs::write(path, body)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[test]
fn linux_secret_tool_backend_round_trips_secret_via_stdin_with_end_of_options_separator() {
    let _guard = lock_script_exec();
    let dir = TempDir::new().unwrap();
    let data_file = dir.path().join("stored.hex");
    let argv_log = dir.path().join("argv.log");
    let script = dir.path().join("fake-secret-tool");
    write_script(
        &script,
        &format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             cmd=\"$1\"\n\
             case \"$cmd\" in\n\
               store)\n\
                 cat > '{}'\n\
                 exit 0\n\
                 ;;\n\
               lookup)\n\
                 if [ -f '{}' ]; then\n\
                   cat '{}'\n\
                   exit 0\n\
                 fi\n\
                 exit 1\n\
                 ;;\n\
               search)\n\
                 if [ -f '{}' ]; then\n\
                   printf '[/org/freedesktop/secrets/collection/login/1]\\nlabel = OMS Master Key\\nattribute.oms-service = oms.auth\\n' >&2\n\
                   exit 0\n\
                 fi\n\
                 exit 1\n\
                 ;;\n\
               clear)\n\
                 rm -f '{}'\n\
                 exit 0\n\
                 ;;\n\
               *)\n\
                 exit 2\n\
                 ;;\n\
             esac\n",
            argv_log.display(),
            data_file.display(),
            data_file.display(),
            data_file.display(),
            data_file.display(),
            data_file.display()
        ),
        0o700,
    )
    .unwrap();

    let backend = LinuxSecretToolBackend { executable: script };
    assert_eq!(backend.load_key("oms.auth", "default").unwrap(), None);

    let key = MasterKeyBytes::from_array([0xAB; 32]);
    backend.store_key("oms.auth", "default", &key).unwrap();
    assert_eq!(
        backend.load_key("oms.auth", "default").unwrap(),
        Some(key.clone())
    );

    // Verify the hex secret was NEVER passed in command-line arguments and `--` separates
    // options from attribute key-value pairs in every subcommand.
    assert!(backend.delete_key("oms.auth", "default").unwrap());
    assert!(!backend.delete_key("oms.auth", "default").unwrap());
    assert_eq!(backend.load_key("oms.auth", "default").unwrap(), None);

    let logged_argv = fs::read_to_string(&argv_log).unwrap();
    assert!(!logged_argv.contains("abababab"));
    assert!(logged_argv.contains("lookup -- oms-service oms.auth oms-account default"));
    assert!(logged_argv.contains(
        "store --label OMS Master Key (oms.auth/default) -- oms-service oms.auth oms-account default"
    ));
    assert!(logged_argv.contains("clear -- oms-service oms.auth oms-account default"));

    // Leading-dash identifiers must fail closed before spawning.
    assert!(matches!(
        backend.store_key("--label", "default", &key),
        Err(VaultError::InvalidIdentifier {
            field: "service",
            ..
        })
    ));
    assert!(matches!(
        backend.load_key("oms.auth", "-w"),
        Err(VaultError::InvalidIdentifier {
            field: "account",
            ..
        })
    ));
}

#[test]
fn linux_secret_tool_probe_requires_executable_and_live_secret_service() {
    let _guard = lock_script_exec();
    let dir = TempDir::new().unwrap();
    let non_exec_dir = dir.path().join("non-exec");
    let exec_dir = dir.path().join("exec");
    fs::create_dir_all(&non_exec_dir).unwrap();
    fs::create_dir_all(&exec_dir).unwrap();

    // Non-executable file earlier in PATH must be skipped.
    let non_exec_tool = non_exec_dir.join("secret-tool");
    write_script(&non_exec_tool, "#!/bin/sh\nexit 0\n", 0o600).unwrap();
    let exec_tool = exec_dir.join("secret-tool");
    write_script(&exec_tool, "#!/bin/sh\nexit 1\n", 0o700).unwrap();

    let joined = std::env::join_paths([&non_exec_dir, &exec_dir]).unwrap();
    assert_eq!(find_secret_tool_in_paths(&joined), Some(exec_tool.clone()));
    assert_eq!(
        find_secret_tool_in_paths(&OsString::from(non_exec_dir.as_os_str())),
        None
    );

    // Live probe accepts exit 1 with empty stderr (service alive, probe item absent).
    assert!(LinuxSecretToolBackend::probe_executable(exec_tool, Duration::from_secs(2)).is_ok());

    // Live probe fails closed when D-Bus reports no org.freedesktop.secrets daemon.
    let missing_service = dir.path().join("secret-tool-no-daemon");
    write_script(
        &missing_service,
        "#!/bin/sh\n\
         echo 'secret-tool: The name org.freedesktop.secrets was not provided by any .service files' >&2\n\
         exit 1\n",
        0o700,
    )
    .unwrap();
    assert!(matches!(
        LinuxSecretToolBackend::probe_executable(missing_service, Duration::from_secs(2)),
        Err(VaultError::KeychainUnavailable { .. })
    ));

    // Live probe fails closed and cleans up a hung probe process after timeout.
    let hanging_tool = dir.path().join("secret-tool-hang");
    write_script(&hanging_tool, "#!/bin/sh\nexec sleep 30\n", 0o700).unwrap();
    assert!(matches!(
        LinuxSecretToolBackend::probe_executable(hanging_tool, Duration::from_millis(80)),
        Err(VaultError::KeychainUnavailable { .. })
    ));
}

#[test]
fn write_secret_and_reap_prevents_zombie_on_broken_pipe() {
    let _guard = lock_script_exec();
    let dir = TempDir::new().unwrap();
    let pid_file = dir.path().join("child.pid");
    let script = dir.path().join("epipe-child");
    // Write our PID, close stdin immediately, and exit non-zero so a large stdin write
    // hits EPIPE.
    write_script(
        &script,
        &format!(
            "#!/bin/sh\necho $$ > '{}'\nexec 0<&-\nexit 1\n",
            pid_file.display()
        ),
        0o700,
    )
    .unwrap();

    let child = Command::new(&script)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let child_pid = child.id();

    // Write more than the Linux pipe buffer (64 KiB) to reliably trigger EPIPE after the
    // child closes stdin and exits.
    let mut payload = "a".repeat(256 * 1024);
    let result = write_secret_and_reap(
        child,
        &mut payload,
        "test-backend",
        "write test stdin",
        "wait test child",
    );
    assert!(result.is_err());
    assert!(
        payload.is_empty(),
        "secret payload must be zeroized even when stdin write fails"
    );

    // Verify the child was fully reaped (no zombie `<defunct>` state in `/proc/<pid>/stat`).
    let proc_stat = PathBuf::from(format!("/proc/{child_pid}/stat"));
    if let Ok(stat_text) = fs::read_to_string(&proc_stat) {
        assert!(
            !stat_text.contains(") Z "),
            "child process {child_pid} leaked as a zombie: {stat_text}"
        );
    }
}

#[test]
fn macos_security_backend_fails_closed_on_stderr_and_unpersisted_interactive_writes() {
    let _guard = lock_script_exec();
    let dir = TempDir::new().unwrap();
    let data_file = dir.path().join("keychain.hex");
    let argv_log = dir.path().join("security-argv.log");
    let fake_ok = dir.path().join("fake-security-ok");
    write_script(
        &fake_ok,
        &format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             case \"$1\" in\n\
               default-keychain)\n\
                 exit 0\n\
                 ;;\n\
               -i)\n\
                 IFS= read -r line\n\
                 set -- $line\n\
                 # add-generic-password -U -s <svc> -a <acct> -w <hex>\n\
                 printf '%s' \"$8\" > '{}'\n\
                 exit 0\n\
                 ;;\n\
               find-generic-password)\n\
                 if [ -f '{}' ]; then\n\
                   cat '{}'\n\
                   exit 0\n\
                 fi\n\
                 exit 44\n\
                 ;;\n\
               delete-generic-password)\n\
                 if [ -f '{}' ]; then\n\
                   rm -f '{}'\n\
                   exit 0\n\
                 fi\n\
                 exit 44\n\
                 ;;\n\
               *)\n\
                 exit 2\n\
                 ;;\n\
             esac\n",
            argv_log.display(),
            data_file.display(),
            data_file.display(),
            data_file.display(),
            data_file.display(),
            data_file.display(),
        ),
        0o700,
    )
    .unwrap();

    let backend = MacOsSecurityBackend::probe_executable(fake_ok).unwrap();
    let key = MasterKeyBytes::from_array([0xCD; 32]);
    assert_eq!(backend.load_key("oms.auth", "default").unwrap(), None);
    backend.store_key("oms.auth", "default", &key).unwrap();
    assert_eq!(
        backend.load_key("oms.auth", "default").unwrap(),
        Some(key.clone())
    );
    assert!(backend.delete_key("oms.auth", "default").unwrap());
    assert!(!backend.delete_key("oms.auth", "default").unwrap());

    let logged_argv = fs::read_to_string(&argv_log).unwrap();
    assert!(!logged_argv.contains("cdcdcdcd"));

    // Leading-dash identifiers must fail closed before invoking `/usr/bin/security`.
    assert!(matches!(
        backend.store_key("-x", "default", &key),
        Err(VaultError::InvalidIdentifier {
            field: "service",
            ..
        })
    ));
    assert!(matches!(
        backend.delete_key("oms.auth", "-w"),
        Err(VaultError::InvalidIdentifier {
            field: "account",
            ..
        })
    ));

    // Interactive `-i` exits 0 on EOF even when `add-generic-password` fails with a locked
    // keychain error on stderr: store_key MUST fail closed and NEVER leak echoed secrets.
    let fake_locked = dir.path().join("fake-security-locked");
    write_script(
        &fake_locked,
        "#!/bin/sh\n\
         if [ \"$1\" = \"-i\" ]; then\n\
           IFS= read -r line\n\
           printf 'security: SecKeychainItemCreateFromContent (<default>): User interaction is not allowed. [%s]\\n' \"$line\" >&2\n\
           exit 0\n\
         fi\n\
         exit 44\n",
        0o700,
    )
    .unwrap();
    let locked_backend = MacOsSecurityBackend {
        executable: fake_locked,
    };
    let err = locked_backend
        .store_key("oms.auth", "default", &key)
        .unwrap_err();
    assert!(matches!(err, VaultError::KeychainBackend { .. }));
    assert!(
        !err.to_string().contains("cdcdcdcd"),
        "error message leaked hex key material: {err}"
    );

    // Even if `security -i` exited 0 with empty stderr without persisting, read-back fails
    // closed.
    let fake_silent_drop = dir.path().join("fake-security-silent");
    write_script(
        &fake_silent_drop,
        "#!/bin/sh\n\
         if [ \"$1\" = \"-i\" ]; then\n\
           cat >/dev/null\n\
           exit 0\n\
         fi\n\
         exit 44\n",
        0o700,
    )
    .unwrap();
    let silent_backend = MacOsSecurityBackend {
        executable: fake_silent_drop,
    };
    assert!(matches!(
        silent_backend.store_key("oms.auth", "default", &key),
        Err(VaultError::KeychainBackend { .. })
    ));
}

#[test]
fn linux_secret_tool_search_output_classification_distinguishes_absent_locked_and_errors() {
    // Truly absent entry: exit 0 or 1 with empty stdout and stderr.
    assert!(classify_secret_tool_search_output(Some(0), b"", b"").is_ok());
    assert!(classify_secret_tool_search_output(Some(1), b"  \n", b"\t\n").is_ok());

    // Locked entry reported on stderr (standard libsecret `secret-tool search` output).
    let locked_stderr = b"[/org/freedesktop/secrets/collection/login/42]\n\
                          label = OMS Master Key (oms.auth/default)\n\
                          schema = org.freedesktop.Secret.Generic\n\
                          attribute.oms-service = oms.auth\n\
                          attribute.oms-account = default\n";
    let err = classify_secret_tool_search_output(Some(0), b"", locked_stderr).unwrap_err();
    assert!(matches!(
        err,
        VaultError::KeychainBackend {
            backend: "secret-tool",
            ..
        }
    ));
    assert!(err.to_string().contains("locked"));

    // Locked entry reported on stdout also fails closed.
    let err =
        classify_secret_tool_search_output(Some(0), b"attribute.oms-service = oms.auth\n", b"")
            .unwrap_err();
    assert!(matches!(err, VaultError::KeychainBackend { .. }));
    assert!(err.to_string().contains("locked"));

    // Unexpected stderr error or non-0/1 exit status fails closed.
    assert!(matches!(
        classify_secret_tool_search_output(Some(1), b"", b"D-Bus connection closed\n"),
        Err(VaultError::KeychainBackend { .. })
    ));
    assert!(matches!(
        classify_secret_tool_search_output(Some(2), b"", b""),
        Err(VaultError::KeychainBackend { .. })
    ));
    assert!(matches!(
        classify_secret_tool_search_output(None, b"", b""),
        Err(VaultError::KeychainBackend { .. })
    ));
}

#[test]
fn linux_secret_tool_load_or_create_fails_closed_when_entry_exists_in_locked_keyring() {
    let _guard = lock_script_exec();
    let dir = TempDir::new().unwrap();
    let store_called_marker = dir.path().join("store-called");
    let argv_log = dir.path().join("locked-argv.log");
    let script = dir.path().join("fake-secret-tool-locked");
    write_script(
        &script,
        &format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             case \"$1\" in\n\
               lookup)\n\
                 # Simulates a locked keyring where the user dismisses the unlock prompt.\n\
                 exit 1\n\
                 ;;\n\
               search)\n\
                 # `secret-tool search` without `--unlock` prints attributes of locked items.\n\
                 printf '[/org/freedesktop/secrets/collection/login/7]\\nlabel = OMS Master Key\\nattribute.oms-service = oms.auth\\nattribute.oms-account = default\\n' >&2\n\
                 exit 0\n\
                 ;;\n\
               store)\n\
                 echo 'OVERWRITTEN' > '{}'\n\
                 exit 0\n\
                 ;;\n\
               *)\n\
                 exit 2\n\
                 ;;\n\
             esac\n",
            argv_log.display(),
            store_called_marker.display(),
        ),
        0o700,
    )
    .unwrap();

    let fallback_dir = dir.path().join("vault-lock-dir");
    let store = OsKeychainKeyStore::new_with_os_opener(
        VaultPolicy::RequireOsKeychain,
        Some(fallback_dir),
        |_| {
            Ok(ActiveBackend::LinuxSecretTool(LinuxSecretToolBackend {
                executable: script.clone(),
            }))
        },
    )
    .unwrap();

    // `load_key` must fail closed instead of returning `Ok(None)`.
    let load_err = store.load_key("oms.auth", "default").unwrap_err();
    assert!(matches!(
        load_err,
        VaultError::KeychainBackend {
            backend: "secret-tool",
            ..
        }
    ));

    // `load_or_create_key` must fail closed and NEVER invoke `secret-tool store`.
    let create_err = store.load_or_create_key("oms.auth", "default").unwrap_err();
    assert!(matches!(create_err, VaultError::KeychainBackend { .. }));
    assert!(
        !store_called_marker.exists(),
        "load_or_create_key overwrote a locked keyring entry"
    );

    let logged = fs::read_to_string(&argv_log).unwrap();
    assert!(logged.contains("search -- oms-service oms.auth oms-account default"));
    assert!(!logged.contains("--unlock"));
}

#[test]
fn linux_secret_tool_load_key_retries_lookup_when_second_call_finds_key() {
    let _guard = lock_script_exec();
    let dir = TempDir::new().unwrap();
    let first_lookup_marker = dir.path().join("lookup-called-once");
    let argv_log = dir.path().join("retry-argv.log");
    let script = dir.path().join("fake-secret-tool-retry");
    let expected = MasterKeyBytes::from_array([0x5A; 32]);
    let expected_hex = crate::vault::encode_key_hex(&expected);
    write_script(
        &script,
        &format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             case \"$1\" in\n\
               lookup)\n\
                 if [ -f '{}' ]; then\n\
                   printf '%s\\n' '{}'\n\
                   exit 0\n\
                 fi\n\
                 touch '{}'\n\
                 exit 1\n\
                 ;;\n\
               search)\n\
                 printf '[/org/freedesktop/secrets/collection/login/9]\\nlabel = OMS Master Key\\nattribute.oms-service = oms.auth\\nattribute.oms-account = default\\n' >&2\n\
                 exit 0\n\
                 ;;\n\
               *)\n\
                 exit 2\n\
                 ;;\n\
             esac\n",
            argv_log.display(),
            first_lookup_marker.display(),
            expected_hex.as_str(),
            first_lookup_marker.display(),
        ),
        0o700,
    )
    .unwrap();

    let backend = LinuxSecretToolBackend { executable: script };
    let loaded = backend.load_key("oms.auth", "default").unwrap();
    assert_eq!(loaded, Some(expected));

    let calls: Vec<String> = fs::read_to_string(&argv_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        calls,
        vec![
            "lookup -- oms-service oms.auth oms-account default",
            "search -- oms-service oms.auth oms-account default",
            "lookup -- oms-service oms.auth oms-account default",
        ]
    );
}

fn write_stateful_fake_secret_tool(dir: &Path, data_file: &Path) -> std::io::Result<PathBuf> {
    let script = dir.join("stateful-secret-tool");
    write_script(
        &script,
        &format!(
            "#!/bin/sh\n\
             case \"$1\" in\n\
               store)\n\
                 cat > '{}'\n\
                 exit 0\n\
                 ;;\n\
               lookup)\n\
                 if [ -f '{}' ]; then\n\
                   cat '{}'\n\
                   exit 0\n\
                 fi\n\
                 exit 1\n\
                 ;;\n\
               search)\n\
                 if [ -f '{}' ]; then\n\
                   printf '[/org/freedesktop/secrets/collection/login/1]\\nattribute.oms-service = oms.auth\\n' >&2\n\
                   exit 0\n\
                 fi\n\
                 exit 1\n\
                 ;;\n\
               clear)\n\
                 rm -f '{}'\n\
                 exit 0\n\
                 ;;\n\
               *)\n\
                 exit 2\n\
                 ;;\n\
             esac\n",
            data_file.display(),
            data_file.display(),
            data_file.display(),
            data_file.display(),
            data_file.display(),
        ),
        0o700,
    )?;
    Ok(script)
}

#[test]
fn prefer_os_keychain_marker_blocks_silent_fallback_after_keychain_creates_key() {
    let _guard = lock_script_exec();
    let dir = TempDir::new().unwrap();
    let fallback_dir = dir.path().join("fallback");
    let keychain_data = dir.path().join("keychain.hex");
    let script = write_stateful_fake_secret_tool(dir.path(), &keychain_data).unwrap();

    // Start 1: keychain is available; creating a key pins `.vault-backend` to LinuxSecretService.
    let first = OsKeychainKeyStore::new_with_os_opener(
        VaultPolicy::PreferOsKeychainWithFileFallback,
        Some(fallback_dir.clone()),
        |_| {
            Ok(ActiveBackend::LinuxSecretTool(LinuxSecretToolBackend {
                executable: script.clone(),
            }))
        },
    )
    .unwrap();
    assert_eq!(first.active_backend(), VaultBackendKind::LinuxSecretService);
    let created = first.load_or_create_key("oms.auth", "primary").unwrap();

    let marker_path = fallback_dir.join(BACKEND_MARKER_FILE_NAME);
    assert!(marker_path.is_file());
    assert_eq!(
        fs::symlink_metadata(&marker_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // Start 2: keychain is unavailable (e.g., headless cron job or D-Bus probe timeout).
    // Must fail closed with KeychainUnavailable and NEVER fall back to PrivateFile.
    let second = OsKeychainKeyStore::new_with_os_opener(
        VaultPolicy::PreferOsKeychainWithFileFallback,
        Some(fallback_dir.clone()),
        |_| {
            Err(VaultError::KeychainUnavailable {
                reason: "Secret Service timed out".to_owned(),
            })
        },
    );
    assert!(matches!(
        second,
        Err(VaultError::KeychainUnavailable { .. })
    ));

    // Verify no private-file `.key` was created in fallback_dir.
    let key_files: Vec<_> = fs::read_dir(&fallback_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| {
            Path::new(name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("key"))
        })
        .collect();
    assert_eq!(key_files, Vec::<String>::new());

    // Start 3: keychain returns; loads the exact same master key.
    let third = OsKeychainKeyStore::new_with_os_opener(
        VaultPolicy::PreferOsKeychainWithFileFallback,
        Some(fallback_dir),
        |_| {
            Ok(ActiveBackend::LinuxSecretTool(LinuxSecretToolBackend {
                executable: script.clone(),
            }))
        },
    )
    .unwrap();
    assert_eq!(third.active_backend(), VaultBackendKind::LinuxSecretService);
    assert_eq!(
        third.load_key("oms.auth", "primary").unwrap(),
        Some(created)
    );
}

#[test]
fn prefer_os_keychain_marker_retains_private_file_backend_and_allows_fallback_before_first_key() {
    let _guard = lock_script_exec();
    let dir = TempDir::new().unwrap();
    let fallback_dir = dir.path().join("fallback");
    let keychain_data = dir.path().join("keychain.hex");
    let script = write_stateful_fake_secret_tool(dir.path(), &keychain_data).unwrap();

    // Opening with keychain available when NO key exists yet must NOT pin the marker prematurely.
    let probe_only = OsKeychainKeyStore::new_with_os_opener(
        VaultPolicy::PreferOsKeychainWithFileFallback,
        Some(fallback_dir.clone()),
        |_| {
            Ok(ActiveBackend::LinuxSecretTool(LinuxSecretToolBackend {
                executable: script.clone(),
            }))
        },
    )
    .unwrap();
    assert_eq!(probe_only.load_key("oms.auth", "primary").unwrap(), None);
    assert!(!fallback_dir.join(BACKEND_MARKER_FILE_NAME).exists());

    // Because no key exists yet, a later start with keychain unavailable is allowed to fall back.
    let fallback_store = OsKeychainKeyStore::new_with_os_opener(
        VaultPolicy::PreferOsKeychainWithFileFallback,
        Some(fallback_dir.clone()),
        |_| {
            Err(VaultError::KeychainUnavailable {
                reason: "no D-Bus session".to_owned(),
            })
        },
    )
    .unwrap();
    assert_eq!(
        fallback_store.active_backend(),
        VaultBackendKind::PrivateFile
    );
    let created = fallback_store
        .load_or_create_key("oms.auth", "primary")
        .unwrap();

    // Once the fallback store persisted a key, a later start where the OS keychain becomes
    // available must stay on PrivateFile rather than switching to an empty keychain.
    let later = OsKeychainKeyStore::new_with_os_opener(
        VaultPolicy::PreferOsKeychainWithFileFallback,
        Some(fallback_dir),
        |_| {
            Ok(ActiveBackend::LinuxSecretTool(LinuxSecretToolBackend {
                executable: script.clone(),
            }))
        },
    )
    .unwrap();
    assert_eq!(later.active_backend(), VaultBackendKind::PrivateFile);
    assert_eq!(
        later.load_key("oms.auth", "primary").unwrap(),
        Some(created)
    );
}

#[test]
fn prefer_os_keychain_fails_closed_on_concurrent_pin_mismatch_and_tampered_marker() {
    let _guard = lock_script_exec();
    let dir = TempDir::new().unwrap();
    let fallback_dir = dir.path().join("fallback");
    let keychain_data = dir.path().join("keychain.hex");
    let script = write_stateful_fake_secret_tool(dir.path(), &keychain_data).unwrap();

    // Simulate two concurrent startups before any marker exists: one selected keychain, one fell
    // back to PrivateFile.
    let keychain_store = OsKeychainKeyStore::new_with_os_opener(
        VaultPolicy::PreferOsKeychainWithFileFallback,
        Some(fallback_dir.clone()),
        |_| {
            Ok(ActiveBackend::LinuxSecretTool(LinuxSecretToolBackend {
                executable: script.clone(),
            }))
        },
    )
    .unwrap();
    let stale_fallback = OsKeychainKeyStore::new_with_os_opener(
        VaultPolicy::PreferOsKeychainWithFileFallback,
        Some(fallback_dir.clone()),
        |_| {
            Err(VaultError::KeychainUnavailable {
                reason: "probe timed out".to_owned(),
            })
        },
    )
    .unwrap();

    let _ = keychain_store
        .load_or_create_key("oms.auth", "race")
        .unwrap();

    // The stale fallback instance must observe the persisted keychain marker under the vault lock
    // and refuse to mint a second key in PrivateFile.
    assert!(matches!(
        stale_fallback.load_or_create_key("oms.auth", "race"),
        Err(VaultError::KeychainUnavailable { .. })
    ));

    // Tampered marker content fails closed with InsecureStorage.
    let bad_dir = dir.path().join("bad-marker");
    let bad_file_store = PrivateFileKeyStore::new(bad_dir.clone());
    bad_file_store
        .write_private_blob(
            &bad_dir.join(BACKEND_MARKER_FILE_NAME),
            b"unknown-backend\n",
        )
        .unwrap();
    assert!(matches!(
        OsKeychainKeyStore::new_with_os_opener(
            VaultPolicy::PreferOsKeychainWithFileFallback,
            Some(bad_dir),
            |_| Err(VaultError::KeychainUnavailable {
                reason: "unused".to_owned(),
            }),
        ),
        Err(VaultError::InsecureStorage { .. })
    ));

    // Symlinked marker file fails closed with InsecureStorage.
    let link_dir = dir.path().join("symlink-marker");
    let link_file_store = PrivateFileKeyStore::new(link_dir.clone());
    link_file_store.ensure_private_dir().unwrap();
    let outside = dir.path().join("outside-marker");
    fs::write(&outside, b"private-file\n").unwrap();
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&outside, link_dir.join(BACKEND_MARKER_FILE_NAME)).unwrap();
    assert!(matches!(
        OsKeychainKeyStore::new_with_os_opener(
            VaultPolicy::PreferOsKeychainWithFileFallback,
            Some(link_dir),
            |_| Err(VaultError::KeychainUnavailable {
                reason: "unused".to_owned(),
            }),
        ),
        Err(VaultError::InsecureStorage { .. })
    ));
}

#[test]
fn linux_secret_tool_delete_clears_corrupted_entries_and_surfaces_backend_errors() {
    let _guard = lock_script_exec();
    let dir = TempDir::new().unwrap();
    let data_file = dir.path().join("stored.raw");
    let argv_log = dir.path().join("argv.log");
    let script = dir.path().join("fake-secret-tool-corrupt");
    write_script(
        &script,
        &format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             case \"$1\" in\n\
               lookup)\n\
                 if [ -f '{}' ]; then\n\
                   cat '{}'\n\
                   exit 0\n\
                 fi\n\
                 exit 1\n\
                 ;;\n\
               search)\n\
                 if [ -f '{}' ]; then\n\
                   printf '[/org/freedesktop/secrets/collection/login/1]\\nattribute.oms-service = oms.auth\\n' >&2\n\
                   exit 0\n\
                 fi\n\
                 exit 1\n\
                 ;;\n\
               clear)\n\
                 rm -f '{}'\n\
                 exit 0\n\
                 ;;\n\
               *)\n\
                 exit 2\n\
                 ;;\n\
             esac\n",
            argv_log.display(),
            data_file.display(),
            data_file.display(),
            data_file.display(),
            data_file.display(),
        ),
        0o700,
    )
    .unwrap();

    let backend = LinuxSecretToolBackend { executable: script };

    // Both non-hex ASCII and non-UTF-8 corrupted entries fail `load_key` with InvalidKeyMaterial,
    // yet `delete_key` must still clear them via `secret-tool clear` and return Ok(true).
    for payload in [b"corrupt".as_slice(), &[0xff, 0xfe, 0x00, 0x80]] {
        fs::write(&data_file, payload).unwrap();
        assert!(matches!(
            backend.load_key("oms.auth", "default"),
            Err(VaultError::InvalidKeyMaterial { .. })
        ));
        assert!(backend.delete_key("oms.auth", "default").unwrap());
        assert!(!data_file.exists());
        assert_eq!(backend.load_key("oms.auth", "default").unwrap(), None);
        assert!(!backend.delete_key("oms.auth", "default").unwrap());
    }
    let logged = fs::read_to_string(&argv_log).unwrap();
    assert!(logged.contains("clear -- oms-service oms.auth oms-account default"));

    // A locked keyring entry must fail closed without falsely returning Ok(false) or calling clear.
    let locked_log = dir.path().join("locked-delete-argv.log");
    let locked_script = dir.path().join("fake-secret-tool-locked-delete");
    write_script(
        &locked_script,
        &format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             case \"$1\" in\n\
               lookup)\n\
                 exit 1\n\
                 ;;\n\
               search)\n\
                 printf '[/org/freedesktop/secrets/collection/login/7]\\nattribute.oms-service = oms.auth\\n' >&2\n\
                 exit 0\n\
                 ;;\n\
               *)\n\
                 exit 2\n\
                 ;;\n\
             esac\n",
            locked_log.display(),
        ),
        0o700,
    )
    .unwrap();
    let locked_backend = LinuxSecretToolBackend {
        executable: locked_script,
    };
    assert!(matches!(
        locked_backend.delete_key("oms.auth", "default"),
        Err(VaultError::KeychainBackend { .. })
    ));
    let locked_logged = fs::read_to_string(&locked_log).unwrap();
    assert!(!locked_logged.contains("clear"));

    // A real D-Bus/backend error during lookup must still fail closed without calling clear.
    let failing_log = dir.path().join("failing-argv.log");
    let failing_script = dir.path().join("fake-secret-tool-error");
    write_script(
        &failing_script,
        &format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{}'\n\
             echo 'secret-tool: cannot unlock keyring' >&2\n\
             exit 1\n",
            failing_log.display(),
        ),
        0o700,
    )
    .unwrap();
    let failing_backend = LinuxSecretToolBackend {
        executable: failing_script,
    };
    assert!(matches!(
        failing_backend.delete_key("oms.auth", "default"),
        Err(VaultError::KeychainBackend { .. })
    ));
    let failing_logged = fs::read_to_string(&failing_log).unwrap();
    assert!(!failing_logged.contains("clear"));
}

#[test]
fn macos_security_load_or_create_converges_without_clobbering_existing_item() {
    let _guard = lock_script_exec();
    let dir = TempDir::new().unwrap();
    let data_file = dir.path().join("keychain.hex");
    let script = dir.path().join("fake-security-no-clobber");
    write_script(
        &script,
        &format!(
            "#!/bin/sh\n\
             case \"$1\" in\n\
               -i)\n\
                 IFS= read -r line\n\
                 set -- $line\n\
                 if [ \"$2\" = \"-U\" ]; then\n\
                   printf '%s' \"$8\" > '{}'\n\
                   exit 0\n\
                 fi\n\
                 if [ -f '{}' ]; then\n\
                   echo 'security: The specified item already exists in the keychain.' >&2\n\
                   exit 0\n\
                 fi\n\
                 printf '%s' \"$7\" > '{}'\n\
                 exit 0\n\
                 ;;\n\
               find-generic-password)\n\
                 if [ -f '{}' ]; then\n\
                   cat '{}'\n\
                   exit 0\n\
                 fi\n\
                 exit 44\n\
                 ;;\n\
               *)\n\
                 exit 2\n\
                 ;;\n\
             esac\n",
            data_file.display(),
            data_file.display(),
            data_file.display(),
            data_file.display(),
            data_file.display(),
        ),
        0o700,
    )
    .unwrap();

    let backend = MacOsSecurityBackend { executable: script };

    // First create_key_if_absent creates without `-U` and persists the generated key.
    let initial = MasterKeyBytes::generate().unwrap();
    let created = backend
        .create_key_if_absent("oms.auth", "default", &initial)
        .unwrap();
    assert_eq!(created, initial);
    assert_eq!(
        backend.load_key("oms.auth", "default").unwrap(),
        Some(created.clone())
    );

    // Simulate another process racing past initial `load_key` and attempting create-if-absent
    // with a distinct candidate key: must NOT overwrite `created` and must return `created`.
    let losing_candidate = MasterKeyBytes::from_array([0xEE; 32]);
    assert_ne!(losing_candidate, created);
    let converged = backend
        .create_key_if_absent("oms.auth", "default", &losing_candidate)
        .unwrap();
    assert_eq!(converged, created);
    assert_eq!(
        backend.load_key("oms.auth", "default").unwrap(),
        Some(created)
    );
}

#[test]
fn linux_secret_tool_load_or_create_serializes_with_cross_process_lock_file() {
    let _guard = lock_script_exec();
    let dir = TempDir::new().unwrap();
    let data_file = dir.path().join("stored.hex");
    let store_count = dir.path().join("store.count");
    let lock_dir = dir.path().join("locks");
    let script = dir.path().join("fake-secret-tool-locked");
    write_script(
        &script,
        &format!(
            "#!/bin/sh\n\
             case \"$1\" in\n\
               store)\n\
                 printf 'x\\n' >> '{}'\n\
                 cat > '{}'\n\
                 exit 0\n\
                 ;;\n\
               lookup)\n\
                 if [ -f '{}' ]; then\n\
                   cat '{}'\n\
                   exit 0\n\
                 fi\n\
                 exit 1\n\
                 ;;\n\
               search)\n\
                 if [ -f '{}' ]; then\n\
                   printf '[/org/freedesktop/secrets/collection/login/1]\\nattribute.oms-service = oms.auth\\n' >&2\n\
                   exit 0\n\
                 fi\n\
                 exit 1\n\
                 ;;\n\
               *)\n\
                 exit 2\n\
                 ;;\n\
             esac\n",
            store_count.display(),
            data_file.display(),
            data_file.display(),
            data_file.display(),
            data_file.display(),
        ),
        0o700,
    )
    .unwrap();

    let backend = LinuxSecretToolBackend {
        executable: script.clone(),
    };
    let store = OsKeychainKeyStore::new_with_os_opener(
        VaultPolicy::RequireOsKeychain,
        Some(lock_dir.clone()),
        |_| Ok(ActiveBackend::LinuxSecretTool(backend.clone())),
    )
    .unwrap();

    // Hold the exclusive OS lock on `.vault.lock` as if another OS process won creation first.
    let held_lock = PrivateFileKeyStore::new(lock_dir)
        .open_private_lock_file(crate::vault::lock::VAULT_LOCK_FILE_NAME)
        .unwrap();
    held_lock.lock().unwrap();

    let racing_store = store.clone();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let worker = thread::spawn(move || {
        entered_tx.send(()).unwrap();
        racing_store
            .load_or_create_key("oms.auth", "serialized")
            .unwrap()
    });
    entered_rx.recv().unwrap();
    thread::sleep(Duration::from_millis(40));
    assert!(
        !worker.is_finished(),
        "second creator must block while another process holds the cross-process lock"
    );

    // Winning process writes the master key and releases the cross-process lock.
    let winner = MasterKeyBytes::from_array([0x77; 32]);
    backend
        .store_key("oms.auth", "serialized", &winner)
        .unwrap();
    held_lock.unlock().unwrap();
    drop(held_lock);

    let returned = worker.join().unwrap();
    assert_eq!(returned, winner);
    assert_eq!(
        store.load_key("oms.auth", "serialized").unwrap(),
        Some(winner)
    );
    // `secret-tool store` must have run exactly once (from the winner), never clobbered.
    let stores = fs::read_to_string(&store_count).unwrap();
    assert_eq!(stores.lines().count(), 1);
}

#[test]
fn prefer_os_keychain_refuses_its_key_once_another_process_pinned_private_files() {
    let _guard = lock_script_exec();
    let dir = TempDir::new().unwrap();
    let fallback_dir = dir.path().join("fallback");
    let keychain_data = dir.path().join("keychain.hex");
    let script = write_stateful_fake_secret_tool(dir.path(), &keychain_data).unwrap();
    let open = |policy, has_keychain: bool| {
        OsKeychainKeyStore::new_with_os_opener(policy, Some(fallback_dir.clone()), |_| {
            if !has_keychain {
                return Err(VaultError::KeychainUnavailable {
                    reason: "no D-Bus session".to_owned(),
                });
            }
            Ok(ActiveBackend::LinuxSecretTool(LinuxSecretToolBackend {
                executable: script.clone(),
            }))
        })
        .unwrap()
    };

    // This policy stores a key in the keychain without recording the backend.
    open(VaultPolicy::RequireOsKeychain, true)
        .load_or_create_key("oms.auth", "primary")
        .unwrap();

    let prefer = VaultPolicy::PreferOsKeychainWithFileFallback;
    let keychain_store = open(prefer, true);
    open(prefer, false)
        .load_or_create_key("oms.auth", "primary")
        .unwrap();

    assert!(matches!(
        keychain_store.load_key("oms.auth", "primary"),
        Err(VaultError::InsecureStorage { .. })
    ));
    assert!(matches!(
        keychain_store.load_or_create_key("oms.auth", "primary"),
        Err(VaultError::InsecureStorage { .. })
    ));
}
