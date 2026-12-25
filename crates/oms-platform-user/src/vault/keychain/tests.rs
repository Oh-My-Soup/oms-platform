//! Behavior-named unit tests for OS keychain backends, probes, and child reaping.

use std::{
    ffi::OsString, fs, os::unix::fs::PermissionsExt as _, path::Path, sync::Mutex, time::Duration,
};

use tempfile::TempDir;

use super::*;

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
            data_file.display()
        ),
        0o700,
    )
    .unwrap();

    let backend = LinuxSecretToolBackend {
        executable: script,
        lock_dir: None,
    };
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
        ),
        0o700,
    )
    .unwrap();

    let backend = LinuxSecretToolBackend {
        executable: script,
        lock_dir: None,
    };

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
        lock_dir: None,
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

    // First load_or_create_key creates without `-U` and persists the generated key.
    let created = backend.load_or_create_key("oms.auth", "default").unwrap();
    assert_eq!(
        backend.load_key("oms.auth", "default").unwrap(),
        Some(created.clone())
    );

    // Simulate another process racing past initial `load_key` and attempting create-if-absent
    // with a distinct candidate key: must NOT overwrite `created` and must return `created`.
    let losing_candidate = MasterKeyBytes::from_array([0xEE; 32]);
    assert_ne!(losing_candidate, created);
    let converged = backend
        .store_key_with_mode("oms.auth", "default", &losing_candidate, false)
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
               *)\n\
                 exit 2\n\
                 ;;\n\
             esac\n",
            store_count.display(),
            data_file.display(),
            data_file.display(),
            data_file.display(),
        ),
        0o700,
    )
    .unwrap();

    let backend = LinuxSecretToolBackend {
        executable: script,
        lock_dir: Some(lock_dir.clone()),
    };

    // Hold the cross-process lock file as if another OS process won creation first.
    let held_lock = super::super::private_file::acquire_exclusive_lock_file(
        &lock_dir,
        "secret-tool-create.lock",
    )
    .unwrap();

    let racing_backend = backend.clone();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let worker = thread::spawn(move || {
        entered_tx.send(()).unwrap();
        racing_backend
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
    drop(held_lock);

    let returned = worker.join().unwrap();
    assert_eq!(returned, winner);
    assert_eq!(
        backend.load_key("oms.auth", "serialized").unwrap(),
        Some(winner)
    );
    // `secret-tool store` must have run exactly once (from the winner), never clobbered.
    let stores = fs::read_to_string(&store_count).unwrap();
    assert_eq!(stores.lines().count(), 1);
}
