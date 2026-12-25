//! Behavior-named integration tests for `oms-platform-pty`.

#[cfg(any(unix, windows))]
use std::io::Read;
#[cfg(unix)]
use std::io::{ErrorKind, Write};

#[cfg(any(unix, windows))]
use oms_platform_pty::PtyCommand;
use oms_platform_pty::{
    DEFAULT_PTY_COLS, DEFAULT_PTY_ROWS, MAX_PTY_DIMENSION, MIN_PTY_DIMENSION, PtyError, PtySize,
    open_pty,
};

#[test]
fn pty_size_rejects_zero_and_oversized_dimensions() {
    assert_eq!(
        PtySize::default(),
        PtySize {
            cols: DEFAULT_PTY_COLS,
            rows: DEFAULT_PTY_ROWS,
        }
    );
    assert_eq!(
        PtySize::clamped(0, u16::MAX),
        PtySize {
            cols: MIN_PTY_DIMENSION,
            rows: MAX_PTY_DIMENSION,
        }
    );

    for invalid in [
        PtySize { cols: 0, rows: 24 },
        PtySize { cols: 80, rows: 0 },
        PtySize { cols: 0, rows: 0 },
        PtySize {
            cols: MAX_PTY_DIMENSION.saturating_add(1),
            rows: 24,
        },
        PtySize {
            cols: 80,
            rows: MAX_PTY_DIMENSION.saturating_add(1),
        },
    ] {
        assert!(
            matches!(
                PtySize::new(invalid.cols, invalid.rows),
                Err(PtyError::InvalidSize { .. })
            ),
            "expected InvalidSize for {invalid:?}"
        );
        assert!(
            matches!(open_pty(invalid), Err(PtyError::InvalidSize { .. })),
            "expected open_pty to fail closed for {invalid:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn pty_master_and_slave_exchange_bytes_bidirectionally() {
    let pair = open_pty(PtySize::new(80, 24).unwrap()).unwrap();
    let (mut master, mut slave) = pair.into_parts();

    // Slave -> Master
    slave.write_all(b"from-slave\n").unwrap();
    let mut from_slave = [0_u8; 64];
    let read_master = master.read(&mut from_slave).unwrap();
    let master_text = String::from_utf8_lossy(&from_slave[..read_master]);
    assert!(
        master_text.contains("from-slave"),
        "expected slave output on master, got {master_text:?}"
    );

    // Master -> Slave (canonical mode delivers line on '\n')
    let mut writer = master.try_clone_writer().unwrap();
    writer.write_all(b"from-master\n").unwrap();
    writer.flush().unwrap();

    let mut from_master = [0_u8; 64];
    let read_slave = slave.read(&mut from_master).unwrap();
    let slave_text = String::from_utf8_lossy(&from_master[..read_slave]);
    assert!(
        slave_text.contains("from-master"),
        "expected master input on slave, got {slave_text:?}"
    );
}

#[test]
fn pty_resize_updates_reported_dimensions() {
    let initial = PtySize::new(80, 24).unwrap();
    let pair = open_pty(initial).unwrap();
    assert_eq!(pair.master.size().unwrap(), initial);

    let resized = PtySize::new(132, 43).unwrap();
    pair.master.resize(resized).unwrap();
    assert_eq!(pair.master.size().unwrap(), resized);

    let invalid = PtySize { cols: 0, rows: 10 };
    assert!(matches!(
        pair.master.resize(invalid),
        Err(PtyError::InvalidSize { cols: 0, rows: 10 })
    ));
    assert_eq!(pair.master.size().unwrap(), resized);
}

#[cfg(unix)]
#[test]
fn pty_nonblocking_mode_returns_would_block_when_idle() {
    let mut pair = open_pty(PtySize::default()).unwrap();
    assert!(!pair.master.is_nonblocking().unwrap());

    pair.master.set_nonblocking(true).unwrap();
    assert!(pair.master.is_nonblocking().unwrap());

    let mut buf = [0_u8; 16];
    let err = pair.master.read(&mut buf).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::WouldBlock);

    pair.master.set_nonblocking(false).unwrap();
    assert!(!pair.master.is_nonblocking().unwrap());
}

#[cfg(unix)]
#[test]
fn pty_spawns_shell_attached_to_slave_and_reports_size() {
    use std::process::Command;

    let size = PtySize::new(96, 31).unwrap();
    let pair = open_pty(size).unwrap();
    let (mut master, slave) = pair.into_parts();

    let mut command = Command::new("/bin/sh");
    command.args(["-c", "printf 'hello '; stty size"]);

    let mut child = slave.spawn_command(&mut command).unwrap();
    let mut output = String::new();
    master.read_to_string(&mut output).unwrap();

    let status = child.wait().unwrap();
    assert!(status.success(), "unexpected status: {status:?}");
    assert!(
        output.contains("hello") && output.contains("31 96"),
        "expected 'hello' and '31 96' from stty size, got {output:?}"
    );
}

#[cfg(unix)]
#[test]
fn pty_child_receives_input_written_to_master() {
    use std::process::Command;

    let pair = open_pty(PtySize::default()).unwrap();
    let (master, slave) = pair.into_parts();

    let mut command = Command::new("/bin/sh");
    command.args(["-c", "IFS= read -r line; printf 'echo:%s\\n' \"$line\""]);

    let mut child = slave.spawn_command(&mut command).unwrap();
    let mut reader = master.try_clone_reader().unwrap();
    let mut writer = master.try_clone_writer().unwrap();

    writer.write_all(b"pty-input-ok\n").unwrap();
    writer.flush().unwrap();

    let mut output = String::new();
    reader.read_to_string(&mut output).unwrap();
    let status = child.wait().unwrap();

    assert!(status.success(), "unexpected status: {status:?}");
    assert!(
        output.contains("echo:pty-input-ok"),
        "expected child reply in output, got {output:?}"
    );
}

#[cfg(unix)]
#[test]
fn pty_master_observes_clean_eof_when_slave_is_dropped() {
    let pair = open_pty(PtySize::default()).unwrap();
    let (mut master, mut slave) = pair.into_parts();

    slave.write_all(b"final-bytes").unwrap();
    // Drain written bytes before closing the last slave descriptor: macOS BSD PTYs can return
    // immediate EOF on the master once the final slave FD closes, without draining unread output.
    let mut collected = Vec::new();
    let mut chunk = [0_u8; 64];
    while !String::from_utf8_lossy(&collected).contains("final-bytes") {
        let count = master.read(&mut chunk).unwrap();
        assert!(count > 0, "unexpected EOF before receiving written bytes");
        collected.extend_from_slice(&chunk[..count]);
    }
    drop(slave);

    let mut remaining = Vec::new();
    master.read_to_end(&mut remaining).unwrap();

    let mut extra = [0_u8; 8];
    assert_eq!(master.read(&mut extra).unwrap(), 0);
}

#[cfg(unix)]
#[test]
fn pty_slave_into_stdio_triplet_attaches_std_command() {
    use std::process::Command;

    let pair = open_pty(PtySize::default()).unwrap();
    let (mut master, slave) = pair.into_parts();
    let (stdin, stdout, stderr) = slave.into_stdio_triplet().unwrap();

    let mut child = Command::new("/bin/sh")
        .args(["-c", "printf 'triplet-ok'"])
        .stdin(stdin)
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .unwrap();

    let mut output = String::new();
    master.read_to_string(&mut output).unwrap();
    let status = child.wait().unwrap();

    assert!(status.success());
    assert!(
        output.contains("triplet-ok"),
        "expected output from attached command, got {output:?}"
    );
}

#[cfg(unix)]
#[test]
fn pty_slave_spawns_the_same_std_command_again() {
    use std::process::Command;

    // `/dev/tty` only opens in a process with a controlling terminal.
    let mut command = Command::new("/bin/sh");
    command.args(["-c", ": </dev/tty && printf 'reuse-ok'"]);

    for _ in 0..2 {
        let (mut master, slave) = open_pty(PtySize::default()).unwrap().into_parts();
        let mut child = slave.spawn_command(&mut command).unwrap();
        let mut output = String::new();
        master.read_to_string(&mut output).unwrap();
        let status = child.wait().unwrap();

        assert!(status.success(), "unexpected status: {status:?}");
        assert_eq!(output, "reuse-ok");
    }
}

#[cfg(unix)]
#[test]
fn pty_descriptors_do_not_leak_across_unrelated_child_exec() {
    use std::process::{Command, Stdio};

    let pair = open_pty(PtySize::default()).unwrap();
    let (mut master, slave) = pair.into_parts();

    // Spawn an unrelated child that stays alive briefly; because master/slave are `O_CLOEXEC`,
    // this child must NOT inherit the slave descriptor.
    let mut unrelated = Command::new("/bin/sh")
        .args(["-c", "sleep 2"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Dropping the parent's slave must produce immediate EOF on `master` even while `unrelated`
    // is still running.
    drop(slave);
    let mut buf = [0_u8; 8];
    let read = master.read(&mut buf).unwrap();
    assert_eq!(read, 0, "unrelated child inherited PTY slave fd");

    unrelated.kill().unwrap();
    let status = unrelated.wait().unwrap();
    assert!(!status.success());
}

#[cfg(unix)]
#[test]
fn pty_spawn_honors_env_clear_and_explicit_environment_overrides() {
    assert!(
        std::env::var_os("CARGO_MANIFEST_DIR").is_some(),
        "expected cargo test parent environment variable CARGO_MANIFEST_DIR to be set"
    );

    let pair = open_pty(PtySize::default()).unwrap();
    let (mut master, slave) = pair.into_parts();

    let mut command = PtyCommand::new("/bin/sh");
    command
        .args([
            "-c",
            "printf 'manifest=%s;home=%s;explicit=%s;prior=%s\\n' \"${CARGO_MANIFEST_DIR:-unset}\" \"${HOME:-unset}\" \"${OMS_EXPLICIT:-unset}\" \"${OMS_BEFORE_CLEAR:-unset}\"",
        ])
        .env("OMS_BEFORE_CLEAR", "must-not-appear")
        .env_clear()
        .env("OMS_EXPLICIT", "visible");

    let mut child = slave.spawn(&command).unwrap();
    let mut output = String::new();
    master.read_to_string(&mut output).unwrap();
    let status = child.wait().unwrap();

    assert!(status.success(), "unexpected status: {status:?}");
    assert!(
        output.contains("manifest=unset;home=unset;explicit=visible;prior=unset"),
        "expected cleared parent environment with explicit variable, got {output:?}"
    );
}

#[cfg(windows)]
fn windows_cmd_exe_path() -> std::path::PathBuf {
    if let Some(comspec) = std::env::var_os("COMSPEC") {
        let path = std::path::PathBuf::from(comspec);
        if path.is_absolute() && path.is_file() {
            return path;
        }
    }
    let system_root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map_or_else(
            || std::path::PathBuf::from(r"C:\Windows"),
            std::path::PathBuf::from,
        );
    system_root.join("System32").join("cmd.exe")
}

#[cfg(windows)]
#[test]
fn pty_spawns_cmd_on_windows_conpty_and_reads_output_to_eof() {
    let pair = open_pty(PtySize::new(96, 31).unwrap()).unwrap();
    let (mut master, slave) = pair.into_parts();

    let mut command = PtyCommand::new(windows_cmd_exe_path());
    command.args(["/C", "echo oms-conpty-eof-ok"]);

    let mut child = slave.spawn(&command).unwrap();
    let mut output = Vec::new();
    master.read_to_end(&mut output).unwrap();

    let status = child.wait().unwrap();
    assert!(status.success(), "unexpected status: {status:?}");
    let text = String::from_utf8_lossy(&output);
    assert!(
        text.contains("oms-conpty-eof-ok"),
        "expected child output before EOF, got {text:?}"
    );
}

#[cfg(windows)]
#[test]
fn pty_cloned_reader_observes_eof_after_master_drop_without_deadlock() {
    // 1. Split reader + writer pattern: keeping a cloned writer open across `drop(master)` runs
    //    the child cleanly to exit `0` while the cloned reader observes full output and clean EOF.
    let pair = open_pty(PtySize::default()).unwrap();
    let (master, slave) = pair.into_parts();
    let mut reader = master.try_clone_reader().unwrap();
    let writer = master.try_clone_writer().unwrap();

    let mut command = PtyCommand::new(windows_cmd_exe_path());
    command.args(["/C", "echo oms-conpty-clone-ok"]);

    let mut child = slave.spawn(&command).unwrap();
    drop(master);

    let mut output = Vec::new();
    reader.read_to_end(&mut output).unwrap();
    drop(writer);

    let status = child.wait().unwrap();
    assert!(status.success(), "unexpected status: {status:?}");
    let text = String::from_utf8_lossy(&output);
    assert!(
        text.contains("oms-conpty-clone-ok"),
        "expected cloned reader output before EOF, got {text:?}"
    );

    // 2. Reader-only master drop: `PtyReader` shares the input pipe handle with `PtyMaster`, so
    //    dropping `master` without a separate writer matches Unix PTY semantics — the child runs
    //    to exit `0` (no premature `CTRL_CLOSE_EVENT`) and `reader` observes full output and EOF
    //    without deadlocking.
    let pair2 = open_pty(PtySize::default()).unwrap();
    let (master2, slave2) = pair2.into_parts();
    let mut reader2 = master2.try_clone_reader().unwrap();

    let mut command2 = PtyCommand::new(windows_cmd_exe_path());
    command2.args(["/C", "echo oms-conpty-drop-ok"]);

    let mut child2 = slave2.spawn(&command2).unwrap();
    drop(master2);

    let mut output2 = Vec::new();
    reader2.read_to_end(&mut output2).unwrap();

    let status2 = child2.wait().unwrap();
    assert!(status2.success(), "unexpected status: {status2:?}");
    let text2 = String::from_utf8_lossy(&output2);
    assert!(
        text2.contains("oms-conpty-drop-ok"),
        "expected cloned reader output before EOF, got {text2:?}"
    );
}

#[cfg(windows)]
#[test]
fn pty_windows_rejects_relative_program_and_batch_files() {
    for rejected in [
        "cmd.exe",
        r".\cmd.exe",
        r"C:\Windows\System32\fake.bat",
        r"C:\Windows\System32\fake.CMD . ",
    ] {
        let pair = open_pty(PtySize::default()).unwrap();
        let command = PtyCommand::new(rejected);
        assert!(
            matches!(pair.slave.spawn(&command), Err(PtyError::Io { .. })),
            "expected Windows ConPTY spawn to reject {rejected:?}"
        );
    }
}
