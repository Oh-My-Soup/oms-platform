//! The Seatbelt profile of a policy.
//!
//! There is no public reference for the profile language. The rules are taken from profiles that
//! are in wide use, and the tests in `tests/macos.rs` check what they allow and deny:
//!
//! - Chromium, `sandbox/policy/mac/common.sb`, `renderer.sb` and `network.sb`:
//!   <https://chromium.googlesource.com/chromium/src/+/main/sandbox/policy/mac/>
//! - Codex, `codex-rs/sandboxing/src/*.sbpl`: <https://github.com/openai/codex>
//! - Apple, `/System/Library/Sandbox/Profiles` (`system.sb`, `dyld-support.sb`), indexed in
//!   <https://dnesting.com/2026/macos-sandbox-sbpl-reference/>
//! - `setsid` and `setpgid`: <https://github.com/kstackhq/kstack>, `profile_darwin.sb`
//!
//! The last rule that matches an operation decides.

use std::{
    ffi::OsString,
    fs, io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use crate::{error::ConfinementError, policy::ConfinementPolicy};

const BASE: &str = include_str!("profile/base.sb");
const SYSTEM_LIBRARIES: &str = include_str!("profile/system_libraries.sb");
const NETWORK: &str = include_str!("profile/network.sb");

const STANDARD_DEVICES: &str = r#"
(allow file-read* file-write-data file-ioctl
  (literal "/dev/null")
  (literal "/dev/zero")
  (literal "/dev/random")
  (literal "/dev/urandom"))
"#;

/// `/bin/sh` replaces itself with the shell that `/private/var/select/sh` names, see `sh(1)`.
const SYSTEM_SHELL: &str = "/bin/sh";
const SYSTEM_SHELL_RULES: &str = r#"
(allow file-read* (subpath "/private/var/select"))
(allow file-read* file-map-executable process-exec*
  (literal "/bin/bash")
  (literal "/bin/dash")
  (literal "/bin/zsh"))
"#;

/// The rights that one granted path gives.
#[derive(Debug, Clone, Copy)]
enum Access {
    Read,
    Execute,
    Write,
}

/// A profile, with the paths that it names as parameters.
#[derive(Debug)]
pub(super) struct Profile {
    text: String,
    /// Values of the parameters `PATH_0`, `PATH_1` and so on.
    paths: Vec<PathBuf>,
}

impl Profile {
    /// Build the profile of `policy` for the program `exec_path`, which must have no links.
    ///
    /// # Errors
    ///
    /// Returns an error if a granted path does not exist, or is no file and no folder.
    pub(super) fn for_policy(
        policy: &ConfinementPolicy,
        exec_path: &Path,
    ) -> Result<Self, ConfinementError> {
        let mut profile = Self {
            text: BASE.to_owned(),
            paths: Vec::new(),
        };
        profile.add_process_rules(policy);
        if policy.include_system_libs {
            profile.text.push_str(SYSTEM_LIBRARIES);
        }
        if policy.allow_standard_devices {
            profile.text.push_str(STANDARD_DEVICES);
        }
        if policy.allow_network {
            profile.text.push_str(NETWORK);
            // Only for connections. A program cannot create a socket file on Linux either.
            if policy.allow_unix_sockets {
                profile.add_rule("(allow network-outbound (subpath \"/\"))");
            }
        }

        profile.grant(exec_path, Access::Execute)?;
        if exec_path == Path::new(SYSTEM_SHELL) {
            profile.text.push_str(SYSTEM_SHELL_RULES);
        }
        for path in &policy.read_only_paths {
            profile.grant(path, Access::Read)?;
        }
        for path in &policy.executable_paths {
            profile.grant(path, Access::Execute)?;
        }
        for path in &policy.read_write_paths {
            profile.grant(path, Access::Write)?;
        }
        // Named pipes connect processes.
        if !policy.allow_subprocess {
            profile.add_rule("(if (defined? 'FIFO) (deny file-write-create (vnode-type FIFO)))");
        }
        Ok(profile)
    }

    /// Add one line. `rule` must not contain text from outside this program.
    pub(super) fn add_rule(&mut self, rule: &str) {
        self.text.push('\n');
        self.text.push_str(rule);
    }

    /// The arguments of `sandbox-exec` before the program. The paths are values of parameters, so
    /// no path can be read as a rule.
    pub(super) fn into_arguments(self) -> Vec<OsString> {
        let mut arguments = vec![OsString::from("-p"), OsString::from(self.text)];
        for (index, path) in self.paths.into_iter().enumerate() {
            let mut definition = OsString::from(format!("{}=", parameter_name(index)));
            definition.push(path);
            arguments.push(OsString::from("-D"));
            arguments.push(definition);
        }
        arguments.push(OsString::from("--"));
        arguments
    }

    fn add_process_rules(&mut self, policy: &ConfinementPolicy) {
        let target = if policy.allow_subprocess {
            self.add_rule("(allow process-fork)");
            "same-sandbox"
        } else {
            "self"
        };
        self.add_rule(&format!("(allow signal (target {target}))"));
        self.add_rule(&format!("(allow process-info* (target {target}))"));

        // A process must not leave the group that is killed with it. `posix_spawn` can do that
        // too: without a new process, it replaces the program and changes the group at once.
        let mut denied_calls = vec!["SYS_ptrace", "SYS_setsid"];
        if !policy.allow_process_groups {
            denied_calls.push("SYS_setpgid");
        }
        if !policy.allow_subprocess {
            denied_calls.push("SYS_posix_spawn");
        }
        self.add_rule(&format!(
            "(deny syscall-unix (syscall-number {}))",
            denied_calls.join(" ")
        ));
    }

    fn grant(&mut self, path: &Path, access: Access) -> Result<(), ConfinementError> {
        let failed = |context| {
            move |source: io::Error| ConfinementError::SetupFailed {
                context,
                path: Some(path.to_path_buf()),
                source,
            }
        };
        // The kernel compares with the real path of a file.
        let real_path = fs::canonicalize(path).map_err(failed("resolve a granted path"))?;
        let file_type = fs::metadata(&real_path)
            .map_err(failed("inspect a granted path"))?
            .file_type();
        if !file_type.is_file() && !file_type.is_dir() {
            return Err(ConfinementError::InvalidPolicy {
                reason: format!(
                    "granted path '{}' must be a regular file or directory",
                    path.display()
                ),
            });
        }

        let parameter = parameter_name(self.paths.len());
        self.paths.push(real_path);
        let below = format!("(subpath (param \"{parameter}\"))");
        let operations = match access {
            Access::Read => "file-read*",
            Access::Execute => "file-read* file-map-executable process-exec*",
            Access::Write => "file-read* file-write*",
        };
        self.add_rule(&format!("(allow {operations} {below})"));
        // Copying a file may share its blocks, which counts as an operation on the source.
        self.add_rule(&format!(
            "(if (defined? 'file-clone) (allow file-clone {below}))"
        ));
        if matches!(access, Access::Write) {
            self.add_rule(&format!(
                "(if (defined? 'file-link) (allow file-link {below}))"
            ));
            // The path itself belongs to its parent folder, which was not granted.
            self.add_rule(&format!(
                "(deny file-write-unlink (literal (param \"{parameter}\")))"
            ));
        }
        Ok(())
    }
}

fn parameter_name(index: usize) -> String {
    format!("PATH_{index}")
}

/// The path of the program without links.
///
/// # Errors
///
/// Returns an error if it is not an executable file.
pub(super) fn resolve_program(exec_path: &Path) -> Result<PathBuf, ConfinementError> {
    let invalid = |path: &Path, reason: String| ConfinementError::InvalidExecPath {
        path: path.to_path_buf(),
        reason,
    };
    let real_path = fs::canonicalize(exec_path).map_err(|error| {
        invalid(
            exec_path,
            format!("cannot canonicalize executable: {error}"),
        )
    })?;
    let metadata = fs::metadata(&real_path)
        .map_err(|error| invalid(&real_path, format!("cannot stat executable: {error}")))?;
    if !metadata.is_file() {
        return Err(invalid(
            &real_path,
            "executable path is not a regular file".to_owned(),
        ));
    }
    if metadata.permissions().mode() & 0o111 == 0 {
        return Err(invalid(&real_path, "file is not executable".to_owned()));
    }
    Ok(real_path)
}
