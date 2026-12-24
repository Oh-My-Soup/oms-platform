//! Cross-platform PTY child command builder with explicit environment clearing semantics.
//!
//! Unlike [`std::process::Command`], whose `env_clear()` flag is not observable through
//! `Command::get_envs()` on stable Rust, [`PtyCommand`] tracks `env_clear` explicitly so both
//! Unix (`execve`) and Windows `ConPTY` (`CreateProcessW`) enforce identical fail-closed
//! environment scrubbing.

#[cfg(any(windows, test))]
use std::collections::BTreeMap;
#[cfg(any(windows, test))]
use std::io::{self, ErrorKind};
#[cfg(any(windows, test))]
use std::iter;
use std::{
    ffi::{OsStr, OsString},
    fmt,
    path::{Path, PathBuf},
};

#[cfg(any(windows, test))]
use crate::PtyError;

/// Command specification for spawning a child process attached to a [`crate::PtySlave`].
///
/// Tracks `env_clear()` explicitly so callers scrubbing ambient parent secrets get identical
/// isolation on Unix and Windows `ConPTY`. Environment variable values are redacted in
/// [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct PtyCommand {
    program: OsString,
    args: Vec<OsString>,
    current_dir: Option<PathBuf>,
    env_clear: bool,
    env_ops: Vec<(OsString, Option<OsString>)>,
}

impl PtyCommand {
    /// Constructs a new [`PtyCommand`] for launching `program`.
    #[must_use]
    pub fn new(program: impl Into<OsString>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            current_dir: None,
            env_clear: false,
            env_ops: Vec::new(),
        }
    }

    /// Appends a single argument to the child process argument list.
    pub fn arg(&mut self, arg: impl Into<OsString>) -> &mut Self {
        self.args.push(arg.into());
        self
    }

    /// Appends multiple arguments to the child process argument list.
    pub fn args<Iter, Arg>(&mut self, args: Iter) -> &mut Self
    where
        Iter: IntoIterator<Item = Arg>,
        Arg: Into<OsString>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Sets the working directory for the child process.
    pub fn current_dir(&mut self, dir: impl Into<PathBuf>) -> &mut Self {
        self.current_dir = Some(dir.into());
        self
    }

    /// Sets or overrides an environment variable for the child process.
    pub fn env(&mut self, key: impl Into<OsString>, value: impl Into<OsString>) -> &mut Self {
        self.env_ops.push((key.into(), Some(value.into())));
        self
    }

    /// Sets or overrides multiple environment variables for the child process.
    pub fn envs<Iter, Key, Val>(&mut self, vars: Iter) -> &mut Self
    where
        Iter: IntoIterator<Item = (Key, Val)>,
        Key: Into<OsString>,
        Val: Into<OsString>,
    {
        for (key, value) in vars {
            self.env(key, value);
        }
        self
    }

    /// Removes an environment variable from the child process environment.
    pub fn env_remove(&mut self, key: impl Into<OsString>) -> &mut Self {
        self.env_ops.push((key.into(), None));
        self
    }

    /// Clears the entire inherited parent environment for the child process.
    ///
    /// Any environment variables previously configured via [`Self::env`] or [`Self::env_remove`]
    /// are also cleared; variables added after calling `env_clear()` are passed exclusively to
    /// the child without inheriting ambient parent variables.
    pub fn env_clear(&mut self) -> &mut Self {
        self.env_clear = true;
        self.env_ops.clear();
        self
    }

    /// Returns the program path or name configured on this command.
    #[must_use]
    pub fn get_program(&self) -> &OsStr {
        &self.program
    }

    /// Returns an iterator over the configured command arguments.
    pub fn get_args(&self) -> impl Iterator<Item = &OsStr> {
        self.args.iter().map(OsString::as_os_str)
    }

    /// Returns the configured working directory, if any.
    #[must_use]
    pub fn get_current_dir(&self) -> Option<&Path> {
        self.current_dir.as_deref()
    }

    /// Returns `true` if [`Self::env_clear`] was called on this command.
    #[must_use]
    pub const fn is_env_cleared(&self) -> bool {
        self.env_clear
    }

    /// Returns an iterator over ordered environment mutations applied since the last
    /// [`Self::env_clear`] (or construction).
    pub fn get_envs(&self) -> impl Iterator<Item = (&OsStr, Option<&OsStr>)> {
        self.env_ops
            .iter()
            .map(|(key, value)| (key.as_os_str(), value.as_deref()))
    }
}

impl fmt::Debug for PtyCommand {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_envs: Vec<(&OsStr, Option<&str>)> = self
            .env_ops
            .iter()
            .map(|(key, value)| (key.as_os_str(), value.as_ref().map(|_| "<redacted>")))
            .collect();
        formatter
            .debug_struct("PtyCommand")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("current_dir", &self.current_dir)
            .field("env_clear", &self.env_clear)
            .field("envs", &redacted_envs)
            .finish()
    }
}

#[cfg(any(windows, test))]
pub(crate) fn build_windows_command_line(command: &PtyCommand) -> Result<Vec<u16>, PtyError> {
    let mut line = Vec::new();
    push_quoted_arg(&mut line, command.get_program())?;
    for arg in command.get_args() {
        line.push(u16::from(b' '));
        push_quoted_arg(&mut line, arg)?;
    }
    line.push(0);
    Ok(line)
}

#[cfg(windows)]
pub(crate) fn build_windows_environment_block(command: &PtyCommand) -> Result<Vec<u16>, PtyError> {
    if command.is_env_cleared() {
        build_windows_environment_block_with_parent(command, iter::empty())
    } else {
        build_windows_environment_block_with_parent(command, std::env::vars_os())
    }
}

#[cfg(any(windows, test))]
pub(crate) fn build_windows_environment_block_with_parent<Iter>(
    command: &PtyCommand,
    parent_env: Iter,
) -> Result<Vec<u16>, PtyError>
where
    Iter: IntoIterator<Item = (OsString, OsString)>,
{
    let mut merged: BTreeMap<String, (OsString, OsString)> = BTreeMap::new();
    if !command.is_env_cleared() {
        for (key, value) in parent_env {
            let folded = key.to_string_lossy().to_ascii_uppercase();
            merged.insert(folded, (key, value));
        }
    }

    for (key, maybe_value) in command.get_envs() {
        let key_units = encode_wide_units(key);
        if key_units.is_empty() || key_units.contains(&0) || key_units.contains(&u16::from(b'=')) {
            return Err(io_err(
                "environment encoding",
                io::Error::new(
                    ErrorKind::InvalidInput,
                    "environment key must be non-empty and must not contain '=' or NUL",
                ),
            ));
        }
        let folded = key.to_string_lossy().to_ascii_uppercase();
        if let Some(value) = maybe_value {
            merged.insert(folded, (key.to_os_string(), value.to_os_string()));
        } else {
            merged.remove(&folded);
        }
    }

    let mut block = Vec::new();
    for (key, value) in merged.into_values() {
        let key_units = encode_wide_units(&key);
        let value_units = encode_wide_units(&value);
        if key_units.contains(&0) || value_units.contains(&0) {
            return Err(io_err(
                "environment encoding",
                io::Error::new(
                    ErrorKind::InvalidInput,
                    "environment entry contains a NUL character",
                ),
            ));
        }
        block.extend(key_units);
        block.push(u16::from(b'='));
        block.extend(value_units);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

#[cfg(any(windows, test))]
fn push_quoted_arg(line: &mut Vec<u16>, word: &OsStr) -> Result<(), PtyError> {
    const QUOTE: u16 = 0x0022;
    const BACKSLASH: u16 = 0x005C;

    let units = encode_wide_units(word);
    if units.contains(&0) {
        return Err(io_err(
            "command line encoding",
            io::Error::new(ErrorKind::InvalidInput, "argument contains a NUL character"),
        ));
    }
    let needs_quoting = units.is_empty()
        || units
            .iter()
            .any(|unit| matches!(*unit, 0x20 | 0x09 | 0x0A | 0x0B | QUOTE));
    if !needs_quoting {
        line.extend(units);
        return Ok(());
    }
    line.push(QUOTE);
    let mut backslashes: usize = 0;
    for unit in units {
        if unit == BACKSLASH {
            backslashes = backslashes.saturating_add(1);
        } else {
            if unit == QUOTE {
                line.extend(iter::repeat_n(BACKSLASH, backslashes.saturating_add(1)));
            }
            backslashes = 0;
        }
        line.push(unit);
    }
    line.extend(iter::repeat_n(BACKSLASH, backslashes));
    line.push(QUOTE);
    Ok(())
}

#[cfg(windows)]
fn encode_wide_units(text: &OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt as _;
    text.encode_wide().collect()
}

#[cfg(all(not(windows), test))]
fn encode_wide_units(text: &OsStr) -> Vec<u16> {
    text.to_string_lossy().encode_utf16().collect()
}

#[cfg(any(windows, test))]
const fn io_err(context: &'static str, source: io::Error) -> PtyError {
    PtyError::Io { context, source }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_env_block(block: &[u16]) -> Result<Vec<String>, std::string::FromUtf16Error> {
        assert!(
            block.ends_with(&[0, 0]),
            "env block must be double-NUL terminated"
        );
        if block == [0, 0] {
            return Ok(Vec::new());
        }
        let body = &block[..block.len().saturating_sub(2)];
        body.split(|unit| *unit == 0)
            .map(String::from_utf16)
            .collect()
    }

    #[test]
    fn windows_env_block_scrubs_parent_environment_when_env_clear_is_set() {
        let parent = vec![
            (
                OsString::from("OMS_SECRET_TOKEN"),
                OsString::from("super-secret"),
            ),
            (
                OsString::from("PATH"),
                OsString::from("C:\\Windows\\System32"),
            ),
        ];

        let mut cleared_empty = PtyCommand::new("cmd.exe");
        cleared_empty.env("BEFORE_CLEAR", "stale");
        cleared_empty.env_clear();
        let empty_block =
            build_windows_environment_block_with_parent(&cleared_empty, parent.clone()).unwrap();
        assert_eq!(empty_block, vec![0_u16, 0_u16]);
        assert_eq!(
            decode_env_block(&empty_block).unwrap(),
            Vec::<String>::new()
        );

        let mut cleared_with_explicit = PtyCommand::new("cmd.exe");
        cleared_with_explicit.env("BEFORE_CLEAR", "stale");
        cleared_with_explicit.env_clear();
        cleared_with_explicit.env("SAFE_VAR", "ok");
        let explicit_block =
            build_windows_environment_block_with_parent(&cleared_with_explicit, parent).unwrap();
        assert_eq!(
            decode_env_block(&explicit_block).unwrap(),
            vec!["SAFE_VAR=ok"]
        );
    }

    #[test]
    fn windows_env_block_merges_and_removes_case_insensitively_without_env_clear() {
        let parent = vec![
            (OsString::from("Path"), OsString::from("C:\\Old")),
            (OsString::from("REMOVE_ME"), OsString::from("secret")),
            (OsString::from("KEEP_ME"), OsString::from("value")),
        ];

        let mut command = PtyCommand::new("cmd.exe");
        command.env("PATH", "C:\\New");
        command.env_remove("remove_me");
        command.env("ADDED", "123");

        let block = build_windows_environment_block_with_parent(&command, parent).unwrap();
        assert_eq!(
            decode_env_block(&block).unwrap(),
            vec!["ADDED=123", "KEEP_ME=value", "PATH=C:\\New"]
        );
    }

    #[test]
    fn windows_env_block_rejects_invalid_keys_and_nul_values() {
        let mut bad_key = PtyCommand::new("cmd.exe");
        bad_key.env_clear().env("BAD=KEY", "value");
        assert!(matches!(
            build_windows_environment_block_with_parent(&bad_key, iter::empty()),
            Err(PtyError::Io { .. })
        ));

        let mut empty_key = PtyCommand::new("cmd.exe");
        empty_key.env_clear().env("", "value");
        assert!(matches!(
            build_windows_environment_block_with_parent(&empty_key, iter::empty()),
            Err(PtyError::Io { .. })
        ));

        let mut nul_value = PtyCommand::new("cmd.exe");
        nul_value.env_clear().env("OK", "bad\0val");
        assert!(matches!(
            build_windows_environment_block_with_parent(&nul_value, iter::empty()),
            Err(PtyError::Io { .. })
        ));
    }

    #[test]
    fn pty_command_debug_redacts_environment_values() {
        let mut command = PtyCommand::new("/bin/sh");
        command.env("API_KEY", "sk-live-secret-12345");
        let rendered = format!("{command:?}");
        assert!(rendered.contains("API_KEY"));
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("sk-live-secret-12345"));
    }

    #[test]
    fn windows_command_line_quotes_whitespace_and_embedded_quotes() {
        let mut command = PtyCommand::new("C:\\Program Files\\tool.exe");
        command.args(["plain", "two words", "a\"b\\"]);
        let wide = build_windows_command_line(&command).unwrap();
        assert_eq!(wide.last(), Some(&0));
        let rendered = String::from_utf16(&wide[..wide.len().saturating_sub(1)]).unwrap();
        assert_eq!(
            rendered,
            "\"C:\\Program Files\\tool.exe\" plain \"two words\" \"a\\\"b\\\\\""
        );
    }
}
