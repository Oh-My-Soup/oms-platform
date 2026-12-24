//! Cross-platform pseudoterminal (PTY) primitives for OMS.
//!
//! All operating-system FFI is isolated inside the platform backends (`unix` and `windows`);
//! the public API exposes zero `unsafe` code and owns all OS descriptors through RAII wrappers.
//!
//! - On Unix (`cfg(unix)`), [`open_pty`] allocates a POSIX pseudoterminal pair with `O_CLOEXEC`,
//!   configures the initial window size via `TIOCSWINSZ`, supports non-blocking master I/O,
//!   [`PtySlave::into_stdio`] / [`PtySlave::into_stdio_triplet`], and session/controlling-TTY
//!   child spawning via [`PtySlave::spawn_command`].
//! - On Windows (`cfg(windows)`), [`open_pty`] allocates a `ConPTY` pseudoconsole with
//!   non-inheritable anonymous pipes, supports [`PtyMaster::resize`], and spawns children
//!   attached via `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE`.

#![deny(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

mod command;
#[cfg(unix)]
mod unix;
#[cfg(not(any(unix, windows)))]
mod unsupported;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
#[cfg(unix)]
use std::process::Child;
use std::{
    error::Error,
    fmt,
    io::{self, Read, Write},
    process::{Command, Stdio},
};

pub use self::command::PtyCommand;
#[cfg(unix)]
use self::unix as system;
#[cfg(not(any(unix, windows)))]
use self::unsupported as system;
#[cfg(windows)]
use self::windows as system;

/// Minimum valid column or row count for a [`PtySize`].
pub const MIN_PTY_DIMENSION: u16 = 1;

/// Maximum valid column or row count for a [`PtySize`].
///
/// Bounded to `i16::MAX` (`32_767`) so dimensions are valid across both POSIX `winsize` (`u16`)
/// and Windows `ConPTY` `COORD` (`i16`).
pub const MAX_PTY_DIMENSION: u16 = i16::MAX.cast_unsigned();

/// Default column count for [`PtySize::default`].
pub const DEFAULT_PTY_COLS: u16 = 80;

/// Default row count for [`PtySize::default`].
pub const DEFAULT_PTY_ROWS: u16 = 24;

/// Validated terminal dimensions in character cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PtySize {
    /// Width in columns (must be in `MIN_PTY_DIMENSION..=MAX_PTY_DIMENSION`).
    pub cols: u16,
    /// Height in rows (must be in `MIN_PTY_DIMENSION..=MAX_PTY_DIMENSION`).
    pub rows: u16,
}

impl PtySize {
    /// Constructs a validated [`PtySize`], rejecting zero or oversized dimensions.
    pub fn new(cols: u16, rows: u16) -> Result<Self, PtyError> {
        Self { cols, rows }.validate()
    }

    /// Clamps `cols` and `rows` into `MIN_PTY_DIMENSION..=MAX_PTY_DIMENSION`.
    #[must_use]
    pub fn clamped(cols: u16, rows: u16) -> Self {
        Self {
            cols: cols.clamp(MIN_PTY_DIMENSION, MAX_PTY_DIMENSION),
            rows: rows.clamp(MIN_PTY_DIMENSION, MAX_PTY_DIMENSION),
        }
    }

    /// Validates that both `cols` and `rows` are within `MIN_PTY_DIMENSION..=MAX_PTY_DIMENSION`.
    pub fn validate(self) -> Result<Self, PtyError> {
        if self.cols < MIN_PTY_DIMENSION
            || self.cols > MAX_PTY_DIMENSION
            || self.rows < MIN_PTY_DIMENSION
            || self.rows > MAX_PTY_DIMENSION
        {
            return Err(PtyError::InvalidSize {
                cols: self.cols,
                rows: self.rows,
            });
        }
        Ok(self)
    }

    /// Returns the column count.
    #[must_use]
    pub const fn cols(self) -> u16 {
        self.cols
    }

    /// Returns the row count.
    #[must_use]
    pub const fn rows(self) -> u16 {
        self.rows
    }
}

impl Default for PtySize {
    fn default() -> Self {
        Self {
            cols: DEFAULT_PTY_COLS,
            rows: DEFAULT_PTY_ROWS,
        }
    }
}

/// Errors returned by PTY allocation, configuration, and child management operations.
#[derive(Debug)]
pub enum PtyError {
    /// Column or row count was zero or exceeded [`MAX_PTY_DIMENSION`].
    InvalidSize { cols: u16, rows: u16 },
    /// Operation is not supported on the current operating system.
    UnsupportedPlatform { reason: &'static str },
    /// Underlying operating-system I/O call failed.
    Io {
        context: &'static str,
        source: io::Error,
    },
}

impl fmt::Display for PtyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSize { cols, rows } => write!(
                formatter,
                "invalid PTY size {cols}x{rows} (must be within {MIN_PTY_DIMENSION}..={MAX_PTY_DIMENSION})"
            ),
            Self::UnsupportedPlatform { reason } => {
                write!(
                    formatter,
                    "PTY operation unsupported on this platform: {reason}"
                )
            }
            Self::Io { context, source } => write!(formatter, "PTY error ({context}): {source}"),
        }
    }
}

impl Error for PtyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::InvalidSize { .. } | Self::UnsupportedPlatform { .. } => None,
        }
    }
}

/// Connected master and slave endpoints returned by [`open_pty`].
#[derive(Debug)]
pub struct PtyPair {
    /// Host/controller side of the pseudoterminal.
    pub master: PtyMaster,
    /// Child/terminal side of the pseudoterminal.
    pub slave: PtySlave,
}

impl PtyPair {
    /// Splits the pair into its `(master, slave)` endpoints.
    #[must_use]
    pub fn into_parts(self) -> (PtyMaster, PtySlave) {
        (self.master, self.slave)
    }
}

/// Opens a new cross-platform pseudoterminal pair with the validated `size`.
///
/// Fails closed with [`PtyError::InvalidSize`] if `size` has zero or oversized dimensions.
pub fn open_pty(size: PtySize) -> Result<PtyPair, PtyError> {
    let validated = size.validate()?;
    let (master, slave) = system::open_pty(validated)?;
    Ok(PtyPair {
        master: PtyMaster(master),
        slave: PtySlave(slave),
    })
}

/// Host/controller endpoint of a pseudoterminal.
///
/// Dropping `PtyMaster` closes the underlying OS master descriptor / pseudoconsole with no leaks.
/// On Linux, reading from `PtyMaster` translates `EIO` caused by slave closure into clean EOF
/// (`Ok(0)`) so EOF handling is uniform across Linux, macOS, and Windows.
#[derive(Debug)]
pub struct PtyMaster(system::Master);

impl PtyMaster {
    /// Resizes the pseudoterminal to `size`.
    ///
    /// Fails closed with [`PtyError::InvalidSize`] if `size` is invalid.
    pub fn resize(&self, size: PtySize) -> Result<(), PtyError> {
        let validated = size.validate()?;
        self.0.resize(validated)
    }

    /// Queries the current pseudoterminal dimensions.
    pub fn size(&self) -> Result<PtySize, PtyError> {
        self.0.size()
    }

    /// Enables or disables non-blocking I/O on the master endpoint.
    ///
    /// On Windows `ConPTY`, anonymous pipes do not support toggling non-blocking mode and this
    /// returns [`PtyError::UnsupportedPlatform`].
    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), PtyError> {
        self.0.set_nonblocking(nonblocking)
    }

    /// Returns whether non-blocking I/O is currently enabled on the master endpoint.
    pub fn is_nonblocking(&self) -> Result<bool, PtyError> {
        self.0.is_nonblocking()
    }

    /// Duplicates the read side of the master endpoint for concurrent reading.
    pub fn try_clone_reader(&self) -> Result<PtyReader, PtyError> {
        self.0.try_clone_reader().map(PtyReader)
    }

    /// Duplicates the write side of the master endpoint for concurrent writing.
    pub fn try_clone_writer(&self) -> Result<PtyWriter, PtyError> {
        self.0.try_clone_writer().map(PtyWriter)
    }

    /// Returns the foreground process group ID attached to this terminal, if available.
    #[cfg(unix)]
    pub fn foreground_pgid(&self) -> Result<u32, PtyError> {
        self.0.foreground_pgid()
    }
}

impl Read for PtyMaster {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_bytes(buf)
    }
}

impl Read for &PtyMaster {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_bytes(buf)
    }
}

impl Write for PtyMaster {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write_bytes(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush_bytes()
    }
}

impl Write for &PtyMaster {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write_bytes(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush_bytes()
    }
}

#[cfg(unix)]
impl AsFd for PtyMaster {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

#[cfg(unix)]
impl AsRawFd for PtyMaster {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_fd().as_raw_fd()
    }
}

/// Cloned read handle for a [`PtyMaster`].
#[derive(Debug)]
pub struct PtyReader(system::Reader);

impl Read for PtyReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_bytes(buf)
    }
}

impl Read for &PtyReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_bytes(buf)
    }
}

/// Cloned write handle for a [`PtyMaster`].
#[derive(Debug)]
pub struct PtyWriter(system::Writer);

impl Write for PtyWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write_bytes(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush_bytes()
    }
}

impl Write for &PtyWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write_bytes(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush_bytes()
    }
}

/// Child/terminal endpoint of a pseudoterminal.
///
/// Always drop the parent's `PtySlave` (or consume it via [`PtySlave::spawn_command`] or
/// [`PtySlave::into_stdio_triplet`]) once a child process is started, so [`PtyMaster`] observes
/// EOF cleanly when the child exits.
#[derive(Debug)]
pub struct PtySlave(system::Slave);

impl PtySlave {
    /// Duplicates the slave endpoint with `O_CLOEXEC` (Unix) or shared `ConPTY` handle (Windows).
    pub fn try_clone(&self) -> Result<Self, PtyError> {
        self.0.try_clone().map(Self)
    }

    /// Consumes the slave endpoint and converts it into a [`Stdio`] suitable for `Command`
    /// `stdin`, `stdout`, or `stderr`.
    ///
    /// Returns [`PtyError::UnsupportedPlatform`] on Windows `ConPTY`, where children attach via
    /// [`PtySlave::spawn_command`] instead of standard handles.
    pub fn into_stdio(self) -> Result<Stdio, PtyError> {
        self.0.into_stdio()
    }

    /// Consumes the slave endpoint and returns `(stdin, stdout, stderr)` [`Stdio`] handles for
    /// attaching all three standard streams of a child process.
    ///
    /// Returns [`PtyError::UnsupportedPlatform`] on Windows `ConPTY`.
    pub fn into_stdio_triplet(self) -> Result<(Stdio, Stdio, Stdio), PtyError> {
        self.0.into_stdio_triplet()
    }

    /// Spawns `command` attached to this PTY slave and drops the parent's slave handle.
    ///
    /// This is the preferred cross-platform spawning entry point because [`PtyCommand`] tracks
    /// [`PtyCommand::env_clear`] explicitly across both Unix and Windows `ConPTY`.
    ///
    /// On Unix, the child starts a new session (`setsid`) with this slave as its controlling
    /// terminal (`TIOCSCTTY`) and standard streams (`stdin`, `stdout`, `stderr`).
    /// On Windows, the child is spawned via `CreateProcessW` with
    /// `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE` and a Unicode environment block honoring
    /// [`PtyCommand::is_env_cleared`].
    pub fn spawn(self, command: &PtyCommand) -> Result<PtyChild, PtyError> {
        self.0.spawn(command).map(PtyChild)
    }

    /// Spawns a [`std::process::Command`] attached to this PTY slave and drops the parent's slave
    /// handle.
    ///
    /// On Unix, the child starts a new session (`setsid`) with this slave as its controlling
    /// terminal (`TIOCSCTTY`) and standard streams (`stdin`, `stdout`, `stderr`), and the parent's
    /// slave descriptors on `command` are immediately cleared so [`PtyMaster`] receives EOF as
    /// soon as the child exits.
    ///
    /// On Windows `ConPTY`, this method fails closed with [`PtyError::UnsupportedPlatform`]
    /// because [`std::process::Command::get_envs`] does not expose whether `env_clear()` was
    /// called on stable Rust, making ambient environment scrubbing unenforceable. Use
    /// [`PtySlave::spawn`] with [`PtyCommand`] for cross-platform spawning.
    pub fn spawn_command(self, command: &mut Command) -> Result<PtyChild, PtyError> {
        self.0.spawn_command(command).map(PtyChild)
    }
}

impl Read for PtySlave {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_bytes(buf)
    }
}

impl Read for &PtySlave {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read_bytes(buf)
    }
}

impl Write for PtySlave {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write_bytes(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush_bytes()
    }
}

impl Write for &PtySlave {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write_bytes(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush_bytes()
    }
}

#[cfg(unix)]
impl AsFd for PtySlave {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

#[cfg(unix)]
impl AsRawFd for PtySlave {
    fn as_raw_fd(&self) -> RawFd {
        self.0.as_fd().as_raw_fd()
    }
}

/// Exit status of a [`PtyChild`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtyExitStatus {
    code: Option<i32>,
    signal: Option<i32>,
}

impl PtyExitStatus {
    /// Exit code returned by the child process, if it terminated normally.
    #[must_use]
    pub const fn code(self) -> Option<i32> {
        self.code
    }

    /// Terminating signal number on Unix, if the child was ended by a signal.
    #[must_use]
    pub const fn signal(self) -> Option<i32> {
        self.signal
    }

    /// Returns `true` if the process exited cleanly with exit code `0`.
    #[must_use]
    pub const fn success(self) -> bool {
        matches!(self.code, Some(0)) && self.signal.is_none()
    }
}

/// Child process spawned on a [`PtySlave`].
#[derive(Debug)]
pub struct PtyChild(system::ChildProcess);

impl PtyChild {
    /// Returns the OS process identifier of the child.
    #[must_use]
    pub fn id(&self) -> u32 {
        self.0.id()
    }

    /// Blocks until the child exits and returns its [`PtyExitStatus`].
    pub fn wait(&mut self) -> Result<PtyExitStatus, PtyError> {
        self.0.wait()
    }

    /// Checks whether the child has exited without blocking.
    pub fn try_wait(&mut self) -> Result<Option<PtyExitStatus>, PtyError> {
        self.0.try_wait()
    }

    /// Forcibly terminates the child process.
    pub fn kill(&mut self) -> Result<(), PtyError> {
        self.0.kill()
    }

    /// Borrows the underlying [`std::process::Child`] on Unix.
    #[cfg(unix)]
    #[must_use]
    pub fn as_std_child(&self) -> &Child {
        self.0.as_std_child()
    }

    /// Mutably borrows the underlying [`std::process::Child`] on Unix.
    #[cfg(unix)]
    #[must_use]
    pub fn as_std_child_mut(&mut self) -> &mut Child {
        self.0.as_std_child_mut()
    }

    /// Consumes this wrapper and returns the underlying [`std::process::Child`] on Unix.
    #[cfg(unix)]
    #[must_use]
    pub fn into_std_child(self) -> Child {
        self.0.into_std_child()
    }
}
