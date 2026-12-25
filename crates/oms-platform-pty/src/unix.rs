//! Unix pseudoterminal backend (`posix_openpt` / `grantpt` / `unlockpt` + `TIOCGPTPEER` /
//! `ptsname_r` / `TIOCPTYGNAME`, `TIOCSWINSZ`, `TIOCGWINSZ`, `TIOCSCTTY`).

#![expect(
    unsafe_code,
    reason = "wraps Unix PTY libc syscalls behind a safe OwnedFd API"
)]

use std::{
    fs::File,
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd},
        unix::process::{CommandExt as _, ExitStatusExt as _},
    },
    process::{Child, Command, ExitStatus, Stdio},
};

use crate::{PtyCommand, PtyError, PtyExitStatus, PtySize};

#[derive(Debug)]
pub(crate) struct Master {
    file: File,
}

#[derive(Debug)]
pub(crate) struct Reader {
    file: File,
}

#[derive(Debug)]
pub(crate) struct Writer {
    file: File,
}

#[derive(Debug)]
pub(crate) struct Slave {
    file: File,
}

#[derive(Debug)]
pub(crate) struct ChildProcess {
    child: Child,
}

pub(crate) fn open_pty(size: PtySize) -> Result<(Master, Slave), PtyError> {
    let master_fd = open_master_fd()?;
    grant_and_unlock(master_fd.as_fd())?;
    let slave_fd = open_slave_fd(master_fd.as_fd())?;

    let master = Master {
        file: File::from(master_fd),
    };
    master.resize(size)?;
    let slave = Slave {
        file: File::from(slave_fd),
    };
    Ok((master, slave))
}

fn open_master_fd() -> Result<OwnedFd, PtyError> {
    #[cfg(target_os = "linux")]
    let raw_fd = {
        // SAFETY: `posix_openpt` takes only bitflags and allocates a fresh master fd.
        let fd = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
        if fd >= 0 {
            fd
        } else if io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
            // SAFETY: fallback without `O_CLOEXEC`; `FD_CLOEXEC` is armed immediately below.
            unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) }
        } else {
            return Err(io_err("posix_openpt", io::Error::last_os_error()));
        }
    };

    #[cfg(not(target_os = "linux"))]
    let raw_fd = {
        // macOS and several BSDs reject `O_CLOEXEC` in `posix_openpt` with `EINVAL`.
        // SAFETY: `posix_openpt` takes only bitflags and allocates a fresh master fd.
        unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) }
    };

    if raw_fd < 0 {
        return Err(io_err("posix_openpt", io::Error::last_os_error()));
    }
    // SAFETY: `posix_openpt` succeeded and returned an exclusive new descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    set_cloexec(owned.as_fd())?;
    Ok(owned)
}

fn set_cloexec(fd: BorrowedFd<'_>) -> Result<(), PtyError> {
    let flags = retry_eintr(|| {
        // SAFETY: `fd` is a valid open descriptor; `F_GETFD` takes no pointer arguments.
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) }
    });
    if flags < 0 {
        return Err(io_err("fcntl(F_GETFD)", io::Error::last_os_error()));
    }
    let updated = retry_eintr(|| {
        // SAFETY: `fd` is a valid open descriptor; `F_SETFD` takes a scalar flag mask.
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) }
    });
    if updated < 0 {
        return Err(io_err("fcntl(F_SETFD)", io::Error::last_os_error()));
    }
    Ok(())
}

fn grant_and_unlock(master: BorrowedFd<'_>) -> Result<(), PtyError> {
    // SAFETY: `master` is a valid open PTY master descriptor.
    if unsafe { libc::grantpt(master.as_raw_fd()) } != 0 {
        return Err(io_err("grantpt", io::Error::last_os_error()));
    }
    // SAFETY: `master` is a valid open PTY master descriptor.
    if unsafe { libc::unlockpt(master.as_raw_fd()) } != 0 {
        return Err(io_err("unlockpt", io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_slave_fd(master: BorrowedFd<'_>) -> Result<OwnedFd, PtyError> {
    let slave_flags: libc::c_int = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
    // Prefer `TIOCGPTPEER` (Linux 4.13+): opens the peer directly without path lookup races.
    let peer_fd = retry_eintr(|| {
        // SAFETY: `master` is a valid unlocked PTY master fd; `TIOCGPTPEER` takes `c_int` open
        // flags and returns a fresh slave descriptor on success.
        unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTPEER, slave_flags) }
    });
    if peer_fd >= 0 {
        // SAFETY: `TIOCGPTPEER` succeeded and returned an exclusive new descriptor.
        let owned = unsafe { OwnedFd::from_raw_fd(peer_fd) };
        set_cloexec(owned.as_fd())?;
        return Ok(owned);
    }

    let peer_err = io::Error::last_os_error();
    if !matches!(
        peer_err.raw_os_error(),
        Some(libc::EINVAL | libc::ENOTTY | libc::ENOSYS)
    ) {
        return Err(io_err("ioctl(TIOCGPTPEER)", peer_err));
    }

    let mut name: [libc::c_char; 128] = [0; 128];
    // SAFETY: `master` is a valid PTY master fd and `name` is a writable 128-byte buffer.
    let rc = unsafe { libc::ptsname_r(master.as_raw_fd(), name.as_mut_ptr(), name.len()) };
    if rc != 0 {
        return Err(io_err("ptsname_r", io::Error::from_raw_os_error(rc)));
    }
    open_slave_path(&name)
}

#[cfg(target_os = "macos")]
fn open_slave_fd(master: BorrowedFd<'_>) -> Result<OwnedFd, PtyError> {
    // macOS `TIOCPTYGNAME` writes a NUL-terminated slave path of up to 128 bytes thread-safely.
    let mut name: [libc::c_char; 128] = [0; 128];
    let rc = retry_eintr(|| {
        // SAFETY: `master` is a valid unlocked PTY master fd and `name` is a writable 128-byte
        // `c_char` buffer matching the `TIOCPTYGNAME` ioctl specification.
        unsafe {
            libc::ioctl(
                master.as_raw_fd(),
                libc::c_ulong::from(libc::TIOCPTYGNAME),
                name.as_mut_ptr(),
            )
        }
    });
    if rc != 0 {
        return Err(io_err("ioctl(TIOCPTYGNAME)", io::Error::last_os_error()));
    }
    open_slave_path(&name)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn open_slave_fd(master: BorrowedFd<'_>) -> Result<OwnedFd, PtyError> {
    use std::sync::Mutex;

    // `ptsname` uses a process-global static buffer on POSIX platforms without `ptsname_r`.
    static PTSNAME_LOCK: Mutex<()> = Mutex::new(());

    let _guard = PTSNAME_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: `master` is a valid unlocked PTY master fd and access is serialized by
    // `PTSNAME_LOCK` until the path is copied out.
    let ptr = unsafe { libc::ptsname(master.as_raw_fd()) };
    if ptr.is_null() {
        return Err(io_err("ptsname", io::Error::last_os_error()));
    }
    // SAFETY: `ptsname` returned a valid NUL-terminated C string while `PTSNAME_LOCK` is held.
    let c_path = unsafe { std::ffi::CStr::from_ptr(ptr) }.to_owned();
    let raw_fd = retry_eintr(|| {
        // SAFETY: `c_path` is a live NUL-terminated path; `O_CREAT` is not set.
        unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
            )
        }
    });
    if raw_fd < 0 {
        return Err(io_err("open(slave)", io::Error::last_os_error()));
    }
    // SAFETY: `open` succeeded and returned an exclusive new descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    set_cloexec(owned.as_fd())?;
    Ok(owned)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_slave_path(name: &[libc::c_char; 128]) -> Result<OwnedFd, PtyError> {
    if !name.contains(&0) {
        return Err(io_err(
            "open(slave)",
            io::Error::new(
                io::ErrorKind::InvalidData,
                "slave PTY device path was not NUL-terminated",
            ),
        ));
    }
    let raw_fd = retry_eintr(|| {
        // SAFETY: `name` is verified above to contain a NUL terminator within bounds; `O_CREAT`
        // is not set so no mode argument is read.
        unsafe {
            libc::open(
                name.as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
            )
        }
    });
    if raw_fd < 0 {
        return Err(io_err("open(slave)", io::Error::last_os_error()));
    }
    // SAFETY: `open` succeeded and returned an exclusive new descriptor.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    set_cloexec(owned.as_fd())?;
    Ok(owned)
}

impl Master {
    pub(crate) fn resize(&self, size: PtySize) -> Result<(), PtyError> {
        let winsize = libc::winsize {
            ws_row: size.rows,
            ws_col: size.cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let rc = retry_eintr(|| {
            // SAFETY: `self.file` is a valid open PTY master fd and `&raw const winsize` points to
            // a fully initialized `libc::winsize` struct.
            unsafe { libc::ioctl(self.file.as_raw_fd(), libc::TIOCSWINSZ, &raw const winsize) }
        });
        if rc != 0 {
            return Err(io_err("ioctl(TIOCSWINSZ)", io::Error::last_os_error()));
        }
        Ok(())
    }

    pub(crate) fn size(&self) -> Result<PtySize, PtyError> {
        let mut winsize = libc::winsize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let rc = retry_eintr(|| {
            // SAFETY: `self.file` is a valid open PTY master fd and `&raw mut winsize` is writable.
            unsafe { libc::ioctl(self.file.as_raw_fd(), libc::TIOCGWINSZ, &raw mut winsize) }
        });
        if rc != 0 {
            return Err(io_err("ioctl(TIOCGWINSZ)", io::Error::last_os_error()));
        }
        PtySize::new(winsize.ws_col, winsize.ws_row)
    }

    pub(crate) fn set_nonblocking(&self, nonblocking: bool) -> Result<(), PtyError> {
        let flags = retry_eintr(|| {
            // SAFETY: `self.file` is a valid open descriptor; `F_GETFL` takes no pointer args.
            unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_GETFL) }
        });
        if flags < 0 {
            return Err(io_err("fcntl(F_GETFL)", io::Error::last_os_error()));
        }
        let next_flags = if nonblocking {
            flags | libc::O_NONBLOCK
        } else {
            flags & !libc::O_NONBLOCK
        };
        let rc = retry_eintr(|| {
            // SAFETY: `self.file` is a valid open descriptor; `F_SETFL` takes a scalar flag mask.
            unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_SETFL, next_flags) }
        });
        if rc < 0 {
            return Err(io_err("fcntl(F_SETFL)", io::Error::last_os_error()));
        }
        Ok(())
    }

    pub(crate) fn is_nonblocking(&self) -> Result<bool, PtyError> {
        let flags = retry_eintr(|| {
            // SAFETY: `self.file` is a valid open descriptor; `F_GETFL` takes no pointer args.
            unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_GETFL) }
        });
        if flags < 0 {
            return Err(io_err("fcntl(F_GETFL)", io::Error::last_os_error()));
        }
        Ok((flags & libc::O_NONBLOCK) != 0)
    }

    pub(crate) fn try_clone_reader(&self) -> Result<Reader, PtyError> {
        self.file
            .try_clone()
            .map(|file| Reader { file })
            .map_err(|source| io_err("clone master reader", source))
    }

    pub(crate) fn try_clone_writer(&self) -> Result<Writer, PtyError> {
        self.file
            .try_clone()
            .map(|file| Writer { file })
            .map_err(|source| io_err("clone master writer", source))
    }

    pub(crate) fn foreground_pgid(&self) -> Result<u32, PtyError> {
        // SAFETY: `self.file` is a valid open PTY master descriptor.
        let pgid = unsafe { libc::tcgetpgrp(self.file.as_raw_fd()) };
        if pgid < 0 {
            return Err(io_err("tcgetpgrp", io::Error::last_os_error()));
        }
        u32::try_from(pgid).map_err(|_| {
            io_err(
                "tcgetpgrp",
                io::Error::new(io::ErrorKind::InvalidData, "negative process group ID"),
            )
        })
    }

    pub(crate) fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }

    pub(crate) fn read_bytes(&self, buf: &mut [u8]) -> io::Result<usize> {
        read_master_file(&self.file, buf)
    }

    pub(crate) fn write_bytes(&self, buf: &[u8]) -> io::Result<usize> {
        (&self.file).write(buf)
    }

    pub(crate) fn flush_bytes(&self) -> io::Result<()> {
        (&self.file).flush()
    }
}

impl Reader {
    pub(crate) fn read_bytes(&self, buf: &mut [u8]) -> io::Result<usize> {
        read_master_file(&self.file, buf)
    }
}

impl Writer {
    pub(crate) fn write_bytes(&self, buf: &[u8]) -> io::Result<usize> {
        (&self.file).write(buf)
    }

    pub(crate) fn flush_bytes(&self) -> io::Result<()> {
        (&self.file).flush()
    }
}

/// Reads from a PTY master file descriptor, mapping Linux slave-hangup `EIO` to clean EOF (`Ok(0)`).
fn read_master_file(mut file: &File, buf: &mut [u8]) -> io::Result<usize> {
    match file.read(buf) {
        Ok(read) => Ok(read),
        #[cfg(target_os = "linux")]
        Err(error) if error.raw_os_error() == Some(libc::EIO) => Ok(0),
        Err(error) => Err(error),
    }
}

impl Slave {
    pub(crate) fn try_clone(&self) -> Result<Self, PtyError> {
        self.file
            .try_clone()
            .map(|file| Self { file })
            .map_err(|source| io_err("clone slave", source))
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "Windows ConPTY returns UnsupportedPlatform for into_stdio"
    )]
    pub(crate) fn into_stdio(self) -> Result<Stdio, PtyError> {
        Ok(Stdio::from(self.file))
    }

    pub(crate) fn into_stdio_triplet(self) -> Result<(Stdio, Stdio, Stdio), PtyError> {
        let stdin = self
            .file
            .try_clone()
            .map_err(|source| io_err("clone slave stdin", source))?;
        let stdout = self
            .file
            .try_clone()
            .map_err(|source| io_err("clone slave stdout", source))?;
        Ok((
            Stdio::from(stdin),
            Stdio::from(stdout),
            Stdio::from(self.file),
        ))
    }

    pub(crate) fn spawn(self, command: &PtyCommand) -> Result<ChildProcess, PtyError> {
        let mut std_command = Command::new(command.get_program());
        std_command.args(command.get_args());
        if let Some(dir) = command.get_current_dir() {
            std_command.current_dir(dir);
        }
        if command.is_env_cleared() {
            std_command.env_clear();
        }
        for (key, maybe_value) in command.get_envs() {
            if let Some(value) = maybe_value {
                std_command.env(key, value);
            } else {
                std_command.env_remove(key);
            }
        }
        self.spawn_command(&mut std_command)
    }

    pub(crate) fn spawn_command(self, command: &mut Command) -> Result<ChildProcess, PtyError> {
        let (stdin, stdout, stderr) = self.into_stdio_triplet()?;
        command.stdin(stdin).stdout(stdout).stderr(stderr);

        // SAFETY: `pre_exec` executes in the forked child after `std::process::Command` attaches
        // the slave descriptor to fds 0, 1, and 2. It invokes only async-signal-safe syscalls
        // (`setsid` and `ioctl(TIOCSCTTY)`).
        unsafe {
            command.pre_exec(|| {
                // A reused `Command` also runs the callback of its last spawn, which has already
                // made the child a session leader, so `setsid` fails with `EPERM`. For any other
                // cause of that error, `TIOCSCTTY` fails too.
                if libc::setsid() == -1
                    && io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
                {
                    return Err(io::Error::last_os_error());
                }
                if set_controlling_tty(0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let spawned = command.spawn();
        // Drop the parent's copies of the slave descriptors stored inside `command` immediately
        // so closing the child ends the slave cleanly and produces EOF on `PtyMaster`.
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        spawned
            .map(|child| ChildProcess { child })
            .map_err(|source| io_err("spawn PTY child", source))
    }

    pub(crate) fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }

    pub(crate) fn read_bytes(&self, buf: &mut [u8]) -> io::Result<usize> {
        (&self.file).read(buf)
    }

    pub(crate) fn write_bytes(&self, buf: &[u8]) -> io::Result<usize> {
        (&self.file).write(buf)
    }

    pub(crate) fn flush_bytes(&self) -> io::Result<()> {
        (&self.file).flush()
    }
}

/// Attaches `fd` as the controlling terminal of the calling session leader.
///
/// # Safety
/// Must be called on a valid open PTY slave descriptor in a session leader with no controlling
/// terminal (typically inside `pre_exec` right after `setsid`).
unsafe fn set_controlling_tty(fd: libc::c_int) -> libc::c_int {
    let steal: libc::c_int = 0;
    #[cfg(target_os = "macos")]
    {
        // SAFETY: caller guarantees `fd` is a valid slave descriptor; macOS `TIOCSCTTY` is `c_uint`
        // while `ioctl` expects `c_ulong`.
        unsafe { libc::ioctl(fd, libc::c_ulong::from(libc::TIOCSCTTY), steal) }
    }
    #[cfg(not(target_os = "macos"))]
    {
        // SAFETY: caller guarantees `fd` is a valid slave descriptor; `TIOCSCTTY` matches `ioctl`'s
        // request parameter type on Linux and non-Apple Unix targets.
        unsafe { libc::ioctl(fd, libc::TIOCSCTTY, steal) }
    }
}

impl ChildProcess {
    pub(crate) fn id(&self) -> u32 {
        self.child.id()
    }

    pub(crate) fn wait(&mut self) -> Result<PtyExitStatus, PtyError> {
        self.child
            .wait()
            .map(exit_status_from_std)
            .map_err(|source| io_err("wait PTY child", source))
    }

    pub(crate) fn try_wait(&mut self) -> Result<Option<PtyExitStatus>, PtyError> {
        self.child
            .try_wait()
            .map(|opt| opt.map(exit_status_from_std))
            .map_err(|source| io_err("try_wait PTY child", source))
    }

    pub(crate) fn kill(&mut self) -> Result<(), PtyError> {
        self.child
            .kill()
            .map_err(|source| io_err("kill PTY child", source))
    }

    pub(crate) const fn as_std_child(&self) -> &Child {
        &self.child
    }

    pub(crate) const fn as_std_child_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    pub(crate) fn into_std_child(self) -> Child {
        self.child
    }
}

fn exit_status_from_std(status: ExitStatus) -> PtyExitStatus {
    PtyExitStatus {
        code: status.code(),
        signal: status.signal(),
    }
}

fn retry_eintr(mut call: impl FnMut() -> libc::c_int) -> libc::c_int {
    loop {
        let rc = call();
        if rc == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return rc;
    }
}

const fn io_err(context: &'static str, source: io::Error) -> PtyError {
    PtyError::Io { context, source }
}
