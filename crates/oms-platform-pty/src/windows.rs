//! Windows `ConPTY` pseudoconsole backend (`CreatePseudoConsole` / `ResizePseudoConsole` /
//! `ReleasePseudoConsole` / `ClosePseudoConsole` and `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE`).

#![expect(
    unsafe_code,
    reason = "wraps Windows ConPTY and process creation FFI behind safe RAII handles"
)]

use std::{
    ffi::{OsStr, c_void},
    fs::File,
    io::{self, ErrorKind, Read, Write},
    os::windows::{
        ffi::OsStrExt as _,
        io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle},
    },
    path::Path,
    process::{Command, Stdio},
    ptr,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    thread,
};

use windows_sys::{
    Win32::{
        Foundation::{
            DUPLICATE_SAME_ACCESS, DuplicateHandle, INVALID_HANDLE_VALUE, WAIT_FAILED,
            WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        System::{
            Console::{COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole},
            LibraryLoader::{GetModuleHandleW, GetProcAddress},
            Pipes::CreatePipe,
            Threading::{
                CREATE_UNICODE_ENVIRONMENT, CreateEventW, CreateProcessW,
                DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
                GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList,
                LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, SetEvent,
                TerminateProcess, UpdateProcThreadAttribute, WaitForMultipleObjects,
                WaitForSingleObject,
            },
        },
    },
    core::HRESULT,
};

use crate::{
    PtyCommand, PtyError, PtyExitStatus, PtySize,
    command::{
        build_windows_command_line, build_windows_environment_block, validate_windows_program,
    },
};

type ReleasePseudoConsoleFn = unsafe extern "system" fn(HPCON) -> HRESULT;

/// Dynamically resolves `ReleasePseudoConsole` from `kernel32.dll` (available on Windows 11 24H2+).
fn resolve_release_pseudo_console() -> Option<ReleasePseudoConsoleFn> {
    static RESOLVED: OnceLock<Option<ReleasePseudoConsoleFn>> = OnceLock::new();
    *RESOLVED.get_or_init(|| {
        let kernel32: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
        // SAFETY: `kernel32` is a NUL-terminated UTF-16 module name; `kernel32.dll` stays loaded
        // for the entire lifetime of every Win32 process.
        let module = unsafe { GetModuleHandleW(kernel32.as_ptr()) };
        if module.is_null() {
            return None;
        }
        // SAFETY: `module` is the live `kernel32.dll` module handle and the symbol name is
        // statically NUL-terminated ASCII.
        let proc = unsafe { GetProcAddress(module, c"ReleasePseudoConsole".as_ptr().cast()) }?;
        // SAFETY: `ReleasePseudoConsole` in `kernel32.dll` has the exact Win32 ABI
        // `unsafe extern "system" fn(HPCON) -> HRESULT`.
        let func = unsafe {
            std::mem::transmute::<unsafe extern "system" fn() -> isize, ReleasePseudoConsoleFn>(
                proc,
            )
        };
        Some(func)
    })
}

/// RAII owner of a Windows `ConPTY` `HPCON` pseudoconsole handle.
///
/// Serializes process creation, `ResizePseudoConsole`, `ReleasePseudoConsole`, and one-shot
/// extraction for `ClosePseudoConsole` via `handle` so `ClosePseudoConsole` executes outside the
/// mutex without racing against the others or blocking drops.
#[derive(Debug)]
struct ConPtyHandle {
    handle: Mutex<Option<HPCON>>,
    packed_size: AtomicU32,
    released: AtomicBool,
    shutdown_events: Mutex<Vec<Arc<OwnedHandle>>>,
}

// SAFETY: `HPCON` is a kernel-managed pseudoconsole handle; all concurrent operations are
// synchronized through `self.handle`, `self.packed_size`, and `self.shutdown_events`.
unsafe impl Send for ConPtyHandle {}
// SAFETY: `ConPtyHandle` synchronizes all accesses to the underlying `HPCON` internally.
unsafe impl Sync for ConPtyHandle {}

impl ConPtyHandle {
    fn open(size: PtySize, input: &OwnedHandle, output: &OwnedHandle) -> Result<Self, PtyError> {
        let mut handle: HPCON = 0;
        let coord = to_coord(size)?;
        // SAFETY: `input` and `output` are live pipe handles duplicated by ConPTY; `handle` is
        // a writable out-parameter.
        let hr = unsafe {
            CreatePseudoConsole(
                coord,
                input.as_raw_handle(),
                output.as_raw_handle(),
                0,
                &raw mut handle,
            )
        };
        check_hresult("CreatePseudoConsole", hr)?;
        Ok(Self {
            handle: Mutex::new(Some(handle)),
            packed_size: AtomicU32::new(pack_size(size)),
            released: AtomicBool::new(false),
            shutdown_events: Mutex::new(Vec::new()),
        })
    }

    /// Locks the console and returns its handle, which stays open while the guard is held.
    fn lock_open(
        &self,
        context: &'static str,
    ) -> Result<(MutexGuard<'_, Option<HPCON>>, HPCON), PtyError> {
        let guard = self.handle.lock().unwrap_or_else(PoisonError::into_inner);
        let hpc = guard.ok_or_else(|| {
            io_err(
                context,
                io::Error::new(ErrorKind::BrokenPipe, "pseudoconsole is already closed"),
            )
        })?;
        Ok((guard, hpc))
    }

    fn resize(&self, size: PtySize) -> Result<(), PtyError> {
        let coord = to_coord(size)?;
        // Held until the size is stored, so that concurrent calls store theirs in the same order.
        let (_guard, hpc) = self.lock_open("ResizePseudoConsole")?;
        // SAFETY: `hpc` is open and protected from concurrent closure while `_guard` is held.
        let hr = unsafe { ResizePseudoConsole(hpc, coord) };
        check_hresult("ResizePseudoConsole", hr)?;
        self.packed_size.store(pack_size(size), Ordering::Relaxed);
        Ok(())
    }

    fn size(&self) -> Result<PtySize, PtyError> {
        unpack_size(self.packed_size.load(Ordering::Relaxed))
    }

    /// Hands pseudoconsole lifetime to the spawned child so [`crate::PtyMaster`] and
    /// [`crate::PtyReader`] observe clean EOF once the child exits.
    ///
    /// - On Windows 11 24H2+ (when `release_fn` is `Some`), invokes `ReleasePseudoConsole`
    ///   immediately after `CreateProcessW`.
    /// - On older Windows releases (or when `release_fn` is `None` / fails), spawns a helper
    ///   thread waiting on `child_handle` (and cancellable on drop) that calls
    ///   `ClosePseudoConsole` asynchronously once the child exits so active readers drain pending
    ///   output and observe EOF without deadlocking. Returns an error (`CS-33`) if the fallback
    ///   watcher cannot be initialized.
    fn release_or_watch_child(
        self: &Arc<Self>,
        child_handle: &OwnedHandle,
        release_fn: Option<ReleasePseudoConsoleFn>,
    ) -> Result<(), PtyError> {
        if let Some(release_fn) = release_fn {
            let guard = self.handle.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(hpc) = *guard {
                if self.released.load(Ordering::Acquire) {
                    return Ok(());
                }
                // SAFETY: `hpc` is a live `HPCON` guarded against concurrent closure and
                // `release_fn` was resolved from `kernel32.dll!ReleasePseudoConsole`.
                let hr = unsafe { release_fn(hpc) };
                if hr >= 0 {
                    self.released.store(true, Ordering::Release);
                    return Ok(());
                }
            } else {
                return Ok(());
            }
        }

        let dup_child = duplicate_process_handle(child_handle)
            .map_err(|source| io_err("DuplicateHandle for ConPTY EOF watcher", source))?;
        let cancel_event = create_manual_reset_event()
            .map_err(|source| io_err("CreateEventW for ConPTY EOF watcher", source))?;
        let cancel_event = Arc::new(cancel_event);
        {
            let mut events = self
                .shutdown_events
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            events.push(Arc::clone(&cancel_event));
        }

        let weak_console = Arc::downgrade(self);
        thread::Builder::new()
            .name("oms-conpty-eof".to_owned())
            .spawn(move || {
                watch_child_exit_and_close(&weak_console, &dup_child, &cancel_event);
            })
            .map_err(|source| io_err("spawn ConPTY EOF watcher thread", source))?;
        Ok(())
    }

    fn take_handle(&self) -> Option<HPCON> {
        self.handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    fn close_now(&self) {
        if let Some(hpc) = self.take_handle() {
            // SAFETY: `hpc` was created by `CreatePseudoConsole`, removed exclusively via
            // `take_handle`, and is closed once here outside the mutex.
            unsafe { ClosePseudoConsole(hpc) };
        }
    }
}

impl Drop for ConPtyHandle {
    fn drop(&mut self) {
        let events = std::mem::take(
            &mut *self
                .shutdown_events
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        for event in events {
            // SAFETY: `event` is a live manual-reset event handle owned by `Arc<OwnedHandle>`.
            unsafe { SetEvent(event.as_raw_handle()) };
        }

        if let Some(hpc) = self.take_handle() {
            // Close asynchronously so dropping a pseudoconsole never deadlocks the caller thread
            // even if an external handle still holds the output pipe open on older Windows builds.
            let spawned = thread::Builder::new()
                .name("oms-conpty-close".to_owned())
                .spawn(move || {
                    // SAFETY: `hpc` was removed exclusively from `self.handle` and is closed once.
                    unsafe { ClosePseudoConsole(hpc) };
                });
            if spawned.is_err() {
                // SAFETY: helper thread creation failed; all crate-owned output pipe handles are
                // already dropped before `ConPtyHandle::drop`, so close `hpc` directly.
                unsafe { ClosePseudoConsole(hpc) };
            }
        }
    }
}

fn watch_child_exit_and_close(
    weak_console: &Weak<ConPtyHandle>,
    dup_child: &OwnedHandle,
    cancel_event: &OwnedHandle,
) {
    let handles = [dup_child.as_raw_handle(), cancel_event.as_raw_handle()];
    // SAFETY: both elements in `handles` are live waitable kernel handles for the full wait.
    let status = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
    if status == WAIT_OBJECT_0
        && let Some(console) = weak_console.upgrade()
    {
        console.close_now();
    }
}

fn duplicate_process_handle(source: &OwnedHandle) -> io::Result<OwnedHandle> {
    // SAFETY: `GetCurrentProcess` returns the always-valid current-process pseudo-handle.
    let current = unsafe { GetCurrentProcess() };
    let mut duplicated = ptr::null_mut();
    // SAFETY: `source` is a live process handle, `current` is the current process pseudo-handle,
    // and `duplicated` is a writable out-parameter; `bInheritHandle = 0`.
    let ok = unsafe {
        DuplicateHandle(
            current,
            source.as_raw_handle(),
            current,
            &raw mut duplicated,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `DuplicateHandle` succeeded and returned a freshly owned handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(duplicated) })
}

fn create_manual_reset_event() -> io::Result<OwnedHandle> {
    // SAFETY: creating an unnamed, non-inheritable, initially unsignalled manual-reset event takes
    // null pointers for default security and unnamed object.
    let raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `CreateEventW` succeeded and returned a freshly owned event handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
}

#[derive(Debug)]
pub(crate) struct Master {
    // Field drop order is critical (Rust drops fields strictly in declaration order):
    // `output` and `input` MUST be closed before `console` drops. Both `Master` and `Reader`
    // share `Arc<File>` for `input` and `Arc<ConPtyHandle>` for `console`, so dropping `Master`
    // while a cloned `Reader` is still open neither closes the ConPTY input pipe prematurely
    // (avoiding `CTRL_CLOSE_EVENT` / `0xC000013A`, matching Unix PTY semantics) nor closes
    // `HPCON` prematurely or deadlocks.
    output: File,
    input: Arc<File>,
    console: Arc<ConPtyHandle>,
}

#[derive(Debug)]
pub(crate) struct Reader {
    // `output` and `_input` MUST be declared before `_console` so the pipe handles close before
    // the final `Arc<ConPtyHandle>` drops.
    output: File,
    _input: Arc<File>,
    _console: Arc<ConPtyHandle>,
}

#[derive(Debug)]
pub(crate) struct Writer {
    input: Arc<File>,
}

#[derive(Debug)]
pub(crate) struct Slave {
    console: Arc<ConPtyHandle>,
}

#[derive(Debug)]
pub(crate) struct ChildProcess {
    handle: OwnedHandle,
    pid: u32,
}

pub(crate) fn open_pty(size: PtySize) -> Result<(Master, Slave), PtyError> {
    let (pty_input_read, host_input_write) = create_pipe()?;
    let (host_output_read, pty_output_write) = create_pipe()?;
    let console = Arc::new(ConPtyHandle::open(
        size,
        &pty_input_read,
        &pty_output_write,
    )?);
    // ConPTY duplicates the pipe ends it needs; close our copies so EOF propagates cleanly.
    drop(pty_input_read);
    drop(pty_output_write);

    let master = Master {
        output: File::from(host_output_read),
        input: Arc::new(File::from(host_input_write)),
        console: Arc::clone(&console),
    };
    let slave = Slave { console };
    Ok((master, slave))
}

impl Master {
    pub(crate) fn resize(&self, size: PtySize) -> Result<(), PtyError> {
        self.console.resize(size)
    }

    pub(crate) fn size(&self) -> Result<PtySize, PtyError> {
        self.console.size()
    }

    #[expect(
        clippy::unused_self,
        reason = "Unix backend mutates descriptor flags on self"
    )]
    pub(crate) fn set_nonblocking(&self, _nonblocking: bool) -> Result<(), PtyError> {
        Err(PtyError::UnsupportedPlatform {
            reason: "Windows ConPTY anonymous pipes do not support toggling non-blocking mode",
        })
    }

    #[expect(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "matches cross-platform fallible Unix signature"
    )]
    pub(crate) fn is_nonblocking(&self) -> Result<bool, PtyError> {
        Ok(false)
    }

    pub(crate) fn try_clone_reader(&self) -> Result<Reader, PtyError> {
        self.output
            .try_clone()
            .map(|output| Reader {
                output,
                _input: Arc::clone(&self.input),
                _console: Arc::clone(&self.console),
            })
            .map_err(|source| io_err("clone ConPTY reader", source))
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "matches fallible Unix descriptor duplication"
    )]
    pub(crate) fn try_clone_writer(&self) -> Result<Writer, PtyError> {
        Ok(Writer {
            input: Arc::clone(&self.input),
        })
    }

    pub(crate) fn read_bytes(&self, buf: &mut [u8]) -> io::Result<usize> {
        (&self.output).read(buf)
    }

    pub(crate) fn write_bytes(&self, buf: &[u8]) -> io::Result<usize> {
        (&*self.input).write(buf)
    }

    pub(crate) fn flush_bytes(&self) -> io::Result<()> {
        (&*self.input).flush()
    }
}

impl Reader {
    pub(crate) fn read_bytes(&self, buf: &mut [u8]) -> io::Result<usize> {
        (&self.output).read(buf)
    }
}

impl Writer {
    pub(crate) fn write_bytes(&self, buf: &[u8]) -> io::Result<usize> {
        (&*self.input).write(buf)
    }

    pub(crate) fn flush_bytes(&self) -> io::Result<()> {
        (&*self.input).flush()
    }
}

impl Slave {
    #[expect(
        clippy::unnecessary_wraps,
        reason = "matches fallible Unix descriptor duplication"
    )]
    pub(crate) fn try_clone(&self) -> Result<Self, PtyError> {
        Ok(Self {
            console: Arc::clone(&self.console),
        })
    }

    #[expect(
        clippy::unused_self,
        reason = "Unix backend consumes self into a Stdio handle"
    )]
    pub(crate) fn into_stdio(self) -> Result<Stdio, PtyError> {
        Err(PtyError::UnsupportedPlatform {
            reason: "Windows ConPTY attaches children via PtySlave::spawn rather than Stdio handles",
        })
    }

    #[expect(
        clippy::unused_self,
        reason = "Unix backend consumes self into Stdio handles"
    )]
    pub(crate) fn into_stdio_triplet(self) -> Result<(Stdio, Stdio, Stdio), PtyError> {
        Err(PtyError::UnsupportedPlatform {
            reason: "Windows ConPTY attaches children via PtySlave::spawn rather than Stdio handles",
        })
    }

    pub(crate) fn spawn(self, command: &PtyCommand) -> Result<ChildProcess, PtyError> {
        self.spawn_with_release_fn(command, resolve_release_pseudo_console())
    }

    fn spawn_with_release_fn(
        self,
        command: &PtyCommand,
        release_fn: Option<ReleasePseudoConsoleFn>,
    ) -> Result<ChildProcess, PtyError> {
        let app_name = validate_windows_program(command.get_program())?;
        let mut cmd_line = build_windows_command_line(command)?;
        let env_block = build_windows_environment_block(command)?;
        let current_dir = command
            .get_current_dir()
            .map(Path::as_os_str)
            .map(to_wide_nul)
            .transpose()?;

        let mut attributes = ProcThreadAttributes::new(&self.console)?;
        let mut startup = STARTUPINFOEXW::default();
        startup.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).map_err(|_| {
            io_err(
                "STARTUPINFOEXW size",
                io::Error::other("STARTUPINFOEXW exceeds u32"),
            )
        })?;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = INVALID_HANDLE_VALUE;
        startup.StartupInfo.hStdOutput = INVALID_HANDLE_VALUE;
        startup.StartupInfo.hStdError = INVALID_HANDLE_VALUE;
        startup.lpAttributeList = attributes.as_mut_ptr();

        let mut process_info = PROCESS_INFORMATION::default();
        let creation_flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT;

        // SAFETY: `app_name`, `cmd_line`, `env_block`, `current_dir`, and `attributes` remain live
        // for the duration of `CreateProcessW`, and `attributes` keeps its `HPCON` open; passing
        // `app_name` as `lpApplicationName` prevents current-directory / PATH search; no handles
        // are inherited (`bInheritHandles = 0`).
        let ok = unsafe {
            CreateProcessW(
                app_name.as_ptr(),
                cmd_line.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                creation_flags,
                env_block.as_ptr().cast(),
                current_dir.as_deref().map_or(ptr::null(), <[u16]>::as_ptr),
                (&raw const startup).cast(),
                &raw mut process_info,
            )
        };
        if ok == 0 {
            return Err(io_err("CreateProcessW", io::Error::last_os_error()));
        }

        // Unlocks the console, which `release_or_watch_child` locks again.
        drop(attributes);

        // SAFETY: `CreateProcessW` succeeded and returned fresh process and thread handles.
        let (handle, _thread) = unsafe {
            (
                OwnedHandle::from_raw_handle(process_info.hProcess),
                OwnedHandle::from_raw_handle(process_info.hThread),
            )
        };

        if let Err(err) = self.console.release_or_watch_child(&handle, release_fn) {
            // SAFETY: `handle` is a live process handle owned by this function; terminate the
            // child so failing EOF-watcher initialization never leaks an unmonitored process.
            unsafe { TerminateProcess(handle.as_raw_handle(), 1) };
            return Err(err);
        }

        Ok(ChildProcess {
            handle,
            pid: process_info.dwProcessId,
        })
    }

    pub(crate) fn spawn_command(self, _command: &Command) -> Result<ChildProcess, PtyError> {
        drop(self);
        Err(PtyError::UnsupportedPlatform {
            reason: "std::process::Command does not expose env_clear() on stable Rust; use PtySlave::spawn(&PtyCommand) on Windows ConPTY",
        })
    }

    #[expect(
        clippy::unused_self,
        reason = "Unix backend reads directly from the slave descriptor"
    )]
    pub(crate) fn read_bytes(&self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "direct slave I/O is not supported on Windows ConPTY",
        ))
    }

    #[expect(
        clippy::unused_self,
        reason = "Unix backend writes directly to the slave descriptor"
    )]
    pub(crate) fn write_bytes(&self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "direct slave I/O is not supported on Windows ConPTY",
        ))
    }

    #[expect(
        clippy::unused_self,
        reason = "Unix backend flushes the slave descriptor"
    )]
    pub(crate) fn flush_bytes(&self) -> io::Result<()> {
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "direct slave I/O is not supported on Windows ConPTY",
        ))
    }
}

impl ChildProcess {
    pub(crate) const fn id(&self) -> u32 {
        self.pid
    }

    pub(crate) fn wait(&self) -> Result<PtyExitStatus, PtyError> {
        // SAFETY: `self.handle` is a valid live process handle.
        let status = unsafe { WaitForSingleObject(self.handle.as_raw_handle(), INFINITE) };
        if status == WAIT_FAILED {
            return Err(io_err("WaitForSingleObject", io::Error::last_os_error()));
        }
        self.read_exit_code()
    }

    pub(crate) fn try_wait(&self) -> Result<Option<PtyExitStatus>, PtyError> {
        // SAFETY: `self.handle` is a valid live process handle.
        let status = unsafe { WaitForSingleObject(self.handle.as_raw_handle(), 0) };
        if status == WAIT_TIMEOUT {
            return Ok(None);
        }
        if status == WAIT_OBJECT_0 {
            return self.read_exit_code().map(Some);
        }
        Err(io_err("WaitForSingleObject", io::Error::last_os_error()))
    }

    pub(crate) fn kill(&self) -> Result<(), PtyError> {
        // SAFETY: `self.handle` is a valid live process handle.
        if unsafe { TerminateProcess(self.handle.as_raw_handle(), 1) } == 0 {
            return Err(io_err("TerminateProcess", io::Error::last_os_error()));
        }
        Ok(())
    }

    fn read_exit_code(&self) -> Result<PtyExitStatus, PtyError> {
        let mut code: u32 = 0;
        // SAFETY: `self.handle` is a valid process handle and `code` is writable.
        if unsafe { GetExitCodeProcess(self.handle.as_raw_handle(), &raw mut code) } == 0 {
            return Err(io_err("GetExitCodeProcess", io::Error::last_os_error()));
        }
        Ok(PtyExitStatus {
            code: Some(code.cast_signed()),
            signal: None,
        })
    }
}

/// Pointer-aligned `PROC_THREAD_ATTRIBUTE_LIST` containing the `ConPTY` handle attribute.
///
/// Holds the lock on the `HPCON`, because the exit of a child on another clone of the slave closes
/// the pseudoconsole. That has to wait until `CreateProcessW` no longer uses the list.
struct ProcThreadAttributes<'console> {
    storage: Vec<usize>,
    _open_console: MutexGuard<'console, Option<HPCON>>,
}

impl<'console> ProcThreadAttributes<'console> {
    fn new(console: &'console ConPtyHandle) -> Result<Self, PtyError> {
        let (open_console, hpc) = console.lock_open("ConPTY handle")?;
        let mut byte_len: usize = 0;
        // SAFETY: query-only call with null buffer to obtain required byte size.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &raw mut byte_len) };
        if byte_len == 0 {
            return Err(io_err(
                "InitializeProcThreadAttributeList(size)",
                io::Error::last_os_error(),
            ));
        }

        let words = byte_len.div_ceil(size_of::<usize>());
        let mut storage = vec![0_usize; words];
        // SAFETY: `storage` is pointer-aligned with at least `byte_len` writable bytes.
        let ok = unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), 1, 0, &raw mut byte_len)
        };
        if ok == 0 {
            return Err(io_err(
                "InitializeProcThreadAttributeList",
                io::Error::last_os_error(),
            ));
        }

        let mut list = Self {
            storage,
            _open_console: open_console,
        };
        // SAFETY: `list` is initialized for one attribute; `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE`
        // accepts the `HPCON` value directly as `lpValue`, and the lock in `list` keeps `hpc` open
        // for as long as the list exists.
        let updated = unsafe {
            UpdateProcThreadAttribute(
                list.as_mut_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                ptr::without_provenance::<c_void>(hpc.cast_unsigned()),
                size_of::<HPCON>(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if updated == 0 {
            return Err(io_err(
                "UpdateProcThreadAttribute",
                io::Error::last_os_error(),
            ));
        }
        Ok(list)
    }

    const fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.storage.as_mut_ptr().cast()
    }
}

impl Drop for ProcThreadAttributes<'_> {
    fn drop(&mut self) {
        // SAFETY: `self` was initialized by `InitializeProcThreadAttributeList` and is deleted once.
        unsafe { DeleteProcThreadAttributeList(self.as_mut_ptr()) };
    }
}

fn create_pipe() -> Result<(OwnedHandle, OwnedHandle), PtyError> {
    let mut read_end = ptr::null_mut();
    let mut write_end = ptr::null_mut();
    // SAFETY: null security attributes creates non-inheritable anonymous pipe handles; both output
    // pointers are writable.
    if unsafe { CreatePipe(&raw mut read_end, &raw mut write_end, ptr::null(), 0) } == 0 {
        return Err(io_err("CreatePipe", io::Error::last_os_error()));
    }
    // SAFETY: `CreatePipe` succeeded and returned two freshly created, exclusively owned handles.
    Ok(unsafe {
        (
            OwnedHandle::from_raw_handle(read_end),
            OwnedHandle::from_raw_handle(write_end),
        )
    })
}

fn to_coord(size: PtySize) -> Result<COORD, PtyError> {
    let cols = i16::try_from(size.cols).map_err(|_| PtyError::InvalidSize {
        cols: size.cols,
        rows: size.rows,
    })?;
    let rows = i16::try_from(size.rows).map_err(|_| PtyError::InvalidSize {
        cols: size.cols,
        rows: size.rows,
    })?;
    Ok(COORD { X: cols, Y: rows })
}

const fn pack_size(size: PtySize) -> u32 {
    let [col_hi, col_lo] = size.cols.to_be_bytes();
    let [row_hi, row_lo] = size.rows.to_be_bytes();
    u32::from_be_bytes([col_hi, col_lo, row_hi, row_lo])
}

fn unpack_size(packed: u32) -> Result<PtySize, PtyError> {
    let [col_hi, col_lo, row_hi, row_lo] = packed.to_be_bytes();
    PtySize::new(
        u16::from_be_bytes([col_hi, col_lo]),
        u16::from_be_bytes([row_hi, row_lo]),
    )
}

fn check_hresult(context: &'static str, hr: HRESULT) -> Result<(), PtyError> {
    if hr < 0 {
        return Err(io_err(context, io::Error::from_raw_os_error(hr)));
    }
    Ok(())
}

fn to_wide_nul(text: &OsStr) -> Result<Vec<u16>, PtyError> {
    let mut wide: Vec<u16> = text.encode_wide().collect();
    if wide.contains(&0) {
        return Err(io_err(
            "UTF-16 argument encoding",
            io::Error::new(ErrorKind::InvalidInput, "argument contains a NUL character"),
        ));
    }
    wide.push(0);
    Ok(wide)
}

const fn io_err(context: &'static str, source: io::Error) -> PtyError {
    PtyError::Io { context, source }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn pre_24h2_fallback_watcher_delivers_output_and_eof_without_release_pseudo_console()
    -> Result<(), PtyError> {
        let system_root = std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        let cmd_exe = system_root.join("System32").join("cmd.exe");
        let (master, slave) = open_pty(PtySize::default())?;
        let reader = master.try_clone_reader()?;

        let mut command = PtyCommand::new(cmd_exe);
        command.args(["/C", "echo oms-conpty-pre24h2-ok"]);

        // Force `release_fn = None` so Windows 11 24H2 CI runners execute the pre-24H2
        // `watch_child_exit_and_close` helper thread end-to-end (`GV-10`).
        let child = slave.spawn_with_release_fn(&command, None)?;
        drop(master);

        let mut output = Vec::new();
        let mut buf = [0_u8; 256];
        loop {
            match reader.read_bytes(&mut buf) {
                Ok(0) => break,
                Ok(read_len) => {
                    if let Some(chunk) = buf.get(..read_len) {
                        output.extend_from_slice(chunk);
                    }
                }
                Err(err) if err.kind() == ErrorKind::BrokenPipe => break,
                Err(err) => return Err(io_err("read pre-24H2 ConPTY test output", err)),
            }
        }

        let status = child.wait()?;
        assert!(status.success(), "unexpected status: {status:?}");
        let text = String::from_utf8_lossy(&output);
        assert!(
            text.contains("oms-conpty-pre24h2-ok"),
            "expected pre-24H2 watcher output before EOF, got {text:?}"
        );
        Ok(())
    }

    #[test]
    fn the_console_stays_open_while_a_spawn_uses_it() -> Result<(), PtyError> {
        let (_master, slave) = open_pty(PtySize::default())?;
        let is_locked = || slave.console.handle.try_lock().is_err();

        let attributes = ProcThreadAttributes::new(&slave.console)?;
        // `close_now`, which another child's exit can call at any time, needs this lock.
        assert!(is_locked());

        drop(attributes);
        assert!(!is_locked());
        Ok(())
    }
}
