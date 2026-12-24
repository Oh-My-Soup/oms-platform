//! Windows `ConPTY` pseudoconsole backend (`CreatePseudoConsole` / `ResizePseudoConsole` /
//! `ClosePseudoConsole` and `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE`).

#![expect(
    unsafe_code,
    reason = "wraps Windows ConPTY and process creation FFI behind safe RAII handles"
)]

use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString, c_void},
    fs::File,
    io::{self, ErrorKind, Read, Write},
    iter,
    os::windows::{
        ffi::OsStrExt as _,
        io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle},
    },
    path::Path,
    process::{Command, Stdio},
    ptr,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

use windows_sys::{
    Win32::{
        Foundation::{INVALID_HANDLE_VALUE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::{
            Console::{COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole},
            Pipes::CreatePipe,
            Threading::{
                CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
                EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE,
                InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
                STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
            },
        },
    },
    core::HRESULT,
};

use crate::{PtyError, PtyExitStatus, PtySize};

/// RAII owner of a Windows `ConPTY` `HPCON` pseudoconsole handle.
#[derive(Debug)]
struct ConPtyHandle {
    handle: HPCON,
    packed_size: AtomicU32,
}

// SAFETY: Windows ConPTY handles (`HPCON`) are opaque kernel-managed handles safe to resize and
// close from any thread, synchronized by `Arc` ownership for final closure.
unsafe impl Send for ConPtyHandle {}
// SAFETY: `ResizePseudoConsole` and atomic size tracking are safe across threads while the handle
// remains open.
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
            handle,
            packed_size: AtomicU32::new(pack_size(size)),
        })
    }

    fn resize(&self, size: PtySize) -> Result<(), PtyError> {
        let coord = to_coord(size)?;
        // SAFETY: `self.handle` is a live `HPCON` opened by `CreatePseudoConsole` and not yet
        // closed.
        let hr = unsafe { ResizePseudoConsole(self.handle, coord) };
        check_hresult("ResizePseudoConsole", hr)?;
        self.packed_size.store(pack_size(size), Ordering::Relaxed);
        Ok(())
    }

    fn size(&self) -> Result<PtySize, PtyError> {
        unpack_size(self.packed_size.load(Ordering::Relaxed))
    }
}

impl Drop for ConPtyHandle {
    fn drop(&mut self) {
        // SAFETY: `self.handle` was created by `CreatePseudoConsole` and is closed exactly once
        // here when the final owner drops.
        unsafe { ClosePseudoConsole(self.handle) };
    }
}

#[derive(Debug)]
pub(crate) struct Master {
    console: Arc<ConPtyHandle>,
    input: File,
    output: File,
}

#[derive(Debug)]
pub(crate) struct Reader {
    output: File,
}

#[derive(Debug)]
pub(crate) struct Writer {
    input: File,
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
        console: Arc::clone(&console),
        input: File::from(host_input_write),
        output: File::from(host_output_read),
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
            .map(|output| Reader { output })
            .map_err(|source| io_err("clone ConPTY reader", source))
    }

    pub(crate) fn try_clone_writer(&self) -> Result<Writer, PtyError> {
        self.input
            .try_clone()
            .map(|input| Writer { input })
            .map_err(|source| io_err("clone ConPTY writer", source))
    }

    pub(crate) fn read_bytes(&self, buf: &mut [u8]) -> io::Result<usize> {
        (&self.output).read(buf)
    }

    pub(crate) fn write_bytes(&self, buf: &[u8]) -> io::Result<usize> {
        (&self.input).write(buf)
    }

    pub(crate) fn flush_bytes(&self) -> io::Result<()> {
        (&self.input).flush()
    }
}

impl Reader {
    pub(crate) fn read_bytes(&self, buf: &mut [u8]) -> io::Result<usize> {
        (&self.output).read(buf)
    }
}

impl Writer {
    pub(crate) fn write_bytes(&self, buf: &[u8]) -> io::Result<usize> {
        (&self.input).write(buf)
    }

    pub(crate) fn flush_bytes(&self) -> io::Result<()> {
        (&self.input).flush()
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
            reason: "Windows ConPTY attaches children via spawn_command rather than Stdio handles",
        })
    }

    #[expect(
        clippy::unused_self,
        reason = "Unix backend consumes self into Stdio handles"
    )]
    pub(crate) fn into_stdio_triplet(self) -> Result<(Stdio, Stdio, Stdio), PtyError> {
        Err(PtyError::UnsupportedPlatform {
            reason: "Windows ConPTY attaches children via spawn_command rather than Stdio handles",
        })
    }

    pub(crate) fn spawn_command(self, command: &Command) -> Result<ChildProcess, PtyError> {
        let mut cmd_line = build_command_line(command)?;
        let env_block = build_environment_block(command)?;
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

        // SAFETY: `cmd_line`, `env_block`, `current_dir`, and `attributes` remain live for the
        // duration of `CreateProcessW`; `startup` and `process_info` are valid structs; no handles
        // are inherited (`bInheritHandles = 0`).
        let ok = unsafe {
            CreateProcessW(
                ptr::null(),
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

        // SAFETY: `CreateProcessW` succeeded and returned fresh process and thread handles.
        let (handle, _thread) = unsafe {
            (
                OwnedHandle::from_raw_handle(process_info.hProcess),
                OwnedHandle::from_raw_handle(process_info.hThread),
            )
        };
        Ok(ChildProcess {
            handle,
            pid: process_info.dwProcessId,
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
struct ProcThreadAttributes(Vec<usize>);

impl ProcThreadAttributes {
    fn new(console: &ConPtyHandle) -> Result<Self, PtyError> {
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

        let mut list = Self(storage);
        // SAFETY: `list` is initialized for one attribute; `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE`
        // accepts the `HPCON` value directly as `lpValue` and `console` outlives the list.
        let updated = unsafe {
            UpdateProcThreadAttribute(
                list.as_mut_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                ptr::without_provenance::<c_void>(console.handle.cast_unsigned()),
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
        self.0.as_mut_ptr().cast()
    }
}

impl Drop for ProcThreadAttributes {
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

fn build_command_line(command: &Command) -> Result<Vec<u16>, PtyError> {
    let mut line = Vec::new();
    push_quoted_arg(&mut line, command.get_program())?;
    for arg in command.get_args() {
        line.push(u16::from(b' '));
        push_quoted_arg(&mut line, arg)?;
    }
    line.push(0);
    Ok(line)
}

fn push_quoted_arg(line: &mut Vec<u16>, word: &OsStr) -> Result<(), PtyError> {
    const QUOTE: u16 = 0x0022;
    const BACKSLASH: u16 = 0x005C;

    let units: Vec<u16> = word.encode_wide().collect();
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

fn build_environment_block(command: &Command) -> Result<Vec<u16>, PtyError> {
    let mut merged: BTreeMap<String, (OsString, OsString)> = BTreeMap::new();
    for (key, value) in std::env::vars_os() {
        let folded = key.to_string_lossy().to_ascii_uppercase();
        merged.insert(folded, (key, value));
    }
    for (key, maybe_value) in command.get_envs() {
        let folded = key.to_string_lossy().to_ascii_uppercase();
        if let Some(value) = maybe_value {
            merged.insert(folded, (key.to_os_string(), value.to_os_string()));
        } else {
            merged.remove(&folded);
        }
    }

    let mut block = Vec::new();
    for (key, value) in merged.into_values() {
        let start = block.len();
        block.extend(key.encode_wide());
        block.push(u16::from(b'='));
        block.extend(value.encode_wide());
        if block.get(start..).is_some_and(|entry| entry.contains(&0)) {
            return Err(io_err(
                "environment encoding",
                io::Error::new(
                    ErrorKind::InvalidInput,
                    "environment entry contains a NUL character",
                ),
            ));
        }
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

const fn io_err(context: &'static str, source: io::Error) -> PtyError {
    PtyError::Io { context, source }
}
