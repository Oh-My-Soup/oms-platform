//! Subcommands that need Windows system calls.

use std::{
    env,
    ffi::c_void,
    fs::{self, File},
    io::{self, Read},
    mem::ManuallyDrop,
    os::windows::io::FromRawHandle,
    path::PathBuf,
    ptr,
};

use windows_sys::Win32::{
    Foundation::CloseHandle,
    System::{
        Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc},
        Threading::{OpenProcess, PROCESS_TERMINATE},
    },
};

use crate::format_io_err;

pub(crate) fn run(name: &str, args: &[String]) -> bool {
    match name {
        "read-handle" => read_handle(args),
        "commit-memory" => commit_memory(args),
        "open-process" => open_process(args),
        "write-own-folder" => write_own_folder(),
        "spin" => loop {
            std::hint::spin_loop();
        },
        _ => return false,
    }
    true
}

/// Read a file through the number of a handle that must not have been inherited.
fn read_handle(args: &[String]) {
    let number: usize = args
        .get(2)
        .expect("missing handle")
        .parse()
        .expect("invalid handle");
    // SAFETY: the number may name no handle or another one of this process, whose use fails or
    // reads from it. The file is not closed, so nothing else loses its handle.
    let mut file = ManuallyDrop::new(unsafe {
        File::from_raw_handle(ptr::without_provenance_mut::<c_void>(number))
    });
    let mut content = String::new();
    match file.read_to_string(&mut content) {
        Ok(_) => println!("OK:{content}"),
        Err(error) => println!("{}", format_io_err(&error)),
    }
}

/// Write to the folder that Windows keeps for the container.
fn write_own_folder() {
    let dir = env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA is set");
    match fs::write(PathBuf::from(dir).join("probe.txt"), "probe") {
        Ok(()) => println!("OK"),
        Err(error) => println!("{}", format_io_err(&error)),
    }
}

fn commit_memory(args: &[String]) {
    let bytes: usize = args
        .get(2)
        .expect("missing size")
        .parse()
        .expect("invalid size");
    // SAFETY: a null address lets Windows choose unused memory, which is then never accessed.
    let memory =
        unsafe { VirtualAlloc(ptr::null(), bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
    if memory.is_null() {
        println!("{}", format_io_err(&io::Error::last_os_error()));
    } else {
        println!("OK");
    }
}

/// Try to get the right to end another process.
fn open_process(args: &[String]) {
    let pid: u32 = args
        .get(2)
        .expect("missing pid")
        .parse()
        .expect("invalid pid");
    // SAFETY: the call takes only integers.
    let process = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if process.is_null() {
        println!("{}", format_io_err(&io::Error::last_os_error()));
    } else {
        println!("OK");
        // SAFETY: the handle was just opened, has no other owner and is not used again.
        unsafe { CloseHandle(process) };
    }
}
