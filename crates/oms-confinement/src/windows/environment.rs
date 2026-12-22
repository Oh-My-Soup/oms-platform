//! The environment and the command line of a sandboxed program.

#![expect(unsafe_code, reason = "asks Windows for its own folder")]

use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    io,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
};

use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

use super::setup_failed;
use crate::error::ConfinementError;

const QUOTE: u16 = b'"' as u16;
const BACKSLASH: u16 = b'\\' as u16;
const SPACE: u16 = b' ' as u16;

/// The folder of Windows, asked from the system because a variable could be changed.
pub(super) fn system_root() -> Result<PathBuf, ConfinementError> {
    let mut buffer = [0u16; 260];
    // SAFETY: `buffer` has 260 writable units.
    let length = unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), 260) };
    let units = usize::try_from(length)
        .ok()
        .filter(|length| *length > 0)
        .and_then(|length| buffer.get(..length))
        .ok_or_else(|| setup_failed("find the system folder")(io::Error::last_os_error()))?;
    Ok(PathBuf::from(OsString::from_wide(units)))
}

/// The environment block with the granted variables and the two that Windows itself needs:
/// `SystemRoot`, without which system libraries do not load, and `LOCALAPPDATA`, from which it
/// finds the folder of the container and which it replaces by that folder.
pub(super) fn block(
    granted: &[(String, String)],
    system_root: &Path,
    local_app_data: &Path,
) -> Vec<u16> {
    // Names are compared without case, and the block is sorted that way.
    let mut variables = BTreeMap::new();
    for (name, value) in granted {
        variables.insert(name.to_uppercase(), (name.as_str(), OsStr::new(value)));
    }
    for (name, value) in [
        ("SystemRoot", system_root),
        ("LOCALAPPDATA", local_app_data),
    ] {
        variables.insert(name.to_uppercase(), (name, value.as_os_str()));
    }
    let mut block = Vec::new();
    for (name, value) in variables.into_values() {
        block.extend(name.encode_utf16());
        block.push(u16::from(b'='));
        block.extend(value.encode_wide());
        block.push(0);
    }
    block.push(0);
    block
}

/// The command line that the C runtime and Rust split into `program` and `args` again.
pub(super) fn command_line(program: &Path, args: &[OsString]) -> io::Result<Vec<u16>> {
    let mut line = vec![QUOTE];
    line.extend(program.as_os_str().encode_wide());
    line.push(QUOTE);
    for arg in args {
        line.push(SPACE);
        push_quoted(&mut line, arg);
    }
    if line.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "an argument contains a null character",
        ));
    }
    line.push(0);
    Ok(line)
}

/// Backslashes are only special before a quote, where each has to be doubled.
fn push_quoted(line: &mut Vec<u16>, arg: &OsStr) {
    line.push(QUOTE);
    let mut backslashes = 0_usize;
    for unit in arg.encode_wide() {
        if unit == BACKSLASH {
            backslashes = backslashes.saturating_add(1);
        } else {
            if unit == QUOTE {
                line.extend(std::iter::repeat_n(BACKSLASH, backslashes));
                line.push(BACKSLASH);
            }
            backslashes = 0;
        }
        line.push(unit);
    }
    line.extend(std::iter::repeat_n(BACKSLASH, backslashes));
    line.push(QUOTE);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(units: &[u16]) -> String {
        String::from_utf16(units).expect("valid UTF-16")
    }

    #[test]
    fn arguments_are_quoted() {
        let args = ["plain", "", "two words", r#"a"b"#, r"end\", r#"\\""#].map(OsString::from);
        let line = command_line(Path::new(r"C:\a b\x.exe"), &args).expect("command line");
        assert_eq!(
            text(&line),
            concat!(
                r#""C:\a b\x.exe" "plain" "" "two words" "a\"b" "end\\" "\\\\\"""#,
                "\0"
            )
        );
        assert!(command_line(Path::new("x"), &[OsString::from("a\0b")]).is_err());
    }

    #[test]
    fn the_block_is_sorted_and_names_are_unique() {
        let granted = [("b", "1"), ("systemroot", "fake"), ("A", "2"), ("B", "3")]
            .map(|(name, value)| (name.to_owned(), value.to_owned()));
        let block = block(&granted, Path::new(r"C:\Windows"), Path::new(r"C:\Local"));
        assert_eq!(
            text(&block),
            "A=2\0B=3\0LOCALAPPDATA=C:\\Local\0SystemRoot=C:\\Windows\0\0"
        );
    }

    #[test]
    fn the_system_folder_exists() {
        assert!(system_root().expect("system folder").is_dir());
    }
}
