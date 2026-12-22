//! Questions about processes that macOS answers through `libproc`.

#![expect(unsafe_code, reason = "wraps the libproc calls")]

use std::{mem, ptr};

/// Free entries for processes that start between counting and listing.
const SPARE_ENTRIES: usize = 16;

/// Whether the process exists and has not ended. The kernel gives no information about a zombie.
pub(super) fn is_running(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: `proc_bsdinfo` is a C struct made only of integers and integer arrays, so all-zero
    // bytes are a valid value.
    let mut info: libc::proc_bsdinfo = unsafe { mem::zeroed() };
    let Ok(size) = libc::c_int::try_from(size_of_val(&info)) else {
        return false;
    };
    // SAFETY: `info` is live and writable for the whole call, and `size` is its size.
    let written =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&raw mut info).cast(), size) };
    written == size && info.pbi_status != libc::SZOMB
}

/// Whether a process that has not ended belongs to the process group.
pub(super) fn group_has_running_member(group: libc::pid_t) -> bool {
    // SAFETY: a null buffer of size 0 only asks for the number of entries.
    let count = unsafe { libc::proc_listpgrppids(group, ptr::null_mut(), 0) };
    let mut members: Vec<libc::pid_t> = vec![
        0;
        usize::try_from(count)
            .unwrap_or(0)
            .saturating_add(SPARE_ENTRIES)
    ];
    let Ok(size) = libc::c_int::try_from(size_of_val(members.as_slice())) else {
        return true;
    };
    // SAFETY: `members` is live and writable for the whole call, and `size` is its size in bytes.
    unsafe { libc::proc_listpgrppids(group, members.as_mut_ptr().cast(), size) };
    // Entries that were not filled in stay 0, which is no member.
    members
        .into_iter()
        .filter_map(|pid| u32::try_from(pid).ok())
        .any(|pid| pid != 0 && is_running(pid))
}
