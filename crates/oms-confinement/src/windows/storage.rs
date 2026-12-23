//! The folder that OMS keeps for each sandbox, with a copy of its program.
//!
//! A program has to read its own file, for example to start itself again, and OMS does not change
//! the access rules of a file that it did not create. So a program that the container cannot read is
//! copied to a folder that the container can read but not change.

#![expect(unsafe_code, reason = "creates a directory with its own access rules")]

use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io::{self, BufRead, BufReader},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process,
    sync::{
        Once,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

use oms_platform_user::{
    private,
    windows::{LocalDescriptor, Sid, wide_path},
};
use windows_sys::Win32::{
    Foundation::{ERROR_SHARING_VIOLATION, GENERIC_READ},
    Security::SECURITY_ATTRIBUTES,
    Storage::FileSystem::{
        CreateDirectoryW, DELETE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    },
};

use super::container::{AppContainer, NAME_PREFIX, unregister};
use crate::error::ConfinementError;

/// Name of the folder in the local application data of the user.
const ROOT_NAME: &str = "oms-sandbox";
const LEASE_NAME: &str = "lease";
const REGISTRATION_LOCK_NAME: &str = "registration.lock";
const PROGRAM_DIR_NAME: &str = "program";

/// How long the sandbox of a program that nobody runs is kept.
const KEEP_UNUSED: Duration = Duration::from_hours(24);

/// How long a start waits for a cleanup of the same sandbox. Removing one takes milliseconds.
const REMOVAL_TIMEOUT: Duration = Duration::from_secs(5);

/// How long to wait for a lock that another start or a cleanup holds. Copying a large program to a
/// slow disk can take many seconds.
const LOCK_TIMEOUT: Duration = Duration::from_secs(30);

const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// The folder of one sandbox, which exists at least as long as this value or its lease.
pub(super) struct SandboxStorage {
    dir: PathBuf,
    lease: File,
}

impl SandboxStorage {
    /// Open the folder of the container `name`, or create it.
    pub(super) fn open(name: &str) -> Result<Self, ConfinementError> {
        let root = root_dir()?;
        let dir = root.join(name);
        let lease = open_lease(&dir).map_err(failed("prepare the sandbox folder", &dir))?;
        // Only now, so that the cleanup cannot remove this sandbox.
        remove_unused_once(&root);
        Ok(Self { dir, lease })
    }

    /// The open file that keeps the folder from being removed.
    pub(super) fn into_lease(self) -> File {
        self.lease
    }

    /// Copy the program to where `container` can read it, unless the same copy is there already.
    pub(super) fn copy_program(
        &self,
        program: &Path,
        container: &AppContainer,
    ) -> Result<PathBuf, ConfinementError> {
        let dir = self.dir.join(PROGRAM_DIR_NAME);
        create_readable_dir(&dir, container)
            .and_then(|()| copy_once(&self.dir, &dir, program, LOCK_TIMEOUT))
            .map_err(failed("copy the program into the sandbox", program))
    }
}

fn failed<'path>(
    context: &'static str,
    path: &'path Path,
) -> impl FnOnce(io::Error) -> ConfinementError + use<'path> {
    move |source| ConfinementError::SetupFailed {
        context,
        path: Some(path.to_path_buf()),
        source,
    }
}

/// The local application data of the user, in which Windows keeps the folders of containers too.
pub(super) fn local_app_data() -> Result<PathBuf, ConfinementError> {
    oms_platform_user::data_home().ok_or_else(|| ConfinementError::SetupFailed {
        context: "find the local application data",
        path: None,
        source: io::Error::from(io::ErrorKind::NotFound),
    })
}

fn root_dir() -> Result<PathBuf, ConfinementError> {
    Ok(local_app_data()?.join(ROOT_NAME))
}

/// Keep every other OMS of this user from registering or removing a container until the result is
/// dropped. Windows does both in several steps, and a second call in between fails, or finds a
/// container whose folder does not exist yet.
///
/// # Errors
///
/// Returns [`io::ErrorKind::TimedOut`] if another OMS does not finish in time.
pub(super) fn lock_registration() -> io::Result<File> {
    let root = oms_platform_user::data_home()
        .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?
        .join(ROOT_NAME);
    private::create_dir_all(&root)?;
    let lock = private::open_or_create_file(&root.join(REGISTRATION_LOCK_NAME))?;
    lock_within(&lock, LOCK_TIMEOUT)?;
    Ok(lock)
}

/// Lock the file, or fail with [`io::ErrorKind::TimedOut`] if others keep it locked for `timeout`.
fn lock_within(file: &File, timeout: Duration) -> io::Result<()> {
    let started = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::Error(error)) => return Err(error),
            Err(TryLockError::WouldBlock) if started.elapsed() < timeout => {
                thread::sleep(POLL_INTERVAL);
            }
            Err(TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "another start or cleanup of a sandbox did not finish in time",
                ));
            }
        }
    }
}

/// Create the folder and mark it as in use. Others can do the same at the same time. If the folder
/// is being removed, wait until it is gone.
fn open_lease(dir: &Path) -> io::Result<File> {
    let started = Instant::now();
    loop {
        match try_open_lease(dir) {
            Err(error) if is_removal(&error) && started.elapsed() < REMOVAL_TIMEOUT => {
                thread::sleep(POLL_INTERVAL);
            }
            result => return result,
        }
    }
}

/// Whether the error can come from a cleanup that holds the lease or has just deleted something.
fn is_removal(error: &io::Error) -> bool {
    error.raw_os_error() == Some(ERROR_SHARING_VIOLATION.cast_signed())
        || matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
        )
}

fn try_open_lease(dir: &Path) -> io::Result<File> {
    private::create_dir_all(dir)?;
    let lease = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(dir.join(LEASE_NAME))?;
    lease.set_modified(SystemTime::now())?;
    Ok(lease)
}

/// Create a folder in which `container` can read and run everything and change nothing.
fn create_readable_dir(dir: &Path, container: &AppContainer) -> io::Result<()> {
    let user = Sid::current_user()?;
    let descriptor = LocalDescriptor::parse(&format!(
        "O:{user}D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)(A;OICI;GRGX;;;{})",
        container.sid()
    ))?;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the structure has 24 bytes"
    )]
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_ptr(),
        bInheritHandle: 0,
    };
    let path = wide_path(dir)?;
    // SAFETY: the path ends with a null, and `attributes` points to `descriptor`, which is alive.
    if unsafe { CreateDirectoryW(path.as_ptr(), &raw const attributes) } != 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    // The parent folder is private, so nobody but this user can have created it.
    if error.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() {
        return Ok(());
    }
    Err(error)
}

/// Copy the program while no other start of the same sandbox does. Windows neither replaces nor
/// always opens a file that another start is just publishing or running.
fn copy_once(sandbox: &Path, dir: &Path, program: &Path, timeout: Duration) -> io::Result<PathBuf> {
    // Closing the file ends the lock. The lease has its own handle and is not affected.
    let lock = open_lease(sandbox)?;
    lock_within(&lock, timeout)?;
    copy_into(dir, program)
}

fn copy_into(dir: &Path, program: &Path) -> io::Result<PathBuf> {
    static NEXT_COPY: AtomicU64 = AtomicU64::new(0);

    let name = program
        .file_name()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let copy = dir.join(name);
    if copy.exists() && have_same_content(program, &copy)? {
        return Ok(copy);
    }
    // A finished copy appears at once, so an OMS that is killed never leaves half of it.
    let unfinished = dir.join(format!(
        "{}-{}.part",
        process::id(),
        NEXT_COPY.fetch_add(1, Ordering::Relaxed)
    ));
    let result = write_copy(program, &unfinished)
        .and_then(|()| oms_platform_user::rename(&unfinished, &copy));
    if let Err(error) = result {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the copy error is returned, and the folder is removed later anyway"
        )]
        let _ = fs::remove_file(&unfinished);
        return Err(error);
    }
    Ok(copy)
}

/// Copy only the content, not other streams or attributes of the file.
fn write_copy(program: &Path, target: &Path) -> io::Result<()> {
    let mut target = File::create_new(target)?;
    io::copy(&mut File::open(program)?, &mut target)?;
    target.sync_all()
}

fn have_same_content(left: &Path, right: &Path) -> io::Result<bool> {
    const BUFFER_BYTES: usize = 64 * 1024;

    let (left, right) = (File::open(left)?, File::open(right)?);
    if left.metadata()?.len() != right.metadata()?.len() {
        return Ok(false);
    }
    let mut left = BufReader::with_capacity(BUFFER_BYTES, left);
    let mut right = BufReader::with_capacity(BUFFER_BYTES, right);
    loop {
        let (left_part, right_part) = (left.fill_buf()?, right.fill_buf()?);
        let length = left_part.len().min(right_part.len());
        if length == 0 {
            return Ok(left_part.len() == right_part.len());
        }
        if left_part.get(..length) != right_part.get(..length) {
            return Ok(false);
        }
        left.consume(length);
        right.consume(length);
    }
}

/// Remove the sandboxes that were not used for a while, once for each run of OMS.
fn remove_unused_once(root: &Path) {
    static STARTED: Once = Once::new();

    STARTED.call_once(|| {
        let root = root.to_path_buf();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "without the thread the folders stay until the next run"
        )]
        let _ = thread::Builder::new()
            .name("oms-sandbox-cleanup".to_owned())
            .spawn(move || remove_unused(&root, KEEP_UNUSED));
    });
}

/// Remove every sandbox that nobody uses and that was last started at least `age` ago. One that
/// cannot be removed is left for the next time.
fn remove_unused(root: &Path, age: Duration) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str().filter(|name| name.starts_with(NAME_PREFIX)) else {
            continue;
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best effort, as documented above"
        )]
        let _ = remove_if_unused(name, &entry.path(), age);
    }
}

fn remove_if_unused(name: &str, dir: &Path, age: Duration) -> io::Result<()> {
    // Fails while anybody has the lease, and nobody gets it while this handle is open. Deleting
    // the file is still possible.
    let lease = OpenOptions::new()
        .access_mode(GENERIC_READ | DELETE)
        .share_mode(FILE_SHARE_DELETE)
        .open(dir.join(LEASE_NAME))?;
    let unused_for = SystemTime::now()
        .duration_since(lease.metadata()?.modified()?)
        .unwrap_or_default();
    if unused_for < age {
        return Ok(());
    }
    remove_contents(dir, || unregister(name))
}

/// The lease goes last. A start that opens a new one afterwards finds nothing that is still being
/// removed. The folder then stays, because it is not empty.
fn remove_contents(dir: &Path, unregister: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    match fs::remove_dir_all(dir.join(PROGRAM_DIR_NAME)) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    unregister()?;
    fs::remove_file(dir.join(LEASE_NAME))?;
    fs::remove_dir(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("{ROOT_NAME}-{name}-{}", process::id()));
            private::create_dir_all(&dir).expect("create the folder");
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a leftover folder does not matter"
            )]
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_copy_is_used_again_until_the_program_changes() {
        let dir = TempDir::new("copy");
        let program = dir.0.join("module.exe");
        let copies = dir.0.join("copies");
        fs::create_dir(&copies).expect("create the folder");

        fs::write(&program, "first").expect("write");
        let copy = copy_into(&copies, &program).expect("copy");
        assert_eq!(copy, copies.join("module.exe"));
        assert_eq!(fs::read(&copy).expect("read"), b"first");

        // A handle without write sharing makes a second write fail.
        let in_use = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&copy)
            .expect("open");
        assert_eq!(copy_into(&copies, &program).expect("same content"), copy);
        drop(in_use);

        fs::write(&program, "other").expect("write");
        copy_into(&copies, &program).expect("copy");
        assert_eq!(fs::read(&copy).expect("read"), b"other");
        assert_eq!(fs::read_dir(&copies).expect("list").count(), 1);
    }

    #[test]
    fn starts_at_the_same_time_share_one_copy() {
        let dir = TempDir::new("race");
        let program = dir.0.join("module.exe");
        let copies = dir.0.join("copies");
        fs::create_dir(&copies).expect("create the folder");
        fs::write(&program, vec![7; 1024 * 1024]).expect("write");
        let start = || {
            let copy = copy_once(&dir.0, &copies, &program, LOCK_TIMEOUT).expect("copy");
            // Without delete sharing, as for a running program, nobody can replace it.
            OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .open(copy)
                .expect("open the copy")
        };
        thread::scope(|scope| {
            // Every start has begun before the first one is waited for.
            let starts = [(); 8].map(|()| scope.spawn(start));
            let running = starts.map(|start| start.join().expect("a start succeeds"));
            assert_eq!(running.len(), 8);
        });
        assert_eq!(fs::read_dir(&copies).expect("list").count(), 1);
    }

    #[test]
    fn a_start_gives_up_if_another_one_never_finishes() {
        let dir = TempDir::new("stuck");
        let program = dir.0.join("module.exe");
        let copies = dir.0.join("copies");
        fs::create_dir(&copies).expect("create the folder");
        fs::write(&program, "first").expect("write");
        let start = || copy_once(&dir.0, &copies, &program, Duration::ZERO);

        let stuck = open_lease(&dir.0).expect("lease");
        stuck.lock().expect("lock");
        let error = start().expect_err("the lock is taken");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);

        stuck.unlock().expect("unlock");
        start().expect("the lock is free");
    }

    #[test]
    fn a_start_waits_for_the_removal_of_its_sandbox() {
        let dir = TempDir::new("removal");
        let sandbox = dir.0.join("sandbox");
        drop(open_lease(&sandbox).expect("create"));
        fs::create_dir(sandbox.join(PROGRAM_DIR_NAME)).expect("create the folder");
        let cleanup = OpenOptions::new()
            .access_mode(GENERIC_READ | DELETE)
            .share_mode(FILE_SHARE_DELETE)
            .open(sandbox.join(LEASE_NAME))
            .expect("exclusive lease");
        let error = try_open_lease(&sandbox).expect_err("the cleanup has the lease");
        assert!(is_removal(&error), "{error}");

        thread::scope(|scope| {
            let start = scope.spawn(|| open_lease(&sandbox).expect("lease after the removal"));
            remove_contents(&sandbox, || Ok(())).ok();
            drop(cleanup);
            let _lease = start.join().expect("the start ends");
            assert!(sandbox.join(LEASE_NAME).exists());
            assert!(!sandbox.join(PROGRAM_DIR_NAME).exists());
        });
    }

    #[test]
    fn a_sandbox_in_use_is_not_removed() {
        let dir = TempDir::new("lease");
        let lease = open_lease(&dir.0).expect("first lease");
        let second = open_lease(&dir.0).expect("leases are shared");
        let error = remove_if_unused("oms.test", &dir.0, Duration::ZERO)
            .expect_err("a leased folder must stay");
        assert_eq!(error.raw_os_error(), Some(32), "sharing violation");
        drop((lease, second));

        remove_if_unused("oms.test", &dir.0, KEEP_UNUSED).expect("too new");
        assert!(dir.0.join(LEASE_NAME).exists());
    }
}
