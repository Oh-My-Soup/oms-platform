//! Tests of the public functions, with hostile paths, links and archives.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::let_underscore_must_use,
    reason = "test code"
)]

#[cfg(windows)]
mod windows;

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

use flate2::{Compression, write::GzEncoder};

use crate::{
    ArchiveLimits, CaseCollisionTracker, ConfinedRoot, EntryKind, ExtractLimits, FsSafeError,
    TarEntryMeta,
    extract::extract_tar_gz_confined_with,
    extract_tar_gz_confined, inspect_tar_gz_entries_bounded, normalize_case_fold_key,
    tar_archive::{TAR_BLOCK_SIZE, parse_tar_number},
    validate_relative_path,
};

pub(crate) struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    pub(crate) fn new(prefix: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("oms-fs-safe-{prefix}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Creates `link` to a file. Returns `false` if this computer does not allow that.
#[cfg(unix)]
fn link_file(target: &Path, link: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).expect("create symlink");
    true
}

/// Creates `link` to a directory. Returns `false` if this computer does not allow that.
#[cfg(unix)]
pub(crate) fn link_dir(target: &Path, link: &Path) -> bool {
    link_file(target, link)
}

#[cfg(windows)]
pub(crate) use self::windows::link_dir;
#[cfg(windows)]
use self::windows::link_file;

/// Checks that only the current user can use a new file or directory: by its mode, or by its
/// access list on Windows.
fn assert_private(path: &Path, expected_mode: u32) {
    #[cfg(unix)]
    assert_eq!(
        fs::symlink_metadata(path).unwrap().mode() & 0o777,
        expected_mode,
        "{}",
        path.display()
    );
    #[cfg(windows)]
    {
        let _ = expected_mode;
        oms_platform_user::private::check_owner_only(path).unwrap();
    }
}

/// Minimal POSIX USTAR / PAX tar.gz builder for crafting both legitimate and
/// adversarial test archives (including raw traversal, symlinks, hardlinks,
/// devices, FIFOs, case collisions, and decompression bombs).
#[derive(Default)]
struct TarGzBuilder {
    tar_bytes: Vec<u8>,
}

impl TarGzBuilder {
    fn push_raw_entry(
        &mut self,
        name: &str,
        typeflag: u8,
        mode: u32,
        linkname: &str,
        payload: &[u8],
    ) {
        let mut header = [0u8; TAR_BLOCK_SIZE];
        let name_bytes = name.as_bytes();
        assert!(
            name_bytes.len() <= 100,
            "use push_pax_file for paths > 100 bytes"
        );
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        write_octal(&mut header[100..108], u64::from(mode));
        write_octal(&mut header[108..116], 0);
        write_octal(&mut header[116..124], 0);
        write_octal(&mut header[124..136], payload.len() as u64);
        write_octal(&mut header[136..148], 0);
        header[156] = typeflag;
        let link_bytes = linkname.as_bytes();
        assert!(link_bytes.len() <= 100);
        header[157..157 + link_bytes.len()].copy_from_slice(link_bytes);
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        finalize_checksum(&mut header);

        self.tar_bytes.extend_from_slice(&header);
        self.tar_bytes.extend_from_slice(payload);
        let rem = payload.len() % TAR_BLOCK_SIZE;
        if rem != 0 {
            self.tar_bytes
                .resize(self.tar_bytes.len() + (TAR_BLOCK_SIZE - rem), 0);
        }
    }

    fn push_file(&mut self, name: &str, mode: u32, payload: &[u8]) {
        self.push_raw_entry(name, b'0', mode, "", payload);
    }

    fn push_dir(&mut self, name: &str, mode: u32) {
        self.push_raw_entry(name, b'5', mode, "", &[]);
    }

    fn push_symlink(&mut self, name: &str, target: &str) {
        self.push_raw_entry(name, b'2', 0o777, target, &[]);
    }

    fn push_hardlink(&mut self, name: &str, target: &str) {
        self.push_raw_entry(name, b'1', 0o644, target, &[]);
    }

    fn push_pax_records(&mut self, records: &[(&str, &str)]) {
        let mut pax_body = Vec::new();
        for (key, value) in records {
            let tail = format!(" {key}={value}\n");
            let mut len = tail.len() + 1;
            loop {
                let candidate = format!("{len}{tail}");
                if candidate.len() == len {
                    pax_body.extend_from_slice(candidate.as_bytes());
                    break;
                }
                len = candidate.len();
            }
        }
        self.push_raw_entry("PaxHeader/item", b'x', 0o644, "", &pax_body);
    }

    fn push_pax_file(&mut self, long_path: &str, mode: u32, payload: &[u8]) {
        self.push_pax_records(&[("path", long_path)]);
        self.push_raw_entry("truncated_placeholder", b'0', mode, "", payload);
    }

    fn finish_gz(mut self) -> Vec<u8> {
        // Two 512-byte zero blocks terminate a POSIX tar archive.
        self.tar_bytes
            .resize(self.tar_bytes.len() + TAR_BLOCK_SIZE * 2, 0);
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&self.tar_bytes).expect("gzip write");
        encoder.finish().expect("gzip finish")
    }

    fn finish_gz_with_extra_zero_blocks(mut self, extra_blocks: usize) -> Vec<u8> {
        self.tar_bytes.resize(
            self.tar_bytes.len() + TAR_BLOCK_SIZE * (2 + extra_blocks),
            0,
        );
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&self.tar_bytes).expect("gzip write");
        encoder.finish().expect("gzip finish")
    }
}

fn write_octal(field: &mut [u8], value: u64) {
    let width = field.len() - 1;
    let formatted = format!("{value:0width$o}");
    let bytes = formatted.as_bytes();
    assert!(bytes.len() <= width);
    field[..bytes.len()].copy_from_slice(bytes);
    field[width] = 0;
}

fn finalize_checksum(header: &mut [u8; TAR_BLOCK_SIZE]) {
    header[148..156].fill(b' ');
    let sum: u64 = header.iter().map(|&byte| u64::from(byte)).sum();
    let formatted = format!("{sum:06o}\0 ");
    header[148..156].copy_from_slice(formatted.as_bytes());
}

fn assert_dir_is_empty(dir: &Path) {
    let entries: Vec<_> = fs::read_dir(dir)
        .expect("read dest dir")
        .collect::<Result<_, _>>()
        .expect("read dir entries");
    assert!(
        entries.is_empty(),
        "expected zero leftover artifacts in {}, found: {:?}",
        dir.display(),
        entries
            .iter()
            .map(fs::DirEntry::file_name)
            .collect::<Vec<_>>()
    );
}

// ── 1. Lexical Path & Case-Collision Unit Tests ──────────────────────────────

#[test]
fn validate_relative_path_accepts_clean_paths() {
    assert_eq!(
        validate_relative_path("README.md").unwrap(),
        vec!["README.md"]
    );
    assert_eq!(
        validate_relative_path("src/bin/oms-tool-files").unwrap(),
        vec!["src", "bin", "oms-tool-files"]
    );
    assert_eq!(
        validate_relative_path("dir/.hidden").unwrap(),
        vec!["dir", ".hidden"]
    );
}

#[test]
fn validate_relative_path_rejects_traversal_absolute_and_hazards() {
    assert!(matches!(
        validate_relative_path(""),
        Err(FsSafeError::InvalidPath { .. })
    ));
    assert!(matches!(
        validate_relative_path("/etc/passwd"),
        Err(FsSafeError::AbsolutePathNotAllowed { .. })
    ));
    assert!(matches!(
        validate_relative_path("C:foo/bar"),
        Err(FsSafeError::AbsolutePathNotAllowed { .. })
    ));
    assert!(matches!(
        validate_relative_path("C:/Windows/System32"),
        Err(FsSafeError::AbsolutePathNotAllowed { .. })
    ));
    assert!(matches!(
        validate_relative_path("../outside"),
        Err(FsSafeError::PathTraversal { .. })
    ));
    assert!(matches!(
        validate_relative_path("a/../../outside"),
        Err(FsSafeError::PathTraversal { .. })
    ));
    assert!(matches!(
        validate_relative_path(".."),
        Err(FsSafeError::PathTraversal { .. })
    ));
    assert!(matches!(
        validate_relative_path("."),
        Err(FsSafeError::InvalidPath { .. })
    ));
    assert!(matches!(
        validate_relative_path("./foo"),
        Err(FsSafeError::InvalidPath { .. })
    ));
    assert!(matches!(
        validate_relative_path("a/./b"),
        Err(FsSafeError::InvalidPath { .. })
    ));
    assert!(matches!(
        validate_relative_path("a//b"),
        Err(FsSafeError::InvalidPath { .. })
    ));
    assert!(matches!(
        validate_relative_path("dir/"),
        Err(FsSafeError::InvalidPath { .. })
    ));
    assert!(matches!(
        validate_relative_path("a\\b"),
        Err(FsSafeError::InvalidPath { .. })
    ));
    assert!(matches!(
        validate_relative_path("foo\0bar"),
        Err(FsSafeError::InvalidPath { .. })
    ));
    assert!(matches!(
        validate_relative_path("foo\nbar"),
        Err(FsSafeError::InvalidPath { .. })
    ));
    assert!(matches!(
        validate_relative_path("dir/CON.txt"),
        Err(FsSafeError::InvalidPath { .. })
    ));
    assert!(matches!(
        validate_relative_path("dir/NUL"),
        Err(FsSafeError::InvalidPath { .. })
    ));
    assert!(matches!(
        validate_relative_path("trailing."),
        Err(FsSafeError::InvalidPath { .. })
    ));
    assert!(matches!(
        validate_relative_path("trailing "),
        Err(FsSafeError::InvalidPath { .. })
    ));
}

#[test]
fn case_collision_tracker_detects_leaf_parent_and_kind_conflicts() {
    let mut tracker = CaseCollisionTracker::new();
    let c1 = tracker.insert_path("Docs/Readme.md").unwrap();
    assert_eq!(normalize_case_fold_key(&c1), "docs/readme.md");

    // Exact duplicate
    assert!(matches!(
        tracker.insert_path("Docs/Readme.md"),
        Err(FsSafeError::DuplicateArchivePath { .. })
    ));
    // Case-folded leaf collision
    assert!(matches!(
        tracker.insert_path("Docs/readme.md"),
        Err(FsSafeError::CaseCollision { .. })
    ));
    // Case-folded parent directory collision
    assert!(matches!(
        tracker.insert_path("docs/other.md"),
        Err(FsSafeError::CaseCollision { .. })
    ));
    // Composed and decomposed spelling of one name
    tracker.insert_path("caf\u{e9}/a").unwrap();
    assert!(matches!(
        tracker.insert_path("cafe\u{301}/b"),
        Err(FsSafeError::CaseCollision { .. })
    ));
    // File vs directory conflict
    assert!(matches!(
        tracker.insert_path("Docs/Readme.md/child"),
        Err(FsSafeError::PathConflict { .. })
    ));
}

// ── 2. ConfinedRoot security tests (both system calls on Linux) ──────────────

type OpenRoot = fn(&Path) -> Result<ConfinedRoot, FsSafeError>;

fn run_confined_root_security_suite(open: OpenRoot) {
    let tmp = TempTestDir::new("suite");
    let root_path = tmp.path().join("workspace");
    let outside_path = tmp.path().join("outside.txt");
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(root_path.join("sub")).unwrap();
    fs::create_dir(&outside_dir).unwrap();
    fs::write(outside_dir.join("hostname"), b"TOP_SECRET_OUTSIDE").unwrap();
    fs::write(&outside_path, b"TOP_SECRET_OUTSIDE").unwrap();
    fs::write(root_path.join("hello.txt"), b"hello confined world").unwrap();
    fs::write(root_path.join("sub/nested.txt"), b"nested data").unwrap();

    // FIFO inside root (must be rejected without blocking!)
    #[cfg(unix)]
    crate::handle::create_fifo_for_test(&root_path.join("trap.fifo")).unwrap();

    // Oversized file (1 MiB)
    let big_bytes = vec![b'A'; 1024 * 1024];
    fs::write(root_path.join("big.bin"), &big_bytes).unwrap();

    let root = open(&root_path).unwrap();

    // Links inside the root that lead out of it, and a link to the root itself.
    let root_link = tmp.path().join("workspace_link");
    if link_dir(&root_path, &root_link) {
        let opened = open(&root_link);
        assert!(
            matches!(opened, Err(FsSafeError::SymlinkBlocked { .. })),
            "expected SymlinkBlocked opening symlink root, got: {opened:?}"
        );

        assert!(link_dir(&outside_dir, &root_path.join("etc_dir_link")));
        for blocked in [
            root.read_file_bounded("etc_dir_link/hostname", 4096)
                .map(drop),
            root.read_file_bounded("etc_dir_link", 4096).map(drop),
            root.list_dir_bounded("etc_dir_link", 100).map(drop),
        ] {
            assert_link_blocked(&blocked);
        }
        assert_listed_as_link(&root, "", "etc_dir_link");
    }
    if link_file(
        &outside_dir.join("hostname"),
        &root_path.join("hostname_link"),
    ) {
        assert!(link_file(&outside_path, &root_path.join("sub/escape_link")));
        assert_link_blocked(&root.read_file_bounded("hostname_link", 4096).map(drop));
        assert_link_blocked(&root.read_file_bounded("sub/escape_link", 4096).map(drop));
        assert_listed_as_link(&root, "", "hostname_link");
        assert_listed_as_link(&root, "sub", "escape_link");
    }

    // 4. ../outside traversal -> REJECTED!
    let err = root.read_file_bounded("../outside.txt", 4096).unwrap_err();
    assert!(matches!(err, FsSafeError::PathTraversal { .. }));

    // 5. Absolute path /etc/passwd -> REJECTED!
    let err = root.read_file_bounded("/etc/passwd", 4096).unwrap_err();
    assert!(matches!(err, FsSafeError::AbsolutePathNotAllowed { .. }));

    // 6. Directory passed to read_file_bounded -> REJECTED!
    let err = root.read_file_bounded("sub", 4096).unwrap_err();
    assert!(matches!(err, FsSafeError::NotARegularFile { .. }));

    // 7. FIFO inside root -> REJECTED immediately without blocking!
    #[cfg(unix)]
    {
        let err = root.read_file_bounded("trap.fifo", 4096).unwrap_err();
        assert!(
            matches!(err, FsSafeError::NotARegularFile { ref kind, .. } if kind == "fifo"),
            "expected NotARegularFile(fifo), got: {err:?}"
        );
    }

    // 8. Oversized file -> bounded read without OOM!
    let bounded = root.read_file_bounded("big.bin", 256).unwrap();
    assert_eq!(bounded.bytes.len(), 256);
    assert_eq!(bounded.total_size_bytes, 1024 * 1024);
    assert!(bounded.truncated);
    assert!(bounded.bytes.iter().all(|&byte| byte == b'A'));

    // 9. Exact-size read -> truncated == false
    let exact = root.read_file_bounded("hello.txt", 20).unwrap();
    assert_eq!(exact.bytes, b"hello confined world");
    assert_eq!(exact.total_size_bytes, 20);
    assert!(!exact.truncated);

    // 10. Listing root & subdir (bounded)
    let root_entries = root.list_dir_bounded("", 100).unwrap();
    let names: Vec<_> = root_entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert!(names.contains(&"hello.txt"));
    assert!(names.contains(&"sub"));

    // Bounded listing truncates cleanly
    let page = root.list_dir_page_bounded("", 2).unwrap();
    assert_eq!(page.entries.len(), 2);
    assert!(page.truncated);

    // Subdirectory listing
    let sub_entries = root.list_dir_bounded("sub", 10).unwrap();
    let nested = sub_entries.last().unwrap();
    assert_eq!(nested.name, "nested.txt");
    assert_eq!(nested.kind, EntryKind::File);
    assert_eq!(nested.size_bytes, Some(11));

    // 11. Rename immunity: moving workspace dir while ConfinedRoot is open
    let moved_path = tmp.path().join("workspace_moved");
    fs::rename(&root_path, &moved_path).unwrap();
    let after_move = root.read_file_bounded("sub/nested.txt", 64).unwrap();
    assert_eq!(after_move.bytes, b"nested data");
    assert!(!after_move.truncated);
}

fn assert_link_blocked(result: &Result<(), FsSafeError>) {
    assert!(
        matches!(
            result,
            Err(FsSafeError::SymlinkBlocked { .. } | FsSafeError::PathEscape { .. })
        ),
        "expected SymlinkBlocked/PathEscape, got: {result:?}"
    );
}

fn assert_listed_as_link(root: &ConfinedRoot, dir: &str, name: &str) {
    let entries = root.list_dir_bounded(dir, 100).unwrap();
    let entry = entries.iter().find(|entry| entry.name == name).unwrap();
    assert_eq!(entry.kind, EntryKind::Symlink);
    assert_eq!(entry.size_bytes, None);
}

#[test]
fn confined_root_security() {
    run_confined_root_security_suite(ConfinedRoot::open);
}

#[cfg(unix)] // Only Unix has a second system call to open files.
#[test]
fn confined_root_security_with_openat_nofollow_fallback() {
    run_confined_root_security_suite(ConfinedRoot::open_with_fallback);
}

#[test]
fn a_listing_starts_again_every_time() {
    let tmp = TempTestDir::new("relist");
    fs::write(tmp.path().join("a"), b"a").unwrap();
    let root = ConfinedRoot::open(tmp.path()).unwrap();
    assert_eq!(root.list_dir_bounded("", 10).unwrap().len(), 1);
    fs::write(tmp.path().join("b"), b"b").unwrap();
    assert_eq!(root.list_dir_bounded("", 10).unwrap().len(), 2);
}

#[test]
fn a_long_listing_needs_several_calls() {
    let tmp = TempTestDir::new("long-listing");
    let name = |index: usize| format!("{index:04}-{}", "x".repeat(200));
    for index in 0..500 {
        fs::write(tmp.path().join(name(index)), b"12").unwrap();
    }
    let root = ConfinedRoot::open(tmp.path()).unwrap();
    let page = root.list_dir_page_bounded("", 1000).unwrap();
    assert!(!page.truncated);
    assert_eq!(page.entries.len(), 500);
    for (index, entry) in page.entries.iter().enumerate() {
        assert_eq!(entry.name, name(index));
        assert_eq!(entry.size_bytes, Some(2));
    }
}

#[test]
fn a_listing_survives_files_that_disappear_meanwhile() {
    let tmp = TempTestDir::new("vanishing");
    fs::write(tmp.path().join("kept"), b"kept").unwrap();
    let root = ConfinedRoot::open(tmp.path()).unwrap();
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                for index in 0..20 {
                    let path = tmp.path().join(format!("short-lived-{index}"));
                    fs::write(&path, b"x").unwrap();
                    fs::remove_file(&path).unwrap();
                }
            }
        });
        let listings: Vec<_> = (0..500).map(|_| root.list_dir_bounded("", 100)).collect();
        done.store(true, Ordering::Relaxed);
        for listing in listings {
            let entries = listing.unwrap();
            assert!(entries.iter().any(|entry| entry.name == "kept"));
        }
    });
}

// ── 3. Malicious & Legitimate tar.gz Extraction Security Tests ───────────────

#[test]
fn extract_rejects_parent_traversal_before_leaving_artifacts() {
    let tmp = TempTestDir::new("tar-traversal");
    let dest = tmp.path().join("dest");
    fs::create_dir(&dest).unwrap();

    let mut builder = TarGzBuilder::default();
    // Put a valid file FIRST to prove zero artifacts are left when entry 2 fails!
    builder.push_file("harmless.txt", 0o644, b"should never be written");
    builder.push_file("../escape.txt", 0o644, b"pwned");
    let archive = builder.finish_gz();

    let err = extract_tar_gz_confined(&archive, &dest, ExtractLimits::default()).unwrap_err();
    assert!(matches!(err, FsSafeError::PathTraversal { .. }));
    assert_dir_is_empty(&dest);
    assert!(!tmp.path().join("escape.txt").exists());
}

#[test]
fn extract_rejects_absolute_path_before_leaving_artifacts() {
    let tmp = TempTestDir::new("tar-abs");
    let dest = tmp.path().join("dest");
    fs::create_dir(&dest).unwrap();

    let mut builder = TarGzBuilder::default();
    builder.push_file("first.txt", 0o644, b"ok");
    builder.push_file("/etc/passwd", 0o644, b"evil");
    let archive = builder.finish_gz();

    let err = extract_tar_gz_confined(&archive, &dest, ExtractLimits::default()).unwrap_err();
    assert!(matches!(err, FsSafeError::AbsolutePathNotAllowed { .. }));
    assert_dir_is_empty(&dest);
}

#[test]
fn extract_rejects_symlink_entry_before_leaving_artifacts() {
    let tmp = TempTestDir::new("tar-symlink");
    let dest = tmp.path().join("dest");
    fs::create_dir(&dest).unwrap();

    let mut builder = TarGzBuilder::default();
    builder.push_file("first.txt", 0o644, b"ok");
    builder.push_symlink("evil_link", "/etc/hostname");
    let archive = builder.finish_gz();

    let err = extract_tar_gz_confined(&archive, &dest, ExtractLimits::default()).unwrap_err();
    assert!(matches!(
        err,
        FsSafeError::UnsupportedEntryType { ref kind, .. } if kind == "symlink"
    ));
    assert_dir_is_empty(&dest);
}

#[test]
fn extract_rejects_hardlink_and_special_entries_before_leaving_artifacts() {
    for (label, typeflag, expected_kind) in [
        ("hardlink", b'1', "hardlink"),
        ("char_device", b'3', "char_device"),
        ("block_device", b'4', "block_device"),
        ("fifo", b'6', "fifo"),
    ] {
        let tmp = TempTestDir::new(label);
        let dest = tmp.path().join("dest");
        fs::create_dir(&dest).unwrap();

        let mut builder = TarGzBuilder::default();
        builder.push_file("good.txt", 0o644, b"ok");
        if typeflag == b'1' {
            builder.push_hardlink("hl.txt", "good.txt");
        } else {
            builder.push_raw_entry("dev_node", typeflag, 0o600, "", &[]);
        }
        let archive = builder.finish_gz();

        let err = extract_tar_gz_confined(&archive, &dest, ExtractLimits::default()).unwrap_err();
        assert!(
            matches!(err, FsSafeError::UnsupportedEntryType { ref kind, .. } if kind == expected_kind),
            "case {label}: expected UnsupportedEntryType({expected_kind}), got: {err:?}"
        );
        assert_dir_is_empty(&dest);
    }
}

#[test]
fn extract_rejects_case_collision_before_leaving_artifacts() {
    let tmp = TempTestDir::new("tar-case");
    let dest = tmp.path().join("dest");
    fs::create_dir(&dest).unwrap();

    let mut builder = TarGzBuilder::default();
    builder.push_file("Foo", 0o644, b"upper");
    builder.push_file("foo", 0o644, b"lower");
    let archive = builder.finish_gz();

    let err = extract_tar_gz_confined(&archive, &dest, ExtractLimits::default()).unwrap_err();
    assert!(matches!(err, FsSafeError::CaseCollision { .. }));
    assert_dir_is_empty(&dest);

    // Also test parent-directory case collision (`Bin/a` vs `bin/b`)
    let mut builder2 = TarGzBuilder::default();
    builder2.push_file("Bin/a", 0o644, b"1");
    builder2.push_file("bin/b", 0o644, b"2");
    let archive2 = builder2.finish_gz();

    let err2 = extract_tar_gz_confined(&archive2, &dest, ExtractLimits::default()).unwrap_err();
    assert!(matches!(err2, FsSafeError::CaseCollision { .. }));
    assert_dir_is_empty(&dest);
}

#[test]
fn extract_rejects_reserved_metadata_paths_before_leaving_artifacts() {
    let tmp = TempTestDir::new("tar-reserved");
    let dest = tmp.path().join("dest");
    fs::create_dir(&dest).unwrap();

    let mut builder = TarGzBuilder::default();
    builder.push_file("ok.txt", 0o644, b"ok");
    builder.push_file(".oms-meta.json", 0o644, b"{}");
    let archive = builder.finish_gz();

    let err = extract_tar_gz_confined(&archive, &dest, ExtractLimits::default()).unwrap_err();
    assert!(matches!(err, FsSafeError::ReservedMetadataPath { .. }));
    assert_dir_is_empty(&dest);

    let mut builder_git = TarGzBuilder::default();
    builder_git.push_file("sub/.git/config", 0o644, b"[core]");
    let archive_git = builder_git.finish_gz();

    let err_git =
        extract_tar_gz_confined(&archive_git, &dest, ExtractLimits::default()).unwrap_err();
    assert!(matches!(err_git, FsSafeError::ReservedMetadataPath { .. }));
    assert_dir_is_empty(&dest);

    for name in [".oms-other", ".OMS-Other/x", ".oms/x", "sub/.oms-"] {
        let mut builder_oms = TarGzBuilder::default();
        builder_oms.push_file(name, 0o644, b"reserved");
        let archive_oms = builder_oms.finish_gz();

        let err_oms =
            extract_tar_gz_confined(&archive_oms, &dest, ExtractLimits::default()).unwrap_err();
        assert!(
            matches!(err_oms, FsSafeError::ReservedMetadataPath { .. }),
            "{name}: {err_oms:?}"
        );
        assert_dir_is_empty(&dest);
    }

    // Names that only look similar are still accepted.
    let mut builder_ok = TarGzBuilder::default();
    builder_ok.push_file(".omsx", 0o644, b"ok");
    builder_ok.push_file("oms-other", 0o644, b"ok");
    let archive_ok = builder_ok.finish_gz();
    extract_tar_gz_confined(&archive_ok, &dest, ExtractLimits::default()).unwrap();
    assert!(dest.join(".omsx").is_file());
    assert!(dest.join("oms-other").is_file());
}

#[test]
fn extract_rejects_decompression_bomb_and_trailing_zero_bomb_before_leaving_artifacts() {
    let tmp = TempTestDir::new("tar-bomb");
    let dest = tmp.path().join("dest");
    fs::create_dir(&dest).unwrap();

    // 1. Oversized payload bomb: 2 MiB of zeros compresses to ~2 KiB!
    let mut builder = TarGzBuilder::default();
    builder.push_file("decoy.txt", 0o644, b"small");
    let bomb_payload = vec![0u8; 2 * 1024 * 1024];
    builder.push_file("bomb.bin", 0o644, &bomb_payload);
    let bomb_gz = builder.finish_gz();
    assert!(
        bomb_gz.len() < 16 * 1024,
        "sanity check: bomb should compress tightly"
    );

    let tight_limits = ExtractLimits {
        max_entries: 16,
        max_file_bytes: 1024 * 1024 * 10,
        max_total_bytes: 4096,
        ..ExtractLimits::default()
    };
    let err = extract_tar_gz_confined(&bomb_gz, &dest, tight_limits.clone()).unwrap_err();
    assert!(
        matches!(
            err,
            FsSafeError::ArchiveLimitExceeded {
                limit: "max_total_bytes",
                ..
            }
        ),
        "expected max_total_bytes exceeded, got: {err:?}"
    );
    assert_dir_is_empty(&dest);

    // 2. Trailing zero-block gzip bomb: small valid file + 1 MiB of trailing zeros!
    let mut zero_bomb = TarGzBuilder::default();
    zero_bomb.push_file("tiny.txt", 0o644, b"hi");
    let zero_bomb_gz = zero_bomb.finish_gz_with_extra_zero_blocks(2048); // +1 MiB zeros
    let err2 = extract_tar_gz_confined(&zero_bomb_gz, &dest, tight_limits).unwrap_err();
    assert!(
        matches!(
            err2,
            FsSafeError::ArchiveLimitExceeded {
                limit: "max_decompressed_stream_bytes",
                ..
            }
        ),
        "expected max_decompressed_stream_bytes exceeded, got: {err2:?}"
    );
    assert_dir_is_empty(&dest);
}

#[test]
fn extract_rejects_pax_linkpath_smuggling_and_rolls_back_on_preexisting_symlink() {
    let tmp = TempTestDir::new("tar-pax-and-race");
    let dest = tmp.path().join("dest");
    fs::create_dir(&dest).unwrap();

    // PAX linkpath attached to a regular file entry must be rejected.
    let mut builder = TarGzBuilder::default();
    builder.push_pax_records(&[("path", "innocent.txt"), ("linkpath", "/etc/passwd")]);
    builder.push_raw_entry("placeholder", b'0', 0o644, "", b"abc");
    let archive = builder.finish_gz();
    let err = extract_tar_gz_confined(&archive, &dest, ExtractLimits::default()).unwrap_err();
    assert!(matches!(err, FsSafeError::UnsupportedEntryType { .. }));
    assert_dir_is_empty(&dest);

    // Pre-planted symlink inside dest_root must block extraction AND roll back
    // earlier extracted files!
    let outside_dir = tmp.path().join("outside_dir");
    fs::create_dir(&outside_dir).unwrap();
    if !link_dir(&outside_dir, &dest.join("planted")) {
        return;
    }

    let mut builder2 = TarGzBuilder::default();
    builder2.push_file("a_first.txt", 0o644, b"rolled back");
    builder2.push_file("planted/escape.txt", 0o644, b"should not land outside");
    let archive2 = builder2.finish_gz();

    let err2 = extract_tar_gz_confined(&archive2, &dest, ExtractLimits::default()).unwrap_err();
    assert!(
        matches!(
            err2,
            FsSafeError::SymlinkBlocked { .. } | FsSafeError::PathEscape { .. }
        ),
        "expected SymlinkBlocked/PathEscape on planted symlink dir, got: {err2:?}"
    );
    assert!(
        !dest.join("a_first.txt").exists(),
        "a_first.txt must be rolled back"
    );
    assert!(
        !outside_dir.join("escape.txt").exists(),
        "must never write outside root"
    );
}

/// GNU tar and libarchive write a sparse file as a regular entry. Its payload starts with a map of
/// the holes, so it must not be taken for the content of the file.
#[test]
fn extract_rejects_pax_sparse_files_before_leaving_artifacts() {
    let tmp = TempTestDir::new("tar-pax-sparse");
    let dest = tmp.path().join("dest");
    fs::create_dir(&dest).unwrap();

    let mut builder = TarGzBuilder::default();
    builder.push_file("first.txt", 0o644, b"ok");
    builder.push_pax_records(&[
        ("GNU.sparse.major", "1"),
        ("GNU.sparse.minor", "0"),
        ("GNU.sparse.name", "tool"),
        ("GNU.sparse.realsize", "4096"),
    ]);
    builder.push_file("GNUSparseFile.0/tool", 0o755, b"1\n0\n4096\n");
    let err =
        extract_tar_gz_confined(&builder.finish_gz(), &dest, ExtractLimits::default()).unwrap_err();
    assert!(
        matches!(err, FsSafeError::UnsupportedEntryType { ref kind, .. } if kind == "sparse"),
        "{err:?}"
    );
    assert_dir_is_empty(&dest);
}

#[test]
fn extract_legitimate_archive_succeeds_with_restricted_permissions() {
    let ways_to_open: &[OpenRoot] = &[
        ConfinedRoot::open,
        #[cfg(unix)]
        ConfinedRoot::open_with_fallback,
    ];
    for open in ways_to_open {
        let tmp = TempTestDir::new("tar-good");
        let dest = tmp.path().join("staging"); // intentionally does not exist yet

        let long_path = format!("deep/{}/nested_file.txt", "segment_0123456789".repeat(6));
        assert!(long_path.len() > 100);

        let mut builder = TarGzBuilder::default();
        builder.push_dir("bin/", 0o777); // overly permissive tar dir mode -> clamped to 0o700
        builder.push_file("bin/oms-tool-files", 0o755, b"#!/bin/sh\necho ok\n");
        builder.push_file("manifest.toml", 0o666, b"name = \"oms-tool-files\"\n");
        builder.push_pax_file(&long_path, 0o644, b"pax long path content");
        let archive = builder.finish_gz();

        let report = extract_tar_gz_confined_with(&archive, &dest, ExtractLimits::default(), *open)
            .expect("legitimate archive must extract cleanly");

        assert_eq!(report.entries_extracted, 4);
        assert_eq!(report.files_extracted, 3);
        assert_eq!(report.dirs_extracted, 1);
        assert_eq!(
            report.paths,
            vec!["bin", "bin/oms-tool-files", "manifest.toml", &long_path]
        );

        // Verify restricted permissions (strictly zero group/other bits!)
        assert_private(&dest, 0o700);
        assert_private(&dest.join("bin"), 0o700);
        assert_private(&dest.join("bin/oms-tool-files"), 0o700);
        assert_private(&dest.join("manifest.toml"), 0o600);

        // Verify contents via ConfinedRoot
        let root = ConfinedRoot::open(&dest).unwrap();
        let read_back = root.read_file_bounded(&long_path, 1024).unwrap();
        assert_eq!(read_back.bytes, b"pax long path content");
        assert!(!read_back.truncated);
    }
}

#[test]
fn extract_clamps_executables_to_0600_when_executables_disallowed() {
    let tmp = TempTestDir::new("tar-no-exec");
    let dest = tmp.path().join("out");
    fs::create_dir(&dest).unwrap();

    let mut builder = TarGzBuilder::default();
    builder.push_file("script.sh", 0o755, b"echo hi");
    let archive = builder.finish_gz();

    let limits = ExtractLimits {
        allow_executable_files: false,
        ..ExtractLimits::default()
    };
    let report = extract_tar_gz_confined(&archive, &dest, limits).unwrap();
    assert_eq!(report.files_extracted, 1);

    assert_private(&dest.join("script.sh"), 0o600);
}

#[test]
fn extract_rejects_max_entries_and_corrupt_gzip_before_leaving_artifacts() {
    let tmp = TempTestDir::new("tar-entries-and-corrupt");
    let dest = tmp.path().join("dest");
    fs::create_dir(&dest).unwrap();

    // 1. max_entries exceeded
    let mut builder = TarGzBuilder::default();
    builder.push_file("a.txt", 0o644, b"a");
    builder.push_file("b.txt", 0o644, b"b");
    builder.push_file("c.txt", 0o644, b"c");
    let archive = builder.finish_gz();

    let limits = ExtractLimits {
        max_entries: 2,
        ..ExtractLimits::default()
    };
    let err = extract_tar_gz_confined(&archive, &dest, limits).unwrap_err();
    assert!(matches!(
        err,
        FsSafeError::ArchiveLimitExceeded {
            limit: "max_entries",
            max: 2,
            observed: 3
        }
    ));
    assert_dir_is_empty(&dest);

    // 2. Truncated / corrupt gzip CRC32 trailer
    let mut corrupted = archive;
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0xff;
    let err2 = extract_tar_gz_confined(&corrupted, &dest, ExtractLimits::default()).unwrap_err();
    assert!(matches!(err2, FsSafeError::InvalidArchive { .. }));
    assert_dir_is_empty(&dest);
}

#[test]
fn stat_entry_inspects_without_following_symlinks() {
    let tmp = TempTestDir::new("stat-entry");
    fs::create_dir(tmp.path().join("dir")).unwrap();
    fs::write(tmp.path().join("dir/data.txt"), b"12345").unwrap();
    let has_link = link_file(
        &tmp.path().join("dir/data.txt"),
        &tmp.path().join("dir/link"),
    );

    let root = ConfinedRoot::open(tmp.path()).unwrap();

    let file = root.stat_entry("dir/data.txt").unwrap();
    assert_eq!(file.name, "data.txt");
    assert_eq!(file.kind, EntryKind::File);
    assert_eq!(file.size_bytes, Some(5));

    let directory = root.stat_entry("dir").unwrap();
    assert_eq!(directory.name, "dir");
    assert_eq!(directory.kind, EntryKind::Directory);
    assert_eq!(directory.size_bytes, None);

    if has_link {
        let link = root.stat_entry("dir/link").unwrap();
        assert_eq!(link.name, "link");
        assert_eq!(link.kind, EntryKind::Symlink);
        assert_eq!(link.size_bytes, None);
    }

    for rel in ["", "dir", "dir/data.txt"] {
        assert_eq!(
            root.alternate_streams(rel).unwrap(),
            Vec::<String>::new(),
            "{rel}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_kernel_openat2_is_active_and_enforces_exdev_and_eloop() {
    use crate::handle::raw_openat2_probe;

    let tmp = TempTestDir::new("linux-openat2-probe");
    let ws = tmp.path().join("ws");
    fs::create_dir(&ws).unwrap();
    fs::write(ws.join("ok.txt"), b"ok").unwrap();
    fs::write(tmp.path().join("outside.txt"), b"nope").unwrap();
    link_file(Path::new("/etc/hostname"), &ws.join("sym"));

    let root = ConfinedRoot::open(&ws).unwrap();
    // Valid file succeeds directly through SYS_openat2 (proves not ENOSYS).
    assert!(raw_openat2_probe(root.as_dir().as_fd(), "ok.txt").is_ok());
    // Parent escape blocked directly by RESOLVE_BENEATH with EXDEV.
    assert_eq!(
        raw_openat2_probe(root.as_dir().as_fd(), "../outside.txt").unwrap_err(),
        libc::EXDEV
    );
    // Symlink blocked directly by RESOLVE_NO_SYMLINKS with ELOOP.
    assert_eq!(
        raw_openat2_probe(root.as_dir().as_fd(), "sym").unwrap_err(),
        libc::ELOOP
    );
}

#[cfg(unix)] // Needs GNU tar and execute bits.
#[test]
fn extract_real_gnu_tar_posix_and_gnu_longname_archives() {
    use std::{os::unix::fs::PermissionsExt, process::Command};

    let version = Command::new("tar").arg("--version").output();
    if !version.is_ok_and(|output| output.stdout.starts_with(b"tar (GNU tar)")) {
        return;
    }

    let tmp = TempTestDir::new("real-gnu-tar");
    let src = tmp.path().join("src");
    let long_sub = "long_segment_1234567890".repeat(5);
    fs::create_dir_all(src.join("bin")).unwrap();
    fs::create_dir_all(src.join(&long_sub)).unwrap();
    fs::write(src.join("bin/tool"), b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(src.join("bin/tool"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(src.join(&long_sub).join("payload.txt"), b"gnu-tar-interop").unwrap();

    for format in ["posix", "gnu"] {
        let tar_path = tmp.path().join(format!("archive-{format}.tar.gz"));
        let status = Command::new("tar")
            .arg(format!("--format={format}"))
            .arg("-czf")
            .arg(&tar_path)
            .arg("-C")
            .arg(&src)
            .arg("bin")
            .arg(&long_sub)
            .status()
            .expect("run system tar");
        assert!(status.success(), "system tar --format={format} failed");

        let bytes = fs::read(&tar_path).unwrap();
        let dest = tmp.path().join(format!("dest-{format}"));
        let report = extract_tar_gz_confined(&bytes, &dest, ExtractLimits::default())
            .unwrap_or_else(|error| panic!("format={format} extraction failed: {error}"));
        assert_eq!(report.files_extracted, 2);

        let root = ConfinedRoot::open(&dest).unwrap();
        let read = root
            .read_file_bounded(&format!("{long_sub}/payload.txt"), 1024)
            .unwrap();
        assert_eq!(read.bytes, b"gnu-tar-interop");

        assert_private(&dest.join("bin/tool"), 0o700);
        assert_private(&dest.join(&long_sub).join("payload.txt"), 0o600);
    }
}

#[test]
fn extract_rejects_names_that_mean_another_file_on_some_system() {
    let tmp = TempTestDir::new("tar-names");
    let dest = tmp.path().join("dest");
    fs::create_dir(&dest).unwrap();
    for name in [
        "bin/tool:hidden",
        "tool::$DATA",
        "dir::$INDEX_ALLOCATION/x",
        "what?",
        "NUL",
        "lib/com1.dll",
        "CONOUT$",
        "aux .txt",
        "dir./x",
        "tool ",
    ] {
        let mut builder = TarGzBuilder::default();
        builder.push_file("first.txt", 0o644, b"ok");
        builder.push_file(name, 0o644, b"bad");
        let err = extract_tar_gz_confined(&builder.finish_gz(), &dest, ExtractLimits::default())
            .unwrap_err();
        assert!(
            matches!(err, FsSafeError::InvalidPath { .. }),
            "{name}: {err:?}"
        );
        assert_dir_is_empty(&dest);
    }
    for name in [".GIT/config", "GIT~1/config", ".g\u{200c}it/config"] {
        let mut builder = TarGzBuilder::default();
        builder.push_file(name, 0o644, b"bad");
        let err = extract_tar_gz_confined(&builder.finish_gz(), &dest, ExtractLimits::default())
            .unwrap_err();
        assert!(
            matches!(err, FsSafeError::ReservedMetadataPath { .. }),
            "{name}: {err:?}"
        );
    }
    let mut builder = TarGzBuilder::default();
    builder.push_file("Reserved.JSON", 0o644, b"bad");
    let limits = ExtractLimits {
        extra_reserved_names: vec!["reserved.json".to_owned()],
        ..ExtractLimits::default()
    };
    assert!(matches!(
        extract_tar_gz_confined(&builder.finish_gz(), &dest, limits),
        Err(FsSafeError::ReservedMetadataPath { .. })
    ));
    assert_dir_is_empty(&dest);
}

#[test]
fn extract_never_writes_into_an_existing_file() {
    let tmp = TempTestDir::new("tar-exists");
    fs::create_dir(tmp.path().join("lib")).unwrap();
    fs::write(tmp.path().join("lib/keep.txt"), b"old").unwrap();

    let mut builder = TarGzBuilder::default();
    builder.push_file("lib/new.txt", 0o644, b"new");
    builder.push_file("lib/keep.txt", 0o644, b"new");
    let err = extract_tar_gz_confined(&builder.finish_gz(), tmp.path(), ExtractLimits::default())
        .unwrap_err();
    assert!(matches!(err, FsSafeError::AlreadyExists { .. }), "{err:?}");
    assert_eq!(fs::read(tmp.path().join("lib/keep.txt")).unwrap(), b"old");
    assert!(!tmp.path().join("lib/new.txt").exists());
}

// ── 4. Numbers in Headers & Zero-Write Bounded Tar Inspection Tests ──────────

#[test]
fn parse_tar_number_accepts_octal_digits_only() {
    for (field, value) in [
        (b"0000644\0".as_slice(), 0o644),
        (b"000644 \0", 0o644),
        (b"  644 \0x", 0o644),
        (b"\0\0\0", 0),
        (b"77777777777\0", 0o777_7777_7777),
    ] {
        assert_eq!(
            parse_tar_number(field).unwrap(),
            value,
            "{}",
            field.escape_ascii()
        );
    }
    for field in [b"+644\0".as_slice(), b"-1\0", b"648\0", b"6 4\0", b"0x1\0"] {
        assert!(
            matches!(
                parse_tar_number(field),
                Err(FsSafeError::InvalidArchive { .. })
            ),
            "{}",
            field.escape_ascii()
        );
    }
}

#[test]
fn parse_tar_number_rejects_12_byte_base256_overflow_fail_closed() {
    // Exact u64::MAX in 12-byte GNU base-256 encoding MUST succeed.
    let max_u64 = [
        0x80, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];
    assert_eq!(parse_tar_number(&max_u64).unwrap(), u64::MAX);

    // 2^64 (u64::MAX + 1) MUST fail closed with InvalidArchive (not wrap/truncate to 0!).
    let overflow_exact = [
        0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let err = parse_tar_number(&overflow_exact).unwrap_err();
    assert!(
        matches!(err, FsSafeError::InvalidArchive { ref reason } if reason.contains("overflow")),
        "expected base-256 overflow error, got: {err:?}"
    );

    // 2^64 + 5, whose low bits are a small number, MUST fail closed.
    let overflow_smuggle = [
        0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
    ];
    assert!(matches!(
        parse_tar_number(&overflow_smuggle),
        Err(FsSafeError::InvalidArchive { ref reason }) if reason.contains("overflow")
    ));

    // High-bit set in leading byte (2^88) MUST fail closed.
    let high_lead = [
        0x81, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert!(matches!(
        parse_tar_number(&high_lead),
        Err(FsSafeError::InvalidArchive { ref reason }) if reason.contains("overflow")
    ));

    // End-to-end: crafted .tar.gz archive carrying a 12-byte base-256 size = 2^64 + 5
    // with a valid header checksum MUST fail closed in both inspect and extract.
    let mut header = [0u8; TAR_BLOCK_SIZE];
    header[..8].copy_from_slice(b"evil.bin");
    write_octal(&mut header[100..108], 0o644);
    write_octal(&mut header[108..116], 0);
    write_octal(&mut header[116..124], 0);
    header[124..136].copy_from_slice(&overflow_smuggle);
    write_octal(&mut header[136..148], 0);
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    finalize_checksum(&mut header);

    let mut raw_tar = Vec::with_capacity(TAR_BLOCK_SIZE * 4);
    raw_tar.extend_from_slice(&header);
    raw_tar.extend_from_slice(b"hello");
    raw_tar.resize(TAR_BLOCK_SIZE * 4, 0);

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&raw_tar).unwrap();
    let gz = encoder.finish().unwrap();

    let inspect_err =
        inspect_tar_gz_entries_bounded(gz.as_slice(), &ArchiveLimits::default()).unwrap_err();
    assert!(
        matches!(inspect_err, FsSafeError::InvalidArchive { ref reason } if reason.contains("overflow")),
        "expected inspect_tar_gz_entries_bounded overflow error, got: {inspect_err:?}"
    );

    let tmp = TempTestDir::new("tar-base256-overflow");
    let dest = tmp.path().join("dest");
    fs::create_dir(&dest).unwrap();
    let extract_err = extract_tar_gz_confined(&gz, &dest, ExtractLimits::default()).unwrap_err();
    assert!(
        matches!(extract_err, FsSafeError::InvalidArchive { ref reason } if reason.contains("overflow")),
        "expected extract_tar_gz_confined overflow error, got: {extract_err:?}"
    );
    assert_dir_is_empty(&dest);
}

#[test]
fn inspect_tar_gz_entries_bounded_yields_validated_metadata_without_disk_writes() {
    let long_path = format!("deep/{}/asset.txt", "segment_0123456789".repeat(6));
    assert!(long_path.len() > 100);

    let mut builder = TarGzBuilder::default();
    builder.push_dir("bin/", 0o755);
    builder.push_file("bin/tool", 0o755, b"#!/bin/sh\necho ok\n");
    builder.push_pax_file(&long_path, 0o644, b"hello pax");
    let archive = builder.finish_gz();

    let cursor = std::io::Cursor::new(archive);
    let entries = inspect_tar_gz_entries_bounded(cursor, &ArchiveLimits::default())
        .expect("legitimate archive must inspect cleanly");

    assert_eq!(
        entries,
        vec![
            TarEntryMeta {
                raw_path: "bin/".to_owned(),
                normalized_rel_path: "bin".to_owned(),
                size_bytes: 0,
                is_dir: true,
            },
            TarEntryMeta {
                raw_path: "bin/tool".to_owned(),
                normalized_rel_path: "bin/tool".to_owned(),
                size_bytes: 18,
                is_dir: false,
            },
            TarEntryMeta {
                raw_path: long_path.clone(),
                normalized_rel_path: long_path,
                size_bytes: 9,
                is_dir: false,
            },
        ]
    );

    // Empty input must fail closed.
    assert!(matches!(
        inspect_tar_gz_entries_bounded(&[][..], &ArchiveLimits::default()),
        Err(FsSafeError::InvalidArchive { .. })
    ));
}

/// The name of a GNU header ends with a NUL, and that of a directory also has a `/`. Neither counts
/// towards the length of the path.
#[test]
fn a_gnu_name_may_be_as_long_as_the_limit() {
    let inspect = |path: &str, typeflag: u8, end: &str| {
        let mut builder = TarGzBuilder::default();
        builder.push_raw_entry(
            "././@LongLink",
            b'L',
            0o644,
            "",
            format!("{path}{end}").as_bytes(),
        );
        builder.push_raw_entry("cut-off", typeflag, 0o755, "", &[]);
        let limits = ExtractLimits {
            max_path_bytes: 150,
            ..ExtractLimits::default()
        };
        inspect_tar_gz_entries_bounded(builder.finish_gz().as_slice(), &limits)
    };
    for (typeflag, end) in [(b'0', "\0"), (b'5', "/\0")] {
        let longest = "n".repeat(150);
        let entries = inspect(&longest, typeflag, end).unwrap();
        assert_eq!(entries[0].normalized_rel_path, longest);
        assert!(matches!(
            inspect(&"n".repeat(151), typeflag, end),
            Err(FsSafeError::ArchiveLimitExceeded {
                limit: "max_path_bytes",
                ..
            })
        ));
    }
}

#[test]
fn inspect_tar_gz_entries_bounded_rejects_bombs_and_huge_pax_headers_before_oom() {
    let tight_limits = ArchiveLimits {
        max_entries: 16,
        max_file_bytes: 1024 * 1024 * 10,
        max_total_bytes: 4096,
        ..ArchiveLimits::default()
    };

    // 1. Oversized payload decompression bomb (2 MiB zeros compressing to ~2 KiB)
    let mut bomb_builder = TarGzBuilder::default();
    bomb_builder.push_file("bomb.bin", 0o644, &vec![0u8; 2 * 1024 * 1024]);
    let bomb_gz = bomb_builder.finish_gz();
    let bomb_err = inspect_tar_gz_entries_bounded(bomb_gz.as_slice(), &tight_limits).unwrap_err();
    assert!(
        matches!(
            bomb_err,
            FsSafeError::ArchiveLimitExceeded {
                limit: "max_total_bytes",
                ..
            }
        ),
        "expected max_total_bytes exceeded, got: {bomb_err:?}"
    );

    // 2. Trailing zero-block gzip bomb (+1 MiB trailing zero blocks)
    let mut zero_builder = TarGzBuilder::default();
    zero_builder.push_file("tiny.txt", 0o644, b"ok");
    let zero_gz = zero_builder.finish_gz_with_extra_zero_blocks(2048);
    let zero_err = inspect_tar_gz_entries_bounded(zero_gz.as_slice(), &tight_limits).unwrap_err();
    assert!(
        matches!(
            zero_err,
            FsSafeError::ArchiveLimitExceeded {
                limit: "max_decompressed_stream_bytes",
                ..
            }
        ),
        "expected max_decompressed_stream_bytes exceeded, got: {zero_err:?}"
    );

    // 3. Huge PAX 'x' header declaring 100 MiB (rejected before any heap allocation / OOM!)
    for (typeflag, expected_limit) in [
        (b'x', "pax_header_bytes"),
        (b'g', "pax_global_header_bytes"),
    ] {
        let mut header = [0u8; TAR_BLOCK_SIZE];
        header[..10].copy_from_slice(b"PaxHeader0");
        write_octal(&mut header[100..108], 0o644);
        write_octal(&mut header[108..116], 0);
        write_octal(&mut header[116..124], 0);
        // Declare 100 MiB PAX header size without even supplying 100 MiB of payload.
        write_octal(&mut header[124..136], 100 * 1024 * 1024);
        write_octal(&mut header[136..148], 0);
        header[156] = typeflag;
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        finalize_checksum(&mut header);

        let mut raw_tar = Vec::with_capacity(TAR_BLOCK_SIZE * 3);
        raw_tar.extend_from_slice(&header);
        raw_tar.resize(TAR_BLOCK_SIZE * 3, 0);

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&raw_tar).unwrap();
        let pax_bomb_gz = encoder.finish().unwrap();

        let pax_err =
            inspect_tar_gz_entries_bounded(pax_bomb_gz.as_slice(), &ArchiveLimits::default())
                .unwrap_err();
        assert!(
            matches!(
                pax_err,
                FsSafeError::ArchiveLimitExceeded {
                    limit,
                    max: 65_536,
                    observed: 104_857_600,
                } if limit == expected_limit
            ),
            "expected {expected_limit} exceeded, got: {pax_err:?}"
        );
    }

    // 4. Symlink / traversal rejected fail-closed by inspect helper
    let mut evil = TarGzBuilder::default();
    evil.push_symlink("escape", "/etc/passwd");
    let evil_gz = evil.finish_gz();
    assert!(matches!(
        inspect_tar_gz_entries_bounded(evil_gz.as_slice(), &ArchiveLimits::default()),
        Err(FsSafeError::UnsupportedEntryType { ref kind, .. }) if kind == "symlink"
    ));
}

#[test]
fn confined_write_rename_remove_atomic_and_blocks_reserved() {
    let modes: &[bool] = if cfg!(unix) { &[false, true] } else { &[false] };
    for &use_fallback in modes {
        let tmp = TempTestDir::new("confined-write-ops");
        let work = tmp.path().join("work");
        fs::create_dir(&work).unwrap();

        #[cfg(unix)]
        let root = if use_fallback {
            ConfinedRoot::open_with_fallback(&work).unwrap()
        } else {
            ConfinedRoot::open(&work).unwrap()
        };
        #[cfg(not(unix))]
        let root = {
            let _ = use_fallback;
            ConfinedRoot::open(&work).unwrap()
        };

        // 1. Atomic write with create_parents + exclusive create check + overwrite
        root.write_file_atomic("nested/dir/hello.sh", b"#!/bin/sh\necho v1\n", true, false)
            .expect("initial create must succeed");

        #[cfg(unix)]
        fs::set_permissions(
            work.join("nested/dir/hello.sh"),
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();

        let err = root
            .write_file_atomic("nested/dir/hello.sh", b"nope", false, false)
            .unwrap_err();
        assert!(matches!(err, FsSafeError::AlreadyExists { .. }));

        root.write_file_atomic("nested/dir/hello.sh", b"#!/bin/sh\necho v2\n", false, true)
            .expect("atomic overwrite must succeed");
        let read_back = root.read_file_bounded("nested/dir/hello.sh", 1024).unwrap();
        assert_eq!(read_back.bytes, b"#!/bin/sh\necho v2\n");

        #[cfg(unix)]
        {
            let mode = fs::symlink_metadata(work.join("nested/dir/hello.sh"))
                .unwrap()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o755);
        }

        // No leftover temporary files
        let dir_entries: Vec<String> = fs::read_dir(work.join("nested/dir"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(dir_entries, vec!["hello.sh".to_owned()]);

        // 2. Unix symlink targets and symlink parent dirs are blocked on write/rename/remove
        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside");
            fs::create_dir(&outside).unwrap();
            fs::write(outside.join("secret.txt"), b"top-secret").unwrap();
            std::os::unix::fs::symlink(outside.join("secret.txt"), work.join("link_file")).unwrap();
            std::os::unix::fs::symlink(&outside, work.join("link_dir")).unwrap();

            assert!(matches!(
                root.write_file_atomic("link_file", b"pwn", false, true),
                Err(FsSafeError::SymlinkBlocked { .. })
            ));
            assert!(matches!(
                root.write_file_atomic("link_dir/escape.txt", b"pwn", true, true),
                Err(FsSafeError::SymlinkBlocked { .. })
            ));
            assert!(matches!(
                root.remove_file("link_file"),
                Err(FsSafeError::SymlinkBlocked { .. })
            ));
            assert!(matches!(
                root.rename_file("nested/dir/hello.sh", "link_file", false, true),
                Err(FsSafeError::SymlinkBlocked { .. })
            ));
            assert!(matches!(
                root.rename_file("link_file", "stolen.txt", false, true),
                Err(FsSafeError::SymlinkBlocked { .. })
            ));
            assert_eq!(fs::read(outside.join("secret.txt")).unwrap(), b"top-secret");
        }

        // 3. Reserved metadata paths (.git, .oms, .oms-*) are blocked; .gitignore works
        assert!(matches!(
            root.write_file_atomic(".git/hooks/pre-commit", b"#!/bin/sh", true, true),
            Err(FsSafeError::ReservedMetadataPath { .. })
        ));
        assert!(matches!(
            root.write_file_atomic(".oms-grants.sqlite", b"bad", false, true),
            Err(FsSafeError::ReservedMetadataPath { .. })
        ));
        root.write_file_atomic(".gitignore", b"target/\n", false, true)
            .expect(".gitignore must be writable");

        // 4. Atomic rename with noreplace + remove
        root.write_file_atomic("other.txt", b"existing", false, false)
            .unwrap();
        assert!(matches!(
            root.rename_file("nested/dir/hello.sh", "other.txt", false, false),
            Err(FsSafeError::AlreadyExists { .. })
        ));
        root.rename_file("nested/dir/hello.sh", "moved/script.sh", true, false)
            .expect("rename with create_parents must succeed");
        assert!(matches!(
            root.read_file_bounded("nested/dir/hello.sh", 64),
            Err(FsSafeError::NotFound { .. })
        ));
        assert_eq!(
            root.read_file_bounded("moved/script.sh", 64).unwrap().bytes,
            b"#!/bin/sh\necho v2\n"
        );

        assert!(matches!(
            root.remove_file("moved"),
            Err(FsSafeError::NotARegularFile { .. })
        ));
        root.remove_file("moved/script.sh")
            .expect("remove_file on regular file must succeed");
        assert!(matches!(
            root.read_file_bounded("moved/script.sh", 64),
            Err(FsSafeError::NotFound { .. })
        ));
    }
}

/// Windows refuses to rename with a structure that is only as long as such a name needs.
#[test]
fn a_name_of_one_letter_can_be_written_and_renamed() {
    let tmp = TempTestDir::new("one-letter");
    let root = ConfinedRoot::open(tmp.path()).unwrap();
    root.write_file_atomic("a", b"first", false, false).unwrap();
    root.write_file_atomic("a", b"second", false, true).unwrap();
    root.rename_file("a", "b", false, false).unwrap();
    assert_eq!(root.read_file_bounded("b", 10).unwrap().bytes, b"second");
    assert!(matches!(
        root.write_file_atomic("b", b"third", false, false),
        Err(FsSafeError::AlreadyExists { .. })
    ));
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1);
}
