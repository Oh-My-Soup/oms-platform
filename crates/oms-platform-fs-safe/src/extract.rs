use std::{
    fs::File,
    io::{self, Read, Write},
    os::fd::{AsFd, OwnedFd},
    path::Path,
};

use flate2::read::GzDecoder;

use crate::{
    error::FsSafeError,
    openat2::{
        OpenStrategy, create_root_dir_strict, fchmod_fd, fstat_fd, mkdir_component_confined,
        open_component_confined, remove_empty_dir_strict, unlink_component_confined,
    },
    path::{CaseCollisionTracker, is_reserved_metadata_component, validate_relative_path},
    root::{ConfinedRoot, EntryKind},
    tar_archive::{StrictTarReader, TarEntryHeader, TarEntryKind},
};

/// Resource and policy limits enforced by [`extract_tar_gz_confined`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractLimits {
    /// Maximum number of tar entries (files + directories).
    pub max_entries: usize,
    /// Maximum uncompressed payload size for any single regular file.
    pub max_file_bytes: u64,
    /// Maximum cumulative uncompressed file payload bytes across the archive.
    pub max_total_bytes: u64,
    /// Maximum directory depth permitted for extracted paths.
    pub max_path_depth: usize,
    /// Maximum UTF-8 byte length permitted for any extracted relative path.
    pub max_path_bytes: usize,
    /// Whether regular files carrying any execute bit (`0o111`) in the tar
    /// header receive mode `0o700` (otherwise all files receive `0o600`).
    /// Group and other permission bits are ALWAYS zero (`& 0o077 == 0`).
    pub allow_executable_files: bool,
    /// Additional host-reserved filenames to reject case-insensitively on top of
    /// the names matched by [`is_reserved_metadata_component`].
    pub extra_reserved_names: Vec<String>,
}

impl Default for ExtractLimits {
    fn default() -> Self {
        Self {
            max_entries: 4096,
            max_file_bytes: 32 * 1024 * 1024,
            max_total_bytes: 128 * 1024 * 1024,
            max_path_depth: 32,
            max_path_bytes: 1024,
            allow_executable_files: true,
            extra_reserved_names: Vec::new(),
        }
    }
}

impl ExtractLimits {
    /// Hard streaming ceiling for total decompressed gzip bytes (covering tar
    /// headers, 512-byte padding, and EOF zero blocks) to defeat zero-block and
    /// header decompression bombs before full parsing.
    fn max_decompressed_stream_bytes(&self) -> u64 {
        let header_overhead = (self.max_entries as u64)
            .saturating_mul(2048)
            .saturating_add(65_536);
        self.max_total_bytes.saturating_add(header_overhead)
    }
}

/// Alias for [`ExtractLimits`] used by zero-write archive inspection helpers.
pub type ArchiveLimits = ExtractLimits;

/// Validated metadata for a single `.tar.gz` archive entry returned by
/// [`inspect_tar_gz_entries_bounded`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarEntryMeta {
    /// Raw entry path declared by the tar / PAX / GNU `LongName` header.
    pub raw_path: String,
    /// Strictly validated canonical relative path (`/`-separated, no trailing `/`).
    pub normalized_rel_path: String,
    /// Uncompressed payload size in bytes (`0` for directories).
    pub size_bytes: u64,
    /// `true` for directory entries (`typeflag == b'5'`), `false` for regular files.
    pub is_dir: bool,
}

/// Summary of a completed confined archive extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractReport {
    /// Total tar entries extracted (`files_extracted + dirs_extracted`).
    pub entries_extracted: usize,
    /// Number of regular files extracted.
    pub files_extracted: usize,
    /// Number of explicit directory entries in the archive.
    pub dirs_extracted: usize,
    /// Total regular-file payload bytes written.
    pub total_bytes_extracted: u64,
    /// Normalized relative paths extracted (in archive order).
    pub paths: Vec<String>,
}

/// Streaming wrapper around `Take<GzDecoder<R>>` that enforces a hard cap on
/// decompressed stream bytes and flags when a bomb attempts to exceed the cap.
struct BoundedGzipStream<R: Read> {
    inner: io::Take<GzDecoder<R>>,
    max_stream_bytes: u64,
    bytes_read: u64,
}

impl<R: Read> BoundedGzipStream<R> {
    fn new(reader: R, max_stream_bytes: u64) -> Self {
        // Allow reading up to `max_stream_bytes + 1` via `Take` so we can
        // distinguish an exact-size stream from an overflow bomb cleanly.
        let take_limit = max_stream_bytes.saturating_add(1);
        Self {
            inner: GzDecoder::new(reader).take(take_limit),
            max_stream_bytes,
            bytes_read: 0,
        }
    }
}

impl<R: Read> Read for BoundedGzipStream<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read = self.bytes_read.saturating_add(n as u64);
        if self.bytes_read > self.max_stream_bytes {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                format!(
                    "decompressed gzip stream exceeded hard ceiling of {} bytes",
                    self.max_stream_bytes
                ),
            ));
        }
        Ok(n)
    }
}

#[derive(Debug)]
struct ValidatedEntry {
    raw_path: String,
    components: Vec<String>,
    canonical_path: String,
    kind: TarEntryKind,
    size: u64,
    mode: u32,
}

/// Streams and validates a `.tar.gz` archive from `reader` WITHOUT extracting
/// anything to disk.
///
/// Uses the same bounded gzip stream (`BoundedGzipStream`) and strict POSIX
/// USTAR / PAX / GNU `LongName` parser (`StrictTarReader`, including its 64 KiB
/// PAX cap) as [`extract_tar_gz_confined`], enforcing decompression ceilings,
/// entry type allowlisting, lexical path containment, reserved metadata name
/// blocking, case-collision detection, and entry/file/total size limits before
/// returning each entry's [`TarEntryMeta`].
pub fn inspect_tar_gz_entries_bounded<R: Read>(
    mut reader: R,
    limits: &ArchiveLimits,
) -> Result<Vec<TarEntryMeta>, FsSafeError> {
    let mut first = [0u8; 1];
    let n = loop {
        match reader.read(&mut first) {
            Ok(n) => break n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => {
                return Err(FsSafeError::InvalidArchive {
                    reason: format!("gzip/tar stream error: {error}"),
                });
            }
        }
    };
    if n == 0 {
        return Err(FsSafeError::InvalidArchive {
            reason: "empty tar.gz input".to_owned(),
        });
    }

    let validated = validate_archive_pass(first.as_slice().chain(reader), limits)?;
    Ok(validated
        .into_iter()
        .map(|entry| TarEntryMeta {
            raw_path: entry.raw_path,
            normalized_rel_path: entry.canonical_path,
            size_bytes: entry.size,
            is_dir: entry.kind == TarEntryKind::Directory,
        })
        .collect())
}

/// Extracts a `.tar.gz` archive strictly beneath `dest_root` with two-phase
/// validation, streaming decompression bomb protection, lexical + case-collision
/// enforcement, and directory-FD `openat2(2)` confinement.
///
/// ### Security Guarantees
/// 1. **Zero Artifacts on Validation Failure**: Pass 1 streams and validates the
///    entire `.tar.gz` archive (including gzip CRC32 trailer, entry types,
///    lexical paths, reserved metadata names, case-insensitive duplicates,
///    file/dir conflicts, entry count, per-file size, cumulative payload size,
///    and hard stream decompression ceiling) BEFORE performing any filesystem
///    writes.
/// 2. **Confined Directory-FD Writes + Rollback**: Pass 2 opens `dest_root` via
///    [`ConfinedRoot`] (rejecting symlinks), creates intermediate directories
///    with mode `0o700`, and creates files with `O_CREAT | O_EXCL | O_NOFOLLOW`
///    via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`
///    with restricted permissions (`0o600` non-executable, `0o700` executable if
///    permitted). If any OS error occurs mid-extraction, every file and directory
///    created by this call is rolled back via directory-FD `unlinkat`.
pub fn extract_tar_gz_confined(
    tar_gz_bytes: &[u8],
    dest_root: &Path,
    limits: ExtractLimits,
) -> Result<ExtractReport, FsSafeError> {
    extract_tar_gz_confined_with_strategy(tar_gz_bytes, dest_root, limits, OpenStrategy::Auto)
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "mirrors the by-value signature of the public extract_tar_gz_confined"
)]
pub(crate) fn extract_tar_gz_confined_with_strategy(
    tar_gz_bytes: &[u8],
    dest_root: &Path,
    limits: ExtractLimits,
    strategy: OpenStrategy,
) -> Result<ExtractReport, FsSafeError> {
    if tar_gz_bytes.is_empty() {
        return Err(FsSafeError::InvalidArchive {
            reason: "empty tar.gz input".to_owned(),
        });
    }

    // ── Pass 1: Zero-write streaming validation ───────────────────────────────
    let validated = validate_archive_pass(tar_gz_bytes, &limits)?;

    // ── Pass 2: Confined directory-FD extraction with rollback ────────────────
    let mut created_root = false;
    let root = match open_root_with_strategy(dest_root, strategy) {
        Ok(root) => root,
        Err(FsSafeError::NotFound { .. }) => {
            create_root_dir_strict(dest_root, 0o700)?;
            created_root = true;
            let opened = match open_root_with_strategy(dest_root, strategy) {
                Ok(reopened) => reopened,
                Err(err) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort cleanup; the open error is returned"
                    )]
                    let _ = remove_empty_dir_strict(dest_root);
                    return Err(err);
                }
            };
            if let Err(err) = fchmod_fd(opened.root_fd(), 0o700, &dest_root.display().to_string()) {
                drop(opened);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup; the fchmod error is returned"
                )]
                let _ = remove_empty_dir_strict(dest_root);
                return Err(err);
            }
            opened
        }
        Err(err) => return Err(err),
    };

    let mut rollback = RollbackLog::default();
    match extract_pass(tar_gz_bytes, &root, &limits, &validated, &mut rollback) {
        Ok(report) => Ok(report),
        Err(err) => {
            rollback.undo(&root);
            drop(root);
            if created_root {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort rollback; the extraction error is returned"
                )]
                let _ = remove_empty_dir_strict(dest_root);
            }
            Err(err)
        }
    }
}

fn open_root_with_strategy(
    dest_root: &Path,
    strategy: OpenStrategy,
) -> Result<ConfinedRoot, FsSafeError> {
    match strategy {
        OpenStrategy::Auto => ConfinedRoot::open(dest_root),
        #[cfg(test)]
        OpenStrategy::ForceOpenatFallback => ConfinedRoot::open_with_fallback(dest_root),
    }
}

fn validate_archive_pass<R: Read>(
    reader: R,
    limits: &ExtractLimits,
) -> Result<Vec<ValidatedEntry>, FsSafeError> {
    let max_stream_bytes = limits.max_decompressed_stream_bytes();
    let stream = BoundedGzipStream::new(reader, max_stream_bytes);
    let mut reader = StrictTarReader::new(stream, limits.max_path_bytes);

    let mut tracker = CaseCollisionTracker::new();
    let mut entries = Vec::new();
    let mut total_payload_bytes: u64 = 0;

    let extra_reserved_lower: Vec<String> = limits
        .extra_reserved_names
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();

    loop {
        let header = match reader.next_header() {
            Ok(Some(next)) => next,
            Ok(None) => break,
            Err(err) => return Err(remap_stream_bomb(err, max_stream_bytes)),
        };

        let next_count = entries.len().saturating_add(1);
        if next_count > limits.max_entries {
            return Err(FsSafeError::ArchiveLimitExceeded {
                limit: "max_entries",
                max: limits.max_entries as u64,
                observed: next_count as u64,
            });
        }

        let validated = validate_entry_header(header, limits, &extra_reserved_lower, &mut tracker)?;

        if validated.kind == TarEntryKind::File {
            if validated.size > limits.max_file_bytes {
                return Err(FsSafeError::ArchiveLimitExceeded {
                    limit: "max_file_bytes",
                    max: limits.max_file_bytes,
                    observed: validated.size,
                });
            }
            let next_total = total_payload_bytes.checked_add(validated.size).ok_or(
                FsSafeError::ArchiveLimitExceeded {
                    limit: "max_total_bytes",
                    max: limits.max_total_bytes,
                    observed: u64::MAX,
                },
            )?;
            if next_total > limits.max_total_bytes {
                return Err(FsSafeError::ArchiveLimitExceeded {
                    limit: "max_total_bytes",
                    max: limits.max_total_bytes,
                    observed: next_total,
                });
            }
            total_payload_bytes = next_total;

            // Stream-verify the payload without retaining it in memory.
            let mut streamed: u64 = 0;
            reader
                .copy_current_payload(validated.size, |chunk| {
                    streamed = streamed.saturating_add(chunk.len() as u64);
                    if streamed > limits.max_file_bytes {
                        return Err(FsSafeError::ArchiveLimitExceeded {
                            limit: "max_file_bytes",
                            max: limits.max_file_bytes,
                            observed: streamed,
                        });
                    }
                    Ok(())
                })
                .map_err(|err| remap_stream_bomb(err, max_stream_bytes))?;
        }

        entries.push(validated);
    }

    // Drain EOF blocks + verify gzip CRC32 trailer and catch trailing zero-bombs.
    reader
        .drain_to_eof()
        .map_err(|err| remap_stream_bomb(err, max_stream_bytes))?;

    Ok(entries)
}

fn validate_entry_header(
    header: TarEntryHeader,
    limits: &ExtractLimits,
    extra_reserved_lower: &[String],
    tracker: &mut CaseCollisionTracker,
) -> Result<ValidatedEntry, FsSafeError> {
    // Tar directory entries conventionally carry a single trailing '/'. Strip at
    // most ONE trailing '/' for Directory entries only, so "/", "./", and
    // "dir//" still fail strict lexical validation.
    let normalized_raw = match header.kind {
        TarEntryKind::Directory => header
            .raw_path
            .strip_suffix('/')
            .unwrap_or(&header.raw_path),
        TarEntryKind::File => &header.raw_path,
    };

    if normalized_raw.len() > limits.max_path_bytes {
        return Err(FsSafeError::ArchiveLimitExceeded {
            limit: "max_path_bytes",
            max: limits.max_path_bytes as u64,
            observed: normalized_raw.len() as u64,
        });
    }

    let components = validate_relative_path(normalized_raw)?;
    if components.len() > limits.max_path_depth {
        return Err(FsSafeError::ArchiveLimitExceeded {
            limit: "max_path_depth",
            max: limits.max_path_depth as u64,
            observed: components.len() as u64,
        });
    }

    for comp in &components {
        let lower = comp.to_ascii_lowercase();
        if is_reserved_metadata_component(comp)
            || extra_reserved_lower
                .iter()
                .any(|reserved| reserved == &lower)
        {
            return Err(FsSafeError::ReservedMetadataPath {
                path: components.join("/"),
            });
        }
    }

    match header.kind {
        TarEntryKind::File => tracker.insert_file(&components)?,
        TarEntryKind::Directory => tracker.insert_dir(&components)?,
    }

    let canonical_path = components.join("/");
    Ok(ValidatedEntry {
        raw_path: header.raw_path,
        components,
        canonical_path,
        kind: header.kind,
        size: header.size,
        mode: header.mode,
    })
}

fn extract_pass(
    tar_gz_bytes: &[u8],
    root: &ConfinedRoot,
    limits: &ExtractLimits,
    validated: &[ValidatedEntry],
    rollback: &mut RollbackLog,
) -> Result<ExtractReport, FsSafeError> {
    let max_stream_bytes = limits.max_decompressed_stream_bytes();
    let stream = BoundedGzipStream::new(tar_gz_bytes, max_stream_bytes);
    let mut reader = StrictTarReader::new(stream, limits.max_path_bytes);

    let mut files_extracted = 0usize;
    let mut dirs_extracted = 0usize;
    let mut total_bytes_extracted = 0u64;
    let mut paths = Vec::with_capacity(validated.len());

    for expected in validated {
        let header = reader
            .next_header()
            .map_err(|err| remap_stream_bomb(err, max_stream_bytes))?
            .ok_or_else(|| FsSafeError::InvalidArchive {
                reason: "archive stream ended prematurely during extraction pass".to_owned(),
            })?;
        if header.kind != expected.kind || header.size != expected.size {
            return Err(FsSafeError::InvalidArchive {
                reason: "non-deterministic archive stream between validation and extraction passes"
                    .to_owned(),
            });
        }

        match expected.kind {
            TarEntryKind::Directory => {
                let _dir_fd = ensure_dir_chain_confined(root, &expected.components, rollback)?;
                dirs_extracted += 1;
            }
            TarEntryKind::File => {
                let (leaf, parents) =
                    expected
                        .components
                        .split_last()
                        .ok_or_else(|| FsSafeError::InvalidPath {
                            path: expected.canonical_path.clone(),
                            reason: "path components must not be empty".to_owned(),
                        })?;
                let parent_fd = if parents.is_empty() {
                    None
                } else {
                    Some(ensure_dir_chain_confined(root, parents, rollback)?)
                };
                let parent_ref = parent_fd
                    .as_ref()
                    .map_or_else(|| root.root_fd(), AsFd::as_fd);

                let mode: libc::mode_t =
                    if limits.allow_executable_files && (expected.mode & 0o111) != 0 {
                        0o700
                    } else {
                        0o600
                    };

                // Atomic O_CREAT | O_EXCL | O_NOFOLLOW via openat2(RESOLVE_BENEATH |
                // RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS): never follows symlinks
                // and never overwrites an existing file.
                let file_fd = open_component_confined(
                    parent_ref,
                    leaf,
                    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                    mode,
                    &expected.canonical_path,
                    root.strategy(),
                )?;
                rollback.record_file(expected.components.clone());

                // Enforce exact restricted permissions independent of process umask.
                fchmod_fd(file_fd.as_fd(), mode, &expected.canonical_path)?;

                let mut file = File::from(file_fd);
                reader
                    .copy_current_payload(expected.size, |chunk| {
                        file.write_all(chunk).map_err(|source| FsSafeError::Io {
                            context: format!("write '{}'", expected.canonical_path),
                            source,
                        })
                    })
                    .map_err(|err| remap_stream_bomb(err, max_stream_bytes))?;

                files_extracted += 1;
                total_bytes_extracted = total_bytes_extracted.saturating_add(expected.size);
            }
        }

        paths.push(expected.canonical_path.clone());
    }

    reader
        .drain_to_eof()
        .map_err(|err| remap_stream_bomb(err, max_stream_bytes))?;

    Ok(ExtractReport {
        entries_extracted: files_extracted + dirs_extracted,
        files_extracted,
        dirs_extracted,
        total_bytes_extracted,
        paths,
    })
}

/// Ensures every directory component in `components` exists beneath `root`,
/// opening each component strictly via `openat2(RESOLVE_BENEATH |
/// RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` and enforcing mode `0o700` on
/// newly created directories.
fn ensure_dir_chain_confined(
    root: &ConfinedRoot,
    components: &[String],
    rollback: &mut RollbackLog,
) -> Result<OwnedFd, FsSafeError> {
    let mut current: Option<OwnedFd> = None;
    let mut prefix = Vec::with_capacity(components.len());

    for comp in components {
        prefix.push(comp.clone());
        let label = prefix.join("/");
        let parent_ref = current.as_ref().map_or_else(|| root.root_fd(), AsFd::as_fd);

        let opened = match open_component_confined(
            parent_ref,
            comp,
            libc::O_RDONLY | libc::O_DIRECTORY,
            0,
            &label,
            root.strategy(),
        ) {
            Ok(fd) => fd,
            Err(FsSafeError::NotFound { .. }) => {
                mkdir_component_confined(parent_ref, comp, 0o700, &label)?;
                rollback.record_dir(prefix.clone());
                let fd = open_component_confined(
                    parent_ref,
                    comp,
                    libc::O_RDONLY | libc::O_DIRECTORY,
                    0,
                    &label,
                    root.strategy(),
                )?;
                fchmod_fd(fd.as_fd(), 0o700, &label)?;
                fd
            }
            Err(err) => return Err(err),
        };

        let stat = fstat_fd(opened.as_fd(), &label)?;
        if stat.kind != EntryKind::Directory {
            return Err(FsSafeError::NotADirectory { path: label });
        }
        current = Some(opened);
    }

    current.ok_or_else(|| FsSafeError::InvalidPath {
        path: String::new(),
        reason: "path components must not be empty".to_owned(),
    })
}

fn remap_stream_bomb(err: FsSafeError, max_stream_bytes: u64) -> FsSafeError {
    match err {
        FsSafeError::InvalidArchive { ref reason }
            if reason.contains("decompressed gzip stream exceeded hard ceiling") =>
        {
            FsSafeError::ArchiveLimitExceeded {
                limit: "max_decompressed_stream_bytes",
                max: max_stream_bytes,
                observed: max_stream_bytes.saturating_add(1),
            }
        }
        other => other,
    }
}

#[derive(Default)]
struct RollbackLog {
    /// `(components, is_dir)` in creation order; undone in reverse order.
    created: Vec<(Vec<String>, bool)>,
}

impl RollbackLog {
    fn record_file(&mut self, components: Vec<String>) {
        self.created.push((components, false));
    }

    fn record_dir(&mut self, components: Vec<String>) {
        self.created.push((components, true));
    }

    fn undo(&self, root: &ConfinedRoot) {
        for (components, is_dir) in self.created.iter().rev() {
            let Some((leaf, parents)) = components.split_last() else {
                continue;
            };
            let mut current: Option<OwnedFd> = None;
            let mut ok = true;
            for comp in parents {
                let parent_ref = current.as_ref().map_or_else(|| root.root_fd(), AsFd::as_fd);
                if let Ok(fd) = open_component_confined(
                    parent_ref,
                    comp,
                    libc::O_RDONLY | libc::O_DIRECTORY,
                    0,
                    comp,
                    root.strategy(),
                ) {
                    current = Some(fd);
                } else {
                    ok = false;
                    break;
                }
            }
            if ok {
                let parent_ref = current.as_ref().map_or_else(|| root.root_fd(), AsFd::as_fd);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort rollback; remaining entries are still undone and the caller returns the extraction error"
                )]
                let _ = unlink_component_confined(parent_ref, leaf, *is_dir);
            }
        }
    }
}
