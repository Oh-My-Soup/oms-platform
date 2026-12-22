//! Pass 2: extraction of a validated archive below an open root, with rollback on failure.

use std::{
    fs::File,
    io::Write,
    os::fd::{AsFd, OwnedFd},
    path::Path,
};

use super::{
    limits::{BoundedGzipStream, ExtractLimits, remap_stream_bomb},
    validate::{ValidatedEntry, validate_archive_pass},
};
use crate::{
    error::FsSafeError,
    openat2::{
        OpenStrategy, create_root_dir_strict, fchmod_fd, fstat_fd, mkdir_component_confined,
        open_component_confined, remove_empty_dir_strict, unlink_component_confined,
    },
    root::{ConfinedRoot, EntryKind},
    tar_archive::{StrictTarReader, TarEntryKind},
};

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
