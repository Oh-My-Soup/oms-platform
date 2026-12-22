//! Pass 2: extraction of a validated archive below an open root, with rollback on failure.

use std::{io::Write, path::Path};

use super::{
    limits::{BoundedGzipStream, ExtractLimits, remap_stream_bomb},
    validate::{ValidatedEntry, validate_archive_pass},
};
use crate::{
    error::FsSafeError,
    handle::DirHandle,
    root::ConfinedRoot,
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
/// enforcement, and confinement below the opened `dest_root`.
///
/// ### Security Guarantees
/// 1. **Zero Artifacts on Validation Failure**: Pass 1 streams and validates the
///    entire `.tar.gz` archive (including gzip CRC32 trailer, entry types,
///    lexical paths, reserved metadata names, case-insensitive duplicates,
///    file/dir conflicts, entry count, per-file size, cumulative payload size,
///    and hard stream decompression ceiling) BEFORE performing any filesystem
///    writes.
/// 2. **Confined writes with rollback**: Pass 2 opens `dest_root` as a
///    [`ConfinedRoot`] (rejecting links), creates every file and directory by name
///    relative to its open parent directory, never follows a link and never opens an
///    existing file. New files and directories belong to the current user only: modes
///    `0o700` and `0o600` on Unix (`0o700` for executable files if permitted), an
///    owner-only access list on Windows. If any OS error occurs mid-extraction, every
///    file and directory created by this call is removed again.
pub fn extract_tar_gz_confined(
    tar_gz_bytes: &[u8],
    dest_root: &Path,
    limits: ExtractLimits,
) -> Result<ExtractReport, FsSafeError> {
    extract_tar_gz_confined_with(tar_gz_bytes, dest_root, limits, ConfinedRoot::open)
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "mirrors the by-value signature of the public extract_tar_gz_confined"
)]
/// `open_root` opens `dest_root`; tests use it to choose the system call.
pub(crate) fn extract_tar_gz_confined_with(
    tar_gz_bytes: &[u8],
    dest_root: &Path,
    limits: ExtractLimits,
    open_root: fn(&Path) -> Result<ConfinedRoot, FsSafeError>,
) -> Result<ExtractReport, FsSafeError> {
    if tar_gz_bytes.is_empty() {
        return Err(FsSafeError::InvalidArchive {
            reason: "empty tar.gz input".to_owned(),
        });
    }

    // ── Pass 1: Zero-write streaming validation ───────────────────────────────
    let validated = validate_archive_pass(tar_gz_bytes, &limits)?;

    // ── Pass 2: Confined extraction with rollback ─────────────────────────────
    let mut created_root = false;
    let root = match open_root(dest_root) {
        Ok(root) => root,
        Err(FsSafeError::NotFound { .. }) => {
            DirHandle::create_root(dest_root)?;
            created_root = true;
            match open_root(dest_root) {
                Ok(reopened) => reopened,
                Err(err) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort cleanup; the open error is returned"
                    )]
                    let _ = DirHandle::remove_root(dest_root);
                    return Err(err);
                }
            }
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
                let _ = DirHandle::remove_root(dest_root);
            }
            Err(err)
        }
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
                let _dir = ensure_dir_chain_confined(root, &expected.components, rollback)?;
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
                let parent = if parents.is_empty() {
                    None
                } else {
                    Some(ensure_dir_chain_confined(root, parents, rollback)?)
                };
                let executable = limits.allow_executable_files && (expected.mode & 0o111) != 0;
                let mut file = parent.as_ref().unwrap_or(root.directory()).create_file(
                    leaf,
                    executable,
                    &expected.canonical_path,
                )?;
                rollback.record_file(expected.components.clone());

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

/// Opens the directory `components` beneath `root`, and creates every part of it that does not
/// exist yet for the current user only.
fn ensure_dir_chain_confined(
    root: &ConfinedRoot,
    components: &[String],
    rollback: &mut RollbackLog,
) -> Result<DirHandle, FsSafeError> {
    let mut current: Option<DirHandle> = None;
    let mut prefix = Vec::with_capacity(components.len());

    for comp in components {
        prefix.push(comp.clone());
        let label = prefix.join("/");
        let parent = current.as_ref().unwrap_or(root.directory());
        let opened = match parent.open_dir(comp, &label) {
            Err(FsSafeError::NotFound { .. }) => {
                let created = parent.create_dir(comp, &label)?;
                rollback.record_dir(prefix.clone());
                created
            }
            opened => opened?,
        };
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
            let mut current: Option<DirHandle> = None;
            let mut reached = true;
            for comp in parents {
                let parent = current.as_ref().unwrap_or(root.directory());
                if let Ok(opened) = parent.open_dir(comp, comp) {
                    current = Some(opened);
                } else {
                    reached = false;
                    break;
                }
            }
            if reached {
                let parent = current.as_ref().unwrap_or(root.directory());
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort rollback; remaining entries are still undone and the caller returns the extraction error"
                )]
                let _ = parent.remove(leaf, *is_dir);
            }
        }
    }
}
