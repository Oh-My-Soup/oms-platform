//! Pass 2: extraction of a validated archive below an open root, with rollback on failure.

use std::{fs::File, io::Write, path::Path};

use super::{
    limits::ExtractLimits,
    validate::{ValidatedEntry, validate_archive_pass},
};
use crate::{
    error::FsSafeError,
    gzip_stream::BoundedGzipStream,
    handle::DirHandle,
    root::{ConfinedDir, ConfinedRoot},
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
    let stream = BoundedGzipStream::new(tar_gz_bytes, limits.max_decompressed_stream_bytes());
    let mut reader = StrictTarReader::new(stream, limits.max_path_bytes);

    for expected in validated {
        let header = reader
            .next_header()?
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
                open_or_create_dirs(root, &expected.components, rollback)?;
            }
            TarEntryKind::File => {
                let mut file = create_file(root, expected, limits, rollback)?;
                reader.copy_current_payload(expected.size, |chunk| {
                    file.write_all(chunk).map_err(|source| FsSafeError::Io {
                        context: format!("write '{}'", expected.canonical_path),
                        source,
                    })
                })?;
            }
        }
    }
    reader.drain_to_eof()?;

    let count = |kind| validated.iter().filter(|entry| entry.kind == kind).count();
    Ok(ExtractReport {
        entries_extracted: validated.len(),
        files_extracted: count(TarEntryKind::File),
        dirs_extracted: count(TarEntryKind::Directory),
        // The first pass checked that the sum is within the limit.
        total_bytes_extracted: validated.iter().map(|entry| entry.size).sum(),
        paths: validated
            .iter()
            .map(|entry| entry.canonical_path.clone())
            .collect(),
    })
}

/// Creates the file `entry` with its parent directories, and records everything new.
fn create_file(
    root: &ConfinedRoot,
    entry: &ValidatedEntry,
    limits: &ExtractLimits,
    rollback: &mut RollbackLog,
) -> Result<File, FsSafeError> {
    let (leaf, parents) =
        entry
            .components
            .split_last()
            .ok_or_else(|| FsSafeError::InvalidPath {
                path: entry.canonical_path.clone(),
                reason: "path components must not be empty".to_owned(),
            })?;
    let parent = open_or_create_dirs(root, parents, rollback)?;
    let executable = limits.allow_executable_files && (entry.mode & 0o111) != 0;
    let file = parent.create_file(leaf, executable, &entry.canonical_path)?;
    rollback.record_file(entry.components.clone());
    Ok(file)
}

/// Opens the directory `components` beneath `root`, and creates every part of it that does not
/// exist yet for the current user only.
fn open_or_create_dirs<'root>(
    root: &'root ConfinedRoot,
    components: &[String],
    rollback: &mut RollbackLog,
) -> Result<ConfinedDir<'root>, FsSafeError> {
    let mut current = root.as_dir();
    let mut prefix = Vec::with_capacity(components.len());
    for component in components {
        prefix.push(component.clone());
        let label = prefix.join("/");
        let next = match current.open_dir(component, &label) {
            Err(FsSafeError::NotFound { .. }) => {
                let created = current.create_dir(component, &label)?;
                rollback.record_dir(prefix.clone());
                created
            }
            opened => opened?,
        };
        current = ConfinedDir::Below(next);
    }
    Ok(current)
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
            let parent = parents.iter().try_fold(root.as_dir(), |parent, name| {
                parent.open_dir(name, name).map(ConfinedDir::Below)
            });
            if let Ok(parent) = parent {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort rollback; remaining entries are still undone and the caller returns the extraction error"
                )]
                let _ = parent.remove(leaf, *is_dir);
            }
        }
    }
}
