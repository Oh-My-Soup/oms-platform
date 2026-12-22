//! Pass 1: full archive validation and inspection, with no filesystem writes.

use std::io::{self, Read};

use super::limits::{ArchiveLimits, BoundedGzipStream, ExtractLimits, remap_stream_bomb};
use crate::{
    error::FsSafeError,
    path::{CaseCollisionTracker, is_reserved_metadata_component, validate_relative_path},
    tar_archive::{StrictTarReader, TarEntryHeader, TarEntryKind},
};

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

#[derive(Debug)]
pub(super) struct ValidatedEntry {
    pub(super) raw_path: String,
    pub(super) components: Vec<String>,
    pub(super) canonical_path: String,
    pub(super) kind: TarEntryKind,
    pub(super) size: u64,
    pub(super) mode: u32,
}

/// Streams and validates a `.tar.gz` archive from `reader` WITHOUT extracting
/// anything to disk.
///
/// Uses the same bounded gzip stream (`BoundedGzipStream`) and strict POSIX
/// USTAR / PAX / GNU `LongName` parser (`StrictTarReader`, including its 64 KiB
/// PAX cap) as [`extract_tar_gz_confined`](crate::extract_tar_gz_confined),
/// enforcing decompression ceilings, entry type allowlisting, lexical path
/// containment, reserved metadata name blocking, case-collision detection, and
/// entry/file/total size limits before returning each entry's [`TarEntryMeta`].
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

pub(super) fn validate_archive_pass<R: Read>(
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
