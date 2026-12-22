//! Pass 1: full archive validation and inspection, with no filesystem writes.

use std::io::{self, Read};

use super::limits::{ArchiveLimits, ExtractLimits};
use crate::{
    collisions::CaseCollisionTracker,
    error::{FsSafeError, check_limit},
    gzip_stream::BoundedGzipStream,
    names::name_key,
    path::{is_reserved_metadata_component, validate_archive_path},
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
    let stream = BoundedGzipStream::new(reader, limits.max_decompressed_stream_bytes());
    let mut reader = StrictTarReader::new(stream, limits.max_path_bytes);

    let mut tracker = CaseCollisionTracker::new();
    let mut entries = Vec::new();
    let mut total_payload_bytes: u64 = 0;

    let extra_reserved_keys: Vec<String> = limits
        .extra_reserved_names
        .iter()
        .map(|name| name_key(name))
        .collect();

    while let Some(header) = reader.next_header()? {
        check_limit(
            "max_entries",
            limits.max_entries as u64,
            (entries.len() as u64).saturating_add(1),
        )?;
        let validated = validate_entry_header(header, limits, &extra_reserved_keys, &mut tracker)?;
        if validated.kind == TarEntryKind::File {
            check_limit("max_file_bytes", limits.max_file_bytes, validated.size)?;
            // A sum that saturates is above every limit that a stream can reach.
            total_payload_bytes = total_payload_bytes.saturating_add(validated.size);
            check_limit(
                "max_total_bytes",
                limits.max_total_bytes,
                total_payload_bytes,
            )?;
            // The payload must be there, but is not kept in memory.
            reader.copy_current_payload(validated.size, |_| Ok(()))?;
        }
        entries.push(validated);
    }

    // Drain EOF blocks + verify gzip CRC32 trailer and catch trailing zero-bombs.
    reader.drain_to_eof()?;
    Ok(entries)
}

fn validate_entry_header(
    header: TarEntryHeader,
    limits: &ExtractLimits,
    extra_reserved_keys: &[String],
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

    check_limit(
        "max_path_bytes",
        limits.max_path_bytes as u64,
        normalized_raw.len() as u64,
    )?;
    let components = validate_archive_path(normalized_raw)?;
    check_limit(
        "max_path_depth",
        limits.max_path_depth as u64,
        components.len() as u64,
    )?;

    let canonical_path = components.join("/");
    let is_reserved = |name: &String| {
        is_reserved_metadata_component(name)
            || (!extra_reserved_keys.is_empty() && extra_reserved_keys.contains(&name_key(name)))
    };
    if components.iter().any(is_reserved) {
        return Err(FsSafeError::ReservedMetadataPath {
            path: canonical_path,
        });
    }

    match header.kind {
        TarEntryKind::File => tracker.insert_file(&components)?,
        TarEntryKind::Directory => tracker.insert_dir(&components)?,
    }

    Ok(ValidatedEntry {
        raw_path: header.raw_path,
        components,
        canonical_path,
        kind: header.kind,
        size: header.size,
        mode: header.mode,
    })
}
