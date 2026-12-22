//! Extraction limits and the gzip stream that enforces the decompression ceiling.

use std::io::{self, Read};

use flate2::read::GzDecoder;

use crate::error::FsSafeError;

/// Resource and policy limits enforced by
/// [`extract_tar_gz_confined`](crate::extract_tar_gz_confined).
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
    /// the names matched by
    /// [`is_reserved_metadata_component`](crate::is_reserved_metadata_component).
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
    pub(super) fn max_decompressed_stream_bytes(&self) -> u64 {
        let header_overhead = (self.max_entries as u64)
            .saturating_mul(2048)
            .saturating_add(65_536);
        self.max_total_bytes.saturating_add(header_overhead)
    }
}

/// Alias for [`ExtractLimits`] used by zero-write archive inspection helpers.
pub type ArchiveLimits = ExtractLimits;

/// Streaming wrapper around `Take<GzDecoder<R>>` that enforces a hard cap on
/// decompressed stream bytes and flags when a bomb attempts to exceed the cap.
pub(super) struct BoundedGzipStream<R: Read> {
    inner: io::Take<GzDecoder<R>>,
    max_stream_bytes: u64,
    bytes_read: u64,
}

impl<R: Read> BoundedGzipStream<R> {
    pub(super) fn new(reader: R, max_stream_bytes: u64) -> Self {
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

/// Turns the read error of a [`BoundedGzipStream`] that hit its ceiling into a limit error.
pub(super) fn remap_stream_bomb(err: FsSafeError, max_stream_bytes: u64) -> FsSafeError {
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
