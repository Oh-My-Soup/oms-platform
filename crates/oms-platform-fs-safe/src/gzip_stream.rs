//! The decompressed bytes of an untrusted gzip stream, up to a ceiling.

use std::io::{self, Read};

use flate2::read::GzDecoder;

use crate::error::FsSafeError;

/// Decompresses `R` and fails as soon as more than `max_bytes` come out of it.
///
/// Every method reports that as [`FsSafeError::ArchiveLimitExceeded`], and a damaged stream as
/// [`FsSafeError::InvalidArchive`].
pub(crate) struct BoundedGzipStream<R: Read> {
    inner: io::Take<GzDecoder<R>>,
    max_bytes: u64,
    bytes_read: u64,
}

impl<R: Read> BoundedGzipStream<R> {
    pub(crate) fn new(reader: R, max_bytes: u64) -> Self {
        Self {
            // One byte more than allowed tells a stream of exactly this size from a larger one.
            inner: GzDecoder::new(reader).take(max_bytes.saturating_add(1)),
            max_bytes,
            bytes_read: 0,
        }
    }

    /// Reads some bytes into `buf` and returns them. The result is empty only at the end of the
    /// stream, where the checksum was verified, or if `buf` is empty.
    pub(crate) fn read_chunk<'buf>(
        &mut self,
        buf: &'buf mut [u8],
    ) -> Result<&'buf [u8], FsSafeError> {
        let length = loop {
            match self.inner.read(buf) {
                Ok(length) => break length,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    return Err(FsSafeError::InvalidArchive {
                        reason: format!("gzip/tar stream error: {error}"),
                    });
                }
            }
        };
        self.bytes_read = self.bytes_read.saturating_add(length as u64);
        if self.bytes_read > self.max_bytes {
            return Err(FsSafeError::ArchiveLimitExceeded {
                limit: "max_decompressed_stream_bytes",
                max: self.max_bytes,
                observed: self.bytes_read,
            });
        }
        buf.get(..length)
            .ok_or_else(|| FsSafeError::InvalidArchive {
                reason: "gzip stream reported more bytes than requested".to_owned(),
            })
    }

    /// Fills `buf` as far as the stream has bytes, and returns how many that were.
    pub(crate) fn fill(&mut self, buf: &mut [u8]) -> Result<usize, FsSafeError> {
        let mut filled = 0_usize;
        while let Some(rest) = buf.get_mut(filled..).filter(|rest| !rest.is_empty()) {
            let length = self.read_chunk(rest)?.len();
            if length == 0 {
                break;
            }
            filled = filled.saturating_add(length);
        }
        Ok(filled)
    }
}
