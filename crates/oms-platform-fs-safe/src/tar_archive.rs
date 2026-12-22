//! Strict streaming parser for untrusted tar archives: POSIX USTAR with PAX (`x`, `g`) and GNU
//! `LongName` (`L`) headers.
//!
//! - Corrupt header checksums and truncated headers or payloads are errors.
//! - Only regular files and directories are accepted. Symlinks (`2`), hardlinks (`1`), devices
//!   (`3`, `4`), FIFOs (`6`), GNU `LongLink` (`K`), sparse files (`S` or PAX `GNU.sparse.*`) and
//!   unknown kinds are errors, and so is a link target on a regular entry.
//! - The size of PAX and GNU metadata is limited before memory is allocated for it.

mod header;
mod pax;

use std::{io::Read, mem};

#[cfg(test)]
pub(crate) use self::header::parse_tar_number;
use self::{header::HeaderBlock, pax::PaxOverrides};
use crate::{
    error::{FsSafeError, check_limit},
    gzip_stream::BoundedGzipStream,
};

pub(crate) const TAR_BLOCK_SIZE: usize = 512;
const MAX_PAX_HEADER_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TarEntryKind {
    File,
    Directory,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TarEntryHeader {
    pub(crate) raw_path: String,
    pub(crate) kind: TarEntryKind,
    pub(crate) size: u64,
    pub(crate) mode: u32,
}

/// What the headers in front of an entry say about it.
#[derive(Debug, Default)]
struct ExtendedHeaders {
    pax: Option<PaxOverrides>,
    gnu_name: Option<String>,
}

impl ExtendedHeaders {
    fn is_empty(&self) -> bool {
        self.pax.is_none() && self.gnu_name.is_none()
    }

    /// The path of the entry whose own header has `header_path`.
    fn resolve_path(&mut self, header_path: String) -> String {
        self.pax
            .as_mut()
            .and_then(|pax| pax.path.take())
            .or_else(|| self.gnu_name.take())
            .unwrap_or(header_path)
    }
}

pub(crate) struct StrictTarReader<R: Read> {
    stream: BoundedGzipStream<R>,
    max_path_bytes: usize,
    /// Bytes of the current entry that were not read yet, with the padding to a whole block.
    unread_bytes: u64,
    finished: bool,
}

impl<R: Read> StrictTarReader<R> {
    pub(crate) fn new(stream: BoundedGzipStream<R>, max_path_bytes: usize) -> Self {
        Self {
            stream,
            max_path_bytes,
            unread_bytes: 0,
            finished: false,
        }
    }

    /// Reads the header of the next file or directory, `None` at the end of the archive.
    ///
    /// Bytes of the previous entry that were not read are skipped.
    pub(crate) fn next_header(&mut self) -> Result<Option<TarEntryHeader>, FsSafeError> {
        if self.finished {
            return Ok(None);
        }
        let unread_bytes = mem::take(&mut self.unread_bytes);
        self.skip(unread_bytes)?;

        let mut extended = ExtendedHeaders::default();
        loop {
            let Some(block) = self.read_header_block()? else {
                if !extended.is_empty() {
                    return Err(invalid("dangling extended tar header at the end"));
                }
                self.finished = true;
                return Ok(None);
            };
            let header = HeaderBlock::parse(&block)?;
            match header.typeflag {
                b'x' => {
                    if extended.pax.is_some() {
                        return Err(invalid("consecutive PAX 'x' headers without target entry"));
                    }
                    check_limit("pax_header_bytes", MAX_PAX_HEADER_BYTES, header.size)?;
                    let data = self.read_metadata(header.size)?;
                    extended.pax = Some(PaxOverrides::parse(&data)?);
                }
                b'g' => {
                    check_limit("pax_global_header_bytes", MAX_PAX_HEADER_BYTES, header.size)?;
                    pax::check_global(&self.read_metadata(header.size)?)?;
                }
                b'L' => {
                    if extended.gnu_name.is_some() {
                        return Err(invalid("consecutive GNU LongName 'L' headers"));
                    }
                    extended.gnu_name = Some(self.read_gnu_name(header.size)?);
                }
                b'0' | b'\0' => {
                    return self
                        .accept_entry(header, extended, TarEntryKind::File)
                        .map(Some);
                }
                b'5' => {
                    return self
                        .accept_entry(header, extended, TarEntryKind::Directory)
                        .map(Some);
                }
                typeflag => {
                    return Err(FsSafeError::UnsupportedEntryType {
                        path: extended.resolve_path(header.path),
                        kind: unsupported_kind(typeflag),
                    });
                }
            }
        }
    }

    /// Checks the headers of a file or directory, and makes its payload the current one.
    fn accept_entry(
        &mut self,
        header: HeaderBlock,
        mut extended: ExtendedHeaders,
        kind: TarEntryKind,
    ) -> Result<TarEntryHeader, FsSafeError> {
        let raw_path = extended.resolve_path(header.path);
        let pax = extended.pax.unwrap_or_default();
        let refused = if header.has_link_target || pax.has_link_target {
            Some("link_target_on_regular_entry")
        } else if pax.is_sparse {
            Some("sparse")
        } else {
            None
        };
        if let Some(refused) = refused {
            return Err(FsSafeError::UnsupportedEntryType {
                path: raw_path,
                kind: refused.to_owned(),
            });
        }

        let size = pax.size.unwrap_or(header.size);
        if kind == TarEntryKind::Directory && size != 0 {
            return Err(FsSafeError::InvalidArchive {
                reason: format!("directory entry '{raw_path}' has non-zero payload size {size}"),
            });
        }
        self.unread_bytes = padded_size(size)?;
        Ok(TarEntryHeader {
            raw_path,
            kind,
            size,
            mode: header.mode,
        })
    }

    /// Streams the `size` bytes of the current entry into `sink`. The padding behind them is
    /// skipped by the next call of [`Self::next_header`].
    pub(crate) fn copy_current_payload(
        &mut self,
        size: u64,
        mut sink: impl FnMut(&[u8]) -> Result<(), FsSafeError>,
    ) -> Result<(), FsSafeError> {
        let mut buf = [0_u8; 16 * 1024];
        let mut remaining = size;
        while remaining > 0 {
            let chunk = read_at_most(&mut self.stream, &mut buf, remaining)?;
            if chunk.is_empty() {
                return Err(invalid("unexpected EOF while reading tar entry payload"));
            }
            sink(chunk)?;
            let read_bytes = chunk.len() as u64;
            remaining = remaining.saturating_sub(read_bytes);
            self.unread_bytes = self.unread_bytes.saturating_sub(read_bytes);
        }
        Ok(())
    }

    /// Reads everything behind the end of the archive, so that the gzip checksum is verified and a
    /// bomb there is found.
    pub(crate) fn drain_to_eof(&mut self) -> Result<(), FsSafeError> {
        let mut buf = [0_u8; 4096];
        while !self.stream.read_chunk(&mut buf)?.is_empty() {}
        Ok(())
    }

    /// The next header, `None` at the end of the stream or at a block of zeros, which ends the
    /// archive.
    fn read_header_block(&mut self) -> Result<Option<[u8; TAR_BLOCK_SIZE]>, FsSafeError> {
        let mut block = [0_u8; TAR_BLOCK_SIZE];
        match self.stream.fill(&mut block)? {
            0 => Ok(None),
            TAR_BLOCK_SIZE => Ok(block.iter().any(|&byte| byte != 0).then_some(block)),
            _ => Err(invalid("truncated 512-byte tar header block")),
        }
    }

    /// Reads the payload of a header that describes another entry. The caller has checked `size`
    /// against a limit.
    fn read_metadata(&mut self, size: u64) -> Result<Vec<u8>, FsSafeError> {
        let length = usize::try_from(size).map_err(|_| FsSafeError::InvalidArchive {
            reason: format!("tar metadata size {size} is not addressable"),
        })?;
        let mut data = vec![0_u8; length];
        if self.stream.fill(&mut data)? != length {
            return Err(invalid("unexpected EOF while reading tar metadata block"));
        }
        let padding = padded_size(size)?.saturating_sub(size);
        self.skip(padding)?;
        Ok(data)
    }

    fn read_gnu_name(&mut self, size: u64) -> Result<String, FsSafeError> {
        // The size includes a NUL behind the name, and the `/` at the end of a directory. The path
        // without them is checked with its entry.
        check_limit(
            "max_path_bytes",
            self.max_path_bytes as u64,
            size.saturating_sub(2),
        )?;
        let mut data = self.read_metadata(size)?;
        if data.last() == Some(&0) {
            data.pop();
        }
        String::from_utf8(data).map_err(|_| invalid("GNU LongName path is not valid UTF-8"))
    }

    fn skip(&mut self, mut remaining: u64) -> Result<(), FsSafeError> {
        let mut buf = [0_u8; 8192];
        while remaining > 0 {
            let chunk = read_at_most(&mut self.stream, &mut buf, remaining)?;
            if chunk.is_empty() {
                return Err(invalid("unexpected EOF while advancing tar stream"));
            }
            remaining = remaining.saturating_sub(chunk.len() as u64);
        }
        Ok(())
    }
}

/// Reads up to `max_bytes` bytes into `buf` and returns them, none at the end of the stream.
fn read_at_most<'buf, R: Read>(
    stream: &mut BoundedGzipStream<R>,
    buf: &'buf mut [u8],
    max_bytes: u64,
) -> Result<&'buf [u8], FsSafeError> {
    let length = usize::try_from(max_bytes).map_or(buf.len(), |max| max.min(buf.len()));
    stream.read_chunk(buf.get_mut(..length).unwrap_or_default())
}

/// The size of a payload with the padding that fills its last block.
fn padded_size(size: u64) -> Result<u64, FsSafeError> {
    size.checked_next_multiple_of(TAR_BLOCK_SIZE as u64)
        .ok_or_else(|| invalid("tar entry padded size overflow"))
}

fn unsupported_kind(typeflag: u8) -> String {
    let kind = match typeflag {
        b'1' => "hardlink",
        b'2' => "symlink",
        b'3' => "char_device",
        b'4' => "block_device",
        b'6' => "fifo",
        b'K' => "gnu_long_link",
        b'S' => "sparse",
        other => return format!("unknown_typeflag_0x{other:02x}"),
    };
    kind.to_owned()
}

fn invalid(reason: &str) -> FsSafeError {
    FsSafeError::InvalidArchive {
        reason: reason.to_owned(),
    }
}
