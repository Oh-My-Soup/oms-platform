//! Strict, zero-unsafe POSIX USTAR + PAX (`x`/`g`) + GNU `LongName` (`L`)
//! streaming tar parser designed for untrusted archives.
//!
//! Security properties:
//! - Rejects corrupt header checksums and truncated headers/payloads.
//! - Rejects symlinks (`2`), hardlinks (`1`), char/block devices (`3`/`4`),
//!   FIFOs (`6`), GNU `LongLink` (`K`), sparse files (`S`), and any unknown
//!   typeflag (fail-closed).
//! - Rejects non-empty `linkname` / PAX `linkpath` fields on regular entries.
//! - Bounds PAX extended headers (64 KiB) and GNU `LongName` metadata to prevent
//!   metadata allocation bombs.

use std::io::{self, Read};

use crate::error::FsSafeError;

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

#[derive(Debug, Default)]
struct PaxOverrides {
    path: Option<String>,
    size: Option<u64>,
    has_linkpath: bool,
}

pub(crate) struct StrictTarReader<R: Read> {
    inner: R,
    max_path_bytes: usize,
    pending_skip: u64,
    finished: bool,
}

impl<R: Read> StrictTarReader<R> {
    pub(crate) fn new(inner: R, max_path_bytes: usize) -> Self {
        Self {
            inner,
            max_path_bytes,
            pending_skip: 0,
            finished: false,
        }
    }

    /// Reads the next regular-file or directory entry header.
    ///
    /// Any unread bytes from the previous entry (plus 512-byte padding) are
    /// discarded first.
    pub(crate) fn next_header(&mut self) -> Result<Option<TarEntryHeader>, FsSafeError> {
        if self.finished {
            return Ok(None);
        }

        if self.pending_skip > 0 {
            skip_exact(&mut self.inner, self.pending_skip)?;
            self.pending_skip = 0;
        }

        let mut pending_pax: Option<PaxOverrides> = None;
        let mut pending_gnu_name: Option<String> = None;

        loop {
            let mut block = [0u8; TAR_BLOCK_SIZE];
            match read_block(&mut self.inner, &mut block)? {
                BlockRead::Eof => {
                    if pending_pax.is_some() || pending_gnu_name.is_some() {
                        return Err(FsSafeError::InvalidArchive {
                            reason: "dangling extended tar header at EOF".to_owned(),
                        });
                    }
                    self.finished = true;
                    return Ok(None);
                }
                BlockRead::AllZero => {
                    if pending_pax.is_some() || pending_gnu_name.is_some() {
                        return Err(FsSafeError::InvalidArchive {
                            reason: "dangling extended tar header before end-of-archive marker"
                                .to_owned(),
                        });
                    }
                    self.finished = true;
                    return Ok(None);
                }
                BlockRead::Data => {}
            }

            verify_checksum(&block)?;

            let typeflag = block[156];
            let raw_header_size = parse_tar_number(&block[124..136])?;
            let mode = u32::try_from(parse_tar_number(&block[100..108])?).unwrap_or(0o600);
            let header_path = parse_ustar_path(&block)?;
            let linkname = parse_nul_terminated_str(&block[157..257], "linkname")?;

            match typeflag {
                b'x' => {
                    if pending_pax.is_some() {
                        return Err(FsSafeError::InvalidArchive {
                            reason: "consecutive PAX 'x' headers without target entry".to_owned(),
                        });
                    }
                    if raw_header_size > MAX_PAX_HEADER_BYTES {
                        return Err(FsSafeError::ArchiveLimitExceeded {
                            limit: "pax_header_bytes",
                            max: MAX_PAX_HEADER_BYTES,
                            observed: raw_header_size,
                        });
                    }
                    let data = read_exact_vec(&mut self.inner, raw_header_size)?;
                    skip_padding(&mut self.inner, raw_header_size)?;
                    pending_pax = Some(parse_pax_records(&data, false)?);
                }
                b'g' => {
                    if raw_header_size > MAX_PAX_HEADER_BYTES {
                        return Err(FsSafeError::ArchiveLimitExceeded {
                            limit: "pax_global_header_bytes",
                            max: MAX_PAX_HEADER_BYTES,
                            observed: raw_header_size,
                        });
                    }
                    let data = read_exact_vec(&mut self.inner, raw_header_size)?;
                    skip_padding(&mut self.inner, raw_header_size)?;
                    // Global headers must not inject path/linkpath/size overrides.
                    let _ = parse_pax_records(&data, true)?;
                }
                b'L' => {
                    if pending_gnu_name.is_some() {
                        return Err(FsSafeError::InvalidArchive {
                            reason: "consecutive GNU LongName 'L' headers".to_owned(),
                        });
                    }
                    let cap = (self.max_path_bytes as u64).saturating_add(16);
                    if raw_header_size > cap {
                        return Err(FsSafeError::ArchiveLimitExceeded {
                            limit: "max_path_bytes",
                            max: self.max_path_bytes as u64,
                            observed: raw_header_size,
                        });
                    }
                    let mut data = read_exact_vec(&mut self.inner, raw_header_size)?;
                    skip_padding(&mut self.inner, raw_header_size)?;
                    if data.last() == Some(&0) {
                        data.pop();
                    }
                    let long_name =
                        String::from_utf8(data).map_err(|_| FsSafeError::InvalidArchive {
                            reason: "GNU LongName path is not valid UTF-8".to_owned(),
                        })?;
                    pending_gnu_name = Some(long_name);
                }
                b'K' => {
                    return Err(FsSafeError::UnsupportedEntryType {
                        path: header_path,
                        kind: "gnu_long_link".to_owned(),
                    });
                }
                b'2' => {
                    let path = resolve_entry_path(pending_pax, pending_gnu_name, header_path);
                    return Err(FsSafeError::UnsupportedEntryType {
                        path,
                        kind: "symlink".to_owned(),
                    });
                }
                b'1' => {
                    let path = resolve_entry_path(pending_pax, pending_gnu_name, header_path);
                    return Err(FsSafeError::UnsupportedEntryType {
                        path,
                        kind: "hardlink".to_owned(),
                    });
                }
                b'3' => {
                    let path = resolve_entry_path(pending_pax, pending_gnu_name, header_path);
                    return Err(FsSafeError::UnsupportedEntryType {
                        path,
                        kind: "char_device".to_owned(),
                    });
                }
                b'4' => {
                    let path = resolve_entry_path(pending_pax, pending_gnu_name, header_path);
                    return Err(FsSafeError::UnsupportedEntryType {
                        path,
                        kind: "block_device".to_owned(),
                    });
                }
                b'6' => {
                    let path = resolve_entry_path(pending_pax, pending_gnu_name, header_path);
                    return Err(FsSafeError::UnsupportedEntryType {
                        path,
                        kind: "fifo".to_owned(),
                    });
                }
                b'0' | b'\0' | b'5' => {
                    let pax = pending_pax.take();
                    let gnu = pending_gnu_name.take();

                    let pax_has_link = pax.as_ref().is_some_and(|overrides| overrides.has_linkpath);
                    let pax_size = pax.as_ref().and_then(|overrides| overrides.size);
                    let resolved_path = resolve_entry_path(pax, gnu, header_path);

                    if !linkname.is_empty() || pax_has_link {
                        return Err(FsSafeError::UnsupportedEntryType {
                            path: resolved_path,
                            kind: "link_target_on_regular_entry".to_owned(),
                        });
                    }

                    let kind = if typeflag == b'5' {
                        TarEntryKind::Directory
                    } else {
                        TarEntryKind::File
                    };
                    let size = pax_size.unwrap_or(raw_header_size);
                    if kind == TarEntryKind::Directory && size != 0 {
                        return Err(FsSafeError::InvalidArchive {
                            reason: format!(
                                "directory entry '{resolved_path}' has non-zero payload size {size}"
                            ),
                        });
                    }

                    let padded = pad_to_block(size)?;
                    self.pending_skip = padded;
                    return Ok(Some(TarEntryHeader {
                        raw_path: resolved_path,
                        kind,
                        size,
                        mode,
                    }));
                }
                other => {
                    let path = resolve_entry_path(pending_pax, pending_gnu_name, header_path);
                    return Err(FsSafeError::UnsupportedEntryType {
                        path,
                        kind: format!("unknown_typeflag_0x{other:02x}"),
                    });
                }
            }
        }
    }

    /// Streams the current entry's exact payload bytes into `sink`, leaving the
    /// remaining 512-byte block padding queued for the next `next_header` call.
    pub(crate) fn copy_current_payload(
        &mut self,
        exact_size: u64,
        mut sink: impl FnMut(&[u8]) -> Result<(), FsSafeError>,
    ) -> Result<(), FsSafeError> {
        let mut remaining = exact_size;
        let mut buf = [0u8; 16 * 1024];
        while remaining > 0 {
            let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            #[expect(
                clippy::indexing_slicing,
                reason = "to_read is capped at buf.len() on the line above"
            )]
            let n = read_some(&mut self.inner, &mut buf[..to_read])?;
            if n == 0 {
                return Err(FsSafeError::InvalidArchive {
                    reason: "unexpected EOF while reading tar entry payload".to_owned(),
                });
            }
            let chunk = buf.get(..n).ok_or_else(|| FsSafeError::InvalidArchive {
                reason: "tar stream reported more bytes than requested".to_owned(),
            })?;
            sink(chunk)?;
            remaining -= n as u64;
            self.pending_skip = self.pending_skip.saturating_sub(n as u64);
        }
        Ok(())
    }

    /// Drains any remaining trailing zero blocks / gzip trailer bytes so the
    /// underlying decompressor verifies CRC32 + ISIZE and catches trailing bombs.
    pub(crate) fn drain_to_eof(&mut self) -> Result<(), FsSafeError> {
        let mut buf = [0u8; 4096];
        loop {
            let n = read_some(&mut self.inner, &mut buf)?;
            if n == 0 {
                return Ok(());
            }
        }
    }
}

fn resolve_entry_path(pax: Option<PaxOverrides>, gnu: Option<String>, ustar: String) -> String {
    if let Some(path) = pax.and_then(|overrides| overrides.path) {
        return path;
    }
    if let Some(long_name) = gnu {
        return long_name;
    }
    ustar
}

enum BlockRead {
    Eof,
    AllZero,
    Data,
}

fn read_block(
    reader: &mut impl Read,
    buf: &mut [u8; TAR_BLOCK_SIZE],
) -> Result<BlockRead, FsSafeError> {
    let mut offset = 0;
    while offset < TAR_BLOCK_SIZE {
        #[expect(
            clippy::indexing_slicing,
            reason = "the loop condition keeps offset below TAR_BLOCK_SIZE, the length of buf"
        )]
        let n = read_some(reader, &mut buf[offset..])?;
        if n == 0 {
            if offset == 0 {
                return Ok(BlockRead::Eof);
            }
            return Err(FsSafeError::InvalidArchive {
                reason: "truncated 512-byte tar header block".to_owned(),
            });
        }
        offset += n;
    }
    if buf.iter().all(|&byte| byte == 0) {
        Ok(BlockRead::AllZero)
    } else {
        Ok(BlockRead::Data)
    }
}

fn verify_checksum(block: &[u8; TAR_BLOCK_SIZE]) -> Result<(), FsSafeError> {
    let expected = parse_tar_number(&block[148..156])?;
    let mut unsigned_sum: u64 = 0;
    let mut signed_sum: i64 = 0;
    for (idx, &byte) in block.iter().enumerate() {
        let counted = if (148..156).contains(&idx) {
            b' '
        } else {
            byte
        };
        unsigned_sum += u64::from(counted);
        signed_sum += i64::from(counted.cast_signed());
    }
    if unsigned_sum == expected || u64::try_from(signed_sum) == Ok(expected) {
        Ok(())
    } else {
        Err(FsSafeError::InvalidArchive {
            reason: format!(
                "tar header checksum mismatch (expected {expected}, computed {unsigned_sum})"
            ),
        })
    }
}

pub(crate) fn parse_tar_number(field: &[u8]) -> Result<u64, FsSafeError> {
    let Some((&lead, tail)) = field.split_first() else {
        return Err(FsSafeError::InvalidArchive {
            reason: "empty numeric tar header field".to_owned(),
        });
    };
    // GNU base-256 positive integer encoding (MSB set on first byte).
    if lead & 0x80 != 0 {
        if lead & 0x40 != 0 {
            return Err(FsSafeError::InvalidArchive {
                reason: "negative base-256 tar header value is not allowed".to_owned(),
            });
        }
        let mut acc: u64 = u64::from(lead & 0x7f);
        for &byte in tail {
            acc = acc
                .checked_mul(256)
                .ok_or_else(|| FsSafeError::InvalidArchive {
                    reason: "base-256 tar header integer overflow".to_owned(),
                })?
                | u64::from(byte);
        }
        return Ok(acc);
    }

    let trimmed = field
        .iter()
        .copied()
        .take_while(|&byte| byte != 0)
        .collect::<Vec<_>>();
    let digits = std::str::from_utf8(&trimmed)
        .map_err(|_| FsSafeError::InvalidArchive {
            reason: "non-UTF-8 numeric tar header field".to_owned(),
        })?
        .trim();
    if digits.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(digits, 8).map_err(|_| FsSafeError::InvalidArchive {
        reason: format!("invalid octal tar header field '{digits}'"),
    })
}

fn parse_ustar_path(block: &[u8; TAR_BLOCK_SIZE]) -> Result<String, FsSafeError> {
    let name = parse_nul_terminated_str(&block[0..100], "name")?;
    let magic = &block[257..263];
    if magic == b"ustar\0" || magic == b"ustar " {
        let prefix = parse_nul_terminated_str(&block[345..500], "prefix")?;
        if !prefix.is_empty() {
            return Ok(format!("{prefix}/{name}"));
        }
    }
    Ok(name)
}

fn parse_nul_terminated_str(bytes: &[u8], field: &str) -> Result<String, FsSafeError> {
    let value = bytes.split(|&byte| byte == 0).next().unwrap_or(bytes);
    let text = std::str::from_utf8(value).map_err(|_| FsSafeError::InvalidArchive {
        reason: format!("tar header field '{field}' is not valid UTF-8"),
    })?;
    Ok(text.to_owned())
}

fn parse_pax_records(data: &[u8], is_global: bool) -> Result<PaxOverrides, FsSafeError> {
    let mut overrides = PaxOverrides::default();
    let out_of_bounds = || FsSafeError::InvalidArchive {
        reason: "PAX record length out of bounds".to_owned(),
    };
    let mut rest = data;
    while !rest.is_empty() {
        let mut len_and_body = rest.splitn(2, |&byte| byte == b' ');
        let (Some(len_bytes), Some(_)) = (len_and_body.next(), len_and_body.next()) else {
            return Err(FsSafeError::InvalidArchive {
                reason: "malformed PAX record (missing length delimiter)".to_owned(),
            });
        };
        let space = len_bytes.len();
        let len_str = std::str::from_utf8(len_bytes).map_err(|_| FsSafeError::InvalidArchive {
            reason: "non-UTF-8 PAX record length".to_owned(),
        })?;
        let record_len: usize = len_str.parse().map_err(|_| FsSafeError::InvalidArchive {
            reason: format!("invalid PAX record length '{len_str}'"),
        })?;
        if record_len <= space + 2 {
            return Err(out_of_bounds());
        }
        let (record, remainder) = rest
            .split_at_checked(record_len)
            .ok_or_else(out_of_bounds)?;
        let Some(record_body) = record.strip_suffix(b"\n") else {
            return Err(FsSafeError::InvalidArchive {
                reason: "PAX record missing trailing newline".to_owned(),
            });
        };
        let key_value = record_body.get(space + 1..).ok_or_else(out_of_bounds)?;
        let mut key_and_value = key_value.splitn(2, |&byte| byte == b'=');
        let (Some(key_bytes), Some(value_bytes)) = (key_and_value.next(), key_and_value.next())
        else {
            return Err(FsSafeError::InvalidArchive {
                reason: "malformed PAX record (missing '=')".to_owned(),
            });
        };
        let key = std::str::from_utf8(key_bytes).map_err(|_| FsSafeError::InvalidArchive {
            reason: "non-UTF-8 PAX key".to_owned(),
        })?;

        match key {
            "path" => {
                if is_global {
                    return Err(FsSafeError::InvalidArchive {
                        reason: "PAX global header must not override 'path'".to_owned(),
                    });
                }
                if overrides.path.is_some() {
                    return Err(FsSafeError::InvalidArchive {
                        reason: "duplicate 'path' record in PAX extended header".to_owned(),
                    });
                }
                let val =
                    std::str::from_utf8(value_bytes).map_err(|_| FsSafeError::InvalidArchive {
                        reason: "PAX 'path' value is not valid UTF-8".to_owned(),
                    })?;
                overrides.path = Some(val.to_owned());
            }
            "linkpath" => {
                if is_global {
                    return Err(FsSafeError::InvalidArchive {
                        reason: "PAX global header must not override 'linkpath'".to_owned(),
                    });
                }
                overrides.has_linkpath = true;
            }
            "size" => {
                if is_global {
                    return Err(FsSafeError::InvalidArchive {
                        reason: "PAX global header must not override 'size'".to_owned(),
                    });
                }
                let val =
                    std::str::from_utf8(value_bytes).map_err(|_| FsSafeError::InvalidArchive {
                        reason: "PAX 'size' value is not valid UTF-8".to_owned(),
                    })?;
                let parsed: u64 = val.parse().map_err(|_| FsSafeError::InvalidArchive {
                    reason: format!("invalid PAX 'size' value '{val}'"),
                })?;
                overrides.size = Some(parsed);
            }
            _ => {}
        }

        rest = remainder;
    }
    Ok(overrides)
}

fn pad_to_block(size: u64) -> Result<u64, FsSafeError> {
    let rem = size % (TAR_BLOCK_SIZE as u64);
    if rem == 0 {
        Ok(size)
    } else {
        size.checked_add((TAR_BLOCK_SIZE as u64) - rem)
            .ok_or_else(|| FsSafeError::InvalidArchive {
                reason: "tar entry padded size overflow".to_owned(),
            })
    }
}

fn skip_padding(reader: &mut impl Read, size: u64) -> Result<(), FsSafeError> {
    let rem = size % (TAR_BLOCK_SIZE as u64);
    if rem != 0 {
        skip_exact(reader, (TAR_BLOCK_SIZE as u64) - rem)?;
    }
    Ok(())
}

fn skip_exact(reader: &mut impl Read, mut remaining: u64) -> Result<(), FsSafeError> {
    let mut buf = [0u8; 8192];
    while remaining > 0 {
        let to_read = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        #[expect(
            clippy::indexing_slicing,
            reason = "to_read is capped at buf.len() on the line above"
        )]
        let n = read_some(reader, &mut buf[..to_read])?;
        if n == 0 {
            return Err(FsSafeError::InvalidArchive {
                reason: "unexpected EOF while advancing tar stream".to_owned(),
            });
        }
        remaining -= n as u64;
    }
    Ok(())
}

fn read_exact_vec(reader: &mut impl Read, size: u64) -> Result<Vec<u8>, FsSafeError> {
    let len = usize::try_from(size).map_err(|_| FsSafeError::InvalidArchive {
        reason: format!("tar metadata size {size} is not addressable"),
    })?;
    let mut out = vec![0u8; len];
    let mut offset = 0;
    while offset < len {
        #[expect(
            clippy::indexing_slicing,
            reason = "the loop condition keeps offset below len, the length of out"
        )]
        let n = read_some(reader, &mut out[offset..])?;
        if n == 0 {
            return Err(FsSafeError::InvalidArchive {
                reason: "unexpected EOF while reading tar metadata block".to_owned(),
            });
        }
        offset += n;
    }
    Ok(out)
}

fn read_some(reader: &mut impl Read, buf: &mut [u8]) -> Result<usize, FsSafeError> {
    loop {
        match reader.read(buf) {
            Ok(n) => return Ok(n),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::FileTooLarge => {
                // Propagated by BoundedStreamReader when the decompressed stream
                // exceeds the hard streaming decompression bomb ceiling.
                return Err(FsSafeError::InvalidArchive {
                    reason: error.to_string(),
                });
            }
            Err(error) => {
                return Err(FsSafeError::InvalidArchive {
                    reason: format!("gzip/tar stream error: {error}"),
                });
            }
        }
    }
}
