//! The fields of one 512-byte tar header block.

use super::{TAR_BLOCK_SIZE, invalid};
use crate::error::FsSafeError;

/// The fields that this crate uses, taken from a block whose checksum is right.
pub(super) struct HeaderBlock {
    pub(super) typeflag: u8,
    pub(super) size: u64,
    pub(super) mode: u32,
    pub(super) path: String,
    pub(super) has_link_target: bool,
}

impl HeaderBlock {
    pub(super) fn parse(block: &[u8; TAR_BLOCK_SIZE]) -> Result<Self, FsSafeError> {
        verify_checksum(block)?;
        Ok(Self {
            typeflag: block[156],
            size: parse_tar_number(&block[124..136])?,
            mode: u32::try_from(parse_tar_number(&block[100..108])?).unwrap_or(0o600),
            path: parse_path(block)?,
            has_link_target: !parse_text(&block[157..257], "linkname")?.is_empty(),
        })
    }
}

/// The checksum is the sum of all bytes, with spaces in its own field. Old programs added the bytes
/// as signed numbers, which is accepted too.
fn verify_checksum(block: &[u8; TAR_BLOCK_SIZE]) -> Result<(), FsSafeError> {
    let expected = parse_tar_number(&block[148..156])?;
    let counted = |(index, &byte): (usize, &u8)| {
        if (148..156).contains(&index) {
            b' '
        } else {
            byte
        }
    };
    let bytes = || block.iter().enumerate().map(counted);
    let unsigned_sum: u64 = bytes().map(u64::from).sum();
    let signed_sum: i64 = bytes().map(|byte| i64::from(byte.cast_signed())).sum();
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

/// A number in octal digits, or in the base-256 form of GNU tar, which has the highest bit set.
pub(crate) fn parse_tar_number(field: &[u8]) -> Result<u64, FsSafeError> {
    let Some((&lead, tail)) = field.split_first() else {
        return Err(invalid("empty numeric tar header field"));
    };
    if lead & 0x80 != 0 {
        if lead & 0x40 != 0 {
            return Err(invalid("negative base-256 tar header value is not allowed"));
        }
        return tail
            .iter()
            .try_fold(u64::from(lead & 0x7f), |number, &byte| {
                Some(number.checked_mul(256)? | u64::from(byte))
            })
            .ok_or_else(|| invalid("base-256 tar header integer overflow"));
    }

    let digits = until_nul(field).trim_ascii();
    if digits.is_empty() {
        return Ok(0);
    }
    parse_digits(digits, 8).ok_or_else(|| FsSafeError::InvalidArchive {
        reason: format!(
            "invalid octal tar header field '{}'",
            String::from_utf8_lossy(digits)
        ),
    })
}

/// A number that consists only of digits, unlike with `str::parse`, which also takes a `+`.
pub(super) fn parse_digits(digits: &[u8], radix: u32) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0_u64, |number, &digit| {
        let digit = char::from(digit).to_digit(radix)?;
        number
            .checked_mul(u64::from(radix))?
            .checked_add(u64::from(digit))
    })
}

fn parse_path(block: &[u8; TAR_BLOCK_SIZE]) -> Result<String, FsSafeError> {
    let name = parse_text(&block[0..100], "name")?;
    let magic = &block[257..263];
    if magic == b"ustar\0" || magic == b"ustar " {
        let prefix = parse_text(&block[345..500], "prefix")?;
        if !prefix.is_empty() {
            return Ok(format!("{prefix}/{name}"));
        }
    }
    Ok(name.to_owned())
}

fn parse_text<'block>(field: &'block [u8], name: &str) -> Result<&'block str, FsSafeError> {
    str::from_utf8(until_nul(field)).map_err(|_| FsSafeError::InvalidArchive {
        reason: format!("tar header field '{name}' is not valid UTF-8"),
    })
}

fn until_nul(field: &[u8]) -> &[u8] {
    field.split(|&byte| byte == 0).next().unwrap_or_default()
}
