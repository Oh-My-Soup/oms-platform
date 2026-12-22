//! The records of PAX extended headers, `<length> <key>=<value>\n` each.

use super::{header::parse_digits, invalid};
use crate::error::FsSafeError;

/// Start of the keys with which GNU tar and libarchive describe a sparse file. Its entry looks like
/// a regular file, but its payload begins with a map of the holes.
const SPARSE_PREFIX: &str = "GNU.sparse.";

/// What a PAX `x` header says about the entry behind it.
#[derive(Debug, Default)]
pub(super) struct PaxOverrides {
    pub(super) path: Option<String>,
    pub(super) size: Option<u64>,
    pub(super) has_link_target: bool,
    pub(super) is_sparse: bool,
}

impl PaxOverrides {
    /// Unknown keys, such as timestamps, are ignored.
    pub(super) fn parse(data: &[u8]) -> Result<Self, FsSafeError> {
        let mut overrides = Self::default();
        for record in Records(data) {
            let (key, value) = record?;
            match key {
                "path" => {
                    let path = str::from_utf8(value)
                        .map_err(|_| invalid("PAX 'path' value is not valid UTF-8"))?;
                    if overrides.path.replace(path.to_owned()).is_some() {
                        return Err(invalid("duplicate 'path' record in PAX extended header"));
                    }
                }
                "linkpath" => overrides.has_link_target = true,
                "size" => {
                    let size =
                        parse_digits(value, 10).ok_or_else(|| FsSafeError::InvalidArchive {
                            reason: format!(
                                "invalid PAX 'size' value '{}'",
                                String::from_utf8_lossy(value)
                            ),
                        })?;
                    overrides.size = Some(size);
                }
                key if key.starts_with(SPARSE_PREFIX) => overrides.is_sparse = true,
                _ => {}
            }
        }
        Ok(overrides)
    }
}

/// Checks a PAX `g` header. It applies to all entries behind it, so it must not have a key that
/// says what one entry is.
pub(super) fn check_global(data: &[u8]) -> Result<(), FsSafeError> {
    for record in Records(data) {
        let (key, _) = record?;
        if matches!(key, "path" | "linkpath" | "size") || key.starts_with(SPARSE_PREFIX) {
            return Err(FsSafeError::InvalidArchive {
                reason: format!("PAX global header must not override '{key}'"),
            });
        }
    }
    Ok(())
}

type KeyValue<'data> = (&'data str, &'data [u8]);

/// The records of a header. Stops after the first error.
struct Records<'data>(&'data [u8]);

impl<'data> Iterator for Records<'data> {
    type Item = Result<KeyValue<'data>, FsSafeError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let split = split_record(self.0);
        self.0 = split.as_ref().map_or(&[], |(_, rest)| rest);
        Some(split.map(|(record, _)| record))
    }
}

/// Splits off the first record. Its length counts the whole record, with the digits of the length
/// and the line feed.
fn split_record(data: &[u8]) -> Result<(KeyValue<'_>, &[u8]), FsSafeError> {
    let out_of_bounds = || invalid("PAX record length out of bounds");
    let (digits, _) = split_once(data, b' ')
        .ok_or_else(|| invalid("malformed PAX record (missing length delimiter)"))?;
    let length = parse_digits(digits, 10).ok_or_else(|| FsSafeError::InvalidArchive {
        reason: format!(
            "invalid PAX record length '{}'",
            String::from_utf8_lossy(digits)
        ),
    })?;
    let (record, rest) = usize::try_from(length)
        .ok()
        .and_then(|length| data.split_at_checked(length))
        .ok_or_else(out_of_bounds)?;
    let body = record
        .strip_prefix(digits)
        .and_then(|body| body.strip_prefix(b" "))
        .filter(|body| body.len() > 1)
        .ok_or_else(out_of_bounds)?
        .strip_suffix(b"\n")
        .ok_or_else(|| invalid("PAX record missing trailing newline"))?;
    let (key, value) =
        split_once(body, b'=').ok_or_else(|| invalid("malformed PAX record (missing '=')"))?;
    let key = str::from_utf8(key).map_err(|_| invalid("non-UTF-8 PAX key"))?;
    Ok(((key, value), rest))
}

/// The parts before and behind the first `separator`.
fn split_once(data: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let mut parts = data.splitn(2, |&byte| byte == separator);
    Some((parts.next()?, parts.next()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_are_split_by_their_length_and_not_by_line() {
        let data = b"16 path=a\nb=c/d\n10 size=7\n";
        let overrides = PaxOverrides::parse(data).unwrap();
        assert_eq!(overrides.path.as_deref(), Some("a\nb=c/d"));
        assert_eq!(overrides.size, Some(7));
        assert!(!overrides.has_link_target);
        assert!(!overrides.is_sparse);
    }

    #[test]
    fn malformed_records_are_refused() {
        for data in [
            b"path=a\n".as_slice(),
            b"9path=a\n",
            b"0 path=a\n",
            b"2 path=a\n",
            b"3 path=a\n",
            b"99 path=a\n",
            b"99999999999999999999 path=a\n",
            b"+10 path=a\n",
            b"10 path=ab",
            b"8 path\n\n",
            b"11 size=+5\n",
            b"8 size=\n",
            b"10 path=a\n10 path=b\n",
        ] {
            assert!(
                matches!(
                    PaxOverrides::parse(data),
                    Err(FsSafeError::InvalidArchive { .. })
                ),
                "{}",
                data.escape_ascii()
            );
        }
    }
}
