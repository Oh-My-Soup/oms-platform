//! Extraction of untrusted `.tar.gz` archives in two passes: validation without filesystem
//! writes, then confined writes with rollback.

mod limits;
mod validate;
mod write;

#[cfg(test)]
pub(crate) use write::extract_tar_gz_confined_with_strategy;

pub use self::{
    limits::{ArchiveLimits, ExtractLimits},
    validate::{TarEntryMeta, inspect_tar_gz_entries_bounded},
    write::{ExtractReport, extract_tar_gz_confined},
};
