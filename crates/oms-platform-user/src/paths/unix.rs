//! Unix has no path prefixes, renames open files and flushes directories like files.

use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

pub(super) fn shell_path(path: &Path) -> PathBuf {
    path.to_path_buf()
}

pub(super) fn rename(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}

pub(super) fn hard_link(from: &Path, to: &Path) -> io::Result<()> {
    fs::hard_link(from, to)
}

pub(super) fn remove_file(path: &Path) -> io::Result<()> {
    fs::remove_file(path)
}

pub(super) fn sync_directory(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}
