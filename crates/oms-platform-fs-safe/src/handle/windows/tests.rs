//! Unit tests for the Windows `DirHandle` backend.

use windows_sys::Win32::System::SystemServices::{
    IO_REPARSE_TAG_CLOUD, IO_REPARSE_TAG_CLOUD_6, IO_REPARSE_TAG_DEDUP,
    IO_REPARSE_TAG_GLOBAL_REPARSE, IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_ONEDRIVE,
    IO_REPARSE_TAG_SYMLINK,
};

use super::*;

#[test]
fn only_reparse_points_that_stand_for_another_file_are_links() {
    const IO_REPARSE_TAG_LX_SYMLINK: u32 = 0xa000_001d;
    let link = FILE_ATTRIBUTE_REPARSE_POINT;
    for tag in [
        IO_REPARSE_TAG_SYMLINK,
        IO_REPARSE_TAG_MOUNT_POINT,
        IO_REPARSE_TAG_LX_SYMLINK,
        IO_REPARSE_TAG_GLOBAL_REPARSE,
    ] {
        for attributes in [link, link | FILE_ATTRIBUTE_DIRECTORY] {
            assert_eq!(classify(attributes, tag).0, EntryKind::Symlink, "{tag:x}");
        }
    }
    for tag in [
        IO_REPARSE_TAG_CLOUD,
        IO_REPARSE_TAG_CLOUD_6,
        IO_REPARSE_TAG_ONEDRIVE,
        IO_REPARSE_TAG_DEDUP,
    ] {
        assert_eq!(classify(link, tag).0, EntryKind::File, "{tag:x}");
        assert_eq!(
            classify(link | FILE_ATTRIBUTE_DIRECTORY, tag).0,
            EntryKind::Directory,
            "{tag:x}"
        );
    }
    for tag in [IO_REPARSE_TAG_AF_UNIX, IO_REPARSE_TAG_LX_FIFO] {
        assert_eq!(classify(link, tag).0, EntryKind::Other, "{tag:x}");
    }
    // Without the attribute the field holds the size of the extended attributes.
    assert_eq!(classify(0, NAME_SURROGATE).0, EntryKind::File);
}

#[test]
fn a_name_of_several_components_is_not_opened() {
    let dir = DirHandle::open_root(&std::env::temp_dir()).unwrap();
    for name in [r"a\b", r"..\a", "a/b", "a:b"] {
        let error = dir
            .open(name, STAT_ACCESS, FILE_OPEN_REPARSE_POINT)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{name}");
    }
}
