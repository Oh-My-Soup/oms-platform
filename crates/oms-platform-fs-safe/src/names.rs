//! Rules for file names on file systems that ignore case or accept several spellings of a name.
//!
//! A list of forbidden names must find every spelling: compare with [`may_be_same_name`] or by
//! [`name_key`]. A list of allowed names must not grow through an equal spelling: compare the
//! names as they are, or compare the opened files.

use unicode_normalization::UnicodeNormalization;

use crate::path::MAX_COMPONENT_BYTES;

/// Characters that Windows does not allow in a file name. `:` starts the name of a data stream.
const WINDOWS_SPECIAL_CHARACTERS: [char; 9] = ['<', '>', ':', '"', '/', '\\', '|', '?', '*'];

/// Names that open a device on Windows, with any extension.
const WINDOWS_DEVICES: [&str; 6] = ["con", "prn", "aux", "nul", "conin$", "conout$"];

/// The key of a name: equal for names that some supported file system takes for the same file.
///
/// Ignores case and Unicode normalization, and drops the invisible characters that HFS+ ignores.
/// It joins more names than any single file system does, so two names with one key can still be
/// two files. Never use it to allow something.
#[must_use]
pub fn name_key(name: &str) -> String {
    if name.is_ascii() {
        return name.to_ascii_lowercase();
    }
    // Lower, upper, lower is full case folding for every character, and does not depend on the
    // position of a final sigma as `str::to_lowercase` does.
    name.nfd()
        .filter(|character| !is_ignored_by_hfs(*character))
        .flat_map(char::to_lowercase)
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .nfd()
        .collect()
}

/// Whether a name means the same file on every supported system.
///
/// `false` for an empty name, `.` and `..`, a name with control characters or one of
/// `< > : " / \ | ? *`, a name that ends in a dot or a space, a Windows device name such as `NUL`
/// or `com1.txt`, and a name of more than [`MAX_COMPONENT_BYTES`] bytes.
#[must_use]
pub fn is_portable_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_COMPONENT_BYTES
        && !name.ends_with(['.', ' '])
        && !has_windows_special_character(name)
        && !is_windows_device_name(name)
}

/// Whether a name can open the `.git` directory on some supported system: `.GIT`, `.git.`,
/// `.git::$INDEX_ALLOCATION` and the short name `GIT~1` count too.
#[must_use]
pub fn is_git_dir_name(name: &str) -> bool {
    let key = name_key(without_windows_suffix(name));
    key == ".git"
        || key.strip_prefix("git~").is_some_and(|number| {
            !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// Whether two names can mean the same file, for a list of forbidden names.
///
/// On Windows it also ignores a stream name and trailing dots and spaces, and a name that looks
/// like a short name (`SECRET~1`) can be any file.
#[must_use]
pub fn may_be_same_name(first: &str, second: &str) -> bool {
    may_be_same_name_on(first, second, cfg!(windows))
}

fn may_be_same_name_on(first: &str, second: &str, windows: bool) -> bool {
    if !windows {
        return have_same_key(first, second);
    }
    have_same_key(
        without_windows_suffix(first),
        without_windows_suffix(second),
    ) || is_short_name(first)
        || is_short_name(second)
}

fn have_same_key(first: &str, second: &str) -> bool {
    if first.is_ascii() && second.is_ascii() {
        first.eq_ignore_ascii_case(second)
    } else {
        name_key(first) == name_key(second)
    }
}

/// Whether a name looks like a short name that Windows made for a longer one, such as `PROGRA~1`.
fn is_short_name(name: &str) -> bool {
    let name = without_windows_suffix(name);
    name.contains('~') && fits_short_name(name)
}

/// Whether a name is short enough for the 8.3 form: only such a name can be an alias of another.
pub(crate) fn fits_short_name(name: &str) -> bool {
    let (stem, extension) = name.rsplit_once('.').unwrap_or((name, ""));
    (1..=8).contains(&stem.chars().count()) && extension.chars().count() <= 3
}

/// Whether a name has a character that Windows does not allow, a control character included.
pub(crate) fn has_windows_special_character(name: &str) -> bool {
    name.contains(|character: char| {
        character.is_ascii_control() || WINDOWS_SPECIAL_CHARACTERS.contains(&character)
    })
}

/// Whether Windows opens a device for this name in some directory.
pub(crate) fn is_windows_device_name(name: &str) -> bool {
    // `CON.txt`, `CON:x` and `CON .txt` are `CON`.
    let stem = name.split(['.', ':']).next().unwrap_or(name).trim_end();
    if WINDOWS_DEVICES
        .iter()
        .any(|device| device.eq_ignore_ascii_case(stem))
    {
        return true;
    }
    let mut characters = stem.chars();
    let Some(number) = characters.next_back() else {
        return false;
    };
    let port = characters.as_str();
    matches!(number, '1'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}')
        && (port.eq_ignore_ascii_case("com") || port.eq_ignore_ascii_case("lpt"))
}

/// The name without a stream name and without the trailing dots and spaces that Windows drops.
fn without_windows_suffix(name: &str) -> &str {
    name.split(':')
        .next()
        .unwrap_or(name)
        .trim_end_matches(['.', ' '])
}

/// Invisible characters that HFS+ skips when it compares names.
fn is_ignored_by_hfs(character: char) -> bool {
    matches!(
        character,
        '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{206a}'..='\u{206f}' | '\u{feff}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_ignore_case_normalization_and_invisible_characters() {
        for (first, second) in [
            ("Secrets", "sECRETS"),
            // Composed and decomposed.
            ("caf\u{e9}", "CAFE\u{301}"),
            ("stra\u{df}e", "STRASSE"),
            ("\u{1e9e}", "ss"),
            // A final sigma has a lower case letter of its own.
            (
                "\u{3bf}\u{3b4}\u{3bf}\u{3c2}",
                "\u{39f}\u{394}\u{39f}\u{3a3}",
            ),
            // The Kelvin sign.
            ("\u{212a}ey", "key"),
            (".g\u{200c}it", ".GIT"),
        ] {
            assert_eq!(name_key(first), name_key(second), "{first} {second}");
        }
        for (first, second) in [("secrets", "secret"), ("e", "\u{e9}"), ("a", "\u{430}")] {
            assert_ne!(name_key(first), name_key(second), "{first} {second}");
        }
    }

    #[test]
    fn names_with_a_special_meaning_on_windows_are_not_portable() {
        for name in [
            "",
            ".",
            "..",
            "a.",
            "a ",
            "a/b",
            "a\\b",
            "a:b",
            "file.txt::$DATA",
            "dir::$INDEX_ALLOCATION",
            "a?",
            "a*",
            "a|b",
            "a<b",
            "a\"b",
            "a\tb",
            "NUL",
            "con.txt",
            "Con .txt",
            "COM1",
            "lpt9.log",
            "COM\u{b9}",
            "LPT\u{b3}.txt",
            "CONIN$",
            "conout$",
        ] {
            assert!(!is_portable_name(name), "{name:?}");
        }
        assert!(!is_portable_name(&"a".repeat(MAX_COMPONENT_BYTES + 1)));
        for name in [
            "a",
            ".hidden",
            "console.txt",
            "COM0",
            "COM10",
            "com",
            "nullable",
            "caf\u{e9}",
            "a b",
            "GIT~1",
        ] {
            assert!(is_portable_name(name), "{name:?}");
        }
    }

    #[test]
    fn every_spelling_of_the_git_directory_is_found() {
        for name in [
            ".git",
            ".GIT",
            ".Git.",
            ".git ",
            ".git . .",
            ".git::$INDEX_ALLOCATION",
            "GIT~1",
            "git~12",
            ".g\u{200d}it",
        ] {
            assert!(is_git_dir_name(name), "{name:?}");
        }
        for name in [".gitignore", ".github", "git", "git~", "git~a", "a.git", ""] {
            assert!(!is_git_dir_name(name), "{name:?}");
        }
    }

    #[test]
    fn windows_spellings_count_as_the_same_name_only_on_windows() {
        for spelling in [
            "secrets.",
            "secrets ",
            "SECRETS::$INDEX_ALLOCATION",
            "SECRET~1",
            "SE1A2B~1",
        ] {
            assert!(may_be_same_name_on("secrets", spelling, true), "{spelling}");
            assert!(
                !may_be_same_name_on("secrets", spelling, false),
                "{spelling}"
            );
        }
        for windows in [true, false] {
            assert!(may_be_same_name_on("secrets", "Secrets", windows));
            assert!(!may_be_same_name_on("secrets", "public", windows));
            assert!(!may_be_same_name_on("secrets", "a-long-name~1", windows));
        }
    }
}
