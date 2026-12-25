//! Sound literal prefix/infix/suffix prefilter extracted from a validated glob pattern so
//! non-matching paths are rejected in O(1) budget steps before invoking the Thompson NFA.

/// Necessary literal substrings extracted from the top-level tokens of a glob pattern.
///
/// Every string accepted by the corresponding [`super::GlobNfa`] is guaranteed to start with
/// `prefix`, end with `suffix`, have byte length at least `min_bytes`, and (when `infix` is
/// non-empty) contain `infix` between `prefix` and `suffix`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LiteralFilter {
    prefix: String,
    infix: String,
    suffix: String,
    min_bytes: usize,
}

impl LiteralFilter {
    /// Extracts sound top-level literal constraints from a syntactically valid glob `pattern`.
    pub(super) fn extract(pattern: &str) -> Self {
        let chars: Vec<char> = pattern.chars().collect();
        let mut cursor = 0_usize;
        let mut at_segment_boundary = true;
        let mut seen_wildcard = false;

        let mut prefix = String::new();
        let mut best_infix = String::new();
        let mut current = String::new();

        while let Some(&ch) = chars.get(cursor) {
            match ch {
                '\\' => {
                    cursor = cursor.saturating_add(1);
                    if let Some(&escaped) = chars.get(cursor) {
                        current.push(escaped);
                        at_segment_boundary = escaped == '/';
                        cursor = cursor.saturating_add(1);
                    }
                }
                '*' => {
                    let mut star_count = 0_usize;
                    while chars.get(cursor) == Some(&'*') {
                        star_count = star_count.saturating_add(1);
                        cursor = cursor.saturating_add(1);
                    }
                    // Mirror `parse_star`: `**/` at a segment boundary matches zero or more
                    // directory segments, so the trailing `/` is optional and not a required
                    // literal character.
                    let consumed_globstar_slash =
                        star_count >= 2 && at_segment_boundary && chars.get(cursor) == Some(&'/');
                    if consumed_globstar_slash {
                        cursor = cursor.saturating_add(1);
                    }
                    finish_literal_run(
                        &mut seen_wildcard,
                        &mut prefix,
                        &mut best_infix,
                        &mut current,
                    );
                    at_segment_boundary = consumed_globstar_slash;
                }
                '?' => {
                    cursor = cursor.saturating_add(1);
                    finish_literal_run(
                        &mut seen_wildcard,
                        &mut prefix,
                        &mut best_infix,
                        &mut current,
                    );
                    at_segment_boundary = false;
                }
                '[' => {
                    skip_char_class(&chars, &mut cursor);
                    finish_literal_run(
                        &mut seen_wildcard,
                        &mut prefix,
                        &mut best_infix,
                        &mut current,
                    );
                    at_segment_boundary = false;
                }
                '{' => {
                    skip_brace_group(&chars, &mut cursor);
                    finish_literal_run(
                        &mut seen_wildcard,
                        &mut prefix,
                        &mut best_infix,
                        &mut current,
                    );
                    at_segment_boundary = false;
                }
                literal => {
                    current.push(literal);
                    at_segment_boundary = literal == '/';
                    cursor = cursor.saturating_add(1);
                }
            }
        }

        let suffix = if seen_wildcard {
            current
        } else {
            prefix = current;
            String::new()
        };
        let min_bytes = prefix
            .len()
            .saturating_add(best_infix.len())
            .saturating_add(suffix.len());
        Self {
            prefix,
            infix: best_infix,
            suffix,
            min_bytes,
        }
    }

    /// Returns `false` only when `text` can provably never match the compiled NFA.
    #[inline]
    pub(super) fn may_match(&self, text: &str) -> bool {
        if text.len() < self.min_bytes {
            return false;
        }
        if !self.prefix.is_empty() && !text.starts_with(self.prefix.as_str()) {
            return false;
        }
        if !self.suffix.is_empty() && !text.ends_with(self.suffix.as_str()) {
            return false;
        }
        if !self.infix.is_empty() {
            let start = self.prefix.len();
            let end = text.len().saturating_sub(self.suffix.len());
            if !text
                .get(start..end)
                .is_some_and(|middle| middle.contains(self.infix.as_str()))
            {
                return false;
            }
        }
        true
    }
}

fn finish_literal_run(
    seen_wildcard: &mut bool,
    prefix: &mut String,
    best_infix: &mut String,
    current: &mut String,
) {
    if !*seen_wildcard {
        *prefix = std::mem::take(current);
        *seen_wildcard = true;
    } else if current.len() > best_infix.len() {
        *best_infix = std::mem::take(current);
    } else {
        current.clear();
    }
}

fn skip_char_class(chars: &[char], cursor: &mut usize) {
    // Consume '['.
    *cursor = cursor.saturating_add(1);
    if matches!(chars.get(*cursor), Some('!' | '^')) {
        *cursor = cursor.saturating_add(1);
    }
    let mut first = true;
    while let Some(&ch) = chars.get(*cursor) {
        if ch == ']' && !first {
            *cursor = cursor.saturating_add(1);
            break;
        }
        first = false;
        if ch == '\\' {
            *cursor = cursor.saturating_add(2);
        } else {
            *cursor = cursor.saturating_add(1);
        }
    }
}

fn skip_brace_group(chars: &[char], cursor: &mut usize) {
    // Consume '{'.
    *cursor = cursor.saturating_add(1);
    let mut depth = 1_usize;
    while depth > 0 {
        let Some(&ch) = chars.get(*cursor) else {
            break;
        };
        match ch {
            '\\' => {
                *cursor = cursor.saturating_add(2);
            }
            '[' => skip_char_class(chars, cursor),
            '{' => {
                depth = depth.saturating_add(1);
                *cursor = cursor.saturating_add(1);
            }
            '}' => {
                depth = depth.saturating_sub(1);
                *cursor = cursor.saturating_add(1);
            }
            _ => {
                *cursor = cursor.saturating_add(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::walk::glob::glob_match;

    #[test]
    fn literal_filter_extracts_prefix_infix_and_suffix_for_gitignore_patterns() {
        let ios = LiteralFilter::extract("**/ios/**/*.mode1v3");
        assert_eq!(ios.prefix, "");
        assert_eq!(ios.infix, "ios/");
        assert_eq!(ios.suffix, ".mode1v3");
        assert!(ios.may_match("ios/.mode1v3"));
        assert!(ios.may_match("examples/app/ios/Runner.xcodeproj/user.mode1v3"));
        assert!(!ios.may_match("packages/flutter/lib/src/widgets/framework.dart"));
        assert!(!ios.may_match("dev/tools/user.mode1v3"));

        let cache = LiteralFilter::extract("*.[Cc]ache");
        assert_eq!(cache.prefix, "");
        assert_eq!(cache.infix, ".");
        assert_eq!(cache.suffix, "ache");
        assert!(cache.may_match(".cache"));
        assert!(cache.may_match("build.Cache"));
        assert!(!cache.may_match("mustache"));
        assert!(!cache.may_match("main.rs"));

        let manifest = LiteralFilter::extract("**/ModelManifest.xml");
        assert_eq!(manifest.prefix, "");
        assert_eq!(manifest.infix, "");
        assert_eq!(manifest.suffix, "ModelManifest.xml");
        assert!(manifest.may_match("ModelManifest.xml"));
        assert!(manifest.may_match("a/b/ModelManifest.xml"));

        let scoped = LiteralFilter::extract("a/**/b/**/c");
        assert_eq!(scoped.prefix, "a/");
        assert_eq!(scoped.infix, "b/");
        assert_eq!(scoped.suffix, "c");
        assert!(scoped.may_match("a/b/c"));
        assert!(scoped.may_match("a/x/b/y/c"));
        assert!(!scoped.may_match("a/x/c"));
    }

    #[test]
    fn literal_filter_agrees_with_glob_match_across_edge_syntax_cases() {
        let cases = [
            ("**/ios/**/*.mode1v3", "ios/a.mode1v3", true),
            ("**/ios/**/*.mode1v3", "ios/.mode1v3", true),
            ("**/ios/**/*.mode1v3", "app/ios/x/y/z.mode1v3", true),
            ("**/ios/**/*.mode1v3", "app/android/x.mode1v3", false),
            ("*.[Cc]ache", "foo.cache", true),
            ("*.[Cc]ache", "foo.Cache", true),
            ("*.[Cc]ache", ".cache", true),
            ("*.[Cc]ache", "mustache", false),
            ("**/ModelManifest.xml", "ModelManifest.xml", true),
            ("**/ModelManifest.xml", "sub/ModelManifest.xml", true),
            ("a/**/b", "a/b", true),
            ("a/**/b", "a/x/y/b", true),
            ("a**/b", "a/b", true),
            ("a**/b", "ax/b", true),
            ("a**/b", "ab", false),
            ("**/[Pp]ackages/*", "Packages/foo", true),
            ("**/[Pp]ackages/*", "a/packages/bar", true),
            ("**/[Pp]ackages/*", "a/src/bar", false),
            ("a/{b,[}]}c", "a/bc", true),
            ("a/{b,[}]}c", "a/}c", true),
            ("a/{b,[}]}c", "a/xc", false),
            ("foo\\*bar?baz", "foo*barXbaz", true),
            ("foo\\*bar?baz", "fooxbarXbaz", false),
            (
                "**/ios/Runner/GeneratedPluginRegistrant.*",
                "ios/Runner/GeneratedPluginRegistrant.h",
                true,
            ),
            (
                "**/ios/Runner/GeneratedPluginRegistrant.*",
                "packages/flutter/lib/flutter.dart",
                false,
            ),
        ];

        for (pattern, path, expected) in cases {
            assert_eq!(
                glob_match(pattern, path),
                expected,
                "pattern={pattern:?} path={path:?}"
            );
            if expected {
                let filter = LiteralFilter::extract(pattern);
                assert!(
                    filter.may_match(path),
                    "prefilter rejected matching path: pattern={pattern:?} path={path:?} filter={filter:?}"
                );
            }
        }
    }
}
