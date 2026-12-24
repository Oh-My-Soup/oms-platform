//! Confined recursive directory walker and non-backtracking glob matcher.
//!
//! Traversal runs strictly relative to open directory handles (`ConfinedRoot` / [`SafeDir`]),
//! using `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` on Linux,
//! `openat(O_NOFOLLOW)` on macOS, and `NtCreateFile(FILE_OPEN_REPARSE_POINT)` on Windows.
//!
//! Symlink following is hard-blocked (`follow_symlinks: false` default; setting
//! `follow_symlinks: true` fails closed with [`FsSafeError::SymlinkBlocked`]) so a walk can
//! never escape the confined root.

mod glob;

use std::{cmp::Ordering, collections::VecDeque, io::Read};

use self::glob::ExcludeRule;
pub use self::glob::glob_match;
use crate::{
    error::FsSafeError,
    handle::{DirHandle, RawDirEntry},
    path::MAX_PATH_DEPTH,
    root::{ConfinedRoot, EntryKind},
};

/// Ergonomic alias for [`ConfinedRoot`] used by confined recursive walk callers.
pub type SafeDir = ConfinedRoot;

/// Default maximum directory depth for [`WalkConfig`].
pub const DEFAULT_WALK_MAX_DEPTH: usize = 32;

/// Default maximum emitted entry count for [`WalkConfig`].
pub const DEFAULT_WALK_MAX_ENTRIES: usize = 10_000;

/// Maximum bytes read from any single `.gitignore` file during confined walks.
const MAX_GITIGNORE_BYTES: usize = 64 * 1024;

/// Maximum total stacked `.gitignore` rules kept active across nested directories.
const MAX_STACKED_GITIGNORE_RULES: usize = 2_048;

/// Maximum raw entries read from a single directory listing call.
const MAX_ENTRIES_PER_DIR: usize = 100_000;

/// Maximum total scanned entries before failing/truncating to prevent `DoS` on excluded trees.
const MAX_SCAN_BUDGET_CEILING: usize = 200_000;

/// Configuration for [`walk_confined`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkConfig {
    /// Maximum traversal depth beneath the root (`1` = immediate children of root, `2` = one
    /// subdirectory deep, capped at [`MAX_PATH_DEPTH`]).
    pub max_depth: usize,
    /// Maximum number of entries returned in [`WalkReport::entries`].
    pub max_entries: usize,
    /// Whether to follow symlinks. Defaults to `false`; setting `true` fails closed with
    /// [`FsSafeError::SymlinkBlocked`] because symlink traversal is hard-blocked in confined walks.
    pub follow_symlinks: bool,
    /// Whether dot-prefixed entries (such as `.env` or `.github`) are included.
    pub include_hidden: bool,
    /// Glob exclusion patterns (supporting `*`, `**`, `?`, `[abc]`, `{a,b}`, and `!` negation).
    pub exclude_patterns: Vec<String>,
    /// Whether to skip `.git` directories and honor `.gitignore` files encountered during traversal
    /// (read strictly via confined directory handles without following symlinks).
    pub respect_gitignore_names: bool,
}

impl Default for WalkConfig {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_WALK_MAX_DEPTH,
            max_entries: DEFAULT_WALK_MAX_ENTRIES,
            follow_symlinks: false,
            include_hidden: false,
            exclude_patterns: Vec::new(),
            respect_gitignore_names: true,
        }
    }
}

/// Metadata for a single entry returned by [`walk_confined`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkEntry {
    /// Forward-slash-separated relative path beneath the confined root.
    pub rel_path: String,
    /// Entry classification obtained without dereferencing symlinks.
    pub file_type: EntryKind,
    /// Regular file size in bytes (`0` for directories, symlinks, and special files).
    pub byte_len: u64,
    /// Last modification timestamp in whole seconds since Unix epoch, if available.
    pub modified_unix_secs: Option<u64>,
}

/// Reason why a [`WalkReport`] was truncated before visiting the entire tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkLimitReason {
    /// Stopped because [`WalkConfig::max_entries`] was reached.
    MaxEntries,
    /// One or more directories were not descended into because [`WalkConfig::max_depth`] was
    /// reached.
    MaxDepth,
    /// Stopped because the internal scanned-entry safety budget was exhausted.
    MaxScannedEntries,
}

/// Result of [`walk_confined`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkReport {
    /// Collected entries in deterministic lexical DFS order (unless re-sorted by caller).
    pub entries: Vec<WalkEntry>,
    /// `true` if one or more entries or subdirectories were omitted due to a bound.
    pub truncated: bool,
    /// Primary bound that caused truncation, or `None` when the walk completed fully.
    pub limit_reason: Option<WalkLimitReason>,
}

impl WalkReport {
    /// Sorts [`Self::entries`] lexicographically by [`WalkEntry::rel_path`] ascending.
    pub fn sort_by_path(&mut self) {
        self.entries
            .sort_by(|left, right| left.rel_path.cmp(&right.rel_path));
    }

    /// Sorts [`Self::entries`] by [`WalkEntry::modified_unix_secs`] descending (newest first,
    /// `None` last), breaking ties lexicographically by [`WalkEntry::rel_path`] ascending.
    pub fn sort_by_modified_desc(&mut self) {
        self.entries.sort_by(compare_mtime_desc);
    }

    /// Sorts [`Self::entries`] by [`WalkEntry::modified_unix_secs`] ascending (oldest first,
    /// `None` last), breaking ties lexicographically by [`WalkEntry::rel_path`] ascending.
    pub fn sort_by_modified_asc(&mut self) {
        self.entries.sort_by(compare_mtime_asc);
    }
}

impl ConfinedRoot {
    /// Recursively walks this confined root according to `config`.
    ///
    /// Equivalent to [`walk_confined`].
    pub fn walk_confined(&self, config: &WalkConfig) -> Result<WalkReport, FsSafeError> {
        walk_confined(self, config)
    }
}

/// Recursively walks `root` strictly inside its open directory handle according to `config`.
///
/// Guarantees:
/// - Never follows symlinks, junctions, or magic links at any path component (`CS-85`).
/// - Fails closed with [`FsSafeError::SymlinkBlocked`] if `config.follow_symlinks` is `true` or
///   if a directory is swapped to a symlink during traversal.
/// - Uses an iterative directory-handle stack bounded to at most [`MAX_PATH_DEPTH`] open
///   descriptors so wide trees never exhaust file descriptors or stack space.
/// - Enforces [`WalkConfig::max_depth`], [`WalkConfig::max_entries`], and an internal scan
///   budget (`CS-37`).
pub fn walk_confined(root: &SafeDir, config: &WalkConfig) -> Result<WalkReport, FsSafeError> {
    if config.follow_symlinks {
        return Err(FsSafeError::SymlinkBlocked {
            path: "<root>".to_owned(),
        });
    }

    let exclude_rules = compile_exclude_patterns(&config.exclude_patterns)?;
    let effective_max_depth = config.max_depth.min(MAX_PATH_DEPTH);
    let scan_budget = config
        .max_entries
        .saturating_mul(16)
        .clamp(1_024, MAX_SCAN_BUDGET_CEILING);

    let root_handle = root.as_dir().reopen("")?;
    if effective_max_depth == 0 {
        let (probe, dir_truncated) = root_handle.into_entries_with_meta(1, "")?;
        let has_children = dir_truncated || !probe.is_empty();
        return Ok(WalkReport {
            entries: Vec::new(),
            truncated: has_children,
            limit_reason: has_children.then_some(WalkLimitReason::MaxDepth),
        });
    }

    let mut gitignore_rules: Vec<ExcludeRule> = Vec::new();
    let initial_frame = open_frame(
        root_handle,
        FrameSpec {
            rel_prefix: String::new(),
            depth: 0,
            inherited_config_excluded: false,
            inherited_gitignore_excluded: false,
            respect_gitignore_names: config.respect_gitignore_names,
            entry_limit: scan_budget.min(MAX_ENTRIES_PER_DIR),
        },
        &mut gitignore_rules,
    )?;

    let mut truncated = false;
    let mut limit_reason: Option<WalkLimitReason> = None;

    let mut stack = vec![initial_frame];
    let mut entries = Vec::with_capacity(config.max_entries.min(256));
    let mut scanned_count: usize = 0;

    'walk: while let Some(frame) = stack.last_mut() {
        let Some(raw) = frame.pending.pop_front() else {
            if let Some(popped) = stack.pop() {
                gitignore_rules.truncate(popped.prev_gitignore_len);
                if popped.dir_truncated {
                    truncated = true;
                    if scanned_count >= scan_budget {
                        limit_reason = Some(WalkLimitReason::MaxScannedEntries);
                        break 'walk;
                    }
                    limit_reason.get_or_insert(WalkLimitReason::MaxScannedEntries);
                }
            }
            continue;
        };

        scanned_count = scanned_count.saturating_add(1);
        if scanned_count > scan_budget {
            truncated = true;
            limit_reason = Some(WalkLimitReason::MaxScannedEntries);
            break 'walk;
        }

        if !config.include_hidden && raw.name.starts_with('.') {
            continue;
        }
        if config.respect_gitignore_names && raw.name == ".git" {
            continue;
        }

        let rel_path = if frame.rel_prefix.is_empty() {
            raw.name.clone()
        } else {
            format!("{}/{}", frame.rel_prefix, raw.name)
        };
        let is_dir = raw.kind == EntryKind::Directory;
        let child_depth = frame.depth.saturating_add(1);

        let excluded_by_config = is_excluded_by_rules(
            &exclude_rules,
            &rel_path,
            &raw.name,
            is_dir,
            frame.inherited_config_excluded,
        );
        let excluded_by_gitignore = config.respect_gitignore_names
            && is_excluded_by_rules(
                &gitignore_rules,
                &rel_path,
                &raw.name,
                is_dir,
                frame.inherited_gitignore_excluded,
            );

        if excluded_by_config || excluded_by_gitignore {
            // Under gitignore semantics, never descend into directories excluded by `.gitignore`.
            // For directories excluded solely by `exclude_patterns`, descend only when an explicit
            // path-scoped `!` rule in `exclude_patterns` targets a descendant beneath `rel_path`.
            if is_dir
                && !excluded_by_gitignore
                && child_depth < effective_max_depth
                && may_unexclude_descendant(&exclude_rules, &rel_path)
            {
                let remaining_budget = scan_budget.saturating_sub(scanned_count);
                let spec = FrameSpec {
                    rel_prefix: rel_path,
                    depth: child_depth,
                    inherited_config_excluded: true,
                    inherited_gitignore_excluded: false,
                    respect_gitignore_names: config.respect_gitignore_names,
                    entry_limit: remaining_budget.min(MAX_ENTRIES_PER_DIR),
                };
                if let Some(child_frame) =
                    open_child_frame(&frame.dir, &raw.name, spec, &mut gitignore_rules)?
                {
                    stack.push(child_frame);
                    prune_stack_to_budget(&mut stack, remaining_budget);
                }
            }
            continue;
        }

        if entries.len() >= config.max_entries {
            truncated = true;
            limit_reason = Some(WalkLimitReason::MaxEntries);
            break 'walk;
        }

        entries.push(WalkEntry {
            rel_path: rel_path.clone(),
            file_type: raw.kind,
            byte_len: if raw.kind == EntryKind::File {
                raw.size_bytes
            } else {
                0
            },
            modified_unix_secs: raw.modified_unix_secs,
        });

        if is_dir {
            if child_depth >= effective_max_depth {
                truncated = true;
                limit_reason.get_or_insert(WalkLimitReason::MaxDepth);
                continue;
            }
            let remaining_budget = scan_budget.saturating_sub(scanned_count);
            let spec = FrameSpec {
                rel_prefix: rel_path,
                depth: child_depth,
                inherited_config_excluded: false,
                inherited_gitignore_excluded: false,
                respect_gitignore_names: config.respect_gitignore_names,
                entry_limit: remaining_budget.min(MAX_ENTRIES_PER_DIR),
            };
            if let Some(child_frame) =
                open_child_frame(&frame.dir, &raw.name, spec, &mut gitignore_rules)?
            {
                stack.push(child_frame);
                prune_stack_to_budget(&mut stack, remaining_budget);
            }
        }
    }

    Ok(WalkReport {
        entries,
        truncated,
        limit_reason,
    })
}

struct DirFrame {
    dir: DirHandle,
    rel_prefix: String,
    depth: usize,
    inherited_config_excluded: bool,
    inherited_gitignore_excluded: bool,
    pending: VecDeque<RawDirEntry>,
    dir_truncated: bool,
    prev_gitignore_len: usize,
}

struct FrameSpec {
    rel_prefix: String,
    depth: usize,
    inherited_config_excluded: bool,
    inherited_gitignore_excluded: bool,
    respect_gitignore_names: bool,
    entry_limit: usize,
}

fn open_frame(
    dir: DirHandle,
    spec: FrameSpec,
    gitignore_rules: &mut Vec<ExcludeRule>,
) -> Result<DirFrame, FsSafeError> {
    let prev_gitignore_len = gitignore_rules.len();
    if spec.respect_gitignore_names {
        load_gitignore_rules(&dir, &spec.rel_prefix, gitignore_rules);
    }

    let listing_handle = dir.reopen(&spec.rel_prefix)?;
    let (entries, dir_truncated) =
        listing_handle.into_entries_with_meta(spec.entry_limit, &spec.rel_prefix)?;
    Ok(DirFrame {
        dir,
        rel_prefix: spec.rel_prefix,
        depth: spec.depth,
        inherited_config_excluded: spec.inherited_config_excluded,
        inherited_gitignore_excluded: spec.inherited_gitignore_excluded,
        pending: VecDeque::from(entries),
        dir_truncated,
        prev_gitignore_len,
    })
}

fn open_child_frame(
    parent: &DirHandle,
    name: &str,
    spec: FrameSpec,
    gitignore_rules: &mut Vec<ExcludeRule>,
) -> Result<Option<DirFrame>, FsSafeError> {
    let child_dir = match parent.open_dir(name, &spec.rel_prefix) {
        Ok(dir) => dir,
        // Entry disappeared concurrently between directory listing and open.
        Err(FsSafeError::NotFound { .. }) => return Ok(None),
        Err(error) => return Err(error),
    };
    open_frame(child_dir, spec, gitignore_rules).map(Some)
}

/// Bounds total buffered [`RawDirEntry`] items across all frames on the DFS stack to at most
/// `remaining_budget` (`CS-37`).
///
/// Because DFS consumes frames LIFO (deepest frame first) and every buffered entry consumes one
/// unit of `scan_budget`, ancestor tail entries beyond `remaining_budget` can never be visited
/// before `MaxScannedEntries` terminates traversal. Dropping them immediately bounds heap memory
/// across arbitrary nesting depths while preserving exact output and truncation semantics.
fn prune_stack_to_budget(stack: &mut [DirFrame], remaining_budget: usize) {
    let mut budget_left = remaining_budget;
    for frame in stack.iter_mut().rev() {
        if frame.pending.len() <= budget_left {
            budget_left = budget_left.saturating_sub(frame.pending.len());
        } else {
            frame.pending.truncate(budget_left);
            frame.pending.shrink_to_fit();
            frame.dir_truncated = true;
            budget_left = 0;
        }
    }
}

fn compile_exclude_patterns(patterns: &[String]) -> Result<Vec<ExcludeRule>, FsSafeError> {
    let mut compiled = Vec::with_capacity(patterns.len());
    for pattern in patterns {
        let rule = ExcludeRule::parse(pattern, None).ok_or_else(|| FsSafeError::InvalidPath {
            path: pattern.clone(),
            reason: "invalid exclude glob pattern".to_owned(),
        })?;
        compiled.push(rule);
    }
    Ok(compiled)
}

fn load_gitignore_rules(dir: &DirHandle, rel_prefix: &str, out_rules: &mut Vec<ExcludeRule>) {
    if out_rules.len() >= MAX_STACKED_GITIGNORE_RULES {
        return;
    }
    let gitignore_path = if rel_prefix.is_empty() {
        ".gitignore".to_owned()
    } else {
        format!("{rel_prefix}/.gitignore")
    };
    let Ok((file, _)) = dir.open_file(".gitignore", &gitignore_path) else {
        return;
    };

    let mut content = Vec::new();
    let limit = u64::try_from(MAX_GITIGNORE_BYTES).unwrap_or(u64::MAX);
    if file.take(limit).read_to_end(&mut content).is_err() {
        return;
    }
    let Ok(text) = std::str::from_utf8(&content) else {
        return;
    };

    let prefix_opt = (!rel_prefix.is_empty()).then_some(rel_prefix);
    for raw_line in text.lines() {
        if out_rules.len() >= MAX_STACKED_GITIGNORE_RULES {
            break;
        }
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rule) = ExcludeRule::parse(trimmed, prefix_opt) {
            out_rules.push(rule);
        }
    }
}

fn is_excluded_by_rules(
    rules: &[ExcludeRule],
    rel_path: &str,
    basename: &str,
    is_dir: bool,
    initial_excluded: bool,
) -> bool {
    let mut excluded = initial_excluded;
    for rule in rules {
        if rule.matches(rel_path, basename, is_dir) {
            excluded = !rule.negated;
        }
    }
    excluded
}

fn may_unexclude_descendant(config_rules: &[ExcludeRule], dir_rel_path: &str) -> bool {
    config_rules
        .iter()
        .any(|rule| rule.may_unexclude_descendant_of(dir_rel_path))
}

fn compare_mtime_desc(left: &WalkEntry, right: &WalkEntry) -> Ordering {
    match (left.modified_unix_secs, right.modified_unix_secs) {
        (Some(left_ts), Some(right_ts)) => right_ts
            .cmp(&left_ts)
            .then_with(|| left.rel_path.cmp(&right.rel_path)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => left.rel_path.cmp(&right.rel_path),
    }
}

fn compare_mtime_asc(left: &WalkEntry, right: &WalkEntry) -> Ordering {
    match (left.modified_unix_secs, right.modified_unix_secs) {
        (Some(left_ts), Some(right_ts)) => left_ts
            .cmp(&right_ts)
            .then_with(|| left.rel_path.cmp(&right.rel_path)),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => left.rel_path.cmp(&right.rel_path),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_entries(count: usize, prefix: &str) -> VecDeque<RawDirEntry> {
        (0..count)
            .map(|index| RawDirEntry {
                name: format!("{prefix}_{index:04}"),
                kind: EntryKind::File,
                size_bytes: 1,
                modified_unix_secs: None,
            })
            .collect()
    }

    #[test]
    fn prune_stack_to_budget_caps_total_live_entries_across_nested_frames() {
        let root_dir = std::env::temp_dir();
        let make_frame = |depth: usize, count: usize, label: &str| DirFrame {
            dir: DirHandle::open_root(&root_dir).unwrap(),
            rel_prefix: label.to_owned(),
            depth,
            inherited_config_excluded: false,
            inherited_gitignore_excluded: false,
            pending: synthetic_entries(count, label),
            dir_truncated: false,
            prev_gitignore_len: 0,
        };

        let mut stack = vec![
            make_frame(0, 500, "d0"),
            make_frame(1, 500, "d1"),
            make_frame(2, 400, "d2"),
            make_frame(3, 300, "d3"),
        ];

        // With remaining budget 750:
        // d3 (top) keeps 300 (budget left 450),
        // d2 keeps 400 (budget left 50),
        // d1 keeps 50 and is marked truncated (budget left 0),
        // d0 keeps 0 and is marked truncated.
        prune_stack_to_budget(&mut stack, 750);

        let total_buffered: usize = stack.iter().map(|frame| frame.pending.len()).sum();
        assert_eq!(total_buffered, 750);
        assert_eq!(stack[3].pending.len(), 300);
        assert!(!stack[3].dir_truncated);
        assert_eq!(stack[2].pending.len(), 400);
        assert!(!stack[2].dir_truncated);
        assert_eq!(stack[1].pending.len(), 50);
        assert!(stack[1].dir_truncated);
        assert_eq!(stack[0].pending.len(), 0);
        assert!(stack[0].dir_truncated);
    }
}
