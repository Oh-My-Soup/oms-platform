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

use self::glob::{ExcludeRule, GlobScratch, MatchBudget, MatchBudgetExceeded};
pub use self::glob::{MAX_GLOB_MATCH_STEPS, glob_match};
use crate::{
    error::FsSafeError,
    handle::{DirHandle, RawDirEntry},
    path::{MAX_PATH_DEPTH, validate_relative_path},
    root::{ConfinedDir, ConfinedRoot, EntryKind},
};

/// Ergonomic alias for [`ConfinedRoot`] used by confined recursive walk callers.
pub type SafeDir = ConfinedRoot;

/// Default maximum directory depth for [`WalkConfig`].
pub const DEFAULT_WALK_MAX_DEPTH: usize = 32;

/// Default maximum emitted entry count for [`WalkConfig`].
pub const DEFAULT_WALK_MAX_ENTRIES: usize = 10_000;

/// Maximum number of non-fatal [`WalkProblem`] records retained in [`WalkReport::problems`]
/// (`CS-37`). Additional problems are counted in [`WalkReport::omitted_problems`].
pub const MAX_WALK_PROBLEMS: usize = 256;

/// Maximum bytes read from any single `.gitignore` file during confined walks.
const MAX_GITIGNORE_BYTES: usize = 64 * 1024;

/// Maximum total stacked `.gitignore` rules kept active across nested directories.
const MAX_STACKED_GITIGNORE_RULES: usize = 2_048;

/// Maximum raw entries read from a single directory listing call.
const MAX_ENTRIES_PER_DIR: usize = 100_000;

/// Maximum total scanned entries before failing/truncating to prevent `DoS` on excluded trees.
const MAX_SCAN_BUDGET_CEILING: usize = 200_000;

/// Configuration for [`walk_confined`] and [`walk_confined_from`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkConfig {
    /// Maximum traversal depth beneath the start directory (`1` = immediate children of start,
    /// `2` = one subdirectory deep, capped at [`MAX_PATH_DEPTH`]).
    pub max_depth: usize,
    /// Maximum number of entries returned in [`WalkReport::entries`].
    pub max_entries: usize,
    /// Whether to follow symlinks. Defaults to `false`; setting `true` fails closed with
    /// [`FsSafeError::SymlinkBlocked`] because symlink traversal is hard-blocked in confined walks.
    pub follow_symlinks: bool,
    /// Whether dot-prefixed entries (such as `.env` or `.github`) are included below the start
    /// directory.
    pub include_hidden: bool,
    /// Glob exclusion patterns (supporting `*`, `**`, `?`, `[abc]`, `{a,b}`, and `!` negation).
    pub exclude_patterns: Vec<String>,
    /// Whether to skip `.git` directories and honor `.gitignore` files encountered below the start
    /// directory (read strictly via confined directory handles without following symlinks).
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

/// Metadata for a single entry returned by [`walk_confined`] or [`walk_confined_from`].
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
    /// Stopped because the deterministic glob-matcher transition budget ([`MAX_GLOB_MATCH_STEPS`])
    /// was exhausted (`CS-37`).
    MaxMatchSteps,
}

/// Classification of a non-fatal problem recorded during a confined walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkProblemReason {
    /// A subdirectory below start could not be opened or listed due to OS permissions.
    PermissionDenied,
    /// A subdirectory below start was replaced by a symlink, junction, or magic link during
    /// traversal and was skipped without following it.
    SymlinkBlocked,
    /// A subdirectory below start could not be opened or listed due to another filesystem error,
    /// or because its name is not Unicode.
    UnreadableDirectory,
    /// A `.gitignore` file exceeded the per-file byte limit; the trailing partial line and excess
    /// bytes were omitted (`CS-33`).
    GitignoreTruncated,
    /// One or more lines in a `.gitignore` file were not valid UTF-8 and were skipped while
    /// preserving the remaining valid rules (`CS-33`).
    GitignoreInvalidUtf8,
    /// A `.gitignore` file could not be opened or read (`CS-33`).
    GitignoreUnreadable,
    /// Active stacked `.gitignore` rules reached the rule limit and additional rules were dropped
    /// (`CS-33`).
    GitignoreRuleLimitExceeded,
    /// A rule line inside a `.gitignore` file could not be parsed as a valid glob pattern and was
    /// skipped (`CS-33`).
    GitignoreInvalidRule,
}

/// Non-fatal problem observed below the start directory during [`walk_confined`] /
/// [`walk_confined_from`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkProblem {
    /// Forward-slash-separated path relative to the confined root where the problem occurred.
    pub rel_path: String,
    /// Cause of the non-fatal problem.
    pub reason: WalkProblemReason,
}

/// Result of [`walk_confined`] or [`walk_confined_from`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkReport {
    /// Collected entries in deterministic lexical DFS order (unless re-sorted by caller).
    pub entries: Vec<WalkEntry>,
    /// `true` if one or more entries or subdirectories were omitted due to a bound.
    pub truncated: bool,
    /// Primary bound that caused truncation, or `None` when no bound stopped the walk. Directories
    /// that were skipped for another reason are in [`Self::problems`].
    pub limit_reason: Option<WalkLimitReason>,
    /// Non-fatal problems recorded below the start directory (capped at [`MAX_WALK_PROBLEMS`]).
    pub problems: Vec<WalkProblem>,
    /// Number of additional non-fatal problems omitted after [`MAX_WALK_PROBLEMS`] was reached.
    pub omitted_problems: usize,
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

    /// Recursively walks starting at `start_rel_path` beneath this confined root according to
    /// `config`.
    ///
    /// Equivalent to [`walk_confined_from`].
    pub fn walk_confined_from(
        &self,
        start_rel_path: &str,
        config: &WalkConfig,
    ) -> Result<WalkReport, FsSafeError> {
        walk_confined_from(self, start_rel_path, config)
    }
}

/// Recursively walks `root` strictly inside its open directory handle according to `config`.
///
/// Equivalent to `walk_confined_from(root, "", config)`.
pub fn walk_confined(root: &SafeDir, config: &WalkConfig) -> Result<WalkReport, FsSafeError> {
    walk_confined_from(root, "", config)
}

/// Recursively walks starting at `start_rel_path` beneath `root` strictly inside open directory
/// handles according to `config`.
///
/// Passing `""` starts at `root` itself. Any non-empty `start_rel_path` is validated with
/// [`validate_relative_path`] and opened strictly via confined directory handles (returning
/// [`FsSafeError::NotFound`], [`FsSafeError::NotADirectory`], [`FsSafeError::SymlinkBlocked`], or
/// [`FsSafeError::PermissionDenied`] if the start directory itself cannot be entered).
///
/// Guarantees:
/// - Hidden-file (`include_hidden`) and `.gitignore` rules apply only below `start_rel_path`, so
///   starting at a hidden or ignored directory (such as `".github"`) enters it normally.
/// - Returned [`WalkEntry::rel_path`] and [`WalkProblem::rel_path`] values remain relative to
///   `root`, while [`WalkConfig::max_depth`] counts depth beneath `start_rel_path`.
/// - Unreadable or concurrently symlink-swapped child directories below `start_rel_path` are
///   skipped and recorded in [`WalkReport::problems`] instead of aborting the walk.
/// - Never follows symlinks, junctions, or magic links at any path component (`CS-85`).
/// - Enforces [`WalkConfig::max_depth`], [`WalkConfig::max_entries`], scanned-entry budget, and
///   the deterministic [`MAX_GLOB_MATCH_STEPS`] transition budget (`CS-37`).
pub fn walk_confined_from(
    root: &SafeDir,
    start_rel_path: &str,
    config: &WalkConfig,
) -> Result<WalkReport, FsSafeError> {
    walk_confined_from_with_budget(root, start_rel_path, config, MAX_GLOB_MATCH_STEPS)
}

fn walk_confined_from_with_budget(
    root: &SafeDir,
    start_rel_path: &str,
    config: &WalkConfig,
    match_step_budget: usize,
) -> Result<WalkReport, FsSafeError> {
    if config.follow_symlinks {
        return Err(FsSafeError::SymlinkBlocked {
            path: if start_rel_path.is_empty() {
                "<root>".to_owned()
            } else {
                start_rel_path.to_owned()
            },
        });
    }

    let exclude_rules = compile_exclude_patterns(&config.exclude_patterns)?;
    let (start_handle, start_prefix) = open_start_dir(root, start_rel_path)?;

    let effective_max_depth = config.max_depth.min(MAX_PATH_DEPTH);
    let scan_budget = config
        .max_entries
        .saturating_mul(16)
        .clamp(1_024, MAX_SCAN_BUDGET_CEILING);

    if effective_max_depth == 0 {
        let (probe, dir_truncated) = start_handle.into_entries_with_meta(1, &start_prefix)?;
        let has_children = dir_truncated || !probe.is_empty();
        return Ok(WalkReport {
            entries: Vec::new(),
            truncated: has_children,
            limit_reason: has_children.then_some(WalkLimitReason::MaxDepth),
            problems: Vec::new(),
            omitted_problems: 0,
        });
    }

    let mut problems = ProblemRecorder::default();
    let mut gitignore_rules: Vec<ExcludeRule> = Vec::new();
    let initial_frame = open_frame(
        start_handle,
        FrameSpec {
            rel_prefix: start_prefix,
            depth: 0,
            inherited_config_excluded: false,
            inherited_gitignore_excluded: false,
            respect_gitignore_names: config.respect_gitignore_names,
            entry_limit: scan_budget.min(MAX_ENTRIES_PER_DIR),
        },
        &mut gitignore_rules,
        &mut problems,
    )?;

    let mut truncated = false;
    let mut limit_reason: Option<WalkLimitReason> = None;

    let mut stack = vec![initial_frame];
    let mut entries = Vec::with_capacity(config.max_entries.min(256));
    let mut scanned_count: usize = 0;
    let mut glob_scratch = GlobScratch::default();
    let mut match_budget = MatchBudget::new(match_step_budget);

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

        let Ok(excluded_by_config) = is_excluded_by_rules(
            &exclude_rules,
            &rel_path,
            &raw.name,
            is_dir,
            frame.inherited_config_excluded,
            &mut glob_scratch,
            &mut match_budget,
        ) else {
            truncated = true;
            limit_reason = Some(WalkLimitReason::MaxMatchSteps);
            break 'walk;
        };
        let excluded_by_gitignore = if config.respect_gitignore_names {
            let Ok(excluded) = is_excluded_by_rules(
                &gitignore_rules,
                &rel_path,
                &raw.name,
                is_dir,
                frame.inherited_gitignore_excluded,
                &mut glob_scratch,
                &mut match_budget,
            ) else {
                truncated = true;
                limit_reason = Some(WalkLimitReason::MaxMatchSteps);
                break 'walk;
            };
            excluded
        } else {
            false
        };

        // Under gitignore semantics, never descend into directories excluded by `.gitignore`.
        // For directories excluded solely by `exclude_patterns`, descend only when an explicit
        // path-scoped `!` rule in `exclude_patterns` targets a descendant beneath `rel_path`.
        let is_excluded = excluded_by_config || excluded_by_gitignore;
        let may_descend = is_dir
            && !excluded_by_gitignore
            && (!excluded_by_config || may_unexclude_descendant(&exclude_rules, &rel_path));

        if !is_excluded {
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
        }

        if !may_descend {
            continue;
        }

        if child_depth >= effective_max_depth {
            truncated = true;
            limit_reason.get_or_insert(WalkLimitReason::MaxDepth);
            continue;
        }

        // The shown name would open nothing or another directory.
        if !raw.has_exact_name {
            problems.record(rel_path, WalkProblemReason::UnreadableDirectory);
            continue;
        }

        let remaining_budget = scan_budget.saturating_sub(scanned_count);
        let spec = FrameSpec {
            rel_prefix: rel_path,
            depth: child_depth,
            inherited_config_excluded: excluded_by_config,
            inherited_gitignore_excluded: false,
            respect_gitignore_names: config.respect_gitignore_names,
            entry_limit: remaining_budget.min(MAX_ENTRIES_PER_DIR),
        };
        if let Some(child_frame) = open_child_frame(
            &frame.dir,
            &raw.name,
            spec,
            &mut gitignore_rules,
            &mut problems,
        ) {
            stack.push(child_frame);
            prune_stack_to_budget(&mut stack, remaining_budget);
        }
    }

    Ok(WalkReport {
        entries,
        truncated,
        limit_reason,
        problems: problems.items,
        omitted_problems: problems.omitted,
    })
}

fn open_start_dir(
    root: &SafeDir,
    start_rel_path: &str,
) -> Result<(DirHandle, String), FsSafeError> {
    if start_rel_path.is_empty() {
        return Ok((root.as_dir().reopen("")?, String::new()));
    }
    let components = validate_relative_path(start_rel_path)?;
    let normalized = components.join("/");
    let handle = match root.open_dirs(&components, start_rel_path)? {
        ConfinedDir::Root(root_handle) => root_handle.reopen("")?,
        ConfinedDir::Below(dir_handle) => dir_handle,
    };
    Ok((handle, normalized))
}

#[derive(Default)]
struct ProblemRecorder {
    items: Vec<WalkProblem>,
    omitted: usize,
}

impl ProblemRecorder {
    fn record(&mut self, rel_path: String, reason: WalkProblemReason) {
        if self.items.len() < MAX_WALK_PROBLEMS {
            self.items.push(WalkProblem { rel_path, reason });
        } else {
            self.omitted = self.omitted.saturating_add(1);
        }
    }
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
    problems: &mut ProblemRecorder,
) -> Result<DirFrame, FsSafeError> {
    let listing_handle = dir.reopen(&spec.rel_prefix)?;
    let (entries, dir_truncated) =
        listing_handle.into_entries_with_meta(spec.entry_limit, &spec.rel_prefix)?;

    let prev_gitignore_len = gitignore_rules.len();
    if spec.respect_gitignore_names {
        load_gitignore_rules(&dir, &spec.rel_prefix, gitignore_rules, problems);
    }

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
    problems: &mut ProblemRecorder,
) -> Option<DirFrame> {
    let child_dir = match parent.open_dir(name, &spec.rel_prefix) {
        Ok(dir) => dir,
        // Entry disappeared concurrently between directory listing and open.
        Err(FsSafeError::NotFound { .. }) => return None,
        Err(error) => {
            problems.record(spec.rel_prefix, classify_dir_error(&error));
            return None;
        }
    };
    let child_rel = spec.rel_prefix.clone();
    match open_frame(child_dir, spec, gitignore_rules, problems) {
        Ok(frame) => Some(frame),
        Err(FsSafeError::NotFound { .. }) => None,
        Err(error) => {
            problems.record(child_rel, classify_dir_error(&error));
            None
        }
    }
}

const fn classify_dir_error(error: &FsSafeError) -> WalkProblemReason {
    match error {
        FsSafeError::PermissionDenied { .. } => WalkProblemReason::PermissionDenied,
        FsSafeError::SymlinkBlocked { .. } => WalkProblemReason::SymlinkBlocked,
        FsSafeError::InvalidPath { .. }
        | FsSafeError::AbsolutePathNotAllowed { .. }
        | FsSafeError::PathTraversal { .. }
        | FsSafeError::ReservedMetadataPath { .. }
        | FsSafeError::PathEscape { .. }
        | FsSafeError::NotARegularFile { .. }
        | FsSafeError::NotADirectory { .. }
        | FsSafeError::NotFound { .. }
        | FsSafeError::AlreadyExists { .. }
        | FsSafeError::UnsupportedEntryType { .. }
        | FsSafeError::DuplicateArchivePath { .. }
        | FsSafeError::CaseCollision { .. }
        | FsSafeError::PathConflict { .. }
        | FsSafeError::ArchiveLimitExceeded { .. }
        | FsSafeError::InvalidArchive { .. }
        | FsSafeError::Io { .. } => WalkProblemReason::UnreadableDirectory,
    }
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

fn load_gitignore_rules(
    dir: &DirHandle,
    rel_prefix: &str,
    out_rules: &mut Vec<ExcludeRule>,
    problems: &mut ProblemRecorder,
) {
    let gitignore_path = if rel_prefix.is_empty() {
        ".gitignore".to_owned()
    } else {
        format!("{rel_prefix}/.gitignore")
    };
    let file = match dir.open_file(".gitignore", &gitignore_path) {
        Ok((file, _)) => file,
        Err(FsSafeError::NotFound { .. }) => return,
        Err(_) => {
            problems.record(gitignore_path, WalkProblemReason::GitignoreUnreadable);
            return;
        }
    };

    let mut content = Vec::new();
    let read_limit = u64::try_from(MAX_GITIGNORE_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    if file.take(read_limit).read_to_end(&mut content).is_err() {
        problems.record(gitignore_path, WalkProblemReason::GitignoreUnreadable);
        return;
    }

    let parse_slice = if content.len() > MAX_GITIGNORE_BYTES {
        problems.record(
            gitignore_path.clone(),
            WalkProblemReason::GitignoreTruncated,
        );
        let capped = content.get(..MAX_GITIGNORE_BYTES).unwrap_or(&content);
        match capped.iter().rposition(|byte| *byte == b'\n') {
            Some(last_newline) => capped.get(..last_newline).unwrap_or(&[]),
            None => &[],
        }
    } else {
        content.as_slice()
    };

    let prefix_opt = (!rel_prefix.is_empty()).then_some(rel_prefix);
    let mut recorded_invalid_utf8 = false;
    let mut recorded_invalid_rule = false;
    for raw_line in parse_slice.split(|byte| *byte == b'\n') {
        let line_bytes = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let Ok(line) = std::str::from_utf8(line_bytes) else {
            if !recorded_invalid_utf8 {
                problems.record(
                    gitignore_path.clone(),
                    WalkProblemReason::GitignoreInvalidUtf8,
                );
                recorded_invalid_utf8 = true;
            }
            continue;
        };
        let pattern = trim_gitignore_line(line);
        if pattern.is_empty() || pattern.starts_with('#') {
            continue;
        }
        let Some(rule) = ExcludeRule::parse(pattern, prefix_opt) else {
            if !recorded_invalid_rule {
                problems.record(
                    gitignore_path.clone(),
                    WalkProblemReason::GitignoreInvalidRule,
                );
                recorded_invalid_rule = true;
            }
            continue;
        };
        if out_rules.len() >= MAX_STACKED_GITIGNORE_RULES {
            problems.record(
                gitignore_path,
                WalkProblemReason::GitignoreRuleLimitExceeded,
            );
            break;
        }
        out_rules.push(rule);
    }
}

/// Cuts the trailing spaces of a `.gitignore` line, except for one that a backslash escapes.
fn trim_gitignore_line(line: &str) -> &str {
    let trimmed = line.trim_end_matches(' ');
    let backslashes = trimmed
        .bytes()
        .rev()
        .take_while(|byte| *byte == b'\\')
        .count();
    if backslashes.is_multiple_of(2) {
        return trimmed;
    }

    line.get(..trimmed.len().saturating_add(1))
        .unwrap_or(trimmed)
}

fn is_excluded_by_rules(
    rules: &[ExcludeRule],
    rel_path: &str,
    basename: &str,
    is_dir: bool,
    initial_excluded: bool,
    scratch: &mut GlobScratch,
    budget: &mut MatchBudget,
) -> Result<bool, MatchBudgetExceeded> {
    let mut excluded = initial_excluded;
    for rule in rules {
        if rule.matches_with_budget(rel_path, basename, is_dir, scratch, budget)? {
            excluded = !rule.negated;
        }
    }
    Ok(excluded)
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
                has_exact_name: true,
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

    #[test]
    fn rules_also_apply_to_paths_that_are_longer_than_a_path_argument_can_be() {
        let dir = format!("{}/", "d".repeat(240)).repeat(17);
        let rel_path = format!("{dir}secret.tmp");

        for pattern in ["*.tmp", "**/secret.*", "d*/**"] {
            let rule = ExcludeRule::parse(pattern, None).unwrap();
            let matched = rule.matches_with_budget(
                &rel_path,
                "secret.tmp",
                false,
                &mut GlobScratch::default(),
                &mut MatchBudget::new(MAX_GLOB_MATCH_STEPS),
            );
            assert_eq!(matched, Ok(true), "{pattern}");
        }
    }

    #[test]
    fn problem_recorder_caps_retained_problems_and_counts_omitted() {
        let mut recorder = ProblemRecorder::default();
        for index in 0..(MAX_WALK_PROBLEMS + 17) {
            recorder.record(format!("dir_{index}"), WalkProblemReason::PermissionDenied);
        }
        assert_eq!(recorder.items.len(), MAX_WALK_PROBLEMS);
        assert_eq!(recorder.omitted, 17);
    }

    #[test]
    fn walk_confined_from_with_budget_stops_on_max_match_steps_for_infix_and_contains_rules() {
        use std::{
            fmt::Write as _,
            fs,
            path::PathBuf,
            sync::atomic::{AtomicU64, Ordering},
        };

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                drop(fs::remove_dir_all(&self.0));
            }
        }

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let make_temp = |label: &str| {
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "oms-fs-safe-walk-unit-{label}-{}-{id}",
                std::process::id()
            ));
            drop(fs::remove_dir_all(&dir));
            fs::create_dir_all(&dir).unwrap();
            TempDirGuard(dir)
        };

        // 1. Hostile globstar infix rules (`/**/?aaaa...a?`) over a nested path must charge
        //    `text.len()` before searching for `infix` so a small step budget stops with
        //    `MaxMatchSteps` (whereas unbudgeted infix scanning would only consume ~100 steps).
        let ws_infix = make_temp("infix-budget");
        let deep = ws_infix
            .0
            .join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        fs::create_dir_all(&deep).unwrap();
        let mut infix_rules = String::new();
        for idx in 0..12_usize {
            writeln!(infix_rules, "/**/?aaaaaaaabaaaaaaaaaaaaaa_{idx:02}?").unwrap();
        }
        fs::write(ws_infix.0.join(".gitignore"), &infix_rules).unwrap();
        for idx in 0..10_usize {
            fs::write(deep.join(format!("aaaaaaaaaaaaaaaa_{idx:02}.txt")), b"x").unwrap();
        }
        let infix_root = SafeDir::open(&ws_infix.0).unwrap();
        let infix_report =
            walk_confined_from_with_budget(&infix_root, "", &WalkConfig::default(), 2_000).unwrap();
        assert!(infix_report.truncated);
        assert_eq!(
            infix_report.limit_reason,
            Some(WalkLimitReason::MaxMatchSteps)
        );

        // 2. `RuleMatcher::Contains` (`*needle*`) must also charge `target.len()` against the
        //    step budget before scanning long filenames.
        let ws_contains = make_temp("contains-budget");
        let mut contains_rules = String::new();
        for idx in 0..12_usize {
            writeln!(contains_rules, "*aaaaaaaabaaaaaaaaaaaaaa_{idx:02}*").unwrap();
        }
        fs::write(ws_contains.0.join(".gitignore"), &contains_rules).unwrap();
        let long_stem = "a".repeat(80);
        for idx in 0..10_usize {
            fs::write(
                ws_contains.0.join(format!("{long_stem}_{idx:02}.txt")),
                b"x",
            )
            .unwrap();
        }
        let contains_root = SafeDir::open(&ws_contains.0).unwrap();
        let contains_report =
            walk_confined_from_with_budget(&contains_root, "", &WalkConfig::default(), 2_000)
                .unwrap();
        assert!(contains_report.truncated);
        assert_eq!(
            contains_report.limit_reason,
            Some(WalkLimitReason::MaxMatchSteps)
        );
    }
}
