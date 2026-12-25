//! Behavior-named integration tests for confined recursive walk and glob matching.

use std::{
    fmt::Write as _,
    fs::{self, File},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime},
};

use oms_platform_fs_safe::{
    EntryKind, FsSafeError, SafeDir, WalkConfig, WalkLimitReason, WalkProblem, WalkProblemReason,
    glob_match, walk_confined, walk_confined_from,
};

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "oms-fs-safe-walk-{label}-{}-{id}",
            std::process::id()
        ));
        if path.exists() {
            assert!(
                fs::remove_dir_all(&path).is_ok(),
                "remove stale temp workspace {}",
                path.display()
            );
        }
        assert!(
            fs::create_dir_all(&path).is_ok(),
            "create temp workspace {}",
            path.display()
        );
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        if self.path.exists() {
            drop(fs::remove_dir_all(&self.path));
        }
    }
}

#[test]
fn walk_confined_traverses_nested_directories_and_respects_hidden_and_gitignore() {
    let ws = TempWorkspace::new("nested");
    fs::create_dir_all(ws.path().join("src/nested")).unwrap();
    fs::create_dir_all(ws.path().join(".hidden_dir")).unwrap();
    fs::create_dir_all(ws.path().join(".git/objects")).unwrap();
    fs::create_dir_all(ws.path().join("build")).unwrap();

    fs::write(ws.path().join("README.md"), b"hello").unwrap();
    fs::write(ws.path().join("src/lib.rs"), b"pub fn hi() {}").unwrap();
    fs::write(ws.path().join("src/nested/mod_a.rs"), b"// nested").unwrap();
    fs::write(ws.path().join(".secret"), b"hidden").unwrap();
    fs::write(ws.path().join(".hidden_dir/inside.txt"), b"hidden").unwrap();
    fs::write(ws.path().join(".git/HEAD"), b"ref: refs/heads/main").unwrap();
    fs::write(ws.path().join("debug.log"), b"ignored").unwrap();
    fs::write(ws.path().join("important.log"), b"keep").unwrap();
    fs::write(ws.path().join("build/artifact.o"), b"bin").unwrap();
    fs::write(
        ws.path().join(".gitignore"),
        b"# comment\n*.log\n!important.log\nbuild/\n",
    )
    .unwrap();

    let root = SafeDir::open(ws.path()).unwrap();
    let report = walk_confined(&root, &WalkConfig::default()).unwrap();
    assert!(!report.truncated);
    assert_eq!(report.limit_reason, None);

    let paths: Vec<&str> = report
        .entries
        .iter()
        .map(|entry| entry.rel_path.as_str())
        .collect();
    assert_eq!(
        paths,
        vec![
            "README.md",
            "important.log",
            "src",
            "src/lib.rs",
            "src/nested",
            "src/nested/mod_a.rs",
        ]
    );

    let readme = report
        .entries
        .iter()
        .find(|entry| entry.rel_path == "README.md")
        .unwrap();
    assert_eq!(readme.file_type, EntryKind::File);
    assert_eq!(readme.byte_len, 5);
    assert!(readme.modified_unix_secs.is_some());

    let src_dir = report
        .entries
        .iter()
        .find(|entry| entry.rel_path == "src")
        .unwrap();
    assert_eq!(src_dir.file_type, EntryKind::Directory);
    assert_eq!(src_dir.byte_len, 0);

    // Enabling include_hidden includes dot-entries while still skipping .git when
    // respect_gitignore_names is true.
    let hidden_cfg = WalkConfig {
        include_hidden: true,
        ..WalkConfig::default()
    };
    let hidden_report = root.walk_confined(&hidden_cfg).unwrap();
    let hidden_paths: Vec<&str> = hidden_report
        .entries
        .iter()
        .map(|entry| entry.rel_path.as_str())
        .collect();
    assert!(hidden_paths.contains(&".secret"));
    assert!(hidden_paths.contains(&".gitignore"));
    assert!(hidden_paths.contains(&".hidden_dir/inside.txt"));
    assert!(
        !hidden_paths
            .iter()
            .any(|path| *path == ".git" || path.starts_with(".git/"))
    );

    // Disabling respect_gitignore_names with include_hidden includes .git and ignored files.
    let raw_cfg = WalkConfig {
        include_hidden: true,
        respect_gitignore_names: false,
        ..WalkConfig::default()
    };
    let raw_report = root.walk_confined(&raw_cfg).unwrap();
    let raw_paths: Vec<&str> = raw_report
        .entries
        .iter()
        .map(|entry| entry.rel_path.as_str())
        .collect();
    assert!(raw_paths.contains(&".git/HEAD"));
    assert!(raw_paths.contains(&"debug.log"));
    assert!(raw_paths.contains(&"build/artifact.o"));
}

#[test]
fn walk_confined_scopes_nested_gitignore_to_its_subtree_and_rejects_bad_exclude_globs() {
    let ws = TempWorkspace::new("nested-gitignore");
    fs::create_dir_all(ws.path().join("alpha/inner")).unwrap();
    fs::create_dir_all(ws.path().join("beta")).unwrap();
    fs::write(ws.path().join("alpha/.gitignore"), b"*.gen\n").unwrap();
    fs::write(ws.path().join("alpha/a.gen"), b"ignored").unwrap();
    fs::write(ws.path().join("alpha/inner/b.gen"), b"ignored").unwrap();
    fs::write(ws.path().join("alpha/keep.rs"), b"keep").unwrap();
    fs::write(ws.path().join("beta/c.gen"), b"visible").unwrap();

    let root = SafeDir::open(ws.path()).unwrap();
    let report = walk_confined(&root, &WalkConfig::default()).unwrap();
    let paths: Vec<&str> = report
        .entries
        .iter()
        .map(|entry| entry.rel_path.as_str())
        .collect();
    assert_eq!(
        paths,
        vec![
            "alpha",
            "alpha/inner",
            "alpha/keep.rs",
            "beta",
            "beta/c.gen",
        ]
    );

    let bad_cfg = WalkConfig {
        exclude_patterns: vec!["[unclosed".to_owned()],
        ..WalkConfig::default()
    };
    assert!(matches!(
        walk_confined(&root, &bad_cfg),
        Err(FsSafeError::InvalidPath { .. })
    ));
}

#[cfg(unix)]
#[test]
fn walk_confined_blocks_symlink_escape_and_rejects_follow_symlinks() {
    use std::os::unix::fs::symlink;

    let ws = TempWorkspace::new("symlink-root");
    let outside = TempWorkspace::new("symlink-outside");
    fs::write(outside.path().join("outside_secret.txt"), b"top-secret").unwrap();
    fs::write(ws.path().join("inside.txt"), b"ok").unwrap();

    symlink(outside.path(), ws.path().join("escape_dir")).unwrap();
    symlink(
        outside.path().join("outside_secret.txt"),
        ws.path().join("escape_file"),
    )
    .unwrap();

    let root = SafeDir::open(ws.path()).unwrap();

    // Default walk (follow_symlinks = false): never descends into symlinked outside directory and
    // never reveals any entry from outside the root.
    let report = walk_confined(&root, &WalkConfig::default()).unwrap();
    assert!(!report.truncated);
    assert!(
        !report
            .entries
            .iter()
            .any(|entry| entry.rel_path.contains("outside_secret"))
    );

    let dir_link = report
        .entries
        .iter()
        .find(|entry| entry.rel_path == "escape_dir")
        .unwrap();
    assert_eq!(dir_link.file_type, EntryKind::Symlink);
    assert_eq!(dir_link.byte_len, 0);

    // Explicitly requesting follow_symlinks = true fails closed with SymlinkBlocked.
    let follow_cfg = WalkConfig {
        follow_symlinks: true,
        ..WalkConfig::default()
    };
    assert!(matches!(
        walk_confined(&root, &follow_cfg),
        Err(FsSafeError::SymlinkBlocked { .. })
    ));
}

#[test]
fn walk_confined_records_and_orders_entries_by_modification_time() {
    let ws = TempWorkspace::new("mtime");

    let oldest = ws.path().join("alpha.txt");
    let middle = ws.path().join("beta.txt");
    let newest = ws.path().join("gamma.txt");

    for (path, secs) in [
        (&oldest, 1_700_000_100_u64),
        (&middle, 1_700_000_200_u64),
        (&newest, 1_700_000_300_u64),
    ] {
        let file = File::create(path).unwrap();
        file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
            .unwrap();
    }

    let root = SafeDir::open(ws.path()).unwrap();
    let mut report = walk_confined(&root, &WalkConfig::default()).unwrap();

    report.sort_by_modified_desc();
    let desc: Vec<(&str, Option<u64>)> = report
        .entries
        .iter()
        .map(|entry| (entry.rel_path.as_str(), entry.modified_unix_secs))
        .collect();
    assert_eq!(
        desc,
        vec![
            ("gamma.txt", Some(1_700_000_300)),
            ("beta.txt", Some(1_700_000_200)),
            ("alpha.txt", Some(1_700_000_100)),
        ]
    );

    report.sort_by_modified_asc();
    let asc: Vec<&str> = report
        .entries
        .iter()
        .map(|entry| entry.rel_path.as_str())
        .collect();
    assert_eq!(asc, vec!["alpha.txt", "beta.txt", "gamma.txt"]);
}

#[test]
fn walk_confined_enforces_max_entries_and_max_depth_bounds() {
    let ws = TempWorkspace::new("bounds");
    fs::create_dir_all(ws.path().join("d1/d2/d3")).unwrap();
    fs::write(ws.path().join("a.txt"), b"1").unwrap();
    fs::write(ws.path().join("b.txt"), b"2").unwrap();
    fs::write(ws.path().join("d1/c.txt"), b"3").unwrap();
    fs::write(ws.path().join("d1/d2/d.txt"), b"4").unwrap();
    fs::write(ws.path().join("d1/d2/d3/e.txt"), b"5").unwrap();

    let root = SafeDir::open(ws.path()).unwrap();

    // Enforce max_entries.
    let entries_cfg = WalkConfig {
        max_entries: 3,
        ..WalkConfig::default()
    };
    let entries_report = walk_confined(&root, &entries_cfg).unwrap();
    assert_eq!(entries_report.entries.len(), 3);
    assert!(entries_report.truncated);
    assert_eq!(
        entries_report.limit_reason,
        Some(WalkLimitReason::MaxEntries)
    );

    // Enforce max_depth = 2 (root children at depth 1 and d1 children at depth 2, but not d2's).
    let depth_cfg = WalkConfig {
        max_depth: 2,
        ..WalkConfig::default()
    };
    let depth_report = walk_confined(&root, &depth_cfg).unwrap();
    assert!(depth_report.truncated);
    assert_eq!(depth_report.limit_reason, Some(WalkLimitReason::MaxDepth));
    let depth_paths: Vec<&str> = depth_report
        .entries
        .iter()
        .map(|entry| entry.rel_path.as_str())
        .collect();
    assert_eq!(
        depth_paths,
        vec!["a.txt", "b.txt", "d1", "d1/c.txt", "d1/d2"]
    );

    // Depth 0 emits zero entries and marks MaxDepth truncation on a non-empty root.
    let zero_depth = walk_confined(
        &root,
        &WalkConfig {
            max_depth: 0,
            ..WalkConfig::default()
        },
    )
    .unwrap();
    assert_eq!(zero_depth.entries, []);
    assert!(zero_depth.truncated);
    assert_eq!(zero_depth.limit_reason, Some(WalkLimitReason::MaxDepth));
}

#[test]
fn walk_confined_applies_exclude_patterns_and_negation_re_inclusion() {
    let ws = TempWorkspace::new("excludes");
    fs::create_dir_all(ws.path().join("src")).unwrap();
    fs::create_dir_all(ws.path().join("target")).unwrap();
    fs::write(ws.path().join("src/main.rs"), b"fn main() {}").unwrap();
    fs::write(ws.path().join("src/main.tmp"), b"temp").unwrap();
    fs::write(ws.path().join("target/out.bin"), b"bin").unwrap();
    fs::write(ws.path().join("target/keep.json"), b"{}").unwrap();

    let root = SafeDir::open(ws.path()).unwrap();
    let cfg = WalkConfig {
        exclude_patterns: vec![
            "*.tmp".to_owned(),
            "target/**".to_owned(),
            "!target/keep.json".to_owned(),
        ],
        ..WalkConfig::default()
    };
    let report = walk_confined(&root, &cfg).unwrap();
    let paths: Vec<&str> = report
        .entries
        .iter()
        .map(|entry| entry.rel_path.as_str())
        .collect();
    assert_eq!(
        paths,
        vec!["src", "src/main.rs", "target", "target/keep.json"]
    );
}

#[test]
fn an_escaped_slash_in_a_negated_exclude_still_separates_directories() {
    let ws = TempWorkspace::new("escaped-slash");
    fs::create_dir_all(ws.path().join("a/b")).unwrap();
    fs::write(ws.path().join("a/b/keep.txt"), b"keep").unwrap();
    fs::write(ws.path().join("a/b/drop.txt"), b"drop").unwrap();

    let root = SafeDir::open(ws.path()).unwrap();
    let cfg = WalkConfig {
        exclude_patterns: vec!["a".to_owned(), r"!a/b\/keep.txt".to_owned()],
        ..WalkConfig::default()
    };
    let report = walk_confined(&root, &cfg).unwrap();
    let paths: Vec<&str> = report
        .entries
        .iter()
        .map(|entry| entry.rel_path.as_str())
        .collect();
    assert_eq!(paths, vec!["a/b/keep.txt"]);
}

#[test]
fn an_unvisited_directory_with_a_re_included_file_counts_as_truncation() {
    let ws = TempWorkspace::new("excluded-depth");
    fs::create_dir_all(ws.path().join("build")).unwrap();
    fs::write(ws.path().join("build/keep.txt"), b"keep").unwrap();
    fs::create_dir_all(ws.path().join("target")).unwrap();
    fs::write(ws.path().join("target/out.bin"), b"bin").unwrap();

    let root = SafeDir::open(ws.path()).unwrap();
    let walk = |exclude_patterns: &[&str]| {
        let cfg = WalkConfig {
            max_depth: 1,
            exclude_patterns: exclude_patterns
                .iter()
                .map(|&pattern| pattern.to_owned())
                .collect(),
            ..WalkConfig::default()
        };
        walk_confined(&root, &cfg).unwrap()
    };

    let report = walk(&["build/", "target/", "!build/keep.txt"]);
    assert_eq!(report.entries, []);
    assert!(report.truncated);
    assert_eq!(report.limit_reason, Some(WalkLimitReason::MaxDepth));

    let report = walk(&["build/", "target/"]);
    assert!(!report.truncated);
}

#[test]
fn gitignore_lines_keep_leading_and_escaped_trailing_spaces() {
    let ws = TempWorkspace::new("gitignore-spaces");
    let mut ignored = vec![" a.log", "b.log", " #c.log"];
    // Windows drops a space at the end of a file name.
    if cfg!(unix) {
        ignored.push("d.log ");
    }
    for name in ignored.iter().chain(&["a.log", "#c.log"]) {
        fs::write(ws.path().join(name), b"log").unwrap();
    }
    fs::write(
        ws.path().join(".gitignore"),
        " a.log\nb.log  \n #c.log\nd.log\\  \n",
    )
    .unwrap();

    let root = SafeDir::open(ws.path()).unwrap();
    let report = walk_confined(&root, &WalkConfig::default()).unwrap();
    let paths: Vec<&str> = report
        .entries
        .iter()
        .map(|entry| entry.rel_path.as_str())
        .collect();
    assert_eq!(paths, vec!["#c.log", "a.log"]);
    assert_eq!(report.problems, []);
}

/// macOS refuses such names.
#[cfg(any(target_os = "linux", windows))]
#[test]
fn a_directory_whose_name_is_not_unicode_is_reported_and_not_confused_with_another() {
    #[cfg(target_os = "linux")]
    let name: std::ffi::OsString = std::os::unix::ffi::OsStringExt::from_vec(b"d\xff".to_vec());
    #[cfg(windows)]
    let name: std::ffi::OsString =
        std::os::windows::ffi::OsStringExt::from_wide(&[u16::from(b'd'), 0xD800]);
    let shown_name = "d\u{fffd}";

    let ws = TempWorkspace::new("not-unicode");
    fs::create_dir(ws.path().join(&name)).unwrap();
    fs::create_dir(ws.path().join(shown_name)).unwrap();
    fs::write(ws.path().join(shown_name).join("file.txt"), b"x").unwrap();

    let root = SafeDir::open(ws.path()).unwrap();
    let report = walk_confined(&root, &WalkConfig::default()).unwrap();
    let file_path = format!("{shown_name}/file.txt");
    let visits = report
        .entries
        .iter()
        .filter(|entry| entry.rel_path == file_path)
        .count();
    assert_eq!(visits, 1);
    assert_eq!(
        report.problems,
        vec![WalkProblem {
            rel_path: shown_name.to_owned(),
            reason: WalkProblemReason::UnreadableDirectory,
        }]
    );
}

#[test]
fn glob_match_supports_wildcards_classes_braces_and_negation() {
    // Single-segment '*' and '?'
    assert!(glob_match("*.rs", "lib.rs"));
    assert!(!glob_match("*.rs", "src/lib.rs"));
    assert!(glob_match("src/?oo.rs", "src/foo.rs"));
    assert!(!glob_match("src/?oo.rs", "src//oo.rs"));
    assert!(!glob_match("src/?oo.rs", "src/fooo.rs"));

    // Multi-segment '**'
    assert!(glob_match("**/*.rs", "lib.rs"));
    assert!(glob_match("**/*.rs", "src/lib.rs"));
    assert!(glob_match("**/*.rs", "a/b/c/lib.rs"));
    assert!(!glob_match("**/*.rs", "a/b/c/lib.txt"));
    assert!(glob_match("src/**/mod.rs", "src/mod.rs"));
    assert!(glob_match("src/**/mod.rs", "src/x/y/mod.rs"));
    assert!(!glob_match("src/**/mod.rs", "src//mod.rs"));
    assert!(!glob_match("src/**/mod.rs", "srcx/mod.rs"));
    assert!(glob_match("target/**", "target/debug/app"));
    assert!(!glob_match("target/**", "target2/debug/app"));

    // Character classes '[abc]', '[a-z]', '[!a-z]'
    assert!(glob_match("file_[0-9].txt", "file_7.txt"));
    assert!(!glob_match("file_[0-9].txt", "file_a.txt"));
    assert!(glob_match("file_[!0-9].txt", "file_a.txt"));
    assert!(!glob_match("file_[!0-9].txt", "file_7.txt"));
    assert!(!glob_match("a[/-]b", "a/b"));

    // Brace alternation '{a,b}' including nesting
    assert!(glob_match("src/*.{rs,toml}", "src/lib.rs"));
    assert!(glob_match("src/*.{rs,toml}", "src/Cargo.toml"));
    assert!(!glob_match("src/*.{rs,toml}", "src/lib.md"));
    assert!(glob_match("crates/{a,{b,c}}/*.rs", "crates/c/main.rs"));
    assert!(!glob_match("crates/{a,{b,c}}/*.rs", "crates/d/main.rs"));

    // Leading '!' negation
    assert!(glob_match("!*.log", "src/lib.rs"));
    assert!(!glob_match("!*.log", "error.log"));
    assert!(!glob_match("!**/*.log", "nested/error.log"));
    assert!(glob_match("!**/*.log", "nested/ok.rs"));

    // `**/` after a group is at a segment boundary if every alternative ends at one.
    assert!(glob_match("src/{foo/,bar/}**/mod.rs", "src/foo/mod.rs"));
    assert!(glob_match("src/{foo/,bar/}**/mod.rs", "src/bar/x/mod.rs"));
    assert!(glob_match("{a/,}**/mod.rs", "mod.rs"));
    assert!(!glob_match("src/{foo,bar}**/mod.rs", "src/foomod.rs"));
    assert!(!glob_match("x{**/a,b}", "xa"));

    // Malformed patterns fail closed
    assert!(!glob_match("!", "anything"));
    assert!(!glob_match("[unclosed", "a"));
    assert!(!glob_match("{a,b", "a"));
    assert!(!glob_match("a}b", "a}b"));
    assert!(!glob_match("trailing\\", "trailing\\"));
}

#[test]
fn a_negated_glob_does_not_match_when_its_step_budget_runs_out() {
    let positive = format!("*{{{}}}", ",".repeat(4_092));
    let negated = format!("!{positive}");
    assert!(glob_match(&positive, "a"));
    assert!(!glob_match(&negated, "a"));

    // The positive pattern matches this path too, but proving that takes more steps than allowed.
    let long_path = "a".repeat(4_096);
    assert!(!glob_match(&positive, &long_path));
    assert!(!glob_match(&negated, &long_path));
}

#[test]
fn glob_match_handles_pathological_patterns_in_linear_time() {
    // Classic catastrophic backtracking wildcard pattern: "a*a*a*...*a*b" against "aaaa...c".
    let pattern = format!("{}b", "a*".repeat(40));
    let input = format!("{}c", "a".repeat(200));

    let start = Instant::now();
    assert!(!glob_match(&pattern, &input));
    let elapsed_wildcards = start.elapsed();
    assert!(
        elapsed_wildcards < Duration::from_millis(200),
        "pathological wildcard glob took too long: {elapsed_wildcards:?}"
    );

    // Pathological globstar pattern: "**/**/**/...b" against deep slash path.
    let deep_pattern = format!("{}b", "**/".repeat(30));
    let deep_input = format!("{}c", "a/".repeat(120));

    let start = Instant::now();
    assert!(!glob_match(&deep_pattern, &deep_input));
    let elapsed_globstar = start.elapsed();
    assert!(
        elapsed_globstar < Duration::from_millis(200),
        "pathological globstar took too long: {elapsed_globstar:?}"
    );

    // Pathological brace chain: "{a,aa}{a,aa}...b" (would be 2^24 expansions under naive expand).
    let brace_pattern = format!("{}b", "{a,aa}".repeat(24));
    let brace_input = format!("{}c", "a".repeat(60));

    let start = Instant::now();
    assert!(!glob_match(&brace_pattern, &brace_input));
    let elapsed_braces = start.elapsed();
    assert!(
        elapsed_braces < Duration::from_millis(200),
        "pathological brace glob took too long: {elapsed_braces:?}"
    );
}

#[test]
fn walk_confined_treats_glob_metacharacters_in_directory_names_literally_for_nested_gitignore() {
    let ws = TempWorkspace::new("meta-dirs");
    // Next.js / SvelteKit bracket dirs, unclosed bracket/brace dirs, and brace/question-mark dirs.
    for dir in [
        "app/[id]/nested",
        "app/i",
        "pages/[...slug]",
        "[unclosed",
        "dir{1}",
        "pkgA",
    ] {
        fs::create_dir_all(ws.path().join(dir)).unwrap();
    }

    fs::write(
        ws.path().join("app/[id]/.gitignore"),
        b"*.log\n/local.txt\n",
    )
    .unwrap();
    fs::write(ws.path().join("app/[id]/debug.log"), b"ignored").unwrap();
    fs::write(ws.path().join("app/[id]/nested/deep.log"), b"ignored").unwrap();
    fs::write(ws.path().join("app/[id]/local.txt"), b"ignored").unwrap();
    fs::write(ws.path().join("app/[id]/nested/local.txt"), b"keep").unwrap();
    fs::write(ws.path().join("app/[id]/page.tsx"), b"keep").unwrap();
    // Sibling `app/i` would match character class `[id]` if prefix were not treated literally!
    fs::write(ws.path().join("app/i/debug.log"), b"visible").unwrap();

    fs::write(ws.path().join("pages/[...slug]/.gitignore"), b"*.tmp\n").unwrap();
    fs::write(ws.path().join("pages/[...slug]/a.tmp"), b"ignored").unwrap();
    fs::write(ws.path().join("pages/[...slug]/index.ts"), b"keep").unwrap();

    // Unclosed `[` in directory name must NOT fail glob compilation or drop nested rules.
    fs::write(ws.path().join("[unclosed/.gitignore"), b"*.secret\n").unwrap();
    fs::write(ws.path().join("[unclosed/a.secret"), b"ignored").unwrap();
    fs::write(ws.path().join("[unclosed/ok.txt"), b"keep").unwrap();

    fs::write(ws.path().join("dir{1}/.gitignore"), b"*.bak\n").unwrap();
    fs::write(ws.path().join("dir{1}/a.bak"), b"ignored").unwrap();
    fs::write(ws.path().join("dir{1}/ok.txt"), b"keep").unwrap();

    fs::write(ws.path().join("pkgA/a.gen"), b"visible").unwrap();

    #[cfg(unix)]
    {
        // On Unix `?` and `*` are legal filename characters; `pkg?/.gitignore` and
        // `src/*/.gitignore` must NEVER escape to siblings `pkgA/` or `src/other/`.
        fs::create_dir_all(ws.path().join("pkg?")).unwrap();
        fs::write(ws.path().join("pkg?/.gitignore"), b"*.gen\n").unwrap();
        fs::write(ws.path().join("pkg?/a.gen"), b"ignored").unwrap();
        fs::write(ws.path().join("pkg?/ok.txt"), b"keep").unwrap();

        fs::create_dir_all(ws.path().join("src/*")).unwrap();
        fs::create_dir_all(ws.path().join("src/other")).unwrap();
        fs::write(ws.path().join("src/*/.gitignore"), b"*.out\n").unwrap();
        fs::write(ws.path().join("src/*/a.out"), b"ignored").unwrap();
        fs::write(ws.path().join("src/*/keep.rs"), b"keep").unwrap();
        fs::write(ws.path().join("src/other/a.out"), b"visible").unwrap();
    }

    let root = SafeDir::open(ws.path()).unwrap();
    let report = walk_confined(&root, &WalkConfig::default()).unwrap();
    let paths: Vec<&str> = report
        .entries
        .iter()
        .map(|entry| entry.rel_path.as_str())
        .collect();

    assert!(!paths.contains(&"app/[id]/debug.log"));
    assert!(!paths.contains(&"app/[id]/nested/deep.log"));
    assert!(!paths.contains(&"app/[id]/local.txt"));
    assert!(paths.contains(&"app/[id]/nested/local.txt"));
    assert!(paths.contains(&"app/[id]/page.tsx"));
    assert!(paths.contains(&"app/i/debug.log"));

    assert!(!paths.contains(&"pages/[...slug]/a.tmp"));
    assert!(paths.contains(&"pages/[...slug]/index.ts"));

    assert!(!paths.contains(&"[unclosed/a.secret"));
    assert!(paths.contains(&"[unclosed/ok.txt"));

    assert!(!paths.contains(&"dir{1}/a.bak"));
    assert!(paths.contains(&"dir{1}/ok.txt"));

    assert!(paths.contains(&"pkgA/a.gen"));

    #[cfg(unix)]
    {
        assert!(!paths.contains(&"pkg?/a.gen"));
        assert!(paths.contains(&"pkg?/ok.txt"));
        assert!(!paths.contains(&"src/*/a.out"));
        assert!(paths.contains(&"src/*/keep.rs"));
        assert!(paths.contains(&"src/other/a.out"));
    }
}

#[test]
fn walk_confined_combines_exclude_negation_with_gitignore_and_skips_ignored_directories() {
    let ws = TempWorkspace::new("combined-negation");
    fs::create_dir_all(ws.path().join("build")).unwrap();
    fs::create_dir_all(ws.path().join("node_modules")).unwrap();
    fs::create_dir_all(ws.path().join("target/sub")).unwrap();
    fs::create_dir_all(ws.path().join("src")).unwrap();

    // `.gitignore` excludes `*.log` (except `important.log`), `build/`, and `node_modules/`.
    fs::write(
        ws.path().join(".gitignore"),
        b"*.log\n!important.log\nbuild/\nnode_modules/\n",
    )
    .unwrap();

    // `build/important.log` MUST NOT be re-included because its parent dir `build/` is ignored.
    fs::write(ws.path().join("important.log"), b"root keep").unwrap();
    fs::write(ws.path().join("debug.log"), b"root ignore").unwrap();
    fs::write(ws.path().join("build/important.log"), b"must stay ignored").unwrap();
    fs::write(ws.path().join("src/main.rs"), b"fn main() {}").unwrap();

    // Populate `node_modules/` with more files than a small `scan_budget` (1,024 for max_entries=10):
    // walk MUST NOT descend into `node_modules/` or exhaust scan budget.
    for index in 0..1_500_usize {
        fs::write(
            ws.path().join(format!("node_modules/pkg_{index:04}.js")),
            b"module.exports = {};",
        )
        .unwrap();
    }

    // `target/` is excluded via `exclude_patterns`, with targeted re-inclusion `!target/keep.json`
    // and `!target/sub/ok.json`, while `.gitignore` is ALSO active and excludes `target/drop.log`.
    fs::write(ws.path().join("target/out.bin"), b"ignored").unwrap();
    fs::write(ws.path().join("target/keep.json"), b"{}").unwrap();
    fs::write(ws.path().join("target/drop.log"), b"ignored by gitignore").unwrap();
    fs::write(ws.path().join("target/sub/ok.json"), b"{}").unwrap();
    fs::write(ws.path().join("target/sub/other.bin"), b"ignored").unwrap();

    let root = SafeDir::open(ws.path()).unwrap();
    let cfg = WalkConfig {
        max_entries: 10,
        exclude_patterns: vec![
            "target/".to_owned(),
            "!target/keep.json".to_owned(),
            "!target/sub/ok.json".to_owned(),
        ],
        ..WalkConfig::default()
    };

    let report = walk_confined(&root, &cfg).unwrap();
    assert!(
        !report.truncated,
        "ignored node_modules/ must not exhaust scan budget: {report:?}"
    );
    assert_eq!(report.limit_reason, None);

    let paths: Vec<&str> = report
        .entries
        .iter()
        .map(|entry| entry.rel_path.as_str())
        .collect();
    assert_eq!(
        paths,
        vec![
            "important.log",
            "src",
            "src/main.rs",
            "target/keep.json",
            "target/sub/ok.json",
        ]
    );
}

#[test]
fn walk_confined_bounds_per_dir_listing_and_stack_buffering_to_scan_budget() {
    let ws = TempWorkspace::new("budget-bound");
    // Create a multi-level tree where each directory has > 1,200 entries (exceeding the minimum
    // scan_budget of 1,024 for max_entries = 5).
    fs::create_dir_all(ws.path().join("a_sub")).unwrap();
    for index in 0..1_300_usize {
        fs::write(ws.path().join(format!("root_{index:04}.txt")), b"r").unwrap();
        fs::write(ws.path().join(format!("a_sub/child_{index:04}.txt")), b"c").unwrap();
    }

    let root = SafeDir::open(ws.path()).unwrap();
    let cfg = WalkConfig {
        max_entries: 5,
        ..WalkConfig::default()
    };
    let report = walk_confined(&root, &cfg).unwrap();
    assert_eq!(report.entries.len(), 5);
    assert!(report.truncated);
    assert_eq!(report.limit_reason, Some(WalkLimitReason::MaxEntries));

    // When all scanned entries are excluded, walk stops cleanly at scan_budget without listing
    // unbounded entries per directory.
    let excluded_cfg = WalkConfig {
        max_entries: 5,
        exclude_patterns: vec!["*.txt".to_owned()],
        ..WalkConfig::default()
    };
    let excluded_report = walk_confined(&root, &excluded_cfg).unwrap();
    assert!(excluded_report.truncated);
    assert_eq!(
        excluded_report.limit_reason,
        Some(WalkLimitReason::MaxScannedEntries)
    );
}

#[test]
fn walk_confined_from_enters_hidden_and_ignored_start_dirs_and_validates_start_path() {
    let ws = TempWorkspace::new("walk-from");
    fs::create_dir_all(ws.path().join(".github/workflows")).unwrap();
    fs::create_dir_all(ws.path().join("build/nested/deep")).unwrap();
    fs::write(ws.path().join(".gitignore"), b"build/\n").unwrap();
    fs::write(ws.path().join(".github/workflows/ci.yml"), b"name: ci").unwrap();
    fs::write(ws.path().join(".github/.hidden-inside"), b"secret").unwrap();
    fs::write(ws.path().join(".github/.gitignore"), b"*.tmp\n").unwrap();
    fs::write(ws.path().join(".github/workflows/scratch.tmp"), b"skip").unwrap();
    fs::write(ws.path().join("build/nested/out.txt"), b"ok").unwrap();
    fs::write(ws.path().join("build/nested/deep/leaf.txt"), b"deep").unwrap();

    let root = SafeDir::open(ws.path()).unwrap();

    // Starting at hidden `.github` enters it with `include_hidden: false`, keeps `rel_path`
    // relative to root, and still applies hidden and `.gitignore` rules below `.github`.
    let gh_report = root
        .walk_confined_from(".github", &WalkConfig::default())
        .unwrap();
    assert!(!gh_report.truncated);
    assert_eq!(gh_report.problems, []);
    let gh_paths: Vec<&str> = gh_report
        .entries
        .iter()
        .map(|entry| entry.rel_path.as_str())
        .collect();
    assert_eq!(
        gh_paths,
        vec![".github/workflows", ".github/workflows/ci.yml"]
    );

    // Starting at a directory ignored by root `.gitignore` enters it normally, and `max_depth`
    // counts depth beneath `start_rel_path`.
    let build_cfg = WalkConfig {
        max_depth: 1,
        ..WalkConfig::default()
    };
    let build_report = walk_confined_from(&root, "build", &build_cfg).unwrap();
    assert!(build_report.truncated);
    assert_eq!(build_report.limit_reason, Some(WalkLimitReason::MaxDepth));
    let build_paths: Vec<&str> = build_report
        .entries
        .iter()
        .map(|entry| entry.rel_path.as_str())
        .collect();
    assert_eq!(build_paths, vec!["build/nested"]);

    // Missing start path fails closed with NotFound; file start path fails with NotADirectory.
    assert!(matches!(
        walk_confined_from(&root, "missing-dir", &WalkConfig::default()),
        Err(FsSafeError::NotFound { .. })
    ));
    assert!(matches!(
        walk_confined_from(&root, ".github/workflows/ci.yml", &WalkConfig::default()),
        Err(FsSafeError::NotADirectory { .. })
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        symlink(ws.path().join("build"), ws.path().join("build-link")).unwrap();
        assert!(matches!(
            walk_confined_from(&root, "build-link", &WalkConfig::default()),
            Err(FsSafeError::SymlinkBlocked { .. })
        ));
    }
}

#[cfg(unix)]
#[test]
fn walk_confined_skips_unreadable_child_directory_and_records_problem() {
    use std::os::unix::fs::PermissionsExt as _;

    let ws = TempWorkspace::new("unreadable-subdir");
    let locked = ws.path().join("locked");
    fs::create_dir_all(ws.path().join("alpha")).unwrap();
    fs::create_dir_all(&locked).unwrap();
    fs::create_dir_all(ws.path().join("omega")).unwrap();
    fs::write(ws.path().join("alpha/a.txt"), b"a").unwrap();
    fs::write(locked.join("secret.txt"), b"hidden").unwrap();
    fs::write(ws.path().join("omega/z.txt"), b"z").unwrap();

    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let unreadable = fs::read_dir(&locked).is_err();

    let root = SafeDir::open(ws.path()).unwrap();
    let result = walk_confined(&root, &WalkConfig::default());
    // Restore permissions before assertions so TempWorkspace cleanup always succeeds.
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();

    if !unreadable {
        // Running as root/CAP_DAC_OVERRIDE bypasses mode 0o000 checks.
        return;
    }

    let report = result.unwrap();
    let paths: Vec<&str> = report
        .entries
        .iter()
        .map(|entry| entry.rel_path.as_str())
        .collect();
    assert!(paths.contains(&"alpha/a.txt"));
    assert!(paths.contains(&"omega/z.txt"));
    assert!(!paths.contains(&"locked/secret.txt"));
    assert_eq!(
        report.problems,
        vec![WalkProblem {
            rel_path: "locked".to_owned(),
            reason: WalkProblemReason::PermissionDenied,
        }]
    );
    assert_eq!(report.omitted_problems, 0);
}

#[test]
fn walk_confined_reports_truncated_invalid_utf8_unreadable_and_capped_gitignore() {
    // 1. Truncated `.gitignore` (> 64 KiB) drops the trailing partial line instead of parsing a
    //    cut prefix such as `/src/` from `/src/generated/`.
    let ws = TempWorkspace::new("gitignore-edge");
    fs::create_dir_all(ws.path().join("src/generated")).unwrap();
    fs::create_dir_all(ws.path().join("utf8_sub")).unwrap();
    fs::create_dir_all(ws.path().join("bad_gi/.gitignore")).unwrap();
    fs::write(ws.path().join("src/keep.rs"), b"keep").unwrap();
    fs::write(ws.path().join("src/generated/gen.rs"), b"gen").unwrap();
    fs::write(ws.path().join("drop.log"), b"ignored").unwrap();

    let mut oversized = Vec::from(&b"*.log\n"[..]);
    // Pad comments so `/src/` lands right before 65,536 and `generated/\n` crosses the boundary.
    while oversized.len() + 64 < 65_531 {
        oversized.extend_from_slice(b"# ");
        oversized.extend_from_slice(&[b'x'; 61]);
        oversized.push(b'\n');
    }
    let pad_len = 65_530_usize.saturating_sub(oversized.len());
    oversized.push(b'#');
    oversized.extend(std::iter::repeat_n(b'p', pad_len.saturating_sub(1)));
    oversized.push(b'\n');
    // Line starting at byte 65,531: bytes 65,531..65,536 are `/src/`, followed by `generated/\n`.
    oversized.extend_from_slice(b"/src/generated/\n");
    assert!(oversized.len() > 65_536);
    fs::write(ws.path().join(".gitignore"), &oversized).unwrap();

    // 2. Non-UTF-8 line inside `utf8_sub/.gitignore` skips only the bad line and preserves valid
    //    rules before and after it.
    fs::write(
        ws.path().join("utf8_sub/.gitignore"),
        b"*.first\n# invalid \xff\xfe comment\n*.second\n",
    )
    .unwrap();
    fs::write(ws.path().join("utf8_sub/a.first"), b"ignored").unwrap();
    fs::write(ws.path().join("utf8_sub/b.second"), b"ignored").unwrap();
    fs::write(ws.path().join("utf8_sub/keep.rs"), b"keep").unwrap();

    // 3. `bad_gi/.gitignore` is a directory (unreadable as a regular file).
    fs::write(ws.path().join("bad_gi/visible.txt"), b"ok").unwrap();

    let root = SafeDir::open(ws.path()).unwrap();
    let report = walk_confined(&root, &WalkConfig::default()).unwrap();
    let paths: Vec<&str> = report
        .entries
        .iter()
        .map(|entry| entry.rel_path.as_str())
        .collect();

    assert!(!paths.contains(&"drop.log"));
    assert!(
        paths.contains(&"src/keep.rs"),
        "truncated partial rule `/src/` must be dropped so `src/keep.rs` stays visible"
    );
    assert!(!paths.contains(&"utf8_sub/a.first"));
    assert!(!paths.contains(&"utf8_sub/b.second"));
    assert!(paths.contains(&"utf8_sub/keep.rs"));
    assert!(paths.contains(&"bad_gi/visible.txt"));

    assert!(report.problems.contains(&WalkProblem {
        rel_path: ".gitignore".to_owned(),
        reason: WalkProblemReason::GitignoreTruncated,
    }));
    assert!(report.problems.contains(&WalkProblem {
        rel_path: "utf8_sub/.gitignore".to_owned(),
        reason: WalkProblemReason::GitignoreInvalidUtf8,
    }));
    assert!(report.problems.contains(&WalkProblem {
        rel_path: "bad_gi/.gitignore".to_owned(),
        reason: WalkProblemReason::GitignoreUnreadable,
    }));

    // 4. Exceeding MAX_STACKED_GITIGNORE_RULES records GitignoreRuleLimitExceeded.
    let ws_cap = TempWorkspace::new("gitignore-rule-cap");
    let mut many_rules = String::new();
    for index in 0..2_100_usize {
        writeln!(many_rules, "rule_{index:04}.tmp").unwrap();
    }
    fs::write(ws_cap.path().join(".gitignore"), many_rules).unwrap();
    fs::write(ws_cap.path().join("keep.txt"), b"ok").unwrap();

    let cap_root = SafeDir::open(ws_cap.path()).unwrap();
    let cap_report = walk_confined(&cap_root, &WalkConfig::default()).unwrap();
    assert!(cap_report.problems.contains(&WalkProblem {
        rel_path: ".gitignore".to_owned(),
        reason: WalkProblemReason::GitignoreRuleLimitExceeded,
    }));
}

#[test]
fn walk_confined_terminates_deterministically_when_glob_match_step_budget_is_exhausted() {
    let ws = TempWorkspace::new("glob-step-budget");
    // Construct 16 brace-heavy `.gitignore` patterns (~3,600 bytes each, under the 64 KiB cap)
    // ending with a character class so the literal prefilter passes and every candidate exercises
    // the Thompson NFA until MAX_GLOB_MATCH_STEPS is deterministically exhausted.
    let pattern_line = format!("{}[b]\n", "{,a}".repeat(450));
    let mut gitignore = String::new();
    for _ in 0..16_usize {
        gitignore.push_str(&pattern_line);
    }
    assert!(gitignore.len() <= 64 * 1024);
    fs::write(ws.path().join(".gitignore"), &gitignore).unwrap();

    let prefix = "a".repeat(160);
    for index in 0..160_usize {
        fs::write(ws.path().join(format!("{prefix}_{index:03}.txt")), b"x").unwrap();
    }

    let root = SafeDir::open(ws.path()).unwrap();
    let first = walk_confined(&root, &WalkConfig::default()).unwrap();
    let second = walk_confined(&root, &WalkConfig::default()).unwrap();

    assert!(first.truncated);
    assert_eq!(first.limit_reason, Some(WalkLimitReason::MaxMatchSteps));
    assert_eq!(
        first, second,
        "step-budget termination must be deterministic across runs"
    );
}

#[test]
fn walk_confined_records_invalid_gitignore_rule_problem_once_per_file() {
    let ws = TempWorkspace::new("gitignore-invalid-rule");
    // 300 invalid lines (> MAX_WALK_PROBLEMS = 256) must collapse into a single problem entry so
    // later problems (such as an unreadable directory) are never evicted into `omitted_problems`.
    let mut gitignore = String::new();
    for idx in 0..300_usize {
        writeln!(gitignore, "invalid_{idx:03}{{").unwrap();
    }
    gitignore.push_str("*.tmp\n");
    fs::write(ws.path().join(".gitignore"), &gitignore).unwrap();
    fs::write(ws.path().join("keep.txt"), b"ok").unwrap();
    fs::write(ws.path().join("drop.tmp"), b"no").unwrap();

    #[cfg(unix)]
    let locked = ws.path().join("locked_sub");
    #[cfg(unix)]
    let locked_unreadable = {
        use std::os::unix::fs::PermissionsExt as _;

        fs::create_dir_all(&locked).unwrap();
        fs::write(locked.join("hidden.txt"), b"x").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        fs::read_dir(&locked).is_err()
    };

    let root = SafeDir::open(ws.path()).unwrap();
    let report = walk_confined(&root, &WalkConfig::default()).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let paths: Vec<&str> = report
        .entries
        .iter()
        .map(|entry| entry.rel_path.as_str())
        .collect();
    assert!(paths.contains(&"keep.txt"));
    assert!(!paths.contains(&"drop.tmp"));
    let invalid_rule_count = report
        .problems
        .iter()
        .filter(|problem| {
            problem.rel_path == ".gitignore"
                && problem.reason == WalkProblemReason::GitignoreInvalidRule
        })
        .count();
    assert_eq!(
        invalid_rule_count, 1,
        "300 invalid rules in one .gitignore must record exactly one GitignoreInvalidRule problem: {:?}",
        report.problems
    );
    assert_eq!(report.omitted_problems, 0);

    #[cfg(unix)]
    if locked_unreadable {
        assert!(
            report.problems.contains(&WalkProblem {
                rel_path: "locked_sub".to_owned(),
                reason: WalkProblemReason::PermissionDenied,
            }),
            "unreadable directory problem must not be evicted by invalid .gitignore lines: {:?}",
            report.problems
        );
    }
}

#[test]
fn walk_confined_completes_large_deep_repo_with_visual_studio_and_flutter_gitignore_rules() {
    // Representative VisualStudio.gitignore plus Flutter's `ios`/`android` globstar rules
    // (covering `**/ios/**/*.mode1v3`, `*.[Cc]ache`, `**/android/**/gradle-wrapper.jar`, etc.).
    const BASE_VS_RULES: &[&str] = &[
        "*.rsuser",
        "*.suo",
        "*.user",
        "*.userosscache",
        "*.sln.docstates",
        "*.userprefs",
        "mono_crash.*",
        "[Dd]ebug/",
        "[Dd]ebugPublic/",
        "[Rr]elease/",
        "[Rr]eleases/",
        "x64/",
        "x86/",
        "[Ww][Ii][Nn]32/",
        "[Aa][Rr][Mm]/",
        "[Aa][Rr][Mm]64/",
        "bld/",
        "[Bb]in/",
        "[Oo]bj/",
        "[Ll]og/",
        "[Ll]ogs/",
        ".vs/",
        "Generated Files/",
        "[Tt]est[Rr]esult*/",
        "[Bb]uild[Ll]og.*",
        "*.VisualState.xml",
        "TestResult.xml",
        "nunit-*.xml",
        "BenchmarkDotNet.Artifacts/",
        "project.lock.json",
        "project.fragment.lock.json",
        "artifacts/",
        "*_i.c",
        "*_p.c",
        "*_h.h",
        "*.ilk",
        "*.meta",
        "*.obj",
        "*.iobj",
        "*.pch",
        "*.pdb",
        "*.ipdb",
        "*.pgc",
        "*.pgd",
        "*.rsp",
        "*.sbr",
        "*.tlb",
        "*.tli",
        "*.tlh",
        "*.tmp",
        "*.tmp_proj",
        "*_wpftmp.csproj",
        "*.log",
        "*.tlog",
        "*.vspscc",
        "*.vssscc",
        ".builds",
        "*.pidb",
        "*.svclog",
        "*.scc",
        "_Chutzpah*",
        "ipch/",
        "*.aps",
        "*.ncb",
        "*.opendb",
        "*.opensdf",
        "*.sdf",
        "*.cachefile",
        "*.VC.db",
        "*.VC.VC.opendb",
        "*.psess",
        "*.vsp",
        "*.vspx",
        "*.sap",
        "*.e2e",
        "$tf/",
        "*.gpState",
        "_ReSharper*/",
        "*.[Rr]e[Ss]harper",
        "*.DotSettings.user",
        "_TeamCity*",
        "*.dotCover",
        ".axoCover/*",
        "!.axoCover/settings.json",
        "*.coverage",
        "*.coveragexml",
        "_NCrunch_*",
        ".*crunch*.local.xml",
        "nCrunchTemp_*",
        "*.mm.*",
        "AutoTest.Net/",
        ".sass-cache/",
        "[Ee]xpress/",
        "DocProject/buildhelp/",
        "DocProject/Help/*.HxT",
        "DocProject/Help/*.HxC",
        "DocProject/Help/*.hhc",
        "DocProject/Help/*.hhk",
        "DocProject/Help/*.hhp",
        "DocProject/Help/Html2",
        "DocProject/Help/html",
        "publish/",
        "*.[Pp]ublish.xml",
        "*.azurePubxml",
        "*.pubxml",
        "*.publishproj",
        "PublishScripts/",
        "*.nupkg",
        "*.snupkg",
        "**/[Pp]ackages/*",
        "!**/[Pp]ackages/build/",
        "*.nuget.props",
        "*.nuget.targets",
        "csx/",
        "*.build.csdef",
        "ecf/",
        "rcf/",
        "AppPackages/",
        "BundleArtifacts/",
        "Package.StoreAssociation.xml",
        "_pkginfo.txt",
        "*.appx",
        "*.appxbundle",
        "*.appxupload",
        "*.[Cc]ache",
        "!?*.[Cc]ache/",
        "ClientBin/",
        "~$*",
        "*~",
        "*.dbmdl",
        "*.dbproj.schemaview",
        "*.jfm",
        "*.pfx",
        "*.publishsettings",
        "orleans.codegen.cs",
        "Generated_Code/",
        "_UpgradeReport_Files/",
        "Backup*/",
        "UpgradeLog*.XML",
        "UpgradeLog*.htm",
        "ServiceFabricBackup/",
        "*.rptproj.bak",
        "*.mdf",
        "*.ldf",
        "*.ndf",
        "*.rdl.data",
        "*.bim.layout",
        "*.bim_*.settings",
        "*.rptproj.rsuser",
        "*- [Bb]ackup.rdl",
        "*- [Bb]ackup ([0-9]).rdl",
        "FakesAssemblies/",
        "*.GhostDoc.xml",
        ".ntvs_analysis.dat",
        "node_modules/",
        "*.plg",
        "*.opt",
        "*.vbw",
        "**/*.HTMLClient/GeneratedArtifacts",
        "**/*.DesktopClient/GeneratedArtifacts",
        "**/ModelManifest.xml",
        "_Pvt_Extensions",
        "paket-files/",
        ".fake/",
        ".cr/personal",
        "__pycache__/",
        "*.pyc",
        "*.pyo",
        "*.pyd",
        ".Python",
        "*.code-workspace",
        ".ionide/",
        "*.bak",
        "*.orig",
        "*.rej",
        "*.swp",
        "*.swo",
        // Flutter `ios/` and `android/` globstar rules from `flutter/flutter/.gitignore`.
        "**/ios/**/*.mode1v3",
        "**/ios/**/*.mode2v3",
        "**/ios/**/*.moved-aside",
        "**/ios/**/*.pbxuser",
        "**/ios/**/*.perspectivev3",
        "**/ios/**/*sync/",
        "**/ios/**/.sconsign.dblite",
        "**/ios/**/.tags*",
        "**/ios/**/.vagrant/",
        "**/ios/**/DerivedData/",
        "**/ios/**/Icon?",
        "**/ios/**/Pods/",
        "**/ios/**/.symlinks/",
        "**/ios/**/profile",
        "**/ios/**/xcuserdata",
        "**/ios/.generated/",
        "**/ios/Flutter/App.framework",
        "**/ios/Flutter/Flutter.framework",
        "**/ios/Flutter/Flutter.podspec",
        "**/ios/Flutter/Generated.xcconfig",
        "**/ios/Flutter/app.flx",
        "**/ios/Flutter/app.zip",
        "**/ios/Flutter/flutter_assets/",
        "**/ios/Flutter/flutter_export_environment.sh",
        "**/ios/ServiceDefinitions.json",
        "**/ios/Runner/GeneratedPluginRegistrant.*",
        "**/android/**/gradle-wrapper.jar",
        "**/android/.gradle",
        "**/android/captures/",
        "**/android/gradlew",
        "**/android/gradlew.bat",
        "**/android/local.properties",
        "**/android/**/GeneratedPluginRegistrant.java",
        "**/android/key.properties",
        "**/android/**/*.iml",
        "**/android/**/build/",
    ];

    let mut rules: Vec<String> = BASE_VS_RULES
        .iter()
        .map(|rule| (*rule).to_owned())
        .collect();
    let mut extra = 0_usize;
    while rules.len() < 260 {
        rules.push(format!("*.vs_ext_{extra:03}"));
        extra += 1;
    }

    let ws = TempWorkspace::new("flutter-and-vs-gitignore");
    fs::write(ws.path().join(".gitignore"), rules.join("\n")).unwrap();

    // Populate 6,000+ files in deep directory hierarchies mimicking Flutter (`dev/`, `examples/`,
    // `framework_pkg/`) so globstar rules must be rejected without running full NFA simulation on
    // every deep path.
    for root_dir in [
        "dev/integration_tests/flutter_gallery/lib/studies",
        "examples/platform_view/lib/src/widgets",
        "framework_pkg/flutter/lib/src/rendering",
        "framework_pkg/flutter_test/lib/src/matchers",
    ] {
        for sub in 0..15_usize {
            let sub_dir = ws
                .path()
                .join(root_dir)
                .join(format!("feature_{sub:02}/components/internal"));
            fs::create_dir_all(&sub_dir).unwrap();
            for file_idx in 0..100_usize {
                fs::write(
                    sub_dir.join(format!("widget_implementation_{file_idx:03}.dart")),
                    b"// ok",
                )
                .unwrap();
            }
        }
    }
    fs::create_dir_all(ws.path().join("examples/hello/ios/Runner.xcodeproj/nested")).unwrap();
    fs::write(
        ws.path()
            .join("examples/hello/ios/Runner.xcodeproj/nested/user.mode1v3"),
        b"ignored",
    )
    .unwrap();
    fs::create_dir_all(ws.path().join("examples/hello/ios/Runner")).unwrap();
    fs::write(
        ws.path()
            .join("examples/hello/ios/Runner/GeneratedPluginRegistrant.m"),
        b"ignored",
    )
    .unwrap();
    fs::create_dir_all(ws.path().join("examples/hello/android/gradle/wrapper")).unwrap();
    fs::write(
        ws.path()
            .join("examples/hello/android/gradle/wrapper/gradle-wrapper.jar"),
        b"ignored",
    )
    .unwrap();
    fs::create_dir_all(ws.path().join("src/bin")).unwrap();
    fs::write(ws.path().join("src/bin/app.dll"), b"bin").unwrap();
    fs::write(ws.path().join("solution.suo"), b"ignored").unwrap();
    fs::write(ws.path().join("entry.Cache"), b"ignored").unwrap();

    let root = SafeDir::open(ws.path()).unwrap();
    let report = walk_confined(&root, &WalkConfig::default()).unwrap();

    assert!(
        !report.truncated,
        "260-rule VS+Flutter .gitignore walk over 6,000+ deep files must complete without truncation: {:?}",
        report.limit_reason
    );
    assert_eq!(report.limit_reason, None);
    let paths: Vec<&str> = report
        .entries
        .iter()
        .map(|entry| entry.rel_path.as_str())
        .collect();
    assert!(paths.contains(
        &"framework_pkg/flutter/lib/src/rendering/feature_14/components/internal/widget_implementation_099.dart"
    ));
    assert!(paths.contains(
        &"dev/integration_tests/flutter_gallery/lib/studies/feature_00/components/internal/widget_implementation_000.dart"
    ));
    assert!(!paths.contains(&"examples/hello/ios/Runner.xcodeproj/nested/user.mode1v3"));
    assert!(!paths.contains(&"examples/hello/ios/Runner/GeneratedPluginRegistrant.m"));
    assert!(!paths.contains(&"examples/hello/android/gradle/wrapper/gradle-wrapper.jar"));
    assert!(!paths.contains(&"solution.suo"));
    assert!(!paths.contains(&"entry.Cache"));
    assert!(!paths.contains(&"src/bin/app.dll"));
}
