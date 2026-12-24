//! Behavior-named integration tests for confined recursive walk and glob matching.

use std::{
    fs::{self, File},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime},
};

use oms_platform_fs_safe::{
    ConfinedRoot, EntryKind, FsSafeError, SafeDir, WalkConfig, WalkLimitReason, glob_match,
    walk_confined,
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

    let root = ConfinedRoot::open(ws.path()).unwrap();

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

    // Malformed patterns fail closed
    assert!(!glob_match("!", "anything"));
    assert!(!glob_match("[unclosed", "a"));
    assert!(!glob_match("{a,b", "a"));
    assert!(!glob_match("a}b", "a}b"));
    assert!(!glob_match("trailing\\", "trailing\\"));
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
