//! Verified pure-Rust platform integration facade for OMS v2 (`oms-next`).
//!
//! ### Phase 1 Role
//! - Re-exports the zero-ambient-authority confined filesystem & archive
//!   extraction primitives from [`oms_platform_fs_safe`].
//! - Provides the machine-readable crate reuse & `[patch.crates-io]` parity
//!   manifest matching [`AMBIENT_AUTHORITY_AUDIT.md`](../../AMBIENT_AUTHORITY_AUDIT.md)
//!   so Phase 2 onboarding of `/home/oms/oh-my-soup/crates/{diff,edit,xfs,ast,shell}`
//!   never silently drops required vendor patches or pulls N-API (`oms-natives` /
//!   `vendor/napi`) into `oms-platform`.
//!
//! ### Phase 2 Readiness
//! Once the 6 pure vendored patches (`candle-metal-kernels`, `grep-searcher`,
//! `jaq-core`, `jaq-json`, `jaq-std`, `tree-sitter-go`) are mirrored cleanly
//! under `oms-platform/crates/vendor/` and each crate completes its designated
//! [`RemediationStrategy`], this facade will expose versioned pure-Rust adapters
//! over `oms-diff`, `oms-edit`, `oms-xfs`, `oms-ast`, and confined `oms-shell`.

#![forbid(unsafe_code)]

pub use oms_platform_fs_safe as fs_safe;
pub use oms_platform_fs_safe::{
    ArchiveLimits, BoundedDirListing, BoundedRead, CaseCollisionTracker, ConfinedRoot,
    DirEntryInfo, EntryKind, ExtractLimits, ExtractReport, FsSafeError, TarEntryMeta,
    extract_tar_gz_confined, inspect_tar_gz_entries_bounded, is_reserved_metadata_component,
    normalize_case_fold_key, validate_relative_path,
};

/// RFC-0001 §6.2 remediation strategy required before wrapping an audited
/// `oh-my-soup` crate into an OMS v2 module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemediationStrategy {
    /// Refactor global mutable state / env lookups into explicit instance structs.
    InstanceScopeRefactor,
    /// Host-owned privileged process service configured only via trusted local config.
    AuditedProcessService,
    /// Isolate inside an OS-confined child process (`ConfinedNative`, zero
    /// cross-domain process reuse) speaking length-prefixed Protobuf (`oms-wire`).
    ConfinedRpcSubprocess,
}

/// Audit record for one of the 13 N-API-free pure-Rust crates in
/// `/home/oms/oh-my-soup/crates/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditedCrateSpec {
    pub crate_name: &'static str,
    pub source_subdir: &'static str,
    pub internal_deps: &'static [&'static str],
    pub required_patches: &'static [&'static str],
    pub remediation: RemediationStrategy,
    pub key_audit_sites: &'static [&'static str],
}

/// Manifest entry for one of the 6 pure vendored `[patch.crates-io]` crates
/// required by `oms-platform` (excluding `vendor/napi`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VendorPatchSpec {
    pub crate_name: &'static str,
    pub base_version: &'static str,
    pub vendor_rel_path: &'static str,
    pub consumers: &'static [&'static str],
    pub summary: &'static str,
}

/// Explicitly excluded N-API artifacts that MUST NOT enter `oms-platform`.
pub const EXCLUDED_NAPI_ITEMS: &[&str] = &["oms-natives", "napi"];

/// Complete machine-readable catalog of all 13 N-API-free crates audited from
/// `/home/oms/oh-my-soup/crates/`.
pub const AUDITED_CRATES: &[AuditedCrateSpec] = &[
    AuditedCrateSpec {
        crate_name: "oms-vfs",
        source_subdir: "crates/vfs",
        internal_deps: &[],
        required_patches: &[],
        remediation: RemediationStrategy::InstanceScopeRefactor,
        key_audit_sites: &[
            "crates/vfs/src/changes.rs:756 (TOUCH_ROUTES)",
            "crates/vfs/src/native/mod.rs:130 (current_dir)",
            "crates/vfs/src/msys.rs:223 (Command::new(\"where\"))",
        ],
    },
    AuditedCrateSpec {
        crate_name: "oms-shell",
        source_subdir: "crates/shell",
        internal_deps: &["oms-builtins", "oms-vcs", "oms-vfs"],
        required_patches: &[],
        remediation: RemediationStrategy::ConfinedRpcSubprocess,
        key_audit_sites: &[
            "crates/shell/src/process/signals.rs:24 (PENDING + sigaction)",
            "crates/shell/src/sys/console.rs:248 (Windows Console ownership)",
            "crates/shell/src/sys/spawn/unix/warm.rs:113 (global warm POOL)",
            "crates/shell/src/process/host.rs:174 (libc::umask race)",
        ],
    },
    AuditedCrateSpec {
        crate_name: "oms-builtins",
        source_subdir: "crates/builtins",
        internal_deps: &["oms-ast", "oms-diff", "oms-xfs", "oms-vfs", "oms-iso"],
        required_patches: &["grep-searcher", "jaq-core", "jaq-json", "jaq-std"],
        remediation: RemediationStrategy::ConfinedRpcSubprocess,
        key_audit_sites: &[
            "crates/builtins/src/host.rs:777 (libc::fork umask probe)",
            "crates/builtins/src/host.rs:1897 (std::process::Command)",
            "crates/builtins/src/locale.rs:155 (COLLATORS global cache)",
        ],
    },
    AuditedCrateSpec {
        crate_name: "oms-xfs",
        source_subdir: "crates/xfs",
        internal_deps: &["oms-vfs"],
        required_patches: &["grep-searcher"],
        remediation: RemediationStrategy::InstanceScopeRefactor,
        key_audit_sites: &[
            "crates/xfs/src/walk/cache.rs:58 (global walk CACHE)",
            "crates/xfs/src/walk/mod.rs:653 (global SESSIONS pool)",
            "crates/xfs/src/fs/mounts.rs:51 (mounts CACHE + /proc/self/mountinfo)",
            "crates/xfs/src/ovnfs.rs:243 (UnixStream::connect)",
        ],
    },
    AuditedCrateSpec {
        crate_name: "oms-ast",
        source_subdir: "crates/ast",
        internal_deps: &["oms-xfs", "oms-vfs"],
        required_patches: &["tree-sitter-go"],
        remediation: RemediationStrategy::InstanceScopeRefactor,
        key_audit_sites: &[
            "crates/ast/src/language/grammar.rs:107 (GRAMMAR_DIR global RwLock)",
            "crates/ast/src/parse_cache.rs:435 (global AST CACHE)",
            "crates/ast/src/block.rs:11314 (direct std::fs)",
        ],
    },
    AuditedCrateSpec {
        crate_name: "oms-edit",
        source_subdir: "crates/edit",
        internal_deps: &["oms-ast", "oms-diff", "oms-xfs"],
        required_patches: &[],
        remediation: RemediationStrategy::InstanceScopeRefactor,
        key_audit_sites: &[
            "crates/edit/src/modes/hashline/block.rs:36 (RESOLUTION_CACHE)",
            "crates/edit/src/modes/hashline/syntax.rs:33 (SyntaxCache)",
            "crates/edit/src/path_policy.rs:373 (canonicalize TOCTOU)",
        ],
    },
    AuditedCrateSpec {
        crate_name: "oms-diff",
        source_subdir: "crates/diff",
        internal_deps: &["oms-vulkan"],
        required_patches: &[],
        remediation: RemediationStrategy::InstanceScopeRefactor,
        key_audit_sites: &[
            "crates/diff/Cargo.toml:16 (conditional oms-vulkan dep)",
            "crates/diff/src/lib.rs:24 (PI_DIFF_DEVICE LazyLock)",
            "crates/diff/src/gpu.rs:29 (global Resident<Compute>)",
        ],
    },
    AuditedCrateSpec {
        crate_name: "oms-vulkan",
        source_subdir: "crates/vulkan",
        internal_deps: &[],
        required_patches: &[],
        remediation: RemediationStrategy::AuditedProcessService,
        key_audit_sites: &[
            "crates/vulkan/src/lib.rs:69 (ash::Entry::load_from dlopen)",
            "crates/vulkan/src/resident.rs:14 (background GPU worker)",
        ],
    },
    AuditedCrateSpec {
        crate_name: "oms-iso",
        source_subdir: "crates/iso",
        internal_deps: &["oms-diff"],
        required_patches: &[],
        remediation: RemediationStrategy::AuditedProcessService,
        key_audit_sites: &[
            "crates/iso/src/overlayfs.rs:177 (ACTIVE_MOUNTS + fuse-overlayfs)",
            "crates/iso/src/projfs.rs:327 (PROJFS_SESSIONS + LoadLibraryW)",
            "crates/iso/src/rcopy.rs:77 (direct std::fs recursive ops)",
        ],
    },
    AuditedCrateSpec {
        crate_name: "oms-vcs",
        source_subdir: "crates/vcs",
        internal_deps: &["oms-iso"],
        required_patches: &[],
        remediation: RemediationStrategy::ConfinedRpcSubprocess,
        key_audit_sites: &[
            "crates/vcs/src/git/cli.rs:271 (spawns git CLI + libc::kill)",
            "crates/vcs/src/git/mutate.rs:1527 (PATH/GIT_EXEC_PATH)",
        ],
    },
    AuditedCrateSpec {
        crate_name: "oms-predict",
        source_subdir: "crates/predict",
        internal_deps: &["oms-vulkan"],
        required_patches: &["candle-metal-kernels"],
        remediation: RemediationStrategy::AuditedProcessService,
        key_audit_sites: &[
            "crates/predict/src/apple/appkit.rs:24 (global SPELLING_THREAD)",
            "crates/predict/src/smollm/mod.rs:131 (PI_SMOLLM_DEVICE)",
            "crates/predict/src/ngram/mod.rs:131 (direct std::fs state R/W)",
        ],
    },
    AuditedCrateSpec {
        crate_name: "oms-voice",
        source_subdir: "crates/voice",
        internal_deps: &[],
        required_patches: &[],
        remediation: RemediationStrategy::AuditedProcessService,
        key_audit_sites: &[
            "crates/voice/src/device/linux.rs:229 (dlopen libpulse/libasound)",
            "crates/voice/src/live.rs:420 (direct std::fs::create_dir_all)",
        ],
    },
    AuditedCrateSpec {
        crate_name: "oms-web",
        source_subdir: "crates/web",
        internal_deps: &[],
        required_patches: &[],
        remediation: RemediationStrategy::InstanceScopeRefactor,
        key_audit_sites: &[
            "crates/web/src/sites/mod.rs:372 (SHARED_CACHE; enforce Cache::isolated())",
        ],
    },
];

/// All 6 pure vendored `[patch.crates-io]` patches required by `oms-platform`
/// (explicitly excluding `vendor/napi`).
pub const REQUIRED_VENDOR_PATCHES: &[VendorPatchSpec] = &[
    VendorPatchSpec {
        crate_name: "candle-metal-kernels",
        base_version: "0.9.2",
        vendor_rel_path: "crates/vendor/candle-metal-kernels",
        consumers: &["oms-predict"],
        summary: "Backports Metal 4.1 shader support and shader error propagation",
    },
    VendorPatchSpec {
        crate_name: "grep-searcher",
        base_version: "0.1.18",
        vendor_rel_path: "crates/vendor/grep-searcher",
        consumers: &["oms-xfs", "oms-builtins"],
        summary: "Chunk-fed async Searcher::search_push / PushSearch and NUL-terminator fix",
    },
    VendorPatchSpec {
        crate_name: "jaq-core",
        base_version: "3.1.2",
        vendor_rel_path: "crates/vendor/jaq-core",
        consumers: &["oms-builtins", "jaq-json", "jaq-std"],
        summary: "Cancellation polling, heap pull driver, jq 1.8.2 semantics (never call unwrap_valr)",
    },
    VendorPatchSpec {
        crate_name: "jaq-json",
        base_version: "2.0.3",
        vendor_rel_path: "crates/vendor/jaq-json",
        consumers: &["oms-builtins"],
        summary: "jq 1.8.2 incremental parser (MAX_DEPTH=10000) and bounded printer",
    },
    VendorPatchSpec {
        crate_name: "jaq-std",
        base_version: "3.0.4",
        vendor_rel_path: "crates/vendor/jaq-std",
        consumers: &["oms-builtins", "jaq-json"],
        summary: "jq 1.8.2 builtin.jq/builtin.c standard library parity",
    },
    VendorPatchSpec {
        crate_name: "tree-sitter-go",
        base_version: "0.25.0",
        vendor_rel_path: "crates/vendor/tree-sitter-go",
        consumers: &["oms-ast"],
        summary: "Upstream PR #193 grammar fix supporting Go 1.26 new(expr)",
    },
];

/// Looks up an audited crate specification by crate name.
#[must_use]
pub fn find_audited_crate(crate_name: &str) -> Option<&'static AuditedCrateSpec> {
    AUDITED_CRATES
        .iter()
        .find(|spec| spec.crate_name == crate_name)
}

/// Returns `true` when the platform bridge manifest contains zero excluded
/// N-API crates or patches and all internal dependency edges resolve inside
/// [`AUDITED_CRATES`].
#[must_use]
pub fn verify_manifest_integrity() -> bool {
    for spec in AUDITED_CRATES {
        if EXCLUDED_NAPI_ITEMS.contains(&spec.crate_name) {
            return false;
        }
        for dep in spec.internal_deps {
            if find_audited_crate(dep).is_none() {
                return false;
            }
        }
        for patch in spec.required_patches {
            if !REQUIRED_VENDOR_PATCHES
                .iter()
                .any(|candidate| candidate.crate_name == *patch)
            {
                return false;
            }
        }
    }
    for patch in REQUIRED_VENDOR_PATCHES {
        if EXCLUDED_NAPI_ITEMS.contains(&patch.crate_name) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_covers_all_13_crates_and_6_pure_patches_without_napi() {
        assert_eq!(AUDITED_CRATES.len(), 13);
        assert_eq!(REQUIRED_VENDOR_PATCHES.len(), 6);
        assert!(verify_manifest_integrity());
        assert!(find_audited_crate("oms-natives").is_none());
        assert!(
            !REQUIRED_VENDOR_PATCHES
                .iter()
                .any(|patch| patch.crate_name == "napi")
        );
    }

    #[test]
    fn key_intra_platform_chains_are_recorded() {
        let edit = find_audited_crate("oms-edit").expect("oms-edit audited");
        assert!(edit.internal_deps.contains(&"oms-ast"));
        assert!(edit.internal_deps.contains(&"oms-xfs"));
        assert!(edit.internal_deps.contains(&"oms-diff"));

        let ast = find_audited_crate("oms-ast").expect("oms-ast audited");
        assert!(ast.internal_deps.contains(&"oms-xfs"));
        assert!(ast.required_patches.contains(&"tree-sitter-go"));

        let diff = find_audited_crate("oms-diff").expect("oms-diff audited");
        assert!(diff.internal_deps.contains(&"oms-vulkan"));

        let shell = find_audited_crate("oms-shell").expect("oms-shell audited");
        assert_eq!(
            shell.remediation,
            RemediationStrategy::ConfinedRpcSubprocess
        );
    }

    #[test]
    fn reexported_fs_safe_path_validation_works() {
        let comps = validate_relative_path("src/lib.rs").expect("valid path");
        assert_eq!(comps, vec!["src", "lib.rs"]);
        assert!(validate_relative_path("../escape").is_err());
    }
}
