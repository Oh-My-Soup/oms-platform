# OMS Platform Reuse & Ambient-Authority Audit

**Status:** Phase 1A Audit — RFC-0001 (v5 — CONFIRMED), §6 (`R23`, `R24`)
**Audited Source:** `/home/oms/oh-my-soup/crates/` (workspace `v19.7.1`, `Cargo.toml`)
**Target Workspace:** `/home/oms/oms-next/oms-platform/`

---

## 1. Executive Summary

Of the 14 non-vendor Rust crates in `/home/oms/oh-my-soup/crates/`, **13 are N-API-free pure Rust** (`oms-ast`, `oms-builtins`, `oms-diff`, `oms-edit`, `oms-iso`, `oms-predict`, `oms-shell`, `oms-vcs`, `oms-vfs`, `oms-voice`, `oms-vulkan`, `oms-web`, `oms-xfs`), while **1 (`oms-natives`)** is the `cdylib` Node/Bun N-API bridge (excluded from `oms-platform`, deferred to Phase 3 feature extraction). Similarly, of the 7 vendored crates under `/home/oms/oh-my-soup/crates/vendor/`, **6 are pure Rust/C grammar patches** that MUST be preserved (`candle-metal-kernels`, `grep-searcher`, `jaq-core`, `jaq-json`, `jaq-std`, `tree-sitter-go`), while **1 (`vendor/napi`)** is excluded.

However, **N-API-free does not mean isolated**. This audit documents every process-global mutable singleton, OS signal/console ownership hook, direct filesystem/mount/symlink call, process spawn/kill call, ambient environment read, and dynamic library loader across all 13 crates and 6 pure vendored patches, and assigns each crate an explicit RFC-0001 §6.2 remediation strategy before Phase 2 module wrapping:

1. **Instance-Scope Refactor**: Move global caches, env reads, and route tables into explicit instance structs passed through capability/context handles.
2. **Audited Process Service (`PrivilegedService`)**: Host-owned broker or singleton hardware/mount manager configured only via trusted local configuration.
3. **Confined RPC Subprocess (`ConfinedNative`)**: Run the crate inside an OS-confined child process (Linux Landlock + seccomp + `NO_NEW_PRIVS` + FD/env hygiene + rlimits) communicating over length-prefixed Protobuf (`oms-wire`), prohibiting cross-domain process reuse.

---

## 2. Crate Dependency Graph & Single-Workspace Justification (`R23`)

Inspection of every `Cargo.toml` in `/home/oms/oh-my-soup/crates/` reveals a dense intra-platform DAG with multiple convergent paths:

```mermaid
flowchart TD
    SHELL["oms-shell"] --> BUILTINS["oms-builtins"]
    SHELL --> VCS["oms-vcs"]
    SHELL --> VFS["oms-vfs"]

    BUILTINS --> AST["oms-ast (optional)"]
    BUILTINS --> DIFF["oms-diff"]
    BUILTINS --> XFS["oms-xfs"]
    BUILTINS --> VFS
    BUILTINS --> ISO["oms-iso (unix/win)"]

    EDIT["oms-edit"] --> AST
    EDIT --> DIFF
    EDIT --> XFS

    AST --> XFS
    AST --> VFS
    XFS --> VFS

    VCS --> ISO
    ISO --> DIFF
    DIFF --> VULKAN["oms-vulkan (win/linux-le)"]
    PREDICT["oms-predict"] --> VULKAN

    VOICE["oms-voice (leaf)"]
    WEB["oms-web (leaf)"]
```

### Exact Intra-Platform Edges (Verified from `Cargo.toml`)

| Crate | Source Path | Direct Internal Platform Dependencies | Required Vendored Patches |
|---|---|---|---|
| `oms-ast` | `crates/ast/Cargo.toml:25-26` | `oms-xfs`, `oms-vfs` | `tree-sitter-go` |
| `oms-builtins` | `crates/builtins/Cargo.toml:66-70,83` | `oms-ast` (optional), `oms-diff`, `oms-xfs`, `oms-vfs`, `oms-iso` (unix/win) | `grep-searcher`, `jaq-core`, `jaq-json`, `jaq-std` |
| `oms-diff` | `crates/diff/Cargo.toml:16-18` | `oms-vulkan` (`windows`/`linux` little-endian) | — |
| `oms-edit` | `crates/edit/Cargo.toml:16-18` | `oms-ast`, `oms-diff`, `oms-xfs` | *(transitive via `ast`/`xfs`)* |
| `oms-iso` | `crates/iso/Cargo.toml:15` | `oms-diff` | *(transitive via `diff`)* |
| `oms-predict` | `crates/predict/Cargo.toml:22-27` | `oms-vulkan` (`windows`/`linux`) | `candle-metal-kernels` (`macos`, via `candle-core`/`candle-nn`) |
| `oms-shell` | `crates/shell/Cargo.toml:43-45` | `oms-builtins`, `oms-vcs`, `oms-vfs` | *(transitive via `builtins`)* |
| `oms-vcs` | `crates/vcs/Cargo.toml:17` | `oms-iso` | *(transitive via `iso`)* |
| `oms-vfs` | `crates/vfs/Cargo.toml` | *(none — leaf)* | — |
| `oms-voice` | `crates/voice/Cargo.toml` | *(none — leaf)* | — |
| `oms-vulkan` | `crates/vulkan/Cargo.toml` | *(none — leaf)* | — |
| `oms-web` | `crates/web/Cargo.toml` | *(none — leaf)* | — |
| `oms-xfs` | `crates/xfs/Cargo.toml:23` | `oms-vfs` | `grep-searcher` |

### Excluded N-API Crate (NOT part of `oms-platform`)
- **`oms-natives`** (`crates/natives/Cargo.toml`): `crate-type = ["cdylib"]`, binds `napi`, `napi-derive`, `napi-build`, and OS desktop/accessibility crates (`ashpd`, `atspi`, `xcap`, `mach2`). Remains inside `oh-my-soup` (specialized desktop/browser capabilities deferred to Phase 3).

### Why One `oms-platform` Workspace Is Mandatory
Splitting `oms-platform` into multiple independent repositories upfront would immediately create release/dependency cycles and `[patch.crates-io]` drift:
1. **`oms-edit → oms-ast → oms-xfs → oms-vfs`** tightly couples code editing, tree-sitter parsing, fast parallel walking/grep, and virtual FS abstractions.
2. **`oms-diff → oms-vulkan`** (and `oms-iso → oms-diff`, `oms-vcs → oms-iso`, `oms-builtins → oms-diff + oms-iso`, `oms-edit → oms-diff`) makes `oms-vulkan` a transitive dependency of diffing, workspace isolation, VCS, editing, and shell builtins on Linux/Windows.
3. **`oms-shell → oms-builtins → {oms-ast, oms-diff, oms-xfs, oms-vfs, oms-iso}`** plus **`oms-shell → oms-vcs → oms-iso`** means shell tooling transitively spans almost the entire platform.
4. **`[patch.crates-io]` is workspace-root-only in Cargo**: Splitting consumers of `grep-searcher` (`oms-xfs`, `oms-builtins`), `jaq-*` (`oms-builtins`), `tree-sitter-go` (`oms-ast`), and `candle-metal-kernels` (`oms-predict`) across separate repos before publishing forks would silently drop patches in downstream repos and break compilation (`search_push`, cancellation-aware `jaq`, Go 1.26 `new(expr)`).

Keeping one `oms-platform` workspace preserves compilation-unit modularity while respecting RFC-0001's rule: *a crate is a compilation boundary; a repository is a release and ownership boundary*.

---

## 3. Summary Remediation Matrix (All 13 N-API-Free Crates)

| # | Crate | Primary Ambient-Authority / Global-State Risks | Target Remediation Strategy |
|---|---|---|---|
| 1 | `oms-vfs` | `TOUCH_ROUTES` global mutable registry (`changes.rs:756`), `current_dir` (`native/mod.rs:130`), `Command::new("where")` (`msys.rs:223`), direct `std::fs` path ops (`changes.rs:114-532`) | **Instance-Scope Refactor** (`TouchRegistry` per session/engine) + replace path-based host reads with `oms-platform-fs-safe` `ConfinedRoot` |
| 2 | `oms-shell` | Process-wide POSIX `sigaction` & `PENDING` bitmap (`process/signals.rs:24,133-299`), Windows `SetConsoleCtrlHandler` (`process/signals.rs:344-492`) & `Console` modes/codepages (`sys/console.rs:248-249,454,468-473,716-727`), warm interpreter `POOL` (`sys/spawn/unix/warm.rs:113`), `umask` race (`process/host.rs:174`), global `park::REGISTRY` (`sys/park.rs:285`), `libc::kill` / `fork` / `exec`, direct `std::fs` & `UnixStream` | **Confined RPC Subprocess (`ConfinedNative`)** — NEVER embed `oms-shell` in-process with `oms-runtime`; isolate each authorization domain in its own confined subprocess (`oms-tool-shell` in Phase 2) |
| 3 | `oms-builtins` | `fork()+umask(0)` probe (`host.rs:777-788`), `std::process::Command` (`host.rs:1897`), `libc::kill` (`host.rs:3920`), `libc::sigaction` (`env.rs:1310-1311`), global `COLLATORS` cache (`locale.rs:155`), `RAYON_GLOBAL_POOL_AVAILABLE` (`host.rs:2090`), `PANIC_SCOPE_DEPTH` TLS (`host.rs:2077`), extensive direct `std::fs` / `std::env` / `nix` syscalls | **Confined RPC Subprocess (`ConfinedNative`)** alongside `oms-shell`; disable `jaq_core::unwrap_valr` (`std::process::exit`) |
| 4 | `oms-xfs` | Cross-session mutable walk `CACHE` (`walk/cache.rs:58`), `SESSIONS` pool (`walk/mod.rs:653`), `mounts::CACHE` + `~/.o2/ovnfs.yml` + `/proc/self/mountinfo` (`fs/mounts.rs:51,226-237,305`), `UnixStream::connect` to external OVNFS daemon (`ovnfs.rs:243`), `PI_WALK_WORKERS` / `OMS_PCRE2_JIT` env vars, direct `std::fs` | **Instance-Scope Refactor** (per-domain `WalkCache` & explicit `WalkConfig`, disable implicit `ovnfs` Unix socket outside trusted config) + **Confined RPC Subprocess** or brokered `ConfinedRoot` for untrusted roots |
| 5 | `oms-ast` | Global mutable `GRAMMAR_DIR` `RwLock` (`language/grammar.rs:107,141`), global Wasmtime `ENGINE` & TLS `WASM_PARSER` (`language/grammar.rs:106,137`), direct `std::fs::read` of `.wasm` grammars (`language/grammar.rs:189`) and source files (`block.rs:11314,11334`), global cross-session AST `CACHE` (`parse_cache.rs:435`) | **Instance-Scope Refactor** (`AstContext` owning `ParseCache` + verified grammar store, compile with `default-features = false` when WASM grammars aren't needed, feed bytes from brokered `oms-platform-fs-safe` instead of `block.rs` `std::fs`) |
| 6 | `oms-edit` | Global mutable `RESOLUTION_CACHE` (`modes/hashline/block.rs:36`) and `SyntaxCache` (`modes/hashline/syntax.rs:33`), path-based `std::fs::canonicalize` TOCTOU (`path_policy.rs:373-397`), direct `std::fs::read`/`metadata` (`files.rs:132,219`) | **Instance-Scope Refactor** (instance-scoped caches) + **Brokered I/O** (replace `path_policy.rs` `canonicalize` + `files.rs` `std::fs` with directory-FD `oms-platform-fs-safe::ConfinedRoot` + atomic brokered writes) |
| 7 | `oms-diff` | `PI_DIFF_DEVICE` env read cached in `LazyLock` (`lib.rs:24-29`), process-global Vulkan `Resident<Compute>` worker (`gpu.rs:29`), conditional `oms-vulkan` link (`Cargo.toml:16-18`) | **Instance-Scope Refactor** (pure CPU Myers diff by default via feature flag; inject device config explicitly; GPU acceleration behind **Audited Process Service** if enabled) |
| 8 | `oms-vulkan` | Runtime `dlopen` of `libvulkan.so.1` / `vulkan-1.dll` (`lib.rs:48-74`), background GPU warmup/idle threads (`resident.rs:14-38`) | **Audited Process Service (`PrivilegedService`)** or opt-in trusted compute worker; never expose raw Vulkan device creation inside untrusted `ConfinedNative` modules |
| 9 | `oms-iso` | Global `ACTIVE_MOUNTS` (`overlayfs.rs:177`), `PROJFS_SESSIONS` (`projfs.rs:327`), `LoadLibraryW` (`projfs.rs:242`), spawns `fuse-overlayfs` (`overlayfs.rs:178`) and `btrfs`/`zfs`/`git` CLIs (`btrfs.rs:84`, `zfs.rs:84`, `diff.rs:26`), direct `std::fs` recursive copy/remove (`rcopy.rs:77-413`) | **Audited Process Service (`PrivilegedService`)** — host-owned isolated-workspace provisioner (`SpeculationClass::Isolated`) under explicit operator/runtime control, never exposed directly to plugins |
| 10 | `oms-vcs` | Spawns `git` CLI (`git/cli.rs:271,458`), `libc::kill` process group termination (`git/cli.rs:685`), reads `LC_ALL`/`PATH`/`GIT_EXEC_PATH` (`git/cli.rs:221`, `git/mutate.rs:1527,1539`), `OnceLock` `BUILT_IN` (`git/mutate.rs:1542`), direct `std::fs` worktree access (`git/diff.rs:1744-1759`, `git/mod.rs:216`) | **Confined RPC Subprocess (`ConfinedNative`)** with explicit repo root confinement + brokered credentials for remote ops (no ambient git credential helper / `PATH` inheritance) |
| 11 | `oms-predict` | Process-wide macOS AppKit `SPELLING_THREAD` (`apple/appkit.rs:24`), `PI_SMOLLM_DEVICE` env read (`smollm/mod.rs:131`, `smollm/vulkan/mod.rs:342`), direct `std::fs` model/state R/W (`ngram/mod.rs:131-168`, `smollm/config.rs:118`), `oms-vulkan` / Metal GPU | **Audited Process Service (`PrivilegedService`)** for local inference/spelling service with explicit `StateDir`/`DeviceConfig` (no env sniffing) |
| 12 | `oms-voice` | Process-wide `dlopen` (`libpulse.so.0`, `libasound`) cached in `LazyLock` (`device/linux.rs:79,147,229`, `loopback/linux.rs:75,120`, `device/linux/devices.rs:125,337`), `PULSE_LATENCY_MSEC`/`PULSE_SERVER` env reads (`device/linux.rs:432-436`), direct `std::fs::create_dir_all` (`live.rs:420`) | **Audited Process Service (`PrivilegedService`)** — dedicated audio hardware daemon/service gated by explicit microphone/audio capability grant |
| 13 | `oms-web` | Process-global mutable `SHARED_CACHE` (`sites/mod.rs:372`) — already provides `Cache::isolated()` (`sites/mod.rs:376`); all other `LazyLock<Regex>` statics (`facts.rs`, `feed.rs`, `sites/*.rs`) are pure immutable regex automata | **Instance-Scope Refactor** — mandate `Cache::isolated()` per session/authorization domain, remove/forbid `Cache::default()` fallback to `SHARED_CACHE`, keep network fetching strictly in Host HTTP/Credential Broker |

---

## 4. Detailed Line-Referenced Findings (All 13 Crates)

### 4.1 `oms-vfs` (`crates/vfs`)
- **`crates/vfs/src/changes.rs:756-807` (`TOUCH_ROUTES`)**: Process-global `LazyLock<Mutex<HashMap<Arc<str>, Arc<RegisteredTouch>>>>` mapping string route IDs to `ChangeCollector` instances. Any code in the same process can register, collide on, or emit frames into another session's route ID.
  - *Remediation*: **Instance-Scope Refactor** — replace `TOUCH_ROUTES` with a session-owned `TouchRouter` passed explicitly to hooks/collectors; never share a global route table across sessions or authorization domains.
- **`crates/vfs/src/changes.rs:114, 148-149, 180, 230, 274, 476, 495, 532`**: Direct `std::fs::canonicalize`, `OpenOptions`, `symlink_metadata`, and `read_dir` on raw paths (vulnerable to symlink/rename TOCTOU when used on untrusted workspaces).
  - *Remediation*: Route host filesystem snapshots through `oms-platform-fs-safe::ConfinedRoot` (`openat2` directory-FD confinement).
- **`crates/vfs/src/native/mod.rs:130`**: Reads ambient `std::env::current_dir()` to absolutize relative paths.
  - *Remediation*: **Instance-Scope Refactor** — require an explicit root handle or base path; disallow implicit CWD resolution.
- **`crates/vfs/src/msys.rs:165, 179, 223`** & **`crates/vfs/src/native/windows.rs:159-160`**: Process-wide `LazyLock` caches of Windows MSYS/Git roots (populated by spawning `std::process::Command::new("where")` at `msys.rs:223`) and `PATHEXT` env var (`native/windows.rs:160`).
  - *Remediation*: Pass explicit host platform config from the trusted runtime rather than spawning `where` or reading ambient env lazily.
- **Benign immutable/counter statics**: `crates/vfs/src/file.rs:177` (`NULL_DEVICE_RDEV` read-only `/dev/null` rdev), `crates/vfs/src/fs.rs:112` (`COUNTER: AtomicU64` monotonic ID).

### 4.2 `oms-shell` (`crates/shell`)
`oms-shell` is the highest-authority crate in the platform because an interactive POSIX/zsh shell inherently assumes ownership of process signals, terminals, process groups, and child execution:
- **`crates/shell/src/process/signals.rs:24, 133-220` (Unix `PENDING` & `sigaction`)**: Process-global `static PENDING: AtomicU64` written by async-signal handler `on_signal`, and `Signals::set` / `Drop` mutating process-wide `libc::sigaction` dispositions (calling `crate::sys::dispositions_changed()`).
- **`crates/shell/src/process/signals.rs:246-299` (`RuntimeSignals`)**: Resets 12 process-wide signals (`SHELL_SET`: `SIGHUP`, `SIGINT`, `SIGQUIT`, `SIGTERM`, `SIGPIPE`, `SIGALRM`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU`, `SIGCHLD`, `SIGWINCH`, `SIGCONT`) to `SIG_DFL` and restores on drop — directly incompatible with concurrent sessions or hosting inside `oms-runtime`.
- **`crates/shell/src/process/signals.rs:344-350, 431-492` (Windows console signals)**: Process-global `PENDING`, `TRAPPED`, `IGNORED`, `REGISTERED` atomics + `SetConsoleCtrlHandler`.
- **`crates/shell/src/sys/console.rs:248-249, 454, 468-473, 495, 622, 716-727` (Windows console ownership)**: Global atomics `CTRL_C_CLAIMED`, `CLAIMS_CTRL_C`, `FORWARD_CTRL_C`; opens process `CONIN$`/`CONOUT$` via `CreateFileW`; mutates process-wide console modes (`SetConsoleMode`) and code pages (`SetConsoleCP`/`SetConsoleOutputCP`); calls `GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0)` (`console.rs:334`).
- **`crates/shell/src/sys/spawn/unix/warm.rs:113-121` (`POOL` & `JANITOR`)**: Process-wide pool of warm pre-forked interpreter processes (`warm_python` etc.) shared across callers — direct violation of RFC-0001 §4.3 (*prohibit untrusted process reuse across incompatible authorization domains*).
- **`crates/shell/src/sys/spawn/unix.rs:108, 520, 524, 860, 1304-1306`**: Process-global spawn mailboxes (`IDLE`), signal disposition generation (`DISPOSITIONS`, `HOST_IGNORED`), and TLS spawn state (`EXEC_ENV`, `ACTIONS`, `ATTRS`).
- **`crates/shell/src/sys/park.rs:285`**, **`crates/shell/src/sys/fs.rs:1041`**, **`crates/shell/src/sys/pump/orphan.rs:37`**, **`crates/shell/src/sys/spawn/windows.rs:1085`**: Process-wide child exit `REGISTRY`, Windows pending named pipes `PENDING`, orphan pump thread `ORPHANS`, Windows `GROUP_LEADERS`.
- **`crates/shell/src/process/host.rs:174-175, 376`** & **`crates/shell/src/host.rs:1011`**: Process-wide `libc::umask(0); libc::umask(mask)` race (mutates process umask non-atomically across threads!) and direct `libc::kill`.
- **`crates/shell/src/bash/vm/zsh/terminfo_db.rs:692, 738, 760, 1054`** & **`crates/shell/src/bash/vm/builtins/zsh_mod_pcre.rs:43`**: Global mutable terminfo `CACHE`, shared static `VARS: Mutex<([i32; 26], [i32; 26])>`, direct `std::fs::read` of terminfo files, global PCRE cache.
- **`crates/shell/src/git/mod.rs:731, 808`**: Direct `std::process::Command::new("git")` and `std::env::vars_os()`.
- **Remediation**: **Confined RPC Subprocess (`ConfinedNative`)**. Never link `oms-shell` into `oms-runtime` for executing untrusted commands. Spawn a dedicated confined subprocess per authorization domain with explicit FD/env/cgroup/PID cleanup and zero cross-domain warm-pool sharing.

### 4.3 `oms-builtins` (`crates/builtins`)
- **`crates/builtins/src/host.rs:739, 777-788`**: Forks the host process (`libc::fork()`) solely to read `libc::umask(0)` without racing host threads, caching the result in `static MASK: OnceLock<u32>`. Forking a multi-threaded Tokio host process is hazardous and unacceptable inside `oms-runtime`.
- **`crates/builtins/src/host.rs:1897, 1901, 3920`**: Direct `std::process::Command::new` and `libc::kill(-pid, signal)`.
- **`crates/builtins/src/host.rs:2077, 2090`**: TLS `PANIC_SCOPE_DEPTH` (used by `oms-natives` crash hook) and process-global `RAYON_GLOBAL_POOL_AVAILABLE`.
- **`crates/builtins/src/env.rs:1310-1311`**: Queries `libc::sigaction`.
- **`crates/builtins/src/locale.rs:155`** & **`crates/builtins/src/ls.rs:4025`**: Process-global `COLLATORS` cache and cached OS `HOSTNAME`.
- **Direct OS FS / Network / Env**: Hundreds of utility implementations read/write via `std::fs`, query `std::env`, resolve DNS (`hostname.rs:6`), or call `nix`/`windows-sys` directly (`mv.rs:1015` `CreateFileW`).
- **Remediation**: **Confined RPC Subprocess (`ConfinedNative`)** packaged with `oms-tool-shell` (Phase 2). Any individual pure utility (e.g., `jq` via `jaq-*`) reused standalone MUST run through an explicit instance host and NEVER invoke `jaq_core::unwrap_valr` (see §5.3).

### 4.4 `oms-xfs` (`crates/xfs`)
- **`crates/xfs/src/walk/cache.rs:58` (`CACHE`)**: Process-global walk result `Cache` (`LazyLock<Cache>`). If shared across sessions or tenants with different `FsRead` grants, one authorization domain could observe cached directory listings from another!
- **`crates/xfs/src/walk/mod.rs:196, 653`**: Reads ambient `PI_WALK_WORKERS` into `LazyLock` and pools native directory listing buffers in process-global `static SESSIONS: Mutex<Vec<Session>>`.
- **`crates/xfs/src/fs/mounts.rs:51, 94, 152, 226-237, 305`**: Process-global mount table `CACHE` (`Mutex<Option<(Instant, Arc<Mounts>)>>`), reads `HOME/.o2/ovnfs.yml`, `OVNFS_STATE`, `XDG_STATE_HOME`, and `/proc/self/mountinfo`.
- **`crates/xfs/src/ovnfs.rs:243`**: Direct `tokio::net::UnixStream::connect(socket)` to an external OVNFS daemon discovered via ambient environment/home config!
- **`crates/xfs/src/fs/root.rs:20`** & **`crates/xfs/src/ignore.rs:602, 854`**: Reads `std::env::current_dir()` and arbitrary env vars.
- **`crates/xfs/src/grep/engine.rs:18-19`**: Reads `OMS_PCRE2_JIT` env var into `LazyLock`.
- **`crates/xfs/src/fs/native/linux.rs:59-62`** & **`crates/xfs/src/fs/native/unix.rs:196`**: Process-wide capability probe caches (`NOATIME`, `NO_STATX`, `STABLE` device list).
- **Remediation**: **Instance-Scope Refactor** — inject `WalkCache`, `MountTable` (with OVNFS disabled unless explicitly configured by trusted host config), and `SearchConfig` per instance; enforce root confinement via `oms-platform-fs-safe::ConfinedRoot` (or run inside `ConfinedNative` tool subprocesses).

### 4.5 `oms-ast` (`crates/ast`)
- **`crates/ast/src/language/grammar.rs:106-110, 137, 141-143, 189`**:
  - Global mutable `static GRAMMAR_DIR: RwLock<Option<PathBuf>>` set via `set_grammar_dir(...)`.
  - Global Wasmtime `static ENGINE: LazyLock<Engine>` + thread-local `WASM_PARSER`.
  - Loads arbitrary `.wasm` grammar binaries directly from disk via `std::fs::read(&path)` (`grammar.rs:189`) with no cryptographic digest verification!
- **`crates/ast/src/parse_cache.rs:435` (`CACHE`)**: Process-global `LazyLock<Mutex<Cache>>` keyed by path/content — potential cross-session data retention / side-channel if shared across domains.
- **`crates/ast/src/block.rs:11314, 11334`**: Direct `std::fs::metadata(path)` and `std::fs::read_to_string(path)` bypassing any capability broker.
- **Remediation**: **Instance-Scope Refactor** — build `oms-ast` with `default-features = false` (17 statically linked pure grammars, zero Wasmtime grammar loader) unless WASM grammars are cryptographically verified via `oms-store`; scope `ParseCache` per session/worker instance; feed source buffers via `oms-platform-fs-safe::ConfinedRoot::read_file_bounded` instead of raw paths.

### 4.6 `oms-edit` (`crates/edit`)
- **`crates/edit/src/modes/hashline/block.rs:36` (`RESOLUTION_CACHE`)** & **`crates/edit/src/modes/hashline/syntax.rs:33` (`CACHE`)**: Process-global mutable `LazyLock<Mutex<...>>` caches retaining parsed AST/block resolution results across calls.
- **`crates/edit/src/files.rs:132, 219`**: Direct `std::fs::metadata` and `std::fs::read`.
- **`crates/edit/src/path_policy.rs:373-397`**: Containment check relies on `std::fs::canonicalize` + `std::fs::symlink_metadata` on paths — inherently vulnerable to symlink-swap TOCTOU races between policy check and subsequent `open`/`write`.
- **Remediation**: **Instance-Scope Refactor** (move `ResolutionCache` & `SyntaxCache` onto an `EditEngine` instance) + **Brokered I/O** (replace `path_policy.rs` + `files.rs` host reads with `oms-platform-fs-safe::ConfinedRoot` directory-FD `openat2`, and route mutations through the Capability Broker).

### 4.7 `oms-diff` (`crates/diff`)
- **`crates/diff/Cargo.toml:16-18`**: Pulls `oms-vulkan` unconditionally on little-endian Linux/Windows.
- **`crates/diff/src/lib.rs:24-29`**: Reads `PI_DIFF_DEVICE` env var once into `static DEVICE: LazyLock<Device>`.
- **`crates/diff/src/gpu.rs:29`**: Process-global `static DEVICE: Resident<Compute> = Resident::new(create)` launching a background Vulkan GPU lifecycle thread.
- **Remediation**: **Instance-Scope Refactor** — gate `oms-vulkan` behind an optional `gpu` Cargo feature (default off for pure-CPU diffing in confined modules), pass `DiffDevice` explicitly instead of reading `PI_DIFF_DEVICE`, and keep GPU diff dispatch behind an **Audited Process Service** if enabled.

### 4.8 `oms-vulkan` (`crates/vulkan`)
- **`crates/vulkan/src/lib.rs:48-74`**: Dynamically loads `libvulkan.so.1` (Linux) or `%SystemDirectory%\vulkan-1.dll` (Windows) via `unsafe { ash::Entry::load_from(loader) }` (`lib.rs:69`), opening direct GPU driver ICDs (`/dev/dri/*` / vendor shared libraries).
- **`crates/vulkan/src/resident.rs:14-38`**: Spawns long-lived GPU warmup/idle worker threads per `Resident<T>` instance. (Note: `CREATED`/`ATTEMPTS` at `resident.rs:271, 302` are `#[cfg(test)]` only.)
- **Remediation**: **Audited Process Service (`PrivilegedService`)**. Never load Vulkan ICDs inside untrusted `ConfinedNative` modules (incompatible with strict seccomp/Landlock sandboxes).

### 4.9 `oms-iso` (`crates/iso`)
- **`crates/iso/src/overlayfs.rs:177-183`**: Process-global `ACTIVE_MOUNTS: LazyLock<Mutex<BTreeMap<PathBuf, MountFlavor>>>`, `FUSE_OVERLAYFS: AtomicBool`, and spawns `fuse-overlayfs` / `mount` / `fusermount` commands.
- **`crates/iso/src/projfs.rs:242, 327-334`**: Process-global `PROJFS_SESSIONS`, `LOADED` flag, dynamic `LoadLibraryW` of Windows ProjectedFS DLL, reads ambient env (`projfs.rs:85`).
- **`crates/iso/src/btrfs.rs:84`** & **`crates/iso/src/zfs.rs:84`**: Global `CLI_AVAILABLE` probe caches + CLI invocations (`btrfs`, `zfs`).
- **`crates/iso/src/rcopy.rs:77-413`** & **`crates/iso/src/diff.rs:26, 89, 310, 435-443`**: Direct `std::fs` recursive copy/remove/walk and `tokio::process::Command`.
- **Remediation**: **Audited Process Service (`PrivilegedService`)** — host-owned isolated-workspace manager for RFC-0001 `SpeculationClass::Isolated` and sandbox staging, with mount lifecycle bound to an explicit `IsoManager` instance rather than global maps.

### 4.10 `oms-vcs` (`crates/vcs`)
- **`crates/vcs/src/git/cli.rs:221, 271, 458, 685`**: Spawns external `git` binaries (`tokio::process::Command` / `std::process::Command`), reads `LC_ALL`, kills child process groups via `libc::kill`.
- **`crates/vcs/src/git/mutate.rs:1400, 1527, 1539, 1542`**: Reads ambient `PATH` and `GIT_EXEC_PATH`, caches resolved built-in exec path in `static BUILT_IN: OnceLock<Option<String>>`.
- **`crates/vcs/src/git/diff.rs:1010, 1744-1759`** & **`crates/vcs/src/git/mod.rs:216`**: Direct `std::fs` reads/metadata/symlink reads on repository paths.
- **Remediation**: **Confined RPC Subprocess (`ConfinedNative`)** per authorized repository root. Clean environment (no ambient credential helpers / arbitrary `PATH`); route remote network auth through the Host Credential Broker.

### 4.11 `oms-predict` (`crates/predict`)
- **`crates/predict/src/apple/appkit.rs:24`**: Process-wide `static SPELLING_THREAD: LazyLock<flume::Sender<Job>>` spawning a dedicated macOS AppKit/Objective-C thread (`NSSpellChecker` + XPC).
- **`crates/predict/src/smollm/mod.rs:131`** & **`crates/predict/src/smollm/vulkan/mod.rs:342`**: Reads ambient `PI_SMOLLM_DEVICE` env var.
- **`crates/predict/src/ngram/mod.rs:131-168`** & **`crates/predict/src/smollm/config.rs:118`**: Direct `std::fs` reads/writes/atomic renames on model & state directories.
- **`crates/predict/src/ngram/web.rs:358`**: Read-only `static PRIOR: LazyLock<Result<WebPrior, String>>` (embedded static prior — benign).
- **Remediation**: **Audited Process Service (`PrivilegedService`)** for local prediction/inference daemon with explicit config & scoped model/state directories.

### 4.12 `oms-voice` (`crates/voice`)
- **`crates/voice/src/device/linux.rs:79, 147, 229, 432-436`**, **`crates/voice/src/device/linux/devices.rs:125, 337`**, **`crates/voice/src/loopback/linux.rs:75, 120`**: Process-wide `LazyLock` handles loading `libpulse.so.0` and `libasound` via `libc::dlopen`, reading `PULSE_LATENCY_MSEC` / `PULSE_SERVER` env vars, and opening OS audio capture/playback streams.
- **`crates/voice/src/live.rs:420`**: Direct `std::fs::create_dir_all`.
- **Remediation**: **Audited Process Service (`PrivilegedService`)** — dedicated audio device service gated by explicit operator/user media capabilities.

### 4.13 `oms-web` (`crates/web`)
- **`crates/web/src/sites/mod.rs:369-382` (`SHARED_CACHE`)**: Process-global `static SHARED_CACHE: LazyLock<Mutex<Store>>` used whenever `Cache::default()` (`Cache(None)`) is chosen. Crucially, `Cache::isolated()` (`sites/mod.rs:376`) already exists!
- **All other statics (`web/src/facts.rs:288,422`, `web/src/feed.rs:6`, `web/src/sites/*.rs`)**: Pure immutable `LazyLock<Regex>` compiled automata — **zero mutable state, zero ambient I/O**.
- **Remediation**: **Instance-Scope Refactor** — require `Cache::isolated()` per session/authorization domain and remove the `SHARED_CACHE` default fallback. Because `oms-web` is pure HTML/XML/JSON parsing/extraction (zero HTTP client sockets in `Cargo.toml`!), it is one of the cleanest crates for Phase 2 reuse once `SHARED_CACHE` is eliminated.

---

## 5. Audit of the 6 Pure Vendored Patches & `[patch.crates-io]` Preservation (`R23`)

From `/home/oms/oh-my-soup/Cargo.toml:40-59`, the workspace applies 7 `[patch.crates-io]` overrides. **Six** are required by the 13 N-API-free crates and MUST be mirrored verbatim into `/home/oms/oms-next/oms-platform/Cargo.toml` (or published as pinned forks) before Phase 2 wires the corresponding `oh-my-soup` crates:

| # | Patched Crate | Base Version | Consumers in `oms-platform` | Local Patch Purpose | Ambient Authority Findings |
|---|---|---|---|---|---|
| 1 | `candle-metal-kernels` | `0.9.2` | `oms-predict` (`macos`, via `candle-core`/`candle-nn`) | Backports Metal 4.1 shader support (`huggingface/candle#4220`) and propagates shader compilation errors without upgrading Candle (`0.10+` conflicts with `tokenizers`/`safetensors`). | Reads `CANDLE_METAL_COMPUTE_PER_BUFFER`, `CANDLE_METAL_COMMAND_POOL_SIZE` (`src/metal/commands.rs:60,67`) and debug truthy env flags (`src/utils.rs:256`); macOS Metal GPU library load (`src/metal/device.rs:99`). Isolate in `oms-predict` `PrivilegedService`. |
| 2 | `grep-searcher` | `0.1.18` | `oms-xfs`, `oms-builtins` | Adds chunk-fed async `Searcher::search_push` / `PushSearch` (`src/searcher/push.rs`, `src/line_buffer.rs`) so readiness-driven streams never park a thread on blocking `io::Read`; fixes NUL line-terminator fast-path bug (`src/searcher/core.rs`). | **Clean** — zero globals, zero env/FS/process ambient authority. |
| 3 | `jaq-core` | `3.1.2` | `oms-builtins` (and patched `jaq-json`, `jaq-std`) | Opt-in cancellation polling (`src/data.rs`), heap pull driver (`src/pull.rs`) bounding recursion depth instead of native stack overflow, jq 1.8.2 grammar/eval/path semantics (`src/filter.rs`, `src/load/`, `src/compile.rs`). | **CRITICAL TRAP**: `src/val.rs:39-47` (`pub fn unwrap_valr`) calls **`std::process::exit(exit_code)`** on a `halt` filter when `feature = "std"` is active! Callers MUST handle `Exn` explicitly (never invoke `unwrap_valr` in-process) or run `jq` in a confined RPC subprocess. |
| 4 | `jaq-json` | `2.0.3` | `oms-builtins` | Port of jq 1.8.2 incremental parser (`MAX_DEPTH = 10000`, `src/read.rs`), bounded printer (`TOO_DEEP`, `src/write.rs`), jq number/UTF-8 repair & error messages. | **Clean** — zero globals, zero ambient authority. |
| 5 | `jaq-std` | `3.0.4` | `oms-builtins`, `jaq-json` | jq 1.8.2 stdlib (`src/defs.jq`, `src/lib.rs`), Oniguruma regex (`src/regex.rs`), C-compat `timegm`/`mktime`/`strftime`/`strptime` (`src/time.rs`), `libm` math (`src/math.rs`). | `src/time.rs` reads local timezone semantics via `jiff`/C-compat helpers; otherwise **clean** (no process-global mutable state or FS/net I/O). |
| 6 | `tree-sitter-go` | `0.25.0` | `oms-ast` | Carries upstream PR #193 grammar fix so Go 1.26 `new(expr)` parses cleanly (`grammar.js`, regenerated `src/parser.c`). | **Clean** — pure C parser table compiled by `cc`, zero ambient authority. |

### Explicitly Excluded Vendored Patch
- **`crates/vendor/napi` (`3.16.3`)**: Fixes Bun `bun test --isolate` env pinning (`0001-release-superseded-env-handles.patch`), adds `set_external_release_hook` (`0002`), and fixes `AbortSignal` weak-ref leak (`0003`). Only consumed by `oms-natives`. **MUST NOT** be mirrored into `oms-platform`.

### Exact `[patch.crates-io]` Block Required for Phase 2 Wiring
When Phase 2 vendors or mirrors the 6 patches into `/home/oms/oms-next/oms-platform/crates/vendor/`, the workspace root `Cargo.toml` MUST preserve:

```toml
[patch.crates-io]
candle-metal-kernels = { path = "crates/vendor/candle-metal-kernels" }
grep-searcher        = { path = "crates/vendor/grep-searcher" }
jaq-core             = { path = "crates/vendor/jaq-core" }
jaq-json             = { path = "crates/vendor/jaq-json" }
jaq-std              = { path = "crates/vendor/jaq-std" }
tree-sitter-go       = { path = "crates/vendor/tree-sitter-go" }
```

*(Note: Never drop any single `jaq-*` entry independently — `jaq-core`, `jaq-json`, and `jaq-std` share custom patched `ValT`/`DataT` traits and must be patched as an atomic triad.)*

---

## 6. Phase 1 Foundation Provided in `oms-platform`

To unblock Phase 1 (`oms-runtime` Host Capability Broker and `oms-store` race-resistant archive installer) immediately without pulling un-refactored `oh-my-soup` crates into the trusted computing base:

1. **`crates/oms-platform-fs-safe`**: Zero-ambient-state, instance-scoped, directory-FD-confined (`ConfinedRoot`) filesystem reader, directory lister, lexical path validator, case-collision detector, and atomic two-phase streaming `.tar.gz` extractor backed by Linux `openat2(2)` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`) with `O_NOFOLLOW` component-by-component `openat(2)` fallback.
2. **`crates/oms-platform-bridge`**: Pure-Rust integration facade re-exporting `oms-platform-fs-safe` and encoding the machine-readable crate & vendor-patch audit manifest ready for Phase 2 crate onboarding.
