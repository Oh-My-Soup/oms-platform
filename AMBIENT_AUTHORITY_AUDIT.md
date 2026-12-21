# Ambient authority audit

This document lists where the Rust crates of [oh-my-soup](https://github.com/Oh-My-Soup/oh-my-soup) use process-wide state or reach the operating system directly, and what must change before OMS reuses them. It is for anyone moving one of those crates into an OMS module.

The audit covers oh-my-soup v19.7.1. All file paths and line numbers refer to that version unless they name an `oms-platform` file. None of the audited crates or patches are in `oms-platform` yet.

[RFC-0001](https://github.com/Oh-My-Soup/oms-engine/blob/main/docs/RFC-0001.md) section 6 covers crate reuse, and section 6.2 requires this audit. Its code for repository boundaries, crate reuse and patches is `R23`, and its code for independent versioning is `R24`.

## Scope

oh-my-soup has 14 non-vendored crates in `crates/`:

- 13 do not use N-API and are audited here: `oms-ast`, `oms-builtins`, `oms-diff`, `oms-edit`, `oms-iso`, `oms-predict`, `oms-shell`, `oms-vcs`, `oms-vfs`, `oms-voice`, `oms-vulkan`, `oms-web` and `oms-xfs`.
- 1 is the Node/Bun N-API bridge, `oms-natives`. It is [excluded](#excluded-crate).

It has 7 vendored crates in `crates/vendor/`:

- 6 are Rust or C grammar patches that must be preserved: `candle-metal-kernels`, `grep-searcher`, `jaq-core`, `jaq-json`, `jaq-std` and `tree-sitter-go`.
- 1, `vendor/napi`, is [excluded](#excluded-patch).

A crate without N-API is not necessarily isolated. For the 13 crates and 6 patches, the audit records:

- process-wide mutable state
- ownership of OS signals and the console
- direct file system, mount and symlink calls
- process spawn and kill calls
- environment reads
- dynamic library loading

## Remedies

Each crate is assigned one of three remedies. The rest of this document uses the short names.

| Remedy | What it means | Name in `oms-platform-bridge` |
| --- | --- | --- |
| Instance scope | Move global caches, environment reads and route tables into instance structs that are passed through capability or context handles | `InstanceScopeRefactor` |
| Host service | Put the crate behind a broker, or a single hardware or mount manager, that the host owns and that only trusted local configuration can set up (`PrivilegedService`) | `AuditedProcessService` |
| Confined process | Run the crate in an OS-confined child process that speaks length-prefixed Protobuf (`oms-wire`) and is never reused across authorization domains (`ConfinedNative`) | `ConfinedRpcSubprocess` |

The confinement for a confined process is Linux Landlock, seccomp, `NO_NEW_PRIVS`, file descriptor and environment cleanup, and rlimits.

## Summary

| Crate | Remedy | Main risk |
| --- | --- | --- |
| [oms-vfs](#oms-vfs) | Instance scope | Global route table shared by all sessions |
| [oms-shell](#oms-shell) | Confined process | Owns signals, console and child processes |
| [oms-builtins](#oms-builtins) | Confined process | Forks, spawns and kills processes |
| [oms-xfs](#oms-xfs) | Instance scope | Directory cache shared across sessions |
| [oms-ast](#oms-ast) | Instance scope | Loads unverified WASM grammars |
| [oms-edit](#oms-edit) | Instance scope | Path check open to symlink swaps |
| [oms-diff](#oms-diff) | Instance scope | Global GPU worker |
| [oms-vulkan](#oms-vulkan) | Host service | Loads GPU drivers at run time |
| [oms-iso](#oms-iso) | Host service | Global mount table |
| [oms-vcs](#oms-vcs) | Confined process | Runs `git` with the host environment |
| [oms-predict](#oms-predict) | Host service | Global spelling thread and GPU use |
| [oms-voice](#oms-voice) | Host service | Opens audio devices |
| [oms-web](#oms-web) | Instance scope | Cache shared across sessions |

## Dependencies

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

### Crate edges

These edges come from each crate's `Cargo.toml`.

| Crate | Declared in | Depends on | Patches needed |
| --- | --- | --- | --- |
| `oms-ast` | `crates/ast/Cargo.toml:25-26` | `oms-xfs`, `oms-vfs` | `tree-sitter-go` |
| `oms-builtins` | `crates/builtins/Cargo.toml:66-70,83` | `oms-ast` (optional), `oms-diff`, `oms-xfs`, `oms-vfs`, `oms-iso` (unix/win) | `grep-searcher`, `jaq-core`, `jaq-json`, `jaq-std` |
| `oms-diff` | `crates/diff/Cargo.toml:16-18` | `oms-vulkan` (little-endian `windows`/`linux`) | None |
| `oms-edit` | `crates/edit/Cargo.toml:16-18` | `oms-ast`, `oms-diff`, `oms-xfs` | Through `ast` and `xfs` |
| `oms-iso` | `crates/iso/Cargo.toml:15` | `oms-diff` | Through `diff` |
| `oms-predict` | `crates/predict/Cargo.toml:22-27` | `oms-vulkan` (`windows`/`linux`) | `candle-metal-kernels` (`macos`, through `candle-core` and `candle-nn`) |
| `oms-shell` | `crates/shell/Cargo.toml:43-45` | `oms-builtins`, `oms-vcs`, `oms-vfs` | Through `builtins` |
| `oms-vcs` | `crates/vcs/Cargo.toml:17` | `oms-iso` | Through `iso` |
| `oms-vfs` | `crates/vfs/Cargo.toml` | None | None |
| `oms-voice` | `crates/voice/Cargo.toml` | None | None |
| `oms-vulkan` | `crates/vulkan/Cargo.toml` | None | None |
| `oms-web` | `crates/web/Cargo.toml` | None | None |
| `oms-xfs` | `crates/xfs/Cargo.toml:23` | `oms-vfs` | `grep-searcher` |

### Excluded crate

`oms-natives` (`crates/natives/Cargo.toml`) stays in `oh-my-soup` and must not enter `oms-platform`.

- It is built as `crate-type = ["cdylib"]`.
- It binds `napi`, `napi-derive` and `napi-build`.
- It also binds the desktop and accessibility crates `ashpd`, `atspi`, `xcap` and `mach2`.
- Extracting its desktop and browser features is left for later.

### Why one workspace

RFC-0001 treats a crate as a compilation boundary, and a repository as a release and ownership boundary. Splitting `oms-platform` into several repositories now would create release and dependency cycles, and the `[patch.crates-io]` entries would drift apart:

- `oms-edit → oms-ast → oms-xfs → oms-vfs` ties together code editing, tree-sitter parsing, parallel walking and grep, and the virtual file system.
- `oms-diff → oms-vulkan` makes `oms-vulkan` a transitive dependency on Linux and Windows of everything that uses `oms-diff`: `oms-iso → oms-diff`, `oms-vcs → oms-iso`, `oms-builtins → oms-diff + oms-iso` and `oms-edit → oms-diff`.
- `oms-shell → oms-builtins → {oms-ast, oms-diff, oms-xfs, oms-vfs, oms-iso}` and `oms-shell → oms-vcs → oms-iso` mean the shell reaches almost the whole platform.
- Cargo applies `[patch.crates-io]` only from the workspace root. Separate repositories would silently lose the patches until forks are published.

Losing the patches would break compilation of the crates that rely on them:

- `grep-searcher` (`search_push`) in `oms-xfs` and `oms-builtins`
- `jaq-*` (cancellation) in `oms-builtins`
- `tree-sitter-go` (Go 1.26 `new(expr)`) in `oms-ast`
- `candle-metal-kernels` in `oms-predict`

## Crate findings

Each section gives the source directory, the remedy, the findings and the required changes. Findings marked harmless need no change.

### oms-vfs

Source: `crates/vfs`. Remedy: instance scope.

Findings:

- `crates/vfs/src/changes.rs:756-807`: `TOUCH_ROUTES` is a process-wide `LazyLock<Mutex<HashMap<Arc<str>, Arc<RegisteredTouch>>>>` that maps string route IDs to `ChangeCollector` instances. Any code in the process can register a route, collide with one, or send frames into another session's route.
- `crates/vfs/src/changes.rs:114, 148-149, 180, 230, 274, 476, 495, 532`: calls `std::fs::canonicalize`, `OpenOptions`, `symlink_metadata` and `read_dir` on raw paths. On an untrusted workspace, a symlink or rename between check and use (TOCTOU) can redirect them.
- `crates/vfs/src/native/mod.rs:130`: reads `std::env::current_dir()` to make relative paths absolute.
- `crates/vfs/src/msys.rs:165, 179, 223`: caches the Windows MSYS and Git roots in process-wide `LazyLock` values. Line 223 fills them by running `std::process::Command::new("where")`.
- `crates/vfs/src/native/windows.rs:159-160`: caches the `PATHEXT` environment variable (line 160) in a process-wide `LazyLock`.
- `crates/vfs/src/file.rs:177`: harmless. `NULL_DEVICE_RDEV` is the read-only device number of `/dev/null`.
- `crates/vfs/src/fs.rs:112`: harmless. `COUNTER: AtomicU64` hands out increasing IDs.

Required changes:

- Replace `TOUCH_ROUTES` with a `TouchRouter` that each session owns and passes to hooks and collectors. Never share a route table across sessions or authorization domains.
- Take host file system snapshots through `oms-platform-fs-safe::ConfinedRoot`, which confines access to an open directory with `openat2`.
- Require a root handle or base path. Do not fall back to the current directory.
- Pass host platform settings in from the trusted runtime instead of running `where` or reading the environment on first use.

### oms-shell

Source: `crates/shell`. Remedy: confined process.

Findings:

- This crate holds the most authority of the 13. An interactive POSIX/zsh shell assumes that it owns process signals, terminals, process groups and child execution.
- `crates/shell/src/process/signals.rs:24, 133-220`: on Unix, `static PENDING: AtomicU64` is process-wide and written by the signal handler `on_signal`. `Signals::set` and its `Drop` change process-wide `libc::sigaction` dispositions and call `crate::sys::dispositions_changed()`.
- `crates/shell/src/process/signals.rs:246-299`: `RuntimeSignals` resets 12 process-wide signals to `SIG_DFL` and restores them on drop. This is incompatible with concurrent sessions and with running inside `oms-runtime`. The set is `SHELL_SET`: `SIGHUP`, `SIGINT`, `SIGQUIT`, `SIGTERM`, `SIGPIPE`, `SIGALRM`, `SIGTSTP`, `SIGTTIN`, `SIGTTOU`, `SIGCHLD`, `SIGWINCH` and `SIGCONT`.
- `crates/shell/src/process/signals.rs:344-350, 431-492`: on Windows, the atomics `PENDING`, `TRAPPED`, `IGNORED` and `REGISTERED` are process-wide, and the crate installs a handler with `SetConsoleCtrlHandler`.
- `crates/shell/src/sys/console.rs:248-249, 454, 468-473, 495, 622, 716-727`: takes over the Windows console.
  - Keeps the global atomics `CTRL_C_CLAIMED`, `CLAIMS_CTRL_C` and `FORWARD_CTRL_C`.
  - Opens the process `CONIN$` and `CONOUT$` with `CreateFileW`.
  - Changes the process-wide console modes (`SetConsoleMode`) and code pages (`SetConsoleCP`, `SetConsoleOutputCP`).
- `crates/shell/src/sys/console.rs:334`: calls `GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0)`.
- `crates/shell/src/sys/spawn/unix/warm.rs:113-121`: `POOL` and `JANITOR` keep a process-wide pool of pre-forked interpreters (such as `warm_python`) that all callers share. RFC-0001 section 4.3 prohibits reusing untrusted processes across incompatible authorization domains.
- `crates/shell/src/sys/spawn/unix.rs:108, 520, 524, 860, 1304-1306`: holds process-wide spawn mailboxes (`IDLE`), signal disposition state (`DISPOSITIONS`, `HOST_IGNORED`) and thread-local spawn state (`EXEC_ENV`, `ACTIONS`, `ATTRS`).
- `crates/shell/src/sys/park.rs:285`: `REGISTRY` tracks child exits process-wide.
- `crates/shell/src/sys/fs.rs:1041`: `PENDING` tracks pending Windows named pipes process-wide.
- `crates/shell/src/sys/pump/orphan.rs:37`: `ORPHANS` is a process-wide orphan pump thread.
- `crates/shell/src/sys/spawn/windows.rs:1085`: `GROUP_LEADERS` is process-wide Windows state.
- `crates/shell/src/process/host.rs:174-175, 376` and `crates/shell/src/host.rs:1011`: run `libc::umask(0); libc::umask(mask)`, which changes the process umask and is not atomic across threads. They also call `libc::kill` directly.
- `crates/shell/src/bash/vm/zsh/terminfo_db.rs:692, 738, 760, 1054`: keeps a global mutable terminfo `CACHE` and a shared `VARS: Mutex<([i32; 26], [i32; 26])>`, and reads terminfo files with `std::fs::read`.
- `crates/shell/src/bash/vm/builtins/zsh_mod_pcre.rs:43`: keeps a global PCRE cache.
- `crates/shell/src/git/mod.rs:731, 808`: calls `std::process::Command::new("git")` and `std::env::vars_os()`.
- The crate also uses `fork`, `exec`, `std::fs` and `UnixStream` directly.

Required changes:

- Never link `oms-shell` into `oms-runtime` to run untrusted commands.
- Start one confined process per authorization domain, as `oms-tool-shell`.
- Clean up its file descriptors, environment, cgroup and PIDs explicitly.
- Never share warm interpreters across domains.

### oms-builtins

Source: `crates/builtins`. Remedy: confined process.

Findings:

- `crates/builtins/src/host.rs:739, 777-788`: forks the host process with `libc::fork()` only to read `libc::umask(0)` without racing host threads, and caches the result in `static MASK: OnceLock<u32>`. Forking a multi-threaded Tokio host is hazardous and not acceptable inside `oms-runtime`.
- `crates/builtins/src/host.rs:1897, 1901, 3920`: calls `std::process::Command::new` and `libc::kill(-pid, signal)`.
- `crates/builtins/src/host.rs:2077, 2090`: keeps the thread-local `PANIC_SCOPE_DEPTH`, which the `oms-natives` crash hook uses, and the process-wide `RAYON_GLOBAL_POOL_AVAILABLE`.
- `crates/builtins/src/env.rs:1310-1311`: queries `libc::sigaction`.
- `crates/builtins/src/locale.rs:155`: keeps a process-wide `COLLATORS` cache.
- `crates/builtins/src/ls.rs:4025`: caches the OS `HOSTNAME`.
- `crates/builtins/src/hostname.rs:6`: resolves DNS.
- `crates/builtins/src/mv.rs:1015`: calls `CreateFileW` directly.
- Hundreds of utility implementations use `std::fs`, `std::env`, `nix` or `windows-sys` directly.

Required changes:

- Package this crate with `oms-tool-shell`.
- If a single utility is reused on its own, such as `jq` through `jaq-*`, run it through an explicit instance host.
- Never call `jaq_core::unwrap_valr`, which can end the process. See [jaq-core](#jaq-core).

### oms-xfs

Source: `crates/xfs`. Remedy: instance scope.

Findings:

- `crates/xfs/src/walk/cache.rs:58`: `CACHE` is a process-wide walk result `Cache` (`LazyLock<Cache>`). If sessions or tenants with different `FsRead` grants share it, one authorization domain can see directory listings cached for another.
- `crates/xfs/src/walk/mod.rs:196, 653`: reads `PI_WALK_WORKERS` into a `LazyLock`, and pools directory listing buffers in the process-wide `static SESSIONS: Mutex<Vec<Session>>`.
- `crates/xfs/src/fs/mounts.rs:51, 94, 152, 226-237, 305`: keeps a process-wide mount table `CACHE` (`Mutex<Option<(Instant, Arc<Mounts>)>>`). Reads `HOME/.o2/ovnfs.yml`, `OVNFS_STATE`, `XDG_STATE_HOME` and `/proc/self/mountinfo`.
- `crates/xfs/src/ovnfs.rs:243`: connects to an external OVNFS daemon with `tokio::net::UnixStream::connect(socket)`. The daemon is found through the environment and home directory configuration.
- `crates/xfs/src/fs/root.rs:20` and `crates/xfs/src/ignore.rs:602, 854`: read `std::env::current_dir()` and arbitrary environment variables.
- `crates/xfs/src/grep/engine.rs:18-19`: reads `OMS_PCRE2_JIT` into a `LazyLock`.
- `crates/xfs/src/fs/native/linux.rs:59-62` and `crates/xfs/src/fs/native/unix.rs:196`: cache capability probes process-wide (`NOATIME`, `NO_STATX` and the `STABLE` device list).
- The crate also uses `std::fs` directly.

Required changes:

- Give each instance its own `WalkCache`, `WalkConfig`, `MountTable` and `SearchConfig`. Caches belong to one authorization domain.
- Keep OVNFS and its Unix socket off unless trusted host configuration turns them on.
- For untrusted roots, read through `oms-platform-fs-safe::ConfinedRoot`, or run the crate as a confined process.

### oms-ast

Source: `crates/ast`. Remedy: instance scope.

Findings:

- `crates/ast/src/language/grammar.rs:106-110, 137, 141-143, 189`: keeps global grammar state and loads grammars from disk.
  - `static GRAMMAR_DIR: RwLock<Option<PathBuf>>` (line 107) is global, mutable and set through `set_grammar_dir(...)` (line 141).
  - `static ENGINE: LazyLock<Engine>` (line 106) is a global Wasmtime engine, used with a thread-local `WASM_PARSER` (line 137).
  - Line 189 loads any `.wasm` grammar with `std::fs::read(&path)` and does not verify a digest.
- `crates/ast/src/parse_cache.rs:435`: `CACHE` is a process-wide `LazyLock<Mutex<Cache>>` keyed by path and content. Sharing it across domains could retain data from another session or act as a side channel.
- `crates/ast/src/block.rs:11314, 11334`: calls `std::fs::metadata(path)` and `std::fs::read_to_string(path)`, which bypasses any capability broker.

Required changes:

- Build `oms-ast` with `default-features = false` unless `oms-store` verifies the WASM grammars cryptographically. That build links 17 grammars statically and has no Wasmtime grammar loader.
- Add an `AstContext` that owns the `ParseCache` and the verified grammar store, one per session or worker.
- Pass in source bytes from `oms-platform-fs-safe::ConfinedRoot::read_file_bounded` instead of raw paths.

### oms-edit

Source: `crates/edit`. Remedy: instance scope.

Findings:

- `crates/edit/src/modes/hashline/block.rs:36` (`RESOLUTION_CACHE`) and `crates/edit/src/modes/hashline/syntax.rs:33` (`CACHE`): process-wide mutable `LazyLock<Mutex<...>>` caches that keep parsed syntax and block resolution results across calls.
- `crates/edit/src/files.rs:132, 219`: calls `std::fs::metadata` and `std::fs::read`.
- `crates/edit/src/path_policy.rs:373-397`: checks containment with `std::fs::canonicalize` and `std::fs::symlink_metadata`. A symlink swapped in between this check and the later `open` or `write` (TOCTOU) defeats it.

Required changes:

- Move `ResolutionCache` and `SyntaxCache` onto an `EditEngine` instance.
- Replace the host reads in `path_policy.rs` and `files.rs` with `oms-platform-fs-safe::ConfinedRoot`.
- Send writes through the capability broker, and make them atomic.

### oms-diff

Source: `crates/diff`. Remedy: instance scope.

Findings:

- `crates/diff/Cargo.toml:16-18`: always pulls in `oms-vulkan` on little-endian Linux and Windows.
- `crates/diff/src/lib.rs:24-29`: reads `PI_DIFF_DEVICE` once into `static DEVICE: LazyLock<Device>`.
- `crates/diff/src/gpu.rs:29`: `static DEVICE: Resident<Compute> = Resident::new(create)` is process-wide and starts a background thread that manages the Vulkan GPU.

Required changes:

- Put `oms-vulkan` behind an optional `gpu` Cargo feature that is off by default, so confined modules use the CPU-only Myers diff.
- Pass a `DiffDevice` in instead of reading `PI_DIFF_DEVICE`.
- If GPU diffing is enabled, run it behind a host service.

### oms-vulkan

Source: `crates/vulkan`. Remedy: host service.

Findings:

- `crates/vulkan/src/lib.rs:48-74`: loads `libvulkan.so.1` on Linux or `%SystemDirectory%\vulkan-1.dll` on Windows at run time. Line 69 does this with `unsafe { ash::Entry::load_from(loader) }`, which opens GPU drivers directly (`/dev/dri/*` and vendor shared libraries).
- `crates/vulkan/src/resident.rs:14-38`: starts long-lived GPU warmup and idle threads for each `Resident<T>`.
- `crates/vulkan/src/resident.rs:271, 302`: harmless. `CREATED` and `ATTEMPTS` exist only under `#[cfg(test)]`.

Required changes:

- Run the crate as a host service or an opt-in trusted compute worker.
- Never load Vulkan drivers or expose raw device creation inside an untrusted confined process. They do not work with strict seccomp and Landlock sandboxes.

### oms-iso

Source: `crates/iso`. Remedy: host service.

Findings:

- `crates/iso/src/overlayfs.rs:177-183`: keeps the process-wide `ACTIVE_MOUNTS: LazyLock<Mutex<BTreeMap<PathBuf, MountFlavor>>>` and `FUSE_OVERLAYFS: AtomicBool`, and runs `fuse-overlayfs` (line 178), `mount` and `fusermount`.
- `crates/iso/src/projfs.rs:242, 327-334`: keeps the process-wide `PROJFS_SESSIONS` (line 327) and a `LOADED` flag, and loads the Windows ProjectedFS DLL with `LoadLibraryW` (line 242).
- `crates/iso/src/projfs.rs:85`: reads the environment.
- `crates/iso/src/btrfs.rs:84` and `crates/iso/src/zfs.rs:84`: keep global `CLI_AVAILABLE` probe caches and run the `btrfs` and `zfs` commands.
- `crates/iso/src/rcopy.rs:77-413`: copies and removes directory trees with `std::fs`.
- `crates/iso/src/diff.rs:26, 89, 310, 435-443`: walks directories with `std::fs` and runs commands with `tokio::process::Command`, including `git` at line 26.

Required changes:

- Run the crate as a host-owned manager of isolated workspaces, for `SpeculationClass::Isolated` (RFC-0001) and sandbox staging.
- Tie mount lifetimes to an `IsoManager` instance instead of global maps.
- Keep it under operator or runtime control. Never expose it directly to plugins.

### oms-vcs

Source: `crates/vcs`. Remedy: confined process.

Findings:

- `crates/vcs/src/git/cli.rs:221, 271, 458, 685`: runs external `git` binaries with `tokio::process::Command` and `std::process::Command`, reads `LC_ALL`, and kills child process groups with `libc::kill`.
- `crates/vcs/src/git/mutate.rs:1400, 1527, 1539, 1542`: reads `PATH` and `GIT_EXEC_PATH`, and caches the resolved path in `static BUILT_IN: OnceLock<Option<String>>`.
- `crates/vcs/src/git/diff.rs:1010, 1744-1759` and `crates/vcs/src/git/mod.rs:216`: read files, metadata and symlinks in the repository with `std::fs`.

Required changes:

- Run one confined process per authorized repository root.
- Start it with a clean environment: no inherited credential helpers and no inherited `PATH`.
- Send authentication for remote operations through the host credential broker.

### oms-predict

Source: `crates/predict`. Remedy: host service.

Findings:

- `crates/predict/src/apple/appkit.rs:24`: `static SPELLING_THREAD: LazyLock<flume::Sender<Job>>` is process-wide and starts a macOS AppKit/Objective-C thread (`NSSpellChecker` and XPC).
- `crates/predict/src/smollm/mod.rs:131` and `crates/predict/src/smollm/vulkan/mod.rs:342`: read `PI_SMOLLM_DEVICE`.
- `crates/predict/src/ngram/mod.rs:131-168` and `crates/predict/src/smollm/config.rs:118`: read, write and atomically rename files in the model and state directories with `std::fs`.
- `crates/predict/src/ngram/web.rs:358`: harmless. `static PRIOR: LazyLock<Result<WebPrior, String>>` is read-only data embedded in the binary.
- The crate uses the GPU through `oms-vulkan` or Metal.

Required changes:

- Run local prediction, inference and spelling as a host service.
- Pass in a `StateDir` and `DeviceConfig` instead of reading the environment.
- Limit the service to its model and state directories.

### oms-voice

Source: `crates/voice`. Remedy: host service.

Findings:

- `crates/voice/src/device/linux.rs:79, 147, 229, 432-436`, `crates/voice/src/device/linux/devices.rs:125, 337` and `crates/voice/src/loopback/linux.rs:75, 120`: use Linux audio directly.
  - Load `libpulse.so.0` and `libasound` with `libc::dlopen` and keep the handles in process-wide `LazyLock` values.
  - Read `PULSE_LATENCY_MSEC` and `PULSE_SERVER` (`crates/voice/src/device/linux.rs:432-436`).
  - Open OS audio capture and playback streams.
- `crates/voice/src/live.rs:420`: calls `std::fs::create_dir_all`.

Required changes:

- Run the crate as a dedicated audio device service.
- Require an explicit microphone or audio capability from the operator or user.

### oms-web

Source: `crates/web`. Remedy: instance scope.

Findings:

- `crates/web/src/sites/mod.rs:369-382`: `static SHARED_CACHE: LazyLock<Mutex<Store>>` (line 372) is process-wide and used whenever a caller picks `Cache::default()` (`Cache(None)`).
- `crates/web/src/sites/mod.rs:376`: `Cache::isolated()` already exists as the alternative.
- `crates/web/src/facts.rs:288, 422`, `crates/web/src/feed.rs:6` and `crates/web/src/sites/*.rs`: harmless. All other statics are immutable `LazyLock<Regex>` values with no mutable state and no I/O.
- The crate only parses and extracts HTML, XML and JSON. Its `Cargo.toml` has no HTTP client, so it is one of the easiest crates to reuse once `SHARED_CACHE` is gone.

Required changes:

- Require `Cache::isolated()` for each session or authorization domain.
- Remove the fallback from `Cache::default()` to `SHARED_CACHE`.
- Keep network fetching in the host HTTP and credential broker.

## Vendored patches

`Cargo.toml:40-59` in oh-my-soup applies 7 `[patch.crates-io]` overrides. The 13 audited crates need 6 of them. Copy those 6 unchanged into `oms-platform/Cargo.toml`, or publish them as pinned forks, before adding the crates that use them.

| Patch | Base version | Used by | Ambient authority |
| --- | --- | --- | --- |
| [candle-metal-kernels](#candle-metal-kernels) | `0.9.2` | `oms-predict` | Environment reads, GPU library |
| [grep-searcher](#grep-searcher) | `0.1.18` | `oms-xfs`, `oms-builtins` | None |
| [jaq-core](#jaq-core) | `3.1.2` | `oms-builtins`, `jaq-json`, `jaq-std` | Can exit the process |
| [jaq-json](#jaq-json) | `2.0.3` | `oms-builtins` | None |
| [jaq-std](#jaq-std) | `3.0.4` | `oms-builtins`, `jaq-json` | Local time zone |
| [tree-sitter-go](#tree-sitter-go) | `0.25.0` | `oms-ast` | None |

File paths in the patch sections are relative to the patch's own directory in `crates/vendor/`.

### candle-metal-kernels

Used on `macos` only, through `candle-core` and `candle-nn`.

Purpose:

- Backports Metal 4.1 shader support (`huggingface/candle#4220`).
- Reports shader compilation errors.
- Avoids a Candle upgrade, because `0.10+` conflicts with `tokenizers` and `safetensors`.

Findings:

- `src/metal/commands.rs:60,67`: reads `CANDLE_METAL_COMPUTE_PER_BUFFER` and `CANDLE_METAL_COMMAND_POOL_SIZE`.
- `src/utils.rs:256`: reads debug flags from the environment.
- `src/metal/device.rs:99`: loads the macOS Metal GPU library.

Keep it inside the `oms-predict` host service.

### grep-searcher

Purpose:

- Adds `Searcher::search_push` and `PushSearch`, which accept input in chunks, so async streams never block a thread on `io::Read` (`src/searcher/push.rs`, `src/line_buffer.rs`).
- Fixes a bug in the fast path for NUL line terminators (`src/searcher/core.rs`).

Findings: none. It has no global state and does not use the environment, file system or processes.

### jaq-core

Purpose:

- Adds opt-in cancellation polling (`src/data.rs`).
- Adds a heap-based pull driver that bounds recursion depth instead of overflowing the native stack (`src/pull.rs`).
- Matches jq 1.8.2 grammar, evaluation and path semantics (`src/filter.rs`, `src/load/`, `src/compile.rs`).

Findings:

- `src/val.rs:39-47`: `pub fn unwrap_valr` calls `std::process::exit(exit_code)` on a `halt` filter when `feature = "std"` is active.

Callers must handle `Exn` themselves and never call `unwrap_valr` in the host process, or run `jq` as a confined process.

### jaq-json

Purpose:

- Ports the jq 1.8.2 incremental parser (`MAX_DEPTH = 10000`, `src/read.rs`).
- Adds a bounded printer (`TOO_DEEP`, `src/write.rs`).
- Matches jq number handling, UTF-8 repair and error messages.

Findings: none. It has no global state and no ambient authority.

### jaq-std

Purpose:

- Provides the jq 1.8.2 standard library (`src/defs.jq`, `src/lib.rs`).
- Uses Oniguruma for regular expressions (`src/regex.rs`).
- Adds C-compatible `timegm`, `mktime`, `strftime` and `strptime` (`src/time.rs`).
- Uses `libm` for math (`src/math.rs`).

Findings:

- `src/time.rs`: reads local time zone rules through `jiff` and C-compatible helpers.

It has no other findings: no process-wide mutable state, and no file system or network I/O.

### tree-sitter-go

Purpose:

- Carries upstream PR #193, so that Go 1.26 `new(expr)` parses (`grammar.js`, regenerated `src/parser.c`).

Findings: none. It is a C parser table compiled by `cc`, with no ambient authority.

### Excluded patch

`crates/vendor/napi` (`3.16.3`) must not be copied into `oms-platform`. Only `oms-natives` uses it.

- `0001-release-superseded-env-handles.patch` fixes environment pinning in Bun's `bun test --isolate`.
- `0002` adds `set_external_release_hook`.
- `0003` fixes an `AbortSignal` weak reference leak.

### Required patch block

Once the 6 patches are in `oms-platform/crates/vendor/`, the workspace root `Cargo.toml` must contain:

```toml
[patch.crates-io]
candle-metal-kernels = { path = "crates/vendor/candle-metal-kernels" }
grep-searcher        = { path = "crates/vendor/grep-searcher" }
jaq-core             = { path = "crates/vendor/jaq-core" }
jaq-json             = { path = "crates/vendor/jaq-json" }
jaq-std              = { path = "crates/vendor/jaq-std" }
tree-sitter-go       = { path = "crates/vendor/tree-sitter-go" }
```

Keep the three `jaq-*` entries together. `jaq-core`, `jaq-json` and `jaq-std` share patched `ValT` and `DataT` traits, so dropping one breaks the others.

## What oms-platform provides

These crates let OMS read files and install archives without bringing the unchanged oh-my-soup crates into its trusted code.

- `crates/oms-platform-fs-safe` has no ambient state. `oms-security-runtime` uses it for the workspace file broker, and `oms-store` uses it to install archives.
  - `ConfinedRoot` reads files and lists directories below one open directory.
  - It validates relative paths and detects names that differ only by case.
  - It extracts `.tar.gz` archives in two passes: check everything, then write. If writing fails, it removes what it created.
  - It uses Linux `openat2(2)` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`. Without `openat2`, it opens each path component with `openat(2)` and `O_NOFOLLOW`.
- `crates/oms-platform-bridge` re-exports `oms-platform-fs-safe` and holds this audit's crate and patch lists as Rust constants.
