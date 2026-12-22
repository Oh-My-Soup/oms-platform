# oms-platform

Shared Linux crates for [OMS](https://github.com/Oh-My-Soup/oms-next). One reads files and unpacks archives without leaving a chosen directory, the other runs programs in a sandbox and stops them.

## Crates

| Crate | What it does | Used by |
| --- | --- | --- |
| `oms-platform-fs-safe` | Reads files and lists directories below one open root directory, extracts `.tar.gz` archives into one, and checks that a path stays inside a workspace | `oms-store` and `oms-security-runtime` in [oms-engine](https://github.com/Oh-My-Soup/oms-engine), and the tests in [oms-tool-files](https://github.com/Oh-My-Soup/oms-tool-files) |
| `oms-confinement` | Runs a program under Landlock, seccomp and resource limits, or only with a clean environment, captures its output up to a limit, and stops its whole process group | `oms-runtime` and `oms-store` in `oms-engine`, and the tool repos |

`oms-platform-fs-safe` rejects symlinks and paths that leave the root. It uses Linux `openat2`, and falls back to `openat` with `O_NOFOLLOW` on kernels without it. Archives are checked in full before any file is written.

`WorkspaceBoundary` in the same crate only checks a path and does not open it. It allows symlinks whose target is inside the workspace. A symlink that changes after the check is not noticed.

`oms-confinement` does not start a sandboxed program if the kernel lacks Landlock or seccomp. What Landlock does not cover is left to the seccomp filter:

- A program without writable paths cannot change modes, owners, timestamps or extended attributes. With writable paths it can, and not only below these paths: no Linux feature used here limits such changes to a directory.
- With a Landlock ABI below 3 (before Linux 6.2), the filter denies truncating a file by its path or while opening it for reading.
- With a Landlock ABI below 6 (before Linux 6.12), a program can only signal itself and its own process group. Processes that it starts can only signal the whole group, so a shell cannot end one background job with `kill`.

A timeout, a cancellation or a revocation kills the whole process group. After a normal exit, dropping a sandboxed child also kills the background processes it left, while those of a program started with `spawn_clean_env` keep running. That function has no sandbox. If a policy sets `allow_process_groups`, the sandboxed program leads a session of its own, and all of its groups are killed.

## Audit

[AMBIENT_AUTHORITY_AUDIT.md](AMBIENT_AUTHORITY_AUDIT.md) records where 13 crates and 6 vendored patches from oh-my-soup v19.7.1 use global state or reach the operating system directly, and what must change before OMS reuses them.

## Development

Requires Rust 1.100.1. No other repos are needed.

```bash
cargo test
```

## License

[MIT](LICENSE)
