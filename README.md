# oms-platform

Shared crates for [OMS](https://github.com/Oh-My-Soup/oms-next) on Linux, macOS and Windows. They read files and unpack archives without leaving a chosen directory, run programs in a sandbox and stop them, and hide other differences between the systems.

## Crates

| Crate | What it does | Used by |
| --- | --- | --- |
| `oms-platform-fs-safe` | Reads, writes, renames and removes files and lists directories below one open root directory, extracts `.tar.gz` archives into one, and checks that a path stays inside a workspace | `oms-store`, `oms-runtime` and `oms-security-runtime` in [oms-engine](https://github.com/Oh-My-Soup/oms-engine), `oms-tool-board`, `oms-tool-lsp`, `oms-tool-dap`, and the tests in [oms-tool-files](https://github.com/Oh-My-Soup/oms-tool-files) |
| `oms-platform-private-dir` | Pins real directories by OS handle, creates and hardens owner-private children relative to those handles, and compares open file identities without ambient path traversal | `oms-tool-security` |
| `oms-confinement` | Runs a program in the sandbox of the operating system, or only with a clean environment, captures its output up to a limit, and stops everything it started | `oms-runtime` and `oms-store` in `oms-engine`, and the tool repos |
| `oms-platform-user` | Finds the folders of the current user, creates private files and directories, stores 256-bit master keys in the OS keychain or hardened private-file vault, replaces files in one step, prepares and hardens private SQLite files, and waits for the signal that ends a program | `oms-next`, `oms-auth`, the crates in `oms-engine` that store data, and `oms-platform-ipc` |
| `oms-platform-ipc` | Connects programs of the same user through a Unix socket or a Windows named pipe | `oms-daemon` in `oms-engine` |
| `oms-platform-pty` | Allocates cross-platform pseudoterminals (POSIX PTY on Unix and ConPTY on Windows), resizes sessions, and spawns child processes with explicit environment scrubbing | `oms-tool-shell` |

`oms-platform-fs-safe` rejects links and paths that leave the root. Archives are checked in full before any file is written.

- Linux: `openat2`, or `openat` with `O_NOFOLLOW` on kernels without it.
- macOS: `openat` with `O_NOFOLLOW`.
- Windows: `NtCreateFile` relative to the parent folder. Symlinks, junctions, data streams, device names and short names such as `SECRET~1` are refused. Files that OneDrive keeps online are read normally.

An archive must have names that mean the same file on every system. Its names may not differ only in case, or contain `:` or another character that Windows reserves. The `names` module has these rules, and compares names for lists of forbidden files.

`WorkspaceBoundary` in the same crate only checks a path and does not open it. It allows links whose target is inside the workspace. A link that changes after the check is not noticed.

## Sandbox

`oms-confinement` starts a sandboxed program only if the system can enforce the policy. Otherwise it returns an error. `applied_confinement()` tells for each protection whether it is enforced, was not asked for or does not exist on this system.

| | Linux | macOS | Windows |
| --- | --- | --- | --- |
| Enforced by | Landlock and seccomp | Seatbelt | AppContainer and job object |
| Access to chosen paths | Yes | Yes | No, such a policy is refused |
| Network | Off by default | Off by default | Off by default |
| Memory limit | Address space | No | Committed memory |
| Limits for file size and open files | Yes | Yes | No |

### Linux

What Landlock does not cover is left to the seccomp filter:

- A program without writable paths cannot change modes, owners, timestamps or extended attributes. With writable paths it can, and not only below these paths: no Linux feature used here limits such changes to a directory.
- With a Landlock ABI below 3 (before Linux 6.2), the filter denies truncating a file by its path or while opening it for reading.
- With a Landlock ABI below 6 (before Linux 6.12), a program can only signal itself and its own process group. Processes that it starts can only signal the whole group, so a shell cannot end one background job with `kill`.

### macOS

- Programs start through `/usr/bin/sandbox-exec`. Before the first start, a short trial checks that the sandbox works.
- Changes of modes, owners and timestamps are limited to the writable paths.
- `ps`, `sudo` and debuggers do not work in the sandbox.
- With network access and `allow_unix_sockets = false`, local sockets stay blocked except the one that resolves names.
- A program that may start others needs macOS 14.4 or later. On older versions such a policy is refused.
- If OMS itself runs in another sandbox, every start is refused.
- If OMS is killed with `SIGKILL`, a process that left the process group keeps running, still in the sandbox.

### Windows

- Programs run in the Windows folder as working directory. Scripts for `cmd.exe` cannot run directly. If the sandbox cannot read the program, a copy in `%LOCALAPPDATA%\oms-sandbox` runs. Other files next to the program are not copied.
- The program can read what Windows lets every sandboxed app read, such as the Windows and `Program Files` folders. It can write to one folder of its own below `%LOCALAPPDATA%\Packages`. OMS removes the folders of a sandbox after a day without use.
- Without the services Windows Firewall and Base Filtering Engine, a policy without network access is refused.
- With network access or permission to start other programs, it can also read the registry as far as sandboxed apps may.
- With network access, connections to the same computer stay blocked.
- A program that may not start others has no console and cannot use the window system.

## Private files and connections

| | Linux and macOS | Windows |
| --- | --- | --- |
| Configuration | `$XDG_CONFIG_HOME` or `~/.config` | `%APPDATA%` |
| Data | `$XDG_DATA_HOME` or `~/.local/share` | `%LOCALAPPDATA%` |
| Private files | Mode `0600`, directories `0700` | Access rules for the user and the system account only |
| Local connections | Unix socket with mode `0600` in a private directory | Named pipe for the user and the system account only |

Both sides of a connection check that the other one runs as the same user. A Unix socket path can have at most 107 bytes on Linux and 103 on macOS. On Windows, the path only gives the pipe its name, and a second listener on the same path is refused.

## Stopping programs

A timeout, a cancellation or a revocation kills the program with everything it started: its process group on Linux and macOS, its job object on Windows. After a normal exit, dropping a sandboxed child also kills the background processes it left, while those of a program started with `spawn_clean_env` keep running. That function has no sandbox.

On Linux, a sandboxed program whose policy sets `allow_process_groups` leads a session of its own, and all of its groups are killed. On macOS, processes that left the group are searched for and killed as well. Without a sandbox, a process that moves to another group is not stopped on either system.

## Audit

[AMBIENT_AUTHORITY_AUDIT.md](AMBIENT_AUTHORITY_AUDIT.md) records where 13 crates and 6 vendored patches from oh-my-soup v19.7.1 use global state or reach the operating system directly, and what must change before OMS reuses them.

## Development

Requires Rust 1.100.1. No other repos are needed.

```bash
cargo test
```

## License

[MIT](LICENSE)
