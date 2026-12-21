# oms-platform

Shared file system crates for [OMS](https://github.com/Oh-My-Soup/oms-next). They let other OMS repos read files and unpack archives without leaving a chosen directory.

## Crates

| Crate | What it does | Used by |
| --- | --- | --- |
| `oms-platform-fs-safe` | Reads files and lists directories below one open root directory, and extracts `.tar.gz` archives into one | `oms-store` and `oms-security-runtime` in [oms-engine](https://github.com/Oh-My-Soup/oms-engine), and the tests in [oms-tool-files](https://github.com/Oh-My-Soup/oms-tool-files) |
| `oms-platform-bridge` | Re-exports `oms-platform-fs-safe` and lists the audited [oh-my-soup](https://github.com/Oh-My-Soup/oh-my-soup) crates as Rust constants | No other OMS repo yet |

`oms-platform-fs-safe` rejects symlinks and paths that leave the root. It uses Linux `openat2`, and falls back to `openat` with `O_NOFOLLOW` on kernels without it. Archives are checked in full before any file is written.

## Audit

[AMBIENT_AUTHORITY_AUDIT.md](AMBIENT_AUTHORITY_AUDIT.md) records where 13 crates and 6 vendored patches from oh-my-soup v19.7.1 use global state or reach the operating system directly, and what must change before OMS reuses them.

## Development

Requires Rust 1.100.1. No other repos are needed.

```bash
cargo test
```

## License

[MIT](LICENSE)
