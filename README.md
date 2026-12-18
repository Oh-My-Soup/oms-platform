# `oms-platform`

Pure-Rust platform foundation and audited reuse workspace for OMS v2 (`oms-next`), implementing [RFC-0001 §6](/home/oms/oms-next/oms-engine/docs/RFC-0001.md).

## Workspace Crates

- **`crates/oms-platform-fs-safe`**: Instance-scoped, race-resistant, directory-handle-confined (`OwnedFd`) read-only filesystem primitives and streaming `.tar.gz` archive extraction backed by Linux `openat2(2)` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`) with `O_NOFOLLOW` component-by-component `openat(2)` fallback. Used by `oms-runtime` (Host Capability Broker) and `oms-store` (safe archive extraction).
- **`crates/oms-platform-bridge`**: Thin verified integration facade re-exporting pure-Rust utilities and encoding the Phase 2 crate/patch reuse manifest (ready to wire audited crates from `oh-my-soup/crates/{diff,edit,xfs,ast,shell}` once the 6 pure vendor patches are mirrored cleanly).

## Documentation

- [`AMBIENT_AUTHORITY_AUDIT.md`](./AMBIENT_AUTHORITY_AUDIT.md): Full line-referenced audit of all 13 N-API-free crates in `oh-my-soup/crates/` and the 6 pure vendored patches (excluding `oms-natives` and `vendor/napi`).

## Verification

```sh
PATH="/home/oms/.cargo/bin:$PATH" cargo test --workspace
```
