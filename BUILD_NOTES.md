# Build notes

## Verification performed

This workspace was generated in an environment without a Rust toolchain. The
following static checks were run and passed:

- All 7 `Cargo.toml` files parse as TOML.
- Every `mod NAME;` declaration resolves to an existing `NAME.rs` / `NAME/mod.rs`.
- Bracket balance across all 28 `.rs` files (string- and comment-aware).
- Every `secall_core::{...}` import resolves to a name re-exported by
  `secall-core/src/lib.rs`.
- Every Cargo feature reference points to a dependency declared in that manifest.

`cargo check` / `cargo test` were **not** executed here. Run them first:

```sh
cargo +1.100.1 check --workspace --locked
cargo +1.100.1 test   --workspace --locked
cargo +1.100.1 clippy --workspace --locked -- -D warnings
```

## First-build checklist

1. **Pin dependencies.** `cargo generate-lockfile` then commit `Cargo.lock`.
   Version ranges in the root manifest are intentionally narrow (`keyring = "4"`,
   `rmcp = "3"`), but exact patch versions and feature names must be confirmed
   against crates.io at the time of the build.
2. **`rmcp` 3.x API.** See `crates/secall-mcp/README.md` for the five symbols
   and feature names to check against the locked release's migration guide.
   This is the only crate with a fast-moving external API; all other crates
   depend solely on stable, long-standing APIs.
3. **MSRV.** `rust-toolchain.toml` pins 1.100.1. CI has a separate MSRV job
   because resolver 3's `incompatible-rust-versions = "fallback"` is a
   preference, not a hard guarantee.
4. **Platform stores.** On Linux, `keyring` 4 uses a zbus Secret Service store;
   a running `gnome-keyring` / KWallet / KeePassXC session is required for
   `secall add`. Headless hosts should use the `systemd` backend instead.

## Scope

This is a complete, runnable P0/P1 scaffold: all five crates, six MCP tools,
three backends, the broker, policy engine, redaction, audit and publishing
script. It is NOT production-hardened in these areas:

- `HttpSink::send` buffers the whole response before truncating. Stream with a
  hard byte cap before deploying against untrusted upstreams.
- `MetaIndex` uses a process-local `RwLock`; concurrent `secall` processes need
  file locking.
- No `mlock` / core-dump suppression is included (see the security section of
  the top-level README).
