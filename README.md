# secall

**No read tool. Only call.**

A zero-plaintext credential broker for AI agents. An MCP client can manage and
use API keys without ever receiving a secret value in its context, transcript,
stdout, logs, audit records or tool results.

Rust **1.100.1** / edition 2024 / resolver 3.

## Design in one paragraph

Values live in existing secure stores (OS keyring, 1Password, systemd-creds);
`secall` never builds its own encrypted file. The only path where plaintext
exists is `resolve -> apply -> send -> redact`, all inside `secall-core`. The
type that holds a value (`PlainSecret`) implements no formatting or
serialization traits, and reading it requires a `BrokerCap` that no other crate
can construct. There is no `secret_get`, no `reveal`, no `export`.

## Workspace layout

```
secall/                     root package `secall` (the binary)
  src/main.rs               assembly root
  crates/secall-core/       security boundary
  crates/secall-backends/   keyring / 1Password / systemd-creds
  crates/secall-mcp/        rmcp tool surface (library only)
  crates/secall-cli/        human-side CLI
```

Dependency / publish order:

```
secall-core -> secall-backends -> secall-mcp -> secall-cli -> secall
```

## Build

```sh
rustup toolchain install 1.100.1
cargo +1.100.1 check --workspace --locked
cargo +1.100.1 test   --workspace --locked
cargo +1.100.1 clippy --workspace --locked -- -D warnings
```

`rust-toolchain.toml` pins 1.100.1. Resolver 3 is declared explicitly so the
MSRV-aware resolver is used consistently in CI and locally. Note that
`incompatible-rust-versions = "fallback"` is a preference, not a hard guarantee;
run the MSRV check above as a separate CI job.

## Quick start

```sh
# Register metadata + write the value. It never appears in argv or history.
printf '%s' "$DEEPSEEK_API_KEY" | secall add DEEPSEEK_PROD_KEY \
  --host api.deepseek.com \
  --method POST \
  --path /chat/ \
  --action bearer \
  --tag llm \
  --stdin

secall list
secall doctor
secall mcp
```

Full installation steps, manual-testing recipes, troubleshooting, and a
flag-by-flag command reference live in [`docs/USAGE.md`](docs/USAGE.md).

MCP client configuration (stdio, no socket is opened):

```json
{
  "mcpServers": {
    "secall": { "command": "secall", "args": ["mcp"] }
  }
}
```

An agent then calls:

```json
{
  "name": "secret_call",
  "arguments": {
    "id": "DEEPSEEK_PROD_KEY",
    "target": {
      "method": "POST",
      "url": "https://api.deepseek.com/chat/completions",
      "headers": { "Content-Type": "application/json" },
      "body": "{\"model\":\"deepseek-v4-flash\",\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}"
    },
    "response_mode": "redacted"
  }
}
```

It receives only a `UseReceipt`: status, elapsed time, fingerprint, a redacted
body preview and the list of redactions. Never a value.

## Backends

| id | store | mode |
| --- | --- | --- |
| `keyring` | macOS Keychain / Windows Credential Manager / Linux Secret Service (`keyring` 4) | read/write/generate |
| `op` | 1Password CLI `op read op://...` with `OP_SERVICE_ACCOUNT_TOKEN` | read-only |
| `systemd` | `$CREDENTIALS_DIRECTORY`, decrypted by systemd before exec | read-only |

A custom Vault backend only needs `impl SecretBackend` plus one
`BackendRegistry::register` call.

## Security invariants

- No read tool and no value-bearing response type.
- `PlainSecret` has no `Display` / `Debug` / `Serialize` / `Clone` / `Default`.
- stdout is JSON-RPC only; all logs go to stderr. `clippy::print_stdout` is
  denied workspace-wide and lowered only in `secall-cli`.
- CLI backends receive a scrubbed child environment; values go through stdin or
  native APIs, never argv.
- Exact host matching, `path_prefixes` entries must end with `/`, redirects are
  disabled, and the server overwrites `authorization` / `x-api-key` headers.
- Response bodies are scanned for the value in raw, base64, URL-encoded and hex
  forms; a hit discards the whole body. Response headers are filtered.
- Audit records contain only id, method, url, status, elapsed time, fingerprint
  and redaction tags.

## Honest limitations

- An agent that deliberately writes exfiltration code (encoding, splitting,
  repeated calls) cannot be stopped by the tool layer; only transcript auditing
  can detect it.
- `Zeroizing` clears memory on drop but provides no `mlock`/`mprotect`, does not
  clear the original input buffer, and cannot protect against swap, core dumps,
  `ptrace`, environment variables or process listings.
- With `systemd-creds`, systemd decrypts before exec, so this process reads
  plaintext from a per-service tmpfs. That boundary is real and should be
  documented in deployments.
- `secall mcp` opens no port. The optional `http` feature adds Streamable HTTP
  bound to loopback with `Origin` validation, which widens the trust boundary.

## Publishing

Stable Cargo cannot publish all workspace members in one command. Use
`scripts/publish.sh`, which dry-runs every crate, publishes in topological
order, waits for the sparse index, and is idempotent on retries.

```sh
CARGO_REGISTRY_TOKEN=... ./scripts/publish.sh 0.1.0
```

Crate versions are lockstep via `[workspace.package]`. Every crate owns its own
`README.md`; `license` uses a pure SPDX expression.

## License

`MIT OR Apache-2.0`.
