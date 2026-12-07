# secall: Install, Debug, and Command Reference

This manual covers:

1. How to install `secall`
2. How to debug and manually test the CLI
3. What every command does and how to use it

For the security design and threat model, see the top-level `README.md`.

---

## 1. Installation

### 1.1 Prerequisites

| Requirement | Notes |
| --- | --- |
| Rust `1.100.1` (edition 2024) | `rust-toolchain.toml` pins it. With `rustup` installed, entering the repo automatically selects it. |
| A working OS secret store | Required by the default `keyring` backend. Linux: D-Bus plus a Secret Service provider (gnome-keyring, KWallet, KeePassXC). macOS: Keychain (built in). Windows: Credential Manager (built in). |
| `op` CLI (optional) | Only for the read-only `op` backend. Requires `OP_SERVICE_ACCOUNT_TOKEN` in the environment at startup. |
| systemd credentials (optional) | Only for the read-only `systemd` backend, and only inside a systemd service that sets `CREDENTIALS_DIRECTORY`. |

The HTTP transport is optional and off by default. It is enabled at build time
with the `http` feature.

### 1.2 Build from source

```sh
git clone <repository-url>
cd secall

# Optional: rustup will also do this automatically via rust-toolchain.toml.
rustup toolchain install 1.100.1

cargo build --release --locked
./target/release/secall --version
```

The binary is `target/release/secall`.

### 1.3 Install into `~/.cargo/bin`

```sh
cargo install --path . --locked
```

With the optional Streamable HTTP transport compiled in:

```sh
cargo install --path . --locked --features http
```

`cargo install` places `secall` in `~/.cargo/bin` (or `$CARGO_HOME/bin`).
Make sure that directory is on `PATH`.

### 1.4 Verify the installation

```sh
secall --help
secall doctor
```

`secall doctor` prints backend health as JSON. A `false` entry means that
backend is currently unusable, for example because no Secret Service is running
on Linux.

### 1.5 Data directory

`secall` keeps two plaintext-metadata files, both created `0600` inside a `0700`
directory:

| File | Contents |
| --- | --- |
| `index.json` | Secret metadata: id, backend, locator, policy, fingerprint, rotation, tags, timestamps. No secret values. |
| `audit.log` | One JSON audit event per line. No secret values, request bodies, or response bodies. |

Default location:

| Platform | Directory |
| --- | --- |
| Linux | `$HOME/.local/share/secall` |
| Windows | `%LOCALAPPDATA%\secall` |

Override it with:

```sh
export SECALL_DATA_DIR=/path/to/private/dir
```

This is the easiest way to keep tests and experiments away from real data.

---

## 2. Debugging and Manual Testing

### 2.1 Build a debug binary

```sh
cargo build
./target/debug/secall --help
./target/debug/secall add --help
```

Clap prints the authoritative flag list for the exact binary version.

### 2.2 Isolate state during testing

Always point `SECALL_DATA_DIR` at a temporary directory when experimenting:

```sh
export SECALL_DATA_DIR="$(mktemp -d)"
echo "$SECALL_DATA_DIR"
```

You can then inspect exactly what was written:

```sh
cat "$SECALL_DATA_DIR/index.json"
cat "$SECALL_DATA_DIR/audit.log"
```

`index.json` is pretty-printed JSON. `audit.log` is NDJSON: one event per
line, so `jq -c .` works well if `jq` is installed.

### 2.3 Logging and stdout rules

- All diagnostics go to **stderr**.
- For `secall mcp`, **stdout is reserved for JSON-RPC**. Never add debug
  `println!` calls to the MCP path; use `eprintln!` or `tracing`.
- The binary initializes the tracing subscriber directly in `src/main.rs`
  without an `EnvFilter`, so `RUST_LOG` is not currently read. To change the
  log level, adjust `src/main.rs` temporarily or use a debugger.

Useful environment variables:

| Variable | Effect |
| --- | --- |
| `SECALL_DATA_DIR` | Override the metadata/audit directory. |
| `OP_SERVICE_ACCOUNT_TOKEN` | Captured at startup, removed from the process environment, and passed only to spawned `op` children. |
| `CREDENTIALS_DIRECTORY` | When set, registers the read-only `systemd` backend. |
| `RUST_BACKTRACE=1` | Prints a backtrace if the process panics. |

### 2.4 Manual smoke test of the CLI

The `add`, `rm`, and `--generate` paths need a writable backend, which means a
working Secret Service on Linux.

```sh
export SECALL_DATA_DIR="$(mktemp -d)"
BIN=./target/debug/secall

# 1. Register metadata and write a value from stdin.
printf '%s' 'sk-test-1234567890' | "$BIN" add DEMO_KEY \
  --host api.example.com \
  --method POST \
  --path /v1/ \
  --action bearer \
  --tag demo \
  --stdin

# Expected: one JSON object with id, fingerprint and hint.
# No value is printed.

# 2. List metadata (pretty JSON array).
"$BIN" list
"$BIN" list DEMO
"$BIN" list --tag demo

# 3. Check backend health, entry count, and rotation due list.
"$BIN" doctor

# 4. Read the audit log. Nothing is recorded until a secret_call happens.
"$BIN" audit
"$BIN" audit --since 0

# 5. Inspect what is on disk.
cat "$SECALL_DATA_DIR/index.json"

# 6. Remove the entry and its backend value.
"$BIN" rm DEMO_KEY
"$BIN" list
```

If `add` fails on a headless Linux host with a backend error, the metadata is
rolled back automatically. Start a Secret Service provider on the session bus
before retrying. One common pattern is a private session bus with an unlocked
gnome-keyring:

```sh
dbus-run-session -- bash -c '
  eval "$(printf "\n" | gnome-keyring-daemon --unlock --components=secrets)"
  printf "%s" "sk-test-1234567890" | secall add DEMO_KEY \
    --host api.example.com --method POST --path /v1/ --stdin
  secall list
'
```

Package names and daemon flags vary by distribution. On a desktop session the
store is usually already running. The snippet assumes `secall` is on `PATH`
(for example after `cargo install --path .`).

To test generation instead of reading stdin:

```sh
"$BIN" add GENERATED_KEY \
  --host api.example.com \
  --path /v1/ \
  --generate 32
```

The `keyring` backend clamps the requested length to the range `16..=256`.

### 2.5 Testing a local target (loopback only)

Plain HTTP is rejected unless the credential was registered with
`--allow-http-loopback`, and even then only for `127.0.0.1`, `localhost`, or
`::1`.

```sh
python3 -m http.server 8000 --bind 127.0.0.1 &

printf '%s' 'dummy-value-for-local-test' | "$BIN" add LOCAL_KEY \
  --host 127.0.0.1 \
  --method GET \
  --path / \
  --allow-http-loopback \
  --stdin
```

The CLI has **no `call` command by design**. `secret_call` exists only as an
MCP tool. To exercise it manually, connect an MCP client (for example an MCP
inspector such as `npx @modelcontextprotocol/inspector`) to `secall mcp`, or
run the automated tests:

```sh
cargo test --workspace
cargo test -p secall-core
```

The broker, policy, and redaction tests are in `secall-core`.

### 2.6 Testing the HTTP transport

Build with the feature and start the loopback-only server:

```sh
cargo run --features http -- serve-http --addr 127.0.0.1:7926
```

- Endpoint: `POST /mcp`
- The address must be a loopback address; non-loopback binds are rejected.
- Browser `Origin` headers are only accepted when they start with
  `http://127.0.0.1` or `http://localhost`.

Point an MCP client that supports Streamable HTTP at
`http://127.0.0.1:7926/mcp`.

### 2.7 Useful checks before committing

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### 2.8 Common errors

| Error | Meaning and fix |
| --- | --- |
| `invalid secret id: ...` | IDs must match `^[A-Z][A-Z0-9_]{0,63}$`. Use uppercase letters, digits, and underscores, starting with a letter. |
| `backend not registered: ...` | The `--backend` value is unknown, or `systemd` is not registered because `CREDENTIALS_DIRECTORY` is unset. |
| `backend error: ... is read-only` | `op` and `systemd` cannot `add`, `rm`, or `--generate`. Manage the value in 1Password/systemd instead. |
| `policy denied: ...` | The target host, method, path prefix, action, or supplied headers do not match the registered policy. |
| `secret has no stored value yet` | The metadata exists but the backend value does not. Re-run `add`, or check that a read-only backend was registered with the right locator. |
| `fingerprint mismatch: value rotated but index not updated` | The value in the backend changed outside `secall`. Re-run `add` to refresh the fingerprint. |
| `credential echo detected in response; body discarded` | The upstream response contained the credential. The body preview was replaced with a redaction notice. |
| `empty value on stdin` | `--stdin` received no data. Use `printf '%s' "$VALUE" | secall add ...`. |

---

## 3. Command Reference

General form:

```sh
secall <COMMAND> [OPTIONS]
secall --help
secall --version
```

### 3.1 `secall add <ID>`

Registers metadata and writes the value to the selected backend.

```sh
secall add <ID> --host <HOST> [options] (--stdin | --generate <LEN>)
```

Exactly one of `--stdin` or `--generate` is required.

| Flag | Default | Description |
| --- | --- | --- |
| `<ID>` | required | Secret identifier. Must match `^[A-Z][A-Z0-9_]{0,63}$`. |
| `--backend <ID>` | `keyring` | Backend id: `keyring`, `op`, or `systemd`. Only `keyring` supports writing/generating. |
| `--locator <STR>` | same as `<ID>` | Backend-specific address. Keyring: entry username (service is `secall`). 1Password: `op://vault/item/field`. systemd: credential filename. |
| `--host <HOST>` | required, repeatable | Exact allowed host. At least one is required. No wildcard or suffix matching. |
| `--method <METHOD>` | `POST` | Allowed HTTP method, repeatable. |
| `--path <PREFIX>` | `/` | Allowed path prefix, repeatable. **Must end with `/`** or every call is denied. |
| `--action <ACTION>` | `bearer` | How the value is attached: `bearer`, `header:NAME`, `basic:USER`, `query:NAME`, `body:FIELD`. |
| `--tag <TAG>` | none | Free-form tag, repeatable. Used by `list --tag`. |
| `--every-days <N>` | none | Mark the credential as due for rotation every `N` days. |
| `--expires-at <UNIX_TS>` | none | Expiry as a Unix timestamp in seconds. |
| `--allow-http-loopback` | off | Allow plain HTTP, but only for `127.0.0.1`, `localhost`, or `::1`. |
| `--stdin` | off | Read the value from stdin. Trailing CR/LF is trimmed; empty input is rejected. The value never appears in argv or shell history. |
| `--generate <LEN>` | off | Ask the backend to generate a value. The keyring backend clamps to `16..=256`. |

Output is a JSON `SecretRef` (pretty-printed here; the CLI emits one line):

```json
{
  "id": "DEMO_KEY",
  "fingerprint": "sha256:1a2b3c4d",
  "hint": "stored via secall add"
}
```

The fingerprint is `sha256:<first 4 bytes>` and is used to detect rotation. It
is not usable as the secret.

Important behavior:

- `add` always writes or generates a value, so it only works with a **writable**
  backend. `op` and `systemd` are read-only. To register those, use the MCP
  `secret_register` tool, which accepts metadata only and never a value.
- Metadata is inserted before the value is written. If the backend write
  fails, the metadata is removed again, so no half-initialized entry survives.
- `--action body:FIELD` requires the request body to be a JSON object; if no
  body is sent, `{}` is used.
- With `bearer`, the server overwrites `Authorization`. Agent-supplied
  `Authorization`, `Proxy-Authorization`, `Cookie`, `X-API-Key`, and `API-Key`
  headers are rejected.

Examples:

```sh
# Standard API key over Bearer auth.
printf '%s' "$DEEPSEEK_API_KEY" | secall add DEEPSEEK_PROD_KEY \
  --host api.deepseek.com \
  --method POST \
  --path /chat/ \
  --action bearer \
  --tag llm \
  --stdin

# Generated 32-byte value in the keyring.
secall add WEBHOOK_SIGNING_KEY \
  --host internal.example.com \
  --path /hooks/ \
  --action 'header:X-Signature' \
  --generate 32
```

### 3.2 `secall list [QUERY] [--tag <TAG>]`

Lists metadata only. Never returns a value.

```sh
secall list                 # everything
secall list DEEPSEEK        # ids containing the substring
secall list --tag llm       # entries carrying the exact tag
secall list DEEP --tag llm  # both filters
```

Output is a pretty-printed JSON array of `SecretMeta` objects. Each object
contains id, kind, backend, locator, policy, fingerprint, rotation, tags,
`created_at`, and `last_used_at`. Treat it as safe to place in model context.

### 3.3 `secall rm <ID>`

Deletes the credential from both the backend and the index.

```sh
secall rm DEMO_KEY
# removed DEMO_KEY
```

Behavior:

- Looks up the metadata first; an unknown id is an error.
- Calls the backend delete first. If the backend is read-only or delete fails,
  the index entry is left in place.
- Use `secall list` to confirm.

### 3.4 `secall doctor`

Reports backend health, the number of indexed entries, and which credentials
are due for rotation.

```sh
secall doctor
```

Example output:

```json
{
  "backends": [
    ["keyring", true],
    ["op", false]
  ],
  "entries": 3,
  "rotation_due": ["OLD_KEY"]
}
```

Notes:

- `backends` is a list of `[id, healthy]` pairs, sorted by id.
- An unhealthy backend does not make `doctor` exit non-zero; use it as a
  diagnostic.
- `rotation_due` includes entries whose `expires_at` has passed or whose
  `every_days` interval has elapsed.

### 3.5 `secall audit [--since <UNIX_TS>]`

Prints the value-free audit log as NDJSON (one JSON object per line).

```sh
secall audit                 # since 0, i.e. everything
secall audit --since 1764547200
```

Each event contains only the following fields. The CLI emits one compact line
per event; the object is pretty-printed here for readability:

```json
{
  "ts": 1764547200,
  "id": "DEMO_KEY",
  "method": "POST",
  "url": "https://api.example.com/v1/items",
  "status": 200,
  "elapsed_ms": 143,
  "fingerprint": "sha256:1a2b3c4d",
  "redactions": ["filtered-response-headers"]
}
```

No request body, response body, or secret value is recorded.

### 3.6 `secall mcp`

Runs the stdio MCP server. This is the command an MCP client launches.

```sh
secall mcp
```

- stdout carries JSON-RPC only; logs go to stderr.
- No socket is opened.
- Typical client configuration:

```json
{
  "mcpServers": {
    "secall": { "command": "secall", "args": ["mcp"] }
  }
}
```

### 3.7 `secall serve-http [--addr <ADDR>]` (optional `http` feature)

Runs the Streamable HTTP MCP server.

```sh
cargo run --features http -- serve-http --addr 127.0.0.1:7926
# or, after installing with --features http:
secall serve-http --addr 127.0.0.1:7926
```

| Flag | Default | Description |
| --- | --- | --- |
| `--addr <ADDR>` | `127.0.0.1:7926` | Listen address. Must be loopback. |

- Endpoint path: `/mcp`
- Non-loopback addresses are rejected at startup.
- Requests with a browser `Origin` header are rejected unless the origin starts
  with `http://127.0.0.1` or `http://localhost`.

This transport widens the trust boundary from a local child process to anything
that can reach the port. Keep it on loopback.

---

## 4. MCP Tools (for agents)

The MCP server exposes six tools. There is deliberately no `secret_get`,
`reveal`, or `export` tool.

| Tool | Arguments | Behavior |
| --- | --- | --- |
| `secret_list` | `query?`, `tag?` | Returns metadata only. |
| `secret_describe` | `id` | Returns one credential's metadata, policy, and rotation state. |
| `secret_register` | `id`, `hosts`, `backend?`, `locator?`, `methods?`, `path_prefixes?`, `action?`, `tags?`, `hint?` | Registers metadata only. It accepts **no value**. `hosts` is required. Defaults: backend `keyring`, method `POST`, path prefix `/`, action `bearer`. |
| `secret_call` | `id`, `target` (`method`, `url`, `headers?`, `body?`), `response_mode?` | Validates policy, resolves the value, applies it, sends the request, audits, and returns a value-free `UseReceipt`. `response_mode`: `redacted` (default) or `status_only`. |
| `secret_check` | `id` | Returns `HealthReport`: id, backend, fingerprint, `initialized`, `rotation_due`, `expired`, `last_used_at`. |
| `secret_audit` | `since?` | Returns audit events since a Unix timestamp (default 0). |

`secret_call` returns only:

```json
{
  "id": "DEMO_KEY",
  "method": "POST",
  "url": "https://api.example.com/v1/items",
  "status": 200,
  "elapsed_ms": 143,
  "fingerprint": "sha256:1a2b3c4d",
  "body_preview": "...",
  "truncated": false,
  "redactions": ["filtered-response-headers"]
}
```

`body_preview` is empty in `status_only` mode. If the upstream response echoes
the credential (raw, base64, URL-encoded, or hex), the preview is replaced with
a redaction notice and `credential-echo` is added to `redactions`.

Values are never supplied through an MCP tool. For the `keyring` backend they
are written out-of-band with `secall add --stdin`; for `op` and `systemd` they
live in those stores and are only referenced by `locator`.
