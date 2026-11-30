# secall-core

The security boundary of [secall](../..). It owns the domain types, backend
traits, the broker (the only place plaintext is read), egress policy, response
redaction and the audit log.

## Invariant

Plaintext exists only between `BackendRegistry::resolve` and `redact()`. The
only type able to hold a value is `PlainSecret`, and reading it requires a
`BrokerCap` whose constructor is crate-private. Downstream crates such as
`secall-backends` can construct a `PlainSecret` but cannot read one.

`PlainSecret` deliberately implements none of `Display`, `Debug`, `Serialize`,
`Clone` or `Default`. It is backed by `zeroize::Zeroizing<String>` so its
buffer is cleared on drop.

## Limits

`zeroize` is memory hygiene, not a vault: it provides no `mlock`/`mprotect`,
does not clear the original input buffer, and cannot protect against swap,
core dumps, `ptrace`, environment variables or process listings.
