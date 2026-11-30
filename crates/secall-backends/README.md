# secall-backends

Backend adapters for [secall-core](../secall-core). Each adapter implements
`SecretBackend` and can construct a `PlainSecret`, but cannot read one:
`BrokerCap::issue()` is private to `secall-core`.

| id | backend | mode |
| --- | --- | --- |
| `keyring` | macOS Keychain / Windows Credential Manager / Linux Secret Service via `keyring` 4 | read/write |
| `op` | 1Password CLI (`op read op://...`) | read-only |
| `systemd` | `$CREDENTIALS_DIRECTORY` provisioned by systemd | read-only |

Values are never passed on a command line. CLI backends receive a scrubbed
environment via `SecretsEnv::harden`.
