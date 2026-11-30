pub mod keyring_backend;
pub mod onepassword;
pub mod systemd;

use std::sync::Arc;

use secall_core::{BackendRegistry, SecretsEnv};

pub use keyring_backend::KeyringBackend;
pub use onepassword::OnePasswordBackend;
pub use systemd::SystemdCredsBackend;

/// Assemble the default registry. `systemd` is registered only when the
/// service manager actually provided a credentials directory.
pub fn default_registry(secrets_env: Arc<SecretsEnv>) -> BackendRegistry {
    let mut registry = BackendRegistry::new();
    registry.register(Arc::new(KeyringBackend::new("secall")));
    registry.register(Arc::new(OnePasswordBackend::new(secrets_env)));
    if let Ok(dir) = std::env::var("CREDENTIALS_DIRECTORY") {
        registry.register(Arc::new(SystemdCredsBackend::new(dir)));
    }
    registry
}

/// Shared helper: every read-only backend returns the same error.
pub(crate) fn read_only(backend: &str) -> secall_core::Error {
    secall_core::Error::Backend(format!("backend `{backend}` is read-only"))
}
