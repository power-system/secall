use async_trait::async_trait;
use rand::TryRng;
use secall_core::backend::traits::{Capabilities, SecretBackend};
use secall_core::{Fingerprint, Locator, PlainSecret, Result};
use zeroize::Zeroizing;

/// Uses `keyring` 4's default `v1` API, which pulls in the native store for
/// macOS (Keychain), Windows (Credential Manager) and Linux (Secret Service).
pub struct KeyringBackend {
    id: String,
    service: String,
}

impl KeyringBackend {
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            id: "keyring".into(),
            service: service.into(),
        }
    }

    fn entry(&self, loc: &Locator) -> Result<keyring::Entry> {
        keyring::Entry::new(&self.service, loc.as_str())
            .map_err(|err| secall_core::Error::Backend(err.to_string()))
    }
}

#[async_trait]
impl SecretBackend for KeyringBackend {
    fn id(&self) -> &str {
        &self.id
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::READ
            | Capabilities::WRITE
            | Capabilities::DELETE
            | Capabilities::GENERATE
            | Capabilities::NEEDS_UNLOCK
    }

    async fn health(&self) -> Result<()> {
        // Constructing an entry validates the platform store is linkable.
        let _ = self.entry(&Locator::new("__health__"))?;
        Ok(())
    }

    async fn resolve(&self, loc: &Locator) -> Result<PlainSecret> {
        let service = self.service.clone();
        let user = loc.as_str().to_owned();
        let value = tokio::task::spawn_blocking(move || {
            let entry = keyring::Entry::new(&service, &user)
                .map_err(|err| secall_core::Error::Backend(err.to_string()))?;
            entry
                .get_password()
                .map_err(|err| secall_core::Error::Backend(err.to_string()))
        })
        .await
        .map_err(|err| secall_core::Error::Backend(err.to_string()))??;
        Ok(PlainSecret::from_owned(value))
    }

    async fn put(&self, loc: &Locator, value: &str) -> Result<Fingerprint> {
        // The value travels through the native store API, never through argv.
        let entry = self.entry(loc)?;
        entry
            .set_password(value)
            .map_err(|err| secall_core::Error::Backend(err.to_string()))?;
        Ok(secall_core::fingerprint(value))
    }

    async fn delete(&self, loc: &Locator) -> Result<()> {
        self.entry(loc)?
            .delete_credential()
            .map_err(|err| secall_core::Error::Backend(err.to_string()))
    }

    async fn generate(&self, loc: &Locator, len: usize) -> Result<Fingerprint> {
        let len = len.clamp(16, 256);
        let mut bytes = Zeroizing::new(vec![0u8; len]);
        rand::rngs::SysRng
            .try_fill_bytes(bytes.as_mut_slice())
            .map_err(|err| secall_core::Error::Backend(err.to_string()))?;

        let mut value = Zeroizing::new(hex::encode(bytes.as_slice()));
        value.truncate(len);
        self.put(loc, value.as_str()).await
    }
}
