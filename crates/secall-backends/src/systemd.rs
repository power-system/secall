use std::path::{Path, PathBuf};

use async_trait::async_trait;
use secall_core::backend::traits::{Capabilities, SecretBackend};
use secall_core::{Fingerprint, Locator, PlainSecret, Result};

/// systemd decrypts `LoadCredentialEncrypted=` before exec and exposes the
/// plaintext in a per-service tmpfs at `$CREDENTIALS_DIRECTORY`. This backend
/// is strictly read-only.
pub struct SystemdCredsBackend {
    id: String,
    root: PathBuf,
}

impl SystemdCredsBackend {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            id: "systemd".into(),
            root: root.into(),
        }
    }

    fn path_for(&self, loc: &Locator) -> Result<PathBuf> {
        let name = loc.as_str();
        if name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name.contains("..")
            || Path::new(name).is_absolute()
        {
            return Err(secall_core::Error::Backend(
                "invalid systemd credential name".into(),
            ));
        }
        Ok(self.root.join(name))
    }
}

#[async_trait]
impl SecretBackend for SystemdCredsBackend {
    fn id(&self) -> &str {
        &self.id
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::READ | Capabilities::INJECTED
    }

    async fn health(&self) -> Result<()> {
        if self.root.is_dir() {
            Ok(())
        } else {
            Err(secall_core::Error::Backend(
                "CREDENTIALS_DIRECTORY is not available".into(),
            ))
        }
    }

    async fn resolve(&self, loc: &Locator) -> Result<PlainSecret> {
        let path = self.path_for(loc)?;
        // Refuse symlinks: a swapped credential file is a classic binder bug.
        let metadata = std::fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            return Err(secall_core::Error::Backend(
                "credential path is a symlink".into(),
            ));
        }
        let bytes = std::fs::read(&path)?;
        let text = String::from_utf8_lossy(&bytes)
            .trim_end_matches(['\n', '\r'])
            .to_owned();
        Ok(PlainSecret::from_owned(text))
    }

    async fn put(&self, _loc: &Locator, _value: &str) -> Result<Fingerprint> {
        Err(crate::read_only("systemd"))
    }

    async fn delete(&self, _loc: &Locator) -> Result<()> {
        Err(crate::read_only("systemd"))
    }

    async fn generate(&self, _loc: &Locator, _len: usize) -> Result<Fingerprint> {
        Err(crate::read_only("systemd"))
    }
}
