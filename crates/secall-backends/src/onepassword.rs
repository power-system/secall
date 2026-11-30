use std::sync::Arc;

use async_trait::async_trait;
use secall_core::backend::traits::{Capabilities, SecretBackend};
use secall_core::{Fingerprint, Locator, PlainSecret, Result, SecretsEnv};

/// Read-only in v1. Values are managed inside 1Password; `secall` only
/// resolves `op://vault/item/field` references.
pub struct OnePasswordBackend {
    id: String,
    env: Arc<SecretsEnv>,
}

impl OnePasswordBackend {
    pub fn new(env: Arc<SecretsEnv>) -> Self {
        Self {
            id: "op".into(),
            env,
        }
    }

    fn read_command(&self, loc: &Locator) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new("op");
        cmd.arg("read");
        // `op://...` is a reference, NOT a secret. No value ever enters argv.
        cmd.arg(loc.as_str());
        cmd.stdin(std::process::Stdio::null());
        self.env.harden(&mut cmd);
        cmd
    }
}

#[async_trait]
impl SecretBackend for OnePasswordBackend {
    fn id(&self) -> &str {
        &self.id
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::READ
    }

    async fn health(&self) -> Result<()> {
        let mut cmd = tokio::process::Command::new("op");
        cmd.arg("--version").stdin(std::process::Stdio::null());
        self.env.harden(&mut cmd);
        let output = cmd
            .output()
            .await
            .map_err(|err| secall_core::Error::Backend(err.to_string()))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(secall_core::Error::Backend(
                "1Password CLI is not available".into(),
            ))
        }
    }

    async fn resolve(&self, loc: &Locator) -> Result<PlainSecret> {
        let mut cmd = self.read_command(loc);
        let output = cmd
            .output()
            .await
            .map_err(|err| secall_core::Error::Backend(err.to_string()))?;
        if !output.status.success() {
            // Never echo stderr verbatim: some CLIs include the resolved value.
            tracing::warn!("1Password CLI returned a non-zero status");
            return Err(secall_core::Error::Backend(
                "failed to resolve 1Password reference".into(),
            ));
        }
        let text = String::from_utf8_lossy(&output.stdout)
            .trim_end_matches(['\n', '\r'])
            .to_owned();
        Ok(PlainSecret::from_owned(text))
    }

    async fn put(&self, _loc: &Locator, _value: &str) -> Result<Fingerprint> {
        Err(crate::read_only("op"))
    }

    async fn delete(&self, _loc: &Locator) -> Result<()> {
        Err(crate::read_only("op"))
    }

    async fn generate(&self, _loc: &Locator, _len: usize) -> Result<Fingerprint> {
        Err(crate::read_only("op"))
    }
}
