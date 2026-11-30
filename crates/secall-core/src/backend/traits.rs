use async_trait::async_trait;
use bitflags::bitflags;

use crate::{Fingerprint, Locator, PlainSecret, Result};

bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Capabilities: u8 {
        const READ = 1 << 0;
        const WRITE = 1 << 1;
        const DELETE = 1 << 2;
        const GENERATE = 1 << 3;
        const NEEDS_UNLOCK = 1 << 4;
        /// Value is provisioned by the service manager before exec
        /// (systemd-creds), so this backend is read-only.
        const INJECTED = 1 << 5;
    }
}

/// NOTE (Rust 1.100.1): native `async fn` in traits is stable, but such traits
/// are still NOT dyn-compatible. `BackendRegistry` stores
/// `Arc<dyn SecretBackend>`, so `async_trait` (which boxes the future) remains
/// the correct choice here.
#[async_trait]
pub trait SecretBackend: Send + Sync + 'static {
    /// Must match `SecretMeta::backend`.
    fn id(&self) -> &str;

    fn capabilities(&self) -> Capabilities;

    async fn health(&self) -> Result<()>;

    /// The only method that returns plaintext. Callers must consume and drop
    /// the value in the same scope.
    async fn resolve(&self, loc: &Locator) -> Result<PlainSecret>;

    /// Values are written via stdin / native APIs, never argv. The `&str`
    /// borrow is call-scoped; implementations must not retain it.
    async fn put(&self, loc: &Locator, value: &str) -> Result<Fingerprint>;

    async fn delete(&self, loc: &Locator) -> Result<()>;

    async fn generate(&self, loc: &Locator, len: usize) -> Result<Fingerprint>;
}
