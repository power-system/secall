use async_trait::async_trait;
use reqwest::header::HeaderMap;

use crate::{AllowPolicy, CallRequest, CredentialAction, Result};

pub struct Pending {
    pub method: reqwest::Method,
    pub url: url::Url,
    pub headers: HeaderMap,
    pub body: Option<Vec<u8>>,
    pub max_response_bytes: usize,
}

pub struct RawReceipt {
    pub status: u16,
    /// Already filtered: no `authorization`, `set-cookie` or similar.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub elapsed_ms: u64,
}

/// `apply`, not `inject`: a Passkey/WebAuthn action signs a challenge rather
/// than inserting a value into a request (ADR-001).
#[async_trait]
pub trait EgressSink: Send + Sync {
    fn prepare(&self, req: &CallRequest, policy: &AllowPolicy) -> Result<Pending>;

    fn apply(
        &self,
        pending: &mut Pending,
        plain: &str,
        action: &CredentialAction,
    ) -> Result<()>;

    async fn send(&self, pending: Pending) -> Result<RawReceipt>;
}
