use std::sync::Arc;

use crate::audit::AuditEvent;
use crate::backend::index::MetaIndex;
use crate::backend::registry::BackendRegistry;
use crate::broker::cap::BrokerCap;
use crate::egress::policy::policy_check;
use crate::egress::redact::redact;
use crate::egress::sink::EgressSink;
use crate::error::Error;
use crate::{AuditLog, CallRequest, Result, UseReceipt};

pub struct Broker {
    registry: Arc<BackendRegistry>,
    index: Arc<MetaIndex>,
    sink: Arc<dyn EgressSink>,
    audit: Arc<AuditLog>,
}

impl Broker {
    pub fn new(
        registry: Arc<BackendRegistry>,
        index: Arc<MetaIndex>,
        sink: Arc<dyn EgressSink>,
        audit: Arc<AuditLog>,
    ) -> Self {
        Self {
            registry,
            index,
            sink,
            audit,
        }
    }

    /// The one and only path where plaintext exists.
    pub async fn call(&self, req: CallRequest) -> Result<UseReceipt> {
        // 1. Metadata only (safe for model context).
        let meta = self.index.get(&req.id)?;

        // 2. Policy check happens BEFORE any value is fetched.
        policy_check(&meta.policy, &req.target)?;

        if meta.fingerprint.is_empty() {
            return Err(Error::UninitializedSecret);
        }

        // 3. Build the outbound skeleton. Still no secret in memory.
        let mut pending = self.sink.prepare(&req, &meta.policy)?;

        // 4. Everything that needs plaintext lives in this one scope.
        let cap = BrokerCap::issue();
        let receipt = {
            let secret = self.registry.resolve(&meta).await?;
            if secret.fingerprint(&cap) != meta.fingerprint {
                return Err(Error::FingerprintMismatch);
            }
            let plain = secret.expose(&cap);
            self.sink
                .apply(&mut pending, plain, &meta.policy.action)?;
            let raw = self.sink.send(pending).await?;

            // Echo detection needs the plaintext for substring comparison.
            // This is the ONLY reason the value survives past `send`.
            redact(raw, &req, &meta, plain)?
        }; // <- `secret` drops here; Zeroizing clears the buffer.

        // 5. Audit never contains a value.
        self.audit.append(&AuditEvent::from_receipt(&receipt))?;

        // Best effort: a failed index write must not turn a successful API
        // call into an error that could leak response details.
        if let Err(err) = self.index.touch(&req.id) {
            tracing::warn!(error = %err, "failed to update last_used_at");
        }

        Ok(receipt)
    }
}
