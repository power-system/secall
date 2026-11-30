use std::sync::Arc;

use serde::Serialize;

use crate::backend::index::MetaIndex;
use crate::broker::call::Broker;
use crate::error::Error;
use crate::{
    AuditEvent, AuditLog, CallRequest, RegisterRequest, Result, SecretId, SecretMeta, SecretRef,
    UseReceipt, now_ts,
};

#[derive(Clone, Debug, Serialize)]
pub struct HealthReport {
    pub id: String,
    pub backend: String,
    pub fingerprint: String,
    pub initialized: bool,
    pub rotation_due: bool,
    pub expired: bool,
    pub last_used_at: Option<i64>,
}

/// Transport-agnostic service. Keeping all tool logic here means the MCP crate
/// is a thin adapter whose only dependency risk is the SDK API surface.
pub struct SecallService {
    broker: Arc<Broker>,
    index: Arc<MetaIndex>,
    audit: Arc<AuditLog>,
}

impl SecallService {
    pub fn new(broker: Arc<Broker>, index: Arc<MetaIndex>, audit: Arc<AuditLog>) -> Self {
        Self {
            broker,
            index,
            audit,
        }
    }

    pub fn list(&self, query: Option<&str>, tag: Option<&str>) -> Result<Vec<SecretMeta>> {
        self.index.list(query, tag)
    }

    pub fn describe(&self, id: &SecretId) -> Result<SecretMeta> {
        self.index.get(id)
    }

    /// Registers metadata ONLY. No value may arrive through this path.
    pub fn register(&self, request: RegisterRequest) -> Result<SecretRef> {
        if request.policy.hosts.is_empty() {
            return Err(Error::PolicyDenied(
                "an empty host whitelist would deny every call; declare at least one".into(),
            ));
        }
        let meta = SecretMeta {
            id: request.id.clone(),
            kind: request.kind,
            backend: request.backend,
            locator: request.locator,
            policy: request.policy,
            fingerprint: String::new(),
            rotation: Default::default(),
            tags: request.tags,
            created_at: now_ts(),
            last_used_at: None,
        };
        self.index.insert(meta)?;
        Ok(SecretRef {
            id: request.id,
            fingerprint: "unset".into(),
            hint: request.hint,
        })
    }

    pub async fn call(&self, request: CallRequest) -> Result<UseReceipt> {
        self.broker.call(request).await
    }

    pub fn check(&self, id: &SecretId) -> Result<HealthReport> {
        let meta = self.index.get(id)?;
        let now = now_ts();
        let expired = meta.rotation.expires_at.is_some_and(|ts| ts <= now);
        let rotation_due = meta
            .rotation
            .every_days
            .is_some_and(|days| now.saturating_sub(meta.created_at) >= i64::from(days) * 86_400);
        let initialized = !meta.fingerprint.is_empty();
        Ok(HealthReport {
            id: meta.id.as_str().to_owned(),
            backend: meta.backend,
            fingerprint: meta.fingerprint,
            initialized,
            rotation_due,
            expired,
            last_used_at: meta.last_used_at,
        })
    }

    pub fn audit(&self, since: i64) -> Result<Vec<AuditEvent>> {
        self.audit.read(since)
    }
}
