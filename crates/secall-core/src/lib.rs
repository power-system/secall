//! Core of `secall`: the zero-plaintext security boundary.
//!
//! No module outside this crate can obtain a [`broker::cap::BrokerCap`], so
//! no module outside this crate can call [`PlainSecret::expose`].

pub mod audit;
pub mod backend;
pub mod broker;
pub mod domain;
pub mod egress;
pub mod env;
pub mod error;
pub mod service;

pub use audit::{AuditEvent, AuditLog};
pub use backend::index::MetaIndex;
pub use backend::registry::BackendRegistry;
pub use broker::call::Broker;
pub use domain::model::{
    AllowPolicy, CallRequest, CredentialAction, Fingerprint, Locator, RegisterRequest,
    ResponseMode, RotationPolicy, SecretId, SecretKind, SecretMeta, SecretRef, Target, UseReceipt,
};
pub use domain::plain::{fingerprint, PlainSecret};
pub use egress::http::HttpSink;
pub use egress::sink::EgressSink;
pub use env::{Paths, SecretsEnv};
pub use error::{Error, Result};
pub use service::{HealthReport, SecallService};

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Shared, read-only application state assembled once at startup.
pub struct AppContext {
    pub registry: Arc<BackendRegistry>,
    pub index: Arc<MetaIndex>,
    pub audit: Arc<AuditLog>,
    pub service: Arc<SecallService>,
}

impl AppContext {
    pub fn new(
        registry: Arc<BackendRegistry>,
        index: Arc<MetaIndex>,
        audit: Arc<AuditLog>,
        service: Arc<SecallService>,
    ) -> Self {
        Self {
            registry,
            index,
            audit,
            service,
        }
    }
}

/// Seconds since the Unix epoch. Used for creation, rotation and audit stamps.
pub fn now_ts() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
