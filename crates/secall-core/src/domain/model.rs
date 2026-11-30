use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

pub type Fingerprint = String;

/// `SERVICE_ENV_PURPOSE`, e.g. `DEEPSEEK_PROD_KEY`.
/// Enforced: `^[A-Z][A-Z0-9_]{0,63}$`.
#[derive(Clone, Debug, Serialize, Deserialize, Hash, Eq, PartialEq)]
#[serde(try_from = "String", into = "String")]
pub struct SecretId(String);

impl SecretId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for SecretId {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        let valid = !value.is_empty()
            && value.len() <= 64
            && value.as_bytes()[0].is_ascii_uppercase()
            && value
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        if valid {
            Ok(Self(value))
        } else {
            Err(Error::InvalidSecretId(value))
        }
    }
}

impl TryFrom<&str> for SecretId {
    type Error = Error;

    fn try_from(value: &str) -> Result<Self> {
        Self::try_from(value.to_owned())
    }
}

impl From<SecretId> for String {
    fn from(value: SecretId) -> Self {
        value.0
    }
}

/// Backend-internal address, e.g. `op://prod/deepseek/credential` or
/// the keyring entry user name. It is NOT a secret.
#[derive(Clone, Debug, Serialize, Deserialize, Hash, Eq, PartialEq)]
#[serde(transparent)]
pub struct Locator(String);

impl Locator {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for Locator {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for Locator {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

/// The only thing an LLM ever receives. There is deliberately no `value`.
#[derive(Clone, Debug, Serialize)]
pub struct SecretRef {
    pub id: SecretId,
    pub fingerprint: String,
    pub hint: String,
}

#[non_exhaustive]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum SecretKind {
    ApiKey,
    Login { username_hint: String },
    SshKey,
    PrivateKey,
    Totp,
    Generic,
}

impl Default for SecretKind {
    fn default() -> Self {
        Self::ApiKey
    }
}

/// One credential action. NOT "one HTTP request": Browser form filling,
/// WebAuthn assertions and SSH-agent signing are actions too (ADR-001).
#[non_exhaustive]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum CredentialAction {
    Bearer,
    Header(String),
    BasicAuth { user: String },
    QueryParam(String),
    /// Default-rejected by policy unless explicitly configured.
    BodyField(String),
}

impl Default for CredentialAction {
    fn default() -> Self {
        Self::Bearer
    }
}

impl CredentialAction {
    /// Parse the CLI/MCP shorthand:
    /// `bearer` | `header:NAME` | `basic:USER` | `query:NAME` | `body:FIELD`.
    pub fn parse(raw: &str) -> Result<Self> {
        let action = match raw.split_once(':') {
            Some(("header", name)) if !name.is_empty() => Self::Header(name.into()),
            Some(("basic", user)) if !user.is_empty() => Self::BasicAuth { user: user.into() },
            Some(("query", name)) if !name.is_empty() => Self::QueryParam(name.into()),
            Some(("body", field)) if !field.is_empty() => Self::BodyField(field.into()),
            _ if raw == "bearer" => Self::Bearer,
            _ => return Err(Error::PolicyDenied(format!("unknown action `{raw}`"))),
        };
        Ok(action)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct RotationPolicy {
    pub every_days: Option<u32>,
    pub expires_at: Option<i64>,
}

/// Empty whitelists mean "deny everything".
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AllowPolicy {
    /// Exact hosts only. No wildcard, no suffix matching.
    pub hosts: Vec<String>,
    pub methods: Vec<String>,
    /// Each entry MUST end with `/`, otherwise `api.x.com.evil.com` can slip
    /// through a prefix comparison.
    pub path_prefixes: Vec<String>,
    pub action: CredentialAction,
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
    /// Permit plain HTTP only for loopback targets (local test servers).
    pub allow_http_loopback: bool,
}

impl Default for AllowPolicy {
    fn default() -> Self {
        Self {
            hosts: Vec::new(),
            methods: Vec::new(),
            path_prefixes: Vec::new(),
            action: CredentialAction::default(),
            max_request_bytes: 1 << 20,
            max_response_bytes: 20_000,
            allow_http_loopback: false,
        }
    }
}

/// Metadata is deliberately NOT secret: it may be listed and edited without
/// unlocking a backend, and it is safe to place in model context.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecretMeta {
    pub id: SecretId,
    pub kind: SecretKind,
    /// Must match a registered `SecretBackend::id()`.
    pub backend: String,
    pub locator: Locator,
    pub policy: AllowPolicy,
    /// Empty until a human writes the value via `secall add`.
    pub fingerprint: String,
    pub rotation: RotationPolicy,
    pub tags: BTreeSet<String>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

/// Raw request body (typically JSON text). Never contains a `{{secret}}`
/// placeholder; placeholders are only resolved at the declared injection point.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Target {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResponseMode {
    #[default]
    Redacted,
    StatusOnly,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallRequest {
    pub id: SecretId,
    pub target: Target,
    #[serde(default)]
    pub response_mode: ResponseMode,
}

/// Registration carries NO value. MCP arguments are generated by an LLM and
/// land in its transcript; accepting a value here would defeat the design.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub id: SecretId,
    pub kind: SecretKind,
    pub backend: String,
    pub locator: Locator,
    pub policy: AllowPolicy,
    pub tags: BTreeSet<String>,
    pub hint: String,
}

/// The only shape allowed to travel back to the model.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UseReceipt {
    pub id: String,
    pub method: String,
    pub url: String,
    pub status: u16,
    pub elapsed_ms: u64,
    pub fingerprint: String,
    pub body_preview: String,
    pub truncated: bool,
    pub redactions: Vec<String>,
}
