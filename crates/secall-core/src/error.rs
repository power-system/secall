use thiserror::Error;

/// Errors never carry a `PlainSecret`, and never echo raw backend error bodies
/// (those may contain the credential itself).
#[derive(Debug, Error)]
pub enum Error {
    #[error("unknown secret id: {0}")]
    UnknownId(String),

    #[error("backend not registered: {0}")]
    UnknownBackend(String),

    #[error("policy denied: {0}")]
    PolicyDenied(String),

    #[error("invalid secret id: {0}")]
    InvalidSecretId(String),

    #[error("fingerprint mismatch: value rotated but index not updated")]
    FingerprintMismatch,

    #[error("secret has no stored value yet; use `secall add --stdin`")]
    UninitializedSecret,

    #[error("backend error: {0}")]
    Backend(String),

    #[error("egress error: {0}")]
    Egress(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("credential echo detected in response; body discarded")]
    CredentialEcho,
}

pub type Result<T> = std::result::Result<T, Error>;
