use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::broker::cap::BrokerCap;

/// `sha256:<first 4 bytes>` — used instead of the value everywhere a human or
/// an agent needs to identify a credential.
pub fn fingerprint(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    format!("sha256:{}", hex::encode(&digest[..4]))
}

/// The only type in the workspace allowed to hold a secret value.
///
/// Deliberately implements NONE of `Display`, `Debug`, `Serialize`, `Clone` or
/// `Default`. A stray `println!("{:?}", s)` or `serde_json::to_string(&s)`
/// therefore fails to compile.
pub struct PlainSecret(Zeroizing<String>);

impl PlainSecret {
    /// Public on purpose: `secall-backends` must be able to wrap a value it
    /// retrieved. Reading it back requires a `BrokerCap` that only this crate
    /// can construct.
    pub fn from_owned(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// The single read path. `#[must_use]` prevents silently discarding it.
    #[must_use]
    pub fn expose(&self, _cap: &BrokerCap) -> &str {
        self.0.as_str()
    }

    pub fn fingerprint(&self, cap: &BrokerCap) -> String {
        fingerprint(self.expose(cap))
    }
}
