//! Process-environment handling.
//!
//! Two distinct jobs:
//! 1. `SecretsEnv::capture()` moves the 1Password service-account token into a
//!    zeroizing value and removes secret-looking variables from our own env.
//! 2. `SecretsEnv::harden()` gives spawned CLI backends a clean environment
//!    containing only allowlisted, non-secret variables plus that token.

use std::path::PathBuf;
use zeroize::Zeroizing;

use crate::Result;

pub const OP_TOKEN_ENV: &str = "OP_SERVICE_ACCOUNT_TOKEN";
pub const DATA_DIR_ENV: &str = "SECALL_DATA_DIR";

/// Non-secret variables that a spawned CLI (`op`, `secret-tool`, ...) still needs.
const CHILD_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "WINDIR",
    "LANG",
    "LC_ALL",
];

/// Token captured at startup. `Zeroizing` clears it on drop.
pub struct SecretsEnv {
    pub op_token: Option<Zeroizing<String>>,
}

impl SecretsEnv {
    /// Must be called before any threads exist (see `src/main.rs`).
    pub fn capture() -> Self {
        let op_token = std::env::var(OP_TOKEN_ENV).ok().map(Zeroizing::new);

        let keys: Vec<String> = std::env::vars_os()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .filter(|k| is_secret_name(k))
            .collect();
        for key in keys {
            remove_var(&key);
        }
        Self { op_token }
    }

    /// Never let a child inherit our full environment.
    pub fn harden(&self, cmd: &mut tokio::process::Command) {
        cmd.env_clear();
        for key in CHILD_ENV_ALLOWLIST {
            if let Some(value) = std::env::var_os(key) {
                cmd.env(key, value);
            }
        }
        if let Some(token) = &self.op_token {
            // `Command` owns its own copy of the string; that is unavoidable
            // when a CLI backend needs the token. It never reaches argv.
            cmd.env(OP_TOKEN_ENV, token.as_str());
        }
    }
}

fn is_secret_name(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.ends_with("_API_KEY")
        || upper.ends_with("_TOKEN")
        || upper.ends_with("_SECRET")
        || upper.ends_with("_PASSWORD")
        || upper.ends_with("_PRIVATE_KEY")
        || upper.starts_with("OP_")
        || upper.starts_with("AWS_SECRET")
        || upper.starts_with("DEEPSEEK_")
}

/// `std::env::remove_var` is `unsafe` in edition 2024. `deny(unsafe_code)` is
/// lowered locally; this is the only unsafe block in the workspace.
#[allow(unsafe_code, unused_unsafe)]
fn remove_var(key: &str) {
    // SAFETY: called from `main` before the Tokio runtime is constructed, so
    // no other thread can be reading the environment concurrently.
    unsafe { std::env::remove_var(key) };
}

/// Filesystem locations for metadata and audit log.
pub struct Paths {
    pub data_dir: PathBuf,
    pub index: PathBuf,
    pub audit: PathBuf,
}

impl Paths {
    pub fn from_env() -> Result<Self> {
        let data_dir = if let Ok(dir) = std::env::var(DATA_DIR_ENV) {
            PathBuf::from(dir)
        } else {
            default_data_dir()?
        };
        Ok(Self {
            index: data_dir.join("index.json"),
            audit: data_dir.join("audit.log"),
            data_dir,
        })
    }

    pub fn ensure(&self) -> Result<()> {
        std::fs::create_dir_all(&self.data_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.data_dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }
}

fn default_data_dir() -> Result<PathBuf> {
    #[cfg(windows)]
    {
        Ok(PathBuf::from(
            std::env::var("LOCALAPPDATA")
                .map_err(|e| crate::Error::Io(std::io::Error::other(e)))?,
        )
        .join("secall"))
    }
    #[cfg(not(windows))]
    {
        Ok(PathBuf::from(
            std::env::var("HOME").map_err(|e| crate::Error::Io(std::io::Error::other(e)))?,
        )
        .join(".local/share/secall"))
    }
}
