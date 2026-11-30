use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::{Error, Result, UseReceipt, now_ts};

/// Never contains a secret value, a request body or a response body preview.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEvent {
    pub ts: i64,
    pub id: String,
    pub method: String,
    pub url: String,
    pub status: u16,
    pub elapsed_ms: u64,
    pub fingerprint: String,
    pub redactions: Vec<String>,
}

impl AuditEvent {
    pub fn from_receipt(receipt: &UseReceipt) -> Self {
        Self {
            ts: now_ts(),
            id: receipt.id.clone(),
            method: receipt.method.clone(),
            url: receipt.url.clone(),
            status: receipt.status,
            elapsed_ms: receipt.elapsed_ms,
            fingerprint: receipt.fingerprint.clone(),
            redactions: receipt.redactions.clone(),
        }
    }
}

pub struct AuditLog {
    path: PathBuf,
    file: Mutex<File>,
}

impl AuditLog {
    pub fn open(path: PathBuf) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true).read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&path)?;
        Ok(Self {
            path,
            file: Mutex::new(file),
        })
    }

    pub fn append(&self, event: &AuditEvent) -> Result<()> {
        let line = serde_json::to_string(event)?;
        let mut guard = self
            .file
            .lock()
            .map_err(|_| Error::Io(std::io::Error::other("audit log lock poisoned")))?;
        writeln!(guard, "{line}")?;
        guard.flush()?;
        Ok(())
    }

    pub fn read(&self, since: i64) -> Result<Vec<AuditEvent>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let file = File::open(&self.path)?;
        let mut out = Vec::new();
        for line in BufReader::new(file).lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let event: AuditEvent = serde_json::from_str(&line)?;
            if event.ts >= since {
                out.push(event);
            }
        }
        Ok(out)
    }
}
