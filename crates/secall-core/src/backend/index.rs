use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::RwLock;

use crate::error::Error;
use crate::{Result, SecretId, SecretMeta, now_ts};

/// Plaintext metadata on disk, 0600. Values are NEVER stored here.
pub struct MetaIndex {
    path: PathBuf,
    entries: RwLock<BTreeMap<String, SecretMeta>>,
}

impl MetaIndex {
    pub fn open(path: PathBuf) -> Result<Self> {
        let entries = if path.exists() {
            let bytes = std::fs::read(&path)?;
            if bytes.is_empty() {
                BTreeMap::new()
            } else {
                serde_json::from_slice(&bytes)?
            }
        } else {
            BTreeMap::new()
        };
        let index = Self {
            path,
            entries: RwLock::new(entries),
        };
        index.persist_current()?;
        Ok(index)
    }

    pub fn get(&self, id: &SecretId) -> Result<SecretMeta> {
        let guard = self.read_guard()?;
        guard
            .get(id.as_str())
            .cloned()
            .ok_or_else(|| Error::UnknownId(id.as_str().to_owned()))
    }

    pub fn list(&self, query: Option<&str>, tag: Option<&str>) -> Result<Vec<SecretMeta>> {
        let guard = self.read_guard()?;
        Ok(guard
            .values()
            .filter(|meta| {
                query.is_none_or(|q| meta.id.as_str().contains(q))
                    && tag.is_none_or(|t| meta.tags.contains(t))
            })
            .cloned()
            .collect())
    }

    pub fn insert(&self, meta: SecretMeta) -> Result<()> {
        {
            let mut guard = self.write_guard()?;
            guard.insert(meta.id.as_str().to_owned(), meta);
        }
        self.persist_current()
    }

    pub fn remove(&self, id: &SecretId) -> Result<()> {
        {
            let mut guard = self.write_guard()?;
            guard.remove(id.as_str());
        }
        self.persist_current()
    }

    pub fn touch(&self, id: &SecretId) -> Result<()> {
        {
            let mut guard = self.write_guard()?;
            if let Some(meta) = guard.get_mut(id.as_str()) {
                meta.last_used_at = Some(now_ts());
            }
        }
        self.persist_current()
    }

    pub fn len(&self) -> Result<usize> {
        Ok(self.read_guard()?.len())
    }

    pub fn is_empty(&self) -> Result<bool> {
        Ok(self.read_guard()?.is_empty())
    }

    pub fn rotation_due(&self) -> Result<Vec<String>> {
        let guard = self.read_guard()?;
        let now = now_ts();
        Ok(guard
            .values()
            .filter(|meta| {
                let expired = meta.rotation.expires_at.is_some_and(|ts| ts <= now);
                let stale = meta.rotation.every_days.is_some_and(|days| {
                    now.saturating_sub(meta.created_at) >= i64::from(days) * 86_400
                });
                expired || stale
            })
            .map(|meta| meta.id.as_str().to_owned())
            .collect())
    }

    fn persist_current(&self) -> Result<()> {
        let guard = self.read_guard()?;
        let json = serde_json::to_vec_pretty(&*guard)?;
        let tmp = self.path.with_extension("json.tmp");

        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        {
            let mut file = opts.open(&tmp)?;
            file.write_all(&json)?;
            file.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    fn read_guard(&self) -> Result<std::sync::RwLockReadGuard<'_, BTreeMap<String, SecretMeta>>> {
        self.entries
            .read()
            .map_err(|_| Error::Io(std::io::Error::other("index read lock poisoned")))
    }

    fn write_guard(&self) -> Result<std::sync::RwLockWriteGuard<'_, BTreeMap<String, SecretMeta>>> {
        self.entries
            .write()
            .map_err(|_| Error::Io(std::io::Error::other("index write lock poisoned")))
    }
}
