use std::collections::HashMap;
use std::sync::Arc;

use crate::backend::traits::SecretBackend;
use crate::error::Error;
use crate::{Fingerprint, PlainSecret, Result, SecretMeta};

pub struct BackendRegistry {
    map: HashMap<String, Arc<dyn SecretBackend>>,
}

impl BackendRegistry {
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
        }
    }

    pub fn register(&mut self, backend: Arc<dyn SecretBackend>) {
        self.map.insert(backend.id().to_owned(), backend);
    }

    pub fn ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.map.keys().cloned().collect();
        ids.sort();
        ids
    }

    fn lookup(&self, meta: &SecretMeta) -> Result<&Arc<dyn SecretBackend>> {
        self.map
            .get(&meta.backend)
            .ok_or_else(|| Error::UnknownBackend(meta.backend.clone()))
    }

    pub async fn resolve(&self, meta: &SecretMeta) -> Result<PlainSecret> {
        self.lookup(meta)?.resolve(&meta.locator).await
    }

    pub async fn put(&self, meta: &SecretMeta, value: &str) -> Result<Fingerprint> {
        let backend = self.lookup(meta)?;
        if !backend
            .capabilities()
            .contains(crate::backend::traits::Capabilities::WRITE)
        {
            return Err(Error::Backend(format!(
                "backend `{}` is read-only",
                meta.backend
            )));
        }
        backend.put(&meta.locator, value).await
    }

    pub async fn delete(&self, meta: &SecretMeta) -> Result<()> {
        self.lookup(meta)?.delete(&meta.locator).await
    }

    pub async fn generate(&self, meta: &SecretMeta, len: usize) -> Result<Fingerprint> {
        self.lookup(meta)?.generate(&meta.locator, len).await
    }

    pub async fn health(&self) -> Vec<(String, bool)> {
        let mut out = Vec::new();
        for (id, backend) in &self.map {
            out.push((id.clone(), backend.health().await.is_ok()));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

impl Default for BackendRegistry {
    fn default() -> Self {
        Self::new()
    }
}
