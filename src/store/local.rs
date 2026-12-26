//! Local filesystem directory store backend.

use std::path::{Path, PathBuf};

use crate::frontend::TrustZone;
use crate::sync::staging::atomic_write;
use crate::{Error, Result};

use super::{ConfigStore, StoreKind, StoreSyncResult, ensure_writable, resolve_within_root};

/// [`ConfigStore`] backed directly by a local filesystem directory.
#[derive(Debug, Clone)]
pub struct LocalFsStore {
    id: String,
    root: PathBuf,
    read_only: bool,
    trust_zone: TrustZone,
}

impl LocalFsStore {
    /// Create a new [`LocalFsStore`] rooted at `root`.
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        root: impl Into<PathBuf>,
        read_only: bool,
        trust_zone: TrustZone,
    ) -> Self {
        Self {
            id: id.into(),
            root: root.into(),
            read_only,
            trust_zone,
        }
    }

    /// Return the configured root directory path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
}

impl ConfigStore for LocalFsStore {
    fn id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> StoreKind {
        StoreKind::LocalFs
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn trust_zone(&self) -> TrustZone {
        self.trust_zone
    }

    fn pull(&self) -> Result<PathBuf> {
        if !self.root.exists() {
            return Err(Error::Store(format!(
                "local store '{}' root directory does not exist: {}",
                self.id,
                self.root.display()
            )));
        }
        if !self.root.is_dir() {
            return Err(Error::Store(format!(
                "local store '{}' root path is not a directory: {}",
                self.id,
                self.root.display()
            )));
        }
        Ok(self.root.clone())
    }

    fn write_file(&self, rel_path: &Path, content: &[u8]) -> Result<()> {
        ensure_writable(self)?;
        let target = resolve_within_root(&self.root, rel_path)?;
        atomic_write(&target, content, None)
    }

    fn push(&self, _message: &str) -> Result<StoreSyncResult> {
        Ok(StoreSyncResult {
            store_id: self.id.clone(),
            kind: StoreKind::LocalFs,
            changed: false,
            files_synced: 0,
            revision: None,
            summary: format!(
                "local store '{}' is already in place (no push needed)",
                self.id
            ),
        })
    }
}
