//! Pluggable configuration store backends and multi-layer [`StoreOrchestrator`].
//!
//! Stores materialize remote or local manifest trees into a local directory so they can be
//! layered directly into [`crate::engine::Resolver::resolve_dirs`].

pub mod git;
pub mod local;
pub mod orchestrator;
pub mod s3;

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::frontend::TrustZone;
use crate::secrets::trust::validate_no_symlink_escape;
use crate::{Error, Result};

pub use git::{
    DEFAULT_GIT_TIMEOUT_SECS, GitAuthor, GitRepoStore, GitStoreConfig, sanitize_url_userinfo,
};
pub use local::LocalFsStore;
pub use orchestrator::{StoreEntryConfig, StoreOrchestrator, StoreStackConfig};
pub use s3::{DEFAULT_S3_CONNECT_TIMEOUT_SECS, DEFAULT_S3_TIMEOUT_SECS, S3Store, S3StoreConfig};

/// Backend kind implemented by a [`ConfigStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreKind {
    /// Local filesystem directory.
    LocalFs,
    /// Git repository backed by a local clone cache.
    Git,
    /// S3-compatible HTTP object store backed by a local cache.
    S3,
}

/// Summary returned after pushing changes from a [`ConfigStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreSyncResult {
    /// Logical store identifier.
    pub store_id: String,
    /// Store backend kind.
    pub kind: StoreKind,
    /// Whether any changes were committed or uploaded.
    pub changed: bool,
    /// Number of files synced in this push operation.
    pub files_synced: usize,
    /// Optional backend revision identifier (for example, a Git commit SHA).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    /// Human-readable summary of the sync outcome.
    pub summary: String,
}

/// Object-safe synchronous interface for a pluggable configuration store backend.
pub trait ConfigStore: Send + Sync {
    /// Unique identifier for this store layer.
    fn id(&self) -> &str;

    /// Backend kind for this store.
    fn kind(&self) -> StoreKind;

    /// Whether writes and pushes to this store are disallowed.
    fn read_only(&self) -> bool;

    /// Trust zone classification for manifests loaded from this store.
    fn trust_zone(&self) -> TrustZone;

    /// Materialize or refresh the store's local directory and return its path.
    fn pull(&self) -> Result<PathBuf>;

    /// Write `content` to `rel_path` inside the store's materialized directory.
    ///
    /// Implementations must reject writes when [`Self::read_only`] is `true` and reject
    /// absolute paths or `..` parent-directory traversal.
    fn write_file(&self, rel_path: &Path, content: &[u8]) -> Result<()>;

    /// Commit/push or upload staged changes with the supplied commit/sync `message`.
    fn push(&self, message: &str) -> Result<StoreSyncResult>;
}

/// Path segments that are always forbidden inside configuration stores to prevent Git metadata
/// or config tampering.
const FORBIDDEN_STORE_SEGMENTS: &[&str] = &[".git", ".gitmodules", ".gitconfig"];

/// Validate that `rel_path` is a non-empty relative path with no `..` traversal components,
/// NUL bytes, or forbidden Git metadata segments (`.git`, `.gitmodules`, `.gitconfig`).
pub fn validate_store_rel_path(rel_path: &Path) -> Result<()> {
    if rel_path.as_os_str().is_empty() {
        return Err(Error::Store("store relative path must not be empty".into()));
    }
    if rel_path.to_string_lossy().contains('\0') {
        return Err(Error::Store(
            "store relative path must not contain NUL bytes".into(),
        ));
    }
    if rel_path.is_absolute() {
        return Err(Error::Store(format!(
            "store path '{}' must be relative",
            rel_path.display()
        )));
    }

    let mut has_normal = false;
    for component in rel_path.components() {
        match component {
            Component::Normal(seg) => {
                let seg_str = seg.to_string_lossy();
                if FORBIDDEN_STORE_SEGMENTS
                    .iter()
                    .any(|forbidden| seg_str.eq_ignore_ascii_case(forbidden))
                {
                    return Err(Error::Store(format!(
                        "store path '{}' references forbidden git metadata segment '{seg_str}'",
                        rel_path.display()
                    )));
                }
                has_normal = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(Error::Store(format!(
                    "store path '{}' must not traverse parent directories ('..')",
                    rel_path.display()
                )));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(Error::Store(format!(
                    "store path '{}' must be relative",
                    rel_path.display()
                )));
            }
        }
    }

    if !has_normal {
        return Err(Error::Store(format!(
            "store path '{}' must name a file within the store root",
            rel_path.display()
        )));
    }

    Ok(())
}

/// Validate `rel_path` and ensure it resolves inside `root` without symlink escape.
pub(crate) fn resolve_within_root(root: &Path, rel_path: &Path) -> Result<PathBuf> {
    validate_store_rel_path(rel_path)?;
    validate_no_symlink_escape(root, rel_path).map_err(|err| match err {
        Error::TrustBoundary(msg) => Error::Store(msg),
        other => other,
    })
}

/// Normalize a safe relative path into POSIX `/`-separated object key notation.
pub(crate) fn rel_path_to_posix(rel_path: &Path) -> Result<String> {
    validate_store_rel_path(rel_path)?;
    let mut parts = Vec::new();
    for component in rel_path.components() {
        if let Component::Normal(seg) = component {
            let s = seg.to_str().ok_or_else(|| {
                Error::Store(format!(
                    "store path '{}' contains non-UTF-8 segment",
                    rel_path.display()
                ))
            })?;
            parts.push(s);
        }
    }
    Ok(parts.join("/"))
}

/// Ensure a store is writable before mutating it.
pub(crate) fn ensure_writable(store: &dyn ConfigStore) -> Result<()> {
    if store.read_only() {
        return Err(Error::Store(format!(
            "store '{}' is read-only and rejects writes",
            store.id()
        )));
    }
    Ok(())
}
