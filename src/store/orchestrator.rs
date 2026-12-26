//! Declarative store stack configuration and [`StoreOrchestrator`].

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::frontend::TrustZone;
use crate::lint::LintSeverity;
use crate::lint::secrets::scan_text_for_secrets;
use crate::{Error, Result};

use super::git::{DEFAULT_GIT_TIMEOUT_SECS, GitAuthor, GitRepoStore, GitStoreConfig};
use super::local::LocalFsStore;
use super::s3::{DEFAULT_S3_CONNECT_TIMEOUT_SECS, DEFAULT_S3_TIMEOUT_SECS, S3Store, S3StoreConfig};
use super::{ConfigStore, StoreSyncResult, ensure_writable, validate_store_rel_path};

/// Declarative ordered stack of configuration stores (base stores first, overlays after).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreStackConfig {
    /// Ordered store definitions.
    #[serde(default)]
    pub stores: Vec<StoreEntryConfig>,
}

impl StoreStackConfig {
    /// Parse a [`StoreStackConfig`] from TOML text.
    pub fn from_toml_str(input: &str) -> Result<Self> {
        toml::from_str(input).map_err(|err| Error::Store(format!("invalid stores TOML: {err}")))
    }

    /// Parse a [`StoreStackConfig`] from YAML text.
    pub fn from_yaml_str(input: &str) -> Result<Self> {
        serde_yaml_ng::from_str(input)
            .map_err(|err| Error::Store(format!("invalid stores YAML: {err}")))
    }

    /// Parse a [`StoreStackConfig`] from JSON text.
    pub fn from_json_str(input: &str) -> Result<Self> {
        serde_json::from_str(input)
            .map_err(|err| Error::Store(format!("invalid stores JSON: {err}")))
    }

    /// Load a [`StoreStackConfig`] from a `.toml`, `.yaml`, `.yml`, or `.json` file.
    pub fn from_file(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path).map_err(|source| Error::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        match ext.as_str() {
            "toml" => Self::from_toml_str(&content),
            "yaml" | "yml" => Self::from_yaml_str(&content),
            "json" => Self::from_json_str(&content),
            other => Err(Error::Store(format!(
                "unsupported stores config extension '.{other}' for {}",
                path.display()
            ))),
        }
    }
}

/// Tagged configuration entry for a single [`ConfigStore`] backend.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StoreEntryConfig {
    /// Local filesystem store.
    LocalFs {
        id: String,
        path: PathBuf,
        #[serde(default)]
        read_only: bool,
        #[serde(default = "default_local_trust_zone")]
        trust_zone: TrustZone,
    },
    /// Git repository store.
    Git {
        id: String,
        remote: String,
        #[serde(default = "default_git_branch")]
        branch: String,
        cache_dir: PathBuf,
        #[serde(default)]
        read_only: bool,
        #[serde(default = "default_git_trust_zone")]
        trust_zone: TrustZone,
        #[serde(default = "default_true")]
        shallow: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        author: Option<GitAuthor>,
        #[serde(default = "default_git_timeout_secs")]
        timeout_secs: u64,
    },
    /// S3-compatible object store.
    S3 {
        id: String,
        endpoint: String,
        bucket: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
        #[serde(default = "default_s3_region")]
        region: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        access_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret_key: Option<String>,
        cache_dir: PathBuf,
        #[serde(default)]
        read_only: bool,
        #[serde(default = "default_s3_trust_zone")]
        trust_zone: TrustZone,
        #[serde(default = "default_s3_connect_timeout_secs")]
        connect_timeout_secs: u64,
        #[serde(default = "default_s3_timeout_secs")]
        timeout_secs: u64,
    },
}

const fn default_local_trust_zone() -> TrustZone {
    TrustZone::HostTrusted
}

const fn default_git_trust_zone() -> TrustZone {
    TrustZone::RepoTracked
}

const fn default_s3_trust_zone() -> TrustZone {
    TrustZone::PodWritable
}

fn default_git_branch() -> String {
    "main".to_owned()
}

fn default_s3_region() -> String {
    "us-east-1".to_owned()
}

const fn default_true() -> bool {
    true
}

const fn default_git_timeout_secs() -> u64 {
    DEFAULT_GIT_TIMEOUT_SECS
}

const fn default_s3_connect_timeout_secs() -> u64 {
    DEFAULT_S3_CONNECT_TIMEOUT_SECS
}

const fn default_s3_timeout_secs() -> u64 {
    DEFAULT_S3_TIMEOUT_SECS
}

impl StoreEntryConfig {
    /// Instantiate the configured [`ConfigStore`] backend.
    #[must_use]
    pub fn build(self) -> Box<dyn ConfigStore> {
        match self {
            Self::LocalFs {
                id,
                path,
                read_only,
                trust_zone,
            } => Box::new(LocalFsStore::new(id, path, read_only, trust_zone)),
            Self::Git {
                id,
                remote,
                branch,
                cache_dir,
                read_only,
                trust_zone,
                shallow,
                author,
                timeout_secs,
            } => Box::new(GitRepoStore::new(GitStoreConfig {
                id,
                remote,
                branch,
                cache_dir,
                read_only,
                trust_zone,
                shallow,
                author,
                timeout_secs,
            })),
            Self::S3 {
                id,
                endpoint,
                bucket,
                prefix,
                region,
                access_key,
                secret_key,
                cache_dir,
                read_only,
                trust_zone,
                connect_timeout_secs,
                timeout_secs,
            } => Box::new(S3Store::new(S3StoreConfig {
                id,
                endpoint,
                bucket,
                prefix,
                region,
                access_key,
                secret_key,
                cache_dir,
                read_only,
                trust_zone,
                connect_timeout_secs,
                timeout_secs,
            })),
        }
    }
}

/// Coordinates an ordered stack of [`ConfigStore`] layers (base first, overlays after).
pub struct StoreOrchestrator {
    stores: Vec<Box<dyn ConfigStore>>,
}

impl std::fmt::Debug for StoreOrchestrator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ids: Vec<&str> = self.stores.iter().map(|s| s.id()).collect();
        f.debug_struct("StoreOrchestrator")
            .field("stores", &ids)
            .finish()
    }
}

impl StoreOrchestrator {
    /// Create a [`StoreOrchestrator`] from an ordered list of store backends.
    #[must_use]
    pub fn new(stores: Vec<Box<dyn ConfigStore>>) -> Self {
        Self { stores }
    }

    /// Build a [`StoreOrchestrator`] from a parsed [`StoreStackConfig`].
    pub fn from_config(config: StoreStackConfig) -> Result<Self> {
        let mut seen = std::collections::BTreeSet::new();
        let mut built = Vec::with_capacity(config.stores.len());
        for entry in config.stores {
            let store = entry.build();
            if store.id().trim().is_empty() {
                return Err(Error::Store("store id must not be empty".into()));
            }
            if !seen.insert(store.id().to_owned()) {
                return Err(Error::Store(format!("duplicate store id '{}'", store.id())));
            }
            built.push(store);
        }
        Ok(Self { stores: built })
    }

    /// Load a [`StoreStackConfig`] file and construct a [`StoreOrchestrator`].
    pub fn from_config_file(path: &Path) -> Result<Self> {
        let config = StoreStackConfig::from_file(path)?;
        Self::from_config(config)
    }

    /// Return the ordered slice of configured stores.
    #[must_use]
    pub fn stores(&self) -> &[Box<dyn ConfigStore>] {
        &self.stores
    }

    /// Pull every store in order, returning `[base_dir, overlay_1, ...]` ready for
    /// [`crate::engine::Resolver::resolve_dirs`].
    pub fn pull_all(&self) -> Result<Vec<PathBuf>> {
        let mut dirs = Vec::with_capacity(self.stores.len());
        for store in &self.stores {
            dirs.push(store.pull()?);
        }
        Ok(dirs)
    }

    /// Write `content` to `rel_path` in the named writable store layer.
    ///
    /// Rejects unknown store IDs, read-only stores, unsafe paths, and literal secret leaks.
    pub fn write_to_layer(&self, store_id: &str, rel_path: &Path, content: &[u8]) -> Result<()> {
        let store = self
            .stores
            .iter()
            .find(|s| s.id() == store_id)
            .ok_or_else(|| Error::Store(format!("unknown store layer '{store_id}'")))?;

        ensure_writable(store.as_ref())?;
        validate_store_rel_path(rel_path)?;

        let text = String::from_utf8_lossy(content);
        let target = format!("{store_id}:{}", rel_path.display());
        let diagnostics = scan_text_for_secrets(&text, &target);
        if let Some(first_error) = diagnostics
            .into_iter()
            .find(|d| d.severity == LintSeverity::Error)
        {
            return Err(Error::LintFailure(first_error.message));
        }

        store.write_file(rel_path, content)
    }

    /// Push all writable stores with pending changes.
    pub fn sync_all(&self, message: &str) -> Result<Vec<StoreSyncResult>> {
        let mut results = Vec::new();
        for store in &self.stores {
            if store.read_only() {
                continue;
            }
            results.push(store.push(message)?);
        }
        Ok(results)
    }
}
