//! Git repository store backend using the system `git` CLI.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::frontend::TrustZone;
use crate::sync::staging::atomic_write;
use crate::{Error, Result};

use super::{ConfigStore, StoreKind, StoreSyncResult, ensure_writable, resolve_within_root};

/// Commit author identity used when [`GitRepoStore::push`] creates a commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitAuthor {
    /// Author display name (`user.name`).
    pub name: String,
    /// Author email address (`user.email`).
    pub email: String,
}

/// Configuration for [`GitRepoStore`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitStoreConfig {
    /// Unique store identifier.
    pub id: String,
    /// Remote Git URL or local bare repository path.
    pub remote: String,
    /// Branch to track, fetch, and push.
    #[serde(default = "default_branch")]
    pub branch: String,
    /// Local checkout cache directory.
    pub cache_dir: PathBuf,
    /// Whether writes and pushes are disallowed.
    #[serde(default)]
    pub read_only: bool,
    /// Trust zone assigned to manifests in this store.
    #[serde(default = "default_trust_zone")]
    pub trust_zone: TrustZone,
    /// Use `--depth 1` when cloning remote repositories.
    #[serde(default = "default_shallow")]
    pub shallow: bool,
    /// Optional commit author identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<GitAuthor>,
}

fn default_branch() -> String {
    "main".to_owned()
}

const fn default_trust_zone() -> TrustZone {
    TrustZone::RepoTracked
}

const fn default_shallow() -> bool {
    true
}

/// [`ConfigStore`] backed by a Git remote repository and local clone cache.
#[derive(Debug, Clone)]
pub struct GitRepoStore {
    config: GitStoreConfig,
}

impl GitRepoStore {
    /// Create a new [`GitRepoStore`] from `config`.
    #[must_use]
    pub fn new(config: GitStoreConfig) -> Self {
        Self { config }
    }

    /// Return the store configuration.
    #[must_use]
    pub fn config(&self) -> &GitStoreConfig {
        &self.config
    }

    fn run_git(&self, cwd: Option<&Path>, args: &[&str]) -> Result<String> {
        let mut cmd = Command::new("git");
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        cmd.args(args);

        let output = cmd.output().map_err(|source| {
            Error::Store(format!(
                "failed to execute git for store '{}': {source}",
                self.config.id
            ))
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            let detail = if !stderr.is_empty() { stderr } else { stdout };
            return Err(Error::Store(format!(
                "git command failed for store '{}' ({}): {detail}",
                self.config.id,
                args.join(" ")
            )));
        }

        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    fn is_cloned(&self) -> bool {
        self.config.cache_dir.join(".git").exists()
    }
}

impl ConfigStore for GitRepoStore {
    fn id(&self) -> &str {
        &self.config.id
    }

    fn kind(&self) -> StoreKind {
        StoreKind::Git
    }

    fn read_only(&self) -> bool {
        self.config.read_only
    }

    fn trust_zone(&self) -> TrustZone {
        self.config.trust_zone
    }

    fn pull(&self) -> Result<PathBuf> {
        if !self.is_cloned() {
            if let Some(parent) = self.config.cache_dir.parent() {
                fs::create_dir_all(parent).map_err(|source| Error::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }

            let cache_str = self.config.cache_dir.to_str().ok_or_else(|| {
                Error::Store(format!(
                    "cache_dir for store '{}' is not valid UTF-8: {}",
                    self.config.id,
                    self.config.cache_dir.display()
                ))
            })?;

            let mut args = vec![
                "clone",
                "--branch",
                self.config.branch.as_str(),
                "--single-branch",
            ];
            if self.config.shallow && looks_like_remote_url(&self.config.remote) {
                args.push("--depth");
                args.push("1");
            }
            args.push(self.config.remote.as_str());
            args.push(cache_str);

            self.run_git(None, &args)?;
        } else {
            let cache = &self.config.cache_dir;
            self.run_git(
                Some(cache),
                &["fetch", "origin", self.config.branch.as_str()],
            )?;
            self.run_git(Some(cache), &["checkout", self.config.branch.as_str()])?;
            self.run_git(Some(cache), &["merge", "--ff-only", "FETCH_HEAD"])?;
        }

        Ok(self.config.cache_dir.clone())
    }

    fn write_file(&self, rel_path: &Path, content: &[u8]) -> Result<()> {
        ensure_writable(self)?;
        if !self.is_cloned() {
            return Err(Error::Store(format!(
                "git store '{}' is not materialized yet; call pull() before write_file()",
                self.config.id
            )));
        }
        let target = resolve_within_root(&self.config.cache_dir, rel_path)?;
        atomic_write(&target, content, None)
    }

    fn push(&self, message: &str) -> Result<StoreSyncResult> {
        ensure_writable(self)?;
        if !self.is_cloned() {
            return Err(Error::Store(format!(
                "git store '{}' is not materialized yet; call pull() before push()",
                self.config.id
            )));
        }

        let cache = &self.config.cache_dir;
        let status = self.run_git(Some(cache), &["status", "--porcelain"])?;
        if status.trim().is_empty() {
            let revision = self.run_git(Some(cache), &["rev-parse", "HEAD"]).ok();
            return Ok(StoreSyncResult {
                store_id: self.config.id.clone(),
                kind: StoreKind::Git,
                changed: false,
                files_synced: 0,
                revision,
                summary: format!("git store '{}' has no pending changes", self.config.id),
            });
        }

        let files_synced = status.lines().filter(|l| !l.trim().is_empty()).count();
        self.run_git(Some(cache), &["add", "-A"])?;

        let mut commit_args: Vec<String> = Vec::new();
        if let Some(author) = &self.config.author {
            commit_args.push("-c".to_owned());
            commit_args.push(format!("user.name={}", author.name));
            commit_args.push("-c".to_owned());
            commit_args.push(format!("user.email={}", author.email));
        }
        commit_args.push("commit".to_owned());
        commit_args.push("-m".to_owned());
        commit_args.push(message.to_owned());

        let commit_refs: Vec<&str> = commit_args.iter().map(String::as_str).collect();
        self.run_git(Some(cache), &commit_refs)?;

        let revision = self.run_git(Some(cache), &["rev-parse", "HEAD"])?;
        let refspec = format!("HEAD:{}", self.config.branch);
        self.run_git(Some(cache), &["push", "origin", &refspec])?;

        Ok(StoreSyncResult {
            store_id: self.config.id.clone(),
            kind: StoreKind::Git,
            changed: true,
            files_synced,
            revision: Some(revision.clone()),
            summary: format!(
                "committed and pushed {files_synced} file(s) to {}/{} ({revision})",
                self.config.remote, self.config.branch
            ),
        })
    }
}

fn looks_like_remote_url(remote: &str) -> bool {
    remote.starts_with("http://")
        || remote.starts_with("https://")
        || remote.starts_with("ssh://")
        || remote.starts_with("git://")
        || (remote.contains('@') && remote.contains(':'))
}
