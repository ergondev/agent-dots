//! Git repository store backend using the system `git` CLI.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::frontend::TrustZone;
use crate::sync::staging::atomic_write;
use crate::{Error, Result};

use super::{ConfigStore, StoreKind, StoreSyncResult, ensure_writable, resolve_within_root};

/// Default maximum runtime for a single `git` subprocess invocation (60 seconds).
pub const DEFAULT_GIT_TIMEOUT_SECS: u64 = 60;

/// Commit author identity used when [`GitRepoStore::push`] creates a commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitAuthor {
    /// Author display name (`user.name`).
    pub name: String,
    /// Author email address (`user.email`).
    pub email: String,
}

/// Configuration for [`GitRepoStore`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    /// Maximum seconds to wait for a single `git` subprocess before terminating it.
    #[serde(default = "default_git_timeout_secs")]
    pub timeout_secs: u64,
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

const fn default_git_timeout_secs() -> u64 {
    DEFAULT_GIT_TIMEOUT_SECS
}

/// Strip `user:pass@` or `token@` userinfo from `http://`, `https://`, `ssh://`, and `git://` URLs
/// embedded anywhere inside `input`.
#[must_use]
pub fn sanitize_url_userinfo(input: &str) -> String {
    const SCHEMES: &[&str] = &["https://", "http://", "ssh://", "git://"];

    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;

    while cursor < input.len() {
        let rest = &input[cursor..];
        let mut next_match: Option<(usize, usize)> = None;
        for scheme in SCHEMES {
            if let Some(pos) = find_ascii_case_insensitive(rest, scheme) {
                match next_match {
                    None => next_match = Some((pos, scheme.len())),
                    Some((best_pos, _)) if pos < best_pos => next_match = Some((pos, scheme.len())),
                    _ => {}
                }
            }
        }

        let Some((rel_pos, scheme_len)) = next_match else {
            out.push_str(rest);
            break;
        };

        let scheme_start = cursor + rel_pos;
        let auth_start = scheme_start + scheme_len;
        out.push_str(&input[cursor..auth_start]);

        let after_scheme = &input[auth_start..];
        let auth_end_rel = after_scheme
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '/' | '?' | '#' | '\'' | '"' | ')' | ']' | '>')
            })
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end_rel];

        if let Some(at_pos) = authority.rfind('@') {
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }

        cursor = auth_start + auth_end_rel;
    }

    out
}

fn find_ascii_case_insensitive(haystack: &str, needle: &str) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return None;
    }
    for i in 0..=(h.len() - n.len()) {
        if h[i..i + n.len()].eq_ignore_ascii_case(n) {
            return Some(i);
        }
    }
    None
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

    /// Override the per-subprocess git timeout in seconds.
    #[must_use]
    pub fn with_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.config.timeout_secs = timeout_secs.max(1);
        self
    }

    fn run_git(&self, cwd: Option<&Path>, args: &[&str]) -> Result<String> {
        let mut cmd = Command::new("git");
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        let timeout_secs = self.config.timeout_secs.max(1);
        let low_speed_time = format!("http.lowSpeedTime={timeout_secs}");
        // Harden every git invocation against malicious repository-local configuration
        // (hooks, fsmonitor, ext:: protocol, askPass, editor, external diff, pager)
        // and bound stalled HTTP remote helpers so grandchildren exit promptly.
        cmd.args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "core.sshCommand=false",
            "-c",
            "core.editor=false",
            "-c",
            "core.pager=cat",
            "-c",
            "core.askPass=false",
            "-c",
            "diff.external=false",
            "-c",
            "http.lowSpeedLimit=1",
            "-c",
            &low_speed_time,
        ]);
        cmd.env("GIT_TERMINAL_PROMPT", "0");
        cmd.args(args);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|source| {
            Error::Store(format!(
                "failed to execute git for store '{}': {source}",
                self.config.id
            ))
        })?;

        const MAX_GIT_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        let stdout_reader = thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(pipe) = stdout_pipe {
                let _ = pipe.take(MAX_GIT_OUTPUT_BYTES).read_to_end(&mut buf);
            }
            buf
        });
        let stderr_reader = thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(pipe) = stderr_pipe {
                let _ = pipe.take(MAX_GIT_OUTPUT_BYTES).read_to_end(&mut buf);
            }
            buf
        });

        let timeout = Duration::from_secs(timeout_secs);
        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        // Do not block joining pipe readers here: a killed `git` process
                        // may have spawned a helper (e.g. `git-remote-http`) that briefly
                        // keeps the pipe open until `http.lowSpeedTime` aborts it.
                        drop(stdout_reader);
                        drop(stderr_reader);
                        return Err(Error::Store(format!(
                            "git command timed out after {}s for store '{}'",
                            timeout.as_secs(),
                            self.config.id
                        )));
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(source) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    drop(stdout_reader);
                    drop(stderr_reader);
                    return Err(Error::Store(format!(
                        "failed to wait on git for store '{}': {source}",
                        self.config.id
                    )));
                }
            }
        };

        let stdout_bytes = stdout_reader.join().unwrap_or_default();
        let stderr_bytes = stderr_reader.join().unwrap_or_default();

        if !status.success() {
            let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();
            let stdout = String::from_utf8_lossy(&stdout_bytes).trim().to_owned();
            let raw_detail = if !stderr.is_empty() { stderr } else { stdout };
            let detail = sanitize_url_userinfo(&raw_detail);
            let sanitized_args = sanitize_url_userinfo(&args.join(" "));
            return Err(Error::Store(format!(
                "git command failed for store '{}' ({sanitized_args}): {detail}",
                self.config.id,
            )));
        }

        Ok(String::from_utf8_lossy(&stdout_bytes).trim().to_owned())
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
                sanitize_url_userinfo(&self.config.remote),
                self.config.branch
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
