//! XDG state store (`state.json`) and four-state classification.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::{Error, Result, sha256_hex};

/// Current schema version for `state.json`.
pub const STATE_SCHEMA_VERSION: u32 = 1;

/// Filename of the four-state hash database inside the state directory.
pub const STATE_FILE_NAME: &str = "state.json";

/// Four-state classification for a single managed target file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileSyncState {
    /// Target, live disk, and last-applied hash all match.
    Clean,
    /// File does not yet exist on disk and has never been applied.
    NewFile,
    /// Target changed upstream and live disk still matches last-applied hash.
    UpstreamUpdate,
    /// Live disk changed externally while target matches last-applied hash.
    LocalDrift,
    /// Both target and live disk changed away from last-applied hash and differ.
    ThreeWayConflict,
    /// Target and live disk match each other, differing only from last-applied hash.
    Converged,
}

impl FileSyncState {
    /// Return `true` when this state represents external local drift or conflict.
    #[must_use]
    pub const fn is_drift_or_conflict(self) -> bool {
        matches!(self, Self::LocalDrift | Self::ThreeWayConflict)
    }

    /// Return `true` when this state requires a change or differs from clean.
    #[must_use]
    pub const fn has_pending_change(self) -> bool {
        !matches!(self, Self::Clean)
    }
}

/// Classify a file from its optional target, live disk, and last-applied SHA-256 digests.
#[must_use]
pub fn classify_four_state(
    target_hash: &str,
    live_hash: Option<&str>,
    last_applied_hash: Option<&str>,
) -> FileSyncState {
    match (live_hash, last_applied_hash) {
        (None, None) => FileSyncState::NewFile,
        (None, Some(_)) => FileSyncState::LocalDrift,
        (Some(live), None) => {
            if live == target_hash {
                FileSyncState::Converged
            } else {
                FileSyncState::LocalDrift
            }
        }
        (Some(live), Some(last)) => {
            if target_hash == live && live == last {
                FileSyncState::Clean
            } else if target_hash != last && live == last {
                FileSyncState::UpstreamUpdate
            } else if target_hash == last && live != last {
                FileSyncState::LocalDrift
            } else if target_hash == live {
                FileSyncState::Converged
            } else {
                FileSyncState::ThreeWayConflict
            }
        }
    }
}

/// Recorded metadata for a single managed file inside `state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedFileState {
    /// SHA-256 hex digest of the last applied bytes (materialised bytes for secret files).
    pub last_applied_sha256: String,
    /// POSIX permission mode applied to the file (if explicitly set or enforced).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
    /// Whether the file contained resolved `secret://` references.
    #[serde(default)]
    pub contains_secrets: bool,
    /// Generation ID that last wrote this entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation_id: Option<String>,
}

/// Persistent four-state hash database stored at `<state_dir>/state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateDb {
    /// Schema version (always `1`).
    pub schema_version: u32,
    /// Latest applied generation ID, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_generation: Option<String>,
    /// Map of canonical target path (stringified) to last-applied state.
    #[serde(default)]
    pub files: BTreeMap<String, ManagedFileState>,
}

impl Default for StateDb {
    fn default() -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            latest_generation: None,
            files: BTreeMap::new(),
        }
    }
}

impl StateDb {
    /// Load `state.json` from `state_dir`, returning an empty [`StateDb`] if absent.
    pub fn load(state_dir: &Path) -> Result<Self> {
        let path = state_dir.join(STATE_FILE_NAME);
        if !path.exists() {
            return Ok(Self::default());
        }
        let bytes = fs::read(&path).map_err(|source| Error::Io {
            path: path.clone(),
            source,
        })?;
        let db: Self = serde_json::from_slice(&bytes)?;
        Ok(db)
    }

    /// Persist `state.json` atomically into `state_dir`.
    pub fn save(&self, state_dir: &Path) -> Result<PathBuf> {
        fs::create_dir_all(state_dir).map_err(|source| Error::Io {
            path: state_dir.to_path_buf(),
            source,
        })?;
        let dest = state_dir.join(STATE_FILE_NAME);
        let mut rendered = serde_json::to_vec_pretty(self)?;
        rendered.push(b'\n');

        let mut tmp = NamedTempFile::new_in(state_dir).map_err(|source| Error::Io {
            path: state_dir.to_path_buf(),
            source,
        })?;
        tmp.write_all(&rendered).map_err(|source| Error::Io {
            path: dest.clone(),
            source,
        })?;
        tmp.as_file().sync_all().map_err(|source| Error::Io {
            path: dest.clone(),
            source,
        })?;
        tmp.persist(&dest).map_err(|err| Error::Io {
            path: dest.clone(),
            source: err.error,
        })?;
        Ok(dest)
    }

    /// Look up the last-applied entry for a target path (normalizing lexical `.` / `..` segments
    /// and checking canonicalized paths so symlinked target dirs and `./file` aliases still match).
    #[must_use]
    pub fn get(&self, path: &Path) -> Option<&ManagedFileState> {
        let raw_key = path.to_string_lossy();
        if let Some(entry) = self.files.get(raw_key.as_ref()) {
            return Some(entry);
        }
        let normalized = normalize_state_path(path);
        let norm_key = normalized.to_string_lossy();
        if let Some(entry) = self.files.get(norm_key.as_ref()) {
            return Some(entry);
        }
        if let Ok(canon) = fs::canonicalize(path) {
            let canon_key = canon.to_string_lossy();
            if let Some(entry) = self.files.get(canon_key.as_ref()) {
                return Some(entry);
            }
            for (stored_key, entry) in &self.files {
                if let Ok(stored_canon) = fs::canonicalize(stored_key)
                    && stored_canon == canon
                {
                    return Some(entry);
                }
            }
        }
        None
    }

    /// Record a managed file's applied state.
    pub fn record(&mut self, path: &Path, entry: ManagedFileState) {
        let normalized = normalize_state_path(path);
        self.files
            .insert(normalized.to_string_lossy().into_owned(), entry);
    }

    /// Remove a managed file entry from the state DB.
    pub fn remove(&mut self, path: &Path) -> Option<ManagedFileState> {
        let normalized = normalize_state_path(path);
        self.files
            .remove(&normalized.to_string_lossy().into_owned())
            .or_else(|| self.files.remove(&path.to_string_lossy().into_owned()))
    }
}

/// Lexically normalize a path by collapsing `.` and resolving `..` segments without requiring the
/// path to exist on disk.
fn normalize_state_path(path: &Path) -> PathBuf {
    use std::path::Component;

    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Read an existing live file's bytes and SHA-256 hash, returning `None` if it does not exist.
pub fn read_live_file(path: &Path) -> Result<Option<(Vec<u8>, String)>> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = fs::read(path).map_err(|source| Error::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let hash = sha256_hex(&bytes);
    Ok(Some((bytes, hash)))
}
