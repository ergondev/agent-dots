//! Generation manifests, transaction log, and rollback executor.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::sync::staging::{atomic_write, read_file_mode};
use crate::sync::state::{ManagedFileState, StateDb};
use crate::{Error, Result, sha256_hex};

/// Schema version for generation rollback manifests.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Subdirectory inside `<state_dir>` storing generation backups and manifests.
pub const GENERATIONS_DIR: &str = "generations";

/// Subdirectory inside a generation storing content-addressed backup blobs.
pub const BACKUPS_DIR: &str = "backups";

/// Manifest filename inside each generation directory.
pub const MANIFEST_FILE_NAME: &str = "manifest.json";

/// Append-only transaction log filename inside `<state_dir>`.
pub const TRANSACTIONS_FILE_NAME: &str = "transactions.jsonl";

/// Action recorded for a single file inside a generation manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestAction {
    Created,
    Updated,
    Deleted,
}

/// One entry inside a generation's `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub path: PathBuf,
    pub action: ManifestAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_mode: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_mode: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_blob: Option<String>,
}

/// Rollback manifest stored at `<state_dir>/generations/<generation_id>/manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationManifest {
    pub schema_version: u32,
    pub generation_id: String,
    pub created_at: String,
    pub target_node: String,
    pub entries: Vec<ManifestEntry>,
}

/// Summary record appended to `<state_dir>/transactions.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionRecord {
    pub timestamp: String,
    pub kind: String,
    pub generation_id: String,
    pub target_node: String,
    pub files_touched: usize,
}

/// Result returned after listing recorded generations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationSummary {
    pub generation_id: String,
    pub created_at: String,
    pub target_node: String,
    pub entry_count: usize,
}

/// Result returned after executing a rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackReport {
    pub generation_id: String,
    pub dry_run: bool,
    pub restored: Vec<PathBuf>,
    pub removed: Vec<PathBuf>,
}

/// Generate a monotonic, sortable generation ID (`<unix-millis>-<short-hex>`).
#[must_use]
pub fn new_generation_id(seed: &str) -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let digest = sha256_hex(format!("{millis}:{seed}").as_bytes());
    let short = digest.get(..6).unwrap_or("000000");
    format!("{millis}-{short}")
}

/// Return a simple RFC-3339-like UTC timestamp string using epoch seconds.
#[must_use]
pub fn now_timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format!("{secs}")
}

/// Return the path to a generation directory.
#[must_use]
pub fn generation_dir(state_dir: &Path, generation_id: &str) -> PathBuf {
    state_dir.join(GENERATIONS_DIR).join(generation_id)
}

/// Store a pre-apply backup blob inside `generations/<id>/backups/<sha256>`.
pub fn save_backup_blob(
    state_dir: &Path,
    generation_id: &str,
    sha256: &str,
    bytes: &[u8],
    is_secret: bool,
) -> Result<String> {
    let backups_dir = generation_dir(state_dir, generation_id).join(BACKUPS_DIR);
    fs::create_dir_all(&backups_dir).map_err(|source| Error::Io {
        path: backups_dir.clone(),
        source,
    })?;
    let blob_path = backups_dir.join(sha256);
    let mode = if is_secret { Some(0o600) } else { None };
    atomic_write(&blob_path, bytes, mode)?;
    Ok(format!("{BACKUPS_DIR}/{sha256}"))
}

/// Write a generation's `manifest.json` atomically.
pub fn write_manifest(state_dir: &Path, manifest: &GenerationManifest) -> Result<PathBuf> {
    let dir = generation_dir(state_dir, &manifest.generation_id);
    fs::create_dir_all(&dir).map_err(|source| Error::Io {
        path: dir.clone(),
        source,
    })?;
    let dest = dir.join(MANIFEST_FILE_NAME);
    let mut rendered = serde_json::to_vec_pretty(manifest)?;
    rendered.push(b'\n');
    atomic_write(&dest, &rendered, None)?;
    Ok(dest)
}

/// Load a generation's `manifest.json`.
pub fn load_manifest(state_dir: &Path, generation_id: &str) -> Result<GenerationManifest> {
    let path = generation_dir(state_dir, generation_id).join(MANIFEST_FILE_NAME);
    let bytes = fs::read(&path).map_err(|source| Error::Io { path, source })?;
    let manifest: GenerationManifest = serde_json::from_slice(&bytes)?;
    Ok(manifest)
}

/// Append a [`TransactionRecord`] line to `<state_dir>/transactions.jsonl`.
pub fn append_transaction(state_dir: &Path, record: &TransactionRecord) -> Result<()> {
    fs::create_dir_all(state_dir).map_err(|source| Error::Io {
        path: state_dir.to_path_buf(),
        source,
    })?;
    let log_path = state_dir.join(TRANSACTIONS_FILE_NAME);
    let mut line = serde_json::to_string(record)?;
    line.push('\n');

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|source| Error::Io {
            path: log_path.clone(),
            source,
        })?;
    file.write_all(line.as_bytes())
        .map_err(|source| Error::Io {
            path: log_path,
            source,
        })?;
    Ok(())
}

/// List all recorded generations in descending order (newest first).
pub fn list_generations(state_dir: &Path) -> Result<Vec<GenerationSummary>> {
    let gen_root = state_dir.join(GENERATIONS_DIR);
    if !gen_root.exists() {
        return Ok(Vec::new());
    }
    let mut summaries = Vec::new();
    let entries = fs::read_dir(&gen_root).map_err(|source| Error::Io {
        path: gen_root.clone(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| Error::Io {
            path: gen_root.clone(),
            source,
        })?;
        let manifest_path = entry.path().join(MANIFEST_FILE_NAME);
        if !manifest_path.exists() {
            continue;
        }
        let bytes = fs::read(&manifest_path).map_err(|source| Error::Io {
            path: manifest_path,
            source,
        })?;
        let manifest: GenerationManifest = serde_json::from_slice(&bytes)?;
        summaries.push(GenerationSummary {
            generation_id: manifest.generation_id,
            created_at: manifest.created_at,
            target_node: manifest.target_node,
            entry_count: manifest.entries.len(),
        });
    }
    summaries.sort_by(|a, b| b.generation_id.cmp(&a.generation_id));
    Ok(summaries)
}

/// Execute rollback for `generation_id` (or the latest recorded generation when `None`).
pub fn execute_rollback(
    state_dir: &Path,
    generation_id: Option<&str>,
    dry_run: bool,
    force: bool,
) -> Result<RollbackReport> {
    let mut state = StateDb::load(state_dir)?;
    let target_gen = match generation_id {
        Some(id) => id.to_owned(),
        None => {
            if let Some(latest) = state.latest_generation.clone() {
                latest
            } else {
                let gens = list_generations(state_dir)?;
                gens.first()
                    .map(|g| g.generation_id.clone())
                    .ok_or_else(|| {
                        Error::DriftOrConflict("no generations available to roll back".into())
                    })?
            }
        }
    };

    let manifest = load_manifest(state_dir, &target_gen)?;
    let gen_root = generation_dir(state_dir, &target_gen);

    let mut restored = Vec::new();
    let mut removed = Vec::new();

    for entry in &manifest.entries {
        match entry.action {
            ManifestAction::Updated | ManifestAction::Deleted => {
                let Some(blob_rel) = &entry.backup_blob else {
                    return Err(Error::DriftOrConflict(format!(
                        "generation '{target_gen}' is missing backup blob for {}",
                        entry.path.display()
                    )));
                };
                let blob_path = gen_root.join(blob_rel);
                let backup_bytes = fs::read(&blob_path).map_err(|source| Error::Io {
                    path: blob_path,
                    source,
                })?;

                if !dry_run {
                    atomic_write(&entry.path, &backup_bytes, entry.before_mode)?;
                    let restored_hash = entry
                        .before_sha256
                        .clone()
                        .unwrap_or_else(|| sha256_hex(&backup_bytes));
                    state.record(
                        &entry.path,
                        ManagedFileState {
                            last_applied_sha256: restored_hash,
                            mode: entry.before_mode.or_else(|| read_file_mode(&entry.path)),
                            contains_secrets: entry.before_mode == Some(0o600),
                            generation_id: Some(format!("rollback:{target_gen}")),
                        },
                    );
                }
                restored.push(entry.path.clone());
            }
            ManifestAction::Created => {
                if entry.path.exists() {
                    if !force && let Some(expected_hash) = &entry.after_sha256 {
                        let current_bytes = fs::read(&entry.path).map_err(|source| Error::Io {
                            path: entry.path.clone(),
                            source,
                        })?;
                        let current_hash = sha256_hex(&current_bytes);
                        if &current_hash != expected_hash {
                            return Err(Error::DriftOrConflict(format!(
                                "refusing to remove modified file {} (pass --force to override)",
                                entry.path.display()
                            )));
                        }
                    }
                    if !dry_run {
                        fs::remove_file(&entry.path).map_err(|source| Error::Io {
                            path: entry.path.clone(),
                            source,
                        })?;
                    }
                }
                if !dry_run {
                    state.remove(&entry.path);
                }
                removed.push(entry.path.clone());
            }
        }
    }

    if !dry_run {
        let remaining = list_generations(state_dir)?;
        state.latest_generation = remaining
            .iter()
            .find(|g| g.generation_id != target_gen)
            .map(|g| g.generation_id.clone());
        state.save(state_dir)?;
        append_transaction(
            state_dir,
            &TransactionRecord {
                timestamp: now_timestamp(),
                kind: "rollback".to_owned(),
                generation_id: target_gen.clone(),
                target_node: manifest.target_node,
                files_touched: restored.len() + removed.len(),
            },
        )?;
    }

    Ok(RollbackReport {
        generation_id: target_gen,
        dry_run,
        restored,
        removed,
    })
}
