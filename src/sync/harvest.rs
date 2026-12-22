//! Bidirectional harvest command: inspect local drift, guard against secret leaks,
//! and emit a clean overlay manifest capturing non-secret local edits.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::adapter::PlannedFile;
use crate::lint::secrets::scan_text_for_secrets;
use crate::sync::diff::render_unified_diff;
use crate::sync::merge3::{merge_json_str, merge_lines, merge_toml_str};
use crate::sync::rollback::{generation_dir, list_generations, load_manifest};
use crate::sync::staging::atomic_write;
use crate::sync::state::{FileSyncState, StateDb, classify_four_state, read_live_file};
use crate::{Error, Result, sha256_hex};

/// Serializable dotfile entry emitted in a harvested overlay manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct HarvestOverlayDotfile {
    target: String,
    op: String,
    content: String,
}

/// Serializable overlay manifest emitted by `harvest --write-overlay`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct HarvestOverlayManifest {
    schema_version: u32,
    id: String,
    extends: Vec<String>,
    dotfiles: BTreeMap<String, HarvestOverlayDotfile>,
}

/// Conflict-resolution strategy when harvesting a file in `ThreeWayConflict`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum HarvestStrategy {
    /// Perform a 3-way merge between base, upstream, and local.
    #[default]
    Merge,
    /// Prefer local edits when conflicts occur.
    Ours,
    /// Prefer upstream target when conflicts occur.
    Theirs,
}

/// One harvested file entry in a [`HarvestReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarvestEntry {
    pub path: PathBuf,
    pub state: FileSyncState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflict_paths: Vec<String>,
    pub conflict_count: usize,
    pub harvested: bool,
}

/// Result returned by `run_harvest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarvestReport {
    pub target_node: String,
    pub dry_run: bool,
    pub strategy: HarvestStrategy,
    pub overlay_path: Option<PathBuf>,
    pub entries: Vec<HarvestEntry>,
}

/// Load the best available base content for `path` from the latest generation backup manifest.
fn load_base_backup(state_dir: &Path, path: &Path) -> Option<String> {
    let gens = list_generations(state_dir).ok()?;
    for summary in gens {
        let Ok(manifest) = load_manifest(state_dir, &summary.generation_id) else {
            continue;
        };
        if let Some(entry) = manifest.entries.iter().find(|e| e.path == path)
            && let Some(blob_rel) = &entry.backup_blob
        {
            let blob_path = generation_dir(state_dir, &summary.generation_id).join(blob_rel);
            if let Ok(bytes) = fs::read(&blob_path) {
                return Some(String::from_utf8_lossy(&bytes).into_owned());
            }
        }
    }
    None
}

/// Derive a stable dotfile overlay key name from a file path.
fn overlay_key_for_path(target_dir: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(target_dir).unwrap_or(path);
    rel.to_string_lossy()
        .replace(['/', '\\', '.', ' '], "_")
        .trim_matches('_')
        .to_owned()
}

/// Run the bidirectional `harvest` planner.
///
/// Inspects live files on disk against `state.json` and the latest compiled `planned` targets:
/// - Classifies each file using the four-state engine.
/// - Refuses to harvest any line/value matching literal secret patterns (exit code `5`).
/// - Applies `strategy` (`merge`, `ours`, `theirs`) for `ThreeWayConflict` files.
/// - When `write_overlay` is `Some(path)`, writes a clean TOML/YAML/JSON overlay manifest
///   capturing the harvested non-secret changes.
pub fn run_harvest(
    target_node: &str,
    planned: &[PlannedFile],
    target_dir: &Path,
    state_dir: &Path,
    strategy: HarvestStrategy,
    write_overlay: Option<&Path>,
) -> Result<HarvestReport> {
    let state = StateDb::load(state_dir)?;
    let mut entries = Vec::new();
    let mut overlay_dotfiles: BTreeMap<String, HarvestOverlayDotfile> = BTreeMap::new();

    for file in planned {
        let target_hash = sha256_hex(&file.content);
        let live = read_live_file(&file.path)?;
        let live_bytes = live.as_ref().map(|(b, _)| b.as_slice());
        let live_hash = live.as_ref().map(|(_, h)| h.as_str());
        let last_hash = state
            .get(&file.path)
            .map(|entry| entry.last_applied_sha256.as_str());

        let file_state = classify_four_state(&target_hash, live_hash, last_hash);
        if !file_state.is_drift_or_conflict() {
            continue;
        }

        let Some(live_raw) = live_bytes else {
            entries.push(HarvestEntry {
                path: file.path.clone(),
                state: file_state,
                diff: None,
                conflict_paths: Vec::new(),
                conflict_count: 0,
                harvested: false,
            });
            continue;
        };

        let local_text = String::from_utf8_lossy(live_raw).into_owned();
        let upstream_text = String::from_utf8_lossy(&file.content).into_owned();

        // Fail-closed secret guard on harvested local edits (exit code 5).
        let secret_diags = scan_text_for_secrets(&local_text, &file.path.display().to_string());
        if let Some(diag) = secret_diags.first() {
            return Err(Error::PolicyViolation(format!(
                "refusing to harvest secret-bearing edit at {}: {}",
                file.path.display(),
                diag.message
            )));
        }

        let base_text = load_base_backup(state_dir, &file.path).unwrap_or_default();
        let (harvested_text, conflict_paths, conflict_count) = match (file_state, strategy) {
            (FileSyncState::ThreeWayConflict, HarvestStrategy::Theirs) => {
                (upstream_text.clone(), Vec::new(), 0)
            }
            (FileSyncState::ThreeWayConflict, HarvestStrategy::Merge) => {
                let ext = file
                    .path
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or_default();
                if ext.eq_ignore_ascii_case("json") {
                    match merge_json_str(&base_text, &upstream_text, &local_text) {
                        Ok(outcome) => {
                            let count = outcome.conflict_paths.len();
                            (outcome.merged, outcome.conflict_paths, count)
                        }
                        Err(_) => {
                            let outcome = merge_lines(&base_text, &upstream_text, &local_text);
                            let count = outcome.conflict_count();
                            (outcome.text().to_owned(), Vec::new(), count)
                        }
                    }
                } else if ext.eq_ignore_ascii_case("toml") {
                    match merge_toml_str(&base_text, &upstream_text, &local_text) {
                        Ok(outcome) => {
                            let count = outcome.conflict_paths.len();
                            (outcome.merged, outcome.conflict_paths, count)
                        }
                        Err(_) => {
                            let outcome = merge_lines(&base_text, &upstream_text, &local_text);
                            let count = outcome.conflict_count();
                            (outcome.text().to_owned(), Vec::new(), count)
                        }
                    }
                } else {
                    let outcome = merge_lines(&base_text, &upstream_text, &local_text);
                    let count = outcome.conflict_count();
                    (outcome.text().to_owned(), Vec::new(), count)
                }
            }
            (FileSyncState::LocalDrift | FileSyncState::ThreeWayConflict, _) => {
                (local_text.clone(), Vec::new(), 0)
            }
            _ => continue,
        };

        let diff_text =
            render_unified_diff(&file.path, Some(&file.content), harvested_text.as_bytes())?;

        let key = overlay_key_for_path(target_dir, &file.path);
        let rel_target = file
            .path
            .strip_prefix(target_dir)
            .unwrap_or(&file.path)
            .to_string_lossy()
            .into_owned();
        overlay_dotfiles.insert(
            key,
            HarvestOverlayDotfile {
                target: rel_target,
                op: "replace".to_owned(),
                content: harvested_text,
            },
        );

        entries.push(HarvestEntry {
            path: file.path.clone(),
            state: file_state,
            diff: diff_text,
            conflict_paths,
            conflict_count,
            harvested: true,
        });
    }

    let overlay_path = if let Some(path) = write_overlay {
        let node = HarvestOverlayManifest {
            schema_version: 1,
            id: format!("overlay/harvested-{target_node}"),
            extends: vec![target_node.to_owned()],
            dotfiles: overlay_dotfiles,
        };
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("toml")
            .to_ascii_lowercase();
        let rendered = match ext.as_str() {
            "json" => serde_json::to_string_pretty(&node)?,
            "yaml" | "yml" => serde_yaml_ng::to_string(&node).map_err(|err| {
                Error::PolicyViolation(format!("failed to render YAML overlay: {err}"))
            })?,
            _ => toml::to_string_pretty(&node).map_err(|err| {
                Error::PolicyViolation(format!("failed to render TOML overlay: {err}"))
            })?,
        };
        atomic_write(path, rendered.as_bytes(), None)?;
        Some(path.to_path_buf())
    } else {
        None
    };

    Ok(HarvestReport {
        target_node: target_node.to_owned(),
        dry_run: write_overlay.is_none(),
        strategy,
        overlay_path,
        entries,
    })
}
