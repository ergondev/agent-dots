//! Four-state sync engine, atomic staging, unified diff, apply, and rollback.

pub mod diff;
pub mod encrypted;
pub mod export;
pub mod harvest;
pub mod merge3;
pub mod rollback;
pub mod staging;
pub mod state;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::adapter::{
    AdapterRegistry, PlannedFile, TargetScope, extract_planned_mode, project_bundles,
    project_dotfiles, scope_target_path,
};
use crate::frontend::{ScalarValue, TrustZone};
use crate::ir::ResolvedConfig;
use crate::lint::LintRunner;
use crate::secrets::trust::{
    requires_secret_mode, validate_no_symlink_escape, validate_overlay_boundary,
};
use crate::secrets::{ResolverRegistry, resolve_for_apply};
use crate::{Error, Result, sha256_hex};

pub use diff::{REDACTED_SECRET_DIFF_SUMMARY, render_unified_diff};
pub use encrypted::{
    CasConflict, CasConflictReason, CasSyncStore, ENCRYPTED_SYNC_SCHEMA_VERSION,
    EncryptedSyncEnvelope, HTTP_STATUS_CONFLICT, LocalCasSyncStore, RebaseMergeResult,
    RebaseSyncOutcome, SYNC_KEY_BYTES, SYNC_NONCE_BYTES, SealParams, SyncHead, SyncKey,
    SyncKeyring, open_envelope, rebase_json_payload, rebase_lines_payload, seal_envelope,
    seal_envelope_with_nonce, sync_with_rebase, validate_namespace,
};
pub use export::{
    ExportOptions, ExportReport, ExportedFileEntry, compute_manifest_sha256, run_export,
};
pub use harvest::{HarvestEntry, HarvestReport, HarvestStrategy, run_harvest};
pub use merge3::{
    MergeOutcome, StructuredMergeOutcome, merge_json_str, merge_json_values, merge_lines,
    merge_toml_str, merge_toml_values,
};
pub use rollback::{
    GenerationManifest, GenerationSummary, MANIFEST_SCHEMA_VERSION, ManifestAction, ManifestEntry,
    RollbackReport, TransactionRecord, append_transaction, execute_rollback, list_generations,
    load_manifest, new_generation_id, save_backup_blob, write_manifest,
};
pub use staging::{atomic_write, read_file_mode};
pub use state::{FileSyncState, ManagedFileState, StateDb, classify_four_state, read_live_file};

/// Per-file diff entry produced during Phase 1 (`diff`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffEntry {
    pub path: PathBuf,
    pub state: FileSyncState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<String>,
}

/// Aggregated result of a `diff` operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffReport {
    pub target_node: String,
    pub has_changes: bool,
    pub has_drift: bool,
    pub entries: Vec<DiffEntry>,
}

/// Aggregated result of an `apply` operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyReport {
    pub target_node: String,
    pub generation_id: Option<String>,
    pub dry_run: bool,
    pub created: Vec<PathBuf>,
    pub updated: Vec<PathBuf>,
    pub unchanged: Vec<PathBuf>,
}

/// Project `ir` through the selected harness adapter (or all default adapters) into target paths
/// rooted at `target_dir` using [`TargetScope::Project`].
pub fn collect_planned_files(
    ir: &ResolvedConfig,
    target_dir: &Path,
    harness: Option<&str>,
) -> Result<Vec<PlannedFile>> {
    collect_planned_files_with_scope(ir, target_dir, harness, TargetScope::Project)
}

/// Project `ir` through the selected harness adapter (or all default adapters) into target paths
/// rooted at `target_dir` using the given [`TargetScope`].
pub fn collect_planned_files_with_scope(
    ir: &ResolvedConfig,
    target_dir: &Path,
    harness: Option<&str>,
    scope: TargetScope,
) -> Result<Vec<PlannedFile>> {
    let registry = AdapterRegistry::with_defaults();
    let names: Vec<&str> = match harness {
        Some(name) => vec![name],
        None => registry.names(),
    };

    let mut existing_files = BTreeMap::new();
    let mut all_planned = Vec::new();

    for name in names {
        let Some(adapter) = registry.get(name) else {
            return Err(Error::PolicyViolation(format!(
                "unknown harness adapter '{name}'"
            )));
        };
        let planned = adapter
            .project(ir, &existing_files)
            .map_err(|err| Error::PolicyViolation(err.to_string()))?;

        for mut file in planned {
            let scoped_rel = scope_target_path(name, &file.path, scope);
            let full_path = if scoped_rel.is_absolute() {
                scoped_rel.clone()
            } else {
                target_dir.join(&scoped_rel)
            };
            if let Ok(Some((bytes, _))) = read_live_file(&full_path) {
                existing_files.insert(file.path.clone(), bytes);
            }
            file.path = full_path;
            all_planned.push(file);
        }

        all_planned.extend(project_bundles(ir, name, target_dir, scope)?);
    }

    all_planned.extend(project_dotfiles(ir, target_dir)?);

    Ok(all_planned)
}

/// Collect disallowed private URL patterns from resolved settings and explicit CLI flags.
#[must_use]
pub fn collect_private_url_patterns(ir: &ResolvedConfig, extra: &[String]) -> Vec<String> {
    let mut patterns: Vec<String> = extra
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if let Some(ScalarValue::String(raw)) = ir.settings.get("disallowed_private_urls") {
        for part in raw.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() && !patterns.iter().any(|p| p == trimmed) {
                patterns.push(trimmed.to_owned());
            }
        }
    }
    patterns
}

/// Run Phase-1 `diff`: lint, classify all planned files against live disk and `state.json`,
/// and emit secret-redacted unified diffs.
pub fn run_diff(
    ir: &ResolvedConfig,
    planned: &[PlannedFile],
    state_dir: &Path,
    config_dir: Option<&Path>,
) -> Result<DiffReport> {
    run_diff_with_patterns(ir, planned, state_dir, config_dir, &[])
}

/// Run Phase-1 `diff` with additional disallowed private URL patterns for public nodes.
pub fn run_diff_with_patterns(
    ir: &ResolvedConfig,
    planned: &[PlannedFile],
    state_dir: &Path,
    config_dir: Option<&Path>,
    private_url_patterns: &[String],
) -> Result<DiffReport> {
    let mut lint_runner = LintRunner::new()
        .with_disallowed_private_urls(collect_private_url_patterns(ir, private_url_patterns));
    if let Some(dir) = config_dir {
        lint_runner = lint_runner.with_base_dir(dir);
    }
    lint_runner.enforce(ir)?;

    let state = StateDb::load(state_dir)?;
    let mut entries = Vec::new();
    let mut has_changes = false;
    let mut has_drift = false;

    for file in planned {
        let target_hash = sha256_hex(&file.content);
        let live = read_live_file(&file.path)?;
        let live_bytes = live.as_ref().map(|(b, _)| b.as_slice());
        let live_hash = live.as_ref().map(|(_, h)| h.as_str());
        let last_entry = state.get(&file.path);
        let last_hash = last_entry.map(|entry| entry.last_applied_sha256.as_str());
        let state_has_secrets = last_entry.is_some_and(|entry| entry.contains_secrets);

        let file_state = classify_four_state(&target_hash, live_hash, last_hash);
        if file_state.has_pending_change() {
            has_changes = true;
        }
        if file_state.is_drift_or_conflict() {
            has_drift = true;
        }

        let diff_text = if file_state == FileSyncState::Clean {
            None
        } else if state_has_secrets && live_bytes.is_some() {
            Some(format!(
                "--- a/{}\n+++ b/{}\n{REDACTED_SECRET_DIFF_SUMMARY}\n",
                file.path.display(),
                file.path.display()
            ))
        } else {
            render_unified_diff(&file.path, live_bytes, &file.content)?
        };

        entries.push(DiffEntry {
            path: file.path.clone(),
            state: file_state,
            diff: diff_text,
        });
    }

    Ok(DiffReport {
        target_node: ir.target_node.clone(),
        has_changes,
        has_drift,
        entries,
    })
}

/// Prepared file ready for atomic commit during Phase 2 (`apply`).
struct StagedWrite {
    path: PathBuf,
    bytes: Vec<u8>,
    after_sha256: String,
    mode: Option<u32>,
    contains_secrets: bool,
    live_before: Option<(Vec<u8>, String, Option<u32>)>,
}

/// Run transactional Phase-2 `apply`:
/// 1. Run built-in lint gate (`LintRunner::enforce`, exit 5 on failure).
/// 2. Validate trust boundaries (`validate_no_symlink_escape`, `validate_overlay_boundary`).
/// 3. Resolve `secret://` references and enforce `0600` mode on secret-bearing files.
/// 4. Detect external drift and refuse to clobber unless `force == true` (exit 3).
/// 5. Snapshot previous live files to `generations/<id>/backups/` and write `manifest.json`.
/// 6. Atomically stage and rename each file via `NamedTempFile`.
/// 7. Update `state.json` atomically and append a record to `transactions.jsonl`.
#[allow(clippy::too_many_arguments)]
pub fn run_apply(
    ir: &ResolvedConfig,
    planned: &[PlannedFile],
    target_dir: &Path,
    state_dir: &Path,
    config_dir: Option<&Path>,
    secret_registry: &ResolverRegistry,
    dry_run: bool,
    force: bool,
) -> Result<ApplyReport> {
    run_apply_with_patterns(
        ir,
        planned,
        target_dir,
        state_dir,
        config_dir,
        secret_registry,
        dry_run,
        force,
        &[],
    )
}

/// Run transactional Phase-2 `apply` with additional disallowed private URL patterns.
#[allow(clippy::too_many_arguments)]
pub fn run_apply_with_patterns(
    ir: &ResolvedConfig,
    planned: &[PlannedFile],
    target_dir: &Path,
    state_dir: &Path,
    config_dir: Option<&Path>,
    secret_registry: &ResolverRegistry,
    dry_run: bool,
    force: bool,
    private_url_patterns: &[String],
) -> Result<ApplyReport> {
    // 1. Built-in lint gate before touching any file.
    let mut lint_runner = LintRunner::new()
        .with_disallowed_private_urls(collect_private_url_patterns(ir, private_url_patterns));
    if let Some(dir) = config_dir {
        lint_runner = lint_runner.with_base_dir(dir);
    }
    lint_runner.enforce(ir)?;

    fs::create_dir_all(target_dir).map_err(|source| Error::Io {
        path: target_dir.to_path_buf(),
        source,
    })?;

    let mut state = StateDb::load(state_dir)?;
    let mut staged = Vec::new();
    let mut unchanged = Vec::new();

    // 2-4. Validate trust boundaries, resolve secrets, and check drift before writing.
    for file in planned {
        let resolved_path = validate_no_symlink_escape(target_dir, &file.path)?;
        let template_text = String::from_utf8_lossy(&file.content);
        let resolved_secret = resolve_for_apply(&template_text, secret_registry)?;
        validate_overlay_boundary(
            resolved_secret.contains_secrets(),
            TrustZone::HostTrusted,
            &resolved_path.display().to_string(),
        )?;

        let bytes = resolved_secret.as_bytes().to_vec();
        let after_sha256 = sha256_hex(&bytes);
        let mode = requires_secret_mode(
            resolved_secret.contains_secrets(),
            extract_planned_mode(file),
        );

        let live = read_live_file(&resolved_path)?;
        let live_hash = live.as_ref().map(|(_, h)| h.as_str());
        let last_hash = state
            .get(&resolved_path)
            .map(|entry| entry.last_applied_sha256.as_str());

        let file_state = classify_four_state(&after_sha256, live_hash, last_hash);
        if file_state.is_drift_or_conflict() && !force {
            return Err(Error::DriftOrConflict(format!(
                "local drift detected at {} (pass --force to overwrite)",
                resolved_path.display()
            )));
        }

        if file_state == FileSyncState::Clean {
            unchanged.push(resolved_path);
            continue;
        }

        if file_state == FileSyncState::Converged {
            if !dry_run {
                state.record(
                    &resolved_path,
                    ManagedFileState {
                        last_applied_sha256: after_sha256,
                        mode: mode.or_else(|| read_file_mode(&resolved_path)),
                        contains_secrets: resolved_secret.contains_secrets(),
                        generation_id: state.latest_generation.clone(),
                    },
                );
            }
            unchanged.push(resolved_path);
            continue;
        }

        let live_before = live.map(|(b, h)| {
            let m = read_file_mode(&resolved_path);
            (b, h, m)
        });

        staged.push(StagedWrite {
            path: resolved_path,
            bytes,
            after_sha256,
            mode,
            contains_secrets: resolved_secret.contains_secrets(),
            live_before,
        });
    }

    if staged.is_empty() {
        if !dry_run {
            state.save(state_dir)?;
        }
        return Ok(ApplyReport {
            target_node: ir.target_node.clone(),
            generation_id: None,
            dry_run,
            created: Vec::new(),
            updated: Vec::new(),
            unchanged,
        });
    }

    let mut created = Vec::new();
    let mut updated = Vec::new();

    if dry_run {
        for item in &staged {
            if item.live_before.is_some() {
                updated.push(item.path.clone());
            } else {
                created.push(item.path.clone());
            }
        }
        return Ok(ApplyReport {
            target_node: ir.target_node.clone(),
            generation_id: None,
            dry_run: true,
            created,
            updated,
            unchanged,
        });
    }

    // 5. Snapshot pre-apply live files and write generation manifest.
    let gen_id = new_generation_id(&ir.target_node);
    let mut manifest_entries = Vec::new();

    for item in &staged {
        if let Some((before_bytes, before_sha256, before_mode)) = &item.live_before {
            let blob = save_backup_blob(
                state_dir,
                &gen_id,
                before_sha256,
                before_bytes,
                item.contains_secrets,
            )?;
            manifest_entries.push(ManifestEntry {
                path: item.path.clone(),
                action: ManifestAction::Updated,
                before_sha256: Some(before_sha256.clone()),
                after_sha256: Some(item.after_sha256.clone()),
                before_mode: *before_mode,
                after_mode: item.mode,
                backup_blob: Some(blob),
            });
        } else {
            manifest_entries.push(ManifestEntry {
                path: item.path.clone(),
                action: ManifestAction::Created,
                before_sha256: None,
                after_sha256: Some(item.after_sha256.clone()),
                before_mode: None,
                after_mode: item.mode,
                backup_blob: None,
            });
        }
    }

    let manifest = GenerationManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        generation_id: gen_id.clone(),
        created_at: rollback::now_timestamp(),
        target_node: ir.target_node.clone(),
        entries: manifest_entries,
    };
    write_manifest(state_dir, &manifest)?;

    // 6. Atomically write each staged file into place.
    for item in &staged {
        atomic_write(&item.path, &item.bytes, item.mode)?;
        if item.live_before.is_some() {
            updated.push(item.path.clone());
        } else {
            created.push(item.path.clone());
        }
        state.record(
            &item.path,
            ManagedFileState {
                last_applied_sha256: item.after_sha256.clone(),
                mode: item.mode.or_else(|| read_file_mode(&item.path)),
                contains_secrets: item.contains_secrets,
                generation_id: Some(gen_id.clone()),
            },
        );
    }

    // 7. Update state.json atomically and append transaction log.
    state.latest_generation = Some(gen_id.clone());
    state.save(state_dir)?;
    append_transaction(
        state_dir,
        &TransactionRecord {
            timestamp: rollback::now_timestamp(),
            kind: "apply".to_owned(),
            generation_id: gen_id.clone(),
            target_node: ir.target_node.clone(),
            files_touched: created.len() + updated.len(),
        },
    )?;

    Ok(ApplyReport {
        target_node: ir.target_node.clone(),
        generation_id: Some(gen_id),
        dry_run: false,
        created,
        updated,
        unchanged,
    })
}
