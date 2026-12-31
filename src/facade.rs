//! High-level ergonomic Rust library facade for downstream callers (`ergon-engines`,
//! `ergon-hub`, and embedding CLIs).
//!
//! [`DotsClient`] exposes typed, composable methods over the inheritance resolver, lint gate,
//! four-state sync engine, rollback manager, and credential-free exporter so callers do not need
//! to wire internal modules manually.

use std::path::{Path, PathBuf};

use crate::adapter::TargetScope;
use crate::engine::{EvalContext, Resolver};
use crate::error::{Error, Result};
use crate::ir::ResolvedConfig;
use crate::lint::{LintReport, LintRunner};
use crate::secrets::ResolverRegistry;
use crate::sync::{
    ApplyReport, CasSyncStore, DiffReport, EncryptedSyncEnvelope, ExportOptions, ExportReport,
    RebaseMergeResult, RebaseSyncOutcome, RollbackReport, SealParams, SyncHead, SyncKeyring,
    collect_planned_files_with_scope, collect_private_url_patterns, execute_rollback,
    open_envelope, run_apply_with_patterns, run_diff_with_patterns, run_export, seal_envelope,
    sync_with_rebase,
};

/// Request configuration for [`DotsClient::resolve`] and derived operations.
#[derive(Debug, Clone)]
pub struct ResolveRequest {
    /// Directory containing base manifest nodes.
    pub config_dir: PathBuf,
    /// Additional overlay manifest directories loaded alongside `config_dir`.
    pub overlay_dirs: Vec<PathBuf>,
    /// Target node identifier (for example `"role/task-worker"`).
    pub target_node: String,
    /// Selector evaluation context.
    pub context: EvalContext,
}

impl ResolveRequest {
    /// Build a new [`ResolveRequest`] with the host's default [`EvalContext`].
    #[must_use]
    pub fn new(config_dir: impl Into<PathBuf>, target_node: impl Into<String>) -> Self {
        Self {
            config_dir: config_dir.into(),
            overlay_dirs: Vec::new(),
            target_node: target_node.into(),
            context: EvalContext::from_host(),
        }
    }

    /// Add an overlay manifest directory.
    #[must_use]
    pub fn with_overlay_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.overlay_dirs.push(dir.into());
        self
    }

    /// Replace the selector evaluation context.
    #[must_use]
    pub fn with_context(mut self, context: EvalContext) -> Self {
        self.context = context;
        self
    }
}

/// Options shared across [`DotsClient::diff`] and [`DotsClient::apply`].
#[derive(Debug, Clone, Default)]
pub struct SyncOptions {
    /// Optional single harness adapter filter (for example `Some("claude")`).
    pub harness: Option<String>,
    /// Target layout scope (`project` or `user`).
    pub scope: TargetScope,
    /// Additional disallowed private URL patterns checked on public-tagged nodes.
    pub private_url_patterns: Vec<String>,
    /// Preview changes without writing files or mutating state (`apply` only).
    pub dry_run: bool,
    /// Overwrite local drift without returning exit code `3` (`apply` / `rollback`).
    pub force: bool,
}

/// High-level client facade for `agent-dots`.
#[derive(Debug, Default)]
pub struct DotsClient {
    resolver: Resolver,
}

impl DotsClient {
    /// Create a new [`DotsClient`] with default built-in adapters and resolvers.
    #[must_use]
    pub fn new() -> Self {
        Self {
            resolver: Resolver::new(),
        }
    }

    /// Resolve a target node and all active overlays into a canonical [`ResolvedConfig`].
    pub fn resolve(&self, request: &ResolveRequest) -> Result<ResolvedConfig> {
        let resolved = self.resolver.resolve_dirs(
            &request.config_dir,
            &request.overlay_dirs,
            &request.target_node,
            &request.context,
        )?;
        Ok(resolved)
    }

    /// Run built-in policy lint checks (byte/token caps, permissions, links, secrets) against a
    /// resolved configuration and return the structured [`LintReport`].
    #[must_use]
    pub fn lint(
        &self,
        ir: &ResolvedConfig,
        config_dir: Option<&Path>,
        private_url_patterns: &[String],
    ) -> LintReport {
        let mut runner = LintRunner::new()
            .with_disallowed_private_urls(collect_private_url_patterns(ir, private_url_patterns));
        if let Some(dir) = config_dir {
            runner = runner.with_base_dir(dir);
        }
        runner.run(ir)
    }

    /// Resolve `request`, lint the resulting IR, and compute a four-state [`DiffReport`] against
    /// `target_dir` and `state_dir`.
    pub fn diff(
        &self,
        request: &ResolveRequest,
        target_dir: &Path,
        state_dir: &Path,
        options: &SyncOptions,
    ) -> Result<DiffReport> {
        let resolved = self.resolve(request)?;
        let planned = collect_planned_files_with_scope(
            &resolved,
            target_dir,
            options.harness.as_deref(),
            options.scope,
        )?;
        run_diff_with_patterns(
            &resolved,
            &planned,
            state_dir,
            Some(&request.config_dir),
            &options.private_url_patterns,
        )
    }

    /// Resolve `request`, run lint and trust checks, resolve secrets via `secret_registry`,
    /// atomically stage and write target files, and record a rollback generation manifest.
    pub fn apply(
        &self,
        request: &ResolveRequest,
        target_dir: &Path,
        state_dir: &Path,
        secret_registry: &ResolverRegistry,
        options: &SyncOptions,
    ) -> Result<ApplyReport> {
        let resolved = self.resolve(request)?;
        let planned = collect_planned_files_with_scope(
            &resolved,
            target_dir,
            options.harness.as_deref(),
            options.scope,
        )?;
        run_apply_with_patterns(
            &resolved,
            &planned,
            target_dir,
            state_dir,
            Some(&request.config_dir),
            secret_registry,
            options.dry_run,
            options.force,
            &options.private_url_patterns,
        )
    }

    /// Restore live files from a recorded generation manifest in `state_dir`.
    ///
    /// Pass `generation = None` to roll back the latest recorded generation.
    pub fn rollback(
        &self,
        state_dir: &Path,
        generation: Option<&str>,
        dry_run: bool,
        force: bool,
    ) -> Result<RollbackReport> {
        execute_rollback(state_dir, generation, dry_run, force)
    }

    /// Render a resolved configuration into `options.out_dir` without reading or mutating any
    /// host XDG state directory and without resolving live `secret://` values.
    pub fn export(
        &self,
        request: &ResolveRequest,
        harness: Option<&str>,
        scope: TargetScope,
        options: &ExportOptions,
    ) -> Result<ExportReport> {
        let resolved = self.resolve(request)?;
        let staging_root = tempfile::tempdir().map_err(|source| Error::Io {
            path: options.out_dir.clone(),
            source,
        })?;
        let mut planned =
            collect_planned_files_with_scope(&resolved, staging_root.path(), harness, scope)?;
        let staging_canon = std::fs::canonicalize(staging_root.path())
            .unwrap_or_else(|_| staging_root.path().to_path_buf());
        for file in &mut planned {
            if let Ok(rel) = file.path.strip_prefix(staging_root.path()) {
                file.path = rel.to_path_buf();
            } else if let Ok(rel) = file.path.strip_prefix(&staging_canon) {
                file.path = rel.to_path_buf();
            }
        }

        let mut export_opts = options.clone();
        if export_opts.config_dir.is_none() {
            export_opts.config_dir = Some(request.config_dir.clone());
        }
        run_export(&resolved, &planned, &export_opts)
    }

    /// Seal a plaintext payload into an `encrypted-sync-v1` AEAD envelope binding
    /// `(schema_version, namespace, node_id, epoch, revision, parent_revision, key_id)` as AAD.
    pub fn encrypt_sync_envelope(
        &self,
        keyring: &SyncKeyring,
        params: &SealParams<'_>,
        plaintext: &[u8],
    ) -> Result<EncryptedSyncEnvelope> {
        seal_envelope(keyring, params, plaintext)
    }

    /// Decrypt and verify an `encrypted-sync-v1` AEAD envelope, failing closed on any tamper
    /// or cross-epoch/cross-namespace replay.
    pub fn decrypt_sync_envelope(
        &self,
        keyring: &SyncKeyring,
        envelope: &EncryptedSyncEnvelope,
    ) -> Result<Vec<u8>> {
        open_envelope(keyring, envelope)
    }

    /// Commit an encrypted sync envelope via CAS fencing, returning [`Error::CasConflict`]
    /// (`409 Conflict`) if the caller presents a stale epoch or revision.
    pub fn cas_push_encrypted(
        &self,
        store: &dyn CasSyncStore,
        envelope: &EncryptedSyncEnvelope,
        expected_epoch: u64,
        expected_revision: u64,
    ) -> Result<SyncHead> {
        store.compare_and_swap(envelope, expected_epoch, expected_revision)
    }

    /// Push local state through a CAS sync store with deterministic zero-data-loss
    /// fetch-and-rebase on `409 Conflict`.
    #[allow(clippy::too_many_arguments)]
    pub fn cas_sync_with_rebase(
        &self,
        store: &dyn CasSyncStore,
        keyring: &SyncKeyring,
        namespace: &str,
        node_id: &str,
        base_payload: &[u8],
        local_payload: &[u8],
        expected_epoch: u64,
        expected_revision: u64,
        max_retries: usize,
        merger: impl Fn(&[u8], &[u8], &[u8]) -> Result<RebaseMergeResult>,
    ) -> Result<RebaseSyncOutcome> {
        sync_with_rebase(
            store,
            keyring,
            namespace,
            node_id,
            base_payload,
            local_payload,
            expected_epoch,
            expected_revision,
            max_retries,
            merger,
        )
    }
}
