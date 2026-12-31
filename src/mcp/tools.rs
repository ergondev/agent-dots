//! MCP tool registry and handlers backed by [`DotsClient`], [`StoreOrchestrator`], and [`LintRunner`].

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::Error;
use crate::adapter::TargetScope;
use crate::engine::EvalContext;
use crate::facade::{DotsClient, ResolveRequest, SyncOptions};
use crate::frontend::TrustZone;
use crate::lint::budget::GEMINI_HARD_CEILING_BYTES;
use crate::lint::secrets::scan_text_for_secrets;
use crate::lint::{LintRunner, LintSeverity};
use crate::mcp::acl::{AclEngine, pattern_matches};
use crate::mcp::auth::{McpPrincipal, McpTrustZone};
use crate::secrets::{
    EnvSecretResolver, ResolverRegistry, SECRET_SCHEME, SecretRef, SecretResolver,
    extract_refs_from_str,
};
use crate::store::{
    ConfigStore, StoreOrchestrator, StoreSyncResult, sanitize_url_userinfo, validate_store_rel_path,
};
use crate::sync::{
    CasSyncStore, EncryptedSyncEnvelope, LocalCasSyncStore, REDACTED_SECRET_DIFF_SUMMARY,
    collect_planned_files_with_scope, validate_namespace,
};

/// Allowed file extensions for `dots_add_memory`.
const MEMORY_ALLOWED_EXTENSIONS: &[&str] = &["md", "markdown"];

/// Allowed file extensions for `dots_update_rule`.
const RULE_ALLOWED_EXTENSIONS: &[&str] = &["md", "markdown", "toml", "yaml", "yml", "json"];

/// JSON Schema descriptor for an MCP tool returned by `tools/list`.
#[derive(Debug, Clone, Serialize)]
pub struct ToolDefinition {
    pub name: &'static str,
    pub description: &'static str,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

/// Static list of all MCP tools exposed by `agent-dots`.
#[must_use]
pub fn tool_definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "dots_list_layers",
            description: "List configured manifest store layers and directories (no secrets).",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "repo": { "type": "string", "description": "Optional repository path scope." }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "dots_explain",
            description: "Resolve a target node and return provenance without resolving secret values.",
            input_schema: json!({
                "type": "object",
                "required": ["node"],
                "properties": {
                    "node": { "type": "string" },
                    "key": { "type": "string" },
                    "show_skipped": { "type": "boolean" },
                    "role": { "type": "string" },
                    "harness": { "type": "string" },
                    "model": { "type": "string" },
                    "env": { "type": "string" },
                    "profile": { "type": "string" },
                    "host": { "type": "string" },
                    "tags": { "type": "array", "items": { "type": "string" } }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "dots_diff",
            description: "Compute a four-state diff for a target node against live disk.",
            input_schema: json!({
                "type": "object",
                "required": ["node"],
                "properties": {
                    "node": { "type": "string" },
                    "harness": { "type": "string" },
                    "scope": { "type": "string", "enum": ["project", "user"] },
                    "role": { "type": "string" },
                    "model": { "type": "string" },
                    "env": { "type": "string" },
                    "profile": { "type": "string" },
                    "host": { "type": "string" },
                    "tags": { "type": "array", "items": { "type": "string" } }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "dots_apply",
            description: "Enforce policy lints and apply a target node to target_dir.",
            input_schema: json!({
                "type": "object",
                "required": ["node"],
                "properties": {
                    "node": { "type": "string" },
                    "harness": { "type": "string" },
                    "scope": { "type": "string", "enum": ["project", "user"] },
                    "dry_run": { "type": "boolean" },
                    "force": { "type": "boolean" },
                    "role": { "type": "string" },
                    "model": { "type": "string" },
                    "env": { "type": "string" },
                    "profile": { "type": "string" },
                    "host": { "type": "string" },
                    "tags": { "type": "array", "items": { "type": "string" } }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "dots_add_memory",
            description: "Write memory content into a writable store layer after lint and trust checks.",
            input_schema: json!({
                "type": "object",
                "required": ["layer", "path", "content"],
                "properties": {
                    "layer": { "type": "string" },
                    "path": { "type": "string" },
                    "content": { "type": "string" },
                    "max_bytes": { "type": "integer", "minimum": 1 }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "dots_update_rule",
            description: "Write or update a rule manifest in a writable store layer after lint and trust checks.",
            input_schema: json!({
                "type": "object",
                "required": ["layer", "path", "content"],
                "properties": {
                    "layer": { "type": "string" },
                    "path": { "type": "string" },
                    "content": { "type": "string" },
                    "max_bytes": { "type": "integer", "minimum": 1 }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "dots_sync_stores",
            description: "Pull and/or push configured store backends via StoreOrchestrator.",
            input_schema: json!({
                "type": "object",
                "properties": {
                    "store": { "type": "string" },
                    "mode": { "type": "string", "enum": ["pull", "push", "both"] },
                    "message": { "type": "string" }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "dots_cas_sync",
            description: "Read, push, or fence encrypted-sync-v1 envelopes using 409 CAS fencing.",
            input_schema: json!({
                "type": "object",
                "required": ["action", "namespace"],
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["head", "fetch", "push", "advance_epoch"]
                    },
                    "namespace": { "type": "string" },
                    "envelope": { "type": "object" },
                    "expected_epoch": { "type": "integer", "minimum": 0 },
                    "expected_revision": { "type": "integer", "minimum": 0 },
                    "holder_node_id": { "type": "string" }
                },
                "additionalProperties": false
            }),
        },
    ]
}

/// Shared backend context passed to MCP tool handlers.
#[derive(Debug)]
pub struct ToolContext {
    pub config_dir: PathBuf,
    pub overlay_dirs: Vec<PathBuf>,
    pub state_dir: PathBuf,
    pub target_dir: PathBuf,
    pub private_url_patterns: Vec<String>,
    /// Allowlist of `secret://...` reference patterns permitted to resolve during `dots_apply`.
    /// Empty by default (deny all secret resolution over MCP).
    pub allowed_secret_refs: Vec<String>,
    /// Server-enforced memory/rule byte cap (default 16,000 bytes). Callers can only tighten it.
    pub max_memory_bytes: usize,
    /// Whether `topics/*` files may use the 23,500-byte extended ceiling.
    pub allow_topic_extended_cap: bool,
    /// Server-level mutex serializing `dots_apply` operations (`state.json` and target writes).
    pub mutation_lock: Mutex<()>,
    /// Per-store mutexes serializing writes and syncs to each store independently so a slow
    /// remote store cannot block unrelated stores.
    pub store_locks: BTreeMap<String, Mutex<()>>,
    pub client: DotsClient,
    pub orchestrator: StoreOrchestrator,
    pub cas_sync_store: LocalCasSyncStore,
}

/// Error raised when extracting tool arguments or evaluating tool preconditions.
#[derive(Debug)]
pub enum ToolError {
    /// Invalid or missing parameters (maps to JSON-RPC `-32602`).
    InvalidParams(String),
    /// Unknown tool name (maps to JSON-RPC `-32601`).
    UnknownTool(String),
    /// Policy/ACL/trust-zone denial (maps to HTTP `403` / JSON-RPC `-32003`).
    Forbidden(String),
    /// Server internal unavailability such as poisoned lock (maps to HTTP `503` / `-32603`).
    Unavailable(String),
    /// Compare-and-swap fencing conflict (maps to HTTP `409 Conflict` / `-32009`).
    Conflict(crate::sync::CasConflict),
    /// Tool execution failure returned as MCP tool error result (`isError: true`).
    Execution(String),
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ScopeParam {
    #[default]
    Project,
    User,
}

impl From<ScopeParam> for TargetScope {
    fn from(value: ScopeParam) -> Self {
        match value {
            ScopeParam::Project => Self::Project,
            ScopeParam::User => Self::User,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListLayersParams {
    #[serde(default)]
    repo: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExplainParams {
    node: String,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    show_skipped: bool,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    harness: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    env: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiffParams {
    node: String,
    #[serde(default)]
    harness: Option<String>,
    #[serde(default)]
    scope: ScopeParam,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    env: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyParams {
    node: String,
    #[serde(default)]
    harness: Option<String>,
    #[serde(default)]
    scope: ScopeParam,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    force: bool,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    env: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LayerWriteParams {
    layer: String,
    path: String,
    content: String,
    #[serde(default)]
    max_bytes: Option<usize>,
}

#[derive(Debug, Clone, Copy, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
enum SyncMode {
    Pull,
    Push,
    #[default]
    Both,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncStoresParams {
    #[serde(default)]
    store: Option<String>,
    #[serde(default)]
    mode: SyncMode,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CasSyncAction {
    Head,
    Fetch,
    Push,
    AdvanceEpoch,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CasSyncParams {
    action: CasSyncAction,
    namespace: String,
    #[serde(default)]
    envelope: Option<EncryptedSyncEnvelope>,
    #[serde(default)]
    expected_epoch: Option<u64>,
    #[serde(default)]
    expected_revision: Option<u64>,
    #[serde(default)]
    holder_node_id: Option<String>,
}

/// Strictly validated tool arguments parsed from JSON-RPC `tools/call`.
#[derive(Debug)]
pub struct ParsedToolCall {
    kind: ParsedToolKind,
    target: String,
    requires_per_item_acl: bool,
}

impl ParsedToolCall {
    /// Canonical ACL target derived from the validated tool arguments.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Return `true` when authorization must be evaluated per store/layer inside the handler
    /// rather than against a single concrete target alone.
    #[must_use]
    pub const fn requires_per_item_acl(&self) -> bool {
        self.requires_per_item_acl
    }
}

#[derive(Debug)]
enum ParsedToolKind {
    ListLayers(ListLayersParams),
    Explain(ExplainParams),
    Diff(DiffParams),
    Apply(ApplyParams),
    AddMemory(LayerWriteParams),
    UpdateRule(LayerWriteParams),
    SyncStores(SyncStoresParams),
    CasSync(CasSyncParams),
}

fn require_non_empty(value: &str, field: &str) -> std::result::Result<String, ToolError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(ToolError::InvalidParams(format!(
            "field '{field}' must not be empty"
        )));
    }
    Ok(trimmed.to_owned())
}

fn deserialize_params<T: for<'de> Deserialize<'de>>(
    args: &Value,
) -> std::result::Result<T, ToolError> {
    serde_json::from_value(args.clone())
        .map_err(|err| ToolError::InvalidParams(format!("invalid tool arguments: {err}")))
}

/// Strictly parse and validate tool arguments using typed `#[serde(deny_unknown_fields)]` structs.
pub fn parse_tool_call(tool: &str, args: &Value) -> std::result::Result<ParsedToolCall, ToolError> {
    match tool {
        "dots_list_layers" => {
            let mut params: ListLayersParams = deserialize_params(args)?;
            let (target, per_item) = match params.repo.take() {
                Some(raw) => {
                    let repo = require_non_empty(&raw, "repo")?;
                    params.repo = Some(repo.clone());
                    (format!("repo:{repo}"), false)
                }
                None => ("layer:*".to_owned(), true),
            };
            Ok(ParsedToolCall {
                kind: ParsedToolKind::ListLayers(params),
                target,
                requires_per_item_acl: per_item,
            })
        }
        "dots_explain" => {
            let mut params: ExplainParams = deserialize_params(args)?;
            params.node = require_non_empty(&params.node, "node")?;
            let target = format!("node:{}", params.node);
            Ok(ParsedToolCall {
                kind: ParsedToolKind::Explain(params),
                target,
                requires_per_item_acl: false,
            })
        }
        "dots_diff" => {
            let mut params: DiffParams = deserialize_params(args)?;
            params.node = require_non_empty(&params.node, "node")?;
            let target = format!("node:{}", params.node);
            Ok(ParsedToolCall {
                kind: ParsedToolKind::Diff(params),
                target,
                requires_per_item_acl: false,
            })
        }
        "dots_apply" => {
            let mut params: ApplyParams = deserialize_params(args)?;
            params.node = require_non_empty(&params.node, "node")?;
            let target = format!("node:{}", params.node);
            Ok(ParsedToolCall {
                kind: ParsedToolKind::Apply(params),
                target,
                requires_per_item_acl: false,
            })
        }
        "dots_add_memory" => {
            let mut params: LayerWriteParams = deserialize_params(args)?;
            params.layer = require_non_empty(&params.layer, "layer")?;
            params.path = require_non_empty(&params.path, "path")?;
            if params.content.trim().is_empty() {
                return Err(ToolError::InvalidParams(
                    "field 'content' must not be empty".into(),
                ));
            }
            if params.max_bytes == Some(0) {
                return Err(ToolError::InvalidParams(
                    "field 'max_bytes' must be >= 1".into(),
                ));
            }
            let target = format!("layer:{}", params.layer);
            Ok(ParsedToolCall {
                kind: ParsedToolKind::AddMemory(params),
                target,
                requires_per_item_acl: false,
            })
        }
        "dots_update_rule" => {
            let mut params: LayerWriteParams = deserialize_params(args)?;
            params.layer = require_non_empty(&params.layer, "layer")?;
            params.path = require_non_empty(&params.path, "path")?;
            if params.content.trim().is_empty() {
                return Err(ToolError::InvalidParams(
                    "field 'content' must not be empty".into(),
                ));
            }
            if params.max_bytes == Some(0) {
                return Err(ToolError::InvalidParams(
                    "field 'max_bytes' must be >= 1".into(),
                ));
            }
            let target = format!("layer:{}", params.layer);
            Ok(ParsedToolCall {
                kind: ParsedToolKind::UpdateRule(params),
                target,
                requires_per_item_acl: false,
            })
        }
        "dots_sync_stores" => {
            let mut params: SyncStoresParams = deserialize_params(args)?;
            let (target, per_item) = match params.store.take() {
                Some(raw) => {
                    let store = require_non_empty(&raw, "store")?;
                    params.store = Some(store.clone());
                    (format!("store:{store}"), false)
                }
                None => ("store:*".to_owned(), true),
            };
            Ok(ParsedToolCall {
                kind: ParsedToolKind::SyncStores(params),
                target,
                requires_per_item_acl: per_item,
            })
        }
        "dots_cas_sync" => {
            let mut params: CasSyncParams = deserialize_params(args)?;
            params.namespace = require_non_empty(&params.namespace, "namespace")?;
            validate_namespace(&params.namespace)
                .map_err(|err| ToolError::InvalidParams(err.to_string()))?;
            match params.action {
                CasSyncAction::Head | CasSyncAction::Fetch => {}
                CasSyncAction::Push => {
                    let Some(env) = params.envelope.as_ref() else {
                        return Err(ToolError::InvalidParams(
                            "action 'push' requires field 'envelope'".into(),
                        ));
                    };
                    if env.namespace != params.namespace {
                        return Err(ToolError::InvalidParams(format!(
                            "envelope namespace '{}' does not match target namespace '{}'",
                            env.namespace, params.namespace
                        )));
                    }
                    if params.expected_epoch.is_none() {
                        return Err(ToolError::InvalidParams(
                            "action 'push' requires field 'expected_epoch'".into(),
                        ));
                    }
                    if params.expected_revision.is_none() {
                        return Err(ToolError::InvalidParams(
                            "action 'push' requires field 'expected_revision'".into(),
                        ));
                    }
                }
                CasSyncAction::AdvanceEpoch => {
                    let raw_holder = params.holder_node_id.as_deref().ok_or_else(|| {
                        ToolError::InvalidParams(
                            "action 'advance_epoch' requires field 'holder_node_id'".into(),
                        )
                    })?;
                    params.holder_node_id = Some(require_non_empty(raw_holder, "holder_node_id")?);
                    if params.expected_epoch.is_none() {
                        return Err(ToolError::InvalidParams(
                            "action 'advance_epoch' requires field 'expected_epoch'".into(),
                        ));
                    }
                }
            }
            let target = format!("namespace:{}", params.namespace);
            Ok(ParsedToolCall {
                kind: ParsedToolKind::CasSync(params),
                target,
                requires_per_item_acl: false,
            })
        }
        other => Err(ToolError::UnknownTool(format!("unknown tool '{other}'"))),
    }
}

/// Derive the canonical ACL target string for a tool invocation after strict parameter validation.
pub fn resolve_tool_target(tool: &str, args: &Value) -> std::result::Result<String, ToolError> {
    parse_tool_call(tool, args).map(|parsed| parsed.target)
}

/// Dispatch an authorized, pre-parsed tool call and return the MCP `tools/call` JSON payload.
pub fn execute_parsed_tool(
    ctx: &ToolContext,
    acl: &AclEngine,
    principal: &McpPrincipal,
    parsed: ParsedToolCall,
) -> std::result::Result<Value, ToolError> {
    let payload = match parsed.kind {
        ParsedToolKind::ListLayers(_params) => handle_list_layers(ctx, acl, principal),
        ParsedToolKind::Explain(params) => handle_explain(ctx, params)?,
        ParsedToolKind::Diff(params) => handle_diff(ctx, params)?,
        ParsedToolKind::Apply(params) => handle_apply(ctx, principal, params)?,
        ParsedToolKind::AddMemory(params) => {
            handle_layer_write(ctx, principal, params, "memory", MEMORY_ALLOWED_EXTENSIONS)?
        }
        ParsedToolKind::UpdateRule(params) => {
            handle_layer_write(ctx, principal, params, "rule", RULE_ALLOWED_EXTENSIONS)?
        }
        ParsedToolKind::SyncStores(params) => handle_sync_stores(ctx, acl, principal, params)?,
        ParsedToolKind::CasSync(params) => handle_cas_sync(ctx, params)?,
    };

    let text = serde_json::to_string_pretty(&payload)
        .map_err(|err| ToolError::Execution(format!("failed to serialize tool result: {err}")))?;

    Ok(json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "structuredContent": payload,
        "isError": false
    }))
}

/// Parse and dispatch an authorized tool call and return the MCP `tools/call` JSON payload.
pub fn call_tool(
    ctx: &ToolContext,
    acl: &AclEngine,
    principal: &McpPrincipal,
    tool: &str,
    args: &Value,
) -> std::result::Result<Value, ToolError> {
    let parsed = parse_tool_call(tool, args)?;
    execute_parsed_tool(ctx, acl, principal, parsed)
}

#[derive(Debug, Serialize)]
struct LayerSummary<'a> {
    id: &'a str,
    kind: crate::store::StoreKind,
    read_only: bool,
    trust_zone: TrustZone,
}

fn handle_list_layers(ctx: &ToolContext, acl: &AclEngine, principal: &McpPrincipal) -> Value {
    let stores: Vec<LayerSummary<'_>> = ctx
        .orchestrator
        .stores()
        .iter()
        .filter(|s| {
            let layer_target = format!("layer:{}", s.id());
            let store_target = format!("store:{}", s.id());
            acl.authorize(principal, "dots_list_layers", &layer_target)
                .allowed
                || acl
                    .authorize(principal, "dots_list_layers", &store_target)
                    .allowed
        })
        .map(|s| LayerSummary {
            id: s.id(),
            kind: s.kind(),
            read_only: s.read_only(),
            trust_zone: s.trust_zone(),
        })
        .collect();

    let can_view_host_dirs = acl
        .authorize(principal, "dots_list_layers", "layer:*")
        .allowed;
    if can_view_host_dirs {
        json!({
            "config_dir": ctx.config_dir,
            "overlay_dirs": ctx.overlay_dirs,
            "stores": stores,
        })
    } else {
        json!({
            "config_dir": Value::Null,
            "overlay_dirs": [],
            "stores": stores,
        })
    }
}

fn handle_explain(
    ctx: &ToolContext,
    params: ExplainParams,
) -> std::result::Result<Value, ToolError> {
    let eval_ctx = build_eval_context(
        params.role,
        params.harness,
        params.model,
        params.env,
        params.profile,
        params.host,
        params.tags,
    );
    let key = params
        .key
        .map(|k| k.trim().to_owned())
        .filter(|k| !k.is_empty());
    let request = ResolveRequest {
        config_dir: ctx.config_dir.clone(),
        overlay_dirs: ctx.overlay_dirs.clone(),
        target_node: params.node,
        context: eval_ctx,
    };

    let resolved = ctx.client.resolve(&request).map_err(map_error)?;
    let provenance = resolved
        .provenance
        .filtered(key.as_deref(), params.show_skipped);
    Ok(json!({
        "target_node": resolved.target_node,
        "trust_zone": resolved.trust_zone,
        "eval_context": resolved.eval_context,
        "key_filter": key,
        "provenance": provenance,
        "settings_keys": resolved.settings.keys().collect::<Vec<_>>(),
        "mcp_server_names": resolved.mcp_servers.keys().collect::<Vec<_>>(),
        "dotfile_names": resolved.dotfiles.keys().collect::<Vec<_>>(),
        "instruction_count": resolved.instructions.len(),
    }))
}

fn handle_diff(ctx: &ToolContext, params: DiffParams) -> std::result::Result<Value, ToolError> {
    let scope = TargetScope::from(params.scope);
    let harness = params
        .harness
        .clone()
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty());
    let eval_ctx = build_eval_context(
        params.role,
        params.harness,
        params.model,
        params.env,
        params.profile,
        params.host,
        params.tags,
    );
    let request = ResolveRequest {
        config_dir: ctx.config_dir.clone(),
        overlay_dirs: ctx.overlay_dirs.clone(),
        target_node: params.node,
        context: eval_ctx,
    };
    let options = SyncOptions {
        harness: harness.clone(),
        scope,
        private_url_patterns: ctx.private_url_patterns.clone(),
        dry_run: true,
        force: false,
    };

    // Identify planned files referencing secrets so MCP diffs never expose live file content
    // or plaintext diff hunks for secret-bearing targets.
    let resolved = ctx.client.resolve(&request).map_err(map_error)?;
    let planned =
        collect_planned_files_with_scope(&resolved, &ctx.target_dir, harness.as_deref(), scope)
            .map_err(map_error)?;
    let secret_paths: std::collections::BTreeSet<PathBuf> = planned
        .iter()
        .filter(|f| {
            std::str::from_utf8(&f.content)
                .map(|s| s.contains(SECRET_SCHEME))
                .unwrap_or_else(|_| {
                    f.content
                        .windows(SECRET_SCHEME.len())
                        .any(|w| w == SECRET_SCHEME.as_bytes())
                })
        })
        .map(|f| f.path.clone())
        .collect();

    let mut report = ctx
        .client
        .diff(&request, &ctx.target_dir, &ctx.state_dir, &options)
        .map_err(map_error)?;

    // Never return live disk lines over MCP (prevents leaking unmanaged secrets, aliased
    // targets, symlinked target_dir secrets, or arbitrary files under target_dir).
    for entry in &mut report.entries {
        if entry.diff.is_some() {
            let is_secret_target = secret_paths.contains(&entry.path)
                || entry.diff.as_deref().is_some_and(|d| {
                    d.contains(SECRET_SCHEME)
                        || d.contains("<redacted:secret://")
                        || d.contains(REDACTED_SECRET_DIFF_SUMMARY)
                });
            if is_secret_target {
                entry.diff = Some(REDACTED_SECRET_DIFF_SUMMARY.to_owned());
            } else {
                entry.diff = Some(format!(
                    "[redacted: MCP diff omits live file content; state={:?}]",
                    entry.state
                ));
            }
        }
    }

    serde_json::to_value(&report)
        .map_err(|err| ToolError::Execution(format!("failed to encode diff report: {err}")))
}

struct AllowlistedEnvSecretResolver {
    allowed_patterns: Vec<String>,
    inner: EnvSecretResolver,
}

impl SecretResolver for AllowlistedEnvSecretResolver {
    fn backend(&self) -> &'static str {
        "env"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> crate::Result<String> {
        let raw = secret_ref.as_str();
        if !self
            .allowed_patterns
            .iter()
            .any(|pat| pattern_matches(pat, raw))
        {
            return Err(Error::SecretResolution(format!(
                "secret reference {} is not allowlisted for MCP resolution",
                secret_ref.redacted_placeholder()
            )));
        }
        self.inner.resolve(secret_ref)
    }
}

fn handle_apply(
    ctx: &ToolContext,
    principal: &McpPrincipal,
    params: ApplyParams,
) -> std::result::Result<Value, ToolError> {
    let _mutation_guard = ctx
        .mutation_lock
        .lock()
        .map_err(|_| ToolError::Unavailable("server mutation lock poisoned".into()))?;

    let scope = TargetScope::from(params.scope);
    let harness = params
        .harness
        .clone()
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty());
    let eval_ctx = build_eval_context(
        params.role,
        params.harness,
        params.model,
        params.env,
        params.profile,
        params.host,
        params.tags,
    );
    let request = ResolveRequest {
        config_dir: ctx.config_dir.clone(),
        overlay_dirs: ctx.overlay_dirs.clone(),
        target_node: params.node,
        context: eval_ctx,
    };

    let resolved = ctx.client.resolve(&request).map_err(map_error)?;

    if principal.trust_zone == McpTrustZone::ExternalAgent
        && resolved.trust_zone == TrustZone::RepoTracked
        && !params.dry_run
    {
        return Err(ToolError::Forbidden(
            "external_agent callers may not apply changes to repo_tracked nodes".into(),
        ));
    }

    // Explicitly enforce the full lint gate before any write.
    let runner = LintRunner::new()
        .with_base_dir(&ctx.config_dir)
        .with_disallowed_private_urls(ctx.private_url_patterns.clone());
    runner.enforce(&resolved).map_err(map_error)?;

    // H1: Enforce explicit server-configured secret reference allowlist before resolving any
    // `secret://` references over MCP (default empty = deny all).
    let planned =
        collect_planned_files_with_scope(&resolved, &ctx.target_dir, harness.as_deref(), scope)
            .map_err(map_error)?;
    for file in &planned {
        let text = String::from_utf8_lossy(&file.content);
        let refs = extract_refs_from_str(&text).map_err(map_error)?;
        for secret_ref in refs {
            let allowed = ctx
                .allowed_secret_refs
                .iter()
                .any(|pat| pattern_matches(pat, secret_ref.as_str()));
            if !allowed {
                return Err(ToolError::Forbidden(format!(
                    "secret reference {} is not permitted by allowed_secret_refs",
                    secret_ref.redacted_placeholder()
                )));
            }
        }
    }

    let options = SyncOptions {
        harness,
        scope,
        private_url_patterns: ctx.private_url_patterns.clone(),
        dry_run: params.dry_run,
        force: params.force,
    };
    let mut secret_registry = ResolverRegistry::new();
    if !ctx.allowed_secret_refs.is_empty() {
        secret_registry.register(Box::new(AllowlistedEnvSecretResolver {
            allowed_patterns: ctx.allowed_secret_refs.clone(),
            inner: EnvSecretResolver::new(),
        }));
    }

    let report = ctx
        .client
        .apply(
            &request,
            &ctx.target_dir,
            &ctx.state_dir,
            &secret_registry,
            &options,
        )
        .map_err(map_error)?;
    serde_json::to_value(&report)
        .map_err(|err| ToolError::Execution(format!("failed to encode apply report: {err}")))
}

fn find_store<'a>(
    ctx: &'a ToolContext,
    id: &str,
) -> std::result::Result<&'a dyn ConfigStore, ToolError> {
    ctx.orchestrator
        .stores()
        .iter()
        .find(|s| s.id() == id)
        .map(std::convert::AsRef::as_ref)
        .ok_or_else(|| ToolError::Execution(format!("unknown store layer '{id}'")))
}

fn validate_mcp_layer_write_path(
    rel_path: &Path,
    allowed_extensions: &[&str],
    kind: &str,
) -> std::result::Result<(), ToolError> {
    validate_store_rel_path(rel_path).map_err(|err| ToolError::Forbidden(err.to_string()))?;

    for comp in rel_path.components() {
        if let Component::Normal(seg) = comp {
            let seg_str = seg.to_string_lossy();
            if seg_str.starts_with('.') {
                return Err(ToolError::Forbidden(format!(
                    "writing to hidden or VCS path segment '{seg_str}' is forbidden over MCP"
                )));
            }
        }
    }

    let ext = rel_path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let Some(ext_str) = ext else {
        return Err(ToolError::Forbidden(format!(
            "{kind} write path '{}' must have an allowed file extension ({})",
            rel_path.display(),
            allowed_extensions.join(", ")
        )));
    };
    if !allowed_extensions.contains(&ext_str.as_str()) {
        return Err(ToolError::Forbidden(format!(
            "extension '.{ext_str}' is not allowed for {kind} writes (allowed: {})",
            allowed_extensions.join(", ")
        )));
    }
    Ok(())
}

fn is_topic_rel_path(rel_path: &Path) -> bool {
    let mut parts = rel_path.components().filter_map(|c| match c {
        Component::Normal(s) => s.to_str(),
        _ => None,
    });
    match (parts.next(), parts.next()) {
        (Some(first), Some(_)) if first.eq_ignore_ascii_case("topics") => true,
        (Some(first), Some(second))
            if first.eq_ignore_ascii_case("memory") && second.eq_ignore_ascii_case("topics") =>
        {
            true
        }
        _ => false,
    }
}

fn handle_layer_write(
    ctx: &ToolContext,
    principal: &McpPrincipal,
    params: LayerWriteParams,
    kind: &str,
    allowed_extensions: &[&str],
) -> std::result::Result<Value, ToolError> {
    let rel_path = Path::new(&params.path);
    validate_mcp_layer_write_path(rel_path, allowed_extensions, kind)?;

    let store = find_store(ctx, &params.layer)?;
    let _store_guard = lock_store(ctx, store.id())?;

    // Trust-zone guard: never allow external_agent callers to mutate public/repo_tracked stores.
    if principal.trust_zone == McpTrustZone::ExternalAgent
        && store.trust_zone() == TrustZone::RepoTracked
    {
        return Err(ToolError::Forbidden(format!(
            "external_agent callers cannot write to repo_tracked layer '{}'",
            params.layer
        )));
    }

    // L4: Server-enforced policy byte cap. Callers may only tighten max_bytes, never raise it
    // above the server policy limit.
    let server_cap = if ctx.allow_topic_extended_cap && is_topic_rel_path(rel_path) {
        GEMINI_HARD_CEILING_BYTES
    } else {
        ctx.max_memory_bytes
    };
    let effective_cap = match params.max_bytes {
        Some(requested) => requested.min(server_cap),
        None => server_cap,
    };
    if params.content.len() > effective_cap {
        return Err(ToolError::Execution(format!(
            "lint gate failed: {kind} content is {} bytes, exceeding cap of {effective_cap} bytes",
            params.content.len()
        )));
    }

    // Secret leak guard.
    let target = format!("{}:{}", params.layer, params.path);
    let diagnostics = scan_text_for_secrets(&params.content, &target);
    if let Some(first_err) = diagnostics
        .into_iter()
        .find(|d| d.severity == LintSeverity::Error)
    {
        return Err(ToolError::Execution(format!(
            "lint gate failed: {}",
            first_err.message
        )));
    }

    // Private URL guard on repo_tracked layers.
    if store.trust_zone() == TrustZone::RepoTracked {
        for pattern in &ctx.private_url_patterns {
            if !pattern.is_empty() && params.content.contains(pattern.as_str()) {
                return Err(ToolError::Execution(format!(
                    "lint gate failed: disallowed private URL pattern '{pattern}' in repo_tracked layer '{}'",
                    params.layer
                )));
            }
        }
    }

    ctx.orchestrator
        .write_to_layer(&params.layer, rel_path, params.content.as_bytes())
        .map_err(map_error)?;

    Ok(json!({
        "layer": params.layer,
        "path": params.path,
        "bytes_written": params.content.len(),
        "kind": kind,
        "trust_zone": store.trust_zone(),
    }))
}

fn lock_store<'a>(
    ctx: &'a ToolContext,
    store_id: &str,
) -> std::result::Result<std::sync::MutexGuard<'a, ()>, ToolError> {
    let lock = ctx.store_locks.get(store_id).unwrap_or(&ctx.mutation_lock);
    lock.lock()
        .map_err(|_| ToolError::Unavailable("server store lock poisoned".into()))
}

fn handle_sync_stores(
    ctx: &ToolContext,
    acl: &AclEngine,
    principal: &McpPrincipal,
    params: SyncStoresParams,
) -> std::result::Result<Value, ToolError> {
    let message = params
        .message
        .map(|m| m.trim().to_owned())
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| "mcp: sync stores".to_owned());

    let wants_pull = matches!(params.mode, SyncMode::Pull | SyncMode::Both);
    let wants_push = matches!(params.mode, SyncMode::Push | SyncMode::Both);

    let mut pulled = Vec::new();
    let mut pushed: Vec<StoreSyncResult> = Vec::new();

    if let Some(store_id) = params.store {
        let store = find_store(ctx, &store_id)?;
        if wants_push
            && principal.trust_zone == McpTrustZone::ExternalAgent
            && store.trust_zone() == TrustZone::RepoTracked
        {
            return Err(ToolError::Forbidden(format!(
                "external_agent callers cannot push to repo_tracked store '{store_id}'"
            )));
        }
        let _store_guard = lock_store(ctx, store.id())?;
        if wants_pull {
            let path = store.pull().map_err(map_error)?;
            pulled.push(json!({ "store_id": store.id(), "path": path }));
        }
        if wants_push && !store.read_only() {
            pushed.push(store.push(&message).map_err(map_error)?);
        }
    } else {
        // H2: Authorize EVERY configured store individually against the 7-layer ACL and
        // trust-zone policy BEFORE executing any pull or push side effect.
        let stores = ctx.orchestrator.stores();
        if stores.is_empty() {
            let wildcard_decision = acl.authorize(principal, "dots_sync_stores", "store:*");
            if !wildcard_decision.allowed {
                return Err(ToolError::Forbidden(format!(
                    "access denied ({})",
                    wildcard_decision.reason
                )));
            }
        } else {
            for store in stores {
                let target = format!("store:{}", store.id());
                let decision = acl.authorize(principal, "dots_sync_stores", &target);
                if !decision.allowed {
                    return Err(ToolError::Forbidden(format!(
                        "access denied for store '{}' ({})",
                        store.id(),
                        decision.reason
                    )));
                }
                if wants_push
                    && !store.read_only()
                    && principal.trust_zone == McpTrustZone::ExternalAgent
                    && store.trust_zone() == TrustZone::RepoTracked
                {
                    return Err(ToolError::Forbidden(format!(
                        "external_agent callers cannot push to repo_tracked store '{}'",
                        store.id()
                    )));
                }
            }
        }

        // Acquire per-store locks in deterministic sorted key order (no deadlock possible).
        let mut _guards = Vec::with_capacity(ctx.store_locks.len());
        for lock in ctx.store_locks.values() {
            _guards.push(
                lock.lock()
                    .map_err(|_| ToolError::Unavailable("server store lock poisoned".into()))?,
            );
        }

        if wants_pull {
            let dirs = ctx.orchestrator.pull_all().map_err(map_error)?;
            for (store, dir) in ctx.orchestrator.stores().iter().zip(dirs) {
                pulled.push(json!({ "store_id": store.id(), "path": dir }));
            }
        }
        if wants_push {
            pushed = ctx.orchestrator.sync_all(&message).map_err(map_error)?;
        }
    }

    Ok(json!({
        "pulled": pulled,
        "pushed": pushed,
    }))
}

fn handle_cas_sync(
    ctx: &ToolContext,
    params: CasSyncParams,
) -> std::result::Result<Value, ToolError> {
    match params.action {
        CasSyncAction::Head => {
            let head = ctx
                .cas_sync_store
                .head(&params.namespace)
                .map_err(map_error)?;
            Ok(json!({
                "namespace": params.namespace,
                "head": head,
            }))
        }
        CasSyncAction::Fetch => {
            let head = ctx
                .cas_sync_store
                .head(&params.namespace)
                .map_err(map_error)?;
            let envelope = ctx
                .cas_sync_store
                .fetch_envelope(&params.namespace)
                .map_err(map_error)?;
            Ok(json!({
                "namespace": params.namespace,
                "head": head,
                "envelope": envelope,
            }))
        }
        CasSyncAction::Push => {
            let envelope = params
                .envelope
                .ok_or_else(|| ToolError::InvalidParams("missing 'envelope'".into()))?;
            let expected_epoch = params
                .expected_epoch
                .ok_or_else(|| ToolError::InvalidParams("missing 'expected_epoch'".into()))?;
            let expected_revision = params
                .expected_revision
                .ok_or_else(|| ToolError::InvalidParams("missing 'expected_revision'".into()))?;
            let head = ctx
                .cas_sync_store
                .compare_and_swap(&envelope, expected_epoch, expected_revision)
                .map_err(map_error)?;
            Ok(json!({
                "namespace": params.namespace,
                "head": head,
            }))
        }
        CasSyncAction::AdvanceEpoch => {
            let holder = params
                .holder_node_id
                .ok_or_else(|| ToolError::InvalidParams("missing 'holder_node_id'".into()))?;
            let expected_epoch = params
                .expected_epoch
                .ok_or_else(|| ToolError::InvalidParams("missing 'expected_epoch'".into()))?;
            let head = ctx
                .cas_sync_store
                .advance_epoch(&params.namespace, &holder, expected_epoch)
                .map_err(map_error)?;
            Ok(json!({
                "namespace": params.namespace,
                "head": head,
            }))
        }
    }
}

fn map_error(err: Error) -> ToolError {
    match err {
        Error::CasConflict(conflict) => ToolError::Conflict(conflict),
        Error::Store(msg) => {
            let sanitized = sanitize_url_userinfo(&msg);
            // Hide raw git stderr / command diagnostics from MCP callers while keeping clear
            // policy or configuration error messages.
            if sanitized.contains("git ")
                || sanitized.contains("failed to execute git")
                || sanitized.contains("timed out")
                || sanitized.contains("http://")
                || sanitized.contains("https://")
                || sanitized.contains("ssh://")
                || sanitized.contains("git://")
            {
                ToolError::Execution("store backend operation failed".into())
            } else {
                ToolError::Execution(sanitized)
            }
        }
        other => ToolError::Execution(sanitize_url_userinfo(&other.to_string())),
    }
}

fn build_eval_context(
    role: Option<String>,
    harness: Option<String>,
    model: Option<String>,
    env: Option<String>,
    profile: Option<String>,
    host: Option<String>,
    tags: Vec<String>,
) -> EvalContext {
    let mut ctx = EvalContext::from_host();
    if let Some(role) = role.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        ctx.role = Some(role);
    }
    if let Some(harness) = harness
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    {
        ctx.harness = Some(harness);
    }
    if let Some(model) = model.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        ctx.model = Some(model);
    }
    if let Some(env) = env.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        ctx.env = Some(env);
    }
    if let Some(profile) = profile
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    {
        ctx.profile = Some(profile);
    }
    if let Some(host) = host.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        ctx.host = Some(host);
    }
    for tag in tags {
        let trimmed = tag.trim();
        if !trimmed.is_empty() {
            ctx.tags.insert(trimmed.to_owned());
        }
    }
    ctx
}
