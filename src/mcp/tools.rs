//! MCP tool registry and handlers backed by [`DotsClient`], [`StoreOrchestrator`], and [`LintRunner`].

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::Error;
use crate::adapter::TargetScope;
use crate::engine::EvalContext;
use crate::facade::{DotsClient, ResolveRequest, SyncOptions};
use crate::frontend::TrustZone;
use crate::lint::budget::{DEFAULT_CORE_MEMORY_CAP_BYTES, GEMINI_HARD_CEILING_BYTES};
use crate::lint::secrets::scan_text_for_secrets;
use crate::lint::{LintRunner, LintSeverity};
use crate::mcp::auth::{McpPrincipal, McpTrustZone};
use crate::secrets::ResolverRegistry;
use crate::store::{ConfigStore, StoreOrchestrator, StoreSyncResult};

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
    pub client: DotsClient,
    pub orchestrator: StoreOrchestrator,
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
    /// Tool execution failure returned as MCP tool error result (`isError: true`).
    Execution(String),
}

/// Derive the canonical ACL target string for a tool invocation.
pub fn resolve_tool_target(tool: &str, args: &Value) -> std::result::Result<String, ToolError> {
    let obj = args.as_object();
    match tool {
        "dots_list_layers" => {
            if let Some(repo) = obj.and_then(|m| m.get("repo")).and_then(Value::as_str) {
                let repo = repo.trim();
                if repo.is_empty() {
                    return Err(ToolError::InvalidParams("repo must not be empty".into()));
                }
                Ok(format!("repo:{repo}"))
            } else {
                Ok("layer:*".to_owned())
            }
        }
        "dots_explain" | "dots_diff" | "dots_apply" => {
            let node = required_string(args, "node")?;
            Ok(format!("node:{node}"))
        }
        "dots_add_memory" | "dots_update_rule" => {
            let layer = required_string(args, "layer")?;
            Ok(format!("layer:{layer}"))
        }
        "dots_sync_stores" => {
            if let Some(store) = obj.and_then(|m| m.get("store")).and_then(Value::as_str) {
                let store = store.trim();
                if store.is_empty() {
                    return Err(ToolError::InvalidParams("store must not be empty".into()));
                }
                Ok(format!("store:{store}"))
            } else {
                Ok("store:*".to_owned())
            }
        }
        other => Err(ToolError::UnknownTool(format!("unknown tool '{other}'"))),
    }
}

/// Dispatch an authorized tool call and return the MCP `tools/call` JSON payload.
pub fn call_tool(
    ctx: &ToolContext,
    principal: &McpPrincipal,
    tool: &str,
    args: &Value,
) -> std::result::Result<Value, ToolError> {
    let payload = match tool {
        "dots_list_layers" => handle_list_layers(ctx),
        "dots_explain" => handle_explain(ctx, args)?,
        "dots_diff" => handle_diff(ctx, args)?,
        "dots_apply" => handle_apply(ctx, principal, args)?,
        "dots_add_memory" => handle_layer_write(ctx, principal, args, "memory")?,
        "dots_update_rule" => handle_layer_write(ctx, principal, args, "rule")?,
        "dots_sync_stores" => handle_sync_stores(ctx, principal, args)?,
        other => return Err(ToolError::UnknownTool(format!("unknown tool '{other}'"))),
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

#[derive(Debug, Serialize)]
struct LayerSummary<'a> {
    id: &'a str,
    kind: crate::store::StoreKind,
    read_only: bool,
    trust_zone: TrustZone,
}

fn handle_list_layers(ctx: &ToolContext) -> Value {
    let stores: Vec<LayerSummary<'_>> = ctx
        .orchestrator
        .stores()
        .iter()
        .map(|s| LayerSummary {
            id: s.id(),
            kind: s.kind(),
            read_only: s.read_only(),
            trust_zone: s.trust_zone(),
        })
        .collect();
    json!({
        "config_dir": ctx.config_dir,
        "overlay_dirs": ctx.overlay_dirs,
        "stores": stores,
    })
}

fn handle_explain(ctx: &ToolContext, args: &Value) -> std::result::Result<Value, ToolError> {
    let node = required_string(args, "node")?;
    let key = optional_string(args, "key");
    let show_skipped = args
        .get("show_skipped")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let eval_ctx = build_eval_context(args);
    let request = ResolveRequest {
        config_dir: ctx.config_dir.clone(),
        overlay_dirs: ctx.overlay_dirs.clone(),
        target_node: node,
        context: eval_ctx,
    };

    let resolved = ctx
        .client
        .resolve(&request)
        .map_err(|err| ToolError::Execution(err.to_string()))?;
    let provenance = resolved.provenance.filtered(key.as_deref(), show_skipped);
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

fn handle_diff(ctx: &ToolContext, args: &Value) -> std::result::Result<Value, ToolError> {
    let node = required_string(args, "node")?;
    let scope = parse_scope(args)?;
    let harness = optional_string(args, "harness");
    let eval_ctx = build_eval_context(args);
    let request = ResolveRequest {
        config_dir: ctx.config_dir.clone(),
        overlay_dirs: ctx.overlay_dirs.clone(),
        target_node: node,
        context: eval_ctx,
    };
    let options = SyncOptions {
        harness,
        scope,
        private_url_patterns: ctx.private_url_patterns.clone(),
        dry_run: true,
        force: false,
    };

    let report = ctx
        .client
        .diff(&request, &ctx.target_dir, &ctx.state_dir, &options)
        .map_err(|err| ToolError::Execution(err.to_string()))?;
    serde_json::to_value(&report)
        .map_err(|err| ToolError::Execution(format!("failed to encode diff report: {err}")))
}

fn handle_apply(
    ctx: &ToolContext,
    principal: &McpPrincipal,
    args: &Value,
) -> std::result::Result<Value, ToolError> {
    let node = required_string(args, "node")?;
    let scope = parse_scope(args)?;
    let harness = optional_string(args, "harness");
    let dry_run = args
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
    let eval_ctx = build_eval_context(args);
    let request = ResolveRequest {
        config_dir: ctx.config_dir.clone(),
        overlay_dirs: ctx.overlay_dirs.clone(),
        target_node: node,
        context: eval_ctx,
    };

    let resolved = ctx
        .client
        .resolve(&request)
        .map_err(|err| ToolError::Execution(err.to_string()))?;

    if principal.trust_zone == McpTrustZone::ExternalAgent
        && resolved.trust_zone == TrustZone::RepoTracked
        && !dry_run
    {
        return Err(ToolError::Forbidden(
            "external_agent callers may not apply changes to repo_tracked nodes".into(),
        ));
    }

    // Explicitly enforce the full lint gate before any write.
    let runner = LintRunner::new()
        .with_base_dir(&ctx.config_dir)
        .with_disallowed_private_urls(ctx.private_url_patterns.clone());
    runner
        .enforce(&resolved)
        .map_err(|err| ToolError::Execution(err.to_string()))?;

    let options = SyncOptions {
        harness,
        scope,
        private_url_patterns: ctx.private_url_patterns.clone(),
        dry_run,
        force,
    };
    let secret_registry = ResolverRegistry::with_defaults();
    let report = ctx
        .client
        .apply(
            &request,
            &ctx.target_dir,
            &ctx.state_dir,
            &secret_registry,
            &options,
        )
        .map_err(|err| ToolError::Execution(err.to_string()))?;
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

fn handle_layer_write(
    ctx: &ToolContext,
    principal: &McpPrincipal,
    args: &Value,
    kind: &str,
) -> std::result::Result<Value, ToolError> {
    let layer = required_string(args, "layer")?;
    let rel_path_str = required_string(args, "path")?;
    let content = required_string(args, "content")?;
    let requested_max = args.get("max_bytes").and_then(Value::as_u64);

    let store = find_store(ctx, &layer)?;

    // Trust-zone guard: never allow external_agent callers to mutate public/repo_tracked stores.
    if principal.trust_zone == McpTrustZone::ExternalAgent
        && store.trust_zone() == TrustZone::RepoTracked
    {
        return Err(ToolError::Forbidden(format!(
            "external_agent callers cannot write to repo_tracked layer '{layer}'"
        )));
    }

    // Byte cap enforcement: 16 KB default core cap, 23.5 KB hard ceiling.
    let cap = match requested_max {
        Some(n) => usize::try_from(n)
            .unwrap_or(GEMINI_HARD_CEILING_BYTES)
            .min(GEMINI_HARD_CEILING_BYTES),
        None => DEFAULT_CORE_MEMORY_CAP_BYTES,
    };
    if content.len() > cap {
        return Err(ToolError::Execution(format!(
            "lint gate failed: {kind} content is {} bytes, exceeding cap of {cap} bytes",
            content.len()
        )));
    }

    // Secret leak guard.
    let target = format!("{layer}:{rel_path_str}");
    let diagnostics = scan_text_for_secrets(&content, &target);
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
            if !pattern.is_empty() && content.contains(pattern.as_str()) {
                return Err(ToolError::Execution(format!(
                    "lint gate failed: disallowed private URL pattern '{pattern}' in repo_tracked layer '{layer}'"
                )));
            }
        }
    }

    ctx.orchestrator
        .write_to_layer(&layer, Path::new(&rel_path_str), content.as_bytes())
        .map_err(map_error)?;

    Ok(json!({
        "layer": layer,
        "path": rel_path_str,
        "bytes_written": content.len(),
        "kind": kind,
        "trust_zone": store.trust_zone(),
    }))
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
enum SyncMode {
    Pull,
    Push,
    #[default]
    Both,
}

fn handle_sync_stores(
    ctx: &ToolContext,
    principal: &McpPrincipal,
    args: &Value,
) -> std::result::Result<Value, ToolError> {
    let store_filter = optional_string(args, "store");
    let message = optional_string(args, "message").unwrap_or_else(|| "mcp: sync stores".to_owned());
    let mode: SyncMode = match args.get("mode") {
        Some(v) => serde_json::from_value(v.clone())
            .map_err(|err| ToolError::InvalidParams(format!("invalid mode: {err}")))?,
        None => SyncMode::Both,
    };

    let wants_pull = matches!(mode, SyncMode::Pull | SyncMode::Both);
    let wants_push = matches!(mode, SyncMode::Push | SyncMode::Both);

    let mut pulled = Vec::new();
    let mut pushed: Vec<StoreSyncResult> = Vec::new();

    if let Some(store_id) = store_filter {
        let store = find_store(ctx, &store_id)?;
        if wants_push
            && principal.trust_zone == McpTrustZone::ExternalAgent
            && store.trust_zone() == TrustZone::RepoTracked
        {
            return Err(ToolError::Forbidden(format!(
                "external_agent callers cannot push to repo_tracked store '{store_id}'"
            )));
        }
        if wants_pull {
            let path = store.pull().map_err(map_error)?;
            pulled.push(json!({ "store_id": store.id(), "path": path }));
        }
        if wants_push && !store.read_only() {
            pushed.push(store.push(&message).map_err(map_error)?);
        }
    } else {
        if wants_push && principal.trust_zone == McpTrustZone::ExternalAgent {
            for store in ctx.orchestrator.stores() {
                if !store.read_only() && store.trust_zone() == TrustZone::RepoTracked {
                    return Err(ToolError::Forbidden(format!(
                        "external_agent callers cannot push to repo_tracked store '{}'",
                        store.id()
                    )));
                }
            }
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

fn map_error(err: Error) -> ToolError {
    ToolError::Execution(err.to_string())
}

fn required_string(args: &Value, key: &str) -> std::result::Result<String, ToolError> {
    let val = args
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ToolError::InvalidParams(format!("missing or empty string field '{key}'"))
        })?;
    Ok(val.to_owned())
}

fn optional_string(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn parse_scope(args: &Value) -> std::result::Result<TargetScope, ToolError> {
    match args.get("scope").and_then(Value::as_str) {
        None | Some("project") => Ok(TargetScope::Project),
        Some("user") => Ok(TargetScope::User),
        Some(other) => Err(ToolError::InvalidParams(format!(
            "invalid scope '{other}' (expected 'project' or 'user')"
        ))),
    }
}

fn build_eval_context(args: &Value) -> EvalContext {
    let mut ctx = EvalContext::from_host();
    if let Some(role) = optional_string(args, "role") {
        ctx.role = Some(role);
    }
    if let Some(harness) = optional_string(args, "harness") {
        ctx.harness = Some(harness);
    }
    if let Some(model) = optional_string(args, "model") {
        ctx.model = Some(model);
    }
    if let Some(env) = optional_string(args, "env") {
        ctx.env = Some(env);
    }
    if let Some(profile) = optional_string(args, "profile") {
        ctx.profile = Some(profile);
    }
    if let Some(host) = optional_string(args, "host") {
        ctx.host = Some(host);
    }
    if let Some(tags) = args.get("tags").and_then(Value::as_array) {
        for tag in tags.iter().filter_map(Value::as_str) {
            let trimmed = tag.trim();
            if !trimmed.is_empty() {
                ctx.tags.insert(trimmed.to_owned());
            }
        }
    }
    ctx
}
