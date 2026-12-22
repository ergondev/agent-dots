//! Claude Code harness adapter (`CLAUDE.md` and `.claude/settings.json`).

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::adapter::{
    AdapterError, CapabilityFlags, FileFormat, HarnessAdapter, PlannedFile, check_memory_cap,
    mcp_servers_to_json, merge_json_object, render_markdown,
};
use crate::ir::ResolvedConfig;

/// Default memory byte ceiling for `CLAUDE.md`.
pub const CLAUDE_DEFAULT_MAX_MEMORY_BYTES: usize = 16_000;

/// Adapter projecting canonical IR into Claude Code configuration files.
#[derive(Debug, Default, Clone, Copy)]
pub struct ClaudeAdapter;

impl ClaudeAdapter {
    /// Create a new [`ClaudeAdapter`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl HarnessAdapter for ClaudeAdapter {
    fn name(&self) -> &'static str {
        "claude"
    }

    fn capabilities(&self) -> CapabilityFlags {
        CapabilityFlags {
            supports_ask: true,
            supports_symlink: false,
            supports_project_scope: true,
            max_memory_bytes: Some(CLAUDE_DEFAULT_MAX_MEMORY_BYTES),
        }
    }

    fn project(
        &self,
        ir: &ResolvedConfig,
        existing_files: &BTreeMap<PathBuf, Vec<u8>>,
    ) -> Result<Vec<PlannedFile>, AdapterError> {
        let mut planned = Vec::with_capacity(2);

        // 1. CLAUDE.md
        let claude_md_path = PathBuf::from("CLAUDE.md");
        let md_bytes = render_markdown(&ir.instructions).into_bytes();
        let max_bytes = ir
            .lint_policy
            .max_memory_bytes
            .unwrap_or(CLAUDE_DEFAULT_MAX_MEMORY_BYTES);
        check_memory_cap(self.name(), &claude_md_path, &md_bytes, max_bytes)?;
        planned.push(PlannedFile {
            path: claude_md_path,
            content: md_bytes,
            format: FileFormat::Markdown,
            allow_symlink: false,
            warnings: Vec::new(),
        });

        // 2. .claude/settings.json (surgical merge preserving unmanaged keys)
        let settings_path = PathBuf::from(".claude/settings.json");
        let mut patch = JsonMap::new();

        // Permissions (allow, ask, deny)
        let mut perms = JsonMap::new();
        perms.insert(
            "allow".into(),
            JsonValue::Array(
                ir.permissions
                    .allow
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        perms.insert(
            "ask".into(),
            JsonValue::Array(
                ir.permissions
                    .ask
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        perms.insert(
            "deny".into(),
            JsonValue::Array(
                ir.permissions
                    .deny
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        patch.insert("permissions".into(), JsonValue::Object(perms));

        // Hooks grouped by event
        if !ir.hooks.is_empty() || !ir.lint_policy.retired_hooks.is_empty() {
            let mut hooks_by_event: BTreeMap<String, Vec<JsonValue>> = BTreeMap::new();
            for (hook_id, spec) in &ir.hooks {
                if ir.lint_policy.retired_hooks.contains(hook_id) {
                    continue;
                }
                let mut hook_obj = JsonMap::new();
                hook_obj.insert("id".into(), JsonValue::String(hook_id.clone()));
                hook_obj.insert("command".into(), JsonValue::String(spec.command.clone()));
                if let Some(matcher) = &spec.matcher {
                    hook_obj.insert("matcher".into(), JsonValue::String(matcher.clone()));
                }
                if let Some(action) = &spec.action {
                    hook_obj.insert("action".into(), JsonValue::String(action.clone()));
                }
                hooks_by_event
                    .entry(spec.event.clone())
                    .or_default()
                    .push(JsonValue::Object(hook_obj));
            }
            let hooks_map: JsonMap<String, JsonValue> = hooks_by_event
                .into_iter()
                .map(|(k, v)| (k, JsonValue::Array(v)))
                .collect();
            patch.insert("hooks".into(), JsonValue::Object(hooks_map));
        }

        // MCP servers
        if !ir.mcp_servers.is_empty() || !ir.lint_policy.retired_mcp_servers.is_empty() {
            let mut mcp = mcp_servers_to_json(ir);
            for retired in &ir.lint_policy.retired_mcp_servers {
                mcp.remove(retired);
            }
            patch.insert("mcpServers".into(), JsonValue::Object(mcp));
        }

        // Enabled plugins (prune retired plugins)
        if !ir.plugins.is_empty() || !ir.lint_policy.retired_plugins.is_empty() {
            let mut plugins_map = JsonMap::new();
            for plugin in &ir.plugins {
                if !ir.lint_policy.retired_plugins.contains(plugin) {
                    plugins_map.insert(plugin.clone(), JsonValue::Bool(true));
                }
            }
            patch.insert("enabledPlugins".into(), JsonValue::Object(plugins_map));
        }

        let existing = existing_files.get(&settings_path).map(Vec::as_slice);
        let settings_bytes = merge_json_object(existing, &settings_path, patch)?;
        planned.push(PlannedFile {
            path: settings_path,
            content: settings_bytes,
            format: FileFormat::Json,
            allow_symlink: false,
            warnings: Vec::new(),
        });

        Ok(planned)
    }
}
