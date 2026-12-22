//! Gemini CLI / Antigravity harness adapter (`GEMINI.md` and `.gemini/settings.json`).

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::adapter::{
    AdapterError, CapabilityFlags, FileFormat, HarnessAdapter, PlannedFile, check_memory_cap,
    mcp_servers_to_json, merge_json_object, render_markdown,
};
use crate::ir::ResolvedConfig;

/// Hard byte ceiling for `GEMINI.md` to prevent silent truncation.
pub const GEMINI_MAX_MEMORY_BYTES: usize = 23_500;

/// Adapter projecting canonical IR into Gemini CLI / Antigravity configuration files.
#[derive(Debug, Default, Clone, Copy)]
pub struct GeminiAdapter;

impl GeminiAdapter {
    /// Create a new [`GeminiAdapter`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl HarnessAdapter for GeminiAdapter {
    fn name(&self) -> &'static str {
        "gemini"
    }

    fn capabilities(&self) -> CapabilityFlags {
        CapabilityFlags {
            supports_ask: false,
            supports_symlink: true,
            supports_project_scope: true,
            max_memory_bytes: Some(GEMINI_MAX_MEMORY_BYTES),
        }
    }

    fn project(
        &self,
        ir: &ResolvedConfig,
        existing_files: &BTreeMap<PathBuf, Vec<u8>>,
    ) -> Result<Vec<PlannedFile>, AdapterError> {
        let mut planned = Vec::with_capacity(2);

        // 1. GEMINI.md (strict 23.5 KB hard ceiling)
        let gemini_md_path = PathBuf::from("GEMINI.md");
        let md_bytes = render_markdown(&ir.instructions).into_bytes();
        let max_bytes = ir
            .lint_policy
            .max_memory_bytes
            .map_or(GEMINI_MAX_MEMORY_BYTES, |m| m.min(GEMINI_MAX_MEMORY_BYTES));
        check_memory_cap(self.name(), &gemini_md_path, &md_bytes, max_bytes)?;
        planned.push(PlannedFile {
            path: gemini_md_path,
            content: md_bytes,
            format: FileFormat::Markdown,
            allow_symlink: true,
            warnings: Vec::new(),
        });

        // 2. .gemini/settings.json (surgical merge preserving unmanaged keys)
        let settings_path = PathBuf::from(".gemini/settings.json");
        let mut patch = JsonMap::new();

        // Permissions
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

        // Hooks (translate PreToolUse -> BeforeTool for Gemini CLI)
        if !ir.hooks.is_empty() || !ir.lint_policy.retired_hooks.is_empty() {
            let mut hooks_by_event: BTreeMap<String, Vec<JsonValue>> = BTreeMap::new();
            for (hook_id, spec) in &ir.hooks {
                if ir.lint_policy.retired_hooks.contains(hook_id) {
                    continue;
                }
                let event_name = if spec.event == "PreToolUse" {
                    "BeforeTool".to_string()
                } else {
                    spec.event.clone()
                };
                let mut hook_obj = JsonMap::new();
                hook_obj.insert("id".into(), JsonValue::String(hook_id.clone()));
                hook_obj.insert("command".into(), JsonValue::String(spec.command.clone()));
                if let Some(matcher) = &spec.matcher {
                    hook_obj.insert("matcher".into(), JsonValue::String(matcher.clone()));
                }
                hooks_by_event
                    .entry(event_name)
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

        let existing = existing_files.get(&settings_path).map(Vec::as_slice);
        let settings_bytes = merge_json_object(existing, &settings_path, patch)?;
        planned.push(PlannedFile {
            path: settings_path,
            content: settings_bytes,
            format: FileFormat::Json,
            allow_symlink: true,
            warnings: Vec::new(),
        });

        Ok(planned)
    }
}
