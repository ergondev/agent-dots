//! Grok harness adapter (`.grok/GROK.md` and `.grok/settings.json`).

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::adapter::{
    AdapterError, CapabilityFlags, FileFormat, HarnessAdapter, PlannedFile, check_memory_cap,
    mcp_servers_to_json, merge_json_object, render_markdown,
};
use crate::ir::ResolvedConfig;

/// Default memory byte ceiling for `.grok/GROK.md`.
pub const GROK_DEFAULT_MAX_MEMORY_BYTES: usize = 16_000;

/// Adapter projecting canonical IR into Grok configuration files.
#[derive(Debug, Default, Clone, Copy)]
pub struct GrokAdapter;

impl GrokAdapter {
    /// Create a new [`GrokAdapter`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl HarnessAdapter for GrokAdapter {
    fn name(&self) -> &'static str {
        "grok"
    }

    fn capabilities(&self) -> CapabilityFlags {
        CapabilityFlags {
            supports_ask: false,
            supports_symlink: true,
            supports_project_scope: true,
            max_memory_bytes: Some(GROK_DEFAULT_MAX_MEMORY_BYTES),
        }
    }

    fn project(
        &self,
        ir: &ResolvedConfig,
        existing_files: &BTreeMap<PathBuf, Vec<u8>>,
    ) -> Result<Vec<PlannedFile>, AdapterError> {
        let mut planned = Vec::with_capacity(2);

        // 1. .grok/GROK.md
        let grok_md_path = PathBuf::from(".grok/GROK.md");
        let md_bytes = render_markdown(&ir.instructions).into_bytes();
        let max_bytes = ir
            .lint_policy
            .max_memory_bytes
            .unwrap_or(GROK_DEFAULT_MAX_MEMORY_BYTES);
        check_memory_cap(self.name(), &grok_md_path, &md_bytes, max_bytes)?;
        planned.push(PlannedFile {
            path: grok_md_path,
            content: md_bytes,
            format: FileFormat::Markdown,
            allow_symlink: true,
            warnings: Vec::new(),
        });

        // 2. .grok/settings.json (surgical merge preserving unmanaged keys)
        let settings_path = PathBuf::from(".grok/settings.json");
        let mut patch = JsonMap::new();
        let mut warnings = Vec::new();

        let mut effective_deny = ir.permissions.deny.clone();
        for rule in &ir.permissions.ask {
            warnings.push(format!(
                "grok lacks interactive `ask` support; downgraded permission rule '{rule}' to `deny`"
            ));
            if !effective_deny.contains(rule) {
                effective_deny.push(rule.clone());
            }
        }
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
            JsonValue::Array(effective_deny.into_iter().map(JsonValue::String).collect()),
        );
        patch.insert("permissions".into(), JsonValue::Object(perms));

        if !ir.mcp_servers.is_empty() || !ir.lint_policy.retired_mcp_servers.is_empty() {
            let mut mcp = mcp_servers_to_json(ir);
            for retired in &ir.lint_policy.retired_mcp_servers {
                mcp.remove(retired);
            }
            patch.insert("mcpServers".into(), JsonValue::Object(mcp));
        }

        if !ir.hooks.is_empty() {
            warnings.push(
                "grok does not support native lifecycle hooks; hooks were omitted".to_string(),
            );
        }

        let existing = existing_files.get(&settings_path).map(Vec::as_slice);
        let settings_bytes = merge_json_object(existing, &settings_path, patch)?;
        planned.push(PlannedFile {
            path: settings_path,
            content: settings_bytes,
            format: FileFormat::Json,
            allow_symlink: true,
            warnings,
        });

        Ok(planned)
    }
}
