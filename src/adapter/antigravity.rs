//! Antigravity harness adapter (`.antigravity/rules.md` and `.antigravity/mcp_config.json`).

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::adapter::{
    AdapterError, CapabilityFlags, FileFormat, HarnessAdapter, PlannedFile, check_memory_cap,
    mcp_servers_to_json, merge_json_object, render_markdown,
};
use crate::ir::ResolvedConfig;

/// Hard byte ceiling for `.antigravity/rules.md` to prevent silent truncation.
pub const ANTIGRAVITY_MAX_MEMORY_BYTES: usize = 23_500;

/// Adapter projecting canonical IR into Antigravity configuration files.
#[derive(Debug, Default, Clone, Copy)]
pub struct AntigravityAdapter;

impl AntigravityAdapter {
    /// Create a new [`AntigravityAdapter`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl HarnessAdapter for AntigravityAdapter {
    fn name(&self) -> &'static str {
        "antigravity"
    }

    fn capabilities(&self) -> CapabilityFlags {
        CapabilityFlags {
            supports_ask: false,
            supports_symlink: true,
            supports_project_scope: true,
            max_memory_bytes: Some(ANTIGRAVITY_MAX_MEMORY_BYTES),
        }
    }

    fn project(
        &self,
        ir: &ResolvedConfig,
        existing_files: &BTreeMap<PathBuf, Vec<u8>>,
    ) -> Result<Vec<PlannedFile>, AdapterError> {
        let mut planned = Vec::with_capacity(2);

        // 1. .antigravity/rules.md (strict 23.5 KB hard ceiling)
        let rules_path = PathBuf::from(".antigravity/rules.md");
        let md_bytes = render_markdown(&ir.instructions).into_bytes();
        let max_bytes = ir
            .lint_policy
            .max_memory_bytes
            .map_or(ANTIGRAVITY_MAX_MEMORY_BYTES, |m| {
                m.min(ANTIGRAVITY_MAX_MEMORY_BYTES)
            });
        check_memory_cap(self.name(), &rules_path, &md_bytes, max_bytes)?;
        planned.push(PlannedFile {
            path: rules_path,
            content: md_bytes,
            format: FileFormat::Markdown,
            allow_symlink: true,
            warnings: Vec::new(),
        });

        // 2. .antigravity/mcp_config.json (surgical merge preserving unmanaged keys)
        let mcp_path = PathBuf::from(".antigravity/mcp_config.json");
        let mut patch = JsonMap::new();
        let mut warnings = Vec::new();

        if !ir.permissions.ask.is_empty() {
            warnings.push(
                "antigravity lacks interactive `ask` support; ask permission rules were omitted"
                    .to_string(),
            );
        }
        if !ir.hooks.is_empty() {
            warnings.push(
                "antigravity does not support native lifecycle hooks; hooks were omitted"
                    .to_string(),
            );
        }

        if !ir.mcp_servers.is_empty() || !ir.lint_policy.retired_mcp_servers.is_empty() {
            let mut mcp = mcp_servers_to_json(ir);
            for retired in &ir.lint_policy.retired_mcp_servers {
                mcp.remove(retired);
            }
            patch.insert("mcpServers".into(), JsonValue::Object(mcp));
        }

        let existing = existing_files.get(&mcp_path).map(Vec::as_slice);
        let mcp_bytes = merge_json_object(existing, &mcp_path, patch)?;
        planned.push(PlannedFile {
            path: mcp_path,
            content: mcp_bytes,
            format: FileFormat::Json,
            allow_symlink: true,
            warnings,
        });

        Ok(planned)
    }
}
