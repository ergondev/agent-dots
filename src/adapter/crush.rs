//! Crush harness adapter (`CRUSH.md` and `.crush.json`).

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::adapter::{
    AdapterError, CapabilityFlags, FileFormat, HarnessAdapter, PlannedFile, check_memory_cap,
    mcp_servers_to_json, merge_json_object, render_markdown,
};
use crate::ir::ResolvedConfig;

/// Default memory byte ceiling for `CRUSH.md`.
pub const CRUSH_DEFAULT_MAX_MEMORY_BYTES: usize = 16_000;

/// Adapter projecting canonical IR into Crush configuration files.
#[derive(Debug, Default, Clone, Copy)]
pub struct CrushAdapter;

impl CrushAdapter {
    /// Create a new [`CrushAdapter`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl HarnessAdapter for CrushAdapter {
    fn name(&self) -> &'static str {
        "crush"
    }

    fn capabilities(&self) -> CapabilityFlags {
        CapabilityFlags {
            supports_ask: false,
            supports_symlink: true,
            supports_project_scope: true,
            max_memory_bytes: Some(CRUSH_DEFAULT_MAX_MEMORY_BYTES),
        }
    }

    fn project(
        &self,
        ir: &ResolvedConfig,
        existing_files: &BTreeMap<PathBuf, Vec<u8>>,
    ) -> Result<Vec<PlannedFile>, AdapterError> {
        let mut planned = Vec::with_capacity(2);

        // 1. CRUSH.md
        let crush_md_path = PathBuf::from("CRUSH.md");
        let md_bytes = render_markdown(&ir.instructions).into_bytes();
        let max_bytes = ir
            .lint_policy
            .max_memory_bytes
            .unwrap_or(CRUSH_DEFAULT_MAX_MEMORY_BYTES);
        check_memory_cap(self.name(), &crush_md_path, &md_bytes, max_bytes)?;
        planned.push(PlannedFile {
            path: crush_md_path,
            content: md_bytes,
            format: FileFormat::Markdown,
            allow_symlink: true,
            warnings: Vec::new(),
        });

        // 2. .crush.json (surgical merge preserving unmanaged keys)
        let config_path = PathBuf::from(".crush.json");
        let mut patch = JsonMap::new();
        let mut warnings = Vec::new();

        let mut effective_deny = ir.permissions.deny.clone();
        for rule in &ir.permissions.ask {
            warnings.push(format!(
                "crush lacks interactive `ask` support; downgraded permission rule '{rule}' to `deny`"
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
                "crush does not support native lifecycle hooks; hooks were omitted".to_string(),
            );
        }

        let existing = existing_files.get(&config_path).map(Vec::as_slice);
        let config_bytes = merge_json_object(existing, &config_path, patch)?;
        planned.push(PlannedFile {
            path: config_path,
            content: config_bytes,
            format: FileFormat::Json,
            allow_symlink: true,
            warnings,
        });

        Ok(planned)
    }
}
