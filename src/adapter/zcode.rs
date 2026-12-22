//! ZCode harness adapter (`.zcode/instructions.md` and `.zcode/config.json`).

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::adapter::{
    AdapterError, CapabilityFlags, FileFormat, HarnessAdapter, PlannedFile, check_memory_cap,
    mcp_servers_to_json, merge_json_object, render_markdown,
};
use crate::ir::ResolvedConfig;

/// Default memory byte ceiling for `.zcode/instructions.md`.
pub const ZCODE_DEFAULT_MAX_MEMORY_BYTES: usize = 16_000;

/// Adapter projecting canonical IR into ZCode configuration files.
#[derive(Debug, Default, Clone, Copy)]
pub struct ZCodeAdapter;

impl ZCodeAdapter {
    /// Create a new [`ZCodeAdapter`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl HarnessAdapter for ZCodeAdapter {
    fn name(&self) -> &'static str {
        "zcode"
    }

    fn capabilities(&self) -> CapabilityFlags {
        CapabilityFlags {
            supports_ask: false,
            supports_symlink: true,
            supports_project_scope: true,
            max_memory_bytes: Some(ZCODE_DEFAULT_MAX_MEMORY_BYTES),
        }
    }

    fn project(
        &self,
        ir: &ResolvedConfig,
        existing_files: &BTreeMap<PathBuf, Vec<u8>>,
    ) -> Result<Vec<PlannedFile>, AdapterError> {
        let mut planned = Vec::with_capacity(2);

        // 1. .zcode/instructions.md
        let instructions_path = PathBuf::from(".zcode/instructions.md");
        let md_bytes = render_markdown(&ir.instructions).into_bytes();
        let max_bytes = ir
            .lint_policy
            .max_memory_bytes
            .unwrap_or(ZCODE_DEFAULT_MAX_MEMORY_BYTES);
        check_memory_cap(self.name(), &instructions_path, &md_bytes, max_bytes)?;
        planned.push(PlannedFile {
            path: instructions_path,
            content: md_bytes,
            format: FileFormat::Markdown,
            allow_symlink: true,
            warnings: Vec::new(),
        });

        // 2. .zcode/config.json (surgical merge preserving unmanaged keys)
        let config_path = PathBuf::from(".zcode/config.json");
        let mut patch = JsonMap::new();
        let mut warnings = Vec::new();

        let mut effective_deny = ir.permissions.deny.clone();
        for rule in &ir.permissions.ask {
            warnings.push(format!(
                "zcode lacks interactive `ask` support; downgraded permission rule '{rule}' to `deny`"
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
                "zcode does not support native lifecycle hooks; hooks were omitted".to_string(),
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
