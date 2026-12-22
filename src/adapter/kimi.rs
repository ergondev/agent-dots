//! Kimi harness adapter (`AGENTS.md` and `.kimi/config.toml`).

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::adapter::{
    AdapterError, CapabilityFlags, FileFormat, HarnessAdapter, PlannedFile, check_memory_cap,
    env_value_to_string, merge_toml_table, render_markdown,
};
use crate::ir::ResolvedConfig;

/// Default memory byte ceiling for `AGENTS.md`.
pub const KIMI_DEFAULT_MAX_MEMORY_BYTES: usize = 16_000;

/// Adapter projecting canonical IR into Kimi configuration files.
#[derive(Debug, Default, Clone, Copy)]
pub struct KimiAdapter;

impl KimiAdapter {
    /// Create a new [`KimiAdapter`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl HarnessAdapter for KimiAdapter {
    fn name(&self) -> &'static str {
        "kimi"
    }

    fn capabilities(&self) -> CapabilityFlags {
        CapabilityFlags {
            supports_ask: false,
            supports_symlink: true,
            supports_project_scope: true,
            max_memory_bytes: Some(KIMI_DEFAULT_MAX_MEMORY_BYTES),
        }
    }

    fn project(
        &self,
        ir: &ResolvedConfig,
        existing_files: &BTreeMap<PathBuf, Vec<u8>>,
    ) -> Result<Vec<PlannedFile>, AdapterError> {
        let mut planned = Vec::with_capacity(2);

        // 1. AGENTS.md
        let agents_md_path = PathBuf::from("AGENTS.md");
        let md_bytes = render_markdown(&ir.instructions).into_bytes();
        let max_bytes = ir
            .lint_policy
            .max_memory_bytes
            .unwrap_or(KIMI_DEFAULT_MAX_MEMORY_BYTES);
        check_memory_cap(self.name(), &agents_md_path, &md_bytes, max_bytes)?;
        planned.push(PlannedFile {
            path: agents_md_path,
            content: md_bytes,
            format: FileFormat::Markdown,
            allow_symlink: true,
            warnings: Vec::new(),
        });

        // 2. .kimi/config.toml (format-aware TOML surgical merge)
        let config_path = PathBuf::from(".kimi/config.toml");
        let mut toml_patch = toml::map::Map::new();
        let mut warnings = Vec::new();

        let mut effective_deny = ir.permissions.deny.clone();
        for rule in &ir.permissions.ask {
            warnings.push(format!(
                "kimi lacks interactive `ask` support; downgraded permission rule '{rule}' to `deny`"
            ));
            if !effective_deny.contains(rule) {
                effective_deny.push(rule.clone());
            }
        }

        let mut perms_tbl = toml::map::Map::new();
        perms_tbl.insert(
            "allow".into(),
            toml::Value::Array(
                ir.permissions
                    .allow
                    .iter()
                    .cloned()
                    .map(toml::Value::String)
                    .collect(),
            ),
        );
        perms_tbl.insert(
            "deny".into(),
            toml::Value::Array(
                effective_deny
                    .into_iter()
                    .map(toml::Value::String)
                    .collect(),
            ),
        );
        toml_patch.insert("permissions".into(), toml::Value::Table(perms_tbl));

        if !ir.mcp_servers.is_empty() {
            let mut mcp_tbl = toml::map::Map::new();
            for (name, spec) in &ir.mcp_servers {
                if ir.lint_policy.retired_mcp_servers.contains(name) {
                    continue;
                }
                let mut srv_tbl = toml::map::Map::new();
                srv_tbl.insert("command".into(), toml::Value::String(spec.command.clone()));
                if !spec.args.is_empty() {
                    srv_tbl.insert(
                        "args".into(),
                        toml::Value::Array(
                            spec.args.iter().cloned().map(toml::Value::String).collect(),
                        ),
                    );
                }
                if !spec.env.is_empty() {
                    let mut env_tbl = toml::map::Map::new();
                    for (k, v) in &spec.env {
                        env_tbl.insert(
                            k.clone(),
                            toml::Value::String(env_value_to_string(v, spec.project_as_env, k)),
                        );
                    }
                    srv_tbl.insert("env".into(), toml::Value::Table(env_tbl));
                }
                mcp_tbl.insert(name.clone(), toml::Value::Table(srv_tbl));
            }
            toml_patch.insert("mcp_servers".into(), toml::Value::Table(mcp_tbl));
        }

        if !ir.hooks.is_empty() {
            warnings.push(
                "kimi does not support native lifecycle hooks; hooks were omitted".to_string(),
            );
        }

        let existing = existing_files.get(&config_path).map(Vec::as_slice);
        let config_bytes = merge_toml_table(existing, &config_path, toml_patch)?;
        planned.push(PlannedFile {
            path: config_path,
            content: config_bytes,
            format: FileFormat::Toml,
            allow_symlink: true,
            warnings,
        });

        Ok(planned)
    }
}
