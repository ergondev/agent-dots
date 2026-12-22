//! Codex harness adapter (`AGENTS.md`, `config.toml`, and `hooks.json`).

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::adapter::{
    AdapterError, CapabilityFlags, FileFormat, HarnessAdapter, PlannedFile, check_memory_cap,
    env_value_to_string, merge_json_object, merge_toml_table, render_markdown,
};
use crate::ir::ResolvedConfig;
use crate::sha256_hex;

/// Default memory byte ceiling for `AGENTS.md`.
pub const CODEX_DEFAULT_MAX_MEMORY_BYTES: usize = 16_000;

/// Adapter projecting canonical IR into Codex configuration files.
#[derive(Debug, Default, Clone, Copy)]
pub struct CodexAdapter;

impl CodexAdapter {
    /// Create a new [`CodexAdapter`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Update `projects.<project_path>.trust_level` and `hooks_sha256` inside a TOML table.
    pub fn refresh_trusted_hash(
        table: &mut toml::map::Map<String, toml::Value>,
        project_path: &str,
        hooks_bytes: &[u8],
    ) {
        let digest = sha256_hex(hooks_bytes);
        let projects = table
            .entry("projects".to_string())
            .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
        if let toml::Value::Table(projects_map) = projects {
            let entry = projects_map
                .entry(project_path.to_string())
                .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
            if let toml::Value::Table(entry_map) = entry {
                entry_map.insert(
                    "trust_level".to_string(),
                    toml::Value::String("trusted".to_string()),
                );
                entry_map.insert("hooks_sha256".to_string(), toml::Value::String(digest));
            }
        }
    }
}

impl HarnessAdapter for CodexAdapter {
    fn name(&self) -> &'static str {
        "codex"
    }

    fn capabilities(&self) -> CapabilityFlags {
        CapabilityFlags {
            supports_ask: false,
            supports_symlink: true,
            supports_project_scope: true,
            max_memory_bytes: Some(CODEX_DEFAULT_MAX_MEMORY_BYTES),
        }
    }

    fn project(
        &self,
        ir: &ResolvedConfig,
        existing_files: &BTreeMap<PathBuf, Vec<u8>>,
    ) -> Result<Vec<PlannedFile>, AdapterError> {
        let mut planned = Vec::new();
        let mut config_warnings = Vec::new();

        // 1. AGENTS.md
        let agents_md_path = PathBuf::from("AGENTS.md");
        let md_bytes = render_markdown(&ir.instructions).into_bytes();
        let max_bytes = ir
            .lint_policy
            .max_memory_bytes
            .unwrap_or(CODEX_DEFAULT_MAX_MEMORY_BYTES);
        check_memory_cap(self.name(), &agents_md_path, &md_bytes, max_bytes)?;
        planned.push(PlannedFile {
            path: agents_md_path,
            content: md_bytes,
            format: FileFormat::Markdown,
            allow_symlink: true,
            warnings: Vec::new(),
        });

        // 2. Downgrade `ask` permissions to `deny` (Codex lacks interactive `ask` parity)
        let mut effective_deny = ir.permissions.deny.clone();
        for rule in &ir.permissions.ask {
            config_warnings.push(format!(
                "codex lacks interactive `ask` support; downgraded permission rule '{rule}' to `deny`"
            ));
            if !effective_deny.contains(rule) {
                effective_deny.push(rule.clone());
            }
        }

        // 3. hooks.json (optional, only if hooks exist or file already exists)
        let hooks_path = PathBuf::from("hooks.json");
        let mut hooks_warnings = Vec::new();
        let mut hooks_bytes_for_hash: Option<Vec<u8>> = None;

        if !ir.hooks.is_empty() || existing_files.contains_key(&hooks_path) {
            let mut hooks_by_event: BTreeMap<String, Vec<JsonValue>> = BTreeMap::new();
            for (hook_id, spec) in &ir.hooks {
                if ir.lint_policy.retired_hooks.contains(hook_id) {
                    continue;
                }
                if spec.event == "SessionEnd" {
                    hooks_warnings.push(format!(
                        "codex does not support SessionEnd hooks; omitted hook '{hook_id}'"
                    ));
                    continue;
                }
                let action = match spec.action.as_deref() {
                    Some("ask") => {
                        hooks_warnings.push(format!(
                            "codex lacks interactive `ask` hook support; downgraded hook '{hook_id}' to `deny`"
                        ));
                        Some("deny".to_string())
                    }
                    other => other.map(str::to_string),
                };
                let mut hook_obj = JsonMap::new();
                hook_obj.insert("id".into(), JsonValue::String(hook_id.clone()));
                hook_obj.insert("command".into(), JsonValue::String(spec.command.clone()));
                if let Some(matcher) = &spec.matcher {
                    hook_obj.insert("matcher".into(), JsonValue::String(matcher.clone()));
                }
                if let Some(act) = action {
                    hook_obj.insert("action".into(), JsonValue::String(act));
                }
                hooks_by_event
                    .entry(spec.event.clone())
                    .or_default()
                    .push(JsonValue::Object(hook_obj));
            }
            let hooks_patch: JsonMap<String, JsonValue> = hooks_by_event
                .into_iter()
                .map(|(k, v)| (k, JsonValue::Array(v)))
                .collect();
            let existing = existing_files.get(&hooks_path).map(Vec::as_slice);
            let hooks_bytes = merge_json_object(existing, &hooks_path, hooks_patch)?;
            hooks_bytes_for_hash = Some(hooks_bytes.clone());
            planned.push(PlannedFile {
                path: hooks_path,
                content: hooks_bytes,
                format: FileFormat::Json,
                allow_symlink: true,
                warnings: hooks_warnings,
            });
        }

        // 4. config.toml (format-aware TOML surgical merge)
        let config_path = PathBuf::from("config.toml");
        let mut toml_patch = toml::map::Map::new();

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

        if let Some(hooks_bytes) = &hooks_bytes_for_hash {
            Self::refresh_trusted_hash(&mut toml_patch, &ir.target_node, hooks_bytes);
        }

        let existing = existing_files.get(&config_path).map(Vec::as_slice);
        let config_bytes = merge_toml_table(existing, &config_path, toml_patch)?;
        planned.push(PlannedFile {
            path: config_path,
            content: config_bytes,
            format: FileFormat::Toml,
            allow_symlink: true,
            warnings: config_warnings,
        });

        Ok(planned)
    }
}
