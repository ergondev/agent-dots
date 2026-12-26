//! Pure harness adapters projecting canonical IR into harness-specific target files.

pub mod antigravity;
pub mod claude;
pub mod codex;
pub mod crush;
pub mod dotfile;
pub mod gemini;
pub mod grok;
pub mod kimi;
pub mod opencode;
pub mod pi;
pub mod plugins;
pub mod zcode;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};

use crate::frontend::EnvValue;
use crate::ir::{InstructionSection, ResolvedConfig};

pub use antigravity::AntigravityAdapter;
pub use claude::ClaudeAdapter;
pub use codex::CodexAdapter;
pub use crush::CrushAdapter;
pub use dotfile::{extract_planned_mode, project_dotfiles};
pub use gemini::GeminiAdapter;
pub use grok::GrokAdapter;
pub use kimi::KimiAdapter;
pub use opencode::OpenCodeAdapter;
pub use pi::PiAdapter;
pub use plugins::{default_plugin_target_dir, default_skill_target_dir, project_bundles};
pub use zcode::ZCodeAdapter;

/// Scope controlling where harness output files are written relative to `target_dir`.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum TargetScope {
    /// Write harness files at the project root (default, backward-compatible).
    #[default]
    Project,
    /// Write harness files into each harness's user home subdirectory.
    User,
}

/// Format of a projected target file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileFormat {
    Markdown,
    Json,
    Toml,
}

/// Capability flags describing what a harness natively supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityFlags {
    pub supports_ask: bool,
    pub supports_symlink: bool,
    pub supports_project_scope: bool,
    pub max_memory_bytes: Option<usize>,
}

/// A single projected file produced by a [`HarnessAdapter`] without touching disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedFile {
    pub path: PathBuf,
    pub content: Vec<u8>,
    pub format: FileFormat,
    pub allow_symlink: bool,
    pub warnings: Vec<String>,
}

/// Errors returned by harness adapters during projection or surgical merge.
#[derive(Debug, thiserror::Error)]
pub enum AdapterError {
    #[error("failed to parse existing JSON at {path}: {source}")]
    InvalidExistingJson {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },

    #[error("failed to serialize JSON for {path}: {source}")]
    JsonSerialize {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },

    #[error("failed to parse existing TOML at {path}: {source}")]
    InvalidExistingToml {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },

    #[error("failed to serialize TOML for {path}: {source}")]
    TomlSerialize {
        path: PathBuf,
        #[source]
        source: toml::ser::Error,
    },

    #[error(
        "memory output for {harness} at {path} is {actual_bytes} bytes, exceeding ceiling {max_bytes}"
    )]
    MemoryCapExceeded {
        harness: &'static str,
        path: PathBuf,
        actual_bytes: usize,
        max_bytes: usize,
    },

    #[error("unknown harness adapter '{name}'")]
    UnknownAdapter { name: String },
}

/// Pure adapter transforming canonical [`ResolvedConfig`] into planned target files.
pub trait HarnessAdapter: Send + Sync {
    /// Canonical lowercase adapter identifier (for example `"claude"`).
    fn name(&self) -> &'static str;

    /// Capability flags advertised by this harness.
    fn capabilities(&self) -> CapabilityFlags;

    /// Project canonical IR into planned target files without performing disk writes.
    fn project(
        &self,
        ir: &ResolvedConfig,
        existing_files: &BTreeMap<PathBuf, Vec<u8>>,
    ) -> Result<Vec<PlannedFile>, AdapterError>;
}

/// Registry mapping adapter names to [`HarnessAdapter`] implementations.
#[derive(Default)]
pub struct AdapterRegistry {
    adapters: BTreeMap<&'static str, Box<dyn HarnessAdapter>>,
}

impl AdapterRegistry {
    /// Create an empty [`AdapterRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an [`AdapterRegistry`] pre-populated with all 10 built-in harness adapters.
    #[must_use]
    pub fn with_defaults() -> Self {
        let mut registry = Self::new();
        registry.register(Box::new(AntigravityAdapter::new()));
        registry.register(Box::new(ClaudeAdapter::new()));
        registry.register(Box::new(CodexAdapter::new()));
        registry.register(Box::new(CrushAdapter::new()));
        registry.register(Box::new(GeminiAdapter::new()));
        registry.register(Box::new(GrokAdapter::new()));
        registry.register(Box::new(KimiAdapter::new()));
        registry.register(Box::new(OpenCodeAdapter::new()));
        registry.register(Box::new(PiAdapter::new()));
        registry.register(Box::new(ZCodeAdapter::new()));
        registry
    }

    /// Register a harness adapter under its canonical [`HarnessAdapter::name`].
    pub fn register(&mut self, adapter: Box<dyn HarnessAdapter>) {
        self.adapters.insert(adapter.name(), adapter);
    }

    /// Look up an adapter by name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&dyn HarnessAdapter> {
        self.adapters.get(name).map(AsRef::as_ref)
    }

    /// Return the sorted list of registered adapter names.
    #[must_use]
    pub fn names(&self) -> Vec<&'static str> {
        self.adapters.keys().copied().collect()
    }
}

/// Remap a relative harness output path according to `scope`.
///
/// In [`TargetScope::Project`] (default), paths are returned unchanged.
/// In [`TargetScope::User`], top-level harness files are placed inside each harness's
/// user home subdirectory.
#[must_use]
pub fn scope_target_path(harness: &str, rel_path: &Path, scope: TargetScope) -> PathBuf {
    if scope == TargetScope::Project || rel_path.is_absolute() {
        return rel_path.to_path_buf();
    }
    let Some(s) = rel_path.to_str() else {
        return rel_path.to_path_buf();
    };
    match (harness, s) {
        ("claude", "CLAUDE.md") => PathBuf::from(".claude/CLAUDE.md"),
        ("codex", "AGENTS.md") => PathBuf::from(".codex/AGENTS.md"),
        ("codex", "config.toml") => PathBuf::from(".codex/config.toml"),
        ("codex", "hooks.json") => PathBuf::from(".codex/hooks.json"),
        ("gemini", "GEMINI.md") => PathBuf::from(".gemini/GEMINI.md"),
        ("opencode", "AGENTS.md") => PathBuf::from(".config/opencode/AGENTS.md"),
        ("opencode", "opencode.json") => PathBuf::from(".config/opencode/opencode.json"),
        ("kimi", "AGENTS.md") => PathBuf::from(".kimi/AGENTS.md"),
        ("crush", "CRUSH.md") => PathBuf::from(".crush/CRUSH.md"),
        ("crush", ".crush.json") => PathBuf::from(".crush/.crush.json"),
        _ => rel_path.to_path_buf(),
    }
}

/// Render Markdown instruction sections deterministically.
#[must_use]
pub fn render_markdown(instructions: &[InstructionSection]) -> String {
    let mut out = String::new();
    for (idx, section) in instructions.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if let Some(heading) = &section.heading {
            let trimmed = heading.trim();
            if !trimmed.is_empty() {
                if !trimmed.starts_with('#') {
                    out.push_str("## ");
                }
                out.push_str(trimmed);
                out.push('\n');
                out.push('\n');
            }
        }
        out.push_str(section.content.trim_end());
        out.push('\n');
    }
    out
}

/// Format an environment variable value for projection without exposing plaintext secrets.
#[must_use]
pub fn env_value_to_string(value: &EnvValue, project_as_env: bool, key: &str) -> String {
    match value {
        EnvValue::Literal(s) => s.clone(),
        EnvValue::Secret(secret_ref) => {
            if project_as_env {
                format!("${{{key}}}")
            } else {
                format!("secret://{}/{}", secret_ref.store, secret_ref.key)
            }
        }
    }
}

/// Build a JSON map of MCP servers from canonical IR.
#[must_use]
pub fn mcp_servers_to_json(ir: &ResolvedConfig) -> JsonMap<String, JsonValue> {
    let mut servers = JsonMap::new();
    for (name, spec) in &ir.mcp_servers {
        let mut entry = JsonMap::new();
        entry.insert("command".into(), JsonValue::String(spec.command.clone()));
        if !spec.args.is_empty() {
            entry.insert(
                "args".into(),
                JsonValue::Array(spec.args.iter().cloned().map(JsonValue::String).collect()),
            );
        }
        if !spec.env.is_empty() {
            let mut env_map = JsonMap::new();
            for (k, v) in &spec.env {
                env_map.insert(
                    k.clone(),
                    JsonValue::String(env_value_to_string(v, spec.project_as_env, k)),
                );
            }
            entry.insert("env".into(), JsonValue::Object(env_map));
        }
        servers.insert(name.clone(), JsonValue::Object(entry));
    }
    servers
}

/// Perform a format-aware JSON surgical merge, preserving unmanaged keys from `existing`.
pub fn merge_json_object(
    existing: Option<&[u8]>,
    path: &Path,
    patch: JsonMap<String, JsonValue>,
) -> Result<Vec<u8>, AdapterError> {
    let mut root = match existing {
        Some(bytes) if !bytes.is_empty() => {
            let value: JsonValue = serde_json::from_slice(bytes).map_err(|source| {
                AdapterError::InvalidExistingJson {
                    path: path.to_path_buf(),
                    source,
                }
            })?;
            match value {
                JsonValue::Object(map) => map,
                _ => JsonMap::new(),
            }
        }
        _ => JsonMap::new(),
    };

    for (key, value) in patch {
        root.insert(key, value);
    }

    let mut rendered = serde_json::to_vec_pretty(&JsonValue::Object(root)).map_err(|source| {
        AdapterError::JsonSerialize {
            path: path.to_path_buf(),
            source,
        }
    })?;
    rendered.push(b'\n');
    Ok(rendered)
}

/// Perform a format-aware TOML surgical merge, preserving unmanaged tables and keys.
pub fn merge_toml_table(
    existing: Option<&[u8]>,
    path: &Path,
    patch: toml::map::Map<String, toml::Value>,
) -> Result<Vec<u8>, AdapterError> {
    let mut root = match existing {
        Some(bytes) if !bytes.is_empty() => {
            let text = String::from_utf8_lossy(bytes);
            let value: toml::Value =
                toml::from_str(&text).map_err(|source| AdapterError::InvalidExistingToml {
                    path: path.to_path_buf(),
                    source,
                })?;
            match value {
                toml::Value::Table(map) => map,
                _ => toml::map::Map::new(),
            }
        }
        _ => toml::map::Map::new(),
    };

    merge_toml_maps(&mut root, patch);

    let rendered = toml::to_string_pretty(&toml::Value::Table(root)).map_err(|source| {
        AdapterError::TomlSerialize {
            path: path.to_path_buf(),
            source,
        }
    })?;
    Ok(rendered.into_bytes())
}

fn merge_toml_maps(
    target: &mut toml::map::Map<String, toml::Value>,
    patch: toml::map::Map<String, toml::Value>,
) {
    for (key, value) in patch {
        match (target.get_mut(&key), value) {
            (Some(toml::Value::Table(existing_tbl)), toml::Value::Table(patch_tbl)) => {
                merge_toml_maps(existing_tbl, patch_tbl);
            }
            (_, other) => {
                target.insert(key, other);
            }
        }
    }
}

/// Ensure a rendered Markdown buffer does not exceed `max_bytes`.
pub fn check_memory_cap(
    harness: &'static str,
    path: &Path,
    bytes: &[u8],
    max_bytes: usize,
) -> Result<(), AdapterError> {
    if bytes.len() > max_bytes {
        return Err(AdapterError::MemoryCapExceeded {
            harness,
            path: path.to_path_buf(),
            actual_bytes: bytes.len(),
            max_bytes,
        });
    }
    Ok(())
}
