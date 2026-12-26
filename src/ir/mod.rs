//! Canonical Intermediate Representation (`ResolvedConfig`) produced by the inheritance engine.

pub mod provenance;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::engine::EvalContext;
use crate::frontend::{BundleFile, EnvValue, HookStage, ListOp, ScalarValue, TrustZone};

pub use provenance::{NodeId, ProvenanceEntry, ProvenanceEvent, ProvenanceLog, SkippedEntry};

/// Resolved permission allow/deny/ask lists.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionSet {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ask: Vec<String>,
}

/// Resolved Markdown instruction section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionSection {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heading: Option<String>,
    pub content: String,
}

/// Resolved harness hook specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookSpec {
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matcher: Option<String>,
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
}

/// Resolved MCP server specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServerSpec {
    pub command: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, EnvValue>,
    #[serde(default)]
    pub project_as_env: bool,
}

/// Resolved managed dotfile specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DotfileSpec {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<ListOp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_zone: Option<TrustZone>,
}

/// Resolved package or tool installer hook specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageHookSpec {
    pub name: String,
    pub check_cmd: String,
    pub install_cmd: String,
    #[serde(default)]
    pub stage: HookStage,
}

/// Built-in lint policy derived from resolved settings and defaults.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_context_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub retired_plugins: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub retired_mcp_servers: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub retired_hooks: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub retired_dotfiles: BTreeSet<String>,
}

/// Resolved plugin directory-tree bundle ready for harness projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginBundleSpec {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_dir: Option<String>,
    #[serde(default)]
    pub copy_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_zone: Option<TrustZone>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<BundleFile>,
}

/// Resolved skill directory-tree bundle ready for harness projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillBundleSpec {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_dir: Option<String>,
    #[serde(default)]
    pub copy_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_zone: Option<TrustZone>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<BundleFile>,
}

/// Canonical, deterministic Intermediate Representation produced by the inheritance engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedConfig {
    pub target_node: NodeId,
    pub eval_context: EvalContext,
    pub trust_zone: TrustZone,
    pub settings: BTreeMap<String, ScalarValue>,
    pub instructions: Vec<InstructionSection>,
    pub permissions: PermissionSet,
    pub plugins: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub plugin_bundles: BTreeMap<String, PluginBundleSpec>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub skills: BTreeMap<String, SkillBundleSpec>,
    pub hooks: BTreeMap<String, HookSpec>,
    pub mcp_servers: BTreeMap<String, McpServerSpec>,
    pub dotfiles: BTreeMap<String, DotfileSpec>,
    pub package_hooks: Vec<PackageHookSpec>,
    pub lint_policy: LintPolicy,
    pub provenance: ProvenanceLog,
}

impl ResolvedConfig {
    /// Return a clone with source file paths stripped from provenance for format-parity checks.
    #[must_use]
    pub fn without_source_paths(&self) -> Self {
        let mut cloned = self.clone();
        for entry in cloned.provenance.entries.values_mut() {
            entry.source_file = std::path::PathBuf::new();
            entry.line = None;
            for ev in &mut entry.history {
                ev.source_file = std::path::PathBuf::new();
                ev.line = None;
            }
        }
        for skipped in &mut cloned.provenance.skipped {
            skipped.source_file = std::path::PathBuf::new();
            skipped.line = None;
        }
        cloned
    }
}
