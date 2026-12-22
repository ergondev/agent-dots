//! OO inheritance resolution engine: DAG loader, Kahn topological sort, selector evaluation,
//! typed priority merge, conflict diagnostics, and provenance tracing.

pub mod graph;
pub mod merge;
pub mod selector;

use std::fmt;
use std::path::{Path, PathBuf};

use crate::frontend::{FrontendError, FrontendRegistry, Priority, TrustZone};
use crate::ir::provenance::priority_label;
use crate::ir::{NodeId, ResolvedConfig};

pub use graph::{LinearizedGraph, LoadedNode, NodeGraph};
pub use selector::{EvalContext, SelectorMatch};

/// Diagnostic details for a same-priority sibling conflict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictDetail {
    pub key_path: String,
    pub first_node: NodeId,
    pub first_file: PathBuf,
    pub second_node: NodeId,
    pub second_file: PathBuf,
    pub priority: Priority,
    pub hint: String,
}

impl fmt::Display for ConflictDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "same-priority conflict at '{}' (priority={}): '{}' ({}) vs '{}' ({}); hint: {}",
            self.key_path,
            priority_label(self.priority),
            self.first_node,
            self.first_file.display(),
            self.second_node,
            self.second_file.display(),
            self.hint
        )
    }
}

/// Errors produced during inheritance graph loading and resolution (exit code `4` per RFC).
#[derive(Debug, thiserror::Error)]
pub enum ResolutionError {
    #[error("failed to read manifest directory {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("manifest parse error: {0}")]
    Frontend(#[from] FrontendError),

    #[error("duplicate node id '{node_id}' declared in both {} and {}", first.display(), second.display())]
    DuplicateNodeId {
        node_id: NodeId,
        first: PathBuf,
        second: PathBuf,
    },

    #[error("target node '{node_id}' not found in manifest graph")]
    TargetNodeNotFound { node_id: NodeId },

    #[error("node '{node_id}' ({}) extends missing parent '{parent_id}'", source_file.display())]
    MissingParent {
        node_id: NodeId,
        source_file: PathBuf,
        parent_id: NodeId,
    },

    #[error("inheritance cycle detected: {}", format_cycle(cycle))]
    CycleDetected { cycle: Vec<NodeId> },

    #[error(
        "trust-zone violation: public node '{child_id}' ({child_zone:?}) at {} cannot extend private node '{parent_id}' ({parent_zone:?})",
        source_file.display()
    )]
    TrustZoneViolation {
        child_id: NodeId,
        child_zone: TrustZone,
        parent_id: NodeId,
        parent_zone: TrustZone,
        source_file: PathBuf,
    },

    #[error("{0}")]
    Conflict(Box<ConflictDetail>),
}

fn format_cycle(cycle: &[NodeId]) -> String {
    if cycle.is_empty() {
        "<empty cycle>".to_owned()
    } else {
        cycle.join(" -> ")
    }
}

/// Top-level orchestrator for loading manifests and resolving a target node into [`ResolvedConfig`].
#[derive(Debug, Clone)]
pub struct Resolver {
    registry: FrontendRegistry,
}

impl Default for Resolver {
    fn default() -> Self {
        Self::new()
    }
}

impl Resolver {
    /// Create a [`Resolver`] using the default TOML, YAML, and JSON frontends.
    #[must_use]
    pub fn new() -> Self {
        Self {
            registry: FrontendRegistry::with_defaults(),
        }
    }

    /// Create a [`Resolver`] with a custom [`FrontendRegistry`].
    #[must_use]
    pub fn with_registry(registry: FrontendRegistry) -> Self {
        Self { registry }
    }

    /// Load all manifest files under `config_dir` into a [`NodeGraph`].
    pub fn load_dir(&self, config_dir: &Path) -> Result<NodeGraph, ResolutionError> {
        NodeGraph::load_dir(config_dir, &self.registry)
    }

    /// Load manifest files from `config_dir` and any `overlay_dirs` into a single [`NodeGraph`].
    pub fn load_dirs(
        &self,
        config_dir: &Path,
        overlay_dirs: &[PathBuf],
    ) -> Result<NodeGraph, ResolutionError> {
        let mut roots: Vec<&Path> = Vec::with_capacity(1 + overlay_dirs.len());
        roots.push(config_dir);
        for dir in overlay_dirs {
            roots.push(dir.as_path());
        }
        NodeGraph::load_dirs(&roots, &self.registry)
    }

    /// Load manifests from `config_dir` and resolve `target_node` under `context`.
    pub fn resolve_dir(
        &self,
        config_dir: &Path,
        target_node: &str,
        context: &EvalContext,
    ) -> Result<ResolvedConfig, ResolutionError> {
        let graph = self.load_dir(config_dir)?;
        self.resolve_graph(&graph, target_node, context)
    }

    /// Load manifests from `config_dir` and `overlay_dirs` and resolve `target_node` under `context`.
    pub fn resolve_dirs(
        &self,
        config_dir: &Path,
        overlay_dirs: &[PathBuf],
        target_node: &str,
        context: &EvalContext,
    ) -> Result<ResolvedConfig, ResolutionError> {
        let graph = self.load_dirs(config_dir, overlay_dirs)?;
        self.resolve_graph(&graph, target_node, context)
    }

    /// Resolve `target_node` inside an already-loaded [`NodeGraph`] under `context`.
    pub fn resolve_graph(
        &self,
        graph: &NodeGraph,
        target_node: &str,
        context: &EvalContext,
    ) -> Result<ResolvedConfig, ResolutionError> {
        let linearized = graph.linearize(target_node)?;
        merge::merge_graph(&linearized, context)
    }
}

/// Render human-readable `agent-dots explain` output for `resolved`.
pub fn format_explain_text(
    resolved: &ResolvedConfig,
    key_filter: Option<&str>,
    show_skipped: bool,
) -> String {
    let mut out = String::new();
    let filtered = resolved.provenance.filtered(key_filter, show_skipped);

    let _ = fmt::Write::write_fmt(
        &mut out,
        format_args!("Target node: {}\n", resolved.target_node),
    );
    let _ = fmt::Write::write_fmt(
        &mut out,
        format_args!(
            "Evaluation order: {}\n",
            filtered.evaluation_order.join(" -> ")
        ),
    );

    if filtered.entries.is_empty() {
        if let Some(filter) = key_filter {
            let _ = fmt::Write::write_fmt(
                &mut out,
                format_args!("No provenance entries matched key filter '{filter}'.\n"),
            );
        } else {
            out.push_str("No resolved fields.\n");
        }
    } else {
        out.push_str("\nProvenance:\n");
        for (key, entry) in &filtered.entries {
            let _ = fmt::Write::write_fmt(
                &mut out,
                format_args!(
                    "  {key}\n    winner: {} ({}",
                    entry.winning_node,
                    entry.source_file.display()
                ),
            );
            if let Some(line) = entry.line {
                let _ = fmt::Write::write_fmt(&mut out, format_args!(":{line}"));
            }
            let _ = fmt::Write::write_fmt(
                &mut out,
                format_args!(
                    ") [priority={}, op={}]",
                    priority_label(entry.priority),
                    entry.operation
                ),
            );
            if let Some(detail) = &entry.detail {
                let _ = fmt::Write::write_fmt(&mut out, format_args!(" {detail}"));
            }
            out.push('\n');

            for prev in &entry.history {
                let _ = fmt::Write::write_fmt(&mut out, format_args!("    history: {prev}\n"));
            }
        }
    }

    if show_skipped {
        out.push_str("\nSkipped blocks:\n");
        if filtered.skipped.is_empty() {
            out.push_str("  (none)\n");
        } else {
            for skipped in &filtered.skipped {
                let _ = fmt::Write::write_fmt(
                    &mut out,
                    format_args!("  {} ({}", skipped.key_path, skipped.source_file.display()),
                );
                if let Some(line) = skipped.line {
                    let _ = fmt::Write::write_fmt(&mut out, format_args!(":{line}"));
                }
                let _ = fmt::Write::write_fmt(&mut out, format_args!("): {}\n", skipped.reason));
            }
        }
    }

    out
}
