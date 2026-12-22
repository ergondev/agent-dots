//! Provenance trace types powering `agent-dots explain`.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::frontend::Priority;

/// Node identifier type used across the inheritance graph and IR.
pub type NodeId = String;

/// Single provenance event describing a field mutation, tombstone, or skipped overlay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceEvent {
    /// Node ID that declared this contribution.
    pub node_id: NodeId,
    /// Manifest file path that declared this contribution.
    pub source_file: PathBuf,
    /// Optional 1-based line number in `source_file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// Priority tier of this contribution.
    pub priority: Priority,
    /// Operation performed (for example `set`, `override`, `append`, `prepend`, `remove`, `replace`, `tombstone`, `resurrect`, `skip`).
    pub operation: String,
    /// Optional human-readable detail (for example value summary, items, or retirement reason).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Full provenance record for a single canonical key path in [`crate::ir::ResolvedConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceEntry {
    /// Canonical key path (for example `settings.max_context_bytes` or `permissions.allow`).
    pub key_path: String,
    /// Node ID whose declaration won or last mutated this key.
    pub winning_node: NodeId,
    /// Source file path for the winning declaration.
    pub source_file: PathBuf,
    /// Optional 1-based line number in `source_file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// Effective priority of the winning declaration.
    pub priority: Priority,
    /// Operation recorded for the winning declaration.
    pub operation: String,
    /// Optional summary of the winning value or mutation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// All prior or shadowed contributors in evaluation order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<ProvenanceEvent>,
}

impl ProvenanceEntry {
    /// Create a new [`ProvenanceEntry`] from an initial [`ProvenanceEvent`].
    #[must_use]
    pub fn from_event(key_path: impl Into<String>, event: ProvenanceEvent) -> Self {
        Self {
            key_path: key_path.into(),
            winning_node: event.node_id,
            source_file: event.source_file,
            line: event.line,
            priority: event.priority,
            operation: event.operation,
            detail: event.detail,
            history: Vec::new(),
        }
    }

    /// Promote `event` to the current winner, moving the previous winner into `history`.
    pub fn replace_winner(&mut self, event: ProvenanceEvent) {
        let previous = ProvenanceEvent {
            node_id: std::mem::replace(&mut self.winning_node, event.node_id),
            source_file: std::mem::replace(&mut self.source_file, event.source_file),
            line: std::mem::replace(&mut self.line, event.line),
            priority: std::mem::replace(&mut self.priority, event.priority),
            operation: std::mem::replace(&mut self.operation, event.operation),
            detail: std::mem::replace(&mut self.detail, event.detail),
        };
        self.history.push(previous);
    }

    /// Record a shadowed or ignored contribution without changing the current winner.
    pub fn record_shadowed(&mut self, event: ProvenanceEvent) {
        self.history.push(event);
    }
}

/// Record of a node or overlay skipped during selector evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedEntry {
    /// Canonical key path (for example `nodes.role/task-worker` or `overlays[0]`).
    pub key_path: String,
    /// Node ID declaring the skipped block.
    pub node_id: NodeId,
    /// Source file path for the skipped block.
    pub source_file: PathBuf,
    /// Optional 1-based line number in `source_file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// Human-readable reason explaining which selector dimension did not match.
    pub reason: String,
}

/// Deterministic log of all field provenance entries and skipped selector blocks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceLog {
    /// Resolved evaluation order of node IDs from root bases to target leaf.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evaluation_order: Vec<NodeId>,
    /// Per-field provenance records keyed by canonical key path.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub entries: BTreeMap<String, ProvenanceEntry>,
    /// Nodes or overlays skipped because their selectors did not match [`crate::engine::EvalContext`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<SkippedEntry>,
}

impl ProvenanceLog {
    /// Record a winning event for `key_path`, pushing any previous winner into `history`.
    pub fn record_winner(&mut self, key_path: impl Into<String>, event: ProvenanceEvent) {
        let key = key_path.into();
        if let Some(existing) = self.entries.get_mut(&key) {
            existing.replace_winner(event);
        } else {
            self.entries
                .insert(key.clone(), ProvenanceEntry::from_event(key, event));
        }
    }

    /// Record a shadowed contribution for `key_path`.
    pub fn record_shadowed(&mut self, key_path: &str, event: ProvenanceEvent) {
        if let Some(existing) = self.entries.get_mut(key_path) {
            existing.record_shadowed(event);
        }
    }

    /// Record a skipped node or overlay.
    pub fn record_skipped(&mut self, entry: SkippedEntry) {
        self.skipped.push(entry);
    }

    /// Return a filtered view of this provenance log for `agent-dots explain`.
    #[must_use]
    pub fn filtered(&self, key_filter: Option<&str>, include_skipped: bool) -> Self {
        let entries = match key_filter {
            Some(filter) => self
                .entries
                .iter()
                .filter(|(k, _)| key_matches_filter(k, filter))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            None => self.entries.clone(),
        };

        let skipped = if include_skipped {
            match key_filter {
                Some(filter) => self
                    .skipped
                    .iter()
                    .filter(|s| key_matches_filter(&s.key_path, filter))
                    .cloned()
                    .collect(),
                None => self.skipped.clone(),
            }
        } else {
            Vec::new()
        };

        Self {
            evaluation_order: self.evaluation_order.clone(),
            entries,
            skipped,
        }
    }
}

fn key_matches_filter(key_path: &str, filter: &str) -> bool {
    if key_path == filter {
        return true;
    }
    if let Some(rest) = key_path.strip_prefix(filter) {
        return rest.starts_with('.') || rest.starts_with('[');
    }
    false
}

/// Format priority as a lowercase label for display output.
#[must_use]
pub const fn priority_label(priority: Priority) -> &'static str {
    match priority {
        Priority::Default => "default",
        Priority::Normal => "normal",
        Priority::Force => "force",
    }
}

impl fmt::Display for ProvenanceEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}", self.node_id, self.source_file.display())?;
        if let Some(line) = self.line {
            write!(f, ":{line}")?;
        }
        write!(
            f,
            ") [priority={}, op={}]",
            priority_label(self.priority),
            self.operation
        )?;
        if let Some(detail) = &self.detail {
            write!(f, " {detail}")?;
        }
        Ok(())
    }
}
