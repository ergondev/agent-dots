//! Secret-safe structured JSON audit logging for the MCP server.
//!
//! Audit records never contain raw bearer tokens or token SHA-256 digests.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::mcp::auth::{McpPrincipal, McpTrustZone};

/// Structured audit record emitted for every MCP HTTP request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAuditRecord {
    pub timestamp_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_zone: Option<McpTrustZone>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub decision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<String>,
    pub status_code: u16,
    pub duration_ms: u64,
}

impl McpAuditRecord {
    /// Construct a new [`McpAuditRecord`] stamped with the current UTC epoch milliseconds.
    #[must_use]
    pub fn new(
        principal: Option<&McpPrincipal>,
        method: impl Into<String>,
        decision: impl Into<String>,
        status_code: u16,
        duration_ms: u64,
    ) -> Self {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);

        Self {
            timestamp_ms,
            token_id: principal.map(|p| p.token_id.clone()),
            trust_zone: principal.map(|p| p.trust_zone),
            org: principal.map(|p| p.org.clone()),
            workspace: principal.map(|p| p.workspace.clone()),
            pod: principal.and_then(|p| p.pod.clone()),
            agent: principal.map(|p| p.agent.clone()),
            method: method.into(),
            tool: None,
            target: None,
            decision: decision.into(),
            matched_rule: None,
            status_code,
            duration_ms,
        }
    }

    /// Attach tool name.
    #[must_use]
    pub fn with_tool(mut self, tool: Option<String>) -> Self {
        self.tool = tool;
        self
    }

    /// Attach ACL target scope.
    #[must_use]
    pub fn with_target(mut self, target: Option<String>) -> Self {
        self.target = target;
        self
    }

    /// Attach matched ACL rule ID.
    #[must_use]
    pub fn with_matched_rule(mut self, matched_rule: Option<String>) -> Self {
        self.matched_rule = matched_rule;
        self
    }
}

/// Sink receiving structured [`McpAuditRecord`] events.
pub trait AuditSink: Send + Sync {
    fn record(&self, entry: &McpAuditRecord);
}

/// Audit sink writing compact JSON lines to stderr.
#[derive(Debug, Default)]
pub struct StderrAuditSink;

impl AuditSink for StderrAuditSink {
    fn record(&self, entry: &McpAuditRecord) {
        if let Ok(line) = serde_json::to_string(entry) {
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(stderr, "{line}");
        }
    }
}

/// Audit sink appending compact JSON lines to a file.
#[derive(Debug)]
pub struct FileAuditSink {
    path: PathBuf,
    lock: Mutex<()>,
}

impl FileAuditSink {
    /// Create a new [`FileAuditSink`] appending to `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            lock: Mutex::new(()),
        }
    }
}

impl AuditSink for FileAuditSink {
    fn record(&self, entry: &McpAuditRecord) {
        let Ok(_guard) = self.lock.lock() else {
            return;
        };
        let Ok(line) = serde_json::to_string(entry) else {
            return;
        };
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(file, "{line}");
        }
    }
}

/// Thread-safe in-memory audit sink for tests and embedded callers.
#[derive(Debug, Default, Clone)]
pub struct MemoryAuditSink {
    entries: Arc<Mutex<Vec<McpAuditRecord>>>,
}

impl MemoryAuditSink {
    /// Create an empty [`MemoryAuditSink`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return a snapshot of all recorded audit entries.
    #[must_use]
    pub fn entries(&self) -> Vec<McpAuditRecord> {
        self.entries.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl AuditSink for MemoryAuditSink {
    fn record(&self, entry: &McpAuditRecord) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.push(entry.clone());
        }
    }
}
