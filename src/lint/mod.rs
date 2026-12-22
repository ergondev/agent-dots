//! Built-in policy lint gate (byte/token caps, permissions, Markdown links, secret leak guard).

pub mod budget;
pub mod links;
pub mod permissions;
pub mod secrets;

use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::ir::ResolvedConfig;

/// Severity level for a lint diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LintSeverity {
    Warning,
    Error,
}

impl fmt::Display for LintSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Warning => f.write_str("warning"),
            Self::Error => f.write_str("error"),
        }
    }
}

/// Single diagnostic emitted by a lint rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintDiagnostic {
    pub severity: LintSeverity,
    pub rule: String,
    pub target: String,
    pub message: String,
}

impl LintDiagnostic {
    /// Construct a new [`LintDiagnostic`].
    #[must_use]
    pub fn new(
        severity: LintSeverity,
        rule: impl Into<String>,
        target: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity,
            rule: rule.into(),
            target: target.into(),
            message: message.into(),
        }
    }

    /// Return `true` if this diagnostic is an error.
    #[must_use]
    pub fn is_error(&self) -> bool {
        self.severity == LintSeverity::Error
    }
}

impl fmt::Display for LintDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} ({}): {}",
            self.severity, self.rule, self.target, self.message
        )
    }
}

/// Aggregated result of running the lint gate on a [`ResolvedConfig`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintReport {
    pub diagnostics: Vec<LintDiagnostic>,
}

impl LintReport {
    /// Return `true` if any diagnostic has [`LintSeverity::Error`].
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.diagnostics.iter().any(LintDiagnostic::is_error)
    }

    /// Count error-level diagnostics.
    #[must_use]
    pub fn error_count(&self) -> usize {
        self.diagnostics.iter().filter(|d| d.is_error()).count()
    }

    /// Count warning-level diagnostics.
    #[must_use]
    pub fn warning_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == LintSeverity::Warning)
            .count()
    }

    /// Convert this report into `Err(Error::LintFailure(..))` if any errors are present.
    pub fn into_result(self) -> Result<Self, Error> {
        if self.has_errors() {
            Err(Error::LintFailure(self.to_string()))
        } else {
            Ok(self)
        }
    }
}

impl fmt::Display for LintReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (idx, diag) in self.diagnostics.iter().enumerate() {
            if idx > 0 {
                f.write_str("; ")?;
            }
            write!(f, "{diag}")?;
        }
        Ok(())
    }
}

/// Orchestrator for all built-in lint validators.
#[derive(Debug, Clone, Default)]
pub struct LintRunner {
    /// Optional base directory for resolving relative Markdown links.
    pub base_dir: Option<PathBuf>,
    /// Disallowed private URL substrings checked on public-tagged nodes.
    pub disallowed_private_urls: Vec<String>,
}

impl LintRunner {
    /// Create a new [`LintRunner`] with default settings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the base directory for Markdown link resolution.
    #[must_use]
    pub fn with_base_dir(mut self, base_dir: impl Into<PathBuf>) -> Self {
        self.base_dir = Some(base_dir.into());
        self
    }

    /// Configure disallowed private URL patterns for public-tagged nodes.
    #[must_use]
    pub fn with_disallowed_private_urls(mut self, patterns: Vec<String>) -> Self {
        self.disallowed_private_urls = patterns;
        self
    }

    /// Run all built-in lint rules against `config` and return the aggregated [`LintReport`].
    #[must_use]
    pub fn run(&self, config: &ResolvedConfig) -> LintReport {
        let mut diagnostics = Vec::new();
        diagnostics.extend(budget::check_budget(config));
        diagnostics.extend(permissions::check_permissions(config));
        diagnostics.extend(links::check_links(config, self.base_dir.as_deref()));
        diagnostics.extend(secrets::check_secrets(
            config,
            &self.disallowed_private_urls,
        ));
        LintReport { diagnostics }
    }

    /// Run all built-in lint rules and return `Err(Error::LintFailure)` (exit code 5) on errors.
    pub fn enforce(&self, config: &ResolvedConfig) -> Result<LintReport, Error> {
        self.run(config).into_result()
    }
}
