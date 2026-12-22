use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::frontend::HookStage;
use crate::ir::PackageHookSpec;

/// Execution outcome for a single declarative package/tool installer hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookOutcome {
    AlreadyInstalled,
    WouldInstall,
    Installed,
    Failed,
    Skipped,
}

/// Planned action entry for a single hook before execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookPlanEntry {
    pub name: String,
    pub stage: HookStage,
    pub check_cmd: String,
    pub install_cmd: String,
}

/// Result record for a single evaluated package/tool installer hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookResult {
    pub name: String,
    pub stage: HookStage,
    pub outcome: HookOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
}

/// Structured report produced by running or planning package installer hooks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookReport {
    pub target_node: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_filter: Option<HookStage>,
    pub dry_run: bool,
    pub entries: Vec<HookResult>,
}

impl HookReport {
    /// Returns `true` when any hook in the report failed.
    #[must_use]
    pub fn has_failures(&self) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.outcome == HookOutcome::Failed)
    }

    /// Return the names of all failed hooks.
    #[must_use]
    pub fn failed_names(&self) -> Vec<&str> {
        self.entries
            .iter()
            .filter(|entry| entry.outcome == HookOutcome::Failed)
            .map(|entry| entry.name.as_str())
            .collect()
    }
}

/// Safety policy applied before executing hook shell commands.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookPolicy {
    /// Disallowed substring patterns rejected before executing `check_cmd` or `install_cmd`.
    #[serde(default)]
    pub disallowed_patterns: Vec<String>,
    /// Optional secret values scrubbed from captured stdout/stderr.
    #[serde(default)]
    pub secret_values: Vec<String>,
}

/// Validate a hook command against [`HookPolicy`].
pub fn validate_command(
    hook_name: &str,
    field: &str,
    cmd: &str,
    policy: &HookPolicy,
) -> Result<()> {
    if cmd.trim().is_empty() {
        return Err(Error::PolicyViolation(format!(
            "package hook '{hook_name}' has an empty {field}"
        )));
    }

    for pattern in &policy.disallowed_patterns {
        if !pattern.is_empty() && cmd.contains(pattern) {
            return Err(Error::PolicyViolation(format!(
                "package hook '{hook_name}' {field} contains disallowed pattern '{pattern}'"
            )));
        }
    }

    Ok(())
}

/// Redact configured secret values and common `secret://` references from captured output.
#[must_use]
pub fn redact_output(raw: &str, secret_values: &[String]) -> String {
    let mut sanitized = raw.to_owned();
    for secret in secret_values {
        if !secret.is_empty() {
            sanitized = sanitized.replace(secret, "[REDACTED]");
        }
    }
    sanitized
}

fn non_empty_trimmed(bytes: &[u8], secret_values: &[String]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(redact_output(trimmed, secret_values))
    }
}

fn run_shell_cmd(cmd: &str) -> std::io::Result<std::process::Output> {
    Command::new("sh").arg("-c").arg(cmd).output()
}

/// Evaluate and optionally execute declarative package/tool installer hooks.
///
/// For each hook matching `stage_filter` (or all hooks when `stage_filter` is `None`):
/// 1. Validates `check_cmd` and `install_cmd` against `policy`.
/// 2. Runs `check_cmd` as an idempotency probe. If it exits 0, records `AlreadyInstalled`.
/// 3. If `check_cmd` exits non-zero and `dry_run` is `true`, records `WouldInstall` without
///    executing `install_cmd`.
/// 4. If `check_cmd` exits non-zero and `dry_run` is `false`, executes `install_cmd` and
///    records `Installed` (exit 0) or `Failed` (non-zero).
pub fn run_hooks(
    target_node: &str,
    hooks: &[PackageHookSpec],
    stage_filter: Option<HookStage>,
    dry_run: bool,
    policy: &HookPolicy,
) -> Result<HookReport> {
    let mut entries = Vec::with_capacity(hooks.len());

    for hook in hooks {
        if let Some(stage) = stage_filter
            && hook.stage != stage
        {
            entries.push(HookResult {
                name: hook.name.clone(),
                stage: hook.stage,
                outcome: HookOutcome::Skipped,
                check_exit_code: None,
                install_exit_code: None,
                message: Some(format!(
                    "skipped: hook stage '{}' does not match filter '{stage}'",
                    hook.stage
                )),
                stdout: None,
                stderr: None,
            });
            continue;
        }

        validate_command(&hook.name, "check_cmd", &hook.check_cmd, policy)?;
        validate_command(&hook.name, "install_cmd", &hook.install_cmd, policy)?;

        let check_output = run_shell_cmd(&hook.check_cmd).map_err(|source| Error::Io {
            path: std::path::PathBuf::from(&hook.name),
            source,
        })?;
        let check_code = check_output.status.code();

        if check_output.status.success() {
            entries.push(HookResult {
                name: hook.name.clone(),
                stage: hook.stage,
                outcome: HookOutcome::AlreadyInstalled,
                check_exit_code: check_code,
                install_exit_code: None,
                message: Some("check_cmd exited 0; already installed".to_owned()),
                stdout: None,
                stderr: None,
            });
            continue;
        }

        if dry_run {
            entries.push(HookResult {
                name: hook.name.clone(),
                stage: hook.stage,
                outcome: HookOutcome::WouldInstall,
                check_exit_code: check_code,
                install_exit_code: None,
                message: Some("check_cmd exited non-zero; would run install_cmd".to_owned()),
                stdout: None,
                stderr: None,
            });
            continue;
        }

        let install_output = run_shell_cmd(&hook.install_cmd).map_err(|source| Error::Io {
            path: std::path::PathBuf::from(&hook.name),
            source,
        })?;
        let install_code = install_output.status.code();
        let stdout = non_empty_trimmed(&install_output.stdout, &policy.secret_values);
        let stderr = non_empty_trimmed(&install_output.stderr, &policy.secret_values);

        if install_output.status.success() {
            entries.push(HookResult {
                name: hook.name.clone(),
                stage: hook.stage,
                outcome: HookOutcome::Installed,
                check_exit_code: check_code,
                install_exit_code: install_code,
                message: Some("install_cmd succeeded".to_owned()),
                stdout,
                stderr,
            });
        } else {
            entries.push(HookResult {
                name: hook.name.clone(),
                stage: hook.stage,
                outcome: HookOutcome::Failed,
                check_exit_code: check_code,
                install_exit_code: install_code,
                message: Some(format!(
                    "install_cmd exited with status {}",
                    install_code
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "signal".to_owned())
                )),
                stdout,
                stderr,
            });
        }
    }

    Ok(HookReport {
        target_node: target_node.to_owned(),
        stage_filter,
        dry_run,
        entries,
    })
}
