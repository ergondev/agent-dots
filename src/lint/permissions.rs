//! Unsafe permission rule validator (pre-subcommand Bash wildcards and overly broad path globs).

use crate::ir::ResolvedConfig;

use super::{LintDiagnostic, LintSeverity};

/// Validate allow permission rules in `config`.
///
/// Deny rules may intentionally list broad patterns (such as `Bash(rm -rf *)`),
/// so only `allow` and `ask` lists are checked for unsafe wildcards and globs.
#[must_use]
pub fn check_permissions(config: &ResolvedConfig) -> Vec<LintDiagnostic> {
    let mut diagnostics = Vec::new();
    for (idx, rule) in config.permissions.allow.iter().enumerate() {
        let target = format!("permissions.allow[{idx}]");
        if let Some(diag) = validate_permission_rule(rule, &target) {
            diagnostics.push(diag);
        }
    }
    for (idx, rule) in config.permissions.ask.iter().enumerate() {
        let target = format!("permissions.ask[{idx}]");
        if let Some(diag) = validate_permission_rule(rule, &target) {
            diagnostics.push(diag);
        }
    }
    diagnostics
}

/// Validate a single permission rule string.
#[must_use]
pub fn validate_permission_rule(rule: &str, target: &str) -> Option<LintDiagnostic> {
    let trimmed = rule.trim();

    if let Some(inner) = strip_tool_call(trimmed, "Bash")
        && is_pre_subcommand_bash_wildcard(inner)
    {
        return Some(LintDiagnostic::new(
            LintSeverity::Error,
            "permissions/bash-wildcard",
            target,
            format!(
                "unsafe pre-subcommand Bash wildcard '{trimmed}'; specify an explicit subcommand before any wildcard"
            ),
        ));
    }

    for tool in ["Read", "Write", "Edit", "Glob", "Grep"] {
        if let Some(inner) = strip_tool_call(trimmed, tool)
            && is_overly_broad_path_glob(inner)
        {
            return Some(LintDiagnostic::new(
                LintSeverity::Error,
                "permissions/broad-path-glob",
                target,
                format!(
                    "overly broad path glob '{trimmed}'; scope the path to a specific directory"
                ),
            ));
        }
    }

    None
}

fn strip_tool_call<'a>(rule: &'a str, tool: &str) -> Option<&'a str> {
    let rest = rule.strip_prefix(tool)?;
    let inner = rest.strip_prefix('(')?.strip_suffix(')')?;
    Some(inner.trim())
}

/// Return `true` if a `Bash(...)` pattern uses a wildcard without scoping a subcommand.
///
/// Examples rejected:
/// - `Bash(*)`
/// - `Bash(git *)`
/// - `Bash(rm *)`
/// - `Bash(git:* )`
/// - `Bash(sudo *)`
///
/// Examples allowed:
/// - `Bash(cargo test *)`
/// - `Bash(git status)`
/// - `Bash(git diff --stat)`
fn is_pre_subcommand_bash_wildcard(pattern: &str) -> bool {
    let pat = pattern.trim();
    if pat == "*" || pat.is_empty() {
        return true;
    }

    // Handle colon syntax such as `git:*` or `rm:*`.
    let normalised = pat.replace(':', " ");
    let tokens: Vec<&str> = normalised.split_whitespace().collect();
    if tokens.is_empty() {
        return true;
    }

    if tokens.len() == 1 {
        return tokens[0].contains('*');
    }

    // Two tokens like `<cmd> *` or `<cmd> <wildcard>` where there is no concrete subcommand.
    if tokens.len() == 2 && tokens[1].starts_with('*') {
        return true;
    }

    // Any wildcard in the first token (e.g. `* status`).
    if tokens[0].contains('*') {
        return true;
    }

    false
}

/// Return `true` if a path glob grants unrestricted access (for example `*`, `**`, `/**`, `/*`, `~/**`).
fn is_overly_broad_path_glob(pattern: &str) -> bool {
    let pat = pattern.trim();
    matches!(
        pat,
        "*" | "**"
            | "**/*"
            | "/"
            | "/*"
            | "/**"
            | "/**/*"
            | "~"
            | "~/*"
            | "~/**"
            | "~/**/*"
            | "./**"
            | "./**/*"
    )
}
