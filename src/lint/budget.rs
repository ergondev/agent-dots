//! Byte and token cap validators for compiled memory and instruction outputs.

use crate::frontend::ScalarValue;
use crate::ir::ResolvedConfig;

use super::{LintDiagnostic, LintSeverity};

/// Default core memory cap in bytes (16,000 bytes).
pub const DEFAULT_CORE_MEMORY_CAP_BYTES: usize = 16_000;

/// Hard ceiling for Gemini / Antigravity memory output in bytes (23,500 bytes).
pub const GEMINI_HARD_CEILING_BYTES: usize = 23_500;

/// Default approximate characters-per-token ratio for token budget checks.
pub const DEFAULT_CHARS_PER_TOKEN: usize = 4;

/// Render all instruction sections into a single byte-length estimate.
#[must_use]
pub fn compiled_instructions_bytes(config: &ResolvedConfig) -> usize {
    let mut total = 0usize;
    for (idx, section) in config.instructions.iter().enumerate() {
        if idx > 0 {
            total += 2; // "\n\n" separator
        }
        if let Some(heading) = &section.heading {
            total += heading.len() + 1; // heading + '\n'
        }
        total += section.content.len();
    }
    total
}

/// Resolve the effective memory byte cap for `config`.
///
/// Precedence:
/// 1. `config.lint_policy.max_memory_bytes`
/// 2. `config.settings["max_memory_bytes"]` (positive integer)
/// 3. `config.lint_policy.max_context_bytes`
/// 4. `config.settings["max_context_bytes"]` (positive integer)
/// 5. [`DEFAULT_CORE_MEMORY_CAP_BYTES`]
#[must_use]
pub fn effective_memory_cap_bytes(config: &ResolvedConfig) -> usize {
    if let Some(cap) = config.lint_policy.max_memory_bytes {
        return cap;
    }
    if let Some(ScalarValue::Int(cap)) = config.settings.get("max_memory_bytes")
        && let Ok(cap_usize) = usize::try_from(*cap)
        && cap_usize > 0
    {
        return cap_usize;
    }
    if let Some(cap) = config.lint_policy.max_context_bytes {
        return cap;
    }
    if let Some(ScalarValue::Int(cap)) = config.settings.get("max_context_bytes")
        && let Ok(cap_usize) = usize::try_from(*cap)
        && cap_usize > 0
    {
        return cap_usize;
    }
    DEFAULT_CORE_MEMORY_CAP_BYTES
}

/// Resolve an optional token cap from `config.settings["max_memory_tokens"]`.
#[must_use]
pub fn effective_token_cap(config: &ResolvedConfig) -> Option<usize> {
    if let Some(ScalarValue::Int(cap)) = config.settings.get("max_memory_tokens")
        && let Ok(cap_usize) = usize::try_from(*cap)
        && cap_usize > 0
    {
        return Some(cap_usize);
    }
    None
}

/// Validate memory byte and token budgets for `config`.
#[must_use]
pub fn check_budget(config: &ResolvedConfig) -> Vec<LintDiagnostic> {
    let mut diagnostics = Vec::new();
    let actual_bytes = compiled_instructions_bytes(config);
    let configured_cap = effective_memory_cap_bytes(config);

    let harness = config
        .eval_context
        .harness
        .as_deref()
        .map(str::to_ascii_lowercase);
    let is_gemini = matches!(harness.as_deref(), Some("gemini" | "antigravity"));

    if actual_bytes > configured_cap {
        diagnostics.push(LintDiagnostic::new(
            LintSeverity::Error,
            "budget/max-memory-bytes",
            "instructions",
            format!(
                "compiled instructions are {actual_bytes} bytes, exceeding cap of {configured_cap} bytes"
            ),
        ));
    }

    if is_gemini && actual_bytes > GEMINI_HARD_CEILING_BYTES {
        diagnostics.push(LintDiagnostic::new(
            LintSeverity::Error,
            "budget/gemini-hard-ceiling",
            "instructions",
            format!(
                "compiled instructions are {actual_bytes} bytes, exceeding Gemini/Antigravity hard ceiling of {GEMINI_HARD_CEILING_BYTES} bytes"
            ),
        ));
    }

    if let Some(token_cap) = effective_token_cap(config) {
        let estimated_tokens = actual_bytes.div_ceil(DEFAULT_CHARS_PER_TOKEN);
        if estimated_tokens > token_cap {
            diagnostics.push(LintDiagnostic::new(
                LintSeverity::Error,
                "budget/max-memory-tokens",
                "instructions",
                format!(
                    "compiled instructions estimate {estimated_tokens} tokens, exceeding cap of {token_cap} tokens"
                ),
            ));
        }
    }

    diagnostics
}

/// Validate a raw byte buffer against an explicit byte cap.
#[must_use]
pub fn check_bytes_cap(
    target: &str,
    bytes: &[u8],
    cap: usize,
    rule: &str,
) -> Option<LintDiagnostic> {
    if bytes.len() > cap {
        Some(LintDiagnostic::new(
            LintSeverity::Error,
            rule,
            target,
            format!(
                "target '{target}' is {} bytes, exceeding cap of {cap} bytes",
                bytes.len()
            ),
        ))
    } else {
        None
    }
}
