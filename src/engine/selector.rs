//! Selector evaluation context and matching rules (`os`, `arch`, `env`, `host`, `profile`, `role`, `harness`, `model`, `tags`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::frontend::RawSelectors;

/// Active evaluation context used to filter node selectors and conditional overlays.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub tags: BTreeSet<String>,
}

/// Outcome of evaluating a [`RawSelectors`] constraint against an [`EvalContext`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectorMatch {
    /// All specified selector dimensions matched.
    Matched,
    /// At least one specified selector dimension did not match.
    Mismatch {
        /// Human-readable description of every failing dimension.
        reasons: Vec<String>,
    },
}

impl SelectorMatch {
    /// Return `true` when all selector dimensions matched.
    #[must_use]
    pub const fn is_matched(&self) -> bool {
        matches!(self, Self::Matched)
    }

    /// Return a formatted mismatch reason string, if any.
    #[must_use]
    pub fn mismatch_reason(&self) -> Option<String> {
        match self {
            Self::Matched => None,
            Self::Mismatch { reasons } => Some(reasons.join("; ")),
        }
    }
}

impl EvalContext {
    /// Build an [`EvalContext`] pre-populated with host OS, architecture, and hostname facts.
    #[must_use]
    pub fn from_host() -> Self {
        let os = normalize_os(std::env::consts::OS);
        let arch = std::env::consts::ARCH.to_owned();
        let host = detect_hostname();
        let env = std::env::var("AGENT_DOTS_ENV")
            .ok()
            .filter(|s| !s.is_empty());

        Self {
            os: Some(os),
            arch: Some(arch),
            env,
            host,
            profile: None,
            role: None,
            harness: None,
            model: None,
            tags: BTreeSet::new(),
        }
    }

    /// Evaluate `selectors` against this context.
    ///
    /// Every non-empty dimension in `selectors` must match the active context value.
    /// Unspecified dimensions match any value.
    /// For `tags`, every required tag must be present in `self.tags`.
    #[must_use]
    pub fn evaluate(&self, selectors: &RawSelectors) -> SelectorMatch {
        let mut reasons = Vec::new();

        check_dim("os", &selectors.os, self.os.as_deref(), &mut reasons);
        check_dim("arch", &selectors.arch, self.arch.as_deref(), &mut reasons);
        check_dim("env", &selectors.env, self.env.as_deref(), &mut reasons);
        check_dim("host", &selectors.host, self.host.as_deref(), &mut reasons);
        check_dim(
            "profile",
            &selectors.profile,
            self.profile.as_deref(),
            &mut reasons,
        );
        check_dim("role", &selectors.role, self.role.as_deref(), &mut reasons);
        check_dim(
            "harness",
            &selectors.harness,
            self.harness.as_deref(),
            &mut reasons,
        );
        check_dim(
            "model",
            &selectors.model,
            self.model.as_deref(),
            &mut reasons,
        );

        if !selectors.tags.is_empty() {
            let missing: Vec<&str> = selectors
                .tags
                .iter()
                .filter(|req| !self.tags.iter().any(|t| t.eq_ignore_ascii_case(req)))
                .map(String::as_str)
                .collect();
            if !missing.is_empty() {
                reasons.push(format!("missing required tags [{}]", missing.join(", ")));
            }
        }

        if reasons.is_empty() {
            SelectorMatch::Matched
        } else {
            SelectorMatch::Mismatch { reasons }
        }
    }

    /// Convenience helper returning `true` when `selectors` matches this context.
    #[must_use]
    pub fn matches(&self, selectors: &RawSelectors) -> bool {
        self.evaluate(selectors).is_matched()
    }
}

fn check_dim(name: &str, allowed: &[String], actual: Option<&str>, reasons: &mut Vec<String>) {
    if allowed.is_empty() {
        return;
    }
    match actual {
        Some(value) if allowed.iter().any(|item| item.eq_ignore_ascii_case(value)) => {}
        Some(value) => {
            reasons.push(format!("{name}='{value}' not in [{}]", allowed.join(", ")));
        }
        None => {
            reasons.push(format!(
                "{name} is unset (requires one of [{}])",
                allowed.join(", ")
            ));
        }
    }
}

fn normalize_os(raw: &str) -> String {
    match raw {
        "macos" | "darwin" => "macos".to_owned(),
        other => other.to_ascii_lowercase(),
    }
}

fn detect_hostname() -> Option<String> {
    if let Ok(host) = std::env::var("HOSTNAME")
        && !host.trim().is_empty()
    {
        return Some(host.trim().to_owned());
    }
    if let Ok(raw) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_selectors_match_any_context() {
        let ctx = EvalContext::default();
        assert!(ctx.matches(&RawSelectors::default()));
    }

    #[test]
    fn selector_matches_all_specified_dimensions_case_insensitively() {
        let mut tags = BTreeSet::new();
        tags.insert("gpu".to_owned());
        tags.insert("cluster".to_owned());

        let ctx = EvalContext {
            os: Some("linux".to_owned()),
            arch: Some("x86_64".to_owned()),
            env: Some("pod".to_owned()),
            host: Some("hq0".to_owned()),
            profile: Some("prod".to_owned()),
            role: Some("task-worker".to_owned()),
            harness: Some("gemini".to_owned()),
            model: Some("gemini-helium".to_owned()),
            tags,
        };

        let matching = RawSelectors {
            os: vec!["Linux".to_owned(), "macos".to_owned()],
            env: vec!["pod".to_owned()],
            role: vec!["task-worker".to_owned()],
            harness: vec!["gemini".to_owned()],
            model: vec!["gemini-helium".to_owned()],
            tags: vec!["gpu".to_owned()],
            ..RawSelectors::default()
        };
        assert!(ctx.matches(&matching));

        let non_matching = RawSelectors {
            os: vec!["macos".to_owned()],
            tags: vec!["gpu".to_owned(), "laptop".to_owned()],
            ..RawSelectors::default()
        };
        let outcome = ctx.evaluate(&non_matching);
        assert!(!outcome.is_matched());
        let reason = outcome.mismatch_reason().unwrap_or_default();
        assert!(reason.contains("os='linux'"));
        assert!(reason.contains("laptop"));
    }
}
