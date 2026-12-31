//! 7-layer default-deny ACL engine for the MCP server.
//!
//! Layers evaluated in strict order:
//! `trust_zone -> org -> workspace -> pod -> agent -> tool -> target`.

use serde::{Deserialize, Serialize};

use crate::mcp::auth::McpPrincipal;
use crate::{Error, Result};

/// Known trust zone names accepted in ACL rules.
pub const KNOWN_TRUST_ZONES: &[&str] = &["in_cluster_pod", "internal_service", "external_agent"];

/// Known MCP tool names accepted in ACL rules.
pub const KNOWN_TOOLS: &[&str] = &[
    "dots_list_layers",
    "dots_explain",
    "dots_diff",
    "dots_apply",
    "dots_add_memory",
    "dots_update_rule",
    "dots_sync_stores",
    "dots_cas_sync",
];

/// Known ACL target namespace prefixes.
pub const KNOWN_TARGET_PREFIXES: &[&str] = &["repo:", "layer:", "node:", "store:", "namespace:"];

/// Effect of an [`McpAclRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpAclEffect {
    Allow,
    Deny,
}

/// Declarative 7-layer ACL rule.
///
/// Every matcher list must be non-empty at config load time so omitted or empty
/// lists can never silently broaden access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpAclRule {
    pub id: String,
    pub effect: McpAclEffect,
    pub trust_zones: Vec<String>,
    pub orgs: Vec<String>,
    pub workspaces: Vec<String>,
    pub pods: Vec<String>,
    pub agents: Vec<String>,
    pub tools: Vec<String>,
    pub targets: Vec<String>,
}

impl McpAclRule {
    /// Validate that the rule ID and all 7 matcher lists are non-empty, use valid patterns,
    /// and reference known trust zones, tools, and target prefixes.
    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(Error::Mcp("ACL rule id must not be empty".into()));
        }
        if self.id.trim() != self.id {
            return Err(Error::Mcp(format!(
                "ACL rule id '{}' must not have surrounding whitespace",
                self.id
            )));
        }
        validate_matcher_list(&self.id, "trust_zones", &self.trust_zones)?;
        validate_matcher_list(&self.id, "orgs", &self.orgs)?;
        validate_matcher_list(&self.id, "workspaces", &self.workspaces)?;
        validate_matcher_list(&self.id, "pods", &self.pods)?;
        validate_matcher_list(&self.id, "agents", &self.agents)?;
        validate_matcher_list(&self.id, "tools", &self.tools)?;
        validate_matcher_list(&self.id, "targets", &self.targets)?;

        for tz in &self.trust_zones {
            if tz != "*" && !KNOWN_TRUST_ZONES.iter().any(|k| pattern_matches(tz, k)) {
                return Err(Error::Mcp(format!(
                    "ACL rule '{}' references unknown trust_zone pattern '{tz}'",
                    self.id
                )));
            }
        }
        for tool in &self.tools {
            if tool != "*" && !KNOWN_TOOLS.iter().any(|k| pattern_matches(tool, k)) {
                return Err(Error::Mcp(format!(
                    "ACL rule '{}' references unknown tool pattern '{tool}'",
                    self.id
                )));
            }
        }
        for target in &self.targets {
            if target != "*" {
                let matched_prefix = KNOWN_TARGET_PREFIXES
                    .iter()
                    .find_map(|prefix| target.strip_prefix(prefix));
                match matched_prefix {
                    Some(suffix) if !suffix.is_empty() => {}
                    _ => {
                        return Err(Error::Mcp(format!(
                            "ACL rule '{}' references invalid target pattern '{target}' \
                             (expected '*', or one of repo:/layer:/node:/store:/namespace: with non-empty suffix)",
                            self.id
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    fn matches_layers_1_to_6(&self, principal: &McpPrincipal, tool: &str) -> bool {
        matches_any(&self.trust_zones, principal.trust_zone.as_str())
            && matches_any(&self.orgs, &principal.org)
            && matches_any(&self.workspaces, &principal.workspace)
            && matches_pod(&self.pods, principal.pod.as_deref())
            && matches_any(&self.agents, &principal.agent)
            && matches_any(&self.tools, tool)
    }

    fn matches_all_layers(&self, principal: &McpPrincipal, tool: &str, target: &str) -> bool {
        self.matches_layers_1_to_6(principal, tool) && matches_any(&self.targets, target)
    }
}

/// Validate a single wildcard matcher pattern.
///
/// Only exact strings (no `*`), `"*"`, or trailing-prefix wildcards (`"prefix*"`) without
/// surrounding whitespace are permitted.
pub fn validate_pattern(pattern: &str) -> Result<()> {
    if pattern.trim().is_empty() {
        return Err(Error::Mcp("ACL matcher pattern must not be empty".into()));
    }
    if pattern.trim() != pattern {
        return Err(Error::Mcp(format!(
            "ACL matcher pattern '{pattern}' must not have surrounding whitespace"
        )));
    }
    let star_count = pattern.bytes().filter(|&b| b == b'*').count();
    if star_count > 1 || (star_count == 1 && !pattern.ends_with('*')) {
        return Err(Error::Mcp(format!(
            "ACL matcher pattern '{pattern}' uses unsupported wildcard syntax \
             (only '*', exact match, or single trailing 'prefix*' is allowed)"
        )));
    }
    Ok(())
}

fn validate_matcher_list(rule_id: &str, field: &str, patterns: &[String]) -> Result<()> {
    if patterns.is_empty() {
        return Err(Error::Mcp(format!(
            "ACL rule '{rule_id}' field '{field}' must not be empty"
        )));
    }
    for pattern in patterns {
        validate_pattern(pattern)
            .map_err(|err| Error::Mcp(format!("ACL rule '{rule_id}' field '{field}': {err}")))?;
    }
    Ok(())
}

/// Match `value` against a pattern supporting exact equality, `"*"`, or `"prefix*"`.
#[must_use]
pub fn pattern_matches(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return value.starts_with(prefix);
    }
    pattern == value
}

fn matches_any(patterns: &[String], value: &str) -> bool {
    patterns.iter().any(|p| pattern_matches(p, value))
}

/// Match layer 4 (`pod`).
///
/// When `principal.pod` is `None`, only `"*"` or `"none"` matches.
fn matches_pod(patterns: &[String], pod: Option<&str>) -> bool {
    match pod {
        None => patterns.iter().any(|p| p == "*" || p == "none"),
        Some(pod_name) => matches_any(patterns, pod_name),
    }
}

/// Result of evaluating a request against the 7-layer ACL engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AclDecision {
    pub allowed: bool,
    pub matched_rule: Option<String>,
    pub reason: &'static str,
}

/// Default-deny 7-layer ACL evaluator.
#[derive(Debug, Clone)]
pub struct AclEngine {
    rules: Vec<McpAclRule>,
}

impl AclEngine {
    /// Validate and construct an [`AclEngine`] from a list of rules.
    pub fn new(rules: Vec<McpAclRule>) -> Result<Self> {
        let mut seen = std::collections::BTreeSet::new();
        for rule in &rules {
            rule.validate()?;
            if !seen.insert(rule.id.as_str()) {
                return Err(Error::Mcp(format!("duplicate ACL rule id '{}'", rule.id)));
            }
        }
        Ok(Self { rules })
    }

    /// Return the configured ACL rules.
    #[must_use]
    pub fn rules(&self) -> &[McpAclRule] {
        &self.rules
    }

    /// Authorize `(principal, tool, target)`.
    ///
    /// Explicit `deny` always overrides `allow`. If no `allow` rule matches all 7 layers,
    /// access is denied with reason `"default_deny"`.
    #[must_use]
    pub fn authorize(&self, principal: &McpPrincipal, tool: &str, target: &str) -> AclDecision {
        let mut matched_allow: Option<&str> = None;

        for rule in &self.rules {
            if !rule.matches_all_layers(principal, tool, target) {
                continue;
            }
            match rule.effect {
                McpAclEffect::Deny => {
                    return AclDecision {
                        allowed: false,
                        matched_rule: Some(rule.id.clone()),
                        reason: "explicit_deny",
                    };
                }
                McpAclEffect::Allow => {
                    if matched_allow.is_none() {
                        matched_allow = Some(rule.id.as_str());
                    }
                }
            }
        }

        if let Some(rule_id) = matched_allow {
            AclDecision {
                allowed: true,
                matched_rule: Some(rule_id.to_owned()),
                reason: "explicit_allow",
            }
        } else {
            AclDecision {
                allowed: false,
                matched_rule: None,
                reason: "default_deny",
            }
        }
    }

    /// Return `true` if `tool` should be visible to `principal` in `tools/list`.
    ///
    /// A tool is visible only when at least one `allow` rule matches layers 1..6 and
    /// no blanket `deny` rule (matching `"*"` or the tool's entire target namespace) matches
    /// layers 1..6.
    #[must_use]
    pub fn is_tool_visible(&self, principal: &McpPrincipal, tool: &str) -> bool {
        let mut has_allow = false;

        for rule in &self.rules {
            if !rule.matches_layers_1_to_6(principal, tool) {
                continue;
            }
            match rule.effect {
                McpAclEffect::Deny => {
                    if is_blanket_deny_for_tool(&rule.targets, tool) {
                        return false;
                    }
                }
                McpAclEffect::Allow => {
                    has_allow = true;
                }
            }
        }

        has_allow
    }
}

fn is_blanket_deny_for_tool(targets: &[String], tool: &str) -> bool {
    if targets.iter().any(|t| t == "*") {
        return true;
    }
    match tool {
        "dots_explain" | "dots_diff" | "dots_apply" => targets.iter().any(|t| t == "node:*"),
        "dots_add_memory" | "dots_update_rule" => targets.iter().any(|t| t == "layer:*"),
        "dots_sync_stores" => targets.iter().any(|t| t == "store:*"),
        "dots_cas_sync" => targets.iter().any(|t| t == "namespace:*"),
        "dots_list_layers" => {
            targets.iter().any(|t| t == "layer:*") && targets.iter().any(|t| t == "repo:*")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::auth::McpTrustZone;

    fn principal(pod: Option<&str>) -> McpPrincipal {
        McpPrincipal {
            token_id: "t1".to_owned(),
            trust_zone: McpTrustZone::InClusterPod,
            org: "ergondev".to_owned(),
            workspace: "prod".to_owned(),
            pod: pod.map(str::to_owned),
            agent: "worker-1".to_owned(),
        }
    }

    fn rule(
        id: &str,
        effect: McpAclEffect,
        pods: &[&str],
        tools: &[&str],
        targets: &[&str],
    ) -> McpAclRule {
        McpAclRule {
            id: id.to_owned(),
            effect,
            trust_zones: vec!["in_cluster_pod".to_owned()],
            orgs: vec!["ergondev".to_owned()],
            workspaces: vec!["prod".to_owned()],
            pods: pods.iter().map(|s| (*s).to_owned()).collect(),
            agents: vec!["worker-*".to_owned()],
            tools: tools.iter().map(|s| (*s).to_owned()).collect(),
            targets: targets.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn default_deny_and_explicit_deny_precedence() {
        let engine = AclEngine::new(vec![
            rule(
                "allow-all-nodes",
                McpAclEffect::Allow,
                &["pod-*"],
                &["dots_explain"],
                &["node:*"],
            ),
            rule(
                "deny-secret-node",
                McpAclEffect::Deny,
                &["pod-*"],
                &["dots_explain"],
                &["node:secret/*"],
            ),
        ]);
        assert!(engine.is_ok());
        let Ok(engine) = engine else {
            return;
        };

        let p = principal(Some("pod-alpha"));
        let ok = engine.authorize(&p, "dots_explain", "node:role/dev");
        assert!(ok.allowed);
        assert_eq!(ok.matched_rule.as_deref(), Some("allow-all-nodes"));

        let denied = engine.authorize(&p, "dots_explain", "node:secret/prod");
        assert!(!denied.allowed);
        assert_eq!(denied.reason, "explicit_deny");
        assert_eq!(denied.matched_rule.as_deref(), Some("deny-secret-node"));

        let unmatched = engine.authorize(&p, "dots_apply", "node:role/dev");
        assert!(!unmatched.allowed);
        assert_eq!(unmatched.reason, "default_deny");
    }

    #[test]
    fn none_pod_matches_only_star_or_none() {
        let engine = AclEngine::new(vec![
            rule(
                "prefix-pod",
                McpAclEffect::Allow,
                &["p*"],
                &["dots_list_layers"],
                &["*"],
            ),
            rule(
                "none-pod",
                McpAclEffect::Allow,
                &["none"],
                &["dots_explain"],
                &["node:*"],
            ),
        ]);
        assert!(engine.is_ok());
        let Ok(engine) = engine else {
            return;
        };

        let no_pod = principal(None);
        assert!(!engine.is_tool_visible(&no_pod, "dots_list_layers"));
        assert!(engine.is_tool_visible(&no_pod, "dots_explain"));
    }

    #[test]
    fn empty_matcher_list_is_rejected() {
        let mut bad = rule("bad", McpAclEffect::Allow, &["*"], &["*"], &["*"]);
        bad.targets.clear();
        assert!(AclEngine::new(vec![bad]).is_err());
    }
}
