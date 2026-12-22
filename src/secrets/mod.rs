//! Secret resolution (`secret://`) and trust-boundary enforcement.
//!
//! Resolution runs in two phases:
//! 1. **Phase 1 (diff / dry-run)**: `secret://...` tokens stay opaque or are rendered as
//!    `<redacted:secret://...>` so plaintext values never appear in diffs, logs, or errors.
//! 2. **Phase 2 (apply)**: `secret://...` tokens are resolved right before atomic write and
//!    wrapped in [`ResolvedSecretContent`], whose `Debug` and `Display` implementations redact
//!    all values.

pub mod trust;

use std::collections::BTreeMap;
use std::fmt;
use std::process::Command;

use crate::{Error, Result};

/// Prefix for all opaque secret references.
pub const SECRET_SCHEME: &str = "secret://";

/// Parsed `secret://<backend>/<key>[?field=<name>]` reference.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretRef {
    /// Original `secret://...` URI string.
    raw: String,
    /// Backend name (for example `env`, `cmd`, or `cloudwarden`).
    pub backend: String,
    /// Backend-specific key path (may contain `/` segments).
    pub key: String,
    /// Optional `?field=<name>` query parameter.
    pub field: Option<String>,
}

impl SecretRef {
    /// Parse a single `secret://<backend>/<key>[?field=<name>]` string.
    pub fn parse(input: &str) -> Result<Self> {
        let Some(rest) = input.strip_prefix(SECRET_SCHEME) else {
            return Err(Error::SecretResolution(format!(
                "invalid secret reference (expected '{SECRET_SCHEME}' prefix): {input}"
            )));
        };

        let (path_part, query_part) = match rest.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (rest, None),
        };

        let Some((backend, key)) = path_part.split_once('/') else {
            return Err(Error::SecretResolution(format!(
                "invalid secret reference (expected 'secret://<backend>/<key>'): {input}"
            )));
        };

        if backend.is_empty() || key.is_empty() {
            return Err(Error::SecretResolution(format!(
                "invalid secret reference (empty backend or key): {input}"
            )));
        }

        if backend.contains(char::is_whitespace) || key.contains(char::is_whitespace) {
            return Err(Error::SecretResolution(format!(
                "invalid secret reference (whitespace not allowed): {input}"
            )));
        }

        let field = if let Some(query) = query_part {
            let mut found = None;
            for pair in query.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let Some((k, v)) = pair.split_once('=') else {
                    return Err(Error::SecretResolution(format!(
                        "invalid query parameter in secret reference: {input}"
                    )));
                };
                if k == "field" {
                    if v.is_empty() {
                        return Err(Error::SecretResolution(format!(
                            "empty 'field' parameter in secret reference: {input}"
                        )));
                    }
                    found = Some(v.to_string());
                } else {
                    return Err(Error::SecretResolution(format!(
                        "unsupported query parameter '{k}' in secret reference: {input}"
                    )));
                }
            }
            found
        } else {
            None
        };

        Ok(Self {
            raw: input.to_string(),
            backend: backend.to_string(),
            key: key.to_string(),
            field,
        })
    }

    /// Return the original `secret://...` URI string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Return the redacted placeholder used in diffs, logs, and error messages.
    #[must_use]
    pub fn redacted_placeholder(&self) -> String {
        format!("<redacted:{}>", self.raw)
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

/// Find and parse all `secret://...` references embedded in `text` in order of appearance.
pub fn extract_refs_from_str(text: &str) -> Result<Vec<SecretRef>> {
    let mut refs = Vec::new();
    let mut search_from = 0;

    while let Some(rel_start) = text[search_from..].find(SECRET_SCHEME) {
        let start = search_from + rel_start;
        let tail = &text[start..];
        let end = tail
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}')
            })
            .unwrap_or(tail.len());
        let token = &tail[..end];
        refs.push(SecretRef::parse(token)?);
        search_from = start + end;
    }

    Ok(refs)
}

/// Extract all `secret://...` references from a `serde_json::Value` tree.
pub fn extract_refs_from_json(value: &serde_json::Value) -> Result<Vec<SecretRef>> {
    let mut refs = Vec::new();
    collect_refs_json(value, &mut refs)?;
    Ok(refs)
}

fn collect_refs_json(value: &serde_json::Value, out: &mut Vec<SecretRef>) -> Result<()> {
    match value {
        serde_json::Value::String(s) => {
            out.extend(extract_refs_from_str(s)?);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_refs_json(item, out)?;
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values() {
                collect_refs_json(v, out)?;
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
    Ok(())
}

/// Extract all `secret://...` references from a `toml::Value` tree.
pub fn extract_refs_from_toml(value: &toml::Value) -> Result<Vec<SecretRef>> {
    let mut refs = Vec::new();
    collect_refs_toml(value, &mut refs)?;
    Ok(refs)
}

fn collect_refs_toml(value: &toml::Value, out: &mut Vec<SecretRef>) -> Result<()> {
    match value {
        toml::Value::String(s) => {
            out.extend(extract_refs_from_str(s)?);
        }
        toml::Value::Array(items) => {
            for item in items {
                collect_refs_toml(item, out)?;
            }
        }
        toml::Value::Table(table) => {
            for v in table.values() {
                collect_refs_toml(v, out)?;
            }
        }
        toml::Value::Integer(_)
        | toml::Value::Float(_)
        | toml::Value::Boolean(_)
        | toml::Value::Datetime(_) => {}
    }
    Ok(())
}

/// Pluggable backend that resolves a [`SecretRef`] into its plaintext value.
pub trait SecretResolver: Send + Sync {
    /// Backend name handled by this resolver (for example `"env"` or `"cmd"`).
    fn backend(&self) -> &'static str;

    /// Resolve `secret_ref` to its plaintext secret value.
    fn resolve(&self, secret_ref: &SecretRef) -> Result<String>;
}

/// Built-in resolver for `secret://env/<VAR_NAME>`.
#[derive(Debug, Default)]
pub struct EnvSecretResolver;

impl EnvSecretResolver {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl SecretResolver for EnvSecretResolver {
    fn backend(&self) -> &'static str {
        "env"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<String> {
        let var_name = &secret_ref.key;
        if var_name.contains('/') {
            return Err(Error::SecretResolution(format!(
                "env secret key must be a single variable name: {}",
                secret_ref.redacted_placeholder()
            )));
        }
        std::env::var(var_name).map_err(|_| {
            Error::SecretResolution(format!(
                "environment variable '{var_name}' is not set for {}",
                secret_ref.redacted_placeholder()
            ))
        })
    }
}

/// Explicit allowlisted command definition for [`CommandSecretResolver`].
///
/// The resolver executes `program` directly with `args` (never through a shell).
/// Any `"{key}"` placeholder in `args` is replaced with the requested key, and `"{field}"`
/// is replaced with the optional `?field=` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedCommand {
    pub program: String,
    pub args: Vec<String>,
}

/// Resolver for `secret://cmd/<registered-name>/<key>` using an explicit allowlist.
#[derive(Debug, Default)]
pub struct CommandSecretResolver {
    allowed: BTreeMap<String, AllowedCommand>,
}

impl CommandSecretResolver {
    #[must_use]
    pub fn new() -> Self {
        Self {
            allowed: BTreeMap::new(),
        }
    }

    /// Register an allowlisted command under `name`.
    pub fn register(&mut self, name: impl Into<String>, command: AllowedCommand) {
        self.allowed.insert(name.into(), command);
    }
}

impl SecretResolver for CommandSecretResolver {
    fn backend(&self) -> &'static str {
        "cmd"
    }

    fn resolve(&self, secret_ref: &SecretRef) -> Result<String> {
        let Some((cmd_name, key)) = secret_ref.key.split_once('/') else {
            return Err(Error::SecretResolution(format!(
                "cmd secret reference must use 'secret://cmd/<name>/<key>': {}",
                secret_ref.redacted_placeholder()
            )));
        };

        let Some(allowed) = self.allowed.get(cmd_name) else {
            return Err(Error::SecretResolution(format!(
                "command backend '{cmd_name}' is not allowlisted for {}",
                secret_ref.redacted_placeholder()
            )));
        };

        let mut args = Vec::with_capacity(allowed.args.len());
        for arg in &allowed.args {
            let mut rendered = arg.replace("{key}", key);
            if let Some(field) = &secret_ref.field {
                rendered = rendered.replace("{field}", field);
            }
            args.push(rendered);
        }

        let output = Command::new(&allowed.program)
            .args(&args)
            .output()
            .map_err(|err| {
                Error::SecretResolution(format!(
                    "failed to execute allowlisted command '{cmd_name}': {err}"
                ))
            })?;

        if !output.status.success() {
            return Err(Error::SecretResolution(format!(
                "allowlisted command '{cmd_name}' exited with status {} for {}",
                output.status,
                secret_ref.redacted_placeholder()
            )));
        }

        let stdout = String::from_utf8(output.stdout).map_err(|_| {
            Error::SecretResolution(format!(
                "allowlisted command '{cmd_name}' returned non-UTF-8 output for {}",
                secret_ref.redacted_placeholder()
            ))
        })?;

        Ok(stdout.trim_end_matches(['\r', '\n']).to_string())
    }
}

/// Registry mapping backend names to [`SecretResolver`] implementations.
#[derive(Default)]
pub struct ResolverRegistry {
    resolvers: BTreeMap<String, Box<dyn SecretResolver>>,
}

impl ResolverRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self {
            resolvers: BTreeMap::new(),
        }
    }

    /// Build a registry pre-populated with the built-in `env` resolver.
    #[must_use]
    pub fn with_defaults() -> Self {
        let mut reg = Self::new();
        reg.register(Box::new(EnvSecretResolver::new()));
        reg
    }

    /// Register a resolver backend.
    pub fn register(&mut self, resolver: Box<dyn SecretResolver>) {
        self.resolvers
            .insert(resolver.backend().to_string(), resolver);
    }

    /// Resolve a [`SecretRef`] using its registered backend.
    pub fn resolve(&self, secret_ref: &SecretRef) -> Result<String> {
        let Some(resolver) = self.resolvers.get(&secret_ref.backend) else {
            return Err(Error::SecretResolution(format!(
                "no secret resolver registered for backend '{}': {}",
                secret_ref.backend,
                secret_ref.redacted_placeholder()
            )));
        };
        resolver.resolve(secret_ref)
    }
}

/// Wrapper around Phase-2 resolved content whose `Debug` and `Display` redact values.
pub struct ResolvedSecretContent {
    content: String,
    contains_secrets: bool,
    refs: Vec<SecretRef>,
}

impl ResolvedSecretContent {
    /// Access the raw resolved bytes for atomic write during Phase 2 (`apply`).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.content.as_bytes()
    }

    /// Returns `true` if at least one `secret://` reference was resolved in this content.
    #[must_use]
    pub const fn contains_secrets(&self) -> bool {
        self.contains_secrets
    }

    /// Returns the list of resolved [`SecretRef`] tokens.
    #[must_use]
    pub fn refs(&self) -> &[SecretRef] {
        &self.refs
    }
}

impl fmt::Debug for ResolvedSecretContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedSecretContent")
            .field("contains_secrets", &self.contains_secrets)
            .field("refs", &self.refs)
            .field("content", &"<redacted>")
            .finish()
    }
}

impl fmt::Display for ResolvedSecretContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.contains_secrets {
            write!(f, "<redacted:{} secret(s)>", self.refs.len())
        } else {
            f.write_str("<content>")
        }
    }
}

/// Phase 1 (diff / dry-run): replace every `secret://...` token with `<redacted:secret://...>`.
pub fn redact_for_diff(template: &str) -> Result<String> {
    let mut out = String::with_capacity(template.len());
    let mut cursor = 0;

    while let Some(rel_start) = template[cursor..].find(SECRET_SCHEME) {
        let start = cursor + rel_start;
        out.push_str(&template[cursor..start]);

        let tail = &template[start..];
        let end = tail
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}')
            })
            .unwrap_or(tail.len());
        let token = &tail[..end];
        let secret_ref = SecretRef::parse(token)?;
        out.push_str(&secret_ref.redacted_placeholder());
        cursor = start + end;
    }

    out.push_str(&template[cursor..]);
    Ok(out)
}

/// Phase 2 (apply): resolve every `secret://...` token right before atomic write.
pub fn resolve_for_apply(
    template: &str,
    registry: &ResolverRegistry,
) -> Result<ResolvedSecretContent> {
    let mut out = String::with_capacity(template.len());
    let mut refs = Vec::new();
    let mut cursor = 0;

    while let Some(rel_start) = template[cursor..].find(SECRET_SCHEME) {
        let start = cursor + rel_start;
        out.push_str(&template[cursor..start]);

        let tail = &template[start..];
        let end = tail
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}')
            })
            .unwrap_or(tail.len());
        let token = &tail[..end];
        let secret_ref = SecretRef::parse(token)?;
        let resolved = registry.resolve(&secret_ref)?;
        out.push_str(&resolved);
        refs.push(secret_ref);
        cursor = start + end;
    }

    out.push_str(&template[cursor..]);
    let contains_secrets = !refs.is_empty();
    Ok(ResolvedSecretContent {
        content: out,
        contains_secrets,
        refs,
    })
}
