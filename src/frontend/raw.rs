use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize};

/// Currently supported manifest schema version.
pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;

/// URI prefix identifying an opaque secret reference.
pub const SECRET_URI_PREFIX: &str = "secret://";

/// Source location metadata attached to parsed nodes and fields for diagnostics and `explain`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SourceSpan {
    /// Path of the manifest file that declared this node or field.
    pub path: PathBuf,
    /// Canonical dot/index key path within the node (empty string for the root node).
    pub key_path: String,
    /// Optional 1-based line number in the source file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

impl SourceSpan {
    /// Create a new [`SourceSpan`].
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, key_path: impl Into<String>, line: Option<usize>) -> Self {
        Self {
            path: path.into(),
            key_path: key_path.into(),
            line,
        }
    }

    /// Create a root span for a manifest file.
    #[must_use]
    pub fn root(path: impl Into<PathBuf>) -> Self {
        Self::new(path, String::new(), Some(1))
    }
}

impl fmt::Display for SourceSpan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.path.display())?;
        if let Some(line) = self.line {
            write!(f, ":{line}")?;
        }
        if !self.key_path.is_empty() {
            write!(f, " ({})", self.key_path)?;
        }
        Ok(())
    }
}

/// Resolution priority tier (`Force > Normal > Default`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    Default = 0,
    #[default]
    Normal = 1,
    Force = 2,
}

/// List mutation operator for permissions, plugins, and dotfiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ListOp {
    Append,
    Prepend,
    Remove,
    Replace,
}

/// Trust boundary classification for managed files and nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustZone {
    HostTrusted,
    PodWritable,
    RepoTracked,
}

/// Parsed opaque `secret://<store>/<key>` reference.
///
/// Plaintext secret values never appear in the AST or IR.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRef {
    /// Backing secret store identifier (for example `cloudwarden`, `env`, `1password`).
    pub store: String,
    /// Key name inside the secret store.
    pub key: String,
}

impl SecretRef {
    /// Parse a `secret://<store>/<key>` URI.
    ///
    /// Returns `Ok(None)` if `raw` does not start with `secret://`.
    /// Returns `Err(message)` if `raw` starts with `secret://` but is malformed.
    pub fn parse_uri(raw: &str) -> Result<Option<Self>, String> {
        let Some(rest) = raw.strip_prefix(SECRET_URI_PREFIX) else {
            return Ok(None);
        };

        let Some((store, key)) = rest.split_once('/') else {
            return Err(format!(
                "invalid secret reference '{raw}': expected 'secret://<store>/<key>'"
            ));
        };

        if store.is_empty() || store.chars().any(char::is_whitespace) {
            return Err(format!(
                "invalid secret reference '{raw}': store name must be non-empty without whitespace"
            ));
        }

        if key.is_empty() || key.chars().any(char::is_whitespace) {
            return Err(format!(
                "invalid secret reference '{raw}': key must be non-empty without whitespace"
            ));
        }

        Ok(Some(Self {
            store: store.to_owned(),
            key: key.to_owned(),
        }))
    }

    /// Format back into a canonical `secret://<store>/<key>` URI.
    #[must_use]
    pub fn to_uri(&self) -> String {
        format!("{SECRET_URI_PREFIX}{}/{}", self.store, self.key)
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SECRET_URI_PREFIX}{}/{}", self.store, self.key)
    }
}

/// Typed scalar value used in settings.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScalarValue {
    String(String),
    Int(i64),
    Bool(bool),
    Secret(SecretRef),
}

impl<'de> Deserialize<'de> for ScalarValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ScalarVisitor;

        impl Visitor<'_> for ScalarVisitor {
            type Value = ScalarValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a string, integer, boolean, or secret:// reference")
            }

            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
                Ok(ScalarValue::Bool(value))
            }

            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
                Ok(ScalarValue::Int(value))
            }

            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let converted = i64::try_from(value)
                    .map_err(|_| E::custom(format!("integer {value} exceeds i64::MAX")))?;
                Ok(ScalarValue::Int(converted))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                match SecretRef::parse_uri(value) {
                    Ok(Some(secret)) => Ok(ScalarValue::Secret(secret)),
                    Ok(None) => Ok(ScalarValue::String(value.to_owned())),
                    Err(msg) => Err(E::custom(msg)),
                }
            }
        }

        deserializer.deserialize_any(ScalarVisitor)
    }
}

/// String or opaque `secret://` reference used in environment variable maps.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvValue {
    Literal(String),
    Secret(SecretRef),
}

impl<'de> Deserialize<'de> for EnvValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EnvVisitor;

        impl Visitor<'_> for EnvVisitor {
            type Value = EnvValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a string or secret:// reference")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                match SecretRef::parse_uri(value) {
                    Ok(Some(secret)) => Ok(EnvValue::Secret(secret)),
                    Ok(None) => Ok(EnvValue::Literal(value.to_owned())),
                    Err(msg) => Err(E::custom(msg)),
                }
            }
        }

        deserializer.deserialize_str(EnvVisitor)
    }
}

/// Tombstone marker retiring an inherited map entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tombstone {
    /// Always `true` on parsed tombstones.
    pub tombstone: bool,
    /// Priority of the retirement marker.
    #[serde(default)]
    pub priority: Priority,
    /// Optional human-readable retirement explanation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Map entry that is either a live definition or a [`Tombstone`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RawEntry<T> {
    Live(T),
    Tombstone(Tombstone),
}

impl<'de, T> Deserialize<'de> for RawEntry<T>
where
    T: de::DeserializeOwned,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        let serde_json::Value::Object(mut map) = value else {
            return Err(de::Error::custom(
                "expected an object/table for manifest map entry",
            ));
        };

        match map.get("tombstone") {
            Some(serde_json::Value::Bool(true)) => {
                let tombstone: Tombstone = serde_json::from_value(serde_json::Value::Object(map))
                    .map_err(de::Error::custom)?;
                Ok(Self::Tombstone(tombstone))
            }
            Some(serde_json::Value::Bool(false)) => {
                map.remove("tombstone");
                let live: T = serde_json::from_value(serde_json::Value::Object(map))
                    .map_err(de::Error::custom)?;
                Ok(Self::Live(live))
            }
            Some(_) => Err(de::Error::custom("'tombstone' must be a boolean")),
            None => {
                let live: T = serde_json::from_value(serde_json::Value::Object(map))
                    .map_err(de::Error::custom)?;
                Ok(Self::Live(live))
            }
        }
    }
}

/// Conditional selector dimensions matching an evaluation context.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawSelectors {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub os: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arch: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub host: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profile: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub role: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub harness: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub model: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

impl RawSelectors {
    /// Returns `true` when no selector dimension is constrained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.os.is_empty()
            && self.arch.is_empty()
            && self.env.is_empty()
            && self.host.is_empty()
            && self.profile.is_empty()
            && self.role.is_empty()
            && self.harness.is_empty()
            && self.model.is_empty()
            && self.tags.is_empty()
    }
}

/// Node metadata block (`[meta]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_zone: Option<TrustZone>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

impl RawMeta {
    /// Returns `true` when all metadata fields are unset/empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.trust_zone.is_none() && self.description.is_none() && self.tags.is_empty()
    }
}

/// Scalar setting entry (`[settings.<key>]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawSetting {
    pub value: ScalarValue,
    #[serde(default)]
    pub priority: Priority,
    #[serde(default, skip_serializing_if = "is_false")]
    pub resurrect: bool,
}

/// List mutation block (`[permissions.allow]`, `[permissions.deny]`, `[plugins]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawListMutation {
    pub op: ListOp,
    #[serde(default)]
    pub priority: Priority,
    #[serde(default)]
    pub items: Vec<String>,
}

/// Permission list mutations (`[permissions]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawPermissions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow: Option<RawListMutation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny: Option<RawListMutation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ask: Option<RawListMutation>,
}

impl RawPermissions {
    /// Returns `true` when no permission mutations are declared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.allow.is_none() && self.deny.is_none() && self.ask.is_none()
    }
}

/// Markdown instruction section declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawInstructionSection {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heading: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_file: Option<String>,
    #[serde(default)]
    pub priority: Priority,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tombstone: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Harness hook definition (`[hooks.<name>]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawHook {
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matcher: Option<String>,
    pub command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default)]
    pub priority: Priority,
    #[serde(default, skip_serializing_if = "is_false")]
    pub resurrect: bool,
}

/// MCP server definition (`[mcp_servers.<name>]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawMcpServer {
    pub command: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, EnvValue>,
    #[serde(default)]
    pub priority: Priority,
    #[serde(default, skip_serializing_if = "is_false")]
    pub project_as_env: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub resurrect: bool,
}

/// Managed dotfile definition (`[dotfiles.<name>]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawDotfile {
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<ListOp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
    #[serde(default)]
    pub priority: Priority,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_zone: Option<TrustZone>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub resurrect: bool,
}

/// Lifecycle stage at which a package or tool installer hook runs.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum HookStage {
    PreApply,
    #[default]
    PostApply,
}

impl fmt::Display for HookStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PreApply => write!(f, "pre_apply"),
            Self::PostApply => write!(f, "post_apply"),
        }
    }
}

/// Package or tool installer hook declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawPackageHook {
    pub name: String,
    pub check_cmd: String,
    pub install_cmd: String,
    #[serde(default)]
    pub stage: HookStage,
    #[serde(default, skip_serializing_if = "RawSelectors::is_empty")]
    pub selectors: RawSelectors,
    #[serde(default)]
    pub priority: Priority,
}

/// Single file captured inside a resolved plugin or skill directory bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleFile {
    /// Relative path using forward slashes inside the bundle root.
    pub rel_path: String,
    /// Raw file contents.
    pub content: Vec<u8>,
    /// Optional POSIX permission bits (`mode & 0o777`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<u32>,
}

/// Declarative plugin directory-tree bundle (`[[plugin_bundles]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawPluginBundle {
    pub name: String,
    pub source_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<Priority>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_zone: Option<TrustZone>,
    /// Populated by the frontend loader when resolving `source_dir` on disk.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<BundleFile>,
}

/// Declarative skill directory-tree bundle (`[[skills]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawSkillBundle {
    pub name: String,
    pub source_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_only: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<Priority>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_zone: Option<TrustZone>,
    /// Populated by the frontend loader when resolving `source_dir` on disk.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<BundleFile>,
}

/// Conditional overlay block (`[[overlays]]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawOverlay {
    pub when: RawSelectors,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub settings: BTreeMap<String, RawEntry<RawSetting>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instructions: Vec<RawInstructionSection>,
    #[serde(default, skip_serializing_if = "RawPermissions::is_empty")]
    pub permissions: RawPermissions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugins: Option<RawListMutation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plugin_bundles: Vec<RawPluginBundle>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skills: Vec<RawSkillBundle>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hooks: BTreeMap<String, RawEntry<RawHook>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mcp_servers: BTreeMap<String, RawEntry<RawMcpServer>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dotfiles: BTreeMap<String, RawEntry<RawDotfile>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_hooks: Vec<RawPackageHook>,
}

/// Format-agnostic raw AST node produced by any [`crate::frontend::ManifestFrontend`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawNode {
    pub schema_version: u32,
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extends: Vec<String>,
    #[serde(default, skip_serializing_if = "RawSelectors::is_empty")]
    pub selectors: RawSelectors,
    #[serde(default, skip_serializing_if = "RawMeta::is_empty")]
    pub meta: RawMeta,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub settings: BTreeMap<String, RawEntry<RawSetting>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instructions: Vec<RawInstructionSection>,
    #[serde(default, skip_serializing_if = "RawPermissions::is_empty")]
    pub permissions: RawPermissions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugins: Option<RawListMutation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plugin_bundles: Vec<RawPluginBundle>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skills: Vec<RawSkillBundle>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hooks: BTreeMap<String, RawEntry<RawHook>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mcp_servers: BTreeMap<String, RawEntry<RawMcpServer>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dotfiles: BTreeMap<String, RawEntry<RawDotfile>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_hooks: Vec<RawPackageHook>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overlays: Vec<RawOverlay>,
    /// Root source span populated by the frontend after parsing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceSpan>,
    /// Per-field source spans indexed by canonical key path.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub field_spans: BTreeMap<String, SourceSpan>,
}

impl RawNode {
    /// Return a clone with `source` and `field_spans` cleared for format-agnostic comparison.
    #[must_use]
    pub fn without_spans(&self) -> Self {
        let mut cloned = self.clone();
        cloned.source = None;
        cloned.field_spans.clear();
        cloned
    }

    /// Populate `source` and `field_spans` for all declared fields in this node.
    pub(crate) fn populate_spans(&mut self, source_path: &Path, input: &str) {
        self.source = Some(SourceSpan::root(source_path));
        self.field_spans.clear();

        let mut recorder = SpanRecorder::new(source_path, input, &mut self.field_spans);
        recorder.record("schema_version", "schema_version");
        recorder.record("id", "id");

        if !self.extends.is_empty() {
            recorder.record("extends", "extends");
        }
        if !self.selectors.is_empty() {
            recorder.record("selectors", "selectors");
        }
        if !self.meta.is_empty() {
            recorder.record("meta", "meta");
            if self.meta.trust_zone.is_some() {
                recorder.record("meta.trust_zone", "trust_zone");
            }
        }
        for key in self.settings.keys() {
            recorder.record(&format!("settings.{key}"), key);
        }
        for (idx, section) in self.instructions.iter().enumerate() {
            recorder.record(&format!("instructions[{idx}]"), &section.id);
        }
        if self.permissions.allow.is_some() {
            recorder.record("permissions.allow", "allow");
        }
        if self.permissions.deny.is_some() {
            recorder.record("permissions.deny", "deny");
        }
        if self.permissions.ask.is_some() {
            recorder.record("permissions.ask", "ask");
        }
        if self.plugins.is_some() {
            recorder.record("plugins", "plugins");
        }
        for (idx, bundle) in self.plugin_bundles.iter().enumerate() {
            recorder.record(&format!("plugin_bundles[{idx}]"), &bundle.name);
        }
        for (idx, skill) in self.skills.iter().enumerate() {
            recorder.record(&format!("skills[{idx}]"), &skill.name);
        }
        for key in self.hooks.keys() {
            recorder.record(&format!("hooks.{key}"), key);
        }
        for (key, entry) in &self.mcp_servers {
            recorder.record(&format!("mcp_servers.{key}"), key);
            if let RawEntry::Live(server) = entry {
                for env_key in server.env.keys() {
                    recorder.record(&format!("mcp_servers.{key}.env.{env_key}"), env_key);
                }
            }
        }
        for key in self.dotfiles.keys() {
            recorder.record(&format!("dotfiles.{key}"), key);
        }
        for (idx, hook) in self.package_hooks.iter().enumerate() {
            recorder.record(&format!("package_hooks[{idx}]"), &hook.name);
        }
        for (idx, overlay) in self.overlays.iter().enumerate() {
            let prefix = format!("overlays[{idx}]");
            recorder.record(&prefix, "overlays");
            for key in overlay.settings.keys() {
                recorder.record(&format!("{prefix}.settings.{key}"), key);
            }
            if overlay.permissions.allow.is_some() {
                recorder.record(&format!("{prefix}.permissions.allow"), "allow");
            }
            if overlay.permissions.deny.is_some() {
                recorder.record(&format!("{prefix}.permissions.deny"), "deny");
            }
            if overlay.permissions.ask.is_some() {
                recorder.record(&format!("{prefix}.permissions.ask"), "ask");
            }
            if overlay.plugins.is_some() {
                recorder.record(&format!("{prefix}.plugins"), "plugins");
            }
            for (b_idx, bundle) in overlay.plugin_bundles.iter().enumerate() {
                recorder.record(&format!("{prefix}.plugin_bundles[{b_idx}]"), &bundle.name);
            }
            for (s_idx, skill) in overlay.skills.iter().enumerate() {
                recorder.record(&format!("{prefix}.skills[{s_idx}]"), &skill.name);
            }
            for key in overlay.hooks.keys() {
                recorder.record(&format!("{prefix}.hooks.{key}"), key);
            }
            for (key, entry) in &overlay.mcp_servers {
                recorder.record(&format!("{prefix}.mcp_servers.{key}"), key);
                if let RawEntry::Live(server) = entry {
                    for env_key in server.env.keys() {
                        recorder.record(
                            &format!("{prefix}.mcp_servers.{key}.env.{env_key}"),
                            env_key,
                        );
                    }
                }
            }
            for key in overlay.dotfiles.keys() {
                recorder.record(&format!("{prefix}.dotfiles.{key}"), key);
            }
        }
    }
}

struct SpanRecorder<'a> {
    path: &'a Path,
    lines: Vec<&'a str>,
    spans: &'a mut BTreeMap<String, SourceSpan>,
}

impl<'a> SpanRecorder<'a> {
    fn new(path: &'a Path, input: &'a str, spans: &'a mut BTreeMap<String, SourceSpan>) -> Self {
        Self {
            path,
            lines: input.lines().collect(),
            spans,
        }
    }

    fn record(&mut self, key_path: &str, needle: &str) {
        let line = self.find_line(needle);
        self.spans.insert(
            key_path.to_owned(),
            SourceSpan::new(self.path, key_path, line),
        );
    }

    fn find_line(&self, needle: &str) -> Option<usize> {
        if needle.is_empty() {
            return Some(1);
        }
        self.lines
            .iter()
            .position(|line| line.contains(needle))
            .map(|idx| idx + 1)
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}
