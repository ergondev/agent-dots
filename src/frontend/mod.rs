//! Multi-format manifest frontends (TOML, YAML, JSON) and format-agnostic AST types.

pub mod json;
pub mod raw;
pub mod toml;
pub mod yaml;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub use json::JsonFrontend;
pub use raw::{
    BundleFile, EnvValue, HookStage, ListOp, Priority, RawDotfile, RawEntry, RawHook,
    RawInstructionSection, RawListMutation, RawMcpServer, RawMeta, RawNode, RawOverlay,
    RawPackageHook, RawPermissions, RawPluginBundle, RawSelectors, RawSetting, RawSkillBundle,
    SUPPORTED_SCHEMA_VERSION, ScalarValue, SecretRef, SourceSpan, Tombstone, TrustZone,
};
pub use toml::TomlFrontend;
pub use yaml::YamlFrontend;

/// Errors produced when dispatching or parsing manifest files.
#[derive(Debug, thiserror::Error)]
pub enum FrontendError {
    #[error("failed to read manifest {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("manifest path has no file extension: {path}")]
    MissingExtension { path: PathBuf },

    #[error("unsupported manifest extension '.{extension}' for {path}")]
    UnsupportedExtension { path: PathBuf, extension: String },

    #[error("{format} parse error at {span}: {message}")]
    Parse {
        format: &'static str,
        span: SourceSpan,
        message: String,
    },

    #[error("unsupported schema_version {version} in {path} (supported: {supported})")]
    UnsupportedSchemaVersion {
        path: PathBuf,
        version: u32,
        supported: u32,
    },

    #[error("manifest node id must not be empty in {path}")]
    EmptyNodeId { path: PathBuf },

    #[error("invalid field '{key_path}' in {path}: {message}")]
    InvalidField {
        path: PathBuf,
        key_path: String,
        message: String,
    },
}

/// Pluggable parser frontend turning a manifest text format into a canonical [`RawNode`].
pub trait ManifestFrontend: Send + Sync {
    /// File extensions handled by this frontend (lowercase, without leading dot).
    fn extensions(&self) -> &'static [&'static str];

    /// Parse raw UTF-8 source text into a canonical [`RawNode`].
    fn parse(&self, source_path: &Path, input: &str) -> Result<RawNode, FrontendError>;
}

/// Registry dispatching manifest paths to registered [`ManifestFrontend`] implementations.
#[derive(Clone)]
pub struct FrontendRegistry {
    frontends: Vec<Arc<dyn ManifestFrontend>>,
    by_extension: BTreeMap<String, usize>,
}

impl std::fmt::Debug for FrontendRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrontendRegistry")
            .field("extensions", &self.by_extension.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Default for FrontendRegistry {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl FrontendRegistry {
    /// Create an empty [`FrontendRegistry`] with no registered parsers.
    #[must_use]
    pub fn new() -> Self {
        Self {
            frontends: Vec::new(),
            by_extension: BTreeMap::new(),
        }
    }

    /// Create a [`FrontendRegistry`] preloaded with TOML, YAML (`.yaml`/`.yml`), and JSON frontends.
    #[must_use]
    pub fn with_defaults() -> Self {
        let mut registry = Self::new();
        registry.register(TomlFrontend);
        registry.register(YamlFrontend);
        registry.register(JsonFrontend);
        registry
    }

    /// Register a [`ManifestFrontend`] for all of its declared extensions.
    ///
    /// Re-registering an existing extension replaces the previous handler for that extension.
    pub fn register<F>(&mut self, frontend: F)
    where
        F: ManifestFrontend + 'static,
    {
        let idx = self.frontends.len();
        let exts = frontend.extensions();
        self.frontends.push(Arc::new(frontend));
        for ext in exts {
            let normalized = normalize_extension(ext);
            if !normalized.is_empty() {
                self.by_extension.insert(normalized, idx);
            }
        }
    }

    /// Return the sorted list of registered file extensions (without leading dot).
    #[must_use]
    pub fn supported_extensions(&self) -> Vec<&str> {
        self.by_extension.keys().map(String::as_str).collect()
    }

    /// Look up the frontend registered for `extension` (case-insensitive, optional leading dot).
    #[must_use]
    pub fn frontend_for_extension(&self, extension: &str) -> Option<&dyn ManifestFrontend> {
        let normalized = normalize_extension(extension);
        let &idx = self.by_extension.get(&normalized)?;
        self.frontends.get(idx).map(Arc::as_ref)
    }

    /// Resolve the frontend matching `path`'s file extension.
    pub fn frontend_for_path(&self, path: &Path) -> Result<&dyn ManifestFrontend, FrontendError> {
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            return Err(FrontendError::MissingExtension {
                path: path.to_path_buf(),
            });
        };
        let normalized = normalize_extension(ext);
        self.frontend_for_extension(&normalized).ok_or_else(|| {
            FrontendError::UnsupportedExtension {
                path: path.to_path_buf(),
                extension: normalized,
            }
        })
    }

    /// Parse `input` using the frontend registered for `source_path`'s extension.
    pub fn parse_str(&self, source_path: &Path, input: &str) -> Result<RawNode, FrontendError> {
        let frontend = self.frontend_for_path(source_path)?;
        frontend.parse(source_path, input)
    }

    /// Read `source_path` from disk as UTF-8 and parse it using the matching frontend.
    pub fn parse_file(&self, source_path: &Path) -> Result<RawNode, FrontendError> {
        let frontend = self.frontend_for_path(source_path)?;
        let input = fs::read_to_string(source_path).map_err(|source| FrontendError::Io {
            path: source_path.to_path_buf(),
            source,
        })?;
        let mut node = frontend.parse(source_path, &input)?;
        resolve_external_refs(&mut node, source_path)?;
        Ok(node)
    }
}

/// Parse manifest text into a canonical [`RawNode`] using the default [`FrontendRegistry`].
pub fn parse_raw_node(source_path: &Path, input: &str) -> Result<RawNode, FrontendError> {
    FrontendRegistry::with_defaults().parse_str(source_path, input)
}

fn normalize_extension(ext: &str) -> String {
    ext.trim().trim_start_matches('.').to_ascii_lowercase()
}

pub(crate) fn byte_offset_to_line(input: &str, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(input.len());
    input[..clamped].bytes().filter(|&b| b == b'\n').count() + 1
}

pub(crate) fn finalize_node(
    mut node: RawNode,
    source_path: &Path,
    input: &str,
) -> Result<RawNode, FrontendError> {
    if node.schema_version != SUPPORTED_SCHEMA_VERSION {
        return Err(FrontendError::UnsupportedSchemaVersion {
            path: source_path.to_path_buf(),
            version: node.schema_version,
            supported: SUPPORTED_SCHEMA_VERSION,
        });
    }

    if node.id.trim().is_empty() {
        return Err(FrontendError::EmptyNodeId {
            path: source_path.to_path_buf(),
        });
    }

    for (idx, parent) in node.extends.iter().enumerate() {
        if parent.trim().is_empty() {
            return Err(FrontendError::InvalidField {
                path: source_path.to_path_buf(),
                key_path: format!("extends[{idx}]"),
                message: "parent node id must not be empty".to_owned(),
            });
        }
    }

    validate_instructions(source_path, "", &node.instructions)?;
    validate_dotfiles(source_path, "", &node.dotfiles)?;
    validate_plugin_bundles(source_path, "", &node.plugin_bundles)?;
    validate_skill_bundles(source_path, "", &node.skills)?;
    for (idx, overlay) in node.overlays.iter().enumerate() {
        let prefix = format!("overlays[{idx}].");
        validate_instructions(source_path, &prefix, &overlay.instructions)?;
        validate_dotfiles(source_path, &prefix, &overlay.dotfiles)?;
        validate_plugin_bundles(source_path, &prefix, &overlay.plugin_bundles)?;
        validate_skill_bundles(source_path, &prefix, &overlay.skills)?;
    }

    node.populate_spans(source_path, input);
    Ok(node)
}

fn validate_instructions(
    source_path: &Path,
    prefix: &str,
    sections: &[RawInstructionSection],
) -> Result<(), FrontendError> {
    for (idx, section) in sections.iter().enumerate() {
        let key_path = format!("{prefix}instructions[{idx}]");
        if section.id.trim().is_empty() {
            return Err(FrontendError::InvalidField {
                path: source_path.to_path_buf(),
                key_path,
                message: "instruction section id must not be empty".to_owned(),
            });
        }
        if section.tombstone && (section.content.is_some() || section.content_file.is_some()) {
            return Err(FrontendError::InvalidField {
                path: source_path.to_path_buf(),
                key_path,
                message:
                    "tombstoned instruction section must not also specify content or content_file"
                        .to_owned(),
            });
        }
        if section.content.is_some() && section.content_file.is_some() {
            return Err(FrontendError::InvalidField {
                path: source_path.to_path_buf(),
                key_path,
                message: "instruction section must not specify both content and content_file"
                    .to_owned(),
            });
        }
        if let Some(rel) = &section.content_file {
            validate_relative_ref(source_path, &format!("{key_path}.content_file"), rel)?;
        }
    }
    Ok(())
}

fn validate_dotfiles(
    source_path: &Path,
    prefix: &str,
    dotfiles: &BTreeMap<String, RawEntry<RawDotfile>>,
) -> Result<(), FrontendError> {
    for (name, entry) in dotfiles {
        let RawEntry::Live(dotfile) = entry else {
            continue;
        };
        let key_path = format!("{prefix}dotfiles.{name}");
        if dotfile.content.is_some() && dotfile.source_path.is_some() {
            return Err(FrontendError::InvalidField {
                path: source_path.to_path_buf(),
                key_path,
                message: "dotfile must not specify both content and source_path".to_owned(),
            });
        }
        if dotfile.content.is_none() && dotfile.source_path.is_none() {
            return Err(FrontendError::InvalidField {
                path: source_path.to_path_buf(),
                key_path,
                message: "dotfile must specify either content or source_path".to_owned(),
            });
        }
        if let Some(rel) = &dotfile.source_path {
            validate_relative_ref(source_path, &format!("{key_path}.source_path"), rel)?;
        }
    }
    Ok(())
}

fn validate_relative_ref(
    source_path: &Path,
    key_path: &str,
    rel: &str,
) -> Result<(), FrontendError> {
    let trimmed = rel.trim();
    if trimmed.is_empty() {
        return Err(FrontendError::InvalidField {
            path: source_path.to_path_buf(),
            key_path: key_path.to_owned(),
            message: "external file reference must not be empty".to_owned(),
        });
    }
    let rel_path = Path::new(trimmed);
    if rel_path.is_absolute() {
        return Err(FrontendError::InvalidField {
            path: source_path.to_path_buf(),
            key_path: key_path.to_owned(),
            message: format!("external file reference '{trimmed}' must be relative"),
        });
    }
    for component in rel_path.components() {
        if matches!(component, std::path::Component::ParentDir) {
            return Err(FrontendError::InvalidField {
                path: source_path.to_path_buf(),
                key_path: key_path.to_owned(),
                message: format!(
                    "external file reference '{trimmed}' must not traverse parent directories ('..')"
                ),
            });
        }
    }
    Ok(())
}

fn validate_plugin_bundles(
    source_path: &Path,
    prefix: &str,
    bundles: &[RawPluginBundle],
) -> Result<(), FrontendError> {
    for (idx, bundle) in bundles.iter().enumerate() {
        let key_path = format!("{prefix}plugin_bundles[{idx}]");
        validate_bundle_fields(
            source_path,
            &key_path,
            &bundle.name,
            &bundle.source_dir,
            bundle.target_dir.as_deref(),
        )?;
    }
    Ok(())
}

fn validate_skill_bundles(
    source_path: &Path,
    prefix: &str,
    bundles: &[RawSkillBundle],
) -> Result<(), FrontendError> {
    for (idx, bundle) in bundles.iter().enumerate() {
        let key_path = format!("{prefix}skills[{idx}]");
        validate_bundle_fields(
            source_path,
            &key_path,
            &bundle.name,
            &bundle.source_dir,
            bundle.target_dir.as_deref(),
        )?;
    }
    Ok(())
}

fn validate_bundle_fields(
    source_path: &Path,
    key_path: &str,
    name: &str,
    source_dir: &str,
    target_dir: Option<&str>,
) -> Result<(), FrontendError> {
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() {
        return Err(FrontendError::InvalidField {
            path: source_path.to_path_buf(),
            key_path: format!("{key_path}.name"),
            message: "bundle name must not be empty".to_owned(),
        });
    }
    if trimmed_name == "."
        || trimmed_name == ".."
        || trimmed_name.contains('/')
        || trimmed_name.contains('\\')
    {
        return Err(FrontendError::InvalidField {
            path: source_path.to_path_buf(),
            key_path: format!("{key_path}.name"),
            message: format!("bundle name '{trimmed_name}' must be a single safe path segment"),
        });
    }
    validate_relative_ref(source_path, &format!("{key_path}.source_dir"), source_dir)?;
    if let Some(target) = target_dir {
        let trimmed_target = target.trim();
        if trimmed_target.is_empty() {
            return Err(FrontendError::InvalidField {
                path: source_path.to_path_buf(),
                key_path: format!("{key_path}.target_dir"),
                message: "target_dir must not be empty".to_owned(),
            });
        }
        for component in Path::new(trimmed_target).components() {
            if matches!(component, std::path::Component::ParentDir) {
                return Err(FrontendError::InvalidField {
                    path: source_path.to_path_buf(),
                    key_path: format!("{key_path}.target_dir"),
                    message: format!(
                        "target_dir '{trimmed_target}' must not traverse parent directories ('..')"
                    ),
                });
            }
        }
    }
    Ok(())
}

fn resolve_external_refs(node: &mut RawNode, source_path: &Path) -> Result<(), FrontendError> {
    let base_dir = source_path.parent().unwrap_or_else(|| Path::new("."));
    resolve_instructions_refs(base_dir, source_path, "", &mut node.instructions)?;
    resolve_dotfiles_refs(base_dir, source_path, "", &mut node.dotfiles)?;
    resolve_plugin_bundles_refs(base_dir, source_path, "", &mut node.plugin_bundles)?;
    resolve_skill_bundles_refs(base_dir, source_path, "", &mut node.skills)?;
    for (idx, overlay) in node.overlays.iter_mut().enumerate() {
        let prefix = format!("overlays[{idx}].");
        resolve_instructions_refs(base_dir, source_path, &prefix, &mut overlay.instructions)?;
        resolve_dotfiles_refs(base_dir, source_path, &prefix, &mut overlay.dotfiles)?;
        resolve_plugin_bundles_refs(base_dir, source_path, &prefix, &mut overlay.plugin_bundles)?;
        resolve_skill_bundles_refs(base_dir, source_path, &prefix, &mut overlay.skills)?;
    }
    Ok(())
}

fn resolve_plugin_bundles_refs(
    base_dir: &Path,
    source_path: &Path,
    prefix: &str,
    bundles: &mut [RawPluginBundle],
) -> Result<(), FrontendError> {
    for (idx, bundle) in bundles.iter_mut().enumerate() {
        let key_path = format!("{prefix}plugin_bundles[{idx}].source_dir");
        bundle.files = collect_bundle_files(base_dir, source_path, &key_path, &bundle.source_dir)?;
    }
    Ok(())
}

fn resolve_skill_bundles_refs(
    base_dir: &Path,
    source_path: &Path,
    prefix: &str,
    bundles: &mut [RawSkillBundle],
) -> Result<(), FrontendError> {
    for (idx, bundle) in bundles.iter_mut().enumerate() {
        let key_path = format!("{prefix}skills[{idx}].source_dir");
        bundle.files = collect_bundle_files(base_dir, source_path, &key_path, &bundle.source_dir)?;
    }
    Ok(())
}

fn collect_bundle_files(
    base_dir: &Path,
    source_path: &Path,
    key_path: &str,
    rel_dir: &str,
) -> Result<Vec<BundleFile>, FrontendError> {
    let root = resolve_safe_path(base_dir, source_path, key_path, rel_dir)?;
    let meta = fs::metadata(&root).map_err(|source| FrontendError::Io {
        path: root.clone(),
        source,
    })?;
    if !meta.is_dir() {
        return Err(FrontendError::InvalidField {
            path: source_path.to_path_buf(),
            key_path: key_path.to_owned(),
            message: format!("bundle source_dir '{rel_dir}' is not a directory"),
        });
    }

    let mut files = Vec::new();
    let mut visited_dirs = BTreeSet::new();
    visited_dirs.insert(root.clone());
    walk_bundle_dir(
        &root,
        &root,
        Path::new(""),
        source_path,
        key_path,
        &mut visited_dirs,
        &mut files,
    )?;
    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(files)
}

fn walk_bundle_dir(
    bundle_root: &Path,
    current_dir: &Path,
    rel_prefix: &Path,
    source_path: &Path,
    key_path: &str,
    visited_dirs: &mut BTreeSet<PathBuf>,
    out: &mut Vec<BundleFile>,
) -> Result<(), FrontendError> {
    let mut entries: Vec<_> = fs::read_dir(current_dir)
        .map_err(|source| FrontendError::Io {
            path: current_dir.to_path_buf(),
            source,
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| FrontendError::Io {
            path: current_dir.to_path_buf(),
            source,
        })?;

    entries.sort_by_key(std::fs::DirEntry::file_name);

    for entry in entries {
        let name = entry.file_name();
        if name == ".git" {
            continue;
        }
        let entry_path = entry.path();
        let entry_rel = if rel_prefix.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_prefix.join(&name)
        };

        let symlink_meta =
            fs::symlink_metadata(&entry_path).map_err(|source| FrontendError::Io {
                path: entry_path.clone(),
                source,
            })?;

        let canonical = if symlink_meta.file_type().is_symlink() {
            let resolved =
                fs::canonicalize(&entry_path).map_err(|_| FrontendError::InvalidField {
                    path: source_path.to_path_buf(),
                    key_path: key_path.to_owned(),
                    message: format!(
                        "symlink '{}' inside bundle directory cannot be resolved",
                        entry_rel.display()
                    ),
                })?;
            if !resolved.starts_with(bundle_root) {
                return Err(FrontendError::InvalidField {
                    path: source_path.to_path_buf(),
                    key_path: key_path.to_owned(),
                    message: format!(
                        "symlink '{}' escapes bundle source_dir '{}'",
                        entry_rel.display(),
                        bundle_root.display()
                    ),
                });
            }
            resolved
        } else {
            entry_path.clone()
        };

        let target_meta = fs::metadata(&canonical).map_err(|source| FrontendError::Io {
            path: canonical.clone(),
            source,
        })?;

        if target_meta.is_dir() {
            if visited_dirs.insert(canonical.clone()) {
                walk_bundle_dir(
                    bundle_root,
                    &canonical,
                    &entry_rel,
                    source_path,
                    key_path,
                    visited_dirs,
                    out,
                )?;
            }
        } else if target_meta.is_file() {
            let content = fs::read(&canonical).map_err(|source| FrontendError::Io {
                path: canonical.clone(),
                source,
            })?;
            let mode = read_posix_mode(&target_meta);
            let normalized_rel = entry_rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push(BundleFile {
                rel_path: normalized_rel,
                content,
                mode,
            });
        }
    }
    Ok(())
}

#[cfg(unix)]
fn read_posix_mode(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn read_posix_mode(_meta: &fs::Metadata) -> Option<u32> {
    None
}

fn resolve_instructions_refs(
    base_dir: &Path,
    source_path: &Path,
    prefix: &str,
    sections: &mut [RawInstructionSection],
) -> Result<(), FrontendError> {
    for (idx, section) in sections.iter_mut().enumerate() {
        let Some(rel) = section.content_file.take() else {
            continue;
        };
        let key_path = format!("{prefix}instructions[{idx}].content_file");
        let full_path = resolve_safe_path(base_dir, source_path, &key_path, &rel)?;
        let content = fs::read_to_string(&full_path).map_err(|source| FrontendError::Io {
            path: full_path,
            source,
        })?;
        section.content = Some(content);
    }
    Ok(())
}

fn resolve_dotfiles_refs(
    base_dir: &Path,
    source_path: &Path,
    prefix: &str,
    dotfiles: &mut BTreeMap<String, RawEntry<RawDotfile>>,
) -> Result<(), FrontendError> {
    for (name, entry) in dotfiles.iter_mut() {
        let RawEntry::Live(dotfile) = entry else {
            continue;
        };
        let Some(rel) = dotfile.source_path.take() else {
            continue;
        };
        let key_path = format!("{prefix}dotfiles.{name}.source_path");
        let full_path = resolve_safe_path(base_dir, source_path, &key_path, &rel)?;
        let content = fs::read_to_string(&full_path).map_err(|source| FrontendError::Io {
            path: full_path,
            source,
        })?;
        dotfile.content = Some(content);
    }
    Ok(())
}

fn resolve_safe_path(
    base_dir: &Path,
    source_path: &Path,
    key_path: &str,
    rel: &str,
) -> Result<PathBuf, FrontendError> {
    validate_relative_ref(source_path, key_path, rel)?;
    let candidate = base_dir.join(rel.trim());
    let canonical_base = fs::canonicalize(base_dir).map_err(|source| FrontendError::Io {
        path: base_dir.to_path_buf(),
        source,
    })?;
    let canonical_target = fs::canonicalize(&candidate).map_err(|source| FrontendError::Io {
        path: candidate,
        source,
    })?;
    if !canonical_target.starts_with(&canonical_base) {
        return Err(FrontendError::InvalidField {
            path: source_path.to_path_buf(),
            key_path: key_path.to_owned(),
            message: format!(
                "external file reference '{rel}' escapes manifest directory '{}'",
                base_dir.display()
            ),
        });
    }
    Ok(canonical_target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_registry_supports_toml_yaml_yml_json() {
        let registry = FrontendRegistry::with_defaults();
        assert_eq!(
            registry.supported_extensions(),
            vec!["json", "toml", "yaml", "yml"]
        );
        assert!(registry.frontend_for_extension("TOML").is_some());
        assert!(registry.frontend_for_extension(".yaml").is_some());
        assert!(registry.frontend_for_extension("YML").is_some());
        assert!(registry.frontend_for_extension("json").is_some());
        assert!(registry.frontend_for_extension("kdl").is_none());
    }

    #[test]
    fn registry_rejects_missing_and_unsupported_extensions() {
        let registry = FrontendRegistry::with_defaults();
        let missing = registry.frontend_for_path(Path::new("nodes/base/default"));
        assert!(matches!(
            missing,
            Err(FrontendError::MissingExtension { .. })
        ));

        let unsupported = registry.frontend_for_path(Path::new("nodes/base/default.kdl"));
        assert!(matches!(
            unsupported,
            Err(FrontendError::UnsupportedExtension { ref extension, .. }) if extension == "kdl"
        ));
    }

    #[test]
    fn secret_ref_parsing_handles_valid_and_invalid_uris() {
        assert_eq!(SecretRef::parse_uri("plain-value"), Ok(None));
        assert_eq!(
            SecretRef::parse_uri("secret://cloudwarden/momento_ro_token"),
            Ok(Some(SecretRef {
                store: "cloudwarden".to_owned(),
                key: "momento_ro_token".to_owned(),
            }))
        );
        assert_eq!(
            SecretRef::parse_uri("secret://1password/vault/item/field"),
            Ok(Some(SecretRef {
                store: "1password".to_owned(),
                key: "vault/item/field".to_owned(),
            }))
        );
        assert!(SecretRef::parse_uri("secret://").is_err());
        assert!(SecretRef::parse_uri("secret://cloudwarden").is_err());
        assert!(SecretRef::parse_uri("secret://cloudwarden/").is_err());
        assert!(SecretRef::parse_uri("secret:///key").is_err());
        assert!(SecretRef::parse_uri("secret://bad store/key").is_err());
        assert!(SecretRef::parse_uri("secret://store/bad key").is_err());
    }

    #[test]
    fn custom_frontend_registration_overrides_extension() {
        struct DummyFrontend;
        impl ManifestFrontend for DummyFrontend {
            fn extensions(&self) -> &'static [&'static str] {
                &["kdl"]
            }

            fn parse(&self, source_path: &Path, _input: &str) -> Result<RawNode, FrontendError> {
                Err(FrontendError::Parse {
                    format: "kdl",
                    span: SourceSpan::root(source_path),
                    message: "not implemented".to_owned(),
                })
            }
        }

        let mut registry = FrontendRegistry::with_defaults();
        registry.register(DummyFrontend);
        assert!(registry.frontend_for_extension("kdl").is_some());
        let err = registry.parse_str(Path::new("node.kdl"), "");
        assert!(matches!(
            err,
            Err(FrontendError::Parse { format: "kdl", .. })
        ));
    }
}
