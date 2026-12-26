//! Recursive plugin and skill directory-tree projection.

use std::path::{Component, Path, PathBuf};

use crate::adapter::{FileFormat, PlannedFile, TargetScope};
use crate::frontend::{BundleFile, TrustZone};
use crate::ir::ResolvedConfig;
use crate::secrets::trust::validate_no_symlink_escape;
use crate::{Error, Result};

/// Project all `ir.plugin_bundles` and `ir.skills` entries for `harness` into [`PlannedFile`]s
/// rooted at `target_dir` using the given [`TargetScope`].
///
/// OpenCode plugin bundles always force `allow_symlink = false` (copy-only projection).
/// Files are emitted in deterministic sorted order and checked against symlink escape and
/// trust-zone violations.
pub fn project_bundles(
    ir: &ResolvedConfig,
    harness: &str,
    target_dir: &Path,
    scope: TargetScope,
) -> Result<Vec<PlannedFile>> {
    let mut planned = Vec::new();

    for (name, spec) in &ir.plugin_bundles {
        let trust_zone = spec.trust_zone.unwrap_or(ir.trust_zone);
        check_bundle_trust_zone(ir, "plugin", name, trust_zone)?;

        let base_target = match &spec.target_dir {
            Some(override_dir) => PathBuf::from(override_dir),
            None => default_plugin_target_dir(harness, name, scope),
        };
        let is_opencode_plugin = harness.eq_ignore_ascii_case("opencode");
        let allow_symlink = if is_opencode_plugin {
            false
        } else {
            !spec.copy_only
        };

        project_bundle_files(
            target_dir,
            &base_target,
            &spec.files,
            allow_symlink,
            name,
            &mut planned,
        )?;
    }

    for (name, spec) in &ir.skills {
        let trust_zone = spec.trust_zone.unwrap_or(ir.trust_zone);
        check_bundle_trust_zone(ir, "skill", name, trust_zone)?;

        let base_target = match &spec.target_dir {
            Some(override_dir) => PathBuf::from(override_dir),
            None => default_skill_target_dir(harness, name, scope),
        };
        let allow_symlink = !spec.copy_only;

        project_bundle_files(
            target_dir,
            &base_target,
            &spec.files,
            allow_symlink,
            name,
            &mut planned,
        )?;
    }

    Ok(planned)
}

/// Default harness-relative target directory for a plugin bundle.
#[must_use]
pub fn default_plugin_target_dir(harness: &str, name: &str, scope: TargetScope) -> PathBuf {
    match harness.to_ascii_lowercase().as_str() {
        "claude" => PathBuf::from(format!(".claude/plugins/{name}")),
        "opencode" => match scope {
            TargetScope::User => PathBuf::from(format!(".config/opencode/plugins/{name}")),
            TargetScope::Project => PathBuf::from(format!(".opencode/plugins/{name}")),
        },
        other => PathBuf::from(format!(".{other}/plugins/{name}")),
    }
}

/// Default harness-relative target directory for a skill bundle.
#[must_use]
pub fn default_skill_target_dir(harness: &str, name: &str, scope: TargetScope) -> PathBuf {
    match harness.to_ascii_lowercase().as_str() {
        "claude" => PathBuf::from(format!(".claude/skills/{name}")),
        "codex" => PathBuf::from(format!(".codex/skills/{name}")),
        "gemini" => PathBuf::from(format!(".gemini/skills/{name}")),
        "antigravity" => PathBuf::from(format!(".antigravity/skills/{name}")),
        "opencode" => match scope {
            TargetScope::User => PathBuf::from(format!(".config/opencode/skills/{name}")),
            TargetScope::Project => PathBuf::from(format!(".opencode/skills/{name}")),
        },
        other => PathBuf::from(format!(".{other}/skills/{name}")),
    }
}

fn check_bundle_trust_zone(
    ir: &ResolvedConfig,
    kind: &str,
    name: &str,
    bundle_zone: TrustZone,
) -> Result<()> {
    if ir.trust_zone == TrustZone::RepoTracked && bundle_zone == TrustZone::HostTrusted {
        return Err(Error::TrustBoundary(format!(
            "public node '{}' cannot declare host-trusted {kind} bundle '{name}'",
            ir.target_node
        )));
    }
    Ok(())
}

fn project_bundle_files(
    target_dir: &Path,
    base_target: &Path,
    files: &[BundleFile],
    allow_symlink: bool,
    bundle_name: &str,
    out: &mut Vec<PlannedFile>,
) -> Result<()> {
    let mut sorted_files: Vec<&BundleFile> = files.iter().collect();
    sorted_files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let bundle_root = if base_target.is_absolute() {
        base_target.to_path_buf()
    } else {
        target_dir.join(base_target)
    };

    for file in sorted_files {
        let rel = Path::new(&file.rel_path);
        if rel.is_absolute() || rel.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(Error::TrustBoundary(format!(
                "bundle '{bundle_name}' contains unsafe relative path '{}'",
                file.rel_path
            )));
        }

        let full_path = bundle_root.join(rel);
        let _ = validate_no_symlink_escape(target_dir, &full_path)?;

        let format = infer_format(&full_path);
        let warnings = file
            .mode
            .map(|m| vec![format!("mode:{:04o}", m & 0o777)])
            .unwrap_or_default();

        out.push(PlannedFile {
            path: full_path,
            content: file.content.clone(),
            format,
            allow_symlink,
            warnings,
        });
    }

    Ok(())
}

fn infer_format(path: &Path) -> FileFormat {
    match path.extension().and_then(|e| e.to_str()) {
        Some("json") => FileFormat::Json,
        Some("toml") => FileFormat::Toml,
        _ => FileFormat::Markdown,
    }
}
