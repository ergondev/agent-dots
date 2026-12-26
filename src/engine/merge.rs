//! Typed OO inheritance merge engine with priority precedence, list operators, tombstones,
//! sibling conflict detection, and full per-field provenance tracking.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use crate::frontend::{
    ListOp, Priority, RawDotfile, RawEntry, RawHook, RawInstructionSection, RawListMutation,
    RawMcpServer, RawOverlay, RawPackageHook, RawPermissions, RawPluginBundle, RawSetting,
    RawSkillBundle, ScalarValue, TrustZone,
};
use crate::ir::{
    DotfileSpec, HookSpec, InstructionSection, LintPolicy, McpServerSpec, NodeId, PackageHookSpec,
    PermissionSet, PluginBundleSpec, ProvenanceEvent, ProvenanceLog, ResolvedConfig,
    SkillBundleSpec, SkippedEntry,
};

use super::graph::{LinearizedGraph, LoadedNode};
use super::selector::{EvalContext, SelectorMatch};
use super::{ConflictDetail, ResolutionError};

/// Location and node identity of a single contribution being merged.
#[derive(Debug, Clone)]
struct Contributor {
    node_id: NodeId,
    source_file: PathBuf,
    line: Option<usize>,
}

/// Active state of a scalar or map entry key during merge.
#[derive(Debug, Clone)]
enum EntryState<T> {
    Live {
        value: T,
        priority: Priority,
        owner: Contributor,
    },
    Tombstoned {
        priority: Priority,
        owner: Contributor,
    },
}

/// Active state of a list field (`permissions.*`, `plugins`) during merge.
#[derive(Debug, Clone, Default)]
struct ListState {
    items: Vec<String>,
    retired: BTreeMap<String, (Priority, Contributor)>,
    last_replace: Option<(Priority, Contributor)>,
}

/// Execute typed OO merge across `graph` using `context`, producing [`ResolvedConfig`].
pub(crate) fn merge_graph(
    graph: &LinearizedGraph,
    context: &EvalContext,
) -> Result<ResolvedConfig, ResolutionError> {
    let mut engine = MergeEngine::new(graph, context);
    engine.run()?;
    Ok(engine.finish())
}

struct MergeEngine<'a> {
    graph: &'a LinearizedGraph,
    context: &'a EvalContext,
    trust_zone: Option<(TrustZone, Contributor)>,
    settings: BTreeMap<String, EntryState<ScalarValue>>,
    instructions_order: Vec<String>,
    instructions: BTreeMap<String, EntryState<InstructionSection>>,
    perm_allow: ListState,
    perm_deny: ListState,
    perm_ask: ListState,
    plugins: ListState,
    plugin_bundles: BTreeMap<String, EntryState<PluginBundleSpec>>,
    skills: BTreeMap<String, EntryState<SkillBundleSpec>>,
    hooks: BTreeMap<String, EntryState<HookSpec>>,
    mcp_servers: BTreeMap<String, EntryState<McpServerSpec>>,
    dotfiles: BTreeMap<String, EntryState<DotfileSpec>>,
    package_hooks_order: Vec<String>,
    package_hooks: BTreeMap<String, EntryState<PackageHookSpec>>,
    provenance: ProvenanceLog,
}

impl<'a> MergeEngine<'a> {
    fn new(graph: &'a LinearizedGraph, context: &'a EvalContext) -> Self {
        let provenance = ProvenanceLog {
            evaluation_order: graph.order.clone(),
            ..Default::default()
        };

        Self {
            graph,
            context,
            trust_zone: None,
            settings: BTreeMap::new(),
            instructions_order: Vec::new(),
            instructions: BTreeMap::new(),
            perm_allow: ListState::default(),
            perm_deny: ListState::default(),
            perm_ask: ListState::default(),
            plugins: ListState::default(),
            plugin_bundles: BTreeMap::new(),
            skills: BTreeMap::new(),
            hooks: BTreeMap::new(),
            mcp_servers: BTreeMap::new(),
            dotfiles: BTreeMap::new(),
            package_hooks_order: Vec::new(),
            package_hooks: BTreeMap::new(),
            provenance,
        }
    }

    fn run(&mut self) -> Result<(), ResolutionError> {
        for node_id in &self.graph.order {
            let Some(loaded) = self.graph.nodes.get(node_id) else {
                continue;
            };

            // Evaluate top-level node selectors.
            if let SelectorMatch::Mismatch { reasons } =
                self.context.evaluate(&loaded.node.selectors)
            {
                let line = loaded
                    .node
                    .field_spans
                    .get("selectors")
                    .and_then(|s| s.line);
                self.provenance.record_skipped(SkippedEntry {
                    key_path: format!("nodes.{node_id}"),
                    node_id: node_id.clone(),
                    source_file: loaded.source_file.clone(),
                    line,
                    reason: reasons.join("; "),
                });
                continue;
            }

            self.apply_node_base(loaded)?;

            for (idx, overlay) in loaded.node.overlays.iter().enumerate() {
                let overlay_prefix = format!("overlays[{idx}]");
                match self.context.evaluate(&overlay.when) {
                    SelectorMatch::Matched => {
                        self.apply_overlay(loaded, idx, overlay)?;
                    }
                    SelectorMatch::Mismatch { reasons } => {
                        let line = loaded
                            .node
                            .field_spans
                            .get(&overlay_prefix)
                            .and_then(|s| s.line);
                        self.provenance.record_skipped(SkippedEntry {
                            key_path: format!("{node_id}.{overlay_prefix}"),
                            node_id: node_id.clone(),
                            source_file: loaded.source_file.clone(),
                            line,
                            reason: reasons.join("; "),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    fn contributor(loaded: &LoadedNode, span_key: &str) -> Contributor {
        let line = loaded.node.field_spans.get(span_key).and_then(|s| s.line);
        Contributor {
            node_id: loaded.node.id.clone(),
            source_file: loaded.source_file.clone(),
            line,
        }
    }

    fn apply_node_base(&mut self, loaded: &LoadedNode) -> Result<(), ResolutionError> {
        let node = &loaded.node;

        if let Some(zone) = node.meta.trust_zone {
            let contrib = Self::contributor(loaded, "meta.trust_zone");
            self.apply_trust_zone(zone, contrib);
        }

        for (key, entry) in &node.settings {
            let canonical = format!("settings.{key}");
            let contrib = Self::contributor(loaded, &canonical);
            self.apply_setting(key, &canonical, entry, contrib)?;
        }

        for (idx, section) in node.instructions.iter().enumerate() {
            let span_key = format!("instructions[{idx}]");
            let contrib = Self::contributor(loaded, &span_key);
            self.apply_instruction(section, contrib)?;
        }

        self.apply_permissions(loaded, "", &node.permissions)?;

        if let Some(mutation) = &node.plugins {
            let contrib = Self::contributor(loaded, "plugins");
            Self::apply_list_mutation(
                self.graph,
                &mut self.plugins,
                &mut self.provenance,
                "plugins",
                mutation,
                contrib,
            )?;
        }

        for (idx, bundle) in node.plugin_bundles.iter().enumerate() {
            let span_key = format!("plugin_bundles[{idx}]");
            let contrib = Self::contributor(loaded, &span_key);
            self.apply_plugin_bundle(bundle, contrib)?;
        }

        for (idx, skill) in node.skills.iter().enumerate() {
            let span_key = format!("skills[{idx}]");
            let contrib = Self::contributor(loaded, &span_key);
            self.apply_skill_bundle(skill, contrib)?;
        }

        for (key, entry) in &node.hooks {
            let canonical = format!("hooks.{key}");
            let contrib = Self::contributor(loaded, &canonical);
            self.apply_hook(key, &canonical, entry, contrib)?;
        }

        for (key, entry) in &node.mcp_servers {
            let canonical = format!("mcp_servers.{key}");
            let contrib = Self::contributor(loaded, &canonical);
            self.apply_mcp_server(key, &canonical, entry, contrib)?;
        }

        for (key, entry) in &node.dotfiles {
            let canonical = format!("dotfiles.{key}");
            let contrib = Self::contributor(loaded, &canonical);
            self.apply_dotfile(key, &canonical, entry, contrib)?;
        }

        for (idx, pkg_hook) in node.package_hooks.iter().enumerate() {
            let span_key = format!("package_hooks[{idx}]");
            let contrib = Self::contributor(loaded, &span_key);
            self.apply_package_hook(pkg_hook, contrib)?;
        }

        Ok(())
    }

    fn apply_overlay(
        &mut self,
        loaded: &LoadedNode,
        overlay_idx: usize,
        overlay: &RawOverlay,
    ) -> Result<(), ResolutionError> {
        let prefix = format!("overlays[{overlay_idx}].");

        for (key, entry) in &overlay.settings {
            let canonical = format!("settings.{key}");
            let span_key = format!("{prefix}{canonical}");
            let contrib = Self::contributor(loaded, &span_key);
            self.apply_setting(key, &canonical, entry, contrib)?;
        }

        for (idx, section) in overlay.instructions.iter().enumerate() {
            let span_key = format!("{prefix}instructions[{idx}]");
            let contrib = Self::contributor(loaded, &span_key);
            self.apply_instruction(section, contrib)?;
        }

        self.apply_permissions(loaded, &prefix, &overlay.permissions)?;

        if let Some(mutation) = &overlay.plugins {
            let span_key = format!("{prefix}plugins");
            let contrib = Self::contributor(loaded, &span_key);
            Self::apply_list_mutation(
                self.graph,
                &mut self.plugins,
                &mut self.provenance,
                "plugins",
                mutation,
                contrib,
            )?;
        }

        for (idx, bundle) in overlay.plugin_bundles.iter().enumerate() {
            let span_key = format!("{prefix}plugin_bundles[{idx}]");
            let contrib = Self::contributor(loaded, &span_key);
            self.apply_plugin_bundle(bundle, contrib)?;
        }

        for (idx, skill) in overlay.skills.iter().enumerate() {
            let span_key = format!("{prefix}skills[{idx}]");
            let contrib = Self::contributor(loaded, &span_key);
            self.apply_skill_bundle(skill, contrib)?;
        }

        for (key, entry) in &overlay.hooks {
            let canonical = format!("hooks.{key}");
            let span_key = format!("{prefix}{canonical}");
            let contrib = Self::contributor(loaded, &span_key);
            self.apply_hook(key, &canonical, entry, contrib)?;
        }

        for (key, entry) in &overlay.mcp_servers {
            let canonical = format!("mcp_servers.{key}");
            let span_key = format!("{prefix}{canonical}");
            let contrib = Self::contributor(loaded, &span_key);
            self.apply_mcp_server(key, &canonical, entry, contrib)?;
        }

        for (key, entry) in &overlay.dotfiles {
            let canonical = format!("dotfiles.{key}");
            let span_key = format!("{prefix}{canonical}");
            let contrib = Self::contributor(loaded, &span_key);
            self.apply_dotfile(key, &canonical, entry, contrib)?;
        }

        for (idx, pkg_hook) in overlay.package_hooks.iter().enumerate() {
            let span_key = format!("{prefix}package_hooks[{idx}]");
            let contrib = Self::contributor(loaded, &span_key);
            self.apply_package_hook(pkg_hook, contrib)?;
        }

        Ok(())
    }

    fn apply_trust_zone(&mut self, zone: TrustZone, contrib: Contributor) {
        let op = if self.trust_zone.is_some() {
            "override"
        } else {
            "set"
        };
        self.trust_zone = Some((zone, contrib.clone()));
        self.provenance.record_winner(
            "meta.trust_zone",
            ProvenanceEvent {
                node_id: contrib.node_id,
                source_file: contrib.source_file,
                line: contrib.line,
                priority: Priority::Normal,
                operation: op.to_owned(),
                detail: Some(trust_zone_label(zone).to_owned()),
            },
        );
    }

    fn apply_permissions(
        &mut self,
        loaded: &LoadedNode,
        span_prefix: &str,
        perms: &RawPermissions,
    ) -> Result<(), ResolutionError> {
        if let Some(allow) = &perms.allow {
            let span_key = format!("{span_prefix}permissions.allow");
            let contrib = Self::contributor(loaded, &span_key);
            Self::apply_list_mutation(
                self.graph,
                &mut self.perm_allow,
                &mut self.provenance,
                "permissions.allow",
                allow,
                contrib,
            )?;
        }
        if let Some(deny) = &perms.deny {
            let span_key = format!("{span_prefix}permissions.deny");
            let contrib = Self::contributor(loaded, &span_key);
            Self::apply_list_mutation(
                self.graph,
                &mut self.perm_deny,
                &mut self.provenance,
                "permissions.deny",
                deny,
                contrib,
            )?;
        }
        if let Some(ask) = &perms.ask {
            let span_key = format!("{span_prefix}permissions.ask");
            let contrib = Self::contributor(loaded, &span_key);
            Self::apply_list_mutation(
                self.graph,
                &mut self.perm_ask,
                &mut self.provenance,
                "permissions.ask",
                ask,
                contrib,
            )?;
        }
        Ok(())
    }

    fn apply_setting(
        &mut self,
        key: &str,
        canonical: &str,
        entry: &RawEntry<RawSetting>,
        contrib: Contributor,
    ) -> Result<(), ResolutionError> {
        match entry {
            RawEntry::Live(setting) => Self::merge_map_live(
                self.graph,
                &mut self.settings,
                &mut self.provenance,
                key,
                canonical,
                setting.value.clone(),
                setting.priority,
                setting.resurrect,
                format_scalar_summary(&setting.value),
                contrib,
            ),
            RawEntry::Tombstone(tomb) => Self::merge_map_tombstone(
                self.graph,
                &mut self.settings,
                &mut self.provenance,
                key,
                canonical,
                tomb.priority,
                tomb.reason.clone(),
                contrib,
            ),
        }
    }

    fn apply_instruction(
        &mut self,
        section: &RawInstructionSection,
        contrib: Contributor,
    ) -> Result<(), ResolutionError> {
        let canonical = format!("instructions.{}", section.id);
        if !self.instructions_order.contains(&section.id) {
            self.instructions_order.push(section.id.clone());
        }
        if section.tombstone {
            Self::merge_map_tombstone(
                self.graph,
                &mut self.instructions,
                &mut self.provenance,
                &section.id,
                &canonical,
                section.priority,
                section.reason.clone(),
                contrib,
            )
        } else {
            let spec = InstructionSection {
                id: section.id.clone(),
                heading: section.heading.clone(),
                content: section.content.clone().unwrap_or_default(),
            };
            let summary = spec
                .heading
                .clone()
                .unwrap_or_else(|| format!("{} bytes", spec.content.len()));
            Self::merge_map_live(
                self.graph,
                &mut self.instructions,
                &mut self.provenance,
                &section.id,
                &canonical,
                spec,
                section.priority,
                false,
                summary,
                contrib,
            )
        }
    }

    fn apply_plugin_bundle(
        &mut self,
        bundle: &RawPluginBundle,
        contrib: Contributor,
    ) -> Result<(), ResolutionError> {
        let canonical = format!("plugin_bundles.{}", bundle.name);
        let spec = PluginBundleSpec {
            name: bundle.name.clone(),
            target_dir: bundle.target_dir.clone(),
            copy_only: bundle.copy_only.unwrap_or(false),
            trust_zone: bundle.trust_zone,
            files: bundle.files.clone(),
        };
        let summary = format!("{} files", spec.files.len());
        Self::merge_map_live(
            self.graph,
            &mut self.plugin_bundles,
            &mut self.provenance,
            &bundle.name,
            &canonical,
            spec,
            bundle.priority.unwrap_or_default(),
            false,
            summary,
            contrib,
        )
    }

    fn apply_skill_bundle(
        &mut self,
        skill: &RawSkillBundle,
        contrib: Contributor,
    ) -> Result<(), ResolutionError> {
        let canonical = format!("skills.{}", skill.name);
        let spec = SkillBundleSpec {
            name: skill.name.clone(),
            target_dir: skill.target_dir.clone(),
            copy_only: skill.copy_only.unwrap_or(false),
            trust_zone: skill.trust_zone,
            files: skill.files.clone(),
        };
        let summary = format!("{} files", spec.files.len());
        Self::merge_map_live(
            self.graph,
            &mut self.skills,
            &mut self.provenance,
            &skill.name,
            &canonical,
            spec,
            skill.priority.unwrap_or_default(),
            false,
            summary,
            contrib,
        )
    }

    fn apply_hook(
        &mut self,
        key: &str,
        canonical: &str,
        entry: &RawEntry<RawHook>,
        contrib: Contributor,
    ) -> Result<(), ResolutionError> {
        match entry {
            RawEntry::Live(hook) => {
                let spec = HookSpec {
                    event: hook.event.clone(),
                    matcher: hook.matcher.clone(),
                    command: hook.command.clone(),
                    action: hook.action.clone(),
                };
                let summary = format!("{} -> {}", spec.event, spec.command);
                Self::merge_map_live(
                    self.graph,
                    &mut self.hooks,
                    &mut self.provenance,
                    key,
                    canonical,
                    spec,
                    hook.priority,
                    hook.resurrect,
                    summary,
                    contrib,
                )
            }
            RawEntry::Tombstone(tomb) => Self::merge_map_tombstone(
                self.graph,
                &mut self.hooks,
                &mut self.provenance,
                key,
                canonical,
                tomb.priority,
                tomb.reason.clone(),
                contrib,
            ),
        }
    }

    fn apply_mcp_server(
        &mut self,
        key: &str,
        canonical: &str,
        entry: &RawEntry<RawMcpServer>,
        contrib: Contributor,
    ) -> Result<(), ResolutionError> {
        match entry {
            RawEntry::Live(server) => {
                let spec = McpServerSpec {
                    command: server.command.clone(),
                    args: server.args.clone(),
                    env: server.env.clone(),
                    project_as_env: server.project_as_env,
                };
                let summary = format!("command={}", spec.command);
                Self::merge_map_live(
                    self.graph,
                    &mut self.mcp_servers,
                    &mut self.provenance,
                    key,
                    canonical,
                    spec,
                    server.priority,
                    server.resurrect,
                    summary,
                    contrib,
                )
            }
            RawEntry::Tombstone(tomb) => Self::merge_map_tombstone(
                self.graph,
                &mut self.mcp_servers,
                &mut self.provenance,
                key,
                canonical,
                tomb.priority,
                tomb.reason.clone(),
                contrib,
            ),
        }
    }

    fn apply_dotfile(
        &mut self,
        key: &str,
        canonical: &str,
        entry: &RawEntry<RawDotfile>,
        contrib: Contributor,
    ) -> Result<(), ResolutionError> {
        match entry {
            RawEntry::Live(dotfile) => {
                let spec = DotfileSpec {
                    target: dotfile.target.clone(),
                    mode: dotfile.mode.clone(),
                    op: dotfile.op,
                    content: dotfile.content.clone(),
                    trust_zone: dotfile.trust_zone,
                };
                let summary = format!("target={}", spec.target);
                Self::merge_map_live(
                    self.graph,
                    &mut self.dotfiles,
                    &mut self.provenance,
                    key,
                    canonical,
                    spec,
                    dotfile.priority,
                    dotfile.resurrect,
                    summary,
                    contrib,
                )
            }
            RawEntry::Tombstone(tomb) => Self::merge_map_tombstone(
                self.graph,
                &mut self.dotfiles,
                &mut self.provenance,
                key,
                canonical,
                tomb.priority,
                tomb.reason.clone(),
                contrib,
            ),
        }
    }

    fn apply_package_hook(
        &mut self,
        hook: &RawPackageHook,
        contrib: Contributor,
    ) -> Result<(), ResolutionError> {
        if let SelectorMatch::Mismatch { reasons } = self.context.evaluate(&hook.selectors) {
            self.provenance.record_skipped(SkippedEntry {
                key_path: format!("package_hooks.{}", hook.name),
                node_id: contrib.node_id,
                source_file: contrib.source_file,
                line: contrib.line,
                reason: reasons.join("; "),
            });
            return Ok(());
        }

        let canonical = format!("package_hooks.{}", hook.name);
        if !self.package_hooks_order.contains(&hook.name) {
            self.package_hooks_order.push(hook.name.clone());
        }
        let spec = PackageHookSpec {
            name: hook.name.clone(),
            check_cmd: hook.check_cmd.clone(),
            install_cmd: hook.install_cmd.clone(),
            stage: hook.stage,
        };
        let summary = format!("install={}", spec.install_cmd);
        Self::merge_map_live(
            self.graph,
            &mut self.package_hooks,
            &mut self.provenance,
            &hook.name,
            &canonical,
            spec,
            hook.priority,
            false,
            summary,
            contrib,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn merge_map_live<T: PartialEq>(
        graph: &LinearizedGraph,
        map: &mut BTreeMap<String, EntryState<T>>,
        provenance: &mut ProvenanceLog,
        key: &str,
        canonical: &str,
        new_value: T,
        new_priority: Priority,
        resurrect: bool,
        summary: String,
        contrib: Contributor,
    ) -> Result<(), ResolutionError> {
        let Some(existing) = map.get(key) else {
            map.insert(
                key.to_owned(),
                EntryState::Live {
                    value: new_value,
                    priority: new_priority,
                    owner: contrib.clone(),
                },
            );
            provenance.record_winner(
                canonical,
                ProvenanceEvent {
                    node_id: contrib.node_id,
                    source_file: contrib.source_file,
                    line: contrib.line,
                    priority: new_priority,
                    operation: "set".to_owned(),
                    detail: Some(summary),
                },
            );
            return Ok(());
        };

        match existing {
            EntryState::Live {
                value: old_value,
                priority: old_priority,
                owner: old_owner,
            } => {
                if new_priority > *old_priority {
                    map.insert(
                        key.to_owned(),
                        EntryState::Live {
                            value: new_value,
                            priority: new_priority,
                            owner: contrib.clone(),
                        },
                    );
                    provenance.record_winner(
                        canonical,
                        ProvenanceEvent {
                            node_id: contrib.node_id,
                            source_file: contrib.source_file,
                            line: contrib.line,
                            priority: new_priority,
                            operation: "override".to_owned(),
                            detail: Some(summary),
                        },
                    );
                } else if new_priority < *old_priority {
                    provenance.record_shadowed(
                        canonical,
                        ProvenanceEvent {
                            node_id: contrib.node_id,
                            source_file: contrib.source_file,
                            line: contrib.line,
                            priority: new_priority,
                            operation: "shadowed".to_owned(),
                            detail: Some(summary),
                        },
                    );
                } else {
                    // Equal priority.
                    let same_node = old_owner.node_id == contrib.node_id;
                    let is_descendant = graph.is_ancestor(&old_owner.node_id, &contrib.node_id);
                    if same_node || is_descendant {
                        map.insert(
                            key.to_owned(),
                            EntryState::Live {
                                value: new_value,
                                priority: new_priority,
                                owner: contrib.clone(),
                            },
                        );
                        provenance.record_winner(
                            canonical,
                            ProvenanceEvent {
                                node_id: contrib.node_id,
                                source_file: contrib.source_file,
                                line: contrib.line,
                                priority: new_priority,
                                operation: "override".to_owned(),
                                detail: Some(summary),
                            },
                        );
                    } else if *old_value == new_value {
                        // Identical values from sibling branches unify without error.
                        provenance.record_shadowed(
                            canonical,
                            ProvenanceEvent {
                                node_id: contrib.node_id,
                                source_file: contrib.source_file,
                                line: contrib.line,
                                priority: new_priority,
                                operation: "unified".to_owned(),
                                detail: Some(summary),
                            },
                        );
                    } else {
                        return Err(ResolutionError::Conflict(Box::new(ConflictDetail {
                            key_path: canonical.to_owned(),
                            first_node: old_owner.node_id.clone(),
                            first_file: old_owner.source_file.clone(),
                            second_node: contrib.node_id,
                            second_file: contrib.source_file,
                            priority: new_priority,
                            hint: format!(
                                "raise priority on the intended winner or define '{canonical}' in a descendant node"
                            ),
                        })));
                    }
                }
            }
            EntryState::Tombstoned {
                priority: tomb_priority,
                owner: tomb_owner,
                ..
            } => {
                let same_node = tomb_owner.node_id == contrib.node_id;
                let is_descendant = graph.is_ancestor(&tomb_owner.node_id, &contrib.node_id);
                if new_priority > *tomb_priority || ((same_node || is_descendant) && resurrect) {
                    map.insert(
                        key.to_owned(),
                        EntryState::Live {
                            value: new_value,
                            priority: new_priority,
                            owner: contrib.clone(),
                        },
                    );
                    provenance.record_winner(
                        canonical,
                        ProvenanceEvent {
                            node_id: contrib.node_id,
                            source_file: contrib.source_file,
                            line: contrib.line,
                            priority: new_priority,
                            operation: "resurrect".to_owned(),
                            detail: Some(summary),
                        },
                    );
                } else if new_priority == *tomb_priority && !same_node && !is_descendant {
                    // Sibling conflict between a tombstone and a live definition at equal priority.
                    return Err(ResolutionError::Conflict(Box::new(ConflictDetail {
                        key_path: canonical.to_owned(),
                        first_node: tomb_owner.node_id.clone(),
                        first_file: tomb_owner.source_file.clone(),
                        second_node: contrib.node_id,
                        second_file: contrib.source_file,
                        priority: new_priority,
                        hint: format!(
                            "resolve tombstone vs live conflict for '{canonical}' by raising priority or adding a child override with resurrect = true"
                        ),
                    })));
                } else {
                    // Tombstone stays in effect (child did not pass resurrect=true or has lower priority).
                    provenance.record_shadowed(
                        canonical,
                        ProvenanceEvent {
                            node_id: contrib.node_id,
                            source_file: contrib.source_file,
                            line: contrib.line,
                            priority: new_priority,
                            operation: "blocked-by-tombstone".to_owned(),
                            detail: Some(summary),
                        },
                    );
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn merge_map_tombstone<T>(
        graph: &LinearizedGraph,
        map: &mut BTreeMap<String, EntryState<T>>,
        provenance: &mut ProvenanceLog,
        key: &str,
        canonical: &str,
        new_priority: Priority,
        reason: Option<String>,
        contrib: Contributor,
    ) -> Result<(), ResolutionError> {
        let Some(existing) = map.get(key) else {
            map.insert(
                key.to_owned(),
                EntryState::Tombstoned {
                    priority: new_priority,
                    owner: contrib.clone(),
                },
            );
            provenance.record_winner(
                canonical,
                ProvenanceEvent {
                    node_id: contrib.node_id,
                    source_file: contrib.source_file,
                    line: contrib.line,
                    priority: new_priority,
                    operation: "tombstone".to_owned(),
                    detail: reason,
                },
            );
            return Ok(());
        };

        match existing {
            EntryState::Live {
                priority: old_priority,
                owner: old_owner,
                ..
            } => {
                let same_node = old_owner.node_id == contrib.node_id;
                let is_descendant = graph.is_ancestor(&old_owner.node_id, &contrib.node_id);

                if new_priority > *old_priority
                    || (new_priority == *old_priority && (same_node || is_descendant))
                {
                    map.insert(
                        key.to_owned(),
                        EntryState::Tombstoned {
                            priority: new_priority,
                            owner: contrib.clone(),
                        },
                    );
                    provenance.record_winner(
                        canonical,
                        ProvenanceEvent {
                            node_id: contrib.node_id,
                            source_file: contrib.source_file,
                            line: contrib.line,
                            priority: new_priority,
                            operation: "tombstone".to_owned(),
                            detail: reason,
                        },
                    );
                } else if new_priority == *old_priority {
                    return Err(ResolutionError::Conflict(Box::new(ConflictDetail {
                        key_path: canonical.to_owned(),
                        first_node: old_owner.node_id.clone(),
                        first_file: old_owner.source_file.clone(),
                        second_node: contrib.node_id,
                        second_file: contrib.source_file,
                        priority: new_priority,
                        hint: format!(
                            "resolve live vs tombstone conflict for '{canonical}' by raising priority on the intended winner"
                        ),
                    })));
                } else {
                    provenance.record_shadowed(
                        canonical,
                        ProvenanceEvent {
                            node_id: contrib.node_id,
                            source_file: contrib.source_file,
                            line: contrib.line,
                            priority: new_priority,
                            operation: "shadowed-tombstone".to_owned(),
                            detail: reason,
                        },
                    );
                }
            }
            EntryState::Tombstoned {
                priority: old_priority,
                ..
            } => {
                if new_priority >= *old_priority {
                    map.insert(
                        key.to_owned(),
                        EntryState::Tombstoned {
                            priority: new_priority,
                            owner: contrib.clone(),
                        },
                    );
                    provenance.record_winner(
                        canonical,
                        ProvenanceEvent {
                            node_id: contrib.node_id,
                            source_file: contrib.source_file,
                            line: contrib.line,
                            priority: new_priority,
                            operation: "tombstone".to_owned(),
                            detail: reason,
                        },
                    );
                } else {
                    provenance.record_shadowed(
                        canonical,
                        ProvenanceEvent {
                            node_id: contrib.node_id,
                            source_file: contrib.source_file,
                            line: contrib.line,
                            priority: new_priority,
                            operation: "shadowed-tombstone".to_owned(),
                            detail: reason,
                        },
                    );
                }
            }
        }
        Ok(())
    }

    fn apply_list_mutation(
        graph: &LinearizedGraph,
        state: &mut ListState,
        provenance: &mut ProvenanceLog,
        canonical: &str,
        mutation: &RawListMutation,
        contrib: Contributor,
    ) -> Result<(), ResolutionError> {
        let items_summary = format!("[{}]", mutation.items.join(", "));
        match mutation.op {
            ListOp::Append => {
                for item in &mutation.items {
                    if let Some((ret_prio, _)) = state.retired.get(item) {
                        if mutation.priority <= *ret_prio {
                            continue;
                        }
                        state.retired.remove(item);
                    }
                    if !state.items.contains(item) {
                        state.items.push(item.clone());
                    }
                }
                provenance.record_winner(
                    canonical,
                    ProvenanceEvent {
                        node_id: contrib.node_id,
                        source_file: contrib.source_file,
                        line: contrib.line,
                        priority: mutation.priority,
                        operation: "append".to_owned(),
                        detail: Some(items_summary),
                    },
                );
            }
            ListOp::Prepend => {
                let mut to_insert = Vec::new();
                for item in &mutation.items {
                    if let Some((ret_prio, _)) = state.retired.get(item) {
                        if mutation.priority <= *ret_prio {
                            continue;
                        }
                        state.retired.remove(item);
                    }
                    if !to_insert.contains(item) {
                        to_insert.push(item.clone());
                    }
                }
                // Remove any existing occurrences of prepended items so prepended order wins without duplicates.
                state.items.retain(|existing| !to_insert.contains(existing));
                let mut next = to_insert;
                next.append(&mut state.items);
                state.items = next;

                provenance.record_winner(
                    canonical,
                    ProvenanceEvent {
                        node_id: contrib.node_id,
                        source_file: contrib.source_file,
                        line: contrib.line,
                        priority: mutation.priority,
                        operation: "prepend".to_owned(),
                        detail: Some(items_summary),
                    },
                );
            }
            ListOp::Remove => {
                for item in &mutation.items {
                    state.items.retain(|existing| existing != item);
                    let should_update = match state.retired.get(item) {
                        Some((existing_prio, _)) => mutation.priority >= *existing_prio,
                        None => true,
                    };
                    if should_update {
                        state
                            .retired
                            .insert(item.clone(), (mutation.priority, contrib.clone()));
                    }
                }
                provenance.record_winner(
                    canonical,
                    ProvenanceEvent {
                        node_id: contrib.node_id,
                        source_file: contrib.source_file,
                        line: contrib.line,
                        priority: mutation.priority,
                        operation: "remove".to_owned(),
                        detail: Some(items_summary),
                    },
                );
            }
            ListOp::Replace => {
                if let Some((prev_prio, prev_owner)) = &state.last_replace {
                    if mutation.priority < *prev_prio {
                        provenance.record_shadowed(
                            canonical,
                            ProvenanceEvent {
                                node_id: contrib.node_id,
                                source_file: contrib.source_file,
                                line: contrib.line,
                                priority: mutation.priority,
                                operation: "shadowed-replace".to_owned(),
                                detail: Some(items_summary),
                            },
                        );
                        return Ok(());
                    }
                    if mutation.priority == *prev_prio
                        && prev_owner.node_id != contrib.node_id
                        && !graph.is_ancestor(&prev_owner.node_id, &contrib.node_id)
                        && state.items != mutation.items
                    {
                        return Err(ResolutionError::Conflict(Box::new(ConflictDetail {
                            key_path: canonical.to_owned(),
                            first_node: prev_owner.node_id.clone(),
                            first_file: prev_owner.source_file.clone(),
                            second_node: contrib.node_id,
                            second_file: contrib.source_file,
                            priority: mutation.priority,
                            hint: format!(
                                "two sibling branches both replace '{canonical}' at equal priority; raise priority on the intended winner or define a child override"
                            ),
                        })));
                    }
                }

                let mut next = Vec::new();
                for item in &mutation.items {
                    if let Some((ret_prio, _)) = state.retired.get(item) {
                        if mutation.priority <= *ret_prio {
                            continue;
                        }
                        state.retired.remove(item);
                    }
                    if !next.contains(item) {
                        next.push(item.clone());
                    }
                }
                state.items = next;
                state.last_replace = Some((mutation.priority, contrib.clone()));

                provenance.record_winner(
                    canonical,
                    ProvenanceEvent {
                        node_id: contrib.node_id,
                        source_file: contrib.source_file,
                        line: contrib.line,
                        priority: mutation.priority,
                        operation: "replace".to_owned(),
                        detail: Some(items_summary),
                    },
                );
            }
        }
        Ok(())
    }

    fn finish(self) -> ResolvedConfig {
        let trust_zone = self
            .trust_zone
            .map_or(TrustZone::RepoTracked, |(zone, _)| zone);

        let settings: BTreeMap<String, ScalarValue> = self
            .settings
            .into_iter()
            .filter_map(|(k, state)| match state {
                EntryState::Live { value, .. } => Some((k, value)),
                EntryState::Tombstoned { .. } => None,
            })
            .collect();

        let mut instructions = Vec::new();
        for id in self.instructions_order {
            if let Some(EntryState::Live { value, .. }) = self.instructions.get(&id) {
                instructions.push(value.clone());
            }
        }

        let mut retired_hooks = BTreeSet::new();
        let mut hooks = BTreeMap::new();
        for (k, state) in self.hooks {
            match state {
                EntryState::Live { value, .. } => {
                    hooks.insert(k, value);
                }
                EntryState::Tombstoned { .. } => {
                    retired_hooks.insert(k);
                }
            }
        }

        let mut retired_mcp_servers = BTreeSet::new();
        let mut mcp_servers = BTreeMap::new();
        for (k, state) in self.mcp_servers {
            match state {
                EntryState::Live { value, .. } => {
                    mcp_servers.insert(k, value);
                }
                EntryState::Tombstoned { .. } => {
                    retired_mcp_servers.insert(k);
                }
            }
        }

        let mut retired_dotfiles = BTreeSet::new();
        let mut dotfiles = BTreeMap::new();
        for (k, state) in self.dotfiles {
            match state {
                EntryState::Live { value, .. } => {
                    dotfiles.insert(k, value);
                }
                EntryState::Tombstoned { .. } => {
                    retired_dotfiles.insert(k);
                }
            }
        }

        let mut package_hooks = Vec::new();
        for name in self.package_hooks_order {
            if let Some(EntryState::Live { value, .. }) = self.package_hooks.get(&name) {
                package_hooks.push(value.clone());
            }
        }

        let max_context_bytes = match settings.get("max_context_bytes") {
            Some(ScalarValue::Int(v)) => usize::try_from(*v).ok(),
            _ => None,
        };
        let max_memory_bytes = match settings.get("max_memory_bytes") {
            Some(ScalarValue::Int(v)) => usize::try_from(*v).ok(),
            _ => None,
        };

        let retired_plugins: BTreeSet<String> = self.plugins.retired.into_keys().collect();

        let plugin_bundles: BTreeMap<String, PluginBundleSpec> = self
            .plugin_bundles
            .into_iter()
            .filter_map(|(k, state)| match state {
                EntryState::Live { value, .. } => Some((k, value)),
                EntryState::Tombstoned { .. } => None,
            })
            .collect();

        let skills: BTreeMap<String, SkillBundleSpec> = self
            .skills
            .into_iter()
            .filter_map(|(k, state)| match state {
                EntryState::Live { value, .. } => Some((k, value)),
                EntryState::Tombstoned { .. } => None,
            })
            .collect();

        let lint_policy = LintPolicy {
            max_context_bytes,
            max_memory_bytes,
            retired_plugins,
            retired_mcp_servers,
            retired_hooks,
            retired_dotfiles,
        };

        ResolvedConfig {
            target_node: self.graph.target.clone(),
            eval_context: self.context.clone(),
            trust_zone,
            settings,
            instructions,
            permissions: PermissionSet {
                allow: self.perm_allow.items,
                deny: self.perm_deny.items,
                ask: self.perm_ask.items,
            },
            plugins: self.plugins.items,
            plugin_bundles,
            skills,
            hooks,
            mcp_servers,
            dotfiles,
            package_hooks,
            lint_policy,
            provenance: self.provenance,
        }
    }
}

fn format_scalar_summary(value: &ScalarValue) -> String {
    match value {
        ScalarValue::String(s) => format!("\"{s}\""),
        ScalarValue::Int(n) => n.to_string(),
        ScalarValue::Bool(b) => b.to_string(),
        ScalarValue::Secret(secret) => format!("<secret:{}/{}>", secret.store, secret.key),
    }
}

const fn trust_zone_label(zone: TrustZone) -> &'static str {
    match zone {
        TrustZone::HostTrusted => "host-trusted",
        TrustZone::PodWritable => "pod-writable",
        TrustZone::RepoTracked => "repo-tracked",
    }
}
