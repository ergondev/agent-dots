//! Manifest graph loader, Kahn topological sort with deterministic tie-breaking, and cycle extraction.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use crate::frontend::{FrontendRegistry, RawNode, TrustZone};
use crate::ir::NodeId;

use super::ResolutionError;

/// A parsed manifest node together with its canonical source file path.
#[derive(Debug, Clone)]
pub struct LoadedNode {
    pub node: RawNode,
    pub source_file: PathBuf,
}

/// Collection of manifest nodes indexed by `NodeId`.
#[derive(Debug, Clone, Default)]
pub struct NodeGraph {
    nodes: BTreeMap<NodeId, LoadedNode>,
}

/// Result of resolving and topologically sorting the ancestor closure of a target node.
#[derive(Debug, Clone)]
pub struct LinearizedGraph {
    /// Target leaf node ID.
    pub target: NodeId,
    /// Nodes ordered strictly from root bases to the target leaf.
    pub order: Vec<NodeId>,
    /// Loaded nodes included in the closure.
    pub nodes: BTreeMap<NodeId, LoadedNode>,
    /// Transitive ancestor sets for every node in the closure (strict ancestors, excluding self).
    pub ancestors: BTreeMap<NodeId, BTreeSet<NodeId>>,
}

impl LinearizedGraph {
    /// Return `true` if `candidate_ancestor` is a strict ancestor of `node_id`.
    #[must_use]
    pub fn is_ancestor(&self, candidate_ancestor: &str, node_id: &str) -> bool {
        self.ancestors
            .get(node_id)
            .is_some_and(|set| set.contains(candidate_ancestor))
    }
}

impl NodeGraph {
    /// Create an empty [`NodeGraph`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            nodes: BTreeMap::new(),
        }
    }

    /// Insert a single parsed [`RawNode`] into the graph.
    ///
    /// Fails with [`ResolutionError::DuplicateNodeId`] if another node with the same ID already exists.
    pub fn insert(&mut self, node: RawNode) -> Result<(), ResolutionError> {
        let source_file = node
            .source
            .as_ref()
            .map(|s| s.path.clone())
            .unwrap_or_else(|| PathBuf::from(&node.id));
        if let Some(existing) = self.nodes.get(&node.id) {
            return Err(ResolutionError::DuplicateNodeId {
                node_id: node.id,
                first: existing.source_file.clone(),
                second: source_file,
            });
        }
        let id = node.id.clone();
        self.nodes.insert(id, LoadedNode { node, source_file });
        Ok(())
    }

    /// Recursively scan `root` for manifest files supported by `registry` and load them into a [`NodeGraph`].
    ///
    /// Files are visited in sorted deterministic path order. Non-manifest files (extensions not
    /// registered in `registry`) and hidden directories (for example `.git`) are skipped.
    pub fn load_dir(root: &Path, registry: &FrontendRegistry) -> Result<Self, ResolutionError> {
        Self::load_dirs(&[root], registry)
    }

    /// Recursively scan multiple `roots` for manifest files supported by `registry` and load them
    /// into a single [`NodeGraph`].
    pub fn load_dirs(
        roots: &[&Path],
        registry: &FrontendRegistry,
    ) -> Result<Self, ResolutionError> {
        let mut graph = Self::new();
        for root in roots {
            if !root.exists() {
                return Err(ResolutionError::Io {
                    path: root.to_path_buf(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "config directory does not exist",
                    ),
                });
            }

            let mut manifest_paths = Vec::new();
            collect_manifest_files(root, registry, &mut manifest_paths)?;
            manifest_paths.sort();

            for path in manifest_paths {
                let parsed = registry.parse_file(&path)?;
                graph.insert(parsed)?;
            }
        }
        Ok(graph)
    }

    /// Return the number of loaded nodes in the graph.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Return `true` if no nodes are loaded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Look up a loaded node by ID.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&LoadedNode> {
        self.nodes.get(id)
    }

    /// Return all loaded node IDs in deterministic sorted order.
    #[must_use]
    pub fn node_ids(&self) -> Vec<&str> {
        self.nodes.keys().map(String::as_str).collect()
    }

    /// Linearise the ancestor closure of `target` using Kahn's topological sort with deterministic
    /// `(depth, parent_declaration_index, node_id)` tie-breaking.
    pub fn linearize(&self, target: &str) -> Result<LinearizedGraph, ResolutionError> {
        if !self.nodes.contains_key(target) {
            return Err(ResolutionError::TargetNodeNotFound {
                node_id: target.to_owned(),
            });
        }

        // Phase 1: Collect reachable ancestor closure and validate every referenced parent exists.
        let mut closure: BTreeMap<NodeId, LoadedNode> = BTreeMap::new();
        let mut queue: VecDeque<NodeId> = VecDeque::new();
        queue.push_back(target.to_owned());

        while let Some(current_id) = queue.pop_front() {
            if closure.contains_key(&current_id) {
                continue;
            }
            let Some(loaded) = self.nodes.get(&current_id) else {
                return Err(ResolutionError::TargetNodeNotFound {
                    node_id: current_id,
                });
            };
            for parent_id in &loaded.node.extends {
                let Some(parent_loaded) = self.nodes.get(parent_id) else {
                    return Err(ResolutionError::MissingParent {
                        node_id: current_id.clone(),
                        source_file: loaded.source_file.clone(),
                        parent_id: parent_id.clone(),
                    });
                };
                if loaded.node.meta.trust_zone == Some(TrustZone::RepoTracked)
                    && parent_loaded.node.meta.trust_zone == Some(TrustZone::HostTrusted)
                {
                    return Err(ResolutionError::TrustZoneViolation {
                        child_id: current_id.clone(),
                        child_zone: TrustZone::RepoTracked,
                        parent_id: parent_id.clone(),
                        parent_zone: TrustZone::HostTrusted,
                        source_file: loaded.source_file.clone(),
                    });
                }
                if !closure.contains_key(parent_id) {
                    queue.push_back(parent_id.clone());
                }
            }
            closure.insert(current_id, loaded.clone());
        }

        // Compute parent declaration index for tie-breaking: first time a node is named as a parent
        // in BFS from target, or 0 for target itself.
        let mut decl_index: BTreeMap<NodeId, usize> = BTreeMap::new();
        decl_index.insert(target.to_owned(), 0);
        let mut next_decl_idx: usize = 1;
        let mut bfs = VecDeque::new();
        let mut bfs_seen = BTreeSet::new();
        bfs.push_back(target.to_owned());
        bfs_seen.insert(target.to_owned());
        while let Some(curr) = bfs.pop_front() {
            if let Some(loaded) = closure.get(&curr) {
                for parent in &loaded.node.extends {
                    decl_index.entry(parent.clone()).or_insert_with(|| {
                        let idx = next_decl_idx;
                        next_decl_idx += 1;
                        idx
                    });
                    if bfs_seen.insert(parent.clone()) {
                        bfs.push_back(parent.clone());
                    }
                }
            }
        }

        // Build adjacency list: edge parent -> child (so parents precede children).
        let mut children: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
        let mut indegree: BTreeMap<NodeId, usize> = BTreeMap::new();
        for id in closure.keys() {
            children.insert(id.clone(), Vec::new());
            indegree.insert(id.clone(), 0);
        }

        for (child_id, loaded) in &closure {
            // Deduplicate repeated parent references on the same node while preserving order.
            let mut seen_parents = BTreeSet::new();
            for parent_id in &loaded.node.extends {
                if seen_parents.insert(parent_id.clone()) {
                    if let Some(list) = children.get_mut(parent_id) {
                        list.push(child_id.clone());
                    }
                    if let Some(deg) = indegree.get_mut(child_id) {
                        *deg += 1;
                    }
                }
            }
        }

        // Phase 2: Kahn's algorithm with min-heap keyed by (depth, parent_declaration_index, node_id).
        let mut depth: BTreeMap<NodeId, usize> = BTreeMap::new();
        let mut heap: BinaryHeap<Reverse<(usize, usize, NodeId)>> = BinaryHeap::new();

        for (id, &deg) in &indegree {
            if deg == 0 {
                depth.insert(id.clone(), 0);
                let order_idx = decl_index.get(id).copied().unwrap_or(usize::MAX);
                heap.push(Reverse((0, order_idx, id.clone())));
            }
        }

        let mut order: Vec<NodeId> = Vec::with_capacity(closure.len());
        while let Some(Reverse((node_depth, _, node_id))) = heap.pop() {
            order.push(node_id.clone());
            if let Some(child_list) = children.get(&node_id) {
                for child_id in child_list {
                    let candidate_depth = node_depth + 1;
                    let entry = depth.entry(child_id.clone()).or_insert(0);
                    if candidate_depth > *entry {
                        *entry = candidate_depth;
                    }

                    if let Some(deg) = indegree.get_mut(child_id) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            let child_depth = depth.get(child_id).copied().unwrap_or(0);
                            let order_idx = decl_index.get(child_id).copied().unwrap_or(usize::MAX);
                            heap.push(Reverse((child_depth, order_idx, child_id.clone())));
                        }
                    }
                }
            }
        }

        if order.len() < closure.len() {
            let cycle = extract_cycle(&closure, target);
            return Err(ResolutionError::CycleDetected { cycle });
        }

        // Compute transitive ancestor sets in topological order (parents already computed).
        let mut ancestors: BTreeMap<NodeId, BTreeSet<NodeId>> = BTreeMap::new();
        for node_id in &order {
            let mut set = BTreeSet::new();
            if let Some(loaded) = closure.get(node_id) {
                for parent_id in &loaded.node.extends {
                    set.insert(parent_id.clone());
                    if let Some(parent_ancestors) = ancestors.get(parent_id) {
                        for anc in parent_ancestors {
                            set.insert(anc.clone());
                        }
                    }
                }
            }
            ancestors.insert(node_id.clone(), set);
        }

        Ok(LinearizedGraph {
            target: target.to_owned(),
            order,
            nodes: closure,
            ancestors,
        })
    }
}

fn collect_manifest_files(
    dir: &Path,
    registry: &FrontendRegistry,
    out: &mut Vec<PathBuf>,
) -> Result<(), ResolutionError> {
    let entries = fs::read_dir(dir).map_err(|source| ResolutionError::Io {
        path: dir.to_path_buf(),
        source,
    })?;

    let mut children: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| ResolutionError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        children.push(entry.path());
    }
    children.sort();

    for path in children {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if file_name.starts_with('.') {
            continue;
        }
        if path.is_dir() {
            collect_manifest_files(&path, registry, out)?;
        } else if path.is_file() && registry.frontend_for_path(&path).is_ok() {
            out.push(path);
        }
    }
    Ok(())
}

/// Extract a deterministic cycle path `A -> B -> ... -> A` using DFS over `extends` edges.
fn extract_cycle(closure: &BTreeMap<NodeId, LoadedNode>, start: &str) -> Vec<NodeId> {
    let mut color: BTreeMap<NodeId, Color> =
        closure.keys().map(|k| (k.clone(), Color::White)).collect();
    let mut stack: Vec<NodeId> = Vec::new();

    // Try starting from target first for intuitive user-facing cycle paths, then remaining nodes.
    let mut seeds: Vec<NodeId> = Vec::with_capacity(closure.len());
    if closure.contains_key(start) {
        seeds.push(start.to_owned());
    }
    for key in closure.keys() {
        if key != start {
            seeds.push(key.clone());
        }
    }

    for seed in seeds {
        if color.get(&seed).copied() != Some(Color::White) {
            continue;
        }
        if let Some(cycle) = dfs_cycle(&seed, closure, &mut color, &mut stack) {
            return cycle;
        }
    }

    Vec::new()
}

fn dfs_cycle(
    node_id: &str,
    closure: &BTreeMap<NodeId, LoadedNode>,
    color: &mut BTreeMap<NodeId, Color>,
    stack: &mut Vec<NodeId>,
) -> Option<Vec<NodeId>> {
    color.insert(node_id.to_owned(), Color::Gray);
    stack.push(node_id.to_owned());

    if let Some(loaded) = closure.get(node_id) {
        for parent_id in &loaded.node.extends {
            match color.get(parent_id).copied() {
                Some(Color::Gray) => {
                    if let Some(pos) = stack.iter().position(|id| id == parent_id) {
                        let mut cycle = stack[pos..].to_vec();
                        cycle.push(parent_id.clone());
                        return Some(cycle);
                    }
                }
                Some(Color::White) => {
                    if let Some(cycle) = dfs_cycle(parent_id, closure, color, stack) {
                        return Some(cycle);
                    }
                }
                Some(Color::Black) | None => {}
            }
        }
    }

    stack.pop();
    color.insert(node_id.to_owned(), Color::Black);
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Color {
    White,
    Gray,
    Black,
}
