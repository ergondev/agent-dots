//! Deterministic 3-way merge helpers for Markdown/text, JSON, and TOML.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map as JsonMap, Value as JsonValue};
use toml::Value as TomlValue;

use crate::{Error, Result};

/// Outcome of a line-based 3-way merge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MergeOutcome {
    /// All changes merged cleanly without conflicts.
    Clean(String),
    /// One or more hunks conflicted and were emitted with standard conflict markers.
    Conflict {
        merged: String,
        conflict_count: usize,
    },
}

impl MergeOutcome {
    /// Return the merged text regardless of whether conflicts occurred.
    #[must_use]
    pub fn text(&self) -> &str {
        match self {
            Self::Clean(text) | Self::Conflict { merged: text, .. } => text,
        }
    }

    /// Return the number of conflicting hunks (0 when clean).
    #[must_use]
    pub const fn conflict_count(&self) -> usize {
        match self {
            Self::Clean(_) => 0,
            Self::Conflict { conflict_count, .. } => *conflict_count,
        }
    }

    /// Return `true` when the merge completed with no conflicts.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        matches!(self, Self::Clean(_))
    }
}

/// Outcome of a structured key-level 3-way merge for JSON or TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredMergeOutcome {
    /// Serialized merged document.
    pub merged: String,
    /// Dotted key paths that conflicted between local and upstream.
    pub conflict_paths: Vec<String>,
}

impl StructuredMergeOutcome {
    /// Return `true` when no key paths conflicted.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.conflict_paths.is_empty()
    }
}

/// Perform a deterministic line-based 3-way merge of `(base, upstream, local)`.
///
/// Conflicting hunks are formatted with standard markers:
/// ```text
/// <<<<<<< local
/// ...
/// =======
/// ...
/// >>>>>>> upstream
/// ```
#[must_use]
pub fn merge_lines(base: &str, upstream: &str, local: &str) -> MergeOutcome {
    if upstream == local {
        return MergeOutcome::Clean(local.to_owned());
    }
    if upstream == base {
        return MergeOutcome::Clean(local.to_owned());
    }
    if local == base {
        return MergeOutcome::Clean(upstream.to_owned());
    }

    let base_lines = split_lines(base);
    let upstream_lines = split_lines(upstream);
    let local_lines = split_lines(local);

    let trailing_newline =
        local.ends_with('\n') || upstream.ends_with('\n') || base.ends_with('\n');

    let base_to_up = lcs_pairs(&base_lines, &upstream_lines);
    let base_to_loc = lcs_pairs(&base_lines, &local_lines);

    // Build maps from base index -> matching index in upstream / local.
    let mut up_map = vec![None; base_lines.len()];
    for (b_idx, u_idx) in base_to_up {
        if let Some(slot) = up_map.get_mut(b_idx) {
            *slot = Some(u_idx);
        }
    }
    let mut loc_map = vec![None; base_lines.len()];
    for (b_idx, l_idx) in base_to_loc {
        if let Some(slot) = loc_map.get_mut(b_idx) {
            *slot = Some(l_idx);
        }
    }

    let mut anchors: Vec<(usize, usize, usize)> = Vec::new();
    for b_idx in 0..base_lines.len() {
        if let (Some(u_idx), Some(l_idx)) = (
            up_map.get(b_idx).copied().flatten(),
            loc_map.get(b_idx).copied().flatten(),
        ) {
            anchors.push((b_idx, u_idx, l_idx));
        }
    }
    // Sentinel anchor at the end of all three slices.
    anchors.push((base_lines.len(), upstream_lines.len(), local_lines.len()));

    let mut merged_lines: Vec<String> = Vec::new();
    let mut conflict_count = 0usize;

    let mut b_cur = 0usize;
    let mut u_cur = 0usize;
    let mut l_cur = 0usize;

    for (b_anc, u_anc, l_anc) in anchors {
        let b_slice = base_lines.get(b_cur..b_anc).unwrap_or(&[]);
        let u_slice = upstream_lines.get(u_cur..u_anc).unwrap_or(&[]);
        let l_slice = local_lines.get(l_cur..l_anc).unwrap_or(&[]);

        if u_slice == l_slice {
            for line in u_slice {
                merged_lines.push((*line).to_owned());
            }
        } else if u_slice == b_slice {
            for line in l_slice {
                merged_lines.push((*line).to_owned());
            }
        } else if l_slice == b_slice {
            for line in u_slice {
                merged_lines.push((*line).to_owned());
            }
        } else {
            conflict_count += 1;
            merged_lines.push("<<<<<<< local".to_owned());
            for line in l_slice {
                merged_lines.push((*line).to_owned());
            }
            merged_lines.push("=======".to_owned());
            for line in u_slice {
                merged_lines.push((*line).to_owned());
            }
            merged_lines.push(">>>>>>> upstream".to_owned());
        }

        if b_anc < base_lines.len()
            && let Some(line) = base_lines.get(b_anc)
        {
            merged_lines.push((*line).to_owned());
        }

        b_cur = b_anc + 1;
        u_cur = u_anc + 1;
        l_cur = l_anc + 1;
    }

    let mut out = merged_lines.join("\n");
    if trailing_newline && !out.is_empty() {
        out.push('\n');
    }

    if conflict_count == 0 {
        MergeOutcome::Clean(out)
    } else {
        MergeOutcome::Conflict {
            merged: out,
            conflict_count,
        }
    }
}

/// Split text into lines without losing empty strings.
fn split_lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        Vec::new()
    } else {
        text.lines().collect()
    }
}

/// Compute index pairs forming the Longest Common Subsequence of two slices.
fn lcs_pairs(a: &[&str], b: &[&str]) -> Vec<(usize, usize)> {
    let m = a.len();
    let n = b.len();
    let mut dp = vec![vec![0usize; n + 1]; m + 1];

    for i in (0..m).rev() {
        for j in (0..n).rev() {
            let val = if a.get(i) == b.get(j) {
                dp.get(i + 1)
                    .and_then(|r| r.get(j + 1))
                    .copied()
                    .unwrap_or(0)
                    + 1
            } else {
                let down = dp.get(i + 1).and_then(|r| r.get(j)).copied().unwrap_or(0);
                let right = dp.get(i).and_then(|r| r.get(j + 1)).copied().unwrap_or(0);
                down.max(right)
            };
            if let Some(cell) = dp.get_mut(i).and_then(|r| r.get_mut(j)) {
                *cell = val;
            }
        }
    }

    let mut pairs = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < m && j < n {
        if a.get(i) == b.get(j) {
            pairs.push((i, j));
            i += 1;
            j += 1;
        } else {
            let down = dp.get(i + 1).and_then(|r| r.get(j)).copied().unwrap_or(0);
            let right = dp.get(i).and_then(|r| r.get(j + 1)).copied().unwrap_or(0);
            if down >= right {
                i += 1;
            } else {
                j += 1;
            }
        }
    }
    pairs
}

/// Perform a structured key-level 3-way merge on three [`serde_json::Value`] trees.
///
/// Returns `(merged_value, conflict_paths)`. On conflict, the local value is retained at the
/// conflicting path and the dotted path is recorded in `conflict_paths`.
#[must_use]
pub fn merge_json_values(
    base: &JsonValue,
    upstream: &JsonValue,
    local: &JsonValue,
) -> (JsonValue, Vec<String>) {
    let mut conflicts = Vec::new();
    let merged = merge_json_recursive("", base, upstream, local, &mut conflicts);
    (merged, conflicts)
}

fn merge_json_recursive(
    prefix: &str,
    base: &JsonValue,
    upstream: &JsonValue,
    local: &JsonValue,
    conflicts: &mut Vec<String>,
) -> JsonValue {
    if upstream == local {
        return local.clone();
    }
    if upstream == base {
        return local.clone();
    }
    if local == base {
        return upstream.clone();
    }

    if let (JsonValue::Object(b_map), JsonValue::Object(u_map), JsonValue::Object(l_map)) =
        (base, upstream, local)
    {
        let mut keys: BTreeSet<&str> = BTreeSet::new();
        for k in b_map.keys().chain(u_map.keys()).chain(l_map.keys()) {
            keys.insert(k.as_str());
        }

        let mut out = JsonMap::new();
        for key in keys {
            let path = if prefix.is_empty() {
                key.to_owned()
            } else {
                format!("{prefix}.{key}")
            };

            match (b_map.get(key), u_map.get(key), l_map.get(key)) {
                (Some(bv), Some(uv), Some(lv)) => {
                    let merged = merge_json_recursive(&path, bv, uv, lv, conflicts);
                    out.insert(key.to_owned(), merged);
                }
                (None, Some(uv), Some(lv)) => {
                    if uv == lv {
                        out.insert(key.to_owned(), lv.clone());
                    } else {
                        conflicts.push(path);
                        out.insert(key.to_owned(), lv.clone());
                    }
                }
                (None, Some(uv), None) => {
                    out.insert(key.to_owned(), uv.clone());
                }
                (None, None, Some(lv)) => {
                    out.insert(key.to_owned(), lv.clone());
                }
                (Some(bv), Some(uv), None) => {
                    if uv != bv {
                        // Upstream modified a key that local deleted -> conflict.
                        conflicts.push(path);
                    }
                }
                (Some(bv), None, Some(lv)) => {
                    if lv != bv {
                        // Local modified a key that upstream deleted -> conflict, keep local.
                        conflicts.push(path);
                        out.insert(key.to_owned(), lv.clone());
                    }
                }
                (Some(_), None, None) | (None, None, None) => {}
            }
        }
        return JsonValue::Object(out);
    }

    conflicts.push(if prefix.is_empty() {
        "<root>".to_owned()
    } else {
        prefix.to_owned()
    });
    local.clone()
}

/// Parse and perform a structured 3-way merge of three JSON strings.
pub fn merge_json_str(base: &str, upstream: &str, local: &str) -> Result<StructuredMergeOutcome> {
    let b: JsonValue = serde_json::from_str(base)?;
    let u: JsonValue = serde_json::from_str(upstream)?;
    let l: JsonValue = serde_json::from_str(local)?;
    let (merged_val, conflict_paths) = merge_json_values(&b, &u, &l);
    let mut merged = serde_json::to_string_pretty(&merged_val)?;
    merged.push('\n');
    Ok(StructuredMergeOutcome {
        merged,
        conflict_paths,
    })
}

/// Perform a structured key-level 3-way merge on three [`toml::Value`] trees.
///
/// Returns `(merged_value, conflict_paths)`. On conflict, the local value is retained at the
/// conflicting path and the dotted path is recorded in `conflict_paths`.
#[must_use]
pub fn merge_toml_values(
    base: &TomlValue,
    upstream: &TomlValue,
    local: &TomlValue,
) -> (TomlValue, Vec<String>) {
    let mut conflicts = Vec::new();
    let merged = merge_toml_recursive("", base, upstream, local, &mut conflicts);
    (merged, conflicts)
}

fn merge_toml_recursive(
    prefix: &str,
    base: &TomlValue,
    upstream: &TomlValue,
    local: &TomlValue,
    conflicts: &mut Vec<String>,
) -> TomlValue {
    if upstream == local {
        return local.clone();
    }
    if upstream == base {
        return local.clone();
    }
    if local == base {
        return upstream.clone();
    }

    if let (TomlValue::Table(b_map), TomlValue::Table(u_map), TomlValue::Table(l_map)) =
        (base, upstream, local)
    {
        let mut keys: BTreeSet<&str> = BTreeSet::new();
        for k in b_map.keys().chain(u_map.keys()).chain(l_map.keys()) {
            keys.insert(k.as_str());
        }

        let mut out = toml::map::Map::new();
        for key in keys {
            let path = if prefix.is_empty() {
                key.to_owned()
            } else {
                format!("{prefix}.{key}")
            };

            match (b_map.get(key), u_map.get(key), l_map.get(key)) {
                (Some(bv), Some(uv), Some(lv)) => {
                    let merged = merge_toml_recursive(&path, bv, uv, lv, conflicts);
                    out.insert(key.to_owned(), merged);
                }
                (None, Some(uv), Some(lv)) => {
                    if uv == lv {
                        out.insert(key.to_owned(), lv.clone());
                    } else {
                        conflicts.push(path);
                        out.insert(key.to_owned(), lv.clone());
                    }
                }
                (None, Some(uv), None) => {
                    out.insert(key.to_owned(), uv.clone());
                }
                (None, None, Some(lv)) => {
                    out.insert(key.to_owned(), lv.clone());
                }
                (Some(bv), Some(uv), None) => {
                    if uv != bv {
                        conflicts.push(path);
                    }
                }
                (Some(bv), None, Some(lv)) => {
                    if lv != bv {
                        conflicts.push(path);
                        out.insert(key.to_owned(), lv.clone());
                    }
                }
                (Some(_), None, None) | (None, None, None) => {}
            }
        }
        return TomlValue::Table(out);
    }

    conflicts.push(if prefix.is_empty() {
        "<root>".to_owned()
    } else {
        prefix.to_owned()
    });
    local.clone()
}

/// Parse and perform a structured 3-way merge of three TOML strings.
pub fn merge_toml_str(base: &str, upstream: &str, local: &str) -> Result<StructuredMergeOutcome> {
    let b: TomlValue = toml::from_str(base)
        .map_err(|err| Error::PolicyViolation(format!("invalid base TOML: {err}")))?;
    let u: TomlValue = toml::from_str(upstream)
        .map_err(|err| Error::PolicyViolation(format!("invalid upstream TOML: {err}")))?;
    let l: TomlValue = toml::from_str(local)
        .map_err(|err| Error::PolicyViolation(format!("invalid local TOML: {err}")))?;
    let (merged_val, conflict_paths) = merge_toml_values(&b, &u, &l);
    let merged = toml::to_string_pretty(&merged_val)
        .map_err(|err| Error::PolicyViolation(format!("failed to serialize merged TOML: {err}")))?;
    Ok(StructuredMergeOutcome {
        merged,
        conflict_paths,
    })
}
