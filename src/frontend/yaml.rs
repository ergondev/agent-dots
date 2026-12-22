use std::path::Path;

use crate::frontend::raw::{RawNode, SourceSpan};
use crate::frontend::{FrontendError, ManifestFrontend, finalize_node};

/// YAML manifest frontend (`.yaml`, `.yml`).
#[derive(Debug, Default, Clone, Copy)]
pub struct YamlFrontend;

impl ManifestFrontend for YamlFrontend {
    fn extensions(&self) -> &'static [&'static str] {
        &["yaml", "yml"]
    }

    fn parse(&self, source_path: &Path, input: &str) -> Result<RawNode, FrontendError> {
        let node: RawNode = serde_yaml_ng::from_str(input).map_err(|err| {
            let line = err.location().map(|loc| loc.line());
            FrontendError::Parse {
                format: "yaml",
                span: SourceSpan::new(source_path, String::new(), line),
                message: err.to_string(),
            }
        })?;
        finalize_node(node, source_path, input)
    }
}
