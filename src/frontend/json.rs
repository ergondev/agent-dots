use std::path::Path;

use crate::frontend::raw::{RawNode, SourceSpan};
use crate::frontend::{FrontendError, ManifestFrontend, finalize_node};

/// JSON manifest frontend (`.json`).
#[derive(Debug, Default, Clone, Copy)]
pub struct JsonFrontend;

impl ManifestFrontend for JsonFrontend {
    fn extensions(&self) -> &'static [&'static str] {
        &["json"]
    }

    fn parse(&self, source_path: &Path, input: &str) -> Result<RawNode, FrontendError> {
        let node: RawNode = serde_json::from_str(input).map_err(|err| {
            let line = (err.line() > 0).then_some(err.line());
            FrontendError::Parse {
                format: "json",
                span: SourceSpan::new(source_path, String::new(), line),
                message: err.to_string(),
            }
        })?;
        finalize_node(node, source_path, input)
    }
}
