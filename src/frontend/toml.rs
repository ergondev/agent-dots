use std::path::Path;

use crate::frontend::raw::{RawNode, SourceSpan};
use crate::frontend::{FrontendError, ManifestFrontend, byte_offset_to_line, finalize_node};

/// TOML manifest frontend (`.toml`).
#[derive(Debug, Default, Clone, Copy)]
pub struct TomlFrontend;

impl ManifestFrontend for TomlFrontend {
    fn extensions(&self) -> &'static [&'static str] {
        &["toml"]
    }

    fn parse(&self, source_path: &Path, input: &str) -> Result<RawNode, FrontendError> {
        let node: RawNode = toml::from_str(input).map_err(|err| {
            let line = err
                .span()
                .map(|span| byte_offset_to_line(input, span.start));
            FrontendError::Parse {
                format: "toml",
                span: SourceSpan::new(source_path, String::new(), line),
                message: err.message().to_owned(),
            }
        })?;
        finalize_node(node, source_path, input)
    }
}
