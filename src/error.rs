use std::path::PathBuf;
use std::process::ExitCode;

/// Deterministic process exit codes defined by the Architecture RFC.
pub mod exit_code {
    /// Success (clean state or apply/rollback completed).
    pub const SUCCESS: u8 = 0;
    /// Unexpected I/O or runtime error.
    pub const RUNTIME_ERROR: u8 = 1;
    /// Invalid CLI arguments or unknown command (`clap` standard).
    pub const CLI_USAGE: u8 = 2;
    /// Drift detected in `--check` mode or unforced 3-way conflict.
    pub const DRIFT_OR_CONFLICT: u8 = 3;
    /// Inheritance resolution error (missing parent, cycle, or same-priority conflict).
    pub const RESOLUTION_ERROR: u8 = 4;
    /// Policy or lint failure (byte cap exceeded, unsafe permission rule, broken link, secret leak).
    pub const POLICY_VIOLATION: u8 = 5;
    /// Phase-2 secret resolution failure.
    pub const SECRET_RESOLUTION: u8 = 6;
}

/// Top-level error type for `agent-dots`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("file already exists (pass --force to overwrite): {path}")]
    AlreadyExists { path: PathBuf },

    #[error("JSON serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("manifest frontend error: {0}")]
    Frontend(#[from] crate::frontend::FrontendError),

    #[error("drift or conflict detected: {0}")]
    DriftOrConflict(String),

    #[error("{0}")]
    CasConflict(crate::sync::CasConflict),

    #[error("inheritance resolution failed: {0}")]
    Resolution(#[from] crate::engine::ResolutionError),

    #[error("policy or lint check failed: {0}")]
    PolicyViolation(String),

    #[error("lint gate failed: {0}")]
    LintFailure(String),

    #[error("secret resolution failed: {0}")]
    SecretResolution(String),

    #[error("trust boundary violation: {0}")]
    TrustBoundary(String),

    #[error("package hook failed: {0}")]
    HookFailure(String),

    #[error("store error: {0}")]
    Store(String),

    #[error("mcp server error: {0}")]
    Mcp(String),

    #[error("command '{command}' is not yet implemented")]
    NotImplemented { command: &'static str },
}

impl Error {
    /// Map this error to its deterministic process exit code.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Io { .. }
            | Self::AlreadyExists { .. }
            | Self::Serialization(_)
            | Self::Frontend(_)
            | Self::HookFailure(_)
            | Self::Store(_)
            | Self::Mcp(_)
            | Self::NotImplemented { .. } => exit_code::RUNTIME_ERROR,
            Self::DriftOrConflict(_) | Self::CasConflict(_) => exit_code::DRIFT_OR_CONFLICT,
            Self::Resolution(_) => exit_code::RESOLUTION_ERROR,
            Self::PolicyViolation(_) | Self::LintFailure(_) | Self::TrustBoundary(_) => {
                exit_code::POLICY_VIOLATION
            }
            Self::SecretResolution(_) => exit_code::SECRET_RESOLUTION,
        }
    }

    /// Return the structured [`crate::sync::CasConflict`] when this error is a `409 CAS` conflict.
    #[must_use]
    pub const fn as_cas_conflict(&self) -> Option<&crate::sync::CasConflict> {
        match self {
            Self::CasConflict(conflict) => Some(conflict),
            _ => None,
        }
    }

    /// Convert this error into a `std::process::ExitCode`.
    pub fn to_exit_code(&self) -> ExitCode {
        ExitCode::from(self.exit_code())
    }
}

/// Convenience `Result` alias using [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_rfc_contract() {
        assert_eq!(
            Error::AlreadyExists {
                path: PathBuf::from("a.toml"),
            }
            .exit_code(),
            exit_code::RUNTIME_ERROR
        );
        assert_eq!(
            Error::NotImplemented { command: "diff" }.exit_code(),
            exit_code::RUNTIME_ERROR
        );
        assert_eq!(
            Error::DriftOrConflict("local drift".into()).exit_code(),
            exit_code::DRIFT_OR_CONFLICT
        );
        assert_eq!(
            Error::Resolution(crate::engine::ResolutionError::CycleDetected {
                cycle: vec!["a".into(), "b".into(), "a".into()],
            })
            .exit_code(),
            exit_code::RESOLUTION_ERROR
        );
        assert_eq!(
            Error::PolicyViolation("byte cap exceeded".into()).exit_code(),
            exit_code::POLICY_VIOLATION
        );
        assert_eq!(
            Error::SecretResolution("missing env var".into()).exit_code(),
            exit_code::SECRET_RESOLUTION
        );
    }
}
