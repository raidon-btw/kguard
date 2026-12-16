//! Error types and `Result` alias for `libkguard`.

use std::path::PathBuf;

pub type Result<T> = std::result::Result<T, KguardError>;

#[derive(Debug, thiserror::Error)]
pub enum KguardError {
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },

    #[error("protected path write blocked ({path}): {reason}")]
    ForbiddenSystemPath { path: PathBuf, reason: String },

    #[error("invalid mock root ({path}): sandbox directories must reside under /tmp")]
    InvalidMockRoot { path: PathBuf },

    #[error("refusing to run directly as root; start as an unprivileged user (privileged steps invoke pkexec)")]
    RunningAsRootForbidden,

    #[error("pkexec authorization failed ({op}, exit_code={exit_code:?}): {stderr}")]
    PrivilegeEscalationFailed {
        op: String,
        exit_code: Option<i32>,
        stderr: String,
    },

    #[error("backup integrity mismatch ({archive}): expected SHA-256 {expected_sha256}, computed {actual_sha256}")]
    BackupIntegrityMismatch {
        archive: PathBuf,
        expected_sha256: String,
        actual_sha256: String,
    },

    #[error("command failed ({program}, exit_code={exit_code:?}): {stderr}")]
    CommandFailed {
        program: String,
        exit_code: Option<i32>,
        stderr: String,
    },

    #[error("PTY stream error: {0}")]
    PtyError(String),

    #[error("parse error: {0}")]
    ParseError(String),
}

impl KguardError {
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}
