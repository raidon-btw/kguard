//! `libkguard` — Core kernel-header audit, `/boot` archive recovery, and PTY `pacman` stream monitor.
//!
//! Modules:
//! - [`config`]: Configurable filesystem paths and execution mode (`/tmp` sandbox mock support).
//! - [`error`]: Central error types (`KguardError`).
//! - [`privilege`]: Privilege isolation (`pkexec` wrapper) and protected system path write guard.
//! - [`audit`]: `/usr/lib/modules` and `/var/lib/dkms` kernel-header consistency audit and risk scoring.
//! - [`recovery`]: `/boot` archiving, SHA-256 integrity verification, and restore management.
//! - [`stream`]: Pure-Rust PTY `pacman` output monitor and live DKMS build failure detector.

pub mod audit;
pub mod config;
pub mod error;
pub mod privilege;
pub mod recovery;
pub mod stream;

pub use audit::{run_system_audit, AuditReport};
pub use config::{KguardConfig, PrivilegeMode, UserFileConfig};
pub use error::{KguardError, Result};
pub use privilege::{PrivilegedOp, SafetyGuard, WriteIntent};
pub use recovery::{
    create_boot_backup, delete_backup, list_backups, prune_old_backups, restore_boot_backup,
    verify_backup, BackupManifest, RestoreOutcome,
};
pub use stream::{
    ConfirmLocale, DkmsFailureKind, DkmsFailureReport, PacmanPhase, PtyDimensions, PtySession,
    StreamEvent, StreamParser,
};
