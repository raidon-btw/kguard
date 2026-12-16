//! Kernel-header consistency, DKMS module matrix, and update risk assessment subsystem.

pub mod dkms;
pub mod kernel;
pub mod risk;

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::audit::dkms::{scan_dkms_matrix, DkmsMatrix};
use crate::audit::kernel::{scan_kernels, KernelInventory};
use crate::audit::risk::{evaluate_risk, RiskAssessment, RiskContext};
use crate::config::KguardConfig;
use crate::error::Result;

/// Read-only system audit report generated without elevated privileges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    pub kernels: KernelInventory,
    pub dkms: DkmsMatrix,
    pub risk: RiskAssessment,
    pub pacman_db_locked: bool,
    pub boot_populated: bool,
    pub has_boot_backup: bool,
}

/// Scans configured directories read-only and builds the kernel inventory,
/// DKMS compatibility matrix, and deterministic risk assessment.
pub fn run_system_audit(config: &KguardConfig) -> Result<AuditReport> {
    let kernels = scan_kernels(config)?;
    let dkms = scan_dkms_matrix(config, &kernels)?;

    let lock_file = config.pacman_db_dir.join("db.lck");
    let pacman_lock_path = lock_file.exists().then_some(lock_file);
    let pacman_db_locked = pacman_lock_path.is_some();

    let boot_populated = inspect_boot_populated(&config.boot_dir);
    let has_boot_backup = inspect_has_backup_manifest(&config.backup_dir);

    let risk = evaluate_risk(RiskContext {
        kernels: &kernels,
        dkms: &dkms,
        pacman_lock_path,
        boot_dir: config.boot_dir.clone(),
        boot_populated,
        has_boot_backup,
    });

    Ok(AuditReport {
        kernels,
        dkms,
        risk,
        pacman_db_locked,
        boot_populated,
        has_boot_backup,
    })
}

/// Checks whether `/boot` is accessible and non-empty.
/// When `/boot` is mounted with `0700` (`root:root`), unprivileged `read_dir` yields
/// `PermissionDenied`, which confirms the mountpoint exists rather than being an empty directory.
fn inspect_boot_populated(boot_dir: &Path) -> bool {
    match fs::read_dir(boot_dir) {
        Ok(mut entries) => entries.next().is_some(),
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => true,
        Err(_) => false,
    }
}

/// Checks whether `backup_dir` contains at least one snapshot folder with `manifest.json`.
fn inspect_has_backup_manifest(backup_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(backup_dir) else {
        return false;
    };
    entries
        .flatten()
        .any(|entry| entry.path().join("manifest.json").is_file())
}
