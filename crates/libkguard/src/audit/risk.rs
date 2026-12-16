//! Deterministic update risk scoring (`0..=100`) and actionable finding generation.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::audit::dkms::{DkmsMatrix, MatrixCellStatus};
use crate::audit::kernel::{KernelHealth, KernelInventory};

/// Severity assigned to an individual audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Warning,
    High,
    Critical,
}

/// Risk tier derived from the clamped `0..=100` score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskLevel {
    /// `0..=24` — Ready to update.
    Low,
    /// `25..=59` — Non-fatal warnings present.
    Moderate,
    /// `60..=84` — High probability of DKMS or boot regression.
    High,
    /// `85..=100` — Critical breakage detected; fix before updating.
    Critical,
}

impl RiskLevel {
    pub fn from_score(score: u8) -> Self {
        match score {
            0..=24 => Self::Low,
            25..=59 => Self::Moderate,
            60..=84 => Self::High,
            _ => Self::Critical,
        }
    }
}

/// Structured category for an audit finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FindingKind {
    MissingKernelHeaders {
        kernel: String,
        suggested_package: String,
        affected_dkms_count: usize,
    },
    DkmsBuildFailure {
        module_id: String,
        kernel: String,
        log_path: PathBuf,
        excerpt: Option<String>,
    },
    DkmsBrokenSource {
        module_id: String,
    },
    DkmsPartialOrUninstalled {
        module_id: String,
        kernel: String,
        detail: String,
    },
    DkmsAutoinstallDisabled {
        module_id: String,
    },
    RunningKernelMissingOnDisk {
        running_kernel: String,
    },
    OrphanedOrGhostKernelDir {
        kernel: String,
        health: KernelHealth,
    },
    PacmanDbLocked {
        lock_path: PathBuf,
    },
    BootDirectoryEmptyOrMissing {
        boot_dir: PathBuf,
    },
    NoVerifiedBootBackup,
}

/// Actionable diagnostic entry surfaced by the audit engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFinding {
    pub severity: Severity,
    pub kind: FindingKind,
    pub message: String,
    pub remediation: Option<String>,
}

/// Aggregated risk score, tier, and severity-ordered findings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskAssessment {
    pub score: u8,
    pub level: RiskLevel,
    pub findings: Vec<AuditFinding>,
}

/// Inputs used to compute [`RiskAssessment`].
pub struct RiskContext<'a> {
    pub kernels: &'a KernelInventory,
    pub dkms: &'a DkmsMatrix,
    pub pacman_lock_path: Option<PathBuf>,
    pub boot_dir: PathBuf,
    pub boot_populated: bool,
    pub has_boot_backup: bool,
}

/// Computes a deterministic `0..=100` risk score from kernel, DKMS, and boot state.
pub fn evaluate_risk(ctx: RiskContext<'_>) -> RiskAssessment {
    let mut raw_score: u32 = 0;
    let mut findings: Vec<AuditFinding> = Vec::new();
    let dkms_count = ctx.dkms.modules.len();

    let mut missing_header_kernels: usize = 0;
    for kernel in &ctx.kernels.kernels {
        match kernel.health {
            KernelHealth::Healthy => {}
            KernelHealth::MissingHeaders => {
                missing_header_kernels += 1;
                if dkms_count > 0 {
                    raw_score += if missing_header_kernels == 1 { 45 } else { 15 };
                    findings.push(AuditFinding {
                        severity: Severity::Critical,
                        kind: FindingKind::MissingKernelHeaders {
                            kernel: kernel.version.clone(),
                            suggested_package: kernel.expected_headers_pkg.clone(),
                            affected_dkms_count: dkms_count,
                        },
                        message: format!(
                            "Missing kernel headers for {}{}; {} DKMS module(s) cannot build.",
                            kernel.version,
                            if kernel.build_link_dangling {
                                " (dangling build symlink)"
                            } else {
                                ""
                            },
                            dkms_count
                        ),
                        remediation: Some(format!("Install `{}`.", kernel.expected_headers_pkg)),
                    });
                } else {
                    raw_score += 10;
                    findings.push(AuditFinding {
                        severity: Severity::Warning,
                        kind: FindingKind::MissingKernelHeaders {
                            kernel: kernel.version.clone(),
                            suggested_package: kernel.expected_headers_pkg.clone(),
                            affected_dkms_count: 0,
                        },
                        message: format!(
                            "Headers package `{}` is not installed for {} (no DKMS modules registered).",
                            kernel.expected_headers_pkg, kernel.version
                        ),
                        remediation: Some(format!(
                            "Install `{}` before adding DKMS modules.",
                            kernel.expected_headers_pkg
                        )),
                    });
                }
            }
            KernelHealth::OrphanedHeaders | KernelHealth::GhostDirectory => {
                raw_score += 8;
                findings.push(AuditFinding {
                    severity: Severity::Warning,
                    kind: FindingKind::OrphanedOrGhostKernelDir {
                        kernel: kernel.version.clone(),
                        health: kernel.health,
                    },
                    message: format!(
                        "/usr/lib/modules/{} contains untracked or orphaned files ({:?}).",
                        kernel.version, kernel.health
                    ),
                    remediation: Some(
                        "Check file ownership with `pacman -Qo` and remove stale leftovers."
                            .to_string(),
                    ),
                });
            }
        }
    }

    for module in &ctx.dkms.modules {
        if !module.source_valid {
            raw_score += 30;
            findings.push(AuditFinding {
                severity: Severity::Critical,
                kind: FindingKind::DkmsBrokenSource {
                    module_id: module.id.clone(),
                },
                message: format!(
                    "DKMS module {} has a missing or corrupted source tree / dkms.conf.",
                    module.id
                ),
                remediation: Some(format!("Reinstall the `{}` DKMS package.", module.name)),
            });
        } else if !module.autoinstall {
            raw_score += 12;
            findings.push(AuditFinding {
                severity: Severity::Warning,
                kind: FindingKind::DkmsAutoinstallDisabled {
                    module_id: module.id.clone(),
                },
                message: format!(
                    "AUTOINSTALL is disabled for {}; pacman hooks will skip automatic rebuilds.",
                    module.id
                ),
                remediation: Some("Set `AUTOINSTALL=\"yes\"` in dkms.conf.".to_string()),
            });
        }
    }

    let mut build_failures_count: usize = 0;
    for cell in &ctx.dkms.cells {
        match &cell.status {
            MatrixCellStatus::BuildFailed {
                log_path,
                error_excerpt,
            } => {
                build_failures_count += 1;
                raw_score += if build_failures_count == 1 { 35 } else { 15 };
                let detail = error_excerpt
                    .as_deref()
                    .map(|e| format!(" ({e})"))
                    .unwrap_or_default();
                findings.push(AuditFinding {
                    severity: Severity::Critical,
                    kind: FindingKind::DkmsBuildFailure {
                        module_id: cell.module_id.clone(),
                        kernel: cell.kernel_version.clone(),
                        log_path: log_path.clone(),
                        excerpt: error_excerpt.clone(),
                    },
                    message: format!(
                        "{} failed to build against kernel {}{}.",
                        cell.module_id, cell.kernel_version, detail
                    ),
                    remediation: Some(format!("Inspect build log: {}", log_path.display())),
                });
            }
            MatrixCellStatus::PartialInstall { missing_modules } => {
                raw_score += 25;
                let missing_list = missing_modules.join(", ");
                findings.push(AuditFinding {
                    severity: Severity::High,
                    kind: FindingKind::DkmsPartialOrUninstalled {
                        module_id: cell.module_id.clone(),
                        kernel: cell.kernel_version.clone(),
                        detail: format!("missing submodules: {missing_list}"),
                    },
                    message: format!(
                        "{} on {} is missing submodules ({missing_list}).",
                        cell.module_id, cell.kernel_version
                    ),
                    remediation: Some(format!(
                        "Run `dkms install {} -k {}`.",
                        cell.module_id, cell.kernel_version
                    )),
                });
            }
            MatrixCellStatus::BuiltNotInstalled => {
                raw_score += 18;
                findings.push(AuditFinding {
                    severity: Severity::High,
                    kind: FindingKind::DkmsPartialOrUninstalled {
                        module_id: cell.module_id.clone(),
                        kernel: cell.kernel_version.clone(),
                        detail: "built in DKMS tree, not installed under /usr/lib/modules"
                            .to_string(),
                    },
                    message: format!(
                        "{} is built for {} but not installed into the module tree.",
                        cell.module_id, cell.kernel_version
                    ),
                    remediation: Some(format!(
                        "Run `dkms install {} -k {}`.",
                        cell.module_id, cell.kernel_version
                    )),
                });
            }
            MatrixCellStatus::PendingBuild => {
                raw_score += 12;
                findings.push(AuditFinding {
                    severity: Severity::Warning,
                    kind: FindingKind::DkmsPartialOrUninstalled {
                        module_id: cell.module_id.clone(),
                        kernel: cell.kernel_version.clone(),
                        detail: "not built yet (added)".to_string(),
                    },
                    message: format!(
                        "{} has not been built for kernel {} yet.",
                        cell.module_id, cell.kernel_version
                    ),
                    remediation: Some(format!(
                        "Run `dkms autoinstall -k {}`.",
                        cell.kernel_version
                    )),
                });
            }
            MatrixCellStatus::Installed
            | MatrixCellStatus::BlockedMissingHeaders
            | MatrixCellStatus::BrokenSource
            | MatrixCellStatus::SkippedGhostKernel => {}
        }
    }

    if !ctx.kernels.running_kernel_present_on_disk {
        if let Some(active) = &ctx.kernels.running_kernel {
            raw_score += 15;
            findings.push(AuditFinding {
                severity: Severity::High,
                kind: FindingKind::RunningKernelMissingOnDisk {
                    running_kernel: active.clone(),
                },
                message: format!(
                    "Running kernel ({active}) module tree is absent on disk (reboot pending)."
                ),
                remediation: Some(
                    "Reboot into the updated kernel before running further updates.".to_string(),
                ),
            });
        }
    }

    if let Some(lock_path) = ctx.pacman_lock_path {
        raw_score += 15;
        findings.push(AuditFinding {
            severity: Severity::High,
            kind: FindingKind::PacmanDbLocked {
                lock_path: lock_path.clone(),
            },
            message: format!("Pacman database lock file exists: {}.", lock_path.display()),
            remediation: Some(
                "Verify no other pacman instance is running before removing stale lock."
                    .to_string(),
            ),
        });
    }

    if !ctx.boot_populated {
        raw_score += 25;
        findings.push(AuditFinding {
            severity: Severity::High,
            kind: FindingKind::BootDirectoryEmptyOrMissing {
                boot_dir: ctx.boot_dir,
            },
            message: "/boot directory is empty or unmounted; kernel updates may write to the root filesystem."
                .to_string(),
            remediation: Some(
                "Ensure the /boot (ESP) partition is mounted before updating.".to_string(),
            ),
        });
    }

    if !ctx.has_boot_backup {
        raw_score += 15;
        findings.push(AuditFinding {
            severity: Severity::Info,
            kind: FindingKind::NoVerifiedBootBackup,
            message: "No verified kguard /boot snapshot found.".to_string(),
            remediation: Some("Press [b] to create a /boot backup before updating.".to_string()),
        });
    }

    findings.sort_by_key(|a| std::cmp::Reverse(a.severity));

    let score = raw_score.min(100) as u8;
    let level = RiskLevel::from_score(score);

    RiskAssessment {
        score,
        level,
        findings,
    }
}
