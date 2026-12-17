//! Headless CLI subcommand runners (`audit`, `backup`, `verify`) for scripts and ALPM hooks.

use std::path::PathBuf;

use anyhow::{anyhow, Result};
use libkguard::audit::dkms::MatrixCellStatus;
use libkguard::{
    create_boot_backup, list_backups, run_system_audit, verify_backup, AuditReport, KguardConfig,
};
use serde::Serialize;

use crate::cli::HeadlessCommand;

#[derive(Debug, Serialize)]
struct BackupJsonOutput {
    status: &'static str,
    id: String,
    archive_path: PathBuf,
    archive_size_bytes: u64,
    sha256: String,
    created_at_epoch_secs: u64,
    running_kernel: Option<String>,
    installed_kernels: Vec<String>,
    entry_count: usize,
}

#[derive(Debug, Serialize)]
struct VerifyJsonOutput {
    status: &'static str,
    valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    entry_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Executes a headless CLI subcommand and returns the process exit code (`0`, `1`, or `2`).
pub fn execute_headless(config: &KguardConfig, command: HeadlessCommand) -> Result<u8> {
    match command {
        HeadlessCommand::Audit { json, fail_on } => run_audit(config, json, fail_on),
        HeadlessCommand::Backup { json } => run_backup(config, json),
        HeadlessCommand::Verify { backup_id, json } => run_verify(config, backup_id, json),
    }
}

fn run_audit(
    config: &KguardConfig,
    json: bool,
    fail_on: Option<libkguard::audit::risk::RiskLevel>,
) -> Result<u8> {
    let report = run_system_audit(config)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_audit_text(&report);
    }

    if let Some(threshold) = fail_on {
        if report.risk.level >= threshold {
            return Ok(2);
        }
    }

    Ok(0)
}

fn run_backup(config: &KguardConfig, json: bool) -> Result<u8> {
    let manifest = create_boot_backup(config, Some("cli"))?;
    let archive_path = config
        .backup_dir
        .join(&manifest.id)
        .join(&manifest.archive_filename);

    if json {
        let payload = BackupJsonOutput {
            status: "ok",
            id: manifest.id,
            archive_path,
            archive_size_bytes: manifest.archive_size_bytes,
            sha256: manifest.sha256,
            created_at_epoch_secs: manifest.created_at_epoch_secs,
            running_kernel: manifest.running_kernel,
            installed_kernels: manifest.installed_kernels,
            entry_count: manifest.entries.len(),
        };
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!("id: {}", manifest.id);
        println!("archive_path: {}", archive_path.display());
        println!("sha256: {}", manifest.sha256);
        println!("archive_size_bytes: {}", manifest.archive_size_bytes);
    }

    Ok(0)
}

fn run_verify(config: &KguardConfig, backup_id: Option<String>, json: bool) -> Result<u8> {
    let resolved_id = match backup_id {
        Some(explicit) => Ok(explicit),
        None => list_backups(config)?
            .into_iter()
            .next()
            .map(|m| m.id)
            .ok_or_else(|| anyhow!("no /boot backups found in {}", config.backup_dir.display())),
    };

    let target_id = match resolved_id {
        Ok(id) => id,
        Err(err) => {
            if json {
                let payload = VerifyJsonOutput {
                    status: "error",
                    valid: false,
                    id: None,
                    archive_path: None,
                    archive_size_bytes: None,
                    sha256: None,
                    entry_count: None,
                    error: Some(err.to_string()),
                };
                println!("{}", serde_json::to_string_pretty(&payload)?);
                return Ok(1);
            }
            return Err(err);
        }
    };

    match verify_backup(config, &target_id) {
        Ok(manifest) => {
            let archive_path = config
                .backup_dir
                .join(&manifest.id)
                .join(&manifest.archive_filename);
            if json {
                let payload = VerifyJsonOutput {
                    status: "verified",
                    valid: true,
                    id: Some(manifest.id),
                    archive_path: Some(archive_path),
                    archive_size_bytes: Some(manifest.archive_size_bytes),
                    sha256: Some(manifest.sha256),
                    entry_count: Some(manifest.entries.len()),
                    error: None,
                };
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!("verified: {}", manifest.id);
                println!("archive_path: {}", archive_path.display());
                println!("sha256: {}", manifest.sha256);
            }
            Ok(0)
        }
        Err(err) => {
            if json {
                let payload = VerifyJsonOutput {
                    status: "error",
                    valid: false,
                    id: Some(target_id),
                    archive_path: None,
                    archive_size_bytes: None,
                    sha256: None,
                    entry_count: None,
                    error: Some(err.to_string()),
                };
                println!("{}", serde_json::to_string_pretty(&payload)?);
                Ok(1)
            } else {
                Err(err.into())
            }
        }
    }
}

fn print_audit_text(report: &AuditReport) {
    let running = report
        .kernels
        .running_kernel
        .as_deref()
        .unwrap_or("unknown");
    println!(
        "Risk Score: {}/100 ({:?})",
        report.risk.score, report.risk.level
    );
    println!(
        "Running Kernel: {} (on_disk={}) | Boot Populated: {} | Pacman Lock: {} | Verified Backup: {}",
        running,
        report.kernels.running_kernel_present_on_disk,
        report.boot_populated,
        report.pacman_db_locked,
        report.has_boot_backup
    );

    println!("\nKernels ({}):", report.kernels.kernels.len());
    if report.kernels.kernels.is_empty() {
        println!("  (none)");
    } else {
        println!(
            "  {:<24} {:<16} {:<16} HEADERS",
            "VERSION", "PKGBASE", "HEALTH"
        );
        for k in &report.kernels.kernels {
            println!(
                "  {:<24} {:<16} {:<16} {}",
                k.version,
                k.pkgbase.as_deref().unwrap_or("-"),
                format!("{:?}", k.health),
                k.expected_headers_pkg
            );
        }
    }

    println!("\nDKMS Modules ({}):", report.dkms.modules.len());
    if report.dkms.modules.is_empty() {
        println!("  (none)");
    } else {
        for m in &report.dkms.modules {
            println!(
                "  {} (source_valid={}, autoinstall={})",
                m.id, m.source_valid, m.autoinstall
            );
            for k in &report.kernels.kernels {
                if let Some(cell) = report.dkms.cell_for(&m.id, &k.version) {
                    println!(
                        "    -> {:<22} : {}",
                        k.version,
                        format_cell_text(&cell.status)
                    );
                }
            }
        }
    }

    if !report.risk.findings.is_empty() {
        println!("\nFindings ({}):", report.risk.findings.len());
        for f in &report.risk.findings {
            print!("  [{:?}] {}", f.severity, f.message);
            if let Some(rem) = &f.remediation {
                print!(" (Fix: {rem})");
            }
            println!();
        }
    }
}

fn format_cell_text(status: &MatrixCellStatus) -> String {
    match status {
        MatrixCellStatus::Installed => "Installed".to_string(),
        MatrixCellStatus::PartialInstall { missing_modules } => {
            format!("PartialInstall (missing: {})", missing_modules.join(", "))
        }
        MatrixCellStatus::BuiltNotInstalled => "BuiltNotInstalled".to_string(),
        MatrixCellStatus::PendingBuild => "PendingBuild".to_string(),
        MatrixCellStatus::BlockedMissingHeaders => "BlockedMissingHeaders".to_string(),
        MatrixCellStatus::BuildFailed { log_path, .. } => {
            format!("BuildFailed ({})", log_path.display())
        }
        MatrixCellStatus::BrokenSource => "BrokenSource".to_string(),
        MatrixCellStatus::SkippedGhostKernel => "SkippedGhostKernel".to_string(),
    }
}
