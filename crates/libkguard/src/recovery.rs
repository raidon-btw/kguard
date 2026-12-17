//! `/boot` backup (`pkexec` + `tar --zstd`), pure-Rust SHA-256 verification,
//! and FAT32 (`vfat`) `xattrs`/ownership-tolerant restore manager.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::audit::kernel::scan_kernels;
use crate::config::KguardConfig;
use crate::error::{KguardError, Result};
use crate::privilege::{
    build_privileged_command, check_privileged_exit, PrivilegedOp, SafetyGuard, WriteIntent,
};

pub const BOOT_ARCHIVE_FILENAME: &str = "boot.tar.zst";
pub const MANIFEST_FILENAME: &str = "manifest.json";

static BACKUP_SEQ: AtomicU32 = AtomicU32::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub id: String,
    pub created_at_epoch_secs: u64,
    pub label: Option<String>,
    pub running_kernel: Option<String>,
    pub installed_kernels: Vec<String>,
    pub archive_filename: String,
    pub archive_size_bytes: u64,
    pub sha256: String,
    pub entries: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreOutcome {
    pub manifest: BackupManifest,
    pub fat32_mode: bool,
    pub tolerated_warnings: Vec<String>,
}

/// Archives `config.boot_dir` with `tar --zstd`, computes its SHA-256 digest in pure Rust,
/// and writes `manifest.json` under a `0700`-mode snapshot directory.
pub fn create_boot_backup(config: &KguardConfig, label: Option<&str>) -> Result<BackupManifest> {
    if !config.boot_dir.exists() {
        return Err(KguardError::io(
            format!(
                "boot directory does not exist: {}",
                config.boot_dir.display()
            ),
            std::io::Error::from(std::io::ErrorKind::NotFound),
        ));
    }

    let safe_backup_root =
        SafetyGuard::assert_writable(config, &config.backup_dir, WriteIntent::BackupStore)?;
    ensure_dir_mode_0700(&safe_backup_root)?;

    let (epoch_secs, base_stamp) = current_utc_timestamp();
    let sanitized_label = label.map(sanitize_label).filter(|s| !s.is_empty());
    let backup_id =
        allocate_unique_backup_id(&safe_backup_root, &base_stamp, sanitized_label.as_deref());

    let snapshot_dir = safe_backup_root.join(&backup_id);
    let safe_snapshot_dir =
        SafetyGuard::assert_writable(config, &snapshot_dir, WriteIntent::BackupStore)?;
    ensure_dir_mode_0700(&safe_snapshot_dir)?;

    let archive_path = safe_snapshot_dir.join(BOOT_ARCHIVE_FILENAME);
    let safe_archive_path =
        SafetyGuard::assert_writable(config, &archive_path, WriteIntent::BackupStore)?;

    // Pre-create the archive file as the unprivileged user with 0600 permissions so `pkexec tar -cf`
    // writes into the user-owned inode, keeping it readable for SHA-256 verification even under root `umask 0077`.
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&safe_archive_path)
        .map_err(|e| {
            let _ = fs::remove_dir_all(&safe_snapshot_dir);
            KguardError::io(
                format!(
                    "failed to pre-create backup archive {}",
                    safe_archive_path.display()
                ),
                e,
            )
        })?;
    fs::set_permissions(&safe_archive_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
        let _ = fs::remove_dir_all(&safe_snapshot_dir);
        KguardError::io(
            format!(
                "failed to set 0600 permissions on {}",
                safe_archive_path.display()
            ),
            e,
        )
    })?;

    let tar_args: Vec<OsString> = vec![
        OsString::from("--zstd"),
        OsString::from("--numeric-owner"),
        OsString::from("--xattrs"),
        OsString::from("-cvpf"),
        safe_archive_path.as_os_str().to_os_string(),
        OsString::from("-C"),
        config.boot_dir.as_os_str().to_os_string(),
        OsString::from("."),
    ];

    let cmd_spec =
        build_privileged_command(config, PrivilegedOp::BootBackup, &config.tar_bin, &tar_args)?;

    let output = cmd_spec.to_std_command().output().map_err(|e| {
        let _ = fs::remove_dir_all(&safe_snapshot_dir);
        KguardError::io(
            format!(
                "failed to spawn tar backup command {}",
                cmd_spec.program.display()
            ),
            e,
        )
    })?;

    let stderr_text = String::from_utf8_lossy(&output.stderr);
    if let Err(err) = check_privileged_exit(
        config,
        PrivilegedOp::BootBackup,
        "tar (boot-backup)",
        output.status,
        &stderr_text,
    ) {
        let _ = fs::remove_dir_all(&safe_snapshot_dir);
        return Err(err);
    }

    let sha256 = compute_file_sha256(&safe_archive_path)?;
    let archive_size_bytes = fs::metadata(&safe_archive_path)
        .map_err(|e| {
            KguardError::io(
                format!(
                    "failed to stat backup archive {}",
                    safe_archive_path.display()
                ),
                e,
            )
        })?
        .len();

    let stdout_text = String::from_utf8_lossy(&output.stdout);
    let entries = parse_tar_verbose_entries(&stdout_text);

    let (running_kernel, installed_kernels) = match scan_kernels(config) {
        Ok(inv) => {
            let list = inv
                .kernels
                .into_iter()
                .filter(|k| k.is_installed_kernel())
                .map(|k| k.version)
                .collect();
            (inv.running_kernel, list)
        }
        Err(_) => (None, Vec::new()),
    };

    let manifest = BackupManifest {
        id: backup_id,
        created_at_epoch_secs: epoch_secs,
        label: sanitized_label,
        running_kernel,
        installed_kernels,
        archive_filename: BOOT_ARCHIVE_FILENAME.to_string(),
        archive_size_bytes,
        sha256,
        entries,
    };

    let manifest_path = safe_snapshot_dir.join(MANIFEST_FILENAME);
    let manifest_json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| KguardError::ParseError(format!("failed to serialize manifest: {e}")))?;

    fs::write(&manifest_path, manifest_json).map_err(|e| {
        KguardError::io(
            format!("failed to write manifest {}", manifest_path.display()),
            e,
        )
    })?;

    if let Some(keep) = config.max_backups.filter(|&n| n > 0) {
        let _ = prune_old_backups(config, keep)?;
    }

    Ok(manifest)
}

/// Lists available `/boot` snapshots sorted newest-first without requiring root privileges.
pub fn list_backups(config: &KguardConfig) -> Result<Vec<BackupManifest>> {
    if !config.backup_dir.exists() {
        return Ok(Vec::new());
    }

    let entries = fs::read_dir(&config.backup_dir).map_err(|e| {
        KguardError::io(
            format!(
                "failed to read backup directory {}",
                config.backup_dir.display()
            ),
            e,
        )
    })?;

    let mut manifests = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            KguardError::io(
                format!("failed to read entry in {}", config.backup_dir.display()),
                e,
            )
        })?;
        let manifest_path = entry.path().join(MANIFEST_FILENAME);
        if !manifest_path.is_file() {
            continue;
        }
        let raw = fs::read_to_string(&manifest_path).map_err(|e| {
            KguardError::io(
                format!("failed to read manifest {}", manifest_path.display()),
                e,
            )
        })?;
        let manifest: BackupManifest = serde_json::from_str(&raw).map_err(|e| {
            KguardError::ParseError(format!(
                "invalid manifest ({}): {e}",
                manifest_path.display()
            ))
        })?;
        manifests.push(manifest);
    }

    manifests.sort_by(|a, b| {
        b.created_at_epoch_secs
            .cmp(&a.created_at_epoch_secs)
            .then_with(|| b.id.cmp(&a.id))
    });
    Ok(manifests)
}

/// Loads `manifest.json` for `backup_id` and verifies the archive's SHA-256 digest.
pub fn verify_backup(config: &KguardConfig, backup_id: &str) -> Result<BackupManifest> {
    let snapshot_dir = resolve_snapshot_dir(config, backup_id)?;
    let manifest_path = snapshot_dir.join(MANIFEST_FILENAME);

    let raw = fs::read_to_string(&manifest_path).map_err(|e| {
        KguardError::io(
            format!("failed to read manifest {}", manifest_path.display()),
            e,
        )
    })?;
    let manifest: BackupManifest = serde_json::from_str(&raw).map_err(|e| {
        KguardError::ParseError(format!(
            "invalid manifest ({}): {e}",
            manifest_path.display()
        ))
    })?;

    let archive_path = snapshot_dir.join(&manifest.archive_filename);
    let actual_sha256 = compute_file_sha256(&archive_path)?;

    if !constant_time_hex_eq(&actual_sha256, &manifest.sha256) {
        return Err(KguardError::BackupIntegrityMismatch {
            archive: archive_path,
            expected_sha256: manifest.sha256,
            actual_sha256,
        });
    }

    Ok(manifest)
}

/// Verifies the snapshot's SHA-256 digest before extracting it into `config.boot_dir`.
///
/// - When `config.is_boot_fat32()` is `true`, uses `--no-xattrs --no-same-owner --no-same-permissions`
///   and tolerates FAT32 `xattrs`/ownership/mode warnings emitted by `tar`.
/// - On POSIX filesystems (`ext4`, `btrfs`, `tmpfs`), uses `--xattrs --numeric-owner -xpf`
///   to preserve `0600` (`initramfs-*.img`) permissions.
pub fn restore_boot_backup(config: &KguardConfig, backup_id: &str) -> Result<RestoreOutcome> {
    let safe_boot_dir =
        SafetyGuard::assert_writable(config, &config.boot_dir, WriteIntent::BootRestoreTarget)?;

    let manifest = verify_backup(config, backup_id)?;
    let snapshot_dir = resolve_snapshot_dir(config, backup_id)?;
    let archive_path = snapshot_dir.join(&manifest.archive_filename);

    if !safe_boot_dir.exists() {
        fs::create_dir_all(&safe_boot_dir).map_err(|e| {
            KguardError::io(
                format!(
                    "failed to create restore target {}",
                    safe_boot_dir.display()
                ),
                e,
            )
        })?;
    }

    let fat32_mode = config.is_boot_fat32();
    let tar_args: Vec<OsString> = if fat32_mode {
        vec![
            OsString::from("--zstd"),
            OsString::from("--no-xattrs"),
            OsString::from("--no-same-owner"),
            OsString::from("--no-same-permissions"),
            OsString::from("-xf"),
            archive_path.as_os_str().to_os_string(),
            OsString::from("-C"),
            safe_boot_dir.as_os_str().to_os_string(),
        ]
    } else {
        vec![
            OsString::from("--zstd"),
            OsString::from("--numeric-owner"),
            OsString::from("--xattrs"),
            OsString::from("-xpf"),
            archive_path.as_os_str().to_os_string(),
            OsString::from("-C"),
            safe_boot_dir.as_os_str().to_os_string(),
        ]
    };

    let cmd_spec = build_privileged_command(
        config,
        PrivilegedOp::BootRestore,
        &config.tar_bin,
        &tar_args,
    )?;

    let output = cmd_spec.to_std_command().output().map_err(|e| {
        KguardError::io(
            format!(
                "failed to spawn tar restore command {}",
                cmd_spec.program.display()
            ),
            e,
        )
    })?;

    let stderr_text = String::from_utf8_lossy(&output.stderr);
    let mut tolerated_warnings = Vec::new();

    if output.status.success() {
        if fat32_mode {
            tolerated_warnings = collect_non_empty_lines(&stderr_text);
        }
    } else {
        let exit_code = output.status.code();
        let is_pkexec_deny = matches!(config.privilege_mode, crate::config::PrivilegeMode::Pkexec)
            && !rustix::process::geteuid().is_root()
            && matches!(exit_code, Some(126 | 127));

        if fat32_mode && !is_pkexec_deny && is_only_fat32_metadata_warnings(&stderr_text) {
            tolerated_warnings = collect_non_empty_lines(&stderr_text);
        } else {
            check_privileged_exit(
                config,
                PrivilegedOp::BootRestore,
                "tar (boot-restore)",
                output.status,
                &stderr_text,
            )?;
        }
    }

    Ok(RestoreOutcome {
        manifest,
        fat32_mode,
        tolerated_warnings,
    })
}

/// Deletes the snapshot directory identified by `backup_id` after `SafetyGuard` validation.
pub fn delete_backup(config: &KguardConfig, backup_id: &str) -> Result<()> {
    let snapshot_dir = resolve_snapshot_dir(config, backup_id)?;
    let safe_dir = SafetyGuard::assert_writable(config, &snapshot_dir, WriteIntent::BackupStore)?;
    if !safe_dir.exists() {
        return Err(KguardError::io(
            format!("backup snapshot does not exist: {}", safe_dir.display()),
            std::io::Error::from(std::io::ErrorKind::NotFound),
        ));
    }
    fs::remove_dir_all(&safe_dir)
        .map_err(|e| KguardError::io(format!("failed to delete backup {}", safe_dir.display()), e))
}

/// Retains the `keep_latest` most recent snapshots and removes older snapshot directories.
pub fn prune_old_backups(config: &KguardConfig, keep_latest: usize) -> Result<usize> {
    let backups = list_backups(config)?;
    if backups.len() <= keep_latest {
        return Ok(0);
    }

    let mut removed = 0;
    for old in backups.into_iter().skip(keep_latest) {
        let dir = resolve_snapshot_dir(config, &old.id)?;
        let safe_dir = SafetyGuard::assert_writable(config, &dir, WriteIntent::BackupStore)?;
        if safe_dir.exists() {
            fs::remove_dir_all(&safe_dir).map_err(|e| {
                KguardError::io(
                    format!("failed to remove old backup {}", safe_dir.display()),
                    e,
                )
            })?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Streams `path` in 64 KiB chunks to compute its lowercase hex SHA-256 digest.
pub fn compute_file_sha256(path: &Path) -> Result<String> {
    let mut file = File::open(path).map_err(|e| {
        KguardError::io(
            format!("failed to open file for SHA-256 {}", path.display()),
            e,
        )
    })?;

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let read_bytes = file
            .read(&mut buf)
            .map_err(|e| KguardError::io(format!("SHA-256 read error on {}", path.display()), e))?;
        if read_bytes == 0 {
            break;
        }
        hasher.update(&buf[..read_bytes]);
    }

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

fn resolve_snapshot_dir(config: &KguardConfig, backup_id: &str) -> Result<PathBuf> {
    if backup_id.is_empty()
        || backup_id == "."
        || backup_id == ".."
        || backup_id.contains('/')
        || backup_id.contains('\\')
    {
        return Err(KguardError::ParseError(format!(
            "invalid backup identifier: {backup_id}"
        )));
    }
    Ok(config.backup_dir.join(backup_id))
}

fn ensure_dir_mode_0700(path: &Path) -> Result<()> {
    if !path.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|e| {
                KguardError::io(
                    format!("failed to create 0700 directory {}", path.display()),
                    e,
                )
            })?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| {
        KguardError::io(
            format!("failed to set 0700 permissions on {}", path.display()),
            e,
        )
    })?;
    Ok(())
}

/// Checks whether non-zero `tar` stderr output consists solely of FAT32-unsupported
/// metadata warnings (`xattr`, `chown`, `chmod`, `utime`) rather than real extraction errors.
pub(crate) fn is_only_fat32_metadata_warnings(stderr: &str) -> bool {
    let mut saw_metadata_warning = false;

    for raw_line in stderr.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();

        if lower.contains("exiting with failure status due to previous errors")
            || lower.contains("önceki hatalardan dolayı başarısız")
        {
            continue;
        }

        let is_benign_fat_msg = lower.contains("xattr")
            || lower.contains("cannot set")
            || lower.contains("cannot change ownership")
            || lower.contains("cannot change mode")
            || lower.contains("cannot utime")
            || lower.contains("operation not supported")
            || (lower.contains("operation not permitted")
                && (lower.contains("ownership")
                    || lower.contains("mode")
                    || lower.contains("utime")
                    || lower.contains("xattr")))
            || lower.contains("desteklenmiyor")
            || lower.contains("sahipliği değiştirilemiyor");

        if is_benign_fat_msg {
            saw_metadata_warning = true;
        } else {
            return false;
        }
    }

    saw_metadata_warning
}

fn collect_non_empty_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn parse_tar_verbose_entries(stdout: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in stdout.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "." || trimmed == "./" {
            continue;
        }
        let cleaned = trimmed.strip_prefix("./").unwrap_or(trimmed);
        if !cleaned.is_empty() {
            out.push(cleaned.to_string());
        }
    }
    out
}

fn sanitize_label(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

fn allocate_unique_backup_id(root: &Path, base_stamp: &str, label: Option<&str>) -> String {
    loop {
        let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed) % 1000;
        let candidate = match label {
            Some(lbl) => format!("{base_stamp}_{seq:03}_{lbl}"),
            None => format!("{base_stamp}_{seq:03}"),
        };
        if !root.join(&candidate).exists() {
            return candidate;
        }
    }
}

fn constant_time_hex_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (ba, bb) in a.bytes().zip(b.bytes()) {
        diff |= ba.to_ascii_lowercase() ^ bb.to_ascii_lowercase();
    }
    diff == 0
}

/// Formats UTC `YYYYMMDD_HHMMSS` from `SystemTime` using civil-from-days arithmetic.
fn current_utc_timestamp() -> (u64, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    let stamp = format!("{year:04}{month:02}{day:02}_{hour:02}{minute:02}{second:02}");
    (secs, stamp)
}
