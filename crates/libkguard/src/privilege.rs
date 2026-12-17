//! Privilege escalation boundary (`pkexec` command builder) and filesystem write guard (`SafetyGuard`).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use crate::config::{
    is_strict_subpath_of, resolve_effective_path, validate_tmp_sandbox_root, KguardConfig,
    PrivilegeMode,
};
use crate::error::{KguardError, Result};

/// Operations permitted to request root privileges via `pkexec`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivilegedOp {
    /// Create a `/boot` archive snapshot.
    BootBackup,
    /// Extract a verified backup archive into `/boot`.
    BootRestore,
    /// Execute a `pacman` package transaction.
    PacmanTransaction,
}

impl PrivilegedOp {
    /// Short operation identifier used in error reporting.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BootBackup => "boot-backup",
            Self::BootRestore => "boot-restore",
            Self::PacmanTransaction => "pacman-transaction",
        }
    }
}

/// Purpose of a filesystem write validated by [`SafetyGuard`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteIntent {
    /// Writing a backup archive or `manifest.json` inside `backup_dir`.
    BackupStore,
    /// Restoring archived files into `boot_dir`.
    BootRestoreTarget,
}

/// Shell-free `execve` argument vector specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub op: PrivilegedOp,
    pub program: PathBuf,
    pub args: Vec<OsString>,
}

impl CommandSpec {
    /// Builds a `std::process::Command` directly without invoking a shell interpreter.
    pub fn to_std_command(&self) -> Command {
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args);
        cmd
    }
}

/// Runtime guard preventing unauthorized or test-time writes to critical system trees
/// (`/boot`, `/var/lib/pacman`, `/var/lib/dkms`, `/usr/lib/modules`).
pub struct SafetyGuard;

impl SafetyGuard {
    /// System directories that are strictly read-only across all execution modes.
    const ALWAYS_READONLY_SYSTEM_DIRS: &'static [&'static str] =
        &["/var/lib/pacman", "/var/lib/dkms", "/usr/lib/modules"];

    /// Boot directories protected against writes in sandbox/test modes and backup storage.
    const PROTECTED_BOOT_DIRS: &'static [&'static str] = &["/boot", "/efi"];

    /// Validates that `target` is safe to write under `config` for `intent`.
    /// Returns the symlink-resolved effective path on success.
    pub fn assert_writable(
        config: &KguardConfig,
        target: &Path,
        intent: WriteIntent,
    ) -> Result<PathBuf> {
        let resolved_target = resolve_effective_path(target)?;

        for forbidden in Self::ALWAYS_READONLY_SYSTEM_DIRS {
            let forbidden_path = Path::new(forbidden);
            if resolved_target.starts_with(forbidden_path) {
                return Err(KguardError::ForbiddenSystemPath {
                    path: resolved_target,
                    reason: format!("{forbidden} is strictly read-only"),
                });
            }
        }

        match &config.privilege_mode {
            PrivilegeMode::DirectMock { sandbox_root } => {
                let valid_sandbox = validate_tmp_sandbox_root(sandbox_root)?;
                for boot_sys in Self::PROTECTED_BOOT_DIRS {
                    if resolved_target.starts_with(Path::new(boot_sys)) {
                        return Err(KguardError::ForbiddenSystemPath {
                            path: resolved_target,
                            reason: format!("DirectMock mode cannot write to host {boot_sys}"),
                        });
                    }
                }

                if resolved_target != valid_sandbox
                    && !is_strict_subpath_of(&resolved_target, &valid_sandbox)
                {
                    return Err(KguardError::ForbiddenSystemPath {
                        path: resolved_target,
                        reason: format!(
                            "DirectMock writes must stay within {}",
                            valid_sandbox.display()
                        ),
                    });
                }
            }
            PrivilegeMode::Pkexec => {
                let resolved_boot = resolve_effective_path(&config.boot_dir)?;
                match intent {
                    WriteIntent::BackupStore => {
                        for boot_sys in Self::PROTECTED_BOOT_DIRS {
                            if resolved_target.starts_with(Path::new(boot_sys)) {
                                return Err(KguardError::ForbiddenSystemPath {
                                    path: resolved_target,
                                    reason: format!(
                                        "backup destination cannot reside inside {boot_sys}"
                                    ),
                                });
                            }
                        }
                        if resolved_target.starts_with(&resolved_boot) {
                            return Err(KguardError::ForbiddenSystemPath {
                                path: resolved_target,
                                reason: format!(
                                    "backup destination cannot reside inside configured boot_dir ({})",
                                    resolved_boot.display()
                                ),
                            });
                        }
                    }
                    WriteIntent::BootRestoreTarget => {
                        if resolved_target != resolved_boot
                            && !is_strict_subpath_of(&resolved_target, &resolved_boot)
                        {
                            return Err(KguardError::ForbiddenSystemPath {
                                path: resolved_target,
                                reason: format!(
                                    "restore target does not match configured boot_dir ({})",
                                    resolved_boot.display()
                                ),
                            });
                        }
                    }
                }
            }
        }

        Ok(resolved_target)
    }
}

/// Verifies that the current process was started as a regular unprivileged user (`euid != 0`).
pub fn ensure_unprivileged_user() -> Result<()> {
    if rustix::process::geteuid().is_root() {
        return Err(KguardError::RunningAsRootForbidden);
    }
    Ok(())
}

/// Constructs a command specification wrapped with `pkexec` when unprivileged in production mode,
/// or invoked directly when already running as `root` (e.g. inside an ALPM hook) or in a `/tmp` sandbox.
pub fn build_privileged_command(
    config: &KguardConfig,
    op: PrivilegedOp,
    target_binary: &Path,
    target_args: &[OsString],
) -> Result<CommandSpec> {
    build_privileged_command_with_euid(
        config,
        op,
        target_binary,
        target_args,
        rustix::process::geteuid().is_root(),
    )
}

pub(crate) fn build_privileged_command_with_euid(
    config: &KguardConfig,
    op: PrivilegedOp,
    target_binary: &Path,
    target_args: &[OsString],
    is_euid_root: bool,
) -> Result<CommandSpec> {
    match &config.privilege_mode {
        PrivilegeMode::Pkexec if is_euid_root => Ok(CommandSpec {
            op,
            program: target_binary.to_path_buf(),
            args: target_args.to_vec(),
        }),
        PrivilegeMode::Pkexec => {
            let mut args = Vec::with_capacity(1 + target_args.len());
            args.push(target_binary.as_os_str().to_os_string());
            args.extend(target_args.iter().cloned());
            Ok(CommandSpec {
                op,
                program: config.pkexec_bin.clone(),
                args,
            })
        }
        PrivilegeMode::DirectMock { sandbox_root } => {
            let _ = validate_tmp_sandbox_root(sandbox_root)?;
            Ok(CommandSpec {
                op,
                program: target_binary.to_path_buf(),
                args: target_args.to_vec(),
            })
        }
    }
}

/// Interprets process exit codes, distinguishing `pkexec` authorization errors (`126`/`127`)
/// when `pkexec` was actually used (`!geteuid().is_root()`).
pub fn check_privileged_exit(
    config: &KguardConfig,
    op: PrivilegedOp,
    program_label: &str,
    status: ExitStatus,
    stderr: &str,
) -> Result<()> {
    if status.success() {
        return Ok(());
    }

    let code = status.code();
    let used_pkexec = matches!(config.privilege_mode, PrivilegeMode::Pkexec)
        && !rustix::process::geteuid().is_root();
    if used_pkexec && matches!(code, Some(126 | 127)) {
        return Err(KguardError::PrivilegeEscalationFailed {
            op: op.as_str().to_string(),
            exit_code: code,
            stderr: stderr.trim().to_string(),
        });
    }

    Err(KguardError::CommandFailed {
        program: program_label.to_string(),
        exit_code: code,
        stderr: stderr.trim().to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn make_tmp_dir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("kguard-priv-test-")
            .tempdir_in("/tmp")
            .expect("failed to create temporary directory in /tmp")
    }

    #[test]
    fn safety_guard_blocks_real_system_dirs_in_all_modes() {
        let tmp = make_tmp_dir();
        let mock_cfg = KguardConfig::mock_in_tmp(tmp.path()).unwrap();
        let prod_cfg = KguardConfig::system_default();

        for cfg in [&mock_cfg, &prod_cfg] {
            assert!(matches!(
                SafetyGuard::assert_writable(
                    cfg,
                    Path::new("/var/lib/pacman/db.lck"),
                    WriteIntent::BackupStore
                ),
                Err(KguardError::ForbiddenSystemPath { .. })
            ));
            assert!(matches!(
                SafetyGuard::assert_writable(
                    cfg,
                    Path::new("/var/lib/dkms/nvidia"),
                    WriteIntent::BackupStore
                ),
                Err(KguardError::ForbiddenSystemPath { .. })
            ));
            assert!(matches!(
                SafetyGuard::assert_writable(
                    cfg,
                    Path::new("/boot/backups"),
                    WriteIntent::BackupStore
                ),
                Err(KguardError::ForbiddenSystemPath { .. })
            ));
        }

        assert!(matches!(
            SafetyGuard::assert_writable(
                &mock_cfg,
                Path::new("/boot/vmlinuz-linux"),
                WriteIntent::BootRestoreTarget
            ),
            Err(KguardError::ForbiddenSystemPath { .. })
        ));
        assert!(matches!(
            SafetyGuard::assert_writable(
                &mock_cfg,
                Path::new("/efi/EFI/Linux"),
                WriteIntent::BootRestoreTarget
            ),
            Err(KguardError::ForbiddenSystemPath { .. })
        ));
    }

    #[test]
    fn safety_guard_blocks_symlink_escape_from_tmp_to_boot() {
        let tmp = make_tmp_dir();
        let cfg = KguardConfig::mock_in_tmp(tmp.path()).unwrap();

        let sneak_link = tmp.path().join("sneak_boot");
        symlink("/boot", &sneak_link).unwrap();

        let target = sneak_link.join("initramfs-linux.img");
        assert!(matches!(
            SafetyGuard::assert_writable(&cfg, &target, WriteIntent::BootRestoreTarget),
            Err(KguardError::ForbiddenSystemPath { .. })
        ));
    }

    #[test]
    fn safety_guard_allows_mock_backup_and_mock_boot_inside_tmp() {
        let tmp = make_tmp_dir();
        let cfg = KguardConfig::mock_in_tmp(tmp.path()).unwrap();

        let backup_target = cfg.backup_dir.join("20261216_135600/boot.tar.zst");
        assert!(
            SafetyGuard::assert_writable(&cfg, &backup_target, WriteIntent::BackupStore).is_ok()
        );

        let restore_target = cfg.boot_dir.clone();
        assert!(SafetyGuard::assert_writable(
            &cfg,
            &restore_target,
            WriteIntent::BootRestoreTarget
        )
        .is_ok());
    }

    #[test]
    fn build_privileged_command_respects_privilege_mode_and_root_euid_without_shell() {
        let prod_cfg = KguardConfig::system_default();
        let spec = build_privileged_command_with_euid(
            &prod_cfg,
            PrivilegedOp::PacmanTransaction,
            Path::new("/usr/bin/pacman"),
            &[OsString::from("-Syu")],
            false,
        )
        .unwrap();
        assert_eq!(spec.program, PathBuf::from("pkexec"));
        assert_eq!(
            spec.args,
            vec![OsString::from("/usr/bin/pacman"), OsString::from("-Syu")]
        );

        // When running as UID 0 (e.g. inside an ALPM hook), tar runs directly without pkexec
        let root_spec = build_privileged_command_with_euid(
            &prod_cfg,
            PrivilegedOp::BootBackup,
            Path::new("tar"),
            &[OsString::from("-cf"), OsString::from("boot.tar.zst")],
            true,
        )
        .unwrap();
        assert_eq!(root_spec.program, PathBuf::from("tar"));
        assert_eq!(
            root_spec.args,
            vec![OsString::from("-cf"), OsString::from("boot.tar.zst")]
        );

        let tmp = make_tmp_dir();
        let mock_cfg = KguardConfig::mock_in_tmp(tmp.path()).unwrap();
        let mock_spec = build_privileged_command(
            &mock_cfg,
            PrivilegedOp::BootBackup,
            Path::new("tar"),
            &[OsString::from("-cf"), OsString::from("out.tar")],
        )
        .unwrap();
        assert_eq!(mock_spec.program, PathBuf::from("tar"));
        assert_eq!(
            mock_spec.args,
            vec![OsString::from("-cf"), OsString::from("out.tar")]
        );
    }
}
