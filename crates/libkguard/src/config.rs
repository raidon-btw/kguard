//! Configurable system and `/tmp` sandbox directory paths (`KguardConfig`).

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{KguardError, Result};

/// Controls how privileged operations (`recovery` and `pacman`) are executed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivilegeMode {
    /// Production mode: wraps backup/restore and `pacman` commands with `pkexec`.
    Pkexec,
    /// Sandbox test mode: executes commands directly without `pkexec`, strictly confined to `/tmp`.
    DirectMock { sandbox_root: PathBuf },
}

/// Optional user or system-wide overrides loaded from `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserFileConfig {
    pub boot_dir: Option<PathBuf>,
    pub backup_dir: Option<PathBuf>,
    pub max_backups: Option<usize>,
}

/// System-wide configuration file path used by root / ALPM hooks when no user config exists.
pub const SYSTEM_CONFIG_PATH: &str = "/etc/kguard/config.toml";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KguardConfig {
    pub modules_dir: PathBuf,
    pub dkms_dir: PathBuf,
    pub usr_src_dir: PathBuf,
    pub boot_dir: PathBuf,
    pub backup_dir: PathBuf,
    pub max_backups: Option<usize>,
    pub pacman_db_dir: PathBuf,
    pub osrelease_path: PathBuf,
    pub mounts_path: PathBuf,
    pub pkexec_bin: PathBuf,
    pub pacman_bin: PathBuf,
    pub tar_bin: PathBuf,
    pub privilege_mode: PrivilegeMode,
}

impl KguardConfig {
    /// Returns built-in default paths for a standard Arch Linux installation.
    pub fn system_default() -> Self {
        let backup_dir = default_user_backup_dir();
        Self {
            modules_dir: PathBuf::from("/usr/lib/modules"),
            dkms_dir: PathBuf::from("/var/lib/dkms"),
            usr_src_dir: PathBuf::from("/usr/src"),
            boot_dir: PathBuf::from("/boot"),
            backup_dir,
            max_backups: None,
            pacman_db_dir: PathBuf::from("/var/lib/pacman"),
            osrelease_path: PathBuf::from("/proc/sys/kernel/osrelease"),
            mounts_path: PathBuf::from("/proc/mounts"),
            pkexec_bin: PathBuf::from("pkexec"),
            pacman_bin: PathBuf::from("pacman"),
            tar_bin: PathBuf::from("tar"),
            privilege_mode: PrivilegeMode::Pkexec,
        }
    }

    /// Ordered configuration search candidates:
    /// 1) `$XDG_CONFIG_HOME/kguard/config.toml`
    /// 2) `$HOME/.config/kguard/config.toml`
    /// 3) `/etc/kguard/config.toml`
    pub fn default_config_search_paths() -> Vec<PathBuf> {
        candidate_config_paths(
            env::var_os("XDG_CONFIG_HOME").as_deref(),
            env::var_os("HOME").as_deref(),
            Path::new(SYSTEM_CONFIG_PATH),
        )
    }

    /// Loads [`Self::system_default()`] overlaid with the first existing config file in
    /// [`Self::default_config_search_paths()`]. Missing files fall back to built-in defaults.
    pub fn load_system_default() -> Result<Self> {
        let candidates = Self::default_config_search_paths();
        Self::load_from_search_paths(&candidates)
    }

    /// Evaluates `candidates` in priority order, loading the first file that exists on disk.
    /// If none of the candidate files exist, returns [`Self::system_default()`].
    pub fn load_from_search_paths(candidates: &[PathBuf]) -> Result<Self> {
        for candidate in candidates {
            match fs::metadata(candidate) {
                Ok(_) => return Self::load_from_file(candidate),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(KguardError::io(
                        format!("failed to access config file {}", candidate.display()),
                        err,
                    ));
                }
            }
        }
        Ok(Self::system_default())
    }

    /// Loads [`Self::system_default()`] overlaid with TOML settings from `path`.
    /// If `path` does not exist, returns [`Self::system_default()`] without error.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let mut cfg = Self::system_default();

        let raw = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(cfg),
            Err(err) => {
                return Err(KguardError::io(
                    format!("failed to read config file {}", path.display()),
                    err,
                ));
            }
        };

        let overrides = Self::parse_toml_overrides(&raw, path)?;
        let home_env = env::var_os("HOME");
        cfg.apply_user_overrides(overrides, home_env.as_deref())?;
        Ok(cfg)
    }

    /// Loads an explicit `--config <PATH>` file, failing if the file does not exist.
    /// When `self` is in [`PrivilegeMode::DirectMock`], path overrides are confined inside
    /// the `/tmp` sandbox root so host directories are never targeted.
    pub fn apply_explicit_config_file(&mut self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        let raw = fs::read_to_string(path).map_err(|e| {
            KguardError::io(format!("failed to read config file {}", path.display()), e)
        })?;
        let overrides = Self::parse_toml_overrides(&raw, path)?;

        match &self.privilege_mode {
            PrivilegeMode::DirectMock { sandbox_root } => {
                let sandbox = validate_tmp_sandbox_root(sandbox_root)?;
                self.apply_sandboxed_overrides(overrides, &sandbox)?;
            }
            PrivilegeMode::Pkexec => {
                let home_env = env::var_os("HOME");
                self.apply_user_overrides(overrides, home_env.as_deref())?;
            }
        }
        Ok(())
    }

    fn parse_toml_overrides(raw: &str, path: &Path) -> Result<UserFileConfig> {
        toml::from_str(raw).map_err(|e| {
            KguardError::ParseError(format!("invalid config file ({}): {e}", path.display()))
        })
    }

    fn apply_user_overrides(
        &mut self,
        overrides: UserFileConfig,
        home_dir: Option<&OsStr>,
    ) -> Result<()> {
        if let Some(raw_boot) = overrides.boot_dir {
            let expanded = expand_tilde_path(&raw_boot, home_dir);
            if expanded.as_os_str().is_empty() || !expanded.is_absolute() {
                return Err(KguardError::ParseError(format!(
                    "boot_dir in config.toml must be an absolute path, got `{}`",
                    raw_boot.display()
                )));
            }
            self.boot_dir = normalize_lexical_path(&expanded);
        }

        if let Some(raw_backup) = overrides.backup_dir {
            let expanded = expand_tilde_path(&raw_backup, home_dir);
            if expanded.as_os_str().is_empty() || !expanded.is_absolute() {
                return Err(KguardError::ParseError(format!(
                    "backup_dir in config.toml must be an absolute path, got `{}`",
                    raw_backup.display()
                )));
            }
            self.backup_dir = normalize_lexical_path(&expanded);
        }

        if overrides.max_backups.is_some() {
            self.max_backups = overrides.max_backups;
        }

        Ok(())
    }

    fn apply_sandboxed_overrides(
        &mut self,
        overrides: UserFileConfig,
        sandbox_root: &Path,
    ) -> Result<()> {
        if let Some(raw_boot) = overrides.boot_dir {
            self.boot_dir = confine_override_to_sandbox(&raw_boot, "boot_dir", sandbox_root)?;
        }
        if let Some(raw_backup) = overrides.backup_dir {
            self.backup_dir = confine_override_to_sandbox(&raw_backup, "backup_dir", sandbox_root)?;
        }
        if overrides.max_backups.is_some() {
            self.max_backups = overrides.max_backups;
        }
        Ok(())
    }

    /// Creates an isolated mock configuration rooted under a subdirectory of `/tmp`.
    ///
    /// Ignores user `config.toml` files so `/tmp` sandboxes remain deterministic.
    pub fn mock_in_tmp(root: impl AsRef<Path>) -> Result<Self> {
        let validated_root = validate_tmp_sandbox_root(root.as_ref())?;

        Ok(Self {
            modules_dir: validated_root.join("usr/lib/modules"),
            dkms_dir: validated_root.join("var/lib/dkms"),
            usr_src_dir: validated_root.join("usr/src"),
            boot_dir: validated_root.join("boot"),
            backup_dir: validated_root.join("var/cache/kguard/backups"),
            max_backups: None,
            pacman_db_dir: validated_root.join("var/lib/pacman"),
            osrelease_path: validated_root.join("proc/sys/kernel/osrelease"),
            mounts_path: validated_root.join("proc/mounts"),
            pkexec_bin: PathBuf::from("pkexec"),
            pacman_bin: PathBuf::from("pacman"),
            tar_bin: PathBuf::from("tar"),
            privilege_mode: PrivilegeMode::DirectMock {
                sandbox_root: validated_root,
            },
        })
    }

    /// Checks `mounts_path` (`/proc/mounts`) to determine whether `boot_dir` (e.g. `/boot` or `/efi`)
    /// is backed by a FAT family filesystem (`vfat`, `msdos`, `fat`, or `exfat`).
    pub fn is_boot_fat32(&self) -> bool {
        let Ok(contents) = fs::read_to_string(&self.mounts_path) else {
            return false;
        };
        let target_boot = resolve_effective_path(&self.boot_dir)
            .unwrap_or_else(|_| normalize_lexical_path(&self.boot_dir));
        detect_fat_filesystem_for_path(&contents, &target_boot)
    }
}

impl Default for KguardConfig {
    fn default() -> Self {
        Self::system_default()
    }
}

pub(crate) fn candidate_config_paths(
    xdg_config_home: Option<&OsStr>,
    home: Option<&OsStr>,
    system_config_path: &Path,
) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(3);
    if let Some(xdg) = xdg_config_home.filter(|v| !v.is_empty()) {
        out.push(PathBuf::from(xdg).join("kguard/config.toml"));
    }
    if let Some(h) = home.filter(|v| !v.is_empty()) {
        let home_cfg = PathBuf::from(h).join(".config/kguard/config.toml");
        if !out.contains(&home_cfg) {
            out.push(home_cfg);
        }
    }
    if !out.iter().any(|p| p == system_config_path) {
        out.push(system_config_path.to_path_buf());
    }
    out
}

fn confine_override_to_sandbox(
    raw_path: &Path,
    field_name: &str,
    sandbox_root: &Path,
) -> Result<PathBuf> {
    if raw_path.as_os_str().is_empty() || !raw_path.is_absolute() {
        return Err(KguardError::ParseError(format!(
            "{field_name} in config.toml must be an absolute path, got `{}`",
            raw_path.display()
        )));
    }
    let normalized = normalize_lexical_path(raw_path);
    let candidate = if is_strict_subpath_of(&normalized, sandbox_root) {
        normalized
    } else {
        let rel = normalized.strip_prefix("/").unwrap_or(&normalized);
        sandbox_root.join(rel)
    };
    let resolved = resolve_effective_path(&candidate)?;
    if !is_strict_subpath_of(&resolved, sandbox_root) {
        return Err(KguardError::ForbiddenSystemPath {
            path: resolved,
            reason: format!(
                "{field_name} must remain inside mock sandbox {}",
                sandbox_root.display()
            ),
        });
    }
    Ok(resolved)
}

fn expand_tilde_path(path: &Path, home_dir: Option<&OsStr>) -> PathBuf {
    if let Ok(stripped) = path.strip_prefix("~") {
        if let Some(home) = home_dir.filter(|v| !v.is_empty()) {
            return PathBuf::from(home).join(stripped);
        }
    }
    path.to_path_buf()
}

fn default_user_backup_dir() -> PathBuf {
    if let Some(xdg) = env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("kguard/backups");
    }
    if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".local/share/kguard/backups");
    }
    PathBuf::from("/var/tmp/kguard/backups")
}

/// Lexically resolves `.` and `..` path components without touching the filesystem.
pub(crate) fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if out.parent().is_some() && out != Path::new("/") {
                    out.pop();
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

/// Resolves symlink components step-by-step using `symlink_metadata` + `read_link`,
/// remaining effective even when the target directory is `0700` (`PermissionDenied`)
/// or does not yet exist.
pub(crate) fn resolve_effective_path(path: &Path) -> Result<PathBuf> {
    const MAX_SYMLINK_HOPS: usize = 40;

    let initial = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let cwd = env::current_dir()
            .map_err(|e| KguardError::io("failed to read working directory", e))?;
        cwd.join(path)
    };

    let mut pending: std::collections::VecDeque<OsComponent> =
        decompose_components(&initial).into();
    let mut current = PathBuf::new();
    let mut symlink_hops: usize = 0;

    while let Some(comp) = pending.pop_front() {
        match comp {
            OsComponent::Root => {
                current.clear();
                current.push(Path::new("/"));
            }
            OsComponent::Cur => {}
            OsComponent::Parent => {
                if current.parent().is_some() && current != Path::new("/") {
                    current.pop();
                }
            }
            OsComponent::Normal(part) => {
                current.push(&part);

                match fs::symlink_metadata(&current) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        symlink_hops += 1;
                        if symlink_hops > MAX_SYMLINK_HOPS {
                            return Err(KguardError::io(
                                format!("symlink loop detected while resolving {}", path.display()),
                                std::io::Error::from(std::io::ErrorKind::InvalidInput),
                            ));
                        }
                        let link_target = fs::read_link(&current).map_err(|e| {
                            KguardError::io(
                                format!("failed to read symlink {}", current.display()),
                                e,
                            )
                        })?;
                        current.pop();
                        for target_comp in decompose_components(&link_target).into_iter().rev() {
                            pending.push_front(target_comp);
                        }
                    }
                    Ok(_) | Err(_) => {}
                }
            }
        }
    }

    Ok(current)
}

#[derive(Debug, Clone)]
enum OsComponent {
    Root,
    Cur,
    Parent,
    Normal(std::ffi::OsString),
}

fn decompose_components(path: &Path) -> Vec<OsComponent> {
    let mut out = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(OsComponent::Normal(p.as_os_str().to_os_string())),
            Component::RootDir => out.push(OsComponent::Root),
            Component::CurDir => out.push(OsComponent::Cur),
            Component::ParentDir => out.push(OsComponent::Parent),
            Component::Normal(part) => out.push(OsComponent::Normal(part.to_os_string())),
        }
    }
    out
}

/// Validates that `root` is a strict child directory under `/tmp`.
pub(crate) fn validate_tmp_sandbox_root(root: &Path) -> Result<PathBuf> {
    if !root.is_absolute() {
        return Err(KguardError::InvalidMockRoot {
            path: root.to_path_buf(),
        });
    }

    let lexical = normalize_lexical_path(root);
    let tmp_base =
        resolve_effective_path(Path::new("/tmp")).unwrap_or_else(|_| PathBuf::from("/tmp"));

    if !is_strict_subpath_of(&lexical, Path::new("/tmp"))
        && !is_strict_subpath_of(&lexical, &tmp_base)
    {
        return Err(KguardError::InvalidMockRoot {
            path: root.to_path_buf(),
        });
    }

    let resolved = resolve_effective_path(&lexical)?;
    if !is_strict_subpath_of(&resolved, &tmp_base) {
        return Err(KguardError::InvalidMockRoot {
            path: root.to_path_buf(),
        });
    }

    Ok(resolved)
}

/// Returns `true` if `child` is strictly inside `base` (and not equal to `base`).
pub(crate) fn is_strict_subpath_of(child: &Path, base: &Path) -> bool {
    child != base && child.starts_with(base)
}

/// Matches the most specific mountpoint in `/proc/mounts` covering `target_path`
/// and returns `true` for FAT filesystems.
pub(crate) fn detect_fat_filesystem_for_path(mounts_content: &str, target_path: &Path) -> bool {
    let mut best_match_len: usize = 0;
    let mut best_fstype: Option<&str> = None;

    for line in mounts_content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split_whitespace();
        let Some(_device) = fields.next() else {
            continue;
        };
        let Some(raw_mountpoint) = fields.next() else {
            continue;
        };
        let Some(fstype) = fields.next() else {
            continue;
        };

        let unescaped_mp = unescape_mount_path(raw_mountpoint);
        let mp_path = Path::new(&unescaped_mp);

        if target_path.starts_with(mp_path) {
            let depth = mp_path.as_os_str().len();
            if depth >= best_match_len {
                best_match_len = depth;
                best_fstype = Some(fstype);
            }
        }
    }

    matches!(
        best_fstype.map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("vfat" | "fat" | "msdos" | "exfat")
    )
}

fn unescape_mount_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privilege::{SafetyGuard, WriteIntent};
    use std::os::unix::fs::symlink;

    fn make_tmp_dir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("kguard-cfg-test-")
            .tempdir_in("/tmp")
            .expect("failed to create temporary directory in /tmp")
    }

    #[test]
    fn mock_in_tmp_accepts_valid_tmp_subdir() {
        let tmp = make_tmp_dir();
        let cfg = KguardConfig::mock_in_tmp(tmp.path()).expect("valid /tmp directory must pass");
        assert!(cfg.boot_dir.starts_with("/tmp"));
        assert_eq!(cfg.max_backups, None);
        assert!(matches!(
            cfg.privilege_mode,
            PrivilegeMode::DirectMock { .. }
        ));
    }

    #[test]
    fn mock_in_tmp_rejects_system_and_traversal_paths() {
        assert!(matches!(
            KguardConfig::mock_in_tmp("/boot"),
            Err(KguardError::InvalidMockRoot { .. })
        ));
        assert!(matches!(
            KguardConfig::mock_in_tmp("/var/lib/dkms"),
            Err(KguardError::InvalidMockRoot { .. })
        ));
        assert!(matches!(
            KguardConfig::mock_in_tmp("/tmp"),
            Err(KguardError::InvalidMockRoot { .. })
        ));
        assert!(matches!(
            KguardConfig::mock_in_tmp("/tmp/../../boot"),
            Err(KguardError::InvalidMockRoot { .. })
        ));
    }

    #[test]
    fn mock_in_tmp_rejects_symlink_escaping_outside_tmp() {
        let tmp = make_tmp_dir();
        let escape_link = tmp.path().join("escape_to_var");
        symlink("/var", &escape_link).expect("failed to create symlink");

        assert!(matches!(
            KguardConfig::mock_in_tmp(&escape_link),
            Err(KguardError::InvalidMockRoot { .. })
        ));
    }

    #[test]
    fn detects_fat32_boot_partition_from_mock_mounts() {
        let tmp = make_tmp_dir();
        let cfg = KguardConfig::mock_in_tmp(tmp.path()).unwrap();
        fs::create_dir_all(cfg.mounts_path.parent().unwrap()).unwrap();

        let boot_str = cfg.boot_dir.to_str().unwrap();
        let mounts_data = format!(
            "/dev/nvme0n1p2 / ext4 rw,relatime 0 0\n\
             /dev/nvme0n1p1 {boot_str} vfat rw,relatime,fmask=0077,dmask=0077 0 0\n"
        );
        fs::write(&cfg.mounts_path, mounts_data).unwrap();

        assert!(cfg.is_boot_fat32());

        let ext4_mounts = format!("/dev/nvme0n1p1 {boot_str} ext4 rw,relatime 0 0\n");
        fs::write(&cfg.mounts_path, ext4_mounts).unwrap();
        assert!(!cfg.is_boot_fat32());
    }

    #[test]
    fn load_from_file_returns_defaults_when_file_is_missing() {
        let tmp = make_tmp_dir();
        let missing = tmp.path().join("nonexistent-config.toml");
        let cfg = KguardConfig::load_from_file(&missing).expect("missing file should use defaults");
        assert_eq!(cfg, KguardConfig::system_default());
        assert_eq!(cfg.max_backups, None);
    }

    #[test]
    fn load_from_file_parses_valid_toml_and_rejects_unknown_or_relative_fields() {
        let tmp = make_tmp_dir();
        let cfg_path = tmp.path().join("config.toml");
        let custom_backup = tmp.path().join("custom-backups");

        fs::write(
            &cfg_path,
            format!(
                "boot_dir = \"/efi\"\n\
                 backup_dir = \"{}\"\n\
                 max_backups = 5\n",
                custom_backup.display()
            ),
        )
        .unwrap();

        let loaded = KguardConfig::load_from_file(&cfg_path).expect("valid config.toml must load");
        assert_eq!(loaded.boot_dir, PathBuf::from("/efi"));
        assert_eq!(loaded.backup_dir, custom_backup);
        assert_eq!(loaded.max_backups, Some(5));

        // Unknown fields must fail (`#[serde(deny_unknown_fields)]`)
        let unknown_field_path = tmp.path().join("unknown.toml");
        fs::write(&unknown_field_path, "max_backups = 3\nextra_flag = true\n").unwrap();
        assert!(matches!(
            KguardConfig::load_from_file(&unknown_field_path),
            Err(KguardError::ParseError(_))
        ));

        // Relative paths must fail
        let relative_path = tmp.path().join("relative.toml");
        fs::write(&relative_path, "boot_dir = \"relative/boot\"\n").unwrap();
        assert!(matches!(
            KguardConfig::load_from_file(&relative_path),
            Err(KguardError::ParseError(_))
        ));

        // XDG -> HOME -> /etc priority search order
        let etc_path = Path::new("/etc/kguard/config.toml");
        assert_eq!(
            candidate_config_paths(
                Some(OsStr::new("/custom/xdg")),
                Some(OsStr::new("/home/u")),
                etc_path
            ),
            vec![
                PathBuf::from("/custom/xdg/kguard/config.toml"),
                PathBuf::from("/home/u/.config/kguard/config.toml"),
                PathBuf::from("/etc/kguard/config.toml"),
            ]
        );
        // Deduplicates when XDG_CONFIG_HOME equals $HOME/.config
        assert_eq!(
            candidate_config_paths(
                Some(OsStr::new("/home/u/.config")),
                Some(OsStr::new("/home/u")),
                etc_path
            ),
            vec![
                PathBuf::from("/home/u/.config/kguard/config.toml"),
                PathBuf::from("/etc/kguard/config.toml"),
            ]
        );

        // Falls through missing XDG and HOME configs to /etc fallback
        let mock_etc = tmp.path().join("etc-kguard.toml");
        fs::write(&mock_etc, "max_backups = 7\n").unwrap();
        let search_chain = vec![
            tmp.path().join("missing-xdg.toml"),
            tmp.path().join("missing-home.toml"),
            mock_etc,
        ];
        let from_etc = KguardConfig::load_from_search_paths(&search_chain).unwrap();
        assert_eq!(from_etc.max_backups, Some(7));
    }

    #[test]
    fn custom_efi_boot_dir_works_with_is_boot_fat32_and_safety_guard() {
        let tmp = make_tmp_dir();
        let mounts_file = tmp.path().join("mounts");
        fs::write(
            &mounts_file,
            "/dev/nvme0n1p2 / ext4 rw,relatime 0 0\n\
             /dev/nvme0n1p3 /boot ext4 rw,relatime 0 0\n\
             /dev/nvme0n1p1 /efi vfat rw,fmask=0077,dmask=0077 0 0\n",
        )
        .unwrap();

        let cfg_path = tmp.path().join("efi-config.toml");
        fs::write(&cfg_path, "boot_dir = \"/efi\"\n").unwrap();

        let mut cfg = KguardConfig::load_from_file(&cfg_path).unwrap();
        cfg.mounts_path = mounts_file;

        assert_eq!(cfg.boot_dir, PathBuf::from("/efi"));
        assert!(cfg.is_boot_fat32());

        // Restore to configured `/efi` is permitted in Pkexec mode
        assert!(SafetyGuard::assert_writable(
            &cfg,
            Path::new("/efi"),
            WriteIntent::BootRestoreTarget
        )
        .is_ok());

        // Restoring to `/boot` when `boot_dir = "/efi"` must be rejected
        assert!(matches!(
            SafetyGuard::assert_writable(&cfg, Path::new("/boot"), WriteIntent::BootRestoreTarget),
            Err(KguardError::ForbiddenSystemPath { .. })
        ));

        // Writing backup archives inside `/efi` must always be rejected
        assert!(matches!(
            SafetyGuard::assert_writable(
                &cfg,
                Path::new("/efi/kguard-backups"),
                WriteIntent::BackupStore
            ),
            Err(KguardError::ForbiddenSystemPath { .. })
        ));
    }
}
