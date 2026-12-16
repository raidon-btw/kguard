//! Configurable system and `/tmp` sandbox directory paths (`KguardConfig`).

use std::env;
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KguardConfig {
    pub modules_dir: PathBuf,
    pub dkms_dir: PathBuf,
    pub usr_src_dir: PathBuf,
    pub boot_dir: PathBuf,
    pub backup_dir: PathBuf,
    pub pacman_db_dir: PathBuf,
    pub osrelease_path: PathBuf,
    pub mounts_path: PathBuf,
    pub pkexec_bin: PathBuf,
    pub pacman_bin: PathBuf,
    pub tar_bin: PathBuf,
    pub privilege_mode: PrivilegeMode,
}

impl KguardConfig {
    /// Returns default paths for a standard Arch Linux installation.
    pub fn system_default() -> Self {
        let backup_dir = default_user_backup_dir();
        Self {
            modules_dir: PathBuf::from("/usr/lib/modules"),
            dkms_dir: PathBuf::from("/var/lib/dkms"),
            usr_src_dir: PathBuf::from("/usr/src"),
            boot_dir: PathBuf::from("/boot"),
            backup_dir,
            pacman_db_dir: PathBuf::from("/var/lib/pacman"),
            osrelease_path: PathBuf::from("/proc/sys/kernel/osrelease"),
            mounts_path: PathBuf::from("/proc/mounts"),
            pkexec_bin: PathBuf::from("pkexec"),
            pacman_bin: PathBuf::from("pacman"),
            tar_bin: PathBuf::from("tar"),
            privilege_mode: PrivilegeMode::Pkexec,
        }
    }

    /// Creates an isolated mock configuration rooted under a subdirectory of `/tmp`.
    ///
    /// Returns [`KguardError::InvalidMockRoot`] if `root` is not a strict child of `/tmp`
    /// or resolves outside `/tmp` via symlinks.
    pub fn mock_in_tmp(root: impl AsRef<Path>) -> Result<Self> {
        let validated_root = validate_tmp_sandbox_root(root.as_ref())?;

        Ok(Self {
            modules_dir: validated_root.join("usr/lib/modules"),
            dkms_dir: validated_root.join("var/lib/dkms"),
            usr_src_dir: validated_root.join("usr/src"),
            boot_dir: validated_root.join("boot"),
            backup_dir: validated_root.join("var/cache/kguard/backups"),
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

    /// Checks `mounts_path` (`/proc/mounts`) to determine whether `boot_dir` is backed
    /// by a FAT family filesystem (`vfat`, `msdos`, `fat`, or `exfat`).
    pub fn is_boot_fat32(&self) -> bool {
        let Ok(contents) = fs::read_to_string(&self.mounts_path) else {
            return false;
        };
        let normalized_boot = normalize_lexical_path(&self.boot_dir);
        detect_fat_filesystem_for_path(&contents, &normalized_boot)
    }
}

impl Default for KguardConfig {
    fn default() -> Self {
        Self::system_default()
    }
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
}
