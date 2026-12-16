//! `/usr/lib/modules` and running kernel (`osrelease`) inventory and header tree audit.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::KguardConfig;
use crate::error::{KguardError, Result};

/// Health classification for a `/usr/lib/modules/<release>` directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KernelHealth {
    /// Kernel image (`vmlinuz` / `pkgbase`) and build header tree (`build/Makefile`) are present.
    Healthy,
    /// Kernel is installed, but `build` is missing, a dangling symlink, or lacks `Makefile`.
    MissingHeaders,
    /// Header tree (`build/Makefile`) exists, but the kernel package (`vmlinuz` / `pkgbase`) was removed.
    OrphanedHeaders,
    /// Leftover directory from a removed kernel (`vmlinuz`, `pkgbase`, and `build` are all absent).
    GhostDirectory,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelInfo {
    pub version: String,
    pub pkgbase: Option<String>,
    pub expected_headers_pkg: String,
    pub module_dir: PathBuf,
    pub has_vmlinuz: bool,
    pub has_valid_headers: bool,
    pub build_link_dangling: bool,
    pub is_running: bool,
    pub health: KernelHealth,
}

impl KernelInfo {
    /// Returns `true` if this entry represents an installed kernel targeted by DKMS hooks.
    pub fn is_installed_kernel(&self) -> bool {
        matches!(
            self.health,
            KernelHealth::Healthy | KernelHealth::MissingHeaders
        )
    }
}

/// Inventory of discovered kernel module directories and running kernel alignment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelInventory {
    /// Active kernel release read from `osrelease_path`.
    pub running_kernel: Option<String>,
    /// Whether the active kernel still has an installed `/usr/lib/modules/<release>` tree on disk.
    /// Becomes `false` after a kernel package upgrade prior to rebooting.
    pub running_kernel_present_on_disk: bool,
    /// Kernel entries sorted lexicographically by version.
    pub kernels: Vec<KernelInfo>,
}

/// Performs a read-only scan of `config.modules_dir` and `config.osrelease_path`.
pub fn scan_kernels(config: &KguardConfig) -> Result<KernelInventory> {
    let running_kernel = read_trimmed_optional(&config.osrelease_path)?;

    if !config.modules_dir.exists() {
        return Ok(KernelInventory {
            running_kernel_present_on_disk: false,
            running_kernel,
            kernels: Vec::new(),
        });
    }

    let entries = fs::read_dir(&config.modules_dir).map_err(|e| {
        KguardError::io(
            format!(
                "failed to read modules directory {}",
                config.modules_dir.display()
            ),
            e,
        )
    })?;

    let mut kernels = Vec::new();

    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            KguardError::io(
                format!(
                    "failed to read directory entry in {}",
                    config.modules_dir.display()
                ),
                e,
            )
        })?;

        let path = entry.path();
        if !path.is_dir() {
            continue;
        }

        let Some(version) = path.file_name().and_then(|s| s.to_str()).map(str::to_owned) else {
            continue;
        };

        let pkgbase = read_trimmed_optional(&path.join("pkgbase"))?;
        let expected_headers_pkg = infer_headers_package_name(pkgbase.as_deref(), &version);
        let has_vmlinuz = path.join("vmlinuz").is_file();
        let kernel_installed = has_vmlinuz || pkgbase.is_some();

        let (has_valid_headers, build_link_dangling) = inspect_build_headers(config, &path);

        let health = match (kernel_installed, has_valid_headers) {
            (true, true) => KernelHealth::Healthy,
            (true, false) => KernelHealth::MissingHeaders,
            (false, true) => KernelHealth::OrphanedHeaders,
            (false, false) => KernelHealth::GhostDirectory,
        };

        let is_running = running_kernel.as_deref() == Some(version.as_str());

        kernels.push(KernelInfo {
            version,
            pkgbase,
            expected_headers_pkg,
            module_dir: path,
            has_vmlinuz,
            has_valid_headers,
            build_link_dangling,
            is_running,
            health,
        });
    }

    kernels.sort_by(|a, b| a.version.cmp(&b.version));

    let running_kernel_present_on_disk = match running_kernel.as_deref() {
        Some(active) => kernels
            .iter()
            .any(|k| k.version == active && k.is_installed_kernel()),
        None => true,
    };

    Ok(KernelInventory {
        running_kernel,
        running_kernel_present_on_disk,
        kernels,
    })
}

/// Inspects `<module_dir>/build`, returning `(has_valid_headers, build_link_dangling)`.
fn inspect_build_headers(config: &KguardConfig, module_dir: &Path) -> (bool, bool) {
    let build_path = module_dir.join("build");
    let Ok(sym_meta) = fs::symlink_metadata(&build_path) else {
        return (false, false);
    };

    if sym_meta.file_type().is_symlink() {
        let Ok(raw_target) = fs::read_link(&build_path) else {
            return (false, true);
        };
        let effective_build = rebase_mock_usr_src_target(config, module_dir, &raw_target);
        if !effective_build.is_dir() {
            return (false, true);
        }
        let valid = effective_build.join("Makefile").is_file();
        (valid, false)
    } else if sym_meta.is_dir() {
        let valid = build_path.join("Makefile").is_file();
        (valid, false)
    } else {
        (false, false)
    }
}

/// Redirects absolute `/usr/src/...` symlink targets onto `config.usr_src_dir` when running in a `/tmp` sandbox.
pub(crate) fn rebase_mock_usr_src_target(
    config: &KguardConfig,
    link_parent_dir: &Path,
    raw_target: &Path,
) -> PathBuf {
    if raw_target.is_absolute() {
        if config.usr_src_dir != Path::new("/usr/src") {
            if let Ok(rel) = raw_target.strip_prefix("/usr/src") {
                return config.usr_src_dir.join(rel);
            }
        }
        raw_target.to_path_buf()
    } else {
        link_parent_dir.join(raw_target)
    }
}

fn infer_headers_package_name(pkgbase: Option<&str>, version: &str) -> String {
    if let Some(base) = pkgbase.filter(|s| !s.is_empty()) {
        return format!("{base}-headers");
    }
    if version.contains("-zen") {
        "linux-zen-headers".to_string()
    } else if version.contains("-lts") {
        "linux-lts-headers".to_string()
    } else if version.contains("-hardened") {
        "linux-hardened-headers".to_string()
    } else {
        "linux-headers".to_string()
    }
}

fn read_trimmed_optional(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(KguardError::io(
            format!("failed to read {}", path.display()),
            err,
        )),
    }
}
