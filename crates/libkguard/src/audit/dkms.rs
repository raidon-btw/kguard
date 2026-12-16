//! `/var/lib/dkms` state scanner and Kernel × DKMS compatibility matrix builder.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::audit::kernel::{rebase_mock_usr_src_target, KernelHealth, KernelInfo, KernelInventory};
use crate::config::KguardConfig;
use crate::error::{KguardError, Result};

/// Subset of fields parsed from `dkms.conf`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkmsConfMeta {
    pub package_name: Option<String>,
    pub package_version: Option<String>,
    pub built_modules: Vec<String>,
    pub autoinstall: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkmsModuleInfo {
    pub name: String,
    pub version: String,
    pub id: String,
    pub path: PathBuf,
    pub source_valid: bool,
    pub resolved_source_path: Option<PathBuf>,
    pub has_dkms_conf: bool,
    /// Normalized `.ko` base names (`-` mapped to `_`).
    pub expected_ko_names: Vec<String>,
    pub autoinstall: bool,
    pub pending_failed_build_log: Option<PathBuf>,
}

/// Build and installation status for a single `(DkmsModuleInfo, KernelInfo)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MatrixCellStatus {
    /// All expected `.ko` modules are built and installed under `/usr/lib/modules/<release>`.
    Installed,
    /// Only a subset of expected submodules are built or installed (e.g. `nvidia-drm` missing).
    PartialInstall { missing_modules: Vec<String> },
    /// Built inside the DKMS tree, but not installed into `/usr/lib/modules/<release>` (or dangling `kernel-*` link).
    BuiltNotInstalled,
    /// Source and kernel headers are valid, but the module has not been built for this kernel yet (`added`).
    PendingBuild,
    /// Build cannot proceed because the target kernel lacks valid headers.
    BlockedMissingHeaders,
    /// Compilation failed for this kernel (`make.log` path and extracted error line).
    BuildFailed {
        log_path: PathBuf,
        error_excerpt: Option<String>,
    },
    /// Module source tree under `/usr/src` or `dkms.conf` is missing/broken.
    BrokenSource,
    /// Target kernel directory is an orphaned leftover (`GhostDirectory` / `OrphanedHeaders`).
    SkippedGhostKernel,
}

/// Single `(module_id, kernel_version)` cell in the compatibility matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatrixCell {
    pub module_id: String,
    pub kernel_version: String,
    pub status: MatrixCellStatus,
}

/// Complete Kernel × DKMS compatibility matrix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkmsMatrix {
    pub modules: Vec<DkmsModuleInfo>,
    pub cells: Vec<MatrixCell>,
}

impl DkmsMatrix {
    /// Looks up the cell for `module_id` (e.g. `"nvidia-580xx/580.105.02"`) and `kernel_version`.
    pub fn cell_for(&self, module_id: &str, kernel_version: &str) -> Option<&MatrixCell> {
        self.cells
            .iter()
            .find(|c| c.module_id == module_id && c.kernel_version == kernel_version)
    }
}

#[derive(Debug, Clone)]
struct MakeLogFailure {
    log_path: PathBuf,
    target_kernel: Option<String>,
    error_excerpt: Option<String>,
}

/// Cross-references `config.dkms_dir` with `inventory` to build the Kernel × DKMS matrix.
pub fn scan_dkms_matrix(config: &KguardConfig, inventory: &KernelInventory) -> Result<DkmsMatrix> {
    if !config.dkms_dir.exists() {
        return Ok(DkmsMatrix {
            modules: Vec::new(),
            cells: Vec::new(),
        });
    }

    let modules = discover_dkms_modules(config)?;

    let mut installed_ko_cache: Vec<(String, BTreeSet<String>)> =
        Vec::with_capacity(inventory.kernels.len());
    for kernel in &inventory.kernels {
        let ko_set = collect_installed_ko_names(&kernel.module_dir);
        installed_ko_cache.push((kernel.version.clone(), ko_set));
    }

    let mut cells = Vec::with_capacity(modules.len() * inventory.kernels.len());

    for module in &modules {
        let shared_build_failure = module
            .pending_failed_build_log
            .as_deref()
            .map(inspect_make_log);

        for (idx, kernel) in inventory.kernels.iter().enumerate() {
            let installed_kos = &installed_ko_cache[idx].1;
            let status =
                evaluate_cell_status(module, kernel, installed_kos, shared_build_failure.as_ref());
            cells.push(MatrixCell {
                module_id: module.id.clone(),
                kernel_version: kernel.version.clone(),
                status,
            });
        }
    }

    Ok(DkmsMatrix { modules, cells })
}

fn discover_dkms_modules(config: &KguardConfig) -> Result<Vec<DkmsModuleInfo>> {
    let mut modules = Vec::new();

    let mod_entries = fs::read_dir(&config.dkms_dir).map_err(|e| {
        KguardError::io(
            format!(
                "failed to read DKMS directory {}",
                config.dkms_dir.display()
            ),
            e,
        )
    })?;

    for mod_res in mod_entries {
        let mod_entry = mod_res.map_err(|e| {
            KguardError::io(
                format!("failed to read DKMS entry in {}", config.dkms_dir.display()),
                e,
            )
        })?;
        let mod_path = mod_entry.path();
        let Ok(mod_meta) = fs::symlink_metadata(&mod_path) else {
            continue;
        };
        // Skip metadata files such as `dkms_dbversion` and top-level symlinks.
        if mod_meta.file_type().is_symlink() || !mod_meta.is_dir() {
            continue;
        }
        let Some(mod_name) = mod_path
            .file_name()
            .and_then(|s| s.to_str())
            .map(str::to_owned)
        else {
            continue;
        };

        let ver_entries = fs::read_dir(&mod_path).map_err(|e| {
            KguardError::io(
                format!(
                    "failed to read DKMS module directory {}",
                    mod_path.display()
                ),
                e,
            )
        })?;

        for ver_res in ver_entries {
            let ver_entry = ver_res.map_err(|e| {
                KguardError::io(
                    format!(
                        "failed to read DKMS version entry in {}",
                        mod_path.display()
                    ),
                    e,
                )
            })?;
            let ver_path = ver_entry.path();
            let Ok(ver_meta) = fs::symlink_metadata(&ver_path) else {
                continue;
            };
            let Some(ver_name) = ver_path
                .file_name()
                .and_then(|s| s.to_str())
                .map(str::to_owned)
            else {
                continue;
            };

            // Exclude DKMS `kernel-<kver>-<arch>` installation symlinks from version enumeration.
            if ver_meta.file_type().is_symlink()
                || !ver_meta.is_dir()
                || ver_name.starts_with("kernel-")
            {
                continue;
            }

            let info = inspect_dkms_module_version(config, &mod_name, &ver_name, &ver_path);
            modules.push(info);
        }
    }

    modules.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(modules)
}

fn inspect_dkms_module_version(
    config: &KguardConfig,
    mod_name: &str,
    ver_name: &str,
    ver_path: &Path,
) -> DkmsModuleInfo {
    let source_entry = ver_path.join("source");
    let resolved_source_path = resolve_dkms_source_dir(config, ver_path, &source_entry);

    let (source_valid, has_dkms_conf, conf_meta) = match &resolved_source_path {
        Some(src_dir) if src_dir.is_dir() => {
            let conf_path = src_dir.join("dkms.conf");
            if let Ok(raw_conf) = fs::read_to_string(&conf_path) {
                let parsed = parse_dkms_conf(&raw_conf);
                let conf_non_empty = !raw_conf.trim().is_empty()
                    && (parsed.package_name.is_some() || !parsed.built_modules.is_empty());
                (conf_non_empty, true, Some(parsed))
            } else {
                (false, false, None)
            }
        }
        _ => (false, false, None),
    };

    let expected_ko_names = match &conf_meta {
        Some(meta) if !meta.built_modules.is_empty() => meta
            .built_modules
            .iter()
            .map(|m| normalize_ko_name(m))
            .collect(),
        _ => vec![normalize_ko_name(mod_name)],
    };

    let autoinstall = conf_meta.as_ref().map(|m| m.autoinstall).unwrap_or(true);

    let build_make_log = ver_path.join("build/make.log");
    let pending_failed_build_log = build_make_log.is_file().then_some(build_make_log);

    DkmsModuleInfo {
        name: mod_name.to_string(),
        version: ver_name.to_string(),
        id: format!("{mod_name}/{ver_name}"),
        path: ver_path.to_path_buf(),
        source_valid,
        resolved_source_path,
        has_dkms_conf,
        expected_ko_names,
        autoinstall,
        pending_failed_build_log,
    }
}

fn resolve_dkms_source_dir(
    config: &KguardConfig,
    ver_path: &Path,
    source_entry: &Path,
) -> Option<PathBuf> {
    let sym_meta = fs::symlink_metadata(source_entry).ok()?;
    if sym_meta.file_type().is_symlink() {
        let raw_target = fs::read_link(source_entry).ok()?;
        Some(rebase_mock_usr_src_target(config, ver_path, &raw_target))
    } else if sym_meta.is_dir() {
        Some(source_entry.to_path_buf())
    } else {
        None
    }
}

fn evaluate_cell_status(
    module: &DkmsModuleInfo,
    kernel: &KernelInfo,
    installed_kos_in_kernel: &BTreeSet<String>,
    shared_build_failure: Option<&MakeLogFailure>,
) -> MatrixCellStatus {
    if matches!(
        kernel.health,
        KernelHealth::GhostDirectory | KernelHealth::OrphanedHeaders
    ) {
        return MatrixCellStatus::SkippedGhostKernel;
    }

    if !module.source_valid {
        return MatrixCellStatus::BrokenSource;
    }

    let (built_kos, per_kernel_log) = inspect_per_kernel_dkms_tree(&module.path, &kernel.version);

    let all_expected_built = module
        .expected_ko_names
        .iter()
        .all(|exp| built_kos.contains(exp));

    if !all_expected_built {
        if let Some(log_fail) = per_kernel_log {
            return MatrixCellStatus::BuildFailed {
                log_path: log_fail.log_path,
                error_excerpt: log_fail.error_excerpt,
            };
        }

        if let Some(shared) = shared_build_failure {
            if shared.target_kernel.as_deref() == Some(kernel.version.as_str()) {
                return MatrixCellStatus::BuildFailed {
                    log_path: shared.log_path.clone(),
                    error_excerpt: shared.error_excerpt.clone(),
                };
            }
        }

        if kernel.health == KernelHealth::MissingHeaders {
            return MatrixCellStatus::BlockedMissingHeaders;
        }

        if let Some(shared) = shared_build_failure {
            if shared.target_kernel.is_none() {
                return MatrixCellStatus::BuildFailed {
                    log_path: shared.log_path.clone(),
                    error_excerpt: shared.error_excerpt.clone(),
                };
            }
        }

        if !built_kos.is_empty() {
            let missing_modules = module
                .expected_ko_names
                .iter()
                .filter(|exp| !built_kos.contains(*exp))
                .cloned()
                .collect();
            return MatrixCellStatus::PartialInstall { missing_modules };
        }

        return MatrixCellStatus::PendingBuild;
    }

    let has_dangling_kernel_link = has_dangling_dkms_kernel_symlink(&module.path, &kernel.version);

    let missing_in_modules_dir: Vec<String> = module
        .expected_ko_names
        .iter()
        .filter(|exp| !installed_kos_in_kernel.contains(*exp))
        .cloned()
        .collect();

    if missing_in_modules_dir.len() == module.expected_ko_names.len() || has_dangling_kernel_link {
        return MatrixCellStatus::BuiltNotInstalled;
    }

    if !missing_in_modules_dir.is_empty() {
        return MatrixCellStatus::PartialInstall {
            missing_modules: missing_in_modules_dir,
        };
    }

    if kernel.health == KernelHealth::MissingHeaders {
        return MatrixCellStatus::BlockedMissingHeaders;
    }

    MatrixCellStatus::Installed
}

fn has_dangling_dkms_kernel_symlink(ver_path: &Path, kernel_version: &str) -> bool {
    let Some(mod_dir) = ver_path.parent() else {
        return false;
    };
    let Ok(entries) = fs::read_dir(mod_dir) else {
        return false;
    };
    let prefix = format!("kernel-{kernel_version}-");
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.starts_with(&prefix) {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() && !path.exists() {
                return true;
            }
        }
    }
    false
}

fn inspect_per_kernel_dkms_tree(
    ver_path: &Path,
    kernel_version: &str,
) -> (BTreeSet<String>, Option<MakeLogFailure>) {
    let mut built_kos = BTreeSet::new();
    let mut failure_log = None;

    let kver_dir = ver_path.join(kernel_version);
    let Ok(arch_entries) = fs::read_dir(&kver_dir) else {
        return (built_kos, None);
    };

    for arch_entry in arch_entries.flatten() {
        let arch_path = arch_entry.path();
        if !arch_path.is_dir() {
            continue;
        }

        let module_dir = arch_path.join("module");
        if let Ok(ko_entries) = fs::read_dir(&module_dir) {
            for ko_entry in ko_entries.flatten() {
                let ko_path = ko_entry.path();
                if ko_path.is_file() {
                    if let Some(base) = extract_ko_basename(&ko_path) {
                        built_kos.insert(base);
                    }
                }
            }
        }

        let make_log = arch_path.join("log/make.log");
        if make_log.is_file() && failure_log.is_none() {
            let parsed = inspect_make_log(&make_log);
            if built_kos.is_empty() || parsed.error_excerpt.is_some() {
                failure_log = Some(parsed);
            }
        }
    }

    (built_kos, failure_log)
}

/// Collects installed `.ko*` base names under `/usr/lib/modules/<release>`, skipping `build` and `source`.
fn collect_installed_ko_names(kernel_module_dir: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if !kernel_module_dir.is_dir() {
        return out;
    }
    walk_ko_files(kernel_module_dir, kernel_module_dir, &mut out);
    out
}

fn walk_ko_files(root: &Path, current: &Path, out: &mut BTreeSet<String>) {
    let Ok(entries) = fs::read_dir(current) else {
        return;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if current == root {
            if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                if name == "build" || name == "source" {
                    continue;
                }
            }
        }

        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };

        if meta.file_type().is_symlink() {
            if path.is_file() {
                if let Some(base) = extract_ko_basename(&path) {
                    out.insert(base);
                }
            }
        } else if meta.is_dir() {
            walk_ko_files(root, &path, out);
        } else if meta.is_file() {
            if let Some(base) = extract_ko_basename(&path) {
                out.insert(base);
            }
        }
    }
}

fn extract_ko_basename(path: &Path) -> Option<String> {
    let file_name = path.file_name()?.to_str()?;
    let stem = file_name
        .strip_suffix(".ko.zst")
        .or_else(|| file_name.strip_suffix(".ko.xz"))
        .or_else(|| file_name.strip_suffix(".ko.gz"))
        .or_else(|| file_name.strip_suffix(".ko"))?;

    if stem.is_empty() {
        None
    } else {
        Some(normalize_ko_name(stem))
    }
}

/// Kernel module names treat `-` and `_` equivalently (`nvidia-drm` == `nvidia_drm`).
fn normalize_ko_name(raw: &str) -> String {
    raw.trim().replace('-', "_")
}

/// Pure-Rust `dkms.conf` parser extracting package fields, indexed module names, and `AUTOINSTALL`.
pub fn parse_dkms_conf(contents: &str) -> DkmsConfMeta {
    let mut package_name = None;
    let mut package_version = None;
    let mut built_by_index: Vec<(usize, String)> = Vec::new();
    let mut dest_by_index: Vec<(usize, String)> = Vec::new();
    let mut autoinstall = true;

    for raw_line in contents.lines() {
        let line = strip_shell_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim();
        let val = unquote_shell_value(rhs.trim());

        if key == "PACKAGE_NAME" {
            if !val.is_empty() {
                package_name = Some(val);
            }
        } else if key == "PACKAGE_VERSION" {
            if !val.is_empty() {
                package_version = Some(val);
            }
        } else if key == "AUTOINSTALL" {
            let lower = val.to_ascii_lowercase();
            autoinstall = !matches!(lower.as_str(), "no" | "n" | "0" | "false" | "");
        } else if let Some(idx) = parse_indexed_key(key, "BUILT_MODULE_NAME") {
            if !val.is_empty() {
                built_by_index.push((idx, val));
            }
        } else if let Some(idx) = parse_indexed_key(key, "DEST_MODULE_NAME") {
            if !val.is_empty() {
                dest_by_index.push((idx, val));
            }
        }
    }

    built_by_index.sort_by_key(|(idx, _)| *idx);

    let mut built_modules = Vec::with_capacity(built_by_index.len());
    for (idx, built_name) in built_by_index {
        if let Some((_, dest_name)) = dest_by_index.iter().find(|(d_idx, _)| *d_idx == idx) {
            built_modules.push(dest_name.clone());
        } else {
            built_modules.push(built_name);
        }
    }

    DkmsConfMeta {
        package_name,
        package_version,
        built_modules,
        autoinstall,
    }
}

fn strip_shell_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn unquote_shell_value(raw: &str) -> String {
    let bytes = raw.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\''))
    {
        raw[1..raw.len() - 1].trim().to_string()
    } else {
        raw.trim().to_string()
    }
}

fn parse_indexed_key(key: &str, prefix: &str) -> Option<usize> {
    if key == prefix {
        return Some(0);
    }
    let rest = key.strip_prefix(prefix)?;
    let inside = rest.strip_prefix('[')?.strip_suffix(']')?;
    inside.trim().parse::<usize>().ok()
}

/// Extracts target kernel release (`for kernel <release>`) and compiler error lines from `make.log`.
fn inspect_make_log(log_path: &Path) -> MakeLogFailure {
    let Ok(contents) = fs::read_to_string(log_path) else {
        return MakeLogFailure {
            log_path: log_path.to_path_buf(),
            target_kernel: None,
            error_excerpt: None,
        };
    };

    let mut target_kernel = None;
    let mut error_excerpt = None;

    for (line_idx, raw_line) in contents.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        if line_idx < 5 && target_kernel.is_none() {
            if let Some((_, after)) = line.split_once("for kernel ") {
                let kver = after.split_whitespace().next().unwrap_or("").trim();
                if !kver.is_empty() {
                    target_kernel = Some(kver.to_string());
                }
            }
        }

        if is_compiler_or_make_error_line(line) {
            error_excerpt = Some(line.to_string());
        }
    }

    MakeLogFailure {
        log_path: log_path.to_path_buf(),
        target_kernel,
        error_excerpt,
    }
}

fn is_compiler_or_make_error_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("fatal error:")
        || lower.contains(": error:")
        || lower.starts_with("error:")
        || lower.starts_with("error!")
        || (lower.contains("make[") && lower.contains("error "))
        || (lower.starts_with("make:") && lower.contains("error "))
}
