//! Integration tests for `/tmp` mock multi-kernel layouts and broken `nvidia-580xx-dkms` states.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use libkguard::audit::dkms::MatrixCellStatus;
use libkguard::audit::kernel::KernelHealth;
use libkguard::audit::risk::{FindingKind, RiskLevel};
use libkguard::{run_system_audit, KguardConfig};

const NVIDIA_580XX_DKMS_CONF: &str = r#"
PACKAGE_NAME="nvidia"
PACKAGE_VERSION="580.105.02"
BUILT_MODULE_NAME[0]="nvidia"
DEST_MODULE_LOCATION[0]="/kernel/drivers/video"
BUILT_MODULE_NAME[1]="nvidia-modeset"
DEST_MODULE_LOCATION[1]="/kernel/drivers/video"
BUILT_MODULE_NAME[2]="nvidia-drm"
DEST_MODULE_LOCATION[2]="/kernel/drivers/video"
BUILT_MODULE_NAME[3]="nvidia-uvm"
DEST_MODULE_LOCATION[3]="/kernel/drivers/video"
AUTOINSTALL="yes"
"#;

const NVIDIA_SUBMODULES: &[&str] = &["nvidia", "nvidia-modeset", "nvidia-drm", "nvidia-uvm"];

fn setup_mock_env() -> (tempfile::TempDir, KguardConfig) {
    let tmp = tempfile::Builder::new()
        .prefix("kguard-audit-test-")
        .tempdir_in("/tmp")
        .expect("failed to create mock root in /tmp");
    let cfg = KguardConfig::mock_in_tmp(tmp.path()).expect("mock config must be valid");

    fs::create_dir_all(&cfg.modules_dir).unwrap();
    fs::create_dir_all(&cfg.dkms_dir).unwrap();
    fs::create_dir_all(&cfg.usr_src_dir).unwrap();
    fs::create_dir_all(&cfg.boot_dir).unwrap();
    fs::create_dir_all(&cfg.backup_dir).unwrap();
    fs::create_dir_all(&cfg.pacman_db_dir).unwrap();
    fs::create_dir_all(cfg.osrelease_path.parent().unwrap()).unwrap();

    // Regular metadata file present in real `/var/lib/dkms` (must be skipped by module discovery)
    fs::write(cfg.dkms_dir.join("dkms_dbversion"), "2.0.0\n").unwrap();

    (tmp, cfg)
}

fn create_mock_kernel(
    cfg: &KguardConfig,
    kver: &str,
    pkgbase: Option<&str>,
    with_vmlinuz: bool,
    with_headers: bool,
) {
    let kdir = cfg.modules_dir.join(kver);
    fs::create_dir_all(&kdir).unwrap();

    if let Some(base) = pkgbase {
        fs::write(kdir.join("pkgbase"), format!("{base}\n")).unwrap();
    }
    if with_vmlinuz {
        fs::write(kdir.join("vmlinuz"), b"MOCK_KERNEL_IMAGE").unwrap();
    }
    if with_headers {
        let build_dir = kdir.join("build");
        fs::create_dir_all(build_dir.join("include")).unwrap();
        fs::write(build_dir.join("Makefile"), "VERSION = 6\nPATCHLEVEL = 12\n").unwrap();
    }
}

fn populate_dkms_build(
    cfg: &KguardConfig,
    dkms_mod_name: &str,
    ver: &str,
    kver: &str,
    built_list: &[&str],
    installed_list: &[&str],
) {
    let dkms_mod_dir = cfg
        .dkms_dir
        .join(dkms_mod_name)
        .join(ver)
        .join(kver)
        .join("x86_64/module");
    fs::create_dir_all(&dkms_mod_dir).unwrap();

    for name in built_list {
        fs::write(dkms_mod_dir.join(format!("{name}.ko.zst")), b"KO_ZST").unwrap();
    }

    if !installed_list.is_empty() {
        let updates_dir = cfg.modules_dir.join(kver).join("updates/dkms");
        fs::create_dir_all(&updates_dir).unwrap();
        for name in installed_list {
            // Exercise `-` vs `_` kernel module filename normalization
            let file_stem = name.replace('-', "_");
            fs::write(updates_dir.join(format!("{file_stem}.ko.zst")), b"KO_ZST").unwrap();
        }

        let kernel_link = cfg
            .dkms_dir
            .join(dkms_mod_name)
            .join(format!("kernel-{kver}-x86_64"));
        let _ = symlink(Path::new(ver).join(kver).join("x86_64"), kernel_link);
    }
}

#[test]
fn healthy_multi_kernel_with_nvidia_580xx_dkms_scores_low_risk() {
    let (_tmp, cfg) = setup_mock_env();

    fs::write(&cfg.osrelease_path, "6.12.6-arch1-1\n").unwrap();
    fs::write(cfg.boot_dir.join("vmlinuz-linux"), b"BOOT_IMG").unwrap();
    let sample_backup = cfg.backup_dir.join("20261216_120000");
    fs::create_dir_all(&sample_backup).unwrap();
    fs::write(sample_backup.join("manifest.json"), "{}").unwrap();

    create_mock_kernel(&cfg, "6.12.6-arch1-1", Some("linux"), true, true);
    create_mock_kernel(&cfg, "6.6.65-1-lts", Some("linux-lts"), true, true);

    let src_dir = cfg.usr_src_dir.join("nvidia-580.105.02");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("dkms.conf"), NVIDIA_580XX_DKMS_CONF).unwrap();

    let dkms_ver_dir = cfg.dkms_dir.join("nvidia-580xx/580.105.02");
    fs::create_dir_all(&dkms_ver_dir).unwrap();
    // Absolute `/usr/src/...` symlink must rebase safely onto `/tmp/.../usr/src`
    symlink("/usr/src/nvidia-580.105.02", dkms_ver_dir.join("source")).unwrap();

    populate_dkms_build(
        &cfg,
        "nvidia-580xx",
        "580.105.02",
        "6.12.6-arch1-1",
        NVIDIA_SUBMODULES,
        NVIDIA_SUBMODULES,
    );
    populate_dkms_build(
        &cfg,
        "nvidia-580xx",
        "580.105.02",
        "6.6.65-1-lts",
        NVIDIA_SUBMODULES,
        NVIDIA_SUBMODULES,
    );

    let report = run_system_audit(&cfg).expect("system audit should succeed");

    assert_eq!(report.kernels.kernels.len(), 2);
    assert!(report.kernels.running_kernel_present_on_disk);
    assert_eq!(report.dkms.modules.len(), 1);
    assert_eq!(report.dkms.modules[0].id, "nvidia-580xx/580.105.02");

    assert_eq!(
        report
            .dkms
            .cell_for("nvidia-580xx/580.105.02", "6.12.6-arch1-1")
            .unwrap()
            .status,
        MatrixCellStatus::Installed
    );
    assert_eq!(
        report
            .dkms
            .cell_for("nvidia-580xx/580.105.02", "6.6.65-1-lts")
            .unwrap()
            .status,
        MatrixCellStatus::Installed
    );

    assert_eq!(report.risk.score, 0);
    assert_eq!(report.risk.level, RiskLevel::Low);
    assert!(report.risk.findings.is_empty());
}

#[test]
fn multi_kernel_broken_nvidia_580xx_dkms_detects_missing_headers_and_build_failure() {
    let (_tmp, cfg) = setup_mock_env();

    // Running kernel 6.12.4-arch1-1 was removed from disk (reboot pending)
    fs::write(&cfg.osrelease_path, "6.12.4-arch1-1\n").unwrap();
    fs::write(cfg.boot_dir.join("vmlinuz-linux"), b"BOOT_IMG").unwrap();

    // Kernel 1: linux-lts (6.6.65-1-lts) -> healthy fallback with nvidia-580xx installed
    create_mock_kernel(&cfg, "6.6.65-1-lts", Some("linux-lts"), true, true);

    // Kernel 2: linux-zen (6.12.6-zen1-1-zen) -> missing headers (dangling build symlink)
    create_mock_kernel(&cfg, "6.12.6-zen1-1-zen", Some("linux-zen"), true, false);
    symlink(
        "/usr/src/linux-6.12.6-zen-missing",
        cfg.modules_dir.join("6.12.6-zen1-1-zen/build"),
    )
    .unwrap();

    // Kernel 3: linux (6.13.0-arch1-1) -> headers present, nvidia-580xx-dkms build crashed
    create_mock_kernel(&cfg, "6.13.0-arch1-1", Some("linux"), true, true);

    // Kernel 4: stale leftover directory from an uninstalled kernel (6.11.9-arch1-1)
    let ghost_dir = cfg.modules_dir.join("6.11.9-arch1-1/updates");
    fs::create_dir_all(&ghost_dir).unwrap();
    fs::write(ghost_dir.join("stale.ko.zst"), b"OLD").unwrap();

    let src_dir = cfg.usr_src_dir.join("nvidia-580.105.02");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("dkms.conf"), NVIDIA_580XX_DKMS_CONF).unwrap();

    let dkms_ver_dir = cfg.dkms_dir.join("nvidia-580xx/580.105.02");
    fs::create_dir_all(dkms_ver_dir.join("build")).unwrap();
    symlink(&src_dir, dkms_ver_dir.join("source")).unwrap();

    populate_dkms_build(
        &cfg,
        "nvidia-580xx",
        "580.105.02",
        "6.6.65-1-lts",
        NVIDIA_SUBMODULES,
        NVIDIA_SUBMODULES,
    );

    let make_log_content = "\
DKMS make.log for nvidia-580xx-580.105.02 for kernel 6.13.0-arch1-1 (x86_64)
Mon Dec 16 13:55:01 +03 2026
CC [M]  /var/lib/dkms/nvidia-580xx/580.105.02/build/nvidia-drm/nvidia-drm-drv.o
/var/lib/dkms/nvidia-580xx/580.105.02/build/nvidia-drm/nvidia-drm-drv.c:142:18: error: implicit declaration of function 'drm_fbdev_ttm_setup'
make[2]: *** [scripts/Makefile.build:229: nvidia-drm/nvidia-drm-drv.o] Error 1
";
    fs::write(dkms_ver_dir.join("build/make.log"), make_log_content).unwrap();

    let report = run_system_audit(&cfg).expect("audit report should be generated");

    assert!(!report.kernels.running_kernel_present_on_disk);
    assert_eq!(report.kernels.kernels.len(), 4);

    let zen_kernel = report
        .kernels
        .kernels
        .iter()
        .find(|k| k.version == "6.12.6-zen1-1-zen")
        .unwrap();
    assert_eq!(zen_kernel.health, KernelHealth::MissingHeaders);
    assert!(zen_kernel.build_link_dangling);
    assert_eq!(zen_kernel.expected_headers_pkg, "linux-zen-headers");

    let ghost_kernel = report
        .kernels
        .kernels
        .iter()
        .find(|k| k.version == "6.11.9-arch1-1")
        .unwrap();
    assert_eq!(ghost_kernel.health, KernelHealth::GhostDirectory);

    let mod_id = "nvidia-580xx/580.105.02";
    assert_eq!(
        report.dkms.cell_for(mod_id, "6.6.65-1-lts").unwrap().status,
        MatrixCellStatus::Installed
    );
    assert_eq!(
        report
            .dkms
            .cell_for(mod_id, "6.12.6-zen1-1-zen")
            .unwrap()
            .status,
        MatrixCellStatus::BlockedMissingHeaders
    );
    assert_eq!(
        report
            .dkms
            .cell_for(mod_id, "6.11.9-arch1-1")
            .unwrap()
            .status,
        MatrixCellStatus::SkippedGhostKernel
    );

    match &report
        .dkms
        .cell_for(mod_id, "6.13.0-arch1-1")
        .unwrap()
        .status
    {
        MatrixCellStatus::BuildFailed {
            log_path,
            error_excerpt,
        } => {
            assert!(log_path.ends_with("nvidia-580xx/580.105.02/build/make.log"));
            assert!(error_excerpt.is_some());
        }
        other => panic!("expected BuildFailed for 6.13.0-arch1-1, got: {other:?}"),
    }

    assert_eq!(report.risk.level, RiskLevel::Critical);
    assert!(report.risk.score >= 85);

    assert!(report.risk.findings.iter().any(|f| matches!(
        &f.kind,
        FindingKind::MissingKernelHeaders { kernel, suggested_package, .. }
            if kernel == "6.12.6-zen1-1-zen" && suggested_package == "linux-zen-headers"
    )));
    assert!(report.risk.findings.iter().any(|f| matches!(
        &f.kind,
        FindingKind::DkmsBuildFailure { module_id, kernel, .. }
            if module_id == mod_id && kernel == "6.13.0-arch1-1"
    )));
    assert!(report.risk.findings.iter().any(|f| matches!(
        &f.kind,
        FindingKind::RunningKernelMissingOnDisk { running_kernel }
            if running_kernel == "6.12.4-arch1-1"
    )));
}

#[test]
fn detects_partial_nvidia_580xx_submodules_and_uninstalled_builds() {
    let (_tmp, cfg) = setup_mock_env();

    fs::write(&cfg.osrelease_path, "6.12.6-arch1-1\n").unwrap();
    fs::write(cfg.boot_dir.join("vmlinuz-linux"), b"BOOT_IMG").unwrap();

    create_mock_kernel(&cfg, "6.12.6-arch1-1", Some("linux"), true, true);
    create_mock_kernel(&cfg, "6.6.65-1-lts", Some("linux-lts"), true, true);

    let src_dir = cfg.usr_src_dir.join("nvidia-580.105.02");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("dkms.conf"), NVIDIA_580XX_DKMS_CONF).unwrap();

    let dkms_ver_dir = cfg.dkms_dir.join("nvidia-580xx/580.105.02");
    fs::create_dir_all(&dkms_ver_dir).unwrap();
    symlink(&src_dir, dkms_ver_dir.join("source")).unwrap();

    // 6.12.6-arch1-1: all 4 built in DKMS, but `nvidia-drm` and `nvidia-uvm` missing in modules tree
    populate_dkms_build(
        &cfg,
        "nvidia-580xx",
        "580.105.02",
        "6.12.6-arch1-1",
        NVIDIA_SUBMODULES,
        &["nvidia", "nvidia-modeset"],
    );

    // 6.6.65-1-lts: all 4 built in DKMS, none installed under `/usr/lib/modules`
    populate_dkms_build(
        &cfg,
        "nvidia-580xx",
        "580.105.02",
        "6.6.65-1-lts",
        NVIDIA_SUBMODULES,
        &[],
    );

    let report = run_system_audit(&cfg).unwrap();
    let mod_id = "nvidia-580xx/580.105.02";

    assert_eq!(
        report
            .dkms
            .cell_for(mod_id, "6.12.6-arch1-1")
            .unwrap()
            .status,
        MatrixCellStatus::PartialInstall {
            missing_modules: vec!["nvidia_drm".to_string(), "nvidia_uvm".to_string()],
        }
    );
    assert_eq!(
        report.dkms.cell_for(mod_id, "6.6.65-1-lts").unwrap().status,
        MatrixCellStatus::BuiltNotInstalled
    );
}

#[test]
fn detects_dangling_nvidia_580xx_source_symlink_and_pacman_db_lock() {
    let (_tmp, cfg) = setup_mock_env();

    fs::write(&cfg.osrelease_path, "6.12.6-arch1-1\n").unwrap();
    create_mock_kernel(&cfg, "6.12.6-arch1-1", Some("linux"), true, true);

    let dkms_ver_dir = cfg.dkms_dir.join("nvidia-580xx/580.105.02");
    fs::create_dir_all(&dkms_ver_dir).unwrap();
    symlink(
        "/usr/src/nvidia-580.105.02-removed",
        dkms_ver_dir.join("source"),
    )
    .unwrap();

    fs::write(cfg.pacman_db_dir.join("db.lck"), "").unwrap();

    let report = run_system_audit(&cfg).unwrap();

    assert!(report.pacman_db_locked);
    assert!(!report.boot_populated);
    assert!(!report.dkms.modules[0].source_valid);
    assert_eq!(
        report
            .dkms
            .cell_for("nvidia-580xx/580.105.02", "6.12.6-arch1-1")
            .unwrap()
            .status,
        MatrixCellStatus::BrokenSource
    );
    assert!(report
        .risk
        .findings
        .iter()
        .any(|f| matches!(f.kind, FindingKind::DkmsBrokenSource { .. })));
    assert!(report
        .risk
        .findings
        .iter()
        .any(|f| matches!(f.kind, FindingKind::PacmanDbLocked { .. })));
    assert!(report
        .risk
        .findings
        .iter()
        .any(|f| matches!(f.kind, FindingKind::BootDirectoryEmptyOrMissing { .. })));
}

#[test]
fn detects_per_kernel_makelog_autoinstall_disabled_and_orphaned_headers() {
    let (_tmp, cfg) = setup_mock_env();

    fs::write(&cfg.osrelease_path, "6.12.7-arch1-1\n").unwrap();
    fs::write(cfg.boot_dir.join("vmlinuz-linux"), b"BOOT_IMG").unwrap();

    create_mock_kernel(&cfg, "6.12.7-arch1-1", Some("linux"), true, true);
    create_mock_kernel(&cfg, "6.12.7-cachyos", Some("linux-cachyos"), true, true);
    create_mock_kernel(&cfg, "6.11.8-arch1-1", None, false, true);

    let disabled_autoinstall_conf =
        NVIDIA_580XX_DKMS_CONF.replace("AUTOINSTALL=\"yes\"", "AUTOINSTALL=\"no\"");
    let src_dir = cfg.usr_src_dir.join("nvidia-580.105.02");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("dkms.conf"), disabled_autoinstall_conf).unwrap();

    let dkms_ver_dir = cfg.dkms_dir.join("nvidia-580xx/580.105.02");
    fs::create_dir_all(&dkms_ver_dir).unwrap();
    symlink(&src_dir, dkms_ver_dir.join("source")).unwrap();

    let per_kernel_log_dir = dkms_ver_dir.join("6.12.7-cachyos/x86_64/log");
    fs::create_dir_all(&per_kernel_log_dir).unwrap();
    fs::write(
        per_kernel_log_dir.join("make.log"),
        "DKMS make.log for nvidia-580xx-580.105.02 for kernel 6.12.7-cachyos (x86_64)\n\
         nvidia/nv.c:21:10: fatal error: nv-linux-613.h: No such file or directory\n",
    )
    .unwrap();

    let report = run_system_audit(&cfg).unwrap();
    let mod_id = "nvidia-580xx/580.105.02";

    assert!(!report.dkms.modules[0].autoinstall);
    assert_eq!(
        report
            .dkms
            .cell_for(mod_id, "6.12.7-arch1-1")
            .unwrap()
            .status,
        MatrixCellStatus::PendingBuild
    );
    assert!(matches!(
        report
            .dkms
            .cell_for(mod_id, "6.12.7-cachyos")
            .unwrap()
            .status,
        MatrixCellStatus::BuildFailed { .. }
    ));
    assert_eq!(
        report
            .dkms
            .cell_for(mod_id, "6.11.8-arch1-1")
            .unwrap()
            .status,
        MatrixCellStatus::SkippedGhostKernel
    );

    let orphan = report
        .kernels
        .kernels
        .iter()
        .find(|k| k.version == "6.11.8-arch1-1")
        .unwrap();
    assert_eq!(orphan.health, KernelHealth::OrphanedHeaders);

    assert!(report
        .risk
        .findings
        .iter()
        .any(|f| matches!(f.kind, FindingKind::DkmsAutoinstallDisabled { .. })));
}
