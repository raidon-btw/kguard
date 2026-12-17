//! End-to-end process integration tests for `kguard` headless CLI subcommands
//! (`audit`, `backup`, `verify`) against `/tmp` mock filesystem trees.

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;

use libkguard::audit::risk::RiskLevel;
use libkguard::{AuditReport, KguardConfig};

fn kguard_bin() -> &'static str {
    env!("CARGO_BIN_EXE_kguard")
}

fn setup_cli_sandbox() -> (tempfile::TempDir, KguardConfig) {
    let tmp = tempfile::Builder::new()
        .prefix("kguard-headless-test-")
        .tempdir_in("/tmp")
        .expect("failed to create temporary directory in /tmp");
    let cfg = KguardConfig::mock_in_tmp(tmp.path()).unwrap();

    fs::create_dir_all(&cfg.modules_dir).unwrap();
    fs::create_dir_all(&cfg.dkms_dir).unwrap();
    fs::create_dir_all(&cfg.usr_src_dir).unwrap();
    fs::create_dir_all(&cfg.boot_dir).unwrap();
    fs::create_dir_all(&cfg.backup_dir).unwrap();
    fs::create_dir_all(&cfg.pacman_db_dir).unwrap();
    fs::create_dir_all(cfg.osrelease_path.parent().unwrap()).unwrap();

    fs::write(&cfg.osrelease_path, "6.12.6-arch1-1\n").unwrap();

    let vmlinuz = cfg.boot_dir.join("vmlinuz-linux");
    let initramfs = cfg.boot_dir.join("initramfs-linux.img");
    fs::write(&vmlinuz, b"VMLINUZ_6_12_6").unwrap();
    fs::write(&initramfs, b"INITRAMFS_SECRET_0600").unwrap();
    fs::set_permissions(&initramfs, fs::Permissions::from_mode(0o600)).unwrap();

    let k1 = cfg.modules_dir.join("6.12.6-arch1-1");
    fs::create_dir_all(k1.join("build")).unwrap();
    fs::create_dir_all(k1.join("updates/dkms")).unwrap();
    fs::write(k1.join("pkgbase"), "linux\n").unwrap();
    fs::write(k1.join("vmlinuz"), b"KERNEL").unwrap();
    fs::write(k1.join("build/Makefile"), "VERSION = 6\n").unwrap();
    fs::write(k1.join("updates/dkms/nvidia.ko.zst"), b"KO").unwrap();

    let src = cfg.usr_src_dir.join("nvidia-580.105.02");
    fs::create_dir_all(&src).unwrap();
    fs::write(
        src.join("dkms.conf"),
        "PACKAGE_NAME=\"nvidia\"\nPACKAGE_VERSION=\"580.105.02\"\nBUILT_MODULE_NAME[0]=\"nvidia\"\nAUTOINSTALL=\"yes\"\n",
    )
    .unwrap();
    let dkms_ver = cfg.dkms_dir.join("nvidia-580xx/580.105.02");
    fs::create_dir_all(dkms_ver.join("6.12.6-arch1-1/x86_64/module")).unwrap();
    fs::write(
        dkms_ver.join("6.12.6-arch1-1/x86_64/module/nvidia.ko.zst"),
        b"KO",
    )
    .unwrap();
    symlink(&src, dkms_ver.join("source")).unwrap();

    (tmp, cfg)
}

#[test]
fn audit_json_exits_0_when_healthy_and_exits_2_when_broken_dkms_exceeds_fail_on() {
    let (tmp, cfg) = setup_cli_sandbox();
    let root_arg = tmp.path().to_str().unwrap();

    // Seed a backup manifest so healthy system has 0 risk findings
    let snap = cfg.backup_dir.join("20261217_120000_000_seed");
    fs::create_dir_all(&snap).unwrap();
    fs::write(snap.join("manifest.json"), "{}").unwrap();

    // 1. Healthy JSON audit -> exit 0
    let out_ok = Command::new(kguard_bin())
        .args([
            "audit",
            "--mock-root",
            root_arg,
            "--json",
            "--fail-on",
            "medium",
        ])
        .output()
        .expect("failed to execute kguard audit");
    assert_eq!(out_ok.status.code(), Some(0));

    let parsed: AuditReport =
        serde_json::from_slice(&out_ok.stdout).expect("audit --json must emit valid AuditReport");
    assert_eq!(parsed.risk.score, 0);
    assert_eq!(parsed.risk.level, RiskLevel::Low);

    // 2. Healthy text audit -> exit 0
    let text_ok = Command::new(kguard_bin())
        .args(["audit", "--mock-root", root_arg])
        .output()
        .unwrap();
    assert_eq!(text_ok.status.code(), Some(0));
    let text_stdout = String::from_utf8_lossy(&text_ok.stdout);
    assert!(text_stdout.contains("Risk Score: 0/100 (Low)"));
    assert!(text_stdout.contains("nvidia-580xx/580.105.02"));

    // 3. Introduce a second kernel missing headers (+45) and a broken DKMS build (+35 -> High = 80)
    let broken_kdir = cfg.modules_dir.join("6.12.6-zen1-1-zen");
    fs::create_dir_all(&broken_kdir).unwrap();
    fs::write(broken_kdir.join("pkgbase"), "linux-zen\n").unwrap();
    fs::write(broken_kdir.join("vmlinuz"), b"ZEN_IMG").unwrap();

    fs::remove_file(
        cfg.dkms_dir
            .join("nvidia-580xx/580.105.02/6.12.6-arch1-1/x86_64/module/nvidia.ko.zst"),
    )
    .unwrap();
    let failed_build_dir = cfg.dkms_dir.join("nvidia-580xx/580.105.02/build");
    fs::create_dir_all(&failed_build_dir).unwrap();
    fs::write(
        failed_build_dir.join("make.log"),
        "DKMS make.log for nvidia-580xx-580.105.02 for kernel 6.12.6-arch1-1 (x86_64)\n\
         nvidia/nv.c:42:5: error: incompatible pointer types\n",
    )
    .unwrap();

    let out_fail_on = Command::new(kguard_bin())
        .args([
            "audit",
            "--mock-root",
            root_arg,
            "--json",
            "--fail-on",
            "high",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_fail_on.status.code(),
        Some(2),
        "broken DKMS setup must return exit code 2 under --fail-on high"
    );

    let broken_report: AuditReport =
        serde_json::from_slice(&out_fail_on.stdout).expect("must emit valid JSON even on exit 2");
    assert!(broken_report.risk.level >= RiskLevel::High);
}

#[test]
fn backup_and_verify_json_roundtrip_and_corrupted_archive_exits_1() {
    let (tmp, cfg) = setup_cli_sandbox();
    let root_arg = tmp.path().to_str().unwrap();

    // Explicit `--config` combined with `--mock-root` applies `max_backups = 2` while staying inside `/tmp`
    let custom_cfg_path = tmp.path().join("kguard-custom.toml");
    fs::write(&custom_cfg_path, "boot_dir = \"/boot\"\nmax_backups = 2\n").unwrap();
    let cfg_arg = custom_cfg_path.to_str().unwrap();

    let mut latest_json = serde_json::Value::Null;
    for _ in 0..3 {
        let out = Command::new(kguard_bin())
            .args([
                "backup",
                "--mock-root",
                root_arg,
                "--config",
                cfg_arg,
                "--json",
            ])
            .output()
            .expect("failed to execute kguard backup");
        assert_eq!(out.status.code(), Some(0));
        latest_json = serde_json::from_slice(&out.stdout).expect("backup --json must emit JSON");
    }

    assert_eq!(latest_json["status"], "ok");
    let latest_id = latest_json["id"].as_str().unwrap().to_string();
    let archive_path = PathBuf::from(latest_json["archive_path"].as_str().unwrap());
    assert!(archive_path.starts_with(tmp.path()));
    assert!(archive_path.is_file());
    assert_eq!(latest_json["sha256"].as_str().unwrap().len(), 64);

    // `max_backups = 2` must have pruned the oldest snapshot
    let count = fs::read_dir(&cfg.backup_dir).unwrap().count();
    assert_eq!(count, 2);

    // 1. `kguard verify --json` (latest snapshot) -> exit 0
    let verify_latest = Command::new(kguard_bin())
        .args(["verify", "--mock-root", root_arg, "--json"])
        .output()
        .unwrap();
    assert_eq!(verify_latest.status.code(), Some(0));
    let verify_val: serde_json::Value = serde_json::from_slice(&verify_latest.stdout).unwrap();
    assert_eq!(verify_val["valid"], true);
    assert_eq!(verify_val["id"], latest_id);

    // 2. `kguard verify <BACKUP_ID>` (explicit ID, text mode) -> exit 0
    let verify_explicit = Command::new(kguard_bin())
        .args(["verify", &latest_id, "--mock-root", root_arg])
        .output()
        .unwrap();
    assert_eq!(verify_explicit.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&verify_explicit.stdout).contains(&latest_id));

    // 3. Tamper with `boot.tar.zst` -> `kguard verify` must exit 1 in both text and JSON modes
    let mut raw = fs::read(&archive_path).unwrap();
    let mid = raw.len() / 2;
    raw[mid] ^= 0xFF;
    fs::write(&archive_path, &raw).unwrap();

    let verify_bad_text = Command::new(kguard_bin())
        .args(["verify", "--mock-root", root_arg])
        .output()
        .unwrap();
    assert_eq!(verify_bad_text.status.code(), Some(1));

    let verify_bad_json = Command::new(kguard_bin())
        .args(["verify", "--mock-root", root_arg, "--json"])
        .output()
        .unwrap();
    assert_eq!(verify_bad_json.status.code(), Some(1));
    let bad_val: serde_json::Value = serde_json::from_slice(&verify_bad_json.stdout).unwrap();
    assert_eq!(bad_val["valid"], false);
    assert_eq!(bad_val["status"], "error");
}

#[test]
fn invalid_subcommands_invalid_fail_on_and_empty_verify_exit_1() {
    let (tmp, _cfg) = setup_cli_sandbox();
    let root_arg = tmp.path().to_str().unwrap();

    let bad_subcmd = Command::new(kguard_bin())
        .args(["bogus-subcommand", "--mock-root", root_arg])
        .output()
        .unwrap();
    assert_eq!(bad_subcmd.status.code(), Some(1));

    let bad_fail_on = Command::new(kguard_bin())
        .args(["audit", "--mock-root", root_arg, "--fail-on", "extreme"])
        .output()
        .unwrap();
    assert_eq!(bad_fail_on.status.code(), Some(1));

    let misplaced_fail_on = Command::new(kguard_bin())
        .args(["backup", "--mock-root", root_arg, "--fail-on", "high"])
        .output()
        .unwrap();
    assert_eq!(misplaced_fail_on.status.code(), Some(1));

    // No backups created yet in this sandbox -> `verify` must exit 1
    let empty_verify = Command::new(kguard_bin())
        .args(["verify", "--mock-root", root_arg])
        .output()
        .unwrap();
    assert_eq!(empty_verify.status.code(), Some(1));
}
