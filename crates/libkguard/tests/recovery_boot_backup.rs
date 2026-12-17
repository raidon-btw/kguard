//! Integration tests for `/boot` archiving, SHA-256 verification, `0600` permission
//! preservation, corrupted archive rejection, and FAT32 `xattrs`/ownership tolerance in `/tmp`.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use libkguard::{
    create_boot_backup, delete_backup, list_backups, prune_old_backups, restore_boot_backup,
    verify_backup, KguardConfig, KguardError,
};

fn setup_mock_boot_env() -> (tempfile::TempDir, KguardConfig) {
    let tmp = tempfile::Builder::new()
        .prefix("kguard-recovery-test-")
        .tempdir_in("/tmp")
        .expect("failed to create temporary test directory in /tmp");
    let cfg = KguardConfig::mock_in_tmp(tmp.path()).expect("mock config must be valid");

    fs::create_dir_all(cfg.boot_dir.join("loader/entries")).unwrap();
    fs::create_dir_all(cfg.boot_dir.join("EFI/BOOT")).unwrap();
    fs::create_dir_all(&cfg.modules_dir).unwrap();
    fs::create_dir_all(cfg.osrelease_path.parent().unwrap()).unwrap();
    fs::create_dir_all(cfg.mounts_path.parent().unwrap()).unwrap();

    fs::write(&cfg.osrelease_path, "6.12.6-arch1-1\n").unwrap();
    let kdir = cfg.modules_dir.join("6.12.6-arch1-1");
    fs::create_dir_all(kdir.join("build")).unwrap();
    fs::write(kdir.join("pkgbase"), "linux\n").unwrap();
    fs::write(kdir.join("vmlinuz"), b"KERNEL_MOD_IMG").unwrap();
    fs::write(kdir.join("build/Makefile"), "VERSION = 6\n").unwrap();

    let vmlinuz_path = cfg.boot_dir.join("vmlinuz-linux");
    let initramfs_path = cfg.boot_dir.join("initramfs-linux.img");
    let loader_path = cfg.boot_dir.join("loader/loader.conf");
    let efi_path = cfg.boot_dir.join("EFI/BOOT/BOOTX64.EFI");

    fs::write(&vmlinuz_path, b"VMLINUZ_BINARY_6_12_6_SAFE").unwrap();
    fs::set_permissions(&vmlinuz_path, fs::Permissions::from_mode(0o755)).unwrap();

    // `initramfs-linux.img` uses `0600` mode on Arch Linux to protect embedded keyfiles
    fs::write(&initramfs_path, b"SECRET_LUKS_KEYFILE_EMBEDDED_INITRAMFS").unwrap();
    fs::set_permissions(&initramfs_path, fs::Permissions::from_mode(0o600)).unwrap();

    fs::write(&loader_path, "default arch.conf\ntimeout 3\n").unwrap();
    fs::set_permissions(&loader_path, fs::Permissions::from_mode(0o644)).unwrap();

    fs::write(&efi_path, b"EFI_STUB_X64").unwrap();
    fs::set_permissions(&efi_path, fs::Permissions::from_mode(0o755)).unwrap();

    (tmp, cfg)
}

#[test]
fn backup_and_restore_preserves_0600_initramfs_permissions_and_sha256() {
    let (_tmp, cfg) = setup_mock_boot_env();

    let manifest =
        create_boot_backup(&cfg, Some("pre-update")).expect("failed to create /boot backup");

    assert_eq!(manifest.label.as_deref(), Some("pre-update"));
    assert_eq!(manifest.running_kernel.as_deref(), Some("6.12.6-arch1-1"));
    assert_eq!(
        manifest.installed_kernels,
        vec!["6.12.6-arch1-1".to_string()]
    );
    assert_eq!(manifest.sha256.len(), 64);
    assert!(manifest.archive_size_bytes > 0);
    assert!(manifest.entries.iter().any(|e| e == "initramfs-linux.img"));
    assert!(manifest.entries.iter().any(|e| e == "vmlinuz-linux"));

    let root_mode = fs::metadata(&cfg.backup_dir).unwrap().permissions().mode() & 0o777;
    let snap_dir = cfg.backup_dir.join(&manifest.id);
    let snap_mode = fs::metadata(&snap_dir).unwrap().permissions().mode() & 0o777;
    let archive_mode = fs::metadata(snap_dir.join(&manifest.archive_filename))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(root_mode, 0o700);
    assert_eq!(snap_mode, 0o700);
    assert_eq!(archive_mode, 0o600);

    let verified = verify_backup(&cfg, &manifest.id).expect("SHA-256 verification must pass");
    assert_eq!(verified.sha256, manifest.sha256);

    // Simulate failed update corrupting `/boot` files and loosening `initramfs` permissions
    let vmlinuz_path = cfg.boot_dir.join("vmlinuz-linux");
    let initramfs_path = cfg.boot_dir.join("initramfs-linux.img");
    fs::write(&vmlinuz_path, b"CORRUPTED_KERNEL").unwrap();
    fs::write(&initramfs_path, b"BROKEN_INITRAMFS").unwrap();
    fs::set_permissions(&initramfs_path, fs::Permissions::from_mode(0o644)).unwrap();

    let outcome = restore_boot_backup(&cfg, &manifest.id).expect("restore must succeed");
    assert!(!outcome.fat32_mode);

    assert_eq!(
        fs::read(&vmlinuz_path).unwrap(),
        b"VMLINUZ_BINARY_6_12_6_SAFE"
    );
    assert_eq!(
        fs::read(&initramfs_path).unwrap(),
        b"SECRET_LUKS_KEYFILE_EMBEDDED_INITRAMFS"
    );

    let restored_initramfs_mode =
        fs::metadata(&initramfs_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        restored_initramfs_mode, 0o600,
        "initramfs-linux.img 0600 permissions must be preserved after restore"
    );
}

#[test]
fn corrupted_backup_archive_is_rejected_without_modifying_boot() {
    let (_tmp, cfg) = setup_mock_boot_env();

    let manifest = create_boot_backup(&cfg, Some("integrity-check")).unwrap();
    let archive_path = cfg
        .backup_dir
        .join(&manifest.id)
        .join(&manifest.archive_filename);

    let vmlinuz_path = cfg.boot_dir.join("vmlinuz-linux");
    fs::write(&vmlinuz_path, b"LIVE_BOOT_UNTOUCHED").unwrap();

    let mut bytes = fs::read(&archive_path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    fs::write(&archive_path, &bytes).unwrap();

    assert!(matches!(
        verify_backup(&cfg, &manifest.id),
        Err(KguardError::BackupIntegrityMismatch { .. })
    ));

    assert!(matches!(
        restore_boot_backup(&cfg, &manifest.id),
        Err(KguardError::BackupIntegrityMismatch { .. })
    ));

    assert_eq!(fs::read(&vmlinuz_path).unwrap(), b"LIVE_BOOT_UNTOUCHED");
}

#[test]
fn fat32_boot_restore_tolerates_xattrs_and_permission_warnings_but_catches_real_errors() {
    let (tmp, mut cfg) = setup_mock_boot_env();

    let manifest = create_boot_backup(&cfg, Some("esp-fat32")).unwrap();

    let boot_str = cfg.boot_dir.to_str().unwrap();
    fs::write(
        &cfg.mounts_path,
        format!("/dev/nvme0n1p1 {boot_str} vfat rw,fmask=0077,dmask=0077 0 0\n"),
    )
    .unwrap();
    assert!(cfg.is_boot_fat32());

    // 1. Standard GNU `tar` extraction using FAT32-safe flags
    fs::remove_file(cfg.boot_dir.join("vmlinuz-linux")).unwrap();
    let clean_outcome =
        restore_boot_backup(&cfg, &manifest.id).expect("FAT32 restore should succeed");
    assert!(clean_outcome.fat32_mode);
    assert_eq!(
        fs::read(cfg.boot_dir.join("vmlinuz-linux")).unwrap(),
        b"VMLINUZ_BINARY_6_12_6_SAFE"
    );

    // 2. Non-zero exit from `tar` caused purely by FAT32 xattr/ownership warnings must be tolerated
    let bin_dir = tmp.path().join("mock-bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let noisy_fat_tar = bin_dir.join("noisy-fat-tar.sh");
    fs::write(
        &noisy_fat_tar,
        "#!/bin/sh\n\
         /usr/bin/tar \"$@\"\n\
         echo \"tar: ./vmlinuz-linux: Cannot set xattr 'security.capability': Operation not supported\" >&2\n\
         echo \"tar: ./initramfs-linux.img: Cannot change ownership to uid 0, gid 0: Operation not permitted\" >&2\n\
         echo \"tar: Exiting with failure status due to previous errors\" >&2\n\
         exit 2\n",
    )
    .unwrap();
    fs::set_permissions(&noisy_fat_tar, fs::Permissions::from_mode(0o755)).unwrap();

    cfg.tar_bin = noisy_fat_tar;
    fs::write(cfg.boot_dir.join("vmlinuz-linux"), b"OVERWRITE_ME").unwrap();

    let noisy_outcome = restore_boot_backup(&cfg, &manifest.id)
        .expect("FAT32 xattr/ownership warnings must not fail restore");
    assert!(noisy_outcome.fat32_mode);
    assert!(noisy_outcome.tolerated_warnings.len() >= 2);
    assert_eq!(
        fs::read(cfg.boot_dir.join("vmlinuz-linux")).unwrap(),
        b"VMLINUZ_BINARY_6_12_6_SAFE"
    );

    // 3. Real extraction or disk-full errors on FAT32 must still fail
    let failing_tar = bin_dir.join("failing-io-tar.sh");
    fs::write(
        &failing_tar,
        "#!/bin/sh\n\
         echo \"tar: ./initramfs-linux.img: Cannot write: No space left on device\" >&2\n\
         echo \"tar: Exiting with failure status due to previous errors\" >&2\n\
         exit 2\n",
    )
    .unwrap();
    fs::set_permissions(&failing_tar, fs::Permissions::from_mode(0o755)).unwrap();

    cfg.tar_bin = failing_tar;
    assert!(matches!(
        restore_boot_backup(&cfg, &manifest.id),
        Err(KguardError::CommandFailed { .. })
    ));
}

#[test]
fn list_and_prune_backups_keeps_most_recent_snapshots() {
    let (_tmp, cfg) = setup_mock_boot_env();

    let b1 = create_boot_backup(&cfg, Some("first")).unwrap();
    let b2 = create_boot_backup(&cfg, Some("second")).unwrap();
    let b3 = create_boot_backup(&cfg, Some("third")).unwrap();

    let all = list_backups(&cfg).unwrap();
    assert_eq!(all.len(), 3);

    let removed = prune_old_backups(&cfg, 2).unwrap();
    assert_eq!(removed, 1);

    let remaining = list_backups(&cfg).unwrap();
    assert_eq!(remaining.len(), 2);
    assert!(remaining.iter().any(|m| m.id == b3.id));
    assert!(remaining.iter().any(|m| m.id == b2.id));
    assert!(!remaining.iter().any(|m| m.id == b1.id));
}

#[test]
fn precreated_0600_archive_survives_strict_umask_0077_and_max_backups_auto_prunes() {
    let (tmp, mut cfg) = setup_mock_boot_env();

    // Wrapper verifies `boot.tar.zst` was pre-created with 0600 mode before `tar` runs under `umask 0077`.
    let wrapper = tmp.path().join("umask0077-tar.sh");
    fs::write(
        &wrapper,
        "#!/bin/sh\n\
         umask 0077\n\
         archive=\"$5\"\n\
         if [ ! -f \"$archive\" ]; then\n\
             echo 'expected pre-created archive file' >&2\n\
             exit 91\n\
         fi\n\
         mode=$(stat -c '%a' \"$archive\")\n\
         if [ \"$mode\" != '600' ]; then\n\
             echo \"expected 600 mode, got $mode\" >&2\n\
             exit 92\n\
         fi\n\
         exec /usr/bin/tar \"$@\"\n",
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();

    cfg.tar_bin = wrapper;
    cfg.max_backups = Some(2);

    let b1 = create_boot_backup(&cfg, Some("s1")).unwrap();
    let b2 = create_boot_backup(&cfg, Some("s2")).unwrap();
    let b3 = create_boot_backup(&cfg, Some("s3")).unwrap();
    let b4 = create_boot_backup(&cfg, Some("s4")).unwrap();

    let retained = list_backups(&cfg).unwrap();
    assert_eq!(retained.len(), 2);
    assert!(retained.iter().any(|m| m.id == b4.id));
    assert!(retained.iter().any(|m| m.id == b3.id));
    assert!(!retained.iter().any(|m| m.id == b2.id));
    assert!(!retained.iter().any(|m| m.id == b1.id));
}

#[test]
fn delete_backup_removes_snapshot_and_rejects_traversal_or_missing_ids() {
    let (_tmp, cfg) = setup_mock_boot_env();

    let b1 = create_boot_backup(&cfg, Some("keep")).unwrap();
    let b2 = create_boot_backup(&cfg, Some("remove")).unwrap();
    assert_eq!(list_backups(&cfg).unwrap().len(), 2);

    delete_backup(&cfg, &b2.id).expect("delete_backup should remove target snapshot");
    assert!(!cfg.backup_dir.join(&b2.id).exists());

    let remaining = list_backups(&cfg).unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, b1.id);

    // Deleting an already-removed ID returns Io(NotFound)
    assert!(matches!(
        delete_backup(&cfg, &b2.id),
        Err(KguardError::Io { .. })
    ));

    // Path traversal IDs are rejected before touching disk
    assert!(matches!(
        delete_backup(&cfg, "../boot"),
        Err(KguardError::ParseError(_))
    ));
}
