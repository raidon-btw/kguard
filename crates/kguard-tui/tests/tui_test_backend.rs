//! `ratatui::backend::TestBackend` rendering and keyboard state-transition tests:
//! risk gauge, Kernel × DKMS matrix navigation, masked TTY `pkexec` password prompt,
//! `[E/h]` and `[Y/n]` confirmation forwarding, red emergency banner, and `[R]` SHA-256 `/boot` restore.

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use kguard_tui::app::{App, FocusPane, ModalState};
use kguard_tui::cli::{parse_cli_args, CliAction};
use kguard_tui::terminal_guard::install_terminal_panic_hook;
use kguard_tui::ui;
use libkguard::{ConfirmLocale, DkmsFailureKind, DkmsFailureReport, KguardConfig, StreamEvent};
use ratatui::backend::TestBackend;
use ratatui::style::Color;
use ratatui::Terminal;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn buffer_to_string(terminal: &Terminal<TestBackend>) -> String {
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn setup_tui_mock_env() -> (tempfile::TempDir, KguardConfig) {
    let tmp = tempfile::Builder::new()
        .prefix("kguard-tui-test-")
        .tempdir_in("/tmp")
        .expect("failed to create TUI mock root in /tmp");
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
    fs::write(&vmlinuz, b"SAFE_VMLINUZ_6_12_6").unwrap();
    fs::write(&initramfs, b"SAFE_0600_INITRAMFS").unwrap();
    fs::set_permissions(&initramfs, fs::Permissions::from_mode(0o600)).unwrap();

    // Kernel 1: 6.12.6-arch1-1 (Healthy)
    let k1 = cfg.modules_dir.join("6.12.6-arch1-1");
    fs::create_dir_all(k1.join("build")).unwrap();
    fs::create_dir_all(k1.join("updates/dkms")).unwrap();
    fs::write(k1.join("pkgbase"), "linux\n").unwrap();
    fs::write(k1.join("vmlinuz"), b"K1").unwrap();
    fs::write(k1.join("build/Makefile"), "VERSION = 6\n").unwrap();
    fs::write(k1.join("updates/dkms/nvidia.ko.zst"), b"KO").unwrap();

    // Kernel 2: 6.12.6-zen1-1-zen (Missing headers)
    let k2 = cfg.modules_dir.join("6.12.6-zen1-1-zen");
    fs::create_dir_all(&k2).unwrap();
    fs::write(k2.join("pkgbase"), "linux-zen\n").unwrap();
    fs::write(k2.join("vmlinuz"), b"K2").unwrap();

    // DKMS Module 1: nvidia-580xx/580.105.02 (installed on k1, blocked by missing headers on k2)
    let src1 = cfg.usr_src_dir.join("nvidia-580.105.02");
    fs::create_dir_all(&src1).unwrap();
    fs::write(
        src1.join("dkms.conf"),
        "PACKAGE_NAME=\"nvidia\"\nPACKAGE_VERSION=\"580.105.02\"\nBUILT_MODULE_NAME[0]=\"nvidia\"\nAUTOINSTALL=\"yes\"\n",
    )
    .unwrap();
    let d1 = cfg.dkms_dir.join("nvidia-580xx/580.105.02");
    fs::create_dir_all(d1.join("6.12.6-arch1-1/x86_64/module")).unwrap();
    fs::write(d1.join("6.12.6-arch1-1/x86_64/module/nvidia.ko.zst"), b"KO").unwrap();
    symlink(&src1, d1.join("source")).unwrap();

    // DKMS Module 2: zfs/2.2.6 (source added, PendingBuild on k1)
    let src2 = cfg.usr_src_dir.join("zfs-2.2.6");
    fs::create_dir_all(&src2).unwrap();
    fs::write(
        src2.join("dkms.conf"),
        "PACKAGE_NAME=\"zfs\"\nPACKAGE_VERSION=\"2.2.6\"\nBUILT_MODULE_NAME[0]=\"zfs\"\nAUTOINSTALL=\"yes\"\n",
    )
    .unwrap();
    let d2 = cfg.dkms_dir.join("zfs/2.2.6");
    fs::create_dir_all(&d2).unwrap();
    symlink(&src2, d2.join("source")).unwrap();

    (tmp, cfg)
}

#[test]
fn cli_mock_root_parses_tmp_and_rejects_non_tmp_paths() {
    let tmp = tempfile::Builder::new()
        .prefix("kguard-cli-")
        .tempdir_in("/tmp")
        .unwrap();
    let path_str = tmp.path().to_str().unwrap();

    match parse_cli_args(["--mock-root", path_str]).unwrap() {
        CliAction::RunTui(cfg) => assert!(cfg.boot_dir.starts_with("/tmp")),
        other => panic!("expected RunTui, got: {other:?}"),
    }

    assert_eq!(parse_cli_args(["--help"]).unwrap(), CliAction::PrintHelp);
    assert_eq!(
        parse_cli_args(["--version"]).unwrap(),
        CliAction::PrintVersion
    );

    assert!(parse_cli_args(["--mock-root", "/boot"]).is_err());

    install_terminal_panic_hook();
    install_terminal_panic_hook();
}

#[test]
fn test_backend_renders_risk_gauge_matrix_and_handles_tab_and_jk_navigation() {
    let (_tmp, cfg) = setup_tui_mock_env();
    let mut app = App::new(cfg).unwrap();
    let mut terminal = Terminal::new(TestBackend::new(125, 34)).unwrap();

    terminal.draw(|f| ui::render(f, &app)).unwrap();
    let screen = buffer_to_string(&terminal);

    assert!(screen.contains("MOCK SANDBOX (/tmp)"));
    assert!(screen.contains("6.12.6-arch1-1"));
    assert!(screen.contains("nvidia-580xx/580.105.02"));
    assert!(screen.contains("zfs/2.2.6"));
    assert!(screen.contains("[OK] Installed"));
    assert!(screen.contains("[!HDR] Missing"));
    assert!(screen.contains("linux-zen-headers"));

    assert_eq!(app.focus, FocusPane::Matrix);
    app.handle_key_event(key(KeyCode::Char('j')));
    assert_eq!(app.selected_module_row, 1);
    app.handle_key_event(key(KeyCode::Char('l')));
    assert_eq!(app.selected_kernel_col, 1);

    terminal.draw(|f| ui::render(f, &app)).unwrap();
    let screen_after_move = buffer_to_string(&terminal);
    assert!(screen_after_move.contains("zfs/2.2.6 @ 6.12.6-zen1-1-zen -> BLOCKED"));

    app.handle_key_event(key(KeyCode::Tab));
    assert_eq!(app.focus, FocusPane::Findings);
    app.handle_key_event(key(KeyCode::Tab));
    assert_eq!(app.focus, FocusPane::Backups);
    app.handle_key_event(key(KeyCode::Tab));
    assert_eq!(app.focus, FocusPane::Logs);
    app.handle_key_event(key(KeyCode::Tab));
    assert_eq!(app.focus, FocusPane::Matrix);
    app.handle_key_event(key(KeyCode::BackTab));
    assert_eq!(app.focus, FocusPane::Logs);
}

#[test]
fn test_backend_masks_pkexec_tty_password_and_forwards_eh_yn_confirmations() {
    let (_tmp, cfg) = setup_tui_mock_env();
    let mut app = App::new(cfg).unwrap();
    let mut terminal = Terminal::new(TestBackend::new(120, 32)).unwrap();

    // 1. Pure-TTY `pkexec` password prompt opens masked input dialog
    app.handle_stream_event(StreamEvent::AuthPromptWaiting {
        banner: Some("==== AUTHENTICATING FOR org.freedesktop.policykit.exec ====".to_string()),
        prompt: "Password:".to_string(),
    });
    assert!(matches!(app.modal, ModalState::PtyAuthPassword { .. }));

    // Type 13 chars then Backspace -> 12 masked asterisks
    for ch in "SuperSecret4X".chars() {
        app.handle_key_event(key(KeyCode::Char(ch)));
    }
    app.handle_key_event(key(KeyCode::Backspace));

    terminal.draw(|f| ui::render(f, &app)).unwrap();
    let screen = buffer_to_string(&terminal);

    assert!(screen.contains("AUTHENTICATING FOR org.freedesktop.policykit.exec"));
    assert!(screen.contains("[************_]"));
    assert!(!screen.contains("SuperSecret"));

    app.handle_key_event(key(KeyCode::Enter));
    assert_eq!(app.modal, ModalState::None);
    assert_eq!(app.password_submission_count, 1);
    for entry in &app.logs {
        assert!(!entry.text.contains("SuperSecret"));
    }

    // 2. Turkish `[E/h]` confirmation prompt -> accept via `e`
    app.handle_stream_event(StreamEvent::ConfirmationPromptWaiting {
        prompt: ":: Kuruluma devam edilsin mi? [E/h]".to_string(),
        locale: ConfirmLocale::TurkishEh,
        default_yes: true,
    });
    terminal.draw(|f| ui::render(f, &app)).unwrap();
    let confirm_screen = buffer_to_string(&terminal);
    assert!(confirm_screen.contains("Kuruluma devam edilsin mi? [E/h]"));

    app.handle_key_event(key(KeyCode::Char('e')));
    assert_eq!(app.modal, ModalState::None);
    assert_eq!(
        app.last_sent_confirmation,
        Some((true, ConfirmLocale::TurkishEh))
    );

    // 3. English `[Y/n]` confirmation prompt -> decline via `n`
    app.handle_stream_event(StreamEvent::ConfirmationPromptWaiting {
        prompt: ":: Proceed with installation? [Y/n]".to_string(),
        locale: ConfirmLocale::EnglishYn,
        default_yes: true,
    });
    app.handle_key_event(key(KeyCode::Char('n')));
    assert_eq!(
        app.last_sent_confirmation,
        Some((false, ConfirmLocale::EnglishYn))
    );
}

#[test]
fn test_backend_red_alert_banner_and_one_key_sha256_boot_recovery_flow() {
    let (_tmp, cfg) = setup_tui_mock_env();
    let mut app = App::new(cfg.clone()).unwrap();
    let mut terminal = Terminal::new(TestBackend::new(125, 36)).unwrap();

    // 1. Trigger `/boot` snapshot via `[b]` -> `Enter`
    app.handle_key_event(key(KeyCode::Char('b')));
    assert_eq!(app.modal, ModalState::ConfirmBackup);
    app.handle_key_event(key(KeyCode::Enter));
    assert_eq!(app.modal, ModalState::None);
    assert_eq!(app.backups.len(), 1);

    // 2. Simulate failed DKMS hook corrupting `/boot`
    fs::write(cfg.boot_dir.join("vmlinuz-linux"), b"BROKEN_BY_FAILED_HOOK").unwrap();
    app.handle_stream_event(StreamEvent::DkmsErrorDetected(DkmsFailureReport {
        kind: DkmsFailureKind::BadReturnStatus,
        module: Some("nvidia-580xx/580.105.02".to_string()),
        kernel: Some("6.13.0-arch1-1".to_string()),
        log_path: Some(PathBuf::from(
            "/var/lib/dkms/nvidia-580xx/580.105.02/build/make.log",
        )),
        raw_message: "Error! Bad return status".to_string(),
    }));
    app.handle_stream_event(StreamEvent::ProcessExited {
        exit_code: Some(1),
        success: false,
        had_dkms_error: true,
        had_initramfs_error: false,
    });

    assert!(app.emergency_alert.is_active());
    terminal.draw(|f| ui::render(f, &app)).unwrap();
    let alert_screen = buffer_to_string(&terminal);
    assert!(alert_screen.contains("EMERGENCY UPDATE ALERT"));
    assert!(alert_screen.contains("CRITICAL DKMS FAILURE: nvidia-580xx/580.105.02"));

    let buf = terminal.backend().buffer();
    let has_red_banner_cells = (0..buf.area.height)
        .flat_map(|y| (0..buf.area.width).map(move |x| (x, y)))
        .any(|pos| buf[pos].bg == Color::Red);
    assert!(
        has_red_banner_cells,
        "emergency alert banner must render with Color::Red background"
    );

    // 3. Press `[R]` -> verify SHA-256 restore confirmation dialog and restore `/boot`
    app.handle_key_event(key(KeyCode::Char('R')));
    terminal.draw(|f| ui::render(f, &app)).unwrap();
    let restore_modal_screen = buffer_to_string(&terminal);
    assert!(restore_modal_screen.contains("SHA-256 VERIFIED — ARCHIVE INTACT"));

    app.handle_key_event(key(KeyCode::Enter));
    assert_eq!(app.modal, ModalState::None);
    assert!(!app.emergency_alert.is_active());
    assert_eq!(
        fs::read(cfg.boot_dir.join("vmlinuz-linux")).unwrap(),
        b"SAFE_VMLINUZ_6_12_6"
    );
    let mode = fs::metadata(cfg.boot_dir.join("initramfs-linux.img"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    // 4. Tampering with `boot.tar.zst` must display integrity error and block restore on `Enter`
    let backup = &app.backups[0];
    let archive_path = cfg
        .backup_dir
        .join(&backup.id)
        .join(&backup.archive_filename);
    let mut raw_archive = fs::read(&archive_path).unwrap();
    raw_archive[10] ^= 0xAA;
    fs::write(&archive_path, &raw_archive).unwrap();

    fs::write(cfg.boot_dir.join("vmlinuz-linux"), b"DO_NOT_OVERWRITE").unwrap();
    app.handle_key_event(key(KeyCode::Char('R')));
    terminal.draw(|f| ui::render(f, &app)).unwrap();
    let corrupted_modal_screen = buffer_to_string(&terminal);
    assert!(corrupted_modal_screen.contains("INTEGRITY MISMATCH (RESTORE BLOCKED)"));

    app.handle_key_event(key(KeyCode::Enter));
    assert_eq!(
        fs::read(cfg.boot_dir.join("vmlinuz-linux")).unwrap(),
        b"DO_NOT_OVERWRITE"
    );
}

#[test]
fn pure_tty_detection_and_cooked_mode_suspend_hook_fire_on_backup_and_restore() {
    use kguard_tui::terminal_guard::{is_pure_tty_env, TerminalSuspend};
    use std::ffi::OsStr;

    assert!(is_pure_tty_env(None, None));
    assert!(is_pure_tty_env(Some(OsStr::new("")), Some(OsStr::new(""))));
    assert!(!is_pure_tty_env(Some(OsStr::new(":0")), None));
    assert!(!is_pure_tty_env(None, Some(OsStr::new("wayland-1"))));

    struct CountingSuspender {
        calls: usize,
    }
    impl TerminalSuspend for CountingSuspender {
        fn run_privileged_sync<T, F>(&mut self, _config: &KguardConfig, op: F) -> T
        where
            F: FnOnce() -> T,
        {
            self.calls += 1;
            op()
        }
    }

    let (_tmp, cfg) = setup_tui_mock_env();
    let mut app = App::new(cfg).unwrap();
    let mut suspender = CountingSuspender { calls: 0 };

    // `[b]` -> `Enter` must run backup inside `TerminalSuspend::run_privileged_sync`
    app.handle_key_event_with(key(KeyCode::Char('b')), &mut suspender);
    app.handle_key_event_with(key(KeyCode::Enter), &mut suspender);
    assert_eq!(suspender.calls, 1);
    assert_eq!(app.backups.len(), 1);

    // `[R]` -> `Enter` must run restore inside `TerminalSuspend::run_privileged_sync`
    app.handle_key_event_with(key(KeyCode::Char('R')), &mut suspender);
    app.handle_key_event_with(key(KeyCode::Enter), &mut suspender);
    assert_eq!(suspender.calls, 2);
}

#[test]
fn test_backend_delete_backup_flow_and_active_update_guard() {
    use libkguard::PacmanPhase;

    let (_tmp, cfg) = setup_tui_mock_env();
    let mut app = App::new(cfg).unwrap();
    let mut terminal = Terminal::new(TestBackend::new(125, 34)).unwrap();

    // Create two backups via `[b]` -> `Enter`
    for _ in 0..2 {
        app.handle_key_event(key(KeyCode::Char('b')));
        app.handle_key_event(key(KeyCode::Enter));
    }
    assert_eq!(app.backups.len(), 2);

    // Focus `Backups` pane (`Matrix` -> `Findings` -> `Backups`)
    app.handle_key_event(key(KeyCode::Tab));
    app.handle_key_event(key(KeyCode::Tab));
    assert_eq!(app.focus, FocusPane::Backups);

    terminal.draw(|f| ui::render(f, &app)).unwrap();
    let backups_screen = buffer_to_string(&terminal);
    assert!(backups_screen.contains("d:Delete"));

    // Pressing `d` while an update is running must be blocked
    app.handle_stream_event(StreamEvent::PhaseChanged(PacmanPhase::InstallingPackages));
    app.handle_key_event(key(KeyCode::Char('d')));
    assert_eq!(app.modal, ModalState::None);
    assert_eq!(app.backups.len(), 2);

    // Finish update so deletion becomes allowed
    app.handle_stream_event(StreamEvent::ProcessExited {
        exit_code: Some(0),
        success: true,
        had_dkms_error: false,
        had_initramfs_error: false,
    });

    // Open `[d]` delete confirmation modal and verify rendering
    let target_to_delete = app.backups[0].id.clone();
    app.handle_key_event(key(KeyCode::Char('d')));
    assert_eq!(
        app.modal,
        ModalState::ConfirmDeleteBackup {
            backup_id: target_to_delete.clone()
        }
    );

    terminal.draw(|f| ui::render(f, &app)).unwrap();
    let modal_screen = buffer_to_string(&terminal);
    assert!(modal_screen.contains("[d] Delete /boot Backup"));
    assert!(modal_screen.contains(&target_to_delete));

    // Cancel with `n` first
    app.handle_key_event(key(KeyCode::Char('n')));
    assert_eq!(app.modal, ModalState::None);
    assert_eq!(app.backups.len(), 2);

    // Re-open with `d` and confirm with `Enter`
    app.handle_key_event(key(KeyCode::Char('d')));
    app.handle_key_event(key(KeyCode::Enter));
    assert_eq!(app.modal, ModalState::None);
    assert_eq!(app.backups.len(), 1);
    assert_ne!(app.backups[0].id, target_to_delete);

    // Verify `[?]` Help dialog includes the `d (in Backups)` shortcut
    app.handle_key_event(key(KeyCode::Char('?')));
    terminal.draw(|f| ui::render(f, &app)).unwrap();
    let help_screen = buffer_to_string(&terminal);
    assert!(help_screen.contains("d (in Backups)"));
}
