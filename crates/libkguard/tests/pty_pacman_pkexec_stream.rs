//! End-to-end PTY stream integration tests covering `rustix` pseudo-terminal allocation,
//! pure-TTY `pkexec` password prompts, `[E/h]` and `[Y/n]` confirmation forwarding,
//! and live DKMS / `mkinitcpio` failure detection using mock scripts in `/tmp`.

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use libkguard::{
    ConfirmLocale, DkmsFailureKind, KguardConfig, PacmanPhase, PrivilegeMode, PtyDimensions,
    PtySession, StreamEvent,
};

fn setup_tmp_script_dir() -> (tempfile::TempDir, KguardConfig) {
    let tmp = tempfile::Builder::new()
        .prefix("kguard-pty-test-")
        .tempdir_in("/tmp")
        .expect("failed to create temporary PTY test directory in /tmp");
    let cfg = KguardConfig::mock_in_tmp(tmp.path()).unwrap();
    (tmp, cfg)
}

#[test]
fn pty_end_to_end_pkexec_tty_password_confirmations_and_dkms_mkinitcpio_errors() {
    let (tmp, mut cfg) = setup_tmp_script_dir();
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    // Mock `pkexec`: emulates textual Polkit agent behavior on `/dev/tty` (`setsid` + `TIOCSCTTY`),
    // disables echo, prints `AUTHENTICATING FOR` + unterminated `Password: `, and chains into `pacman`.
    let mock_pkexec = bin_dir.join("mock-pkexec.sh");
    fs::write(
        &mock_pkexec,
        "#!/bin/sh\n\
         set -e\n\
         if [ ! -t 0 ]; then\n\
             echo 'NOT_A_TTY' >&2\n\
             exit 127\n\
         fi\n\
         echo '==== AUTHENTICATING FOR org.freedesktop.policykit.exec ====' > /dev/tty\n\
         echo \"Authentication is needed to run '$1' as the super user\" > /dev/tty\n\
         echo 'Authenticating as: Arch User (user)' > /dev/tty\n\
         stty -echo < /dev/tty 2>/dev/null || true\n\
         printf 'Password: ' > /dev/tty\n\
         IFS= read -r pw < /dev/tty\n\
         stty echo < /dev/tty 2>/dev/null || true\n\
         echo '' > /dev/tty\n\
         if [ \"$pw\" != 's3cr3t-tty-pass!' ]; then\n\
             echo 'polkit-agent-helper-1: error response to PolicyKit daemon' >&2\n\
             echo 'Error executing command as another user: Not authorized' >&2\n\
             exit 126\n\
         fi\n\
         exec \"$@\"\n",
    )
    .unwrap();
    fs::set_permissions(&mock_pkexec, fs::Permissions::from_mode(0o755)).unwrap();

    // Mock `pacman`: emits ANSI output, tests both `[E/h]` (tr_TR) and `[Y/n]` (en_US/C) prompts
    // without trailing newlines, and emits realistic `nvidia-580xx` DKMS + `mkinitcpio` failures.
    let mock_pacman = bin_dir.join("mock-pacman.sh");
    fs::write(
        &mock_pacman,
        "#!/bin/sh\n\
         printf '\\033[1;34m::\\033[0m \\033[1mSynchronizing package databases...\\033[0m\\n'\n\
         echo 'resolving dependencies...'\n\
         printf ':: Kuruluma devam edilsin mi? [E/h] '\n\
         IFS= read -r ans_tr\n\
         if [ \"$ans_tr\" != 'E' ] && [ \"$ans_tr\" != 'e' ]; then\n\
             echo 'aborted'\n\
             exit 1\n\
         fi\n\
         printf ':: Import PGP key 4096R/9741E8AC? [Y/n] '\n\
         IFS= read -r ans_en\n\
         if [ \"$ans_en\" != 'Y' ] && [ \"$ans_en\" != 'y' ]; then\n\
             echo 'key rejected'\n\
             exit 1\n\
         fi\n\
         echo ':: Processing package changes...'\n\
         printf 'downloading linux-6.13.0... 45%%\\rdownloading linux-6.13.0... 100%%\\n'\n\
         echo ':: Running post-transaction hooks...'\n\
         echo '(1/2) Install DKMS modules'\n\
         echo '==> dkms install --no-depmod nvidia-580xx/580.105.02 -k 6.13.0-arch1-1'\n\
         echo 'Error! Bad return status for module build on kernel: 6.13.0-arch1-1 (x86_64)'\n\
         echo 'Consult /var/lib/dkms/nvidia-580xx/580.105.02/build/make.log for more information.'\n\
         echo '(2/2) Updating linux initcpios...'\n\
         echo \"==> ERROR: module not found: 'nvidia'\"\n\
         echo '==> WARNING: errors were encountered during the build. The image may not be complete.'\n\
         exit 1\n",
    )
    .unwrap();
    fs::set_permissions(&mock_pacman, fs::Permissions::from_mode(0o755)).unwrap();

    cfg.pkexec_bin = mock_pkexec;
    cfg.pacman_bin = mock_pacman;
    cfg.privilege_mode = PrivilegeMode::Pkexec;

    let (session, rx) = PtySession::spawn_pacman_update(&cfg, &[], PtyDimensions::default())
        .expect("failed to start pure-Rust PTY session");

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut events = Vec::new();
    let mut answered_auth = false;
    let mut answered_tr = false;
    let mut answered_en = false;
    let mut exited = false;

    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(ev) => {
                match &ev {
                    StreamEvent::AuthPromptWaiting { banner, prompt } => {
                        assert_eq!(prompt, "Password:");
                        let banner_str = banner.as_deref().unwrap_or("");
                        assert!(
                            banner_str.contains("AUTHENTICATING FOR"),
                            "expected AUTHENTICATING FOR banner, got: {banner_str}"
                        );
                        session
                            .send_password("s3cr3t-tty-pass!")
                            .expect("failed to write password to PTY master");
                        answered_auth = true;
                    }
                    StreamEvent::ConfirmationPromptWaiting {
                        locale: ConfirmLocale::TurkishEh,
                        default_yes,
                        ..
                    } => {
                        assert!(*default_yes);
                        session
                            .send_confirmation(true, ConfirmLocale::TurkishEh)
                            .expect("failed to forward [E/h] confirmation");
                        answered_tr = true;
                    }
                    StreamEvent::ConfirmationPromptWaiting {
                        locale: ConfirmLocale::EnglishYn,
                        default_yes,
                        ..
                    } => {
                        assert!(*default_yes);
                        session
                            .send_confirmation(true, ConfirmLocale::EnglishYn)
                            .expect("failed to forward [Y/n] confirmation");
                        answered_en = true;
                    }
                    StreamEvent::ProcessExited { .. } => {
                        events.push(ev);
                        exited = true;
                        break;
                    }
                    _ => {}
                }
                events.push(ev);
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    session
        .join()
        .expect("PTY reader thread should join cleanly");

    assert!(answered_auth, "expected pkexec TTY password prompt");
    assert!(answered_tr, "expected Turkish [E/h] confirmation prompt");
    assert!(answered_en, "expected English [Y/n] confirmation prompt");
    assert!(exited, "expected child process exit event");

    for ev in &events {
        if let StreamEvent::RawLine { raw, clean } = ev {
            assert!(!raw.contains("s3cr3t-tty-pass!"));
            assert!(!clean.contains("s3cr3t-tty-pass!"));
        }
    }

    assert!(events.contains(&StreamEvent::PhaseChanged(PacmanPhase::Authenticating)));
    assert!(events.contains(&StreamEvent::PhaseChanged(
        PacmanPhase::SynchronizingDatabases
    )));
    assert!(events.contains(&StreamEvent::ProgressUpdate {
        clean: "downloading linux-6.13.0... 45%".to_string(),
    }));
    assert!(events.contains(&StreamEvent::DkmsBuildStarted {
        module: "nvidia-580xx/580.105.02".to_string(),
        kernel: "6.13.0-arch1-1".to_string(),
    }));

    let dkms_err = events
        .iter()
        .find_map(|ev| match ev {
            StreamEvent::DkmsErrorDetected(rep) => Some(rep),
            _ => None,
        })
        .expect("expected DKMS build failure event");

    assert_eq!(dkms_err.kind, DkmsFailureKind::BadReturnStatus);
    assert_eq!(dkms_err.module.as_deref(), Some("nvidia-580xx/580.105.02"));
    assert_eq!(dkms_err.kernel.as_deref(), Some("6.13.0-arch1-1"));
    assert_eq!(
        dkms_err.log_path.as_deref(),
        Some(PathBuf::from("/var/lib/dkms/nvidia-580xx/580.105.02/build/make.log").as_path())
    );

    assert!(events.iter().any(|ev| matches!(
        ev,
        StreamEvent::InitramfsErrorDetected { message }
            if message.contains("module not found: 'nvidia'")
    )));

    assert!(events.contains(&StreamEvent::ProcessExited {
        exit_code: Some(1),
        success: false,
        had_dkms_error: true,
        had_initramfs_error: true,
    }));
}

#[test]
fn pty_resize_and_arch_alpm_missing_headers_hook_detection() {
    let (tmp, mut cfg) = setup_tmp_script_dir();
    let mock_pacman = tmp.path().join("mock-alpm-dkms.sh");

    fs::write(
        &mock_pacman,
        "#!/bin/sh\n\
         echo \"ROWS_COLS=$(stty size)\"\n\
         echo ':: Running post-transaction hooks...'\n\
         echo '(1/1) Install DKMS modules'\n\
         echo '==> Unable to install module nvidia-580xx/580.105.02 for kernel 6.12.6-zen1-1-zen: Missing kernel headers.'\n\
         exit 0\n",
    )
    .unwrap();
    fs::set_permissions(&mock_pacman, fs::Permissions::from_mode(0o755)).unwrap();

    cfg.pacman_bin = mock_pacman;
    let initial_dims = PtyDimensions {
        rows: 42,
        cols: 132,
    };
    let (session, rx) =
        PtySession::spawn_pacman_update(&cfg, &[OsString::from("-Syu")], initial_dims).unwrap();

    session
        .resize(PtyDimensions {
            rows: 42,
            cols: 132,
        })
        .expect("TIOCSWINSZ resize must succeed");

    let mut events = Vec::new();
    while let Ok(ev) = rx.recv_timeout(Duration::from_secs(5)) {
        let done = matches!(ev, StreamEvent::ProcessExited { .. });
        events.push(ev);
        if done {
            break;
        }
    }
    session.join().unwrap();

    assert!(events.iter().any(|ev| matches!(
        ev,
        StreamEvent::RawLine { clean, .. } if clean == "ROWS_COLS=42 132"
    )));

    let hdr_err = events
        .iter()
        .find_map(|ev| match ev {
            StreamEvent::DkmsErrorDetected(rep) => Some(rep),
            _ => None,
        })
        .expect("expected Arch alpm missing kernel headers failure");

    assert_eq!(hdr_err.kind, DkmsFailureKind::MissingHeaders);
    assert_eq!(hdr_err.module.as_deref(), Some("nvidia-580xx/580.105.02"));
    assert_eq!(hdr_err.kernel.as_deref(), Some("6.12.6-zen1-1-zen"));
}
