//! TUI application state (`App`), pane focus, interactive PTY modals, and recovery workflows.

use std::collections::VecDeque;
use std::sync::mpsc::Receiver;

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use libkguard::{
    create_boot_backup, delete_backup, list_backups, restore_boot_backup, run_system_audit,
    verify_backup, AuditReport, BackupManifest, ConfirmLocale, DkmsFailureReport, KguardConfig,
    PacmanPhase, PtyDimensions, PtySession, StreamEvent,
};

use crate::terminal_guard::{NoopSuspend, TerminalSuspend};

const MAX_LOG_LINES: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusPane {
    Matrix,
    Findings,
    Backups,
    Logs,
}

impl FocusPane {
    pub fn next(self) -> Self {
        match self {
            Self::Matrix => Self::Findings,
            Self::Findings => Self::Backups,
            Self::Backups => Self::Logs,
            Self::Logs => Self::Matrix,
        }
    }

    pub fn prev(self) -> Self {
        match self {
            Self::Matrix => Self::Logs,
            Self::Findings => Self::Matrix,
            Self::Backups => Self::Findings,
            Self::Logs => Self::Backups,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateStatus {
    Idle,
    Running { phase: PacmanPhase },
    Succeeded,
    Failed { exit_code: Option<i32> },
}

impl UpdateStatus {
    pub fn is_running(self) -> bool {
        matches!(self, Self::Running { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogKind {
    Normal,
    Phase,
    Warning,
    Error,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub kind: LogKind,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModalState {
    None,
    ConfirmBackup,
    ConfirmSafeUpdate {
        take_backup_first: bool,
    },
    ConfirmRestore {
        backup_id: String,
        sha256: String,
        entry_count: usize,
        fat32_target: bool,
        integrity_result: std::result::Result<(), String>,
    },
    ConfirmDeleteBackup {
        backup_id: String,
    },
    PtyConfirmation {
        prompt: String,
        locale: ConfirmLocale,
        default_yes: bool,
    },
    PtyAuthPassword {
        banner: Option<String>,
        prompt: String,
        password_buf: String,
    },
    Help,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EmergencyAlert {
    pub dkms_errors: Vec<DkmsFailureReport>,
    pub initramfs_errors: Vec<String>,
    pub transaction_errors: Vec<String>,
}

impl EmergencyAlert {
    pub fn is_active(&self) -> bool {
        !self.dkms_errors.is_empty()
            || !self.initramfs_errors.is_empty()
            || !self.transaction_errors.is_empty()
    }

    pub fn clear(&mut self) {
        self.dkms_errors.clear();
        self.initramfs_errors.clear();
        self.transaction_errors.clear();
    }

    pub fn banner_summary(&self) -> String {
        if let Some(dkms) = self.dkms_errors.first() {
            let mod_name = dkms.module.as_deref().unwrap_or("dkms-module");
            let kver = dkms.kernel.as_deref().unwrap_or("kernel");
            let log_hint = dkms
                .log_path
                .as_ref()
                .map(|p| format!(" (log: {})", p.display()))
                .unwrap_or_default();
            return format!(
                "CRITICAL DKMS FAILURE: {mod_name} [{kver}] build failed!{log_hint} -> Press [R] to restore /boot."
            );
        }
        if let Some(init_err) = self.initramfs_errors.first() {
            return format!(
                "CRITICAL INITRAMFS FAILURE: {init_err} -> Press [R] to restore /boot."
            );
        }
        if let Some(tx_err) = self.transaction_errors.first() {
            return format!(
                "TRANSACTION ERROR: {tx_err} -> Inspect logs or press [R] to restore /boot."
            );
        }
        String::new()
    }
}

pub struct App {
    pub config: KguardConfig,
    pub report: AuditReport,
    pub backups: Vec<BackupManifest>,
    pub focus: FocusPane,
    pub modal: ModalState,
    pub update_status: UpdateStatus,
    pub emergency_alert: EmergencyAlert,

    pub selected_module_row: usize,
    pub selected_kernel_col: usize,
    pub selected_finding: usize,
    pub selected_backup: usize,

    pub logs: VecDeque<LogEntry>,
    pub progress_line: Option<String>,
    pub log_scroll: usize,
    pub log_auto_scroll: bool,

    pub status_message: String,
    pub pty_dims: PtyDimensions,
    pub should_quit: bool,

    pty_session: Option<PtySession>,
    pub(crate) pty_rx: Option<Receiver<StreamEvent>>,

    #[doc(hidden)]
    pub last_sent_confirmation: Option<(bool, ConfirmLocale)>,
    #[doc(hidden)]
    pub password_submission_count: usize,
}

impl App {
    pub fn new(config: KguardConfig) -> libkguard::Result<Self> {
        let report = run_system_audit(&config)?;
        let backups = list_backups(&config).unwrap_or_default();

        let mut logs = VecDeque::with_capacity(128);
        logs.push_back(LogEntry {
            kind: LogKind::System,
            text: format!(
                "[kguard] Audit complete: risk {}/100 ({:?}), {} kernel(s), {} DKMS module(s).",
                report.risk.score,
                report.risk.level,
                report.kernels.kernels.len(),
                report.dkms.modules.len()
            ),
        });

        Ok(Self {
            config,
            report,
            backups,
            focus: FocusPane::Matrix,
            modal: ModalState::None,
            update_status: UpdateStatus::Idle,
            emergency_alert: EmergencyAlert::default(),
            selected_module_row: 0,
            selected_kernel_col: 0,
            selected_finding: 0,
            selected_backup: 0,
            logs,
            progress_line: None,
            log_scroll: 0,
            log_auto_scroll: true,
            status_message:
                "Ready. Press [?] for help, [b] for /boot backup, [u] for guarded update."
                    .to_string(),
            pty_dims: PtyDimensions::default(),
            should_quit: false,
            pty_session: None,
            pty_rx: None,
            last_sent_confirmation: None,
            password_submission_count: 0,
        })
    }

    pub fn refresh_state(&mut self) {
        match run_system_audit(&self.config) {
            Ok(rep) => {
                self.report = rep;
                self.status_message = format!(
                    "Audit refreshed: risk {}/100 ({:?}).",
                    self.report.risk.score, self.report.risk.level
                );
            }
            Err(err) => {
                self.status_message = format!("Audit error: {err}");
                self.push_log(LogKind::Error, format!("[kguard] Audit error: {err}"));
            }
        }

        match list_backups(&self.config) {
            Ok(list) => {
                self.backups = list;
            }
            Err(err) => {
                self.push_log(
                    LogKind::Warning,
                    format!("[kguard] Failed to read backups: {err}"),
                );
            }
        }

        self.clamp_selections();
    }

    pub fn handle_resize(&mut self, cols: u16, rows: u16) {
        let log_rows = rows.saturating_sub(14).max(6);
        let dims = PtyDimensions {
            rows: log_rows,
            cols: cols.saturating_sub(4).max(40),
        };
        self.pty_dims = dims;
        if let Some(session) = &self.pty_session {
            let _ = session.resize(dims);
        }
    }

    pub fn drain_pty_events(&mut self) {
        let mut batch = Vec::new();
        if let Some(rx) = &self.pty_rx {
            for _ in 0..128 {
                match rx.try_recv() {
                    Ok(ev) => batch.push(ev),
                    Err(_) => break,
                }
            }
        }
        for ev in batch {
            self.handle_stream_event(ev);
        }
    }

    pub fn handle_stream_event(&mut self, event: StreamEvent) {
        match event {
            StreamEvent::RawLine { clean, .. } => {
                if !clean.trim().is_empty() {
                    self.push_log(LogKind::Normal, clean);
                }
            }
            StreamEvent::ProgressUpdate { clean } => {
                self.progress_line = Some(clean);
            }
            StreamEvent::PhaseChanged(phase) => {
                if phase != PacmanPhase::Finished {
                    self.update_status = UpdateStatus::Running { phase };
                }
                self.push_log(LogKind::Phase, format!("[phase] {}", phase_label(phase)));
            }
            StreamEvent::AuthPromptWaiting { banner, prompt } => {
                self.status_message =
                    "pkexec authentication required (input is masked).".to_string();
                self.modal = ModalState::PtyAuthPassword {
                    banner,
                    prompt,
                    password_buf: String::new(),
                };
            }
            StreamEvent::ConfirmationPromptWaiting {
                prompt,
                locale,
                default_yes,
            } => {
                self.status_message = "pacman is waiting for confirmation.".to_string();
                self.modal = ModalState::PtyConfirmation {
                    prompt,
                    locale,
                    default_yes,
                };
            }
            StreamEvent::DkmsBuildStarted { module, kernel } => {
                self.push_log(
                    LogKind::Phase,
                    format!("[dkms] Building {module} for {kernel}"),
                );
            }
            StreamEvent::DkmsErrorDetected(report) => {
                let msg = format!(
                    "[DKMS ERROR] {:?} | module={:?} | kernel={:?} | {}",
                    report.kind, report.module, report.kernel, report.raw_message
                );
                self.push_log(LogKind::Error, msg);
                self.emergency_alert.dkms_errors.push(report);
                self.status_message =
                    "DKMS BUILD FAILURE DETECTED! Press [R] to restore /boot snapshot.".to_string();
            }
            StreamEvent::InitramfsErrorDetected { message } => {
                self.push_log(LogKind::Error, format!("[INITRAMFS ERROR] {message}"));
                self.emergency_alert.initramfs_errors.push(message);
                self.status_message =
                    "INITRAMFS ERROR DETECTED! Press [R] to restore /boot snapshot.".to_string();
            }
            StreamEvent::TransactionError { message } => {
                self.push_log(LogKind::Error, format!("[TRANSACTION ERROR] {message}"));
                self.emergency_alert.transaction_errors.push(message);
            }
            StreamEvent::ProcessExited {
                exit_code,
                success,
                had_dkms_error,
                had_initramfs_error,
            } => {
                self.progress_line = None;
                self.pty_rx = None;
                if let Some(session) = self.pty_session.take() {
                    let _ = session.join();
                }

                if matches!(
                    self.modal,
                    ModalState::PtyAuthPassword { .. } | ModalState::PtyConfirmation { .. }
                ) {
                    self.close_modal_securely();
                }

                if success && !had_dkms_error && !had_initramfs_error {
                    self.update_status = UpdateStatus::Succeeded;
                    self.push_log(
                        LogKind::System,
                        "[kguard] Update completed with zero DKMS or initramfs errors.".to_string(),
                    );
                    self.refresh_state();
                    self.status_message =
                        "Update succeeded and system audit refreshed.".to_string();
                } else {
                    self.update_status = UpdateStatus::Failed { exit_code };
                    self.push_log(
                        LogKind::Error,
                        format!(
                            "[kguard] Update finished with errors (exit={exit_code:?}, dkms_err={had_dkms_error}, initramfs_err={had_initramfs_error})."
                        ),
                    );
                    self.refresh_state();
                    self.status_message =
                        "WARNING: Update encountered errors! Press [R] to restore /boot."
                            .to_string();
                }
            }
        }
    }

    pub fn handle_key_event(&mut self, key: KeyEvent) {
        let mut noop = NoopSuspend;
        self.handle_key_event_with(key, &mut noop);
    }

    pub fn handle_key_event_with<S: TerminalSuspend>(&mut self, key: KeyEvent, suspender: &mut S) {
        if key.kind == KeyEventKind::Release {
            return;
        }

        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            if !matches!(self.modal, ModalState::None) {
                self.close_modal_securely();
                return;
            }
            if !self.update_status.is_running() {
                self.should_quit = true;
            } else {
                self.status_message = "Cannot exit while pacman transaction is active.".to_string();
            }
            return;
        }

        if !matches!(self.modal, ModalState::None) {
            self.handle_modal_key(key, suspender);
            return;
        }

        match key.code {
            KeyCode::Char('q') => {
                if self.update_status.is_running() {
                    self.status_message =
                        "Update in progress; wait for pacman to finish.".to_string();
                } else {
                    self.should_quit = true;
                }
            }
            KeyCode::Char('?') => {
                self.modal = ModalState::Help;
            }
            KeyCode::Tab => {
                self.focus = self.focus.next();
            }
            KeyCode::BackTab => {
                self.focus = self.focus.prev();
            }
            KeyCode::Char('r') => {
                self.refresh_state();
            }
            KeyCode::Char('b') => {
                if self.update_status.is_running() {
                    self.status_message =
                        "Cannot start a backup while an update is running.".to_string();
                } else {
                    self.modal = ModalState::ConfirmBackup;
                }
            }
            KeyCode::Char('u') => {
                if self.update_status.is_running() {
                    self.status_message = "Update is already running.".to_string();
                } else {
                    self.modal = ModalState::ConfirmSafeUpdate {
                        take_backup_first: true,
                    };
                }
            }
            KeyCode::Char('R') => {
                if self.update_status.is_running() {
                    self.status_message =
                        "Wait for the active pacman transaction to finish before restoring /boot."
                            .to_string();
                } else {
                    self.open_restore_modal();
                }
            }
            KeyCode::Char('v') => {
                self.verify_selected_backup_action();
            }
            KeyCode::Char('d') if self.focus == FocusPane::Backups => {
                if self.update_status.is_running() {
                    self.status_message =
                        "Cannot delete backups while an update is running.".to_string();
                } else {
                    self.open_delete_backup_modal();
                }
            }
            KeyCode::Char('f') if self.focus == FocusPane::Logs => {
                self.log_auto_scroll = !self.log_auto_scroll;
                self.status_message = format!(
                    "Log auto-scroll: {}.",
                    if self.log_auto_scroll { "ON" } else { "OFF" }
                );
            }
            _ => self.handle_navigation_key(key.code),
        }
    }

    fn handle_modal_key<S: TerminalSuspend>(&mut self, key: KeyEvent, suspender: &mut S) {
        match &mut self.modal {
            ModalState::None => {}
            ModalState::Help => match key.code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('?' | 'q') => {
                    self.modal = ModalState::None;
                }
                _ => {}
            },
            ModalState::ConfirmBackup => match key.code {
                KeyCode::Enter | KeyCode::Char('y' | 'Y' | 'e' | 'E') => {
                    self.modal = ModalState::None;
                    let _ = self.execute_backup(Some("manual"), suspender);
                }
                KeyCode::Esc | KeyCode::Char('n' | 'N' | 'h' | 'H') => {
                    self.modal = ModalState::None;
                    self.status_message = "Backup cancelled.".to_string();
                }
                _ => {}
            },
            ModalState::ConfirmSafeUpdate { take_backup_first } => match key.code {
                KeyCode::Char(' ') => {
                    *take_backup_first = !*take_backup_first;
                }
                KeyCode::Enter | KeyCode::Char('y' | 'Y' | 'e' | 'E') => {
                    let do_backup = *take_backup_first;
                    self.modal = ModalState::None;
                    self.start_safe_update_workflow(do_backup, suspender);
                }
                KeyCode::Esc | KeyCode::Char('n' | 'N' | 'h' | 'H') => {
                    self.modal = ModalState::None;
                    self.status_message = "Update cancelled.".to_string();
                }
                _ => {}
            },
            ModalState::ConfirmRestore {
                backup_id,
                integrity_result,
                ..
            } => match key.code {
                KeyCode::Enter | KeyCode::Char('y' | 'Y' | 'e' | 'E') => {
                    if integrity_result.is_ok() {
                        let target_id = backup_id.clone();
                        self.modal = ModalState::None;
                        self.execute_restore(&target_id, suspender);
                    } else {
                        self.status_message =
                            "Refusing to restore snapshot: SHA-256 verification failed!"
                                .to_string();
                    }
                }
                KeyCode::Esc | KeyCode::Char('n' | 'N' | 'h' | 'H') => {
                    self.modal = ModalState::None;
                    self.status_message = "Restore cancelled.".to_string();
                }
                _ => {}
            },
            ModalState::ConfirmDeleteBackup { backup_id } => match key.code {
                KeyCode::Enter | KeyCode::Char('y' | 'Y' | 'e' | 'E') => {
                    if self.update_status.is_running() {
                        self.modal = ModalState::None;
                        self.status_message =
                            "Cannot delete backups while an update is running.".to_string();
                    } else {
                        let target_id = backup_id.clone();
                        self.modal = ModalState::None;
                        self.execute_delete_backup(&target_id);
                    }
                }
                KeyCode::Esc | KeyCode::Char('n' | 'N' | 'h' | 'H') => {
                    self.modal = ModalState::None;
                    self.status_message = "Backup deletion cancelled.".to_string();
                }
                _ => {}
            },
            ModalState::PtyConfirmation {
                locale,
                default_yes,
                ..
            } => {
                let decision = match key.code {
                    KeyCode::Char('y' | 'Y' | 'e' | 'E') => Some(true),
                    KeyCode::Char('n' | 'N' | 'h' | 'H') | KeyCode::Esc => Some(false),
                    KeyCode::Enter => Some(*default_yes),
                    _ => None,
                };
                if let Some(accept) = decision {
                    let loc = *locale;
                    self.modal = ModalState::None;
                    self.submit_pty_confirmation(accept, loc);
                }
            }
            ModalState::PtyAuthPassword { password_buf, .. } => match key.code {
                KeyCode::Char(ch)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    password_buf.push(ch);
                }
                KeyCode::Backspace => {
                    password_buf.pop();
                }
                KeyCode::Enter => {
                    let mut secret = std::mem::take(password_buf);
                    self.modal = ModalState::None;
                    self.submit_pty_password(&secret);
                    secret.clear();
                }
                KeyCode::Esc => {
                    password_buf.clear();
                    self.modal = ModalState::None;
                    if let Some(session) = &self.pty_session {
                        let _ = session.send_input("\x03");
                    }
                    self.status_message = "Authentication prompt cancelled.".to_string();
                }
                _ => {}
            },
        }
    }

    fn close_modal_securely(&mut self) {
        if let ModalState::PtyAuthPassword { password_buf, .. } = &mut self.modal {
            password_buf.clear();
        }
        self.modal = ModalState::None;
    }

    fn handle_navigation_key(&mut self, code: KeyCode) {
        match self.focus {
            FocusPane::Matrix => {
                let mod_len = self.report.dkms.modules.len();
                let kern_len = self.report.kernels.kernels.len();
                match code {
                    KeyCode::Char('j') | KeyCode::Down => {
                        if mod_len > 0 {
                            self.selected_module_row =
                                (self.selected_module_row + 1).min(mod_len - 1);
                        }
                    }
                    KeyCode::Char('k') | KeyCode::Up => {
                        self.selected_module_row = self.selected_module_row.saturating_sub(1);
                    }
                    KeyCode::Char('l') | KeyCode::Right => {
                        if kern_len > 0 {
                            self.selected_kernel_col =
                                (self.selected_kernel_col + 1).min(kern_len - 1);
                        }
                    }
                    KeyCode::Char('h') | KeyCode::Left => {
                        self.selected_kernel_col = self.selected_kernel_col.saturating_sub(1);
                    }
                    _ => {}
                }
            }
            FocusPane::Findings => {
                let len = self.report.risk.findings.len();
                match code {
                    KeyCode::Char('j') | KeyCode::Down => {
                        if len > 0 {
                            self.selected_finding = (self.selected_finding + 1).min(len - 1);
                        }
                    }
                    KeyCode::Char('k') | KeyCode::Up => {
                        self.selected_finding = self.selected_finding.saturating_sub(1);
                    }
                    _ => {}
                }
            }
            FocusPane::Backups => {
                let len = self.backups.len();
                match code {
                    KeyCode::Char('j') | KeyCode::Down => {
                        if len > 0 {
                            self.selected_backup = (self.selected_backup + 1).min(len - 1);
                        }
                    }
                    KeyCode::Char('k') | KeyCode::Up => {
                        self.selected_backup = self.selected_backup.saturating_sub(1);
                    }
                    _ => {}
                }
            }
            FocusPane::Logs => match code {
                KeyCode::Char('j') | KeyCode::Down => {
                    self.log_auto_scroll = false;
                    self.log_scroll = (self.log_scroll + 1).min(self.logs.len().saturating_sub(1));
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    self.log_auto_scroll = false;
                    self.log_scroll = self.log_scroll.saturating_sub(1);
                }
                KeyCode::PageDown => {
                    self.log_auto_scroll = false;
                    self.log_scroll = (self.log_scroll + 10).min(self.logs.len().saturating_sub(1));
                }
                KeyCode::PageUp => {
                    self.log_auto_scroll = false;
                    self.log_scroll = self.log_scroll.saturating_sub(10);
                }
                _ => {}
            },
        }
    }

    fn execute_backup<S: TerminalSuspend>(
        &mut self,
        label: Option<&str>,
        suspender: &mut S,
    ) -> bool {
        self.push_log(
            LogKind::System,
            "[kguard] Archiving /boot and computing SHA-256 digest...".to_string(),
        );
        let cfg = self.config.clone();
        let res = suspender.run_privileged_sync(&cfg, || create_boot_backup(&cfg, label));
        match res {
            Ok(manifest) => {
                self.push_log(
                    LogKind::System,
                    format!(
                        "[kguard] Created /boot backup: {} (SHA-256: {}..., {} bytes)",
                        manifest.id,
                        &manifest.sha256[..12.min(manifest.sha256.len())],
                        manifest.archive_size_bytes
                    ),
                );
                self.refresh_state();
                self.status_message = format!("Created /boot backup: {}", manifest.id);
                true
            }
            Err(err) => {
                self.push_log(
                    LogKind::Error,
                    format!("[kguard] /boot backup failed: {err}"),
                );
                self.status_message = format!("Backup failed: {err}");
                false
            }
        }
    }

    fn start_safe_update_workflow<S: TerminalSuspend>(
        &mut self,
        take_backup_first: bool,
        suspender: &mut S,
    ) {
        if take_backup_first && !self.execute_backup(Some("pre-update"), suspender) {
            self.push_log(
                LogKind::Error,
                "[kguard] Aborting pacman update because pre-update /boot backup failed."
                    .to_string(),
            );
            return;
        }

        self.emergency_alert.clear();
        self.log_auto_scroll = true;

        match PtySession::spawn_pacman_update(&self.config, &[], self.pty_dims) {
            Ok((session, rx)) => {
                self.pty_session = Some(session);
                self.pty_rx = Some(rx);
                self.update_status = UpdateStatus::Running {
                    phase: PacmanPhase::Starting,
                };
                self.focus = FocusPane::Logs;
                self.push_log(
                    LogKind::System,
                    "[kguard] Started pacman -Syu inside PTY.".to_string(),
                );
                self.status_message = "Running live pacman update...".to_string();
            }
            Err(err) => {
                self.update_status = UpdateStatus::Failed { exit_code: None };
                self.push_log(
                    LogKind::Error,
                    format!("[kguard] Failed to start PTY session: {err}"),
                );
                self.status_message = format!("PTY startup error: {err}");
            }
        }
    }

    pub fn open_restore_modal(&mut self) {
        let Some(target) = self
            .backups
            .get(self.selected_backup)
            .or_else(|| self.backups.first())
            .cloned()
        else {
            self.status_message =
                "No /boot backup available to restore. Press [b] to create one.".to_string();
            self.push_log(
                LogKind::Warning,
                "[kguard] Restore requested with no available /boot snapshots.".to_string(),
            );
            return;
        };

        let integrity_result = verify_backup(&self.config, &target.id)
            .map(|_| ())
            .map_err(|e| e.to_string());

        self.modal = ModalState::ConfirmRestore {
            backup_id: target.id,
            sha256: target.sha256,
            entry_count: target.entries.len(),
            fat32_target: self.config.is_boot_fat32(),
            integrity_result,
        };
    }

    fn execute_restore<S: TerminalSuspend>(&mut self, backup_id: &str, suspender: &mut S) {
        self.push_log(
            LogKind::System,
            format!("[kguard] Restoring /boot from verified snapshot {backup_id}..."),
        );
        let cfg = self.config.clone();
        let res = suspender.run_privileged_sync(&cfg, || restore_boot_backup(&cfg, backup_id));
        match res {
            Ok(outcome) => {
                let fat_note = if outcome.fat32_mode {
                    format!(
                        " [FAT32 mode, tolerated xattr/ownership warnings: {}]",
                        outcome.tolerated_warnings.len()
                    )
                } else {
                    String::new()
                };
                self.emergency_alert.clear();
                self.push_log(
                    LogKind::System,
                    format!(
                        "[kguard] Restored /boot from snapshot {}{}",
                        outcome.manifest.id, fat_note
                    ),
                );
                self.refresh_state();
                self.status_message = format!("Restored /boot: {}{}", backup_id, fat_note);
            }
            Err(err) => {
                self.push_log(
                    LogKind::Error,
                    format!("[kguard] /boot restore failed: {err}"),
                );
                self.status_message = format!("Restore error: {err}");
            }
        }
    }

    pub fn open_delete_backup_modal(&mut self) {
        let Some(target) = self.backups.get(self.selected_backup) else {
            self.status_message = "No /boot backup selected to delete.".to_string();
            return;
        };
        self.modal = ModalState::ConfirmDeleteBackup {
            backup_id: target.id.clone(),
        };
    }

    fn execute_delete_backup(&mut self, backup_id: &str) {
        match delete_backup(&self.config, backup_id) {
            Ok(()) => {
                self.push_log(
                    LogKind::System,
                    format!("[kguard] Deleted /boot backup: {backup_id}"),
                );
                self.refresh_state();
                self.status_message = format!("Deleted /boot backup: {backup_id}");
            }
            Err(err) => {
                self.push_log(
                    LogKind::Error,
                    format!("[kguard] Failed to delete backup {backup_id}: {err}"),
                );
                self.status_message = format!("Delete error: {err}");
            }
        }
    }

    fn verify_selected_backup_action(&mut self) {
        let Some(target) = self
            .backups
            .get(self.selected_backup)
            .or_else(|| self.backups.first())
        else {
            self.status_message = "No /boot backup available to verify.".to_string();
            return;
        };
        let id = target.id.clone();
        match verify_backup(&self.config, &id) {
            Ok(m) => {
                let short_sha = &m.sha256[..12.min(m.sha256.len())];
                self.status_message = format!("SHA-256 VERIFIED: {id} ({short_sha}...)");
                self.push_log(
                    LogKind::System,
                    format!("[kguard] Verified backup integrity: {id} (SHA-256 OK)"),
                );
            }
            Err(err) => {
                self.status_message = format!("INTEGRITY ERROR ({id}): {err}");
                self.push_log(LogKind::Error, format!("[kguard] {err}"));
            }
        }
    }

    fn submit_pty_confirmation(&mut self, accept: bool, locale: ConfirmLocale) {
        self.last_sent_confirmation = Some((accept, locale));
        if let Some(session) = &self.pty_session {
            if let Err(err) = session.send_confirmation(accept, locale) {
                self.push_log(
                    LogKind::Error,
                    format!("[kguard] Failed to send confirmation to PTY: {err}"),
                );
                return;
            }
        }
        let label = match (locale, accept) {
            (ConfirmLocale::TurkishEh, true) => "Yes (E)",
            (ConfirmLocale::TurkishEh, false) => "No (h)",
            (ConfirmLocale::EnglishYn, true) => "Yes (Y)",
            (ConfirmLocale::EnglishYn, false) => "No (n)",
        };
        self.push_log(
            LogKind::System,
            format!("[kguard] Forwarded confirmation response to PTY: {label}"),
        );
        self.status_message = format!("Sent response: {label}");
    }

    fn submit_pty_password(&mut self, secret: &str) {
        self.password_submission_count += 1;
        if let Some(session) = &self.pty_session {
            if let Err(err) = session.send_password(secret) {
                self.push_log(
                    LogKind::Error,
                    format!("[kguard] Failed to send password to PTY: {err}"),
                );
                return;
            }
        }
        self.push_log(
            LogKind::System,
            "[kguard] Forwarded masked authentication response to PTY (********).".to_string(),
        );
        self.status_message = "Authentication response sent to PTY...".to_string();
    }

    pub fn push_log(&mut self, kind: LogKind, text: String) {
        if self.logs.len() >= MAX_LOG_LINES {
            self.logs.pop_front();
        }
        self.logs.push_back(LogEntry { kind, text });
        if self.log_auto_scroll {
            self.log_scroll = self.logs.len().saturating_sub(1);
        }
    }

    pub fn selected_matrix_cell_detail(&self) -> Option<String> {
        let module = self.report.dkms.modules.get(self.selected_module_row)?;
        let kernel = self.report.kernels.kernels.get(self.selected_kernel_col)?;
        let cell = self.report.dkms.cell_for(&module.id, &kernel.version)?;

        let detail = match &cell.status {
            libkguard::audit::dkms::MatrixCellStatus::Installed => format!(
                "{} @ {} -> Installed ({} submodule(s), headers: {}).",
                module.id,
                kernel.version,
                module.expected_ko_names.len(),
                kernel.expected_headers_pkg
            ),
            libkguard::audit::dkms::MatrixCellStatus::PartialInstall { missing_modules } => {
                format!(
                    "{} @ {} -> Missing submodules: {}",
                    module.id,
                    kernel.version,
                    missing_modules.join(", ")
                )
            }
            libkguard::audit::dkms::MatrixCellStatus::BuiltNotInstalled => format!(
                "{} @ {} -> Built in DKMS tree, not installed under /usr/lib/modules.",
                module.id, kernel.version
            ),
            libkguard::audit::dkms::MatrixCellStatus::PendingBuild => format!(
                "{} @ {} -> Source added, not built for this kernel yet.",
                module.id, kernel.version
            ),
            libkguard::audit::dkms::MatrixCellStatus::BlockedMissingHeaders => format!(
                "{} @ {} -> BLOCKED: `{}` is not installed!",
                module.id, kernel.version, kernel.expected_headers_pkg
            ),
            libkguard::audit::dkms::MatrixCellStatus::BuildFailed {
                log_path,
                error_excerpt,
            } => format!(
                "{} @ {} -> BUILD FAILED ({}){}",
                module.id,
                kernel.version,
                log_path.display(),
                error_excerpt
                    .as_deref()
                    .map(|e| format!(" | {e}"))
                    .unwrap_or_default()
            ),
            libkguard::audit::dkms::MatrixCellStatus::BrokenSource => format!(
                "{} -> Missing or broken source directory (/usr/src) or dkms.conf!",
                module.id
            ),
            libkguard::audit::dkms::MatrixCellStatus::SkippedGhostKernel => format!(
                "{} is an orphaned directory ({:?}); skipped by DKMS.",
                kernel.version, kernel.health
            ),
        };
        Some(detail)
    }

    fn clamp_selections(&mut self) {
        let mod_max = self.report.dkms.modules.len().saturating_sub(1);
        let kern_max = self.report.kernels.kernels.len().saturating_sub(1);
        let find_max = self.report.risk.findings.len().saturating_sub(1);
        let bak_max = self.backups.len().saturating_sub(1);

        self.selected_module_row = self.selected_module_row.min(mod_max);
        self.selected_kernel_col = self.selected_kernel_col.min(kern_max);
        self.selected_finding = self.selected_finding.min(find_max);
        self.selected_backup = self.selected_backup.min(bak_max);
    }
}

pub fn phase_label(phase: PacmanPhase) -> &'static str {
    match phase {
        PacmanPhase::Starting => "Starting",
        PacmanPhase::Authenticating => "pkexec Authentication",
        PacmanPhase::SynchronizingDatabases => "Synchronizing Databases",
        PacmanPhase::ResolvingDependencies => "Resolving Dependencies",
        PacmanPhase::InstallingPackages => "Installing Packages",
        PacmanPhase::RunningPreHooks => "Pre-Transaction Hooks",
        PacmanPhase::RunningDkmsHooks => "Building DKMS Modules",
        PacmanPhase::UpdatingInitramfs => "Updating Initramfs (mkinitcpio)",
        PacmanPhase::RunningPostHooks => "Post-Transaction Hooks",
        PacmanPhase::Finished => "Finished",
    }
}
