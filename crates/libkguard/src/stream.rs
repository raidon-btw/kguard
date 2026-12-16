//! Pure-Rust PTY (`rustix::pty`) live `pacman` stream monitor, TTY `pkexec` password
//! prompt detector, `[Y/n]` / `[E/h]` confirmation handler, and DKMS build failure parser.

use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};

use regex_lite::Regex;
use rustix::pty::{grantpt, ioctl_tiocgptpeer, openpt, ptsname, unlockpt, OpenptFlags};
use rustix::termios::{tcsetwinsize, Winsize};
use serde::{Deserialize, Serialize};

use crate::config::KguardConfig;
use crate::error::{KguardError, Result};
use crate::privilege::{build_privileged_command, CommandSpec, PrivilegedOp};

/// Pseudo-terminal window dimensions in rows and columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtyDimensions {
    pub rows: u16,
    pub cols: u16,
}

impl Default for PtyDimensions {
    fn default() -> Self {
        Self {
            rows: 28,
            cols: 100,
        }
    }
}

/// Lifecycle phase of a `pacman` update transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PacmanPhase {
    Starting,
    Authenticating,
    SynchronizingDatabases,
    ResolvingDependencies,
    InstallingPackages,
    RunningPreHooks,
    RunningDkmsHooks,
    UpdatingInitramfs,
    RunningPostHooks,
    Finished,
}

/// Locale variant of an interactive `pacman` confirmation prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfirmLocale {
    /// English / C locale (`[Y/n]` or `[y/N]`).
    EnglishYn,
    /// Turkish locale (`[E/h]` or `[e/H]`).
    TurkishEh,
}

/// Classification of a detected DKMS build or installation error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DkmsFailureKind {
    /// Compiler or `make` returned a non-zero status (`Bad return status`).
    BadReturnStatus,
    /// Kernel headers were not found for the target kernel (`Missing kernel headers`).
    MissingHeaders,
    /// Module installation failed (`Unable to install module`).
    UnableToInstall,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkmsFailureReport {
    pub kind: DkmsFailureKind,
    pub module: Option<String>,
    pub kernel: Option<String>,
    pub log_path: Option<PathBuf>,
    pub raw_message: String,
}

/// Events emitted from the PTY reader thread to the UI or caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamEvent {
    /// Completed output line (`raw` retains ANSI escapes; `clean` is stripped).
    RawLine { raw: String, clean: String },
    /// In-place carriage-return (`\r`) progress update.
    ProgressUpdate { clean: String },
    /// Transaction phase changed.
    PhaseChanged(PacmanPhase),
    /// Textual `pkexec` / Polkit authentication prompt waiting on `/dev/tty`.
    AuthPromptWaiting {
        banner: Option<String>,
        prompt: String,
    },
    /// `pacman` waiting for `[Y/n]` or `[E/h]` confirmation.
    ConfirmationPromptWaiting {
        prompt: String,
        locale: ConfirmLocale,
        default_yes: bool,
    },
    /// DKMS started building a module against a kernel.
    DkmsBuildStarted { module: String, kernel: String },
    /// DKMS build or missing-header failure detected.
    DkmsErrorDetected(DkmsFailureReport),
    /// `mkinitcpio` / initramfs generation error detected (`module not found`, etc.).
    InitramfsErrorDetected { message: String },
    /// General `pacman` or `polkit` transaction failure.
    TransactionError { message: String },
    /// Child process exited.
    ProcessExited {
        exit_code: Option<i32>,
        success: bool,
        had_dkms_error: bool,
        had_initramfs_error: bool,
    },
}

/// Holds a `Bad return status` line until the immediately following `Consult .../make.log`
/// line arrives so both merge into a single [`DkmsFailureReport`].
#[derive(Debug, Clone)]
struct PendingBadReturn {
    module: Option<String>,
    kernel: Option<String>,
    raw_message: String,
}

/// Byte-stream state machine detecting newline-less TTY prompts and DKMS/`mkinitcpio` failures.
pub struct StreamParser {
    line_buf: Vec<u8>,
    saw_cr: bool,
    emitted_partial_prompt: bool,
    current_phase: PacmanPhase,
    auth_banner: Option<String>,
    active_dkms: Option<(String, String)>,
    pending_bad_return: Option<PendingBadReturn>,
    had_dkms_error: bool,
    had_initramfs_error: bool,
}

impl Default for StreamParser {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamParser {
    /// Creates a new stream parser in [`PacmanPhase::Starting`].
    pub fn new() -> Self {
        Self {
            line_buf: Vec::with_capacity(256),
            saw_cr: false,
            emitted_partial_prompt: false,
            current_phase: PacmanPhase::Starting,
            auth_banner: None,
            active_dkms: None,
            pending_bad_return: None,
            had_dkms_error: false,
            had_initramfs_error: false,
        }
    }

    pub fn had_dkms_error(&self) -> bool {
        self.had_dkms_error
    }

    pub fn had_initramfs_error(&self) -> bool {
        self.had_initramfs_error
    }

    /// Consumes a chunk of PTY master bytes and returns all detected stream events.
    pub fn feed_bytes(&mut self, chunk: &[u8]) -> Vec<StreamEvent> {
        let mut events = Vec::new();

        for &byte in chunk {
            if self.saw_cr {
                self.saw_cr = false;
                if byte == b'\n' {
                    self.flush_completed_line(&mut events);
                    continue;
                } else {
                    let raw = String::from_utf8_lossy(&self.line_buf);
                    let clean = strip_ansi(&raw).trim().to_string();
                    if !clean.is_empty() {
                        events.push(StreamEvent::ProgressUpdate { clean });
                    }
                    self.line_buf.clear();
                    self.emitted_partial_prompt = false;
                }
            }

            match byte {
                b'\r' => {
                    self.saw_cr = true;
                }
                b'\n' => {
                    self.flush_completed_line(&mut events);
                }
                _ => {
                    self.line_buf.push(byte);
                }
            }
        }

        // Detect interactive prompts (`Password: ` or `[Y/n]` / `[E/h]`) waiting without a trailing `\n`.
        if !self.line_buf.is_empty() && !self.emitted_partial_prompt {
            let raw_partial = String::from_utf8_lossy(&self.line_buf);
            let clean_partial = strip_ansi(&raw_partial);
            if let Some(prompt_ev) = self.inspect_interactive_prompt(&clean_partial) {
                if matches!(prompt_ev, StreamEvent::AuthPromptWaiting { .. }) {
                    self.transition_phase(PacmanPhase::Authenticating, &mut events);
                }
                events.push(prompt_ev);
                self.emitted_partial_prompt = true;
            }
        }

        events
    }

    /// Flushes remaining partial line buffers and pending DKMS reports on stream EOF.
    pub fn finish(&mut self) -> Vec<StreamEvent> {
        let mut events = Vec::new();
        if !self.line_buf.is_empty() {
            self.flush_completed_line(&mut events);
        }
        self.flush_pending_bad_return(&mut events);
        self.transition_phase(PacmanPhase::Finished, &mut events);
        events
    }

    fn flush_completed_line(&mut self, events: &mut Vec<StreamEvent>) {
        let raw = String::from_utf8_lossy(&self.line_buf).into_owned();
        self.line_buf.clear();
        let already_prompted = self.emitted_partial_prompt;
        self.emitted_partial_prompt = false;

        let clean = strip_ansi(&raw).trim_end().to_string();
        let trimmed = clean.trim();

        events.push(StreamEvent::RawLine {
            raw,
            clean: clean.clone(),
        });

        if trimmed.is_empty() {
            return;
        }

        if self.pending_bad_return.is_some() && !is_dkms_consult_line(trimmed) {
            self.flush_pending_bad_return(events);
        }

        self.classify_line(trimmed, already_prompted, events);
    }

    fn flush_pending_bad_return(&mut self, events: &mut Vec<StreamEvent>) {
        if let Some(pending) = self.pending_bad_return.take() {
            events.push(StreamEvent::DkmsErrorDetected(DkmsFailureReport {
                kind: DkmsFailureKind::BadReturnStatus,
                module: pending.module,
                kernel: pending.kernel,
                log_path: None,
                raw_message: pending.raw_message,
            }));
        }
    }

    fn transition_phase(&mut self, next: PacmanPhase, events: &mut Vec<StreamEvent>) {
        if self.current_phase != next {
            self.current_phase = next;
            events.push(StreamEvent::PhaseChanged(next));
        }
    }

    fn classify_line(
        &mut self,
        trimmed: &str,
        already_prompted: bool,
        events: &mut Vec<StreamEvent>,
    ) {
        let lower = trimmed.to_ascii_lowercase();

        // 1. Textual `pkexec` authentication banner (`==== AUTHENTICATING FOR ... ====`)
        if is_pkexec_auth_banner(trimmed, &lower) {
            self.transition_phase(PacmanPhase::Authenticating, events);
            match &mut self.auth_banner {
                Some(existing)
                    if existing.to_ascii_lowercase().contains("authenticating for")
                        || existing.contains("KİMLİK DOĞRULANIYOR")
                        || existing.contains("KIMLIK DOGRULANIYOR") =>
                {
                    if lower.starts_with("authenticating as:")
                        || trimmed.starts_with("Kimlik doğrulanıyor:")
                    {
                        existing.push_str(" | ");
                        existing.push_str(trimmed);
                    }
                }
                _ => {
                    self.auth_banner = Some(trimmed.to_string());
                }
            }
            return;
        }

        if !already_prompted {
            if let Some(prompt_ev) = self.inspect_interactive_prompt(trimmed) {
                if matches!(prompt_ev, StreamEvent::AuthPromptWaiting { .. }) {
                    self.transition_phase(PacmanPhase::Authenticating, events);
                }
                events.push(prompt_ev);
            }
        }

        // 2. Pacman lifecycle phases (supports English/C and tr_TR locales)
        if lower.contains("synchronizing package databases")
            || trimmed.contains("Paket veritabanları senkronize ediliyor")
        {
            self.transition_phase(PacmanPhase::SynchronizingDatabases, events);
        } else if lower.starts_with("resolving dependencies")
            || trimmed.starts_with("bağımlılıklar çözülüyor")
        {
            self.transition_phase(PacmanPhase::ResolvingDependencies, events);
        } else if lower.contains("processing package changes")
            || trimmed.contains("Paket değişiklikleri işleniyor")
        {
            self.transition_phase(PacmanPhase::InstallingPackages, events);
        } else if lower.contains("running pre-transaction hooks")
            || trimmed.contains("İşlem öncesi kancalar çalıştırılıyor")
        {
            self.transition_phase(PacmanPhase::RunningPreHooks, events);
        } else if lower.contains("running post-transaction hooks")
            || trimmed.contains("İşlem sonrası kancalar çalıştırılıyor")
        {
            self.transition_phase(PacmanPhase::RunningPostHooks, events);
        } else if lower.contains("install dkms modules") || lower.contains("remove dkms modules") {
            self.transition_phase(PacmanPhase::RunningDkmsHooks, events);
        } else if lower.contains("updating linux initcpios")
            || lower.starts_with("==> building image from preset:")
        {
            self.transition_phase(PacmanPhase::UpdatingInitramfs, events);
        }

        // 3. DKMS build invocation (`==> dkms install --no-depmod nvidia/580.105.02 -k 6.13.0-arch1-1`)
        if let Some((module, kernel)) = parse_dkms_install_start(trimmed) {
            self.transition_phase(PacmanPhase::RunningDkmsHooks, events);
            self.active_dkms = Some((module.clone(), kernel.clone()));
            events.push(StreamEvent::DkmsBuildStarted { module, kernel });
            return;
        }

        // 4. DKMS `Bad return status` + `Consult .../make.log` pair
        if let Some(kernel) = parse_dkms_bad_return_kernel(trimmed) {
            self.had_dkms_error = true;
            let module = self.active_dkms.as_ref().map(|(m, _)| m.clone());
            self.pending_bad_return = Some(PendingBadReturn {
                module,
                kernel: Some(kernel),
                raw_message: trimmed.to_string(),
            });
            return;
        }

        if let Some(log_path) = parse_dkms_consult_log_path(trimmed) {
            self.had_dkms_error = true;
            let inferred_mod = infer_module_id_from_log_path(&log_path);
            if let Some(pending) = self.pending_bad_return.take() {
                events.push(StreamEvent::DkmsErrorDetected(DkmsFailureReport {
                    kind: DkmsFailureKind::BadReturnStatus,
                    module: pending.module.or(inferred_mod),
                    kernel: pending
                        .kernel
                        .or_else(|| self.active_dkms.as_ref().map(|(_, k)| k.clone())),
                    log_path: Some(log_path),
                    raw_message: format!("{} | {}", pending.raw_message, trimmed),
                }));
            } else {
                events.push(StreamEvent::DkmsErrorDetected(DkmsFailureReport {
                    kind: DkmsFailureKind::BadReturnStatus,
                    module: inferred_mod
                        .or_else(|| self.active_dkms.as_ref().map(|(m, _)| m.clone())),
                    kernel: self.active_dkms.as_ref().map(|(_, k)| k.clone()),
                    log_path: Some(log_path),
                    raw_message: trimmed.to_string(),
                }));
            }
            return;
        }

        // 5. Missing kernel headers (upstream `dkms` and Arch `libalpm/scripts/dkms` hook formats)
        if let Some((mod_opt, kver_opt)) = parse_dkms_missing_headers(trimmed) {
            self.had_dkms_error = true;
            events.push(StreamEvent::DkmsErrorDetected(DkmsFailureReport {
                kind: DkmsFailureKind::MissingHeaders,
                module: mod_opt.or_else(|| self.active_dkms.as_ref().map(|(m, _)| m.clone())),
                kernel: kver_opt.or_else(|| self.active_dkms.as_ref().map(|(_, k)| k.clone())),
                log_path: None,
                raw_message: trimmed.to_string(),
            }));
            return;
        }

        // 6. Other DKMS installation errors
        if lower.contains("unable to install module ") && !lower.contains("missing kernel headers")
        {
            self.had_dkms_error = true;
            let (mod_opt, kver_opt) = parse_alpm_unable_to_install(trimmed);
            events.push(StreamEvent::DkmsErrorDetected(DkmsFailureReport {
                kind: DkmsFailureKind::UnableToInstall,
                module: mod_opt.or_else(|| self.active_dkms.as_ref().map(|(m, _)| m.clone())),
                kernel: kver_opt.or_else(|| self.active_dkms.as_ref().map(|(_, k)| k.clone())),
                log_path: None,
                raw_message: trimmed.to_string(),
            }));
            return;
        }

        // 7. `mkinitcpio` / initramfs build errors
        if lower.starts_with("==> error: module not found:")
            || lower.starts_with("==> error: file not found:")
            || lower
                .contains("errors were encountered during the build. the image may not be complete")
            || (self.current_phase == PacmanPhase::UpdatingInitramfs
                && lower.starts_with("==> error:"))
        {
            self.had_initramfs_error = true;
            events.push(StreamEvent::InitramfsErrorDetected {
                message: trimmed.to_string(),
            });
            return;
        }

        // 8. Pacman or Polkit/pkexec transaction failures
        if lower.starts_with("error: failed to commit transaction")
            || lower.starts_with("error: unable to lock database")
            || lower.starts_with("error: target not found:")
            || lower.contains("error executing command as another user: not authorized")
            || lower.contains("authentication failure")
            || trimmed.starts_with("hata: işlem gerçekleştirilemedi")
            || trimmed.starts_with("hata: veritabanı kilitlenemedi")
            || trimmed.contains("Kimlik doğrulama başarısız")
        {
            events.push(StreamEvent::TransactionError {
                message: trimmed.to_string(),
            });
        }
    }

    fn inspect_interactive_prompt(&self, clean_text: &str) -> Option<StreamEvent> {
        let trimmed = clean_text.trim();
        if trimmed.is_empty() {
            return None;
        }
        let lower = trimmed.to_ascii_lowercase();

        if lower == "password:"
            || lower == "parola:"
            || lower.ends_with(" password:")
            || lower.ends_with("\npassword:")
            || lower.ends_with(" parola:")
            || (self.current_phase == PacmanPhase::Authenticating
                && (lower.ends_with("password:")
                    || lower.ends_with("parola:")
                    || lower.ends_with("passphrase:")))
        {
            return Some(StreamEvent::AuthPromptWaiting {
                banner: self.auth_banner.clone(),
                prompt: trimmed.to_string(),
            });
        }

        // Pacman confirmation markers (`[Y/n]`, `[y/N]` and Turkish `[E/h]`, `[e/H]`)
        if clean_text.contains("[Y/n]") {
            return Some(StreamEvent::ConfirmationPromptWaiting {
                prompt: trimmed.to_string(),
                locale: ConfirmLocale::EnglishYn,
                default_yes: true,
            });
        }
        if clean_text.contains("[y/N]") {
            return Some(StreamEvent::ConfirmationPromptWaiting {
                prompt: trimmed.to_string(),
                locale: ConfirmLocale::EnglishYn,
                default_yes: false,
            });
        }
        if clean_text.contains("[E/h]") {
            return Some(StreamEvent::ConfirmationPromptWaiting {
                prompt: trimmed.to_string(),
                locale: ConfirmLocale::TurkishEh,
                default_yes: true,
            });
        }
        if clean_text.contains("[e/H]") {
            return Some(StreamEvent::ConfirmationPromptWaiting {
                prompt: trimmed.to_string(),
                locale: ConfirmLocale::TurkishEh,
                default_yes: false,
            });
        }

        None
    }
}

/// Active PTY session handle supporting stdin forwarding, window resizing, and clean thread join.
pub struct PtySession {
    master_writer: Arc<Mutex<File>>,
    reader_thread: Option<JoinHandle<()>>,
}

impl PtySession {
    /// Spawns `pacman` inside a real PTY using `config`'s privilege mode (`Pkexec` or `DirectMock`).
    ///
    /// Defaults to `["-Syu"]` when `pacman_args` is empty.
    pub fn spawn_pacman_update(
        config: &KguardConfig,
        pacman_args: &[OsString],
        dims: PtyDimensions,
    ) -> Result<(Self, Receiver<StreamEvent>)> {
        let default_args = [OsString::from("-Syu")];
        let effective_args = if pacman_args.is_empty() {
            &default_args[..]
        } else {
            pacman_args
        };

        let spec = build_privileged_command(
            config,
            PrivilegedOp::PacmanTransaction,
            &config.pacman_bin,
            effective_args,
        )?;
        Self::spawn_command_in_pty(&spec, dims)
    }

    /// Spawns `spec` attached to a pure-Rust (`rustix::pty`) pseudo-terminal pair.
    pub fn spawn_command_in_pty(
        spec: &CommandSpec,
        dims: PtyDimensions,
    ) -> Result<(Self, Receiver<StreamEvent>)> {
        let (master_fd, slave_fd) = allocate_pty_pair(dims)?;

        let slave_in = slave_fd
            .try_clone()
            .map_err(|e| KguardError::PtyError(format!("failed to clone PTY slave stdin: {e}")))?;
        let slave_out = slave_fd
            .try_clone()
            .map_err(|e| KguardError::PtyError(format!("failed to clone PTY slave stdout: {e}")))?;
        let slave_err = slave_fd;

        let mut cmd = spec.to_std_command();
        cmd.stdin(Stdio::from(slave_in))
            .stdout(Stdio::from(slave_out))
            .stderr(Stdio::from(slave_err));

        if std::env::var_os("TERM").is_none() {
            cmd.env("TERM", "xterm-256color");
        }

        // Make the child a new session leader (`setsid`) and attach the slave PTY as `/dev/tty`
        // (`TIOCSCTTY`) so `pkexec`'s textual Polkit agent can prompt on pure TTY sessions.
        unsafe {
            cmd.pre_exec(|| {
                rustix::process::setsid()
                    .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
                rustix::process::ioctl_tiocsctty(rustix::stdio::stdin())
                    .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error()))?;
                Ok(())
            });
        }

        let mut child = cmd.spawn().map_err(|e| {
            KguardError::io(
                format!("failed to spawn PTY child {}", spec.program.display()),
                e,
            )
        })?;

        let reader_fd = master_fd
            .try_clone()
            .map_err(|e| KguardError::PtyError(format!("failed to clone PTY master: {e}")))?;
        let reader_file = File::from(reader_fd);
        let master_writer = Arc::new(Mutex::new(File::from(master_fd)));

        let (tx, rx) = mpsc::channel::<StreamEvent>();

        let handle = thread::Builder::new()
            .name("kguard-pty-reader".to_string())
            .spawn(move || {
                run_pty_reader_loop(reader_file, &mut child, tx);
            })
            .map_err(|e| KguardError::io("failed to spawn PTY reader thread", e))?;

        Ok((
            Self {
                master_writer,
                reader_thread: Some(handle),
            },
            rx,
        ))
    }

    /// Writes raw text to the PTY master file descriptor.
    pub fn send_input(&self, input: &str) -> Result<()> {
        let mut guard = self
            .master_writer
            .lock()
            .map_err(|_| KguardError::PtyError("PTY writer mutex poisoned".to_string()))?;
        guard
            .write_all(input.as_bytes())
            .and_then(|()| guard.flush())
            .map_err(|e| KguardError::io("failed to write PTY input", e))
    }

    /// Sends a password response to a TTY `pkexec` prompt without logging the secret.
    pub fn send_password(&self, password: &str) -> Result<()> {
        let mut guard = self
            .master_writer
            .lock()
            .map_err(|_| KguardError::PtyError("PTY writer mutex poisoned".to_string()))?;
        guard
            .write_all(password.as_bytes())
            .and_then(|()| {
                if !password.ends_with('\n') {
                    guard.write_all(b"\n")
                } else {
                    Ok(())
                }
            })
            .and_then(|()| guard.flush())
            .map_err(|e| KguardError::io("failed to write password to PTY", e))
    }

    /// Sends a locale-matched confirmation (`Y`/`n` or `E`/`h`) to `pacman`.
    pub fn send_confirmation(&self, accept: bool, locale: ConfirmLocale) -> Result<()> {
        let reply = match (locale, accept) {
            (ConfirmLocale::EnglishYn, true) => "Y\n",
            (ConfirmLocale::EnglishYn, false) => "n\n",
            (ConfirmLocale::TurkishEh, true) => "E\n",
            (ConfirmLocale::TurkishEh, false) => "h\n",
        };
        self.send_input(reply)
    }

    /// Updates the PTY window size (`TIOCSWINSZ`).
    pub fn resize(&self, dims: PtyDimensions) -> Result<()> {
        let guard = self
            .master_writer
            .lock()
            .map_err(|_| KguardError::PtyError("PTY writer mutex poisoned".to_string()))?;
        let ws = to_winsize(dims);
        tcsetwinsize(&*guard, ws)
            .map_err(|e| KguardError::PtyError(format!("failed to update PTY window size: {e}")))
    }

    /// Waits for the background PTY reader thread to exit.
    pub fn join(mut self) -> Result<()> {
        if let Some(handle) = self.reader_thread.take() {
            handle
                .join()
                .map_err(|_| KguardError::PtyError("PTY reader thread panicked".to_string()))?;
        }
        Ok(())
    }
}

fn allocate_pty_pair(dims: PtyDimensions) -> Result<(OwnedFd, OwnedFd)> {
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let master = openpt(flags)
        .map_err(|e| KguardError::PtyError(format!("failed to open /dev/ptmx: {e}")))?;

    grantpt(&master).map_err(|e| KguardError::PtyError(format!("grantpt failed: {e}")))?;
    unlockpt(&master).map_err(|e| KguardError::PtyError(format!("unlockpt failed: {e}")))?;

    let _ = tcsetwinsize(&master, to_winsize(dims));

    let slave = match ioctl_tiocgptpeer(&master, flags) {
        Ok(fd) => fd,
        Err(_) => {
            let pts_cstr = ptsname(&master, Vec::new())
                .map_err(|e| KguardError::PtyError(format!("ptsname failed: {e}")))?;
            let pts_path = Path::new(OsStr::from_bytes(pts_cstr.as_bytes()));
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(pts_path)
                .map_err(|e| {
                    KguardError::io(
                        format!("failed to open PTY slave {}", pts_path.display()),
                        e,
                    )
                })?;
            OwnedFd::from(file)
        }
    };

    Ok((master, slave))
}

fn to_winsize(dims: PtyDimensions) -> Winsize {
    Winsize {
        ws_row: dims.rows.max(1),
        ws_col: dims.cols.max(1),
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

/// Reads PTY master chunks until EOF (`0` or Linux PTY `EIO` errno 5 when all slave descriptors close).
fn run_pty_reader_loop(mut reader: File, child: &mut std::process::Child, tx: Sender<StreamEvent>) {
    let mut parser = StreamParser::new();
    let mut buf = [0u8; 4096];

    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                for ev in parser.feed_bytes(&buf[..n]) {
                    if tx.send(ev).is_err() {
                        break;
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) if err.raw_os_error() == Some(rustix::io::Errno::IO.raw_os_error()) => break,
            Err(_) => break,
        }
    }

    for ev in parser.finish() {
        let _ = tx.send(ev);
    }

    let (exit_code, success) = match child.wait() {
        Ok(status) => (status.code(), status.success()),
        Err(_) => (None, false),
    };

    let _ = tx.send(StreamEvent::ProcessExited {
        exit_code,
        success,
        had_dkms_error: parser.had_dkms_error(),
        had_initramfs_error: parser.had_initramfs_error(),
    });
}

/// Strips ANSI CSI/OSC escape sequences and terminal bells.
pub fn strip_ansi(input: &str) -> String {
    static ANSI_RE: OnceLock<Regex> = OnceLock::new();
    let re = ANSI_RE.get_or_init(|| {
        Regex::new(r"\x1b(?:\[[0-9;?]*[A-Za-z]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[()][A-Z0-9]|[>=])")
            .expect("valid ANSI regex pattern")
    });
    re.replace_all(input, "").replace('\x07', "")
}

fn is_pkexec_auth_banner(trimmed: &str, lower: &str) -> bool {
    lower.contains("authenticating for ")
        || lower.starts_with("authenticating as:")
        || lower.starts_with("authentication is needed to run")
        || trimmed.contains("İÇİN KİMLİK DOĞRULANIYOR")
        || trimmed.contains("ICIN KIMLIK DOGRULANIYOR")
        || trimmed.starts_with("Kimlik doğrulanıyor:")
        || trimmed.contains("çalıştırmak için kimlik doğrulaması gerekiyor")
}

fn parse_dkms_install_start(line: &str) -> Option<(String, String)> {
    let rest = line.strip_prefix("==> dkms install ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();

    let mut module = None;
    let mut kernel = None;
    let mut idx = 0;

    while idx < tokens.len() {
        let tok = tokens[idx];
        if tok == "-k" {
            if let Some(&kver) = tokens.get(idx + 1) {
                kernel = Some(kver.trim_matches('\'').to_string());
            }
            idx += 2;
            continue;
        }
        if !tok.starts_with('-') && tok.contains('/') && module.is_none() {
            module = Some(tok.trim_matches('\'').to_string());
        }
        idx += 1;
    }

    Some((module?, kernel?))
}

fn parse_dkms_bad_return_kernel(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let pos = lower.find("bad return status for module build on kernel:")?;
    let after = &line[pos + "bad return status for module build on kernel:".len()..];
    let kver = after.split_whitespace().next()?.trim();
    (!kver.is_empty()).then(|| kver.to_string())
}

fn is_dkms_consult_line(line: &str) -> bool {
    parse_dkms_consult_log_path(line).is_some()
}

fn parse_dkms_consult_log_path(line: &str) -> Option<PathBuf> {
    let rest = line.strip_prefix("Consult ")?;
    let path_str = rest
        .split_once(" for more information")
        .map(|(p, _)| p.trim())
        .unwrap_or_else(|| rest.split_whitespace().next().unwrap_or("").trim());
    if path_str.ends_with("make.log") {
        Some(PathBuf::from(path_str))
    } else {
        None
    }
}

fn infer_module_id_from_log_path(path: &Path) -> Option<String> {
    let build_dir = path.parent()?;
    let ver_dir = build_dir.parent()?;
    let mod_dir = ver_dir.parent()?;
    let ver = ver_dir.file_name()?.to_str()?;
    let name = mod_dir.file_name()?.to_str()?;
    if name == "dkms" {
        return None;
    }
    Some(format!("{name}/{ver}"))
}

fn parse_dkms_missing_headers(line: &str) -> Option<(Option<String>, Option<String>)> {
    let lower = line.to_ascii_lowercase();

    if let Some(pos) = lower.find("your kernel headers for kernel ") {
        let after = &line[pos + "your kernel headers for kernel ".len()..];
        let kver = after.split_whitespace().next().map(str::to_owned);
        return Some((None, kver));
    }

    if lower.contains("missing kernel headers") || lower.contains("missing kernel modules tree") {
        let (mod_opt, kver_opt) = parse_alpm_unable_to_install(line);
        return Some((mod_opt, kver_opt));
    }

    None
}

fn parse_alpm_unable_to_install(line: &str) -> (Option<String>, Option<String>) {
    let lower = line.to_ascii_lowercase();
    let Some(pos) = lower.find("unable to install module ") else {
        return (None, None);
    };
    let after = &line[pos + "unable to install module ".len()..];
    if let Some((mod_part, rest)) = after.split_once(" for kernel ") {
        let module = mod_part.trim();
        let kernel = rest.split([':', ' ']).next().unwrap_or("").trim();
        let mod_opt = (!module.is_empty()).then(|| module.to_string());
        let kver_opt = (!kernel.is_empty()).then(|| kernel.to_string());
        (mod_opt, kver_opt)
    } else {
        (None, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_parser_handles_fragmented_password_and_turkish_polkit_prompts() {
        let mut parser = StreamParser::new();

        // First chunk: localized Polkit banner plus partial prompt "Paro"
        let ev1 = parser.feed_bytes(
            "==== org.freedesktop.policykit.exec İÇİN KİMLİK DOĞRULANIYOR ====\r\n\
             Kimlik doğrulanıyor: Arch User (user)\r\n\
             Paro"
                .as_bytes(),
        );
        assert!(ev1.contains(&StreamEvent::PhaseChanged(PacmanPhase::Authenticating)));
        assert!(!ev1
            .iter()
            .any(|e| matches!(e, StreamEvent::AuthPromptWaiting { .. })));

        // Second chunk completes "Parola: " without a trailing newline
        let ev2 = parser.feed_bytes(b"la: ");
        let auth_ev = ev2
            .iter()
            .find_map(|e| match e {
                StreamEvent::AuthPromptWaiting { banner, prompt } => Some((banner, prompt)),
                _ => None,
            })
            .expect("expected fragmented Parola: prompt to be detected");

        assert_eq!(auth_ev.1, "Parola:");
        assert!(auth_ev
            .0
            .as_deref()
            .unwrap_or("")
            .contains("İÇİN KİMLİK DOĞRULANIYOR"));
    }

    #[test]
    fn stream_parser_detects_polkit_not_authorized_and_pacman_lock_errors() {
        let mut parser = StreamParser::new();
        let events = parser.feed_bytes(
            b"Error executing command as another user: Not authorized\r\n\
              error: unable to lock database\r\n",
        );

        let tx_errors: Vec<&str> = events
            .iter()
            .filter_map(|e| match e {
                StreamEvent::TransactionError { message } => Some(message.as_str()),
                _ => None,
            })
            .collect();

        assert_eq!(tx_errors.len(), 2);
    }
}
