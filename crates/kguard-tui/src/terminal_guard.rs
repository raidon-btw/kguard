//! Terminal raw-mode lifecycle, panic-hook cleanup, and cooked-mode suspension for TTY `pkexec`.

use std::env;
use std::ffi::OsStr;
use std::io::{self, Stdout, Write};
use std::panic;
use std::sync::Once;
use std::time::Duration;

use anyhow::{Context, Result};
use crossterm::event;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::{cursor, execute};
use libkguard::{KguardConfig, PrivilegeMode};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

static PANIC_HOOK_ONCE: Once = Once::new();

pub fn restore_terminal_state() {
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), LeaveAlternateScreen, cursor::Show);
}

pub fn install_terminal_panic_hook() {
    PANIC_HOOK_ONCE.call_once(|| {
        let previous_hook = panic::take_hook();
        panic::set_hook(Box::new(move |panic_info| {
            restore_terminal_state();
            previous_hook(panic_info);
        }));
    });
}

/// Returns `true` when neither `DISPLAY` nor `WAYLAND_DISPLAY` is set, indicating a pure TTY
/// session where `pkexec` prompts directly on `/dev/tty` via `pkttyagent`.
pub fn is_pure_tty_env(display: Option<&OsStr>, wayland_display: Option<&OsStr>) -> bool {
    let has_x11 = display.is_some_and(|v| !v.is_empty());
    let has_wayland = wayland_display.is_some_and(|v| !v.is_empty());
    !has_x11 && !has_wayland
}

pub fn is_pure_tty_session() -> bool {
    is_pure_tty_env(
        env::var_os("DISPLAY").as_deref(),
        env::var_os("WAYLAND_DISPLAY").as_deref(),
    )
}

/// Suspends raw-mode around synchronous privileged `pkexec` operations (`tar` backup/restore)
/// when running on a pure TTY without a graphical Polkit agent.
pub trait TerminalSuspend {
    fn run_privileged_sync<T, F>(&mut self, config: &KguardConfig, op: F) -> T
    where
        F: FnOnce() -> T;
}

/// Headless no-op implementation used when driving `App` in `TestBackend` tests.
pub struct NoopSuspend;

impl TerminalSuspend for NoopSuspend {
    fn run_privileged_sync<T, F>(&mut self, _config: &KguardConfig, op: F) -> T
    where
        F: FnOnce() -> T,
    {
        op()
    }
}

pub struct ManagedTerminal {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl ManagedTerminal {
    pub fn enter() -> Result<Self> {
        install_terminal_panic_hook();
        enable_raw_mode().context("failed to enable terminal raw-mode")?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen, cursor::Hide) {
            let _ = disable_raw_mode();
            return Err(err).context("failed to enter alternate terminal screen");
        }
        let backend = CrosstermBackend::new(stdout);
        match Terminal::new(backend) {
            Ok(terminal) => Ok(Self { terminal }),
            Err(err) => {
                restore_terminal_state();
                Err(err).context("failed to initialize Ratatui terminal")
            }
        }
    }

    pub fn inner_mut(&mut self) -> &mut Terminal<CrosstermBackend<Stdout>> {
        &mut self.terminal
    }

    fn suspend_to_cooked(&mut self) {
        let _ = self.terminal.show_cursor();
        restore_terminal_state();
        let _ = io::stdout().flush();
    }

    fn resume_to_raw(&mut self) {
        let _ = enable_raw_mode();
        let _ = execute!(io::stdout(), EnterAlternateScreen, cursor::Hide);
        while event::poll(Duration::ZERO).unwrap_or(false) {
            let _ = event::read();
        }
        let _ = self.terminal.clear();
    }
}

impl TerminalSuspend for ManagedTerminal {
    fn run_privileged_sync<T, F>(&mut self, config: &KguardConfig, op: F) -> T
    where
        F: FnOnce() -> T,
    {
        let suspend_needed =
            matches!(config.privilege_mode, PrivilegeMode::Pkexec) && is_pure_tty_session();
        if !suspend_needed {
            return op();
        }

        self.suspend_to_cooked();
        let out = op();
        self.resume_to_raw();
        out
    }
}

impl Drop for ManagedTerminal {
    fn drop(&mut self) {
        let _ = self.terminal.show_cursor();
        restore_terminal_state();
    }
}
