//! `kguard` — Arch Linux kernel, DKMS, and `/boot` update guard (TUI entrypoint).

use std::env;
use std::process::ExitCode;

use anyhow::Result;
use kguard_tui::app::App;
use kguard_tui::cli::{help_text, parse_cli_args, CliAction};
use kguard_tui::event::run_event_loop;
use kguard_tui::terminal_guard::{install_terminal_panic_hook, ManagedTerminal};
use libkguard::privilege::ensure_unprivileged_user;

fn main() -> ExitCode {
    install_terminal_panic_hook();

    match try_main() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("kguard error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn try_main() -> Result<()> {
    match parse_cli_args(env::args().skip(1))? {
        CliAction::PrintHelp => {
            print!("{}", help_text());
            Ok(())
        }
        CliAction::PrintVersion => {
            println!("kguard {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        CliAction::RunTui(config) => {
            let config = *config;
            // Require an unprivileged session; privileged steps invoke pkexec only when needed.
            ensure_unprivileged_user()?;

            let mut app = App::new(config)?;
            let mut terminal = ManagedTerminal::enter()?;
            run_event_loop(&mut terminal, &mut app)
        }
    }
}
