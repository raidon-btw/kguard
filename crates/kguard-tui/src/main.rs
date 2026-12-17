//! `kguard` — Arch Linux kernel, DKMS, and `/boot` update guard (CLI & TUI entrypoint).

use std::env;
use std::process::ExitCode;

use anyhow::Result;
use kguard_tui::app::App;
use kguard_tui::cli::{help_text, parse_cli_args, CliAction};
use kguard_tui::event::run_event_loop;
use kguard_tui::headless::execute_headless;
use kguard_tui::terminal_guard::{install_terminal_panic_hook, ManagedTerminal};
use libkguard::privilege::ensure_unprivileged_user;

fn main() -> ExitCode {
    install_terminal_panic_hook();

    match try_main() {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("kguard error: {err:#}");
            ExitCode::from(1)
        }
    }
}

fn try_main() -> Result<u8> {
    match parse_cli_args(env::args().skip(1))? {
        CliAction::PrintHelp => {
            print!("{}", help_text());
            Ok(0)
        }
        CliAction::PrintVersion => {
            println!("kguard {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        CliAction::RunHeadless { config, command } => execute_headless(&config, command),
        CliAction::RunTui(config) => {
            let config = *config;
            // Interactive TUI requires an unprivileged user session; privileged steps invoke pkexec.
            ensure_unprivileged_user()?;

            let mut app = App::new(config)?;
            let mut terminal = ManagedTerminal::enter()?;
            run_event_loop(&mut terminal, &mut app)?;
            Ok(0)
        }
    }
}
