//! Command-line argument parser (`--mock-root <PATH>`, `--help`, `--version`).

use std::path::PathBuf;

use anyhow::{bail, Result};
use libkguard::KguardConfig;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    RunTui(Box<KguardConfig>),
    PrintHelp,
    PrintVersion,
}

pub fn parse_cli_args<I, S>(args: I) -> Result<CliAction>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    let mut mock_root: Option<PathBuf> = None;

    while let Some(arg_raw) = iter.next() {
        let arg = arg_raw.as_ref();
        match arg {
            "-h" | "--help" => return Ok(CliAction::PrintHelp),
            "-V" | "--version" => return Ok(CliAction::PrintVersion),
            "--mock-root" => {
                let Some(val) = iter.next() else {
                    bail!("`--mock-root` requires a directory path under /tmp");
                };
                mock_root = Some(PathBuf::from(val.as_ref()));
            }
            _ if arg.starts_with("--mock-root=") => {
                let val = arg.trim_start_matches("--mock-root=");
                if val.is_empty() {
                    bail!("`--mock-root=` value cannot be empty");
                }
                mock_root = Some(PathBuf::from(val));
            }
            other => {
                bail!("unknown option `{other}` (pass `--help` for usage)");
            }
        }
    }

    let config = match mock_root {
        Some(path) => KguardConfig::mock_in_tmp(path)?,
        None => KguardConfig::load_system_default()?,
    };

    Ok(CliAction::RunTui(Box::new(config)))
}

pub fn help_text() -> &'static str {
    "\
kguard — Arch Linux kernel, DKMS, and /boot update guard

USAGE:
    kguard [OPTIONS]

OPTIONS:
    --mock-root <PATH>   Run against an isolated mock directory tree under /tmp
    -h, --help           Print help information
    -V, --version        Print version information

KEYBINDINGS:
    Tab / Shift+Tab      Cycle focus across panes (Matrix -> Findings -> Backups -> Logs)
    j/k/h/l or Arrows    Navigate rows and columns in the active pane
    r                    Refresh system audit and backup inventory
    b                    Create a /boot archive snapshot with SHA-256 manifest
    u                    Start guarded update (optional /boot backup + PTY pacman -Syu)
    R                    Restore selected /boot snapshot after SHA-256 verification
    v                    Verify SHA-256 integrity of the selected /boot snapshot
    d                    Delete selected /boot snapshot (in Backups pane)
    ?                    Toggle keybindings help dialog
    q                    Quit application
"
}
