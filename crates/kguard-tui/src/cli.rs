//! Zero-dependency CLI argument parser for TUI mode and headless subcommands.

use std::path::PathBuf;

use anyhow::{bail, Result};
use libkguard::audit::risk::RiskLevel;
use libkguard::KguardConfig;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadlessCommand {
    Audit {
        json: bool,
        fail_on: Option<RiskLevel>,
    },
    Backup {
        json: bool,
    },
    Verify {
        backup_id: Option<String>,
        json: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    RunTui(Box<KguardConfig>),
    RunHeadless {
        config: Box<KguardConfig>,
        command: HeadlessCommand,
    },
    PrintHelp,
    PrintVersion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SubcommandKind {
    Audit,
    Backup,
    Verify,
}

pub fn parse_cli_args<I, S>(args: I) -> Result<CliAction>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    let mut mock_root: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut subcmd: Option<SubcommandKind> = None;
    let mut verify_backup_id: Option<String> = None;
    let mut json = false;
    let mut fail_on: Option<RiskLevel> = None;

    while let Some(arg_raw) = iter.next() {
        let arg = arg_raw.as_ref();
        match arg {
            "-h" | "--help" => return Ok(CliAction::PrintHelp),
            "-V" | "--version" => return Ok(CliAction::PrintVersion),
            "--json" => {
                json = true;
            }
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
            "--config" => {
                let Some(val) = iter.next() else {
                    bail!("`--config` requires a path to a TOML configuration file");
                };
                config_path = Some(PathBuf::from(val.as_ref()));
            }
            _ if arg.starts_with("--config=") => {
                let val = arg.trim_start_matches("--config=");
                if val.is_empty() {
                    bail!("`--config=` value cannot be empty");
                }
                config_path = Some(PathBuf::from(val));
            }
            "--fail-on" => {
                let Some(val) = iter.next() else {
                    bail!("`--fail-on` requires a risk level (low, medium, high, or critical)");
                };
                fail_on = Some(parse_fail_on_level(val.as_ref())?);
            }
            _ if arg.starts_with("--fail-on=") => {
                let val = arg.trim_start_matches("--fail-on=");
                fail_on = Some(parse_fail_on_level(val)?);
            }
            _ if arg.starts_with('-') => {
                bail!("unknown option `{arg}` (pass `--help` for usage)");
            }
            positional => match subcmd {
                None => {
                    subcmd = Some(match positional {
                        "audit" => SubcommandKind::Audit,
                        "backup" => SubcommandKind::Backup,
                        "verify" => SubcommandKind::Verify,
                        other => {
                            bail!(
                                "unknown subcommand `{other}` (expected `audit`, `backup`, or `verify`; pass `--help` for usage)"
                            );
                        }
                    });
                }
                Some(SubcommandKind::Verify) if verify_backup_id.is_none() => {
                    verify_backup_id = Some(positional.to_string());
                }
                Some(_) => {
                    bail!("unexpected argument `{positional}` (pass `--help` for usage)");
                }
            },
        }
    }

    if fail_on.is_some() && subcmd != Some(SubcommandKind::Audit) {
        bail!("`--fail-on` is only supported with `kguard audit`");
    }
    if json && subcmd.is_none() {
        bail!("`--json` requires a subcommand (`audit`, `backup`, or `verify`)");
    }

    let config = match (mock_root, config_path) {
        (Some(mock_dir), Some(cfg_file)) => {
            let mut cfg = KguardConfig::mock_in_tmp(mock_dir)?;
            cfg.apply_explicit_config_file(cfg_file)?;
            cfg
        }
        (Some(mock_dir), None) => KguardConfig::mock_in_tmp(mock_dir)?,
        (None, Some(cfg_file)) => {
            let mut cfg = KguardConfig::system_default();
            cfg.apply_explicit_config_file(cfg_file)?;
            cfg
        }
        (None, None) => KguardConfig::load_system_default()?,
    };

    let boxed_config = Box::new(config);

    match subcmd {
        None => Ok(CliAction::RunTui(boxed_config)),
        Some(SubcommandKind::Audit) => Ok(CliAction::RunHeadless {
            config: boxed_config,
            command: HeadlessCommand::Audit { json, fail_on },
        }),
        Some(SubcommandKind::Backup) => Ok(CliAction::RunHeadless {
            config: boxed_config,
            command: HeadlessCommand::Backup { json },
        }),
        Some(SubcommandKind::Verify) => Ok(CliAction::RunHeadless {
            config: boxed_config,
            command: HeadlessCommand::Verify {
                backup_id: verify_backup_id,
                json,
            },
        }),
    }
}

fn parse_fail_on_level(raw: &str) -> Result<RiskLevel> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "low" => Ok(RiskLevel::Low),
        "medium" | "moderate" => Ok(RiskLevel::Moderate),
        "high" => Ok(RiskLevel::High),
        "critical" => Ok(RiskLevel::Critical),
        _ => bail!(
            "invalid `--fail-on` level `{raw}` (expected `low`, `medium`, `high`, or `critical`)"
        ),
    }
}

pub fn help_text() -> &'static str {
    "\
kguard — Arch Linux kernel, DKMS, and /boot update guard

USAGE:
    kguard [GLOBAL OPTIONS]
    kguard <SUBCOMMAND> [SUBCOMMAND OPTIONS] [GLOBAL OPTIONS]

SUBCOMMANDS:
    audit [--json] [--fail-on <low|medium|high|critical>]
                         Run kernel-header and DKMS audit (headless)
    backup [--json]      Create a /boot archive snapshot with SHA-256 manifest
    verify [BACKUP_ID] [--json]
                         Verify SHA-256 integrity of BACKUP_ID (or latest backup)

GLOBAL OPTIONS:
    --config <PATH>      Load TOML configuration overrides from PATH
    --mock-root <PATH>   Run against an isolated mock directory tree under /tmp
    --json               Emit structured JSON output (headless subcommands only)
    -h, --help           Print help information
    -V, --version        Print version information

EXIT CODES:
    0                    Success (or audit risk strictly below --fail-on threshold)
    1                    Runtime, argument parse, missing backup, or integrity error
    2                    Audit risk level meets or exceeds --fail-on threshold

TUI KEYBINDINGS:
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
