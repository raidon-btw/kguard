# kguard

[![CI](https://github.com/raidon-btw/kguard/actions/workflows/ci.yml/badge.svg)](https://github.com/raidon-btw/kguard/actions/workflows/ci.yml)

`kguard` is a terminal utility for Arch Linux systems running multiple kernels (for example `linux`, `linux-lts`, and `linux-zen`) alongside out-of-tree DKMS modules such as `nvidia-580xx-dkms`.

![kguard TUI](docs/screenshot.png)

Kernel upgrades on these setups commonly fail when a matching `*-headers` package is missing, when a new mainline kernel breaks out-of-tree module compilation (`nvidia`, `nvidia-modeset`, `nvidia-drm`, `nvidia-uvm`), or when `mkinitcpio` generates an incomplete initramfs after a failed DKMS hook. `kguard` checks kernel-header and DKMS state before updating, snapshots `/boot` with SHA-256 verification, and monitors `pacman -Syu` inside a pseudo-terminal to surface DKMS and initramfs failures as they happen.

## What It Does

- **Kernel and DKMS Audit**: Reads `/usr/lib/modules`, `/var/lib/dkms`, `/usr/src`, and `/proc/sys/kernel/osrelease` as an unprivileged user. Detects missing or dangling `build` header trees, partial submodule installs, leftover `make.log` build failures, broken `source` symlinks, unmounted boot directories, stale `db.lck` files, and running-kernel drift (reboot pending).
- **Pre-Update `/boot` (or `/efi`) Snapshots**: Archives the configured `boot_dir` to `$XDG_DATA_HOME/kguard/backups/<id>/boot.tar.zst` (`0700` directory mode) using `tar --zstd`, pre-creating user-owned `0600` archive files so SHA-256 verification works reliably even under strict root `umask 0077`. Supports automatic `max_backups` retention pruning, interactive `[d]` snapshot deletion in the TUI, and FAT32 (`vfat`) `xattrs`/ownership warning tolerance during restore.
- **PTY `pacman` Stream Monitor**: Allocates a Linux PTY via `rustix` (`linux_raw` syscalls, no `libalpm` or C FFI bindings), forwards `[Y/n]` (and Turkish-locale `[E/h]`) confirmations as well as masked pure-TTY `pkexec` password prompts (`AUTHENTICATING FOR` / `Password:`), and parses DKMS and `mkinitcpio` hook output in real time.
- **TOML Configuration (`config.toml`)**: Loads optional user or system-wide overrides (`boot_dir`, `backup_dir`, `max_backups`) from `$XDG_CONFIG_HOME/kguard/config.toml`, `~/.config/kguard/config.toml`, `/etc/kguard/config.toml`, or `--config <PATH>`.
- **Headless CLI & ALPM Hook**: Provides `kguard audit`, `kguard backup`, and `kguard verify` subcommands with `--json` output and deterministic exit codes (`0`, `1`, `2`) for shell scripts and `pacman` `PreTransaction` hooks.

## Workspace Layout

- `crates/libkguard`: Core library implementing configurable paths and path write guards (`config`, `privilege`), kernel/DKMS matrix inspection and `0-100` risk scoring (`audit`), `/boot` backup and restore (`recovery`), and PTY stream parsing (`stream`).
- `crates/kguard-tui`: `ratatui` + `crossterm` terminal interface and headless CLI runner (`kguard` binary) with raw-mode panic-hook cleanup.

## Requirements

- Arch Linux (or Arch-based system using `pacman`, `dkms`, and `mkinitcpio`)
- GNU `tar` with `zstd` support
- `polkit` (`pkexec`) for privilege escalation when running as an unprivileged user
- Interactive TUI must be started as an unprivileged user (`euid != 0`); headless CLI subcommands can run either unprivileged or directly as `root` inside ALPM hooks

## Build and Usage

```bash
cargo build --release
sudo install -Dm755 target/release/kguard /usr/local/bin/kguard

# Run against the host system (starts unprivileged; prompts via pkexec only for backup/restore/pacman)
kguard

# Preview or test against an isolated mock root inside /tmp without touching host paths
mkdir -p /tmp/kguard-sandbox
kguard --mock-root /tmp/kguard-sandbox
```

### Arch Linux Package (`makepkg`)

Build and install as a `pacman`-tracked package from source:

```bash
git clone https://github.com/raidon-btw/kguard.git
cd kguard/packaging/arch/kguard
makepkg -si
```

Or install the prebuilt `x86_64` release binary without a Rust toolchain:

```bash
git clone https://github.com/raidon-btw/kguard.git
cd kguard/packaging/arch/kguard-bin
makepkg -si
```

## Configuration

`kguard` searches for an optional TOML configuration file in the following order (unless `--config <PATH>` is passed explicitly, or `--mock-root` is used without `--config`):

1. `$XDG_CONFIG_HOME/kguard/config.toml`
2. `$HOME/.config/kguard/config.toml`
3. `/etc/kguard/config.toml`
4. Built-in defaults

Example `config.toml` (unknown keys are rejected):

```toml
# Optional: override `/boot` (for example `/efi` when ESP is mounted separately)
boot_dir = "/boot"

# Optional: override snapshot storage directory
backup_dir = "/var/cache/kguard/backups"

# Optional: keep only the N newest snapshots after each backup
max_backups = 5
```

## Headless CLI & ALPM Hook

When invoked with a subcommand, `kguard` runs non-interactively without starting the TUI:

```bash
# Run kernel-header and DKMS audit (human-readable table or JSON)
kguard audit
kguard audit --json --fail-on high

# Create a /boot snapshot (applies max_backups pruning if configured)
kguard backup
kguard backup --json

# Verify SHA-256 integrity of the latest snapshot or a specific BACKUP_ID
kguard verify
kguard verify 20261217_184800_000_cli --json
```

Exit codes:

- `0`: Operation succeeded (and for `audit`, risk level is below `--fail-on`).
- `1`: Runtime, CLI parse, missing snapshot, or SHA-256 integrity error.
- `2`: `kguard audit` risk level meets or exceeds `--fail-on <low|medium|high|critical>`.

### Optional `pacman` Pre-Transaction Hook

To create an automatic `/boot` snapshot before `pacman` installs or upgrades `linux`, `linux-*`, `dkms`, `mkinitcpio`, or `nvidia*` packages:

```bash
sudo install -Dm644 packaging/arch/hooks/90-kguard-pre-transaction.hook \
    /etc/pacman.d/hooks/90-kguard-pre-transaction.hook
```

When running inside `pacman` (`UID 0`), `kguard backup` invokes `tar` directly without `pkexec` and reads `/etc/kguard/config.toml` if present. Uncomment `AbortOnFail` in the hook file if you want `pacman` to abort when a backup fails.

## Keybindings

| Key | Action |
| :--- | :--- |
| `Tab` / `Shift+Tab` | Cycle focus across Matrix, Audit Findings, `/boot` Backups, and Live Logs |
| `j`/`k`/`h`/`l` or Arrows | Navigate rows and kernel columns in the focused pane |
| `r` | Re-run read-only system audit and reload backup manifests |
| `b` | Create a `/boot` archive snapshot and compute SHA-256 manifest |
| `u` | Run guarded update (optional pre-update `/boot` snapshot + `pkexec pacman -Syu` in PTY) |
| `R` | Verify SHA-256 digest and restore the selected `/boot` snapshot |
| `v` | Verify SHA-256 integrity of the selected `/boot` snapshot without restoring |
| `d` | Delete the selected `/boot` snapshot (when `/boot` Backups pane is focused) |
| `f` | Toggle auto-scroll in the live PTY log pane |
| `?` | Show or close keyboard shortcuts dialog |
| `q` | Quit (disabled while an active `pacman` transaction is running) |

## Testing

Tests run against temporary mock directory trees in `/tmp`:

```bash
cargo test --workspace
```

## Limitations

- **Scope of `/boot` restore**: Restoring a snapshot recovers kernel images (`vmlinuz-*`), initramfs archives, and bootloader configs inside the configured `boot_dir`, allowing an existing fallback kernel (such as `linux-lts`) or previous boot entry to boot cleanly. It does not roll back `/usr/lib/modules/<release>` or the `pacman` package database; if the upgraded kernel package itself removed old `/usr/lib/modules` files and no secondary kernel is installed, downgrading the kernel package from `/var/cache/pacman/pkg/` (`pacman -U`) is still required.
- **Standard `pacman` transactions only**: The TUI update workflow runs `pacman -Syu` rather than AUR wrappers (`paru`, `yay`). Out-of-tree AUR packages such as `nvidia-580xx-dkms` must already be installed so `pacman`'s `dkms` ALPM hooks trigger rebuilds during kernel upgrades.
- **Hook output matching**: Live PTY error detection matches diagnostic lines from `pacman`, `dkms`, Arch's `libalpm` DKMS hook, `mkinitcpio`, and `polkit`. Non-standard initramfs generators (`dracut`, `booster`) or heavily customized wrapper hooks may produce failure messages that are logged in the PTY pane without triggering the structured initramfs alert banner.

## License

Copyright (C) 2026 raidon-btw

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version (`GPL-3.0-or-later`).

See [LICENSE](LICENSE) for the full license text.
