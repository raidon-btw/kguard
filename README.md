# kguard

[![CI](https://github.com/raidon-btw/kguard/actions/workflows/ci.yml/badge.svg)](https://github.com/raidon-btw/kguard/actions/workflows/ci.yml)

`kguard` is a terminal utility for Arch Linux systems running multiple kernels (for example `linux`, `linux-lts`, and `linux-zen`) alongside out-of-tree DKMS modules such as `nvidia-580xx-dkms`.

![kguard TUI](docs/screenshot.png)

Kernel upgrades on these setups commonly fail when a matching `*-headers` package is missing, when a new mainline kernel breaks out-of-tree module compilation (`nvidia`, `nvidia-modeset`, `nvidia-drm`, `nvidia-uvm`), or when `mkinitcpio` generates an incomplete initramfs after a failed DKMS hook. `kguard` checks kernel-header and DKMS state before updating, snapshots `/boot` with SHA-256 verification, and monitors `pacman -Syu` inside a pseudo-terminal to surface DKMS and initramfs failures as they happen.

## What It Does

- **Kernel and DKMS Audit**: Reads `/usr/lib/modules`, `/var/lib/dkms`, `/usr/src`, and `/proc/sys/kernel/osrelease` as an unprivileged user. Detects missing or dangling `build` header trees, partial submodule installs, leftover `make.log` build failures, broken `source` symlinks, unmounted `/boot` directories, stale `db.lck` files, and running-kernel drift (reboot pending).
- **Pre-Update `/boot` Snapshots**: Archives `/boot` to `$XDG_DATA_HOME/kguard/backups/<id>/boot.tar.zst` (`0700` directory mode) using `pkexec tar --zstd`, records a `manifest.json` with a pure-Rust SHA-256 digest, and verifies the digest before any restore. Tolerates non-fatal `xattrs` and ownership warnings when restoring onto FAT32 (`vfat`) EFI System Partitions while preserving `0600` initramfs permissions on POSIX filesystems.
- **PTY `pacman` Stream Monitor**: Allocates a Linux PTY via `rustix` (`linux_raw` syscalls, no `libalpm` or C FFI bindings), forwards `[Y/n]` (and Turkish-locale `[E/h]`) confirmations as well as masked pure-TTY `pkexec` password prompts (`AUTHENTICATING FOR` / `Password:`), and parses DKMS and `mkinitcpio` hook output in real time.

## Workspace Layout

- `crates/libkguard`: Core library implementing configurable paths and path write guards (`config`, `privilege`), kernel/DKMS matrix inspection and `0-100` risk scoring (`audit`), `/boot` backup and restore (`recovery`), and PTY stream parsing (`stream`).
- `crates/kguard-tui`: `ratatui` + `crossterm` terminal interface (`kguard` binary) with raw-mode panic-hook cleanup.

## Requirements

- Arch Linux (or Arch-based system using `pacman`, `dkms`, and `mkinitcpio`)
- GNU `tar` with `zstd` support
- `polkit` (`pkexec`) for privilege escalation during `/boot` backup/restore and `pacman` execution
- Must be launched as a normal unprivileged user (`euid != 0`)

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
| `f` | Toggle auto-scroll in the live PTY log pane |
| `?` | Show or close keyboard shortcuts dialog |
| `q` | Quit (disabled while an active `pacman` transaction is running) |

## Testing

Tests run against temporary mock directory trees in `/tmp`:

```bash
cargo test --workspace
```

## Limitations

- **Scope of `/boot` restore**: Restoring a `/boot` snapshot recovers kernel images (`vmlinuz-*`), initramfs archives, and bootloader configs inside `/boot`, allowing an existing fallback kernel (such as `linux-lts`) or previous boot entry to boot cleanly. It does not roll back `/usr/lib/modules/<release>` or the `pacman` package database; if the upgraded kernel package itself removed old `/usr/lib/modules` files and no secondary kernel is installed, downgrading the kernel package from `/var/cache/pacman/pkg/` (`pacman -U`) is still required.
- **Separate `/efi` mounts**: Only the configured `boot_dir` (default `/boot`) is archived. Setups that mount the EFI System Partition at `/efi` and place Unified Kernel Images (UKIs) outside `/boot` are not covered by the default `/boot` snapshot path.
- **Standard `pacman` transactions only**: `kguard` runs `pacman -Syu` rather than AUR wrappers (`paru`, `yay`). Out-of-tree AUR packages such as `nvidia-580xx-dkms` must already be installed so `pacman`'s `dkms` ALPM hooks trigger rebuilds during kernel upgrades.
- **Hook output matching**: Live error detection matches diagnostic lines from `pacman`, `dkms`, Arch's `libalpm` DKMS hook, `mkinitcpio`, and `polkit`. Non-standard initramfs generators (`dracut`, `booster`) or heavily customized wrapper hooks may produce failure messages that are logged in the PTY pane without triggering the structured initramfs alert banner.
- **Backup file ownership under strict root umask**: Snapshots are written by `pkexec tar` into `$XDG_DATA_HOME/kguard/backups/<id>/` (`0700`). If the root account is configured with `umask 0077`, the resulting archive may not be readable by the unprivileged TUI process during SHA-256 calculation.

## License

Copyright (C) 2026 raidon-btw

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version (`GPL-3.0-or-later`).

See [LICENSE](LICENSE) for the full license text.
