//! Right-side panes (Audit Findings & `/boot` Backups) and interactive modal dialogs:
//! - Pure-TTY `pkexec` masked password input (`********`)
//! - `pacman` `[Y/n]` and `[E/h]` confirmation dialog
//! - `[R]` SHA-256 verified `/boot` restore dialog
//! - `[b]` Backup, `[u]` Guarded update, and `[?]` Help dialogs.

use libkguard::audit::risk::Severity;
use libkguard::ConfirmLocale;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::{App, FocusPane, ModalState};

/// Renders the Audit Findings and `/boot` Backups side panes.
pub fn render_side_panels(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);

    render_findings_panel(frame, chunks[0], app);
    render_backups_panel(frame, chunks[1], app);
}

fn render_findings_panel(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let focused = app.focus == FocusPane::Findings;
    let border_style = if focused {
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    };

    let block = Block::default()
        .title(if focused {
            " Audit Findings [FOCUSED — j/k] "
        } else {
            " Audit Findings "
        })
        .borders(Borders::ALL)
        .border_style(border_style);

    let inner = block.inner(area);
    frame.render_widget(block, area);

    if app.report.risk.findings.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled(
                " [OK] No kernel-header mismatches or risk findings.",
                Style::default().fg(Color::Green),
            )),
            inner,
        );
        return;
    }

    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(2)])
        .split(inner);

    let items: Vec<ListItem<'_>> = app
        .report
        .risk
        .findings
        .iter()
        .enumerate()
        .map(|(idx, f)| {
            let (tag, color) = match f.severity {
                Severity::Critical => ("[CRIT]", Color::Red),
                Severity::High => ("[HIGH]", Color::LightRed),
                Severity::Warning => ("[WARN]", Color::Yellow),
                Severity::Info => ("[INFO]", Color::Cyan),
            };
            let selected = idx == app.selected_finding;
            let row_style = if selected && focused {
                Style::default()
                    .fg(Color::Black)
                    .bg(color)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };

            let spans = vec![
                Span::styled(
                    format!("{tag} "),
                    if selected && focused {
                        row_style
                    } else {
                        Style::default().fg(color).add_modifier(Modifier::BOLD)
                    },
                ),
                Span::styled(&f.message, row_style),
            ];
            ListItem::new(Line::from(spans))
        })
        .collect();

    frame.render_widget(List::new(items), sections[0]);

    let rem_text = app
        .report
        .risk
        .findings
        .get(app.selected_finding)
        .and_then(|f| f.remediation.as_deref())
        .unwrap_or("No additional remediation required.");
    let rem_para = Paragraph::new(Line::from(vec![
        Span::styled(
            " Fix: ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(rem_text, Style::default().fg(Color::White)),
    ]))
    .wrap(Wrap { trim: true });
    frame.render_widget(rem_para, sections[1]);
}

fn render_backups_panel(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let focused = app.focus == FocusPane::Backups;
    let border_style = if focused {
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    };

    let block = Block::default()
        .title(if focused {
            " /boot Backups [R:Restore v:Verify d:Delete] "
        } else {
            " /boot Backups "
        })
        .borders(Borders::ALL)
        .border_style(border_style);

    let inner = block.inner(area);
    frame.render_widget(block, area);

    if app.backups.is_empty() {
        frame.render_widget(
            Paragraph::new(Span::styled(
                " No snapshots found. Press [b] to create a /boot backup.",
                Style::default().fg(Color::Yellow),
            )),
            inner,
        );
        return;
    }

    let items: Vec<ListItem<'_>> = app
        .backups
        .iter()
        .enumerate()
        .map(|(idx, b)| {
            let selected = idx == app.selected_backup;
            let short_sha = &b.sha256[..10.min(b.sha256.len())];
            let kb = b.archive_size_bytes.div_ceil(1024);
            let text = format!(
                "{} {} ({kb} KiB, {} file(s), sha:{short_sha})",
                if selected { ">" } else { " " },
                b.id,
                b.entries.len()
            );
            let style = if selected && focused {
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Green)
                    .add_modifier(Modifier::BOLD)
            } else if selected {
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Gray)
            };
            ListItem::new(Line::from(Span::styled(text, style)))
        })
        .collect();

    frame.render_widget(List::new(items), inner);
}

/// Renders the centered active modal dialog over a cleared region.
pub fn render_active_modal(frame: &mut Frame<'_>, full_area: Rect, app: &App) {
    match &app.modal {
        ModalState::None => {}
        ModalState::PtyAuthPassword {
            banner,
            prompt,
            password_buf,
        } => {
            let popup = centered_rect(68, 10, full_area);
            frame.render_widget(Clear, popup);

            let mask_stars = "*".repeat(password_buf.chars().count());
            let banner_text = banner
                .as_deref()
                .unwrap_or("==== AUTHENTICATING FOR org.freedesktop.policykit.exec ====");

            let block = Block::default()
                .title(" [pkexec] TTY Authentication Prompt ")
                .borders(Borders::ALL)
                .border_style(
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                );

            let lines = vec![
                Line::from(Span::styled(
                    banner_text,
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(vec![
                    Span::styled(
                        format!(" {prompt} "),
                        Style::default()
                            .fg(Color::Yellow)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!("[{mask_stars}_]"),
                        Style::default()
                            .fg(Color::White)
                            .add_modifier(Modifier::BOLD),
                    ),
                ]),
                Line::from(""),
                Line::from(Span::styled(
                    " Input is masked and never written to logs.",
                    Style::default().fg(Color::Gray),
                )),
                Line::from(Span::styled(
                    " [Enter] Submit   [Backspace] Delete   [Esc] Cancel",
                    Style::default().fg(Color::Green),
                )),
            ];

            frame.render_widget(
                Paragraph::new(lines)
                    .block(block)
                    .wrap(Wrap { trim: false }),
                popup,
            );
        }
        ModalState::PtyConfirmation {
            prompt,
            locale,
            default_yes,
        } => {
            let popup = centered_rect(68, 9, full_area);
            frame.render_widget(Clear, popup);

            let hint = match (locale, default_yes) {
                (ConfirmLocale::TurkishEh, true) => {
                    "[E/Y/Enter] Confirm (Default)   [h/n/Esc] Decline"
                }
                (ConfirmLocale::TurkishEh, false) => {
                    "[e/y] Confirm   [H/N/Enter/Esc] Decline (Default)"
                }
                (ConfirmLocale::EnglishYn, true) => "[Y/Enter] Yes (Default)   [n/Esc] No",
                (ConfirmLocale::EnglishYn, false) => "[y] Yes   [N/Enter/Esc] No (Default)",
            };

            let block = Block::default()
                .title(" [pacman] Interactive Confirmation ")
                .borders(Borders::ALL)
                .border_style(
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                );

            let lines = vec![
                Line::from(""),
                Line::from(Span::styled(
                    format!(" {prompt}"),
                    Style::default()
                        .fg(Color::White)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    format!(" {hint}"),
                    Style::default().fg(Color::Yellow),
                )),
            ];

            frame.render_widget(
                Paragraph::new(lines)
                    .block(block)
                    .wrap(Wrap { trim: false }),
                popup,
            );
        }
        ModalState::ConfirmRestore {
            backup_id,
            sha256,
            entry_count,
            fat32_target,
            integrity_result,
        } => {
            let popup = centered_rect(72, 12, full_area);
            frame.render_widget(Clear, popup);

            let ok = integrity_result.is_ok();
            let border_color = if ok { Color::LightRed } else { Color::Red };
            let block = Block::default()
                .title(" [R] SHA-256 Verified /boot Restore ")
                .borders(Borders::ALL)
                .border_style(
                    Style::default()
                        .fg(border_color)
                        .add_modifier(Modifier::BOLD),
                );

            let integrity_line = match integrity_result {
                Ok(()) => Line::from(Span::styled(
                    " Integrity Status: [SHA-256 VERIFIED — ARCHIVE INTACT]",
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                )),
                Err(err) => Line::from(Span::styled(
                    format!(" INTEGRITY MISMATCH (RESTORE BLOCKED): {err}"),
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )),
            };

            let action_line = if ok {
                Line::from(Span::styled(
                    " [Enter / Y] Restore to /boot   [Esc / N] Cancel",
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                ))
            } else {
                Line::from(Span::styled(
                    " Corrupted archive cannot be restored. [Esc] Close",
                    Style::default().fg(Color::Red),
                ))
            };

            let lines = vec![
                Line::from(format!(
                    " Selected Snapshot: {backup_id} ({entry_count} file(s))"
                )),
                Line::from(format!(" Recorded SHA-256:  {sha256}")),
                Line::from(format!(
                    " Target Filesystem: {}",
                    if *fat32_target {
                        "FAT32 (xattr/ownership warnings tolerated)"
                    } else {
                        "POSIX (0600 initramfs permissions preserved)"
                    }
                )),
                Line::from(""),
                integrity_line,
                Line::from(""),
                action_line,
            ];

            frame.render_widget(
                Paragraph::new(lines)
                    .block(block)
                    .wrap(Wrap { trim: false }),
                popup,
            );
        }
        ModalState::ConfirmDeleteBackup { backup_id } => {
            let popup = centered_rect(64, 9, full_area);
            frame.render_widget(Clear, popup);

            let block = Block::default()
                .title(" [d] Delete /boot Backup ")
                .borders(Borders::ALL)
                .border_style(
                    Style::default()
                        .fg(Color::LightRed)
                        .add_modifier(Modifier::BOLD),
                );

            let lines = vec![
                Line::from(""),
                Line::from(format!(" Selected Snapshot: {backup_id}")),
                Line::from(" Permanently delete this /boot archive and manifest?"),
                Line::from(""),
                Line::from(Span::styled(
                    " [Enter / Y] Delete   [Esc / N] Cancel",
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                )),
            ];

            frame.render_widget(
                Paragraph::new(lines)
                    .block(block)
                    .wrap(Wrap { trim: false }),
                popup,
            );
        }
        ModalState::ConfirmBackup => {
            let popup = centered_rect(60, 8, full_area);
            frame.render_widget(Clear, popup);

            let block = Block::default()
                .title(" [b] Create /boot Backup ")
                .borders(Borders::ALL)
                .border_style(
                    Style::default()
                        .fg(Color::Green)
                        .add_modifier(Modifier::BOLD),
                );

            let lines = vec![
                Line::from(""),
                Line::from(" Archive /boot with `tar --zstd` and record SHA-256 manifest."),
                Line::from(""),
                Line::from(Span::styled(
                    " [Enter / Y] Start   [Esc / N] Cancel",
                    Style::default().fg(Color::Yellow),
                )),
            ];

            frame.render_widget(Paragraph::new(lines).block(block), popup);
        }
        ModalState::ConfirmSafeUpdate { take_backup_first } => {
            let popup = centered_rect(66, 10, full_area);
            frame.render_widget(Clear, popup);

            let block = Block::default()
                .title(" [u] Start Guarded Update ")
                .borders(Borders::ALL)
                .border_style(
                    Style::default()
                        .fg(Color::Yellow)
                        .add_modifier(Modifier::BOLD),
                );

            let check = if *take_backup_first { "[x]" } else { "[ ]" };
            let lines = vec![
                Line::from(format!(
                    " Current Risk Score: {}/100 ({:?})",
                    app.report.risk.score, app.report.risk.level
                )),
                Line::from(""),
                Line::from(Span::styled(
                    format!(" {check} Create pre-update /boot backup first (Space to toggle)"),
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(Span::styled(
                    " [Enter / Y] Run pacman -Syu in PTY   [Esc / N] Cancel",
                    Style::default().fg(Color::Yellow),
                )),
            ];

            frame.render_widget(Paragraph::new(lines).block(block), popup);
        }
        ModalState::Help => {
            let popup = centered_rect(68, 15, full_area);
            frame.render_widget(Clear, popup);

            let block = Block::default()
                .title(" [?] Keyboard Shortcuts ")
                .borders(Borders::ALL)
                .border_style(
                    Style::default()
                        .fg(Color::Cyan)
                        .add_modifier(Modifier::BOLD),
                );

            let lines = vec![
                Line::from(" Tab / Shift+Tab  : Cycle focus across panes"),
                Line::from(" j/k or Up/Down   : Move selection vertically"),
                Line::from(" h/l or Left/Right: Select kernel column in matrix"),
                Line::from(" r                : Refresh system audit (unprivileged)"),
                Line::from(" b                : Create /boot backup with SHA-256 manifest"),
                Line::from(" u                : Start guarded update (backup + PTY pacman -Syu)"),
                Line::from(" R                : Restore selected /boot backup (SHA-256 checked)"),
                Line::from(" v                : Verify SHA-256 digest of selected /boot backup"),
                Line::from(" d (in Backups)   : Delete selected /boot backup snapshot"),
                Line::from(" f                : Toggle auto-scroll in live log pane"),
                Line::from(" q / Esc          : Close dialog or quit application"),
            ];

            frame.render_widget(Paragraph::new(lines).block(block), popup);
        }
    }
}

fn centered_rect(percent_x: u16, height: u16, area: Rect) -> Rect {
    let h = height.min(area.height);
    let y = area.y + area.height.saturating_sub(h) / 2;
    let w = (u32::from(area.width) * u32::from(percent_x) / 100)
        .max(24)
        .min(u32::from(area.width)) as u16;
    let x = area.x + area.width.saturating_sub(w) / 2;
    Rect::new(x, y, w, h)
}
