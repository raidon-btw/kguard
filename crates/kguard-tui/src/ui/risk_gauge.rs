//! Top header bar: running kernel state, latest `/boot` backup status, and `0..=100` Risk Gauge.

use libkguard::audit::risk::RiskLevel;
use libkguard::PrivilegeMode;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Gauge, Paragraph};
use ratatui::Frame;

use crate::app::App;

/// Renders the top status header and risk score gauge.
pub fn render(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let mode_tag = match &app.config.privilege_mode {
        PrivilegeMode::Pkexec => "SYSTEM (pkexec)",
        PrivilegeMode::DirectMock { .. } => "MOCK SANDBOX (/tmp)",
    };

    let outer = Block::default()
        .title(format!(
            " kguard v{} — Arch Linux Update Guard [{}] ",
            env!("CARGO_PKG_VERSION"),
            mode_tag
        ))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));

    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1)])
        .split(inner);

    let running_kver = app
        .report
        .kernels
        .running_kernel
        .as_deref()
        .unwrap_or("unknown");
    let drift_span = if app.report.kernels.running_kernel_present_on_disk {
        Span::styled(" [On-Disk OK]", Style::default().fg(Color::Green))
    } else {
        Span::styled(
            " [REBOOT PENDING]",
            Style::default()
                .fg(Color::LightRed)
                .add_modifier(Modifier::BOLD),
        )
    };

    let backup_span = match app.backups.first() {
        Some(latest) => {
            let short_sha = &latest.sha256[..8.min(latest.sha256.len())];
            Span::styled(
                format!("Present ({}, SHA256:{short_sha})", latest.id),
                Style::default().fg(Color::Green),
            )
        }
        None => Span::styled(
            "NONE (press [b] to archive /boot)",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
    };

    let fs_tag = if app.config.is_boot_fat32() {
        Span::styled(" | /boot: FAT32", Style::default().fg(Color::Cyan))
    } else {
        Span::styled(" | /boot: POSIX", Style::default().fg(Color::DarkGray))
    };

    let lock_tag = if app.report.pacman_db_locked {
        Span::styled(
            " | [db.lck LOCKED]",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )
    } else {
        Span::raw("")
    };

    let info_line = Line::from(vec![
        Span::styled(" Running Kernel: ", Style::default().fg(Color::Gray)),
        Span::styled(
            running_kver,
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        ),
        drift_span,
        Span::styled(
            "  |  Latest /boot Backup: ",
            Style::default().fg(Color::Gray),
        ),
        backup_span,
        fs_tag,
        lock_tag,
    ]);
    frame.render_widget(Paragraph::new(info_line), rows[0]);

    let score = app.report.risk.score.min(100);
    let (level_text, gauge_color) = match app.report.risk.level {
        RiskLevel::Low => ("LOW RISK", Color::Green),
        RiskLevel::Moderate => ("MODERATE RISK", Color::Yellow),
        RiskLevel::High => ("HIGH RISK", Color::LightRed),
        RiskLevel::Critical => ("CRITICAL RISK", Color::Red),
    };

    let gauge_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(14), Constraint::Min(20)])
        .split(rows[1]);

    frame.render_widget(
        Paragraph::new(Span::styled(
            " Risk Score: ",
            Style::default()
                .fg(Color::Gray)
                .add_modifier(Modifier::BOLD),
        )),
        gauge_cols[0],
    );

    let gauge = Gauge::default()
        .gauge_style(
            Style::default()
                .fg(gauge_color)
                .bg(Color::Black)
                .add_modifier(Modifier::BOLD),
        )
        .percent(u16::from(score))
        .label(format!(
            "{score}/100 ({level_text} — {} finding(s))",
            app.report.risk.findings.len()
        ));
    frame.render_widget(gauge, gauge_cols[1]);
}
