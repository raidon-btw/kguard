//! Live `pacman` PTY log stream viewport and transaction phase indicator.

use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

use crate::app::{phase_label, App, FocusPane, LogKind, UpdateStatus};

/// Renders the bottom live PTY log stream pane.
pub fn render(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let focused = app.focus == FocusPane::Logs;

    let status_badge = match app.update_status {
        UpdateStatus::Idle => "State: Idle".to_string(),
        UpdateStatus::Running { phase } => {
            format!("State: RUNNING ({})", phase_label(phase))
        }
        UpdateStatus::Succeeded => "State: SUCCEEDED".to_string(),
        UpdateStatus::Failed { exit_code } => {
            format!("State: FAILED (exit={exit_code:?})")
        }
    };

    let border_style = if matches!(app.update_status, UpdateStatus::Failed { .. }) {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    } else if focused {
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    };

    let title = format!(
        " Live PTY Update Logs [{status_badge} | Auto-Scroll: {}]{} ",
        if app.log_auto_scroll { "ON" } else { "OFF" },
        if focused { " [FOCUSED — j/k/f]" } else { "" }
    );

    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(border_style);

    let inner = block.inner(area);
    frame.render_widget(block, area);

    if inner.height == 0 {
        return;
    }

    let reserve_progress = usize::from(app.progress_line.is_some());
    let visible_capacity = (inner.height as usize)
        .saturating_sub(reserve_progress)
        .max(1);
    let total = app.logs.len();

    let start_idx = if app.log_auto_scroll {
        total.saturating_sub(visible_capacity)
    } else {
        app.log_scroll
            .min(total.saturating_sub(1))
            .saturating_sub(visible_capacity.saturating_sub(1))
    };

    let mut lines: Vec<Line<'_>> = app
        .logs
        .iter()
        .skip(start_idx)
        .take(visible_capacity)
        .map(|entry| {
            let style = match entry.kind {
                LogKind::Normal => Style::default().fg(Color::Gray),
                LogKind::Phase => Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
                LogKind::Warning => Style::default().fg(Color::Yellow),
                LogKind::Error => Style::default()
                    .fg(Color::LightRed)
                    .add_modifier(Modifier::BOLD),
                LogKind::System => Style::default().fg(Color::Green),
            };
            Line::from(Span::styled(format!(" {}", entry.text), style))
        })
        .collect();

    if let Some(prog) = &app.progress_line {
        lines.push(Line::from(Span::styled(
            format!(" >> {prog}"),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        )));
    }

    frame.render_widget(Paragraph::new(lines), inner);
}
