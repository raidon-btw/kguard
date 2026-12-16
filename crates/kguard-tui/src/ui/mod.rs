//! Ratatui widgets: risk gauge header, kernel × DKMS matrix, live PTY logs, and modal overlays.

pub mod log_panel;
pub mod matrix_table;
pub mod recovery_modal;
pub mod risk_gauge;

use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

use crate::app::{App, ModalState};

/// Renders the full TUI layout and any active modal dialog.
pub fn render(frame: &mut Frame<'_>, app: &App) {
    let area = frame.area();
    let has_alert = app.emergency_alert.is_active();

    let mut vertical_constraints = vec![Constraint::Length(4)];
    if has_alert {
        vertical_constraints.push(Constraint::Length(3));
    }
    vertical_constraints.push(Constraint::Min(9));
    vertical_constraints.push(Constraint::Length(9));
    vertical_constraints.push(Constraint::Length(1));

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(vertical_constraints)
        .split(area);

    let mut idx = 0;

    risk_gauge::render(frame, chunks[idx], app);
    idx += 1;

    if has_alert {
        render_emergency_banner(frame, chunks[idx], app);
        idx += 1;
    }

    let mid_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(chunks[idx]);
    idx += 1;

    matrix_table::render(frame, mid_chunks[0], app);
    recovery_modal::render_side_panels(frame, mid_chunks[1], app);

    log_panel::render(frame, chunks[idx], app);
    idx += 1;

    render_footer_bar(frame, chunks[idx], app);

    if !matches!(app.modal, ModalState::None) {
        recovery_modal::render_active_modal(frame, area, app);
    }
}

/// Renders the high-visibility red alert banner when DKMS or `mkinitcpio` errors occur.
fn render_emergency_banner(frame: &mut Frame<'_>, area: ratatui::layout::Rect, app: &App) {
    let summary = app.emergency_alert.banner_summary();
    let banner_block = Block::default()
        .title(" [!] EMERGENCY UPDATE ALERT — BOOT RECOVERY AVAILABLE ")
        .borders(Borders::ALL)
        .style(
            Style::default()
                .bg(Color::Red)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        );

    let text = Paragraph::new(Line::from(vec![
        Span::styled(
            " >> ",
            Style::default()
                .fg(Color::Yellow)
                .bg(Color::Red)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            summary,
            Style::default()
                .fg(Color::White)
                .bg(Color::Red)
                .add_modifier(Modifier::BOLD),
        ),
    ]))
    .block(banner_block);

    frame.render_widget(text, area);
}

fn render_footer_bar(frame: &mut Frame<'_>, area: ratatui::layout::Rect, app: &App) {
    let line = Line::from(vec![
        Span::styled(
            " [Tab]",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" Focus "),
        Span::styled(
            "[r]",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" Rescan "),
        Span::styled(
            "[b]",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" Backup "),
        Span::styled(
            "[u]",
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" Update "),
        Span::styled(
            "[R]",
            Style::default()
                .fg(Color::LightRed)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" Restore /boot "),
        Span::styled(
            "[?]",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" Help "),
        Span::styled(
            "[q]",
            Style::default()
                .fg(Color::Gray)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" Quit | "),
        Span::styled(&app.status_message, Style::default().fg(Color::White)),
    ]);

    frame.render_widget(Paragraph::new(line), area);
}
