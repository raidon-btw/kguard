//! Kernel × DKMS module compatibility matrix table and selected cell inspector.

use libkguard::audit::dkms::MatrixCellStatus;
use libkguard::audit::kernel::KernelHealth;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table};
use ratatui::Frame;

use crate::app::{App, FocusPane};

/// Renders the Kernel × DKMS compatibility table and cell inspector footer.
pub fn render(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let focused = app.focus == FocusPane::Matrix;
    let border_style = if focused {
        Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    };

    let block = Block::default()
        .title(if focused {
            " Kernel × DKMS Module Matrix [FOCUSED — j/k/h/l] "
        } else {
            " Kernel × DKMS Module Matrix "
        })
        .borders(Borders::ALL)
        .border_style(border_style);

    let inner = block.inner(area);
    frame.render_widget(block, area);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(4), Constraint::Length(2)])
        .split(inner);

    let kernels = &app.report.kernels.kernels;
    let modules = &app.report.dkms.modules;

    if kernels.is_empty() && modules.is_empty() {
        frame.render_widget(
            Paragraph::new(" No installed kernels or registered DKMS modules discovered."),
            chunks[0],
        );
        return;
    }

    if modules.is_empty() {
        let lines: Vec<Line<'_>> = kernels
            .iter()
            .map(|k| {
                let (badge, color) = match k.health {
                    KernelHealth::Healthy => ("[OK] Headers Present", Color::Green),
                    KernelHealth::MissingHeaders => ("[!HDR] Missing Headers", Color::Red),
                    KernelHealth::OrphanedHeaders => ("[ORPHAN] Headers Only", Color::Yellow),
                    KernelHealth::GhostDirectory => ("[GHOST] Leftover", Color::DarkGray),
                };
                Line::from(vec![
                    Span::styled(
                        format!(" {:<22} ", k.version),
                        Style::default().fg(Color::White),
                    ),
                    Span::styled(
                        badge,
                        Style::default().fg(color).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        " (no DKMS modules registered)",
                        Style::default().fg(Color::Gray),
                    ),
                ])
            })
            .collect();
        frame.render_widget(Paragraph::new(lines), chunks[0]);
        return;
    }

    let mut header_cells = Vec::with_capacity(1 + kernels.len());
    header_cells.push(
        Cell::from("DKMS Module").style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
    );

    for (k_idx, kernel) in kernels.iter().enumerate() {
        let is_sel_col = k_idx == app.selected_kernel_col;
        let col_style = if is_sel_col && focused {
            Style::default()
                .fg(Color::Black)
                .bg(Color::Yellow)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD)
        };
        header_cells.push(Cell::from(kernel.version.as_str()).style(col_style));
    }
    let header = Row::new(header_cells).height(1);

    let rows: Vec<Row<'_>> = modules
        .iter()
        .enumerate()
        .map(|(m_idx, module)| {
            let is_sel_row = m_idx == app.selected_module_row;
            let mut cells = Vec::with_capacity(1 + kernels.len());

            let mod_style = if is_sel_row && focused {
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            cells.push(Cell::from(module.id.as_str()).style(mod_style));

            for (k_idx, kernel) in kernels.iter().enumerate() {
                let is_active_cell = is_sel_row && k_idx == app.selected_kernel_col;
                let (label, fg) = match app.report.dkms.cell_for(&module.id, &kernel.version) {
                    Some(c) => format_cell_badge(&c.status),
                    None => ("[-] N/A", Color::DarkGray),
                };

                let style = if is_active_cell && focused {
                    Style::default()
                        .fg(Color::Black)
                        .bg(fg)
                        .add_modifier(Modifier::BOLD)
                } else if is_active_cell {
                    Style::default()
                        .fg(fg)
                        .add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
                } else {
                    Style::default().fg(fg)
                };
                cells.push(Cell::from(label).style(style));
            }

            Row::new(cells).height(1)
        })
        .collect();

    let mut widths = Vec::with_capacity(1 + kernels.len());
    widths.push(Constraint::Length(22));
    for _ in kernels {
        widths.push(Constraint::Min(16));
    }

    let table = Table::new(rows, widths).header(header).column_spacing(1);
    frame.render_widget(table, chunks[0]);

    let detail_text = app
        .selected_matrix_cell_detail()
        .unwrap_or_else(|| "No cell selected.".to_string());
    let detail = Paragraph::new(vec![
        Line::from(Span::styled(
            "─".repeat(chunks[1].width as usize),
            Style::default().fg(Color::DarkGray),
        )),
        Line::from(vec![
            Span::styled(
                " Cell: ",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(detail_text, Style::default().fg(Color::White)),
        ]),
    ]);
    frame.render_widget(detail, chunks[1]);
}

fn format_cell_badge(status: &MatrixCellStatus) -> (&'static str, Color) {
    match status {
        MatrixCellStatus::Installed => ("[OK] Installed", Color::Green),
        MatrixCellStatus::PartialInstall { .. } => ("[!PART] Partial", Color::LightRed),
        MatrixCellStatus::BuiltNotInstalled => ("[BUILT] Unlinked", Color::Yellow),
        MatrixCellStatus::PendingBuild => ("[PEND] Added", Color::Yellow),
        MatrixCellStatus::BlockedMissingHeaders => ("[!HDR] Missing", Color::Red),
        MatrixCellStatus::BuildFailed { .. } => ("[FAIL] Build Err", Color::Red),
        MatrixCellStatus::BrokenSource => ("[!SRC] Broken", Color::Red),
        MatrixCellStatus::SkippedGhostKernel => ("[-GHOST-]", Color::DarkGray),
    }
}
