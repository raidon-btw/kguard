//! Non-blocking terminal input, resize, and PTY stream polling loop.

use std::time::Duration;

use anyhow::Result;
use crossterm::event::{self, Event};

use crate::app::App;
use crate::terminal_guard::ManagedTerminal;
use crate::ui;

pub fn run_event_loop(terminal: &mut ManagedTerminal, app: &mut App) -> Result<()> {
    let init_size = terminal.inner_mut().size()?;
    app.handle_resize(init_size.width, init_size.height);

    while !app.should_quit {
        app.drain_pty_events();

        terminal.inner_mut().draw(|frame| {
            ui::render(frame, app);
        })?;

        if event::poll(Duration::from_millis(50))? {
            match event::read()? {
                Event::Key(key) => app.handle_key_event_with(key, terminal),
                Event::Resize(cols, rows) => app.handle_resize(cols, rows),
                _ => {}
            }
        }
    }

    Ok(())
}
