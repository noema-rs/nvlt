mod clipboard;
mod state;
mod view;

use std::io;
use std::time::Duration;

use crossterm::cursor::Show;
use crossterm::event::{
    self, Event, KeyCode, KeyEventKind, KeyModifiers, KeyboardEnhancementFlags,
    PopKeyboardEnhancementFlags, PushKeyboardEnhancementFlags,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use crate::agent;
use crate::config::load_config;
use crate::error::CliError;
use crate::paths::VaultLayout;
use crate::unlock::UnlockSession;

use clipboard::Clipboard;
use state::{Action, App};

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(
            io::stdout(),
            PopKeyboardEnhancementFlags,
            LeaveAlternateScreen,
            Show
        );
    }
}

pub fn run() -> Result<(), CliError> {
    let config = load_config()?;
    let layout = VaultLayout::from_config(&config);
    let session = UnlockSession::unlock_data_key(&config, &layout)?;
    let mut app = App::load(&layout, &session.data_key)?;

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(
        stdout,
        EnterAlternateScreen,
        PushKeyboardEnhancementFlags(KeyboardEnhancementFlags::DISAMBIGUATE_ESCAPE_CODES)
    )?;
    let _guard = TerminalGuard;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    let mut clipboard = Clipboard::new();

    loop {
        app.tick(&mut clipboard);
        terminal.draw(|frame| view::render(frame, &mut app))?;
        if !event::poll(Duration::from_millis(250))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Ok(());
        }
        match app.handle_key(key, &mut clipboard) {
            Action::None => {}
            Action::Quit => return Ok(()),
            Action::Lock => {
                agent::lock()?;
                return Ok(());
            }
            Action::Reload => {
                if app.reload(&layout, &session.data_key).is_err() {
                    app.status = "Reload failed: vault files could not be read.".into();
                }
            }
        }
    }
}
