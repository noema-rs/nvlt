use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, Gauge, List, ListItem, Paragraph, Row, Table, Tabs, Wrap,
};
use ratatui::Frame;

use super::state::{clamp_scroll, fit_scroll, App, OtpSource, Tab, HELP_LINES};

const SELECTED: Style = Style::new().add_modifier(Modifier::REVERSED);

pub fn render(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    let chunks = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(2),
    ])
    .split(area);
    let [header, tabs, body, footer] = [chunks[0], chunks[1], chunks[2], chunks[3]];

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" nvlt", Style::new().bold().fg(Color::Cyan)),
            Span::styled(
                format!(" v{}", env!("CARGO_PKG_VERSION")),
                Style::new().fg(Color::DarkGray),
            ),
            Span::raw(format!("  ·  {}", session_label(app))),
        ])),
        header,
    );

    let tab_titles: Vec<String> = Tab::ALL
        .iter()
        .enumerate()
        .map(|(index, tab)| format!("{} {}", index + 1, tab.title()))
        .collect();
    frame.render_widget(
        Tabs::new(tab_titles)
            .select(app.tab.index())
            .highlight_style(Style::new().bold().fg(Color::Cyan).underlined())
            .divider(" │ "),
        tabs,
    );

    match app.tab {
        Tab::Passwords => render_passwords(frame, app, body),
        Tab::Otp => render_otp(frame, app, body),
        Tab::Ssh => render_ssh(frame, app, body),
        Tab::Env => render_env(frame, app, body),
        Tab::Files => render_files(frame, app, body),
        Tab::Overview => render_overview(frame, app, body),
    }

    render_footer(frame, app, footer);

    if app.help {
        render_help(frame, app);
    }
}

fn session_label(app: &App) -> String {
    match app.agent_session.as_ref() {
        Some(info) => match info.ttl_secs {
            Some(ttl) => format!(
                "unlocked {} · {} left",
                duration(ttl.saturating_sub(info.expires_in_secs)),
                duration(info.expires_in_secs)
            ),
            None => format!("unlocked · {} left", duration(info.expires_in_secs)),
        },
        None => format!(
            "session open {}",
            duration(app.opened_at.elapsed().as_secs())
        ),
    }
}

fn duration(secs: u64) -> String {
    if secs >= 3600 {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else {
        format!("{secs}s")
    }
}

/// Reserves two lines for borders and `header` lines for a table header.
fn list_window(
    offset: &mut usize,
    selected: usize,
    len: usize,
    area: Rect,
    header: usize,
) -> (usize, usize) {
    let visible = area.height.saturating_sub(2 + header as u16) as usize;
    fit_scroll(offset, selected, len, visible);
    (*offset, visible)
}

fn render_passwords(frame: &mut Frame, app: &mut App, area: Rect) {
    let chunks = Layout::vertical([Constraint::Min(3), Constraint::Length(9)]).split(area);
    let [table_area, detail_area] = [chunks[0], chunks[1]];

    let (offset, visible) = list_window(
        &mut app.password_offset,
        app.password_selected,
        app.password_rows.len(),
        table_area,
        2,
    );
    let rows: Vec<Row> = app
        .password_rows
        .iter()
        .enumerate()
        .skip(offset)
        .take(visible)
        .filter_map(|(row_index, entry_index)| {
            let entry = app.passwords.document().entries.get(*entry_index)?;
            let visible_secret = app.is_revealed(*entry_index);
            let password = if visible_secret {
                entry.password.clone()
            } else {
                "•".repeat(8)
            };
            let otp = if entry.totp.is_some() { "yes" } else { "-" };
            let extras = format!(
                "{}{}",
                entry.fields.len(),
                if entry.notes.is_empty() {
                    ""
                } else {
                    " +notes"
                }
            );
            let style = if row_index == app.password_selected {
                if app.detail_focus {
                    Style::new().fg(Color::Yellow)
                } else {
                    SELECTED
                }
            } else if visible_secret {
                Style::new().fg(Color::Yellow)
            } else {
                Style::new()
            };
            Some(
                Row::new(vec![
                    Cell::from(entry.domain.clone()),
                    Cell::from(entry.username.clone()),
                    Cell::from(password),
                    Cell::from(otp),
                    Cell::from(extras),
                ])
                .style(style),
            )
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Percentage(28),
            Constraint::Percentage(26),
            Constraint::Percentage(22),
            Constraint::Length(6),
            Constraint::Percentage(20),
        ],
    )
    .header(
        Row::new(["Domain", "User", "Password", "OTP", "Extras"])
            .style(Style::new().bold())
            .bottom_margin(1),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" Passwords ({}) ", app.password_rows.len())),
    );
    frame.render_widget(table, table_area);

    let lines = password_detail_lines(app);
    let inner = detail_area.height.saturating_sub(2) as usize;
    clamp_scroll(&mut app.detail_offset, lines.len(), inner);
    let title = if app.detail_focus {
        " Details (focused) "
    } else {
        " Details (d to focus) "
    };
    frame.render_widget(
        Paragraph::new(lines)
            .block(Block::default().borders(Borders::ALL).title(title))
            .wrap(Wrap { trim: true })
            .scroll((app.detail_offset as u16, 0)),
        detail_area,
    );
}

fn password_detail_lines(app: &App) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    if let Some(entry) = app.selected_password() {
        let index = app.selected_password_index().unwrap_or_default();
        let visible = app.is_revealed(index);
        lines.push(Line::from(vec![
            Span::styled("Entry:  ", Style::new().bold()),
            Span::raw(format!("{} ({})", entry.domain, entry.username)),
        ]));
        if visible {
            lines.push(Line::from(vec![
                Span::styled("Notes:  ", Style::new().bold()),
                Span::raw(if entry.notes.is_empty() {
                    "-".to_string()
                } else {
                    entry.notes.clone()
                }),
            ]));
            for field in &entry.fields {
                lines.push(Line::from(vec![
                    Span::styled(format!("{}:  ", field.key), Style::new().bold()),
                    Span::raw(field.value.clone()),
                ]));
            }
        } else {
            lines.push(Line::from(
                "Notes and custom fields are hidden. Press s to show all password data.",
            ));
        }
    } else {
        lines.push(Line::from("No entries to show."));
    }
    lines
}

fn render_otp(frame: &mut Frame, app: &mut App, area: Rect) {
    let chunks = Layout::vertical([Constraint::Min(3), Constraint::Length(3)]).split(area);
    let [table_area, gauge_area] = [chunks[0], chunks[1]];

    let (offset, visible) = list_window(
        &mut app.otp_offset,
        app.otp_selected,
        app.otp_rows.len(),
        table_area,
        2,
    );
    let rows: Vec<Row> = app
        .otp_rows
        .iter()
        .enumerate()
        .skip(offset)
        .take(visible)
        .map(|(row_index, row)| {
            let (code, remaining) = app.current_code(row).unwrap_or_else(|| ("error".into(), 0));
            let style = if row_index == app.otp_selected {
                SELECTED
            } else {
                Style::new()
            };
            let source = match row.source {
                OtpSource::Standalone => "seed",
                OtpSource::Embedded => "entry",
            };
            Row::new(vec![
                Cell::from(row.label.clone()),
                Cell::from(row.account.clone()),
                Cell::from(Span::styled(code, Style::new().bold().fg(Color::Cyan))),
                Cell::from(format!("{remaining:>2}s")),
                Cell::from(source),
            ])
            .style(style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Percentage(30),
            Constraint::Percentage(27),
            Constraint::Length(10),
            Constraint::Length(6),
            Constraint::Length(8),
        ],
    )
    .header(
        Row::new(["Site", "Account", "Code", "Left", "From"])
            .style(Style::new().bold())
            .bottom_margin(1),
    )
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!(" TOTP codes ({}) ", app.otp_rows.len())),
    );
    frame.render_widget(table, table_area);

    let gauge = if let Some(row) = app.selected_otp_row() {
        match app.current_code(row) {
            Some((code, remaining)) => Gauge::default()
                .ratio(remaining as f64 / row.period.max(1) as f64)
                .label(format!("{code} — {remaining}s left"))
                .gauge_style(Style::new().fg(Color::Cyan)),
            None => Gauge::default().label("invalid TOTP seed"),
        }
    } else {
        Gauge::default().label("no TOTP entries")
    };
    frame.render_widget(
        gauge.block(Block::default().borders(Borders::ALL)),
        gauge_area,
    );
}

fn render_ssh(frame: &mut Frame, app: &mut App, area: Rect) {
    let (offset, visible) = list_window(
        &mut app.ssh_offset,
        app.ssh_selected,
        app.ssh_rows.len(),
        area,
        2,
    );
    let rows: Vec<Row> = app
        .ssh_rows
        .iter()
        .enumerate()
        .skip(offset)
        .take(visible)
        .filter_map(|(row_index, entry_index)| {
            let entry = app.ssh.list().nth(*entry_index)?;
            let host = entry.host.clone().unwrap_or_else(|| "-".into());
            let user = entry.user.clone().unwrap_or_else(|| "-".into());
            let active = if entry.installed_paths.is_empty() {
                "no"
            } else {
                "yes"
            };
            let style = if row_index == app.ssh_selected {
                SELECTED
            } else {
                Style::new()
            };
            Some(
                Row::new(vec![
                    Cell::from(entry.name.clone()),
                    Cell::from(host),
                    Cell::from(user),
                    Cell::from(active),
                ])
                .style(style),
            )
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Percentage(35),
            Constraint::Percentage(30),
            Constraint::Percentage(25),
            Constraint::Length(8),
        ],
    )
    .header(
        Row::new(["Name", "Host", "User", "Active"])
            .style(Style::new().bold())
            .bottom_margin(1),
    )
    .block(Block::default().borders(Borders::ALL).title(format!(
        " SSH keys ({}) — Enter activates ",
        app.ssh_rows.len()
    )));
    frame.render_widget(table, area);
}

fn render_env(frame: &mut Frame, app: &mut App, area: Rect) {
    let chunks = if app.env_detail_open {
        Layout::vertical([Constraint::Percentage(45), Constraint::Min(3)]).split(area)
    } else {
        Layout::vertical([Constraint::Min(3)]).split(area)
    };
    let list_area = chunks[0];

    let (offset, visible) = list_window(
        &mut app.env_offset,
        app.env_selected,
        app.env_rows.len(),
        list_area,
        0,
    );
    let items: Vec<ListItem> = app
        .env_rows
        .iter()
        .enumerate()
        .skip(offset)
        .take(visible)
        .filter_map(|(row_index, entry_index)| {
            let entry = app.envs.get(*entry_index)?;
            let detail = entry.store.as_ref().map_or_else(
                || "unreadable".to_string(),
                |store| format!("{} variables", store.document().vars.len()),
            );
            let line = Line::from(vec![
                Span::styled(format!("{:<24}", entry.name), Style::new().fg(Color::Cyan)),
                Span::raw(detail),
            ]);
            Some(if row_index == app.env_selected {
                ListItem::new(line).style(SELECTED)
            } else {
                ListItem::new(line)
            })
        })
        .collect();
    let list = List::new(items).block(Block::default().borders(Borders::ALL).title(format!(
        " Env profiles ({}) — Enter shows values ",
        app.env_rows.len()
    )));
    frame.render_widget(list, list_area);

    if !app.env_detail_open {
        return;
    }

    let detail_area = chunks[1];
    let lines = env_detail_lines(app);
    let inner = detail_area.height.saturating_sub(2) as usize;
    clamp_scroll(&mut app.detail_offset, lines.len(), inner);
    let name = app
        .selected_env_entry()
        .map_or_else(|| "none".into(), |entry| entry.name.clone());
    let title = if app.detail_focus {
        format!(" Env values: {name} (focused) ")
    } else {
        format!(" Env values: {name} ")
    };
    frame.render_widget(
        Paragraph::new(lines)
            .block(Block::default().borders(Borders::ALL).title(title))
            .wrap(Wrap { trim: true })
            .scroll((app.detail_offset as u16, 0)),
        detail_area,
    );
}

fn env_detail_lines(app: &App) -> Vec<Line<'static>> {
    let Some(entry) = app.selected_env_entry() else {
        return vec![Line::from("No profile selected.")];
    };
    let Some(store) = entry.store.as_ref() else {
        return vec![Line::from("Profile could not be decrypted.")];
    };
    if store.document().vars.is_empty() {
        return vec![Line::from("No variables in this profile.")];
    }
    store
        .document()
        .vars
        .iter()
        .map(|var| {
            Line::from(vec![
                Span::styled(format!("{} = ", var.key), Style::new().bold()),
                Span::raw(var.value.clone()),
            ])
        })
        .collect()
}

fn render_files(frame: &mut Frame, app: &mut App, area: Rect) {
    let (offset, visible) = list_window(
        &mut app.files_offset,
        app.files_selected,
        app.file_rows.len(),
        area,
        0,
    );
    let items: Vec<ListItem> = app
        .file_rows
        .iter()
        .enumerate()
        .skip(offset)
        .take(visible)
        .filter_map(|(row_index, entry_index)| {
            let name = app.files.get(*entry_index)?;
            let line = Line::from(Span::styled(name.clone(), Style::new().fg(Color::Cyan)));
            Some(if row_index == app.files_selected {
                ListItem::new(line).style(SELECTED)
            } else {
                ListItem::new(line)
            })
        })
        .collect();
    let list = List::new(items).block(Block::default().borders(Borders::ALL).title(format!(
        " Files ({}) — stored names only ",
        app.file_rows.len()
    )));
    frame.render_widget(list, area);
}

fn render_overview(frame: &mut Frame, app: &mut App, area: Rect) {
    let (offset, visible) = list_window(
        &mut app.overview_offset,
        app.overview_selected,
        app.overview_rows.len(),
        area,
        0,
    );
    let items: Vec<ListItem> = app
        .overview_rows
        .iter()
        .enumerate()
        .skip(offset)
        .take(visible)
        .filter_map(|(row_index, entry_index)| {
            let row = app.overview.get(*entry_index)?;
            let line = Line::from(vec![
                Span::styled(format!("{:<24}", row.label), Style::new().fg(Color::Cyan)),
                Span::raw(row.detail.clone()),
            ]);
            Some(if row_index == app.overview_selected {
                ListItem::new(line).style(SELECTED)
            } else {
                ListItem::new(line)
            })
        })
        .collect();
    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Overview (counts by type, no secret values) "),
    );
    frame.render_widget(list, area);
}

fn render_footer(frame: &mut Frame, app: &App, area: Rect) {
    let status = if app.filter_active {
        format!("/ {}|", app.filter)
    } else if app.filter.is_empty() {
        app.status.clone()
    } else {
        format!("filter: {} — {}", app.filter, app.status)
    };
    let hints = match (app.tab, app.detail_focus) {
        (Tab::Passwords, true) => "d list focus · j/k scroll details · Enter copy · s show all · 1-6 tabs · r reload · ? help · q quit",
        (Tab::Passwords, false) => "j/k navigate · d details · Enter copy · s show all · 1-6 tabs · / filter · ? help · q quit",
        (Tab::Otp, _) => "j/k navigate · Enter copy code · 1-6 tabs · / filter · ? help · q quit",
        (Tab::Ssh, _) => "j/k navigate · Enter activate key in ~/.ssh · 1-6 tabs · / filter · ? help · q quit",
        (Tab::Env, true) => "d list focus · j/k scroll values · Esc hide · 1-6 tabs · ? help · q quit",
        (Tab::Env, false) => "j/k navigate · Enter show values · 1-6 tabs · / filter · ? help · q quit",
        (Tab::Files, _) => "j/k navigate · 1-6 tabs · / filter · ? help · q quit",
        (Tab::Overview, _) => "j/k navigate · 1-6 tabs · / filter · L lock & quit · ? help · q quit",
    };
    let chunks = Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).split(area);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            status,
            Style::new().fg(Color::Yellow),
        ))),
        chunks[0],
    );
    frame.render_widget(Paragraph::new(hints), chunks[1]);
}

fn render_help(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    let width = area.width.min(78);
    let height = area.height.min(18);
    let popup = Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    };
    frame.render_widget(Clear, popup);
    let lines: Vec<Line> = HELP_LINES
        .iter()
        .enumerate()
        .map(|(index, text)| {
            if index == 0 {
                Line::from(Span::styled(*text, Style::new().bold()))
            } else {
                Line::from(*text)
            }
        })
        .collect();
    let visible = popup.height.saturating_sub(2) as usize;
    clamp_scroll(&mut app.help_offset, lines.len(), visible);
    frame.render_widget(
        Paragraph::new(lines)
            .block(Block::default().borders(Borders::ALL).title(" Help "))
            .wrap(Wrap { trim: true })
            .scroll((app.help_offset as u16, 0)),
        popup,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::state::tests::test_app;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn rendered_with_size(app: &mut App, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| render(frame, app)).unwrap();
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    fn rendered(app: &mut App) -> String {
        rendered_with_size(app, 110, 32)
    }

    #[test]
    fn passwords_are_masked_by_default() {
        let app = &mut test_app();
        let screen = rendered(app);
        assert!(screen.contains("github.com"));
        assert!(!screen.contains("secret-value"));
        assert!(screen.contains('•'));
    }

    #[test]
    fn show_all_reveals_password_data() {
        let app = &mut test_app();
        app.toggle_show_all();
        let screen = rendered(app);
        assert!(screen.contains("secret-value"));
        assert!(screen.contains("hidden-value"));
    }

    #[test]
    fn otp_tab_shows_both_sources() {
        let app = &mut test_app();
        app.tab = Tab::Otp;
        let screen = rendered(app);
        assert!(screen.contains("Example"));
        assert!(screen.contains("github.com"));
        assert!(screen.contains("seed"));
        assert!(screen.contains("entry"));
    }

    #[test]
    fn header_shows_version_and_session_age() {
        let app = &mut test_app();
        app.agent_session = Some(crate::agent::AgentSessionInfo {
            vault_root: crate::config::Config::default()
                .vault
                .path
                .to_string_lossy()
                .into_owned(),
            expires_in_secs: 240,
            ttl_secs: Some(600),
        });
        let screen = rendered(app);
        assert!(screen.contains(&format!("v{}", env!("CARGO_PKG_VERSION"))));
        assert!(screen.contains("unlocked 6m"));
        assert!(screen.contains("4m 0s left"));
    }

    #[test]
    fn overview_renders_counts_instead_of_item_names() {
        let app = &mut test_app();
        app.overview = crate::ui::state::build_overview(
            &app.passwords,
            &app.totps,
            &app.ssh,
            &app.envs,
            &app.files,
        );
        app.rebuild();
        app.tab = Tab::Overview;
        let screen = rendered(app);
        assert!(screen.contains("2 entries"));
        assert!(screen.contains("1 standalone"));
        assert!(screen.contains("2 profiles"));
        assert!(screen.contains("2 encrypted files"));
        assert!(screen.contains("1 key"));
        assert!(!screen.contains("backup.tar"));
        assert!(!screen.contains("ssh/work"));
    }

    #[test]
    fn ssh_env_and_files_tabs_render() {
        let app = &mut test_app();
        app.tab = Tab::Ssh;
        let screen = rendered(app);
        assert!(screen.contains("work"));
        assert!(screen.contains("example.com"));
        assert!(screen.contains("alice"));

        app.tab = Tab::Env;
        let screen = rendered(app);
        assert!(screen.contains("dev"));
        assert!(screen.contains("1 variables"));
        assert!(!screen.contains("env-secret"));

        app.tab = Tab::Files;
        let screen = rendered(app);
        assert!(screen.contains("backup.tar"));
        assert!(screen.contains("note.txt"));
    }

    #[test]
    fn env_values_appear_after_enter() {
        let app = &mut test_app();
        app.tab = Tab::Env;
        assert!(!rendered(app).contains("env-secret"));
        app.env_detail_open = true;
        let screen = rendered(app);
        assert!(screen.contains("env-secret"));
    }

    #[test]
    fn list_scroll_keeps_only_visible_rows() {
        let app = &mut test_app();
        for index in 0..20 {
            app.files.push(format!("file-{index:02}"));
        }
        app.rebuild();
        app.tab = Tab::Files;
        app.files_selected = 21;
        let screen = rendered_with_size(app, 110, 12);
        assert!(screen.contains("file-19"));
        assert!(!screen.contains("backup.tar"));
    }
}
