use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, Gauge, List, ListItem, Paragraph, Row, Table, Tabs, Wrap,
};
use ratatui::Frame;

use super::state::{App, OtpSource, Tab};

const SELECTED: Style = Style::new().add_modifier(Modifier::REVERSED);

pub fn render(frame: &mut Frame, app: &App) {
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
            Span::raw(" — encrypted vault browser"),
        ])),
        header,
    );

    let selected_tab = match app.tab {
        Tab::Passwords => 0,
        Tab::Otp => 1,
        Tab::Overview => 2,
    };
    frame.render_widget(
        Tabs::new(Tab::ALL.iter().map(|tab| tab.title()))
            .select(selected_tab)
            .highlight_style(Style::new().bold().fg(Color::Cyan).underlined())
            .divider(" │ "),
        tabs,
    );

    match app.tab {
        Tab::Passwords => render_passwords(frame, app, body),
        Tab::Otp => render_otp(frame, app, body),
        Tab::Overview => render_overview(frame, app, body),
    }

    render_footer(frame, app, footer);

    if app.help {
        render_help(frame);
    }
}

fn render_passwords(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::vertical([Constraint::Min(3), Constraint::Length(9)]).split(area);
    let [table_area, detail_area] = [chunks[0], chunks[1]];

    let rows: Vec<Row> = app
        .password_rows
        .iter()
        .enumerate()
        .filter_map(|(row_index, entry_index)| {
            let entry = app.passwords.document().entries.get(*entry_index)?;
            let visible = app.is_revealed(*entry_index);
            let password = if visible {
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
                SELECTED
            } else if visible {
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
                    "-"
                } else {
                    &entry.notes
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
    frame.render_widget(
        Paragraph::new(lines)
            .block(Block::default().borders(Borders::ALL).title(" Details "))
            .wrap(Wrap { trim: true }),
        detail_area,
    );
}

fn render_otp(frame: &mut Frame, app: &App, area: Rect) {
    let chunks = Layout::vertical([Constraint::Min(3), Constraint::Length(3)]).split(area);
    let [table_area, gauge_area] = [chunks[0], chunks[1]];

    let rows: Vec<Row> = app
        .otp_rows
        .iter()
        .enumerate()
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

fn render_overview(frame: &mut Frame, app: &App, area: Rect) {
    let items: Vec<ListItem> = app
        .overview
        .iter()
        .skip(app.overview_offset.min(app.overview.len()))
        .map(|row| {
            ListItem::new(Line::from(vec![
                Span::styled(format!("{:<24}", row.label), Style::new().fg(Color::Cyan)),
                Span::raw(row.detail.clone()),
            ]))
        })
        .collect();
    let list = List::new(items).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Overview (names and counts only, no secret values) "),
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
    let hints = match app.tab {
        Tab::Passwords => "j/k navigate · h/l tabs · / filter · s show all · Enter copy password · Shift+Enter copy OTP · r reload · ? help · q quit",
        Tab::Otp => "j/k navigate · h/l tabs · / filter · Enter copy code · r reload · ? help · q quit",
        Tab::Overview => "j/k scroll · h/l tabs · r reload · L lock & quit · ? help · q quit",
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

fn render_help(frame: &mut Frame) {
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
    let lines = vec![
        Line::from(Span::styled("Keys", Style::new().bold())),
        Line::from("Tab / Shift+Tab   switch tab"),
        Line::from("l / h             next / previous tab"),
        Line::from("j / k or arrows   move selection"),
        Line::from("/                 filter current tab (Enter keeps, Esc clears)"),
        Line::from("s                 show/hide all password data (TOTP codes unchanged)"),
        Line::from("Enter             copy password / current TOTP code"),
        Line::from("Shift+Enter       copy embedded OTP on Passwords; no-op on OTP"),
        Line::from("r                 reload stores from disk"),
        Line::from("L                 lock the agent session and quit"),
        Line::from("?                 close this help"),
        Line::from("q / Esc           quit"),
        Line::from(String::new()),
        Line::from("Password values, notes and custom fields stay masked until you press s."),
        Line::from("Clipboard content is cleared after 20s if it was not replaced."),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .block(Block::default().borders(Borders::ALL).title(" Help "))
            .wrap(Wrap { trim: true }),
        popup,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::state::tests::test_app;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn rendered(app: &App) -> String {
        let mut terminal = Terminal::new(TestBackend::new(110, 32)).unwrap();
        terminal.draw(|frame| render(frame, app)).unwrap();
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }

    #[test]
    fn passwords_are_masked_by_default() {
        let app = test_app();
        let screen = rendered(&app);
        assert!(screen.contains("github.com"));
        assert!(!screen.contains("secret-value"));
        assert!(screen.contains('•'));
    }

    #[test]
    fn show_all_reveals_password_data() {
        let mut app = test_app();
        app.toggle_show_all();
        let screen = rendered(&app);
        assert!(screen.contains("secret-value"));
        assert!(screen.contains("hidden-value"));
    }

    #[test]
    fn otp_tab_shows_both_sources() {
        let mut app = test_app();
        app.tab = Tab::Otp;
        let screen = rendered(&app);
        assert!(screen.contains("Example"));
        assert!(screen.contains("github.com"));
        assert!(screen.contains("seed"));
        assert!(screen.contains("entry"));
    }
}
