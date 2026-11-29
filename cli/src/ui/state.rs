use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use secrecy::SecretString;
use vault_envs::EnvVault;
use vault_files::FileVault;
use vault_passwords::{Entry, PasswordStore};
use vault_ssh::SshStore;
use vault_totp::TotpStore;

use crate::error::CliError;
use crate::paths::VaultLayout;

use super::clipboard::Clipboard;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Passwords,
    Otp,
    Overview,
}

impl Tab {
    pub const ALL: [Tab; 3] = [Tab::Passwords, Tab::Otp, Tab::Overview];

    pub fn title(self) -> &'static str {
        match self {
            Tab::Passwords => "Passwords",
            Tab::Otp => "OTP",
            Tab::Overview => "Overview",
        }
    }

    fn next(self) -> Self {
        match self {
            Tab::Passwords => Tab::Otp,
            Tab::Otp => Tab::Overview,
            Tab::Overview => Tab::Passwords,
        }
    }

    fn prev(self) -> Self {
        match self {
            Tab::Passwords => Tab::Overview,
            Tab::Otp => Tab::Passwords,
            Tab::Overview => Tab::Otp,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtpSource {
    Standalone,
    Embedded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpRow {
    pub label: String,
    pub account: String,
    pub source: OtpSource,
    pub index: usize,
    pub period: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverviewRow {
    pub label: String,
    pub detail: String,
}

pub enum Action {
    None,
    Quit,
    Lock,
    Reload,
}

pub struct App {
    pub passwords: PasswordStore,
    pub totps: TotpStore,
    pub otp_rows: Vec<OtpRow>,
    pub password_rows: Vec<usize>,
    pub overview: Vec<OverviewRow>,
    pub tab: Tab,
    pub filter: String,
    pub filter_active: bool,
    pub password_selected: usize,
    pub otp_selected: usize,
    pub overview_offset: usize,
    pub help: bool,
    pub status: String,
    show_all: bool,
}

impl App {
    pub fn load(layout: &VaultLayout, key: &SecretString) -> Result<Self, CliError> {
        let passwords = PasswordStore::load_path(key, &layout.passwords)?;
        let totps = if layout.totp.is_file() {
            TotpStore::load_path(key, &layout.totp)?
        } else {
            TotpStore::empty()
        };
        let mut overview = Vec::new();

        overview.push(OverviewRow {
            label: "passwords".into(),
            detail: format!("{} entries", passwords.document().entries.len()),
        });
        overview.push(OverviewRow {
            label: "totp".into(),
            detail: format!("{} standalone seeds", totps.document().entries.len()),
        });

        let env_vault = EnvVault::new(&layout.envs_dir);
        for profile in env_vault.list_profiles()? {
            let detail = match env_vault.load_profile(&profile, key) {
                Ok(store) => format!("{} variables", store.document().vars.len()),
                Err(_) => "unreadable".into(),
            };
            overview.push(OverviewRow {
                label: format!("env/{profile}"),
                detail,
            });
        }

        for name in FileVault::new(&layout.files_dir).list()? {
            overview.push(OverviewRow {
                label: format!("files/{name}"),
                detail: "encrypted file".into(),
            });
        }

        if layout.ssh.is_file() {
            let ssh = SshStore::load_path(key, &layout.ssh)?;
            for entry in ssh.list() {
                let detail = match (&entry.host, &entry.user) {
                    (Some(host), Some(user)) => format!("{user}@{host}"),
                    (Some(host), None) => host.clone(),
                    (None, Some(user)) => format!("user {user}"),
                    (None, None) => "ssh key".into(),
                };
                overview.push(OverviewRow {
                    label: format!("ssh/{}", entry.name),
                    detail,
                });
            }
        }

        let mut app = Self {
            passwords,
            totps,
            otp_rows: Vec::new(),
            password_rows: Vec::new(),
            overview,
            tab: Tab::Passwords,
            filter: String::new(),
            filter_active: false,
            password_selected: 0,
            otp_selected: 0,
            overview_offset: 0,
            help: false,
            status: "Vault opened. Press s to show password data.".into(),
            show_all: false,
        };
        app.rebuild();
        Ok(app)
    }

    pub fn reload(&mut self, layout: &VaultLayout, key: &SecretString) -> Result<(), CliError> {
        let fresh = Self::load(layout, key)?;
        self.passwords = fresh.passwords;
        self.totps = fresh.totps;
        self.otp_rows = fresh.otp_rows;
        self.password_rows = fresh.password_rows;
        self.overview = fresh.overview;
        self.clamp_selection();
        self.status = "Vault reloaded from disk.".into();
        Ok(())
    }

    pub fn tick(&mut self, clipboard: &mut Clipboard) {
        clipboard.tick();
    }

    pub fn handle_key(&mut self, key: KeyEvent, clipboard: &mut Clipboard) -> Action {
        if self.help {
            if matches!(key.code, KeyCode::Esc | KeyCode::Char('q' | '?')) {
                self.help = false;
            }
            return Action::None;
        }

        if self.filter_active {
            match key.code {
                KeyCode::Esc => {
                    self.filter.clear();
                    self.filter_active = false;
                    self.rebuild();
                }
                KeyCode::Enter | KeyCode::Char('\n' | '\r') => self.filter_active = false,
                KeyCode::Backspace => {
                    self.filter.pop();
                    self.rebuild();
                }
                KeyCode::Char(c) => {
                    self.filter.push(c);
                    self.rebuild();
                }
                _ => {}
            }
            return Action::None;
        }

        match key.code {
            KeyCode::Char('?') => self.help = true,
            KeyCode::Char('/') => {
                self.filter_active = true;
                self.status = "Filtering... Enter to keep, Esc to clear.".into();
            }
            KeyCode::Tab | KeyCode::Char('l') => self.switch_tab(true),
            KeyCode::BackTab | KeyCode::Char('h') => self.switch_tab(false),
            KeyCode::Down | KeyCode::Char('j') => self.move_selection(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_selection(-1),
            KeyCode::Char('s') => self.toggle_show_all(),
            code if is_enter(code) && key.modifiers.contains(KeyModifiers::SHIFT) => {
                self.copy(true, clipboard)
            }
            code if is_enter(code) => self.copy(false, clipboard),
            KeyCode::Char('r') => return Action::Reload,
            KeyCode::Char('L') => return Action::Lock,
            KeyCode::Esc if !self.filter.is_empty() => {
                self.filter.clear();
                self.rebuild();
            }
            KeyCode::Esc | KeyCode::Char('q') => return Action::Quit,
            _ => {}
        }
        Action::None
    }

    pub fn current_code(&self, row: &OtpRow) -> Option<(String, u64)> {
        match row.source {
            OtpSource::Standalone => self
                .totps
                .document()
                .entries
                .get(row.index)
                .and_then(|entry| entry.current_code().ok())
                .map(|code| (code.code, code.seconds_remaining)),
            OtpSource::Embedded => self
                .passwords
                .document()
                .entries
                .get(row.index)
                .and_then(|entry| entry.current_totp().ok().flatten())
                .map(|code| (code.code, code.seconds_remaining)),
        }
    }

    pub fn selected_password(&self) -> Option<&Entry> {
        self.password_rows
            .get(self.password_selected)
            .and_then(|index| self.passwords.document().entries.get(*index))
    }

    pub fn selected_password_index(&self) -> Option<usize> {
        self.password_rows.get(self.password_selected).copied()
    }

    pub fn selected_otp_row(&self) -> Option<&OtpRow> {
        self.otp_rows.get(self.otp_selected)
    }

    pub fn is_revealed(&self, _index: usize) -> bool {
        self.show_all
    }

    fn rebuild(&mut self) {
        let query = self.filter.trim().to_lowercase();

        self.password_rows = self
            .passwords
            .document()
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| matches_password(entry, &query))
            .map(|(index, _)| index)
            .collect();
        self.password_rows.sort_by(|a, b| {
            let left = &self.passwords.document().entries[*a];
            let right = &self.passwords.document().entries[*b];
            (left.domain.to_lowercase(), left.username.to_lowercase())
                .cmp(&(right.domain.to_lowercase(), right.username.to_lowercase()))
        });

        self.otp_rows.clear();
        for (index, entry) in self.totps.document().entries.iter().enumerate() {
            if query.is_empty()
                || entry.site.to_lowercase().contains(&query)
                || entry.account.to_lowercase().contains(&query)
            {
                self.otp_rows.push(OtpRow {
                    label: entry.site.clone(),
                    account: entry.account.clone(),
                    source: OtpSource::Standalone,
                    index,
                    period: u64::from(entry.period),
                });
            }
        }
        for (index, entry) in self.passwords.document().entries.iter().enumerate() {
            if entry.totp.is_some() && matches_password(entry, &query) {
                self.otp_rows.push(OtpRow {
                    label: entry.domain.clone(),
                    account: entry.username.clone(),
                    source: OtpSource::Embedded,
                    index,
                    period: u64::from(entry.totp.as_ref().map_or(30, |t| t.period)),
                });
            }
        }
        self.otp_rows.sort_by(|a, b| {
            (a.label.to_lowercase(), a.account.to_lowercase())
                .cmp(&(b.label.to_lowercase(), b.account.to_lowercase()))
        });

        self.clamp_selection();
    }

    fn clamp_selection(&mut self) {
        if self.password_selected >= self.password_rows.len() {
            self.password_selected = self.password_rows.len().saturating_sub(1);
        }
        if self.otp_selected >= self.otp_rows.len() {
            self.otp_selected = self.otp_rows.len().saturating_sub(1);
        }
        if self.overview_offset >= self.overview.len() {
            self.overview_offset = self.overview.len().saturating_sub(1);
        }
    }

    fn switch_tab(&mut self, forward: bool) {
        self.tab = if forward {
            self.tab.next()
        } else {
            self.tab.prev()
        };
        self.filter.clear();
        self.rebuild();
    }

    fn move_selection(&mut self, delta: isize) {
        match self.tab {
            Tab::Overview => {
                let next = self.overview_offset as isize + delta;
                self.overview_offset = next
                    .clamp(0, self.overview.len().saturating_sub(1) as isize)
                    .max(0) as usize;
            }
            Tab::Passwords => {
                if self.password_rows.is_empty() {
                    return;
                }
                let next = self.password_selected as isize + delta;
                self.password_selected =
                    next.clamp(0, self.password_rows.len() as isize - 1) as usize;
            }
            Tab::Otp => {
                if self.otp_rows.is_empty() {
                    return;
                }
                let next = self.otp_selected as isize + delta;
                self.otp_selected = next.clamp(0, self.otp_rows.len() as isize - 1) as usize;
            }
        }
    }

    pub fn toggle_show_all(&mut self) {
        self.show_all = !self.show_all;
        self.status = if self.show_all {
            "Showing all password data (TOTP codes unchanged).".into()
        } else {
            "Secrets hidden again.".into()
        };
    }

    fn selected_copy_value(&self, code_only: bool) -> Option<String> {
        match (self.tab, code_only) {
            (Tab::Passwords, false) => self.selected_password().map(|entry| entry.password.clone()),
            (Tab::Passwords, true) => self
                .selected_password()
                .and_then(|entry| entry.current_totp().ok().flatten())
                .map(|code| code.code),
            (Tab::Otp, false) => self
                .selected_otp_row()
                .and_then(|row| self.current_code(row))
                .map(|(code, _)| code),
            (Tab::Otp, true) | (Tab::Overview, _) => None,
        }
    }

    fn copy(&mut self, code_only: bool, clipboard: &mut Clipboard) {
        if self.tab == Tab::Otp && code_only {
            self.status = "Shift+Enter does nothing on the OTP tab.".into();
            return;
        }
        if self.tab == Tab::Overview {
            self.status = "Nothing to copy on this tab.".into();
            return;
        }
        let Some(value) = self.selected_copy_value(code_only) else {
            self.status = "Nothing to copy for this entry.".into();
            return;
        };
        match clipboard.copy(&value) {
            Ok(()) => self.status = "Copied; clipboard clears after 20s.".into(),
            Err(err) => self.status = err,
        }
    }
}

fn is_enter(code: KeyCode) -> bool {
    matches!(code, KeyCode::Enter | KeyCode::Char('\n' | '\r'))
}

fn matches_password(entry: &Entry, query: &str) -> bool {
    let query = query.trim().to_lowercase();
    if query.is_empty() {
        return true;
    }
    entry.domain.to_lowercase().contains(&query)
        || entry.username.to_lowercase().contains(&query)
        || entry
            .fields
            .iter()
            .any(|field| field.key.to_lowercase().contains(&query))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use chrono::Utc;
    use vault_passwords::{ExtraField, PasswordsDocument};
    use vault_totp::{default_entry, TotpDocument};

    fn password_entry(domain: &str, username: &str) -> Entry {
        Entry {
            domain: domain.into(),
            username: username.into(),
            password: "secret-value".into(),
            totp: None,
            notes: String::new(),
            fields: vec![ExtraField {
                key: "Recovery code".into(),
                value: "hidden-value".into(),
            }],
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    pub(crate) fn test_app() -> App {
        let mut passwords = password_entry("github.com", "alice");
        passwords.totp = Some(vault_passwords::default_embedded_totp("JBSWY3DPEHPK3PXP"));
        let totp = default_entry("Example", "bob", "JBSWY3DPEHPK3PXP")
            .into_entry(Utc::now())
            .unwrap();
        let mut app = App {
            passwords: PasswordStore::from_document(PasswordsDocument {
                version: 2,
                entries: vec![password_entry("zebra.com", "zoe"), passwords],
            }),
            totps: TotpStore::from_document(TotpDocument {
                version: 1,
                entries: vec![totp],
            }),
            otp_rows: Vec::new(),
            password_rows: Vec::new(),
            overview: Vec::new(),
            tab: Tab::Passwords,
            filter: String::new(),
            filter_active: false,
            password_selected: 0,
            otp_selected: 0,
            overview_offset: 0,
            help: false,
            status: String::new(),
            show_all: false,
        };
        app.rebuild();
        app
    }

    #[test]
    fn filter_matches_domain_user_and_field_key_only() {
        let entry = password_entry("github.com", "alice");
        assert!(matches_password(&entry, "hub"));
        assert!(matches_password(&entry, "ALICE"));
        assert!(matches_password(&entry, "recovery"));
        assert!(!matches_password(&entry, "secret-value"));
        assert!(!matches_password(&entry, "hidden-value"));
    }

    #[test]
    fn rebuild_merges_and_sorts_both_totp_sources() {
        let mut app = test_app();
        app.rebuild();
        assert_eq!(app.otp_rows.len(), 2);
        assert_eq!(app.otp_rows[0].label, "Example");
        assert_eq!(app.otp_rows[0].source, OtpSource::Standalone);
        assert_eq!(app.otp_rows[1].label, "github.com");
        assert_eq!(app.otp_rows[1].source, OtpSource::Embedded);
        assert_eq!(app.otp_rows[1].period, 30);
    }

    #[test]
    fn filter_narrows_password_rows() {
        let mut app = test_app();
        app.filter = "alice".into();
        app.rebuild();
        assert_eq!(app.password_rows.len(), 1);
        assert_eq!(app.selected_password().unwrap().domain, "github.com");
        assert_eq!(app.otp_rows.len(), 1);
        assert_eq!(app.otp_rows[0].source, OtpSource::Embedded);
    }

    #[test]
    fn selection_is_clamped() {
        let mut app = test_app();
        app.rebuild();
        app.move_selection(50);
        assert_eq!(app.password_selected, 1);
        app.move_selection(-50);
        assert_eq!(app.password_selected, 0);
    }

    #[test]
    fn show_all_reveals_every_password_entry() {
        let mut app = test_app();
        assert!(!app.is_revealed(0));
        assert!(!app.is_revealed(1));
        app.toggle_show_all();
        assert!(app.is_revealed(0));
        assert!(app.is_revealed(1));
        assert_eq!(app.otp_rows.len(), 2);
    }

    #[test]
    fn enter_copies_password_and_shift_enter_copies_embedded_otp() {
        let app = test_app();
        assert_eq!(
            app.selected_copy_value(false).as_deref(),
            Some("secret-value")
        );
        let code = app.selected_copy_value(true).unwrap();
        assert_ne!(code, "secret-value");
        assert_eq!(code.len(), 6);
    }

    #[test]
    fn h_and_l_switch_tabs_but_not_while_filtering() {
        let mut app = test_app();
        let mut clipboard = Clipboard::new();
        app.handle_key(
            KeyEvent::new(KeyCode::Char('l'), KeyModifiers::NONE),
            &mut clipboard,
        );
        assert_eq!(app.tab, Tab::Otp);
        app.handle_key(
            KeyEvent::new(KeyCode::Char('h'), KeyModifiers::NONE),
            &mut clipboard,
        );
        assert_eq!(app.tab, Tab::Passwords);
        app.filter_active = true;
        app.handle_key(
            KeyEvent::new(KeyCode::Char('l'), KeyModifiers::NONE),
            &mut clipboard,
        );
        assert_eq!(app.tab, Tab::Passwords);
        assert_eq!(app.filter, "l");
    }

    #[test]
    fn otp_tab_shift_enter_is_a_no_op() {
        let mut app = test_app();
        app.tab = Tab::Otp;
        app.otp_selected = 0;
        assert!(app.selected_copy_value(false).is_some());
        assert!(app.selected_copy_value(true).is_none());
    }
}
