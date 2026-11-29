use std::path::Path;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use secrecy::SecretString;
use vault_envs::{EnvVault, ProfileStore};
use vault_files::FileVault;
use vault_passwords::{Entry, PasswordStore};
use vault_ssh::SshStore;
use vault_totp::TotpStore;

use crate::agent::{self, AgentSessionInfo};
use crate::error::CliError;
use crate::paths::VaultLayout;
use crate::ssh_cmd;

use super::clipboard::Clipboard;

pub const HELP_LINES: &[&str] = &[
    "Keys",
    "1-6              jump to tab",
    "Tab / Shift+Tab  switch tab",
    "l / h            next / previous tab",
    "j / k or arrows  move selection (scroll in a focused detail pane)",
    "PgUp / PgDn      move a page at a time",
    "/                filter current tab (Enter keeps, Esc clears)",
    "s                show/hide all password data (TOTP codes unchanged)",
    "d                focus / unfocus the details pane",
    "Enter            copy password/code, show env values, or activate SSH key",
    "Shift+Enter      copy embedded OTP on Passwords; no-op elsewhere",
    "r                reload stores from disk",
    "L                lock the agent session and quit",
    "?                close this help",
    "q / Esc          quit (Esc closes an open detail pane first)",
    "",
    "Password values, notes and custom fields stay masked until you press s.",
    "Clipboard content is cleared after 20s if it was not replaced.",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Passwords,
    Otp,
    Ssh,
    Env,
    Files,
    Overview,
}

impl Tab {
    pub const ALL: [Tab; 6] = [
        Tab::Passwords,
        Tab::Otp,
        Tab::Ssh,
        Tab::Env,
        Tab::Files,
        Tab::Overview,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Tab::Passwords => "Passwords",
            Tab::Otp => "OTP",
            Tab::Ssh => "SSH",
            Tab::Env => "Env",
            Tab::Files => "Files",
            Tab::Overview => "Overview",
        }
    }

    pub fn from_index(index: usize) -> Option<Self> {
        Self::ALL.get(index).copied()
    }

    pub fn index(self) -> usize {
        Self::ALL.iter().position(|tab| *tab == self).unwrap_or(0)
    }

    fn next(self) -> Self {
        Self::from_index((self.index() + 1) % Self::ALL.len()).unwrap_or(Tab::Passwords)
    }

    fn prev(self) -> Self {
        let index = if self.index() == 0 {
            Self::ALL.len() - 1
        } else {
            self.index() - 1
        };
        Self::from_index(index).unwrap_or(Tab::Overview)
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvEntry {
    pub name: String,
    pub store: Option<ProfileStore>,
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
    pub ssh: SshStore,
    pub envs: Vec<EnvEntry>,
    pub files: Vec<String>,
    pub otp_rows: Vec<OtpRow>,
    pub password_rows: Vec<usize>,
    pub ssh_rows: Vec<usize>,
    pub env_rows: Vec<usize>,
    pub file_rows: Vec<usize>,
    pub overview: Vec<OverviewRow>,
    pub overview_rows: Vec<usize>,
    pub tab: Tab,
    pub filter: String,
    pub filter_active: bool,
    pub password_selected: usize,
    pub password_offset: usize,
    pub otp_selected: usize,
    pub otp_offset: usize,
    pub ssh_selected: usize,
    pub ssh_offset: usize,
    pub env_selected: usize,
    pub env_offset: usize,
    pub files_selected: usize,
    pub files_offset: usize,
    pub overview_selected: usize,
    pub overview_offset: usize,
    pub detail_focus: bool,
    pub detail_offset: usize,
    pub env_detail_open: bool,
    pub help: bool,
    pub help_offset: usize,
    pub status: String,
    pub agent_session: Option<AgentSessionInfo>,
    pub opened_at: Instant,
    layout: VaultLayout,
    data_key: SecretString,
    last_session_check: Instant,
    show_all: bool,
}

/// Keeps `selected` inside the window shown on screen.
pub fn fit_scroll(offset: &mut usize, selected: usize, len: usize, visible: usize) {
    let visible = visible.max(1);
    let max_offset = len.saturating_sub(visible);
    *offset = if selected < *offset {
        selected.min(max_offset)
    } else if selected.saturating_sub(*offset) >= visible {
        (selected + 1).saturating_sub(visible).min(max_offset)
    } else {
        (*offset).min(max_offset)
    };
}

pub fn clamp_scroll(offset: &mut usize, len: usize, visible: usize) {
    *offset = (*offset).min(len.saturating_sub(visible.max(1)));
}

impl App {
    pub fn load(layout: &VaultLayout, key: &SecretString) -> Result<Self, CliError> {
        let passwords = PasswordStore::load_path(key, &layout.passwords)?;
        let totps = if layout.totp.is_file() {
            TotpStore::load_path(key, &layout.totp)?
        } else {
            TotpStore::empty()
        };
        let ssh = if layout.ssh.is_file() {
            SshStore::load_path(key, &layout.ssh)?
        } else {
            SshStore::empty()
        };
        let env_vault = EnvVault::new(&layout.envs_dir);
        let mut envs = Vec::new();
        for profile in env_vault.list_profiles()? {
            let store = env_vault.load_profile(&profile, key).ok();
            envs.push(EnvEntry {
                name: profile,
                store,
            });
        }
        let files = FileVault::new(&layout.files_dir).list()?;

        let overview = build_overview(&passwords, &totps, &ssh, &envs, &files);

        let now = Instant::now();
        let mut app = Self {
            passwords,
            totps,
            ssh,
            envs,
            files,
            otp_rows: Vec::new(),
            password_rows: Vec::new(),
            ssh_rows: Vec::new(),
            env_rows: Vec::new(),
            file_rows: Vec::new(),
            overview,
            overview_rows: Vec::new(),
            tab: Tab::Passwords,
            filter: String::new(),
            filter_active: false,
            password_selected: 0,
            password_offset: 0,
            otp_selected: 0,
            otp_offset: 0,
            ssh_selected: 0,
            ssh_offset: 0,
            env_selected: 0,
            env_offset: 0,
            files_selected: 0,
            files_offset: 0,
            overview_selected: 0,
            overview_offset: 0,
            detail_focus: false,
            detail_offset: 0,
            env_detail_open: false,
            help: false,
            help_offset: 0,
            status: "Vault opened. Press s to show password data.".into(),
            agent_session: agent_status_for(&layout.root),
            opened_at: now,
            layout: layout.clone(),
            data_key: key.clone(),
            last_session_check: now,
            show_all: false,
        };
        app.rebuild();
        Ok(app)
    }

    pub fn reload(&mut self, layout: &VaultLayout, key: &SecretString) -> Result<(), CliError> {
        let fresh = Self::load(layout, key)?;
        self.passwords = fresh.passwords;
        self.totps = fresh.totps;
        self.ssh = fresh.ssh;
        self.envs = fresh.envs;
        self.files = fresh.files;
        self.otp_rows = fresh.otp_rows;
        self.password_rows = fresh.password_rows;
        self.ssh_rows = fresh.ssh_rows;
        self.env_rows = fresh.env_rows;
        self.file_rows = fresh.file_rows;
        self.overview = fresh.overview;
        self.overview_rows = fresh.overview_rows;
        self.detail_offset = 0;
        self.clamp_selection();
        self.status = "Vault reloaded from disk.".into();
        Ok(())
    }

    pub fn tick(&mut self, clipboard: &mut Clipboard) {
        clipboard.tick();
        if self.last_session_check.elapsed() >= Duration::from_secs(1) {
            self.last_session_check = Instant::now();
            self.agent_session = agent_status_for(&self.layout.root);
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent, clipboard: &mut Clipboard) -> Action {
        if self.help {
            match key.code {
                KeyCode::Esc | KeyCode::Char('q' | '?') => self.help = false,
                KeyCode::Down | KeyCode::Char('j') => {
                    self.help_offset = self.help_offset.saturating_add(1);
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    self.help_offset = self.help_offset.saturating_sub(1);
                }
                KeyCode::PageDown => self.help_offset = self.help_offset.saturating_add(8),
                KeyCode::PageUp => self.help_offset = self.help_offset.saturating_sub(8),
                _ => {}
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
            KeyCode::Char(c) if ('1'..='6').contains(&c) => {
                let index = usize::from(c as u8 - b'1');
                if let Some(tab) = Tab::from_index(index) {
                    self.select_tab(tab);
                }
            }
            KeyCode::Char('?') => self.help = true,
            KeyCode::Char('/') => {
                self.filter_active = true;
                self.status = "Filtering... Enter to keep, Esc to clear.".into();
            }
            KeyCode::Tab | KeyCode::Char('l') => self.switch_tab(true),
            KeyCode::BackTab | KeyCode::Char('h') => self.switch_tab(false),
            KeyCode::Down | KeyCode::Char('j') => self.move_selection(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_selection(-1),
            KeyCode::PageDown => self.move_selection(10),
            KeyCode::PageUp => self.move_selection(-10),
            KeyCode::Char('s') => self.toggle_show_all(),
            KeyCode::Char('d') => self.toggle_detail_focus(),
            code if is_enter(code) && key.modifiers.contains(KeyModifiers::SHIFT) => {
                self.copy(true, clipboard)
            }
            code if is_enter(code) => self.activate_or_copy(clipboard),
            KeyCode::Char('r') => return Action::Reload,
            KeyCode::Char('L') => return Action::Lock,
            KeyCode::Esc if self.env_detail_open => {
                self.env_detail_open = false;
                self.detail_focus = false;
                self.status = "Env values hidden.".into();
            }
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

    pub fn selected_ssh_entry(&self) -> Option<&vault_ssh::SshEntry> {
        self.ssh_rows
            .get(self.ssh_selected)
            .and_then(|index| self.ssh.list().nth(*index))
    }

    pub fn selected_env_entry(&self) -> Option<&EnvEntry> {
        self.env_rows
            .get(self.env_selected)
            .and_then(|index| self.envs.get(*index))
    }

    pub fn is_revealed(&self, _index: usize) -> bool {
        self.show_all
    }

    pub(crate) fn rebuild(&mut self) {
        let query = self.filter.trim().to_lowercase();

        let mut password_rows: Vec<usize> = self
            .passwords
            .document()
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| matches_password(entry, &query))
            .map(|(index, _)| index)
            .collect();
        password_rows.sort_by(|a, b| {
            let left = &self.passwords.document().entries[*a];
            let right = &self.passwords.document().entries[*b];
            (left.domain.to_lowercase(), left.username.to_lowercase())
                .cmp(&(right.domain.to_lowercase(), right.username.to_lowercase()))
        });
        self.password_rows = password_rows;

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

        let mut ssh_rows: Vec<usize> = self
            .ssh
            .list()
            .enumerate()
            .filter(|(_, entry)| matches_ssh(entry, &query))
            .map(|(index, _)| index)
            .collect();
        ssh_rows.sort_by(|a, b| {
            let left = self.ssh.list().nth(*a).map_or("", |e| e.name.as_str());
            let right = self.ssh.list().nth(*b).map_or("", |e| e.name.as_str());
            left.to_lowercase().cmp(&right.to_lowercase())
        });
        self.ssh_rows = ssh_rows;

        self.env_rows = (0..self.envs.len())
            .filter(|index| {
                query.is_empty() || self.envs[*index].name.to_lowercase().contains(&query)
            })
            .collect();
        self.file_rows = (0..self.files.len())
            .filter(|index| self.files[*index].to_lowercase().contains(&query))
            .collect();
        self.overview_rows = (0..self.overview.len())
            .filter(|index| matches_overview(&self.overview[*index], &query))
            .collect();

        self.clamp_selection();
    }

    fn clamp_selection(&mut self) {
        clamp_index(&mut self.password_selected, self.password_rows.len());
        clamp_index(&mut self.otp_selected, self.otp_rows.len());
        clamp_index(&mut self.ssh_selected, self.ssh_rows.len());
        clamp_index(&mut self.env_selected, self.env_rows.len());
        clamp_index(&mut self.files_selected, self.file_rows.len());
        clamp_index(&mut self.overview_selected, self.overview_rows.len());
    }

    fn select_tab(&mut self, tab: Tab) {
        self.tab = tab;
        self.filter.clear();
        self.detail_focus = false;
        self.detail_offset = 0;
        if tab != Tab::Env {
            self.env_detail_open = false;
        }
        self.rebuild();
    }

    fn switch_tab(&mut self, forward: bool) {
        let tab = if forward {
            self.tab.next()
        } else {
            self.tab.prev()
        };
        self.select_tab(tab);
    }

    fn move_selection(&mut self, delta: isize) {
        if self.detail_focus && self.tab_has_detail() {
            if delta >= 0 {
                self.detail_offset = self.detail_offset.saturating_add(delta as usize);
            } else {
                self.detail_offset = self.detail_offset.saturating_sub(delta.unsigned_abs());
            }
            return;
        }

        let (selected, len) = match self.tab {
            Tab::Passwords => (&mut self.password_selected, self.password_rows.len()),
            Tab::Otp => (&mut self.otp_selected, self.otp_rows.len()),
            Tab::Ssh => (&mut self.ssh_selected, self.ssh_rows.len()),
            Tab::Env => (&mut self.env_selected, self.env_rows.len()),
            Tab::Files => (&mut self.files_selected, self.file_rows.len()),
            Tab::Overview => (&mut self.overview_selected, self.overview_rows.len()),
        };
        if len == 0 {
            return;
        }
        let previous = *selected;
        *selected = (*selected as isize + delta).clamp(0, len as isize - 1) as usize;
        if *selected != previous {
            self.detail_offset = 0;
        }
    }

    fn tab_has_detail(&self) -> bool {
        matches!(self.tab, Tab::Passwords | Tab::Env)
    }

    fn toggle_detail_focus(&mut self) {
        if !self.tab_has_detail() {
            self.status = "No details pane on this tab.".into();
            return;
        }
        self.detail_focus = !self.detail_focus;
        if self.detail_focus && self.tab == Tab::Env {
            self.env_detail_open = true;
        }
        self.status = if self.detail_focus {
            "Details focused. j/k scroll, d returns to the list.".into()
        } else {
            "List focused.".into()
        };
    }

    fn activate_or_copy(&mut self, clipboard: &mut Clipboard) {
        match self.tab {
            Tab::Env => {
                self.env_detail_open = !self.env_detail_open;
                self.detail_focus = self.env_detail_open;
                self.detail_offset = 0;
                self.status = if self.env_detail_open {
                    "Env values shown. j/k scroll, Esc hides.".into()
                } else {
                    "Env values hidden.".into()
                };
            }
            Tab::Ssh => self.activate_selected_ssh(),
            Tab::Files | Tab::Overview => {
                self.status = "Nothing to open on this tab.".into();
            }
            Tab::Passwords | Tab::Otp => self.copy(false, clipboard),
        }
    }

    fn activate_selected_ssh(&mut self) {
        let Some(name) = self.selected_ssh_entry().map(|entry| entry.name.clone()) else {
            self.status = "No SSH entry selected.".into();
            return;
        };
        match ssh_cmd::activate_entry(&mut self.ssh, &self.data_key, &self.layout, &name) {
            Ok(path) => self.status = format!("Activated '{name}' at {}", path.display()),
            Err(err) => self.status = format!("SSH activation failed: {err}"),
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
            _ => None,
        }
    }

    fn copy(&mut self, code_only: bool, clipboard: &mut Clipboard) {
        if self.tab == Tab::Otp && code_only {
            self.status = "Shift+Enter does nothing on the OTP tab.".into();
            return;
        }
        if !matches!(self.tab, Tab::Passwords | Tab::Otp) {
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

fn clamp_index(selected: &mut usize, len: usize) {
    if *selected >= len {
        *selected = len.saturating_sub(1);
    }
}

pub(crate) fn build_overview(
    passwords: &PasswordStore,
    totps: &TotpStore,
    ssh: &SshStore,
    envs: &[EnvEntry],
    files: &[String],
) -> Vec<OverviewRow> {
    let embedded = passwords
        .document()
        .entries
        .iter()
        .filter(|entry| entry.totp.is_some())
        .count();
    let variables: usize = envs
        .iter()
        .filter_map(|entry| entry.store.as_ref())
        .map(|store| store.document().vars.len())
        .sum();
    let unreadable = envs.iter().filter(|entry| entry.store.is_none()).count();
    let active_ssh = ssh
        .list()
        .filter(|entry| !entry.installed_paths.is_empty())
        .count();

    let mut env_detail = format!(
        "{} · {}",
        count_label(envs.len(), "profile", "profiles"),
        count_label(variables, "variable", "variables")
    );
    if unreadable > 0 {
        env_detail.push_str(&format!(" · {unreadable} unreadable"));
    }

    vec![
        OverviewRow {
            label: "passwords".into(),
            detail: count_label(passwords.document().entries.len(), "entry", "entries"),
        },
        OverviewRow {
            label: "totp".into(),
            detail: format!(
                "{} standalone · {} embedded",
                totps.document().entries.len(),
                embedded
            ),
        },
        OverviewRow {
            label: "env".into(),
            detail: env_detail,
        },
        OverviewRow {
            label: "files".into(),
            detail: count_label(files.len(), "encrypted file", "encrypted files"),
        },
        OverviewRow {
            label: "ssh".into(),
            detail: format!(
                "{} · {} active",
                count_label(ssh.list().count(), "key", "keys"),
                active_ssh
            ),
        },
    ]
}

fn count_label(count: usize, singular: &str, plural: &str) -> String {
    if count == 1 {
        format!("1 {singular}")
    } else {
        format!("{count} {plural}")
    }
}

fn agent_status_for(root: &Path) -> Option<AgentSessionInfo> {
    agent::agent_status()
        .ok()
        .flatten()
        .filter(|info| info.vault_root == root.to_string_lossy())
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

fn matches_ssh(entry: &vault_ssh::SshEntry, query: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    entry.name.to_lowercase().contains(query)
        || entry
            .host
            .as_deref()
            .is_some_and(|host| host.to_lowercase().contains(query))
        || entry
            .user
            .as_deref()
            .is_some_and(|user| user.to_lowercase().contains(query))
}

fn matches_overview(row: &OverviewRow, query: &str) -> bool {
    query.is_empty()
        || row.label.to_lowercase().contains(query)
        || row.detail.to_lowercase().contains(query)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::config::Config;
    use chrono::Utc;
    use vault_envs::{EnvProfileDocument, EnvVar};
    use vault_passwords::{ExtraField, PasswordsDocument};
    use vault_ssh::{SshDocument, SshEntry};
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

    fn ssh_entry(name: &str) -> SshEntry {
        SshEntry {
            name: name.into(),
            private_pem: "private-material".into(),
            public_openssh: None,
            host: Some("example.com".into()),
            user: Some("alice".into()),
            installed_paths: Vec::new(),
            created_at: Utc::now(),
        }
    }

    pub(crate) fn test_app() -> App {
        let mut passwords = password_entry("github.com", "alice");
        passwords.totp = Some(vault_passwords::default_embedded_totp("JBSWY3DPEHPK3PXP"));
        let totp = default_entry("Example", "bob", "JBSWY3DPEHPK3PXP")
            .into_entry(Utc::now())
            .unwrap();
        let mut ssh_document = SshDocument::empty();
        ssh_document.entries.push(ssh_entry("work"));
        let mut env_document = EnvProfileDocument::empty("dev");
        env_document.vars.push(EnvVar {
            key: "API_KEY".into(),
            value: "env-secret".into(),
        });
        let now = Instant::now();
        let mut app = App {
            passwords: PasswordStore::from_document(PasswordsDocument {
                version: 2,
                entries: vec![password_entry("zebra.com", "zoe"), passwords],
            }),
            totps: TotpStore::from_document(TotpDocument {
                version: 1,
                entries: vec![totp],
            }),
            ssh: SshStore::from_document(ssh_document),
            envs: vec![
                EnvEntry {
                    name: "dev".into(),
                    store: Some(ProfileStore::from_document(env_document)),
                },
                EnvEntry {
                    name: "broken".into(),
                    store: None,
                },
            ],
            files: vec!["backup.tar".into(), "note.txt".into()],
            otp_rows: Vec::new(),
            password_rows: Vec::new(),
            ssh_rows: Vec::new(),
            env_rows: Vec::new(),
            file_rows: Vec::new(),
            overview: Vec::new(),
            overview_rows: Vec::new(),
            tab: Tab::Passwords,
            filter: String::new(),
            filter_active: false,
            password_selected: 0,
            password_offset: 0,
            otp_selected: 0,
            otp_offset: 0,
            ssh_selected: 0,
            ssh_offset: 0,
            env_selected: 0,
            env_offset: 0,
            files_selected: 0,
            files_offset: 0,
            overview_selected: 0,
            overview_offset: 0,
            detail_focus: false,
            detail_offset: 0,
            env_detail_open: false,
            help: false,
            help_offset: 0,
            status: String::new(),
            agent_session: None,
            opened_at: now,
            layout: VaultLayout::from_config(&Config::default()),
            data_key: SecretString::new("test-key".into()),
            last_session_check: now,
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

    #[test]
    fn tab_navigation_wraps_both_ways() {
        let mut app = test_app();
        let mut clipboard = Clipboard::new();
        app.handle_key(
            KeyEvent::new(KeyCode::Char('h'), KeyModifiers::NONE),
            &mut clipboard,
        );
        assert_eq!(app.tab, Tab::Overview);
        app.handle_key(
            KeyEvent::new(KeyCode::Char('l'), KeyModifiers::NONE),
            &mut clipboard,
        );
        assert_eq!(app.tab, Tab::Passwords);
    }

    #[test]
    fn number_keys_select_each_tab() {
        let mut app = test_app();
        let mut clipboard = Clipboard::new();
        for (digit, tab) in Tab::ALL.iter().enumerate() {
            let digit = char::from(b'1' + digit as u8);
            app.handle_key(
                KeyEvent::new(KeyCode::Char(digit), KeyModifiers::NONE),
                &mut clipboard,
            );
            assert_eq!(app.tab, *tab);
        }
    }

    #[test]
    fn new_tabs_list_ssh_env_and_files() {
        let mut app = test_app();
        assert_eq!(app.ssh_rows.len(), 1);
        assert_eq!(app.selected_ssh_entry().unwrap().name, "work");
        assert_eq!(app.env_rows.len(), 2);
        assert_eq!(app.selected_env_entry().unwrap().name, "dev");
        assert_eq!(app.file_rows.len(), 2);
        assert_eq!(app.files[app.file_rows[app.files_selected]], "backup.tar");
        app.filter = "note".into();
        app.rebuild();
        assert_eq!(app.file_rows.len(), 1);
        assert_eq!(app.files[app.file_rows[app.files_selected]], "note.txt");
    }

    #[test]
    fn overview_groups_counts_by_type() {
        let app = test_app();
        let rows = build_overview(&app.passwords, &app.totps, &app.ssh, &app.envs, &app.files);
        let details: Vec<&str> = rows.iter().map(|row| row.detail.as_str()).collect();
        assert_eq!(
            details,
            vec![
                "2 entries",
                "1 standalone · 1 embedded",
                "2 profiles · 1 variable · 1 unreadable",
                "2 encrypted files",
                "1 key · 0 active",
            ]
        );
    }

    #[test]
    fn d_focuses_details_and_enter_reveals_env_values() {
        let mut app = test_app();
        let mut clipboard = Clipboard::new();
        app.handle_key(
            KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE),
            &mut clipboard,
        );
        assert!(app.detail_focus);
        app.handle_key(
            KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
            &mut clipboard,
        );
        assert_eq!(app.detail_offset, 1);
        app.handle_key(
            KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE),
            &mut clipboard,
        );
        assert!(!app.detail_focus);

        app.select_tab(Tab::Env);
        app.handle_key(
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &mut clipboard,
        );
        assert!(app.env_detail_open);
        assert!(app.detail_focus);
        let values = app
            .selected_env_entry()
            .and_then(|entry| entry.store.as_ref())
            .map(|store| store.document().vars[0].value.clone());
        assert_eq!(values.as_deref(), Some("env-secret"));
        app.handle_key(
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
            &mut clipboard,
        );
        assert!(!app.env_detail_open);
    }

    #[test]
    fn fit_scroll_follows_selection_within_bounds() {
        let mut offset = 0;
        fit_scroll(&mut offset, 9, 12, 5);
        assert_eq!(offset, 5);
        fit_scroll(&mut offset, 1, 12, 5);
        assert_eq!(offset, 1);
        fit_scroll(&mut offset, 11, 12, 5);
        assert_eq!(offset, 7);
        clamp_scroll(&mut offset, 12, 5);
        assert_eq!(offset, 7);
    }
}
