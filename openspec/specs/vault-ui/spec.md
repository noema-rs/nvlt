# vault-ui Specification

## Purpose

Defines the full-screen vault browser exposed as `nvlt ui`.

## Requirements

### Requirement: Browser tabs
The browser SHALL expose six views: passwords, OTP codes, SSH keys, env profiles, files, and an overview. Tabs SHALL switch with `Tab`/`Shift+Tab`, `l`/`h`, or the number keys `1`–`6`. It SHALL allow filtering and reloading, and SHALL NOT add, edit, delete, or export entries in plaintext.

#### Scenario: All password entries visible
- **WHEN** the user opens the passwords view with a vault containing several `(domain, username)` entries
- **THEN** every entry is listed with its domain, username, and whether it has TOTP and extra fields

#### Scenario: Horizontal and numbered tab navigation
- **WHEN** the user presses `l` or `h`, or a digit from `1` to `6`
- **THEN** the next/previous tab or the tab with that number becomes active

#### Scenario: No mutation
- **WHEN** the user presses navigation, filter, show, or copy keys
- **THEN** no vault file is rewritten and no entry is modified, except for the tracked paths written by explicit SSH activation

### Requirement: Masked secrets
Password values, notes, and custom-field values SHALL be hidden by default. The `s` key SHALL toggle display of all password data at once and SHALL NOT reveal TOTP seeds or alter TOTP codes. Filtering SHALL match only domain, username, and field names, never secret values.

#### Scenario: Show all password data
- **WHEN** the user presses `s`
- **THEN** every password entry's password, notes, and field values are displayed

#### Scenario: Show does not disclose TOTP seeds
- **WHEN** the user presses `s` while any tab is active
- **THEN** no TOTP seed is displayed and the OTP view keeps showing only current codes

#### Scenario: Filter does not disclose values
- **WHEN** the user types a fragment of a password or field value into the filter
- **THEN** no entry is matched because of that fragment

### Requirement: Live TOTP view
The OTP view SHALL show current codes from both standalone seeds and TOTP seeds embedded in password entries, and SHALL update codes and their countdown at least once per second.

#### Scenario: Both sources merged
- **WHEN** the vault has one standalone TOTP seed and one password entry with an embedded seed
- **THEN** both codes appear in the OTP view with their remaining seconds and source

### Requirement: Scrollable views
Every list and detail pane SHALL scroll so that all rows remain reachable on short terminals. Movement keys SHALL keep the selected row visible, and a focused detail pane SHALL scroll with `j`/`k` instead of moving the list selection. The help popup SHALL also be scrollable.

#### Scenario: Long list on a short terminal
- **WHEN** a tab contains more entries than fit on screen and the user moves the selection past the visible window
- **THEN** the window scrolls and the selected row stays visible

#### Scenario: Details focus
- **WHEN** the user presses `d` on Passwords or Env and then `j`/`k`
- **THEN** only the details pane scrolls; pressing `d` again returns focus to the list

### Requirement: SSH, env and file views
The SSH view SHALL list registered key names with optional host/user metadata and activation status; pressing `Enter` SHALL activate the selected key under `~/.ssh`, using the same paths and permissions as `nvlt ssh activate`. The env view SHALL list profiles with their variable counts and SHALL display the selected profile's values only after `Enter`. The files view SHALL list the names of stored files only, without decrypting their contents.

#### Scenario: Activate an SSH key
- **WHEN** the user selects an SSH entry and presses `Enter`
- **THEN** its key material is installed under `~/.ssh`, the tracked paths are saved in `ssh.age`, and the status line reports the result

#### Scenario: Reveal env values
- **WHEN** the user presses `Enter` on an env profile
- **THEN** its variable names and values appear in a scrollable detail pane; `Esc` hides them again

### Requirement: Overview metadata only
The overview SHALL group entries by type and show one count per type: password entries, standalone and embedded TOTP seeds, env profiles/variables, files, and SSH keys/active keys. It SHALL NOT display individual names or secret values.

#### Scenario: SSH entry in overview
- **WHEN** the vault contains an SSH key entry
- **THEN** the overview shows its name and optional host/user metadata but never its private key

### Requirement: Clipboard integration
The browser SHALL copy on `Enter`: the selected password on the Passwords tab, or the current code on the OTP tab. On Passwords, `Shift+Enter` SHALL copy that entry's embedded OTP code; on OTP it SHALL be a no-op. Copy SHALL use the native clipboard on X11 or Wayland. Copied content SHALL be cleared after no more than 30 seconds if it has not been replaced. If the clipboard is unavailable, the browser SHALL show a status message and remain usable.

#### Scenario: Copy and clear
- **WHEN** the user copies a password or code and takes no further clipboard action for 20 seconds
- **THEN** the clipboard is cleared if it still contains the copied value

#### Scenario: Clipboard unavailable
- **WHEN** no native clipboard service can be initialized
- **THEN** the UI remains open and reports that copying is unavailable

### Requirement: Session and terminal safety
Unlock SHALL happen before raw mode is enabled, reusing the cached agent session when present. On exit the terminal SHALL be restored. The browser SHALL NOT write plaintext to disk or stdout or log secret values, except for the explicit SSH activation described above. The header SHALL show the version and either the cached session's idle/remaining time or the time the browser has been open.

#### Scenario: Reuse agent session
- **WHEN** a valid agent session exists and the user runs `nvlt ui`
- **THEN** no master password or key path prompt is shown

#### Scenario: Exit restores terminal
- **WHEN** the user quits the browser with `q`, Esc, or Ctrl+C
- **THEN** raw mode and the alternate screen are disabled before the process exits
