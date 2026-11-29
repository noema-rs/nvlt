## ADDED Requirements

### Requirement: Read-only tabs
The browser SHALL expose three views: passwords, OTP codes, and an overview. It SHALL allow filtering and reloading, and SHALL NOT add, edit, delete, or export entries in plaintext.

#### Scenario: All password entries visible
- **WHEN** the user opens the passwords view with a vault containing several `(domain, username)` entries
- **THEN** every entry is listed with its domain, username, and whether it has TOTP and extra fields

### Requirement: Masked secrets
Password values, notes, and custom-field values SHALL be hidden by default. The user SHALL be able to reveal only the selected entry, and the value SHALL be hidden again automatically no later than 10 seconds later. Filtering SHALL match only domain, username, and field names, never secret values.

#### Scenario: Reveal one entry
- **WHEN** the user selects an entry and presses Enter
- **THEN** only that entry's password, notes, and field values are displayed

#### Scenario: Filter does not disclose values
- **WHEN** the user types a fragment of a password or field value into the filter
- **THEN** no entry is matched because of that fragment

### Requirement: Live TOTP view
The OTP view SHALL show current codes from both standalone seeds and TOTP seeds embedded in password entries, and SHALL update codes and their countdown at least once per second.

#### Scenario: Both sources merged
- **WHEN** the vault has one standalone TOTP seed and one password entry with an embedded seed
- **THEN** both codes appear in the OTP view with their remaining seconds and source

### Requirement: Overview metadata only
The overview SHALL list names and counts for password entries, standalone TOTP seeds, environment profiles, files, and SSH keys. It SHALL NOT display environment variable values or private key material.

#### Scenario: SSH entry in overview
- **WHEN** the vault contains an SSH key entry
- **THEN** the overview shows its name and optional host/user metadata but never its private key

### Requirement: Clipboard integration
The browser SHALL copy the selected password or TOTP code to the native clipboard on user request. Copied content SHALL be cleared after no more than 30 seconds if it has not been replaced. If the clipboard is unavailable, the browser SHALL show a status message and remain usable.

#### Scenario: Copy and clear
- **WHEN** the user copies a password and takes no further clipboard action for 20 seconds
- **THEN** the clipboard is cleared if it still contains the copied value

### Requirement: Session and terminal safety
Unlock SHALL happen before raw mode is enabled, reusing the cached agent session when present. On exit the terminal SHALL be restored. The browser SHALL NOT write plaintext to disk or stdout or log secret values.

#### Scenario: Reuse agent session
- **WHEN** a valid agent session exists and the user runs `nvlt ui`
- **THEN** no master password or key path prompt is shown
