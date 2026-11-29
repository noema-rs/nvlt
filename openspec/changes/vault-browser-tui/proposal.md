# Proposal: Vault browser TUI

Adds `nvlt ui`, a single read-only full-screen browser over the existing stores, replacing the need to run one command per entry when exploring the vault.

## Scope

- Passwords tab with all `(domain, username)` entries, masked values, `s` show-all, Enter/Shift+Enter copy, filtering and extra fields
- OTP tab merging standalone seeds with embedded password TOTP codes and live countdown
- Overview tab with names/counts for envs, files and SSH keys only
- Native clipboard copy with timed clearing; agent session reuse; terminal restoration
- CLI and OpenSpec documentation updates

## Non-goals

- Add/edit/delete inside the TUI (CLI confirmations remain the only mutation path)
- Plaintext bulk export, environment values, SSH private keys or QR rendering in the terminal
- Multiple vaults and remote sync changes

Reference: INIT.md "Interactive browser (`nvlt ui`)" under CLI.
