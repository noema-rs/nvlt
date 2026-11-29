# Design: Vault browser TUI

## Decisions

- One binary, one `ui` subcommand in `cli`, with tabs instead of separate programs: unlock, configuration, store APIs and error types are reused, and `UnlockSession` fields stay inside the crate.
- `ratatui` + `crossterm` for rendering/events; pinned to the versions compatible with the workspace's pinned `serde`.
- `arboard` with `wayland-data-control` for native clipboard on X11 or Wayland. Initialization is lazy and failures are non-fatal.
- Stores are decrypted once into memory at startup and refreshed only on `r`. The UI keeps indices and metadata; no view-model clones of password values are created.
- Unlock runs before raw mode so existing hidden password prompts and visible key-path prompts are reused unchanged.

## Security and memory lifecycle

- Password values, notes and field values are rendered as masks until `s` shows all of them; TOTP seeds are never displayed and TOTP codes are unaffected.
- Filters compare only domain, username and field names, so typing a secret cannot reveal a match.
- Overview never loads or displays env values or SSH private keys; SSH entries are dropped after names/metadata are collected.
- The clipboard copy is held in a `SecretString` and cleared after 20 seconds if still unchanged.
- No plaintext is persisted, printed to stdout, or logged. Terminal state is restored by a `Drop` guard.

## Risks

- On-screen secrets remain visible to shoulder surfers while `s` show-all is active; pressing `s` again hides them.
- Native clipboard requires an X11 or Wayland desktop session; headless use degrades to a status message.
- Decrypted stores live in process memory for the session lifetime; core dumps are already disabled by the CLI.
