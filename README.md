# nvlt

Secret manager in Rust. Vault data is stored as **age**-encrypted files; unlock combines a **master password** with a **private key file** (age X25519) kept off the machine. A second, strictly offline **backup key** protects `backup.age` and powers `recover`.

## Features

- **Passwords** — `(domain, username)` entries with optional embedded TOTP, notes and custom fields
- **Envs** — encrypted per-profile environment variables, revealed on demand in the browser
- **Files** — encrypt arbitrary files into the vault
- **TOTP** — standalone site seeds, separate from login passwords
- **SSH** — named keys in `ssh.age`; activate/deactivate under `~/.ssh`
- **Browser TUI** — `nvlt ui` with six tabs (Passwords, OTP, SSH, Env, Files, Overview), scrollable lists and details, filtering, clipboard copy, SSH activation and env reveal
- **Age** — `age encrypt` / `decrypt` / `identity` as a thin passthrough over the `age` crate
- **Snapshot** — `system snapshot export` / `import` for `host.age` + `host.pub` in a public git repo
- **Panic** — `nvlt system panic` wipes local ciphertext after confirmation; recovery uses your git snapshot and `nvlt system init --from-snapshot` (keep the backup key offline)

Default vault directory: `~/.nvlt`. Bootstrap config: `~/.config/nvlt/config.toml`. Unlock key files live outside the vault root (USB/offline).

## Quick start

```bash
cargo build --release -p cli    # binary: target/release/nvlt
cargo install --path cli        # optional

nvlt system init
nvlt unlock --for 10m
nvlt pass ls
nvlt ui                # interactive browser (six tabs)
```

New machine with a git clone of the snapshot repo (copy `.nvlt-sync/host.key` from the export machine or use `--identity`, and bring the main unlock key):

```bash
nvlt system init --from-snapshot --path ./my-secrets-repo
nvlt unlock --for 10m
```

To refresh ciphertext only when the main key already works:

```bash
nvlt system snapshot import --path ./my-secrets-repo
```

## Documentation

Usage guide: **[USAGE.md](./USAGE.md)** — `pass`, `totp`, `ssh`, `env`, `files`, `ui`, `age`, unlock, and `system`.

Design, security model, architecture and data formats: **[INIT.md](./INIT.md)** — the project's full technical reference.

Crate-level notes: `core/`, `cli/`, `passwords/`, `envs/`, `files/`, `totp/`, `ssh/` README files.

## Development

```bash
cargo test --workspace
cargo clippy --workspace -- -D warnings
```

Specs: `openspec/specs/` (OpenSpec).

## License

MIT — see workspace `Cargo.toml`.
