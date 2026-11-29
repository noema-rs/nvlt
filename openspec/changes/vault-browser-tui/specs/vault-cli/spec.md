## MODIFIED Requirements

### Requirement: Subcommand structure
The binary **`nvlt`** SHALL expose lifecycle and admin commands under `system`: `init`, `status`, `backup`, `recover`, `rotate`, `snapshot` (with `export` and `import`), `panic`, and `config`. Data commands SHALL stay top level: `pass`, `env`, `files`, `totp`, `ssh`, `ui`, `unlock`, `lock`, and `age` (the `agent` command stays hidden). `nvlt ui` SHALL open the read-only browser specified by `vault-ui`. `nvlt system init --from-snapshot` SHALL accept an optional bundle directory argument and optional `--identity`, prompting interactively when omitted. Snapshot export/import SHALL accept an optional bundle directory argument and prompt for the sync identity key path. Sensitive file paths (snapshot bundle, sync identity, age input/output, unlock keys) SHALL be prompted interactively with visible echo when not passed as arguments, so secrets are less likely to appear in shell history. The CLI SHALL NOT expose `--migrate`. The CLI SHALL NOT provide a `help` subcommand: `--help` works on every command and a bare `nvlt` invocation prints the command list. The CLI SHALL NOT provide `reveal` or `rate-limit` commands. Documentation in INIT.md SHALL use the `nvlt` name and snapshot commands.

#### Scenario: Command list
- **WHEN** the user runs the binary with `--help` or with no arguments
- **THEN** the `system` group and the data commands `pass`, `env`, `files`, `totp`, `ssh`, `ui`, `unlock`, `lock`, and `age` are listed, and no `reveal` or `rate-limit` entries appear

#### Scenario: Browser help
- **WHEN** the user runs `nvlt ui --help`
- **THEN** the command is described as a read-only vault browser
