# hourglass-cli

Rust CLI for Hourglass: reads assignment rejections and notifications, exposes the measured Hourglass API surface, manages schedules, public witnessing cart spreadsheets, cleanup plans, protected AV assignee swaps, and WebAuthn authentication.

## What it does

- reads Hourglass through the official API
- lists declined assignments and notification rows for a date range
- exports, validates and syncs public witnessing cart spreadsheets
- builds cleanup plans and protected AV assignee swaps
- supports static tokens or automatic token renewal with WebAuthn
- generates a typed CLI command for all 343 measured API endpoints

## Requirements

- Rust 1.100+ for local development
- Hourglass authentication, either:
  - one valid `HOURGLASS_XSRF_TOKEN` + `HOURGLASS_HGLOGIN_COOKIE` pair, or
  - persisted token files plus WebAuthn credentials from the browser bootstrap flow
- Chromium/Chrome available when you use the interactive authentication utilities

## Quickstart

1. Copy the environment template and fill the Hourglass session values.

   ```bash
   cp .env.example .env
   ```

   ```env
   HOURGLASS_XSRF_TOKEN=your_xsrf_token
   HOURGLASS_HGLOGIN_COOKIE=your_hglogin_cookie
   ```

2. Build and bootstrap authentication.

   ```bash
   make build
   make setup-auth
   ```

   `setup-auth` opens Chrome once so you can sign in with Google, then writes `auth-tokens.json` and `webauthn-credentials.json` under `~/.hourglass-cli/`. Keep that directory on persistent storage. The alternative interactive extractor is `make save-tokens`; unattended renewal is `make token-refresh` using the stored WebAuthn credential.

3. Use the CLI.

   ```bash
   ./target/release/hourglass auth status
   ./target/release/hourglass users --json
   ```

### Docker

```bash
docker build --build-arg APP_VERSION=dev -t hourglass-cli:latest .
docker run --rm --env-file .env hourglass-cli:latest --help
```

## Binaries

The workspace builds four binaries from `crates/hourglass/src/bin/`:

- `hourglass` — CLI over the generated API surface, schedules, cart sheets, cleanup, and auth helpers
- `save-tokens` — interactive visible-Chrome cookie extraction
- `token-refresh` — unattended token validation or renewal
- `setup-auth` — interactive visible-Chrome bootstrap, WebAuthn registration, token persistence, optional SCP upload

### hourglass-cli

Read commands emit JSON. Mutating HTTP methods and send/publish/notify paths stay blocked unless the explicit flag for that surface is set: `HOURGLASS_ALLOW_SEND=1`, `HOURGLASS_ALLOW_ASSIGN=1`, or `HOURGLASS_ALLOW_CART=1`. Keep those flags unset for normal use.

```bash
hourglass auth status
hourglass auth login
hourglass auth webauthn
hourglass auth bootstrap-firefox --profile FIREFOX_PROFILE --tokens-out FILE
hourglass users --json
hourglass schedule mm --from 2026-03-01 --to 2026-03-31 --json
hourglass schedule av --from 2026-03-01 --to 2026-03-31 --json
hourglass schedule wm --from 2026-03-01 --to 2026-03-31 --json
hourglass schedule notifications --from 2026-03-01 --to 2026-03-31 --json
hourglass schedule privileges --json
hourglass schedule check-rules --json
```

Generated endpoint commands cover the measured API surface:

```bash
hourglass scheduling                 # list the 174 scheduling actions
hourglass fsreport get-users         # GET executes directly
hourglass scheduling save-put-1 --param id=9 --body @body.json
hourglass scheduling save-put-1 --param id=9 --body @body.json --yes
hourglass api auth delete-passkey --param pkId=7 --yes
hourglass parity --json
```

### Public witnessing cart spreadsheet

The spreadsheet has the columns `local,data,inicio,fim,publicador1,publicador2`. `.xlsx` files are converted through LibreOffice, so `soffice` must be installed.

```bash
# Export a month, one row per location and hour
hourglass schedule cart export --from 2026-12 --to 2026-12 --file ~/Documents/hourglass/dezembro.csv

# Compare the spreadsheet with Hourglass
hourglass schedule cart sync --file ~/Documents/hourglass/dezembro.xlsx

# Apply creates, updates and (with --prune) deletes to match the sheet
HOURGLASS_ALLOW_CART=1 hourglass schedule cart sync --file ~/Documents/hourglass/dezembro.xlsx --apply --prune

# Copy the latest week of one month across another month
hourglass schedule cart copy --from 2026-11 --to 2026-12

# Validate a model CSV
hourglass schedule cart import --file crates/hourglass/fixtures/cart-template.csv
```

`sync` always previews first. Without `--apply` nothing is written; without `--prune` nothing is deleted. The manual helper script lives at `crates/hourglass/scripts/cart-sync.sh` (commonly installed as `hourglass-cart-sync`); it is intentionally not wired to a timer.

### Protected assignee swap

AV slot only; never publish/notify/send:

```bash
# Preview before/after and capture the confirm token
hourglass assign swap --slot 12345 --to 67890 --from 2026-03-01 --until 2026-03-31 --dry-run --json

# Apply only with the separate flag and matching confirm token
HOURGLASS_ALLOW_ASSIGN=1 hourglass assign swap --slot 12345 --to 67890 \
  --from 2026-03-01 --until 2026-03-31 --confirm '<token-from-dry-run>'
```

`--to` accepts a user id or an exact display name. Omit `--from`/`--until` to search a default window (30 days back through one year ahead). The token is bound to slot, current assignee, target assignee, and slot version.

### Cleanup plans

```bash
hourglass cleanup history --from 2026-02-01 --to 2026-02-28 --types video --json
hourglass cleanup plan --month 2026-03 --rules rules.json --types video --history-months 3 --json
HOURGLASS_ALLOW_ASSIGN=1 hourglass cleanup plan --month 2026-03 --rules rules.json \
  --types video --history-months 3 --apply --confirm '<token>'
```

### API parity

[`crates/hourglass/parity/README.md`](crates/hourglass/parity/README.md) documents the measured site surface, generation rules, and the offline conformance harness:

```bash
cargo xtask parity check
cargo run -q -p hourglass --bin hourglass -- parity
```

## Development

```bash
make fmt-check
make lint
make doc
make complexity
make coverage
make test
make build
make parity
make ci-local
make hooks
```

`make doc` requires documentation for every public and private item and runs `cargo doc` with warnings denied. `make coverage` enforces 100 percent line and function coverage with `cargo llvm-cov`. `make complexity` checks cyclomatic, cognitive, and function-length limits with `rust-code-analysis-cli`; Clippy enforces cognitive complexity and function-length thresholds. `make hooks` installs the repository pre-commit hook in `.githooks/pre-commit`, which runs `make precommit` before every commit.

The CI checks run formatting, clippy with warnings denied, documentation, complexity, coverage, workspace tests, generated parity drift, and a full build.

## Project layout

```text
crates/hourglass/src/bin/       four binary entrypoints
crates/hourglass/src/hg/        Hourglass typed client, analyzer, enrich, PW/cart helpers, cleanup, assign swap
crates/hourglass/src/auth/      WebAuthn registration/assertion, Chrome CDP fallback, token manager
crates/hourglass/src/cart.rs    spreadsheet parse/build/copy/sync
crates/hourglass/src/api/       generated endpoint registry (343 endpoints)
crates/hourglass/parity/        measured endpoint catalog, contracts, report, parity docs
crates/hourglass/fixtures/      fixture guide and cart template
crates/hourglass/scripts/       manual cart-sync helper
crates/xtask/                   parity scan/gen/check, CI gate and catalog tooling
```

## Additional project docs

- `AGENTS.md` for the repository map and invariants
- [`crates/hourglass/parity/README.md`](crates/hourglass/parity/README.md) for the endpoint parity contract and offline conformance harness

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE). See [LICENSE](LICENSE).
