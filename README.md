# Hourglass Rejections CLI

Lightweight Rust automation that checks Hourglass for rejected assignments, stores operational history in SQLite or PostgreSQL, and delivers notifications through a Telegram bot with per-user preferences. A typed CLI exposes the measured Hourglass API surface, assignment schedules, public witnessing cart spreadsheets, cleanup plans, and WebAuthn authentication.

## What it does

- reads Hourglass through the official API
- sends Telegram notifications only when there are new changes
- lets each user choose which sections they want to follow
- persists preferences and rejection history in the configured database
- supports static tokens or automatic token renewal with WebAuthn
- generates a typed CLI command for all 343 measured API endpoints

This repository is a good fit if you want a self-hosted monitor for Hourglass rejections with a bot interface. It is a bad fit if you need a generic browser scraper or a multi-tenant SaaS service.

## Requirements

- Rust 1.85+ for local development
- Telegram bot token from [@BotFather](https://t.me/BotFather)
- Hourglass authentication, either:
  - one valid `HOURGLASS_XSRF_TOKEN` + `HOURGLASS_HGLOGIN_COOKIE` pair for automatic first-start bootstrap, or
  - persisted token files plus WebAuthn credentials from the Google bootstrap flow
- Chromium/Chrome available when you use the interactive authentication utilities

## Quickstart

### Option 1: bootstrap automatic renewal from token and cookie

1. Copy the environment template.

   ```bash
   cp .env.example .env
   ```

2. Fill at least these variables in `.env`:

   ```env
   TELEGRAM_BOT_TOKEN=your_bot_token
   TELEGRAM_WHITELIST=123456789
   HOURGLASS_XSRF_TOKEN=your_xsrf_token
   HOURGLASS_HGLOGIN_COOKIE=your_hglogin_cookie
   ```

3. Build and start the daemon.

   ```bash
   make build
   make run
   ```

With `AUTO_REFRESH_TOKENS=true` (the default), a valid token/cookie pair is used only to register a WebAuthn credential on the first start. The daemon then obtains fresh cookies without Chrome and stores the credential and renewed tokens under `~/.hourglass-cli/`. Success means the logs contain `registered WebAuthn credential` followed by `WebAuthn authentication succeeded`, and the bot is ready to accept `/start`.

Keep that directory on persistent storage. If the directory is discarded on every deploy, Hourglass receives a new passkey on every start.

### Option 2: bootstrap from a visible browser

If this will run on a VPS or long-lived container, generate persisted auth files first:

```bash
make setup-auth
```

That command opens a normal Chrome window so you can sign in with Google once, then it creates `auth-tokens.json` and `webauthn-credentials.json` under `~/.hourglass-cli/`. After that first bootstrap, the daemon renews access automatically in headless mode by preferring the stored WebAuthn credential and retrying once if Hourglass invalidates the session early. `CHROME_PROFILE_DIR` remains an optional fallback when you want to reuse the persisted browser profile as well.

Use this alternative when the token/cookie pair is already expired or unavailable. For VPS use, copy at least these files to the server and keep them persistent across restarts:

- `~/.hourglass-cli/auth-tokens.json`
- `~/.hourglass-cli/webauthn-credentials.json`
- optional fallback: `~/.hourglass-cli/chrome-profile/`

Then point `TOKENS_PATH`, `WEBAUTHN_CREDENTIALS_PATH`, and optionally `CHROME_PROFILE_DIR` at those files before starting the daemon.

### Docker Compose

```bash
# On a workstation with a visible Chrome/Chromium session:
make setup-auth
make copy-to-vps VPS=user@your-seedbox

# On the seedbox, import both files into the persistent Docker volume:
AUTH_SOURCE_DIR="$HOME/.hourglass-cli" docker compose --profile bootstrap run --rm auth-bootstrap

# Copy .env.example to .env and set a strong, persistent POSTGRES_PASSWORD,
# along with the required Telegram and Hourglass credentials.
export APP_VERSION="$(git describe --always --dirty)"
export GIT_COMMIT="$(git rev-parse --short=12 HEAD)"
docker compose build --pull --no-cache cli
docker compose up -d cli
```

The default compose file starts the main `cli` service with a persisted authentication volume and requires `POSTGRES_PASSWORD` in `.env`; reuse the same value while the PostgreSQL volume exists. When valid Hourglass token/cookie variables are present, a fresh deployment creates its WebAuthn credential directly from that session; importing files is optional. Leave `CHROME_PROFILE_DIR` unset unless you also imported a previously authenticated browser profile.

For an existing `postgres_data` volume whose database still uses a previous password, set both the new `POSTGRES_PASSWORD` and the current `POSTGRES_OLD_PASSWORD` in `.env` before starting `cli`. The `db-password-migrate` service updates the `hourglass` role in place and verifies the new password before `cli` starts. After it completes successfully, remove `POSTGRES_OLD_PASSWORD` from `.env`. Do not delete the volume; no data reset is required.

The main service already renews tokens automatically. The optional `autorefresh` profile should only be used when `AUTO_REFRESH_TOKENS=false`, so two processes do not renew the same files concurrently:

```bash
AUTO_REFRESH_TOKENS=false docker compose --profile autorefresh up -d
```

The container health check reports whether the `cli` daemon is alive. Authentication readiness is intentionally separate: token and cookie may come from environment variables before the persistent token file is created, while renewal failures remain visible in the application logs.

Keep exactly one running `cli` instance for each Telegram bot token. Telegram long polling permits only one `getUpdates` consumer, so a second replica or a local daemon using the production token will cause HTTP 409 conflicts. Use the automated test suite or a separate development bot token for local validation, and keep the Coolify replica count at one.

## Configuration

The full variable list lives in `.env.example`. In practice, these are the keys most people need first:

```env
TELEGRAM_BOT_TOKEN=your_bot_token
TELEGRAM_WHITELIST=123456789
HOURGLASS_XSRF_TOKEN=your_xsrf_token
HOURGLASS_HGLOGIN_COOKIE=your_hglogin_cookie

# Files created automatically from the initial token/cookie pair.
# They must live on persistent storage in a VPS/container.
TOKENS_PATH=/home/user/.hourglass-cli/auth-tokens.json
WEBAUTHN_CREDENTIALS_PATH=/home/user/.hourglass-cli/webauthn-credentials.json
# CHROME_PROFILE_DIR is only an optional browser-profile fallback.

DB_TYPE=postgres
DATABASE_URL=postgres://user:password@host:5432/postgres

OTEL_EXPORTER_OTLP_ENDPOINT=https://otel.example.com
OTEL_EXPORTER_OTLP_HEADERS=Authorization=Bearer token,stream-name=default
OTEL_SERVICE_NAME=hourglass-rejections-cli
OTEL_SERVICE_VERSION=1.0.0
LOG_LEVEL=info
TZ=America/Sao_Paulo
```

`TELEGRAM_WHITELIST` contains only the administrator's Telegram Chat ID. The administrator is the only user configured through the environment and is always authorized. From Telegram, use `/allow <chat_id>` to authorize a non-admin user, `/deny <chat_id>` to revoke access, and `/users` to list authorized users. These permissions are persisted in the configured database and survive restarts.

Important notes:

- `AUTO_REFRESH_TOKENS` defaults to `true`.
- when Hourglass returns `401`, the client forces one fresh renewal before failing the run.
- database schema is created automatically on startup when missing
- OpenTelemetry export is optional; logs and counters are exported best-effort over OTLP/HTTP

## Telegram bot commands

| Command | Purpose |
| --- | --- |
| `/start` | Show the welcome message |
| `/configure` | Choose which sections each user follows |
| `/status` | Show current preferences |
| `/stats` | Show bot statistics |
| `/whoami` | Show account details |
| `/language` | Change the bot language |
| `/help` | List available commands |
| `/checknow` | Trigger an immediate check |
| `/allow <chat_id>` | Authorize a user (administrator only) |
| `/deny <chat_id>` | Revoke a user's access (administrator only) |
| `/users` | List authorized users (administrator only) |

## Binaries

The workspace builds five binaries from `crates/hourglass/src/bin/`:

- `cli` — Telegram bot and scheduler daemon; `-once` currently reports `runOnce not implemented`
- `hourglass` — CLI over the generated API surface, schedules, cart sheets, cleanup, and auth helpers
- `save-tokens` — interactive visible-Chrome cookie extraction
- `token-refresh` — unattended token validation or renewal
- `setup-auth` — interactive visible-Chrome bootstrap, WebAuthn registration, token persistence, optional SCP upload

### Hourglass CLI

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
hourglass schedule cart import --file docs/carrinho-modelo.csv
```

`sync` always previews first. Without `--apply` nothing is written; without `--prune` nothing is deleted. The manual helper script lives at `scripts/cart-sync.sh` (commonly installed as `hourglass-cart-sync`); it is intentionally not wired to a timer.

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

`PARITY.md` documents the measured site surface, generation rules, and the offline conformance harness:

```bash
cargo xtask parity check
cargo run -q -p hourglass --bin hourglass -- parity
```

## Development

```bash
make fmt-check
make lint
make test
make build
make parity
make ci-local
```

The CI checks run formatting, clippy with warnings denied, workspace tests, generated parity drift, and a full build.

## Project layout

```text
crates/hourglass/src/bin/       five binary entrypoints
crates/hourglass/src/hg/        Hourglass typed client, analyzer, enrich, PW/cart helpers, cleanup, assign swap
crates/hourglass/src/auth/      WebAuthn registration/assertion, Chrome CDP fallback, token manager
crates/hourglass/src/preferences/ SQLite/PostgreSQL store, manager, factory
crates/hourglass/src/notify/    Telegram API/notifier and Resend email notifier
crates/hourglass/src/bot/       BotRunner and manual-check orchestration
crates/hourglass/src/cart.rs    spreadsheet parse/build/copy/sync
crates/hourglass/src/scheduler.rs periodic analysis and notification dispatch
crates/hourglass/src/api/       generated endpoint registry (343 endpoints)
crates/hourglass/locales/       embedded en, pt-BR, es, fr messages
xtask/                          parity scan/gen/check and catalog tooling
parity/                         measured endpoint catalog and contracts
```

## Additional project docs

- `AGENTS.md` for the repository map and invariants
- `PARITY.md` for the endpoint parity contract and offline conformance harness

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE). See [LICENSE](LICENSE).
