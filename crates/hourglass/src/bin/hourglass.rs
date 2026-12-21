#![cfg_attr(
    test,
    expect(
        clippy::expect_used,
        reason = "CLI unit tests assert with panicking helpers"
    )
)]

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration as StdDuration;

use chrono::{Duration, Local, Months, NaiveDate, Utc};
use clap::{Args, Parser, Subcommand};
use hourglass::cart;
use hourglass::fs_util::{ensure_private_dir, write_file_mode, write_private_atomic};
use hourglass::hg::assign_swap::{
    assign_swap_version, build_assign_swap_preview, default_assign_swap_range, resolve_user_ref,
};
use hourglass::hg::blocklist::BlocklistPolicy;
use hourglass::hg::cleanup_plan::build_cleanup_plan;
use hourglass::hg::client::Client as HgClient;
use hourglass::hg::enrich::{
    build_wm_schedule, enrich_av_attendants, enrich_declined_notifications,
    enrich_meetings_with_assignments, enrich_privileges, index_users_by_id,
    lookup_optional_user_name, part_titles_from_meetings,
};
use hourglass::models::{AVAttendant, CleanupRules, PWSlotDraft, Tokens};
use hourglass::redact;
use hourglass::session::Session;
use hourglass::{CliError, Error, Result, api, parity, webauthn};
use serde_json::{Map, Value, json};
use sqlx::Row as _;
use subtle::ConstantTimeEq as _;

#[derive(Debug, Parser)]
#[command(
    name = "hourglass",
    version,
    about = "Hourglass automation CLI: generated API calls, schedules, cart sync, cleanup, WebAuthn auth, parity"
)]
struct Cli {
    /// Web origin that serves the API.
    #[arg(
        long,
        global = true,
        env = "HOURGLASS_URL",
        default_value = "https://app.hourglass-app.com"
    )]
    base_url: String,

    /// Machine-readable output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Authentication utilities.
    Auth {
        #[command(subcommand)]
        action: AuthAction,
    },
    /// Declined assignments for a date range.
    Rejections {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        /// Notification type; repeatable. Defaults to the declined feed.
        #[arg(long = "type")]
        kinds: Vec<String>,
    },
    /// Notification rows for a date range.
    Notifications {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        /// Notification type; omit for the unfiltered feed.
        #[arg(long = "type")]
        kind: Option<String>,
    },
    /// Users from GET /fsreport/users.
    Users,
    /// Schedule read commands.
    Schedule {
        #[command(subcommand)]
        action: ScheduleAction,
    },
    /// Protected assignee swap on AV slots.
    Assign {
        #[command(subcommand)]
        action: AssignAction,
    },
    /// Cleanup history and rotation plans.
    Cleanup {
        #[command(subcommand)]
        action: CleanupAction,
    },
    /// Generated endpoints for `scheduling` (174).
    Scheduling {
        #[command(flatten)]
        args: ApiArgs,
    },
    /// Generated endpoints for `fsreport` (85).
    Fsreport {
        #[command(flatten)]
        args: ApiArgs,
    },
    /// Generated endpoints for `smpw` (53).
    Smpw {
        #[command(flatten)]
        args: ApiArgs,
    },
    /// Generated endpoints for `circuit` (10).
    Circuit {
        #[command(flatten)]
        args: ApiArgs,
    },
    /// Generated endpoints for `assistant` (1).
    Assistant {
        #[command(flatten)]
        args: ApiArgs,
    },
    /// Any generated endpoint by resource and slug, `auth` included.
    #[command(name = "api")]
    Call {
        resource: String,
        #[command(flatten)]
        args: ApiArgs,
    },
    /// Compare the measured site surface with the commands and fixtures.
    Parity,
}

#[derive(Debug, Args)]
struct ApiArgs {
    /// Action slug; omit to list the resource's endpoints.
    action: Option<String>,
    /// Path parameter, `key=value`; repeatable.
    #[arg(long = "param", value_parser = pair)]
    param: Vec<(String, String)>,
    /// Query parameter, `key=value`; repeatable.
    #[arg(long = "query", value_parser = pair)]
    query: Vec<(String, String)>,
    /// JSON body: a literal, or `@path` to a file.
    #[arg(long)]
    body: Option<String>,
    /// Print the request without sending it.
    #[arg(long)]
    dry_run: bool,
    /// Execute a write. Reads run without it.
    #[arg(long, conflicts_with = "dry_run")]
    yes: bool,
}

#[derive(Debug, Subcommand)]
enum AuthAction {
    /// Run the `WebAuthn` assertion and persist the renewed cookies.
    Webauthn {
        #[arg(long, env = "WEBAUTHN_CREDENTIALS_PATH")]
        credentials: Option<PathBuf>,
        #[arg(long, env = "WEBAUTHN_TOKENS_PATH")]
        tokens: Option<PathBuf>,
        #[arg(long, env = "TOKENS_PATH")]
        tokens_out: Option<PathBuf>,
    },
    /// Report credential/token presence without printing secret values.
    Status {
        #[arg(long, env = "WEBAUTHN_TOKENS_PATH")]
        tokens: Option<PathBuf>,
    },
    /// Run headless passkey authentication when credentials exist.
    Login,
    /// Export usable Hourglass cookies from a Firefox profile.
    BootstrapFirefox {
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        tokens_out: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ScheduleAction {
    /// Watchtower Meeting read-only schedule.
    Wm {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
    },
    /// Privilege rows with resolved assignee names.
    Privileges,
    /// Not implemented endpoint placeholder.
    Assign {
        #[arg(long)]
        apply: bool,
    },
    /// Not implemented endpoint placeholder.
    Unassign {
        #[arg(long)]
        apply: bool,
    },
    /// Check-rule statuses.
    CheckRules,
    /// Midweek meetings with per-assignment status.
    Mm {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        #[arg(long, default_value_t = 0)]
        lgroup: i64,
    },
    /// AV attendants with resolved assignee names.
    Av {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
    },
    /// Declined notifications enriched with names and substitutes.
    Notifications {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        #[arg(long = "type")]
        kind: Option<String>,
    },
    /// Public witnessing cart spreadsheet commands.
    Cart {
        #[command(subcommand)]
        action: CartAction,
    },
}

#[derive(Debug, Subcommand)]
enum CartAction {
    /// Validate a spreadsheet and preview slots.
    Import {
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        apply: bool,
    },
    /// Repeat the latest source week across a target month.
    Copy {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        apply: bool,
    },
    /// Export a live month to a spreadsheet.
    Export {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        file: Option<String>,
    },
    /// Sync the live month to a spreadsheet.
    Sync {
        #[arg(long)]
        file: Option<String>,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        prune: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AssignAction {
    /// Change only the assignee of one AV slot.
    Swap {
        #[arg(long)]
        slot: Option<i64>,
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        confirm: Option<String>,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long, default_value_t = 0)]
        lgroup: i64,
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Subcommand)]
enum CleanupAction {
    /// List AV history rows filtered by type.
    History {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        types: Option<String>,
    },
    /// Build or apply a deterministic cleanup rotation plan.
    Plan {
        #[arg(long)]
        month: Option<String>,
        #[arg(long)]
        rules: Option<String>,
        #[arg(long)]
        types: Option<String>,
        #[arg(long, default_value_t = 3)]
        history_months: i64,
        #[arg(long, default_value_t = 0)]
        lgroup: i64,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        confirm: Option<String>,
    },
}

struct CliContext {
    base_url: String,
}

fn env_value(key: &str) -> String {
    std::env::var(key).unwrap_or_default()
}

impl CliContext {
    fn hg_client(
        &self,
        tokens_override: Option<String>,
    ) -> std::result::Result<HgClient, CliError> {
        let mut client = HgClient::with_base(&self.base_url)?;
        client.set_blocklist(BlocklistPolicy::from_env());
        let credentials_path = env_value("WEBAUTHN_CREDENTIALS_PATH");
        let tokens_path = tokens_override
            .filter(|value| !value.is_empty())
            .or_else(|| nonempty_env("WEBAUTHN_TOKENS_PATH"))
            .or_else(|| nonempty_env("TOKENS_PATH"));
        let profile_dir = env_value("CHROME_PROFILE_DIR");
        if let Some(path) = &tokens_path {
            client.set_webauthn_tokens_path(path);
        }
        if !profile_dir.is_empty() {
            client.set_browser_profile_dir(&profile_dir);
        }
        if !credentials_path.is_empty() || !profile_dir.is_empty() || tokens_path.is_some() {
            if client.enable_webauthn(&credentials_path, None).is_ok() {
                let _ = client.load_persisted_auth_tokens();
            }
        } else {
            let path = data_dir().join("auth-tokens.json");
            if path.exists() {
                let _ = client.load_tokens_from_file(&path.to_string_lossy());
            }
        }
        Ok(client)
    }
}

fn print_json<T>(value: &T) -> std::result::Result<(), CliError>
where
    T: serde::Serialize,
{
    let raw = serde_json::to_string(value)
        .map_err(|err| CliError::code1(format!("failed to marshal response: {err}")))?;
    println!("{raw}");
    Ok(())
}

fn nonempty_env(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|value| !value.is_empty())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            let _ = error.print();
            return if error.use_stderr() {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            };
        }
    };
    match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("Error: {}", err.message);
            ExitCode::from(err.code)
        }
    }
}

async fn run(cli: Cli) -> std::result::Result<ExitCode, CliError> {
    let ctx = CliContext {
        base_url: cli.base_url.clone(),
    };
    let as_json = cli.json;
    let base = cli.base_url.clone();
    match cli.command {
        Command::Auth { action } => {
            run_auth(&ctx, &base, action).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Rejections { from, to, kinds } => {
            run_rejections(&base, as_json, from, to, &kinds).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Notifications { from, to, kind } => {
            run_notifications(&base, as_json, from, to, kind.as_deref()).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Users => {
            if !as_json {
                eprintln!("Usage: hourglass users --json");
                return Err(CliError::code1("missing --json flag"));
            }
            let client = ctx.hg_client(None)?;
            let users = client
                .get_users()
                .await
                .map_err(|err| CliError::code1(format!("failed to get users: {err}")))?;
            print_json(&users)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Schedule { action } => {
            run_schedule(&ctx, action).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Assign { action } => {
            match action {
                AssignAction::Swap {
                    slot,
                    to,
                    confirm,
                    from,
                    until,
                    lgroup,
                    dry_run,
                } => {
                    run_assign_swap(
                        &ctx,
                        AssignSwapArgs {
                            slot,
                            to,
                            confirm,
                            from,
                            until,
                            lgroup,
                            dry_run,
                        },
                    )
                    .await?;
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Cleanup { action } => {
            run_cleanup(&ctx, action).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Scheduling { args } => {
            run_api(&base, "scheduling", args, as_json).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Fsreport { args } => {
            run_api(&base, "fsreport", args, as_json).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Smpw { args } => {
            run_api(&base, "smpw", args, as_json).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Circuit { args } => {
            run_api(&base, "circuit", args, as_json).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Assistant { args } => {
            run_api(&base, "assistant", args, as_json).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Call { resource, args } => {
            run_api(&base, &resource, args, as_json).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Parity => {
            let failed = run_parity(as_json)?;
            Ok(if failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
    }
}

async fn run_auth(
    ctx: &CliContext,
    base_url: &str,
    action: AuthAction,
) -> std::result::Result<(), CliError> {
    match action {
        AuthAction::Webauthn {
            credentials,
            tokens,
            tokens_out,
        } => {
            let credentials =
                credentials.unwrap_or_else(|| data_dir().join("webauthn-credentials.json"));
            let tokens_out = tokens_out.unwrap_or_else(|| data_dir().join("auth-tokens.json"));
            let mut stored = load_credentials(&credentials)?;
            let credential = stored.first().cloned().ok_or_else(|| {
                CliError::code1(format!("no credential in {}", credentials.display()))
            })?;
            let session = Session::new(base_url)?;
            if let Some(path) = tokens {
                if path.exists() {
                    session.set_tokens(&load_tokens(&path)?)?;
                }
            }
            let begin: hourglass::BeginResponse = session
                .get_json("/api/v0.2/auth/webauthn/login/begin")
                .await?;
            if !begin.public_key.rp_id.is_empty() && begin.public_key.rp_id != credential.rp_id {
                return Err(CliError::code1(format!(
                    "webauthn: site asked for rpId `{}`, credential is bound to `{}`",
                    begin.public_key.rp_id, credential.rp_id
                )));
            }
            let assertion = webauthn::create_assertion(&credential, &begin, hourglass::WEB_ORIGIN)?;
            session
                .post_no_content("/api/v0.2/auth/webauthn/login/finish", &assertion.payload)
                .await?;
            let mut renewed = session.tokens();
            if !renewed.is_usable() {
                return Err(CliError::code1("finish returned no hglogin/XSRF cookies"));
            }
            renewed.expires_at = Some(Utc::now() + Duration::hours(8));
            write_json(&tokens_out, &renewed)?;
            stored.credentials[0].sign_count = assertion.next_sign_count;
            stored.updated_at = Some(chrono::Utc::now());
            write_json(&credentials, &stored)?;
            println!(
                "webauthn: ok credential={} sign_count={} tokens={}",
                credential.id,
                assertion.next_sign_count,
                tokens_out.display()
            );
            Ok(())
        }
        AuthAction::Status { tokens } => {
            let override_path = tokens.map(|path| path.to_string_lossy().to_string());
            let tokens_path = override_path
                .filter(|value| !value.is_empty())
                .or_else(|| nonempty_env("WEBAUTHN_TOKENS_PATH"));
            let credentials_path = env_value("WEBAUTHN_CREDENTIALS_PATH");
            let client = ctx.hg_client(tokens_path.clone())?;
            let mut status = Map::new();
            status.insert(
                "webauthn_credentials_path".into(),
                Value::String(credentials_path.clone()),
            );
            status.insert(
                "tokens_path".into(),
                Value::String(tokens_path.clone().unwrap_or_default()),
            );
            status.insert(
                "has_credentials".into(),
                Value::Bool(!credentials_path.is_empty()),
            );
            status.insert("has_tokens".into(), Value::Bool(tokens_path.is_some()));
            if tokens_path.is_none() {
                status.insert("tokens_valid".into(), Value::Bool(false));
                status.insert(
                    "tokens_error".into(),
                    Value::String("no tokens path configured".into()),
                );
            } else {
                match client.ensure_valid_tokens().await {
                    Err(err) => {
                        status.insert("tokens_valid".into(), Value::Bool(false));
                        status.insert("tokens_error".into(), Value::String(err.to_string()));
                    }
                    Ok(tokens) => {
                        status.insert("tokens_valid".into(), Value::Bool(true));
                        status.insert(
                            "tokens_expires_at".into(),
                            Value::String(rfc3339_or_zero(tokens.expires_at)),
                        );
                        status.insert(
                            "hglogin_present".into(),
                            Value::Bool(!tokens.hg_login.is_empty()),
                        );
                        status.insert(
                            "xsrf_present".into(),
                            Value::Bool(!tokens.xsrf_token.is_empty()),
                        );
                    }
                }
            }
            let raw = serde_json::to_string(&Value::Object(status))
                .map_err(|err| CliError::code1(format!("failed to marshal auth status: {err}")))?;
            println!("{raw}");
            Ok(())
        }
        AuthAction::Login => {
            let credentials_path = env_value("WEBAUTHN_CREDENTIALS_PATH");
            if credentials_path.is_empty()
                || std::fs::metadata(&credentials_path)
                    .is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound)
            {
                return Err(CliError::exit2("passkey not registered: run setup-auth"));
            }
            let client = ctx.hg_client(None)?;
            let tokens = client
                .ensure_valid_tokens()
                .await
                .map_err(|err| CliError::code1(format!("passkey login failed: {err}")))?;
            println!(
                "passkey login: ok, tokens valid until {}",
                rfc3339_or_zero(tokens.expires_at)
            );
            Ok(())
        }
        AuthAction::BootstrapFirefox {
            profile,
            tokens_out,
        } => {
            let (Some(profile), Some(tokens_out)) = (profile, tokens_out) else {
                return Err(CliError::code1(
                    "usage: hourglass auth bootstrap-firefox --profile FIREFOX_PROFILE --tokens-out FILE",
                ));
            };
            let tokens = read_firefox_cookies(&profile).await?;
            if !tokens.is_usable() {
                return Err(CliError::code1(
                    "firefox profile does not contain required Hourglass cookies",
                ));
            }
            write_tokens_atomically(Path::new(&tokens_out), &tokens)?;
            println!("Firefox cookies exported to token file");
            Ok(())
        }
    }
}

fn rfc3339_or_zero(value: Option<chrono::DateTime<Utc>>) -> String {
    value.map_or_else(
        || "0001-01-01T00:00:00Z".into(),
        |value| value.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    )
}

async fn read_firefox_cookies(profile: &str) -> std::result::Result<Tokens, CliError> {
    let path = Path::new(profile).join("cookies.sqlite");
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&path)
        .read_only(true);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .map_err(|err| {
            CliError::code1(format!("failed to open Firefox cookies database: {err}"))
        })?;
    let rows = sqlx::query(
        "SELECT name, value, expiry FROM moz_cookies WHERE host IN (?, ?) AND name IN (?, ?)",
    )
    .bind(".app.hourglass-app.com")
    .bind("app.hourglass-app.com")
    .bind("hglogin")
    .bind("X-Hourglass-XSRF-Token")
    .fetch_all(&pool)
    .await
    .map_err(|err| CliError::code1(format!("failed to read Firefox cookies: {err}")))?;
    pool.close().await;
    let mut tokens = Tokens::default();
    let mut earliest: Option<chrono::DateTime<Utc>> = None;
    let now = Utc::now();
    for row in rows {
        let name: String = row
            .try_get("name")
            .map_err(|err| CliError::code1(format!("failed to read Firefox cookie: {err}")))?;
        let value: String = row
            .try_get("value")
            .map_err(|err| CliError::code1(format!("failed to read Firefox cookie: {err}")))?;
        let expiry: i64 = row
            .try_get("expiry")
            .map_err(|err| CliError::code1(format!("failed to read Firefox cookie: {err}")))?;
        if expiry <= 0 {
            continue;
        }
        let Some(expires_at) = chrono::DateTime::from_timestamp(expiry, 0) else {
            continue;
        };
        if expires_at <= now {
            continue;
        }
        earliest = Some(match earliest {
            Some(previous) if previous <= expires_at => previous,
            _ => expires_at,
        });
        match name.as_str() {
            "hglogin" => tokens.hg_login = value,
            "X-Hourglass-XSRF-Token" => tokens.xsrf_token = value,
            _ => {}
        }
    }
    tokens.expires_at = earliest;
    tokens.origin = Some(hourglass::WEB_ORIGIN.into());
    Ok(tokens)
}

fn write_tokens_atomically(path: &Path, tokens: &Tokens) -> std::result::Result<(), CliError> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_private_dir(dir)
        .map_err(|err| CliError::code1(format!("failed to create token directory: {err}")))?;
    let data = serde_json::to_vec(tokens)
        .map_err(|err| CliError::code1(format!("failed to encode tokens: {err}")))?;
    write_private_atomic(path, &data)
        .map_err(|err| CliError::code1(format!("failed to install token file: {err}")))
}

async fn run_schedule(
    ctx: &CliContext,
    action: ScheduleAction,
) -> std::result::Result<(), CliError> {
    match action {
        ScheduleAction::Mm { from, to, lgroup } => {
            let (Some(from), Some(to)) = (from, to) else {
                eprintln!(
                    "Usage: hourglass schedule mm --from YYYY-MM-DD --to YYYY-MM-DD [--lgroup N] --json"
                );
                return Err(CliError::code1("missing required flags"));
            };
            let client = ctx.hg_client(None)?;
            let meetings = client
                .get_meetings(&from, &to, lgroup)
                .await
                .map_err(|err| CliError::code1(format!("failed to get meetings: {err}")))?;
            let notifications =
                client
                    .get_notifications(&from, &to, "mm")
                    .await
                    .map_err(|err| {
                        CliError::code1(format!("failed to get mm assignment statuses: {err}"))
                    })?;
            let users = load_user_index(&client).await?;
            print_json(&enrich_meetings_with_assignments(
                &meetings,
                &notifications,
                &users,
            ))?;
        }
        ScheduleAction::Av { from, to } => {
            let (Some(from), Some(to)) = (from, to) else {
                eprintln!("Usage: hourglass schedule av --from YYYY-MM-DD --to YYYY-MM-DD --json");
                return Err(CliError::code1("missing required flags"));
            };
            let client = ctx.hg_client(None)?;
            let attendants = client
                .get_av_attendants(&from, &to)
                .await
                .map_err(|err| CliError::code1(format!("failed to get AV attendants: {err}")))?;
            let users = load_user_index(&client).await?;
            print_json(&enrich_av_attendants(&attendants, &users))?;
        }
        ScheduleAction::Wm { from, to } => {
            let (Some(from), Some(to)) = (from, to) else {
                eprintln!("Usage: hourglass schedule wm --from YYYY-MM-DD --to YYYY-MM-DD --json");
                return Err(CliError::code1("missing required --from/--to for wm"));
            };
            let client = ctx.hg_client(None)?;
            let attendants = client
                .get_av_attendants(&from, &to)
                .await
                .map_err(|err| CliError::code1(format!("failed to get AV attendants: {err}")))?;
            let parts = client
                .get_weekend_notifications(&from, &to)
                .await
                .map_err(|err| {
                    CliError::code1(format!("failed to get weekend part notifications: {err}"))
                })?;
            let users = load_user_index(&client).await?;
            print_json(&build_wm_schedule(&attendants, &parts, &users))?;
        }
        ScheduleAction::Privileges => {
            let client = ctx.hg_client(None)?;
            let privileges = client
                .get_privileges()
                .await
                .map_err(|err| CliError::code1(format!("failed to get privileges: {err}")))?;
            let users = load_user_index(&client).await?;
            print_json(&enrich_privileges(&privileges, &users))?;
        }
        ScheduleAction::CheckRules => {
            let client = ctx.hg_client(None)?;
            let rules = client
                .get_check_rules()
                .await
                .map_err(|err| CliError::code1(format!("failed to get check rules: {err}")))?;
            print_json(&rules)?;
        }
        ScheduleAction::Assign { apply } => {
            if !apply {
                eprintln!(
                    "Info: assign running in dry-run mode (use --apply to attempt actual operation)"
                );
            }
            return Err(CliError::exit2(
                "not implemented yet: endpoint not discovered",
            ));
        }
        ScheduleAction::Unassign { apply } => {
            if !apply {
                eprintln!(
                    "Info: unassign running in dry-run mode (use --apply to attempt actual operation)"
                );
            }
            return Err(CliError::exit2(
                "not implemented yet: endpoint not discovered",
            ));
        }
        ScheduleAction::Notifications { from, to, kind } => {
            let (Some(from), Some(to)) = (from, to) else {
                eprintln!(
                    "Usage: hourglass schedule notifications --from YYYY-MM-DD --to YYYY-MM-DD [--type mm|ava|fm|pubwit] --json"
                );
                return Err(CliError::code1("missing required flags"));
            };
            let client = ctx.hg_client(None)?;
            let notifications = match kind.as_deref() {
                Some(kind) if !kind.is_empty() => client
                    .get_notifications(&from, &to, kind)
                    .await
                    .map_err(|err| {
                        CliError::code1(format!("failed to get notifications: {err}"))
                    })?,
                _ => client
                    .get_notifications_by_types(&from, &to, &[])
                    .await
                    .map_err(|err| {
                        CliError::code1(format!("failed to get notifications: {err}"))
                    })?,
            };
            let users = load_user_index(&client).await?;
            let mut part_titles = std::collections::HashMap::new();
            if needs_mm_titles(kind.as_deref(), &notifications) {
                if let Ok(meetings) = client.get_meetings(&from, &to, 0).await {
                    part_titles = part_titles_from_meetings(&meetings);
                }
            }
            print_json(&enrich_declined_notifications(
                &notifications,
                &users,
                Some(&part_titles),
            ))?;
        }
        ScheduleAction::Cart { action } => run_cart(ctx, action).await?,
    }
    Ok(())
}

fn needs_mm_titles(notif_type: Option<&str>, notifications: &[hourglass::Notification]) -> bool {
    if notif_type.is_none_or(str::is_empty) || notif_type == Some("mm") {
        return true;
    }
    notifications
        .iter()
        .any(|notification| notification.kind == "mm")
}

async fn load_user_index(
    client: &HgClient,
) -> std::result::Result<std::collections::HashMap<i64, hourglass::models::User>, CliError> {
    let users = client
        .get_users()
        .await
        .map_err(|err| CliError::code1(format!("failed to get users: {err}")))?;
    Ok(index_users_by_id(&users))
}

fn parse_month(value: &str, flag: &str) -> std::result::Result<NaiveDate, CliError> {
    let Some((year, month)) = value.split_once('-') else {
        return Err(CliError::exit2(format!("{flag} must be YYYY-MM")));
    };
    let (Ok(year), Ok(month)) = (year.parse::<i32>(), month.parse::<u32>()) else {
        return Err(CliError::exit2(format!("{flag} must be YYYY-MM")));
    };
    NaiveDate::from_ymd_opt(year, month, 1)
        .ok_or_else(|| CliError::exit2(format!("{flag} must be YYYY-MM")))
}

fn month_last_day(month: NaiveDate) -> NaiveDate {
    month
        .checked_add_months(Months::new(1))
        .and_then(|next| next.checked_sub_signed(Duration::days(1)))
        .unwrap_or(month)
}

fn problem_texts(problems: &[cart::Problem]) -> Vec<String> {
    problems.iter().map(ToString::to_string).collect()
}

async fn read_cart_sheet(file: &str) -> std::result::Result<Vec<cart::Row>, CliError> {
    if file.is_empty() {
        return Err(CliError::exit2("missing --file with the spreadsheet path"));
    }
    let (csv_path, _guard) = sheet_as_csv(file).await?;
    let source = fs::read_to_string(&csv_path).map_err(|err| CliError::code1(err.to_string()))?;
    cart::parse(&source).map_err(CliError::code1)
}

async fn run_cart(ctx: &CliContext, action: CartAction) -> std::result::Result<(), CliError> {
    match action {
        CartAction::Import { file, apply } => {
            let file = file.unwrap_or_default();
            if file.is_empty() {
                return Err(CliError::exit2("missing --file with the spreadsheet path"));
            }
            let source =
                fs::read_to_string(&file).map_err(|err| CliError::code1(err.to_string()))?;
            let rows = cart::parse(&source).map_err(CliError::code1)?;
            let (start, end) =
                cart::sheet_months(&rows).ok_or_else(|| CliError::code1("planilha vazia"))?;
            let client = ctx.hg_client(None)?;
            let locations = client
                .get_pw_locations()
                .await
                .map_err(|err| CliError::code1(err.to_string()))?;
            let users = client
                .get_users()
                .await
                .map_err(|err| CliError::code1(err.to_string()))?;
            let existing = client
                .get_pw_schedule(
                    &start.format("%Y-%m-%d").to_string(),
                    &end.format("%Y-%m-%d").to_string(),
                )
                .await
                .map_err(|err| CliError::code1(err.to_string()))?;
            let plan = cart::build(&rows, &locations, &users, &existing);
            let result = json!({
                "entries": plan.entries,
                "problems": problem_texts(&plan.problems),
                "applied": false,
            });
            print_json(&result)?;
            if !plan.problems.is_empty() {
                return Err(CliError::code1(format!(
                    "planilha com {} problema(s); nada será gravado",
                    plan.problems.len()
                )));
            }
            if apply {
                return Err(CliError::code1(
                    "gravação ainda não habilitada: contrato de escrita do Hourglass não confirmado",
                ));
            }
        }
        CartAction::Copy { from, to, apply } => {
            let from = from.unwrap_or_default();
            let to = to.unwrap_or_default();
            let start = parse_month(&from, "--from")?;
            let target = parse_month(&to, "--to")?;
            let client = ctx.hg_client(None)?;
            let source = client
                .get_pw_schedule(
                    &start.format("%Y-%m-%d").to_string(),
                    &month_last_day(start).format("%Y-%m-%d").to_string(),
                )
                .await
                .map_err(|err| CliError::code1(err.to_string()))?;
            let existing = client
                .get_pw_schedule(
                    &target.format("%Y-%m-%d").to_string(),
                    &month_last_day(target).format("%Y-%m-%d").to_string(),
                )
                .await
                .map_err(|err| CliError::code1(err.to_string()))?;
            let plan = cart::copy_month(&source, target, &existing);
            let mut result = json!({
                "from": from,
                "to": to,
                "source_slots": source.len(),
                "target_before": existing.len(),
                "entries": plan.entries,
                "problems": problem_texts(&plan.problems),
                "applied": false,
            });
            if !apply || plan.entries.is_empty() {
                print_json(&result)?;
                return Ok(());
            }
            let created =
                create_cart_entries(&client, &plan.entries)
                    .await
                    .map_err(|(created, err)| {
                        CliError::code1(format!(
                            "falha ao gravar a {}ª de {} designações: {err}",
                            created + 1,
                            plan.entries.len()
                        ))
                    })?;
            let after = client
                .get_pw_schedule(
                    &target.format("%Y-%m-%d").to_string(),
                    &month_last_day(target).format("%Y-%m-%d").to_string(),
                )
                .await
                .map_err(|err| CliError::code1(err.to_string()))?;
            result["applied"] = Value::Bool(true);
            result["created"] = json!(created);
            result["target_after"] = json!(after.len());
            print_json(&result)?;
        }
        CartAction::Export { from, to, file } => {
            let from = from.unwrap_or_default();
            let to = to.unwrap_or_default();
            let start = parse_month(&from, "--from")?;
            let end = parse_month(&to, "--to")?;
            let file = file.unwrap_or_default();
            if file.is_empty() {
                return Err(CliError::exit2("missing --file with the output path"));
            }
            let client = ctx.hg_client(None)?;
            let slots = client
                .get_pw_schedule(
                    &start.format("%Y-%m-%d").to_string(),
                    &month_last_day(end).format("%Y-%m-%d").to_string(),
                )
                .await
                .map_err(|err| CliError::code1(err.to_string()))?;
            let locations = client
                .get_pw_locations()
                .await
                .map_err(|err| CliError::code1(err.to_string()))?;
            let users = client
                .get_users()
                .await
                .map_err(|err| CliError::code1(err.to_string()))?;
            let (rows, problems) = cart::to_sheet(&slots, &locations, &users);
            write_sheet(&file, &rows).await?;
            print_json(&json!({
                "file": file,
                "rows": rows.len(),
                "problems": problems,
            }))?;
        }
        CartAction::Sync { file, apply, prune } => {
            let file = file.unwrap_or_default();
            let rows = read_cart_sheet(&file).await?;
            let client = ctx.hg_client(None)?;
            let locations = client
                .get_pw_locations()
                .await
                .map_err(|err| CliError::code1(err.to_string()))?;
            let users = client
                .get_users()
                .await
                .map_err(|err| CliError::code1(err.to_string()))?;
            let (desired, problems) = cart::desired(&rows, &locations, &users);
            let (start, end) =
                cart::sheet_months(&rows).ok_or_else(|| CliError::code1("planilha vazia"))?;
            let live = client
                .get_pw_schedule(
                    &start.format("%Y-%m-%d").to_string(),
                    &end.format("%Y-%m-%d").to_string(),
                )
                .await
                .map_err(|err| CliError::code1(err.to_string()))?;
            let diff = cart::compare(&desired, &live);
            let mut result = json!({
                "create": diff.create.len(),
                "delete": diff.delete.len(),
                "problems": problem_texts(&problems),
                "prune": prune,
                "applied": false,
            });
            if !problems.is_empty() {
                print_json(&result)?;
                return Err(CliError::code1(format!(
                    "planilha com {} problema(s); nada será gravado",
                    problems.len()
                )));
            }
            if !apply || diff.is_empty() {
                print_json(&result)?;
                return Ok(());
            }
            create_cart_entries(&client, &diff.create)
                .await
                .map_err(|(_created, err)| {
                    CliError::code1(format!("falha ao criar designação: {err}"))
                })?;
            if prune {
                for slot in &diff.delete {
                    client.delete_pw_slot(slot.id).await.map_err(|err| {
                        CliError::code1(format!("falha ao remover designação: {err}"))
                    })?;
                }
            }
            result["applied"] = Value::Bool(true);
            print_json(&result)?;
        }
    }
    Ok(())
}

async fn create_cart_entries(
    client: &HgClient,
    entries: &[cart::Entry],
) -> std::result::Result<usize, (usize, Error)> {
    let mut created = 0usize;
    for entry in entries {
        let draft = PWSlotDraft {
            id: 0,
            location_id: entry.location_id,
            datetime: entry.datetime.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            duration: format!("{:.2}", entry.duration_hours),
            assignee_id: (entry.publisher_id != 0).then_some(entry.publisher_id),
            notes: String::new(),
        };
        if let Err(err) = client.upsert_pw_slot(draft).await {
            return Err((created, err));
        }
        created += 1;
    }
    Ok(created)
}

async fn sheet_as_csv(
    path: &str,
) -> std::result::Result<(String, Option<tempfile::TempDir>), CliError> {
    if !path.to_ascii_lowercase().ends_with(".xlsx") {
        return Ok((path.to_string(), None));
    }
    let dir = tempfile::tempdir().map_err(|err| CliError::code1(err.to_string()))?;
    let output = tokio::time::timeout(
        StdDuration::from_secs(90),
        tokio::process::Command::new("soffice")
            .arg("--headless")
            .arg("--convert-to")
            .arg("csv")
            .arg("--outdir")
            .arg(dir.path())
            .arg(path)
            .output(),
    )
    .await
    .map_err(|_err| CliError::code1("soffice failed: timed out"))?
    .map_err(|err| CliError::code1(format!("soffice failed: {err}")))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stdout).trim().to_string();
        return Err(CliError::code1(format!(
            "soffice failed: {}: {detail}",
            output.status
        )));
    }
    let base = Path::new(path)
        .file_stem()
        .map_or_else(String::new, |stem| stem.to_string_lossy().to_string());
    let csv_path = dir.path().join(format!("{base}.csv"));
    Ok((csv_path.to_string_lossy().to_string(), Some(dir)))
}

async fn write_sheet(path: &str, rows: &[cart::ExportRow]) -> std::result::Result<(), CliError> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    writer
        .write_record(cart::COLUMNS)
        .map_err(|err| CliError::code1(err.to_string()))?;
    for row in rows {
        writer
            .write_record([
                row.location.as_str(),
                row.date.as_str(),
                row.start.as_str(),
                row.end.as_str(),
                row.publisher1.as_str(),
                row.publisher2.as_str(),
            ])
            .map_err(|err| CliError::code1(err.to_string()))?;
    }
    let csv_bytes = writer
        .into_inner()
        .map_err(|err| CliError::code1(err.to_string()))?;
    let temp_dir = tempfile::tempdir().map_err(|err| CliError::code1(err.to_string()))?;
    let csv_path = temp_dir.path().join("export.csv");
    fs::write(&csv_path, csv_bytes).map_err(|err| CliError::code1(err.to_string()))?;
    if path.to_ascii_lowercase().ends_with(".xlsx") {
        let output = tokio::time::timeout(
            StdDuration::from_secs(90),
            tokio::process::Command::new("soffice")
                .arg("--headless")
                .arg("--convert-to")
                .arg("xlsx")
                .arg("--outdir")
                .arg(temp_dir.path())
                .arg(&csv_path)
                .output(),
        )
        .await
        .map_err(|_err| CliError::code1("soffice failed: timed out"))?
        .map_err(|err| CliError::code1(format!("soffice failed: {err}")))?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stdout).trim().to_string();
            return Err(CliError::code1(format!(
                "soffice failed: {}: {detail}",
                output.status
            )));
        }
        let generated = temp_dir.path().join("export.xlsx");
        let content = fs::read(&generated).map_err(|err| CliError::code1(err.to_string()))?;
        write_file_mode(Path::new(path), &content, 0o600)?;
    } else {
        let content = fs::read(&csv_path).map_err(|err| CliError::code1(err.to_string()))?;
        write_file_mode(Path::new(path), &content, 0o600)?;
    }
    Ok(())
}

struct AssignSwapArgs {
    slot: Option<i64>,
    to: Option<String>,
    confirm: Option<String>,
    from: Option<String>,
    until: Option<String>,
    lgroup: i64,
    dry_run: bool,
}

async fn run_assign_swap(
    ctx: &CliContext,
    args: AssignSwapArgs,
) -> std::result::Result<(), CliError> {
    let confirm = args.confirm.clone().unwrap_or_default();
    let has_confirm = !confirm.is_empty();
    if args.dry_run && has_confirm {
        return Err(CliError::code1(
            "use either --dry-run or --confirm, not both",
        ));
    }
    let dry_run = args.dry_run || !has_confirm;
    let slot = args.slot.unwrap_or(0);
    if slot <= 0 {
        return Err(CliError::code1("missing required --slot"));
    }
    let to = args.to.clone().unwrap_or_default();
    if to.trim().is_empty() {
        return Err(CliError::code1("missing required --to"));
    }
    if !dry_run {
        if env_value("HOURGLASS_ALLOW_ASSIGN") != "1" {
            return Err(CliError::exit2(
                "assign swap disabled: set HOURGLASS_ALLOW_ASSIGN=1 and pass --confirm from a matching dry-run",
            ));
        }
        if confirm.trim().is_empty() {
            return Err(CliError::exit2(
                "missing --confirm token; run with --dry-run first",
            ));
        }
    }
    let (default_from, default_until) = default_assign_swap_range(Utc::now());
    let from = args
        .from
        .filter(|value| !value.is_empty())
        .unwrap_or(default_from);
    let until = args
        .until
        .filter(|value| !value.is_empty())
        .unwrap_or(default_until);
    let client = ctx.hg_client(None)?;
    let row = client
        .find_av_attendant_by_id(slot, &from, &until, args.lgroup)
        .await?;
    let users_list = client
        .get_users()
        .await
        .map_err(|err| CliError::code1(format!("failed to get users: {err}")))?;
    let target = resolve_user_ref(&to, &users_list)?;
    let users = index_users_by_id(&users_list);
    let preview = build_assign_swap_preview(&row, &target, args.lgroup, &users);
    if dry_run {
        print_json(&preview)?;
        return Ok(());
    }
    let fresh = client
        .find_av_attendant_by_id(slot, &from, &until, args.lgroup)
        .await?;
    let live = build_assign_swap_preview(&fresh, &target, args.lgroup, &users);
    if !bool::from(confirm.as_bytes().ct_eq(live.confirm.as_bytes())) {
        return Err(CliError::exit2(
            "confirm token mismatch or stale preview; re-run --dry-run",
        ));
    }
    let mut next = fresh;
    next.assignee = Some(target.id);
    let updated = client
        .save_av_attendant_assignee(&next, args.lgroup)
        .await
        .map_err(|err| CliError::code1(format!("failed to swap assignee: {err}")))?;
    let mut result = preview;
    result.dry_run = false;
    result.applied = true;
    result.confirm.clear();
    result.before = live.before;
    result.after.assignee_id = updated.assignee;
    result.after.assignee_name = lookup_optional_user_name(&users, updated.assignee);
    if updated.updated_at.is_some() {
        result.after.updated_at = assign_swap_version(&updated);
    }
    print_json(&result)?;
    Ok(())
}

fn split_types(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
        .collect()
}

async fn run_cleanup(ctx: &CliContext, action: CleanupAction) -> std::result::Result<(), CliError> {
    match action {
        CleanupAction::History { from, to, types } => {
            let (Some(from), Some(to), Some(types)) = (from, to, types) else {
                return Err(CliError::code1(
                    "usage: hourglass cleanup history --from YYYY-MM-DD --to YYYY-MM-DD --types type[,type] --json",
                ));
            };
            let types = split_types(&types);
            if types.is_empty() {
                return Err(CliError::code1(
                    "usage: hourglass cleanup history --from YYYY-MM-DD --to YYYY-MM-DD --types type[,type] --json",
                ));
            }
            let allowed: HashSet<String> = types.into_iter().collect();
            let client = ctx.hg_client(None)?;
            let rows = client
                .get_av_attendants(&from, &to)
                .await
                .map_err(|err| CliError::code1(format!("failed to get AV history: {err}")))?;
            let filtered: Vec<_> = rows
                .into_iter()
                .filter(|row| allowed.contains(&row.kind))
                .collect();
            print_json(&filtered)?;
        }
        CleanupAction::Plan {
            month,
            rules,
            types,
            history_months,
            lgroup,
            apply,
            confirm,
        } => {
            let (Some(month), Some(rules_path), Some(types)) = (month, rules, types) else {
                return Err(CliError::code1(
                    "usage: hourglass cleanup plan --month YYYY-MM --rules FILE --types type[,type] [--history-months N] [--lgroup N] [--apply --confirm TOKEN] --json",
                ));
            };
            if history_months < 1 {
                return Err(CliError::code1("--history-months must be at least 1"));
            }
            let month_date = parse_month(&month, "--month")
                .map_err(|_err| CliError::code1(format!("invalid --month {month:?}")))?;
            let raw = fs::read_to_string(Path::new(&rules_path))
                .map_err(|err| CliError::code1(format!("failed to read cleanup rules: {err}")))?;
            let mut rules: CleanupRules = serde_json::from_str(&raw)
                .map_err(|err| CliError::code1(format!("failed to parse cleanup rules: {err}")))?;
            rules.types = split_types(&types);
            let client = ctx.hg_client(None)?;
            let plan = build_plan_for(&client, month_date, &rules, history_months, lgroup).await?;
            if !apply {
                print_json(&plan)?;
                return Ok(());
            }
            if env_value("HOURGLASS_ALLOW_SEND") == "1" {
                return Err(CliError::exit2(
                    "cleanup apply refused while HOURGLASS_ALLOW_SEND=1",
                ));
            }
            if env_value("HOURGLASS_ALLOW_ASSIGN") != "1" {
                return Err(CliError::exit2(
                    "cleanup apply disabled: set HOURGLASS_ALLOW_ASSIGN=1",
                ));
            }
            let confirm = confirm.unwrap_or_default();
            if confirm.is_empty() {
                return Err(CliError::exit2(
                    "missing --confirm token; run without --apply first",
                ));
            }
            let live = build_plan_for(&client, month_date, &rules, history_months, lgroup).await?;
            if !bool::from(confirm.as_bytes().ct_eq(live.confirm.as_bytes())) {
                return Err(CliError::exit2(
                    "confirm token mismatch or stale preview; re-run without --apply",
                ));
            }
            for mutation in &live.mutations {
                let row = AVAttendant {
                    id: mutation.slot_id,
                    date: mutation.date.clone(),
                    kind: mutation.kind.clone(),
                    slot: mutation.slot,
                    assignee: Some(mutation.assignee_id),
                    ..AVAttendant::default()
                };
                client
                    .save_av_attendant_assignee(&row, lgroup)
                    .await
                    .map_err(|err| {
                        CliError::code1(format!("failed to apply cleanup assignment: {err}"))
                    })?;
            }
            let mut applied = live;
            applied.dry_run = false;
            applied.confirm.clear();
            print_json(&applied)?;
        }
    }
    Ok(())
}

async fn build_plan_for(
    client: &HgClient,
    month: NaiveDate,
    rules: &CleanupRules,
    history_months: i64,
    lgroup: i64,
) -> std::result::Result<hourglass::models::CleanupPlan, CliError> {
    let normalized = NaiveDate::from_ymd_opt(
        month.format("%Y").to_string().parse().unwrap_or(1),
        month.format("%m").to_string().parse().unwrap_or(1),
        1,
    )
    .unwrap_or(month);
    let months = u32::try_from(history_months).unwrap_or(0);
    let history_from = normalized
        .checked_sub_months(Months::new(months))
        .unwrap_or(normalized);
    let history_to = normalized - Duration::days(1);
    let target_to = month_last_day(normalized);
    let history = client
        .get_av_attendants(
            &history_from.format("%Y-%m-%d").to_string(),
            &history_to.format("%Y-%m-%d").to_string(),
        )
        .await
        .map_err(|err| CliError::code1(format!("failed to get cleanup history: {err}")))?;
    let target = client
        .get_av_attendants(
            &normalized.format("%Y-%m-%d").to_string(),
            &target_to.format("%Y-%m-%d").to_string(),
        )
        .await
        .map_err(|err| CliError::code1(format!("failed to get cleanup target: {err}")))?;
    let users = client
        .get_users()
        .await
        .map_err(|err| CliError::code1(format!("failed to get users: {err}")))?;
    build_cleanup_plan(
        normalized,
        &history,
        &target,
        &users,
        rules,
        history_months,
        lgroup,
    )
    .map_err(Into::into)
}

async fn run_rejections(
    base_url: &str,
    as_json: bool,
    from: Option<String>,
    to: Option<String>,
    kinds: &[String],
) -> std::result::Result<(), CliError> {
    let (from, to) = range(from, to)?;
    let session = session_with_tokens(base_url)?;
    let rows = session.rejections(&from, &to, kinds).await?;
    if as_json {
        let raw =
            serde_json::to_string_pretty(&rows).map_err(|err| CliError::code1(err.to_string()))?;
        println!("{raw}");
        return Ok(());
    }
    for row in &rows {
        println!("{}\t{}\t{}\t{}", row.when, row.section, row.who, row.what);
    }
    eprintln!("{} row(s)", rows.len());
    Ok(())
}

async fn run_notifications(
    base_url: &str,
    as_json: bool,
    from: Option<String>,
    to: Option<String>,
    kind: Option<&str>,
) -> std::result::Result<(), CliError> {
    let (from, to) = range(from, to)?;
    let session = session_with_tokens(base_url)?;
    let rows = session.notifications(&from, &to, kind).await?;
    if as_json {
        let raw =
            serde_json::to_string_pretty(&rows).map_err(|err| CliError::code1(err.to_string()))?;
        println!("{raw}");
        return Ok(());
    }
    for row in &rows {
        println!(
            "{}\t{}\t{}\t{}\t{}",
            row.date, row.kind, row.part, row.status, row.assignee
        );
    }
    eprintln!("{} row(s)", rows.len());
    Ok(())
}

fn list_resource(resource: &str, as_json: bool) -> Result<()> {
    let mut specs: Vec<&api::EndpointSpec> = api::all()
        .filter(|spec| spec.resource == resource)
        .collect();
    specs.sort_by_key(|spec| spec.slug);
    if specs.is_empty() {
        return Err(Error::Message(format!(
            "no generated resource `{resource}`; try: {}",
            api::RESOURCES
                .iter()
                .map(|entry| entry.name)
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    if as_json {
        let rows: Vec<Value> = specs
            .iter()
            .map(|spec| {
                json!({
                    "action": spec.action,
                    "slug": spec.slug,
                    "method": spec.method.as_str(),
                    "path": spec.path,
                    "params": spec.params,
                    "query": spec.query,
                    "body": spec.body,
                    "scope": match spec.scope {
                        api::Scope::Read => "read",
                        api::Scope::Write => "write",
                    },
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }
    println!("{:<34} {:<7} {:<6} path", "slug", "method", "scope");
    for spec in specs {
        println!(
            "{:<34} {:<7} {:<6} {}",
            spec.slug,
            spec.method.as_str(),
            match spec.scope {
                api::Scope::Read => "read",
                api::Scope::Write => "write",
            },
            spec.path
        );
    }
    Ok(())
}

async fn run_api(
    base_url: &str,
    resource: &str,
    args: ApiArgs,
    as_json: bool,
) -> std::result::Result<(), CliError> {
    let Some(action) = args.action.clone() else {
        return list_resource(resource, as_json).map_err(Into::into);
    };
    let spec = api::find(resource, &action).ok_or_else(|| {
        let mut available: Vec<&str> = api::all()
            .filter(|spec| spec.resource == resource)
            .map(|spec| spec.slug)
            .collect();
        available.sort_unstable();
        let preview = available
            .iter()
            .take(24)
            .copied()
            .collect::<Vec<_>>()
            .join(", ");
        CliError::code1(format!(
            "unknown action `{action}` for {resource}; {} actions: {preview}{}",
            available.len(),
            if available.len() > 24 { ", ..." } else { "" }
        ))
    })?;

    let mut call = hourglass::client::Call::default();
    call.params.extend(args.param);
    call.query.extend(args.query);
    call.body = args.body.as_deref().map(parse_body).transpose()?;

    if args.dry_run {
        print_plan(&call.plan(base_url, spec)?, as_json);
        return Ok(());
    }

    let client = hourglass::client::Client::with_session(session_with_tokens(base_url)?);
    match client.execute(spec, &call, args.yes).await? {
        hourglass::client::Outcome::DryRun(plan) => print_plan(&plan, as_json),
        hourglass::client::Outcome::Response { status, body } => {
            if as_json {
                let parsed: Value = serde_json::from_str(&body).unwrap_or_else(|_| json!(body));
                println!(
                    "{}",
                    json!({"status": status, "body": redact::value(&parsed)})
                );
            } else {
                println!("{status}");
                println!("{}", pretty_body(&body));
            }
        }
    }
    Ok(())
}

fn print_plan(plan: &hourglass::client::Plan, as_json: bool) {
    if as_json {
        println!(
            "{}",
            json!({
                "dry_run": true,
                "method": plan.method,
                "url": plan.url,
                "body": plan.body.as_ref().map(redact::value),
            })
        );
        return;
    }
    println!("dry-run {} {}", plan.method, plan.url);
    if let Some(body) = &plan.body {
        println!(
            "body: {}",
            serde_json::to_string_pretty(&redact::value(body)).unwrap_or_default()
        );
    }
    if plan.method != "GET" {
        eprintln!("pass --yes to execute");
    }
}

fn pretty_body(body: &str) -> String {
    serde_json::from_str::<Value>(body).map_or_else(
        |_| body.to_string(),
        |value| {
            serde_json::to_string_pretty(&redact::value(&value))
                .unwrap_or_else(|_| body.to_string())
        },
    )
}

fn pair(value: &str) -> std::result::Result<(String, String), String> {
    value
        .split_once('=')
        .map(|(key, val)| (key.to_string(), val.to_string()))
        .ok_or_else(|| format!("expected key=value, got `{value}`"))
}

fn parse_body(raw: &str) -> std::result::Result<Value, CliError> {
    let text = if let Some(path) = raw.strip_prefix('@') {
        fs::read_to_string(path).map_err(|err| CliError::code1(format!("{path}: {err}")))?
    } else {
        raw.to_string()
    };
    serde_json::from_str(&text).map_err(|err| CliError::code1(format!("invalid JSON body: {err}")))
}

fn range(
    from: Option<String>,
    to: Option<String>,
) -> std::result::Result<(String, String), CliError> {
    let today = Local::now().date_naive();
    let to = to.unwrap_or_else(|| today.format("%Y-%m-%d").to_string());
    let from = from.unwrap_or_else(|| (today - Duration::days(14)).format("%Y-%m-%d").to_string());
    for value in [&from, &to] {
        NaiveDate::parse_from_str(value, "%Y-%m-%d")
            .map_err(|err| CliError::code1(format!("bad date {value}: {err}")))?;
    }
    if from > to {
        return Err(CliError::code1(format!("from {from} is after to {to}")));
    }
    Ok((from, to))
}

fn load_credentials(path: &Path) -> std::result::Result<hourglass::StoredCredentials, CliError> {
    check_private(path)?;
    let raw = fs::read_to_string(path)
        .map_err(|err| CliError::code1(format!("{}: {err}", path.display())))?;
    serde_json::from_str(&raw).map_err(|err| CliError::code1(format!("{}: {err}", path.display())))
}

fn load_tokens(path: &Path) -> std::result::Result<Tokens, CliError> {
    check_private(path)?;
    let raw = fs::read_to_string(path)
        .map_err(|err| CliError::code1(format!("{}: {err}", path.display())))?;
    serde_json::from_str(&raw).map_err(|err| CliError::code1(format!("{}: {err}", path.display())))
}

fn check_private(path: &Path) -> std::result::Result<(), CliError> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = fs::metadata(path)
        .map_err(|err| CliError::code1(format!("{}: {err}", path.display())))?
        .permissions()
        .mode()
        & 0o777;
    if mode & 0o077 != 0 {
        return Err(CliError::code1(format!(
            "{}: mode {mode:03o} is group/world readable; run `chmod 600 {}`",
            path.display(),
            path.display()
        )));
    }
    Ok(())
}

fn write_json<T>(path: &Path, value: &T) -> std::result::Result<(), CliError>
where
    T: serde::Serialize,
{
    let raw = serde_json::to_vec_pretty(value).map_err(|err| CliError::code1(err.to_string()))?;
    write_private_atomic(path, &raw).map_err(Into::into)
}

fn data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("HOURGLASS_DATA_DIR") {
        return PathBuf::from(dir);
    }
    std::env::var_os("HOME").map_or_else(
        || PathBuf::from(".hourglass-cli"),
        |home| PathBuf::from(home).join(".hourglass-cli"),
    )
}

fn session_with_tokens(base_url: &str) -> std::result::Result<Session, CliError> {
    let session = Session::new(base_url)?;
    let path = data_dir().join("auth-tokens.json");
    if path.exists() {
        session.set_tokens(&load_tokens(&path)?)?;
    }
    Ok(session)
}

#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    clippy::float_arithmetic,
    reason = "CLI percentage display mirrors the Go output"
)]
fn percent_of(part: usize, total: usize) -> f64 {
    if total == 0 {
        0.0
    } else {
        (part as f64 / total as f64) * 100.0
    }
}

fn run_parity(as_json: bool) -> std::result::Result<bool, CliError> {
    let catalog = parity::embedded()?;
    let outcome = parity::check(&catalog, parity::COMMANDS);
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&outcome)
                .map_err(|err| CliError::code1(err.to_string()))?
        );
    } else {
        println!(
            "endpoints={} mapped={} verified={} conformant={} missing={} unverified={}",
            outcome.total,
            outcome.mapped,
            outcome.verified,
            outcome.conformant,
            outcome.missing.len(),
            outcome.unverified.len()
        );
        println!(
            "mapped={:.1}% verified={:.1}% conformant={:.1}%",
            outcome.coverage_percent(),
            outcome.verified_percent(),
            percent_of(outcome.conformant, outcome.total)
        );
        println!(
            "{:<14} {:>5} {:>7} {:>9} {:>8}",
            "resource", "total", "mapped", "conformant", "verified"
        );
        for (resource, row) in &outcome.by_resource {
            println!(
                "{:<14} {:>5} {:>7} {:>9} {:>8}",
                resource, row.total, row.mapped, row.conformant, row.verified
            );
        }
        if !outcome.conformance.is_empty() {
            println!("\ncontract mismatches:");
            for failure in outcome.conformance.iter().take(20) {
                println!("  {} {}: {}", failure.id, failure.command, failure.reason);
            }
        }
        if !outcome.missing.is_empty() {
            println!("\nmissing by module:");
            for (module, count) in parity::missing_by_module(&outcome) {
                println!("  {count:>4}  {module}");
            }
            println!("\nfirst 40 uncovered endpoints:");
            for row in outcome.missing.iter().take(40) {
                println!(
                    "  {} {} ({} {})",
                    row.method, row.path, row.action, row.module
                );
            }
        }
        if !outcome.unverified.is_empty() {
            println!("\nunverified by resource:");
            for (resource, count) in parity::unverified_by_resource(&outcome) {
                println!("  {count:>4}  {resource}");
            }
        }
        println!("\nclient-side only (no API):");
        for item in parity::client_only() {
            println!("  - {item}");
        }
        if !outcome.is_conformant() {
            println!(
                "\nFAIL: conformant {}/{} endpoint(s). A command must produce the \
                 request its TS module produces before it counts.",
                outcome.conformant, outcome.total
            );
        }
        if !outcome.is_verified() {
            println!(
                "note: verified {}/{} — replaying a recorded site fixture needs an \
                 authorized session; conformance is offline proof only.",
                outcome.verified, outcome.total
            );
        }
    }
    Ok(!outcome.is_conformant())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_defaults_and_validates() {
        let (from, to) = range(None, None).expect("range");
        assert!(from < to);
        let err = range(Some("2026-02-01".into()), Some("2026-01-01".into())).expect_err("order");
        assert!(err.message.contains("after"));
        let err = range(Some("01/02/2026".into()), None).expect_err("format");
        assert!(err.message.contains("bad date"));
    }

    #[test]
    fn tokens_round_trip_and_stay_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("tokens.json");
        let tokens = Tokens {
            hg_login: "login".into(),
            xsrf_token: "xsrf-value".into(),
            expires_at: None,
            origin: Some("https://app.hourglass-app.com".into()),
        };
        write_json(&path, &tokens).expect("write");
        assert_eq!(
            fs::metadata(&path).expect("meta").permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(load_tokens(&path).expect("read").hg_login, "login");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
        let err = load_tokens(&path).expect_err("world readable");
        assert!(err.message.contains("chmod 600"), "{}", err.message);
    }

    #[test]
    fn pair_rejects_values_without_keys() {
        assert_eq!(pair("a=b").expect("pair"), ("a".into(), "b".into()));
        let err = pair("novalue").expect_err("missing separator");
        assert!(err.contains("key=value"), "{err}");
    }

    #[test]
    fn body_accepts_literal_and_file() {
        assert_eq!(parse_body(r#"{"a":1}"#).expect("literal"), json!({"a": 1}));
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("body.json");
        fs::write(&path, r#"{"b":2}"#).expect("write");
        assert_eq!(
            parse_body(&format!("@{}", path.display())).expect("file"),
            json!({"b": 2})
        );
        assert!(
            parse_body("{")
                .expect_err("invalid")
                .message
                .contains("invalid JSON")
        );
    }

    #[test]
    fn json_parity_output_is_serializable() {
        let catalog = parity::embedded().expect("catalog");
        let outcome = parity::check(&catalog, parity::COMMANDS);
        let raw = serde_json::to_value(&outcome).expect("json");
        assert_eq!(raw["total"], json!(343));
        assert_eq!(raw["mapped"], json!(343));
        assert_eq!(
            raw["verified"],
            json!(u64::try_from(parity::verified().len()).expect("fits"))
        );
        assert_eq!(raw["conformant"], json!(343));
        assert_eq!(raw["conformance"], json!([]));
    }
}
