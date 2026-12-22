//! Command-line front end for Hourglass API calls, schedules, cart sync, cleanup, auth, and parity.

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

/// Top-level CLI options and command.
#[derive(Debug, Parser)]
#[command(
    name = "hourglass",
    version,
    about = "hourglass-cli: generated API calls, schedules, cart sync, cleanup, WebAuthn auth, parity"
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

    /// Subcommand to dispatch.
    #[command(subcommand)]
    command: Command,
}

/// Supported top-level commands.
#[derive(Debug, Subcommand)]
enum Command {
    /// Authentication utilities.
    Auth {
        /// Authentication flow to run.
        #[command(subcommand)]
        action: AuthAction,
    },
    /// Declined assignments for a date range.
    Rejections {
        /// Range start (YYYY-MM-DD); defaults to 14 days ago.
        #[arg(long)]
        from: Option<String>,
        /// Range end (YYYY-MM-DD); defaults to today.
        #[arg(long)]
        to: Option<String>,
        /// Notification type; repeatable. Defaults to the declined feed.
        #[arg(long = "type")]
        kinds: Vec<String>,
    },
    /// Notification rows for a date range.
    Notifications {
        /// Range start (YYYY-MM-DD); defaults to 14 days ago.
        #[arg(long)]
        from: Option<String>,
        /// Range end (YYYY-MM-DD); defaults to today.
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
        /// Schedule command to run.
        #[command(subcommand)]
        action: ScheduleAction,
    },
    /// Protected assignee swap on AV slots.
    Assign {
        /// Assignee mutation command to run.
        #[command(subcommand)]
        action: AssignAction,
    },
    /// Cleanup history and rotation plans.
    Cleanup {
        /// Cleanup command to run.
        #[command(subcommand)]
        action: CleanupAction,
    },
    /// Generated endpoints for `scheduling` (174).
    Scheduling {
        /// Arguments for the generated API call.
        #[command(flatten)]
        args: ApiArgs,
    },
    /// Generated endpoints for `fsreport` (85).
    Fsreport {
        /// Arguments for the generated API call.
        #[command(flatten)]
        args: ApiArgs,
    },
    /// Generated endpoints for `smpw` (53).
    Smpw {
        /// Arguments for the generated API call.
        #[command(flatten)]
        args: ApiArgs,
    },
    /// Generated endpoints for `circuit` (10).
    Circuit {
        /// Arguments for the generated API call.
        #[command(flatten)]
        args: ApiArgs,
    },
    /// Generated endpoints for `assistant` (1).
    Assistant {
        /// Arguments for the generated API call.
        #[command(flatten)]
        args: ApiArgs,
    },
    /// Any generated endpoint by resource and slug, `auth` included.
    #[command(name = "api")]
    Call {
        /// Resource name, such as `scheduling` or `auth`.
        resource: String,
        /// Arguments for the generated API call.
        #[command(flatten)]
        args: ApiArgs,
    },
    /// Compare the measured site surface with the commands and fixtures.
    Parity,
}

/// Shared arguments for a single generated endpoint call.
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

/// Authentication utility commands.
#[derive(Debug, Subcommand)]
enum AuthAction {
    /// Run the `WebAuthn` assertion and persist the renewed cookies.
    Webauthn {
        /// WebAuthn credential JSON path.
        #[arg(long, env = "WEBAUTHN_CREDENTIALS_PATH")]
        credentials: Option<PathBuf>,
        /// Existing token file used for the login assertion.
        #[arg(long, env = "WEBAUTHN_TOKENS_PATH")]
        tokens: Option<PathBuf>,
        /// Destination path for renewed tokens.
        #[arg(long, env = "TOKENS_PATH")]
        tokens_out: Option<PathBuf>,
    },
    /// Report credential/token presence without printing secret values.
    Status {
        /// Token file to validate; falls back to environment paths.
        #[arg(long, env = "WEBAUTHN_TOKENS_PATH")]
        tokens: Option<PathBuf>,
    },
    /// Run headless passkey authentication when credentials exist.
    Login,
    /// Export usable Hourglass cookies from a Firefox profile.
    BootstrapFirefox {
        /// Firefox profile directory containing cookies.sqlite.
        #[arg(long)]
        profile: Option<String>,
        /// Destination token file path.
        #[arg(long)]
        tokens_out: Option<String>,
    },
}

/// Schedule read and cart commands.
#[derive(Debug, Subcommand)]
enum ScheduleAction {
    /// Watchtower Meeting read-only schedule.
    Wm {
        /// Start date (YYYY-MM-DD).
        #[arg(long)]
        from: Option<String>,
        /// End date (YYYY-MM-DD).
        #[arg(long)]
        to: Option<String>,
    },
    /// Privilege rows with resolved assignee names.
    Privileges,
    /// Not implemented endpoint placeholder.
    Assign {
        /// Attempt the operation instead of reporting dry-run mode.
        #[arg(long)]
        apply: bool,
    },
    /// Not implemented endpoint placeholder.
    Unassign {
        /// Attempt the operation instead of reporting dry-run mode.
        #[arg(long)]
        apply: bool,
    },
    /// Check-rule statuses.
    CheckRules,
    /// Midweek meetings with per-assignment status.
    Mm {
        /// Start date (YYYY-MM-DD).
        #[arg(long)]
        from: Option<String>,
        /// End date (YYYY-MM-DD).
        #[arg(long)]
        to: Option<String>,
        /// Location group id.
        #[arg(long, default_value_t = 0)]
        lgroup: i64,
    },
    /// AV attendants with resolved assignee names.
    Av {
        /// Start date (YYYY-MM-DD).
        #[arg(long)]
        from: Option<String>,
        /// End date (YYYY-MM-DD).
        #[arg(long)]
        to: Option<String>,
    },
    /// Declined notifications enriched with names and substitutes.
    Notifications {
        /// Start date (YYYY-MM-DD).
        #[arg(long)]
        from: Option<String>,
        /// End date (YYYY-MM-DD).
        #[arg(long)]
        to: Option<String>,
        /// Notification type filter.
        #[arg(long = "type")]
        kind: Option<String>,
    },
    /// Public witnessing cart spreadsheet commands.
    Cart {
        /// Cart spreadsheet command to run.
        #[command(subcommand)]
        action: CartAction,
    },
}

/// Public witnessing cart spreadsheet commands.
#[derive(Debug, Subcommand)]
enum CartAction {
    /// Validate a spreadsheet and preview slots.
    Import {
        /// Spreadsheet path (CSV or XLSX).
        #[arg(long)]
        file: Option<String>,
        /// Request write apply; currently refused until the write contract is confirmed.
        #[arg(long)]
        apply: bool,
    },
    /// Repeat the latest source week across a target month.
    Copy {
        /// Source month (YYYY-MM).
        #[arg(long)]
        from: Option<String>,
        /// Target month (YYYY-MM).
        #[arg(long)]
        to: Option<String>,
        /// Create the planned entries on the target month.
        #[arg(long)]
        apply: bool,
    },
    /// Export a live month to a spreadsheet.
    Export {
        /// First month of the exported range (YYYY-MM).
        #[arg(long)]
        from: Option<String>,
        /// Last month of the exported range (YYYY-MM).
        #[arg(long)]
        to: Option<String>,
        /// Output spreadsheet path (CSV or XLSX).
        #[arg(long)]
        file: Option<String>,
    },
    /// Sync the live month to a spreadsheet.
    Sync {
        /// Spreadsheet path (CSV or XLSX).
        #[arg(long)]
        file: Option<String>,
        /// Apply the computed diff to the live schedule.
        #[arg(long)]
        apply: bool,
        /// Delete live slots absent from the spreadsheet when applying.
        #[arg(long)]
        prune: bool,
    },
}

/// Protected AV assignee mutation commands.
#[derive(Debug, Subcommand)]
enum AssignAction {
    /// Change only the assignee of one AV slot.
    Swap {
        /// AV slot row id.
        #[arg(long)]
        slot: Option<i64>,
        /// Assignee user id, email, or name.
        #[arg(long)]
        to: Option<String>,
        /// Confirmation token copied from a matching dry-run preview.
        #[arg(long)]
        confirm: Option<String>,
        /// Range start (YYYY-MM-DD); defaults to the current swap window.
        #[arg(long)]
        from: Option<String>,
        /// Range end (YYYY-MM-DD); defaults to the current swap window.
        #[arg(long)]
        until: Option<String>,
        /// Location group id.
        #[arg(long, default_value_t = 0)]
        lgroup: i64,
        /// Print the preview instead of applying the swap.
        #[arg(long)]
        dry_run: bool,
    },
}

/// Cleanup history and rotation plan commands.
#[derive(Debug, Subcommand)]
enum CleanupAction {
    /// List AV history rows filtered by type.
    History {
        /// Start date (YYYY-MM-DD).
        #[arg(long)]
        from: Option<String>,
        /// End date (YYYY-MM-DD).
        #[arg(long)]
        to: Option<String>,
        /// Comma-separated AV types to keep.
        #[arg(long)]
        types: Option<String>,
    },
    /// Build or apply a deterministic cleanup rotation plan.
    Plan {
        /// Target month (YYYY-MM).
        #[arg(long)]
        month: Option<String>,
        /// Path to a JSON cleanup rules file.
        #[arg(long)]
        rules: Option<String>,
        /// Comma-separated AV types to include in the plan.
        #[arg(long)]
        types: Option<String>,
        /// Months of history to inspect (at least 1).
        #[arg(long, default_value_t = 3)]
        history_months: i64,
        /// Location group id.
        #[arg(long, default_value_t = 0)]
        lgroup: i64,
        /// Apply mutations after gate and confirm-token checks.
        #[arg(long)]
        apply: bool,
        /// Confirmation token copied from a dry-run plan.
        #[arg(long)]
        confirm: Option<String>,
    },
}

/// Shared CLI configuration derived from global flags.
struct CliContext {
    /// Base URL for API and session requests.
    base_url: String,
}

/// Read an environment variable, returning an empty string when unset.
fn env_value(key: &str) -> String {
    std::env::var(key).unwrap_or_default()
}

impl CliContext {
    /// Build an authenticated Hg client from token, profile, and blocklist configuration.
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
            if client.enable_webauthn(&credentials_path).is_ok() {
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

/// Serialize a value as compact JSON.
fn serialize_json<T>(value: &T) -> std::result::Result<String, serde_json::Error>
where
    T: serde::Serialize,
{
    serde_json::to_string(value)
}

/// Serialize a value as pretty-printed JSON bytes.
fn serialize_pretty<T>(value: &T) -> std::result::Result<Vec<u8>, serde_json::Error>
where
    T: serde::Serialize,
{
    serde_json::to_vec_pretty(value)
}

/// Serialize a value as single-line JSON to stdout.
#[expect(
    clippy::expect_used,
    reason = "CLI response types are finite serializable values; serialization failure is impossible"
)]
fn print_json<T>(value: &T)
where
    T: serde::Serialize,
{
    let raw = serialize_json(value).expect("serialize response");
    println!("{raw}");
}

/// Read a non-empty environment variable, returning None when unset or blank.
fn nonempty_env(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|value| !value.is_empty())
}

/// Parse arguments and exit with the dispatched command's status code.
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
    match Box::pin(run(cli)).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("Error: {}", err.message);
            ExitCode::from(err.code)
        }
    }
}

/// Build the shared context and dispatch the parsed command.
async fn run(cli: Cli) -> std::result::Result<ExitCode, CliError> {
    let Cli {
        base_url,
        json,
        command,
    } = cli;
    let ctx = CliContext { base_url };
    Box::pin(dispatch(&ctx, json, command)).await
}

/// Await a handler and map its success to a zero exit code.
async fn success_exit<F, T>(future: F) -> std::result::Result<ExitCode, CliError>
where
    F: Future<Output = std::result::Result<T, CliError>>,
{
    future.await?;
    Ok(ExitCode::SUCCESS)
}

/// Run parity and convert its mismatch flag into a process exit code.
#[expect(
    clippy::expect_used,
    reason = "the embedded parity catalog is a validated compile-time fixture"
)]
fn run_parity_exit(as_json: bool) -> ExitCode {
    let catalog = parity::embedded().expect("embedded parity catalog");
    parity_exit(&catalog, as_json)
}

/// Report parity for a loaded catalog and map its verdict to an exit code.
fn parity_exit(catalog: &parity::Catalog, as_json: bool) -> ExitCode {
    let outcome = parity::check(catalog, parity::COMMANDS);
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&outcome).unwrap_or_default()
        );
    } else {
        print_parity_report(&outcome);
    }
    parity_exit_code(!outcome.is_conformant())
}

/// Map whether parity detected a contract mismatch to the process exit code.
fn parity_exit_code(failed: bool) -> ExitCode {
    ExitCode::from(u8::from(failed))
}

/// Route one top-level command to its handler and map success to an exit code.
async fn dispatch(
    ctx: &CliContext,
    as_json: bool,
    command: Command,
) -> std::result::Result<ExitCode, CliError> {
    let base = &ctx.base_url;
    match command {
        Command::Auth { action } => success_exit(run_auth(ctx, base, action)).await,
        Command::Rejections { from, to, kinds } => {
            success_exit(run_rejections(base, as_json, from, to, &kinds)).await
        }
        Command::Notifications { from, to, kind } => {
            success_exit(run_notifications(base, as_json, from, to, kind.as_deref())).await
        }
        Command::Users => success_exit(run_users(ctx, as_json)).await,
        Command::Schedule { action } => success_exit(run_schedule(ctx, action)).await,
        Command::Assign { action } => {
            let AssignAction::Swap {
                slot,
                to,
                confirm,
                from,
                until,
                lgroup,
                dry_run,
            } = action;
            success_exit(Box::pin(run_assign_swap(
                ctx,
                AssignSwapArgs {
                    slot,
                    to,
                    confirm,
                    from,
                    until,
                    lgroup,
                    dry_run,
                },
            )))
            .await
        }
        Command::Cleanup { action } => success_exit(Box::pin(run_cleanup(ctx, action))).await,
        Command::Scheduling { args } => run_generated_api(ctx, "scheduling", args, as_json).await,
        Command::Fsreport { args } => run_generated_api(ctx, "fsreport", args, as_json).await,
        Command::Smpw { args } => run_generated_api(ctx, "smpw", args, as_json).await,
        Command::Circuit { args } => run_generated_api(ctx, "circuit", args, as_json).await,
        Command::Assistant { args } => run_generated_api(ctx, "assistant", args, as_json).await,
        Command::Call { resource, args } => run_generated_api(ctx, &resource, args, as_json).await,
        Command::Parity => Ok(run_parity_exit(as_json)),
    }
}

/// Print the user list as JSON; the command requires `--json`.
async fn run_users(ctx: &CliContext, as_json: bool) -> std::result::Result<(), CliError> {
    if !as_json {
        eprintln!("Usage: hourglass users --json");
        return Err(CliError::code1("missing --json flag"));
    }
    let client = ctx.hg_client(None)?;
    let users = client
        .get_users()
        .await
        .map_err(|err| CliError::code1(format!("failed to get users: {err}")))?;
    print_json(&users);
    Ok(())
}

/// Run a generated API command for one resource and report normal completion.
async fn run_generated_api(
    ctx: &CliContext,
    resource: &str,
    args: ApiArgs,
    as_json: bool,
) -> std::result::Result<ExitCode, CliError> {
    run_api(&ctx.base_url, resource, args, as_json).await?;
    Ok(ExitCode::SUCCESS)
}

/// Dispatch authentication utility subcommands.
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
        } => run_webauthn_auth(base_url, credentials, tokens, tokens_out).await,
        AuthAction::Status { tokens } => run_auth_status(ctx, tokens).await,
        AuthAction::Login => run_auth_login(ctx).await,
        AuthAction::BootstrapFirefox {
            profile,
            tokens_out,
        } => run_bootstrap_firefox(profile, tokens_out).await,
    }
}

/// Resolve credential and token output paths for `auth webauthn`.
fn resolve_webauthn_paths(
    credentials: Option<PathBuf>,
    tokens_out: Option<PathBuf>,
) -> (PathBuf, PathBuf) {
    let credentials = credentials.unwrap_or_else(|| data_dir().join("webauthn-credentials.json"));
    let tokens_out = tokens_out.unwrap_or_else(|| data_dir().join("auth-tokens.json"));
    (credentials, tokens_out)
}

/// Select the primary credential from a store or fail when none exists.
fn primary_credential(
    stored: &hourglass::StoredCredentials,
    credentials: &Path,
) -> std::result::Result<hourglass::models::Credential, CliError> {
    stored
        .first()
        .cloned()
        .ok_or_else(|| CliError::code1(format!("no credential in {}", credentials.display())))
}

/// Run the WebAuthn begin/finish exchange using an existing session when available.
async fn perform_webauthn_login(
    base_url: &str,
    tokens_path: Option<PathBuf>,
    credential: &hourglass::models::Credential,
) -> std::result::Result<(Session, hourglass::webauthn::Assertion), CliError> {
    let session = Session::new(base_url)?;
    if let Some(path) = tokens_path
        && path.exists()
    {
        session.set_tokens(&load_tokens(&path)?)?;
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
    let assertion = webauthn::create_assertion(credential, &begin, hourglass::WEB_ORIGIN)?;
    session
        .post_no_content("/api/v0.2/auth/webauthn/login/finish", &assertion.payload)
        .await?;
    Ok((session, assertion))
}

/// Build renewed tokens from the session cookies, failing when cookies are absent.
fn renewed_tokens(session: &Session) -> std::result::Result<Tokens, CliError> {
    let mut renewed = session.tokens();
    if !renewed.is_usable() {
        return Err(CliError::code1("finish returned no hglogin/XSRF cookies"));
    }
    renewed.expires_at = Some(Utc::now() + Duration::hours(8));
    Ok(renewed)
}

/// Persist renewed tokens and the incremented credential sign count.
fn persist_webauthn_renewal(
    credentials: &Path,
    tokens_out: &Path,
    stored: &mut hourglass::StoredCredentials,
    renewed: &Tokens,
    sign_count: u32,
) -> std::result::Result<(), CliError> {
    write_json(tokens_out, renewed)?;
    stored.credentials[0].sign_count = sign_count;
    stored.updated_at = Some(chrono::Utc::now());
    write_json(credentials, stored)
}

/// Run a WebAuthn login assertion and persist renewed tokens plus the credential sign count.
async fn run_webauthn_auth(
    base_url: &str,
    credentials: Option<PathBuf>,
    tokens: Option<PathBuf>,
    tokens_out: Option<PathBuf>,
) -> std::result::Result<(), CliError> {
    let (credentials, tokens_out) = resolve_webauthn_paths(credentials, tokens_out);
    let mut stored = load_credentials(&credentials)?;
    let credential = primary_credential(&stored, &credentials)?;
    let (session, assertion) = perform_webauthn_login(base_url, tokens, &credential).await?;
    let renewed = renewed_tokens(&session)?;
    persist_webauthn_renewal(
        &credentials,
        &tokens_out,
        &mut stored,
        &renewed,
        assertion.next_sign_count,
    )?;
    println!(
        "webauthn: ok credential={} sign_count={} tokens={}",
        credential.id,
        assertion.next_sign_count,
        tokens_out.display()
    );
    Ok(())
}

/// Report configured auth paths and token validity without revealing secrets.
async fn run_auth_status(
    ctx: &CliContext,
    tokens: Option<PathBuf>,
) -> std::result::Result<(), CliError> {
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
        insert_token_status_error(&mut status, "no tokens path configured");
    } else {
        fill_validated_token_status(&mut status, &client).await;
    }
    let raw = serde_json::to_string(&Value::Object(status)).unwrap_or_default();
    println!("{raw}");
    Ok(())
}

/// Mark the auth status payload as invalid with the given error message.
fn insert_token_status_error(status: &mut Map<String, Value>, message: &str) {
    status.insert("tokens_valid".into(), Value::Bool(false));
    status.insert("tokens_error".into(), Value::String(message.into()));
}

/// Validate current tokens and record expiry and cookie presence in the status payload.
async fn fill_validated_token_status(status: &mut Map<String, Value>, client: &HgClient) {
    match client.ensure_valid_tokens().await {
        Err(err) => insert_token_status_error(status, &err.to_string()),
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

/// Run headless passkey authentication and report the validated token expiry.
async fn run_auth_login(ctx: &CliContext) -> std::result::Result<(), CliError> {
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

/// Export usable Hourglass cookies from a Firefox profile into a token file.
async fn run_bootstrap_firefox(
    profile: Option<String>,
    tokens_out: Option<String>,
) -> std::result::Result<(), CliError> {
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

/// Format an optional timestamp as RFC 3339, using the zero time when absent.
fn rfc3339_or_zero(value: Option<chrono::DateTime<Utc>>) -> String {
    value.map_or_else(
        || "0001-01-01T00:00:00Z".into(),
        |value| value.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    )
}

/// Extract usable Hourglass session cookies from a Firefox profile directory.
async fn read_firefox_cookies(profile: &str) -> std::result::Result<Tokens, CliError> {
    let rows = fetch_firefox_cookie_rows(profile).await?;
    tokens_from_firefox_rows(rows)
}

/// Open the profile's cookies.sqlite read-only and select Hourglass cookie rows.
async fn fetch_firefox_cookie_rows(
    profile: &str,
) -> std::result::Result<Vec<sqlx::sqlite::SqliteRow>, CliError> {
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
    Ok(rows)
}

/// Convert a SQLite field read error into a CLI code-1 error.
#[expect(
    clippy::needless_pass_by_value,
    reason = "function pointer matches sqlx map_err item signature"
)]
fn firefox_cookie_error(err: sqlx::Error) -> CliError {
    CliError::code1(format!("failed to read Firefox cookie: {err}"))
}

/// Read one Firefox cookie row into `(name, value, expiry)`.
fn read_firefox_cookie(
    row: &sqlx::sqlite::SqliteRow,
) -> std::result::Result<(String, String, i64), CliError> {
    let name: String = row.try_get("name").map_err(firefox_cookie_error)?;
    let value: String = row.try_get("value").map_err(firefox_cookie_error)?;
    let expiry: i64 = row.try_get("expiry").map_err(firefox_cookie_error)?;
    Ok((name, value, expiry))
}

/// Return a future cookie expiry timestamp, or None when invalid or already expired.
fn future_cookie_expiry(expiry: i64, now: chrono::DateTime<Utc>) -> Option<chrono::DateTime<Utc>> {
    if expiry <= 0 {
        return None;
    }
    let expires_at = chrono::DateTime::from_timestamp(expiry, 0)?;
    if expires_at <= now {
        return None;
    }
    Some(expires_at)
}

/// Fold selected Firefox cookie rows into tokens, keeping the earliest future expiry.
fn tokens_from_firefox_rows(
    rows: Vec<sqlx::sqlite::SqliteRow>,
) -> std::result::Result<Tokens, CliError> {
    let mut tokens = Tokens::default();
    let mut earliest: Option<chrono::DateTime<Utc>> = None;
    let now = Utc::now();
    for row in rows {
        let (name, value, expiry) = read_firefox_cookie(&row)?;
        let Some(expires_at) = future_cookie_expiry(expiry, now) else {
            continue;
        };
        earliest = Some(earliest.map_or(expires_at, |previous| previous.min(expires_at)));
        if name == "hglogin" {
            tokens.hg_login = value;
        } else if name == "X-Hourglass-XSRF-Token" {
            tokens.xsrf_token = value;
        }
    }
    tokens.expires_at = earliest;
    tokens.origin = Some(hourglass::WEB_ORIGIN.into());
    Ok(tokens)
}

/// Return the parent directory of `path`, falling back to the current directory.
fn parent_or_dot(path: &Path) -> &Path {
    path.parent().unwrap_or_else(|| Path::new("."))
}

/// Create the private parent directory and atomically install the token file.
#[expect(
    clippy::expect_used,
    clippy::unwrap_in_result,
    reason = "tokens contain only finite strings and an optional timestamp"
)]
fn write_tokens_atomically(path: &Path, tokens: &Tokens) -> std::result::Result<(), CliError> {
    let dir = parent_or_dot(path);
    ensure_private_dir(dir)
        .map_err(|err| CliError::code1(format!("failed to create token directory: {err}")))?;
    let data = serialize_json(tokens)
        .expect("serialize tokens")
        .into_bytes();
    write_private_atomic(path, &data)
        .map_err(|err| CliError::code1(format!("failed to install token file: {err}")))
}

/// Dispatch read-only schedule and cart subcommands.
async fn run_schedule(
    ctx: &CliContext,
    action: ScheduleAction,
) -> std::result::Result<(), CliError> {
    match action {
        ScheduleAction::Mm { from, to, lgroup } => run_schedule_mm(ctx, from, to, lgroup).await,
        ScheduleAction::Av { from, to } => run_schedule_av(ctx, from, to).await,
        ScheduleAction::Wm { from, to } => run_schedule_wm(ctx, from, to).await,
        ScheduleAction::Privileges => run_schedule_privileges(ctx).await,
        ScheduleAction::CheckRules => run_schedule_check_rules(ctx).await,
        ScheduleAction::Assign { apply } => run_schedule_unimplemented("assign", apply),
        ScheduleAction::Unassign { apply } => run_schedule_unimplemented("unassign", apply),
        ScheduleAction::Notifications { from, to, kind } => {
            run_schedule_notifications(ctx, from, to, kind).await
        }
        ScheduleAction::Cart { action } => run_cart(ctx, action).await,
    }
}

/// List midweek meetings joined with their `mm` assignment statuses.
async fn run_schedule_mm(
    ctx: &CliContext,
    from: Option<String>,
    to: Option<String>,
    lgroup: i64,
) -> std::result::Result<(), CliError> {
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
    let notifications = client
        .get_notifications(&from, &to, "mm")
        .await
        .map_err(|err| CliError::code1(format!("failed to get mm assignment statuses: {err}")))?;
    let users = load_user_index(&client).await?;
    print_json(&enrich_meetings_with_assignments(
        &meetings,
        &notifications,
        &users,
    ));
    Ok(())
}

/// List AV attendants with resolved assignee names.
async fn run_schedule_av(
    ctx: &CliContext,
    from: Option<String>,
    to: Option<String>,
) -> std::result::Result<(), CliError> {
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
    print_json(&enrich_av_attendants(&attendants, &users));
    Ok(())
}

/// Build the Watchtower Meeting schedule from AV attendants and weekend parts.
async fn run_schedule_wm(
    ctx: &CliContext,
    from: Option<String>,
    to: Option<String>,
) -> std::result::Result<(), CliError> {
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
    print_json(&build_wm_schedule(&attendants, &parts, &users));
    Ok(())
}

/// List privilege rows with resolved assignee names.
async fn run_schedule_privileges(ctx: &CliContext) -> std::result::Result<(), CliError> {
    let client = ctx.hg_client(None)?;
    let privileges = client
        .get_privileges()
        .await
        .map_err(|err| CliError::code1(format!("failed to get privileges: {err}")))?;
    let users = load_user_index(&client).await?;
    print_json(&enrich_privileges(&privileges, &users));
    Ok(())
}

/// Print the account's check-rule statuses.
async fn run_schedule_check_rules(ctx: &CliContext) -> std::result::Result<(), CliError> {
    let client = ctx.hg_client(None)?;
    let rules = client
        .get_check_rules()
        .await
        .map_err(|err| CliError::code1(format!("failed to get check rules: {err}")))?;
    print_json(&rules);
    Ok(())
}

/// Report an undiscovered schedule endpoint without performing any write.
fn run_schedule_unimplemented(name: &str, apply: bool) -> std::result::Result<(), CliError> {
    if !apply {
        eprintln!("Info: {name} running in dry-run mode (use --apply to attempt actual operation)");
    }
    Err(CliError::exit2(
        "not implemented yet: endpoint not discovered",
    ))
}

/// List declined notifications enriched with names and midweek part titles.
async fn run_schedule_notifications(
    ctx: &CliContext,
    from: Option<String>,
    to: Option<String>,
    kind: Option<String>,
) -> std::result::Result<(), CliError> {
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
            .map_err(|err| CliError::code1(format!("failed to get notifications: {err}")))?,
        _ => client
            .get_notifications_by_types(&from, &to, &[])
            .await
            .map_err(|err| CliError::code1(format!("failed to get notifications: {err}")))?,
    };
    let users = load_user_index(&client).await?;
    let part_titles = if needs_mm_titles(kind.as_deref(), &notifications)
        && let Ok(meetings) = client.get_meetings(&from, &to, 0).await
    {
        part_titles_from_meetings(&meetings)
    } else {
        std::collections::HashMap::new()
    };
    print_json(&enrich_declined_notifications(
        &notifications,
        &users,
        Some(&part_titles),
    ));
    Ok(())
}

/// Decide whether notification enrichment needs meeting part titles.
fn needs_mm_titles(notif_type: Option<&str>, notifications: &[hourglass::Notification]) -> bool {
    if notif_type.is_none_or(str::is_empty) || notif_type == Some("mm") {
        return true;
    }
    notifications
        .iter()
        .any(|notification| notification.kind == "mm")
}

/// Fetch all users and index them by id.
async fn load_user_index(
    client: &HgClient,
) -> std::result::Result<std::collections::HashMap<i64, hourglass::models::User>, CliError> {
    let users = client
        .get_users()
        .await
        .map_err(|err| CliError::code1(format!("failed to get users: {err}")))?;
    Ok(index_users_by_id(&users))
}

/// Parse a `YYYY-MM` month flag into its first day, failing with exit code 2.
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

/// Return the last day of the month containing `month`.
fn month_last_day(month: NaiveDate) -> NaiveDate {
    month
        .checked_add_months(Months::new(1))
        .and_then(|next| next.checked_sub_signed(Duration::days(1)))
        .unwrap_or(month)
}

/// Render cart problems as display strings for JSON output.
fn problem_texts(problems: &[cart::Problem]) -> Vec<String> {
    problems.iter().map(ToString::to_string).collect()
}

/// Read and parse a cart spreadsheet, converting XLSX to CSV first when needed.
async fn read_cart_sheet(file: &str) -> std::result::Result<Vec<cart::Row>, CliError> {
    if file.is_empty() {
        return Err(CliError::exit2("missing --file with the spreadsheet path"));
    }
    let (csv_path, _guard) = sheet_as_csv(file).await?;
    let source = fs::read_to_string(&csv_path).map_err(code1_display)?;
    cart::parse(&source).map_err(CliError::code1)
}

/// Build a code-1 CLI error from a displayable client error.
fn code1_display(err: impl std::fmt::Display) -> CliError {
    CliError::code1(err.to_string())
}

/// Format a date as the API's `YYYY-MM-DD` query value.
fn format_day(date: NaiveDate) -> String {
    date.format("%Y-%m-%d").to_string()
}

/// Fetch public-witnessing locations, converting client errors to CLI code 1.
async fn fetch_pw_locations(
    client: &HgClient,
) -> std::result::Result<Vec<hourglass::models::PWLocation>, CliError> {
    client.get_pw_locations().await.map_err(code1_display)
}

/// Fetch all users as a list for cart operations.
async fn fetch_cart_users(
    client: &HgClient,
) -> std::result::Result<Vec<hourglass::models::User>, CliError> {
    client.get_users().await.map_err(code1_display)
}

/// Fetch a PW schedule window, converting client errors to CLI code 1.
async fn fetch_pw_schedule(
    client: &HgClient,
    start: &str,
    end: &str,
) -> std::result::Result<Vec<hourglass::models::PWSlot>, CliError> {
    client
        .get_pw_schedule(start, end)
        .await
        .map_err(code1_display)
}

/// Parse a CSV cart spreadsheet and return its rows.
fn read_cart_csv_file(file: &str) -> std::result::Result<Vec<cart::Row>, CliError> {
    let source = fs::read_to_string(file).map_err(code1_display)?;
    cart::parse(&source).map_err(CliError::code1)
}

/// Resolve the month span covered by parsed cart rows.
fn sheet_month_range(rows: &[cart::Row]) -> std::result::Result<(NaiveDate, NaiveDate), CliError> {
    cart::sheet_months(rows).ok_or_else(|| CliError::code1("empty spreadsheet"))
}

/// Build the blocking error for a spreadsheet with validation problems.
fn cart_problems_error(count: usize) -> CliError {
    CliError::code1(format!(
        "spreadsheet has {count} problem(s); nothing will be written"
    ))
}

/// Dispatch public witnessing cart spreadsheet subcommands.
async fn run_cart(ctx: &CliContext, action: CartAction) -> std::result::Result<(), CliError> {
    match action {
        CartAction::Import { file, apply } => run_cart_import(ctx, file, apply).await,
        CartAction::Copy { from, to, apply } => run_cart_copy(ctx, from, to, apply).await,
        CartAction::Export { from, to, file } => run_cart_export(ctx, from, to, file).await,
        CartAction::Sync { file, apply, prune } => run_cart_sync(ctx, file, apply, prune).await,
    }
}

/// Validate a cart spreadsheet and preview the slots it would create.
async fn run_cart_import(
    ctx: &CliContext,
    file: Option<String>,
    apply: bool,
) -> std::result::Result<(), CliError> {
    let file = file.unwrap_or_default();
    if file.is_empty() {
        return Err(CliError::exit2("missing --file with the spreadsheet path"));
    }
    let rows = read_cart_csv_file(&file)?;
    let (start, end) = sheet_month_range(&rows)?;
    let client = ctx.hg_client(None)?;
    let locations = fetch_pw_locations(&client).await?;
    let users = fetch_cart_users(&client).await?;
    let existing = fetch_pw_schedule(&client, &format_day(start), &format_day(end)).await?;
    let plan = cart::build(&rows, &locations, &users, &existing);
    let result = json!({
        "entries": plan.entries,
        "problems": problem_texts(&plan.problems),
        "applied": false,
    });
    print_json(&result);
    if !plan.problems.is_empty() {
        return Err(cart_problems_error(plan.problems.len()));
    }
    if apply {
        return Err(CliError::code1(
            "write apply is not enabled yet: Hourglass write contract not confirmed",
        ));
    }
    Ok(())
}

/// Create copy-plan entries and map failures to the progress-aware CLI error.
async fn create_copy_entries(
    client: &HgClient,
    entries: &[cart::Entry],
) -> std::result::Result<usize, CliError> {
    match create_cart_entries(client, entries).await {
        Ok(created) => Ok(created),
        Err((created, err)) => Err(CliError::code1(format!(
            "failed to create assignment {} of {}: {err}",
            created + 1,
            entries.len()
        ))),
    }
}

/// Copy the latest source week into a target month, applying entries when confirmed.
async fn run_cart_copy(
    ctx: &CliContext,
    from: Option<String>,
    to: Option<String>,
    apply: bool,
) -> std::result::Result<(), CliError> {
    let from = from.unwrap_or_default();
    let to = to.unwrap_or_default();
    let start = parse_month(&from, "--from")?;
    let target = parse_month(&to, "--to")?;
    let client = ctx.hg_client(None)?;
    let source = fetch_pw_schedule(
        &client,
        &format_day(start),
        &format_day(month_last_day(start)),
    )
    .await?;
    let existing = fetch_pw_schedule(
        &client,
        &format_day(target),
        &format_day(month_last_day(target)),
    )
    .await?;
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
        print_json(&result);
        return Ok(());
    }
    let created = create_copy_entries(&client, &plan.entries).await?;
    let after = fetch_pw_schedule(
        &client,
        &format_day(target),
        &format_day(month_last_day(target)),
    )
    .await?;
    result["applied"] = Value::Bool(true);
    result["created"] = json!(created);
    result["target_after"] = json!(after.len());
    print_json(&result);
    Ok(())
}

/// Export live cart slots for a month range to a CSV or XLSX file.
async fn run_cart_export(
    ctx: &CliContext,
    from: Option<String>,
    to: Option<String>,
    file: Option<String>,
) -> std::result::Result<(), CliError> {
    let from = from.unwrap_or_default();
    let to = to.unwrap_or_default();
    let start = parse_month(&from, "--from")?;
    let end = parse_month(&to, "--to")?;
    let file = file.unwrap_or_default();
    if file.is_empty() {
        return Err(CliError::exit2("missing --file with the output path"));
    }
    let client = ctx.hg_client(None)?;
    let slots = fetch_pw_schedule(
        &client,
        &format_day(start),
        &format_day(month_last_day(end)),
    )
    .await?;
    let locations = fetch_pw_locations(&client).await?;
    let users = fetch_cart_users(&client).await?;
    let (rows, problems) = cart::to_sheet(&slots, &locations, &users);
    write_sheet(&file, &rows).await?;
    print_json(&json!({
        "file": file,
        "rows": rows.len(),
        "problems": problems,
    }));
    Ok(())
}

/// Build the initial JSON summary for a cart sync diff.
fn cart_sync_result(diff: &cart::MonthDiff, problems: &[cart::Problem], prune: bool) -> Value {
    json!({
        "create": diff.create.len(),
        "delete": diff.delete.len(),
        "problems": problem_texts(problems),
        "prune": prune,
        "applied": false,
    })
}

/// Convert a create failure during sync into a code-1 CLI error.
fn cart_sync_create_error(error: (usize, Error)) -> CliError {
    let (_created, err) = error;
    CliError::code1(format!("failed to create assignment: {err}"))
}

/// Remove one live cart slot, mapping client errors to a code-1 CLI error.
async fn remove_cart_slot(client: &HgClient, id: i64) -> std::result::Result<(), CliError> {
    client
        .delete_pw_slot(id)
        .await
        .map_err(|err| CliError::code1(format!("failed to remove assignment: {err}")))
}

/// Create missing cart slots and optionally prune removed ones.
async fn apply_cart_sync(
    client: &HgClient,
    diff: &cart::MonthDiff,
    prune: bool,
) -> std::result::Result<(), CliError> {
    create_cart_entries(client, &diff.create)
        .await
        .map_err(cart_sync_create_error)?;
    if prune {
        for slot in &diff.delete {
            remove_cart_slot(client, slot.id).await?;
        }
    }
    Ok(())
}

/// Diff a spreadsheet against the live schedule and optionally apply the changes.
async fn run_cart_sync(
    ctx: &CliContext,
    file: Option<String>,
    apply: bool,
    prune: bool,
) -> std::result::Result<(), CliError> {
    let file = file.unwrap_or_default();
    let rows = read_cart_sheet(&file).await?;
    let client = ctx.hg_client(None)?;
    let locations = fetch_pw_locations(&client).await?;
    let users = fetch_cart_users(&client).await?;
    let (desired, problems) = cart::desired(&rows, &locations, &users);
    let (start, end) = sheet_month_range(&rows)?;
    let live = fetch_pw_schedule(&client, &format_day(start), &format_day(end)).await?;
    let diff = cart::compare(&desired, &live);
    let mut result = cart_sync_result(&diff, &problems, prune);
    if !problems.is_empty() {
        print_json(&result);
        return Err(cart_problems_error(problems.len()));
    }
    if !apply || diff.is_empty() {
        print_json(&result);
        return Ok(());
    }
    apply_cart_sync(&client, &diff, prune).await?;
    result["applied"] = Value::Bool(true);
    print_json(&result);
    Ok(())
}

/// Upsert cart entries in order, returning created count or the failing index and error.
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

/// Convert a spreadsheet with headless `soffice` under a 90-second timeout.
async fn convert_with_soffice(
    input: &Path,
    target_format: &str,
    out_dir: &Path,
) -> std::result::Result<(), CliError> {
    convert_with_soffice_limit(
        Path::new("soffice"),
        StdDuration::from_secs(90),
        input,
        target_format,
        out_dir,
    )
    .await
}

/// Convert a spreadsheet with the given `soffice` binary and timeout.
async fn convert_with_soffice_limit(
    binary: &Path,
    limit: StdDuration,
    input: &Path,
    target_format: &str,
    out_dir: &Path,
) -> std::result::Result<(), CliError> {
    let command = tokio::process::Command::new(binary)
        .arg("--headless")
        .arg("--convert-to")
        .arg(target_format)
        .arg("--outdir")
        .arg(out_dir)
        .arg(input)
        .output();
    let output = tokio::time::timeout(limit, command)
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
    Ok(())
}

/// Return a CSV path for the spreadsheet, converting XLSX into a temporary directory.
async fn sheet_as_csv(
    path: &str,
) -> std::result::Result<(String, Option<tempfile::TempDir>), CliError> {
    if !path.to_ascii_lowercase().ends_with(".xlsx") {
        return Ok((path.to_string(), None));
    }
    let dir = tempfile::tempdir().map_err(|err| CliError::code1(err.to_string()))?;
    convert_with_soffice(Path::new(path), "csv", dir.path()).await?;
    let base = Path::new(path)
        .file_stem()
        .map_or_else(String::new, |stem| stem.to_string_lossy().to_string());
    let csv_path = dir.path().join(format!("{base}.csv"));
    Ok((csv_path.to_string_lossy().to_string(), Some(dir)))
}

/// Serialize export rows into CSV bytes with the fixed cart header.
fn encode_sheet_csv(rows: &[cart::ExportRow]) -> Vec<u8> {
    let mut writer = csv::Writer::from_writer(Vec::new());
    let _ = writer.write_record(cart::COLUMNS);
    for row in rows {
        let _ = writer.write_record([
            row.location.as_str(),
            row.date.as_str(),
            row.start.as_str(),
            row.end.as_str(),
            row.publisher1.as_str(),
            row.publisher2.as_str(),
        ]);
    }
    writer.into_inner().unwrap_or_default()
}

/// Write export rows to a CSV or XLSX file with private permissions.
async fn write_sheet(path: &str, rows: &[cart::ExportRow]) -> std::result::Result<(), CliError> {
    let temp_dir = tempfile::tempdir().map_err(|err| CliError::code1(err.to_string()))?;
    write_sheet_with_dir(path, rows, temp_dir.path()).await
}

/// Write a CSV or XLSX export using the given scratch directory for conversions.
async fn write_sheet_with_dir(
    path: &str,
    rows: &[cart::ExportRow],
    temp_dir: &Path,
) -> std::result::Result<(), CliError> {
    let csv_bytes = encode_sheet_csv(rows);
    if !path.to_ascii_lowercase().ends_with(".xlsx") {
        write_file_mode(Path::new(path), &csv_bytes, 0o600)?;
        return Ok(());
    }
    let csv_path = temp_dir.join("export.csv");
    fs::write(&csv_path, csv_bytes).map_err(|err| CliError::code1(err.to_string()))?;
    convert_with_soffice(&csv_path, "xlsx", temp_dir).await?;
    let generated = temp_dir.join("export.xlsx");
    let content = fs::read(&generated).map_err(|err| CliError::code1(err.to_string()))?;
    write_file_mode(Path::new(path), &content, 0o600)?;
    Ok(())
}

/// Raw arguments for a protected AV assignee swap.
struct AssignSwapArgs {
    /// AV slot row id.
    slot: Option<i64>,
    /// Assignee user id, email, or name.
    to: Option<String>,
    /// Confirmation token copied from a matching dry-run preview.
    confirm: Option<String>,
    /// Range start (YYYY-MM-DD); defaults to the current swap window.
    from: Option<String>,
    /// Range end (YYYY-MM-DD); defaults to the current swap window.
    until: Option<String>,
    /// Location group id.
    lgroup: i64,
    /// Print the preview instead of applying.
    dry_run: bool,
}

/// Validated swap inputs after flag checks and range defaults.
struct AssignSwapInput {
    /// AV slot row id.
    slot: i64,
    /// Assignee user reference.
    to: String,
    /// Confirmation token for write mode.
    confirm: String,
    /// Whether the command stays in preview mode.
    dry_run: bool,
    /// Range start (YYYY-MM-DD).
    from: String,
    /// Range end (YYYY-MM-DD).
    until: String,
    /// Location group id.
    lgroup: i64,
}

/// Validate swap flags, enforce write gates, and resolve the default date range.
fn resolve_assign_swap(args: AssignSwapArgs) -> std::result::Result<AssignSwapInput, CliError> {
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
    Ok(AssignSwapInput {
        slot,
        to,
        confirm,
        dry_run,
        from,
        until,
        lgroup: args.lgroup,
    })
}

/// Preview or apply a single protected AV assignee swap.
async fn run_assign_swap(
    ctx: &CliContext,
    args: AssignSwapArgs,
) -> std::result::Result<(), CliError> {
    let request = resolve_assign_swap(args)?;
    let client = ctx.hg_client(None)?;
    let row = client
        .find_av_attendant_by_id(request.slot, &request.from, &request.until, request.lgroup)
        .await?;
    let users_list = client
        .get_users()
        .await
        .map_err(|err| CliError::code1(format!("failed to get users: {err}")))?;
    let target = resolve_user_ref(&request.to, &users_list)?;
    let users = index_users_by_id(&users_list);
    let preview = build_assign_swap_preview(&row, &target, request.lgroup, &users);
    if request.dry_run {
        print_json(&preview);
        return Ok(());
    }
    apply_assign_swap(&client, &request, &target, &users, preview).await
}

/// Re-fetch the slot, verify the confirm token, then persist the new assignee.
async fn apply_assign_swap(
    client: &HgClient,
    request: &AssignSwapInput,
    target: &hourglass::models::User,
    users: &std::collections::HashMap<i64, hourglass::models::User>,
    preview: hourglass::models::AssignSwapResult,
) -> std::result::Result<(), CliError> {
    let fresh = client
        .find_av_attendant_by_id(request.slot, &request.from, &request.until, request.lgroup)
        .await?;
    let live = build_assign_swap_preview(&fresh, target, request.lgroup, users);
    if !bool::from(request.confirm.as_bytes().ct_eq(live.confirm.as_bytes())) {
        return Err(CliError::exit2(
            "confirm token mismatch or stale preview; re-run --dry-run",
        ));
    }
    let mut next = fresh;
    next.assignee = Some(target.id);
    let updated = client
        .save_av_attendant_assignee(&next, request.lgroup)
        .await
        .map_err(|err| CliError::code1(format!("failed to swap assignee: {err}")))?;
    let mut result = preview;
    result.dry_run = false;
    result.applied = true;
    result.confirm.clear();
    result.before = live.before;
    result.after.assignee_id = updated.assignee;
    result.after.assignee_name = lookup_optional_user_name(users, updated.assignee);
    if updated.updated_at.is_some() {
        result.after.updated_at = assign_swap_version(&updated);
    }
    print_json(&result);
    Ok(())
}

/// Split a comma-separated type list, trimming and dropping empty entries.
fn split_types(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
        .collect()
}

/// Options for building or applying a cleanup rotation plan.
struct CleanupPlanOptions {
    /// Target month (YYYY-MM).
    month: Option<String>,
    /// Path to a JSON cleanup rules file.
    rules: Option<String>,
    /// Comma-separated AV types for this plan.
    types: Option<String>,
    /// Months of history to inspect.
    history_months: i64,
    /// Location group id.
    lgroup: i64,
    /// Whether to apply mutations after gate checks.
    apply: bool,
    /// Confirmation token from a matching dry-run plan.
    confirm: Option<String>,
}

/// Dispatch cleanup history and rotation plan subcommands.
async fn run_cleanup(ctx: &CliContext, action: CleanupAction) -> std::result::Result<(), CliError> {
    match action {
        CleanupAction::History { from, to, types } => {
            run_cleanup_history(ctx, from, to, types).await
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
            run_cleanup_plan(
                ctx,
                CleanupPlanOptions {
                    month,
                    rules,
                    types,
                    history_months,
                    lgroup,
                    apply,
                    confirm,
                },
            )
            .await
        }
    }
}

/// List AV history rows filtered to the requested types.
async fn run_cleanup_history(
    ctx: &CliContext,
    from: Option<String>,
    to: Option<String>,
    types: Option<String>,
) -> std::result::Result<(), CliError> {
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
    print_json(&filtered);
    Ok(())
}

/// Read cleanup rules from JSON and override their AV type filter.
fn load_cleanup_rules(path: &str, types: &str) -> std::result::Result<CleanupRules, CliError> {
    let raw = fs::read_to_string(Path::new(path))
        .map_err(|err| CliError::code1(format!("failed to read cleanup rules: {err}")))?;
    let mut rules: CleanupRules = serde_json::from_str(&raw)
        .map_err(|err| CliError::code1(format!("failed to parse cleanup rules: {err}")))?;
    rules.types = split_types(types);
    Ok(rules)
}

/// Build or apply a deterministic cleanup rotation plan.
async fn run_cleanup_plan(
    ctx: &CliContext,
    options: CleanupPlanOptions,
) -> std::result::Result<(), CliError> {
    let CleanupPlanOptions {
        month,
        rules: rules_path,
        types,
        history_months,
        lgroup,
        apply,
        confirm,
    } = options;
    let (Some(month), Some(rules_path), Some(types)) = (month, rules_path, types) else {
        return Err(CliError::code1(
            "usage: hourglass cleanup plan --month YYYY-MM --rules FILE --types type[,type] [--history-months N] [--lgroup N] [--apply --confirm TOKEN] --json",
        ));
    };
    if history_months < 1 {
        return Err(CliError::code1("--history-months must be at least 1"));
    }
    let month_date = parse_month(&month, "--month")
        .map_err(|_err| CliError::code1(format!("invalid --month {month:?}")))?;
    let rules = load_cleanup_rules(&rules_path, &types)?;
    let client = ctx.hg_client(None)?;
    let plan = build_plan_for(&client, month_date, &rules, history_months, lgroup).await?;
    if !apply {
        print_json(&plan);
        return Ok(());
    }
    apply_cleanup_plan(&client, month_date, &rules, history_months, lgroup, confirm).await
}

/// Enforce apply gates, verify the confirm token, and persist cleanup assignments.
async fn apply_cleanup_plan(
    client: &HgClient,
    month_date: NaiveDate,
    rules: &CleanupRules,
    history_months: i64,
    lgroup: i64,
    confirm: Option<String>,
) -> std::result::Result<(), CliError> {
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
    let live = build_plan_for(client, month_date, rules, history_months, lgroup).await?;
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
            .map_err(|err| CliError::code1(format!("failed to apply cleanup assignment: {err}")))?;
    }
    let mut applied = live;
    applied.dry_run = false;
    applied.confirm.clear();
    print_json(&applied);
    Ok(())
}

/// Fetch history, target month, and users, then build a cleanup rotation plan.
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

/// List declined assignment rejections in JSON or tab-separated rows.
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
        let raw = serde_json::to_string_pretty(&rows).unwrap_or_default();
        println!("{raw}");
        return Ok(());
    }
    for row in &rows {
        println!("{}\t{}\t{}\t{}", row.when, row.section, row.who, row.what);
    }
    eprintln!("{} row(s)", rows.len());
    Ok(())
}

/// List notification rows in JSON or tab-separated form.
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
        let raw = serde_json::to_string_pretty(&rows).unwrap_or_default();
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

/// List generated endpoints for a resource in JSON or as a table.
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
        println!(
            "{}",
            serde_json::to_string_pretty(&rows).unwrap_or_default()
        );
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

/// Assembled request inputs and execution flags for a generated endpoint call.
struct ApiInvocation {
    /// Validated path/query parameters and parsed body.
    call: hourglass::client::Call,
    /// Print the planned request without sending it.
    dry_run: bool,
    /// Confirm write execution.
    yes: bool,
}

/// Resolve an action slug for a resource, returning an error listing available slugs.
fn resolve_api_spec(
    resource: &str,
    action: &str,
) -> std::result::Result<&'static api::EndpointSpec, CliError> {
    api::find(resource, action).ok_or_else(|| unknown_action_error(resource, action))
}

/// Build the unknown-action error with a preview of available slugs for the resource.
fn unknown_action_error(resource: &str, action: &str) -> CliError {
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
}

/// Build call inputs from parsed API flags, reading a file body when prefixed with `@`.
fn build_api_invocation(args: ApiArgs) -> std::result::Result<ApiInvocation, CliError> {
    let mut call = hourglass::client::Call::default();
    call.params.extend(args.param);
    call.query.extend(args.query);
    call.body = args.body.as_deref().map(parse_body).transpose()?;
    Ok(ApiInvocation {
        call,
        dry_run: args.dry_run,
        yes: args.yes,
    })
}

/// Run a generated endpoint call, printing a dry-run plan or the redacted response.
async fn run_api(
    base_url: &str,
    resource: &str,
    args: ApiArgs,
    as_json: bool,
) -> std::result::Result<(), CliError> {
    let Some(action) = args.action.clone() else {
        return list_resource(resource, as_json).map_err(Into::into);
    };
    let spec = resolve_api_spec(resource, &action)?;
    let invocation = build_api_invocation(args)?;
    if invocation.dry_run {
        print_plan(&invocation.call.plan(base_url, spec)?, as_json);
        return Ok(());
    }
    execute_api_call(base_url, spec, &invocation, as_json).await
}

/// Send a prepared endpoint call through an authenticated session.
async fn execute_api_call(
    base_url: &str,
    spec: &api::EndpointSpec,
    invocation: &ApiInvocation,
    as_json: bool,
) -> std::result::Result<(), CliError> {
    let client = hourglass::client::Client::with_session(session_with_tokens(base_url)?);
    match client
        .execute(spec, &invocation.call, invocation.yes)
        .await?
    {
        hourglass::client::Outcome::DryRun(plan) => print_plan(&plan, as_json),
        hourglass::client::Outcome::Response { status, body } => {
            print_api_response(status, &body, as_json);
        }
    }
    Ok(())
}

/// Print an API response as redacted JSON or status plus a pretty body.
fn print_api_response(status: u16, body: &str, as_json: bool) {
    if as_json {
        let parsed: Value = serde_json::from_str(body).unwrap_or_else(|_| json!(body));
        println!(
            "{}",
            json!({"status": status, "body": redact::value(&parsed)})
        );
    } else {
        println!("{status}");
        println!("{}", pretty_body(body));
    }
}

/// Print a dry-run request plan in JSON or human-readable form.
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

/// Pretty-print JSON bodies with secrets redacted, falling back to raw text.
fn pretty_body(body: &str) -> String {
    serde_json::from_str::<Value>(body).map_or_else(
        |_| body.to_string(),
        |value| serde_json::to_string_pretty(&redact::value(&value)).unwrap_or_default(),
    )
}

/// Parse a repeatable `key=value` CLI argument.
fn pair(value: &str) -> std::result::Result<(String, String), String> {
    value
        .split_once('=')
        .map(|(key, val)| (key.to_string(), val.to_string()))
        .ok_or_else(|| format!("expected key=value, got `{value}`"))
}

/// Parse inline JSON or read JSON from an `@path` body argument.
fn parse_body(raw: &str) -> std::result::Result<Value, CliError> {
    let text = if let Some(path) = raw.strip_prefix('@') {
        fs::read_to_string(path).map_err(|err| CliError::code1(format!("{path}: {err}")))?
    } else {
        raw.to_string()
    };
    serde_json::from_str(&text).map_err(|err| CliError::code1(format!("invalid JSON body: {err}")))
}

/// Resolve optional date bounds with today/14-day defaults and validate ordering.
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

/// Load a private credentials file, rejecting group/world-readable modes.
fn load_credentials(path: &Path) -> std::result::Result<hourglass::StoredCredentials, CliError> {
    check_private(path)?;
    let raw = fs::read_to_string(path)
        .map_err(|err| CliError::code1(format!("{}: {err}", path.display())))?;
    serde_json::from_str(&raw).map_err(|err| CliError::code1(format!("{}: {err}", path.display())))
}

/// Load a private token file, rejecting group/world-readable modes.
fn load_tokens(path: &Path) -> std::result::Result<Tokens, CliError> {
    check_private(path)?;
    let raw = fs::read_to_string(path)
        .map_err(|err| CliError::code1(format!("{}: {err}", path.display())))?;
    serde_json::from_str(&raw).map_err(|err| CliError::code1(format!("{}: {err}", path.display())))
}

/// Reject files readable by group or world, requiring owner-only permissions.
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

/// Serialize a value as pretty JSON and write it atomically with private permissions.
#[expect(
    clippy::expect_used,
    clippy::unwrap_in_result,
    reason = "CLI credential and token payloads are finite serializable values"
)]
fn write_json<T>(path: &Path, value: &T) -> std::result::Result<(), CliError>
where
    T: serde::Serialize,
{
    let raw = serialize_pretty(value).expect("serialize JSON");
    write_private_atomic(path, &raw).map_err(Into::into)
}

/// Resolve the Hourglass data directory from env or the default HOME location.
fn data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("HOURGLASS_DATA_DIR") {
        return PathBuf::from(dir);
    }
    std::env::var_os("HOME").map_or_else(
        || PathBuf::from(".hourglass-cli"),
        |home| PathBuf::from(home).join(".hourglass-cli"),
    )
}

/// Create a session seeded with persisted tokens when the token file exists.
fn session_with_tokens(base_url: &str) -> std::result::Result<Session, CliError> {
    let session = Session::new(base_url)?;
    let path = data_dir().join("auth-tokens.json");
    if path.exists() {
        session.set_tokens(&load_tokens(&path)?)?;
    }
    Ok(session)
}

/// Compute `part` as a percentage of `total`, returning zero for an empty total.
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

/// Print the human-readable parity report in its fixed section order.
fn print_parity_report(outcome: &parity::Outcome) {
    print_parity_totals(outcome);
    print_parity_conformance(outcome);
    print_parity_missing(outcome);
    print_parity_unverified(outcome);
    print_parity_client_only();
    print_parity_verdict(outcome);
}

/// Print endpoint totals, coverage percentages, and per-resource counts.
fn print_parity_totals(outcome: &parity::Outcome) {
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
}

/// Print contract mismatches when any endpoint failed conformance checks.
fn print_parity_conformance(outcome: &parity::Outcome) {
    if outcome.conformance.is_empty() {
        return;
    }
    println!("\ncontract mismatches:");
    for failure in outcome.conformance.iter().take(20) {
        println!("  {} {}: {}", failure.id, failure.command, failure.reason);
    }
}

/// Print missing-by-module counts and the first uncovered endpoints.
fn print_parity_missing(outcome: &parity::Outcome) {
    if outcome.missing.is_empty() {
        return;
    }
    println!("\nmissing by module:");
    for (module, count) in parity::missing_by_module(outcome) {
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

/// Print unverified counts by resource when verification is incomplete.
fn print_parity_unverified(outcome: &parity::Outcome) {
    if outcome.unverified.is_empty() {
        return;
    }
    println!("\nunverified by resource:");
    for (resource, count) in parity::unverified_by_resource(outcome) {
        println!("  {count:>4}  {resource}");
    }
}

/// Print features that exist only client-side without an API endpoint.
fn print_parity_client_only() {
    println!("\nclient-side only (no API):");
    for item in parity::client_only() {
        println!("  - {item}");
    }
}

/// Print failure and verification notes for incomplete parity results.
fn print_parity_verdict(outcome: &parity::Outcome) {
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

/// Unit tests for CLI helpers, token file safety, and parity output.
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

    struct Broken;

    impl serde::Serialize for Broken {
        fn serialize<S>(&self, _serializer: S) -> std::result::Result<S::Ok, S::Error>
        where
            S: serde::Serializer,
        {
            Err(serde::ser::Error::custom("boom"))
        }
    }

    #[test]
    fn json_and_token_writers_cover_serializer_and_io_errors() {
        let dir = tempfile::tempdir().expect("dir");
        assert_eq!(parent_or_dot(Path::new("/")), Path::new("."));
        assert_eq!(parent_or_dot(Path::new("dir/token.json")), Path::new("dir"));
        serialize_json(&Broken).expect_err("serializer error");
        serialize_pretty(&Broken).expect_err("pretty serializer error");
        assert!(write_json(dir.path(), &Tokens::default()).is_err());
        let path = dir.path().join("tokens.json");
        write_tokens_atomically(&path, &Tokens::default()).expect("atomic tokens");
        let dir_path = dir.path().join("as-dir");
        fs::create_dir_all(&dir_path).expect("dir");
        let err =
            write_tokens_atomically(&dir_path, &Tokens::default()).expect_err("install error");
        assert!(
            err.message.contains("failed to install token file"),
            "{err:?}"
        );
        let blocker = dir.path().join("blocker");
        fs::write(&blocker, b"x").expect("blocker");
        let err = write_tokens_atomically(&blocker.join("tokens.json"), &Tokens::default())
            .expect_err("dir error");
        assert!(
            err.message.contains("failed to create token directory"),
            "{err:?}"
        );
    }

    #[test]
    fn month_parsing_and_sheet_helpers_cover_edges() {
        assert_eq!(
            parse_month("2026-03", "--from").expect("month"),
            NaiveDate::from_ymd_opt(2026, 3, 1).expect("date")
        );
        assert!(
            parse_month("bad", "--from")
                .expect_err("missing dash")
                .message
                .contains("YYYY-MM")
        );
        assert!(
            parse_month("2026-xx", "--from")
                .expect_err("bad month")
                .message
                .contains("YYYY-MM")
        );
        assert!(
            parse_month("2026-13", "--from")
                .expect_err("bad date")
                .message
                .contains("YYYY-MM")
        );
        assert!(
            sheet_month_range(&[])
                .expect_err("empty")
                .message
                .contains("empty spreadsheet")
        );
        assert_eq!(percent_of(1, 0), 0.0);
        assert_eq!(percent_of(1, 2), 50.0);
    }

    #[tokio::test]
    async fn firefox_cookie_field_type_errors_are_reported() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("sqlite");
        let bad_name = sqlx::query("SELECT 1 AS name, 'v' AS value, 1 AS expiry")
            .fetch_one(&pool)
            .await
            .expect("row");
        assert!(
            read_firefox_cookie(&bad_name)
                .expect_err("name type")
                .message
                .contains("failed to read Firefox cookie")
        );
        let bad_value = sqlx::query("SELECT 'hglogin' AS name, 2 AS value, 1 AS expiry")
            .fetch_one(&pool)
            .await
            .expect("row");
        assert!(
            read_firefox_cookie(&bad_value)
                .expect_err("value type")
                .message
                .contains("failed to read Firefox cookie")
        );
        let bad_expiry = sqlx::query("SELECT 'hglogin' AS name, 'v' AS value, 'bad' AS expiry")
            .fetch_one(&pool)
            .await
            .expect("row");
        assert!(
            read_firefox_cookie(&bad_expiry)
                .expect_err("expiry type")
                .message
                .contains("failed to read Firefox cookie")
        );
        pool.close().await;
    }

    #[test]
    fn future_cookie_expiry_covers_all_gates() {
        let now = Utc::now();
        assert_eq!(future_cookie_expiry(0, now), None);
        assert_eq!(future_cookie_expiry(-1, now), None);
        assert_eq!(future_cookie_expiry(i64::MAX, now), None);
        assert_eq!(
            future_cookie_expiry((now - Duration::days(1)).timestamp(), now),
            None
        );
        assert!(future_cookie_expiry((now + Duration::days(1)).timestamp(), now).is_some());
    }

    #[tokio::test]
    async fn firefox_rows_cover_unknown_cookie_names() {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("sqlite");
        let rows = sqlx::query(
            "SELECT 'other' AS name, 'value' AS value, 1900000000 AS expiry \
             UNION ALL SELECT 'hglogin', 'login', 1900000001 \
             UNION ALL SELECT 'X-Hourglass-XSRF-Token', 'xsrf', 1900000002 \
             UNION ALL SELECT 'hglogin', 'ignored', 0",
        )
        .fetch_all(&pool)
        .await
        .expect("rows");
        pool.close().await;
        let tokens = tokens_from_firefox_rows(rows).expect("tokens");
        assert_eq!(tokens.hg_login, "login");
        assert_eq!(tokens.xsrf_token, "xsrf");
        assert_eq!(
            tokens.expires_at,
            chrono::DateTime::from_timestamp(1_900_000_000, 0)
        );
        assert_eq!(tokens.origin.as_deref(), Some(hourglass::WEB_ORIGIN));
    }

    #[tokio::test]
    async fn sheet_conversion_timeout_and_write_errors_are_reported() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("dir");
        let script = dir.path().join("slow-soffice");
        fs::write(&script, "#!/bin/sh\nsleep 1\n").expect("script");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
        let err = convert_with_soffice_limit(
            &script,
            StdDuration::from_millis(20),
            Path::new("in.csv"),
            "xlsx",
            dir.path(),
        )
        .await
        .expect_err("timeout");
        assert!(err.message.contains("timed out"), "{err:?}");
        fs::create_dir_all(dir.path().join("export.csv")).expect("blocker dir");
        let err = write_sheet_with_dir("out.xlsx", &[], dir.path())
            .await
            .expect_err("write error");
        assert_ne!(err.message, "");
    }

    #[test]
    fn assign_swap_input_resolves_default_range() {
        let resolved = resolve_assign_swap(AssignSwapArgs {
            slot: Some(9),
            to: Some("Target".into()),
            confirm: None,
            from: None,
            until: Some(String::new()),
            lgroup: 0,
            dry_run: true,
        })
        .expect("resolved");
        assert!(resolved.dry_run);
        assert_ne!(resolved.from, "");
        assert_ne!(resolved.until, "");
    }

    #[test]
    fn parity_helpers_cover_verified_empty_and_failed_outcomes() {
        assert_eq!(parity_exit_code(false), ExitCode::SUCCESS);
        assert_eq!(parity_exit_code(true), ExitCode::from(1));
        let empty = parity::Outcome {
            total: 1,
            mapped: 1,
            verified: 1,
            conformant: 1,
            missing: vec![],
            unverified: vec![],
            conformance: vec![],
            by_resource: std::collections::BTreeMap::new(),
        };
        print_parity_unverified(&empty);
        print_parity_verdict(&empty);
    }

    #[test]
    fn parity_report_nonempty_sections_and_failure_verdict() {
        let outcome = parity::Outcome {
            total: 3,
            mapped: 2,
            verified: 0,
            conformant: 1,
            missing: vec![parity::Missing {
                id: "m1".into(),
                method: "GET".into(),
                path: "/missing".into(),
                module: "mod-a".into(),
                action: "missingAction".into(),
            }],
            unverified: vec![parity::Unverified {
                id: "u1".into(),
                command: "cmd".into(),
                method: "GET".into(),
                path: "/unverified".into(),
                resource: "scheduling".into(),
            }],
            conformance: vec![hourglass::conform::Failure {
                id: "c1".into(),
                command: "cmd".into(),
                reason: "mismatch".into(),
            }],
            by_resource: std::collections::BTreeMap::from([(
                "scheduling".into(),
                parity::ResourceCoverage {
                    total: 3,
                    mapped: 2,
                    verified: 0,
                    conformant: 1,
                },
            )]),
        };
        print_parity_report(&outcome);
        assert_eq!(percent_of(0, 0), 0.0);
    }
}
