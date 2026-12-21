use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use hourglass::bot::BotRunner;
use hourglass::config::{Config, load_env_files};
use hourglass::hg::client::CaptureCallback;
use hourglass::hg::{APIAnalyzer, Client, SectionAnalyzer};
use hourglass::logger::{LoggerConfig, init_logging};
use hourglass::preferences::{DatabaseConfig, PreferenceStore, Store, new_store_from_config};
use hourglass::scheduler::{RejectionNotifier, Scheduler, Storage as SchedulerStorage};
use hourglass::telemetry::{TelemetryClient, TelemetryConfig};
use hourglass::{Error, Result};
use serde_json::Value;
use tokio_util::sync::CancellationToken;

const VERSION: &str = match option_env!("APP_VERSION") {
    Some(value) => value,
    None => env!("CARGO_PKG_VERSION"),
};
const REVISION: &str = match option_env!("VCS_REF") {
    Some(value) => value,
    None => "unknown",
};
const DEFAULT_CONFIG_DIR: &str = ".hourglass-cli";
const AUTH_TOKENS_FILE: &str = "auth-tokens.json";
const WEBAUTHN_CREDENTIALS_FILE: &str = "webauthn-credentials.json";

fn parse_args(args: &[String]) -> std::result::Result<Option<bool>, String> {
    let mut once = false;
    for arg in args {
        match arg.as_str() {
            "-once" | "--once" => once = true,
            "-h" | "--help" => return Ok(None),
            value if value.starts_with("-once=") || value.starts_with("--once=") => {
                let raw = value.split_once('=').map_or("", |(_, v)| v);
                once = match raw {
                    "true" | "1" => true,
                    "false" | "0" => false,
                    _ => return Err(format!("invalid boolean value {raw:?} for -once")),
                };
            }
            other => {
                return Err(format!(
                    "failed to parse flags: flag provided but not defined: {other}"
                ));
            }
        }
    }
    Ok(Some(once))
}

fn setup_logging(level: &str) {
    let level = if level.is_empty() { "info" } else { level };
    init_logging(&LoggerConfig {
        level: level.to_string(),
        ..LoggerConfig::default()
    });
}

fn setup_telemetry(cfg: &Config) -> Arc<TelemetryClient> {
    Arc::new(TelemetryClient::new(TelemetryConfig {
        endpoint: cfg.otlp_endpoint.clone(),
        headers: cfg.otlp_headers.clone(),
        environment: cfg.deployment_environment.clone(),
        service_name: cfg.telemetry_service_name.clone(),
        release: cfg.telemetry_service_version.clone(),
        level: cfg.log_level.clone(),
    }))
}

struct AuthPaths {
    tokens_path: String,
    credentials_path: String,
    browser_profile_dir: String,
}

fn home_dir() -> Option<String> {
    std::env::var("HOME").ok()
}

fn resolve_tokens_path(cfg: &Config) -> String {
    if !cfg.tokens_path.is_empty() {
        return cfg.tokens_path.clone();
    }
    if let Ok(path) = std::env::var("TOKENS_PATH") {
        if !path.is_empty() {
            return path;
        }
    }
    if let Ok(path) = std::env::var("WEBAUTHN_TOKENS_PATH") {
        if !path.is_empty() {
            return path;
        }
    }
    home_dir().map_or_else(String::new, |home| {
        PathBuf::from(home)
            .join(DEFAULT_CONFIG_DIR)
            .join(AUTH_TOKENS_FILE)
            .to_string_lossy()
            .to_string()
    })
}

fn resolve_credentials_path(cfg: &Config) -> String {
    if !cfg.webauthn_credentials_path.is_empty() {
        return cfg.webauthn_credentials_path.clone();
    }
    if let Ok(path) = std::env::var("WEBAUTHN_CREDENTIALS_PATH") {
        if !path.is_empty() {
            return path;
        }
    }
    home_dir().map_or_else(String::new, |home| {
        PathBuf::from(home)
            .join(DEFAULT_CONFIG_DIR)
            .join(WEBAUTHN_CREDENTIALS_FILE)
            .to_string_lossy()
            .to_string()
    })
}

fn resolve_chrome_profile_dir(cfg: &Config) -> String {
    if !cfg.chrome_profile_dir.is_empty() {
        return cfg.chrome_profile_dir.clone();
    }
    std::env::var("CHROME_PROFILE_DIR").unwrap_or_default()
}

fn resolve_auth_paths(cfg: &Config) -> AuthPaths {
    AuthPaths {
        tokens_path: resolve_tokens_path(cfg),
        credentials_path: resolve_credentials_path(cfg),
        browser_profile_dir: resolve_chrome_profile_dir(cfg),
    }
}

fn apply_static_authentication(client: &Client, cfg: &Config, tokens_path: &str) {
    if !cfg.hourglass_xsrf_token.is_empty() && !cfg.hourglass_hglogin.is_empty() {
        client.set_tokens(&cfg.hourglass_xsrf_token, &cfg.hourglass_hglogin);
        tracing::info!("using tokens from environment variables");
        return;
    }
    if tokens_path.is_empty() {
        return;
    }
    match client.load_tokens_from_file(tokens_path) {
        Ok(()) => tracing::info!(path = %tokens_path, "loaded tokens from file"),
        Err(err) => {
            tracing::warn!(path = %tokens_path, error = %err, "failed to load tokens from file");
        }
    }
}

async fn bootstrap_missing_credential(credentials_path: &str, cfg: &Config) -> bool {
    let authenticator = match hourglass::auth::Authenticator::new(
        credentials_path,
        &cfg.hourglass_url,
    ) {
        Ok(authenticator) => authenticator,
        Err(err) => {
            tracing::warn!(path = %credentials_path, error = %err, "failed to bootstrap automatic authentication from configured session");
            return false;
        }
    };
    authenticator.set_cookies(&cfg.hourglass_xsrf_token, &cfg.hourglass_hglogin);
    match authenticator.register("Hourglass CLI").await {
        Ok(_) => {
            tracing::info!(path = %credentials_path, "registered WebAuthn credential from configured Hourglass session");
            true
        }
        Err(err) => {
            tracing::warn!(path = %credentials_path, error = %err, "failed to bootstrap automatic authentication from configured session");
            false
        }
    }
}

async fn prepare_webauthn_credentials(
    credentials_path: &str,
    profile_dir: &str,
    cfg: &Config,
) -> (bool, bool) {
    if credentials_path.is_empty() {
        return (false, true);
    }
    match std::fs::metadata(credentials_path) {
        Ok(_) => (true, true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if !cfg.hourglass_xsrf_token.is_empty() && !cfg.hourglass_hglogin.is_empty() {
                let bootstrapped = bootstrap_missing_credential(credentials_path, cfg).await;
                (bootstrapped, bootstrapped)
            } else if profile_dir.is_empty() {
                tracing::info!(path = %credentials_path, "authentication credentials not found, using static token flow");
                (false, false)
            } else {
                tracing::info!(path = %credentials_path, profile_dir = %profile_dir, "webauthn credentials not found, continuing with persistent browser profile auth");
                (false, true)
            }
        }
        Err(err) if profile_dir.is_empty() => {
            tracing::warn!(path = %credentials_path, error = %err, "failed to inspect webauthn credentials path");
            (false, false)
        }
        Err(err) => {
            tracing::warn!(path = %credentials_path, profile_dir = %profile_dir, error = %err, "failed to inspect webauthn credentials path, continuing with persistent browser profile auth");
            (false, true)
        }
    }
}

async fn enable_webauthn_token_manager(
    client: &mut Client,
    cfg: &Config,
    paths: &AuthPaths,
    telemetry: &Arc<TelemetryClient>,
) -> bool {
    if !cfg.auto_refresh_tokens {
        tracing::info!("automatic token renewal disabled");
        return false;
    }
    let credentials_path = paths.credentials_path.clone();
    let profile_dir = paths.browser_profile_dir.clone();
    if credentials_path.is_empty() && profile_dir.is_empty() {
        return false;
    }
    let (credentials_available, proceed) =
        prepare_webauthn_credentials(&credentials_path, &profile_dir, cfg).await;
    if !proceed {
        return false;
    }
    let telemetry_capture = Arc::clone(telemetry);
    let capture: CaptureCallback = Arc::new(move |message, extras| {
        if telemetry_capture.is_enabled() {
            telemetry_capture.capture_error(&Error::Message(message.to_string()), extras);
            telemetry_capture.flush(Duration::from_secs(2));
        }
    });
    if let Err(err) = client.enable_webauthn(&credentials_path, Some(capture)) {
        tracing::warn!(
            path = %credentials_path,
            profile_dir = %profile_dir,
            error = %err,
            "failed to enable automatic authentication token manager"
        );
        return false;
    }
    tracing::info!(
        credentials_path = %credentials_path,
        credentials_available,
        browser_profile_dir = %profile_dir,
        "enabled automatic authentication token manager"
    );
    true
}

async fn build_dependencies(
    cfg: &Config,
    telemetry: &Arc<TelemetryClient>,
) -> Result<(Arc<Client>, Arc<APIAnalyzer>, Arc<Store>)> {
    let paths = resolve_auth_paths(cfg);
    let mut client = Client::with_base(&cfg.hourglass_url)?;
    if !paths.tokens_path.is_empty() {
        client.set_webauthn_tokens_path(&paths.tokens_path);
    }
    if !paths.browser_profile_dir.is_empty() {
        client.set_browser_profile_dir(&paths.browser_profile_dir);
    }
    let store = if cfg.database_url.is_empty() {
        new_store_from_config(None).await
    } else {
        let db_cfg = DatabaseConfig {
            kind: "postgres".into(),
            dsn: cfg.database_url.clone(),
            ..DatabaseConfig::default()
        };
        new_store_from_config(Some(&db_cfg)).await
    }
    .map_err(|err| Error::Message(format!("failed to initialize database store: {err}")))?;
    if !enable_webauthn_token_manager(&mut client, cfg, &paths, telemetry).await {
        apply_static_authentication(&client, cfg, &paths.tokens_path);
    }
    let client = Arc::new(client);
    let analyzer = Arc::new(APIAnalyzer::new(Arc::clone(&client)));
    Ok((client, analyzer, Arc::new(store)))
}

fn run_once(telemetry: &TelemetryClient) -> Result<()> {
    let err = Error::Message("runOnce not implemented".into());
    telemetry.capture_error(&err, &[("phase", Value::String("run_once_mode".into()))]);
    Err(Error::Message(format!("run failed: {err}")))
}

async fn run_full_mode(
    ctx: &CancellationToken,
    cfg: &Config,
    telemetry: &Arc<TelemetryClient>,
    analyzer: &Arc<APIAnalyzer>,
    store: &Arc<Store>,
) -> Result<()> {
    tracing::info!("starting full mode (scheduler + bot)");
    let pref_store: Arc<dyn PreferenceStore> = Arc::<Store>::clone(store);
    let analyzer_trait: Arc<dyn SectionAnalyzer> = Arc::<APIAnalyzer>::clone(analyzer);
    let bot_runner = Arc::new(
        BotRunner::new(
            cfg.clone(),
            Arc::clone(telemetry),
            Arc::clone(&analyzer_trait),
        )
        .with_preference_store(pref_store),
    );
    let bot_task_ctx = ctx.clone();
    let bot_task = Arc::clone(&bot_runner);
    let bot_telemetry = Arc::clone(telemetry);
    tokio::spawn(async move {
        if let Err(err) = bot_task.run(&bot_task_ctx).await {
            tracing::error!(error = %err, "bot error");
            bot_telemetry.capture_error(&err, &[("phase", Value::String("bot_run".into()))]);
        }
    });
    let scheduler_store: Arc<dyn SchedulerStorage> = Arc::<Store>::clone(store);
    let scheduler = Scheduler::new(
        cfg.clone(),
        Arc::clone(telemetry),
        analyzer_trait,
        Some(scheduler_store),
    );
    let notifier: Arc<dyn RejectionNotifier> = bot_runner;
    scheduler.set_notifier(notifier);
    if let Err(err) = scheduler.run(ctx).await {
        telemetry.capture_error(&err, &[("phase", Value::String("scheduler_run".into()))]);
        return Err(Error::Message(format!("scheduler failed: {err}")));
    }
    Ok(())
}

async fn run_inner(ctx: &CancellationToken, args: &[String]) -> Result<()> {
    let Some(once_mode) = parse_args(args).map_err(Error::Message)? else {
        println!("Usage of cli:\n  -once\n        Run once and exit");
        return Ok(());
    };
    setup_logging(&std::env::var("LOG_LEVEL").unwrap_or_default());
    let cfg = Config::load()?;
    let telemetry = setup_telemetry(&cfg);
    tracing::info!(
        version = VERSION,
        revision = REVISION,
        once_mode,
        "starting hourglass-rejections-cli"
    );
    let deps = build_dependencies(&cfg, &telemetry)
        .await
        .map_err(|err| Error::Message(format!("failed to setup dependencies: {err}")))?;
    let (client, analyzer, store) = deps;
    if let Err(err) = client.start_token_manager(ctx).await {
        return Err(Error::Message(format!(
            "failed to start token manager: {err}"
        )));
    }
    let outcome = if once_mode {
        tracing::info!("running in once mode");
        run_once(&telemetry)
    } else {
        run_full_mode(ctx, &cfg, &telemetry, &analyzer, &store).await
    };
    client.stop_token_manager();
    if telemetry.is_enabled() {
        telemetry.close();
    }
    outcome
}

#[tokio::main]
async fn main() -> ExitCode {
    load_env_files();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let ctx = CancellationToken::new();
    match run_inner(&ctx, &args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if !err.to_string().is_empty() {
                tracing::error!(error = %err, "application error");
                eprintln!("{err}");
            }
            ExitCode::from(1)
        }
    }
}
