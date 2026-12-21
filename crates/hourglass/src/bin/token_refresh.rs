use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use chrono::{Duration, Utc};
use hourglass::auth::TokenManager;
use hourglass::config::load_env_files;
use hourglass::models::Tokens;
use hourglass::time_util::parse_go_duration;
use hourglass::{Error, Result, WEB_ORIGIN};

const DEFAULT_BASE_URL: &str = "https://app.hourglass-app.com";
const DEFAULT_CONFIG_DIR: &str = ".hourglass-cli";

fn config_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").ok_or_else(|| {
        Error::Message("erro ao obter diretório de configuração: HOME not set".into())
    })?;
    Ok(PathBuf::from(home).join(DEFAULT_CONFIG_DIR))
}

fn credentials_path(config_dir: &Path) -> String {
    if let Ok(path) = std::env::var("WEBAUTHN_CREDENTIALS_PATH") {
        if !path.is_empty() {
            return path;
        }
    }
    config_dir
        .join("webauthn-credentials.json")
        .to_string_lossy()
        .to_string()
}

fn tokens_path(config_dir: &Path) -> String {
    if let Ok(path) = std::env::var("WEBAUTHN_TOKENS_PATH") {
        if !path.is_empty() {
            return path;
        }
    }
    if let Ok(path) = std::env::var("TOKENS_PATH") {
        if !path.is_empty() {
            return path;
        }
    }
    config_dir
        .join("auth-tokens.json")
        .to_string_lossy()
        .to_string()
}

fn renewal_threshold() -> Duration {
    let Ok(value) = std::env::var("REFRESH_INTERVAL") else {
        return Duration::hours(6);
    };
    if value.is_empty() {
        return Duration::hours(6);
    }
    match parse_go_duration(&value) {
        Ok(parsed) if !parsed.is_zero() => {
            chrono::Duration::from_std(parsed).unwrap_or_else(|_| Duration::hours(6))
        }
        _ => Duration::hours(6),
    }
}

fn environment_session() -> Option<Tokens> {
    let hg_login = std::env::var("HOURGLASS_HGLOGIN_COOKIE").unwrap_or_default();
    let xsrf = std::env::var("HOURGLASS_XSRF_TOKEN").unwrap_or_default();
    if hg_login.is_empty() || xsrf.is_empty() {
        return None;
    }
    Some(Tokens {
        hg_login,
        xsrf_token: xsrf,
        expires_at: Some(Utc::now() - Duration::seconds(1)),
        origin: Some(WEB_ORIGIN.into()),
    })
}

fn format_expiry(tokens: &Tokens) -> String {
    tokens.expires_at.map_or_else(
        || "0001-01-01 00:00:00".into(),
        |value| {
            value
                .with_timezone(&chrono::Local)
                .format("%d/%m/%Y %H:%M:%S")
                .to_string()
        },
    )
}

fn tokens_equal(left: Option<&Tokens>, right: &Tokens) -> bool {
    let Some(left) = left else {
        return false;
    };
    left.hg_login == right.hg_login
        && left.xsrf_token == right.xsrf_token
        && left.expires_at == right.expires_at
}

async fn run() -> Result<()> {
    println!("🔄 Token Refresh - Renovação real de autenticação");
    println!();
    let config_dir = config_dir()?;
    let credentials_path = credentials_path(&config_dir);
    let tokens_path = tokens_path(&config_dir);
    let profile_dir = std::env::var("CHROME_PROFILE_DIR").unwrap_or_default();
    let threshold = renewal_threshold();
    let base_url = std::env::var("HOURGLASS_URL").unwrap_or_else(|_| DEFAULT_BASE_URL.to_string());
    println!("🔐 Credenciais WebAuthn: {credentials_path}");
    println!("💾 Tokens:               {tokens_path}");
    if !profile_dir.is_empty() {
        println!("🌐 Perfil do Chrome:     {profile_dir}");
    }
    println!("⏱️  Limite de renovação: {}s", threshold.num_seconds());
    let mut manager = TokenManager::new(&credentials_path, &base_url)
        .map_err(|err| Error::Message(format!("erro ao criar gerenciador de tokens: {err}")))?
        .with_tokens_path(&tokens_path)
        .with_renewal_threshold(threshold);
    if !profile_dir.is_empty() {
        manager = manager.with_browser_profile_dir(&profile_dir);
    }
    let manager = Arc::new(manager);
    let current_tokens = manager
        .load_tokens()
        .map_err(|err| Error::Message(format!("erro ao carregar tokens atuais: {err}")))?;
    let current_tokens = current_tokens.map_or_else(
        || {
            environment_session().map_or_else(
                || {
                    println!("📭 Nenhum token persistido ou sessão configurada encontrado.");
                    None
                },
                |tokens| {
                    println!("🔑 Usando token e cookie do ambiente como sessão de bootstrap.");
                    manager.prime_tokens(tokens.clone());
                    Some(tokens)
                },
            )
        },
        |tokens| {
            println!("📅 Tokens atuais válidos até: {}", format_expiry(&tokens));
            manager.prime_tokens(tokens.clone());
            Some(tokens)
        },
    );
    let refreshed = match manager.ensure_valid_tokens().await {
        Ok(tokens) => tokens,
        Err(err) => {
            println!();
            println!("💡 Para renovação automática funcionar, garanta um destes modos:");
            println!(
                "   - CHROME_PROFILE_DIR apontando para um perfil autenticado do Chrome/Chromium"
            );
            println!("   - ou make setup-auth + auth-tokens.json/webauthn-credentials.json");
            return Err(Error::Message(format!(
                "falha na renovação real dos tokens: {err}"
            )));
        }
    };
    println!();
    if tokens_equal(current_tokens.as_ref(), &refreshed) {
        println!("✅ Tokens já estavam válidos; nenhuma renovação foi necessária.");
    } else {
        println!("✅ Tokens renovados com sucesso!");
    }
    println!("📅 Validated atual: {}", format_expiry(&refreshed));
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    load_env_files();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("❌ {err}");
            ExitCode::from(1)
        }
    }
}
