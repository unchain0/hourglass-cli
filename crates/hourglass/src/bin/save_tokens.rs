use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use hourglass::auth::{
    BrowserAuth, TokenManager, launch_chrome_for_manual_login, wait_for_browser_confirmation,
};
use hourglass::fs_util::ensure_private_dir;
use hourglass::models::Tokens;
use hourglass::{Error, Result};

const APP_BASE_URL: &str = "https://app.hourglass-app.com";
const LOGIN_PAGE_PATH: &str = "/v2/page/app";
const DEFAULT_CONFIG_DIR_NAME: &str = ".hourglass-cli";
const AUTH_TOKENS_FILE_NAME: &str = "auth-tokens.json";
const WEBAUTHN_FILE_NAME: &str = "webauthn-credentials.json";
const VPS_TOKENS_PATH_TEMPLATE: &str = "~/.hourglass-cli/";
const TOKEN_DATE_TIME_FORMAT: &str = "%d/%m/%Y %H:%M:%S";

fn home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| Error::Message("failed to get home directory: HOME not set".into()))
}

fn prepare_directories() -> Result<(PathBuf, PathBuf, PathBuf)> {
    let home = home_dir()?;
    let config_dir = home.join(DEFAULT_CONFIG_DIR_NAME);
    ensure_private_dir(&config_dir)
        .map_err(|err| Error::Message(format!("failed to create config directory: {err}")))?;
    let tokens_path = config_dir.join(AUTH_TOKENS_FILE_NAME);
    let profile_dir = match std::env::var("CHROME_PROFILE_DIR") {
        Ok(value) if !value.is_empty() => PathBuf::from(value),
        _ => config_dir.join("chrome-profile"),
    };
    ensure_private_dir(&profile_dir).map_err(|err| {
        Error::Message(format!("failed to create chrome profile directory: {err}"))
    })?;
    Ok((config_dir, tokens_path, profile_dir))
}

fn mask_token(token: &str) -> String {
    if token.len() <= 8 {
        return token.to_string();
    }
    format!("{}...{}", &token[..4], &token[token.len() - 4..])
}

fn print_success(tokens_path: &Path, tokens: &Tokens) {
    println!();
    println!("✅✅✅ SUCESSO! ✅✅✅");
    println!();
    println!("🔑 Tokens extraídos e salvos:");
    println!("   HGLogin:  {}", mask_token(&tokens.hg_login));
    println!("   XSRF:     {}", mask_token(&tokens.xsrf_token));
    let expires = tokens.expires_at.map_or_else(
        || "0001-01-01 00:00:00".to_string(),
        |value| {
            value
                .with_timezone(&chrono::Local)
                .format(TOKEN_DATE_TIME_FORMAT)
                .to_string()
        },
    );
    println!("   Expira:   {expires}");
    println!();
    println!("💾 Arquivo: {}", tokens_path.display());
    println!();
    println!("🚀 Agora você pode copiar esse arquivo para a VPS para uso imediato:");
    println!(
        "   scp {} user@vps:{}",
        tokens_path.display(),
        VPS_TOKENS_PATH_TEMPLATE.trim_end_matches('/')
    );
    println!();
    println!("💡 Para renovação automática na VPS, execute também: make setup-auth");
}

async fn run() -> Result<()> {
    println!("🌐 Autenticação Hourglass + Salvamento de Tokens");
    println!("⏱️  Você tem 5 minutos para completar a autenticação");
    println!("👁️  A janela do Chrome será visível");
    println!();
    let (config_dir, tokens_path, profile_dir) = prepare_directories()?;
    println!("💾 Tokens serão salvos em: {}", tokens_path.display());
    println!(
        "🌐 Perfil do Chrome será salvo em: {}",
        profile_dir.display()
    );
    println!();
    println!(
        "🧭 Fluxo de bootstrap manual: Chrome normal -> login humano -> extração automática dos cookies do perfil"
    );
    println!();
    let manager = Arc::new(
        TokenManager::new(
            config_dir
                .join(WEBAUTHN_FILE_NAME)
                .to_string_lossy()
                .as_ref(),
            APP_BASE_URL,
        )?
        .with_tokens_path(tokens_path.to_string_lossy().as_ref())
        .with_on_token_renewed(|_| {
            println!("🔄 Tokens renovados!");
        }),
    );
    let login_url = format!("{APP_BASE_URL}{LOGIN_PAGE_PATH}");
    launch_chrome_for_manual_login(profile_dir.to_string_lossy().as_ref(), &login_url)
        .map_err(|err| Error::Message(format!("failed to launch manual browser: {err}")))?;
    wait_for_browser_confirmation()
        .map_err(|err| Error::Message(format!("manual browser confirmation failed: {err}")))?;
    let browser_auth = BrowserAuth::new(APP_BASE_URL)
        .with_headless(false)
        .with_profile_dir(profile_dir.to_string_lossy().as_ref());
    let tokens = browser_auth
        .extract_tokens_from_profile()
        .await
        .map_err(|err| Error::Message(format!("profile token extraction failed: {err}")))?;
    manager
        .save_tokens(&tokens)
        .map_err(|err| Error::Message(format!("failed to save tokens: {err}")))?;
    let loaded = manager
        .load_tokens()?
        .ok_or_else(|| Error::Message("Failed to load saved tokens: tokens file missing".into()))?;
    print_success(&tokens_path, &loaded);
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(1)
        }
    }
}
