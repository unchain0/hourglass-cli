//! Token refresh utility that renews Hourglass session cookies for hourglass-cli.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use chrono::{Duration, Utc};
use hourglass::auth::TokenManager;
use hourglass::config::load_env_files;
use hourglass::models::Tokens;
use hourglass::time_util::parse_go_duration;
use hourglass::{Error, Result, WEB_ORIGIN};

/// Production Hourglass web origin.
const DEFAULT_BASE_URL: &str = "https://app.hourglass-app.com";
/// Per-user configuration directory under HOME.
const DEFAULT_CONFIG_DIR: &str = ".hourglass-cli";

/// Resolve the per-user config directory from HOME, or fail when unset.
fn config_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .ok_or_else(|| Error::Message("failed to get config directory: HOME not set".into()))?;
    Ok(PathBuf::from(home).join(DEFAULT_CONFIG_DIR))
}

/// Resolve the WebAuthn credentials path from env or the config directory.
fn credentials_path(config_dir: &Path) -> String {
    if let Ok(path) = std::env::var("WEBAUTHN_CREDENTIALS_PATH")
        && !path.is_empty()
    {
        return path;
    }
    config_dir
        .join("webauthn-credentials.json")
        .to_string_lossy()
        .to_string()
}

/// Resolve the token path from `WEBAUTHN_TOKENS_PATH`, `TOKENS_PATH`, or the config directory.
fn tokens_path(config_dir: &Path) -> String {
    if let Ok(path) = std::env::var("WEBAUTHN_TOKENS_PATH")
        && !path.is_empty()
    {
        return path;
    }
    if let Ok(path) = std::env::var("TOKENS_PATH")
        && !path.is_empty()
    {
        return path;
    }
    config_dir
        .join("auth-tokens.json")
        .to_string_lossy()
        .to_string()
}

/// Read the renewal threshold from `REFRESH_INTERVAL`, defaulting to six hours.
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

/// Build an expired bootstrap session from environment cookies when both are set.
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

/// Format token expiry for local display, or a zero timestamp when unset.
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

/// Compare optional current tokens with refreshed tokens by login, XSRF, and expiry.
fn tokens_equal(left: Option<&Tokens>, right: &Tokens) -> bool {
    let Some(left) = left else {
        return false;
    };
    left.hg_login == right.hg_login
        && left.xsrf_token == right.xsrf_token
        && left.expires_at == right.expires_at
}

/// Build the token manager from resolved paths and refresh settings.
fn build_token_manager(
    credentials_path: &str,
    tokens_path: &str,
    base_url: &str,
    profile_dir: &str,
    threshold: Duration,
) -> Result<TokenManager> {
    let mut manager = TokenManager::new(credentials_path, base_url)
        .map_err(|err| Error::Message(format!("failed to create token manager: {err}")))?
        .with_tokens_path(tokens_path)
        .with_renewal_threshold(threshold);
    if !profile_dir.is_empty() {
        manager = manager.with_browser_profile_dir(profile_dir);
    }
    Ok(manager)
}

/// Prime persisted tokens and report their expiry.
fn prime_persisted_tokens(manager: &TokenManager, tokens: Tokens) -> Tokens {
    println!("📅 Current tokens valid until: {}", format_expiry(&tokens));
    manager.prime_tokens(tokens.clone());
    tokens
}

/// Prime environment bootstrap tokens when configured, or report that none exist.
fn prime_environment_tokens(manager: &TokenManager) -> Option<Tokens> {
    environment_session().map_or_else(
        || {
            println!("📭 No persisted tokens or configured session found.");
            None
        },
        |tokens| {
            println!("🔑 Using token and cookie from environment as bootstrap session.");
            manager.prime_tokens(tokens.clone());
            Some(tokens)
        },
    )
}

/// Prime tokens from disk or environment cookies and return the previous session.
fn prime_current_tokens(manager: &TokenManager) -> Result<Option<Tokens>> {
    let current = manager
        .load_tokens()
        .map_err(|err| Error::Message(format!("failed to load current tokens: {err}")))?;
    Ok(current.map_or_else(
        || prime_environment_tokens(manager),
        |tokens| Some(prime_persisted_tokens(manager, tokens)),
    ))
}

/// Validate or renew tokens, reporting the available renewal modes on failure.
async fn ensure_renewed_tokens(manager: &TokenManager) -> Result<Tokens> {
    match manager.ensure_valid_tokens().await {
        Ok(tokens) => Ok(tokens),
        Err(err) => {
            println!();
            println!("💡 For automatic renewal to work, ensure one of these modes:");
            println!(
                "   - CHROME_PROFILE_DIR pointing to an authenticated Chrome/Chromium profile"
            );
            println!("   - or make setup-auth + auth-tokens.json/webauthn-credentials.json");
            Err(Error::Message(format!("token renewal failed: {err}")))
        }
    }
}

/// Print whether the ensured tokens changed and their validated expiry.
fn print_renewal_status(current: Option<&Tokens>, refreshed: &Tokens) {
    println!();
    if tokens_equal(current, refreshed) {
        println!("✅ Tokens were already valid; no renewal was needed.");
    } else {
        println!("✅ Tokens renewed successfully!");
    }
    println!("📅 Validated current: {}", format_expiry(refreshed));
}

/// Ensure tokens are valid, renewing from a browser profile or WebAuthn when needed.
async fn run() -> Result<()> {
    println!("🔄 Token Refresh - Real authentication renewal");
    println!();
    let config_dir = config_dir()?;
    let credentials_path = credentials_path(&config_dir);
    let tokens_path = tokens_path(&config_dir);
    let profile_dir = std::env::var("CHROME_PROFILE_DIR").unwrap_or_default();
    let threshold = renewal_threshold();
    let base_url = std::env::var("HOURGLASS_URL").unwrap_or_else(|_| DEFAULT_BASE_URL.to_string());
    println!("🔐 WebAuthn credentials: {credentials_path}");
    println!("💾 Tokens:               {tokens_path}");
    if !profile_dir.is_empty() {
        println!("🌐 Chrome profile:       {profile_dir}");
    }
    println!("⏱️  Renewal threshold:   {}s", threshold.num_seconds());
    let manager = Arc::new(build_token_manager(
        &credentials_path,
        &tokens_path,
        &base_url,
        &profile_dir,
        threshold,
    )?);
    let current_tokens = prime_current_tokens(&manager)?;
    let refreshed = ensure_renewed_tokens(&manager).await?;
    print_renewal_status(current_tokens.as_ref(), &refreshed);
    Ok(())
}

/// Load env files, run the refresh, and exit non-zero when renewal fails.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(expires_at: Option<chrono::DateTime<Utc>>) -> Tokens {
        Tokens {
            hg_login: "login".into(),
            xsrf_token: "xsrf".into(),
            expires_at,
            origin: None,
        }
    }

    /// Compare token snapshots across missing, matching, and differing fields.
    #[test]
    fn tokens_equal_covers_none_match_and_each_field_mismatch() {
        let base = tokens(Some(Utc::now()));
        assert!(!tokens_equal(None, &base));
        assert!(tokens_equal(Some(&base), &base));
        let mut different_login = base.clone();
        different_login.hg_login = "other".into();
        assert!(!tokens_equal(Some(&different_login), &base));
        let mut different_xsrf = base.clone();
        different_xsrf.xsrf_token = "other".into();
        assert!(!tokens_equal(Some(&different_xsrf), &base));
        let different_expiry = tokens(Some(Utc::now() + Duration::hours(1)));
        assert!(!tokens_equal(Some(&different_expiry), &base));
    }
}
