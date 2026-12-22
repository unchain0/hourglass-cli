//! Manual browser authentication helper that saves Hourglass session tokens.

#![cfg_attr(
    test,
    expect(
        clippy::expect_used,
        reason = "unit tests assert with panicking helpers"
    )
)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use hourglass::auth::{BrowserAuth, launch_chrome_for_manual_login, wait_for_browser_confirmation};
use hourglass::fs_util::{ensure_private_dir, write_private_atomic};
use hourglass::models::Tokens;
use hourglass::{Error, Result};

/// Production Hourglass web origin used for browser login.
const APP_BASE_URL: &str = "https://app.hourglass-app.com";
/// Path of the manual login page opened in Chrome.
const LOGIN_PAGE_PATH: &str = "/v2/page/app";
/// Per-user configuration directory under HOME.
const DEFAULT_CONFIG_DIR_NAME: &str = ".hourglass-cli";
/// Persisted token file name inside the config directory.
const AUTH_TOKENS_FILE_NAME: &str = "auth-tokens.json";
/// Remote directory template shown in VPS copy instructions.
const VPS_TOKENS_PATH_TEMPLATE: &str = "~/.hourglass-cli/";
/// Display format for token expiry timestamps.
const TOKEN_DATE_TIME_FORMAT: &str = "%d/%m/%Y %H:%M:%S";

/// Resolve the user's home directory from HOME, or fail when unset.
fn home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| Error::Message("failed to get home directory: HOME not set".into()))
}

/// Create the private config and profile directories and return token/profile paths.
fn prepare_directories() -> Result<(PathBuf, PathBuf)> {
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
    Ok((tokens_path, profile_dir))
}

/// Serialize tokens to compact JSON, preserving token-marshalling error text.
fn encode_tokens<T>(value: &T) -> Result<Vec<u8>>
where
    T: serde::Serialize,
{
    serde_json::to_vec(value)
        .map_err(|err| Error::Message(format!("failed to marshal tokens: {err}")))
}

/// Serialize and atomically write an already-normalized token payload.
#[expect(
    clippy::expect_used,
    clippy::unwrap_in_result,
    reason = "tokens contain only finite strings and an optional timestamp"
)]
fn write_persisted_tokens(path: &Path, persisted: &Tokens) -> Result<()> {
    let data = encode_tokens(persisted).expect("serialize tokens");
    write_private_atomic(path, &data)
        .map_err(|err| Error::Message(format!("failed to write tokens file: {err}")))
}

/// Persist tokens atomically with owner-only permissions and origin binding.
fn persist_tokens(path: &Path, tokens: &Tokens) -> Result<()> {
    let mut persisted = tokens.clone();
    let default_origin = APP_BASE_URL.to_string();
    persisted.origin.get_or_insert(default_origin);
    write_persisted_tokens(path, &persisted)
}

/// Show only the first and last four characters of a secret token.
fn mask_token(token: &str) -> String {
    if token.len() <= 8 {
        return token.to_string();
    }
    format!("{}...{}", &token[..4], &token[token.len() - 4..])
}

/// Print masked token metadata and next-step instructions after a successful login.
fn print_success(tokens_path: &Path, tokens: &Tokens) {
    println!();
    println!("✅✅✅ SUCCESS! ✅✅✅");
    println!();
    println!("🔑 Tokens extracted and saved:");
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
    println!("   Expires:  {expires}");
    println!();
    println!("💾 File: {}", tokens_path.display());
    println!();
    println!("🚀 You can now copy this file to the VPS for immediate use:");
    println!(
        "   scp {} user@vps:{}",
        tokens_path.display(),
        VPS_TOKENS_PATH_TEMPLATE.trim_end_matches('/')
    );
    println!();
    println!("💡 For automatic renewal on the VPS, also run: make setup-auth");
}

/// Guide the operator through manual browser login, then persist and report tokens.
async fn run() -> Result<()> {
    println!("🌐 Hourglass Authentication + Token Save");
    println!("⏱️  You have 5 minutes to complete authentication");
    println!("👁️  The Chrome window will be visible");
    println!();
    let (tokens_path, profile_dir) = prepare_directories()?;
    println!("💾 Tokens will be saved to: {}", tokens_path.display());
    println!(
        "🌐 Chrome profile will be saved to: {}",
        profile_dir.display()
    );
    println!();
    println!(
        "🧭 Manual bootstrap flow: normal Chrome -> human login -> automatic cookie extraction from profile"
    );
    println!();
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
    persist_tokens(&tokens_path, &tokens)
        .map_err(|err| Error::Message(format!("failed to save tokens: {err}")))?;
    print_success(&tokens_path, &tokens);
    Ok(())
}

/// Run the login flow and exit non-zero when authentication fails.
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Serializer that always fails to exercise error mapping.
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
    fn token_helpers_cover_origin_defaults_and_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("tokens.json");
        let tokens = Tokens {
            hg_login: "login".into(),
            xsrf_token: "xsrf".into(),
            expires_at: None,
            origin: None,
        };
        persist_tokens(&path, &tokens).expect("persist");
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("json");
        assert_eq!(saved["origin"], serde_json::json!(APP_BASE_URL));
        let mut existing = tokens.clone();
        existing.origin = Some("https://existing.example".into());
        persist_tokens(&path, &existing).expect("persist existing origin");
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("json");
        assert_eq!(
            saved["origin"],
            serde_json::json!("https://existing.example")
        );
        assert_eq!(mask_token("123456789"), "1234...6789");
        print_success(Path::new("/tmp/tokens.json"), &tokens);
        let _ = encode_tokens(&Broken).expect_err("marshal error");
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("blocker");
        let _ = persist_tokens(&blocker.join("tokens.json"), &tokens).expect_err("write error");
    }
}
