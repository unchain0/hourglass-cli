use std::io::{BufRead as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use chrono::{Duration, Utc};
use hourglass::auth::{
    Authenticator, BrowserAuth, launch_chrome_for_manual_login, normalize_web_authn_base_url,
    wait_for_browser_confirmation,
};
use hourglass::config::load_env_files;
use hourglass::fs_util::{ensure_private_dir, write_private_atomic};
use hourglass::models::Tokens;
use hourglass::{Error, Result};

const DEFAULT_BASE_URL: &str = "https://app.hourglass-app.com";
const DEFAULT_CONFIG_DIR: &str = ".hourglass-cli";
const DEFAULT_TOKENS_FILE: &str = "auth-tokens.json";
const TOKEN_DATE_LAYOUT: &str = "%Y-%m-%d %H:%M:%S";
const VPS_DEFAULT_TOKENS_PATH: &str = "~/.hourglass-cli/auth-tokens.json";

struct SetupPaths {
    config_dir: PathBuf,
    tokens_path: PathBuf,
    credentials_path: PathBuf,
    profile_dir: PathBuf,
}

fn console_read_line() -> Result<String> {
    let mut line = String::new();
    let stdin = std::io::stdin();
    let read = stdin
        .lock()
        .read_line(&mut line)
        .map_err(|err| Error::Message(format!("failed to read input: {err}")))?;
    if read == 0 {
        return Ok(String::new());
    }
    Ok(line.trim().to_string())
}

fn confirm(prompt: &str) -> Result<bool> {
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let input = console_read_line()?;
    Ok(input.eq_ignore_ascii_case("yes"))
}

fn format_expiry(tokens: &Tokens) -> String {
    tokens.expires_at.map_or_else(
        || "0001-01-01 00:00:00".into(),
        |value| {
            value
                .with_timezone(&chrono::Local)
                .format(TOKEN_DATE_LAYOUT)
                .to_string()
        },
    )
}

fn human_remaining(expires_at: Option<chrono::DateTime<Utc>>) -> String {
    let Some(expires_at) = expires_at else {
        return "0s".into();
    };
    let seconds = (expires_at - Utc::now()).num_seconds();
    let minutes = if seconds >= 0 {
        seconds.saturating_add(30).div_euclid(60)
    } else {
        -seconds.saturating_abs().saturating_add(30).div_euclid(60)
    };
    let sign = if minutes < 0 { "-" } else { "" };
    let minutes = minutes.abs();
    let hours = minutes.div_euclid(60);
    let mins = minutes.rem_euclid(60);
    if hours > 0 {
        format!("{sign}{hours}h{mins}m0s")
    } else {
        format!("{sign}{mins}m0s")
    }
}

fn truncate(value: &str, max_len: usize) -> String {
    if value.len() <= max_len {
        value.to_string()
    } else {
        format!("{}...", &value[..max_len])
    }
}

fn check_existing_tokens(path: &Path) -> Result<Option<Tokens>> {
    match std::fs::read(path) {
        Ok(data) => {
            let tokens = serde_json::from_slice::<Tokens>(&data)
                .map_err(|err| Error::Message(format!("failed to parse tokens file: {err}")))?;
            Ok(Some(tokens))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(Error::Message(format!("failed to read tokens file: {err}"))),
    }
}

fn environment_bootstrap_tokens(credentials_path: &Path) -> Option<Tokens> {
    let hg_login = std::env::var("HOURGLASS_HGLOGIN_COOKIE").ok()?;
    let xsrf = std::env::var("HOURGLASS_XSRF_TOKEN").ok()?;
    if hg_login.is_empty() || xsrf.is_empty() {
        return None;
    }
    if std::fs::metadata(credentials_path).is_ok() {
        return None;
    }
    Some(Tokens {
        hg_login,
        xsrf_token: xsrf,
        expires_at: Some(Utc::now() - Duration::seconds(1)),
        origin: None,
    })
}

fn save_tokens(path: &Path, base_url: &str, tokens: &Tokens) -> Result<()> {
    let mut persisted = tokens.clone();
    if persisted.origin.is_none() {
        persisted.origin = Some(normalize_web_authn_base_url(base_url));
    }
    let data = serde_json::to_vec_pretty(&persisted)
        .map_err(|err| Error::Message(format!("failed to marshal tokens: {err}")))?;
    write_private_atomic(path, &data)
        .map_err(|err| Error::Message(format!("failed to write tokens file: {err}")))
}

async fn register_webauthn_credential(
    credentials_path: &Path,
    base_url: &str,
    tokens: &Tokens,
) -> Result<()> {
    println!("🔐 Registering WebAuthn credential for automatic renewal...");
    let authenticator = Authenticator::new(credentials_path, base_url)
        .map_err(|err| Error::Message(format!("failed to create authenticator: {err}")))?;
    authenticator.set_cookies(&tokens.xsrf_token, &tokens.hg_login);
    authenticator
        .register("Hourglass CLI")
        .await
        .map_err(|err| Error::Message(format!("failed to register credential: {err}")))?;
    println!("   📁 Credential stored at: {}", credentials_path.display());
    println!();
    Ok(())
}

fn copy_with_scp(local_path: &str, remote_host: &str, remote_path: &str) -> Result<()> {
    let status = Command::new("scp")
        .arg("-p")
        .arg(local_path)
        .arg(format!("{remote_host}:{remote_path}"))
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|err| Error::Message(format!("failed to transfer tokens: {err}")))?;
    if !status.success() {
        return Err(Error::Message(format!(
            "failed to transfer tokens: {status}"
        )));
    }
    Ok(())
}

fn posix_join_credentials(tokens_path: &str) -> String {
    match tokens_path.rsplit_once('/') {
        Some((parent, _)) => format!("{parent}/webauthn-credentials.json"),
        None => "webauthn-credentials.json".into(),
    }
}

fn ask_vps_upload_with_credentials(tokens_path: &Path, credentials_path: &Path) -> Result<()> {
    println!("📦 VPS Deployment");
    println!("==================");
    println!();
    println!("You can copy the authentication files to your VPS for remote deployment.");
    println!();
    let transfer = confirm("📡 Transfer authentication files to VPS via SCP? (yes/no): ")?;
    if !transfer {
        println!("\n✅ Setup complete!");
        return Ok(());
    }
    println!();
    print!("🖥️  VPS host (user@host): ");
    let _ = std::io::stdout().flush();
    let host = console_read_line()?;
    if host.is_empty() {
        println!("❌ VPS host cannot be empty");
        return Ok(());
    }
    print!("📂 VPS target path for tokens (default: {VPS_DEFAULT_TOKENS_PATH}): ");
    let _ = std::io::stdout().flush();
    let tokens_target = console_read_line()?;
    let tokens_target = if tokens_target.is_empty() {
        VPS_DEFAULT_TOKENS_PATH.to_string()
    } else {
        tokens_target
    };
    let credentials_target = posix_join_credentials(&tokens_target);
    println!();
    println!("📤 Transferring token file...");
    copy_with_scp(
        tokens_path.to_string_lossy().as_ref(),
        &host,
        &tokens_target,
    )?;
    println!("📤 Transferring WebAuthn credential...");
    copy_with_scp(
        credentials_path.to_string_lossy().as_ref(),
        &host,
        &credentials_target,
    )?;
    println!();
    println!("✅ Authentication files transferred successfully!");
    println!("   📄 Tokens:      {host}:{tokens_target}");
    println!("   🔐 Credentials: {host}:{credentials_target}");
    println!();
    println!("📋 Next steps:");
    println!("1. SSH into your VPS");
    println!("2. Verify both files are in ~/.hourglass-cli");
    println!("3. Start the application: ./cli");
    println!();
    println!("✅ Setup complete!");
    Ok(())
}

async fn authenticate_and_persist(
    base_url: &str,
    profile_dir: &Path,
    tokens_path: &Path,
    credentials_path: &Path,
) -> Result<()> {
    println!("🌐 Starting browser authentication...");
    println!(
        "📌 A normal Chrome window will open with the persistent profile - complete the login manually."
    );
    println!();
    let login_url = format!("{}/v2/page/app", base_url.trim_end_matches('/'));
    launch_chrome_for_manual_login(profile_dir.to_string_lossy().as_ref(), &login_url)
        .map_err(|err| Error::Message(format!("failed to launch manual browser: {err}")))?;
    wait_for_browser_confirmation()
        .map_err(|err| Error::Message(format!("manual browser confirmation failed: {err}")))?;
    let browser_auth = BrowserAuth::new(base_url)
        .with_headless(false)
        .with_profile_dir(profile_dir.to_string_lossy().as_ref());
    let tokens = browser_auth
        .extract_tokens_from_profile()
        .await
        .map_err(|err| Error::Message(format!("authentication failed: {err}")))?;
    println!("\n✅ Authentication successful!");
    println!(
        "   🔑 HGLogin Token:  {}...",
        truncate(&tokens.hg_login, 30)
    );
    println!(
        "   🔒 XSRF Token:     {}...",
        truncate(&tokens.xsrf_token, 30)
    );
    println!("   ⏰ Expires At:      {}", format_expiry(&tokens));
    println!(
        "   ⏳ Valid for:       {}",
        human_remaining(tokens.expires_at)
    );
    println!();
    save_tokens(tokens_path, base_url, &tokens)
        .map_err(|err| Error::Message(format!("failed to save tokens: {err}")))?;
    if let Err(err) = register_webauthn_credential(credentials_path, base_url, &tokens).await {
        println!("⚠️  WebAuthn registration skipped.");
        println!("   Reason: {err}");
        println!(
            "   ✅ Persistent Chrome profile bootstrap is still valid for token refresh using CHROME_PROFILE_DIR."
        );
        println!();
    }
    println!("💾 Tokens saved successfully!");
    println!("   📁 Location: {}", tokens_path.display());
    println!();
    ask_vps_upload_with_credentials(tokens_path, credentials_path)
}

async fn bootstrap_environment_session(
    base_url: &str,
    tokens_path: &Path,
    credentials_path: &Path,
    tokens: &Tokens,
) -> Result<()> {
    println!(
        "🔑 Valid session found in the environment; registering automatic renewal without opening a browser."
    );
    register_webauthn_credential(credentials_path, base_url, tokens)
        .await
        .map_err(|err| {
            Error::Message(format!(
                "failed to bootstrap automatic renewal from environment session: {err}"
            ))
        })?;
    save_tokens(tokens_path, base_url, tokens)
        .map_err(|err| Error::Message(format!("failed to save bootstrap tokens: {err}")))?;
    println!(
        "✅ WebAuthn credential registered. The token-refresh command can now renew the session automatically."
    );
    ask_vps_upload_with_credentials(tokens_path, credentials_path)
}

async fn run() -> Result<()> {
    println!("🔐 Hourglass Rejections CLI - Authentication Setup");
    println!("============================================");
    println!();
    let base_url = std::env::var("HOURGLASS_URL")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_string());
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| Error::Message("failed to get home directory: HOME not set".into()))?;
    let config_dir = home.join(DEFAULT_CONFIG_DIR);
    let tokens_path = config_dir.join(DEFAULT_TOKENS_FILE);
    let credentials_path = config_dir.join("webauthn-credentials.json");
    let profile_dir = match std::env::var("CHROME_PROFILE_DIR") {
        Ok(value) if !value.is_empty() => PathBuf::from(value),
        _ => config_dir.join("chrome-profile"),
    };
    let paths = SetupPaths {
        config_dir,
        tokens_path,
        credentials_path,
        profile_dir,
    };
    println!("📍 Configuration Directory: {}", paths.config_dir.display());
    println!("📄 Tokens File:         {}", paths.tokens_path.display());
    println!(
        "🔐 WebAuthn File:       {}",
        paths.credentials_path.display()
    );
    println!("🌐 Chrome Profile:      {}", paths.profile_dir.display());
    println!();
    ensure_private_dir(&paths.config_dir)
        .map_err(|err| Error::Message(format!("failed to create config directory: {err}")))?;
    ensure_private_dir(&paths.profile_dir).map_err(|err| {
        Error::Message(format!("failed to create chrome profile directory: {err}"))
    })?;

    let existing_tokens = check_existing_tokens(&paths.tokens_path)
        .map_err(|err| Error::Message(format!("failed to check existing tokens: {err}")))?;
    if let Some(environment_tokens) = environment_bootstrap_tokens(&paths.credentials_path) {
        return bootstrap_environment_session(
            &base_url,
            &paths.tokens_path,
            &paths.credentials_path,
            &environment_tokens,
        )
        .await;
    }
    let continue_flow = match existing_tokens {
        None => true,
        Some(tokens) => {
            if tokens.is_expired(Utc::now()) {
                println!("⚠️  Existing tokens have expired.");
                println!("   ⏰ Expired at: {}", format_expiry(&tokens));
                println!();
                true
            } else {
                println!("✅ Valid tokens found!");
                println!("   ⏰ Expires: {}", format_expiry(&tokens));
                println!(
                    "   ⏳ Time remaining: {}",
                    human_remaining(tokens.expires_at)
                );
                let reauth = confirm("\n🔄 Re-authenticate anyway? (yes/no): ").map_err(|err| {
                    Error::Message(format!(
                        "failed to read re-authentication confirmation: {err}"
                    ))
                })?;
                if reauth {
                    true
                } else {
                    println!("\n✅ Using existing tokens.");
                    false
                }
            }
        }
    };
    if !continue_flow {
        return Ok(());
    }
    authenticate_and_persist(
        &base_url,
        &paths.profile_dir,
        &paths.tokens_path,
        &paths.credentials_path,
    )
    .await
}

#[tokio::main]
async fn main() -> ExitCode {
    load_env_files();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("\n❌ Setup failed: {err}");
            ExitCode::from(1)
        }
    }
}
