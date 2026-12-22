//! Interactive authentication setup that bootstraps browser tokens and WebAuthn renewal.

#![cfg_attr(
    test,
    expect(
        clippy::expect_used,
        reason = "unit tests assert with panicking helpers"
    )
)]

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

/// Production Hourglass web origin.
const DEFAULT_BASE_URL: &str = "https://app.hourglass-app.com";
/// Per-user config directory under HOME.
const DEFAULT_CONFIG_DIR: &str = ".hourglass-cli";
/// Token file name stored inside the config directory.
const DEFAULT_TOKENS_FILE: &str = "auth-tokens.json";
/// Display layout for token expiry timestamps.
const TOKEN_DATE_LAYOUT: &str = "%Y-%m-%d %H:%M:%S";
/// Default remote token path offered for SCP upload.
const VPS_DEFAULT_TOKENS_PATH: &str = "~/.hourglass-cli/auth-tokens.json";

/// Resolved configuration, token, credential, and Chrome profile paths.
struct SetupPaths {
    /// Per-user configuration directory.
    config_dir: PathBuf,
    /// Persisted token file path.
    tokens_path: PathBuf,
    /// WebAuthn credential file path.
    credentials_path: PathBuf,
    /// Persistent Chrome profile directory.
    profile_dir: PathBuf,
}

/// Read one trimmed line from stdin, returning an empty string on EOF.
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

/// Print a prompt and return whether the operator answered `yes` case-insensitively.
fn confirm(prompt: &str) -> Result<bool> {
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let input = console_read_line()?;
    Ok(input.eq_ignore_ascii_case("yes"))
}

/// Format token expiry in local time, or a zero timestamp when unset.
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

/// Render the remaining time until expiry rounded to the nearest minute.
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

/// Truncate display text to `max_len` bytes and append an ellipsis.
fn truncate(value: &str, max_len: usize) -> String {
    if value.len() <= max_len {
        value.to_string()
    } else {
        format!("{}...", &value[..max_len])
    }
}

/// Load tokens from path, returning None when the file does not exist.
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

/// Build bootstrap tokens from environment cookies when no credential exists yet.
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

/// Serialize tokens as pretty-printed JSON bytes.
fn serialize_tokens_pretty<T>(value: &T) -> std::result::Result<Vec<u8>, serde_json::Error>
where
    T: serde::Serialize,
{
    serde_json::to_vec_pretty(value)
}

/// Serialize tokens as pretty JSON and write them atomically with private permissions.
#[expect(
    clippy::expect_used,
    clippy::unwrap_in_result,
    reason = "tokens contain only finite strings and an optional timestamp"
)]
fn write_tokens_json(path: &Path, value: &Tokens) -> Result<()> {
    let data = serialize_tokens_pretty(value).expect("serialize tokens");
    write_private_atomic(path, &data)
        .map_err(|err| Error::Message(format!("failed to write tokens file: {err}")))
}

/// Persist tokens atomically with the normalized origin and private permissions.
fn save_tokens(path: &Path, base_url: &str, tokens: &Tokens) -> Result<()> {
    let mut persisted = tokens.clone();
    let default_origin = normalize_web_authn_base_url(base_url);
    persisted.origin.get_or_insert(default_origin);
    write_tokens_json(path, &persisted)
}

/// Persist manual-login tokens with the authentication error prefix.
fn save_authenticated_tokens(path: &Path, base_url: &str, tokens: &Tokens) -> Result<()> {
    save_tokens(path, base_url, tokens)
        .map_err(|err| Error::Message(format!("failed to save tokens: {err}")))
}

/// Persist environment-bootstrap tokens with the bootstrap error prefix.
fn persist_bootstrap_tokens(path: &Path, base_url: &str, tokens: &Tokens) -> Result<()> {
    save_tokens(path, base_url, tokens)
        .map_err(|err| Error::Message(format!("failed to save bootstrap tokens: {err}")))
}

/// Register a WebAuthn credential for automatic renewal using the session cookies.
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
        .register("hourglass-cli")
        .await
        .map_err(|err| Error::Message(format!("failed to register credential: {err}")))?;
    println!("   📁 Credential stored at: {}", credentials_path.display());
    println!();
    Ok(())
}

/// Copy a local file to a remote host path with scp, inheriting output.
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

/// Derive the remote credentials path beside the remote tokens file.
fn posix_join_credentials(tokens_path: &str) -> String {
    match tokens_path.rsplit_once('/') {
        Some((parent, _)) => format!("{parent}/webauthn-credentials.json"),
        None => "webauthn-credentials.json".into(),
    }
}

/// Offer to copy tokens and credentials to a VPS via scp and print next steps.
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
    let mut read_line = console_read_line;
    let mut copy_file = copy_auth_file;
    ask_vps_upload_targets(
        tokens_path,
        credentials_path,
        &mut read_line,
        &mut copy_file,
    )
}

/// Copy one authentication file to a remote host using scp.
fn copy_auth_file(local_path: &Path, remote_host: &str, remote_path: &str) -> Result<()> {
    copy_with_scp(
        local_path.to_string_lossy().as_ref(),
        remote_host,
        remote_path,
    )
}

/// Prompt for VPS host and targets, then copy both authentication files.
fn ask_vps_upload_targets(
    tokens_path: &Path,
    credentials_path: &Path,
    read_line: &mut dyn FnMut() -> Result<String>,
    copy_file: &mut dyn FnMut(&Path, &str, &str) -> Result<()>,
) -> Result<()> {
    println!();
    print!("🖥️  VPS host (user@host): ");
    let _ = std::io::stdout().flush();
    let host = read_line()?;
    if host.is_empty() {
        println!("❌ VPS host cannot be empty");
        return Ok(());
    }
    print!("📂 VPS target path for tokens (default: {VPS_DEFAULT_TOKENS_PATH}): ");
    let _ = std::io::stdout().flush();
    let tokens_target = read_line()?;
    let tokens_target = if tokens_target.is_empty() {
        VPS_DEFAULT_TOKENS_PATH.to_string()
    } else {
        tokens_target
    };
    let credentials_target = posix_join_credentials(&tokens_target);
    println!();
    println!("📤 Transferring token file...");
    copy_file(tokens_path, &host, &tokens_target)?;
    println!("📤 Transferring WebAuthn credential...");
    copy_file(credentials_path, &host, &credentials_target)?;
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

/// Run manual Chrome login, extract and save tokens, and register WebAuthn renewal.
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
    save_authenticated_tokens(tokens_path, base_url, &tokens)?;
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

/// Register WebAuthn renewal from an existing environment session and persist tokens.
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
    persist_bootstrap_tokens(tokens_path, base_url, tokens)?;
    println!(
        "✅ WebAuthn credential registered. The token-refresh command can now renew the session automatically."
    );
    ask_vps_upload_with_credentials(tokens_path, credentials_path)
}

/// Resolve the API base URL from `HOURGLASS_URL`, falling back to production.
fn resolve_base_url() -> String {
    std::env::var("HOURGLASS_URL")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_string())
}

/// Resolve all setup paths from HOME and optional environment overrides.
fn build_setup_paths() -> Result<SetupPaths> {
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
    Ok(SetupPaths {
        config_dir,
        tokens_path,
        credentials_path,
        profile_dir,
    })
}

/// Print the resolved configuration paths before creating directories.
fn print_setup_paths(paths: &SetupPaths) {
    println!("📍 Configuration Directory: {}", paths.config_dir.display());
    println!("📄 Tokens File:         {}", paths.tokens_path.display());
    println!(
        "🔐 WebAuthn File:       {}",
        paths.credentials_path.display()
    );
    println!("🌐 Chrome Profile:      {}", paths.profile_dir.display());
    println!();
}

/// Create the private config and Chrome profile directories.
fn ensure_setup_dirs(paths: &SetupPaths) -> Result<()> {
    ensure_private_dir(&paths.config_dir)
        .map_err(|err| Error::Message(format!("failed to create config directory: {err}")))?;
    ensure_private_dir(&paths.profile_dir)
        .map_err(|err| Error::Message(format!("failed to create chrome profile directory: {err}")))
}

/// Prompt whether to continue authentication given any tokens already on disk.
fn prompt_continue_with_existing(existing_tokens: Option<Tokens>) -> Result<bool> {
    match existing_tokens {
        None => Ok(true),
        Some(tokens) => {
            if tokens.is_expired(Utc::now()) {
                println!("⚠️  Existing tokens have expired.");
                println!("   ⏰ Expired at: {}", format_expiry(&tokens));
                println!();
                Ok(true)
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
                    Ok(true)
                } else {
                    println!("\n✅ Using existing tokens.");
                    Ok(false)
                }
            }
        }
    }
}

/// Set up paths, handle existing tokens, and run the authentication flow.
async fn run() -> Result<()> {
    println!("🔐 hourglass-cli - Authentication Setup");
    println!("============================================");
    println!();
    let base_url = resolve_base_url();
    let paths = build_setup_paths()?;
    print_setup_paths(&paths);
    ensure_setup_dirs(&paths)?;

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
    if !prompt_continue_with_existing(existing_tokens)? {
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

/// Load env files, run setup, and exit non-zero when setup fails.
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

    fn sample_tokens() -> Tokens {
        Tokens {
            hg_login: "login".into(),
            xsrf_token: "xsrf".into(),
            expires_at: None,
            origin: None,
        }
    }

    #[test]
    fn vps_target_read_errors_propagate_for_host_and_path() {
        let mut host_reader = || Err(Error::Message("host input failed".into()));
        let mut noop_copy = |_: &Path, _: &str, _: &str| Ok(());
        noop_copy(Path::new("tokens.json"), "host", "remote").expect("noop copy");
        let host_error = ask_vps_upload_targets(
            Path::new("tokens.json"),
            Path::new("credentials.json"),
            &mut host_reader,
            &mut noop_copy,
        )
        .expect_err("host read");
        assert!(host_error.to_string().contains("host input failed"));
        let mut calls = 0;
        let mut target_reader = || {
            calls += 1;
            if calls == 1 {
                Ok("user@host".into())
            } else {
                Err(Error::Message("target input failed".into()))
            }
        };
        let target_error = ask_vps_upload_targets(
            Path::new("tokens.json"),
            Path::new("credentials.json"),
            &mut target_reader,
            &mut noop_copy,
        )
        .expect_err("target read");
        assert!(target_error.to_string().contains("target input failed"));
    }

    #[test]
    fn vps_upload_targets_cover_empty_custom_and_default_paths() {
        let mut empty_host = || Ok(String::new());
        let mut noop_copy = |_: &Path, _: &str, _: &str| Ok(());
        noop_copy(Path::new("tokens.json"), "host", "remote").expect("noop copy");
        ask_vps_upload_targets(
            Path::new("tokens.json"),
            Path::new("credentials.json"),
            &mut empty_host,
            &mut noop_copy,
        )
        .expect("empty host");
        let cases = [vec!["user@host", ""], vec!["user@host", "remote.json"]];
        for answers in cases {
            let mut answers = answers.into_iter();
            let mut reader = || Ok(answers.next().unwrap_or_default().to_string());
            let mut uploads = Vec::new();
            let mut copier = |local: &Path, host: &str, remote: &str| {
                uploads.push((local.to_path_buf(), host.to_string(), remote.to_string()));
                Ok(())
            };
            ask_vps_upload_targets(
                Path::new("tokens.json"),
                Path::new("credentials.json"),
                &mut reader,
                &mut copier,
            )
            .expect("upload");
            assert_eq!(uploads.len(), 2);
            assert_eq!(uploads[0].1, "user@host");
        }
    }

    #[test]
    fn formatting_and_token_writer_helpers_cover_fallback_paths() {
        let tokens = sample_tokens();
        assert_eq!(format_expiry(&tokens), "0001-01-01 00:00:00");
        let future = Tokens {
            expires_at: Some(Utc::now() + Duration::hours(2)),
            ..sample_tokens()
        };
        assert_ne!(format_expiry(&future), "0001-01-01 00:00:00");
        assert_eq!(human_remaining(None), "0s");
        assert_eq!(
            human_remaining(Some(Utc::now() + Duration::hours(2))),
            "2h0m0s"
        );
        assert_eq!(
            human_remaining(Some(Utc::now() + Duration::minutes(30))),
            "30m0s"
        );
        let past = human_remaining(Some(Utc::now() - Duration::minutes(5)));
        assert!(past.starts_with('-'), "{past}");
        assert_eq!(truncate("abc", 5), "abc");
        assert_eq!(truncate("abcdef", 3), "abc...");
        assert_eq!(
            posix_join_credentials("dir/tokens.json"),
            "dir/webauthn-credentials.json"
        );
        assert_eq!(
            posix_join_credentials("tokens.json"),
            "webauthn-credentials.json"
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let _ = serialize_tokens_pretty(&Broken).expect_err("marshal error");
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("blocker");
        let bad = blocker.join("t.json");
        let _ = write_tokens_json(&bad, &tokens).expect_err("write error");
        let err = save_authenticated_tokens(&bad, "https://example.test", &tokens)
            .expect_err("save error");
        assert!(err.to_string().contains("failed to save tokens"), "{err}");
        let err = persist_bootstrap_tokens(&bad, "https://example.test", &tokens)
            .expect_err("bootstrap save error");
        assert!(
            err.to_string().contains("failed to save bootstrap tokens"),
            "{err}"
        );
        save_authenticated_tokens(
            &dir.path().join("ok.json"),
            "https://example.test/",
            &tokens,
        )
        .expect("saved");
    }

    #[tokio::test]
    async fn register_reports_authenticator_creation_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("blocker");
        let credentials = blocker.join("credentials.json");
        let err =
            register_webauthn_credential(&credentials, "https://example.test", &sample_tokens())
                .await
                .expect_err("creation error");
        assert!(
            err.to_string().contains("failed to create authenticator"),
            "{err}"
        );
    }
}
