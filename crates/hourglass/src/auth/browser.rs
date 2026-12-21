use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message::{self, Text};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use crate::auth::authenticator::normalize_web_authn_base_url;
use crate::fs_util::ensure_private_dir;
use crate::models::Tokens;
use crate::{Error, Result, XSRF_HEADER};

const AUTH_PATH: &str = "/v2/page/app";
const MAX_AUTH_ATTEMPTS: usize = 3;
const MINIMUM_CHROME_MAJOR: u32 = 128;
const AUTH_COOKIE_NAME: &str = "hglogin";

fn ci_short_timeout() -> bool {
    std::env::var("CI").as_deref() == Ok("true")
        || std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true")
}

fn get_poll_interval() -> Duration {
    if ci_short_timeout() || std::env::var("TEST_TIMEOUT_SHORT").as_deref() == Ok("1") {
        Duration::from_millis(100)
    } else {
        Duration::from_secs(1)
    }
}

fn get_auth_attempt_timeout() -> Duration {
    if ci_short_timeout() {
        Duration::from_secs(1)
    } else if std::env::var("TEST_TIMEOUT_SHORT").as_deref() == Ok("1") {
        Duration::from_secs(5)
    } else {
        Duration::from_secs(120)
    }
}

#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    reason = "cookie expiry is positive seconds since the epoch and fits in i64"
)]
const fn unix_timestamp(seconds: f64) -> i64 {
    seconds as i64
}

fn get_retry_delay(attempt: usize) -> Duration {
    if ci_short_timeout() || std::env::var("TEST_TIMEOUT_SHORT").as_deref() == Ok("1") {
        Duration::from_millis(100)
    } else {
        Duration::from_secs(u64::try_from(attempt).unwrap_or(u64::MAX))
    }
}

/// Locates Chrome/Chromium using `CHROME_BIN`, `CHROME_PATH` and common paths.
#[must_use]
pub fn find_chrome_path() -> Option<String> {
    if let Ok(path) = std::env::var("CHROME_BIN") {
        if !path.is_empty() {
            return Some(path);
        }
    }
    if let Ok(path) = std::env::var("CHROME_PATH") {
        if !path.is_empty() {
            return Some(path);
        }
    }
    for candidate in [
        "/usr/bin/chromium-browser",
        "/usr/bin/chromium",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/chrome",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ] {
        if Path::new(candidate).exists() {
            return Some(candidate.to_string());
        }
    }
    None
}

fn chrome_major_version(version: &str) -> Result<u32> {
    let start = version
        .find(|ch: char| ch.is_ascii_digit())
        .ok_or_else(|| Error::Message(format!("could not parse browser version {version:?}")))?;
    let end = version[start..]
        .find(|ch: char| !ch.is_ascii_digit())
        .map_or(version.len(), |offset| start + offset);
    version[start..end].parse::<u32>().map_err(|err| {
        Error::Message(format!(
            "could not parse browser version {version:?}: {err}"
        ))
    })
}

fn validate_chrome_version(path: &str) -> Result<String> {
    let output = Command::new(path)
        .arg("--version")
        .output()
        .map_err(|err| {
            Error::Message(format!(
                "failed to read browser version from {path:?}: {err}"
            ))
        })?;
    let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let major = chrome_major_version(&version)?;
    if major < MINIMUM_CHROME_MAJOR {
        return Err(Error::Message(format!(
            "unsupported browser {version:?}: browser authentication requires Chromium {MINIMUM_CHROME_MAJOR} or newer"
        )));
    }
    Ok(version)
}

fn process_exists(pid: i32) -> bool {
    if pid < 0 {
        return false;
    }
    if pid == 0 {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        if Path::new("/proc").is_dir() {
            return Path::new("/proc").join(pid.to_string()).exists();
        }
    }
    Command::new("kill")
        .arg("-0")
        .arg(pid.to_string())
        .status()
        .is_ok_and(|status| status.success())
}

/// Creates the profile directory and removes stale Chrome singleton artifacts.
pub fn prepare_chrome_profile(profile_dir: &Path) -> Result<()> {
    if profile_dir.as_os_str().is_empty() {
        return Ok(());
    }
    ensure_private_dir(profile_dir).map_err(|err| {
        Error::Message(format!("failed to create chrome profile directory: {err}"))
    })?;
    cleanup_stale_singleton_artifacts(profile_dir)
}

fn cleanup_stale_singleton_artifacts(profile_dir: &Path) -> Result<()> {
    let lock_path = profile_dir.join("SingletonLock");
    let metadata = match std::fs::symlink_metadata(&lock_path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(Error::Message(format!(
                "failed to inspect chrome singleton lock: {err}"
            )));
        }
    };
    if !metadata.file_type().is_symlink() {
        return Ok(());
    }
    let target = std::fs::read_link(&lock_path)
        .map_err(|err| Error::Message(format!("failed to read chrome singleton lock: {err}")))?;
    let target = target.to_string_lossy();
    let pid = target
        .split('-')
        .next_back()
        .and_then(|part| part.parse::<i32>().ok());
    let Some(pid) = pid else {
        return Ok(());
    };
    if process_exists(pid) {
        return Ok(());
    }
    for name in ["SingletonLock", "SingletonCookie", "SingletonSocket"] {
        let path = profile_dir.join(name);
        if let Err(err) = std::fs::remove_file(&path) {
            if err.kind() != std::io::ErrorKind::NotFound {
                return Err(Error::Message(format!(
                    "failed to remove stale chrome singleton artifact {name}: {err}"
                )));
            }
        }
    }
    Ok(())
}

/// Extracts the Hourglass auth cookies from CDP cookie objects.
pub fn extract_tokens(cookies: &[Value]) -> Result<Tokens> {
    let mut hg_login = String::new();
    let mut xsrf = String::new();
    let mut earliest: Option<DateTime<Utc>> = None;
    for cookie in cookies {
        let Some(name) = cookie.get("name").and_then(Value::as_str) else {
            continue;
        };
        let value = cookie
            .get("value")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let session = cookie
            .get("session")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let expires = cookie
            .get("expires")
            .and_then(Value::as_f64)
            .unwrap_or(-1.0);
        let expiry = if !session && expires > 0.0 {
            DateTime::from_timestamp(unix_timestamp(expires), 0)
        } else {
            None
        };
        let mut matched = false;
        if name == AUTH_COOKIE_NAME {
            hg_login.clone_from(&value);
            matched = true;
        } else if name == XSRF_HEADER {
            xsrf.clone_from(&value);
            matched = true;
        }
        if matched {
            if let Some(expiry) = expiry {
                earliest = Some(match earliest {
                    Some(previous) if previous <= expiry => previous,
                    _ => expiry,
                });
            }
        }
    }
    if hg_login.is_empty() || xsrf.is_empty() {
        return Err(Error::Message(
            "failed to extract authentication cookies from browser".into(),
        ));
    }
    let expires_at = earliest.unwrap_or_else(|| Utc::now() + chrono::Duration::hours(8));
    Ok(Tokens {
        hg_login,
        xsrf_token: xsrf,
        expires_at: Some(expires_at),
        origin: None,
    })
}

fn has_auth_cookies(cookies: &[Value]) -> bool {
    let mut has_hg_login = false;
    let mut has_xsrf = false;
    for cookie in cookies {
        let Some(name) = cookie.get("name").and_then(Value::as_str) else {
            continue;
        };
        let nonempty = cookie
            .get("value")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.is_empty());
        if name == AUTH_COOKIE_NAME {
            has_hg_login = nonempty;
        } else if name == XSRF_HEADER {
            has_xsrf = nonempty;
        }
    }
    has_hg_login && has_xsrf
}

fn is_transient_auth_error(err: &str) -> bool {
    let lower = err.to_lowercase();
    [
        "net::err_",
        "target closed",
        "navigation timeout",
        "authentication timeout",
        "connection reset",
        "deadline exceeded",
    ]
    .iter()
    .any(|signal| lower.contains(signal))
}

/// Headless or visible browser fallback used when the persistent profile
/// already has an authenticated session (or when a user logs in manually).
#[derive(Debug, Clone)]
pub struct BrowserAuth {
    base_url: String,
    headless: bool,
    profile_dir: String,
}

impl BrowserAuth {
    #[must_use]
    pub fn new(base_url: &str) -> Self {
        Self {
            base_url: normalize_web_authn_base_url(base_url),
            headless: true,
            profile_dir: String::new(),
        }
    }

    #[must_use]
    pub const fn with_headless(mut self, headless: bool) -> Self {
        self.headless = headless;
        self
    }

    #[must_use]
    pub fn with_profile_dir(mut self, profile_dir: &str) -> Self {
        self.profile_dir = profile_dir.to_string();
        self
    }

    pub async fn authenticate(&self) -> Result<Tokens> {
        tracing::info!("starting browser authentication");
        self.run_browser_flow_with_retries(true, "browser authentication")
            .await
    }

    pub async fn extract_tokens_from_profile(&self) -> Result<Tokens> {
        tracing::info!("extracting authentication tokens from persisted browser profile");
        self.run_browser_flow_with_retries(false, "browser profile token extraction")
            .await
    }

    async fn run_browser_flow_with_retries(
        &self,
        allow_auth_trigger: bool,
        operation: &str,
    ) -> Result<Tokens> {
        let mut last_err = None;
        for attempt in 1..=MAX_AUTH_ATTEMPTS {
            tracing::debug!(attempt, operation, "browser authentication attempt");
            match self.run_browser_flow(allow_auth_trigger).await {
                Ok(mut tokens) => {
                    tokens.origin = Some(self.base_url.clone());
                    tracing::info!(operation, "browser authentication succeeded");
                    return Ok(tokens);
                }
                Err(err) => {
                    let message = err.to_string();
                    if attempt == MAX_AUTH_ATTEMPTS || !is_transient_auth_error(&message) {
                        last_err = Some(message);
                        break;
                    }
                    tracing::info!(attempt, operation, error = %message, "retrying after transient error");
                    tokio::time::sleep(get_retry_delay(attempt)).await;
                    last_err = Some(message);
                }
            }
        }
        let last = last_err.unwrap_or_else(|| "unknown error".into());
        tracing::error!(operation, error = %last, "browser authentication failed");
        Err(Error::Message(format!(
            "{operation} failed after {MAX_AUTH_ATTEMPTS} attempts: {last}"
        )))
    }

    async fn run_browser_flow(&self, allow_auth_trigger: bool) -> Result<Tokens> {
        let limit = get_auth_attempt_timeout();
        tokio::time::timeout(limit, self.run_browser_flow_inner(allow_auth_trigger))
            .await
            .map_err(|_err| Error::Message("authentication timeout reached".into()))?
    }

    async fn run_browser_flow_inner(&self, allow_auth_trigger: bool) -> Result<Tokens> {
        let chrome_path = find_chrome_path().ok_or_else(|| {
            Error::Message(
                "chrome/chromium not found: set CHROME_BIN environment variable or install Chrome"
                    .into(),
            )
        })?;
        let version = validate_chrome_version(&chrome_path)?;
        tracing::info!(path = %chrome_path, version = %version, "using chrome binary");
        if !self.profile_dir.is_empty() {
            prepare_chrome_profile(Path::new(&self.profile_dir))?;
        }

        let port = free_loopback_port()?;
        let temporary_profile = if self.profile_dir.is_empty() {
            Some(tempfile::tempdir()?)
        } else {
            None
        };
        let profile_dir = temporary_profile.as_ref().map_or_else(
            || PathBuf::from(&self.profile_dir),
            |dir| dir.path().to_path_buf(),
        );

        let login_url = format!("{}{AUTH_PATH}", self.base_url.trim_end_matches('/'));
        let mut command = Command::new(&chrome_path);
        command
            .arg("--disable-gpu")
            .arg("--no-sandbox")
            .arg("--disable-dev-shm-usage")
            .arg("--disable-extensions")
            .arg("--disable-software-rasterizer")
            .arg("--disable-background-networking")
            .arg("--disable-default-apps")
            .arg("--disable-sync")
            .arg("--disable-translate")
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--window-size=1920,1080")
            .arg("--user-agent=Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
            .arg(format!("--remote-debugging-port={port}"))
            .arg("--remote-allow-origins=*")
            .arg(format!("--user-data-dir={}", profile_dir.display()));
        if self.headless {
            command.arg("--headless=new");
        }
        command
            .arg(&login_url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = command
            .spawn()
            .map_err(|err| Error::Message(format!("failed to launch chrome: {err}")))?;
        let _guard = BrowserProcessGuard(child);

        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()?;
        let ws_url = wait_for_page_target(&http, port).await?;
        let (stream, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .map_err(|err| Error::Message(format!("failed to connect to chrome: {err}")))?;
        let mut cdp = CdpClient { stream, next_id: 0 };
        cdp.call("Network.enable", json!({})).await?;
        cdp.call("Page.enable", json!({})).await?;
        cdp.call("Runtime.enable", json!({})).await?;
        cdp.call("Page.navigate", json!({"url": login_url}))
            .await
            .map_err(|err| Error::Message(format!("failed to navigate to login page: {err}")))?;
        wait_for_body(&mut cdp).await?;
        tracing::debug!("navigated to login page successfully");

        let mut clicked_auth_button = false;
        loop {
            let state = inspect_page_state(&mut cdp).await?;
            let has_auth_button = state
                .get("hasAuthButton")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let has_webauthn_prompt = state
                .get("hasWebAuthnPrompt")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            tracing::debug!(
                hasAuthButton = has_auth_button,
                hasWebAuthnPrompt = has_webauthn_prompt,
                "detected auth state"
            );
            if allow_auth_trigger && !clicked_auth_button && has_auth_button {
                clicked_auth_button = trigger_webauthn_prompt(&mut cdp).await?;
            }
            let cookies = read_cookies(&mut cdp).await?;
            if has_auth_cookies(&cookies) {
                let tokens = extract_tokens(&cookies)?;
                return Ok(tokens);
            }
            tokio::time::sleep(get_poll_interval()).await;
        }
    }
}

struct BrowserProcessGuard(Child);

impl Drop for BrowserProcessGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_loopback_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    let port = listener.local_addr()?.port();
    drop(listener);
    Ok(port)
}

async fn wait_for_page_target(http: &reqwest::Client, port: u16) -> Result<String> {
    let url = format!("http://127.0.0.1:{port}/json/list");
    loop {
        if let Ok(response) = http.get(&url).send().await {
            if let Ok(targets) = response.json::<Vec<Value>>().await {
                for target in targets {
                    if target.get("type").and_then(Value::as_str) == Some("page") {
                        if let Some(ws) = target.get("webSocketDebuggerUrl").and_then(Value::as_str)
                        {
                            return Ok(ws.to_string());
                        }
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

struct CdpClient {
    stream: WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
    next_id: i64,
}

impl CdpClient {
    async fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        self.next_id += 1;
        let id = self.next_id;
        let request = json!({"id": id, "method": method, "params": params});
        self.stream
            .send(Text(request.to_string().into()))
            .await
            .map_err(|err| Error::Message(format!("cdp send: {err}")))?;
        loop {
            let Some(frame) = self.stream.next().await else {
                return Err(Error::Message("cdp connection closed".into()));
            };
            let frame = frame.map_err(|err| Error::Message(format!("cdp receive: {err}")))?;
            match frame {
                Message::Text(text) => {
                    let parsed: Value = serde_json::from_str(text.as_str())
                        .map_err(|err| Error::Message(format!("cdp json: {err}")))?;
                    if parsed.get("id").and_then(Value::as_i64) == Some(id) {
                        if let Some(error) = parsed.get("error") {
                            return Err(Error::Message(format!("cdp {method} failed: {error}")));
                        }
                        return Ok(parsed.get("result").cloned().unwrap_or(Value::Null));
                    }
                }
                Message::Close(_) => {
                    return Err(Error::Message("cdp connection closed".into()));
                }
                Message::Binary(_) | Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {}
            }
        }
    }

    async fn evaluate(&mut self, expression: &str) -> Result<Value> {
        let result = self
            .call(
                "Runtime.evaluate",
                json!({
                    "expression": expression,
                    "returnByValue": true,
                    "awaitPromise": true,
                }),
            )
            .await?;
        if let Some(exception) = result.get("exceptionDetails") {
            return Err(Error::Message(format!(
                "cdp evaluation failed: {exception}"
            )));
        }
        Ok(result
            .get("result")
            .and_then(|inner| inner.get("value"))
            .cloned()
            .unwrap_or(Value::Null))
    }
}

async fn wait_for_body(cdp: &mut CdpClient) -> Result<()> {
    let expression = r#"(() => {
        const ready = document.readyState === "complete";
        const hasBody = document.body !== null;
        return ready && hasBody;
    })()"#;
    loop {
        let value = cdp.evaluate(expression).await?;
        if value.as_bool() == Some(true) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn inspect_page_state(cdp: &mut CdpClient) -> Result<Value> {
    let expression = r#"(() => {
        const bodyText = document.body ? document.body.innerText : "";
        const lowerBodyText = bodyText.toLowerCase();
        const authButtonSelectors = [
            "button[type='submit']",
            "button[data-testid*='login']",
            "button[id*='login']",
            "button[class*='login']",
            "[role='button'][data-testid*='login']"
        ];
        const hasAuthButton = authButtonSelectors.some((selector) => {
            const el = document.querySelector(selector);
            if (!el) {
                return false;
            }
            const text = (el.textContent || "").toLowerCase();
            return text.includes("login") || text.includes("log in") || text.includes("entrar") || text.includes("passkey") || text.includes("security");
        });

        const hasWebAuthnPrompt =
            document.querySelector("input[autocomplete='webauthn']") !== null ||
            document.querySelector("[data-webauthn]") !== null ||
            document.querySelector("[id*='webauthn']") !== null ||
            document.querySelector("[class*='webauthn']") !== null ||
            lowerBodyText.includes("passkey") ||
            lowerBodyText.includes("security key") ||
            lowerBodyText.includes("biometric") ||
            lowerBodyText.includes("webauthn") ||
            lowerBodyText.includes("touch your");

        const path = window.location.pathname || "";
        const isAuthenticatedUrl = path === "/v2/page/app";

        return {
            url: window.location.href,
            hasAuthButton,
            hasWebAuthnPrompt,
            isAuthenticatedUrl,
        };
    })()"#;
    let value = cdp
        .evaluate(expression)
        .await
        .map_err(|err| Error::Message(format!("failed to evaluate auth page state: {err}")))?;
    Ok(value)
}

async fn trigger_webauthn_prompt(cdp: &mut CdpClient) -> Result<bool> {
    let expression = r#"(() => {
        const selectors = [
            "button[type='submit']",
            "button[data-testid*='login']",
            "button[id*='login']",
            "button[class*='login']",
            "[role='button'][data-testid*='login']"
        ];

        for (const selector of selectors) {
            const el = document.querySelector(selector);
            if (!el) {
                continue;
            }

            const text = (el.textContent || "").toLowerCase();
            if (text.includes("login") || text.includes("log in") || text.includes("entrar") || text.includes("passkey") || text.includes("security")) {
                el.click();
                return true;
            }
        }

        return false;
    })()"#;
    let value = cdp
        .evaluate(expression)
        .await
        .map_err(|err| Error::Message(format!("failed to execute auth trigger script: {err}")))?;
    Ok(value.as_bool() == Some(true))
}

async fn read_cookies(cdp: &mut CdpClient) -> Result<Vec<Value>> {
    let result = cdp
        .call("Network.getAllCookies", json!({}))
        .await
        .map_err(|err| Error::Message(format!("failed to read browser cookies: {err}")))?;
    Ok(result
        .get("cookies")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default())
}

/// Launches a visible Chrome window dedicated to a persistent profile so the
/// operator can log in manually.
pub fn launch_chrome_for_manual_login(profile_dir: &str, login_url: &str) -> Result<()> {
    let chrome_path = find_chrome_path().ok_or_else(|| {
        Error::Message(
            "chrome/chromium not found: set CHROME_BIN environment variable or install Chrome"
                .into(),
        )
    })?;
    prepare_chrome_profile(Path::new(profile_dir))?;
    Command::new(chrome_path)
        .arg(format!("--user-data-dir={profile_dir}"))
        .arg("--new-window")
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg(login_url)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|err| Error::Message(format!("failed to launch manual browser: {err}")))?;
    Ok(())
}

/// Blocks until the operator presses Enter after closing the login window.
pub fn wait_for_browser_confirmation() -> Result<()> {
    println!("🔐 O Chrome normal foi aberto com o perfil persistente.");
    println!(
        "👉 Faça o login manualmente no Google/Hourglass, confirme que chegou no app e feche a janela do Chrome."
    );
    print!("⏎ Depois disso, pressione Enter para extrair os tokens do perfil salvo... ");
    let mut line = String::new();
    std::io::Write::flush(&mut std::io::stdout())?;
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|err| Error::Message(format!("failed to read confirmation input: {err}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_browser_major_version() {
        assert_eq!(
            chrome_major_version("Google Chrome 131.0.6778.86").expect("version"),
            131
        );
        chrome_major_version("no digits").unwrap_err();
    }

    #[test]
    fn extracts_tokens_and_earliest_expiry() {
        let cookies = vec![
            json!({"name": "hglogin", "value": "login", "session": false, "expires": 1_900_000_000.0}),
            json!({"name": XSRF_HEADER, "value": "xsrf", "session": false, "expires": 1_800_000_000.0}),
            json!({"name": "other", "value": "x"}),
        ];
        let tokens = extract_tokens(&cookies).expect("tokens");
        assert_eq!(tokens.hg_login, "login");
        assert_eq!(tokens.xsrf_token, "xsrf");
        assert_eq!(
            tokens.expires_at.expect("expiry").timestamp(),
            1_800_000_000
        );
    }

    #[test]
    fn requires_both_auth_cookies() {
        extract_tokens(&[json!({"name": "hglogin", "value": "x"})]).unwrap_err();
    }

    #[test]
    fn recognizes_transient_errors() {
        assert!(is_transient_auth_error("net::ERR_CONNECTION_RESET"));
        assert!(is_transient_auth_error("authentication timeout reached"));
        assert!(!is_transient_auth_error("permission denied"));
    }
}
