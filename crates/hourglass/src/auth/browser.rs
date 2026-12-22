//! Chrome/CDP browser fallback for authenticating and extracting Hourglass
//! session cookies from a persistent profile.

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures_util::{SinkExt as _, StreamExt as _};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message::{self, Text};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use crate::auth::authenticator::{finish_http_client, normalize_web_authn_base_url};
use crate::fs_util::ensure_private_dir;
use crate::models::Tokens;
use crate::{Error, Result, XSRF_HEADER};

/// Page path that accepts a browser session and hosts the login UI.
const AUTH_PATH: &str = "/v2/page/app";
/// Common Chrome/Chromium installation paths probed when no override exists.
const DEFAULT_CHROME_PATHS: [&str; 6] = [
    "/usr/bin/chromium-browser",
    "/usr/bin/chromium",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chrome",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
];
/// Maximum number of flow attempts before surfacing the last error.
const MAX_AUTH_ATTEMPTS: usize = 3;
/// Oldest Chrome/Chromium major version supported for CDP automation.
const MINIMUM_CHROME_MAJOR: u32 = 128;
/// Cookie that carries the authenticated Hourglass session.
const AUTH_COOKIE_NAME: &str = "hglogin";

/// Returns whether short CI timeouts are requested by the environment.
fn ci_short_timeout() -> bool {
    let ci = std::env::var("CI").ok();
    let github_actions = std::env::var("GITHUB_ACTIONS").ok();
    ci_short_timeout_from(ci.as_deref(), github_actions.as_deref())
}

/// Detects CI short-timeout mode from explicit environment values.
fn ci_short_timeout_from(ci: Option<&str>, github_actions: Option<&str>) -> bool {
    ci == Some("true") || github_actions == Some("true")
}

/// Returns whether the test-short timeout override is enabled.
fn test_short_timeout() -> bool {
    std::env::var("TEST_TIMEOUT_SHORT").as_deref() == Ok("1")
}

/// Returns the delay between page-state and cookie polls.
fn get_poll_interval() -> Duration {
    poll_interval_from(ci_short_timeout(), test_short_timeout())
}

/// Selects the polling interval from CI and test timeout flags.
const fn poll_interval_from(ci_short: bool, test_short: bool) -> Duration {
    if ci_short || test_short {
        Duration::from_millis(100)
    } else {
        Duration::from_secs(1)
    }
}

/// Returns the timeout for a single browser authentication attempt.
fn get_auth_attempt_timeout() -> Duration {
    auth_attempt_timeout_from(ci_short_timeout(), test_short_timeout())
}

/// Selects the attempt timeout from CI and test timeout flags.
const fn auth_attempt_timeout_from(ci_short: bool, test_short: bool) -> Duration {
    if ci_short {
        Duration::from_secs(1)
    } else if test_short {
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
/// Converts a positive POSIX timestamp in seconds to whole seconds.
const fn unix_timestamp(seconds: f64) -> i64 {
    seconds as i64
}

/// Returns the backoff delay before retrying a transient attempt.
fn get_retry_delay(attempt: usize) -> Duration {
    retry_delay_from(ci_short_timeout(), test_short_timeout(), attempt)
}

/// Selects the retry delay in seconds from CI and test timeout flags.
#[expect(
    clippy::as_conversions,
    reason = "attempt indices are small and supported targets have usize <= u64"
)]
const fn attempt_seconds(attempt: usize) -> u64 {
    attempt as u64
}

/// Selects the retry delay from CI, test timeout flags, and attempt number.
const fn retry_delay_from(ci_short: bool, test_short: bool, attempt: usize) -> Duration {
    if ci_short || test_short {
        Duration::from_millis(100)
    } else {
        Duration::from_secs(attempt_seconds(attempt))
    }
}

/// Locates Chrome/Chromium using `CHROME_BIN`, `CHROME_PATH` and common paths.
#[must_use]
pub fn find_chrome_path() -> Option<String> {
    let chrome_bin = std::env::var("CHROME_BIN").ok();
    let chrome_path = std::env::var("CHROME_PATH").ok();
    find_chrome_path_in(
        chrome_bin.as_deref(),
        chrome_path.as_deref(),
        &DEFAULT_CHROME_PATHS,
    )
}

/// Resolves a browser path from explicit environment values and candidates.
fn find_chrome_path_in(
    chrome_bin: Option<&str>,
    chrome_path: Option<&str>,
    candidates: &[&str],
) -> Option<String> {
    if let Some(path) = chrome_bin.filter(|path| !path.is_empty()) {
        return Some(path.to_string());
    }
    if let Some(path) = chrome_path.filter(|path| !path.is_empty()) {
        return Some(path.to_string());
    }
    candidates
        .iter()
        .find(|candidate| Path::new(candidate).exists())
        .map(|candidate| (*candidate).to_string())
}

/// Extracts the leading numeric major version from a browser version string.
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

/// Runs `--version` on a Chrome binary and validates its minimum major version.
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

/// Returns whether a process with `pid` appears to be running.
fn process_exists(pid: i32) -> bool {
    if pid < 0 {
        return false;
    }
    if pid == 0 {
        return true;
    }
    process_exists_with_proc(Path::new("/proc"), pid)
}

/// Checks process existence under `proc_root`, falling back to `kill -0`.
fn process_exists_with_proc(proc_root: &Path, pid: i32) -> bool {
    proc_process_exists(proc_root, pid).unwrap_or_else(|| kill_process_exists(pid))
}

/// Probes process existence using `kill -0`.
fn kill_process_exists(pid: i32) -> bool {
    status_success(Command::new("kill").arg("-0").arg(pid.to_string()).status())
}

/// Checks a PID under `proc_root`, returning `None` when no proc filesystem exists.
fn proc_process_exists(proc_root: &Path, pid: i32) -> Option<bool> {
    proc_root
        .is_dir()
        .then(|| proc_root.join(pid.to_string()).exists())
}

/// Returns whether a command status succeeded, treating spawn errors as failure.
fn status_success(status: std::io::Result<std::process::ExitStatus>) -> bool {
    status.is_ok_and(|status| status.success())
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

/// Removes Chrome singleton artifacts left behind by a dead process.
fn cleanup_stale_singleton_artifacts(profile_dir: &Path) -> Result<()> {
    let Some(pid) = singleton_lock_pid(profile_dir)? else {
        return Ok(());
    };
    if process_exists(pid) {
        return Ok(());
    }
    remove_singleton_artifacts(profile_dir)
}

/// Reads the owning PID from the `SingletonLock` symlink, if it is one.
fn singleton_lock_pid(profile_dir: &Path) -> Result<Option<i32>> {
    let lock_path = profile_dir.join("SingletonLock");
    match std::fs::read_link(&lock_path) {
        Ok(target) => Ok(target
            .to_string_lossy()
            .split('-')
            .next_back()
            .and_then(|part| part.parse::<i32>().ok())),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidInput
            ) =>
        {
            Ok(None)
        }
        Err(err) => Err(Error::Message(format!(
            "failed to inspect chrome singleton lock: {err}"
        ))),
    }
}

/// Deletes stale Chrome singleton lock, cookie, and socket files.
fn remove_singleton_artifacts(profile_dir: &Path) -> Result<()> {
    for name in ["SingletonLock", "SingletonCookie", "SingletonSocket"] {
        let path = profile_dir.join(name);
        if let Err(err) = std::fs::remove_file(&path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(Error::Message(format!(
                "failed to remove stale chrome singleton artifact {name}: {err}"
            )));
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
        let matched = if name == AUTH_COOKIE_NAME {
            hg_login.clone_from(&value);
            true
        } else if name == XSRF_HEADER {
            xsrf.clone_from(&value);
            true
        } else {
            false
        };
        if matched && let Some(expiry) = cdp_cookie_expiry(cookie) {
            earliest = Some(match earliest {
                Some(previous) if previous <= expiry => previous,
                _ => expiry,
            });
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

/// Parses the expiry of a CDP cookie object, ignoring session cookies.
fn cdp_cookie_expiry(cookie: &Value) -> Option<DateTime<Utc>> {
    let session = cookie
        .get("session")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let expires = cookie
        .get("expires")
        .and_then(Value::as_f64)
        .unwrap_or(-1.0);
    if session || expires <= 0.0 {
        return None;
    }
    DateTime::from_timestamp(unix_timestamp(expires), 0)
}

/// Returns whether CDP cookies include non-empty session and XSRF cookies.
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

/// Classifies browser automation errors that are worth retrying.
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
    /// Normalized Hourglass web origin to open in Chrome.
    base_url: String,
    /// Whether Chrome runs without a visible window.
    headless: bool,
    /// Optional persistent profile directory; empty means a temporary profile.
    profile_dir: String,
    /// Canned flow result used by unit tests to avoid launching Chrome.
    #[cfg(test)]
    test_flow: Option<std::result::Result<Tokens, String>>,
}

impl BrowserAuth {
    /// Creates a headless browser authenticator for the given base URL.
    #[must_use]
    pub fn new(base_url: &str) -> Self {
        Self {
            base_url: normalize_web_authn_base_url(base_url),
            headless: true,
            profile_dir: String::new(),
            #[cfg(test)]
            test_flow: None,
        }
    }

    /// Sets a canned browser flow outcome for unit tests.
    #[cfg(test)]
    pub(crate) fn with_test_flow(mut self, result: std::result::Result<Tokens, String>) -> Self {
        self.test_flow = Some(result);
        self
    }

    /// Sets whether Chrome should run headlessly.
    #[must_use]
    pub const fn with_headless(mut self, headless: bool) -> Self {
        self.headless = headless;
        self
    }

    /// Uses a persistent Chrome profile directory instead of a temporary one.
    #[must_use]
    pub fn with_profile_dir(mut self, profile_dir: &str) -> Self {
        self.profile_dir = profile_dir.to_string();
        self
    }

    /// Opens the login page, triggers WebAuthn when needed, and returns tokens.
    pub async fn authenticate(&self) -> Result<Tokens> {
        tracing::info!("starting browser authentication");
        self.run_browser_flow_with_retries(true, "browser authentication")
            .await
    }

    /// Reads existing authentication cookies from the persistent browser profile.
    pub async fn extract_tokens_from_profile(&self) -> Result<Tokens> {
        tracing::info!("extracting authentication tokens from persisted browser profile");
        self.run_browser_flow_with_retries(false, "browser profile token extraction")
            .await
    }

    /// Retries transient browser failures up to [`MAX_AUTH_ATTEMPTS`] times.
    async fn run_browser_flow_with_retries(
        &self,
        allow_auth_trigger: bool,
        operation: &str,
    ) -> Result<Tokens> {
        let tokens = retry_browser_flow(
            operation,
            || self.run_browser_flow(allow_auth_trigger),
            get_retry_delay,
        )
        .await?;
        Ok(self.finish_browser_success(tokens, operation))
    }

    /// Binds extracted tokens to this origin and logs a successful attempt.
    fn finish_browser_success(&self, mut tokens: Tokens, operation: &str) -> Tokens {
        tokens.origin = Some(self.base_url.clone());
        tracing::info!(operation, "browser authentication succeeded");
        tokens
    }

    /// Runs one browser flow bounded by the configured attempt timeout.
    async fn run_browser_flow(&self, allow_auth_trigger: bool) -> Result<Tokens> {
        #[cfg(test)]
        if let Some(flow) = &self.test_flow {
            return flow.clone().map_err(Error::Message);
        }
        let limit = get_auth_attempt_timeout();
        timeout_browser_flow(limit, self.run_browser_flow_inner(allow_auth_trigger)).await
    }

    /// Launches Chrome, connects over CDP, and polls until auth cookies exist.
    async fn run_browser_flow_inner(&self, allow_auth_trigger: bool) -> Result<Tokens> {
        self.run_browser_flow_with_env(allow_auth_trigger, &RealBrowserEnvironment)
            .await
    }

    /// Runs the browser flow through an injectable environment implementation.
    async fn run_browser_flow_with_env<E>(
        &self,
        allow_auth_trigger: bool,
        env: &E,
    ) -> Result<Tokens>
    where
        E: BrowserEnvironment + Sync,
    {
        let chrome_path = env.find_chrome_path().ok_or_else(|| {
            Error::Message(
                "chrome/chromium not found: set CHROME_BIN environment variable or install Chrome"
                    .into(),
            )
        })?;
        let version = env.validate_chrome(&chrome_path)?;
        tracing::info!(path = %chrome_path, version = %version, "using chrome binary");
        if !self.profile_dir.is_empty() {
            env.prepare_profile(Path::new(&self.profile_dir))?;
        }

        let port = env.reserve_port()?;
        let temporary_profile = if self.profile_dir.is_empty() {
            Some(env.create_temp_profile()?)
        } else {
            None
        };
        let profile_dir = temporary_profile.as_ref().map_or_else(
            || PathBuf::from(&self.profile_dir),
            |dir| dir.path().to_path_buf(),
        );
        let login_url = format!("{}{AUTH_PATH}", self.base_url.trim_end_matches('/'));
        let child =
            env.launch_chrome(&chrome_path, port, &profile_dir, self.headless, &login_url)?;
        let _guard = BrowserProcessGuard(child);
        let mut cdp = env.connect_cdp(port).await?;
        cdp.initialize(&login_url).await?;
        wait_for_auth_cookies(&mut cdp, allow_auth_trigger, env.poll_interval()).await
    }
}

/// Retries a browser operation when it fails with a transient automation error.
async fn retry_browser_flow<F, Fut, D>(operation: &str, mut run: F, delay: D) -> Result<Tokens>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Tokens>>,
    D: Fn(usize) -> Duration,
{
    let mut attempt = 1;
    loop {
        log_browser_attempt(attempt, operation);
        match run().await {
            Ok(tokens) => return Ok(tokens),
            Err(err) => {
                let message = err.to_string();
                if attempt == MAX_AUTH_ATTEMPTS || !is_transient_auth_error(&message) {
                    log_browser_failure(operation, &message);
                    return Err(Error::Message(format!(
                        "{operation} failed after {MAX_AUTH_ATTEMPTS} attempts: {message}"
                    )));
                }
                log_browser_retry(attempt, operation, &message);
                tokio::time::sleep(delay(attempt)).await;
                attempt += 1;
            }
        }
    }
}

/// Bounds a browser flow with a timeout and maps elapsed time to an error.
async fn timeout_browser_flow<F>(limit: Duration, future: F) -> Result<Tokens>
where
    F: Future<Output = Result<Tokens>>,
{
    tokio::time::timeout(limit, future)
        .await
        .map_err(|_err| Error::Message("authentication timeout reached".into()))?
}

/// Environment operations required by the browser flow.
trait BrowserEnvironment {
    /// CDP client type used by this environment.
    type Cdp: CdpSession;

    /// Locates a usable Chrome/Chromium executable.
    fn find_chrome_path(&self) -> Option<String>;
    /// Validates the browser binary version.
    fn validate_chrome(&self, path: &str) -> Result<String>;
    /// Prepares a persistent profile directory.
    fn prepare_profile(&self, profile_dir: &Path) -> Result<()>;
    /// Reserves a loopback port for remote debugging.
    fn reserve_port(&self) -> Result<u16>;
    /// Creates a temporary profile directory.
    fn create_temp_profile(&self) -> std::io::Result<tempfile::TempDir>;
    /// Launches Chrome with CDP enabled.
    fn launch_chrome(
        &self,
        chrome_path: &str,
        port: u16,
        profile_dir: &Path,
        headless: bool,
        login_url: &str,
    ) -> Result<Child>;
    /// Connects to Chrome's CDP page target.
    fn connect_cdp(&self, port: u16) -> impl Future<Output = Result<Self::Cdp>> + Send;
    /// Returns the delay between cookie/state polls.
    fn poll_interval(&self) -> Duration;
}

/// Real browser environment backed by the local Chrome process and CDP.
struct RealBrowserEnvironment;

impl BrowserEnvironment for RealBrowserEnvironment {
    type Cdp = CdpClient;

    /// Locates Chrome on the current host.
    fn find_chrome_path(&self) -> Option<String> {
        find_chrome_path()
    }

    /// Validates the browser binary version.
    fn validate_chrome(&self, path: &str) -> Result<String> {
        validate_chrome_version(path)
    }

    /// Prepares the persistent profile directory.
    fn prepare_profile(&self, profile_dir: &Path) -> Result<()> {
        prepare_chrome_profile(profile_dir)
    }

    /// Reserves an ephemeral loopback port.
    fn reserve_port(&self) -> Result<u16> {
        free_loopback_port()
    }

    /// Creates a temporary profile directory.
    fn create_temp_profile(&self) -> std::io::Result<tempfile::TempDir> {
        tempfile::tempdir()
    }

    /// Launches Chrome with CDP enabled.
    fn launch_chrome(
        &self,
        chrome_path: &str,
        port: u16,
        profile_dir: &Path,
        headless: bool,
        login_url: &str,
    ) -> Result<Child> {
        spawn_chrome(chrome_path, port, profile_dir, headless, login_url)
    }

    /// Connects to the page target over a WebSocket.
    async fn connect_cdp(&self, port: u16) -> Result<CdpClient> {
        connect_cdp(port).await
    }

    /// Returns the polling interval for the current environment.
    fn poll_interval(&self) -> Duration {
        get_poll_interval()
    }
}

/// Logs the start of a browser authentication attempt.
fn log_browser_attempt(attempt: usize, operation: &str) {
    tracing::debug!(attempt, operation, "browser authentication attempt");
}

/// Logs that a transient browser error will be retried.
fn log_browser_retry(attempt: usize, operation: &str, error: &str) {
    tracing::info!(attempt, operation, error = %error, "retrying after transient error");
}

/// Logs the final browser authentication error.
fn log_browser_failure(operation: &str, error: &str) {
    tracing::error!(operation, error = %error, "browser authentication failed");
}

/// Launches Chrome with CDP enabled on a loopback debugging port.
fn spawn_chrome(
    chrome_path: &str,
    port: u16,
    profile_dir: &Path,
    headless: bool,
    login_url: &str,
) -> Result<Child> {
    let mut command = Command::new(chrome_path);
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
    if headless {
        command.arg("--headless=new");
    }
    command
        .arg(login_url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    command
        .spawn()
        .map_err(|err| Error::Message(format!("failed to launch chrome: {err}")))
}

/// Connects to the Chrome page target's CDP WebSocket.
async fn connect_cdp(port: u16) -> Result<CdpClient> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .map_err(Error::from);
    connect_cdp_with_client(client, port).await
}

/// Connects to CDP using a fallibly constructed no-proxy HTTP client.
async fn connect_cdp_with_client(
    client: std::result::Result<reqwest::Client, Error>,
    port: u16,
) -> Result<CdpClient> {
    let http = finish_http_client(client)?;
    let ws_url = wait_for_page_target(&http, port).await;
    connect_websocket(&ws_url).await
}

/// Opens a CDP WebSocket connection to `ws_url`.
async fn connect_websocket(ws_url: &str) -> Result<CdpClient> {
    let (stream, _) = tokio_tungstenite::connect_async(ws_url)
        .await
        .map_err(|err| Error::Message(format!("failed to connect to chrome: {err}")))?;
    Ok(CdpClient { stream, next_id: 0 })
}

/// Polls Chrome for auth cookies, optionally triggering the login button once.
async fn wait_for_auth_cookies(
    cdp: &mut impl CdpSession,
    allow_auth_trigger: bool,
    poll_interval: Duration,
) -> Result<Tokens> {
    let mut clicked_auth_button = false;
    loop {
        let state = inspect_page_state(cdp).await?;
        let has_auth_button = state
            .get("hasAuthButton")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let has_webauthn_prompt = state
            .get("hasWebAuthnPrompt")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let auth = has_auth_button;
        let prompt = has_webauthn_prompt;
        tracing::debug!(auth, prompt, "auth state");
        if allow_auth_trigger && !clicked_auth_button && has_auth_button {
            clicked_auth_button = trigger_webauthn_prompt(cdp).await?;
        }
        let cookies = read_cookies(cdp).await?;
        if has_auth_cookies(&cookies) {
            return extract_tokens(&cookies);
        }
        tokio::time::sleep(poll_interval).await;
    }
}

/// Kills and reaps Chrome when the browser flow ends.
struct BrowserProcessGuard(Child);

impl Drop for BrowserProcessGuard {
    /// Terminates Chrome and waits for it to exit, ignoring failures.
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Reserves an ephemeral TCP port on IPv4 loopback for Chrome CDP.
fn free_loopback_port() -> Result<u16> {
    loopback_port_from(
        std::net::TcpListener::bind(("127.0.0.1", 0)),
        &std::net::TcpListener::local_addr,
    )
}

/// Extracts a port from bind and address-resolution results.
fn loopback_port_from(
    bind: std::io::Result<std::net::TcpListener>,
    local_addr: &dyn Fn(&std::net::TcpListener) -> std::io::Result<std::net::SocketAddr>,
) -> Result<u16> {
    let listener = bind?;
    let port = local_addr(&listener)?.port();
    drop(listener);
    Ok(port)
}

/// Polls Chrome's debugging endpoint until a page target WebSocket URL appears.
async fn wait_for_page_target(http: &reqwest::Client, port: u16) -> String {
    wait_for_page_target_with_interval(http, port, Duration::from_millis(100)).await
}

/// Polls Chrome's debugging endpoint with a configurable delay between attempts.
async fn wait_for_page_target_with_interval(
    http: &reqwest::Client,
    port: u16,
    interval: Duration,
) -> String {
    let url = format!("http://127.0.0.1:{port}/json/list");
    loop {
        if let Ok(response) = http.get(&url).send().await
            && let Ok(targets) = response.json::<Vec<Value>>().await
        {
            for target in targets {
                if target.get("type").and_then(Value::as_str) == Some("page")
                    && let Some(ws) = target.get("webSocketDebuggerUrl").and_then(Value::as_str)
                {
                    return ws.to_string();
                }
            }
        }
        tokio::time::sleep(interval).await;
    }
}

/// Minimal Chrome `DevTools` Protocol client over a `WebSocket` stream.
struct CdpClient {
    /// Active WebSocket connection to the page target.
    stream: WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
    /// Incrementing `JSON-RPC` message identifier.
    next_id: i64,
}

/// CDP operations required by the browser flow.
trait CdpSession {
    /// Enables domains, navigates to `login_url`, and waits for the DOM.
    async fn initialize(&mut self, login_url: &str) -> Result<()>;
    /// Sends a CDP command and awaits its matching response.
    async fn call(&mut self, method: &str, params: Value) -> Result<Value>;
    /// Evaluates a JavaScript expression in the page and returns its value.
    async fn evaluate(&mut self, expression: &str) -> Result<Value>;
}

/// WebSocket message transport used by [`CdpClient`].
trait CdpIo {
    /// Sends one text frame, returning a transport error string on failure.
    async fn send_text(&mut self, text: String) -> std::result::Result<(), String>;
    /// Receives the next message, or `None` when the stream has ended.
    async fn next_message(&mut self) -> Option<std::result::Result<Message, String>>;
}

impl CdpIo for WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>> {
    /// Sends a CDP request as a text frame.
    async fn send_text(&mut self, text: String) -> std::result::Result<(), String> {
        self.send(Text(text.into()))
            .await
            .map_err(|err| err.to_string())
    }

    /// Reads the next WebSocket frame.
    async fn next_message(&mut self) -> Option<std::result::Result<Message, String>> {
        self.next()
            .await
            .map(|result| result.map_err(|err| err.to_string()))
    }
}

impl CdpSession for CdpClient {
    /// Enables CDP domains, navigates to `login_url`, and waits for the DOM.
    async fn initialize(&mut self, login_url: &str) -> Result<()> {
        self.call("Network.enable", json!({})).await?;
        self.call("Page.enable", json!({})).await?;
        self.call("Runtime.enable", json!({})).await?;
        self.call("Page.navigate", json!({"url": login_url}))
            .await
            .map_err(|err| Error::Message(format!("failed to navigate to login page: {err}")))?;
        wait_for_body(self).await?;
        tracing::debug!("navigated to login page successfully");
        Ok(())
    }

    /// Sends a CDP command and awaits its matching response.
    async fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        cdp_call(&mut self.stream, &mut self.next_id, method, params).await
    }

    /// Evaluates a JavaScript expression in the page and returns its value.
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

/// Sends a CDP command and processes frames until the matching response arrives.
async fn cdp_call<S>(
    stream: &mut S,
    next_id: &mut i64,
    method: &str,
    params: Value,
) -> Result<Value>
where
    S: CdpIo,
{
    *next_id += 1;
    let id = *next_id;
    let request = json!({"id": id, "method": method, "params": params});
    stream
        .send_text(request.to_string())
        .await
        .map_err(|err| Error::Message(format!("cdp send: {err}")))?;
    loop {
        let frame = stream
            .next_message()
            .await
            .ok_or_else(|| Error::Message("cdp connection closed".into()))?;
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

/// Waits until the page reports `complete` with a non-null body.
async fn wait_for_body(cdp: &mut impl CdpSession) -> Result<()> {
    wait_for_body_with_interval(cdp, Duration::from_millis(100)).await
}

/// Waits for a complete page body with a configurable polling delay.
async fn wait_for_body_with_interval(cdp: &mut impl CdpSession, interval: Duration) -> Result<()> {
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
        tokio::time::sleep(interval).await;
    }
}

/// Inspects the login page for auth buttons, WebAuthn prompts, and URL.
async fn inspect_page_state(cdp: &mut impl CdpSession) -> Result<Value> {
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

/// Clicks the first recognizable login button and reports whether one was clicked.
async fn trigger_webauthn_prompt(cdp: &mut impl CdpSession) -> Result<bool> {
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

/// Reads all cookies visible to Chrome through CDP.
async fn read_cookies(cdp: &mut impl CdpSession) -> Result<Vec<Value>> {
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
    launch_chrome_with_path(find_chrome_path(), profile_dir, login_url)
}

/// Launches manual login Chrome when a browser path is available.
fn launch_chrome_with_path(
    chrome_path: Option<String>,
    profile_dir: &str,
    login_url: &str,
) -> Result<()> {
    let chrome_path = chrome_path.ok_or_else(|| {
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
    let mut reader = std::io::stdin().lock();
    let mut writer = std::io::stdout().lock();
    confirm_browser_login(&mut reader, &mut writer)
}

/// Writes the manual-login prompt and waits for one line of operator input.
fn confirm_browser_login(reader: &mut dyn BufRead, writer: &mut dyn Write) -> Result<()> {
    writeln!(writer, "🔐 Chrome opened with the persistent profile.")?;
    writeln!(
        writer,
        "👉 Sign in manually to Google/Hourglass, confirm the app loaded, and close the Chrome window."
    )?;
    write!(
        writer,
        "⏎ Then press Enter to extract tokens from the saved profile... "
    )?;
    writer.flush()?;
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .map_err(|err| Error::Message(format!("failed to read confirmation input: {err}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::assertions_on_result_states,
        clippy::create_dir,
        reason = "unit tests assert rejection outcomes and build temporary fixtures"
    )]

    use super::*;

    use std::collections::VecDeque;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration as StdDuration;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    /// Installs the shared enabling tracing subscriber once.
    fn init_tracing() {
        crate::auth::token_manager::test_support::init();
    }

    /// Shared mock CDP queues and captured login URLs.
    #[derive(Default)]
    struct MockCdpState {
        /// Queued initialize results.
        initialize: VecDeque<std::result::Result<(), String>>,
        /// Queued `call` results.
        calls: VecDeque<std::result::Result<Value, String>>,
        /// Queued `evaluate` results.
        evaluates: VecDeque<std::result::Result<Value, String>>,
        /// Login URLs passed to initialize.
        login_urls: Vec<String>,
    }

    /// Scriptable in-memory CDP session.
    #[derive(Clone, Default)]
    struct MockCdp {
        /// Shared state so cloned mocks observe queued responses.
        state: Arc<Mutex<MockCdpState>>,
    }

    impl MockCdp {
        /// Queues an initialize result.
        fn push_initialize(&self, result: std::result::Result<(), String>) {
            self.state
                .lock()
                .expect("lock")
                .initialize
                .push_back(result);
        }

        /// Queues a call result.
        fn push_call(&self, result: std::result::Result<Value, String>) {
            self.state.lock().expect("lock").calls.push_back(result);
        }

        /// Queues an evaluate result.
        fn push_evaluate(&self, result: std::result::Result<Value, String>) {
            self.state.lock().expect("lock").evaluates.push_back(result);
        }

        /// Returns login URLs captured by initialize.
        fn login_urls(&self) -> Vec<String> {
            self.state.lock().expect("lock").login_urls.clone()
        }
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "mock mirrors the async CDP trait interface"
    )]
    impl CdpSession for MockCdp {
        /// Records the login URL and returns the queued initialize result.
        async fn initialize(&mut self, login_url: &str) -> Result<()> {
            let mut state = self.state.lock().expect("lock");
            state.login_urls.push(login_url.to_string());
            state
                .initialize
                .pop_front()
                .unwrap_or(Ok(()))
                .map_err(Error::Message)
        }

        /// Returns the next queued call result.
        async fn call(&mut self, _method: &str, _params: Value) -> Result<Value> {
            self.state
                .lock()
                .expect("lock")
                .calls
                .pop_front()
                .unwrap_or(Ok(Value::Null))
                .map_err(Error::Message)
        }

        /// Returns the next queued evaluation result.
        async fn evaluate(&mut self, _expression: &str) -> Result<Value> {
            self.state
                .lock()
                .expect("lock")
                .evaluates
                .pop_front()
                .unwrap_or(Ok(Value::Null))
                .map_err(Error::Message)
        }
    }

    /// Scriptable browser environment for flow tests.
    #[expect(
        clippy::struct_excessive_bools,
        reason = "test fixture toggles independent failure modes"
    )]
    struct MockEnv {
        /// Chrome path returned by discovery.
        chrome_path: Option<String>,
        /// Whether version validation fails.
        validate_error: bool,
        /// Whether profile preparation fails.
        prepare_error: bool,
        /// Whether port reservation fails.
        reserve_error: bool,
        /// Whether temporary profile creation fails.
        temp_error: bool,
        /// Whether Chrome launch fails.
        launch_error: bool,
        /// Whether CDP connection fails.
        connect_error: bool,
        /// Poll interval passed to the cookie loop.
        poll: Duration,
        /// CDP session returned on connect.
        cdp: MockCdp,
    }

    impl MockEnv {
        /// Creates an environment that succeeds with the given CDP mock.
        fn new(cdp: MockCdp) -> Self {
            Self {
                chrome_path: Some("fake-chrome".into()),
                validate_error: false,
                prepare_error: false,
                reserve_error: false,
                temp_error: false,
                launch_error: false,
                connect_error: false,
                poll: Duration::ZERO,
                cdp,
            }
        }
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "mock mirrors the async browser environment interface"
    )]
    impl BrowserEnvironment for MockEnv {
        type Cdp = MockCdp;

        /// Returns the configured Chrome path.
        fn find_chrome_path(&self) -> Option<String> {
            self.chrome_path.clone()
        }

        /// Validates or fails the configured browser version.
        fn validate_chrome(&self, path: &str) -> Result<String> {
            if self.validate_error {
                return Err(Error::Message(format!("invalid browser {path}")));
            }
            Ok("131.0.0.0".into())
        }

        /// Prepares or fails the profile directory.
        fn prepare_profile(&self, _profile_dir: &Path) -> Result<()> {
            if self.prepare_error {
                return Err(Error::Message("prepare failed".into()));
            }
            Ok(())
        }

        /// Reserves a fixed loopback port or fails.
        fn reserve_port(&self) -> Result<u16> {
            if self.reserve_error {
                return Err(Error::Message("reserve failed".into()));
            }
            Ok(9222)
        }

        /// Creates a temporary profile directory or fails.
        fn create_temp_profile(&self) -> std::io::Result<tempfile::TempDir> {
            if self.temp_error {
                return Err(std::io::Error::other("temp failed"));
            }
            tempfile::tempdir()
        }

        /// Launches a short-lived dummy child or fails.
        #[expect(
            clippy::unwrap_in_result,
            reason = "test fixture only spawns a local sleep process"
        )]
        fn launch_chrome(
            &self,
            _chrome_path: &str,
            _port: u16,
            _profile_dir: &Path,
            _headless: bool,
            _login_url: &str,
        ) -> Result<Child> {
            if self.launch_error {
                return Err(Error::Message("launch failed".into()));
            }
            Ok(Command::new("sleep").arg("5").spawn().expect("spawn sleep"))
        }

        /// Returns the cloned mock CDP client or fails.
        async fn connect_cdp(&self, _port: u16) -> Result<MockCdp> {
            if self.connect_error {
                return Err(Error::Message("connect failed".into()));
            }
            Ok(self.cdp.clone())
        }

        /// Returns the configured poll interval.
        fn poll_interval(&self) -> Duration {
            self.poll
        }
    }

    /// One server-side WebSocket script frame.
    enum SrvFrame {
        /// JSON frame whose `"ID"` id placeholder is replaced with the request id.
        Json(Value),
        /// WebSocket close frame.
        Close,
        /// Binary frame.
        Binary,
        /// Raw text frame.
        Text(String),
    }

    /// Serves HTTP `/json/list` bodies in order on one connection per body.
    async fn serve_list_bodies(bodies: Vec<String>) -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let handle = tokio::spawn(async move {
            for body in bodies {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let mut buffer = [0u8; 2048];
                let _ = socket.read(&mut buffer).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.shutdown().await;
            }
        });
        (port, handle)
    }

    /// Serves one WebSocket connection and drops it without a close frame.
    async fn serve_ws_drop() -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let _ws = tokio_tungstenite::accept_async(stream)
                .await
                .expect("accept ws");
        });
        (port, handle)
    }

    /// Serves one WebSocket connection executing per-request frame scripts.
    async fn serve_ws(script: Vec<Vec<SrvFrame>>) -> (u16, JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut ws = tokio_tungstenite::accept_async(stream)
                .await
                .expect("accept ws");
            for frames in script {
                let message = ws.next().await.expect("message").expect("ws");
                let text = message.to_text().expect("text request");
                let id = serde_json::from_str::<Value>(text).expect("json")["id"]
                    .as_i64()
                    .expect("id");
                for frame in frames {
                    match frame {
                        SrvFrame::Json(mut value) => {
                            value
                                .as_object_mut()
                                .expect("json object")
                                .insert("id".into(), Value::from(id));
                            let _ = ws.send(Message::Text(value.to_string().into())).await;
                        }
                        SrvFrame::Close => {
                            let _ = ws.send(Message::Close(None)).await;
                        }
                        SrvFrame::Binary => {
                            let _ = ws.send(Message::Binary(vec![1].into())).await;
                        }
                        SrvFrame::Text(text) => {
                            let _ = ws.send(Message::Text(text.into())).await;
                        }
                    }
                }
            }
        });
        (port, handle)
    }

    /// Connects a real `CdpClient` to a local WebSocket server.
    async fn test_cdp_client(port: u16) -> CdpClient {
        let url = format!("ws://127.0.0.1:{port}");
        let (stream, _) = tokio_tungstenite::connect_async(url)
            .await
            .expect("ws connect");
        CdpClient { stream, next_id: 0 }
    }

    /// Writes an executable shell script into `dir`.
    fn write_script(dir: &Path, name: &str, body: &str) -> String {
        let path = dir.join(name);
        std::fs::write(&path, body).expect("write script");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod script");
        std::thread::sleep(StdDuration::from_millis(10));
        path.to_string_lossy().to_string()
    }

    /// Fake CDP transport recording sent frames and replaying incoming ones.
    struct MockIo {
        /// Frames sent by the client.
        sent: Vec<String>,
        /// Incoming frames or transport errors.
        incoming: VecDeque<Option<std::result::Result<Message, String>>>,
        /// Simulated send error.
        send_error: Option<String>,
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "mock mirrors the async CDP transport interface"
    )]
    impl CdpIo for MockIo {
        /// Records or fails sends.
        async fn send_text(&mut self, text: String) -> std::result::Result<(), String> {
            if let Some(error) = self.send_error.clone() {
                return Err(error);
            }
            self.sent.push(text);
            Ok(())
        }

        /// Pops the next scripted incoming frame.
        async fn next_message(&mut self) -> Option<std::result::Result<Message, String>> {
            self.incoming.pop_front().flatten()
        }
    }

    /// Builds a JSON text frame helper.
    fn json_frame(value: &Value) -> Message {
        Message::Text(value.to_string().into())
    }

    #[test]
    fn parses_browser_major_version() {
        init_tracing();
        assert_eq!(
            chrome_major_version("Google Chrome 131.0.6778.86").expect("version"),
            131
        );
        chrome_major_version("no digits").unwrap_err();
    }

    #[test]
    fn extracts_tokens_and_earliest_expiry() {
        init_tracing();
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
        init_tracing();
        extract_tokens(&[json!({"name": "hglogin", "value": "x"})]).unwrap_err();
    }

    #[test]
    fn recognizes_transient_errors() {
        init_tracing();
        assert!(is_transient_auth_error("net::ERR_CONNECTION_RESET"));
        assert!(is_transient_auth_error("authentication timeout reached"));
        assert!(!is_transient_auth_error("permission denied"));
    }

    #[test]
    fn computes_timeouts_and_retry_delays() {
        init_tracing();
        assert!(ci_short_timeout_from(Some("true"), None));
        assert!(ci_short_timeout_from(None, Some("true")));
        assert!(!ci_short_timeout_from(Some("false"), None));
        assert!(!ci_short_timeout_from(None, None));
        assert_eq!(
            poll_interval_from(true, false),
            StdDuration::from_millis(100)
        );
        assert_eq!(
            poll_interval_from(false, true),
            StdDuration::from_millis(100)
        );
        assert_eq!(poll_interval_from(false, false), StdDuration::from_secs(1));
        assert_eq!(
            auth_attempt_timeout_from(true, false),
            StdDuration::from_secs(1)
        );
        assert_eq!(
            auth_attempt_timeout_from(false, true),
            StdDuration::from_secs(5)
        );
        assert_eq!(
            auth_attempt_timeout_from(false, false),
            StdDuration::from_secs(120)
        );
        assert_eq!(
            retry_delay_from(true, false, 1),
            StdDuration::from_millis(100)
        );
        assert_eq!(
            retry_delay_from(false, true, 2),
            StdDuration::from_millis(100)
        );
        assert_eq!(retry_delay_from(false, false, 3), StdDuration::from_secs(3));
        assert_eq!(attempt_seconds(7), 7);
        let _ = get_poll_interval();
        let _ = get_auth_attempt_timeout();
        let _ = get_retry_delay(2);
    }

    #[test]
    fn finds_chrome_binary_from_overrides_and_candidates() {
        init_tracing();
        assert_eq!(
            find_chrome_path_in(Some("/bin/chrome"), Some("/path/chrome"), &[]),
            Some("/bin/chrome".into())
        );
        assert_eq!(
            find_chrome_path_in(Some(""), Some("/path/chrome"), &[]),
            Some("/path/chrome".into())
        );
        assert_eq!(
            find_chrome_path_in(Some(""), Some(""), &["/no/such/chrome"]),
            None
        );
        let dir = tempfile::tempdir().expect("dir");
        let script = write_script(dir.path(), "chrome", "#!/bin/sh\nexit 0\n");
        let found = find_chrome_path_in(None, None, &[script.as_str()]);
        assert_eq!(found, Some(script));
        let _ = find_chrome_path();
    }

    #[test]
    fn validates_chrome_versions_from_scripts() {
        init_tracing();
        let dir = tempfile::tempdir().expect("dir");
        let valid = write_script(
            dir.path(),
            "chrome-good",
            "#!/bin/sh\nprintf 'Google Chrome 131.0.6778.86\\n'\n",
        );
        let version = validate_chrome_version(&valid).expect("valid version");
        assert!(version.contains("131"));
        let old = write_script(
            dir.path(),
            "chrome-old",
            "#!/bin/sh\nprintf 'Google Chrome 120.0.0.0\\n'\n",
        );
        assert!(validate_chrome_version(&old).is_err());
        let bad = write_script(
            dir.path(),
            "chrome-bad",
            "#!/bin/sh\nprintf 'no digits\\n'\n",
        );
        assert!(validate_chrome_version(&bad).is_err());
        assert!(validate_chrome_version("/no/such/browser").is_err());
        assert_eq!(chrome_major_version("131").expect("bare version"), 131);
        assert!(chrome_major_version("4294967296").is_err());
    }

    #[test]
    fn detects_processes_and_falls_back_to_kill() {
        init_tracing();
        let current_pid = i32::try_from(std::process::id()).expect("current pid");
        assert!(!process_exists(-1));
        assert!(process_exists(0));
        assert!(process_exists(current_pid));
        assert!(!process_exists(i32::MAX));
        assert_eq!(
            proc_process_exists(Path::new("/proc"), current_pid),
            Some(true)
        );
        assert_eq!(
            proc_process_exists(Path::new("/proc"), i32::MAX),
            Some(false)
        );
        let dir = tempfile::tempdir().expect("dir");
        let file = dir.path().join("not-proc");
        std::fs::write(&file, b"x").expect("file");
        assert_eq!(proc_process_exists(&file, 1), None);
        assert!(process_exists_with_proc(&file, 0));
        assert!(!process_exists_with_proc(&file, i32::MAX));
        assert!(kill_process_exists(0));
        assert!(!kill_process_exists(i32::MAX));
        assert!(status_success(Command::new("true").status()));
        assert!(!status_success(Command::new("false").status()));
        assert!(!status_success(Err(std::io::Error::other("spawn"))));
    }

    #[test]
    fn manages_stale_singleton_locks_and_profile_errors() {
        init_tracing();
        assert!(prepare_chrome_profile(Path::new("")).is_ok());
        let dir = tempfile::tempdir().expect("dir");
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("blocker");
        assert!(prepare_chrome_profile(&blocker).is_err());
        assert!(cleanup_stale_singleton_artifacts(&blocker).is_err());
        assert!(singleton_lock_pid(&blocker).is_err());
        let profile = dir.path().join("profile");
        std::fs::create_dir(&profile).expect("profile");
        assert!(singleton_lock_pid(&profile).expect("none").is_none());
        let regular = profile.join("SingletonLock");
        std::fs::write(&regular, b"not a link").expect("regular");
        assert!(singleton_lock_pid(&profile).expect("file").is_none());
        std::fs::remove_file(&regular).expect("remove");
        #[cfg(unix)]
        std::os::unix::fs::symlink("host-abc", &regular).expect("bad pid link");
        assert!(singleton_lock_pid(&profile).expect("bad pid").is_none());
        std::fs::remove_file(&regular).expect("remove");
        std::os::unix::fs::symlink("host-4000000", &regular).expect("dead lock");
        std::fs::create_dir(profile.join("SingletonCookie")).expect("dir cookie");
        let err = cleanup_stale_singleton_artifacts(&profile).expect_err("remove failure");
        assert!(err.to_string().contains("SingletonCookie"));
        std::fs::remove_dir(profile.join("SingletonCookie")).expect("remove dir");
        std::fs::write(profile.join("SingletonCookie"), b"x").expect("cookie file");
        std::os::unix::fs::symlink("host-4000000", &regular).expect("dead lock again");
        cleanup_stale_singleton_artifacts(&profile).expect("cleanup");
        assert!(!profile.join("SingletonLock").exists());
        let alive = std::process::id();
        std::os::unix::fs::symlink(format!("host-{alive}"), &regular).expect("live lock");
        cleanup_stale_singleton_artifacts(&profile).expect("live");
        assert!(std::fs::symlink_metadata(&regular).is_ok());
    }

    #[test]
    fn extracts_cookie_tokens_across_edge_cases() {
        init_tracing();
        let cookies = vec![
            json!({}),
            json!({"name": "other"}),
            json!({"name": "hglogin", "value": 5}),
            json!({"name": "hglogin", "value": "l", "session": true}),
            json!({"name": XSRF_HEADER, "value": "x", "expires": 0.0}),
            json!({"name": "hglogin", "value": "l2", "expires": 100.0}),
            json!({"name": XSRF_HEADER, "value": "x2", "expires": 200.0}),
        ];
        let tokens = extract_tokens(&cookies).expect("tokens");
        assert_eq!(tokens.hg_login, "l2");
        assert_eq!(tokens.xsrf_token, "x2");
        assert_eq!(tokens.expires_at.expect("expiry").timestamp(), 100);
        let session = extract_tokens(&[
            json!({"name": "hglogin", "value": "l", "session": true}),
            json!({"name": XSRF_HEADER, "value": "x", "session": true}),
        ])
        .expect("session tokens");
        assert!(session.expires_at.expect("default expiry").timestamp() > Utc::now().timestamp());
        assert!(extract_tokens(&[]).is_err());
        assert!(extract_tokens(&[json!({"name": "hglogin", "value": ""})]).is_err());
        assert!(cdp_cookie_expiry(&json!({"session": true, "expires": 10.0})).is_none());
        assert!(cdp_cookie_expiry(&json!({"session": false})).is_none());
        assert!(cdp_cookie_expiry(&json!({"session": false, "expires": 10.0})).is_some());
    }

    #[test]
    fn detects_auth_cookies_and_handles_missing_fields() {
        init_tracing();
        assert!(!has_auth_cookies(&[]));
        assert!(!has_auth_cookies(&[
            json!({}),
            json!({"name": "hglogin"}),
            json!({"name": "hglogin", "value": 5}),
            json!({"name": XSRF_HEADER, "value": ""}),
        ]));
        assert!(!has_auth_cookies(&[
            json!({"name": "hglogin", "value": "l"}),
            json!({"name": "hglogin", "value": ""}),
            json!({"name": XSRF_HEADER, "value": "x"}),
        ]));
        assert!(has_auth_cookies(&[
            json!({"name": "other", "value": "o"}),
            json!({"name": "hglogin", "value": ""}),
            json!({"name": "hglogin", "value": "l"}),
            json!({"name": XSRF_HEADER, "value": "x"}),
        ]));
        for signal in [
            "target closed",
            "navigation timeout",
            "connection reset",
            "deadline exceeded",
        ] {
            assert!(is_transient_auth_error(signal));
        }
        assert!(!is_transient_auth_error(""));
    }

    #[test]
    fn reserves_loopback_ports_and_classifies_errors() {
        init_tracing();
        assert!(free_loopback_port().expect("port") > 0);
        let bind_error = loopback_port_from(
            Err(std::io::Error::other("bind")),
            &std::net::TcpListener::local_addr,
        );
        assert!(bind_error.is_err());
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let addr_error = loopback_port_from(Ok(listener), &|_| Err(std::io::Error::other("addr")));
        assert!(addr_error.is_err());
    }

    #[test]
    fn spawns_chrome_and_guards_child_process() {
        init_tracing();
        let dir = tempfile::tempdir().expect("dir");
        let script = write_script(dir.path(), "chrome-sleep", "#!/bin/sh\nsleep 5\n");
        let profile = dir.path().join("profile");
        let child = spawn_chrome(&script, 9222, &profile, true, "http://login").expect("child");
        assert!(child.id() > 0);
        drop(BrowserProcessGuard(child));
        let child = spawn_chrome(&script, 9223, &profile, false, "http://login").expect("child2");
        drop(BrowserProcessGuard(child));
        let err = spawn_chrome("/no/such/browser", 1, &profile, true, "http://x")
            .expect_err("missing browser");
        assert!(err.to_string().contains("failed to launch chrome"));
    }

    /// Writer that fails after a fixed number of writes or on flush.
    struct FailingWriter {
        /// Number of writes allowed before returning an error.
        writes_left: usize,
        /// Whether the next flush fails.
        fail_flush: bool,
    }

    #[expect(
        clippy::missing_trait_methods,
        reason = "test writer implements only the methods under test"
    )]
    impl std::io::Write for FailingWriter {
        /// Succeeds until writes are exhausted, then errors.
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.writes_left == 0 {
                return Err(std::io::Error::other("write"));
            }
            self.writes_left -= 1;
            Ok(buf.len())
        }

        /// Fails once when configured.
        fn flush(&mut self) -> std::io::Result<()> {
            if self.fail_flush {
                self.fail_flush = false;
                return Err(std::io::Error::other("flush"));
            }
            Ok(())
        }
    }

    /// Reader that always fails with an I/O error.
    struct FailingReader;

    #[expect(
        clippy::missing_trait_methods,
        reason = "test reader implements only the methods under test"
    )]
    impl std::io::Read for FailingReader {
        /// Returns an error for every read.
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("read"))
        }
    }

    #[expect(
        clippy::missing_trait_methods,
        reason = "test reader implements only the methods under test"
    )]
    impl std::io::BufRead for FailingReader {
        /// Returns an error when filling the buffer.
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            Err(std::io::Error::other("fill"))
        }

        /// Ignores consume calls.
        fn consume(&mut self, _amount: usize) {}
    }

    #[tokio::test]
    async fn inspect_and_trigger_page_scripts_process_mock_cdp() {
        init_tracing();
        let mut cdp = MockCdp::default();
        cdp.push_evaluate(Ok(json!({"hasAuthButton": true})));
        let state = inspect_page_state(&mut cdp).await.expect("state");
        assert_eq!(state["hasAuthButton"], true);
        cdp.push_evaluate(Err("eval failed".into()));
        assert!(inspect_page_state(&mut cdp).await.is_err());

        cdp.push_evaluate(Ok(Value::Bool(true)));
        assert!(trigger_webauthn_prompt(&mut cdp).await.expect("true"));
        cdp.push_evaluate(Ok(Value::Bool(false)));
        assert!(!trigger_webauthn_prompt(&mut cdp).await.expect("false"));
        cdp.push_evaluate(Ok(Value::Null));
        assert!(!trigger_webauthn_prompt(&mut cdp).await.expect("null"));
        cdp.push_evaluate(Err("trigger failed".into()));
        assert!(trigger_webauthn_prompt(&mut cdp).await.is_err());

        cdp.push_call(Ok(json!({"cookies": [{"name": "a"}]})));
        assert_eq!(read_cookies(&mut cdp).await.expect("cookies").len(), 1);
        cdp.push_call(Ok(json!({})));
        assert_eq!(read_cookies(&mut cdp).await.expect("empty").len(), 0);
        cdp.push_call(Ok(json!({"cookies": "not-an-array"})));
        assert_eq!(read_cookies(&mut cdp).await.expect("non-array").len(), 0);
        cdp.push_call(Err("call failed".into()));
        let err = read_cookies(&mut cdp).await.expect_err("cookie failure");
        assert!(err.to_string().contains("failed to read browser cookies"));
    }

    #[tokio::test]
    async fn waits_for_body_and_auth_cookies_through_mocks() {
        init_tracing();
        let mut cdp = MockCdp::default();
        cdp.push_evaluate(Ok(Value::Bool(false)));
        cdp.push_evaluate(Ok(Value::Bool(true)));
        wait_for_body_with_interval(&mut cdp, Duration::from_millis(1))
            .await
            .expect("body ready");
        cdp.push_evaluate(Err("evaluate failed".into()));
        assert!(
            wait_for_body_with_interval(&mut cdp, Duration::from_millis(1))
                .await
                .is_err()
        );
        cdp.push_evaluate(Ok(Value::Bool(true)));
        wait_for_body(&mut cdp).await.expect("leaf body");

        let mut cdp = MockCdp::default();
        cdp.push_evaluate(Ok(json!({})));
        cdp.push_call(Ok(json!({"cookies": []})));
        cdp.push_evaluate(Ok(json!({
            "hasAuthButton": true,
            "hasWebAuthnPrompt": true
        })));
        cdp.push_evaluate(Ok(Value::Bool(false)));
        cdp.push_call(Ok(json!({"cookies": []})));
        cdp.push_evaluate(Ok(json!({"hasAuthButton": true})));
        cdp.push_evaluate(Ok(Value::Bool(true)));
        cdp.push_call(Ok(json!({"cookies": [
            {"name": "hglogin", "value": "login"},
            {"name": XSRF_HEADER, "value": "xsrf"}
        ]})));
        let tokens = wait_for_auth_cookies(&mut cdp, true, Duration::ZERO)
            .await
            .expect("tokens");
        assert_eq!(tokens.hg_login, "login");
        assert_eq!(tokens.xsrf_token, "xsrf");

        let mut cdp = MockCdp::default();
        cdp.push_evaluate(Ok(json!({"hasAuthButton": true})));
        cdp.push_call(Ok(json!({"cookies": [
            {"name": "hglogin", "value": "login"},
            {"name": XSRF_HEADER, "value": "xsrf"}
        ]})));
        let skipped = wait_for_auth_cookies(&mut cdp, false, Duration::ZERO)
            .await
            .expect("skip trigger");
        assert_eq!(skipped.hg_login, "login");
    }

    #[tokio::test]
    async fn run_browser_flow_with_env_covers_success_paths() {
        init_tracing();
        let auth = BrowserAuth::new("https://app.example");
        let cdp = MockCdp::default();
        cdp.push_evaluate(Ok(json!({"hasAuthButton": "no", "hasWebAuthnPrompt": 1})));
        cdp.push_call(Ok(json!({"cookies": []})));
        cdp.push_evaluate(Ok(json!({
            "hasAuthButton": true,
            "hasWebAuthnPrompt": true
        })));
        cdp.push_evaluate(Ok(Value::Bool(true)));
        cdp.push_call(Ok(json!({"cookies": []})));
        cdp.push_evaluate(Ok(json!({})));
        cdp.push_call(Ok(json!({"cookies": [
            {"name": "hglogin", "value": "login"},
            {"name": XSRF_HEADER, "value": "xsrf"}
        ]})));
        let env = MockEnv::new(cdp.clone());
        let tokens = auth
            .run_browser_flow_with_env(true, &env)
            .await
            .expect("flow");
        assert_eq!(tokens.hg_login, "login");
        assert_eq!(
            cdp.login_urls(),
            vec!["https://app.example/v2/page/app".to_string()]
        );

        let persistent = BrowserAuth::new("https://app.example").with_profile_dir("/profile");
        let cdp = MockCdp::default();
        cdp.push_evaluate(Ok(json!({"hasAuthButton": true})));
        cdp.push_call(Ok(json!({"cookies": [
            {"name": "hglogin", "value": "p-login"},
            {"name": XSRF_HEADER, "value": "p-xsrf"}
        ]})));
        let env = MockEnv::new(cdp);
        let tokens = persistent
            .run_browser_flow_with_env(false, &env)
            .await
            .expect("persistent flow");
        assert_eq!(tokens.hg_login, "p-login");
    }

    #[tokio::test]
    async fn run_browser_flow_reports_environment_errors_before_cdp() {
        init_tracing();
        let auth = BrowserAuth::new("https://app.example");
        let mut env = MockEnv::new(MockCdp::default());
        env.chrome_path = None;
        assert!(
            auth.run_browser_flow_with_env(false, &env)
                .await
                .expect_err("missing chrome")
                .to_string()
                .contains("chrome/chromium not found")
        );
        let mut env = MockEnv::new(MockCdp::default());
        env.validate_error = true;
        assert!(auth.run_browser_flow_with_env(false, &env).await.is_err());

        let profiled = BrowserAuth::new("https://app.example").with_profile_dir("/profile");
        let mut env = MockEnv::new(MockCdp::default());
        env.prepare_error = true;
        assert!(
            profiled
                .run_browser_flow_with_env(false, &env)
                .await
                .is_err()
        );

        let mut env = MockEnv::new(MockCdp::default());
        env.reserve_error = true;
        assert!(auth.run_browser_flow_with_env(false, &env).await.is_err());
        let mut env = MockEnv::new(MockCdp::default());
        env.temp_error = true;
        assert!(auth.run_browser_flow_with_env(false, &env).await.is_err());
        let mut env = MockEnv::new(MockCdp::default());
        env.launch_error = true;
        assert!(auth.run_browser_flow_with_env(false, &env).await.is_err());
        let mut env = MockEnv::new(MockCdp::default());
        env.connect_error = true;
        assert!(auth.run_browser_flow_with_env(false, &env).await.is_err());
    }

    #[tokio::test]
    async fn run_browser_flow_reports_cdp_errors() {
        init_tracing();
        let auth = BrowserAuth::new("https://app.example");
        let cdp = MockCdp::default();
        cdp.push_initialize(Err("init failed".into()));
        assert!(
            auth.run_browser_flow_with_env(false, &MockEnv::new(cdp))
                .await
                .is_err()
        );

        let cdp = MockCdp::default();
        cdp.push_evaluate(Err("inspect failed".into()));
        assert!(
            auth.run_browser_flow_with_env(false, &MockEnv::new(cdp))
                .await
                .is_err()
        );

        let cdp = MockCdp::default();
        cdp.push_evaluate(Ok(json!({"hasAuthButton": true})));
        cdp.push_evaluate(Err("trigger failed".into()));
        assert!(
            auth.run_browser_flow_with_env(true, &MockEnv::new(cdp))
                .await
                .is_err()
        );

        let cdp = MockCdp::default();
        cdp.push_evaluate(Ok(json!({})));
        cdp.push_call(Err("cookies failed".into()));
        assert!(
            auth.run_browser_flow_with_env(false, &MockEnv::new(cdp))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn retries_transient_browser_errors_and_reports_final_failure() {
        init_tracing();
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let tokens = retry_browser_flow(
            "retry test",
            move || {
                let count = counter.fetch_add(1, Ordering::SeqCst) + 1;
                async move {
                    if count == 1 {
                        return Err(Error::Message("net::ERR_CONNECTION_RESET".into()));
                    }
                    Ok(Tokens {
                        hg_login: "login".into(),
                        xsrf_token: "xsrf".into(),
                        expires_at: None,
                        origin: None,
                    })
                }
            },
            |_| Duration::ZERO,
        )
        .await
        .expect("retry succeeds");
        assert_eq!(tokens.hg_login, "login");
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let err = retry_browser_flow(
            "fatal test",
            move || {
                counter.fetch_add(1, Ordering::SeqCst);
                async { Err(Error::Message("permission denied".into())) }
            },
            |_| Duration::ZERO,
        )
        .await
        .expect_err("fatal");
        assert!(err.to_string().contains("failed after 3 attempts"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let err = retry_browser_flow(
            "exhausted test",
            move || {
                counter.fetch_add(1, Ordering::SeqCst);
                async { Err(Error::Message("deadline exceeded".into())) }
            },
            |_| Duration::ZERO,
        )
        .await
        .expect_err("exhausted");
        assert!(err.to_string().contains("failed after 3 attempts"));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn bounds_flows_with_timeout_and_finishes_success() {
        init_tracing();
        let auth = BrowserAuth::new("https://app.example/");
        let tokens = Tokens {
            hg_login: "a".into(),
            xsrf_token: "b".into(),
            expires_at: None,
            origin: None,
        };
        let ok = timeout_browser_flow(Duration::from_secs(1), async { Ok(tokens) })
            .await
            .expect("ok");
        let finished = auth.finish_browser_success(ok, "test");
        assert_eq!(finished.origin.as_deref(), Some("https://app.example"));
        let inner = timeout_browser_flow(Duration::from_secs(1), async {
            Err(Error::Message("inner".into()))
        })
        .await
        .expect_err("inner error");
        assert!(inner.to_string().contains("inner"));
        let pending = std::future::pending::<Result<Tokens>>();
        let elapsed = timeout_browser_flow(Duration::from_millis(1), pending)
            .await
            .expect_err("timeout");
        assert!(
            elapsed
                .to_string()
                .contains("authentication timeout reached")
        );
    }

    #[tokio::test]
    async fn authenticates_through_invalid_profile_error_paths() {
        init_tracing();
        let dir = tempfile::tempdir().expect("dir");
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("blocker");
        let auth = BrowserAuth::new("https://app.example")
            .with_profile_dir(blocker.to_string_lossy().as_ref())
            .with_headless(false);
        assert!(auth.authenticate().await.is_err());
        assert!(auth.extract_tokens_from_profile().await.is_err());
        let _ = auth.with_headless(true);
    }

    #[tokio::test]
    async fn cdp_call_handles_transport_and_protocol_failures() {
        init_tracing();
        let mut next_id = 0;
        let mut io = MockIo {
            sent: Vec::new(),
            incoming: VecDeque::new(),
            send_error: Some("send boom".into()),
        };
        let err = cdp_call(&mut io, &mut next_id, "M", json!({}))
            .await
            .expect_err("send error");
        assert!(err.to_string().contains("cdp send"));
        assert_eq!(next_id, 1);

        let mut io = MockIo {
            sent: Vec::new(),
            incoming: VecDeque::from([None]),
            send_error: None,
        };
        let err = cdp_call(&mut io, &mut next_id, "M", json!({}))
            .await
            .expect_err("closed");
        assert!(err.to_string().contains("cdp connection closed"));

        let mut io = MockIo {
            sent: Vec::new(),
            incoming: VecDeque::from([Some(Err("recv boom".into()))]),
            send_error: None,
        };
        let err = cdp_call(&mut io, &mut next_id, "M", json!({}))
            .await
            .expect_err("recv error");
        assert!(err.to_string().contains("cdp receive"));

        let mut io = MockIo {
            sent: Vec::new(),
            incoming: VecDeque::from([Some(Ok(Message::Text("{bad".into())))]),
            send_error: None,
        };
        let err = cdp_call(&mut io, &mut next_id, "M", json!({}))
            .await
            .expect_err("json error");
        assert!(err.to_string().contains("cdp json"));

        let mut io = MockIo {
            sent: Vec::new(),
            incoming: VecDeque::from([Some(Ok(Message::Close(None)))]),
            send_error: None,
        };
        let err = cdp_call(&mut io, &mut next_id, "M", json!({}))
            .await
            .expect_err("close frame");
        assert!(err.to_string().contains("cdp connection closed"));
    }

    #[tokio::test]
    async fn cdp_call_ignores_unrelated_frames_and_reads_results() {
        init_tracing();
        let mut next_id = 0;
        let mut io = MockIo {
            sent: Vec::new(),
            incoming: VecDeque::from([
                Some(Ok(json_frame(&json!({"id": 999, "result": 1})))),
                Some(Ok(json_frame(
                    &json!({"id": 1, "error": {"message": "boom"}}),
                ))),
            ]),
            send_error: None,
        };
        let err = cdp_call(&mut io, &mut next_id, "M", json!({}))
            .await
            .expect_err("error response");
        assert!(err.to_string().contains("cdp M failed"));

        next_id = 0;
        let mut io = MockIo {
            sent: Vec::new(),
            incoming: VecDeque::from([
                Some(Ok(Message::Binary(vec![1].into()))),
                Some(Ok(Message::Ping(Vec::new().into()))),
                Some(Ok(Message::Pong(Vec::new().into()))),
                Some(Ok(json_frame(&json!({"id": 1, "result": {"ok": true}})))),
            ]),
            send_error: None,
        };
        let value = cdp_call(&mut io, &mut next_id, "M", json!({}))
            .await
            .expect("result");
        assert_eq!(value["ok"], true);
        assert_eq!(next_id, 1);

        next_id = 0;
        let mut io = MockIo {
            sent: Vec::new(),
            incoming: VecDeque::from([Some(Ok(json_frame(&json!({"id": 1}))))]),
            send_error: None,
        };
        assert!(
            cdp_call(&mut io, &mut next_id, "M", json!({}))
                .await
                .expect("null result")
                .is_null()
        );
    }

    #[tokio::test]
    async fn real_cdp_client_handles_protocol_and_transport_frames() {
        init_tracing();
        let (port, handle) = serve_ws(vec![
            vec![
                SrvFrame::Text(json!({"id": 999, "result": {}}).to_string()),
                SrvFrame::Json(json!({"id": "ID", "result": {"ok": true}})),
            ],
            vec![SrvFrame::Json(
                json!({"id": "ID", "result": {"result": {"value": "hello"}}}),
            )],
            vec![SrvFrame::Json(
                json!({"id": "ID", "result": {"exceptionDetails": {"text": "bad"}}}),
            )],
            vec![SrvFrame::Json(json!({"id": "ID", "result": {}}))],
            vec![SrvFrame::Json(
                json!({"id": "ID", "error": {"message": "boom"}}),
            )],
            vec![
                SrvFrame::Binary,
                SrvFrame::Json(json!({"id": "ID", "result": {"afterBinary": true}})),
            ],
            vec![SrvFrame::Text("{bad".into())],
            vec![SrvFrame::Close],
        ])
        .await;
        let mut cdp = test_cdp_client(port).await;
        let value = cdp.call("Test", json!({})).await.expect("call");
        assert_eq!(value["ok"], true);
        let evaluated = cdp.evaluate("1").await.expect("evaluate");
        assert_eq!(evaluated, "hello");
        assert!(cdp.evaluate("2").await.is_err());
        assert!(cdp.evaluate("3").await.expect("null").is_null());
        assert!(cdp.evaluate("4").await.is_err());
        let after_binary = cdp.call("Test", json!({})).await.expect("binary frame");
        assert_eq!(after_binary["afterBinary"], true);
        assert!(cdp.call("Test", json!({})).await.is_err());
        assert!(cdp.call("Test", json!({})).await.is_err());
        handle.abort();
    }

    #[tokio::test]
    async fn real_cdp_client_initialize_succeeds_and_reports_errors() {
        init_tracing();
        let ok_null = || SrvFrame::Json(json!({"id": "ID", "result": Value::Null}));
        let ok_true = || {
            SrvFrame::Json(json!({
                "id": "ID",
                "result": {"result": {"value": true}}
            }))
        };
        let err_frame = || {
            SrvFrame::Json(json!({
                "id": "ID",
                "error": {"message": "boom"}
            }))
        };
        let (port, handle) = serve_ws(vec![
            vec![ok_null()],
            vec![ok_null()],
            vec![ok_null()],
            vec![ok_null()],
            vec![ok_true()],
        ])
        .await;
        let mut cdp = test_cdp_client(port).await;
        cdp.initialize("http://login").await.expect("initialize");
        drop(cdp);
        handle.abort();

        let scripts: Vec<Vec<Vec<SrvFrame>>> = vec![
            vec![vec![err_frame()]],
            vec![vec![ok_null()], vec![err_frame()]],
            vec![vec![ok_null()], vec![ok_null()], vec![err_frame()]],
            vec![
                vec![ok_null()],
                vec![ok_null()],
                vec![ok_null()],
                vec![err_frame()],
            ],
            vec![
                vec![ok_null()],
                vec![ok_null()],
                vec![ok_null()],
                vec![ok_null()],
                vec![err_frame()],
            ],
        ];
        for script in scripts {
            let (port, handle) = serve_ws(script).await;
            let mut cdp = test_cdp_client(port).await;
            assert!(cdp.initialize("http://login").await.is_err());
            drop(cdp);
            handle.abort();
        }
    }

    #[tokio::test]
    async fn real_cdp_client_covers_auth_helpers() {
        init_tracing();
        let state = |button: bool| {
            SrvFrame::Json(json!({
                "id": "ID",
                "result": {"result": {"value": {"hasAuthButton": button}}}
            }))
        };
        let evaluate = |value: Value| {
            SrvFrame::Json(json!({
                "id": "ID",
                "result": {"result": {"value": value}}
            }))
        };
        let cookies = |cookies: Vec<Value>| {
            SrvFrame::Json(json!({"id": "ID", "result": {"cookies": cookies}}))
        };
        let auth_cookies = vec![
            json!({"name": AUTH_COOKIE_NAME, "value": "login"}),
            json!({"name": XSRF_HEADER, "value": "xsrf"}),
        ];
        let (port, handle) = serve_ws(vec![
            vec![state(false)],
            vec![evaluate(Value::Bool(true))],
            vec![cookies(Vec::new())],
            vec![state(false)],
            vec![cookies(Vec::new())],
            vec![state(false)],
            vec![cookies(auth_cookies)],
        ])
        .await;
        let mut cdp = test_cdp_client(port).await;
        let page = inspect_page_state(&mut cdp).await.expect("state");
        assert_eq!(page["hasAuthButton"], false);
        assert!(trigger_webauthn_prompt(&mut cdp).await.expect("trigger"));
        assert_eq!(
            read_cookies(&mut cdp).await.expect("cookies"),
            Vec::<serde_json::Value>::new()
        );
        let tokens = wait_for_auth_cookies(&mut cdp, false, Duration::ZERO)
            .await
            .expect("tokens");
        assert_eq!(tokens.hg_login, "login");
        handle.abort();
    }

    #[tokio::test]
    async fn real_cdp_client_polls_body_until_ready() {
        init_tracing();
        let (port, handle) = serve_ws(vec![
            vec![SrvFrame::Json(
                json!({"id": "ID", "result": {"result": {"value": false}}}),
            )],
            vec![SrvFrame::Json(
                json!({"id": "ID", "result": {"result": {"value": true}}}),
            )],
        ])
        .await;
        let mut cdp = test_cdp_client(port).await;
        wait_for_body_with_interval(&mut cdp, Duration::ZERO)
            .await
            .expect("body ready");
        handle.abort();
    }

    #[tokio::test]
    async fn waits_for_page_targets_and_reports_connection_errors() {
        init_tracing();
        let bodies = vec![
            "[]".to_string(),
            "not json".to_string(),
            json!([{"type": "worker", "webSocketDebuggerUrl": "ws://other"}]).to_string(),
            json!([{"type": "page"}]).to_string(),
            json!([{"type": "page", "webSocketDebuggerUrl": "ws://target"}]).to_string(),
        ];
        let (port, handle) = serve_list_bodies(bodies).await;
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(StdDuration::from_secs(2))
            .build()
            .expect("client");
        let target =
            wait_for_page_target_with_interval(&http, port, Duration::from_millis(1)).await;
        assert_eq!(target, "ws://target");
        handle.abort();

        let (port, handle) = serve_list_bodies(vec![
            json!([{"type": "page", "webSocketDebuggerUrl": "ws://ok"}]).to_string(),
        ])
        .await;
        assert_eq!(wait_for_page_target(&http, port).await, "ws://ok");
        handle.abort();

        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let closed_port = listener.local_addr().expect("addr").port();
        drop(listener);
        let result = tokio::time::timeout(
            StdDuration::from_millis(30),
            wait_for_page_target_with_interval(&http, closed_port, Duration::from_millis(1)),
        )
        .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn connects_to_cdp_over_http_discovery_and_websocket() {
        init_tracing();
        assert!(
            connect_cdp_with_client(Err(Error::Message("client".into())), 1)
                .await
                .is_err()
        );
        let (ws_port, ws_handle) = serve_ws(vec![vec![SrvFrame::Json(
            json!({"id": "ID", "result": {"connected": true}}),
        )]])
        .await;
        let target = json!([{
            "type": "page",
            "webSocketDebuggerUrl": format!("ws://127.0.0.1:{ws_port}")
        }]);
        let (http_port, http_handle) = serve_list_bodies(vec![target.to_string()]).await;
        let mut cdp = connect_cdp(http_port).await.expect("connect cdp");
        assert_eq!(
            cdp.call("Ping", json!({})).await.expect("ping")["connected"],
            true
        );
        let env = RealBrowserEnvironment;
        let (env_ws_port, env_ws_handle) = serve_ws(vec![vec![SrvFrame::Json(
            json!({"id": "ID", "result": {"connected": true}}),
        )]])
        .await;
        let env_target = json!([{
            "type": "page",
            "webSocketDebuggerUrl": format!("ws://127.0.0.1:{env_ws_port}")
        }]);
        let (env_http_port, env_http_handle) =
            serve_list_bodies(vec![env_target.to_string()]).await;
        let mut env_cdp = env.connect_cdp(env_http_port).await.expect("env connect");
        assert!(env_cdp.call("Ping", json!({})).await.is_ok());
        assert!(connect_websocket("not a url").await.is_err());

        let bad_target = json!([{
            "type": "page",
            "webSocketDebuggerUrl": "not a url"
        }]);
        let (bad_http_port, bad_handle) = serve_list_bodies(vec![bad_target.to_string()]).await;
        assert!(connect_cdp(bad_http_port).await.is_err());
        let (env_bad_port, env_bad_handle) = serve_list_bodies(vec![bad_target.to_string()]).await;
        assert!(env.connect_cdp(env_bad_port).await.is_err());
        drop(cdp);
        http_handle.abort();
        env_http_handle.abort();
        env_ws_handle.abort();
        ws_handle.abort();
        bad_handle.abort();
        env_bad_handle.abort();
    }

    #[tokio::test]
    async fn real_environment_wrappers_work() {
        init_tracing();
        let env = RealBrowserEnvironment;
        let _ = env.find_chrome_path();
        assert!(env.validate_chrome("/no/such/browser").is_err());
        let dir = tempfile::tempdir().expect("dir");
        let good = write_script(
            dir.path(),
            "chrome-real",
            "#!/bin/sh\nprintf 'Google Chrome 131.0.0.0\\n'\n",
        );
        assert!(env.validate_chrome(&good).expect("version").contains("131"));
        env.prepare_profile(dir.path()).expect("prepare");
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("blocker");
        assert!(env.prepare_profile(&blocker).is_err());
        assert!(env.reserve_port().expect("port") > 0);
        let temp = env.create_temp_profile().expect("temp");
        let sleeper = write_script(dir.path(), "chrome-real-sleep", "#!/bin/sh\nsleep 5\n");
        let child = env
            .launch_chrome(&sleeper, 9222, temp.path(), true, "http://login")
            .expect("launch");
        drop(BrowserProcessGuard(child));
        assert!(
            env.launch_chrome("/no/such/browser", 9222, temp.path(), true, "http://login")
                .is_err()
        );
        let _ = env.poll_interval();
    }

    #[test]
    fn launches_manual_chrome_and_reads_confirmation() {
        init_tracing();
        let dir = tempfile::tempdir().expect("dir");
        let script = write_script(dir.path(), "chrome-manual", "#!/bin/sh\nexit 0\n");
        let profile = dir.path().join("profile");
        let profile_text = profile.to_string_lossy().to_string();
        assert!(
            launch_chrome_with_path(None, &profile_text, "http://login")
                .expect_err("missing chrome")
                .to_string()
                .contains("chrome/chromium not found")
        );
        launch_chrome_with_path(Some(script), &profile_text, "http://login").expect("launch");
        let err = launch_chrome_with_path(
            Some("/no/such/browser".into()),
            &profile_text,
            "http://login",
        )
        .expect_err("spawn failure");
        assert!(err.to_string().contains("failed to launch manual browser"));
        let blocker = dir.path().join("profile-blocker");
        std::fs::write(&blocker, b"x").expect("blocker");
        let blocker_text = blocker.to_string_lossy().to_string();
        assert!(
            launch_chrome_with_path(Some("/bin/true".into()), &blocker_text, "http://login")
                .is_err()
        );
        assert!(
            launch_chrome_with_path(
                Some("/no/such/browser".into()),
                &blocker_text,
                "http://login"
            )
            .is_err()
        );
        assert!(
            launch_chrome_for_manual_login(blocker.to_string_lossy().as_ref(), "http://x").is_err()
        );

        let mut output = Vec::new();
        confirm_browser_login(&mut std::io::Cursor::new(b""), &mut output).expect("confirm");
        assert_ne!(output.len(), 0);
        for writes_left in 0..16 {
            let mut writer = FailingWriter {
                writes_left,
                fail_flush: false,
            };
            drop(confirm_browser_login(
                &mut std::io::Cursor::new(b""),
                &mut writer,
            ));
        }
        let mut writer = FailingWriter {
            writes_left: 10,
            fail_flush: true,
        };
        assert!(confirm_browser_login(&mut std::io::Cursor::new(b""), &mut writer).is_err());
        let mut output = Vec::new();
        assert!(confirm_browser_login(&mut FailingReader, &mut output).is_err());
        let mut buffer = [0u8; 1];
        assert!(std::io::Read::read(&mut FailingReader, &mut buffer).is_err());
        std::io::BufRead::consume(&mut FailingReader, 0);
        assert!(wait_for_browser_confirmation().is_ok());
    }

    #[tokio::test]
    async fn real_cdp_reports_transport_failure_and_eof() {
        init_tracing();
        let (port, handle) = serve_ws_drop().await;
        let mut cdp = test_cdp_client(port).await;
        assert!(cdp.call("Test", json!({})).await.is_err());
        assert!(cdp.call("Test", json!({})).await.is_err());
        handle.await.expect("server");
    }

    #[tokio::test]
    async fn browser_auth_test_flow_seam_covers_outcomes() {
        init_tracing();
        let tokens = Tokens {
            hg_login: "login".into(),
            xsrf_token: "xsrf".into(),
            expires_at: None,
            origin: None,
        };
        let auth = BrowserAuth::new("https://app.example/").with_test_flow(Ok(tokens));
        let authenticated = auth.authenticate().await.expect("authenticate");
        assert_eq!(authenticated.hg_login, "login");
        assert_eq!(authenticated.origin.as_deref(), Some("https://app.example"));
        let extracted = auth.extract_tokens_from_profile().await.expect("extract");
        assert_eq!(extracted.xsrf_token, "xsrf");
        let failing =
            BrowserAuth::new("https://app.example").with_test_flow(Err("permission denied".into()));
        assert!(failing.authenticate().await.is_err());
    }

    #[tokio::test]
    async fn mock_cdp_defaults_return_empty_results() {
        init_tracing();
        let mut cdp = MockCdp::default();
        cdp.initialize("http://login").await.expect("initialize");
        assert!(cdp.call("Method", json!({})).await.expect("call").is_null());
        assert!(cdp.evaluate("expr").await.expect("eval").is_null());
        assert_eq!(cdp.login_urls(), vec!["http://login".to_string()]);
    }
}
