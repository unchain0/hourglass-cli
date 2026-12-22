//! Authentication token lifecycle management and periodic renewal.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use chrono::{Duration, Utc};
use tokio_util::sync::CancellationToken;

use crate::auth::authenticator::{Authenticator, normalize_web_authn_base_url};
use crate::auth::browser::BrowserAuth;
use crate::auth::environment::is_headless_environment;
use crate::auth::storage::Storage;
use crate::fs_util::{check_private_file, write_private_atomic};
use crate::models::Tokens;
use crate::{Error, Result};

/// Callback invoked when fresh tokens are obtained.
type TokenCallback = Arc<dyn Fn(&Tokens) + Send + Sync>;

/// Logs that a forced renewal is starting.
fn log_forced_renewal() {
    tracing::warn!("forcing authentication token renewal");
}

/// Logs that authentication is attempted because no tokens are cached.
fn log_no_tokens() {
    tracing::info!("no tokens available, attempting authentication");
}

/// Logs that cached tokens are incomplete and require re-authentication.
fn log_incomplete_tokens() {
    tracing::warn!("persisted tokens are incomplete, re-authenticating");
}

/// Logs that cached tokens are near expiry or expired.
fn log_near_expiry(expires_at: Option<chrono::DateTime<Utc>>, threshold: Duration) {
    tracing::info!( expires_at = ?expires_at, threshold = ?threshold, "tokens near expiry or expired, renewing" );
}

/// Logs a failed authentication attempt.
fn log_authentication_failure(err: &Error) {
    tracing::error!(error = %err, "authentication failed");
}

/// Logs a successful authentication and token refresh.
fn log_authentication_success(tokens: &Tokens) {
    tracing::info!(expires_at = ?tokens.expires_at, "authentication successful, updating tokens");
}

/// Handles automatic token renewal using `WebAuthn` and the optional browser
/// profile fallback.
pub struct TokenManager {
    /// WebAuthn client used for headless authentication.
    authenticator: Authenticator,
    /// Optional browser-profile fallback authenticator.
    browser_auth: Option<BrowserAuth>,
    /// Path to the WebAuthn credential store.
    storage_path: String,
    /// Path to the persisted auth tokens file.
    tokens_path: String,
    /// Normalized Hourglass origin bound to stored tokens.
    base_url: String,
    /// Persistent Chrome profile directory used for cookie extraction.
    browser_profile_dir: String,
    /// Most recently known tokens shared between tasks.
    current_tokens: RwLock<Option<Tokens>>,
    /// Serializes token renewal attempts.
    renew_mu: tokio::sync::Mutex<()>,
    /// Optional callback notified after a successful renewal.
    on_token_renewed: Option<TokenCallback>,
    /// Renew tokens when their remaining lifetime drops below this threshold.
    renewal_threshold: Duration,
    /// Cancellation token stopped by [`TokenManager::stop`].
    stop_token: CancellationToken,
}

impl std::fmt::Debug for TokenManager {
    /// Formats diagnostic fields without exposing token or credential secrets.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenManager")
            .field("tokens_path", &self.tokens_path)
            .field("storage_path", &self.storage_path)
            .field("base_url", &self.base_url)
            .field("authenticator", &"redacted")
            .field("browser_auth", &self.browser_auth.is_some())
            .field("browser_profile_dir", &self.browser_profile_dir)
            .field(
                "current_tokens",
                &self
                    .current_tokens
                    .read()
                    .ok()
                    .map(|tokens| tokens.is_some()),
            )
            .field("renew_mu", &"..")
            .field("on_token_renewed", &self.on_token_renewed.is_some())
            .field("renewal_threshold", &self.renewal_threshold)
            .field("stop_token", &self.stop_token.is_cancelled())
            .finish()
    }
}

/// Resolves the credential path from the argument, environment, or home default.
fn resolve_storage_path(storage_path: &str) -> String {
    let from_env = std::env::var("WEBAUTHN_CREDENTIALS_PATH").ok();
    let home = std::env::var("HOME").ok();
    resolve_storage_path_from(storage_path, from_env.as_deref(), home.as_deref())
}

/// Resolves the credential path from explicit environment values.
fn resolve_storage_path_from(
    storage_path: &str,
    from_env: Option<&str>,
    home: Option<&str>,
) -> String {
    if !storage_path.is_empty() {
        return storage_path.to_string();
    }
    if let Some(from_env) = from_env.filter(|value| !value.is_empty()) {
        return from_env.to_string();
    }
    home.map_or_else(
        || storage_path.to_string(),
        |home| {
            Path::new(home)
                .join(".hourglass-cli")
                .join("webauthn-credentials.json")
                .to_string_lossy()
                .to_string()
        },
    )
}

/// Resolves the tokens path from the environment or alongside the credential store.
fn resolve_tokens_path(storage_path: &str) -> String {
    let from_env = std::env::var("WEBAUTHN_TOKENS_PATH").ok();
    resolve_tokens_path_from(storage_path, from_env.as_deref())
}

/// Resolves a tokens path given an optional environment override.
fn resolve_tokens_path_from(storage_path: &str, from_env: Option<&str>) -> String {
    if let Some(from_env) = from_env.filter(|value| !value.is_empty()) {
        return from_env.to_string();
    }
    let path = Path::new(storage_path);
    path.parent()
        .map_or_else(
            || PathBuf::from("auth-tokens.json"),
            |parent| parent.join("auth-tokens.json"),
        )
        .to_string_lossy()
        .to_string()
}

/// Returns whether a Chrome profile contains a non-empty cookie database.
fn browser_profile_has_cookie_store(profile_dir: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(profile_dir) else {
        return false;
    };
    entries
        .flatten()
        .any(|entry| profile_entry_has_cookie_store(&entry))
}

/// Checks whether a Chrome profile directory entry contains a cookie database.
fn profile_entry_has_cookie_store(entry: &std::fs::DirEntry) -> bool {
    if !entry.file_type().is_ok_and(|file_type| file_type.is_dir()) {
        return false;
    }
    let name = entry.file_name();
    let name = name.to_string_lossy();
    if name != "Default" && !name.starts_with("Profile ") {
        return false;
    }
    ["Cookies", "Network/Cookies"]
        .iter()
        .any(|relative| non_empty_file(&entry.path().join(relative)))
}

/// Returns whether `path` exists as a file with a non-zero size.
fn non_empty_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file() && metadata.len() > 0)
}

impl TokenManager {
    /// Initializes the manager, storage paths, and available authentication fallbacks.
    pub fn new(storage_path: &str, base_url: &str) -> Result<Self> {
        let storage_path = resolve_storage_path(storage_path);
        let tokens_path = resolve_tokens_path(&storage_path);
        let browser_profile_dir = std::env::var("CHROME_PROFILE_DIR").unwrap_or_default();
        let is_headless = is_headless_environment();
        Self::from_resolved(
            storage_path,
            tokens_path,
            base_url,
            browser_profile_dir,
            is_headless,
        )
    }

    /// Builds a manager from already-resolved paths and environment flags.
    fn from_resolved(
        storage_path: String,
        tokens_path: String,
        base_url: &str,
        browser_profile_dir: String,
        is_headless: bool,
    ) -> Result<Self> {
        let base_url = normalize_web_authn_base_url(base_url);
        let authenticator = Authenticator::new(&storage_path, &base_url)?;
        if is_headless {
            tracing::info!( storage_path = %storage_path, "detected headless environment, disabling browser authentication" );
        }
        let browser_auth = (!is_headless || !browser_profile_dir.is_empty()).then(|| {
            let mut auth = BrowserAuth::new(&base_url);
            if !browser_profile_dir.is_empty() {
                auth = auth.with_profile_dir(&browser_profile_dir);
            }
            auth
        });
        let tm = Self {
            authenticator,
            browser_auth,
            storage_path,
            tokens_path,
            base_url,
            browser_profile_dir,
            current_tokens: RwLock::new(None),
            renew_mu: tokio::sync::Mutex::new(()),
            on_token_renewed: None,
            renewal_threshold: Duration::hours(1),
            stop_token: CancellationToken::new(),
        };
        tracing::info!( tokens_path = %tm.tokens_path, storage_path = %tm.storage_path, headless = is_headless, has_browser_auth = tm.browser_auth.is_some(), browser_profile_dir = %tm.browser_profile_dir, "token manager initialized" );
        Ok(tm)
    }

    /// Overrides the persisted tokens file path when `path` is non-empty.
    #[must_use]
    pub fn with_tokens_path(mut self, path: &str) -> Self {
        if !path.is_empty() {
            self.tokens_path = path.to_string();
        }
        self
    }

    /// Configures how close to expiry a token must be before renewal.
    #[must_use]
    pub const fn with_renewal_threshold(mut self, threshold: Duration) -> Self {
        self.renewal_threshold = threshold;
        self
    }

    /// Enables browser-profile fallback using the given Chrome profile directory.
    #[must_use]
    pub fn with_browser_profile_dir(mut self, path: &str) -> Self {
        if path.is_empty() {
            return self;
        }
        self.browser_profile_dir = path.to_string();
        self.browser_auth = Some(match self.browser_auth {
            Some(auth) => auth.with_profile_dir(path),
            None => BrowserAuth::new(&self.base_url).with_profile_dir(path),
        });
        self
    }

    /// Registers a callback invoked after each successful token renewal.
    #[must_use]
    pub fn with_on_token_renewed<F>(mut self, callback: F) -> Self
    where
        F: Fn(&Tokens) + Send + Sync + 'static,
    {
        self.on_token_renewed = Some(Arc::new(callback));
        self
    }

    /// Loads persisted tokens and starts the five-minute renewal loop.
    pub async fn start(self: &Arc<Self>, ctx: &CancellationToken) -> Result<()> {
        let loaded = self
            .load_tokens()
            .map_err(|err| Error::Message(format!("failed to load persisted tokens: {err}")))?;
        if let Some(tokens) = &loaded {
            tracing::info!(path = %self.tokens_path, expires_at = ?tokens.expires_at, "loaded persisted authentication tokens");
            self.set_tokens(tokens.clone());
        }
        let tokens = self.ensure_valid_tokens().await?;
        if let Some(loaded) = &loaded {
            let still_valid =
                loaded.is_usable() && !loaded.is_near_expiry(self.renewal_threshold, Utc::now());
            if still_valid && let Some(callback) = &self.on_token_renewed {
                callback(&tokens);
            }
        }
        let manager = Arc::clone(self);
        let external = ctx.clone();
        tokio::spawn(async move {
            manager.renewal_loop(external).await;
        });
        Ok(())
    }

    /// Cancels the background renewal loop.
    pub fn stop(&self) {
        self.stop_token.cancel();
    }

    /// Returns the currently cached tokens, if any.
    #[must_use]
    pub fn get_tokens(&self) -> Option<Tokens> {
        self.current_tokens.read().ok()?.clone()
    }

    /// Seeds the in-memory token cache without persisting or notifying.
    pub fn prime_tokens(&self, tokens: Tokens) {
        self.set_tokens(tokens);
    }

    /// Replaces the in-memory token cache.
    fn set_tokens(&self, tokens: Tokens) {
        if let Ok(mut current) = self.current_tokens.write() {
            *current = Some(tokens);
        }
    }

    /// Returns whether tokens are absent, unusable, or near expiry.
    fn tokens_need_renewal(&self, tokens: Option<&Tokens>) -> bool {
        let Some(tokens) = tokens else {
            return true;
        };
        if !tokens.is_usable() {
            return true;
        }
        tokens.is_near_expiry(self.renewal_threshold, Utc::now())
    }

    /// Returns usable tokens, renewing them when absent or near expiry.
    pub async fn ensure_valid_tokens(&self) -> Result<Tokens> {
        let tokens = self.get_tokens();
        if let Some(tokens) = &tokens {
            tracing::debug!( expires_at = ?tokens.expires_at, threshold = ?self.renewal_threshold, "checking token validity" );
            if !self.tokens_need_renewal(Some(tokens)) {
                tracing::debug!( expires_at = ?tokens.expires_at, "tokens still valid, no renewal needed" );
                return Ok(tokens.clone());
            }
        }
        self.renew_tokens(false).await
    }

    /// Forces a token renewal even when cached tokens are still valid.
    pub async fn force_renewal(&self) -> Result<Tokens> {
        self.renew_tokens(true).await
    }

    /// Renews tokens under a lock, persists them, and notifies the callback.
    async fn renew_tokens(&self, force: bool) -> Result<Tokens> {
        let _guard = self.renew_mu.lock().await;
        let tokens = self.get_tokens();
        if !force
            && let Some(current) = tokens.as_ref()
            && !self.tokens_need_renewal(Some(current))
        {
            tracing::debug!("tokens refreshed by another task");
            return Ok(current.clone());
        }
        self.log_renewal_reason(tokens.as_ref(), force);
        let new_tokens = match self.authenticate_with_current_tokens(tokens.as_ref()).await {
            Ok(tokens) => tokens,
            Err(err) => {
                log_authentication_failure(&err);
                return Err(err);
            }
        };
        log_authentication_success(&new_tokens);
        self.set_tokens(new_tokens.clone());
        self.save_and_notify(&new_tokens);
        Ok(new_tokens)
    }

    /// Emits a log line explaining why authentication is being attempted.
    fn log_renewal_reason(&self, tokens: Option<&Tokens>, force: bool) {
        if force {
            log_forced_renewal();
            return;
        }
        match tokens {
            None => log_no_tokens(),
            Some(tokens) if !tokens.is_usable() => log_incomplete_tokens(),
            Some(tokens) => log_near_expiry(tokens.expires_at, self.renewal_threshold),
        }
    }

    /// Persists renewed tokens and invokes the renewal callback.
    fn save_and_notify(&self, new_tokens: &Tokens) {
        if let Err(err) = self.save_tokens(new_tokens) {
            tracing::error!(path = %self.tokens_path, error = %err, "CRITICAL: failed to persist authentication tokens");
        } else {
            tracing::info!(path = %self.tokens_path, "tokens persisted successfully");
        }
        if let Some(callback) = &self.on_token_renewed {
            callback(new_tokens);
        }
    }

    /// Selects WebAuthn or browser-first authentication based on stored credentials.
    async fn authenticate_with_current_tokens(&self, current: Option<&Tokens>) -> Result<Tokens> {
        self.authenticate_with_current_tokens_for(is_headless_environment(), current)
            .await
    }

    /// Runs fallback authentication with an explicit headless-environment flag.
    async fn authenticate_with_current_tokens_for(
        &self,
        is_headless: bool,
        current: Option<&Tokens>,
    ) -> Result<Tokens> {
        let has_credentials = self.has_webauthn_credentials();
        let browser_auth = self.browser_auth.is_some();
        tracing::info!(browser_auth, webauthn = has_credentials, "auth fallback");
        self.headless_profile_problem_for(is_headless, has_credentials)?;
        if let Some(tokens) = current {
            self.authenticator
                .set_cookies(&tokens.xsrf_token, &tokens.hg_login);
        }
        if has_credentials {
            self.web_authn_first(has_credentials).await
        } else {
            self.browser_first(has_credentials).await
        }
    }

    /// Rejects headless browser-only setups whose profile has no cookie store.
    fn headless_profile_problem_for(&self, is_headless: bool, has_credentials: bool) -> Result<()> {
        if !is_headless
            || has_credentials
            || self.browser_auth.is_none()
            || self.browser_profile_dir.is_empty()
        {
            return Ok(());
        }
        if browser_profile_has_cookie_store(&self.browser_profile_dir) {
            return Ok(());
        }
        Err(Error::Message(format!(
            "persistent browser profile has no cookie store at {}; run setup-auth and import the generated authentication files before starting the headless service",
            self.browser_profile_dir
        )))
    }

    /// Tries WebAuthn first, falling back to the browser profile if available.
    async fn web_authn_first(&self, has_credentials: bool) -> Result<Tokens> {
        match self.authenticate_with_webauthn(has_credentials).await {
            Ok(tokens) => Ok(tokens),
            Err(err) => {
                let Some(browser) = &self.browser_auth else {
                    return Err(err);
                };
                tracing::warn!(error = %err, "WebAuthn authentication failed, falling back to browser profile auth");
                browser.authenticate().await
            }
        }
    }

    /// Tries the browser profile first, falling back to WebAuthn.
    async fn browser_first(&self, has_credentials: bool) -> Result<Tokens> {
        let Some(browser) = &self.browser_auth else {
            tracing::info!("browser auth disabled (headless environment), using WebAuthn only");
            return self.authenticate_with_webauthn(has_credentials).await;
        };
        match browser.authenticate().await {
            Ok(tokens) => Ok(tokens),
            Err(err) => {
                tracing::error!(error = %err, "browser authentication failed, falling back to WebAuthn");
                self.authenticate_with_webauthn(has_credentials).await
            }
        }
    }

    /// Authenticates with the stored WebAuthn credential, mapping missing ones to guidance.
    async fn authenticate_with_webauthn(&self, has_credentials: bool) -> Result<Tokens> {
        if !has_credentials {
            tracing::error!(storage_path = %self.storage_path, "no WebAuthn credentials found");
            return Err(Error::Message(
                "no WebAuthn credentials available - run 'make setup-auth' to configure".into(),
            ));
        }
        tracing::info!(storage_path = %self.storage_path, "attempting WebAuthn authentication");
        self.authenticator
            .authenticate()
            .await
            .inspect_err(|err| tracing::error!(error = %err, "WebAuthn authentication failed"))
            .inspect(|_| tracing::info!("WebAuthn authentication succeeded"))
    }

    /// Runs the five-minute renewal loop until either cancellation token fires.
    async fn renewal_loop(&self, external: CancellationToken) {
        self.renewal_loop_with_interval(external, std::time::Duration::from_secs(300))
            .await;
    }

    /// Renewal loop with a configurable tick interval for tests and callers.
    async fn renewal_loop_with_interval(
        &self,
        external: CancellationToken,
        interval: std::time::Duration,
    ) {
        let mut ticker = tokio::time::interval(interval);
        ticker.tick().await; // first tick fires immediately; skip it to match Go ticker
        loop {
            tokio::select! {
                () = external.cancelled() => return,
                () = self.stop_token.cancelled() => return,
                _ = ticker.tick() => {
                    if let Err(err) = self.ensure_valid_tokens().await {
                        tracing::error!(error = %err, "failed to renew tokens");
                    }
                }
            }
        }
    }

    /// Returns whether the credential store exists and contains at least one credential.
    #[must_use]
    pub fn has_webauthn_credentials(&self) -> bool {
        if self.storage_path.is_empty() {
            return false;
        }
        let Ok(storage) = Storage::new(Path::new(&self.storage_path)) else {
            return false;
        };
        let Ok(credentials) = storage.load() else {
            return false;
        };
        !credentials.credentials.is_empty()
    }

    /// Atomically writes tokens to a private file bound to this origin.
    pub fn save_tokens(&self, tokens: &Tokens) -> Result<()> {
        if self.tokens_path.is_empty() {
            return Err(Error::Message("tokens path is not configured".into()));
        }
        tracing::info!( path = %self.tokens_path, expires_at = ?tokens.expires_at, hglogin_present = !tokens.hg_login.is_empty(), xsrf_present = !tokens.xsrf_token.is_empty(), "saving tokens to disk" );
        let mut persisted = tokens.clone();
        if persisted.origin.is_none() {
            persisted.origin = Some(self.base_url.clone());
        }
        let data = serde_json::to_vec(&persisted).unwrap_or_default();
        write_private_atomic(Path::new(&self.tokens_path), &data)
            .map_err(|err| Error::Message(format!("failed to write tokens file: {err}")))?;
        tracing::info!(path = %self.tokens_path, "tokens saved successfully");
        Ok(())
    }

    /// Loads persisted tokens, rejecting files bound to a different origin.
    pub fn load_tokens(&self) -> Result<Option<Tokens>> {
        if self.tokens_path.is_empty() {
            return Err(Error::Message("tokens path is not configured".into()));
        }
        let path = Path::new(&self.tokens_path);
        if !path.exists() {
            tracing::info!(path = %self.tokens_path, "persisted tokens file not found");
            return Ok(None);
        }
        check_private_file(path)
            .map_err(|err| Error::Message(format!("failed to read tokens file: {err}")))?;
        let data = std::fs::read(path)
            .map_err(|err| Error::Message(format!("failed to read tokens file: {err}")))?;
        let tokens = serde_json::from_slice::<Tokens>(&data)
            .map_err(|err| Error::Message(format!("failed to unmarshal tokens file: {err}")))?;
        if tokens.origin.as_deref() != Some(self.base_url.as_str()) {
            return Err(Error::Message(
                "tokens file is not bound to this Hourglass origin".into(),
            ));
        }
        Ok(Some(tokens))
    }
}

#[cfg(test)]
pub mod test_support {
    //! Shared tracing test support for auth unit tests.

    use std::sync::Once;

    /// Sink that discards formatted field output.
    struct FieldSink;

    #[expect(
        clippy::missing_trait_methods,
        reason = "minimal formatting sink relies on default write methods"
    )]
    impl std::fmt::Write for FieldSink {
        /// Discards a formatted fragment.
        fn write_str(&mut self, _fragment: &str) -> std::fmt::Result {
            Ok(())
        }
    }

    /// Minimal subscriber visitor that formats and discards field values.
    struct FieldVisitor;

    #[expect(
        clippy::missing_trait_methods,
        reason = "minimal visitor handles all recorded values through record_debug"
    )]
    impl tracing::field::Visit for FieldVisitor {
        /// Formats the field value to exercise logging argument expressions.
        fn record_debug(&mut self, _field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            let _ = std::fmt::write(&mut FieldSink, format_args!("{value:?}"));
        }
    }

    /// Minimal tracing subscriber enabling all callsites in tests.
    pub struct SilentSubscriber;

    #[expect(
        clippy::missing_trait_methods,
        reason = "minimal test subscriber relies on default methods"
    )]
    impl tracing::Subscriber for SilentSubscriber {
        /// Enables every level so field expressions are evaluated in tests.
        fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
            Some(tracing::level_filters::LevelFilter::TRACE)
        }

        /// Enables every event.
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        /// Always registers interest in callsites.
        fn register_callsite(
            &self,
            _metadata: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::always()
        }

        /// Returns a placeholder span identifier and records its fields.
        fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            span.record(&mut FieldVisitor);
            tracing::span::Id::from_u64(1)
        }

        /// Records and discards span field values.
        fn record(&self, _span: &tracing::span::Id, values: &tracing::span::Record<'_>) {
            values.record(&mut FieldVisitor);
        }

        /// Ignores follow relationships.
        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        /// Records and discards event field values.
        fn event(&self, event: &tracing::Event<'_>) {
            event.record(&mut FieldVisitor);
        }

        /// Ignores span entry.
        fn enter(&self, _span: &tracing::span::Id) {}

        /// Ignores span exit.
        fn exit(&self, _span: &tracing::span::Id) {}
    }

    /// Installs the enabling subscriber once for the test process.
    pub fn init() {
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            let _ = tracing::subscriber::set_global_default(SilentSubscriber);
        });
    }

    /// Exercises subscriber span/event callbacks under a scoped dispatcher.
    pub fn exercise() {
        let _dispatch = tracing::subscriber::set_default(SilentSubscriber);
        let span = tracing::info_span!("coverage_span", field = 1);
        let metadata = span.metadata().expect("span metadata");
        let direct = SilentSubscriber;
        let _ = tracing::Subscriber::register_callsite(&direct, metadata);
        assert!(tracing::Subscriber::enabled(&direct, metadata));
        let parent = tracing::info_span!("parent_span");
        span.follows_from(parent.id());
        span.record("field", 2);
        let entered = span.enter();
        tracing::info!(field = 1, "coverage event");
        drop(entered);
    }
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::assertions_on_result_states,
        reason = "tests assert manager rejection branches with standard assertions"
    )]

    use super::*;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::XSRF_HEADER;
    use chrono::DateTime;
    use serde::Serialize;
    use serde_json::{Value, json};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use crate::auth::storage::generate_credential;

    /// Installs the shared enabling tracing subscriber once.
    fn init_tracing() {
        super::test_support::init();
    }

    #[test]
    fn tracing_support_exercises_subscriber_callbacks() {
        init_tracing();
        super::test_support::exercise();
    }

    /// Builds tokens with explicit fields.
    fn token_set(hg: &str, xsrf: &str, expires_at: Option<DateTime<Utc>>) -> Tokens {
        Tokens {
            hg_login: hg.to_string(),
            xsrf_token: xsrf.to_string(),
            expires_at,
            origin: Some("https://app.example".into()),
        }
    }

    /// Creates a manager backed by temp files and explicit flags.
    fn make_manager(
        base_url: &str,
        headless: bool,
        profile_dir: &str,
    ) -> (tempfile::TempDir, TokenManager) {
        let dir = tempfile::tempdir().expect("dir");
        let storage_path = dir.path().join("credentials.json");
        let tokens_path = dir.path().join("auth-tokens.json");
        let manager = TokenManager::from_resolved(
            storage_path.to_string_lossy().to_string(),
            tokens_path.to_string_lossy().to_string(),
            base_url,
            profile_dir.to_string(),
            headless,
        )
        .expect("manager");
        (dir, manager)
    }

    /// Stores one valid P-256 credential in the manager's storage file.
    fn store_credential(manager: &TokenManager) {
        let storage = Storage::new(Path::new(&manager.storage_path)).expect("storage");
        let mut stored = storage.load().expect("load");
        stored
            .credentials
            .push(generate_credential(crate::RP_ID, "dXNlcg", "User").expect("credential"));
        storage.save(&mut stored).expect("save");
    }

    /// Mounts successful login-begin and login-finish responses.
    async fn mount_login(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path("/api/v0.2/auth/webauthn/login/begin"))
            .respond_with(
                ResponseTemplate::new(200)
                    .append_header("set-cookie", "hglogin=start; Path=/")
                    .append_header("set-cookie", format!("{XSRF_HEADER}=start; Path=/"))
                    .set_body_json(json!({
                        "publicKey": {
                            "challenge": "challenge",
                            "rpId": crate::RP_ID,
                            "timeout": 60000
                        }
                    })),
            )
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/v0.2/auth/webauthn/login/finish"))
            .respond_with(
                ResponseTemplate::new(200)
                    .append_header("set-cookie", "hglogin=renewed-login; Path=/")
                    .append_header(
                        "set-cookie",
                        format!("{XSRF_HEADER}=renewed-xsrf; Path=/; Expires=Wed, 21 Dec 2034 07:28:00 GMT"),
                    ),
            )
            .mount(server)
            .await;
    }

    #[test]
    fn resolves_paths_from_arguments_and_environment() {
        init_tracing();
        assert_eq!(
            resolve_storage_path_from("arg", Some("/env"), Some("/home")),
            "arg"
        );
        assert_eq!(
            resolve_storage_path_from("", Some("/env"), Some("/home")),
            "/env"
        );
        assert_eq!(
            resolve_storage_path_from("", Some(""), Some("/home")),
            "/home/.hourglass-cli/webauthn-credentials.json"
        );
        assert_eq!(resolve_storage_path_from("", None, None), "");
        let _ = resolve_storage_path("/tmp/credentials.json");
        assert_eq!(
            resolve_tokens_path_from("/a/b/credentials.json", Some("/env/tokens.json")),
            "/env/tokens.json"
        );
        assert_eq!(
            resolve_tokens_path_from("/a/b/credentials.json", Some("")),
            "/a/b/auth-tokens.json"
        );
        assert_eq!(
            resolve_tokens_path_from("/a/b/credentials.json", None),
            "/a/b/auth-tokens.json"
        );
        assert_eq!(resolve_tokens_path_from("/", None), "auth-tokens.json");
        let _ = resolve_tokens_path("/a/b/credentials.json");
    }

    #[test]
    fn detects_cookie_stores_in_browser_profiles() {
        init_tracing();
        let root = tempfile::tempdir().expect("root");
        assert!(!browser_profile_has_cookie_store("/nonexistent/hourglass"));
        assert!(!browser_profile_has_cookie_store(
            root.path().to_string_lossy().as_ref()
        ));
        std::fs::write(root.path().join("plain-file"), b"x").expect("file");
        assert!(!browser_profile_has_cookie_store(
            root.path().to_string_lossy().as_ref()
        ));
        let other = root.path().join("Other");
        std::fs::create_dir_all(&other).expect("other");
        let default = root.path().join("Default");
        std::fs::create_dir_all(&default).expect("default");
        std::fs::write(default.join("Cookies"), b"").expect("empty cookies");
        assert!(!browser_profile_has_cookie_store(
            root.path().to_string_lossy().as_ref()
        ));
        std::fs::write(default.join("Cookies"), b"data").expect("cookies");
        assert!(browser_profile_has_cookie_store(
            root.path().to_string_lossy().as_ref()
        ));
        std::fs::remove_file(default.join("Cookies")).expect("remove");
        std::fs::create_dir_all(default.join("Network/Cookies")).expect("network dir");
        assert!(!browser_profile_has_cookie_store(
            root.path().to_string_lossy().as_ref()
        ));
        std::fs::remove_dir(default.join("Network/Cookies")).expect("remove dir");
        std::fs::write(default.join("Network/Cookies"), b"data").expect("network cookies");
        assert!(browser_profile_has_cookie_store(
            root.path().to_string_lossy().as_ref()
        ));
        let profile = root.path().join("Profile 1");
        std::fs::create_dir_all(&profile).expect("profile");
        std::fs::write(profile.join("Cookies"), b"data").expect("profile cookies");
        assert!(browser_profile_has_cookie_store(
            root.path().to_string_lossy().as_ref()
        ));
    }

    #[test]
    fn initializes_managers_and_formats_debug() {
        init_tracing();
        init_tracing();
        let (dir, mut manager) = make_manager("https://app.example/api/v0.2/", true, "");
        assert_eq!(manager.base_url, "https://app.example");
        assert!(manager.browser_auth.is_none());
        let text = format!("{manager:?}");
        assert!(text.contains("TokenManager"));
        manager = manager.with_tokens_path("");
        assert!(manager.tokens_path.ends_with("auth-tokens.json"));
        manager = manager.with_tokens_path("/tmp/tokens.json");
        assert_eq!(manager.tokens_path, "/tmp/tokens.json");
        manager = manager.with_renewal_threshold(Duration::hours(2));
        assert_eq!(manager.renewal_threshold, Duration::hours(2));
        manager = manager.with_browser_profile_dir("");
        assert!(manager.browser_auth.is_none());
        manager = manager.with_browser_profile_dir("/profile");
        assert!(manager.browser_auth.is_some());
        manager.prime_tokens(token_set("a", "b", None));
        assert!(format!("{manager:?}").contains("current_tokens"));
        let (_other_dir, other) = make_manager("https://app.example", false, "/profile");
        assert!(other.browser_auth.is_some());
        let other = other.with_browser_profile_dir("/next");
        assert!(other.browser_auth.is_some());
        let _ = TokenManager::new(
            dir.path()
                .join("new-credentials.json")
                .to_string_lossy()
                .as_ref(),
            "https://app.example",
        );
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("blocker");
        let storage = blocker.join("credentials.json");
        assert!(
            TokenManager::from_resolved(
                storage.to_string_lossy().to_string(),
                String::new(),
                "",
                String::new(),
                false
            )
            .is_err()
        );
    }

    #[test]
    fn poisoned_token_cache_is_reported_as_missing() {
        init_tracing();
        let (_dir, manager) = make_manager("https://app.example", true, "");
        let manager = Arc::new(manager);
        let cloned = Arc::clone(&manager);
        let _ = std::thread::spawn(move || {
            let _lock = cloned.current_tokens.write().expect("lock");
            panic!("poison the token cache");
        })
        .join();
        assert!(manager.get_tokens().is_none());
        manager.prime_tokens(token_set("a", "b", None));
        assert!(manager.get_tokens().is_none());
        assert!(format!("{manager:?}").contains("current_tokens"));
    }

    #[test]
    fn logs_renewal_reasons_and_token_validity() {
        init_tracing();
        init_tracing();
        log_forced_renewal();
        log_no_tokens();
        log_incomplete_tokens();
        log_near_expiry(None, Duration::hours(1));
        log_near_expiry(Some(Utc::now()), Duration::hours(1));
        log_authentication_failure(&Error::Message("boom".into()));
        let far = Utc::now() + Duration::hours(4);
        log_authentication_success(&token_set("a", "b", Some(far)));

        let (dir, manager) = make_manager("https://app.example", true, "");
        let usable = token_set("a", "b", Some(far));
        let near = token_set("a", "b", Some(Utc::now() + Duration::minutes(5)));
        let unusable = token_set("a", "", Some(far));
        manager.log_renewal_reason(None, false);
        manager.log_renewal_reason(None, true);
        manager.log_renewal_reason(Some(&unusable), false);
        manager.log_renewal_reason(Some(&near), false);
        assert!(manager.tokens_need_renewal(None));
        assert!(manager.tokens_need_renewal(Some(&unusable)));
        assert!(!manager.tokens_need_renewal(Some(&usable)));
        assert!(manager.tokens_need_renewal(Some(&near)));
        assert!(!manager.tokens_need_renewal(Some(&token_set("a", "b", None))));

        manager.prime_tokens(usable.clone());
        assert_eq!(
            manager.get_tokens().expect("cached").hg_login,
            usable.hg_login
        );
        let manager = Arc::new(manager);
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        runtime.block_on(async {
            let current = manager.ensure_valid_tokens().await.expect("cached");
            assert_eq!(current.hg_login, "a");
        });
        manager.save_and_notify(&usable);
        let _ = dir;
    }

    /// Writes tokens JSON to disk with private permissions.
    fn write_token_file<T>(path: &Path, value: &T)
    where
        T: Serialize,
    {
        std::fs::write(path, serde_json::to_vec(value).expect("json")).expect("write");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }

    #[test]
    fn headless_profile_requirement_checks_all_guards() {
        init_tracing();
        let (_dir, any) = make_manager("https://app.example", false, "");
        assert!(any.headless_profile_problem_for(false, false).is_ok());
        let (_dir, no_browser) = make_manager("https://app.example", true, "");
        assert!(no_browser.headless_profile_problem_for(true, true).is_ok());
        assert!(no_browser.headless_profile_problem_for(true, false).is_ok());
        let (_dir, empty_profile) = make_manager("https://app.example", false, "");
        assert!(
            empty_profile
                .headless_profile_problem_for(true, false)
                .is_ok()
        );
        let missing = tempfile::tempdir().expect("missing");
        let missing_profile = missing.path().join("profile");
        let (_dir, browser) = make_manager(
            "https://app.example",
            true,
            missing_profile.to_string_lossy().as_ref(),
        );
        assert!(browser.headless_profile_problem_for(true, false).is_err());
        assert!(browser.headless_profile_problem_for(true, true).is_ok());
        assert!(browser.headless_profile_problem_for(false, false).is_ok());
        let profile = tempfile::tempdir().expect("profile");
        std::fs::create_dir_all(profile.path().join("Default")).expect("default");
        std::fs::write(profile.path().join("Default/Cookies"), b"data").expect("cookies");
        let (_dir, with_cookies) = make_manager(
            "https://app.example",
            true,
            profile.path().to_string_lossy().as_ref(),
        );
        assert!(
            with_cookies
                .headless_profile_problem_for(true, false)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn failure_paths_without_credentials() {
        init_tracing();
        let (_dir, manager) = make_manager("https://app.example", true, "");
        assert!(
            manager
                .force_renewal()
                .await
                .expect_err("forced")
                .to_string()
                .contains("no WebAuthn credentials")
        );
        let far = Utc::now() + Duration::hours(4);
        manager.prime_tokens(token_set("x", "", Some(far)));
        assert!(manager.ensure_valid_tokens().await.is_err());
        manager.prime_tokens(token_set("x", "y", Some(Utc::now() + Duration::minutes(5))));
        assert!(manager.ensure_valid_tokens().await.is_err());
        let usable = token_set("x", "y", Some(far));
        manager.prime_tokens(usable.clone());
        let cached = manager.renew_tokens(false).await.expect("cached");
        assert_eq!(cached.hg_login, "x");
        assert!(manager.authenticate_with_webauthn(true).await.is_err());
        assert!(manager.web_authn_first(false).await.is_err());
        let wasted = token_set("a", "b", Some(far));
        assert!(
            manager
                .authenticate_with_current_tokens(Some(&wasted))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn browser_fallback_failures_and_profile_guards() {
        init_tracing();
        let dir = tempfile::tempdir().expect("dir");
        let profile_file = dir.path().join("profile-file");
        std::fs::write(&profile_file, b"not a directory").expect("profile file");
        let (_store, manager) = make_manager(
            "https://app.example",
            false,
            profile_file.to_string_lossy().as_ref(),
        );
        assert!(manager.web_authn_first(false).await.is_err());
        assert!(manager.browser_first(false).await.is_err());
        let (_store2, missing) = make_manager(
            "https://app.example",
            true,
            "/definitely/missing/profile/dir",
        );
        assert!(
            missing
                .authenticate_with_current_tokens_for(true, None)
                .await
                .is_err()
        );
        assert!(!missing.has_webauthn_credentials());
    }

    #[tokio::test]
    async fn browser_fallback_success_and_error_paths() {
        init_tracing();
        let tokens = token_set("fallback", "xsrf", Some(Utc::now() + Duration::hours(4)));
        let (_dir, mut manager) = make_manager("https://app.example", false, "/profile");
        manager.browser_auth =
            Some(BrowserAuth::new("https://app.example").with_test_flow(Ok(tokens.clone())));
        let fallback = manager.web_authn_first(false).await.expect("fallback");
        assert_eq!(fallback.hg_login, "fallback");
        let direct = manager.browser_first(false).await.expect("browser");
        assert_eq!(direct.xsrf_token, "xsrf");
        manager.browser_auth = Some(
            BrowserAuth::new("https://app.example").with_test_flow(Err("fallback failed".into())),
        );
        assert!(manager.web_authn_first(false).await.is_err());
        assert!(manager.browser_first(false).await.is_err());
    }

    #[tokio::test]
    async fn renews_tokens_persists_and_notifies() {
        init_tracing();
        let server = MockServer::start().await;
        mount_login(&server).await;
        let (_dir, manager) = make_manager(&server.uri(), true, "");
        store_credential(&manager);
        let count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&count);
        let manager = Arc::new(manager.with_on_token_renewed(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
        }));
        let renewed = manager.ensure_valid_tokens().await.expect("renew");
        assert_eq!(renewed.hg_login, "renewed-login");
        assert_eq!(renewed.xsrf_token, "renewed-xsrf");
        assert_eq!(count.load(Ordering::SeqCst), 1);
        let saved: Value =
            serde_json::from_slice(&std::fs::read(&manager.tokens_path).expect("read"))
                .expect("json");
        assert_eq!(saved["hg_login"], "renewed-login");
        assert_eq!(saved["origin"], server.uri());

        let cached = manager.ensure_valid_tokens().await.expect("cached");
        assert_eq!(cached.hg_login, "renewed-login");
        assert_eq!(count.load(Ordering::SeqCst), 1);
        let forced = manager.force_renewal().await.expect("forced");
        assert_eq!(forced.hg_login, "renewed-login");
        assert_eq!(count.load(Ordering::SeqCst), 2);

        let stale = token_set("old", "old-xsrf", Some(Utc::now() + Duration::hours(4)));
        let refreshed = manager
            .authenticate_with_current_tokens_for(false, Some(&stale))
            .await
            .expect("current-cookie renewal");
        assert_eq!(refreshed.hg_login, "renewed-login");

        let blocker_dir = tempfile::tempdir().expect("blocker");
        let blocker = blocker_dir.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("blocker");
        let failed_count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&failed_count);
        let (_store, failed) = make_manager(&server.uri(), true, "");
        let mut failed = failed.with_on_token_renewed(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
        });
        failed.tokens_path = blocker.join("tokens.json").to_string_lossy().to_string();
        failed.save_and_notify(&renewed);
        assert_eq!(failed_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn starts_from_persisted_tokens_and_runs_loops() {
        init_tracing();
        let server = MockServer::start().await;
        mount_login(&server).await;
        let (_dir, manager) = make_manager(&server.uri(), true, "");
        store_credential(&manager);
        let mut fresh = token_set(
            "cached",
            "cached-xsrf",
            Some(Utc::now() + Duration::hours(5)),
        );
        fresh.origin = Some(server.uri());
        write_token_file(Path::new(&manager.tokens_path), &fresh);
        let count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&count);
        let manager = Arc::new(manager.with_on_token_renewed(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
        }));
        let ctx = CancellationToken::new();
        manager.start(&ctx).await.expect("start");
        assert_eq!(count.load(Ordering::SeqCst), 1);
        assert_eq!(manager.get_tokens().expect("tokens").hg_login, "cached");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        manager.stop();
        ctx.cancel();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        manager.renewal_loop(cancelled).await;
        manager
            .renewal_loop_with_interval(
                CancellationToken::new(),
                std::time::Duration::from_secs(60),
            )
            .await;
    }

    #[tokio::test]
    async fn start_reports_load_and_authentication_errors() {
        init_tracing();
        let dir = tempfile::tempdir().expect("dir");
        let (_store, manager) = make_manager("https://app.example", true, "");
        std::fs::write(&manager.tokens_path, b"not json").expect("bad tokens");
        std::fs::set_permissions(
            Path::new(&manager.tokens_path),
            std::fs::Permissions::from_mode(0o600),
        )
        .expect("chmod");
        let ctx = CancellationToken::new();
        let manager = Arc::new(manager);
        assert!(manager.start(&ctx).await.is_err());

        let (_store2, manager2) = make_manager("http://127.0.0.1:9", true, "");
        let manager2 = Arc::new(manager2);
        assert!(manager2.start(&ctx).await.is_err());

        let (_store3, mut manager3) = make_manager("https://app.example", true, "");
        let mut fresh = token_set("fresh", "fresh-xsrf", Some(Utc::now() + Duration::hours(5)));
        fresh.origin = Some(manager3.base_url.clone());
        write_token_file(Path::new(&manager3.tokens_path), &fresh);
        manager3.storage_path.clear();
        let manager3 = Arc::new(manager3);
        manager3.start(&ctx).await.expect("cached start");
        ctx.cancel();
        let _ = dir;
    }

    #[tokio::test]
    async fn start_renews_without_loaded_tokens() {
        init_tracing();
        let server = MockServer::start().await;
        mount_login(&server).await;
        let (_dir, manager) = make_manager(&server.uri(), true, "");
        store_credential(&manager);
        let manager = Arc::new(manager);
        let ctx = CancellationToken::new();
        manager.start(&ctx).await.expect("start");
        assert_eq!(
            manager.get_tokens().expect("tokens").hg_login,
            "renewed-login"
        );
        ctx.cancel();
        manager.stop();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    #[tokio::test]
    async fn start_renews_near_expiry_tokens_without_callback() {
        init_tracing();
        let server = MockServer::start().await;
        mount_login(&server).await;
        let (_dir, manager) = make_manager(&server.uri(), true, "");
        store_credential(&manager);
        let mut near = token_set("old", "old-xsrf", Some(Utc::now() + Duration::minutes(5)));
        near.origin = Some(server.uri());
        write_token_file(Path::new(&manager.tokens_path), &near);
        let manager = Arc::new(manager);
        let ctx = CancellationToken::new();
        manager.start(&ctx).await.expect("start");
        assert_eq!(
            manager.get_tokens().expect("tokens").hg_login,
            "renewed-login"
        );
        ctx.cancel();
        manager.stop();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    #[tokio::test]
    async fn renewal_loop_ticks_and_stops() {
        init_tracing();
        let (_dir, manager) = make_manager("https://app.example", true, "");
        let manager = Arc::new(manager);
        let external = CancellationToken::new();
        let task = {
            let manager = Arc::clone(&manager);
            let external = external.clone();
            tokio::spawn(async move {
                manager
                    .renewal_loop_with_interval(external, std::time::Duration::from_millis(1))
                    .await;
            })
        };
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        manager.prime_tokens(token_set("a", "b", Some(Utc::now() + Duration::hours(4))));
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        external.cancel();
        task.await.expect("loop task");
    }

    #[test]
    fn reads_and_writes_token_files_with_validation() {
        init_tracing();
        init_tracing();
        let dir = tempfile::tempdir().expect("dir");
        let (_store, mut manager) = make_manager("https://app.example", true, "");
        manager.tokens_path.clear();
        assert!(manager.save_tokens(&token_set("a", "b", None)).is_err());
        assert!(manager.load_tokens().is_err());

        manager.tokens_path = dir
            .path()
            .join("missing.json")
            .to_string_lossy()
            .to_string();
        assert!(manager.load_tokens().expect("missing").is_none());

        let file = dir.path().join("tokens.json");
        let valid = token_set("a", "b", Some(Utc::now() + Duration::hours(4)));
        write_token_file(&file, &valid);
        manager.tokens_path = file.to_string_lossy().to_string();
        assert_eq!(
            manager
                .load_tokens()
                .expect("valid")
                .expect("some")
                .hg_login,
            "a"
        );

        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(manager.load_tokens().is_err());
        std::fs::write(&file, b"not json").expect("malformed");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        assert!(manager.load_tokens().is_err());

        let mut foreign = valid.clone();
        foreign.origin = Some("https://other.example".into());
        write_token_file(&file, &foreign);
        assert!(manager.load_tokens().is_err());

        let token_dir = dir.path().join("tokens-dir");
        std::fs::create_dir_all(&token_dir).expect("dir");
        std::fs::set_permissions(&token_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod");
        manager.tokens_path = token_dir.to_string_lossy().to_string();
        assert!(manager.load_tokens().is_err());
        assert!(manager.save_tokens(&valid).is_err());

        manager.tokens_path = file.to_string_lossy().to_string();
        let mut unbound = valid.clone();
        unbound.origin = None;
        manager.save_tokens(&unbound).expect("save");
        let saved: Tokens =
            serde_json::from_slice(&std::fs::read(&file).expect("read")).expect("parse");
        assert_eq!(saved.origin.as_deref(), Some("https://app.example"));
        manager.save_tokens(&valid).expect("save preserved");
    }

    #[test]
    fn storage_credential_detection_and_marshal_errors() {
        init_tracing();
        let dir = tempfile::tempdir().expect("dir");
        let (_store, mut manager) = make_manager("https://app.example", true, "");
        manager.storage_path.clear();
        assert!(!manager.has_webauthn_credentials());
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("blocker");
        manager.storage_path = blocker
            .join("credentials.json")
            .to_string_lossy()
            .to_string();
        assert!(!manager.has_webauthn_credentials());
        let bad = dir.path().join("bad.json");
        std::fs::write(&bad, b"not json").expect("bad");
        std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        manager.storage_path = bad.to_string_lossy().to_string();
        assert!(!manager.has_webauthn_credentials());
        let (_store2, valid) = make_manager("https://app.example", true, "");
        store_credential(&valid);
        assert!(valid.has_webauthn_credentials());
        let empty_path = dir.path().join("empty-credentials.json");
        write_token_file(
            &empty_path,
            &crate::models::StoredCredentials {
                version: 1,
                credentials: Vec::new(),
                updated_at: None,
            },
        );
        manager.storage_path = empty_path.to_string_lossy().to_string();
        assert!(!manager.has_webauthn_credentials());
    }
}
