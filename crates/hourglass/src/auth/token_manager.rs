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

type TokenCallback = Arc<dyn Fn(&Tokens) + Send + Sync>;
type ErrorCallback = Arc<dyn Fn(&str) + Send + Sync>;

/// Handles automatic token renewal using `WebAuthn` and the optional browser
/// profile fallback.
pub struct TokenManager {
    authenticator: Authenticator,
    browser_auth: Option<BrowserAuth>,
    storage_path: String,
    tokens_path: String,
    base_url: String,
    browser_profile_dir: String,
    current_tokens: RwLock<Option<Tokens>>,
    renew_mu: tokio::sync::Mutex<()>,
    on_token_renewed: Option<TokenCallback>,
    on_error: Option<ErrorCallback>,
    renewal_threshold: Duration,
    stop_token: CancellationToken,
}

impl std::fmt::Debug for TokenManager {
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
            .field("on_error", &self.on_error.is_some())
            .field("renewal_threshold", &self.renewal_threshold)
            .field("stop_token", &self.stop_token.is_cancelled())
            .finish()
    }
}

fn resolve_storage_path(storage_path: &str) -> String {
    if !storage_path.is_empty() {
        return storage_path.to_string();
    }
    if let Ok(from_env) = std::env::var("WEBAUTHN_CREDENTIALS_PATH") {
        if !from_env.is_empty() {
            return from_env;
        }
    }
    let Ok(home) = std::env::var("HOME") else {
        return storage_path.to_string();
    };
    Path::new(&home)
        .join(".hourglass-cli")
        .join("webauthn-credentials.json")
        .to_string_lossy()
        .to_string()
}

fn resolve_tokens_path(storage_path: &str) -> String {
    if let Ok(from_env) = std::env::var("WEBAUTHN_TOKENS_PATH") {
        if !from_env.is_empty() {
            return from_env;
        }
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

fn browser_profile_has_cookie_store(profile_dir: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(profile_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name != "Default" && !name.starts_with("Profile ") {
            continue;
        }
        for relative in ["Cookies", "Network/Cookies"] {
            let path = entry.path().join(relative);
            if let Ok(metadata) = std::fs::metadata(&path) {
                if metadata.is_file() && metadata.len() > 0 {
                    return true;
                }
            }
        }
    }
    false
}

impl TokenManager {
    pub fn new(storage_path: &str, base_url: &str) -> Result<Self> {
        let storage_path = resolve_storage_path(storage_path);
        let tokens_path = resolve_tokens_path(&storage_path);
        let browser_profile_dir = std::env::var("CHROME_PROFILE_DIR").unwrap_or_default();
        let base_url = normalize_web_authn_base_url(base_url);
        let authenticator = Authenticator::new(&storage_path, &base_url)?;
        let is_headless = is_headless_environment();
        if is_headless {
            tracing::info!(
                storage_path = %storage_path,
                "detected headless environment, disabling browser authentication"
            );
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
            on_error: None,
            renewal_threshold: Duration::hours(1),
            stop_token: CancellationToken::new(),
        };
        tracing::info!(
            tokens_path = %tm.tokens_path,
            storage_path = %tm.storage_path,
            headless = is_headless,
            has_browser_auth = tm.browser_auth.is_some(),
            browser_profile_dir = %tm.browser_profile_dir,
            "token manager initialized"
        );
        Ok(tm)
    }

    #[must_use]
    pub fn with_tokens_path(mut self, path: &str) -> Self {
        if !path.is_empty() {
            self.tokens_path = path.to_string();
        }
        self
    }

    #[must_use]
    pub const fn with_renewal_threshold(mut self, threshold: Duration) -> Self {
        self.renewal_threshold = threshold;
        self
    }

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

    #[must_use]
    pub fn with_on_token_renewed<F>(mut self, callback: F) -> Self
    where
        F: Fn(&Tokens) + Send + Sync + 'static,
    {
        self.on_token_renewed = Some(Arc::new(callback));
        self
    }

    #[must_use]
    pub fn with_on_error<F>(mut self, callback: F) -> Self
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        self.on_error = Some(Arc::new(callback));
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
            if still_valid {
                if let Some(callback) = &self.on_token_renewed {
                    callback(&tokens);
                }
            }
        }
        let manager = Arc::clone(self);
        let external = ctx.clone();
        tokio::spawn(async move {
            manager.renewal_loop(external).await;
        });
        Ok(())
    }

    pub fn stop(&self) {
        self.stop_token.cancel();
    }

    #[must_use]
    pub fn get_tokens(&self) -> Option<Tokens> {
        self.current_tokens.read().ok()?.clone()
    }

    pub fn prime_tokens(&self, tokens: Tokens) {
        self.set_tokens(tokens);
    }

    fn set_tokens(&self, tokens: Tokens) {
        if let Ok(mut current) = self.current_tokens.write() {
            *current = Some(tokens);
        }
    }

    fn tokens_need_renewal(&self, tokens: Option<&Tokens>) -> bool {
        let Some(tokens) = tokens else {
            return true;
        };
        if !tokens.is_usable() {
            return true;
        }
        tokens.is_near_expiry(self.renewal_threshold, Utc::now())
    }

    pub async fn ensure_valid_tokens(&self) -> Result<Tokens> {
        let tokens = self.get_tokens();
        if let Some(tokens) = &tokens {
            tracing::debug!(
                expires_at = ?tokens.expires_at,
                threshold = ?self.renewal_threshold,
                "checking token validity"
            );
        }
        if !self.tokens_need_renewal(tokens.as_ref()) {
            tracing::debug!(expires_at = ?tokens.as_ref().and_then(|t| t.expires_at), "tokens still valid, no renewal needed");
            return tokens.ok_or_else(|| Error::Message("tokens unavailable".into()));
        }
        self.renew_tokens(false).await
    }

    pub async fn force_renewal(&self) -> Result<Tokens> {
        self.renew_tokens(true).await
    }

    async fn renew_tokens(&self, force: bool) -> Result<Tokens> {
        let _guard = self.renew_mu.lock().await;
        let tokens = self.get_tokens();
        if !force && !self.tokens_need_renewal(tokens.as_ref()) {
            tracing::debug!("tokens refreshed by another task");
            return tokens.ok_or_else(|| Error::Message("tokens unavailable".into()));
        }
        match (&tokens, force) {
            (_, true) => tracing::warn!("forcing authentication token renewal"),
            (None, false) => tracing::info!("no tokens available, attempting authentication"),
            (Some(tokens), false) if !tokens.is_usable() => {
                tracing::warn!("persisted tokens are incomplete, re-authenticating");
            }
            (Some(tokens), false) => tracing::info!(
                expires_at = ?tokens.expires_at,
                threshold = ?self.renewal_threshold,
                "tokens near expiry or expired, renewing"
            ),
        }
        let new_tokens = match self.authenticate_with_current_tokens(tokens.as_ref()).await {
            Ok(tokens) => tokens,
            Err(err) => {
                tracing::error!(error = %err, "authentication failed");
                if let Some(callback) = &self.on_error {
                    callback(&err.to_string());
                }
                return Err(err);
            }
        };
        tracing::info!(expires_at = ?new_tokens.expires_at, "authentication successful, updating tokens");
        self.set_tokens(new_tokens.clone());
        if let Err(err) = self.save_tokens(&new_tokens) {
            tracing::error!(path = %self.tokens_path, error = %err, "CRITICAL: failed to persist authentication tokens");
        } else {
            tracing::info!(path = %self.tokens_path, "tokens persisted successfully");
        }
        if let Some(callback) = &self.on_token_renewed {
            callback(&new_tokens);
        }
        Ok(new_tokens)
    }

    async fn authenticate_with_current_tokens(&self, current: Option<&Tokens>) -> Result<Tokens> {
        let has_credentials = self.has_webauthn_credentials();
        tracing::info!(
            has_browser_auth = self.browser_auth.is_some(),
            has_credentials = has_credentials,
            prefer_webauthn = has_credentials,
            "attempting authentication fallback"
        );
        self.headless_profile_problem(has_credentials)?;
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

    fn headless_profile_problem(&self, has_credentials: bool) -> Result<()> {
        if !is_headless_environment()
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

    #[expect(
        clippy::integer_division_remainder_used,
        reason = "tokio::select! expansion performs integer division"
    )]
    async fn renewal_loop(&self, external: CancellationToken) {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(300));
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

    #[must_use]
    pub fn has_webauthn_credentials(&self) -> bool {
        if self.storage_path.is_empty() {
            return false;
        }
        let Ok(storage) = Storage::new(&self.storage_path) else {
            return false;
        };
        let Ok(credentials) = storage.load() else {
            return false;
        };
        !credentials.credentials.is_empty()
    }

    pub fn save_tokens(&self, tokens: &Tokens) -> Result<()> {
        if self.tokens_path.is_empty() {
            return Err(Error::Message("tokens path is not configured".into()));
        }
        tracing::info!(
            path = %self.tokens_path,
            expires_at = ?tokens.expires_at,
            hglogin_present = !tokens.hg_login.is_empty(),
            xsrf_present = !tokens.xsrf_token.is_empty(),
            "saving tokens to disk"
        );
        let mut persisted = tokens.clone();
        if persisted.origin.is_none() {
            persisted.origin = Some(self.base_url.clone());
        }
        let data = serde_json::to_vec(&persisted)
            .map_err(|err| Error::Message(format!("failed to marshal tokens: {err}")))?;
        write_private_atomic(Path::new(&self.tokens_path), &data)
            .map_err(|err| Error::Message(format!("failed to write tokens file: {err}")))?;
        tracing::info!(path = %self.tokens_path, "tokens saved successfully");
        Ok(())
    }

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
