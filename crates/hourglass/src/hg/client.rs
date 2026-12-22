use std::sync::{Arc, RwLock};

use reqwest::Method;
use serde::de::DeserializeOwned;
use tokio_util::sync::CancellationToken;

use crate::auth::token_manager::TokenManager;
use crate::hg::blocklist::BlocklistPolicy;
use crate::models::{
    AVAttendant, CheckRule, DEFAULT_NOTIFICATION_TYPES, Meeting, Notification, PrivilegeAssignment,
    User, UsersResponse, WMAssignment, WeekendNotification,
};
use crate::session::checked_base;
use crate::{Error, Result, Tokens, XSRF_HEADER};

/// Fallback Hourglass web origin when the API base URL cannot be parsed.
const DEFAULT_SITE_URL: &str = "https://app.hourglass-app.com";
/// Default Hourglass API base URL.
const DEFAULT_API_URL: &str = "https://app.hourglass-app.com/api/v0.2";

/// In-memory copy of the cookies and XSRF token used for requests.
#[derive(Debug, Clone, Default)]
struct TokenState {
    /// Value of the `hglogin` session cookie.
    hg_login: String,
    /// Value of the XSRF header token.
    xsrf_token: String,
}

/// Validates and normalizes a site/API base URL to an API prefix.
pub fn normalize_api_base_url(base_url: &str) -> Result<String> {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(DEFAULT_API_URL.to_string());
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|err| Error::Message(format!("invalid base URL `{base_url}`: {err}")))?;
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(Error::Message(format!(
            "base URL `{base_url}` must not carry a query or fragment"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(Error::Message(format!(
            "base URL `{base_url}` must not carry credentials"
        )));
    }
    let origin = parsed.origin().ascii_serialization();
    let origin = checked_base(&origin)?;
    let path = parsed.path().trim_end_matches('/');
    if path.is_empty() {
        Ok(format!("{origin}/api/v0.2"))
    } else if path == "/api/v0.2" {
        Ok(format!("{origin}{path}"))
    } else {
        Err(Error::Message(format!(
            "base URL `{base_url}` must be the site origin or its /api/v0.2 prefix"
        )))
    }
}

/// Authenticated Hourglass API client used by the daemon and CLI.
pub struct Client {
    /// HTTP client with redirects disabled and a fixed request timeout.
    http: reqwest::Client,
    /// Normalized API base URL including the `/api/v0.2` prefix.
    base_url: String,
    /// Current session tokens shared with the token manager.
    tokens: Arc<RwLock<TokenState>>,
    /// Optional WebAuthn token manager for automatic renewal.
    token_manager: Option<Arc<TokenManager>>,
    /// Optional override path for persisted WebAuthn tokens.
    webauthn_tokens_path: String,
    /// Optional browser profile directory used for WebAuthn login.
    browser_profile_dir: String,
    /// Policy gating outgoing requests.
    blocklist: BlocklistPolicy,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("http", &"reqwest::Client")
            .field("base_url", &self.base_url)
            .field("tokens", &"redacted")
            .field("token_manager", &self.token_manager.is_some())
            .field("webauthn_tokens_path", &self.webauthn_tokens_path)
            .field("browser_profile_dir", &self.browser_profile_dir)
            .field("blocklist", &self.blocklist)
            .finish()
    }
}

impl Client {
    /// Creates a client with the default API URL and no token manager.
    #[must_use]
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default();
        Self {
            http,
            base_url: DEFAULT_API_URL.to_string(),
            tokens: Arc::new(RwLock::new(TokenState::default())),
            token_manager: None,
            webauthn_tokens_path: String::new(),
            browser_profile_dir: String::new(),
            blocklist: BlocklistPolicy::default(),
        }
    }

    /// Creates a client bound to a validated site or API base URL.
    pub fn with_base(base_url: &str) -> Result<Self> {
        let mut client = Self::new();
        client.set_base_url(base_url)?;
        Ok(client)
    }

    /// Validates and replaces the API base URL.
    pub fn set_base_url(&mut self, base_url: &str) -> Result<()> {
        self.base_url = normalize_api_base_url(base_url)?;
        Ok(())
    }

    /// Returns the normalized API base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns the site origin derived from the API base URL, or the default site.
    #[must_use]
    pub fn web_origin(&self) -> String {
        url::Url::parse(&self.base_url).map_or_else(
            |_| DEFAULT_SITE_URL.to_string(),
            |url| url.origin().ascii_serialization(),
        )
    }

    /// Replaces the outgoing request blocklist policy.
    pub const fn set_blocklist(&mut self, policy: BlocklistPolicy) {
        self.blocklist = policy;
    }

    /// Sets the path used to persist WebAuthn tokens.
    pub fn set_webauthn_tokens_path(&mut self, path: &str) {
        self.webauthn_tokens_path = path.to_string();
    }

    /// Sets the browser profile directory used for WebAuthn login.
    pub fn set_browser_profile_dir(&mut self, dir: &str) {
        self.browser_profile_dir = dir.to_string();
    }

    /// Updates the `hglogin` session cookie value.
    pub fn set_hg_login(&self, hg_login: &str) {
        if let Ok(mut tokens) = self.tokens.write() {
            tokens.hg_login = hg_login.to_string();
        }
    }

    /// Updates the XSRF header token.
    pub fn set_xsrf_token(&self, xsrf_token: &str) {
        if let Ok(mut tokens) = self.tokens.write() {
            tokens.xsrf_token = xsrf_token.to_string();
        }
    }

    /// Updates both XSRF and session tokens together.
    pub fn set_tokens(&self, xsrf_token: &str, hg_login: &str) {
        self.set_xsrf_token(xsrf_token);
        self.set_hg_login(hg_login);
    }

    /// Returns a copy of the current session tokens.
    fn token_snapshot(&self) -> TokenState {
        self.tokens.read().map_or_default(|tokens| tokens.clone())
    }

    /// Copies renewed tokens into the shared request state.
    fn update_tokens(&self, tokens: &Tokens) {
        if let Ok(mut state) = self.tokens.write() {
            state.hg_login.clone_from(&tokens.hg_login);
            state.xsrf_token.clone_from(&tokens.xsrf_token);
        }
    }

    /// Loads tokens from a private JSON file bound to this origin and checks expiry.
    pub fn load_tokens_from_file(&self, path: &str) -> Result<()> {
        let raw = crate::fs_util::read_private_string(std::path::Path::new(path))
            .map_err(|err| Error::Message(format!("failed to read tokens file: {err}")))?;
        let tokens: Tokens = serde_json::from_str(&raw)
            .map_err(|err| Error::Message(format!("failed to parse tokens: {err}")))?;
        let parsed = url::Url::parse(&self.base_url)
            .map_err(|err| Error::Message(format!("invalid base URL: {err}")))?;
        let origin = parsed.origin().ascii_serialization();
        if tokens.origin.as_deref() != Some(origin.as_str()) {
            return Err(Error::Message(
                "tokens file is not bound to this Hourglass origin".into(),
            ));
        }
        if tokens.is_expired(chrono::Utc::now()) {
            return Err(Error::Message("tokens have expired".into()));
        }
        self.set_tokens(&tokens.xsrf_token, &tokens.hg_login);
        Ok(())
    }

    /// Configures the WebAuthn token manager, wiring renewal callbacks and priming existing tokens.
    pub fn enable_webauthn(&mut self, credentials_path: &str) -> Result<()> {
        let mut manager = TokenManager::new(credentials_path, &self.base_url)
            .map_err(|err| Error::Message(format!("failed to create token manager: {err}")))?;
        if !self.webauthn_tokens_path.is_empty() {
            manager = manager.with_tokens_path(&self.webauthn_tokens_path);
        }
        if !self.browser_profile_dir.is_empty() {
            manager = manager.with_browser_profile_dir(&self.browser_profile_dir);
        }
        let tokens_state = Arc::clone(&self.tokens);
        manager = manager.with_on_token_renewed(move |tokens| {
            if let Ok(mut state) = tokens_state.write() {
                state.hg_login.clone_from(&tokens.hg_login);
                state.xsrf_token.clone_from(&tokens.xsrf_token);
            }
        });
        let snapshot = self.token_snapshot();
        if !snapshot.hg_login.is_empty() && !snapshot.xsrf_token.is_empty() {
            manager.prime_tokens(Tokens {
                hg_login: snapshot.hg_login,
                xsrf_token: snapshot.xsrf_token,
                expires_at: Some(chrono::Utc::now() - chrono::Duration::seconds(1)),
                origin: Some(self.web_origin()),
            });
        }
        self.token_manager = Some(Arc::new(manager));
        Ok(())
    }

    /// Starts the token manager background task if one is configured.
    pub async fn start_token_manager(self: &Arc<Self>, ctx: &CancellationToken) -> Result<()> {
        let Some(manager) = &self.token_manager else {
            return Ok(());
        };
        manager.start(ctx).await
    }

    /// Stops the token manager background task if one is configured.
    pub fn stop_token_manager(&self) {
        if let Some(manager) = &self.token_manager {
            manager.stop();
        }
    }

    /// Ensures tokens are valid through the token manager and updates request state.
    pub async fn ensure_valid_tokens(&self) -> Result<Tokens> {
        let Some(manager) = &self.token_manager else {
            return Err(Error::Message("webauthn authentication not enabled".into()));
        };
        let tokens = manager.ensure_valid_tokens().await?;
        self.update_tokens(&tokens);
        Ok(tokens)
    }

    /// Loads persisted token-manager tokens, primes the manager and updates request state.
    pub fn load_persisted_auth_tokens(&self) -> Result<()> {
        let Some(manager) = &self.token_manager else {
            return Ok(());
        };
        let Some(tokens) = manager.load_tokens()? else {
            return Ok(());
        };
        manager.prime_tokens(tokens.clone());
        self.update_tokens(&tokens);
        Ok(())
    }

    /// Renews tokens through the manager when WebAuthn is enabled.
    async fn ensure_auth(&self) -> Result<()> {
        let Some(manager) = &self.token_manager else {
            return Ok(());
        };
        let tokens = manager
            .ensure_valid_tokens()
            .await
            .map_err(|err| Error::Message(format!("failed to ensure authentication: {err}")))?;
        self.update_tokens(&tokens);
        Ok(())
    }

    /// Builds and sends one request after applying the blocklist and auth headers.
    async fn do_once(
        &self,
        method: Method,
        raw_url: &str,
        body: Option<&[u8]>,
        after_renewal: bool,
    ) -> Result<reqwest::Response> {
        let parsed = url::Url::parse(raw_url)
            .map_err(|err| Error::Message(format!("failed to create request: {err}")))?;
        self.blocklist
            .check(method.as_str(), parsed.path(), parsed.query().unwrap_or(""))?;
        let snapshot = self.token_snapshot();
        let mut request = self
            .http
            .request(method, raw_url)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json");
        if !snapshot.xsrf_token.is_empty() {
            request = request.header(XSRF_HEADER, snapshot.xsrf_token);
        }
        if !snapshot.hg_login.is_empty() {
            request = request.header(
                reqwest::header::COOKIE,
                format!("hglogin={}", snapshot.hg_login),
            );
        }
        if let Some(body) = body {
            request = request.body(body.to_vec());
        }
        request.send().await.map_err(|err| {
            if after_renewal {
                Error::Message(format!(
                    "failed to execute request after forced token renewal: {err}"
                ))
            } else {
                Error::Message(format!("failed to execute request: {err}"))
            }
        })
    }

    /// Sends an authenticated request, forcing token renewal once on HTTP 401.
    pub(crate) async fn do_authenticated(
        &self,
        method: Method,
        raw_url: &str,
        body: Option<&[u8]>,
    ) -> Result<reqwest::Response> {
        self.ensure_auth().await?;
        let response = self.do_once(method.clone(), raw_url, body, false).await?;
        if response.status().as_u16() != 401 {
            return Ok(response);
        }
        let Some(manager) = self.token_manager.as_ref() else {
            return Ok(response);
        };
        let response_body = response.text().await.unwrap_or_default();
        let tokens = manager.force_renewal().await.map_err(|err| {
            Error::Message(format!(
                "authentication rejected by Hourglass and forced renewal failed: {err} (body: {})",
                crate::redact::text(&response_body)
            ))
        })?;
        self.update_tokens(&tokens);
        self.do_once(method, raw_url, body, true).await
    }

    /// Fetches a JSON resource and decodes it, redacting error bodies.
    pub(crate) async fn get_json<T>(&self, raw_url: &str) -> Result<T>
    where
        T: DeserializeOwned,
    {
        let response = self.do_authenticated(Method::GET, raw_url, None).await?;
        let status = response.status();
        if status.as_u16() != 200 {
            let body = response.text().await.unwrap_or_default();
            return Err(Error::Message(format!(
                "unexpected status code: {}, body: {}",
                status.as_u16(),
                crate::redact::text(&body)
            )));
        }
        response
            .json::<T>()
            .await
            .map_err(|err| Error::Message(format!("failed to decode response: {err}")))
    }

    /// Fetches all congregation users.
    pub async fn get_users(&self) -> Result<Vec<User>> {
        let response: UsersResponse = self
            .get_json(&format!("{}/fsreport/users", self.base_url))
            .await?;
        Ok(response.users)
    }

    /// Fetches AV attendant slots between two ISO dates.
    pub async fn get_av_attendants(&self, start: &str, end: &str) -> Result<Vec<AVAttendant>> {
        self.get_json(&format!(
            "{}/scheduling/av_attendant/{start}_{end}",
            self.base_url
        ))
        .await
    }

    /// Fetches midweek meetings for a congregation and date range without substitutes.
    pub async fn get_meetings(&self, start: &str, end: &str, lgroup: i64) -> Result<Vec<Meeting>> {
        self.get_json(&format!(
            "{}/scheduling/mm/meeting/{start}_{end}?lgroup={lgroup}&no_subs=true",
            self.base_url
        ))
        .await
    }

    /// Fetches notifications of one type between two ISO dates.
    pub async fn get_notifications(
        &self,
        start: &str,
        end: &str,
        notification_type: &str,
    ) -> Result<Vec<Notification>> {
        if notification_type.is_empty() {
            return Err(Error::Message("notification type is required".into()));
        }
        self.get_json(&format!(
            "{}/scheduling/notifications/{start}_{end}/{notification_type}",
            self.base_url
        ))
        .await
    }

    /// Fetches notifications for the requested types, defaulting to all known types.
    pub async fn get_notifications_by_types(
        &self,
        start: &str,
        end: &str,
        types: &[String],
    ) -> Result<Vec<Notification>> {
        let defaults: Vec<String> = DEFAULT_NOTIFICATION_TYPES
            .iter()
            .map(ToString::to_string)
            .collect();
        let chosen: &[String] = if types.is_empty() { &defaults } else { types };
        let mut all = Vec::new();
        for notification_type in chosen {
            let mut rows = self
                .get_notifications(start, end, notification_type)
                .await
                .map_err(|err| {
                    Error::Message(format!("notifications type {notification_type}: {err}"))
                })?;
            all.append(&mut rows);
        }
        Ok(all)
    }

    /// Fetches weekend meeting assignments between two ISO dates.
    pub async fn get_wm(&self, start: &str, end: &str) -> Result<Vec<WMAssignment>> {
        self.get_json(&format!("{}/scheduling/wm/{start}_{end}", self.base_url))
            .await
    }

    /// Fetches field ministry weekend notifications between two ISO dates.
    pub async fn get_weekend_notifications(
        &self,
        start: &str,
        end: &str,
    ) -> Result<Vec<WeekendNotification>> {
        self.get_json(&format!(
            "{}/scheduling/notifications/{start}_{end}/fm",
            self.base_url
        ))
        .await
    }

    /// Fetches privilege assignments.
    pub async fn get_privileges(&self) -> Result<Vec<PrivilegeAssignment>> {
        self.get_json(&format!("{}/privileges", self.base_url))
            .await
    }

    /// Fetches check rules.
    pub async fn get_check_rules(&self) -> Result<Vec<CheckRule>> {
        self.get_json(&format!("{}/check-rules", self.base_url))
            .await
    }

    /// Fetches a date range and returns the AV attendant slot with the given id.
    pub async fn find_av_attendant_by_id(
        &self,
        id: i64,
        start: &str,
        end: &str,
        lgroup: i64,
    ) -> Result<AVAttendant> {
        let rows: Vec<AVAttendant> = self
            .get_json(&format!(
                "{}/scheduling/av_attendant/{start}_{end}?lgroup={lgroup}",
                self.base_url
            ))
            .await?;
        rows.into_iter()
            .find(|row| row.id == id)
            .ok_or_else(|| Error::Message(format!("unknown slot id {id} in range {start}..{end}")))
    }

    /// Writes the assignee for one AV attendant slot and returns the updated row.
    pub async fn save_av_attendant_assignee(
        &self,
        row: &AVAttendant,
        lgroup: i64,
    ) -> Result<AVAttendant> {
        if row.id == 0 {
            return Err(Error::Message("assignment id is required".into()));
        }
        let payload = serde_json::json!({
            "id": row.id,
            "date": row.date,
            "type": row.kind,
            "assignee": row.assignee,
            "slot": row.slot,
        });
        let raw = serde_json::to_vec(&payload).unwrap_or_default();
        let response = self
            .do_authenticated(
                Method::PUT,
                &format!(
                    "{}/scheduling/av_attendant/{}?lgroup={lgroup}",
                    self.base_url, row.id
                ),
                Some(&raw),
            )
            .await?;
        let status = response.status();
        if status.as_u16() != 200 {
            let body = response.text().await.unwrap_or_default();
            return Err(Error::Message(format!(
                "unexpected status code: {}, body: {}",
                status.as_u16(),
                crate::redact::text(&body)
            )));
        }
        response
            .json::<AVAttendant>()
            .await
            .map_err(|err| Error::Message(format!("failed to decode response: {err}")))
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use chrono::Duration as ChronoDuration;
    use tempfile::TempDir;
    use tokio_util::sync::CancellationToken;
    use wiremock::matchers::{header, method, path, path_regex};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::auth::storage::{Storage, generate_credential, generate_user_id};
    use crate::models::StoredCredentials;

    fn write_private(path: &Path, data: &[u8]) {
        crate::fs_util::write_private_atomic(path, data).expect("write private file");
    }

    fn token_file(dir: &TempDir, name: &str, tokens: &Tokens) -> PathBuf {
        let path = dir.path().join(name);
        write_private(&path, &serde_json::to_vec(tokens).expect("encode tokens"));
        path
    }

    fn profile_file(dir: &TempDir) -> String {
        let path = dir.path().join("profile-file");
        std::fs::write(&path, b"x").expect("write profile file");
        path.to_string_lossy().into_owned()
    }

    fn closed_port_url() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        format!("http://127.0.0.1:{port}/")
    }

    fn poison_tokens(client: &Client) {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = client.tokens.write().expect("write lock");
            panic!("poison token lock");
        }));
        let _ = outcome.expect_err("poison panics");
    }

    fn write_credential_store(dir: &TempDir) -> String {
        let path = dir.path().join("webauthn-credentials.json");
        let credential =
            generate_credential(crate::RP_ID, &generate_user_id(), "Tester").expect("credential");
        let mut store = StoredCredentials {
            version: 1,
            credentials: vec![credential],
            updated_at: Some(chrono::Utc::now()),
        };
        Storage::new(&path)
            .expect("storage")
            .save(&mut store)
            .expect("save store");
        path.to_string_lossy().into_owned()
    }

    async fn mount_webauthn_login(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path("/api/v0.2/auth/webauthn/login/begin"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "publicKey": {"challenge": "Y2hhbGxlbmdl", "timeout": 60000, "rpId": "hourglass-app.com"}
            })))
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/v0.2/auth/webauthn/login/finish"))
            .respond_with(
                ResponseTemplate::new(200)
                    .append_header("set-cookie", "hglogin=fresh-login; Path=/")
                    .append_header("set-cookie", format!("{XSRF_HEADER}=fresh-xsrf; Path=/")),
            )
            .mount(server)
            .await;
    }

    fn prime_manager(client: &Client, expires_at: chrono::DateTime<chrono::Utc>) {
        let manager = client.token_manager.as_ref().expect("manager");
        manager.prime_tokens(Tokens {
            hg_login: "old-login".into(),
            xsrf_token: "old-xsrf".into(),
            expires_at: Some(expires_at),
            origin: Some(client.web_origin()),
        });
    }

    #[test]
    fn normalizes_and_validates_base_urls() {
        assert_eq!(normalize_api_base_url("").expect("empty"), DEFAULT_API_URL);
        assert_eq!(
            normalize_api_base_url("https://app.hourglass-app.com/").expect("site"),
            "https://app.hourglass-app.com/api/v0.2"
        );
        assert_eq!(
            normalize_api_base_url("https://app.hourglass-app.com/api/v0.2/").expect("api"),
            "https://app.hourglass-app.com/api/v0.2"
        );
        assert_eq!(
            normalize_api_base_url("http://127.0.0.1:9").expect("loopback"),
            "http://127.0.0.1:9/api/v0.2"
        );
        for invalid in [
            "not a url",
            "https://app.hourglass-app.com?x=1",
            "https://app.hourglass-app.com#frag",
            "https://user@app.hourglass-app.com",
            "https://:pass@app.hourglass-app.com",
            "https://app.hourglass-app.com/other",
            "https://evil.example",
        ] {
            normalize_api_base_url(invalid).expect_err(invalid);
        }
        let err = normalize_api_base_url("https://user@app.hourglass-app.com").expect_err("user");
        assert!(err.to_string().contains("credentials"), "{err}");
        let err =
            normalize_api_base_url("https://:pw@app.hourglass-app.com").expect_err("empty user");
        assert!(err.to_string().contains("credentials"), "{err}");
    }

    #[test]
    fn client_accessors_debug_and_default() {
        let mut client = Client::new();
        assert_eq!(client.base_url(), DEFAULT_API_URL);
        assert_eq!(client.web_origin(), DEFAULT_SITE_URL);
        assert_eq!(Client::default().base_url(), DEFAULT_API_URL);
        assert_eq!(
            Client::with_base("https://app.hourglass-app.com")
                .expect("base")
                .base_url(),
            DEFAULT_API_URL
        );
        Client::with_base("bad").expect_err("bad base");
        client.set_base_url("bad").expect_err("bad base");
        client
            .set_base_url("https://app.hourglass-app.com")
            .expect("set");
        client.set_hg_login("login");
        client.set_xsrf_token("xsrf");
        let snapshot = client.token_snapshot();
        assert_eq!(snapshot.hg_login, "login");
        assert_eq!(snapshot.xsrf_token, "xsrf");
        client.set_tokens("new-xsrf", "new-login");
        let updated = client.token_snapshot();
        assert_eq!(updated.hg_login, "new-login");
        assert_eq!(updated.xsrf_token, "new-xsrf");
        client.update_tokens(&Tokens {
            hg_login: "renewed".into(),
            xsrf_token: "renewed-xsrf".into(),
            ..Tokens::default()
        });
        assert_eq!(client.token_snapshot().hg_login, "renewed");
        client.set_webauthn_tokens_path("/tmp/tokens");
        client.set_browser_profile_dir("/tmp/profile");
        client.set_blocklist(BlocklistPolicy {
            allow_send: true,
            ..BlocklistPolicy::default()
        });
        assert_eq!(client.webauthn_tokens_path, "/tmp/tokens");
        assert_eq!(client.browser_profile_dir, "/tmp/profile");
        let debug = format!("{client:?}");
        assert!(debug.contains("redacted"), "{debug}");
        assert!(!debug.contains("renewed"), "{debug}");
        client.base_url = "not a url".into();
        assert_eq!(client.web_origin(), DEFAULT_SITE_URL);
    }

    #[test]
    fn poisoned_token_lock_is_tolerated() {
        let client = Client::new();
        poison_tokens(&client);
        client.set_hg_login("login");
        client.set_xsrf_token("xsrf");
        client.set_tokens("a", "b");
        client.update_tokens(&Tokens {
            hg_login: "x".into(),
            xsrf_token: "y".into(),
            ..Tokens::default()
        });
        assert_eq!(client.token_snapshot().hg_login, "");
    }

    #[test]
    fn load_tokens_from_file_validates_input() {
        let dir = tempfile::tempdir().expect("tempdir");
        let client = Client::new();
        let missing = dir.path().join("missing.json");
        let err = client
            .load_tokens_from_file(&missing.to_string_lossy())
            .expect_err("missing");
        assert!(err.to_string().contains("failed to read"), "{err}");
        let invalid = dir.path().join("invalid.json");
        write_private(&invalid, b"not-json");
        let err = client
            .load_tokens_from_file(&invalid.to_string_lossy())
            .expect_err("invalid");
        assert!(err.to_string().contains("failed to parse"), "{err}");
        let mut bad_base = Client::new();
        bad_base.base_url = "not a url".into();
        let valid = token_file(
            &dir,
            "valid.json",
            &Tokens {
                hg_login: "login".into(),
                xsrf_token: "xsrf".into(),
                origin: Some("https://app.hourglass-app.com".into()),
                expires_at: Some(chrono::Utc::now() + ChronoDuration::hours(8)),
            },
        );
        let err = bad_base
            .load_tokens_from_file(&valid.to_string_lossy())
            .expect_err("base");
        assert!(err.to_string().contains("invalid base URL"), "{err}");
        let mismatch = token_file(
            &dir,
            "mismatch.json",
            &Tokens {
                hg_login: "login".into(),
                xsrf_token: "xsrf".into(),
                origin: Some("https://evil.example".into()),
                expires_at: None,
            },
        );
        let err = client
            .load_tokens_from_file(&mismatch.to_string_lossy())
            .expect_err("origin");
        assert!(err.to_string().contains("not bound"), "{err}");
        let expired = token_file(
            &dir,
            "expired.json",
            &Tokens {
                hg_login: "login".into(),
                xsrf_token: "xsrf".into(),
                origin: Some("https://app.hourglass-app.com".into()),
                expires_at: Some(chrono::Utc::now() - ChronoDuration::hours(1)),
            },
        );
        let err = client
            .load_tokens_from_file(&expired.to_string_lossy())
            .expect_err("expired");
        assert!(err.to_string().contains("expired"), "{err}");
        client
            .load_tokens_from_file(&valid.to_string_lossy())
            .expect("valid");
        assert_eq!(client.token_snapshot().hg_login, "login");
        assert_eq!(client.token_snapshot().xsrf_token, "xsrf");
    }

    #[test]
    fn enable_webauthn_configures_manager_variants() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = tempfile::NamedTempFile::new().expect("file");
        let bad_path = file.path().join("creds.json");
        let mut bad = Client::new();
        let err = bad
            .enable_webauthn(&bad_path.to_string_lossy())
            .expect_err("bad path");
        assert!(
            err.to_string().contains("failed to create token manager"),
            "{err}"
        );

        let cred_path = dir.path().join("webauthn-credentials.json");
        let mut plain = Client::new();
        plain
            .enable_webauthn(&cred_path.to_string_lossy())
            .expect("plain");
        assert!(plain.token_manager.is_some());

        let mut login_only = Client::new();
        login_only.set_hg_login("login");
        login_only
            .enable_webauthn(&cred_path.to_string_lossy())
            .expect("login only");

        let mut primed = Client::new();
        primed.set_tokens("xsrf", "login");
        primed.set_webauthn_tokens_path(&dir.path().join("tokens.json").to_string_lossy());
        primed.set_browser_profile_dir(&dir.path().join("profile").to_string_lossy());
        primed
            .enable_webauthn(&cred_path.to_string_lossy())
            .expect("primed");
        let manager = primed.token_manager.as_ref().expect("manager");
        assert_eq!(manager.get_tokens().expect("tokens").hg_login, "login");
    }

    #[test]
    fn poisoned_callback_and_poisoned_snapshot_are_tolerated() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut client = Client::new();
        poison_tokens(&client);
        let cred_path = dir.path().join("webauthn-credentials.json");
        client
            .enable_webauthn(&cred_path.to_string_lossy())
            .expect("enabled");
        assert_eq!(client.token_snapshot().hg_login, "");
    }

    #[tokio::test]
    async fn token_manager_lifecycle_and_persisted_tokens() {
        let plain = Arc::new(Client::new());
        plain
            .start_token_manager(&CancellationToken::new())
            .await
            .expect("noop");
        plain.stop_token_manager();
        plain.ensure_valid_tokens().await.expect_err("no manager");
        plain.load_persisted_auth_tokens().expect("noop");

        let dir = tempfile::tempdir().expect("tempdir");
        let cred_path = dir.path().join("webauthn-credentials.json");
        let tokens_path = dir.path().join("tokens.json");
        let mut client = Client::new();
        client.set_webauthn_tokens_path(&tokens_path.to_string_lossy());
        client
            .enable_webauthn(&cred_path.to_string_lossy())
            .expect("enabled");
        client.load_persisted_auth_tokens().expect("missing file");
        write_private(&tokens_path, b"not-json");
        client
            .load_persisted_auth_tokens()
            .expect_err("invalid tokens");
        write_private(
            &tokens_path,
            &serde_json::to_vec(&Tokens {
                hg_login: "persisted".into(),
                xsrf_token: "persisted-xsrf".into(),
                expires_at: Some(chrono::Utc::now() + ChronoDuration::hours(8)),
                origin: Some("https://app.hourglass-app.com".into()),
            })
            .expect("encode"),
        );
        client.load_persisted_auth_tokens().expect("loaded");
        assert_eq!(client.token_snapshot().hg_login, "persisted");
        let tokens = client.ensure_valid_tokens().await.expect("valid");
        assert_eq!(tokens.xsrf_token, "persisted-xsrf");
        client.ensure_auth().await.expect("auth ok");
        let client = Arc::new(client);
        let ctx = CancellationToken::new();
        client.start_token_manager(&ctx).await.expect("started");
        ctx.cancel();
        client.stop_token_manager();

        let failing_dir = tempfile::tempdir().expect("tempdir");
        let mut failing = Client::new();
        failing.set_browser_profile_dir(&profile_file(&failing_dir));
        failing
            .enable_webauthn(&failing_dir.path().join("creds.json").to_string_lossy())
            .expect("enabled");
        failing
            .ensure_valid_tokens()
            .await
            .expect_err("no credentials");
        failing.ensure_auth().await.expect_err("no credentials");
    }

    #[tokio::test]
    async fn do_once_applies_headers_blocklist_and_reports_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v0.2/echo"))
            .and(header(XSRF_HEADER, "xsrf"))
            .and(header("cookie", "hglogin=login"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/echo"))
            .and(header(XSRF_HEADER, "xsrf"))
            .and(header("cookie", "hglogin=login"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let mut client = Client::with_base(&server.uri()).expect("client");
        client.set_blocklist(BlocklistPolicy {
            allow_send: true,
            ..BlocklistPolicy::default()
        });
        client.set_tokens("xsrf", "login");
        let url = format!("{}/echo?x=1", client.base_url());
        assert_eq!(
            client
                .do_once(Method::POST, &url, Some(b"{}"), false)
                .await
                .expect("post")
                .status()
                .as_u16(),
            200
        );
        assert_eq!(
            client
                .do_once(Method::GET, &url, None, false)
                .await
                .expect("get")
                .status()
                .as_u16(),
            200
        );
        client
            .do_once(Method::GET, "not a url", None, false)
            .await
            .expect_err("invalid url");
        let blocked = Client::with_base(&server.uri()).expect("client");
        let err = blocked
            .do_once(Method::POST, &url, None, false)
            .await
            .expect_err("blocked");
        assert!(err.to_string().contains("blocked"), "{err}");
        let closed = closed_port_url();
        let err = client
            .do_once(Method::GET, &closed, None, false)
            .await
            .expect_err("send");
        assert!(
            err.to_string().contains("failed to execute request"),
            "{err}"
        );
        let err = client
            .do_once(Method::GET, &closed, None, true)
            .await
            .expect_err("renewal send");
        assert!(
            err.to_string().contains("after forced token renewal"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn do_authenticated_handles_401_without_and_with_manager() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/ok"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/unauthorized"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/reject"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        let client = Client::with_base(&server.uri()).expect("client");
        let ok_url = format!("{}/ok", client.base_url());
        assert_eq!(
            client
                .do_authenticated(Method::GET, &ok_url, None)
                .await
                .expect("ok")
                .status()
                .as_u16(),
            200
        );
        let unauthorized = format!("{}/unauthorized", client.base_url());
        assert_eq!(
            client
                .do_authenticated(Method::GET, &unauthorized, None)
                .await
                .expect("401")
                .status()
                .as_u16(),
            401
        );
        client
            .do_authenticated(Method::GET, &closed_port_url(), None)
            .await
            .expect_err("transport");

        let dir = tempfile::tempdir().expect("tempdir");
        let mut failing = Client::with_base(&server.uri()).expect("client");
        failing.set_browser_profile_dir(&profile_file(&dir));
        failing
            .enable_webauthn(&dir.path().join("creds.json").to_string_lossy())
            .expect("enabled");
        let err = failing
            .do_authenticated(Method::GET, &ok_url, None)
            .await
            .expect_err("ensure auth");
        assert!(
            err.to_string().contains("failed to ensure authentication"),
            "{err}"
        );

        let mut primed = Client::with_base(&server.uri()).expect("client");
        primed.set_browser_profile_dir(&profile_file(&dir));
        primed
            .enable_webauthn(&dir.path().join("creds.json").to_string_lossy())
            .expect("enabled");
        prime_manager(&primed, chrono::Utc::now() + ChronoDuration::hours(8));
        let reject = format!("{}/reject", primed.base_url());
        let err = primed
            .do_authenticated(Method::GET, &reject, None)
            .await
            .expect_err("renewal");
        assert!(err.to_string().contains("forced renewal failed"), "{err}");
    }

    #[tokio::test]
    async fn do_authenticated_renews_on_401_and_retries() {
        let server = MockServer::start().await;
        mount_webauthn_login(&server).await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/retry"))
            .respond_with(ResponseTemplate::new(401))
            .with_priority(1)
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/retry"))
            .respond_with(ResponseTemplate::new(200))
            .with_priority(2)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().expect("tempdir");
        let cred_path = write_credential_store(&dir);
        let mut client = Client::with_base(&server.uri()).expect("client");
        client.enable_webauthn(&cred_path).expect("enabled");
        prime_manager(&client, chrono::Utc::now() + ChronoDuration::hours(8));
        let url = format!("{}/retry", client.base_url());
        assert_eq!(
            client
                .do_authenticated(Method::GET, &url, None)
                .await
                .expect("renewed")
                .status()
                .as_u16(),
            200
        );
        let snapshot = client.token_snapshot();
        assert_eq!(snapshot.hg_login, "fresh-login");
        assert_eq!(snapshot.xsrf_token, "fresh-xsrf");
    }

    #[tokio::test]
    async fn do_authenticated_renewal_tolerates_poisoned_tokens() {
        let server = MockServer::start().await;
        mount_webauthn_login(&server).await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/retry"))
            .respond_with(ResponseTemplate::new(401))
            .with_priority(1)
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/retry"))
            .respond_with(ResponseTemplate::new(200))
            .with_priority(2)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().expect("tempdir");
        let cred_path = write_credential_store(&dir);
        let mut client = Client::with_base(&server.uri()).expect("client");
        client.enable_webauthn(&cred_path).expect("enabled");
        poison_tokens(&client);
        prime_manager(&client, chrono::Utc::now() + ChronoDuration::hours(8));
        let url = format!("{}/retry", client.base_url());
        assert_eq!(
            client
                .do_authenticated(Method::GET, &url, None)
                .await
                .expect("renewed")
                .status()
                .as_u16(),
            200
        );
    }

    #[tokio::test]
    async fn get_json_reports_status_decode_and_transport_errors() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/status"))
            .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/bad-json"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not-json"))
            .mount(&server)
            .await;
        let client = Client::with_base(&server.uri()).expect("client");
        let err = client
            .get_json::<serde_json::Value>(&format!("{}/status", client.base_url()))
            .await
            .expect_err("status");
        assert!(err.to_string().contains("500"), "{err}");
        assert!(err.to_string().contains("boom"), "{err}");
        let err = client
            .get_json::<serde_json::Value>(&format!("{}/bad-json", client.base_url()))
            .await
            .expect_err("decode");
        assert!(err.to_string().contains("failed to decode"), "{err}");
        let err = client
            .get_json::<serde_json::Value>(&closed_port_url())
            .await
            .expect_err("transport");
        assert!(
            err.to_string().contains("failed to execute request"),
            "{err}"
        );
    }

    async fn mount_core_endpoints(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path("/api/v0.2/fsreport/users"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"users": [{"id": 1, "descriptor": "Ana"}]})),
            )
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/api/v0.2/scheduling/av_attendant/2026-03-01_2026-03-07",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"id": 5, "type": "ava", "assignee": 1, "slot": 2, "date": "2026-03-01"}
            ])))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/api/v0.2/scheduling/mm/meeting/2026-03-01_2026-03-07",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"date": "2026-03-01", "lgroup": 7}
            ])))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(
                r"^/api/v0\.2/scheduling/notifications/2026-03-01_2026-03-07/[a-z]+$",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"id": 1, "date": "2026-03-01", "type": "ava", "status": "declined", "assignee": 1, "part": 2}
            ])))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/scheduling/wm/2026-03-01_2026-03-07"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"id": 2, "role": "chairman", "assignee": 1, "date": "2026-03-01"}
            ])))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/privileges"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"id": 3, "type": "elder", "assignee": 1, "date": "2026-03-01"}
            ])))
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/check-rules"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"id": 4, "rule": "r", "status": "ok"}
            ])))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn fetches_user_and_schedule_endpoints() {
        let server = MockServer::start().await;
        mount_core_endpoints(&server).await;
        let client = Client::with_base(&server.uri()).expect("client");
        assert_eq!(client.get_users().await.expect("users").len(), 1);
        assert_eq!(
            client
                .get_av_attendants("2026-03-01", "2026-03-07")
                .await
                .expect("av")
                .len(),
            1
        );
        assert_eq!(
            client
                .get_meetings("2026-03-01", "2026-03-07", 7)
                .await
                .expect("meetings")
                .len(),
            1
        );
        assert_eq!(
            client
                .get_wm("2026-03-01", "2026-03-07")
                .await
                .expect("wm")
                .len(),
            1
        );
        assert_eq!(
            client
                .get_weekend_notifications("2026-03-01", "2026-03-07")
                .await
                .expect("weekend")
                .len(),
            1
        );
        assert_eq!(client.get_privileges().await.expect("privileges").len(), 1);
        assert_eq!(client.get_check_rules().await.expect("rules").len(), 1);
        let found = client
            .find_av_attendant_by_id(5, "2026-03-01", "2026-03-07", 7)
            .await
            .expect("found");
        assert_eq!(found.id, 5);
        client
            .find_av_attendant_by_id(99, "2026-03-01", "2026-03-07", 7)
            .await
            .expect_err("unknown");
    }

    #[tokio::test]
    async fn fetches_notifications_and_type_variants() {
        let server = MockServer::start().await;
        mount_core_endpoints(&server).await;
        let client = Client::with_base(&server.uri()).expect("client");
        assert_eq!(
            client
                .get_notifications("2026-03-01", "2026-03-07", "ava")
                .await
                .expect("notifications")
                .len(),
            1
        );
        client
            .get_notifications("2026-03-01", "2026-03-07", "")
            .await
            .expect_err("empty type");
        assert_eq!(
            client
                .get_notifications_by_types(
                    "2026-03-01",
                    "2026-03-07",
                    &["ava".into(), "fm".into()]
                )
                .await
                .expect("custom types")
                .len(),
            2
        );
        assert_eq!(
            client
                .get_notifications_by_types("2026-03-01", "2026-03-07", &[])
                .await
                .expect("defaults")
                .len(),
            4
        );
    }

    #[tokio::test]
    async fn endpoint_errors_propagate() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(500).set_body_string("down"))
            .mount(&server)
            .await;
        let client = Client::with_base(&server.uri()).expect("client");
        client.get_users().await.expect_err("users");
        client
            .get_av_attendants("2026-03-01", "2026-03-07")
            .await
            .expect_err("av");
        client
            .get_meetings("2026-03-01", "2026-03-07", 7)
            .await
            .expect_err("meetings");
        client
            .get_notifications("2026-03-01", "2026-03-07", "ava")
            .await
            .expect_err("notifications");
        client
            .get_notifications_by_types("2026-03-01", "2026-03-07", &["ava".into()])
            .await
            .expect_err("types");
        client
            .get_wm("2026-03-01", "2026-03-07")
            .await
            .expect_err("wm");
        client
            .get_weekend_notifications("2026-03-01", "2026-03-07")
            .await
            .expect_err("weekend");
        client.get_privileges().await.expect_err("privileges");
        client.get_check_rules().await.expect_err("rules");
        client
            .find_av_attendant_by_id(5, "2026-03-01", "2026-03-07", 7)
            .await
            .expect_err("slot");
    }

    #[tokio::test]
    async fn save_assignee_writes_payload_and_reports_errors() {
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(path("/api/v0.2/scheduling/av_attendant/5"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": 5, "type": "ava", "assignee": 2, "slot": 1, "date": "2026-03-01"
            })))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/api/v0.2/scheduling/av_attendant/6"))
            .respond_with(ResponseTemplate::new(500).set_body_string("nope"))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/api/v0.2/scheduling/av_attendant/7"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not-json"))
            .mount(&server)
            .await;
        let mut client = Client::with_base(&server.uri()).expect("client");
        client.set_blocklist(BlocklistPolicy {
            allow_assign: true,
            ..BlocklistPolicy::default()
        });
        let row = |id: i64| AVAttendant {
            id,
            kind: "ava".into(),
            assignee: Some(2),
            slot: 1,
            date: "2026-03-01".into(),
            ..AVAttendant::default()
        };
        let saved = client
            .save_av_attendant_assignee(&row(5), 7)
            .await
            .expect("saved");
        assert_eq!(saved.id, 5);
        client
            .save_av_attendant_assignee(&row(0), 7)
            .await
            .expect_err("missing id");
        let err = client
            .save_av_attendant_assignee(&row(6), 7)
            .await
            .expect_err("status");
        assert!(err.to_string().contains("500"), "{err}");
        let err = client
            .save_av_attendant_assignee(&row(7), 7)
            .await
            .expect_err("decode");
        assert!(err.to_string().contains("failed to decode"), "{err}");
        let blocked = Client::with_base(&server.uri()).expect("client");
        let err = blocked
            .save_av_attendant_assignee(&row(5), 7)
            .await
            .expect_err("blocked");
        assert!(err.to_string().contains("blocked"), "{err}");
    }
}
