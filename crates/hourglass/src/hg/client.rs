use std::sync::{Arc, RwLock};

use reqwest::Method;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio_util::sync::CancellationToken;

use crate::auth::token_manager::TokenManager;
use crate::hg::blocklist::BlocklistPolicy;
use crate::models::{
    AVAttendant, CheckRule, DEFAULT_NOTIFICATION_TYPES, Meeting, Notification, PrivilegeAssignment,
    User, UsersResponse, WMAssignment, WeekendNotification,
};
use crate::session::checked_base;
use crate::{Error, Result, Tokens, XSRF_HEADER};

const DEFAULT_SITE_URL: &str = "https://app.hourglass-app.com";
const DEFAULT_API_URL: &str = "https://app.hourglass-app.com/api/v0.2";

pub type CaptureCallback = Arc<dyn Fn(&str, &[(&str, Value)]) + Send + Sync>;

#[derive(Debug, Clone, Default)]
struct TokenState {
    hg_login: String,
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
    http: reqwest::Client,
    base_url: String,
    tokens: Arc<RwLock<TokenState>>,
    token_manager: Option<Arc<TokenManager>>,
    webauthn_tokens_path: String,
    browser_profile_dir: String,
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
    #[must_use]
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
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

    pub fn with_base(base_url: &str) -> Result<Self> {
        let mut client = Self::new();
        client.set_base_url(base_url)?;
        Ok(client)
    }

    pub fn set_base_url(&mut self, base_url: &str) -> Result<()> {
        self.base_url = normalize_api_base_url(base_url)?;
        Ok(())
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    #[must_use]
    pub fn web_origin(&self) -> String {
        url::Url::parse(&self.base_url).map_or_else(
            |_| DEFAULT_SITE_URL.to_string(),
            |url| url.origin().ascii_serialization(),
        )
    }

    pub const fn set_blocklist(&mut self, policy: BlocklistPolicy) {
        self.blocklist = policy;
    }

    pub fn set_webauthn_tokens_path(&mut self, path: &str) {
        self.webauthn_tokens_path = path.to_string();
    }

    pub fn set_browser_profile_dir(&mut self, dir: &str) {
        self.browser_profile_dir = dir.to_string();
    }

    pub fn set_hg_login(&self, hg_login: &str) {
        if let Ok(mut tokens) = self.tokens.write() {
            tokens.hg_login = hg_login.to_string();
        }
    }

    pub fn set_xsrf_token(&self, xsrf_token: &str) {
        if let Ok(mut tokens) = self.tokens.write() {
            tokens.xsrf_token = xsrf_token.to_string();
        }
    }

    pub fn set_tokens(&self, xsrf_token: &str, hg_login: &str) {
        self.set_xsrf_token(xsrf_token);
        self.set_hg_login(hg_login);
    }

    fn token_snapshot(&self) -> TokenState {
        self.tokens
            .read()
            .map(|tokens| tokens.clone())
            .unwrap_or_default()
    }

    fn update_tokens(&self, tokens: &Tokens) {
        if let Ok(mut state) = self.tokens.write() {
            state.hg_login.clone_from(&tokens.hg_login);
            state.xsrf_token.clone_from(&tokens.xsrf_token);
        }
    }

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

    pub fn enable_webauthn(
        &mut self,
        credentials_path: &str,
        capture: Option<CaptureCallback>,
    ) -> Result<()> {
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
        if let Some(capture) = capture {
            manager = manager.with_on_error(move |message| {
                capture(
                    message,
                    &[
                        ("component", Value::String("token_manager".into())),
                        ("action", Value::String("token_renewal".into())),
                    ],
                );
            });
        }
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

    pub async fn start_token_manager(self: &Arc<Self>, ctx: &CancellationToken) -> Result<()> {
        let Some(manager) = &self.token_manager else {
            return Ok(());
        };
        manager.start(ctx).await
    }

    pub fn stop_token_manager(&self) {
        if let Some(manager) = &self.token_manager {
            manager.stop();
        }
    }

    pub async fn ensure_valid_tokens(&self) -> Result<Tokens> {
        let Some(manager) = &self.token_manager else {
            return Err(Error::Message("webauthn authentication not enabled".into()));
        };
        let tokens = manager.ensure_valid_tokens().await?;
        self.update_tokens(&tokens);
        Ok(tokens)
    }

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

    pub async fn get_users(&self) -> Result<Vec<User>> {
        let response: UsersResponse = self
            .get_json(&format!("{}/fsreport/users", self.base_url))
            .await?;
        Ok(response.users)
    }

    pub async fn get_av_attendants(&self, start: &str, end: &str) -> Result<Vec<AVAttendant>> {
        self.get_json(&format!(
            "{}/scheduling/av_attendant/{start}_{end}",
            self.base_url
        ))
        .await
    }

    pub async fn get_meetings(&self, start: &str, end: &str, lgroup: i64) -> Result<Vec<Meeting>> {
        self.get_json(&format!(
            "{}/scheduling/mm/meeting/{start}_{end}?lgroup={lgroup}&no_subs=true",
            self.base_url
        ))
        .await
    }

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

    pub async fn get_wm(&self, start: &str, end: &str) -> Result<Vec<WMAssignment>> {
        self.get_json(&format!("{}/scheduling/wm/{start}_{end}", self.base_url))
            .await
    }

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

    pub async fn get_privileges(&self) -> Result<Vec<PrivilegeAssignment>> {
        self.get_json(&format!("{}/privileges", self.base_url))
            .await
    }

    pub async fn get_check_rules(&self) -> Result<Vec<CheckRule>> {
        self.get_json(&format!("{}/check-rules", self.base_url))
            .await
    }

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
        let raw = serde_json::to_vec(&payload)
            .map_err(|err| Error::Message(format!("failed to encode assignee write: {err}")))?;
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
