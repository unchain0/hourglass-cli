use std::{
    collections::BTreeMap,
    sync::{Mutex, PoisonError},
};

use reqwest::{Method, Response, StatusCode, header};
use serde::{Serialize, de::DeserializeOwned};

use crate::{
    E2E_HEADER, E2E_HEADER_VERSION, Error, Result, Tokens, XSRF_HEADER,
    models::{Notification, Rejection},
};

/// Hosts the CLI will talk to. Anything else needs an explicit code change,
/// so `--base-url` cannot be pointed at a host that steals the session.
pub const ALLOWED_HOSTS: &[&str] = &["app.hourglass-app.com"];

/// Authenticated Hourglass HTTP session.
///
/// Cookies are kept in a map instead of a jar so the XSRF and `hglogin` values
/// can be read back and persisted exactly as the web client does.
pub struct Session {
    client: reqwest::Client,
    base: String,
    cookies: Mutex<BTreeMap<String, String>>,
    xsrf: Mutex<Option<String>>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("client", &"reqwest::Client")
            .field("base", &self.base)
            .field(
                "cookies",
                &self
                    .cookies
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .len(),
            )
            .field(
                "xsrf",
                &self
                    .xsrf
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_some(),
            )
            .finish()
    }
}

fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

/// Parse and enforce the origin allowlist. Only HTTPS on the measured host,
/// plus HTTP loopback for the offline harness, is accepted.
pub fn checked_base(base: &str) -> Result<String> {
    let trimmed = base.trim_end_matches('/');
    let url = reqwest::Url::parse(trimmed)
        .map_err(|err| Error::Message(format!("invalid base URL `{base}`: {err}")))?;
    let host = url
        .host_str()
        .ok_or_else(|| Error::Message(format!("base URL `{base}` has no host")))?;
    let loopback = is_loopback(host);
    if !(url.scheme() == "https" || (loopback && url.scheme() == "http")) {
        return Err(Error::Message(format!(
            "base URL `{base}` must be https (http is only allowed on loopback)"
        )));
    }
    if !loopback && !ALLOWED_HOSTS.contains(&host) {
        return Err(Error::Message(format!(
            "base URL host `{host}` is not in the allowlist {ALLOWED_HOSTS:?}"
        )));
    }
    if url.username() != "" || url.password().is_some() {
        return Err(Error::Message(format!(
            "base URL `{base}` must not carry credentials"
        )));
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(Error::Message(format!(
            "base URL `{base}` must be an origin, not a path"
        )));
    }
    Ok(trimmed.to_string())
}

impl Session {
    pub fn new(base: &str) -> Result<Self> {
        let base = checked_base(base)?;
        Ok(Self {
            client: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(20))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            base,
            cookies: Mutex::new(BTreeMap::new()),
            xsrf: Mutex::new(None),
        })
    }

    #[must_use]
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Load persisted cookies. A token file is bound to the origin that issued
    /// it; a missing or different origin is refused before any cookie is set.
    pub fn set_tokens(&self, tokens: &Tokens) -> Result<()> {
        if tokens.hg_login.is_empty() && tokens.xsrf_token.is_empty() {
            return Ok(());
        }
        match tokens.origin.as_deref() {
            None => {
                return Err(Error::Message(
                    "token file has no origin; re-run `auth webauthn` to bind it to this host"
                        .into(),
                ));
            }
            Some(origin) if origin != self.base => {
                return Err(Error::Message(format!(
                    "token file belongs to {origin}, not {}; refusing to send its cookies",
                    self.base
                )));
            }
            Some(_) => {}
        }
        if !tokens.hg_login.is_empty() {
            self.set_cookie("hglogin", &tokens.hg_login);
        }
        if !tokens.xsrf_token.is_empty() {
            *self.xsrf.lock().unwrap_or_else(PoisonError::into_inner) =
                Some(tokens.xsrf_token.clone());
        }
        Ok(())
    }

    pub fn set_cookie(&self, name: &str, value: &str) {
        self.cookies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_string(), value.to_string());
    }

    #[must_use]
    pub fn cookie(&self, name: &str) -> Option<String> {
        self.cookies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .cloned()
    }

    #[must_use]
    pub fn xsrf(&self) -> Option<String> {
        self.xsrf
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Snapshot of the current tokens, ready to persist.
    #[must_use]
    pub fn tokens(&self) -> Tokens {
        Tokens {
            hg_login: self.cookie("hglogin").unwrap_or_default(),
            xsrf_token: self.xsrf().unwrap_or_default(),
            expires_at: None,
            origin: Some(self.base.clone()),
        }
    }

    async fn send(&self, method: Method, path: &str, body: Option<&[u8]>) -> Result<Response> {
        if path.starts_with("http://") || path.starts_with("https://") {
            return Err(Error::Message(format!(
                "refusing absolute URL `{path}`; the session only talks to {}",
                self.base
            )));
        }
        let url = format!("{}{}", self.base, normalize_path(path));
        let mut req = self.client.request(method.clone(), &url);
        req = req.header(E2E_HEADER, E2E_HEADER_VERSION);
        if let Some(xsrf) = self.xsrf() {
            req = req.header(XSRF_HEADER, xsrf);
        }
        let cookie = self
            .cookies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        if !cookie.is_empty() {
            req = req.header(header::COOKIE, cookie);
        }
        if let Some(raw) = body {
            req = req
                .header(header::CONTENT_TYPE, "application/json")
                .body(raw.to_vec());
        }
        let resp = req.send().await?;
        self.capture(&resp);
        Ok(resp)
    }

    fn capture(&self, resp: &Response) {
        for value in resp.headers().get_all(header::SET_COOKIE) {
            let Ok(raw) = value.to_str() else { continue };
            let pair = raw.split(';').next().unwrap_or_default();
            let Some((name, val)) = pair.split_once('=') else {
                continue;
            };
            let name = name.trim();
            let val = val.trim();
            if name == "hglogin" {
                self.set_cookie("hglogin", val);
            }
            if name == XSRF_HEADER {
                self.set_cookie(XSRF_HEADER, val);
                *self.xsrf.lock().unwrap_or_else(PoisonError::into_inner) = Some(val.to_string());
            }
        }
    }

    async fn expect_ok(resp: Response, path: &str) -> Result<Response> {
        if resp.status() == StatusCode::OK {
            return Ok(resp);
        }
        let status = resp.status().as_u16();
        let body = resp.text().await.unwrap_or_default();
        Err(Error::Status {
            status,
            path: path.to_string(),
            body: crate::redact::text(&body),
        })
    }

    pub async fn get_json<T>(&self, path: &str) -> Result<T>
    where
        T: DeserializeOwned,
    {
        let resp = self.send(Method::GET, path, None).await?;
        let resp = Self::expect_ok(resp, path).await?;
        Ok(resp.json().await?)
    }

    /// Fetch notifications for a range; `kind` empty means the unfiltered feed.
    pub async fn notifications(
        &self,
        from: &str,
        to: &str,
        kind: Option<&str>,
    ) -> Result<Vec<Notification>> {
        let path = match kind {
            Some(kind) if !kind.is_empty() => {
                format!("/api/v0.2/scheduling/notifications/{from}_{to}/{kind}")
            }
            _ => format!("/api/v0.2/scheduling/notifications/{from}_{to}"),
        };
        self.get_json(&path).await
    }

    pub async fn post_no_content<B>(&self, path: &str, body: &B) -> Result<()>
    where
        B: Serialize + Sync,
    {
        let raw = serde_json::to_vec(body)?;
        let resp = self.send(Method::POST, path, Some(&raw)).await?;
        let resp = Self::expect_ok(resp, path).await?;
        drop(resp);
        Ok(())
    }

    /// Send one generated API call. Non-2xx becomes `Error::Status`.
    pub async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<(u16, String)> {
        let raw = body.map(serde_json::to_vec).transpose()?;
        let resp = self.send(method, path, raw.as_deref()).await?;
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        if !(200..300).contains(&status) {
            return Err(Error::Status {
                status,
                path: path.to_string(),
                body: text,
            });
        }
        Ok((status, text))
    }

    /// Declined rows only, across one or more notification types.
    pub async fn rejections(
        &self,
        from: &str,
        to: &str,
        kinds: &[String],
    ) -> Result<Vec<Rejection>> {
        let mut rows = Vec::new();
        if kinds.is_empty() {
            rows.extend(self.notifications(from, to, Some("declined")).await?);
        } else {
            for kind in kinds {
                rows.extend(self.notifications(from, to, Some(kind)).await?);
            }
        }
        Ok(rows
            .into_iter()
            .filter(Notification::is_declined)
            .map(|row| {
                let section = row.kind.clone();
                row.into_rejection(&section)
            })
            .collect())
    }
}

fn normalize_path(path: &str) -> String {
    if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

#[cfg(test)]
mod tests {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path},
    };

    use super::*;

    #[tokio::test]
    async fn sends_xsrf_e2e_and_cookie_headers() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/fsreport/users"))
            .and(header(XSRF_HEADER, "xsrf-123"))
            .and(header(E2E_HEADER, E2E_HEADER_VERSION))
            .and(header("cookie", "hglogin=login-abc"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"users": []})),
            )
            .mount(&server)
            .await;

        let session = Session::new(&server.uri()).expect("session");
        session
            .set_tokens(&Tokens {
                hg_login: "login-abc".into(),
                xsrf_token: "xsrf-123".into(),
                expires_at: None,
                origin: Some(server.uri()),
            })
            .expect("tokens");
        let users: serde_json::Value = session
            .get_json("/api/v0.2/fsreport/users")
            .await
            .expect("users");
        assert_eq!(users["users"], serde_json::json!([]));
    }

    #[tokio::test]
    async fn captures_cookies_from_set_cookie() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/auth/webauthn/login/begin"))
            .respond_with(
                ResponseTemplate::new(200)
                    .append_header("set-cookie", "hglogin=new-login; Path=/; HttpOnly")
                    .append_header(
                        "set-cookie",
                        format!("{XSRF_HEADER}=new-xsrf; Path=/; Secure"),
                    )
                    .set_body_json(serde_json::json!({"publicKey": {"challenge": "c", "rpId": "hourglass-app.com"}})),
            )
            .mount(&server)
            .await;

        let session = Session::new(&server.uri()).expect("session");
        let begin: crate::BeginResponse = session
            .get_json("/api/v0.2/auth/webauthn/login/begin")
            .await
            .expect("begin");
        assert_eq!(begin.public_key.challenge, "c");
        assert_eq!(session.cookie("hglogin").as_deref(), Some("new-login"));
        assert_eq!(session.xsrf().as_deref(), Some("new-xsrf"));
        assert_eq!(session.tokens().hg_login, "new-login");
    }

    #[tokio::test]
    async fn reports_status_and_body_on_error() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/fsreport/users"))
            .respond_with(ResponseTemplate::new(401).set_body_string("{\"error\":\"no session\"}"))
            .mount(&server)
            .await;
        let session = Session::new(&server.uri()).expect("session");
        let err = session
            .get_json::<serde_json::Value>("/api/v0.2/fsreport/users")
            .await
            .expect_err("must fail");
        let msg = err.to_string();
        assert!(msg.contains("401"), "{msg}");
        assert!(msg.contains("no session"), "{msg}");
    }

    #[tokio::test]
    async fn rejections_filter_declined_rows() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/scheduling/notifications/2026-01-01_2026-01-31/declined"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"id": 1, "date": "2026-01-04", "type": "declined", "status": "declined", "assignee": 42, "part": 3},
                {"id": 2, "date": "2026-01-05", "type": "declined", "status": "pending", "assignee": 43, "part": 4}
            ])))
            .mount(&server)
            .await;
        let session = Session::new(&server.uri()).expect("session");
        let rows = session
            .rejections("2026-01-01", "2026-01-31", &[])
            .await
            .expect("rejections");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].who, "42");
        assert_eq!(rows[0].when, "2026-01-04");
    }

    #[test]
    fn base_url_must_be_the_measured_host_or_loopback() {
        assert_eq!(
            checked_base("https://app.hourglass-app.com/").expect("allowed"),
            "https://app.hourglass-app.com"
        );
        for rejected in [
            "https://evil.example",
            "http://app.hourglass-app.com",
            "https://app.hourglass-app.com/api/v0.2",
            "https://user:pass@app.hourglass-app.com",
            "https://app.hourglass-app.com.evil.example",
            "not-a-url",
        ] {
            assert!(
                checked_base(rejected).is_err(),
                "{rejected} must be refused"
            );
        }
        checked_base("http://127.0.0.1:9").unwrap();
        checked_base("http://localhost:8080").unwrap();
    }

    #[tokio::test]
    async fn cookies_are_bound_to_their_origin() {
        let session = Session::new("https://app.hourglass-app.com").expect("session");
        let mismatched = Tokens {
            hg_login: "login".into(),
            xsrf_token: "xsrf".into(),
            expires_at: None,
            origin: Some("https://evil.example".into()),
        };
        let err = session.set_tokens(&mismatched).expect_err("mismatch");
        assert!(err.to_string().contains("evil.example"), "{err}");
        assert!(session.cookie("hglogin").is_none(), "no cookie may be set");

        let unbound = Tokens {
            origin: None,
            ..mismatched
        };
        assert!(session.set_tokens(&unbound).is_err(), "missing origin");
    }

    #[tokio::test]
    async fn absolute_urls_are_never_sent() {
        let session = Session::new("https://app.hourglass-app.com").expect("session");
        let err = session
            .get_json::<serde_json::Value>("https://evil.example/steal")
            .await
            .expect_err("absolute URL");
        assert!(err.to_string().contains("refusing absolute URL"), "{err}");
    }

    #[tokio::test]
    async fn error_bodies_redact_secrets() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/fsreport/users"))
            .respond_with(
                ResponseTemplate::new(400)
                    .set_body_string(r#"{"error":"bad","newPassword":"hunter2","token":"abc"}"#),
            )
            .mount(&server)
            .await;
        let session = Session::new(&server.uri()).expect("session");
        let err = session
            .get_json::<serde_json::Value>("/api/v0.2/fsreport/users")
            .await
            .expect_err("400");
        let msg = err.to_string();
        assert!(msg.contains(crate::redact::MASK), "{msg}");
        assert!(!msg.contains("hunter2"), "{msg}");
        assert!(!msg.contains("\"abc\""), "{msg}");
    }
}
