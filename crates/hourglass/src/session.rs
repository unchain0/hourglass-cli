use std::{
    collections::BTreeMap,
    sync::{Mutex, PoisonError},
};

use reqwest::{Method, Response, StatusCode, header};
use serde::de::DeserializeOwned;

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
    /// HTTP client with timeouts and redirects disabled.
    client: reqwest::Client,
    /// Validated base origin without a trailing slash.
    base: String,
    /// Cookies keyed by name, kept in a map for exact persistence.
    cookies: Mutex<BTreeMap<String, String>>,
    /// Current XSRF token mirrored from `XSRF-TOKEN` cookies.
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

/// True for hosts that may use plain HTTP in the offline harness.
fn is_loopback(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]")
}

/// Parse and enforce the origin allowlist. Only HTTPS on the measured host,
/// plus HTTP loopback for the offline harness, is accepted.
pub fn checked_base(base: &str) -> Result<String> {
    let trimmed = base.trim_end_matches('/');
    let url = parse_origin(base, trimmed)?;
    let host = url
        .host_str()
        .ok_or_else(|| Error::Message(format!("base URL `{base}` has no host")))?;
    check_scheme(&url, host, base)?;
    check_allowlist(host)?;
    check_no_credentials(&url, base)?;
    check_origin_only(&url, base)?;
    Ok(trimmed.to_string())
}

/// Parses the trimmed base URL, naming the original input on failure.
fn parse_origin(base: &str, trimmed: &str) -> Result<reqwest::Url> {
    reqwest::Url::parse(trimmed)
        .map_err(|err| Error::Message(format!("invalid base URL `{base}`: {err}")))
}

/// Requires HTTPS, except plain HTTP on loopback for the offline harness.
fn check_scheme(url: &reqwest::Url, host: &str, base: &str) -> Result<()> {
    let loopback = is_loopback(host);
    if !(url.scheme() == "https" || (loopback && url.scheme() == "http")) {
        return Err(Error::Message(format!(
            "base URL `{base}` must be https (http is only allowed on loopback)"
        )));
    }
    Ok(())
}

/// Restricts non-loopback hosts to the measured allowlist.
fn check_allowlist(host: &str) -> Result<()> {
    if !is_loopback(host) && !ALLOWED_HOSTS.contains(&host) {
        return Err(Error::Message(format!(
            "base URL host `{host}` is not in the allowlist {ALLOWED_HOSTS:?}"
        )));
    }
    Ok(())
}

/// Refuses base URLs containing usernames or passwords.
fn check_no_credentials(url: &reqwest::Url, base: &str) -> Result<()> {
    if url.username() != "" || url.password().is_some() {
        return Err(Error::Message(format!(
            "base URL `{base}` must not carry credentials"
        )));
    }
    Ok(())
}

/// Requires the URL to be a bare origin with no path, query or fragment.
fn check_origin_only(url: &reqwest::Url, base: &str) -> Result<()> {
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(Error::Message(format!(
            "base URL `{base}` must be an origin, not a path"
        )));
    }
    Ok(())
}

impl Session {
    /// Creates a session with a 20-second timeout and redirects disabled.
    pub fn new(base: &str) -> Result<Self> {
        Self::with_client_builder(
            base,
            reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(20))
                .redirect(reqwest::redirect::Policy::none()),
        )
    }

    /// Builds a session around `base` using a configured HTTP client builder.
    fn with_client_builder(base: &str, builder: reqwest::ClientBuilder) -> Result<Self> {
        let base = checked_base(base)?;
        Ok(Self {
            client: builder.build()?,
            base,
            cookies: Mutex::new(BTreeMap::new()),
            xsrf: Mutex::new(None),
        })
    }

    /// Returns the validated base origin.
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

    /// Stores a cookie value under `name` for subsequent requests.
    pub fn set_cookie(&self, name: &str, value: &str) {
        self.cookies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_string(), value.to_string());
    }

    /// Returns the stored value for `name`, if any.
    #[must_use]
    pub fn cookie(&self, name: &str) -> Option<String> {
        self.cookies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .cloned()
    }

    /// Returns the current XSRF token, if any.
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

    /// Sends one relative request with E2E, XSRF and cookie headers.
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

    /// Captures `hglogin` and XSRF cookies from response headers.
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

    /// Turns a non-200 response into a redacted status error.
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

    /// Fetches a path and deserializes its JSON body.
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

    /// Posts a JSON value and discards the response body.
    pub async fn post_no_content(&self, path: &str, body: &serde_json::Value) -> Result<()> {
        let raw = body.to_string().into_bytes();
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
        let raw = body.map(|value| value.to_string().into_bytes());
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

/// Ensures a path starts with a leading slash.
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
        for url in ["https://evil.example/steal", "http://evil.example/steal"] {
            let err = session
                .get_json::<serde_json::Value>(url)
                .await
                .expect_err("absolute URL");
            assert!(err.to_string().contains("refusing absolute URL"), "{err}");
        }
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

    fn closed_base() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        format!("http://{addr}")
    }

    fn serve_truncated(status: &'static str, body: &'static [u8]) -> String {
        use std::io::{Read as _, Write as _};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let head =
                format!("HTTP/1.1 {status}\r\nContent-Length: 100\r\nConnection: close\r\n\r\n");
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body);
            let _ = stream.flush();
        });
        format!("http://{addr}")
    }

    #[test]
    fn debug_output_reports_counts_without_values() {
        let base = "https://app.hourglass-app.com";
        let session = Session::new(base).expect("session");
        let tokens = Tokens {
            hg_login: "secret-login".into(),
            xsrf_token: "secret-xsrf".into(),
            expires_at: None,
            origin: Some(base.into()),
        };
        session.set_tokens(&tokens).expect("tokens");
        let debug = format!("{session:?}");
        assert!(debug.contains("Session"), "{debug}");
        assert!(debug.contains("cookies: 1"), "{debug}");
        assert!(debug.contains("xsrf: true"), "{debug}");
        assert!(!debug.contains("secret"), "{debug}");
    }

    #[test]
    fn checked_base_rejects_hostless_url_and_session_propagates() {
        let err = checked_base("file:///tmp").unwrap_err();
        assert!(err.to_string().contains("has no host"), "{err}");
        Session::new("not-a-url").expect_err("invalid base");
        let builder = reqwest::Client::builder().user_agent("bad\nvalue");
        let err = Session::with_client_builder("https://app.hourglass-app.com", builder)
            .expect_err("builder");
        assert_ne!(err.to_string(), "");
    }

    #[test]
    fn checked_base_rejects_unusual_origins_and_accepts_ipv6_loopback() {
        let rejected = [
            "https://:pw@app.hourglass-app.com",
            "https://app.hourglass-app.com?x=1",
            "https://app.hourglass-app.com/#frag",
            "ftp://localhost",
        ];
        for base in rejected {
            assert!(checked_base(base).is_err(), "{base} must be refused");
        }
        assert_eq!(
            checked_base("http://[::1]:8080").expect("ipv6 loopback"),
            "http://[::1]:8080"
        );
    }

    #[test]
    fn set_tokens_handles_empty_and_partial_tokens() {
        let base = "https://app.hourglass-app.com";
        let session = Session::new(base).expect("session");
        let defaults = session.tokens();
        assert_eq!(defaults.hg_login, "");
        assert_eq!(defaults.xsrf_token, "");
        assert_eq!(defaults.origin.as_deref(), Some(base));
        let empty = Tokens {
            hg_login: String::new(),
            xsrf_token: String::new(),
            expires_at: None,
            origin: None,
        };
        session.set_tokens(&empty).expect("empty");
        assert!(session.cookie("hglogin").is_none());
        assert!(session.xsrf().is_none());

        let login_only = Tokens {
            hg_login: "login".into(),
            xsrf_token: String::new(),
            expires_at: None,
            origin: Some(base.into()),
        };
        session.set_tokens(&login_only).expect("login only");
        assert_eq!(session.cookie("hglogin").as_deref(), Some("login"));
        assert!(session.xsrf().is_none());

        let other = Session::new(base).expect("session");
        let xsrf_only = Tokens {
            hg_login: String::new(),
            xsrf_token: "xsrf".into(),
            expires_at: None,
            origin: Some(base.into()),
        };
        other.set_tokens(&xsrf_only).expect("xsrf only");
        assert!(other.cookie("hglogin").is_none());
        assert_eq!(other.xsrf().as_deref(), Some("xsrf"));
    }

    #[tokio::test]
    async fn capture_skips_malformed_cookie_headers() {
        let server = MockServer::start().await;
        let bad = reqwest::header::HeaderValue::from_bytes(b"hglogin=\xff").expect("header");
        Mock::given(method("GET"))
            .and(path("/api/v0.2/fsreport/users"))
            .respond_with(
                ResponseTemplate::new(200)
                    .append_header("set-cookie", "malformed")
                    .append_header("set-cookie", bad)
                    .set_body_json(serde_json::json!({"users": []})),
            )
            .mount(&server)
            .await;
        let session = Session::new(&server.uri()).expect("session");
        let _: serde_json::Value = session
            .get_json("/api/v0.2/fsreport/users")
            .await
            .expect("response");
        assert!(session.cookie("hglogin").is_none());
    }

    #[tokio::test]
    async fn notifications_handle_missing_kind_and_relative_paths() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(
                "/api/v0.2/scheduling/notifications/2026-01-01_2026-01-31",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/fsreport/users"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({"users": []})),
            )
            .mount(&server)
            .await;
        let session = Session::new(&server.uri()).expect("session");
        let none = session
            .notifications("2026-01-01", "2026-01-31", None)
            .await
            .expect("none");
        assert_eq!(none.len(), 0);
        let blank = session
            .notifications("2026-01-01", "2026-01-31", Some(""))
            .await
            .expect("blank");
        assert_eq!(blank.len(), 0);
        let relative: serde_json::Value = session
            .get_json("api/v0.2/fsreport/users")
            .await
            .expect("relative");
        assert_eq!(relative["users"], serde_json::json!([]));
    }

    #[tokio::test]
    async fn post_no_content_sends_and_reports_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v0.2/ok"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/v0.2/fail"))
            .respond_with(ResponseTemplate::new(500).set_body_string("broken"))
            .mount(&server)
            .await;
        let session = Session::new(&server.uri()).expect("session");
        let body = serde_json::json!({"ok": true});
        session
            .post_no_content("/api/v0.2/ok", &body)
            .await
            .expect("posted");
        let err = session
            .post_no_content("/api/v0.2/fail", &body)
            .await
            .expect_err("status");
        assert!(err.to_string().contains("500"), "{err}");
    }

    #[tokio::test]
    async fn post_no_content_reports_transport_errors() {
        let session = Session::new(&closed_base()).expect("session");
        let body = serde_json::json!({"ok": true});
        session
            .post_no_content("/api/v0.2/ok", &body)
            .await
            .expect_err("network error");
    }

    #[tokio::test]
    async fn call_reports_truncated_body_errors() {
        let base = serve_truncated("200 OK", b"hi");
        let session = Session::new(&base).expect("session");
        session
            .call(Method::GET, "/api/v0.2/x", None)
            .await
            .expect_err("truncated body");

        let base = serve_truncated("500 Internal Server Error", b"no");
        let session = Session::new(&base).expect("session");
        let err = session
            .get_json::<serde_json::Value>("/api/v0.2/x")
            .await
            .expect_err("truncated error body");
        assert!(err.to_string().contains("500"), "{err}");
    }

    #[tokio::test]
    async fn call_returns_status_and_errors_on_non_2xx() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v0.2/write"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/fail"))
            .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
            .mount(&server)
            .await;
        let session = Session::new(&server.uri()).expect("session");
        let body = serde_json::json!({"x": 1});
        let (status, text) = session
            .call(Method::POST, "/api/v0.2/write", Some(&body))
            .await
            .expect("write");
        assert_eq!(status, 204);
        assert_eq!(text, "");
        let err = session
            .call(Method::GET, "/api/v0.2/fail", None)
            .await
            .expect_err("status");
        assert!(err.to_string().contains("500"), "{err}");
    }

    #[tokio::test]
    async fn get_json_reports_invalid_json_body() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/fsreport/users"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not json"))
            .mount(&server)
            .await;
        let session = Session::new(&server.uri()).expect("session");
        session
            .get_json::<serde_json::Value>("/api/v0.2/fsreport/users")
            .await
            .expect_err("invalid json");
    }

    #[tokio::test]
    async fn network_errors_propagate_from_send_and_call() {
        let session = Session::new(&closed_base()).expect("session");
        session
            .get_json::<serde_json::Value>("/api/v0.2/fsreport/users")
            .await
            .expect_err("network error");
        session
            .call(Method::GET, "/api/v0.2/fsreport/users", None)
            .await
            .expect_err("network error");
    }

    #[tokio::test]
    async fn rejections_accept_kinds_and_propagate_errors() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/scheduling/notifications/2026-01-01_2026-01-31/declined"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"id": 1, "date": "2026-01-04", "type": "declined", "status": "declined", "assignee": 42, "part": 3}
            ])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/api/v0.2/scheduling/notifications/2026-02-01_2026-02-28/declined",
            ))
            .respond_with(ResponseTemplate::new(500).set_body_string("down"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/api/v0.2/scheduling/notifications/2026-03-01_2026-03-31/bad",
            ))
            .respond_with(ResponseTemplate::new(500).set_body_string("down"))
            .mount(&server)
            .await;
        let session = Session::new(&server.uri()).expect("session");
        let kinds = ["declined".to_string()];
        let rows = session
            .rejections("2026-01-01", "2026-01-31", &kinds)
            .await
            .expect("kinds");
        assert_eq!(rows.len(), 1);
        session
            .rejections("2026-02-01", "2026-02-28", &[])
            .await
            .expect_err("notifications error");
        let bad = ["bad".to_string()];
        session
            .rejections("2026-03-01", "2026-03-31", &bad)
            .await
            .expect_err("notification kind error");
    }
}
