//! WebAuthn registration and login client for the Hourglass authentication API.
//!
//! Handles the platform-authenticator ceremonies, cookie state, and credential
//! persistence used by the token manager.

#![expect(
    clippy::big_endian_bytes,
    reason = "WebAuthn authenticator data uses big-endian fields"
)]

use std::sync::{Mutex, PoisonError};

use base64::{Engine as _, engine::general_purpose};
use chrono::{DateTime, Duration, Utc};
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::auth::cbor;
use crate::auth::storage::{Storage, generate_credential, generate_user_id};
use crate::models::{BeginResponse, Credential, PublicKeyOptions, Tokens};
use crate::{Error, Result, WEB_ORIGIN, XSRF_HEADER, webauthn};

/// API path prefix for all WebAuthn registration and login endpoints.
const WEBAUTHN_API_PATH: &str = "/api/v0.2/auth/webauthn";

/// Authentication cookies retained between WebAuthn requests.
#[derive(Debug, Default)]
struct CookieState {
    /// Value of the XSRF header/cookie expected by the server.
    xsrf: String,
    /// Session cookie that carries the authenticated browser session.
    hg_login: String,
}

/// Stateful client that performs WebAuthn registration and login ceremonies.
pub struct Authenticator {
    /// Encrypted on-disk credential store.
    storage: Storage,
    /// Normalized web origin used for WebAuthn requests and assertions.
    base_url: String,
    /// HTTP client configured with a timeout and disabled redirects.
    http: reqwest::Client,
    /// Shared cookie snapshot updated from server responses.
    cookies: Mutex<CookieState>,
}

/// A parsed `Set-Cookie` response header.
#[derive(Clone)]
struct ResponseCookie {
    /// Cookie name as sent by the server.
    name: String,
    /// Cookie value, excluding attributes.
    value: String,
    /// Earliest expiry derived from `Expires` or `Max-Age`, if any.
    expires_at: Option<DateTime<Utc>>,
}

/// Parses `Set-Cookie` headers, skipping malformed entries.
fn parse_cookies(headers: &reqwest::header::HeaderMap) -> Vec<ResponseCookie> {
    headers
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|header| header.to_str().ok().map(str::to_owned))
        .filter_map(|raw| parse_cookie_header(&raw))
        .collect()
}

/// Parses a single `Set-Cookie` header value into a cookie and its expiry.
fn parse_cookie_header(raw: &str) -> Option<ResponseCookie> {
    let (name, value) = raw.split(';').next().unwrap_or(raw).split_once('=')?;
    let expires_at = parse_cookie_expiry(raw);
    Some(ResponseCookie {
        name: name.trim().to_string(),
        value: value.trim().to_string(),
        expires_at,
    })
}

/// Extracts the earliest expiry advertised by `Expires` and `Max-Age` attributes.
fn parse_cookie_expiry(raw: &str) -> Option<DateTime<Utc>> {
    let mut expires_at = None;
    for attribute in raw.split(';').skip(1) {
        let Some((key, value)) = attribute.trim().split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        if key == "expires" {
            if let Some(expiry) = parse_expires_attribute(value) {
                expires_at = Some(expiry);
            }
        } else if key == "max-age"
            && let Ok(seconds) = value.parse::<i64>()
            && let Some(expiry) = Utc::now().checked_add_signed(Duration::seconds(seconds))
        {
            expires_at = Some(match expires_at {
                Some(previous) if previous < expiry => previous,
                _ => expiry,
            });
        }
    }
    expires_at
}

/// Parses absolute HTTP cookie expiry dates in RFC 2822 or Netscape format.
fn parse_expires_attribute(value: &str) -> Option<DateTime<Utc>> {
    if let Ok(parsed) = DateTime::parse_from_rfc2822(value) {
        return Some(parsed.with_timezone(&Utc));
    }
    let (_, without_weekday) = value.split_once(',')?;
    let naive =
        chrono::NaiveDateTime::parse_from_str(without_weekday.trim(), "%d %b %Y %H:%M:%S GMT")
            .ok()?;
    Some(DateTime::from_naive_utc_and_offset(naive, Utc))
}

/// Normalizes a configured site/API URL to the web origin used by `WebAuthn`.
#[must_use]
pub fn normalize_web_authn_base_url(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    let Ok(mut parsed) = url::Url::parse(trimmed) else {
        return trimmed.to_string();
    };
    let trimmed_path = parsed.path().trim_end_matches('/');
    if trimmed_path.starts_with("/api/") {
        parsed.set_path("");
    }
    parsed.as_str().trim_end_matches('/').to_string()
}

/// Maps a fallible HTTP client construction into the crate error type.
pub(in crate::auth) const fn finish_http_client(
    result: std::result::Result<reqwest::Client, Error>,
) -> Result<reqwest::Client> {
    result
}

impl Authenticator {
    /// Creates an authenticator backed by the credential store at `storage_path`.
    pub fn new<P>(storage_path: P, base_url: &str) -> Result<Self>
    where
        P: AsRef<std::path::Path>,
    {
        Self::new_for_path(storage_path.as_ref(), base_url)
    }

    /// Builds an authenticator from a concrete credential-store path.
    fn new_for_path(storage_path: &std::path::Path, base_url: &str) -> Result<Self> {
        let storage = Storage::new(storage_path)?;
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(Error::from);
        Self::from_client(storage, base_url, client)
    }

    /// Builds an authenticator from a prepared store and HTTP client result.
    fn from_client(
        storage: Storage,
        base_url: &str,
        client: std::result::Result<reqwest::Client, Error>,
    ) -> Result<Self> {
        let http = finish_http_client(client)?;
        Ok(Self {
            storage,
            base_url: normalize_web_authn_base_url(base_url),
            http,
            cookies: Mutex::new(CookieState::default()),
        })
    }

    /// Seeds the request cookie state with existing tokens before renewing.
    pub fn set_cookies(&self, xsrf_token: &str, hg_login: &str) {
        let mut cookies = self.cookies.lock().unwrap_or_else(PoisonError::into_inner);
        cookies.xsrf = xsrf_token.to_string();
        cookies.hg_login = hg_login.to_string();
    }

    /// Returns a consistent copy of the cookie state for building a request.
    fn cookie_snapshot(&self) -> CookieState {
        let cookies = self.cookies.lock().unwrap_or_else(PoisonError::into_inner);
        CookieState {
            xsrf: cookies.xsrf.clone(),
            hg_login: cookies.hg_login.clone(),
        }
    }

    /// Applies auth cookies received from the server to the shared state.
    fn update_cookies(&self, cookies: &[ResponseCookie]) {
        let mut state = self.cookies.lock().unwrap_or_else(PoisonError::into_inner);
        for cookie in cookies {
            if cookie.name == "hglogin" {
                state.hg_login.clone_from(&cookie.value);
            } else if cookie.name == XSRF_HEADER {
                state.xsrf.clone_from(&cookie.value);
            }
        }
    }

    /// Builds a WebAuthn API request with cookies, XSRF header, and optional JSON body.
    fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> reqwest::RequestBuilder {
        let url = format!("{}{WEBAUTHN_API_PATH}{path}", self.base_url);
        let cookies = self.cookie_snapshot();
        let mut req = self.http.request(method, url);
        if !cookies.xsrf.is_empty() {
            req = req.header(XSRF_HEADER, cookies.xsrf);
        }
        if !cookies.hg_login.is_empty() {
            req = req.header(
                reqwest::header::COOKIE,
                format!("hglogin={}", cookies.hg_login),
            );
        }
        if let Some(raw) = body {
            req = req
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(raw);
        }
        req
    }

    /// Registers a new platform credential and persists it in the store.
    pub async fn register(&self, user_name: &str) -> Result<Credential> {
        self.register_with(user_name, generate_credential, Self::create_attestation)
            .await
    }

    /// Runs registration using injectable credential generation and attestation builders.
    async fn register_with(
        &self,
        user_name: &str,
        generate: fn(&str, &str, &str) -> Result<Credential>,
        attest: fn(&Credential, &RegistrationBegin) -> Result<Value>,
    ) -> Result<Credential> {
        let begin = self
            .begin_registration(user_name)
            .await
            .map_err(|err| Error::Message(format!("begin registration failed: {err}")))?;
        let rp_id = if begin.rp_id.is_empty() {
            crate::RP_ID.to_string()
        } else {
            begin.rp_id.clone()
        };
        let user_id = if begin.user_id.is_empty() {
            generate_user_id()
        } else {
            begin.user_id.clone()
        };
        let credential = generate(&rp_id, &user_id, user_name)
            .map_err(|err| Error::Message(format!("generate credential failed: {err}")))?;
        let attestation = attest(&credential, &begin)
            .map_err(|err| Error::Message(format!("create attestation failed: {err}")))?;
        self.finish_registration(&attestation)
            .await
            .map_err(|err| Error::Message(format!("finish registration failed: {err}")))?;
        let mut stored = self
            .storage
            .load()
            .map_err(|err| Error::Message(format!("load credentials failed: {err}")))?;
        stored.credentials.push(credential.clone());
        self.storage
            .save(&mut stored)
            .map_err(|err| Error::Message(format!("save credential failed: {err}")))?;
        Ok(credential)
    }

    /// Fetches the registration challenge and RP/user identifiers.
    async fn begin_registration(&self, _user_name: &str) -> Result<RegistrationBegin> {
        let response = self
            .request(Method::GET, "/register/begin", None)
            .send()
            .await?;
        let status = response.status();
        if status != StatusCode::OK {
            let body = response.text().await.unwrap_or_default();
            return Err(Error::Message(format!(
                "unexpected status: {}, body: {}",
                status.as_u16(),
                crate::redact::text(&body)
            )));
        }
        let parsed: BeginRegistration = response.json().await?;
        let public = parsed.public_key;
        Ok(RegistrationBegin {
            rp_id: public.rp.id,
            user_id: public.user.id,
            challenge: public.challenge,
        })
    }

    /// Builds the WebAuthn attestation response for a freshly generated credential.
    fn create_attestation(credential: &Credential, begin: &RegistrationBegin) -> Result<Value> {
        let origin = if begin.rp_id.is_empty() {
            format!("https://app.{}", credential.rp_id)
        } else {
            format!("https://app.{}", begin.rp_id)
        };
        let client_data = json!({
            "type": "webauthn.create",
            "challenge": begin.challenge,
            "origin": origin,
        });
        let client_data_json = serde_json::to_vec(&client_data).unwrap_or_default();
        let auth_data = Self::create_authenticator_data(credential)?;
        let attestation_object = Self::create_attestation_object(&auth_data);

        Ok(json!({
            "type": "public-key",
            "id": credential.id,
            "rawId": credential.id,
            "authenticatorAttachment": "platform",
            "response": {
                "clientDataJSON": general_purpose::URL_SAFE_NO_PAD.encode(&client_data_json),
                "attestationObject": general_purpose::URL_SAFE_NO_PAD.encode(&attestation_object),
                "transports": ["internal", "hybrid"],
            },
            "clientExtensionResults": {},
        }))
    }

    /// Encodes authenticator data for a `none`-attestation registration.
    fn create_authenticator_data(credential: &Credential) -> Result<Vec<u8>> {
        let rp_hash = Sha256::digest(credential.rp_id.as_bytes());
        let cred_id = general_purpose::URL_SAFE_NO_PAD
            .decode(&credential.id)
            .map_err(|err| Error::Webauthn(format!("credential id: {err}")))?;
        let public_key = decode_base64(&credential.public_key)?;
        let mut auth_data = Vec::with_capacity(200);
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(0x41);
        auth_data.extend_from_slice(&credential.sign_count.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
        let id_len = u16::try_from(cred_id.len())
            .map_err(|_err| Error::Webauthn("credential id too long".into()))?;
        auth_data.extend_from_slice(&id_len.to_be_bytes());
        auth_data.extend_from_slice(&cred_id);
        auth_data.extend_from_slice(&public_key);
        Ok(auth_data)
    }

    /// Wraps authenticator data in a CBOR `none`-format attestation object.
    fn create_attestation_object(auth_data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(auth_data.len() + 40);
        cbor::map_header(3, &mut out);
        cbor::text("fmt", &mut out);
        cbor::text("none", &mut out);
        cbor::text("authData", &mut out);
        cbor::bytes(auth_data, &mut out);
        cbor::text("attStmt", &mut out);
        cbor::map_header(0, &mut out);
        out
    }

    /// Submits the attestation response to the server's registration endpoint.
    async fn finish_registration(&self, attestation: &Value) -> Result<()> {
        let raw = serde_json::to_vec(attestation).unwrap_or_default();
        let response = self
            .request(Method::POST, "/register/finish", Some(raw))
            .header("Origin", WEB_ORIGIN)
            .header(
                "Referer",
                format!("{WEB_ORIGIN}/v2/page/app/user/auth/1828629"),
            )
            .send()
            .await?;
        let status = response.status();
        if status != StatusCode::OK && status != StatusCode::CREATED {
            let body = response.text().await.unwrap_or_default();
            return Err(Error::Message(format!(
                "registration failed: status={}, body={}",
                status.as_u16(),
                crate::redact::text(&body)
            )));
        }
        Ok(())
    }

    /// Runs the `WebAuthn` login ceremony using the first stored credential.
    pub async fn authenticate(&self) -> Result<Tokens> {
        let stored = self.storage.load()?;
        let credential = stored
            .first()
            .cloned()
            .ok_or_else(|| Error::Message("no credentials stored".into()))?;
        let begin = self.begin_authentication().await?;
        let assertion = webauthn::create_assertion(&credential, &begin, WEB_ORIGIN)?;
        let tokens = self.finish_authentication(&assertion.payload).await?;
        self.update_stored_credential(&credential.id, assertion.next_sign_count)?;
        Ok(tokens)
    }

    /// Fetches a login challenge and refreshes cookies from the response.
    async fn begin_authentication(&self) -> Result<BeginResponse> {
        let response = self
            .request(Method::GET, "/login/begin", None)
            .send()
            .await?;
        let status = response.status();
        if status != StatusCode::OK {
            let body = response.text().await.unwrap_or_default();
            return Err(Error::Message(format!(
                "unexpected status: {}, body: {}",
                status.as_u16(),
                crate::redact::text(&body)
            )));
        }
        let cookies = response_cookies(&response);
        self.update_cookies(&cookies);
        let parsed: BeginAuthResponse = response.json().await?;
        Ok(BeginResponse {
            public_key: PublicKeyOptions {
                challenge: parsed.public_key.challenge,
                timeout: parsed.public_key.timeout,
                rp_id: parsed.public_key.rp_id,
            },
        })
    }

    /// Submits the assertion, extracts session cookies, and returns tokens.
    async fn finish_authentication(&self, assertion: &Value) -> Result<Tokens> {
        let raw = serde_json::to_vec(assertion).unwrap_or_default();
        let response = self
            .request(Method::POST, "/login/finish", Some(raw))
            .send()
            .await?;
        let status = response.status();
        if status != StatusCode::OK {
            let body = response.text().await.unwrap_or_default();
            return Err(Error::Message(format!(
                "authentication failed: status={}, body={}",
                status.as_u16(),
                crate::redact::text(&body)
            )));
        }
        let (hg_login, xsrf, earliest) = select_auth_cookies(&response_cookies(&response))?;
        let expires_at = earliest.unwrap_or_else(|| Utc::now() + Duration::hours(8));
        self.set_cookies(&xsrf, &hg_login);
        Ok(Tokens {
            hg_login,
            xsrf_token: xsrf,
            expires_at: Some(expires_at),
            origin: Some(self.base_url.clone()),
        })
    }

    /// Updates and persists the signature counter and last-used time after login.
    fn update_stored_credential(&self, credential_id: &str, sign_count: u32) -> Result<()> {
        let mut stored = self.storage.load()?;
        let Some(found) = stored
            .credentials
            .iter_mut()
            .find(|credential| credential.id == credential_id)
        else {
            return Err(Error::Message("credential not found".into()));
        };
        found.sign_count = sign_count;
        found.last_used_at = Some(Utc::now());
        self.storage.save(&mut stored)
    }
}

/// Decodes base64 using standard or URL-safe alphabets, padded or unpadded.
fn decode_base64(raw: &str) -> Result<Vec<u8>> {
    for engine in [
        &general_purpose::STANDARD,
        &general_purpose::STANDARD_NO_PAD,
        &general_purpose::URL_SAFE,
        &general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(bytes) = engine.decode(raw) {
            return Ok(bytes);
        }
    }
    Err(Error::Webauthn("value is not valid base64".into()))
}

/// Registration challenge data extracted from the begin-registration response.
struct RegistrationBegin {
    /// Relying party identifier requested by the server.
    rp_id: String,
    /// User identifier to embed in the credential, if server-provided.
    user_id: String,
    /// Base64url-encoded WebAuthn challenge.
    challenge: String,
}

/// Collects `Set-Cookie` headers from a response.
fn response_cookies(response: &reqwest::Response) -> Vec<ResponseCookie> {
    parse_cookies(response.headers())
}

/// Selects the `hglogin` and XSRF cookies and the earliest auth-cookie expiry.
fn select_auth_cookies(
    cookies: &[ResponseCookie],
) -> Result<(String, String, Option<DateTime<Utc>>)> {
    let mut hg_login = String::new();
    let mut xsrf = String::new();
    let mut earliest: Option<DateTime<Utc>> = None;
    for cookie in cookies {
        let is_auth = if cookie.name == "hglogin" {
            hg_login.clone_from(&cookie.value);
            true
        } else if cookie.name == XSRF_HEADER {
            xsrf.clone_from(&cookie.value);
            true
        } else {
            false
        };
        if is_auth && let Some(expiry) = cookie.expires_at {
            earliest = Some(match earliest {
                Some(previous) if previous <= expiry => previous,
                _ => expiry,
            });
        }
    }
    if hg_login.is_empty() || xsrf.is_empty() {
        return Err(Error::Message("missing authentication cookies".into()));
    }
    Ok((hg_login, xsrf, earliest))
}

/// Raw begin-registration response wrapper.
#[derive(Deserialize)]
struct BeginRegistration {
    /// WebAuthn public-key creation options.
    #[serde(rename = "publicKey")]
    public_key: RegistrationPublicKey,
}

/// Public-key creation options returned for registration.
#[derive(Deserialize)]
struct RegistrationPublicKey {
    /// Relying party metadata.
    #[serde(default)]
    rp: RegistrationRp,
    /// User metadata.
    #[serde(default)]
    user: RegistrationUser,
    /// Base64url-encoded registration challenge.
    #[serde(default)]
    challenge: String,
}

/// Relying party identifier in a registration response.
#[derive(Deserialize, Default)]
struct RegistrationRp {
    /// Relying party ID, such as `app.example.com`.
    #[serde(default)]
    id: String,
}

/// User identifier in a registration response.
#[derive(Deserialize, Default)]
struct RegistrationUser {
    /// Server-assigned user identifier.
    #[serde(default)]
    id: String,
}

/// Raw begin-authentication response wrapper.
#[derive(Deserialize)]
struct BeginAuthResponse {
    /// WebAuthn public-key request options.
    #[serde(rename = "publicKey")]
    public_key: BeginAuthPublicKey,
}

/// Public-key request options returned for authentication.
#[derive(Deserialize)]
struct BeginAuthPublicKey {
    /// Base64url-encoded authentication challenge.
    #[serde(default)]
    challenge: String,
    /// Server-suggested ceremony timeout in milliseconds.
    #[serde(default)]
    timeout: i64,
    /// Relying party ID expected in the assertion.
    #[serde(default, rename = "rpId")]
    rp_id: String,
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::assertions_on_result_states,
        reason = "tests assert rejected ceremonies with standard assertions"
    )]

    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    use chrono::Datelike as _;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    /// Wiremock responder that deletes stored credentials before replying.
    struct ClearCredentials(std::path::PathBuf);

    impl Respond for ClearCredentials {
        /// Removes the credential file and returns fresh session cookies.
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            let _ = std::fs::remove_file(self.0.as_path());
            ResponseTemplate::new(200)
                .append_header("set-cookie", "hglogin=login; Path=/")
                .append_header("set-cookie", format!("{XSRF_HEADER}=xsrf; Path=/"))
        }
    }

    /// Serves one JSON HTTP response and then closes the listener.
    async fn serve_once(body: String) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buffer = [0u8; 2048];
            let _ = socket.read(&mut buffer).await;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = socket.write_all(response.as_bytes()).await;
            drop(listener);
        });
        (format!("http://127.0.0.1:{port}"), handle)
    }

    fn make_auth(server: &MockServer) -> (tempfile::TempDir, Authenticator) {
        let dir = tempfile::tempdir().expect("tempdir");
        let auth = Authenticator::new(dir.path().join("credentials.json"), &server.uri())
            .expect("authenticator");
        (dir, auth)
    }

    fn store_credential(auth: &Authenticator) -> Credential {
        let credential = generate_credential(crate::RP_ID, "dXNlcg", "User").expect("credential");
        let mut stored = auth.storage.load().expect("load");
        stored.credentials.push(credential.clone());
        auth.storage.save(&mut stored).expect("save");
        credential
    }

    async fn mount_login_begin(server: &MockServer, challenge: &str) {
        Mock::given(method("GET"))
            .and(path("/api/v0.2/auth/webauthn/login/begin"))
            .respond_with(
                ResponseTemplate::new(200)
                    .append_header("set-cookie", "hglogin=start; Path=/")
                    .append_header("set-cookie", format!("{XSRF_HEADER}=start-xsrf; Path=/"))
                    .set_body_json(json!({
                        "publicKey": {
                            "challenge": challenge,
                            "rpId": crate::RP_ID,
                            "timeout": 60000
                        }
                    })),
            )
            .mount(server)
            .await;
    }

    async fn mount_login_finish(server: &MockServer, headers: Vec<(&str, String)>) {
        let mut response = ResponseTemplate::new(200);
        for (name, value) in headers {
            response = response.append_header(name, value);
        }
        Mock::given(method("POST"))
            .and(path("/api/v0.2/auth/webauthn/login/finish"))
            .respond_with(response)
            .mount(server)
            .await;
    }

    #[test]
    fn parses_cookie_headers_and_expiry_variants() {
        let opaque =
            reqwest::header::HeaderValue::from_bytes(b"invalid=\xff").expect("opaque header");
        assert!(opaque.to_str().is_err());
        let mut headers = reqwest::header::HeaderMap::new();
        for value in [
            reqwest::header::HeaderValue::from_static(
                "hglogin=v1; Secure; Expires=Wed, 21 Dec 2034 07:28:00 +0000; Max-Age=1000000000",
            ),
            reqwest::header::HeaderValue::from_static(
                "plain=v2; Path=/; Max-Age=10; Expires=not-a-date",
            ),
            reqwest::header::HeaderValue::from_static("maxage=v3; Max-Age=10"),
            reqwest::header::HeaderValue::from_static("bad=ignored; Max-Age=abc"),
            reqwest::header::HeaderValue::from_static("overflow=1; Max-Age=100000000000000"),
            reqwest::header::HeaderValue::from_static("missing-equals"),
            opaque,
            reqwest::header::HeaderValue::from_static(
                "earlier=1; Max-Age=999999999999; Expires=Fri, 21 Dec 2035 07:28:00 GMT",
            ),
            reqwest::header::HeaderValue::from_static(
                "clamped=v4; Expires=Fri, 21 Dec 2035 07:28:00 GMT; Max-Age=10",
            ),
        ] {
            headers.append(reqwest::header::SET_COOKIE, value);
        }
        let cookies = parse_cookies(&headers);
        assert!(cookies.iter().any(|cookie| cookie.name == "hglogin"));
        assert!(cookies.iter().any(|cookie| cookie.name == "earlier"));
        assert!(
            cookies
                .iter()
                .find(|cookie| cookie.name == "plain")
                .expect("plain")
                .expires_at
                .is_some()
        );
        assert!(
            cookies
                .iter()
                .find(|cookie| cookie.name == "maxage")
                .expect("maxage")
                .expires_at
                .is_some()
        );
        assert!(
            !cookies
                .iter()
                .any(|cookie| cookie.name == "invalid" || cookie.name == "missing-equals")
        );
        assert!(parse_expires_attribute("Thu, 21 Dec 2034 07:28:00 +0000").is_some());
        assert!(parse_expires_attribute("bogus, 21 Dec 2034 07:28:00 GMT").is_some());
        assert!(parse_expires_attribute("no comma").is_none());
        assert!(parse_expires_attribute("bogus, not a date").is_none());
    }

    #[test]
    fn normalizes_origins_and_decodes_base64_forms() {
        assert_eq!(normalize_web_authn_base_url(""), "");
        assert_eq!(normalize_web_authn_base_url("not a url"), "not a url");
        assert_eq!(
            normalize_web_authn_base_url("https://app.example/api/v0.2"),
            "https://app.example"
        );
        assert_eq!(
            normalize_web_authn_base_url("https://app.example/custom/"),
            "https://app.example/custom"
        );
        assert_eq!(decode_base64("aGk=").expect("padded"), b"hi");
        assert_eq!(decode_base64("aGk").expect("unpadded"), b"hi");
        assert_eq!(decode_base64("-_8").expect("url safe"), vec![0xfb, 0xff]);
        assert!(decode_base64("***").is_err());
    }

    #[test]
    fn tracks_cookies_and_builds_requests() {
        let dir = tempfile::tempdir().expect("dir");
        let auth = Authenticator::new(
            dir.path().join("credentials.json"),
            "https://app.example/api/v0.2/",
        )
        .expect("auth");
        let mut headers = reqwest::header::HeaderMap::new();
        for value in [
            reqwest::header::HeaderValue::from_static("other=value"),
            reqwest::header::HeaderValue::from_static("hglogin=login"),
            reqwest::header::HeaderValue::from_str(&format!("{XSRF_HEADER}=xsrf")).expect("header"),
        ] {
            headers.append(reqwest::header::SET_COOKIE, value);
        }
        let cookies = parse_cookies(&headers);
        auth.update_cookies(&cookies);
        let snapshot = auth.cookie_snapshot();
        assert_eq!(snapshot.hg_login, "login");
        assert_eq!(snapshot.xsrf, "xsrf");

        let request = auth
            .request(Method::POST, "/login", Some(b"{}".to_vec()))
            .build()
            .expect("request");
        assert_eq!(request.url().host_str(), Some("app.example"));
        assert_eq!(
            request
                .headers()
                .get(XSRF_HEADER)
                .and_then(|value| value.to_str().ok()),
            Some("xsrf")
        );
        assert!(
            request
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .is_some()
        );

        let empty = Authenticator::new(dir.path().join("empty.json"), "https://empty.example")
            .expect("empty auth");
        let request = empty
            .request(Method::GET, "/ping", None)
            .build()
            .expect("request");
        assert!(request.headers().get(XSRF_HEADER).is_none());

        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, b"x").expect("blocker");
        assert!(Authenticator::new(blocker.join("credentials.json"), "").is_err());
    }

    #[tokio::test]
    async fn register_uses_default_identity_and_reports_failures() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/auth/webauthn/register/begin"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"publicKey": {}})))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/v0.2/auth/webauthn/register/finish"))
            .respond_with(ResponseTemplate::new(201))
            .mount(&server)
            .await;
        let (_dir, auth) = make_auth(&server);
        let credential = auth.register("User").await.expect("register");
        assert_eq!(credential.rp_id, crate::RP_ID);
        assert_ne!(credential.user_id, "");

        let error_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/auth/webauthn/register/begin"))
            .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
            .mount(&error_server)
            .await;
        let (_dir, auth) = make_auth(&error_server);
        let err = auth.register("User").await.expect_err("begin failure");
        assert!(err.to_string().contains("begin registration failed"));
    }

    #[tokio::test]
    async fn register_reports_finish_and_storage_failures() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/auth/webauthn/register/begin"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "publicKey": {
                    "rp": {"id": "hourglass-app.com"},
                    "user": {"id": "dXNlcg"},
                    "challenge": "c"
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/v0.2/auth/webauthn/register/finish"))
            .respond_with(ResponseTemplate::new(500).set_body_string("nope"))
            .mount(&server)
            .await;
        let (_dir, auth) = make_auth(&server);
        let err = auth.register("User").await.expect_err("finish failure");
        assert!(err.to_string().contains("finish registration failed"));

        let ok_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/auth/webauthn/register/begin"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "publicKey": {
                    "rp": {"id": "hourglass-app.com"},
                    "user": {"id": "dXNlcg"},
                    "challenge": "c"
                }
            })))
            .mount(&ok_server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/v0.2/auth/webauthn/register/finish"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&ok_server)
            .await;
        let dir = tempfile::tempdir().expect("dir");
        let credentials_path = dir.path().join("credentials.json");
        std::fs::write(&credentials_path, b"not json").expect("bad json");
        std::fs::set_permissions(&credentials_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod");
        let auth = Authenticator::new(&credentials_path, &ok_server.uri()).expect("auth");
        assert!(auth.register("User").await.is_err());

        let save_dir = tempfile::tempdir().expect("save dir");
        let parent = save_dir.path().join("parent");
        std::fs::create_dir_all(&parent).expect("parent");
        let auth = Authenticator::new(parent.join("credentials.json"), &ok_server.uri())
            .expect("save auth");
        std::fs::remove_dir(&parent).expect("remove dir");
        std::fs::write(&parent, b"blocker").expect("blocker");
        let err = auth.register("User").await.expect_err("save failure");
        assert!(err.to_string().contains("save credential failed"));
    }

    #[test]
    fn attestation_encoding_reports_bad_credentials() {
        let dir = tempfile::tempdir().expect("dir");
        let auth = Authenticator::new(dir.path().join("credentials.json"), "").expect("auth");
        let begin = RegistrationBegin {
            rp_id: String::new(),
            user_id: String::new(),
            challenge: "challenge".into(),
        };
        let mut credential =
            generate_credential("hourglass-app.com", "user", "User").expect("credential");
        let value = Authenticator::create_attestation(&credential, &begin).expect("attestation");
        assert_eq!(value["type"], "public-key");

        credential.id = "***".into();
        assert!(Authenticator::create_attestation(&credential, &begin).is_err());
        let mut credential =
            generate_credential("hourglass-app.com", "user", "User").expect("credential");
        credential.public_key = "***".into();
        assert!(Authenticator::create_attestation(&credential, &begin).is_err());
        credential.public_key = "AAAA".into();
        credential.id = general_purpose::URL_SAFE_NO_PAD.encode(vec![0u8; 70_000]);
        assert!(
            Authenticator::create_attestation(&credential, &begin)
                .expect_err("too long")
                .to_string()
                .contains("credential id too long")
        );
        assert!(
            auth.update_stored_credential("missing", 1)
                .expect_err("missing credential")
                .to_string()
                .contains("credential not found")
        );
    }

    #[tokio::test]
    async fn authenticate_succeeds_with_and_without_expiry() {
        let server = MockServer::start().await;
        mount_login_begin(&server, "login-challenge").await;
        mount_login_finish(
            &server,
            vec![
                (
                    "set-cookie",
                    "hglogin=login-new; Path=/; Expires=Tue, 21 Dec 2033 07:28:00 GMT".into(),
                ),
                (
                    "set-cookie",
                    format!(
                        "{XSRF_HEADER}=xsrf-new; Path=/; Expires=Wed, 21 Dec 2034 07:28:00 GMT"
                    ),
                ),
                ("set-cookie", "other=value; Path=/".into()),
            ],
        )
        .await;
        let (_dir, auth) = make_auth(&server);
        store_credential(&auth);
        let tokens = auth.authenticate().await.expect("authenticate");
        assert_eq!(tokens.hg_login, "login-new");
        assert_eq!(tokens.xsrf_token, "xsrf-new");
        assert_eq!(tokens.expires_at.expect("expiry").year(), 2033);
        assert_eq!(tokens.origin.as_deref(), Some(server.uri().as_str()));

        let session_server = MockServer::start().await;
        mount_login_begin(&session_server, "login-challenge").await;
        mount_login_finish(
            &session_server,
            vec![
                ("set-cookie", "hglogin=session; Path=/".into()),
                ("set-cookie", format!("{XSRF_HEADER}=session-xsrf; Path=/")),
            ],
        )
        .await;
        let (_dir, auth) = make_auth(&session_server);
        store_credential(&auth);
        let tokens = auth.authenticate().await.expect("session authenticate");
        assert!(tokens.expires_at.expect("expiry").timestamp() > Utc::now().timestamp());
    }

    #[tokio::test]
    async fn authenticate_reports_server_and_credential_errors() {
        let server = MockServer::start().await;
        let (_dir, auth) = make_auth(&server);
        assert!(
            auth.authenticate()
                .await
                .expect_err("no credentials")
                .to_string()
                .contains("no credentials stored")
        );

        let dir = tempfile::tempdir().expect("dir");
        let bad = dir.path().join("credentials.json");
        std::fs::write(&bad, b"not json").expect("bad");
        std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let auth = Authenticator::new(&bad, &server.uri()).expect("auth");
        assert!(auth.authenticate().await.is_err());

        let begin_fail = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/auth/webauthn/login/begin"))
            .respond_with(ResponseTemplate::new(500).set_body_string("fail"))
            .mount(&begin_fail)
            .await;
        let (_dir, auth) = make_auth(&begin_fail);
        store_credential(&auth);
        assert!(auth.authenticate().await.is_err());

        let invalid_key_server = MockServer::start().await;
        mount_login_begin(&invalid_key_server, "login-challenge").await;
        let (_dir, auth) = make_auth(&invalid_key_server);
        let mut credential = store_credential(&auth);
        credential.private_key = "not-a-key".into();
        let mut stored = auth.storage.load().expect("load");
        stored.credentials = vec![credential];
        auth.storage.save(&mut stored).expect("save");
        assert!(auth.authenticate().await.is_err());
    }

    #[tokio::test]
    async fn authenticate_reports_finish_and_update_failures() {
        let server = MockServer::start().await;
        mount_login_begin(&server, "login-challenge").await;
        mount_login_finish(
            &server,
            vec![("set-cookie", "hglogin=missing-xsrf; Path=/".into())],
        )
        .await;
        let (_dir, auth) = make_auth(&server);
        store_credential(&auth);
        assert!(auth.authenticate().await.is_err());

        let status_server = MockServer::start().await;
        mount_login_begin(&status_server, "login-challenge").await;
        Mock::given(method("POST"))
            .and(path("/api/v0.2/auth/webauthn/login/finish"))
            .respond_with(ResponseTemplate::new(500).set_body_string("fail"))
            .mount(&status_server)
            .await;
        let (_dir, auth) = make_auth(&status_server);
        store_credential(&auth);
        assert!(auth.authenticate().await.is_err());

        let update_server = MockServer::start().await;
        mount_login_begin(&update_server, "login-challenge").await;
        let dir = tempfile::tempdir().expect("dir");
        let credentials_path = dir.path().join("credentials.json");
        let auth = Authenticator::new(&credentials_path, &update_server.uri()).expect("auth");
        store_credential(&auth);
        Mock::given(method("POST"))
            .and(path("/api/v0.2/auth/webauthn/login/finish"))
            .respond_with(ClearCredentials(credentials_path))
            .mount(&update_server)
            .await;
        let err = auth.authenticate().await.expect_err("update failure");
        assert!(err.to_string().contains("credential not found"));
    }

    #[test]
    fn select_auth_cookies_keeps_earliest_expiry() {
        let first = ResponseCookie {
            name: "hglogin".into(),
            value: "l".into(),
            expires_at: Some(
                DateTime::parse_from_rfc3339("2034-01-01T00:00:00Z")
                    .expect("date")
                    .with_timezone(&Utc),
            ),
        };
        let second = ResponseCookie {
            name: XSRF_HEADER.into(),
            value: "x".into(),
            expires_at: Some(
                DateTime::parse_from_rfc3339("2033-01-01T00:00:00Z")
                    .expect("date")
                    .with_timezone(&Utc),
            ),
        };
        let other = ResponseCookie {
            name: "other".into(),
            value: "o".into(),
            expires_at: None,
        };
        let (_, _, earliest) =
            select_auth_cookies(&[other, first.clone(), second.clone()]).expect("cookies");
        assert_eq!(earliest.expect("date").year(), 2033);
        let (_, _, earlier) = select_auth_cookies(&[second, first]).expect("cookies");
        assert_eq!(earlier.expect("date").year(), 2033);
    }

    #[tokio::test]
    async fn reports_malformed_server_payloads() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/auth/webauthn/register/begin"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not json"))
            .mount(&server)
            .await;
        let (_dir, auth) = make_auth(&server);
        assert!(auth.register("User").await.is_err());

        let login_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/auth/webauthn/login/begin"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not json"))
            .mount(&login_server)
            .await;
        let (_dir, auth) = make_auth(&login_server);
        store_credential(&auth);
        assert!(auth.authenticate().await.is_err());
    }

    #[tokio::test]
    async fn reports_transport_failures() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        let dir = tempfile::tempdir().expect("dir");
        let closed = format!("http://127.0.0.1:{port}");
        let register_auth =
            Authenticator::new(dir.path().join("closed-register.json"), &closed).expect("auth");
        assert!(register_auth.register("User").await.is_err());
        let login_auth =
            Authenticator::new(dir.path().join("closed-login.json"), &closed).expect("auth");
        store_credential(&login_auth);
        assert!(login_auth.authenticate().await.is_err());

        let begin = json!({
            "publicKey": {
                "rp": {"id": "hourglass-app.com"},
                "user": {"id": "dXNlcg"},
                "challenge": "c"
            }
        });
        let (uri, handle) = serve_once(begin.to_string()).await;
        let auth = Authenticator::new(dir.path().join("finish-register.json"), &uri).expect("auth");
        assert!(auth.register("User").await.is_err());
        handle.await.expect("server");

        let login = json!({
            "publicKey": {"challenge": "login", "rpId": "hourglass-app.com"}
        });
        let (uri, handle) = serve_once(login.to_string()).await;
        let auth = Authenticator::new(dir.path().join("finish-login.json"), &uri).expect("auth");
        store_credential(&auth);
        assert!(auth.authenticate().await.is_err());
        handle.await.expect("server");
    }

    #[tokio::test]
    async fn reports_client_and_injected_registration_errors() {
        let dir = tempfile::tempdir().expect("dir");
        let storage =
            crate::auth::storage::Storage::new(&dir.path().join("client.json")).expect("storage");
        let err = Authenticator::from_client(
            storage,
            "https://app.example",
            Err(Error::Message("client".into())),
        )
        .map(|_| ())
        .expect_err("client error");
        assert_ne!(err.to_string(), "");
        assert!(finish_http_client(Err(Error::Message("client".into()))).is_err());

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v0.2/auth/webauthn/register/begin"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "publicKey": {
                    "rp": {"id": "hourglass-app.com"},
                    "user": {"id": "dXNlcg"},
                    "challenge": "c"
                }
            })))
            .mount(&server)
            .await;
        let (_dir, auth) = make_auth(&server);
        let generated_err = auth
            .register_with(
                "User",
                |_rp, _user, _name| Err(Error::Message("generate boom".into())),
                Authenticator::create_attestation,
            )
            .await
            .expect_err("generation error");
        assert!(
            generated_err
                .to_string()
                .contains("generate credential failed")
        );
        let attest_err = auth
            .register_with("User", generate_credential, |_credential, _begin| {
                Err(Error::Message("attest boom".into()))
            })
            .await
            .expect_err("attestation error");
        assert!(attest_err.to_string().contains("create attestation failed"));
    }

    #[test]
    fn update_credential_reports_storage_load_failure() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("credentials.json");
        std::fs::write(&path, b"not json").expect("bad json");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        let auth = Authenticator::new(&path, "").expect("auth");
        assert!(auth.update_stored_credential("missing", 1).is_err());
    }
}
