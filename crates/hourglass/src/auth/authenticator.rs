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

const WEBAUTHN_API_PATH: &str = "/api/v0.2/auth/webauthn";

#[derive(Debug, Default)]
struct CookieState {
    xsrf: String,
    hg_login: String,
}

pub struct Authenticator {
    storage: Storage,
    base_url: String,
    http: reqwest::Client,
    cookies: Mutex<CookieState>,
}

struct ResponseCookie {
    name: String,
    value: String,
    expires_at: Option<DateTime<Utc>>,
}

fn parse_cookies(
    headers: impl Iterator<Item = reqwest::header::HeaderValue>,
) -> Vec<ResponseCookie> {
    let mut cookies = Vec::new();
    for header in headers {
        let Ok(raw) = header.to_str() else {
            continue;
        };
        let mut parts = raw.split(';');
        let Some(pair) = parts.next() else {
            continue;
        };
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        let mut expires_at = None;
        for attribute in parts {
            let attribute = attribute.trim();
            let Some((key, value)) = attribute.split_once('=') else {
                continue;
            };
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim();
            if key == "expires" {
                if let Ok(parsed) = DateTime::parse_from_rfc2822(value) {
                    expires_at = Some(parsed.with_timezone(&Utc));
                } else if let Some(without_weekday) =
                    value.split_once(',').map(|(_, rest)| rest.trim())
                {
                    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(
                        without_weekday,
                        "%d %b %Y %H:%M:%S GMT",
                    ) {
                        expires_at = Some(DateTime::from_naive_utc_and_offset(naive, Utc));
                    }
                }
            } else if key == "max-age" {
                if let Ok(seconds) = value.parse::<i64>() {
                    if let Some(expiry) = Utc::now().checked_add_signed(Duration::seconds(seconds))
                    {
                        expires_at = Some(match expires_at {
                            Some(previous) if previous < expiry => previous,
                            _ => expiry,
                        });
                    }
                }
            }
        }
        cookies.push(ResponseCookie {
            name: name.trim().to_string(),
            value: value.trim().to_string(),
            expires_at,
        });
    }
    cookies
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

impl Authenticator {
    pub fn new<P>(storage_path: P, base_url: &str) -> Result<Self>
    where
        P: AsRef<std::path::Path>,
    {
        let storage = Storage::new(storage_path)?;
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            storage,
            base_url: normalize_web_authn_base_url(base_url),
            http,
            cookies: Mutex::new(CookieState::default()),
        })
    }

    pub fn set_cookies(&self, xsrf_token: &str, hg_login: &str) {
        let mut cookies = self.cookies.lock().unwrap_or_else(PoisonError::into_inner);
        cookies.xsrf = xsrf_token.to_string();
        cookies.hg_login = hg_login.to_string();
    }

    fn cookie_snapshot(&self) -> CookieState {
        let cookies = self.cookies.lock().unwrap_or_else(PoisonError::into_inner);
        CookieState {
            xsrf: cookies.xsrf.clone(),
            hg_login: cookies.hg_login.clone(),
        }
    }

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

    pub async fn register(&self, user_name: &str) -> Result<Credential> {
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
        let credential = generate_credential(&rp_id, &user_id, user_name)
            .map_err(|err| Error::Message(format!("generate credential failed: {err}")))?;
        let attestation = Self::create_attestation(&credential, &begin)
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
        let client_data_json = serde_json::to_vec(&client_data)?;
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

    async fn finish_registration(&self, attestation: &Value) -> Result<()> {
        let raw = serde_json::to_vec(attestation)?;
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
        let cookies = parse_cookies(
            response
                .headers()
                .get_all(reqwest::header::SET_COOKIE)
                .iter()
                .cloned(),
        );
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

    async fn finish_authentication(&self, assertion: &Value) -> Result<Tokens> {
        let raw = serde_json::to_vec(assertion)?;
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
        let cookies = parse_cookies(
            response
                .headers()
                .get_all(reqwest::header::SET_COOKIE)
                .iter()
                .cloned(),
        );
        let mut hg_login = String::new();
        let mut xsrf = String::new();
        let mut earliest: Option<DateTime<Utc>> = None;
        for cookie in &cookies {
            let is_auth = if cookie.name == "hglogin" {
                hg_login.clone_from(&cookie.value);
                true
            } else if cookie.name == XSRF_HEADER {
                xsrf.clone_from(&cookie.value);
                true
            } else {
                false
            };
            if is_auth {
                if let Some(expiry) = cookie.expires_at {
                    earliest = Some(match earliest {
                        Some(previous) if previous <= expiry => previous,
                        _ => expiry,
                    });
                }
            }
        }
        if hg_login.is_empty() || xsrf.is_empty() {
            return Err(Error::Message("missing authentication cookies".into()));
        }
        let expires_at = earliest.unwrap_or_else(|| Utc::now() + Duration::hours(8));
        self.set_cookies(&xsrf, &hg_login);
        Ok(Tokens {
            hg_login,
            xsrf_token: xsrf,
            expires_at: Some(expires_at),
            origin: Some(self.base_url.clone()),
        })
    }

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

struct RegistrationBegin {
    rp_id: String,
    user_id: String,
    challenge: String,
}

#[derive(Deserialize)]
struct BeginRegistration {
    #[serde(rename = "publicKey")]
    public_key: RegistrationPublicKey,
}

#[derive(Deserialize)]
struct RegistrationPublicKey {
    #[serde(default)]
    rp: RegistrationRp,
    #[serde(default)]
    user: RegistrationUser,
    #[serde(default)]
    challenge: String,
}

#[derive(Deserialize, Default)]
struct RegistrationRp {
    #[serde(default)]
    id: String,
}

#[derive(Deserialize, Default)]
struct RegistrationUser {
    #[serde(default)]
    id: String,
}

#[derive(Deserialize)]
struct BeginAuthResponse {
    #[serde(rename = "publicKey")]
    public_key: BeginAuthPublicKey,
}

#[derive(Deserialize)]
struct BeginAuthPublicKey {
    #[serde(default)]
    challenge: String,
    #[serde(default)]
    timeout: i64,
    #[serde(default, rename = "rpId")]
    rp_id: String,
}
