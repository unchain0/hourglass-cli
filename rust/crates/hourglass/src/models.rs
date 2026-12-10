use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// One row of `GET /scheduling/notifications/{from}_{to}[/{type}]`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Notification {
    #[serde(default)]
    pub id: i64,
    #[serde(default, rename = "congregationId")]
    pub congregation_id: i64,
    #[serde(default)]
    pub date: String,
    #[serde(default)]
    pub classroom: i64,
    #[serde(default)]
    pub part: i64,
    #[serde(default, rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub flag: i64,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub assignee: i64,
}

/// A declined assignment, the unit the RPA reports.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Rejection {
    pub section: String,
    pub who: String,
    pub what: String,
    pub when: String,
    pub status: String,
}

impl Notification {
    #[must_use]
    pub fn is_declined(&self) -> bool {
        self.status.eq_ignore_ascii_case("declined")
    }

    #[must_use]
    pub fn into_rejection(self, section: &str) -> Rejection {
        Rejection {
            section: section.to_string(),
            who: self.assignee.to_string(),
            what: format!("{} {} ({})", self.kind, self.part, self.date),
            when: self.date,
            status: self.status,
        }
    }
}

/// `GET /auth/webauthn/login/begin`.
#[derive(Debug, Clone, Deserialize)]
pub struct BeginResponse {
    #[serde(rename = "publicKey")]
    pub public_key: PublicKeyOptions,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PublicKeyOptions {
    pub challenge: String,
    #[serde(default)]
    pub timeout: i64,
    #[serde(rename = "rpId", default)]
    pub rp_id: String,
}

/// Credential file written by the Go daemon: `private_key` is base64 (std) of
/// a PKCS#8 DER P-256 key; `id` and `user_id` are base64url without padding.
#[derive(Clone, Deserialize, Serialize)]
pub struct Credential {
    pub id: String,
    pub private_key: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub user_id: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub rp_id: String,
    #[serde(default)]
    pub sign_count: u32,
    #[serde(default)]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_used_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("id", &self.id)
            .field("private_key", &crate::redact::MASK)
            .field("public_key", &self.public_key)
            .field("user_id", &self.user_id)
            .field("user_name", &self.user_name)
            .field("rp_id", &self.rp_id)
            .field("sign_count", &self.sign_count)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StoredCredentials {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub credentials: Vec<Credential>,
    #[serde(default)]
    pub updated_at: Option<DateTime<Utc>>,
}

const fn default_version() -> u32 {
    1
}

/// Persisted auth cookies (`~/.hourglass-rpa/auth-tokens.json`).
#[derive(Clone, Deserialize, Serialize, Default)]
pub struct Tokens {
    #[serde(default)]
    pub hg_login: String,
    #[serde(default)]
    pub xsrf_token: String,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    /// Origin the cookies were issued for; a token file without it is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
}

impl std::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tokens")
            .field(
                "hg_login",
                &if self.hg_login.is_empty() {
                    ""
                } else {
                    crate::redact::MASK
                },
            )
            .field(
                "xsrf_token",
                &if self.xsrf_token.is_empty() {
                    ""
                } else {
                    crate::redact::MASK
                },
            )
            .field("expires_at", &self.expires_at)
            .field("origin", &self.origin)
            .finish()
    }
}

impl Tokens {
    #[must_use]
    pub fn is_usable(&self) -> bool {
        !self.hg_login.is_empty() && !self.xsrf_token.is_empty()
    }
}

impl StoredCredentials {
    #[must_use]
    pub fn first(&self) -> Option<&Credential> {
        self.credentials.first()
    }
}
