//! Hourglass CLI library: authenticated HTTP session, WebAuthn assertion,
//! rejections/notifications reads, and the parity gate.

#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::module_name_repetitions
)]

pub mod api;
pub mod client;
pub mod conform;
pub mod error;
pub mod models;
pub mod parity;
pub mod redact;
pub mod session;
pub mod webauthn;

pub use error::{Error, Result};
pub use models::{BeginResponse, Credential, Notification, Rejection, StoredCredentials, Tokens};

/// Hourglass web origin used for `WebAuthn` client data.
pub const WEB_ORIGIN: &str = "https://app.hourglass-app.com";
/// The only `WebAuthn` relying-party id the CLI will sign for.
pub const RP_ID: &str = "hourglass-app.com";
/// API prefix every request is mounted under.
pub const API_BASE: &str = "/api/v0.2";
/// Header carrying the XSRF token.
pub const XSRF_HEADER: &str = "X-Hourglass-XSRF-Token";
/// Header that selects the v2 per-field nonce format.
pub const E2E_HEADER: &str = "X-Hourglass-E2E";
pub const E2E_HEADER_VERSION: &str = "2";
