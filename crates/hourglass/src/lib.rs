//! Hourglass automation library: authenticated HTTP session, `WebAuthn` auth,
//! scheduler, Telegram bot, preferences storage, cart import, and the parity
//! gate for the generated API registry.

#![cfg_attr(
    test,
    expect(
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::panic,
        reason = "unit tests assert with panicking helpers"
    )
)]

pub mod api;
pub mod auth;
pub mod bot;
pub mod cart;
pub mod client;
pub mod config;
pub mod conform;
pub mod error;
pub mod fs_util;
pub mod hg;
pub mod i18n;
pub mod logger;
pub mod models;
pub mod notify;
pub mod parity;
pub mod preferences;
pub mod redact;
pub mod rejection_cache;
pub mod scheduler;
pub mod session;
pub mod telemetry;
pub mod time_util;
pub mod webauthn;

pub use error::{CliError, Error, Result};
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
