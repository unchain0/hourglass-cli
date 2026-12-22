//! hourglass-cli library: authenticated HTTP session, `WebAuthn` auth,
//! cart import, and the parity gate for the generated API registry.

#![cfg_attr(
    test,
    expect(
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::panic,
        reason = "unit tests assert with panicking helpers"
    )
)]

/// Generated API registry and endpoint metadata.
pub mod api;
/// Browser-based and WebAuthn authentication flows.
pub mod auth;
/// Cart import and cart editing helpers.
pub mod cart;
/// Authenticated API client with dry-run write gating.
pub mod client;
/// Runtime configuration loaded from environment variables.
pub mod config;
/// Conformance checks for the generated API registry.
pub mod conform;
/// Shared error types and CLI exit mapping.
pub mod error;
/// Filesystem helpers for reading and writing state files.
pub mod fs_util;
/// Hourglass API module implementations.
pub mod hg;
/// Domain models shared by analyzers, cart, and storage.
pub mod models;
/// Parity checks against the generated API registry.
pub mod parity;
/// Redaction helpers for logs and diagnostics.
pub mod redact;
/// Authenticated HTTP session and token refresh logic.
pub mod session;
/// Date, time, and Go duration parsing helpers.
pub mod time_util;
/// `WebAuthn` assertion and credential verification.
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
/// Value of [`E2E_HEADER`] that selects the v2 nonce format.
pub const E2E_HEADER_VERSION: &str = "2";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_constants_and_reexports_are_available() {
        let constants = [
            WEB_ORIGIN,
            RP_ID,
            API_BASE,
            XSRF_HEADER,
            E2E_HEADER,
            E2E_HEADER_VERSION,
        ];
        assert!(constants.iter().all(|value| !value.is_empty()));

        let _ = CliError::code1("x");
        let _ = Error::Message("x".into());
        let _: Option<Rejection> = None;
        let _: Option<BeginResponse> = None;
        let _: Option<Credential> = None;
        let _: Option<Notification> = None;
        let _: Option<StoredCredentials> = None;
        let _: Option<Tokens> = None;
    }
}
