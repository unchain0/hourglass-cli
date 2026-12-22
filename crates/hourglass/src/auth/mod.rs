//! WebAuthn, browser-profile, and token-storage authentication primitives.

/// WebAuthn registration and login ceremonies.
pub mod authenticator;
/// Headless and visible Chrome automation for session extraction.
pub mod browser;
/// Minimal deterministic CBOR encoder for WebAuthn payloads.
pub mod cbor;
/// Host environment detection for headless operation.
pub mod environment;
/// Private on-disk credential storage and key generation.
pub mod storage;
/// Token renewal orchestration with `WebAuthn` and browser fallbacks.
pub mod token_manager;

pub use authenticator::{Authenticator, normalize_web_authn_base_url};
pub use browser::{
    BrowserAuth, launch_chrome_for_manual_login, prepare_chrome_profile,
    wait_for_browser_confirmation,
};
pub use token_manager::TokenManager;
