use std::path::{Path, PathBuf};

use crate::{Error, Result};

/// Runtime configuration loaded from environment variables.
#[derive(Debug, Clone)]
pub struct Config {
    pub hourglass_url: String,
    pub log_level: String,

    pub hourglass_xsrf_token: String,
    pub hourglass_hglogin: String,
    pub tokens_path: String,
    pub webauthn_credentials_path: String,
    pub chrome_profile_dir: String,
    pub auto_refresh_tokens: bool,

    pub database_url: String,

    pub otlp_endpoint: String,
    pub otlp_headers: String,
    pub telemetry_service_name: String,
    pub telemetry_service_version: String,
    pub deployment_environment: String,

    pub telegram_bot_token: String,
    pub telegram_whitelist: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            hourglass_url: "https://app.hourglass-app.com".into(),
            log_level: "info".into(),
            hourglass_xsrf_token: String::new(),
            hourglass_hglogin: String::new(),
            tokens_path: String::new(),
            webauthn_credentials_path: String::new(),
            chrome_profile_dir: String::new(),
            auto_refresh_tokens: true,
            database_url: String::new(),
            otlp_endpoint: String::new(),
            otlp_headers: String::new(),
            telemetry_service_name: "hourglass-rejections-cli".into(),
            telemetry_service_version: "1.0.0".into(),
            deployment_environment: "production".into(),
            telegram_bot_token: String::new(),
            telegram_whitelist: String::new(),
        }
    }
}

fn env_value(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn env_bool(key: &str, default: bool) -> Result<bool> {
    let Ok(raw) = std::env::var(key) else {
        return Ok(default);
    };
    match raw.as_str() {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => Err(Error::Config(format!(
            "invalid value {raw:?} for {key}: parse error"
        ))),
    }
}

impl Config {
    pub fn load() -> Result<Self> {
        let mut cfg = Self::default();
        cfg.hourglass_url = env_value("HOURGLASS_URL", &cfg.hourglass_url);
        cfg.log_level = env_value("LOG_LEVEL", &cfg.log_level);
        cfg.hourglass_xsrf_token = env_value("HOURGLASS_XSRF_TOKEN", "");
        cfg.hourglass_hglogin = env_value("HOURGLASS_HGLOGIN_COOKIE", "");
        cfg.tokens_path = env_value("TOKENS_PATH", "");
        cfg.webauthn_credentials_path = env_value("WEBAUTHN_CREDENTIALS_PATH", "");
        cfg.chrome_profile_dir = env_value("CHROME_PROFILE_DIR", "");
        cfg.auto_refresh_tokens = env_bool("AUTO_REFRESH_TOKENS", true)?;
        cfg.database_url = env_value("DATABASE_URL", "");
        cfg.otlp_endpoint = env_value("OTEL_EXPORTER_OTLP_ENDPOINT", "");
        cfg.otlp_headers = env_value("OTEL_EXPORTER_OTLP_HEADERS", "");
        cfg.telemetry_service_name = env_value("OTEL_SERVICE_NAME", &cfg.telemetry_service_name);
        cfg.telemetry_service_version =
            env_value("OTEL_SERVICE_VERSION", &cfg.telemetry_service_version);
        cfg.deployment_environment =
            env_value("DEPLOYMENT_ENVIRONMENT", &cfg.deployment_environment);
        cfg.telegram_bot_token = env_value("TELEGRAM_BOT_TOKEN", "");
        cfg.telegram_whitelist = env_value("TELEGRAM_WHITELIST", "");
        Ok(cfg)
    }
}

/// Loads `.env` files without overriding variables already present in the
/// process environment, mirroring the daemon bootstrap order.
pub fn load_env_files() {
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from);
    let locations = [
        PathBuf::from(".env"),
        Path::new("..").join(".env"),
        Path::new("../..").join(".env"),
        home.join(".hourglass-cli").join(".env"),
    ];
    for location in locations {
        if location.is_file() && dotenvy::from_path(&location).is_ok() {
            return;
        }
    }
    let _ = dotenvy::dotenv();
}
