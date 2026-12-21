use crate::preferences::store::Store;
use crate::{Error, Result};

#[derive(Debug, Clone, Default)]
pub struct DatabaseConfig {
    pub kind: String,
    pub dsn: String,
    pub host: String,
    pub port: String,
    pub user: String,
    pub password: String,
    pub db_name: String,
    pub ssl_mode: String,
}

impl DatabaseConfig {
    #[must_use]
    pub fn build_postgres_dsn(&self) -> String {
        if !self.dsn.is_empty() {
            return self.dsn.clone();
        }
        format!(
            "host={} port={} user={} password={} dbname={} sslmode={}",
            self.host, self.port, self.user, self.password, self.db_name, self.ssl_mode
        )
    }
}

fn get_env(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

#[must_use]
pub fn new_database_config_from_env() -> DatabaseConfig {
    let db_type = std::env::var("DB_TYPE").unwrap_or_else(|_| "sqlite".to_string());
    if db_type == "postgres" {
        DatabaseConfig {
            kind: db_type,
            dsn: String::new(),
            host: get_env("DB_HOST", "localhost"),
            port: get_env("DB_PORT", "5432"),
            user: get_env("DB_USER", ""),
            password: get_env("DB_PASSWORD", ""),
            db_name: get_env("DB_NAME", "hourglass"),
            ssl_mode: get_env("DB_SSLMODE", "disable"),
        }
    } else {
        DatabaseConfig {
            kind: db_type,
            dsn: get_env("DB_PATH", "data/preferences.db"),
            ..DatabaseConfig::default()
        }
    }
}

pub async fn new_store_from_config(cfg: Option<&DatabaseConfig>) -> Result<Store> {
    let fallback = new_database_config_from_env();
    let cfg = cfg.unwrap_or(&fallback);
    let kind = if cfg.kind.is_empty() {
        "sqlite"
    } else {
        cfg.kind.as_str()
    };
    match kind {
        "postgres" => {
            let dsn = cfg.build_postgres_dsn();
            Store::new_postgres(&dsn).await
        }
        "sqlite" => Store::new_sqlite(&cfg.dsn).await,
        other => Err(Error::Config(format!("unsupported database type: {other}"))),
    }
}
