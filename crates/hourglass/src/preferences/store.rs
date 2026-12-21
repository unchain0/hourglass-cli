use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row as _, SqlitePool, postgres::PgPoolOptions, sqlite::SqlitePoolOptions};
use std::str::FromStr as _;

use crate::models::Rejection;
use crate::time_util::is_zero;
use crate::{Error, Result};

/// User notification preferences. Contains high-sensitivity Telegram Chat IDs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserPreference {
    pub id: i64,
    pub chat_id: i64,
    pub username: String,
    /// JSON array stored in the `sections` column.
    pub sections: String,
    pub enabled: bool,
    pub authorized: bool,
    pub language: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub data_retention: DateTime<Utc>,
}

impl Default for UserPreference {
    fn default() -> Self {
        let now = Utc::now();
        Self {
            id: 0,
            chat_id: 0,
            username: String::new(),
            sections: "null".into(),
            enabled: true,
            authorized: false,
            language: String::new(),
            created_at: now,
            updated_at: now,
            data_retention: crate::time_util::zero_datetime(),
        }
    }
}

impl UserPreference {
    #[must_use]
    pub fn sections_list(&self) -> Vec<String> {
        serde_json::from_str::<Vec<String>>(&self.sections).unwrap_or_default()
    }

    pub fn set_sections(&mut self, sections: &[String]) {
        self.sections = serde_json::to_string(sections).unwrap_or_else(|_| "[]".into());
    }
}

/// Audit trail row for data access.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuditLog {
    pub id: i64,
    pub user_id: i64,
    pub action: String,
    pub timestamp: DateTime<Utc>,
    pub purpose: String,
}

/// Execution history row for scheduled jobs.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct JobExecution {
    pub id: i64,
    pub job_name: String,
    pub executed_at: DateTime<Utc>,
    pub success: bool,
    pub error_msg: String,
}

/// Chat that contacted the bot, separate from authorization.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiscoveredChat {
    pub id: i64,
    pub chat_id: i64,
    pub username: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub message_count: i64,
}

/// Persisted rejection event.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RejectionLog {
    pub id: i64,
    pub section: String,
    pub who: String,
    pub what: String,
    pub when_label: String,
    pub occurred_at: DateTime<Utc>,
    pub recorded_at: DateTime<Utc>,
}

#[async_trait]
pub trait PreferenceStore: Send + Sync {
    async fn get(&self, chat_id: i64) -> Result<Option<UserPreference>>;
    async fn save(&self, pref: &mut UserPreference) -> Result<()>;
    async fn delete(&self, chat_id: i64) -> Result<()>;
    async fn list(&self) -> Result<Vec<UserPreference>>;
    async fn record_discovered_chat(&self, _chat_id: i64, _username: &str) -> Result<()> {
        Ok(())
    }
}

/// SQLite/PostgreSQL backed preference store.
pub enum Store {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self {
            Self::Sqlite(_) => "sqlite",
            Self::Postgres(_) => "postgres",
        };
        f.debug_struct("Store").field("kind", &kind).finish()
    }
}

const SQLITE_SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS user_preferences (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        chat_id INTEGER NOT NULL UNIQUE,
        username TEXT NOT NULL DEFAULT '',
        sections TEXT NOT NULL DEFAULT '',
        enabled BOOLEAN NOT NULL DEFAULT 1,
        authorized BOOLEAN NOT NULL DEFAULT 0,
        language TEXT NOT NULL DEFAULT 'en',
        created_at DATETIME NOT NULL,
        updated_at DATETIME NOT NULL,
        data_retention DATETIME NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_user_preferences_authorized ON user_preferences(authorized)",
    "CREATE INDEX IF NOT EXISTS idx_user_preferences_data_retention ON user_preferences(data_retention)",
    "CREATE TABLE IF NOT EXISTS job_executions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        job_name TEXT NOT NULL,
        executed_at DATETIME NOT NULL,
        success BOOLEAN NOT NULL DEFAULT 0,
        error_msg TEXT NOT NULL DEFAULT ''
    )",
    "CREATE INDEX IF NOT EXISTS idx_job_executions_job_name ON job_executions(job_name)",
    "CREATE INDEX IF NOT EXISTS idx_job_executions_executed_at ON job_executions(executed_at)",
    "CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL DEFAULT 0,
        action TEXT NOT NULL DEFAULT '',
        timestamp DATETIME NOT NULL,
        purpose TEXT NOT NULL DEFAULT ''
    )",
    "CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id)",
    "CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp)",
    "CREATE TABLE IF NOT EXISTS discovered_chats (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        chat_id INTEGER NOT NULL UNIQUE,
        username TEXT NOT NULL DEFAULT '',
        first_seen DATETIME NOT NULL,
        last_seen DATETIME NOT NULL,
        message_count INTEGER NOT NULL DEFAULT 1
    )",
    "CREATE INDEX IF NOT EXISTS idx_discovered_chats_first_seen ON discovered_chats(first_seen)",
    "CREATE INDEX IF NOT EXISTS idx_discovered_chats_last_seen ON discovered_chats(last_seen)",
    "CREATE TABLE IF NOT EXISTS rejection_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        section TEXT NOT NULL,
        who TEXT NOT NULL DEFAULT '',
        what TEXT NOT NULL DEFAULT '',
        when_label TEXT NOT NULL DEFAULT '',
        occurred_at DATETIME NOT NULL,
        recorded_at DATETIME NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_rejection_logs_section ON rejection_logs(section)",
    "CREATE INDEX IF NOT EXISTS idx_rejection_logs_occurred_at ON rejection_logs(occurred_at)",
    "CREATE INDEX IF NOT EXISTS idx_rejection_logs_recorded_at ON rejection_logs(recorded_at)",
];

const POSTGRES_SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS user_preferences (
        id BIGSERIAL PRIMARY KEY,
        chat_id BIGINT NOT NULL UNIQUE,
        username VARCHAR(255) NOT NULL DEFAULT '',
        sections TEXT NOT NULL DEFAULT '',
        enabled BOOLEAN NOT NULL DEFAULT TRUE,
        authorized BOOLEAN NOT NULL DEFAULT FALSE,
        language VARCHAR(255) NOT NULL DEFAULT 'en',
        created_at TIMESTAMPTZ NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL,
        data_retention TIMESTAMPTZ NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_user_preferences_authorized ON user_preferences(authorized)",
    "CREATE INDEX IF NOT EXISTS idx_user_preferences_data_retention ON user_preferences(data_retention)",
    "CREATE TABLE IF NOT EXISTS job_executions (
        id BIGSERIAL PRIMARY KEY,
        job_name VARCHAR(255) NOT NULL,
        executed_at TIMESTAMPTZ NOT NULL,
        success BOOLEAN NOT NULL DEFAULT FALSE,
        error_msg TEXT NOT NULL DEFAULT ''
    )",
    "CREATE INDEX IF NOT EXISTS idx_job_executions_job_name ON job_executions(job_name)",
    "CREATE INDEX IF NOT EXISTS idx_job_executions_executed_at ON job_executions(executed_at)",
    "CREATE TABLE IF NOT EXISTS audit_logs (
        id BIGSERIAL PRIMARY KEY,
        user_id BIGINT NOT NULL DEFAULT 0,
        action VARCHAR(100) NOT NULL DEFAULT '',
        timestamp TIMESTAMPTZ NOT NULL,
        purpose VARCHAR(100) NOT NULL DEFAULT ''
    )",
    "CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id)",
    "CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp)",
    "CREATE TABLE IF NOT EXISTS discovered_chats (
        id BIGSERIAL PRIMARY KEY,
        chat_id BIGINT NOT NULL UNIQUE,
        username VARCHAR(255) NOT NULL DEFAULT '',
        first_seen TIMESTAMPTZ NOT NULL,
        last_seen TIMESTAMPTZ NOT NULL,
        message_count BIGINT NOT NULL DEFAULT 1
    )",
    "CREATE INDEX IF NOT EXISTS idx_discovered_chats_first_seen ON discovered_chats(first_seen)",
    "CREATE INDEX IF NOT EXISTS idx_discovered_chats_last_seen ON discovered_chats(last_seen)",
    "CREATE TABLE IF NOT EXISTS rejection_logs (
        id BIGSERIAL PRIMARY KEY,
        section VARCHAR(255) NOT NULL,
        who VARCHAR(255) NOT NULL DEFAULT '',
        what VARCHAR(255) NOT NULL DEFAULT '',
        when_label VARCHAR(255) NOT NULL DEFAULT '',
        occurred_at TIMESTAMPTZ NOT NULL,
        recorded_at TIMESTAMPTZ NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_rejection_logs_section ON rejection_logs(section)",
    "CREATE INDEX IF NOT EXISTS idx_rejection_logs_occurred_at ON rejection_logs(occurred_at)",
    "CREATE INDEX IF NOT EXISTS idx_rejection_logs_recorded_at ON rejection_logs(recorded_at)",
];

#[expect(
    clippy::needless_pass_by_value,
    reason = "used directly as a map_err function pointer"
)]
fn db_err(err: sqlx::Error) -> Error {
    Error::Database(err.to_string())
}

fn map_preference_row(row: &sqlx::sqlite::SqliteRow) -> Result<UserPreference> {
    Ok(UserPreference {
        id: row.try_get("id").map_err(db_err)?,
        chat_id: row.try_get("chat_id").map_err(db_err)?,
        username: row.try_get("username").map_err(db_err)?,
        sections: row.try_get("sections").map_err(db_err)?,
        enabled: row.try_get("enabled").map_err(db_err)?,
        authorized: row.try_get("authorized").map_err(db_err)?,
        language: row.try_get("language").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        updated_at: row.try_get("updated_at").map_err(db_err)?,
        data_retention: row.try_get("data_retention").map_err(db_err)?,
    })
}

fn map_preference_pg(row: &sqlx::postgres::PgRow) -> Result<UserPreference> {
    Ok(UserPreference {
        id: row.try_get("id").map_err(db_err)?,
        chat_id: row.try_get("chat_id").map_err(db_err)?,
        username: row.try_get("username").map_err(db_err)?,
        sections: row.try_get("sections").map_err(db_err)?,
        enabled: row.try_get("enabled").map_err(db_err)?,
        authorized: row.try_get("authorized").map_err(db_err)?,
        language: row.try_get("language").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        updated_at: row.try_get("updated_at").map_err(db_err)?,
        data_retention: row.try_get("data_retention").map_err(db_err)?,
    })
}

impl Store {
    pub async fn new_sqlite(db_path: &str) -> Result<Self> {
        let in_memory = db_path == ":memory:" || db_path.starts_with("file::memory:");
        if !in_memory {
            let path = std::path::Path::new(db_path);
            if let Some(parent) = path.parent() {
                let dir = if parent.as_os_str().is_empty() || parent == std::path::Path::new(".") {
                    let home = std::env::var("HOME").unwrap_or_default();
                    std::path::PathBuf::from(home)
                        .join(".local")
                        .join("share")
                        .join("hourglass-cli")
                } else {
                    parent.to_path_buf()
                };
                crate::fs_util::ensure_private_dir(&dir).map_err(|err| {
                    Error::Message(format!("failed to ensure secure directory: {err}"))
                })?;
            }
        }
        let mut options = sqlx::sqlite::SqliteConnectOptions::new();
        if in_memory {
            options = options.in_memory(true);
        } else {
            options = options.filename(db_path).create_if_missing(true);
        }
        let pool = SqlitePoolOptions::new()
            .max_connections(if in_memory { 1 } else { 5 })
            .connect_with(options)
            .await
            .map_err(|err| Error::Message(format!("failed to open database: {err}")))?;
        for pragma in [
            "PRAGMA foreign_keys = ON",
            "PRAGMA journal_mode = WAL",
            "PRAGMA synchronous = NORMAL",
            "PRAGMA busy_timeout = 5000",
        ] {
            sqlx::query(pragma)
                .execute(&pool)
                .await
                .map_err(|err| Error::Message(format!("failed to set {pragma}: {err}")))?;
        }
        for statement in SQLITE_SCHEMA {
            sqlx::query(statement)
                .execute(&pool)
                .await
                .map_err(|err| Error::Message(format!("failed to migrate database: {err}")))?;
        }
        if !in_memory {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600)).map_err(
                |err| Error::Message(format!("failed to set database permissions: {err}")),
            )?;
        }
        Ok(Self::Sqlite(pool))
    }

    pub async fn new_postgres(dsn: &str) -> Result<Self> {
        let pool = if dsn.starts_with("postgres://") || dsn.starts_with("postgresql://") {
            PgPoolOptions::new()
                .max_connections(5)
                .connect(dsn)
                .await
                .map_err(|err| Error::Message(format!("failed to open postgres database: {err}")))?
        } else {
            let options = parse_postgres_dsn(dsn)?;
            PgPoolOptions::new()
                .max_connections(5)
                .connect_with(options)
                .await
                .map_err(|err| Error::Message(format!("failed to open postgres database: {err}")))?
        };
        for statement in POSTGRES_SCHEMA {
            sqlx::query(statement)
                .execute(&pool)
                .await
                .map_err(|err| Error::Message(format!("failed to migrate database: {err}")))?;
        }
        Ok(Self::Postgres(pool))
    }

    pub async fn close(&self) {
        match self {
            Self::Sqlite(pool) => pool.close().await,
            Self::Postgres(pool) => pool.close().await,
        }
    }

    async fn log_access(&self, user_id: i64, action: &str, purpose: &str) {
        let now = Utc::now();
        let result: std::result::Result<u64, sqlx::Error> = match self {
            Self::Sqlite(pool) => {
                sqlx::query(
                    "INSERT INTO audit_logs (user_id, action, timestamp, purpose) VALUES (?, ?, ?, ?)",
                )
                .bind(user_id)
                .bind(action)
                .bind(now)
                .bind(purpose)
                .execute(pool)
                .await
                .map(|done| done.rows_affected())
            }
            Self::Postgres(pool) => {
                sqlx::query(
                    "INSERT INTO audit_logs (user_id, action, timestamp, purpose) VALUES ($1, $2, $3, $4)",
                )
                .bind(user_id)
                .bind(action)
                .bind(now)
                .bind(purpose)
                .execute(pool)
                .await
                .map(|done| done.rows_affected())
            }
        };
        if let Err(err) = result {
            tracing::warn!(error = %err, "audit log write failed");
        }
    }

    pub async fn get(&self, chat_id: i64) -> Result<Option<UserPreference>> {
        let pref = match self {
            Self::Sqlite(pool) => {
                let row = sqlx::query(
                    "SELECT id, chat_id, username, sections, enabled, authorized, language, created_at, updated_at, data_retention FROM user_preferences WHERE chat_id = ? LIMIT 1",
                )
                .bind(chat_id)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?;
                row.as_ref().map(map_preference_row).transpose()?
            }
            Self::Postgres(pool) => {
                let row = sqlx::query(
                    "SELECT id, chat_id, username, sections, enabled, authorized, language, created_at, updated_at, data_retention FROM user_preferences WHERE chat_id = $1 LIMIT 1",
                )
                .bind(chat_id)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?;
                row.as_ref().map(map_preference_pg).transpose()?
            }
        };
        if let Some(pref) = &pref {
            self.log_access(pref.id, "data_accessed", "preference_retrieval")
                .await;
        }
        Ok(pref)
    }

    pub async fn save(&self, pref: &mut UserPreference) -> Result<()> {
        if is_zero(&pref.data_retention) {
            pref.data_retention = Utc::now() + Duration::days(90);
        }
        let action = if pref.id == 0 {
            "data_created"
        } else {
            "data_modified"
        };
        match self {
            Self::Sqlite(pool) => {
                if pref.id == 0 {
                    let id: i64 = sqlx::query_scalar(
                        "INSERT INTO user_preferences (chat_id, username, sections, enabled, authorized, language, created_at, updated_at, data_retention) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
                    )
                    .bind(pref.chat_id)
                    .bind(&pref.username)
                    .bind(&pref.sections)
                    .bind(pref.enabled)
                    .bind(pref.authorized)
                    .bind(&pref.language)
                    .bind(pref.created_at)
                    .bind(pref.updated_at)
                    .bind(pref.data_retention)
                    .fetch_one(pool)
                    .await
                    .map_err(db_err)?;
                    pref.id = id;
                } else {
                    sqlx::query(
                        "UPDATE user_preferences SET chat_id = ?, username = ?, sections = ?, enabled = ?, authorized = ?, language = ?, created_at = ?, updated_at = ?, data_retention = ? WHERE id = ?",
                    )
                    .bind(pref.chat_id)
                    .bind(&pref.username)
                    .bind(&pref.sections)
                    .bind(pref.enabled)
                    .bind(pref.authorized)
                    .bind(&pref.language)
                    .bind(pref.created_at)
                    .bind(pref.updated_at)
                    .bind(pref.data_retention)
                    .bind(pref.id)
                    .execute(pool)
                    .await
                    .map_err(db_err)?;
                }
            }
            Self::Postgres(pool) => {
                if pref.id == 0 {
                    let id: i64 = sqlx::query_scalar(
                        "INSERT INTO user_preferences (chat_id, username, sections, enabled, authorized, language, created_at, updated_at, data_retention) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id",
                    )
                    .bind(pref.chat_id)
                    .bind(&pref.username)
                    .bind(&pref.sections)
                    .bind(pref.enabled)
                    .bind(pref.authorized)
                    .bind(&pref.language)
                    .bind(pref.created_at)
                    .bind(pref.updated_at)
                    .bind(pref.data_retention)
                    .fetch_one(pool)
                    .await
                    .map_err(db_err)?;
                    pref.id = id;
                } else {
                    sqlx::query(
                        "UPDATE user_preferences SET chat_id = $1, username = $2, sections = $3, enabled = $4, authorized = $5, language = $6, created_at = $7, updated_at = $8, data_retention = $9 WHERE id = $10",
                    )
                    .bind(pref.chat_id)
                    .bind(&pref.username)
                    .bind(&pref.sections)
                    .bind(pref.enabled)
                    .bind(pref.authorized)
                    .bind(&pref.language)
                    .bind(pref.created_at)
                    .bind(pref.updated_at)
                    .bind(pref.data_retention)
                    .bind(pref.id)
                    .execute(pool)
                    .await
                    .map_err(db_err)?;
                }
            }
        }
        self.log_access(pref.id, action, "preference_update").await;
        Ok(())
    }

    pub async fn delete(&self, chat_id: i64) -> Result<()> {
        let Some(pref) = self.get(chat_id).await? else {
            return Err(Error::Database("record not found".into()));
        };
        self.log_access(pref.id, "data_deleted", "user_deletion")
            .await;
        match self {
            Self::Sqlite(pool) => {
                sqlx::query("DELETE FROM user_preferences WHERE chat_id = ?")
                    .bind(chat_id)
                    .execute(pool)
                    .await
                    .map_err(db_err)?;
            }
            Self::Postgres(pool) => {
                sqlx::query("DELETE FROM user_preferences WHERE chat_id = $1")
                    .bind(chat_id)
                    .execute(pool)
                    .await
                    .map_err(db_err)?;
            }
        }
        Ok(())
    }

    pub async fn list(&self) -> Result<Vec<UserPreference>> {
        let prefs = match self {
            Self::Sqlite(pool) => {
                let rows = sqlx::query(
                    "SELECT id, chat_id, username, sections, enabled, authorized, language, created_at, updated_at, data_retention FROM user_preferences",
                )
                .fetch_all(pool)
                .await
                .map_err(db_err)?;
                rows.iter()
                    .map(map_preference_row)
                    .collect::<Result<Vec<_>>>()?
            }
            Self::Postgres(pool) => {
                let rows = sqlx::query(
                    "SELECT id, chat_id, username, sections, enabled, authorized, language, created_at, updated_at, data_retention FROM user_preferences",
                )
                .fetch_all(pool)
                .await
                .map_err(db_err)?;
                rows.iter()
                    .map(map_preference_pg)
                    .collect::<Result<Vec<_>>>()?
            }
        };
        for pref in &prefs {
            self.log_access(pref.id, "data_accessed", "bulk_listing")
                .await;
        }
        Ok(prefs)
    }

    pub async fn record_job_execution(
        &self,
        job_name: &str,
        success: bool,
        error_msg: &str,
    ) -> Result<()> {
        let now = Utc::now();
        match self {
            Self::Sqlite(pool) => {
                sqlx::query(
                    "INSERT INTO job_executions (job_name, executed_at, success, error_msg) VALUES (?, ?, ?, ?)",
                )
                .bind(job_name)
                .bind(now)
                .bind(success)
                .bind(error_msg)
                .execute(pool)
                .await
                .map_err(db_err)?;
            }
            Self::Postgres(pool) => {
                sqlx::query(
                    "INSERT INTO job_executions (job_name, executed_at, success, error_msg) VALUES ($1, $2, $3, $4)",
                )
                .bind(job_name)
                .bind(now)
                .bind(success)
                .bind(error_msg)
                .execute(pool)
                .await
                .map_err(db_err)?;
            }
        }
        Ok(())
    }

    pub async fn save_rejections(&self, rejections: &[Rejection]) -> Result<()> {
        if rejections.is_empty() {
            return Ok(());
        }
        let recorded_at = Utc::now();
        match self {
            Self::Sqlite(pool) => {
                let mut tx = pool.begin().await.map_err(db_err)?;
                for rejection in rejections {
                    let occurred_at = if is_zero(&rejection.timestamp) {
                        recorded_at
                    } else {
                        rejection.timestamp
                    };
                    sqlx::query(
                        "INSERT INTO rejection_logs (section, who, what, when_label, occurred_at, recorded_at) VALUES (?, ?, ?, ?, ?, ?)",
                    )
                    .bind(&rejection.section)
                    .bind(&rejection.who)
                    .bind(&rejection.what)
                    .bind(&rejection.when)
                    .bind(occurred_at)
                    .bind(recorded_at)
                    .execute(&mut *tx)
                    .await
                    .map_err(db_err)?;
                }
                tx.commit().await.map_err(db_err)?;
            }
            Self::Postgres(pool) => {
                let mut tx = pool.begin().await.map_err(db_err)?;
                for rejection in rejections {
                    let occurred_at = if is_zero(&rejection.timestamp) {
                        recorded_at
                    } else {
                        rejection.timestamp
                    };
                    sqlx::query(
                        "INSERT INTO rejection_logs (section, who, what, when_label, occurred_at, recorded_at) VALUES ($1, $2, $3, $4, $5, $6)",
                    )
                    .bind(&rejection.section)
                    .bind(&rejection.who)
                    .bind(&rejection.what)
                    .bind(&rejection.when)
                    .bind(occurred_at)
                    .bind(recorded_at)
                    .execute(&mut *tx)
                    .await
                    .map_err(db_err)?;
                }
                tx.commit().await.map_err(db_err)?;
            }
        }
        Ok(())
    }

    pub async fn get_last_execution(&self, job_name: &str) -> Result<Option<DateTime<Utc>>> {
        match self {
            Self::Sqlite(pool) => {
                let row = sqlx::query(
                    "SELECT executed_at FROM job_executions WHERE job_name = ? ORDER BY executed_at DESC LIMIT 1",
                )
                .bind(job_name)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?;
                row.map(|row| row.try_get("executed_at").map_err(db_err))
                    .transpose()
            }
            Self::Postgres(pool) => {
                let row = sqlx::query(
                    "SELECT executed_at FROM job_executions WHERE job_name = $1 ORDER BY executed_at DESC LIMIT 1",
                )
                .bind(job_name)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?;
                row.map(|row| row.try_get("executed_at").map_err(db_err))
                    .transpose()
            }
        }
    }

    pub async fn cleanup_expired_data(&self) -> Result<u64> {
        let now = Utc::now();
        let rows: u64 = match self {
            Self::Sqlite(pool) => {
                sqlx::query("DELETE FROM user_preferences WHERE data_retention < ?")
                    .bind(now)
                    .execute(pool)
                    .await
                    .map(|done| done.rows_affected())
            }
            Self::Postgres(pool) => {
                sqlx::query("DELETE FROM user_preferences WHERE data_retention < $1")
                    .bind(now)
                    .execute(pool)
                    .await
                    .map(|done| done.rows_affected())
            }
        }
        .map_err(db_err)?;
        Ok(rows)
    }

    pub async fn save_discovered_chat(&self, chat_id: i64, username: &str) -> Result<()> {
        let existing = match self {
            Self::Sqlite(pool) => {
                let row = sqlx::query(
                    "SELECT id, username FROM discovered_chats WHERE chat_id = ? LIMIT 1",
                )
                .bind(chat_id)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?;
                row.map(|row| {
                    Ok::<_, Error>((
                        row.try_get::<i64, _>("id").map_err(db_err)?,
                        row.try_get::<String, _>("username").map_err(db_err)?,
                    ))
                })
                .transpose()?
            }
            Self::Postgres(pool) => {
                let row = sqlx::query(
                    "SELECT id, username FROM discovered_chats WHERE chat_id = $1 LIMIT 1",
                )
                .bind(chat_id)
                .fetch_optional(pool)
                .await
                .map_err(db_err)?;
                row.map(|row| {
                    Ok::<_, Error>((
                        row.try_get::<i64, _>("id").map_err(db_err)?,
                        row.try_get::<String, _>("username").map_err(db_err)?,
                    ))
                })
                .transpose()?
            }
        };
        let now = Utc::now();
        match (existing, self) {
            (None, Self::Sqlite(pool)) => {
                sqlx::query(
                    "INSERT INTO discovered_chats (chat_id, username, first_seen, last_seen, message_count) VALUES (?, ?, ?, ?, 1)",
                )
                .bind(chat_id)
                .bind(username)
                .bind(now)
                .bind(now)
                .execute(pool)
                .await
                .map_err(db_err)?;
            }
            (None, Self::Postgres(pool)) => {
                sqlx::query(
                    "INSERT INTO discovered_chats (chat_id, username, first_seen, last_seen, message_count) VALUES ($1, $2, $3, $4, 1)",
                )
                .bind(chat_id)
                .bind(username)
                .bind(now)
                .bind(now)
                .execute(pool)
                .await
                .map_err(db_err)?;
            }
            (Some((id, current_username)), Self::Sqlite(pool)) => {
                let new_username = if !username.is_empty() && current_username.is_empty() {
                    username
                } else {
                    current_username.as_str()
                };
                sqlx::query(
                    "UPDATE discovered_chats SET username = ?, last_seen = ?, message_count = message_count + 1 WHERE id = ?",
                )
                .bind(new_username)
                .bind(now)
                .bind(id)
                .execute(pool)
                .await
                .map_err(db_err)?;
            }
            (Some((id, current_username)), Self::Postgres(pool)) => {
                let new_username = if !username.is_empty() && current_username.is_empty() {
                    username
                } else {
                    current_username.as_str()
                };
                sqlx::query(
                    "UPDATE discovered_chats SET username = $1, last_seen = $2, message_count = message_count + 1 WHERE id = $3",
                )
                .bind(new_username)
                .bind(now)
                .bind(id)
                .execute(pool)
                .await
                .map_err(db_err)?;
            }
        }
        Ok(())
    }

    pub async fn get_discovered_chat(&self, chat_id: i64) -> Result<Option<DiscoveredChat>> {
        let row = match self {
            Self::Sqlite(pool) => {
                sqlx::query("SELECT id, chat_id, username, first_seen, last_seen, message_count FROM discovered_chats WHERE chat_id = ? LIMIT 1")
                    .bind(chat_id)
                    .fetch_optional(pool)
                    .await
                    .map_err(db_err)?
                    .map(|row| map_discovered_sqlite(&row))
                    .transpose()?
            }
            Self::Postgres(pool) => {
                sqlx::query("SELECT id, chat_id, username, first_seen, last_seen, message_count FROM discovered_chats WHERE chat_id = $1 LIMIT 1")
                    .bind(chat_id)
                    .fetch_optional(pool)
                    .await
                    .map_err(db_err)?
                    .map(|row| map_discovered_pg(&row))
                    .transpose()?
            }
        };
        Ok(row)
    }

    pub async fn list_discovered_chats(&self) -> Result<Vec<DiscoveredChat>> {
        match self {
            Self::Sqlite(pool) => {
                let rows = sqlx::query("SELECT id, chat_id, username, first_seen, last_seen, message_count FROM discovered_chats ORDER BY first_seen DESC")
                    .fetch_all(pool)
                    .await
                    .map_err(db_err)?;
                rows.iter().map(map_discovered_sqlite).collect()
            }
            Self::Postgres(pool) => {
                let rows = sqlx::query("SELECT id, chat_id, username, first_seen, last_seen, message_count FROM discovered_chats ORDER BY first_seen DESC")
                    .fetch_all(pool)
                    .await
                    .map_err(db_err)?;
                rows.iter().map(map_discovered_pg).collect()
            }
        }
    }
}

fn map_discovered_sqlite(row: &sqlx::sqlite::SqliteRow) -> Result<DiscoveredChat> {
    Ok(DiscoveredChat {
        id: row.try_get("id").map_err(db_err)?,
        chat_id: row.try_get("chat_id").map_err(db_err)?,
        username: row.try_get("username").map_err(db_err)?,
        first_seen: row.try_get("first_seen").map_err(db_err)?,
        last_seen: row.try_get("last_seen").map_err(db_err)?,
        message_count: row.try_get("message_count").map_err(db_err)?,
    })
}

fn map_discovered_pg(row: &sqlx::postgres::PgRow) -> Result<DiscoveredChat> {
    Ok(DiscoveredChat {
        id: row.try_get("id").map_err(db_err)?,
        chat_id: row.try_get("chat_id").map_err(db_err)?,
        username: row.try_get("username").map_err(db_err)?,
        first_seen: row.try_get("first_seen").map_err(db_err)?,
        last_seen: row.try_get("last_seen").map_err(db_err)?,
        message_count: row.try_get("message_count").map_err(db_err)?,
    })
}

#[async_trait]
impl PreferenceStore for Store {
    async fn get(&self, chat_id: i64) -> Result<Option<UserPreference>> {
        Self::get(self, chat_id).await
    }

    async fn save(&self, pref: &mut UserPreference) -> Result<()> {
        Self::save(self, pref).await
    }

    async fn delete(&self, chat_id: i64) -> Result<()> {
        Self::delete(self, chat_id).await
    }

    async fn list(&self) -> Result<Vec<UserPreference>> {
        Self::list(self).await
    }

    async fn record_discovered_chat(&self, chat_id: i64, username: &str) -> Result<()> {
        Self::save_discovered_chat(self, chat_id, username).await
    }
}

fn parse_postgres_dsn(dsn: &str) -> Result<sqlx::postgres::PgConnectOptions> {
    let mut options = sqlx::postgres::PgConnectOptions::new();
    let mut ssl_mode: Option<String> = None;
    for part in dsn.split_whitespace() {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let value = value.trim_matches('\'');
        match key {
            "host" => options = options.host(value),
            "port" => {
                let port: u16 = value
                    .parse()
                    .map_err(|_err| Error::Config(format!("invalid postgres port {value:?}")))?;
                options = options.port(port);
            }
            "user" => options = options.username(value),
            "password" => options = options.password(value),
            "dbname" => options = options.database(value),
            "sslmode" => ssl_mode = Some(value.to_string()),
            _ => {}
        }
    }
    if let Some(mode) = ssl_mode {
        let parsed = sqlx::postgres::PgSslMode::from_str(&mode)
            .map_err(|_err| Error::Config(format!("invalid postgres sslmode {mode:?}")))?;
        options = options.ssl_mode(parsed);
    }
    Ok(options)
}
