use thiserror::Error;

#[expect(
    clippy::error_impl_error,
    reason = "Error is the conventional crate error type name"
)]
#[derive(Debug, Error)]
pub enum Error {
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("database: {0}")]
    Database(String),
    #[error("config: {0}")]
    Config(String),
    #[error("api {status} for {path}: {body}")]
    Status {
        status: u16,
        path: String,
        body: String,
    },
    #[error("webauthn: {0}")]
    Webauthn(String),
    #[error("{0}")]
    Message(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Error carrying the CLI exit code (2 for guardrail rejections).
#[derive(Debug, Clone, Error)]
#[error("{message}")]
pub struct CliError {
    pub message: String,
    pub code: u8,
}

impl CliError {
    #[must_use]
    pub fn exit2<S>(message: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            message: message.into(),
            code: 2,
        }
    }

    #[must_use]
    pub fn code1<S>(message: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            message: message.into(),
            code: 1,
        }
    }
}

impl From<Error> for CliError {
    fn from(value: Error) -> Self {
        Self {
            message: value.to_string(),
            code: 1,
        }
    }
}
