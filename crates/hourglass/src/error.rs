//! Crate error types and the CLI error wrapper that carries an exit code.

use thiserror::Error;

/// Failure modes shared by the library and CLI.
#[expect(
    clippy::error_impl_error,
    reason = "Error is the conventional crate error type name"
)]
#[derive(Debug, Error)]
pub enum Error {
    /// HTTP transport failure.
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    /// JSON encoding or decoding failure.
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    /// Filesystem or stream I/O failure.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// Non-success HTTP response from the Hourglass API.
    #[error("api {status} for {path}: {body}")]
    Status {
        /// HTTP status code returned.
        status: u16,
        /// Request path that produced the response.
        path: String,
        /// Response body text returned by the server.
        body: String,
    },
    /// WebAuthn protocol or credential failure.
    #[error("webauthn: {0}")]
    Webauthn(String),
    /// Free-form error message.
    #[error("{0}")]
    Message(String),
}

/// Crate result alias defaulting to [`enum@Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Error carrying the CLI exit code (2 for guardrail rejections).
#[derive(Debug, Clone, Error)]
#[error("{message}")]
pub struct CliError {
    /// Message printed to the terminal before exiting.
    pub message: String,
    /// Process exit code associated with the failure.
    pub code: u8,
}

impl CliError {
    /// Builds a guardrail rejection that exits with code 2.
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

    /// Builds a general CLI error that exits with code 1.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_error_builders_and_conversion_set_exit_codes() {
        let guardrail = CliError::exit2("blocked");
        assert_eq!(guardrail.message, "blocked");
        assert_eq!(guardrail.code, 2);

        let general = CliError::code1("failed");
        assert_eq!(general.message, "failed");
        assert_eq!(general.code, 1);

        let converted = CliError::from(Error::Message("boom".into()));
        assert_eq!(converted.message, "boom");
        assert_eq!(converted.code, 1);
    }

    #[test]
    fn status_error_display_includes_request_details() {
        let error = Error::Status {
            status: 400,
            path: "/api/v0.2/test".into(),
            body: "bad request".into(),
        };
        assert_eq!(error.to_string(), "api 400 for /api/v0.2/test: bad request");
    }
}
