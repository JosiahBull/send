//! Error types for the server.

use axum::{extract::multipart::MultipartError, response::IntoResponse};

/// A convienent wrapper over `Result`, specifically catering to a server error.
pub type ServerResult<T> = Result<T, ServerError>;

/// A kitchen-sink error type for the server.
#[derive(Debug, thiserror::Error)]
#[allow(
    clippy::missing_docs_in_private_items,
    reason = "Error type is self explanatory"
)]
pub enum ServerError {
    // Generic
    #[error("Upload not found")]
    NotFound,
    #[error("Bad request: {reason}")]
    BadRequest { reason: String },
    #[error("Internal server error: {0}")]
    Internal(String),

    // Config
    #[error("Missing environment variable: {0}")]
    MissingEnvVar(&'static str),
    #[error("Invalid environment variable: {0}: {1}, failed due to: {2}")]
    InvalidEnvVar(&'static str, String, String),

    // Auth
    #[error("Unauthorized")]
    Unauthorized,

    // Specific Validation or User Errors
    #[error("Expiry must be between {min:?} and {max:?}")]
    InvalidExpiry {
        min: std::time::Duration,
        max: std::time::Duration,
    },
    #[error("File too big")]
    FileTooBig,
    #[error("Invalid file name")]
    InvalidFileName,
    #[error("Exceeded maximum allowed size of integer")]
    OverflowError,
    #[error("Upload expired")]
    UploadExpired,
    #[error("Upload offset does not match the committed offset")]
    UploadOffsetConflict,

    // Wrapped errors
    #[error(transparent)]
    ParseError(#[from] std::num::ParseIntError),
    #[error(transparent)]
    ChonoOutOfRange(#[from] chrono::OutOfRangeError),
    #[error(transparent)]
    MultipartError(MultipartError),
    #[error(transparent)]
    SqlxError(#[from] sqlx::Error),
    #[error(transparent)]
    TokioIoError(#[from] tokio::io::Error),
    #[error(transparent)]
    DatabaseError(#[from] database::DatabaseError),
    #[error(transparent)]
    ReqwestError(#[from] reqwest::Error),
    #[error(transparent)]
    TokioTimeoutError(#[from] tokio::time::error::Elapsed),
    #[error(transparent)]
    TokioJoinError(#[from] tokio::task::JoinError),
    #[error(transparent)]
    ExporterBuildError(#[from] opentelemetry_otlp::ExporterBuildError),
}

impl From<MultipartError> for ServerError {
    fn from(error: MultipartError) -> Self {
        if error.status() == axum::http::StatusCode::PAYLOAD_TOO_LARGE {
            Self::FileTooBig
        } else {
            Self::MultipartError(error)
        }
    }
}

impl ServerError {
    /// Get the appropriate [`axum::http::StatusCode`] to be returned to the user based on the error
    /// variant.
    const fn status_code(&self) -> axum::http::StatusCode {
        match self {
            Self::NotFound => axum::http::StatusCode::NOT_FOUND,
            Self::Internal(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Self::Unauthorized => axum::http::StatusCode::FORBIDDEN,
            Self::BadRequest { .. } => axum::http::StatusCode::BAD_REQUEST,
            Self::MissingEnvVar(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Self::InvalidEnvVar(_, _, _) => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Self::MultipartError { .. } => axum::http::StatusCode::BAD_REQUEST,
            Self::ParseError(_) => axum::http::StatusCode::BAD_REQUEST,
            Self::InvalidExpiry { .. } => axum::http::StatusCode::BAD_REQUEST,
            Self::FileTooBig => axum::http::StatusCode::PAYLOAD_TOO_LARGE,
            Self::InvalidFileName => axum::http::StatusCode::BAD_REQUEST,
            Self::OverflowError => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Self::UploadOffsetConflict => axum::http::StatusCode::CONFLICT,
            Self::UploadExpired => axum::http::StatusCode::BAD_REQUEST,
            Self::ChonoOutOfRange(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Self::SqlxError(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Self::TokioIoError(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Self::DatabaseError(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Self::ReqwestError(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Self::TokioTimeoutError(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Self::TokioJoinError(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            Self::ExporterBuildError(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl IntoResponse for ServerError {
    fn into_response(self) -> axum::http::Response<axum::body::Body> {
        let status_code = self.status_code();
        if status_code.as_u16() == 400 {
            tracing::debug!(error = ?self, "Bad request");
            axum::http::Response::builder()
                .status(self.status_code())
                .body(self.to_string().into())
                .expect("Failed to create response")
        } else if status_code.is_server_error() {
            tracing::error!(error = ?self, "Internal server error");
            axum::http::Response::builder()
                .status(self.status_code())
                .body("Internal server error".into())
                .expect("Failed to create response")
        } else {
            tracing::debug!(error = ?self, "Client error");
            axum::http::Response::builder()
                .status(self.status_code())
                .body(self.to_string().into())
                .expect("Failed to create response")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks that internal server errors omit sensitive details from HTTP responses.
    #[tokio::test]
    async fn internal_errors_do_not_expose_details() {
        let response = ServerError::TokioIoError(std::io::Error::other("private storage path"))
            .into_response();
        assert_eq!(
            response.status(),
            axum::http::StatusCode::INTERNAL_SERVER_ERROR
        );
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .expect("read error response");
        assert_eq!(body.as_ref(), b"Internal server error");
    }
}
