use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};

/// Errors a store implementation returns.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Unique constraint violated (the username or credential id already exists, for example).
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("backend: {0}")]
    Backend(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl StoreError {
    pub fn backend(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::Backend(e.into())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("not authenticated")]
    Unauthenticated,
    #[error("invalid or expired challenge")]
    InvalidChallenge,
    #[error("too many attempts")]
    TooManyAttempts,
    #[error("username already taken")]
    UsernameTaken,
    #[error("invalid username")]
    InvalidUsername,
    #[error("password does not meet policy: {0}")]
    WeakPassword(&'static str),
    #[error("method not configured")]
    NotConfigured,
    #[error("method already configured")]
    AlreadyConfigured,
    #[error("recent authentication required")]
    ReauthRequired,
    #[error("cannot remove the last credential")]
    LastCredential,
    /// The refresh token was just used by a parallel request; the client already has a new one.
    #[error("refresh token just rotated")]
    RefreshConflict,
    #[error("crypto failure")]
    Crypto,
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("internal: {0}")]
    Internal(String),
    #[cfg(feature = "webauthn")]
    #[error("webauthn: {0}")]
    WebAuthn(#[from] webauthn_rs::prelude::WebauthnError),
}

impl From<serde_json::Error> for AuthError {
    fn from(e: serde_json::Error) -> Self {
        Self::Internal(format!("serde: {e}"))
    }
}

impl AuthError {
    fn status_and_code(&self) -> (StatusCode, &'static str) {
        use AuthError::*;
        match self {
            InvalidCredentials => (StatusCode::UNAUTHORIZED, "invalid_credentials"),
            Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthenticated"),
            InvalidChallenge => (StatusCode::UNAUTHORIZED, "invalid_challenge"),
            TooManyAttempts => (StatusCode::TOO_MANY_REQUESTS, "too_many_attempts"),
            UsernameTaken => (StatusCode::CONFLICT, "username_taken"),
            AlreadyConfigured => (StatusCode::CONFLICT, "already_configured"),
            ReauthRequired => (StatusCode::FORBIDDEN, "reauth_required"),
            LastCredential => (StatusCode::CONFLICT, "last_credential"),
            RefreshConflict => (StatusCode::CONFLICT, "refresh_conflict"),
            InvalidUsername => (StatusCode::BAD_REQUEST, "invalid_username"),
            WeakPassword(_) => (StatusCode::BAD_REQUEST, "weak_password"),
            NotConfigured => (StatusCode::BAD_REQUEST, "not_configured"),
            // Internal details never go to the client; log them here with your own tracing.
            _ => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
        }
    }

    /// Short, stable error code (fit for logs and audit details; never contains internal details).
    pub fn code(&self) -> &'static str {
        self.status_and_code().1
    }
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let (status, code) = self.status_and_code();
        (status, Json(serde_json::json!({ "error": code }))).into_response()
    }
}
