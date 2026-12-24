//! Axum integration.
//!
//! ```ignore
//! struct Contact { name: String, email: String, message: String }   // + Deserialize
//! impl GuardedForm for Contact { const ID: &'static str = "contact"; }
//!
//! async fn contact(Guarded(form): Guarded<Contact>) -> StatusCode { StatusCode::NO_CONTENT }
//!
//! let app = Router::new()
//!     .route("/contact", post(contact))
//!     .nest("/forms", axum_tools::forms::web::router())   // /forms/challenge/{id} and /forms/widget.js
//!     .with_state(guard);                          // or your own state with `FromRef`
//! ```
//!
//! The rate limiter uses [`ClientKey`] from the request extensions, or else the ip from `ConnectInfo` (behind a reverse
//! proxy, put the real address there first, for example with `crate::web::client_addr`). Without either, all clients share one limit.

use std::net::SocketAddr;

use axum::{
    body::to_bytes,
    extract::{ConnectInfo, FromRef, FromRequest, Path, Request, State},
    http::{header, Extensions, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::{de::DeserializeOwned, Deserialize};

use crate::forms::{FormGuard, GuardError, Proof, WIDGET_JS};

/// Key for rate limiting, set by your own middleware (a validated client ip, for example).
#[derive(Clone, Debug)]
pub struct ClientKey(pub String);

/// Ties a struct to a form id; a challenge for one form does not work on another.
pub trait GuardedForm: DeserializeOwned + Send {
    const ID: &'static str;
}

/// Checked submission. Must (like `Json`) be the last argument of your handler.
pub struct Guarded<T>(pub T);

#[derive(Deserialize)]
struct Submission {
    fields: serde_json::Value,
    #[serde(default)]
    honeypot: String,
    proof: Proof,
}

fn client_key(ext: &Extensions) -> String {
    if let Some(k) = ext.get::<ClientKey>() {
        return k.0.clone();
    }
    ext.get::<ConnectInfo<SocketAddr>>().map_or_else(|| "unknown".into(), |c| crate::limit::client_key(&c.0.ip().to_string()))
}

impl<S, T> FromRequest<S> for Guarded<T>
where
    FormGuard: FromRef<S>,
    S: Send + Sync,
    T: GuardedForm,
{
    type Rejection = GuardError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let guard = FormGuard::from_ref(state);
        guard.check_rate(&format!("submit:{}", client_key(req.extensions())))?;

        // Require JSON: a cross-site `<form>` cannot send that content type without a CORS preflight.
        let is_json = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.split(';').next().is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json")));
        if !is_json {
            return Err(GuardError::Malformed);
        }

        let body = to_bytes(req.into_body(), guard.config().max_body_bytes)
            .await
            .map_err(|_| GuardError::TooLarge)?;
        let sub: Submission = serde_json::from_slice(&body).map_err(|_| GuardError::Malformed)?;
        // Parse the fields first, so a typo does not consume the challenge.
        let value = serde_json::from_value(sub.fields).map_err(|_| GuardError::Malformed)?;
        guard.verify(T::ID, &sub.proof, &sub.honeypot).await?;
        Ok(Guarded(value))
    }
}

impl IntoResponse for GuardError {
    fn into_response(self) -> Response {
        use GuardError::*;
        let (status, code) = match &self {
            RateLimited => (StatusCode::TOO_MANY_REQUESTS, "rate_limited"),
            TooLarge => (StatusCode::PAYLOAD_TOO_LARGE, "too_large"),
            Malformed => (StatusCode::BAD_REQUEST, "malformed"),
            InvalidForm => (StatusCode::NOT_FOUND, "unknown_form"),
            Expired => (StatusCode::BAD_REQUEST, "expired"),
            Config(_) | Store(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            // Do not tell bots which check they hit.
            Honeypot | BadSignature | TooFast | BadProof | Replayed => (StatusCode::BAD_REQUEST, "rejected"),
        };
        tracing::debug!(error = %self, "form submission rejected");
        (status, Json(serde_json::json!({ "error": code }))).into_response()
    }
}

/// `GET /challenge/{form}` and `GET /widget.js`.
pub fn router<S>() -> Router<S>
where
    FormGuard: FromRef<S>,
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route("/challenge/{form}", get(challenge))
        .route("/widget.js", get(widget))
}

async fn challenge(State(guard): State<FormGuard>, Path(form): Path<String>, req: Request) -> Result<Response, GuardError> {
    guard.check_rate(&format!("challenge:{}", client_key(req.extensions())))?;
    let c = guard.issue(&form)?;
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(c)).into_response())
}

async fn widget() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        WIDGET_JS,
    )
}
