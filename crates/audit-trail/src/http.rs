//! Axum middleware that sets up an [`AuditContext`] per request (feature `axum`).
//!
//! ```ignore
//! let app = Router::new()/* routes */
//!     .layer(axum::middleware::from_fn(audit_trail::http::audit_context_layer)); // as the LAST layer = outermost
//! ```
//!
//! The client ip comes from the [`ClientIp`] extension (set it in your own middleware behind your reverse
//! proxy, after validating `X-Forwarded-For`), or else from `ConnectInfo<SocketAddr>` (where
//! `web_guard::client_addr` puts the real address). Headers are deliberately NOT trusted here.

use std::net::SocketAddr;

use axum::{
    extract::{ConnectInfo, Request},
    http::{HeaderName, HeaderValue},
    middleware::Next,
    response::Response,
};
use uuid::Uuid;

use crate::context::AuditContext;

/// Client ip, validated by your own proxy middleware.
#[derive(Clone, Debug)]
pub struct ClientIp(pub String);

fn sanitize_request_id(v: &str) -> Option<String> {
    let ok = !v.is_empty() && v.len() <= 64 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    ok.then(|| v.to_owned())
}

pub async fn audit_context_layer(req: Request, next: Next) -> Response {
    let ip = req
        .extensions()
        .get::<ClientIp>()
        .map(|c| c.0.clone())
        .or_else(|| req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_string()));
    let user_agent = req
        .headers()
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.chars().take(256).collect::<String>());
    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_request_id)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let mut ctx = AuditContext::new().with_user_agent(user_agent);
    ctx.ip = ip;
    ctx.request_id = Some(request_id.clone());

    let mut res = ctx.scope(next.run(req)).await;
    if let Ok(v) = HeaderValue::from_str(&request_id) {
        res.headers_mut().entry(HeaderName::from_static("x-request-id")).or_insert(v);
    }
    res
}
