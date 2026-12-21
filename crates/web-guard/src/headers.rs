use std::time::Duration;

use axum::{
    extract::State,
    http::{header, HeaderValue},
    response::Response,
};

/// Who may show the pages in a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frames {
    Nobody,
    SameOrigin,
    /// No header: everybody.
    Anybody,
}

/// Settings of [`security_headers`].
#[derive(Clone, Debug)]
pub struct SecurityHeaders {
    pub frames: Frames,
    pub referrer_policy: HeaderValue,
    /// `Strict-Transport-Security`: for this long browsers use https only. Off by default; it cannot be undone before the period is over.
    pub hsts: Option<Duration>,
}

impl Default for SecurityHeaders {
    fn default() -> Self {
        Self { frames: Frames::Nobody, referrer_policy: HeaderValue::from_static("same-origin"), hsts: None }
    }
}

/// Puts the security headers on every answer (with `map_response_with_state`). What a handler already set stays. If it says
/// with `Content-Security-Policy: frame-ancestors` who may show the page, no `X-Frame-Options` is added.
pub async fn security_headers(State(cfg): State<SecurityHeaders>, mut r: Response) -> Response {
    let h = r.headers_mut();
    h.entry(header::X_CONTENT_TYPE_OPTIONS).or_insert(HeaderValue::from_static("nosniff"));
    h.entry(header::REFERRER_POLICY).or_insert_with(|| cfg.referrer_policy.clone());
    let framed = h.get_all(header::CONTENT_SECURITY_POLICY).iter().any(|v| String::from_utf8_lossy(v.as_bytes()).to_ascii_lowercase().split([';', ',']).any(|d| d.trim_start().starts_with("frame-ancestors")));
    let frames = match cfg.frames {
        Frames::Nobody => Some("DENY"),
        Frames::SameOrigin => Some("SAMEORIGIN"),
        Frames::Anybody => None,
    };
    if let Some(v) = frames.filter(|_| !framed) {
        h.entry(header::X_FRAME_OPTIONS).or_insert(HeaderValue::from_static(v));
    }
    if let Some(v) = cfg.hsts.and_then(|d| HeaderValue::from_str(&format!("max-age={}", d.as_secs())).ok()) {
        h.entry(header::STRICT_TRANSPORT_SECURITY).or_insert(v);
    }
    r
}
