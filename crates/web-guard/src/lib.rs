//! Basic protection for an axum app with cookies and forms.
//!
//! ```
//! use axum::{middleware::{from_fn_with_state, map_response_with_state}, routing::post, Router};
//! use web_guard::{client_addr, same_origin, security_headers, SameOrigin, SecurityHeaders, TrustedProxies};
//!
//! let app: Router = Router::new()
//!     .route("/save", post(|| async { "ok" }))
//!     .layer(from_fn_with_state(SameOrigin::new().except("/api/"), same_origin))
//!     .layer(map_response_with_state(SecurityHeaders::default(), security_headers))
//!     // last, so the outermost: everything that follows sees the real address
//!     .layer(from_fn_with_state(TrustedProxies::loopback(), client_addr));
//! // axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
//! ```
#![forbid(unsafe_code)]

mod addr;
mod headers;
mod origin;

pub use addr::{client_addr, client_ip, ProxyError, TrustedProxies};
pub use headers::{security_headers, Frames, SecurityHeaders};
pub use origin::{same_origin, SameOrigin};

use axum_extra::extract::cookie::{Cookie, SameSite};

/// A cookie that JavaScript cannot read and that is not sent along with forms of other sites. `secure`: https only;
/// turn that off only for development over http.
pub fn cookie(name: impl Into<String>, value: impl Into<String>, secure: bool) -> Cookie<'static> {
    Cookie::build((name.into(), value.into())).path("/").http_only(true).secure(secure).same_site(SameSite::Lax).build()
}
