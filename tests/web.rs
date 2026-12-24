//! Everything together, in one app.

use std::net::SocketAddr;

use axum::{
    body::{to_bytes, Body},
    extract::ConnectInfo,
    http::{header, Request, StatusCode},
    middleware::{from_fn_with_state, map_response_with_state},
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use tower::ServiceExt;
use axum_tools::web::*;

fn app() -> Router {
    Router::new()
        .route("/who", post(|ConnectInfo(a): ConnectInfo<SocketAddr>| async move { a.ip().to_string() }))
        .route("/framed", get(|| async { [(header::CONTENT_SECURITY_POLICY, "default-src 'self'; frame-ancestors *"), (header::REFERRER_POLICY, "no-referrer")].into_response() }))
        .layer(from_fn_with_state(SameOrigin::new().message("no"), same_origin))
        .layer(map_response_with_state(SecurityHeaders::default(), security_headers))
        .layer(from_fn_with_state(TrustedProxies::loopback(), client_addr))
}

fn from(peer: &str, req: axum::http::request::Builder) -> Request<Body> {
    req.header("host", "example.com").extension(ConnectInfo(format!("{peer}:4000").parse::<SocketAddr>().unwrap())).body(Body::empty()).unwrap()
}

async fn text(r: axum::response::Response) -> String {
    String::from_utf8(to_bytes(r.into_body(), 9999).await.unwrap().to_vec()).unwrap()
}

#[tokio::test]
async fn the_handler_sees_the_visitor() {
    for (peer, who) in [("127.0.0.1", "192.0.2.1"), ("203.0.113.5", "203.0.113.5")] {
        let r = app().oneshot(from(peer, Request::post("/who").header("origin", "https://example.com").header("x-forwarded-for", "8.8.8.8, 192.0.2.1"))).await.unwrap();
        assert_eq!(text(r).await, who);
    }
}

#[tokio::test]
async fn another_site_is_refused_and_every_answer_has_the_headers() {
    let r = app().oneshot(from("127.0.0.1", Request::post("/who").header("origin", "https://evil.test"))).await.unwrap();
    assert_eq!((r.status(), &r.headers()["x-frame-options"], &r.headers()["x-content-type-options"]), (StatusCode::FORBIDDEN, &"DENY".parse().unwrap(), &"nosniff".parse().unwrap()));
    assert_eq!(text(r).await, "no");
    let r = app().oneshot(from("127.0.0.1", Request::get("/framed"))).await.unwrap();
    assert!(!r.headers().contains_key("x-frame-options"));
    assert_eq!(r.headers().get_all("referrer-policy").iter().collect::<Vec<_>>(), ["no-referrer"]);
}

#[test]
fn a_cookie_is_safe_by_default() {
    assert_eq!(cookie("a", "b", true).to_string(), "a=b; HttpOnly; SameSite=Lax; Secure; Path=/");
}
