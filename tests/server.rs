use std::time::Duration;

use axum::{body::Body, extract::ConnectInfo, http::Request, routing::get, Router};
use axum_tools::server::Server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

fn from(vars: &[(&str, &str)]) -> Result<Server, String> {
    Server::from(|name| vars.iter().find(|(k, _)| *k == name).map(|(_, v)| v.to_string())).map_err(|e| e.to_string())
}

#[test]
fn works_without_settings_on_a_developers_computer() {
    let s = from(&[]).unwrap();
    assert_eq!((s.bind.to_string().as_str(), s.public_url.as_str(), s.https()), ("127.0.0.1:3000", "http://localhost:3000", false));
    assert_eq!(s.database_url(None, "site.db"), "sqlite://data/site.db");
    assert_eq!(s.database_url(Some("postgres://x"), "site.db"), "postgres://x");
    assert_eq!(from(&[("BIND", "127.0.0.1:8080")]).unwrap().public_url, "http://localhost:8080");
}

#[test]
fn a_public_site_does_not_start_with_a_known_or_short_secret() {
    let url = ("PUBLIC_URL", "https://site.nl/");
    let long = "x".repeat(32);
    assert_eq!(from(&[url, ("APP_SECRET", &long)]).unwrap().public_url, "https://site.nl");
    for bad in ["", "short", "development-secret-not-for-a-server"] {
        assert!(from(&[url, ("APP_SECRET", bad)]).is_err(), "{bad}");
    }
}

#[test]
fn everything_that_is_wrong_at_once() {
    let e = from(&[("BIND", "x"), ("PUBLIC_URL", "site.nl"), ("TRUSTED_PROXIES", "y")]).err().unwrap();
    assert!(e.contains("BIND") && e.contains("PUBLIC_URL") && e.contains("TRUSTED_PROXIES"), "{e}");
}

async fn text(app: &Router, path: &str) -> (u16, String) {
    let mut r = Request::get(path).header("x-forwarded-for", "192.0.2.7").body(Body::empty()).unwrap();
    r.extensions_mut().insert(ConnectInfo("127.0.0.1:1".parse::<std::net::SocketAddr>().unwrap()));
    let r = app.clone().oneshot(r).await.unwrap();
    let status = r.status().as_u16();
    (status, String::from_utf8(axum::body::to_bytes(r.into_body(), 1000).await.unwrap().to_vec()).unwrap())
}

#[tokio::test]
async fn healthz_and_the_visitor() {
    let app = || Router::new().route("/ip", get(|ConnectInfo(a): ConnectInfo<std::net::SocketAddr>| async move { a.ip().to_string() }));
    let good = from(&[]).unwrap().wrap(app().route("/healthz", get(|| async { "from the app" })));
    assert_eq!(text(&good, "/healthz").await, (200, "ok".into()));
    assert_eq!(text(&good, "/ip").await, (200, "192.0.2.7".into()));
    assert_eq!(text(&good, "/none").await.0, 404);
    let bad = from(&[]).unwrap().health(|| async { false }).wrap(app());
    assert_eq!(text(&bad, "/healthz").await.0, 503);
}

/// The signal goes to this whole process: keep it the only test that runs a server.
#[tokio::test]
async fn finishes_requests_before_it_stops() {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let slow = Router::new().route("/", get(|| async {
        tokio::time::sleep(Duration::from_millis(600)).await;
        "finished"
    }));
    let bind = format!("127.0.0.1:{port}");
    let server = tokio::spawn(from(&[("BIND", &bind)]).unwrap().run(slow));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut c = tokio::net::TcpStream::connect(&bind).await.unwrap();
    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let pid = std::process::id().to_string();
    assert!(std::process::Command::new("kill").args(["-TERM", &pid]).status().unwrap().success());
    let mut answer = String::new();
    c.read_to_string(&mut answer).await.unwrap();
    assert!(answer.ends_with("finished"), "{answer}");
    tokio::time::timeout(Duration::from_secs(3), server).await.expect("stops").unwrap().unwrap();
}
