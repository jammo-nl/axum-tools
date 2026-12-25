//! Starting an app. Every app has the same first settings, [`Server`], and the same behaviour around its router:
//!
//! - it listens on `BIND`, and the address of the visitor is that behind the proxies in `TRUSTED_PROXIES`
//!   ([`web::client_addr`](crate::web::client_addr) is in it, so do not add that yourself);
//! - `GET /healthz` answers `ok`, or 503 when the check of the app fails ([`Server::health`]);
//! - it tells systemd when it is ready (`Type=notify`);
//! - on SIGTERM and Ctrl-C it takes no new requests and finishes those it has, for at most [`STOP_WITHIN`].
//!
//! ```no_run
//! # async fn f() -> Result<(), Box<dyn std::error::Error>> {
//! let server = axum_tools::server::Server::from_env()?;
//! let router = axum::Router::new();                       // made with server.public_url, server.data_dir, ...
//! server.run(router).await?;
//! # Ok(()) }
//! ```

use std::{future::Future, io, net::SocketAddr, path::PathBuf, pin::Pin, sync::Arc, time::Duration};

use axum::{
    http::StatusCode,
    middleware::from_fn_with_state,
    routing::get,
    Router,
};

use crate::{
    settings::{self, SettingsError},
    web::{client_addr, TrustedProxies},
};

/// How long requests may take after the signal to stop. (A websocket never finishes by itself.)
pub const STOP_WITHIN: Duration = Duration::from_secs(10);

/// The key on a developer's computer.
const DEVELOPMENT: &str = "development-secret-not-for-a-server";

type Check = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// The settings every app has.
#[derive(Clone)]
pub struct Server {
    /// `BIND`: where it listens. Default: 127.0.0.1:3000
    pub bind: SocketAddr,
    /// `PUBLIC_URL`: the address visitors use, without a `/` at the end. Default: http://localhost:<port>
    pub public_url: String,
    /// `DATA_DIR`: the only folder the app writes in. It is made when it is missing. Default: `data`
    pub data_dir: PathBuf,
    /// `APP_SECRET`: at least 32 characters. Only without https there is a default, that anybody can know.
    pub app_secret: String,
    /// `TRUSTED_PROXIES`: the web servers in front of it. Default: this machine
    pub proxies: TrustedProxies,
    check: Option<Check>,
}

impl Server {
    pub fn from_env() -> Result<Self, SettingsError> {
        let server = Self::from(|name| std::env::var(name).ok())?;
        std::fs::create_dir_all(&server.data_dir).map_err(|e| SettingsError(vec![format!("DATA_DIR {}: {e}", server.data_dir.display())]))?;
        Ok(server)
    }

    /// From anywhere, for tests.
    pub fn from(get: impl Fn(&str) -> Option<String>) -> Result<Self, SettingsError> {
        let mut wrong = Vec::new();
        let bind: Option<SocketAddr> = settings::load("bind", &get, Some("127.0.0.1:3000"), &mut wrong);
        let port = bind.map_or(3000, |b| b.port());
        let public_url: Option<String> = settings::load("public_url", &get, Some(&format!("http://localhost:{port}")), &mut wrong);
        let public_url = public_url.unwrap_or_default().trim_end_matches('/').to_owned();
        let https = is_https(&public_url);
        if !https && !public_url.starts_with("http://") {
            wrong.push("PUBLIC_URL must start with https:// or http://".into());
        }
        let data_dir: Option<PathBuf> = settings::load("data_dir", &get, Some("data"), &mut wrong);
        let app_secret = match settings::load::<Option<String>>("app_secret", &get, None, &mut wrong).flatten() {
            Some(s) if !https || (s.len() >= 32 && s != DEVELOPMENT) => s,
            None if !https => DEVELOPMENT.into(),
            set => {
                let what = if set.is_some() { "too short, or the example" } else { "missing" };
                wrong.push(format!("APP_SECRET is {what}: use at least 32 random characters (openssl rand -hex 32)"));
                String::new()
            }
        };
        let proxies = match settings::load::<Option<String>>("trusted_proxies", &get, None, &mut wrong).flatten() {
            Some(list) => list.parse().map_err(|e| wrong.push(format!("TRUSTED_PROXIES: {e}"))).ok(),
            None => Some(TrustedProxies::loopback()),
        };
        match (bind, data_dir, proxies) {
            (Some(bind), Some(data_dir), Some(proxies)) if wrong.is_empty() => Ok(Self { bind, public_url, data_dir, app_secret, proxies, check: None }),
            _ => Err(SettingsError(wrong)),
        }
    }

    /// Visitors come over https. Then cookies are only for https, and can have a `__Host-` name.
    pub fn https(&self) -> bool {
        is_https(&self.public_url)
    }

    /// `DATABASE_URL`, or else a SQLite file in `DATA_DIR`.
    pub fn database_url(&self, set: Option<&str>, file: &str) -> String {
        set.map_or_else(|| format!("sqlite://{}/{file}", self.data_dir.display()), str::to_owned)
    }

    /// What `/healthz` checks, such as a query on the database.
    pub fn health<F: Future<Output = bool> + Send + 'static>(mut self, check: impl Fn() -> F + Send + Sync + 'static) -> Self {
        self.check = Some(Arc::new(move || Box::pin(check())));
        self
    }

    /// The router with everything around it, as [`run`](Self::run) starts it.
    pub fn wrap(&self, app: Router) -> Router {
        let check = self.check.clone();
        let healthz = move || async move {
            match check {
                Some(check) if !check().await => (StatusCode::SERVICE_UNAVAILABLE, "not healthy"),
                _ => (StatusCode::OK, "ok"),
            }
        };
        // (as a fallback, so a route of the app cannot be in the way)
        Router::new().route("/healthz", get(healthz)).fallback_service(app).layer(from_fn_with_state(self.proxies.clone(), client_addr))
    }

    /// Runs until it is told to stop.
    pub async fn run(self, app: Router) -> io::Result<()> {
        let app = self.wrap(app).into_make_service_with_connect_info::<SocketAddr>();
        let mut stop = signals()?;
        let listener = tokio::net::TcpListener::bind(self.bind).await.map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", self.bind)))?;
        tracing::info!("listening on http://{}, for {}", listener.local_addr()?, self.public_url);
        ready()?;
        let (told, stopping) = tokio::sync::oneshot::channel();
        let serve = axum::serve(listener, app).with_graceful_shutdown(async move {
            stop.recv().await;
            let _ = told.send(());
        });
        tokio::select! {
            result = async { serve.await } => result,
            _ = async {
                let _ = stopping.await;
                tokio::time::sleep(STOP_WITHIN).await;
            } => {
                tracing::warn!("some requests did not finish in time");
                Ok(())
            }
        }
    }
}

fn is_https(url: &str) -> bool {
    url.to_ascii_lowercase().starts_with("https://")
}

#[cfg(unix)]
fn signals() -> io::Result<tokio::sync::mpsc::Receiver<()>> {
    use tokio::signal::unix::{signal, SignalKind};
    let (mut terminate, mut interrupt) = (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?);
    let (send, receive) = tokio::sync::mpsc::channel(1);
    tokio::spawn(async move {
        tokio::select! { _ = terminate.recv() => {}, _ = interrupt.recv() => {} }
        let _ = send.send(()).await;
    });
    Ok(receive)
}

#[cfg(not(unix))]
fn signals() -> io::Result<tokio::sync::mpsc::Receiver<()>> {
    let (send, receive) = tokio::sync::mpsc::channel(1);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = send.send(()).await;
    });
    Ok(receive)
}

/// Tells systemd (`Type=notify`) that the start succeeded; does nothing elsewhere.
fn ready() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if let Some(socket) = std::env::var_os("NOTIFY_SOCKET") {
        use std::os::{linux::net::SocketAddrExt, unix::{ffi::OsStrExt, net::{SocketAddr, UnixDatagram}}};
        let to = match socket.as_bytes() {
            [b'@', name @ ..] => SocketAddr::from_abstract_name(name)?,
            _ => SocketAddr::from_pathname(&socket)?,
        };
        UnixDatagram::unbound()?.send_to_addr(b"READY=1", &to)?;
    }
    Ok(())
}
