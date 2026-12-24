//! Demo: password + TOTP + "remember me" + re-auth + forgotten password + magic link,
//! with SQLite storage, an audit trail and roles/permissions. "E-mails" are printed to stdout.
//!
//!   F=auth,password-reset,magic-link,audit,authz,sqlite
//!   export AUTH_KEY=$(cargo run --example auth --features "$F" -- --gen-key)   # once; keep it outside the database
//!   cargo run --example auth --features "$F"
//!   cargo run --example auth --features "$F" -- --make-admin anna               # bootstrap: the first admin (after /register)
//!
//! See docs/auth.md for a walkthrough with curl.

use axum::{
    extract::{ConnectInfo, FromRef, Query, State},
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use axum_tools::audit::{Actor, AuditContext, AuditQuery, Auditor, StdoutSink};
use axum_tools::stores::sqlite::{SqliteAuditStore, SqliteAuthStore, SqliteAuthzStore};
use axum_tools::authz::{Authz, Role};
use axum_tools::auth::{
    auto_refresh, AuditObserver, Auth, AuthConfig, AuthError, CurrentUser,
    Keyring, LinkMessage, LinkPurpose, LinkSender, LinkToken, LoginOutcome, Perms, RecentAuth, SessionToken, Zeroizing,
};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Clone)]
struct AppState {
    auth: Auth,
    authz: Authz,
    auditor: Auditor,
}

impl FromRef<AppState> for Auth {
    fn from_ref(s: &AppState) -> Auth {
        s.auth.clone()
    }
}
impl FromRef<AppState> for Authz {
    fn from_ref(s: &AppState) -> Authz {
        s.authz.clone()
    }
}
impl FromRef<AppState> for Auditor {
    fn from_ref(s: &AppState) -> Auditor {
        s.auditor.clone()
    }
}

type ApiResult<T> = Result<T, Response>;

fn into_resp<E: IntoResponse>(e: E) -> Response {
    e.into_response()
}

fn internal<E: std::fmt::Display>(e: E) -> Response {
    eprintln!("internal error: {e}");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

#[derive(Deserialize)]
struct Credentials {
    username: String,
    password: Zeroizing<String>,
    /// "Remember me": returns a refresh cookie.
    #[serde(default)]
    remember: bool,
}

#[derive(Deserialize)]
struct Code {
    code: String,
    #[serde(default)]
    remember: bool,
}

#[derive(Deserialize)]
struct Password {
    password: Zeroizing<String>,
}

#[derive(Deserialize)]
struct UsernameOnly {
    username: String,
}

#[derive(Deserialize)]
struct TokenBody {
    token: String,
    #[serde(default)]
    remember: bool,
}

#[derive(Deserialize)]
struct ResetBody {
    token: String,
    password: Zeroizing<String>,
}

/// Sets the session cookie and (optionally) the refresh cookie after a successful login.
async fn finish_login(auth: &Auth, jar: CookieJar, session: SessionToken, remember: bool) -> Result<CookieJar, AuthError> {
    let mut jar = jar.add(auth.clear_pending_cookie()).add(auth.session_cookie(&session));
    if remember {
        let rt = auth.issue_refresh_token(&session).await?;
        jar = jar.add(auth.refresh_cookie(&rt));
    }
    Ok(jar)
}

/// Shared by password login and magic link login: a full session or an MFA step.
async fn login_response(
    auth: &Auth,
    jar: CookieJar,
    outcome: LoginOutcome,
    remember: bool,
) -> Result<(CookieJar, Json<Value>), AuthError> {
    match outcome {
        LoginOutcome::Authenticated(session) => {
            let jar = finish_login(auth, jar, session, remember).await?;
            Ok((jar, Json(json!({ "status": "ok" }))))
        }
        LoginOutcome::MfaRequired { pending, methods } => Ok((
            jar.add(auth.pending_cookie(&pending)),
            Json(json!({ "status": "mfa_required", "methods": methods })),
        )),
    }
}

async fn register(State(auth): State<Auth>, Json(c): Json<Credentials>) -> Result<StatusCode, AuthError> {
    auth.register(&c.username, c.password).await?;
    Ok(StatusCode::CREATED)
}

async fn login(State(auth): State<Auth>, ConnectInfo(from): ConnectInfo<std::net::SocketAddr>, jar: CookieJar, Json(c): Json<Credentials>) -> Result<(CookieJar, Json<Value>), AuthError> {
    let outcome = auth.login_password_from(&from.ip().to_string(), &c.username, c.password).await?;
    login_response(&auth, jar, outcome, c.remember).await
}

async fn login_totp(State(auth): State<Auth>, jar: CookieJar, Json(b): Json<Code>) -> Result<CookieJar, AuthError> {
    let pending = auth.pending_from_jar(&jar).ok_or(AuthError::InvalidChallenge)?;
    let session = auth.complete_mfa_totp(&pending, &b.code).await?;
    finish_login(&auth, jar, session, b.remember).await
}

async fn login_recovery(State(auth): State<Auth>, jar: CookieJar, Json(b): Json<Code>) -> Result<CookieJar, AuthError> {
    let pending = auth.pending_from_jar(&jar).ok_or(AuthError::InvalidChallenge)?;
    let session = auth.complete_mfa_recovery(&pending, &b.code).await?;
    finish_login(&auth, jar, session, b.remember).await
}

async fn logout(State(auth): State<Auth>, user: CurrentUser, jar: CookieJar) -> Result<CookieJar, AuthError> {
    auth.logout(&user.token).await?;
    if let Some(rt) = auth.refresh_from_jar(&jar) {
        auth.revoke_refresh_token(&rt).await?;
    }
    Ok(jar.add(auth.clear_session_cookie()).add(auth.clear_refresh_cookie()))
}

async fn me(user: CurrentUser) -> Json<Value> {
    Json(json!({
        "user_id": user.user_id,
        "authenticated_at": user.session.authenticated_at.unix_timestamp(),
        "via_refresh_token": user.session.refresh_family.is_some(),
    }))
}

// --- forgotten password ---

/// Always answers 202, also for unknown users.
async fn forgot_password(State(auth): State<Auth>, Json(b): Json<UsernameOnly>) -> Result<StatusCode, AuthError> {
    auth.request_password_reset(&b.username).await?;
    Ok(StatusCode::ACCEPTED)
}

async fn reset_password(State(auth): State<Auth>, Json(b): Json<ResetBody>) -> Result<StatusCode, AuthError> {
    auth.reset_password(&LinkToken::from_raw(b.token), b.password).await?;
    Ok(StatusCode::NO_CONTENT)
}

// --- magic link ---

/// Sets the browser binding cookie; always answers 202.
async fn magic_request(State(auth): State<Auth>, jar: CookieJar, Json(b): Json<UsernameOnly>) -> Result<(CookieJar, StatusCode), AuthError> {
    let jar = match auth.request_magic_link(&b.username).await? {
        Some(binding) => jar.add(auth.magic_binding_cookie(&binding)),
        None => jar,
    };
    Ok((jar, StatusCode::ACCEPTED))
}

/// Returns `mfa_required` if the user has TOTP or a passkey (finish through /login/totp).
async fn magic_login(State(auth): State<Auth>, jar: CookieJar, Json(b): Json<TokenBody>) -> Result<(CookieJar, Json<Value>), AuthError> {
    let binding = auth.magic_binding_from_jar(&jar);
    let outcome = auth.login_magic_link(&LinkToken::from_raw(b.token), binding.as_deref()).await?;
    login_response(&auth, jar.add(auth.clear_magic_binding_cookie()), outcome, b.remember).await
}

/// "Mail server" for the demo: prints the link. In a real app: SMTP or a mail provider, with the URL
/// pointing to a frontend page that POSTs the token (not to a GET endpoint).
struct ConsoleSender;

#[async_trait::async_trait]
impl LinkSender for ConsoleSender {
    async fn send(&self, msg: LinkMessage) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (what, path) = match msg.purpose {
            LinkPurpose::PasswordReset => ("reset password", "/password/reset"),
            LinkPurpose::MagicLogin => ("sign in", "/login/magic"),
            _ => ("enrollment", "/enroll"),
        };
        println!("[mail to {}] {what}: POST {path} with token={}", msg.username, msg.token.as_str());
        Ok(())
    }
}

// --- re-auth (sudo mode) ---

async fn reauth_methods(State(auth): State<Auth>, user: CurrentUser) -> Result<Json<Value>, AuthError> {
    Ok(Json(json!({ "methods": auth.reauth_methods(user.user_id).await? })))
}

async fn reauth_password(State(auth): State<Auth>, user: CurrentUser, Json(b): Json<Password>) -> Result<StatusCode, AuthError> {
    auth.reauth_password(&user.token, b.password).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn reauth_totp(State(auth): State<Auth>, user: CurrentUser, Json(b): Json<Code>) -> Result<StatusCode, AuthError> {
    auth.reauth_totp(&user.token, &b.code).await?;
    Ok(StatusCode::NO_CONTENT)
}

// --- sensitive actions: `RecentAuth` returns 403 `reauth_required` if the login is too long ago ---

async fn change_password(State(auth): State<Auth>, fresh: RecentAuth, Json(b): Json<Password>) -> Result<StatusCode, AuthError> {
    auth.change_password(&fresh, b.password).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn totp_setup(State(auth): State<Auth>, fresh: RecentAuth) -> Result<Json<Value>, AuthError> {
    let e = auth.totp_begin(&fresh).await?;
    Ok(Json(json!({ "otpauth_url": e.otpauth_url, "secret": e.secret_base32 })))
}

async fn totp_confirm(State(auth): State<Auth>, user: CurrentUser, Json(b): Json<Code>) -> Result<Json<Value>, AuthError> {
    let codes = auth.totp_confirm(user.user_id, &b.code).await?;
    Ok(Json(json!({ "recovery_codes": codes })))
}

async fn totp_disable(State(auth): State<Auth>, fresh: RecentAuth) -> Result<StatusCode, AuthError> {
    auth.totp_disable(&fresh).await?;
    Ok(StatusCode::NO_CONTENT)
}

// --- permissions: the CHECK is here, in your own code ---

/// Your own check without a helper: `perms.can(..)` is just a bool.
async fn my_permissions(perms: Perms) -> Json<Value> {
    Json(json!({
        "roles": perms.roles().map(|(role, scope)| json!({ "role": role, "scope": scope })).collect::<Vec<_>>(),
        "can_read_audit": perms.can("audit.read"),
    }))
}

#[derive(Deserialize)]
struct AssignBody {
    user_id: String,
    role: String,
    scope: Option<String>,
}

/// Assigning a role: recent auth + permission `roles.assign`. `authz` logs the assignment,
/// with the signed-in admin as the actor (from the request context).
async fn assign_role(
    State(authz): State<Authz>,
    fresh: RecentAuth,
    perms: Perms,
    Json(b): Json<AssignBody>,
) -> ApiResult<StatusCode> {
    authz.require(&perms, "roles.assign").await.map_err(into_resp)?;
    authz
        .assign(&b.user_id, &b.role, b.scope.as_deref(), Some(&fresh.user_id().to_string()))
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()).into_response())?;
    Ok(StatusCode::NO_CONTENT)
}

// --- reading the audit trail ---

#[derive(Deserialize)]
struct AuditParams {
    /// For example `auth.login` or `authz.`
    action: Option<String>,
    limit: Option<usize>,
}

async fn audit_list(
    State(authz): State<Authz>,
    State(auditor): State<Auditor>,
    perms: Perms,
    Query(p): Query<AuditParams>,
) -> ApiResult<Json<Value>> {
    authz.require(&perms, "audit.read").await.map_err(into_resp)?;
    let q = AuditQuery {
        action_prefix: p.action,
        limit: p.limit.unwrap_or(50).min(500),
        newest_first: true,
        ..Default::default()
    };
    let recs = auditor.query(&q).await.map_err(internal)?;
    Ok(Json(Value::Array(
        recs.iter()
            .map(|r| {
                json!({
                    "seq": r.seq,
                    "at": r.at.unix_timestamp(),
                    "action": r.event.action,
                    "outcome": r.event.outcome,
                    "actor": r.event.actor,
                    "target": r.event.target,
                    "context": r.event.context,
                    "details": r.event.details,
                })
            })
            .collect(),
    )))
}

/// Checks the hash chain. Store `head` outside the database regularly, to also detect a cut-off tail.
async fn audit_verify(State(authz): State<Authz>, State(auditor): State<Auditor>, perms: Perms) -> ApiResult<Json<Value>> {
    authz.require(&perms, "audit.read").await.map_err(into_resp)?;
    let rep = auditor.verify(1, u64::MAX).await.map_err(internal)?;
    let head = auditor.head().await.map_err(internal)?;
    Ok(Json(json!({
        "ok": rep.first_error.is_none(),
        "checked": rep.checked,
        "first_error": rep.first_error.map(|e| json!({ "seq": e.seq, "reason": e.reason })),
        "head": head,
    })))
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--gen-key") {
        println!("{}", Keyring::generate_key_base64());
        return;
    }

    // The key belongs outside the database (env, secret file, KMS).
    let key = std::env::var("AUTH_KEY").unwrap_or_else(|_| {
        let k = Keyring::generate_key_base64();
        eprintln!("AUTH_KEY is not set: using a temporary key. After a restart existing TOTP secrets are unreadable.");
        eprintln!("To keep it: export AUTH_KEY={k}");
        k
    });
    let keyring = Keyring::from_base64(1, &key).expect("AUTH_KEY must be 32 bytes as base64");

    let db = std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://auth-demo.db".into());
    let store = SqliteAuthStore::connect(&db).await.expect("open database");
    store.migrate().await.expect("migrations");
    let pool = store.pool().clone();

    // Audit trail: its own table in the same database, plus JSON lines to stdout.
    let audit_store = SqliteAuditStore::new(pool.clone());
    audit_store.migrate().await.expect("audit migrations");
    let auditor = Auditor::builder(audit_store).sink(StdoutSink).build();

    // Roles and permissions: the catalog catches typos, the roles are in code (source of truth).
    let authz_store = SqliteAuthzStore::new(pool.clone());
    authz_store.migrate().await.expect("authz migrations");
    let authz = Authz::builder(authz_store)
        .permission("audit.read", "Read and verify the audit trail")
        .permission("roles.assign", "Assign roles")
        .permission("profile.read", "Read own profile")
        .auditor(auditor.clone())
        .audit_fail_closed(true) // role changes only if logging works
        .build();
    let report = authz
        .sync_roles(&[
            Role::new("admin", "Administrator", ["*"]),
            Role::new("auditor", "May read the audit trail", ["audit.read"]),
            Role::new("member", "Regular member", ["profile.read"]),
        ])
        .await
        .expect("sync roles");
    println!("roles: {report:?}");

    let cfg = AuthConfig {
        totp_issuer: "Demo".into(),
        // Local, over http: no Secure cookies and therefore no `__Host-` prefix.
        secure_cookies: false,
        session_cookie: "sid".into(),
        pending_cookie: "mfa".into(),
        refresh_cookie: "rt".into(),
        magic_link_cookie: "ml".into(),
        ..Default::default()
    };
    let auth = Auth::builder(store)
        .keyring(keyring)
        .link_sender(ConsoleSender)
        .observer(AuditObserver::new(auditor.clone()))
        .config(cfg)
        .build()
        .expect("auth");

    // Bootstrap of the first admin: deliberately an operator action on the command line, not an HTTP endpoint.
    if let Some(i) = args.iter().position(|a| a == "--make-admin") {
        let name = args.get(i + 1).expect("usage: --make-admin <username>");
        let name = axum_tools::auth::normalize_username(name).expect("invalid username");
        let user = auth.store().user_by_username(&name).await.expect("db").expect("unknown user (/register first)");
        // Without an HTTP request there is no actor in the context: pass one, so the audit trail is right.
        AuditContext::new()
            .with_actor(Actor::system("cli"))
            .scope(async { authz.assign(&user.id.to_string(), "admin", None, Some("cli")).await })
            .await
            .expect("assign role");
        println!("{name} is now admin");
        return;
    }

    // Clean up expired sessions, ceremonies, refresh tokens and links.
    let purge = auth.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(600));
        loop {
            tick.tick().await;
            if let Err(e) = purge.purge_expired().await {
                eprintln!("purge failed: {e}");
            }
        }
    });

    let app = Router::new()
        .route("/", get(|| async { axum::response::Html(include_str!("index.html")) }))
        .route("/register", post(register))
        .route("/login", post(login))
        .route("/login/totp", post(login_totp))
        .route("/login/recovery", post(login_recovery))
        .route("/login/magic/request", post(magic_request))
        .route("/login/magic", post(magic_login))
        .route("/password/forgot", post(forgot_password))
        .route("/password/reset", post(reset_password))
        .route("/logout", post(logout))
        .route("/me", get(me))
        .route("/me/permissions", get(my_permissions))
        .route("/reauth", get(reauth_methods))
        .route("/reauth/password", post(reauth_password))
        .route("/reauth/totp", post(reauth_totp))
        .route("/account/password", post(change_password))
        .route("/mfa/totp/setup", post(totp_setup))
        .route("/mfa/totp/confirm", post(totp_confirm))
        .route("/mfa/totp/disable", post(totp_disable))
        .route("/admin/roles/assign", post(assign_role))
        .route("/admin/audit", get(audit_list))
        .route("/admin/audit/verify", get(audit_verify))
        // Exchanges a refresh cookie for a new session automatically when the session has expired.
        .layer(middleware::from_fn_with_state(auth.clone(), auto_refresh))
        // As the LAST layer = outermost: every request (auto_refresh too) gets an ip, user agent and request id.
        .layer(middleware::from_fn(axum_tools::audit::http::audit_context_layer))
        .with_state(AppState { auth, authz, auditor });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await.unwrap();
    println!("listening on http://127.0.0.1:3000");
    // `ConnectInfo` so the client ip ends up in the audit context.
    axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await.unwrap();
}
