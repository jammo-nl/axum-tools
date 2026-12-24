//! Integration tests against a real Postgres. Set `TEST_DATABASE_URL` (for example `postgres://u:p@localhost/db`);
//! without it the tests are skipped. Every test runs in its own new schema.

use std::sync::Arc;

use axum_tools::audit::{AuditEvent, AuditQuery, AuditStore, Auditor, Outcome, StoredRecord};
use axum_tools::stores::postgres::{PgAuditStore, PgAuthStore, PgAuthzStore, PgReplayStore};
use axum_tools::authz::{Authz, Role};
use axum_tools::auth::{store::*, Auth, AuthError, Keyring, LoginOutcome, Zeroizing};
use axum_tools::forms::ReplayStore;
use sqlx::{postgres::PgPoolOptions, PgPool, AssertSqlSafe};
use time::OffsetDateTime;
use uuid::Uuid;

async fn pool() -> Option<PgPool> {
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL is not set: test skipped");
        return None;
    };
    let schema = format!("t_{}", Uuid::new_v4().simple());
    let admin = PgPoolOptions::new().max_connections(1).connect(&url).await.unwrap();
    sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA {schema}"))).execute(&admin).await.unwrap();
    let path = format!("SET search_path TO {schema}");
    Some(
        PgPoolOptions::new()
            .max_connections(16)
            .after_connect(move |c, _| {
                let path = path.clone();
                Box::pin(async move { sqlx::query(AssertSqlSafe(path)).execute(c).await.map(|_| ()) })
            })
            .connect(&url)
            .await
            .unwrap(),
    )
}

fn user(name: &str) -> User {
    User { id: Uuid::new_v4(), username: name.into(), password_hash: None, disabled: false, created_at: OffsetDateTime::now_utc() }
}

#[tokio::test]
async fn concurrent_migrations_are_safe_and_idempotent() {
    let Some(pool) = pool().await else { return };
    let (a, b, c, d) = (PgAuthStore::new(pool.clone()), PgAuditStore::new(pool.clone()), PgAuthzStore::new(pool.clone()), PgReplayStore::new(pool.clone()));
    for _ in 0..3 {
        let (r1, r2, r3, r4) = tokio::join!(a.migrate(), b.migrate(), c.migrate(), d.migrate());
        r1.unwrap();
        r2.unwrap();
        r3.unwrap();
        r4.unwrap();
    }
    let all: Vec<_> = (0..6).map(|_| { let s = a.clone(); tokio::spawn(async move { s.migrate().await }) }).collect();
    for h in all {
        h.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn full_login_and_refresh_flow_through_auth_service() {
    let Some(pool) = pool().await else { return };
    let store = PgAuthStore::new(pool);
    store.migrate().await.unwrap();
    let auth = Auth::builder(store).keyring(Keyring::from_base64(1, &Keyring::generate_key_base64()).unwrap()).link_sender(NoMail).build().unwrap();
    let pw = || Zeroizing::new("correct horse battery staple".to_string());

    auth.register("Anna", pw()).await.unwrap();
    assert!(auth.register("anna", pw()).await.is_err(), "duplicate username");
    assert!(auth.login_password("anna", Zeroizing::new("a wrong password!!".into())).await.is_err());

    let LoginOutcome::Authenticated(session) = auth.login_password("anna", pw()).await.unwrap() else { panic!("no MFA expected") };
    assert!(auth.session(&session).await.unwrap().is_some());

    let rt = auth.issue_refresh_token(&session).await.unwrap();
    // 8 concurrent attempts to redeem the same token: exactly one may succeed.
    let auth = Arc::new(auth);
    let rt = Arc::new(rt);
    let tasks: Vec<_> = (0..8).map(|_| { let (a, r) = (auth.clone(), rt.clone()); tokio::spawn(async move { a.refresh(&r).await }) }).collect();
    let mut ok = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(new) => {
                ok += 1;
                assert!(auth.session(&new.session).await.unwrap().is_some());
            }
            Err(e) => assert!(matches!(e, AuthError::RefreshConflict), "onverwacht: {e:?}"),
        }
    }
    assert_eq!(ok, 1);

    auth.logout(&session).await.unwrap();
    assert!(auth.session(&session).await.unwrap().is_none());
    auth.purge_expired().await.unwrap();
}

#[tokio::test]
async fn totp_recovery_and_links_are_single_use() {
    let Some(pool) = pool().await else { return };
    let store = PgAuthStore::new(pool);
    store.migrate().await.unwrap();
    let u = user("bob");
    store.create_user(&u).await.unwrap();
    assert!(matches!(store.create_user(&user("bob")).await, Err(axum_tools::auth::StoreError::Conflict(_))));

    let codes = vec!["a".to_string(), "b".to_string()];
    store.recovery_codes_replace(u.id, &codes).await.unwrap();
    assert!(store.recovery_code_consume(u.id, "a").await.unwrap());
    assert!(!store.recovery_code_consume(u.id, "a").await.unwrap());
    assert_eq!(store.recovery_codes_remaining(u.id).await.unwrap(), 1);

    let link = LinkRecord {
        token_hash: "h".into(),
        user_id: u.id,
        purpose: LinkPurpose::MagicLogin,
        binding_hash: Some("b".into()),
        created_at: OffsetDateTime::now_utc(),
        expires_at: OffsetDateTime::now_utc() + time::Duration::minutes(5),
    };
    store.link_insert(&link).await.unwrap();
    assert_eq!(store.link_recent_count(u.id, LinkPurpose::MagicLogin, OffsetDateTime::now_utc() - time::Duration::hours(1)).await.unwrap(), 1);
    assert!(store.link_consume("h").await.unwrap().is_some());
    assert!(store.link_consume("h").await.unwrap().is_none());

    store.delete_user(u.id).await.unwrap();
    assert!(store.user_by_id(u.id).await.unwrap().is_none());
}

#[tokio::test]
async fn audit_chain_verifies_and_is_append_only() {
    let Some(pool) = pool().await else { return };
    let store = PgAuditStore::new(pool.clone());
    store.migrate().await.unwrap();
    let auditor = Auditor::builder(store.clone()).build();
    for i in 0..5 {
        auditor.record(AuditEvent::new(format!("test.event_{i}")).target("thing", i)).await.unwrap();
    }
    auditor.record(AuditEvent::new("test.failed").outcome(Outcome::Failure)).await.unwrap();

    let report = auditor.verify(0, 100).await.unwrap();
    assert!(report.first_error.is_none());
    assert_eq!(report.checked, 6);

    let q = AuditQuery { action_prefix: Some("test.event_".into()), ..Default::default() };
    assert_eq!(store.query(&q).await.unwrap().len(), 5);
    // `%` in a prefix is a literal character, not a wildcard
    let q = AuditQuery { action_prefix: Some("test.event%".into()), ..Default::default() };
    assert!(store.query(&q).await.unwrap().is_empty());

    assert!(sqlx::query("UPDATE audit_log SET payload = 'x'").execute(&pool).await.is_err());
    assert!(sqlx::query("DELETE FROM audit_log").execute(&pool).await.is_err());
    assert!(sqlx::query("TRUNCATE audit_log").execute(&pool).await.is_err());
    let first: StoredRecord = store.get(1).await.unwrap().expect("record 1");
    assert!(matches!(store.append(&first).await, Err(axum_tools::audit::StoreError::Conflict)));
}

#[tokio::test]
async fn authz_roles_and_assignments() {
    let Some(pool) = pool().await else { return };
    let store = PgAuthzStore::new(pool);
    store.migrate().await.unwrap();
    let authz = Authz::builder(store).permission("a.read", "read").permission("a.write", "write").build();
    authz.sync_roles(&[Role::new("editor", "Editor", ["a.read", "a.write"]), Role::new("viewer", "Viewer", ["a.read"])]).await.unwrap();

    assert!(authz.assign("u1", "editor", None, Some("test")).await.unwrap());
    assert!(!authz.assign("u1", "editor", None, Some("test")).await.unwrap(), "assigned twice");
    assert!(authz.assign("u1", "viewer", Some("project:1"), None).await.unwrap());
    assert_eq!(authz.subjects_with_role("editor", None).await.unwrap(), vec!["u1".to_string()]);
    assert!(authz.assign("u1", "does-not-exist", None, None).await.is_err());
}

#[tokio::test]
async fn replay_store_accepts_each_key_once_even_in_parallel() {
    let Some(pool) = pool().await else { return };
    let store = PgReplayStore::new(pool);
    store.migrate().await.unwrap();
    let store = Arc::new(store);
    let tasks: Vec<_> = (0..8).map(|_| { let s = store.clone(); tokio::spawn(async move { s.insert_once("salt", u32::MAX.into()).await.unwrap() }) }).collect();
    let mut firsts = 0;
    for t in tasks {
        firsts += usize::from(t.await.unwrap());
    }
    assert_eq!(firsts, 1);
}

/// (the builder requires a sender)
struct NoMail;

#[async_trait::async_trait]
impl axum_tools::auth::LinkSender for NoMail {
    async fn send(&self, _: axum_tools::auth::LinkMessage) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Ok(())
    }
}
