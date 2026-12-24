//! The `any` stores on SQLite (always) and on Postgres (with `TEST_DATABASE_URL`, every test in its own schema).

use axum_tools::audit::{Actor, AuditEvent, AuditQuery, Auditor, Outcome};
use axum_tools::stores::any::{AnyAuditStore, AnyAuthStore};
use axum_tools::auth::{store::*, AuthLevel, EncryptedBlob};
use sqlx::{any::AnyPoolOptions, AnyPool, AssertSqlSafe};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

async fn pools() -> Vec<AnyPool> {
    sqlx::any::install_default_drivers();
    // an in-memory database exists per connection
    let mut v = vec![AnyPoolOptions::new().max_connections(1).connect("sqlite::memory:").await.unwrap()];
    match std::env::var("TEST_DATABASE_URL") {
        Ok(url) => {
            let schema = format!("t_{}", Uuid::new_v4().simple());
            let admin = AnyPoolOptions::new().max_connections(1).connect(&url).await.unwrap();
            sqlx::query(AssertSqlSafe(format!("CREATE SCHEMA {schema}"))).execute(&admin).await.unwrap();
            let path = format!("SET search_path TO {schema}");
            let options = AnyPoolOptions::new().max_connections(8).after_connect(move |c, _| {
                let path = path.clone();
                Box::pin(async move { sqlx::query(AssertSqlSafe(path)).execute(c).await.map(|_| ()) })
            });
            v.push(options.connect(&url).await.unwrap());
        }
        Err(_) => eprintln!("TEST_DATABASE_URL is not set: only SQLite is tested"),
    }
    v
}

fn now() -> OffsetDateTime {
    // the store keeps whole seconds
    OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp()).unwrap()
}

fn user(name: &str) -> User {
    User { id: Uuid::new_v4(), username: name.into(), password_hash: Some("$x".into()), disabled: false, created_at: now() }
}

#[tokio::test]
async fn users_sessions_and_ceremonies() {
    for pool in pools().await {
        let store = AnyAuthStore::new(pool);
        store.migrate().await.unwrap();
        store.migrate().await.unwrap();

        let u = user("anna");
        store.create_user(&u).await.unwrap();
        assert!(matches!(store.create_user(&user("anna")).await, Err(axum_tools::auth::StoreError::Conflict(_))));
        let back = store.user_by_username("anna").await.unwrap().unwrap();
        assert_eq!((back.id, back.password_hash.as_deref(), back.disabled, back.created_at), (u.id, Some("$x"), false, u.created_at));
        store.set_password_hash(u.id, None).await.unwrap();
        store.set_disabled(u.id, true).await.unwrap();
        let back = store.user_by_id(u.id).await.unwrap().unwrap();
        assert_eq!((back.password_hash, back.disabled), (None, true));

        let family = Uuid::new_v4();
        let session = |hash: &str, family| SessionRecord {
            token_hash: hash.into(), user_id: u.id, level: AuthLevel::Full, refresh_family: family, created_at: now(), last_seen_at: now(),
            authenticated_at: now(), expires_at: now() + Duration::hours(1), failed_attempts: 0,
        };
        for (h, f) in [("a", None), ("b", None), ("c", Some(family))] {
            store.session_insert(&session(h, f)).await.unwrap();
        }
        assert_eq!(store.session_get("c").await.unwrap().unwrap().refresh_family, Some(family));
        assert_eq!(store.session_register_failure("a").await.unwrap(), 1);
        assert_eq!(store.session_register_failure("a").await.unwrap(), 2);
        store.session_mark_authenticated("a", now()).await.unwrap();
        assert_eq!(store.session_get("a").await.unwrap().unwrap().failed_attempts, 0);
        store.refresh_revoke_family(family).await.unwrap();
        assert!(store.session_get("c").await.unwrap().is_none());
        store.sessions_delete_for_user(u.id, Some("a")).await.unwrap();
        assert!(store.session_get("a").await.unwrap().is_some() && store.session_get("b").await.unwrap().is_none());
        assert!(store.session_delete("a").await.unwrap());
        assert!(!store.session_delete("a").await.unwrap());

        // also without a user (passkey signup), and with bytes that are not text
        let c = Ceremony { id: Uuid::new_v4(), user_id: None, kind: "x".into(), state: vec![0, 255, 16], expires_at: now() };
        store.ceremony_insert(&c).await.unwrap();
        let taken = store.ceremony_take(c.id).await.unwrap().unwrap();
        assert_eq!((taken.user_id, taken.state), (None, vec![0, 255, 16]));
        assert!(store.ceremony_take(c.id).await.unwrap().is_none());

        store.session_insert(&session("old", None)).await.unwrap();
        store.purge_expired(now() + Duration::hours(2)).await.unwrap();
        assert!(store.session_get("old").await.unwrap().is_none());
    }
}

#[tokio::test]
async fn totp_refresh_passkeys_and_links() {
    for pool in pools().await {
        let store = AnyAuthStore::new(pool);
        store.migrate().await.unwrap();
        let u = user("anna");
        store.create_user(&u).await.unwrap();

        let secret = EncryptedBlob { key_id: 7, nonce: [200; 24], ciphertext: (0..40).collect() };
        store.totp_upsert(&TotpRecord { user_id: u.id, secret: secret.clone(), confirmed: false, last_used_step: None }).await.unwrap();
        store.totp_confirm(u.id).await.unwrap();
        let t = store.totp_get(u.id).await.unwrap().unwrap();
        assert!(t.confirmed && t.secret == secret && t.last_used_step.is_none());
        assert!(store.totp_mark_used(u.id, 100).await.unwrap());
        assert!(!store.totp_mark_used(u.id, 100).await.unwrap(), "a code works once");
        store.recovery_codes_replace(u.id, &["h1".into(), "h2".into()]).await.unwrap();
        assert!(store.recovery_code_consume(u.id, "h1").await.unwrap());
        assert!(!store.recovery_code_consume(u.id, "h1").await.unwrap());
        assert_eq!(store.recovery_codes_remaining(u.id).await.unwrap(), 1);

        let r = RefreshRecord {
            token_hash: "r".into(), family_id: Uuid::new_v4(), user_id: u.id, authenticated_at: now(), created_at: now(),
            expires_at: now() + Duration::days(1), family_expires_at: now() + Duration::days(2), used_at: None,
        };
        store.refresh_insert(&r).await.unwrap();
        assert!(matches!(store.refresh_consume("r", now()).await.unwrap(), RefreshConsume::Fresh(x) if x.family_id == r.family_id));
        assert!(matches!(store.refresh_consume("r", now()).await.unwrap(), RefreshConsume::AlreadyUsed(_)));
        assert!(matches!(store.refresh_consume("-", now()).await.unwrap(), RefreshConsume::NotFound));

        let p = PasskeyRecord { id: Uuid::new_v4(), user_id: u.id, credential_id: vec![1, 2], name: "Telefoon".into(), data: vec![9], created_at: now(), last_used_at: None };
        store.passkey_insert(&p).await.unwrap();
        store.passkey_update(p.id, &[8, 8], now()).await.unwrap();
        let back = store.passkeys_for_user(u.id).await.unwrap();
        assert_eq!((back[0].credential_id.clone(), back[0].data.clone(), back[0].last_used_at), (vec![1, 2], vec![8, 8], Some(now())).clone());

        let l = LinkRecord { token_hash: "l".into(), user_id: u.id, purpose: LinkPurpose::PasswordReset, binding_hash: None, created_at: now(), expires_at: now() };
        store.link_insert(&l).await.unwrap();
        assert_eq!(store.link_recent_count(u.id, LinkPurpose::PasswordReset, now() - Duration::hours(1)).await.unwrap(), 1);
        assert!(store.link_consume("l").await.unwrap().is_some());
        assert!(store.link_consume("l").await.unwrap().is_none());

        store.delete_user(u.id).await.unwrap();
        assert!(store.user_by_id(u.id).await.unwrap().is_none() && store.totp_get(u.id).await.unwrap().is_none());
    }
}

#[tokio::test]
async fn the_audit_log_is_append_only_and_can_forget_one_scope() {
    for pool in pools().await {
        let store = AnyAuditStore::new(pool.clone());
        store.migrate().await.unwrap();
        store.migrate().await.unwrap();
        let log = Auditor::builder(store).build();
        for i in 0..6 {
            let e = AuditEvent::new(format!("doc.save_{i}")).scope(if i % 2 == 0 { "tenant:1" } else { "tenant:10" }).actor(Actor::user(i)).target("doc", i);
            log.record(e.details(serde_json::json!({ "name": "Jansen" }))).await.unwrap();
        }
        log.record(AuditEvent::new("login").outcome(Outcome::Failure)).await.unwrap();
        let old = OffsetDateTime::from_unix_timestamp(1_000_000).unwrap();
        log.import(AuditEvent::new("from.before"), old).await.unwrap();

        let ask = |q: AuditQuery| {
            let log = log.clone();
            async move { log.query(&q).await.unwrap().iter().map(|r| r.seq).collect::<Vec<_>>() }
        };
        assert_eq!(ask(AuditQuery { scope: Some("tenant:1".into()), newest_first: true, ..Default::default() }).await, [5, 3, 1]);
        assert_eq!(ask(AuditQuery { actor: Some(Actor::user(1)), action_prefix: Some("doc.".into()), ..Default::default() }).await, [2]);
        assert_eq!(ask(AuditQuery { outcome: Some(Outcome::Failure), ..Default::default() }).await, [7]);
        assert_eq!(ask(AuditQuery { until: Some(old), ..Default::default() }).await, [8]);
        assert_eq!(ask(AuditQuery { after_seq: Some(1), before_seq: Some(5), limit: 2, ..Default::default() }).await, [2, 3]);
        // `_` is a literal character, not a wildcard
        assert!(ask(AuditQuery { action_prefix: Some("doc_".into()), ..Default::default() }).await.is_empty());

        for sql in ["UPDATE audit_log SET payload = 'x'", "UPDATE audit_log SET payload = NULL, action = 'x'", "UPDATE audit_log SET scope = 'x'", "DELETE FROM audit_log"] {
            assert!(sqlx::query(sql).execute(&pool).await.is_err(), "{sql}");
        }

        assert_eq!(log.erase_scope("tenant:1").await.unwrap(), 3);
        assert_eq!(log.erase_scope("tenant:1").await.unwrap(), 0);
        let gone = log.query(&AuditQuery { scope: Some("tenant:1".into()), ..Default::default() }).await.unwrap();
        assert!(gone.iter().all(|r| r.erased && r.event.details.is_null() && r.event.actor.is_some()));
        let other = log.query(&AuditQuery { scope: Some("tenant:10".into()), ..Default::default() }).await.unwrap();
        assert!(other.iter().all(|r| !r.erased && r.event.details["name"] == "Jansen"));
        let report = log.verify(1, 100).await.unwrap();
        assert!(report.first_error.is_none(), "{report:?}");
        assert_eq!((report.checked, report.erased), (10, 3));
    }
}

#[tokio::test]
async fn tampering_shows_in_the_chain() {
    // (without the triggers: like somebody with full access to the database)
    for sql in ["UPDATE audit_log SET payload = '{}' WHERE seq = 2", "UPDATE audit_log SET scope = 'tenant:2' WHERE seq = 2", "DELETE FROM audit_log WHERE seq = 2"] {
        let pool = pools().await.remove(0);
        let store = AnyAuditStore::new(pool.clone());
        store.migrate().await.unwrap();
        let log = Auditor::builder(store).build();
        for _ in 0..3 {
            log.record(AuditEvent::new("x").scope("tenant:1")).await.unwrap();
        }
        for t in ["audit_log_no_update", "audit_log_no_delete"] {
            sqlx::query(AssertSqlSafe(format!("DROP TRIGGER {t}"))).execute(&pool).await.unwrap();
        }
        sqlx::query(sql).execute(&pool).await.unwrap();
        assert!(log.verify(1, 100).await.unwrap().first_error.is_some(), "{sql}");
    }
}

#[tokio::test]
async fn the_mail_queue() {
    use axum_tools::stores::any::AnyQueueStore;
    use axum_tools::mail::queue::{Filter, QueueStore, QueuedMail, Status};

    for pool in pools().await {
        let q = AnyQueueStore::new(pool.clone());
        q.migrate().await.unwrap();
        q.migrate().await.unwrap();
        let (t, later) = (now(), now() + Duration::minutes(15));
        let mail = |kind: &str, scope: Option<&str>| QueuedMail {
            id: 0, kind: kind.into(), scope: scope.map(Into::into), about: Some("invoice:7".into()), recipient: "anna@example.com".into(), subject: "Hé".into(),
            status: Status::Queued, tries: 0, error: String::new(), created_at: t, next_at: t, sent_at: None,
        };
        let a = q.insert(&mail("a", Some("tenant:1")), "text").await.unwrap();
        let b = q.insert(&mail("b", None), "text").await.unwrap();
        assert!(b > a);
        assert!(q.claim(t - Duration::seconds(1), later).await.unwrap().is_none());
        let (got, text) = q.claim(t, later).await.unwrap().unwrap();
        assert_eq!((&got, text.as_str()), (&QueuedMail { id: a, tries: 1, next_at: later, ..mail("a", Some("tenant:1")) }, "text"));
        assert_eq!(q.claim(t, later).await.unwrap().unwrap().0.id, b);
        assert!(q.claim(t, later).await.unwrap().is_none(), "both claimed");

        q.set_error(a, "later", Some(t)).await.unwrap();
        q.set_error(b, "no", None).await.unwrap();
        let troubled = Filter { troubled: true, ..Default::default() };
        assert_eq!(q.list(&troubled, 10).await.unwrap().iter().map(|m| (m.id, m.status, m.error.as_str())).collect::<Vec<_>>(), [(b, Status::Failed, "no"), (a, Status::Queued, "later")]);
        assert_eq!(q.list(&troubled, 1).await.unwrap().len(), 1);
        assert_eq!((q.requeue(Some(b), t).await.unwrap(), q.requeue(None, t).await.unwrap()), (1, 2));
        assert_eq!(q.claim(t, later).await.unwrap().unwrap().0.tries, 1);

        q.set_sent(a, t).await.unwrap();
        assert_eq!((q.count(Status::Sent).await.unwrap(), q.count(Status::Queued).await.unwrap()), (1, 1));
        let sent = q.list(&Filter { kind: Some("a".into()), scope: Some("tenant:1".into()), about: Some("invoice:7".into()), troubled: false }, 10).await.unwrap();
        assert_eq!((sent.len(), sent[0].sent_at), (1, Some(t)));
        assert_eq!(sqlx::query_scalar::<_, String>("SELECT message FROM mail_queue WHERE id = $1").bind(a).fetch_one(&pool).await.unwrap(), "");
        assert!(!q.delete_unsent(a).await.unwrap() && q.delete_unsent(b).await.unwrap());
        assert_eq!((q.delete_sent_before(t).await.unwrap(), q.delete_sent_before(t + Duration::seconds(1)).await.unwrap()), (0, 1));
        q.insert(&mail("c", Some("tenant:1")), "").await.unwrap();
        assert_eq!((q.delete_scope("tenant:2").await.unwrap(), q.delete_scope("tenant:1").await.unwrap()), (0, 1));
    }
}

/// With two at once, every mail is sent one time.
#[tokio::test]
async fn a_mail_is_claimed_once() {
    use axum_tools::stores::any::AnyQueueStore;
    use axum_tools::mail::queue::{QueueStore, QueuedMail, Status};

    for pool in pools().await {
        let q = AnyQueueStore::new(pool);
        q.migrate().await.unwrap();
        for _ in 0..40 {
            let m = QueuedMail { id: 0, kind: "a".into(), scope: None, about: None, recipient: String::new(), subject: String::new(), status: Status::Queued, tries: 0, error: String::new(), created_at: now(), next_at: now(), sent_at: None };
            q.insert(&m, "x").await.unwrap();
        }
        let tasks: Vec<_> = (0..4).map(|_| {
            let q = q.clone();
            tokio::spawn(async move {
                let mut ids = Vec::new();
                while let Some((m, _)) = q.claim(now(), now() + Duration::hours(1)).await.unwrap() {
                    ids.push(m.id);
                }
                ids
            })
        }).collect();
        let mut all = Vec::new();
        for t in tasks {
            all.extend(t.await.unwrap());
        }
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), 40);
    }
}
