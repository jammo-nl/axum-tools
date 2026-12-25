# axum-tools

Building blocks for web apps on [axum](https://docs.rs/axum), in one crate. Nothing is on by default: turn on the features you
need, and only their dependencies are compiled.

```toml
axum-tools = { git = "ssh://git@github.com/jammo-nl/axum-tools.git", features = ["auth", "audit", "forms", "web", "postgres"] }
```

| module | features | purpose |
|---|---|---|
| `auth` | `auth` (= `password` + `totp` + `refresh`), `webauthn`, `password-reset`, `magic-link`, `passkey-enrollment` | authentication |
| `audit` | `audit` | tamper-evident audit trail for the whole project |
| `authz` | `authz` | roles and permissions (RBAC, optionally scoped); the checks stay in your code |
| `forms` | `forms` | anti-spam for web forms |
| `web` | `web` | origin of forms (CSRF), the client address behind a proxy, security headers, cookies |
| `fetch` | `fetch` | fetch a URL a user filled in without opening up your internal network |
| `limit` | `limit` | count how often somebody does something, in memory |
| `pdf` | `pdf`, `pdf-default-fonts`, `pdf-system-fonts` | Typst templates to PDF |
| `mail` | `mail`, `mail-smtp`, `mail-queue`, `mail-native-certs` | e-mails from templates, sent over SMTP, with a retrying queue |
| `templates` | `templates`, `embed`, `watch` | read, embed and reload template directories (used by `pdf` and `mail`) |
| `settings` | `settings` | settings from the environment, declared once with `settings!` |
| `server` | `server` (includes `settings` and `web`) | the start of an app: its first settings, `/healthz`, the visitor's address, stopping |
| `stores` | `sqlite`, `postgres`, `any`, `memory` | storage for the modules you enable |

- Features turn on what they need themselves: `password-reset` includes `password`, `mail-queue` includes `mail-smtp`.
- Modules that work together find each other. With `auth` and `audit` both on there is an `auth::AuditObserver`, with `auth` and
  `authz` the `auth::Perms` extractor, and `sqlite` has a store for every module that is on.
- The modules know no database, only store traits. Use the ones in `stores`, or [write your own](#writing-your-own-backend).
- Features that start with `_` are internal.

Examples:

```sh
cargo run --example auth --features auth,password-reset,magic-link,audit,authz,sqlite   # http://localhost:3000, see docs/auth.md
cargo run --example tools --features forms,mail,pdf-default-fonts,embed,watch            # http://localhost:3001
```

## Layout

```text
src/<module>        one directory or file per module, behind the feature of the same name
src/stores          the storage per backend, with the SQL in src/stores/migrations
tests, examples     each one lists the features it needs in Cargo.toml
```

A new module: put it in `src`, add a feature with its optional dependencies to `Cargo.toml`, and add it to `src/lib.rs`. Run the
tests with `cargo test --all-features`.

## Settings and the server

```rust
axum_tools::settings! {
    pub struct Settings {
        /// The mail server, such as smtps://user:password@host. Empty: no mail
        smtp_url: Option<String>, secret;
        /// The first administrator
        admin_email: String;
        /// Pictures converted at the same time
        image_jobs: usize = 2;
    }
}

let server = Server::from_env()?;       // BIND, PUBLIC_URL, DATA_DIR, APP_SECRET, TRUSTED_PROXIES
let settings = Settings::from_env()?;   // SMTP_URL, ADMIN_EMAIL, IMAGE_JOBS
let db = connect(&server.database_url(None, "app.db")).await?;
server.health(move || check(db.clone())).run(router).await?;
```

- A setting is required, unless its type is an `Option` or it has a default. All that is wrong is reported at once, and never with
  the value of a setting.
- The declaration, with the doc comments, can be read from the compiled program without starting it: `settings::read(&bytes)`. A
  tool that runs programs can make a form of it, as [jambox](../jambox) does. The apps themselves know nothing of such a tool.
- `Server::run` adds `GET /healthz`, looks up the visitor behind a proxy (do not add `web::client_addr` yourself), tells systemd when
  it is ready, and lets requests finish for at most 10 seconds after SIGTERM.
- With `https://` in `PUBLIC_URL` it does not start without an `APP_SECRET` of at least 32 characters. Without https there is a
  default, for development.
- Tests use `Server::from(|name| ..)`, `Settings::from(|name| ..)` and `server.wrap(router)`.

## Authentication

See [docs/auth.md](docs/auth.md) for the features, a walkthrough and the design.

- **Signing in is limited** (`AuthConfig::login_limits`, per 15 minutes): 8 attempts for one name from one visitor, 40 for one
  name in total and 60 per visitor. Above that comes `AuthError::TooManyAttempts` (429), before any argon2 work. Pass the visitor
  with `login_password_from(ip, name, password)`; `login_password` only knows the limit per name. Behind a proxy, use the address
  the proxy passes on (see [Web requests](#web-requests)).
- **TOTP** is turned on by the user: `totp_begin` (requires a fresh `reauth_*`), `totp_pending` (show the same code again),
  `totp_confirm` (returns the recovery codes, once), `regenerate_recovery_codes`, `recovery_codes_left` and `totp_disable`.
- Wrong codes are counted per user, also across new sessions: the second step cannot be guessed.
- For an admin: `totp_reset` (phone and recovery codes lost) and `set_disabled` (account closed, sessions gone). **Check yourself
  that whoever asks is allowed to.**
- TOTP secrets are encrypted with the `Keyring`: keep the key, without it every code is invalid.

## Audit trail

- **One event model**: `Actor` (who), `action` (dotted: `auth.login`, `docs.delete`), `Target`, `Outcome`
  (success/failure/denied), `details`.
- **Hash chain**: every record contains the hash of the previous one. `Auditor::verify` finds changed, removed and inserted
  records. A cut-off tail only shows if you store `Auditor::head` outside the database now and then. Database triggers refuse
  UPDATE and DELETE (a DBA can drop them; the chain then gives that away).
- **Automatic request context**: `audit_context_layer` sets the ip, user agent and request id; the auth
  extractors set the signed-in actor. Every event from any module within that request then carries that context.
- **Durable or best-effort**: `record().await` is durable on `Ok`. Must an action fail when logging fails (fail-closed)? Log
  before the action and abort on an error (that is what `authz` does with `audit_fail_closed(true)`).
- **Sinks**: after storing, to stdout or a SIEM (best-effort). Never put secrets in `details`.
- **Scopes**: give an event a `scope` (`tenant:42`, `project:7`) and query only that log with `AuditQuery { scope, .. }`. Paginate
  with `before_seq` and `newest_first`.
- **Erasure** (GDPR): `Auditor::erase_scope` erases the details and context of one scope; actor and target remain, so put ids
  there, not names. The chain stays verifiable: it covers the hash of the content, not the content itself. The erasure is logged
  as well.
- **Import**: `Auditor::import(event, at)` adds entries from an earlier log. They go at the end of the chain, so import them
  before the first new entry if the order matters.

## Roles and permissions

- Permission = text (`users.invite`), wildcards `users.*` and `*` only in roles. Role = name + permissions. Assignment =
  (subject, role, scope).
- `Authz::sync_roles` creates the roles from code (the source of truth); an optional catalog catches typos.
- `permissions_for(subject)` returns `UserPermissions`; **the check is yours**: `perms.can("x")`,
  `perms.can_in("x", "project:42")`, `perms.scopes_where_can("x")` (for list filters). `authz.require(..)` is a convenience that
  also logs the refusal.
- Deliberately not built in: who may assign roles (check that yourself), protection of the last admin (`subjects_with_role`
  gives you the data), and a hierarchy between roles.
- The subject is a string, so any user model fits; `auth` provides the `Perms` extractor.

## Forms

```rust
impl GuardedForm for Contact { const ID: &'static str = "contact"; }
async fn contact(Guarded(c): Guarded<Contact>) -> StatusCode { StatusCode::NO_CONTENT }

let guard = FormGuard::builder(secret).build()?;          // secret: at least 32 bytes
router.route("/contact", post(contact)).nest("/forms", forms::web::router())
```

```html
<form data-guard="contact" action="/contact">
  <input name="email" type="email" required>
  <input name="_gotcha" hidden tabindex="-1" autocomplete="off">
  <button type="submit">Send</button>
</form>
<script src="/forms/widget.js"></script>
```

For an ordinary form, where the server answers with a page or a redirect, add `data-guard-submit`. The widget finds the proof
and then submits the form as usual.

```html
<form data-guard="register" data-guard-submit method="post" action="/register"> ... </form>
```

```rust
guard.check_rate(&format!("submit:{ip}"))?;
guard.verify_field("register", f.get(forms::PROOF_FIELD), f.get(forms::HONEYPOT_FIELD)).await?;
```

Such a form can also be sent from another site: put `web::same_origin` in front of it (see [Web requests](#web-requests)).

- The widget needs JavaScript and a secure context (https or localhost).
- Dynamic fields: implement `GuardedForm` on a newtype with `#[serde(transparent)]` around a map.
- Behind a reverse proxy, use `web::client_addr`, otherwise all visitors share one limit.
- Without a proxy, start with `into_make_service_with_connect_info::<SocketAddr>()`.
- Several instances: use a shared `ReplayStore` (`stores` has one for SQLite and Postgres).
- A form on another domain: add a CORS layer yourself.
- Proof of work slows down mass spam, but does not stop a targeted attacker.

## Web requests

```rust
use axum::middleware::{from_fn_with_state, map_response_with_state};
use axum_tools::web::{self, SameOrigin, SecurityHeaders, TrustedProxies};

let app = Router::new()/* routes */
    .layer(from_fn_with_state(SameOrigin::new().except("/api/"), web::same_origin))
    .layer(map_response_with_state(SecurityHeaders::default(), web::security_headers))
    .layer(from_fn_with_state(TrustedProxies::loopback(), web::client_addr));   // last
axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
```

- `same_origin` refuses changes (everything except GET) that do not come from your own pages. Only make an exception for paths
  without cookies, such as an API with a token. The proxy must pass `Host` on unchanged.
- `client_addr` puts the real address of the visitor in `ConnectInfo`. The limits, `forms` and `audit` use it automatically.
  `X-Forwarded-For` only counts from the proxies you name (`"10.0.0.2, 10.1.0.0/16".parse()?`). If you forget one, a warning goes
  to the log, because then all visitors count as one.
- `security_headers`: `nosniff`, `Referrer-Policy` and no framing. Turn on `Strict-Transport-Security` yourself (`hsts`).
- `web::cookie(name, value, secure)`: not readable by JavaScript, and `SameSite=Lax`.

## Fetching

```rust
let fetcher = fetch::Fetcher::new().max_bytes(2 * 1024 * 1024).header("Authorization", key);
let answer = fetcher.get(&url).await?;          // status, content_type, body
fetch::check(&url).await?;                       // only check whether it is allowed, while a form is filled in for example
```

- For URLs a user fills in. Every address must be public, also after a redirect.
- A header only goes to the URL itself, not to a server it redirects to.
- Proxy settings from the environment (`HTTPS_PROXY`) are not used.
- https uses the certificates of the server: a minimal container image needs the package `ca-certificates`.

## Rate limits

```rust
let limiter = RateLimiter::default();                       // in your state; a clone shares the counters
let client = limit::client_key(&ip);                        // IPv6 counts per network (/64)
if !limiter.allow_all([(format!("forgot-from:{client}"), Limit::per_hour(20)), (format!("forgot:{email}"), Limit::per_hour(5))]) {
    return Err(StatusCode::TOO_MANY_REQUESTS);
}
```

- `allow_all` stops at the first limit that is used up. Put the visitor first: then one visitor cannot lock out another.
- `reset(key)` starts the count over; `check(key, limit)` also tells when the limit was just reached (to report it once).
- `forms` counts by itself: 30 per minute per visitor, adjustable with `FormGuard::builder(..).rate_limit(..)`.
- `auth` counts by itself: passwords (`AuthConfig::login_limits`), TOTP codes and links per user.
- The counters are in memory: they start over after a restart, and several instances each count for themselves.
- Only use the address your own proxy reports. The rest of `X-Forwarded-For` can be made up by the visitor.

## PDF

Templates are [Typst](https://typst.app/docs): a markup language for documents, in pure Rust.

```rust
impl PdfTemplate for Invoice { const NAME: &'static str = "invoice"; }   // templates/pdf/invoice.typ

let pdf = PdfRenderer::builder()
    .template_dir("templates/pdf")
    .font_file("fonts/FiraSans-Regular.ttf")
    .require::<Invoice>()
    .build()?;
let bytes = pdf.render(&invoice).await?;                  // or: Pdf::inline(bytes, "invoice.pdf")
```

```typ
#let data = json("data.json")        // the fields of your struct, and `globals`
#set document(title: "Invoice " + data.number)
#set page(paper: "a4", margin: 20mm)
#set text(font: "Fira Sans", lang: "en")
#image("logo.svg", width: 4cm)
= Invoice #data.number
#table(columns: (1fr, auto), ..data.lines.map(l => (l.description, l.amount)).flatten())
```

- The renderer creates `data.json` itself. Put one with sample data next to the template while designing, and
  `typst watch invoice.typ` works too.
- Values are data, never markup: what a user fills in cannot change the document. So do not use `eval` on data.
- A missing field is an error, with file and line. A syntax error already shows at `build()`.
- Images: PNG, JPEG, GIF, WebP and SVG. An SVG from your data: `image(bytes(data.code), format: "svg")`.
- Templates can only reach the files of the templates: not the rest of the disk, the internet or Typst packages.
- Ship your fonts (`font_file`, `font_bytes`), then a PDF looks the same on every server. Or choose feature `pdf-default-fonts`
  (Typst's fonts, about 9 MB in the binary) or `pdf-system-fonts` with `.system_fonts(true)`. Without a font `build()` fails; a
  font name that does not exist gives a warning in the log.
- Requires Rust 1.92.

## E-mail

`mail` turns a template into a subject, a text version and HTML; `mail-smtp` sends it. This is not Typst but
[Jinja](https://docs.rs/minijinja) with plain HTML: mail clients only understand part of it.

```text
Subject: Welcome to {{ globals.site }}

Dear {{ name }},
```

```rust
impl MailTemplate for Welcome { const NAME: &'static str = "welcome"; }   // welcome.txt (required) and welcome.html

let mails = MailRenderer::builder().template_dir("templates/mail").global("site", "Example").require::<Welcome>().build()?;
let m = mails.render(&welcome)?;                          // Mail { subject, text, html, images }
```

Sending (`mail-smtp`, based on [lettre](https://docs.rs/lettre)):

```rust
use axum_tools::mail::smtp::{Attachment, Letter, Mailer, SmtpConfig, Tls};

let mailer = Mailer::new(SmtpConfig::new("smtp.example.com", "Example <info@example.com>").tls(Tls::StartTls).login(user, password))?;
// or from one setting: SmtpConfig::from_url("smtps://user:password@smtp.example.com", "Example <info@example.com>")?
let letter = Letter::new(m).to("anna@example.com").attach(Attachment::pdf("invoice.pdf", pdf));

mailer.send(&letter).await?;                              // right away
```

With a queue (feature `mail-queue`) a mail is not lost when the mail server is away for a while:

```rust
let store = AnyQueueStore::new(pool.clone());  store.migrate().await?;      // or PgQueueStore, SqliteQueueStore
let queue = MailQueue::new(store);
tokio::spawn({ let (q, m) = (queue.clone(), mailer.clone()); async move { q.run(&m).await } });

queue.add(NewMail::new("invoice", &mailer, &letter)?.scope("tenant:42").about("invoice:7")).await?;
```

- It tries eight times in just over two days (`.waits(..)`). What the server refuses stays, with the reason: `list`, `count`,
  `again`, `delete`. `forget(scope)` erases everything of one customer.
- `.wanted(..)` asks right before sending whether a mail still needs to go, such as a reminder for something that was paid in the
  meantime.
- The text is in the database until it is sent. So send a secret link directly: `mailer.deliver_patiently(..)`.
- `Tls::StartTls` (587) and `Tls::Tls` (465) never fall back to plain text. `Tls::None` is for a server on the same machine; it
  refuses to send a password to another machine. A private CA: `mail-native-certs`.
- `mailer.check()` connects and logs in without sending. Create a `Mailer` inside a Tokio runtime.
- For `password-reset` and `magic-link`: send in your `LinkSender`.
- You arrange SPF, DKIM and DMARC at the mail server and in the DNS.

About the templates:

- `{% extends "layout.html" %}` for a shared layout. CSS from `<style>` is moved into the elements; `@media` stays.
- Values are escaped in HTML. The subject is always one line: a value cannot add an extra header.
- `<img src="cid:logo.png">` refers to an image from the directory; it is sent along.
- Your own filters (amounts, dates): `.configure(|env| env.add_filter(..))`.

## Templates in the binary or from disk

The same for PDF and mail, with the features `embed` and `watch`:

```rust
let templates = embed_templates!("$CARGO_MANIFEST_DIR/templates/pdf");   // use axum_tools::embed_templates;

PdfRenderer::builder().embedded(templates)                          // binary only
PdfRenderer::builder().template_dir("templates/pdf")                // disk only
PdfRenderer::builder().embedded(templates).template_dir(dir)        // binary, disk overrides per file
```

- Put `println!("cargo:rerun-if-changed=templates");` in `build.rs`, otherwise a new file can be missed.
- A given `template_dir` must exist; subdirectories count. With `.watch(true)` it is reloaded on a change. A broken change keeps
  the previous version, and a removed file falls back to the embedded version.
- Demo: `TEMPLATE_DIR=examples/tools/templates cargo run --example tools --features ...`, with http://localhost:3001/invoice.pdf and `/mail`.

## Database

You pass your own sqlx pool (sqlx 0.9, which requires Rust 1.94); the stores open no connections themselves. Choose a backend with the feature
`sqlite` or `postgres` (both at once is fine) and the modules you enable.

```toml
axum-tools = { git = "ssh://git@github.com/jammo-nl/axum-tools.git", features = ["auth", "audit", "authz", "forms", "postgres"] }
sqlx = { version = "0.9", features = ["runtime-tokio", "tls-rustls", "postgres"] }   # your own sqlx, for your pool
```

```rust
use axum_tools::stores::postgres::{PgAuditStore, PgAuthStore, PgAuthzStore, PgReplayStore};

let pool: sqlx::PgPool = /* the pool your app already has */;

let store = PgAuthStore::new(pool.clone());
store.migrate().await?;                       // idempotent, also safe with several instances at once
let auth = axum_tools::auth::Auth::builder(store) /* ... */ .build()?;

let audit = PgAuditStore::new(pool.clone());  audit.migrate().await?;
let authz = PgAuthzStore::new(pool.clone());  authz.migrate().await?;
let replay = PgReplayStore::new(pool.clone()); replay.migrate().await?;
let guard = FormGuard::builder(secret).replay_store(replay).build()?;
```

For SQLite: `axum_tools::stores::sqlite::{SqliteAuthStore, SqliteAuditStore, SqliteAuthzStore, SqliteReplayStore,
SqliteQueueStore}` with a `SqlitePool`.

Does your app only choose its database at startup (`sqlx::AnyPool`)? Use feature `any` with
`axum_tools::stores::any::{AnyAuthStore, AnyAuditStore, AnyQueueStore}`: one schema that works on SQLite and Postgres, with
times as numbers and ids as text. It is a different schema from that of `sqlite` and `postgres`: choose one.

- Tables: `auth_*`, `audit_log`, `authz_*`, `form_replay`, `mail_queue`, in the schema of the `search_path` of your pool.
- Postgres: uuid as `UUID`, times as `TIMESTAMPTZ`, binary as `BYTEA`; triggers make the audit log refuse UPDATE, DELETE and
  TRUNCATE.
- Another database or another library than sqlx: implement the store traits yourself (see below).
- Tests against a real Postgres: `TEST_DATABASE_URL=postgres://... cargo test --all-features` (every test
  creates its own schema; without the variable they are skipped).

## Writing your own backend

Implement the traits of the modules you use; you do not need to implement the traits of features you leave off.

| module | traits | optional, per feature |
|---|---|---|
| `auth` | `CoreStore` (users, sessions, ceremonies, cleanup) | `TotpStore` (`totp`), `PasskeyStore` (`webauthn`), `RefreshStore` (`refresh`), `LinkStore` (`password-reset`/`magic-link`/`passkey-enrollment`) |
| `audit` | `AuditStore` | |
| `authz` | `AuthzStore` | |
| `forms` | `ReplayStore` | |
| `mail` | `QueueStore` (`mail-queue`) | |

What a backend MUST guarantee (security depends on it; each is documented on the trait method):

- `create_user`: a unique username, otherwise `StoreError::Conflict`.
- Atomic: `totp_mark_used` (replay protection), `recovery_code_consume`, `session_delete` (returns whether something was
  removed), `ceremony_take`, `refresh_consume` and `link_consume` (single use). In SQL: `UPDATE ... WHERE ... RETURNING` or
  `DELETE ... RETURNING`. The same for `ReplayStore::insert_once` and `QueueStore::claim`.
- `refresh_revoke_family` also removes the sessions of that family; `delete_user` cleans up everything, including data from the
  other traits.
- `audit`: `append` returns `Conflict` for an existing `seq` (optimistic concurrency) and must be append-only.
- Tokens and hashes arrive already hashed; the backend does not need to encrypt anything (TOTP secrets arrive encrypted).
