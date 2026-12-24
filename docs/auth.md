# Authentication

The module `axum_tools::auth`: generic authentication for axum with pluggable storage.

## Features

| feature        | in `auth` | what                                                                 |
|----------------|-----------|----------------------------------------------------------------------|
| `password`     | yes     | username + password, argon2id, automatic rehash                      |
| `totp`         | yes     | TOTP MFA, encrypted secrets (XChaCha20-Poly1305), recovery codes     |
| `refresh`      | yes     | "remember me": rotating refresh tokens + `auto_refresh` middleware   |
| `password-reset` | no    | forgotten password through a single-use link (requires `password`)   |
| `magic-link`   | no      | sign in through a link by e-mail, optionally followed by TOTP        |
| `passkey-enrollment` | no | passkey-only: invite, add your own device, recovery (no mail server needed) |
| `webauthn`     | no      | passkeys: usernameless login, signup without a password, MFA, re-auth |
| `audit`        | no      | events to the `audit` module, with the signed-in actor in the request context |
| `authz`        | no      | `Perms` extractor for the `authz` module                              |

At least one of `password` / `webauthn` / `magic-link` must be on. `password-reset` and `magic-link` need a `LinkSender`
(`Auth::builder(..).link_sender(..)`): you deliver the mail. A store only implements the store traits of the enabled features
(`CoreStore` always; `TotpStore`, `PasskeyStore`, `RefreshStore` and `LinkStore` when needed).

```toml
# passkeys only, no passwords or TOTP
axum-tools = { git = "ssh://git@github.com/jammo-nl/axum-tools.git", features = ["webauthn"] }
```

## Try it

```sh
F=auth,password-reset,magic-link,audit,authz,sqlite
export AUTH_KEY=$(cargo run --example auth --features $F -- --gen-key)   # once; keep it outside the database
cargo run --example auth --features $F
cargo run --example auth --features $F -- --make-admin anna               # the first admin (after /register): an operator action, not HTTP
```

```sh
J='-H content-type:application/json'
curl $J -d '{"username":"anna","password":"correct horse battery"}' localhost:3000/register
curl -c jar $J -d '{"username":"anna","password":"correct horse battery","remember":true}' localhost:3000/login
curl -b jar localhost:3000/me
curl -b jar -c jar -X POST localhost:3000/mfa/totp/setup        # otpauth URL for your authenticator app
curl -b jar $J -d '{"code":"123456"}' localhost:3000/mfa/totp/confirm
# remove the session cookie (sid) from `jar`: the rt cookie is exchanged for a new session automatically
```

## Forgotten password and magic link

Both use the same single-use links (256-bit token, only its hash in the store, short-lived, bound to one purpose, throttled per
user, and requesting one does not reveal whether the account exists).

```sh
curl $J -d '{"username":"anna"}' localhost:3000/password/forgot           # 202, also for unknown users
curl $J -d '{"token":"<from the console>","password":"a new long password"}' localhost:3000/password/reset

curl -c jar $J -d '{"username":"anna"}' localhost:3000/login/magic/request  # sets the browser binding cookie
curl -b jar -c jar $J -d '{"token":"<from the console>"}' localhost:3000/login/magic
# if anna has TOTP: {"status":"mfa_required"} -> finish with POST /login/totp
```

- **Reset** does not sign in automatically and revokes all sessions and refresh tokens. Signing in afterwards still asks for
  TOTP, even if somebody took over the mailbox.
- **Magic link + TOTP**: `AuthConfig::magic_link_policy`: `MfaIfEnrolled` (default: the link is the first factor, followed by
  TOTP or a passkey if the user has one), `RequireTotp` (only for users with TOTP) or `LinkOnly` (the mailbox is enough; bypasses
  MFA).
- **Browser binding** (`magic_link_bind_browser`, on by default): the link only works in the browser that requested it. That
  prevents somebody from signing you in to *their* account through a link they sent you. Turn it off if links must open on
  another device.
- **Let the mail URL point to a frontend page** that POSTs the token. A GET that consumes the token gets eaten by virus scanners
  and link previews.

## Passkey-only (WebAuthn as the only way to sign in)

```toml
axum-tools = { git = "ssh://git@github.com/jammo-nl/axum-tools.git", features = ["passkey-enrollment", "refresh"] }
```

There is no password and no open registration: only people who were invited can activate an account. Everything goes through
enrollment links. You give the token to the user (QR code, chat, in person or your own mailer); the module does not need to send
mail.

| situation | who starts | calls | result |
|---|---|---|---|
| Give a new user access | admin | `create_invited_user` + `issue_enrollment_link(.., Invite)` | the user registers a first passkey and is signed in |
| Add another device | the user (signed in, recent passkey auth) | `issue_add_device_link(&RecentAuth)` → QR code | the new device registers a passkey; nothing else changes |
| All devices lost | admin (or a second admin) | `issue_enrollment_link(.., Recovery)` | new passkey, old passkeys gone, all sessions and refresh tokens revoked |
| Normal sign-in | the user | `passkey_login_start/finish` (usernameless) | session |
| Sensitive action | the user | `passkey_reauth_start/finish`, then `RecentAuth` | |

Enrollment in the browser: `check_enrollment_token(token)` (which user, which kind), then `passkey_enroll_start(token)` →
`navigator.credentials.create()` → `passkey_enroll_finish(token, ceremony, cred, name)`. The link is only consumed once the
passkey is valid, so an aborted attempt does not cost a new link.

An admin is not part of the module (no roles). Do the role check yourself, before `issue_enrollment_link`:

```rust
async fn admin_invite(State(auth): State<Auth>, fresh: RecentAuth, Json(b): Json<Invite>) -> Result<Json<Value>, AuthError> {
    require_admin(fresh.user_id())?;                      // your roles, for example with the `authz` module
    let uid = auth.create_invited_user(&b.username).await?;
    let link = auth.issue_enrollment_link(uid, EnrollmentKind::Invite).await?;
    Ok(Json(json!({ "url": format!("https://app.example/enroll?token={}", link.token.as_str()) })))
}
```

Note on recovery: an admin who creates a recovery link can also use it and take over the account. That cannot be prevented
technically; limit it with audit logging, a notification to the user, two admins for admin accounts and a short lifetime
(`recovery_link_ttl`). Bootstrap: create the first admin at the first start with `create_invited_user` and an `Invite` link in
your log.

## Design in short

- **Sessions**: opaque tokens, only the SHA-256 hash is in the store. Sliding idle timeout with a hard absolute limit. A new token
  after MFA (no session fixation).
- **Re-auth**: the `RecentAuth` extractor (403 `reauth_required` if the login is older than `reauth_window`). Sensitive methods
  take `&RecentAuth`, so the check cannot be forgotten.
- **Refresh tokens**: single use, rotated on every use. Reuse of an old token revokes the whole family. Sessions from a refresh
  token do not count as recent authentication.
- **TOTP**: replay protection through `last_used_step`, an attempt limit per session and per account, recovery codes (80 bits,
  SHA-256).
- **Rate limiting**: password logins are limited per visitor, per name and per visitor and name (`AuthConfig::login_limits`);
  links are throttled per user.
- **Events**: every security-relevant action goes to an `AuthObserver`; with feature `audit` to the audit trail.

## Your side

- Keep the master key (`AUTH_KEY`) in env, a secret file or a KMS; rotate keys with `Keyring::with_old_key`.
- Cookies are `HttpOnly`, `SameSite=Lax` and (by default) `Secure` with the `__Host-` prefix. For forms that change something,
  add an origin check, such as `web::same_origin`.
- Behind a reverse proxy, pass the real client address to `login_password_from` (for example through `web::client_addr`).
