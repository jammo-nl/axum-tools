use axum::{
    extract::{FromRef, FromRequestParts},
    http::{header::AUTHORIZATION, request::Parts, HeaderMap},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use time::Duration;

use crate::auth::{service::RecentAuth, session::AuthLevel, Auth, AuthError, SessionInfo, SessionToken, UserId};

/// Session already validated by `auto_refresh`, so extractors do not query the store again.
#[derive(Clone)]
#[allow(dead_code)]
pub(crate) struct ValidatedSession {
    pub(crate) token: SessionToken,
    pub(crate) info: SessionInfo,
}

/// Fully authenticated user. Reads `Authorization: Bearer <token>` or the session
/// cookie, refuses sessions waiting for MFA and extends the session expiry.
pub struct CurrentUser {
    pub user_id: UserId,
    pub token: SessionToken,
    pub session: SessionInfo,
}

async fn resolve_inner(parts: &Parts, auth: &Auth) -> Result<(SessionToken, SessionInfo), AuthError> {
    if let Some(v) = parts.extensions.get::<ValidatedSession>() {
        return Ok((v.token.clone(), v.info.clone()));
    }
    let token = token_from_headers(&parts.headers, auth).ok_or(AuthError::Unauthenticated)?;
    let info = auth
        .session(&token)
        .await?
        .filter(|i| i.level == AuthLevel::Full)
        .ok_or(AuthError::Unauthenticated)?;
    Ok((token, info))
}

/// Finds the session and reports the actor to the audit context of the request (feature `audit`),
/// so all later audit events in this request have the signed-in user as the actor.
async fn resolve(parts: &Parts, auth: &Auth) -> Result<(SessionToken, SessionInfo), AuthError> {
    let r = resolve_inner(parts, auth).await?;
    #[cfg(feature = "audit")]
    crate::audit::set_current_actor(crate::audit::Actor::user(r.1.user_id));
    Ok(r)
}

impl<S> FromRequestParts<S> for CurrentUser
where
    Auth: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth = Auth::from_ref(state);
        let (token, session) = resolve(parts, &auth).await?;
        Ok(Self { user_id: session.user_id, token, session })
    }
}

/// For sensitive routes: like `CurrentUser`, but returns `403 reauth_required`
/// if the last login or re-auth is longer ago than `reauth_window`. The frontend can
/// then show a re-auth dialog and retry the action.
impl<S> FromRequestParts<S> for RecentAuth
where
    Auth: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth = Auth::from_ref(state);
        let (token, info) = resolve(parts, &auth).await?;
        auth.recent_from(token, &info)
    }
}

fn token_from_headers(headers: &HeaderMap, auth: &Auth) -> Option<SessionToken> {
    bearer(headers).or_else(|| auth.session_from_jar(&CookieJar::from_headers(headers)))
}

fn bearer(headers: &HeaderMap) -> Option<SessionToken> {
    let v = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let t = v.strip_prefix("Bearer ")?.trim();
    (!t.is_empty()).then(|| SessionToken::from_raw(t))
}

impl Auth {
    pub fn session_from_jar(&self, jar: &CookieJar) -> Option<SessionToken> {
        jar.get(&self.inner.cfg.session_cookie).map(|c| SessionToken::from_raw(c.value()))
    }

    pub fn pending_from_jar(&self, jar: &CookieJar) -> Option<SessionToken> {
        jar.get(&self.inner.cfg.pending_cookie).map(|c| SessionToken::from_raw(c.value()))
    }

    /// The cookie lives until the absolute limit; the server enforces the idle timeout.
    pub fn session_cookie(&self, token: &SessionToken) -> Cookie<'static> {
        self.cookie(&self.inner.cfg.session_cookie, token.as_str(), self.inner.cfg.session_absolute_ttl)
    }

    pub fn pending_cookie(&self, token: &SessionToken) -> Cookie<'static> {
        self.cookie(&self.inner.cfg.pending_cookie, token.as_str(), self.inner.cfg.mfa_pending_ttl)
    }

    pub fn clear_session_cookie(&self) -> Cookie<'static> {
        self.cookie(&self.inner.cfg.session_cookie, "", Duration::ZERO)
    }

    pub fn clear_pending_cookie(&self) -> Cookie<'static> {
        self.cookie(&self.inner.cfg.pending_cookie, "", Duration::ZERO)
    }

    fn cookie(&self, name: &str, value: &str, max_age: Duration) -> Cookie<'static> {
        Cookie::build((name.to_owned(), value.to_owned()))
            .path("/")
            .http_only(true)
            .secure(self.inner.cfg.secure_cookies)
            .same_site(SameSite::Lax)
            .max_age(max_age)
            .build()
    }
}

#[cfg(feature = "magic-link")]
impl Auth {
    /// The browser binding secret from the cookie (set at `request_magic_link`).
    pub fn magic_binding_from_jar(&self, jar: &CookieJar) -> Option<String> {
        jar.get(&self.inner.cfg.magic_link_cookie).map(|c| c.value().to_owned())
    }

    pub fn magic_binding_cookie(&self, secret: &str) -> Cookie<'static> {
        self.cookie(&self.inner.cfg.magic_link_cookie, secret, self.inner.cfg.magic_link_ttl)
    }

    pub fn clear_magic_binding_cookie(&self) -> Cookie<'static> {
        self.cookie(&self.inner.cfg.magic_link_cookie, "", Duration::ZERO)
    }
}

#[cfg(feature = "refresh")]
mod refresh_support {
    use axum::{
        extract::{Request, State},
        http::{header::SET_COOKIE, HeaderValue},
        middleware::Next,
        response::Response,
    };

    use super::*;
    use crate::auth::session::RefreshToken;

    impl Auth {
        pub fn refresh_from_jar(&self, jar: &CookieJar) -> Option<RefreshToken> {
            jar.get(&self.inner.cfg.refresh_cookie).map(|c| RefreshToken::from_raw(c.value()))
        }

        pub fn refresh_cookie(&self, token: &RefreshToken) -> Cookie<'static> {
            self.cookie(&self.inner.cfg.refresh_cookie, token.as_str(), self.inner.cfg.refresh_absolute_ttl)
        }

        pub fn clear_refresh_cookie(&self) -> Cookie<'static> {
            self.cookie(&self.inner.cfg.refresh_cookie, "", Duration::ZERO)
        }
    }

    /// Adds a Set-Cookie, unless the handler already sets a cookie with that name
    /// (a logout that clears the cookies, for example).
    fn set_cookie(res: &mut Response, cookie: Cookie<'static>) {
        let prefix = format!("{}=", cookie.name());
        let already = res
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .any(|v| v.to_str().is_ok_and(|s| s.starts_with(&prefix)));
        if already {
            return;
        }
        if let Ok(v) = HeaderValue::from_str(&cookie.to_string()) {
            res.headers_mut().append(SET_COOKIE, v);
        }
    }

    /// Middleware: if the request has no valid session but does have a refresh cookie,
    /// it is exchanged for a new session. The extractors see that session right away
    /// and the new cookies go along in the response.
    ///
    /// ```ignore
    /// let app = Router::new()/* routes */
    ///     .layer(axum::middleware::from_fn_with_state(auth.clone(), axum_tools::auth::auto_refresh))
    ///     .with_state(auth);
    /// ```
    pub async fn auto_refresh(State(auth): State<Auth>, mut req: Request, next: Next) -> Response {
        if let Some(token) = token_from_headers(req.headers(), &auth) {
            if let Ok(Some(info)) = auth.session(&token).await {
                if info.level == AuthLevel::Full {
                    req.extensions_mut().insert(ValidatedSession { token, info });
                    return next.run(req).await;
                }
            }
        }

        let jar = CookieJar::from_headers(req.headers());
        let Some(rt) = auth.refresh_from_jar(&jar) else { return next.run(req).await };

        match auth.refresh(&rt).await {
            Ok(r) => {
                if let Ok(Some(info)) = auth.session(&r.session).await {
                    req.extensions_mut().insert(ValidatedSession { token: r.session.clone(), info });
                }
                let mut res = next.run(req).await;
                set_cookie(&mut res, auth.session_cookie(&r.session));
                set_cookie(&mut res, auth.refresh_cookie(&r.refresh));
                res
            }
            // A parallel request was first and already sets the new cookie: do not clear it.
            Err(AuthError::RefreshConflict) => next.run(req).await,
            Err(_) => {
                let mut res = next.run(req).await;
                set_cookie(&mut res, auth.clear_refresh_cookie());
                res
            }
        }
    }
}

#[cfg(feature = "refresh")]
pub use refresh_support::auto_refresh;
