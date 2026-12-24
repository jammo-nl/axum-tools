//! Link with the `authz` module (feature `authz`).

use std::ops::Deref;

use crate::authz::{Authz, UserPermissions};
use axum::{
    extract::{FromRef, FromRequestParts},
    http::request::Parts,
};

use crate::auth::{Auth, AuthError, CurrentUser};

/// Extractor: the permissions of the signed-in user. Requires a signed-in session (401 otherwise) and
/// `Authz: FromRef<State>`. You do the check itself in your handler: `perms.can("users.invite")`
/// or `authz.require(&perms, "users.invite").await?`.
pub struct Perms(pub UserPermissions);

impl Deref for Perms {
    type Target = UserPermissions;
    fn deref(&self) -> &UserPermissions {
        &self.0
    }
}

impl<S> FromRequestParts<S> for Perms
where
    Auth: FromRef<S>,
    Authz: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let user = CurrentUser::from_request_parts(parts, state).await?;
        let authz = Authz::from_ref(state);
        authz
            .permissions_for(&user.user_id.to_string())
            .await
            .map(Perms)
            .map_err(|e| AuthError::Internal(format!("authz: {e}")))
    }
}
