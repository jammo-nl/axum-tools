//! Postgres implementation of `crate::authz::AuthzStore`. Scope `''` = global.

use std::collections::BTreeMap;

use async_trait::async_trait;
use sqlx::{postgres::PgRow, PgPool, Row};
use time::OffsetDateTime;

use crate::authz::{Assignment, AuthzStore, Role, StoreError};

const SCHEMA: &str = include_str!("../migrations/postgres/authz.sql");

#[derive(Clone)]
pub struct PgAuthzStore {
    pool: PgPool,
}

impl PgAuthzStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn migrate(&self) -> Result<(), StoreError> {
        super::run_migration(&self.pool, SCHEMA).await.map_err(be)
    }
}

fn be(e: sqlx::Error) -> StoreError {
    StoreError::backend(e)
}

fn scope_str(scope: Option<&str>) -> &str {
    scope.unwrap_or("")
}

fn scope_opt(s: String) -> Option<String> {
    (!s.is_empty()).then_some(s)
}

fn assignment(r: &PgRow) -> Result<Assignment, StoreError> {
    let scope: String = r.try_get("scope").map_err(be)?;
    Ok(Assignment {
        subject: r.try_get("subject").map_err(be)?,
        role: r.try_get("role").map_err(be)?,
        scope: scope_opt(scope),
        granted_by: r.try_get("granted_by").map_err(be)?,
        granted_at: r.try_get::<OffsetDateTime, _>("granted_at").map_err(be)?,
    })
}

#[async_trait]
impl AuthzStore for PgAuthzStore {
    async fn role_put(&self, role: &Role) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(be)?;
        sqlx::query(
            "INSERT INTO authz_roles (name, description) VALUES ($1, $2) \
             ON CONFLICT (name) DO UPDATE SET description = excluded.description",
        )
        .bind(&role.name)
        .bind(&role.description)
        .execute(&mut *tx)
        .await
        .map_err(be)?;
        sqlx::query("DELETE FROM authz_role_permissions WHERE role = $1").bind(&role.name).execute(&mut *tx).await.map_err(be)?;
        for p in &role.permissions {
            sqlx::query("INSERT INTO authz_role_permissions (role, permission) VALUES ($1, $2)")
                .bind(&role.name)
                .bind(p)
                .execute(&mut *tx)
                .await
                .map_err(be)?;
        }
        tx.commit().await.map_err(be)
    }

    async fn role_get(&self, name: &str) -> Result<Option<Role>, StoreError> {
        let Some(r) = sqlx::query("SELECT name, description FROM authz_roles WHERE name = $1")
            .bind(name)
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?
        else {
            return Ok(None);
        };
        let perms = sqlx::query("SELECT permission FROM authz_role_permissions WHERE role = $1")
            .bind(name)
            .fetch_all(&self.pool)
            .await
            .map_err(be)?;
        Ok(Some(Role {
            name: r.try_get("name").map_err(be)?,
            description: r.try_get("description").map_err(be)?,
            permissions: perms.iter().map(|p| p.try_get("permission").map_err(be)).collect::<Result<_, _>>()?,
        }))
    }

    async fn role_list(&self) -> Result<Vec<Role>, StoreError> {
        let roles = sqlx::query("SELECT name, description FROM authz_roles ORDER BY name").fetch_all(&self.pool).await.map_err(be)?;
        let perms = sqlx::query("SELECT role, permission FROM authz_role_permissions").fetch_all(&self.pool).await.map_err(be)?;
        let mut by_role: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for p in &perms {
            by_role.entry(p.try_get("role").map_err(be)?).or_default().push(p.try_get("permission").map_err(be)?);
        }
        roles
            .iter()
            .map(|r| {
                let name: String = r.try_get("name").map_err(be)?;
                Ok(Role {
                    description: r.try_get("description").map_err(be)?,
                    permissions: by_role.remove(&name).unwrap_or_default().into_iter().collect(),
                    name,
                })
            })
            .collect()
    }

    async fn role_delete(&self, name: &str) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await.map_err(be)?;
        sqlx::query("DELETE FROM authz_assignments WHERE role = $1").bind(name).execute(&mut *tx).await.map_err(be)?;
        sqlx::query("DELETE FROM authz_role_permissions WHERE role = $1").bind(name).execute(&mut *tx).await.map_err(be)?;
        let r = sqlx::query("DELETE FROM authz_roles WHERE name = $1").bind(name).execute(&mut *tx).await.map_err(be)?;
        tx.commit().await.map_err(be)?;
        Ok(r.rows_affected() > 0)
    }

    async fn assign(&self, a: &Assignment) -> Result<bool, StoreError> {
        let r = sqlx::query(
            "INSERT INTO authz_assignments (subject, role, scope, granted_by, granted_at) VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT DO NOTHING",
        )
        .bind(&a.subject)
        .bind(&a.role)
        .bind(scope_str(a.scope.as_deref()))
        .bind(a.granted_by.as_deref())
        .bind(a.granted_at)
        .execute(&self.pool)
        .await
        .map_err(be)?;
        Ok(r.rows_affected() > 0)
    }

    async fn unassign(&self, subject: &str, role: &str, scope: Option<&str>) -> Result<bool, StoreError> {
        let r = sqlx::query("DELETE FROM authz_assignments WHERE subject = $1 AND role = $2 AND scope = $3")
            .bind(subject)
            .bind(role)
            .bind(scope_str(scope))
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(r.rows_affected() > 0)
    }

    async fn assignments_for(&self, subject: &str) -> Result<Vec<Assignment>, StoreError> {
        let rows = sqlx::query("SELECT subject, role, scope, granted_by, granted_at FROM authz_assignments WHERE subject = $1")
            .bind(subject)
            .fetch_all(&self.pool)
            .await
            .map_err(be)?;
        rows.iter().map(assignment).collect()
    }

    async fn subjects_with_role(&self, role: &str, scope: Option<&str>) -> Result<Vec<String>, StoreError> {
        let rows = sqlx::query("SELECT subject FROM authz_assignments WHERE role = $1 AND scope = $2 ORDER BY subject")
            .bind(role)
            .bind(scope_str(scope))
            .fetch_all(&self.pool)
            .await
            .map_err(be)?;
        rows.iter().map(|r| r.try_get("subject").map_err(be)).collect()
    }

    async fn delete_subject(&self, subject: &str) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM authz_assignments WHERE subject = $1").bind(subject).execute(&self.pool).await.map_err(be)?;
        Ok(())
    }
}
