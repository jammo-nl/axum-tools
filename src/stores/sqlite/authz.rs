//! SQLite implementation of `crate::authz::AuthzStore`. Times are unix seconds; scope `''` = global.

use std::collections::BTreeMap;

use async_trait::async_trait;
use sqlx::{sqlite::SqliteRow, Row, SqlitePool};
use time::OffsetDateTime;

use crate::authz::{Assignment, AuthzStore, Role, StoreError};

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS authz_roles (
    name        TEXT PRIMARY KEY NOT NULL,
    description TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS authz_role_permissions (
    role       TEXT NOT NULL REFERENCES authz_roles(name) ON DELETE CASCADE,
    permission TEXT NOT NULL,
    PRIMARY KEY (role, permission)
);
CREATE TABLE IF NOT EXISTS authz_assignments (
    subject    TEXT NOT NULL,
    role       TEXT NOT NULL REFERENCES authz_roles(name) ON DELETE CASCADE,
    scope      TEXT NOT NULL DEFAULT '',
    granted_by TEXT,
    granted_at INTEGER NOT NULL,
    PRIMARY KEY (subject, role, scope)
);
CREATE INDEX IF NOT EXISTS authz_assignments_role ON authz_assignments(role, scope);
"#;

#[derive(Clone)]
pub struct SqliteAuthzStore {
    pool: SqlitePool,
}

impl SqliteAuthzStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    pub async fn migrate(&self) -> Result<(), StoreError> {
        sqlx::raw_sql(SCHEMA).execute(&self.pool).await.map_err(be)?;
        Ok(())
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

fn assignment(r: &SqliteRow) -> Result<Assignment, StoreError> {
    let at: i64 = r.try_get("granted_at").map_err(be)?;
    let scope: String = r.try_get("scope").map_err(be)?;
    Ok(Assignment {
        subject: r.try_get("subject").map_err(be)?,
        role: r.try_get("role").map_err(be)?,
        scope: scope_opt(scope),
        granted_by: r.try_get("granted_by").map_err(be)?,
        granted_at: OffsetDateTime::from_unix_timestamp(at).map_err(StoreError::backend)?,
    })
}

#[async_trait]
impl AuthzStore for SqliteAuthzStore {
    async fn role_put(&self, role: &Role) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(be)?;
        sqlx::query(
            "INSERT INTO authz_roles (name, description) VALUES (?, ?) \
             ON CONFLICT(name) DO UPDATE SET description = excluded.description",
        )
        .bind(&role.name)
        .bind(&role.description)
        .execute(&mut *tx)
        .await
        .map_err(be)?;
        sqlx::query("DELETE FROM authz_role_permissions WHERE role = ?").bind(&role.name).execute(&mut *tx).await.map_err(be)?;
        for p in &role.permissions {
            sqlx::query("INSERT INTO authz_role_permissions (role, permission) VALUES (?, ?)")
                .bind(&role.name)
                .bind(p)
                .execute(&mut *tx)
                .await
                .map_err(be)?;
        }
        tx.commit().await.map_err(be)
    }

    async fn role_get(&self, name: &str) -> Result<Option<Role>, StoreError> {
        let Some(r) = sqlx::query("SELECT name, description FROM authz_roles WHERE name = ?")
            .bind(name)
            .fetch_optional(&self.pool)
            .await
            .map_err(be)?
        else {
            return Ok(None);
        };
        let perms = sqlx::query("SELECT permission FROM authz_role_permissions WHERE role = ?")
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
            by_role
                .entry(p.try_get("role").map_err(be)?)
                .or_default()
                .push(p.try_get("permission").map_err(be)?);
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
        sqlx::query("DELETE FROM authz_assignments WHERE role = ?").bind(name).execute(&mut *tx).await.map_err(be)?;
        sqlx::query("DELETE FROM authz_role_permissions WHERE role = ?").bind(name).execute(&mut *tx).await.map_err(be)?;
        let r = sqlx::query("DELETE FROM authz_roles WHERE name = ?").bind(name).execute(&mut *tx).await.map_err(be)?;
        tx.commit().await.map_err(be)?;
        Ok(r.rows_affected() > 0)
    }

    async fn assign(&self, a: &Assignment) -> Result<bool, StoreError> {
        let r = sqlx::query(
            "INSERT OR IGNORE INTO authz_assignments (subject, role, scope, granted_by, granted_at) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&a.subject)
        .bind(&a.role)
        .bind(scope_str(a.scope.as_deref()))
        .bind(a.granted_by.as_deref())
        .bind(a.granted_at.unix_timestamp())
        .execute(&self.pool)
        .await
        .map_err(be)?;
        Ok(r.rows_affected() > 0)
    }

    async fn unassign(&self, subject: &str, role: &str, scope: Option<&str>) -> Result<bool, StoreError> {
        let r = sqlx::query("DELETE FROM authz_assignments WHERE subject = ? AND role = ? AND scope = ?")
            .bind(subject)
            .bind(role)
            .bind(scope_str(scope))
            .execute(&self.pool)
            .await
            .map_err(be)?;
        Ok(r.rows_affected() > 0)
    }

    async fn assignments_for(&self, subject: &str) -> Result<Vec<Assignment>, StoreError> {
        let rows = sqlx::query("SELECT subject, role, scope, granted_by, granted_at FROM authz_assignments WHERE subject = ?")
            .bind(subject)
            .fetch_all(&self.pool)
            .await
            .map_err(be)?;
        rows.iter().map(assignment).collect()
    }

    async fn subjects_with_role(&self, role: &str, scope: Option<&str>) -> Result<Vec<String>, StoreError> {
        let rows = sqlx::query("SELECT subject FROM authz_assignments WHERE role = ? AND scope = ? ORDER BY subject")
            .bind(role)
            .bind(scope_str(scope))
            .fetch_all(&self.pool)
            .await
            .map_err(be)?;
        rows.iter().map(|r| r.try_get("subject").map_err(be)).collect()
    }

    async fn delete_subject(&self, subject: &str) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM authz_assignments WHERE subject = ?").bind(subject).execute(&self.pool).await.map_err(be)?;
        Ok(())
    }
}
