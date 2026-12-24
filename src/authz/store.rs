use async_trait::async_trait;

use crate::authz::model::{Assignment, Role};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("backend: {0}")]
    Backend(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl StoreError {
    pub fn backend(e: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::Backend(e.into())
    }
}

#[async_trait]
pub trait AuthzStore: Send + Sync + 'static {
    /// Upsert; the permissions of the role are replaced.
    async fn role_put(&self, role: &Role) -> Result<(), StoreError>;
    async fn role_get(&self, name: &str) -> Result<Option<Role>, StoreError>;
    async fn role_list(&self) -> Result<Vec<Role>, StoreError>;
    /// Removes the role and all its assignments. `false` if the role did not exist.
    async fn role_delete(&self, name: &str) -> Result<bool, StoreError>;

    /// `false` if the assignment already existed.
    async fn assign(&self, a: &Assignment) -> Result<bool, StoreError>;
    /// `false` if the assignment did not exist.
    async fn unassign(&self, subject: &str, role: &str, scope: Option<&str>) -> Result<bool, StoreError>;
    async fn assignments_for(&self, subject: &str) -> Result<Vec<Assignment>, StoreError>;
    async fn subjects_with_role(&self, role: &str, scope: Option<&str>) -> Result<Vec<String>, StoreError>;
    /// All assignments of a subject (when an account is removed).
    async fn delete_subject(&self, subject: &str) -> Result<(), StoreError>;
}
