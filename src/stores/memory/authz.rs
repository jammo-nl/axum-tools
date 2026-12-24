//! In-memory store for tests. Not for production.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use async_trait::async_trait;

use crate::authz::{Assignment, AuthzStore, Role, StoreError};

#[derive(Default)]
struct State {
    roles: BTreeMap<String, Role>,
    assignments: Vec<Assignment>,
}

#[derive(Default)]
pub struct MemoryAuthzStore {
    s: Mutex<State>,
}

impl MemoryAuthzStore {
    fn lock(&self) -> Result<MutexGuard<'_, State>, StoreError> {
        self.s.lock().map_err(|_| StoreError::backend("mutex poisoned"))
    }
}

fn same(a: &Assignment, subject: &str, role: &str, scope: Option<&str>) -> bool {
    a.subject == subject && a.role == role && a.scope.as_deref() == scope
}

#[async_trait]
impl AuthzStore for MemoryAuthzStore {
    async fn role_put(&self, role: &Role) -> Result<(), StoreError> {
        self.lock()?.roles.insert(role.name.clone(), role.clone());
        Ok(())
    }

    async fn role_get(&self, name: &str) -> Result<Option<Role>, StoreError> {
        Ok(self.lock()?.roles.get(name).cloned())
    }

    async fn role_list(&self) -> Result<Vec<Role>, StoreError> {
        Ok(self.lock()?.roles.values().cloned().collect())
    }

    async fn role_delete(&self, name: &str) -> Result<bool, StoreError> {
        let mut s = self.lock()?;
        s.assignments.retain(|a| a.role != name);
        Ok(s.roles.remove(name).is_some())
    }

    async fn assign(&self, a: &Assignment) -> Result<bool, StoreError> {
        let mut s = self.lock()?;
        if s.assignments.iter().any(|x| same(x, &a.subject, &a.role, a.scope.as_deref())) {
            return Ok(false);
        }
        s.assignments.push(a.clone());
        Ok(true)
    }

    async fn unassign(&self, subject: &str, role: &str, scope: Option<&str>) -> Result<bool, StoreError> {
        let mut s = self.lock()?;
        let before = s.assignments.len();
        s.assignments.retain(|a| !same(a, subject, role, scope));
        Ok(s.assignments.len() != before)
    }

    async fn assignments_for(&self, subject: &str) -> Result<Vec<Assignment>, StoreError> {
        Ok(self.lock()?.assignments.iter().filter(|a| a.subject == subject).cloned().collect())
    }

    async fn subjects_with_role(&self, role: &str, scope: Option<&str>) -> Result<Vec<String>, StoreError> {
        Ok(self
            .lock()?
            .assignments
            .iter()
            .filter(|a| a.role == role && a.scope.as_deref() == scope)
            .map(|a| a.subject.clone())
            .collect())
    }

    async fn delete_subject(&self, subject: &str) -> Result<(), StoreError> {
        self.lock()?.assignments.retain(|a| a.subject != subject);
        Ok(())
    }
}
