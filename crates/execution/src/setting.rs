//! Policy settings: questions only policy answers.
//!
//! A setting is never granted, never held, and never reaches the capability
//! broker. The component that consults one asks here, and the answer comes
//! from the same restrictive merge every capability rule goes through
//! ([`crate::policy::evaluate`]), with the same trust rule: an untrusted rule's
//! `ALLOW` is ignored, so project configuration cannot turn a setting on for
//! itself.
//!
//! Only an `ALLOW` permits. `REQUIRE_APPROVAL` raises no approval here and is
//! read as not permitted, and silence is not permission: with no rule at all,
//! the answer is no.

use oath_core::capability::{PolicySetting, PolicySubject, PolicyTarget};
use oath_core::ids::{PrincipalId, SessionId, TaskId, WorkspaceId};
use oath_store::repository::policy;
use oath_store::{Database, StoreResult};

use crate::policy::{PolicyVerdict, evaluate};

/// The instances a setting question is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingContext {
    /// Whose work it is.
    pub principal_id: PrincipalId,
    /// The session, if known.
    pub session_id: Option<SessionId>,
    /// The task, if known.
    pub task_id: Option<TaskId>,
    /// The workspace, if known.
    pub workspace_id: Option<WorkspaceId>,
}

/// Whether policy permits `setting` for `context`.
///
/// # Errors
///
/// Returns the store's error if the rules cannot be read. A caller that cannot
/// tell must treat the setting as not permitted; [`permits_or_not`] does.
pub fn permits(
    db: &Database,
    setting: PolicySetting,
    context: SettingContext,
) -> StoreResult<bool> {
    let rules = policy::list_for_setting(&db.reader()?, setting)?;
    let verdict = evaluate(
        &rules,
        &PolicySubject {
            principal_id: context.principal_id,
            session_id: context.session_id,
            task_id: context.task_id,
            workspace_id: context.workspace_id,
            target: PolicyTarget::Setting(setting),
        },
    )
    .verdict;
    Ok(matches!(verdict, PolicyVerdict::Allow { .. }))
}

/// [`permits`], failing closed: a store that cannot be read permits nothing.
#[must_use]
pub fn permits_or_not(db: &Database, setting: PolicySetting, context: SettingContext) -> bool {
    permits(db, setting, context).unwrap_or_else(|error| {
        tracing::warn!(%error, %setting, "policy unavailable; the setting is not permitted");
        false
    })
}
