//! Policy settings: questions only policy answers.
//!
//! A setting is never granted, never held, and never reaches the capability
//! broker. The component that consults one asks here, and the answer comes
//! from the same restrictive merge every capability rule goes through
//! ([`crate::policy::evaluate`]), with the same trust rule: an untrusted rule's
//! `ALLOW` is ignored, so project configuration cannot turn a setting on for
//! itself.
//!
//! An `ALLOW` permits and a `DENY` refuses. `REQUIRE_APPROVAL` raises no
//! approval here and is read as not permitted. Silence answers what the setting
//! declares ([`PolicySetting::permitted_by_default`]): no for fallback parsing,
//! whose permission is never assumed, and yes for automatic Python
//! provisioning, which is on unless denied.
//!
//! A setting that widens which models may answer is one no project may
//! permit for itself, trusted or not ([`PolicySetting::project_may_permit`]): a
//! project's `ALLOW` of it is left out before the merge, and its `DENY` still
//! decides.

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

/// Rules a file would have in the place of those it has.
#[derive(Debug, Clone, Copy, Default)]
pub struct Instead<'r> {
    /// Whose are gone: the file, as its rules name it.
    pub of: Option<&'r str>,
    /// Those there would be.
    pub rules: &'r [oath_core::capability::PolicyRule],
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
    permits_instead(db, setting, context, Instead::default())
}

/// [`permits`], by the rules there would be with `instead`.
///
/// # Errors
///
/// As [`permits`].
pub fn permits_instead(
    db: &Database,
    setting: PolicySetting,
    context: SettingContext,
    instead: Instead<'_>,
) -> StoreResult<bool> {
    let mut rules = policy::list_for_setting(&db.reader()?, setting)?;
    rules.retain(|rule| instead.of.is_none() || rule.provenance.as_deref() != instead.of);
    rules.extend(
        instead
            .rules
            .iter()
            .filter(|rule| rule.setting() == Some(setting))
            .cloned(),
    );
    if !setting.project_may_permit() {
        rules.retain(|rule| {
            !(rule.source == oath_core::capability::PolicyLayer::Workspace
                && rule.effect == oath_core::capability::PolicyEffect::Allow)
        });
    }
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
    Ok(match verdict {
        PolicyVerdict::Allow { .. } => true,
        PolicyVerdict::NoApplicableRule => setting.permitted_by_default(),
        PolicyVerdict::Deny { .. } | PolicyVerdict::RequireApproval { .. } => false,
    })
}

/// [`permits`], failing closed: a store that cannot be read permits nothing.
#[must_use]
pub fn permits_or_not(db: &Database, setting: PolicySetting, context: SettingContext) -> bool {
    permits_instead_or_not(db, setting, context, Instead::default())
}

/// [`permits_instead`], failing closed the same way.
#[must_use]
pub fn permits_instead_or_not(
    db: &Database,
    setting: PolicySetting,
    context: SettingContext,
    instead: Instead<'_>,
) -> bool {
    permits_instead(db, setting, context, instead).unwrap_or_else(|error| {
        tracing::warn!(%error, %setting, "policy unavailable; the setting is not permitted");
        false
    })
}
