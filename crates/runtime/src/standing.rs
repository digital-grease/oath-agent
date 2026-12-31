//! A person's standing answers and live grants, listed with where each came
//! from, and a standing rule withdrawn.
//!
//! # What is listed
//!
//! The rules that speak for a person: their own standing answers (a rule
//! scoped to them, made by `standing_rule` when they answered `policy`), the
//! system's and their own policy files' rules, the project files' rules of
//! the folders the host has read, and a rule the host made for another of
//! their acts, an extension's enabling; never a rule scoped to another
//! principal, or to another principal's session or task. A withdrawn rule is
//! listed only when asked for. The live grants are those held with the
//! person's authority that are `ACTIVE`, unexpired and whose every ancestor
//! is too, by the one rule every check at use shares
//! ([`oath_core::capability::authority_chain_is_live`]).
//!
//! # Where each came from
//!
//! The domain keeps an origin in several fields: a rule's `approved_by` or
//! `provenance`, a grant's issuer. [`AuthorityOrigin`] reads them into one
//! answer: an answer (its approval, the session it was asked in and when it
//! was answered), a policy file, the host's configuration (the default set),
//! a rule built into the host, another act of the person's, or a grant it was
//! delegated from. A grant minted under a stored rule has that rule's origin.
//!
//! # A withdrawal
//!
//! Only a standing answer, a rule scoped to the person withdrawing it and
//! made by their answer, is withdrawn here, through the revocation the store
//! already has: `policy.rule.revoked` stamps its `revoked_at`, the person
//! its principal, and a withdrawn rule is never evaluated again
//! (`oath_execution::policy`), so the next identical call asks. A rule from a
//! file is withdrawn by editing the file, and one the host made for another
//! act by undoing that act; each is refused saying so. The grants the rule
//! minted on use are revoked in the same commit, each by
//! `capability.grant.revoked` caused by the withdrawal: the broker would not
//! use one without an allow behind it, and revoking them keeps the listing
//! from showing authority no rule stands behind.

use oath_core::capability::{
    ApprovalResolution, BUILT_IN_CREDENTIAL_RULE, BUILT_IN_EVIDENCE_RULE,
    BUILT_IN_INTEGRATION_RULE, BUILT_IN_PROCESS_ELEVATION_RULE, BUILT_IN_PROGRAM_DELEGATION_RULE,
    BUILT_IN_PROGRAM_SEARCH_RULE, BUILT_IN_PROTECTED_PATH_RULE, BUILT_IN_PUBLISH_RULE,
    BUILT_IN_REMOTE_DELEGATION_RULE, BUILT_IN_REVEAL_RULE, BUILT_IN_SECRET_PATH_RULE,
    BUILT_IN_SEND_SECRET_RULE, BUILT_IN_SIGNED_IN_RULE, BUILT_IN_TAINT_RULE,
    BUILT_IN_WEB_SEARCH_RULE, CapabilityGrant, GrantIssuer, GrantLifetime, GrantStatus,
    HOST_CONFIGURATION_RULE, PolicyMatcher, PolicyRule, PolicyScope, ResourceMatch, ResourceScope,
    authority_chain_is_live,
};
use oath_core::event::{
    CapabilityGrantRevoked, DomainEvent, NewEvent, PolicyRuleRevoked, StreamRef,
};
use oath_core::ids::{
    ApprovalRequestId, GrantId, PolicyRuleId, PrincipalId, SessionId, TaskId, WorkspaceId,
};
use oath_core::time::{Clock, Timestamp};
use oath_core::workspace::Workspace;
use oath_store::repository::{
    approval as approval_repo, grant as grant_repo, policy as policy_repo, session as session_repo,
    task as task_repo, workspace as workspace_repo,
};
use oath_store::{Database, EventWriter, StateMutation};

use crate::error::{RuntimeError, RuntimeResult};

/// The reason recorded when a person withdraws a rule and gives none.
pub const WITHDRAWN_BY_ITS_PERSON: &str = "withdrawn by its person";

/// The reason each grant a withdrawn rule minted is revoked with.
pub const MINTED_UNDER_A_WITHDRAWN_RULE: &str =
    "the standing rule it was minted under was withdrawn by its person";

/// Where a standing rule or a grant came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorityOrigin {
    /// A person's answer to an approval.
    Answer {
        /// The approval answered.
        approval_id: ApprovalRequestId,
        /// The answer, where the host still holds the approval.
        resolution: Option<ApprovalResolution>,
        /// The session it was asked in.
        session_id: Option<SessionId>,
        /// When it was answered.
        answered_at: Option<Timestamp>,
    },
    /// A policy file, by the path its rule recorded.
    File {
        /// The file.
        path: String,
    },
    /// The host's configuration: `grants.default`, `--allow`, or the
    /// built-in tool set.
    DefaultSet,
    /// A rule built into the host.
    BuiltIn,
    /// Another act of the person's, an extension's enabling among them.
    Host,
    /// Delegated from another grant.
    Delegated {
        /// The grant it was derived from.
        parent_grant_id: GrantId,
    },
}

/// A rule that speaks for a person, with where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandingRule {
    /// The rule.
    pub rule: PolicyRule,
    /// Where it came from.
    pub origin: AuthorityOrigin,
    /// The folder its resource is in, when it applies to a workspace: the
    /// root's directory, a view's root's.
    pub folder: Option<String>,
}

/// A live grant held with a person's authority, with where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveGrant {
    /// The grant.
    pub grant: CapabilityGrant,
    /// Where it came from.
    pub origin: AuthorityOrigin,
    /// The stored or host rule it was minted under, when one minted it.
    pub rule_id: Option<PolicyRuleId>,
    /// The session its holder works in, when it serves one.
    pub session_id: Option<SessionId>,
    /// The folder its resource is in, when it applies to a workspace.
    pub folder: Option<String>,
}

/// A rule withdrawn, and what went with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withdrawn {
    /// The rule.
    pub rule_id: PolicyRuleId,
    /// When.
    pub withdrawn_at: Timestamp,
    /// The grants it had minted, revoked with it.
    pub grants_revoked: Vec<GrantId>,
}

/// The rules that speak for `by`, oldest first; withdrawn ones too when
/// `all`.
///
/// # Errors
///
/// Returns the store's error when it cannot be read.
pub fn rules(db: &Database, by: PrincipalId, all: bool) -> RuntimeResult<Vec<StandingRule>> {
    let reader = db.reader()?;
    let workspace =
        |id| -> RuntimeResult<Option<Workspace>> { Ok(workspace_repo::get(&reader, id)?) };
    let principal_of = |session_id| -> RuntimeResult<Option<PrincipalId>> {
        Ok(session_repo::get(&reader, session_id)?.map(|s| s.principal_id))
    };
    let session_of_task = |task_id| -> RuntimeResult<Option<SessionId>> {
        Ok(task_repo::get(&reader, task_id)?.map(|task| task.session_id))
    };
    let answered = |approval_id| {
        answer(
            &|id| Ok(approval_repo::get(&reader, id)?),
            &session_of_task,
            approval_id,
        )
    };
    let mut out = Vec::new();
    for rule in policy_repo::list_all(&reader)? {
        if rule.revoked_at.is_some() && !all {
            continue;
        }
        if !speaks_for(&rule, by, &principal_of, &session_of_task)? {
            continue;
        }
        let origin = rule_origin(&rule, &answered)?;
        let folder = match &rule.matcher {
            PolicyMatcher::Capability {
                resource: ResourceMatch::Scope { resource_scope },
                ..
            } => folder_of(resource_scope, &workspace)?,
            _ => None,
        };
        out.push(StandingRule {
            rule,
            origin,
            folder,
        });
    }
    Ok(out)
}

/// The live grants held with `by`'s authority, oldest first; only those
/// serving `session` when one is named.
///
/// # Errors
///
/// Returns the store's error when it cannot be read.
pub fn grants(
    db: &Database,
    by: PrincipalId,
    session: Option<SessionId>,
    now: Timestamp,
) -> RuntimeResult<Vec<LiveGrant>> {
    let reader = db.reader()?;
    let workspace =
        |id| -> RuntimeResult<Option<Workspace>> { Ok(workspace_repo::get(&reader, id)?) };
    let session_of_task = |task_id| -> RuntimeResult<Option<SessionId>> {
        Ok(task_repo::get(&reader, task_id)?.map(|task| task.session_id))
    };
    let answered = |approval_id| {
        answer(
            &|id| Ok(approval_repo::get(&reader, id)?),
            &session_of_task,
            approval_id,
        )
    };
    let rule =
        |rule_id| -> RuntimeResult<Option<PolicyRule>> { Ok(policy_repo::get(&reader, rule_id)?) };
    let mut out = Vec::new();
    for grant in grant_repo::list_active(&reader)? {
        if grant.principal_id != by
            || grant.status != GrantStatus::Active
            || grant.expires_at.is_some_and(|at| at <= now)
            || !authority_chain_is_live(&grant, now, |id| grant_repo::get(&reader, id))?
        {
            continue;
        }
        let session_id = crate::grant_sweep::session_of(db, &grant)?;
        if session.is_some_and(|wanted| session_id != Some(wanted)) {
            continue;
        }
        let (origin, rule_id) = grant_origin(&grant, &rule, &answered)?;
        let folder = folder_of(&grant.resource_scope, &workspace)?;
        out.push(LiveGrant {
            grant,
            origin,
            rule_id,
            session_id,
            folder,
        });
    }
    Ok(out)
}

/// Withdraw `rule_id`, `by`'s standing answer, recording `reason` or
/// [`WITHDRAWN_BY_ITS_PERSON`], and revoke the grants it minted on use, in
/// one commit.
///
/// # Errors
///
/// Returns [`RuntimeError::NotFound`] for a rule not stored, and
/// [`RuntimeError::Refused`] for one already withdrawn, one that speaks for
/// another principal, one read from a policy file (withdrawn by editing the
/// file, which the refusal names), and one the host made for another act.
pub fn withdraw(
    writer: &EventWriter,
    clock: &dyn Clock,
    by: PrincipalId,
    rule_id: PolicyRuleId,
    reason: Option<&str>,
) -> RuntimeResult<Withdrawn> {
    let reason = super::host_commands::bounded(reason.unwrap_or(WITHDRAWN_BY_ITS_PERSON));
    let reason = if reason.trim().is_empty() {
        WITHDRAWN_BY_ITS_PERSON
    } else {
        reason
    };
    let (withdrawn, _) = writer.commit_deciding(|tx| -> RuntimeResult<_> {
        let rule = policy_repo::get(tx, rule_id)?
            .ok_or_else(|| RuntimeError::NotFound(format!("policy rule {rule_id}")))?;
        withdrawable(&rule, by)?;
        let at = clock.now();
        let revoked_id = writer.ids().next();
        let mut batch = vec![(
            NewEvent::builder(
                StreamRef::system(),
                at,
                DomainEvent::PolicyRuleRevoked(PolicyRuleRevoked {
                    rule_id,
                    reason: reason.to_owned(),
                }),
            )
            .id(revoked_id)
            .principal(by)
            .build(),
            vec![StateMutation::RevokePolicyRule { rule_id }],
        )];
        let mut grants_revoked = Vec::new();
        for grant in grant_repo::list_active(tx)? {
            if grant.issued_by != (GrantIssuer::Policy { rule_id })
                || grant.lifetime != GrantLifetime::PersistentPolicyDerived
            {
                continue;
            }
            grants_revoked.push(grant.id);
            batch.push((
                NewEvent::builder(
                    StreamRef::capability(grant.id),
                    at,
                    DomainEvent::CapabilityGrantRevoked(CapabilityGrantRevoked {
                        grant_id: grant.id,
                        reason: MINTED_UNDER_A_WITHDRAWN_RULE.to_owned(),
                    }),
                )
                .principal(by)
                .caused_by(revoked_id)
                .build(),
                vec![StateMutation::RevokeCapabilityGrant { grant_id: grant.id }],
            ));
        }
        Ok((
            Withdrawn {
                rule_id,
                withdrawn_at: at,
                grants_revoked,
            },
            batch,
        ))
    })?;
    // The time the store stamped, which is the commit's and not the clock
    // read above: what a listing shows as the rule's withdrawal.
    let stamped = policy_repo::get(&writer.database().reader()?, rule_id)?
        .and_then(|rule| rule.revoked_at)
        .unwrap_or(withdrawn.withdrawn_at);
    Ok(Withdrawn {
        withdrawn_at: stamped,
        ..withdrawn
    })
}

/// Refuse unless `rule` is `by`'s own standing answer, in force.
fn withdrawable(rule: &PolicyRule, by: PrincipalId) -> RuntimeResult<()> {
    if let Some(path) = &rule.provenance {
        return Err(RuntimeError::Refused(format!(
            "the rule was read from the policy file {}; it is withdrawn by editing the file",
            oath_core::text::reveal(path)
        )));
    }
    if rule.approved_by.is_none() {
        return Err(RuntimeError::Refused(
            "the host made this rule for another act of yours, an extension's enabling; it is \
             withdrawn by undoing that act"
                .to_owned(),
        ));
    }
    if rule.scope != (PolicyScope::Principal { principal_id: by }) {
        return Err(RuntimeError::Refused(
            "the rule is not a standing answer of yours".to_owned(),
        ));
    }
    if let Some(at) = rule.revoked_at {
        return Err(RuntimeError::Refused(format!(
            "the rule was already withdrawn, at {}",
            at.to_rfc3339()
        )));
    }
    Ok(())
}

/// Whether `rule` speaks for `by`: their own, the host's and the files', or
/// of a session or task of theirs; never another principal's.
fn speaks_for(
    rule: &PolicyRule,
    by: PrincipalId,
    principal_of: &dyn Fn(SessionId) -> RuntimeResult<Option<PrincipalId>>,
    session_of_task: &dyn Fn(TaskId) -> RuntimeResult<Option<SessionId>>,
) -> RuntimeResult<bool> {
    Ok(match rule.scope {
        PolicyScope::Principal { principal_id } => principal_id == by,
        PolicyScope::Global | PolicyScope::Workspace { .. } => true,
        PolicyScope::Session { session_id } => principal_of(session_id)? == Some(by),
        PolicyScope::Task { task_id } => match session_of_task(task_id)? {
            Some(session_id) => principal_of(session_id)? == Some(by),
            None => false,
        },
    })
}

/// Where `rule` came from: the answer that made it, its file, or another
/// act of the person's.
fn rule_origin(
    rule: &PolicyRule,
    answered: &dyn Fn(ApprovalRequestId) -> RuntimeResult<AuthorityOrigin>,
) -> RuntimeResult<AuthorityOrigin> {
    if let Some(approval_id) = rule.approved_by {
        return answered(approval_id);
    }
    if let Some(path) = &rule.provenance {
        return Ok(AuthorityOrigin::File { path: path.clone() });
    }
    Ok(if built_in(rule.id) {
        AuthorityOrigin::BuiltIn
    } else {
        AuthorityOrigin::Host
    })
}

/// Where `grant` came from, and the rule that minted it, when one did.
fn grant_origin(
    grant: &CapabilityGrant,
    stored: &dyn Fn(PolicyRuleId) -> RuntimeResult<Option<PolicyRule>>,
    answered: &dyn Fn(ApprovalRequestId) -> RuntimeResult<AuthorityOrigin>,
) -> RuntimeResult<(AuthorityOrigin, Option<PolicyRuleId>)> {
    Ok(match grant.issued_by {
        GrantIssuer::Approval { approval_id } => (answered(approval_id)?, None),
        GrantIssuer::Delegation { parent_grant_id } => {
            (AuthorityOrigin::Delegated { parent_grant_id }, None)
        }
        GrantIssuer::Policy { rule_id } if rule_id == HOST_CONFIGURATION_RULE => {
            (AuthorityOrigin::DefaultSet, Some(rule_id))
        }
        GrantIssuer::Policy { rule_id } if built_in(rule_id) => {
            (AuthorityOrigin::BuiltIn, Some(rule_id))
        }
        GrantIssuer::Policy { rule_id } => match stored(rule_id)? {
            Some(rule) => (rule_origin(&rule, answered)?, Some(rule_id)),
            None => (AuthorityOrigin::Host, Some(rule_id)),
        },
        // An issuer a later build adds is another act of the host's, never
        // taken for an answer or a file.
        _ => (AuthorityOrigin::Host, None),
    })
}

/// The answer `approval_id` was, as far as the host still holds it.
fn answer(
    approval: &dyn Fn(
        ApprovalRequestId,
    ) -> RuntimeResult<Option<oath_core::capability::ApprovalRequest>>,
    session_of_task: &dyn Fn(TaskId) -> RuntimeResult<Option<SessionId>>,
    approval_id: ApprovalRequestId,
) -> RuntimeResult<AuthorityOrigin> {
    let approval = approval(approval_id)?;
    let session_id = match &approval {
        Some(approval) => session_of_task(approval.task_id)?,
        None => None,
    };
    Ok(AuthorityOrigin::Answer {
        approval_id,
        resolution: approval.as_ref().and_then(|a| a.resolution),
        session_id,
        answered_at: approval.and_then(|a| a.resolved_at),
    })
}

/// The folder `scope` is in: a workspace's root's directory, followed from
/// a view through its parents.
fn folder_of(
    scope: &ResourceScope,
    workspace: &dyn Fn(WorkspaceId) -> RuntimeResult<Option<Workspace>>,
) -> RuntimeResult<Option<String>> {
    /// As deep as a view is ever made below its root
    /// (`oath_execution`'s own walk to a root).
    const DEEPEST_VIEW: usize = 16;
    let (ResourceScope::Workspace { workspace_id }
    | ResourceScope::WorkspacePath { workspace_id, .. }) = scope
    else {
        return Ok(None);
    };
    let mut current = *workspace_id;
    for _ in 0..=DEEPEST_VIEW {
        let Some(record) = workspace(current)? else {
            return Ok(None);
        };
        match (record.host_path, record.parent_workspace_id) {
            (Some(path), _) => return Ok(Some(path)),
            (None, Some(parent)) => current = parent,
            (None, None) => return Ok(None),
        }
    }
    Ok(None)
}

/// Whether `rule_id` is one of the rules built into the host, which no
/// store holds.
fn built_in(rule_id: PolicyRuleId) -> bool {
    [
        BUILT_IN_PUBLISH_RULE,
        BUILT_IN_INTEGRATION_RULE,
        BUILT_IN_REMOTE_DELEGATION_RULE,
        BUILT_IN_PROGRAM_DELEGATION_RULE,
        BUILT_IN_PROGRAM_SEARCH_RULE,
        BUILT_IN_WEB_SEARCH_RULE,
        BUILT_IN_CREDENTIAL_RULE,
        BUILT_IN_PROTECTED_PATH_RULE,
        BUILT_IN_SECRET_PATH_RULE,
        BUILT_IN_PROCESS_ELEVATION_RULE,
        BUILT_IN_REVEAL_RULE,
        BUILT_IN_SEND_SECRET_RULE,
        BUILT_IN_SIGNED_IN_RULE,
        BUILT_IN_TAINT_RULE,
        BUILT_IN_EVIDENCE_RULE,
    ]
    .contains(&rule_id)
}
