//! A session's root grants, stored and kept in line with the host's
//! configuration.
//!
//! The grants the host configured were minted in memory for each call and never
//! stored. A child derives its authority from its parent's grants, so the
//! parent's must be records: they are now stored, with the root agent as subject,
//! the `SESSION` lifetime and the session's workspace as scope, issued by the one
//! identity that marks host configuration ([`HOST_CONFIGURATION_RULE`]).
//!
//! The configuration can differ from one invocation to the next (a
//! command-line `--allow`), so a session's stored host grants are brought into
//! line with it as each turn starts: a configured grant not yet stored is
//! issued, and a stored one no longer configured is revoked. Grants an
//! approval issued are never touched. A session created gets its grants this way
//! on its first turn after.
//!
//! The read capabilities, with `memory.propose` and `memory.note`, are
//! delegable one level down so are every filesystem mutation and `process.exec`,
//! but only over a child's own view, which the derivation itself enforces
//! (`oath_execution::delegation::VIEW_ONLY`). Nothing else is.

use std::collections::BTreeSet;

use oath_core::capability::{
    Capability, CapabilityGrant, DelegationPolicy, GrantConstraints, GrantIssuer, GrantLifetime,
    GrantStatus, GrantSubject, HOST_CONFIGURATION_RULE, ResourceScope,
};
use oath_core::event::{
    CapabilityGrantIssued, CapabilityGrantRevoked, DomainEvent, NewEvent, StreamRef,
};
use oath_core::ids::{AgentId, PrincipalId, SessionId, WorkspaceId};
use oath_core::time::Timestamp;
use oath_store::repository::grant as grant_repo;
use oath_store::{Database, EventWriter, StateMutation};

use crate::error::RuntimeResult;

/// The capabilities a root grant lets its holder delegate one level down
/// (both confirmed). Closed here: a capability is delegable only by being
/// named.
pub const DELEGABLE: &[&str] = &[
    "filesystem.read",
    "artifact.read",
    "memory.read",
    "history.read",
    "memory.propose",
    "memory.note",
    // Messaging, so a child can ask its parent.
    "agents.message",
    // Delegable only over the child's own view.
    "filesystem.create",
    "filesystem.write",
    "filesystem.delete",
    "filesystem.rename",
    "process.exec",
];

/// Whether a root grant of `capability` may be delegated.
#[must_use]
pub fn delegable(capability: &Capability) -> bool {
    DELEGABLE.contains(&capability.to_string().as_str())
}

/// Who the root grants are for, and where.
#[derive(Debug, Clone, Copy)]
pub struct RootIdentity {
    /// The session.
    pub session_id: SessionId,
    /// Whose authority it exercises.
    pub principal_id: PrincipalId,
    /// The root agent, the grants' subject.
    pub agent_id: AgentId,
    /// The session's workspace, the grants' scope.
    pub workspace_id: WorkspaceId,
}

/// The grant the host's configuration gives the root for `capability`.
fn host_grant(
    writer: &EventWriter,
    identity: RootIdentity,
    capability: &Capability,
    now: Timestamp,
) -> CapabilityGrant {
    CapabilityGrant {
        id: writer.ids().next(),
        principal_id: identity.principal_id,
        subject: GrantSubject::Agent(identity.agent_id),
        capability: capability.clone(),
        resource_scope: ResourceScope::Workspace {
            workspace_id: identity.workspace_id,
        },
        constraints: GrantConstraints::default(),
        issued_by: GrantIssuer::Policy {
            rule_id: HOST_CONFIGURATION_RULE,
        },
        reason: "configured by the host for this session".to_owned(),
        parent_grant_id: None,
        lifetime: GrantLifetime::Session,
        delegation_policy: if delegable(capability) {
            DelegationPolicy::one_level()
        } else {
            DelegationPolicy::default()
        },
        created_at: now,
        expires_at: None,
        consumed_at: None,
        status: GrantStatus::Active,
    }
}

/// Whether `grant` is one the host's configuration issued to `identity`'s
/// root.
fn is_host_grant(grant: &CapabilityGrant, identity: RootIdentity) -> bool {
    matches!(grant.issued_by, GrantIssuer::Policy { rule_id } if rule_id == HOST_CONFIGURATION_RULE)
        && grant.subject == GrantSubject::Agent(identity.agent_id)
}

/// Bring the root's stored host grants into line with `configured`, and
/// return them.
///
/// A stored host grant matches a configured capability when it has that
/// capability, the session's workspace as scope, and the delegation policy
/// this build gives it; anything else is revoked and the right one issued.
/// All of it commits at once, or not at all.
///
/// # Errors
///
/// Returns the store's error.
pub fn reconcile(
    db: &Database,
    writer: &EventWriter,
    identity: RootIdentity,
    configured: &[Capability],
    now: Timestamp,
) -> RuntimeResult<Vec<CapabilityGrant>> {
    let reader = db.reader()?;
    let stored: Vec<CapabilityGrant> =
        grant_repo::list_active_for_subject(&reader, GrantSubject::Agent(identity.agent_id))?
            .into_iter()
            .filter(|grant| is_host_grant(grant, identity))
            .collect();
    let wanted: BTreeSet<String> = configured.iter().map(ToString::to_string).collect();
    let scope = ResourceScope::Workspace {
        workspace_id: identity.workspace_id,
    };

    let mut kept = Vec::new();
    let mut batch = Vec::new();
    let mut held: BTreeSet<String> = BTreeSet::new();
    for grant in stored {
        let name = grant.capability.to_string();
        let current = wanted.contains(&name)
            && grant.resource_scope == scope
            && grant.delegation_policy
                == if delegable(&grant.capability) {
                    DelegationPolicy::one_level()
                } else {
                    DelegationPolicy::default()
                }
            && !held.contains(&name);
        if current {
            held.insert(name);
            kept.push(grant);
        } else {
            batch.push((
                NewEvent::builder(
                    StreamRef::capability(grant.id),
                    now,
                    DomainEvent::CapabilityGrantRevoked(CapabilityGrantRevoked {
                        grant_id: grant.id,
                        reason: "no longer configured by the host".to_owned(),
                    }),
                )
                .principal(identity.principal_id)
                .session(identity.session_id)
                .agent(identity.agent_id)
                .build(),
                vec![StateMutation::RevokeCapabilityGrant { grant_id: grant.id }],
            ));
        }
    }
    for capability in configured {
        let name = capability.to_string();
        if held.contains(&name) {
            continue;
        }
        held.insert(name);
        let grant = host_grant(writer, identity, capability, now);
        batch.push((
            NewEvent::builder(
                StreamRef::capability(grant.id),
                now,
                DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&grant)),
            )
            .principal(identity.principal_id)
            .session(identity.session_id)
            .agent(identity.agent_id)
            .build(),
            vec![StateMutation::InsertCapabilityGrant(Box::new(
                grant.clone(),
            ))],
        ));
        kept.push(grant);
    }
    if !batch.is_empty() {
        writer.commit_all(batch)?;
    }
    Ok(kept)
}
