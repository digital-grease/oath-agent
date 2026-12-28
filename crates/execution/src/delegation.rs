//! Child-grant derivation.
//!
//! "A child agent cannot obtain authority its parent did not possess and was not
//! permitted to delegate.": possessing a capability does not by itself permit
//! delegating it. The calculation:
//!
//! ```text
//! requested child capability
//!     ∩ parent delegable authority
//!     ∩ child profile ceiling
//!     ∩ task policy
//! ```
//!
//! [`derive_child_grant`] computes the first three, and the fourth is applied at
//! use by the broker, as it is to every grant. It is a pure function, so the six
//! properties can be checked over generated trees without a store.
//! [`GrantDelegator`] commits the result.
//!
//! Every refusal names a [`DenialReason`]: `NOT_DELEGABLE` when the parent may
//! not pass this on, `ABOVE_PROFILE_CEILING` when the child's profile may not
//! hold it, and `NO_MATCHING_GRANT` when the parent does not hold it at all.
//!
//! A grant may be scoped to the child's own view rather than its parent's
//! workspace: a view made from a workspace lies within it, so a grant over the
//! view is an attenuation of one over the workspace (narrower-scope term). The
//! view is named by its record, which is checked here rather than trusted: it
//! must be a view of the parent's workspace, owned by the child. The
//! capabilities that write or run something are delegable only that way
//! ([`VIEW_ONLY`]).

use std::sync::Arc;

use oath_core::agent::CapabilityCeiling;
use oath_core::capability::{
    Capability, CapabilityGrant, DelegationPolicy, DenialReason, GrantConstraints, GrantIssuer,
    GrantLifetime, GrantStatus, GrantSubject, ResourceScope,
};
use oath_core::event::{CapabilityGrantIssued, DomainEvent, NewEvent, StreamRef};
use oath_core::ids::{AgentId, GrantId, ProgramTaskId};
use oath_core::time::{Clock, Timestamp};
use oath_core::workspace::Workspace;
use oath_store::repository::grant as grant_repo;
use oath_store::{Database, EventWriter, StateMutation, StoreError};

use crate::grant::scope_covers;

/// The capabilities a child may be delegated only over its own view, never
/// its parent's workspace: what writes files or runs a process reaches only the
/// view the child works in, so nothing a child does with them lands where its
/// parent works until a change set is published.
pub const VIEW_ONLY: &[&str] = &[
    "filesystem.create",
    "filesystem.write",
    "filesystem.delete",
    "filesystem.rename",
    "process.exec",
    "process.spawn_background",
    "process.signal",
];

/// Whether `capability` is delegable only over a child's own view.
#[must_use]
pub fn view_only(capability: &Capability) -> bool {
    VIEW_ONLY.contains(&capability.to_string().as_str())
}

/// The capabilities a child may be delegated only over the items its
/// delegation hands it, never its parent's whole workspace: a declarative
/// skill, an MCP tool or an executable skill's export, each its own
/// [`ResourceScope::Integration`]. The parent's grant is over the session's
/// workspace, which every integration taking part in the session lies within,
/// so a grant over one of its items is an attenuation of it (narrower-scope
/// term); whether the integration takes part is the runtime's to check, against
/// what the session found. A tool or an export is named by its item; a skill is
/// the whole of its own scope. `integration.catalog.read` is not among them,
/// and is never delegated.
pub const ITEM_ONLY: &[&str] = &[
    "integration.skill.read",
    "integration.skill.invoke",
    "integration.mcp.read",
    "integration.mcp.write",
];

/// Whether `capability` is delegable only over a handed item
/// ([`ITEM_ONLY`]).
#[must_use]
pub fn item_only(capability: &Capability) -> bool {
    ITEM_ONLY.contains(&capability.to_string().as_str())
}

/// Whether `requested` is a scope a child's grant of the item-only
/// `capability` may have, narrowed from a parent's `granted`: an
/// integration's scope, naming its item where the capability calls one
/// (a tool's or an export's), and within the parent's, which is the session's
/// workspace or that integration itself.
fn narrows_to_item(
    capability: &Capability,
    granted: &ResourceScope,
    requested: &ResourceScope,
) -> bool {
    let ResourceScope::Integration { item, .. } = requested else {
        return false;
    };
    let names_an_item = capability.to_string() != "integration.skill.read";
    if names_an_item != item.is_some() {
        return false;
    }
    matches!(granted, ResourceScope::Workspace { .. }) || scope_covers(granted, requested)
}

/// Who a delegation passes authority to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delegate {
    /// A child agent of this host's.
    Child(AgentId),
    /// A task given to an agent program, which holds what it is given itself:
    /// the program is no agent of this host's, and what its task holds is
    /// neither the delegating agent's nor any other task's.
    Program {
        /// The task.
        program_task_id: ProgramTaskId,
        /// The agent that delegated it, which its view belongs to.
        delegated_by: AgentId,
    },
}

impl Delegate {
    /// What the grant it is given names as its holder.
    #[must_use]
    pub const fn subject(self) -> GrantSubject {
        match self {
            Self::Child(agent_id) => GrantSubject::Agent(agent_id),
            Self::Program {
                program_task_id, ..
            } => GrantSubject::ProgramTask(program_task_id),
        }
    }

    /// The agent a view made for it is owned by.
    const fn owner(self) -> AgentId {
        match self {
            Self::Child(agent_id) => agent_id,
            Self::Program { delegated_by, .. } => delegated_by,
        }
    }
}

/// What a child, or a program's task, is asked to receive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildGrantRequest {
    /// Who will hold the grant.
    pub delegate: Delegate,
    /// The capability, which must be the parent's own.
    pub capability: Capability,
    /// What it applies to, which the parent must cover, or the child's own
    /// view when `view` names it.
    pub resource_scope: ResourceScope,
    /// The child's view, when the grant is to be scoped to it: a view made
    /// from the parent grant's workspace and owned by the child.
    pub view: Option<Workspace>,
    /// How long it should last, subject table.
    pub lifetime: GrantLifetime,
    /// Further narrowing. Intersected with the parent's, never replacing them.
    pub constraints: GrantConstraints,
    /// When it should lapse, if earlier than the parent does.
    pub expires_at: Option<Timestamp>,
    /// Whether the child may pass it on in turn, and how far.
    pub delegation: DelegationPolicy,
    /// Why, for the audit record.
    pub reason: String,
}

/// Whether a parent grant of `parent` lifetime may delegate a `child` one.
///
/// Table: only pairs where the child plainly cannot outlive the parent.
#[must_use]
pub const fn may_delegate_lifetime(parent: GrantLifetime, child: GrantLifetime) -> bool {
    use GrantLifetime as L;
    matches!(
        (parent, child),
        (L::Session, L::Session | L::Task | L::OneUse)
            | (L::Task, L::Task | L::OneUse)
            | (L::PersistentPolicyDerived, L::Session | L::Task | L::OneUse)
            | (L::TimeLease, L::TimeLease | L::OneUse)
    )
}

/// Derive a child grant from `parent`, or say why not.
///
/// # Errors
///
/// A [`DenialReason`] naming the term of the intersection that refused.
pub fn derive_child_grant(
    parent: &CapabilityGrant,
    request: &ChildGrantRequest,
    ceiling: &CapabilityCeiling,
    grant_id: GrantId,
    now: Timestamp,
) -> Result<CapabilityGrant, DenialReason> {
    // The parent holds it, now.
    let lapsed = parent.expires_at.is_some_and(|at| at <= now);
    if parent.status != GrantStatus::Active || lapsed {
        return Err(DenialReason::NoMatchingGrant);
    }
    if request.capability != parent.capability {
        return Err(DenialReason::NoMatchingGrant);
    }
    match &request.view {
        // Scoped to the child's view: the view is a view of the parent's
        // workspace, owned by the child, and is exactly what was asked for.
        Some(_) if item_only(&request.capability) => return Err(DenialReason::NotDelegable),
        Some(view) => {
            let asked_for_view = request.resource_scope
                == ResourceScope::Workspace {
                    workspace_id: view.id,
                };
            let of_parent = view.parent_workspace_id.is_some_and(|workspace_id| {
                scope_covers(
                    &parent.resource_scope,
                    &ResourceScope::Workspace { workspace_id },
                )
            });
            let childs = view.host_path.is_none()
                && view.owner_agent_id == Some(request.delegate.owner())
                && !view.status.is_terminal();
            if !(asked_for_view && of_parent && childs) {
                return Err(DenialReason::NoMatchingGrant);
            }
        }
        // An integration's item: narrowed from the parent's grant to exactly
        // the item handed, and never delegated whole.
        None if item_only(&request.capability) => {
            if !narrows_to_item(
                &request.capability,
                &parent.resource_scope,
                &request.resource_scope,
            ) {
                return Err(DenialReason::NotDelegable);
            }
        }
        None => {
            if !scope_covers(&parent.resource_scope, &request.resource_scope) {
                return Err(DenialReason::NoMatchingGrant);
            }
            // What writes or runs is never delegated over the parent's own
            // workspace.
            if view_only(&request.capability) {
                return Err(DenialReason::NotDelegable);
            }
        }
    }
    // The parent may pass it on.
    if !parent.delegation_policy.allowed || parent.delegation_policy.max_depth == 0 {
        return Err(DenialReason::NotDelegable);
    }
    if !may_delegate_lifetime(parent.lifetime, request.lifetime) {
        return Err(DenialReason::NotDelegable);
    }
    // The child's profile may hold it.
    if !ceiling.allowed.contains(&request.capability) {
        return Err(DenialReason::AboveProfileCeiling);
    }

    // A child never expires later than its parent.
    let expires_at = match (parent.expires_at, request.expires_at) {
        (Some(p), Some(c)) => Some(p.min(c)),
        (Some(p), None) => Some(p),
        (None, requested) => requested,
    };
    if request.lifetime == GrantLifetime::TimeLease && expires_at.is_none() {
        return Err(DenialReason::unenforceable("expires_at"));
    }

    // One level spent. The child may delegate on only if it asked to, the
    // parent has depth to spare, and its profile's ceiling allows it.
    let remaining = parent.delegation_policy.max_depth - 1;
    let depth = remaining
        .min(request.delegation.max_depth)
        .min(if ceiling.delegation.allowed {
            ceiling.delegation.max_depth
        } else {
            0
        });
    let allowed = request.delegation.allowed && depth > 0;

    Ok(CapabilityGrant {
        id: grant_id,
        principal_id: parent.principal_id,
        subject: request.delegate.subject(),
        capability: request.capability.clone(),
        resource_scope: request.resource_scope.clone(),
        constraints: parent.constraints.intersect(request.constraints),
        issued_by: GrantIssuer::Delegation {
            parent_grant_id: parent.id,
        },
        reason: request.reason.clone(),
        parent_grant_id: Some(parent.id),
        lifetime: request.lifetime,
        delegation_policy: DelegationPolicy {
            allowed,
            max_depth: if allowed { depth } else { 0 },
        },
        created_at: now,
        expires_at,
        consumed_at: None,
        held_for_operation_id: None,
        status: GrantStatus::Active,
    })
}

/// Why a delegation could not be committed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DelegationError {
    /// No such parent grant is stored.
    #[error("parent grant {0} does not exist")]
    ParentNotFound(GrantId),
    /// The receiving agent is not a child of the grant's holder: no agent
    /// may claim unrelated lineage, so a grant passes only to its holder's own
    /// children.
    #[error("{delegate:?} was not delegated to by the holder of grant {parent}")]
    NotTheHoldersChild {
        /// The grant.
        parent: GrantId,
        /// Who was to receive it.
        delegate: Delegate,
    },
    /// The intersection refused.
    #[error("delegation refused: {0:?}")]
    Refused(DenialReason),
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Derives child grants from stored parents and records them.
///
/// Only a stored grant can be a parent: the child names it in
/// `parent_grant_id`, which the store holds to a real row, and the broker walks
/// that chain at every use.
#[derive(Debug)]
pub struct GrantDelegator {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    clock: Arc<dyn Clock>,
}

impl GrantDelegator {
    /// A delegator over `db`, writing through `writer`.
    #[must_use]
    pub fn new(db: Arc<Database>, writer: Arc<EventWriter>, clock: Arc<dyn Clock>) -> Self {
        Self { db, writer, clock }
    }

    /// Derive and record a child grant from `parent_id`.
    ///
    /// # Errors
    ///
    /// [`DelegationError::ParentNotFound`], [`DelegationError::Refused`] with
    /// the term that refused, or [`DelegationError::Store`].
    pub fn delegate(
        &self,
        parent_id: GrantId,
        request: &ChildGrantRequest,
        ceiling: &CapabilityCeiling,
    ) -> Result<CapabilityGrant, DelegationError> {
        let reader = self.db.reader()?;
        let parent = grant_repo::get(&reader, parent_id)?
            .ok_or(DelegationError::ParentNotFound(parent_id))?;
        let delegated_by = match request.delegate {
            Delegate::Child(agent_id) => {
                oath_store::repository::agent::get_agent(&reader, agent_id)?
                    .and_then(|agent| agent.lineage.parent_agent_id)
            }
            // A program's task is given what the agent recorded as delegating
            // it holds, over the view recorded as its own.
            Delegate::Program {
                program_task_id,
                delegated_by,
            } => oath_store::repository::program_task::get(&reader, program_task_id)?
                .filter(|task| {
                    task.requested_by_agent_id == delegated_by
                        && request
                            .view
                            .as_ref()
                            .is_none_or(|view| task.workspace_id == Some(view.id))
                })
                .map(|task| task.requested_by_agent_id),
        };
        let holder = match parent.subject {
            GrantSubject::Agent(agent) => Some(agent),
            _ => None,
        };
        if holder.is_none() || delegated_by != holder {
            return Err(DelegationError::NotTheHoldersChild {
                parent: parent_id,
                delegate: request.delegate,
            });
        }
        // A view named for the grant is the one stored, not a description of
        // one.
        if let Some(view) = &request.view
            && oath_store::repository::workspace::get(&reader, view.id)?.as_ref() != Some(view)
        {
            return Err(DelegationError::Refused(DenialReason::NoMatchingGrant));
        }
        let child = derive_child_grant(
            &parent,
            request,
            ceiling,
            self.writer.ids().next(),
            self.clock.now(),
        )
        .map_err(DelegationError::Refused)?;
        self.writer.commit(
            NewEvent::builder(
                StreamRef::capability(child.id),
                child.created_at,
                DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&child)),
            )
            .principal(child.principal_id)
            .agent(request.delegate.owner())
            .build(),
            vec![StateMutation::InsertCapabilityGrant(Box::new(
                child.clone(),
            ))],
        )?;
        Ok(child)
    }
}
