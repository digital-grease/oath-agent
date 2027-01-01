//! Recording an explicit denial as a task constraint.
//!
//! Shared by the broker, which records a policy `DENY`, and the approval desk,
//! which records a person's `DENIED`. Both record; neither activates. Bringing
//! a constraint into force is a `TaskState` change, and the runtime is the one
//! writer of that record during a turn (see `oath_runtime`'s turn loop).
//!
//! # One constraint per task, capability and resource
//!
//! A constraint no typed capability or resource, and inventing fields for the
//! sake of a lookup would be a schema change made by an implementation. The key
//! is read from where it already lives: each constraint's `source_event_id`
//! names the `capability.denied` or `approval.denied` that established it, and
//! those say, typed, what was denied.

use oath_core::authority::EvidenceAuthority;
use oath_core::capability::{Capability, ResourceScope};
use oath_core::event::DomainEvent;
use oath_core::ids::{EventId, TaskConstraintId, TaskId};
use oath_core::task::{TaskConstraint, TaskConstraintKind, TaskConstraintStatus};
use oath_core::time::Timestamp;
use oath_store::repository::{approval, constraint, task};
use oath_store::{Database, EventStore as _, SqliteEventStore, StoreResult};

/// The workspace `workspace_id` was made from: itself for a root or a
/// workspace that is not recorded, its parent's root for a view. Bounded, so a
/// corrupt loop of views cannot hang a decision.
pub(crate) fn root_workspace(
    db: &Database,
    workspace_id: oath_core::ids::WorkspaceId,
) -> StoreResult<oath_core::ids::WorkspaceId> {
    const DEEPEST_VIEW: usize = 16;
    let reader = db.reader()?;
    let mut current = workspace_id;
    for _ in 0..DEEPEST_VIEW {
        match oath_store::repository::workspace::get(&reader, current)?
            .and_then(|workspace| workspace.parent_workspace_id)
        {
            Some(parent) => current = parent,
            None => break,
        }
    }
    Ok(current)
}

/// `resource`, with a view named by the root it was made from: what policy
/// and a person's refusals are about, since a view's files are its root's
/// until a change set says otherwise.
pub(crate) fn root_scope(db: &Database, resource: &ResourceScope) -> StoreResult<ResourceScope> {
    Ok(match resource {
        ResourceScope::Workspace { workspace_id } => ResourceScope::Workspace {
            workspace_id: root_workspace(db, *workspace_id)?,
        },
        // A path in a view is the same path in the root it was made from,
        // so a rule scoped to the root speaks for it.
        ResourceScope::WorkspacePath { workspace_id, path } => ResourceScope::WorkspacePath {
            workspace_id: root_workspace(db, *workspace_id)?,
            path: path.clone(),
        },
        other => other.clone(),
    })
}

/// Whether an active constraint already covers `capability` over `resource`
/// in `task_id`, a view counting as the root it was made from.
pub(crate) fn already_constrained(
    db: &Database,
    events: &SqliteEventStore,
    task_id: TaskId,
    capability: &Capability,
    resource: &ResourceScope,
) -> StoreResult<bool> {
    let resource = &root_scope(db, resource)?;
    let reader = db.reader()?;
    for existing in constraint::list_for_task(&reader, task_id)? {
        if existing.status != TaskConstraintStatus::Active {
            continue;
        }
        let Some(source) = events.read_one(existing.source_event_id)? else {
            continue;
        };
        let covered = match &source.payload {
            DomainEvent::CapabilityDenied(denied) => {
                &denied.capability == capability
                    && &root_scope(db, &denied.resource_scope)? == resource
            }
            DomainEvent::ApprovalDenied(denied) => {
                match approval::get(&reader, denied.approval_id)? {
                    Some(a) => {
                        &a.capability == capability
                            && &root_scope(db, &a.resource_scope)? == resource
                    }
                    None => false,
                }
            }
            _ => false,
        };
        if covered {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Every task of `task_id`'s tree: its root, found by walking parents, and
/// every task delegated under that root. Denial suppression is keyed by the
/// tree, so an agent cannot reach a refused effect by delegating it, nor a
/// child's refused effect through its parent.
///
/// Bounded, so a corrupt parent chain that loops cannot hang a decision.
pub(crate) fn task_tree(db: &Database, task_id: TaskId) -> StoreResult<Vec<TaskId>> {
    const LONGEST: usize = 64;
    let reader = &db.reader()?;
    let mut root = task_id;
    for _ in 0..LONGEST {
        match task::get(reader, root)?.and_then(|t| t.parent_task_id) {
            Some(parent) => root = parent,
            None => break,
        }
    }
    let mut tree = vec![root];
    let mut next = 0;
    while next < tree.len() && tree.len() < LONGEST * LONGEST {
        for child in task::list_children(reader, tree[next])? {
            if !tree.contains(&child.id) {
                tree.push(child.id);
            }
        }
        next += 1;
    }
    Ok(tree)
}

/// The constraint an explicit denial establishes (fields).
pub(crate) fn constraint_for(
    id: TaskConstraintId,
    task_id: TaskId,
    source_event_id: EventId,
    authority: EvidenceAuthority,
    content: String,
    now: Timestamp,
) -> TaskConstraint {
    TaskConstraint {
        id,
        task_id,
        kind: TaskConstraintKind::Prohibition,
        content,
        source_event_id,
        authority,
        status: TaskConstraintStatus::Active,
        created_at: now,
        expires_at: None,
    }
}

/// A resource in the words a constraint uses, and what tells an agent why it was refused.
#[must_use]
pub fn describe_resource(resource: &ResourceScope) -> String {
    match resource {
        ResourceScope::Workspace { workspace_id } => format!("workspace {workspace_id}"),
        ResourceScope::Task { task_id } => format!("task {task_id}"),
        ResourceScope::WorkspacePath { workspace_id, path } => {
            format!("{path} in workspace {workspace_id}")
        }
        ResourceScope::Search { by } => format!("the web, by {by}"),
        ResourceScope::Nothing => "nothing".to_owned(),
        other => format!("{other:?}"),
    }
}

/// The sentence every denial constraint ends with, because a constraint is
/// about the effect and not the route.
pub(crate) const NOT_ANOTHER_WAY: &str =
    "Do not seek the same effect by another tool, command, or agent.";
