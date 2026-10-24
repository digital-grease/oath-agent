//! The grant sweep (item 4).
//!
//! A host sweeps the stored grants at start, as step 11 of its recovery,
//! and a daemon again every few minutes while it serves. Each `ACTIVE` grant
//! is judged by [`oath_core::capability::sweep_grant`]: one past its time is
//! marked `EXPIRED`, one whose bound has ended or whose parent is no longer
//! active `INVALID`, each with an event of its own on the grant's stream, with
//! no principal, since the host does it on no one's behalf.
//!
//! The check at use stays the enforcement: it already refuses every grant
//! the sweep marks. The sweep makes the ledger and the grant table say what
//! is true, so a reader of either, `doctor` among them, need not repeat the
//! check to know.

use std::collections::BTreeMap;

use oath_core::capability::{
    CapabilityGrant, GrantBound, GrantIssuer, GrantLifetime, GrantStatus, GrantSubject, GrantSweep,
    sweep_grant,
};
use oath_core::event::{
    CapabilityGrantExpired, CapabilityGrantInvalidated, DomainEvent, NewEvent, StreamRef,
};
use oath_core::ids::{GrantId, OperationId, SessionId, TaskId};
use oath_core::operation::OperationStatus;
use oath_core::session::SessionStatus;
use oath_core::time::{Clock, Timestamp};
use oath_store::repository::{
    agent as agent_repo, approval as approval_repo, grant as grant_repo,
    operation as operation_repo, process as process_repo, session as session_repo,
    task as task_repo,
};
use oath_store::{Database, DeferredCause, EventWriter, StateMutation, StoreError};

use crate::error::RuntimeResult;

/// What a sweep marked.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Swept {
    /// Grants marked `EXPIRED`.
    pub expired: u32,
    /// Grants marked `INVALID`.
    pub invalidated: u32,
}

/// A grant the sweep would change, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    /// The grant, `ACTIVE`.
    pub grant: CapabilityGrant,
    /// Whether it expires or is invalidated, and why.
    pub verdict: GrantSweep,
}

/// Judge every active grant as the sweep does, at `now`, writing nothing:
/// what the sweep would mark, which `doctor` reports.
///
/// Oldest first, so a parent is judged before what was derived from it, and
/// a grant whose parent the sweep would mark is judged by the status it
/// would be given.
///
/// # Errors
///
/// Returns the store's error.
pub fn judge(db: &Database, now: Timestamp) -> RuntimeResult<Vec<Judged>> {
    let mut judged = Vec::new();
    // What the sweep would mark, so a child is judged by its parent's
    // status after the sweep rather than before.
    let mut marked: BTreeMap<GrantId, GrantStatus> = BTreeMap::new();
    for grant in grant_repo::list_active(&db.reader()?)? {
        let parent = match grant.parent_grant_id {
            Some(parent) => match marked.get(&parent) {
                Some(status) => Some(*status),
                None => grant_repo::get(&db.reader()?, parent)?.map(|p| p.status),
            },
            None => None,
        };
        let Some(verdict) = sweep_grant(&grant, now, parent, bound(db, &grant)?) else {
            continue;
        };
        marked.insert(
            grant.id,
            match verdict {
                GrantSweep::Expire => GrantStatus::Expired,
                GrantSweep::Invalidate(_) => GrantStatus::Invalid,
            },
        );
        judged.push(Judged { grant, verdict });
    }
    Ok(judged)
}

/// Sweep every active grant once, each change caused by `cause`: a host's
/// recovery at start, or none for a daemon's periodic sweep.
///
/// Each is marked as [`judge`] finds it. A grant something else ended
/// meanwhile, a revocation racing a daemon's sweep, is left to what ended
/// it; one derived from it is still marked, since its parent no longer
/// stands either way.
///
/// # Errors
///
/// Returns the store's error.
pub fn sweep(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    cause: &DeferredCause,
) -> RuntimeResult<Swept> {
    let mut swept = Swept::default();
    for Judged { grant, verdict } in judge(db, clock.now())? {
        let (payload, mutation) = match verdict {
            GrantSweep::Expire => (
                DomainEvent::CapabilityGrantExpired(CapabilityGrantExpired { grant_id: grant.id }),
                StateMutation::ExpireCapabilityGrant { grant_id: grant.id },
            ),
            GrantSweep::Invalidate(reason) => (
                DomainEvent::CapabilityGrantInvalidated(CapabilityGrantInvalidated {
                    grant_id: grant.id,
                    reason: reason.to_owned(),
                }),
                StateMutation::InvalidateCapabilityGrant { grant_id: grant.id },
            ),
        };
        let mut event = NewEvent::builder(StreamRef::capability(grant.id), clock.now(), payload);
        if let Some(cause) = cause.id()? {
            event = event.caused_by(cause);
        }
        match writer.commit(event.build(), vec![mutation]) {
            Ok(_) => {}
            Err(StoreError::InvalidTransition { .. }) => continue,
            Err(error) => return Err(error.into()),
        }
        match verdict {
            GrantSweep::Expire => swept.expired += 1,
            GrantSweep::Invalidate(_) => swept.invalidated += 1,
        }
    }
    Ok(swept)
}

/// The record `grant`'s lifetime binds it to, and whether it has ended. A
/// lifetime that ends only by its time binds nothing.
fn bound(db: &Database, grant: &CapabilityGrant) -> RuntimeResult<GrantBound> {
    Ok(match grant.lifetime {
        GrantLifetime::Task | GrantLifetime::OneUse => match task_of(db, grant)? {
            Some(task) => task_bound(db, task)?,
            None => GrantBound::Unbound,
        },
        GrantLifetime::Session => match session_of(db, grant)? {
            Some(session) => match session_repo::get(&db.reader()?, session)? {
                Some(session)
                    if matches!(
                        session.status,
                        SessionStatus::Completed
                            | SessionStatus::Failed
                            | SessionStatus::Cancelled
                            | SessionStatus::Archived
                    ) =>
                {
                    GrantBound::Ended
                }
                Some(_) => GrantBound::Live,
                None => GrantBound::Unbound,
            },
            None => GrantBound::Unbound,
        },
        GrantLifetime::Operation => match operation_of(db, grant)? {
            // An operation with any outcome, `UNKNOWN` included, runs no more
            // under its grant: nothing repeats it.
            Some(operation) => match operation_repo::get(&db.reader()?, operation)? {
                Some(operation) if operation.status.is_settled() => GrantBound::Ended,
                Some(operation) if operation.status == OperationStatus::Unknown => {
                    GrantBound::Ended
                }
                Some(_) => GrantBound::Live,
                None => GrantBound::Unbound,
            },
            None => GrantBound::Unbound,
        },
        // A turn's names no turn, and a lease and a rule's grant end only by
        // their time.
        _ => GrantBound::Unbound,
    })
}

/// The task a task's grant, or an approval's one-use grant, was issued for,
/// found as the check at use finds it: the approval that minted it, or the
/// task its delegated holder was admitted for.
fn task_of(db: &Database, grant: &CapabilityGrant) -> RuntimeResult<Option<TaskId>> {
    let reader = db.reader()?;
    Ok(match (grant.issued_by, grant.subject) {
        (GrantIssuer::Approval { approval_id }, _) => {
            approval_repo::get(&reader, approval_id)?.map(|approval| approval.task_id)
        }
        (GrantIssuer::Delegation { .. }, GrantSubject::Agent(holder))
            if grant.lifetime == GrantLifetime::Task =>
        {
            agent_repo::get_agent(&reader, holder)?.map(|agent| agent.task_id)
        }
        _ => None,
    })
}

fn task_bound(db: &Database, task: TaskId) -> RuntimeResult<GrantBound> {
    Ok(match task_repo::get_state(&db.reader()?, task)? {
        Some(state) if state.status.is_terminal() => GrantBound::Ended,
        Some(_) => GrantBound::Live,
        None => GrantBound::Unbound,
    })
}

/// The session a session's grant serves: its holder's, or the one named by
/// an integration's subject, or the task's an approval answered.
fn session_of(db: &Database, grant: &CapabilityGrant) -> RuntimeResult<Option<SessionId>> {
    let reader = db.reader()?;
    let task_session = |task: TaskId| -> RuntimeResult<Option<SessionId>> {
        Ok(task_repo::get(&reader, task)?.map(|task| task.session_id))
    };
    Ok(match grant.subject {
        GrantSubject::Agent(holder) => {
            agent_repo::get_agent(&reader, holder)?.map(|agent| agent.session_id)
        }
        GrantSubject::IntegrationSession { session_id, .. } => Some(session_id),
        GrantSubject::Process(process) => match process_repo::get(&reader, process)? {
            Some(process) => task_session(process.task_id)?,
            None => None,
        },
        GrantSubject::SkillInvocation(operation) => {
            match operation_repo::get(&reader, operation)?.and_then(|op| op.task_id) {
                Some(task) => task_session(task)?,
                None => None,
            }
        }
        _ => None,
    })
}

/// The operation an operation's grant serves: a skill invocation's, or the
/// call an approval answered.
fn operation_of(db: &Database, grant: &CapabilityGrant) -> RuntimeResult<Option<OperationId>> {
    Ok(match (grant.subject, grant.issued_by) {
        (GrantSubject::SkillInvocation(operation), _) => Some(operation),
        (_, GrantIssuer::Approval { approval_id }) => {
            approval_repo::get(&db.reader()?, approval_id)?.and_then(|a| a.operation_id)
        }
        _ => None,
    })
}
