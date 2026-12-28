//! The grant sweep.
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
    operation as operation_repo, process as process_repo, program_task as program_task_repo,
    session as session_repo, task as task_repo,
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
    judge_these(db, now, grant_repo::list_active(&db.reader()?)?)
}

/// [`judge`], over `grants`, oldest first.
fn judge_these(
    db: &Database,
    now: Timestamp,
    grants: Vec<CapabilityGrant>,
) -> RuntimeResult<Vec<Judged>> {
    let mut judged = Vec::new();
    // What the sweep would mark, so a child is judged by its parent's
    // status after the sweep rather than before.
    let mut marked: BTreeMap<GrantId, GrantStatus> = BTreeMap::new();
    for grant in grants {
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
    for judged in judge(db, clock.now())? {
        // Asked only now, before the first change it causes.
        let caused_by = cause.id()?;
        mark(writer, clock.now(), &judged, caused_by, None, &mut swept)?;
    }
    Ok(swept)
}

/// Sweep the active grants that serve `session`, each change caused by
/// `caused_by` and attributed to the session: what a clean ending runs, a
/// session's close, a turn's end, a child's, so that it leaves no grant it
/// bounded for the next start to find. The judgment is [`judge`]'s, narrowed to
/// the session's grants.
///
/// # Errors
///
/// Returns the store's error.
pub fn sweep_session(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    session: SessionId,
    caused_by: Option<oath_core::ids::EventId>,
) -> RuntimeResult<Swept> {
    let mut swept = Swept::default();
    let mut serving = Vec::new();
    for grant in grant_repo::list_active(&db.reader()?)? {
        if session_of(db, &grant)? == Some(session) {
            serving.push(grant);
        }
    }
    for judged in judge_these(db, clock.now(), serving)? {
        mark(
            writer,
            clock.now(),
            &judged,
            caused_by,
            Some(session),
            &mut swept,
        )?;
    }
    Ok(swept)
}

/// The commits that end every grant still active that serves `session`,
/// each `INVALID` with its own event caused by `caused_by`, built and not
/// committed: what a restore's completion commits in its own commit, once its
/// archive has swept the grants whose bound ended
/// ("its grants end with the archive"). A grant bound to the session's task, an
/// approval the person gave for it among them, outlives the session's archive
/// under the sweep alone, and a redo that brought the session back, or a
/// person's unarchive of it, would then act on an approval given before the
/// undone turns. Ended, its agent asks again. In the completion's commit, so a
/// completion that fails, which a rollback may follow, ends none.
///
/// A grant something else ends between this read and the commit refuses the
/// commit ([`StoreError::InvalidTransition`] for `capability grant`), and
/// the caller reads them again.
///
/// # Errors
///
/// Returns the store's error.
pub(crate) fn session_grant_ends(
    db: &Database,
    clock: &dyn Clock,
    session: SessionId,
    caused_by: Option<oath_core::ids::EventId>,
) -> RuntimeResult<Vec<(NewEvent, Vec<StateMutation>)>> {
    let mut ends = Vec::new();
    for grant in grant_repo::list_active(&db.reader()?)? {
        if session_of(db, &grant)? != Some(session) {
            continue;
        }
        let (event, mutation) = change_of(
            clock.now(),
            &Judged {
                grant,
                verdict: GrantSweep::Invalidate("its session was archived by a restore"),
            },
            caused_by,
            Some(session),
        );
        ends.push((event, vec![mutation]));
    }
    Ok(ends)
}

/// One judgment's event and change, uncommitted.
fn change_of(
    now: Timestamp,
    Judged { grant, verdict }: &Judged,
    caused_by: Option<oath_core::ids::EventId>,
    session: Option<SessionId>,
) -> (NewEvent, StateMutation) {
    let (payload, mutation) = match verdict {
        GrantSweep::Expire => (
            DomainEvent::CapabilityGrantExpired(CapabilityGrantExpired { grant_id: grant.id }),
            StateMutation::ExpireCapabilityGrant { grant_id: grant.id },
        ),
        GrantSweep::Invalidate(reason) => (
            DomainEvent::CapabilityGrantInvalidated(CapabilityGrantInvalidated {
                grant_id: grant.id,
                reason: (*reason).to_owned(),
            }),
            StateMutation::InvalidateCapabilityGrant { grant_id: grant.id },
        ),
    };
    let mut event = NewEvent::builder(StreamRef::capability(grant.id), now, payload);
    if let Some(cause) = caused_by {
        event = event.caused_by(cause);
    }
    if let Some(session) = session {
        event = event.principal(grant.principal_id).session(session);
    }
    (event.build(), mutation)
}

/// Commit one judgment's change. A grant something else ended meanwhile, a
/// revocation racing a daemon's sweep, is left to what ended it.
fn mark(
    writer: &EventWriter,
    now: Timestamp,
    judged: &Judged,
    caused_by: Option<oath_core::ids::EventId>,
    session: Option<SessionId>,
    swept: &mut Swept,
) -> RuntimeResult<()> {
    let (event, mutation) = change_of(now, judged, caused_by, session);
    match writer.commit(event, vec![mutation]) {
        Ok(_) => {}
        Err(StoreError::InvalidTransition { .. }) => return Ok(()),
        Err(error) => return Err(error.into()),
    }
    match judged.verdict {
        GrantSweep::Expire => swept.expired += 1,
        GrantSweep::Invalidate(_) => swept.invalidated += 1,
    }
    Ok(())
}

/// The record `grant`'s lifetime binds it to, and whether it has ended. A
/// lifetime that ends only by its time binds nothing.
fn bound(db: &Database, grant: &CapabilityGrant) -> RuntimeResult<GrantBound> {
    // A one-use grant held for an operation is bound to it: ended once the
    // operation has any outcome, since every ending spends or ends what it
    // held, or if no such operation was ever recorded, since no request is
    // made for one that never was.
    if grant.lifetime == GrantLifetime::OneUse
        && let Some(held) = grant.held_for_operation_id
    {
        return Ok(match operation_repo::get(&db.reader()?, held)? {
            Some(operation)
                if operation.status.is_settled()
                    || operation.status == OperationStatus::Unknown =>
            {
                GrantBound::Ended
            }
            Some(_) => GrantBound::Live,
            None => GrantBound::Ended,
        });
    }
    // A process's own grant is bound to the operation it was minted for,
    // which `held_for_operation_id` names, and to its process: from that
    // operation's authorization to its process's end. Ended once the operation
    // has any outcome, or was never recorded, and the process has ended, or was
    // never registered: a policy rule's grant for a process the sandbox then
    // refused, or a host's death cut short, is found and ended here.
    if grant.lifetime == GrantLifetime::Operation
        && let GrantSubject::Process(process) = grant.subject
    {
        let Some(operation) = grant.held_for_operation_id else {
            return Ok(GrantBound::Unbound);
        };
        let reader = db.reader()?;
        let operation_over = operation_repo::get(&reader, operation)?.is_none_or(|operation| {
            operation.status.is_settled() || operation.status == OperationStatus::Unknown
        });
        let process_over =
            process_repo::get(&reader, process)?.is_none_or(|process| process.status.is_terminal());
        return Ok(if operation_over && process_over {
            GrantBound::Ended
        } else {
            GrantBound::Live
        });
    }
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
        // A plugin's run's grant serves that run alone, and is issued in the
        // commit that records it: a run that stopped, or none recorded, reads
        // nothing more under it. Its stop revokes it; this ends one a stop
        // could not.
        GrantLifetime::PersistentPolicyDerived
            if let GrantSubject::PluginInstance(instance) = grant.subject =>
        {
            match oath_store::repository::plugin::get(&db.reader()?, instance)? {
                Some(run) if !run.status.is_terminal() => GrantBound::Live,
                _ => GrantBound::Ended,
            }
        }
        // A turn's names no turn, and a lease and any other rule's grant end
        // only by their time.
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
        (GrantIssuer::Delegation { .. }, GrantSubject::ProgramTask(holder))
            if grant.lifetime == GrantLifetime::Task =>
        {
            program_task_repo::get(&reader, holder)?.map(|task| task.task_id)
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
pub(crate) fn session_of(
    db: &Database,
    grant: &CapabilityGrant,
) -> RuntimeResult<Option<SessionId>> {
    let reader = db.reader()?;
    let task_session = |task: TaskId| -> RuntimeResult<Option<SessionId>> {
        Ok(task_repo::get(&reader, task)?.map(|task| task.session_id))
    };
    Ok(match grant.subject {
        GrantSubject::Agent(holder) => {
            agent_repo::get_agent(&reader, holder)?.map(|agent| agent.session_id)
        }
        GrantSubject::IntegrationSession { session_id, .. } => Some(session_id),
        GrantSubject::ProgramTask(holder) => {
            program_task_repo::get(&reader, holder)?.map(|task| task.session_id)
        }
        // A plugin's process serves no session. A process's own grant names
        // its operation, which a process never registered is found.
        GrantSubject::Process(process) => {
            let task = match process_repo::get(&reader, process)? {
                Some(process) => process.task_id,
                None => match grant.held_for_operation_id {
                    Some(operation) => {
                        operation_repo::get(&reader, operation)?.and_then(|op| op.task_id)
                    }
                    None => None,
                },
            };
            match task {
                Some(task) => task_session(task)?,
                None => None,
            }
        }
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
