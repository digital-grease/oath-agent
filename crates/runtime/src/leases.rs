//! Route leases: what holds an agent's route for its task, and the curator's
//! for a pass.
//!
//! The router judges the lease a request holds
//! ([`oath_inference::routing::LeaseVerdict`]); this records what it judged.
//! A lease kept records nothing, and the decision names it; one ended
//! records its end and why, and the decision's route begins another, each
//! committed with the decision that made it. A lease also ends when what
//! held it does: its task, the curator's pass, its session, or the host that
//! held it, which the next host to start records.

use oath_core::event::{
    DomainEvent, NewEvent, NewEventBuilder, RouteLeaseEnded, RouteLeaseStarted, StreamRef,
};
use oath_core::ids::{AgentId, EventId, PrincipalId, RouteLeaseId, SessionId, TaskId};
use oath_core::inference::{LeaseEndReason, RouteDecision, RouteLease, WorkloadClass};
use oath_core::time::{Clock, Timestamp};
use oath_inference::routing::LeaseVerdict;
use oath_store::repository::catalog;
use oath_store::{Database, DeferredCause, EventWriter, StateMutation};

use crate::error::RuntimeResult;

/// Who holds a lease, and for which workload: an agent for its task, or
/// the curator, with neither, for a pass.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Holder {
    /// Whose work it is, to whom its events are attributed.
    pub principal_id: Option<PrincipalId>,
    /// The session it serves.
    pub session_id: SessionId,
    /// The agent holding it; none for the curator.
    pub agent_id: Option<AgentId>,
    /// The task it holds for; none for the curator.
    pub task_id: Option<TaskId>,
    /// The workload it routes.
    pub workload: WorkloadClass,
}

/// One event and the state it changes, as a batch commits them.
pub(crate) type Recorded = (NewEvent, Vec<StateMutation>);

/// The lease `holder` holds open, if it holds one.
///
/// # Errors
///
/// Returns the store's error.
pub(crate) fn held(db: &Database, holder: &Holder) -> RuntimeResult<Option<RouteLease>> {
    Ok(catalog::open_lease_for(
        &db.reader()?,
        holder.session_id,
        holder.agent_id,
        holder.task_id,
        holder.workload,
    )?)
}

/// What records `verdict` on `held`, to be committed before the decision
/// `route`, which it makes name the lease its route is held under: nothing
/// for a lease kept; for one ended, its end; and for any route not kept, the
/// lease it begins. The chain begins at `caused_by`; the second value is the
/// last event's id, which the decision's own event follows.
pub(crate) fn follow(
    writer: &EventWriter,
    now: Timestamp,
    holder: &Holder,
    held: Option<&RouteLease>,
    verdict: LeaseVerdict,
    route: &mut RouteDecision,
    caused_by: Option<EventId>,
) -> (Vec<Recorded>, Option<EventId>) {
    let mut batch = Vec::new();
    let mut last = caused_by;
    match (verdict, held) {
        (LeaseVerdict::Held, Some(_)) => return (batch, last),
        (LeaseVerdict::Ended(reason), Some(lease)) => {
            let id: EventId = writer.ids().next();
            batch.push(ending(holder, lease.id, reason, now, last, id));
            last = Some(id);
        }
        // A verdict on no lease begins one, as `Unheld` does.
        (LeaseVerdict::Held | LeaseVerdict::Ended(_) | LeaseVerdict::Unheld, _) => {}
    }
    let lease = RouteLease {
        id: writer.ids().next::<RouteLeaseId>(),
        session_id: holder.session_id,
        agent_id: holder.agent_id,
        task_id: holder.task_id,
        workload_class: holder.workload,
        model_id: route.selected_model_id,
        deployment_id: route.selected_deployment_id,
        started_at: now,
        ended_at: None,
        end_reason: None,
    };
    route.route_lease_id = Some(lease.id);
    let id: EventId = writer.ids().next();
    batch.push((
        builder(
            holder,
            now,
            DomainEvent::RouteLeaseStarted(RouteLeaseStarted {
                lease: lease.clone(),
            }),
            last,
        )
        .id(id)
        .build(),
        vec![StateMutation::StartRouteLease(Box::new(lease))],
    ));
    (batch, Some(id))
}

/// End the leases `holder`'s agent holds for its task, which has ended,
/// whatever their workload. Returns how many ended.
///
/// # Errors
///
/// Returns the store's error.
pub(crate) fn end_for_task(
    db: &Database,
    writer: &EventWriter,
    now: Timestamp,
    holder: &Holder,
    caused_by: Option<EventId>,
) -> RuntimeResult<usize> {
    let open: Vec<RouteLease> = catalog::open_leases(&db.reader()?)?
        .into_iter()
        .filter(|lease| {
            lease.session_id == holder.session_id
                && lease.agent_id == holder.agent_id
                && lease.task_id == holder.task_id
        })
        .collect();
    end_all(
        writer,
        now,
        holder.principal_id,
        &open,
        LeaseEndReason::TaskEnded,
        caused_by,
    )
}

/// End the curator's lease for `workload` in a session, its pass over.
///
/// # Errors
///
/// Returns the store's error.
pub(crate) fn end_pass(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    principal_id: PrincipalId,
    session_id: SessionId,
    workload: WorkloadClass,
) -> RuntimeResult<usize> {
    let open = catalog::open_lease_for(&db.reader()?, session_id, None, None, workload)?;
    end_all(
        writer,
        clock.now(),
        Some(principal_id),
        open.as_slice(),
        LeaseEndReason::TaskEnded,
        None,
    )
}

/// End every lease a session still holds, as it closes: its agents and its
/// curator hold nothing past it.
///
/// # Errors
///
/// Returns the store's error.
pub(crate) fn end_for_session(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    principal_id: PrincipalId,
    session_id: SessionId,
) -> RuntimeResult<usize> {
    let open: Vec<RouteLease> = catalog::open_leases(&db.reader()?)?
        .into_iter()
        .filter(|lease| lease.session_id == session_id)
        .collect();
    end_all(
        writer,
        clock.now(),
        Some(principal_id),
        &open,
        LeaseEndReason::TaskEnded,
        None,
    )
}

/// End, as `HOST_RESTART`, every lease a stopped host left open. Run when a
/// host starts, before any session does, the endings caused by `cause`, the
/// host's recovery. Returns how many it ended.
///
/// # Errors
///
/// Returns the store's error.
pub fn recover_leases(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    cause: &DeferredCause,
) -> RuntimeResult<usize> {
    let open = catalog::open_leases(&db.reader()?)?;
    if open.is_empty() {
        return Ok(0);
    }
    let ended = end_all(
        writer,
        clock.now(),
        None,
        &open,
        LeaseEndReason::HostRestart,
        cause.id()?,
    )?;
    if ended > 0 {
        tracing::info!(
            count = ended,
            "ended route leases a previous host left open"
        );
    }
    Ok(ended)
}

/// What ends the leases an agent still holds, as it ends, to be committed
/// with its end, caused by it.
///
/// # Errors
///
/// Returns the store's error.
pub(crate) fn endings_for_agent(
    db: &Database,
    writer: &EventWriter,
    now: Timestamp,
    principal_id: PrincipalId,
    agent_id: AgentId,
    caused_by: EventId,
) -> RuntimeResult<Vec<Recorded>> {
    let open: Vec<RouteLease> = catalog::open_leases(&db.reader()?)?
        .into_iter()
        .filter(|lease| lease.agent_id == Some(agent_id))
        .collect();
    Ok(endings(
        writer,
        now,
        Some(principal_id),
        &open,
        LeaseEndReason::TaskEnded,
        Some(caused_by),
    ))
}

/// End `leases` for `reason`, in one commit.
fn end_all(
    writer: &EventWriter,
    now: Timestamp,
    principal_id: Option<PrincipalId>,
    leases: &[RouteLease],
    reason: LeaseEndReason,
    caused_by: Option<EventId>,
) -> RuntimeResult<usize> {
    if leases.is_empty() {
        return Ok(0);
    }
    writer.commit_all(endings(
        writer,
        now,
        principal_id,
        leases,
        reason,
        caused_by,
    ))?;
    Ok(leases.len())
}

fn endings(
    writer: &EventWriter,
    now: Timestamp,
    principal_id: Option<PrincipalId>,
    leases: &[RouteLease],
    reason: LeaseEndReason,
    caused_by: Option<EventId>,
) -> Vec<Recorded> {
    leases
        .iter()
        .map(|lease| {
            let holder = Holder {
                principal_id,
                session_id: lease.session_id,
                agent_id: lease.agent_id,
                task_id: lease.task_id,
                workload: lease.workload_class,
            };
            ending(
                &holder,
                lease.id,
                reason,
                now,
                caused_by,
                writer.ids().next(),
            )
        })
        .collect()
}

fn ending(
    holder: &Holder,
    lease_id: RouteLeaseId,
    reason: LeaseEndReason,
    now: Timestamp,
    caused_by: Option<EventId>,
    id: EventId,
) -> Recorded {
    (
        builder(
            holder,
            now,
            DomainEvent::RouteLeaseEnded(RouteLeaseEnded { lease_id, reason }),
            caused_by,
        )
        .id(id)
        .build(),
        vec![StateMutation::EndRouteLease { lease_id, reason }],
    )
}

/// A lease's event, on its session's stream.
fn builder(
    holder: &Holder,
    now: Timestamp,
    payload: DomainEvent,
    caused_by: Option<EventId>,
) -> NewEventBuilder {
    let mut builder = NewEvent::builder(StreamRef::session(holder.session_id), now, payload)
        .session(holder.session_id);
    if let Some(principal) = holder.principal_id {
        builder = builder.principal(principal);
    }
    if let Some(agent) = holder.agent_id {
        builder = builder.agent(agent);
    }
    if let Some(task) = holder.task_id {
        builder = builder.task(task);
    }
    if let Some(cause) = caused_by {
        builder = builder.caused_by(cause);
    }
    builder
}
