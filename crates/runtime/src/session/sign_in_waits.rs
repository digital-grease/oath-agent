//! A turn waiting on its person's sign-in to a remote MCP server.
//!
//! A call whose server needs its person to sign in, or to consent to more,
//! is held before anything of it is sent: its operation stays `REQUESTED`,
//! with no approval waiting on it, and its turn waits durably,
//! `turn.waiting` naming the integration. The store says whether the wait
//! is over, so a host that restarted finds what a running one would:
//!
//! - **signed in**, when the integration's `integration.signed_in` has
//!   committed since its call was held ([`wait_of`]), from the terminal or
//!   a client;
//!   the held call is then prepared again and sent once, or held again if
//!   its server still needs a sign-in;
//! - **declined**, when the person declines: each call held for that
//!   integration ends `FAILED`, definitely, since nothing of it was sent,
//!   and the turn goes on with the failure as the call's result.
//!
//! A turn cancelled ends its held calls unsent ([`super::InProcessSessionRuntime::end_waiting_turn`]),
//! and a session is not closed, archived or deleted while a turn waits.
//! Recovery leaves a held call alone, as it leaves any `REQUESTED` call of
//! a waiting turn (`settle_at_start`'s `held`). A child's call waits as a
//! root's does, its parent joined on it, and is resumed as any child's
//! waiting turn is, once its wait is over.
//!
//! A call from an execution's code waits inside its execution instead,
//! its turn `RUNNING`: the execution itself wakes it, prepares it again and sends it once
//! ([`crate::waits::sign_in`]). Here it is read from its hold's record,
//! `integration.sign_in.requested` naming it `from_code` ([`code_held_calls`]), so that the snapshot
//! lists it and a person's decline names it; the execution reads the decline and ends the call itself.
//! Every hold, the model's and code's, is recorded so, and every decline by
//! `integration.sign_in.declined`, once for each session it reaches.
//!
//! Nothing here reads or holds a token: what a pending sign-in shows is the
//! integration, its authorization server where it is known, the scopes a
//! sign-in would ask for, and the waiting call's tool.

use oath_core::capability::{ApprovalResolution, ApprovalStatus};
use oath_core::event::{DomainEvent, EventEnvelope, EventType, GlobalSeq, NewEvent, StreamRef};
use oath_core::ids::{AgentId, EventId, ExtensionId, OperationId, PrincipalId, SessionId, TurnId};
use oath_core::operation::OperationStatus;
use oath_core::session::{SessionStatus, Turn, TurnStatus};
use oath_core::time::{Clock, Timestamp};
use oath_store::repository::{
    approval as approval_repo, extension as extension_repo, operation as operation_repo,
    session as session_repo,
};
use oath_store::{Database, EventWriter, SqliteEventStore, StateMutation};

use super::InProcessSessionRuntime;
use crate::error::{RuntimeError, RuntimeResult};

/// A call a waiting turn holds for its remote MCP server's person to sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeldSignInCall {
    /// Its operation, still `REQUESTED`.
    pub(crate) operation_id: OperationId,
    /// The tool, by its local name.
    pub(crate) tool: String,
    /// Its arguments, as recorded.
    pub(crate) arguments: oath_core::event::ContentRef,
    /// The integration it is to.
    pub(crate) integration_id: ExtensionId,
    /// When the model asked for it.
    pub(crate) requested_at: Timestamp,
    /// Its request's place in the ledger: its need for a sign-in was found
    /// after it.
    pub(crate) requested_seq: GlobalSeq,
}

/// A turn's wait on a sign-in, read from the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignInWait {
    /// The integration its last `turn.waiting` names.
    pub(crate) integration_id: ExtensionId,
    /// Whether the wait is over: signed in since, or declined.
    pub(crate) over: bool,
    /// The `integration.signed_in` that ended it, when one did.
    pub(crate) signed_in: Option<EventId>,
}

/// A call waiting for its person to sign in, as a session's snapshot lists
/// it: never a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingSignIn {
    /// The integration's extension: what `integration.sign_in` and its
    /// decline name.
    pub integration_id: ExtensionId,
    /// The integration's configured name.
    pub integration: String,
    /// Its URL, where the host acts as the person once signed in.
    pub url: Option<String>,
    /// The authorization server, where it is known before discovery.
    pub issuer: Option<String>,
    /// The scopes a sign-in would ask for; none asks for the server's own.
    pub scopes: Vec<String>,
    /// The waiting call's operation.
    pub operation_id: OperationId,
    /// The waiting call's tool, by its local name.
    pub tool: String,
    /// The agent whose call it is: the root's, or a child's.
    pub agent_id: AgentId,
    /// The waiting turn: for a call from code, its execution's.
    pub turn_id: TurnId,
    /// When the call was asked for.
    pub requested_at: Timestamp,
    /// Whether the call came from an execution's code, which waits inside
    /// its execution.
    pub from_code: bool,
}

/// What a person's decline ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclinedSignIn {
    /// The calls that failed for it, by operation: a waiting turn's, failed
    /// with the decline, and a call from code, which its execution fails on
    /// reading the decline.
    pub operations: Vec<OperationId>,
    /// The sessions whose waiting turns may now go on, to be resumed. A
    /// session whose only held call was from code is not among them: its
    /// turn is running, and its execution goes on by itself.
    pub sessions: Vec<SessionId>,
}

/// A call from an execution's code held for its person's sign-in, its turn
/// `RUNNING`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CodeHeldCall {
    /// Its operation, still `REQUESTED`.
    pub(crate) operation_id: OperationId,
    /// The tool, by its local name.
    pub(crate) tool: String,
    /// The integration it is to.
    pub(crate) integration_id: ExtensionId,
    /// The agent whose code made it.
    pub(crate) agent_id: AgentId,
    /// When its code asked for it.
    pub(crate) requested_at: Timestamp,
}

/// From where an `integration.signed_in` counts for `hold`, a call from
/// code held for a sign-in, read from `events` and the integration's stream:
/// what the execution's wait ([`crate::waits::sign_in`]) and the snapshot
/// ([`code_held_calls`]) both count from, so the two agree.
///
/// The need is found before the hold commits, as the call is prepared or
/// from its server's answer to the call's own request, so a sign-in that
/// commits in between would otherwise be before the hold and never wake
/// it, found for the model's call ([`wait_of`]). So a sign-in counts:
///
/// - for the call's first hold, from its request;
/// - for its operation held again, from the sign-in that woke the last
///   hold, which was spent on it, so one sign-in never wakes a call twice;
/// - for a new operation held in place of one its server refused (a second
///   `401` or a `403` asking more scope, its request caused by that
///   operation's failure), from where that operation's own sending could
///   have begun: the sign-in that woke its last hold, or else what its
///   request counts from. A sign-in while the refused request was in
///   flight wakes the call.
///
/// A sign-in in that window that did not answer the need wakes the call
/// once, and it is prepared and held again, as `wait_of` accepts for a
/// turn. With no request in `events`, the hold itself.
pub(crate) fn code_hold_since(
    store: &SqliteEventStore,
    events: &[EventEnvelope],
    hold: &EventEnvelope,
) -> RuntimeResult<GlobalSeq> {
    let DomainEvent::IntegrationSignInRequested(held) = &hold.payload else {
        return Ok(hold.global_seq);
    };
    match last_code_hold(events, held.operation_id, hold.global_seq) {
        Some(previous) => woken_at(store, events, previous),
        None => request_since(store, events, held.operation_id, hold.global_seq),
    }
}

/// `operation_id`'s last hold from code before `before`.
fn last_code_hold(
    events: &[EventEnvelope],
    operation_id: OperationId,
    before: GlobalSeq,
) -> Option<&EventEnvelope> {
    events
        .iter()
        .rev()
        .filter(|event| event.global_seq < before)
        .find(|event| {
            matches!(&event.payload, DomainEvent::IntegrationSignInRequested(held)
                if held.from_code && held.operation_id == operation_id)
        })
}

/// The sign-in that woke `hold`: the first of its integration since it
/// counted from; the hold itself if none did.
fn woken_at(
    store: &SqliteEventStore,
    events: &[EventEnvelope],
    hold: &EventEnvelope,
) -> RuntimeResult<GlobalSeq> {
    let DomainEvent::IntegrationSignInRequested(held) = &hold.payload else {
        return Ok(hold.global_seq);
    };
    let since = code_hold_since(store, events, hold)?;
    Ok(first_sign_in(store, held.integration_id, since)?.unwrap_or(hold.global_seq))
}

/// Where a sign-in counts from for `operation_id`'s first hold: its
/// request, or, for an operation requested in place of one its server
/// refused, that one's.
fn request_since(
    store: &SqliteEventStore,
    events: &[EventEnvelope],
    operation_id: OperationId,
    fallback: GlobalSeq,
) -> RuntimeResult<GlobalSeq> {
    let Some(request) = events.iter().find(|event| {
        matches!(&event.payload, DomainEvent::ToolCallRequested(requested)
            if requested.operation_id == operation_id)
    }) else {
        return Ok(fallback);
    };
    let refused = request
        .causation_id
        .and_then(|cause| events.iter().find(|event| event.id == cause))
        .and_then(|cause| match &cause.payload {
            DomainEvent::OperationFailed(failed) if failed.operation_id != operation_id => {
                Some((cause.global_seq, failed.operation_id))
            }
            _ => None,
        });
    match refused {
        None => Ok(request.global_seq),
        Some((failed_at, refused)) => match last_code_hold(events, refused, failed_at) {
            Some(previous) => woken_at(store, events, previous),
            None => request_since(store, events, refused, request.global_seq),
        },
    }
}

/// The first `integration.signed_in` of `integration_id` after `after`.
fn first_sign_in(
    store: &SqliteEventStore,
    integration_id: ExtensionId,
    after: GlobalSeq,
) -> RuntimeResult<Option<GlobalSeq>> {
    use oath_store::EventStore as _;
    Ok(store
        .read(&oath_store::EventQuery {
            stream: Some(StreamRef::extension(integration_id)),
            after_global_seq: Some(after),
            event_type: Some(
                EventType::new("integration.signed_in")
                    .expect("a built-in event type name is valid"),
            ),
            limit: Some(1),
            ..oath_store::EventQuery::default()
        })?
        .first()
        .map(|event| event.global_seq))
}

/// The calls `turn`'s execution holds for a sign-in, read from `events`: for a
/// `RUNNING` turn, each call whose latest `integration.sign_in.requested` names
/// it `from_code` and whose operation is still `REQUESTED`, unless a decline
/// has named it since that hold or its integration has been signed in to since
/// [`code_hold_since`], either of which its execution is about to act on. None
/// for a turn not running: an execution's wait never outlives its turn's
/// running, and recovery ends a call a stopped host's execution held.
pub(crate) fn code_held_calls(
    db: &Database,
    store: &SqliteEventStore,
    turn: &Turn,
    events: &[EventEnvelope],
) -> RuntimeResult<Vec<CodeHeldCall>> {
    if turn.status != TurnStatus::Running {
        return Ok(Vec::new());
    }
    // The latest hold of each call, in the order first held.
    let mut holds: Vec<(
        &EventEnvelope,
        &oath_core::event::IntegrationSignInRequested,
    )> = Vec::new();
    for event in events {
        if let DomainEvent::IntegrationSignInRequested(requested) = &event.payload
            && requested.from_code
            && requested.turn_id == turn.id
        {
            match holds
                .iter_mut()
                .find(|(_, held)| held.operation_id == requested.operation_id)
            {
                Some(latest) => *latest = (event, requested),
                None => holds.push((event, requested)),
            }
        }
    }
    let reader = db.reader()?;
    let mut out = Vec::new();
    for (event, held) in holds {
        let still_requested = operation_repo::get(&reader, held.operation_id)?
            .is_some_and(|op| op.status == OperationStatus::Requested);
        let declined = events.iter().any(|later| {
            later.global_seq > event.global_seq
                && matches!(&later.payload, DomainEvent::IntegrationSignInDeclined(declined)
                    if declined.operation_ids.contains(&held.operation_id))
        });
        if !still_requested || declined {
            continue;
        }
        let since = code_hold_since(store, events, event)?;
        if first_sign_in(store, held.integration_id, since)?.is_some() {
            continue;
        }
        let requested_at = events
            .iter()
            .find_map(|asked| match &asked.payload {
                DomainEvent::ToolCallRequested(requested)
                    if requested.operation_id == held.operation_id =>
                {
                    Some(asked.occurred_at)
                }
                _ => None,
            })
            .unwrap_or(event.occurred_at);
        out.push(CodeHeldCall {
            operation_id: held.operation_id,
            tool: held.tool.clone(),
            integration_id: held.integration_id,
            agent_id: held.agent_id,
            requested_at,
        });
    }
    Ok(out)
}

/// How a turn's events are read: since its latest checkpoint, for a
/// runtime; its session's whole ledger, for a reader with none.
type EventsOf<'a> = &'a dyn Fn(&Turn) -> RuntimeResult<Vec<EventEnvelope>>;

/// The calls `turn` holds for a sign-in, read from `events`: when its last
/// `turn.waiting` names an integration, each call of the turn still
/// `REQUESTED` that is neither a join nor a process wait nor held for an
/// approval that wait names, and that was authorized before it was held:
/// one asked of no one, or whose latest answer allowed it. A call denied,
/// or whose question was never answered, was never authorized, so it was
/// never held for a sign-in, and its own answer decides it. Each is the
/// integration its tool is of; one whose tool no longer resolves is counted as
/// the wait's, so it is never stranded. None when the turn waits on no sign-in,
/// and none when it is not waiting at all: a turn resumed after a sign-in keeps
/// its last `turn.waiting`, and a call its execution's code holds since is
/// [`code_held_calls`]' alone, never also the model's.
pub(crate) fn held_calls(
    db: &Database,
    turn: &Turn,
    events: &[EventEnvelope],
) -> RuntimeResult<Vec<HeldSignInCall>> {
    if turn.status != TurnStatus::Waiting {
        return Ok(Vec::new());
    }
    let Some(waiting) = last_wait(turn, events) else {
        return Ok(Vec::new());
    };
    let Some(fallback) = waiting.integration_id else {
        return Ok(Vec::new());
    };
    let reader = db.reader()?;
    let approvals = match turn.task_id {
        Some(task_id) => approval_repo::list_for_task(&reader, task_id)?,
        None => Vec::new(),
    };
    let mut held = Vec::new();
    for event in events.iter().filter(|e| e.turn_id == Some(turn.id)) {
        let DomainEvent::ToolCallRequested(requested) = &event.payload else {
            continue;
        };
        if matches!(requested.tool_name.as_str(), "agents.join" | "process.wait")
            || approvals.iter().any(|a| {
                a.operation_id == Some(requested.operation_id)
                    && waiting.approval_ids.contains(&a.id)
            })
        {
            continue;
        }
        // Held only after its authorization and any approval: one whose latest
        // question was denied, or never answered, never reached the hold.
        let authorized = approvals
            .iter()
            .filter(|a| a.operation_id == Some(requested.operation_id))
            .max_by_key(|a| a.created_at)
            .is_none_or(|latest| {
                latest.status == ApprovalStatus::Resolved
                    && latest
                        .resolution
                        .is_some_and(|resolution| resolution != ApprovalResolution::Denied)
            });
        if !authorized {
            continue;
        }
        let still_requested = operation_repo::get(&reader, requested.operation_id)?
            .is_some_and(|op| op.status == OperationStatus::Requested);
        if !still_requested {
            continue;
        }
        let integration_id = extension_repo::find_tool(&reader, &requested.tool_name)?
            .map_or(fallback, |tool| tool.extension_id);
        held.push(HeldSignInCall {
            operation_id: requested.operation_id,
            tool: requested.tool_name.clone(),
            arguments: requested.arguments.clone(),
            integration_id,
            requested_at: event.occurred_at,
            requested_seq: event.global_seq,
        });
    }
    Ok(held)
}

/// `turn`'s wait on a sign-in, if its last `turn.waiting` names one, and
/// whether it is over: an `integration.signed_in` of that integration
/// committed after its need was found, or no call of the turn still held
/// for it, a person having declined.
///
/// The need is found as the call is prepared, and `turn.waiting` commits
/// only once the response's other calls have run; a sign-in that commits
/// between the two would otherwise be before the wait and never wake it. So a
/// sign-in counts from the earliest held call's request, or from the turn's
/// last resumption, where the held calls were prepared again, if that is later:
/// one that came before either did not answer the need this wait is for, so a
/// wait is never woken twice by one sign-in. A sign-in after the request and
/// before the need, its person since signed out, wakes the turn once, and the
/// call is held again.
pub(crate) fn wait_of(
    db: &Database,
    store: &SqliteEventStore,
    turn: &Turn,
    events: &[EventEnvelope],
) -> RuntimeResult<Option<SignInWait>> {
    use oath_store::EventStore as _;
    let Some((waited_at, integration_id)) =
        events.iter().rev().find_map(|event| match &event.payload {
            DomainEvent::TurnWaiting(waiting) if waiting.turn_id == turn.id => {
                Some((event.global_seq, waiting.integration_id))
            }
            _ => None,
        })
    else {
        return Ok(None);
    };
    let Some(integration_id) = integration_id else {
        return Ok(None);
    };
    let held = held_calls(db, turn, events)?;
    let still_held = held
        .iter()
        .any(|call| call.integration_id == integration_id);
    // The latest the need could have been found before: the turn's last
    // resumption before its wait, or the earliest held call's request.
    let resumed = events
        .iter()
        .filter(|event| event.global_seq < waited_at)
        .rev()
        .find_map(|event| match &event.payload {
            DomainEvent::TurnResumed(resumed) if resumed.turn_id == turn.id => {
                Some(event.global_seq)
            }
            _ => None,
        });
    let requested = held
        .iter()
        .filter(|call| call.integration_id == integration_id)
        .map(|call| call.requested_seq)
        .min();
    let since = match (resumed, requested) {
        (Some(resumed), Some(requested)) => resumed.max(requested),
        (one, other) => one.or(other).unwrap_or(waited_at),
    };
    let signed_in = store
        .read(&oath_store::EventQuery {
            stream: Some(StreamRef::extension(integration_id)),
            after_global_seq: Some(since),
            event_type: Some(
                EventType::new("integration.signed_in")
                    .expect("a built-in event type name is valid"),
            ),
            limit: Some(1),
            ..oath_store::EventQuery::default()
        })?
        .first()
        .map(|event| event.id);
    Ok(Some(SignInWait {
        integration_id,
        over: signed_in.is_some() || !still_held,
        signed_in,
    }))
}

/// Every turn waiting now, a root's or a child's.
fn waiting_turns(db: &Database) -> RuntimeResult<Vec<Turn>> {
    Ok(session_repo::list_turns_with_status(
        &db.reader()?,
        TurnStatus::Waiting,
    )?)
}

/// Every turn running now, whose execution's code may hold a call.
fn running_turns(db: &Database) -> RuntimeResult<Vec<Turn>> {
    Ok(session_repo::list_turns_with_status(
        &db.reader()?,
        TurnStatus::Running,
    )?)
}

/// The active sessions with a turn waiting on `integration_id`'s sign-in
/// whose wait is over, or, with `None`, on any sign-in whose wait is over.
fn over(
    db: &Database,
    store: &SqliteEventStore,
    events_of: EventsOf<'_>,
    integration_id: Option<ExtensionId>,
) -> RuntimeResult<Vec<SessionId>> {
    let mut out = Vec::new();
    for turn in waiting_turns(db)? {
        if out.contains(&turn.session_id)
            || session_repo::get(&db.reader()?, turn.session_id)?
                .is_none_or(|session| session.status != SessionStatus::Active)
        {
            continue;
        }
        let events = events_of(&turn)?;
        if let Some(wait) = wait_of(db, store, &turn, &events)?
            && wait.over
            && integration_id.is_none_or(|id| id == wait.integration_id)
        {
            out.push(turn.session_id);
        }
    }
    Ok(out)
}

/// The sessions, active or paused, with a turn waiting on
/// `integration_id`'s sign-in that is over now, read from the store alone:
/// what a person who signed in at their terminal, with no daemon serving,
/// is told to resume.
///
/// # Errors
///
/// Returns the store's error.
pub fn signed_in_sessions_in(
    db: &Database,
    store: &SqliteEventStore,
    integration_id: ExtensionId,
) -> RuntimeResult<Vec<SessionId>> {
    let mut out = Vec::new();
    for turn in waiting_turns(db)? {
        if out.contains(&turn.session_id) {
            continue;
        }
        let events = whole(store, &turn)?;
        if let Some(wait) = wait_of(db, store, &turn, &events)?
            && wait.over
            && wait.integration_id == integration_id
        {
            out.push(turn.session_id);
        }
    }
    Ok(out)
}

/// `turn`'s session's whole ledger.
fn whole(store: &SqliteEventStore, turn: &Turn) -> RuntimeResult<Vec<EventEnvelope>> {
    use oath_store::EventStore as _;
    Ok(store.read(&oath_store::EventQuery::for_session(turn.session_id))?)
}

/// `by` declines to sign in to `integration_id`, called `name`: for each
/// session of theirs it reaches, `session_id` alone when it is given,
/// `integration.sign_in.declined` is recorded, naming the session's calls held
/// for the integration. A waiting turn's held call ends `FAILED` in that
/// commit, definitely, since nothing of it was sent, with any answer held for
/// it, and its turn may go on, the agent told by the call's result; a paused
/// session's call is failed now, and its turn goes on when the person resumes
/// it. A call from an execution's code is ended `FAILED` by its execution,
/// which reads the decline, so the writer of an operation in flight stays the
/// process that holds it. Read and written through the store alone, so a
/// person's terminal declines as a daemon does.
///
/// # Errors
///
/// Returns [`RuntimeError::Refused`] when no call of `by`'s waits for the
/// integration, or `session_id` is another principal's, and the store's
/// error.
#[allow(clippy::too_many_arguments)]
pub fn decline_in(
    db: &Database,
    store: &SqliteEventStore,
    writer: &EventWriter,
    clock: &dyn Clock,
    by: PrincipalId,
    integration_id: ExtensionId,
    name: &str,
    session_id: Option<SessionId>,
) -> RuntimeResult<DeclinedSignIn> {
    decline(
        db,
        store,
        writer,
        clock,
        &|turn| whole(store, turn),
        by,
        integration_id,
        name,
        session_id,
    )
}

/// How many times a decline reads a session's held calls again when one of
/// them was sent or ended by another between its read and its commit,
/// which refuses the commit whole. **Provisional**: each read again drops
/// the call that moved, so a second attempt is the usual most; a few more
/// cover a session whose several calls move one after another.
const DECLINE_ATTEMPTS: usize = 4;

#[allow(clippy::too_many_arguments)]
fn decline(
    db: &Database,
    store: &SqliteEventStore,
    writer: &EventWriter,
    clock: &dyn Clock,
    events_of: EventsOf<'_>,
    by: PrincipalId,
    integration_id: ExtensionId,
    name: &str,
    session_id: Option<SessionId>,
) -> RuntimeResult<DeclinedSignIn> {
    if let Some(session_id) = session_id {
        let session = session_repo::get(&db.reader()?, session_id)?
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        if session.principal_id != by {
            return Err(RuntimeError::Refused(
                "the session is another principal's to decline a sign-in for".to_owned(),
            ));
        }
    }
    let why =
        format!("the person declined to sign in to integration {name}, so the call was not sent");
    let mut declined = DeclinedSignIn {
        operations: Vec::new(),
        sessions: Vec::new(),
    };
    // Every session of `by`'s with a turn that may hold a call: waiting,
    // or running an execution whose code may.
    let mut reached: Vec<SessionId> = Vec::new();
    for turn in waiting_turns(db)?.into_iter().chain(running_turns(db)?) {
        if session_id.is_some_and(|id| id != turn.session_id) || reached.contains(&turn.session_id)
        {
            continue;
        }
        if session_repo::get(&db.reader()?, turn.session_id)?
            .is_some_and(|session| session.principal_id == by)
        {
            reached.push(turn.session_id);
        }
    }
    for session in reached {
        for attempt in 1..=DECLINE_ATTEMPTS {
            let held = held_in_session(db, store, events_of, session, integration_id)?;
            if held.is_empty() {
                break;
            }
            match commit_decline(writer, clock, by, integration_id, session, &held, &why) {
                Ok(()) => {
                    declined.operations.extend(held.operation_ids());
                    if !held.from_turns.is_empty() && !declined.sessions.contains(&session) {
                        declined.sessions.push(session);
                    }
                    break;
                }
                // A call sent or ended by another meanwhile: read again,
                // and decline what is still held.
                Err(RuntimeError::Store(oath_store::StoreError::InvalidTransition { .. }))
                    if attempt < DECLINE_ATTEMPTS => {}
                Err(error) => return Err(error),
            }
        }
    }
    if declined.operations.is_empty() {
        return Err(RuntimeError::Refused(format!(
            "no call waits for a sign-in to integration {name}"
        )));
    }
    Ok(declined)
}

/// A session's calls held for one integration's sign-in, as a decline
/// reads them.
struct HeldInSession {
    /// Each waiting turn's held calls, with the turn: failed by the
    /// decline.
    from_turns: Vec<(Turn, HeldSignInCall)>,
    /// Calls from code: failed by their executions.
    from_code: Vec<CodeHeldCall>,
    /// The latest event of the session the decline read, its cause.
    last: Option<EventId>,
}

impl HeldInSession {
    fn is_empty(&self) -> bool {
        self.from_turns.is_empty() && self.from_code.is_empty()
    }

    fn operation_ids(&self) -> Vec<OperationId> {
        self.from_turns
            .iter()
            .map(|(_, call)| call.operation_id)
            .chain(self.from_code.iter().map(|call| call.operation_id))
            .collect()
    }
}

/// `session_id`'s calls held for `integration_id`'s sign-in: its waiting
/// turns' and its running turns' executions'.
fn held_in_session(
    db: &Database,
    store: &SqliteEventStore,
    events_of: EventsOf<'_>,
    session_id: SessionId,
    integration_id: ExtensionId,
) -> RuntimeResult<HeldInSession> {
    let mut held = HeldInSession {
        from_turns: Vec::new(),
        from_code: Vec::new(),
        last: None,
    };
    let mut last_seq = None;
    for turn in session_repo::list_turns(&db.reader()?, session_id)? {
        if !matches!(turn.status, TurnStatus::Waiting | TurnStatus::Running) {
            continue;
        }
        let events = events_of(&turn)?;
        if let Some(event) = events
            .iter()
            .rfind(|event| event.session_id == Some(session_id))
            && last_seq.is_none_or(|seq| event.global_seq > seq)
        {
            last_seq = Some(event.global_seq);
            held.last = Some(event.id);
        }
        if turn.status == TurnStatus::Waiting {
            // A waiting turn's own calls alone ([`held_calls`] reads none of
            // a running turn's).
            for call in held_calls(db, &turn, &events)? {
                if call.integration_id == integration_id {
                    held.from_turns.push((turn.clone(), call));
                }
            }
        } else {
            held.from_code.extend(
                code_held_calls(db, store, &turn, &events)?
                    .into_iter()
                    .filter(|call| call.integration_id == integration_id),
            );
        }
    }
    Ok(held)
}

/// Record `by`'s decline in `session_id` in one commit: the decline, naming
/// every call `held` holds, and each waiting turn's held call failed, with
/// any answer held for it ended unsent.
fn commit_decline(
    writer: &EventWriter,
    clock: &dyn Clock,
    by: PrincipalId,
    integration_id: ExtensionId,
    session_id: SessionId,
    held: &HeldInSession,
    why: &str,
) -> RuntimeResult<()> {
    let mut decline = NewEvent::builder(
        StreamRef::session(session_id),
        clock.now(),
        DomainEvent::IntegrationSignInDeclined(oath_core::event::IntegrationSignInDeclined {
            integration_id,
            operation_ids: held.operation_ids(),
            declined_by: by,
        }),
    )
    .principal(by)
    .session(session_id);
    if let Some(cause) = held.last {
        decline = decline.caused_by(cause);
    }
    let mut decline = decline.build();
    decline.id = writer.ids().next();
    let cause = decline.id;
    let mut batch = vec![(decline, Vec::new())];
    for (turn, call) in &held.from_turns {
        let agent_id = turn.agent_id.unwrap_or(turn.root_agent_id);
        let attribute = |builder: oath_core::event::NewEventBuilder| {
            let builder = builder
                .principal(by)
                .session(turn.session_id)
                .turn(turn.id)
                .agent(agent_id);
            match turn.task_id {
                Some(task_id) => builder.task(task_id),
                None => builder,
            }
        };
        let mut failed = attribute(NewEvent::builder(
            StreamRef::operation(call.operation_id),
            clock.now(),
            DomainEvent::OperationFailed(oath_core::event::OperationFailed {
                operation_id: call.operation_id,
                status: OperationStatus::Failed,
                error: why.to_owned(),
            }),
        ))
        .caused_by(cause)
        .build();
        failed.id = writer.ids().next();
        let failed_id = failed.id;
        batch.push((
            failed,
            vec![StateMutation::SetOperationStatus {
                operation_id: call.operation_id,
                status: OperationStatus::Failed,
                error: Some(why.to_owned()),
            }],
        ));
        batch.extend(crate::grants::held_changes(
            writer.database(),
            call.operation_id,
            crate::grants::Held::EndedUnsent,
            clock.now(),
            |builder| attribute(builder).caused_by(failed_id),
        )?);
    }
    writer.commit_all(batch)?;
    Ok(())
}

impl InProcessSessionRuntime {
    /// [`held_calls`], over `events`, the session's since its latest
    /// checkpoint.
    pub(crate) fn held_sign_in_calls(
        &self,
        turn: &Turn,
        events: &[EventEnvelope],
    ) -> RuntimeResult<Vec<HeldSignInCall>> {
        held_calls(&self.db, turn, events)
    }

    /// [`wait_of`], over `events`, the session's since its latest
    /// checkpoint.
    pub(crate) fn sign_in_wait(
        &self,
        turn: &Turn,
        events: &[EventEnvelope],
    ) -> RuntimeResult<Option<SignInWait>> {
        wait_of(&self.db, &self.events, turn, events)
    }

    /// The calls waiting for their person to sign in, in `session_id`'s
    /// waiting turns and its running turns' executions, oldest first: what its
    /// snapshot lists.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn pending_sign_ins(&self, session_id: SessionId) -> RuntimeResult<Vec<PendingSignIn>> {
        let turns: Vec<Turn> = session_repo::list_turns(&self.db.reader()?, session_id)?
            .into_iter()
            .filter(|turn| matches!(turn.status, TurnStatus::Waiting | TurnStatus::Running))
            .collect();
        let mut out = Vec::new();
        for turn in turns {
            let events = self.events_for_turn(&turn)?;
            // A turn's held calls, the model's, then its execution's, code's.
            let held = self
                .held_sign_in_calls(&turn, &events)?
                .into_iter()
                .map(|call| {
                    (
                        call.integration_id,
                        call.operation_id,
                        call.tool,
                        turn.agent_id.unwrap_or(turn.root_agent_id),
                        call.requested_at,
                        false,
                    )
                })
                .chain(
                    code_held_calls(&self.db, &self.events, &turn, &events)?
                        .into_iter()
                        .map(|call| {
                            (
                                call.integration_id,
                                call.operation_id,
                                call.tool,
                                call.agent_id,
                                call.requested_at,
                                true,
                            )
                        }),
                );
            for (integration_id, operation_id, tool, agent_id, requested_at, from_code) in held {
                let (integration, url, wanted) = self
                    .extensions
                    .as_ref()
                    .and_then(|host| host.sign_in_wanted(integration_id))
                    .map_or_else(
                        || {
                            (
                                tool.split('.').nth(1).unwrap_or_default().to_owned(),
                                None,
                                crate::mcp_sign_in::Wanted {
                                    issuer: None,
                                    scopes: Vec::new(),
                                },
                            )
                        },
                        |(name, url, wanted)| (name, Some(url), wanted),
                    );
                out.push(PendingSignIn {
                    integration_id,
                    integration,
                    url,
                    issuer: wanted.issuer,
                    scopes: wanted.scopes,
                    operation_id,
                    tool,
                    agent_id,
                    turn_id: turn.id,
                    requested_at,
                    from_code,
                });
            }
        }
        out.sort_by_key(|pending| pending.requested_at);
        Ok(out)
    }

    /// The active sessions with a turn waiting on `integration_id`'s
    /// sign-in whose wait is over, or, with `None`, on any sign-in whose
    /// wait is over: what a host resumes once a sign-in commits, in this
    /// process or another.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn signed_in_sessions(
        &self,
        integration_id: Option<ExtensionId>,
    ) -> RuntimeResult<Vec<SessionId>> {
        over(
            &self.db,
            &self.events,
            &|turn| self.events_for_turn(turn),
            integration_id,
        )
    }

    /// `by` declines to sign in to `integration_id`, as [`decline_in`]
    /// does, its turns' events read since their latest checkpoints.
    ///
    /// # Errors
    ///
    /// As [`decline_in`].
    pub fn decline_sign_in(
        &self,
        by: PrincipalId,
        integration_id: ExtensionId,
        session_id: Option<SessionId>,
    ) -> RuntimeResult<DeclinedSignIn> {
        let name = self
            .extensions
            .as_ref()
            .and_then(|host| host.integration_name(integration_id))
            .unwrap_or_else(|| integration_id.to_string());
        decline(
            &self.db,
            &self.events,
            &self.writer,
            self.clock.as_ref(),
            &|turn| self.events_for_turn(turn),
            by,
            integration_id,
            &name,
            session_id,
        )
    }
}

/// The last `turn.waiting` `turn` wrote among `events`.
fn last_wait<'a>(
    turn: &Turn,
    events: &'a [EventEnvelope],
) -> Option<&'a oath_core::event::TurnWaiting> {
    events.iter().rev().find_map(|event| match &event.payload {
        DomainEvent::TurnWaiting(waiting) if waiting.turn_id == turn.id => Some(waiting),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::event::{
        IntegrationSignInRequested, IntegrationSignedIn, OperationFailed, ToolCallRequested,
    };
    use oath_core::ids::{IdSource, SeededIds};
    use oath_core::operation::{Operation, RecoveryStrategy};
    use oath_core::time::FixedClock;
    use std::sync::Arc;

    const TOOL: &str = "mcp.tracker.get_issue";

    /// A store, its writer and the identities of one turn's call from code
    /// to one integration: what [`code_hold_since`] and [`code_held_calls`]
    /// read.
    struct Ledger {
        _dir: tempfile::TempDir,
        db: Arc<Database>,
        writer: EventWriter,
        clock: Arc<FixedClock>,
        ids: SeededIds,
        turn_id: TurnId,
        integration_id: ExtensionId,
    }

    impl Ledger {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let db = Arc::new(
                Database::open(oath_store::DatabaseConfig::new(dir.path().join("state.db")))
                    .unwrap(),
            );
            let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
            let writer = EventWriter::new(Arc::clone(&db), clock.clone(), 16);
            let ids = SeededIds::new(40);
            let turn_id = (&ids as &dyn IdSource).next();
            let integration_id = (&ids as &dyn IdSource).next();
            // The person whose operations these are, recorded beside another
            // integration's sign-in, which never counts for this one.
            let other: ExtensionId = (&ids as &dyn IdSource).next();
            writer
                .commit(
                    NewEvent::builder(
                        StreamRef::extension(other),
                        clock.now(),
                        DomainEvent::IntegrationSignedIn(IntegrationSignedIn {
                            extension_id: other,
                            issuer: "https://auth.example.com".to_owned(),
                            scopes: Vec::new(),
                            expires_at: None,
                            signed_in_by: oath_core::principal::LOCAL_USER,
                        }),
                    )
                    .build(),
                    vec![StateMutation::InsertPrincipal(Box::new(
                        oath_core::principal::Principal {
                            id: oath_core::principal::LOCAL_USER,
                            kind: oath_core::principal::PrincipalKind::User,
                            display_name: None,
                            tenant_scope: None,
                            status: oath_core::principal::PrincipalStatus::Active,
                            created_at: clock.now(),
                        },
                    ))],
                )
                .unwrap();
            Self {
                _dir: dir,
                db,
                writer,
                clock,
                ids,
                turn_id,
                integration_id,
            }
        }

        fn next<T: oath_core::ids::TypedId>(&self) -> T {
            (&self.ids as &dyn IdSource).next()
        }

        fn store(&self) -> SqliteEventStore {
            SqliteEventStore::from_writer(&self.writer)
        }

        fn commit(
            &self,
            stream: StreamRef,
            payload: DomainEvent,
            caused_by: Option<EventId>,
            mutations: Vec<StateMutation>,
        ) -> EventEnvelope {
            let mut builder = NewEvent::builder(stream, self.clock.now(), payload);
            if let Some(cause) = caused_by {
                builder = builder.caused_by(cause);
            }
            self.writer.commit(builder.build(), mutations).unwrap()
        }

        /// The call's request of `operation_id`, its operation `REQUESTED`.
        fn requested(
            &self,
            operation_id: OperationId,
            caused_by: Option<EventId>,
        ) -> EventEnvelope {
            self.commit(
                StreamRef::turn(self.turn_id),
                DomainEvent::ToolCallRequested(ToolCallRequested {
                    operation_id,
                    tool_name: TOOL.to_owned(),
                    arguments: oath_core::event::ContentRef::inline("{}").unwrap(),
                    place: None,
                }),
                caused_by,
                vec![StateMutation::InsertOperation(Box::new(Operation {
                    id: operation_id,
                    kind: TOOL.to_owned(),
                    principal_id: oath_core::principal::LOCAL_USER,
                    agent_id: None,
                    task_id: None,
                    status: OperationStatus::Requested,
                    idempotency_key: None,
                    recovery_strategy: RecoveryStrategy::QueryThenReconcile,
                    input_ref: None,
                    output_ref: None,
                    requested_at: self.clock.now(),
                    started_at: None,
                    finished_at: None,
                    error: None,
                    dispatched_at: None,
                    resolution: None,
                    resolved_by: None,
                    resolved_at: None,
                }))],
            )
        }

        fn signed_in(&self) -> EventEnvelope {
            self.commit(
                StreamRef::extension(self.integration_id),
                DomainEvent::IntegrationSignedIn(IntegrationSignedIn {
                    extension_id: self.integration_id,
                    issuer: "https://auth.example.com".to_owned(),
                    scopes: Vec::new(),
                    expires_at: None,
                    signed_in_by: oath_core::principal::LOCAL_USER,
                }),
                None,
                Vec::new(),
            )
        }

        fn held(&self, operation_id: OperationId) -> EventEnvelope {
            self.commit(
                StreamRef::turn(self.turn_id),
                DomainEvent::IntegrationSignInRequested(IntegrationSignInRequested {
                    integration_id: self.integration_id,
                    operation_id,
                    turn_id: self.turn_id,
                    agent_id: self.next(),
                    tool: TOOL.to_owned(),
                    from_code: true,
                }),
                None,
                Vec::new(),
            )
        }

        fn failed(&self, operation_id: OperationId) -> EventEnvelope {
            self.commit(
                StreamRef::operation(operation_id),
                DomainEvent::OperationFailed(OperationFailed {
                    operation_id,
                    status: OperationStatus::Failed,
                    error: "refused".to_owned(),
                }),
                None,
                vec![StateMutation::SetOperationStatus {
                    operation_id,
                    status: OperationStatus::Failed,
                    error: Some("refused".to_owned()),
                }],
            )
        }

        fn events(&self) -> Vec<EventEnvelope> {
            use oath_store::EventStore as _;
            self.store()
                .read(&oath_store::EventQuery::default())
                .unwrap()
        }

        fn since(&self, hold: &EventEnvelope) -> GlobalSeq {
            code_hold_since(&self.store(), &self.events(), hold).unwrap()
        }

        fn running_turn(&self) -> Turn {
            Turn {
                id: self.turn_id,
                session_id: self.next(),
                task_id: None,
                root_agent_id: self.next(),
                agent_id: None,
                status: TurnStatus::Running,
                started_at: Timestamp::UNIX_EPOCH,
                completed_at: None,
                trigger_event_id: self.next(),
                intent: None,
                budget_id: None,
            }
        }

        fn listed(&self) -> Vec<OperationId> {
            code_held_calls(
                &self.db,
                &self.store(),
                &self.running_turn(),
                &self.events(),
            )
            .unwrap()
            .into_iter()
            .map(|call| call.operation_id)
            .collect()
        }
    }

    // A sign-in counts for a call from code from its request at its first hold,
    // so one committed between finding the need and the hold wakes it; from the
    // sign-in that woke it, when it is held again, so one sign-in never wakes
    // it twice; and, for an operation held in place of one its server refused,
    // from where the refused one's sending began, so a sign-in while that
    // request was in flight wakes it.
    #[test]
    fn a_code_holds_sign_in_counts_from_its_request_and_after_every_sign_in_already_spent() {
        let ledger = Ledger::new();
        let first: OperationId = ledger.next();
        let before = ledger.signed_in();
        let request = ledger.requested(first, None);
        let raced = ledger.signed_in();
        let hold = ledger.held(first);
        assert_eq!(ledger.since(&hold), request.global_seq);
        assert!(before.global_seq < request.global_seq && raced.global_seq < hold.global_seq);

        let again = ledger.held(first);
        assert_eq!(
            ledger.since(&again),
            raced.global_seq,
            "held again, after the sign-in that woke it"
        );
        let woke_again = ledger.signed_in();
        let refused = ledger.failed(first);
        let replacement: OperationId = ledger.next();
        let replaced = ledger.requested(replacement, Some(refused.id));
        let in_its_place = ledger.held(replacement);
        assert_eq!(
            ledger.since(&in_its_place),
            woke_again.global_seq,
            "in its place, from where the refused one's sending began"
        );
        assert!(replaced.global_seq < in_its_place.global_seq);

        // A refused operation never held: from its own request.
        let ledger = Ledger::new();
        let first: OperationId = ledger.next();
        let request = ledger.requested(first, None);
        let refused = ledger.failed(first);
        let replacement: OperationId = ledger.next();
        ledger.requested(replacement, Some(refused.id));
        let in_its_place = ledger.held(replacement);
        assert_eq!(ledger.since(&in_its_place), request.global_seq);
    }

    // The snapshot counts a sign-in from where the execution's wait does, so a
    // call from code whose integration was signed in to between its request and
    // its hold is not listed as waiting, while one with no such sign-in is.
    #[test]
    fn a_call_from_code_signed_in_for_between_its_request_and_its_hold_is_not_listed_as_waiting() {
        let ledger = Ledger::new();
        let call: OperationId = ledger.next();
        ledger.signed_in();
        ledger.requested(call, None);
        ledger.held(call);
        assert_eq!(ledger.listed(), [call], "a sign-in before its request");

        let ledger = Ledger::new();
        let call: OperationId = ledger.next();
        ledger.requested(call, None);
        ledger.signed_in();
        ledger.held(call);
        assert!(ledger.listed().is_empty());
    }
}
