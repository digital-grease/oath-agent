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
    /// The calls that failed for it, by operation.
    pub operations: Vec<OperationId>,
    /// The sessions whose turns may now go on, to be resumed.
    pub sessions: Vec<SessionId>,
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
/// the wait's, so it is never stranded. None when the turn waits on no sign-in.
pub(crate) fn held_calls(
    db: &Database,
    turn: &Turn,
    events: &[EventEnvelope],
) -> RuntimeResult<Vec<HeldSignInCall>> {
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

/// `by` declines to sign in to `integration_id`, called `name`: each call their
/// waiting turns hold for it, in `session_id` alone when it is given, ends
/// `FAILED`, definitely, since nothing of it was sent, with any answer held for
/// it, and the turn may go on, the agent told by the call's result. A paused
/// session's call is failed now, and its turn goes on when the person resumes
/// it. Read and written through the store alone, so a person's terminal
/// declines as a daemon does.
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
        writer,
        clock,
        &|turn| whole(store, turn),
        by,
        integration_id,
        name,
        session_id,
    )
}

#[allow(clippy::too_many_arguments)]
fn decline(
    db: &Database,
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
    for turn in waiting_turns(db)? {
        if session_id.is_some_and(|id| id != turn.session_id) {
            continue;
        }
        let Some(session) = session_repo::get(&db.reader()?, turn.session_id)? else {
            continue;
        };
        if session.principal_id != by {
            continue;
        }
        let events = events_of(&turn)?;
        let held = held_calls(db, &turn, &events)?;
        let agent_id = turn.agent_id.unwrap_or(turn.root_agent_id);
        let mut last = events
            .iter()
            .rfind(|event| event.turn_id == Some(turn.id))
            .map(|event| event.id);
        for call in held.iter().filter(|c| c.integration_id == integration_id) {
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
            let mut event = attribute(NewEvent::builder(
                StreamRef::operation(call.operation_id),
                clock.now(),
                DomainEvent::OperationFailed(oath_core::event::OperationFailed {
                    operation_id: call.operation_id,
                    status: OperationStatus::Failed,
                    error: why.clone(),
                }),
            ));
            if let Some(cause) = last {
                event = event.caused_by(cause);
            }
            // An answer held for it ends with it, unsent.
            match crate::grants::commit_with_held(
                writer,
                event.build(),
                vec![StateMutation::SetOperationStatus {
                    operation_id: call.operation_id,
                    status: OperationStatus::Failed,
                    error: Some(why.clone()),
                }],
                call.operation_id,
                crate::grants::Held::EndedUnsent,
                clock.now(),
                attribute,
            ) {
                Ok(failed) => {
                    last = Some(failed.id);
                    declined.operations.push(call.operation_id);
                    if !declined.sessions.contains(&turn.session_id) {
                        declined.sessions.push(turn.session_id);
                    }
                }
                // Sent or ended by another meanwhile: not this decline's.
                Err(RuntimeError::Store(oath_store::StoreError::InvalidTransition { .. })) => {}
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
    /// waiting turns, oldest first: what its snapshot lists.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn pending_sign_ins(&self, session_id: SessionId) -> RuntimeResult<Vec<PendingSignIn>> {
        let turns: Vec<Turn> = session_repo::list_turns(&self.db.reader()?, session_id)?
            .into_iter()
            .filter(|turn| turn.status == TurnStatus::Waiting)
            .collect();
        let mut out = Vec::new();
        for turn in turns {
            let events = self.events_for_turn(&turn)?;
            for call in self.held_sign_in_calls(&turn, &events)? {
                let (integration, url, wanted) = self
                    .extensions
                    .as_ref()
                    .and_then(|host| host.sign_in_wanted(call.integration_id))
                    .map_or_else(
                        || {
                            (
                                call.tool.split('.').nth(1).unwrap_or_default().to_owned(),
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
                    integration_id: call.integration_id,
                    integration,
                    url,
                    issuer: wanted.issuer,
                    scopes: wanted.scopes,
                    operation_id: call.operation_id,
                    tool: call.tool,
                    agent_id: turn.agent_id.unwrap_or(turn.root_agent_id),
                    turn_id: turn.id,
                    requested_at: call.requested_at,
                    // A turn's held call: the model's.
                    from_code: false,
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
