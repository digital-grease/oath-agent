//! Building the projection a client attaches to.
//!
//! Describe the same object from two sides, a field added to one belongs in the
//! other. What a snapshot is *not* is the event history: it is enough to render,
//! and the history is reached by replay from the cursor it carries.
//!
//! # Read the cursor first
//!
//! The order below is the whole correctness argument for "continuous history".
//! The cursor is read *before* the state, so anything committed while the
//! snapshot is being built lands after the cursor and is replayed or delivered
//! live. Reading it afterwards would open a window in which an event is neither
//! in the state nor after the cursor, and the client would never see it.
//! Duplication is the safe direction, already requires a client to render
//! completion state idempotently.

use std::sync::Arc;

use oath_core::event::{DomainEvent, GlobalSeq};
use oath_core::ids::{SessionId, TaskId};
use oath_core::session::TurnStatus;
use oath_core::task::TaskStatus;
use oath_protocol::cursor::EventCursor;
use oath_protocol::dto::{
    AgentSummary, CurrentRoute, PendingApproval, RoutePinSummary, SessionSnapshot, SessionSummary,
    TaskSummary, UsageSummary,
};
use oath_store::repository::{agent as agent_repo, session as session_repo, task as task_repo};
use oath_store::{Database, EventQuery, EventStore};

use crate::error::{DaemonError, DaemonResult};

/// Build the attach projection for one session.
///
/// List ten things a snapshot carries, and this builds each: the session, its
/// root task, the tasks in flight, its agents, usage, its pending approvals,
/// the results of children no turn has joined yet, the current route with any
/// pin, its processes that have not ended and the questions its root put to its
/// person, and the cursor. A process is shown by its identity, the agent and
/// the call that started it, its lifecycle class and its start, never by its
/// command line, environment or sandbox, which is why `process.started` and
/// `process.ended` stay withheld. Pending approvals waited for the approval
/// path, which built. The route is shown by its model's configured name and its
/// provider, never by its deployment.
///
/// # Errors
///
/// Returns [`DaemonError::SessionNotFound`] if there is no such session, and
/// [`DaemonError::Store`] if the records cannot be read.
pub fn build(
    db: &Arc<Database>,
    events: &dyn EventStore,
    artifacts: &dyn oath_store::artifact::ArtifactStore,
    session_id: SessionId,
    state_dir: Option<&std::path::Path>,
    now: oath_core::Timestamp,
) -> DaemonResult<SessionSnapshot> {
    // First, per the module note.
    let cursor = session_head(events, session_id)?;

    let reader = db.reader()?;
    let session =
        session_repo::get(&reader, session_id)?.ok_or(DaemonError::SessionNotFound(session_id))?;

    let mut progress = None;
    let root_task = match session.current_task_id {
        Some(task_id) => match (
            task_repo::get(&reader, task_id)?,
            task_repo::get_state(&reader, task_id)?,
        ) {
            (Some(task), Some(state)) => {
                progress = Some(oath_protocol::dto::ProgressSummary::from_domain(&state));
                Some(task_summary(db, &task, &state)?)
            }
            _ => None,
        },
        None => None,
    };

    let mut active_tasks = Vec::new();
    for task in task_repo::list_for_session(&reader, session_id)? {
        let Some(state) = task_repo::get_state(&reader, task.id)? else {
            continue;
        };
        if is_in_flight(state.status) {
            active_tasks.push(task_summary(db, &task, &state)?);
        }
    }

    // Both list the session's agents: the root and its children, ended ones
    // included, with their status and lineage.
    let agents = agent_repo::list_for_session(&reader, session_id)?
        .iter()
        .map(|agent| {
            let profile = agent_repo::get_profile(&reader, agent.profile_id)?;
            let task = task_repo::get(&reader, agent.task_id)?;
            Ok(AgentSummary::from_domain(agent).given(
                profile.map(|profile| profile.name),
                task.map(|task| oath_runtime::inspect::first_words(&task.objective)),
                own_folder(db, state_dir, agent.workspace_id)?,
            ))
        })
        .collect::<DaemonResult<_>>()?;

    // The most recent turn that has not reached a terminal state, not the first
    // one whose row says RUNNING. A turn a lost process left running is
    // reconciled only by recovery at a host's start, so before then the oldest
    // match can be a dead turn that would be reported as current for the rest
    // of the session's life. WAITING counts: it is a live state, and a turn
    // waiting on an approval is the session's current turn.
    let current_turn = session_repo::list_turns(&reader, session_id)?
        .into_iter()
        .rev()
        .find(|turn| matches!(turn.status, TurnStatus::Running | TurnStatus::Waiting));
    let current_turn_id = current_turn.as_ref().map(|turn| turn.id);

    let route_pin = session
        .route_pin
        .as_ref()
        .map(|pin| {
            RoutePinSummary::from_domain(pin).ok_or_else(|| oath_store::StoreError::CorruptRow {
                table: "sessions",
                column: "route_pin",
                message: "a provider pin names no provider kind".to_owned(),
            })
        })
        .transpose()?;
    let route = oath_runtime::inspect::current_route(db, session_id)?.map(|(model, provider)| {
        CurrentRoute {
            model,
            provider: provider.into(),
        }
    });

    // The hold its task is under, when a daemon at its start did not
    // continue its interrupted task by itself: the shell says why, and that
    // `:resume` continues it.
    let mut summary = SessionSummary::from_domain(&session).in_workspace(
        oath_store::repository::workspace::of_session(&reader, session_id)?
            .and_then(|w| w.host_path),
    );
    summary.held = oath_runtime::interruption::held_now(db, events, session_id)?
        .as_ref()
        .map(oath_protocol::dto::HeldTask::from_domain);

    // As it was at the cursor, so that what a client counts of the calls after it is the rest.
    let (usage, context) = usage_for(db, events, session_id, session.root_agent_id, Some(cursor))?;
    let mut before = None;
    for earlier in oath_store::repository::restore::goes_on_from(&reader, session_id)? {
        let (used, _) = usage_for(db, events, earlier, None, None)?;
        before.get_or_insert_with(UsageSummary::default).add(&used);
    }
    Ok(SessionSnapshot {
        // The folder it works in, which an editor reopening it is shown.
        session: summary,
        root_task,
        progress,
        active_tasks,
        agents,
        current_turn_id,
        turn_waits: current_turn.map(|turn| turn.status == TurnStatus::Waiting),
        turn_allocation: turn_allocation(db, events, &session, current_turn_id)?,
        usage,
        pending_approvals: oath_store::repository::approval::list_pending_for_session(
            &reader, session_id,
        )?
        .iter()
        .map(|request| pending_approval(db, events, request))
        .collect::<DaemonResult<_>>()?,
        pending_memory_questions: pending_memory_questions(db, session_id)?,
        unread_results: oath_runtime::inspect::unread_results(db, events, session_id)?
            .iter()
            .filter_map(oath_protocol::dto::AgentResultSummary::from_domain)
            .collect(),
        program_tasks: oath_runtime::inspect::program_tasks(db, events, session_id, Some(now))?
            .iter()
            .map(|found| {
                Ok(oath_protocol::dto::ProgramTaskSummary {
                    folder: own_folder(db, state_dir, found.task.workspace_id)?,
                    ..program_task_summary(found)
                })
            })
            .collect::<DaemonResult<_>>()?,
        changesets: oath_runtime::inspect::session_changesets(db, session_id)?
            .into_iter()
            .map(
                |(changeset, made_by, verified)| oath_protocol::dto::PendingChangeset {
                    changeset_id: changeset.id,
                    status: changeset.status.into(),
                    made_by: made_by.agent_id,
                    program_task_id: made_by.program_task_id,
                    verified,
                },
            )
            .collect(),
        route,
        route_pin,
        // The session's own level; a host's default is the server's to add.
        reasoning: oath_protocol::dto::ReasoningSummary::in_effect(
            session.reasoning.as_ref(),
            None,
        ),
        speed: session.speed.map(|own| own.speed.into()),
        unknown_operations: oath_runtime::inspect::unknown_operations(
            db,
            events,
            artifacts,
            Some(session_id),
        )?
        .into_iter()
        .map(|unknown| oath_protocol::dto::UnknownOperationSummary {
            operation_id: unknown.operation_id,
            kind: unknown.kind,
            tool: unknown.tool,
            target: unknown.target,
            started_at: unknown.started_at,
            reason: unknown.reason,
        })
        .collect(),
        processes: oath_store::repository::process::list_unended_for_session(&reader, session_id)?
            .iter()
            .filter_map(oath_protocol::dto::RunningProcess::from_domain)
            .collect(),
        pending_questions: oath_store::repository::person_question::list_pending_for_session(
            &reader, session_id,
        )?
        .iter()
        .map(oath_protocol::dto::PendingQuestion::from_domain)
        .collect(),
        // The runtime's to read, its waits being its own: filled by the
        // caller.
        pending_sign_ins: Vec::new(),
        unaccepted_instructions: Vec::new(),
        // Read with the runtime's instruction names: filled by the caller.
        untrusted_instructions: Vec::new(),
        editor_servers: Vec::new(),
        usage_before: before,
        context,
        held_back_tools: Vec::new(),
        // For a session a restore archived, the session that continues it,
        // read from the restore journals through the line, absent past a
        // deleted session.
        continued_in: oath_runtime::restores::continues_in(db, session_id)?,
        cursor,
    })
}

/// The folder of its own that the worker in `workspace` has, a copy of its person's, as this host's state directory
/// `state_dir` holds it: none for one that works in the session's, or of a host that keeps none.
///
/// # Errors
///
/// Returns the store's error.
pub fn own_folder(
    db: &Database,
    state_dir: Option<&std::path::Path>,
    workspace: Option<oath_core::ids::WorkspaceId>,
) -> DaemonResult<Option<String>> {
    let (Some(state), Some(id)) = (state_dir, workspace) else {
        return Ok(None);
    };
    let found = oath_store::repository::workspace::get(&db.reader()?, id)?;
    Ok(found.filter(|found| !found.is_root()).map(|found| {
        let at = oath_execution::isolation::workspace_directory(state, &found);
        at.to_string_lossy().into_owned()
    }))
}

/// What the worker of the task `id` was given to do.
///
/// # Errors
///
/// Returns the store's error.
pub fn assignment(
    db: &Database,
    id: oath_core::ids::TaskId,
) -> DaemonResult<Option<oath_protocol::dto::AssignmentSummary>> {
    Ok(task_repo::get(&db.reader()?, id)?
        .map(|task| oath_protocol::dto::AssignmentSummary::from_domain(&task)))
}

/// A task given to an agent program as a client is shown it: the one projection
/// of it, the snapshot's and `oath agents list`'s.
#[must_use]
pub fn program_task_summary(
    found: &oath_runtime::inspect::ProgramTaskInspection,
) -> oath_protocol::dto::ProgramTaskSummary {
    use oath_protocol::dto::{ProgramQuestionSummary, ProgramTaskState, ProgramTaskSummary};
    let task = &found.task;
    ProgramTaskSummary {
        program_task_id: task.id,
        task_id: task.task_id,
        program: found.program.clone(),
        given_by: task.requested_by_agent_id,
        role: task.role.into(),
        objective: found.objective.clone(),
        folder: None,
        state: match (task.ending, task.pause) {
            (Some(ending), _) => ending.into(),
            (None, Some(_)) => ProgramTaskState::Paused,
            (None, None) if task.is_running() => ProgramTaskState::Running,
            (None, None) => ProgramTaskState::Waiting,
        },
        pause: task.pause.map(Into::into),
        questions: found
            .questions
            .iter()
            .map(|question| ProgramQuestionSummary {
                message_id: question.id,
                body: question.body.clone(),
                asked_at: question.created_at,
            })
            .collect(),
        model: task.model.clone(),
        effort: task.effort.clone(),
        continues: task.continues,
        doing: found.doing.clone(),
        worked_ms: task.worked_ms,
        limits: task.limits.into(),
        used: task.report.as_ref().map(Into::into),
        created_at: task.created_at,
        ended_at: task.ended_at,
        summary: found.unread.as_ref().map(|result| result.summary.clone()),
        artifact_id: found.unread.as_ref().map(|result| result.artifact_id),
    }
}

/// One question as a client is shown it: the extension that asked, by its
/// identity, the taint it is asked for, with its source, what its call sends,
/// its operation's recorded arguments joined, and what each answer it offers
/// reaches. The one projection of a question from the store: the snapshot's,
/// `oath session show`'s and `approval.inspect`'s.
///
/// # Errors
///
/// Returns the store's error if a record cannot be read.
pub fn pending_approval(
    db: &Database,
    events: &dyn EventStore,
    request: &oath_core::capability::ApprovalRequest,
) -> DaemonResult<PendingApproval> {
    let reader = db.reader()?;
    let extension = request
        .extension_id
        .map(|id| oath_store::repository::extension::get(&reader, id))
        .transpose()?
        .flatten();
    let taint = request
        .taint
        .map(|kind| oath_store::repository::taint::get(&reader, request.task_id, kind))
        .transpose()?
        .flatten();
    let source = taint
        .as_ref()
        .and_then(|taint| taint.source.integration())
        .map(|id| oath_store::repository::extension::get(&reader, id))
        .transpose()?
        .flatten();
    drop(reader);
    let program = oath_runtime::inspect::program_of(db, request.task_id)?;
    let requested = request
        .operation_id
        .map(|operation| requested_call(db, events, operation))
        .transpose()?
        .flatten();
    let shown = PendingApproval::from_domain_with(request, extension.as_ref())
        .with_taint(request, taint.as_ref(), source.as_ref())
        .with_arguments(request, requested.as_ref());
    let shown = PendingApproval {
        program_task_id: program.map(|whose| whose.program_task_id),
        ..shown
    };
    // What each answer reaches, the standing rule's scope read by the
    // function the approval desk makes that rule. A scope that cannot be read
    // leaves the reach absent, and a client then offers no answer but `deny`,
    // rather than one it cannot describe.
    Ok(
        match oath_execution::approval::standing_scope(db, &request.resource_scope) {
            Ok(standing) => shown.with_reach(request, &standing, extension.as_ref()),
            Err(error) => {
                tracing::warn!(%error, "a question's reach could not be read");
                shown
            }
        },
    )
}

/// The `tool.call.requested` of `operation_id`, which holds what its call
/// sends, if the ledger records one: an operation no call asked for, a
/// person's publish, has none.
///
/// # Errors
///
/// Returns the store's error if the ledger cannot be read.
pub fn requested_call(
    db: &Database,
    events: &dyn EventStore,
    operation_id: oath_core::ids::OperationId,
) -> DaemonResult<Option<oath_core::event::ToolCallRequested>> {
    let Some(id) = oath_store::repository::operation::request_event(&db.reader()?, operation_id)?
    else {
        return Ok(None);
    };
    Ok(events.read_one(id)?.and_then(|event| match event.payload {
        DomainEvent::ToolCallRequested(requested) => Some(requested),
        _ => None,
    }))
}

/// The session's scope questions still waiting for the person, each with
/// what they asked to be remembered.
fn pending_memory_questions(
    db: &Database,
    session_id: SessionId,
) -> DaemonResult<Vec<oath_protocol::dto::PendingMemoryQuestion>> {
    use oath_store::repository::memory as memory_repo;
    let reader = &db.reader()?;
    let mut out = Vec::new();
    for question in memory_repo::pending_questions(reader, session_id)? {
        let content = memory_repo::get_proposal(reader, question.proposal_id)?
            .map(|p| p.proposed_content)
            .unwrap_or_default();
        out.push(oath_protocol::dto::PendingMemoryQuestion {
            question_id: question.id,
            content,
            asked_at: question.asked_at,
        });
    }
    Ok(out)
}

/// The project instruction files of `session_id`'s folder that changed
/// while an agent of this host could have written them, not accepted since,
/// while the folder is trusted: never their text, and the characters no person
/// can see that the content held back holds, read from the content the host
/// kept in `artifacts`.
///
/// # Errors
///
/// Returns the store's error if the records cannot be read.
pub fn unaccepted_instructions(
    db: &Database,
    artifacts: &dyn oath_store::artifact::ArtifactStore,
    clock: &dyn oath_core::time::Clock,
    session_id: SessionId,
) -> DaemonResult<Vec<oath_protocol::dto::UnacceptedInstruction>> {
    let Some(root) = oath_store::repository::workspace::of_session(&db.reader()?, session_id)?
    else {
        return Ok(Vec::new());
    };
    let folder = root.host_path.clone().unwrap_or_default();
    Ok(oath_runtime::instructions::unaccepted(db, clock, &root)?
        .into_iter()
        .map(|file| oath_protocol::dto::UnacceptedInstruction {
            // What it holds that no person can see, named for the person
            // who reviews it before accepting.
            invisible: oath_runtime::instructions::invisible_in_held(
                artifacts,
                std::path::Path::new(&folder),
                &file,
            )
            .into_iter()
            .map(oath_core::text::code_point)
            .collect(),
            folder: folder.clone(),
            path: file.path,
            digest: file.digest.to_string(),
            read_at: file.read_at,
        })
        .collect())
}

/// The tools `session_id`'s agents selected that are held back, their server
/// having changed them since a person accepted them or listed them.
///
/// # Errors
///
/// Returns the store's error if the records cannot be read.
pub fn held_back_tools(
    db: &Database,
    session_id: SessionId,
) -> DaemonResult<Vec<oath_protocol::dto::HeldBackTool>> {
    Ok(
        oath_runtime::extensions::held_back_in_session(db, session_id)?
            .into_iter()
            .map(|held| oath_protocol::dto::HeldBackTool {
                integration_id: held.integration_id,
                integration: held.integration,
                tool: held.tool,
                local_name: held.local_name,
                digest: held.digest.to_string(),
            })
            .collect(),
    )
}

/// A server an editor offered, as its session's person is told of it: what it is and what it is given,
/// by name, and nothing of what a variable or a header holds.
#[must_use]
pub fn offered_server(
    of: oath_runtime::extensions::OfferedServer,
) -> oath_protocol::command::OfferedServerEntry {
    use oath_protocol::command::{GivenVariable, NotGiven};
    let shown = |paths: Vec<std::path::PathBuf>| -> Vec<String> {
        (paths.into_iter())
            .map(|path| path.to_string_lossy().into_owned())
            .collect()
    };
    let (record, refused) = match of.outcome {
        Ok(record) => (Some(record), None),
        Err(why) => (None, Some(why)),
    };
    let run = of.run;
    oath_protocol::command::OfferedServerEntry {
        name: of.name,
        extension_id: record.as_ref().map(|record| record.id),
        digest: (record.as_ref()).map(|record| record.identity.digest.to_string()),
        takes_part: (record.as_ref()).is_some_and(oath_core::extension::Extension::takes_part),
        refused,
        called: of.called,
        command: of.command,
        url: of.url,
        program: (run.as_ref()).map(|run| run.program.to_string_lossy().into_owned()),
        sees: run
            .as_ref()
            .map(|run| shown(run.folders.clone()))
            .unwrap_or_default(),
        toolchains: of.toolchains,
        runs_of_folder: (run.as_ref())
            .map(|run| run.of_project.clone())
            .unwrap_or_default(),
        loads_from_folder: (run.as_ref())
            .map(|run| run.loads_of_project.clone())
            .unwrap_or_default(),
        by_the_folder: (run.as_ref())
            .and_then(oath_runtime::editor_servers::RunFrom::by_the_folder),
        names: run
            .as_ref()
            .map(|run| shown(run.names.clone()))
            .unwrap_or_default(),
        secret: (run.as_ref())
            .map(|run| {
                let mut all = shown(run.secret.clone());
                all.extend(run.secret_of_project.iter().cloned());
                all
            })
            .unwrap_or_default(),
        hidden: run
            .map(|run| {
                (run.hidden.into_iter())
                    .map(|(path, why)| NotGiven {
                        what: path.to_string_lossy().into_owned(),
                        why,
                    })
                    .collect()
            })
            .unwrap_or_default(),
        variables: (of.variables.into_iter())
            .map(|(name, chooses_code)| GivenVariable { name, chooses_code })
            .collect(),
        left_out: (of.left_out.into_iter())
            .map(|(what, why)| NotGiven { what, why })
            .collect(),
        reach: of.reach.map(Into::into),
        runs: of.runs,
        failed: of.started.and_then(|start| match start {
            oath_runtime::gateway::Start::Failed(why) => Some(why),
            oath_runtime::gateway::Start::Ran => None,
        }),
    }
}

/// A call waiting for its person's sign-in, as a client is shown it: never a
/// token.
#[must_use]
pub fn pending_sign_in(pending: oath_runtime::PendingSignIn) -> oath_protocol::dto::PendingSignIn {
    oath_protocol::dto::PendingSignIn {
        integration_id: pending.integration_id,
        integration: pending.integration,
        url: pending.url,
        issuer: pending.issuer,
        scopes: pending.scopes,
        operation_id: pending.operation_id,
        tool: pending.tool,
        agent_id: pending.agent_id,
        turn_id: pending.turn_id,
        requested_at: pending.requested_at,
        from_code: pending.from_code,
    }
}

/// Whether a task counts as in flight for the snapshot's `active_tasks`.
///
/// Written as a match so that a status added is a compile error here rather
/// than a silent classification.
///
/// `CREATED` is excluded. Defines it as "recorded but not yet queued", so a
/// task in it is not in flight by the document's own words, and including it
/// made a session that had been created and never prompted report its root task
/// as active — in a field that already carries it as `root_task`.
const fn is_in_flight(status: TaskStatus) -> bool {
    match status {
        TaskStatus::Queued
        | TaskStatus::Assigned
        | TaskStatus::Running
        | TaskStatus::Waiting
        | TaskStatus::Blocked => true,
        TaskStatus::Created
        | TaskStatus::Completed
        | TaskStatus::Failed
        | TaskStatus::Cancelled => false,
    }
}

/// The public cursor for a session's most recent durable event.
///
/// The *session's* head rather than the ledger's: a cursor is handed back on the
/// next attach and resolved against this session's events, so a position drawn
/// from another session's activity would be a number this session's history
/// cannot explain.
fn session_head(events: &dyn EventStore, session_id: SessionId) -> DaemonResult<EventCursor> {
    let mut highest = None;
    let mut after: Option<GlobalSeq> = None;
    // `EventQuery::limit` returns the *first* N in committed order, so the head
    // is found by walking forward rather than by asking for the last one. The
    // store's own cost note records that a tail-ordered read is the API change
    // this wants; until then, batching keeps the read bounded.
    loop {
        let mut query = EventQuery::for_session(session_id).limit(BATCH);
        query.after_global_seq = after;
        let batch = events.read(&query)?;
        let Some(last) = batch.last() else {
            break;
        };
        highest = Some(last.global_seq);
        if batch.len() < BATCH as usize {
            break;
        }
        after = highest;
    }
    Ok(highest.map_or(EventCursor::BEGINNING, EventCursor::from_global_seq))
}

/// How many events one read of the ledger asks for.
///
/// **Provisional.** No document fixes a page size. Large enough that an ordinary
/// session's history is one or two reads, small enough that a long-running
/// session does not materialise its whole ledger to answer one attach. The
/// store's own cost note says a tail-ordered read is the API change that would
/// make the paging unnecessary.
const BATCH: u32 = 512;

/// Token and cost totals, summed from the session's own durable record.
///
/// Read from the ledger rather than from `inference_invocations`, because the
/// ledger is what makes authoritative and because an invocation row is reached
/// from a session only through its context manifest. The numbers are the ones
/// the provider reported or the host estimated; this only adds them up. The
/// allocation the session's latest root turn was admitted with, and what it and
/// its children have spent of it; none for a turn recorded before allocations
/// were.
fn turn_allocation(
    db: &Arc<Database>,
    events: &dyn EventStore,
    session: &oath_core::session::Session,
    current: Option<oath_core::ids::TurnId>,
) -> DaemonResult<Option<oath_protocol::dto::TurnAllocationSummary>> {
    let Some(root) = session.root_agent_id else {
        return Ok(None);
    };
    let reader = db.reader()?;
    let Some(turn) = session_repo::list_turns(&reader, session.id)?
        .into_iter()
        .rev()
        .find(|turn| turn.agent_id.is_none_or(|agent| agent == root))
    else {
        return Ok(None);
    };
    let (Some(intent), Some(budget_id)) = (turn.intent, turn.budget_id) else {
        return Ok(None);
    };
    let Some(allocation) = oath_store::repository::budget::get(&reader, budget_id)? else {
        return Ok(None);
    };
    drop(reader);
    let all = events.read(&EventQuery::for_session(session.id))?;
    let spent = oath_runtime::agents::turn_spend(db, &all, root, turn.id)?;
    let ran = oath_runtime::agents::root_running_ms(
        all.iter(),
        turn.id,
        oath_core::time::Clock::now(&oath_core::time::SystemClock),
    );
    Ok(Some(oath_protocol::dto::TurnAllocationSummary {
        turn_id: turn.id,
        intent: intent.into(),
        current: current == Some(turn.id),
        max_model_calls: allocation.limits.max_calls,
        model_calls: spent.model_calls,
        max_tool_calls: allocation.limits.max_tool_calls,
        tool_calls: spent.tool_calls,
        max_running_seconds: allocation.limits.max_wall_time_ms.map(|ms| ms / 1000),
        running_seconds: ran / 1000,
    }))
}

/// What every agent of the session used, and how full `root`'s window was at its last call, as far as
/// `until`, where that is given.
fn usage_for(
    db: &Database,
    events: &dyn EventStore,
    session_id: SessionId,
    root: Option<oath_core::ids::AgentId>,
    until: Option<EventCursor>,
) -> DaemonResult<(UsageSummary, Option<oath_protocol::dto::ContextFillSummary>)> {
    let mut usage = UsageSummary::default();
    let mut last_call = None;
    let mut after: Option<GlobalSeq> = None;
    loop {
        let mut query = EventQuery::for_session(session_id).limit(BATCH);
        query.after_global_seq = after;
        let batch = events.read(&query)?;
        let Some(last) = batch.last() else {
            break;
        };
        let count = batch.len();
        after = Some(last.global_seq);
        for envelope in batch {
            if until.is_some_and(|until| {
                until.is_before(EventCursor::from_global_seq(envelope.global_seq))
            }) {
                break;
            }
            if let DomainEvent::InferenceInvocationCompleted(completed) = &envelope.payload {
                usage.cut_short += u64::from(may_have_cost_more(completed));
                add_completed(&mut usage, completed);
                let sent = completed.usage.contributed(Some(completed.finish_reason));
                if sent && envelope.agent_id == root {
                    last_call = Some(completed.clone());
                }
            }
        }
        if count < BATCH as usize {
            break;
        }
    }
    let context = match last_call {
        Some(completed) => oath_runtime::usage::window_of(db, completed.invocation_id)
            .map_err(DaemonError::Store)?
            .and_then(|limit| oath_protocol::window_of(&completed, limit)),
        None => None,
    };
    Ok((usage, context))
}

/// Whether a call may have been billed more than its usage says: one cut short, as its record has it, or, of
/// those recorded before that was kept, one that ended with no answer and no word from its provider that it
/// would not give one.
fn may_have_cost_more(completed: &oath_core::event::InferenceInvocationCompleted) -> bool {
    use oath_core::inference::{Billing, RetryReason as Why};
    match completed.billing {
        Some(billing) => billing == Billing::AtMost,
        None => {
            !(completed.usage).contributed(Some(completed.finish_reason))
                && matches!(
                    completed.error_class,
                    None | Some(Why::Network | Why::Timeout | Why::Cancelled | Why::Unknown)
                )
        }
    }
}

/// One completed invocation's usage added to a session's total; nothing for
/// one that contributed nothing.
fn add_completed(
    usage: &mut UsageSummary,
    completed: &oath_core::event::InferenceInvocationCompleted,
) {
    // An invocation cancelled or failed before the provider answered
    // carries no usage and contributed nothing: partial output is not final,
    // and counting it would also drag `provider_reported` false for the whole
    // session, because a completion nobody made cannot have been reported.
    if !completed.usage.contributed(Some(completed.finish_reason)) {
        return;
    }
    // Whether the total has a price, as a turn's is decided.
    let this = oath_core::session::Priced::of(&completed.usage);
    usage.priced = Some(
        usage
            .priced
            .map_or(this, |so_far| {
                oath_core::session::Priced::from(so_far).and(this)
            })
            .into(),
    );
    usage.input_tokens += completed.usage.input_tokens;
    usage.cached_input_tokens += completed.usage.cached_input_tokens.unwrap_or(0);
    usage.cache_write_tokens += completed.usage.cache_write_tokens.unwrap_or(0);
    usage.output_tokens += completed.usage.output_tokens;
    usage.reasoning_tokens += completed.usage.reasoning_tokens.unwrap_or(0);
    usage.thinking_tokens += completed.usage.thinking_tokens.unwrap_or(0);
    // An optional figure means *not reported*, not zero, and
    // `provider_reported` is what keeps a provider that reports nothing
    // distinguishable from one that reports zero. Summing `unwrap_or(0)` into a
    // plain total would erase both, so the total stays absent until something
    // reports one, and the flag holds only if every contributing invocation
    // reported.
    if let Some(cost) = completed.usage.cost_micros {
        usage.cost_micros = Some(usage.cost_micros.unwrap_or(0) + cost);
    }
    usage.provider_reported = usage.invocations == 0 && completed.usage.provider_reported
        || usage.provider_reported && completed.usage.provider_reported;
    usage.invocations += 1;
}

/// A task and its execution state, projected together.
///
/// Takes the database rather than an open connection: splits the two records, a
/// client asking "what is this task and how is it going" wants both, and the
/// app layer has no business naming a SQLite type to get them.
///
/// # Errors
///
/// Returns [`DaemonError::Store`] if the records cannot be read.
pub fn summarize_task(db: &Arc<Database>, task_id: TaskId) -> DaemonResult<Option<TaskSummary>> {
    let reader = db.reader()?;
    let Some(task) = task_repo::get(&reader, task_id)? else {
        return Ok(None);
    };
    let Some(state) = task_repo::get_state(&reader, task_id)? else {
        return Ok(None);
    };
    Ok(Some(task_summary(db, &task, &state)?))
}

/// `task` as a client sees it, with its taints: each naming its private
/// integration by its name while its record is known.
///
/// # Errors
///
/// Returns the store's error.
pub fn task_summary(
    db: &Database,
    task: &oath_core::task::Task,
    state: &oath_core::task::TaskState,
) -> Result<TaskSummary, oath_store::StoreError> {
    let reader = db.reader()?;
    let mut taints = Vec::new();
    for taint in oath_store::repository::taint::for_task(&reader, task.id)? {
        let source = (taint.source.integration())
            .map(|id| oath_store::repository::extension::get(&reader, id))
            .transpose()?
            .flatten();
        taints.push(oath_protocol::dto::TaskTaintSummary::from_domain(
            &taint,
            source.as_ref(),
        ));
    }
    Ok(TaskSummary::from_domain(task, state).with_taints(taints))
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::inference::{Billing, FinishReason, RetryReason, Usage};

    fn completed(
        usage: Usage,
        finish_reason: FinishReason,
    ) -> oath_core::event::InferenceInvocationCompleted {
        oath_core::event::InferenceInvocationCompleted {
            invocation_id: oath_core::ids::InvocationId::generate(),
            finish_reason,
            usage,
            structured_output_mechanism: None,
            error_class: None,
            reasoning_carried: None,
            billing: None,
            goes_on: false,
        }
    }

    // A session's total keeps what a provider's cache read and wrote beside its
    // fresh input, as a turn's own usage does, so a client attaching says what
    // was sent; a figure not reported adds nothing, and a call that contributed
    // nothing adds nothing at all.
    #[test]
    fn a_sessions_total_keeps_what_a_cache_read_and_wrote() {
        let mut usage = UsageSummary::default();
        add_completed(
            &mut usage,
            &completed(
                Usage {
                    input_tokens: 117,
                    output_tokens: 4,
                    cache_write_tokens: Some(9_800),
                    provider_reported: true,
                    ..Usage::default()
                },
                FinishReason::Stop,
            ),
        );
        add_completed(
            &mut usage,
            &completed(
                Usage {
                    input_tokens: 10,
                    output_tokens: 2,
                    cached_input_tokens: Some(9_800),
                    provider_reported: true,
                    ..Usage::default()
                },
                FinishReason::Stop,
            ),
        );
        add_completed(
            &mut usage,
            &completed(
                Usage {
                    cached_input_tokens: Some(50),
                    ..Usage::default()
                },
                FinishReason::Cancelled,
            ),
        );
        assert_eq!(
            (
                usage.input_tokens,
                usage.cached_input_tokens,
                usage.cache_write_tokens,
                usage.invocations,
            ),
            (127, 9_800, 9_800, 2)
        );
        assert_eq!(usage.sent_tokens(), 19_727);
    }

    // A session's cost is told as the whole of it only where every call's is known: one cut short may have cost
    // more, also one of before that was kept with it, and one its provider refused cost nothing.
    #[test]
    fn a_call_cut_short_may_have_cost_more_whenever_it_was_recorded() {
        use FinishReason::{Cancelled, Error, Stop};
        for (billing, finish, class, written, may) in [
            (Some(Billing::AtMost), Cancelled, None, 0, true),
            (Some(Billing::Reported), Cancelled, None, 7, false),
            (Some(Billing::NotSent), Cancelled, None, 0, false),
            (None, Cancelled, None, 0, true),
            (None, Error, Some(RetryReason::Timeout), 0, true),
            (None, Error, Some(RetryReason::RateLimit), 0, false),
            (None, Stop, None, 7, false),
            (None, Stop, None, 0, false),
        ] {
            let usage = Usage {
                output_tokens: written,
                ..Usage::default()
            };
            let call = oath_core::event::InferenceInvocationCompleted {
                billing,
                error_class: class,
                ..completed(usage, finish)
            };
            assert_eq!(
                may_have_cost_more(&call),
                may,
                "{billing:?} {finish:?} {class:?}"
            );
        }
    }
}
