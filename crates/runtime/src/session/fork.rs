//! Forking a session from its latest runtime checkpoint.
//!
//! A fork is a new session whose history is a projection over lineage: its
//! parent's events up to the cut, the parent's latest checkpoint's
//! `at_cursor`, then its own. Nothing of the parent's ledger is copied; the
//! readers of a session's history resolve the lineage instead
//! (`oath_store::lineage`).
//!
//! What it starts with:
//!
//! - **A new root agent and task.** The task copies the parent root task's
//!   contract with a new identity, names the task it was forked from in
//!   `forked_from_task_id`, and is recorded with `task.created` saying so. Its
//!   state is the checkpoint's `task_state_artifact`, the state at the cut,
//!   rewritten for its own identity.
//! - **Fresh authority**. Its root's grants are made from current
//!   configuration, as any new session's are; none of the parent's grants or
//!   answers, once or for its task, is carried.
//! - **The person's pin**, copied, recorded on the fork's stream as a pin is.
//! - **Its parent task's taint at the cut**, copied, naming the parent's
//!   task and keeping its source and read
//!   (item 13): the history to the cut is in its context, and the fork asks
//!   before each send outward as its parent would.
//! - **The same folder**, as it is now, not as it was at the cut; its first
//!   turn is told so ([`fork_notice`]).
//! - **Its kernel** starts, at its first execution, from the parent's save
//!   the checkpoint names, its handles checked as any restore checks them
//!   (`crate::kernels`).
//!
//! Not carried: working memory, which ends with its task ("reconstructed as of
//! fork point" is amended); children, running or not; processes; leases;
//! pending questions. Memory is shared by scope, as for any session.

use oath_cognition::context::FragmentSource;
use oath_core::agent::{AgentInstance, AgentLineage, AgentStatus};
use oath_core::checkpoint::LedgerCursor;
use oath_core::context::{ContextAuthority, ContextPriority, FragmentKind, SemanticRole};
use oath_core::event::{DomainEvent, NewEvent, SessionRoutePinned, StreamRef, TaskCreated};
use oath_core::ids::{AgentId, CheckpointId, PrincipalId, SessionId, TaskId};
use oath_core::session::{Session, SessionLifecycle, SessionStatus, TurnStatus};
use oath_core::task::{ContractConstraint, Task, TaskState};
use oath_store::StateMutation;
use oath_store::repository::{
    agent as agent_repo, constraint as constraint_repo, session as session_repo, task as task_repo,
};

use super::{InProcessSessionRuntime, SessionIdentity};
use crate::error::{RuntimeError, RuntimeResult};

/// What a fork made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Forked {
    /// The new session.
    pub session_id: SessionId,
    /// Its root agent.
    pub agent_id: AgentId,
    /// Its root task, copied from the parent's.
    pub task_id: TaskId,
    /// The session it was forked from.
    pub forked_from: SessionId,
    /// The task it was forked from, the parent's root task.
    pub forked_from_task_id: TaskId,
    /// The cut: the parent's last event its history holds.
    pub fork_cursor: LedgerCursor,
    /// The parent's checkpoint it started from.
    pub checkpoint_id: CheckpointId,
}

impl InProcessSessionRuntime {
    /// Fork `parent_id` as `by` from its latest runtime checkpoint.
    ///
    /// Refused for a parent with no checkpoint, and for one with a turn
    /// running or waiting, since its latest checkpoint would not be its
    /// present. An archived parent may be forked: an archive keeps a session
    /// inspectable and checkpoints it once what it held has ended, forking
    /// reads it and schedules nothing of it, and the fork is a session of its
    /// own. A closed one may be too, for the same reason.
    ///
    /// The fork starts from the parent's present, never from an older cut,
    /// which would be rewind. A parent whose last turn ended without its
    /// checkpoint, a host stopped between the two or a write that failed, is
    /// checkpointed at its present first, the checkpoint its quiescent point
    /// would have written; and if that cannot be written, the fork is refused.
    /// Beside that one checkpoint, the parent is only read.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session, and
    /// [`RuntimeError::Refused`] for one that is not `by`'s, has a turn
    /// running or waiting, has no checkpoint, whose present cannot be
    /// checkpointed, or whose checkpoint's task state cannot be read.
    pub fn fork_session(&self, by: PrincipalId, parent_id: SessionId) -> RuntimeResult<Forked> {
        let reader = self.db.reader()?;
        let parent = session_repo::get(&reader, parent_id)?
            .ok_or(RuntimeError::SessionNotFound(parent_id))?;
        if parent.principal_id != by {
            return Err(RuntimeError::Refused(
                "the session is another principal's to fork".to_owned(),
            ));
        }
        if session_repo::list_turns(&reader, parent_id)?
            .iter()
            .any(|turn| matches!(turn.status, TurnStatus::Running | TurnStatus::Waiting))
        {
            return Err(RuntimeError::Refused(
                "a turn of the session is running or waiting, so its latest checkpoint is not its \
                 present; fork it once the turn has ended"
                    .to_owned(),
            ));
        }
        if oath_store::repository::runtime_checkpoint::latest_for_session(&reader, parent_id)?
            .is_none()
        {
            return Err(RuntimeError::Refused(
                "the session has no checkpoint to fork from; it is checkpointed when a turn of \
                 it ends, and when it is paused or archived"
                    .to_owned(),
            ));
        }
        drop(reader);
        // Its latest checkpoint may be older than its present, when its last
        // turn ended and its checkpoint was never written: a host stopped
        // between them, or the write failed. A fork from that cut would
        // silently leave out what came after it, which is rewind, so the
        // present is checkpointed now, as its quiescent point would have been,
        // or the fork is refused. Nothing is written when the latest is at its
        // present already.
        self.write_checkpoint(parent_id).map_err(|error| {
            RuntimeError::Refused(format!(
                "the session's present could not be checkpointed to fork from: {error}"
            ))
        })?;
        let reader = self.db.reader()?;
        let checkpoint =
            oath_store::repository::runtime_checkpoint::latest_for_session(&reader, parent_id)?
                .ok_or(RuntimeError::SessionNotFound(parent_id))?;
        // A turn that began meanwhile moved its present on again.
        if oath_store::repository::runtime_checkpoint::session_cut(&reader, parent_id)?
            .is_some_and(|present| present.global_seq > checkpoint.at_cursor.global_seq)
        {
            return Err(RuntimeError::Refused(
                "the session moved on while it was being forked; fork it once its turn has ended"
                    .to_owned(),
            ));
        }
        let cut_state = super::checkpoint_task_state(self.artifacts.as_ref(), &checkpoint)
            .map_err(|error| {
                RuntimeError::Refused(format!(
                    "the session's latest checkpoint cannot be forked from: {error}"
                ))
            })?
            .ok_or_else(|| {
                RuntimeError::Refused(
                    "the session's latest checkpoint holds no task state to fork from".to_owned(),
                )
            })?;
        let parent_task = task_repo::get(&reader, cut_state.task_id)?
            .ok_or(RuntimeError::TaskNotFound(cut_state.task_id))?;
        let parent_root = parent
            .root_agent_id
            .ok_or(RuntimeError::SessionNotFound(parent_id))?;
        let workspace_id = agent_repo::get_agent(&reader, parent_root)?
            .and_then(|agent| agent.workspace_id)
            .ok_or_else(|| {
                RuntimeError::Configuration(format!("agent {parent_root} has no workspace"))
            })?;
        // The constraints binding the task at the cut, each the parent
        // task's record: a fork's task is another, whose records hold none,
        // so their words are carried into its contract as agreed terms, as a
        // child's inherited constraints are. Each with where it came from: a
        // person's refusal keeps the person's standing in the fork, a policy's
        // does not.
        let carried: Vec<ContractConstraint> =
            constraint_repo::list_for_task(&reader, parent_task.id)?
                .into_iter()
                .filter(|constraint| cut_state.active_constraint_ids.contains(&constraint.id))
                .map(|constraint| constraint.carried())
                .collect();
        drop(reader);

        // The folder the parent works in, as it is now, opened in this process
        // if it was not yet, its policy files read.
        self.roots.get(workspace_id)?;
        let root_definition = self
            .roots
            .profiles(workspace_id)?
            .get(&self.config.root_profile)
            .map(|loaded| loaded.definition.clone())
            .ok_or_else(|| {
                RuntimeError::Configuration("no root profile is in effect".to_owned())
            })?;
        let now = self.clock.now();
        let (profile, new_profile) = crate::profiles::record(
            &self.db,
            self.artifacts.as_ref(),
            &root_definition,
            oath_core::ids::AgentProfileId::generate(),
            now,
        )?;

        let ids = self.writer.ids();
        let session_id: SessionId = ids.next();
        let task_id: TaskId = ids.next();
        let agent_id: AgentId = ids.next();
        let principal_id = parent.principal_id;
        let fork_cursor = checkpoint.at_cursor;
        let session = Session {
            id: session_id,
            principal_id,
            root_agent_id: Some(agent_id),
            status: SessionStatus::Active,
            lifecycle: SessionLifecycle::HostOwned,
            parent_session_id: Some(parent_id),
            fork_cursor: Some(fork_cursor),
            current_task_id: Some(task_id),
            active_worker_id: None,
            created_at: now,
            updated_at: now,
            version: 1,
            // Set by its own event below, as a pin is.
            route_pin: None,
            archived_from: None,
        };
        // A root's budget from this host's configuration, as any new
        // session's root has.
        let budget = oath_core::budget::Budget {
            id: ids.next(),
            owner: oath_core::budget::BudgetOwner::Agent(agent_id),
            parent_budget_id: None,
            limits: self.config.limits.root_budget(),
            created_at: now,
        };
        let mut initial_constraints = parent_task.initial_constraints.clone();
        for term in carried {
            if !initial_constraints
                .iter()
                .any(|kept| kept.text == term.text)
            {
                initial_constraints.push(term);
            }
        }
        // The parent's contract with a new identity, as agreed now: a new
        // contract, at its first version.
        let task = Task {
            id: task_id,
            session_id,
            parent_task_id: None,
            assigned_agent_id: Some(agent_id),
            objective: parent_task.objective.clone(),
            deliverable: parent_task.deliverable.clone(),
            success_criteria: parent_task.success_criteria.clone(),
            initial_constraints,
            capability_request: parent_task.capability_request.clone(),
            context_spec: parent_task.context_spec.clone(),
            workspace_spec: parent_task.workspace_spec,
            budget_id: Some(budget.id),
            result_schema: parent_task.result_schema.clone(),
            contract_version: 1,
            created_at: now,
            amended_at: None,
            continues_task_id: None,
            forked_from_task_id: Some(parent_task.id),
        };
        let state = forked_state(cut_state, task_id);
        let agent = AgentInstance {
            restart_of: None,
            id: agent_id,
            profile_id: profile.id,
            principal_id,
            session_id,
            task_id,
            lineage: AgentLineage::root(agent_id),
            status: AgentStatus::Running,
            budget_id: Some(budget.id),
            workspace_id: Some(workspace_id),
            created_at: now,
            completed_at: None,
        };

        let event = |stream: StreamRef, payload: DomainEvent| {
            NewEvent::builder(stream, now, payload)
                .principal(by)
                .session(session_id)
                .task(task_id)
                .agent(agent_id)
                .workspace(workspace_id)
                // The fork diverges from the cut.
                .caused_by(fork_cursor.event_id)
                .build()
        };
        let mut created = vec![
            StateMutation::InsertSession(Box::new(session)),
            StateMutation::InsertBudget(Box::new(budget)),
        ];
        if new_profile {
            created.insert(0, StateMutation::InsertAgentProfile(Box::new(profile)));
        }
        let mut batch = vec![
            (
                event(
                    StreamRef::session(session_id),
                    DomainEvent::SessionCreated(oath_core::event::SessionCreated {
                        session_id,
                        principal_id,
                        parent_session_id: Some(parent_id),
                        fork_cursor: Some(fork_cursor),
                    }),
                ),
                created,
            ),
            (
                event(
                    StreamRef::task(task_id),
                    DomainEvent::TaskCreated(TaskCreated {
                        task_id,
                        parent_task_id: None,
                        assigned_agent_id: Some(agent_id),
                        continues_task_id: None,
                        forked_from_task_id: Some(parent_task.id),
                    }),
                ),
                vec![
                    StateMutation::InsertTask(Box::new(task)),
                    StateMutation::InsertTaskState(Box::new(state)),
                    StateMutation::InsertAgent(Box::new(agent)),
                ],
            ),
        ];
        // The parent task's taint at the cut, copied (item 13): what the fork's
        // history holds of the parent's reads up to the cut is in its context,
        // so a taint the parent's task held by then passes, naming that task
        // and keeping its source and read.
        batch.extend(crate::taint::commits(
            &crate::taint::new_taints(
                &self.db,
                task_id,
                &self.taints_at_cut(parent_task.id, fork_cursor)?,
                now,
            )?,
            |builder| {
                builder
                    .principal(by)
                    .session(session_id)
                    .task(task_id)
                    .agent(agent_id)
                    .workspace(workspace_id)
                    .caused_by(fork_cursor.event_id)
            },
        ));
        // The person's pin, copied: the fork's own record of it, so its route
        // is explained by its own history as any pin is.
        if let Some(pin) = parent.route_pin {
            batch.push((
                event(
                    StreamRef::session(session_id),
                    DomainEvent::SessionRoutePinned(SessionRoutePinned {
                        session_id,
                        pin: pin.clone(),
                    }),
                ),
                vec![StateMutation::SetSessionRoutePin {
                    session_id,
                    pin: Some(Box::new(pin)),
                }],
            ));
        }
        self.writer.commit_all(batch)?;
        // The fork is recorded; its root holds no grant yet. A host stopped
        // here leaves a fork whose root's grants are made at its first turn,
        // which brings them into line with configuration as every turn does.
        oath_core::failpoint!("session.forked");

        // Its root's grants, made from this host's configuration as any new
        // session's are; nothing of the parent's grants or approvals is
        // carried, since each names the parent's session, task or agent.
        self.root_grants(&SessionIdentity {
            session_id,
            principal_id,
            agent_id,
            workspace_id,
        })?;

        Ok(Forked {
            session_id,
            agent_id,
            task_id,
            forked_from: parent_id,
            forked_from_task_id: parent_task.id,
            fork_cursor,
            checkpoint_id: checkpoint.id,
        })
    }
}

impl InProcessSessionRuntime {
    /// The taints `task` held at `cut`, each passed on: those whose
    /// `task.tainted` is at or before the cut. A taint recorded after it, by a
    /// result its history does not hold, is not.
    fn taints_at_cut(
        &self,
        task: TaskId,
        cut: LedgerCursor,
    ) -> RuntimeResult<Vec<crate::taint::Tainting>> {
        let recorded: Vec<oath_core::task::TaintKind> = oath_store::EventStore::read(
            &self.events,
            &oath_store::EventQuery::for_stream(StreamRef::task(task)),
        )?
        .into_iter()
        .filter(|event| event.global_seq <= cut.global_seq)
        .filter_map(|event| match event.payload {
            DomainEvent::TaskTainted(tainted) => Some(tainted.kind),
            _ => None,
        })
        .collect();
        Ok(crate::taint::passed_from(&self.db, task)?
            .into_iter()
            .filter(|tainting| recorded.contains(&tainting.kind))
            .collect())
    }
}

/// The state at the cut, as the fork's task's: its own identity, and no
/// constraint record of the parent's task named as binding, since those are the
/// parent task's records and their words are in the fork's contract instead.
/// Everything else is the state as it was: its status and version, its work,
/// files and artifacts, and the events that produced it, which the fork's
/// history holds.
fn forked_state(mut state: TaskState, task_id: TaskId) -> TaskState {
    state.task_id = task_id;
    state.active_constraint_ids.clear();
    state
}

/// The notice a fork's first turn begins: what its history before the cut is,
/// and that the folder is as it is now.
pub(crate) fn fork_notice(
    session_id: SessionId,
    parent: SessionId,
    cut: LedgerCursor,
) -> FragmentSource {
    FragmentSource::full(
        FragmentKind::TaskState,
        SemanticRole::TaskState,
        ContextAuthority::ActiveTaskState,
        ContextPriority::Anchors,
        format!("session:{session_id}/fork"),
        format!(
            "This session was forked from session {parent} at event {}. Its history up to that \
             point is the parent's; nothing the parent did after it is part of this session. \
             The folder it works in is the parent's as it is now, not as it was at the fork: \
             anything changed there since, by the parent or anyone else, is changed here too, \
             and nothing was rolled back, so check a file before relying on what the earlier \
             history says about it. Nothing the parent was granted or allowed was carried over, \
             nor its children, processes or working notes.",
            cut.event_id
        ),
    )
    .stable()
}
