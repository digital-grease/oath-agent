//! Shared fixtures for the store's integration tests.
//!
//! Everything here is deterministic: identifiers come from a seeded generator
//! and time comes from a [`FixedClock`], so a failing assertion always
//! reproduces.

// Not every test uses every fixture; the module is shared, so unused items here
// are expected rather than dead.
#![allow(dead_code, unreachable_pub)]

use std::sync::Arc;

use oath_core::agent::{
    AgentInstance, AgentLineage, AgentProfile, AgentStatus, CapabilityCeiling, EpistemicRole,
    ProfileStatus,
};
use oath_core::event::{DomainEvent, NewEvent, StreamRef};
use oath_core::ids::{AgentId, AgentProfileId, PrincipalId, SessionId, TaskId, TurnId};
use oath_core::inference::InferenceRequirements;
use oath_core::principal::{Principal, PrincipalKind, PrincipalStatus};
use oath_core::session::{Session, SessionLifecycle, SessionStatus};
use oath_core::task::{Task, TaskState};
use oath_core::testing::DeterministicWorld;
use oath_core::time::{Clock, FixedClock, Timestamp};

use oath_store::artifact::LocalCasArtifactStore;
use oath_store::{Database, DatabaseConfig, EventWriter, StateMutation};

/// A database, writer, artifact store, and deterministic identifier source,
/// all rooted in one temporary directory.
pub struct Harness {
    pub dir: tempfile::TempDir,
    pub db: Arc<Database>,
    pub writer: EventWriter,
    pub artifacts: LocalCasArtifactStore,
    pub world: DeterministicWorld,
    pub clock: Arc<FixedClock>,
}

impl Harness {
    pub fn new() -> Self {
        Self::with_seed(1)
    }

    pub fn with_seed(seed: u64) -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        let db = Arc::new(
            Database::open(DatabaseConfig::new(dir.path().join("state.db"))).expect("open db"),
        );
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = EventWriter::new(Arc::clone(&db), clock.clone(), 64);
        let artifacts = LocalCasArtifactStore::open(
            dir.path().join("artifacts"),
            Arc::clone(&db),
            clock.clone(),
        )
        .expect("open artifact store");
        Self {
            dir,
            db,
            writer,
            artifacts,
            world: DeterministicWorld::new(seed),
            clock,
        }
    }

    pub fn now(&self) -> Timestamp {
        self.clock.now()
    }

    /// A principal, session, task, profile, and root agent, all committed.
    ///
    /// Returns the ids the tests need. Foreign keys are on, so tests that touch
    /// any of these tables need the whole chain to exist first.
    pub fn bootstrap(&self) -> Bootstrap {
        let principal_id: PrincipalId = self.world.next_id();
        let session_id: SessionId = self.world.next_id();
        let task_id: TaskId = self.world.next_id();
        let profile_id: AgentProfileId = self.world.next_id();
        let agent_id: AgentId = self.world.next_id();
        let now = self.now();

        let principal = Principal {
            id: principal_id,
            kind: PrincipalKind::User,
            display_name: Some("test".into()),
            tenant_scope: None,
            status: PrincipalStatus::Active,
            created_at: now,
        };
        let session = Session {
            archived_from: None,
            id: session_id,
            principal_id,
            root_agent_id: None,
            status: SessionStatus::Created,
            lifecycle: SessionLifecycle::HostOwned,
            parent_session_id: None,
            fork_cursor: None,
            current_task_id: Some(task_id),
            active_worker_id: None,
            created_at: now,
            updated_at: now,
            version: 1,
            route_pin: None,
            reasoning: None,
            speed: None,
            title: None,
        };
        let task = Task {
            forked_from_task_id: None,
            continues_task_id: None,
            capability_request: Vec::new(),
            context_spec: Default::default(),
            workspace_spec: Default::default(),
            id: task_id,
            session_id,
            parent_task_id: None,
            assigned_agent_id: None,
            objective: "prove the ledger works".into(),
            deliverable: None,
            success_criteria: vec!["tests pass".into()],
            initial_constraints: Vec::new(),
            budget_id: None,
            result_schema: None,
            contract_version: 1,
            created_at: now,
            amended_at: None,
        };
        let task_state = TaskState::initial(task_id, now);
        let profile = AgentProfile {
            id: profile_id,
            name: "root".into(),
            version: 1,
            role: "root agent".into(),
            epistemic_role: EpistemicRole::Implementer,
            inference_requirements: InferenceRequirements::default(),
            capability_ceiling: CapabilityCeiling::default(),
            status: ProfileStatus::Active,
            created_at: now,
            instruction_refs: Vec::new(),
        };
        let agent = AgentInstance {
            restart_of: None,
            id: agent_id,
            profile_id,
            principal_id,
            session_id,
            task_id,
            lineage: AgentLineage::root(agent_id),
            status: AgentStatus::Created,
            budget_id: None,
            workspace_id: None,
            created_at: now,
            completed_at: None,
        };

        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::session(session_id),
                    now,
                    DomainEvent::SessionCreated(oath_core::event::SessionCreated {
                        session_id,
                        principal_id,
                        parent_session_id: None,
                        fork_cursor: None,
                    }),
                )
                .id(self.world.next_id())
                .principal(principal_id)
                .session(session_id)
                .build(),
                vec![
                    StateMutation::InsertPrincipal(Box::new(principal)),
                    StateMutation::InsertSession(Box::new(session)),
                    StateMutation::InsertTask(Box::new(task)),
                    StateMutation::InsertTaskState(Box::new(task_state)),
                    StateMutation::InsertAgentProfile(Box::new(profile)),
                    StateMutation::InsertAgent(Box::new(agent)),
                ],
            )
            .expect("bootstrap commit");

        Bootstrap {
            principal_id,
            session_id,
            task_id,
            profile_id,
            agent_id,
        }
    }

    /// A minimal event on the session stream.
    pub fn user_message(&self, session_id: SessionId, text: &str) -> NewEvent {
        NewEvent::builder(
            StreamRef::session(session_id),
            self.now(),
            DomainEvent::UserMessageReceived(oath_core::event::UserMessageReceived {
                files: Vec::new(),
                integration_prompt: None,
                integration_prompt_answer: None,
                content: oath_core::event::ContentRef::inline(text).expect("small enough"),
                attachments: Vec::new(),
            }),
        )
        .id(self.world.next_id())
        .session(session_id)
        .build()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Bootstrap {
    pub principal_id: PrincipalId,
    pub session_id: SessionId,
    pub task_id: TaskId,
    pub profile_id: AgentProfileId,
    pub agent_id: AgentId,
}

/// A turn id, for tests that need one without a full turn row.
pub fn turn_id(world: &DeterministicWorld) -> TurnId {
    world.next_id()
}

/// Another session of `a`'s person, with its own task and root agent of
/// `a`'s profile.
pub fn another(h: &Harness, a: &Bootstrap) -> Bootstrap {
    let session_id: oath_core::ids::SessionId = h.world.next_id();
    let task_id: oath_core::ids::TaskId = h.world.next_id();
    let agent_id: oath_core::ids::AgentId = h.world.next_id();
    let now = h.now();
    let session = oath_core::session::Session {
        archived_from: None,
        id: session_id,
        principal_id: a.principal_id,
        root_agent_id: None,
        status: oath_core::session::SessionStatus::Created,
        lifecycle: oath_core::session::SessionLifecycle::HostOwned,
        parent_session_id: None,
        fork_cursor: None,
        current_task_id: Some(task_id),
        active_worker_id: None,
        created_at: now,
        updated_at: now,
        version: 1,
        route_pin: None,
        reasoning: None,
        speed: None,
        title: None,
    };
    let task = oath_core::task::Task {
        forked_from_task_id: None,
        continues_task_id: None,
        capability_request: Vec::new(),
        context_spec: Default::default(),
        workspace_spec: Default::default(),
        id: task_id,
        session_id,
        parent_task_id: None,
        assigned_agent_id: None,
        objective: "another".into(),
        deliverable: None,
        success_criteria: Vec::new(),
        initial_constraints: Vec::new(),
        budget_id: None,
        result_schema: None,
        contract_version: 1,
        created_at: now,
        amended_at: None,
    };
    let agent = oath_core::agent::AgentInstance {
        restart_of: None,
        id: agent_id,
        profile_id: a.profile_id,
        principal_id: a.principal_id,
        session_id,
        task_id,
        lineage: oath_core::agent::AgentLineage::root(agent_id),
        status: oath_core::agent::AgentStatus::Created,
        budget_id: None,
        workspace_id: None,
        created_at: now,
        completed_at: None,
    };
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(session_id),
                now,
                oath_core::event::DomainEvent::SessionCreated(oath_core::event::SessionCreated {
                    session_id,
                    principal_id: a.principal_id,
                    parent_session_id: None,
                    fork_cursor: None,
                }),
            )
            .principal(a.principal_id)
            .session(session_id)
            .build(),
            vec![
                StateMutation::InsertSession(Box::new(session)),
                StateMutation::InsertTask(Box::new(task)),
                StateMutation::InsertTaskState(Box::new(oath_core::task::TaskState::initial(
                    task_id, now,
                ))),
                StateMutation::InsertAgent(Box::new(agent)),
            ],
        )
        .unwrap();
    Bootstrap {
        session_id,
        task_id,
        agent_id,
        ..*a
    }
}
