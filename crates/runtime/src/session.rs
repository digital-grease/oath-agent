//! The session runtime.
//!
//! > `SessionRuntime` interface supports: `InProcessWorker`, `ProcessWorker`.
//! > V0 can host one/many runtimes inside daemon for speed of development.
//! > **No domain API may assume same-process access.**
//!
//! That last line is the constraint this trait is shaped by, and it is easier to
//! honour now than to retrofit. Every method takes owned, identifier-addressed
//! values and returns owned values. Nothing borrows across the boundary, nothing
//! hands over a trait object, and nothing returns a handle whose meaning depends
//! on being in the same address space. A subprocess implementation therefore
//! needs a transport rather than a redesign.
//!
//! The design adds that transport. The design ships the interface and the
//! in-process implementation behind it.
//!
//! # A restart is an ordinary case
//!
//! [`InProcessSessionRuntime::prompt`] loads the task contract and its execution
//! state from the store on every call and never from memory between calls, so a
//! process that died between turns resumes from the ledger with nothing lost.
//! That is in the ordinary path rather than in a recovery path that only runs
//! after a crash — a recovery path nothing exercises is a recovery path that
//! does not work.

use std::sync::Arc;

use oath_core::agent::{
    AgentInstance, AgentLineage, AgentProfile, AgentStatus, CapabilityCeiling, EpistemicRole,
    ProfileStatus,
};
use oath_core::capability::{
    CapabilityGrant, DelegationPolicy, GrantConstraints, GrantIssuer, GrantLifetime, GrantStatus,
    GrantSubject, ResourceScope,
};
use oath_core::event::{DomainEvent, NewEvent, StreamRef};
use oath_core::ids::{
    AgentId, AgentProfileId, EventId, GrantId, PolicyRuleId, PrincipalId, SessionId, TaskId,
    WorkspaceId,
};
use oath_core::inference::{
    CapabilityClaimSource, DeploymentDescriptor, InferenceRequirements, ModelDescriptor,
};
use oath_core::principal::{Principal, PrincipalKind, PrincipalStatus};
use oath_core::session::{Session, SessionLifecycle, SessionStatus};
use oath_core::task::{Task, TaskState};
use oath_core::time::Clock;
use oath_execution::capability::filesystem::LocalFilesystem;
use oath_execution::capability::process::LocalProcess;
use oath_execution::{GrantSetBroker, WorkspaceRoot};
use oath_inference::catalog::{ModelRegistry, RegisteredDeployment};
use oath_inference::contract::ProviderAdapter;
use oath_inference::{Router, ScriptFile, ScriptedModel};
use oath_store::artifact::ArtifactStore;
use oath_store::repository::{agent as agent_repo, session as session_repo, task as task_repo};
use oath_store::{Database, EventWriter, SqliteEventStore, StateMutation};

use crate::config::{ModelSource, RuntimeConfig};
use crate::error::{RuntimeError, RuntimeResult};
use crate::tools::ToolCatalog;
use crate::turn::{Cancellation, TurnOutcome, TurnRunner};

/// The identities one turn runs under.
///
/// The design keeps principal, profile, instance, task, session, grant, and
/// lineage as separate dimensions, so they travel separately here rather than
/// collapsing into a "context" bag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionHandle {
    /// The session.
    pub session_id: SessionId,
    /// Whose authority it exercises.
    pub principal_id: PrincipalId,
    /// The root agent.
    pub agent_id: AgentId,
    /// The workspace view.
    pub workspace_id: WorkspaceId,
    /// The event that triggered the continuation.
    pub trigger_event: EventId,
}

/// A session's durable records, read together.
///
/// Deliberately **not** named `SessionRecords`: `oath_protocol::dto::SessionRecords`
/// is the client-attach projection that own, and it carries summaries, a cursor and
/// usage rather than domain records. Two same-named types either side of the
/// projection has to write is the confusion means by "protocol DTOs are not the
/// domain model".
#[derive(Debug, Clone, PartialEq)]
pub struct SessionRecords {
    /// The session record.
    pub session: Session,
    /// The task in focus, if any.
    pub task: Option<Task>,
    /// Its execution state.
    pub state: Option<TaskState>,
}

/// A running agent session.
#[async_trait::async_trait]
pub trait SessionRuntime: Send + Sync + std::fmt::Debug {
    /// Create a session, its root agent, and the task contract it works to.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Store`] if the records cannot be committed.
    async fn create_session(&self, objective: &str) -> RuntimeResult<SessionId>;

    /// Run one continuation against `instruction`.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] for a host failure. A model failure, a refused
    /// tool, or an exhausted budget is a [`TurnOutcome`], not an error: the turn
    /// happened, and its record is the answer.
    async fn prompt(
        &self,
        session_id: SessionId,
        instruction: &str,
        cancellation: Cancellation,
    ) -> RuntimeResult<TurnOutcome>;

    /// Read a session's current state.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] if there is no such session.
    async fn snapshot(&self, session_id: SessionId) -> RuntimeResult<SessionRecords>;
}

/// A session runtime hosted in this process.
///
/// Holds no session identity of its own. Every call resolves the principal, the
/// root agent, and the workspace from the records the session already has, so a
/// runtime rebuilt after a restart works the same session rather than a new one
/// that happens to share a database.
#[derive(Debug)]
pub struct InProcessSessionRuntime {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    events: SqliteEventStore,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<dyn Clock>,
    router: Router,
    workspace_root: WorkspaceRoot,
    config: RuntimeConfig,
}

impl InProcessSessionRuntime {
    /// Build a runtime over an open database and artifact store.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Capability`] if the workspace root cannot be
    /// opened, and [`RuntimeError::Configuration`] if the model source cannot be
    /// turned into an adapter.
    pub fn new(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        artifacts: Arc<dyn ArtifactStore>,
        clock: Arc<dyn Clock>,
        config: RuntimeConfig,
    ) -> RuntimeResult<Self> {
        let workspace_root = WorkspaceRoot::open(&config.workspace_root)?;
        let router = Router::new(build_registry(&config.model)?);
        let events = SqliteEventStore::from_writer(&writer);
        Ok(Self {
            db,
            writer,
            events,
            artifacts,
            clock,
            router,
            workspace_root,
            config,
        })
    }

    /// The artifact store this runtime writes tool output to.
    #[must_use]
    pub fn artifacts(&self) -> &Arc<dyn ArtifactStore> {
        &self.artifacts
    }

    /// The grants a session's root agent holds.
    ///
    /// Minted here rather than stored, and minted per session, because a grant
    /// names its subject: authority issued to one agent is not authority
    /// another holds. Persisting them is, together with the revalidation after
    /// a restart — a stored grant is not trusted merely because it existed
    /// before a crash, and there is no policy layer yet to revalidate it
    /// against.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] if there is no such session.
    pub fn grants_for(&self, session_id: SessionId) -> RuntimeResult<Vec<CapabilityGrant>> {
        let identity = self.identity(session_id)?;
        Ok(self.mint_grants(&identity))
    }

    /// Resolve a session's durable identities.
    fn identity(&self, session_id: SessionId) -> RuntimeResult<SessionIdentity> {
        let reader = self.db.reader()?;
        let session = session_repo::get(&reader, session_id)?
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        let agent_id = session
            .root_agent_id
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        let agent = agent_repo::get_agent(&reader, agent_id)?
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        Ok(SessionIdentity {
            session_id,
            principal_id: agent.principal_id,
            agent_id,
            // Recorded on the agent because there is no `workspaces` table. The
            // identity has to survive a restart or the grants minted after one
            // would name a workspace nothing else knows about.
            workspace_id: agent.workspace_id.ok_or_else(|| {
                RuntimeError::Configuration(format!("agent {agent_id} has no workspace"))
            })?,
        })
    }

    fn mint_grants(&self, identity: &SessionIdentity) -> Vec<CapabilityGrant> {
        self.config
            .granted_capabilities
            .iter()
            .map(|capability| CapabilityGrant {
                id: GrantId::generate(),
                principal_id: identity.principal_id,
                subject: GrantSubject::Agent(identity.agent_id),
                capability: capability.clone(),
                resource_scope: ResourceScope::Workspace {
                    workspace_id: identity.workspace_id,
                },
                constraints: GrantConstraints::default(),
                lifetime: GrantLifetime::Session,
                delegation: DelegationPolicy::default(),
                // Host-configured authority is policy-issued. There is no
                // `PolicyRule` record behind the id: table arrives. The design
                // requires an issuer and a reason, and both are here.
                issuer: GrantIssuer::Policy {
                    rule_id: PolicyRuleId::generate(),
                },
                parent_grant_id: None,
                reason: Some("granted by the host at session start".to_owned()),
                status: GrantStatus::Active,
                created_at: self.clock.now(),
                expires_at: None,
                consumed_at: None,
            })
            .collect()
    }

    /// The tool catalogue one session's agent may use.
    fn catalog_for(&self, identity: &SessionIdentity) -> ToolCatalog {
        let broker = Arc::new(GrantSetBroker::new(
            self.mint_grants(identity),
            Arc::clone(&self.clock),
        ));
        ToolCatalog::new(
            Arc::new(LocalFilesystem::new(
                self.workspace_root.clone(),
                broker.clone(),
                Arc::clone(&self.artifacts),
            )),
            Arc::new(LocalProcess::new(
                self.workspace_root.clone(),
                broker,
                Arc::clone(&self.artifacts),
            )),
        )
    }

    /// The ledger reader this runtime uses.
    #[must_use]
    pub const fn events(&self) -> &SqliteEventStore {
        &self.events
    }

    /// The token estimator for the one registered deployment.
    ///
    /// The estimator comes from the selected route. With one deployment
    /// registered the two are the same thing; when there are several, this
    /// becomes a per-route lookup.
    fn estimator(&self) -> AdapterEstimator {
        AdapterEstimator {
            adapter: Arc::clone(
                &self
                    .router
                    .registry()
                    .deployments()
                    .first()
                    .expect("a registry is never built empty")
                    .adapter,
            ),
        }
    }
}

#[async_trait::async_trait]
impl SessionRuntime for InProcessSessionRuntime {
    async fn create_session(&self, objective: &str) -> RuntimeResult<SessionId> {
        let session_id = SessionId::generate();
        let task_id = TaskId::generate();
        let principal_id = PrincipalId::generate();
        let profile_id = AgentProfileId::generate();
        let agent_id = AgentId::generate();
        let workspace_id = WorkspaceId::generate();
        let now = self.clock.now();

        let principal = Principal {
            id: principal_id,
            kind: PrincipalKind::User,
            display_name: None,
            tenant_scope: None,
            status: PrincipalStatus::Active,
            created_at: now,
        };
        let session = Session {
            id: session_id,
            principal_id,
            root_agent_id: Some(agent_id),
            status: SessionStatus::Active,
            lifecycle: SessionLifecycle::HostOwned,
            parent_session_id: None,
            fork_cursor: None,
            current_task_id: Some(task_id),
            active_worker_id: None,
            created_at: now,
            updated_at: now,
            version: 1,
        };
        let task = Task {
            id: task_id,
            session_id,
            parent_task_id: None,
            assigned_agent_id: Some(agent_id),
            objective: objective.to_owned(),
            deliverable: None,
            success_criteria: Vec::new(),
            initial_constraints: Vec::new(),
            budget_id: None,
            result_schema: None,
            contract_version: 1,
            created_at: now,
            amended_at: None,
        };
        let profile = AgentProfile {
            id: profile_id,
            name: "root".to_owned(),
            version: 1,
            role: "Works one task in one workspace".to_owned(),
            epistemic_role: EpistemicRole::Implementer,
            // A profile asks for capabilities, never for a model. The design
            // registers one deployment, so it asks for nothing in particular
            // and the router picks the only candidate.
            inference_requirements: InferenceRequirements::default(),
            // A ceiling is not a grant. The empty default bounds an intersection
            // that will compute; the authority this agent actually holds is the
            // grant set, and nothing here widens it.
            capability_ceiling: CapabilityCeiling::default(),
            status: ProfileStatus::Active,
            created_at: now,
        };
        let agent = AgentInstance {
            id: agent_id,
            profile_id,
            principal_id,
            session_id,
            task_id,
            // The root agent is an ordinary instance. It differs by lineage and
            // grant scope, not by implementation.
            lineage: AgentLineage::root(agent_id),
            status: AgentStatus::Running,
            effective_grant_id: None,
            budget_id: None,
            // The workspace view's identity, recorded where it survives a
            // restart. There is no `workspaces` table.
            workspace_id: Some(workspace_id),
            created_at: now,
            completed_at: None,
        };

        self.writer.commit(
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
            .principal(principal_id)
            .session(session_id)
            .task(task_id)
            .agent(agent_id)
            .workspace(workspace_id)
            .build(),
            vec![
                StateMutation::InsertPrincipal(Box::new(principal)),
                StateMutation::InsertSession(Box::new(session)),
                StateMutation::InsertTask(Box::new(task)),
                StateMutation::InsertTaskState(Box::new(TaskState::initial(task_id, now))),
                StateMutation::InsertAgentProfile(Box::new(profile)),
                StateMutation::InsertAgent(Box::new(agent)),
            ],
        )?;

        Ok(session_id)
    }

    async fn prompt(
        &self,
        session_id: SessionId,
        instruction: &str,
        cancellation: Cancellation,
    ) -> RuntimeResult<TurnOutcome> {
        // Loaded from the store, never carried between calls. A restarted
        // process reaches exactly this code path.
        let identity = self.identity(session_id)?;
        let snapshot = self.snapshot(session_id).await?;
        let task = snapshot
            .task
            .ok_or(RuntimeError::NoCurrentTask(session_id))?;
        let state = snapshot.state.ok_or(RuntimeError::TaskNotFound(task.id))?;

        // A continuation is triggered by a durable event. The user's message is
        // committed before the turn starts, so a crash between the two leaves a
        // session with an unanswered message rather than a turn with no cause.
        let trigger = self.writer.commit(
            NewEvent::builder(
                StreamRef::session(session_id),
                self.clock.now(),
                DomainEvent::UserMessageReceived(oath_core::event::UserMessageReceived {
                    content: crate::turn::externalize(
                        &self.artifacts,
                        instruction,
                        oath_core::artifact::ArtifactKind::Blob,
                    )?,
                }),
            )
            .principal(identity.principal_id)
            .session(session_id)
            .task(task.id)
            .agent(identity.agent_id)
            .build(),
            Vec::new(),
        )?;

        let handle = SessionHandle {
            session_id,
            principal_id: identity.principal_id,
            agent_id: identity.agent_id,
            workspace_id: identity.workspace_id,
            trigger_event: trigger.id,
        };

        let estimator = self.estimator();
        let catalog = self.catalog_for(&identity);
        let runner = TurnRunner {
            writer: &self.writer,
            events: &self.events,
            artifacts: &self.artifacts,
            router: &self.router,
            catalog: &catalog,
            clock: self.clock.as_ref(),
            estimator: &estimator,
            system_policy: &self.config.system_policy,
            limits: self.config.limits,
            cancellation,
        };
        runner
            .run(&handle, task, state, instruction, trigger.id)
            .await
    }

    async fn snapshot(&self, session_id: SessionId) -> RuntimeResult<SessionRecords> {
        let reader = self.db.reader()?;
        let session = session_repo::get(&reader, session_id)?
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        let (task, state) = match session.current_task_id {
            Some(task_id) => (
                task_repo::get(&reader, task_id)?,
                task_repo::get_state(&reader, task_id)?,
            ),
            None => (None, None),
        };
        Ok(SessionRecords {
            session,
            task,
            state,
        })
    }
}

/// A session's durable identities, resolved from its records.
#[derive(Debug, Clone, Copy)]
struct SessionIdentity {
    #[allow(dead_code, reason = "carried for symmetry with SessionHandle")]
    session_id: SessionId,
    principal_id: PrincipalId,
    agent_id: AgentId,
    workspace_id: WorkspaceId,
}

/// A [`TokenEstimator`](oath_cognition::context::TokenEstimator) backed by a
/// provider adapter.
///
/// The seam for: the compiler prices fragments with the tokenizer of the model
/// it is compiling for, rather than with a shared guess.
#[derive(Debug)]
struct AdapterEstimator {
    adapter: Arc<dyn ProviderAdapter>,
}

impl oath_cognition::context::TokenEstimator for AdapterEstimator {
    fn estimate(&self, text: &str) -> u64 {
        self.adapter.estimate_text_tokens(text)
    }
}

fn build_registry(model: &ModelSource) -> RuntimeResult<ModelRegistry> {
    match model {
        ModelSource::Scripted { script } => {
            let file = ScriptFile::parse(script).map_err(|e| {
                RuntimeError::Configuration(format!("the model script is not valid: {e}"))
            })?;
            let adapter = Arc::new(ScriptedModel::new(file.into_turns()));
            let constraints = adapter.constraints();
            let model_id = oath_core::ids::ModelId::generate();
            Ok(ModelRegistry::new(vec![RegisteredDeployment::new(
                ModelDescriptor {
                    id: model_id,
                    family: "scripted".to_owned(),
                    version: "1".to_owned(),
                    modalities: constraints.supported_modalities.clone(),
                    context_limit: constraints.context_limit,
                    output_limit: constraints.output_limit,
                    // A claim is DECLARED until the provider contract suite
                    // proves it. Nothing has been verified here.
                    capability_claim_source: CapabilityClaimSource::Declared,
                },
                DeploymentDescriptor {
                    id: oath_core::ids::DeploymentId::generate(),
                    model_id,
                    provider: "scripted".to_owned(),
                    endpoint: "in-process".to_owned(),
                    region: None,
                    credential_pool_id: None,
                    service_tier: None,
                    policy_tags: Vec::new(),
                    capability_claim_source: CapabilityClaimSource::Declared,
                },
                adapter,
            )]))
        }
    }
}
