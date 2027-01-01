//! Shared fixtures for the broker and approval tests.
//!
//! A real database with the principal, session, task, profile and agent a
//! grant or an approval references, and helpers that commit rules, grants and
//! approvals through the event writer, as production does.

// Shared between test files that each use part of it.
#![allow(dead_code, unreachable_pub, unused_imports)]

use std::sync::Arc;

use oath_core::agent::{
    AgentInstance, AgentLineage, AgentProfile, AgentStatus, CapabilityCeiling, EpistemicRole,
    ProfileStatus,
};
use oath_core::capability::{
    ApprovalRequest, ApprovalRisk, ApprovalStatus, Capability, CapabilityGrant, DelegationPolicy,
    GrantConstraints, GrantIssuer, GrantLifetime, GrantStatus, GrantSubject, PolicyEffect,
    PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope, ResourceMatch, ResourceScope,
};
use oath_core::event::{
    ApprovalRequested, CapabilityGrantIssued, DomainEvent, NewEvent, PolicyRuleCreated,
    SessionCreated, StreamRef, TaskStateUpdated,
};
use oath_core::ids::{
    AgentId, AgentProfileId, ApprovalRequestId, GrantId, PolicyRuleId, PrincipalId, SessionId,
    TaskId, WorkspaceId,
};
use oath_core::inference::InferenceRequirements;
use oath_core::principal::{Principal, PrincipalKind, PrincipalStatus};
use oath_core::session::{Session, SessionLifecycle, SessionStatus};
use oath_core::task::{Task, TaskState, TaskStateField, TaskStatus};
use oath_core::testing::DeterministicWorld;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_execution::{
    AuthorizationDecision, CapabilityBroker, CapabilityRequest, DenialReason, PolicyBroker,
    SupportedCapabilities,
};
use oath_store::repository::grant as grant_repo;
use oath_store::{Database, DatabaseConfig, EventWriter, StateMutation};

pub mod restore_act;
pub mod restore_lab;

// ── Fixture ────────────────────────────────────────────────────────────────

/// A temporary directory removed whole when dropped, read-only trees under
/// it included: a `SNAPSHOT_RO` view the host made, or a directory a sandboxed
/// process made unreadable, cannot have its entries removed, and `tempfile`
/// says nothing when its removal fails, so every directory under it is made
/// writable again first, through the host's own handle walk
/// ([`oath_execution::isolation::make_removable`]), which follows no link out
/// of it. This binary's one helper for it.
#[derive(Debug)]
pub struct Scratch(Option<tempfile::TempDir>, Option<std::path::PathBuf>);

impl Scratch {
    pub fn new() -> Self {
        Self(Some(tempfile::tempdir().expect("temp dir")), None)
    }

    /// A directory another process of this test made and removes: a
    /// restore's kill test's helper reopens its lab there, and leaves it.
    pub fn borrowed(path: &std::path::Path) -> Self {
        Self(None, Some(path.to_path_buf()))
    }

    pub fn path(&self) -> &std::path::Path {
        match (&self.0, &self.1) {
            (Some(dir), _) => dir.path(),
            (None, Some(path)) => path,
            (None, None) => panic!("held until dropped"),
        }
    }
}

impl AsRef<std::path::Path> for Scratch {
    fn as_ref(&self) -> &std::path::Path {
        self.path()
    }
}

/// A [`Scratch`] in the system's temporary directory, as
/// `tempfile::tempdir` makes one: what every fixture of this binary makes
/// its directory with.
pub fn tempdir() -> std::io::Result<Scratch> {
    tempfile::tempdir().map(|dir| Scratch(Some(dir), None))
}

/// A [`Scratch`] in `dir`, as `tempfile::tempdir_in` makes one.
///
/// # Errors
///
/// When the directory cannot be made.
pub fn tempdir_in(dir: impl AsRef<std::path::Path>) -> std::io::Result<Scratch> {
    tempfile::tempdir_in(dir).map(|made| Scratch(Some(made), None))
}

impl Drop for Scratch {
    fn drop(&mut self) {
        use std::io::Write as _;
        let Some(dir) = self.0.take() else { return };
        let path = dir.path().to_owned();
        if let Err(error) = oath_execution::isolation::make_removable(&path) {
            let _ = writeln!(
                std::io::stderr(),
                "{} could not be made writable to remove: {error}",
                path.display()
            );
        }
        if let Err(error) = dir.close() {
            let _ = writeln!(
                std::io::stderr(),
                "{} was not removed whole: {error}",
                path.display()
            );
        }
    }
}

pub struct World {
    pub dir: Scratch,
    pub db: Arc<Database>,
    pub writer: Arc<EventWriter>,
    pub clock: Arc<FixedClock>,
    pub ids: DeterministicWorld,
    pub principal_id: PrincipalId,
    pub session_id: SessionId,
    pub task_id: TaskId,
    pub agent_id: AgentId,
    pub workspace_id: WorkspaceId,
}

impl World {
    /// Record an agent that is a child of `parent`, as a delegation's
    /// receiver must be: a grant passes only to its holder's own children.
    #[allow(dead_code)]
    pub fn child_of(&self, parent: AgentId) -> AgentId {
        self.child_with_ceiling(
            parent,
            &[
                "filesystem.read",
                "filesystem.write",
                "filesystem.create",
                "filesystem.delete",
                "process.exec",
                "artifact.read",
                "memory.read",
                "history.read",
            ],
        )
    }

    /// As [`Self::child_of`], its profile's ceiling `ceiling`.
    #[allow(dead_code)]
    pub fn child_with_ceiling(&self, parent: AgentId, ceiling: &[&str]) -> AgentId {
        let reader = self.db.reader().expect("open a reader");
        let parent = oath_store::repository::agent::get_agent(&reader, parent)
            .expect("read the parent")
            .expect("the parent is recorded");
        // A profile of its own, whose ceiling holds what these tests grant:
        // a delegated agent is held to its ceiling at use.
        let profile = AgentProfile {
            id: self.ids.next_id(),
            name: format!("child-{}", self.ids.next_id::<AgentId>()),
            version: 1,
            role: "a test's child".into(),
            epistemic_role: EpistemicRole::Implementer,
            inference_requirements: InferenceRequirements::default(),
            capability_ceiling: CapabilityCeiling {
                allowed: ceiling.iter().map(|c| c.parse().unwrap()).collect(),
                delegation: DelegationPolicy::default(),
            },
            status: ProfileStatus::Active,
            created_at: self.clock.now(),
            instruction_refs: Vec::new(),
        };
        let child = AgentInstance {
            id: self.ids.next_id(),
            profile_id: profile.id,
            lineage: parent.lineage.child_of(parent.id),
            status: AgentStatus::Admitted,
            created_at: self.clock.now(),
            completed_at: None,
            ..parent
        };
        let id = child.id;
        let admitted = child.clone();
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::agent(id),
                    self.clock.now(),
                    DomainEvent::AgentAdmitted(oath_core::event::AgentAdmitted {
                        restart_of: None,
                        agent_id: id,
                        profile_id: child.profile_id,
                        task_id: child.task_id,
                        parent_agent_id: child.lineage.parent_agent_id,
                        root_agent_id: child.lineage.root_agent_id,
                        depth: child.lineage.depth,
                        budget_id: None,
                        workspace_id: child.workspace_id,
                    }),
                )
                .build(),
                vec![
                    StateMutation::InsertAgentProfile(Box::new(profile)),
                    StateMutation::InsertAgent(Box::new(admitted)),
                ],
            )
            .expect("record the child");
        id
    }

    pub fn new() -> Self {
        let dir = Scratch::new();
        let db = Arc::new(
            Database::open(DatabaseConfig::new(dir.path().join("state.db"))).expect("open db"),
        );
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(
            Arc::clone(&db),
            clock.clone() as Arc<dyn Clock>,
            16,
        ));
        let ids = DeterministicWorld::new(23);
        let world = Self {
            principal_id: ids.next_id(),
            session_id: ids.next_id(),
            task_id: ids.next_id(),
            agent_id: ids.next_id(),
            workspace_id: ids.next_id(),
            dir,
            db,
            writer,
            clock,
            ids,
        };
        world.bootstrap();
        world
    }

    /// The world another process of this test made at `dir`, its
    /// identities `ids` (principal, session, task, agent, workspace), its
    /// store opened again and new identities drawn from `seed`: for a
    /// restore's kill test's helper, which acts in it until a failpoint ends
    /// it, the directory left for the test that made it.
    pub fn reopen(dir: &std::path::Path, ids: [String; 5], seed: u64) -> Self {
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.join("state.db"))).expect("open db"));
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(
            Arc::clone(&db),
            clock.clone() as Arc<dyn Clock>,
            16,
        ));
        let [principal, session, task, agent, workspace] = ids;
        Self {
            principal_id: principal.parse().expect("a principal"),
            session_id: session.parse().expect("a session"),
            task_id: task.parse().expect("a task"),
            agent_id: agent.parse().expect("an agent"),
            workspace_id: workspace.parse().expect("a workspace"),
            dir: Scratch::borrowed(dir),
            db,
            writer,
            clock,
            ids: DeterministicWorld::new(seed),
        }
    }

    /// Its identities, as [`Self::reopen`] takes them.
    pub fn identities(&self) -> [String; 5] {
        [
            self.principal_id.to_string(),
            self.session_id.to_string(),
            self.task_id.to_string(),
            self.agent_id.to_string(),
            self.workspace_id.to_string(),
        ]
    }

    pub fn now(&self) -> Timestamp {
        self.clock.now()
    }

    /// The principal, session, task, profile and agent, all committed, because
    /// grants and approvals reference them.
    pub fn bootstrap(&self) {
        let now = self.now();
        let profile_id: AgentProfileId = self.ids.next_id();
        let mutations = vec![
            StateMutation::InsertPrincipal(Box::new(Principal {
                id: self.principal_id,
                kind: PrincipalKind::User,
                display_name: None,
                tenant_scope: None,
                status: PrincipalStatus::Active,
                created_at: now,
            })),
            StateMutation::InsertSession(Box::new(Session {
                archived_from: None,
                id: self.session_id,
                principal_id: self.principal_id,
                root_agent_id: None,
                status: SessionStatus::Active,
                lifecycle: SessionLifecycle::HostOwned,
                parent_session_id: None,
                fork_cursor: None,
                current_task_id: Some(self.task_id),
                active_worker_id: None,
                created_at: now,
                updated_at: now,
                version: 1,
                route_pin: None,
                reasoning: None,
                speed: None,
                title: None,
            })),
            StateMutation::InsertTask(Box::new(Task {
                forked_from_task_id: None,
                continues_task_id: None,
                capability_request: Vec::new(),
                context_spec: Default::default(),
                workspace_spec: Default::default(),
                id: self.task_id,
                session_id: self.session_id,
                parent_task_id: None,
                assigned_agent_id: None,
                objective: "fetch dependencies".into(),
                deliverable: None,
                success_criteria: vec!["it builds".into()],
                initial_constraints: Vec::new(),
                budget_id: None,
                result_schema: None,
                contract_version: 1,
                created_at: now,
                amended_at: None,
            })),
            StateMutation::InsertTaskState(Box::new(TaskState::initial(self.task_id, now))),
            StateMutation::InsertAgentProfile(Box::new(AgentProfile {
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
            })),
            StateMutation::InsertAgent(Box::new(AgentInstance {
                restart_of: None,
                id: self.agent_id,
                profile_id,
                principal_id: self.principal_id,
                session_id: self.session_id,
                task_id: self.task_id,
                lineage: AgentLineage::root(self.agent_id),
                status: AgentStatus::Running,
                budget_id: None,
                workspace_id: Some(self.workspace_id),
                created_at: now,
                completed_at: None,
            })),
        ];
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::session(self.session_id),
                    now,
                    DomainEvent::SessionCreated(SessionCreated {
                        session_id: self.session_id,
                        principal_id: self.principal_id,
                        parent_session_id: None,
                        fork_cursor: None,
                    }),
                )
                .build(),
                mutations,
            )
            .expect("bootstrap");
    }

    pub fn broker(&self, host_grants: Vec<CapabilityGrant>) -> PolicyBroker {
        PolicyBroker::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn Clock>,
            host_grants,
            SupportedCapabilities::this_build(),
        )
    }

    pub fn request(&self, capability: &str) -> CapabilityRequest {
        CapabilityRequest {
            principal_id: self.principal_id,
            agent_id: self.agent_id,
            task_id: self.task_id,
            session_id: Some(self.session_id),
            workspace_id: Some(self.workspace_id),
            capability: capability.parse().unwrap(),
            resource_scope: ResourceScope::Workspace {
                workspace_id: self.workspace_id,
            },
            operation: None,
            process: None,
            launching: None,
            publishing: None,
        }
    }

    pub fn grant(
        &self,
        capability: &str,
        lifetime: GrantLifetime,
        issued_by: GrantIssuer,
    ) -> CapabilityGrant {
        CapabilityGrant {
            id: self.ids.next_id(),
            principal_id: self.principal_id,
            subject: GrantSubject::Agent(self.agent_id),
            capability: capability.parse::<Capability>().unwrap(),
            resource_scope: ResourceScope::Workspace {
                workspace_id: self.workspace_id,
            },
            constraints: GrantConstraints::default(),
            issued_by,
            reason: "a test fixture".into(),
            parent_grant_id: None,
            lifetime,
            delegation_policy: DelegationPolicy::default(),
            created_at: self.now(),
            expires_at: None,
            consumed_at: None,
            held_for_operation_id: None,
            status: GrantStatus::Active,
        }
    }

    pub fn host_grant(&self, capability: &str) -> CapabilityGrant {
        self.grant(
            capability,
            GrantLifetime::Session,
            GrantIssuer::Policy {
                rule_id: self.ids.next_id(),
            },
        )
    }

    pub fn store_grant(&self, grant: &CapabilityGrant) {
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::capability(grant.id),
                    self.now(),
                    DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(grant)),
                )
                .build(),
                vec![StateMutation::InsertCapabilityGrant(Box::new(
                    grant.clone(),
                ))],
            )
            .expect("store grant");
    }

    pub fn rule(
        &self,
        capability: &str,
        source: PolicyLayer,
        effect: PolicyEffect,
        trusted: bool,
    ) -> PolicyRule {
        let rule = PolicyRule {
            id: self.ids.next_id(),
            scope: PolicyScope::Global,
            effect,
            matcher: PolicyMatcher::Capability {
                capability: capability.parse().unwrap(),
                resource: ResourceMatch::Any,
            },
            constraints: GrantConstraints::default(),
            source,
            priority: 0,
            trusted,
            approved_by: None,
            provenance: None,
            created_at: self.now(),
            revoked_at: None,
        };
        self.store_rule(&rule);
        rule
    }

    pub fn store_rule(&self, rule: &PolicyRule) {
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::system(),
                    self.now(),
                    DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(rule)),
                )
                .build(),
                vec![StateMutation::InsertPolicyRule(Box::new(rule.clone()))],
            )
            .expect("store rule");
    }

    /// An approval raised for `task_id`, and the grant it minted with `lifetime`.
    pub fn approved_grant(
        &self,
        capability: &str,
        lifetime: GrantLifetime,
        task_id: TaskId,
    ) -> CapabilityGrant {
        let approval_id: ApprovalRequestId = self.ids.next_id();
        let request = ApprovalRequest {
            id: approval_id,
            principal_id: self.principal_id,
            requesting_agent_id: self.agent_id,
            task_id,
            operation_id: None,
            capability: capability.parse().unwrap(),
            resource_scope: ResourceScope::Workspace {
                workspace_id: self.workspace_id,
            },
            reason: "the agent asked".into(),
            risk: ApprovalRisk::Medium,
            status: ApprovalStatus::Pending,
            created_at: self.now(),
            expires_at: None,
            resolved_at: None,
            resolution: None,
            resolved_by: None,
            extension_id: None,
            resolved_via: None,
            taint: None,
            change: None,
        };
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::task(task_id),
                    self.now(),
                    DomainEvent::ApprovalRequested(ApprovalRequested::from(&request)),
                )
                .build(),
                vec![StateMutation::InsertApprovalRequest(Box::new(request))],
            )
            .expect("store approval");
        let grant = self.grant(capability, lifetime, GrantIssuer::Approval { approval_id });
        self.store_grant(&grant);
        grant
    }

    pub fn finish_task(&self) {
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::task(self.task_id),
                    self.now(),
                    DomainEvent::TaskStateUpdated(TaskStateUpdated {
                        task_id: self.task_id,
                        status: TaskStatus::Completed,
                        version: 2,
                        changed: vec![TaskStateField::Status],
                    }),
                )
                .build(),
                vec![StateMutation::SetTaskStatus {
                    task_id: self.task_id,
                    status: TaskStatus::Completed,
                    expected_version: 1,
                }],
            )
            .expect("finish task");
    }

    pub fn stored_grants(&self) -> Vec<CapabilityGrant> {
        grant_repo::list_active_for_subject(
            &self.db.reader().unwrap(),
            GrantSubject::Agent(self.agent_id),
        )
        .unwrap()
    }

    pub fn stored_grant(&self, grant_id: GrantId) -> CapabilityGrant {
        grant_repo::get(&self.db.reader().unwrap(), grant_id)
            .unwrap()
            .expect("stored")
    }
}

pub fn authorized(decision: &AuthorizationDecision) -> GrantId {
    match decision {
        AuthorizationDecision::Authorized { grant_id } => *grant_id,
        other => panic!("expected authorization, got {other:?}"),
    }
}

// ── Host Git's processes ──

/// The `git` and `timeout` processes still running whose command line names
/// a path under `dir`: a Git the host ran for a folder there (`-C
/// <folder>`), and the `timeout` that bounds it, each with its pid. A
/// process that has ended and is not yet reaped has no command line, and is
/// not running.
pub fn git_processes_naming(dir: &std::path::Path) -> Vec<(u32, String)> {
    let mark = dir.to_string_lossy().into_owned();
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|entry| {
            let pid: u32 = entry.file_name().to_string_lossy().parse().ok()?;
            let line = std::fs::read(entry.path().join("cmdline")).ok()?;
            let line = String::from_utf8_lossy(&line).replace('\0', " ");
            let program = line.split(' ').next()?.rsplit('/').next()?.to_owned();
            (matches!(program.as_str(), "git" | "timeout") && line.contains(&mark))
                .then_some((pid, line))
        })
        .collect()
}

/// Whether no `git` or `timeout` naming `dir` is left, looked for again for
/// up to two seconds: a process its group's `SIGKILL` reached ends a moment
/// after the signal.
pub fn no_git_left_naming(dir: &std::path::Path) -> bool {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if git_processes_naming(dir).is_empty() {
            return true;
        }
        if std::time::Instant::now() > until {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}
