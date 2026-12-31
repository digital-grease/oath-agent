//! A session's root grants and budget are records.
//!
//! Stored when the session is created, brought into line with the host's
//! configuration as each turn starts, with the read capabilities delegable
//! one level down and nothing else; a grant an approval issued is never
//! touched; and the root's budget is one record its instance and its task
//! both name.

use std::sync::Arc;

use oath_core::capability::{
    CapabilityGrant, DelegationPolicy, GrantConstraints, GrantIssuer, GrantLifetime, GrantStatus,
    GrantSubject, HOST_CONFIGURATION_RULE, ResourceScope,
};
use oath_core::event::{CapabilityGrantIssued, DomainEvent, NewEvent, StreamRef};
use oath_core::ids::SessionId;
use oath_core::time::{Clock as _, FixedClock, Timestamp};
use oath_runtime::{
    InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{agent, budget, grant, session, task};
use oath_store::{Database, DatabaseConfig, EventWriter, StateMutation};

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace")).unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
        }
    }

    /// A host over this lab's store, configured to grant `capabilities`: a
    /// fresh one per call, as each command-line invocation is.
    fn host(&self, capabilities: Vec<&str>) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: "{\"turns\":[]}".into(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(capabilities)
        .unwrap();
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    fn root_grants(&self, session_id: SessionId) -> Vec<CapabilityGrant> {
        let reader = self.db.reader().unwrap();
        let root = session::get(&reader, session_id)
            .unwrap()
            .unwrap()
            .root_agent_id
            .unwrap();
        grant::list_active_for_subject(&reader, GrantSubject::Agent(root)).unwrap()
    }
}

fn names(grants: &[CapabilityGrant]) -> Vec<String> {
    let mut names: Vec<String> = grants.iter().map(|g| g.capability.to_string()).collect();
    names.sort();
    names
}

// From the session's start the root's grants are records, one per configured
// capability, issued by the host's configuration with the session lifetime and
// its workspace as scope; the read capabilities, with `memory.propose` and
// `memory.note`, are delegable one level down, and nothing else is.
#[tokio::test]
async fn a_sessions_root_grants_are_stored_and_only_the_read_ones_delegate() {
    let lab = Lab::new();
    let host = lab.host(tool_capabilities());
    let session_id = host.create_session("look around").await.unwrap();
    let grants = lab.root_grants(session_id);

    let mut configured: Vec<String> = tool_capabilities()
        .iter()
        .map(|c| (*c).to_owned())
        .collect();
    configured.sort();
    assert_eq!(names(&grants), configured);
    for g in &grants {
        assert_eq!(
            g.issued_by,
            GrantIssuer::Policy {
                rule_id: HOST_CONFIGURATION_RULE
            }
        );
        assert_eq!(g.lifetime, GrantLifetime::Session);
        assert!(matches!(g.resource_scope, ResourceScope::Workspace { .. }));
        // Delegable: read capabilities; every filesystem mutation and `exec`,
        // which the derivation lets pass only over a child's own view; and
        // messaging, to its parent.
        let read = matches!(
            g.capability.to_string().as_str(),
            "filesystem.read"
                | "artifact.read"
                | "memory.read"
                | "history.read"
                | "memory.propose"
                | "memory.note"
                | "filesystem.create"
                | "filesystem.write"
                | "filesystem.delete"
                | "filesystem.rename"
                | "process.exec"
                | "process.spawn_background"
                | "process.signal"
                | "agents.message"
                | "browser.read"
                | "browser.act"
        );
        assert_eq!(
            g.delegation_policy,
            if read {
                DelegationPolicy::one_level()
            } else {
                DelegationPolicy::default()
            },
            "{}",
            g.capability
        );
    }
}

// Each turn brings the stored grants into line with this host's configuration:
// what it no longer grants is revoked, what it newly grants is issued, what is
// unchanged keeps its identity, and a grant an approval issued is never
// touched.
#[tokio::test]
async fn the_root_grants_follow_the_hosts_configuration_and_leave_approvals_alone() {
    let lab = Lab::new();
    let first = lab.host(vec!["filesystem.read", "filesystem.write"]);
    let session_id = first.create_session("edit").await.unwrap();
    let before = lab.root_grants(session_id);
    let read_id = before
        .iter()
        .find(|g| g.capability.to_string() == "filesystem.read")
        .unwrap()
        .id;
    let write_id = before
        .iter()
        .find(|g| g.capability.to_string() == "filesystem.write")
        .unwrap()
        .id;

    // A grant a person's approval issued, which the configuration did not.
    let root = before[0].subject;
    let approved = CapabilityGrant {
        id: lab.writer.ids().next(),
        principal_id: before[0].principal_id,
        subject: root,
        capability: "process.exec".parse().unwrap(),
        resource_scope: before[0].resource_scope.clone(),
        constraints: GrantConstraints::default(),
        issued_by: GrantIssuer::Approval {
            approval_id: lab.writer.ids().next(),
        },
        reason: "a person allowed it for the session".into(),
        parent_grant_id: None,
        lifetime: GrantLifetime::Session,
        delegation_policy: DelegationPolicy::default(),
        created_at: lab.clock.now(),
        expires_at: None,
        consumed_at: None,
        held_for_operation_id: None,
        status: GrantStatus::Active,
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(approved.id),
                lab.clock.now(),
                DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&approved)),
            )
            .build(),
            vec![StateMutation::InsertCapabilityGrant(Box::new(
                approved.clone(),
            ))],
        )
        .unwrap();

    // The next invocation grants reading and searching history, not writing.
    let second = lab.host(vec!["filesystem.read", "history.read"]);
    let held = second.grants_for(session_id).unwrap();
    assert_eq!(names(&held), vec!["filesystem.read", "history.read"]);
    let after = lab.root_grants(session_id);
    assert!(
        after.iter().any(|g| g.id == read_id),
        "an unchanged grant keeps its identity"
    );
    assert!(
        !after.iter().any(|g| g.id == write_id),
        "one no longer configured is revoked"
    );
    assert!(
        after.iter().any(|g| g.id == approved.id),
        "an approval's grant is untouched"
    );

    // Asked again with the same configuration, nothing changes.
    let again = second.grants_for(session_id).unwrap();
    let mut ids: Vec<_> = held.iter().map(|g| g.id).collect();
    let mut again_ids: Vec<_> = again.iter().map(|g| g.id).collect();
    ids.sort();
    again_ids.sort();
    assert_eq!(ids, again_ids);
}

// The root's budget is a record holding the per-turn limits the host configures
// and the bounds on its children, and its instance and its task name the same
// record.
#[tokio::test]
async fn the_roots_budget_is_one_record_its_instance_and_task_both_name() {
    let lab = Lab::new();
    let host = lab.host(tool_capabilities());
    let session_id = host.create_session("plan").await.unwrap();
    let reader = lab.db.reader().unwrap();
    let stored = session::get(&reader, session_id).unwrap().unwrap();
    let root = agent::get_agent(&reader, stored.root_agent_id.unwrap())
        .unwrap()
        .unwrap();
    let contract = task::get(&reader, stored.current_task_id.unwrap())
        .unwrap()
        .unwrap();
    let budget_id = root.budget_id.expect("the root names its budget");
    assert_eq!(
        contract.budget_id,
        Some(budget_id),
        "and its task names the same"
    );
    let record = budget::get(&reader, budget_id).unwrap().unwrap();
    assert_eq!(record.owner, oath_core::budget::BudgetOwner::Agent(root.id));
    assert_eq!(
        record.limits.max_children,
        Some(oath_runtime::budget::ROOT_MAX_CHILDREN)
    );
    assert_eq!(
        record.limits.max_concurrency,
        Some(oath_runtime::budget::ROOT_MAX_RUNNING_CHILDREN)
    );
    // The host's per-turn limits, as it configured them: a watched turn
    // has no call limit by default.
    let configured = oath_runtime::budget::TurnLimits::default().root_budget();
    assert_eq!(record.limits.max_calls, configured.max_calls);
    assert_eq!(record.limits.max_tool_calls, configured.max_tool_calls);
}
