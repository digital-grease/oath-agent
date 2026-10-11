//! A child that writes: `implementer@1` works in its own `OVERLAY_RW` view,
//! with every filesystem mutation and `exec` delegated over that view and
//! nothing else, so what it writes and runs lands in the view and never in its
//! parent's workspace; policy written for the workspace reaches it there; and
//! no child runs Python.
//!
//! Through real sessions driven by the scripted model, one script for every
//! agent in the session, answered in the order the host asks.

use std::sync::Arc;

use oath_core::agent::AgentInstance;
use oath_core::capability::{GrantSubject, ResourceScope};
use oath_core::event::{ContentRef, DomainEvent, EventEnvelope};
use oath_core::ids::{AgentId, SeededIds, SessionId};
use oath_core::workspace::WorkspaceMode;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{agent, grant, session, task, workspace};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

const SEED: u64 = 9;

struct Lab {
    dir: tempfile::TempDir,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<oath_core::time::FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace/src")).unwrap();
        std::fs::write(dir.path().join("workspace/src/lib.rs"), "pub fn add() {}\n").unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(oath_core::time::FixedClock::new(
            oath_core::time::Timestamp::UNIX_EPOCH,
            1_000_000,
        ));
        let writer = Arc::new(
            EventWriter::new(Arc::clone(&db), clock.clone(), 64)
                .with_ids(Arc::new(SeededIds::new(SEED))),
        );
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

    fn workspace_path(&self, relative: &str) -> std::path::PathBuf {
        self.dir.path().join("workspace").join(relative)
    }

    fn host(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        self.host_reading(turns, oath_runtime::policy_files::PolicyDirectories::none())
    }

    /// A host that reads `directories`' policy files when it is built.
    fn host_reading(
        &self,
        turns: &[serde_json::Value],
        directories: oath_runtime::policy_files::PolicyDirectories,
    ) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns, "structured_output": true })
                    .to_string(),
            },
        )
        .granting(tool_capabilities())
        .unwrap()
        .with_state_dir(self.dir.path().join("state"))
        .with_policy_directories(directories);
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    fn events(&self, session_id: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session_id))
            .unwrap()
    }

    fn root(&self, session_id: SessionId) -> AgentId {
        session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .root_agent_id
            .unwrap()
    }

    fn only_child(&self, session_id: SessionId) -> AgentInstance {
        let children =
            agent::list_children(&self.db.reader().unwrap(), self.root(session_id)).unwrap();
        assert_eq!(children.len(), 1, "one child");
        children.into_iter().next().unwrap()
    }

    /// The text of what `agent`'s last call of `tool` reported, completed or
    /// failed.
    fn outcome(&self, session_id: SessionId, agent: AgentId, tool: &str) -> Result<String, String> {
        let events = self.events(session_id);
        let operation = events
            .iter()
            .rev()
            .find_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r)
                    if r.tool_name == tool && e.agent_id == Some(agent) =>
                {
                    Some(r.operation_id)
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("{tool} was called"));
        events
            .iter()
            .find_map(|e| match &e.payload {
                DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                    Some(Ok(match &c.observation {
                        ContentRef::Inline { text, .. } => text.clone(),
                        ContentRef::Artifact { artifact_id, .. } => {
                            String::from_utf8(self.artifacts.get(*artifact_id).unwrap()).unwrap()
                        }
                    }))
                }
                DomainEvent::OperationFailed(f) if f.operation_id == operation => {
                    Some(Err(f.error.clone()))
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("{tool} ended"))
    }
}

fn answer(text: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": text }]
    })
}

fn call(name: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [{
            "kind": "TOOL_CALL",
            "call_id": "1",
            "name": name,
            "arguments": arguments.to_string()
        }]
    })
}

fn delegate(profile: &str) -> serde_json::Value {
    call(
        "agents.delegate",
        serde_json::json!({ "profile": profile, "objective": "add a notes file",
                            "budget": { "max_calls": 6 } }),
    )
}

fn join() -> serde_json::Value {
    call("agents.join", serde_json::json!({}))
}

fn create_notes() -> serde_json::Value {
    call(
        "patch",
        serde_json::json!({
            "path": "notes.txt",
            "operations": [{ "op": "CREATE_FILE", "content": "written by the child\n" }]
        }),
    )
}

fn shell(script: &str) -> serde_json::Value {
    call(
        "exec",
        serde_json::json!({ "argv": ["/bin/sh", "-c", script], "timeout_ms": 10_000 }),
    )
}

/// Run one prompt in a fresh session over `turns`.
async fn run(lab: &Lab, turns: &[serde_json::Value]) -> SessionId {
    let host = lab.host(turns);
    let session_id = host.create_session("write notes").await.unwrap();
    host.prompt(session_id, "add notes", Cancellation::new())
        .await
        .unwrap();
    session_id
}

// An implementer's writes and processes land in its own overlay, which a
// process sees mounted read-write, and never in the workspace its parent works
// in.
#[tokio::test]
async fn an_implementer_writes_and_runs_only_in_its_own_overlay() {
    let lab = Lab::new();
    let session_id = run(
        &lab,
        &[
            delegate("implementer"),
            join(),
            create_notes(),
            shell("cat notes.txt && touch made_by_exec && ls"),
            answer("I wrote the notes"),
            answer("the child worked in its own overlay"),
        ],
    )
    .await;
    let child = lab.only_child(session_id);

    let patched = lab.outcome(session_id, child.id, "patch");
    assert!(patched.is_ok(), "{patched:?}");
    let ran = lab.outcome(session_id, child.id, "exec").expect("exec ran");
    assert!(ran.contains("written by the child"), "{ran}");
    assert!(ran.contains("made_by_exec"), "{ran}");

    assert!(
        !lab.workspace_path("notes.txt").exists(),
        "a child's patch never reaches its parent's workspace"
    );
    assert!(
        !lab.workspace_path("made_by_exec").exists(),
        "a child's process never writes its parent's workspace"
    );
}

// An implementer is admitted from `implementer@1` into an `OVERLAY_RW` view it
// owns; what acts on files or runs is granted over that view, and the rest
// keeps the session workspace's scope.
#[tokio::test]
async fn an_implementer_holds_its_write_authority_over_its_own_view_only() {
    let lab = Lab::new();
    let session_id = run(
        &lab,
        &[
            delegate("implementer"),
            join(),
            answer("nothing to do"),
            answer("done"),
        ],
    )
    .await;
    let reader = lab.db.reader().unwrap();
    let child = lab.only_child(session_id);
    let profile = agent::get_profile(&reader, child.profile_id)
        .unwrap()
        .unwrap();
    assert_eq!(profile.qualified_name(), "implementer@1");
    let contract = task::get(&reader, child.task_id).unwrap().unwrap();
    assert_eq!(contract.workspace_spec.mode, WorkspaceMode::OverlayRw);
    let view = workspace::get(&reader, child.workspace_id.unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(view.mode, WorkspaceMode::OverlayRw);
    assert_eq!(view.owner_agent_id, Some(child.id));
    let session_workspace = view.parent_workspace_id.unwrap();

    let grants: Vec<_> = lab
        .events(session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::CapabilityGrantIssued(issued) => {
                grant::get(&reader, issued.grant_id).unwrap()
            }
            _ => None,
        })
        .filter(|g| g.subject == GrantSubject::Agent(child.id))
        .collect();
    let scope_of = |name: &str| {
        grants
            .iter()
            .find(|g| g.capability.to_string() == name)
            .unwrap_or_else(|| panic!("the implementer holds {name}"))
            .resource_scope
            .clone()
    };
    for name in [
        "filesystem.read",
        "filesystem.create",
        "filesystem.write",
        "filesystem.delete",
        "filesystem.rename",
        "process.exec",
    ] {
        assert_eq!(
            scope_of(name),
            ResourceScope::Workspace {
                workspace_id: view.id
            },
            "{name} is over the child's view"
        );
    }
    for name in ["memory.read", "history.read", "artifact.read"] {
        assert_eq!(
            scope_of(name),
            ResourceScope::Workspace {
                workspace_id: session_workspace
            },
            "{name} keeps the session's scope"
        );
    }
    for never in [
        "process.spawn_background",
        "process.signal",
        "agents.spawn",
        "agents.cancel",
    ] {
        assert!(
            grants.iter().all(|g| g.capability.to_string() != never),
            "an implementer is never given {never}"
        );
    }
}

// `python.execute` is authorized as `process.exec` and runs in the session's
// one kernel, so a child that holds `exec` would reach it; a delegated agent's
// request to run Python is refused before anything is authorized or recorded as
// an operation.
#[tokio::test]
async fn a_delegated_agent_never_runs_python() {
    let lab = Lab::new();
    let session_id = run(
        &lab,
        &[
            delegate("implementer"),
            join(),
            call("python.execute", serde_json::json!({ "code": "print(1)" })),
            answer("I could not run Python"),
            answer("done"),
        ],
    )
    .await;
    let child = lab.only_child(session_id);
    let events = lab.events(session_id);
    assert!(
        !events.iter().any(|e| matches!(&e.payload,
            DomainEvent::ToolCallRequested(r)
                if r.tool_name == "python.execute" && e.agent_id == Some(child.id))),
        "nothing was requested for the child's Python"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(&e.payload, DomainEvent::KernelStarted(_))),
        "no kernel was started for it"
    );
}

// A verifier verifies exactly one change set handed to it, and a delegation
// does not hand change sets on yet, so one is refused with the reason; an
// unknown profile names the profiles there are.
#[tokio::test]
async fn a_delegation_names_a_built_in_profile_and_a_verifier_needs_its_change_set() {
    let lab = Lab::new();
    let session_id = run(
        &lab,
        &[
            delegate("verifier"),
            delegate("reviewer"),
            answer("neither could be delegated"),
        ],
    )
    .await;
    let root = lab.root(session_id);
    let events = lab.events(session_id);
    let failures: Vec<String> = events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::OperationFailed(f) if e.agent_id == Some(root) => Some(f.error.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(failures.len(), 2, "{failures:?}");
    assert!(
        failures[0].contains("exactly one change set"),
        "{}",
        failures[0]
    );
    for profile in ["`explorer`", "`implementer`", "`verifier`"] {
        assert!(failures[1].contains(profile), "{}", failures[1]);
    }
    assert!(
        agent::list_children(&lab.db.reader().unwrap(), root)
            .unwrap()
            .is_empty(),
        "nothing was admitted"
    );
}

// Policy is read from the root, never a view, and a project's rule for its
// workspace reaches what a child does in its view.
#[tokio::test]
async fn a_projects_deny_reaches_a_childs_writes_in_its_view() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.workspace_path(".oath/policies")).unwrap();
    std::fs::write(
        lab.workspace_path(".oath/policies/no-new-files.toml"),
        "schema_version = 1\n\n[[rule]]\neffect = \"deny\"\ncapability = \"filesystem.create\"\n",
    )
    .unwrap();
    let host = lab.host_reading(
        &[
            delegate("implementer"),
            join(),
            create_notes(),
            answer("the project forbids new files"),
            answer("done"),
        ],
        oath_runtime::policy_files::PolicyDirectories {
            project: true,
            ..oath_runtime::policy_files::PolicyDirectories::none()
        },
    );
    let session_id = host.create_session("write notes").await.unwrap();
    host.prompt(session_id, "add notes", Cancellation::new())
        .await
        .unwrap();
    let child = lab.only_child(session_id);
    let refused = lab
        .outcome(session_id, child.id, "patch")
        .expect_err("the project denies creating files");
    assert!(refused.contains("PolicyDenied"), "{refused}");
}
