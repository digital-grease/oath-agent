//! The memory tools and `memory.propose`, called by a model.
//!
//! Each turn's scripted model calls a tool and then answers; what the tool
//! returned is read from the operation's recorded observation. The tools
//! reach only memory in the session's scope, need `memory.read` (proposing,
//! `memory.propose`), and what an agent proposes is its inference: shadow,
//! cited to what it saw.

use std::sync::Arc;

use oath_core::authority::EvidenceAuthority;
use oath_core::event::{ContentRef, DomainEvent, EventEnvelope};
use oath_core::ids::{MemoryId, SessionId};
use oath_core::memory::{MemoryType, ProposalStatus, Proposer, ScopeAnswer};
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::memory::{Curated, MemoryHost, Origin, Proposed};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::memory as memory_repo;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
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

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for project in ["alpha", "beta"] {
            std::fs::create_dir_all(dir.path().join(project)).unwrap();
        }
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

    /// A runtime in `project` whose model calls `name` with `arguments`, then
    /// answers; granted `capabilities`.
    fn runtime_calling(
        &self,
        project: &str,
        name: &str,
        arguments: serde_json::Value,
        capabilities: Vec<&str>,
    ) -> InProcessSessionRuntime {
        let script = serde_json::json!({ "turns": [call(name, arguments), text("done")] });
        let config = RuntimeConfig::new(
            self.dir.path().join(project),
            ModelSource::Scripted {
                script: script.to_string(),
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

    fn host(&self) -> MemoryHost {
        MemoryHost::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
        )
    }

    fn events(&self) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap()
    }

    /// What the tool returned, or why it failed, for the last tool call.
    fn observed(&self) -> (bool, String) {
        self.events()
            .into_iter()
            .rev()
            .find_map(|e| match e.payload {
                DomainEvent::OperationCompleted(done) => Some((
                    true,
                    match done.observation {
                        ContentRef::Inline { text, .. } => text,
                        ContentRef::Artifact { digest_text, .. } => digest_text,
                    },
                )),
                DomainEvent::OperationFailed(failed) => Some((false, failed.error)),
                _ => None,
            })
            .expect("a tool ran")
    }
}

async fn run(rt: &InProcessSessionRuntime, message: &str) -> SessionId {
    let session = rt.create_session("work").await.unwrap();
    rt.prompt(session, message, Cancellation::new())
        .await
        .unwrap();
    session
}

fn person(lab: &Lab, rt_session: SessionId) -> Origin {
    let origin = lab.host().session_origin(rt_session).unwrap();
    Origin::person(origin.principal_id, origin.project)
}

fn remembered(proposed: &Proposed) -> MemoryId {
    match proposed {
        Proposed::Recorded {
            curated: Curated::Promoted(id),
            ..
        } => *id,
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn an_agent_searches_what_the_person_remembered() {
    let lab = Lab::new();
    let me = Origin::person(oath_core::principal::LOCAL_USER, None);
    let id = remembered(
        &lab.host()
            .remember(
                &me,
                "deploys go out on Tuesdays",
                MemoryType::Decision,
                ScopeAnswer::Everywhere,
            )
            .unwrap(),
    );
    let rt = lab.runtime_calling(
        "alpha",
        "memory.search",
        serde_json::json!({ "query": "when do deploys go out" }),
        tool_capabilities(),
    );
    run(&rt, "when do we deploy?").await;
    let (ok, said) = lab.observed();
    assert!(ok, "{said}");
    assert!(said.contains(&id.to_string()), "{said}");
    assert!(said.contains("Tuesdays"), "{said}");
    assert!(said.contains("VERIFIED/ACTIVE"), "{said}");
}

// A memory outside the session's scope is not found, not refused, so its
// existence is not disclosed.
#[tokio::test]
async fn a_memory_outside_the_sessions_scope_is_not_found() {
    let lab = Lab::new();
    let alpha = lab.runtime_calling(
        "alpha",
        "memory.search",
        serde_json::json!({"query": "x"}),
        tool_capabilities(),
    );
    let session = run(&alpha, "hello").await;
    let id = remembered(
        &lab.host()
            .remember(
                &person(&lab, session),
                "alpha uses tabs",
                MemoryType::Preference,
                ScopeAnswer::Project,
            )
            .unwrap(),
    );
    let beta = lab.runtime_calling(
        "beta",
        "memory.get",
        serde_json::json!({ "memory_id": id }),
        tool_capabilities(),
    );
    run(&beta, "what does alpha use?").await;
    let (ok, said) = lab.observed();
    assert!(!ok);
    assert!(said.contains("not found"), "{said}");
    assert!(!said.contains("tabs"), "{said}");
}

// An agent's proposal is its inference, shadow without a model curator, cited
// to the person's message.
#[tokio::test]
async fn an_agents_proposal_stays_shadow_and_is_cited_to_the_persons_message() {
    let lab = Lab::new();
    let rt = lab.runtime_calling(
        "alpha",
        "memory.propose",
        serde_json::json!({
            "content": "the team ships on Fridays",
            "type": "DECISION",
            "rationale": "the person said so"
        }),
        tool_capabilities(),
    );
    let session = run(&rt, "we ship on Fridays").await;
    let (ok, said) = lab.observed();
    assert!(ok, "{said}");
    assert!(said.contains("shadow"), "{said}");

    let reader = lab.db.reader().unwrap();
    let proposals = memory_repo::proposals_for_session(&reader, session, None).unwrap();
    assert_eq!(proposals.len(), 1);
    let proposal = &proposals[0];
    assert_eq!(proposal.status, ProposalStatus::Shadow);
    assert_eq!(proposal.proposed_by, Proposer::Agent);
    assert_eq!(proposal.authority, EvidenceAuthority::AgentInference);
    let message = lab
        .events()
        .into_iter()
        .find(|e| matches!(e.payload, DomainEvent::UserMessageReceived(_)))
        .unwrap()
        .id;
    assert_eq!(proposal.source_events, vec![message]);
    assert!(
        lab.events()
            .iter()
            .all(|e| e.event_type.as_str() != "memory.created")
    );
    // The proposal is caused by the event its operation was authorized under,
    // which is how a host that stopped before the call's outcome was recorded
    // finds that it was made.
    let events = lab.events();
    let authorized_under = events.iter().find_map(|e| match &e.payload {
        DomainEvent::OperationAuthorized(_) => e.causation_id,
        _ => None,
    });
    let created = events
        .iter()
        .find(|e| e.event_type.as_str() == "memory.proposal.created")
        .unwrap();
    assert!(authorized_under.is_some());
    assert_eq!(created.causation_id, authorized_under);
}

#[tokio::test]
async fn a_proposal_holding_a_secret_is_refused() {
    let lab = Lab::new();
    let token = format!("{}{}", "ghp_", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8");
    let rt = lab.runtime_calling(
        "alpha",
        "memory.propose",
        serde_json::json!({ "content": format!("the token is {token}"), "type": "FACT" }),
        tool_capabilities(),
    );
    run(&rt, "here is the token").await;
    let (_, said) = lab.observed();
    assert!(said.contains("refused"), "{said}");
    assert!(!said.contains("ghp_"), "{said}");
    assert!(
        lab.events()
            .iter()
            .all(|e| e.event_type.as_str() != "memory.proposal.created")
    );
}

// History and the reasons for belief are readable.
#[tokio::test]
async fn history_as_of_and_why_explain_a_correction() {
    let lab = Lab::new();
    let host = lab.host();
    let me = Origin::person(oath_core::principal::LOCAL_USER, None);
    let old = remembered(
        &host
            .remember(
                &me,
                "deploys go out on Mondays",
                MemoryType::Decision,
                ScopeAnswer::Everywhere,
            )
            .unwrap(),
    );
    let then = memory_repo::get(&lab.db.reader().unwrap(), old)
        .unwrap()
        .unwrap()
        .valid_from
        .unwrap();
    let Proposed::Recorded {
        curated: Curated::Superseded { memory_id: new, .. },
        ..
    } = host
        .correct(&me, old, "deploys go out on Tuesdays")
        .unwrap()
    else {
        panic!()
    };

    let rt = lab.runtime_calling(
        "alpha",
        "memory.history",
        serde_json::json!({ "memory_id": new }),
        tool_capabilities(),
    );
    run(&rt, "history").await;
    let (ok, said) = lab.observed();
    assert!(ok, "{said}");
    let (first, second) = (
        said.find(&old.to_string()).unwrap(),
        said.find(&new.to_string()).unwrap(),
    );
    assert!(first < second, "oldest first: {said}");

    let rt = lab.runtime_calling(
        "alpha",
        "memory.as_of",
        serde_json::json!({ "query": "when do deploys go out", "at": then.to_rfc3339() }),
        tool_capabilities(),
    );
    run(&rt, "as of").await;
    let (_, said) = lab.observed();
    assert!(
        said.contains("Mondays") && !said.contains("Tuesdays"),
        "{said}"
    );

    let rt = lab.runtime_calling(
        "alpha",
        "memory.why",
        serde_json::json!({ "memory_id": new }),
        tool_capabilities(),
    );
    run(&rt, "why").await;
    let (_, said) = lab.observed();
    assert!(said.contains("SUPERSEDE"), "{said}");
    assert!(said.contains("USER_EXPLICIT"), "{said}");
    assert!(said.contains("person:"), "{said}");
}

// The tools need `memory.read`, decided by the broker.
#[tokio::test]
async fn without_memory_read_the_tools_are_denied() {
    let lab = Lab::new();
    let without: Vec<&str> = tool_capabilities()
        .into_iter()
        .filter(|c| *c != "memory.read")
        .collect();
    let rt = lab.runtime_calling(
        "alpha",
        "memory.search",
        serde_json::json!({ "query": "x" }),
        without,
    );
    run(&rt, "search").await;
    let (ok, said) = lab.observed();
    assert!(!ok);
    assert!(
        lab.events()
            .iter()
            .any(|e| e.event_type.as_str() == "capability.denied"),
        "{said}"
    );
}

// Found: an agent that reads a memory and proposes it back citing the read is
// repeating the memory, not corroborating it. A memory tool's operation is
// never citable evidence, so the loop adds no family and cannot raise the
// memory's confidence; another tool's observation still is.
#[tokio::test]
async fn a_memory_tools_operation_is_not_citable_evidence() {
    let lab = Lab::new();
    std::fs::write(
        lab.dir.path().join("alpha").join("NOTES.md"),
        "deploys: Tuesdays\n",
    )
    .unwrap();
    let script = serde_json::json!({ "turns": [
        call("memory.search", serde_json::json!({ "query": "when do deploys go out" })),
        call("inspect.file", serde_json::json!({ "path": "NOTES.md" })),
        text("done"),
    ] });
    let config = RuntimeConfig::new(
        lab.dir.path().join("alpha"),
        ModelSource::Scripted {
            script: script.to_string(),
        },
    )
    .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
    .granting(tool_capabilities())
    .unwrap();
    let rt = InProcessSessionRuntime::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
        config,
    )
    .unwrap();
    let session = run(&rt, "when do we deploy?").await;

    let connection = rusqlite::Connection::open(lab.dir.path().join("state.db")).unwrap();
    let operation = |kind: &str| -> oath_core::ids::OperationId {
        connection
            .query_row("SELECT id FROM operations WHERE kind = ?1", [kind], |row| {
                row.get::<_, String>(0)
            })
            .unwrap()
            .parse()
            .unwrap()
    };
    let (searched, inspected) = (operation("memory.search"), operation("inspect.file"));
    let reader = lab.db.reader().unwrap();
    assert!(
        memory_repo::operation_outcomes(&reader, session, &[searched])
            .unwrap()
            .is_empty(),
        "a memory read became evidence"
    );
    assert_eq!(
        memory_repo::operation_outcomes(&reader, session, &[inspected])
            .unwrap()
            .len(),
        1,
        "another tool's observation is still citable"
    );
}
