//! The context compiler acceptance criteria, each proved through real sessions
//! driven by the scripted model:
//!
//! 1. a long test log remains an artifact pointer or gist;
//! 2. a stale code fragment is excluded;
//! 3. task constraints survive compaction;
//! 4. a "context why" explains memory selection.
//!
//! Each is read back from what the host recorded: the operation's
//! observation, the artifacts, each model call's manifest, the checkpoint,
//! and the explanation `context.inspect` gives.

use std::sync::Arc;

use oath_core::capability::{
    GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope,
    ResourceMatch,
};
use oath_core::checkpoint::CheckpointBody;
use oath_core::context::{ContextManifest, ContextPriority, Fidelity, FragmentKind};
use oath_core::event::{DomainEvent, NewEvent, PolicyRuleCreated, StreamRef};
use oath_core::ids::{SessionId, TurnId};
use oath_core::memory::{MemoryType, ScopeAnswer};
use oath_core::principal::LOCAL_USER;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::inspect::{self, ManifestChoice};
use oath_runtime::memory::{Curated, MemoryHost, Origin, Proposed};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, InitialTask, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{
    constraint as constraint_repo, context, inference, session as session_repo, task as task_repo,
};
use oath_store::{
    Database, DatabaseConfig, EventQuery, EventStore, EventWriter, SqliteEventStore, StateMutation,
};

struct Host {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Host {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(
            workspace.join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 {\n    a - b\n}\n",
        )
        .unwrap();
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

    /// A runtime over this host's store whose model follows `turns`.
    fn runtime(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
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

    fn write(&self, relative: &str, content: &str) {
        std::fs::write(self.dir.path().join("workspace").join(relative), content).unwrap();
    }

    fn turns(&self, session: SessionId) -> Vec<TurnId> {
        session_repo::list_turns(&self.db.reader().unwrap(), session)
            .unwrap()
            .into_iter()
            .map(|turn| turn.id)
            .collect()
    }

    fn manifests(&self, turn: TurnId) -> Vec<ContextManifest> {
        inference::list_manifests_for_turn(&self.db.reader().unwrap(), turn).unwrap()
    }

    fn memory_host(&self) -> MemoryHost {
        MemoryHost::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
        )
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

async fn say(rt: &InProcessSessionRuntime, session: SessionId, message: &str) {
    rt.prompt(session, message, Cancellation::new())
        .await
        .unwrap();
}

// A long test log remains an artifact pointer or gist. Its observation holds
// the failure deep inside it and its tail, names the artifact that holds all of
// it, and never carries it whole; a later turn still sees it bounded; and the
// artifact holds every line.
#[tokio::test]
async fn a_long_test_log_remains_an_artifact_pointer_or_gist() {
    let host = Host::new();
    let log = "for i in $(seq 1 9000); do \
               if [ $i -eq 8500 ]; then echo \"test case_$i ... FAILED\"; \
               else echo \"test case_$i ... ok\"; fi; done; \
               echo 'test result: FAILED. 8999 passed; 1 failed'; exit 101";
    let rt = host.runtime(&[
        call(
            "exec",
            serde_json::json!({ "argv": ["/bin/sh", "-c", log], "timeout_ms": 30000 }),
        ),
        answer("case_8500 fails"),
        answer("it was case_8500"),
    ]);
    let session = rt.create_session("make the tests pass").await.unwrap();
    say(&rt, session, "run the tests").await;
    say(&rt, session, "which test failed?").await;

    let events = oath_store::SqliteEventStore::from_writer(&host.writer)
        .read(&EventQuery::for_session(session))
        .unwrap();
    let (observation, artifacts) = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::OperationCompleted(done) => match &done.observation {
                oath_core::event::ContentRef::Inline { text, .. } => Some((
                    text.clone(),
                    e.artifact_refs
                        .iter()
                        .map(|r| r.artifact_id)
                        .collect::<Vec<_>>(),
                )),
                oath_core::event::ContentRef::Artifact { .. } => None,
            },
            _ => None,
        })
        .expect("the run was recorded");
    assert!(observation.len() <= oath_runtime::tools::MAX_OBSERVATION_BYTES + 32);
    assert!(
        observation.contains("case_8500 ... FAILED"),
        "{observation}"
    );
    assert!(observation.contains("test result: FAILED"), "{observation}");
    assert!(!observation.contains("case_4000 ... ok"), "{observation}");
    let stdout = artifacts.first().expect("the log is an artifact");
    assert!(observation.contains(&stdout.to_string()), "{observation}");
    let whole = String::from_utf8(host.artifacts.get(*stdout).unwrap()).unwrap();
    assert_eq!(
        whole.lines().count(),
        9_001,
        "the artifact holds every line"
    );

    // The next turn sees the run as recent tail, bounded, never the log.
    let later = host.manifests(host.turns(session)[1]).pop().unwrap();
    let shown = later
        .selected_fragments
        .iter()
        .find(|f| f.source_ref.ends_with("(exec)"))
        .expect("the run reaches the next turn");
    assert_eq!(shown.priority, Some(ContextPriority::RecentTail));
    assert!(
        shown.token_cost < 1_000,
        "a bounded gist, not the log: {}",
        shown.token_cost
    );
}

// A stale code fragment is excluded. The file was read, then changed; the next
// compilation keeps only a pointer that names the change, at no fidelity that
// could carry the old code.
#[tokio::test]
async fn a_stale_code_fragment_is_excluded() {
    let host = Host::new();
    let rt = host.runtime(&[
        call("inspect.file", serde_json::json!({ "path": "src/lib.rs" })),
        answer("add subtracts"),
        answer("let me read it again"),
    ]);
    let code: String = (0..60)
        .map(|i| format!("pub fn helper_{i}(x: i32) -> i32 {{\n    x + {i}\n}}\n"))
        .collect();
    host.write("src/lib.rs", &code);
    let session = rt.create_session("fix add").await.unwrap();
    say(&rt, session, "what does add do?").await;

    // While it is fresh it is shown whole.
    let first = host.manifests(host.turns(session)[0]).pop().unwrap();
    let fresh = first
        .selected_fragments
        .iter()
        .find(|f| f.source_ref.ends_with("(inspect.file)"))
        .unwrap();
    assert_eq!(fresh.fidelity, Fidelity::Full);

    host.write(
        "src/lib.rs",
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
    );
    say(&rt, session, "and now?").await;

    let later = host.manifests(host.turns(session)[1]).pop().unwrap();
    let stale = later
        .selected_fragments
        .iter()
        .find(|f| f.source_ref == fresh.source_ref)
        .expect("kept only as a pointer");
    assert_eq!(stale.fidelity, Fidelity::Pointer);
    assert!(
        stale.reason.contains("stale: src/lib.rs changed since"),
        "{}",
        stale.reason
    );
    assert!(
        stale.token_cost < fresh.token_cost,
        "the old code is not carried"
    );
}

// Task constraints survive compaction. A constraint agreed at assignment and
// one the host discovered when policy refused a write are both rendered, at P2,
// in the compilation that compacts the conversation in which they arose, and
// the checkpoint lists both.
#[tokio::test]
async fn task_constraints_survive_compaction() {
    let host = Host::new();
    let deny = PolicyRule {
        id: oath_core::ids::PolicyRuleId::generate(),
        scope: PolicyScope::Global,
        effect: PolicyEffect::Deny,
        matcher: PolicyMatcher::Capability {
            capability: "filesystem.write".parse().unwrap(),
            resource: ResourceMatch::Any,
        },
        constraints: GrantConstraints::default(),
        source: PolicyLayer::User,
        priority: 0,
        trusted: true,
        approved_by: None,
        provenance: None,
        created_at: Timestamp::UNIX_EPOCH,
        revoked_at: None,
    };
    host.writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                Timestamp::UNIX_EPOCH,
                DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(&deny)),
            )
            .build(),
            vec![StateMutation::InsertPolicyRule(Box::new(deny.clone()))],
        )
        .unwrap();

    let mut script = vec![
        call(
            "patch",
            serde_json::json!({
                "path": "src/lib.rs",
                "operations": [{ "op": "REPLACE_RANGE", "first_line": 2, "last_line": 2,
                                 "content": "    a + b" }]
            }),
        ),
        answer("the write was refused"),
    ];
    script.extend((1..16).map(|i| answer(&format!("answer {i}"))));
    let rt = host.runtime(&script);
    let mut task = InitialTask::new("keep the release green");
    task.initial_constraints = vec!["never push on a Friday".to_owned()];
    let session = rt.create_session_with(None, task).await.unwrap();
    say(&rt, session, "fix add").await;
    for i in 1..16 {
        say(&rt, session, &format!("request {i}: check item {i}")).await;
    }

    let reader = host.db.reader().unwrap();
    let checkpoint = context::latest(&reader, session)
        .unwrap()
        .expect("the conversation was compacted");
    let body: CheckpointBody =
        serde_json::from_slice(&host.artifacts.get(checkpoint.body_artifact_id).unwrap()).unwrap();
    assert!(
        body.active_constraints
            .iter()
            .any(|c| c == "never push on a Friday"),
        "{:?}",
        body.active_constraints
    );
    assert!(
        body.active_constraints
            .iter()
            .any(|c| c.contains(&deny.id.to_string())),
        "{:?}",
        body.active_constraints
    );

    // The compilation that made the checkpoint: the refused turn's messages
    // have left the tail, and both constraints are still rendered at P2.
    let compacting = host
        .manifests(*host.turns(session).last().unwrap())
        .pop()
        .unwrap();
    assert!(
        compacting
            .selected_fragments
            .iter()
            .any(|f| f.kind == FragmentKind::Checkpoint)
    );
    let contract = compacting
        .selected_fragments
        .iter()
        .find(|f| f.source_ref.ends_with("/contract"))
        .expect("the contract, with its agreed constraint");
    assert_eq!(contract.priority, Some(ContextPriority::Anchors));
    assert_eq!(contract.fidelity, Fidelity::Full);
    let constraints = compacting
        .selected_fragments
        .iter()
        .find(|f| f.source_ref.ends_with("/constraints"))
        .expect("the discovered constraint");
    assert_eq!(constraints.priority, Some(ContextPriority::Anchors));
    assert!(constraints.reason.starts_with("mandatory: P2 anchors"));

    // The refused turn is behind the checkpoint's cut, so only the anchors
    // carry the constraints now, and the anchors hold their words: the
    // fragments the compiler rendered at FULL are built from these records.
    let refused = host.turns(session)[0];
    let events = SqliteEventStore::from_writer(&host.writer)
        .read(&EventQuery::for_session(session))
        .unwrap();
    let refused_ended = events
        .iter()
        .find(|e| matches!(&e.payload, DomainEvent::TurnCompleted(t) if t.turn_id == refused))
        .expect("the refused turn completed");
    assert!(refused_ended.global_seq <= checkpoint.covered_through.global_seq);
    let state = session_repo::get(&reader, session).unwrap().unwrap();
    let task_id = state.current_task_id.unwrap();
    let task = task_repo::get(&reader, task_id).unwrap().unwrap();
    // The person's term, in their own fragment, compiled at P2 whole as the
    // contract is.
    assert!(
        oath_runtime::situation::user_constraints_fragment(&task, &[])
            .unwrap()
            .renderings
            .iter()
            .find(|r| r.fidelity == Fidelity::Full)
            .unwrap()
            .text
            .contains("never push on a Friday")
    );
    let persons = compacting
        .selected_fragments
        .iter()
        .find(|f| f.source_ref.ends_with("/user_constraints"))
        .expect("the person's constraint");
    assert_eq!(persons.priority, Some(ContextPriority::Anchors));
    assert_eq!(persons.fidelity, Fidelity::Full);
    let discovered = constraint_repo::list_for_task(&reader, task_id).unwrap();
    let rendered = oath_runtime::situation::constraints_fragment(&discovered).unwrap();
    assert_eq!(
        format!("task:{task_id}/constraints"),
        constraints.source_ref
    );
    assert!(
        rendered.renderings[0].text.contains(&deny.id.to_string()),
        "{}",
        rendered.renderings[0].text
    );
}

// A "context why" explains memory selection: the memory a context showed is
// explained by the recall that chose it, its path and channels, its rank among
// the candidates and its score's components.
#[tokio::test]
async fn context_why_explains_memory_selection() {
    let host = Host::new();
    let decision = match host
        .memory_host()
        .remember(
            &Origin::person(LOCAL_USER, None),
            "deploys go out on Tuesdays",
            MemoryType::Decision,
            ScopeAnswer::Everywhere,
        )
        .unwrap()
    {
        Proposed::Recorded {
            curated: Curated::Promoted(id),
            ..
        } => id,
        other => panic!("{other:?}"),
    };
    let rt = host.runtime(&[answer("on Tuesdays")]);
    let session = rt.create_session("plan the release").await.unwrap();
    say(&rt, session, "when do deploys go out?").await;

    let explained = inspect::explain_context(
        &host.db,
        &oath_store::SqliteEventStore::from_writer(&host.writer),
        &host.artifacts,
        session,
        ManifestChoice::Latest,
    )
    .unwrap();
    let source = format!("memory:{decision}");
    let shown = explained
        .manifest
        .selected_fragments
        .iter()
        .find(|f| f.source_ref == source)
        .expect("the decision was shown");
    assert!(
        shown.reason.starts_with("fitted: P3 working set"),
        "{}",
        shown.reason
    );
    let why = explained.recalls.get(&source).expect("and explained");
    assert_eq!(why.path, oath_core::event::RecallPath::Proactive);
    assert!(
        why.channels
            .contains(&oath_core::event::RecallChannel::Lexical)
    );
    assert_eq!(why.rank, 1);
    assert!(why.score.components.lexical > 0.0);
    assert!(why.score.components.authority > 0.0);
    assert!(why.score.total > 0.0);
}
