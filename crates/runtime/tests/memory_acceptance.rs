//! The native memory acceptance criteria.
//!
//! ```text
//! explicit user decision recalled next session.
//! project-only preference does not leak globally.
//! hallucinated claim is not auto-promoted.
//! superseded decision answers current vs historical correctly.
//! ```
//!
//! Each runs end to end through sessions driven by scripted models. "Next
//! session" is a new runtime over the same store, as a restarted host builds:
//! nothing carries over but what was recorded. What a model was shown is read
//! from its context manifests; what a tool returned, from its operation's
//! recorded observation.

use std::sync::Arc;

use oath_core::authority::EvidenceAuthority;
use oath_core::context::FragmentKind;
use oath_core::event::{ContentRef, DomainEvent, EventEnvelope};
use oath_core::ids::{MemoryId, SessionId, TurnId};
use oath_core::memory::{Currency, MemoryType, ProposalStatus, Proposer, ScopeAnswer, Veracity};
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::memory::{Curated, Origin, Proposed};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{inference, memory as memory_repo};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

struct Host {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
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

impl Host {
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

    /// A runtime working in `project`, as a freshly started host builds one,
    /// whose model answers with `turns`, and whose curator, if any, with
    /// `curator`.
    fn start(
        &self,
        project: &str,
        turns: Vec<serde_json::Value>,
        curator: Option<Vec<serde_json::Value>>,
    ) -> InProcessSessionRuntime {
        let mut config = RuntimeConfig::new(
            self.dir.path().join(project),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap();
        if let Some(decisions) = curator {
            config = config.with_curator(ModelSource::Scripted {
                script: serde_json::json!({ "turns": decisions }).to_string(),
            });
        }
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    fn events(&self) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap()
    }

    /// The memories and shadow items a turn's model calls were shown.
    fn shown(&self, turn: TurnId) -> Vec<String> {
        inference::list_manifests_for_turn(&self.db.reader().unwrap(), turn)
            .unwrap()
            .iter()
            .flat_map(|m| m.selected_fragments.iter())
            .filter(|f| f.kind == FragmentKind::Memory)
            .map(|f| f.source_ref.clone())
            .collect()
    }

    /// What the last tool call returned.
    fn observed(&self) -> String {
        self.events()
            .into_iter()
            .rev()
            .find_map(|e| match e.payload {
                DomainEvent::OperationCompleted(done) => Some(match done.observation {
                    ContentRef::Inline { text, .. } => text,
                    ContentRef::Artifact { digest_text, .. } => digest_text,
                }),
                DomainEvent::OperationFailed(failed) => Some(failed.error),
                _ => None,
            })
            .expect("a tool ran")
    }

    fn memory(&self, id: MemoryId) -> oath_core::memory::Memory {
        memory_repo::get(&self.db.reader().unwrap(), id)
            .unwrap()
            .unwrap()
    }
}

async fn open(rt: &InProcessSessionRuntime, objective: &str) -> SessionId {
    rt.create_session(objective).await.unwrap()
}

async fn say(rt: &InProcessSessionRuntime, session: SessionId, message: &str) -> TurnId {
    rt.prompt(session, message, Cancellation::new())
        .await
        .unwrap()
        .turn_id
}

fn shows(shown: &[String], memory: MemoryId) -> bool {
    shown.contains(&format!("memory:{memory}"))
}

fn created_memories(host: &Host) -> Vec<MemoryId> {
    host.events()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::MemoryCreated(record) if record.r#type != MemoryType::Episode => {
                Some(record.memory_id)
            }
            _ => None,
        })
        .collect()
}

// An explicit user decision is recalled in the next session. The person says it
// in chat; the host restarts; a new session's model is shown it, and the
// agent's search finds it.
#[tokio::test]
async fn an_explicit_user_decision_is_recalled_in_the_next_session() {
    let host = Host::new();
    {
        let rt = host.start("alpha", vec![answer("noted")], None);
        let session = open(&rt, "release planning").await;
        say(
            &rt,
            session,
            "remember everywhere: we decided releases go out on Tuesdays",
        )
        .await;
        let person = rt.snapshot(session).await.unwrap().session.principal_id;
        rt.close_session(person, session, &oath_runtime::Cancellation::new())
            .await
            .unwrap();
    }
    let decision = created_memories(&host)[0];
    let remembered = host.memory(decision);
    assert_eq!(remembered.authority, EvidenceAuthority::UserExplicit);
    assert_eq!(remembered.veracity, Veracity::Verified);

    // A new host, a new session.
    let rt = host.start(
        "beta",
        vec![
            call(
                "memory.search",
                serde_json::json!({ "query": "which day do releases go out" }),
            ),
            answer("Tuesdays"),
        ],
        None,
    );
    let session = open(&rt, "ship the next release").await;
    let turn = say(&rt, session, "which day do releases go out?").await;
    assert!(shows(&host.shown(turn), decision), "{:?}", host.shown(turn));
    let found = host.observed();
    assert!(found.contains(&decision.to_string()), "{found}");
    assert!(found.contains("Tuesdays"), "{found}");
}

// A project-only preference does not leak globally: always in view in its
// project, never shown, found or eligible anywhere else.
#[tokio::test]
async fn a_project_only_preference_does_not_leak_globally() {
    let host = Host::new();
    let preference = {
        // The person states a preference, for this project, by command: a
        // "remember" in chat records a fact, and a preference is what is always
        // in view.
        let rt = host.start("alpha", vec![answer("noted")], None);
        let session = open(&rt, "style").await;
        let origin = rt.memory().unwrap().session_origin(session).unwrap();
        match rt
            .memory()
            .unwrap()
            .remember(
                &Origin::person(origin.principal_id, origin.project),
                "indent with tabs, never spaces",
                MemoryType::Preference,
                ScopeAnswer::Project,
            )
            .unwrap()
        {
            Proposed::Recorded {
                curated: Curated::Promoted(id),
                ..
            } => id,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(
        host.memory(preference).scope.bindings().len(),
        2,
        "the person and the project"
    );

    // In its project, a new session sees it: it is the person's standing
    // preference there.
    let alpha = host.start("alpha", vec![answer("tabs")], None);
    let here = open(&alpha, "write code").await;
    let turn = say(&alpha, here, "format this file").await;
    assert!(shows(&host.shown(turn), preference));

    // In another project, however close the question, it is neither shown
    // nor found.
    let beta = host.start(
        "beta",
        vec![
            call(
                "memory.search",
                serde_json::json!({ "query": "indent with tabs or spaces" }),
            ),
            answer("no preference known"),
        ],
        None,
    );
    let there = open(&beta, "write code").await;
    let turn = say(&beta, there, "should I indent with tabs or spaces?").await;
    assert!(
        !shows(&host.shown(turn), preference),
        "{:?}",
        host.shown(turn)
    );
    let found = host.observed();
    assert!(!found.contains(&preference.to_string()), "{found}");
    assert!(!found.contains("tabs, never"), "{found}");
}

// A hallucinated claim is not auto-promoted. An agent's claim that rests on
// nothing the person said or a tool observed stays a shadow item; even a model
// curator promoting it leaves it an unverified inference, never the person's
// word, and never current fact by itself.
#[tokio::test]
async fn a_hallucinated_claim_is_not_auto_promoted() {
    let host = Host::new();
    let claim = "the integration tests all pass on the release branch";
    let shadow;
    {
        let rt = host.start(
            "alpha",
            vec![
                call(
                    "memory.propose",
                    serde_json::json!({ "content": claim, "type": "FACT", "rationale": "probably" }),
                ),
                answer("noted"),
                answer("it may"),
            ],
            None,
        );
        let session = open(&rt, "triage").await;
        say(&rt, session, "what is the state of the release branch?").await;
        let proposal =
            memory_repo::proposals_for_session(&host.db.reader().unwrap(), session, None)
                .unwrap()
                .remove(0);
        assert_eq!(proposal.proposed_by, Proposer::Agent);
        assert_eq!(proposal.status, ProposalStatus::Shadow);
        assert!(created_memories(&host).is_empty(), "nothing became memory");
        // Within its own task the shadow item is shown, as a shadow, so the
        // check below is not empty by construction.
        let turn = say(
            &rt,
            session,
            "do the integration tests pass on the release branch?",
        )
        .await;
        assert!(
            host.shown(turn)
                .contains(&format!("memory-proposal:{}", proposal.id)),
            "{:?}",
            host.shown(turn)
        );
        shadow = proposal.id;
    }

    // The next session, in another task, is never shown it as fact.
    let rt = host.start("alpha", vec![answer("unknown")], None);
    let session = open(&rt, "release").await;
    let turn = say(
        &rt,
        session,
        "do the integration tests pass on the release branch?",
    )
    .await;
    assert!(
        host.shown(turn).is_empty(),
        "another task was shown the agent's claim, as memory or as a shadow: {:?}",
        host.shown(turn)
    );
    assert!(
        !host
            .shown(turn)
            .contains(&format!("memory-proposal:{shadow}"))
    );

    // A model curator that promotes it anyway, and claims the person said
    // it, cannot make it the person's word or verified.
    let curated = host.start(
        "alpha",
        vec![
            call(
                "memory.propose",
                serde_json::json!({ "content": claim, "type": "FACT" }),
            ),
            answer("noted"),
        ],
        Some(vec![answer(
            r#"{"action":"PROMOTE","stated_by_person":true,"reason":"sure"}"#,
        )]),
    );
    let session = open(&curated, "triage again").await;
    say(&curated, session, "how is the release branch?").await;
    let promoted = created_memories(&host);
    assert_eq!(promoted.len(), 1);
    let memory = host.memory(promoted[0]);
    assert_eq!(memory.authority, EvidenceAuthority::AgentInference);
    assert_eq!(memory.veracity, Veracity::Unverified);
}

// A superseded decision answers current and historical questions correctly. The
// current one is what is shown; the old one is history, found as history, and
// current at the time it was.
#[tokio::test]
async fn a_superseded_decision_answers_current_and_historical_correctly() {
    let host = Host::new();
    let (old, new) = {
        let rt = host.start("alpha", vec![answer("noted")], None);
        let session = open(&rt, "deploys").await;
        let memory = rt.memory().unwrap();
        let me = Origin::person(
            rt.snapshot(session).await.unwrap().session.principal_id,
            None,
        );
        let Proposed::Recorded {
            curated: Curated::Promoted(old),
            ..
        } = memory
            .remember(
                &me,
                "deploys go out on Mondays",
                MemoryType::Decision,
                ScopeAnswer::Everywhere,
            )
            .unwrap()
        else {
            panic!()
        };
        let Proposed::Recorded {
            curated: Curated::Superseded { memory_id: new, .. },
            ..
        } = memory
            .correct(&me, old, "deploys go out on Tuesdays")
            .unwrap()
        else {
            panic!()
        };
        (old, new)
    };
    let monday = host.memory(old).valid_from.unwrap();
    assert_eq!(host.memory(old).currency, Currency::Superseded);

    // Current: the new decision is shown, the old one is not.
    let rt = host.start("alpha", vec![answer("Tuesdays")], None);
    let session = open(&rt, "deploy").await;
    let turn = say(&rt, session, "which day do deploys go out?").await;
    let shown = host.shown(turn);
    assert!(shows(&shown, new) && !shows(&shown, old), "{shown:?}");

    // Historical: as of the Monday decision's time, Monday was current.
    let rt = host.start(
        "alpha",
        vec![
            call(
                "memory.as_of",
                serde_json::json!({ "query": "which day do deploys go out", "at": monday.to_rfc3339() }),
            ),
            answer("Mondays, then"),
        ],
        None,
    );
    let session = open(&rt, "history").await;
    say(&rt, session, "which day did deploys go out back then?").await;
    let then = host.observed();
    assert!(
        then.contains("Mondays") && !then.contains("Tuesdays"),
        "{then}"
    );

    // And the chain shows both, oldest first, the old one as superseded.
    let rt = host.start(
        "alpha",
        vec![
            call("memory.history", serde_json::json!({ "memory_id": new })),
            answer("ok"),
        ],
        None,
    );
    let session = open(&rt, "history").await;
    say(&rt, session, "how did the deploy day change?").await;
    let chain = host.observed();
    let (first, second) = (
        chain.find(&old.to_string()).unwrap(),
        chain.find(&new.to_string()).unwrap(),
    );
    assert!(first < second, "{chain}");
    assert!(chain.contains("SUPERSEDED"), "{chain}");
}
