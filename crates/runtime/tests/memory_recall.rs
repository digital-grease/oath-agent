//! Recall: what a model is shown of memory (`cognition/12`).
//!
//! Through real sessions driven by the scripted model, read back from what
//! each model call's context manifest selected: a decision remembered in one
//! session reaches the next, a project's preference does not reach another
//! project, history is never shown as current, a shadow item only within its
//! own task and labelled as unverified, and every recall is recorded with its
//! scores and none of the memory's words.

use std::sync::Arc;

use oath_core::authority::EvidenceAuthority;
use oath_core::context::{Fidelity, FragmentKind};
use oath_core::event::{DomainEvent, EventEnvelope, RecallPath};
use oath_core::ids::{MemoryId, PrincipalId, SessionId, TurnId};
use oath_core::memory::{MemoryType, Proposer, ScopeAnswer};
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::memory::{Curated, MemoryHost, Origin, ProposalRequest, Proposed};
use oath_runtime::recall::{RecallRequest, Recalled};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::inference;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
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

    /// A runtime working in `project`, whose model answers each turn.
    fn runtime(&self, project: &str) -> InProcessSessionRuntime {
        let script: Vec<_> = (0..8).map(|i| text(&format!("answer {i}"))).collect();
        let config = RuntimeConfig::new(
            self.dir.path().join(project),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": script }).to_string(),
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

    fn host(&self) -> MemoryHost {
        MemoryHost::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
        )
    }

    fn of_type(&self, event_type: &str) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap()
            .into_iter()
            .filter(|e| e.event_type.as_str() == event_type)
            .collect()
    }

    /// The memories and shadow items the turn's model calls were shown.
    fn shown(&self, turn: TurnId) -> Vec<String> {
        let manifests =
            inference::list_manifests_for_turn(&self.db.reader().unwrap(), turn).unwrap();
        assert!(!manifests.is_empty(), "the turn made a model call");
        manifests
            .iter()
            .flat_map(|m| m.selected_fragments.iter())
            .filter(|f| f.kind == FragmentKind::Memory)
            .map(|f| f.source_ref.clone())
            .collect()
    }
}

async fn open(rt: &InProcessSessionRuntime, objective: &str) -> (SessionId, PrincipalId) {
    let id = rt.create_session(objective).await.unwrap();
    let principal = rt.snapshot(id).await.unwrap().session.principal_id;
    (id, principal)
}

async fn ask(rt: &InProcessSessionRuntime, session: SessionId, message: &str) -> TurnId {
    rt.prompt(session, message, Cancellation::new())
        .await
        .unwrap()
        .turn_id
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

fn shows(shown: &[String], memory: MemoryId) -> bool {
    shown.contains(&format!("memory:{memory}"))
}

// Roadmap first criterion: an explicit decision is recalled in a later session.
#[tokio::test]
async fn a_decision_remembered_in_one_session_is_shown_in_the_next() {
    let lab = Lab::new();
    let rt = lab.runtime("alpha");
    let (first, _) = open(&rt, "set up releases").await;
    ask(
        &rt,
        first,
        "remember everywhere: deploys go out on Tuesdays",
    )
    .await;
    let memory = match &lab.of_type("memory.created")[0].payload {
        DomainEvent::MemoryCreated(record) => record.memory_id,
        _ => unreachable!(),
    };

    let (second, _) = open(&rt, "plan the release").await;
    let turn = ask(&rt, second, "which day do deploys go out?").await;
    assert!(shows(&lab.shown(turn), memory), "{:?}", lab.shown(turn));
}

// Roadmap: a project-only preference does not leak into another project.
#[tokio::test]
async fn a_project_preference_is_shown_in_its_project_and_never_in_another() {
    let lab = Lab::new();
    let alpha = lab.runtime("alpha");
    let (session, person) = open(&alpha, "style").await;
    let origin = lab.host().session_origin(session).unwrap();
    let id = remembered(
        &lab.host()
            .remember(
                &Origin::person(person, origin.project),
                "indent with tabs",
                MemoryType::Preference,
                ScopeAnswer::Project,
            )
            .unwrap(),
    );

    // Ambient: a preference of the project is always in view there.
    let (here, _) = open(&alpha, "write code").await;
    let turn = ask(&alpha, here, "write a function").await;
    assert!(shows(&lab.shown(turn), id));

    // Never in another project, however close the words.
    let beta = lab.runtime("beta");
    let (there, _) = open(&beta, "write code").await;
    let turn = ask(&beta, there, "should I indent with tabs?").await;
    assert!(!shows(&lab.shown(turn), id), "{:?}", lab.shown(turn));
}

#[tokio::test]
async fn a_pinned_memory_is_always_in_view() {
    let lab = Lab::new();
    let rt = lab.runtime("alpha");
    let (session, person) = open(&rt, "anything").await;
    let host = lab.host();
    let id = remembered(
        &host
            .remember(
                &Origin::person(person, None),
                "the staging host is blue",
                MemoryType::Fact,
                ScopeAnswer::Everywhere,
            )
            .unwrap(),
    );
    host.pin(&Origin::person(person, None), id).unwrap();
    let turn = ask(&rt, session, "hello").await;
    assert!(shows(&lab.shown(turn), id));
}

// History is never shown as current, and explicit recall can still find it,
// ranked lower.
#[tokio::test]
async fn a_superseded_memory_is_not_shown_as_current_and_explicit_recall_finds_it_as_history() {
    let lab = Lab::new();
    let rt = lab.runtime("alpha");
    let (session, person) = open(&rt, "deploys").await;
    let host = lab.host();
    let me = Origin::person(person, None);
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
    let Proposed::Recorded {
        curated: Curated::Superseded { memory_id: new, .. },
        ..
    } = host
        .correct(&me, old, "deploys go out on Tuesdays")
        .unwrap()
    else {
        panic!()
    };

    let turn = ask(&rt, session, "when do deploys go out?").await;
    let shown = lab.shown(turn);
    assert!(shows(&shown, new), "{shown:?}");
    assert!(
        !shows(&shown, old),
        "history was shown as current: {shown:?}"
    );

    let origin = host.session_origin(session).unwrap();
    let found = host
        .recall(
            &origin,
            &RecallRequest {
                path: RecallPath::Explicit,
                query: "when do deploys go out",
                query_entities: &[],
                limit: 10,
                token_budget: None,
                include_history: true,
                at: None,
            },
            &|t: &str| t.len() as u64 / 4,
            None,
        )
        .unwrap();
    let ids: Vec<MemoryId> = found
        .iter()
        .filter_map(|r| match r {
            Recalled::Memory { memory, .. } => Some(memory.id),
            Recalled::Shadow { .. } => None,
        })
        .collect();
    assert_eq!(ids, vec![new, old], "both found, the current one first");
    let rendered = &found[1].fragment().renderings[1].text;
    assert!(rendered.contains("SUPERSEDED"), "{rendered}");
}

// A shadow item reaches proactive recall only from its own task, rendered as
// unverified.
#[tokio::test]
async fn a_shadow_item_is_shown_only_within_its_task_and_rendered_unverified() {
    let lab = Lab::new();
    let rt = lab.runtime("alpha");
    let (session, _) = open(&rt, "investigate the parser").await;
    ask(&rt, session, "look at the parser").await;
    let host = lab.host();
    let origin = host.session_origin(session).unwrap();
    let cited = lab.of_type("session.assistant_message.completed")[0].id;
    let Proposed::Recorded { proposal_id, .. } = host
        .propose(
            &origin,
            ProposalRequest {
                proposed_by: Proposer::Agent,
                authority: EvidenceAuthority::AgentInference,
                r#type: MemoryType::Hypothesis,
                content: "the parser backtracks on nested brackets".into(),
                entities: Vec::new(),
                rationale: String::new(),
                scope: None,
                source_events: vec![cited],
                supersedes: None,
                caused_by: None,
            },
        )
        .unwrap()
    else {
        panic!()
    };
    let shadow_ref = format!("memory-proposal:{proposal_id}");

    let turn = ask(&rt, session, "why does the parser backtrack?").await;
    assert!(
        lab.shown(turn).contains(&shadow_ref),
        "{:?}",
        lab.shown(turn)
    );

    let (elsewhere, _) = open(&rt, "a different task").await;
    let turn = ask(&rt, elsewhere, "why does the parser backtrack?").await;
    assert!(!lab.shown(turn).contains(&shadow_ref));

    let found = host
        .recall(
            &origin,
            &RecallRequest {
                path: RecallPath::Proactive,
                query: "parser backtracks",
                query_entities: &[],
                limit: 5,
                token_budget: None,
                include_history: false,
                at: None,
            },
            &|t: &str| t.len() as u64 / 4,
            None,
        )
        .unwrap();
    let fragment = found[0].fragment();
    let full = fragment
        .renderings
        .iter()
        .find(|r| r.fidelity == Fidelity::Full)
        .unwrap();
    assert!(full.text.starts_with("[SHADOW/UNVERIFIED"), "{}", full.text);
    assert_eq!(
        fragment.evidence_authority,
        Some(EvidenceAuthority::AgentInference)
    );
}

// Every recall is recorded with its plan and scores, and the record holds none
// of the memory's words.
#[tokio::test]
async fn every_recall_is_recorded_with_its_scores_and_none_of_the_words() {
    let lab = Lab::new();
    let rt = lab.runtime("alpha");
    let (session, person) = open(&rt, "anything").await;
    let host = lab.host();
    let id = remembered(
        &host
            .remember(
                &Origin::person(person, None),
                "the vault password rotates monthly",
                MemoryType::Fact,
                ScopeAnswer::Everywhere,
            )
            .unwrap(),
    );
    ask(&rt, session, "how often does the vault password rotate?").await;

    let recalls = lab.of_type("memory.recalled");
    let DomainEvent::MemoryRecalled(recall) = &recalls.last().unwrap().payload else {
        unreachable!()
    };
    assert_eq!(recall.path, RecallPath::Proactive);
    assert_eq!(recall.selected, vec![id]);
    let record = lab
        .artifacts
        .get(recall.candidates_artifact_id.unwrap())
        .unwrap();
    let record: serde_json::Value = serde_json::from_slice(&record).unwrap();
    let candidate = &record["candidates"][0];
    assert!(
        candidate["score"]["components"]["lexical"]
            .as_f64()
            .unwrap()
            > 0.0
    );
    assert!(candidate["score"]["total"].is_number());
    let text = String::from_utf8(serde_json::to_vec(&record).unwrap()).unwrap();
    assert!(!text.contains("rotates"), "{text}");

    // The recall counted as an access.
    let memory = oath_store::repository::memory::get(&lab.db.reader().unwrap(), id)
        .unwrap()
        .unwrap();
    assert!(memory.access_count >= 1);
}

// Found: full-text search runs within what the situation may see. However many
// better-matching memories another project holds, they do not crowd out this
// project's one.
#[tokio::test]
async fn out_of_scope_matches_do_not_crowd_out_an_in_scope_one() {
    let lab = Lab::new();
    let host = lab.host();
    let beta = lab.runtime("beta");
    let (there, person) = open(&beta, "elsewhere").await;
    let beta_project = host.session_origin(there).unwrap().project;
    let words = [
        "amber", "birch", "cedar", "delta", "ember", "fjord", "garnet", "harbor", "indigo",
        "juniper", "kelp", "lumen", "maple", "nectar", "onyx", "pebble", "quartz", "raven",
        "sable", "tundra",
    ];
    let mut made = 0;
    for a in words {
        for b in &words[..4] {
            if let Proposed::Recorded {
                curated: Curated::Promoted(_),
                ..
            } = host
                .remember(
                    &Origin::person(person, beta_project),
                    &format!("rollback rollback {a} {b}"),
                    MemoryType::Observation,
                    ScopeAnswer::Project,
                )
                .unwrap()
            {
                made += 1;
            }
        }
    }
    assert!(made > 50, "only {made} out-of-scope matches were made");

    let alpha = lab.runtime("alpha");
    let (here, _) = open(&alpha, "here").await;
    let origin = host.session_origin(here).unwrap();
    let id = remembered(
        &host
            .remember(
                &Origin::person(person, origin.project),
                "a rollback here needs the migration lock released first, then a restart of every worker in the pool",
                MemoryType::Observation,
                ScopeAnswer::Project,
            )
            .unwrap(),
    );
    let found: Vec<MemoryId> = host
        .recall(
            &origin,
            &RecallRequest {
                path: RecallPath::Explicit,
                query: "rollback",
                query_entities: &[],
                limit: 10,
                token_budget: None,
                include_history: false,
                at: None,
            },
            &|t: &str| t.len() as u64 / 4,
            None,
        )
        .unwrap()
        .into_iter()
        .filter_map(|r| match r {
            Recalled::Memory { memory, .. } => Some(memory.id),
            Recalled::Shadow { .. } => None,
        })
        .collect();
    assert_eq!(found, vec![id]);
}
