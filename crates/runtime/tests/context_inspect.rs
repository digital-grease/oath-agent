//! Explaining a context and showing a person their memory.
//!
//! Through real sessions driven by the scripted model: a manifest is explained
//! with its budget and reasons, and a memory it showed with why recall chose
//! it; a person's listing holds their memories and not another's, filters,
//! and shows a forgotten memory as forgotten; and a memory is shown with what
//! made it.

use std::sync::Arc;

use oath_core::ids::{MemoryId, SessionId};
use oath_core::memory::{CurationAction, MemoryType, ScopeAnswer};
use oath_core::principal::LOCAL_USER;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::inspect::{self, ManifestChoice, MemoryFilter};
use oath_runtime::memory::{Curated, ForgetTarget, MemoryHost, Origin, Proposed};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, RuntimeError,
    SessionRuntime, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventWriter, SqliteEventStore};

struct Lab {
    _dir: tempfile::TempDir,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    runtime: InProcessSessionRuntime,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new(answers: usize) -> Self {
        let dir = tempfile::tempdir().unwrap();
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
        let turns: Vec<_> = (0..answers)
            .map(|i| {
                serde_json::json!({
                    "kind": "RESPOND",
                    "finish_reason": "STOP",
                    "items": [{ "kind": "ASSISTANT_TEXT", "text": format!("answer {i}") }]
                })
            })
            .collect();
        let config = RuntimeConfig::new(
            dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
        )
        .granting(tool_capabilities())
        .unwrap();
        let runtime = InProcessSessionRuntime::new(
            Arc::clone(&db),
            Arc::clone(&writer),
            Arc::clone(&artifacts),
            clock.clone(),
            config,
        )
        .unwrap();
        Self {
            _dir: dir,
            db,
            writer,
            artifacts,
            runtime,
            clock,
        }
    }

    fn host(&self) -> MemoryHost {
        MemoryHost::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
        )
    }

    fn explain(
        &self,
        session: SessionId,
        choice: ManifestChoice,
    ) -> Result<inspect::ContextExplanation, RuntimeError> {
        inspect::explain_context(
            &self.db,
            &SqliteEventStore::from_writer(&self.writer),
            &self.artifacts,
            session,
            choice,
        )
    }
}

fn remembered(proposed: Proposed) -> MemoryId {
    match proposed {
        Proposed::Recorded {
            curated: Curated::Promoted(id),
            ..
        } => id,
        other => panic!("{other:?}"),
    }
}

// A context is explained by its manifest: the budget it was compiled under,
// what it spent, and for a memory it showed, why recall chose it, with the
// components of its score.
#[tokio::test]
async fn a_context_is_explained_with_its_budget_and_why_recall_chose_a_memory() {
    let lab = Lab::new(1);
    let me = Origin::person(LOCAL_USER, None);
    let decision = remembered(
        lab.host()
            .remember(
                &me,
                "deploys go out on Tuesdays",
                MemoryType::Decision,
                ScopeAnswer::Everywhere,
            )
            .unwrap(),
    );
    let session = lab.runtime.create_session("plan deploys").await.unwrap();
    lab.runtime
        .prompt(session, "when do deploys go out?", Cancellation::new())
        .await
        .unwrap();

    let explained = lab.explain(session, ManifestChoice::Latest).unwrap();
    let manifest = &explained.manifest;
    assert_eq!(
        explained.spent,
        manifest
            .selected_fragments
            .iter()
            .map(|f| f.token_cost)
            .sum::<u64>()
    );
    assert!(manifest.optional_budget.is_some());
    let source = format!("memory:{decision}");
    assert!(
        manifest
            .selected_fragments
            .iter()
            .any(|f| f.source_ref == source),
        "the decision was shown"
    );
    let why = explained.recalls.get(&source).expect("and why is known");
    assert!(why.rank >= 1 && why.rank <= why.of);
    assert!(!why.channels.is_empty());
    assert!(why.score.total > 0.0);

    // The same manifest, by its turn and by its identity.
    let turn = manifest.turn_id.unwrap();
    assert_eq!(
        lab.explain(session, ManifestChoice::Turn(turn))
            .unwrap()
            .manifest
            .id,
        manifest.id
    );
    assert_eq!(
        lab.explain(session, ManifestChoice::Manifest(manifest.id))
            .unwrap()
            .manifest
            .id,
        manifest.id
    );
}

// A manifest is explained only as the session it belongs to: asked of
// another, it is not found.
#[tokio::test]
async fn another_sessions_manifest_is_not_found() {
    let lab = Lab::new(2);
    let first = lab.runtime.create_session("one").await.unwrap();
    lab.runtime
        .prompt(first, "hello", Cancellation::new())
        .await
        .unwrap();
    let second = lab.runtime.create_session("two").await.unwrap();
    let theirs = lab
        .explain(first, ManifestChoice::Latest)
        .unwrap()
        .manifest
        .id;
    assert!(matches!(
        lab.explain(second, ManifestChoice::Manifest(theirs))
            .unwrap_err(),
        RuntimeError::NotFound(_)
    ));
    assert!(matches!(
        lab.explain(second, ManifestChoice::Latest).unwrap_err(),
        RuntimeError::NotFound(_)
    ));
}

// A person's listing holds theirs and memories bound to no person, newest
// first; another person's is neither listed nor shown; a filter keeps what it
// names; a forgotten memory is listed without its words.
#[tokio::test]
async fn a_person_lists_and_shows_their_own_memory_only() {
    let lab = Lab::new(0);
    let host = lab.host();
    let me = Origin::person(LOCAL_USER, None);
    let someone: oath_core::ids::PrincipalId = lab.writer.ids().next();
    let mine_first = remembered(
        host.remember(
            &me,
            "use WAL mode",
            MemoryType::Decision,
            ScopeAnswer::Everywhere,
        )
        .unwrap(),
    );
    let mine_later = remembered(
        host.remember(
            &me,
            "tabs, never spaces",
            MemoryType::Preference,
            ScopeAnswer::Everywhere,
        )
        .unwrap(),
    );
    let theirs = remembered(
        host.remember(
            &Origin::person(someone, None),
            "their secret plan",
            MemoryType::Fact,
            ScopeAnswer::Everywhere,
        )
        .unwrap(),
    );

    let listed =
        inspect::list_memories(&lab.db, LOCAL_USER, MemoryFilter::default(), 50, None).unwrap();
    let ids: Vec<MemoryId> = listed.iter().map(|m| m.id).collect();
    assert_eq!(ids, vec![mine_later, mine_first], "newest first, mine only");

    let decisions = inspect::list_memories(
        &lab.db,
        LOCAL_USER,
        MemoryFilter {
            kind: Some(MemoryType::Decision),
            ..MemoryFilter::default()
        },
        50,
        None,
    )
    .unwrap();
    assert_eq!(
        decisions.iter().map(|m| m.id).collect::<Vec<_>>(),
        vec![mine_first]
    );
    let page = inspect::list_memories(
        &lab.db,
        LOCAL_USER,
        MemoryFilter::default(),
        50,
        Some(mine_later),
    )
    .unwrap();
    assert_eq!(
        page.iter().map(|m| m.id).collect::<Vec<_>>(),
        vec![mine_first]
    );

    assert!(matches!(
        inspect::memory_detail(&lab.db, LOCAL_USER, theirs).unwrap_err(),
        RuntimeError::NotFound(_)
    ));
    let detail = inspect::memory_detail(&lab.db, LOCAL_USER, mine_first).unwrap();
    assert_eq!(detail.memory.content, "use WAL mode");
    assert!(!detail.evidence.is_empty(), "what made it is shown");
    assert!(
        detail
            .curations
            .iter()
            .any(|c| c.action == CurationAction::Promote)
    );

    host.forget(&me, ForgetTarget::Memory(mine_first)).unwrap();
    let after =
        inspect::list_memories(&lab.db, LOCAL_USER, MemoryFilter::default(), 50, None).unwrap();
    let forgotten = after.iter().find(|m| m.id == mine_first).unwrap();
    assert!(forgotten.forgotten_at.is_some());
    assert!(forgotten.content.is_empty());
}
