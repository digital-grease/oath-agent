//! Explaining a context and showing a person their memory.
//!
//! Through real sessions driven by the scripted model: a manifest is explained
//! with its budget and reasons, and a memory it showed with why recall chose
//! it; a person's listing holds their memories and not another's, filters,
//! and shows a forgotten memory as forgotten; and a memory is shown with what
//! made it.

use std::sync::Arc;

use oath_core::ids::{MemoryId, SessionId};
use oath_core::memory::{CurationAction, Currency, Memory, MemoryType, RetentionTier, ScopeAnswer};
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
    _dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    runtime: InProcessSessionRuntime,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new(answers: usize) -> Self {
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
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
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

// A memory is explained by its own turn's recall, not a later one's, and its
// rank is its place among that recall's candidates by score.
#[tokio::test]
async fn a_memory_is_explained_by_its_own_turns_recall_and_its_place_in_it() {
    let lab = Lab::new(2);
    let me = Origin::person(LOCAL_USER, None);
    let deploys = remembered(
        lab.host()
            .remember(
                &me,
                "deploys go out on Tuesdays",
                MemoryType::Decision,
                ScopeAnswer::Everywhere,
            )
            .unwrap(),
    );
    let wal = remembered(
        lab.host()
            .remember(
                &me,
                "the database runs in WAL mode",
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
    let first = lab.explain(session, ManifestChoice::Latest).unwrap();
    lab.runtime
        .prompt(
            session,
            "do deploys on Tuesdays need the database in WAL mode?",
            Cancellation::new(),
        )
        .await
        .unwrap();
    let second = lab.explain(session, ManifestChoice::Latest).unwrap();
    assert_ne!(first.manifest.id, second.manifest.id);

    let deploys_ref = format!("memory:{deploys}");
    let wal_ref = format!("memory:{wal}");
    let later = second.recalls.get(&deploys_ref).expect("recalled again");
    let other = second.recalls.get(&wal_ref).expect("and the other with it");
    let mut ranks = [later.rank, other.rank];
    ranks.sort_unstable();
    assert_eq!(ranks, [1, 2], "each has its own place by score");
    assert!(later.of >= 2 && later.of == other.of);
    assert!(
        (later.rank < other.rank) == (later.score.total > other.score.total),
        "the higher score ranks first"
    );

    // Asked again of the first turn, after the second's recall: still the
    // first turn's own.
    let again = lab
        .explain(session, ManifestChoice::Manifest(first.manifest.id))
        .unwrap();
    let earlier = again.recalls.get(&deploys_ref).expect("explained");
    assert_eq!(earlier, first.recalls.get(&deploys_ref).unwrap());
    assert!(
        earlier.of < later.of || earlier.score != later.score,
        "the two recalls differ, so the window decided which explained it: {earlier:?} {later:?}"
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

// A memory bound to no person is in everyone's listing, and each filter keeps
// exactly what it names; a limit holds a page to its size.
#[tokio::test]
async fn a_listing_holds_a_memory_bound_to_no_one_and_each_filter_keeps_its_own() {
    use oath_core::authority::EvidenceAuthority;
    use oath_core::event::{DomainEvent, MemoryCreated, NewEvent, StreamRef};
    use oath_core::memory::{
        MemoryCreator, MemoryScope, MemoryVisibility, ScopeBinding, ScopeKind, UnitInterval,
        Veracity,
    };
    use oath_core::time::Clock;
    use oath_store::StateMutation;

    let lab = Lab::new(0);
    let host = lab.host();
    let me = Origin::person(LOCAL_USER, None);
    let decision = remembered(
        host.remember(
            &me,
            "use WAL mode",
            MemoryType::Decision,
            ScopeAnswer::Everywhere,
        )
        .unwrap(),
    );
    let preference = remembered(
        host.remember(
            &me,
            "tabs, never spaces",
            MemoryType::Preference,
            ScopeAnswer::Everywhere,
        )
        .unwrap(),
    );
    host.pin(&me, preference).unwrap();

    // A project's memory bound to no person, unverified and superseded, where
    // a person's own statements are verified and active.
    let project: oath_core::ids::WorkspaceId = lab.writer.ids().next();
    let now = lab.clock.now();
    let shared = Memory {
        id: lab.writer.ids().next(),
        r#type: MemoryType::Fact,
        subtype: None,
        content: "the build uses cargo".into(),
        scope: MemoryScope::new([ScopeBinding::Project(project)]).unwrap(),
        importance: UnitInterval::ONE,
        confidence: UnitInterval::ONE,
        authority: EvidenceAuthority::AgentInference,
        veracity: Veracity::Unverified,
        currency: Currency::Superseded,
        retention_tier: RetentionTier::Normal,
        retrieval_priority: UnitInterval::ONE,
        visibility: MemoryVisibility::SharedCanonical,
        valid_from: Some(now),
        valid_until: Some(now),
        last_verified_at: None,
        created_at: now,
        updated_at: now,
        last_accessed_at: None,
        access_count: 0,
        entities: Vec::new(),
        tags: Vec::new(),
        created_by: MemoryCreator::Consolidation,
        curator_version: None,
        forgotten_at: None,
    };
    let created = MemoryCreated {
        memory_id: shared.id,
        r#type: shared.r#type,
        authority: shared.authority,
        veracity: shared.veracity,
        currency: shared.currency,
        retention_tier: shared.retention_tier,
        importance: shared.importance,
        confidence: shared.confidence,
        retrieval_priority: shared.retrieval_priority,
        scope: shared.scope.clone(),
        created_by: shared.created_by,
        curator_version: None,
        valid_from: shared.valid_from,
        valid_until: shared.valid_until,
        body_artifact_id: lab
            .artifacts
            .put(
                br#"{"content":"the build uses cargo","entities":[],"tags":[]}"#,
                oath_store::artifact::PutRequest::new(
                    oath_core::artifact::ArtifactKind::Blob,
                    "application/json",
                ),
            )
            .unwrap()
            .id,
        evidence: Vec::new(),
        embedding_space_id: None,
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                now,
                DomainEvent::MemoryCreated(created),
            )
            .build(),
            vec![StateMutation::InsertMemory {
                memory: Box::new(shared.clone()),
                evidence: Vec::new(),
            }],
        )
        .unwrap();
    let shared = shared.id;

    let list = |filter: MemoryFilter, limit: usize| -> Vec<MemoryId> {
        inspect::list_memories(&lab.db, LOCAL_USER, filter, limit, None)
            .unwrap()
            .iter()
            .map(|m| m.id)
            .collect()
    };
    let all = MemoryFilter::default();
    assert_eq!(
        list(all, 50),
        vec![shared, preference, decision],
        "bound to no person, so it is mine to see"
    );
    assert_eq!(list(all, 2), vec![shared, preference], "a page of two");
    assert_eq!(
        list(
            MemoryFilter {
                scope: Some(ScopeKind::Project),
                ..all
            },
            50
        ),
        vec![shared]
    );
    assert_eq!(
        list(
            MemoryFilter {
                scope: Some(ScopeKind::User),
                ..all
            },
            50
        ),
        vec![preference, decision]
    );
    assert_eq!(
        list(
            MemoryFilter {
                veracity: Some(Veracity::Unverified),
                ..all
            },
            50
        ),
        vec![shared]
    );
    assert_eq!(
        list(
            MemoryFilter {
                currency: Some(Currency::Superseded),
                ..all
            },
            50
        ),
        vec![shared]
    );
    assert_eq!(
        list(
            MemoryFilter {
                pinned: Some(true),
                ..all
            },
            50
        ),
        vec![preference]
    );
    assert_eq!(
        list(
            MemoryFilter {
                pinned: Some(false),
                ..all
            },
            50
        ),
        vec![shared, decision]
    );
    assert_eq!(
        inspect::memory_detail(&lab.db, LOCAL_USER, shared)
            .unwrap()
            .memory
            .content,
        "the build uses cargo",
        "and shown"
    );
}

// `context.inspect` shows the person's constraints as the fragment they were
// compiled into, its standing and role `USER_CONSTRAINT`, as the wire spells
// it, and the demand it was planned from requires the role.
#[tokio::test]
async fn a_context_shows_the_persons_constraints_at_their_own_standing() {
    let lab = Lab::new(1);
    let session = lab
        .runtime
        .create_session_with(
            None,
            oath_runtime::InitialTask::new("plan deploys")
                .with_constraints(vec!["never deploy on a Friday".to_owned()]),
        )
        .await
        .unwrap();
    lab.runtime
        .prompt(session, "when do deploys go out?", Cancellation::new())
        .await
        .unwrap();

    let explained = lab.explain(session, ManifestChoice::Latest).unwrap();
    let persons = explained
        .manifest
        .selected_fragments
        .iter()
        .find(|f| f.source_ref.ends_with("/user_constraints"))
        .expect("the person's constraints were compiled");
    assert_eq!(
        persons.context_authority,
        oath_core::context::ContextAuthority::UserConstraint
    );
    assert_eq!(
        persons.semantic_role,
        oath_core::context::SemanticRole::UserConstraint
    );
    // As the wire spells it: `ContextStanding` is the domain's spelling
    // (`oath-protocol`'s `each_standing_and_role_crosses_the_wire_as_the_domain_spells_it`).
    assert_eq!(
        serde_json::to_value(persons.context_authority).unwrap(),
        "USER_CONSTRAINT"
    );
    let demand = oath_store::repository::inference::get_demand(
        &lab.db.reader().unwrap(),
        explained.manifest.context_demand_id,
    )
    .unwrap()
    .unwrap();
    assert!(
        demand
            .mandatory_semantic_roles
            .contains(&oath_core::context::SemanticRole::UserConstraint)
    );
}
