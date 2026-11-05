//! Embeddings and the semantic channel.
//!
//! With a deterministic stand-in for an embedding source: words hashed into a
//! small vector, with a few synonyms sharing a bucket, so that a query can be
//! near a memory it shares no word with. What is tested is memory's handling
//! of vectors, not a model: a space begins once and is named where content
//! went, recall compares only within the space, a failing source is recorded
//! and recall goes on, and the index rebuilds from canonical memory.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use oath_core::event::{DomainEvent, EventEnvelope, RecallChannel, RecallPath};
use oath_core::ids::MemoryId;
use oath_core::memory::{EmbeddingSource, MemoryType, ScopeAnswer};
use oath_core::principal::LOCAL_USER;
use oath_core::time::{FixedClock, Timestamp};
use oath_inference::embedding::{EmbedError, EmbedPurpose, Embedder, EmbedderIdentity};
use oath_runtime::memory::{Curated, ForgetTarget, MemoryHost, Origin, Proposed};
use oath_runtime::recall::{RecallRequest, Recalled};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::memory as memory_repo;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

const DIMENSIONS: usize = 16;

/// Words to buckets, synonyms together.
fn bucket(word: &str) -> usize {
    let word = word
        .trim_matches(|c: char| !c.is_alphanumeric())
        .to_lowercase();
    let canonical = match word.as_str() {
        "deploy" | "deploys" | "ship" | "ships" | "release" | "releases" => "deploy",
        "tuesday" | "tuesdays" | "weekly" => "tuesday",
        other => other,
    };
    canonical
        .bytes()
        .fold(7_usize, |h, b| h.wrapping_mul(31).wrapping_add(b as usize))
        % DIMENSIONS
}

#[derive(Debug)]
struct Words {
    identity: EmbedderIdentity,
    failing: AtomicBool,
}

impl Words {
    fn new(model: &str) -> Arc<Self> {
        Arc::new(Self {
            identity: EmbedderIdentity {
                source: EmbeddingSource::Endpoint,
                model: model.to_owned(),
                deployment: "http://127.0.0.1:1/v1/embeddings".to_owned(),
                dimensions: DIMENSIONS as u32,
            },
            failing: AtomicBool::new(false),
        })
    }
}

impl Embedder for Words {
    fn identity(&self) -> &EmbedderIdentity {
        &self.identity
    }

    fn embed(&self, texts: &[String], _purpose: EmbedPurpose) -> Result<Vec<Vec<f32>>, EmbedError> {
        if self.failing.load(Ordering::Relaxed) {
            return Err(EmbedError::Source("the stand-in is down".to_owned()));
        }
        Ok(texts
            .iter()
            .map(|text| {
                // Only words that carry meaning here; the rest would make
                // every two sentences a little alike.
                let mut v = [0.0_f32; DIMENSIONS];
                for word in text.split_whitespace().filter(|w| w.len() > 3) {
                    v[bucket(word)] += 1.0;
                }
                let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
                v.iter().map(|x| x / norm).collect()
            })
            .collect())
    }
}

struct Lab {
    _dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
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
            _dir: dir,
            db,
            writer,
            artifacts,
            clock,
        }
    }

    fn host(&self, embedder: Option<Arc<Words>>) -> MemoryHost {
        let host = MemoryHost::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
        );
        match embedder {
            Some(embedder) => host.with_embedder(embedder),
            None => host,
        }
    }

    fn of_type(&self, event_type: &str) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap()
            .into_iter()
            .filter(|e| e.event_type.as_str() == event_type)
            .collect()
    }
}

fn me() -> Origin {
    Origin::person(LOCAL_USER, None)
}

fn remember(host: &MemoryHost, content: &str) -> MemoryId {
    match host
        .remember(
            &me(),
            content,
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
    }
}

fn search(host: &MemoryHost, query: &str) -> Vec<MemoryId> {
    host.recall(
        &me(),
        &RecallRequest {
            path: RecallPath::Explicit,
            query,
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
    .collect()
}

fn last_recall(lab: &Lab) -> oath_core::event::MemoryRecalled {
    match &lab.of_type("memory.recalled").last().unwrap().payload {
        DomainEvent::MemoryRecalled(recall) => recall.clone(),
        _ => unreachable!(),
    }
}

// Where a memory's words went is recorded with it, and a space begins once.
#[test]
fn a_memory_is_embedded_when_created_and_its_record_names_the_space() {
    let lab = Lab::new();
    let host = lab.host(Some(Words::new("words-1")));
    let first = remember(&host, "deploys go out on Tuesdays");
    remember(&host, "the store uses write ahead logging");

    let spaces = lab.of_type("memory.embedding_space.created");
    assert_eq!(spaces.len(), 1, "one space, begun once");
    let DomainEvent::EmbeddingSpaceCreated(space) = &spaces[0].payload else {
        unreachable!()
    };
    assert_eq!(space.model, "words-1");
    let created = lab
        .of_type("memory.created")
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::MemoryCreated(record) if record.memory_id == first => Some(record),
            _ => None,
        })
        .unwrap();
    assert_eq!(created.embedding_space_id, Some(space.space_id));
    assert_eq!(
        memory_repo::vectors(&lab.db.reader().unwrap(), space.space_id)
            .unwrap()
            .len(),
        2
    );
}

// Semantic channel: a query near a memory it shares no word with.
#[test]
fn semantic_recall_finds_a_memory_that_shares_no_word_with_the_query() {
    let lab = Lab::new();
    let host = lab.host(Some(Words::new("words-1")));
    let id = remember(&host, "deploys go out on Tuesdays");
    remember(&host, "the store uses write ahead logging");

    assert_eq!(search(&host, "which weekday ships releases"), vec![id]);
    let recall = last_recall(&lab);
    assert!(recall.channels.contains(&RecallChannel::Semantic));
    assert!(recall.embedding_space_id.is_some());

    // Without a source, the same query finds nothing, and the recall says it
    // had no semantic channel.
    let plain = lab.host(None);
    assert!(search(&plain, "which weekday ships releases").is_empty());
}

// An embedding source failing is recorded, and memory and recall go on without
// it.
#[test]
fn a_failing_source_is_recorded_and_memory_and_recall_go_on() {
    let lab = Lab::new();
    let words = Words::new("words-1");
    let host = lab.host(Some(Arc::clone(&words)));
    words.failing.store(true, Ordering::Relaxed);
    let id = remember(&host, "deploys go out on Tuesdays");
    let created = lab.of_type("memory.created");
    let DomainEvent::MemoryCreated(record) = &created[0].payload else {
        unreachable!()
    };
    assert_eq!(record.embedding_space_id, None, "nothing was embedded");

    assert_eq!(
        search(&host, "deploys"),
        vec![id],
        "the full-text channel still answers"
    );
    let recall = last_recall(&lab);
    assert_eq!(recall.failed_channels, vec![RecallChannel::Semantic]);
    assert_eq!(recall.embedding_space_id, None);
}

// The index is derived and rebuilt from canonical memory.
#[test]
fn the_index_rebuilds_from_canonical_memory_and_skips_what_was_forgotten() {
    let lab = Lab::new();
    let words = Words::new("words-1");
    let host = lab.host(Some(Arc::clone(&words)));
    words.failing.store(true, Ordering::Relaxed);
    remember(&host, "deploys go out on Tuesdays");
    let gone = remember(&host, "the old staging host is red");
    host.forget(&me(), ForgetTarget::Memory(gone)).unwrap();
    words.failing.store(false, Ordering::Relaxed);

    let (space, vectors) = host.rebuild_index().unwrap().unwrap();
    assert_eq!(vectors, 1, "the forgotten memory is not embedded again");
    assert_eq!(
        memory_repo::vectors(&lab.db.reader().unwrap(), space)
            .unwrap()
            .len(),
        1
    );
    let rebuilt = lab.of_type("memory.index.rebuilt");
    assert_eq!(rebuilt.len(), 1);
    assert!(!search(&host, "which weekday ships releases").is_empty());
}

// Vectors are compared only within the space a query was embedded in; another
// model's are not comparable.
#[test]
fn another_models_vectors_are_never_compared() {
    let lab = Lab::new();
    let id = remember(
        &lab.host(Some(Words::new("words-1"))),
        "deploys go out on Tuesdays",
    );
    let other = lab.host(Some(Words::new("words-2")));
    assert!(search(&other, "which weekday ships releases").is_empty());
    assert_eq!(lab.of_type("memory.embedding_space.created").len(), 2);
    // Rebuilt into the new space, it is found.
    other.rebuild_index().unwrap();
    assert_eq!(search(&other, "which weekday ships releases"), vec![id]);
}

// Found: a vector computed while a forget committed is not written back, so a
// forgotten memory's meaning does not survive it in the index.
#[test]
fn a_vector_for_a_forgotten_memory_is_not_written_back() {
    let lab = Lab::new();
    let host = lab.host(Some(Words::new("words-1")));
    let id = remember(&host, "deploys go out on Tuesdays");
    let space = lab
        .of_type("memory.embedding_space.created")
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::EmbeddingSpaceCreated(space) => Some(space.space_id),
            _ => None,
        })
        .unwrap();
    let late = memory_repo::vectors(&lab.db.reader().unwrap(), space).unwrap()[0]
        .1
        .clone();
    host.forget(&me(), ForgetTarget::Memory(id)).unwrap();
    assert!(
        memory_repo::vectors(&lab.db.reader().unwrap(), space)
            .unwrap()
            .is_empty()
    );

    // The write a slow embedding call would make after the forget.
    memory_repo::put_vector(&lab.db, memory_repo::IndexOwner::Memory(id), space, &late).unwrap();
    assert!(
        memory_repo::vectors(&lab.db.reader().unwrap(), space)
            .unwrap()
            .is_empty(),
        "the forgotten memory's vector came back"
    );
}

// Found: a recall that found nothing because its semantic channel failed still
// records that it failed, so "no memory matched" and "the source was down" are
// told apart.
#[test]
fn a_failed_channel_is_recorded_when_nothing_else_is_found() {
    let lab = Lab::new();
    let words = Words::new("words-1");
    let host = lab.host(Some(Arc::clone(&words)));
    remember(&host, "deploys go out on Tuesdays");
    words.failing.store(true, Ordering::Relaxed);

    assert!(search(&host, "which weekday ships releases").is_empty());
    let recall = last_recall(&lab);
    assert_eq!(recall.failed_channels, vec![RecallChannel::Semantic]);
}
