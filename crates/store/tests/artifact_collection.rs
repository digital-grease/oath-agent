//! The one reference walk and the collection at a host's start of the
//! artifacts nothing references (item 9).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use oath_core::artifact::{Artifact, ArtifactKind};
use oath_core::event::{DomainEvent, NewEvent, StreamRef};
use oath_core::ids::ArtifactId;
use oath_core::sensitivity::RetentionClass;
use oath_core::time::{Clock, Timestamp};
use oath_store::artifact::collection::{self, BATCH, GRACE};
use oath_store::artifact::{
    ArtifactCatalog, ArtifactStore, KEYED, MENTIONS, NAMES_NO_ARTIFACT, Place, PutRequest,
    SqliteArtifactCatalog, places, references,
};
use oath_store::{DeferredCause, EventQuery, EventStore as _, EventWriter, SqliteEventStore};
use rusqlite::Connection;

use crate::common::Harness;

/// A connection to the harness's file that plants rows as a test needs
/// them, neither foreign keys nor checks enforced: what each place holds is
/// all a test of the walk needs of its row.
fn planter(h: &Harness) -> Connection {
    let c = Connection::open(h.dir.path().join("state.db")).unwrap();
    c.busy_timeout(Duration::from_secs(5)).unwrap();
    c.pragma_update(None, "foreign_keys", "OFF").unwrap();
    c.pragma_update(None, "ignore_check_constraints", "ON")
        .unwrap();
    c
}

/// A row of `table` holding `values`, every other column the table needs a
/// placeholder unique to the row.
fn plant(c: &Connection, table: &str, values: &[(&str, &str)], n: &mut i64) {
    *n += 1;
    let mut statement = c
        .prepare(&format!(
            "SELECT name, type, \"notnull\", dflt_value, pk FROM pragma_table_info('{table}')"
        ))
        .unwrap();
    let columns: Vec<(String, String, bool, Option<String>, i64)> = statement
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let given: BTreeMap<&str, &str> = values.iter().copied().collect();
    let mut names = Vec::new();
    let mut bound: Vec<rusqlite::types::Value> = Vec::new();
    for (name, kind, not_null, default, pk) in columns {
        if let Some(value) = given.get(name.as_str()) {
            names.push(name);
            bound.push(rusqlite::types::Value::Text((*value).to_owned()));
        } else if (not_null && default.is_none()) || pk > 0 {
            names.push(name);
            bound.push(match kind.as_str() {
                "INTEGER" => rusqlite::types::Value::Integer(*n),
                "REAL" => rusqlite::types::Value::Real(0.0),
                "BLOB" => rusqlite::types::Value::Blob(Vec::new()),
                _ => rusqlite::types::Value::Text(format!("x{n}")),
            });
        }
    }
    let marks = vec!["?"; names.len()].join(", ");
    c.execute(
        &format!(
            "INSERT INTO {table} ({}) VALUES ({marks})",
            names.join(", ")
        ),
        rusqlite::params_from_iter(bound),
    )
    .unwrap();
}

/// What `place` holds when it names `id`.
fn naming(place: Place, id: &str) -> Vec<(&'static str, String)> {
    match place {
        Place::Column { column, .. } => vec![(column, id.to_owned())],
        Place::List { column, path, .. } => {
            let list = serde_json::json!([id]);
            let value = if path == "$" {
                list
            } else {
                let member = path.trim_start_matches("$.");
                serde_json::json!({ member: list })
            };
            vec![(column, value.to_string())]
        }
        Place::Tagged {
            column,
            kind,
            id: member,
            ..
        } => vec![(
            column,
            serde_json::json!([{ kind: "ARTIFACT", member: id }]).to_string(),
        )],
        Place::MemoryEvidence => vec![
            ("evidence_kind", "ARTIFACT".to_owned()),
            ("evidence_id", id.to_owned()),
        ],
        Place::Attribution => Vec::new(),
    }
}

/// Plant a row of `place` naming `id`.
fn name_from(c: &Connection, place: Place, id: &str, n: &mut i64) {
    if place == Place::Attribution {
        c.execute(
            "UPDATE artifacts SET created_by_event_id = ?1 WHERE id = ?2",
            ["event_00000000-0000-0000-0000-000000000001", id],
        )
        .unwrap();
        return;
    }
    let (table, _) = place.column();
    let values = naming(place, id);
    let values: Vec<(&str, &str)> = values.iter().map(|(c, v)| (*c, v.as_str())).collect();
    plant(c, table, &values, n);
}

fn put(h: &Harness, bytes: &[u8]) -> Artifact {
    h.artifacts
        .put(bytes, PutRequest::new(ArtifactKind::Blob, "text/plain"))
        .unwrap()
}

/// A day and an hour after the harness's clock.
fn past_the_grace(h: &Harness) -> Timestamp {
    h.now().saturating_add(GRACE + Duration::from_secs(3600))
}

fn collect(h: &Harness, now: Timestamp) -> collection::Collected {
    collection::collect(
        &h.writer,
        &h.dir.path().join("artifacts"),
        now,
        &DeferredCause::none(),
    )
    .unwrap()
}

fn stored(h: &Harness, id: ArtifactId) -> bool {
    SqliteArtifactCatalog::new(Arc::clone(&h.db))
        .get(id)
        .unwrap()
        .is_some()
}

fn blob(h: &Harness, artifact: &Artifact) -> std::path::PathBuf {
    h.dir
        .path()
        .join("artifacts/blobs")
        .join(&artifact.storage_key)
}

fn schema_columns(h: &Harness) -> BTreeSet<(String, String)> {
    let c = h.db.reader().unwrap();
    let mut statement = c
        .prepare(
            "SELECT m.name, p.name FROM sqlite_master m, pragma_table_info(m.name) p
             WHERE m.type = 'table'",
        )
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

// "a test reads the schema for every column declared to reference `artifacts`
// and fails when the walk does not read it".
#[test]
fn every_column_the_schema_declares_a_reference_to_artifacts_is_read_by_the_walk() {
    let h = Harness::new();
    let c = h.db.reader().unwrap();
    let mut statement = c
        .prepare(
            "SELECT m.name, f.\"from\" FROM sqlite_master m, pragma_foreign_key_list(m.name) f
             WHERE m.type = 'table' AND f.\"table\" = 'artifacts'",
        )
        .unwrap();
    let declared: BTreeSet<(String, String)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let keyed: BTreeSet<(String, String)> = KEYED
        .iter()
        .map(|(t, c)| ((*t).to_owned(), (*c).to_owned()))
        .collect();
    assert_eq!(
        declared, keyed,
        "a column referencing artifacts the walk does not read, or one it reads that no longer does"
    );
    let read: BTreeSet<(&str, &str)> = places().into_iter().map(Place::column).collect();
    for (table, column) in KEYED {
        assert!(read.contains(&(*table, *column)), "{table}.{column}");
    }
}

// "a second fails when a stored list naming artifacts is added to the schema
// without being added to the walk's list of them". A column that could name
// one, by its name or because it holds JSON, is either read by the walk or
// named as holding none, with why; and each so named exists.
#[test]
fn every_column_that_could_name_an_artifact_is_read_by_the_walk_or_named_as_holding_none() {
    let h = Harness::new();
    let c = h.db.reader().unwrap();
    let mut statement = c
        .prepare(
            "SELECT m.name, p.name FROM sqlite_master m, pragma_table_info(m.name) p
             WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%'
               AND m.name NOT LIKE 'memory_fts%' AND m.name != 'artifacts'
               AND p.type = 'TEXT'
               AND (p.name LIKE '%artifact%' OR p.name LIKE '%ref%'
                    OR p.name LIKE '%evidence%' OR p.name LIKE '%attach%'
                    OR p.name LIKE '%media%' OR p.name LIKE '%ids'
                    OR p.name LIKE '%fragment%' OR p.name LIKE '%candidates%'
                    OR p.dflt_value IN ('''[]''', '''{}''')
                    OR instr(m.sql, 'json_valid(' || p.name || ')') > 0
                    OR instr(m.sql, 'json_type(' || p.name || ')') > 0)",
        )
        .unwrap();
    let candidates: BTreeSet<(String, String)> = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let read: BTreeSet<(String, String)> = places()
        .into_iter()
        .map(Place::column)
        .map(|(t, c)| (t.to_owned(), c.to_owned()))
        .collect();
    let none: BTreeSet<(String, String)> = NAMES_NO_ARTIFACT
        .iter()
        .chain(MENTIONS)
        .map(|(t, c, _)| ((*t).to_owned(), (*c).to_owned()))
        .collect();
    let unknown: Vec<&(String, String)> = candidates
        .iter()
        .filter(|column| !read.contains(*column) && !none.contains(*column))
        .collect();
    assert!(
        unknown.is_empty(),
        "columns that could name an artifact, neither read by the walk nor named as holding \
         none: {unknown:?}"
    );
    let columns = schema_columns(&h);
    for column in read.iter().chain(&none) {
        assert!(columns.contains(column), "{column:?} is not in the schema");
    }
    assert!(
        read.is_disjoint(&none),
        "a column both read and named as holding none"
    );
}

// Each place the walk reads keeps the artifact it names, by the walk and
// through a collection past the grace, while an artifact nothing names beside
// them goes; a tagged list's reference of another kind names no artifact.
#[test]
fn an_artifact_named_in_any_place_the_walk_reads_is_kept_by_the_collection() {
    let h = Harness::new();
    let c = planter(&h);
    let mut n = 0;
    let mut kept = Vec::new();
    // Every place, listed here rather than read from the walk, so a place
    // the walk stops reading is one this test still plants.
    for (index, place) in every_place().into_iter().enumerate() {
        let artifact = put(&h, format!("named from place {index}").as_bytes());
        name_from(&c, place, &artifact.id.to_string(), &mut n);
        kept.push((place, artifact.id));
    }
    let unnamed = put(&h, b"named nowhere");
    // The same identity in a tagged list, as an event's.
    let other_kind = put(&h, b"named as an event");
    plant(
        &c,
        "agent_messages",
        &[(
            "refs",
            &serde_json::json!([{ "kind": "EVENT", "id": other_kind.id.to_string() }]).to_string(),
        )],
        &mut n,
    );
    let ids: Vec<ArtifactId> = kept.iter().map(|(_, id)| *id).collect();
    let found = references(&h.db.reader().unwrap(), &ids).unwrap();
    for (place, id) in &kept {
        assert!(found.contains(id), "the walk did not read {place:?}");
    }
    let collected = collect(&h, past_the_grace(&h));
    for (place, id) in &kept {
        assert!(stored(&h, *id), "{place:?} did not keep its artifact");
    }
    assert!(!stored(&h, unnamed.id), "what nothing names goes");
    assert!(
        !stored(&h, other_kind.id),
        "a reference of another kind names nothing"
    );
    assert_eq!(collected.removed, 2);
}

/// Every place an artifact may be named, as this test knows them.
fn every_place() -> Vec<Place> {
    let column = |table, column| Place::Column { table, column };
    let list = |table, column, path| Place::List {
        table,
        column,
        path,
    };
    let evidence = |table, column| Place::Tagged {
        table,
        column,
        kind: "evidence_kind",
        id: "evidence_id",
    };
    vec![
        column("agent_results", "artifact_id"),
        column("changeset_verification_evidence", "stderr_artifact_id"),
        column("changeset_verification_evidence", "stdout_artifact_id"),
        column("context_checkpoints", "body_artifact_id"),
        column("event_artifact_refs", "artifact_id"),
        column("integrations", "card_artifact_id"),
        column("kernel_environments", "lock_artifact_id"),
        column("kernel_snapshots", "artifact_id"),
        column("processes", "stderr_artifact_id"),
        column("processes", "stdout_artifact_id"),
        column("publish_journal_backups", "backup_artifact_id"),
        column("restore_journals", "plan_artifact_id"),
        column("runtime_checkpoints", "task_state_artifact"),
        column("task_state", "deliverable_ref"),
        column("working_memory", "content_artifact_id"),
        column("workspace_changeset_tests", "artifact_id"),
        column("workspace_changesets", "diff_artifact_id"),
        column("workspace_file_changes", "content_artifact_id"),
        column("workspaces", "base_manifest_artifact_id"),
        column("inference_invocations", "output_schema_artifact_ref"),
        column("operations", "input_ref"),
        column("operations", "output_ref"),
        column("runtime_checkpoints", "kernel_snapshot_artifact"),
        list("agent_profiles", "instruction_refs", "$"),
        list("agent_results", "artifacts", "$"),
        evidence("agent_results", "evidence"),
        evidence("agent_result_findings", "evidence_refs"),
        Place::Tagged {
            table: "agent_messages",
            column: "refs",
            kind: "kind",
            id: "id",
        },
        list("episode_details", "artifact_ids", "$"),
        list("task_state", "active_artifacts", "$"),
        list("tasks", "context_spec", "$.artifacts"),
        Place::MemoryEvidence,
        Place::Attribution,
    ]
}

// A session's deletion judges by the walk beside a memory's evidence, which is
// the session's and goes with it, and after dropping the attribution to the
// events it removes: an artifact only its history named goes, though a memory's
// evidence names it or it was attributed to one of its events.
#[test]
fn a_deletion_takes_what_only_its_history_named_a_memorys_evidence_and_its_attribution_aside() {
    let h = Harness::new();
    let a = h.bootstrap();
    let cited = put(&h, b"cited by the session and by a memory");
    let said = h
        .writer
        .commit(
            {
                let mut event = h.user_message(a.session_id, "see it");
                event
                    .artifact_refs
                    .push(oath_core::artifact::ArtifactRef::new(
                        cited.id,
                        oath_core::artifact::ArtifactRole::FullReport,
                    ));
                event
            },
            Vec::new(),
        )
        .unwrap();
    let attributed = h
        .artifacts
        .put(
            b"attributed to the session's event",
            PutRequest::new(ArtifactKind::Display, "text/plain").created_by(said.id),
        )
        .unwrap();
    let c = planter(&h);
    let mut n = 0;
    plant(
        &c,
        "memory_evidence",
        &[
            ("memory_id", "memory_00000000-0000-7000-8000-00000000abcd"),
            ("evidence_kind", "ARTIFACT"),
            ("evidence_id", &cited.id.to_string()),
        ],
        &mut n,
    );
    let unit = |_: oath_core::authority::EvidenceAuthority,
                _: &[oath_core::memory::MemoryEvidence],
                _: bool| oath_core::memory::UnitInterval::new(0.5).unwrap();
    let deleted = h
        .writer
        .delete_session(a.session_id, a.principal_id, &unit)
        .unwrap();
    assert!(
        !stored(&h, cited.id),
        "a memory's evidence keeps nothing of it"
    );
    assert!(
        !stored(&h, attributed.id),
        "its attribution goes with the event"
    );
    assert_eq!(deleted.report.removed.artifacts, 2);
}

// "Never ... anything pinned".
#[test]
fn a_pinned_artifact_nothing_references_is_never_collected() {
    let h = Harness::new();
    let pinned = h
        .artifacts
        .put(
            b"pinned",
            PutRequest::new(ArtifactKind::Blob, "text/plain").retention(RetentionClass::Pinned),
        )
        .unwrap();
    let collected = collect(&h, past_the_grace(&h));
    assert!(stored(&h, pinned.id));
    assert!(blob(&h, &pinned).exists());
    assert_eq!(collected.removed, 0);
    assert_eq!(collected.examined, 1);
}

// "Never ... anything within the grace": what a host's run stores before the
// record naming it is never taken from under it.
#[test]
fn an_artifact_stored_within_the_grace_is_never_collected() {
    let h = Harness::new();
    let fresh = put(&h, b"just stored");
    let almost = h.now().saturating_add(GRACE - Duration::from_secs(60));
    let collected = collect(&h, almost);
    assert!(stored(&h, fresh.id));
    assert!(blob(&h, &fresh).exists());
    assert_eq!(collected.examined, 0, "nothing past the grace to examine");
    assert_eq!(collection::cursor(&h.db.reader().unwrap()).unwrap(), None);
}

// One past the grace that nothing references goes, record and blob, in one
// commit with `artifact.collected` on the system stream, caused by
// `recovery.started`, naming a count, bytes and the cutoff, and nothing of the
// artifact.
#[test]
fn an_unreferenced_artifact_past_the_grace_is_removed_record_and_blob_and_recorded_once() {
    let h = Harness::new();
    let orphan = put(&h, b"stored before the event that would have named it");
    let writer = Arc::new(EventWriter::new(Arc::clone(&h.db), h.clock.clone(), 8));
    let started = {
        let clock = h.clock.clone();
        move || {
            NewEvent::builder(
                StreamRef::system(),
                clock.now(),
                DomainEvent::RecoveryStarted(oath_core::event::RecoveryStarted::default()),
            )
            .build()
        }
    };
    let cause = DeferredCause::new(Arc::clone(&writer), started);
    let collected = collection::collect(
        &writer,
        &h.dir.path().join("artifacts"),
        past_the_grace(&h),
        &cause,
    )
    .unwrap();
    assert!(!stored(&h, orphan.id));
    assert!(!blob(&h, &orphan).exists(), "its blob was unlinked");
    assert_eq!(collected.removed, 1);
    assert_eq!(collected.bytes, orphan.size);
    let events = SqliteEventStore::from_writer(&writer)
        .read(&EventQuery::for_stream(StreamRef::system()))
        .unwrap();
    let collected_events: Vec<_> = events
        .iter()
        .filter(|e| e.event_type.as_str() == "artifact.collected")
        .collect();
    assert_eq!(collected_events.len(), 1);
    let event = collected_events[0];
    assert_eq!(Some(event.id), collected.event_id);
    assert_eq!(event.causation_id, cause.committed_id());
    assert!(event.causation_id.is_some(), "caused by recovery.started");
    assert_eq!(event.principal_id, None);
    match &event.payload {
        DomainEvent::ArtifactCollected(body) => {
            assert_eq!(body.count, 1);
            assert_eq!(body.bytes, orphan.size);
            assert_eq!(body.cutoff, orphan.created_at);
        }
        other => panic!("{other:?}"),
    }
    assert!(event.artifact_refs.is_empty(), "it names no artifact");
}

// A blob another available record shares is kept when one record sharing it is
// collected.
#[test]
fn a_blob_another_available_record_shares_is_kept_when_one_is_collected() {
    let h = Harness::new();
    let first = put(&h, b"the same content");
    let second = put(&h, b"the same content");
    assert_eq!(first.storage_key, second.storage_key);
    let c = planter(&h);
    let mut n = 0;
    name_from(
        &c,
        Place::Column {
            table: "operations",
            column: "output_ref",
        },
        &second.id.to_string(),
        &mut n,
    );
    let collected = collect(&h, past_the_grace(&h));
    assert_eq!(collected.removed, 1);
    assert!(!stored(&h, first.id));
    assert!(stored(&h, second.id));
    assert!(
        blob(&h, &second).exists(),
        "the record still holding it keeps it"
    );
    assert_eq!(h.artifacts.get(second.id).unwrap(), b"the same content");
}

// The cutoff advances to what a start examined; an artifact examined while
// referenced is not examined again, so a later start leaves it, and doctor says
// so.
#[test]
fn the_cursor_advances_and_what_was_examined_is_not_examined_again() {
    let h = Harness::new();
    let referenced = put(&h, b"referenced when examined");
    let c = planter(&h);
    let mut n = 0;
    let place = Place::Column {
        table: "operations",
        column: "input_ref",
    };
    name_from(&c, place, &referenced.id.to_string(), &mut n);
    let first = collect(&h, past_the_grace(&h));
    assert_eq!(first.examined, 1);
    assert_eq!(first.removed, 0);
    let cursor = collection::cursor(&h.db.reader().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(cursor.id, referenced.id);
    assert_eq!(cursor.at, referenced.created_at);
    // Its last reference goes; a later artifact is stored and left.
    c.execute("DELETE FROM operations", []).unwrap();
    let later = put(&h, b"stored after the first collection");
    let second = collect(
        &h,
        past_the_grace(&h).saturating_add(Duration::from_secs(60)),
    );
    assert!(stored(&h, referenced.id), "examined once, never again");
    assert!(!stored(&h, later.id), "what came after it is examined");
    assert_eq!(second.examined, 1);
    let cursor = collection::cursor(&h.db.reader().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(cursor.id, later.id);
    let foreseen = collection::foresee(&h.db.reader().unwrap(), past_the_grace(&h)).unwrap();
    assert_eq!(foreseen.passed_over.count, 1);
    assert_eq!(foreseen.to_remove.count, 0);
}

// "A clock moved back skips artifacts rather than removing them": a start whose
// clock reads before the cursor examines nothing and leaves the cursor where it
// was.
#[test]
fn a_clock_moved_back_removes_nothing_and_leaves_the_cursor() {
    let h = Harness::new();
    let first = put(&h, b"first");
    let second = put(&h, b"second");
    collect(
        &h,
        first
            .created_at
            .saturating_add(GRACE + Duration::from_nanos(1)),
    );
    assert!(!stored(&h, first.id));
    let cursor = collection::cursor(&h.db.reader().unwrap()).unwrap();
    assert_eq!(cursor.as_ref().map(|c| c.id), Some(first.id));
    // The next start's clock reads earlier than the cursor's grace.
    let moved_back = collect(&h, first.created_at.saturating_add(GRACE / 2));
    assert_eq!(moved_back.examined, 0);
    assert_eq!(moved_back.removed, 0);
    assert!(stored(&h, second.id));
    assert_eq!(collection::cursor(&h.db.reader().unwrap()).unwrap(), cursor);
}

// A start examines at most a batch, oldest first, and the next start goes on
// from where it stopped, peers stored at the same instant included.
#[test]
fn a_start_examines_at_most_a_batch_oldest_first_and_the_next_goes_on() {
    let h = Harness::new();
    let c = planter(&h);
    let at = h.now().to_rfc3339();
    let mut ids = Vec::new();
    for i in 0..=BATCH {
        let id = format!("artifact_00000000-0000-0000-0000-{i:012}");
        c.execute(
            "INSERT INTO artifacts (id, kind, mime_type, size, digest, compression, sensitivity,
                                    storage_backend, storage_key, retention_class, created_at)
             VALUES (?1, 'BLOB', 'text/plain', 1, 'blake3:00', 'NONE', 'NORMAL', 'LOCAL_CAS',
                     ?2, 'STANDARD', ?3)",
            rusqlite::params![id, format!("ab/{i}.bin"), at],
        )
        .unwrap();
        ids.push(id);
    }
    let first = collect(&h, past_the_grace(&h));
    assert_eq!(first.examined, BATCH as u64);
    assert_eq!(first.removed, BATCH as u64);
    let left: i64 =
        h.db.reader()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM artifacts", [], |row| row.get(0))
            .unwrap();
    assert_eq!(left, 1, "the batch's bound");
    let last: String =
        h.db.reader()
            .unwrap()
            .query_row("SELECT id FROM artifacts", [], |row| row.get(0))
            .unwrap();
    assert_eq!(
        &last,
        ids.last().unwrap(),
        "oldest first, by identity at one instant"
    );
    let second = collect(&h, past_the_grace(&h));
    assert_eq!(second.removed, 1);
}

// "A start that removes nothing records only its cutoff".
#[test]
fn a_start_that_removes_nothing_records_its_cursor_and_no_event() {
    let h = Harness::new();
    let referenced = put(&h, b"referenced");
    let c = planter(&h);
    let mut n = 0;
    name_from(
        &c,
        Place::Column {
            table: "operations",
            column: "output_ref",
        },
        &referenced.id.to_string(),
        &mut n,
    );
    let collected = collect(&h, past_the_grace(&h));
    assert_eq!(collected.removed, 0);
    assert_eq!(collected.event_id, None);
    assert!(
        collection::cursor(&h.db.reader().unwrap())
            .unwrap()
            .is_some()
    );
    let events = SqliteEventStore::from_writer(&h.writer)
        .read(&EventQuery::default())
        .unwrap();
    assert!(events.is_empty(), "{events:?}");
}

// "Foreign keys enforced at the collection's commit are the backstop: a keyed
// reference the walk missed fails the commit and removes nothing." A table the
// walk has never heard of keys a reference.
#[test]
fn a_keyed_reference_hidden_from_the_walk_fails_the_commit_and_removes_nothing() {
    let h = Harness::new();
    let hidden = put(&h, b"named by a column the walk does not know");
    let unnamed = put(&h, b"named by nothing");
    let c = planter(&h);
    c.execute_batch(
        "CREATE TABLE hidden_refs (artifact_id TEXT NOT NULL REFERENCES artifacts(id)) STRICT;",
    )
    .unwrap();
    c.execute(
        "INSERT INTO hidden_refs (artifact_id) VALUES (?1)",
        [hidden.id.to_string()],
    )
    .unwrap();
    let failed = collection::collect(
        &h.writer,
        &h.dir.path().join("artifacts"),
        past_the_grace(&h),
        &DeferredCause::none(),
    );
    assert!(failed.is_err(), "{failed:?}");
    assert!(stored(&h, hidden.id));
    assert!(stored(&h, unnamed.id), "nothing at all was removed");
    assert!(blob(&h, &unnamed).exists());
    assert_eq!(collection::cursor(&h.db.reader().unwrap()).unwrap(), None);
}

// Fail closed. A stored list the walk cannot read keeps everything it was
// judging.
#[test]
fn a_stored_list_the_walk_cannot_read_keeps_every_artifact() {
    let h = Harness::new();
    let unnamed = put(&h, b"named by nothing");
    let c = planter(&h);
    let mut n = 0;
    plant(
        &c,
        "task_state",
        &[("active_artifacts", "not a list")],
        &mut n,
    );
    let failed = collection::collect(
        &h.writer,
        &h.dir.path().join("artifacts"),
        past_the_grace(&h),
        &DeferredCause::none(),
    );
    assert!(failed.is_err());
    assert!(stored(&h, unnamed.id));
    assert!(references(&h.db.reader().unwrap(), &[unnamed.id]).is_err());
}

// "a blob in the content store that no record names, older than the grace by
// its file's time" is removed; one within the grace, and one an available
// record names however old, are kept.
#[test]
fn a_blob_no_record_names_is_removed_past_the_grace_by_its_files_time() {
    let h = Harness::new();
    let named = put(&h, b"named");
    let blobs = h.dir.path().join("artifacts/blobs");
    std::fs::create_dir_all(blobs.join("ff")).unwrap();
    let old = blobs.join("ff/old.bin");
    let young = blobs.join("ff/young.bin");
    std::fs::write(&old, b"left by a host killed before its record").unwrap();
    std::fs::write(&young, b"left a moment ago").unwrap();
    // The harness's clock starts at the epoch: a file written at its first
    // second is old by a start a day and an hour on, and one written at its
    // grace's end is not.
    let at = |seconds: u64| std::time::UNIX_EPOCH + Duration::from_secs(seconds);
    let set = |path: &std::path::Path, time| {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(time)
            .unwrap();
    };
    set(&old, at(1));
    set(&young, at(GRACE.as_secs() + 1800));
    set(&blob(&h, &named), at(1));
    let c = planter(&h);
    let mut n = 0;
    name_from(
        &c,
        Place::Column {
            table: "operations",
            column: "output_ref",
        },
        &named.id.to_string(),
        &mut n,
    );
    let collected = collect(&h, past_the_grace(&h));
    assert!(!old.exists(), "an old blob no record names goes");
    assert!(young.exists(), "one within the grace stays");
    assert!(blob(&h, &named).exists(), "one a record names stays");
    assert_eq!(collected.blobs_unlinked, 1);
}

// Doctor's foresight counts what a start would remove, what is within the
// grace, and nothing referenced or pinned.
#[test]
fn doctor_foresees_what_a_start_would_remove_and_what_is_within_the_grace() {
    let h = Harness::new();
    let old = put(&h, b"old and unnamed");
    h.clock.advance(GRACE);
    let fresh = put(&h, b"fresh and unnamed");
    let referenced = put(&h, b"referenced");
    h.artifacts
        .put(
            b"pinned",
            PutRequest::new(ArtifactKind::Blob, "text/plain").retention(RetentionClass::Pinned),
        )
        .unwrap();
    let c = planter(&h);
    let mut n = 0;
    name_from(
        &c,
        Place::Column {
            table: "operations",
            column: "input_ref",
        },
        &referenced.id.to_string(),
        &mut n,
    );
    let now = old
        .created_at
        .saturating_add(GRACE + Duration::from_secs(60));
    let foreseen = collection::foresee(&h.db.reader().unwrap(), now).unwrap();
    assert_eq!(foreseen.to_remove.count, 1);
    assert_eq!(foreseen.to_remove.bytes, old.size);
    assert_eq!(foreseen.to_remove.oldest, Some(old.created_at));
    assert_eq!(foreseen.within_grace.count, 1);
    assert_eq!(foreseen.within_grace.oldest, Some(fresh.created_at));
    assert_eq!(foreseen.passed_over.count, 0);
    // A start at that moment removes exactly what was foreseen.
    let collected = collect(&h, now);
    assert_eq!(collected.removed, 1);
    assert!(!stored(&h, old.id));
    assert!(stored(&h, fresh.id));
    let after = collection::foresee(&h.db.reader().unwrap(), now).unwrap();
    assert_eq!(after.to_remove.count, 0);
}

// The catalog's refusal to forget a record judges by the same walk, a place the
// old list never read among them.
#[test]
fn the_catalog_refuses_to_forget_what_the_walk_finds_referenced() {
    let h = Harness::new();
    let offered = put(&h, b"offered to a child's context");
    let c = planter(&h);
    let mut n = 0;
    name_from(
        &c,
        Place::List {
            table: "tasks",
            column: "context_spec",
            path: "$.artifacts",
        },
        &offered.id.to_string(),
        &mut n,
    );
    let catalog = SqliteArtifactCatalog::new(Arc::clone(&h.db));
    assert!(catalog.forget(offered.id).is_err());
    assert!(
        !catalog
            .collectable(10)
            .unwrap()
            .iter()
            .any(|candidate| candidate.artifact_id == offered.id)
    );
}

// An artifact's attribution to the event it was stored under keeps it from the
// collection and from an ordinary deletion, failing closed; the host that
// stored it and saw its record fail removes it, beside that attribution alone:
// not one attributed to another event or to none, and not one any other place
// names.
#[test]
fn an_artifact_whose_record_failed_is_removed_beside_its_own_attribution_alone() {
    let h = Harness::new();
    let a = h.bootstrap();
    let started = h
        .writer
        .commit(h.user_message(a.session_id, "run it"), Vec::new())
        .unwrap();
    let other = h
        .writer
        .commit(h.user_message(a.session_id, "and this"), Vec::new())
        .unwrap();
    let attributed = |bytes: &[u8]| {
        h.artifacts
            .put(
                bytes,
                PutRequest::new(ArtifactKind::Display, "image/png").created_by(started.id),
            )
            .unwrap()
    };
    let unrecorded = attributed(b"a display never recorded");
    assert!(
        h.artifacts.delete(unrecorded.id).is_err(),
        "an ordinary deletion reads its attribution as a reference"
    );
    assert!(
        h.artifacts
            .delete_unrecorded(unrecorded.id, other.id)
            .is_err(),
        "not stored under that event"
    );
    let unattributed = put(&h, b"attributed to nothing");
    assert!(
        h.artifacts
            .delete_unrecorded(unattributed.id, started.id)
            .is_err()
    );
    h.artifacts
        .delete_unrecorded(unrecorded.id, started.id)
        .unwrap();
    assert!(!h.artifacts.exists(unrecorded.id).unwrap_or(false));
    assert!(matches!(
        h.artifacts.get(unrecorded.id),
        Err(oath_store::StoreError::NotFound { .. })
    ));

    // One an event names besides is kept.
    let named = attributed(b"a display that was recorded");
    h.writer
        .commit(
            {
                let mut event = h.user_message(a.session_id, "see it");
                event
                    .artifact_refs
                    .push(oath_core::artifact::ArtifactRef::new(
                        named.id,
                        oath_core::artifact::ArtifactRole::FullReport,
                    ));
                event
            },
            Vec::new(),
        )
        .unwrap();
    assert!(h.artifacts.delete_unrecorded(named.id, started.id).is_err());
    assert_eq!(
        h.artifacts.get(named.id).unwrap(),
        b"a display that was recorded"
    );
}
