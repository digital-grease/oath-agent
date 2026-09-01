//! Guards on the database schema itself.
//!
//! These are not "does the code work" tests. They are the architectural
//! invariants that a future migration could quietly break, expressed as
//! assertions against the live schema so that breaking one fails CI.

mod common;

use common::Harness;
use rusqlite::Connection;

fn schema_sql(connection: &Connection) -> Vec<(String, String, String)> {
    let mut statement = connection
        .prepare("SELECT type, name, COALESCE(sql, '') FROM sqlite_master ORDER BY name")
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

fn columns_of(connection: &Connection, table: &str) -> Vec<(String, String, bool)> {
    let mut statement = connection
        .prepare(&format!("PRAGMA table_info({table})"))
        .unwrap();
    statement
        .query_map([], |row| {
            let name: String = row.get(1)?;
            let ty: String = row.get(2)?;
            let notnull: i64 = row.get(3)?;
            Ok((name, ty, notnull == 1))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
}

#[test]
fn the_transcript_is_not_a_table() {
    // The transcript is a projection over events, never a stored blob and never
    // canonical state. A `messages`, `transcript`, or `conversation` table
    // would be that mistake made durable.
    let h = Harness::new();
    let connection = h.db.reader().unwrap();

    const FORBIDDEN: &[&str] = &["message", "transcript", "conversation", "chat"];
    for (kind, name, _) in schema_sql(&connection) {
        if kind != "table" {
            continue;
        }
        let lowered = name.to_lowercase();
        for needle in FORBIDDEN {
            assert!(
                !lowered.contains(needle),
                "table {name:?} looks like a stored transcript; the transcript is a projection \
                 over `events`"
            );
        }
    }

    // Nor may a current-state row carry one.
    for table in ["sessions", "turns", "tasks", "agents"] {
        for (column, _, _) in columns_of(&connection, table) {
            let lowered = column.to_lowercase();
            for needle in FORBIDDEN {
                assert!(
                    !lowered.contains(needle),
                    "{table}.{column} looks like an inlined transcript"
                );
            }
        }
    }
}

#[test]
fn the_event_table_does_not_cascade_from_current_state() {
    // Storage schema: do not create cascading deletes that can accidentally
    // erase audit history. An event is a historical fact and must stay readable
    // even after the entity it mentions is purged.
    let h = Harness::new();
    let connection = h.db.reader().unwrap();
    let events_sql = schema_sql(&connection)
        .into_iter()
        .find(|(kind, name, _)| kind == "table" && name == "events")
        .map(|(_, _, sql)| sql)
        .expect("events table exists");

    assert!(
        !events_sql.to_uppercase().contains("REFERENCES SESSIONS"),
        "events must not be foreign-keyed to sessions"
    );
    assert!(
        !events_sql.to_uppercase().contains("ON DELETE CASCADE"),
        "no cascade may reach the ledger"
    );

    let mut statement = connection
        .prepare("PRAGMA foreign_key_list(events)")
        .unwrap();
    let count = statement.query_map([], |_| Ok(())).unwrap().count();
    assert_eq!(count, 0, "the ledger owes nothing to current-state tables");
}

#[test]
fn a_context_manifest_cannot_predate_its_route() {
    // Final compilation happens after routing, so a manifest without a route
    // decision must be unrepresentable in storage as well as in the domain
    // type.
    let h = Harness::new();
    let connection = h.db.reader().unwrap();
    let route_column = columns_of(&connection, "context_manifests")
        .into_iter()
        .find(|(name, _, _)| name == "route_decision_id")
        .expect("route_decision_id column exists");
    assert!(
        route_column.2,
        "context_manifests.route_decision_id must be NOT NULL"
    );
}

#[test]
fn provider_continuation_state_is_optional_everywhere() {
    // Provider state is optimization only. If a column holding it were NOT
    // NULL, correctness would start depending on it.
    let h = Harness::new();
    let connection = h.db.reader().unwrap();
    let column = columns_of(&connection, "inference_invocations")
        .into_iter()
        .find(|(name, _, _)| name == "provider_state_ref")
        .expect("provider_state_ref column exists");
    assert!(!column.2, "provider_state_ref must be nullable");
}

#[test]
fn versioned_current_state_tables_carry_a_version() {
    // Storage schema: mutable current-state rows carry `version` for
    // stale-update prevention.
    let h = Harness::new();
    let connection = h.db.reader().unwrap();
    for table in ["sessions", "tasks"] {
        let has_version = columns_of(&connection, table)
            .into_iter()
            .any(|(name, _, _)| name == "version");
        assert!(
            has_version,
            "{table} needs an optimistic-concurrency version column"
        );
    }
}

#[test]
fn every_stream_kind_survives_a_storage_round_trip() {
    // The eleven kinds in event model are the storage vocabulary, and the round
    // trip is asymmetric: the writer stores `kind().label()` while the reader
    // parses it through serde. A test that only checked
    // `StreamRef::from_parts(k.kind(), k.id()) == k` would exercise neither
    // side, and a kind whose label and serde name disagreed would sail through.
    use oath_core::event::{DomainEvent, NewEvent, StreamKind, StreamRef, UserMessageReceived};
    use oath_store::{EventQuery, EventStore, SqliteEventStore};

    let h = Harness::new();
    let b = h.bootstrap();
    let store = SqliteEventStore::from_writer(&h.writer);

    for kind in StreamKind::all() {
        let stream = match kind {
            StreamKind::Session => StreamRef::session(h.world.next_id()),
            StreamKind::Turn => StreamRef::turn(h.world.next_id()),
            StreamKind::Task => StreamRef::task(h.world.next_id()),
            StreamKind::Agent => StreamRef::agent(h.world.next_id()),
            StreamKind::Workspace => StreamRef::workspace(h.world.next_id()),
            StreamKind::Operation => StreamRef::operation(h.world.next_id()),
            StreamKind::Memory => StreamRef::memory(h.world.next_id()),
            StreamKind::Capability => StreamRef::capability(h.world.next_id()),
            StreamKind::Inference => StreamRef::inference(h.world.next_id()),
            StreamKind::System => StreamRef::system(),
            // No constructor exists; see `StreamKind::Extension`.
            StreamKind::Extension => continue,
        };

        let committed = h
            .writer
            .commit(
                NewEvent::builder(
                    stream.clone(),
                    h.now(),
                    DomainEvent::UserMessageReceived(UserMessageReceived {
                        content: oath_core::event::ContentRef::inline("probe").unwrap(),
                    }),
                )
                .id(h.world.next_id())
                .session(b.session_id)
                .build(),
                Vec::new(),
            )
            .unwrap_or_else(|e| panic!("{kind} could not be committed: {e}"));

        let read_back = store
            .read_one(committed.id)
            .unwrap_or_else(|e| panic!("{kind} could not be read back: {e}"))
            .unwrap_or_else(|| panic!("{kind} was committed but not found"));

        assert_eq!(
            read_back.stream, stream,
            "{kind} did not survive the write/read round trip"
        );
        assert_eq!(read_back.stream.kind(), *kind);

        // And the stream is genuinely selectable by that kind, which is what the
        // (stream_kind, stream_id, stream_seq) index exists for.
        let on_stream = store.read(&EventQuery::for_stream(stream.clone())).unwrap();
        assert_eq!(
            on_stream.len(),
            1,
            "{kind} is not queryable as its own stream"
        );
    }
}

#[test]
fn tables_are_strict_so_a_type_error_fails_the_write() {
    let h = Harness::new();
    let connection = h.db.reader().unwrap();
    for (kind, name, sql) in schema_sql(&connection) {
        if kind != "table" || name.starts_with("sqlite_") {
            continue;
        }
        assert!(
            sql.to_uppercase().contains("STRICT"),
            "table {name} should be STRICT so a wrong type fails at write time"
        );
    }
}

#[test]
fn the_schema_is_at_the_version_this_build_expects() {
    let h = Harness::new();
    assert_eq!(
        h.db.schema_version().unwrap(),
        oath_store::migration::target_version()
    );
    h.db.check_integrity().unwrap();
}
