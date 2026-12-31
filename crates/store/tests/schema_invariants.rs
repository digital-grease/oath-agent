//! Guards on the database schema itself.
//!
//! These are not "does the code work" tests. They are the architectural
//! invariants that a future migration could quietly break, expressed as
//! assertions against the live schema so that breaking one fails CI.

use crate::common;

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

fn column_names(connection: &Connection, table: &str) -> Vec<String> {
    columns_of(connection, table)
        .into_iter()
        .map(|(name, _, _)| name)
        .collect()
}

fn has_column(connection: &Connection, table: &str, column: &str) -> bool {
    column_names(connection, table)
        .iter()
        .any(|name| name == column)
}

#[test]
fn the_transcript_is_not_a_table() {
    // The transcript is a projection over events, never a stored blob and never
    // canonical state. A `messages`, `transcript`, or `conversation` table
    // would be that mistake made durable.
    let h = Harness::new();
    let connection = h.db.reader().unwrap();

    const FORBIDDEN: &[&str] = &["message", "transcript", "conversation", "chat"];
    // `agent_messages` is `AgentMessage`, which: a typed, bounded message
    // between a parent and one of its children, sent through a tool and never a
    // turn's conversation. It is excused by name only, and only while it keeps
    // that shape: a sender and a recipient that are agents, and no speaker role
    // or turn to make it a transcript.
    const TYPED_AGENT_MESSAGES: &str = "agent_messages";
    let columns = column_names(&connection, TYPED_AGENT_MESSAGES);
    for required in ["from_agent_id", "to_agent_id", "type"] {
        assert!(
            columns.iter().any(|c| c == required),
            "{TYPED_AGENT_MESSAGES} lost {required}, which is what keeps it a typed agent message"
        );
    }
    for forbidden in ["role", "turn_id", "session_id", "content"] {
        assert!(
            !columns.iter().any(|c| c == forbidden),
            "{TYPED_AGENT_MESSAGES}.{forbidden} would make it a stored conversation"
        );
    }
    for (kind, name, _) in schema_sql(&connection) {
        if kind != "table" || name == TYPED_AGENT_MESSAGES {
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
    for table in ["sessions", "turns", "tasks", "task_state", "agents"] {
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
fn a_manifest_written_before_coverage_existed_reads_as_unknown_not_complete() {
    // `excluded_candidates_coverage` exists so that absence from the
    // excluded list proves something only when the list says it is whole. A row
    // written before the column existed says nothing, and migration 0006 must
    // give it UNKNOWN rather than a default that would let a missing record pass
    // for a source that was never a candidate (85).
    let h = Harness::new();
    let connection = h.db.reader().unwrap();
    let (not_null, default): (i64, Option<String>) = connection
        .query_row(
            "SELECT \"notnull\", dflt_value FROM pragma_table_info('context_manifests')
             WHERE name = 'excluded_candidates_coverage'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("the coverage column exists");
    assert_eq!(not_null, 1, "coverage is never absent, only UNKNOWN");
    assert_eq!(
        default.as_deref(),
        Some("'UNKNOWN'"),
        "a pre-existing manifest must not read back as COMPLETE"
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
    // stale-update prevention. The mutable task row is `task_state`, not
    // `tasks`: the contract is not a current-state row and is versioned by
    // `contract_version`, a counter that moves only on an amendment. The two
    // counters are independent, which is what lets the record answer "did
    // progress move, or did the goalposts?".
    let h = Harness::new();
    let connection = h.db.reader().unwrap();
    for table in ["sessions", "task_state"] {
        assert!(
            has_column(&connection, table, "version"),
            "{table} needs an optimistic-concurrency version column"
        );
    }

    assert!(
        has_column(&connection, "tasks", "contract_version"),
        "tasks needs contract_version, the contract's own counter"
    );
}

#[test]
fn no_status_column_reappears_on_the_task_contract() {
    // As amended: `tasks` is the durable responsibility contract and holds no
    // execution state at all. A `status` column here is precisely the
    // regression the split exists to prevent — it would give "where has this
    // task reached?" two possible answers again, and it would let an ordinary
    // progress write touch the row that defines what done means. Storage schema
    // the same removed set.
    let h = Harness::new();
    let connection = h.db.reader().unwrap();

    // Anchor the negative assertions to a table that is really there: an empty
    // column list would otherwise satisfy every one of them.
    assert!(
        has_column(&connection, "tasks", "objective"),
        "tasks holds the contract's objective"
    );

    for forbidden in ["status", "version", "updated_at", "completed_at"] {
        assert!(
            !has_column(&connection, "tasks", forbidden),
            "tasks.{forbidden} describes execution rather than the contract and belongs to \
             task_state"
        );
    }

    // The half that did move must actually be there to receive it, or the
    // absence above would just be a lost column rather than a relocated one.
    assert!(
        has_column(&connection, "task_state", "status"),
        "task_state owns the task's lifecycle status"
    );
}

#[test]
fn execution_state_keeps_no_second_copy_of_the_contract() {
    // The other direction of the same invariant: `TaskState` must not duplicate
    // the objective, the deliverable, the full plan, or contractual constraint
    // text. A copy here could drift from the contract, and then neither row is
    // authoritative.
    let h = Harness::new();
    let connection = h.db.reader().unwrap();
    for forbidden in [
        "objective",
        "deliverable",
        "success_criteria",
        "initial_constraints",
        "result_schema",
        "contract_version",
    ] {
        assert!(
            !has_column(&connection, "task_state", forbidden),
            "task_state.{forbidden} duplicates the task contract, which `tasks` owns"
        );
    }

    // The plan is reached by reference, not embedded a second time: the
    // reference is a plan's (task_id, version) pair (02).
    for expected in ["current_plan_task_id", "current_plan_version"] {
        assert!(
            has_column(&connection, "task_state", expected),
            "task_state.{expected} is half of current_plan_ref; the plan is referenced, not \
             embedded"
        );
    }
}

#[test]
fn a_persisted_ledger_cursor_keeps_both_of_its_halves() {
    // A historical position is a `LedgerCursor` — (event_id, global_seq) — and
    // is persisted as its two halves wherever it appears, so a load can check
    // them against each other. A per-stream `stream_seq` cannot express a
    // session-wide cut, and one packed column would make a mismatch —
    // corruption, not a recoverable condition — invisible.
    let h = Harness::new();
    let connection = h.db.reader().unwrap();

    // `runtime_checkpoints` is the reserved name for `RuntimeCheckpoint`.
    // Reserving it in the initial schema is what stops later work inventing a
    // second, differently named checkpoint table; a checkpoint accelerates
    // resume and is never authoritative over later events.
    assert!(
        schema_sql(&connection)
            .iter()
            .any(|(kind, name, _)| kind == "table" && name == "runtime_checkpoints"),
        "runtime_checkpoints must exist under its reserved name"
    );

    for (table, event_id, global_seq) in [
        ("runtime_checkpoints", "at_event_id", "at_global_seq"),
        ("sessions", "fork_event_id", "fork_global_seq"),
    ] {
        let columns = columns_of(&connection, table);
        let find = |wanted: &str| {
            columns
                .iter()
                .find(|(name, _, _)| name == wanted)
                .cloned()
                .unwrap_or_else(|| panic!("{table}.{wanted} exists"))
        };
        assert_eq!(
            find(event_id).1,
            "TEXT",
            "{table}.{event_id} holds an EventId"
        );
        assert_eq!(
            find(global_seq).1,
            "INTEGER",
            "{table}.{global_seq} holds a GlobalSeq"
        );
        assert!(
            !columns.iter().any(|(name, _, _)| name.ends_with("_cursor")),
            "{table} stores a cursor as two columns, not one packed value"
        );
    }

    // A checkpoint always has a position, so both halves are mandatory there.
    for column in ["at_event_id", "at_global_seq"] {
        let notnull = columns_of(&connection, "runtime_checkpoints")
            .into_iter()
            .find(|(name, _, _)| name == column)
            .expect("column exists")
            .2;
        assert!(
            notnull,
            "runtime_checkpoints.{column} must be NOT NULL: a checkpoint without a cursor is \
             not a checkpoint"
        );
    }

    // A fork point is optional, but never half present: an unforked session has
    // neither half and a forked one has both.
    let sessions_sql = schema_sql(&connection)
        .into_iter()
        .find(|(kind, name, _)| kind == "table" && name == "sessions")
        .map(|(_, _, sql)| sql)
        .expect("sessions table exists");
    let normalized = sessions_sql
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_uppercase();
    let (_, guarded) = normalized
        .split_once("CHECK")
        .expect("sessions constrains its fork cursor");
    assert!(
        guarded.contains("FORK_EVENT_ID IS NULL") && guarded.contains("FORK_GLOBAL_SEQ IS NULL"),
        "sessions needs a CHECK tying the fork cursor's halves together, so a half-written \
         cursor cannot be stored"
    );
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
                        files: Vec::new(),
                        integration_prompt: None,
                        integration_prompt_answer: None,
                        content: oath_core::event::ContentRef::inline("probe").unwrap(),
                        attachments: Vec::new(),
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
        // The full-text index is an FTS5 virtual table, and SQLite makes its
        // own shadow tables for it; neither can be STRICT. It is derived and
        // rebuildable, never written by a ledger event, so the type error this
        // test guards against cannot reach it.
        if name == "memory_fts" || name.starts_with("memory_fts_") {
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

#[test]
fn authority_history_is_never_cascaded_away() {
    // Storage schema, and the audit questions: a revoked grant, an answered
    // approval, and withdrawn trust are all history. No cascade may reach them
    // from the rows they mention.
    let h = Harness::new();
    let connection = h.db.reader().unwrap();
    for table in [
        "capability_grants",
        "policy_rules",
        "approval_requests",
        "workspace_trust",
    ] {
        let sql = schema_sql(&connection)
            .into_iter()
            .find(|(kind, name, _)| kind == "table" && name == table)
            .map(|(_, _, sql)| sql)
            .unwrap_or_else(|| panic!("{table} exists"));
        assert!(
            !sql.to_uppercase().contains("CASCADE"),
            "{table} must not cascade"
        );
    }
}

#[test]
fn a_grant_cannot_be_stored_without_its_reason_or_its_issuer() {
    // The design names both among what a grant includes, that the reason is
    // required. The migration fixed the column's nullability before any row
    // existed, so nothing ever has to decide what to backfill.
    let h = Harness::new();
    let connection = h.db.reader().unwrap();
    let columns = columns_of(&connection, "capability_grants");
    for required in [
        "reason",
        "issuer_kind",
        "issuer_id",
        "subject_kind",
        "subject_id",
    ] {
        let (_, _, notnull) = columns
            .iter()
            .find(|(name, _, _)| name == required)
            .unwrap_or_else(|| panic!("capability_grants.{required} exists"));
        assert!(notnull, "capability_grants.{required} must be NOT NULL");
    }
}

#[test]
fn a_rule_s_origin_trust_has_no_default_to_fall_back_on() {
    // `trusted` is recorded when the rule is loaded. A default in either
    // direction would let a loader that forgot to record it get an answer
    // anyway: trusted, which is broken, or untrusted, which hides the omission
    // behind a plausible value.
    let h = Harness::new();
    let connection = h.db.reader().unwrap();
    let mut statement = connection
        .prepare("SELECT \"notnull\", dflt_value FROM pragma_table_info('policy_rules') WHERE name = 'trusted'")
        .unwrap();
    let (notnull, default): (i64, Option<String>) = statement
        .query_row([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap();
    assert_eq!(notnull, 1);
    assert_eq!(default, None);
}

#[test]
fn a_repository_has_at_most_one_trust_in_force_and_keeps_the_ones_withdrawn() {
    // Keyed by the repository subject, and a revoked record is kept rather than
    // deleted. The two together need the uniqueness to be over unrevoked rows
    // only, or re-trusting a repository would mean erasing that it was ever
    // trusted before.
    //
    // Raw SQL on purpose, although the writer can now record trust: this
    // checks what the *schema* refuses, including a blank subject the domain
    // constructors would never produce, so it goes around them.
    let h = Harness::new();
    let connection = Connection::open(h.dir.path().join("state.db")).unwrap();
    connection
        .execute_batch(
            "INSERT INTO principals (id, kind, display_name, tenant_scope, status, created_at)
             VALUES ('principal_1', 'USER', NULL, NULL, 'ACTIVE', '2026-01-01T00:00:00Z');
             INSERT INTO workspace_trust (id, subject_kind, subject_value, granted_by, granted_at)
             VALUES ('trust_1', 'REPOSITORY_PATH', '/repo', 'principal_1', '2026-01-01T00:00:00Z');",
        )
        .unwrap();

    let second = connection.execute(
        "INSERT INTO workspace_trust (id, subject_kind, subject_value, granted_by, granted_at)
         VALUES ('trust_2', 'REPOSITORY_PATH', '/repo', 'principal_1', '2026-01-02T00:00:00Z')",
        [],
    );
    assert!(second.is_err(), "two records in force for one repository");

    connection
        .execute(
            "UPDATE workspace_trust SET revoked_at = '2026-01-03T00:00:00Z' WHERE id = 'trust_1'",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO workspace_trust (id, subject_kind, subject_value, granted_by, granted_at)
             VALUES ('trust_3', 'REPOSITORY_PATH', '/repo', 'principal_1', '2026-01-04T00:00:00Z')",
            [],
        )
        .expect("trusted again once the first was withdrawn");
    let kept: i64 = connection
        .query_row("SELECT count(*) FROM workspace_trust", [], |row| row.get(0))
        .unwrap();
    assert_eq!(kept, 2, "the withdrawn record is still there");

    let blank = connection.execute(
        "INSERT INTO workspace_trust (id, subject_kind, subject_value, granted_by, granted_at)
         VALUES ('trust_4', 'REPOSITORY_IDENTITY', '  ', 'principal_1', '2026-01-05T00:00:00Z')",
        [],
    );
    assert!(blank.is_err(), "a subject that names nothing");
}

#[test]
fn a_credential_binding_has_nowhere_to_hold_material() {
    // A binding names where its material is read from, a keyring entry or an
    // environment variable, and the material stays outside the store. A column
    // that could hold it would be the first place a secret is written.
    let h = Harness::new();
    let connection = h.db.reader().unwrap();
    let columns = column_names(&connection, "credential_bindings");
    assert!(columns.iter().any(|c| c == "storage_ref"));
    for column in &columns {
        let lowered = column.to_lowercase();
        for needle in ["secret", "token", "material", "password", "value", "key"] {
            assert!(
                !lowered.contains(needle),
                "credential_bindings.{column} looks like it holds material"
            );
        }
    }
}

#[test]
fn an_extension_record_carries_no_authority() {
    // Repository, skill and MCP text grants no authority. Whether an extension
    // takes part is a person's act, recorded as its status; what it may do is a
    // grant's, in `capability_grants`. A grant-shaped column on an extension's
    // tables would let a manifest or a server's annotations become authority by
    // being stored.
    let h = Harness::new();
    let connection = h.db.reader().unwrap();
    for table in [
        "extensions",
        "integrations",
        "integration_tools",
        "integration_selections",
        "skill_activations",
    ] {
        let columns = column_names(&connection, table);
        assert!(!columns.is_empty(), "{table} exists");
        for column in columns {
            let lowered = column.to_lowercase();
            for needle in ["grant", "capabilit", "permission", "allow", "trusted"] {
                assert!(
                    !lowered.contains(needle),
                    "{table}.{column} would make an extension's own words authority"
                );
            }
        }
    }
}

#[test]
fn a_deleted_session_s_tombstone_holds_nothing_the_session_held() {
    // What is left of a deleted session is its identity, who deleted
    // it, when and the ledger ranges removed, each range a row of its own as
    // built. A column beyond those is a place for what the person asked to have
    // removed to survive its removal, and a foreign key to `sessions` would
    // make the tombstone unwritable once the row it stands for is gone.
    let h = Harness::new();
    let connection = h.db.reader().unwrap();
    assert_eq!(
        column_names(&connection, "session_deletions"),
        ["session_id", "deleted_by", "deleted_at"]
    );
    assert_eq!(
        column_names(&connection, "session_deletion_ranges"),
        ["session_id", "first_seq", "last_seq"]
    );
    for table in ["session_deletions", "session_deletion_ranges"] {
        let sql = schema_sql(&connection)
            .into_iter()
            .find(|(kind, name, _)| kind == "table" && name == table)
            .map(|(_, _, sql)| sql)
            .unwrap_or_else(|| panic!("{table} exists"));
        assert!(
            !sql.to_uppercase().contains("REFERENCES SESSIONS("),
            "{table}: a tombstone outlives the session row it stands for"
        );
    }
}

#[test]
fn a_person_question_holds_its_answer_only_while_answered() {
    // The answer, who gave it and when are set with `ANSWERED` and only then,
    // and the store holds that rule, so a question the domain would refuse
    // cannot be stored. Every question is a session's and its root task's, so
    // deleting the session reaches it.
    let h = Harness::new();
    let connection = h.db.reader().unwrap();
    let sql = schema_sql(&connection)
        .into_iter()
        .find(|(kind, name, _)| kind == "table" && name == "person_questions")
        .map(|(_, _, sql)| sql)
        .expect("person_questions exists");
    for column in ["answer", "answered_by", "answered_at"] {
        assert!(
            sql.contains(&format!("(status = 'ANSWERED') = ({column} IS NOT NULL)")),
            "person_questions.{column} is not tied to ANSWERED"
        );
    }
    for column in ["session_id", "task_id", "agent_id"] {
        let notnull = columns_of(&connection, "person_questions")
            .into_iter()
            .find(|(name, _, _)| name == column)
            .map(|(_, _, notnull)| notnull);
        assert_eq!(notnull, Some(true), "person_questions.{column} is required");
    }
}
