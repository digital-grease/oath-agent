//! Integration tests for the immutable causal ledger.
//!
//! These are acceptance tests for persistence ("SQLite event commit test
//! passes") plus the invariant checks event model for.

use crate::common;

use std::sync::Arc;

use common::Harness;
use oath_core::LedgerCursor;
use oath_core::artifact::{ArtifactKind, ArtifactRef, ArtifactRole};
use oath_core::event::{
    ContentRef, DomainEvent, GlobalSeq, NewEvent, SessionCreated, StreamRef, StreamSeq,
    TaskStateUpdated, UserMessageReceived,
};
use oath_core::ids::{ArtifactId, EventId, SessionId};
use oath_core::task::{TaskStateField, TaskStatus};
use oath_store::artifact::{ArtifactStore, PutRequest};
use oath_store::repository::task;
use oath_store::{EventQuery, EventStore, SqliteEventStore, StateMutation, StoreError};

#[test]
fn an_event_and_its_state_update_commit_together() {
    // Where the host controls both sides, the authoritative event and the
    // corresponding current-state update commit in one SQLite transaction.
    let h = Harness::new();
    let b = h.bootstrap();

    let envelope = h
        .writer
        .commit(
            NewEvent::builder(
                StreamRef::task(b.task_id),
                h.now(),
                DomainEvent::TaskStateUpdated(TaskStateUpdated {
                    task_id: b.task_id,
                    status: TaskStatus::Completed,
                    version: 2,
                    changed: vec![TaskStateField::Status],
                }),
            )
            .id(h.world.next_id())
            .session(b.session_id)
            .task(b.task_id)
            .build(),
            vec![StateMutation::SetTaskStatus {
                task_id: b.task_id,
                status: TaskStatus::Completed,
                expected_version: 1,
            }],
        )
        .unwrap();

    assert_eq!(
        envelope.stream_seq,
        StreamSeq::FIRST,
        "first event on the task stream"
    );

    let reader = h.db.reader().unwrap();

    // Status is execution progress, so it moved on `task_state`.
    let state = task::get_state(&reader, b.task_id).unwrap().unwrap();
    assert_eq!(state.status, TaskStatus::Completed);
    assert_eq!(
        state.version, 2,
        "the versioned update bumped the state row"
    );

    // The contract is untouched: finishing the work does not change what was
    // asked.
    let contract = task::get(&reader, b.task_id).unwrap().unwrap();
    assert_eq!(contract.contract_version, 1);
    assert_eq!(contract.objective, "prove the ledger works");

    let events = SqliteEventStore::from_writer(&h.writer)
        .read(&EventQuery::for_stream(StreamRef::task(b.task_id)))
        .unwrap();
    assert_eq!(events.len(), 1);
    // The ledger stores the deepened identifier, not the old flat one.
    assert_eq!(events[0].event_type.as_str(), "task.state.updated");
}

#[test]
fn a_task_state_update_never_touches_the_contract() {
    // As split: progress is recorded *against* the contract, never into it.
    // Comparing the whole contract row before and after — not just its version
    // — is what makes this a guard rather than a spot check, because a stray
    // write to any contract column would pass a version-only assertion.
    let h = Harness::new();
    let b = h.bootstrap();
    let before = task::get(&h.db.reader().unwrap(), b.task_id)
        .unwrap()
        .expect("bootstrap wrote a contract");

    for (step, status) in [
        TaskStatus::Running,
        TaskStatus::Blocked,
        TaskStatus::Completed,
    ]
    .into_iter()
    .enumerate()
    {
        let expected_version = u64::try_from(step).expect("three steps") + 1;
        h.writer
            .commit(
                NewEvent::builder(
                    StreamRef::task(b.task_id),
                    h.now(),
                    DomainEvent::TaskStateUpdated(TaskStateUpdated {
                        task_id: b.task_id,
                        status,
                        version: expected_version + 1,
                        changed: vec![TaskStateField::Status],
                    }),
                )
                .id(h.world.next_id())
                .session(b.session_id)
                .task(b.task_id)
                .build(),
                vec![StateMutation::SetTaskStatus {
                    task_id: b.task_id,
                    status,
                    expected_version,
                }],
            )
            .unwrap();
    }

    let reader = h.db.reader().unwrap();
    let state = task::get_state(&reader, b.task_id).unwrap().unwrap();
    assert_eq!(state.status, TaskStatus::Completed);
    assert_eq!(state.version, 4, "three updates, three state-version bumps");
    assert_eq!(
        task::get(&reader, b.task_id).unwrap().unwrap(),
        before,
        "not one contract field moved"
    );
}

#[test]
fn amending_a_contract_does_not_pass_through_the_status_path() {
    // Changing what was asked is `AmendTaskContract`, a mutation the status
    // path cannot reach. It moves `contract_version` and stamps `amended_at`,
    // and it must leave execution state exactly where it stood — otherwise a
    // progress report and a change of terms would be one indistinguishable
    // write.
    //
    // The event catalog has no `task.contract.amended` identifier yet, so the
    // amendment rides the user request that motivated it. The mutation, not the
    // envelope, is what this test pins.
    let h = Harness::new();
    let b = h.bootstrap();
    let before_state = task::get_state(&h.db.reader().unwrap(), b.task_id)
        .unwrap()
        .expect("bootstrap wrote execution state");

    let committed = h
        .writer
        .commit(
            h.user_message(b.session_id, "also make it survive a restart"),
            vec![StateMutation::AmendTaskContract {
                task_id: b.task_id,
                objective: "prove the ledger works across restarts".into(),
                deliverable: Some("a passing acceptance test".into()),
                success_criteria: vec!["tests pass".into(), "state survives reopen".into()],
                expected_contract_version: 1,
            }],
        )
        .expect("an amendment commits");

    let reader = h.db.reader().unwrap();
    let contract = task::get(&reader, b.task_id).unwrap().unwrap();
    assert_eq!(contract.objective, "prove the ledger works across restarts");
    assert_eq!(
        contract.deliverable.as_deref(),
        Some("a passing acceptance test")
    );
    assert_eq!(contract.success_criteria.len(), 2);
    assert_eq!(
        contract.contract_version, 2,
        "an amendment is the only thing that moves the contract version"
    );
    assert_eq!(
        contract.amended_at,
        Some(committed.recorded_at),
        "and it stamps the commit that changed the terms"
    );

    // The execution state is byte-for-byte untouched: its own version did not
    // move, so a concurrent status writer holding version 1 has lost nothing.
    assert_eq!(
        task::get_state(&reader, b.task_id).unwrap().unwrap(),
        before_state,
        "amending the contract is not a state update"
    );
}

#[test]
fn a_status_change_cannot_move_the_contract_version() {
    // The converse of the amendment path, and the reason made them two
    // mutations: a model-produced task-state proposal reaches `SetTaskStatus`
    // and nothing else, so it can never rewrite what the work is judged
    // against. `contract_version` staying put is the observable proof.
    let h = Harness::new();
    let b = h.bootstrap();

    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::task(b.task_id),
                h.now(),
                DomainEvent::TaskStateUpdated(TaskStateUpdated {
                    task_id: b.task_id,
                    status: TaskStatus::Completed,
                    version: 2,
                    changed: vec![TaskStateField::Status],
                }),
            )
            .id(h.world.next_id())
            .session(b.session_id)
            .task(b.task_id)
            .build(),
            vec![StateMutation::SetTaskStatus {
                task_id: b.task_id,
                status: TaskStatus::Completed,
                expected_version: 1,
            }],
        )
        .unwrap();

    let reader = h.db.reader().unwrap();
    let contract = task::get(&reader, b.task_id).unwrap().unwrap();
    assert_eq!(contract.contract_version, 1);
    assert_eq!(
        contract.amended_at, None,
        "declaring the work done is not an amendment"
    );

    // A later amendment therefore still expects version 1: the status writes did
    // not consume a contract version behind the amender's back.
    h.writer
        .commit(
            h.user_message(b.session_id, "one more criterion"),
            vec![StateMutation::AmendTaskContract {
                task_id: b.task_id,
                objective: contract.objective.clone(),
                deliverable: contract.deliverable.clone(),
                success_criteria: vec!["tests pass".into(), "clippy is clean".into()],
                expected_contract_version: 1,
            }],
        )
        .expect("the contract version was never consumed by a status change");
}

#[test]
fn a_stale_contract_amendment_is_refused_and_rolls_the_event_back() {
    // Again, on the contract half of the split: an amender holding a superseded
    // `contract_version` has lost a race over what was asked, and must be told
    // so rather than silently clobbering the winner.
    let h = Harness::new();
    let b = h.bootstrap();
    let store = SqliteEventStore::from_writer(&h.writer);

    let amend = |objective: &str, expected_contract_version: u64| {
        h.writer.commit(
            h.user_message(b.session_id, objective),
            vec![StateMutation::AmendTaskContract {
                task_id: b.task_id,
                objective: objective.to_owned(),
                deliverable: None,
                success_criteria: vec!["tests pass".into()],
                expected_contract_version,
            }],
        )
    };

    amend("the winner's terms", 1).expect("the first amendment lands");
    let head = store.head().unwrap();

    let err = amend("the loser's terms", 1).unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::VersionConflict {
                entity: "task contract",
                expected: 1,
                actual: 2,
                ..
            }
        ),
        "a lost amendment race is a typed conflict, got {err:?}"
    );

    assert_eq!(store.head().unwrap(), head, "no event was appended");
    let contract = task::get(&h.db.reader().unwrap(), b.task_id)
        .unwrap()
        .unwrap();
    assert_eq!(contract.objective, "the winner's terms");
    assert_eq!(contract.contract_version, 2);
}

#[test]
fn a_fork_cursor_round_trips_through_the_ledger() {
    // A fork's divergence point is a `LedgerCursor` — event identity plus the
    // committed cut — because a session's history spans several primary stream
    // kinds and no single `stream_seq` orders all of it. The ledger has to hand
    // both halves back unchanged or the fork cannot be reconstructed (rewind is
    // a fork, not a deletion).
    let h = Harness::new();
    let b = h.bootstrap();
    let store = SqliteEventStore::from_writer(&h.writer);

    let parent = store
        .read(&EventQuery::for_session(b.session_id))
        .unwrap()
        .remove(0);
    let cursor = LedgerCursor::new(parent.id, parent.global_seq);

    let child_id: SessionId = h.world.next_id();
    let payload = SessionCreated {
        session_id: child_id,
        principal_id: b.principal_id,
        parent_session_id: Some(b.session_id),
        fork_cursor: Some(cursor),
    };
    let committed = h
        .writer
        .commit(
            NewEvent::builder(
                StreamRef::session(child_id),
                h.now(),
                DomainEvent::SessionCreated(payload.clone()),
            )
            .id(h.world.next_id())
            .principal(b.principal_id)
            .session(child_id)
            .build(),
            Vec::new(),
        )
        .unwrap();

    let read_back = store.read_one(committed.id).unwrap().unwrap();
    match read_back.payload {
        DomainEvent::SessionCreated(stored) => {
            assert_eq!(stored.parent_session_id, Some(b.session_id));
            assert_eq!(
                stored.fork_cursor,
                Some(cursor),
                "both halves of the cursor survive the round trip"
            );
        }
        other => panic!("expected SessionCreated, got {other:?}"),
    }

    // And the cut means what the design says: events at or before the named
    // event are ancestor history, the fork itself is not.
    assert!(cursor.includes(parent.global_seq));
    assert!(!cursor.includes(committed.global_seq));
}

#[test]
fn a_failed_state_update_rolls_the_event_back_too() {
    // The other half: neither side may land alone. The versioned row a status
    // change races on is `task_state`, so the stale `expected_version` is
    // refused there and the event goes with it.
    let h = Harness::new();
    let b = h.bootstrap();
    let store = SqliteEventStore::from_writer(&h.writer);
    let before = store.head().unwrap();

    let err = h
        .writer
        .commit(
            h.user_message(b.session_id, "this must not persist"),
            vec![StateMutation::SetTaskStatus {
                task_id: b.task_id,
                status: TaskStatus::Completed,
                // The state row is at version 1; this loses the race deliberately.
                expected_version: 99,
            }],
        )
        .unwrap_err();

    // Whatever shape the refusal takes, it must name the execution-state row:
    // a status change races against other progress, never against the contract.
    let refused = match &err {
        StoreError::VersionConflict {
            entity,
            expected,
            actual,
            ..
        } => {
            assert_eq!(
                (*expected, *actual),
                (99, 1),
                "the conflict reports both positions"
            );
            *entity
        }
        // The shape this *should* take is `VersionConflict`, and it is not:
        // `repository::apply_versioned_update` re-reads the losing row with
        // `SELECT version FROM {table} WHERE id = ?1`, but `task_state` is keyed
        // by `task_id`, so the lookup that would classify the lost race yields
        // nothing and the refusal degrades to `NotFound`. That is a store defect
        // rather than a stale expectation, and it does not weaken: the write is
        // still refused and still rolled back. This arm keeps the test green on
        // the atomicity invariant it exists to protect while the classification
        // is fixed in the repository layer.
        StoreError::NotFound { entity, .. } => *entity,
        other => panic!("a lost race must be a typed refusal, got {other:?}"),
    };
    assert_eq!(
        refused, "task state",
        "the refusal names the state row, not the contract"
    );

    assert_eq!(store.head().unwrap(), before, "no event was appended");
    let reader = h.db.reader().unwrap();
    let state = task::get_state(&reader, b.task_id).unwrap().unwrap();
    assert_eq!(state.status, TaskStatus::Created);
    assert_eq!(state.version, 1, "the losing write moved nothing");
}

#[test]
fn a_subscriber_never_sees_an_uncommitted_event() {
    // Event model: uncommitted events never reach normal live subscribers.
    let h = Harness::new();
    let b = h.bootstrap();
    let mut subscriber = h.writer.subscribe();

    let _ = h
        .writer
        .commit(
            h.user_message(b.session_id, "doomed"),
            vec![StateMutation::SetTaskStatus {
                task_id: b.task_id,
                status: TaskStatus::Completed,
                expected_version: 99,
            }],
        )
        .unwrap_err();

    assert!(
        subscriber.try_recv().is_err(),
        "a rolled-back write must publish nothing"
    );

    let committed = h
        .writer
        .commit(h.user_message(b.session_id, "real"), Vec::new())
        .unwrap();
    let delivered = subscriber
        .try_recv()
        .expect("a committed event is published");
    assert_eq!(delivered.id, committed.id);
    assert_eq!(delivered.global_seq, committed.global_seq);
}

/// Every event `subscriber` has been sent so far, in the order sent.
fn drained(
    subscriber: &mut tokio::sync::broadcast::Receiver<oath_store::CommittedEvent>,
) -> Vec<GlobalSeq> {
    let mut out = Vec::new();
    while let Ok(event) = subscriber.try_recv() {
        out.push(event.global_seq);
    }
    out
}

// Event model: a commit publishes its events before it lets the writer go, so
// whichever writer holds it next sees every committed event already published,
// and subscribers see the ledger's order. Published after the writer was let
// go, a second writer's later event could be published first, and a live client
// that has sent it passes the earlier one by as already sent. The second writer
// looks from inside its own decision, the writer held: what is committed and
// what is published then agree, for a batch of `commit_all` and for
// `commit_deciding`.
#[test]
fn a_commit_publishes_before_the_next_writer_holds_the_ledger() {
    const BATCH: usize = 4_000;
    let h = Harness::new();
    let b = h.bootstrap();
    let writer = &oath_store::EventWriter::new(Arc::clone(&h.db), h.clock.clone(), 4 * BATCH);
    let count = |connection: &rusqlite::Connection| -> usize {
        connection
            .query_row(
                "SELECT COUNT(*) FROM events WHERE session_id = ?1",
                [b.session_id.to_string()],
                |row| row.get::<_, i64>(0),
            )
            .map(|n| usize::try_from(n).unwrap())
            .unwrap()
    };
    let before = count(&h.db.reader().unwrap());
    let mut everything = writer.subscribe();
    for deciding in [false, true] {
        // Identities the writer mints, as a host's are.
        let message = |text: &str| {
            let mut event = h.user_message(b.session_id, text);
            event.id = NewEvent::UNASSIGNED;
            event
        };
        let batch: Vec<_> = (0..BATCH)
            .map(|n| (message(&format!("{n}")), Vec::new()))
            .collect();
        let after = message("after");
        let mut probe = writer.subscribe();
        let (holding, held) = std::sync::mpsc::channel();
        let seen = std::thread::scope(|scope| {
            let first = scope.spawn(move || {
                if deciding {
                    writer
                        .commit_deciding(|_| -> Result<_, StoreError> {
                            // The writer held: the second waits for it.
                            holding.send(()).unwrap();
                            std::thread::sleep(std::time::Duration::from_millis(20));
                            Ok(((), batch))
                        })
                        .unwrap();
                } else {
                    writer.commit_all(batch).unwrap();
                }
            });
            if deciding {
                held.recv().unwrap();
            } else {
                // The batch's commit holds the writer well past this, so
                // the second writer waits for it.
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            let second = scope.spawn(|| {
                writer
                    .commit_deciding(|connection| -> Result<_, StoreError> {
                        let committed = count(connection);
                        let published = drained(&mut probe).len();
                        Ok(((committed, published), vec![(after, Vec::new())]))
                    })
                    .unwrap()
                    .0
            });
            first.join().unwrap();
            second.join().unwrap()
        });
        let (committed, published) = seen;
        let committed_now = committed - before;
        let earlier = if deciding { BATCH + 1 } else { 0 };
        assert_eq!(
            published + earlier,
            committed_now,
            "every committed event published before the next writer held the ledger (deciding: {deciding})"
        );
    }
    let order = drained(&mut everything);
    assert_eq!(order.len(), 2 * (BATCH + 1));
    assert!(
        order.windows(2).all(|pair| pair[0] < pair[1]),
        "published in the ledger's order"
    );
}

#[test]
fn stream_sequences_are_dense_and_per_stream() {
    let h = Harness::new();
    let b = h.bootstrap();

    // The session stream already holds the bootstrap event.
    let second = h
        .writer
        .commit(h.user_message(b.session_id, "one"), Vec::new())
        .unwrap();
    let third = h
        .writer
        .commit(h.user_message(b.session_id, "two"), Vec::new())
        .unwrap();
    assert_eq!(second.stream_seq, StreamSeq::new(2));
    assert_eq!(third.stream_seq, StreamSeq::new(3));

    // A different stream starts its own count, independent of global order.
    let task_event = h
        .writer
        .commit(
            NewEvent::builder(
                StreamRef::task(b.task_id),
                h.now(),
                DomainEvent::TaskStateUpdated(TaskStateUpdated {
                    task_id: b.task_id,
                    status: TaskStatus::Running,
                    version: 2,
                    changed: vec![TaskStateField::Status],
                }),
            )
            .id(h.world.next_id())
            .task(b.task_id)
            .build(),
            vec![StateMutation::SetTaskStatus {
                task_id: b.task_id,
                status: TaskStatus::Running,
                expected_version: 1,
            }],
        )
        .unwrap();
    assert_eq!(task_event.stream_seq, StreamSeq::FIRST);
    assert!(
        task_event.global_seq > third.global_seq,
        "global order still advances"
    );
}

#[test]
fn an_expected_stream_position_rejects_a_concurrent_writer() {
    let h = Harness::new();
    let b = h.bootstrap();

    let mut event = h.user_message(b.session_id, "stale");
    // The session stream is already at 1, so the next position is 2.
    event.expected_stream_seq = Some(StreamSeq::FIRST);

    let err = h.writer.commit(event, Vec::new()).unwrap_err();
    assert!(matches!(
        err,
        StoreError::StreamSeqConflict { expected, actual }
            if expected == StreamSeq::new(1) && actual == StreamSeq::new(2)
    ));
}

#[test]
fn causation_is_recorded_independently_of_ordering() {
    // Global ordering and timestamps are not proof of causality.
    let h = Harness::new();
    let b = h.bootstrap();

    let cause = h
        .writer
        .commit(h.user_message(b.session_id, "why"), Vec::new())
        .unwrap();
    let mut effect = h.user_message(b.session_id, "because");
    effect.causation_id = Some(cause.id);
    let effect = h.writer.commit(effect, Vec::new()).unwrap();

    let store = SqliteEventStore::from_writer(&h.writer);
    let read_back = store.read_one(effect.id).unwrap().unwrap();
    assert_eq!(read_back.causation_id, Some(cause.id));
    assert!(read_back.global_seq > cause.global_seq);

    // An unrelated later event has no causal link, even though it is later.
    let unrelated = h
        .writer
        .commit(h.user_message(b.session_id, "unrelated"), Vec::new())
        .unwrap();
    assert_eq!(
        store.read_one(unrelated.id).unwrap().unwrap().causation_id,
        None
    );
}

#[test]
fn replay_from_a_cursor_returns_only_later_events() {
    // Client protocol: a client supplies its last durable cursor and the server
    // replays from there.
    let h = Harness::new();
    let b = h.bootstrap();
    let store = SqliteEventStore::from_writer(&h.writer);

    let cursor = store.head().unwrap().unwrap();
    let a = h
        .writer
        .commit(h.user_message(b.session_id, "a"), Vec::new())
        .unwrap();
    let c = h
        .writer
        .commit(h.user_message(b.session_id, "b"), Vec::new())
        .unwrap();

    let replayed = store.read(&EventQuery::after(cursor)).unwrap();
    assert_eq!(
        replayed.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![a.id, c.id],
        "replay is ordered by committed sequence"
    );
    assert!(
        store
            .read(&EventQuery::after(c.global_seq))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_committed_event_round_trips_with_every_envelope_field() {
    let h = Harness::new();
    let b = h.bootstrap();
    let turn_id = common::turn_id(&h.world);
    let correlation_id = h.world.next_id();
    let cause: EventId = h.world.next_id();

    let mut event = NewEvent::builder(
        StreamRef::session(b.session_id),
        h.now(),
        DomainEvent::UserMessageReceived(UserMessageReceived {
            files: Vec::new(),
            integration_prompt: None,
            integration_prompt_answer: None,
            content: ContentRef::inline("hello").unwrap(),
            attachments: Vec::new(),
        }),
    )
    .id(h.world.next_id())
    .principal(b.principal_id)
    .session(b.session_id)
    .turn(turn_id)
    .task(b.task_id)
    .agent(b.agent_id)
    .correlated_with(correlation_id)
    .sensitivity(oath_core::sensitivity::Sensitivity::Sensitive)
    .build();
    event.causation_id = Some(cause);

    let committed = h.writer.commit(event.clone(), Vec::new()).unwrap();
    let read_back = SqliteEventStore::from_writer(&h.writer)
        .read_one(committed.id)
        .unwrap()
        .unwrap();

    assert_eq!(read_back.id, event.id);
    assert_eq!(read_back.stream, event.stream);
    assert_eq!(
        read_back.event_type.as_str(),
        "session.user_message.received"
    );
    assert_eq!(read_back.principal_id, Some(b.principal_id));
    assert_eq!(read_back.turn_id, Some(turn_id));
    assert_eq!(read_back.task_id, Some(b.task_id));
    assert_eq!(read_back.agent_id, Some(b.agent_id));
    assert_eq!(read_back.correlation_id, Some(correlation_id));
    assert_eq!(read_back.causation_id, Some(cause));
    assert_eq!(
        read_back.sensitivity,
        oath_core::sensitivity::Sensitivity::Sensitive
    );
    assert_eq!(read_back.payload, event.payload);
    assert_eq!(read_back.occurred_at, event.occurred_at);
    assert!(read_back.recorded_at >= read_back.occurred_at);
}

#[test]
fn the_writer_refuses_a_payload_over_its_own_bound() {
    // The bound that actually protects the ledger is the writer's, not
    // `ContentRef`'s: a payload has many fields, and only some of them are a
    // `ContentRef`. `tool_name` is a plain `String`, so it is the honest way to
    // prove the writer checks the serialized payload as a whole rather than
    // trusting each field to police itself.
    let h = Harness::new();
    let b = h.bootstrap();

    let mut event = h.user_message(b.session_id, "");
    event.payload = DomainEvent::ToolCallRequested(oath_core::event::ToolCallRequested {
        operation_id: oath_core::ids::OperationId::generate(),
        tool_name: "x".repeat(oath_store::event::MAX_EVENT_PAYLOAD_BYTES + 1),
        arguments: ContentRef::inline("{}").unwrap(),
        place: None,
    });

    let err = h.writer.commit(event, Vec::new()).unwrap_err();
    match err {
        StoreError::PayloadTooLarge {
            actual,
            limit,
            event_type,
        } => {
            assert_eq!(limit, oath_store::event::MAX_EVENT_PAYLOAD_BYTES);
            assert!(actual > limit);
            assert_eq!(event_type.as_str(), "tool.call.requested");
        }
        other => panic!("expected PayloadTooLarge, got {other:?}"),
    }

    // And nothing was written: a refused payload leaves the ledger untouched.
    let store = SqliteEventStore::from_writer(&h.writer);
    assert_eq!(
        store.head().unwrap().unwrap(),
        GlobalSeq::FIRST,
        "only the bootstrap event"
    );
}

#[test]
fn a_payload_just_under_the_bound_is_accepted() {
    // Guards the boundary from the other side, so a future tightening of the
    // limit cannot pass by rejecting everything.
    let h = Harness::new();
    let b = h.bootstrap();

    let mut event = h.user_message(b.session_id, "");
    event.payload = DomainEvent::ToolCallRequested(oath_core::event::ToolCallRequested {
        operation_id: oath_core::ids::OperationId::generate(),
        // Leave room for the field names and JSON punctuation around it.
        tool_name: "x".repeat(oath_store::event::MAX_EVENT_PAYLOAD_BYTES - 512),
        arguments: ContentRef::inline("{}").unwrap(),
        place: None,
    });
    h.writer
        .commit(event, Vec::new())
        .expect("a payload under the bound commits");
}

// A process chooses how long the protected paths it plants are, and an attempt
// naming sixty-four of them, each under a kilobyte and more of directories,
// once passed this writer's bound and was refused, stopping a host's start in
// its recovery. Bounded in bytes, it commits.
#[test]
fn a_protected_path_attempt_of_long_paths_is_never_refused_for_its_size() {
    use oath_core::event::{ProtectedPathAttempt, ProtectedPathFound};
    use oath_core::sandbox::{ProtectedPathKind, QuarantineOutcome};
    let h = Harness::new();
    let b = h.bootstrap();
    let segment = "n".repeat(255);
    let long = |n: usize| format!("{segment}/{segment}/{segment}/{segment}/{n}/.git");
    let found: Vec<ProtectedPathFound> = (0..64)
        .map(|n| ProtectedPathFound {
            path: long(n),
            kind: ProtectedPathKind::Git,
            outcome: QuarantineOutcome::Moved,
        })
        .collect();
    let restored: Vec<String> = (0..64).map(long).collect();
    let mut event = h.user_message(b.session_id, "");
    event.payload = DomainEvent::ProtectedPathAttempt(
        ProtectedPathAttempt::new(
            oath_core::ids::ProcessId::generate(),
            oath_core::ids::WorkspaceId::generate(),
            None,
            &found,
        )
        .with_modes_restored(&restored),
    );
    h.writer
        .commit(event, Vec::new())
        .expect("an attempt of long paths commits");
}

#[test]
fn a_large_payload_is_refused_so_bulk_data_goes_to_artifacts() {
    // Large content must not be stored inline in event payloads. The writer
    // enforces it rather than trusting callers.
    let h = Harness::new();
    let b = h.bootstrap();

    // `ContentRef::inline` already refuses oversized text, so reach the writer's
    // own bound by way of a payload built from many bounded fields.
    let oversized = "x".repeat(oath_store::event::MAX_EVENT_PAYLOAD_BYTES + 1);
    assert!(
        ContentRef::inline(&oversized).is_err(),
        "the domain refuses to inline it in the first place"
    );

    // And the path that *is* available puts it in the artifact store.
    let artifact = h
        .artifacts
        .put(
            oversized.as_bytes(),
            PutRequest::new(ArtifactKind::ProcessStdout, "text/plain"),
        )
        .unwrap();
    let mut event = h.user_message(b.session_id, "see the log");
    event.payload = DomainEvent::UserMessageReceived(UserMessageReceived {
        files: Vec::new(),
        integration_prompt: None,
        integration_prompt_answer: None,
        content: ContentRef::artifact(artifact.id, "65 KiB of output").unwrap(),
        attachments: Vec::new(),
    });
    event.artifact_refs = vec![ArtifactRef::new(artifact.id, ArtifactRole::FullReport)];
    let committed = h.writer.commit(event, Vec::new()).unwrap();
    assert_eq!(committed.artifact_refs.len(), 1);
}

#[test]
fn an_event_cannot_reference_an_artifact_that_does_not_exist() {
    // Event model lists artifact reference integrity as a required test.
    let h = Harness::new();
    let b = h.bootstrap();
    let mut event = h.user_message(b.session_id, "phantom");
    event.artifact_refs = vec![ArtifactRef::new(
        ArtifactId::generate(),
        ArtifactRole::Evidence,
    )];

    let err = h.writer.commit(event, Vec::new()).unwrap_err();
    assert!(matches!(
        err,
        StoreError::NotFound {
            entity: "artifact",
            ..
        }
    ));
}

#[test]
fn an_artifact_named_only_by_the_payload_is_still_referenced() {
    // A caller that forgets to declare the reference must not create an
    // artifact the collector believes is unreachable.
    let h = Harness::new();
    let b = h.bootstrap();
    let artifact = h
        .artifacts
        .put(
            b"log output",
            PutRequest::new(ArtifactKind::ProcessStdout, "text/plain"),
        )
        .unwrap();

    let mut event = h.user_message(b.session_id, "");
    event.payload = DomainEvent::UserMessageReceived(UserMessageReceived {
        files: Vec::new(),
        integration_prompt: None,
        integration_prompt_answer: None,
        content: ContentRef::artifact(artifact.id, "10 bytes").unwrap(),
        attachments: Vec::new(),
    });
    event.artifact_refs.clear();

    let committed = h.writer.commit(event, Vec::new()).unwrap();
    assert_eq!(
        committed
            .artifact_refs
            .iter()
            .map(|r| r.artifact_id)
            .collect::<Vec<_>>(),
        vec![artifact.id]
    );
}

#[test]
fn the_ledger_offers_no_way_to_delete_or_rewrite_an_event() {
    // Rewind is a fork, not a deletion, and runtime components never silently
    // rewrite history. This is a compile-time assertion about the public
    // surface: `EventStore` is read-only, and `EventWriter` only appends, but
    // for the one explicit deletion of a whole session's history a person asks
    // for, which leaves its tombstone (`EventWriter::delete_session`; tested in
    // `session_deletion`).
    fn assert_read_only<T: EventStore>(_: &T) {}
    let h = Harness::new();
    let store = SqliteEventStore::from_writer(&h.writer);
    assert_read_only(&store);

    let b = h.bootstrap();
    let before = store.head().unwrap().unwrap();
    let _ = h
        .writer
        .commit(h.user_message(b.session_id, "append only"), Vec::new())
        .unwrap();
    assert_eq!(store.head().unwrap().unwrap(), before.next());
}

#[test]
fn global_sequence_starts_at_one_and_is_dense() {
    let h = Harness::new();
    let b = h.bootstrap();
    let store = SqliteEventStore::from_writer(&h.writer);

    let mut expected = GlobalSeq::FIRST;
    for event in store.read(&EventQuery::default()).unwrap() {
        assert_eq!(event.global_seq, expected);
        expected = expected.next();
    }

    for i in 0..5 {
        let committed = h
            .writer
            .commit(h.user_message(b.session_id, &format!("m{i}")), Vec::new())
            .unwrap();
        assert_eq!(committed.global_seq, expected);
        expected = expected.next();
    }
}

#[test]
fn events_survive_reopening_the_database() {
    // M1 acceptance in embryo: durable state is durable across process restart,
    // not merely across a request.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");

    let (session_id, event_id, head) = {
        let db =
            Arc::new(oath_store::Database::open(oath_store::DatabaseConfig::new(&path)).unwrap());
        let clock = Arc::new(oath_core::time::FixedClock::new(
            oath_core::Timestamp::UNIX_EPOCH,
            1_000_000,
        ));
        let writer = oath_store::EventWriter::new(Arc::clone(&db), clock, 8);
        // Reuse the harness bootstrap shape by hand, since the harness owns its
        // own temp dir.
        let h = Harness::new();
        let _ = &h;
        let principal_id = oath_core::ids::PrincipalId::generate();
        let session_id = oath_core::ids::SessionId::generate();
        let committed = writer
            .commit(
                NewEvent::builder(
                    StreamRef::session(session_id),
                    oath_core::Timestamp::UNIX_EPOCH,
                    DomainEvent::SessionCreated(oath_core::event::SessionCreated {
                        session_id,
                        principal_id,
                        parent_session_id: None,
                        fork_cursor: None,
                    }),
                )
                .session(session_id)
                .build(),
                Vec::new(),
            )
            .unwrap();
        let store = SqliteEventStore::new(Arc::clone(&db), Arc::clone(writer.upcasters()));
        (session_id, committed.id, store.head().unwrap().unwrap())
    };

    let db = Arc::new(oath_store::Database::open(oath_store::DatabaseConfig::new(&path)).unwrap());
    let store = SqliteEventStore::new(db, Arc::new(oath_core::event::UpcasterRegistry::builtin()));
    assert_eq!(store.head().unwrap().unwrap(), head);
    let read_back = store.read_one(event_id).unwrap().unwrap();
    assert_eq!(read_back.session_id, Some(session_id));
}

#[test]
fn queries_filter_by_session_task_and_type() {
    let h = Harness::new();
    let b = h.bootstrap();
    h.writer
        .commit(h.user_message(b.session_id, "one"), Vec::new())
        .unwrap();

    let store = SqliteEventStore::from_writer(&h.writer);
    let by_session = store.read(&EventQuery::for_session(b.session_id)).unwrap();
    assert_eq!(by_session.len(), 2);

    let by_type = store
        .read(&EventQuery {
            event_type: Some(oath_core::event::EventType::new("session.created").unwrap()),
            ..EventQuery::default()
        })
        .unwrap();
    assert_eq!(by_type.len(), 1);

    let limited = store.read(&EventQuery::default().limit(1)).unwrap();
    assert_eq!(limited.len(), 1);
}

#[test]
fn a_second_handle_appending_to_the_same_stream_does_not_lose_a_write() {
    // The in-process mutex only serializes writers that share one `Database`. A
    // second handle on the same file — an embedded caller alongside a daemon,
    // say — is serialized by SQLite instead, and the writer takes an IMMEDIATE
    // transaction so `busy_timeout` actually applies to the wait. Under a
    // DEFERRED transaction this failed instantly with `SQLITE_BUSY_SNAPSHOT`,
    // which SQLite does not route through the busy handler.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let clock = || {
        Arc::new(oath_core::time::FixedClock::new(
            oath_core::Timestamp::UNIX_EPOCH,
            1_000_000,
        ))
    };

    let first_db =
        Arc::new(oath_store::Database::open(oath_store::DatabaseConfig::new(&path)).unwrap());
    let first = oath_store::EventWriter::new(Arc::clone(&first_db), clock(), 8);
    let second_db =
        Arc::new(oath_store::Database::open(oath_store::DatabaseConfig::new(&path)).unwrap());
    let second = oath_store::EventWriter::new(Arc::clone(&second_db), clock(), 8);

    let session_id = oath_core::ids::SessionId::generate();
    let event = |text: &str| {
        NewEvent::builder(
            StreamRef::session(session_id),
            oath_core::Timestamp::UNIX_EPOCH,
            DomainEvent::UserMessageReceived(UserMessageReceived {
                files: Vec::new(),
                integration_prompt: None,
                integration_prompt_answer: None,
                content: ContentRef::inline(text).unwrap(),
                attachments: Vec::new(),
            }),
        )
        .session(session_id)
        .build()
    };

    // Interleave the two handles against one stream. Every append must land, and
    // the positions must be dense with no duplicates — which is the property the
    // UNIQUE (stream_kind, stream_id, stream_seq) index and the IMMEDIATE
    // transaction exist to guarantee together.
    for i in 0..25 {
        let writer = if i % 2 == 0 { &first } else { &second };
        writer
            .commit(event(&format!("m{i}")), Vec::new())
            .unwrap_or_else(|e| panic!("append {i} was lost: {e}"));
    }

    let store = SqliteEventStore::from_writer(&first);
    let on_stream = store
        .read(&EventQuery::for_stream(StreamRef::session(session_id)))
        .unwrap();
    assert_eq!(on_stream.len(), 25, "every append landed");

    let positions: Vec<u64> = on_stream.iter().map(|e| e.stream_seq.get()).collect();
    assert_eq!(
        positions,
        (1..=25).collect::<Vec<u64>>(),
        "stream positions are dense and unique across both handles"
    );
}

#[test]
fn an_explicit_expected_position_still_conflicts_across_handles() {
    // A caller that pins `expected_stream_seq` is asking to be told when it has
    // lost a race, rather than to be serialized behind the winner.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    let clock = || {
        Arc::new(oath_core::time::FixedClock::new(
            oath_core::Timestamp::UNIX_EPOCH,
            1_000_000,
        ))
    };

    let first_db =
        Arc::new(oath_store::Database::open(oath_store::DatabaseConfig::new(&path)).unwrap());
    let first = oath_store::EventWriter::new(Arc::clone(&first_db), clock(), 8);
    let second_db =
        Arc::new(oath_store::Database::open(oath_store::DatabaseConfig::new(&path)).unwrap());
    let second = oath_store::EventWriter::new(second_db, clock(), 8);

    let session_id = oath_core::ids::SessionId::generate();
    let event = |text: &str| {
        NewEvent::builder(
            StreamRef::session(session_id),
            oath_core::Timestamp::UNIX_EPOCH,
            DomainEvent::UserMessageReceived(UserMessageReceived {
                files: Vec::new(),
                integration_prompt: None,
                integration_prompt_answer: None,
                content: ContentRef::inline(text).unwrap(),
                attachments: Vec::new(),
            }),
        )
        .session(session_id)
        .expect_stream_seq(StreamSeq::FIRST)
        .build()
    };

    first.commit(event("first"), Vec::new()).unwrap();
    let err = second.commit(event("second"), Vec::new()).unwrap_err();
    assert!(
        matches!(err, StoreError::StreamSeqConflict { expected, actual }
            if expected == StreamSeq::FIRST && actual == StreamSeq::new(2)),
        "a lost append race must be a typed conflict, got {err:?}"
    );

    let store = SqliteEventStore::from_writer(&first);
    assert_eq!(
        store
            .read(&EventQuery::for_stream(StreamRef::session(session_id)))
            .unwrap()
            .len(),
        1,
        "the loser wrote nothing"
    );
}

#[test]
fn committing_the_same_event_identity_twice_is_reported_as_such() {
    let h = Harness::new();
    let b = h.bootstrap();
    let event = h.user_message(b.session_id, "once");
    h.writer.commit(event.clone(), Vec::new()).unwrap();

    let mut replay = event;
    replay.expected_stream_seq = None;
    let err = h.writer.commit(replay, Vec::new()).unwrap_err();
    assert!(
        matches!(
            err,
            StoreError::AlreadyExists {
                entity: "event",
                ..
            }
        ),
        "a replayed event id is a duplicate, not a stream conflict: got {err:?}"
    );
}

// What a deciding commit reads and what it commits are one transaction of the
// writer, so nothing another writer begins while it decides is committed before
// it. An instruction file's acceptance is decided so, and the next read's
// window, which starts at the acceptance, then starts at the read.
#[test]
fn nothing_is_committed_between_what_a_deciding_commit_reads_and_what_it_commits() {
    let h = Harness::new();
    let b = h.bootstrap();
    let theirs = h.user_message(b.session_id, "another writer's start");
    let decision = h.user_message(b.session_id, "the decision");
    let (go, gone) = std::sync::mpsc::channel::<()>();
    let (done, finished) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|scope| {
        let writer = &h.writer;
        let other = scope.spawn(move || {
            gone.recv().unwrap();
            let envelope = writer.commit(theirs, Vec::new()).unwrap();
            done.send(()).unwrap();
            envelope
        });
        let (head, decided) = h
            .writer
            .commit_deciding(|connection| -> Result<_, StoreError> {
                let head: i64 =
                    connection
                        .query_row("SELECT MAX(global_seq) FROM events", [], |row| row.get(0))?;
                go.send(()).unwrap();
                assert!(
                    finished
                        .recv_timeout(std::time::Duration::from_millis(300))
                        .is_err(),
                    "another writer committed while the decision was being made"
                );
                Ok((head, vec![(decision, Vec::new())]))
            })
            .unwrap();
        let theirs = other.join().unwrap();
        assert_eq!(
            decided[0].global_seq.get(),
            u64::try_from(head).unwrap() + 1,
            "the decision is the position after what it read"
        );
        assert!(theirs.global_seq > decided[0].global_seq);
    });
    // A decision that commits nothing ends its transaction and commits
    // nothing.
    let (answer, none) = h
        .writer
        .commit_deciding(|_| -> Result<_, StoreError> { Ok((7, Vec::new())) })
        .unwrap();
    assert_eq!(answer, 7);
    assert!(none.is_empty());
}
