//! The store's half of deleting a session: the one transaction, its refusals,
//! its tombstone, the work it leaves to finish, `oath doctor`'s reading of what
//! it left, the readers that must not mind the gaps, and the evaluation store's
//! forgetting.

use crate::common;

use common::{Bootstrap, Harness};
use oath_core::artifact::ArtifactKind;
use oath_core::event::{GlobalSeq, NewEvent, StreamRef};
use oath_core::ids::MemoryId;
use oath_core::memory::UnitInterval;
use oath_core::mining::{
    CaseDraftEntry, DraftAuthor, MiningFindingEntry, MiningQuery, MiningRunEntry,
};
use oath_store::artifact::{ArtifactStore as _, PutRequest};
use oath_store::deletion::{DeletionRefusal, pending_blobs, refusal};
use oath_store::doctor::{ArtifactDepth, FindingKind, Findings, Weight, examine};
use oath_store::eval::EvalStore;
use oath_store::repository::session_deletion;
use oath_store::{EventQuery, EventStore as _, SqliteEventStore, StateMutation, StoreError};

fn unit(
    _: oath_core::authority::EvidenceAuthority,
    _: &[oath_core::memory::MemoryEvidence],
    _: bool,
) -> UnitInterval {
    UnitInterval::new(0.5).unwrap()
}

fn message(h: &Harness, b: &Bootstrap, text: &str) -> oath_core::event::EventEnvelope {
    h.writer
        .commit(h.user_message(b.session_id, text), Vec::new())
        .unwrap()
}

fn findings(h: &Harness) -> Vec<oath_store::doctor::Finding> {
    let mut findings = Findings::default();
    examine(
        &h.db,
        &h.dir.path().join("artifacts"),
        ArtifactDepth::Rehash,
        &mut findings,
    )
    .unwrap();
    findings.into_vec()
}

fn defects(h: &Harness) -> Vec<oath_store::doctor::Finding> {
    findings(h)
        .into_iter()
        .filter(|f| f.kind.weight(true) == Weight::Defect)
        .collect()
}

/// Another session of `a`'s person, with its own task and root agent of
/// `a`'s profile.
fn another(h: &Harness, a: &Bootstrap) -> Bootstrap {
    let session_id: oath_core::ids::SessionId = h.world.next_id();
    let task_id: oath_core::ids::TaskId = h.world.next_id();
    let agent_id: oath_core::ids::AgentId = h.world.next_id();
    let now = h.now();
    let session = oath_core::session::Session {
        archived_from: None,
        id: session_id,
        principal_id: a.principal_id,
        root_agent_id: None,
        status: oath_core::session::SessionStatus::Created,
        lifecycle: oath_core::session::SessionLifecycle::HostOwned,
        parent_session_id: None,
        fork_cursor: None,
        current_task_id: Some(task_id),
        active_worker_id: None,
        created_at: now,
        updated_at: now,
        version: 1,
        route_pin: None,
    };
    let task = oath_core::task::Task {
        forked_from_task_id: None,
        continues_task_id: None,
        capability_request: Vec::new(),
        context_spec: Default::default(),
        workspace_spec: Default::default(),
        id: task_id,
        session_id,
        parent_task_id: None,
        assigned_agent_id: None,
        objective: "another".into(),
        deliverable: None,
        success_criteria: Vec::new(),
        initial_constraints: Vec::new(),
        budget_id: None,
        result_schema: None,
        contract_version: 1,
        created_at: now,
        amended_at: None,
    };
    let agent = oath_core::agent::AgentInstance {
        restart_of: None,
        id: agent_id,
        profile_id: a.profile_id,
        principal_id: a.principal_id,
        session_id,
        task_id,
        lineage: oath_core::agent::AgentLineage::root(agent_id),
        status: oath_core::agent::AgentStatus::Created,
        budget_id: None,
        workspace_id: None,
        created_at: now,
        completed_at: None,
    };
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(session_id),
                now,
                oath_core::event::DomainEvent::SessionCreated(oath_core::event::SessionCreated {
                    session_id,
                    principal_id: a.principal_id,
                    parent_session_id: None,
                    fork_cursor: None,
                }),
            )
            .principal(a.principal_id)
            .session(session_id)
            .build(),
            vec![
                StateMutation::InsertSession(Box::new(session)),
                StateMutation::InsertTask(Box::new(task)),
                StateMutation::InsertTaskState(Box::new(oath_core::task::TaskState::initial(
                    task_id, now,
                ))),
                StateMutation::InsertAgent(Box::new(agent)),
            ],
        )
        .unwrap();
    Bootstrap {
        session_id,
        task_id,
        agent_id,
        ..*a
    }
}

/// Two sessions whose events interleave, on their own streams and on one
/// memory stream they share.
fn interleaved(h: &Harness) -> (Bootstrap, Bootstrap, MemoryId) {
    let a = h.bootstrap();
    let b = another(h, &a);
    let memory: MemoryId = h.world.next_id();
    for i in 0..3 {
        message(h, &a, &format!("a{i}"));
        message(h, &b, &format!("b{i}"));
        for (session, principal) in [
            (a.session_id, a.principal_id),
            (b.session_id, b.principal_id),
        ] {
            h.writer
                .commit(
                    NewEvent::builder(
                        StreamRef::memory(memory),
                        h.now(),
                        oath_core::event::DomainEvent::MemoryVerified(
                            oath_core::event::MemoryVerified { memory_id: memory },
                        ),
                    )
                    .principal(principal)
                    .session(session)
                    .build(),
                    Vec::new(),
                )
                .unwrap();
        }
    }
    (a, b, memory)
}

// The deletion removes every event of the session, whatever stream it is on,
// leaves a tombstone naming exactly the positions removed, and doctor finds the
// gaps a deletion's and no defect, the shared stream's included.
#[test]
fn a_deletion_s_gaps_are_its_tombstone_s_and_no_defect() {
    let h = Harness::new();
    let (a, b, memory) = interleaved(&h);
    let store = SqliteEventStore::from_writer(&h.writer);
    let removed: Vec<u64> = store
        .read(&EventQuery::for_session(a.session_id))
        .unwrap()
        .iter()
        .map(|e| e.global_seq.get())
        .collect();
    let deleted = h
        .writer
        .delete_session(a.session_id, a.principal_id, &unit)
        .unwrap();
    assert_eq!(deleted.report.removed.events, removed.len() as u64);
    let covered: Vec<u64> = deleted
        .tombstone
        .removed
        .iter()
        .flat_map(|r| r.first.get()..=r.last.get())
        .collect();
    assert_eq!(
        covered, removed,
        "the ranges name the positions removed and no others"
    );
    assert_eq!(
        session_deletion::get(&h.db.reader().unwrap(), a.session_id).unwrap(),
        Some(deleted.tombstone.clone())
    );
    assert!(
        store
            .read(&EventQuery::for_session(a.session_id))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store
            .read(&EventQuery::for_stream(StreamRef::memory(memory)))
            .unwrap()
            .len(),
        3,
        "the shared stream keeps the other session's events"
    );
    assert_eq!(defects(&h), Vec::new());
    assert!(
        findings(&h)
            .iter()
            .any(|f| f.kind == FindingKind::SessionDeleted)
    );
    // The surviving session's history reads across the gaps.
    assert_eq!(
        store
            .read(&EventQuery::for_session(b.session_id))
            .unwrap()
            .len(),
        1 + 3 + 3
    );
    let after = store
        .read(&EventQuery::after(GlobalSeq::new(removed[0])).limit(1))
        .unwrap();
    assert!(after[0].global_seq.get() > removed[0]);
}

// As built: a long session interleaved with another's leaves more runs of
// removed positions than one event can name. The deletion is not refused for
// it: the tombstone keeps every run, one row each, which doctor reads and finds
// no defect beside; `session.deleted` says how many and the span they lie in,
// and leaves the runs to the tombstone.
#[test]
fn a_deletion_with_more_runs_than_an_event_holds_keeps_them_all_in_its_tombstone() {
    use oath_core::event::DomainEvent;
    let h = Harness::new();
    let a = h.bootstrap();
    let b = another(&h, &a);
    // Every other position the deleted session's, a run per pair, in
    // batches of one commit each, which is what makes this cheap. Three
    // thousand runs at these positions' widths are more than one event's
    // payload bound admits, checked below.
    let pairs = 3_000;
    for batch in 0..pairs / 500 {
        // Identities the writer mints: the test world's repeat past four
        // thousand.
        let said = |session, text: String| {
            let mut event = h.user_message(session, &text);
            event.id = NewEvent::UNASSIGNED;
            (event, Vec::new())
        };
        let events = (0..500)
            .map(|i| batch * 500 + i)
            .flat_map(|i| {
                [
                    said(a.session_id, format!("a{i}")),
                    said(b.session_id, format!("b{i}")),
                ]
            })
            .collect();
        h.writer.commit_all(events).unwrap();
    }
    let store = SqliteEventStore::from_writer(&h.writer);
    let removed: Vec<u64> = store
        .read(&EventQuery::for_session(a.session_id))
        .unwrap()
        .iter()
        .map(|e| e.global_seq.get())
        .collect();

    let deleted = h
        .writer
        .delete_session(a.session_id, a.principal_id, &unit)
        .expect("not refused for its event's size");
    let runs = deleted.tombstone.removed.len();
    assert!(runs >= pairs, "a run per pair, and its start's: {runs}");
    assert!(
        serde_json::to_string(&deleted.tombstone.removed)
            .unwrap()
            .len()
            > oath_store::event::MAX_EVENT_PAYLOAD_BYTES,
        "more runs than one event could name"
    );
    let covered: Vec<u64> = deleted
        .tombstone
        .removed
        .iter()
        .flat_map(|r| r.first.get()..=r.last.get())
        .collect();
    assert_eq!(covered, removed, "every run is the tombstone's");
    let reader = h.db.reader().unwrap();
    assert_eq!(
        session_deletion::get(&reader, a.session_id).unwrap(),
        Some(deleted.tombstone.clone()),
        "and reads back whole"
    );
    assert_eq!(
        session_deletion::range_count(&reader, a.session_id).unwrap(),
        runs as u64
    );

    let event = store
        .read(&EventQuery::for_stream(StreamRef::system()))
        .unwrap()
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::SessionDeleted(d) => Some(d),
            _ => None,
        })
        .expect("session.deleted is recorded");
    assert_eq!(event.range_count, runs as u64);
    assert_eq!(
        event.span.map(|s| (s.first.get(), s.last.get())),
        Some((removed[0], *removed.last().unwrap()))
    );
    assert_eq!(event.removed, None, "the runs are left to the tombstone");

    assert_eq!(defects(&h), Vec::new());
    assert_eq!(
        store
            .read(&EventQuery::for_session(b.session_id))
            .unwrap()
            .len(),
        1 + pairs,
        "the other session reads whole across every gap"
    );
}

// As built: the most runs `session.deleted` carries, each at its widest, fit
// within the ledger's payload bound, so a deletion that names them is never
// refused for its size.
#[test]
fn the_most_runs_a_deletion_event_carries_fit_its_payload_bound() {
    use oath_core::checkpoint::GlobalSeqRange;
    use oath_core::event::{DomainEvent, SessionDeleted};
    let widest = i64::MAX.unsigned_abs();
    let runs: Vec<GlobalSeqRange> = (0..SessionDeleted::MAX_INLINE_RANGES as u64)
        .map(|i| {
            GlobalSeqRange::new(
                GlobalSeq::new(widest - 2 * i),
                GlobalSeq::new(widest - 2 * i),
            )
            .unwrap()
        })
        .rev()
        .collect();
    let event = SessionDeleted::new(
        oath_core::ids::SessionId::generate(),
        oath_core::principal::LOCAL_USER,
        &runs,
    );
    assert!(event.removed.is_some());
    let encoded = oath_core::event::UpcasterRegistry::encode(&DomainEvent::SessionDeleted(event))
        .unwrap()
        .to_string();
    assert!(
        encoded.len() < oath_store::event::MAX_EVENT_PAYLOAD_BYTES,
        "{} bytes",
        encoded.len()
    );
}

// Still holds for what no deletion explains: a position missing beside a
// deletion's is a gap.
#[test]
fn a_gap_no_tombstone_explains_is_still_a_defect() {
    let h = Harness::new();
    let (a, b, _) = interleaved(&h);
    h.writer
        .delete_session(a.session_id, a.principal_id, &unit)
        .unwrap();
    let lost = message(&h, &b, "lost by a bad disk");
    message(&h, &b, "after it");
    let conn = rusqlite::Connection::open(h.db.path()).unwrap();
    conn.execute("DELETE FROM events WHERE id = ?1", [lost.id.to_string()])
        .unwrap();
    let seq = lost.global_seq.get();
    let found = defects(&h);
    assert!(
        found.iter().any(|f| f.kind == FindingKind::LedgerGap
            && f.subject == format!("global_seq {seq} to {seq}")),
        "{found:#?}"
    );
    assert!(
        found.iter().any(|f| f.kind == FindingKind::StreamGap),
        "{found:#?}"
    );
}

// A session with a fork, or a process still running, is refused, and nothing is
// removed.
#[test]
fn a_session_forked_from_or_running_a_process_is_refused_and_left_whole() {
    let h = Harness::new();
    let a = h.bootstrap();
    let parent = message(&h, &a, "before the cut");
    let fork: oath_core::ids::SessionId = h.world.next_id();
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(fork),
                h.now(),
                oath_core::event::DomainEvent::SessionCreated(oath_core::event::SessionCreated {
                    session_id: fork,
                    principal_id: a.principal_id,
                    parent_session_id: Some(a.session_id),
                    fork_cursor: None,
                }),
            )
            .session(fork)
            .build(),
            vec![StateMutation::InsertSession(Box::new(
                oath_core::session::Session {
                    archived_from: None,
                    id: fork,
                    principal_id: a.principal_id,
                    root_agent_id: None,
                    status: oath_core::session::SessionStatus::Active,
                    lifecycle: oath_core::session::SessionLifecycle::HostOwned,
                    parent_session_id: Some(a.session_id),
                    fork_cursor: Some(oath_core::checkpoint::LedgerCursor {
                        event_id: parent.id,
                        global_seq: parent.global_seq,
                    }),
                    current_task_id: None,
                    active_worker_id: None,
                    created_at: h.now(),
                    updated_at: h.now(),
                    version: 1,
                    route_pin: None,
                },
            ))],
        )
        .unwrap();
    assert_eq!(
        refusal(&h.db.reader().unwrap(), a.session_id, &[]).unwrap(),
        Some(DeletionRefusal::Forked(vec![fork]))
    );
    let before = SqliteEventStore::from_writer(&h.writer)
        .read(&EventQuery::default())
        .unwrap()
        .len();
    match h.writer.delete_session(a.session_id, a.principal_id, &unit) {
        Err(StoreError::InvalidTransition { actual, .. }) => {
            assert!(actual.contains(&fork.to_string()), "{actual}");
        }
        other => panic!("not refused: {other:?}"),
    }
    assert_eq!(
        SqliteEventStore::from_writer(&h.writer)
            .read(&EventQuery::default())
            .unwrap()
            .len(),
        before
    );
    // The fork goes first, and then its parent may.
    h.writer
        .delete_session(fork, a.principal_id, &unit)
        .unwrap();
    assert_eq!(
        refusal(&h.db.reader().unwrap(), a.session_id, &[]).unwrap(),
        None
    );
    h.writer
        .delete_session(a.session_id, a.principal_id, &unit)
        .unwrap();
    assert_eq!(defects(&h), Vec::new());
}

// An artifact only the session referenced goes with its record now, its content
// once the queued work is done; one surviving history references too stays,
// content and all.
#[test]
fn an_artifact_only_it_referenced_goes_and_its_content_once_the_work_is_done() {
    let h = Harness::new();
    let a = h.bootstrap();
    let b = another(&h, &a);
    let own = h
        .artifacts
        .put(
            b"only a's",
            PutRequest::new(ArtifactKind::ProcessStdout, "text/plain"),
        )
        .unwrap();
    let shared = h
        .artifacts
        .put(
            b"both cite it",
            PutRequest::new(ArtifactKind::ProcessStdout, "text/plain"),
        )
        .unwrap();
    let cite = |session, artifact| {
        let mut event = h.user_message(session, "see it");
        event
            .artifact_refs
            .push(oath_core::artifact::ArtifactRef::new(
                artifact,
                oath_core::artifact::ArtifactRole::FullReport,
            ));
        h.writer.commit(event, Vec::new()).unwrap();
    };
    cite(a.session_id, own.id);
    cite(a.session_id, shared.id);
    cite(b.session_id, shared.id);
    let deleted = h
        .writer
        .delete_session(a.session_id, a.principal_id, &unit)
        .unwrap();
    assert_eq!(deleted.report.removed.artifacts, 1);
    assert_eq!(deleted.report.kept.artifacts_still_referenced, 1);
    let blob = h.dir.path().join("artifacts/blobs").join(&own.storage_key);
    assert!(
        blob.exists(),
        "content goes once the commit's work is done, not in it"
    );
    assert_eq!(
        pending_blobs(&h.db.reader().unwrap()).unwrap(),
        vec![own.storage_key.clone()]
    );
    assert!(
        findings(&h)
            .iter()
            .any(|f| f.kind == FindingKind::DeletionUnfinished)
    );
    assert_eq!(h.artifacts.finish_deletions().unwrap(), 1);
    assert!(!blob.exists());
    assert!(pending_blobs(&h.db.reader().unwrap()).unwrap().is_empty());
    assert_eq!(h.artifacts.get(shared.id).unwrap(), b"both cite it");
    assert_eq!(
        h.artifacts.finish_deletions().unwrap(),
        0,
        "done again harmlessly"
    );
    assert_eq!(defects(&h), Vec::new());
}

// A session's findings go, and so does a draft made from them alone with its
// decision; a draft resting on another session's findings keeps those. The rows
// are otherwise as immutable as they were.
#[test]
fn the_evaluation_store_forgets_a_session_and_stays_otherwise_immutable() {
    let dir = tempfile::tempdir().unwrap();
    let store = EvalStore::open(dir.path()).unwrap();
    let now = oath_core::time::Timestamp::UNIX_EPOCH;
    let threshold = MiningQuery::RepeatedFileRead.threshold();
    let finding = |i: u32, session: &str| MiningFindingEntry {
        finding_id: format!("mining-finding_{i:064x}"),
        mining_run_id: "mining-run_1".to_owned(),
        query: MiningQuery::RepeatedFileRead,
        session_id: session.to_owned(),
        count: threshold,
        threshold,
        day: "1970-01-01".to_owned(),
        event_ids: Vec::new(),
        recorded_at: now,
    };
    let ours = finding(1, "session_ours");
    let theirs = finding(2, "session_theirs");
    store
        .record_mining_run(
            &MiningRunEntry {
                mining_run_id: "mining-run_1".to_owned(),
                started_at: now,
                completed_at: now,
                watermark: 0,
                sessions: 2,
                findings: 0,
            },
            &[ours.clone(), theirs.clone()],
        )
        .unwrap();
    let draft = |id: &str, findings: &[&MiningFindingEntry]| CaseDraftEntry {
        draft_id: id.to_owned(),
        query: MiningQuery::RepeatedFileRead,
        finding_ids: findings.iter().map(|f| f.finding_id.clone()).collect(),
        author: DraftAuthor::Skeleton,
        spent_micros: 0,
        created_at: now,
    };
    store
        .record_draft(&draft("case-draft_aa", &[&ours]))
        .unwrap();
    store
        .record_draft(&draft("case-draft_bb", &[&ours, &theirs]))
        .unwrap();
    store
        .decide_draft(&oath_core::mining::DraftDecisionEntry {
            draft_id: "case-draft_aa".to_owned(),
            decision: oath_core::mining::DraftDecision::Accepted,
            case_id: Some("mined-case".to_owned()),
            case_version: Some(1),
            decided_by: oath_core::principal::LOCAL_USER,
            decided_at: now,
        })
        .unwrap();

    let forgotten = store.forget_session("session_ours").unwrap();
    assert_eq!(forgotten.findings, 1);
    assert_eq!(forgotten.drafts_removed, 1);
    assert_eq!(forgotten.drafts_kept, 1);
    assert_eq!(forgotten.cases_kept, 1);
    assert!(store.draft("case-draft_aa").unwrap().is_none());
    assert_eq!(
        store.draft("case-draft_bb").unwrap().unwrap().0.finding_ids,
        vec![theirs.finding_id.clone()]
    );
    assert_eq!(store.findings(None).unwrap(), vec![theirs.clone()]);
    assert_eq!(
        store.forget_session("session_ours").unwrap(),
        oath_core::mining::EvaluationForgotten::default(),
        "forgetting again finds nothing"
    );

    // What the narrowed triggers still refuse: a draft losing a finding that
    // is still recorded, any other change to a draft, and a decision whose
    // draft's findings remain.
    let raw = rusqlite::Connection::open(dir.path().join("eval.db")).unwrap();
    for sql in [
        "UPDATE case_drafts SET finding_ids = '[]' WHERE draft_id = 'case-draft_bb'",
        "UPDATE case_drafts SET author = 'EVAL_AGENT' WHERE draft_id = 'case-draft_bb'",
        "UPDATE mining_findings SET count = 99",
    ] {
        assert!(raw.execute(sql, []).is_err(), "{sql} is refused");
    }
    store
        .decide_draft(&oath_core::mining::DraftDecisionEntry {
            draft_id: "case-draft_bb".to_owned(),
            decision: oath_core::mining::DraftDecision::Rejected,
            case_id: None,
            case_version: None,
            decided_by: oath_core::principal::LOCAL_USER,
            decided_at: now,
        })
        .unwrap();
    assert!(
        raw.execute(
            "DELETE FROM draft_decisions WHERE draft_id = 'case-draft_bb'",
            []
        )
        .is_err(),
        "a decision whose draft's findings remain is made once"
    );
}

/// How often `needle` occurs in the file at `path`: none for a file that is
/// not there, as a write-ahead log cut and removed is not.
fn occurrences(path: &std::path::Path, needle: &str) -> usize {
    std::fs::read(path).map_or(0, |bytes| {
        bytes
            .windows(needle.len())
            .filter(|window| *window == needle.as_bytes())
            .count()
    })
}

/// Write `marker` into `b`'s session many times over, and copy the log into
/// the file without cutting it, so the words stand both in the database
/// file and in the log's older frames, as a long-lived host leaves them.
fn written_into_file_and_log(h: &Harness, b: &Bootstrap, marker: &str) {
    for n in 0..20 {
        message(h, b, &format!("{marker} said {n}"));
    }
    let raw = rusqlite::Connection::open(h.dir.path().join("state.db")).unwrap();
    raw.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()))
        .unwrap();
    drop(raw);
    assert!(occurrences(&h.dir.path().join("state.db"), marker) > 0);
    assert!(occurrences(&h.dir.path().join("state.db-wal"), marker) > 0);
}

fn file_work_queued(h: &Harness) -> bool {
    h.db.reader()
        .unwrap()
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM session_deletion_work WHERE kind = 'FILE')",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

// (as built): what a deletion removes is gone from the disk, not only from the
// tables. The pages it changes are written zeroed, and once it commits the file
// is rewritten and the write-ahead log cut, so neither a page of the database
// file, a stale copy in one's unused space included, nor an older frame of the
// log still holds the session's words.
#[test]
fn a_deletions_words_are_in_neither_the_database_file_nor_its_write_ahead_log() {
    let h = Harness::new();
    let b = h.bootstrap();
    let marker = "heliotrope-ledger-marker-7731";
    written_into_file_and_log(&h, &b, marker);

    h.writer
        .delete_session(b.session_id, b.principal_id, &unit)
        .unwrap();
    assert_eq!(occurrences(&h.dir.path().join("state.db"), marker), 0);
    assert_eq!(occurrences(&h.dir.path().join("state.db-wal"), marker), 0);
    assert!(
        !file_work_queued(&h),
        "the rewrite is done, not left queued"
    );
}

// (as built): a reader still reading an older snapshot holds the log, and it is
// not waited for past a moment: the deletion stands, the file's rewrite queued
// and reported, and finishing the deletions does it once the reader is done.
#[test]
fn a_file_a_reader_holds_is_rewritten_later_and_the_deletion_stands() {
    let h = Harness::new();
    let b = h.bootstrap();
    let marker = "heliotrope-held-marker-4410";
    written_into_file_and_log(&h, &b, marker);
    let reading = h.db.reader().unwrap();
    reading.execute_batch("BEGIN").unwrap();
    let _: i64 = reading
        .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
        .unwrap();

    h.writer
        .delete_session(b.session_id, b.principal_id, &unit)
        .expect("a held log fails no deletion");
    assert!(
        session_deletion::get(&h.db.reader().unwrap(), b.session_id)
            .unwrap()
            .is_some(),
        "the deletion stands"
    );
    assert!(file_work_queued(&h), "the cut is queued");
    assert!(
        findings(&h)
            .iter()
            .any(|f| f.kind == FindingKind::DeletionUnfinished),
        "and reported"
    );

    reading.execute_batch("COMMIT").unwrap();
    drop(reading);
    assert!(oath_store::deletion::finish_file(&h.db).unwrap());
    assert!(!file_work_queued(&h));
    assert_eq!(occurrences(&h.dir.path().join("state.db"), marker), 0);
    assert_eq!(occurrences(&h.dir.path().join("state.db-wal"), marker), 0);
}

// (as built): the evaluation store's forgetting overwrites what it removes too,
// then rewrites its file and cuts its log, so a finding's words are in neither
// `eval.db` nor its write-ahead log once it is forgotten.
#[test]
fn the_evaluation_stores_forgetting_leaves_nothing_in_its_file_or_log() {
    let dir = tempfile::tempdir().unwrap();
    let store = EvalStore::open(dir.path()).unwrap();
    let now = oath_core::time::Timestamp::UNIX_EPOCH;
    let marker = "session_heliotrope-eval-marker-5521";
    let threshold = MiningQuery::RepeatedFileRead.threshold();
    let findings: Vec<MiningFindingEntry> = (0..20_u32)
        .map(|i| MiningFindingEntry {
            finding_id: format!("mining-finding_{i:064x}"),
            mining_run_id: "mining-run_1".to_owned(),
            query: MiningQuery::RepeatedFileRead,
            session_id: marker.to_owned(),
            count: threshold,
            threshold,
            day: "1970-01-01".to_owned(),
            event_ids: Vec::new(),
            recorded_at: now,
        })
        .collect();
    store
        .record_mining_run(
            &MiningRunEntry {
                mining_run_id: "mining-run_1".to_owned(),
                started_at: now,
                completed_at: now,
                watermark: 0,
                sessions: 1,
                findings: 0,
            },
            &findings,
        )
        .unwrap();
    let (file, log) = (dir.path().join("eval.db"), dir.path().join("eval.db-wal"));
    let raw = rusqlite::Connection::open(&file).unwrap();
    raw.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()))
        .unwrap();
    drop(raw);
    assert!(occurrences(&file, marker) > 0);
    assert!(occurrences(&log, marker) > 0);

    assert_eq!(store.forget_session(marker).unwrap().findings, 20);
    assert!(store.scrub().unwrap(), "nothing holds its file");
    assert_eq!(occurrences(&file, marker), 0);
    assert_eq!(occurrences(&log, marker), 0);
}
