//! A person's restore of their folder, the act and its recovery, through
//! real sessions driven by the scripted model: the act's refusals, its plan
//! verified under the locks it holds, its own restore point named by its
//! journal, the archive that calls no model and learns nothing, the
//! consolidation the original owes bounded to the undo's cut, a folder held
//! while its restore is unsettled, and a host's start that settles one whose
//! folder it can reach and passes by one it cannot. An undo completes with its
//! fork (`restore_conversation` holds the conversation's half).

use std::sync::Arc;

use oath_core::event::{DomainEvent, NewEvent, StreamRef};
use oath_core::ids::{RestoreId, SessionId, TurnId};
use oath_core::memory::ProposalStatus;
use oath_core::restore::{
    FolderOutcome, PlanNames, RestoreDisposition, RestoreJournal, RestoreJournalStatus,
    RestorePointReason, RestorePointStatus, RestoreTarget,
};
use oath_core::sandbox::MountAccess;
use oath_core::session::{SessionStatus, Turn, TurnStatus};
use oath_core::time::Clock as _;
use oath_runtime::restores::RestoreEnd;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, InitialTask, RestoreAsk, RestoreMade, RuntimeError,
    SessionRuntime,
};
use oath_store::StateMutation;
use oath_store::repository::restore::{self as restore_repo, JournalChange};
use oath_store::repository::{memory as memory_repo, session as session_repo};
use serde_json::json;

use crate::restore_points::{
    Lab, a_secret_by_policy, call, create, project_policy, settings, text, within,
};

fn undo(turn_id: TurnId) -> RestoreAsk {
    RestoreAsk {
        target: RestoreTarget::Turn { turn_id },
        names: PlanNames::default(),
        diff: false,
    }
}

/// The turns of `session_id`'s own spans, in the order they began.
fn turns(lab: &Lab, session_id: SessionId) -> Vec<TurnId> {
    lab.points(session_id)
        .into_iter()
        .filter(|point| point.reason == RestorePointReason::TurnStarted)
        .filter_map(|point| point.turn_id)
        .collect()
}

/// Plan `ask` and make it at the plan's digest, as the person would.
async fn restore(
    host: &InProcessSessionRuntime,
    lab: &Lab,
    session_id: SessionId,
    ask: &RestoreAsk,
) -> Result<RestoreMade, RuntimeError> {
    let by = lab.record(session_id).principal_id;
    let plan = host.plan_restore(by, session_id, ask)?;
    within(host.restore(by, session_id, ask, &plan.digest)).await
}

fn journal(lab: &Lab, restore_id: RestoreId) -> RestoreJournal {
    restore_repo::journal(&lab.db.reader().unwrap(), restore_id)
        .unwrap()
        .unwrap()
}

fn refusal(result: Result<impl std::fmt::Debug, RuntimeError>) -> String {
    match result {
        Err(RuntimeError::Refused(why)) => why,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// A session that made `made.txt` in one turn and changed the person's
/// `notes.md` in the next: the second is the turn an undo takes back.
async fn two_turns(lab: &Lab) -> (InProcessSessionRuntime, SessionId, Vec<TurnId>) {
    let host = lab.host(&[
        create("made.txt", "made\n"),
        text("made"),
        call(
            "patch",
            json!({ "path": "notes.md", "operations": [
                { "op": "REPLACE_RANGE", "first_line": 1, "last_line": 1,
                  "content": "the agent's notes" }] }),
        ),
        text("noted"),
    ]);
    let session_id = host.create_session("change files").await.unwrap();
    for message in ["make it", "note it"] {
        within(host.prompt(session_id, message, Cancellation::new()))
            .await
            .unwrap();
    }
    let turns = turns(lab, session_id);
    assert_eq!(turns.len(), 2);
    (host, session_id, turns)
}

// An undo calls no model, at the act and at a host's start, with a model that
// fails every call: its host is given a script with no turn. It records no
// proposal, curation or consolidation, keeps the original's working memory
// whole, archives the session naming the restore, puts the folder back and
// completes with its fork.
#[tokio::test]
async fn an_undo_calls_no_model_and_learns_nothing() {
    let lab = Lab::new();
    let host = lab.host(&[
        call(
            "memory.note",
            json!({ "kind": "PRIVATE_NOTE", "content": "notes.md is the person's" }),
        ),
        create("made.txt", "made\n"),
        text("made"),
    ]);
    let session_id = host.create_session("make a file").await.unwrap();
    within(host.prompt(session_id, "make it", Cancellation::new()))
        .await
        .unwrap();
    assert!(lab.workspace().join("made.txt").exists());
    let record = lab.record(session_id);
    let notes = || {
        oath_store::repository::working_memory::active_for_agent(
            &lab.db.reader().unwrap(),
            record.root_agent_id.unwrap(),
            record.current_task_id.unwrap(),
        )
        .unwrap()
        .len()
    };
    let noted = notes();
    assert_eq!(noted, 1, "the agent's note");
    drop(host);
    // A host whose model fails every call.
    let host = lab.host(&[]);
    let before = lab.all_events().len();
    let made = restore(&host, &lab, session_id, &undo(turns(&lab, session_id)[0]))
        .await
        .unwrap();
    assert!(!lab.workspace().join("made.txt").exists(), "put back");
    assert!(
        matches!(made.end, RestoreEnd::Completed { .. }),
        "{:?}",
        made.end
    );
    assert_eq!(made.status, RestoreJournalStatus::Completed);
    let after = lab.all_events();
    for event in &after[before..] {
        let kind = event.event_type.as_str();
        assert!(
            !kind.starts_with("inference.invocation.") && !kind.starts_with("memory."),
            "the undo called no model and learned nothing: {kind}"
        );
    }
    let archived = after[before..]
        .iter()
        .find_map(|event| match &event.payload {
            DomainEvent::SessionArchived(archived) => Some(archived.clone()),
            _ => None,
        })
        .expect("the session is archived");
    assert_eq!(archived.restore_id, Some(made.restore_id));
    assert_eq!(lab.record(session_id).status, SessionStatus::Archived);
    assert_eq!(notes(), noted, "the original's working memory is whole");
    // A host's start settling another undo a killed act left open, its
    // model failing too, calls none either.
    let RestoreEnd::Completed { continued_in: fork } = made.end else {
        unreachable!()
    };
    let more = lab.host(&[create("again.txt", "again\n"), text("again")]);
    within(more.prompt(fork, "make it again", Cancellation::new()))
        .await
        .unwrap();
    let plan = more
        .plan_restore(record.principal_id, fork, &undo(turns(&lab, fork)[0]))
        .unwrap();
    let left_open = open_journal_by_hand(&lab, &more, fork, &plan);
    drop(more);
    let before = lab.all_events().len();
    drop(host);
    let started = lab.start(&[]);
    assert_eq!(
        journal(&lab, left_open).status,
        RestoreJournalStatus::Completed,
        "settled at the start"
    );
    for event in &lab.all_events()[before..] {
        assert!(
            !event
                .event_type
                .as_str()
                .starts_with("inference.invocation."),
            "a host's start called no model"
        );
    }
    drop(started);
}

// An undo still unsettled sets no bound and owes nothing, its archive committed
// and its completion not; once a host's start completes it, through the act's
// own completion, the consolidation the original owes reads only what the undo
// kept. A proposal made in an undone turn is rejected by the host naming the
// restore, before curation or consolidation runs, and one made in a kept turn
// is consolidated; the work range ends at the undo's cut.
#[tokio::test]
async fn an_undone_turns_proposal_is_rejected_and_a_kept_ones_curated() {
    let lab = Lab::new();
    let host = lab.host(&[
        call(
            "memory.propose",
            json!({ "content": "the kept turn's fact", "type": "DECISION" }),
        ),
        text("kept"),
        call(
            "memory.propose",
            json!({ "content": "the undone turn's fact", "type": "DECISION" }),
        ),
        create("made.txt", "made\n"),
        text("undone"),
    ]);
    let session_id = host.create_session("learn things").await.unwrap();
    for message in ["keep", "undo"] {
        within(host.prompt(session_id, message, Cancellation::new()))
            .await
            .unwrap();
    }
    let turns = turns(&lab, session_id);
    let by = lab.record(session_id).principal_id;
    let plan = host.plan_restore(by, session_id, &undo(turns[1])).unwrap();
    // A journal open and its archive committed, as a host killed after the
    // archive leaves them.
    let restore_id = open_journal_by_hand(&lab, &host, session_id, &plan);
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(session_id),
                lab.clock.now(),
                DomainEvent::SessionArchived(oath_core::event::SessionArchived {
                    session_id,
                    archived_from: SessionStatus::Active,
                    archived_by: by,
                    restore_id: Some(restore_id),
                }),
            )
            .session(session_id)
            .build(),
            vec![StateMutation::ArchiveSession {
                session_id,
                archived_from: SessionStatus::Active,
            }],
        )
        .unwrap();
    // An undo still unsettled sets no bound, and owes nothing yet.
    let owing = || memory_repo::archived_owing_consolidation(&lab.db.reader().unwrap()).unwrap();
    assert!(
        !owing().contains(&session_id),
        "an open restore owes nothing"
    );
    assert_eq!(
        memory_repo::undo_bound(&lab.db.reader().unwrap(), session_id).unwrap(),
        None
    );
    drop(host);
    let host = lab.start(&[]);
    assert_eq!(
        journal(&lab, restore_id).status,
        RestoreJournalStatus::Completed,
        "completed with its fork"
    );
    assert!(
        owing().contains(&session_id),
        "a completed undo's original owes it"
    );
    let (cut, restore) = memory_repo::undo_bound(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .expect("the bound is the undo's cut");
    assert_eq!(restore, restore_id);
    let (_, last) = memory_repo::work_range(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .unwrap();
    let last_seq = lab
        .all_events()
        .into_iter()
        .find(|event| event.id == last)
        .unwrap()
        .global_seq;
    assert!(last_seq <= cut, "the range ends at the cut");
    host.memory().unwrap().consolidate(session_id).unwrap();
    let proposals =
        memory_repo::proposals_for_session(&lab.db.reader().unwrap(), session_id, None).unwrap();
    let of = |content: &str| {
        proposals
            .iter()
            .find(|p| p.proposed_content.contains(content))
            .unwrap_or_else(|| panic!("{content}: {proposals:?}"))
    };
    assert_eq!(
        of("the undone turn's fact").status,
        ProposalStatus::Rejected
    );
    assert_ne!(of("the kept turn's fact").status, ProposalStatus::Rejected);
    let rejected =
        memory_repo::curations(&lab.db.reader().unwrap(), of("the undone turn's fact").id)
            .unwrap()
            .iter()
            .any(|curation| curation.reason.contains(&restore_id.to_string()));
    assert!(rejected, "the rejection names the restore");
}

// A restore is refused while a turn of the session waits, while another
// session's turn runs in the folder, for an archived session, and while another
// restore of the folder is unsettled, each saying how to go on, and recording
// nothing.
#[tokio::test]
async fn a_restore_is_refused_while_its_folder_is_busy() {
    let lab = Lab::new();
    let (host, session_id, turns) = two_turns(&lab).await;
    let by = lab.record(session_id).principal_id;
    let ask = undo(turns[1]);
    let plan = host.plan_restore(by, session_id, &ask).unwrap();
    // Another session's turn running in the folder.
    let other = host.create_session("elsewhere").await.unwrap();
    let running = Turn {
        id: lab.writer.ids().next(),
        session_id: other,
        task_id: lab.record(other).current_task_id,
        root_agent_id: lab.root(other),
        agent_id: Some(lab.root(other)),
        status: TurnStatus::Running,
        trigger_event_id: lab.writer.ids().next(),
        intent: None,
        budget_id: None,
        started_at: lab.clock.now(),
        completed_at: None,
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(other),
                lab.clock.now(),
                DomainEvent::TurnStarted(oath_core::event::TurnStarted {
                    turn_id: running.id,
                    trigger_event_id: running.trigger_event_id,
                    intent: None,
                    budget_id: None,
                }),
            )
            .session(other)
            .turn(running.id)
            .build(),
            vec![StateMutation::InsertTurn(Box::new(running.clone()))],
        )
        .unwrap();
    let before = lab.all_events().len();
    let why = refusal(within(host.restore(by, session_id, &ask, &plan.digest)).await);
    assert!(why.contains("is running in the folder"), "{why}");
    assert_eq!(lab.all_events().len(), before, "nothing recorded");
    // Its turn ends; the restore is made and completes.
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(other),
                lab.clock.now(),
                DomainEvent::RecoveryStarted(oath_core::event::RecoveryStarted::default()),
            )
            .build(),
            vec![StateMutation::CompleteTurn {
                turn_id: running.id,
                status: TurnStatus::Completed,
            }],
        )
        .unwrap();
    let made = within(host.restore(by, session_id, &ask, &plan.digest))
        .await
        .unwrap();
    assert_eq!(made.status, RestoreJournalStatus::Completed);
    // The session archived, its restore is refused again, under the locks.
    let why = refusal(within(host.restore(by, session_id, &ask, &plan.digest)).await);
    assert!(why.contains("archived"), "{why}");
    // And an archived session's plan is refused.
    let why = refusal(host.plan_restore(by, session_id, &ask));
    assert!(why.contains("archived"), "{why}");
}

// At most one restore of a folder is unsettled: another session's undo in the
// same folder is refused while the first's journal waits, as a host killed
// after opening it leaves it, naming it.
#[tokio::test]
async fn a_second_restore_of_a_folder_is_refused_while_the_first_is_unsettled() {
    let lab = Lab::new();
    let host = lab.host(&[
        create("first.txt", "first\n"),
        text("first"),
        create("second.txt", "second\n"),
        text("second"),
    ]);
    let first = host.create_session("first").await.unwrap();
    within(host.prompt(first, "make it", Cancellation::new()))
        .await
        .unwrap();
    let second = host.create_session("second").await.unwrap();
    within(host.prompt(second, "make it", Cancellation::new()))
        .await
        .unwrap();
    let by = lab.record(second).principal_id;
    let ask = undo(turns(&lab, second)[0]);
    let plan = host.plan_restore(by, second, &ask).unwrap();
    let first_plan = host
        .plan_restore(by, first, &undo(turns(&lab, first)[0]))
        .unwrap();
    let waits = open_journal_by_hand(&lab, &host, first, &first_plan);
    let why = refusal(within(host.restore(by, second, &ask, &plan.digest)).await);
    assert!(why.contains("is not settled"), "{why}");
    assert!(why.contains(&waits.to_string()), "{why}");
}

// A restore is refused while a turn of the session waits, here on the person's
// answer to a read, and so is a redo, recording nothing; and a redo of a
// restore there is none of is refused.
#[tokio::test]
async fn a_restore_is_refused_while_its_sessions_turn_waits_and_a_redo_of_nothing_too() {
    let lab = Lab::new();
    let host = lab.host(&[
        create("made.txt", "made\n"),
        text("made"),
        crate::restore_points::read(),
        text("read"),
    ]);
    let session_id = host.create_session("make, then read").await.unwrap();
    within(host.prompt(session_id, "make it", Cancellation::new()))
        .await
        .unwrap();
    let by = lab.record(session_id).principal_id;
    let ask = undo(turns(&lab, session_id)[0]);
    let plan = host.plan_restore(by, session_id, &ask).unwrap();
    lab.require_approval_to_read();
    let waiting = within(host.prompt(session_id, "read it", Cancellation::new()))
        .await
        .unwrap();
    assert_eq!(waiting.status, TurnStatus::Waiting);
    let before = lab.all_events().len();
    let why = refusal(within(host.restore(by, session_id, &ask, &plan.digest)).await);
    assert!(why.contains("running or waiting"), "{why}");
    assert_eq!(lab.all_events().len(), before, "nothing recorded");
    let redo = RestoreAsk {
        target: RestoreTarget::Restore {
            restore_id: lab.writer.ids().next(),
        },
        names: PlanNames::default(),
        diff: false,
    };
    let why = refusal(within(host.restore(by, session_id, &redo, &plan.digest)).await);
    assert!(why.contains("running or waiting"), "{why}");
    assert_eq!(lab.all_events().len(), before, "nothing recorded");
    let why = refusal(host.plan_restore(by, session_id, &redo));
    assert!(why.contains("no restore"), "{why}");
}

// A folder changed since the plan restores nothing, archives nothing and
// records nothing, saying to look again.
#[tokio::test]
async fn a_stale_plan_ends_nothing() {
    let lab = Lab::new();
    let (host, session_id, turns) = two_turns(&lab).await;
    let by = lab.record(session_id).principal_id;
    let ask = undo(turns[1]);
    let plan = host.plan_restore(by, session_id, &ask).unwrap();
    lab.write("notes.md", "the person's own, since\n");
    let before = lab.all_events().len();
    let why = refusal(within(host.restore(by, session_id, &ask, &plan.digest)).await);
    assert!(why.contains("changed since the plan"), "{why}");
    assert_eq!(lab.all_events().len(), before, "nothing recorded");
    assert_eq!(lab.record(session_id).status, SessionStatus::Active);
}

// While a restore journal is unsettled, `OPEN` and `ROLLING_BACK` each, its
// folder and every recorded folder within it refuse every prompt of every
// session working in them, saying a restore awaits settling and pointing at
// `oath doctor`; once a host's start settles it, a prompt is taken.
#[tokio::test]
async fn an_open_journal_holds_its_folder() {
    let lab = Lab::new();
    let (host, session_id, turns) = two_turns(&lab).await;
    let other = host.create_session("beside").await.unwrap();
    let within_it = host
        .create_session_in(
            None,
            InitialTask::new("within"),
            Some(lab.workspace().join("src")),
        )
        .await
        .unwrap();
    // `OPEN`, its folder written and its completion waiting, as a fork that
    // could not be made leaves it.
    let by = lab.record(session_id).principal_id;
    let plan = host.plan_restore(by, session_id, &undo(turns[1])).unwrap();
    let waits = open_journal_by_hand(&lab, &host, session_id, &plan);
    restore_repo::change_journal_alone(
        &lab.writer,
        waits,
        &JournalChange::FolderOutcome(FolderOutcome::Written),
    )
    .unwrap();
    for session in [other, within_it] {
        let why = refusal(within(host.prompt(session, "go", Cancellation::new())).await);
        assert!(why.contains("awaits settling"), "{why}");
        assert!(why.contains("oath doctor"), "{why}");
    }
    // An undo whose folder is written is never rolled back: its outcome
    // `WRITTEN` is read as recorded, and the store refuses `ROLLING_BACK`
    // beside it.
    assert!(
        restore_repo::change_journal_alone(
            &lab.writer,
            waits,
            &JournalChange::RollingBack {
                reason: "the test's".to_owned(),
            },
        )
        .is_err()
    );
    drop(host);
    // `ROLLING_BACK`, as a rollback a host was killed in leaves it, its
    // folder not yet written.
    let lab = Lab::new();
    let (host, session_id, turns) = two_turns(&lab).await;
    let other = host.create_session("beside").await.unwrap();
    let by = lab.record(session_id).principal_id;
    let plan = host.plan_restore(by, session_id, &undo(turns[1])).unwrap();
    let journal = open_journal_by_hand(&lab, &host, session_id, &plan);
    restore_repo::change_journal_alone(
        &lab.writer,
        journal,
        &JournalChange::RollingBack {
            reason: "a rollback a host was killed in".to_owned(),
        },
    )
    .unwrap();
    let why = refusal(within(host.prompt(other, "go", Cancellation::new())).await);
    assert!(why.contains("awaits settling"), "{why}");
    drop(host);
    let host = lab.start(&[text("taken")]);
    assert_eq!(
        self::journal(&lab, journal).status,
        RestoreJournalStatus::RolledBack,
        "the start settled it"
    );
    within(host.prompt(other, "go", Cancellation::new()))
        .await
        .unwrap();
}

/// A journal opened for `plan` as the act opens one at its step 3, and
/// nothing more: what a host killed right after it leaves.
pub(crate) fn open_journal_by_hand(
    lab: &Lab,
    host: &InProcessSessionRuntime,
    session_id: SessionId,
    plan: &oath_core::restore::RestorePlan,
) -> RestoreId {
    use oath_store::artifact::PutRequest;
    let id: RestoreId = lab.writer.ids().next();
    let plan_artifact_id = host
        .artifacts()
        .put(
            &serde_json::to_vec(plan).unwrap(),
            PutRequest::new(oath_core::artifact::ArtifactKind::Blob, "application/json"),
        )
        .unwrap()
        .id;
    let journal = RestoreJournal {
        id,
        session_id,
        workspace_id: plan.workspace_id,
        requested_by: lab.record(session_id).principal_id,
        target: plan.target,
        plan_digest: plan.digest.clone(),
        plan_artifact_id,
        point_ids: plan.point_ids.clone(),
        own_point_id: None,
        folder_outcome: None,
        staging: Vec::new(),
        rollback_reason: None,
        rollback_point_id: None,
        checkpoint_id: plan.checkpoint_id,
        fork_session_id: Some(lab.writer.ids().next()),
        unarchive_session_id: None,
        status: RestoreJournalStatus::Open,
        started_at: lab.clock.now(),
        ended_at: None,
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(session_id),
                lab.clock.now(),
                DomainEvent::RestoreStarted(oath_core::event::RestoreStarted::new(
                    id,
                    plan.target,
                    plan.digest.clone(),
                    plan_artifact_id,
                    &plan.point_ids,
                    plan.checkpoint_id,
                    journal.fork_session_id,
                    (0, 0),
                    journal.requested_by,
                )),
            )
            .session(session_id)
            .build(),
            vec![StateMutation::InsertRestoreJournal {
                journal: Box::new(journal),
                paths: oath_execution::isolation::restore::engine::restore_paths(plan),
            }],
        )
        .unwrap();
    id
}

// A restore whose own point's scan meets the disk floor for a file the plan
// does not write completes its folder, its plan's digest verified from a look,
// which keeps each digest, and never from that scan, which records the file
// without one.
#[tokio::test]
async fn a_restore_near_the_disk_floor_is_verified_from_a_look() {
    let lab = Lab::new();
    let (host, session_id, turns) = two_turns(&lab).await;
    drop(host);
    // A file the person made after the turn, new content to any scan.
    lab.write("extra.txt", "the person's, made since\n");
    let mut near = settings();
    near.bounds.disk_floor = u64::MAX;
    let host = lab.build(lab.config_with(&[], near));
    let made = restore(&host, &lab, session_id, &undo(turns[1]))
        .await
        .unwrap();
    assert_eq!(
        made.status,
        RestoreJournalStatus::Completed,
        "{:?}",
        made.end
    );
    assert_eq!(
        std::fs::read_to_string(lab.workspace().join("notes.md")).unwrap(),
        "the person's notes\n"
    );
    let own = journal(&lab, made.restore_id).own_point_id.unwrap();
    let taken = lab
        .all_events()
        .into_iter()
        .find_map(|event| match event.payload {
            DomainEvent::RestorePointTaken(taken) if taken.restore_point_id == own => Some(taken),
            _ => None,
        })
        .unwrap();
    assert!(
        taken
            .not_kept
            .contains_key(&oath_core::restore::NotKept::DiskFloor),
        "the own point's scan met the floor: {taken:?}"
    );
}

// A restore whose own restore point cannot keep what it would write, here a
// point recorded with nothing since the restore store refuses its writes, is
// rolled back before its first write, saying why, the folder untouched and the
// session unarchived.
#[tokio::test]
async fn a_restore_its_own_point_cannot_put_back_is_never_written() {
    use std::os::unix::fs::PermissionsExt as _;
    let lab = Lab::new();
    let (host, session_id, turns) = two_turns(&lab).await;
    let by = lab.record(session_id).principal_id;
    let ask = undo(turns[1]);
    let plan = host.plan_restore(by, session_id, &ask).unwrap();
    let root = oath_store::paths::restore_root(&lab.state());
    let shards: Vec<std::path::PathBuf> = std::fs::read_dir(&root)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .collect();
    let mode = |path: &std::path::Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    for shard in &shards {
        mode(shard, 0o500);
    }
    mode(&root, 0o500);
    let made = within(host.restore(by, session_id, &ask, &plan.digest)).await;
    mode(&root, 0o700);
    for shard in &shards {
        mode(shard, 0o700);
    }
    let made = made.unwrap();
    assert_eq!(
        made.status,
        RestoreJournalStatus::RolledBack,
        "{:?}",
        made.end
    );
    match &made.end {
        RestoreEnd::RolledBack { reason, .. } => {
            assert!(reason.contains("holds nothing"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        std::fs::read_to_string(lab.workspace().join("notes.md")).unwrap(),
        "the agent's notes\n",
        "nothing written"
    );
    assert_eq!(lab.record(session_id).status, SessionStatus::Active);
    // Its own point, recorded with nothing, is closed with the rollback.
    for point in lab.points(session_id) {
        if point.restore_id == Some(made.restore_id) {
            assert_eq!(point.status, RestorePointStatus::Closed, "{point:?}");
        }
    }
    assert!(
        lab.points(session_id)
            .iter()
            .any(|point| point.restore_id == Some(made.restore_id)),
        "its own point was recorded"
    );
}

// The restore holds its folder's locks from its first step to its last and its
// own restore point's scan, its close and its plan's verification ask for none
// (a `flock` asked for twice in one process waits for ever, which `within`
// would fail); and its own point, taken in one commit with the journal naming
// it, is named by its journal, as is every restore point of a restore.
#[tokio::test]
async fn the_verification_holds_the_restores_locks_and_takes_none() {
    let lab = Lab::new();
    let (host, session_id, turns) = two_turns(&lab).await;
    let made = restore(&host, &lab, session_id, &undo(turns[1]))
        .await
        .unwrap();
    let journal = journal(&lab, made.restore_id);
    let own = journal
        .own_point_id
        .expect("the journal names its own point");
    let points = lab.points(session_id);
    for point in points.iter().filter(|point| point.restore_id.is_some()) {
        assert_eq!(point.restore_id, Some(made.restore_id));
        assert!(
            Some(point.id) == journal.own_point_id || Some(point.id) == journal.rollback_point_id,
            "a restore's point its journal does not name: {point:?}"
        );
    }
    let own = points.iter().find(|point| point.id == own).unwrap();
    assert_eq!(own.reason, RestorePointReason::Restore);
    assert_eq!(own.status, RestorePointStatus::Closed, "closed at its end");
    // Its writes are booked to it at its close.
    let writer = lab.writer_of(own, "notes.md");
    assert_eq!(writer, Some(oath_core::restore::ChangeWriter::Restore));
}

// A protected path the person included is not written while another session's
// process runs with the folder writable, since that process's protected-path
// watch would quarantine it, and the plan says why; with no such process it is
// written.
#[tokio::test]
async fn a_protected_path_is_never_restored_under_another_sessions_writable_process() {
    let lab = Lab::new();
    let host = lab.host(&[create(".vscode/settings.json", "{}\n"), text("set up")]);
    let session_id = host.create_session("set the editor up").await.unwrap();
    let first = within(host.prompt(session_id, "set it up", Cancellation::new()))
        .await
        .unwrap();
    if first.status == TurnStatus::Waiting {
        lab.allow(session_id);
        within(host.resume(session_id, Cancellation::new()))
            .await
            .unwrap();
    }
    assert!(lab.workspace().join(".vscode/settings.json").exists());
    let turn = turns(&lab, session_id)[0];
    let by = lab.record(session_id).principal_id;
    let ask = RestoreAsk {
        target: RestoreTarget::Turn { turn_id: turn },
        names: PlanNames {
            include: [".vscode/settings.json".to_owned()].into(),
            ..PlanNames::default()
        },
        diff: false,
    };
    let entry = |plan: &oath_core::restore::RestorePlan| {
        plan.entries
            .iter()
            .find(|entry| entry.path == ".vscode/settings.json")
            .cloned()
            .unwrap()
    };
    let plan = host.plan_restore(by, session_id, &ask).unwrap();
    assert_eq!(entry(&plan).disposition, RestoreDisposition::Restore);
    let other = host.create_session("beside").await.unwrap();
    let process = lab.left_running(other, MountAccess::ReadWrite);
    let plan = host.plan_restore(by, session_id, &ask).unwrap();
    let held = entry(&plan);
    assert_eq!(held.disposition, RestoreDisposition::Protected);
    assert!(
        held.note
            .as_deref()
            .unwrap_or("")
            .contains("protected-path watch"),
        "{held:?}"
    );
    let made = within(host.restore(by, session_id, &ask, &plan.digest))
        .await
        .unwrap();
    assert_eq!(
        made.status,
        RestoreJournalStatus::Completed,
        "{:?}",
        made.end
    );
    assert!(
        lab.workspace().join(".vscode/settings.json").exists(),
        "not written"
    );
    lab.end(other, process);
}

// A journal whose folder was moved away is left unsettled and logged, the host
// starting; `oath doctor`'s `restore_open` names it.
#[tokio::test]
async fn a_journal_whose_folder_is_gone_is_left_and_the_host_starts() {
    let lab = Lab::new();
    let (host, session_id, turns) = two_turns(&lab).await;
    let by = lab.record(session_id).principal_id;
    let plan = host.plan_restore(by, session_id, &undo(turns[1])).unwrap();
    let journal = open_journal_by_hand(&lab, &host, session_id, &plan);
    drop(host);
    let moved = lab.dir.path().join("moved");
    std::fs::rename(lab.workspace(), &moved).unwrap();
    // The host's own folder is elsewhere, the session's gone.
    let elsewhere = lab.dir.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let host = lab.start_in(&elsewhere, &[]);
    assert_eq!(
        self::journal(&lab, journal).status,
        RestoreJournalStatus::Open,
        "left for a start that reaches its folder"
    );
    assert_eq!(
        self::journal(&lab, journal).folder_outcome,
        None,
        "neither half ends a journal whose folder it cannot reach"
    );
    let mut findings = oath_store::doctor::Findings::default();
    oath_runtime::doctor::restore_open(
        &lab.db,
        lab.artifacts.as_ref(),
        &lab.state(),
        &oath_runtime::required_checks::VerifySettings::none(),
        &mut findings,
    )
    .unwrap();
    let found = findings.into_vec();
    assert!(
        found.iter().any(|finding| {
            finding.kind == oath_store::doctor::FindingKind::RestoreOpen
                && finding.subject.contains(&journal.to_string())
                && finding.detail.contains("could not be read")
        }),
        "{found:?}"
    );
    drop(host);
    // Put back where it was, the next start settles it.
    std::fs::rename(&moved, lab.workspace()).unwrap();
    let host = lab.start(&[]);
    assert_eq!(
        self::journal(&lab, journal).folder_outcome,
        Some(FolderOutcome::Written),
        "its folder half settled once its folder is reached"
    );
    drop(host);
    assert!(
        session_repo::get(&lab.db.reader().unwrap(), session_id)
            .unwrap()
            .is_some()
    );
}

// A host's start settles the folder half of a restore a dead host left open
// with nothing written, then, in its `finish`, archives the session alone and
// completes the restore with its fork, the conversation continuing there;
// nothing is left for `oath doctor`.
#[tokio::test]
async fn a_start_settles_a_restore_left_open_and_completes_it_with_its_fork() {
    let lab = Lab::new();
    let (host, session_id, turns) = two_turns(&lab).await;
    let by = lab.record(session_id).principal_id;
    let plan = host.plan_restore(by, session_id, &undo(turns[1])).unwrap();
    let journal = open_journal_by_hand(&lab, &host, session_id, &plan);
    drop(host);
    let host = lab.start(&[]);
    let settled = self::journal(&lab, journal);
    assert_eq!(settled.folder_outcome, Some(FolderOutcome::Written));
    assert_eq!(settled.status, RestoreJournalStatus::Completed);
    assert_eq!(lab.record(session_id).status, SessionStatus::Archived);
    let fork = lab.record(settled.fork_session_id.unwrap());
    assert_eq!(fork.status, SessionStatus::Active);
    assert_eq!(fork.parent_session_id, Some(session_id));
    assert_eq!(
        std::fs::read_to_string(lab.workspace().join("notes.md")).unwrap(),
        "the person's notes\n"
    );
    let mut findings = oath_store::doctor::Findings::default();
    oath_runtime::doctor::restore_open(
        &lab.db,
        lab.artifacts.as_ref(),
        &lab.state(),
        &oath_runtime::required_checks::VerifySettings::none(),
        &mut findings,
    )
    .unwrap();
    let found = findings.into_vec();
    assert!(
        !found
            .iter()
            .any(|finding| finding.kind == oath_store::doctor::FindingKind::RestoreOpen),
        "{found:?}"
    );
    drop(host);
}

// M21: a host's start scans a restore's folder by what the person's policy
// files classify, as the host's own scans do. A restore left before its own
// point, as a host killed right after its journal leaves it, is settled at the
// next start: its own point records `vault/token`, which the person's policy
// makes secret, as a secret, and the restore store holds nothing of its
// content.
#[tokio::test]
async fn a_start_scans_a_restores_folder_by_the_persons_secret_paths() {
    let lab = Lab::new();
    let policies = lab.dir.path().join("policies");
    std::fs::create_dir_all(&policies).unwrap();
    std::fs::write(
        policies.join("secrets.toml"),
        "schema_version = 1\nsecret_paths = [\"vault/**\"]\n",
    )
    .unwrap();
    std::fs::create_dir_all(lab.workspace().join("vault")).unwrap();
    let token = b"the person's token\n";
    std::fs::write(lab.workspace().join("vault/token"), token).unwrap();
    let directories = oath_runtime::policy_files::PolicyDirectories {
        system: None,
        user: Some(policies),
        project: false,
    };
    let config = |turns: &[serde_json::Value]| {
        lab.config_with(turns, settings())
            .with_policy_directories(directories.clone())
    };
    let host = lab.build(config(&[
        create("made.txt", "made\n"),
        text("made"),
        call(
            "patch",
            json!({ "path": "notes.md", "operations": [
                { "op": "REPLACE_RANGE", "first_line": 1, "last_line": 1,
                  "content": "the agent's notes" }] }),
        ),
        text("noted"),
    ]));
    let session_id = host.create_session("change files").await.unwrap();
    for message in ["make it", "note it"] {
        within(host.prompt(session_id, message, Cancellation::new()))
            .await
            .unwrap();
    }
    let turns = turns(&lab, session_id);
    let by = lab.record(session_id).principal_id;
    let plan = host.plan_restore(by, session_id, &undo(turns[1])).unwrap();
    let restore_id = open_journal_by_hand(&lab, &host, session_id, &plan);
    drop(host);
    let mut recovery = oath_runtime::recovery::HostRecovery::begin(
        oath_runtime::recovery::HostKind::Daemon,
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
    )
    .unwrap()
    .with_undo(Some(settings()))
    .with_policy_directories(directories.clone());
    recovery.before_runtime(&lab.state(), &lab.cas).unwrap();
    let host = lab.build(config(&[]));
    recovery.finish(&host).unwrap();
    let settled = journal(&lab, restore_id);
    assert_eq!(settled.status, RestoreJournalStatus::Completed);
    let store = oath_store::restore::RestoreStore::open_existing(
        oath_store::paths::restore_root(&lab.state()),
        Arc::clone(&lab.db),
        lab.clock.clone(),
    );
    assert!(
        !store
            .contains(&oath_execution::isolation::manifest::hash_bytes(token))
            .unwrap(),
        "a secret's content is never stored"
    );
    let reader = lab.db.reader().unwrap();
    let own = restore_repo::point(&reader, settled.own_point_id.unwrap())
        .unwrap()
        .unwrap();
    let scan = restore_repo::scan(&reader, own.opened_scan_id)
        .unwrap()
        .unwrap();
    let state = store.state_at(scan.workspace_id, scan.seq).unwrap();
    assert_eq!(
        state.state.get("vault/token").map(|entry| entry.kind),
        Some(oath_core::restore::EntryKind::Secret),
        "recorded as a secret"
    );
    drop(host);
}

// Step 6, M21: a person's plan and restore read the folder by its policy files
// though no turn of this host has opened it. While a policy file of the folder
// cannot be read the plan is refused, saying so, and nothing is recorded; once
// it can, the restore's own point records the file the person's policy makes
// secret as a secret, and its content is never stored.
#[tokio::test]
async fn a_restore_of_a_folder_this_host_has_not_opened_reads_its_policy_files() {
    let lab = Lab::new();
    let (host, session_id, turns) = two_turns(&lab).await;
    drop(host);
    let token = a_secret_by_policy(&lab);
    let broken = lab.workspace().join(".oath/policies/broken.toml");
    std::fs::write(&broken, "schema_version = 1\nsecret_paths = \"vault\"\n").unwrap();
    // The host itself started elsewhere, so nothing opens the folder.
    let elsewhere = lab.dir.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let host = lab.start_reading(&elsewhere, &project_policy());
    let by = lab.record(session_id).principal_id;
    let refused = host
        .plan_restore(by, session_id, &undo(turns[1]))
        .unwrap_err()
        .to_string();
    assert!(refused.contains("policy files"), "{refused}");
    // Every caller that must have an answer meanwhile takes the folder to
    // classify everything.
    let folder =
        oath_store::repository::workspace::of_session(&lab.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .id;
    let classified = host.roots().directories().classified(folder);
    assert!(classified.classifies("notes.md"), "every path protected");
    assert!(
        classified.secrets().rules().is_secret("notes.md"),
        "every path secret"
    );
    assert!(
        restore_repo::unsettled_journals(&lab.db.reader().unwrap())
            .unwrap()
            .is_empty()
    );
    std::fs::remove_file(&broken).unwrap();
    let made = restore(&host, &lab, session_id, &undo(turns[1]))
        .await
        .unwrap();
    assert_eq!(
        made.status,
        RestoreJournalStatus::Completed,
        "{:?}",
        made.end
    );
    let own = restore_repo::point(
        &lab.db.reader().unwrap(),
        journal(&lab, made.restore_id).own_point_id.unwrap(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        lab.scanned(own.closed_scan_id.unwrap(), "vault/token")
            .map(|entry| entry.kind),
        Some(oath_core::restore::EntryKind::Secret)
    );
    assert!(!lab.stores(token), "a secret's content is never stored");
    drop(host);
}

/// A redo of `undo`'s restore, its journal opened by hand as the act opens
/// one and nothing more: the original's, bringing it back, naming the undo
/// it reverses and no fork of its own.
pub(crate) fn a_redo_by_hand(
    lab: &Lab,
    host: &InProcessSessionRuntime,
    undo: &RestoreJournal,
) -> RestoreId {
    use oath_store::artifact::PutRequest;
    let id: RestoreId = lab.writer.ids().next();
    // Its plan, the undo's turned to put the undo's own span back.
    let mut plan: oath_core::restore::RestorePlan =
        serde_json::from_slice(&host.artifacts().get(undo.plan_artifact_id).unwrap()).unwrap();
    plan.target = RestoreTarget::Restore {
        restore_id: undo.id,
    };
    plan.checkpoint_id = None;
    plan.forks_from = None;
    plan.digest = oath_execution::isolation::restore::plan::plan_digest(&plan);
    let plan_artifact_id = host
        .artifacts()
        .put(
            &serde_json::to_vec(&plan).unwrap(),
            PutRequest::new(oath_core::artifact::ArtifactKind::Blob, "application/json"),
        )
        .unwrap()
        .id;
    let redo = RestoreJournal {
        id,
        session_id: undo.session_id,
        workspace_id: undo.workspace_id,
        requested_by: undo.requested_by,
        target: RestoreTarget::Restore {
            restore_id: undo.id,
        },
        plan_digest: plan.digest.clone(),
        plan_artifact_id,
        point_ids: vec![undo.own_point_id.unwrap()],
        own_point_id: None,
        folder_outcome: None,
        staging: Vec::new(),
        rollback_reason: None,
        rollback_point_id: None,
        checkpoint_id: None,
        fork_session_id: None,
        unarchive_session_id: Some(undo.session_id),
        status: RestoreJournalStatus::Open,
        started_at: lab.clock.now(),
        ended_at: None,
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                lab.clock.now(),
                DomainEvent::RecoveryStarted(oath_core::event::RecoveryStarted::default()),
            )
            .build(),
            vec![StateMutation::InsertRestoreJournal {
                journal: Box::new(redo),
                paths: Vec::new(),
            }],
        )
        .unwrap();
    id
}

/// An undo of `turn`, made and completed, with the fork the conversation
/// continues in.
async fn an_undo_completed(
    lab: &Lab,
    host: &InProcessSessionRuntime,
    session_id: SessionId,
    turn: TurnId,
) -> (RestoreJournal, SessionId) {
    let made = restore(host, lab, session_id, &undo(turn)).await.unwrap();
    let RestoreEnd::Completed { continued_in } = made.end else {
        panic!("{:?}", made.end)
    };
    (journal(lab, made.restore_id), continued_in)
}

// "Which fork": a redo's end (`an_open_restore_and_a_redone_fork_owe_no_consolidation`'s redone half), in a host's `finish` once its folder
// half recorded its outcome: written, the fork its undo made archived alone, naming the redo, and the original it brings back unarchived, its
// journal `COMPLETED` and no fork made; put back, the journal `ROLLED_BACK` and the fork unarchived where the redo archived it, the original
// staying archived. Never two sessions active on the folder.
#[tokio::test]
async fn a_redos_end_brings_the_original_back_and_its_rollback_the_fork() {
    // Written; put back with the fork archived by the redo; and put back
    // with the fork archived by its person, which the rollback leaves.
    for (written, by_the_redo) in [(true, true), (false, true), (false, false)] {
        let lab = Lab::new();
        let (host, session_id, turns) = two_turns(&lab).await;
        let (undone, fork) = an_undo_completed(&lab, &host, session_id, turns[1]).await;
        assert_eq!(lab.record(session_id).status, SessionStatus::Archived);
        let redo = a_redo_by_hand(&lab, &host, &undone);
        if written {
            restore_repo::change_journal_alone(
                &lab.writer,
                redo,
                &JournalChange::FolderOutcome(FolderOutcome::Written),
            )
            .unwrap();
        } else {
            // The fork archived, by the redo or by its person, then the
            // redo rolled back.
            lab.writer
                .commit(
                    NewEvent::builder(
                        StreamRef::session(fork),
                        lab.clock.now(),
                        DomainEvent::SessionArchived(oath_core::event::SessionArchived {
                            session_id: fork,
                            archived_from: SessionStatus::Active,
                            archived_by: undone.requested_by,
                            restore_id: by_the_redo.then_some(redo),
                        }),
                    )
                    .session(fork)
                    .build(),
                    vec![StateMutation::ArchiveSession {
                        session_id: fork,
                        archived_from: SessionStatus::Active,
                    }],
                )
                .unwrap();
            for change in [
                JournalChange::RollingBack {
                    reason: "a path changed since".to_owned(),
                },
                JournalChange::FolderOutcome(FolderOutcome::PutBack),
            ] {
                restore_repo::change_journal_alone(&lab.writer, redo, &change).unwrap();
            }
        }
        drop(host);
        let host = lab.start(&[]);
        let ended = journal(&lab, redo);
        let statuses = (lab.record(session_id).status, lab.record(fork).status);
        if written {
            assert_eq!(ended.status, RestoreJournalStatus::Completed);
            assert_eq!(
                statuses,
                (SessionStatus::Active, SessionStatus::Archived),
                "the original back, the fork archived"
            );
            assert_eq!(
                restore_repo::archived_by(&lab.db.reader().unwrap(), fork).unwrap(),
                Some(redo),
                "the fork's archive names the redo"
            );
            let restored = lab
                .all_events()
                .into_iter()
                .find_map(|event| match event.payload {
                    DomainEvent::WorkspaceRestored(restored) if restored.restore_id == redo => {
                        Some(restored)
                    }
                    _ => None,
                })
                .expect("its completion is recorded");
            assert_eq!(restored.continued_in, session_id);
            // A fork a redo archived owes nothing: every turn it had is the
            // original's again.
            assert!(
                !memory_repo::archived_owing_consolidation(&lab.db.reader().unwrap())
                    .unwrap()
                    .contains(&fork),
                "a redone fork owes no consolidation"
            );
            // An undo redone bounds nothing of the original's.
            assert_eq!(
                memory_repo::undo_bound(&lab.db.reader().unwrap(), session_id).unwrap(),
                None,
                "a redone undo sets no bound"
            );
        } else if by_the_redo {
            assert_eq!(ended.status, RestoreJournalStatus::RolledBack);
            assert_eq!(
                statuses,
                (SessionStatus::Archived, SessionStatus::Active),
                "the fork unarchived, the original still archived"
            );
        } else {
            assert_eq!(ended.status, RestoreJournalStatus::RolledBack);
            assert_eq!(
                statuses,
                (SessionStatus::Archived, SessionStatus::Archived),
                "a fork its person archived is left archived"
            );
        }
        drop(host);
    }
}

// While a restore of a folder is being made, no prompt of a session working in
// it starts, saying the folder is being restored, and a second restore of it is
// refused, saying one is being made. The restore is held at its first step, the
// folder's locks, by a scan's locks the test holds, so it is being made for as
// long as the test acts.
#[tokio::test(flavor = "multi_thread")]
async fn no_prompt_starts_while_its_sessions_restore_writes() {
    let lab = Lab::new();
    let (host, session_id, turns) = two_turns(&lab).await;
    let other = host.create_session("beside").await.unwrap();
    let by = lab.record(session_id).principal_id;
    let ask = undo(turns[1]);
    let plan = host.plan_restore(by, session_id, &ask).unwrap();
    let folder =
        oath_store::repository::workspace::of_session(&lab.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .id;
    let service = oath_execution::isolation::WorkspaceService::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
        &lab.state(),
    )
    .unwrap();
    let held = service.lock_folder(folder).unwrap();
    let made = std::thread::scope(|scope| {
        let restoring = scope.spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(host.restore(by, session_id, &ask, &plan.digest))
        });
        // The restore enters its folders, then waits on the locks the test
        // holds.
        std::thread::sleep(std::time::Duration::from_millis(500));
        let prompt = tokio::runtime::Handle::current();
        let why = std::thread::scope(|inner| {
            inner
                .spawn(|| {
                    prompt.block_on(async {
                        refusal(host.prompt(other, "go", Cancellation::new()).await)
                    })
                })
                .join()
                .unwrap()
        });
        assert!(why.contains("being restored"), "{why}");
        let second = std::thread::scope(|inner| {
            inner
                .spawn(|| {
                    prompt.block_on(async {
                        refusal(host.restore(by, session_id, &ask, &plan.digest).await)
                    })
                })
                .join()
                .unwrap()
        });
        assert!(second.contains("being made"), "{second}");
        drop(held);
        restoring.join().unwrap()
    })
    .unwrap();
    assert_eq!(made.status, RestoreJournalStatus::Completed);
}
