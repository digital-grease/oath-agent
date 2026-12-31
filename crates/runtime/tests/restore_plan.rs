//! A restore's plan, through real sessions driven by the scripted model: the
//! target's spans through the session's line, the checkpoint the conversation
//! forks from and the turn it returns to before, the target widened where that
//! checkpoint could not be written, an inherited turn of a session still
//! working refused, another session's span never reversed, an expired target
//! refused, and what cannot be undone, what the archive ends and who else works
//! in the folder named. Each plan records nothing and writes nothing.

use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use oath_core::capability::Capability;
use oath_core::event::{
    ContentRef, DomainEvent, KernelStarted, NewEvent, OperationAuthorized, OperationStarted,
    StreamRef, ToolCallRequested,
};
use oath_core::ids::{OperationId, SessionId, TurnId};
use oath_core::kernel::{KernelStatus, PythonKernel};
use oath_core::operation::RecoveryStrategy;
use oath_core::restore::{
    ArchiveEnding, PlanNames, RestoreDisposition, RestorePlan, RestorePointReason, RestoreTarget,
};
use oath_core::sandbox::MountAccess;
use oath_core::time::Clock as _;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, RestoreAsk, RuntimeError, SessionRuntime,
};
use oath_store::StateMutation;
use oath_store::artifact::ArtifactStore;
use serde_json::json;

use crate::restore_points::{
    Hand, Lab, RefusesCheckpointsAfter, call, create, held, read, settings, text, within,
};

fn ask(target: RestoreTarget) -> RestoreAsk {
    RestoreAsk {
        target,
        names: PlanNames::default(),
        diff: false,
    }
}

fn undo(turn_id: TurnId) -> RestoreAsk {
    ask(RestoreTarget::Turn { turn_id })
}

/// The turns of `session_id`'s own spans, in the order they began.
fn turns(lab: &Lab, session_id: SessionId) -> Vec<TurnId> {
    lab.points(session_id)
        .into_iter()
        .filter(|point| point.reason == RestorePointReason::TurnStarted)
        .filter_map(|point| point.turn_id)
        .collect()
}

fn plan(
    host: &InProcessSessionRuntime,
    lab: &Lab,
    session_id: SessionId,
    ask: &RestoreAsk,
) -> RestorePlan {
    host.plan_restore(lab.record(session_id).principal_id, session_id, ask)
        .unwrap()
}

fn refused(
    host: &InProcessSessionRuntime,
    lab: &Lab,
    session_id: SessionId,
    ask: &RestoreAsk,
) -> String {
    match host.plan_restore(lab.record(session_id).principal_id, session_id, ask) {
        Err(RuntimeError::Refused(why)) => why,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn disposition(plan: &RestorePlan, path: &str) -> Option<RestoreDisposition> {
    plan.entries
        .iter()
        .find(|entry| entry.path == path)
        .map(|entry| entry.disposition)
}

/// What a plan must leave as it was: every event, and every restore point.
fn recorded(lab: &Lab, session_id: SessionId) -> (usize, usize) {
    (lab.all_events().len(), lab.points(session_id).len())
}

fn replace(path: &str, content: &str) -> serde_json::Value {
    call(
        "patch",
        json!({ "path": path, "operations": [
            { "op": "REPLACE_RANGE", "first_line": 1, "last_line": 1, "content": content }] }),
    )
}

// Undoing a turn undoes it and every later turn of the session's history,
// newest first, the conversation forking from the checkpoint the turn's first
// span names, in the session itself, and returning to before that turn;
// restoring to before it names the same set and the same plan; and planning
// records nothing.
#[tokio::test]
async fn a_turns_undo_reaches_every_later_turn_and_forks_from_its_checkpoint() {
    let lab = Lab::new();
    let host = lab.host(&[
        create("one.txt", "one\n"),
        text("one"),
        create("two.txt", "two\n"),
        text("two"),
        create("three.txt", "three\n"),
        text("three"),
    ]);
    let session_id = host.create_session("make files").await.unwrap();
    for message in ["one", "two", "three"] {
        within(host.prompt(session_id, message, Cancellation::new()))
            .await
            .unwrap();
    }
    let turns = turns(&lab, session_id);
    assert_eq!(turns.len(), 3);
    let before = recorded(&lab, session_id);
    let latest = plan(&host, &lab, session_id, &undo(turns[2]));
    assert_eq!(
        disposition(&latest, "three.txt"),
        Some(RestoreDisposition::Restore)
    );
    assert_eq!(
        disposition(&latest, "two.txt"),
        None,
        "an earlier turn is kept"
    );
    assert_eq!(latest.returns_before, Some(turns[2]));
    let second = plan(&host, &lab, session_id, &undo(turns[1]));
    for path in ["two.txt", "three.txt"] {
        let entry = second.entries.iter().find(|e| e.path == path).unwrap();
        assert_eq!(entry.disposition, RestoreDisposition::Restore, "{path}");
        assert!(entry.becomes.is_none(), "{path} is removed");
    }
    assert_eq!(disposition(&second, "one.txt"), None);
    let point = lab
        .points(session_id)
        .into_iter()
        .find(|p| p.turn_id == Some(turns[1]) && p.reason == RestorePointReason::TurnStarted)
        .unwrap();
    assert_eq!(second.checkpoint_id, point.checkpoint_id);
    assert!(second.checkpoint_id.is_some());
    assert_eq!(second.forks_from, Some(session_id));
    assert_eq!(second.returns_before, Some(turns[1]));
    assert_eq!(
        second.point_ids.len(),
        2,
        "newest first: {:?}",
        second.point_ids
    );
    let before_it = plan(
        &host,
        &lab,
        session_id,
        &ask(RestoreTarget::Before { turn_id: turns[1] }),
    );
    assert_eq!(before_it.entries, second.entries);
    assert_ne!(
        before_it.digest, second.digest,
        "the target is the person's naming of it, digested"
    );
    for told in [
        "type it again",
        "erases nothing that was said",
        "asks again for approvals",
        "secret path is never put back",
        "copied into the host's data directory",
    ] {
        assert!(
            second.notes.iter().any(|note| note.contains(told)),
            "the person is told plainly: {told}: {:?}",
            second.notes
        );
    }
    assert_eq!(recorded(&lab, session_id), before, "a plan records nothing");
}

// A turn whose checkpoint could not be written names the latest earlier one,
// and undoing it then takes the conversation back to that point: the target
// widens to every turn after it, the folder with it, and the plan says so,
// naming the turn they go back to before.
#[tokio::test]
async fn a_failed_checkpoint_widens_the_undo_and_says_so() {
    let lab = Lab::new();
    // The checkpoint before the first message is kept; every later one,
    // the second turn's among them, is refused.
    let refusing: Arc<dyn ArtifactStore> = Arc::new(RefusesCheckpointsAfter {
        inner: Arc::clone(&lab.artifacts),
        allowed: AtomicUsize::new(1),
    });
    let host = InProcessSessionRuntime::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        refusing,
        lab.clock.clone(),
        lab.config_with(
            &[
                create("one.txt", "one\n"),
                text("one"),
                create("two.txt", "two\n"),
                text("two"),
            ],
            settings(),
        ),
    )
    .unwrap();
    let session_id = host.create_session("make files").await.unwrap();
    for message in ["one", "two"] {
        within(host.prompt(session_id, message, Cancellation::new()))
            .await
            .unwrap();
    }
    let turns = turns(&lab, session_id);
    let points = lab.points(session_id);
    assert_eq!(
        points[0].checkpoint_id, points[1].checkpoint_id,
        "the second names the first's"
    );
    let widened = plan(&host, &lab, session_id, &undo(turns[1]));
    assert_eq!(
        widened.returns_before,
        Some(turns[0]),
        "back to before the first turn"
    );
    for path in ["one.txt", "two.txt"] {
        assert_eq!(
            disposition(&widened, path),
            Some(RestoreDisposition::Restore),
            "{path}"
        );
    }
    assert!(
        widened.notes.iter().any(|note| note.contains(&format!(
            "checkpoint before turn {} could not be written",
            turns[1]
        )) && note.contains(&turns[0].to_string())),
        "{:?}",
        widened.notes
    );
}

// "an ancestor still working is refused": a turn a fork inherited from a
// session the person still uses would reverse that session's span, which may
// hold its later work, so it is refused naming it until it is archived; then it
// is planned through the ancestor's change lists, the conversation forking from
// its checkpoint.
#[tokio::test]
async fn an_inherited_turn_of_a_session_still_working_is_never_undone() {
    let lab = Lab::new();
    let host = lab.host(&[
        create("inherited.txt", "made by the parent\n"),
        text("made"),
        create("later.txt", "the parent's after the fork\n"),
        text("made later"),
    ]);
    let parent = host.create_session("make").await.unwrap();
    within(host.prompt(parent, "make", Cancellation::new()))
        .await
        .unwrap();
    let inherited = turns(&lab, parent)[0];
    let person = lab.record(parent).principal_id;
    let fork = host.fork(person, parent).unwrap().session_id;
    // The parent works on after the fork: its later span is past the cut,
    // in no line of the fork's.
    within(host.prompt(parent, "make later", Cancellation::new()))
        .await
        .unwrap();
    let why = refused(&host, &lab, fork, &undo(inherited));
    assert!(
        why.contains(&parent.to_string()) && why.contains("archive it first"),
        "{why}"
    );
    host.archive(person, parent, Cancellation::new())
        .await
        .unwrap();
    let planned = plan(&host, &lab, fork, &undo(inherited));
    assert_eq!(
        disposition(&planned, "inherited.txt"),
        Some(RestoreDisposition::Restore)
    );
    assert_eq!(
        disposition(&planned, "later.txt"),
        None,
        "past the fork's cut, the parent's later span is not the fork's to undo"
    );
    assert_eq!(planned.point_ids, vec![lab.points(parent)[0].id]);
    assert_eq!(
        planned.forks_from,
        Some(parent),
        "the checkpoint is the parent's"
    );
    assert_eq!(planned.session_id, fork, "the fork is the session archived");
    assert_eq!(
        planned.checkpoint_id,
        lab.points(parent)[0].checkpoint_id,
        "the inherited turn's own"
    );
    // The parent, archived, refuses a plan of its own.
    let why = refused(&host, &lab, parent, &undo(inherited));
    assert!(why.contains("archived"), "{why}");
}

// "never reversed": another session's span in the same folder is in no line of
// this one, so what it changed is never in this session's plan, and where it
// touched a path this session changed, the path shows as changed since.
#[tokio::test]
async fn another_sessions_span_is_never_reversed() {
    let lab = Lab::new();
    let host = lab.host(&[
        create("mine.txt", "mine\n"),
        text("made mine"),
        replace("mine.txt", "theirs over mine"),
        text("edited"),
        create("theirs.txt", "theirs\n"),
        text("made theirs"),
    ]);
    let mine = host.create_session("mine").await.unwrap();
    within(host.prompt(mine, "make mine", Cancellation::new()))
        .await
        .unwrap();
    let theirs = host.create_session("theirs").await.unwrap();
    for message in ["edit", "make"] {
        within(host.prompt(theirs, message, Cancellation::new()))
            .await
            .unwrap();
    }
    let planned = plan(&host, &lab, mine, &undo(turns(&lab, mine)[0]));
    assert_eq!(
        disposition(&planned, "mine.txt"),
        Some(RestoreDisposition::ChangedSince)
    );
    assert_eq!(
        disposition(&planned, "theirs.txt"),
        None,
        "never this session's to undo"
    );
}

// A target any of whose spans has expired is refused, saying how far back the
// session's undo reaches.
#[tokio::test]
async fn an_expired_target_is_refused_saying_how_far_undo_reaches() {
    let lab = Lab::new();
    let host = lab.host(&[
        create("one.txt", "one\n"),
        text("one"),
        create("two.txt", "two\n"),
        text("two"),
    ]);
    let session_id = host.create_session("make files").await.unwrap();
    for message in ["one", "two"] {
        within(host.prompt(session_id, message, Cancellation::new()))
            .await
            .unwrap();
    }
    let turns = turns(&lab, session_id);
    let first = lab.points(session_id).remove(0);
    let connection = rusqlite::Connection::open(lab.dir.path().join("state.db")).unwrap();
    connection
        .execute(
            "UPDATE restore_points SET status = 'EXPIRED', changes_digest = NULL WHERE id = ?1",
            [first.id.to_string()],
        )
        .unwrap();
    drop(connection);
    let why = refused(&host, &lab, session_id, &undo(turns[0]));
    assert!(
        why.contains("no longer reaches") && why.contains(&format!("back to turn {}", turns[1])),
        "{why}"
    );
    assert!(
        host.plan_restore(
            lab.record(session_id).principal_id,
            session_id,
            &undo(turns[1])
        )
        .is_ok()
    );
}

/// Record, in `turn_id`, an operation of `tool` authorized for
/// `capabilities` and started, as a turn's call records one.
fn operation(lab: &Lab, session_id: SessionId, turn_id: TurnId, tool: &str, capabilities: &[&str]) {
    operation_started(lab, session_id, turn_id, tool, capabilities, true);
}

/// As [`operation`], its start recorded only where `started`.
fn operation_started(
    lab: &Lab,
    session_id: SessionId,
    turn_id: TurnId,
    tool: &str,
    capabilities: &[&str],
    started: bool,
) {
    let operation_id: OperationId = lab.writer.ids().next();
    let now = lab.clock.now();
    let mut events = vec![
        DomainEvent::ToolCallRequested(ToolCallRequested {
            operation_id,
            tool_name: tool.to_owned(),
            arguments: ContentRef::inline("{}").unwrap(),
            place: None,
        }),
        DomainEvent::OperationAuthorized(OperationAuthorized {
            operation_id,
            capabilities: capabilities
                .iter()
                .map(|c| c.parse::<Capability>().unwrap())
                .collect(),
            grant_ids: Vec::new(),
        }),
    ];
    if started {
        events.push(DomainEvent::OperationStarted(OperationStarted {
            operation_id,
            kind: tool.to_owned(),
            recovery_strategy: RecoveryStrategy::NonIdempotentAmbiguous,
        }));
    }
    for event in events {
        lab.writer
            .commit(
                NewEvent::builder(StreamRef::operation(operation_id), now, event)
                    .session(session_id)
                    .turn(turn_id)
                    .build(),
                Vec::new(),
            )
            .unwrap();
    }
}

// What reached beyond the folder is never undone and is named before a restore
// is made: a process granted the network, an MCP call, a remote agent's task
// and an executable skill's call each by its tool, its operation and its
// capability; an operation that reached nothing beyond is not named.
#[tokio::test]
async fn what_reached_beyond_the_folder_is_named_as_never_undone() {
    let lab = Lab::new();
    let host = lab.host(&[create("one.txt", "one\n"), text("one")]);
    let session_id = host.create_session("make").await.unwrap();
    within(host.prompt(session_id, "make", Cancellation::new()))
        .await
        .unwrap();
    let turn = turns(&lab, session_id)[0];
    operation(
        &lab,
        session_id,
        turn,
        "exec",
        &["process.exec", "network.connect"],
    );
    operation(
        &lab,
        session_id,
        turn,
        "mcp.tracker.file_issue",
        &["integration.mcp.write"],
    );
    operation(
        &lab,
        session_id,
        turn,
        "agents.delegate_remote",
        &["integration.a2a.delegate"],
    );
    operation(&lab, session_id, turn, "skill.lint.run", &["process.exec"]);
    operation(&lab, session_id, turn, "inspect.file", &["filesystem.read"]);
    // Refused before it started: nothing of it reached anywhere.
    operation_started(&lab, session_id, turn, "exec", &["network.connect"], false);
    let planned = plan(&host, &lab, session_id, &undo(turn));
    let named: Vec<(&str, &str)> = planned
        .cannot_undo
        .iter()
        .map(|op| (op.tool.as_str(), op.capability.as_str()))
        .collect();
    assert_eq!(
        named,
        vec![
            ("exec", "network.connect"),
            ("mcp.tracker.file_issue", "integration.mcp.write"),
            ("agents.delegate_remote", "integration.a2a.delegate"),
            ("skill.lint.run", "process.exec"),
        ]
    );
    assert_eq!(planned.cannot_undo_unnamed, 0);
    // Past fifty, the rest are counted.
    for _ in 0..50 {
        operation(
            &lab,
            session_id,
            turn,
            "mcp.tracker.read",
            &["integration.mcp.read"],
        );
    }
    let planned = plan(&host, &lab, session_id, &undo(turn));
    assert_eq!(planned.cannot_undo.len(), 50);
    assert_eq!(planned.cannot_undo_unnamed, 4);
}

// A plan is its session's principal's alone, another principal's asking finding
// no session; and every name the person gives is a path of the folder.
#[tokio::test]
async fn a_plan_is_its_principals_and_names_only_paths() {
    let lab = Lab::new();
    let host = lab.host(&[create("one.txt", "one\n"), text("one")]);
    let session_id = host.create_session("make").await.unwrap();
    within(host.prompt(session_id, "make", Cancellation::new()))
        .await
        .unwrap();
    let turn = turns(&lab, session_id)[0];
    assert!(matches!(
        host.plan_restore(oath_core::ids::PrincipalId::generate(), session_id, &undo(turn)),
        Err(RuntimeError::SessionNotFound(found)) if found == session_id
    ));
    let mut named = undo(turn);
    named.names.leave.insert("../outside".to_owned());
    let why = refused(&host, &lab, session_id, &named);
    assert!(why.contains("no path"), "{why}");
    let mut elsewhere = undo(turn);
    elsewhere.names.overwrite.insert("nowhere.txt".to_owned());
    let planned = plan(&host, &lab, session_id, &elsewhere);
    assert!(
        planned
            .notes
            .iter()
            .any(|note| note.contains("nowhere.txt was named, and this plan does not touch it")),
        "{:?}",
        planned.notes
    );
}

// A target whose span is still open, a turn running or waiting or a host
// stopped, is refused saying to finish or cancel it; and one whose restore
// point holds nothing, its scan unrecorded, is refused saying its folder cannot
// be put back.
#[tokio::test]
async fn a_span_still_open_or_holding_nothing_is_refused() {
    let lab = Lab::new();
    let host = lab.host(&[create("one.txt", "one\n"), text("one")]);
    let session_id = host.create_session("make").await.unwrap();
    within(host.prompt(session_id, "make", Cancellation::new()))
        .await
        .unwrap();
    let turn = turns(&lab, session_id)[0];
    let point = lab.points(session_id).remove(0);
    let connection = rusqlite::Connection::open(lab.dir.path().join("state.db")).unwrap();
    // A point that did not hold the whole folder is planned, and said.
    connection
        .execute(
            "UPDATE restore_points SET coverage = 'PARTIAL' WHERE id = ?1",
            [point.id.to_string()],
        )
        .unwrap();
    let partial = plan(&host, &lab, session_id, &undo(turn));
    assert!(
        partial
            .notes
            .iter()
            .any(|note| note.contains("did not hold the whole folder")),
        "{:?}",
        partial.notes
    );
    connection
        .execute(
            "UPDATE restore_points SET coverage = 'NONE', changes = NULL, changes_digest = NULL
             WHERE id = ?1",
            [point.id.to_string()],
        )
        .unwrap();
    let why = refused(&host, &lab, session_id, &undo(turn));
    assert!(why.contains("holds nothing"), "{why}");
    connection
        .execute(
            "UPDATE restore_points SET status = 'OPEN', closed_scan_id = NULL, closed_by = NULL,
                    closed_at = NULL
             WHERE id = ?1",
            [point.id.to_string()],
        )
        .unwrap();
    drop(connection);
    let why = refused(&host, &lab, session_id, &undo(turn));
    assert!(why.contains("still open"), "{why}");
}

// The plan names what the archive ends, the session's background process and
// its kernel, each by its identity; every other process still running with the
// folder writable, another session's; and every other session whose turn ran in
// the folder during an undone span.
#[tokio::test]
async fn the_plan_names_what_the_archive_ends_and_who_else_works_there() {
    let lab = Lab::new();
    let host = lab.host(&[create("one.txt", "one\n"), text("one")]);
    let session_id = host.create_session("make").await.unwrap();
    within(host.prompt(session_id, "make", Cancellation::new()))
        .await
        .unwrap();
    let other = host.create_session("beside").await.unwrap();
    let theirs = lab.left_running(other, MountAccess::ReadWrite);
    let background = lab.left_running(session_id, MountAccess::ReadWrite);
    let kernel_process = lab.left_running(session_id, MountAccess::ReadWrite);
    let workspace_id =
        oath_store::repository::workspace::of_session(&lab.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .id;
    let kernel = PythonKernel {
        id: lab.writer.ids().next(),
        session_id,
        agent_id: lab.root(session_id),
        workspace_id,
        process_id: kernel_process,
        runtime_id: "blake3:00".into(),
        runtime_version: "3.12".into(),
        package_fingerprint: "blake3:11".into(),
        protocol_version: "1".into(),
        restored_from_snapshot_id: None,
        status: KernelStatus::Running,
        started_at: lab.clock.now(),
        ended_at: None,
        end_reason: None,
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::session(session_id),
                lab.clock.now(),
                DomainEvent::KernelStarted(KernelStarted::from(&kernel)),
            )
            .session(session_id)
            .build(),
            vec![StateMutation::InsertKernel(Box::new(kernel.clone()))],
        )
        .unwrap();
    // Another session's turn ran in the folder during the undone span.
    let point = lab.points(session_id).remove(0);
    let connection = rusqlite::Connection::open(lab.dir.path().join("state.db")).unwrap();
    connection
        .execute(
            "UPDATE restore_points SET overlapped_session_ids = ?1 WHERE id = ?2",
            [
                serde_json::to_string(&[other]).unwrap(),
                point.id.to_string(),
            ],
        )
        .unwrap();
    drop(connection);
    let planned = plan(&host, &lab, session_id, &undo(point.turn_id.unwrap()));
    assert!(planned.ending.contains(&ArchiveEnding::Process {
        process_id: background,
        operation_id: None
    }));
    assert!(planned.ending.contains(&ArchiveEnding::Kernel {
        kernel_id: kernel.id
    }));
    assert!(
        !planned.ending.iter().any(|ending| matches!(ending,
            ArchiveEnding::Process { process_id, .. } if *process_id == kernel_process)),
        "the kernel is named as the kernel"
    );
    assert_eq!(planned.processes.len(), 1, "{:?}", planned.processes);
    assert_eq!(planned.processes[0].process_id, theirs);
    assert_eq!(planned.processes[0].session_id, other);
    assert_eq!(planned.overlapped, vec![other]);
    assert!(
        planned
            .notes
            .iter()
            .any(|note| note.contains("may change files")),
        "{:?}",
        planned.notes
    );
    lab.end(other, theirs);
    lab.end(session_id, background);
}

// A fork never starts from a point whose folder it does not put back: where the
// checkpoint the conversation would go back to falls within a turn, its spans
// on both sides of it, the undo is refused.
#[tokio::test]
async fn a_checkpoint_within_a_turn_is_never_forked_from() {
    let lab = Lab::new();
    lab.require_approval_to_read();
    let host = lab.host(&[read(), text("it returns 42")]);
    let session_id = host.create_session("read").await.unwrap();
    within(host.prompt(session_id, "read the answer", Cancellation::new()))
        .await
        .unwrap();
    lab.allow(session_id);
    within(host.resume(session_id, Cancellation::new()))
        .await
        .unwrap();
    let points = lab.points(session_id);
    assert_eq!(points.len(), 2, "a span before the wait and one after");
    let turn = points[0].turn_id.unwrap();
    host.plan_restore(lab.record(session_id).principal_id, session_id, &undo(turn))
        .unwrap();
    // Its checkpoint's cut moved to between its two spans.
    let between = lab
        .events(session_id)
        .into_iter()
        .find(|event| {
            matches!(&event.payload, DomainEvent::RestorePointTaken(taken)
                if taken.restore_point_id == points[0].id)
        })
        .unwrap()
        .global_seq;
    let connection = rusqlite::Connection::open(lab.dir.path().join("state.db")).unwrap();
    connection
        .execute(
            "UPDATE runtime_checkpoints SET at_global_seq = ?1 WHERE id = ?2",
            rusqlite::params![
                i64::try_from(between.get()).unwrap(),
                points[0].checkpoint_id.unwrap().to_string()
            ],
        )
        .unwrap();
    drop(connection);
    let why = refused(&host, &lab, session_id, &undo(turn));
    assert!(why.contains("falls within"), "{why}");
}

// "Residuals, said in the plan": a person's edit while one of the session's own
// processes ran with the folder writable cannot be told from the process's: it
// is `PROCESS`, put back with the agent's work unless the person names it to be
// left, and the plan says so.
#[tokio::test(flavor = "multi_thread")]
async fn a_persons_edit_under_a_writable_process_is_put_back_and_said() {
    let lab = Lab::new();
    let hand = Hand::passing(0);
    let host = lab.held_host(&[text("begun"), held(), text("held")], &hand);
    let session_id = host.create_session("watch the folder").await.unwrap();
    within(host.prompt(session_id, "begin", Cancellation::new()))
        .await
        .unwrap();
    let watcher = lab.left_running(session_id, MountAccess::ReadWrite);
    let person = hand.act(|| lab.write("notes.md", "edited while it watched\n"));
    let (held_turn, ()) = within(async {
        tokio::join!(host.prompt(session_id, "hold", Cancellation::new()), person)
    })
    .await;
    held_turn.unwrap();
    lab.end(session_id, watcher);
    let turn = turns(&lab, session_id)[1];
    let planned = plan(&host, &lab, session_id, &undo(turn));
    let notes = planned
        .entries
        .iter()
        .find(|entry| entry.path == "notes.md")
        .unwrap();
    assert_eq!(notes.disposition, RestoreDisposition::Restore);
    assert_eq!(
        notes.writer,
        Some(oath_core::restore::ChangeWriter::Process)
    );
    assert!(
        planned
            .notes
            .iter()
            .any(|note| note.contains("cannot be told") && note.contains("--leave")),
        "{:?}",
        planned.notes
    );
    let mut left = undo(turn);
    left.names.leave.insert("notes.md".to_owned());
    let leaving = plan(&host, &lab, session_id, &left);
    assert_eq!(
        disposition(&leaving, "notes.md"),
        Some(RestoreDisposition::Left)
    );
}
