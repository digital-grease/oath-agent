//! Retention through real sessions driven by the scripted model: an expiry pass
//! after each restore point's close and at each host's start; a folder no
//! restore point needs keeping no copy, after its every restore point expired
//! and after its every session was deleted; an open restore point closing
//! rightly after a pass; no record an event names deleted; a redo and an undo
//! through an expired restore point refused by their plans; and doctor naming a
//! large ignored directory left out with the line that keeps it.

use std::path::PathBuf;
use std::time::Duration;

use oath_core::event::DomainEvent;
use oath_core::ids::{SessionId, WorkspaceId};
use oath_core::restore::{
    ChangeWriter, NotKept, RestorePointClosedBy, RestorePointStatus, WorkspaceScanStatus,
};
use oath_execution::isolation::restore::ScanBounds;
use oath_runtime::restore_points::UndoSettings;
use oath_runtime::{Cancellation, SessionRuntime as _};
use oath_store::artifact::ArtifactStore as _;
use oath_store::doctor::{ArtifactDepth, FindingKind, Findings, RestoreBounds};
use oath_store::repository::restore as restore_repo;

use crate::restore_conversation::{completed, redo, refusal, turns, two_turns, undo};
use crate::restore_points::{Lab, create, held, settings, text, within};

/// Past the thirty days undo keeps by default.
const A_MONTH: Duration = Duration::from_secs(31 * 24 * 60 * 60);

fn keeping_turns(turns: u32) -> UndoSettings {
    UndoSettings {
        keep_turns: turns,
        ..settings()
    }
}

fn blob_rows(lab: &Lab) -> i64 {
    lab.db
        .reader()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM restore_blobs", [], |row| row.get(0))
        .unwrap()
}

/// Every blob file of the restore store.
fn blob_files(lab: &Lab) -> Vec<PathBuf> {
    let root = oath_store::paths::restore_root(&lab.state());
    let mut out = Vec::new();
    for shard in std::fs::read_dir(root).into_iter().flatten().flatten() {
        if shard.file_name() == "tmp" {
            continue;
        }
        for blob in std::fs::read_dir(shard.path()).unwrap().flatten() {
            out.push(blob.path());
        }
    }
    out
}

fn cache(lab: &Lab, folder: WorkspaceId) -> PathBuf {
    lab.state()
        .join("restore-cache")
        .join(format!("{folder}.json"))
}

fn folder_of(lab: &Lab, session_id: SessionId) -> WorkspaceId {
    lab.points(session_id)[0].workspace_id
}

/// The folder keeps no copy: no blob, no content, every scan's state gone
/// and its row `EXPIRED`, no cache of it, and every restore point that
/// stands `EXPIRED`.
fn keeps_no_copy(lab: &Lab, folder: WorkspaceId) {
    assert_eq!(blob_rows(lab), 0, "no blob row");
    assert!(blob_files(lab).is_empty(), "{:?}", blob_files(lab));
    let reader = lab.db.reader().unwrap();
    assert!(
        restore_repo::contents_for_folder(&reader, folder)
            .unwrap()
            .is_empty()
    );
    let scans = restore_repo::scans_for_folder(&reader, folder, 1).unwrap();
    assert!(!scans.is_empty(), "the scans' rows stay");
    for scan in scans {
        assert_eq!(
            scan.status,
            WorkspaceScanStatus::Expired,
            "scan {}",
            scan.seq
        );
        assert_eq!(scan.state_digest, None);
    }
    for point in restore_repo::points_in_folder(&reader, folder).unwrap() {
        assert_eq!(point.status, RestorePointStatus::Expired);
    }
    assert!(!cache(lab, folder).exists(), "no cache of it");
}

// A folder no restore point needs keeps nothing. Once every restore point of it
// expired, at a host's start a month on, its latest state, its scans' states,
// its cache and all its content go, its rows staying `EXPIRED`; and its next
// restore point is a first again.
#[tokio::test(flavor = "multi_thread")]
async fn a_folder_no_restore_point_needs_keeps_no_copy() {
    let lab = Lab::new();
    let host = lab.host(&[create("made.txt", "made\n"), text("made")]);
    let session_id = host.create_session("make").await.unwrap();
    within(host.prompt(session_id, "make it", Cancellation::new()))
        .await
        .unwrap();
    let folder = folder_of(&lab, session_id);
    assert!(blob_rows(&lab) > 0);
    assert!(cache(&lab, folder).exists());
    drop(host);
    lab.clock.advance(A_MONTH);
    let host = lab.start(&[create("again.txt", "again\n"), text("again")]);
    keeps_no_copy(&lab, folder);
    within(host.prompt(session_id, "again", Cancellation::new()))
        .await
        .unwrap();
    let points = lab.points(session_id);
    let latest = points.last().unwrap();
    let opened = restore_repo::scan(&lab.db.reader().unwrap(), latest.opened_scan_id)
        .unwrap()
        .unwrap();
    assert!(opened.whole, "its next restore point is a first again");
    assert_eq!(latest.status, RestorePointStatus::Closed);

    // And once every session of it was deleted: the first deletion leaves
    // what the other session's restore points need, the second leaves no
    // copy, so a deletion's full purge leaves none.
    let lab = Lab::new();
    let host = lab.host(&[
        create("one.txt", "one\n"),
        text("one"),
        create("two.txt", "two\n"),
        text("two"),
    ]);
    let one = host.create_session("one").await.unwrap();
    within(host.prompt(one, "one", Cancellation::new()))
        .await
        .unwrap();
    let two = host.create_session("two").await.unwrap();
    within(host.prompt(two, "two", Cancellation::new()))
        .await
        .unwrap();
    let folder = folder_of(&lab, one);
    let by = lab.record(one).principal_id;
    host.delete_session(by, one, true, &Cancellation::new())
        .await
        .unwrap();
    assert!(
        blob_rows(&lab) > 0,
        "the other session's points still need its copy"
    );
    for point in lab.points(two) {
        let point = restore_repo::point(&lab.db.reader().unwrap(), point.id)
            .unwrap()
            .unwrap();
        assert_eq!(point.status, RestorePointStatus::Closed);
        if let Some(list) = &point.changes_digest {
            assert!(!lab.changes(&point).is_empty(), "{list}");
        }
    }
    host.delete_session(by, two, true, &Cancellation::new())
        .await
        .unwrap();
    keeps_no_copy(&lab, folder);
}

// An open restore point whose opening scan is a difference, a whole state
// written after it by another session's turn, still closes with its changes
// after the expiry pass that other turn's close made: the pass keeps the whole
// state at or before the open point's opening scan and every difference after
// it.
#[tokio::test(flavor = "multi_thread")]
async fn an_open_restore_point_closes_rightly_after_expiry() {
    let lab = Lab::new();
    let host = lab.host(&[
        create("one.txt", "one\n"),
        text("one"),
        create("two.txt", "two\n"),
        text("two"),
    ]);
    let first = host.create_session("first").await.unwrap();
    within(host.prompt(first, "one", Cancellation::new()))
        .await
        .unwrap();
    // The person's files make the next scan whole.
    for n in 0..12 {
        lab.write(&format!("person/{n}.txt"), "the person's\n");
    }
    within(host.prompt(first, "two", Cancellation::new()))
        .await
        .unwrap();
    drop(host);
    // A turn of another session left running with its span open, as a host
    // killed while it ran leaves it: its opening scan a difference.
    let hand = crate::restore_points::Hand::passing(0);
    let held_host = lab.held_host(&[held(), text("held")], &hand);
    let left_open = held_host.create_session("hold").await.unwrap();
    {
        let turn = held_host.prompt(left_open, "hold", Cancellation::new());
        tokio::pin!(turn);
        tokio::select! {
            _ = &mut turn => panic!("the turn is held"),
            () = hand.entered.notified() => {}
        }
    }
    hand.released.notify_one();
    drop(held_host);
    let open = lab.points(left_open).remove(0);
    assert_eq!(open.status, RestorePointStatus::Open);
    let reader = lab.db.reader().unwrap();
    let opened = restore_repo::scan(&reader, open.opened_scan_id)
        .unwrap()
        .unwrap();
    assert!(!opened.whole, "its opening scan is a difference");
    drop(reader);
    // A third session's turn, its opening scan whole after so many files.
    for n in 0..30 {
        lab.write(&format!("more/{n}.txt"), "more\n");
    }
    let host = lab.host(&[create("three.txt", "three\n"), text("three")]);
    let third = host.create_session("third").await.unwrap();
    within(host.prompt(third, "three", Cancellation::new()))
        .await
        .unwrap();
    drop(host);
    let reader = lab.db.reader().unwrap();
    let scans = restore_repo::scans_for_folder(&reader, open.workspace_id, 1).unwrap();
    let base = scans
        .iter()
        .filter(|scan| scan.whole && scan.seq <= opened.seq)
        .map(|scan| scan.seq)
        .max()
        .unwrap();
    assert!(
        scans.iter().any(|scan| scan.whole && scan.seq > opened.seq),
        "a whole state was written after the open point's"
    );
    assert!(
        scans
            .iter()
            .any(|scan| scan.status == WorkspaceScanStatus::Expired),
        "the passes took what nothing needs"
    );
    for scan in &scans {
        assert_eq!(
            scan.state_digest.is_some(),
            scan.seq >= base,
            "scan {} ({:?})",
            scan.seq,
            scan.status
        );
    }
    drop(reader);

    lab.write("notes.md", "edited while no host ran\n");
    let _host = lab.start(&[]);
    let closed = restore_repo::point(&lab.db.reader().unwrap(), open.id)
        .unwrap()
        .unwrap();
    assert_eq!(closed.status, RestorePointStatus::Closed);
    assert_eq!(closed.closed_by, Some(RestorePointClosedBy::Recovery));
    assert_eq!(lab.writer_of(&closed, "notes.md"), Some(ChangeWriter::None));
}

// Item 4: expiry deletes no record an event names. After turns, an undo and
// turns past what is kept, every restore point, scan and journal an event names
// resolves to its row, and every artifact one names, a plan and a difference,
// is there, though restore points and scans stand `EXPIRED`.
#[tokio::test(flavor = "multi_thread")]
async fn expiry_deletes_no_record_an_event_names() {
    let lab = Lab::new();
    let host = lab.build(lab.config_with(
        &[
            create("one.txt", "one\n"),
            text("one"),
            create("two.txt", "two\n"),
            text("two"),
            create("three.txt", "three\n"),
            text("three"),
            create("four.txt", "four\n"),
            text("four"),
        ],
        keeping_turns(1),
    ));
    let session_id = host.create_session("make files").await.unwrap();
    for message in ["one", "two", "three"] {
        within(host.prompt(session_id, message, Cancellation::new()))
            .await
            .unwrap();
    }
    let undone = turns(&lab, session_id);
    let (_, fork) = completed(&host, &lab, session_id, &undo(undone[2])).await;
    within(host.prompt(fork, "four", Cancellation::new()))
        .await
        .unwrap();

    let reader = lab.db.reader().unwrap();
    let mut expired_points = 0;
    let mut expired_scans = 0;
    let mut named = 0;
    for event in lab.all_events() {
        let (points, scans, restores, artifacts) = match &event.payload {
            DomainEvent::RestorePointTaken(taken) => (
                vec![taken.restore_point_id],
                vec![taken.scan_id],
                vec![],
                vec![],
            ),
            DomainEvent::RestorePointClosed(closed) => (
                vec![closed.restore_point_id],
                vec![closed.scan_id],
                vec![],
                vec![],
            ),
            DomainEvent::RestoreStarted(started) => (
                started.point_ids.clone(),
                vec![],
                vec![started.restore_id],
                vec![started.plan_artifact_id],
            ),
            DomainEvent::WorkspaceRestored(restored) => (
                vec![],
                vec![],
                vec![restored.restore_id],
                restored.diff_artifact_id.into_iter().collect(),
            ),
            _ => continue,
        };
        for id in points {
            let point = restore_repo::point(&reader, id).unwrap();
            let point = point.unwrap_or_else(|| panic!("{} names {id}", event.event_type));
            expired_points += usize::from(point.status == RestorePointStatus::Expired);
            named += 1;
        }
        for id in scans {
            let scan = restore_repo::scan(&reader, id).unwrap();
            let scan = scan.unwrap_or_else(|| panic!("{} names {id}", event.event_type));
            expired_scans += usize::from(scan.status == WorkspaceScanStatus::Expired);
            named += 1;
        }
        for id in restores {
            assert!(
                restore_repo::journal(&reader, id).unwrap().is_some(),
                "{} names {id}",
                event.event_type
            );
            named += 1;
        }
        for id in artifacts {
            assert!(
                lab.cas.exists(id).unwrap(),
                "{} names {id}",
                event.event_type
            );
            named += 1;
        }
    }
    assert!(named > 10, "{named}");
    assert!(expired_points > 0, "restore points expired");
    assert!(expired_scans > 0, "scans expired");
    assert!(
        lab.all_events()
            .iter()
            .any(|event| event.event_type.as_str() == "workspace.restore_point.expired")
    );
}

// (note): a redo is offered only while the undo's own span is kept, and an undo
// reaches back only as far as the spans kept: through an expired restore point
// each is refused by its plan, saying how far back undo reaches, never failing
// mid-restore.
#[tokio::test(flavor = "multi_thread")]
async fn a_redo_or_an_undo_through_an_expired_point_is_refused_by_its_plan() {
    let lab = Lab::new();
    let (host, session_id, undone) = two_turns(&lab).await;
    let by = lab.record(session_id).principal_id;
    let (made, fork) = completed(&host, &lab, session_id, &undo(undone[1])).await;
    assert!(host.plan_restore(by, fork, &redo(made.restore_id)).is_ok());
    assert!(host.plan_restore(by, fork, &undo(undone[0])).is_ok());
    drop(host);
    lab.clock.advance(A_MONTH);
    let host = lab.start(&[]);
    let own = restore_repo::journal(&lab.db.reader().unwrap(), made.restore_id)
        .unwrap()
        .unwrap()
        .own_point_id
        .unwrap();
    assert_eq!(
        restore_repo::point(&lab.db.reader().unwrap(), own)
            .unwrap()
            .unwrap()
            .status,
        RestorePointStatus::Expired
    );
    let why = refusal(host.plan_restore(by, fork, &redo(made.restore_id)));
    assert!(why.contains("no longer reaches"), "{why}");
    let why = refusal(host.plan_restore(by, fork, &undo(undone[0])));
    assert!(why.contains("no longer reaches"), "{why}");
}

// An expiry pass follows each span's close, at the turn's end, its
// `workspace.restore_point.expired` on the system stream and caused by that
// close; and one runs at each host's start, caused by its `recovery.started`.
#[tokio::test(flavor = "multi_thread")]
async fn an_expiry_pass_follows_each_close_and_each_start() {
    let lab = Lab::new();
    let host = lab.build(lab.config_with(
        &[
            create("one.txt", "one\n"),
            text("one"),
            create("two.txt", "two\n"),
            text("two"),
        ],
        keeping_turns(1),
    ));
    let session_id = host.create_session("make files").await.unwrap();
    within(host.prompt(session_id, "one", Cancellation::new()))
        .await
        .unwrap();
    within(host.prompt(session_id, "two", Cancellation::new()))
        .await
        .unwrap();
    let points = lab.points(session_id);
    let made = turns(&lab, session_id);
    for point in &points {
        let want = if point.turn_id == Some(made[0]) {
            RestorePointStatus::Expired
        } else {
            RestorePointStatus::Closed
        };
        assert_eq!(point.status, want, "{point:?}");
    }
    let events = lab.all_events();
    let expired = events
        .iter()
        .find(|event| event.event_type.as_str() == "workspace.restore_point.expired")
        .expect("a pass after the second turn's close");
    assert_eq!(expired.stream, oath_core::event::StreamRef::system());
    let cause = events
        .iter()
        .find(|event| Some(event.id) == expired.causation_id)
        .unwrap();
    let DomainEvent::RestorePointClosed(closed) = &cause.payload else {
        panic!("{cause:?}");
    };
    assert_eq!(
        points
            .iter()
            .find(|point| point.id == closed.restore_point_id)
            .unwrap()
            .turn_id,
        Some(made[1])
    );
    drop(host);
    lab.clock.advance(A_MONTH);
    let _host = lab.start_with(&[], keeping_turns(1));
    for point in lab.points(session_id) {
        assert_eq!(point.status, RestorePointStatus::Expired);
    }
    let events = lab.all_events();
    let at_start = events
        .iter()
        .rev()
        .find(|event| event.event_type.as_str() == "workspace.restore_point.expired")
        .unwrap();
    let cause = events
        .iter()
        .find(|event| Some(event.id) == at_start.causation_id)
        .unwrap();
    assert_eq!(cause.event_type.as_str(), "recovery.started");
}

// A large ignored directory a folder's restore points leave out, here
// `.toolstate/`, is named by doctor's `restore_points_held` with the `include`
// line that would keep it; once the person includes it, the next restore point
// keeps it.
#[tokio::test(flavor = "multi_thread")]
async fn doctor_names_a_large_ignored_directory_left_out_with_its_include_line() {
    let lab = Lab::new();
    lab.write(".gitignore", "build/\n.toolstate/\n");
    for n in 0..5 {
        lab.write(&format!(".toolstate/handoff-{n}.md"), "a tool's notes\n");
    }
    let small = UndoSettings {
        bounds: ScanBounds {
            ignored_directory_entries: 3,
            ..settings().bounds
        },
        ..settings()
    };
    let host =
        lab.build(lab.config_with(&[create("one.txt", "one\n"), text("one")], small.clone()));
    let session_id = host.create_session("one").await.unwrap();
    within(host.prompt(session_id, "one", Cancellation::new()))
        .await
        .unwrap();
    let point = lab.points(session_id).remove(0);
    assert!(
        point
            .left_out
            .iter()
            .any(|left| left.path == ".toolstate" && left.why == NotKept::Ignored),
        "{:?}",
        point.left_out
    );
    let doctor = |lab: &Lab| {
        let mut findings = Findings::default();
        oath_store::doctor::restore_store(
            &lab.db,
            &oath_store::paths::restore_root(&lab.state()),
            ArtifactDepth::Rehash,
            &RestoreBounds {
                keep_bytes: small.keep_bytes,
                keep_present_bytes: small.keep_present_bytes,
            },
            &mut findings,
        )
        .unwrap();
        findings.into_vec()
    };
    let findings = doctor(&lab);
    let held = findings
        .iter()
        .find(|finding| finding.kind == FindingKind::RestorePointsHeld)
        .unwrap_or_else(|| panic!("{findings:?}"));
    assert!(
        held.detail.contains(r#"include = [".toolstate/"]"#),
        "{}",
        held.detail
    );
    assert!(
        !findings
            .iter()
            .any(|finding| finding.kind == FindingKind::RestoreContentMissing),
        "{findings:?}"
    );
    drop(host);

    let included = UndoSettings {
        include: vec![".toolstate/".to_owned()],
        ..small
    };
    let host = lab.build(lab.config_with(&[create("two.txt", "two\n"), text("two")], included));
    within(host.prompt(session_id, "two", Cancellation::new()))
        .await
        .unwrap();
    let latest = lab.points(session_id).pop().unwrap();
    assert!(
        !latest.left_out.iter().any(|left| left.path == ".toolstate"),
        "{:?}",
        latest.left_out
    );
}

// A restore's own restore point closes too, and once the restore lets the
// folder's locks go the folder's expiry pass runs, caused by the restore's
// start: the original's turns and its restore counted together, the oldest past
// what is kept expires at once.
#[tokio::test(flavor = "multi_thread")]
async fn an_expiry_pass_follows_each_restore() {
    let lab = Lab::new();
    let host = lab.build(lab.config_with(
        &[
            create("one.txt", "one\n"),
            text("one"),
            create("two.txt", "two\n"),
            text("two"),
        ],
        keeping_turns(2),
    ));
    let session_id = host.create_session("make files").await.unwrap();
    for message in ["one", "two"] {
        within(host.prompt(session_id, message, Cancellation::new()))
            .await
            .unwrap();
    }
    let made = turns(&lab, session_id);
    assert!(
        lab.points(session_id)
            .iter()
            .all(|point| point.status == RestorePointStatus::Closed)
    );
    let (restore, _) = completed(&host, &lab, session_id, &undo(made[1])).await;
    for point in lab.points(session_id) {
        let want = if point.turn_id == Some(made[0]) {
            RestorePointStatus::Expired
        } else {
            RestorePointStatus::Closed
        };
        assert_eq!(point.status, want, "{point:?}");
    }
    let events = lab.all_events();
    let expired = events
        .iter()
        .find(|event| event.event_type.as_str() == "workspace.restore_point.expired")
        .unwrap();
    let cause = events
        .iter()
        .find(|event| Some(event.id) == expired.causation_id)
        .unwrap();
    let DomainEvent::RestoreStarted(started) = &cause.payload else {
        panic!("{cause:?}");
    };
    assert_eq!(started.restore_id, restore.restore_id);
}

// A pass follows a close that was recorded, caused by it; a close the store
// refused records nothing, and no pass names it.
#[tokio::test(flavor = "multi_thread")]
async fn a_pass_follows_only_a_close_that_was_recorded() {
    let lab = Lab::new();
    let host = lab.build(lab.config_with(
        &[
            create("one.txt", "one\n"),
            text("one"),
            create("two.txt", "two\n"),
            text("two"),
        ],
        keeping_turns(1),
    ));
    let session_id = host.create_session("make files").await.unwrap();
    within(host.prompt(session_id, "one", Cancellation::new()))
        .await
        .unwrap();
    rusqlite::Connection::open(lab.db.path())
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER refuse_closes BEFORE INSERT ON events
             WHEN NEW.type = 'workspace.restore_point.closed'
             BEGIN SELECT RAISE(ABORT, 'the store refuses the close'); END;",
        )
        .unwrap();
    within(host.prompt(session_id, "two", Cancellation::new()))
        .await
        .unwrap();
    let points = lab.points(session_id);
    assert_eq!(points[0].status, RestorePointStatus::Closed, "{points:?}");
    assert_eq!(points[1].status, RestorePointStatus::Open, "{points:?}");
    let events = lab.all_events();
    for expired in events
        .iter()
        .filter(|event| event.event_type.as_str() == "workspace.restore_point.expired")
    {
        assert!(
            events
                .iter()
                .any(|event| Some(event.id) == expired.causation_id),
            "a pass caused by a close never recorded: {expired:?}"
        );
    }
}

// A host's start whose expiry pass finds nothing to do changes nothing, so an
// embedded command's start that finds nothing else records nothing either.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_with_nothing_to_expire_records_nothing() {
    let lab = Lab::new();
    let host = lab.host(&[create("one.txt", "one\n"), text("one")]);
    let session_id = host.create_session("one").await.unwrap();
    within(host.prompt(session_id, "one", Cancellation::new()))
        .await
        .unwrap();
    drop(host);
    let start = || {
        let mut recovery = oath_runtime::recovery::HostRecovery::begin(
            oath_runtime::recovery::HostKind::Embedded,
            std::sync::Arc::clone(&lab.db),
            std::sync::Arc::clone(&lab.writer),
            std::sync::Arc::clone(&lab.artifacts),
            lab.clock.clone(),
        )
        .unwrap()
        .with_undo(Some(settings()));
        recovery.before_runtime(&lab.state(), &lab.cas).unwrap();
        let runtime = lab.build(lab.config_with(&[], settings()));
        recovery.finish(&runtime).unwrap()
    };
    // The first start ends what the stopped host held, its route's lease.
    start();
    let before = lab.all_events().len();
    let recovered = start();
    assert_eq!(recovered.completed, None);
    assert_eq!(lab.all_events().len(), before, "nothing recorded");
}

// A folder's past versions are kept within `keep_bytes`: past it, a turn's
// close expires the oldest turns until what the kept ones need that the folder
// no longer holds fits, here every turn, the bound a byte.
#[tokio::test(flavor = "multi_thread")]
async fn a_folder_past_its_bound_of_past_versions_expires_its_oldest_turns() {
    let lab = Lab::new();
    let host = lab.build(lab.config_with(
        &[
            create("one.txt", "one\n"),
            text("one"),
            crate::restore_points::replace_notes("the agent's notes"),
            text("noted"),
        ],
        UndoSettings {
            keep_bytes: 1,
            ..settings()
        },
    ));
    let session_id = host.create_session("make files").await.unwrap();
    within(host.prompt(session_id, "one", Cancellation::new()))
        .await
        .unwrap();
    assert!(
        lab.points(session_id)
            .iter()
            .all(|point| point.status == RestorePointStatus::Closed),
        "a file made needs no past version"
    );
    within(host.prompt(session_id, "note", Cancellation::new()))
        .await
        .unwrap();
    for point in lab.points(session_id) {
        assert_eq!(point.status, RestorePointStatus::Expired, "{point:?}");
    }
}

// A session's deletion passes over each folder it worked in pass after pass,
// each pass bounded, until one leaves nothing for the next, since no close in
// the folder may follow to run it: a folder whose copy is more than one pass
// removes keeps none once its only session is deleted. A bound of two blobs a
// pass here stands for the host's ten thousand.
#[tokio::test(flavor = "multi_thread")]
async fn a_deletion_leaves_no_copy_of_a_folder_larger_than_one_pass() {
    let lab = Lab::new();
    let small = UndoSettings {
        pass_blobs: 2,
        ..settings()
    };
    let host = lab.build(lab.config_with(
        &[
            create("one.txt", "one\n"),
            create("two.txt", "two\n"),
            create("three.txt", "three\n"),
            create("four.txt", "four\n"),
            text("made"),
        ],
        small,
    ));
    let session_id = host.create_session("make files").await.unwrap();
    within(host.prompt(session_id, "make them", Cancellation::new()))
        .await
        .unwrap();
    let folder = folder_of(&lab, session_id);
    assert!(blob_rows(&lab) > 4, "more than two passes' worth");
    let head = lab.all_events().last().unwrap().global_seq;
    let by = lab.record(session_id).principal_id;
    host.delete_session(by, session_id, true, &Cancellation::new())
        .await
        .unwrap();
    keeps_no_copy(&lab, folder);
    let passes = lab
        .all_events()
        .iter()
        .filter(|event| {
            event.global_seq > head
                && event.event_type.as_str() == "workspace.restore_point.expired"
        })
        .count();
    assert!(passes > 1, "pass after pass: {passes}");
}
