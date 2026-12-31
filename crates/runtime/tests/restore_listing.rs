//! A session's history as undo sees it, through real sessions driven by
//! the scripted model (`session.restore_points`): each turn
//! newest first with its position, the session holding it, the first line of
//! the person's words and what it changed; an expired turn read as expired and
//! how far back undo reaches; and through an undo and its redo, the turns the
//! fork inherits, the restores of each session and where the conversation
//! continues. Read only, and another principal's is not found.

use std::time::Duration;

use oath_core::ids::PrincipalId;
use oath_core::restore::{EntryKind, RestoreCoverage, RestoreJournalStatus, RestoreTarget};
use oath_runtime::restore_points::UndoSettings;
use oath_runtime::{Cancellation, RuntimeError, SessionRuntime as _};

use crate::restore_conversation::{completed, redo, two_turns, undo};
use crate::restore_points::{Lab, create, settings, text, within};

const A_MONTH: Duration = Duration::from_secs(31 * 24 * 60 * 60);

// The listing names each turn of the session's own history newest first, its
// position from the oldest, the session holding it, the first line of the
// person's message and what its spans changed by kind, kept whole; undo reaches
// back to the first; and it is read only, another principal's session not
// found.
#[tokio::test(flavor = "multi_thread")]
async fn a_listing_names_each_turn_newest_first_with_what_it_changed() {
    let lab = Lab::new();
    let (host, session_id, turns) = two_turns(&lab).await;
    let by = lab.record(session_id).principal_id;
    let events_before = lab.all_events().len();
    let listing = host.restore_listing(by, session_id).unwrap();
    assert_eq!(lab.all_events().len(), events_before, "read only");
    assert!(listing.enabled);
    let positions: Vec<(u32, _)> = listing
        .turns
        .iter()
        .map(|turn| (turn.position, turn.turn_id))
        .collect();
    assert_eq!(positions, vec![(2, turns[1]), (1, turns[0])]);
    assert_eq!(listing.turns[0].first_line, "note it");
    assert_eq!(listing.turns[1].first_line, "make it");
    for turn in &listing.turns {
        assert_eq!(turn.session_id, session_id);
        assert_eq!(turn.coverage, RestoreCoverage::Whole);
        assert_eq!(turn.changed.get(&EntryKind::File), Some(&1), "{turn:?}");
        assert!(!turn.expired && turn.undone_by.is_none());
        assert_eq!(turn.reached_beyond, 0);
    }
    assert_eq!(listing.reaches_back_to, Some(1));
    assert!(listing.restores.is_empty());
    assert_eq!(listing.continued_in, None);
    assert!(matches!(
        host.restore_listing(PrincipalId::generate(), session_id),
        Err(RuntimeError::SessionNotFound(id)) if id == session_id
    ));
    // As the trait answers it, which the daemon reaches.
    let shared: &dyn oath_runtime::SessionRuntime = &host;
    assert_eq!(shared.restore_listing(by, session_id).unwrap(), listing);
}

// Note: a turn whose spans expired is read as expired, and undo reaches back to
// the first turn after the last span that expired.
#[tokio::test(flavor = "multi_thread")]
async fn a_listing_reads_an_expired_turn_and_how_far_back_undo_reaches() {
    let lab = Lab::new();
    let keeping = UndoSettings {
        keep_turns: 1,
        ..settings()
    };
    let host = lab.build(lab.config_with(
        &[
            create("one.txt", "one\n"),
            text("one"),
            create("two.txt", "two\n"),
            text("two"),
        ],
        keeping,
    ));
    let session_id = host.create_session("make files").await.unwrap();
    for message in ["one", "two"] {
        within(host.prompt(session_id, message, Cancellation::new()))
            .await
            .unwrap();
    }
    let by = lab.record(session_id).principal_id;
    let listing = host.restore_listing(by, session_id).unwrap();
    let expired: Vec<(u32, bool)> = listing
        .turns
        .iter()
        .map(|turn| (turn.position, turn.expired))
        .collect();
    assert_eq!(expired, vec![(2, false), (1, true)]);
    assert_eq!(listing.reaches_back_to, Some(2));

    // Past the days kept, every turn: undo reaches none.
    drop(host);
    lab.clock.advance(A_MONTH);
    let host = lab.start(&[]);
    let listing = host.restore_listing(by, session_id).unwrap();
    assert!(listing.turns.iter().all(|turn| turn.expired), "{listing:?}");
    assert_eq!(listing.reaches_back_to, None);
}

// After an undo of the second turn the original's listing names it undone by
// the restore, its restore continuing in the fork, and the fork its
// conversation continues in; the fork's history holds the first turn alone,
// inherited, still the original's, and its restores the undo that made it. Once
// redone, the turn is undone by nothing, and the fork names the original as
// where its conversation continues.
#[tokio::test(flavor = "multi_thread")]
async fn a_listing_follows_an_undo_and_its_redo_through_the_line() {
    let lab = Lab::new();
    let (host, original, turns) = two_turns(&lab).await;
    let by = lab.record(original).principal_id;
    let (made, fork) = completed(&host, &lab, original, &undo(turns[1])).await;

    let listing = host.restore_listing(by, original).unwrap();
    assert_eq!(listing.continued_in, Some(fork));
    assert_eq!(listing.turns[0].turn_id, turns[1]);
    assert_eq!(listing.turns[0].undone_by, Some(made.restore_id));
    assert_eq!(listing.turns[1].undone_by, None);
    let [restore] = listing.restores.as_slice() else {
        panic!("{listing:?}")
    };
    assert_eq!(restore.restore_id, made.restore_id);
    assert_eq!(restore.status, RestoreJournalStatus::Completed);
    assert_eq!(restore.continued_in, Some(fork));
    assert_eq!(restore.target, RestoreTarget::Turn { turn_id: turns[1] });

    let forked = host.restore_listing(by, fork).unwrap();
    let [inherited] = forked.turns.as_slice() else {
        panic!("{forked:?}")
    };
    assert_eq!(inherited.turn_id, turns[0]);
    assert_eq!(inherited.session_id, original, "held by the original");
    assert_eq!(inherited.position, 1);
    assert_eq!(forked.reaches_back_to, Some(1));
    assert_eq!(forked.continued_in, None);
    assert_eq!(
        forked
            .restores
            .iter()
            .map(|restore| restore.restore_id)
            .collect::<Vec<_>>(),
        vec![made.restore_id],
        "the undo that made it"
    );

    let (redone, back) = completed(&host, &lab, fork, &redo(made.restore_id)).await;
    assert_eq!(back, original);
    let listing = host.restore_listing(by, original).unwrap();
    assert_eq!(listing.continued_in, None);
    assert_eq!(listing.turns[0].undone_by, None, "redone");
    let ids: Vec<_> = listing.restores.iter().map(|r| r.restore_id).collect();
    assert_eq!(
        ids,
        vec![redone.restore_id, made.restore_id],
        "newest first"
    );
    assert_eq!(listing.restores[0].continued_in, Some(original));
    let forked = host.restore_listing(by, fork).unwrap();
    assert_eq!(forked.continued_in, Some(original));
    assert!(
        forked
            .restores
            .iter()
            .any(|restore| restore.restore_id == redone.restore_id),
        "the redo that archived it: {forked:?}"
    );
}

// A plan asked of an archived session a restore continued elsewhere is refused
// naming the session it continues in, which is the one to undo or redo from.
#[tokio::test(flavor = "multi_thread")]
async fn a_plan_of_an_archived_original_names_the_session_that_continues_it() {
    let lab = Lab::new();
    let (host, original, turns) = two_turns(&lab).await;
    let by = lab.record(original).principal_id;
    let (_, fork) = completed(&host, &lab, original, &undo(turns[1])).await;
    let why = match host.plan_restore(by, original, &undo(turns[0])) {
        Err(RuntimeError::Refused(why)) => why,
        other => panic!("{other:?}"),
    };
    assert!(why.contains(&fork.to_string()), "{why}");
    assert!(why.contains("archived"), "{why}");
}

// A turn that took no restore point, its host's undo off, is listed with
// coverage `NONE`, and undo reaches back only to the turn after it, which took
// one.
#[tokio::test(flavor = "multi_thread")]
async fn a_turn_that_took_no_restore_point_is_listed_as_none() {
    let lab = Lab::new();
    let off = UndoSettings {
        enabled: false,
        ..settings()
    };
    let host = lab.build(lab.config_with(&[create("one.txt", "one\n"), text("one")], off));
    let session_id = host.create_session("make files").await.unwrap();
    within(host.prompt(session_id, "one", Cancellation::new()))
        .await
        .unwrap();
    drop(host);
    let host = lab.build(lab.config_with(&[create("two.txt", "two\n"), text("two")], settings()));
    within(host.prompt(session_id, "two", Cancellation::new()))
        .await
        .unwrap();
    let by = lab.record(session_id).principal_id;
    let listing = host.restore_listing(by, session_id).unwrap();
    let coverage: Vec<(u32, RestoreCoverage)> = listing
        .turns
        .iter()
        .map(|turn| (turn.position, turn.coverage))
        .collect();
    assert_eq!(
        coverage,
        vec![(2, RestoreCoverage::Whole), (1, RestoreCoverage::None)]
    );
    assert!(listing.turns[1].changed.is_empty());
    assert_eq!(listing.reaches_back_to, Some(2));
}

// A restore not completed undid nothing, so the turn it would undo is undone by
// nothing; and once the fork an undo made is deleted, the original's listing
// says where its conversation went is not known, naming the deleted session,
// and names no continuation.
#[tokio::test(flavor = "multi_thread")]
async fn a_listing_names_only_a_completed_undo_and_a_deleted_continuation() {
    let lab = Lab::new();
    let (host, original, turns) = two_turns(&lab).await;
    let by = lab.record(original).principal_id;
    let plan = host.plan_restore(by, original, &undo(turns[1])).unwrap();
    let opened = crate::restore_act::open_journal_by_hand(&lab, &host, original, &plan);
    let listing = host.restore_listing(by, original).unwrap();
    assert_eq!(
        listing.turns[0].undone_by, None,
        "an open journal undid nothing"
    );
    assert_eq!(listing.restores[0].restore_id, opened);
    assert_eq!(listing.restores[0].status, RestoreJournalStatus::Open);
    assert_eq!(listing.restores[0].continued_in, None);
    drop(host);
    // A start settles it, completing it with its fork.
    let host = lab.start(&[]);
    let listing = host.restore_listing(by, original).unwrap();
    assert_eq!(listing.turns[0].undone_by, Some(opened));
    let fork = listing.continued_in.expect("continued in its fork");
    assert!(
        host.delete(by, fork, true, Cancellation::new())
            .await
            .unwrap()
            .deleted
    );
    let listing = host.restore_listing(by, original).unwrap();
    assert_eq!(listing.continued_in, None);
    assert_eq!(listing.continuation_deleted, Some(fork));
}

// The listing names the large ignored directory the folder's latest restore
// point left out, with the line that would keep it; once the person includes
// it, the next point keeps it and the listing no longer names it, whatever an
// older point left out.
#[tokio::test(flavor = "multi_thread")]
async fn a_listing_names_what_the_folders_latest_restore_point_left_out() {
    use oath_core::restore::NotKept;
    use oath_execution::isolation::restore::ScanBounds;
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
    let by = lab.record(session_id).principal_id;
    let listing = host.restore_listing(by, session_id).unwrap();
    let [left] = listing.left_out.as_slice() else {
        panic!("{listing:?}")
    };
    assert_eq!(
        (left.path.as_str(), left.why),
        (".toolstate", NotKept::Ignored)
    );
    assert_eq!(left.line(), r#"include = [".toolstate/"]"#);
    drop(host);
    let including = UndoSettings {
        include: vec![".toolstate/".to_owned()],
        ..small
    };
    let host = lab.build(lab.config_with(&[create("two.txt", "two\n"), text("two")], including));
    within(host.prompt(session_id, "two", Cancellation::new()))
        .await
        .unwrap();
    let listing = host.restore_listing(by, session_id).unwrap();
    assert!(listing.left_out.is_empty(), "{listing:?}");
}

// A redo not completed redid nothing, so the turn its undo reversed is still
// undone by it.
#[tokio::test(flavor = "multi_thread")]
async fn a_redo_not_completed_leaves_its_undo_standing() {
    let lab = Lab::new();
    let (host, original, turns) = two_turns(&lab).await;
    let by = lab.record(original).principal_id;
    let (made, _fork) = completed(&host, &lab, original, &undo(turns[1])).await;
    let journal =
        oath_store::repository::restore::journal(&lab.db.reader().unwrap(), made.restore_id)
            .unwrap()
            .unwrap();
    let redo = crate::restore_act::a_redo_by_hand(&lab, &host, &journal);
    let listing = host.restore_listing(by, original).unwrap();
    assert_eq!(listing.turns[0].undone_by, Some(made.restore_id));
    assert!(
        listing
            .restores
            .iter()
            .any(|restore| restore.restore_id == redo)
    );
}

// A session's restores are its own, the undo that made it and a redo of that
// undo: never another session's of the folder.
#[tokio::test(flavor = "multi_thread")]
async fn a_sessions_restores_are_its_own_and_never_another_sessions() {
    let lab = Lab::new();
    let host = lab.host(&[
        create("ours.txt", "ours\n"),
        text("ours"),
        create("theirs.txt", "theirs\n"),
        text("theirs"),
    ]);
    let ours = host.create_session("ours").await.unwrap();
    within(host.prompt(ours, "ours", Cancellation::new()))
        .await
        .unwrap();
    let theirs = host.create_session("theirs").await.unwrap();
    within(host.prompt(theirs, "theirs", Cancellation::new()))
        .await
        .unwrap();
    let by = lab.record(theirs).principal_id;
    let turn = host.restore_listing(by, theirs).unwrap().turns[0].turn_id;
    let (made, _) = completed(&host, &lab, theirs, &undo(turn)).await;
    assert!(host.restore_listing(by, ours).unwrap().restores.is_empty());
    let listed: Vec<_> = host
        .restore_listing(by, theirs)
        .unwrap()
        .restores
        .iter()
        .map(|restore| restore.restore_id)
        .collect();
    assert_eq!(listed, vec![made.restore_id]);
}

// A turn that answers what the one before it was told and never answered is undone by itself, and
// is then no turn of the history that goes on from before it.
#[tokio::test(flavor = "multi_thread")]
async fn a_turn_that_answers_what_was_left_is_undone_and_then_not_listed() {
    let lab = Lab::new();
    let waits = serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "exec",
                    "arguments": serde_json::json!({ "argv": ["/bin/sleep", "1"] }).to_string() }]
    });
    let fails = serde_json::json!({
        "kind": "FAIL", "class": "AUTHENTICATION", "message": "the key was refused"
    });
    let host = lab.start(&[
        create("one.txt", "one\n"),
        waits,
        fails,
        create("two.txt", "two\n"),
        text("two"),
    ]);
    let session = host.create_session("make files").await.unwrap();
    let by = lab.record(session).principal_id;
    let speak = async {
        while !lab.all_events().iter().any(|event| {
            matches!(&event.payload, oath_core::event::DomainEvent::OperationStarted(started)
                if started.kind == "exec")
        }) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        host.say(by, session, "and two", Vec::new(), None, false)
            .await
            .unwrap();
    };
    let (outcome, ()) = tokio::join!(
        within(host.prompt(session, "make one", Cancellation::new())),
        speak
    );
    let second = outcome.unwrap().turn_id;
    let listed = |of| -> Vec<(String, bool)> {
        host.restore_listing(by, of)
            .unwrap()
            .turns
            .iter()
            .map(|turn| (turn.first_line.clone(), turn.undone_by.is_some()))
            .collect()
    };
    let words = |one: &str, undone| (one.to_owned(), undone);
    assert_eq!(
        listed(session),
        [words("and two", false), words("make one", false)]
    );
    let (_, fork) = completed(&host, &lab, session, &undo(second)).await;
    assert_eq!(listed(fork), [words("make one", false)]);
    assert_eq!(
        listed(session),
        [words("and two", true), words("make one", false)]
    );
}
