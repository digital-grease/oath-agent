//! The programs an agent keeps running, as its session's person reaches them through a host: whose
//! they are, what each prints, what stops one and what its agent is told of that.

use std::time::Duration;

use oath_core::event::DomainEvent;
use oath_core::ids::{PrincipalId, ProcessId, SessionId};
use oath_core::principal::LOCAL_USER;
use oath_core::process::ProcessStatus;
use oath_core::session::LoopOutcome;
use oath_runtime::kept::{Act, Kept, KeptPrograms, Typed};
use oath_runtime::{Cancellation, RuntimeError, SessionRuntime as _};
use oath_store::EventStore as _;
use serde_json::{Value, json};

use crate::commands_that_run_on::calling;
use crate::prompt_prefix::{Live, Wire};

/// An answer that keeps `script` running, a shell's.
fn starts(script: &str) -> Value {
    calling(&[(
        "process_start",
        json!({ "argv": ["/bin/sh", "-c", script] }),
    )])
}

async fn prompted(live: &Live, session: SessionId, words: &str) {
    let outcome = live
        .rt
        .prompt(session, words, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
}

/// Everything the session's ledger says, as one text.
fn ledger(live: &Live, session: SessionId) -> String {
    let events = oath_store::SqliteEventStore::from_writer(&live.writer)
        .read(&oath_store::EventQuery::for_session(session))
        .unwrap();
    serde_json::to_string(&events.iter().map(|one| &one.payload).collect::<Vec<_>>()).unwrap()
}

fn only(kept: &KeptPrograms, session: SessionId) -> Kept {
    let mut all = kept.of_session(LOCAL_USER, session).unwrap();
    assert_eq!(all.len(), 1, "{all:?}");
    all.remove(0)
}

/// Look at `id` until it has printed `wanted`.
async fn printed(kept: &KeptPrograms, id: ProcessId, wanted: &str) -> String {
    let (mut all, mut from) = (String::new(), Some(0));
    for _ in 0..40 {
        let look = kept
            .look(LOCAL_USER, id, from, 64 * 1024, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(look.skipped, 0);
        all.push_str(&look.text);
        from = Some(look.to);
        if all.contains(wanted) {
            return all;
        }
    }
    panic!("{wanted:?} never came: {all}");
}

// A person sees what their agent keeps running, what it is and what it prints as it comes, types to
// it and stops it alone. What they typed is in no record; their agent is told as its next turn
// begins that it was they who stopped it, and told so once.
#[tokio::test(flavor = "multi_thread")]
async fn a_person_follows_types_to_and_stops_one_program_and_its_agent_is_told() {
    let wire = Wire::Responses;
    let replies = vec![
        starts("echo ready; while read -r line; do echo \"got $line\"; done"),
        wire.text("it runs"),
        wire.text("as you wish"),
        wire.text("and so on"),
    ];
    let live = Live::start(wire, replies, false).await;
    let session = live.rt.create_session("serve it").await.unwrap();
    prompted(&live, session, "serve it").await;
    let kept = live.rt.kept_programs().unwrap();
    let one = only(&kept, session);
    assert!(one.command.starts_with("echo ready;"), "{}", one.command);
    assert_eq!((one.keeper.worker.as_deref(), one.ended), (None, None));
    printed(&kept, one.id, "ready").await;

    let word = "an-uncommon-word";
    let typed = Typed {
        line: true,
        ..Typed::words(word.to_owned())
    };
    assert!(!format!("{typed:?}").contains(word));
    kept.type_to(LOCAL_USER, one.id, typed).await.unwrap();
    printed(&kept, one.id, &format!("got {word}")).await;
    assert_eq!(only(&kept, session).last_line, format!("got {word}"));
    assert!(!ledger(&live, session).contains(word));

    let end = kept
        .act(LOCAL_USER, one.id, Act::Stop)
        .await
        .unwrap()
        .unwrap();
    assert!(end.by_person, "{end:?}");
    assert!(only(&kept, session).ended.unwrap().by_person);
    let again = kept.act(LOCAL_USER, one.id, Act::Interrupt).await;
    assert!(again.is_err(), "{again:?}");

    prompted(&live, session, "go on").await;
    prompted(&live, session, "and then").await;
    let bodies = live.bodies();
    let told = "Since your last turn your person stopped `echo ready;";
    assert!(bodies[2].to_string().contains(told), "{}", bodies[2]);
    let last = bodies[3].to_string();
    // Once: what the turn before was told is its own, and is not said again.
    assert_eq!(last.matches(told).count(), 0, "{last}");
}

// What is another person's, what is no kept program, and what is nothing at all are answered alike,
// whatever is asked of them, and a session that is not one's own lists nothing.
#[tokio::test(flavor = "multi_thread")]
async fn only_its_sessions_person_reaches_a_program_and_no_other_process_is_one() {
    let wire = Wire::Responses;
    let replies = vec![
        starts("exec sleep 60"),
        calling(&[("exec", json!({ "argv": ["/bin/true"] }))]),
        wire.text("both"),
    ];
    let live = Live::start(wire, replies, false).await;
    let session = live.rt.create_session("run them").await.unwrap();
    prompted(&live, session, "run them").await;
    let kept = live.rt.kept_programs().unwrap();
    let one = only(&kept, session);
    let command = oath_store::SqliteEventStore::from_writer(&live.writer)
        .read(&oath_store::EventQuery::for_session(session))
        .unwrap()
        .into_iter()
        .find_map(|event| match event.payload {
            DomainEvent::ProcessStarted(began) if began.process_id != one.id => {
                Some(began.process_id)
            }
            _ => None,
        })
        .expect("the command ran");
    let other = PrincipalId::generate();
    for (by, id) in [
        (other, one.id),
        (LOCAL_USER, command),
        (LOCAL_USER, ProcessId::generate()),
    ] {
        let none = Duration::ZERO;
        let looked = kept.look(by, id, None, 100, none).await.unwrap_err();
        let acted = kept.act(by, id, Act::StopNow).await.unwrap_err();
        let typed = kept
            .type_to(by, id, Typed::words("y".to_owned()))
            .await
            .unwrap_err();
        for error in [looked, acted, typed] {
            assert!(
                matches!(&error, RuntimeError::Refused(why) if why == "no such program of yours"),
                "{error}"
            );
        }
    }
    assert!(matches!(
        kept.of_session(other, session),
        Err(RuntimeError::SessionNotFound(_))
    ));
    assert_eq!(only(&kept, session).ended, None, "nobody else ended it");

    // A secret too short to be taken out of what is printed is not taken for one.
    let short = Typed {
        secret: true,
        ..Typed::words("abc".to_owned())
    };
    assert!(kept.type_to(LOCAL_USER, one.id, short).await.is_err());
    kept.act(LOCAL_USER, one.id, Act::StopNow).await.unwrap();
}

// One its host holds no more is seen from its record: what was kept of each stream, how it ended and
// by whom, for a host that never held it.
#[tokio::test(flavor = "multi_thread")]
async fn one_of_a_host_before_is_seen_from_its_record() {
    let wire = Wire::Responses;
    let replies = vec![
        starts("echo to out; echo to err >&2; exec sleep 60"),
        wire.text("it runs"),
    ];
    let live = Live::start(wire, replies, false).await;
    let session = live.rt.create_session("run it").await.unwrap();
    prompted(&live, session, "run it").await;
    let kept = live.rt.kept_programs().unwrap();
    let one = only(&kept, session);
    printed(&kept, one.id, "to err").await;
    kept.act(LOCAL_USER, one.id, Act::Stop).await.unwrap();

    let after = live.another_host();
    let kept = after.kept_programs().unwrap();
    let one = only(&kept, session);
    let end = one.ended.unwrap();
    assert!(
        end.by_person && end.status != ProcessStatus::Lost,
        "{end:?}"
    );
    let look = kept
        .look(LOCAL_USER, one.id, None, 64 * 1024, Duration::from_secs(5))
        .await
        .unwrap();
    assert!(look.from_record && look.ended == Some(end), "{look:?}");
    assert_eq!(
        look.text,
        "--- standard output ---\nto out\n--- standard error ---\nto err\n"
    );
    let rest = kept
        .look(LOCAL_USER, one.id, Some(look.to), 100, Duration::ZERO)
        .await
        .unwrap();
    assert_eq!((rest.text.as_str(), rest.from), ("", look.to));
}
