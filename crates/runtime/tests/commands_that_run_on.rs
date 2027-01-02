//! A command whose call is answered before it ends: what its model is told and when, what else the
//! turn may do meanwhile, and what ends it.

use std::time::Duration;

use oath_core::event::DomainEvent;
use oath_core::session::LoopOutcome;
use oath_runtime::{Cancellation, SessionRuntime as _};
use oath_store::EventStore as _;
use serde_json::{Value, json};

use crate::prompt_prefix::{Live, RUNNING, Wire, pairs};

/// An answer of the Responses API that makes `calls`.
pub(crate) fn calling(calls: &[(&str, Value)]) -> Value {
    let output: Vec<Value> = calls
        .iter()
        .enumerate()
        .map(|(at, (name, arguments))| {
            json!({ "type": "function_call", "id": format!("fc_{at}"),
                    "call_id": format!("made_{at}"), "name": name,
                    "arguments": arguments.to_string(), "status": "completed" })
        })
        .collect();
    json!({ "id": "resp", "object": "response", "status": "completed", "output": output,
            "usage": { "input_tokens": 10, "input_tokens_details": { "cached_tokens": 0 },
                       "output_tokens": 1 } })
}

/// A shell's command, waited for `wait` seconds.
fn command(script: &str, wait: u64) -> (&'static str, Value) {
    let asked = json!({ "argv": ["/bin/sh", "-c", script], "wait_seconds": wait,
                        "timeout_ms": 60_000 });
    ("exec", asked)
}

async fn turn(live: &Live, cancellation: Cancellation) -> LoopOutcome {
    let session = live.rt.create_session("build it").await.unwrap();
    live.rt
        .prompt(session, "build it", cancellation)
        .await
        .unwrap()
        .outcome
}

/// How each operation of the turn ended, in the order they did.
fn endings(live: &Live) -> Vec<&'static str> {
    oath_store::SqliteEventStore::from_writer(&live.writer)
        .read(&oath_store::EventQuery::after(
            oath_core::event::GlobalSeq::new(0),
        ))
        .unwrap()
        .into_iter()
        .filter_map(|event| match event.payload {
            DomainEvent::OperationCompleted(_) => Some("completed"),
            DomainEvent::OperationFailed(_) => Some("failed"),
            DomainEvent::OperationCancelled(_) => Some("cancelled"),
            DomainEvent::OperationUnknown(_) => Some("unknown"),
            _ => None,
        })
        .collect()
}

// Told that its command still runs, the model goes on: it reads a file, says something, and only
// then, since the turn does not end before the command has, hears what it came to, once, after
// what it said. The command that ends in time is answered as any is.
#[tokio::test]
async fn a_turn_goes_on_beside_its_command_and_hears_what_it_came_to_once() {
    let wire = Wire::Responses;
    let slow = "echo compiling; while [ ! -e go ]; do sleep 0.05; done; echo built it";
    let replies = vec![
        calling(&[command(slow, 1), command("echo quick", 30)]),
        calling(&[("inspect_file", json!({ "path": "notes.txt" }))]),
        calling(&[command("echo looked", 30)]),
        wire.text("the build is running"),
        wire.text("it built"),
    ];
    let live = Live::start(wire, replies, false).await;
    // Let end only once what it came to can no longer be told beside another result.
    let let_it_end = async {
        while live.bodies().len() < 4 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        std::fs::write(live.folder().join("go"), "").unwrap();
    };
    let (outcome, ()) = tokio::join!(turn(&live, Cancellation::new()), let_it_end);
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    let bodies = live.bodies();
    assert_eq!(bodies.len(), 5);
    let first = pairs(wire, &bodies[1]);
    assert!(
        first[0].3.starts_with("still running after"),
        "{}",
        first[0].3
    );
    assert!(first[0].3.contains("compiling"), "{}", first[0].3);
    assert!(first[1].3.contains("quick"), "{}", first[1].3);
    let last = bodies[4].to_string();
    assert_eq!(
        last.matches("which was still running, has ended").count(),
        1,
        "{last}"
    );
    let said = last.find("the build is running").unwrap();
    let came = last.find("which was still running, has ended").unwrap();
    assert!(said < came && last[came..].contains("built it"), "{last}");
    // What was sent before is sent again as it was.
    for body in &bodies[2..] {
        assert_eq!(pairs(wire, body)[..2], first[..]);
    }
    assert_eq!(endings(&live), ["completed"; 4]);
}

// A turn that is stopped takes its command with it, and records how it ended; and one that must
// wait for its person lets its command end first, and goes on with what it came to.
#[tokio::test]
async fn a_command_never_outlives_its_turn() {
    let wire = Wire::Responses;
    let live = Live::start(
        wire,
        vec![
            calling(&[command("sleep 60; echo > left", 0)]),
            wire.text("it runs"),
        ],
        false,
    )
    .await;
    let cancellation = Cancellation::new();
    let stop = async {
        while live.bodies().len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        cancellation.cancel();
    };
    let (outcome, ()) = tokio::join!(turn(&live, cancellation.clone()), stop);
    assert_eq!(outcome, LoopOutcome::Cancelled);
    assert_eq!(endings(&live), ["unknown"]);

    let live = Live::start(
        wire,
        vec![
            calling(&[
                command("sleep 0.5; echo built it", 0),
                ("person_ask", json!({ "question": "Which target?" })),
            ]),
            wire.text("done"),
        ],
        false,
    )
    .await;
    let session = live.rt.create_session("build it").await.unwrap();
    let prompt = async |words: &str| {
        live.rt
            .prompt(session, words, Cancellation::new())
            .await
            .unwrap()
            .outcome
    };
    assert_eq!(prompt("build it").await, LoopOutcome::Waiting);
    assert_eq!(endings(&live), ["completed"]);
    assert_eq!(prompt("all of them").await, LoopOutcome::TurnComplete);
    assert!(live.bodies()[1].to_string().contains("built it"));
}

// The model may end one itself, by the name it was given, and is told what it came to with that;
// a name that is none of its is said to be.
#[tokio::test]
async fn a_command_that_runs_on_is_ended_by_its_name() {
    let wire = Wire::Responses;
    let end = |call: &str| calling(&[("exec_end", json!({ "call": call }))]);
    let replies = vec![
        calling(&[command("echo begun; sleep 60", 0)]),
        end("call_none"),
        end(RUNNING),
        wire.text("stopped it"),
    ];
    let live = Live::start(wire, replies, false).await;
    let began = std::time::Instant::now();
    assert_eq!(
        turn(&live, Cancellation::new()).await,
        LoopOutcome::TurnComplete
    );
    assert!(
        began.elapsed() < Duration::from_secs(40),
        "it was not waited out"
    );
    let bodies = live.bodies();
    let second = pairs(wire, &bodies[2]);
    assert!(
        second[1].3.contains("no command of yours"),
        "{}",
        second[1].3
    );
    let last = bodies[3].to_string();
    assert!(last.contains("is ended; what it came to follows"), "{last}");
    assert!(last.contains("has ended"), "{last}");
}

// Four of a turn's commands may run on beside it. One more that its model would not wait out is not
// begun, and its model is told so at once, with what each of the four is at, where it would have
// heard nothing for as long as the command runs. One that has ended makes room for another.
#[tokio::test]
async fn a_command_there_is_no_room_to_let_run_on_is_not_begun_and_its_model_is_told() {
    let wire = Wire::Responses;
    // The first is waited for long enough to have printed.
    let held = |says: &str, wait: u64| {
        command(
            &format!("{says}; while [ ! -e go ]; do sleep 0.05; done"),
            wait,
        )
    };
    let replies = vec![
        calling(&[
            held("echo one", 2),
            held("echo two", 0),
            held("echo three", 0),
            held("true", 0),
        ]),
        calling(&[command("echo > begun", 0)]),
        // Waited out, it may be one more.
        calling(&[(
            "exec",
            json!({ "argv": ["/bin/sh", "-c", "echo > go; echo waited out"] }),
        )]),
        wire.text("they are ending"),
        calling(&[command("echo there was room", 30)]),
        wire.text("done"),
    ];
    let live = Live::start(wire, replies, false).await;
    let began = std::time::Instant::now();
    assert_eq!(
        turn(&live, Cancellation::new()).await,
        LoopOutcome::TurnComplete
    );
    assert!(began.elapsed() < Duration::from_secs(40), "told at once");
    let bodies = live.bodies();
    let told = &pairs(wire, &bodies[2])[4].3;
    for said in [
        "4 of your commands still run",
        "this one was not begun",
        "`exec.end`",
        "echo one; while",
        "which printed last: one",
        "echo three; while",
        "which has printed nothing yet",
    ] {
        assert!(told.contains(said), "{said}: {told}");
    }
    assert!(!live.folder().join("begun").exists());
    let last = bodies.last().unwrap().to_string();
    assert!(last.contains("waited out"), "{last}");
    assert!(last.contains("there was room"), "{last}");
}

// One call waits for what runs on: for the time it gives, and is told what still runs and what each
// printed last; for the one it names; or for whichever ends first. What ended is given with it. A
// name that is none of its, and a wait for nothing, are said to be.
#[tokio::test]
async fn a_model_waits_for_its_command_in_one_call() {
    let wire = Wire::Responses;
    let wait = |asked: Value| calling(&[("exec_wait", asked)]);
    let replies = vec![
        calling(&[
            command(
                "echo one; while [ ! -e go ]; do sleep 0.05; done; echo built",
                1,
            ),
            command("while [ ! -e stop ]; do sleep 0.05; done; echo stopped", 0),
        ]),
        wait(json!({ "call": "", "seconds": 1 })),
        wait(json!({ "call": "call_none" })),
        calling(&[
            ("exec", json!({ "argv": ["/bin/sh", "-c", "echo > go"] })),
            ("exec_wait", json!({})),
        ]),
        calling(&[
            ("exec", json!({ "argv": ["/bin/sh", "-c", "echo > stop"] })),
            ("exec_wait", json!({ "seconds": 50 })),
        ]),
        wait(json!({})),
        wire.text("done"),
    ];
    let live = Live::start(wire, replies, false).await;
    let began = std::time::Instant::now();
    assert_eq!(
        turn(&live, Cancellation::new()).await,
        LoopOutcome::TurnComplete
    );
    assert!(began.elapsed() < Duration::from_secs(40), "none slept");
    let bodies = live.bodies();
    let told = |body: usize, at: usize| pairs(wire, &bodies[body])[at].3.clone();
    let still = told(2, 2);
    assert!(
        still.contains("still running after you waited 1 s"),
        "{still}"
    );
    assert!(still.contains("printed last: one"), "{still}");
    assert!(still.contains("while [ ! -e stop ]"), "{still}");
    assert!(
        told(3, 3).contains("no command of yours still runs as"),
        "{}",
        told(3, 3)
    );
    let after = told(4, 5);
    assert!(
        after.contains("has ended; what it came to follows"),
        "{after}"
    );
    assert!(bodies[4].to_string().contains("built"), "{}", bodies[4]);
    assert!(bodies[5].to_string().contains("stopped"), "{}", bodies[5]);
    let nothing = bodies[6].to_string();
    assert!(
        nothing.contains("no command of yours still runs"),
        "{nothing}"
    );
}

// A turn that waits for its command in a call is its person's to stop, at once, and the command
// with it.
#[tokio::test]
async fn a_turn_that_waits_for_its_command_in_a_call_can_be_cancelled() {
    let wire = Wire::Responses;
    let replies = vec![
        calling(&[command("echo > begun; sleep 60", 0)]),
        calling(&[("exec_wait", json!({}))]),
    ];
    let live = Live::start(wire, replies, false).await;
    let cancellation = Cancellation::new();
    let stop = async {
        while live.bodies().len() < 2 || !live.folder().join("begun").exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        cancellation.cancel();
    };
    let began = std::time::Instant::now();
    let (outcome, ()) = tokio::join!(turn(&live, cancellation.clone()), stop);
    assert_eq!(outcome, LoopOutcome::Cancelled);
    assert!(
        began.elapsed() < Duration::from_secs(30),
        "{:?}",
        began.elapsed()
    );
}

// Waiting beside a command that runs on, for what its person is asked or must allow, a turn goes on
// as soon as it has it, the command still running; and it hears its person, or ends, at once, the
// command with it.
#[tokio::test]
async fn a_turn_that_waits_beside_its_command_goes_on_as_soon_as_it_can() {
    let wire = Wire::Responses;
    let asks = || {
        calling(&[
            command("while [ ! -e go ]; do sleep 0.05; done; echo built it", 0),
            ("person_ask", json!({ "question": "Which target?" })),
        ])
    };
    let person = |live: &Live, session| {
        oath_store::repository::session::get(&live.db.reader().unwrap(), session)
            .unwrap()
            .unwrap()
            .principal_id
    };
    let asked = async |live: &Live| {
        let events = oath_store::SqliteEventStore::from_writer(&live.writer);
        while !events
            .read(&oath_store::EventQuery::after(
                oath_core::event::GlobalSeq::new(0),
            ))
            .unwrap()
            .iter()
            .any(|event| matches!(event.payload, DomainEvent::PersonQuestionAsked(_)))
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Until it waits.
        tokio::time::sleep(Duration::from_millis(300)).await;
    };

    let live = Live::start(
        wire,
        vec![
            asks(),
            calling(&[command("echo > go", 30)]),
            wire.text("it is being built"),
            wire.text("done"),
        ],
        false,
    )
    .await;
    let session = live.rt.create_session("build it").await.unwrap();
    let answer = async {
        asked(&live).await;
        live.rt
            .say(
                person(&live, session),
                session,
                "all of them",
                Vec::new(),
                None,
                false,
            )
            .await
            .unwrap();
    };
    let turn = live.rt.prompt(session, "build it", Cancellation::new());
    let (outcome, ()) = tokio::join!(
        async {
            tokio::time::timeout(Duration::from_secs(30), turn)
                .await
                .unwrap()
        },
        answer
    );
    assert_eq!(outcome.unwrap().outcome, LoopOutcome::TurnComplete);
    let sent = pairs(wire, &live.bodies()[1]);
    assert!(sent[0].3.starts_with("still running"), "{}", sent[0].3);
    assert!(sent[1].3.contains("all of them"), "{}", sent[1].3);
    let last = live.bodies().pop().unwrap().to_string();
    assert!(last.contains("built it"), "{last}");

    let live = Live::start(wire, vec![asks(), wire.text("done")], false).await;
    let session = live.rt.create_session("build it").await.unwrap();
    let cancellation = Cancellation::new();
    let end = async {
        asked(&live).await;
        cancellation.cancel();
    };
    let turn = live.rt.prompt(session, "build it", cancellation.clone());
    let (outcome, ()) = tokio::join!(
        async {
            tokio::time::timeout(Duration::from_secs(30), turn)
                .await
                .unwrap()
        },
        end
    );
    assert_eq!(outcome.unwrap().outcome, LoopOutcome::Cancelled);
    assert_eq!(endings(&live), ["unknown"]);
}
