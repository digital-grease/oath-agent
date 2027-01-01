//! What a person says to a turn as it works: where its model meets it, what it lets go of, and
//! that nothing said is lost however the turn ends.

use std::time::Duration;

use oath_core::event::DomainEvent;
use oath_core::ids::{PrincipalId, SessionId};
use oath_core::session::LoopOutcome;
use oath_runtime::session::Said;
use oath_runtime::{Cancellation, SessionRuntime as _};
use oath_store::EventStore as _;
use serde_json::{Value, json};

use crate::commands_that_run_on::calling;
use crate::prompt_prefix::{LATE, Live, STALLS, STARTED, Wire, pairs};

const WIRE: Wire = Wire::Responses;

struct Room {
    live: Live,
    session: SessionId,
    person: PrincipalId,
}

impl Room {
    async fn with(replies: Vec<Value>) -> Self {
        let live = Live::start(WIRE, replies, false).await;
        let session = live.rt.create_session("fix the parser").await.unwrap();
        let person = oath_store::repository::session::get(&live.db.reader().unwrap(), session)
            .unwrap()
            .unwrap()
            .principal_id;
        Self {
            live,
            session,
            person,
        }
    }

    async fn prompt(&self, words: &str) -> LoopOutcome {
        self.stoppable(words, Cancellation::new()).await
    }

    async fn stoppable(&self, words: &str, cancellation: Cancellation) -> LoopOutcome {
        self.live
            .rt
            .prompt(self.session, words, cancellation)
            .await
            .unwrap()
            .outcome
    }

    async fn say(&self, words: &str) -> Said {
        self.tell(words, false).await
    }

    async fn tell(&self, words: &str, now: bool) -> Said {
        self.live
            .rt
            .say(self.person, self.session, words, Vec::new(), None, now)
            .await
            .unwrap()
    }

    /// Say `words` to the turn at work, and give where they are recorded.
    async fn said_at(&self, words: &str) -> oath_core::event::GlobalSeq {
        match self.say(words).await {
            Said::ToTurn { at, .. } => at,
            other => panic!("{other:?}"),
        }
    }

    fn take_back(&self, at: oath_core::event::GlobalSeq) -> Option<oath_core::ids::TurnId> {
        let rt = &self.live.rt;
        rt.take_back(self.person, self.session, at).unwrap()
    }

    /// What a proposal of its agent's would cite as the person's words.
    fn cites(&self) -> String {
        let latest = oath_store::repository::memory::latest_user_message(
            &self.live.db.reader().unwrap(),
            self.session,
        )
        .unwrap()
        .unwrap();
        let events = oath_store::SqliteEventStore::from_writer(&self.live.writer);
        let event = events.read_one(latest).unwrap().unwrap();
        match &event.payload.said_by_the_person().unwrap().content {
            oath_core::event::ContentRef::Inline { text, .. } => text.clone(),
            other => panic!("{other:?}"),
        }
    }

    fn events(&self) -> Vec<DomainEvent> {
        oath_store::SqliteEventStore::from_writer(&self.live.writer)
            .read(&oath_store::EventQuery::for_session(self.session))
            .unwrap()
            .into_iter()
            .map(|event| event.payload)
            .collect()
    }

    /// Wait until `there` holds of what is recorded.
    async fn once(&self, there: impl Fn(&DomainEvent) -> bool) {
        while !self.events().iter().any(&there) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn asked(&self, calls: usize) {
        while self.live.bodies().len() < calls {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

fn shell(script: &str) -> (&'static str, Value) {
    (
        "exec",
        json!({ "argv": ["/bin/sh", "-c", script], "timeout_ms": 60_000 }),
    )
}

/// `reply`, long in coming.
fn late(mut reply: Value) -> Value {
    reply[LATE] = json!(true);
    reply
}

/// Where each of `words` first is in `body`, which are there in that order.
fn in_order(body: &Value, words: &[&str]) {
    let text = body.to_string();
    let mut from = 0;
    for word in words {
        let at = text[from..]
            .find(word)
            .unwrap_or_else(|| panic!("{word:?} is out of its place in {text}"));
        from += at;
    }
}

// Spoken to as its command runs, the turn lets that run on and hears at once, after the result it
// was waiting for; what the same answer asked to follow the command is not run beside it; what it
// answers is a message; and the words stay where they were for the rest of the turn.
#[tokio::test]
async fn words_said_as_a_command_runs_are_heard_at_once_and_stay_where_they_were() {
    let mut answer = calling(&[shell("echo looked")]);
    answer["output"].as_array_mut().unwrap().insert(
        0,
        json!({ "type": "message", "id": "m", "role": "assistant", "status": "completed",
                "content": [{ "type": "output_text", "text": "it uses make",
                              "annotations": [] }] }),
    );
    let room = Room::with(vec![
        calling(&[
            shell("echo begun; while [ ! -e go ]; do sleep 0.05; done; echo tests pass"),
            shell("echo > published"),
        ]),
        answer,
        WIRE.text("all of it is done"),
        WIRE.text("and the tests pass"),
    ])
    .await;
    let speak = async {
        room.once(|event| matches!(event, DomainEvent::OperationStarted(_)))
            .await;
        assert!(matches!(
            room.say("which build tool is it?").await,
            Said::ToTurn { waits: false, .. }
        ));
        // Let end only once what it came to can no longer be told beside another result.
        room.asked(3).await;
        std::fs::write(room.live.folder().join("go"), "").unwrap();
    };
    let (outcome, ()) = tokio::join!(room.prompt("run the tests and publish"), speak);
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    let bodies = room.live.bodies();
    assert_eq!(bodies.len(), 4);
    let sent = pairs(WIRE, &bodies[1]);
    assert!(sent[0].3.starts_with("still running"), "{}", sent[0].3);
    assert!(sent[1].3.starts_with("not run"), "{}", sent[1].3);
    in_order(
        &bodies[1],
        &["still running", "not run", "which build tool is it?"],
    );
    in_order(
        &bodies[3],
        &[
            "still running",
            "which build tool is it?",
            "it uses make",
            "all of it is done",
            "has ended",
            "tests pass",
        ],
    );
    // Sent again as it was, after which nothing stands but what came since.
    let input = |body: &Value| body["input"].as_array().unwrap().clone();
    let (second, third) = (input(&bodies[1]), input(&bodies[2]));
    assert_eq!(second[2..], third[2..second.len()]);
    assert_eq!(
        bodies[3]
            .to_string()
            .matches("which build tool is it?")
            .count(),
        1
    );
    let said: Vec<String> = room
        .events()
        .into_iter()
        .filter_map(|event| match event {
            DomainEvent::AssistantMessageCompleted(message) => {
                Some(format!("{:?}", message.content))
            }
            _ => None,
        })
        .collect();
    assert!(said[0].contains("it uses make"), "{said:?}");
}

// Said as the last answer is written, the turn does not end over it: it goes on, the answer
// given as the model's and the words after it. Said once it is over, there is no turn to say it
// to.
#[tokio::test]
async fn a_turn_does_not_end_over_what_it_has_not_heard() {
    let room = Room::with(vec![
        late(WIRE.text("the parser is fixed")),
        WIRE.text("docs too"),
    ])
    .await;
    let speak = async {
        room.asked(1).await;
        room.say("and its docs").await;
    };
    let (outcome, ()) = tokio::join!(room.prompt("fix the parser"), speak);
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    let bodies = room.live.bodies();
    assert_eq!(bodies.len(), 2);
    in_order(&bodies[1], &["the parser is fixed", "and its docs"]);
    let ended = |event: &&DomainEvent| matches!(event, DomainEvent::TurnCompleted(_));
    assert_eq!(room.events().iter().filter(ended).count(), 1);
    assert_eq!(room.say("thanks").await, Said::NobodyWorks);
}

// Told something to hear at once, a turn stops the answer it is writing, which is kept as it is,
// and what it runs, and runs nothing else that the answer asked for.
#[tokio::test]
async fn words_to_be_heard_at_once_stop_what_the_turn_is_writing_and_running() {
    let writing = json!({ STALLS: [
        { "type": "response.output_text.delta", "item_id": "m", "output_index": 0,
          "content_index": 0, "delta": "I will rewrite the parser in" },
    ] });
    let room = Room::with(vec![
        writing,
        calling(&[
            shell("echo begun; sleep 60"),
            shell("echo > published"),
            ("inspect_file", json!({ "path": "notes.txt" })),
        ]),
        WIRE.text("stopped"),
    ])
    .await;
    let mut streamed = room.live.writer.subscribe_transient();
    let speak = async {
        while !matches!(
            streamed.recv().await.unwrap().as_ref(),
            oath_core::event::TransientEvent::ModelTextDelta(_)
        ) {}
        room.tell("no, keep it in Rust", true).await;
        room.once(|event| matches!(event, DomainEvent::OperationStarted(_)))
            .await;
        room.tell("leave it", true).await;
    };
    let began = std::time::Instant::now();
    let (outcome, ()) = tokio::join!(room.prompt("rewrite the parser"), speak);
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    assert!(began.elapsed() < Duration::from_secs(20));
    let bodies = room.live.bodies();
    in_order(
        &bodies[1],
        &[
            "I will rewrite the parser in",
            "cut off where the person spoke",
            "no, keep it in Rust",
        ],
    );
    let sent = pairs(WIRE, &bodies[2]);
    assert!(sent[0].3.contains("The person stopped it"), "{}", sent[0].3);
    for skipped in &sent[1..] {
        assert!(skipped.3.starts_with("not run"), "{}", skipped.3);
    }
    in_order(&bodies[2], &["no, keep it in Rust", "begun", "leave it"]);
    assert!(!room.live.folder().join("published").exists());
    let ends: Vec<_> = room
        .events()
        .into_iter()
        .filter_map(|event| match event {
            DomainEvent::AssistantMessageCompleted(message) => Some(message.cut()),
            _ => None,
        })
        .collect();
    assert_eq!(ends, [Some(oath_core::event::CutBy::PersonSpoke), None]);
}

// Reads that run together end at once too, and those asked for after a call that was ended are
// not run; words that can wait let the commands among them run on.
#[tokio::test]
async fn reads_that_run_together_hear_their_person_as_a_command_alone_does() {
    let slow = |name: &str| {
        let script = format!("echo {name}; while [ ! -e go ]; do sleep 0.05; done");
        (
            "exec",
            json!({ "argv": ["/bin/sh", "-c", script], "timeout_ms": 60_000, "reads_only": true }),
        )
    };
    let read = ("inspect_file", json!({ "path": "notes.txt" }));
    for now in [true, false] {
        let room = Room::with(vec![
            calling(&[slow("one"), slow("two"), read.clone()]),
            calling(&[shell("echo > go")]),
            WIRE.text("done"),
            WIRE.text("done"),
            WIRE.text("done"),
        ])
        .await;
        let speak = async {
            room.once(|event| matches!(event, DomainEvent::OperationStarted(_)))
                .await;
            room.tell("how is it going?", now).await;
        };
        let turn = async {
            tokio::time::timeout(Duration::from_secs(30), room.prompt("look around"))
                .await
                .unwrap()
        };
        let (outcome, ()) = tokio::join!(turn, speak);
        assert_eq!(outcome, LoopOutcome::TurnComplete);
        let sent = pairs(WIRE, &room.live.bodies()[1]);
        let runs_on = |pair: usize| sent[pair].3.starts_with("still running");
        assert_eq!((runs_on(0), runs_on(1)), (!now, !now), "{sent:?}");
        assert!(sent[2].3.contains("the build uses make"), "{sent:?}");
    }
    let room = Room::with(vec![
        calling(&[shell("sleep 60"), read.clone(), read]),
        WIRE.text("done"),
    ])
    .await;
    let speak = async {
        room.once(|event| matches!(event, DomainEvent::OperationStarted(_)))
            .await;
        room.tell("stop", true).await;
    };
    let (outcome, ()) = tokio::join!(room.prompt("look around"), speak);
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    for skipped in &pairs(WIRE, &room.live.bodies()[1])[1..] {
        assert!(skipped.3.starts_with("not run"), "{}", skipped.3);
    }
}

// Each thing a turn never answered is answered in its order, though the turn that answers the
// first waits in between, or its host stops it; and one its person had since asked past is not.
#[tokio::test]
async fn nothing_left_unanswered_is_forgotten_by_a_wait() {
    let refused = json!({ "id": "r", "object": "response", "status": "completed",
        "output": [{ "type": "nobody_knows" }], "usage": { "input_tokens": 1, "output_tokens": 1 } });
    let room = Room::with(vec![
        late(refused),
        calling(&[("person_ask", json!({ "question": "Which docs?" }))]),
        WIRE.text("the first is done"),
        WIRE.text("and the second"),
        WIRE.text("hello"),
    ])
    .await;
    let speak = async {
        room.asked(1).await;
        room.say("and its docs").await;
        room.say("and its tests").await;
    };
    let (outcome, ()) = tokio::join!(room.prompt("fix the parser"), speak);
    assert_eq!(outcome, LoopOutcome::Waiting, "the first asks something");
    assert_eq!(room.prompt("all of them").await, LoopOutcome::TurnComplete);
    let bodies = room.live.bodies();
    assert_eq!(bodies.len(), 4);
    let asked = |body: &Value| {
        let text = WIRE.user_input(body);
        let from = text.rfind("<current_user").unwrap();
        text[from..].to_owned()
    };
    assert!(asked(&bodies[1]).contains("and its docs"));
    assert!(asked(&bodies[3]).contains("and its tests"));
    assert_eq!(room.prompt("thanks").await, LoopOutcome::TurnComplete);
    assert_eq!(room.live.bodies().len(), 5, "nothing is answered twice");
}

// What its person takes back before a turn is given it is given to none and stands in no
// conversation, and what they said beside it is; taken back once a turn answers it, that turn is the
// one to stop, unless it is at something else they said too.
#[tokio::test]
async fn words_taken_back_are_given_to_no_turn_and_answered_by_none() {
    let room = Room::with(vec![
        late(WIRE.tool_call()),
        WIRE.text("the tests too"),
        WIRE.text("hello"),
    ])
    .await;
    let speak = async {
        room.asked(1).await;
        let docs = room.said_at("and its docs").await;
        room.say("and its tests").await;
        assert_eq!(room.take_back(docs), None);
        assert_eq!(room.take_back(docs), None, "again it is nothing more");
    };
    let (outcome, ()) = tokio::join!(room.prompt("fix the parser"), speak);
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    assert_eq!(room.prompt("thanks").await, LoopOutcome::TurnComplete);
    let bodies = room.live.bodies();
    assert_eq!(bodies.len(), 3, "none was begun for them");
    for body in &bodies[1..] {
        in_order(body, &["fix the parser", "and its tests"]);
        assert!(!body.to_string().contains("and its docs"), "{body}");
    }
    let heard = room.events().into_iter().find_map(|event| match event {
        DomainEvent::TurnMessageHeard(heard) => Some(heard.messages.len()),
        _ => None,
    });
    assert_eq!(heard, Some(1));
    let nowhere = oath_core::event::GlobalSeq::new(1);
    let rt = &room.live.rt;
    assert!(rt.take_back(room.person, room.session, nowhere).is_err());
}

// Taken back as a turn was about to record that its model has them, words are not given to it, and
// what was said since is; the count of what it has not heard stays right.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn words_taken_back_as_they_are_heard_are_not_and_the_turn_goes_on() {
    let replies = ["one", "two", "three"].map(|text| WIRE.text(text));
    let first_reply = late(WIRE.tool_call());
    let room = Room::with([first_reply].into_iter().chain(replies).collect()).await;
    let room = std::sync::Arc::new(room);
    let works = tokio::spawn({
        let room = std::sync::Arc::clone(&room);
        async move { room.prompt("fix the parser").await }
    });
    room.asked(1).await;
    let docs = room.said_at("and its docs").await;
    let (turn_id, message) = {
        let events = oath_store::SqliteEventStore::from_writer(&room.live.writer);
        let all = events.read(&oath_store::EventQuery::for_session(room.session));
        (all.unwrap().iter())
            .find_map(|event| match &event.payload {
                DomainEvent::TurnMessageReceived(said) => Some((said.turn_id, event.id)),
                _ => None,
            })
            .unwrap()
    };
    room.take_back(docs);
    room.say("and its tests").await;
    let heard = oath_core::event::NewEvent::builder(
        oath_core::event::StreamRef::turn(turn_id),
        oath_core::Clock::now(&*room.live.clock),
        DomainEvent::TurnMessageHeard(oath_core::event::TurnMessageHeard {
            turn_id,
            messages: vec![message],
            after: None,
        }),
    )
    .session(room.session)
    .turn(turn_id)
    .build();
    let hears = oath_store::StateMutation::HearInTurn {
        turn_id,
        messages: vec![message],
    };
    let refused = room.live.writer.commit(heard, vec![hears]).unwrap_err();
    assert!(matches!(refused, oath_store::StoreError::TakenBack(of) if of == message));
    room.say("and its changelog").await;
    assert_eq!(works.await.unwrap(), LoopOutcome::TurnComplete);
    let last = room.live.bodies().last().unwrap().clone();
    in_order(&last, &["and its tests", "and its changelog"]);
    assert!(!last.to_string().contains("and its docs"));
}

// What is asked to be remembered in words that are taken back is not, and in words that a turn was
// given it is, once.
#[tokio::test]
async fn what_was_taken_back_is_not_remembered() {
    let room = Room::with(vec![
        late(WIRE.tool_call()),
        WIRE.text("done"),
        WIRE.text("with ada"),
        WIRE.text("with ada, still"),
    ])
    .await;
    let speak = async {
        room.asked(1).await;
        let zanzibar = "remember everywhere that the parser is deployed with zanzibar";
        let at = room.said_at(zanzibar).await;
        assert_eq!(room.take_back(at), None);
        room.say("remember everywhere that the parser is owned by ada")
            .await;
    };
    let (outcome, ()) = tokio::join!(room.prompt("fix the parser"), speak);
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    for asked in ["who owns the parser?", "are you sure?"] {
        assert_eq!(room.prompt(asked).await, LoopOutcome::TurnComplete);
    }
    for body in room.live.bodies() {
        assert!(!body.to_string().contains("zanzibar"), "{body}");
    }
    let proposed = |event: &DomainEvent| matches!(event, DomainEvent::MemoryProposalCreated(_));
    assert_eq!(
        room.events().iter().filter(|event| proposed(event)).count(),
        1
    );
}

// Left over by a turn that ended without reading them, words that are taken back are passed over, and
// those after them are answered; where a turn is at them already it is told which, and the rest is
// answered once that has been stopped.
#[tokio::test]
async fn what_was_said_beside_words_taken_back_is_answered_all_the_same() {
    let refused = || {
        json!({ "id": "r", "object": "response", "status": "completed",
                "output": [{ "type": "nobody_knows" }],
                "usage": { "input_tokens": 1, "output_tokens": 1 } })
    };
    let asked = |body: &Value| {
        let text = WIRE.user_input(body);
        text[text.rfind("<current_user").unwrap()..].to_owned()
    };
    let room = Room::with(vec![late(refused()), WIRE.text("the tests too")]).await;
    let speak = async {
        room.asked(1).await;
        let docs = room.said_at("and its docs").await;
        room.say("and its tests").await;
        room.take_back(docs);
    };
    let (outcome, ()) = tokio::join!(room.prompt("fix the parser"), speak);
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    let bodies = room.live.bodies();
    assert_eq!(bodies.len(), 2);
    assert!(asked(&bodies[1]).contains("and its tests"));

    let room = Room::with(vec![
        late(refused()),
        late(WIRE.text("never read")),
        WIRE.text("the tests too"),
        WIRE.text("the changelog too"),
    ])
    .await;
    let cancellation = Cancellation::new();
    let speak = async {
        room.asked(1).await;
        let docs = room.said_at("and its docs").await;
        room.say("and its tests").await;
        room.asked(2).await;
        assert!(room.take_back(docs).is_some(), "a turn answers them");
        cancellation.cancel();
        // Said as that is being stopped, it is no more lost than what was said before.
        let said = room.say("and its changelog").await;
        assert!(matches!(said, Said::ToTurn { .. }), "{said:?}");
    };
    let prompted = room.stoppable("fix the parser", cancellation.clone());
    let (outcome, ()) = tokio::join!(prompted, speak);
    assert_eq!(outcome, LoopOutcome::Cancelled);
    let rest = (room.live.rt).answer_the_rest(room.session, Cancellation::new());
    let rest = rest.await.unwrap().expect("something was left");
    assert_eq!(rest.outcome, LoopOutcome::TurnComplete);
    let bodies = room.live.bodies();
    assert_eq!(bodies.len(), 4);
    assert!(asked(&bodies[2]).contains("and its tests"));
    assert!(asked(&bodies[3]).contains("and its changelog"));
}

// What a turn heard before it waited stands in its place once it goes on, and is not said again.
#[tokio::test]
async fn a_turn_that_waited_still_holds_what_it_had_heard() {
    let room = Room::with(vec![
        late(WIRE.tool_call()),
        calling(&[("person_ask", json!({ "question": "Which branch?" }))]),
        WIRE.text("dev it is"),
    ])
    .await;
    let speak = async {
        room.asked(1).await;
        room.say("and its docs").await;
    };
    let (outcome, ()) = tokio::join!(room.prompt("fix the parser"), speak);
    assert_eq!(outcome, LoopOutcome::Waiting);
    assert_eq!(room.prompt("dev").await, LoopOutcome::TurnComplete);
    let bodies = room.live.bodies();
    in_order(&bodies[1], &["the build uses make", "and its docs"]);
    in_order(
        &bodies[2],
        &[
            "the build uses make",
            "and its docs",
            "Which branch?",
            "dev",
        ],
    );
    assert_eq!(bodies[2].to_string().matches("and its docs").count(), 1);
    assert_eq!(room.cites(), "and its docs");
    // The next turn reads both where they were said.
    let live = &room.live;
    let said = oath_runtime::situation::transcript_tail(
        &oath_store::SqliteEventStore::from_writer(&live.writer),
        room.session,
        None,
    )
    .unwrap();
    let words: Vec<&str> = said.iter().map(|entry| entry.text.as_str()).collect();
    assert_eq!(words, ["fix the parser", "and its docs", "dev it is"]);
}

// A turn that fails before it heard something leaves it to the next, which begins by itself and is
// asked it; and one its person stopped leaves it in the session's record, where the next prompt's
// turn reads it in its place.
#[tokio::test]
async fn what_a_turn_never_heard_is_not_lost() {
    let refused = json!({ "id": "r", "object": "response", "status": "completed",
        "output": [{ "type": "nobody_knows" }], "usage": { "input_tokens": 1, "output_tokens": 1 } });
    let room = Room::with(vec![late(refused), WIRE.text("docs too")]).await;
    let speak = async {
        room.asked(1).await;
        room.say("and its docs").await;
    };
    let (outcome, ()) = tokio::join!(room.prompt("fix the parser"), speak);
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    let bodies = room.live.bodies();
    assert_eq!(bodies.len(), 2);
    assert!(WIRE.user_input(&bodies[1]).contains("and its docs"));
    assert!(WIRE.user_input(&bodies[1]).contains("fix the parser"));

    let room = Room::with(vec![late(WIRE.text("never read")), WIRE.text("hello")]).await;
    let cancellation = Cancellation::new();
    let speak = async {
        room.asked(1).await;
        room.say("and its docs").await;
        cancellation.cancel();
    };
    let (outcome, ()) = tokio::join!(
        room.stoppable("fix the parser", cancellation.clone()),
        speak
    );
    assert_eq!(outcome, LoopOutcome::Cancelled);
    assert_eq!(room.live.bodies().len(), 1, "its person stopped it");
    assert_eq!(room.cites(), "fix the parser", "it never heard the rest");
    assert_eq!(room.prompt("start again").await, LoopOutcome::TurnComplete);
    in_order(
        &room.live.bodies()[1],
        &["fix the parser", "and its docs", "start again"],
    );
}

// Stopped by its host rather than its person, a turn is gone on with as what it was asked and then
// what was said to it, and not as the last thing said alone.
#[tokio::test]
async fn a_turn_its_host_stopped_goes_on_with_what_it_was_asked_and_what_was_said_since() {
    let room = Room::with(vec![late(WIRE.text("never read")), WIRE.text("both done")]).await;
    let cancellation = Cancellation::new();
    let speak = async {
        room.asked(1).await;
        room.say("and its docs").await;
        cancellation.interrupt();
    };
    let (outcome, ()) = tokio::join!(
        room.stoppable("fix the parser", cancellation.clone()),
        speak
    );
    assert_eq!(outcome, LoopOutcome::Interrupted);
    let went_on = room
        .live
        .rt
        .resume(room.session, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        went_on.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        went_on.failure
    );
    in_order(
        &room.live.bodies()[1],
        &["fix the parser", "they said", "and its docs"],
    );
}

// Asked something, a turn takes what its person says next for the answer, before it waits for one
// as well as after; and one that waits for a process stops waiting to hear them.
#[tokio::test]
async fn words_answer_what_was_asked_and_end_a_wait() {
    let room = Room::with(vec![
        calling(&[
            ("person_ask", json!({ "question": "Which branch?" })),
            shell("while [ ! -e go ]; do sleep 0.05; done"),
        ]),
        WIRE.text("dev it is"),
    ])
    .await;
    let speak = async {
        room.once(|event| matches!(event, DomainEvent::PersonQuestionAsked(_)))
            .await;
        assert_eq!(room.say("dev").await, Said::Answered { waits: false });
        std::fs::write(room.live.folder().join("go"), "").unwrap();
    };
    let (outcome, ()) = tokio::join!(room.prompt("open the pull request"), speak);
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    let sent = pairs(WIRE, &room.live.bodies()[1]);
    assert!(sent.iter().any(|pair| pair.3.contains("dev")), "{sent:?}");

    let room = Room::with(vec![
        calling(&[("process_start", json!({ "argv": ["/bin/sleep", "60"] }))]),
        calling(&[("process_wait", json!({ "process_ids": [STARTED] }))]),
        WIRE.text("it still runs"),
    ])
    .await;
    assert_eq!(room.prompt("start it and wait").await, LoopOutcome::Waiting);
    assert!(matches!(
        room.say("how is it?").await,
        Said::ToTurn { waits: true, .. }
    ));
    let went_on = room
        .live
        .rt
        .resume(room.session, Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        went_on.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        went_on.failure
    );
    in_order(
        &room.live.bodies()[2],
        &["is Running", "said this while you worked", "how is it?"],
    );
}

fn scripted(turn: &Value) -> Value {
    json!({ "kind": "RESPOND", "finish_reason": "STOP", "items": [turn] })
}

fn scripted_call(name: &str, arguments: &Value) -> Value {
    json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL",
            "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                        "arguments": arguments.to_string() }] })
}

// A turn waiting for its worker hears its person at once, though the worker is in the middle of a
// command: that goes on beside it, and the turn joins its worker again once it has answered. It is
// so whether the turn asked to wait or the host has it wait at its end.
#[tokio::test]
async fn a_turn_waiting_for_its_worker_hears_its_person_while_the_worker_works() {
    let text = |words: &str| scripted(&json!({ "kind": "ASSISTANT_TEXT", "text": words }));
    for asked_to_wait in [true, false] {
        let lab = crate::message_wakeups::Lab::new();
        let mut turns = vec![scripted_call(
            "agents.delegate",
            &json!({ "profile": "implementer", "objective": "wait a moment" }),
        )];
        turns.push(if asked_to_wait {
            scripted_call("agents.join", &json!({}))
        } else {
            text("I gave it to a worker")
        });
        // What it writes beside its next call, as a model whose words come apart from its answer
        // gives it, is a message to its person, who had asked.
        let mut answers = text("still at it");
        if asked_to_wait {
            answers = scripted_call("agents.join", &json!({}));
            let said = json!({ "kind": "PROGRESS", "text": "still at it" });
            answers["items"].as_array_mut().unwrap().insert(0, said);
        }
        turns.extend([
            scripted_call(
                "exec",
                &json!({ "argv": ["/bin/sleep", "3"], "timeout_ms": 60_000 }),
            ),
            answers,
            // The worker's, whose command has ended, and then the turn's.
            text("I waited"),
            text("it is done"),
            text("it is done"),
        ]);
        let host = lab.host_with(&turns, None);
        let session = host.create_session("understand add").await.unwrap();
        let person = oath_store::repository::session::get(&lab.db.reader().unwrap(), session)
            .unwrap()
            .unwrap()
            .principal_id;
        let place = |found: &dyn Fn(&DomainEvent) -> bool| {
            lab.events(session)
                .iter()
                .position(|event| found(&event.payload))
        };
        let begun = |event: &DomainEvent| matches!(event, DomainEvent::OperationStarted(started) if started.kind == "exec");
        let speak = async {
            while place(&begun).is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let said = host
                .say(person, session, "any luck?", Vec::new(), None, false)
                .await;
            assert!(matches!(said.unwrap(), Said::ToTurn { waits: true, .. }));
        };
        let (outcome, ()) =
            tokio::join!(host.prompt(session, "find add", Cancellation::new()), speak);
        assert_eq!(
            outcome.unwrap().outcome,
            LoopOutcome::TurnComplete,
            "{asked_to_wait}"
        );
        let answered = place(&|event| {
            matches!(event, DomainEvent::AssistantMessageCompleted(message)
                if format!("{:?}", message.content).contains("still at it")
                    && message.progress_of.is_some() == asked_to_wait)
        });
        let events = lab.events(session);
        let command = events
            .iter()
            .find_map(|event| match &event.payload {
                DomainEvent::OperationStarted(started) if started.kind == "exec" => {
                    Some(started.operation_id)
                }
                _ => None,
            })
            .unwrap();
        let ended = place(
            &|event| matches!(event, DomainEvent::OperationCompleted(done) if done.operation_id == command),
        );
        assert!(answered.unwrap() < ended.unwrap(), "{asked_to_wait}");
        let over = place(&|event| matches!(event, DomainEvent::AgentEnded(_)));
        assert!(ended < over);
    }
}
