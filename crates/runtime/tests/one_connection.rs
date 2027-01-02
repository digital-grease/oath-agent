//! A turn's calls to OpenAI over one connection: each says only what is new, whatever its server
//! may not hold is said whole, and nothing is lost with the connection.

use std::sync::Arc;

use oath_core::event::DomainEvent;
use oath_core::session::LoopOutcome;
use oath_runtime::{Cancellation, SessionRuntime as _, TurnOutcome};
use oath_store::EventStore as _;
use serde_json::{Value, json};

use crate::prompt_prefix::{Live, Wire};

#[path = "../../inference/tests/support/speaking.rs"]
#[allow(dead_code)]
mod speaking;

use speaking::{Does, Heard, Speaking, calls, says};

/// A runtime that keeps a connection to `server`, or as `connection` says.
fn live(server: &Speaking, connection: &str) -> Live {
    let deployment = format!(
        "{}connection = \"{connection}\"\nreasoning = [\"LOW\", \"MEDIUM\", \"HIGH\"]\n",
        Wire::Responses.deployment(&server.url)
    );
    Live::against(&deployment, Arc::default(), false)
}

async fn turn(live: &Live) -> TurnOutcome {
    let session = live.rt.create_session("read the notes").await.unwrap();
    live.rt
        .prompt(session, "read the notes", Cancellation::new())
        .await
        .unwrap()
}

fn input(heard: &Heard) -> &Vec<Value> {
    heard.body["input"].as_array().unwrap()
}

fn reads(call_id: &str) -> Value {
    calls(call_id, "inspect_file", &json!({ "path": "notes.txt" }))
}

/// What its model thought before the call that follows, sealed.
fn thinks(id: &str) -> Value {
    json!({ "type": "reasoning", "id": id, "summary": [], "encrypted_content": format!("{id}'s"),
            "status": "completed" })
}

fn searches(call_id: &str) -> Value {
    calls(call_id, "inspect_search", &json!({ "query": "make" }))
}

// Every call of a turn goes over one connection, the first whole and each after it with what is
// new alone, its results named as the server named the calls; the connection ends with the turn,
// and the next turn makes its own and says all again.
#[tokio::test]
async fn a_turns_calls_go_over_one_connection_each_saying_what_is_new() {
    let server = Speaking::start(
        vec![
            Does::Answers(vec![
                thinks("rs_a"),
                says("looking"),
                reads("call_a"),
                searches("call_b"),
            ]),
            Does::Answers(vec![thinks("rs_c"), searches("call_c")]),
            Does::Answers(vec![thinks("rs_d"), says("it uses make")]),
            Does::Answers(vec![says("hello")]),
        ],
        true,
    )
    .await;
    let live = live(&server, "websocket");
    let session = live.rt.create_session("read the notes").await.unwrap();
    for words in ["read the notes", "thanks"] {
        let outcome = live
            .rt
            .prompt(session, words, Cancellation::new())
            .await
            .unwrap();
        assert_eq!(
            outcome.outcome,
            LoopOutcome::TurnComplete,
            "{:?}",
            outcome.failure
        );
        tokio::time::timeout(std::time::Duration::from_secs(10), server.is_left())
            .await
            .expect("its connection ended with it");
    }
    let heard = server.heard();
    let over: Vec<_> = heard.iter().map(|one| one.over).collect();
    assert_eq!(over, [Some(1), Some(1), Some(1), Some(2)]);
    assert!(heard[0].body.get("previous_response_id").is_none());
    assert_eq!(heard[0].body["store"], false);
    assert!(heard[0].body["reasoning"]["effort"].is_string());
    assert!(heard[0].body.get("stream").is_none(), "{}", heard[0].body);
    assert_eq!(heard[1].body["previous_response_id"], "resp_1");
    assert_eq!(heard[2].body["previous_response_id"], "resp_2");
    assert!(heard[1].body["tools"].is_array(), "said with each");
    let answered = |one: &Heard| -> Vec<String> {
        input(one)
            .iter()
            .map(|item| {
                assert_eq!(item["type"], "function_call_output", "{item}");
                item["call_id"].as_str().unwrap().to_owned()
            })
            .collect()
    };
    assert_eq!(answered(&heard[1]), ["call_a", "call_b"]);
    assert!(
        input(&heard[1])[0]["output"]
            .as_str()
            .unwrap()
            .contains("the build uses make")
    );
    assert_eq!(answered(&heard[2]), ["call_c"]);
    assert!(heard[3].body.get("previous_response_id").is_none());
    assert!(heard[3].body.to_string().contains("it uses make"));
}

// A server that no longer holds the last answer is told all again on the same connection, and
// the turn never knows; one that refuses a call is read as one that refuses a request, and the
// connection goes on.
#[tokio::test]
async fn what_the_server_does_not_hold_is_said_whole() {
    let server = Speaking::start(
        vec![
            Does::Answers(vec![reads("call_a")]),
            Does::Forgets(vec![searches("call_b")]),
            Does::Refuses(503, "server_is_overloaded"),
            Does::Answers(vec![says("it uses make")]),
        ],
        true,
    )
    .await;
    let live = live(&server, "websocket");
    let outcome = turn(&live).await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    let heard = server.heard();
    assert!(heard.iter().all(|one| one.over == Some(1)), "{heard:?}");
    let continued: Vec<bool> = heard
        .iter()
        .map(|one| one.body.get("previous_response_id").is_some())
        .collect();
    // Continued and not found, then whole; continued and refused, then whole.
    assert_eq!(continued, [false, true, false, true, false]);
    let whole = &heard[4];
    assert_eq!(
        whole
            .body
            .to_string()
            .matches("function_call_output")
            .count(),
        2
    );
}

// What a server says of itself before it answers is no part of an answer: a setting it refuses
// after that is left out and the call made again, as a request's is, and the turn never knows. An
// answer that fails once it has begun says why, in the server's words.
#[tokio::test]
async fn a_refusal_after_what_a_server_says_of_itself_is_still_a_refusal() {
    let refused = "prompt_cache_breakpoint is not supported on this model";
    let server = Speaking::start(
        vec![
            Does::Refuses(400, refused),
            Does::Answers(vec![reads("call_a")]),
            Does::Answers(vec![says("it uses make")]),
        ],
        true,
    )
    .await;
    let outcome = turn(&live(&server, "websocket")).await;
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    let heard = server.heard();
    assert!(heard.iter().all(|one| one.over == Some(1)), "{heard:?}");
    let marked: Vec<bool> = heard
        .iter()
        .map(|one| one.body.to_string().contains("prompt_cache_breakpoint"))
        .collect();
    assert_eq!(marked, [true, false, false]);

    let server = Speaking::start(vec![Does::Fails(400, "no_code_oath_knows")], true).await;
    let outcome = turn(&live(&server, "websocket")).await;
    let failure = format!("{:?}", outcome.failure);
    assert!(failure.contains("it cannot go on"), "{failure}");
    assert!(
        failure.contains("refused the request as malformed"),
        "{failure}"
    );
}

// Lost with a call sent, the connection may have cost what the call was admitted, and the turn
// goes on by requests, saying again what the server did with its pictures; one that cannot be had
// costs nothing, and is not asked for again; and none is asked for where the deployment says so.
#[tokio::test]
async fn a_connection_lost_or_not_to_be_had_leaves_requests() {
    for (does, connects, ways, billed) in [
        (
            Does::HangsUp,
            true,
            vec![Some(1), Some(1), None, None],
            true,
        ),
        (
            Does::BreaksOff("half of it"),
            true,
            vec![Some(1), Some(1), None, None],
            true,
        ),
    ] {
        let server = Speaking::start(
            vec![
                Does::Answers(vec![reads("call_a")]),
                does,
                Does::Answers(vec![searches("call_b")]),
                Does::Answers(vec![says("it uses make")]),
            ],
            connects,
        )
        .await;
        let live = live(&server, "websocket");
        let outcome = turn(&live).await;
        assert_eq!(
            outcome.outcome,
            LoopOutcome::TurnComplete,
            "{:?}",
            outcome.failure
        );
        let heard = server.heard();
        assert_eq!(heard.iter().map(|one| one.over).collect::<Vec<_>>(), ways);
        for request in &heard[2..] {
            assert!(request.body.get("previous_response_id").is_none());
            assert_eq!(request.body["stream"], true);
            assert_eq!(request.body["image"]["context_compression"], "enabled");
        }
        let events = oath_store::SqliteEventStore::from_writer(&live.writer)
            .read(&oath_store::EventQuery::after(
                oath_core::event::GlobalSeq::new(0),
            ))
            .unwrap();
        let may_have_cost = events.iter().any(|event| {
            matches!(&event.payload, DomainEvent::InferenceInvocationCompleted(ended)
                if ended.billing == Some(oath_core::inference::Billing::AtMost))
        });
        assert_eq!(may_have_cost, billed);
    }
    for (connection, connects) in [("websocket", false), ("http", true)] {
        let server = Speaking::start(
            vec![
                Does::Answers(vec![reads("call_a")]),
                Does::Answers(vec![says("it uses make")]),
            ],
            connects,
        )
        .await;
        let live = live(&server, connection);
        let outcome = turn(&live).await;
        assert_eq!(
            outcome.outcome,
            LoopOutcome::TurnComplete,
            "{:?}",
            outcome.failure
        );
        assert!(server.heard().iter().all(|one| one.over.is_none()));
    }
}
