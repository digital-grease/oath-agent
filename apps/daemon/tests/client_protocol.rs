//! Contract tests.
//!
//! The design lists what a client protocol implementation has to be checked
//! against. Each test below is named for one of its rows. Two rows are answered
//! elsewhere: `schema generation` by the drift check `oath schema check` runs in
//! CI, and `approval` by the tests of a person's acts about authority, which
//! answer one over the socket.

use crate::common;

use std::sync::Arc;

use common::Harness;
use oath_protocol::command::{
    Request, Response, SessionAttachParams, SessionCreateParams, SessionDetachParams,
    SessionPromptParams,
};
use oath_protocol::cursor::EventCursor;
use oath_protocol::envelope::ServerCapability;
use oath_protocol::error::ProtocolErrorCode;

/// A cursor's ledger position.
///
/// The conversion reserves for the server. A test runs beside the server and
/// may make it; a client may not, which is why `EventCursor` offers no ordering
/// and no accessor.
fn position(cursor: EventCursor) -> u64 {
    cursor
        .to_global_seq()
        .map_or(0, oath_core::event::GlobalSeq::get)
}

/// Create a session and return its id.
async fn create(client: &oath_protocol::Client, objective: &str) -> oath_core::ids::SessionId {
    match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: objective.to_owned(),
            workspace: None,
        }))
        .await
        .expect("create a session")
    {
        Response::SessionCreate(result) => result.session.session_id,
        other => panic!("unexpected response {other:?}"),
    }
}

async fn attach(
    client: &oath_protocol::Client,
    session_id: oath_core::ids::SessionId,
    cursor: Option<EventCursor>,
) -> oath_protocol::command::SessionAttachResult {
    match client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor,
        }))
        .await
        .expect("attach")
    {
        Response::SessionAttach(result) => *result,
        other => panic!("unexpected response {other:?}"),
    }
}

async fn prompt(
    client: &oath_protocol::Client,
    session_id: oath_core::ids::SessionId,
    text: &str,
) -> EventCursor {
    match client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: text.to_owned(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .expect("prompt")
    {
        Response::SessionPrompt(result) => result.cursor,
        other => panic!("unexpected response {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_negotiates_before_anything_else() {
    // Every connection negotiates protocol major, minor, and capabilities.
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;

    let negotiated = client.negotiated();
    assert_eq!(
        negotiated.protocol,
        oath_protocol::envelope::ProtocolVersion::CURRENT
    );
    assert!(
        negotiated
            .capabilities
            .contains(&ServerCapability::EventReplay),
        "a server that can replay says so, because the protocol lets a client rely on it"
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_protocol_major_is_refused_rather_than_half_served() {
    // Unknown required semantics cause negotiation failure. A client on a
    // different major is not partially understood.
    let harness = Harness::start().await;
    let response = harness.raw_call("session.list", 2).await;
    let error = response.error.expect("a mismatch is an error");
    assert_eq!(error.code, ProtocolErrorCode::ProtocolMismatch);
    assert!(response.result.is_none(), "never both");
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_declared_but_unserved_method_is_not_implemented_rather_than_unknown() {
    // The two are different failures. `trace.inspect` is in this protocol's
    // vocabulary and not in this build, which is capability information.
    // (`session.fork` was the example served it.)
    let harness = Harness::start().await;
    let response = harness.raw_call("trace.inspect", 1).await;
    let error = response.error.expect("an unserved method is an error");
    assert_eq!(error.code, ProtocolErrorCode::NotImplemented);
    assert!(
        error.message.contains("trace.inspect"),
        "a client probing for a feature is told which method it asked about"
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kernel_restart_is_served_and_names_the_session_it_restarts() {
    // Served, so a request without the session it restarts is an invalid
    // one, never a method this build has not implemented.
    let harness = Harness::start().await;
    let response = harness.raw_call("kernel.restart", 1).await;
    let error = response
        .error
        .expect("a restart naming no session is refused");
    assert_eq!(error.code, ProtocolErrorCode::InvalidRequest);
    assert!(
        error.message.contains("kernel.restart"),
        "{}",
        error.message
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_that_skipped_the_handshake_is_not_served() {
    // Every connection negotiates. Echoing a major on each frame is not
    // negotiation — it never establishes the minor and never exchanges
    // capabilities — so a client that went straight to a command has agreed
    // nothing with the host.
    let harness = Harness::start().await;
    let answered = harness
        .raw(serde_json::json!({
            "protocol": 1,
            "id": "cmd_straight_in",
            "method": "session.list",
            "params": {},
        }))
        .await
        .expect("the server answered");
    let error = answered
        .error
        .expect("an unnegotiated connection is refused");
    assert_eq!(error.code, ProtocolErrorCode::ProtocolMismatch);
    assert!(
        error.message.contains("connection.hello"),
        "{}",
        error.message
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_method_outside_the_vocabulary_is_answered_rather_than_disconnected() {
    // `UnknownMethod` means "not in this protocol version at all", and it is
    // the contrast `NotImplemented` is defined against. Closing the socket
    // communicates neither, and leaves a client probing for a feature with no
    // connection and no answer.
    let harness = Harness::start().await;
    let answered = harness
        .raw(serde_json::json!({
            "protocol": 1,
            "id": "cmd_probe",
            // Not declared by any milestone: `memory.forget` was this probe
            // declared it.
            "method": "memory.expand",
            "params": {},
        }))
        .await
        .expect("the server answered instead of hanging up");
    let error = answered.error.expect("an unknown method is an error");
    assert_eq!(error.code, ProtocolErrorCode::UnknownMethod);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_the_host_cannot_describe_is_still_answered() {
    // An error message quotes what the client sent, so a long enough method name
    // makes the *answer* too large for the transport. A dropped answer on a
    // healthy connection is the worst outcome available: no request timeout, so
    // the client waits for that id forever.
    let harness = Harness::start().await;
    let enormous = "m".repeat(oath_protocol::transport::MAX_FRAME_BYTES - 500);
    let answered = harness
        .raw(serde_json::json!({
            "protocol": 1,
            "id": "cmd_enormous",
            "method": enormous,
            "params": {},
        }))
        .await
        .expect("the server answered rather than dropping the frame");
    let error = answered.error.expect("an unknown method is an error");
    assert_eq!(error.code, ProtocolErrorCode::UnknownMethod);
    assert!(
        error.message.len() < 4_000,
        "and the answer is a size the transport can carry: {} bytes",
        error.message.len()
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_at_an_unservable_version_is_told_that_and_not_that_the_host_is_busy() {
    // The envelope-level check catches a wrong major; this is the negotiation
    // itself, where a client at a newer minor is refused. Reporting it as
    // SESSION_UNAVAILABLE would tell the client to retry later, which will never
    // help.
    let harness = Harness::start().await;
    let answered = harness
        .raw(serde_json::json!({
            "protocol": 1,
            "id": "cmd_hello",
            "method": "connection.hello",
            "params": {
                "protocol": { "major": 1, "minor": 99 },
                "client_name": "from the future",
                "capabilities": [],
            },
        }))
        .await
        .expect("the server answered");
    let error = answered.error.expect("an unservable version is an error");
    assert_eq!(error.code, ProtocolErrorCode::ProtocolMismatch);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_cannot_name_the_principal_its_work_runs_under() {
    // Authority comes from a grant, never from a request. A `0600` socket says
    // which *user* may connect and nothing about which principal a connection
    // may act as, so until there is a peer identity to check a name against, a
    // named principal is refused rather than honoured.
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let first = create(&client, "mint a principal").await;

    let reader = harness
        .daemon
        .runtime()
        .snapshot(first)
        .await
        .expect("read");
    let existing = reader.session.principal_id;

    let refused = client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: Some(existing),
            objective: "borrow someone else's authority".to_owned(),
            workspace: None,
        }))
        .await
        .expect_err("naming a principal is refused");
    assert!(
        matches!(
            refused,
            oath_protocol::ClientError::Server(ref error)
                if error.code == ProtocolErrorCode::UnauthorizedClient
        ),
        "got {refused:?}"
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_that_is_winding_down_starts_no_new_work() {
    // First step. Breaking the accept loop stops new *connections*; an
    // established one could still ask for a turn and get one on a daemon that
    // was about to exit underneath it.
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = create(&client, "stop cleanly").await;

    harness.shutdown.trigger();
    let refused = client
        .call(Request::SessionPrompt(
            oath_protocol::command::SessionPromptParams {
                session_id,
                text: "one more thing".to_owned(),
                attachments: Vec::new(),
                integration_prompt: None,
                intent: None,
            },
        ))
        .await
        .expect_err("a shutting-down host takes no new work");
    assert!(
        matches!(
            refused,
            oath_protocol::ClientError::Server(ref error)
                if error.code == ProtocolErrorCode::SessionUnavailable
        ),
        "got {refused:?}"
    );
    harness.stop().await;
}

// A host winding down starts no restore, which writes the folder, archives a
// session and forks it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_that_is_winding_down_starts_no_restore() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = create(&client, "stop cleanly").await;
    harness.shutdown.trigger();
    let refused = client
        .call(Request::SessionUndo(
            oath_protocol::command::SessionUndoParams {
                session_id,
                target: oath_protocol::dto::UndoTarget::Turn(oath_core::ids::TurnId::generate()),
                overwrite: Vec::new(),
                include: Vec::new(),
                leave: Vec::new(),
                diff: false,
                plan: Some(format!("blake3:{}", "0".repeat(64))),
            },
        ))
        .await
        .expect_err("a shutting-down host starts no restore");
    assert!(
        matches!(
            refused,
            oath_protocol::ClientError::Server(ref error)
                if error.code == ProtocolErrorCode::SessionUnavailable
        ),
        "got {refused:?}"
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn creating_a_session_and_attaching_yields_a_snapshot() {
    // Attach always returns a snapshot. It is not "snapshot or replay".
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = create(&client, "hold a conversation").await;

    let attached = attach(&client, session_id, None).await;
    assert_eq!(attached.snapshot.session.session_id, session_id);
    assert_eq!(
        attached
            .snapshot
            .root_task
            .as_ref()
            .expect("a session has a root task")
            .objective,
        "hold a conversation"
    );
    assert!(
        // Compared as a ledger position: a cursor is opaque on the wire and
        // offers no ordering, which is point. A test is host-side and may make
        // the conversion the server makes.
        position(attached.snapshot.cursor) > 0,
        "a created session already has durable history"
    );
    assert!(
        !attached.replay_available,
        "a client attaching with no cursor has nothing to replay"
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_completed_turn_reaches_an_attached_client_as_durable_frames() {
    // Completed items emit durable completion events. A durable frame carries a
    // cursor, which is what makes it replayable.
    let harness = Harness::start().await;
    let (client, mut events) = harness.client().await;
    let session_id = create(&client, "answer once").await;
    attach(&client, session_id, None).await;

    prompt(&client, session_id, "say something").await;

    // The answer, then the turn that produced it, in the order the ledger holds
    // them. Both are completions rather than deltas, so both are replayable.
    let message = common::wait_for(&mut events, |frame| {
        frame.event.as_str() == "session.assistant_message.completed"
    })
    .await;
    assert!(message.is_durable());
    assert_eq!(message.session_id, Some(session_id));

    let completed = common::wait_for(&mut events, |frame| {
        frame.event.as_str() == "turn.completed"
    })
    .await;
    assert!(
        completed.is_durable(),
        "a completion a client may have missed must be replayable"
    );
    assert_eq!(completed.session_id, Some(session_id));
    assert!(
        position(completed.cursor.expect("durable")) > position(message.cursor.expect("durable")),
        "frames arrive in committed order"
    );
    harness.stop().await;
}

// An attached client sees a model's text as it arrives, in `agent.output.delta`
// frames that carry no cursor, named by the call they belong to; the text they
// carry is the text of the message the turn then completes, which stays the
// durable record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attached_client_sees_the_answer_stream_before_it_completes() {
    let harness = Harness::start().await;
    let (client, mut events) = harness.client().await;
    let session_id = create(&client, "answer as it comes").await;
    attach(&client, session_id, None).await;
    prompt(&client, session_id, "say something").await;

    let mut deltas = Vec::new();
    let completed = loop {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(20), events.next())
            .await
            .expect("a frame arrived within the deadline")
            .expect("the stream stayed open");
        if frame.event.as_str() == "agent.output.delta" {
            assert!(
                !frame.is_durable(),
                "a delta is transient and carries no cursor"
            );
            assert_eq!(frame.session_id, Some(session_id));
            assert!(frame.turn_id.is_some());
            assert!(frame.recorded_at.is_none(), "nothing recorded it");
            assert!(frame.data["invocation_id"].is_string());
            assert!(frame.data["agent_id"].is_string());
            deltas.push(frame.data["text"].as_str().unwrap().to_owned());
        }
        if frame.event.as_str() == "session.assistant_message.completed" {
            break frame;
        }
    };
    assert!(!deltas.is_empty(), "the answer streamed");
    assert_eq!(
        completed.data["content"]["text"].as_str(),
        Some(deltas.concat().as_str()),
        "the streamed text is the message's"
    );

    // A client attached to another session is sent none of it.
    let (other, mut elsewhere) = harness.client().await;
    let quiet = create(&other, "say nothing").await;
    attach(&other, quiet, None).await;
    prompt(&client, session_id, "and again").await;
    common::wait_for(&mut events, |frame| {
        frame.event.as_str() == "turn.completed"
    })
    .await;
    while let Ok(Some(frame)) =
        tokio::time::timeout(std::time::Duration::from_millis(200), elsewhere.next()).await
    {
        assert_ne!(frame.event.as_str(), "agent.output.delta", "{frame:?}");
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_reattaches_with_its_cursor_gets_the_history_it_missed() {
    // The client supplies its last public cursor and holds continuous history:
    // cached tail, replayed events, live stream. This is the milestone
    // acceptance criterion "durable events replay".
    let harness = Harness::start().await;
    let (client, mut events) = harness.client().await;
    let session_id = create(&client, "survive a client restart").await;

    let first = attach(&client, session_id, None).await;
    let left_at = first.snapshot.cursor;
    prompt(&client, session_id, "while the first client watched").await;
    common::wait_for(&mut events, |frame| {
        frame.event.as_str() == "turn.completed"
    })
    .await;

    // The client goes away entirely, and the session carries on.
    client.close().await;
    drop(events);
    let (second, mut replayed) = harness.client().await;
    prompt(&second, session_id, "while nobody was watching").await;

    let reattached = attach(&second, session_id, Some(left_at)).await;
    assert!(
        reattached.replay_available,
        "the position is still in the ledger, so replay is satisfiable"
    );

    // Everything after the saved position, including the turn that ran with no
    // client connected at all.
    // Each wait is bounded: a regression in replay must fail this test rather
    // than park it, because a hung job is a job nobody reads.
    let mut names = Vec::new();
    let mut completions = 0;
    while completions < 2 {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(20), replayed.next())
            .await
            .expect("replay delivered a frame within the deadline")
            .expect("the stream stayed open");
        assert!(
            frame
                .cursor
                .is_some_and(|cursor| position(cursor) > position(left_at)),
            "replay starts after the cursor the client handed back"
        );
        if frame.event.as_str() == "turn.completed" {
            completions += 1;
        }
        names.push(frame.event);
    }
    // Not `assert_eq!(completions, 2)`: the loop's only exit is that equality,
    // so it could never fail and would read as coverage it does not provide.
    // What the loop actually establishes is that both completions arrived inside
    // the deadline. What is worth asserting beyond that is the content: the turn
    // this client watched and the turn it missed are both in the replay, each
    // with its own exposed events rather than a bare pair of completions.
    for expected in [
        "session.user_message.received",
        "session.assistant_message.completed",
        "turn.completed",
    ] {
        assert_eq!(
            names
                .iter()
                .filter(|event| event.as_str() == expected)
                .count(),
            2,
            "both turns are replayed in full, {expected} appears once each: {names:?}"
        );
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unsatisfiable_cursor_is_reported_rather_than_looking_like_nothing_happened() {
    // A client must be able to read whether replay was satisfiable, because an
    // empty replay is also what a fully caught-up client sees.
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = create(&client, "attach from nowhere").await;

    let attached = attach(
        &client,
        session_id,
        Some(EventCursor::from_global_seq(
            oath_core::event::GlobalSeq::new(9_999_999),
        )),
    )
    .await;
    assert!(
        !attached.replay_available,
        "the ledger never held that position"
    );
    assert_eq!(
        attached.snapshot.session.session_id, session_id,
        "the snapshot is the unconditional half, so the client is never left with nothing"
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cursor_from_another_session_is_not_satisfiable_here() {
    // A cursor is resolved against the session it came from. Accepting a
    // position this session has never reached would seed the fan-out past its
    // own head, and every durable event it produced until the global counter
    // caught up would be dropped on a healthy client.
    let harness = Harness::start().await;
    let (client, mut events) = harness.client().await;

    let busy = create(&client, "run ahead").await;
    let quiet = create(&client, "stay behind").await;
    attach(&client, busy, None).await;
    prompt(&client, busy, "make some history").await;
    let ahead = common::wait_for(&mut events, |frame| {
        frame.event.as_str() == "turn.completed"
    })
    .await
    .cursor
    .expect("a durable frame carries a cursor");

    let attached = attach(&client, quiet, Some(ahead)).await;
    assert!(
        !attached.replay_available,
        "the quiet session's history does not contain that position"
    );
    assert!(
        position(attached.snapshot.cursor) < position(ahead),
        "and its own head is behind it"
    );

    // The consequence that matters: the next turn's events still arrive.
    prompt(&client, quiet, "say something").await;
    let seen = common::wait_for(&mut events, |frame| {
        frame.session_id == Some(quiet) && frame.event.as_str() == "turn.completed"
    })
    .await;
    assert!(seen.is_durable());
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attaching_from_the_beginning_replays_the_whole_session() {
    // The difference between "no cursor" and "the cursor before everything".
    // The design makes replay the conditional half of attach: a client that
    // supplies no cursor is asking for none and gets the snapshot alone, while
    // one that supplies `BEGINNING` is asking for all of it. `oath session
    // attach --from-start` sent the first and promised the second.
    let harness = Harness::start().await;
    let (client, mut events) = harness.client().await;
    let session_id = create(&client, "be replayed in full").await;
    prompt(&client, session_id, "something to replay").await;

    let without = attach(&client, session_id, None).await;
    assert!(
        !without.replay_available,
        "no cursor is a request for no replay"
    );
    // Nothing replayed, and said so before anything else.
    let caught_up = tokio::time::timeout(std::time::Duration::from_secs(20), events.next())
        .await
        .expect("the attach's end is said")
        .expect("the stream stayed open");
    assert_eq!(caught_up.event.as_str(), "session.caught_up");

    let from_the_start = attach(&client, session_id, Some(EventCursor::BEGINNING)).await;
    assert!(
        from_the_start.replay_available,
        "and the beginning is a request for all of it"
    );

    // The whole session, not just its first frame. Checking only the first
    // would pass against a replay truncated to one event, which is the defect
    // the name of this test promises to catch.
    let mut replayed: Vec<String> = Vec::new();
    loop {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(20), events.next())
            .await
            .expect("replayed frames keep arriving")
            .expect("the stream stayed open");
        replayed.push(frame.event.as_str().to_owned());
        if frame.event.as_str() == "turn.completed" {
            break;
        }
    }
    assert_eq!(
        replayed.first().map(String::as_str),
        Some("session.created"),
        "replay starts at the session's first exposed event, not after the snapshot: \
         {replayed:?}"
    );
    for expected in [
        "session.user_message.received",
        "turn.started",
        "inference.invocation.completed",
        "session.assistant_message.completed",
        "turn.completed",
    ] {
        assert!(
            replayed.iter().any(|event| event == expected),
            "and runs to the end of the session, missing {expected}: {replayed:?}"
        );
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_malformed_cursor_is_refused_rather_than_taken_as_start_over() {
    // Three cases, and the distinction between the last two. A cursor the server
    // cannot resolve is history it cannot serve, answered with the snapshot and
    // `replay_available: false`. A cursor that is not a cursor is a client that
    // has garbled its own state, and telling it so is what lets it discard the
    // bad value on purpose; silently starting over would turn corruption into an
    // ordinary-looking catch-up.
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = create(&client, "hand back nonsense").await;
    prompt(&client, session_id, "make some history").await;

    // Well-formed and unresolvable: this session never held that position.
    let far_ahead = EventCursor::from_global_seq(oath_core::event::GlobalSeq::new(9_999));
    let unresolvable = attach(&client, session_id, Some(far_ahead)).await;
    assert!(
        !unresolvable.replay_available,
        "a position this session never held cannot be replayed from"
    );
    assert_eq!(
        unresolvable.snapshot.session.session_id, session_id,
        "and the snapshot is given anyway, because the protocol makes it unconditional"
    );

    // Malformed: not a cursor at all. Sent as a raw frame, because the typed
    // client cannot construct one, which is the point.
    for nonsense in ["", "12", "c1_", "zz_1", "not-a-cursor"] {
        let refused = client
            .call_with(
                oath_protocol::command::Method::SessionAttach,
                serde_json::json!({ "session_id": session_id, "cursor": nonsense }),
            )
            .await
            .expect_err("a malformed cursor is refused");
        assert!(
            matches!(
                refused,
                oath_protocol::ClientError::Server(ref error)
                    if error.code == ProtocolErrorCode::InvalidRequest
            ),
            "{nonsense:?} should be an invalid request, got {refused:?}"
        );
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_frame_may_carry_no_session() {
    // A client must not assume every frame is session-scoped. The daemon's own
    // shutdown notice is one that is not.
    let harness = Harness::start().await;
    let (client, mut events) = harness.client().await;
    let session_id = create(&client, "watch the host stop").await;
    attach(&client, session_id, None).await;

    harness.shutdown.trigger();
    let notice = common::wait_for(&mut events, |frame| {
        frame.event == oath_daemon::SHUTDOWN_EVENT
    })
    .await;
    assert_eq!(notice.session_id, None);
    assert!(
        !notice.is_durable(),
        "a notice that is not in the ledger must not claim a replay position"
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_subscriber_that_falls_behind_is_caught_up_from_the_ledger() {
    // Other half. The bus drops for a lagging subscriber rather than blocking
    // the writer, and the host reads the gap back from the ledger. This is the
    // machinery that makes a durable event survive a slow client, and it is
    // unreachable unless the bus is small enough to overrun.
    let harness = Harness::start_with_buffer(1).await;
    let (client, mut events) = harness.client().await;
    let session_id = create(&client, "outrun the bus").await;
    attach(&client, session_id, None).await;

    prompt(&client, session_id, "produce a burst of events").await;
    // A second turn, so the collection below runs past the first one's events.
    // A duplicate produced by the catch-up meeting the live bus lands among the
    // events it already sent, which is *before* a later turn finishes; a loop
    // that stopped at the first `turn.completed` would break before the
    // duplicate arrived and could never see it.
    prompt(&client, session_id, "and another").await;

    // Every exposed event of the turn arrives, in committed order. Kept as it
    // comes rather than waited for, because a frame skipped while waiting for a
    // later one is a frame this test cannot say anything about.
    let mut positions: Vec<u64> = Vec::new();
    let mut arrived: Vec<String> = Vec::new();
    let mut completed = 0u32;
    loop {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(20), events.next())
            .await
            .expect("frames keep arriving")
            .expect("the stream stayed open");
        if let Some(cursor) = frame.cursor {
            positions.push(position(cursor));
        }
        arrived.push(frame.event.as_str().to_owned());
        if frame.event.as_str() == "turn.completed" {
            completed += 1;
            if completed == 2 {
                break;
            }
        }
    }
    // By name, not by count. What a turn puts on the wire is the exposure
    // registry's answer, so a count would be asserting the size of a reviewed
    // set and would have to be edited every time the review changes.
    for expected in [
        "session.user_message.received",
        "turn.started",
        "inference.invocation.completed",
        "session.assistant_message.completed",
        "turn.completed",
    ] {
        assert!(
            arrived.iter().any(|event| event == expected),
            "a turn's exposed events all arrived, missing {expected}: {arrived:?}"
        );
    }
    // Strictly increasing, which is two claims at once: committed order, and
    // at-most-once. A durable frame delivered twice would break this, and every
    // client contract assumes it cannot happen: "keep the newest one I was
    // given" is only safe if the newest is genuinely newest. The catch-up and
    // the live bus overlap by construction here, since a lagging broadcast
    // receiver resumes at the oldest slot it still holds, so this is the
    // assertion that the `<= through` suppression is doing its job.
    assert!(
        positions.windows(2).all(|pair| pair[0] < pair[1]),
        "in committed order, with nothing repeated or out of place: {positions:?}"
    );
    // And nothing the registry withholds reached the wire. This test forces a
    // one-slot bus, so `arrived` was filled by both delivery paths: the live one
    // and the ledger catch-up. Both go through `frame_for`, whose `?` on
    // `public_name` is the single place the filter is applied and the one thing
    // the conformance build cannot.
    assert!(
        arrived
            .iter()
            .all(|event| !oath_protocol::event_name::WITHHELD.contains(&event.as_str())),
        "a withheld event reached a client: {arrived:?}"
    );
    // Deliberately *not* asserted: that the positions are contiguous. A cursor
    // is a ledger position and a withheld event still occupies one, so the run a
    // client sees has holes in it wherever the registry withheld something. That
    // is safe because a cursor is opaque and is only ever handed back: the
    // server replays everything after it and filters again, so a client is never
    // owed the events in a gap. A test demanding contiguity here would be a test
    // demanding that nothing is ever withheld.

    assert!(
        harness.daemon.caught_up() > 0,
        "and at least one of them arrived by way of the ledger rather than the bus"
    );
    // What extensions offer is in no session's ledger to be read back, so a client that missed
    // anything is told to ask again.
    while !arrived
        .iter()
        .any(|event| event == "extension.list_changed")
    {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(20), events.next())
            .await
            .expect("a client that fell behind is told that extensions may have changed")
            .expect("the stream stayed open");
        arrived.push(frame.event.as_str().to_owned());
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelling_a_session_is_answered_whether_or_not_it_was_working() {
    // Cancelling an idle session is compliance, not an error, and the client is
    // told the same either way.
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = create(&client, "be cancelled").await;

    for _ in 0..2 {
        let answered = client
            .call(Request::SessionCancel(
                oath_protocol::command::SessionCancelParams {
                    session_id,
                    reason: Some("the person changed their mind".to_owned()),
                    turn_id: None,
                    message: None,
                },
            ))
            .await
            .expect("cancel is answered");
        assert!(matches!(answered, Response::SessionCancel));
    }

    // And the session is still there to work with afterwards.
    prompt(&client, session_id, "carry on then").await;
    harness.stop().await;
}

// A cancel that names a turn stops that one: where it has ended, whatever began since goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancel_that_names_an_ended_turn_stops_nothing() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = create(&client, "go on").await;
    prompt(&client, session_id, "one").await;
    let answered = client
        .call(Request::SessionCancel(
            oath_protocol::command::SessionCancelParams {
                session_id,
                reason: None,
                turn_id: Some(oath_core::ids::TurnId::generate()),
                message: None,
            },
        ))
        .await
        .expect("cancel is answered");
    assert!(matches!(answered, Response::SessionCancel));
    prompt(&client, session_id, "two").await;
    harness.stop().await;
}

// `config.inspect` is served, answering on an identified connection with what
// the host read at its start: each file, placed refusal and all, each value
// with its layers, and the directories.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn config_inspect_answers_with_what_the_host_read_at_its_start() {
    let harness = Harness::start().await;
    let dir = common::tempdir().unwrap();
    let person = dir.path().join("config.toml");
    std::fs::write(
        &person,
        "schema_version = 1\n[shell]\nhistory = 7\nmuose = true\n",
    )
    .unwrap();
    let inspection = oath_runtime::effective::inspect(
        &oath_runtime::effective::Sources {
            config: oath_runtime::instructions::ConfigFiles {
                system: None,
                user: Some(person.clone()),
            },
            ..oath_runtime::effective::Sources::default()
        },
        &oath_runtime::effective::Overrides::default(),
        oath_runtime::effective::HostDirectories {
            data: Some(harness.data_dir()),
            ..oath_runtime::effective::HostDirectories::default()
        },
    );
    harness.daemon.configured(Arc::new(inspection));
    let (client, _events) = harness.client().await;
    let Response::ConfigInspect(result) = client
        .call(Request::ConfigInspect(
            oath_protocol::command::ConfigInspectParams {},
        ))
        .await
        .unwrap()
    else {
        panic!("config.inspect answers config.inspect");
    };
    assert_eq!(result.files.len(), 1);
    let file = &result.files[0];
    assert_eq!(file.path, person.display().to_string());
    assert_eq!(file.state, oath_protocol::dto::ConfigFileState::Found);
    assert_eq!(file.reasons[0].line, Some(4));
    assert_eq!(file.reasons[0].nearest.as_deref(), Some("mouse"));
    let history = result
        .values
        .iter()
        .find(|v| v.key == "shell.history")
        .unwrap();
    assert_eq!(history.effective, serde_json::json!(7));
    assert_eq!(
        history.layers.iter().map(|l| l.source).collect::<Vec<_>>(),
        [
            oath_protocol::dto::ValueSource::Default,
            oath_protocol::dto::ValueSource::Person
        ]
    );
    assert_eq!(
        result.directories.data,
        Some(harness.data_dir().display().to_string())
    );
    client.close().await;
    harness.stop().await;
}

// The methods usage readiness declares are served by their units, none left
// answered `NOT_IMPLEMENTED`: `daemon.stop` from the fifth (`daemon_stop`), the
// two listings and a withdrawal from the eleventh (`authority_methods`), a
// withdrawal naming no rule refused as a malformed request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn usage_readinesss_methods_are_served_by_their_units() {
    let harness = Harness::start().await;
    for method in ["policy.rules", "grant.list"] {
        let response = harness
            .raw_call(
                method,
                oath_protocol::envelope::ProtocolVersion::CURRENT.major,
            )
            .await;
        assert!(response.error.is_none(), "{method}: {:?}", response.error);
        assert!(response.result.is_some(), "{method}");
    }
    let response = harness
        .raw_call(
            "policy.rule.revoke",
            oath_protocol::envelope::ProtocolVersion::CURRENT.major,
        )
        .await;
    let error = response.error.expect("a withdrawal names its rule");
    assert_ne!(error.code, ProtocolErrorCode::NotImplemented);
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_method_not_yet_served_says_when_it_arrives() {
    // A method the protocol declares and this build does not serve is answered
    // as such, saying when it arrives, rather than with a pretence of serving.
    // Inspecting a trace through the protocol has no milestone named yet.
    let harness = Harness::start().await;
    let response = harness.raw_call("trace.inspect", 1).await;
    let error = response.error.expect("an unserved method is an error");
    assert_eq!(error.code, ProtocolErrorCode::NotImplemented);
    assert!(
        error.message.contains("later milestone"),
        "{}",
        error.message
    );
    harness.stop().await;
}

// The two undo methods are served. A host that keeps no
// restore points says so in its listing, `enabled` false, and refuses a preview
// and an act `CONFLICT`, saying why: never a pretence of a plan, and nothing
// restored. A malformed undo is refused as one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_that_keeps_no_restore_points_says_so_and_undoes_nothing() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = create(&client, "nothing to undo").await;
    let Response::SessionRestorePoints(listing) = client
        .call(Request::SessionRestorePoints(
            oath_protocol::command::SessionRestorePointsParams { session_id },
        ))
        .await
        .expect("listed")
    else {
        panic!("not a listing")
    };
    assert!(!listing.enabled, "{listing:?}");
    for plan in [None, Some(format!("blake3:{}", "0".repeat(64)))] {
        match client
            .call(Request::SessionUndo(oath_protocol::command::SessionUndoParams {
                session_id,
                target: oath_protocol::dto::UndoTarget::Turn(oath_core::ids::TurnId::generate()),
                overwrite: Vec::new(),
                include: Vec::new(),
                leave: Vec::new(),
                diff: false,
                plan,
            }))
            .await
        {
            Err(oath_protocol::client::ClientError::Server(error)) => {
                assert_eq!(error.code, ProtocolErrorCode::Conflict, "{error:?}");
                assert!(error.message.contains("no restore points"), "{error:?}");
            }
            other => panic!("answered {other:?}"),
        }
    }
    // A malformed undo is refused as one, since the method has a shape.
    let response = harness.raw_call("session.undo", 1).await;
    assert_eq!(
        response.error.expect("refused").code,
        ProtocolErrorCode::InvalidRequest
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_never_reads_cannot_stall_the_runtime() {
    // A client that stops reading must not hold up a turn another client
    // runs. The silent client is a raw connection with its read half
    // dropped: a `Client` would not do, because its reader task drains the
    // socket continuously and only its own channel fills, which is a different
    // thing being slow.
    let harness = Harness::start().await;
    let (working, _events) = harness.client().await;
    let session_id = create(&working, "keep working").await;

    let (silent_read, mut silent_write) = oath_protocol::transport::connect(&harness.endpoint)
        .await
        .expect("connect");
    silent_write
        .write(&serde_json::json!({
            "protocol": 1,
            "id": "cmd_hello",
            "method": "connection.hello",
            "params": {
                "protocol": oath_protocol::envelope::ProtocolVersion::CURRENT,
                "client_name": "silent",
                "capabilities": [],
            },
        }))
        .await
        .expect("negotiate");
    silent_write
        .write(&serde_json::json!({
            "protocol": 1,
            "id": "cmd_attach",
            "method": "session.attach",
            "params": { "session_id": session_id },
        }))
        .await
        .expect("attach");
    // Nothing will ever read this connection again.
    drop(silent_read);

    for question in ["one", "two", "three", "four"] {
        let ran = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            prompt(&working, session_id, question),
        )
        .await;
        assert!(
            ran.is_ok(),
            "a subscriber that stopped reading must not hold up a turn"
        );
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn detaching_stops_the_subscription_and_nothing_else() {
    // Detach removes a client subscription; the task and agent carry on.
    let harness = Harness::start().await;
    let (client, mut events) = harness.client().await;
    let session_id = create(&client, "keep going after a detach").await;
    attach(&client, session_id, None).await;

    // A turn while attached, so the comparison below is against something.
    prompt(&client, session_id, "while watching").await;
    let called = common::wait_for(&mut events, |frame| {
        frame.event.as_str() == "inference.invocation.completed"
    })
    .await;
    common::wait_for(&mut events, |frame| {
        frame.event.as_str() == "turn.completed"
    })
    .await;
    // How full its agent's window was, said as each call ends and by the snapshot alike.
    let filled = called.data["context"].clone();
    assert!(filled["context_limit"].as_u64() > filled["input_tokens"].as_u64());
    let now = attach(&client, session_id, None).await.snapshot.context;
    assert_eq!(serde_json::to_value(now).unwrap(), filled);
    common::wait_for(&mut events, |frame| {
        frame.event.as_str() == "session.caught_up"
    })
    .await;

    client
        .call(Request::SessionDetach(SessionDetachParams { session_id }))
        .await
        .expect("detach");
    // Anything already queued may still arrive, so the count is taken after the
    // detach has been answered and the stream has been drained.
    let _ = common::drain(&mut events);

    prompt(&client, session_id, "carry on").await;
    // The turn has completed by the time the prompt is answered, so anything it
    // was going to send has been sent.
    let after_detach = common::drain(&mut events);
    assert!(
        after_detach.is_empty(),
        "a detached client receives nothing: {:?}",
        after_detach
            .iter()
            .map(|frame| frame.event.as_str())
            .collect::<Vec<_>>()
    );

    let after = attach(&client, session_id, None).await;
    assert!(
        after.snapshot.usage.invocations >= 2,
        "and both turns happened regardless"
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_that_does_not_exist_starts_no_worker() {
    // `worker_for` starts a worker on demand, so an unchecked prompt would let a
    // client grow the host's registry by naming ids nobody minted.
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let before = harness.daemon.registry().started();

    let refused = client
        .call(Request::SessionPrompt(
            oath_protocol::command::SessionPromptParams {
                session_id: oath_core::ids::SessionId::generate(),
                text: "who am I talking to".to_owned(),
                attachments: Vec::new(),
                integration_prompt: None,
                intent: None,
            },
        ))
        .await
        .expect_err("a session nobody created cannot be prompted");
    assert!(
        matches!(
            refused,
            oath_protocol::ClientError::Server(ref error)
                if error.code == ProtocolErrorCode::NotFound
        ),
        "got {refused:?}"
    );
    assert_eq!(
        harness.daemon.registry().started(),
        before,
        "no worker was started for it"
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bulk_content_is_fetched_by_reference_and_in_bounded_pieces() {
    // Content too large for an event travels as an artifact id, puts artifact
    // fetch in the initial implementation. The design is why the fetch is
    // bounded: a caller-chosen range must not become a caller-chosen response
    // size.
    let harness = Harness::start().await;
    let (client, mut events) = harness.client().await;
    let session_id = create(&client, "say something long").await;
    attach(&client, session_id, None).await;

    // Past the inline bound, so the message is stored as an artifact.
    let long = (0..4_000)
        .map(|line| format!("line {line}"))
        .collect::<Vec<_>>()
        .join("\n");
    prompt(&client, session_id, &long).await;

    let recorded = common::wait_for(&mut events, |frame| {
        frame.event.as_str() == "session.user_message.received"
    })
    .await;
    let artifact_id = recorded.data["content"]["artifact_id"]
        .as_str()
        .expect("a message this size is referenced, not inlined")
        .parse::<oath_core::ids::ArtifactId>()
        .expect("an artifact id");

    let fetched = match client
        .call(Request::ArtifactGet(
            oath_protocol::command::ArtifactGetParams {
                artifact_id,
                line_range: Some((1, 5)),
                byte_range: None,
            },
        ))
        .await
        .expect("fetch the artifact")
    {
        Response::ArtifactGet(result) => result,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(fetched.artifact.artifact_id, artifact_id);
    assert_eq!(fetched.lines.len(), 5, "the range asked for, and no more");
    assert_eq!(fetched.lines[0], "line 0");

    // And a caller asking for everything gets a bounded answer.
    let whole = match client
        .call(Request::ArtifactGet(
            oath_protocol::command::ArtifactGetParams {
                artifact_id,
                line_range: Some((1, u64::MAX)),
                byte_range: None,
            },
        ))
        .await
        .expect("fetch the whole thing")
    {
        Response::ArtifactGet(result) => result,
        other => panic!("unexpected {other:?}"),
    };
    assert!(
        whole.lines.len() < 4_000,
        "the host bounds the response, whatever the caller asked for: {} lines",
        whole.lines.len()
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_task_can_be_inspected_and_its_two_records_stay_apart() {
    // The contract and the execution state are two records. A client asking
    // about a task wants both, and must not be handed one wearing the other's
    // name.
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = create(&client, "be inspected").await;
    let attached = attach(&client, session_id, None).await;
    let task_id = attached.snapshot.root_task.expect("a root task").task_id;

    let inspected = match client
        .call(Request::TaskInspect(
            oath_protocol::command::TaskInspectParams { task_id },
        ))
        .await
        .expect("inspect the task")
    {
        Response::TaskInspect(result) => result,
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(inspected.task.task_id, task_id);
    assert_eq!(inspected.task.objective, "be inspected");
    assert!(inspected.children.is_empty(), "no child agents yet");
    assert_eq!(
        inspected.task.status,
        oath_protocol::dto::TaskState::Created,
        "the contract exists and no work has begun on it"
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_prompt_waits_for_the_first_rather_than_racing_it() {
    // `TaskState` carries an optimistic version, so two continuations on one
    // session must not overlap.
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let client = Arc::new(client);
    let session_id = create(&client, "two prompts at once").await;

    let first = {
        let client = Arc::clone(&client);
        tokio::spawn(async move { prompt(&client, session_id, "one").await })
    };
    let second = {
        let client = Arc::clone(&client);
        tokio::spawn(async move { prompt(&client, session_id, "two").await })
    };
    let (a, b) = tokio::join!(first, second);
    let (a, b) = (a.expect("first prompt"), b.expect("second prompt"));
    assert_ne!(a, b, "each prompt recorded its own message");
    harness.stop().await;
}

// A request that declares no intent starts an unattended turn, within the
// host's unattended limits, sixteen model calls by default; one that declares
// `INTERACTIVE`, as the shell and the editor do, runs within the host's watched
// limits, which bound no call. Each turn records the intent it was admitted
// with.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prompt_declaring_nothing_is_unattended_and_an_interactive_one_is_not() {
    let reads: Vec<serde_json::Value> = (0..40)
        .map(|i| {
            serde_json::json!({
                "kind": "RESPOND", "finish_reason": "TOOL_CALL",
                "items": [{ "kind": "TOOL_CALL", "call_id": i.to_string(), "name": "inspect.file",
                            "arguments": serde_json::json!({ "path": format!("f{i}.txt") })
                                .to_string() }]
            })
        })
        .chain([
            serde_json::json!({ "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": "read them all" }] }),
        ])
        .collect();
    let harness = Harness::start_with(&serde_json::json!({ "turns": reads }).to_string()).await;
    for i in 0..40 {
        std::fs::write(
            harness.workspace().join(format!("f{i}.txt")),
            format!("content {i}\n"),
        )
        .unwrap();
    }
    let (client, _events) = harness.client().await;
    let session_id = create(&client, "read every file").await;
    let send = |intent: Option<oath_protocol::dto::TurnIntent>| {
        client.call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: "read every file".to_owned(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent,
        }))
    };
    send(None).await.expect("the unattended prompt");
    // The snapshot says what the turn was admitted with and spent.
    let unattended = attach(&client, session_id, None)
        .await
        .snapshot
        .turn_allocation
        .expect("its allocation");
    assert_eq!(
        unattended.intent,
        oath_protocol::dto::TurnIntent::Unattended
    );
    assert_eq!(
        (unattended.model_calls, unattended.max_model_calls),
        (16, Some(16))
    );
    assert_eq!(unattended.max_tool_calls, Some(64));
    assert!(!unattended.current, "it has ended");
    send(Some(oath_protocol::dto::TurnIntent::Interactive))
        .await
        .expect("the interactive prompt");
    let interactive = attach(&client, session_id, None)
        .await
        .snapshot
        .turn_allocation
        .expect("its allocation");
    assert_eq!(
        interactive.intent,
        oath_protocol::dto::TurnIntent::Interactive
    );
    assert_eq!(
        interactive.max_model_calls, None,
        "a watched turn's, no call limit"
    );
    assert!(interactive.model_calls > 16);

    let db = common::database(&harness);
    let turns =
        oath_store::repository::session::list_turns(&db.reader().unwrap(), session_id).unwrap();
    assert_eq!(
        turns.iter().map(|t| t.intent).collect::<Vec<_>>(),
        [
            Some(oath_core::session::TurnIntent::Unattended),
            Some(oath_core::session::TurnIntent::Interactive)
        ],
        "each as its request declared, nothing declared being unattended"
    );
    let events = oath_store::SqliteEventStore::new(
        Arc::clone(&db),
        Arc::new(oath_core::event::UpcasterRegistry::builtin()),
    );
    let all =
        oath_store::EventStore::read(&events, &oath_store::EventQuery::for_session(session_id))
            .unwrap();
    let calls_of = |turn: oath_core::ids::TurnId| {
        all.iter()
            .filter(|e| {
                e.turn_id == Some(turn)
                    && matches!(
                        e.payload,
                        oath_core::event::DomainEvent::InferenceInvocationStarted(_)
                    )
            })
            .count()
    };
    let outcome_of = |turn: oath_core::ids::TurnId| {
        all.iter()
            .find_map(|e| match &e.payload {
                oath_core::event::DomainEvent::TurnCompleted(done) if done.turn_id == turn => {
                    Some(done.outcome)
                }
                _ => None,
            })
            .unwrap()
    };
    assert_eq!(calls_of(turns[0].id), 16, "the host's unattended sixteen");
    assert_eq!(
        outcome_of(turns[0].id),
        oath_core::session::LoopOutcome::BudgetExhausted
    );
    assert!(
        calls_of(turns[1].id) > 16,
        "no call bound on a watched turn"
    );
    assert_eq!(
        outcome_of(turns[1].id),
        oath_core::session::LoopOutcome::TurnComplete
    );
    harness.stop().await;
}
