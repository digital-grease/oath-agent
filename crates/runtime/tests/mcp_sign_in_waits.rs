//! A call that needs a sign-in, end to end over loopback servers and the
//! host's real HTTPS client: the call is held unsent, its operation `REQUESTED`
//! and its turn waiting durably, `turn.waiting` naming the integration; it is
//! sent once when the person signs in, at the terminal or through a client's
//! `integration.sign_in`, fails definitely when they decline, and ends unsent
//! when its turn is cancelled; the wait outlives a restart and a pause. The
//! server and its authorization server are fake; the sessions are kept in a
//! temporary state directory and a keyring held in memory, never the person's.

use std::sync::Arc;

use oath_core::event::DomainEvent;
use oath_core::ids::{OperationId, SessionId};
use oath_core::operation::OperationStatus;
use oath_core::principal::LOCAL_USER;
use oath_core::session::{LoopOutcome, TurnStatus};
use oath_execution::oauth_session::McpSessionRecord;
use oath_runtime::recovery::{HostKind, HostRecovery};
use oath_runtime::{Cancellation, InProcessSessionRuntime, SessionRuntime, TurnOutcome};
use oath_store::artifact::LocalCasArtifactStore;
use oath_store::repository::{operation, session};
use serde_json::json;

use crate::mcp_sign_in::{Lab, browse, call, capture_logs, holds_any, text};

const TOOL: &str = "mcp.tracker.get_issue";

/// A turn that searches, selects the tracker's tool, calls it, and answers.
fn script() -> Vec<serde_json::Value> {
    vec![
        call("integrations.search_tools", json!({"query": "issue"})),
        call("integrations.use", json!({"tool": TOOL})),
        call(TOOL, json!({"id": 7})),
        text("done"),
    ]
}

/// The tracker's `tools/call` requests the fake has seen since `from`.
fn tool_calls_since(lab: &Lab, from: usize) -> usize {
    lab.fake("tracker").seen()[from..]
        .iter()
        .filter(|s| s.target == "/mcp" && s.method == "POST" && s.body.contains("\"tools/call\""))
        .count()
}

/// Every `tools/call` the fake has seen.
fn tool_calls(lab: &Lab) -> usize {
    tool_calls_since(lab, 0)
}

/// Sign the tracker in and list its catalog with one call, then sign it out:
/// its tools are in the catalog and its person is not signed in.
async fn listed_then_signed_out(lab: &Lab) {
    lab.sign_in("tracker").await;
    assert!(lab.call("tracker").await.0, "the catalog is listed");
    lab.host()
        .sign_out_integration("tracker", LOCAL_USER)
        .await
        .unwrap();
}

/// Prompt a new session of `rt` to call the tracker's tool, answering the
/// built-in rule's question once, until its turn stops on something other
/// than an approval.
async fn prompted(lab: &Lab, rt: &InProcessSessionRuntime) -> (SessionId, TurnOutcome) {
    let session_id = rt.create_session("issues").await.unwrap();
    let mut outcome = rt
        .prompt(session_id, "check issue 7", Cancellation::new())
        .await
        .unwrap();
    while outcome.outcome == LoopOutcome::Waiting && lab.pending(session_id) {
        lab.answer(session_id);
        outcome = rt.resume(session_id, Cancellation::new()).await.unwrap();
    }
    (session_id, outcome)
}

/// The operations of `session_id`'s calls of `tool`, in the order asked.
fn operations_of(lab: &Lab, session_id: SessionId, tool: &str) -> Vec<OperationId> {
    use oath_store::EventStore as _;
    oath_store::SqliteEventStore::from_writer(&lab.writer)
        .read(&oath_store::EventQuery::for_session(session_id))
        .unwrap()
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
            _ => None,
        })
        .collect()
}

fn status_of(lab: &Lab, operation_id: OperationId) -> OperationStatus {
    operation::get(&lab.db.reader().unwrap(), operation_id)
        .unwrap()
        .unwrap()
        .status
}

fn waiting(lab: &Lab, session_id: SessionId) -> bool {
    session::list_turns(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .iter()
        .any(|t| t.status == TurnStatus::Waiting)
}

/// Wait, a few seconds at most, until `ready` holds.
async fn until(what: &str, ready: impl Fn() -> bool) {
    for _ in 0..200 {
        if ready() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("{what} did not come");
}

// A call whose person is not signed in is held before anything of it is sent,
// its operation `REQUESTED` and its turn waiting durably on the integration,
// listed as a pending sign-in; nothing resumes it until the person signs in at
// the terminal; then it is sent exactly once, under its own operation, and the
// turn goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_needing_a_sign_in_is_held_unsent_and_sent_once_after_a_terminal_sign_in() {
    let lab = Lab::new(&["tracker"]).await;
    listed_then_signed_out(&lab).await;
    let before = tool_calls(&lab);
    let rt = lab.runtime(&script());
    let (session_id, outcome) = prompted(&lab, &rt).await;
    let id = lab.extension_id("tracker");
    assert_eq!(outcome.outcome, LoopOutcome::Waiting);
    assert_eq!(outcome.waiting_on_sign_in, Some(id));
    let [held] = operations_of(&lab, session_id, TOOL)[..] else {
        panic!("one call, held as one operation");
    };
    assert_eq!(status_of(&lab, held), OperationStatus::Requested);
    assert_eq!(tool_calls(&lab), before, "nothing of the call was sent");
    // `turn.waiting` names the integration.
    assert!(lab.events().iter().any(|e| matches!(&e.payload,
        DomainEvent::TurnWaiting(w) if w.integration_id == Some(id))));
    // Listed for the person: the integration, its URL, its server and the
    // waiting call.
    let pending = rt.pending_sign_ins(session_id).unwrap();
    assert_eq!(pending.len(), 1, "{pending:?}");
    assert_eq!(pending[0].integration_id, id);
    assert_eq!(pending[0].integration, "tracker");
    assert_eq!(pending[0].tool, TOOL);
    assert_eq!(pending[0].operation_id, held);
    assert_eq!(
        pending[0].issuer.as_deref(),
        Some(lab.fake("tracker").issuer().as_str())
    );
    assert_eq!(
        pending[0].url.as_deref(),
        Some(lab.fake("tracker").resource().as_str())
    );
    // Nothing resumes it before the sign-in.
    assert!(matches!(
        rt.resume(session_id, Cancellation::new()).await,
        Err(oath_runtime::RuntimeError::Refused(why)) if why.contains("sign in")
    ));
    assert!(rt.signed_in_sessions(None).unwrap().is_empty());
    assert_eq!(status_of(&lab, held), OperationStatus::Requested);

    lab.sign_in("tracker").await;
    assert_eq!(rt.signed_in_sessions(Some(id)).unwrap(), [session_id]);
    let resumed = rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(status_of(&lab, held), OperationStatus::Completed);
    assert_eq!(tool_calls(&lab), before + 1, "sent once, never twice");
    assert_eq!(operations_of(&lab, session_id, TOOL), [held]);
    assert!(rt.pending_sign_ins(session_id).unwrap().is_empty());
    // A second resume finds nothing to send again.
    assert!(rt.resume(session_id, Cancellation::new()).await.is_err());
    assert_eq!(tool_calls(&lab), before + 1);
    rt.shutdown().await;
}

// A client's `integration.sign_in` runs the sign-in in the host, listening on
// `127.0.0.1` for the one callback, and gives back the address and what consent
// shows, opening nothing; a second request while it is in flight is given the
// same address; once the browser comes back the held call is sent once; the
// listener is closed after its callback; and no token reaches an event, a
// pending sign-in, a log or a `Debug`.
#[tokio::test(flavor = "multi_thread")]
async fn a_clients_sign_in_listens_on_loopback_once_and_wakes_the_held_call() {
    let logged = capture_logs();
    let lab = Lab::new(&["tracker"]).await;
    listed_then_signed_out(&lab).await;
    let before = tool_calls(&lab);
    let rt = lab.runtime(&script());
    let (session_id, _) = prompted(&lab, &rt).await;
    let id = lab.extension_id("tracker");
    let fake = Arc::clone(lab.fake("tracker"));

    let started = rt.start_sign_in(LOCAL_USER, id).await.unwrap();
    assert!(!started.already_started);
    let consent = started.consent.lines().join("\n");
    for part in [
        "tracker",
        fake.resource().as_str(),
        fake.issuer().as_str(),
        "acts as you",
    ] {
        assert!(consent.contains(part), "{consent}");
    }
    assert!(
        started
            .address
            .starts_with(&format!("{}/authorize?", fake.issuer()))
    );
    assert!(
        started
            .address
            .contains(&oath_inference::oauth::percent_encode("http://127.0.0.1:")),
        "the browser comes back to the loopback address: {}",
        started.address
    );
    let port = oath_inference::oauth::testing::FakeMcpAuth::callback_port(&started.address);
    // One sign-in at a time: a second request is given the same address.
    let again = rt.start_sign_in(LOCAL_USER, id).await.unwrap();
    assert!(again.already_started);
    assert_eq!(again.address, started.address);
    // The listener is the loopback address's alone.
    assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());
    assert!(std::net::TcpStream::connect(("::1", port)).is_err());

    let address = started.address.clone();
    let browser = Arc::clone(&fake);
    std::thread::spawn(move || browse(&browser, &address))
        .join()
        .unwrap();
    until("the sign-in's commit", || {
        lab.events()
            .iter()
            .any(|e| matches!(e.payload, DomainEvent::IntegrationSignedIn(_)))
    })
    .await;
    // Closed after its one callback.
    until("the listener's close", || {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_err()
    })
    .await;
    assert_eq!(rt.signed_in_sessions(Some(id)).unwrap(), [session_id]);
    let resumed = rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(tool_calls(&lab), before + 1, "sent once");

    let issued = fake.issued();
    for envelope in lab.events() {
        let text = serde_json::to_string(&envelope.payload).unwrap();
        assert_eq!(holds_any(&text, &issued), None, "{text}");
    }
    assert_eq!(holds_any(&format!("{started:?}"), &issued), None);
    assert!(!format!("{started:?}").contains(&started.address));
    let logs = String::from_utf8_lossy(&logged.0.lock().unwrap()).into_owned();
    assert_eq!(holds_any(&logs, &issued), None, "{logs}");
    assert!(
        !logs.contains(&started.address),
        "the address is never logged"
    );
    rt.shutdown().await;
}

// A callback carrying another state, a forged one, is refused: nothing is kept,
// nothing recorded, the listener closed, and the call still waits; the person
// may start the sign-in again.
#[tokio::test(flavor = "multi_thread")]
async fn a_forged_callback_is_refused_and_the_call_still_waits() {
    let lab = Lab::new(&["tracker"]).await;
    listed_then_signed_out(&lab).await;
    let rt = lab.runtime(&script());
    let (session_id, _) = prompted(&lab, &rt).await;
    let id = lab.extension_id("tracker");
    let signed_before = lab
        .events()
        .iter()
        .filter(|e| matches!(e.payload, DomainEvent::IntegrationSignedIn(_)))
        .count();
    let started = rt.start_sign_in(LOCAL_USER, id).await.unwrap();
    let port = oath_inference::oauth::testing::FakeMcpAuth::callback_port(&started.address);
    {
        use std::io::{Read as _, Write as _};
        let mut forged = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(
            forged,
            "GET /callback?code=stolen&state=forged HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        )
        .unwrap();
        let mut page = String::new();
        let _ = forged.read_to_string(&mut page);
    }
    until("the listener's close", || {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_err()
    })
    .await;
    assert_eq!(
        lab.events()
            .iter()
            .filter(|e| matches!(e.payload, DomainEvent::IntegrationSignedIn(_)))
            .count(),
        signed_before,
        "nothing recorded"
    );
    let state = oath_runtime::mcp_sign_in::state(&lab.sessions(), &lab.target("tracker")).unwrap();
    assert!(!state.signed_in, "nothing kept");
    assert!(waiting(&lab, session_id));
    assert_eq!(rt.pending_sign_ins(session_id).unwrap().len(), 1);
    assert!(rt.resume(session_id, Cancellation::new()).await.is_err());
    // A new attempt starts, with a new state.
    let again = rt.start_sign_in(LOCAL_USER, id).await.unwrap();
    assert!(!again.already_started);
    assert_ne!(again.address, started.address);
    rt.shutdown().await;
}

// The person declines; the held call fails definitely, since nothing of it was
// sent, the agent is told by its result, and the turn goes on; nothing is sent
// to the server.
#[tokio::test(flavor = "multi_thread")]
async fn declining_fails_the_held_call_definitely_and_its_turn_goes_on() {
    let lab = Lab::new(&["tracker"]).await;
    listed_then_signed_out(&lab).await;
    let before = tool_calls(&lab);
    let rt = lab.runtime(&script());
    let (session_id, _) = prompted(&lab, &rt).await;
    let id = lab.extension_id("tracker");
    let [held] = operations_of(&lab, session_id, TOOL)[..] else {
        panic!("one call");
    };
    // Only the session's person declines.
    let stranger = oath_core::ids::PrincipalId::generate();
    assert!(rt.decline_sign_in(stranger, id, None).is_err());
    assert!(rt.decline_sign_in(stranger, id, Some(session_id)).is_err());
    assert_eq!(status_of(&lab, held), OperationStatus::Requested);

    let declined = rt.decline_sign_in(LOCAL_USER, id, None).unwrap();
    assert_eq!(declined.operations, [held]);
    assert_eq!(declined.sessions, [session_id]);
    assert_eq!(status_of(&lab, held), OperationStatus::Failed);
    assert!(lab.events().iter().any(|e| matches!(&e.payload,
        DomainEvent::OperationFailed(f)
            if f.operation_id == held && f.error.contains("declined to sign in"))));
    assert!(rt.pending_sign_ins(session_id).unwrap().is_empty());
    // Over: the session is among those a host resumes.
    assert_eq!(rt.signed_in_sessions(None).unwrap(), [session_id]);
    let resumed = rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(tool_calls(&lab), before, "nothing was ever sent");
    // A second decline finds nothing.
    assert!(rt.decline_sign_in(LOCAL_USER, id, None).is_err());
    rt.shutdown().await;
}

// A turn cancelled while it waits for a sign-in ends its held call unsent; a
// session is not closed, archived or deleted while the turn waits, and once it
// is cancelled nothing of the wait is left to list.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_call_is_withdrawn_when_its_turn_is_cancelled_and_its_session_closed_archived_or_deleted()
 {
    let lab = Lab::new(&["tracker"]).await;
    listed_then_signed_out(&lab).await;
    let before = tool_calls(&lab);
    let rt = lab.runtime(&[&script()[..3], &script()[..3], &script()[..3]].concat());
    for end in ["close", "archive", "delete"] {
        let (session_id, outcome) = prompted(&lab, &rt).await;
        assert_eq!(outcome.outcome, LoopOutcome::Waiting, "{end}");
        let [held] = operations_of(&lab, session_id, TOOL)[..] else {
            panic!("one call");
        };
        let refused = match end {
            "close" => rt
                .close(LOCAL_USER, session_id, Cancellation::new())
                .await
                .map(drop),
            "archive" => rt
                .archive(LOCAL_USER, session_id, Cancellation::new())
                .await
                .map(drop),
            _ => rt
                .delete(LOCAL_USER, session_id, true, Cancellation::new())
                .await
                .map(drop),
        };
        assert!(refused.is_err(), "{end} is refused while the call waits");
        assert_eq!(status_of(&lab, held), OperationStatus::Requested);

        let ended = rt.cancel_waiting(session_id).await.unwrap().unwrap();
        assert_eq!(ended.outcome, LoopOutcome::Cancelled);
        assert_eq!(status_of(&lab, held), OperationStatus::Cancelled);
        assert!(lab.events().iter().any(|e| matches!(&e.payload,
            DomainEvent::OperationCancelled(c)
                if c.operation_id == held && c.reason.contains("sign in"))));
        assert!(rt.pending_sign_ins(session_id).unwrap().is_empty());
        match end {
            "close" => drop(
                rt.close(LOCAL_USER, session_id, Cancellation::new())
                    .await
                    .unwrap(),
            ),
            "archive" => drop(
                rt.archive(LOCAL_USER, session_id, Cancellation::new())
                    .await
                    .unwrap(),
            ),
            _ => {
                let deleted = rt
                    .delete(LOCAL_USER, session_id, true, Cancellation::new())
                    .await
                    .unwrap();
                assert!(deleted.deleted);
            }
        }
    }
    // A sign-in now wakes nothing, and nothing was ever sent.
    lab.sign_in("tracker").await;
    assert!(rt.signed_in_sessions(None).unwrap().is_empty());
    assert_eq!(tool_calls(&lab), before);
    rt.shutdown().await;
}

// The wait outlives the host; the next host's recovery leaves the held call
// `REQUESTED` and the turn waiting, never settled as interrupted, and the
// sign-in then wakes it.
#[tokio::test(flavor = "multi_thread")]
async fn the_wait_survives_a_restart_and_is_not_settled_as_interrupted() {
    let lab = Lab::new(&["tracker"]).await;
    listed_then_signed_out(&lab).await;
    let before = tool_calls(&lab);
    let rt = lab.runtime(&script());
    let (session_id, _) = prompted(&lab, &rt).await;
    let [held] = operations_of(&lab, session_id, TOOL)[..] else {
        panic!("one call");
    };
    rt.shutdown().await;
    drop(rt);

    // The next host: recovery first, then its runtime.
    let cas = LocalCasArtifactStore::open(
        lab.dir.path().join("artifacts"),
        Arc::clone(&lab.db),
        lab.clock.clone(),
    )
    .unwrap();
    let mut recovery = HostRecovery::begin(
        HostKind::Daemon,
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
    )
    .unwrap();
    recovery
        .before_runtime(&lab.dir.path().join("state"), &cas)
        .unwrap();
    let rt = lab.runtime(&script()[3..]);
    recovery.finish(&rt).unwrap();
    assert_eq!(status_of(&lab, held), OperationStatus::Requested);
    assert!(waiting(&lab, session_id));
    assert!(
        !lab.events().iter().any(|e| matches!(&e.payload,
            DomainEvent::TurnCompleted(c) if c.outcome == LoopOutcome::Interrupted)),
        "never settled as interrupted"
    );
    assert_eq!(rt.pending_sign_ins(session_id).unwrap().len(), 1);
    assert!(
        rt.resumable_sessions().unwrap().is_empty(),
        "nothing to resume yet"
    );

    lab.sign_in("tracker").await;
    let resumed = rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(status_of(&lab, held), OperationStatus::Completed);
    assert_eq!(tool_calls(&lab), before + 1);
    rt.shutdown().await;
}

// A paused session's wait may be answered, by a sign-in or a decline, and its
// turn goes on only when the person resumes the session.
#[tokio::test(flavor = "multi_thread")]
async fn a_paused_sessions_wait_is_answered_and_its_turn_goes_on_at_resume() {
    let lab = Lab::new(&["tracker"]).await;
    listed_then_signed_out(&lab).await;
    let before = tool_calls(&lab);
    let rt = lab.runtime(&script());
    let (session_id, _) = prompted(&lab, &rt).await;
    rt.pause(LOCAL_USER, session_id).unwrap();
    lab.sign_in("tracker").await;
    // Not the host's to resume while paused.
    assert!(rt.signed_in_sessions(None).unwrap().is_empty());
    assert!(rt.resume(session_id, Cancellation::new()).await.is_err());
    assert_eq!(tool_calls(&lab), before);
    let resumed = rt
        .resume_as(LOCAL_USER, session_id, Cancellation::new())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(tool_calls(&lab), before + 1);
    rt.shutdown().await;
}

// Item 17: a server that refuses the call itself for more scope refused it
// before acting, so its operation ends definitely and, never back to
// `REQUESTED`, the call is asked again as a new operation held unsent; the
// scopes the server asked are kept for the next sign-in, which asks for them;
// the held call is then sent once.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_refused_for_more_scope_is_held_again_and_sent_once_after_consent() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    lab.sign_in("tracker").await;
    assert!(lab.call("tracker").await.0, "the catalog is listed");
    fake.set(|k| k.call_insufficient_scope = Some("issues:write".into()));
    let before = tool_calls(&lab);
    let rt = lab.runtime(&script());
    let (session_id, outcome) = prompted(&lab, &rt).await;
    assert_eq!(outcome.outcome, LoopOutcome::Waiting);
    let [refused, held] = operations_of(&lab, session_id, TOOL)[..] else {
        panic!("the refused call and the one held");
    };
    assert_eq!(
        status_of(&lab, refused),
        OperationStatus::Failed,
        "never UNKNOWN"
    );
    assert_eq!(status_of(&lab, held), OperationStatus::Requested);
    assert_eq!(
        tool_calls(&lab),
        before + 1,
        "refused once, never sent again"
    );
    let record: McpSessionRecord = lab
        .sessions()
        .store()
        .read(&lab.extension_id("tracker").to_string())
        .unwrap()
        .unwrap();
    assert_eq!(record.asked_scopes, ["issues:read", "issues:write"]);
    let pending = rt.pending_sign_ins(session_id).unwrap();
    assert_eq!(pending[0].scopes, ["issues:read", "issues:write"]);
    assert_eq!(pending[0].operation_id, held);

    // The person consents to more. (The fake's revocation of the session
    // the sign-in replaces would end every access token it issued, the new
    // one's too, and a renewal would then send the call twice, the first
    // refused; its server offers none here, so each request counted is one
    // the server served or refused for scope.)
    fake.set(|k| {
        k.call_insufficient_scope = None;
        k.revocation = false;
    });
    let shown = lab.sign_in("tracker").await.join("\n");
    assert!(shown.contains("issues:read issues:write"), "{shown}");
    // The answer that allowed the first was spent on it, sent and refused:
    // the second is asked about again before it is sent.
    let mut resumed = rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert!(lab.pending(session_id), "asked again: {resumed:?}");
    while resumed.outcome == LoopOutcome::Waiting && lab.pending(session_id) {
        lab.answer(session_id);
        resumed = rt.resume(session_id, Cancellation::new()).await.unwrap();
    }
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(status_of(&lab, held), OperationStatus::Completed);
    assert_eq!(tool_calls(&lab), before + 2, "the held call sent once");
    rt.shutdown().await;
}

// 's judgment: a search names an integration whose person has not signed in, by
// the name the person configured and in the host's own words, so the agent
// knows it exists; nothing its server says reaches the agent.
#[tokio::test(flavor = "multi_thread")]
async fn a_search_names_an_integration_that_needs_a_sign_in_in_the_hosts_words() {
    let lab = Lab::new(&["tracker"]).await;
    let rt = lab.runtime(&[
        call("integrations.search_tools", json!({"query": "anything"})),
        text("done"),
    ]);
    let session_id = rt.create_session("look").await.unwrap();
    rt.prompt(session_id, "find tools", Cancellation::new())
        .await
        .unwrap();
    let said = lab
        .observed(session_id, "integrations.search_tools")
        .pop()
        .unwrap();
    assert!(said.0, "{said:?}");
    assert!(
        said.1
            .contains("integration tracker needs its person to sign in"),
        "{said:?}"
    );
    assert!(
        !said.1.contains("Read an issue"),
        "no server text: {said:?}"
    );
    rt.shutdown().await;
}

// What a person's terminal does with no daemon serving, read and written
// through the store alone: a decline fails the held call as a daemon's does,
// and after a sign-in at the terminal the sessions it lets go on are found, a
// paused one included, for the person to resume.
#[tokio::test(flavor = "multi_thread")]
async fn the_terminal_declines_and_finds_what_a_sign_in_lets_go_on_through_the_store_alone() {
    let lab = Lab::new(&["tracker"]).await;
    listed_then_signed_out(&lab).await;
    let rt = lab.runtime(&[&script()[..3], &script()[..3]].concat());
    let (declined_session, _) = prompted(&lab, &rt).await;
    let (signed_session, _) = prompted(&lab, &rt).await;
    let id = lab.extension_id("tracker");
    let store = oath_store::SqliteEventStore::from_writer(&lab.writer);
    assert!(
        oath_runtime::session::signed_in_sessions_in(&lab.db, &store, id)
            .unwrap()
            .is_empty(),
        "nothing is over before the sign-in"
    );
    let declined = oath_runtime::session::decline_in(
        &lab.db,
        &store,
        &lab.writer,
        lab.clock.as_ref(),
        LOCAL_USER,
        id,
        "tracker",
        Some(declined_session),
    )
    .unwrap();
    assert_eq!(declined.sessions, [declined_session]);
    let [held] = operations_of(&lab, declined_session, TOOL)[..] else {
        panic!("one call");
    };
    assert_eq!(status_of(&lab, held), OperationStatus::Failed);
    // The other session's call still waits, and is found once signed in.
    rt.pause(LOCAL_USER, signed_session).unwrap();
    lab.sign_in("tracker").await;
    let found = oath_runtime::session::signed_in_sessions_in(&lab.db, &store, id).unwrap();
    assert!(found.contains(&signed_session), "{found:?}");
    rt.shutdown().await;
}

// A session whose connection to the server is open when its person signs out
// holds its next call unsent too: the session is read from its record before
// anything is sent, so the call never starts and fails, and stays one
// operation, `REQUESTED`.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_after_its_person_signs_out_mid_session_is_held_before_it_starts() {
    let lab = Lab::new(&["tracker"]).await;
    lab.sign_in("tracker").await;
    let rt = lab.runtime(&[
        call("integrations.search_tools", json!({"query": "issue"})),
        call("integrations.use", json!({"tool": TOOL})),
        call(TOOL, json!({"id": 7})),
        text("first"),
        call(TOOL, json!({"id": 8})),
        text("second"),
    ]);
    let session_id = rt.create_session("issues").await.unwrap();
    let mut outcome = rt
        .prompt(session_id, "check issue 7", Cancellation::new())
        .await
        .unwrap();
    while outcome.outcome == LoopOutcome::Waiting && lab.pending(session_id) {
        lab.answer(session_id);
        outcome = rt.resume(session_id, Cancellation::new()).await.unwrap();
    }
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    lab.host()
        .sign_out_integration("tracker", LOCAL_USER)
        .await
        .unwrap();
    let before = tool_calls(&lab);
    let mut outcome = rt
        .prompt(session_id, "and issue 8", Cancellation::new())
        .await
        .unwrap();
    while outcome.outcome == LoopOutcome::Waiting && lab.pending(session_id) {
        lab.answer(session_id);
        outcome = rt.resume(session_id, Cancellation::new()).await.unwrap();
    }
    assert_eq!(
        outcome.waiting_on_sign_in,
        Some(lab.extension_id("tracker"))
    );
    let calls = operations_of(&lab, session_id, TOOL);
    let [_, held] = calls[..] else {
        panic!("one call each prompt, never asked twice: {calls:?}");
    };
    assert_eq!(status_of(&lab, held), OperationStatus::Requested);
    assert_eq!(tool_calls(&lab), before, "nothing sent");
    rt.shutdown().await;
}

/// A runtime whose root may delegate and hand its child the tracker's tool:
/// the tools' grants with the catalog's and `integration.mcp.read`, views
/// kept in a directory of their own, and the lab's MCP sessions.
fn delegating_runtime(lab: &Lab, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
    let mut grants = oath_runtime::tool_capabilities();
    grants.extend(["integration.catalog.read", "integration.mcp.read"]);
    let config = oath_runtime::RuntimeConfig::new(
        lab.dir.path().join("workspace"),
        oath_runtime::ModelSource::Scripted {
            script: json!({ "turns": turns, "structured_output": true }).to_string(),
        },
    )
    .granting(grants)
    .unwrap()
    .with_state_dir(lab.dir.path().join("views"))
    .with_extension_directories(lab.directories())
    .with_mcp_sessions(lab.sessions());
    InProcessSessionRuntime::with_credential_resolver(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
        config,
        Arc::new(oath_execution::credential::HostCredentialResolver::new(
            Arc::new(crate::mcp_sign_in::MemoryKeyring::default()),
            Arc::new(crate::mcp_sign_in::NoEnvironment),
        )),
    )
    .unwrap()
}

/// The root delegates the tracker's tool to an explorer and joins it; the
/// child calls it, then answers; the root answers once joined.
fn delegating_script() -> Vec<serde_json::Value> {
    vec![
        call(
            "agents.delegate",
            json!({ "profile": "explorer", "objective": "check issue 7",
                    "budget": { "max_calls": 4 }, "tools": [TOOL] }),
        ),
        call("agents.join", json!({})),
        call(TOOL, json!({"id": 7})),
        text("the child is done"),
        text("done"),
    ]
}

/// Prompt a new session of `rt` to delegate, answering each question its
/// person is asked, a child's included, until it stops on something else.
async fn delegated(lab: &Lab, rt: &InProcessSessionRuntime) -> (SessionId, TurnOutcome) {
    let session_id = rt.create_session("issues").await.unwrap();
    let mut outcome = rt
        .prompt(session_id, "check issue 7", Cancellation::new())
        .await
        .unwrap();
    loop {
        let pending = oath_store::repository::approval::list_pending_for_session(
            &lab.db.reader().unwrap(),
            session_id,
        )
        .unwrap();
        let Some(question) = pending.first() else {
            break;
        };
        oath_execution::ApprovalDesk::new(
            Arc::clone(&lab.db),
            Arc::clone(&lab.writer),
            lab.clock.clone() as Arc<dyn oath_core::time::Clock>,
        )
        .resolve(
            question.id,
            oath_core::capability::ApprovalResolution::AllowedOnce,
            LOCAL_USER,
        )
        .unwrap();
        // A child that goes on to wait for a sign-in leaves its parent
        // joined, so the resume moved no root turn and says what still
        // waits.
        match rt.resume(session_id, Cancellation::new()).await {
            Ok(moved) => outcome = moved,
            Err(oath_runtime::RuntimeError::Refused(why)) => {
                assert!(why.contains("sign in"), "{why}");
            }
            Err(error) => panic!("{error}"),
        }
    }
    (session_id, outcome)
}

/// The session's one child.
fn the_child(lab: &Lab, session_id: SessionId) -> oath_core::agent::AgentInstance {
    let reader = lab.db.reader().unwrap();
    let root = session::get(&reader, session_id)
        .unwrap()
        .unwrap()
        .root_agent_id
        .unwrap();
    let children = oath_store::repository::agent::list_children(&reader, root).unwrap();
    assert_eq!(children.len(), 1, "one child");
    children.into_iter().next().unwrap()
}

// C, ('s carried case): a child handed a remote server's tool calls it while
// its person is signed out; the call is held unsent, the child's turn waiting
// durably on the integration and its parent joined on it, listed as the
// person's pending sign-in naming the child; the person's sign-in wakes it, and
// it is sent exactly once, the child ends, and its parent goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_childs_call_needing_a_sign_in_waits_with_its_parent_joined_and_is_woken_by_it() {
    let lab = Lab::new(&["tracker"]).await;
    listed_then_signed_out(&lab).await;
    let before = tool_calls(&lab);
    let rt = delegating_runtime(&lab, &delegating_script());
    let (session_id, outcome) = delegated(&lab, &rt).await;
    let id = lab.extension_id("tracker");
    assert_eq!(outcome.outcome, LoopOutcome::Waiting);
    let child = the_child(&lab, session_id);
    let [held] = operations_of(&lab, session_id, TOOL)[..] else {
        panic!("one call, the child's");
    };
    assert_eq!(status_of(&lab, held), OperationStatus::Requested);
    assert_eq!(tool_calls(&lab), before, "nothing of the call was sent");
    // The child's turn waits on the integration; its parent's on the join.
    let turns = session::list_turns(&lab.db.reader().unwrap(), session_id).unwrap();
    assert!(
        turns
            .iter()
            .any(|t| t.agent_id == Some(child.id) && t.status == TurnStatus::Waiting)
    );
    assert!(lab.events().iter().any(|e| e.agent_id == Some(child.id)
        && matches!(&e.payload, DomainEvent::TurnWaiting(w) if w.integration_id == Some(id))));
    assert!(
        turns
            .iter()
            .any(|t| t.agent_id != Some(child.id) && t.status == TurnStatus::Waiting),
        "its parent is joined on it"
    );
    let pending = rt.pending_sign_ins(session_id).unwrap();
    assert_eq!(pending.len(), 1, "{pending:?}");
    assert_eq!(pending[0].agent_id, child.id, "the person sees whose call");
    assert_eq!(pending[0].operation_id, held);
    assert!(rt.resume(session_id, Cancellation::new()).await.is_err());

    lab.sign_in("tracker").await;
    assert_eq!(rt.signed_in_sessions(Some(id)).unwrap(), [session_id]);
    let resumed = rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(status_of(&lab, held), OperationStatus::Completed);
    assert_eq!(tool_calls(&lab), before + 1, "sent once, never twice");
    assert!(rt.pending_sign_ins(session_id).unwrap().is_empty());
    rt.shutdown().await;
}

// A child's held call is declined like the root's, failing definitely with
// nothing sent while the child and its parent go on; and withdrawn, ended
// unsent, when its session's waiting turns are cancelled.
#[tokio::test(flavor = "multi_thread")]
async fn a_childs_held_call_is_declined_or_withdrawn_as_a_roots_is() {
    let lab = Lab::new(&["tracker"]).await;
    listed_then_signed_out(&lab).await;
    let before = tool_calls(&lab);
    let id = lab.extension_id("tracker");

    let rt = delegating_runtime(&lab, &delegating_script());
    let (session_id, _) = delegated(&lab, &rt).await;
    let [held] = operations_of(&lab, session_id, TOOL)[..] else {
        panic!("one call");
    };
    let declined = rt
        .decline_sign_in(LOCAL_USER, id, Some(session_id))
        .unwrap();
    assert_eq!(declined.operations, [held]);
    assert_eq!(status_of(&lab, held), OperationStatus::Failed);
    let resumed = rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(
        resumed.outcome,
        LoopOutcome::TurnComplete,
        "the child and its parent go on"
    );
    rt.shutdown().await;

    let rt = delegating_runtime(&lab, &delegating_script());
    let (session_id, _) = delegated(&lab, &rt).await;
    let [held] = operations_of(&lab, session_id, TOOL)[..] else {
        panic!("one call");
    };
    assert_eq!(status_of(&lab, held), OperationStatus::Requested);
    rt.cancel_waiting(session_id).await.unwrap();
    assert_eq!(status_of(&lab, held), OperationStatus::Cancelled);
    assert!(rt.pending_sign_ins(session_id).unwrap().is_empty());
    assert_eq!(tool_calls(&lab), before, "nothing was ever sent");
    rt.shutdown().await;
}

/// One response holding two calls, `first` then `second`, each a tool and
/// its arguments.
fn two_calls(
    first: (&str, serde_json::Value),
    second: (&str, serde_json::Value),
) -> serde_json::Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [
            { "kind": "TOOL_CALL", "call_id": "1", "name": first.0,
              "arguments": first.1.to_string() },
            { "kind": "TOOL_CALL", "call_id": "2", "name": second.0,
              "arguments": second.1.to_string() },
        ]
    })
}

/// Make the tracker's `get_issue` a write, which its person is asked about.
fn tracker_writes(lab: &Lab) {
    std::fs::write(
        lab.dir.path().join("config/integrations/tracker.toml"),
        format!(
            "schema_version = 1\ntransport = \"http\"\nurl = \"{}\"\ncredential = \"tracker-oauth\"\n",
            lab.fake("tracker").resource()
        ),
    )
    .unwrap();
}

/// Answer `operation_id`'s question in `session_id`, as its person, with
/// `resolution`.
fn resolve(
    lab: &Lab,
    session_id: SessionId,
    operation_id: OperationId,
    resolution: oath_core::capability::ApprovalResolution,
) {
    let reader = lab.db.reader().unwrap();
    let task = session::get(&reader, session_id)
        .unwrap()
        .unwrap()
        .current_task_id
        .unwrap();
    let asked = oath_store::repository::approval::list_for_task(&reader, task)
        .unwrap()
        .into_iter()
        .find(|a| {
            a.operation_id == Some(operation_id)
                && a.status == oath_core::capability::ApprovalStatus::Pending
        })
        .expect("its question is pending");
    oath_execution::ApprovalDesk::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone() as Arc<dyn oath_core::time::Clock>,
    )
    .resolve(asked.id, resolution, LOCAL_USER)
    .unwrap();
}

/// Prompt a new session of `rt`, answering each question asked once, until
/// the turn waits on two questions about `tools`' calls at once: their
/// operations, in the order asked.
async fn asked_together(
    lab: &Lab,
    rt: &InProcessSessionRuntime,
    tools: [&str; 2],
) -> (SessionId, [OperationId; 2]) {
    let session_id = rt.create_session("issues").await.unwrap();
    let mut outcome = rt
        .prompt(session_id, "check issues 7 and 8", Cancellation::new())
        .await
        .unwrap();
    loop {
        assert_eq!(outcome.outcome, LoopOutcome::Waiting, "{outcome:?}");
        let first = operations_of(lab, session_id, tools[0]);
        let second = operations_of(lab, session_id, tools[1]);
        let ours: Vec<OperationId> = if tools[0] == tools[1] {
            first
        } else {
            first.into_iter().chain(second).collect()
        };
        if let [a, b] = ours[..] {
            assert_eq!(outcome.waiting_on.len(), 2, "both asked at once");
            return (session_id, [a, b]);
        }
        lab.answer(session_id);
        outcome = rt.resume(session_id, Cancellation::new()).await.unwrap();
    }
}

// ("a call's own answer decides it"): two writes to an integration whose person
// is not signed in, asked together, the first allowed for the task and the
// second denied; the resumption holds the first for the sign-in before it
// reaches the second. The denied call is never taken for one held for the
// sign-in: it is not listed as waiting for it, and once the person signs in it
// ends denied, never sent, though the first answer's grant would cover it.
#[tokio::test(flavor = "multi_thread")]
async fn a_denied_call_a_resumption_did_not_reach_is_never_held_for_a_sign_in_nor_sent() {
    let lab = Lab::new(&["tracker"]).await;
    tracker_writes(&lab);
    listed_then_signed_out(&lab).await;
    let before = tool_calls(&lab);
    let id = lab.extension_id("tracker");
    let rt = lab.runtime(&[
        call("integrations.search_tools", json!({"query": "issue"})),
        call("integrations.use", json!({"tool": TOOL})),
        two_calls((TOOL, json!({"id": 7})), (TOOL, json!({"id": 8}))),
        text("done"),
    ]);
    let (session_id, [seven, eight]) = asked_together(&lab, &rt, [TOOL, TOOL]).await;
    resolve(
        &lab,
        session_id,
        seven,
        oath_core::capability::ApprovalResolution::AllowedTask,
    );
    resolve(
        &lab,
        session_id,
        eight,
        oath_core::capability::ApprovalResolution::Denied,
    );

    let waiting = rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(waiting.outcome, LoopOutcome::Waiting);
    assert_eq!(waiting.waiting_on_sign_in, Some(id));
    let pending: Vec<OperationId> = rt
        .pending_sign_ins(session_id)
        .unwrap()
        .iter()
        .map(|p| p.operation_id)
        .collect();
    assert_eq!(pending, [seven], "the denied call waits for no sign-in");
    assert_eq!(tool_calls(&lab), before, "nothing sent yet");

    lab.sign_in("tracker").await;
    let resumed = rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(status_of(&lab, seven), OperationStatus::Completed);
    assert_eq!(status_of(&lab, eight), OperationStatus::Failed);
    assert!(lab.events().iter().any(|e| matches!(&e.payload,
        DomainEvent::OperationFailed(f) if f.operation_id == eight && f.error.contains("denied"))));
    assert_eq!(
        tool_calls(&lab),
        before + 1,
        "the denied call was never sent"
    );
    rt.shutdown().await;
}

// A call to another integration, allowed, that a resumption did not reach
// because an earlier call of its response was held for a sign-in, waits on its
// own answer and on no sign-in: it is not listed as waiting for one, a decline
// does not fail it, and once the turn goes on it is sent on the answer it was
// given.
#[tokio::test(flavor = "multi_thread")]
async fn an_allowed_call_a_resumption_did_not_reach_is_not_held_for_a_sign_in() {
    let lab = Lab::new(&["tracker", "vault"]).await;
    tracker_writes(&lab);
    lab.sign_in("vault").await;
    assert!(lab.call("vault").await.0, "the vault's catalog is listed");
    listed_then_signed_out(&lab).await;
    let id = lab.extension_id("tracker");
    let vault_tool = "mcp.vault.get_issue";
    let vault_calls = || {
        lab.fake("vault")
            .seen()
            .iter()
            .filter(|s| s.target == "/mcp" && s.body.contains("\"tools/call\""))
            .count()
    };
    let vault_before = vault_calls();
    let rt = lab.runtime(&[
        call("integrations.search_tools", json!({"query": "issue"})),
        call("integrations.use", json!({"tool": TOOL})),
        call("integrations.use", json!({"tool": vault_tool})),
        two_calls((TOOL, json!({"id": 7})), (vault_tool, json!({"id": 8}))),
        text("done"),
    ]);
    let (session_id, [seven, eight]) = asked_together(&lab, &rt, [TOOL, vault_tool]).await;
    resolve(
        &lab,
        session_id,
        seven,
        oath_core::capability::ApprovalResolution::AllowedOnce,
    );
    resolve(
        &lab,
        session_id,
        eight,
        oath_core::capability::ApprovalResolution::AllowedOnce,
    );

    let waiting = rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(waiting.waiting_on_sign_in, Some(id));
    let pending = rt.pending_sign_ins(session_id).unwrap();
    assert_eq!(pending.len(), 1, "{pending:?}");
    assert_eq!(pending[0].operation_id, seven);

    let declined = rt
        .decline_sign_in(LOCAL_USER, id, Some(session_id))
        .unwrap();
    assert_eq!(declined.operations, [seven]);
    assert_eq!(status_of(&lab, eight), OperationStatus::Requested);
    let resumed = rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(status_of(&lab, seven), OperationStatus::Failed);
    assert_eq!(status_of(&lab, eight), OperationStatus::Completed);
    assert_eq!(vault_calls(), vault_before + 1, "sent once, on its answer");
    rt.shutdown().await;
}

/// Answer every question `session_id` waits on, as its person, for the
/// session, until its turn stops on something other than a question.
async fn answered_for_the_session(
    lab: &Lab,
    rt: &InProcessSessionRuntime,
    session_id: SessionId,
    mut outcome: TurnOutcome,
) -> TurnOutcome {
    while outcome.outcome == LoopOutcome::Waiting && lab.pending(session_id) {
        let reader = lab.db.reader().unwrap();
        let pending =
            oath_store::repository::approval::list_pending_for_session(&reader, session_id)
                .unwrap();
        drop(reader);
        for asked in pending {
            oath_execution::ApprovalDesk::new(
                Arc::clone(&lab.db),
                Arc::clone(&lab.writer),
                lab.clock.clone() as Arc<dyn oath_core::time::Clock>,
            )
            .resolve(
                asked.id,
                oath_core::capability::ApprovalResolution::AllowedSession,
                LOCAL_USER,
            )
            .unwrap();
        }
        outcome = rt.resume(session_id, Cancellation::new()).await.unwrap();
    }
    outcome
}

// A sign-in that commits after a call was held for it and before its turn's
// `turn.waiting`, while another call of the same response is still in flight,
// wakes the wait: the held call is sent once and the turn goes on, rather than
// waiting on a sign-in that has already come.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_committed_between_a_calls_hold_and_its_wait_wakes_the_wait() {
    let lab = Lab::new(&["tracker", "vault"]).await;
    lab.sign_in("tracker").await;
    lab.sign_in("vault").await;
    let vault_tool = "mcp.vault.get_issue";
    let rt = lab.runtime(&[
        // First, each tool used once and allowed for the session, so the
        // second prompt's calls run in its response's first pass.
        call("integrations.search_tools", json!({"query": "issue"})),
        call("integrations.use", json!({"tool": TOOL})),
        call("integrations.use", json!({"tool": vault_tool})),
        call(TOOL, json!({"id": 1})),
        call(vault_tool, json!({"id": 2})),
        text("warm"),
        two_calls((TOOL, json!({"id": 7})), (vault_tool, json!({"id": 8}))),
        text("done"),
    ]);
    let session_id = rt.create_session("issues").await.unwrap();
    let first = rt
        .prompt(session_id, "look around", Cancellation::new())
        .await
        .unwrap();
    let first = answered_for_the_session(&lab, &rt, session_id, first).await;
    assert_eq!(first.outcome, LoopOutcome::TurnComplete, "{first:?}");
    lab.host()
        .sign_out_integration("tracker", LOCAL_USER)
        .await
        .unwrap();
    let before = tool_calls(&lab);
    let gate = Arc::new(oath_inference::oauth::testing::CallGate::default());
    lab.fake("vault")
        .set(|k| k.call_gate = Some(Arc::clone(&gate)));

    // The tracker's call is held, and the vault's is in flight: the person
    // signs in now, before the turn writes its wait.
    let drive = rt.prompt(session_id, "check issues 7 and 8", Cancellation::new());
    let sign_in = async {
        tokio::time::timeout(std::time::Duration::from_secs(60), gate.arrived.notified())
            .await
            .expect("the vault's call arrived");
        lab.sign_in("tracker").await;
        gate.release.notify_one();
    };
    let (outcome, ()) = tokio::join!(drive, sign_in);
    let outcome = outcome.unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    let held = *operations_of(&lab, session_id, TOOL).last().unwrap();
    assert_eq!(status_of(&lab, held), OperationStatus::Completed);
    assert_eq!(tool_calls(&lab), before + 1, "sent once");
    assert!(!waiting(&lab, session_id));
    rt.shutdown().await;
}
