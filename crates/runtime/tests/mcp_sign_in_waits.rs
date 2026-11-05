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

// A request to the callback's path carrying another state, a forged one, or
// none, is told it is not this sign-in's: nothing is kept or recorded, the
// listener stays open and the call still waits; the browser's own callback then
// completes the sign-in, and the held call goes on. The first such request
// ended the sign-in, which any local process could do.
#[tokio::test(flavor = "multi_thread")]
async fn a_forged_callback_is_told_it_is_not_this_sign_in_and_the_wait_goes_on() {
    let lab = Lab::new(&["tracker"]).await;
    listed_then_signed_out(&lab).await;
    let before = tool_calls(&lab);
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
    for forged in [
        "/callback?code=stolen&state=forged",
        "/callback?code=stolen",
        "/callback",
    ] {
        use std::io::{Read as _, Write as _};
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(stream, "GET {forged} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
        let mut page = String::new();
        let _ = stream.read_to_string(&mut page);
        assert!(page.starts_with("HTTP/1.1 400"), "{forged}: {page}");
        assert!(page.contains("not the sign-in"), "{page}");
    }
    // Still listening, nothing kept or recorded, the call still waiting.
    assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());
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
    assert!(rt.resume(session_id, Cancellation::new()).await.is_err());
    // A second request is given the same sign-in, still under way.
    assert!(
        rt.start_sign_in(LOCAL_USER, id)
            .await
            .unwrap()
            .already_started
    );
    assert!(
        lab.fake("tracker")
            .seen()
            .iter()
            .all(|s| !s.body.contains("stolen")),
        "the forged code was never exchanged"
    );

    // The browser's own callback completes it.
    let address = started.address.clone();
    let browser = Arc::clone(lab.fake("tracker"));
    std::thread::spawn(move || browse(&browser, &address))
        .join()
        .unwrap();
    until("the sign-in's commit", || {
        lab.events()
            .iter()
            .filter(|e| matches!(e.payload, DomainEvent::IntegrationSignedIn(_)))
            .count()
            > signed_before
    })
    .await;
    until("the listener's close", || {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_err()
    })
    .await;
    let resumed = rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(tool_calls(&lab), before + 1, "sent once");
    rt.shutdown().await;
}

// The browser's callback with this sign-in's state and `access_denied` ends the
// sign-in, as a decline: nothing is kept or recorded, the listener closes, and
// the call still waits for a sign-in.
#[tokio::test(flavor = "multi_thread")]
async fn a_decline_with_this_sign_ins_state_ends_it() {
    let lab = Lab::new(&["tracker"]).await;
    listed_then_signed_out(&lab).await;
    let rt = lab.runtime(&script());
    let (session_id, _) = prompted(&lab, &rt).await;
    let id = lab.extension_id("tracker");
    let started = rt.start_sign_in(LOCAL_USER, id).await.unwrap();
    let port = oath_inference::oauth::testing::FakeMcpAuth::callback_port(&started.address);
    let state = started
        .address
        .split("state=")
        .nth(1)
        .and_then(|rest| rest.split('&').next())
        .unwrap()
        .to_owned();
    {
        use std::io::{Read as _, Write as _};
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(
            stream,
            "GET /callback?error=access_denied&state={state} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
        )
        .unwrap();
        let mut page = String::new();
        let _ = stream.read_to_string(&mut page);
        assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    }
    until("the listener's close", || {
        std::net::TcpStream::connect(("127.0.0.1", port)).is_err()
    })
    .await;
    let kept = oath_runtime::mcp_sign_in::state(&lab.sessions(), &lab.target("tracker")).unwrap();
    assert!(!kept.signed_in, "nothing kept");
    assert!(waiting(&lab, session_id));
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
    assert_eq!(
        record.asked_scopes,
        ["openid", "issues:read", "issues:write"]
    );
    let pending = rt.pending_sign_ins(session_id).unwrap();
    assert_eq!(pending[0].scopes, ["openid", "issues:read", "issues:write"]);
    assert_eq!(pending[0].operation_id, held);
    // The replacement is recorded as held, the model's.
    let holds = holds_of(&lab, held);
    assert!(
        !holds.is_empty() && holds.iter().all(|h| !h.from_code),
        "{holds:?}"
    );
    assert!(
        holds_of(&lab, refused).is_empty(),
        "the refused call was sent"
    );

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
    .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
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

// ── A call from Python that needs a sign-in ────────────────────────────────
//
// A call from an execution's code to a server that needs its person's sign-in
// waits inside its execution, its turn `RUNNING` and never waiting, is listed
// as a pending sign-in `from_code`, and is sent once after the person signs in,
// or raises when they decline or no sign-in comes; the wait is not counted
// against the execution's timeout; an execution that ends first ends the call
// unsent.

/// Two prompts' turns: the first searches and selects the tracker's tool
/// and calls it directly; the second runs `code`, with `timeout_ms` when
/// given; each then answers.
fn from_code(code: &str, timeout_ms: Option<u64>) -> Vec<serde_json::Value> {
    let mut arguments = json!({ "code": code });
    if let Some(ms) = timeout_ms {
        arguments["timeout_ms"] = json!(ms);
    }
    vec![
        call("integrations.search_tools", json!({"query": "issue"})),
        call("integrations.use", json!({"tool": TOOL})),
        call(TOOL, json!({"id": 7})),
        text("first"),
        call("python.execute", arguments),
        text("done"),
    ]
}

/// A session of `rt` whose first turn called the tracker's tool while its
/// person was signed in, they allowing it for the session, so a later call
/// from code is asked nothing but their sign-in; then they sign out, unless
/// `stay`.
async fn allowed_for_the_session(lab: &Lab, rt: &InProcessSessionRuntime, stay: bool) -> SessionId {
    lab.sign_in("tracker").await;
    let session_id = rt.create_session("issues").await.unwrap();
    let first = rt
        .prompt(session_id, "check issue 7", Cancellation::new())
        .await
        .unwrap();
    let first = answered_for_the_session(lab, rt, session_id, first).await;
    assert_eq!(first.outcome, LoopOutcome::TurnComplete, "{first:?}");
    if !stay {
        lab.host()
            .sign_out_integration("tracker", LOCAL_USER)
            .await
            .unwrap();
    }
    session_id
}

/// The tracker's calls from code in `session_id`: every call of its tool
/// but the first turn's.
fn code_calls(lab: &Lab, session_id: SessionId) -> Vec<OperationId> {
    operations_of(lab, session_id, TOOL)[1..].to_vec()
}

/// Code that calls the tracker's tool and prints how it went: `got=` and
/// the issue's text, or the error's class and whether it is a denial; and
/// then that it went on.
const CALLS: &str = "import oath\n\
    try:\n    \
        r = await oath.integrations.call('mcp.tracker.get_issue', id=7)\n    \
        print('got=' + r.text)\n\
    except oath.OathError as e:\n    \
        print('raised=' + type(e).__name__, isinstance(e, oath.CapabilityDenied), str(e))\n\
    print('went on')\n";

/// `turn`, which a person beside it lets go on, within four minutes: a turn
/// that never ends fails the test rather than holding it.
async fn within<T>(turn: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(240), turn)
        .await
        .expect("the turn ended")
}

/// Wait, three minutes at most, since a kernel's first start provisions
/// its runtime, until `ready` holds.
async fn eventually(what: &str, ready: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
    while !ready() {
        assert!(std::time::Instant::now() < deadline, "{what} did not come");
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

/// The one call from code `session_id` holds for a sign-in, once it does.
async fn held_from_code(
    rt: &InProcessSessionRuntime,
    session_id: SessionId,
) -> oath_runtime::session::PendingSignIn {
    eventually("a call from code held for a sign-in", || {
        rt.pending_sign_ins(session_id)
            .unwrap()
            .iter()
            .any(|p| p.from_code)
    })
    .await;
    let pending = rt.pending_sign_ins(session_id).unwrap();
    let [held] = &pending[..] else {
        panic!("one call held: {pending:?}");
    };
    held.clone()
}

/// What the session's execution said, as its operation's ending records it.
fn executed(lab: &Lab, session_id: SessionId) -> String {
    lab.observed(session_id, "python.execute")
        .into_iter()
        .map(|(_, said)| said)
        .collect::<Vec<_>>()
        .join("\n")
}

/// The `integration.sign_in.requested` events of `operation_id`.
fn holds_of(
    lab: &Lab,
    operation_id: OperationId,
) -> Vec<oath_core::event::IntegrationSignInRequested> {
    lab.events()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::IntegrationSignInRequested(held) if held.operation_id == operation_id => {
                Some(held)
            }
            _ => None,
        })
        .collect()
}

// A call from Python whose person is not signed in is held unsent inside its
// execution, its operation `REQUESTED` and its turn running, never waiting; the
// hold is recorded `from_code` and listed as a pending sign-in naming the call,
// the turn and the integration; it waits past the execution's own timeout,
// which the time waited is not counted against; once the person signs in at the
// terminal it is sent exactly once, under its own operation, and its value
// returned to the code; and no token reaches an event, the snapshot or what the
// code was told.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_from_code_needing_a_sign_in_waits_in_its_execution_and_is_sent_once_after_it() {
    let lab = Lab::new(&["tracker"]).await;
    let rt = lab.runtime_with_python(&from_code(CALLS, Some(3000)), true);
    let session_id = allowed_for_the_session(&lab, &rt, false).await;
    let before = tool_calls(&lab);
    let id = lab.extension_id("tracker");
    let drive = rt.prompt(session_id, "check issue 7 from code", Cancellation::new());
    let person = async {
        let held = held_from_code(&rt, session_id).await;
        assert_eq!(held.integration_id, id);
        assert_eq!(held.integration, "tracker");
        assert_eq!(held.tool, TOOL);
        assert_eq!(
            status_of(&lab, held.operation_id),
            OperationStatus::Requested
        );
        let turn = session::get_turn(&lab.db.reader().unwrap(), held.turn_id)
            .unwrap()
            .unwrap();
        assert_eq!(turn.status, TurnStatus::Running, "the turn never waits");
        assert!(!waiting(&lab, session_id));
        let [recorded] = &holds_of(&lab, held.operation_id)[..] else {
            panic!("held once");
        };
        assert!(recorded.from_code);
        assert_eq!(
            (recorded.integration_id, recorded.turn_id),
            (id, held.turn_id)
        );
        assert_eq!(tool_calls(&lab), before, "nothing of the call was sent");
        // Past the execution's own timeout: the wait is the person's.
        tokio::time::sleep(std::time::Duration::from_millis(4000)).await;
        assert_eq!(
            status_of(&lab, held.operation_id),
            OperationStatus::Requested
        );
        let shown = format!("{:?}", rt.pending_sign_ins(session_id).unwrap());
        lab.sign_in("tracker").await;
        (held, shown)
    };
    let (outcome, (held, shown)) = within(async { tokio::join!(drive, person) }).await;
    let outcome = outcome.unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    assert_eq!(
        status_of(&lab, held.operation_id),
        OperationStatus::Completed
    );
    assert_eq!(
        code_calls(&lab, session_id),
        [held.operation_id],
        "the very call held"
    );
    assert_eq!(tool_calls(&lab), before + 1, "sent once, never twice");
    let said = executed(&lab, session_id);
    assert!(said.contains("got=issue 7 is open"), "{said}");
    assert!(said.contains("went on"), "{said}");
    assert!(!said.contains("timeout"), "{said}");
    assert!(rt.pending_sign_ins(session_id).unwrap().is_empty());
    assert!(
        !lab.events().iter().any(|e| matches!(&e.payload,
            DomainEvent::TurnWaiting(w) if w.turn_id == held.turn_id)),
        "the code's turn never waited"
    );
    let issued = lab.fake("tracker").issued();
    assert!(!issued.is_empty());
    for (what, text) in [
        ("an event", format!("{:?}", lab.events())),
        ("the snapshot", shown),
        ("the code", said),
    ] {
        assert_eq!(holds_any(&text, &issued), None, "a token in {what}");
    }
    rt.shutdown().await;
}

// The person declines; the decline is recorded for the session, naming the
// call, and the execution reads it and ends the call `FAILED`, never sent,
// raising `oath.SignInDeclined`, a kind of `CapabilityDenied`; the code goes
// on, and the turn with it, which never waited and is not among the sessions a
// decline resumes.
#[tokio::test(flavor = "multi_thread")]
async fn a_decline_raises_sign_in_declined_in_the_code_which_goes_on() {
    let lab = Lab::new(&["tracker"]).await;
    let rt = lab.runtime_with_python(&from_code(CALLS, None), true);
    let session_id = allowed_for_the_session(&lab, &rt, false).await;
    let before = tool_calls(&lab);
    let id = lab.extension_id("tracker");
    let drive = rt.prompt(session_id, "check issue 7 from code", Cancellation::new());
    let person = async {
        let held = held_from_code(&rt, session_id).await;
        let declined = rt.decline_sign_in(LOCAL_USER, id, None).unwrap();
        assert_eq!(declined.operations, [held.operation_id]);
        assert!(
            declined.sessions.is_empty(),
            "its turn runs; nothing to resume"
        );
        // Before its execution, which runs beside this, has read the
        // decline: the call is still `REQUESTED`, but no longer pending, and
        // a second decline finds nothing.
        assert_eq!(
            status_of(&lab, held.operation_id),
            OperationStatus::Requested
        );
        assert!(rt.pending_sign_ins(session_id).unwrap().is_empty());
        assert!(rt.decline_sign_in(LOCAL_USER, id, None).is_err());
        held
    };
    let (outcome, held) = within(async { tokio::join!(drive, person) }).await;
    assert_eq!(outcome.unwrap().outcome, LoopOutcome::TurnComplete);
    let declined: Vec<_> = lab
        .events()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::IntegrationSignInDeclined(d) => Some((e.principal_id, e.session_id, d)),
            _ => None,
        })
        .collect();
    let [(principal, session, decline)] = &declined[..] else {
        panic!("one decline: {declined:?}");
    };
    assert_eq!((*principal, *session), (Some(LOCAL_USER), Some(session_id)));
    assert_eq!(decline.operation_ids, [held.operation_id]);
    assert_eq!(decline.declined_by, LOCAL_USER);
    assert_eq!(status_of(&lab, held.operation_id), OperationStatus::Failed);
    let said = executed(&lab, session_id);
    assert!(said.contains("raised=SignInDeclined True"), "{said}");
    assert!(said.contains("went on"), "{said}");
    assert_eq!(tool_calls(&lab), before, "never sent");
    assert!(rt.pending_sign_ins(session_id).unwrap().is_empty());
    // Nothing waits now, so a second decline is refused.
    assert!(rt.decline_sign_in(LOCAL_USER, id, None).is_err());
    rt.shutdown().await;
}

// ("Provisional, an approval's lapse"): a wait no sign-in ends lapses after a
// day by the host's clock, the call ending `FAILED`, never sent, and the code
// raising `oath.SignInRequired`, saying no sign-in came.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_wait_from_code_lapses_after_a_day_raising_sign_in_required() {
    let lab = Lab::new(&["tracker"]).await;
    // The code goes on for a while after its call raises, so its turn is
    // still running when the call has ended.
    let code = format!("{CALLS}import time\ntime.sleep(3)\n");
    let rt = lab.runtime_with_python(&from_code(&code, None), true);
    let session_id = allowed_for_the_session(&lab, &rt, false).await;
    let before = tool_calls(&lab);
    let drive = rt.prompt(session_id, "check issue 7 from code", Cancellation::new());
    let person = async {
        let held = held_from_code(&rt, session_id).await;
        // Short of a day, still held.
        lab.clock
            .advance(oath_runtime::waits::SIGN_IN_LIFETIME - std::time::Duration::from_secs(60));
        tokio::time::sleep(oath_runtime::waits::ANSWER_POLL * 3).await;
        assert_eq!(
            status_of(&lab, held.operation_id),
            OperationStatus::Requested
        );
        lab.clock.advance(std::time::Duration::from_secs(61));
        // Lapsed: no longer pending, though its turn still runs and nothing
        // signed in or declined.
        eventually("the lapse", || {
            status_of(&lab, held.operation_id) == OperationStatus::Failed
        })
        .await;
        let turn = session::get_turn(&lab.db.reader().unwrap(), held.turn_id)
            .unwrap()
            .unwrap();
        assert_eq!(turn.status, TurnStatus::Running);
        assert!(rt.pending_sign_ins(session_id).unwrap().is_empty());
        held
    };
    let (outcome, held) = within(async { tokio::join!(drive, person) }).await;
    assert_eq!(outcome.unwrap().outcome, LoopOutcome::TurnComplete);
    assert_eq!(status_of(&lab, held.operation_id), OperationStatus::Failed);
    let said = executed(&lab, session_id);
    assert!(said.contains("raised=SignInRequired False"), "{said}");
    assert!(said.contains("no sign-in"), "{said}");
    assert_eq!(tool_calls(&lab), before, "never sent");
    assert!(rt.pending_sign_ins(session_id).unwrap().is_empty());
    rt.shutdown().await;
}

// ("Ending first"): the turn cancelled while its code waits for a sign-in ends
// the call `CANCELLED`, never sent, and the pending sign-in leaves the
// snapshot; a sign-in after it sends nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_turn_cancelled_while_its_code_waits_for_a_sign_in_ends_the_call_unsent() {
    let lab = Lab::new(&["tracker"]).await;
    let rt = lab.runtime_with_python(&from_code(CALLS, None), true);
    let session_id = allowed_for_the_session(&lab, &rt, false).await;
    let before = tool_calls(&lab);
    let cancellation = Cancellation::new();
    let drive = rt.prompt(session_id, "check issue 7 from code", cancellation.clone());
    let person = async {
        let held = held_from_code(&rt, session_id).await;
        cancellation.cancel();
        held
    };
    let (outcome, held) = within(async { tokio::join!(drive, person) }).await;
    assert_eq!(outcome.unwrap().outcome, LoopOutcome::Cancelled);
    assert_eq!(
        status_of(&lab, held.operation_id),
        OperationStatus::Cancelled
    );
    assert!(rt.pending_sign_ins(session_id).unwrap().is_empty());
    lab.sign_in("tracker").await;
    tokio::time::sleep(oath_runtime::waits::ANSWER_POLL * 2).await;
    assert_eq!(tool_calls(&lab), before, "never sent");
    assert_eq!(
        status_of(&lab, held.operation_id),
        OperationStatus::Cancelled
    );
    rt.shutdown().await;
}

// A server that refuses the code's call itself, for more scope, refused it
// before acting, so that operation ends `FAILED`, never `UNKNOWN`; the code's
// call goes on waiting inside its execution, held again as a new `REQUESTED`
// operation recorded `from_code`; the person consents to more, and the call is
// sent once more under the new operation, its value returned to the code.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_from_code_refused_for_more_scope_is_held_again_and_sent_once_after_consent() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    let rt = lab.runtime_with_python(&from_code(CALLS, None), true);
    let session_id = allowed_for_the_session(&lab, &rt, true).await;
    fake.set(|k| k.call_insufficient_scope = Some("issues:write".into()));
    let before = tool_calls(&lab);
    let drive = rt.prompt(session_id, "check issue 7 from code", Cancellation::new());
    let person = async {
        let held = held_from_code(&rt, session_id).await;
        assert_eq!(held.scopes, ["openid", "issues:read", "issues:write"]);
        fake.set(|k| {
            k.call_insufficient_scope = None;
            k.revocation = false;
        });
        lab.sign_in("tracker").await;
        held
    };
    let (outcome, held) = within(async { tokio::join!(drive, person) }).await;
    assert_eq!(outcome.unwrap().outcome, LoopOutcome::TurnComplete);
    let [refused, again] = code_calls(&lab, session_id)[..] else {
        panic!("the refused call and the one held in its place");
    };
    assert_eq!(again, held.operation_id);
    assert_eq!(
        status_of(&lab, refused),
        OperationStatus::Failed,
        "never UNKNOWN"
    );
    assert_eq!(status_of(&lab, again), OperationStatus::Completed);
    assert!(
        holds_of(&lab, refused).is_empty(),
        "the refused call was sent, never held"
    );
    assert!(holds_of(&lab, again).iter().all(|h| h.from_code));
    assert_eq!(tool_calls(&lab), before + 2, "refused once, then sent once");
    let said = executed(&lab, session_id);
    assert!(said.contains("got=issue 7 is open"), "{said}");
    rt.shutdown().await;
}

// ("No person to ask"): on a host with no person to ask, an evaluation lab's, a
// call from code that needs a sign-in raises `oath.SignInRequired` at once, as
// one needing an approval raises `ApprovalRequired`: nothing is held, recorded
// as held or listed, and nothing sent.
#[tokio::test(flavor = "multi_thread")]
async fn on_a_host_with_no_person_a_call_from_code_needing_a_sign_in_raises_at_once() {
    let lab = Lab::new(&["tracker"]).await;
    let rt = lab.runtime_with_python(&from_code(CALLS, None), false);
    let session_id = allowed_for_the_session(&lab, &rt, false).await;
    let before = tool_calls(&lab);
    let outcome = tokio::time::timeout(
        std::time::Duration::from_secs(180),
        rt.prompt(session_id, "check issue 7 from code", Cancellation::new()),
    )
    .await
    .expect("it never waits for a person")
    .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);
    let said = executed(&lab, session_id);
    assert!(said.contains("raised=SignInRequired False"), "{said}");
    assert!(said.contains("went on"), "{said}");
    let [call] = code_calls(&lab, session_id)[..] else {
        panic!("one call from code");
    };
    assert_eq!(status_of(&lab, call), OperationStatus::Failed);
    assert!(holds_of(&lab, call).is_empty(), "never held");
    assert_eq!(tool_calls(&lab), before);
    rt.shutdown().await;
}

// ("A need the server reveals only in its answer to the call's own request, a
// second `401`"): a server that refuses the code's call's token, again after
// the session renews it once, refused it before acting, so that operation ends
// `FAILED`; the code's call goes on waiting inside its execution as a new
// `REQUESTED` operation, held from code, and once the person signs in again it
// is sent once under it and its value returned to the code.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_from_code_refused_by_a_second_401_is_held_again_and_sent_once_after_a_sign_in() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    let rt = lab.runtime_with_python(&from_code(CALLS, None), true);
    let session_id = allowed_for_the_session(&lab, &rt, true).await;
    fake.set(|k| k.always_unauthorized = true);
    let before = tool_calls(&lab);
    let drive = rt.prompt(session_id, "check issue 7 from code", Cancellation::new());
    let person = async {
        let held = held_from_code(&rt, session_id).await;
        assert_eq!(
            tool_calls(&lab),
            before + 2,
            "refused, renewed once and refused again"
        );
        fake.set(|k| k.always_unauthorized = false);
        lab.sign_in("tracker").await;
        held
    };
    let (outcome, held) = within(async { tokio::join!(drive, person) }).await;
    assert_eq!(outcome.unwrap().outcome, LoopOutcome::TurnComplete);
    let [refused, again] = code_calls(&lab, session_id)[..] else {
        panic!("the refused call and the one held in its place");
    };
    assert_eq!(again, held.operation_id);
    assert_eq!(
        status_of(&lab, refused),
        OperationStatus::Failed,
        "never UNKNOWN"
    );
    assert_eq!(status_of(&lab, again), OperationStatus::Completed);
    assert!(holds_of(&lab, again).iter().all(|h| h.from_code));
    assert_eq!(tool_calls(&lab), before + 3, "the replacement sent once");
    let said = executed(&lab, session_id);
    assert!(said.contains("got=issue 7 is open"), "{said}");
    rt.shutdown().await;
}

// A sign-in counts for a call from code from no later than its need was found.
// The person signs in while the call's request is in flight, and its server
// refuses that request's token; the call held in its place, after that sign-in
// committed, is woken by it and sent once more, with no second sign-in.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_while_a_call_from_code_was_in_flight_wakes_the_call_held_in_its_place() {
    let lab = Lab::new(&["tracker"]).await;
    let fake = Arc::clone(lab.fake("tracker"));
    let rt = lab.runtime_with_python(&from_code(CALLS, None), true);
    let session_id = allowed_for_the_session(&lab, &rt, true).await;
    let gate = Arc::new(oath_inference::oauth::testing::CallGate::default());
    fake.set(|k| {
        k.always_unauthorized = true;
        k.call_gate = Some(Arc::clone(&gate));
    });
    let before = tool_calls(&lab);
    let arrives = |what: &'static str| {
        let gate = Arc::clone(&gate);
        async move {
            tokio::time::timeout(std::time::Duration::from_secs(180), gate.arrived.notified())
                .await
                .unwrap_or_else(|_| panic!("{what} did not arrive"));
        }
    };
    let drive = rt.prompt(session_id, "check issue 7 from code", Cancellation::new());
    let person = async {
        // Refused, and renewed once; the person signs in while the second
        // request is in flight, and it is refused too.
        arrives("the call").await;
        gate.release.notify_one();
        arrives("the call renewed").await;
        lab.sign_in("tracker").await;
        gate.release.notify_one();
        // Held in its place after that sign-in, it is woken by it.
        arrives("the call held in its place, woken by the sign-in already made").await;
        fake.set(|k| k.always_unauthorized = false);
        gate.release.notify_one();
    };
    let (outcome, ()) = within(async { tokio::join!(drive, person) }).await;
    assert_eq!(outcome.unwrap().outcome, LoopOutcome::TurnComplete);
    let [refused, again] = code_calls(&lab, session_id)[..] else {
        panic!("the refused call and the one held in its place");
    };
    assert_eq!(status_of(&lab, refused), OperationStatus::Failed);
    assert_eq!(status_of(&lab, again), OperationStatus::Completed);
    let signed_in = lab
        .events()
        .iter()
        .filter(|e| matches!(e.payload, DomainEvent::IntegrationSignedIn(_)))
        .count();
    assert_eq!(
        signed_in, 2,
        "the session's first sign-in and the one in flight"
    );
    assert_eq!(
        tool_calls(&lab),
        before + 3,
        "the one held in its place sent once"
    );
    let said = executed(&lab, session_id);
    assert!(said.contains("got=issue 7 is open"), "{said}");
    rt.shutdown().await;
}

// A turn that waited on one integration's sign-in and was resumed keeps that
// `turn.waiting` as its last; a call its execution's code then holds for
// another integration's sign-in is listed once, as code's, never also as the
// model's held call of the old wait.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_from_code_held_in_a_turn_resumed_after_a_sign_in_is_listed_once_as_codes() {
    let lab = Lab::new(&["tracker", "vault"]).await;
    let vault_tool = "mcp.vault.get_issue";
    let code = CALLS.replace(TOOL, vault_tool);
    let rt = lab.runtime_with_python(
        &[
            // First, each tool used once and allowed for the session.
            call("integrations.search_tools", json!({"query": "issue"})),
            call("integrations.use", json!({"tool": TOOL})),
            call("integrations.use", json!({"tool": vault_tool})),
            call(TOOL, json!({"id": 1})),
            call(vault_tool, json!({"id": 2})),
            text("warm"),
            // Then the model's call waits on the tracker's sign-in, and once
            // resumed its code calls the vault, whose person is signed out.
            call(TOOL, json!({"id": 7})),
            call("python.execute", json!({"code": code})),
            text("done"),
        ],
        true,
    );
    lab.sign_in("tracker").await;
    lab.sign_in("vault").await;
    let session_id = rt.create_session("issues").await.unwrap();
    let first = rt
        .prompt(session_id, "look around", Cancellation::new())
        .await
        .unwrap();
    let first = answered_for_the_session(&lab, &rt, session_id, first).await;
    assert_eq!(first.outcome, LoopOutcome::TurnComplete, "{first:?}");
    for name in ["tracker", "vault"] {
        lab.host()
            .sign_out_integration(name, LOCAL_USER)
            .await
            .unwrap();
    }
    let waited = rt
        .prompt(session_id, "check issue 7", Cancellation::new())
        .await
        .unwrap();
    let tracker = lab.extension_id("tracker");
    let vault = lab.extension_id("vault");
    assert_eq!(waited.waiting_on_sign_in, Some(tracker), "{waited:?}");
    lab.sign_in("tracker").await;

    let drive = rt.resume(session_id, Cancellation::new());
    let person = async {
        let held = held_from_code(&rt, session_id).await;
        assert_eq!(
            (held.integration_id, held.tool.as_str()),
            (vault, vault_tool)
        );
        assert!(held.from_code);
        let turn = session::get_turn(&lab.db.reader().unwrap(), held.turn_id)
            .unwrap()
            .unwrap();
        assert_eq!(turn.status, TurnStatus::Running, "the resumed turn runs");
        lab.sign_in("vault").await;
    };
    let (outcome, ()) = within(async { tokio::join!(drive, person) }).await;
    assert_eq!(outcome.unwrap().outcome, LoopOutcome::TurnComplete);
    let said = executed(&lab, session_id);
    assert!(said.contains("got="), "{said}");
    assert!(rt.pending_sign_ins(session_id).unwrap().is_empty());
    rt.shutdown().await;
}

// The model's call held for a sign-in is recorded as it is held,
// `integration.sign_in.requested` naming it, not from code, its turn and agent,
// before its turn's wait; and a person's decline commits
// `integration.sign_in.declined` once for the session, attributed to them and
// naming the held call, which fails in the decline's own commit, its failure
// caused by it, nothing of it ever sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_models_held_call_is_recorded_as_held_and_fails_in_the_commit_of_the_decline() {
    let lab = Lab::new(&["tracker"]).await;
    listed_then_signed_out(&lab).await;
    let before = tool_calls(&lab);
    let rt = lab.runtime(&script());
    let (session_id, outcome) = prompted(&lab, &rt).await;
    let id = lab.extension_id("tracker");
    let [held] = operations_of(&lab, session_id, TOOL)[..] else {
        panic!("one call");
    };
    let events = lab.events();
    let recorded: Vec<_> = events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::IntegrationSignInRequested(h) => Some((e, h)),
            _ => None,
        })
        .collect();
    let [(event, hold)] = &recorded[..] else {
        panic!("held once: {recorded:?}");
    };
    assert_eq!(
        (hold.integration_id, hold.operation_id, hold.tool.as_str()),
        (id, held, TOOL)
    );
    assert!(!hold.from_code);
    assert_eq!(Some(hold.turn_id), event.turn_id);
    assert_eq!(event.session_id, Some(session_id));
    assert_eq!(
        event.stream,
        oath_core::event::StreamRef::session(session_id)
    );
    let waited = events
        .iter()
        .find(|e| matches!(&e.payload, DomainEvent::TurnWaiting(w) if w.integration_id == Some(id)))
        .unwrap();
    assert!(
        event.global_seq < waited.global_seq,
        "held before the turn waits"
    );
    assert_eq!(outcome.waiting_on_sign_in, Some(id));
    let held_answers = || {
        oath_store::repository::grant::list_held_for(&lab.db.reader().unwrap(), held)
            .unwrap()
            .len()
    };
    assert_eq!(
        held_answers(),
        1,
        "the person's answer is held for the call"
    );

    let declined = rt.decline_sign_in(LOCAL_USER, id, None).unwrap();
    assert_eq!(declined.operations, [held]);
    assert_eq!(declined.sessions, [session_id]);
    let events = lab.events();
    let decline = events
        .iter()
        .find(|e| matches!(&e.payload, DomainEvent::IntegrationSignInDeclined(_)))
        .unwrap();
    let DomainEvent::IntegrationSignInDeclined(said) = &decline.payload else {
        unreachable!()
    };
    assert_eq!(said.operation_ids, [held]);
    assert_eq!(said.declined_by, LOCAL_USER);
    assert_eq!(decline.principal_id, Some(LOCAL_USER));
    assert_eq!(
        decline.stream,
        oath_core::event::StreamRef::session(session_id)
    );
    let failed = events
        .iter()
        .find(|e| matches!(&e.payload, DomainEvent::OperationFailed(f) if f.operation_id == held))
        .unwrap();
    assert_eq!(
        failed.causation_id,
        Some(decline.id),
        "failed by the decline"
    );
    assert_eq!(
        failed.global_seq.get(),
        decline.global_seq.get() + 1,
        "in the decline's own commit"
    );
    assert_eq!(status_of(&lab, held), OperationStatus::Failed);
    assert_eq!(held_answers(), 0, "and ends, unsent, with it");
    let resumed = rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    assert_eq!(tool_calls(&lab), before, "nothing was ever sent");
    rt.shutdown().await;
}

/// An executable skill whose one export calls the tracker's tool from its
/// runner, returning which error it raised, if any.
fn asking_skill(lab: &Lab) {
    let dir = lab.dir.path().join("config/skills/sign-in-probe");
    let write = |path: &str, content: &str| {
        let path = dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    };
    write(
        "SKILL.md",
        "---\nname: sign-in-probe\ndescription: Read an issue through the tracker.\n---\nUse it.\n",
    );
    write(
        "skill.toml",
        "schema_version = 1\nname = \"sign-in-probe\"\nversion = \"1.0.0\"\npublisher = \"acme\"\n\
         [runtime]\nlanguage = \"python\"\n[[exports]]\nname = \"ask\"\n\
         entrypoint = \"probe:ask\"\ndescription = \"Ask the tracker for an issue.\"\n\
         input_schema = \"schemas/in.json\"\noutput_schema = \"schemas/out.json\"\n\
         capability_ceiling = [\"integration.mcp.read\"]\n",
    );
    write("requirements.txt", "# the standard library only\n");
    write(
        "probe.py",
        "import oath\n\nasync def ask():\n    try:\n        \
         await oath.integrations.call('mcp.tracker.get_issue', id=7)\n        \
         return {'lines': 1, 'raised': ''}\n    except oath.OathError as e:\n        \
         return {'lines': 0, 'raised': type(e).__name__ + ': ' + str(e)}\n",
    );
    write("schemas/in.json", r#"{"type": "object"}"#);
    write(
        "schemas/out.json",
        r#"{"type": "object", "required": ["lines"], "properties": {"lines": {"type": "integer"}}}"#,
    );
    oath_runtime::extensions::install_extension(
        &lab.db,
        &lab.writer,
        lab.clock.as_ref(),
        &crate::sdk_host::python_data(),
        &lab.directories(),
        &dir,
        LOCAL_USER,
    )
    .unwrap();
}

// ("No person to ask"), record item 3, and this unit's judgment: an executable
// skill's runner, which runs outside any execution and never waits, is never
// held for a sign-in. A skill reaches the host's files and artifacts alone, so
// its call of an integration's tool is refused `unsupported` before anything is
// prepared: nothing is recorded, held or listed, and nothing sent, whether or
// not its person is signed in. Were a skill ever to reach one, its call would
// raise `oath.SignInRequired` at once, as a lab's does, since it has no
// execution to wait in.
#[tokio::test(flavor = "multi_thread")]
async fn a_skills_runner_never_reaches_an_integration_so_nothing_is_held_for_its_sign_in() {
    let lab = Lab::new(&["tracker"]).await;
    asking_skill(&lab);
    let export = "skill.sign_in_probe.ask";
    let mut turns = from_code(CALLS, None)[..4].to_vec();
    turns.extend([
        call("integrations.search_tools", json!({"query": "issue"})),
        call("integrations.use", json!({"tool": export})),
        call(export, json!({})),
        text("done"),
    ]);
    let rt = lab.runtime_with_python_granting(&turns, true, &["integration.skill.invoke"]);
    let session_id = allowed_for_the_session(&lab, &rt, false).await;
    let before = tool_calls(&lab);
    let outcome = rt
        .prompt(session_id, "ask through the skill", Cancellation::new())
        .await
        .unwrap();
    let outcome = answered_for_the_session(&lab, &rt, session_id, outcome).await;
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    let said = lab.observed(session_id, export);
    let [(true, returned)] = &said[..] else {
        panic!("the export returned: {said:?}");
    };
    assert!(
        returned.contains("Unsupported") && returned.contains("not `integrations.call`"),
        "{returned}"
    );
    assert!(code_calls(&lab, session_id).is_empty(), "nothing recorded");
    assert!(
        !lab.events()
            .iter()
            .any(|e| matches!(e.payload, DomainEvent::IntegrationSignInRequested(_))),
        "never held"
    );
    assert!(rt.pending_sign_ins(session_id).unwrap().is_empty());
    assert_eq!(tool_calls(&lab), before, "never sent");
    rt.shutdown().await;
}
