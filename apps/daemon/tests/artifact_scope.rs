//! `artifact.get` scoped to the sessions a connection has attached.
//!
//! A connection reads an artifact by its identity alone only while a session
//! it attached names it: an event of the session's, through its lineage to
//! each ancestor's cut, or a change set an agent of the session made. Any
//! other is answered as one the host does not hold, by lines, bytes or its
//! preview alike, so a connection guessing an identity learns nothing of
//! another session's. Every connection is still the local user's: this narrows
//! what one is shown, and authenticates nothing.

use crate::common;

use common::{Harness, wait_for};
use oath_core::event::{ChangeSetCreated, DomainEvent, NewEvent, StreamRef, WorkspaceCreated};
use oath_core::ids::{ArtifactId, SessionId};
use oath_core::kernel::DisplayMediaType;
use oath_core::time::Clock as _;
use oath_core::workspace::{
    ChangeSetStatus, FileChange, FileChangeKind, Workspace, WorkspaceBackendKind,
    WorkspaceChangeSet, WorkspaceMode, WorkspaceStatus,
};
use oath_protocol::client::{Client, ClientError};
use oath_protocol::command::{
    ArtifactGetParams, ArtifactGetResult, ByteRange, Request, Response, SessionAttachParams,
    SessionCloseParams, SessionCreateParams, SessionDeleteParams, SessionDetachParams,
    SessionForkParams, SessionPromptParams,
};
use oath_protocol::cursor::EventCursor;
use oath_protocol::error::{ProtocolError, ProtocolErrorCode};
use oath_store::StateMutation;

async fn session(client: &Client) -> SessionId {
    match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "keep its artifacts its own".into(),
            workspace: None,
        }))
        .await
        .expect("create")
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    }
}

async fn attach(client: &Client, session_id: SessionId) {
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach");
}

async fn detach(client: &Client, session_id: SessionId) {
    client
        .call(Request::SessionDetach(SessionDetachParams { session_id }))
        .await
        .expect("detach");
}

async fn prompt(client: &Client, session_id: SessionId, text: &str) {
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: text.into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .expect("prompted");
}

/// The three ways `artifact.get` reads an artifact by its identity: a line
/// range, a byte range, and neither, its summary and preview alone.
#[derive(Debug, Clone, Copy)]
enum Read {
    Lines,
    Bytes,
    Summary,
}

const READS: [Read; 3] = [Read::Lines, Read::Bytes, Read::Summary];

async fn get(
    client: &Client,
    artifact_id: ArtifactId,
    read: Read,
) -> Result<ArtifactGetResult, ClientError> {
    let (line_range, byte_range) = match read {
        Read::Lines => (Some((1, 3)), None),
        Read::Bytes => (
            None,
            Some(ByteRange {
                offset: 0,
                length: 64,
            }),
        ),
        Read::Summary => (None, None),
    };
    client
        .call(Request::ArtifactGet(ArtifactGetParams {
            artifact_id,
            line_range,
            byte_range,
        }))
        .await
        .map(|response| match response {
            Response::ArtifactGet(got) => got,
            other => panic!("{other:?}"),
        })
}

fn refused(result: Result<ArtifactGetResult, ClientError>) -> ProtocolError {
    match result {
        Err(ClientError::Server(error)) => error,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// Found by every read, its words in the answer.
async fn found(client: &Client, artifact_id: ArtifactId, words: &str) {
    for read in READS {
        let got = get(client, artifact_id, read)
            .await
            .unwrap_or_else(|error| panic!("{read:?} of {artifact_id}: {error:?}"));
        assert_eq!(got.artifact.artifact_id, artifact_id);
        let shown = match read {
            Read::Lines => got.lines.join("\n"),
            Read::Bytes => {
                use base64::Engine as _;
                String::from_utf8_lossy(
                    &base64::engine::general_purpose::STANDARD
                        .decode(&got.bytes.expect("bytes, as asked").data)
                        .expect("standard base64"),
                )
                .into_owned()
            }
            Read::Summary => got.artifact.preview.clone(),
        };
        assert!(shown.contains(words), "{read:?} showed {shown:?}");
    }
}

/// Refused by every read exactly as an identity the host never held is,
/// the identity aside, with none of its words.
async fn not_found(client: &Client, artifact_id: ArtifactId, words: &str) {
    let stranger = ArtifactId::generate();
    for read in READS {
        let asked = get(client, artifact_id, read).await;
        assert!(
            !format!("{asked:?}").contains(words),
            "{read:?}: nothing of it reaches the client"
        );
        let refusal = refused(asked);
        assert_eq!(refusal.code, ProtocolErrorCode::NotFound, "{read:?}");
        let unheld = refused(get(client, stranger, read).await);
        assert_eq!(
            refusal.message.replace(&artifact_id.to_string(), "<id>"),
            unheld.message.replace(&stranger.to_string(), "<id>"),
            "{read:?}: said as of an artifact the host does not hold"
        );
        assert_eq!(refusal.data, unheld.data, "{read:?}");
    }
}

/// Name `artifact_id`, of `size` bytes of text, in `session_id`'s history.
fn name_in(harness: &Harness, session_id: SessionId, artifact_id: ArtifactId, size: u64) {
    common::display_in_session(
        harness,
        session_id,
        artifact_id,
        DisplayMediaType::TextPlain,
        size,
    );
}

/// An artifact of text `words`, named in `session_id`'s history.
fn named_in(harness: &Harness, session_id: SessionId, words: &str) -> ArtifactId {
    let artifact_id = common::put_artifact(harness, words.as_bytes(), "text/plain");
    name_in(harness, session_id, artifact_id, words.len() as u64);
    artifact_id
}

/// The artifacts `session_id`'s own messages are kept in, oldest first.
fn message_artifacts(harness: &Harness, session_id: SessionId) -> Vec<ArtifactId> {
    use oath_store::{EventQuery, EventStore as _};
    oath_store::SqliteEventStore::new(common::database(harness), std::sync::Arc::default())
        .read(&EventQuery::for_session(session_id))
        .unwrap()
        .into_iter()
        .filter(|event| event.session_id == Some(session_id))
        .filter_map(|event| match event.payload {
            DomainEvent::UserMessageReceived(received) => received.content.artifact_id(),
            _ => None,
        })
        .collect()
}

/// Words past the inline bound, so a message of them is kept as an
/// artifact.
fn long(words: &str) -> String {
    format!("{words}\n{}", "padding line\n".repeat(1_000))
}

// A session's artifact is read by a connection attached to it, by lines, bytes
// and its preview; a connection attached to another session, or to none,
// guessing its identity is answered as if the host held no such artifact, by
// every read, and so is one attached to the session asking for an artifact no
// session names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_artifact_no_session_a_connection_attached_names_is_answered_as_one_not_held() {
    let harness = Harness::start().await;
    let (owner, _owner_events) = harness.client().await;
    let (stranger, _stranger_events) = harness.client().await;
    let (unattached, _unattached_events) = harness.client().await;
    let mine = session(&owner).await;
    let theirs = session(&stranger).await;
    let artifact_id = named_in(&harness, mine, "alpha words of mine");
    attach(&owner, mine).await;
    attach(&stranger, theirs).await;

    found(&owner, artifact_id, "alpha words of mine").await;
    not_found(&stranger, artifact_id, "alpha words of mine").await;
    not_found(&unattached, artifact_id, "alpha words of mine").await;

    // Named by nothing: not even its session's connection reads it.
    let loose = common::put_artifact(&harness, b"loose words", "text/plain");
    not_found(&owner, loose, "loose words").await;
    harness.stop().await;
}

// A connection reads a session's artifacts from its attach until its detach,
// and again once it attaches again; a connection's attachments end with it, so
// another opened after it reads nothing until it attaches; and a session its
// person closed stays readable to a connection attached to it, its history its
// own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_detached_or_closed_connections_session_is_no_longer_read() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;
    let session_id = session(&client).await;
    let artifact_id = named_in(&harness, session_id, "beta words");

    not_found(&client, artifact_id, "beta words").await;
    attach(&client, session_id).await;
    found(&client, artifact_id, "beta words").await;
    detach(&client, session_id).await;
    not_found(&client, artifact_id, "beta words").await;
    attach(&client, session_id).await;
    found(&client, artifact_id, "beta words").await;

    // The person closes the session: it is `COMPLETED` and still attached.
    prompt(&client, session_id, "hello").await;
    client
        .call(Request::SessionClose(SessionCloseParams { session_id }))
        .await
        .expect("closed");
    found(&client, artifact_id, "beta words").await;

    // The connection closes: the next one starts with nothing attached.
    drop(client);
    let (next, _next_events) = harness.client().await;
    not_found(&next, artifact_id, "beta words").await;
    attach(&next, session_id).await;
    found(&next, artifact_id, "beta words").await;
    harness.stop().await;
}

// An artifact two sessions name is read by a connection attached to either;
// once one of them is deleted, a connection attached to it alone reads it no
// more, though it survives for the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_artifact_is_read_through_either_session_and_not_through_a_deleted_one() {
    let harness = Harness::start().await;
    let (first_client, _first_events) = harness.client().await;
    let (second_client, _second_events) = harness.client().await;
    let first = session(&first_client).await;
    let second = session(&second_client).await;
    let artifact_id = named_in(&harness, first, "gamma shared words");
    name_in(&harness, second, artifact_id, 18);
    attach(&first_client, first).await;
    attach(&second_client, second).await;
    found(&first_client, artifact_id, "gamma shared words").await;
    found(&second_client, artifact_id, "gamma shared words").await;

    let deleted = match first_client
        .call(Request::SessionDelete(SessionDeleteParams {
            session_id: first,
            confirm: true,
        }))
        .await
        .expect("deleted")
    {
        Response::SessionDelete(result) => result,
        other => panic!("{other:?}"),
    };
    assert!(deleted.deleted);
    not_found(&first_client, artifact_id, "gamma shared words").await;
    found(&second_client, artifact_id, "gamma shared words").await;
    harness.stop().await;
}

// A fork's connection reads what its parent's history named up to the cut, and
// nothing its parent named after it; the parent's connection reads both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forks_connection_reads_its_parents_artifacts_to_the_cut_and_none_after() {
    let harness = Harness::start().await;
    let (person, _person_events) = harness.client().await;
    let (fork_client, mut fork_events) = harness.client().await;
    let parent = session(&person).await;
    prompt(&person, parent, &long("delta before the cut")).await;
    let fork = match person
        .call(Request::SessionFork(SessionForkParams {
            session_id: parent,
        }))
        .await
        .expect("forked")
    {
        Response::SessionFork(forked) => forked.session.session_id,
        other => panic!("{other:?}"),
    };
    prompt(&person, parent, &long("epsilon after the cut")).await;
    let named = message_artifacts(&harness, parent);
    let [before, after] = named[..] else {
        panic!("two messages kept as artifacts: {named:?}");
    };

    fork_client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id: fork,
            cursor: Some(EventCursor::BEGINNING),
        }))
        .await
        .expect("attach the fork");
    wait_for(&mut fork_events, |frame| {
        frame.event.as_str() == "session.caught_up" && frame.session_id == Some(fork)
    })
    .await;
    found(&fork_client, before, "delta before the cut").await;
    not_found(&fork_client, after, "epsilon after the cut").await;

    attach(&person, parent).await;
    found(&person, before, "delta before the cut").await;
    found(&person, after, "epsilon after the cut").await;
    harness.stop().await;
}

/// A change set made in a view `session_id`'s root agent owns: its diff,
/// one file's content and its test output, each named by the change set
/// alone, recorded on the view's stream and no session's.
fn changeset_in(harness: &Harness, session_id: SessionId) -> [ArtifactId; 3] {
    let db = common::database(harness);
    let reader = db.reader().unwrap();
    let root_agent = oath_store::repository::session::get(&reader, session_id)
        .unwrap()
        .unwrap()
        .root_agent_id
        .expect("a root agent");
    let target = oath_store::repository::agent::get_agent(&reader, root_agent)
        .unwrap()
        .unwrap()
        .workspace_id
        .expect("the session works in a folder");
    drop(reader);
    let writer = oath_store::EventWriter::new(
        std::sync::Arc::clone(&db),
        std::sync::Arc::new(oath_core::time::SystemClock),
        16,
    );
    let now = oath_core::time::SystemClock.now();
    let hash = |byte: u8| {
        oath_core::artifact::ContentDigest::new(
            oath_core::artifact::DigestAlgorithm::Blake3,
            vec![byte; 32],
        )
        .unwrap()
    };
    let view = Workspace {
        id: writer.ids().next(),
        backend: WorkspaceBackendKind::Copy,
        host_path: None,
        base_ref: Some(hash(9).to_string()),
        base_manifest_artifact_id: Some(common::put_artifact(
            harness,
            b"{\"files\":{}}",
            "application/json",
        )),
        parent_workspace_id: Some(target),
        mode: WorkspaceMode::OverlayRw,
        owner_agent_id: Some(root_agent),
        status: WorkspaceStatus::Ready,
        created_at: now,
        ended_at: None,
    };
    let diff = common::put_artifact(
        harness,
        b"zeta diff --- a/notes\n+++ b/notes\n",
        "text/x-diff",
    );
    let content = common::put_artifact(harness, b"zeta content", "text/plain");
    let test = common::put_artifact(harness, b"zeta test output", "text/plain");
    let changeset = WorkspaceChangeSet {
        id: writer.ids().next(),
        source_workspace_id: view.id,
        target_workspace_id: target,
        base_ref: view.base_ref.clone().unwrap(),
        file_changes: vec![FileChange {
            path: "notes".into(),
            kind: FileChangeKind::Modified,
            base_hash: Some(hash(1)),
            target_hash: Some(hash(2)),
            executable: Some(false),
            content_artifact_id: Some(content),
        }],
        diff_artifact_id: diff,
        test_artifact_ids: vec![test],
        status: ChangeSetStatus::Created,
        reviewed_revision: None,
        excluded_paths: Vec::new(),
        created_at: now,
    };
    writer
        .commit(
            NewEvent::builder(
                StreamRef::workspace(view.id),
                now,
                DomainEvent::WorkspaceCreated(WorkspaceCreated::from(&view)),
            )
            .build(),
            vec![StateMutation::InsertWorkspace(Box::new(view.clone()))],
        )
        .unwrap();
    writer
        .commit(
            NewEvent::builder(
                StreamRef::workspace(view.id),
                now,
                DomainEvent::ChangeSetCreated(ChangeSetCreated::from(&changeset)),
            )
            .build(),
            vec![StateMutation::InsertChangeSet(Box::new(changeset))],
        )
        .unwrap();
    [diff, content, test]
}

// A change set an agent of the session made names its diff, each file's content
// and its test output, which `changeset.inspect` gives a client to fetch; a
// connection attached to the session reads each, and one attached to another
// session none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_sets_diff_content_and_test_output_are_read_through_its_session() {
    let harness = Harness::start().await;
    let (owner, _owner_events) = harness.client().await;
    let (stranger, _stranger_events) = harness.client().await;
    let mine = session(&owner).await;
    let theirs = session(&stranger).await;
    let [diff, content, test] = changeset_in(&harness, mine);
    attach(&owner, mine).await;
    attach(&stranger, theirs).await;

    found(&owner, diff, "zeta diff").await;
    found(&owner, content, "zeta content").await;
    found(&owner, test, "zeta test output").await;
    not_found(&stranger, diff, "zeta diff").await;
    not_found(&stranger, content, "zeta content").await;
    not_found(&stranger, test, "zeta test output").await;
    harness.stop().await;
}
