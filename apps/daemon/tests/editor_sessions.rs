//! A session works in the folder it was opened on, over the real socket.
//!
//! An editor opens a session on its own folder, not the daemon's, so one
//! daemon serves sessions in many folders at once: each session's tools are
//! rooted in its own folder, its folder's project policy binds it and no
//! other, and the folder is still its own after the daemon restarts. Naming
//! a folder is the person's act, and a folder that holds the host's data is
//! never one.

use crate::common;

use std::path::{Path, PathBuf};

use common::{Harness, wait_for};
use oath_core::ids::SessionId;
use oath_protocol::client::{Client, ClientError, EventStream};
use oath_protocol::command::{
    Request, Response, SessionAttachParams, SessionCloseParams, SessionCreateParams,
    SessionListParams, SessionPromptParams,
};
use oath_protocol::envelope::EventFrame;
use oath_protocol::error::ProtocolErrorCode;

/// Each prompt reads `notes.txt` and then answers.
fn reads_notes(prompts: usize) -> String {
    let mut turns = Vec::new();
    for _ in 0..prompts {
        turns.push(serde_json::json!({
            "kind": "RESPOND", "finish_reason": "TOOL_CALL",
            "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                        "arguments": "{\"path\":\"notes.txt\"}" }],
        }));
        turns.push(serde_json::json!({
            "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": "read it" }],
        }));
    }
    serde_json::json!({ "turns": turns }).to_string()
}

/// A folder beside the daemon's own, holding `notes.txt` with `text`.
fn folder(harness: &Harness, name: &str, text: &str) -> PathBuf {
    let dir = harness
        .data_dir()
        .parent()
        .expect("the harness's directory")
        .join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("notes.txt"), text).unwrap();
    dir
}

async fn create_in(client: &Client, workspace: Option<&Path>) -> Result<SessionId, ClientError> {
    match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "work on the open folder".into(),
            workspace: workspace.map(|dir| dir.to_str().unwrap().to_owned()),
        }))
        .await?
    {
        Response::SessionCreate(created) => {
            let expected = std::fs::canonicalize(workspace.unwrap_or(Path::new("/nonexistent")))
                .ok()
                .map(|dir| dir.to_str().unwrap().to_owned());
            if workspace.is_some() {
                assert_eq!(created.session.workspace, expected);
            }
            Ok(created.session.session_id)
        }
        other => panic!("{other:?}"),
    }
}

/// Attach, prompt, and return the frame that ended the read: its
/// `operation.completed` or `operation.failed`.
async fn read_notes(
    client: &Client,
    events: &mut EventStream,
    session_id: SessionId,
) -> EventFrame {
    let attached = client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .expect("attach");
    assert!(matches!(attached, Response::SessionAttach(_)));
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: "read notes.txt".into(),
            attachments: Vec::new(),
            integration_prompt: None,
            intent: None,
        }))
        .await
        .expect("prompt");
    wait_for(events, |frame| {
        frame.session_id == Some(session_id)
            && matches!(
                frame.event.as_str(),
                "operation.completed" | "operation.failed"
            )
    })
    .await
}

/// How the next operation of `session_id` ended.
async fn ended_as(events: &mut EventStream, session_id: SessionId) -> String {
    wait_for(events, |frame| {
        frame.session_id == Some(session_id)
            && matches!(
                frame.event.as_str(),
                "operation.completed" | "operation.failed"
            )
    })
    .await
    .event
    .as_str()
    .to_owned()
}

fn code(error: ClientError) -> ProtocolErrorCode {
    match error {
        ClientError::Server(error) => error.code,
        other => panic!("not a protocol error: {other:?}"),
    }
}

// ACP's `session/new` names the editor's folder, which "MUST be used for the
// session"; the daemon holds a root per session's folder where it held one for
// itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_session_works_in_the_folder_it_was_opened_on() {
    let harness = Harness::start_with(&reads_notes(2)).await;
    std::fs::write(
        harness.workspace().join("notes.txt"),
        "the daemon's own folder\n",
    )
    .unwrap();
    let editor = folder(&harness, "editor-project", "the editor's folder\n");
    let (client, mut events) = harness.client().await;

    let in_editor = create_in(&client, Some(&editor)).await.unwrap();
    let read = read_notes(&client, &mut events, in_editor).await;
    assert_eq!(read.event.as_str(), "operation.completed", "{read:?}");
    let shown = read.data.to_string();
    assert!(shown.contains("the editor's folder"), "{shown}");
    assert!(!shown.contains("the daemon's own folder"), "{shown}");

    // A session opened on no folder still works in the daemon's.
    let in_host = create_in(&client, None).await.unwrap();
    let read = read_notes(&client, &mut events, in_host).await;
    assert!(read.data.to_string().contains("the daemon's own folder"));
    harness.stop().await;
}

// `session/list` lists sessions filtered by folder, and each says the folder it
// works in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sessions_are_listed_by_the_folder_they_work_in() {
    let harness = Harness::start().await;
    let one = folder(&harness, "one", "1\n");
    let two = folder(&harness, "two", "2\n");
    let (client, _events) = harness.client().await;
    let first = create_in(&client, Some(&one)).await.unwrap();
    let second = create_in(&client, Some(&two)).await.unwrap();
    let third = create_in(&client, Some(&one)).await.unwrap();

    let list = |workspace: Option<&Path>| {
        let client = &client;
        let workspace = workspace.map(|dir| dir.to_str().unwrap().to_owned());
        async move {
            match client
                .call(Request::SessionList(SessionListParams {
                    principal_id: None,
                    limit: None,
                    workspace,
                    open: false,
                    archived: false,
                    cursor: None,
                }))
                .await
                .unwrap()
            {
                Response::SessionList(listed) => listed.sessions,
                other => panic!("{other:?}"),
            }
        }
    };
    let in_one = list(Some(&one)).await;
    assert_eq!(
        in_one.iter().map(|s| s.session_id).collect::<Vec<_>>(),
        vec![third, first],
        "newest first, and only the folder's"
    );
    let canonical = std::fs::canonicalize(&one).unwrap();
    assert!(
        in_one
            .iter()
            .all(|s| s.workspace.as_deref() == canonical.to_str())
    );
    assert_eq!(
        list(Some(&two))
            .await
            .iter()
            .map(|s| s.session_id)
            .collect::<Vec<_>>(),
        vec![second]
    );
    // A folder no session has worked in has none, rather than an error.
    let empty = folder(&harness, "empty", "\n");
    assert!(list(Some(&empty)).await.is_empty());
    // Unfiltered, every session names its folder.
    let all = list(None).await;
    assert_eq!(all.len(), 3);
    assert!(all.iter().all(|s| s.workspace.is_some()));

    // Sweep: an editor lists the sessions that can still take a turn, chosen
    // before the limit applies, so ended ones newer than an open one never
    // crowd it out.
    client
        .call(Request::SessionClose(SessionCloseParams {
            session_id: third,
        }))
        .await
        .unwrap();
    match client
        .call(Request::SessionList(SessionListParams {
            principal_id: None,
            limit: Some(1),
            workspace: Some(one.to_str().unwrap().to_owned()),
            open: true,
            archived: false,
            cursor: None,
        }))
        .await
        .unwrap()
    {
        Response::SessionList(listed) => assert_eq!(
            listed
                .sessions
                .iter()
                .map(|s| s.session_id)
                .collect::<Vec<_>>(),
            vec![first]
        ),
        other => panic!("{other:?}"),
    }
    harness.stop().await;
}

// The session's agent is granted the folder's files, so naming one is the
// person's act; a folder holding the host's data, or within it, would let an
// agent write the store its authority is recorded in; and a path is the
// client's, never the host's working directory's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_folder_is_named_by_a_person_and_never_holds_the_hosts_data() {
    let harness = Harness::start().await;
    let (client, _events) = harness.client().await;

    for refused in [
        harness.data_dir(),
        harness.data_dir().join("views"),
        harness.data_dir().parent().unwrap().to_path_buf(),
    ] {
        std::fs::create_dir_all(&refused).unwrap();
        let error = create_in(&client, Some(&refused)).await.unwrap_err();
        assert_eq!(code(error), ProtocolErrorCode::Conflict, "{refused:?}");
    }
    let relative = client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "x".into(),
            workspace: Some("editor-project".into()),
        }))
        .await
        .unwrap_err();
    assert_eq!(code(relative), ProtocolErrorCode::InvalidRequest);
    let missing = harness.data_dir().parent().unwrap().join("not-there");
    let error = create_in(&client, Some(&missing)).await.unwrap_err();
    assert_eq!(code(error), ProtocolErrorCode::InvalidRequest);

    // A connection with no peer identity opens a session on the daemon's
    // folder only.
    use oath_protocol::transport::{FrameReader, FrameWriter, Listener};
    let (client_side, host_side) = tokio::io::duplex(64 * 1024);
    let (host_read, host_write) = tokio::io::split(host_side);
    let listener = Listener::Stdio(std::sync::Mutex::new(Some((
        FrameReader::new(Box::new(host_read) as Box<dyn tokio::io::AsyncRead + Send + Unpin>),
        FrameWriter::new(Box::new(host_write) as Box<dyn tokio::io::AsyncWrite + Send + Unpin>),
    ))));
    let daemon = std::sync::Arc::clone(&harness.daemon);
    let stop = oath_daemon::Shutdown::new();
    let stopping = stop.clone();
    let served = tokio::spawn(async move { daemon.serve_on(listener, stopping).await });
    let (client_read, client_write) = tokio::io::split(client_side);
    let mut reader = FrameReader::new(client_read);
    let mut writer = FrameWriter::new(client_write);
    let editor = folder(&harness, "editor-project", "x\n");
    let mut answers = std::collections::HashMap::new();
    for (id, method, params) in [
        (
            "hello",
            "connection.hello",
            serde_json::json!({
                "protocol": oath_protocol::envelope::ProtocolVersion::CURRENT,
                "client_name": "stdio", "capabilities": [],
            }),
        ),
        (
            "elsewhere",
            "session.create",
            serde_json::json!({ "principal_id": null, "objective": "x",
                                "workspace": editor.to_str().unwrap() }),
        ),
        (
            "here",
            "session.create",
            serde_json::json!({ "principal_id": null, "objective": "x" }),
        ),
    ] {
        writer
            .write(&serde_json::json!({
                "protocol": oath_protocol::envelope::ProtocolVersion::CURRENT.major,
                "id": id, "method": method, "params": params,
            }))
            .await
            .unwrap();
        let answer = loop {
            let value: serde_json::Value = reader.read().await.unwrap().unwrap();
            if value.get("id").and_then(|v| v.as_str()) == Some(id) {
                break value;
            }
        };
        answers.insert(id, answer);
    }
    assert_eq!(
        answers["elsewhere"]["error"]["code"], "UNAUTHORIZED_CLIENT",
        "{:?}",
        answers["elsewhere"]
    );
    assert!(
        answers["here"].get("result").is_some(),
        "{:?}",
        answers["here"]
    );
    stop.trigger();
    let _ = served.await;
    harness.stop().await;
}

// A folder's project policy is read when a session is opened on it, and binds
// that folder's sessions only: an untrusted project's file may deny. After a
// restart the folder is opened again, its file read again, before its session's
// next request is decided.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_folders_project_policy_binds_its_own_sessions_and_is_read_again_after_a_restart() {
    let deny_reads =
        "schema_version = 1\n[[rule]]\neffect = \"deny\"\ncapability = \"filesystem.read\"\n";
    let harness = Harness::start_reading_projects(&reads_notes(3)).await;
    let denying = folder(&harness, "denying", "kept from the agent\n");
    std::fs::create_dir_all(denying.join(".oath/policies")).unwrap();
    std::fs::write(denying.join(".oath/policies/deny.toml"), deny_reads).unwrap();
    let open = folder(&harness, "open", "free to read\n");
    let (client, mut events) = harness.client().await;

    let denied_session = create_in(&client, Some(&denying)).await.unwrap();
    let read = read_notes(&client, &mut events, denied_session).await;
    assert_eq!(read.event.as_str(), "operation.failed", "{read:?}");
    assert!(!read.data.to_string().contains("kept from the agent"));

    let open_session = create_in(&client, Some(&open)).await.unwrap();
    let read = read_notes(&client, &mut events, open_session).await;
    assert_eq!(read.event.as_str(), "operation.completed", "{read:?}");
    assert!(read.data.to_string().contains("free to read"));
    drop(client);

    // While no daemon serves, the open folder gains the same file: the next
    // daemon reads it when its session next works there.
    let open_policies = open.join(".oath/policies");
    let harness = harness
        .restart_after(&reads_notes(1), || {
            std::fs::create_dir_all(&open_policies).unwrap();
            std::fs::write(open_policies.join("deny.toml"), deny_reads).unwrap();
        })
        .await;
    let (client, mut events) = harness.client().await;
    let read = read_notes(&client, &mut events, open_session).await;
    assert_eq!(read.event.as_str(), "operation.failed", "{read:?}");
    assert!(!read.data.to_string().contains("free to read"));
    harness.stop().await;
}

// A folder's project extensions are found for its own sessions and no other's,
// and a person's trust in a folder an editor opened, not the daemon's, finds
// them again at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_folders_extensions_reach_its_own_sessions_and_its_trust_finds_them_again() {
    let mut turns = Vec::new();
    for _ in 0..3 {
        turns.push(serde_json::json!({
            "kind": "RESPOND", "finish_reason": "TOOL_CALL",
            "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "skills.activate",
                        "arguments": "{\"skill\":\"release-notes\"}" }],
        }));
        turns.push(serde_json::json!({
            "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": "done" }],
        }));
    }
    let harness =
        Harness::start_reading_projects(&serde_json::json!({ "turns": turns }).to_string()).await;
    let with_skill = folder(&harness, "with-skill", "\n");
    let skill = with_skill.join(".oath/skills/release-notes");
    std::fs::create_dir_all(&skill).unwrap();
    std::fs::write(
        skill.join("SKILL.md"),
        "---\nname: release-notes\ndescription: Write release notes.\n---\nList what changed.\n",
    )
    .unwrap();
    let plain = folder(&harness, "plain", "\n");
    let (client, mut events) = harness.client().await;
    let activate = |session_id| {
        let client = &client;
        async move {
            client
                .call(Request::SessionPrompt(SessionPromptParams {
                    session_id,
                    text: "take up release-notes".into(),
                    attachments: Vec::new(),
                    integration_prompt: None,
                    intent: None,
                }))
                .await
                .expect("prompt");
        }
    };
    // Untrusted, its project's skills are not found.
    let in_skill = create_in(&client, Some(&with_skill)).await.unwrap();
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id: in_skill,
            cursor: None,
        }))
        .await
        .unwrap();
    activate(in_skill).await;
    assert_eq!(ended_as(&mut events, in_skill).await, "operation.failed");

    // Trusted by a person, found at once, for that folder's session.
    let trusted = client
        .call(Request::WorkspaceTrust(
            oath_protocol::command::WorkspaceTrustParams {
                path: with_skill.to_str().unwrap().to_owned(),
            },
        ))
        .await
        .unwrap();
    assert!(matches!(trusted, Response::WorkspaceTrust(_)));
    activate(in_skill).await;
    assert_eq!(ended_as(&mut events, in_skill).await, "operation.completed");

    // And never for a session in another folder.
    let in_plain = create_in(&client, Some(&plain)).await.unwrap();
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id: in_plain,
            cursor: None,
        }))
        .await
        .unwrap();
    activate(in_plain).await;
    assert_eq!(ended_as(&mut events, in_plain).await, "operation.failed");
    harness.stop().await;
}

// Sweep: a daemon's own socket is no session's folder, nor within one, wherever
// it is: a sandbox given the folder that holds it could connect to it and act
// as the person. A folder beside it, that does not hold it, is a folder like
// any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_never_works_in_the_folder_that_holds_the_daemons_socket() {
    use oath_runtime::InitialTask;
    let dir = crate::common::tempdir().unwrap();
    let sockets = crate::common::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let workspace = dir.path().join("workspace");
    let beside = sockets.path().join("project");
    for made in [&data_dir, &workspace, &beside] {
        std::fs::create_dir_all(made).unwrap();
    }
    let runtime = oath_runtime::RuntimeConfig::new(
        &workspace,
        oath_runtime::ModelSource::Scripted {
            script: r#"{ "turns": [] }"#.to_owned(),
        },
    )
    .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
    .with_state_dir(&data_dir);
    let config = oath_daemon::DaemonConfig::new(
        oath_protocol::transport::Endpoint::unix(sockets.path().join("s")),
        data_dir,
        runtime,
    );
    let daemon = oath_daemon::Daemon::open(&config).unwrap();
    let open_in = |folder: &Path| {
        daemon
            .runtime()
            .create_session_in(None, InitialTask::new("x"), Some(folder.to_path_buf()))
    };
    let refused = open_in(sockets.path()).await.unwrap_err();
    assert!(
        refused.to_string().contains("holds the host's"),
        "{refused}"
    );
    open_in(&beside)
        .await
        .expect("a folder beside it is one like any other");
}
