//! What a person's editor sends with a prompt, over the real socket.
//!
//! An attachment is a file inside the session's folder as the editor showed
//! it, perhaps unsaved. It is stored, named by the message's event, and shown
//! to the model as editor context, evidence below the person's instruction.
//! One outside the folder, holding a credential, or that the agent could not
//! read refuses the prompt, and nothing of it is recorded.

use crate::common;

use std::path::{Path, PathBuf};

use common::{Harness, wait_for};
use oath_core::ids::{ArtifactId, SessionId};
use oath_protocol::client::{Client, ClientError};
use oath_protocol::command::{
    ArtifactGetParams, ContextInspectParams, PromptAttachment, Request, Response,
    SessionAttachParams, SessionCreateParams, SessionPromptParams,
};
use oath_protocol::dto::{ContextFragmentKind, ContextRole, ContextStanding};
use oath_protocol::error::ProtocolErrorCode;
use oath_store::{EventQuery, EventStore as _};

/// `prompts` answers, each ending its turn at once.
fn answers(prompts: usize) -> String {
    let turns: Vec<_> = (0..prompts)
        .map(|_| {
            serde_json::json!({
                "kind": "RESPOND", "finish_reason": "STOP",
                "items": [{ "kind": "ASSISTANT_TEXT", "text": "seen" }],
            })
        })
        .collect();
    serde_json::json!({ "turns": turns }).to_string()
}

/// A folder beside the daemon's own, with `src/lib.rs` saved in it.
fn folder(harness: &Harness, name: &str) -> PathBuf {
    let dir = harness
        .data_dir()
        .parent()
        .expect("the harness's directory")
        .join(name);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("src/lib.rs"), "fn saved() {}\n").unwrap();
    dir
}

/// The `file:` URI an editor gives `path`, its spaces escaped.
fn uri(path: &Path) -> String {
    format!("file://{}", path.to_str().unwrap().replace(' ', "%20"))
}

fn attachment(path: &Path, text: &str) -> PromptAttachment {
    PromptAttachment {
        uri: uri(path),
        media_type: Some("text/x-rust".into()),
        text: text.into(),
    }
}

async fn create_in(client: &Client, workspace: &Path) -> SessionId {
    match client
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "work on the open folder".into(),
            workspace: Some(workspace.to_str().unwrap().to_owned()),
        }))
        .await
        .unwrap()
    {
        Response::SessionCreate(created) => created.session.session_id,
        other => panic!("{other:?}"),
    }
}

async fn prompt(
    client: &Client,
    session_id: SessionId,
    attachments: Vec<PromptAttachment>,
) -> Result<Response, ClientError> {
    client
        .call(Request::SessionPrompt(SessionPromptParams {
            session_id,
            text: "what does this file do?".into(),
            attachments,
            integration_prompt: None,
            intent: None,
        }))
        .await
}

fn refusal(result: Result<Response, ClientError>) -> (ProtocolErrorCode, String) {
    match result {
        Err(ClientError::Server(error)) => (error.code, error.message),
        other => panic!("not refused: {other:?}"),
    }
}

async fn latest_manifest(
    client: &Client,
    session_id: SessionId,
) -> Vec<(ContextFragmentKind, ContextRole, ContextStanding, String)> {
    match client
        .call(Request::ContextInspect(ContextInspectParams {
            session_id,
            turn_id: None,
            manifest_id: None,
        }))
        .await
        .unwrap()
    {
        Response::ContextInspect(result) => result
            .selected
            .into_iter()
            .map(|f| (f.kind, f.role, f.standing, f.source_ref))
            .collect(),
        other => panic!("{other:?}"),
    }
}

/// The event types recorded in `session_id`'s stream.
fn recorded(harness: &Harness, session_id: SessionId) -> Vec<String> {
    let db = std::sync::Arc::new(
        oath_store::Database::open(oath_store::DatabaseConfig::new(
            oath_store::paths::database_path(&harness.data_dir()),
        ))
        .unwrap(),
    );
    oath_store::SqliteEventStore::new(db, std::sync::Arc::default())
        .read(&EventQuery::for_session(session_id))
        .unwrap()
        .iter()
        .map(|e| e.event_type.as_str().to_owned())
        .collect()
}

// An attachment's contents are stored as an artifact the message's event names,
// with the URI the editor gave and its media type, and compiled as
// EDITOR_CONTEXT at EXTERNAL_EVIDENCE below the person's instruction, as the
// editor showed it, unsaved, rather than as the file on disk. An earlier
// message's attachments are not compiled again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attachment_is_stored_named_by_its_message_and_shown_as_evidence() {
    let harness = Harness::start_with(&answers(2)).await;
    let editor = folder(&harness, "editor project");
    let (client, mut events) = harness.client().await;
    let session_id = create_in(&client, &editor).await;
    client
        .call(Request::SessionAttach(SessionAttachParams {
            session_id,
            cursor: None,
        }))
        .await
        .unwrap();

    let sent = attachment(&editor.join("src/lib.rs"), "fn unsaved() {}\n");
    prompt(&client, session_id, vec![sent.clone()])
        .await
        .unwrap();

    let received = wait_for(&mut events, |frame| {
        frame.session_id == Some(session_id)
            && frame.event.as_str() == "session.user_message.received"
    })
    .await;
    let attached = &received.data["attachments"];
    assert_eq!(attached.as_array().map(Vec::len), Some(1), "{received:?}");
    assert_eq!(attached[0]["uri"], sent.uri);
    assert_eq!(attached[0]["media_type"], "text/x-rust");
    let artifact_id: ArtifactId =
        serde_json::from_value(attached[0]["artifact_id"].clone()).unwrap();

    // Stored as the editor showed it, not as the file is saved.
    match client
        .call(Request::ArtifactGet(ArtifactGetParams {
            artifact_id,
            line_range: Some((1, 1)),
            byte_range: None,
        }))
        .await
        .unwrap()
    {
        Response::ArtifactGet(got) => assert_eq!(got.lines, vec!["fn unsaved() {}"]),
        other => panic!("{other:?}"),
    }

    let manifest = latest_manifest(&client, session_id).await;
    let editor_context: Vec<_> = manifest
        .iter()
        .filter(|(kind, ..)| *kind == ContextFragmentKind::EditorContext)
        .collect();
    assert_eq!(editor_context.len(), 1, "{manifest:?}");
    let (_, role, standing, source_ref) = editor_context[0];
    assert_eq!(*role, ContextRole::EditorContext);
    assert_eq!(*standing, ContextStanding::ExternalEvidence);
    assert_eq!(source_ref, &format!("editor:{artifact_id}"));
    assert!(manifest.iter().any(
        |(kind, _, standing, _)| *kind == ContextFragmentKind::UserIntent
            && *standing == ContextStanding::CurrentUserInstruction
    ));

    // The next message attaches nothing, and the last one's attachment is
    // not shown again.
    prompt(&client, session_id, Vec::new()).await.unwrap();
    let manifest = latest_manifest(&client, session_id).await;
    assert!(
        manifest
            .iter()
            .all(|(kind, ..)| *kind != ContextFragmentKind::EditorContext),
        "{manifest:?}"
    );
    harness.stop().await;
}

// One outside the session's folder, or naming no file, is refused; its contents
// pass the secret gate; a prompt carries a bounded number. Each refusal records
// nothing of the message, and quotes nothing of a credential.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attachment_outside_the_folder_or_holding_a_credential_records_nothing() {
    let harness = Harness::start_with(&answers(1)).await;
    let editor = folder(&harness, "editor");
    let elsewhere = folder(&harness, "elsewhere");
    let (client, _events) = harness.client().await;
    let session_id = create_in(&client, &editor).await;
    let lib = editor.join("src/lib.rs");
    let token = format!("ghp_{}", "a1B2c3D4e5".repeat(4));

    let refused: Vec<(Vec<PromptAttachment>, &str)> = vec![
        (
            vec![attachment(&elsewhere.join("src/lib.rs"), "x")],
            "outside the session's folder",
        ),
        (
            vec![attachment(
                &editor.join("src/../../elsewhere/src/lib.rs"),
                "x",
            )],
            "not a valid file URI",
        ),
        (
            vec![PromptAttachment {
                uri: "untitled:Untitled-1".into(),
                media_type: None,
                text: "x".into(),
            }],
            "names no file",
        ),
        (
            vec![attachment(&lib, &format!("const T: &str = \"{token}\";\n"))],
            "a GitHub token",
        ),
        (
            vec![PromptAttachment {
                media_type: Some("text/plain\r\nX-Injected: 1".into()),
                ..attachment(&lib, "x")
            }],
            "media type",
        ),
        (
            (0..=oath_runtime::editor::MAX_ATTACHMENTS)
                .map(|_| attachment(&lib, "x"))
                .collect(),
            "at most",
        ),
    ];
    for (attachments, why) in refused {
        let (code, message) = refusal(prompt(&client, session_id, attachments).await);
        assert_eq!(code, ProtocolErrorCode::Conflict, "{message}");
        assert!(message.contains(why), "{why}: {message}");
        assert!(!message.contains(&token), "{message}");
    }
    assert!(
        !recorded(&harness, session_id)
            .iter()
            .any(|t| t == "session.user_message.received" || t == "turn.started"),
        "a refused prompt recorded its message"
    );

    // The session is unharmed: a prompt that may be taken is.
    prompt(
        &client,
        session_id,
        vec![attachment(&lib, "fn fine() {}\n")],
    )
    .await
    .unwrap();
    assert_eq!(
        recorded(&harness, session_id)
            .iter()
            .filter(|t| *t == "session.user_message.received")
            .count(),
        1
    );
    harness.stop().await;
}

// An attachment is checked as a read under the session's agent's grants, as its
// own file read is. Where the folder's policy denies the read, the editor
// cannot show the agent the file instead, and the denial is recorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attachment_the_agent_could_not_read_is_refused_and_the_denial_recorded() {
    let harness = Harness::start_reading_projects(&answers(1)).await;
    let denying = folder(&harness, "denying");
    std::fs::create_dir_all(denying.join(".oath/policies")).unwrap();
    std::fs::write(
        denying.join(".oath/policies/deny.toml"),
        "schema_version = 1\n[[rule]]\neffect = \"deny\"\ncapability = \"filesystem.read\"\n",
    )
    .unwrap();
    let (client, _events) = harness.client().await;
    let session_id = create_in(&client, &denying).await;

    let (code, message) = refusal(
        prompt(
            &client,
            session_id,
            vec![attachment(&denying.join("src/lib.rs"), "fn kept() {}\n")],
        )
        .await,
    );
    assert_eq!(code, ProtocolErrorCode::Conflict, "{message}");
    assert!(message.contains("nothing was attached"), "{message}");
    let types = recorded(&harness, session_id);
    assert!(types.iter().any(|t| t == "capability.denied"), "{types:?}");
    assert!(
        !types.iter().any(|t| t == "session.user_message.received"),
        "{types:?}"
    );

    // Without the attachment, the person's words are still taken.
    prompt(&client, session_id, Vec::new()).await.unwrap();
    harness.stop().await;
}
