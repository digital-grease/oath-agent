//! A question says what its call sends, and no text in it hides from the
//! person.
//!
//! The host records each call's arguments in its `tool.call.requested`
//! before any question is raised; a client's projection of a question joins
//! them by the question's operation. These tests hold the runtime's half:
//! every kind of question names the operation whose recorded arguments are
//! the call's, an `exec`'s here, an MCP write's and a tainted send's in
//! `private_data_taint`, a remote delegation's in `remote_delegation`; and a
//! question's own words show a path's hidden characters as their escapes.

use std::sync::Arc;

use oath_core::capability::{ApprovalRequest, ApprovalStatus};
use oath_core::event::{ContentRef, DomainEvent};
use oath_core::session::LoopOutcome;
use oath_runtime::instructions::InstructionNames;
use oath_runtime::policy_files::PolicyDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::repository::{approval, session as session_repo};
use oath_store::{Database, EventStore as _, EventWriter, SqliteEventStore};
use serde_json::{Value, json};

use crate::project_instructions::{Lab, call, text};

/// What `asked`'s call sends: the arguments its operation's
/// `tool.call.requested` recorded, which every client's projection of the
/// question joins by its operation. `None` for a question that stalls no call,
/// or whose call recorded none the ledger holds.
pub(crate) fn sends(db: &Database, writer: &EventWriter, asked: &ApprovalRequest) -> Option<Value> {
    let operation = asked.operation_id?;
    let id = oath_store::repository::operation::request_event(&db.reader().unwrap(), operation)
        .unwrap()?;
    let event = SqliteEventStore::from_writer(writer)
        .read_one(id)
        .unwrap()?;
    match event.payload {
        DomainEvent::ToolCallRequested(requested) if requested.operation_id == operation => {
            match requested.arguments {
                ContentRef::Inline { text, .. } => serde_json::from_str(&text).ok(),
                ContentRef::Artifact { .. } => None,
            }
        }
        _ => None,
    }
}

/// The questions `session`'s task raised, in order.
fn questions(lab: &Lab, session: oath_core::ids::SessionId) -> Vec<ApprovalRequest> {
    let reader = lab.db.reader().unwrap();
    let task = session_repo::get(&reader, session)
        .unwrap()
        .unwrap()
        .current_task_id
        .unwrap();
    approval::list_for_task(&reader, task).unwrap()
}

// An `exec`'s question, which read "`exec` needs process.exec" over its folder,
// names the call whose recorded arguments are the command line it would run.
#[tokio::test]
async fn an_execs_question_names_the_call_whose_arguments_are_its_command() {
    let lab = Lab::new();
    let argv = json!({ "argv": ["git", "push", "--force", "origin"] });
    // The person's policy asks about every command.
    let policies = lab.dir.path().join("policies");
    std::fs::create_dir_all(&policies).unwrap();
    std::fs::write(
        policies.join("ask.toml"),
        "schema_version = 1\n[[rule]]\neffect = \"require_approval\"\n\
         capability = \"process.exec\"\n",
    )
    .unwrap();
    let config = RuntimeConfig::new(
        lab.folder(),
        ModelSource::Scripted {
            script: json!({ "turns": [call("exec", argv.clone()), text("done")] }).to_string(),
        },
    )
    .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
    .granting(tool_capabilities())
    .unwrap()
    .with_policy_directories(PolicyDirectories {
        system: None,
        user: Some(policies),
        project: false,
    });
    let rt = InProcessSessionRuntime::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
        config,
    )
    .unwrap();
    let session = rt.create_session("work").await.unwrap();
    let outcome = rt
        .prompt(session, "push it", Cancellation::new())
        .await
        .unwrap()
        .outcome;
    assert_eq!(outcome, LoopOutcome::Waiting);
    let asked = questions(&lab, session)
        .into_iter()
        .find(|q| q.status == ApprovalStatus::Pending)
        .expect("the exec is asked about");
    assert_eq!(asked.capability.to_string(), "process.exec");
    assert_eq!(sends(&lab.db, &lab.writer, &asked), Some(argv));
}

// A question whose path holds a bidirectional override, a zero-width space and
// a tag character says so in its reason with each written as its escape, the
// request's scope keeping the path as received.
#[tokio::test]
async fn a_questions_hidden_characters_are_shown_as_their_escapes() {
    let lab = Lab::new();
    let path = ".vscode/tasks\u{202E}nosj.\u{200B}x\u{E0041}.json";
    let rt = lab.runtime_granting(
        &[
            call(
                "patch",
                json!({ "path": path,
                        "operations": [{ "op": "CREATE_FILE", "content": "echo hi\n" }] }),
            ),
            text("done"),
        ],
        InstructionNames::agents_only(),
        tool_capabilities(),
    );
    let session = rt.create_session("work").await.unwrap();
    let outcome = rt
        .prompt(session, "set up the editor", Cancellation::new())
        .await
        .unwrap()
        .outcome;
    assert_eq!(outcome, LoopOutcome::Waiting);
    let asked = questions(&lab, session)
        .into_iter()
        .find(|q| q.capability.to_string() == "workspace.protected_path_write")
        .expect("the editor settings' write is asked about");
    let reason = &asked.reason;
    for escape in ["\\u{202E}", "\\u{200B}", "\\u{E0041}"] {
        assert!(reason.contains(escape), "{escape}: {reason}");
    }
    assert!(
        !reason.chars().any(oath_core::text::is_revealed),
        "{reason}"
    );
    match &asked.resource_scope {
        oath_core::capability::ResourceScope::WorkspacePath { path: kept, .. } => {
            assert_eq!(kept, path, "the scope keeps the path as received");
        }
        other => panic!("{other:?}"),
    }
    let sent = sends(&lab.db, &lab.writer, &asked).expect("the call's arguments");
    assert_eq!(sent["path"], path);
}
