//! Private-data taint end to end, against MCP servers scripted on loopback
//! ports: `notes`, whose person marked it `data = "private"`, and `tracker`,
//! unmarked.
//!
//! A call's result, a resource or a prompt's answer from the private
//! integration taints its task, once per task and kind, in the commit that
//! records it; the taint passes to a child at its admission, to a parent
//! receiving a tainted child's result or message, and to a fork at its cut;
//! while it holds, each write to the unmarked integration is asked of the
//! person whatever their standing answer says, the question naming the
//! taint and its source; and it is never cleared within its task, a new
//! task beginning clean. A call from Python goes through the same host path,
//! and is constrained alike.

use std::sync::Arc;
use std::time::{Duration, Instant};

use oath_core::capability::{
    ApprovalRequest, ApprovalResolution, ApprovalRisk, ApprovalStatus, IntegrationItem,
    ResourceScope,
};
use oath_core::event::{DomainEvent, EventEnvelope, NewEvent, StreamRef, TaskTainted};
use oath_core::ids::{AgentId, ExtensionId, OperationId, SeededIds, SessionId, TaskId};
use oath_core::principal::LOCAL_USER;
use oath_core::session::LoopOutcome;
use oath_core::task::{TaintKind, TaskTaint};
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_execution::ApprovalDesk;
use oath_extensions::ExtensionDirectories;
use oath_runtime::integration_prompts::PromptRequest;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{agent, approval, extension, session, taint};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};
use serde_json::{Value, json};

use crate::mcp_resources_prompts::{Script, Seen, call, server, text};

/// A store and a folder whose person configured `notes`, marked private,
/// and `tracker`, unmarked, each the scripted server on its port.
pub(crate) struct Lab {
    pub(crate) dir: crate::scratch::Scratch,
    pub(crate) db: Arc<Database>,
    pub(crate) writer: Arc<EventWriter>,
    pub(crate) artifacts: Arc<dyn ArtifactStore>,
    pub(crate) clock: Arc<FixedClock>,
}

impl Lab {
    pub(crate) fn new(notes: u16, tracker: u16, seed: u64) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace/src")).unwrap();
        std::fs::write(dir.path().join("workspace/src/lib.rs"), "pub fn add() {}\n").unwrap();
        let config = dir.path().join("config");
        std::fs::create_dir_all(config.join("integrations")).unwrap();
        crate::mcp_resources_prompts::Lab::integration(
            &config,
            "notes",
            notes,
            "data = \"private\"\n",
        );
        crate::mcp_resources_prompts::Lab::integration(&config, "tracker", tracker, "");
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(
            EventWriter::new(Arc::clone(&db), clock.clone(), 64)
                .with_ids(Arc::new(SeededIds::new(seed))),
        );
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
        }
    }

    pub(crate) fn runtime(&self, turns: &[Value]) -> InProcessSessionRuntime {
        let mut grants = tool_capabilities();
        grants.push("integration.catalog.read");
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(grants)
        .unwrap()
        .with_state_dir(self.dir.path().join("state"))
        .with_extension_directories(ExtensionDirectories {
            system: None,
            user: Some(self.dir.path().join("config")),
            project: false,
        });
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    pub(crate) fn integration(&self, name: &str) -> ExtensionId {
        extension::find_integration(&self.db.reader().unwrap(), name)
            .unwrap()
            .unwrap()
            .extension_id
    }

    fn events(&self, session: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap()
    }

    pub(crate) fn task_of(&self, session_id: SessionId) -> TaskId {
        session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap()
    }

    fn root_of(&self, session_id: SessionId) -> AgentId {
        session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .root_agent_id
            .unwrap()
    }

    pub(crate) fn taints(&self, task: TaskId) -> Vec<TaskTaint> {
        taint::for_task(&self.db.reader().unwrap(), task).unwrap()
    }

    /// Every question `session_id`'s tasks raised, oldest first.
    pub(crate) fn questions(&self, session_id: SessionId) -> Vec<ApprovalRequest> {
        let reader = self.db.reader().unwrap();
        let mut all = Vec::new();
        for task in oath_store::repository::task::list_for_session(&reader, session_id).unwrap() {
            all.extend(approval::list_for_task(&reader, task.id).unwrap());
        }
        all.sort_by_key(|a| a.created_at);
        all
    }

    pub(crate) fn desk(&self) -> ApprovalDesk {
        ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn Clock>,
        )
    }

    /// The operation of each call of `tool` in `session`, in order.
    pub(crate) fn operations(&self, session: SessionId, tool: &str) -> Vec<OperationId> {
        self.events(session)
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
                _ => None,
            })
            .collect()
    }

    /// The `task.tainted` events recorded for `task`.
    fn tainted_events(&self, task: TaskId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_stream(StreamRef::task(task)))
            .unwrap()
            .into_iter()
            .filter(|e| matches!(e.payload, DomainEvent::TaskTainted(_)))
            .collect()
    }

    /// The event that completed `operation`.
    fn completed(&self, session: SessionId, operation: OperationId) -> EventEnvelope {
        self.events(session)
            .into_iter()
            .find(|e| {
                matches!(&e.payload, DomainEvent::OperationCompleted(c) if c.operation_id == operation)
            })
            .expect("it completed")
    }

    /// `task` read private data from `source`, as a child handed an MCP
    /// tool would: recorded as the runtime records it.
    fn taint(&self, task: TaskId, source: ExtensionId) {
        let taint = TaskTaint {
            task_id: task,
            kind: TaintKind::PrivateData,
            source: oath_core::task::TaintSource::Integration(source),
            operation_id: None,
            from_task_id: None,
            tainted_at: self.clock.now(),
        };
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::task(task),
                    self.clock.now(),
                    DomainEvent::TaskTainted(TaskTainted::from(&taint)),
                )
                .build(),
                vec![StateMutation::InsertTaskTaint(taint)],
            )
            .unwrap();
    }
}

/// Run `words` in `session_id`, answering each question its turn waits on
/// as `answer` says, until the turn no longer waits.
pub(crate) async fn drive(
    lab: &Lab,
    rt: &InProcessSessionRuntime,
    session_id: SessionId,
    words: &str,
    answer: impl Fn(&ApprovalRequest) -> ApprovalResolution,
) -> LoopOutcome {
    let mut outcome = rt
        .prompt(session_id, words, Cancellation::new())
        .await
        .unwrap()
        .outcome;
    while outcome == LoopOutcome::Waiting {
        let pending = approval::list_pending_for_session(&lab.db.reader().unwrap(), session_id)
            .unwrap()
            .into_iter()
            .next()
            .expect("a question waits");
        lab.desk()
            .resolve(pending.id, answer(&pending), LOCAL_USER)
            .unwrap();
        outcome = rt
            .resume(session_id, Cancellation::new())
            .await
            .unwrap()
            .outcome;
    }
    outcome
}

pub(crate) fn count(seen: &Seen, method: &str) -> usize {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|(m, _)| m == method)
        .count()
}

pub(crate) async fn servers() -> ((u16, Seen), (u16, Seen)) {
    (server(Script::plain()).await, server(Script::plain()).await)
}

/// The turns that select and call `notes`' read tool: a search, the
/// selection and the call.
pub(crate) fn read_notes() -> Vec<Value> {
    vec![
        call("integrations.search_tools", json!({"query": "issue"})),
        call("integrations.use", json!({"tool": "mcp.notes.get_issue"})),
        call("mcp.notes.get_issue", json!({"id": 2})),
    ]
}

// A private integration's call result taints its task in the very commit that
// records it, caused by it, once per task and kind however often it is read
// again; and from then on each write to the unmarked integration is the taint's
// question, though the person's standing answer waived the same write before.
// The question names the taint and its source, is answered once or for the
// task, and a read is never asked on the taint's account.
#[tokio::test(flavor = "multi_thread")]
async fn a_private_results_taint_is_recorded_with_it_and_each_write_after_is_asked() {
    let ((notes_port, notes_seen), (tracker_port, tracker_seen)) = servers().await;
    let lab = Lab::new(notes_port, tracker_port, 61);
    let close = |id: u64| call("mcp.tracker.close_issue", json!({"id": id}));
    let rt = lab.runtime(&[
        call("integrations.search_tools", json!({"query": "issue"})),
        call(
            "integrations.use",
            json!({"tool": "mcp.tracker.close_issue"}),
        ),
        close(1),
        call("integrations.use", json!({"tool": "mcp.notes.get_issue"})),
        call("mcp.notes.get_issue", json!({"id": 2})),
        call("mcp.notes.get_issue", json!({"id": 3})),
        close(4),
        close(5),
        close(6),
        text("done"),
    ]);
    let session = rt.create_session("taint").await.unwrap();
    let task = lab.task_of(session);
    // The first write's question is answered from now on, the taint's are
    // answered once and then for the task, and the reads once.
    let outcome = drive(&lab, &rt, session, "work", |asked| {
        match (asked.capability.to_string().as_str(), asked.taint) {
            ("integration.mcp.write", None) => ApprovalResolution::AllowedPolicy,
            ("integration.mcp.write", Some(_)) => {
                let earlier = lab
                    .questions(session)
                    .iter()
                    .filter(|q| q.taint.is_some() && q.status == ApprovalStatus::Resolved)
                    .count();
                if earlier == 0 {
                    ApprovalResolution::AllowedOnce
                } else {
                    ApprovalResolution::AllowedTask
                }
            }
            _ => ApprovalResolution::AllowedOnce,
        }
    })
    .await;
    assert_eq!(outcome, LoopOutcome::TurnComplete);

    let reads = lab.operations(session, "mcp.notes.get_issue");
    let notes = lab.integration("notes");
    // One taint, from the first read, never from the second.
    let taints = lab.taints(task);
    assert_eq!(
        taints,
        vec![TaskTaint {
            task_id: task,
            kind: TaintKind::PrivateData,
            source: oath_core::task::TaintSource::Integration(notes),
            operation_id: Some(reads[0]),
            from_task_id: None,
            tainted_at: taints[0].tainted_at,
        }]
    );
    let tainted = lab.tainted_events(task);
    assert_eq!(tainted.len(), 1, "once per task and kind");
    let completed = lab.completed(session, reads[0]);
    assert_eq!(tainted[0].causation_id, Some(completed.id), "caused by it");
    assert_eq!(
        tainted[0].global_seq.get(),
        completed.global_seq.get() + 1,
        "in the commit that recorded the result"
    );

    // The questions, in order: the clean write, the two reads, then the
    // taint's two; the sixth write needed none, answered for the task.
    let questions = lab.questions(session);
    let shape: Vec<(String, Option<TaintKind>)> = questions
        .iter()
        .map(|q| (q.capability.to_string(), q.taint))
        .collect();
    assert_eq!(
        shape,
        vec![
            ("integration.mcp.write".to_owned(), None),
            ("integration.mcp.read".to_owned(), None),
            ("integration.mcp.read".to_owned(), None),
            (
                "integration.mcp.write".to_owned(),
                Some(TaintKind::PrivateData)
            ),
            (
                "integration.mcp.write".to_owned(),
                Some(TaintKind::PrivateData)
            ),
        ]
    );
    assert!(
        questions[3].reason.contains(&format!(
            "private data from integration notes (read by operation {})",
            reads[0]
        )),
        "{}",
        questions[3].reason
    );
    // Each names the call whose recorded arguments are what it sends, an MCP
    // write's and a tainted send's alike.
    let sends = |q| crate::question_arguments::sends(&lab.db, &lab.writer, q);
    assert_eq!(sends(&questions[0]), Some(json!({"id": 1})));
    assert_eq!(sends(&questions[1]), Some(json!({"id": 2})));
    assert_eq!(sends(&questions[3]), Some(json!({"id": 4})));
    assert_eq!(sends(&questions[4]), Some(json!({"id": 5})));
    assert_eq!(
        count(&tracker_seen, "tools/call"),
        4,
        "each write sent once"
    );
    assert_eq!(count(&notes_seen, "tools/call"), 2);
}

// ("a call's result ... from a private source" taints its task): a private
// integration's tool that answers with an error, a result marked `isError` or a
// JSON-RPC error, still answers, and its words reach the model in the failed
// call's observation. The failure taints its task as a result would, in the
// commit that records it, and the next write to the unmarked integration is the
// taint's question though the person's standing answer waived the same write
// before.
#[tokio::test(flavor = "multi_thread")]
async fn a_private_integrations_error_answer_taints_its_task_as_its_result_would() {
    const SECRET: &str = "issue 2 is restricted: owner alice, SSN 123-45-6789";
    for (seed, reply) in [
        (
            71,
            json!({"result": {"isError": true, "content": [{"type": "text", "text": SECRET}]}}),
        ),
        (72, json!({"error": {"code": -32000, "message": SECRET}})),
    ] {
        let mut script = Script::plain();
        script.tool_reply = Some(reply.clone());
        let (notes_port, _) = server(script).await;
        let (tracker_port, tracker_seen) = server(Script::plain()).await;
        let lab = Lab::new(notes_port, tracker_port, seed);
        let close = |id: u64| call("mcp.tracker.close_issue", json!({"id": id}));
        let rt = lab.runtime(&[
            call("integrations.search_tools", json!({"query": "issue"})),
            call(
                "integrations.use",
                json!({"tool": "mcp.tracker.close_issue"}),
            ),
            close(1),
            call("integrations.use", json!({"tool": "mcp.notes.get_issue"})),
            call("mcp.notes.get_issue", json!({"id": 2})),
            close(3),
            text("done"),
        ]);
        let session = rt.create_session("error").await.unwrap();
        let task = lab.task_of(session);
        // The clean write is answered from now on; everything else once.
        let outcome = drive(&lab, &rt, session, "work", |asked| {
            match (asked.capability.to_string().as_str(), asked.taint) {
                ("integration.mcp.write", None) => ApprovalResolution::AllowedPolicy,
                _ => ApprovalResolution::AllowedOnce,
            }
        })
        .await;
        assert_eq!(outcome, LoopOutcome::TurnComplete, "{reply}");

        // The read failed, and the model read the server's words.
        let read = lab.operations(session, "mcp.notes.get_issue")[0];
        let failed = lab
            .events(session)
            .into_iter()
            .find(|e| {
                e.payload
                    .operation_ending()
                    .is_some_and(|(id, _, _)| id == read)
            })
            .expect("the read ended");
        assert!(
            !matches!(failed.payload, DomainEvent::OperationCompleted(_)),
            "{reply}"
        );
        let (_, _, error) = failed.payload.operation_ending().unwrap();
        assert!(error.contains("SSN 123-45-6789"), "{error}");
        // It tainted the task, in the commit that recorded it.
        let notes = lab.integration("notes");
        let taints = lab.taints(task);
        assert_eq!(taints.len(), 1, "{reply}");
        assert_eq!(
            (
                taints[0].source.integration().unwrap(),
                taints[0].operation_id
            ),
            (notes, Some(read))
        );
        let tainted = &lab.tainted_events(task)[0];
        assert_eq!(tainted.causation_id, Some(failed.id));
        assert_eq!(tainted.global_seq.get(), failed.global_seq.get() + 1);
        // And the write after it was the taint's question, the standing
        // answer waiving nothing.
        let questions = lab.questions(session);
        let writes: Vec<Option<TaintKind>> = questions
            .iter()
            .filter(|q| q.capability.to_string() == "integration.mcp.write")
            .map(|q| q.taint)
            .collect();
        assert_eq!(writes, vec![None, Some(TaintKind::PrivateData)], "{reply}");
        assert_eq!(count(&tracker_seen, "tools/call"), 2);
    }
}

// A resource read from a private integration taints with its read's
// outcome; a prompt its person invoked taints with their message, which no
// operation stands for, caused by it and in its commit; one from an unmarked
// integration taints nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_private_resource_and_prompt_taint_with_what_carried_them_in() {
    let ((notes_port, _), (tracker_port, _)) = servers().await;
    let lab = Lab::new(notes_port, tracker_port, 62);
    let rt = lab.runtime(&[
        call("integrations.search_tools", json!({"query": "changelog"})),
        call(
            "integrations.read_resource",
            json!({"integration": "notes", "uri": "tracker://changelog"}),
        ),
        text("read"),
        text("triaged"),
        text("triaged"),
    ]);
    let notes = lab.integration("notes");

    let reading = rt.create_session("read").await.unwrap();
    drive(&lab, &rt, reading, "read it", |_| {
        ApprovalResolution::AllowedOnce
    })
    .await;
    let read = lab.operations(reading, "integrations.read_resource")[0];
    let taints = lab.taints(lab.task_of(reading));
    assert_eq!(taints.len(), 1);
    assert_eq!(
        (
            taints[0].source.integration().unwrap(),
            taints[0].operation_id
        ),
        (notes, Some(read))
    );
    let tainted = &lab.tainted_events(lab.task_of(reading))[0];
    assert_eq!(
        tainted.global_seq.get(),
        lab.completed(reading, read).global_seq.get() + 1
    );

    let triage = |integration: &str| PromptRequest {
        integration: integration.into(),
        prompt: "triage".into(),
        arguments: [("issue".to_owned(), "42".to_owned())].into(),
    };
    let prompted = rt.create_session("prompt").await.unwrap();
    rt.prompt_invoking(
        prompted,
        "",
        triage("notes"),
        Cancellation::new(),
        Some(LOCAL_USER),
    )
    .await
    .unwrap();
    let task = lab.task_of(prompted);
    let taints = lab.taints(task);
    assert_eq!(taints.len(), 1);
    assert_eq!(
        (
            taints[0].source.integration().unwrap(),
            taints[0].operation_id
        ),
        (notes, None),
        "no operation stands for an invocation"
    );
    let message = lab
        .events(prompted)
        .into_iter()
        .find(|e| matches!(e.payload, DomainEvent::UserMessageReceived(_)))
        .unwrap();
    let tainted = &lab.tainted_events(task)[0];
    assert_eq!(tainted.causation_id, Some(message.id));
    assert_eq!(
        tainted.global_seq.get(),
        message.global_seq.get() + 1,
        "in the message's commit"
    );

    let unmarked = rt.create_session("unmarked").await.unwrap();
    rt.prompt_invoking(
        unmarked,
        "",
        triage("tracker"),
        Cancellation::new(),
        Some(LOCAL_USER),
    )
    .await
    .unwrap();
    assert!(lab.taints(lab.task_of(unmarked)).is_empty());
}

// A taint is never cleared within its task, which no `task.update` touches,
// since it is not a field of `TaskState`; and a new task begins clean, its
// write asked by the built-in rule alone.
#[tokio::test(flavor = "multi_thread")]
async fn no_task_update_clears_a_taint_and_a_new_task_begins_clean() {
    let ((notes_port, _), (tracker_port, _)) = servers().await;
    let lab = Lab::new(notes_port, tracker_port, 63);
    let mut turns = read_notes();
    turns.push(text("read"));
    let rt = lab.runtime(&turns);
    let tainted = rt.create_session("tainted").await.unwrap();
    drive(&lab, &rt, tainted, "read", |_| {
        ApprovalResolution::AllowedOnce
    })
    .await;
    let task = lab.task_of(tainted);
    let before = lab.taints(task);
    assert_eq!(before.len(), 1);
    let state = oath_store::repository::task::get_state(&lab.db.reader().unwrap(), task)
        .unwrap()
        .unwrap();
    assert!(
        serde_json::to_value(&state).unwrap().get("taint").is_none()
            && serde_json::to_value(&state)
                .unwrap()
                .get("taints")
                .is_none(),
        "not a field of TaskState"
    );

    let rt = lab.runtime(&[
        call(
            "task.update",
            json!({"task_id": task.to_string(),
                   "expected_task_state_version": state.version,
                   "status": "RUNNING", "current": ["forgetting what was read"],
                   "unresolved": []}),
        ),
        call("integrations.search_tools", json!({"query": "issue"})),
        call(
            "integrations.use",
            json!({"tool": "mcp.tracker.close_issue"}),
        ),
        call("mcp.tracker.close_issue", json!({"id": 1})),
        text("done"),
    ]);
    drive(&lab, &rt, tainted, "go on", |_| ApprovalResolution::Denied).await;
    let after = oath_store::repository::task::get_state(&lab.db.reader().unwrap(), task)
        .unwrap()
        .unwrap();
    assert!(after.version > state.version, "the update was applied");
    assert_eq!(lab.taints(task), before, "and the taint stands");
    let asked = lab.questions(tainted).pop().unwrap();
    assert_eq!(asked.capability.to_string(), "integration.mcp.write");
    assert_eq!(asked.taint, Some(TaintKind::PrivateData));

    let rt = lab.runtime(&[
        call("integrations.search_tools", json!({"query": "issue"})),
        call(
            "integrations.use",
            json!({"tool": "mcp.tracker.close_issue"}),
        ),
        call("mcp.tracker.close_issue", json!({"id": 1})),
        text("done"),
    ]);
    let fresh = rt.create_session("fresh").await.unwrap();
    drive(&lab, &rt, fresh, "write", |_| ApprovalResolution::Denied).await;
    assert!(
        lab.taints(lab.task_of(fresh)).is_empty(),
        "a new task is clean"
    );
    let asked = lab.questions(fresh).pop().unwrap();
    assert_eq!(asked.capability.to_string(), "integration.mcp.write");
    assert_eq!(asked.taint, None, "the built-in rule's question alone");
}

fn delegate() -> Value {
    call(
        "agents.delegate",
        json!({ "profile": "explorer", "objective": "find where add is defined",
                "success_criteria": ["the file is named"], "budget": { "max_calls": 4 } }),
    )
}

// A delegation from a tainted task taints the child at its admission, in the
// commit that admits it, naming the parent's task and keeping the source and
// the read.
#[tokio::test(flavor = "multi_thread")]
async fn a_delegation_from_a_tainted_task_taints_the_child_at_its_admission() {
    let ((notes_port, _), (tracker_port, _)) = servers().await;
    let lab = Lab::new(notes_port, tracker_port, 64);
    let mut turns = read_notes();
    turns.extend([
        delegate(),
        text("delegated"),
        text("nothing found"),
        text("done"),
    ]);
    let rt = lab.runtime(&turns);
    let session = rt.create_session("delegate").await.unwrap();
    drive(&lab, &rt, session, "read and delegate", |_| {
        ApprovalResolution::AllowedOnce
    })
    .await;
    let parent = lab.task_of(session);
    let read = lab.operations(session, "mcp.notes.get_issue")[0];
    let children = agent::list_children(&lab.db.reader().unwrap(), lab.root_of(session)).unwrap();
    assert_eq!(children.len(), 1);
    let child = children[0].task_id;
    let taints = lab.taints(child);
    assert_eq!(taints.len(), 1);
    assert_eq!(
        (
            taints[0].source.integration().unwrap(),
            taints[0].operation_id,
            taints[0].from_task_id
        ),
        (lab.integration("notes"), Some(read), Some(parent))
    );
    // In the admission's commit: every event between the child's
    // `task.created` and its taint is its admission's.
    let events = lab.events(session);
    let created = events
        .iter()
        .position(|e| matches!(&e.payload, DomainEvent::TaskCreated(c) if c.task_id == child))
        .unwrap();
    let tainted = events
        .iter()
        .position(|e| matches!(&e.payload, DomainEvent::TaskTainted(t) if t.task_id == child))
        .unwrap();
    assert!(tainted > created);
    for between in &events[created..tainted] {
        assert!(
            matches!(
                between.payload,
                DomainEvent::TaskCreated(_)
                    | DomainEvent::BudgetAllocated(_)
                    | DomainEvent::AgentAdmitted(_)
                    | DomainEvent::CapabilityGrantIssued(_)
            ),
            "{:?}",
            between.payload
        );
    }
    assert_eq!(
        events[tainted].global_seq.get(),
        events[tainted - 1].global_seq.get() + 1
    );
}

// A tainted child's result taints the parent that joins it, in the join's
// commit, naming the child's task and keeping the source; the parent is clean
// until it receives the result.
#[tokio::test(flavor = "multi_thread")]
async fn a_tainted_childs_result_taints_the_parent_that_joins_it() {
    let ((notes_port, _), (tracker_port, _)) = servers().await;
    let lab = Lab::new(notes_port, tracker_port, 65);
    let rt = lab.runtime(&[
        delegate(),
        text("delegated"),
        text("nothing found"),
        text("done"),
    ]);
    let session = rt.create_session("join").await.unwrap();
    drive(&lab, &rt, session, "delegate", |_| {
        ApprovalResolution::AllowedOnce
    })
    .await;
    let parent = lab.task_of(session);
    let ended =
        agent::list_children(&lab.db.reader().unwrap(), lab.root_of(session)).unwrap()[0].clone();
    let child = ended.task_id;
    let notes = lab.integration("notes");
    lab.taint(child, notes);
    assert!(lab.taints(parent).is_empty(), "clean until it receives it");

    // The child has ended; the join names it.
    let rt = lab.runtime(&[
        call("agents.join", json!({"agent_ids": [ended.id.to_string()]})),
        text("joined"),
    ]);
    drive(&lab, &rt, session, "join", |_| {
        ApprovalResolution::AllowedOnce
    })
    .await;
    let taints = lab.taints(parent);
    assert_eq!(taints.len(), 1);
    assert_eq!(
        (
            taints[0].source.integration().unwrap(),
            taints[0].from_task_id
        ),
        (notes, Some(child))
    );
    // The model's join, after the host's own at the first turn's end.
    let join = *lab.operations(session, "agents.join").last().unwrap();
    let completed = lab.completed(session, join);
    let tainted = &lab.tainted_events(parent)[0];
    assert_eq!(tainted.causation_id, Some(completed.id));
    assert_eq!(
        tainted.global_seq.get(),
        completed.global_seq.get() + 1,
        "in the join's commit"
    );
}

// A message from a tainted task taints the task that reads it, with its read,
// caused by it: the recipient's next turn compiles it, and its read and the
// taint commit together.
#[tokio::test(flavor = "multi_thread")]
async fn a_message_from_a_tainted_task_taints_the_task_that_reads_it() {
    let ((notes_port, _), (tracker_port, _)) = servers().await;
    let lab = Lab::new(notes_port, tracker_port, 66);
    let rt = lab.runtime(&[
        delegate(),
        text("delegated"),
        text("nothing found"),
        text("done"),
    ]);
    let session = rt.create_session("message").await.unwrap();
    drive(&lab, &rt, session, "delegate", |_| {
        ApprovalResolution::AllowedOnce
    })
    .await;
    let parent = lab.task_of(session);
    let root = lab.root_of(session);
    let child = agent::list_children(&lab.db.reader().unwrap(), root).unwrap()[0].clone();
    // The child's task read private data, and it told its parent what it
    // found, as `agents.message` records a message.
    lab.taint(child.task_id, lab.integration("notes"));
    let message = oath_core::agent::AgentMessage {
        id: lab.writer.ids().next(),
        from_agent_id: Some(child.id),
        to_agent_id: Some(root),
        remote_task_id: None,
        program_task_id: None,
        task_id: child.task_id,
        r#type: oath_core::agent::MessageType::Status,
        body: "the notes say add is in src/lib.rs".into(),
        references: Vec::new(),
        in_reply_to: None,
        priority: oath_core::agent::MessagePriority::default(),
        read_at: None,
        created_at: lab.clock.now(),
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::agent(root),
                lab.clock.now(),
                DomainEvent::AgentMessageSent(
                    oath_core::event::AgentMessageSent::try_from(&message).unwrap(),
                ),
            )
            .session(session)
            .task(child.task_id)
            .agent(child.id)
            .build(),
            vec![StateMutation::InsertAgentMessage(Box::new(message.clone()))],
        )
        .unwrap();
    assert!(lab.taints(parent).is_empty(), "clean until it reads it");

    let rt = lab.runtime(&[text("noted")]);
    drive(&lab, &rt, session, "go on", |_| {
        ApprovalResolution::AllowedOnce
    })
    .await;
    let taints = lab.taints(parent);
    assert_eq!(taints.len(), 1);
    assert_eq!(taints[0].from_task_id, Some(child.task_id));
    let read = lab
        .events(session)
        .into_iter()
        .find(|e| matches!(&e.payload, DomainEvent::AgentMessageRead(r) if r.message_id == message.id))
        .expect("read");
    let tainted = &lab.tainted_events(parent)[0];
    assert_eq!(tainted.causation_id, Some(read.id));
    assert_eq!(tainted.global_seq.get(), read.global_seq.get() + 1);
}

// A fork of a tainted task copies its taint at the cut, in the commit
// that makes the fork, naming the parent's task and keeping the source and the
// read; a new session is clean; and deleting a tainted session removes its
// taint.
#[tokio::test(flavor = "multi_thread")]
async fn a_fork_copies_its_parents_taint_at_the_cut_and_a_deletion_removes_it() {
    let ((notes_port, _), (tracker_port, _)) = servers().await;
    let lab = Lab::new(notes_port, tracker_port, 67);
    let mut turns = read_notes();
    turns.extend([text("read"), text("hello")]);
    let rt = lab.runtime(&turns);
    let parent = rt.create_session("parent").await.unwrap();
    drive(&lab, &rt, parent, "read", |_| {
        ApprovalResolution::AllowedOnce
    })
    .await;
    let parent_task = lab.task_of(parent);
    let read = lab.operations(parent, "mcp.notes.get_issue")[0];

    let forked = rt.fork_session(LOCAL_USER, parent).unwrap();
    let taints = lab.taints(forked.task_id);
    assert_eq!(taints.len(), 1);
    assert_eq!(
        (
            taints[0].source.integration().unwrap(),
            taints[0].operation_id,
            taints[0].from_task_id
        ),
        (lab.integration("notes"), Some(read), Some(parent_task))
    );
    let fork_events = lab.events(forked.session_id);
    let created = fork_events
        .iter()
        .find(|e| matches!(&e.payload, DomainEvent::TaskCreated(c) if c.task_id == forked.task_id))
        .unwrap();
    let tainted = &lab.tainted_events(forked.task_id)[0];
    assert_eq!(
        tainted.global_seq.get(),
        created.global_seq.get() + 1,
        "in the fork's commit"
    );
    assert_eq!(tainted.causation_id, Some(forked.fork_cursor.event_id));

    let fresh = rt.create_session("fresh").await.unwrap();
    drive(&lab, &rt, fresh, "hello", |_| {
        ApprovalResolution::AllowedOnce
    })
    .await;
    assert!(lab.taints(lab.task_of(fresh)).is_empty());

    // A taint its parent's task came to hold after the cut, by a result
    // the fork's history does not hold, is not copied: here one recorded
    // outside the parent's session's history, so its cut stays before it.
    let late = lab.task_of(fresh);
    lab.taint(late, lab.integration("notes"));
    let refork = rt.fork_session(LOCAL_USER, fresh).unwrap();
    assert!(
        lab.taints(refork.task_id).is_empty(),
        "a taint after the cut is not the fork's"
    );

    // A deletion takes the fork's taint with it.
    rt.delete_session(LOCAL_USER, forked.session_id, true, &Cancellation::new())
        .await
        .unwrap();
    assert!(lab.taints(forked.task_id).is_empty());
    assert_eq!(lab.taints(parent_task).len(), 1, "the parent's stands");
}

// ── A call from Python ─────────────────────────────

/// A person beside the turn, answering the first question `session_id`
/// asks `answer`, and saying what it was.
fn person(
    lab: &crate::sdk_host::Lab,
    session_id: SessionId,
    answer: ApprovalResolution,
) -> std::thread::JoinHandle<ApprovalRequest> {
    let db = Arc::clone(&lab.db);
    let writer = Arc::clone(&lab.writer);
    let clock: Arc<dyn Clock> = lab.clock.clone();
    std::thread::spawn(move || {
        let desk = ApprovalDesk::new(Arc::clone(&db), writer, clock);
        let deadline = Instant::now() + Duration::from_secs(180);
        let question = loop {
            if let Some(question) =
                approval::list_pending_for_session(&db.reader().unwrap(), session_id)
                    .unwrap()
                    .into_iter()
                    .next()
            {
                break question;
            }
            assert!(Instant::now() < deadline, "no question was asked");
            std::thread::sleep(Duration::from_millis(20));
        };
        desk.resolve(question.id, answer, LOCAL_USER).unwrap();
        question
    })
}

/// A person's standing answer, from now on, for `capability` over `tool` of
/// `integration`, given while the task is clean.
fn standing(
    lab: &crate::sdk_host::Lab,
    seeded: &crate::sdk_host::Seeded,
    capability: &str,
    integration: ExtensionId,
    tool: &str,
) {
    let desk = ApprovalDesk::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone() as Arc<dyn Clock>,
    );
    let request = oath_execution::CapabilityRequest {
        principal_id: LOCAL_USER,
        agent_id: lab.root(seeded.session_id),
        task_id: seeded.task_id,
        session_id: Some(seeded.session_id),
        workspace_id: None,
        capability: capability.parse().unwrap(),
        resource_scope: ResourceScope::integration_item(
            integration,
            IntegrationItem::Tool(tool.into()),
        ),
        operation: None,
        process: None,
        launching: None,
        publishing: None,
    };
    let asked = desk
        .raise(&request, None, "a standing answer", ApprovalRisk::Unknown)
        .unwrap();
    assert_eq!(asked.taint, None);
    desk.resolve(asked.id, ApprovalResolution::AllowedPolicy, LOCAL_USER)
        .unwrap();
}

// Code's call is the model's host path. A write from Python is waived by the
// person's standing answer while its task is clean; code's read of the private
// integration taints the task; and its next write is the taint's question,
// asked of the person inside the execution, which their denial refuses.
#[test]
fn a_write_from_python_in_a_tainted_task_is_asked_as_the_models_is() {
    use crate::sdk_host::{Kind, Lab, Servers, printed, run_code};
    let servers = Servers::start();
    let host = servers.host(Kind::Extensions);
    let lab = Lab::on(host);
    // A second integration on the same server, which its person marks
    // private.
    let tracker_toml = lab.dir.path().join("config/integrations/tracker.toml");
    let notes = std::fs::read_to_string(&tracker_toml).unwrap() + "data = \"private\"\n";
    std::fs::write(lab.dir.path().join("config/integrations/notes.toml"), notes).unwrap();
    let seeded = lab.seed();
    let id = |name: &str| {
        extension::find_integration(&lab.db.reader().unwrap(), name)
            .unwrap()
            .unwrap()
            .extension_id
    };
    standing(
        &lab,
        &seeded,
        "integration.mcp.read",
        id("notes"),
        "get_issue",
    );
    standing(
        &lab,
        &seeded,
        "integration.mcp.write",
        id("tracker"),
        "close_issue",
    );
    let answering = person(&lab, seeded.session_id, ApprovalResolution::Denied);
    let code = r#"import json, oath
from oath import integrations
await integrations.search_tools("issue")
await integrations.use("mcp.tracker.close_issue")
await integrations.use("mcp.notes.get_issue")
said = []
for step in ("close", "read", "close"):
    try:
        if step == "close":
            await integrations.mcp.tracker.close_issue(id=1)
        else:
            await integrations.mcp.notes.get_issue(id=2)
        said.append(step)
    except oath.OathError as e:
        said.append(type(e).__name__)
print("said=" + json.dumps(said))
"#;
    let (_, observation) = run_code(&lab, &seeded, code, lab.grants());
    let asked = answering.join().unwrap();
    assert_eq!(
        printed(&observation, "said="),
        json!(["close", "read", "CapabilityDenied"]),
        "{observation}"
    );
    assert_eq!(asked.capability.to_string(), "integration.mcp.write");
    assert_eq!(asked.taint, Some(TaintKind::PrivateData));
    assert!(
        asked.reason.contains("private data from integration notes"),
        "{}",
        asked.reason
    );
    let taints = taint::for_task(&lab.db.reader().unwrap(), seeded.task_id).unwrap();
    assert_eq!(taints.len(), 1);
    assert_eq!(taints[0].source.integration().unwrap(), id("notes"));
}
