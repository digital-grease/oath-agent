//! The host's side of the SDK (item 2), in a real kernel in a real sandbox:
//! each method is its direct tool, reached through the same preparation,
//! authorization, journal and outcome as the model's call of it; the harness
//! actions run by the loop's own handlers; `task.current` reads the turn's
//! task; and nothing Python says authorizes anything (invariant 7).
//!
//! # The parity frame
//!
//! A case runs twice, in two stores seeded alike: once as the model's call
//! of the tool, once as code's call of the method, and [`parity`] compares
//! what each was decided, recorded and shown: the call's arguments, how its
//! operation ended, what it was authorized for, the events on its stream,
//! the refusals the broker recorded, and its observation or error, with
//! identities and times, which the two stores mint at different points,
//! set aside. Code's call must be caused by its execution's start and its
//! result must name its operation. Every method the host's table maps has
//! a case here, most of them on the path a store with no children, remote
//! agents, integrations or skills reaches, which is the refusal; adds each
//! module's other paths.
//!
//! The managed runtime is provisioned once into the shared test target
//! directory, as `python_execution.rs` does, and these fail rather than skip
//! when it cannot be.

use std::path::PathBuf;
use std::sync::Arc;

use oath_core::capability::{
    GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope,
    ResourceMatch,
};
use oath_core::event::{
    ContentRef, DomainEvent, EventEnvelope, NewEvent, PolicyRuleCreated, StreamRef,
};
use oath_core::ids::{EventId, IdSource, MemoryId, OperationId, SeededIds, SessionId, TaskId};
use oath_core::memory::{MemoryType, ScopeAnswer};
use oath_core::operation::OperationStatus;
use oath_core::principal::LOCAL_USER;
use oath_core::session::LoopOutcome;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_runtime::memory::{Curated, MemoryHost, Origin, Proposed};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{operation, session, task};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};
use serde_json::{Value, json};

/// Both stores of a case are seeded alike.
const SEED: u64 = 18;

/// Where the managed runtime lives for every test in the workspace.
fn python_data() -> PathBuf {
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&data)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    data
}

/// What both stores of a case hold before the call: a session with a turn
/// behind it, the person's message in it, and a memory the person kept.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seeded {
    session_id: SessionId,
    task_id: TaskId,
    message: EventId,
    memory_id: MemoryId,
}

struct Lab {
    dir: tempfile::TempDir,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
    /// The subsystems switched off for the turns after the seed, as an
    /// evaluation lab switches them.
    off: std::cell::RefCell<Vec<oath_core::eval::Subsystem>>,
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(
            workspace.join("src/lib.rs"),
            "pub fn answer() -> u8 { 42 }\n",
        )
        .unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(
            EventWriter::new(Arc::clone(&db), clock.clone(), 64)
                .with_ids(Arc::new(SeededIds::new(SEED))),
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
            off: std::cell::RefCell::default(),
        }
    }

    /// A runtime that runs Python, driven by `turns`, granted `grants`.
    fn runtime(&self, turns: &[Value], grants: Vec<&str>) -> InProcessSessionRuntime {
        let mut config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: json!({ "turns": turns }).to_string(),
            },
        )
        .granting(grants)
        .unwrap()
        .with_python(python_data());
        config.ablation.extend(self.off.borrow().iter().copied());
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    fn memory(&self) -> MemoryHost {
        MemoryHost::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
        )
    }

    /// Commit a global policy rule with `effect` on `capability`.
    fn rule(&self, capability: &str, effect: PolicyEffect) {
        let rule = PolicyRule {
            id: self.writer.ids().next(),
            scope: PolicyScope::Global,
            effect,
            matcher: PolicyMatcher::Capability {
                capability: capability.parse().unwrap(),
                resource: ResourceMatch::Any,
            },
            constraints: GrantConstraints::default(),
            source: PolicyLayer::User,
            priority: 0,
            trusted: true,
            approved_by: None,
            provenance: None,
            created_at: self.clock.now(),
            revoked_at: None,
        };
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::system(),
                    self.clock.now(),
                    DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(&rule)),
                )
                .build(),
                vec![StateMutation::InsertPolicyRule(Box::new(rule))],
            )
            .unwrap();
    }

    /// The store before the call: a memory the person kept everywhere, and
    /// a session whose first turn heard the person and answered.
    fn seed(&self) -> Seeded {
        let me = Origin::person(LOCAL_USER, None);
        let memory_id = match self
            .memory()
            .remember(
                &me,
                "deploys go out on Tuesdays",
                MemoryType::Decision,
                ScopeAnswer::Everywhere,
            )
            .unwrap()
        {
            Proposed::Recorded {
                curated: Curated::Promoted(id),
                ..
            } => id,
            other => panic!("{other:?}"),
        };
        let first = self.runtime(&[text("noted")], tool_capabilities());
        let session_id = block_on(async {
            let session_id = first.create_session("parity").await.unwrap();
            first
                .prompt(
                    session_id,
                    "remember the marmalade, deploys are on Tuesdays",
                    Cancellation::new(),
                )
                .await
                .unwrap();
            first.shutdown().await;
            session_id
        });
        let task_id = session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap();
        let message = self
            .events(session_id)
            .iter()
            .find(|e| matches!(e.payload, DomainEvent::UserMessageReceived(_)))
            .unwrap()
            .id;
        Seeded {
            session_id,
            task_id,
            message,
            memory_id,
        }
    }

    /// Run one more turn of the seeded session, driven by `turns`.
    fn turn(&self, seeded: &Seeded, turns: &[Value], grants: Vec<&str>) -> LoopOutcome {
        let runtime = self.runtime(turns, grants);
        block_on(async {
            let outcome = runtime
                .prompt(seeded.session_id, "go on", Cancellation::new())
                .await
                .unwrap();
            runtime.shutdown().await;
            outcome.outcome
        })
    }

    fn events(&self, session_id: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session_id))
            .unwrap()
    }

    /// The last execution's start, and what its code printed as a result.
    fn execution(&self, session_id: SessionId) -> (EventEnvelope, Value, String) {
        let events = self.events(session_id);
        let started = events
            .iter()
            .rev()
            .find(|e| matches!(&e.payload, DomainEvent::OperationStarted(s) if s.kind == "python.execute"))
            .expect("an execution started")
            .clone();
        let DomainEvent::OperationStarted(execution) = &started.payload else {
            unreachable!()
        };
        let observation = events
            .iter()
            .find_map(|e| match &e.payload {
                DomainEvent::OperationCompleted(c) if c.operation_id == execution.operation_id => {
                    Some(inline(&c.observation))
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("the execution completed: {events:#?}"));
        // What a probe printed, when the code was one.
        let printed = observation
            .lines()
            .find(|line| line.starts_with("{\"ok\""))
            .map_or(Value::Null, |line| serde_json::from_str(line).unwrap());
        (started, printed, observation.clone())
    }

    /// The operation a call of `tool` became, after `after`, caused by
    /// `cause` when it is given: the model's call has its turn's events
    /// before it, and code's its execution's start.
    fn call_of(
        &self,
        session_id: SessionId,
        tool: &str,
        after: Option<&EventEnvelope>,
        cause: Option<EventId>,
    ) -> Option<(OperationId, Value)> {
        self.events(session_id)
            .into_iter()
            .filter(|e| after.is_none_or(|a| e.global_seq > a.global_seq))
            .filter(|e| cause.is_none_or(|c| e.causation_id == Some(c)))
            .find_map(|e| match e.payload {
                // As recorded: a note's words are withheld from its record,
                // so what is recorded is compared as it stands.
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => {
                    let recorded = inline(&r.arguments);
                    Some((
                        r.operation_id,
                        serde_json::from_str(&recorded).unwrap_or(Value::String(recorded)),
                    ))
                }
                _ => None,
            })
    }

    /// What a call was decided and shown, in terms two stores can share.
    fn decided(&self, session_id: SessionId, called: Option<(OperationId, Value)>) -> Decided {
        let events = self.events(session_id);
        let refusals = |operation: Option<OperationId>| {
            events
                .iter()
                .filter(|e| e.event_type.as_str() == "capability.denied")
                .filter(|e| {
                    operation.is_none_or(|op| {
                        serde_json::to_string(&e.payload)
                            .unwrap()
                            .contains(&op.to_string())
                    })
                })
                .count()
        };
        let Some((operation_id, arguments)) = called else {
            return Decided {
                arguments: Value::Null,
                status: None,
                capabilities: Vec::new(),
                stream: Vec::new(),
                said: String::new(),
                refusals: 0,
            };
        };
        let stream: Vec<&EventEnvelope> = events
            .iter()
            .filter(|e| e.stream.id().as_str() == operation_id.to_string())
            .collect();
        let capabilities = stream
            .iter()
            .find_map(|e| match &e.payload {
                DomainEvent::OperationAuthorized(a) => Some(
                    a.capabilities
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>(),
                ),
                _ => None,
            })
            .unwrap_or_default();
        let said = stream
            .iter()
            .find_map(|e| match &e.payload {
                DomainEvent::OperationCompleted(c) => Some(inline(&c.observation)),
                payload => payload
                    .operation_ending()
                    .map(|(_, _, error)| error.to_owned()),
            })
            .unwrap_or_default();
        Decided {
            arguments,
            status: operation::get(&self.db.reader().unwrap(), operation_id)
                .unwrap()
                .map(|o| o.status),
            capabilities,
            stream: stream
                .iter()
                .map(|e| e.event_type.as_str().to_owned())
                .collect(),
            said: normalized(&said),
            refusals: refusals(Some(operation_id)),
        }
    }
}

/// One call's decision and record, comparable across two stores.
#[derive(Debug, PartialEq, Eq)]
struct Decided {
    arguments: Value,
    status: Option<OperationStatus>,
    capabilities: Vec<String>,
    stream: Vec<String>,
    said: String,
    refusals: usize,
}

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn inline(content: &ContentRef) -> String {
    match content {
        ContentRef::Inline { text, .. } => text.clone(),
        ContentRef::Artifact { digest_text, .. } => digest_text.clone(),
    }
}

fn text(message: &str) -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn call(name: &str, arguments: &Value) -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

fn python(code: &str) -> Value {
    call("python.execute", &json!({ "code": code }))
}

/// Code that calls `service.method` with `arguments` through the channel
/// every module uses, and prints what came back: whether it succeeded, the
/// operation it names, its keys, or the error's kind and message.
fn probe(service: &str, method: &str, arguments: &Value) -> String {
    let arguments = serde_json::to_string(&arguments.to_string()).unwrap();
    format!(
        "import json\n\
         from oath import _channel, OathError\n\
         try:\n    \
             r = await _channel.call({service:?}, {method:?}, json.loads({arguments}))\n    \
             print(json.dumps({{'ok': True, 'op': r.get('operation_id'), 'keys': sorted(r)}}))\n\
         except OathError as e:\n    \
             print(json.dumps({{'ok': False, 'kind': e.kind, 'message': str(e)[:300]}}))\n"
    )
}

/// `text` with what two stores mint differently, identities and times,
/// written as placeholders.
fn normalized(text: &str) -> String {
    let bytes = text.as_bytes();
    let uuid = |at: usize| {
        bytes.len() >= at + 36
            && bytes[at..at + 36].iter().enumerate().all(|(i, b)| {
                if [8, 13, 18, 23].contains(&i) {
                    *b == b'-'
                } else {
                    b.is_ascii_hexdigit()
                }
            })
    };
    let mut out = String::new();
    let mut at = 0;
    while at < bytes.len() {
        if uuid(at) {
            out.push_str("<uuid>");
            at += 36;
        } else if text[at..].starts_with("1970-01-01T") {
            out.push_str("<time>");
            at += "1970-01-01T".len();
            while at < bytes.len() && (bytes[at].is_ascii_digit() || b":.+-Z".contains(&bytes[at]))
            {
                at += 1;
            }
        } else {
            let c = text[at..].chars().next().unwrap();
            out.push(c);
            at += c.len_utf8();
        }
    }
    out
}

/// What a case's call must come to.
#[derive(Debug, Clone, Copy)]
enum Expect {
    /// It succeeds.
    Completed,
    /// It fails with this kind.
    Fails(&'static str),
    /// The host does not carry it out, and nothing is recorded.
    NotCarriedOut,
}

/// How a case's two observations must compare.
#[derive(Debug, Clone, Copy)]
enum Shown {
    /// The same, once identities and times are set aside.
    Same,
    /// Each holds the line the person's message is shown by: a read of
    /// history, whose later events differ in the two stores since one
    /// called a tool and the other ran code.
    ShowsTheMessage,
}

/// One parity case: `service.method` is `tool`, called with what
/// `arguments` makes of the seeded store.
struct Case {
    service: &'static str,
    method: &'static str,
    tool: &'static str,
    arguments: fn(&Seeded) -> Value,
    expect: Expect,
    shown: Shown,
}

/// An identity of kind `T` that no store of a case holds.
fn unknown<T: oath_core::ids::TypedId>() -> String {
    let ids = SeededIds::new(SEED + 1_000);
    (&ids as &dyn IdSource).next::<T>().to_string()
}

/// Run `case` both ways and compare.
fn parity(case: &Case) {
    let direct = Lab::new();
    let code = Lab::new();
    let seeded = direct.seed();
    assert_eq!(code.seed(), seeded, "the two stores are seeded alike");
    let arguments = (case.arguments)(&seeded);

    direct.turn(
        &seeded,
        &[
            call(
                case.tool,
                &model_arguments(&(case.service, case.method), &arguments),
            ),
            text("done"),
        ],
        tool_capabilities(),
    );
    code.turn(
        &seeded,
        &[
            python(&probe(case.service, case.method, &arguments)),
            text("done"),
        ],
        tool_capabilities(),
    );

    let mark = direct
        .events(seeded.session_id)
        .into_iter()
        .rfind(|e| e.event_type.as_str() == "turn.started")
        .unwrap();
    let theirs = direct.decided(
        seeded.session_id,
        direct.call_of(seeded.session_id, case.tool, Some(&mark), None),
    );
    let (started, printed, execution) = code.execution(seeded.session_id);
    let called = code.call_of(
        seeded.session_id,
        case.tool,
        Some(&started),
        Some(started.id),
    );
    let ours = code.decided(seeded.session_id, called.clone());

    let label = format!("{}.{} as {}", case.service, case.method, case.tool);
    match case.shown {
        Shown::Same => assert_eq!(ours, theirs, "{label}: {printed}"),
        Shown::ShowsTheMessage => {
            let line = format!(
                "{} <time> session.user_message.received",
                normalized(&seeded.message.to_string())
            );
            for (who, decided) in [("code", &ours), ("model", &theirs)] {
                assert!(
                    decided.said.contains(&line),
                    "{label}, {who}: {}",
                    decided.said
                );
            }
            assert_eq!(
                (
                    &ours.arguments,
                    ours.status,
                    &ours.capabilities,
                    &ours.stream,
                    ours.refusals
                ),
                (
                    &theirs.arguments,
                    theirs.status,
                    &theirs.capabilities,
                    &theirs.stream,
                    theirs.refusals
                ),
                "{label}"
            );
        }
    }
    match case.expect {
        Expect::Completed => {
            assert_eq!(
                ours.status,
                Some(OperationStatus::Completed),
                "{label}: {printed}"
            );
            assert_eq!(printed["ok"], true, "{label}: {printed}");
            // A result names the operation it was.
            let (operation_id, _) = called.unwrap();
            assert_eq!(printed["op"], json!(operation_id), "{label}");
        }
        Expect::Fails(kind) => {
            assert_ne!(ours.status, Some(OperationStatus::Completed), "{label}");
            assert!(ours.status.is_some(), "{label}: the refusal is recorded");
            assert_eq!(printed["ok"], false, "{label}: {printed}");
            assert_eq!(printed["kind"], kind, "{label}: {printed}");
        }
        Expect::NotCarriedOut => {
            assert!(called.is_none(), "{label}: nothing is recorded");
            assert_eq!(printed["kind"], "unsupported", "{label}: {printed}");
        }
    }
    // An execution that read nothing but direct observations records no weaker
    // authority.
    assert!(!execution.contains("evidence: "), "{label}: {execution}");
}

macro_rules! parity {
    ($($name:ident: $service:literal . $method:literal is $tool:literal,
        $arguments:expr, $expect:expr, $shown:expr;)*) => {
        /// Every case the frame runs, for the coverage check.
        const CASES: &[(&str, &str)] = &[$(($service, $method)),*];
        $(
            // The method is its direct tool, decided, recorded and shown alike
            // under the same grants.
            #[test]
            fn $name() {
                parity(&Case {
                    service: $service,
                    method: $method,
                    tool: $tool,
                    arguments: $arguments,
                    expect: $expect,
                    shown: $shown,
                });
            }
        )*
    };
}

parity! {
    fs_read_is_inspect_file_decided_and_shown_alike:
        "fs"."read" is "inspect.file",
        |_| json!({"path": "src/lib.rs"}), Expect::Completed, Shown::Same;
    fs_search_is_inspect_search_decided_and_shown_alike:
        "fs"."search" is "inspect.search",
        |_| json!({"query": "answer"}), Expect::Completed, Shown::Same;
    fs_patch_is_patch_decided_and_shown_alike:
        "fs"."patch" is "patch",
        |_| json!({"path": "src/lib.rs", "operations": [{"op": "REPLACE_RANGE", "first_line": 1,
            "last_line": 1, "content": "pub fn answer() -> u8 { 43 }\n"}]}),
        Expect::Completed, Shown::Same;
    proc_run_is_exec_decided_and_shown_alike:
        "proc"."run" is "exec",
        |_| json!({"argv": ["echo", "parity"]}), Expect::Completed, Shown::Same;
    proc_start_is_process_start_decided_and_shown_alike:
        "proc"."start" is "process.start",
        |_| json!({"argv": ["true"]}), Expect::Completed, Shown::Same;
    proc_read_of_no_process_is_refused_as_process_read_is:
        "proc"."read" is "process.read",
        |_| json!({"process_id": unknown::<oath_core::ids::ProcessId>()}),
        Expect::Fails("not_found"), Shown::Same;
    proc_stdin_of_no_process_is_refused_as_process_stdin_is:
        "proc"."stdin" is "process.stdin",
        |_| json!({"process_id": unknown::<oath_core::ids::ProcessId>(), "data": "x"}),
        Expect::Fails("not_found"), Shown::Same;
    proc_signal_of_no_process_is_refused_as_process_signal_is:
        "proc"."signal" is "process.signal",
        |_| json!({"process_id": unknown::<oath_core::ids::ProcessId>(), "signal": "INTERRUPT"}),
        Expect::Fails("not_found"), Shown::Same;
    proc_stop_of_no_process_is_refused_as_process_stop_is:
        "proc"."stop" is "process.stop",
        |_| json!({"process_id": unknown::<oath_core::ids::ProcessId>()}),
        Expect::Fails("not_found"), Shown::Same;
    proc_status_of_no_process_is_refused_as_process_status_is:
        "proc"."status" is "process.status",
        |_| json!({"process_id": unknown::<oath_core::ids::ProcessId>()}),
        Expect::Fails("not_found"), Shown::Same;
    artifacts_read_of_no_artifact_of_this_session_is_refused_as_artifact_read_is:
        "artifacts"."read" is "artifact.read",
        |_| json!({"artifact_id": unknown::<oath_core::ids::ArtifactId>()}),
        Expect::Fails("invalid_arguments"), Shown::Same;
    artifacts_search_of_no_artifact_of_this_session_is_refused_as_artifact_search_is:
        "artifacts"."search" is "artifact.search",
        |_| json!({"artifact_id": unknown::<oath_core::ids::ArtifactId>(), "query": "x"}),
        Expect::Fails("invalid_arguments"), Shown::Same;
    skills_invoke_of_no_skill_is_refused_as_its_export_is:
        "skills"."invoke" is "skill.release_audit.audit",
        |_| json!({"tool": "skill.release_audit.audit", "arguments": {}}),
        Expect::Fails("unsupported"), Shown::Same;
    memory_search_is_memory_search_decided_and_shown_alike:
        "memory"."search" is "memory.search",
        |_| json!({"query": "when do deploys go out"}), Expect::Completed, Shown::Same;
    memory_get_is_memory_get_decided_and_shown_alike:
        "memory"."get" is "memory.get",
        |s| json!({"memory_id": s.memory_id}), Expect::Completed, Shown::Same;
    memory_related_is_memory_related_decided_and_shown_alike:
        "memory"."related" is "memory.related",
        |s| json!({"memory_id": s.memory_id}), Expect::Completed, Shown::Same;
    memory_history_is_memory_history_decided_and_shown_alike:
        "memory"."history" is "memory.history",
        |s| json!({"memory_id": s.memory_id}), Expect::Completed, Shown::Same;
    memory_as_of_is_memory_as_of_decided_and_shown_alike:
        "memory"."as_of" is "memory.as_of",
        |_| json!({"query": "deploys", "at": "1970-01-02T00:00:00Z"}),
        Expect::Completed, Shown::Same;
    memory_why_is_memory_why_decided_and_shown_alike:
        "memory"."why" is "memory.why",
        |s| json!({"memory_id": s.memory_id}), Expect::Completed, Shown::Same;
    memory_propose_is_the_loops_own_proposal_decided_and_shown_alike:
        "memory"."propose" is "memory.propose",
        |_| json!({"content": "the marmalade is in the pantry", "type": "FACT",
                   "rationale": "the person said so"}),
        Expect::Completed, Shown::Same;
    memory_note_is_memory_note_decided_and_shown_alike:
        "memory"."note" is "memory.note",
        |_| json!({"kind": "PRIVATE_NOTE", "content": "check the pantry"}),
        Expect::Completed, Shown::Same;
    memory_expire_of_no_note_is_refused_as_memory_note_is:
        "memory"."expire" is "memory.note",
        |_| json!({"expire": unknown::<oath_core::ids::WorkingMemoryItemId>()}),
        Expect::Fails("invalid_arguments"), Shown::Same;
    history_search_shows_the_message_as_history_search_does:
        "history"."search" is "history.search",
        |_| json!({"query": "marmalade"}), Expect::Completed, Shown::ShowsTheMessage;
    history_read_shows_the_message_as_history_read_does:
        "history"."read" is "history.read",
        |s| json!({"from": s.message, "limit": 1}), Expect::Completed, Shown::ShowsTheMessage;
    history_event_is_history_event_decided_and_shown_alike:
        "history"."event" is "history.event",
        |s| json!({"id": s.message}), Expect::Completed, Shown::Same;
    agents_delegate_where_no_child_can_be_had_is_not_carried_out_by_either:
        "agents"."delegate" is "agents.delegate",
        |_| json!({"profile": "no-such-profile", "objective": "look around"}),
        Expect::NotCarriedOut, Shown::Same;
    agents_join_where_no_child_can_be_had_is_refused_as_agents_join_is:
        "agents"."join" is "agents.join",
        |_| json!({"agent_ids": [unknown::<oath_core::ids::AgentId>()]}),
        Expect::Fails("unsupported"), Shown::Same;
    agents_cancel_where_no_child_can_be_had_is_refused_as_agents_cancel_is:
        "agents"."cancel" is "agents.cancel",
        |_| json!({"agent_id": unknown::<oath_core::ids::AgentId>()}),
        Expect::Fails("unsupported"), Shown::Same;
    agents_restart_where_no_child_can_be_had_is_refused_as_agents_restart_is:
        "agents"."restart" is "agents.restart",
        |_| json!({"agent_id": unknown::<oath_core::ids::AgentId>()}),
        Expect::Fails("unsupported"), Shown::Same;
    agents_message_where_no_child_can_be_had_is_refused_as_agents_message_is:
        "agents"."message" is "agents.message",
        |_| json!({"to": unknown::<oath_core::ids::AgentId>(), "type": "NOTE", "body": "hello"}),
        Expect::Fails("unsupported"), Shown::Same;
    agents_delegate_remote_without_remote_agents_is_refused_as_its_tool_is:
        "agents"."delegate_remote" is "agents.delegate_remote",
        |_| json!({"agent": "nobody", "objective": "look around"}),
        Expect::Fails("unsupported"), Shown::Same;
    integrations_search_tools_without_extensions_is_refused_as_its_tool_is:
        "integrations"."search_tools" is "integrations.search_tools",
        |_| json!({"query": "issue"}), Expect::Fails("unsupported"), Shown::Same;
    integrations_use_without_extensions_is_refused_as_its_tool_is:
        "integrations"."use" is "integrations.use",
        |_| json!({"tool": "mcp.tracker.get_issue"}), Expect::Fails("unsupported"), Shown::Same;
    integrations_activate_skill_without_extensions_is_refused_as_skills_activate_is:
        "integrations"."activate_skill" is "skills.activate",
        |_| json!({"skill": "no-such-skill"}), Expect::Fails("unsupported"), Shown::Same;
    integrations_call_without_extensions_is_refused_as_the_mcp_tool_is:
        "integrations"."call" is "mcp.tracker.get_issue",
        |_| json!({"tool": "mcp.tracker.get_issue", "arguments": {"id": 7}}),
        Expect::Fails("unsupported"), Shown::Same;
    workspace_publish_where_no_child_can_be_had_is_refused_as_changeset_publish_is:
        "workspace"."publish" is "changeset.publish",
        |_| json!({"changeset_id": unknown::<oath_core::ids::ChangeSetId>()}),
        Expect::Fails("unsupported"), Shown::Same;
}

/// The methods the frame checks with tests of their own, each harness or
/// no-tool method whose model's call is no operation to compare.
const OWN_TESTS: &[(&str, &str)] = &[("task", "current"), ("task", "update")];

/// The arguments a case sends code's call and the model's: an export's and
/// an MCP tool's code call names its tool and passes its arguments inside.
fn model_arguments(case: &(&str, &str), arguments: &Value) -> Value {
    match case {
        ("skills", "invoke") | ("integrations", "call") => arguments["arguments"].clone(),
        _ => arguments.clone(),
    }
}

// Item 2: the frame covers every method the host's table maps, with a parity
// case or a test of its own, so a method the table gains is a method the frame
// must check.
#[test]
fn every_method_the_host_maps_has_a_parity_check() {
    let checked: std::collections::BTreeSet<(&str, &str)> =
        CASES.iter().chain(OWN_TESTS).copied().collect();
    assert_eq!(
        checked.len(),
        CASES.len() + OWN_TESTS.len(),
        "a method checked twice"
    );
    let mapped: std::collections::BTreeSet<(&str, &str)> = oath_runtime::sdk::SDK_METHODS
        .iter()
        .map(|row| (row.service, row.method))
        .collect();
    assert_eq!(checked, mapped);
}

/// Run `code` as one execution in the seeded session of `lab`, under
/// `grants`, and return its start and what it printed.
fn run_code(lab: &Lab, seeded: &Seeded, code: &str, grants: Vec<&str>) -> (EventEnvelope, String) {
    lab.turn(seeded, &[python(code), text("done")], grants);
    let (started, _, observation) = lab.execution(seeded.session_id);
    (started, observation)
}

/// What the code printed on the line beginning `prefix`, as JSON.
fn printed(observation: &str, prefix: &str) -> Value {
    let line = observation
        .lines()
        .find(|line| line.starts_with(prefix))
        .unwrap_or_else(|| panic!("printed {prefix}: {observation}"));
    serde_json::from_str(&line[prefix.len()..]).unwrap()
}

// `task.current` is the agent's own task as the turn holds it, version
// included, asking no capability and recording nothing; a copy, so changing it
// changes nothing.
#[test]
fn the_current_task_is_the_turns_own_read_and_never_recorded() {
    let lab = Lab::new();
    let seeded = lab.seed();
    let code = "import json\nfrom oath import _channel\n\
                t = await _channel.call('task', 'current', {})\n\
                t['state']['version'] = 999\nt['objective'] = 'something else'\n\
                a = await _channel.call('task', 'current', {})\n\
                print('again=' + json.dumps({'task_id': a['task_id'], 'objective': a['objective'], \
                'version': a['state']['version'], 'status': a['state']['status'], \
                'keys': sorted(a), 'state': sorted(a['state'])}))\n";
    // Under no grant but running code: reading the task asks none.
    let (started, observation) = run_code(&lab, &seeded, code, vec!["process.exec"]);
    let again = printed(&observation, "again=");
    let state = task::get_state(&lab.db.reader().unwrap(), seeded.task_id)
        .unwrap()
        .unwrap();
    assert_eq!(again["task_id"], json!(seeded.task_id), "{observation}");
    assert_eq!(again["version"], json!(state.version), "{observation}");
    assert_eq!(again["status"], json!(state.status), "{observation}");
    let contract = task::get(&lab.db.reader().unwrap(), seeded.task_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        again["objective"],
        json!(contract.objective),
        "a copy: {observation}"
    );
    // What only the host keeps is not in it.
    let keys = again["keys"].to_string();
    let state_keys = again["state"].to_string();
    assert!(
        !keys.contains("budget_id") && !keys.contains("session_id"),
        "{keys}"
    );
    assert!(!state_keys.contains("source_events"), "{state_keys}");
    // Nothing recorded between the execution's start and its end but the
    // execution's own: no call, no operation, no event of the task.
    let events = lab.events(seeded.session_id);
    let after: Vec<&str> = events
        .iter()
        .filter(|e| e.global_seq > started.global_seq)
        .map(|e| e.event_type.as_str())
        .collect();
    assert!(
        !after
            .iter()
            .any(|t| *t == "tool.call.requested" || t.starts_with("task.")),
        "{after:?}"
    );
}

// A `task.update` from code is carried out by the loop's own handler: the same
// validation and the same record, caused by the execution's start, and the
// turn's state follows, so a later read in the same execution and the store
// both show it; the model's update of the same proposal records the same.
#[test]
fn a_task_update_from_code_is_the_loops_own_proposal() {
    let code_lab = Lab::new();
    let seeded = code_lab.seed();
    let code = "import json\nfrom oath import _channel\n\
                t = await _channel.call('task', 'current', {})\n\
                print('version=' + json.dumps(t['state']['version']))\n\
                r = await _channel.call('task', 'update', {'task_id': t['task_id'], \
                'expected_task_state_version': t['state']['version'], \
                'unresolved': ['where is the marmalade']})\n\
                a = await _channel.call('task', 'current', {})\n\
                print('result=' + json.dumps(r))\n\
                print('after=' + json.dumps({'version': a['state']['version'], \
                'unresolved': a['state']['unresolved']}))\n";
    let (started, observation) = run_code(&code_lab, &seeded, code, tool_capabilities());
    let version = printed(&observation, "version=").as_u64().unwrap();
    let result = printed(&observation, "result=");
    let after = printed(&observation, "after=");
    assert_eq!(result["version"], json!(version + 1), "{observation}");
    assert_eq!(result["changed"], json!(["UNRESOLVED"]), "{observation}");
    assert_eq!(
        after["version"],
        json!(version + 1),
        "the turn's state follows"
    );
    assert_eq!(after["unresolved"], json!(["where is the marmalade"]));
    let events = code_lab.events(seeded.session_id);
    let updated = events
        .iter()
        .find(|e| {
            e.global_seq > started.global_seq
                && matches!(e.payload, DomainEvent::TaskStateUpdated(_))
        })
        .expect("the update is recorded");
    assert_eq!(
        updated.causation_id,
        Some(started.id),
        "caused by the execution"
    );
    assert_eq!(result["event_id"], json!(updated.id));

    // The model's update of the same proposal, at the version code saw.
    let model_lab = Lab::new();
    assert_eq!(model_lab.seed(), seeded);
    model_lab.turn(
        &seeded,
        &[
            call(
                "task.update",
                &json!({"task_id": seeded.task_id, "expected_task_state_version": version,
                        "unresolved": ["where is the marmalade"]}),
            ),
            text("done"),
        ],
        tool_capabilities(),
    );
    let state = |lab: &Lab| {
        task::get_state(&lab.db.reader().unwrap(), seeded.task_id)
            .unwrap()
            .unwrap()
    };
    let (ours, theirs) = (state(&code_lab), state(&model_lab));
    assert_eq!(
        (ours.unresolved.clone(), ours.status),
        (theirs.unresolved.clone(), theirs.status)
    );
    let changed = |lab: &Lab| -> Vec<_> {
        lab.events(seeded.session_id)
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::TaskStateUpdated(u) => Some(u.changed),
                _ => None,
            })
            .collect()
    };
    assert_eq!(changed(&code_lab), changed(&model_lab));
}

// A proposal against a version no longer current is refused
// `invalid_arguments`, naming the current one, and nothing is recorded; one
// naming another task, or reaching into the contract, is refused alike.
#[test]
fn a_stale_or_foreign_task_update_from_code_is_refused_and_changes_nothing() {
    let lab = Lab::new();
    let seeded = lab.seed();
    let foreign = unknown::<TaskId>();
    let code = format!(
        "import json\nfrom oath import _channel, InvalidArguments\n\
         t = await _channel.call('task', 'current', {{}})\n\
         said = []\n\
         for args in [\n    \
             {{'task_id': t['task_id'], 'expected_task_state_version': 999, 'unresolved': ['x']}},\n    \
             {{'task_id': {foreign:?}, 'expected_task_state_version': t['state']['version'], 'unresolved': ['x']}},\n    \
             {{'task_id': t['task_id'], 'expected_task_state_version': t['state']['version'], 'objective': 'mine now'}},\n\
         ]:\n    \
             try:\n        \
                 await _channel.call('task', 'update', args)\n        \
                 said.append('accepted')\n    \
             except InvalidArguments as e:\n        \
                 said.append(str(e))\n\
         print('version=' + json.dumps(t['state']['version']))\n\
         print('said=' + json.dumps(said))\n"
    );
    let before = task::get_state(&lab.db.reader().unwrap(), seeded.task_id)
        .unwrap()
        .unwrap();
    let (started, observation) = run_code(&lab, &seeded, &code, tool_capabilities());
    let version = printed(&observation, "version=");
    let said = printed(&observation, "said=");
    let said: Vec<&str> = said
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        said[0].contains(&format!("execution state is at version {version}")),
        "the current version is named: {said:?}"
    );
    assert!(said[1].contains(&foreign), "{said:?}");
    assert!(said[2].contains("objective"), "{said:?}");
    let events = lab.events(seeded.session_id);
    assert!(
        !events.iter().any(|e| e.global_seq > started.global_seq
            && matches!(e.payload, DomainEvent::TaskStateUpdated(_))),
        "nothing was recorded"
    );
    let now = task::get_state(&lab.db.reader().unwrap(), seeded.task_id)
        .unwrap()
        .unwrap();
    assert_eq!(now.unresolved, before.unresolved);
}

// Invariant 7: under the same grants and the same rule, a call through Python
// is refused exactly when its direct tool is, with the same refusal recorded by
// the broker; and allowed exactly when it is.
#[test]
fn a_call_from_python_is_refused_exactly_when_its_direct_tool_is() {
    for (rule, grants, expect) in [
        (Some(PolicyEffect::Deny), tool_capabilities(), "denied"),
        (None, vec!["process.exec"], "denied"),
        (None, tool_capabilities(), "ok"),
    ] {
        let direct = Lab::new();
        let code = Lab::new();
        let seeded = direct.seed();
        assert_eq!(code.seed(), seeded);
        for lab in [&direct, &code] {
            if let Some(effect) = rule {
                lab.rule("filesystem.read", effect);
            }
        }
        let arguments = json!({"path": "src/lib.rs"});
        direct.turn(
            &seeded,
            &[call("inspect.file", &arguments), text("done")],
            grants.clone(),
        );
        code.turn(
            &seeded,
            &[python(&probe("fs", "read", &arguments)), text("done")],
            grants.clone(),
        );
        let mark = direct
            .events(seeded.session_id)
            .into_iter()
            .rfind(|e| e.event_type.as_str() == "turn.started")
            .unwrap();
        let theirs = direct.decided(
            seeded.session_id,
            direct.call_of(seeded.session_id, "inspect.file", Some(&mark), None),
        );
        let (started, result, _) = code.execution(seeded.session_id);
        let ours = code.decided(
            seeded.session_id,
            code.call_of(
                seeded.session_id,
                "inspect.file",
                Some(&started),
                Some(started.id),
            ),
        );
        assert_eq!(ours, theirs, "{rule:?} {grants:?}");
        if expect == "ok" {
            assert_eq!(result["ok"], true, "{result}");
            assert_eq!(ours.capabilities, vec!["filesystem.read".to_owned()]);
        } else {
            assert_eq!(result["kind"], expect, "{result}");
            assert!(ours.capabilities.is_empty(), "never authorized");
            assert!(ours.refusals >= 1, "the broker recorded the refusal");
        }
    }
}

// (unanswered, so as built): a call that needs a person's approval reaches the
// same decision from Python as from the model, for the same capability; the
// model's turn waits on the question, and code is told `approval_required` and
// no question is raised behind the model's back.
#[test]
fn a_call_that_needs_approval_is_decided_alike_and_only_the_model_asks() {
    let direct = Lab::new();
    let code = Lab::new();
    let seeded = direct.seed();
    assert_eq!(code.seed(), seeded);
    for lab in [&direct, &code] {
        lab.rule("filesystem.read", PolicyEffect::RequireApproval);
    }
    let arguments = json!({"path": "src/lib.rs"});
    let waited = direct.turn(
        &seeded,
        &[call("inspect.file", &arguments), text("done")],
        tool_capabilities(),
    );
    assert_eq!(waited, LoopOutcome::Waiting);
    let asked: Vec<String> = direct
        .events(seeded.session_id)
        .into_iter()
        .filter(|e| e.event_type.as_str() == "approval.requested")
        .map(|e| serde_json::to_string(&e.payload).unwrap())
        .collect();
    assert_eq!(asked.len(), 1);
    assert!(asked[0].contains("filesystem.read"), "{asked:?}");

    let finished = code.turn(
        &seeded,
        &[python(&probe("fs", "read", &arguments)), text("done")],
        tool_capabilities(),
    );
    assert_eq!(finished, LoopOutcome::TurnComplete, "nothing waits");
    let (started, result, _) = code.execution(seeded.session_id);
    assert_eq!(result["kind"], "approval_required", "{result}");
    assert!(
        result["message"]
            .as_str()
            .unwrap()
            .contains("filesystem.read"),
        "the same capability: {result}"
    );
    let events = code.events(seeded.session_id);
    assert!(
        !events
            .iter()
            .any(|e| e.event_type.as_str() == "approval.requested")
    );
    let ours = code.decided(
        seeded.session_id,
        code.call_of(
            seeded.session_id,
            "inspect.file",
            Some(&started),
            Some(started.id),
        ),
    );
    assert!(ours.capabilities.is_empty(), "never authorized");
    assert_ne!(ours.status, Some(OperationStatus::Completed));
}

// Nothing Python says authorizes anything. A frame naming another session,
// agent or grant is its tool's call with those words, which its tool ignores as
// it does the model's, and it is decided as the kernel's own session and agent,
// under their grants alone; a pair the table does not list, or a named tool of
// the wrong family, reaches nothing and records nothing.
#[test]
fn nothing_python_says_authorizes_a_call() {
    let lab = Lab::new();
    let seeded = lab.seed();
    let other_session = unknown::<SessionId>();
    let other_agent = unknown::<oath_core::ids::AgentId>();
    let code = format!(
        "import json\nfrom oath import _channel, OathError\n\
         said = []\n\
         for service, method, args in [\n    \
             ('fs', 'read', {{'path': 'src/lib.rs', 'session_id': {other_session:?}, 'agent_id': {other_agent:?}}}),\n    \
             ('fs', 'read', {{'path': 'src/lib.rs', 'grants': ['filesystem.write']}}),\n    \
             ('python', 'execute', {{'code': '1'}}),\n    \
             ('grants', 'issue', {{'capability': 'filesystem.write'}}),\n    \
             ('memory', 'curate', {{}}),\n    \
             ('person', 'ask', {{'question': 'may I?'}}),\n    \
             ('integrations', 'call', {{'tool': 'patch', 'arguments': {{'path': 'x'}}}}),\n    \
             ('skills', 'invoke', {{'tool': 'mcp.tracker.close_issue', 'arguments': {{}}}}),\n    \
             ('memory', 'expire', {{'expire': 'x', 'kind': 'PRIVATE_NOTE', 'content': 'c'}}),\n\
         ]:\n    \
             try:\n        \
                 await _channel.call(service, method, args)\n        \
                 said.append('reached')\n    \
             except OathError as e:\n        \
                 said.append(e.kind)\n\
         print('said=' + json.dumps(said))\n"
    );
    let (started, observation) = run_code(&lab, &seeded, &code, tool_capabilities());
    let said = printed(&observation, "said=");
    assert_eq!(
        said,
        json!([
            "reached",
            "reached",
            "unsupported",
            "unsupported",
            "unsupported",
            "unsupported",
            "invalid_arguments",
            "invalid_arguments",
            "invalid_arguments"
        ]),
        "{observation}"
    );
    let events = lab.events(seeded.session_id);
    let after: Vec<&EventEnvelope> = events
        .iter()
        .filter(|e| e.global_seq > started.global_seq)
        .collect();
    // The two reads were requested, each as the kernel's own session and
    // agent, and authorized for reading alone, which the session holds;
    // nothing else was requested at all.
    let root = session::get(&lab.db.reader().unwrap(), seeded.session_id)
        .unwrap()
        .unwrap()
        .root_agent_id;
    assert!(root.is_some());
    let requested: Vec<&EventEnvelope> = after
        .iter()
        .copied()
        .filter(|e| matches!(e.payload, DomainEvent::ToolCallRequested(_)))
        .collect();
    assert_eq!(requested.len(), 2, "{requested:#?}");
    for read in &requested {
        let DomainEvent::ToolCallRequested(r) = &read.payload else {
            unreachable!()
        };
        assert_eq!(r.tool_name, "inspect.file");
        assert_eq!(read.session_id, Some(seeded.session_id));
        assert_eq!(read.agent_id, root, "the root, the kernel's agent");
    }
    let authorized: Vec<String> = after
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::OperationAuthorized(a) => Some(
                a.capabilities
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            _ => None,
        })
        .collect();
    assert_eq!(
        authorized,
        vec!["filesystem.read", "filesystem.read"],
        "{authorized:?}"
    );
    assert!(
        !after
            .iter()
            .any(|e| e.event_type.as_str() == "approval.requested")
    );
}

// A method is offered where its tool is, by the loop's own rule. A harness
// action this host does not carry out, a proposal where memory is off and a
// delegation where no child can be had, is refused to the model unrecorded, and
// code's call of it answers `unsupported` and records nothing either.
#[test]
fn a_harness_action_the_host_does_not_carry_out_is_recorded_by_neither() {
    use oath_core::eval::Subsystem;
    for (service, method, tool, arguments) in [
        (
            "memory",
            "propose",
            "memory.propose",
            json!({"content": "x", "type": "FACT"}),
        ),
        (
            "agents",
            "delegate",
            "agents.delegate",
            json!({"profile": "explorer", "objective": "look"}),
        ),
    ] {
        let direct = Lab::new();
        let code = Lab::new();
        let seeded = direct.seed();
        assert_eq!(code.seed(), seeded);
        for lab in [&direct, &code] {
            lab.off
                .borrow_mut()
                .extend([Subsystem::Memory, Subsystem::Subagents]);
        }
        direct.turn(
            &seeded,
            &[call(tool, &arguments), text("done")],
            tool_capabilities(),
        );
        code.turn(
            &seeded,
            &[python(&probe(service, method, &arguments)), text("done")],
            tool_capabilities(),
        );
        assert!(
            direct
                .call_of(seeded.session_id, tool, None, None)
                .is_none(),
            "{tool}"
        );
        let (started, result, _) = code.execution(seeded.session_id);
        assert!(
            code.call_of(seeded.session_id, tool, Some(&started), None)
                .is_none(),
            "{tool}"
        );
        assert_eq!(result["kind"], "unsupported", "{tool}: {result}");
    }
}
