//! What this host does for an agent program at work on a task, asked for as the
//! program itself asks: over its protocol, by the server it is told of.
//!
//! The program is this test, speaking to that server through the client this
//! host uses for anyone else's. The session, the task's records, its view and
//! the sandboxes its commands run in are real; no vendor's program runs.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use oath_core::agent::EpistemicRole;
use oath_core::capability::{ApprovalRequest, ApprovalResolution, GrantSubject};
use oath_core::event::{DomainEvent, EventEnvelope, NewEvent, StreamRef};
use oath_core::ids::{SeededIds, SessionId, TurnId};
use oath_core::operation::OperationStatus;
use oath_core::principal::LOCAL_USER;
use oath_core::program_agent::{
    ProgramAgent, ProgramAgentConfig, ProgramKind, ProgramTask, TaskInput,
};
use oath_core::task::{TaintKind, TaskTaint};
use oath_core::time::Clock as _;
use oath_core::workspace::Workspace;
use oath_extensions::mcp::stdio::StdioTransport;
use oath_extensions::mcp::{ContentItem, McpClient};
use oath_runtime::program_calls::{Heard, ProgramCalls, Reported, Telling};
use oath_runtime::session::ProgramAtWork;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, RuntimeResult,
    SessionRuntime, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore, PutRequest};
use oath_store::repository::{agent, approval, program_task, session, taint};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};
use serde_json::{Value, json};

type Client = McpClient<
    StdioTransport<
        tokio::io::ReadHalf<tokio::io::DuplexStream>,
        tokio::io::WriteHalf<tokio::io::DuplexStream>,
    >,
>;

/// What the program's runner hears of it.
#[derive(Default)]
struct Ear {
    reports: Mutex<Vec<Reported>>,
    searches: Mutex<usize>,
    told: Mutex<Vec<Telling>>,
}

impl Heard for Ear {
    fn reported(&self, report: Reported) -> RuntimeResult<()> {
        self.reports.lock().unwrap().push(report);
        Ok(())
    }

    fn may_search(&self) {
        *self.searches.lock().unwrap() += 1;
    }

    fn tells(&self, telling: Telling) -> Result<(), String> {
        self.told.lock().unwrap().push(telling);
        Ok(())
    }
}

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<oath_core::time::FixedClock>,
    host: InProcessSessionRuntime,
    session_id: SessionId,
}

/// A task at work, and the program's side of what this host does for it.
struct AtWork {
    task: ProgramTask,
    view: std::path::PathBuf,
    ear: Arc<Ear>,
    calls: ProgramCalls,
}

impl Lab {
    /// A session whose agent has taken one turn.
    async fn new() -> Self {
        Self::shaped(|config| config).await
    }

    /// As [`Self::new`], its host configured as `shape` makes it.
    async fn shaped(shape: impl FnOnce(RuntimeConfig) -> RuntimeConfig) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        let folder = dir.path().join("workspace");
        std::fs::create_dir_all(folder.join("src")).unwrap();
        std::fs::write(folder.join("src/lib.rs"), "pub fn add() {}\n").unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(oath_core::time::FixedClock::new(
            oath_core::time::Timestamp::UNIX_EPOCH,
            1_000_000,
        ));
        let writer = Arc::new(
            EventWriter::new(Arc::clone(&db), clock.clone(), 64)
                .with_ids(Arc::new(SeededIds::new(51))),
        );
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        let config = RuntimeConfig::new(
            folder,
            ModelSource::Scripted {
                script: json!({ "turns": [crate::write_isolated_children::answer("hello")] })
                    .to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap()
        .with_state_dir(dir.path().join("state"));
        let config = shape(config);
        let host = InProcessSessionRuntime::new(
            Arc::clone(&db),
            Arc::clone(&writer),
            Arc::clone(&artifacts),
            clock.clone(),
            config,
        )
        .unwrap()
        .with_files_read_by(Arc::new(crate::looking_at_files::Reader::default()));
        let session_id = host.create_session("the parser").await.unwrap();
        host.prompt(session_id, "say hello", Cancellation::new())
            .await
            .unwrap();
        Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
            host,
            session_id,
        }
    }

    fn commit(&self, stream: StreamRef, event: DomainEvent, mutations: Vec<StateMutation>) {
        self.writer
            .commit(
                NewEvent::builder(stream, self.clock.now(), event)
                    .principal(LOCAL_USER)
                    .session(self.session_id)
                    .build(),
                mutations,
            )
            .unwrap();
    }

    fn events(&self) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(self.session_id))
            .unwrap()
    }

    fn delegator(&self) -> oath_core::agent::AgentInstance {
        let reader = self.db.reader().unwrap();
        let session = session::get(&reader, self.session_id).unwrap().unwrap();
        agent::get_agent(&reader, session.root_agent_id.unwrap())
            .unwrap()
            .unwrap()
    }

    fn turn(&self) -> TurnId {
        self.events()
            .iter()
            .find_map(|event| event.turn_id)
            .expect("the session's turn")
    }

    /// A task of `role` given to a program named `antigravity`, started in its
    /// view with what its delegation gives it.
    async fn given(&self, role: EpistemicRole, config: impl Fn(&mut ProgramAgentConfig)) -> AtWork {
        self.given_wanting(role, config, None).await
    }

    async fn given_wanting(
        &self,
        role: EpistemicRole,
        configure: impl Fn(&mut ProgramAgentConfig),
        details: Option<Value>,
    ) -> AtWork {
        let ids = self.writer.ids();
        let now = self.clock.now();
        let delegator = self.delegator();
        let mut config = ProgramAgentConfig {
            program: ProgramKind::Antigravity,
            command: Vec::new(),
            directory: None,
            executable: None,
            task_input: TaskInput::Stdin,
            model: None,
            network: Vec::new(),
            commands: true,
            max_running: 2,
            keep_days: 30,
            wall_time_minutes: 30,
            pay_past_plan: false,
            past_plan_tokens: None,
            plan_share: None,
            task_tokens: None,
            task_cost: None,
            own_rules: false,
            sign_in: None,
            env: std::collections::BTreeMap::new(),
            conversations: None,
            own_files: Vec::new(),
            project_files: Vec::new(),
            description: None,
            data: None,
            local_network: Vec::new(),
        };
        configure(&mut config);
        let could_search = config.program == ProgramKind::Antigravity;
        let program = crate::program_calls::records::extension(ids.next(), now);
        self.commit(
            StreamRef::extension(program.id),
            DomainEvent::ExtensionInstalled(oath_core::event::ExtensionInstalled {
                extension_id: program.id,
                identity: program.identity.clone(),
                source: program.source,
                cause: oath_core::event::InstallCause::Discovered,
            }),
            vec![
                StateMutation::RecordExtension(Box::new(program.clone())),
                StateMutation::RecordProgramAgent(Box::new(ProgramAgent {
                    extension_id: program.id,
                    name: "antigravity".into(),
                    config,
                })),
            ],
        );
        let operation = records::operation(ids.next(), &delegator, now);
        self.commit(
            StreamRef::operation(operation.id),
            DomainEvent::OperationStarted(oath_core::event::OperationStarted {
                operation_id: operation.id,
                kind: operation.kind.clone(),
                recovery_strategy: operation.recovery_strategy,
            }),
            vec![StateMutation::InsertOperation(Box::new(operation.clone()))],
        );
        let local = records::task(ids.next(), &delegator, now);
        let task = ProgramTask {
            id: ids.next(),
            integration_id: program.id,
            task_id: local.id,
            operation_id: operation.id,
            requested_by_agent_id: delegator.id,
            session_id: self.session_id,
            role,
            continues: None,
            model: None,
            effort: None,
            workspace_id: None,
            process_id: None,
            runs: 0,
            worked_ms: 0,
            limits: oath_core::program_agent::ProgramLimits::default(),
            program_version: None,
            conversation_id: None,
            pause: None,
            report: None,
            ending: None,
            created_at: now,
            started_at: None,
            ended_at: None,
        };
        let state = oath_core::task::TaskState::initial(local.id, now);
        self.commit(
            StreamRef::task(local.id),
            DomainEvent::ProgramTaskCreated(oath_core::event::ProgramTaskCreated {
                program_task: task.clone(),
                not_run: Vec::new(),
            }),
            vec![
                StateMutation::InsertTask(Box::new(local)),
                StateMutation::InsertTaskState(Box::new(state)),
                StateMutation::InsertProgramTask(Box::new(task.clone())),
            ],
        );
        let view = self.view(&task, &delegator);
        for grant in self.host.program_grants(&task, &view).unwrap() {
            self.commit(
                StreamRef::capability(grant.id),
                DomainEvent::CapabilityGrantIssued(oath_core::event::CapabilityGrantIssued::from(
                    &grant,
                )),
                vec![StateMutation::InsertCapabilityGrant(Box::new(grant))],
            );
        }
        let task = self.started(&task, view.id);
        let ear = Arc::new(Ear::default());
        let shared = oath_execution::sandbox::shared::Shared::make(
            std::path::Path::new("/usr/bin/bwrap"),
            self.dir.path().join(format!("tmp-{}", task.id)),
        )
        .await
        .unwrap();
        let calls = self
            .host
            .program_calls(ProgramAtWork {
                delegated_in: self.turn(),
                started: self.events().last().unwrap().id,
                shared,
                could_search,
                details,
                heard: ear.clone(),
                task: task.clone(),
            })
            .unwrap();
        AtWork {
            view: self
                .dir
                .path()
                .join("state/workspaces")
                .join(view.id.to_string()),
            task,
            ear,
            calls,
        }
    }

    fn view(&self, task: &ProgramTask, delegator: &oath_core::agent::AgentInstance) -> Workspace {
        oath_execution::isolation::WorkspaceService::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            &self.dir.path().join("state"),
        )
        .unwrap()
        .create_view(
            delegator.workspace_id.unwrap(),
            match task.role {
                EpistemicRole::Implementer => oath_core::workspace::WorkspaceMode::OverlayRw,
                EpistemicRole::Verifier => oath_core::workspace::WorkspaceMode::Ephemeral,
                _ => oath_core::workspace::WorkspaceMode::SnapshotRo,
            },
            Some(delegator.id),
            &oath_execution::isolation::Attribution {
                principal_id: LOCAL_USER,
                session_id: Some(self.session_id),
                task_id: Some(task.task_id),
                agent_id: Some(delegator.id),
            },
        )
        .unwrap()
    }

    fn started(
        &self,
        task: &ProgramTask,
        workspace_id: oath_core::ids::WorkspaceId,
    ) -> ProgramTask {
        let (sandbox, process) = records::process(
            self.writer.ids().as_ref(),
            task,
            workspace_id,
            self.clock.now(),
        );
        let process_id = process.id;
        self.commit(
            StreamRef::task(task.task_id),
            DomainEvent::ProcessStarted(oath_core::event::ProcessStarted {
                applied_syscall_filter: None,
                process_id,
                sandbox_id: sandbox.id,
                backend: sandbox.backend,
                spec_digest: sandbox.spec_digest.clone(),
                command: process.command.clone(),
                lifecycle_class: process.lifecycle_class,
                operation_id: process.operation_id,
            }),
            vec![
                StateMutation::InsertSandbox(Box::new(sandbox)),
                StateMutation::InsertProcess(Box::new(process)),
            ],
        );
        self.commit(
            StreamRef::task(task.task_id),
            DomainEvent::ProgramTaskStarted(oath_core::event::ProgramTaskStarted {
                program_task_id: task.id,
                workspace_id,
                process_id,
                run: 1,
                worked_ms: 0,
            }),
            vec![StateMutation::StartProgramTask {
                program_task_id: task.id,
                workspace_id,
                process_id,
            }],
        );
        program_task::get(&self.db.reader().unwrap(), task.id)
            .unwrap()
            .unwrap()
    }

    /// The question waiting now, once there is one.
    async fn asked(&self) -> ApprovalRequest {
        for _ in 0..200 {
            let pending = approval::list_pending(&self.db.reader().unwrap()).unwrap();
            if let [question] = pending.as_slice() {
                return question.clone();
            }
            assert!(pending.is_empty(), "one question: {pending:?}");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("nobody was asked");
    }

    fn answer(&self, question: &ApprovalRequest, resolution: ApprovalResolution) {
        oath_execution::ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone(),
        )
        .resolve(question.id, resolution, LOCAL_USER)
        .unwrap();
    }

    /// Every call of `tool` for `task`, each with how it stands.
    fn calls_of(&self, task: &ProgramTask, tool: &str) -> Vec<OperationStatus> {
        let reader = self.db.reader().unwrap();
        self.events()
            .iter()
            .filter(|event| event.task_id == Some(task.task_id))
            .filter_map(|event| match &event.payload {
                DomainEvent::ToolCallRequested(call) if call.tool_name == tool => {
                    assert_eq!(event.agent_id, Some(task.requested_by_agent_id));
                    assert_eq!(event.turn_id, None, "made in no turn");
                    oath_store::repository::operation::get(&reader, call.operation_id).unwrap()
                }
                _ => None,
            })
            .map(|operation| operation.status)
            .collect()
    }
}

impl AtWork {
    /// Open the server as the program does.
    async fn open(&self) -> Client {
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let (from, to) = tokio::io::split(theirs);
        tokio::spawn(oath_extensions::mcp::server::serve(
            from,
            to,
            Arc::new(self.calls.clone()),
        ));
        let (from, to) = tokio::io::split(ours);
        McpClient::connect(StdioTransport::new(from, to))
            .await
            .unwrap()
    }
}

/// Call `tool`, and return what it said and whether it failed.
async fn use_tool(client: &Client, tool: &str, arguments: Value) -> (String, bool) {
    let result = client
        .call_tool(tool, arguments, Duration::from_secs(60))
        .await
        .unwrap();
    let text = result
        .content
        .iter()
        .filter_map(|item| match item {
            ContentItem::Text(text) => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    (text, result.is_error)
}

/// The records a delegation makes, as far as these tests need them.
pub(crate) mod records {
    use oath_core::agent::AgentInstance;
    use oath_core::artifact::{ContentDigest, DigestAlgorithm};
    use oath_core::extension::{
        Extension, ExtensionClass, ExtensionIdentity, ExtensionSource, ExtensionStatus,
    };
    use oath_core::ids::{ExtensionId, OperationId, TaskId, WorkspaceId};
    use oath_core::operation::{Operation, OperationStatus, RecoveryStrategy};
    use oath_core::process::{CommandLine, Process, ProcessLifecycleClass, ProcessStatus};
    use oath_core::program_agent::ProgramTask;
    use oath_core::sandbox::{
        NetworkPolicy, ResourceLimits, Sandbox, SandboxBackendKind, SandboxSpec, SandboxStatus,
    };
    use oath_core::task::Task;
    use oath_core::time::Timestamp;

    fn digest() -> ContentDigest {
        ContentDigest::new(DigestAlgorithm::Blake3, vec![7; 32]).unwrap()
    }

    pub(crate) fn extension(id: ExtensionId, now: Timestamp) -> Extension {
        Extension {
            id,
            identity: ExtensionIdentity {
                class: ExtensionClass::ExternalIntegration,
                publisher: "user".into(),
                name: format!("antigravity-{id}"),
                version: "0.0.0".into(),
                digest: digest(),
            },
            source: ExtensionSource::User,
            location: format!("/config/{id}"),
            workspace_id: None,
            status: ExtensionStatus::Available,
            session_id: None,
            enabled_digest: None,
            installed_identity: None,
            created_at: now,
            updated_at: now,
        }
    }

    pub(super) fn operation(
        id: OperationId,
        delegator: &AgentInstance,
        now: Timestamp,
    ) -> Operation {
        Operation {
            id,
            kind: "agents.delegate_program".into(),
            principal_id: delegator.principal_id,
            agent_id: Some(delegator.id),
            task_id: Some(delegator.task_id),
            status: OperationStatus::Requested,
            idempotency_key: None,
            recovery_strategy: RecoveryStrategy::NonIdempotentAmbiguous,
            input_ref: None,
            output_ref: None,
            requested_at: now,
            started_at: None,
            finished_at: None,
            error: None,
            dispatched_at: None,
            resolution: None,
            resolved_by: None,
            resolved_at: None,
        }
    }

    pub(super) fn task(id: TaskId, delegator: &AgentInstance, now: Timestamp) -> Task {
        Task {
            forked_from_task_id: None,
            id,
            session_id: delegator.session_id,
            parent_task_id: Some(delegator.task_id),
            assigned_agent_id: None,
            objective: "fix the parser".into(),
            deliverable: None,
            success_criteria: Vec::new(),
            initial_constraints: Vec::new(),
            context_spec: oath_core::task::ContextSpec::default(),
            capability_request: Vec::new(),
            workspace_spec: oath_core::task::WorkspaceSpec::default(),
            budget_id: None,
            result_schema: None,
            contract_version: 1,
            created_at: now,
            amended_at: None,
            continues_task_id: None,
        }
    }

    pub(super) fn process(
        ids: &dyn oath_core::ids::IdSource,
        task: &ProgramTask,
        workspace_id: WorkspaceId,
        now: Timestamp,
    ) -> (Sandbox, Process) {
        let sandbox = Sandbox {
            id: ids.next(),
            backend: SandboxBackendKind::Bubblewrap,
            workspace_id: Some(workspace_id),
            task_id: Some(task.task_id),
            spec_digest: digest(),
            spec: SandboxSpec {
                given: None,
                shared_loopback: false,
                landlock: None,
                secrets: Vec::new(),
                mounts: Vec::new(),
                network: NetworkPolicy::Off,
                limits: ResourceLimits {
                    tasks_max: None,
                    cpu_weight: None,
                    memory_max_bytes: None,
                    memory_swap_max_bytes: None,
                    max_processes: 256,
                    max_open_files: 1024,
                    max_file_size_bytes: 1 << 30,
                    core_dump_bytes: 0,
                },
                environment: Vec::new(),
                syscall_filter: None,
                path: Vec::new(),
                browser: None,
            },
            status: SandboxStatus::Active,
            created_at: now,
            ended_at: None,
            plugin_instance_id: None,
        };
        let process = Process {
            by_person: false,
            applied_syscall_filter: None,
            limit_reached: None,
            id: ids.next(),
            owner_agent_id: Some(task.requested_by_agent_id),
            task_id: Some(task.task_id),
            workspace_id: Some(workspace_id),
            sandbox_id: sandbox.id,
            operation_id: Some(task.operation_id),
            command: CommandLine {
                program: "agy".into(),
                args: Vec::new(),
            },
            lifecycle_class: ProcessLifecycleClass::Attached,
            supervisor_backend: None,
            supervisor_identity: None,
            status: ProcessStatus::Running,
            started_at: now,
            ended_at: None,
            stdout_artifact_id: None,
            stderr_artifact_id: None,
            exit_code: None,
            plugin_instance_id: None,
        };
        (sandbox, process)
    }
}

// A program's commands run over its view, each in a sandbox of its own: they
// change the files it sees and not the person's, reach a server it left
// running, and are recorded as this host's own calls, for its task.
#[tokio::test(flavor = "multi_thread")]
async fn a_programs_commands_run_in_its_view_and_reach_what_it_started() {
    let lab = Lab::new().await;
    let at_work = lab.given(EpistemicRole::Implementer, |_| {}).await;
    let program = at_work.open().await;
    let (said, failed) = use_tool(
        &program,
        "run",
        json!({"command": "echo made > made.txt && cat lib.rs", "folder": "/workspace/src"}),
    )
    .await;
    assert!(!failed && said.contains("pub fn add()"), "{said}");
    assert!(at_work.view.join("src/made.txt").is_file());
    assert!(!lab.dir.path().join("workspace/src/made.txt").exists());

    let (started, failed) = use_tool(
        &program,
        "start",
        json!({"argv": ["python3", "-u", "-m", "http.server", "8123"]}),
    )
    .await;
    assert!(!failed, "{started}");
    let process_id = started
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .find(|word| word.starts_with("process_"))
        .unwrap_or_else(|| panic!("{started}"))
        .to_owned();
    let (fetched, failed) = use_tool(
        &program,
        "run",
        json!({"command": "for i in $(seq 50); do python3 -c \
            'import urllib.request; print(urllib.request.urlopen(\"http://localhost:8123/src/made.txt\").read())' \
            2>/dev/null && exit 0; sleep 0.1; done; exit 1"}),
    )
    .await;
    assert!(!failed && fetched.contains("made"), "{fetched}");
    let (output, _) = use_tool(&program, "read_output", json!({"process_id": process_id})).await;
    assert!(output.contains("GET /src/made.txt"), "{output}");

    let (stopped, failed) = use_tool(&program, "stop", json!({"process_id": process_id})).await;
    assert!(!failed, "{stopped}");
    assert_eq!(
        lab.calls_of(&at_work.task, "exec"),
        [OperationStatus::Completed, OperationStatus::Completed]
    );
    assert_eq!(
        lab.calls_of(&at_work.task, "process.start"),
        [OperationStatus::Completed]
    );
}

// What its command prints is told to whoever watches as it runs, of its call and of no turn.
#[tokio::test(flavor = "multi_thread")]
async fn what_a_programs_command_prints_is_told_as_it_runs() {
    let lab = Lab::new().await;
    let at_work = lab.given(EpistemicRole::Implementer, |_| {}).await;
    let program = at_work.open().await;
    let mut watching = lab.writer.subscribe_transient();
    let (said, failed) = use_tool(
        &program,
        "run",
        json!({"command": "echo first; sleep 2; echo second"}),
    )
    .await;
    assert!(!failed && said.contains("second"), "{said}");
    let told = watching.try_recv().unwrap();
    let oath_core::event::TransientEvent::OperationOutput(told) = &*told else {
        panic!("{told:?}")
    };
    assert_eq!(told.text.trim(), "first");
    assert_eq!((told.turn_id, told.session_id), (None, lab.session_id));
    assert_eq!(told.agent_id, at_work.task.requested_by_agent_id);
    let asked = (lab.events().iter()).find_map(|event| match &event.payload {
        DomainEvent::ToolCallRequested(call) if call.tool_name == "exec" => Some(call.operation_id),
        _ => None,
    });
    assert_eq!(Some(told.operation_id), asked);
}

// It is offered what its role and its person let it do, and nothing besides:
// asked for anyway, it is told so and nothing is recorded.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_is_offered_what_its_role_and_its_person_let_it_do() {
    let lab = Lab::new().await;
    let names = |tools: Vec<oath_extensions::mcp::ListedTool>| {
        let mut names: Vec<String> = tools.into_iter().map(|tool| tool.name).collect();
        names.sort();
        names
    };
    let reading = [
        "artifact_read",
        "artifact_search",
        "artifact_view",
        "ask_to_search",
        "history_event",
        "history_read",
        "history_search",
        "memory_as_of",
        "memory_get",
        "memory_history",
        "memory_related",
        "memory_search",
        "memory_why",
        "report",
        "tell",
    ];
    let mut running: Vec<&str> = reading.to_vec();
    running.extend([
        "read_output",
        "run",
        "signal",
        "start",
        "stop",
        "write_input",
    ]);
    running.sort_unstable();
    for (role, commands, expected) in [
        (EpistemicRole::Explorer, true, reading.to_vec()),
        (EpistemicRole::Implementer, false, reading.to_vec()),
        (EpistemicRole::Implementer, true, running.clone()),
        (EpistemicRole::Verifier, true, running.clone()),
    ] {
        let at_work = lab.given(role, |config| config.commands = commands).await;
        let program = at_work.open().await;
        assert_eq!(names(program.list_tools().await.unwrap()), expected);
        if !expected.contains(&"run") {
            let refused = program
                .call_tool("run", json!({"command": "true"}), Duration::from_secs(60))
                .await
                .unwrap_err();
            assert!(refused.to_string().contains("no such tool"), "{refused}");
            assert!(lab.calls_of(&at_work.task, "exec").is_empty());
        }
        // What acts on files or runs is held over its view alone, by its task.
        let held = oath_store::repository::grant::list_active_for_subject(
            &lab.db.reader().unwrap(),
            GrantSubject::ProgramTask(at_work.task.id),
        )
        .unwrap();
        assert_eq!(
            held.iter()
                .any(|grant| grant.capability.to_string() == "process.exec"),
            role != EpistemicRole::Explorer
        );
        for grant in held {
            let name = grant.capability.to_string();
            if name.starts_with("filesystem.") || name.starts_with("process.") {
                assert_eq!(
                    grant.resource_scope,
                    oath_core::capability::ResourceScope::Workspace {
                        workspace_id: at_work.task.workspace_id.unwrap()
                    },
                    "{name}"
                );
            }
        }
    }
}

// A command that needs a site waits while its person is asked, by a question
// that names the program and the site as they would write it; their no is told
// to the program, and the time waited is counted apart. Given up on, its
// question goes with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_programs_command_that_needs_a_site_asks_its_person() {
    let lab = Lab::new().await;
    let at_work = lab.given(EpistemicRole::Implementer, |_| {}).await;
    let waits = at_work.calls.waits();
    let program = Arc::new(at_work.open().await);
    let ask = |program: &Arc<Client>, site: &str| {
        let (program, site) = (Arc::clone(program), site.to_owned());
        tokio::spawn(async move {
            use_tool(
                &program,
                "run",
                json!({"command": "touch fetched", "sites": [site]}),
            )
            .await
        })
    };
    let asking = ask(&program, "https://registry.example.com/npm/left-pad");
    let question = lab.asked().await;
    assert_eq!(question.capability.to_string(), "network.connect");
    assert_eq!(question.task_id, at_work.task.task_id);
    for named in ["the agent program antigravity", "registry.example.com:443"] {
        assert!(question.reason.contains(named), "{}", question.reason);
    }
    assert!(waits.borrow().since.is_some(), "it waits for a person");
    lab.answer(&question, ApprovalResolution::Denied);
    let (told, failed) = asking.await.unwrap();
    assert!(failed && told.contains("said no"), "{told}");
    assert!(waits.borrow().since.is_none());
    assert!(!at_work.view.join("fetched").exists());

    // The program gone, what it waited for is withdrawn.
    let asking = ask(&program, "other.example.com");
    let question = lab.asked().await;
    assert!(question.reason.contains("other.example.com:443"));
    asking.abort();
    let _ = asking.await;
    drop(program);
    for _ in 0..200 {
        if approval::list_pending(&lab.db.reader().unwrap())
            .unwrap()
            .is_empty()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        approval::list_pending(&lab.db.reader().unwrap())
            .unwrap()
            .is_empty(),
        "nobody is asked for what nobody waits for"
    );
    assert_eq!(
        lab.calls_of(&at_work.task, "exec"),
        [OperationStatus::Failed, OperationStatus::Cancelled]
    );
}

// It has a browser as any agent does, over what its own commands serve: nobody is asked, a picture
// comes back as one, and what is pressed there is this host's call. It goes when its work does.
#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::print_stderr)]
async fn a_program_works_the_page_its_commands_serve() {
    if let Err(why) = oath_execution::browser::Browser::find(None) {
        assert!(std::env::var_os("OATH_TEST_BROWSER").is_none(), "{why}");
        eprintln!("passed over: {why}");
        return;
    }
    let sockets = crate::scratch::tempdir().unwrap();
    let lab = Lab::shaped(|config| {
        config
            .with_egress_forwarder(crate::extension_network::test_forwarder())
            .with_egress_root(sockets.path().join("egress"))
    })
    .await;
    let at_work = lab.given(EpistemicRole::Implementer, |_| {}).await;
    let program = at_work.open().await;
    let page =
        "<button onclick=\"document.title = `pressed`; this.textContent = `Done`\">Go</button>";
    let (served, failed) = use_tool(
        &program,
        "start",
        json!({ "command": format!("echo '{page}' > page.html && exec python3 -m http.server 8123") }),
    )
    .await;
    assert!(!failed, "{served}");
    let (said, failed) = use_tool(
        &program,
        "browser",
        json!({ "steps": [
            { "do": "navigate", "url": "localhost:8123/page.html" },
            { "do": "find", "query": "Go" },
            { "do": "left_click", "ref": "ref_1" },
            { "do": "expect", "element": "button \"Done\"" },
            { "do": "screenshot" },
        ] }),
    )
    .await;
    assert!(!failed, "{said}");
    assert!(
        said.contains("4 expect: ") && said.contains("5 screenshot: picture 1"),
        "{said}"
    );
    assert_eq!(
        lab.calls_of(&at_work.task, "browser"),
        [OperationStatus::Completed]
    );
    assert!(
        approval::list_pending(&lab.db.reader().unwrap())
            .unwrap()
            .is_empty()
    );
}

// Its report is held to its contract and to what may be kept: refused with why,
// and taken once it fits, the files it names kept from its view as they are. A
// link, a secret and what is not there are none of them kept, by whatever name.
#[tokio::test(flavor = "multi_thread")]
async fn a_programs_report_is_checked_before_it_is_taken() {
    let lab = Lab::new().await;
    let at_work = lab
        .given_wanting(
            EpistemicRole::Implementer,
            |_| {},
            Some(json!({
                "type": "object", "required": ["passed"],
                "properties": {"passed": {"type": "boolean"}}
            })),
        )
        .await;
    std::fs::write(lab.dir.path().join("secret-of-the-persons"), "theirs").unwrap();
    std::fs::write(at_work.view.join("plan.md"), "# The plan\n").unwrap();
    std::fs::write(at_work.view.join(".env"), "KEY=1\n").unwrap();
    std::os::unix::fs::symlink(".env", at_work.view.join("notes.txt")).unwrap();
    std::os::unix::fs::symlink(
        lab.dir.path().join("secret-of-the-persons"),
        at_work.view.join("out.txt"),
    )
    .unwrap();
    std::os::unix::fs::symlink(lab.dir.path(), at_work.view.join("up")).unwrap();
    let program = at_work.open().await;
    let whole = |files: Value| {
        json!({
            "summary": "Fixed it.", "checked": ["the tests pass"],
            "details": {"passed": true}, "files": files,
        })
    };
    for (written, why) in [
        (json!({"summary": "Fixed it."}), "details"),
        (
            json!({"summary": "Fixed it.", "details": {"passed": "yes"}}),
            "boolean",
        ),
        (
            json!({"summary": "Set the key to AKIAIOSFODNN7EXAMPLE.", "details": {"passed": true}}),
            "secret",
        ),
        (
            json!({"summary": " ", "details": {"passed": true}}),
            "says nothing",
        ),
        (whole(json!([".env"])), "looks like it holds a secret"),
        (whole(json!(["notes.txt"])), "not a plain file"),
        (whole(json!(["out.txt"])), "not a plain file"),
        (whole(json!(["up/secret-of-the-persons"])), "`up/"),
        (whole(json!(["../../state.db"])), "`../"),
        (whole(json!(["plan.md", "none.md"])), "not there"),
    ] {
        let (told, failed) = use_tool(&program, "report", written.clone()).await;
        assert!(failed && told.contains(why), "{written}: {told}");
        assert!(told.contains("not taken"), "{told}");
    }
    assert!(at_work.ear.reports.lock().unwrap().is_empty());

    let (told, failed) = use_tool(&program, "report", whole(json!(["/workspace/plan.md"]))).await;
    assert!(!failed && told.contains("1 file"), "{told}");
    let reports = at_work.ear.reports.lock().unwrap();
    let [report] = reports.as_slice() else {
        panic!("{reports:?}");
    };
    assert_eq!(report.checked, ["the tests pass"]);
    assert_eq!(report.details, Some(json!({"passed": true})));
    let [(path, artifact)] = report.files.as_slice() else {
        panic!("{report:?}");
    };
    assert_eq!(path, "plan.md");
    assert_eq!(lab.artifacts.get(*artifact).unwrap(), b"# The plan\n");
}

// What the session came to hold that its person did not give the program is
// asked about before it is read to it, once, and then taints its task; what is
// classed to stay here is never read to it; and its own output is its own.
#[tokio::test(flavor = "multi_thread")]
async fn private_data_the_session_came_to_hold_is_read_to_a_program_only_if_allowed() {
    let lab = Lab::new().await;
    let at_work = lab.given(EpistemicRole::Implementer, |_| {}).await;
    let program = Arc::new(at_work.open().await);
    let (before, failed) = use_tool(&program, "history_search", json!({"query": "hello"})).await;
    assert!(!failed, "{before}");

    // The agent that delegated it then reads something private.
    let delegator = lab.delegator();
    let read = TaskTaint {
        task_id: delegator.task_id,
        kind: TaintKind::PrivateData,
        source: oath_core::task::TaintSource::Integration(at_work.task.integration_id),
        operation_id: None,
        from_task_id: None,
        tainted_at: lab.clock.now(),
    };
    lab.commit(
        StreamRef::task(delegator.task_id),
        DomainEvent::TaskTainted(oath_core::event::TaskTainted::from(&read)),
        vec![StateMutation::InsertTaskTaint(read)],
    );
    let (own, failed) = use_tool(&program, "run", json!({"command": "seq 100000"})).await;
    assert!(!failed, "{own}");
    let artifact = own
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .find(|word| word.starts_with("artifact_") && word.len() > 20)
        .unwrap_or_else(|| panic!("{own}"));
    let (lines, failed) = use_tool(
        &program,
        "artifact_read",
        json!({"artifact_id": artifact, "first_line": 5000, "last_line": 5001}),
    )
    .await;
    assert!(!failed && lines.contains("5001"), "its own: {lines}");

    let asking = |arguments: Value| {
        let program = Arc::clone(&program);
        tokio::spawn(async move { use_tool(&program, "history_search", arguments).await })
    };
    let refused = asking(json!({"query": "hello"}));
    let question = lab.asked().await;
    assert_eq!(
        question.capability.to_string(),
        "integration.program.delegate"
    );
    assert_eq!(question.task_id, delegator.task_id);
    assert!(
        question.reason.contains("agent program antigravity")
            && question.reason.contains("to its vendor"),
        "{}",
        question.reason
    );
    lab.answer(&question, ApprovalResolution::AllowedOnce);
    let (told, failed) = refused.await.unwrap();
    assert!(!failed && told.contains("hello"), "{told}");
    // It holds it now, so what it reads next asks nobody.
    let held = taint::for_task(&lab.db.reader().unwrap(), at_work.task.task_id).unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].from_task_id, Some(delegator.task_id));
    let (again, failed) = use_tool(&program, "history_search", json!({"query": "hello"})).await;
    assert!(!failed, "{again}");

    // Classed to stay, it stays, whoever said what.
    let sensitive = lab
        .artifacts
        .put(
            b"a private page\n",
            PutRequest {
                sensitivity: oath_core::sensitivity::Sensitivity::Sensitive,
                ..PutRequest::new(oath_core::artifact::ArtifactKind::Blob, "text/plain")
            },
        )
        .unwrap();
    let (told, failed) = use_tool(
        &program,
        "artifact_read",
        json!({"artifact_id": sensitive.id}),
    )
    .await;
    assert!(failed && told.contains("stay on this host"), "{told}");
}

// A document an agent program looks at reaches it as its protocol carries one: each page a
// picture, and the words beside them.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_is_shown_a_document_as_pictures_and_words() {
    let lab = Lab::new().await;
    std::fs::write(
        lab.dir.path().join("workspace/report.pdf"),
        crate::looking_at_files::pdf(&["Opening words", "Costs rose"]),
    )
    .unwrap();
    let at_work = lab.given(EpistemicRole::Explorer, |_| {}).await;
    let program = at_work.open().await;
    let shown = program
        .call_tool(
            "artifact_view",
            json!({"path": "report.pdf"}),
            Duration::from_secs(60),
        )
        .await
        .unwrap();
    assert!(!shown.is_error, "{shown:?}");
    let pictures = shown
        .content
        .iter()
        .filter(
            |item| matches!(item, ContentItem::Image { mime_type, .. } if mime_type == "image/png"),
        )
        .count();
    assert_eq!(pictures, 2);
    assert!(
        shown
            .content
            .iter()
            .any(|item| matches!(item, ContentItem::Text(words) if words.contains("Costs rose")))
    );
}

// Whichever of the session's tasks read what is private, its person is asked,
// for the task the program was delegated from, and told it was another's.
#[tokio::test(flavor = "multi_thread")]
async fn private_data_another_worker_read_is_asked_about_as_the_delegators_is() {
    let lab = Lab::new().await;
    let at_work = lab.given(EpistemicRole::Explorer, |_| {}).await;
    let another = lab.given(EpistemicRole::Explorer, |_| {}).await;
    let read = TaskTaint {
        task_id: another.task.task_id,
        kind: TaintKind::PrivateData,
        source: oath_core::task::TaintSource::Integration(another.task.integration_id),
        operation_id: None,
        from_task_id: None,
        tainted_at: lab.clock.now(),
    };
    lab.commit(
        StreamRef::task(another.task.task_id),
        DomainEvent::TaskTainted(oath_core::event::TaskTainted::from(&read)),
        vec![StateMutation::InsertTaskTaint(read)],
    );
    let program = Arc::new(at_work.open().await);
    let search = || {
        let program = Arc::clone(&program);
        tokio::spawn(async move {
            use_tool(&program, "history_search", json!({"query": "hello"})).await
        })
    };
    let asking = search();
    let question = lab.asked().await;
    assert_eq!(question.task_id, lab.delegator().task_id);
    assert!(
        question
            .reason
            .contains("another task of this session read private data"),
        "{}",
        question.reason
    );
    assert_eq!(question.taint, Some(TaintKind::PrivateData));
    lab.answer(&question, ApprovalResolution::Denied);
    let (told, failed) = asking.await.unwrap();
    assert!(failed && told.contains("said no"), "{told}");
    // A no is not asked again.
    let (told, failed) = search().await.unwrap();
    assert!(failed, "{told}");
    // The one that read it asks nobody for what it holds already.
    let reader = another.open().await;
    let (told, failed) = use_tool(&reader, "history_search", json!({"query": "hello"})).await;
    assert!(!failed && told.contains("hello"), "{told}");
}

// It searches the web only once its person has said it may, asked once and
// told what that means.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_may_search_the_web_only_once_its_person_says_so() {
    let lab = Lab::new().await;
    let at_work = lab.given(EpistemicRole::Explorer, |_| {}).await;
    let program = Arc::new(at_work.open().await);
    for (answer, may) in [
        (ApprovalResolution::Denied, false),
        // A no is the task's: it is not asked again, so another task asks.
        (ApprovalResolution::AllowedTask, true),
    ] {
        let (at_work, program) = if may {
            let another = lab.given(EpistemicRole::Explorer, |_| {}).await;
            let program = Arc::new(another.open().await);
            (another, program)
        } else {
            (
                AtWork {
                    task: at_work.task.clone(),
                    view: at_work.view.clone(),
                    ear: Arc::clone(&at_work.ear),
                    calls: at_work.calls.clone(),
                },
                Arc::clone(&program),
            )
        };
        let asking = tokio::spawn({
            let program = Arc::clone(&program);
            async move { use_tool(&program, "ask_to_search", json!({"why": "the API changed"})).await }
        });
        let question = lab.asked().await;
        assert_eq!(
            question.capability.to_string(),
            "integration.program.search"
        );
        assert!(
            question.reason.contains("search the web itself"),
            "{}",
            question.reason
        );
        lab.answer(&question, answer);
        let (told, failed) = asking.await.unwrap();
        assert_eq!(failed, !may, "{told}");
        assert_eq!(*at_work.ear.searches.lock().unwrap(), usize::from(may));
    }
}

// One whose vendor gives it no search is offered this host's, asked about by its name with the
// words it would send, and told what was found; one that has its own is not offered both.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_with_no_search_of_its_own_is_given_this_hosts() {
    use crate::web_search::{own_server, pages, serve};
    let (url, searched) = serve(pages).await;
    let lab = Lab::shaped(|config| own_server(config, &url)).await;
    let offered = async |at_work: &AtWork| {
        let tools = at_work.open().await.list_tools().await.unwrap();
        let named = |name: &str| tools.iter().any(|tool| tool.name == name);
        (named("web_search"), named("ask_to_search"))
    };
    let has_one = lab.given(EpistemicRole::Explorer, |_| {}).await;
    assert_eq!(offered(&has_one).await, (false, true));
    let has_none = lab
        .given(EpistemicRole::Explorer, |config| {
            config.program = ProgramKind::Acp;
            config.command = vec!["/usr/bin/someone".into()];
        })
        .await;
    assert_eq!(offered(&has_none).await, (true, false));
    let program = has_none.open().await;
    let asking = tokio::spawn(async move {
        use_tool(
            &program,
            "web_search",
            json!({ "queries": ["rust news"], "most": 2 }),
        )
        .await
    });
    let question = lab.asked().await;
    assert_eq!(question.capability.to_string(), "web.search");
    assert_eq!(question.task_id, has_none.task.task_id);
    for part in [
        "the agent program antigravity asks",
        "\"rust news\"",
        "SearXNG",
    ] {
        assert!(question.reason.contains(part), "{}", question.reason);
    }
    lab.answer(&question, ApprovalResolution::AllowedTask);
    let (told, failed) = asking.await.unwrap();
    assert!(
        !failed && told.contains("[2] https://p1.example/"),
        "{told}"
    );
    assert_eq!(searched.lock().unwrap().len(), 1);
}
