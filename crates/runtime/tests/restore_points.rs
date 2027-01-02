//! Taking and closing restore points at a root turn's spans.
//!
//! Through real sessions driven by the scripted model, over a folder that
//! is a Git repository. What a person or another session does while a span
//! is open is done while one of the turn's own commands is held at its
//! sandbox's preparation by a backend the test lets go ([`Hand`]), so it
//! falls inside the span, deterministically, and the command is then
//! refused: no process of it is recorded. A real command, where one runs,
//! runs in a real sandbox.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use oath_core::artifact::{ContentDigest, DigestAlgorithm};
use oath_core::capability::{
    ApprovalResolution, GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule,
    PolicyScope, ResourceMatch,
};
use oath_core::event::{
    DomainEvent, EventEnvelope, NewEvent, PolicyRuleCreated, ProcessEnded, ProcessStarted,
    ProtectedPathAttempt, StreamRef,
};
use oath_core::ids::{AgentId, ProcessId, SeededIds, SessionId};
use oath_core::process::{CommandLine, Process, ProcessLifecycleClass, ProcessStatus};
use oath_core::restore::{
    ChangeListEntry, ChangeWriter, NotKept, RestoreCoverage, RestorePoint, RestorePointClosedBy,
    RestorePointReason, RestorePointStatus,
};
use oath_core::sandbox::{
    MountAccess, MountSource, NetworkPolicy, ResourceLimits, Sandbox, SandboxBackendKind,
    SandboxMount, SandboxSpec, SandboxStatus,
};
use oath_core::session::{LoopOutcome, TurnStatus};
use oath_core::time::{Clock as _, FixedClock, Timestamp};
use oath_execution::ApprovalDesk;
use oath_execution::isolation::restore::ScanBounds;
use oath_execution::sandbox::{
    BubblewrapBackend, HostBindings, PreparedSandbox, ProcessSignal, SandboxBackend, SandboxRefusal,
};
use oath_runtime::recovery::{HostKind, HostRecovery};
use oath_runtime::restore_points::UndoSettings;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::process::ProcessEnd;
use oath_store::repository::{approval, restore as restore_repo, runtime_checkpoint, session};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};
use serde_json::{Value, json};

const SEED: u64 = 0x22_05;

/// A sandbox backend that lets its first `pass` preparations through to
/// bubblewrap, and holds every later one until the test lets it go, then
/// refuses it, so no process of it is ever recorded: a command in flight,
/// its span open, for exactly as long as the test acts.
#[derive(Debug)]
pub(crate) struct Hand {
    pub(crate) inner: BubblewrapBackend,
    pub(crate) pass: AtomicUsize,
    pub(crate) entered: tokio::sync::Notify,
    pub(crate) released: tokio::sync::Notify,
}

impl Hand {
    pub(crate) fn passing(pass: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: BubblewrapBackend::locate(),
            pass: AtomicUsize::new(pass),
            entered: tokio::sync::Notify::new(),
            released: tokio::sync::Notify::new(),
        })
    }

    /// Wait for a held command, `act`, and let it go.
    pub(crate) async fn act(&self, act: impl FnOnce()) {
        self.entered.notified().await;
        act();
        self.released.notify_one();
    }
}

#[async_trait::async_trait]
impl SandboxBackend for Hand {
    fn kind(&self) -> SandboxBackendKind {
        self.inner.kind()
    }

    async fn probe(&self) -> Result<(), SandboxRefusal> {
        self.inner.probe().await
    }

    async fn prepare(
        &self,
        spec: &SandboxSpec,
        bindings: &HostBindings,
    ) -> Result<PreparedSandbox, SandboxRefusal> {
        if self
            .pass
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return self.inner.prepare(spec, bindings).await;
        }
        self.entered.notify_one();
        self.released.notified().await;
        Err(SandboxRefusal {
            reason: oath_core::sandbox::SandboxDenialReason::BackendUnavailable,
            detail: "held for the test, then refused".to_owned(),
        })
    }

    fn spawn(
        &self,
        prepared: &PreparedSandbox,
        sandbox: oath_core::ids::SandboxId,
        cwd: &str,
        command: &CommandLine,
        stdin: bool,
    ) -> std::io::Result<oath_execution::sandbox::Spawned> {
        self.inner.spawn(prepared, sandbox, cwd, command, stdin)
    }

    fn signal(&self, launcher_pid: u32, signal: ProcessSignal) -> std::io::Result<()> {
        self.inner.signal(launcher_pid, signal)
    }
}

/// Run host Git's own `git` at `dir`, as a person would, for a fixture.
pub(crate) fn git_at(dir: &Path, args: &[&str]) {
    let output = std::process::Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

pub(crate) struct Lab {
    pub(crate) dir: crate::scratch::Scratch,
    pub(crate) db: Arc<Database>,
    pub(crate) writer: Arc<EventWriter>,
    pub(crate) cas: Arc<LocalCasArtifactStore>,
    pub(crate) artifacts: Arc<dyn ArtifactStore>,
    pub(crate) clock: Arc<FixedClock>,
}

impl Lab {
    /// A store, and a folder that is a repository with everything in it
    /// committed: `src/lib.rs`, `notes.md`, and `build/` that Git ignores.
    pub(crate) fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        for (path, content) in [
            ("src/lib.rs", "pub fn answer() -> u8 { 42 }\n"),
            ("notes.md", "the person's notes\n"),
            ("docs/guide.md", "a guide\n"),
            (".gitignore", "build/\n"),
            ("build/a.o", "a"),
            ("build/b.o", "b"),
        ] {
            let at = workspace.join(path);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(at, content).unwrap();
        }
        git_at(&workspace, &["init", "-q"]);
        git_at(&workspace, &["add", "-A"]);
        git_at(&workspace, &["commit", "-q", "-m", "base"]);
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(
            EventWriter::new(Arc::clone(&db), clock.clone(), 64)
                .with_ids(Arc::new(SeededIds::new(SEED))),
        );
        let cas = Arc::new(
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
            artifacts: cas.clone(),
            cas,
            clock,
        }
    }

    pub(crate) fn workspace(&self) -> PathBuf {
        self.dir.path().join("workspace")
    }

    pub(crate) fn state(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    /// The configuration of a host serving a person, undo on with
    /// `settings`.
    pub(crate) fn config_with(&self, turns: &[Value], settings: UndoSettings) -> RuntimeConfig {
        RuntimeConfig::new(
            self.workspace(),
            ModelSource::Scripted {
                script: json!({ "turns": turns, "structured_output": true }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap()
        .with_state_dir(self.state())
        .with_undo(settings)
    }

    pub(crate) fn build(&self, config: RuntimeConfig) -> InProcessSessionRuntime {
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    pub(crate) fn host(&self, turns: &[Value]) -> InProcessSessionRuntime {
        self.build(self.config_with(turns, settings()))
    }

    pub(crate) fn held_host(&self, turns: &[Value], hand: &Arc<Hand>) -> InProcessSessionRuntime {
        self.host(turns)
            .with_sandbox_backend(Arc::clone(hand) as Arc<dyn SandboxBackend>)
    }

    pub(crate) fn events(&self, session_id: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session_id))
            .unwrap()
    }

    pub(crate) fn all_events(&self) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap()
    }

    pub(crate) fn points(&self, session_id: SessionId) -> Vec<RestorePoint> {
        restore_repo::points_for_session(&self.db.reader().unwrap(), session_id).unwrap()
    }

    /// `point`'s change list, as the restore store keeps it.
    pub(crate) fn changes(&self, point: &RestorePoint) -> Vec<ChangeListEntry> {
        let Some(digest) = &point.changes_digest else {
            return Vec::new();
        };
        oath_store::restore::RestoreStore::open_existing(
            oath_store::paths::restore_root(&self.state()),
            Arc::clone(&self.db),
            self.clock.clone(),
        )
        .change_list(digest)
        .unwrap()
    }

    /// Who `point`'s span says could have changed `path`.
    pub(crate) fn writer_of(&self, point: &RestorePoint, path: &str) -> Option<ChangeWriter> {
        self.changes(point)
            .into_iter()
            .find(|change| change.path == path)
            .map(|change| change.writer)
    }

    pub(crate) fn record(&self, session_id: SessionId) -> oath_core::session::Session {
        session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
    }

    pub(crate) fn root(&self, session_id: SessionId) -> AgentId {
        self.record(session_id).root_agent_id.unwrap()
    }

    pub(crate) fn write(&self, path: &str, content: &str) {
        let at = self.workspace().join(path);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, content).unwrap();
    }

    /// A built-in rule asking the person before every read.
    pub(crate) fn require_approval_to_read(&self) {
        let rule = PolicyRule {
            id: self.writer.ids().next(),
            scope: PolicyScope::Global,
            effect: PolicyEffect::RequireApproval,
            matcher: PolicyMatcher::Capability {
                capability: "filesystem.read".parse().unwrap(),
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

    /// Answer the session's pending approval, allowing it once.
    pub(crate) fn allow(&self, session_id: SessionId) {
        let question = approval::list_pending_for_session(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .into_iter()
            .next()
            .expect("an approval is pending");
        ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn oath_core::time::Clock>,
        )
        .resolve(
            question.id,
            ApprovalResolution::AllowedOnce,
            self.record(session_id).principal_id,
        )
        .unwrap();
    }

    /// A process of the session's root on its task, its sandbox mounting the
    /// folder with `access`, recorded as a supervisor registers one and with
    /// nothing behind it, running until [`Lab::end`] ends it: a background
    /// process, or a local server, alive across the spans it lives through.
    pub(crate) fn left_running(&self, session_id: SessionId, access: MountAccess) -> ProcessId {
        let agent = self.root(session_id);
        let task_id = oath_store::repository::agent::get_agent(&self.db.reader().unwrap(), agent)
            .unwrap()
            .unwrap()
            .task_id;
        let workspace_id =
            oath_store::repository::workspace::of_session(&self.db.reader().unwrap(), session_id)
                .unwrap()
                .unwrap()
                .id;
        let now = self.clock.now();
        let sandbox = Sandbox {
            id: self.writer.ids().next(),
            backend: SandboxBackendKind::Bubblewrap,
            workspace_id: Some(workspace_id),
            task_id: Some(task_id),
            plugin_instance_id: None,
            spec_digest: ContentDigest::new(DigestAlgorithm::Blake3, vec![3; 32]).unwrap(),
            spec: SandboxSpec {
                given: None,
                shared_loopback: false,
                landlock: None,
                path: Vec::new(),
                secrets: Vec::new(),
                mounts: vec![SandboxMount {
                    target: "/workspace".into(),
                    source: MountSource::Workspace,
                    host_path: None,
                    access,
                }],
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
                environment: vec!["PATH".into()],
                syscall_filter: None,
                browser: None,
            },
            status: SandboxStatus::Active,
            created_at: now,
            ended_at: None,
        };
        let process = Process {
            by_person: false,
            applied_syscall_filter: None,
            limit_reached: None,
            id: self.writer.ids().next(),
            owner_agent_id: Some(agent),
            task_id: Some(task_id),
            workspace_id: Some(workspace_id),
            plugin_instance_id: None,
            sandbox_id: sandbox.id,
            operation_id: None,
            command: CommandLine {
                program: "watcher".into(),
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
        };
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::task(task_id),
                    now,
                    DomainEvent::ProcessStarted(ProcessStarted {
                        applied_syscall_filter: None,
                        process_id: process.id,
                        sandbox_id: sandbox.id,
                        backend: sandbox.backend,
                        spec_digest: sandbox.spec_digest.clone(),
                        command: process.command.clone(),
                        lifecycle_class: process.lifecycle_class,
                        operation_id: None,
                    }),
                )
                .session(session_id)
                .task(task_id)
                .agent(agent)
                .build(),
                vec![
                    StateMutation::InsertSandbox(Box::new(sandbox)),
                    StateMutation::InsertProcess(Box::new(process.clone())),
                ],
            )
            .unwrap();
        process.id
    }

    /// End a process [`Lab::left_running`] recorded.
    pub(crate) fn end(&self, session_id: SessionId, process_id: ProcessId) {
        let process = oath_store::repository::process::get(&self.db.reader().unwrap(), process_id)
            .unwrap()
            .unwrap();
        let end = ProcessEnd {
            by_person: false,
            limit_reached: None,
            status: ProcessStatus::Exited,
            exit_code: Some(0),
            stdout_artifact_id: None,
            stderr_artifact_id: None,
        };
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::task(process.task_id.unwrap()),
                    self.clock.now(),
                    DomainEvent::ProcessEnded(ProcessEnded {
                        by_person: false,
                        limit_reached: None,
                        process_id,
                        status: end.status,
                        exit_code: end.exit_code,
                        stdout_artifact_id: None,
                        stderr_artifact_id: None,
                    }),
                )
                .session(session_id)
                .task(process.task_id.unwrap())
                .agent(process.owner_agent_id.unwrap())
                .build(),
                vec![StateMutation::EndProcess { process_id, end }],
            )
            .unwrap();
    }

    /// Start a host over this lab's store, as a daemon starts: recovery,
    /// then the runtime it serves with.
    pub(crate) fn start(&self, turns: &[Value]) -> InProcessSessionRuntime {
        self.start_in(&self.workspace(), turns)
    }

    /// [`Self::start`], the host's `[undo]` `settings`.
    pub(crate) fn start_with(
        &self,
        turns: &[Value],
        settings: UndoSettings,
    ) -> InProcessSessionRuntime {
        let mut recovery = HostRecovery::begin(
            HostKind::Daemon,
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
        )
        .unwrap()
        .with_undo(Some(settings.clone()));
        recovery.before_runtime(&self.state(), &self.cas).unwrap();
        let runtime = self.build(self.config_with(turns, settings));
        recovery.finish(&runtime).unwrap();
        runtime
    }

    /// [`Self::start`], the host's own folder `root`.
    pub(crate) fn start_in(&self, root: &Path, turns: &[Value]) -> InProcessSessionRuntime {
        let mut recovery = HostRecovery::begin(
            HostKind::Daemon,
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
        )
        .unwrap();
        recovery.before_runtime(&self.state(), &self.cas).unwrap();
        let mut config = self.config_with(turns, settings());
        config.workspace_root = root.to_path_buf();
        let runtime = self.build(config);
        recovery.finish(&runtime).unwrap();
        runtime
    }

    /// [`Self::start_in`], the host reading the policy files `policy`
    /// names, its recovery and its runtime alike.
    pub(crate) fn start_reading(
        &self,
        root: &Path,
        policy: &oath_runtime::policy_files::PolicyDirectories,
    ) -> InProcessSessionRuntime {
        let mut recovery = HostRecovery::begin(
            HostKind::Daemon,
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
        )
        .unwrap()
        .with_undo(Some(settings()))
        .with_policy_directories(policy.clone());
        recovery.before_runtime(&self.state(), &self.cas).unwrap();
        let mut config = self
            .config_with(&[], settings())
            .with_policy_directories(policy.clone());
        config.workspace_root = root.to_path_buf();
        let runtime = self.build(config);
        recovery.finish(&runtime).unwrap();
        runtime
    }

    /// Whether the restore store holds `content`.
    pub(crate) fn stores(&self, content: &[u8]) -> bool {
        oath_store::restore::RestoreStore::open_existing(
            oath_store::paths::restore_root(&self.state()),
            Arc::clone(&self.db),
            self.clock.clone(),
        )
        .contains(&oath_execution::isolation::manifest::hash_bytes(content))
        .unwrap()
    }

    /// What the scan `scan_id` recorded at `path`.
    pub(crate) fn scanned(
        &self,
        scan_id: oath_core::ids::WorkspaceScanId,
        path: &str,
    ) -> Option<oath_core::restore::EntryState> {
        let scan = restore_repo::scan(&self.db.reader().unwrap(), scan_id)
            .unwrap()
            .unwrap();
        oath_store::restore::RestoreStore::open_existing(
            oath_store::paths::restore_root(&self.state()),
            Arc::clone(&self.db),
            self.clock.clone(),
        )
        .state_at(scan.workspace_id, scan.seq)
        .unwrap()
        .state
        .get(path)
        .cloned()
    }
}

/// A project's policy file in the lab's folder that makes `vault/**`
/// secret, and the person's token there, written while no host ran.
pub(crate) fn a_secret_by_policy(lab: &Lab) -> &'static [u8] {
    let policies = lab.workspace().join(".oath/policies");
    std::fs::create_dir_all(&policies).unwrap();
    std::fs::write(
        policies.join("secrets.toml"),
        "schema_version = 1\nsecret_paths = [\"vault/**\"]\n",
    )
    .unwrap();
    std::fs::create_dir_all(lab.workspace().join("vault")).unwrap();
    let token = b"the person's token\n";
    std::fs::write(lab.workspace().join("vault/token"), token).unwrap();
    token
}

/// The policy directories a host reads a project's files from, and no other.
pub(crate) fn project_policy() -> oath_runtime::policy_files::PolicyDirectories {
    oath_runtime::policy_files::PolicyDirectories {
        system: None,
        user: None,
        project: true,
    }
}

/// A host's settings for a test: the host's own bounds with no tick and no
/// disk floor, so a file made a moment before is trusted by the next scan
/// and a small test disk stores what it is given.
pub(crate) fn settings() -> UndoSettings {
    UndoSettings {
        bounds: ScanBounds {
            tick: Duration::ZERO,
            disk_floor: 0,
            ..ScanBounds::HOST
        },
        ..UndoSettings::host()
    }
}

pub(crate) fn text(message: &str) -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

pub(crate) fn call(name: &str, arguments: Value) -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

pub(crate) fn read() -> Value {
    call("inspect.file", json!({ "path": "src/lib.rs" }))
}

pub(crate) fn create(path: &str, content: &str) -> Value {
    call(
        "patch",
        json!({ "path": path, "operations": [{ "op": "CREATE_FILE", "content": content }] }),
    )
}

pub(crate) fn replace_notes(content: &str) -> Value {
    call(
        "patch",
        json!({ "path": "notes.md", "operations": [
            { "op": "REPLACE_RANGE", "first_line": 1, "last_line": 1, "content": content }] }),
    )
}

pub(crate) fn exec(script: &str) -> Value {
    call(
        "exec",
        json!({ "argv": ["/bin/sh", "-c", script], "timeout_ms": 10_000 }),
    )
}

/// A command a [`Hand`] holds: its span stays open while the test acts.
pub(crate) fn held() -> Value {
    exec("true")
}

/// Hold no test's turn longer than this: a scan that waited on itself
/// would hang the test, and fails it instead.
const AT_MOST: Duration = Duration::from_secs(120);

pub(crate) async fn within<F: std::future::Future>(future: F) -> F::Output {
    tokio::time::timeout(AT_MOST, future)
        .await
        .expect("no scan of a folder waits for ever on its own locks")
}

/// Every operation of `session`'s root turns started only once its span's
/// restore point was taken, and every point closed only after its span's
/// end (gate).
pub(crate) fn assert_the_gate_held(lab: &Lab, session_id: SessionId) {
    let root = lab.root(session_id);
    let mut taken = false;
    let mut ended = false;
    for event in lab.events(session_id) {
        if event.agent_id != Some(root) {
            continue;
        }
        match &event.payload {
            DomainEvent::TurnStarted(_) | DomainEvent::TurnResumed(_) => {
                taken = false;
                ended = false;
            }
            DomainEvent::RestorePointTaken(_) => taken = true,
            DomainEvent::OperationStarted(started) => assert!(
                taken,
                "operation {} started before its span's restore point",
                started.operation_id
            ),
            DomainEvent::TurnWaiting(_) | DomainEvent::TurnCompleted(_) => ended = true,
            DomainEvent::RestorePointClosed(_) => {
                assert!(ended, "a restore point closed before its span ended");
            }
            _ => {}
        }
    }
}

// A span begins at `turn.started` and at each `turn.resumed`; no operation of
// it starts before its restore point is taken, a read's included; it ends at
// `turn.waiting` or `turn.completed`, its point closed by a scan after. A turn
// whose read waits on its person: its first span holds its patch, `WAITED`; the
// resumed span holds the read, `ENDED`, and names no checkpoint, which a turn's
// first span alone does.
#[tokio::test]
async fn a_spans_point_is_taken_before_its_first_operation_and_closed_after_its_end() {
    let lab = Lab::new();
    lab.require_approval_to_read();
    let host = lab.host(&[create("made.txt", "made\n"), read(), text("it returns 42")]);
    let session_id = host.create_session("read the answer").await.unwrap();
    let waited = within(host.prompt(session_id, "make a file then read", Cancellation::new()))
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting);
    lab.allow(session_id);
    let resumed = within(host.resume(session_id, Cancellation::new()))
        .await
        .unwrap();
    assert_eq!(resumed.status, TurnStatus::Completed);

    let points = lab.points(session_id);
    assert_eq!(points.len(), 2, "{points:?}");
    let (first, second) = (&points[0], &points[1]);
    assert_eq!(first.turn_id, Some(waited.turn_id));
    assert_eq!(second.turn_id, Some(waited.turn_id));
    assert_eq!(first.reason, RestorePointReason::TurnStarted);
    assert_eq!(second.reason, RestorePointReason::TurnResumed);
    assert_eq!(first.closed_by, Some(RestorePointClosedBy::Waited));
    assert_eq!(second.closed_by, Some(RestorePointClosedBy::Ended));
    assert!(
        points
            .iter()
            .all(|p| p.status == RestorePointStatus::Closed)
    );
    assert!(
        first.checkpoint_id.is_some(),
        "a turn's first span names its checkpoint"
    );
    assert_eq!(second.checkpoint_id, None);
    assert_eq!(first.coverage, RestoreCoverage::Whole);
    assert_eq!(second.coverage, RestoreCoverage::Whole);
    assert_eq!(
        lab.writer_of(first, "made.txt"),
        Some(ChangeWriter::FileTool)
    );
    assert!(lab.changes(second).is_empty(), "a read changes nothing");
    assert_the_gate_held(&lab, session_id);
    // Each taking is caused by the start or resumption its span began at,
    // and each close by the end its span ended at.
    let events = lab.events(session_id);
    for event in &events {
        if let DomainEvent::RestorePointClosed(closed) = &event.payload {
            let cause = events
                .iter()
                .find(|e| Some(e.id) == event.causation_id)
                .unwrap_or_else(|| panic!("{closed:?} has a cause"));
            let want = if closed.closed_by == RestorePointClosedBy::Waited {
                "turn.waiting"
            } else {
                "turn.completed"
            };
            assert_eq!(cause.event_type.as_str(), want);
        }
    }
    for event in &events {
        if let DomainEvent::RestorePointTaken(taken) = &event.payload {
            let cause = events
                .iter()
                .find(|e| Some(e.id) == event.causation_id)
                .unwrap();
            let want = if taken.reason == RestorePointReason::TurnStarted {
                "turn.started"
            } else {
                "turn.resumed"
            };
            assert_eq!(cause.event_type.as_str(), want);
        }
    }
}

/// An artifact store that refuses a checkpoint's task state, as a full
/// disk would, after it has kept `allowed` of them.
#[derive(Debug)]
pub(crate) struct RefusesCheckpointsAfter {
    pub(crate) inner: Arc<dyn ArtifactStore>,
    pub(crate) allowed: AtomicUsize,
}

impl ArtifactStore for RefusesCheckpointsAfter {
    fn put(
        &self,
        bytes: &[u8],
        request: oath_store::artifact::PutRequest,
    ) -> oath_store::StoreResult<oath_core::artifact::Artifact> {
        if request.retention_class == oath_core::sensitivity::RetentionClass::Durable
            && request.mime_type == "application/json"
            && self
                .allowed
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_err()
        {
            return Err(oath_store::StoreError::Io {
                path: "artifacts".to_owned(),
                source: std::io::Error::other("no space left on device"),
            });
        }
        self.inner.put(bytes, request)
    }
    fn get(&self, artifact_id: oath_core::ids::ArtifactId) -> oath_store::StoreResult<Vec<u8>> {
        self.inner.get(artifact_id)
    }
    fn range(
        &self,
        artifact_id: oath_core::ids::ArtifactId,
        start: u64,
        len: u64,
    ) -> oath_store::StoreResult<Vec<u8>> {
        self.inner.range(artifact_id, start, len)
    }
    fn lines(
        &self,
        artifact_id: oath_core::ids::ArtifactId,
        first: u64,
        last: u64,
    ) -> oath_store::StoreResult<Vec<oath_store::artifact::SearchHit>> {
        self.inner.lines(artifact_id, first, last)
    }
    fn search(
        &self,
        artifact_id: oath_core::ids::ArtifactId,
        needle: &str,
        limit: usize,
    ) -> oath_store::StoreResult<Vec<oath_store::artifact::SearchHit>> {
        self.inner.search(artifact_id, needle, limit)
    }
    fn exists(&self, artifact_id: oath_core::ids::ArtifactId) -> oath_store::StoreResult<bool> {
        self.inner.exists(artifact_id)
    }
    fn verify(&self, artifact_id: oath_core::ids::ArtifactId) -> oath_store::StoreResult<()> {
        self.inner.verify(artifact_id)
    }
    fn purge_content(
        &self,
        artifact_id: oath_core::ids::ArtifactId,
    ) -> oath_store::StoreResult<oath_core::artifact::Artifact> {
        self.inner.purge_content(artifact_id)
    }
    fn delete(&self, artifact_id: oath_core::ids::ArtifactId) -> oath_store::StoreResult<()> {
        self.inner.delete(artifact_id)
    }
    fn finish_deletions(&self) -> oath_store::StoreResult<usize> {
        self.inner.finish_deletions()
    }
}

// A checkpoint is written at the session's present immediately before the
// message that triggers each root turn, its first included, and the turn's
// first restore point names it. One that cannot be written is logged and the
// turn runs, its point naming the latest earlier checkpoint, so undoing it goes
// back to that earlier point.
#[tokio::test]
async fn every_root_turn_has_a_checkpoint_before_its_message() {
    let lab = Lab::new();
    // Every checkpoint after the first fails: the one before the first
    // message is kept, the first turn's end and the second's start refused.
    let refusing: Arc<dyn ArtifactStore> = Arc::new(RefusesCheckpointsAfter {
        inner: Arc::clone(&lab.artifacts),
        allowed: AtomicUsize::new(1),
    });
    let config = lab.config_with(&[text("one"), text("two")], settings());
    let host = InProcessSessionRuntime::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        refusing,
        lab.clock.clone(),
        config,
    )
    .unwrap();
    let session_id = host.create_session("talk").await.unwrap();
    let first = within(host.prompt(session_id, "say one", Cancellation::new()))
        .await
        .unwrap();
    let second = within(host.prompt(session_id, "say two", Cancellation::new()))
        .await
        .unwrap();
    assert_eq!(first.status, TurnStatus::Completed);
    assert_eq!(second.status, TurnStatus::Completed, "the turn runs");

    let checkpoints =
        runtime_checkpoint::list_for_session(&lab.db.reader().unwrap(), session_id).unwrap();
    assert_eq!(
        checkpoints.len(),
        1,
        "only the first was kept: {checkpoints:?}"
    );
    let points = lab.points(session_id);
    assert_eq!(points.len(), 2);
    assert_eq!(points[0].checkpoint_id, Some(checkpoints[0].id));
    assert_eq!(
        points[1].checkpoint_id,
        Some(checkpoints[0].id),
        "the second turn's names the latest earlier one"
    );
    // The first was written immediately before the first message: the
    // session's next event after it is that message, and its cut is the
    // session as created.
    let events = lab.events(session_id);
    let created = events
        .iter()
        .position(|e| {
            matches!(&e.payload, DomainEvent::RuntimeCheckpointCreated(c)
            if c.checkpoint_id == checkpoints[0].id)
        })
        .unwrap();
    assert_eq!(
        events[created + 1].event_type.as_str(),
        "session.user_message.received"
    );
    assert!(
        !events[..created]
            .iter()
            .any(|e| e.event_type.as_str() == "turn.started"),
        "before the session's first turn"
    );
}

// Each wait ends a span and each resumption begins one: what the person does
// while a turn waits is not the agent's. A turn waiting on a process, then one
// waiting on its person's answer and then on its session's pause, close a span
// at each wait, `WAITED`, and take a new point, `TURN_RESUMED`, at each
// resumption.
#[tokio::test]
async fn each_wait_closes_its_span_and_each_resumption_takes_a_new_point() {
    // A process.
    let lab = Lab::new();
    let host = lab.host(&[text("started")]);
    let session_id = host.create_session("watch").await.unwrap();
    within(host.prompt(session_id, "begin", Cancellation::new()))
        .await
        .unwrap();
    let process = lab.left_running(session_id, MountAccess::ReadOnly);
    drop(host);
    let host = lab.host(&[
        call("process.wait", json!({ "process_ids": [process] })),
        text("it ended"),
    ]);
    let waited = within(host.prompt(session_id, "wait for it", Cancellation::new()))
        .await
        .unwrap();
    assert_eq!(waited.outcome, LoopOutcome::Waiting, "{waited:?}");
    lab.end(session_id, process);
    let resumed = within(host.resume(session_id, Cancellation::new()))
        .await
        .unwrap();
    assert_eq!(resumed.turn_id, waited.turn_id);
    let spans: Vec<_> = lab
        .points(session_id)
        .into_iter()
        .filter(|p| p.turn_id == Some(waited.turn_id))
        .map(|p| (p.reason, p.closed_by))
        .collect();
    assert_eq!(
        spans,
        vec![
            (
                RestorePointReason::TurnStarted,
                Some(RestorePointClosedBy::Waited)
            ),
            (
                RestorePointReason::TurnResumed,
                Some(RestorePointClosedBy::Ended)
            ),
        ]
    );
    assert_the_gate_held(&lab, session_id);

    // A question to the person.
    let lab = Lab::new();
    let host = lab.host(&[
        call(
            "person.ask",
            json!({ "question": "Which branch?", "choices": [] }),
        ),
        text("on dev"),
    ]);
    let session_id = host.create_session("open a pull request").await.unwrap();
    let waited = within(host.prompt(session_id, "open it", Cancellation::new()))
        .await
        .unwrap();
    assert!(waited.waiting_on_question.is_some());
    let answered = within(host.prompt(session_id, "dev", Cancellation::new()))
        .await
        .unwrap();
    assert_eq!(answered.outcome, LoopOutcome::TurnComplete);
    let spans: Vec<_> = lab
        .points(session_id)
        .into_iter()
        .map(|p| (p.reason, p.closed_by))
        .collect();
    assert_eq!(
        spans,
        vec![
            (
                RestorePointReason::TurnStarted,
                Some(RestorePointClosedBy::Waited)
            ),
            (
                RestorePointReason::TurnResumed,
                Some(RestorePointClosedBy::Ended)
            ),
        ]
    );

    // The pause, reaching a turn while its command is held: the turn waits
    // on it at its next model call, and the person's resume goes on.
    let lab = Lab::new();
    let hand = Hand::passing(0);
    let host = lab.held_host(&[held(), text("held")], &hand);
    let session_id = host.create_session("hold").await.unwrap();
    let person = lab.record(session_id).principal_id;
    let pause = hand.act(|| host.pause(person, session_id).unwrap());
    let (paused, ()) =
        within(async { tokio::join!(host.prompt(session_id, "hold", Cancellation::new()), pause) })
            .await;
    let paused = paused.unwrap();
    assert!(paused.paused, "{paused:?}");
    let resumed = within(host.resume_as(person, session_id, Cancellation::new()))
        .await
        .unwrap()
        .expect("the turn went on");
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    let spans: Vec<_> = lab
        .points(session_id)
        .into_iter()
        .map(|p| (p.reason, p.closed_by))
        .collect();
    assert_eq!(
        spans,
        vec![
            (
                RestorePointReason::TurnStarted,
                Some(RestorePointClosedBy::Waited)
            ),
            (
                RestorePointReason::TurnResumed,
                Some(RestorePointClosedBy::Ended)
            ),
        ]
    );
    assert_the_gate_held(&lab, session_id);
}

// Who could have made each change of a span is recorded at its close. The
// root's patch is `FILE_TOOL`; a command it ran with the folder writable
// `PROCESS`; while a held command keeps a span open, a file the person edits is
// `NONE`, there being no process of the session with the folder writable, and a
// directory mode the quarantine gave back `HOST`.
#[tokio::test(flavor = "multi_thread")]
async fn a_spans_changes_are_booked_to_who_could_have_made_them() {
    let lab = Lab::new();
    let hand = Hand::passing(1);
    let host = lab.held_host(
        &[
            create("made.txt", "made\n"),
            text("made"),
            exec("echo ran > ran.txt"),
            text("ran"),
            held(),
            text("held"),
        ],
        &hand,
    );
    let session_id = host.create_session("change things").await.unwrap();
    for prompt in ["make", "run"] {
        within(host.prompt(session_id, prompt, Cancellation::new()))
            .await
            .unwrap();
    }
    assert!(
        lab.workspace().join("ran.txt").exists(),
        "a real command ran"
    );
    let workspace_id =
        oath_store::repository::workspace::of_session(&lab.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .id;
    let person = async {
        hand.act(|| {
            lab.write("notes.md", "the person's notes, edited\n");
            std::fs::set_permissions(
                lab.workspace().join("docs"),
                std::os::unix::fs::PermissionsExt::from_mode(0o700),
            )
            .unwrap();
            lab.writer
                .commit(
                    NewEvent::builder(
                        StreamRef::system(),
                        lab.clock.now(),
                        DomainEvent::ProtectedPathAttempt(ProtectedPathAttempt {
                            process_id: lab.writer.ids().next(),
                            workspace_id,
                            operation_id: None,
                            paths: Vec::new(),
                            count: 0,
                            modes_restored: vec!["docs".to_owned()],
                            incomplete: false,
                        }),
                    )
                    .build(),
                    Vec::new(),
                )
                .unwrap();
        })
        .await;
    };
    let (held_turn, ()) = within(async {
        tokio::join!(host.prompt(session_id, "hold", Cancellation::new()), person)
    })
    .await;
    held_turn.unwrap();

    let points = lab.points(session_id);
    assert_eq!(points.len(), 3, "{points:?}");
    assert_eq!(
        lab.writer_of(&points[0], "made.txt"),
        Some(ChangeWriter::FileTool)
    );
    assert_eq!(
        lab.writer_of(&points[1], "ran.txt"),
        Some(ChangeWriter::Process)
    );
    assert_eq!(
        lab.writer_of(&points[2], "notes.md"),
        Some(ChangeWriter::None)
    );
    assert_eq!(lab.writer_of(&points[2], "docs"), Some(ChangeWriter::Host));
    let counts = points[2].changes.as_ref().unwrap();
    assert_eq!(counts.by_writer.get(&ChangeWriter::None), Some(&1));
    assert_eq!(counts.by_writer.get(&ChangeWriter::Host), Some(&1));
    // What a span found is what undoing it needs.
    let notes = lab
        .changes(&points[2])
        .into_iter()
        .find(|c| c.path == "notes.md")
        .unwrap();
    assert_ne!(
        notes.found.as_ref().unwrap().digest,
        notes.left.as_ref().unwrap().digest
    );
    let needs = restore_repo::point_contents(&lab.db.reader().unwrap(), points[2].id).unwrap();
    assert!(needs.contains(notes.found.as_ref().unwrap().digest.as_ref().unwrap()));
    assert_the_gate_held(&lab, session_id);
}

// Residual: a person's edit while one of the session's own processes runs with
// the folder writable is `PROCESS`, since the host cannot tell who made it, and
// is put back unless the person names it to be left.
#[tokio::test(flavor = "multi_thread")]
async fn a_persons_edit_under_a_writable_process_is_the_sessions_residual() {
    let lab = Lab::new();
    let hand = Hand::passing(0);
    let host = lab.held_host(&[text("begun"), held(), text("held")], &hand);
    let session_id = host.create_session("watch the folder").await.unwrap();
    within(host.prompt(session_id, "begin", Cancellation::new()))
        .await
        .unwrap();
    let watcher = lab.left_running(session_id, MountAccess::ReadWrite);
    let person = hand.act(|| lab.write("notes.md", "edited while it watched\n"));
    let (held_turn, ()) = within(async {
        tokio::join!(host.prompt(session_id, "hold", Cancellation::new()), person)
    })
    .await;
    held_turn.unwrap();
    lab.end(session_id, watcher);
    let points = lab.points(session_id);
    assert_eq!(
        lab.writer_of(points.last().unwrap(), "notes.md"),
        Some(ChangeWriter::Process)
    );
}

// A person who saves a file the turn's patch changed while the turn's span is
// still open leaves content no mark of the session's records, so the change is
// `NONE`, never `FILE_TOOL`: the turn's undo lists it `NOT_THE_AGENTS` and
// leaves it as the person left it, and puts back the rest.
#[tokio::test(flavor = "multi_thread")]
async fn a_persons_edit_after_the_agents_patch_in_its_span_is_left_and_listed() {
    let lab = Lab::new();
    let hand = Hand::passing(0);
    let host = lab.held_host(
        &[
            replace_notes("the agent's notes"),
            create("made.txt", "made\n"),
            held(),
            text("done"),
        ],
        &hand,
    );
    let session_id = host.create_session("change the notes").await.unwrap();
    let person = hand.act(|| {
        assert_eq!(
            std::fs::read_to_string(lab.workspace().join("notes.md")).unwrap(),
            "the agent's notes\n",
            "the person edits after the agent's patch"
        );
        lab.write("notes.md", "the person's edit\n");
    });
    let (turn, ()) = within(async {
        tokio::join!(
            host.prompt(session_id, "change", Cancellation::new()),
            person
        )
    })
    .await;
    turn.unwrap();
    let points = lab.points(session_id);
    assert_eq!(points.len(), 1, "one span: {points:?}");
    assert_eq!(
        lab.writer_of(&points[0], "notes.md"),
        Some(ChangeWriter::None)
    );
    assert_eq!(
        lab.writer_of(&points[0], "made.txt"),
        Some(ChangeWriter::FileTool)
    );

    let turn = crate::restore_conversation::turns(&lab, session_id)[0];
    let undo = crate::restore_conversation::undo(turn);
    let by = lab.record(session_id).principal_id;
    let plan = host.plan_restore(by, session_id, &undo).unwrap();
    let planned = |path: &str| {
        plan.entries
            .iter()
            .find(|entry| entry.path == path)
            .map(|entry| (entry.disposition, entry.writer))
    };
    assert_eq!(
        planned("notes.md"),
        Some((
            oath_core::restore::RestoreDisposition::NotTheAgents,
            Some(ChangeWriter::None)
        )),
        "{:?}",
        plan.entries
    );
    assert_eq!(
        planned("made.txt").map(|(disposition, _)| disposition),
        Some(oath_core::restore::RestoreDisposition::Restore)
    );
    crate::restore_conversation::completed(&host, &lab, session_id, &undo).await;
    assert!(
        !lab.workspace().join("made.txt").exists(),
        "the rest put back"
    );
    assert_eq!(
        std::fs::read_to_string(lab.workspace().join("notes.md")).unwrap(),
        "the person's edit\n",
        "left as the person left it"
    );
}

// "When both could have": two sessions in one folder in one host. The first
// holds a background process with the folder writable; the second's patch of a
// file during the first's span is `OTHER_SESSION` in the first's change list,
// never the first's to put back, and `FILE_TOOL` in the second's own; the
// first's point names the second as overlapping. Neither session's scan waits
// on the other's for ever.
#[tokio::test(flavor = "multi_thread")]
async fn another_sessions_patch_is_never_put_back_under_a_long_lived_process() {
    let lab = Lab::new();
    let hand = Hand::passing(0);
    let host = lab.held_host(
        // One script for the host's every session, read in the order the
        // turns ask: the first's start, its held command, the second's
        // patch and answer while it is held, then the first's answer.
        &[
            text("begun"),
            held(),
            replace_notes("the other session's notes"),
            text("patched"),
            text("held"),
        ],
        &hand,
    );
    let first = host.create_session("watch the folder").await.unwrap();
    within(host.prompt(first, "begin", Cancellation::new()))
        .await
        .unwrap();
    let watcher = lab.left_running(first, MountAccess::ReadWrite);
    let second = host.create_session("edit the notes").await.unwrap();
    let other = async {
        hand.entered.notified().await;
        within(host.prompt(second, "patch the notes", Cancellation::new()))
            .await
            .unwrap();
        hand.released.notify_one();
    };
    let (held_turn, ()) =
        within(async { tokio::join!(host.prompt(first, "hold", Cancellation::new()), other) })
            .await;
    held_turn.unwrap();
    lab.end(first, watcher);

    let span = lab.points(first).pop().unwrap();
    assert_eq!(
        lab.writer_of(&span, "notes.md"),
        Some(ChangeWriter::OtherSession)
    );
    assert_eq!(span.overlapped_session_ids, vec![second]);
    let theirs = lab.points(second);
    assert_eq!(theirs.len(), 1);
    assert_eq!(
        lab.writer_of(&theirs[0], "notes.md"),
        Some(ChangeWriter::FileTool)
    );
}

// "Neither scan, no change": a path the scan that took a restore point or the
// scan that closed it did not reach, or reached and did not keep, is never
// taken for one the span deleted. An ignored directory that grows past its
// bound during a span changes as itself, left `IGNORED`, and nothing it held
// reads as deleted; and a close cut short by the walk's entries deletes nothing
// it did not reach.
#[tokio::test(flavor = "multi_thread")]
async fn a_path_a_scan_did_not_reach_is_never_a_deletion() {
    let lab = Lab::new();
    let hand = Hand::passing(0);
    let mut settings = settings();
    settings.bounds.ignored_directory_entries = 5;
    settings.bounds.walk.entries = 40;
    let host = lab
        .build(lab.config_with(&[held(), text("one"), held(), text("two")], settings))
        .with_sandbox_backend(Arc::clone(&hand) as Arc<dyn SandboxBackend>);
    let session_id = host.create_session("build things").await.unwrap();

    let install = hand.act(|| {
        for n in 0..10 {
            lab.write(&format!("build/more{n}.o"), "built");
        }
    });
    let (turn, ()) = within(async {
        tokio::join!(
            host.prompt(session_id, "build", Cancellation::new()),
            install
        )
    })
    .await;
    turn.unwrap();
    let grew = lab.points(session_id).pop().unwrap();
    let changes = lab.changes(&grew);
    let build = changes
        .iter()
        .find(|c| c.path == "build")
        .expect("build changed");
    assert_eq!(
        build.found.as_ref().unwrap().not_kept,
        None,
        "kept whole before"
    );
    assert_eq!(
        build.left.as_ref().unwrap().not_kept,
        Some(NotKept::Ignored),
        "left whole after"
    );
    assert!(
        !changes.iter().any(|c| c.path.starts_with("build/")),
        "nothing it held is a change: {changes:?}"
    );
    assert!(
        grew.left_out.is_empty(),
        "the point taken before it grew left nothing out"
    );

    let flood = hand.act(|| {
        for n in 0..50 {
            lab.write(&format!("a{n:02}.txt"), "flood");
        }
    });
    let (turn, ()) = within(async {
        tokio::join!(host.prompt(session_id, "flood", Cancellation::new()), flood)
    })
    .await;
    turn.unwrap();
    let cut = lab.points(session_id).pop().unwrap();
    assert_eq!(
        cut.coverage,
        RestoreCoverage::Partial,
        "its close was cut short"
    );
    let changes = lab.changes(&cut);
    assert!(
        changes.iter().all(|c| c.left.is_some()),
        "nothing reads as deleted: {:?}",
        changes
            .iter()
            .filter(|c| c.left.is_none())
            .map(|c| &c.path)
            .collect::<Vec<_>>()
    );
    assert!(
        changes
            .iter()
            .all(|c| c.found.is_none() && c.path.starts_with('a')),
        "the only changes are the files it added: {changes:?}"
    );
    assert!(lab.workspace().join("src/lib.rs").exists());
    // The second span's point, taken after `build` grew past its bound,
    // names it as left out, as its taking says.
    assert!(
        cut.left_out
            .iter()
            .any(|d| d.path == "build" && d.why == NotKept::Ignored),
        "{:?}",
        cut.left_out
    );
    let taken = lab
        .events(session_id)
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::RestorePointTaken(t) if t.restore_point_id == cut.id => Some(t),
            _ => None,
        })
        .unwrap();
    assert_eq!(taken.left_out, 1);
    assert!(taken.kept > 0);
}

// A child works in its view and takes no restore point; its parent's span
// closes `WAITED` at the join, and the parent's resumption takes a new one.
#[tokio::test]
async fn a_join_closes_the_parents_span_and_a_child_takes_no_point() {
    let explore = call(
        "agents.delegate",
        json!({ "profile": "explorer", "objective": "find where answer is defined",
                "success_criteria": ["the file is named"], "budget": { "max_calls": 6 } }),
    );
    let complete = |task: oath_core::ids::TaskId| {
        vec![
            json!({
                "kind": "RESPOND", "finish_reason": "TOOL_CALL",
                "items": [
                    { "kind": "STRUCTURED_OUTPUT", "value": {
                        "summary": "answer is in src/lib.rs", "findings": [], "unresolved": [] } },
                    { "kind": "TOOL_CALL", "call_id": "1", "name": "task.update",
                      "arguments": json!({ "task_id": task.to_string(),
                                           "expected_task_state_version": 2,
                                           "status": "COMPLETED" }).to_string() }
                ]
            }),
            text("done"),
        ]
    };
    let turns = |task| {
        let mut turns = vec![explore.clone(), call("agents.join", json!({}))];
        turns.extend(complete(task));
        turns.push(text("answer is in src/lib.rs"));
        turns
    };
    // A first run over the same seed finds the child's task.
    let probe = Lab::new();
    let placeholder = "task_00000000-0000-7000-8000-000000000000".parse().unwrap();
    let host = probe.host(&turns(placeholder));
    let session_id = host.create_session("understand answer").await.unwrap();
    let _ = within(host.prompt(session_id, "find it", Cancellation::new())).await;
    let child_task =
        oath_store::repository::agent::list_for_session(&probe.db.reader().unwrap(), session_id)
            .unwrap()
            .into_iter()
            .find(|a| a.lineage.parent_agent_id.is_some())
            .expect("a child")
            .task_id;
    drop(host);

    let lab = Lab::new();
    let host = lab.host(&turns(child_task));
    let session_id = host.create_session("understand answer").await.unwrap();
    let outcome = within(host.prompt(session_id, "find it", Cancellation::new()))
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    let points = lab.points(session_id);
    let root_turns: Vec<_> = session::list_turns(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .into_iter()
        .filter(|t| t.agent_id == Some(lab.root(session_id)))
        .map(|t| t.id)
        .collect();
    assert!(
        points
            .iter()
            .all(|p| p.turn_id.is_some_and(|t| root_turns.contains(&t))),
        "only the root's turns take points: {points:?}"
    );
    let spans: Vec<_> = points.iter().map(|p| (p.reason, p.closed_by)).collect();
    assert_eq!(
        spans,
        vec![
            (
                RestorePointReason::TurnStarted,
                Some(RestorePointClosedBy::Waited)
            ),
            (
                RestorePointReason::TurnResumed,
                Some(RestorePointClosedBy::Ended)
            ),
        ]
    );
    // The session's history as undo lists it holds the root's turns alone,
    // never a child's turn of the session.
    let all = session::list_turns(&lab.db.reader().unwrap(), session_id).unwrap();
    assert!(
        all.len() > root_turns.len(),
        "a child's turn is the session's"
    );
    let by = lab.record(session_id).principal_id;
    let listed: Vec<_> = host
        .restore_listing(by, session_id)
        .unwrap()
        .turns
        .iter()
        .map(|turn| turn.turn_id)
        .collect();
    assert_eq!(listed, root_turns);
}

// A runtime built for an embedding, a test or a lab takes no restore point
// unless asked, a state directory notwithstanding, and writes no checkpoint
// before a turn's message.
#[tokio::test]
async fn an_embedded_configuration_takes_no_restore_point() {
    let lab = Lab::new();
    let config = RuntimeConfig::new(
        lab.workspace(),
        ModelSource::Scripted {
            script: json!({ "turns": [create("made.txt", "made\n"), text("made")] }).to_string(),
        },
    )
    .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
    .granting(tool_capabilities())
    .unwrap()
    .with_state_dir(lab.state());
    assert_eq!(config.held.now().undo, None);
    let host = lab.build(config);
    let session_id = host.create_session("make").await.unwrap();
    within(host.prompt(session_id, "make", Cancellation::new()))
        .await
        .unwrap();
    assert!(lab.workspace().join("made.txt").exists());
    assert!(lab.points(session_id).is_empty());
    let events = lab.events(session_id);
    assert!(
        !events
            .iter()
            .any(|e| e.event_type.as_str().starts_with("workspace.restore_point"))
    );
    let message = events
        .iter()
        .position(|e| e.event_type.as_str() == "session.user_message.received")
        .unwrap();
    assert!(
        !events[..message]
            .iter()
            .any(|e| e.event_type.as_str() == "runtime.checkpoint.created"),
        "no checkpoint before the message"
    );
    assert!(!oath_store::paths::restore_root(&lab.state()).exists());
}

// `[undo] enabled = false` takes no restore point.
#[tokio::test]
async fn undo_turned_off_takes_no_restore_point() {
    let lab = Lab::new();
    let settings = UndoSettings {
        enabled: false,
        ..settings()
    };
    let host = lab.build(lab.config_with(&[create("made.txt", "made\n"), text("made")], settings));
    let session_id = host.create_session("make").await.unwrap();
    within(host.prompt(session_id, "make", Cancellation::new()))
        .await
        .unwrap();
    assert!(lab.workspace().join("made.txt").exists());
    assert!(lab.points(session_id).is_empty());
}

// A scan that cannot be recorded, the store refusing its commit, records the
// restore point with coverage `NONE` and the span runs: undo's failure never
// stops the work.
#[tokio::test]
async fn a_store_refusing_a_scans_commit_records_its_point_with_nothing_and_the_turn_runs() {
    let lab = Lab::new();
    rusqlite::Connection::open(lab.db.path())
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER refuse_scans BEFORE INSERT ON workspace_scans
             WHEN NEW.coverage != 'NONE'
             BEGIN SELECT RAISE(ABORT, 'the store refuses the scan'); END;",
        )
        .unwrap();
    let host = lab.host(&[create("made.txt", "made\n"), text("made")]);
    let session_id = host.create_session("make").await.unwrap();
    let outcome = within(host.prompt(session_id, "make", Cancellation::new()))
        .await
        .unwrap();
    assert_eq!(outcome.status, TurnStatus::Completed, "the turn runs");
    assert!(lab.workspace().join("made.txt").exists());
    let points = lab.points(session_id);
    assert_eq!(points.len(), 1);
    assert_eq!(points[0].coverage, RestoreCoverage::None);
    assert_eq!(points[0].status, RestorePointStatus::Closed);
    assert!(
        lab.changes(&points[0]).is_empty(),
        "its changes cannot be known"
    );
    let taken = lab
        .events(session_id)
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::RestorePointTaken(t) => Some(t),
            _ => None,
        })
        .unwrap();
    assert_eq!(taken.coverage, RestoreCoverage::None);
    assert_the_gate_held(&lab, session_id);
}

/// A turn left running with its span's point open, as a host killed while
/// it ran leaves it: its command held, the turn's future dropped.
async fn left_open(lab: &Lab) -> SessionId {
    let hand = Hand::passing(0);
    let host = lab.held_host(&[held(), text("held")], &hand);
    let session_id = host.create_session("hold").await.unwrap();
    {
        let turn = host.prompt(session_id, "hold", Cancellation::new());
        tokio::pin!(turn);
        tokio::select! {
            _ = &mut turn => panic!("the turn is held"),
            () = hand.entered.notified() => {}
        }
    }
    hand.released.notify_one();
    drop(host);
    session_id
}

// A host's start closes every restore point of a turn's span a dead host left
// open by a scan of its folder, `RECOVERY`, caused by its `recovery.started`,
// counting with the span what the person changed while no host ran.
#[tokio::test(flavor = "multi_thread")]
async fn a_point_a_dead_host_left_open_is_closed_at_the_next_start() {
    let lab = Lab::new();
    let session_id = left_open(&lab).await;
    let open = lab.points(session_id);
    assert_eq!(open[0].status, RestorePointStatus::Open);
    // A start judges its span from the event its taking was caused by, its
    // turn's start, committed before its opening scan began.
    let started = lab
        .events(session_id)
        .into_iter()
        .find(|e| e.event_type.as_str() == "turn.started")
        .unwrap();
    assert_eq!(
        restore_repo::opened_after(&lab.db.reader().unwrap(), open[0].id).unwrap(),
        Some(started.global_seq)
    );
    lab.write("notes.md", "edited while no host ran\n");
    let _host = lab.start(&[]);
    let closed = lab.points(session_id).remove(0);
    assert_eq!(closed.status, RestorePointStatus::Closed);
    assert_eq!(closed.closed_by, Some(RestorePointClosedBy::Recovery));
    assert_eq!(lab.writer_of(&closed, "notes.md"), Some(ChangeWriter::None));
    let events = lab.all_events();
    let close = events
        .iter()
        .find(|e| {
            matches!(&e.payload, DomainEvent::RestorePointClosed(c)
            if c.restore_point_id == closed.id)
        })
        .unwrap();
    let cause = events
        .iter()
        .find(|e| Some(e.id) == close.causation_id)
        .unwrap();
    assert_eq!(cause.event_type.as_str(), "recovery.started");
}

// Settles it: a host's start never stops for a restore point it cannot close.
// One whose folder was moved away is left open, logged, for the next start that
// reaches it and for `oath doctor`, and the host starts; a later start that
// reaches the folder closes it.
#[tokio::test(flavor = "multi_thread")]
async fn a_point_whose_folder_cannot_be_reached_is_left_open_and_the_host_starts() {
    let lab = Lab::new();
    let session_id = left_open(&lab).await;
    let aside = lab.dir.path().join("moved");
    std::fs::rename(lab.workspace(), &aside).unwrap();
    // The host itself started elsewhere: its own folder is the one moved.
    let elsewhere = lab.dir.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let host = lab.start_in(&elsewhere, &[]);
    assert_eq!(
        lab.points(session_id)[0].status,
        RestorePointStatus::Open,
        "left open"
    );
    drop(host);
    std::fs::rename(&aside, lab.workspace()).unwrap();
    let _host = lab.start(&[]);
    assert_eq!(
        lab.points(session_id)[0].closed_by,
        Some(RestorePointClosedBy::Recovery)
    );
}

// M21: a host's start closes a restore point a dead host left open by its
// folder's policy files, though no turn of the new host has opened the folder.
// While a policy file of the folder cannot be read the point is left open,
// never closed by the built-in list alone; once it can, the file the person's
// policy makes secret, written while no host ran, is recorded a secret at the
// close and its content is never stored.
#[tokio::test(flavor = "multi_thread")]
async fn a_point_left_open_is_closed_by_its_folders_policy_files() {
    let lab = Lab::new();
    let session_id = left_open(&lab).await;
    let token = a_secret_by_policy(&lab);
    let broken = lab.workspace().join(".oath/policies/broken.toml");
    std::fs::write(&broken, "schema_version = 1\nsecret_paths = \"vault\"\n").unwrap();
    // The host itself started elsewhere, so nothing opens the folder.
    let elsewhere = lab.dir.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let host = lab.start_reading(&elsewhere, &project_policy());
    assert_eq!(
        lab.points(session_id)[0].status,
        RestorePointStatus::Open,
        "left open while its policy cannot be read"
    );
    assert!(!lab.stores(token));
    drop(host);
    std::fs::remove_file(&broken).unwrap();
    let _host = lab.start_reading(&elsewhere, &project_policy());
    let closed = lab.points(session_id).remove(0);
    assert_eq!(closed.closed_by, Some(RestorePointClosedBy::Recovery));
    assert!(!lab.stores(token), "a secret's content is never stored");
    assert_eq!(
        lab.scanned(closed.closed_scan_id.unwrap(), "vault/token")
            .map(|entry| entry.kind),
        Some(oath_core::restore::EntryKind::Secret)
    );
}

/// Where the managed runtime lives for every test in the workspace.
fn python_data() -> PathBuf {
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&data)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    data
}

// The session's kernel, its sandbox mounting the folder writable, could have
// made a change only while an execution of it ran in the span: what its code
// writes in an execution is `PROCESS`, and a file the person edits in a later
// span while the kernel runs idle is `NONE`.
#[tokio::test(flavor = "multi_thread")]
async fn a_kernel_writes_as_the_session_only_while_an_execution_runs() {
    let lab = Lab::new();
    // The kernel's launch passes; the later command is held.
    let hand = Hand::passing(1);
    let config = lab
        .config_with(
            &[
                call(
                    "python.execute",
                    json!({ "code": "open('/workspace/k1.txt', 'w').write('from the kernel')" }),
                ),
                text("wrote"),
                held(),
                text("held"),
            ],
            settings(),
        )
        .with_python(python_data());
    let host = lab
        .build(config)
        .with_sandbox_backend(Arc::clone(&hand) as Arc<dyn SandboxBackend>);
    let session_id = host.create_session("compute").await.unwrap();
    within(host.prompt(session_id, "write it", Cancellation::new()))
        .await
        .unwrap();
    assert!(
        lab.workspace().join("k1.txt").exists(),
        "the kernel wrote it"
    );
    let person = hand.act(|| lab.write("k2.txt", "the person's\n"));
    let (held_turn, ()) = within(async {
        tokio::join!(host.prompt(session_id, "hold", Cancellation::new()), person)
    })
    .await;
    held_turn.unwrap();
    let points = lab.points(session_id);
    assert_eq!(points.len(), 2);
    assert_eq!(
        lab.writer_of(&points[0], "k1.txt"),
        Some(ChangeWriter::Process)
    );
    assert_eq!(
        lab.writer_of(&points[1], "k2.txt"),
        Some(ChangeWriter::None),
        "the kernel ran no execution in the span"
    );
    host.shutdown().await;
}

// A restore point names the other sessions whose root turns ran in the folder
// during its span, one already running when the span began among them: a span's
// whole length beside another session's held turn names it.
#[tokio::test(flavor = "multi_thread")]
async fn a_span_names_the_sessions_whose_turns_ran_beside_it() {
    let lab = Lab::new();
    let hand = Hand::passing(0);
    let host = lab.held_host(
        // The held session's command, then the other's patch and answer
        // while it is held, then the held session's answer.
        &[
            held(),
            create("made.txt", "made\n"),
            text("made"),
            text("held"),
        ],
        &hand,
    );
    let holding = host.create_session("hold").await.unwrap();
    let beside = host.create_session("make").await.unwrap();
    let other = async {
        hand.entered.notified().await;
        within(host.prompt(beside, "make", Cancellation::new()))
            .await
            .unwrap();
        hand.released.notify_one();
    };
    let (held_turn, ()) =
        within(async { tokio::join!(host.prompt(holding, "hold", Cancellation::new()), other) })
            .await;
    held_turn.unwrap();
    let theirs = lab.points(beside);
    assert_eq!(theirs.len(), 1);
    assert_eq!(
        theirs[0].overlapped_session_ids,
        vec![holding],
        "the held turn ran through the whole span"
    );
    assert_eq!(lab.points(holding)[0].overlapped_session_ids, vec![beside]);
}

// `DeletedSession::restore_blobs`: a session's deletion removes its restore
// points, and the change lists only they named are unlinked once the deletion
// commits.
#[tokio::test]
async fn a_sessions_deletion_unlinks_the_change_lists_its_points_named() {
    let lab = Lab::new();
    let host = lab.host(&[create("made.txt", "made\n"), text("made")]);
    let session_id = host.create_session("make").await.unwrap();
    within(host.prompt(session_id, "make", Cancellation::new()))
        .await
        .unwrap();
    let point = lab.points(session_id).remove(0);
    let digest = point.changes_digest.clone().expect("a change list");
    let blob =
        oath_store::restore::blob_path(&oath_store::paths::restore_root(&lab.state()), &digest);
    assert!(blob.exists());
    let person = lab.record(session_id).principal_id;
    let deleted = host
        .delete_session(person, session_id, true, &Cancellation::new())
        .await
        .unwrap();
    assert!(deleted.deleted);
    assert!(lab.points(session_id).is_empty());
    assert!(!blob.exists(), "its change list's file is unlinked");
}

// A turn whose end the store refused to record leaves its span's point open,
// for the next start to close, rather than closing a span that did not end.
#[tokio::test]
async fn a_turn_whose_end_was_not_recorded_leaves_its_point_open() {
    let lab = Lab::new();
    rusqlite::Connection::open(lab.db.path())
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER refuse_ends BEFORE INSERT ON events
             WHEN NEW.type = 'turn.completed'
             BEGIN SELECT RAISE(ABORT, 'the store refuses the end'); END;",
        )
        .unwrap();
    let host = lab.host(&[create("made.txt", "made\n"), text("made")]);
    let session_id = host.create_session("make").await.unwrap();
    assert!(
        within(host.prompt(session_id, "make", Cancellation::new()))
            .await
            .is_err()
    );
    let points = lab.points(session_id);
    assert_eq!(points.len(), 1);
    assert_eq!(points[0].status, RestorePointStatus::Open);
}
