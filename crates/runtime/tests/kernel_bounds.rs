//! The host's kernels as a resource: `[python]` read from the system's and the
//! person's `config.toml` alone; a kernel no execution has used for the idle bound
//! saved and ended `IDLE`, and restored at its session's next execution, which is
//! told why; at most the bound's kernels running, the least recently used one no
//! execution runs in saved and ended `EVICTED` for another session's; an execution
//! finding none to end waiting for one up to its own timeout; and a kernel an
//! execution runs in, its code waiting on its person's answer among them, never
//! ended for either. In real kernels in real sandboxes, the time read from a fixed
//! clock.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oath_core::artifact::Artifact;
use oath_core::capability::{
    ApprovalResolution, GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule,
    PolicyScope, ResourceMatch,
};
use oath_core::config_error::ConfigLayer;
use oath_core::event::{DomainEvent, EventEnvelope, NewEvent, PolicyRuleCreated, StreamRef};
use oath_core::ids::{SeededIds, SessionId};
use oath_core::kernel::KernelEndReason;
use oath_core::principal::LOCAL_USER;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_runtime::effective::{HostDirectories, Overrides, Sources, ValueSource, inspect};
use oath_runtime::instructions::{ConfigFiles, FileState};
use oath_runtime::kernels::KernelBounds;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime as _,
    tool_capabilities,
};
use oath_store::StoreResult;
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore, PutRequest, SearchHit};
use oath_store::repository::{approval, kernel};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};

const SEED: u64 = 0x23_13;

/// Where the managed runtime lives for every test in the workspace.
fn python_data() -> PathBuf {
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&data)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    data
}

/// An artifact store that, while `refusing` is set, refuses to keep a
/// kernel's save, as a full disk would, and keeps everything else in
/// `inner`.
#[derive(Debug)]
struct Refusing {
    inner: Arc<dyn ArtifactStore>,
    refusing: Arc<std::sync::atomic::AtomicBool>,
}

impl ArtifactStore for Refusing {
    fn put(&self, bytes: &[u8], request: PutRequest) -> StoreResult<Artifact> {
        if self.refusing.load(std::sync::atomic::Ordering::SeqCst)
            && request.mime_type == "application/json"
        {
            return Err(oath_store::StoreError::Io {
                path: "artifacts".to_owned(),
                source: std::io::Error::other("no space left on device"),
            });
        }
        self.inner.put(bytes, request)
    }
    fn get(&self, artifact_id: oath_core::ids::ArtifactId) -> StoreResult<Vec<u8>> {
        self.inner.get(artifact_id)
    }
    fn range(
        &self,
        artifact_id: oath_core::ids::ArtifactId,
        start: u64,
        len: u64,
    ) -> StoreResult<Vec<u8>> {
        self.inner.range(artifact_id, start, len)
    }
    fn lines(
        &self,
        artifact_id: oath_core::ids::ArtifactId,
        first: u64,
        last: u64,
    ) -> StoreResult<Vec<SearchHit>> {
        self.inner.lines(artifact_id, first, last)
    }
    fn search(
        &self,
        artifact_id: oath_core::ids::ArtifactId,
        needle: &str,
        limit: usize,
    ) -> StoreResult<Vec<SearchHit>> {
        self.inner.search(artifact_id, needle, limit)
    }
    fn exists(&self, artifact_id: oath_core::ids::ArtifactId) -> StoreResult<bool> {
        self.inner.exists(artifact_id)
    }
    fn verify(&self, artifact_id: oath_core::ids::ArtifactId) -> StoreResult<()> {
        self.inner.verify(artifact_id)
    }
    fn purge_content(&self, artifact_id: oath_core::ids::ArtifactId) -> StoreResult<Artifact> {
        self.inner.purge_content(artifact_id)
    }
    fn delete(&self, artifact_id: oath_core::ids::ArtifactId) -> StoreResult<()> {
        self.inner.delete(artifact_id)
    }
    fn finish_deletions(&self) -> StoreResult<usize> {
        self.inner.finish_deletions()
    }
}

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    /// Whether the artifact store refuses a kernel's save.
    refusing: Arc<std::sync::atomic::AtomicBool>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace/src")).unwrap();
        std::fs::write(
            dir.path().join("workspace/src/lib.rs"),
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
        let refusing = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(Refusing {
            inner: Arc::new(
                LocalCasArtifactStore::open(
                    dir.path().join("artifacts"),
                    Arc::clone(&db),
                    clock.clone(),
                )
                .unwrap()
                .with_ids(Arc::new(SeededIds::new(SEED + 1))),
            ),
            refusing: Arc::clone(&refusing),
        });
        Self {
            dir,
            db,
            writer,
            artifacts,
            refusing,
            clock,
        }
    }

    fn workspace(&self) -> PathBuf {
        self.dir.path().join("workspace")
    }

    /// A host that runs Python within `bounds`, driven by `turns`.
    fn host(&self, bounds: KernelBounds, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.workspace(),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap()
        .with_python(python_data())
        .with_kernel_bounds(bounds);
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    /// Every event, in committed order.
    fn all_events(&self) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::default())
            .unwrap()
    }

    fn events(&self, session_id: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session_id))
            .unwrap()
    }

    /// The most kernels the ledger ever shows running at once.
    fn most_running(&self) -> usize {
        let mut running = 0usize;
        let mut most = 0;
        for event in self.all_events() {
            match event.payload {
                DomainEvent::KernelStarted(_) => {
                    running += 1;
                    most = most.max(running);
                }
                DomainEvent::KernelEnded(_) => running -= 1,
                _ => {}
            }
        }
        most
    }

    fn kernel_ends(&self, session_id: SessionId) -> Vec<KernelEndReason> {
        self.events(session_id)
            .into_iter()
            .filter_map(|e| match e.payload {
                DomainEvent::KernelEnded(ended) => Some(ended.reason),
                _ => None,
            })
            .collect()
    }

    fn count(&self, session_id: SessionId, event_type: &str) -> usize {
        self.events(session_id)
            .iter()
            .filter(|e| e.event_type.as_str() == event_type)
            .count()
    }

    /// The observation of the session's last `python.execute` that
    /// completed or failed.
    fn last_execution(&self, session_id: SessionId) -> String {
        self.events(session_id)
            .into_iter()
            .rev()
            .find_map(|e| match e.payload {
                DomainEvent::OperationCompleted(completed) => {
                    let said = format!("{:?}", completed.observation);
                    said.contains("kernel kernel_").then_some(said)
                }
                DomainEvent::OperationFailed(failed) => Some(format!("{failed:?}")),
                _ => None,
            })
            .expect("an execution ended")
    }

    /// A global rule that asks the person before any file is read.
    fn asking_to_read(&self) {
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

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        path
    }

    fn files(&self) -> ConfigFiles {
        ConfigFiles {
            system: Some(self.dir.path().join("system/config.toml")),
            user: Some(self.dir.path().join("person/config.toml")),
        }
    }
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn python(code: &str) -> serde_json::Value {
    python_within(code, None)
}

/// A `python.execute` of `code`, with `timeout_ms` where one is given.
fn python_within(code: &str, timeout_ms: Option<u64>) -> serde_json::Value {
    let mut arguments = serde_json::json!({ "code": code });
    if let Some(ms) = timeout_ms {
        arguments["timeout_ms"] = ms.into();
    }
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "python.execute",
                    "arguments": arguments.to_string() }]
    })
}

/// Code that marks the workspace once it runs, then runs until the
/// workspace holds `release`, then keeps `kept`.
fn runs_until_released() -> String {
    "import pathlib, time\npathlib.Path('started').write_text('')\n\
     while not pathlib.Path('release').exists():\n    time.sleep(0.05)\nkept = 1"
        .to_owned()
}

/// Wait for `name` in the workspace.
async fn appears(workspace: &Path, name: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    while !workspace.join(name).exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{name} never appeared"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn hosted<T>(
    host: &InProcessSessionRuntime,
    scenario: impl std::future::Future<Output = T>,
) -> T {
    let out = scenario.await;
    host.shutdown().await;
    out
}

// ── `[python]` ──────────────────────────────────────────────────────────

// Each of `[python]`'s keys is the person's over the system's over the defaults
// default, and the inspection shows each layer.
#[test]
fn the_kernels_bounds_are_read_from_the_systems_and_the_persons_file_key_by_key() {
    let lab = Lab::new();
    let none = oath_runtime::instructions::load(&lab.files());
    assert_eq!(none.settings.python.idle_minutes, 30);
    assert_eq!(none.settings.python.max_kernels, 4);
    assert_eq!(none.settings.python.bounds(), KernelBounds::default());
    lab.write(
        "system/config.toml",
        "schema_version = 1\n[python]\nidle_minutes = 10\nmax_kernels = 2\n",
    );
    lab.write(
        "person/config.toml",
        "schema_version = 1\n[python]\nmax_kernels = 3\n",
    );
    let loaded = oath_runtime::instructions::load(&lab.files());
    assert_eq!(loaded.notices, Vec::new());
    let bounds = loaded.settings.python.bounds();
    assert_eq!(bounds.idle_minutes, 10);
    assert_eq!(bounds.idle, Duration::from_secs(600));
    assert_eq!(bounds.max_live, 3);
    assert_eq!(bounds.look_every(), Duration::from_secs(60));
    let inspection = inspect(
        &Sources {
            config: lab.files(),
            ..Sources::default()
        },
        &Overrides::default(),
        HostDirectories::default(),
    );
    let layers = |key: &str| {
        let value = inspection.values.iter().find(|v| v.key == key).unwrap();
        (
            value.layers.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
            value.effective.clone(),
        )
    };
    assert_eq!(
        layers("python.idle_minutes"),
        (
            vec![ValueSource::Default, ValueSource::System],
            serde_json::json!(10)
        )
    );
    assert_eq!(
        layers("python.max_kernels"),
        (
            vec![
                ValueSource::Default,
                ValueSource::System,
                ValueSource::Person
            ],
            serde_json::json!(3)
        )
    );
}

// A bound that is not a whole number from one up to its limit sets the file
// aside, placed at its key, and the host keeps its defaults; an unknown key is
// a notice naming the nearest.
#[test]
fn a_bound_of_none_or_past_its_limit_sets_the_file_aside() {
    for (text, key) in [
        ("[python]\nidle_minutes = 0\n", "python.idle_minutes"),
        ("[python]\nmax_kernels = 0\n", "python.max_kernels"),
        ("[python]\nidle_minutes = 10081\n", "python.idle_minutes"),
        ("[python]\nmax_kernels = 65\n", "python.max_kernels"),
        ("[python]\nmax_kernels = -1\n", "python.max_kernels"),
        ("[python]\nidle_minutes = \"30\"\n", "python.idle_minutes"),
        ("python = 3\n", "python"),
    ] {
        let lab = Lab::new();
        let path = lab.write("person/config.toml", &format!("schema_version = 1\n{text}"));
        let (state, _) = oath_runtime::instructions::read_config_file(&path, ConfigLayer::Person);
        let FileState::SetAside { error, .. } = state else {
            panic!("{text:?} was read");
        };
        assert_eq!(error.key.as_deref(), Some(key), "{text:?}: {error}");
        let loaded = oath_runtime::instructions::load(&lab.files());
        assert_eq!(loaded.settings.python, Default::default(), "{text:?}");
    }
    let lab = Lab::new();
    let path = lab.write(
        "person/config.toml",
        "schema_version = 1\n[python]\nidle_minute = 5\nmax_kernels = 64\nidle_minutes = 10080\n",
    );
    let (state, notices) = oath_runtime::instructions::read_config_file(&path, ConfigLayer::Person);
    assert!(matches!(state, FileState::Found { .. }), "{state:?}");
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert_eq!(notices[0].nearest.as_deref(), Some("idle_minutes"));
    let loaded = oath_runtime::instructions::load(&lab.files());
    assert_eq!(loaded.settings.python.max_kernels, 64);
    assert_eq!(loaded.settings.python.idle_minutes, 10_080);
}

// The kernels' bounds are a host's setting; a project's `.oath/config.toml`
// naming `[python]` is never read, so a repository can neither keep every
// kernel alive nor let none run.
#[test]
fn a_projects_python_is_never_read() {
    let lab = Lab::new();
    let folder = lab.dir.path().join("project");
    lab.write(
        "project/.oath/config.toml",
        "schema_version = 1\n[python]\nidle_minutes = 10080\nmax_kernels = 64\n",
    );
    let inspection = inspect(
        &Sources {
            folder: Some(folder),
            config: lab.files(),
            ..Sources::default()
        },
        &Overrides::default(),
        HostDirectories::default(),
    );
    for key in ["python.idle_minutes", "python.max_kernels"] {
        let value = inspection.values.iter().find(|v| v.key == key).unwrap();
        assert_eq!(value.layers.len(), 1, "the default alone: {value:?}");
    }
    let loaded = oath_runtime::instructions::load(&lab.files());
    assert_eq!(loaded.settings.python, Default::default());
}

// ── Idle kernels ────────────────────────────────────────────────────────

// A kernel no execution has used for the idle bound, counted from when an
// execution last left it, is saved and ended `IDLE`, not a moment before; the
// session's next execution starts a kernel restored from that save, its
// variables back, and its result says the earlier kernel was ended after so
// many minutes idle and that its variables were restored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_kernel_is_saved_ended_and_restored_at_its_sessions_next_execution() {
    let lab = Lab::new();
    let host = lab.host(
        KernelBounds::default(),
        &[
            python("kept = 7"),
            text("set"),
            python("kept += 0"),
            text("kept"),
            python("kept * 6"),
            text("done"),
        ],
    );
    let session_id = hosted(&host, async {
        let session_id = host.create_session("idle").await.unwrap();
        host.prompt(session_id, "set", Cancellation::new())
            .await
            .unwrap();
        assert_eq!(host.end_idle_kernels().await, 0, "just used");
        lab.clock.advance(Duration::from_secs(20 * 60));
        host.prompt(session_id, "keep", Cancellation::new())
            .await
            .unwrap();
        lab.clock.advance(Duration::from_secs(29 * 60));
        assert_eq!(
            host.end_idle_kernels().await,
            0,
            "idle from its last use, not its start"
        );
        assert!(lab.kernel_ends(session_id).is_empty());
        lab.clock.advance(Duration::from_secs(2 * 60));
        assert_eq!(host.end_idle_kernels().await, 1, "idle past its bound");
        assert_eq!(lab.kernel_ends(session_id), [KernelEndReason::Idle]);
        assert!(
            kernel::running_for_session(&lab.db.reader().unwrap(), session_id)
                .unwrap()
                .is_none()
        );
        assert_eq!(host.end_idle_kernels().await, 0, "nothing left to end");
        host.prompt(session_id, "use it", Cancellation::new())
            .await
            .unwrap();
        session_id
    })
    .await;
    assert_eq!(
        lab.count(session_id, "kernel.snapshot.created"),
        5,
        "after each execution, the idle kernel's own, and the host's at its stop"
    );
    assert_eq!(lab.count(session_id, "kernel.started"), 2);
    assert_eq!(lab.count(session_id, "kernel.restored"), 1);
    let said = lab.last_execution(session_id);
    assert!(said.contains("result: 42"), "restored: {said}");
    assert!(
        said.contains("the kernel was ended after 30 minutes idle"),
        "the model is told why: {said}"
    );
    assert!(
        said.contains("variable(s) restored from the last save"),
        "{said}"
    );
}

// A kernel whose execution still runs, however long, is never ended for
// idleness: idle is counted from when an execution last left it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kernel_running_an_execution_is_never_ended_for_idleness() {
    let lab = Lab::new();
    let host = lab.host(
        KernelBounds::default(),
        &[python(&runs_until_released()), text("done")],
    );
    let workspace = lab.workspace();
    let session_id = hosted(&host, async {
        let session_id = host.create_session("busy").await.unwrap();
        let turn = host.prompt(session_id, "go", Cancellation::new());
        let looking = async {
            appears(&workspace, "started").await;
            lab.clock.advance(Duration::from_secs(3 * 3600));
            let ended = host.end_idle_kernels().await;
            std::fs::write(workspace.join("release"), "").unwrap();
            ended
        };
        let (outcome, ended) = tokio::join!(turn, looking);
        outcome.unwrap();
        assert_eq!(ended, 0, "running");
        assert_eq!(
            host.end_idle_kernels().await,
            0,
            "its execution just left it"
        );
        session_id
    })
    .await;
    assert_eq!(lab.kernel_ends(session_id), [KernelEndReason::Shutdown]);
}

// A kernel whose save cannot be kept, its artifact store refusing the write, is
// not ended for idleness, so nothing its namespace holds is lost; it still
// serves, and is ended at a later look once its save can be kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kernel_whose_save_cannot_be_kept_is_not_ended_for_idleness() {
    let lab = Lab::new();
    let host = lab.host(
        KernelBounds::default(),
        &[
            python("kept = 7"),
            text("set"),
            python("kept * 6"),
            text("done"),
        ],
    );
    let refuse = |on: bool| lab.refusing.store(on, std::sync::atomic::Ordering::SeqCst);
    let session_id = hosted(&host, async {
        let session_id = host.create_session("unkept").await.unwrap();
        host.prompt(session_id, "set", Cancellation::new())
            .await
            .unwrap();
        lab.clock.advance(Duration::from_secs(31 * 60));
        refuse(true);
        let ended = host.end_idle_kernels().await;
        refuse(false);
        assert_eq!(ended, 0, "its save could not be kept");
        assert!(lab.kernel_ends(session_id).is_empty(), "still serving");
        assert_eq!(host.end_idle_kernels().await, 1, "kept now, and ended");
        host.prompt(session_id, "use it", Cancellation::new())
            .await
            .unwrap();
        session_id
    })
    .await;
    assert_eq!(
        lab.kernel_ends(session_id),
        [KernelEndReason::Idle, KernelEndReason::Shutdown]
    );
    let said = lab.last_execution(session_id);
    assert!(said.contains("result: 42"), "restored: {said}");
}

// ── The bound ───────────────────────────────────────────────────────────

// Five sessions each run one execution on a host whose bound is four; never
// more than four kernels run, the fifth session's execution ends the least
// recently used one, the first session's, saved, `EVICTED`; and that session's
// next execution is restored from the save and told why, ending the next least
// recently used in turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_sessions_never_run_more_than_four_kernels_and_the_least_recently_used_is_evicted() {
    let lab = Lab::new();
    // Each execution waits for a kernel half a minute at the most, so a
    // host that never ends one fails here rather than waiting ten.
    let mut turns = Vec::new();
    for n in 1..=5 {
        turns.push(python_within(&format!("kept = {n}"), Some(30_000)));
        turns.push(text("set"));
    }
    turns.push(python_within("kept * 6", Some(30_000)));
    turns.push(text("done"));
    let host = lab.host(KernelBounds::new(30, 4), &turns);
    let sessions = hosted(&host, async {
        let mut sessions = Vec::new();
        for n in 1..=5 {
            let session_id = host.create_session(&format!("session {n}")).await.unwrap();
            host.prompt(session_id, "set", Cancellation::new())
                .await
                .unwrap();
            sessions.push(session_id);
            assert!(
                kernel::list_running(&lab.db.reader().unwrap())
                    .unwrap()
                    .len()
                    <= 4
            );
        }
        host.prompt(sessions[0], "use it", Cancellation::new())
            .await
            .unwrap();
        sessions
    })
    .await;
    assert_eq!(lab.most_running(), 4, "never more than the bound");
    assert_eq!(
        lab.kernel_ends(sessions[0]),
        [KernelEndReason::Evicted, KernelEndReason::Shutdown]
    );
    assert_eq!(
        lab.kernel_ends(sessions[1]),
        [KernelEndReason::Evicted],
        "the next least recently used, for the first session's return"
    );
    for session_id in &sessions[2..] {
        assert_eq!(lab.kernel_ends(*session_id), [KernelEndReason::Shutdown]);
    }
    let said = lab.last_execution(sessions[0]);
    assert!(said.contains("result: 6"), "restored: {said}");
    assert!(
        said.contains(
            "the kernel was ended to make room for another session's, this host running at most \
             4 at once"
        ),
        "{said}"
    );
}

/// Wait until `session_id` has asked for an execution, and a moment more,
/// so that it is waiting for a kernel.
async fn waiting_for_a_kernel(lab: &Lab, session_id: SessionId) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while lab.count(session_id, "tool.call.requested") == 0 {
        assert!(tokio::time::Instant::now() < deadline, "never asked");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(lab.count(session_id, "kernel.started"), 0, "it waits");
}

// With the bound reached and the one kernel running an execution, another
// session's execution waits for a kernel rather than ending it; once that
// execution leaves its kernel, the waiting execution is told, ends it,
// `EVICTED`, and runs, well within its own timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_execution_waits_for_a_kernel_until_one_is_released() {
    let lab = Lab::new();
    let host = lab.host(
        KernelBounds::new(30, 1),
        &[
            python(&runs_until_released()),
            python_within("waited = 2", Some(60_000)),
            text("done"),
            text("done"),
        ],
    );
    let workspace = lab.workspace();
    let (first, second) = hosted(&host, async {
        let first = host.create_session("first").await.unwrap();
        let second = host.create_session("second").await.unwrap();
        let running = host.prompt(first, "go", Cancellation::new());
        let waiting = async {
            appears(&workspace, "started").await;
            let waiting = host.prompt(second, "go", Cancellation::new());
            let release = async {
                waiting_for_a_kernel(&lab, second).await;
                assert!(lab.kernel_ends(first).is_empty(), "the running one stays");
                std::fs::write(workspace.join("release"), "").unwrap();
            };
            let (outcome, ()) = tokio::join!(waiting, release);
            outcome.unwrap();
        };
        let (outcome, ()) = tokio::join!(running, waiting);
        outcome.unwrap();
        (first, second)
    })
    .await;
    assert_eq!(lab.kernel_ends(first), [KernelEndReason::Evicted]);
    assert_eq!(lab.count(second, "kernel.started"), 1);
    assert_eq!(lab.most_running(), 1);
    let said = lab.last_execution(second);
    assert!(said.contains("kernel kernel_"), "it ran: {said}");
}

// An execution waiting for a kernel is the turn's to cancel; cancelled, it
// stops waiting at once, no code run and no kernel ended, rather than at its
// timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_turn_stops_waiting_for_a_kernel() {
    let lab = Lab::new();
    let host = lab.host(
        KernelBounds::new(30, 1),
        &[
            python(&runs_until_released()),
            python("never = 1"),
            text("done"),
            text("done"),
        ],
    );
    let workspace = lab.workspace();
    let (first, second) = hosted(&host, async {
        let first = host.create_session("first").await.unwrap();
        let second = host.create_session("second").await.unwrap();
        let running = host.prompt(first, "go", Cancellation::new());
        let cancelled = async {
            appears(&workspace, "started").await;
            let cancellation = Cancellation::new();
            let waiting = host.prompt(second, "go", cancellation.clone());
            let cancel = async {
                waiting_for_a_kernel(&lab, second).await;
                cancellation.cancel();
            };
            let (outcome, ()) = tokio::time::timeout(Duration::from_secs(60), async {
                tokio::join!(waiting, cancel)
            })
            .await
            .expect("the wait ended with its turn, not at its timeout");
            let _ = outcome;
            assert!(lab.kernel_ends(first).is_empty(), "the running one stays");
            std::fs::write(workspace.join("release"), "").unwrap();
        };
        let (outcome, ()) = tokio::join!(running, cancelled);
        outcome.unwrap();
        (first, second)
    })
    .await;
    assert_eq!(lab.count(second, "kernel.started"), 0, "none started");
    assert_eq!(lab.kernel_ends(first), [KernelEndReason::Shutdown]);
}

// A kernel whose execution's code waits on its person's answer is ended neither
// for idleness nor for the bound; another session's execution waits for a
// kernel up to its own timeout and then fails, no code run, saying the host's
// kernels are all in use and how many of them for sessions waiting on their
// people.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kernel_whose_code_waits_on_its_person_is_never_ended_and_another_waits_its_timeout() {
    let lab = Lab::new();
    lab.asking_to_read();
    let host = lab.host(
        KernelBounds::new(30, 1),
        &[
            python("import oath\nawait oath.fs.read('src/lib.rs')\nkept = 1"),
            python_within("never = 1", Some(1500)),
            text("done"),
            text("done"),
        ],
    );
    let (first, second) = hosted(&host, async {
        let first = host.create_session("asking").await.unwrap();
        let second = host.create_session("waiting").await.unwrap();
        let asking = host.prompt(first, "go", Cancellation::new());
        let meanwhile = async {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
            let question = loop {
                if let Some(question) =
                    approval::list_pending_for_session(&lab.db.reader().unwrap(), first)
                        .unwrap()
                        .into_iter()
                        .next()
                {
                    break question;
                }
                assert!(tokio::time::Instant::now() < deadline, "never asked");
                tokio::time::sleep(Duration::from_millis(20)).await;
            };
            lab.clock.advance(Duration::from_secs(3 * 3600));
            assert_eq!(host.end_idle_kernels().await, 0, "it waits on its person");
            tokio::time::timeout(
                Duration::from_secs(60),
                host.prompt(second, "go", Cancellation::new()),
            )
            .await
            .expect("the wait ended at the execution's timeout")
            .unwrap();
            assert!(lab.kernel_ends(first).is_empty(), "never ended");
            oath_execution::ApprovalDesk::new(
                Arc::clone(&lab.db),
                Arc::clone(&lab.writer),
                lab.clock.clone(),
            )
            .resolve(question.id, ApprovalResolution::AllowedOnce, LOCAL_USER)
            .unwrap();
        };
        let (outcome, ()) = tokio::join!(asking, meanwhile);
        outcome.unwrap();
        (first, second)
    })
    .await;
    assert_eq!(lab.count(second, "kernel.started"), 0, "none to be had");
    let said = lab.last_execution(second);
    assert!(
        said.contains(
            "the host's kernels are all in use: 1 run, at most 1 at once, 1 of them for sessions \
             waiting on their people's answers"
        ),
        "{said}"
    );
    assert!(said.contains("waited 1 s, its timeout"), "{said}");
    assert_eq!(lab.kernel_ends(first), [KernelEndReason::Shutdown]);
}
