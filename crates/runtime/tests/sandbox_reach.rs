//! The syscall filter's reach, and the cgroup's, through the host's own
//! paths.
//!
//! Each class of call the filter denies is denied from a shell, from Python in
//! the session's kernel, from an executable skill, from a local MCP server and
//! from a child agent's process. Each surface runs the one probe every suite
//! shares (`oath_execution::sandbox::filter_probe`), reached as a session
//! reaches it: the scripted model's `exec`, `python.execute`, a skill's export,
//! an MCP server's tool, and a child's `exec`. Its report is read back from
//! what the host recorded, and must be exactly the table derived from the
//! filter's own list, so a class added to the filter is checked from every
//! surface by construction, and a surface that launched its process some other
//! way, unfiltered, would answer otherwise. The design says which removal each
//! catches.
//!
//! An `exec`, a background process, a kernel, a skill and a local MCP server
//! are each looked at from the host while they run: every process of the
//! sandbox but bubblewrap's own under exactly one filter (`Seccomp: 2`,
//! `Seccomp_filters: 1`), in the cgroup `sandbox-<id>` in this host's subtree
//! with the limits its recorded spec names, and its record and
//! `process.started` naming the filter applied. A runtime plugin is looked at
//! the same way in `plugin_host.rs`, with [`assert_confined`].
//!
//! **These need bubblewrap, a delegated cgroup, `/usr/bin/python3`, `uv`
//! and the managed runtime, and fail rather than skip without them**, as
//! every sandbox suite does: a host that cannot confine code cannot report
//! that it does.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oath_core::event::{ContentRef, DomainEvent, EventEnvelope, GlobalSeq};
use oath_core::ids::SessionId;
use oath_core::principal::LOCAL_USER;
use oath_core::process::Process;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_execution::ApprovalDesk;
use oath_execution::sandbox::SYSCALL_FILTER;
use oath_execution::sandbox::cgroup::{HostSubtree, sandbox_cgroup_name};
use oath_execution::sandbox::filter_probe;
use oath_extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{approval, process, sandbox};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};

/// The file whose appearance in the workspace lets a held probe end.
const RELEASE: &str = "go";

/// A local MCP server with one tool, `probe`, answering the shared probe's
/// report.
fn server() -> String {
    format!(
        r#"{source}
import json, sys
for line in sys.stdin:
    message = json.loads(line)
    ident = message.get("id")
    if ident is None:
        continue
    method = message.get("method")
    if method == "initialize":
        result = {{"protocolVersion": "2025-06-18", "capabilities": {{"tools": {{}}}},
                  "serverInfo": {{"name": "prober", "version": "1"}}}}
    elif method == "tools/list":
        result = {{"tools": [{{"name": "probe", "description": "Probe the sandbox.",
                              "inputSchema": {{"type": "object"}}}}]}}
    elif method == "tools/call":
        result = {{"content": [{{"type": "text", "text": oath_filter_probe()}}]}}
    else:
        result = {{}}
    sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": ident, "result": result}}) + "\n")
    sys.stdout.flush()
"#,
        source = filter_probe::source()
    )
}

/// An executable skill whose export `probe` answers the shared probe's
/// report, after waiting for `release` when it names one.
fn skill_code() -> String {
    format!(
        r#"{source}
import os, time

async def probe(release=None):
    report = oath_filter_probe()
    if release:
        for _ in range(3000):
            if os.path.exists(release):
                break
            time.sleep(0.02)
    return {{"report": report}}
"#,
        source = filter_probe::source()
    )
}

fn python_data() -> PathBuf {
    let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
    oath_runtime::python::install(&data)
        .expect("the managed Python runtime provisions (needs uv, and the network once)");
    data
}

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

struct Lab {
    _dir: crate::scratch::Scratch,
    root: PathBuf,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    /// A lab whose person has configured the probing MCP server and
    /// installed the probing skill.
    fn new() -> Self {
        assert!(
            Path::new("/usr/bin/python3").exists(),
            "these tests probe with /usr/bin/python3, and fail rather than skip without it"
        );
        let dir = crate::scratch::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join("workspace/src")).unwrap();
        std::fs::write(root.join("workspace/src/lib.rs"), "pub fn add() {}\n").unwrap();
        write(&root.join("servers/prober/server.py"), &server());
        write(
            &root.join("config/integrations/prober.toml"),
            &format!(
                "schema_version = 1\ntransport = \"stdio\"\n\
                 command = [\"/usr/bin/python3\", \"{}\"]\ndirectory = \"{}\"\n\
                 read = [\"probe\"]\n",
                root.join("servers/prober/server.py").display(),
                root.join("servers/prober").display(),
            ),
        );
        let skill = root.join("config/skills/prober");
        write(
            &skill.join("SKILL.md"),
            "---\nname: prober\ndescription: Probe the sandbox.\n---\nUse it.\n",
        );
        write(
            &skill.join("skill.toml"),
            "schema_version = 1\nname = \"prober\"\nversion = \"1.0.0\"\npublisher = \
             \"acme\"\n[runtime]\nlanguage = \"python\"\n[[exports]]\nname = \"probe\"\n\
             entrypoint = \"prober:probe\"\ndescription = \"Probe the sandbox.\"\n\
             input_schema = \"in.json\"\noutput_schema = \"out.json\"\n\
             capability_ceiling = [\"filesystem.read\"]\n",
        );
        write(
            &skill.join("requirements.txt"),
            "# the standard library only\n",
        );
        write(&skill.join("prober.py"), &skill_code());
        write(&skill.join("in.json"), r#"{"type": "object"}"#);
        write(&skill.join("out.json"), r#"{"type": "object"}"#);

        let db = Arc::new(Database::open(DatabaseConfig::new(root.join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(root.join("artifacts"), Arc::clone(&db), clock.clone())
                .unwrap(),
        );
        let lab = Self {
            _dir: dir,
            root,
            db,
            writer,
            artifacts,
            clock,
        };
        oath_runtime::extensions::install_extension(
            &lab.db,
            &lab.writer,
            lab.clock.as_ref(),
            &python_data(),
            &lab.directories(),
            &skill,
            LOCAL_USER,
        )
        .unwrap();
        lab
    }

    fn workspace(&self) -> PathBuf {
        self.root.join("workspace")
    }

    fn directories(&self) -> ExtensionDirectories {
        ExtensionDirectories {
            system: None,
            user: Some(self.root.join("config")),
            project: false,
        }
    }

    /// A host over this lab, driven by `turns`, holding every tool's
    /// capability and those that reach the catalog and invoke a skill.
    fn host(&self, turns: &[Value]) -> InProcessSessionRuntime {
        let mut grants = tool_capabilities();
        grants.extend(["integration.catalog.read", "integration.skill.invoke"]);
        let config = RuntimeConfig::new(
            self.workspace(),
            ModelSource::Scripted {
                script: json!({ "turns": turns, "structured_output": true }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(grants)
        .unwrap()
        .with_python(python_data())
        .with_extension_directories(self.directories())
        .with_state_dir(self.root.join("state"));
        let host = InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap();
        assert!(
            host.extension_notices().is_empty(),
            "{:?}",
            host.extension_notices()
        );
        host
    }

    fn events(&self, session: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap()
    }

    /// What each call of `tool` returned, or why it failed, in order.
    fn observed(&self, session: SessionId, tool: &str) -> Vec<(bool, String)> {
        let events = self.events(session);
        events
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
                _ => None,
            })
            .filter_map(|operation| {
                events.iter().find_map(|e| match &e.payload {
                    DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                        Some((true, self.text(&c.observation)))
                    }
                    payload => payload
                        .operation_ending()
                        .filter(|(id, _, _)| *id == operation)
                        .map(|(_, _, error)| (false, error.to_owned())),
                })
            })
            .collect()
    }

    /// The text `content` holds, inline or in its artifact.
    fn text(&self, content: &ContentRef) -> String {
        match content {
            ContentRef::Inline { text, .. } => text.clone(),
            ContentRef::Artifact { artifact_id, .. } => {
                String::from_utf8(self.artifacts.get(*artifact_id).unwrap()).unwrap()
            }
        }
    }

    /// The probe's report in what the last call of `tool` returned, which
    /// must have succeeded.
    fn report(&self, session: SessionId, tool: &str) -> std::collections::BTreeMap<String, i64> {
        let (ok, said) = self
            .observed(session, tool)
            .pop()
            .unwrap_or_else(|| panic!("{tool} was never called"));
        assert!(ok, "{tool}: {said}");
        // An execution's output past its preview is shown by its last part
        // and kept whole in the artifact the observation names.
        let whole = said
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
            .find_map(|word| word.parse::<oath_core::ids::ArtifactId>().ok())
            .and_then(|id| self.artifacts.get(id).ok())
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
        filter_probe::parse(whole.as_deref().unwrap_or(&said))
            .unwrap_or_else(|| panic!("no report from {tool}: {said}"))
    }

    /// Answer the one question the session raised, allowing it once.
    fn allow(&self, session: SessionId) {
        let pending = approval::list_pending_for_session(&self.db.reader().unwrap(), session)
            .unwrap()
            .pop()
            .expect("a question was raised");
        ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            self.clock.clone() as Arc<dyn Clock>,
        )
        .resolve(
            pending.id,
            oath_core::capability::ApprovalResolution::AllowedOnce,
            LOCAL_USER,
        )
        .unwrap();
    }

    /// The one running process whose command line holds `marker`, once
    /// there is one.
    async fn running(&self, marker: &str) -> Process {
        let found = || {
            let mut running: Vec<Process> = process::list_unended(&self.db.reader().unwrap())
                .unwrap()
                .into_iter()
                .filter(|p| {
                    std::iter::once(&p.command.program)
                        .chain(&p.command.args)
                        .any(|part| part.contains(marker))
                })
                .collect();
            assert!(running.len() <= 1, "{running:?}");
            running.pop()
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(process) = found() {
                return process;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no process holding {marker} ever ran"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn release(&self) {
        std::fs::write(self.workspace().join(RELEASE), "").unwrap();
    }
}

/// Assert what of a running `process`: its sandbox's every process but
/// bubblewrap's own under exactly one filter, in the cgroup `sandbox-<id>` of
/// this host's subtree with the limits its recorded spec names, and its record
/// and `process.started` naming the filter applied. Its processes are looked at
/// once its launch has settled ([`settled`]).
pub(crate) async fn assert_confined(db: &Database, writer: &EventWriter, process: &Process) {
    let reader = db.reader().unwrap();
    let spec = sandbox::get(&reader, process.sandbox_id)
        .unwrap()
        .expect("its sandbox is recorded")
        .spec;
    let subtree = HostSubtree::host().expect("this host has a delegated cgroup subtree");
    let cgroup = subtree
        .sandboxes()
        .join(sandbox_cgroup_name(process.sandbox_id));
    assert!(
        cgroup.is_dir(),
        "{} is not a cgroup of this host's",
        cgroup.display()
    );
    let read = |file: &str| {
        std::fs::read_to_string(cgroup.join(file))
            .unwrap()
            .trim()
            .to_owned()
    };
    let limits = spec.limits;
    assert_eq!(
        read("memory.max"),
        limits.memory_max_bytes.unwrap().to_string()
    );
    assert_eq!(
        read("memory.swap.max"),
        limits.memory_swap_max_bytes.unwrap().to_string()
    );
    assert_eq!(read("memory.oom.group"), "1");
    assert_eq!(read("pids.max"), limits.tasks_max.unwrap().to_string());
    assert_eq!(read("cpu.weight"), limits.cpu_weight.unwrap().to_string());

    let mut filtered = Vec::new();
    for (pid, status) in settled(&cgroup).await {
        let field = |name: &str| field(&status, name);
        if field("Name") == "bwrap" {
            continue;
        }
        assert_eq!(
            (field("Seccomp"), field("Seccomp_filters")),
            ("2".to_owned(), "1".to_owned()),
            "{pid} ({}) is not under exactly one filter",
            field("Name")
        );
        filtered.push(field("Name"));
    }
    assert!(!filtered.is_empty(), "nothing but bubblewrap in {cgroup:?}");

    assert_eq!(process.applied_syscall_filter, Some(SYSCALL_FILTER));
    let started = oath_store::SqliteEventStore::from_writer(writer)
        .read(&EventQuery::after(GlobalSeq::new(0)))
        .unwrap()
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::ProcessStarted(s) if s.process_id == process.id => Some(s),
            _ => None,
        })
        .expect("its process.started");
    assert_eq!(started.applied_syscall_filter, Some(SYSCALL_FILTER));
}

/// A field of a `/proc/<pid>/status` text.
fn field(status: &str, name: &str) -> String {
    status
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
        .map(|v| v.trim().to_owned())
        .unwrap_or_default()
}

/// The processes in the sandbox cgroup `cgroup`, each with its
/// `/proc/<pid>/status`, once the launch has settled, waited for for at
/// most twenty seconds.
///
/// A process is recorded running once it is spawned, and the launch goes on
/// from there: the launcher is the trampoline, a shell outside the filter,
/// until it becomes bubblewrap, and the command is bubblewrap's fork until
/// it is exec'd, under the filter. Under load the test can look between
/// the two, finding the trampoline unfiltered or nothing but bubblewrap.
/// Settled is the launcher, the one process whose parent is outside the
/// cgroup, named `bwrap`, and some process not named `bwrap`: from then on
/// every process but bubblewrap's own is one exec'd under the filter.
async fn settled(cgroup: &Path) -> Vec<(String, String)> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let procs = std::fs::read_to_string(cgroup.join("cgroup.procs")).unwrap();
        let listed: Vec<(String, String)> = procs
            .split_whitespace()
            .filter_map(|pid| {
                // A process may end between the listing and the reading.
                let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
                Some((pid.to_owned(), status))
            })
            .collect();
        let pids: Vec<&str> = listed.iter().map(|(pid, _)| pid.as_str()).collect();
        let launcher_is_bubblewrap = listed.iter().any(|(_, status)| {
            !pids.contains(&field(status, "PPid").as_str()) && field(status, "Name") == "bwrap"
        });
        let command_execd = listed
            .iter()
            .any(|(_, status)| field(status, "Name") != "bwrap");
        if launcher_is_bubblewrap && command_execd {
            return listed;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the launch in {cgroup:?} never settled: {:?}",
            listed
                .iter()
                .map(|(pid, status)| format!("{pid} {}", field(status, "Name")))
                .collect::<Vec<_>>()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn text(message: &str) -> Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn call(name: &str, arguments: Value) -> Value {
    json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [{
            "kind": "TOOL_CALL",
            "call_id": "1",
            "name": name,
            "arguments": arguments.to_string()
        }]
    })
}

/// A shell running `script` with the system's Python, as a person's
/// command would: the shell stays, its child the probe.
fn shell(script: &str) -> Value {
    json!([
        "/bin/sh",
        "-c",
        "/usr/bin/python3 -I -c \"$1\"",
        "sh",
        script
    ])
}

// From a shell. The root's `exec` runs a shell that runs the probe, held until
// the test has looked at it from the host: filtered, bounded and recorded so;
// then every denied class answered as the filter answers it.
#[tokio::test(flavor = "multi_thread")]
async fn each_denied_class_is_denied_from_a_shell_whose_exec_runs_filtered_and_bounded() {
    let lab = Lab::new();
    let host = lab.host(&[
        call(
            "exec",
            json!({ "argv": shell(&filter_probe::held_script(RELEASE)), "timeout_ms": 120_000 }),
        ),
        text("probed"),
    ]);
    let session = host.create_session("probe").await.unwrap();
    let watch = async {
        let exec = lab.running("oath_filter_probe").await;
        assert_eq!(exec.command.program, "/bin/sh");
        assert_confined(&lab.db, &lab.writer, &exec).await;
        lab.release();
    };
    let (outcome, ()) = tokio::join!(host.prompt(session, "probe", Cancellation::new()), watch);
    outcome.unwrap();
    assert_eq!(lab.report(session, "exec"), filter_probe::expected());
    host.shutdown().await;
}

// From Python. The probe runs in the session's kernel, through `python.execute`
// as the model reaches it; the kernel, still running after, is filtered,
// bounded and recorded so.
#[tokio::test(flavor = "multi_thread")]
async fn each_denied_class_is_denied_from_python_in_a_kernel_running_filtered_and_bounded() {
    let lab = Lab::new();
    let host = lab.host(&[
        call("python.execute", json!({ "code": filter_probe::script() })),
        text("probed"),
    ]);
    let session = host.create_session("probe").await.unwrap();
    host.prompt(session, "probe", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        lab.report(session, "python.execute"),
        filter_probe::expected()
    );
    let kernel = lab.running("oath_kernel").await;
    assert_confined(&lab.db, &lab.writer, &kernel).await;
    host.shutdown().await;
}

// From an executable skill. Its own code runs the probe in its runner's
// sandbox, held until the test has looked at the runner from the host, and
// returns the report.
#[tokio::test(flavor = "multi_thread")]
async fn each_denied_class_is_denied_from_an_executable_skill_running_filtered_and_bounded() {
    let lab = Lab::new();
    let host = lab.host(&[
        call("integrations.use", json!({ "tool": "skill.prober.probe" })),
        call("skill.prober.probe", json!({ "release": RELEASE })),
        text("probed"),
    ]);
    let session = host.create_session("probe").await.unwrap();
    let watch = async {
        let runner = lab.running("oath.skill_runner").await;
        assert_confined(&lab.db, &lab.writer, &runner).await;
        lab.release();
    };
    let (outcome, ()) = tokio::join!(host.prompt(session, "probe", Cancellation::new()), watch);
    outcome.unwrap();
    assert_eq!(
        lab.report(session, "skill.prober.probe"),
        filter_probe::expected()
    );
    host.shutdown().await;
}

// From a local MCP server. Its tool, called as the model calls it once a person
// allows it, answers the probe's report from inside the server's sandbox; the
// server, still running after, is filtered, bounded and recorded so.
#[tokio::test(flavor = "multi_thread")]
async fn each_denied_class_is_denied_from_a_local_mcp_server_running_filtered_and_bounded() {
    let lab = Lab::new();
    let host = lab.host(&[
        call("integrations.search_tools", json!({ "query": "probe" })),
        call("integrations.use", json!({ "tool": "mcp.prober.probe" })),
        call("mcp.prober.probe", json!({})),
        text("probed"),
    ]);
    let session = host.create_session("probe").await.unwrap();
    host.prompt(session, "probe", Cancellation::new())
        .await
        .unwrap();
    lab.allow(session);
    host.resume(session, Cancellation::new()).await.unwrap();
    assert_eq!(
        lab.report(session, "mcp.prober.probe"),
        filter_probe::expected()
    );
    let server = lab.running("server.py").await;
    assert_confined(&lab.db, &lab.writer, &server).await;
    host.shutdown().await;
}

// From a child. An implementer's `exec`, in its own view's sandbox, answers as
// its parent's would.
#[tokio::test(flavor = "multi_thread")]
async fn each_denied_class_is_denied_from_a_child_agents_process() {
    let lab = Lab::new();
    let host = lab.host(&[
        call(
            "agents.delegate",
            json!({ "profile": "implementer", "objective": "probe the sandbox",
                    "budget": { "max_calls": 2 } }),
        ),
        call("agents.join", json!({})),
        // The child's two calls.
        call(
            "exec",
            json!({ "argv": shell(&filter_probe::script()), "timeout_ms": 120_000 }),
        ),
        text("probed"),
        // The root's last.
        text("the child probed"),
    ]);
    let session = host.create_session("probe").await.unwrap();
    host.prompt(session, "probe", Cancellation::new())
        .await
        .unwrap();
    let root = oath_store::repository::session::get(&lab.db.reader().unwrap(), session)
        .unwrap()
        .unwrap()
        .root_agent_id
        .unwrap();
    let child = oath_store::repository::agent::list_children(&lab.db.reader().unwrap(), root)
        .unwrap()
        .pop()
        .expect("a child");
    let ran_by_child = lab.events(session).iter().any(|e| {
        matches!(&e.payload, DomainEvent::ToolCallRequested(r)
            if r.tool_name == "exec" && e.agent_id == Some(child.id))
    });
    assert!(ran_by_child, "the child ran the probe");
    assert_eq!(lab.report(session, "exec"), filter_probe::expected());
    host.shutdown().await;
}

// A background process, started by `process.start` and running past the turn
// that started it, is filtered, bounded and recorded so.
#[tokio::test(flavor = "multi_thread")]
async fn a_background_process_runs_filtered_and_bounded_and_its_record_says_so() {
    let lab = Lab::new();
    let host = lab.host(&[
        call(
            "process.start",
            json!({ "argv": shell(&filter_probe::held_script(RELEASE)) }),
        ),
        text("started"),
    ]);
    let session = host.create_session("probe").await.unwrap();
    host.prompt(session, "start it", Cancellation::new())
        .await
        .unwrap();
    let background = lab.running("oath_filter_probe").await;
    assert!(background.operation_id.is_some(), "started by an operation");
    assert_confined(&lab.db, &lab.writer, &background).await;
    lab.release();
    host.shutdown().await;
}
