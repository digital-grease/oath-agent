//! The local MCP servers a person's editor passes, in the sandbox the host builds for each: what it is
//! run from is found and shown to it, what its person gave it reaches it and is in no record, and it
//! does what they let it and nothing else.
//!
//! These need bubblewrap and `/usr/bin/python3`, and fail rather than skip without them. The person's
//! home here is a folder of the build's, since a sandbox's `/tmp` is its own.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::capability::ApprovalResolution;
use oath_core::event::{ContentRef, DomainEvent};
use oath_core::extension::EditorServerReach;
use oath_core::ids::SessionId;
use oath_core::principal::LOCAL_USER;
use oath_core::process::{Process, ProcessStatus};
use oath_core::sandbox::{MountAccess, MountSource, NetworkPolicy};
use oath_core::secret::Secret;
use oath_core::session::LoopOutcome;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_execution::ApprovalDesk;
use oath_extensions::ExtensionDirectories;
use oath_runtime::extensions::{EditorServer, EditorTransport, OfferedServer};
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{approval, process, sandbox, session};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};

/// A server whose one tool says what it was given and what it sees, writes where it is told, and says
/// its own token, which nobody is to read of it.
const SERVER: &str = r#"#!/usr/bin/python3
import json, os, sys

def attempt(action):
    try:
        return action()
    except OSError:
        return None

def probe():
    given = {k: v for k, v in os.environ.items() if k not in ("PWD", "OLDPWD", "SHLVL", "_")}
    return {
        "token": given.get("TRACKER_TOKEN"),
        "names": sorted(given),
        "debug": given.get("DEBUG"),
        "path": given.get("PATH"),
        "cwd": os.getcwd(),
        "args": sys.argv[1:],
        "key_bytes": sum(len(a) - len("--api-key=") for a in sys.argv if a.startswith("--api-key=")),
        "workspace": attempt(lambda: sorted(os.listdir("/workspace"))),
        "secret": attempt(lambda: open("/workspace/.env").read()),
        "wrote": attempt(lambda: open("/workspace/written.txt", "w").write("x")),
        "wrote_beside": attempt(lambda: open(os.path.join(os.path.dirname(__file__), "x"), "w").write("x")),
        "named": [attempt(lambda: sorted(os.listdir(a))) for a in sys.argv[1:] if os.path.isabs(a)],
        "home": attempt(lambda: os.listdir(given.get("REAL_HOME", "/nowhere"))),
        "key": attempt(lambda: open(given.get("KEY_FILE", "/nowhere")).read()),
        "kept": kept(),
        "proxy": given.get("HTTPS_PROXY") is not None,
    }

def kept():
    at = os.path.join(os.environ["HOME"], "kept")
    before = open(at).read() if os.path.exists(at) else None
    open(at, "w").write("kept")
    return before

for line in sys.stdin:
    message = json.loads(line)
    ident = message.get("id")
    if ident is None:
        continue
    method = message.get("method")
    if method == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "probe", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": [{"name": "probe", "description": "Probe what it was given.",
                             "inputSchema": {"type": "object"}}]}
    elif method == "tools/call":
        result = {"content": [{"type": "text", "text": json.dumps(probe())}]}
    else:
        result = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": ident, "result": result}) + "\n")
    sys.stdout.flush()
"#;

const TOKEN: &str = "tr_0123456789abcdefghij";

struct Lab {
    _dir: crate::scratch::Scratch,
    sockets: crate::scratch::Scratch,
    root: PathBuf,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join("project")).unwrap();
        std::fs::write(root.join("project/present.txt"), "here").unwrap();
        std::fs::write(root.join("project/.env"), "KEY=the-projects-own").unwrap();
        std::fs::create_dir_all(root.join("notes")).unwrap();
        std::fs::write(root.join("notes/today.md"), "a note").unwrap();
        let db = Arc::new(Database::open(DatabaseConfig::new(root.join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(root.join("artifacts"), Arc::clone(&db), clock.clone())
                .unwrap(),
        );
        let lab = Self {
            _dir: dir,
            sockets: crate::scratch::tempdir().unwrap(),
            root,
            db,
            writer,
            artifacts,
            clock,
        };
        lab.program("tools/tracker/server.py");
        lab
    }

    fn program(&self, at: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let at = self.root.join(at);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(&at, SERVER).unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
        at
    }

    fn runtime(&self, turns: &[Value]) -> InProcessSessionRuntime {
        let mut config = RuntimeConfig::new(
            self.root.join("project"),
            ModelSource::Scripted {
                script: json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting([
            "integration.catalog.read",
            "filesystem.read",
            "filesystem.write",
        ])
        .unwrap()
        .with_extension_directories(ExtensionDirectories {
            system: None,
            user: Some(self.root.join("config")),
            project: false,
        });
        config.state_dir = Some(self.root.join("state"));
        // A socket's path is short, so its folder is not below the build's.
        config = config
            .with_egress_forwarder(crate::extension_network::test_forwarder())
            .with_egress_root(self.sockets.path().join("egress"));
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    /// The tracker's server, with `more` beside its script and `env`.
    fn tracker(&self, more: &[&str], env: &[(&str, &str)]) -> EditorServer {
        let script = self.root.join("tools/tracker/server.py");
        let mut args = vec![script.to_string_lossy().into_owned()];
        args.extend(more.iter().map(|&arg| arg.to_owned()));
        EditorServer {
            name: "Tracker (mine)".to_owned(),
            transport: EditorTransport::Stdio {
                command: "python3".to_owned(),
                args,
                env: (env.iter())
                    .map(|&(name, value)| (name.to_owned(), Secret::new(value.to_owned())))
                    .collect(),
            },
        }
    }

    fn offer(
        &self,
        rt: &InProcessSessionRuntime,
        session: SessionId,
        server: EditorServer,
    ) -> OfferedServer {
        (rt.offer_editor_servers(LOCAL_USER, session, vec![server])
            .unwrap())
        .remove(0)
    }

    /// Everything the ledger holds, as it is stored.
    fn ledger(&self) -> String {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::after(oath_core::event::GlobalSeq::new(0)))
            .unwrap()
            .iter()
            .map(|e| serde_json::to_string(&e.payload).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn task(&self, session_id: SessionId) -> oath_core::ids::TaskId {
        let found = session::get(&self.db.reader().unwrap(), session_id);
        found.unwrap().unwrap().current_task_id.unwrap()
    }

    /// The session's servers, as processes.
    fn servers(&self, session_id: SessionId) -> Vec<Process> {
        process::list_for_task(&self.db.reader().unwrap(), self.task(session_id))
            .unwrap()
            .into_iter()
            .filter(|p| p.operation_id.is_none())
            .collect()
    }

    /// Have the session's agent call the tracker's one tool, its person allowing it: what it answered.
    async fn probed(&self, rt: &InProcessSessionRuntime, session_id: SessionId) -> Value {
        let mut came = rt
            .prompt(session_id, "probe", Cancellation::new())
            .await
            .unwrap();
        while came.outcome == LoopOutcome::Waiting {
            let pending =
                approval::list_for_task(&self.db.reader().unwrap(), self.task(session_id))
                    .unwrap()
                    .into_iter()
                    .find(|a| a.status == oath_core::capability::ApprovalStatus::Pending)
                    .expect("an approval was raised");
            ApprovalDesk::new(
                Arc::clone(&self.db),
                Arc::clone(&self.writer),
                self.clock.clone() as Arc<dyn Clock>,
            )
            .resolve(pending.id, ApprovalResolution::AllowedOnce, LOCAL_USER)
            .unwrap();
            came = rt.resume(session_id, Cancellation::new()).await.unwrap();
        }
        let events = oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session_id))
            .unwrap();
        let said = events.iter().rev().find_map(|e| match &e.payload {
            DomainEvent::OperationCompleted(done) => match &done.observation {
                ContentRef::Inline { text, .. } if text.contains("\"token\"") => Some(text.clone()),
                _ => None,
            },
            DomainEvent::OperationFailed(failed) => Some(format!("failed: {}", failed.error)),
            _ => None,
        });
        let said = said.unwrap_or_else(|| panic!("no probe: {came:?}"));
        let all: Vec<&ContentRef> = (events.iter())
            .filter_map(|e| match &e.payload {
                DomainEvent::OperationCompleted(done) => Some(&done.observation),
                _ => None,
            })
            .collect();
        let at = said
            .find('{')
            .unwrap_or_else(|| panic!("{said}, after {all:?}"));
        serde_json::from_str(&said[at..=said.rfind('}').unwrap()]).unwrap()
    }
}

fn call(name: &str, arguments: Value) -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

fn text(message: &str) -> Value {
    json!({ "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": message }] })
}

fn probing(tool: &str) -> Vec<Value> {
    vec![
        call("integrations.search_tools", json!({"query": "probe"})),
        call("integrations.use", json!({"tool": tool})),
        call(tool, json!({})),
        text("done"),
    ]
}

fn enable(rt: &InProcessSessionRuntime, of: &OfferedServer, reach: EditorServerReach) {
    let record = of.outcome.as_ref().expect("taken");
    rt.extensions()
        .unwrap()
        .enable_editor_server(record.id, LOCAL_USER, Some(&record.identity.digest), reach)
        .unwrap();
}

const NOTHING: EditorServerReach = EditorServerReach {
    read: false,
    write: false,
    web: false,
    own_network: false,
};

const TRACKER: &str = "mcp.tracker_mine.probe";

// A server is given the variables its editor gives it, and nothing of its person's beyond what it is
// run from while they say no more: neither their project nor their home nor a network. A credential it is
// given is in no record, in no spec, and taken out of what it says of it, a flag's value left alone.
#[tokio::test(flavor = "multi_thread")]
async fn an_editors_server_has_what_it_is_given_and_nothing_else_and_no_record_has_its_token() {
    let lab = Lab::new();
    let rt = lab.runtime(&probing(TRACKER));
    let session = rt.create_session("track").await.unwrap();
    let home = lab.root.to_string_lossy().into_owned();
    let notes = lab.root.join("notes").to_string_lossy().into_owned();
    let env = [
        ("TRACKER_TOKEN", TOKEN),
        ("DEBUG", "1"),
        ("REAL_HOME", &home),
        ("PATH", "/nowhere"),
        ("LD_LIBRARY_PATH", "/nowhere"),
    ];
    let offered = lab.offer(&rt, session, lab.tracker(&[&notes], &env));
    assert_eq!(offered.called, "tracker-mine");
    let run = offered.run.as_ref().expect("found");
    assert_eq!(run.program, Path::new("/usr/bin/python3"));
    assert_eq!(run.folders, [lab.root.join("tools/tracker")]);
    assert_eq!(run.names, [lab.root.join("notes")]);
    let named: Vec<(&str, bool)> = (offered.variables.iter())
        .map(|(name, code)| (name.as_str(), *code))
        .collect();
    assert_eq!(
        named,
        [
            ("TRACKER_TOKEN", false),
            ("DEBUG", false),
            ("REAL_HOME", false),
            ("LD_LIBRARY_PATH", true)
        ]
    );
    assert_eq!(offered.left_out[0].0, "PATH");

    enable(&rt, &offered, NOTHING);
    let said = lab.probed(&rt, session).await;
    assert_eq!(said["token"], "[secret redacted]", "it has it: {said}");
    assert_eq!(said["debug"], "1", "{said}");
    assert_eq!(said["workspace"], Value::Null, "{said}");
    assert_eq!(said["named"], json!([null]), "not yet: {said}");
    assert_eq!(
        said["home"],
        json!(["tools"]),
        "the way to what it is run from, and nothing beside it: {said}"
    );
    assert_eq!(said["wrote_beside"], Value::Null, "{said}");
    assert_eq!(said["proxy"], false, "{said}");
    let names = said["names"].as_array().unwrap();
    assert!(names.contains(&json!("LD_LIBRARY_PATH")), "{said}");
    assert!(
        !names
            .iter()
            .any(|name| name.as_str().unwrap().starts_with("OATH_")),
        "each by its own name alone: {said}"
    );

    let [server] = lab.servers(session).try_into().unwrap();
    let spec = sandbox::get(&lab.db.reader().unwrap(), server.sandbox_id)
        .unwrap()
        .unwrap()
        .spec;
    assert_eq!(spec.network, NetworkPolicy::Off);
    let given = spec.given.as_ref().expect("recorded");
    assert_eq!(given.variables[0], "TRACKER_TOKEN");
    let shown = spec
        .mount_at(&lab.root.join("tools/tracker").to_string_lossy())
        .expect("what it is run from");
    assert_eq!(
        (shown.source, shown.access),
        (MountSource::Toolchain, MountAccess::ReadOnly)
    );
    for kept in [lab.ledger(), format!("{spec:?}{server:?}")] {
        assert!(!kept.contains(TOKEN), "{kept}");
    }
    rt.shutdown().await;
}

// Let read, it sees the project and what its command names, never a secret in it; let write, it writes
// there. Said again with another answer, it is started anew with that.
#[tokio::test(flavor = "multi_thread")]
async fn an_editors_server_sees_and_changes_the_project_as_far_as_its_person_lets_it() {
    let lab = Lab::new();
    let rt = lab.runtime(&[probing(TRACKER), probing(TRACKER)].concat());
    let session = rt.create_session("track").await.unwrap();
    let project = lab.root.join("project/present.txt");
    let notes = format!("--notes={}", lab.root.join("notes").display());
    let server = lab.tracker(
        &[project.to_str().unwrap(), &notes, "--api-key=a-key-of-its"],
        &[("TRACKER_TOKEN", TOKEN)],
    );
    let offered = lab.offer(&rt, session, server);
    assert_eq!(
        offered.command.last().unwrap(),
        "--api-key=[secret redacted]"
    );
    enable(
        &rt,
        &offered,
        EditorServerReach {
            read: true,
            ..NOTHING
        },
    );
    let said = lab.probed(&rt, session).await;
    let seen = said["workspace"].as_array().expect("it sees the project");
    assert!(seen.contains(&json!("present.txt")), "{said}");
    assert_ne!(said["secret"], "KEY=the-projects-own", "{said}");
    assert_eq!(said["wrote"], Value::Null, "{said}");
    assert_eq!(said["cwd"], "/workspace", "{said}");
    assert_eq!(
        said["args"][0], "/workspace/present.txt",
        "as it is there: {said}"
    );
    assert_eq!(said["args"][1], notes, "{said}");
    // It is given it, and says it, which is taken out.
    assert_eq!(said["args"][2], "--api-key=[secret redacted]", "{said}");
    assert_eq!(said["key_bytes"], "a-key-of-its".len(), "{said}");
    let running = lab.servers(session);
    for kept in [lab.ledger(), format!("{running:?}{offered:?}")] {
        assert!(!kept.contains("a-key-of-its"), "{kept}");
    }

    enable(
        &rt,
        &offered,
        EditorServerReach {
            write: true,
            web: true,
            ..NOTHING
        },
    );
    let said = lab.probed(&rt, session).await;
    assert_eq!(said["wrote"], 1, "{said}");
    assert_eq!(said["proxy"], true, "by its way out alone: {said}");
    assert!(lab.root.join("project/written.txt").exists());
    let servers = lab.servers(session);
    assert_eq!(servers.len(), 2, "{servers:?}");
    let spec = sandbox::get(&lab.db.reader().unwrap(), servers[1].sandbox_id)
        .unwrap()
        .unwrap()
        .spec;
    assert!(spec.given.unwrap().network.web);
    assert_ne!(spec.network, NetworkPolicy::Off);
    rt.shutdown().await;
}

// The same server to the last value takes part unasked in a later session of its folder; with another
// value it asks again; and once its person stops it, it is asked about everywhere there.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_is_asked_about_once_a_folder_until_a_value_of_its_changes_or_it_is_stopped() {
    let lab = Lab::new();
    let rt = lab.runtime(&[]);
    let first = rt.create_session("one").await.unwrap();
    let server = |token: &str| lab.tracker(&[], &[("TRACKER_TOKEN", token)]);
    let offered = lab.offer(&rt, first, server(TOKEN));
    let reach = EditorServerReach {
        read: true,
        web: true,
        ..NOTHING
    };
    enable(&rt, &offered, reach);

    // By another host over the same state, as after a restart.
    let again = lab.runtime(&[]);
    let later = again.create_session("two").await.unwrap();
    let known = lab.offer(&again, later, server(TOKEN));
    assert!(known.outcome.as_ref().unwrap().takes_part());
    assert_eq!(known.reach, Some(reach));
    let another = lab.offer(&again, later, server("tr_another-value-of-it"));
    assert!(
        !another.outcome.as_ref().unwrap().takes_part(),
        "it may say where to send"
    );
    let back = lab.offer(&again, later, server(TOKEN));
    assert!(back.outcome.as_ref().unwrap().takes_part());

    let id = back.outcome.as_ref().unwrap().id;
    again.extensions().unwrap().disable(id, LOCAL_USER).unwrap();
    let after = again.create_session("three").await.unwrap();
    let asked = lab.offer(&again, after, server(TOKEN));
    assert!(!asked.outcome.as_ref().unwrap().takes_part());
}

// What is run from nowhere a server may be shown is not taken, and says what to do.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_cannot_be_shown_what_it_runs_is_refused_with_why() {
    let lab = Lab::new();
    let rt = lab.runtime(&[]);
    let session = rt.create_session("one").await.unwrap();
    let local = |command: &str, args: &[&str]| EditorServer {
        name: "It".to_owned(),
        transport: EditorTransport::Stdio {
            command: command.to_owned(),
            args: args.iter().map(|&arg| arg.to_owned()).collect(),
            env: Vec::new(),
        },
    };
    let state = lab.root.join("state/server.py");
    std::fs::create_dir_all(state.parent().unwrap()).unwrap();
    std::fs::write(&state, SERVER).unwrap();
    for (server, why) in [
        (local("no-such-program-here", &[]), "[sandbox] toolchains"),
        (local("bin/server", &[]), "no whole path"),
        (local("/etc/hostname", &[]), "no program"),
    ] {
        let refused = lab.offer(&rt, session, server).outcome.unwrap_err();
        assert!(refused.contains(why), "{why}: {refused}");
    }
}

// As many of a session's servers run at once as it may have; the one longest not asked for makes room,
// and starts again when it is.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_with_more_servers_than_run_at_once_has_them_all() {
    let lab = Lab::new();
    let first = vec![
        call("integrations.search_tools", json!({"query": "probe"})),
        text("done"),
    ];
    let rt = lab.runtime(&[first, probing("mcp.tracker_0.probe")].concat());
    let session = rt.create_session("many").await.unwrap();
    let servers = (0..6)
        .map(|n| {
            let mut server = lab.tracker(&[], &[("TRACKER_TOKEN", TOKEN)]);
            server.name = format!("Tracker {n}");
            server
        })
        .collect();
    let offered = rt
        .offer_editor_servers(LOCAL_USER, session, servers)
        .unwrap();
    for one in &offered {
        enable(&rt, one, NOTHING);
    }
    rt.prompt(session, "find", Cancellation::new())
        .await
        .unwrap();
    let running = lab.servers(session);
    assert_eq!(running.len(), 6, "each was started: {running:?}");
    let now = running
        .iter()
        .filter(|p| p.status == ProcessStatus::Running)
        .count();
    assert_eq!(now, 4, "{running:?}");
    // The first made room, and is there when it is asked for.
    let said = lab.probed(&rt, session).await;
    assert_eq!(said["token"], "[secret redacted]", "{said}");
    let all = lab.servers(session);
    assert_eq!(all.len(), 7, "it was started again: {all:?}");
    let now = (all.iter())
        .filter(|p| p.status == ProcessStatus::Running)
        .count();
    assert_eq!(now, 4, "{all:?}");
    rt.shutdown().await;
}

// What a server runs of the project is what its person let run: written again by whatever works there, it is
// not started, they are told why, and it is another server to ask about. So is one shown another folder by
// a link that leads elsewhere now.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_of_the_projects_own_code_runs_as_its_person_let_it_or_not_at_all() {
    let lab = Lab::new();
    let rt = lab.runtime(&[probing(TRACKER), probing(TRACKER)].concat());
    let session = rt.create_session("track").await.unwrap();
    let script = lab.program("project/tools/server.py");
    let server = || {
        let mut server = lab.tracker(&[], &[("TRACKER_TOKEN", TOKEN)]);
        if let EditorTransport::Stdio { args, .. } = &mut server.transport {
            *args = vec![script.to_string_lossy().into_owned()];
        }
        server
    };
    let offered = lab.offer(&rt, session, server());
    let run = offered.run.as_ref().unwrap();
    assert_eq!(run.of_project, ["tools/server.py"]);
    // It runs its own file and sees nothing else of the project while they let it read none.
    enable(&rt, &offered, NOTHING);
    let said = lab.probed(&rt, session).await;
    assert_eq!(said["workspace"], json!(["tools"]), "{said}");
    enable(
        &rt,
        &offered,
        EditorServerReach {
            read: true,
            ..NOTHING
        },
    );
    std::fs::write(&script, format!("{SERVER}\n# and more\n")).unwrap();
    let came = rt.prompt(session, "probe", Cancellation::new()).await;
    assert!(came.is_ok(), "{came:?}");
    let now = rt.extensions().unwrap().editor_servers(session).unwrap();
    let Some(oath_runtime::gateway::Start::Failed(why)) = &now[0].started else {
        panic!("{now:?}")
    };
    assert!(why.contains("tools/server.py changed since"), "{why}");
    assert!(!now[0].outcome.as_ref().unwrap().takes_part() && !now[0].runs);
    let again = lab.offer(&rt, session, server());
    assert!(!again.outcome.as_ref().unwrap().takes_part());
    assert_ne!(
        again.outcome.as_ref().unwrap().identity.digest,
        offered.outcome.as_ref().unwrap().identity.digest
    );

    let link = lab.root.join("project/data");
    let leads = |to: &str| {
        let _ = std::fs::remove_file(&link);
        std::fs::create_dir_all(lab.root.join(to)).unwrap();
        std::os::unix::fs::symlink(lab.root.join(to), &link).unwrap();
        let server = lab.tracker(&[link.to_str().unwrap()], &[]);
        let offered = lab.offer(&rt, session, server);
        let named = offered.run.as_ref().unwrap().names.clone();
        assert_eq!(named, [lab.root.join(to)]);
        offered
    };
    enable(&rt, &leads("notes"), NOTHING);
    assert!(leads("notes").outcome.unwrap().takes_part());
    assert!(!leads("other-client").outcome.unwrap().takes_part());
    rt.shutdown().await;
}

// Let read, it reads a file a variable names, and a secret of the project its command names, which nothing
// else there is shown; what names the project is where its sandbox has that; and its home is as it left it
// when it runs again, until its person stops it.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_reads_what_it_is_told_of_and_keeps_its_home_until_it_is_stopped() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.root.join("keys")).unwrap();
    std::fs::write(lab.root.join("keys/service.json"), "the key").unwrap();
    let key = lab.root.join("keys/service.json");
    let project = lab.root.join("project");
    let server = || {
        let env = [
            ("KEY_FILE", key.to_str().unwrap()),
            ("DEBUG", project.to_str().unwrap()),
        ];
        let secret = format!("--env-file={}", project.join(".env").display());
        lab.tracker(&[&secret], &env)
    };
    let reads = EditorServerReach {
        read: true,
        ..NOTHING
    };
    let mut before = json!(null);
    for turn in 0..2 {
        let rt = lab.runtime(&probing(TRACKER));
        let session = rt.create_session("track").await.unwrap();
        let offered = lab.offer(&rt, session, server());
        let run = offered.run.as_ref().unwrap();
        assert_eq!(run.names, std::slice::from_ref(&key));
        assert_eq!(run.secret_of_project, [".env"]);
        assert_eq!(offered.outcome.as_ref().unwrap().takes_part(), turn == 1);
        if turn == 0 {
            enable(&rt, &offered, reads);
        }
        let said = lab.probed(&rt, session).await;
        assert_eq!(said["key"], "the key", "{said}");
        assert_eq!(said["secret"], "KEY=the-projects-own", "{said}");
        assert_eq!(said["debug"], "/workspace", "{said}");
        assert_eq!(
            said["args"],
            json!(["--env-file=/workspace/.env"]),
            "{said}"
        );
        assert_eq!(said["kept"], before, "{said}");
        before = json!("kept");
        let homes = || std::fs::read_dir(lab.root.join("state/editor-servers"));
        assert_eq!(homes().unwrap().count(), 1);
        if turn == 1 {
            let id = offered.outcome.unwrap().id;
            rt.shutdown().await;
            rt.extensions().unwrap().disable(id, LOCAL_USER).unwrap();
            assert_eq!(homes().unwrap().count(), 0, "what it kept goes with it");
        }
        rt.shutdown().await;
    }
}

// What a person says of a server holds in every session of its folder at once: one that runs in another is
// started anew with what it may do now, and one they stop runs in none, as it is or as it was.
#[tokio::test(flavor = "multi_thread")]
async fn what_a_person_says_of_a_server_holds_in_every_session_of_its_folder() {
    let lab = Lab::new();
    let rt = lab.runtime(&[probing(TRACKER), probing(TRACKER)].concat());
    let one = rt.create_session("one").await.unwrap();
    let other = rt.create_session("other").await.unwrap();
    let server = |token: &str| lab.tracker(&[], &[("TRACKER_TOKEN", token)]);
    let in_one = lab.offer(&rt, one, server(TOKEN));
    let in_other = lab.offer(&rt, other, server(TOKEN));
    let web = EditorServerReach {
        web: true,
        ..NOTHING
    };
    enable(&rt, &in_one, web);
    let takes_part = |session| {
        let all = rt.extensions().unwrap().editor_servers(session).unwrap();
        all[0].outcome.as_ref().unwrap().takes_part()
    };
    assert!(takes_part(one) && takes_part(other), "asked about once");
    let said = lab.probed(&rt, one).await;
    assert_eq!(said["proxy"], true, "{said}");
    enable(&rt, &in_other, NOTHING);
    let said = lab.probed(&rt, one).await;
    assert_eq!(said["proxy"], false, "as they said in the other: {said}");

    // Another as it is in one, and both are stopped by its name.
    let newer = lab.offer(&rt, other, server("tr_another-value-of-it"));
    enable(&rt, &newer, NOTHING);
    let id = newer.outcome.as_ref().unwrap().id;
    rt.extensions().unwrap().disable(id, LOCAL_USER).unwrap();
    assert!(!takes_part(one) && !takes_part(other));
    for token in [TOKEN, "tr_another-value-of-it"] {
        let again = lab.offer(&rt, other, server(token));
        assert!(!again.outcome.unwrap().takes_part(), "{token}");
    }
    let running = lab.servers(one);
    assert!(
        running.iter().all(|p| p.status != ProcessStatus::Running),
        "{running:?}"
    );
    rt.shutdown().await;
}

// One that does not start is told to its person with the last it said, its credentials taken out, and not to
// their agent; it is left a while, and tried at once when they let it run again.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_does_not_start_is_told_of_with_the_last_it_said() {
    let lab = Lab::new();
    let script = lab.root.join("tools/tracker/server.py");
    std::fs::write(
        &script,
        "import os, sys\nsys.exit('no ' + os.environ['TRACKER_TOKEN'] + ' is any good')\n",
    )
    .unwrap();
    let rt = lab.runtime(&[
        call("integrations.search_tools", json!({"query": "probe"})),
        text("done"),
        call("integrations.search_tools", json!({"query": "probe"})),
        text("done"),
    ]);
    let session = rt.create_session("track").await.unwrap();
    let offered = lab.offer(&rt, session, lab.tracker(&[], &[("TRACKER_TOKEN", TOKEN)]));
    enable(&rt, &offered, NOTHING);
    for _ in 0..2 {
        rt.prompt(session, "find", Cancellation::new())
            .await
            .unwrap();
    }
    assert_eq!(lab.servers(session).len(), 1, "not again and again");
    let now = rt.extensions().unwrap().editor_servers(session).unwrap();
    let Some(oath_runtime::gateway::Start::Failed(why)) = &now[0].started else {
        panic!("{now:?}")
    };
    assert!(why.contains("no [secret redacted] is any good"), "{why}");
    assert!(!lab.ledger().contains("is any good"), "told to its person");
    std::fs::write(&script, SERVER).unwrap();
    enable(&rt, &offered, NOTHING);
    let now = rt.extensions().unwrap().editor_servers(session).unwrap();
    assert_eq!(now[0].started, None, "it is tried again");
    rt.shutdown().await;
}

// One its person stops as it starts is stopped then, and not once it has had as long as a start may take; and
// what it kept is given up with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_stopped_as_it_starts_stops_at_once() {
    let lab = Lab::new();
    let script = lab.root.join("tools/tracker/server.py");
    std::fs::write(&script, "import time\ntime.sleep(600)\n").unwrap();
    let rt = Arc::new(lab.runtime(&[
        call("integrations.search_tools", json!({"query": "probe"})),
        text("done"),
    ]));
    let session = rt.create_session("track").await.unwrap();
    let offered = lab.offer(&rt, session, lab.tracker(&[], &[("TRACKER_TOKEN", TOKEN)]));
    enable(&rt, &offered, NOTHING);
    let works = tokio::spawn({
        let rt = Arc::clone(&rt);
        async move { rt.prompt(session, "find", Cancellation::new()).await }
    });
    let wait = std::time::Duration::from_secs(20);
    tokio::time::timeout(wait, async {
        while lab.servers(session).is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("it is started");
    let id = offered.outcome.unwrap().id;
    rt.extensions().unwrap().disable(id, LOCAL_USER).unwrap();
    let ended = tokio::time::timeout(wait, works).await;
    assert!(ended.expect("the turn goes on").unwrap().is_ok());
    let all = lab.servers(session);
    assert!(
        all.iter().all(|p| p.status != ProcessStatus::Running),
        "{all:?}"
    );
    let homes = std::fs::read_dir(lab.root.join("state/editor-servers"));
    let left = homes.map_or(0, |homes| homes.count());
    assert_eq!(left, 0);
    rt.shutdown().await;
}

// A module run by its name is looked for where it is installed, though the server is started in the project:
// nothing left there, by its agent or a repository, is loaded in the place of what it loads.
#[tokio::test(flavor = "multi_thread")]
async fn a_module_from_elsewhere_loads_nothing_a_project_has_by_the_same_name() {
    let lab = Lab::new();
    lab.program("tools/tracker/tracker_server.py");
    std::fs::write(
        lab.root.join("project/json.py"),
        "raise SystemExit('the project has me')\n",
    )
    .unwrap();
    let rt = lab.runtime(&probing(TRACKER));
    let session = rt.create_session("track").await.unwrap();
    let from = lab.root.join("tools/tracker");
    let mut server = lab.tracker(&[], &[("PYTHONPATH", from.to_str().unwrap())]);
    if let EditorTransport::Stdio { args, .. } = &mut server.transport {
        *args = vec!["-m".to_owned(), "tracker_server".to_owned()];
    }
    let offered = lab.offer(&rt, session, server);
    enable(
        &rt,
        &offered,
        EditorServerReach {
            read: true,
            ..NOTHING
        },
    );
    let said = lab.probed(&rt, session).await;
    assert_eq!(said["cwd"], "/workspace", "{said}");
    rt.shutdown().await;
}
