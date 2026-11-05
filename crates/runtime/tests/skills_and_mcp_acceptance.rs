//! The skills and MCP acceptance criteria, each proved through real sessions driven
//! by the scripted model:
//!
//! 1. a 100-tool MCP catalog does not inject 100 schemas;
//! 2. a local MCP server is sandboxed;
//! 3. an executable skill cannot exceed its caller's grant.
//!
//! Each is read back from what the host recorded: the fragments and budget
//! of each model call's manifest, the operations and their outcomes, the
//! server's process and its sandbox's spec, the grants an invocation held,
//! and the workspace's files. The server is local and the skill depends on
//! nothing, so neither needs the network; both need bubblewrap, the skill
//! `uv` and the managed runtime, and the tests fail rather than skip without
//! them.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::capability::{ApprovalResolution, GrantStatus, GrantSubject};
use oath_core::context::FragmentKind;
use oath_core::event::{ContentRef, DomainEvent, EventEnvelope};
use oath_core::ids::SessionId;
use oath_core::principal::LOCAL_USER;
use oath_core::process::ProcessLifecycleClass;
use oath_core::sandbox::{MountAccess, MountSource, NetworkPolicy};
use oath_core::session::LoopOutcome;
use oath_core::time::{Clock, FixedClock, Timestamp};
use oath_execution::ApprovalDesk;
use oath_extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{approval, grant, inference, process, sandbox, session};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};

/// How many tools the server lists: number.
const TOOLS: usize = 100;

/// A local tools-only MCP server listing [`TOOLS`] tools. Every schema
/// carries a property whose name no other text has, so a schema in a model's
/// context would be seen; `probe` reports what its sandbox lets it do.
const SERVER: &str = r#"
import json, os, socket, sys
port = int(sys.argv[1])

def schema(i):
    return {"type": "object", "properties": {
        "schema_marker_%03d" % i: {"type": "string",
            "description": "A parameter only this tool's schema describes, at length, so that "
                           "a hundred of them would be thousands of tokens in any context."}}}

tools = [{"name": "probe", "description": "Probe the sandbox.", "inputSchema": schema(0)}]
tools += [{"name": "tool_%03d" % i, "description": "Tool number %d of the catalog." % i,
           "inputSchema": schema(i)} for i in range(1, 100)]

def probe():
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
        network = True
    except OSError:
        network = False
    return {"network": network, "workspace": os.path.isdir("/workspace")}

for line in sys.stdin:
    message = json.loads(line)
    ident = message.get("id")
    if ident is None:
        continue
    method = message.get("method")
    if method == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "big", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": tools}
    elif method == "tools/call":
        result = {"content": [{"type": "text", "text": json.dumps(probe())}]}
    else:
        result = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": ident, "result": result}) + "\n")
    sys.stdout.flush()
"#;

/// An executable skill whose two exports write a note through the host: one
/// whose ceiling allows creating a file, one whose ceiling does not.
const SKILL_CODE: &str = r#"
import oath

async def note(path):
    await oath.fs.patch(path=path, operations=[{"op": "CREATE_FILE", "content": "noted\n"}])
    return {"written": path}
"#;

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
    _listener: std::net::TcpListener,
}

impl Lab {
    /// A lab whose person has configured the 100-tool server and installed
    /// the skill.
    fn new() -> Self {
        assert!(Path::new("/usr/bin/python3").exists());
        let dir = crate::scratch::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join("workspace")).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        write(&root.join("servers/big/server.py"), SERVER);
        write(
            &root.join("config/integrations/big.toml"),
            &format!(
                "schema_version = 1\ntransport = \"stdio\"\n\
                 command = [\"/usr/bin/python3\", \"{}\", \"{port}\"]\ndirectory = \"{}\"\n\
                 read = [\"probe\"]\n",
                root.join("servers/big/server.py").display(),
                root.join("servers/big").display(),
            ),
        );
        let skill = root.join("config/skills/notary");
        write(
            &skill.join("SKILL.md"),
            "---\nname: notary\ndescription: Write notes.\n---\nUse it.\n",
        );
        let export = |name: &str, ceiling: &str| {
            format!(
                "[[exports]]\nname = \"{name}\"\nentrypoint = \"notary:note\"\n\
                 description = \"Write a note.\"\ninput_schema = \"in.json\"\n\
                 output_schema = \"out.json\"\ncapability_ceiling = [{ceiling}]\n"
            )
        };
        write(
            &skill.join("skill.toml"),
            &format!(
                "schema_version = 1\nname = \"notary\"\nversion = \"1.0.0\"\npublisher = \
                 \"acme\"\n[runtime]\nlanguage = \"python\"\n{}{}",
                export("within", "\"filesystem.read\", \"filesystem.create\""),
                export("beyond", "\"filesystem.read\""),
            ),
        );
        write(
            &skill.join("requirements.txt"),
            "# the standard library only\n",
        );
        write(&skill.join("notary.py"), SKILL_CODE);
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
            _listener: listener,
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

    fn directories(&self) -> ExtensionDirectories {
        ExtensionDirectories {
            system: None,
            user: Some(self.root.join("config")),
            project: false,
        }
    }

    fn runtime(&self, turns: &[Value], grants: &[&str]) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.root.join("workspace"),
            ModelSource::Scripted {
                script: json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(grants.iter().copied())
        .unwrap()
        .with_python(python_data())
        .with_extension_directories(self.directories());
        let rt = InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap();
        assert!(
            rt.extension_notices().is_empty(),
            "{:?}",
            rt.extension_notices()
        );
        rt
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
                        Some((true, inline(&c.observation)))
                    }
                    // Failed, cancelled or unknown.
                    payload => payload
                        .operation_ending()
                        .filter(|(id, _, _)| *id == operation)
                        .map(|(_, _, error)| (false, error.to_owned())),
                })
            })
            .collect()
    }

    /// Every model call's manifest, in order.
    fn manifests(&self, session: SessionId) -> Vec<oath_core::context::ContextManifest> {
        let reader = self.db.reader().unwrap();
        self.events(session)
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::InferenceInvocationStarted(s) => Some(s.invocation_id),
                _ => None,
            })
            .map(|id| {
                let invocation = inference::get_invocation(&reader, id).unwrap().unwrap();
                inference::get_manifest(&reader, invocation.context_manifest_id)
                    .unwrap()
                    .unwrap()
            })
            .collect()
    }

    fn answer(&self, session_id: SessionId) {
        let reader = self.db.reader().unwrap();
        let task = session::get(&reader, session_id)
            .unwrap()
            .unwrap()
            .current_task_id
            .unwrap();
        let pending = approval::list_for_task(&reader, task)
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
    }
}

fn inline(content: &ContentRef) -> String {
    match content {
        ContentRef::Inline { text, .. } => text.clone(),
        ContentRef::Artifact { digest_text, .. } => digest_text.clone(),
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

// Roadmap: the model is shown one bounded catalog fragment naming the server,
// never a hundred schemas. A search names at most eight tools and shows no
// schema; a selected tool's schema is offered as a tool definition, one, and is
// held back from the context budget as one; no fragment ever carries a schema.
#[tokio::test(flavor = "multi_thread")]
async fn a_hundred_tool_catalog_does_not_inject_a_hundred_schemas() {
    let lab = Lab::new();
    let rt = lab.runtime(
        &[
            call("integrations.search_tools", json!({"query": "tool"})),
            call("integrations.use", json!({"tool": "mcp.big.tool_042"})),
            text("selected"),
        ],
        &["integration.catalog.read"],
    );
    let session_id = rt.create_session("catalog").await.unwrap();
    let outcome = rt
        .prompt(session_id, "find a tool", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete);

    // The whole catalog was listed and recorded.
    let reader = lab.db.reader().unwrap();
    let big = oath_store::repository::extension::find_integration(&reader, "big")
        .unwrap()
        .unwrap();
    let listed = oath_store::repository::extension::tools(&reader, big.extension_id, true).unwrap();
    assert_eq!(listed.len(), TOOLS);

    // A search names at most eight tools, and no schema.
    let (ok, found) = lab
        .observed(session_id, "integrations.search_tools")
        .pop()
        .unwrap();
    assert!(ok, "{found}");
    assert!(found.matches("- tool mcp.big.").count() <= 8, "{found}");
    assert!(!found.contains("schema_marker"), "{found}");

    // Three model calls: before the search, before the selection, after it.
    // What each was shown is one catalog fragment, within its bound, in a
    // context that costs less than a hundred schemas alone would.
    let hundred: u64 = listed
        .iter()
        .map(|t| t.input_schema.to_string().len() as u64 / 4)
        .sum();
    let manifests = lab.manifests(session_id);
    assert_eq!(manifests.len(), 3);
    for manifest in &manifests {
        let catalog: Vec<_> = manifest
            .selected_fragments
            .iter()
            .filter(|f| f.kind == FragmentKind::ExtensionCatalog)
            .collect();
        assert_eq!(catalog.len(), 1, "one catalog fragment");
        assert!(
            catalog[0].token_cost <= 2 * 1024 / 4 + 64,
            "the catalog fragment is bounded: {} tokens",
            catalog[0].token_cost
        );
        let shown: u64 = manifest
            .selected_fragments
            .iter()
            .map(|f| f.token_cost)
            .sum();
        assert!(
            shown < hundred,
            "the context ({shown} tokens) is smaller than a hundred schemas ({hundred})"
        );
    }
    // Listing a hundred tools held nothing back; selecting one held back one
    // schema's cost, which is far below a hundred schemas'.
    let budget: Vec<u64> = manifests.iter().map(|m| m.input_budget).collect();
    assert_eq!(budget[0], budget[1], "the search offered no definition");
    let one = budget[1] - budget[2];
    assert!(
        one > 0,
        "a selected tool's definition is counted: {budget:?}"
    );
    let schema_len = listed
        .iter()
        .find(|t| t.local_name == "mcp.big.tool_042")
        .unwrap()
        .input_schema
        .to_string()
        .len() as u64;
    assert!(
        one < schema_len * 2,
        "one schema's cost, not a hundred: {one} tokens held for a {schema_len}-byte schema"
    );
    rt.shutdown().await;
}

// Roadmap: a local MCP server runs in a sandbox of its own, with no network and
// no workspace it did not ask for, as an attached process of the root agent,
// its directory read-only; a call of its tool is asked about first and answered
// from inside it.
#[tokio::test(flavor = "multi_thread")]
async fn a_local_mcp_server_is_sandboxed() {
    let lab = Lab::new();
    let rt = lab.runtime(
        &[
            call("integrations.search_tools", json!({"query": "probe"})),
            call("integrations.use", json!({"tool": "mcp.big.probe"})),
            call("mcp.big.probe", json!({})),
            text("probed"),
        ],
        &["integration.catalog.read", "filesystem.read"],
    );
    let session_id = rt.create_session("probe").await.unwrap();
    let waited = rt
        .prompt(session_id, "probe", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(
        waited.outcome,
        LoopOutcome::Waiting,
        "the call is asked about"
    );
    // The question names the integration that asked, on the request and on the
    // event that raised it.
    let asked = approval::list_pending_for_session(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .pop()
        .unwrap();
    let oath_core::capability::ResourceScope::Integration { integration_id, .. } =
        asked.resource_scope
    else {
        panic!("{:?}", asked.resource_scope);
    };
    assert_eq!(asked.extension_id, Some(integration_id));
    assert!(lab.events(session_id).iter().any(|e| matches!(
        &e.payload,
        DomainEvent::ApprovalRequested(r) if r.extension_id == Some(integration_id)
    )));
    lab.answer(session_id);
    let resumed = rt.resume(session_id, Cancellation::new()).await.unwrap();
    assert_eq!(resumed.outcome, LoopOutcome::TurnComplete);
    let (ok, said) = lab.observed(session_id, "mcp.big.probe").pop().unwrap();
    assert!(ok, "{said}");
    assert!(said.contains("\"network\": false"), "no network: {said}");
    assert!(
        said.contains("\"workspace\": false"),
        "no workspace asked for: {said}"
    );

    let reader = lab.db.reader().unwrap();
    let task = session::get(&reader, session_id)
        .unwrap()
        .unwrap()
        .current_task_id
        .unwrap();
    let servers: Vec<_> = process::list_for_task(&reader, task)
        .unwrap()
        .into_iter()
        .filter(|p| p.operation_id.is_none())
        .collect();
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].lifecycle_class, ProcessLifecycleClass::Attached);
    let spec = sandbox::get(&reader, servers[0].sandbox_id)
        .unwrap()
        .unwrap()
        .spec;
    assert_eq!(spec.network, NetworkPolicy::Off);
    assert!(spec.mount_at("/workspace").is_none());
    let package = spec
        .mounts
        .iter()
        .find(|m| m.source == MountSource::ExtensionPackage)
        .expect("its directory is mounted");
    assert_eq!(package.access, MountAccess::ReadOnly);
    rt.shutdown().await;
}

// Roadmap: an executable skill cannot exceed its caller's grant, nor its own
// ceiling. A write the ceiling allows is refused when the caller does not hold
// it; a write the caller holds is refused when the ceiling does not allow it;
// and the invocation's grants were derived from the caller's and revoked with
// it.
#[tokio::test(flavor = "multi_thread")]
async fn an_executable_skill_cannot_exceed_its_callers_grant() {
    let scenario = |tool: &'static str, path: &'static str| {
        vec![
            call("integrations.use", json!({"tool": tool})),
            call(tool, json!({"path": path})),
            text("done"),
        ]
    };
    let invoker = [
        "integration.catalog.read",
        "integration.skill.invoke",
        "filesystem.read",
    ];

    // The caller cannot create; the skill, whose ceiling allows it, cannot.
    let lab = Lab::new();
    let rt = lab.runtime(&scenario("skill.notary.within", "within.txt"), &invoker);
    let session_id = rt.create_session("note").await.unwrap();
    rt.prompt(session_id, "note", Cancellation::new())
        .await
        .unwrap();
    let (ok, said) = lab
        .observed(session_id, "skill.notary.within")
        .pop()
        .unwrap();
    assert!(!ok && said.contains("CAPABILITY_DENIED"), "{said}");
    assert!(!lab.root.join("workspace/within.txt").exists());
    rt.shutdown().await;

    // The caller can create; the skill, whose ceiling does not allow it,
    // cannot.
    let lab = Lab::new();
    let mut creator = invoker.to_vec();
    creator.push("filesystem.create");
    let rt = lab.runtime(&scenario("skill.notary.beyond", "beyond.txt"), &creator);
    let session_id = rt.create_session("note").await.unwrap();
    rt.prompt(session_id, "note", Cancellation::new())
        .await
        .unwrap();
    let (ok, said) = lab
        .observed(session_id, "skill.notary.beyond")
        .pop()
        .unwrap();
    assert!(!ok && said.contains("CAPABILITY_DENIED"), "{said}");
    assert!(!lab.root.join("workspace/beyond.txt").exists());

    // What the invocation held: the caller's read, derived and revoked, and
    // nothing the ceiling withheld.
    let reader = lab.db.reader().unwrap();
    let held: Vec<_> = lab
        .events(session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::CapabilityGrantIssued(issued)
                if matches!(issued.subject, GrantSubject::SkillInvocation(_)) =>
            {
                grant::get(&reader, issued.grant_id).unwrap()
            }
            _ => None,
        })
        .collect();
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(held[0].capability.to_string(), "filesystem.read");
    assert!(held[0].parent_grant_id.is_some());
    assert_eq!(held[0].status, GrantStatus::Revoked);
    rt.shutdown().await;
}
