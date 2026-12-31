//! The six SDK modules, in a real kernel in a real sandbox:
//! `oath.memory`, `oath.history`, `oath.agents`, `oath.integrations`,
//! `oath.workspace` and `oath.task`, each method a typed front over the tool it
//! names, taking that tool's arguments; their handles kept across a kernel's
//! restart where the host validates them and dropped where it does not;
//! proposals from code, which cite what the execution read and never become
//! memory by being made; a group of children; and a join from code, whose
//! reading the model is told of.
//!
//! What both stores of a case hold is built by `sdk_host`'s labs: the
//! parity frame there checks each method against its tool, and these check
//! what the modules make of what comes back.

use std::sync::Arc;

use oath_core::agent::AgentStatus;
use oath_core::authority::EvidenceAuthority;
use oath_core::event::DomainEvent;
use oath_core::ids::{AgentMessageId, MemoryId, OperationId, SessionId};
use oath_core::memory::Proposer;
use oath_core::memory::{MemoryScope, MemoryType, ProposalStatus, ScopeBinding};
use oath_core::principal::LOCAL_USER;
use oath_runtime::SessionRuntime as _;
use oath_runtime::memory::{Curated, ForgetTarget, Origin, ProposalRequest, Proposed};
use oath_store::repository::{agent, agent_message, memory as memory_repo, operation};
use serde_json::{Value, json};

use crate::sdk_host::{Kind, Lab, Seeded, Servers, block_on, printed, python, run_code, text};

/// The code `body`, after the imports every case uses.
fn code(body: &str) -> String {
    format!(
        "import json\nimport oath\n\
         from oath import memory, history, agents, integrations, workspace, task\n{body}"
    )
}

/// The operations a call of `tool` made after `after`, caused by `cause`.
fn calls_of(
    lab: &Lab,
    seeded: &Seeded,
    tool: &str,
    cause: oath_core::ids::EventId,
) -> Vec<(OperationId, Value)> {
    lab.events(seeded.session_id)
        .into_iter()
        .filter(|e| e.causation_id == Some(cause))
        .filter_map(|e| match e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == tool => {
                let text = match &r.arguments {
                    oath_core::event::ContentRef::Inline { text, .. } => text.clone(),
                    oath_core::event::ContentRef::Artifact { digest_text, .. } => {
                        digest_text.clone()
                    }
                };
                Some((
                    r.operation_id,
                    serde_json::from_str(&text).unwrap_or(Value::Null),
                ))
            }
            _ => None,
        })
        .collect()
}

// ("Names"): a method takes its tool's argument names, so code and the model
// write the same call; the one rename is `history.read`'s `from`, a Python
// keyword, written `start`; `memory.expire` takes the note `memory.note`'s
// `expire` names; a join's children, remote tasks and programs' tasks are its
// positional arguments, its `remote_tasks` and its `programs`; an MCP tool's and a task update's arguments
// are their keyword arguments, checked by the host against the tool's schema.
#[test]
fn each_methods_parameters_are_its_tools_argument_names() {
    use oath_runtime::ToolCatalog;
    let mut tools: Vec<oath_inference::contract::ToolDescriptor> = Vec::new();
    tools.extend(ToolCatalog::memory_descriptors());
    tools.push(ToolCatalog::note_descriptor());
    tools.extend(oath_runtime::history_tools::descriptors());
    let others = oath_runtime::tools::OtherWorkers {
        remote: true,
        programs: true,
    };
    tools.extend(ToolCatalog::agent_descriptors_for(others));
    tools.push(ToolCatalog::message_descriptor_for(others));
    tools.extend(oath_runtime::extensions::descriptors(
        &oath_core::harness::HarnessPolicy::BUILTIN.tools,
    ));
    tools.extend(ToolCatalog::descriptors());
    tools.push(ToolCatalog::search_descriptor());
    tools.push(ToolCatalog::whole_browser_descriptor());
    let properties = |tool: &str| -> Vec<String> {
        let schema = match tool {
            "agents.delegate_remote" => {
                Some(ToolCatalog::remote_input_schema(&["reviewer".to_owned()]))
            }
            "agents.delegate_program" => Some(ToolCatalog::program_input_schema(&[
                "antigravity".to_owned()
            ])),
            _ => None,
        };
        if let Some(schema) = schema {
            return schema["properties"]
                .as_object()
                .unwrap()
                .keys()
                .cloned()
                .collect();
        }
        let descriptor = tools
            .iter()
            .find(|d| d.name == tool)
            .unwrap_or_else(|| panic!("{tool} has a descriptor"));
        descriptor.input_schema["properties"]
            .as_object()
            .map(|p| p.keys().cloned().collect())
            .unwrap_or_default()
    };
    let mut expected = serde_json::Map::new();
    for row in oath_runtime::sdk::SDK_METHODS {
        // `proc.run` and `proc.start` too, which take `exec`'s and
        // `process.start`'s `grants` and `env_refs`; the rest of `oath.proc`
        // are a `ProcessHandle`'s methods.
        let process_function = row.service == "proc" && matches!(row.method, "run" | "start");
        if ![
            "memory",
            "history",
            "agents",
            "integrations",
            "workspace",
            "task",
            "web",
            "browser",
        ]
        .contains(&row.service)
            && !process_function
        {
            continue;
        }
        let name = format!("{}.{}", row.service, row.method);
        let (props, rename, rest): (Vec<String>, Value, bool) = match name.as_str() {
            "task.current" => (Vec::new(), json!({}), false),
            "task.update" => (properties("task.update"), json!({}), true),
            "integrations.call" => (vec!["tool".to_owned()], json!({}), true),
            "memory.note" => (
                properties("memory.note")
                    .into_iter()
                    .filter(|p| p != "expire")
                    .collect(),
                json!({}),
                false,
            ),
            "memory.expire" => (vec!["expire".to_owned()], json!({"note": "expire"}), false),
            // Code waits for what it runs, or starts it: how long the model
            // waits before it goes on beside a command is its alone to say.
            "proc.run" => (
                properties("exec")
                    .into_iter()
                    .filter(|p| p != "wait_seconds")
                    .collect(),
                json!({}),
                false,
            ),
            "history.read" => (properties("history.read"), json!({"start": "from"}), false),
            "agents.join" => (
                properties("agents.join"),
                json!({"agents": "agent_ids", "remote_tasks": "remote_task_ids",
                       "programs": "program_task_ids"}),
                false,
            ),
            _ => match row.target {
                oath_runtime::sdk::Target::Tool(tool) => (properties(tool), json!({}), false),
                other => panic!("{name} reaches {other:?}"),
            },
        };
        expected.insert(
            name,
            json!({"props": props, "rename": rename, "rest": rest}),
        );
    }
    // Adds `integrations.read_resource`.
    assert_eq!(
        expected.len(),
        31,
        "the eight modules' rows, and oath.proc's run and start"
    );
    let expected = serde_json::to_string(&serde_json::to_string(&expected).unwrap()).unwrap();
    let lab = Lab::new();
    let seeded = lab.seed();
    let body = r#"import inspect
want = json.loads(EXPECTED)
bad = []
for name, row in want.items():
    service, method = name.split(".")
    params = inspect.signature(getattr(getattr(oath, service), method)).parameters.values()
    got, rest = set(), False
    for p in params:
        if p.kind is p.VAR_KEYWORD:
            rest = True
            continue
        got.add(row["rename"].get(p.name, p.name))
    props = set(row["props"])
    ok = (rest and got <= props) if row["rest"] else (not rest and got == props)
    if not ok:
        bad.append([name, sorted(got), sorted(props)])
print("bad=" + json.dumps(bad))
"#
    .replace("EXPECTED", &expected);
    let (_, observation) = run_code(&lab, &seeded, &code(&body), lab.grants());
    assert_eq!(printed(&observation, "bad="), json!([]), "{observation}");
}

// ("Typed values"): memory and history answer code with typed records, each
// naming the operation it was; a search's hit is a `MemoryRef`, a handle
// holding the memory's identity, type and gist; a fidelity asked for is the
// fidelity given; and history's events are the session's own.
#[test]
fn memory_and_history_answer_with_typed_records_naming_their_operations() {
    let lab = Lab::new();
    let seeded = lab.seed();
    // The query is built at run time, so the execution's own request,
    // which holds its code, holds no word of it; the search's own request
    // does, and is found beside the person's message.
    let body = r#"import datetime
hits = await memory.search("when do deploys go out")
hit = hits.memories[0]
whole = await hit.get("full")
why = await memory.why(hit)
then = await memory.as_of("deploys", datetime.datetime(1970, 1, 2, tzinfo=datetime.timezone.utc))
found = await history.search("marma" + "lade")
page = await history.read(MESSAGE, limit=1)
one = await history.event(page[0])
print("m=" + json.dumps([type(hit).__name__, hit.id == MEMORY, hit.type, whole.content,
    why.memory_id == MEMORY, [m.id == MEMORY for m in then], hits.operation_id]))
print("h=" + json.dumps([any(e.id == MESSAGE for e in found), type(page[0]).__name__, one.id == MESSAGE,
    one.type, found.operation_id, page.operation_id]))
"#
    .replace("MEMORY", &format!("{:?}", seeded.memory_id.to_string()))
    .replace("MESSAGE", &format!("{:?}", seeded.message.to_string()));
    let (started, observation) = run_code(&lab, &seeded, &code(&body), lab.grants());
    let m = printed(&observation, "m=");
    assert_eq!(
        m.as_array().unwrap()[..6],
        json!([
            "MemoryRef",
            true,
            "DECISION",
            "deploys go out on Tuesdays",
            true,
            [true]
        ])
        .as_array()
        .unwrap()[..],
        "{observation}"
    );
    let searched = calls_of(&lab, &seeded, "memory.search", started.id);
    assert_eq!(m[6], json!(searched[0].0), "a result names its operation");
    let got = calls_of(&lab, &seeded, "memory.get", started.id);
    assert_eq!(got[0].1["fidelity"], "full", "the fidelity asked for");
    let h = printed(&observation, "h=");
    assert_eq!(
        h.as_array().unwrap()[..4],
        json!([true, "HistoryEvent", true, "session.user_message.received"])
            .as_array()
            .unwrap()[..],
        "{observation}"
    );
    // `start` went out as the tool's `from`.
    let read = calls_of(&lab, &seeded, "history.read", started.id);
    assert_eq!(read[0].1, json!({"from": seeded.message, "limit": 1}));
    assert_eq!(h[5], json!(read[0].0));
    assert_ne!(h[4], h[5]);
}

// `task.current()` is a `TaskRef`, a copy, and changing it changes
// nothing; its `update` proposes against the version it holds, through the
// tool, and the turn's own state follows.
#[test]
fn the_current_task_is_a_copy_and_its_update_commits_through_the_tool() {
    let lab = Lab::new();
    let seeded = lab.seed();
    let body = r#"mine = await task.current()
before = mine.version
mine.state.version = 999
mine.objective = "something else"
done = await (await task.current()).update(unresolved=["where the marmalade is"])
again = await task.current()
print("t=" + json.dumps({"kind": type(mine).__name__, "id": mine.id, "before": before,
    "after": again.version, "updated": done.version, "changed": done.changed,
    "objective": again.objective, "unresolved": again.state.unresolved}))
"#;
    let (_, observation) = run_code(&lab, &seeded, &code(body), lab.grants());
    let t = printed(&observation, "t=");
    assert_eq!(t["kind"], "TaskRef", "{observation}");
    assert_eq!(t["id"], json!(seeded.task_id));
    let before = t["before"].as_u64().unwrap();
    assert_eq!(t["after"], json!(before + 1));
    assert_eq!(t["updated"], json!(before + 1));
    assert_eq!(t["changed"], json!(["UNRESOLVED"]));
    assert_ne!(t["objective"], "something else", "a copy");
    assert_eq!(t["unresolved"], json!(["where the marmalade is"]));
    let state = oath_store::repository::task::get_state(&lab.db.reader().unwrap(), seeded.task_id)
        .unwrap()
        .unwrap();
    assert_eq!(state.version, before + 1);
}

// A join from code answers with each child's result as the host
// composed it, a child's inference, its handle the child's; a cancel and a
// message are answered typed; and the execution says its result is no more than
// a subagent's inference, and names what its join read.
#[test]
fn agents_answer_with_typed_results_and_a_childs_result_is_its_inference() {
    let servers = Servers::start();
    let lab = Lab::on(servers.host(Kind::Children));
    let seeded = lab.seed();
    let child = seeded.child.unwrap();
    let body = format!(
        r#"child = oath.AgentHandle({:?})
joined = await child.join()
result = joined[0]
stopped = await child.cancel()
sent = await child.message("STATUS", "thanks, that is all")
print("a=" + json.dumps({{"kind": type(result).__name__, "same": result.agent == child,
    "status": result.status, "authority": result.authority, "running": joined.still_running,
    "cancelled": [type(stopped).__name__, stopped.agent_id], "sent": type(sent).__name__,
    "to": sent.to}}))
"#,
        child.to_string()
    );
    let (_, observation) = run_code(&lab, &seeded, &code(&body), lab.grants());
    let a = printed(&observation, "a=");
    assert_eq!(a["kind"], "AgentResult", "{observation}");
    assert_eq!(a["same"], true);
    assert_eq!(a["authority"], "SUBAGENT_INFERENCE");
    assert_eq!(
        a["running"],
        json!({"agent_ids": [], "remote_task_ids": [], "program_task_ids": []})
    );
    assert_eq!(a["cancelled"], json!(["Cancelled", child]));
    assert_eq!(a["sent"], "Sent");
    assert_eq!(a["to"], json!(child));
    assert!(
        observation.contains("evidence: SUBAGENT_INFERENCE"),
        "{observation}"
    );
    assert!(
        observation.contains(&format!("child agent {child} ended")),
        "the model is told what the code's join read: {observation}"
    );
}

// An MCP tool is reached from code by a proxy generated as it is reached, once
// it is selected; what comes back is its content, typed, the server's words,
// and the execution says so; one never selected is refused as its direct call
// would be, and a catalog search answers typed entries.
#[test]
fn an_mcp_tool_is_reached_by_its_proxy_once_selected_and_is_external_evidence() {
    let servers = Servers::start();
    let lab = Lab::on(servers.host(Kind::Extensions));
    let seeded = lab.seed();
    let body = r#"found = await integrations.search_tools("issue")
issue = await integrations.mcp.tracker.get_issue(id=9)
try:
    await integrations.mcp.tracker.close_issue(id=9)
    refused = None
except oath.OathError as e:
    refused = [e.kind, "integrations.use" in str(e)]
skill = await integrations.activate_skill("release-review")
print("i=" + json.dumps({"entry": [[type(f).__name__, f.name] for f in found if f.name.endswith("get_issue")][0],
    "kind": type(issue).__name__, "items": [c.kind for c in issue.content], "text": issue.text,
    "refused": refused, "skill": skill.activated,
    "proxy": integrations.mcp.tracker.get_issue.tool}))
"#;
    let (started, observation) = run_code(&lab, &seeded, &code(body), lab.grants());
    let i = printed(&observation, "i=");
    assert_eq!(
        i["entry"],
        json!(["CatalogEntry", "mcp.tracker.get_issue"]),
        "{observation}"
    );
    assert_eq!(i["kind"], "ToolResult");
    assert_eq!(i["items"], json!(["TEXT"]));
    assert_eq!(i["text"], "issue 9 is open");
    // Refused as its direct call is, by the same preparation.
    assert_eq!(i["refused"], json!(["not_found", true]), "never selected");
    assert_eq!(i["skill"], true);
    assert_eq!(i["proxy"], "mcp.tracker.get_issue");
    let called = calls_of(&lab, &seeded, "mcp.tracker.get_issue", started.id);
    assert_eq!(called.len(), 1);
    assert_eq!(
        called[0].1,
        json!({"id": 9}),
        "the proxy's keywords are the tool's"
    );
    assert!(
        observation.contains("evidence: EXTERNAL_SOURCE"),
        "{observation}"
    );
}

// Code reads a resource over the same host call as the model's
// `integrations.read_resource`, under the person's standing answer for it; a
// URI its server never offered is refused as the direct call is, before
// anything is sent; and what is read comes back as a typed `Resource`, external
// evidence.
#[test]
fn a_resource_is_read_from_code_as_a_typed_record_over_the_direct_tools_path() {
    let servers = Servers::start();
    let lab = Lab::on(servers.host(Kind::Extensions));
    let seeded = lab.seed();
    let body = r#"read = await integrations.read_resource("tracker", "tracker://changelog")
try:
    await integrations.read_resource("tracker", "file:///etc/passwd")
    refused = None
except oath.OathError as e:
    refused = [e.kind, "never offered" in str(e)]
print("r=" + json.dumps({"kind": type(read).__name__, "uri": read.uri, "text": read.text,
    "items": [[type(c).__name__, c.kind, c.media_type, c.artifact is not None] for c in read.contents],
    "refused": refused}))
"#;
    let (started, observation) = run_code(&lab, &seeded, &code(body), lab.grants());
    let r = printed(&observation, "r=");
    assert_eq!(r["kind"], "Resource", "{observation}");
    assert_eq!(r["uri"], "tracker://changelog");
    assert_eq!(r["text"], "1.0: the first");
    assert_eq!(
        r["items"],
        json!([["ResourceItem", "TEXT", "text/plain", true]])
    );
    assert_eq!(r["refused"], json!(["not_found", true]));
    let called = calls_of(&lab, &seeded, "integrations.read_resource", started.id);
    assert_eq!(called.len(), 2, "both reads are the direct tool's calls");
    assert!(
        observation.contains("evidence: EXTERNAL_SOURCE"),
        "{observation}"
    );
}

/// Run `body` as the code of one execution in `session_id`'s next turn.
fn run_in(lab: &Lab, session_id: SessionId, body: &str) -> String {
    let seeded = Seeded {
        session_id,
        task_id: crate::sdk_host::seeded_task(&lab.db, session_id),
        message: lab.events(session_id)[0].id,
        memory_id: MemoryId::generate(),
        child: None,
        changeset: None,
        remote_task: None,
    };
    run_code(lab, &seeded, &code(body), lab.grants()).1
}

/// The names the latest restore of `session_id`'s kernel dropped, each with
/// its type and why.
pub(crate) fn dropped(lab: &Lab, session_id: SessionId) -> Vec<(String, String, String)> {
    lab.events(session_id)
        .into_iter()
        .rev()
        .find_map(|e| match e.payload {
            DomainEvent::KernelRestored(restored) => Some(
                restored
                    .dropped
                    .iter()
                    .map(|d| {
                        (
                            d.name.clone(),
                            d.type_name.clone(),
                            serde_json::to_value(d.reason)
                                .unwrap()
                                .as_str()
                                .unwrap()
                                .to_owned(),
                        )
                    })
                    .collect(),
            ),
            _ => None,
        })
        .expect("a kernel was restored")
}

// Handles of the new kinds survive a kernel's restart where the host validates
// them, a memory eligible in the session's scope, a child of the kernel's
// agent, its task and the root's own, each restored as its class by identity;
// and one the host does not validate, a memory no store holds, the root's own
// agent as if a child, a task and a change set no one made, is dropped
// `HANDLE_INVALID`, the variable whole.
#[test]
fn handles_of_every_new_kind_survive_a_restart_where_the_host_validates_them() {
    let servers = Servers::start();
    let lab = Lab::on(servers.host(Kind::Children));
    let seeded = lab.seed();
    let child = seeded.child.unwrap();
    let child_task = agent::get_agent(&lab.db.reader().unwrap(), child)
        .unwrap()
        .unwrap()
        .task_id;
    let root = lab.root(seeded.session_id);
    let nobody = crate::sdk_host::unknown::<MemoryId>();
    let no_task = crate::sdk_host::unknown::<oath_core::ids::TaskId>();
    let no_changeset = crate::sdk_host::unknown::<oath_core::ids::ChangeSetId>();
    let body = format!(
        r#"m = oath.MemoryRef({memory:?})
a = oath.AgentHandle({child:?})
t = oath.TaskRef({child_task:?})
mine = oath.TaskRef({root_task:?})
kept = [oath.MemoryRef({memory:?}), oath.AgentHandle({child:?})]
fm = oath.MemoryRef({nobody:?})
fa = oath.AgentHandle({root:?})
ft = oath.TaskRef({no_task:?})
fc = oath.ChangeSetRef({no_changeset:?})
print("bound")
"#,
        memory = seeded.memory_id.to_string(),
        child = child.to_string(),
        child_task = child_task.to_string(),
        root_task = seeded.task_id.to_string(),
        root = root.to_string(),
    );
    let saved = run_in(&lab, seeded.session_id, &body);
    assert!(saved.contains("bound"), "{saved}");
    // The next turn's host starts a new kernel, restored from the save.
    let restored = run_in(
        &lab,
        seeded.session_id,
        r#"names = ["m", "a", "t", "mine", "kept", "fm", "fa", "ft", "fc"]
print("r=" + json.dumps({n: type(globals()[n]).__name__ for n in names if n in globals()}))
print("k=" + json.dumps([type(h).__name__ for h in kept] + [kept[0].id == m.id]))
"#,
    );
    let r = printed(&restored, "r=");
    assert_eq!(
        r,
        json!({"m": "MemoryRef", "a": "AgentHandle", "t": "TaskRef", "mine": "TaskRef",
               "kept": "list"}),
        "{restored}"
    );
    assert_eq!(
        printed(&restored, "k="),
        json!(["MemoryRef", "AgentHandle", true])
    );
    let mut dropped = dropped(&lab, seeded.session_id);
    dropped.sort();
    assert_eq!(
        dropped,
        vec![
            ("fa".into(), "AgentHandle".into(), "HANDLE_INVALID".into()),
            ("fc".into(), "ChangeSetRef".into(), "HANDLE_INVALID".into()),
            ("fm".into(), "MemoryRef".into(), "HANDLE_INVALID".into()),
            ("ft".into(), "TaskRef".into(), "HANDLE_INVALID".into()),
        ]
    );
}

// A handle of another session's, its child, its task, a memory
// only that session may see, or of something gone, a memory the person forgot,
// is dropped `HANDLE_INVALID` at a restore, however the code came by its
// identity: rebuilding a handle reaches nothing its agent could not.
#[test]
fn a_handle_of_another_session_or_of_something_gone_is_dropped_at_a_restore() {
    let servers = Servers::start();
    let lab = Lab::on(servers.host(Kind::Children));
    let seeded = lab.seed();
    let child = seeded.child.unwrap();
    let child_task = agent::get_agent(&lab.db.reader().unwrap(), child)
        .unwrap()
        .unwrap()
        .task_id;
    // A memory only the first session may see, and one the person forgot.
    let first = lab.memory().session_origin(seeded.session_id).unwrap();
    let private = promoted(&lab, &first, "the marmalade is in the pantry", true);
    let me = Origin::person(LOCAL_USER, None);
    let gone = promoted(&lab, &me, "the jam is in the cellar", false);
    lab.memory()
        .forget(&me, ForgetTarget::Memory(gone))
        .unwrap();
    // A second session in the same store, whose root has no children.
    let runtime = lab.runtime(&[text("noted")], lab.grants());
    let other = block_on(async {
        let other = runtime.create_session("another").await.unwrap();
        runtime
            .prompt(other, "hello", oath_runtime::Cancellation::new())
            .await
            .unwrap();
        runtime.shutdown().await;
        other
    });
    let body = format!(
        r#"theirs = oath.AgentHandle({child:?})
their_task = oath.TaskRef({child_task:?})
their_memory = oath.MemoryRef({private:?})
forgotten = oath.MemoryRef({gone:?})
everyone = oath.MemoryRef({shared:?})
print("bound")
"#,
        child = child.to_string(),
        child_task = child_task.to_string(),
        private = private.to_string(),
        gone = gone.to_string(),
        shared = seeded.memory_id.to_string(),
    );
    assert!(run_in(&lab, other, &body).contains("bound"));
    let restored = run_in(
        &lab,
        other,
        r#"names = ["theirs", "their_task", "their_memory", "forgotten", "everyone"]
print("r=" + json.dumps([n for n in names if n in globals()]))
"#,
    );
    assert_eq!(
        printed(&restored, "r="),
        json!(["everyone"]),
        "only a memory every session may see: {restored}"
    );
    let names: Vec<String> = dropped(&lab, other).into_iter().map(|d| d.0).collect();
    for name in ["theirs", "their_task", "their_memory", "forgotten"] {
        assert!(names.contains(&name.to_owned()), "{name}: {names:?}");
    }
}

/// A memory the person states at `origin`, kept in that session's scope
/// alone when `session` is set and everywhere otherwise.
pub(crate) fn promoted(lab: &Lab, origin: &Origin, content: &str, session: bool) -> MemoryId {
    let mut bindings = vec![ScopeBinding::User(LOCAL_USER)];
    if session {
        bindings.push(ScopeBinding::Session(origin.session_id.unwrap()));
    }
    match lab
        .memory()
        .propose(
            origin,
            ProposalRequest {
                proposed_by: Proposer::Person,
                authority: EvidenceAuthority::UserExplicit,
                r#type: MemoryType::Fact,
                content: content.to_owned(),
                entities: Vec::new(),
                rationale: String::new(),
                scope: Some(MemoryScope::new(bindings).unwrap()),
                source_events: Vec::new(),
                supersedes: None,
                caused_by: None,
            },
        )
        .unwrap()
    {
        Proposed::Recorded {
            curated: Curated::Promoted(id),
            ..
        } => id,
        other => panic!("{other:?}"),
    }
}

// A change set handle survives a kernel's restart when one of the kernel's
// agent's children made it, one no child made is dropped, and the kept one
// publishes through `oath.workspace`, under the person's answer for the
// session, answering a typed outcome.
#[test]
fn a_change_set_handle_survives_a_restart_and_publishes_through_the_workspace() {
    let servers = Servers::start();
    let host = servers.host(Kind::Publishing);
    let names = crate::sdk_host::learned_names(host);
    let lab = Lab::on(host);
    let seeded = lab.seed_naming(&names);
    let changeset = seeded.changeset.unwrap();
    let no_changeset = crate::sdk_host::unknown::<oath_core::ids::ChangeSetId>();
    let body = format!(
        "cs = oath.ChangeSetRef({:?})\nforged = oath.ChangeSetRef({no_changeset:?})\nprint('bound')\n",
        changeset.to_string()
    );
    assert!(run_in(&lab, seeded.session_id, &body).contains("bound"));
    let published = run_in(
        &lab,
        seeded.session_id,
        r#"out = await cs.publish()
print("p=" + json.dumps({"kind": type(out).__name__, "status": out.status,
    "id": out.changeset_id, "forged": "forged" in globals()}))
"#,
    );
    let p = printed(&published, "p=");
    assert_eq!(
        p,
        json!({"kind": "Published", "status": "PUBLISHED", "id": changeset, "forged": false}),
        "{published}"
    );
    assert!(lab.dir.path().join("workspace/more-notes.txt").exists());
}

// Provenance: a proposal from code naming no citation cites what
// its execution read, each call named in the proposal's recorded arguments and
// its outcome among the proposal's sources, and never a memory tool's call, a
// note least of all; and it is a proposal, an unverified shadow item, never a
// memory by being made.
#[test]
fn a_proposal_from_code_cites_what_its_execution_read_and_stays_a_proposal() {
    let lab = Lab::new();
    let seeded = lab.seed();
    let memories_before = memory_repo::ids_newest_first(&lab.db.reader().unwrap())
        .unwrap()
        .len();
    let body = r#"read = await oath.fs.read("src/lib.rs")
await memory.note("PRIVATE_NOTE", "check what answer returns")
await memory.search("answer")
made = await memory.propose("answer returns 42", "FACT", rationale="the source says so")
print("p=" + json.dumps({"kind": type(made).__name__, "outcome": made.outcome,
    "memory": made.memory_id, "read_op": read["operation_id"]}))
"#;
    let (started, observation) = run_code(&lab, &seeded, &code(body), lab.grants());
    let p = printed(&observation, "p=");
    assert_eq!(p["kind"], "Proposal", "{observation}");
    assert_eq!(p["outcome"], "SHADOW");
    assert_eq!(p["memory"], Value::Null, "never a memory by being made");
    let proposed = calls_of(&lab, &seeded, "memory.propose", started.id);
    assert_eq!(
        proposed[0].1["cites"],
        json!([p["read_op"]]),
        "it cites the execution's read"
    );
    let reader = lab.db.reader().unwrap();
    let proposal = memory_repo::proposals_for_session(&reader, seeded.session_id, None)
        .unwrap()
        .into_iter()
        .find(|p| p.proposed_content == "answer returns 42")
        .expect("the proposal is recorded");
    assert_eq!(proposal.status, ProposalStatus::Shadow);
    assert_eq!(proposal.authority, EvidenceAuthority::AgentInference);
    let read_op: OperationId = serde_json::from_value(p["read_op"].clone()).unwrap();
    let read_outcome = lab
        .events(seeded.session_id)
        .into_iter()
        .find(|e| matches!(&e.payload, DomainEvent::OperationCompleted(c) if c.operation_id == read_op))
        .unwrap()
        .id;
    assert!(
        proposal.source_events.contains(&read_outcome),
        "{:?}",
        proposal.source_events
    );
    assert_eq!(
        memory_repo::ids_newest_first(&reader).unwrap().len(),
        memories_before,
        "no memory was made"
    );
}

// Provenance: a memory resting on an MCP tool's words, cited
// from code by default, rests on them at `EXTERNAL_SOURCE`, never as a direct
// observation, even once a curator promotes it.
#[test]
fn a_proposal_from_code_resting_on_an_mcp_answer_is_external_evidence_never_more() {
    let servers = Servers::start();
    let lab = Lab::on(servers.host(Kind::Extensions));
    let seeded = lab.seed();
    *lab.curator.borrow_mut() = Some(vec![
        r#"{"action":"PROMOTE","stated_by_person":false,"reason":"plausible"}"#.to_owned(),
    ]);
    let body = r#"issue = await integrations.mcp.tracker.get_issue(id=11)
made = await memory.propose(issue.text, "OBSERVATION")
print("p=" + json.dumps({"outcome": made.outcome, "tool_op": issue.operation_id}))
"#;
    let (started, observation) = run_code(&lab, &seeded, &code(body), lab.grants());
    let p = printed(&observation, "p=");
    let proposed = calls_of(&lab, &seeded, "memory.propose", started.id);
    assert_eq!(
        proposed[0].1["cites"],
        json!([p["tool_op"]]),
        "{observation}"
    );
    let reader = lab.db.reader().unwrap();
    let memory = memory_repo::ids_newest_first(&reader)
        .unwrap()
        .into_iter()
        .find(|id| {
            memory_repo::get(&reader, *id)
                .unwrap()
                .is_some_and(|m| m.content == "issue 11 is open")
        })
        .unwrap_or_else(|| panic!("the curator promoted it: {p}"));
    let evidence = memory_repo::evidence(&reader, memory).unwrap();
    assert!(!evidence.is_empty());
    assert!(
        evidence
            .iter()
            .any(|edge| edge.authority == EvidenceAuthority::ExternalSource),
        "{evidence:?}"
    );
    assert!(
        evidence
            .iter()
            .all(|edge| edge.authority != EvidenceAuthority::ToolDirectObservation),
        "never a direct observation: {evidence:?}"
    );
}

// (scope): a citation of an operation of another session, or of none, is
// refused `invalid_arguments`, from code as from the model, and nothing is
// proposed; code reaches only memory eligible in its session's scope.
#[test]
fn a_proposal_citing_another_sessions_operation_is_refused_from_code_as_from_the_model() {
    let lab = Lab::new();
    let seeded = lab.seed();
    // An operation of the seeded session, and a second session to cite it from.
    run_code(
        &lab,
        &seeded,
        &code("await oath.fs.read('src/lib.rs')\n"),
        lab.grants(),
    );
    let theirs = lab
        .events(seeded.session_id)
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "inspect.file" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .expect("an operation of the first session");
    assert!(
        operation::get(&lab.db.reader().unwrap(), theirs)
            .unwrap()
            .is_some()
    );
    let first = lab.memory().session_origin(seeded.session_id).unwrap();
    let private = promoted(&lab, &first, "the marmalade is in the pantry", true);
    let runtime = lab.runtime(&[text("noted")], lab.grants());
    let other = block_on(async {
        let other = runtime.create_session("another").await.unwrap();
        runtime
            .prompt(other, "hello", oath_runtime::Cancellation::new())
            .await
            .unwrap();
        runtime.shutdown().await;
        other
    });
    let foreign = theirs.to_string();
    let none = crate::sdk_host::unknown::<OperationId>();
    let body = format!(
        r#"said = []
for cites in [[{foreign:?}], [{none:?}]]:
    try:
        await memory.propose("deploys go out on Fridays", "FACT", cites=cites)
        said.append("proposed")
    except oath.InvalidArguments as e:
        said.append(str(e))
try:
    await memory.get({private:?})
    said.append("reached")
except oath.NotFound:
    said.append("not found")
hits = await memory.search("marmalade pantry")
said.append([h.id for h in hits.memories])
print("s=" + json.dumps(said))
"#,
        private = private.to_string(),
    );
    let observation = run_in(&lab, other, &body);
    let said = printed(&observation, "s=");
    for (at, cited) in [(0, &foreign), (1, &none)] {
        let refusal = said[at].as_str().unwrap();
        assert!(
            refusal.contains(cited.as_str())
                && refusal.contains("not an operation of this session"),
            "{observation}"
        );
    }
    assert_eq!(said[2], "not found", "{observation}");
    assert_eq!(said[3], json!([]), "{observation}");
    assert!(
        memory_repo::proposals_for_session(&lab.db.reader().unwrap(), other, None)
            .unwrap()
            .iter()
            .all(|p| p.proposed_content != "deploys go out on Fridays"),
        "nothing was proposed"
    );

    // The model's own call of the tool, citing the same, is refused alike.
    let runtime = lab.runtime(
        &[
            crate::sdk_host::call(
                "memory.propose",
                &json!({"content": "deploys go out on Fridays", "type": "FACT",
                        "cites": [foreign]}),
            ),
            text("done"),
        ],
        lab.grants(),
    );
    block_on(async {
        runtime
            .prompt(other, "remember", oath_runtime::Cancellation::new())
            .await
            .unwrap();
        runtime.shutdown().await;
    });
    let refused = lab
        .events(other)
        .into_iter()
        .rev()
        .find_map(|e| match e.payload {
            DomainEvent::OperationFailed(f) => Some(f.error),
            _ => None,
        })
        .unwrap();
    assert!(
        refused.contains("not an operation of this session"),
        "{refused}"
    );
}

// An execution makes at most sixteen proposals, **Provisional**; the
// seventeenth fails `invalid_arguments`, saying so, and reaches no tool.
#[test]
fn an_execution_makes_at_most_sixteen_proposals() {
    let lab = Lab::new();
    let seeded = lab.seed();
    let body = r#"said = []
for n in range(17):
    try:
        await memory.propose("finding %d of the loop" % n, "OBSERVATION", cites=[])
        said.append("ok")
    except oath.InvalidArguments as e:
        said.append(str(e))
print("s=" + json.dumps([said.count("ok"), said[-1]]))
"#;
    let (started, observation) = run_code(&lab, &seeded, &code(body), lab.grants());
    let said = printed(&observation, "s=");
    assert_eq!(said[0], 16, "{observation}");
    assert!(
        said[1].as_str().unwrap().contains("at most 16"),
        "{observation}"
    );
    assert_eq!(
        calls_of(&lab, &seeded, "memory.propose", started.id).len(),
        16,
        "the seventeenth reached no tool"
    );
    assert_eq!(oath_runtime::sdk::MAX_PROPOSALS_PER_EXECUTION, 16);
}

// Hallucination: what code proposes, even against what the person
// said, is recalled only as an unverified shadow item, never as a memory, and
// the person's memory stands as they stated it.
#[test]
fn a_claim_code_proposes_is_recalled_only_as_an_unverified_shadow_item() {
    let lab = Lab::new();
    let seeded = lab.seed();
    let body = r#"made = await memory.propose("deploys go out on Fridays", "DECISION",
    rationale="the code concluded it")
hits = await memory.search("when do deploys go out")
print("r=" + json.dumps({"outcome": made.outcome,
    "memories": [[h.id, h.content] for h in hits.memories],
    "shadows": [[type(h).__name__, h.content] for h in hits if not isinstance(h, oath.MemoryRef)]}))
"#;
    let (_, observation) = run_code(&lab, &seeded, &code(body), lab.grants());
    let r = printed(&observation, "r=");
    assert_eq!(r["outcome"], "SHADOW", "{observation}");
    assert_eq!(
        r["memories"],
        json!([[seeded.memory_id, "deploys go out on Tuesdays"]]),
        "{observation}"
    );
    assert_eq!(
        r["shadows"],
        json!([["ShadowItem", "deploys go out on Fridays"]]),
        "{observation}"
    );
    let reader = lab.db.reader().unwrap();
    let kept = memory_repo::get(&reader, seeded.memory_id)
        .unwrap()
        .unwrap();
    assert_eq!(kept.content, "deploys go out on Tuesdays");
    assert!(kept.forgotten_at.is_none());
}

// A join from code that a child's question ends early marks
// the question read, as the model's join would, so the model's next context no
// longer shows it; the execution's observation names the message, its sender,
// type and words, so the model never misses a question its code consumed, and
// names the child's ending.
//
// A child runs only while its parent waits, which an execution does only; so
// here the question arrives as a child's `agents.message` records it, while the
// code runs and after the model's context was compiled, the moment at which
// children will ask.
#[test]
fn a_question_the_codes_join_read_is_named_to_the_model() {
    let servers = Servers::start();
    let lab = Lab::on(servers.host(Kind::Children));
    let seeded = lab.seed();
    let child = seeded.child.unwrap();
    let root = lab.root(seeded.session_id);
    let child_task = agent::get_agent(&lab.db.reader().unwrap(), child)
        .unwrap()
        .unwrap()
        .task_id;
    let body = format!(
        r#"import asyncio
child = oath.AgentHandle({:?})
seen = []
for _ in range(200):
    joined = await child.join()
    if joined.messages:
        seen = [m.type for m in joined.messages]
        break
    await asyncio.sleep(0.05)
print("j=" + json.dumps(seen))
"#,
        child.to_string()
    );
    // The child's question, recorded once the execution has started.
    let asking = {
        let db = Arc::clone(&lab.db);
        let writer = Arc::clone(&lab.writer);
        let clock = Arc::clone(&lab.clock);
        let session_id = seeded.session_id;
        std::thread::spawn(move || {
            use oath_core::time::Clock as _;
            use oath_store::EventStore as _;
            for _ in 0..400 {
                let started = oath_store::SqliteEventStore::from_writer(&writer)
                    .read(&oath_store::EventQuery::for_session(session_id))
                    .unwrap()
                    .iter()
                    .any(|e| matches!(&e.payload, DomainEvent::OperationStarted(s) if s.kind == "python.execute"));
                if started {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            let message = oath_core::agent::AgentMessage {
                id: writer.ids().next(),
                from_agent_id: Some(child),
                to_agent_id: Some(root),
                remote_task_id: None,
                program_task_id: None,
                task_id: child_task,
                r#type: oath_core::agent::MessageType::Question,
                body: "which file holds answer?".to_owned(),
                references: Vec::new(),
                in_reply_to: None,
                priority: oath_core::agent::MessagePriority::default(),
                read_at: None,
                created_at: clock.now(),
            };
            let sent = oath_core::event::AgentMessageSent::try_from(&message).unwrap();
            writer
                .commit(
                    oath_core::event::NewEvent::builder(
                        oath_core::event::StreamRef::agent(root),
                        message.created_at,
                        DomainEvent::AgentMessageSent(sent),
                    )
                    .principal(LOCAL_USER)
                    .session(session_id)
                    .task(child_task)
                    .agent(child)
                    .build(),
                    vec![oath_store::StateMutation::InsertAgentMessage(Box::new(
                        message.clone(),
                    ))],
                )
                .unwrap();
            drop(db);
            message.id
        })
    };
    let (_, observation) = run_code(&lab, &seeded, &code(&body), lab.grants());
    let question: AgentMessageId = asking.join().unwrap();
    assert_eq!(
        printed(&observation, "j="),
        json!(["QUESTION"]),
        "{observation}"
    );
    let read = agent_message::get(&lab.db.reader().unwrap(), question)
        .unwrap()
        .unwrap();
    assert!(read.read_at.is_some(), "the code's join read it");
    assert!(
        observation.contains(&format!(
            "the code's agents.join read message {question} from child agent {child} [QUESTION]"
        )) && observation.contains("which file holds answer?"),
        "{observation}"
    );
    assert!(
        observation.contains(&format!("child agent {child} ended")),
        "{observation}"
    );
}

// A group is convenience, not ownership. Leaving its block by an
// exception cancels the children it delegated and raises the block's own error;
// each child is recorded as any delegation's, its parent the root, and no group
// is recorded.
#[test]
fn leaving_a_group_by_an_exception_cancels_its_children_and_records_no_group() {
    let servers = Servers::start();
    let lab = Lab::on(servers.host(Kind::Children));
    let seeded = lab.seed();
    let body = r#"try:
    async with agents.group() as g:
        await g.delegate("read the parser", "explorer", budget={"max_calls": 2})
        await g.delegate("read the tests", "explorer", budget={"max_calls": 2})
        raise ValueError("changed my mind")
except ValueError as e:
    print("g=" + json.dumps([str(e), [a.id for a in g.agents], len(g.not_cancelled)]))
"#;
    let (started, observation) = run_code(&lab, &seeded, &code(body), lab.grants());
    let g = printed(&observation, "g=");
    assert_eq!(g[0], "changed my mind", "{observation}");
    assert_eq!(g[2], 0);
    let root = lab.root(seeded.session_id);
    let reader = lab.db.reader().unwrap();
    for id in g[1].as_array().unwrap() {
        let id: oath_core::ids::AgentId = serde_json::from_value(id.clone()).unwrap();
        let child = agent::get_agent(&reader, id).unwrap().unwrap();
        assert_eq!(child.status, AgentStatus::Cancelled);
        assert_eq!(child.lineage.parent_agent_id, Some(root));
    }
    assert_eq!(
        calls_of(&lab, &seeded, "agents.cancel", started.id).len(),
        2
    );
    assert!(
        !lab.events(seeded.session_id)
            .iter()
            .any(|e| e.event_type.as_str().contains("group")),
        "no group is recorded"
    );
}

// Leaving a group's block joins its children, the join waiting inside
// the execution while they run, as a child runs while its parent waits; nothing
// is cancelled, and `joined` holds each child's result.
#[test]
fn leaving_a_group_joins_its_children_inside_the_execution() {
    let servers = Servers::start();
    let lab = Lab::on(servers.host(Kind::Children));
    let seeded = lab.seed();
    let body = r#"async with agents.group() as g:
    await g.delegate("read the parser", "explorer", budget={"max_calls": 2})
print("g=" + json.dumps([len(g.joined.results), g.joined.still_running["agent_ids"]]))
"#;
    lab.turn(
        &seeded,
        &[
            python(&code(body)),
            text("nothing to add"),
            text("done"),
            text("done"),
        ],
        lab.grants(),
    );
    let (_, _, observation) = lab.execution(seeded.session_id);
    assert_eq!(printed(&observation, "g="), json!([1, []]), "{observation}");
    let children = lab.children_of(seeded.session_id, "explorer");
    let delegated = children.last().unwrap();
    assert_ne!(
        delegated.status,
        AgentStatus::Cancelled,
        "nothing cancelled"
    );
    assert!(
        agent::result_for_agent(&lab.db.reader().unwrap(), delegated.id)
            .unwrap()
            .is_some(),
        "the group's join read its result"
    );
}

// ("Typed values"), as built (amended after the sweep): a command's run and a
// process's start name their operations, as every result does, so a proposal
// can cite either; a value that names no operation is refused
// `InvalidArguments` before anything is sent, a value JSON cannot write is
// refused the same way, and neither leaves a call waiting on the channel.
#[test]
fn a_proposal_cites_a_run_or_a_start_by_its_operation_and_a_value_naming_none_is_refused() {
    let lab = Lab::new();
    let seeded = lab.seed();
    let body = r#"run = await oath.proc.run(["echo", "tests pass"])
server = await oath.proc.start(["sleep", "30"])
made = await memory.propose("echo says the tests pass", "FACT", cites=[run, server])
await server.stop(grace_ms=100)
refused = []
for bad in ([object()], [oath.ProcessHandle(server.id)], [{"lines": []}]):
    try:
        await memory.propose("a claim citing nothing", "FACT", cites=bad)
        refused.append("sent")
    except oath.InvalidArguments as e:
        refused.append("operation_id" in str(e))
try:
    await memory.search(object())
    unwritable = "sent"
except oath.InvalidArguments:
    unwritable = "refused"
print("c=" + json.dumps({"run": [type(run).__name__, run.ok, run.operation_id],
    "limit": [run.limit_reached, "limit_reached" in run.as_dict()],
    "start": server.operation_id, "outcome": made.outcome, "refused": refused,
    "unwritable": unwritable, "pending": list(oath._channel._pending)}))
"#;
    let (started, observation) = run_code(&lab, &seeded, &code(body), lab.grants());
    let c = printed(&observation, "c=");
    let ran = calls_of(&lab, &seeded, "exec", started.id);
    let start = calls_of(&lab, &seeded, "process.start", started.id);
    assert_eq!(
        c["run"],
        json!(["RunResult", true, ran[0].0]),
        "{observation}"
    );
    assert_eq!(c["start"], json!(start[0].0));
    // A run's record names the bound its sandbox reached, as `exec`'s result
    // does, None for one that reached none.
    assert_eq!(c["limit"], json!([null, true]));
    assert_eq!(c["outcome"], "SHADOW");
    let proposed = calls_of(&lab, &seeded, "memory.propose", started.id);
    assert_eq!(proposed.len(), 1, "only the citing proposal was sent");
    assert_eq!(
        proposed[0].1["cites"],
        json!([ran[0].0, start[0].0]),
        "it cites the run and the start"
    );
    assert_eq!(c["refused"], json!([true, true, true]));
    assert_eq!(c["unwritable"], "refused");
    assert_eq!(c["pending"], json!([]), "no call is left waiting");
    assert!(
        calls_of(&lab, &seeded, "memory.search", started.id).is_empty(),
        "nothing was sent"
    );
}

// ("Names", "Documentation"), as built (amended after the sweep): an MCP tool's
// arguments are its keyword arguments, whatever they are named, so one named
// `tool` reaches the tool by its proxy and by `integrations.call` alike, as an
// export's does by `oath.skills`; and an unselected tool's refusal is
// `NotFound`, as the docstrings say.
#[test]
fn an_mcp_tools_argument_named_tool_reaches_it_by_proxy_and_by_call() {
    let servers = Servers::start();
    let lab = Lab::on(servers.host(Kind::Extensions));
    let seeded = lab.seed();
    let body = r#"from oath import skills
by_proxy = await integrations.mcp.tracker.get_issue(id=9, tool="lint")
by_call = await integrations.call("mcp.tracker.get_issue", id=10, tool="fmt")
try:
    await skills.invoke("skill.nothing.here", tool="lint")
    export = "ran"
except oath.OathError as e:
    export = "host"
docs = [integrations.call.__doc__, integrations.mcp.tracker.close_issue.__doc__]
print("t=" + json.dumps({"kinds": [type(by_proxy).__name__, type(by_call).__name__],
    "export": export, "not_found": ["NotFound" in d for d in docs],
    "unsupported": ["Unsupported" in d for d in docs]}))
"#;
    let (started, observation) = run_code(&lab, &seeded, &code(body), lab.grants());
    let t = printed(&observation, "t=");
    assert_eq!(
        t["kinds"],
        json!(["ToolResult", "ToolResult"]),
        "{observation}"
    );
    assert_eq!(t["export"], "host", "the export's `tool` reached the host");
    assert_eq!(t["not_found"], json!([true, true]));
    assert_eq!(t["unsupported"], json!([false, false]));
    let called = calls_of(&lab, &seeded, "mcp.tracker.get_issue", started.id);
    assert_eq!(
        called.iter().map(|(_, a)| a.clone()).collect::<Vec<_>>(),
        vec![
            json!({"id": 9, "tool": "lint"}),
            json!({"id": 10, "tool": "fmt"})
        ],
        "the argument named `tool` is the tool's"
    );
}

// `memory.as_of` sends an instant. An
// aware `datetime` is sent as UTC; a naive one names no instant and is refused
// `InvalidArguments`, saying so, before anything is sent.
#[test]
fn memory_as_of_sends_an_aware_datetime_as_utc_and_refuses_a_naive_one() {
    let lab = Lab::new();
    let seeded = lab.seed();
    let body = r#"import datetime
east = datetime.timezone(datetime.timedelta(hours=5))
then = await memory.as_of("deploys", datetime.datetime(1970, 1, 2, 3, 0, tzinfo=east))
said = []
for at in (datetime.datetime(1970, 1, 2), datetime.date(1970, 1, 2)):
    try:
        await memory.as_of("deploys", at)
        said.append("sent")
    except oath.InvalidArguments as e:
        said.append(str(e))
print("a=" + json.dumps({"kind": type(then).__name__, "said": said}))
"#;
    let (started, observation) = run_code(&lab, &seeded, &code(body), lab.grants());
    let a = printed(&observation, "a=");
    assert_eq!(a["kind"], "MemoryAsOf", "{observation}");
    let said = a["said"].as_array().unwrap();
    assert!(
        said[0].as_str().unwrap().contains("timezone-aware"),
        "{said:?}"
    );
    assert!(said[1].as_str().unwrap().contains("date"), "{said:?}");
    let sent = calls_of(&lab, &seeded, "memory.as_of", started.id);
    assert_eq!(sent.len(), 1, "the naive one was never sent");
    assert_eq!(sent[0].1["at"], "1970-01-01T22:00:00+00:00");
}
