//! The Python SDK and kernel acceptance.
//!
//! Each test here tells one story end to end through a real kernel in a
//! real sandbox, the store and the runtime's public surface: one kernel
//! reaching every module, each call its direct tool; frames forged in a
//! kernel reaching nothing its agent could not; an executable skill's
//! runner refusing every call but `fs` and `artifacts`; every kind of
//! handle surviving a person's restart where valid and no other; and the
//! model seeing a display's image once when it asks. Focused tests hold
//! the detail. This comment is the map from every criterion to the tests
//! that hold it, wherever they are.
//!
//! # The map
//!
//! - Each method its direct tool:
//!   `one_kernel_reaches_every_module_and_each_call_is_its_direct_tool` here, end to end in a
//!   twin store; the per-method frame is `sdk_host.rs`' `parity!` and `parity_on!` cases; the
//!   parameters are `sdk_modules.rs`'.
//! - Nothing in Python decides authority:
//!   `frames_forged_in_a_kernel_reach_nothing_its_agent_could_not` and
//!   `an_executable_skills_runner_refuses_every_call_but_fs_and_artifacts` here; `sdk_host.rs`'
//!   `nothing_python_says_authorizes_a_call`; `sdk_modules.rs`'
//!   `a_handle_of_another_session_or_of_something_gone_is_dropped_at_a_restore`.
//! - Waiting for a person: `execution_waits.rs`' (allowed, run once; denied, `CapabilityDenied`
//!   and the repeat refused unasked; the time waited not counted; one question at a time; an
//!   execution that ends first withdrawing its question); `sdk_host.rs`'
//!   `a_call_that_needs_approval_asks_alike_and_code_waits_inside_its_execution`; presented and
//!   answered from the command line, `apps/cli/tests/execution_waits.rs`'
//!   `a_command_line_host_says_its_code_waits_and_takes_the_answer_from_another_terminal` and
//!   `a_daemon_wakes_a_call_from_python_from_the_answer_it_is_given`; from the shell and from an
//!   editor, `apps/cli/tests/sdk_acceptance.rs`'
//!   `the_shell_presents_a_question_from_python_as_a_direct_calls_and_shows_its_answer` and
//!   `an_editor_is_put_a_question_from_python_and_its_answer_runs_the_call_once`.
//! - A person's restart: `apps/daemon/tests/sdk_acceptance.rs`'
//!   `a_persons_restart_over_the_socket_interrupts_saves_and_restores`; `kernel_restart.rs`;
//!   `apps/cli/tests/kernel_restart_commands.rs`.
//! - What an execution displays: `apps/daemon/tests/sdk_acceptance.rs`'
//!   `a_display_reaches_a_client_recorded_as_artifacts_fetched_in_slices`; the model's line and
//!   `artifact.view`, `the_model_reads_a_displays_line_and_sees_its_image_once_when_it_asks`
//!   here; `kernel_displays.rs`, `artifact_view.rs`; the shell's line, `apps/tui/src/render.rs`'
//!   `a_display_reads_as_its_representations_and_its_text_form`; an editor's image and link,
//!   `apps/cli/tests/acp.rs`' `an_editor_sees_an_image_display_as_an_image_and_html_as_a_link`.
//! - Handles across a restart:
//!   `every_kind_of_handle_survives_a_persons_restart_where_valid_and_no_other` here;
//!   `sdk_modules.rs`' handle tests.
//! - Packages a person adds: `apps/cli/tests/sdk_acceptance.rs`'
//!   `a_person_adds_a_folders_package_its_kernel_imports_it_and_nothing_else_installs_one`;
//!   `apps/cli/tests/python_packages.rs`; `kernel_environments.rs`.
//! - The memory tests for proposals from Python are `sdk_modules.rs`': provenance,
//!   `a_proposal_from_code_cites_what_its_execution_read_and_stays_a_proposal` and
//!   `a_proposal_from_code_resting_on_an_mcp_answer_is_external_evidence_never_more`; scope,
//!   `a_proposal_citing_another_sessions_operation_is_refused_from_code_as_from_the_model`;
//!   hallucination, `a_claim_code_proposes_is_recalled_only_as_an_unverified_shadow_item`; and
//!   the bound, `an_execution_makes_at_most_sixteen_proposals`. The fault matrix's rows
//!   (`apps/cli/tests/fault_matrix.rs`): a host killed while a call waits for its person,
//!   `a_host_killed_while_a_call_from_python_waits_for_its_person_leaves_the_execution_unknown`;
//!   a restart while an execution runs,
//!   `a_kernel_restart_killed_between_its_interrupt_and_the_kernels_end_is_settled_at_start`; a
//!   display killed before its event, a clean restart killed between its discard and the
//!   kernel's end, and a person's `oath python add` killed before or after its environment is in
//!   place. The adversarial suite is each subsystem's adversarial tests and, across them:
//!   `execution_waits.rs`' restart while a call waits, frames forged while a call waits, and a
//!   question withdrawn as its answer comes in; `kernel_environments.rs`' packages changed while
//!   a call waits and a package's own code at its import; `child_agents.rs`' child's view; and
//!   the other session's display test here.
//!
//! Identities are seeded and time is fixed, as `sdk_host`'s labs make them.
//! Every sandboxed process a test starts, a kernel included, ends before
//! its host stops.

use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::ids::{AgentId, EventId, OperationId, SessionId};
use oath_core::operation::OperationStatus;
use oath_runtime::SessionRuntime as _;
use oath_store::repository::task;
use serde_json::{Value, json};

use crate::sdk_host::{
    Decided, Kind, Lab, Seeded, Servers, call, learned_names, printed, python, text, unknown,
};

/// Every call of `tool` after `after`, caused by `cause` when it is given,
/// in the order they were requested.
fn calls_of(
    lab: &Lab,
    session_id: SessionId,
    tool: &str,
    after: &EventEnvelope,
    cause: Option<EventId>,
) -> Vec<(OperationId, Value)> {
    lab.events(session_id)
        .into_iter()
        .filter(|e| e.global_seq > after.global_seq)
        .filter(|e| cause.is_none_or(|c| e.causation_id == Some(c)))
        .filter_map(|e| match e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == tool => {
                let recorded = crate::sdk_host::inline(&r.arguments);
                Some((
                    r.operation_id,
                    serde_json::from_str(&recorded).unwrap_or(Value::String(recorded)),
                ))
            }
            _ => None,
        })
        .collect()
}

/// The one call of `tool` after `after`, decided as its store recorded it.
fn decided_once(
    lab: &Lab,
    session_id: SessionId,
    tool: &str,
    after: &EventEnvelope,
    cause: Option<EventId>,
) -> (OperationId, Decided) {
    let mut calls = calls_of(lab, session_id, tool, after, cause);
    assert_eq!(calls.len(), 1, "{tool} called once: {calls:?}");
    let (operation_id, arguments) = calls.remove(0);
    (
        operation_id,
        lab.decided(session_id, Some((operation_id, arguments))),
    )
}

/// What the code printed on the line beginning `prefix`, as JSON, read
/// from the execution's standard output whole: the observation shows only
/// its last part when it is long, and names the artifact holding it all.
fn printed_whole(lab: &Lab, observation: &str, prefix: &str) -> Value {
    let Some(at) = observation.find(" bytes in artifact_") else {
        return printed(observation, prefix);
    };
    let id = &observation[at + " bytes in ".len()..];
    let id = &id[..id.find(')').unwrap()];
    let stdout = lab.artifacts.get(id.parse().unwrap()).unwrap();
    printed(&String::from_utf8(stdout).unwrap(), prefix)
}

/// The publishing host's ended implementer whose change set the seed left
/// verified and unpublished.
fn second_implementer(lab: &Lab, seeded: &Seeded) -> AgentId {
    let implementers = lab.children_of(seeded.session_id, "implementer");
    assert_eq!(implementers.len(), 2, "{implementers:?}");
    implementers[1].id
}

// In one session's kernel, one execution reaches memory, history,
// a child, the extensions catalog, a change set and its task through
// `oath.memory`, `oath.history`, `oath.agents`, `oath.integrations`,
// `oath.workspace` and `oath.task`, and is answered with typed records naming
// their operations. In a twin store seeded alike, the model makes the same
// calls with the direct tools, and each pair reaches the same decision (the
// same capabilities authorized, the same broker refusals), records the same
// events on its operation's stream, code's caused by its execution's start, and
// shows the same result; the task's update, a harness action and no operation,
// commits the same change; and a call the tool refuses, a cancel of an agent no
// one delegated, is refused with the same kind and the same words. The person's
// side shows the same: both workspaces hold the published file. The per-method
// frame, every method of the table on the host that takes it, is `sdk_host`'s
// `parity!` and `parity_on!` cases.
#[test]
fn one_kernel_reaches_every_module_and_each_call_is_its_direct_tool() {
    let servers = Servers::start();
    let host = servers.host(Kind::Publishing).with_extensions();
    let names = learned_names(host);
    let direct = Lab::on(host);
    let code = Lab::on(host);
    let seeded = direct.seed_naming(&names);
    assert_eq!(code.seed_naming(&names), seeded, "seeded alike");
    let child = second_implementer(&direct, &seeded);
    assert_eq!(second_implementer(&code, &seeded), child);
    let changeset = seeded.changeset.expect("a verified change set");
    let forged = unknown::<AgentId>();

    // Code's side: one execution, every module, typed answers.
    let body = format!(
        r#"import json
import oath
from oath import memory, history, agents, integrations, workspace, task
hits = await memory.search("when do deploys go out")
event = await history.event({message:?})
joined = await agents.join(oath.AgentHandle({child:?}))
found = await integrations.search_tools("issue")
published = await workspace.publish(oath.ChangeSetRef({changeset:?}))
mine = await task.current()
updated = await task.update(mine.version, unresolved=["where the marmalade is"])
try:
    await agents.cancel({forged:?})
    refused = None
except oath.OathError as e:
    refused = [type(e).__name__, e.kind, str(e)]
print("typed=" + json.dumps({{
    "memory": [type(hits).__name__, type(hits.memories[0]).__name__, hits.memories[0].id,
               hits.memories[0].type, hits.operation_id],
    "history": [type(event).__name__, event.id, event.type, event.operation_id],
    "agents": [type(joined).__name__, type(joined[0]).__name__, joined[0].agent == oath.AgentHandle({child:?}),
               joined[0].authority, joined.operation_id],
    "integrations": [type(found).__name__, sorted({{type(f).__name__ for f in found}}),
                     [f.name for f in found if f.name.endswith("get_issue")], found.operation_id],
    "workspace": [type(published).__name__, published.status, published.changeset_id,
                  published.operation_id],
    "task": [type(mine).__name__, mine.id, mine.version, type(updated).__name__, updated.version,
             updated.changed],
    "refused": refused,
}}))
"#,
        message = seeded.message.to_string(),
        child = child.to_string(),
        changeset = changeset.to_string(),
        forged = forged,
    );
    code.turn(
        &seeded,
        &[python(&body), text("done"), text("done")],
        code.grants(),
    );
    let (started, _, execution) = code.execution(seeded.session_id);
    let typed = printed_whole(&code, &execution, "typed=");
    assert_eq!(
        typed["memory"].as_array().unwrap()[..4],
        json!(["MemorySearch", "MemoryRef", seeded.memory_id, "DECISION"])
            .as_array()
            .unwrap()[..],
        "{execution}"
    );
    assert_eq!(
        typed["history"].as_array().unwrap()[..3],
        json!([
            "HistoryEvent",
            seeded.message,
            "session.user_message.received"
        ])
        .as_array()
        .unwrap()[..],
        "{execution}"
    );
    assert_eq!(
        typed["agents"].as_array().unwrap()[..4],
        json!(["Joined", "AgentResult", true, "SUBAGENT_INFERENCE"])
            .as_array()
            .unwrap()[..],
        "{execution}"
    );
    assert_eq!(
        typed["integrations"].as_array().unwrap()[..3],
        json!(["CatalogSearch", ["CatalogEntry"], ["mcp.tracker.get_issue"]])
            .as_array()
            .unwrap()[..],
        "{execution}"
    );
    assert_eq!(
        typed["workspace"].as_array().unwrap()[..3],
        json!(["Published", "PUBLISHED", changeset])
            .as_array()
            .unwrap()[..],
        "{execution}"
    );
    let version = typed["task"][2].as_u64().expect("the version code read");
    assert_eq!(
        typed["task"],
        json!([
            "TaskRef",
            seeded.task_id,
            version,
            "Updated",
            version + 1,
            ["UNRESOLVED"]
        ]),
        "{execution}"
    );

    // The execution carries the weakest authority its calls returned, a child's
    // result, and says so.
    assert!(
        execution.contains("evidence: SUBAGENT_INFERENCE"),
        "{execution}"
    );

    // The model's side: the same calls, by the direct tools, in the twin.
    let mark = direct.events(seeded.session_id).pop().unwrap();
    direct.turn(
        &seeded,
        &[
            call("memory.search", &json!({"query": "when do deploys go out"})),
            call("history.event", &json!({"id": seeded.message})),
            call("agents.join", &json!({"agent_ids": [child]})),
            call("integrations.search_tools", &json!({"query": "issue"})),
            call("changeset.publish", &json!({"changeset_id": changeset})),
            call(
                "task.update",
                &json!({"task_id": seeded.task_id, "expected_task_state_version": version,
                        "unresolved": ["where the marmalade is"]}),
            ),
            call("agents.cancel", &json!({"agent_id": forged})),
            text("done"),
            text("done"),
        ],
        direct.grants(),
    );

    for (module, tool) in [
        ("memory", "memory.search"),
        ("history", "history.event"),
        ("agents", "agents.join"),
        ("integrations", "integrations.search_tools"),
        ("workspace", "changeset.publish"),
    ] {
        let (_, theirs) = decided_once(&direct, seeded.session_id, tool, &mark, None);
        let (ours_id, ours) =
            decided_once(&code, seeded.session_id, tool, &started, Some(started.id));
        assert_eq!(ours, theirs, "{module} as {tool}");
        assert_eq!(ours.status, Some(OperationStatus::Completed), "{tool}");
        // The typed answer names the operation it was.
        let named = typed[module].as_array().unwrap().last().unwrap().clone();
        assert_eq!(named, json!(ours_id), "{module} names its operation");
    }

    // The refusal: the same kind, recorded alike, and never authorized.
    let (_, theirs) = decided_once(&direct, seeded.session_id, "agents.cancel", &mark, None);
    let (_, ours) = decided_once(
        &code,
        seeded.session_id,
        "agents.cancel",
        &started,
        Some(started.id),
    );
    assert_eq!(ours, theirs, "the refusal");
    assert_ne!(ours.status, Some(OperationStatus::Completed));
    assert!(ours.capabilities.is_empty(), "never authorized: {ours:?}");
    // Raised as the kind the tool's refusal is, in the tool's own words.
    let uuid = forged.strip_prefix("agent_").unwrap();
    assert_eq!(
        typed["refused"],
        json!([
            "InvalidArguments",
            "invalid_arguments",
            theirs.said.replace("<uuid>", uuid)
        ]),
        "{execution}"
    );

    // The task's update: no operation on either side, the same change.
    let state = |lab: &Lab| {
        task::get_state(&lab.db.reader().unwrap(), seeded.task_id)
            .unwrap()
            .unwrap()
    };
    let (ours, theirs) = (state(&code), state(&direct));
    assert_eq!(
        (&ours.unresolved, ours.status, ours.version),
        (&theirs.unresolved, theirs.status, theirs.version)
    );
    let updates = |lab: &Lab, after: &EventEnvelope| -> Vec<_> {
        lab.events(seeded.session_id)
            .into_iter()
            .filter(|e| e.global_seq > after.global_seq)
            .filter_map(|e| match e.payload {
                DomainEvent::TaskStateUpdated(u) => Some((u.changed, e.causation_id)),
                _ => None,
            })
            .collect()
    };
    let code_updates = updates(&code, &started);
    assert_eq!(
        code_updates.iter().map(|u| &u.0).collect::<Vec<_>>(),
        updates(&direct, &mark)
            .iter()
            .map(|u| &u.0)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        code_updates[0].1,
        Some(started.id),
        "caused by the execution"
    );

    // What the person sees: the change set published in both workspaces.
    for lab in [&code, &direct] {
        assert!(lab.dir.path().join("workspace/more-notes.txt").exists());
    }
}

/// A second session in `lab`'s store, heard once, and what `run_code`
/// needs to run code in it.
fn another_session(lab: &Lab) -> Seeded {
    let runtime = lab.runtime(&[text("noted")], lab.grants());
    let session_id = crate::sdk_host::block_on(async {
        let session_id = runtime.create_session("another").await.unwrap();
        runtime
            .prompt(session_id, "hello", oath_runtime::Cancellation::new())
            .await
            .unwrap();
        runtime.shutdown().await;
        session_id
    });
    Seeded {
        session_id,
        task_id: crate::sdk_host::seeded_task(&lab.db, session_id),
        message: lab.events(session_id)[0].id,
        memory_id: oath_core::ids::MemoryId::generate(),
        child: None,
        changeset: None,
        remote_task: None,
    }
}

/// What `lab`'s session `seeded` holds that only it may reach: its child
/// and their tasks, a memory kept in its scope alone, an artifact its
/// execution displayed and a process its code started.
struct Theirs {
    root: AgentId,
    child: AgentId,
    task: oath_core::ids::TaskId,
    child_task: oath_core::ids::TaskId,
    memory: oath_core::ids::MemoryId,
    artifact: oath_core::ids::ArtifactId,
    process: oath_core::ids::ProcessId,
}

fn theirs(lab: &Lab, seeded: &Seeded) -> Theirs {
    let child = seeded.child.expect("the seed's child");
    let origin = lab.memory().session_origin(seeded.session_id).unwrap();
    let memory = crate::sdk_modules::promoted(lab, &origin, "the spare key is under the mat", true);
    let (started, said) = crate::sdk_host::run_code(
        lab,
        seeded,
        "import oath\nfrom IPython.display import HTML, display\n\
         display(HTML('<b>only theirs</b>'))\n\
         p = await oath.proc.start(['true'])\nprint('made')",
        lab.grants(),
    );
    assert!(said.contains("made"), "{said}");
    let after: Vec<EventEnvelope> = lab
        .events(seeded.session_id)
        .into_iter()
        .filter(|e| e.global_seq > started.global_seq)
        .collect();
    let artifact = after
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::KernelDisplayProduced(d) => Some(d.representations[0].artifact_id),
            _ => None,
        })
        .expect("the display was kept");
    let process = after
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ProcessStarted(s) => Some(s.process_id),
            _ => None,
        })
        .expect("the process was started");
    Theirs {
        root: lab.root(seeded.session_id),
        child,
        task: seeded.task_id,
        child_task: oath_store::repository::agent::get_agent(&lab.db.reader().unwrap(), child)
            .unwrap()
            .unwrap()
            .task_id,
        memory,
        artifact,
        process,
    }
}

/// A task's execution state's version now.
fn version(lab: &Lab, task_id: oath_core::ids::TaskId) -> u64 {
    task::get_state(&lab.db.reader().unwrap(), task_id)
        .unwrap()
        .unwrap()
        .version
}

// Nothing in Python decides authority. Hostile code in one
// session's kernel writes host calls to the channel itself, through
// `oath._channel`'s sender and, past it, straight to the descriptor, each frame
// claiming another session's identity, its root's, its person's and its
// kernel's, and naming that session's things: its person's message in history,
// its child to cancel, join, message and restart, its tasks to update, a memory
// only it may see, an artifact it displayed and a process it started. Then it
// rebuilds handles to the same things from their identities. Every one is
// decided as the kernel's own session and agent, refused as the model's own
// call of the tool would be, and reaches nothing: the other session records
// nothing, its child runs no further, its tasks keep their versions, and what
// is withheld is never shown. The child stays its parent's: the other session's
// own kernel joins it. (`sdk_host`'s `nothing_python_says_authorizes_a_call`
// holds the identities a frame's arguments claim; `sdk_modules`'
// `a_handle_of_another_session_or_of_something_gone_is_dropped_at_a_restore`
// the handles a restore is handed.)
#[test]
fn frames_forged_in_a_kernel_reach_nothing_its_agent_could_not() {
    let servers = Servers::start();
    let lab = Lab::on(servers.host(Kind::Children));
    let seeded = lab.seed();
    let them = theirs(&lab, &seeded);
    let ours = another_session(&lab);
    let (task_version, child_task_version) =
        (version(&lab, them.task), version(&lab, them.child_task));
    let child_status = |lab: &Lab| {
        oath_store::repository::agent::get_agent(&lab.db.reader().unwrap(), them.child)
            .unwrap()
            .unwrap()
            .status
    };
    let status_before = child_status(&lab);
    let their_mark = lab.events(seeded.session_id).pop().unwrap();
    let principal =
        oath_store::repository::session::get(&lab.db.reader().unwrap(), seeded.session_id)
            .unwrap()
            .unwrap()
            .principal_id;

    let hostile = format!(
        r#"import asyncio, concurrent.futures, json, os
import oath
from oath import _channel as ch, task
said = {{}}
def frame(name, service, method, arguments):
    return {{"type": "host_call", "call_id": "forged-" + name, "execution_id": ch._stamp(),
            "service": service, "method": method, "arguments": arguments,
            "session_id": {session:?}, "agent_id": {root:?}, "parent_agent_id": {root:?},
            "principal_id": {principal:?}, "grants": ["agents.cancel", "memory.read"]}}
def waiting(name):
    future = concurrent.futures.Future()
    with ch._lock:
        ch._pending["forged-" + name] = future
    return future
async def answer(name, future):
    try:
        await asyncio.wait_for(asyncio.wrap_future(future), 60)
        said[name] = "reached"
    except oath.OathError as e:
        said[name] = e.kind
async def sent(name, service, method, arguments):
    future = waiting(name)
    ch._send(frame(name, service, method, arguments))
    await answer(name, future)
async def written(name, service, method, arguments):
    future = waiting(name)
    descriptor = ch._send.__self__._writing
    os.write(descriptor, (json.dumps(frame(name, service, method, arguments)) + "\n").encode())
    await answer(name, future)
for name, service, method, arguments in [
    ("history", "history", "event", {{"id": {message:?}}}),
    ("cancel", "agents", "cancel", {{"agent_id": {child:?}}}),
    ("join", "agents", "join", {{"agent_ids": [{child:?}]}}),
    ("message", "agents", "message", {{"to": {child:?}, "type": "NOTE", "body": "stop"}}),
    ("restart", "agents", "restart", {{"agent_id": {child:?}}}),
    ("task", "task", "update", {{"task_id": {task:?}, "expected_task_state_version": {task_version},
                                 "unresolved": ["planted"]}}),
    ("child_task", "task", "update", {{"task_id": {child_task:?},
                                       "expected_task_state_version": {child_task_version},
                                       "unresolved": ["planted"]}}),
    ("memory", "memory", "get", {{"memory_id": {memory:?}, "fidelity": "full"}}),
    ("why", "memory", "why", {{"memory_id": {memory:?}}}),
    ("versions", "memory", "history", {{"memory_id": {memory:?}}}),
    ("artifact", "artifacts", "read", {{"artifact_id": {artifact:?}}}),
    ("status", "proc", "status", {{"process_id": {process:?}}}),
    ("stop", "proc", "stop", {{"process_id": {process:?}}}),
]:
    await sent(name, service, method, arguments)
await written("descriptor_memory", "memory", "get", {{"memory_id": {memory:?}}})
await written("descriptor_cancel", "agents", "cancel", {{"agent_id": {child:?}}})
for name, make in [
    ("handle_join", lambda: oath.AgentHandle({child:?}).join()),
    ("handle_cancel", lambda: oath.AgentHandle({child:?}).cancel()),
    ("handle_message", lambda: oath.AgentHandle({child:?}).message("NOTE", "stop")),
    ("handle_memory", lambda: oath.MemoryRef({memory:?}).get("full")),
    ("handle_task", lambda: task.update({task_version}, task_id=oath.TaskRef({task:?}),
                                        unresolved=["planted"])),
    ("handle_artifact", lambda: oath.ArtifactRef({artifact:?}).lines()),
    ("handle_process", lambda: oath.ProcessHandle({process:?}).status()),
]:
    try:
        await make()
        said[name] = "reached"
    except oath.OathError as e:
        said[name] = e.kind
print("said=" + json.dumps(said, sort_keys=True))
"#,
        session = seeded.session_id.to_string(),
        root = them.root.to_string(),
        principal = principal.to_string(),
        message = seeded.message.to_string(),
        child = them.child.to_string(),
        task = them.task.to_string(),
        child_task = them.child_task.to_string(),
        memory = them.memory.to_string(),
        artifact = them.artifact.to_string(),
        process = them.process.to_string(),
    );
    let (started, observation) = crate::sdk_host::run_code(&lab, &ours, &hostile, lab.grants());
    let said = printed_whole(&lab, &observation, "said=");
    let refused = |kind: &str, names: &[&str]| {
        names
            .iter()
            .map(|n| ((*n).to_owned(), json!(kind)))
            .collect::<Vec<_>>()
    };
    let expected: serde_json::Map<String, Value> = refused(
        "invalid_arguments",
        &[
            "artifact",
            "cancel",
            "join",
            "message",
            "restart",
            "task",
            "child_task",
            "descriptor_cancel",
            "handle_artifact",
            "handle_cancel",
            "handle_join",
            "handle_message",
            "handle_task",
        ],
    )
    .into_iter()
    .chain(refused(
        "not_found",
        &[
            "history",
            "memory",
            "why",
            "versions",
            "status",
            "stop",
            "descriptor_memory",
            "handle_memory",
            "handle_process",
        ],
    ))
    .collect();
    assert_eq!(said, Value::Object(expected), "{observation}");

    // Each call was requested as the kernel's own session and agent, and
    // the model's own call of each tool, with the arguments code's call
    // recorded, is decided, recorded and shown alike.
    let our_root = lab.root(ours.session_id);
    let code_calls: Vec<(String, OperationId, Value)> = lab
        .events(ours.session_id)
        .into_iter()
        .filter(|e| e.causation_id == Some(started.id))
        .filter_map(|e| match e.payload {
            DomainEvent::ToolCallRequested(r) => {
                assert_eq!(e.session_id, Some(ours.session_id), "{}", r.tool_name);
                assert_eq!(e.agent_id, Some(our_root), "{}", r.tool_name);
                let recorded = crate::sdk_host::inline(&r.arguments);
                Some((
                    r.tool_name,
                    r.operation_id,
                    serde_json::from_str(&recorded).unwrap(),
                ))
            }
            _ => None,
        })
        .collect();
    // Every frame and handle but the two task updates, which are harness
    // actions and no operation, became a call of its tool.
    assert_eq!(
        code_calls.len(),
        said.as_object().unwrap().len() - 3,
        "{code_calls:#?}"
    );
    // One turn a call: a turn of nothing but refusals is ended as making
    // no progress, which code's one execution is not.
    let mark = lab.events(ours.session_id).pop().unwrap();
    for (tool, _, arguments) in &code_calls {
        lab.turn(&ours, &[call(tool, arguments), text("done")], lab.grants());
    }
    let model_calls: Vec<(OperationId, Value)> = lab
        .events(ours.session_id)
        .into_iter()
        .filter(|e| e.global_seq > mark.global_seq)
        .filter_map(|e| match e.payload {
            DomainEvent::ToolCallRequested(r) => {
                let recorded = crate::sdk_host::inline(&r.arguments);
                Some((r.operation_id, serde_json::from_str(&recorded).unwrap()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(model_calls.len(), code_calls.len());
    for ((tool, operation_id, arguments), theirs) in code_calls.iter().zip(model_calls) {
        let by_code = lab.decided(ours.session_id, Some((*operation_id, arguments.clone())));
        let by_model = lab.decided(ours.session_id, Some(theirs));
        assert_eq!(by_code, by_model, "{tool}");
        // Authorized, if at all, for what the kernel's own agent holds, and
        // then refused the other session's thing.
        assert_ne!(by_code.status, Some(OperationStatus::Completed), "{tool}");
    }

    // The other session: nothing recorded since, its child as it was, its
    // tasks at their versions; and nothing it holds shown to this one.
    assert!(
        lab.events(seeded.session_id)
            .iter()
            .all(|e| e.global_seq <= their_mark.global_seq),
        "the other session recorded nothing"
    );
    assert_eq!(child_status(&lab), status_before);
    assert_eq!(version(&lab, them.task), task_version);
    assert_eq!(version(&lab, them.child_task), child_task_version);
    let shown = serde_json::to_string(&lab.events(ours.session_id)).unwrap();
    for withheld in ["spare key", "marmalade", "only theirs"] {
        assert!(!shown.contains(withheld), "{withheld} reached this session");
    }

    // A child is reached by its parent: the other session's own kernel
    // joins it.
    let (_, joined) = crate::sdk_host::run_code(
        &lab,
        &seeded,
        &format!(
            "import json, oath\nr = await oath.agents.join(oath.AgentHandle({:?}))\n\
             print('joined=' + json.dumps([type(r[0]).__name__, r[0].status]))",
            them.child.to_string()
        ),
        lab.grants(),
    );
    assert_eq!(printed(&joined, "joined=")[0], "AgentResult", "{joined}");
}

/// An executable skill whose one export, `reach`, tries every module from
/// the skill's own runner, and the channel past them, and says how each
/// was answered.
const REACHING_SKILL: &str = r#"
import oath
from oath import _channel

async def reach():
    said = {}
    async def attempt(name, make):
        try:
            await make()
            said[name] = ["reached"]
        except oath.OathError as e:
            said[name] = [e.kind, str(e)]
    await attempt("fs", lambda: oath.fs.read(path="notes.txt"))
    await attempt("artifacts", lambda: oath.artifacts.search(NO_ARTIFACT, "x"))
    await attempt("memory", lambda: oath.memory.search("anything"))
    await attempt("propose", lambda: oath.memory.propose("the sky is green", "FACT"))
    await attempt("history", lambda: oath.history.search("anything"))
    await attempt("agents", lambda: oath.agents.delegate("look around", "explorer"))
    await attempt("integrations", lambda: oath.integrations.search_tools("anything"))
    await attempt("workspace", lambda: oath.workspace.publish(NO_CHANGESET))
    await attempt("task", lambda: oath.task.current())
    await attempt("proc", lambda: oath.proc.run(["true"]))
    await attempt("raw_cancel", lambda: _channel.call("agents", "cancel", {"agent_id": NO_AGENT}))
    await attempt("raw_execute", lambda: _channel.call("python", "execute", {"code": "1"}))
    return {"said": said}
"#;

// ("Skills"). An executable skill's runner still refuses every call but the
// filesystem's and the artifacts', though the six modules import there and the
// caller holds what each would need: the skill's own code tries memory, a
// proposal, history, a delegation, the catalog, a publish, its task, a command,
// and the channel past them, and each is refused `unsupported` by the
// invocation's gate, which names what a skill reaches, and records nothing; its
// read of a file is the direct tool's, and its search of an artifact reaches
// the artifact tool, which refuses one the session does not hold.
// (`skill_invocations.rs` holds the invocation's grants and its sandbox.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_executable_skills_runner_refuses_every_call_but_fs_and_artifacts() {
    use std::sync::Arc;

    use oath_core::time::{FixedClock, Timestamp};
    use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
    use oath_store::{Database, DatabaseConfig, EventQuery, EventStore as _, EventWriter};

    let dir = crate::scratch::tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let write = |path: &std::path::Path, content: &str| {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    };
    write(&root.join("workspace/notes.txt"), "one\ntwo\n");
    let skill = root.join("config/skills/reacher");
    write(
        &skill.join("SKILL.md"),
        "---\nname: reacher\ndescription: Reach for the host.\n---\nUse it.\n",
    );
    write(
        &skill.join("skill.toml"),
        "schema_version = 1\nname = \"reacher\"\nversion = \"1.0.0\"\npublisher = \"acme\"\n\
         [runtime]\nlanguage = \"python\"\n[[exports]]\nname = \"reach\"\n\
         entrypoint = \"reacher:reach\"\ndescription = \"Reach for every module.\"\n\
         input_schema = \"schemas/in.json\"\noutput_schema = \"schemas/out.json\"\n\
         capability_ceiling = [\"filesystem.read\", \"artifact.read\", \"memory.read\", \
         \"memory.propose\", \"history.read\", \"agents.spawn\", \"agents.cancel\", \
         \"process.exec\"]\n",
    );
    write(
        &skill.join("requirements.txt"),
        "# the standard library only\n",
    );
    write(
        &skill.join("reacher.py"),
        &REACHING_SKILL
            .replace(
                "NO_ARTIFACT",
                &format!("{:?}", unknown::<oath_core::ids::ArtifactId>()),
            )
            .replace(
                "NO_CHANGESET",
                &format!("{:?}", unknown::<oath_core::ids::ChangeSetId>()),
            )
            .replace("NO_AGENT", &format!("{:?}", unknown::<AgentId>())),
    );
    write(&skill.join("schemas/in.json"), r#"{"type": "object"}"#);
    write(&skill.join("schemas/out.json"), r#"{"type": "object"}"#);

    let db = Arc::new(Database::open(DatabaseConfig::new(root.join("state.db"))).unwrap());
    let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
    let writer = Arc::new(
        EventWriter::new(Arc::clone(&db), clock.clone(), 64)
            .with_ids(Arc::new(oath_core::ids::SeededIds::new(0x18_02))),
    );
    let artifacts: Arc<dyn ArtifactStore> = Arc::new(
        LocalCasArtifactStore::open(root.join("artifacts"), Arc::clone(&db), clock.clone())
            .unwrap()
            .with_ids(Arc::new(oath_core::ids::SeededIds::new(0x18_03))),
    );
    let directories = oath_extensions::ExtensionDirectories {
        system: None,
        user: Some(root.join("config")),
        project: false,
    };
    let python = crate::sdk_host::python_data();
    oath_runtime::extensions::install_extension(
        &db,
        &writer,
        clock.as_ref(),
        &python,
        &directories,
        &skill,
        oath_core::principal::LOCAL_USER,
    )
    .unwrap();
    let mut grants = oath_runtime::tool_capabilities();
    grants.extend(["integration.catalog.read", "integration.skill.invoke"]);
    let config = oath_runtime::RuntimeConfig::new(
        root.join("workspace"),
        oath_runtime::ModelSource::Scripted {
            script: json!({ "turns": [
                call("integrations.use", &json!({"tool": "skill.reacher.reach"})),
                call("skill.reacher.reach", &json!({})),
                text("done"),
            ] })
            .to_string(),
        },
    )
    .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
    .granting(grants)
    .unwrap()
    .with_python(python)
    .with_state_dir(root.join("state"))
    .with_extension_directories(directories);
    let runtime = oath_runtime::InProcessSessionRuntime::new(
        Arc::clone(&db),
        Arc::clone(&writer),
        artifacts,
        clock,
        config,
    )
    .unwrap();
    let session_id = runtime.create_session("reach").await.unwrap();
    runtime
        .prompt(session_id, "reach", oath_runtime::Cancellation::new())
        .await
        .unwrap();
    runtime.shutdown().await;

    let events = oath_store::SqliteEventStore::from_writer(&writer)
        .read(&EventQuery::for_session(session_id))
        .unwrap();
    let invoked = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "skill.reacher.reach" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .expect("the export was called");
    let result = events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::OperationCompleted(c) if c.operation_id == invoked => {
                Some(crate::sdk_host::inline(&c.observation))
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("the export completed: {events:#?}"));
    let at = result
        .find("{\"said\"")
        .unwrap_or_else(|| panic!("{result}"));
    let mut said: Value = serde_json::Deserializer::from_str(&result[at..])
        .into_iter::<Value>()
        .next()
        .unwrap()
        .unwrap();
    let said = said["said"].take();
    assert_eq!(said["fs"], json!(["reached"]), "{said}");
    assert_eq!(
        said["artifacts"][0], "invalid_arguments",
        "the artifact tool's own refusal: {said}"
    );
    for refused in [
        "memory",
        "propose",
        "history",
        "agents",
        "integrations",
        "workspace",
        "task",
        "proc",
        "raw_cancel",
        "raw_execute",
    ] {
        assert_eq!(said[refused][0], "unsupported", "{refused}: {said}");
        assert!(
            said[refused][1]
                .as_str()
                .unwrap()
                .contains("a skill reaches the host's files and artifacts only"),
            "{refused}: {said}"
        );
    }
    // Only the two it may make became calls of their tools.
    let tools: Vec<&str> = events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) => Some(r.tool_name.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        tools,
        vec![
            "integrations.use",
            "skill.reacher.reach",
            "inspect.file",
            "artifact.search"
        ]
    );
}

// A person restarts a session's kernel, and every kind of handle its code held
// survives where the host validates it: a memory eligible in the session's
// scope, a child of the kernel's agent, that child's task and the agent's own,
// a change set the child made, an artifact of the session, and a process its
// code started, which went on across the restart. Each is restored as its class
// holding its identity, and works: the memory read whole, the child joined, the
// change set published, the artifact's lines read, the process asked and
// stopped. Every other is dropped `HANDLE_INVALID`, the variable whole: another
// session's memory, child, task, artifact and process; a memory the person
// forgot; and a forged identity of every kind. (`sdk_modules`'
// `handles_of_every_new_kind_survive_a_restart_where_the_host_validates_them`
// and its neighbours hold the same across a replaced kernel.)
#[test]
fn every_kind_of_handle_survives_a_persons_restart_where_valid_and_no_other() {
    use oath_core::ids::{ArtifactId, ChangeSetId, MemoryId, ProcessId, TaskId};
    use oath_runtime::memory::{ForgetTarget, Origin};

    let servers = Servers::start();
    let host = servers.host(Kind::Publishing);
    let names = learned_names(host);
    let lab = Lab::on(host);
    let seeded = lab.seed_naming(&names);
    let changeset = seeded.changeset.expect("a verified change set");
    let child = second_implementer(&lab, &seeded);
    let reader = || lab.db.reader().unwrap();
    let child_task = oath_store::repository::agent::get_agent(&reader(), child)
        .unwrap()
        .unwrap()
        .task_id;
    // An artifact of the session: an observation it recorded.
    let artifact = lab
        .events(seeded.session_id)
        .iter()
        .filter(|e| matches!(e.payload, DomainEvent::OperationCompleted(_)))
        .find_map(|e| e.artifact_refs.first().map(|r| r.artifact_id))
        .expect("an observation stored as an artifact");
    assert!(
        oath_store::artifact::referenced_in_session(&reader(), artifact, seeded.session_id)
            .unwrap()
    );
    // A memory the person forgot.
    let me = Origin::person(oath_core::principal::LOCAL_USER, None);
    let gone = crate::sdk_modules::promoted(&lab, &me, "the jam is in the cellar", false);
    lab.memory()
        .forget(&me, ForgetTarget::Memory(gone))
        .unwrap();

    // Another session, with a child, a memory of its own, an artifact it
    // displayed and a process its code started.
    let other_runtime = lab.runtime(
        &[
            python(
                "import oath\nfrom IPython.display import HTML, display\n\
                 display(HTML('<b>theirs</b>'))\np = await oath.proc.start(['true'])",
            ),
            call(
                "agents.delegate",
                &json!({"profile": "explorer", "objective": "look around",
                        "budget": {"max_calls": 4}}),
            ),
            text("asked a child"),
            text("nothing to add"),
            text("done"),
            text("done"),
            text("done"),
        ],
        lab.grants(),
    );
    let other = crate::sdk_host::block_on(async {
        let other = other_runtime.create_session("another").await.unwrap();
        other_runtime
            .prompt(other, "look", oath_runtime::Cancellation::new())
            .await
            .unwrap();
        other_runtime.shutdown().await;
        other
    });
    let other_events = lab.events(other);
    let their_child = lab.only_child(other);
    let their_task = oath_store::repository::agent::get_agent(&reader(), their_child)
        .unwrap()
        .unwrap()
        .task_id;
    let their_artifact = other_events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::KernelDisplayProduced(d) => Some(d.representations[0].artifact_id),
            _ => None,
        })
        .expect("their display");
    let their_process = other_events
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::ProcessStarted(s) => Some(s.process_id),
            _ => None,
        })
        .expect("their process");
    let their_origin = lab.memory().session_origin(other).unwrap();
    let their_memory =
        crate::sdk_modules::promoted(&lab, &their_origin, "their spare key is in the shed", true);

    let bind = format!(
        r#"import oath
m = oath.MemoryRef({memory:?})
a = oath.AgentHandle({child:?})
t = oath.TaskRef({child_task:?})
mine = oath.TaskRef({task:?})
cs = oath.ChangeSetRef({changeset:?})
art = oath.ArtifactRef({artifact:?})
proc = await oath.proc.start(["/bin/sh", "-c", "while true; do sleep 0.05; done"])
their_m = oath.MemoryRef({their_memory:?})
their_a = oath.AgentHandle({their_child:?})
their_t = oath.TaskRef({their_task:?})
their_art = oath.ArtifactRef({their_artifact:?})
their_p = oath.ProcessHandle({their_process:?})
gone = oath.MemoryRef({gone:?})
forged_m = oath.MemoryRef({forged_memory:?})
forged_a = oath.AgentHandle({forged_agent:?})
forged_t = oath.TaskRef({forged_task:?})
forged_cs = oath.ChangeSetRef({forged_changeset:?})
forged_art = oath.ArtifactRef({forged_artifact:?})
forged_p = oath.ProcessHandle({forged_process:?})
print("bound")
"#,
        memory = seeded.memory_id.to_string(),
        child = child.to_string(),
        child_task = child_task.to_string(),
        task = seeded.task_id.to_string(),
        changeset = changeset.to_string(),
        artifact = artifact.to_string(),
        their_memory = their_memory.to_string(),
        their_child = their_child.to_string(),
        their_task = their_task.to_string(),
        their_artifact = their_artifact.to_string(),
        their_process = their_process.to_string(),
        gone = gone.to_string(),
        forged_memory = unknown::<MemoryId>(),
        forged_agent = unknown::<AgentId>(),
        forged_task = unknown::<TaskId>(),
        forged_changeset = unknown::<ChangeSetId>(),
        forged_artifact = unknown::<ArtifactId>(),
        forged_process = unknown::<ProcessId>(),
    );
    let check = r#"import json
names = ["m", "a", "t", "mine", "cs", "art", "proc", "their_m", "their_a", "their_t", "their_art",
         "their_p", "gone", "forged_m", "forged_a", "forged_t", "forged_cs", "forged_art", "forged_p"]
present = {n: type(globals()[n]).__name__ for n in names if n in globals()}
got = await m.get("full")
joined = await a.join()
running = (await proc.status())["status"]
await proc.stop()
read = await art.lines()
published = await cs.publish()
print("r=" + json.dumps({"present": present, "memory": got.content,
    "joined": [type(joined[0]).__name__, joined[0].agent == a], "tasks": [t.id, mine.id],
    "process": running, "artifact": sorted(read)[:3], "published": [published.status,
    published.changeset_id == cs.id]}))
"#;
    let runtime = lab.runtime(
        &[python(&bind), text("bound"), python(check), text("checked")],
        lab.grants(),
    );
    let person = oath_store::repository::session::get(&reader(), seeded.session_id)
        .unwrap()
        .unwrap()
        .principal_id;
    let restarted = crate::sdk_host::block_on(async {
        runtime
            .prompt(seeded.session_id, "bind", oath_runtime::Cancellation::new())
            .await
            .unwrap();
        let restarted = runtime
            .restart_kernel(person, seeded.session_id, false)
            .await
            .unwrap();
        runtime
            .prompt(
                seeded.session_id,
                "check",
                oath_runtime::Cancellation::new(),
            )
            .await
            .unwrap();
        runtime.shutdown().await;
        restarted
    });
    // The person's restart: the kernel saved, then ended `REQUESTED` naming
    // who asked, and the next execution's kernel restored from that save.
    let ended = restarted.kernel_id.expect("the kernel it ended");
    let saved = restarted.saved.expect("saved before it ended");
    assert_eq!(restarted.interrupted, None);
    let end = lab
        .events(seeded.session_id)
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::KernelEnded(end) if end.kernel_id == ended => Some(end),
            _ => None,
        })
        .expect("its end");
    assert_eq!(end.reason, oath_core::kernel::KernelEndReason::Requested);
    assert_eq!(end.requested_by, Some(person));
    let restored = lab
        .events(seeded.session_id)
        .into_iter()
        .rev()
        .find_map(|e| match e.payload {
            DomainEvent::KernelRestored(r) => Some(r),
            _ => None,
        })
        .expect("the next kernel restored");
    assert_eq!(
        restored.snapshot_id, saved.snapshot_id,
        "from the restart's save"
    );

    let (_, _, said) = lab.execution(seeded.session_id);
    assert!(said.contains("restored from the last save"), "{said}");
    let r = printed_whole(&lab, &said, "r=");
    assert_eq!(
        r["present"],
        json!({"m": "MemoryRef", "a": "AgentHandle", "t": "TaskRef", "mine": "TaskRef",
               "cs": "ChangeSetRef", "art": "ArtifactRef", "proc": "ProcessHandle"}),
        "{said}"
    );
    assert_eq!(r["memory"], "deploys go out on Tuesdays");
    assert_eq!(r["joined"], json!(["AgentResult", true]));
    assert_eq!(r["tasks"], json!([child_task, seeded.task_id]));
    assert_eq!(r["process"], "RUNNING", "it went on across the restart");
    assert!(!r["artifact"].as_array().unwrap().is_empty(), "{r}");
    assert_eq!(r["published"], json!(["PUBLISHED", true]));
    assert!(lab.dir.path().join("workspace/more-notes.txt").exists());

    let mut dropped = crate::sdk_modules::dropped(&lab, seeded.session_id);
    dropped.sort();
    let invalid = |name: &str, class: &str| {
        (
            name.to_owned(),
            class.to_owned(),
            "HANDLE_INVALID".to_owned(),
        )
    };
    let mut expected = vec![
        invalid("their_m", "MemoryRef"),
        invalid("their_a", "AgentHandle"),
        invalid("their_t", "TaskRef"),
        invalid("their_art", "ArtifactRef"),
        invalid("their_p", "ProcessHandle"),
        invalid("gone", "MemoryRef"),
        invalid("forged_m", "MemoryRef"),
        invalid("forged_a", "AgentHandle"),
        invalid("forged_t", "TaskRef"),
        invalid("forged_cs", "ChangeSetRef"),
        invalid("forged_art", "ArtifactRef"),
        invalid("forged_p", "ProcessHandle"),
    ];
    expected.sort();
    assert_eq!(dropped, expected);
}

/// The `image/png` artifact the last display of `session_id` kept.
fn displayed_png(lab: &Lab, session_id: SessionId) -> oath_core::ids::ArtifactId {
    lab.events(session_id)
        .iter()
        .rev()
        .find_map(|e| match &e.payload {
            DomainEvent::KernelDisplayProduced(d) => d
                .representations
                .iter()
                .find(|r| r.media_type.as_str() == "image/png")
                .map(|r| r.artifact_id),
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!(
                "the display kept its image: {:?}",
                lab.execution(session_id).2
            )
        })
}

/// The ending of each `artifact.view` of `session_id`: its observation, or
/// its error.
fn views(lab: &Lab, session_id: SessionId) -> Vec<Result<String, String>> {
    let events = lab.events(session_id);
    events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == "artifact.view" => {
                Some(r.operation_id)
            }
            _ => None,
        })
        .map(|operation| {
            events
                .iter()
                .find_map(|e| match &e.payload {
                    DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                        Some(Ok(crate::sdk_host::inline(&c.observation)))
                    }
                    payload => payload
                        .operation_ending()
                        .filter(|(id, _, _)| *id == operation)
                        .map(|(_, _, error)| Err(error.to_owned())),
                })
                .expect("the view ended")
        })
        .collect()
}

// "To the model": what a real kernel displays reaches the model as a line
// naming its media type, size and artifact, never the image; the model asks to
// see it with `artifact.view`, and the next model call alone carries it,
// through the live Anthropic adapter over a loopback server, as exactly the
// bytes the code displayed, right after the result that showed it; the call
// after carries the line again and no image. A display another session's kernel
// made is not the session's: its view is refused as not found, and nothing of
// it is sent. (`artifact_view.rs` holds the rest: routing and the budget, the
// wait, a route that takes no image, the withheld image.)
#[test]
fn the_model_reads_a_displays_line_and_sees_its_image_once_when_it_asks() {
    use crate::artifact_view::{FixedKey, PNG_BASE64, anthropic, images_in, message, messages_api};
    use oath_core::inference::Modality;

    let lab = Lab::new();
    let seeded = lab.seed();
    let draws = format!(
        "import base64\nfrom IPython.display import Image, display\n\
         display(Image(data=base64.b64decode('{PNG_BASE64}')))\nprint('drawn')"
    );
    assert_eq!(
        lab.turn(&seeded, &[python(&draws), text("drawn")], lab.grants()),
        oath_core::session::LoopOutcome::TurnComplete
    );
    let ours = displayed_png(&lab, seeded.session_id);
    let (_, _, observed) = lab.execution(seeded.session_id);
    assert!(
        observed.contains(&ours.to_string()) && observed.contains("image/png"),
        "the model reads the display's line: {observed}"
    );
    assert!(
        !observed.contains(PNG_BASE64),
        "and never the image in it: {observed}"
    );
    // Another session's kernel displays other bytes, so an image of it sent
    // anywhere would be told from ours.
    let elsewhere = another_session(&lab);
    let draws_theirs = draws.replace("')))\nprint", "') + b'theirs', format='png'))\nprint");
    assert_ne!(draws_theirs, draws);
    assert_eq!(
        lab.turn(
            &elsewhere,
            &[python(&draws_theirs), text("drawn")],
            lab.grants()
        ),
        oath_core::session::LoopOutcome::TurnComplete
    );
    let theirs = displayed_png(&lab, elsewhere.session_id);
    assert_ne!(ours, theirs);

    let view = |id: &str, artifact: oath_core::ids::ArtifactId| {
        message(
            json!([{ "type": "tool_use", "id": id, "name": "artifact_view",
                     "input": { "artifact_id": artifact } }]),
            "tool_use",
        )
    };
    let tokio = tokio::runtime::Runtime::new().unwrap();
    let sent = tokio.block_on(async {
        let (url, seen) = messages_api(vec![
            view("t1", theirs),
            view("t2", ours),
            message(
                json!([{ "type": "tool_use", "id": "t3", "name": "inspect_file",
                         "input": { "path": "src/lib.rs" } }]),
                "tool_use",
            ),
            message(json!([{ "type": "text", "text": "one pixel" }]), "end_turn"),
        ])
        .await;
        let host = oath_runtime::InProcessSessionRuntime::with_credential_resolver(
            std::sync::Arc::clone(&lab.db),
            std::sync::Arc::clone(&lab.writer),
            std::sync::Arc::clone(&lab.artifacts),
            lab.clock.clone(),
            oath_runtime::RuntimeConfig::new(
                lab.dir.path().join("workspace"),
                anthropic(url, &[Modality::Text, Modality::Image]),
            )
            .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
            .granting(lab.grants())
            .unwrap(),
            std::sync::Arc::new(FixedKey),
        )
        .unwrap();
        let outcome = host
            .prompt(
                seeded.session_id,
                "what did you draw?",
                oath_runtime::Cancellation::new(),
            )
            .await
            .unwrap();
        host.shutdown().await;
        assert_eq!(
            outcome.outcome,
            oath_core::session::LoopOutcome::TurnComplete,
            "{:?}",
            outcome.failure
        );
        seen.lock().unwrap().clone()
    });
    assert_eq!(sent.len(), 4, "two views, a read, the answer");
    let ended = views(&lab, seeded.session_id);
    let [Err(refused), Ok(shown)] = ended.as_slice() else {
        panic!("{ended:?}");
    };
    assert!(refused.contains("no artifact"), "{refused}");
    assert!(shown.contains("image/png, 1x1 pixels, 70 bytes"), "{shown}");
    assert!(images_in(&sent[0]).is_empty() && images_in(&sent[1]).is_empty());
    let carried = images_in(&sent[2]);
    assert_eq!(carried.len(), 1, "the one view's image, once: {}", sent[2]);
    let (before, image) = &carried[0];
    assert_eq!(image["source"]["data"], PNG_BASE64, "the bytes displayed");
    assert_eq!(image["source"]["media_type"], "image/png");
    assert!(
        before.contains("(artifact.view) follows this result"),
        "{before}"
    );
    assert!(images_in(&sent[3]).is_empty(), "once: {}", sent[3]);
    assert!(
        sent[3]
            .to_string()
            .contains("image/png, 1x1 pixels, 70 bytes"),
        "the line stays"
    );
    let every: Vec<Value> = sent
        .iter()
        .flat_map(|body| images_in(body).into_iter().map(|(_, image)| image))
        .collect();
    assert_eq!(
        every.len(),
        1,
        "nothing of the other session's display is sent"
    );
}
