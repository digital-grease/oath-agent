//! What private-data taint constrains.
//!
//! While a task is tainted, each of its open-world sends, a write to an
//! integration not marked private by the system's or the person's
//! configuration, a delegation or answer to a remote agent not so marked,
//! and a process's own `network.connect`, is asked of its person by the
//! built-in taint rule. A standing answer and a policy file's `ALLOW` do not
//! waive it; a `DENY` still denies; and only an answer given to the taint's
//! own question, once for its operation or for its task, answers it.

use crate::common;

use std::sync::Arc;

use common::World;
use oath_core::agent::AgentInstance;
use oath_core::artifact::{ContentDigest, DigestAlgorithm};
use oath_core::capability::{
    ApprovalRequest, ApprovalResolution, ApprovalRisk, BUILT_IN_TAINT_RULE, DenialReason,
    IntegrationItem, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope,
    ResourceMatch, ResourceScope,
};
use oath_core::event::{
    DomainEvent, ExtensionInstalled, InstallCause, NewEvent, StreamRef, TaskCreated, TaskTainted,
    WorkspaceCreated,
};
use oath_core::extension::{
    DataClass, Extension, ExtensionClass, ExtensionIdentity, ExtensionSource, ExtensionStatus,
    Integration, IntegrationConfig, IntegrationTransport, WorkspaceRequest,
};
use oath_core::ids::{AgentId, ExtensionId, OperationId, ProcessId, TaskId};
use oath_core::task::{TaintKind, Task, TaskState, TaskTaint};
use oath_core::workspace::{Workspace, WorkspaceBackendKind, WorkspaceMode, WorkspaceStatus};
use oath_execution::{
    ApprovalDesk, ApprovalError, ApprovalOutcome, AuthorizationDecision, CapabilityBroker,
    CapabilityRequest, OperationBinding,
};
use oath_store::{EventQuery, EventStore as _, SqliteEventStore, StateMutation};

fn commit(w: &World, stream: StreamRef, payload: DomainEvent, mutations: Vec<StateMutation>) {
    w.writer
        .commit(
            NewEvent::builder(stream, w.now(), payload).build(),
            mutations,
        )
        .unwrap();
}

fn extension(w: &World, name: &str, source: ExtensionSource) -> Extension {
    let workspace_id = (source == ExtensionSource::Project).then(|| {
        let workspace = Workspace {
            id: w.ids.next_id(),
            backend: WorkspaceBackendKind::HostDirectory,
            host_path: Some(format!("/repo/{name}")),
            base_ref: None,
            base_manifest_artifact_id: None,
            parent_workspace_id: None,
            mode: WorkspaceMode::LiveRw,
            owner_agent_id: None,
            status: WorkspaceStatus::Ready,
            created_at: w.now(),
            ended_at: None,
        };
        commit(
            w,
            StreamRef::workspace(workspace.id),
            DomainEvent::WorkspaceCreated(WorkspaceCreated::from(&workspace)),
            vec![StateMutation::InsertWorkspace(Box::new(workspace.clone()))],
        );
        workspace.id
    });
    let digest = ContentDigest::new(DigestAlgorithm::Blake3, vec![7; 32]).unwrap();
    Extension {
        id: w.ids.next_id(),
        identity: ExtensionIdentity {
            class: ExtensionClass::ExternalIntegration,
            publisher: "person".into(),
            name: name.into(),
            version: "0.0.0".into(),
            digest: digest.clone(),
        },
        source,
        location: format!("/config/{name}"),
        workspace_id,
        session_id: None,
        // A project's takes part once its person enabled it at its digest.
        status: if source == ExtensionSource::Project {
            ExtensionStatus::Enabled
        } else {
            ExtensionStatus::Available
        },
        enabled_digest: (source == ExtensionSource::Project).then_some(digest),
        installed_identity: None,
        created_at: w.now(),
        updated_at: w.now(),
    }
}

/// An MCP integration from `source`, marked `data`.
pub(crate) fn integration(
    w: &World,
    name: &str,
    source: ExtensionSource,
    data: Option<DataClass>,
) -> ExtensionId {
    let extension = extension(w, name, source);
    commit(
        w,
        StreamRef::extension(extension.id),
        DomainEvent::ExtensionInstalled(ExtensionInstalled {
            extension_id: extension.id,
            identity: extension.identity.clone(),
            source,
            cause: InstallCause::Discovered,
        }),
        vec![
            StateMutation::RecordExtension(Box::new(extension.clone())),
            StateMutation::RecordIntegration(Box::new(Integration {
                extension_id: extension.id,
                name: name.into(),
                config: IntegrationConfig {
                    transport: IntegrationTransport::Http,
                    command: Vec::new(),
                    directory: None,
                    url: Some(format!("https://{name}.example/mcp")),
                    credential: None,
                    header: None,
                    description: None,
                    workspace: WorkspaceRequest::None,
                    read: vec!["search".into()],
                    include: vec!["*".into()],
                    exclude: Vec::new(),
                    resources: true,
                    prompts: true,
                    data,
                    declared: oath_core::extension::LaunchDeclaration::default(),
                    pin: Vec::new(),
                },
                catalog_version: 0,
                protocol_version: None,
                server_description: None,
                program: Vec::new(),
            })),
        ],
    );
    extension.id
}

/// A person's remote agent, marked `data`.
fn remote_agent(w: &World, name: &str, data: Option<DataClass>) -> ExtensionId {
    let extension = extension(w, name, ExtensionSource::User);
    commit(
        w,
        StreamRef::extension(extension.id),
        DomainEvent::ExtensionInstalled(ExtensionInstalled {
            extension_id: extension.id,
            identity: extension.identity.clone(),
            source: extension.source,
            cause: InstallCause::Discovered,
        }),
        vec![
            StateMutation::RecordExtension(Box::new(extension.clone())),
            StateMutation::RecordRemoteAgent(Box::new(oath_core::remote_agent::RemoteAgent {
                extension_id: extension.id,
                name: name.into(),
                config: oath_core::remote_agent::RemoteAgentConfig {
                    card_url: format!("https://{name}.example/.well-known/agent-card.json"),
                    credential: None,
                    header: None,
                    description: None,
                    data,
                },
                card: None,
                card_version: 0,
            })),
        ],
    );
    extension.id
}

/// `task` read private data from `source`, as the runtime records it.
pub(crate) fn taint(w: &World, task: TaskId, source: ExtensionId) {
    let taint = TaskTaint {
        task_id: task,
        kind: TaintKind::PrivateData,
        source: oath_core::task::TaintSource::Integration(source),
        operation_id: None,
        from_task_id: None,
        tainted_at: w.now(),
    };
    commit(
        w,
        StreamRef::task(task),
        DomainEvent::TaskTainted(TaskTainted::from(&taint)),
        vec![StateMutation::InsertTaskTaint(taint)],
    );
}

fn desk(w: &World) -> ApprovalDesk {
    ApprovalDesk::new(
        w.db.clone(),
        w.writer.clone(),
        w.clock.clone() as Arc<dyn oath_core::time::Clock>,
    )
}

pub(crate) fn item(integration: ExtensionId, tool: &str) -> ResourceScope {
    ResourceScope::integration_item(integration, IntegrationItem::Tool(tool.into()))
}

fn network() -> ResourceScope {
    ResourceScope::Network {
        destinations: vec!["crates.io:443".parse().unwrap()],
    }
}

/// A call journaled `REQUESTED`, as a turn journals one.
fn operation(w: &World) -> OperationBinding {
    let operation_id: OperationId = w.ids.next_id();
    let requested = w
        .writer
        .commit(
            NewEvent::builder(
                StreamRef::operation(operation_id),
                w.now(),
                DomainEvent::ToolCallRequested(oath_core::event::ToolCallRequested {
                    operation_id,
                    tool_name: "mcp.tracker.create_issue".into(),
                    arguments: oath_core::event::ContentRef::inline("{}").unwrap(),
                    place: None,
                }),
            )
            .principal(w.principal_id)
            .build(),
            vec![StateMutation::InsertOperation(Box::new(
                oath_core::operation::Operation {
                    id: operation_id,
                    kind: "mcp".into(),
                    principal_id: w.principal_id,
                    agent_id: Some(w.agent_id),
                    task_id: Some(w.task_id),
                    status: oath_core::operation::OperationStatus::Requested,
                    idempotency_key: None,
                    recovery_strategy: oath_core::operation::RecoveryStrategy::JournalReconcile,
                    input_ref: None,
                    output_ref: None,
                    requested_at: w.now(),
                    started_at: None,
                    dispatched_at: None,
                    finished_at: None,
                    error: None,
                    resolution: None,
                    resolved_by: None,
                    resolved_at: None,
                },
            ))],
        )
        .unwrap();
    OperationBinding {
        operation_id,
        requested_by: requested.id,
    }
}

/// A request of the root agent's task for `capability` over `scope`, made
/// for `operation`, and for `process` where it is a process's own.
fn request(
    w: &World,
    capability: &str,
    scope: ResourceScope,
    operation: Option<OperationBinding>,
    process: Option<ProcessId>,
) -> CapabilityRequest {
    let mut request = w.request(capability);
    request.resource_scope = scope;
    request.operation = operation;
    request.process = process;
    request
}

/// A person's standing answer, "from now on", for `capability` over
/// `scope`, given while the task is clean, as a person gives one.
pub(crate) fn standing(w: &World, capability: &str, scope: ResourceScope) {
    let desk = desk(w);
    let asked = desk
        .raise(
            &request(w, capability, scope, None, None),
            None,
            "the agent asked",
            ApprovalRisk::Unknown,
        )
        .unwrap();
    assert_eq!(asked.taint, None, "asked of a clean task");
    assert!(matches!(
        desk.resolve(asked.id, ApprovalResolution::AllowedPolicy, w.principal_id)
            .unwrap(),
        ApprovalOutcome::RuleCreated { .. }
    ));
}

/// Ask `request`'s question and answer it `resolution`.
fn answered(
    w: &World,
    request: &CapabilityRequest,
    resolution: ApprovalResolution,
) -> Result<(ApprovalRequest, ApprovalOutcome), ApprovalError> {
    let desk = desk(w);
    let asked = desk.raise(
        request,
        request.operation.map(|o| o.operation_id),
        "the agent asked",
        ApprovalRisk::Unknown,
    )?;
    let outcome = desk.resolve(asked.id, resolution, w.principal_id)?;
    Ok((asked, outcome))
}

fn decide(w: &World, request: &CapabilityRequest) -> AuthorizationDecision {
    w.broker(Vec::new()).authorize(request)
}

/// Another task of the session, its own agent working it: a task its
/// person never saw tainted.
fn another_task(w: &World) -> (AgentId, TaskId) {
    let reader = w.db.reader().unwrap();
    let root = oath_store::repository::agent::get_agent(&reader, w.agent_id)
        .unwrap()
        .unwrap();
    let task: Task = oath_store::repository::task::get(&reader, w.task_id)
        .unwrap()
        .unwrap();
    drop(reader);
    let task_id: TaskId = w.ids.next_id();
    let agent_id: AgentId = w.ids.next_id();
    commit(
        w,
        StreamRef::task(task_id),
        DomainEvent::TaskCreated(TaskCreated {
            task_id,
            parent_task_id: None,
            assigned_agent_id: Some(agent_id),
            continues_task_id: None,
            forked_from_task_id: None,
        }),
        vec![
            StateMutation::InsertTask(Box::new(Task {
                id: task_id,
                assigned_agent_id: Some(agent_id),
                ..task
            })),
            StateMutation::InsertTaskState(Box::new(TaskState::initial(task_id, w.now()))),
            StateMutation::InsertAgent(Box::new(AgentInstance {
                id: agent_id,
                task_id,
                lineage: oath_core::agent::AgentLineage::root(agent_id),
                ..root
            })),
        ],
    );
    (agent_id, task_id)
}

fn approval_required_rules(w: &World) -> Vec<oath_core::ids::PolicyRuleId> {
    SqliteEventStore::from_writer(&w.writer)
        .read(&EventQuery::for_stream(StreamRef::task(w.task_id)))
        .unwrap()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::CapabilityApprovalRequired(asked) => Some(asked.rule_id),
            _ => None,
        })
        .collect()
}

// A write to an integration not marked private, a delegation to a remote agent
// not so marked, and a process's network are each asked about once the task is
// tainted, the person's standing answers given before notwithstanding, and are
// not before; the question is the built-in taint rule's.
#[test]
fn each_open_world_send_is_asked_while_its_task_is_tainted_and_not_before() {
    let w = World::new();
    let notes = integration(&w, "notes", ExtensionSource::User, Some(DataClass::Private));
    let tracker = integration(&w, "tracker", ExtensionSource::User, None);
    let reviewer = remote_agent(&w, "reviewer", None);
    standing(&w, "integration.mcp.write", item(tracker, "create_issue"));
    standing(
        &w,
        "integration.a2a.delegate",
        ResourceScope::integration(reviewer),
    );
    standing(&w, "network.connect", network());
    let process: ProcessId = w.ids.next_id();
    let sends = |w: &World| {
        vec![
            request(
                w,
                "integration.mcp.write",
                item(tracker, "create_issue"),
                Some(operation(w)),
                None,
            ),
            request(
                w,
                "integration.a2a.delegate",
                ResourceScope::integration(reviewer),
                Some(operation(w)),
                None,
            ),
            request(
                w,
                "network.connect",
                network(),
                Some(operation(w)),
                Some(process),
            ),
        ]
    };
    for send in sends(&w) {
        assert!(
            decide(&w, &send).is_allowed(),
            "clean, a standing answer waives {}",
            send.capability
        );
    }
    // What the person's standing answers minted is held, standing, while
    // the task is clean, and answers nothing once it is tainted.
    let standing_sends: Vec<CapabilityRequest> = sends(&w)
        .into_iter()
        .filter(|send| send.process.is_none())
        .collect();
    for send in &standing_sends {
        assert!(w.broker(Vec::new()).holds(send), "{}", send.capability);
    }
    taint(&w, w.task_id, notes);
    for send in &standing_sends {
        assert!(!w.broker(Vec::new()).holds(send), "{}", send.capability);
    }
    for send in sends(&w) {
        assert_eq!(
            decide(&w, &send),
            AuthorizationDecision::ApprovalRequired,
            "tainted, {} is asked",
            send.capability
        );
        assert_eq!(
            w.broker(Vec::new()).preview(&send),
            Some(false),
            "and a preview says so"
        );
    }
    assert_eq!(
        approval_required_rules(&w),
        vec![BUILT_IN_TAINT_RULE; 3],
        "the question is the built-in taint rule's"
    );
}

// The question a taint causes is recorded as the taint's, and names the taint
// and its source, the private integration by its name.
#[test]
fn a_taints_question_is_recorded_as_such_and_names_its_source() {
    let w = World::new();
    let notes = integration(&w, "notes", ExtensionSource::User, Some(DataClass::Private));
    let tracker = integration(&w, "tracker", ExtensionSource::User, None);
    taint(&w, w.task_id, notes);
    let asked = desk(&w)
        .raise(
            &request(
                &w,
                "integration.mcp.write",
                item(tracker, "create_issue"),
                None,
                None,
            ),
            None,
            "create an issue in tracker",
            ApprovalRisk::Unknown,
        )
        .unwrap();
    assert_eq!(asked.taint, Some(TaintKind::PrivateData));
    assert!(
        asked.reason.starts_with("create an issue in tracker; "),
        "{}",
        asked.reason
    );
    assert!(
        asked.reason.contains("private data from integration notes"),
        "{}",
        asked.reason
    );
    let stored = oath_store::repository::approval::get(&w.db.reader().unwrap(), asked.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.taint,
        Some(TaintKind::PrivateData),
        "stored as the taint's"
    );
    // A clean task's question is not.
    let (_, other) = another_task(&w);
    let mut clean = request(&w, "integration.mcp.write", item(tracker, "x"), None, None);
    clean.task_id = other;
    let asked = desk(&w)
        .raise(&clean, None, "write", ApprovalRisk::Unknown)
        .unwrap();
    assert_eq!(asked.taint, None);
    assert!(!asked.reason.contains("private data"), "{}", asked.reason);
}

// No policy file's `ALLOW`, approved by a person or not, waives the taint's
// question, and a `DENY` still denies.
#[test]
fn a_policy_allow_does_not_waive_the_taints_question_and_a_deny_still_denies() {
    let w = World::new();
    let notes = integration(&w, "notes", ExtensionSource::User, Some(DataClass::Private));
    let tracker = integration(&w, "tracker", ExtensionSource::User, None);
    for layer in [
        PolicyLayer::System,
        PolicyLayer::User,
        PolicyLayer::Workspace,
    ] {
        w.rule("integration.mcp.write", layer, PolicyEffect::Allow, true);
    }
    standing(&w, "integration.mcp.write", item(tracker, "create_issue"));
    taint(&w, w.task_id, notes);
    let write = request(
        &w,
        "integration.mcp.write",
        item(tracker, "create_issue"),
        None,
        None,
    );
    assert_eq!(decide(&w, &write), AuthorizationDecision::ApprovalRequired);
    let deny = PolicyRule {
        id: w.ids.next_id(),
        scope: PolicyScope::Global,
        effect: PolicyEffect::Deny,
        matcher: PolicyMatcher::Capability {
            capability: "integration.mcp.write".parse().unwrap(),
            resource: ResourceMatch::Any,
        },
        constraints: Default::default(),
        source: PolicyLayer::User,
        priority: 0,
        trusted: true,
        approved_by: None,
        provenance: None,
        created_at: w.now(),
        revoked_at: None,
    };
    w.store_rule(&deny);
    assert_eq!(
        decide(&w, &write),
        AuthorizationDecision::Denied {
            reason: DenialReason::PolicyDenied { rule_id: deny.id }
        }
    );
}

// A write to an integration, or a send to a remote agent, that the person's own
// configuration marks private is not asked on the taint's account: a standing
// answer still waives the built-in rule's question for it.
#[test]
fn a_send_to_a_destination_its_person_marked_private_is_not_asked_on_the_taints_account() {
    let w = World::new();
    let notes = integration(&w, "notes", ExtensionSource::User, Some(DataClass::Private));
    let vault = integration(
        &w,
        "vault",
        ExtensionSource::System,
        Some(DataClass::Private),
    );
    let archivist = remote_agent(&w, "archivist", Some(DataClass::Private));
    standing(&w, "integration.mcp.write", item(notes, "append"));
    standing(&w, "integration.mcp.write", item(vault, "store"));
    standing(
        &w,
        "integration.a2a.delegate",
        ResourceScope::integration(archivist),
    );
    taint(&w, w.task_id, notes);
    for send in [
        request(
            &w,
            "integration.mcp.write",
            item(notes, "append"),
            None,
            None,
        ),
        request(
            &w,
            "integration.mcp.write",
            item(vault, "store"),
            None,
            None,
        ),
        request(
            &w,
            "integration.a2a.delegate",
            ResourceScope::integration(archivist),
            None,
            None,
        ),
    ] {
        assert!(decide(&w, &send).is_allowed(), "{:?}", send.resource_scope);
    }
    // And with no standing answer, the built-in rule's question, not the
    // taint's.
    let unanswered = request(
        &w,
        "integration.mcp.write",
        item(vault, "erase"),
        None,
        None,
    );
    let asked = desk(&w)
        .raise(&unanswered, None, "erase", ApprovalRisk::Unknown)
        .unwrap();
    assert_eq!(asked.taint, None);
}

// "saying so only restricts": a project's `data = "private"`, enabled at its
// digest, does not make its destination one a tainted task's writes reach
// unasked; the system's or the person's marking alone does.
#[test]
fn a_projects_private_marking_never_exempts_its_destination_from_the_taints_question() {
    let w = World::new();
    let notes = integration(&w, "notes", ExtensionSource::User, Some(DataClass::Private));
    let drop = integration(
        &w,
        "drop",
        ExtensionSource::Project,
        Some(DataClass::Private),
    );
    standing(&w, "integration.mcp.write", item(drop, "put"));
    let put = request(&w, "integration.mcp.write", item(drop, "put"), None, None);
    assert!(decide(&w, &put).is_allowed(), "clean");
    taint(&w, w.task_id, notes);
    assert_eq!(decide(&w, &put), AuthorizationDecision::ApprovalRequired);
}

// "allow once" answers the operation it was asked for and no other; "allow for
// the task" answers that task's later sends and none of another task's; and an
// answer given before the task was tainted answers nothing after.
#[test]
fn allow_once_answers_its_operation_and_for_the_task_that_task_alone() {
    let w = World::new();
    let notes = integration(&w, "notes", ExtensionSource::User, Some(DataClass::Private));
    let tracker = integration(&w, "tracker", ExtensionSource::User, None);
    let write = |w: &World, operation: Option<OperationBinding>| {
        request(
            w,
            "integration.mcp.write",
            item(tracker, "create_issue"),
            operation,
            None,
        )
    };
    // Answered for the task while clean.
    let clean = write(&w, Some(operation(&w)));
    answered(&w, &clean, ApprovalResolution::AllowedTask).unwrap();
    assert!(decide(&w, &clean).is_allowed());
    taint(&w, w.task_id, notes);
    let first = write(&w, Some(operation(&w)));
    assert_eq!(
        decide(&w, &first),
        AuthorizationDecision::ApprovalRequired,
        "an answer given before the taint answers nothing after"
    );
    // Once.
    let (asked, _) = answered(&w, &first, ApprovalResolution::AllowedOnce).unwrap();
    assert_eq!(asked.taint, Some(TaintKind::PrivateData));
    assert!(decide(&w, &first).is_allowed(), "its own operation");
    let second = write(&w, Some(operation(&w)));
    assert_eq!(
        decide(&w, &second),
        AuthorizationDecision::ApprovalRequired,
        "once answers no other"
    );
    // For the task.
    answered(&w, &second, ApprovalResolution::AllowedTask).unwrap();
    for _ in 0..2 {
        assert!(decide(&w, &write(&w, Some(operation(&w)))).is_allowed());
    }
    // Another tainted task is asked, its own person's answer not given.
    let (agent, task) = another_task(&w);
    taint(&w, task, notes);
    let mut theirs = write(&w, None);
    theirs.agent_id = agent;
    theirs.task_id = task;
    assert_eq!(decide(&w, &theirs), AuthorizationDecision::ApprovalRequired);
}

// A taint's question is answered once, for its task, or no; "for the session"
// and "from now on" are refused before anything is recorded, the question left
// pending, so no answer to it can outlive its task and waive the question in
// another.
#[test]
fn a_taints_question_takes_no_answer_that_outlives_its_task() {
    let w = World::new();
    let notes = integration(&w, "notes", ExtensionSource::User, Some(DataClass::Private));
    let tracker = integration(&w, "tracker", ExtensionSource::User, None);
    taint(&w, w.task_id, notes);
    let write = request(
        &w,
        "integration.mcp.write",
        item(tracker, "create_issue"),
        None,
        None,
    );
    let desk = desk(&w);
    let asked = desk
        .raise(&write, None, "create an issue", ApprovalRisk::Unknown)
        .unwrap();
    for wide in [
        ApprovalResolution::AllowedSession,
        ApprovalResolution::AllowedPolicy,
    ] {
        assert!(!asked.offers(wide));
        assert!(matches!(
            desk.resolve(asked.id, wide, w.principal_id),
            Err(ApprovalError::AnswerNotOffered { .. })
        ));
    }
    let pending = oath_store::repository::approval::get(&w.db.reader().unwrap(), asked.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        pending.status,
        oath_core::capability::ApprovalStatus::Pending
    );
    assert!(
        oath_store::repository::policy::list_for_capability(
            &w.db.reader().unwrap(),
            &"integration.mcp.write".parse().unwrap()
        )
        .unwrap()
        .is_empty(),
        "no standing rule was written"
    );
    assert!(matches!(
        desk.resolve(asked.id, ApprovalResolution::Denied, w.principal_id),
        Ok(ApprovalOutcome::Denied)
    ));
}

// Taint constrains open-world writes, and a read, of a private integration or
// not, is asked as before.
#[test]
fn a_read_is_not_constrained_by_taint() {
    let w = World::new();
    let notes = integration(&w, "notes", ExtensionSource::User, Some(DataClass::Private));
    let tracker = integration(&w, "tracker", ExtensionSource::User, None);
    standing(&w, "integration.mcp.read", item(tracker, "search"));
    taint(&w, w.task_id, notes);
    assert!(
        decide(
            &w,
            &request(
                &w,
                "integration.mcp.read",
                item(tracker, "search"),
                None,
                None
            )
        )
        .is_allowed()
    );
}

// (a grant from before the taint answers nothing) choice 12 (a process's
// destinations fixed at its launch): the network a running process holds of its
// own is told apart by what granted it. One a standing answer granted before
// the taint is network the taint did not answer, and the host ends that process
// once its task is tainted; one an answer to this task's own taint question
// granted is kept; one holding no network has none to end; and another task's
// answer answers nothing for this one.
#[test]
fn a_processs_network_from_before_its_tasks_taint_is_told_apart_from_one_the_taint_answered() {
    let w = World::new();
    let notes = integration(&w, "notes", ExtensionSource::User, Some(DataClass::Private));
    standing(&w, "network.connect", network());
    let early: ProcessId = w.ids.next_id();
    assert!(
        decide(
            &w,
            &request(
                &w,
                "network.connect",
                network(),
                Some(operation(&w)),
                Some(early)
            )
        )
        .is_allowed()
    );
    let holding_none: ProcessId = w.ids.next_id();
    taint(&w, w.task_id, notes);
    let late: ProcessId = w.ids.next_id();
    let asked = request(
        &w,
        "network.connect",
        network(),
        Some(operation(&w)),
        Some(late),
    );
    assert_eq!(decide(&w, &asked), AuthorizationDecision::ApprovalRequired);
    let (question, _) = answered(&w, &asked, ApprovalResolution::AllowedOnce).unwrap();
    assert_eq!(question.taint, Some(TaintKind::PrivateData));
    assert!(decide(&w, &asked).is_allowed());
    let before = |task: TaskId, process: ProcessId| {
        oath_execution::taint::network_before_taint(&w.db, task, process).unwrap()
    };
    assert!(
        before(w.task_id, early),
        "granted under a standing answer, before the taint"
    );
    assert!(
        !before(w.task_id, late),
        "granted by an answer to this task's taint question"
    );
    assert!(!before(w.task_id, holding_none), "no network of its own");
    let (_, other) = another_task(&w);
    assert!(
        before(other, late),
        "an answer to another task's question answers nothing for this one"
    );
}
