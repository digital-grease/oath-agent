//! What private-data taint constrains: a tainted task's open-world sends.
//!
//! A task that read from a source its person marked `data = "private"` is
//! tainted (`oath_core::task::TaskTaint`, recorded by the runtime in the
//! commit of the result that carried the data in). While it is, each send
//! that could carry that data somewhere its person did not vouch for is
//! asked about by the built-in taint rule
//! ([`oath_core::capability::BUILT_IN_TAINT_RULE`]): the broker turns every
//! verdict for it but a `DENY` into that rule's question, and lets only an
//! answer given to such a question, once for its operation or for its task,
//! answer it. A person's standing answer, a session's answer and a policy
//! file's `ALLOW` do not; a `DENY` still denies.
//!
//! Which requests are such sends is decided here, from the request and the
//! store alone, so the broker, the approval desk and every surface that asks
//! the broker, a model's call and a call from code alike, decide it the same
//! way.

use oath_core::capability::{Capability, GrantIssuer, GrantSubject, ResourceScope};
use oath_core::ids::{ExtensionId, OperationId, ProcessId, TaskId};
use oath_core::task::{TaintKind, TaskTaint};
use oath_store::repository::{
    approval as approval_repo, extension as extension_repo, grant as grant_repo,
    taint as taint_repo,
};
use oath_store::{Database, StoreResult};

use crate::broker::CapabilityRequest;

/// An open-world send a tainted task's person is asked about.
///
/// A local MCP server's or an executable skill's network at its launch is a
/// send of its own, [`OpenWorldSend::ExtensionNetwork`], which [`send_of`]
/// recognizes by the launch's request naming its extension
/// ([`CapabilityRequest::launching`]), so a tainted task's call that would
/// start such a server or skill asks as these do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenWorldSend {
    /// `integration.mcp.write` to an integration that the system's or the
    /// person's configuration does not mark private
    /// ([`oath_core::extension::keeps_private`]).
    McpWrite {
        /// The integration written to.
        integration_id: Option<ExtensionId>,
    },
    /// `integration.a2a.delegate` to a remote agent not marked private: a
    /// task delegated to it, or an answer to a question one of its tasks
    /// asked.
    RemoteAgent {
        /// The remote agent.
        integration_id: Option<ExtensionId>,
    },
    /// `integration.program.delegate` to an agent program not marked private:
    /// it reads the view it is given and sends what it reads to its vendor. Or
    /// `integration.program.search` by one: what it searches for goes by its
    /// vendor to whoever answers the search.
    AgentProgram {
        /// The program.
        integration_id: Option<ExtensionId>,
    },
    /// A process's own `network.connect`: a destination its egress gateway
    /// would let it reach.
    ProcessNetwork,
    /// The `network.connect` a local MCP server's or an executable skill's
    /// runner's launch asks for from its declaration: the destinations its
    /// configuration or manifest names, and those of the stand-ins its `env`
    /// names.
    ///
    /// Asked while the task is tainted even of a server whose
    /// person keeps it private ([`oath_core::extension::keeps_private`]),
    /// whose writes are not: that marking vouches for the integration as a
    /// destination of the agent's writes, and says nothing of the hosts its
    /// process reaches, which its declaration names.
    ExtensionNetwork {
        /// The server or skill being launched.
        integration_id: ExtensionId,
    },
}

/// The integration a request's scope names, if it names one.
const fn integration_of(scope: &ResourceScope) -> Option<ExtensionId> {
    match scope {
        ResourceScope::Integration { integration_id, .. } => Some(*integration_id),
        _ => None,
    }
}

fn is(capability: &Capability, name: &str) -> bool {
    capability.to_string() == name
}

/// Whether `request` is an open-world send, and which.
///
/// A write to an integration, or a task given to a remote agent or an agent
/// program, whose record cannot be found is a send: what cannot be shown to keep data private is
/// asked about, failing closed.
///
/// # Errors
///
/// Returns the store's error.
pub fn send_of(db: &Database, request: &CapabilityRequest) -> StoreResult<Option<OpenWorldSend>> {
    let capability = &request.capability;
    if is(capability, "network.connect") {
        return Ok(Some(match request.launching {
            Some(integration_id) => OpenWorldSend::ExtensionNetwork { integration_id },
            None => OpenWorldSend::ProcessNetwork,
        }));
    }
    let mcp = is(capability, "integration.mcp.write");
    let a2a = is(capability, "integration.a2a.delegate");
    let program = is(capability, "integration.program.delegate")
        || is(capability, "integration.program.search");
    if !mcp && !a2a && !program {
        return Ok(None);
    }
    let integration_id = integration_of(&request.resource_scope);
    let reader = db.reader()?;
    let keeps_private = match integration_id {
        Some(id) => match extension_repo::get(&reader, id)? {
            Some(extension) => {
                let data = if mcp {
                    extension_repo::get_integration(&reader, id)?.and_then(|i| i.config.data)
                } else if program {
                    extension_repo::get_program_agent(&reader, id)?.and_then(|a| a.config.data)
                } else {
                    extension_repo::get_remote_agent(&reader, id)?.and_then(|a| a.config.data)
                };
                oath_core::extension::keeps_private(extension.source, data)
            }
            None => false,
        },
        None => false,
    };
    if keeps_private {
        return Ok(None);
    }
    Ok(Some(if mcp {
        OpenWorldSend::McpWrite { integration_id }
    } else if program {
        OpenWorldSend::AgentProgram { integration_id }
    } else {
        OpenWorldSend::RemoteAgent { integration_id }
    }))
}

/// The taint that makes `request` a question of the built-in taint rule:
/// its task's private-data taint, when the request is an open-world send
/// ([`send_of`]) and the task is tainted; the taint its answer would carry,
/// when it is an agent program's call of a private integration
/// ([`told_to_a_program`]); and the session's, when more of it would be read to
/// a program at work ([`more_of_the_session`]); `None` otherwise.
///
/// # Errors
///
/// Returns the store's error.
pub fn constraining(db: &Database, request: &CapabilityRequest) -> StoreResult<Option<TaskTaint>> {
    constraining_for(db, request, request.operation.map(|o| o.operation_id))
}

/// As [`constraining`], for a request made for `operation_id`, which a question
/// is raised for though the request itself need not name it.
///
/// # Errors
///
/// Returns the store's error.
pub fn constraining_for(
    db: &Database,
    request: &CapabilityRequest,
    operation_id: Option<OperationId>,
) -> StoreResult<Option<TaskTaint>> {
    if let Some(told) = told_to_a_program(db, request)? {
        return Ok(Some(told));
    }
    if send_of(db, request)?.is_none() {
        return Ok(None);
    }
    if let Some(held) = more_of_the_session(db, request, operation_id)? {
        return Ok(Some(held));
    }
    taint_repo::get(&db.reader()?, request.task_id, TaintKind::PrivateData)
}

/// The private data an agent program's call of an integration would have it
/// told: what an integration marked private answers goes on to the program's
/// vendor the moment it is read, so the read is the send, and is asked about as
/// one whatever a standing answer says. `None` for an agent of this host's own,
/// for an integration that is not private, and for a program its person says
/// keeps what it is told.
fn told_to_a_program(db: &Database, request: &CapabilityRequest) -> StoreResult<Option<TaskTaint>> {
    let called = is(&request.capability, "integration.mcp.read")
        || is(&request.capability, "integration.mcp.write");
    let (true, Some(integration_id)) = (called, integration_of(&request.resource_scope)) else {
        return Ok(None);
    };
    let holder = crate::holder::holder_of(db, request.agent_id, request.task_id)?;
    let Some(task) = holder.program() else {
        return Ok(None);
    };
    let reader = db.reader()?;
    let private = extension_repo::get_integration(&reader, integration_id)?
        .is_some_and(|i| oath_core::extension::taints_on_read(i.config.data));
    if !private {
        return Ok(None);
    }
    let program = extension_repo::get_program_agent(&reader, task.integration_id)?;
    let keeps_private = extension_repo::get(&reader, task.integration_id)?
        .zip(program)
        .is_some_and(|(extension, program)| {
            oath_core::extension::keeps_private(extension.source, program.config.data)
        });
    Ok((!keeps_private).then(|| TaskTaint {
        task_id: request.task_id,
        kind: TaintKind::PrivateData,
        integration_id,
        operation_id: request.operation.map(|operation| operation.operation_id),
        from_task_id: None,
        tainted_at: task.created_at,
    }))
}

/// The private data a session holds, whichever of its tasks read it, when
/// `request` is a program's, already at work, to be read more of that session:
/// giving it a task, asked again for one of its own calls. The delegating
/// task's own comes first.
fn more_of_the_session(
    db: &Database,
    request: &CapabilityRequest,
    operation_id: Option<OperationId>,
) -> StoreResult<Option<TaskTaint>> {
    let (true, Some(operation_id)) = (
        is(&request.capability, "integration.program.delegate"),
        operation_id,
    ) else {
        return Ok(None);
    };
    let reader = db.reader()?;
    let made_for = oath_store::repository::operation::get(&reader, operation_id)?
        .and_then(|operation| operation.task_id);
    let Some(program) = made_for
        .map(|task_id| oath_store::repository::program_task::for_task(&reader, task_id))
        .transpose()?
        .flatten()
    else {
        return Ok(None);
    };
    let held = taint_repo::in_session(&reader, program.session_id)?;
    let private = || {
        held.iter()
            .filter(|taint| taint.kind == TaintKind::PrivateData)
    };
    Ok(private()
        .find(|taint| taint.task_id == request.task_id)
        .or_else(|| private().next())
        .cloned())
}

/// Whether `process_id` holds network its task's private-data taint did
/// not answer, were `task_id` tainted: an active `network.connect` of its
/// own that no answer to `task_id`'s own taint question minted, so one granted
/// before the taint, or under a standing answer, a policy file's `ALLOW` or
/// another task's answer (a grant from before the taint answers nothing).
///
/// A process's destinations are fixed at its launch (provisional choice 12), so
/// such a process would keep sending whatever reaches it after the taint,
/// through its standard input or the workspace it reads, unasked: the host
/// stops it once its task is tainted (stops a local server whose grant no
/// longer answers).
///
/// # Errors
///
/// Returns the store's error; the caller treats a process it cannot judge
/// as holding such network, failing closed.
pub fn network_before_taint(
    db: &Database,
    task_id: TaskId,
    process_id: ProcessId,
) -> StoreResult<bool> {
    let reader = db.reader()?;
    for grant in grant_repo::list_active_for_subject(&reader, GrantSubject::Process(process_id))? {
        if !is(&grant.capability, "network.connect") {
            continue;
        }
        let answered_under_taint = match grant.issued_by {
            GrantIssuer::Approval { approval_id } => approval_repo::get(&reader, approval_id)?
                .is_some_and(|asked| asked.taint.is_some() && asked.task_id == task_id),
            _ => false,
        };
        if !answered_under_taint {
            return Ok(true);
        }
    }
    Ok(false)
}

/// How a question names `taint` to its person, in one line: the private
/// integration by its name, and how the taint reached the task ("the question
/// names the taint and its source").
///
/// # Errors
///
/// Returns the store's error.
pub fn describe(db: &Database, taint: &TaskTaint) -> StoreResult<String> {
    let reader = db.reader()?;
    let integration = extension_repo::get(&reader, taint.integration_id)?.map_or_else(
        || taint.integration_id.to_string(),
        |extension| extension.identity.name,
    );
    let how = match (taint.from_task_id, taint.operation_id) {
        (Some(from), _) => format!("passed from task {from}"),
        (None, Some(operation)) => format!("read by operation {operation}"),
        (None, None) => "in a prompt its person invoked".to_owned(),
    };
    Ok(format!(
        "this task read private data from integration {integration} ({how}), so each send \
         outward is asked about, whatever a standing answer or a policy file allows, and may be \
         allowed once or for this task alone"
    ))
}

/// As [`describe`], for the question `request` raises: where the taint is what
/// its own answer would carry to an agent program's vendor, or another task's
/// of the session it would read from, it says that.
///
/// # Errors
///
/// Returns the store's error.
pub fn describe_for(
    db: &Database,
    request: &CapabilityRequest,
    taint: &TaskTaint,
) -> StoreResult<String> {
    let told = told_to_a_program(db, request)?.is_some();
    if !told && taint.task_id == request.task_id {
        return describe(db, taint);
    }
    let integration = extension_repo::get(&db.reader()?, taint.integration_id)?.map_or_else(
        || taint.integration_id.to_string(),
        |extension| extension.identity.name,
    );
    if !told {
        return Ok(format!(
            "another task of this session read private data from integration {integration}, so \
             this is asked about whatever a standing answer or a policy file allows, and may be \
             allowed once or for this task alone"
        ));
    }
    Ok(format!(
        "integration {integration} is marked private, and what it answers goes on to the \
         program's vendor, so this is asked about whatever a standing answer or a policy file \
         allows, and may be allowed once or for this task alone"
    ))
}
