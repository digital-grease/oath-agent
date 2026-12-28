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
use oath_core::ids::{ExtensionId, ProcessId, TaskId};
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
    /// it reads the view it is given and sends what it reads to its vendor.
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
    let program = is(capability, "integration.program.delegate");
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
/// ([`send_of`]) and the task is tainted; `None` otherwise.
///
/// # Errors
///
/// Returns the store's error.
pub fn constraining(db: &Database, request: &CapabilityRequest) -> StoreResult<Option<TaskTaint>> {
    if send_of(db, request)?.is_none() {
        return Ok(None);
    }
    taint_repo::get(&db.reader()?, request.task_id, TaintKind::PrivateData)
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
