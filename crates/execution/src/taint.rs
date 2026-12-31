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

use oath_core::capability::{Capability, GrantIssuer, GrantSubject, PolicySetting, ResourceScope};
use oath_core::event::{DomainEvent, EventType, GlobalSeq};
use oath_core::ids::{ApprovalRequestId, ExtensionId, OperationId, ProcessId, TaskId};
use oath_core::task::{TaintKind, TaintSource, TaskTaint};
use oath_store::repository::{
    approval as approval_repo, extension as extension_repo, grant as grant_repo,
    taint as taint_repo, task as task_repo,
};
use oath_store::{Database, EventQuery, EventStore as _, SqliteEventStore, StoreResult};

use crate::broker::CapabilityRequest;

/// Why an open-world send is asked about whatever was answered before, so that
/// only an answer to that very question answers it, once or for its task. At least
/// one of them holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Constraint {
    /// It could carry private data its task, or its session, read.
    pub private: Option<TaskTaint>,
    /// Its task, or one it goes on from or is part of, was let read what may hold a
    /// secret.
    pub secret: bool,
    /// Its session is kept to this computer, and what is sent leaves it.
    pub kept_here: bool,
    /// Where in the ledger the last of that came about, for a send an answer covers
    /// only with what was so when it was asked for: a search's, whose words its model
    /// writes from all it has read.
    pub since: Option<GlobalSeq>,
}

impl Constraint {
    fn private(taint: TaskTaint) -> Self {
        Self {
            private: Some(taint),
            ..Self::default()
        }
    }

    /// Whether the question `asked` in `task_id` was asked with all of this so.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub(crate) fn was_so(
        &self,
        events: &SqliteEventStore,
        asked: &oath_core::capability::ApprovalRequest,
    ) -> StoreResult<bool> {
        self.since.map_or(Ok(true), |since| {
            asked_since(events, asked.task_id, asked.id, since)
        })
    }
}

/// The capabilities by which a task comes to hold what may be a secret.
const HOLDS_A_SECRET: [&str; 2] = ["workspace.secret_path_read", "secrets.reveal"];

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
    /// `web.search`: its words go to whoever answers it.
    WebSearch,
    /// A process's own `network.connect` or `network.lan`: a destination its
    /// egress gateway would let it reach.
    ProcessNetwork,
    /// A browser signed in as its person at a site, or a change a page of its
    /// would send: whatever it is given goes there as them. What that site
    /// already knows, a task having read nothing else, is no send.
    SignedInSite,
    /// The network a local MCP server's or an executable skill's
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

/// Whether `capability` is one a process reaches a network by. What it sends to
/// another machine of its person's has left this one as much as what it sends
/// further.
fn is_network(capability: &Capability) -> bool {
    is(capability, "network.connect") || is(capability, "network.lan")
}

/// Whether `capability` is one by which a browser signed in as its person reaches
/// what it is signed in to.
fn is_signed_in(capability: &Capability) -> bool {
    ["browser.signed_in", "browser.send", "browser.send_secret"]
        .iter()
        .any(|name| is(capability, name))
}

/// Whether `taint` is of the one site `scope` is over, which knows what was read there.
fn is_of_where_it_goes(taint: &TaskTaint, scope: &ResourceScope) -> bool {
    use oath_core::egress::NetworkDestination::{AddressRange, Host, HostSuffix};
    let (Some(site), ResourceScope::Network { destinations }) = (taint.source.site(), scope) else {
        return false;
    };
    let mut named = false;
    let mut by_address = Vec::new();
    for to in destinations {
        let host = match to {
            Host { host, .. } => host.as_str(),
            HostSuffix { suffix, .. } => suffix.as_str(),
            // Where a machine of theirs is, beside its name, or that alone.
            AddressRange { range, .. } => {
                by_address.push(range.address().to_string());
                continue;
            }
        };
        let below = host.strip_suffix(site);
        if host != site && !below.is_some_and(|below| below.ends_with('.')) {
            return false;
        }
        named = true;
    }
    named || (!by_address.is_empty() && by_address.iter().all(|address| address == site))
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
    if is_network(capability) {
        return Ok(Some(match request.launching {
            Some(integration_id) => OpenWorldSend::ExtensionNetwork { integration_id },
            None => OpenWorldSend::ProcessNetwork,
        }));
    }
    if is(capability, "web.search") {
        return Ok(Some(OpenWorldSend::WebSearch));
    }
    if is_signed_in(capability) {
        return Ok(Some(OpenWorldSend::SignedInSite));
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

/// What makes `request` a question of the built-in taint rule: its task's
/// private-data taint, when the request is an open-world send
/// ([`send_of`]) and the task is tainted; the taint its answer would carry,
/// when it is an agent program's call of a private integration
/// (`told_to_a_program`); the session's, when more of it would be read to
/// a program at work (`more_of_the_session`); and, for a search of the web,
/// whose words its model writes from all it has read, a secret its task was let
/// read, or a session kept to this computer; `None` otherwise.
///
/// # Errors
///
/// Returns the store's error.
pub fn constraining(
    db: &Database,
    events: &SqliteEventStore,
    request: &CapabilityRequest,
) -> StoreResult<Option<Constraint>> {
    constraining_for(
        db,
        events,
        request,
        request.operation.map(|o| o.operation_id),
    )
}

/// As [`constraining`], for a request made for `operation_id`, which a question
/// is raised for though the request itself need not name it.
///
/// # Errors
///
/// Returns the store's error.
pub fn constraining_for(
    db: &Database,
    events: &SqliteEventStore,
    request: &CapabilityRequest,
    operation_id: Option<OperationId>,
) -> StoreResult<Option<Constraint>> {
    if let Some(told) = told_to_a_program(db, request)? {
        return Ok(Some(Constraint::private(told)));
    }
    let Some(send) = send_of(db, request)? else {
        return Ok(None);
    };
    if let Some(held) = more_of_the_session(db, request, operation_id)? {
        return Ok(Some(Constraint::private(held)));
    }
    let own = taint_repo::for_task(&db.reader()?, request.task_id)?
        .into_iter()
        .filter(|taint| taint.kind == TaintKind::PrivateData)
        .find(|taint| {
            send != OpenWorldSend::SignedInSite
                || !is_of_where_it_goes(taint, &request.resource_scope)
        });
    if send != OpenWorldSend::WebSearch {
        return Ok(own.map(Constraint::private));
    }
    let read = secret_read(db, events, request.task_id)?;
    let kept_here = !crate::setting::permits(
        db,
        PolicySetting::RoutingCloud,
        crate::setting::SettingContext {
            principal_id: request.principal_id,
            session_id: request.session_id,
            task_id: Some(request.task_id),
            workspace_id: request.workspace_id,
        },
    )?;
    let constraint = Constraint {
        private: own,
        since: read.max(tainted_since(events, request.task_id)?),
        secret: read.is_some(),
        kept_here,
    };
    let holds = constraint.private.is_some() || constraint.secret || kept_here;
    Ok(holds.then_some(constraint))
}

/// Where in the ledger `task_id` came last to hold what may be a secret.
fn secret_read(
    db: &Database,
    events: &SqliteEventStore,
    task_id: TaskId,
) -> StoreResult<Option<GlobalSeq>> {
    // Its own, those of the tasks it is part of, since what an agent is given to do is
    // written by one that may have read more, and those of the tasks it goes on from,
    // whose history it holds.
    let mut read = None;
    let mut seen = Vec::new();
    let mut left = vec![task_id];
    while let Some(id) = left.pop() {
        if seen.contains(&id) {
            continue;
        }
        seen.push(id);
        read = read.max(let_read_a_secret(events, id)?);
        if let Some(task) = task_repo::get(&db.reader()?, id)? {
            left.extend(
                [
                    task.parent_task_id,
                    task.continues_task_id,
                    task.forked_from_task_id,
                ]
                .into_iter()
                .flatten(),
            );
        }
    }
    Ok(read)
}

/// Whether what was so of its task when the search `asked` about was asked for is all
/// that is so now, so that an answer to it is one to another asked beside it.
///
/// # Errors
///
/// Returns the store's error.
pub(crate) fn is_as_asked(
    db: &Database,
    events: &SqliteEventStore,
    asked: &oath_core::capability::ApprovalRequest,
) -> StoreResult<bool> {
    let since = secret_read(db, events, asked.task_id)?.max(tainted_since(events, asked.task_id)?);
    since.map_or(Ok(true), |since| {
        asked_since(events, asked.task_id, asked.id, since)
    })
}

/// Where in the ledger `task_id` was last let read what may hold a secret.
fn let_read_a_secret(events: &SqliteEventStore, task_id: TaskId) -> StoreResult<Option<GlobalSeq>> {
    let authorized = events.read(&EventQuery {
        task_id: Some(task_id),
        event_type: EventType::new("operation.authorized").ok(),
        ..EventQuery::default()
    })?;
    Ok(authorized.iter().rev().find_map(|event| {
        let DomainEvent::OperationAuthorized(authorized) = &event.payload else {
            return None;
        };
        authorized
            .capabilities
            .iter()
            .any(|one| HOLDS_A_SECRET.iter().any(|name| is(one, name)))
            .then_some(event.global_seq)
    }))
}

/// Where in the ledger `task_id` last came to hold private data.
fn tainted_since(events: &SqliteEventStore, task_id: TaskId) -> StoreResult<Option<GlobalSeq>> {
    let tainted = events.read(&EventQuery {
        stream: Some(oath_core::event::StreamRef::task(task_id)),
        event_type: EventType::new("task.tainted").ok(),
        ..EventQuery::default()
    })?;
    Ok(tainted.last().map(|event| event.global_seq))
}

/// Whether the question `approval_id` was asked in `task_id` after `since`.
pub(crate) fn asked_since(
    events: &SqliteEventStore,
    task_id: TaskId,
    approval_id: ApprovalRequestId,
    since: GlobalSeq,
) -> StoreResult<bool> {
    let asked = events.read(&EventQuery {
        task_id: Some(task_id),
        event_type: EventType::new("approval.requested").ok(),
        after_global_seq: Some(since),
        ..EventQuery::default()
    })?;
    Ok(asked.iter().any(|event| {
        matches!(&event.payload, DomainEvent::ApprovalRequested(asked)
            if asked.approval_id == approval_id)
    }))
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
        source: TaintSource::Integration(integration_id),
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
/// not answer, were `task_id` tainted: an active `network.connect` or
/// `network.lan` of its own that no answer to `task_id`'s own taint question minted, so one granted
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
        if !is_network(&grant.capability) {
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
    let whose = whose(db, taint)?;
    let how = match (taint.from_task_id, taint.operation_id) {
        (Some(from), _) => format!("passed from task {from}"),
        (None, Some(operation)) => format!("read by operation {operation}"),
        (None, None) => "in a prompt its person invoked".to_owned(),
    };
    Ok(format!(
        "this task read private data from {whose} ({how}), so each send \
         outward is asked about, whatever a standing answer or a policy file allows, and may be \
         allowed once or for this task alone"
    ))
}

/// Whose data `taint` is, in words.
fn whose(db: &Database, taint: &TaskTaint) -> StoreResult<String> {
    Ok(match &taint.source {
        TaintSource::Site(site) => format!("{site}, where its person is signed in"),
        TaintSource::Integration(id) => {
            let name = extension_repo::get(&db.reader()?, *id)?
                .map_or_else(|| id.to_string(), |extension| extension.identity.name);
            format!("integration {name}")
        }
    })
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
    constraint: &Constraint,
) -> StoreResult<String> {
    let secret = "this task has read a file or a value that may be a secret";
    let Some(taint) = &constraint.private else {
        return Ok(if constraint.secret {
            format!(
                "{secret}, so this is asked about whatever was allowed before, and may be \
                 allowed once or for this task alone"
            )
        } else {
            "this session is kept to this computer, and these words leave it, so this is asked \
             about whatever a standing answer or a policy file allows, and may be allowed once \
             or for this task alone"
                .to_owned()
        });
    };
    if constraint.secret {
        return Ok(format!("{secret}, and {}", describe(db, taint)?));
    }
    let told = told_to_a_program(db, request)?.is_some();
    if !told && taint.task_id == request.task_id {
        return describe(db, taint);
    }
    let whose = whose(db, taint)?;
    if !told {
        return Ok(format!(
            "another task of this session read private data from {whose}, so \
             this is asked about whatever a standing answer or a policy file allows, and may be \
             allowed once or for this task alone"
        ));
    }
    Ok(format!(
        "{whose} is marked private, and what it answers goes on to the \
         program's vendor, so this is asked about whatever a standing answer or a policy file \
         allows, and may be allowed once or for this task alone"
    ))
}
