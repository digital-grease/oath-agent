//! One call of a tool, as the ledger is told of it: asked for, asked about,
//! authorized, started, sent and ended.
//!
//! Whoever makes a call, the model in a turn, an execution's code or an agent
//! program this host runs, it is recorded here and nowhere else, step by step
//! in the same words, so that what is known of a call, what recovery makes of
//! one cut short and what a person is asked never depend on who made it. What
//! waits between the steps, and for whom, is the caller's.

use std::sync::Arc;

use oath_core::artifact::{ArtifactRef, ArtifactRole};
use oath_core::event::{ContentRef, DomainEvent, NewEvent, NewEventBuilder, StreamRef};
use oath_core::ids::{
    AgentId, EventId, OperationId, PrincipalId, SessionId, TaskId, TurnId, WorkspaceId,
};
use oath_core::operation::{Operation, OperationStatus};
use oath_core::time::Clock;
use oath_inference::contract::ToolCall;
use oath_store::{EventWriter, StateMutation};

use crate::error::{RuntimeError, RuntimeResult};
use crate::tools::{PreparedCall, ToolCatalog, ToolOutcome};
use crate::turn::{externalize, operation_ending};

/// Whose call it is, as every event about it says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CallOf {
    pub(crate) principal_id: PrincipalId,
    pub(crate) session_id: SessionId,
    /// The turn it is made in; `None` for one made outside any, an agent
    /// program's.
    pub(crate) turn_id: Option<TurnId>,
    pub(crate) task_id: TaskId,
    pub(crate) agent_id: AgentId,
    pub(crate) workspace_id: WorkspaceId,
}

impl CallOf {
    /// `builder`, attributed to it.
    pub(crate) fn attributed(&self, builder: NewEventBuilder) -> NewEventBuilder {
        let builder = builder
            .principal(self.principal_id)
            .session(self.session_id)
            .task(self.task_id)
            .agent(self.agent_id)
            .workspace(self.workspace_id);
        match self.turn_id {
            Some(turn_id) => builder.turn(turn_id),
            None => builder,
        }
    }

    /// Where its request is recorded: with its turn, or with the task it is
    /// made for.
    fn stream(&self) -> StreamRef {
        self.turn_id
            .map_or_else(|| StreamRef::task(self.task_id), StreamRef::turn)
    }
}

/// Who makes a call that a person is asked about, as the question names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Asker<'a> {
    /// The model itself.
    Model,
    /// The code of an execution.
    Code,
    /// An agent program this host runs, by its configured name.
    Program(&'a str),
}

/// What records one caller's calls.
#[derive(Clone, Copy)]
pub(crate) struct CallLedger<'a> {
    pub(crate) writer: &'a EventWriter,
    pub(crate) clock: &'a dyn Clock,
    pub(crate) artifacts: &'a Arc<dyn oath_store::artifact::ArtifactStore>,
    pub(crate) catalog: &'a ToolCatalog,
    pub(crate) of: CallOf,
}

impl CallLedger<'_> {
    /// `work`, which `operation_id` is, what it prints told to whoever watches as it does.
    ///
    /// Apart from the stack, since a call may be made within another's: code in a browser's steps in a
    /// turn is as deep as a thread's holds.
    pub(crate) fn printing<'w, T: Send + 'w>(
        &'w self,
        operation_id: OperationId,
        printed: &'w crate::printing::Printed,
        work: impl Future<Output = T> + Send + 'w,
    ) -> std::pin::Pin<Box<dyn Future<Output = T> + Send + 'w>> {
        let work = Box::pin(work);
        let tell = move |text| {
            self.writer
                .publish_transient(oath_core::event::TransientEvent::OperationOutput(
                    oath_core::event::OperationOutput {
                        session_id: self.of.session_id,
                        turn_id: self.of.turn_id,
                        agent_id: self.of.agent_id,
                        operation_id,
                        text,
                    },
                ));
        };
        Box::pin(printed.told(tell, work))
    }

    /// A call as asked for: an operation, `REQUESTED`, with `recorded` as its
    /// arguments, screened first where its words go off this host, and `place`
    /// which of its answer's calls it is, where a model made it. Returns the
    /// operation and the event.
    pub(crate) fn requested(
        &self,
        call: &ToolCall,
        recorded: &str,
        place: Option<u32>,
        caused_by: EventId,
    ) -> RuntimeResult<(OperationId, EventId)> {
        let operation_id: OperationId = self.writer.ids().next();
        let (arguments, input_ref) = if call.name == "memory.note" {
            note_arguments(self.artifacts, &call.arguments)?
        } else if let Some(withheld) = match call.name.as_str() {
            "agents.message" => crate::working_memory::screen(&call.arguments).map(|reason| {
                format!("withheld: the message holds {reason}, so its words were not recorded")
            }),
            // A delegation's words pass the secret gate before anything
            // records them, as a message's do.
            crate::remote_tasks::TOOL => {
                crate::remote_tasks::screen(&call.arguments).map(|reason| {
                    format!("withheld: the message holds {reason}, so its words were not recorded")
                })
            }
            crate::program_tasks::TOOL => {
                crate::program_tasks::screen(&call.arguments).map(|reason| {
                    format!("withheld: the message holds {reason}, so its words were not recorded")
                })
            }
            // And what a program is told as it is taken up again.
            "agents.restart" => crate::working_memory::screen(&call.arguments).map(|reason| {
                format!("withheld: the message holds {reason}, so its words were not recorded")
            }),
            // So do the arguments of every call the host itself sends off
            // the host: an MCP tool's, a local server's included, and a
            // resource read's URI, from the model and from code alike. A
            // person's MCP prompt arguments are their own words and never a
            // call; a `patch`'s content and an `exec`'s command stay on the
            // host, and what a process sends is the egress gateway's.
            // And a search's, whose words go to whoever answers it.
            name if name.starts_with("mcp.")
                || name == crate::resources::TOOL
                || name == crate::searching::TOOL
                // And what is typed at a page of the web, or the address it is sent to.
                || crate::browsers::is_the_hosts_own(name)
                || (name == crate::browsers::TOOL
                    && crate::browsers::as_them_at(&call.arguments).is_some()) =>
            {
                crate::extensions::screen_sent(&call.arguments).map(|reason| {
                    format!(
                        "withheld: the call's arguments hold {reason}, so they were not recorded \
                         and the call was not sent"
                    )
                })
            }
            _ => None,
        } {
            // A message's words pass the secret gate before anything records
            // them, its call included; the tool then refuses it.
            (
                ContentRef::inline(withheld).map_err(RuntimeError::from)?,
                None,
            )
        } else {
            let arguments = externalize(
                self.artifacts,
                recorded,
                oath_core::artifact::ArtifactKind::Blob,
            )?;
            (arguments, None)
        };

        let requested = self.writer.commit(
            self.of
                .attributed(NewEvent::builder(
                    self.of.stream(),
                    self.clock.now(),
                    DomainEvent::ToolCallRequested(oath_core::event::ToolCallRequested {
                        operation_id,
                        tool_name: call.name.clone(),
                        arguments,
                        place,
                    }),
                ))
                .caused_by(caused_by)
                .build(),
            vec![StateMutation::InsertOperation(Box::new(Operation {
                id: operation_id,
                kind: call.name.clone(),
                principal_id: self.of.principal_id,
                agent_id: Some(self.of.agent_id),
                task_id: Some(self.of.task_id),
                status: OperationStatus::Requested,
                idempotency_key: None,
                recovery_strategy: self.catalog.recovery_of(&call.name, &call.arguments),
                input_ref,
                output_ref: None,
                requested_at: self.clock.now(),
                started_at: None,
                finished_at: None,
                error: None,
                dispatched_at: None,
                resolution: None,
                resolved_by: None,
                resolved_at: None,
            }))],
        )?;
        Ok((operation_id, requested.id))
    }

    /// A call that authority let through, as authorized and then as started:
    /// nothing of it has left the host.
    pub(crate) fn began(
        &self,
        operation_id: OperationId,
        call: &ToolCall,
        prepared: &PreparedCall,
        caused_by: EventId,
    ) -> RuntimeResult<EventId> {
        let step = |event, status, caused_by| {
            self.writer.commit(
                self.of
                    .attributed(NewEvent::builder(
                        StreamRef::operation(operation_id),
                        self.clock.now(),
                        event,
                    ))
                    .caused_by(caused_by)
                    .build(),
                vec![StateMutation::SetOperationStatus {
                    operation_id,
                    status,
                    error: None,
                }],
            )
        };
        let (capabilities, grant_ids) = prepared.granted();
        let authorized = step(
            DomainEvent::OperationAuthorized(oath_core::event::OperationAuthorized {
                operation_id,
                capabilities,
                grant_ids,
            }),
            OperationStatus::Authorized,
            caused_by,
        )?;
        // Authorized, and `operation.started` not yet committed.
        oath_core::failpoint!("turn.operation_authorized");
        let started = step(
            DomainEvent::OperationStarted(oath_core::event::OperationStarted {
                operation_id,
                kind: call.name.clone(),
                recovery_strategy: self.catalog.recovery_of(&call.name, &call.arguments),
            }),
            OperationStatus::Started,
            authorized.id,
        )?;
        // Started, and not yet marked dispatched: its effect never left.
        oath_core::failpoint!("turn.operation_started");
        Ok(started.id)
    }

    /// A call about to take effect. The answers held for it are spent in the
    /// same commit: "spent" and "sent" are one fact.
    pub(crate) fn dispatched(
        &self,
        operation_id: OperationId,
        files: Vec<oath_core::event::DispatchedFile>,
        caused_by: EventId,
    ) -> RuntimeResult<EventId> {
        let dispatched = crate::grants::commit_with_held(
            self.writer,
            self.of
                .attributed(NewEvent::builder(
                    StreamRef::operation(operation_id),
                    self.clock.now(),
                    DomainEvent::OperationDispatched(oath_core::event::OperationDispatched {
                        operation_id,
                        files,
                    }),
                ))
                .caused_by(caused_by)
                .build(),
            vec![StateMutation::DispatchOperation { operation_id }],
            operation_id,
            crate::grants::Held::Spent,
            self.clock.now(),
            |builder| self.of.attributed(builder),
        )?;
        // Marked dispatched, and its effect not yet sent.
        oath_core::failpoint!("turn.operation_dispatched");
        Ok(dispatched.id)
    }

    /// How a call ended, with what its result carried into its task.
    pub(crate) fn ended(
        &self,
        outcome: &ToolOutcome,
        caused_by: EventId,
    ) -> RuntimeResult<EventId> {
        let payload = if outcome.status == OperationStatus::Completed {
            DomainEvent::OperationCompleted(oath_core::event::OperationCompleted {
                operation_id: outcome.operation_id,
                observation: outcome.content().map_err(RuntimeError::Domain)?,
                sources: outcome.sources.clone(),
                evidence_authority: outcome.evidence_authority,
            })
        } else {
            operation_ending(
                outcome.operation_id,
                outcome.status,
                outcome.error.clone().unwrap_or_default(),
            )
        };

        // Every artifact the tool produced is declared, not just the first.
        // `EventWriter::commit` records the union of declared references and
        // those the payload names, and that union is what stops the artifact
        // collector reclaiming a blob an event still points at, so an
        // undeclared one is unreachable from the ledger and collectable. An
        // `exec` produces two, and the stderr of a failing build is exactly the
        // evidence worth keeping.
        let mut builder = NewEvent::builder(
            StreamRef::operation(outcome.operation_id),
            self.clock.now(),
            payload,
        );
        for artifact_id in &outcome.artifacts {
            // What a look showed is told from what it was made of, so that a turn that
            // goes on after a wait shows the same.
            let shown = outcome
                .viewed
                .iter()
                .any(|one| one.artifact_id == *artifact_id);
            let role = if shown {
                ArtifactRole::Output
            } else {
                ArtifactRole::FullReport
            };
            builder = builder.artifact(ArtifactRef::new(*artifact_id, role));
        }

        // An answer still held for the call is spent with a read's outcome,
        // which is never marked dispatched, and ends with any other call's
        // that ends unsent.
        let held = match oath_store::repository::operation::get(
            &self
                .writer
                .database()
                .reader()
                .map_err(RuntimeError::from)?,
            outcome.operation_id,
        )
        .map_err(RuntimeError::from)?
        {
            Some(operation) => crate::grants::Held::at_ending(
                operation.recovery_strategy,
                operation.status == OperationStatus::Started,
                outcome.status,
            ),
            None => crate::grants::Held::EndedUnsent,
        };
        let attribute = |builder| self.of.attributed(builder);
        // What its result carried into the task, a taint, commits with it,
        // caused by its outcome's event, whatever its status: a failure carries
        // one only when its server answered with words the agent then reads, a
        // private MCP server's error result, and every other failure carries
        // none.
        let outcome_event = self.writer.ids().next();
        let taints = crate::taint::record(
            self.writer.database(),
            self.of.task_id,
            &outcome.taints,
            self.clock.now(),
            |builder| attribute(builder).caused_by(outcome_event),
        )?;
        Ok(crate::grants::commit_with_held_and(
            self.writer,
            attribute(builder.id(outcome_event))
                .caused_by(caused_by)
                .build(),
            std::iter::once(StateMutation::SetOperationStatus {
                operation_id: outcome.operation_id,
                status: outcome.status,
                error: outcome.error.clone(),
            })
            .chain(
                (outcome.status == OperationStatus::Completed)
                    .then(|| outcome.state.iter().cloned())
                    .into_iter()
                    .flatten(),
            )
            .collect(),
            outcome.operation_id,
            held,
            self.clock.now(),
            attribute,
            taints,
        )?
        .id)
    }

    /// A call held unsent until its person signs in to `integration_id`,
    /// attributed to `turn_id`, the turn it is made in or its program was given
    /// its task in. `from_code` for one no turn is held by.
    pub(crate) fn held_for_sign_in(
        &self,
        turn_id: TurnId,
        operation_id: OperationId,
        call: &ToolCall,
        integration_id: oath_core::ids::ExtensionId,
        from_code: bool,
        caused_by: EventId,
    ) -> RuntimeResult<oath_core::event::EventEnvelope> {
        Ok(self.writer.commit(
            NewEvent::builder(
                StreamRef::session(self.of.session_id),
                self.clock.now(),
                DomainEvent::IntegrationSignInRequested(
                    oath_core::event::IntegrationSignInRequested {
                        integration_id,
                        operation_id,
                        turn_id,
                        agent_id: self.of.agent_id,
                        tool: call.name.clone(),
                        from_code,
                    },
                ),
            )
            .principal(self.of.principal_id)
            .session(self.of.session_id)
            .turn(turn_id)
            .task(self.of.task_id)
            .agent(self.of.agent_id)
            .caused_by(caused_by)
            .build(),
            Vec::new(),
        )?)
    }

    /// Wait until the sign-in `held` waits on is settled, or `stop`.
    ///
    /// A sign-in counts from no later than the need was found, as the snapshot
    /// counts it, so one committed before this hold still wakes the call.
    pub(crate) async fn sign_in(
        &self,
        held: &oath_core::event::EventEnvelope,
        operation_id: OperationId,
        integration_id: oath_core::ids::ExtensionId,
        stop: &mut tokio::sync::watch::Receiver<bool>,
    ) -> RuntimeResult<crate::waits::SignInSettled> {
        let since = {
            use oath_store::EventStore as _;
            let store = oath_store::SqliteEventStore::from_writer(self.writer);
            let events = store.read(&oath_store::EventQuery {
                session_id: Some(self.of.session_id),
                task_id: Some(self.of.task_id),
                ..oath_store::EventQuery::default()
            })?;
            crate::session::code_hold_since(&store, &events, held)?
        };
        crate::waits::sign_in(
            self.writer,
            self.clock,
            crate::waits::HeldSignIn {
                session_id: self.of.session_id,
                operation_id,
                integration_id,
                held_seq: held.global_seq,
                since,
                held_at: held.occurred_at,
            },
            stop,
        )
        .await
    }

    /// Ask the person `asked`, what the call needs and does not hold, on its
    /// caller's behalf, and return the question as raised.
    pub(crate) fn asked(
        &self,
        approvals: &oath_execution::ApprovalDesk,
        operation_id: OperationId,
        call: &ToolCall,
        asked: &(
            oath_core::capability::Capability,
            WorkspaceId,
            oath_core::capability::ResourceScope,
        ),
        asker: Asker<'_>,
    ) -> RuntimeResult<oath_core::capability::ApprovalRequest> {
        let (capability, workspace_id, resource_scope) = asked;
        let workspace_id = *workspace_id;
        let request = oath_execution::CapabilityRequest {
            principal_id: self.of.principal_id,
            agent_id: self.of.agent_id,
            task_id: self.of.task_id,
            session_id: Some(self.of.session_id),
            workspace_id: Some(workspace_id),
            capability: capability.clone(),
            resource_scope: resource_scope.clone(),
            operation: None,
            process: None,
            launching: None,
            // A publish's question says what the pass rests on.
            publishing: crate::tools::publication_of(call),
        };
        // The question names the extension whose tool it is, for an MCP
        // tool's or a skill's, and the remote agent a delegation or an answer
        // goes to, whose integration its scope names.
        let extension_id = self
            .catalog
            .extensions()
            .and_then(|host| host.extension_of(&call.name))
            .or(match resource_scope {
                oath_core::capability::ResourceScope::Integration { integration_id, .. } => {
                    Some(*integration_id)
                }
                _ => None,
            });
        // A binding is named as the person declared it.
        let binding_name = match resource_scope {
            oath_core::capability::ResourceScope::Credential { binding_id } => self
                .writer
                .database()
                .reader()
                .ok()
                .and_then(|reader| oath_store::repository::credential::list(&reader).ok())
                .and_then(|bindings| bindings.into_iter().find(|b| b.id == *binding_id))
                .map(|binding| binding.name),
            _ => None,
        };
        let context = oath_execution::capability::CapabilityContext {
            principal_id: self.of.principal_id,
            agent_id: self.of.agent_id,
            task_id: self.of.task_id,
            session_id: self.of.session_id,
            workspace_id,
            operation: None,
        };
        let worded = self.catalog.search_question(&context, call).or_else(|| {
            let through = self.catalog.signed_in_through(&call.arguments);
            browsers_question(call, capability, resource_scope, &through)
        });
        let mut reason = match worded {
            Some(question) => match asker {
                Asker::Model => question,
                // The host asks itself as a list of steps is done, whoever asked for the list.
                Asker::Code if crate::browsers::is_the_hosts_own(&call.name) => question,
                Asker::Code => format!("from Python, {question}"),
                Asker::Program(name) => format!(
                    "the agent program {} asks: {question}",
                    oath_core::text::reveal(name)
                ),
            },
            None => question_reason(
                &call.name,
                asker,
                capability,
                resource_scope,
                binding_name.as_deref(),
            ),
        };
        // A question about an integration whose last sign-in was as another
        // account says what that withdrew, so the person at the shell and
        // the editor learns why they are asked again
        // (`integration.account_changed` is withheld from clients).
        if let oath_core::capability::ResourceScope::Integration { integration_id, .. } =
            resource_scope
            && let Some(host) = self.catalog.extensions()
            && let Some((rules, grants)) = host.last_sign_in_withdrew(*integration_id)
        {
            reason.push_str(&account_change_note(
                &host
                    .integration_name(*integration_id)
                    .unwrap_or_else(|| integration_id.to_string()),
                rules,
                grants,
            ));
        }
        approvals
            .raise_for(
                &request,
                Some(operation_id),
                reason,
                // No classifier rates a call's risk yet; saying so is better
                // than a guess a person might trust.
                oath_core::capability::ApprovalRisk::Unknown,
                extension_id,
                self.catalog.change_asked(call),
            )
            .map_err(|error| match error {
                oath_execution::ApprovalError::Store(error) => error.into(),
                other => RuntimeError::Refused(other.to_string()),
            })
    }
}

/// How a `memory.note` call's arguments are recorded: screened by the secret
/// gate before anything is written, and then either withheld, for a note the
/// gate refuses, which the tool then refuses in turn, or always held apart in
/// an artifact, whatever their size, which the operation names as its input so
/// expiry can purge it. The reference's description quotes nothing of the note.
fn note_arguments(
    artifacts: &Arc<dyn oath_store::artifact::ArtifactStore>,
    text: &str,
) -> RuntimeResult<(ContentRef, Option<oath_core::ids::ArtifactId>)> {
    if let Some(reason) = crate::working_memory::screen(text) {
        return Ok((
            ContentRef::inline(format!(
                "withheld: the note holds {reason}, so its words were not recorded"
            ))?,
            None,
        ));
    }
    let artifact = artifacts.put(
        text.as_bytes(),
        oath_store::artifact::PutRequest::new(
            oath_core::artifact::ArtifactKind::Blob,
            "application/json",
        ),
    )?;
    Ok((
        ContentRef::artifact(artifact.id, crate::working_memory::ARGUMENTS_DESCRIPTION)?,
        Some(artifact.id),
    ))
}

/// What a question about integration `name`'s call adds when its last sign-in,
/// as another account, withdrew `rules` standing answers and `grants` grants.
fn account_change_note(name: &str, rules: u32, grants: u32) -> String {
    format!(
        "; integration {} was last signed in as another account, or one its server does not \
         name, so the {rules} standing answer(s) and {grants} grant(s) given for it before \
         were withdrawn and this is asked again",
        oath_core::text::reveal(name)
    )
}

/// Why a held call is asked about, in the words a person reads beside the
/// question's resource. A process's own authority says what it would approve,
/// as the question's resource does: the value of a binding, named as the person
/// declared it, for that process alone; the use of a binding's stand-in; the
/// destinations a process would reach; the protected path a write would reach;
/// and the secret path a read would reach, by a tool or a process. Anything
/// else, the tool and the capability.
pub(crate) fn question_reason(
    tool: &str,
    asker: Asker<'_>,
    capability: &oath_core::capability::Capability,
    scope: &oath_core::capability::ResourceScope,
    binding_name: Option<&str>,
) -> String {
    use oath_core::capability::ResourceScope;
    // A call that is not the model's own says whose it is, so a person knows
    // where the question comes from ("`changeset.publish` from Python needs
    // `workspace.publish` for ...").
    let bare = tool;
    let tool = match asker {
        Asker::Model => format!("`{tool}`"),
        Asker::Code => format!("`{tool}` from Python"),
        Asker::Program(name) => format!(
            "`{tool}` from the agent program {}",
            oath_core::text::reveal(name)
        ),
    };
    let named = |binding_id: &oath_core::ids::CredentialBindingId| {
        binding_name.map_or_else(|| binding_id.to_string(), str::to_owned)
    };
    // The process a call of an MCP tool, a resource's read or a skill's
    // export asks for is the one it starts, as the extension declared it, so a
    // person knows whose network and secrets these are.
    let (process, declared) = if tool.starts_with("`mcp.")
        || tool.starts_with(&format!("`{}`", crate::resources::TOOL))
    {
        (
            "the local MCP server it starts",
            "; the server's configuration declares it",
        )
    } else if tool.starts_with("`skill.") {
        (
            "the skill's runner it starts",
            "; the skill's manifest declares it",
        )
    } else {
        ("its process", "")
    };
    if let Asker::Program(name) = asker {
        let name = oath_core::text::reveal(name);
        match capability.to_string().as_str() {
            "integration.program.search" => {
                return format!(
                    "the agent program {name} asks to search the web itself while it works on \
                     this task: its searches go by its vendor's servers, in its own words, and \
                     you are asked about none of them (integration.program.search)"
                );
            }
            // Asked again once the session holds what it did not when the
            // program was given its task.
            "integration.program.delegate" => {
                return format!(
                    "the agent program {name}, at work on a task it was given, asks to read \
                     more of this session with `{bare}`, and sends what it reads to its vendor \
                     (integration.program.delegate)"
                );
            }
            _ => {}
        }
    }
    match (capability.to_string().as_str(), scope) {
        ("secrets.reveal", ResourceScope::Credential { binding_id }) => format!(
            "{tool} asks for the value of credential binding {}, in the environment of \
             {process}, for this process alone (secrets.reveal){declared}",
            named(binding_id)
        ),
        ("secrets.use", ResourceScope::Credential { binding_id }) => format!(
            "{tool} asks that {process} use credential binding {} through a stand-in, \
             which the host's egress gateway swaps for the credential only in requests to the \
             binding's own destinations (secrets.use){declared}",
            named(binding_id)
        ),
        ("network.connect", ResourceScope::Network { destinations }) => {
            let named: Vec<String> = destinations.iter().map(ToString::to_string).collect();
            format!(
                "{tool} asks that {process} reach {} through the host's egress gateway \
                 (network.connect){declared}",
                named.join(", ")
            )
        }
        ("network.lan", ResourceScope::Network { destinations }) => format!(
            "{tool} asks that {process} reach {} through the host's egress gateway \
             (network.lan){declared}",
            on_your_network(destinations)
        ),
        ("workspace.protected_path_write", ResourceScope::WorkspacePath { path, .. }) => {
            // A control character, which a path may hold, and every character
            // no person can see, as its escape, so the reason stays one line
            // and hides nothing.
            let path = oath_core::text::reveal(path);
            // An editor's settings say what they are: a person's editor runs
            // them when the folder is opened.
            if oath_execution::protected::editor_configuration(&path).is_some() {
                return format!(
                    "{tool} would write {path}, an editor's settings, which the editor runs on \
                     this machine when the folder is opened, and which no write reaches without \
                     a person's answer (workspace.protected_path_write)"
                );
            }
            format!(
                "{tool} would write {path}, a protected path, which no write reaches \
                 without a person's answer (workspace.protected_path_write)"
            )
        }
        // A secret path's read, by a file tool or by the process a call starts.
        ("workspace.secret_path_read", ResourceScope::WorkspacePath { path, .. }) => {
            let path = oath_core::text::reveal(path);
            let reader = if tool.starts_with("`exec`") || tool.starts_with("`process.start`") {
                format!("{tool} asks that {process} read")
            } else {
                format!("{tool} would read")
            };
            format!(
                "{reader} {path}, which looks like it holds a secret, and which nothing reads \
                 without a person's answer (workspace.secret_path_read)"
            )
        }
        _ => format!("{tool} needs {capability}"),
    }
}

/// What a person is asked of a call of a browser's that is to go to a site: `None` for any other.
fn browsers_question(
    call: &ToolCall,
    capability: &oath_core::capability::Capability,
    scope: &oath_core::capability::ResourceScope,
    through: &[String],
) -> Option<String> {
    use oath_core::capability::ResourceScope;
    use oath_core::egress::NetworkDestination::{Host, HostSuffix};
    let steps = crate::browsers::in_question(&call.name, &call.arguments)?;
    let ResourceScope::Network { destinations } = scope else {
        return None;
    };
    let capability = capability.to_string();
    let to = if capability == "network.lan" || capability == "browser.trust" {
        on_your_network(destinations)
    } else {
        let mut names: Vec<String> = Vec::new();
        let mut below = false;
        for destination in destinations {
            let name = match destination {
                Host { host, .. } => host.as_str().to_owned(),
                HostSuffix { .. } => {
                    below = true;
                    continue;
                }
                other => other.to_string(),
            };
            if !names.contains(&name) {
                names.push(name);
            }
        }
        let names = names.join(", ");
        if below {
            format!("{names} and what is below that name")
        } else {
            names
        }
    };
    Some(match capability.as_str() {
        "browser.signed_in" => format!(
            "its browser would open {to} signed in as you, and go nowhere else{} ({capability}): \
             what it reads there goes to its model, pictures and files it takes there too, and \
             each change a page there would send is put to you first; {steps}",
            if through.is_empty() {
                String::new()
            } else {
                let names = oath_core::text::reveal(&through.join(", ")).into_owned();
                format!(" but where that site sends you to sign in, {names}")
            }
        ),
        "browser.send" | "browser.send_secret" => {
            format!("{steps}: to {to} ({capability})")
        }
        "browser.trust" => format!("{steps}; it is {to} ({capability})"),
        _ if call.name == crate::browsers::REACH => format!(
            "{steps}, would ask {to} for what it is made of, and could send them anything it is \
             given, for as long as that browser runs ({capability})"
        ),
        _ => format!("its browser would go to {to}, until it leaves there ({capability}); {steps}"),
    })
}

/// Where on its person's own network `destinations` say, in the words of a
/// question: each machine by its name, and the addresses it is at, one of this
/// computer's own said to be.
fn on_your_network(destinations: &[oath_core::egress::NetworkDestination]) -> String {
    use oath_core::egress::NetworkDestination::AddressRange;
    let (addresses, names): (Vec<_>, Vec<_>) = destinations
        .iter()
        .partition(|destination| matches!(destination, AddressRange { .. }));
    let addresses: Vec<String> = addresses
        .into_iter()
        .map(|destination| match destination {
            AddressRange { range, .. }
                if oath_execution::egress::own_network::is_this_computer(range.address()) =>
            {
                format!("{destination}, which is this computer")
            }
            _ => destination.to_string(),
        })
        .collect();
    let names: Vec<String> = names.into_iter().map(ToString::to_string).collect();
    let addresses = addresses.join(", ");
    if names.is_empty() {
        format!("{addresses} on your own network")
    } else {
        format!("{} on your own network, at {addresses}", names.join(", "))
    }
}
