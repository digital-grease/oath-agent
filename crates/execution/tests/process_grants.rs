//! A process's own grants and secret references.
//!
//! `exec` and `process.start` take `grants`, `network.connect` over
//! destinations for that process alone, and `env_refs`, environment
//! variables and the `process:<name>` bindings to put in them. Each is asked
//! for by the agent, for the process, and authorized as any request is: a
//! standing grant, a policy rule minting one, or a person's answer; what is
//! minted is the process's, the `PROCESS` subject for that operation. A
//! binding declared for revealing gives the value, asked of the person for
//! each process and waived by no standing answer; one giving a stand-in is
//! refused until the egress gateway terminates TLS to swap it. The value is in
//! the granted process's environment and nowhere else: on no command line, in
//! no record, event, log or artifact, and scrubbed from what it prints. These
//! tests need bubblewrap for the cases that launch, and fail without it.

use crate::common;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use common::World;
use oath_core::capability::{
    ApprovalResolution, ApprovalRisk, CapabilityGrant, DenialReason, GrantIssuer, GrantLifetime,
    GrantStatus, GrantSubject, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope,
    ResourceMatch, ResourceScope,
};
use oath_core::event::{DomainEvent, EventEnvelope, GlobalSeq, NewEvent, StreamRef};
use oath_core::ids::{CredentialBindingId, OperationId, ProcessId};
use oath_core::inference::{CredentialBinding, CredentialSource, CredentialStatus, CredentialType};
use oath_core::sandbox::{NetworkPolicy, SandboxDenialReason, SecretForm};
use oath_execution::capability::process::{
    ExecRequest, LocalProcess, ProcessCapability, ProcessControl, ProcessElevation,
    ProcessGrantRequest, StartRequest,
};
use oath_execution::credential::{CredentialError, CredentialResolver, Secret};
use oath_execution::process_secrets::{ProcessSecrets, StoredProcessSecrets};
use oath_execution::sandbox::SandboxBackend;
use oath_execution::{
    ApprovalDesk, ApprovalError, ApprovalOutcome, AuthorizationDecision, BubblewrapBackend,
    CapabilityBroker, CapabilityContext, CapabilityError, OperationBinding, PolicyBroker,
    ProcessSupervisor, ResultPayload, SupportedCapabilities, Unjournaled, WorkspaceRoot,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{grant as grant_repo, process as process_repo};
use oath_store::{EventQuery, EventStore as _, SqliteEventStore, StateMutation};

/// The value every case's binding holds: distinctive, so a scan of every
/// record and every process finds it wherever it leaked.
const VALUE: &str = "oath-test-credential-7Hq2vX9pLm4KzR8w";

/// The variable it is put in.
const VARIABLE: &str = "API_TOKEN";

/// The binding's name.
const BINDING: &str = "deploy-token";

/// The value of every binding, from no keyring and no environment: the test
/// credential source.
#[derive(Debug)]
struct Fixed;

impl CredentialResolver for Fixed {
    fn resolve(&self, name: &str, _: &[CredentialSource]) -> Result<Secret, CredentialError> {
        if name == BINDING || name == "other-token" {
            Ok(Secret::new(VALUE.to_owned()))
        } else {
            Err(CredentialError::NotFound {
                binding: name.to_owned(),
                sources: 1,
            })
        }
    }
}

struct Lab {
    world: World,
    workspace: PathBuf,
    artifacts: Arc<dyn ArtifactStore>,
}

/// The capabilities this build enforces, `network.connect` among them since
/// the egress gateway.
fn with_network() -> SupportedCapabilities {
    SupportedCapabilities::this_build()
}

impl Lab {
    fn new() -> Self {
        let world = World::new();
        let workspace = world.dir.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                world.dir.path().join("artifacts"),
                world.db.clone(),
                world.clock.clone(),
            )
            .unwrap(),
        );
        let lab = Self {
            world,
            workspace,
            artifacts,
        };
        lab.record_binding(BINDING, true, Vec::new());
        lab
    }

    fn record_binding(
        &self,
        name: &str,
        reveal: bool,
        destinations: Vec<oath_core::egress::NetworkDestination>,
    ) -> CredentialBinding {
        let binding = CredentialBinding {
            injection: (!destinations.is_empty())
                .then_some(oath_core::inference::CredentialInjection::Bearer),
            destinations,
            reveal,
            id: self.world.ids.next_id(),
            name: name.into(),
            credential_type: CredentialType::ApiKey,
            provider_or_integration: oath_core::process::process_binding_target(name),
            principal_id: self.world.principal_id,
            storage_ref: vec![CredentialSource::Environment {
                variable: "UNUSED_BY_THE_FIXED_SOURCE".into(),
            }],
            policy_tags: Vec::new(),
            status: CredentialStatus::Active,
        };
        self.world
            .writer
            .commit(
                NewEvent::builder(
                    StreamRef::system(),
                    self.world.now(),
                    DomainEvent::CredentialBindingRecorded(
                        oath_core::event::CredentialBindingRecorded {
                            binding: binding.clone(),
                        },
                    ),
                )
                .build(),
                vec![StateMutation::RecordCredentialBinding(Box::new(
                    binding.clone(),
                ))],
            )
            .unwrap();
        binding
    }

    fn binding(&self) -> CredentialBinding {
        self.secrets().binding(BINDING).unwrap().unwrap()
    }

    fn secrets(&self) -> Arc<StoredProcessSecrets> {
        Arc::new(StoredProcessSecrets::new(
            self.world.db.clone(),
            self.world.writer.clone(),
            self.world.clock.clone(),
            Arc::new(Fixed),
        ))
    }

    fn broker(&self, supported: SupportedCapabilities) -> Arc<PolicyBroker> {
        Arc::new(PolicyBroker::new(
            self.world.db.clone(),
            self.world.writer.clone(),
            self.world.clock.clone(),
            [
                "process.exec",
                "process.spawn_background",
                "process.signal",
                "filesystem.read",
            ]
            .iter()
            .map(|c| self.world.host_grant(c))
            .collect(),
            supported,
        ))
    }

    fn supervisor(&self) -> Arc<ProcessSupervisor> {
        Arc::new(ProcessSupervisor::new(
            Arc::new(bubblewrap()) as Arc<dyn SandboxBackend>,
            self.world.writer.clone(),
            self.world.clock.clone(),
            Arc::clone(&self.artifacts),
        ))
    }

    /// A root agent's process capability, its references resolved.
    fn process(&self, supported: SupportedCapabilities) -> LocalProcess {
        LocalProcess::new(
            WorkspaceRoot::open(&self.workspace).unwrap(),
            self.broker(supported),
            self.supervisor(),
        )
        .with_secrets(self.secrets())
    }

    /// A call journaled `REQUESTED`, as a turn journals one.
    fn operation(&self, kind: &str) -> OperationBinding {
        let operation_id: OperationId = self.world.ids.next_id();
        let w = &self.world;
        let requested = w
            .writer
            .commit(
                NewEvent::builder(
                    StreamRef::operation(operation_id),
                    w.now(),
                    DomainEvent::ToolCallRequested(oath_core::event::ToolCallRequested {
                        operation_id,
                        tool_name: kind.into(),
                        arguments: oath_core::event::ContentRef::inline("{}").unwrap(),
                        place: None,
                    }),
                )
                .principal(w.principal_id)
                .build(),
                vec![StateMutation::InsertOperation(Box::new(
                    oath_core::operation::Operation {
                        id: operation_id,
                        kind: kind.into(),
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

    fn context(&self, operation: OperationBinding) -> CapabilityContext {
        CapabilityContext {
            principal_id: self.world.principal_id,
            agent_id: self.world.agent_id,
            task_id: self.world.task_id,
            session_id: self.world.session_id,
            workspace_id: self.world.workspace_id,
            operation: Some(operation),
        }
    }

    fn desk(&self) -> ApprovalDesk {
        ApprovalDesk::new(
            self.world.db.clone(),
            self.world.writer.clone(),
            self.world.clock.clone() as Arc<dyn oath_core::time::Clock>,
        )
    }

    /// Ask the person about `scope` for `capability`, raised for
    /// `operation`, and answer `resolution`, as the turn does when the
    /// broker answers that a person must decide.
    fn answer(
        &self,
        capability: &str,
        scope: ResourceScope,
        operation: OperationBinding,
        resolution: ApprovalResolution,
    ) -> Result<ApprovalOutcome, ApprovalError> {
        let mut request = self.world.request(capability);
        request.resource_scope = scope;
        let raised = self
            .desk()
            .raise(
                &request,
                Some(operation.operation_id),
                "exec asks for a process's own authority",
                ApprovalRisk::Unknown,
            )
            .unwrap();
        self.desk()
            .resolve(raised.id, resolution, self.world.principal_id)
    }

    fn events(&self) -> Vec<EventEnvelope> {
        SqliteEventStore::from_writer(&self.world.writer)
            .read(&EventQuery::after(GlobalSeq::new(0)))
            .unwrap()
    }

    /// The grants every process holds, in any status.
    fn process_grants(&self) -> Vec<CapabilityGrant> {
        let reader = self.world.db.reader().unwrap();
        let mut out = Vec::new();
        for event in self.events() {
            if let DomainEvent::CapabilityGrantIssued(issued) = &event.payload
                && let Some(grant) = grant_repo::get(&reader, issued.grant_id).unwrap()
                && matches!(grant.subject, GrantSubject::Process(_))
            {
                out.push(grant);
            }
        }
        out
    }
}

fn network(destinations: &[&str]) -> ProcessElevation {
    ProcessElevation {
        grants: vec![ProcessGrantRequest {
            capability: "network.connect".into(),
            destinations: destinations.iter().map(|d| (*d).to_owned()).collect(),
            paths: Vec::new(),
        }],
        env_refs: BTreeMap::new(),
    }
}

fn reference(variable: &str, binding: &str) -> ProcessElevation {
    ProcessElevation {
        grants: Vec::new(),
        env_refs: BTreeMap::from([(variable.to_owned(), binding.to_owned())]),
    }
}

fn network_scope(destinations: &[&str]) -> ResourceScope {
    ResourceScope::Network {
        destinations: destinations.iter().map(|d| d.parse().unwrap()).collect(),
    }
}

fn exec(argv: &[&str], elevation: ProcessElevation) -> ExecRequest {
    ExecRequest {
        argv: argv.iter().map(|s| (*s).to_owned()).collect(),
        cwd: None,
        timeout_ms: Some(20_000),
        reads_only: false,
        elevation,
        wait_seconds: None,
    }
}

fn bubblewrap() -> BubblewrapBackend {
    let backend = BubblewrapBackend::locate();
    if let Err(refusal) = runtime().block_on(backend.probe()) {
        panic!(
            "this host cannot build the sandbox these tests exercise ({:?}: {})",
            refusal.reason, refusal.detail
        );
    }
    backend
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn text(payload: &ResultPayload) -> String {
    match payload {
        ResultPayload::Inline { text } => text.clone(),
        other => panic!("expected an inline result, got {other:?}"),
    }
}

fn base64(value: &str) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(value)
}

fn reversed(value: &str) -> String {
    value.chars().rev().collect()
}

// ── Authorization ──────────────────────────────────────────────────────────

/// A standing grant of the agent's covering `destinations`: a person's
/// answer for the session, the one standing grant the built-in rule that
/// asks about a process's network lets answer.
fn standing_network(lab: &Lab, destinations: &[&str]) -> CapabilityGrant {
    let ApprovalOutcome::Granted { grant } = lab
        .answer(
            "network.connect",
            network_scope(destinations),
            lab.operation("exec"),
            ApprovalResolution::AllowedSession,
        )
        .unwrap()
    else {
        panic!("a grant");
    };
    *grant
}

// A standing grant covering the destinations answers a process's request, and
// what the process holds is its own grant, the `PROCESS` subject with the
// `OPERATION` lifetime, naming its operation and derived from the agent's: the
// agent gathers nothing new. A standing grant the host's configuration issued
// does not answer it, since the built-in rule asks and only a person's answer
// answers a question.
#[test]
fn a_standing_grant_answers_a_processs_network_and_the_process_holds_its_own_grant() {
    let lab = Lab::new();
    let mut configured = lab.world.grant(
        "network.connect",
        GrantLifetime::Session,
        GrantIssuer::Policy {
            rule_id: lab.world.ids.next_id(),
        },
    );
    configured.resource_scope = network_scope(&["*.crates.io:443"]);
    lab.world.store_grant(&configured);
    assert!(matches!(
        lab.process(with_network()).authorize_exec(
            &lab.context(lab.operation("exec")),
            &network(&["static.crates.io:443"])
        ),
        Err(CapabilityError::ApprovalRequired { .. })
    ));
    let standing = standing_network(&lab, &["*.crates.io:443"]);
    let before = lab.world.stored_grants();
    let process = lab.process(with_network());
    let operation = lab.operation("exec");
    let authorization = process
        .authorize_exec(&lab.context(operation), &network(&["static.crates.io:443"]))
        .unwrap();
    let held = lab.process_grants();
    assert_eq!(held.len(), 1, "{held:?}");
    let grant = &held[0];
    assert!(matches!(grant.subject, GrantSubject::Process(_)));
    assert_eq!(grant.lifetime, GrantLifetime::Operation);
    assert_eq!(grant.held_for_operation_id, Some(operation.operation_id));
    assert_eq!(grant.parent_grant_id, Some(standing.id));
    assert_eq!(grant.issued_by, standing.issued_by);
    assert_eq!(
        grant.resource_scope,
        network_scope(&["static.crates.io:443"]),
        "narrow: what the process asked for, not the standing grant's breadth"
    );
    assert!(authorization.grant_ids().contains(&grant.id));
    assert_eq!(
        lab.world.stored_grants(),
        before,
        "the agent holds nothing new"
    );
}

// A process holds what it names. A standing network grant gives a process that
// asked for nothing no grant, and its sandbox's spec no network.
#[cfg(target_os = "linux")]
#[test]
fn a_standing_network_grant_gives_a_process_that_did_not_ask_nothing() {
    let lab = Lab::new();
    standing_network(&lab, &["crates.io:443"]);
    let process = lab.process(with_network());
    let operation = lab.operation("exec");
    let outcome = runtime()
        .block_on(async {
            let authorization =
                process.authorize_exec(&lab.context(operation), &ProcessElevation::default())?;
            process
                .exec_authorized(
                    authorization,
                    &exec(&["true"], ProcessElevation::default()),
                    None,
                    &mut Unjournaled,
                )
                .await
        })
        .unwrap();
    assert!(outcome.succeeded());
    assert!(lab.process_grants().is_empty());
    let reader = lab.world.db.reader().unwrap();
    let ran = lab
        .events()
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::ProcessStarted(started) => Some(started),
            _ => None,
        })
        .unwrap();
    let sandbox = oath_store::repository::sandbox::get(&reader, ran.sandbox_id)
        .unwrap()
        .unwrap();
    assert_eq!(sandbox.spec.network, NetworkPolicy::Off);
    assert!(sandbox.spec.secrets.is_empty());
}

// A built-in profile-layer rule asks about a process's network; a plain `ALLOW`
// does not waive it; a person's standing answer does, and then a policy rule
// mints the process's grant, issued by the rule, for that operation alone,
// never the agent's (second disagreement). A policy file's `DENY` still denies.
#[test]
fn a_persons_standing_answer_lets_a_rule_mint_a_processs_own_grant_and_a_deny_denies() {
    let lab = Lab::new();
    let process = lab.process(with_network());
    let asked = process
        .authorize_exec(
            &lab.context(lab.operation("exec")),
            &network(&["crates.io:443"]),
        )
        .unwrap_err();
    assert!(
        matches!(&asked, CapabilityError::ApprovalRequired { capability, resource_scope, .. }
            if capability.to_string() == "network.connect"
                && *resource_scope == network_scope(&["crates.io:443"])),
        "{asked:?}"
    );
    let plain = lab.world.rule(
        "network.connect",
        PolicyLayer::User,
        PolicyEffect::Allow,
        true,
    );
    assert!(matches!(
        process.authorize_exec(
            &lab.context(lab.operation("exec")),
            &network(&["crates.io:443"])
        ),
        Err(CapabilityError::ApprovalRequired { .. })
    ));

    let ApprovalOutcome::RuleCreated { rule } = lab
        .answer(
            "network.connect",
            network_scope(&["crates.io:443"]),
            lab.operation("exec"),
            ApprovalResolution::AllowedPolicy,
        )
        .unwrap()
    else {
        panic!("a standing answer is a rule");
    };
    let before = lab.world.stored_grants();
    for _ in 0..2 {
        let operation = lab.operation("exec");
        process
            .authorize_exec(&lab.context(operation), &network(&["crates.io:443"]))
            .unwrap();
        let minted = lab
            .process_grants()
            .into_iter()
            .find(|g| g.held_for_operation_id == Some(operation.operation_id))
            .expect("the process's grant");
        // Issued by the rule that decided: an allow, which the person's
        // standing answer let decide.
        assert!(
            matches!(minted.issued_by, GrantIssuer::Policy { rule_id }
                if rule_id == rule.id || rule_id == plain.id),
            "{minted:?}"
        );
        assert_eq!(minted.parent_grant_id, None);
        assert_eq!(minted.lifetime, GrantLifetime::Operation);
    }
    assert_eq!(
        lab.world.stored_grants(),
        before,
        "the rule minted nothing standing for the agent"
    );

    let deny = PolicyRule {
        id: lab.world.ids.next_id(),
        scope: PolicyScope::Global,
        effect: PolicyEffect::Deny,
        matcher: PolicyMatcher::Capability {
            capability: "network.connect".parse().unwrap(),
            resource: ResourceMatch::Any,
        },
        constraints: Default::default(),
        source: PolicyLayer::Workspace,
        priority: 0,
        trusted: false,
        approved_by: None,
        provenance: None,
        created_at: lab.world.now(),
        revoked_at: None,
    };
    lab.world.store_rule(&deny);
    assert!(matches!(
        process.authorize_exec(
            &lab.context(lab.operation("exec")),
            &network(&["crates.io:443"])
        ),
        Err(CapabilityError::Denied {
            reason: DenialReason::PolicyDenied { .. },
            ..
        })
    ));
}

// An answer covers what it says and no more. A `policy` answer to one program's
// call reaching crates.io:443 is a standing rule for that destination: a later
// call reaching it is covered, whatever its program's arguments, which the
// question's reach never named; the same program with other arguments and
// another destination asks again, as does a call reaching the first destination
// and another beside it, each question naming what it asks for; and the rule
// answers no other capability.
#[test]
fn a_standing_answer_covers_its_destination_and_another_asks_again() {
    let lab = Lab::new();
    let process = lab.process(with_network());
    assert!(matches!(
        process.authorize_exec(
            &lab.context(lab.operation("exec")),
            &network(&["crates.io:443"])
        ),
        Err(CapabilityError::ApprovalRequired { .. })
    ));
    let ApprovalOutcome::RuleCreated { rule } = lab
        .answer(
            "network.connect",
            network_scope(&["crates.io:443"]),
            lab.operation("exec"),
            ApprovalResolution::AllowedPolicy,
        )
        .unwrap()
    else {
        panic!("a standing answer is a rule");
    };
    assert_eq!(
        rule.matcher,
        PolicyMatcher::Capability {
            capability: "network.connect".parse().unwrap(),
            resource: ResourceMatch::Scope {
                resource_scope: network_scope(&["crates.io:443"]),
            },
        },
        "the rule is for the destination asked about alone"
    );
    process
        .authorize_exec(
            &lab.context(lab.operation("exec")),
            &network(&["crates.io:443"]),
        )
        .expect("the same destination is covered");
    for (asked, asked_for) in [
        (&["pypi.org:443"][..], &["pypi.org:443"][..]),
        (
            &["crates.io:443", "static.crates.io:443"][..],
            &["crates.io:443", "static.crates.io:443"][..],
        ),
    ] {
        let refused = process
            .authorize_exec(&lab.context(lab.operation("exec")), &network(asked))
            .unwrap_err();
        assert!(
            matches!(&refused, CapabilityError::ApprovalRequired { capability, resource_scope, .. }
                if capability.to_string() == "network.connect"
                    && *resource_scope == network_scope(asked_for)),
            "{asked:?} asks again: {refused:?}"
        );
    }
    lab.binding();
    let other = process
        .authorize_exec(
            &lab.context(lab.operation("exec")),
            &reference(VARIABLE, BINDING),
        )
        .unwrap_err();
    assert!(
        matches!(&other, CapabilityError::ApprovalRequired { capability, .. }
            if capability.to_string() != "network.connect"),
        "{other:?}"
    );
}

// "allow once" mints a grant held for the operation that asked, which answers
// it and no other; the process's own grant is derived from it.
#[test]
fn allow_once_answers_the_operation_that_asked_and_the_next_process_is_asked_again() {
    let lab = Lab::new();
    let process = lab.process(with_network());
    let first = lab.operation("exec");
    let ApprovalOutcome::Granted { grant: once } = lab
        .answer(
            "network.connect",
            network_scope(&["crates.io:443"]),
            first,
            ApprovalResolution::AllowedOnce,
        )
        .unwrap()
    else {
        panic!("a grant");
    };
    assert_eq!(once.held_for_operation_id, Some(first.operation_id));
    process
        .authorize_exec(&lab.context(first), &network(&["crates.io:443"]))
        .unwrap();
    let held = lab.process_grants();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].parent_grant_id, Some(once.id));
    assert_eq!(held[0].issued_by, once.issued_by);
    assert!(matches!(
        process.authorize_exec(
            &lab.context(lab.operation("exec")),
            &network(&["crates.io:443"])
        ),
        Err(CapabilityError::ApprovalRequired { .. })
    ));
}

// "for the task" mints a task grant, which a later process of the task still
// names to use; a process naming nothing holds nothing.
#[test]
fn for_the_task_answers_every_later_process_of_the_task_that_names_it() {
    let lab = Lab::new();
    let process = lab.process(with_network());
    let ApprovalOutcome::Granted { grant: task } = lab
        .answer(
            "network.connect",
            network_scope(&["crates.io:443"]),
            lab.operation("exec"),
            ApprovalResolution::AllowedTask,
        )
        .unwrap()
    else {
        panic!("a grant");
    };
    assert_eq!(task.lifetime, GrantLifetime::Task);
    for _ in 0..2 {
        process
            .authorize_exec(
                &lab.context(lab.operation("exec")),
                &network(&["crates.io:443"]),
            )
            .unwrap();
    }
    process
        .authorize_start(
            &lab.context(lab.operation("process.start")),
            &network(&["crates.io:443"]),
        )
        .unwrap();
    let held = lab.process_grants();
    assert_eq!(held.len(), 3);
    assert!(held.iter().all(|g| g.parent_grant_id == Some(task.id)));
    let none = process
        .authorize_exec(
            &lab.context(lab.operation("exec")),
            &ProcessElevation::default(),
        )
        .unwrap();
    assert_eq!(none.grant_ids().len(), 1, "process.exec alone");
    assert_eq!(lab.process_grants().len(), 3);
}

// A value is asked of the person for each process, `secret.reveal.requested`
// recorded on the operation's stream before the decision; only an answer given
// once answers it, so no task's, session's or standing answer, no approved rule
// and no standing grant waives the question; and a `DENY` denies.
#[test]
fn a_value_is_asked_for_each_process_and_no_standing_answer_waives_it() {
    let lab = Lab::new();
    let process = lab.process(SupportedCapabilities::this_build());
    let binding = lab.binding();
    let credential = ResourceScope::Credential {
        binding_id: binding.id,
    };
    let first = lab.operation("exec");
    let asked = process
        .authorize_exec(&lab.context(first), &reference(VARIABLE, BINDING))
        .unwrap_err();
    assert!(
        matches!(&asked, CapabilityError::ApprovalRequired { capability, resource_scope, .. }
            if capability.to_string() == "secrets.reveal" && *resource_scope == credential),
        "{asked:?}"
    );
    // Recorded once, on the operation's stream, before the question.
    let events = lab.events();
    let requested: Vec<&EventEnvelope> = events
        .iter()
        .filter(|e| matches!(e.payload, DomainEvent::SecretRevealRequested(_)))
        .collect();
    assert_eq!(requested.len(), 1);
    let DomainEvent::SecretRevealRequested(payload) = &requested[0].payload else {
        unreachable!()
    };
    assert_eq!(payload.operation_id, first.operation_id);
    assert_eq!(payload.binding_id, binding.id);
    assert_eq!(payload.variable, VARIABLE);
    assert_eq!(
        requested[0].stream,
        StreamRef::operation(first.operation_id)
    );
    let question = events
        .iter()
        .find(|e| matches!(e.payload, DomainEvent::CapabilityApprovalRequired(_)))
        .unwrap();
    assert!(requested[0].global_seq < question.global_seq);

    // Every answer wider than once is refused, and the question stays.
    for wider in [
        ApprovalResolution::AllowedTask,
        ApprovalResolution::AllowedSession,
        ApprovalResolution::AllowedPolicy,
    ] {
        assert!(matches!(
            lab.answer("secrets.reveal", credential.clone(), first, wider),
            Err(ApprovalError::AnswerNotOffered { .. })
        ));
    }
    // An approved user-layer rule and a standing grant answer nothing.
    let approved = PolicyRule {
        id: lab.world.ids.next_id(),
        scope: PolicyScope::Global,
        effect: PolicyEffect::Allow,
        matcher: PolicyMatcher::Capability {
            capability: "secrets.reveal".parse().unwrap(),
            resource: ResourceMatch::Any,
        },
        constraints: Default::default(),
        source: PolicyLayer::User,
        priority: 0,
        trusted: true,
        approved_by: Some(
            lab.desk()
                .raise(
                    &lab.world.request("secrets.reveal"),
                    None,
                    "a person's earlier answer",
                    ApprovalRisk::Unknown,
                )
                .unwrap()
                .id,
        ),
        provenance: None,
        created_at: lab.world.now(),
        revoked_at: None,
    };
    lab.world.store_rule(&approved);
    let mut session = lab.world.grant(
        "secrets.reveal",
        GrantLifetime::Session,
        GrantIssuer::Policy {
            rule_id: lab.world.ids.next_id(),
        },
    );
    session.resource_scope = credential.clone();
    lab.world.store_grant(&session);
    let mut asked_for_task = lab.world.request("secrets.reveal");
    asked_for_task.resource_scope = credential.clone();
    let earlier = lab
        .desk()
        .raise(
            &asked_for_task,
            None,
            "an answer for the task, stored as an older build stored one",
            ApprovalRisk::Unknown,
        )
        .unwrap();
    let mut task = lab.world.grant(
        "secrets.reveal",
        GrantLifetime::Task,
        GrantIssuer::Approval {
            approval_id: earlier.id,
        },
    );
    task.resource_scope = credential.clone();
    lab.world.store_grant(&task);
    assert!(matches!(
        process.authorize_exec(&lab.context(first), &reference(VARIABLE, BINDING)),
        Err(CapabilityError::ApprovalRequired { .. })
    ));
    assert_eq!(
        lab.events()
            .iter()
            .filter(|e| matches!(e.payload, DomainEvent::SecretRevealRequested(_)))
            .count(),
        1,
        "asked again for the same call, recorded once"
    );

    // Once, for the call that asked: it answers that call alone.
    lab.answer(
        "secrets.reveal",
        credential.clone(),
        first,
        ApprovalResolution::AllowedOnce,
    )
    .unwrap();
    process
        .authorize_exec(&lab.context(first), &reference(VARIABLE, BINDING))
        .unwrap();
    let held = lab.process_grants();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].capability.to_string(), "secrets.reveal");
    assert_eq!(held[0].resource_scope, credential);
    assert!(matches!(
        process.authorize_exec(
            &lab.context(lab.operation("exec")),
            &reference(VARIABLE, BINDING)
        ),
        Err(CapabilityError::ApprovalRequired { .. })
    ));

    let mut deny = approved.clone();
    deny.id = lab.world.ids.next_id();
    deny.effect = PolicyEffect::Deny;
    deny.approved_by = None;
    deny.source = PolicyLayer::System;
    lab.world.store_rule(&deny);
    assert!(matches!(
        process.authorize_exec(
            &lab.context(lab.operation("exec")),
            &reference(VARIABLE, BINDING)
        ),
        Err(CapabilityError::Denied { .. })
    ));
}

// A person's once, for a value, answers the call it was asked for and no other.
// Recovery releases a one-use answer whose call was never sent, held for none,
// for the continuing turn's equivalent call; a reveal's scope names its binding
// and not its command, so a released answer must answer no reveal, or the next
// process naming the binding, whatever it runs, would get the value with no one
// asked.
#[test]
fn a_reveal_answer_released_by_recovery_answers_no_other_process() {
    let lab = Lab::new();
    let process = lab.process(SupportedCapabilities::this_build());
    let binding = lab.binding();
    let credential = ResourceScope::Credential {
        binding_id: binding.id,
    };
    let first = lab.operation("exec");
    assert!(matches!(
        process.authorize_exec(&lab.context(first), &reference(VARIABLE, BINDING)),
        Err(CapabilityError::ApprovalRequired { .. })
    ));
    lab.answer(
        "secrets.reveal",
        credential.clone(),
        first,
        ApprovalResolution::AllowedOnce,
    )
    .unwrap();
    let reader = lab.world.db.reader().unwrap();
    let answer =
        grant_repo::list_active_for_subject(&reader, GrantSubject::Agent(lab.world.agent_id))
            .unwrap()
            .into_iter()
            .find(|g| g.capability.to_string() == "secrets.reveal")
            .expect("the person's once is a grant");
    assert_eq!(answer.held_for_operation_id, Some(first.operation_id));
    assert_eq!(answer.lifetime, GrantLifetime::OneUse);

    // The host stops before the call is sent; at its next start, recovery
    // settles the call and releases the answer held for it, as
    // `crates/runtime/src/grants.rs` does.
    lab.world
        .writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(answer.id),
                lab.world.now(),
                DomainEvent::CapabilityGrantReleased(oath_core::event::CapabilityGrantReleased {
                    grant_id: answer.id,
                    operation_id: first.operation_id,
                }),
            )
            .principal(lab.world.principal_id)
            .build(),
            vec![StateMutation::ReleaseCapabilityGrant {
                grant_id: answer.id,
                operation_id: first.operation_id,
            }],
        )
        .unwrap();
    let released = grant_repo::get(&lab.world.db.reader().unwrap(), answer.id)
        .unwrap()
        .unwrap();
    assert_eq!(released.status, GrantStatus::Active);
    assert_eq!(released.held_for_operation_id, None);

    // The continuing turn's next process names the same binding: the person
    // is asked again, and the released answer is neither held nor spent.
    let second = lab.operation("exec");
    assert!(matches!(
        process.authorize_exec(&lab.context(second), &reference(VARIABLE, BINDING)),
        Err(CapabilityError::ApprovalRequired { capability, .. })
            if capability.to_string() == "secrets.reveal"
    ));
    let after = grant_repo::get(&lab.world.db.reader().unwrap(), answer.id)
        .unwrap()
        .unwrap();
    assert_eq!(after.held_for_operation_id, None, "held for nothing still");
    assert_eq!(after.status, GrantStatus::Active);
    assert!(
        lab.process_grants().is_empty(),
        "no process holds the value's grant"
    );
}

// No agent holds a process's capabilities, so an agent asking for one
// for itself is answered unsupported, whatever a policy file or a grant says.
#[test]
fn an_agent_asking_for_a_processs_capability_for_itself_is_answered_unsupported() {
    let lab = Lab::new();
    lab.world.rule(
        "secrets.reveal",
        PolicyLayer::User,
        PolicyEffect::Allow,
        true,
    );
    let broker = lab.broker(with_network());
    for (capability, scope) in [
        (
            "secrets.reveal",
            ResourceScope::Credential {
                binding_id: lab.binding().id,
            },
        ),
        ("network.connect", network_scope(&["crates.io:443"])),
        (
            "secrets.use",
            ResourceScope::Credential {
                binding_id: lab.binding().id,
            },
        ),
    ] {
        let mut request = lab.world.request(capability);
        request.resource_scope = scope;
        assert_eq!(
            broker.authorize(&request),
            AuthorizationDecision::Unsupported,
            "{capability}"
        );
        assert!(!broker.holds(&request));
        assert_eq!(broker.preview(&request), Some(false));
    }
}

// `network.connect` is supported since the egress gateway enforces it, and a
// build that does not enforce it answers a process asking for it unsupported;
// and a process authorized it on a host that runs no gateway still gets no
// network: its sandbox is refused, that process alone, recorded, and nothing
// runs (row).
#[cfg(target_os = "linux")]
#[test]
fn a_process_granted_network_on_a_host_with_no_gateway_gets_none() {
    let lab = Lab::new();
    assert!(SupportedCapabilities::this_build().contains(&"network.connect".parse().unwrap()));
    let without: Vec<String> = SupportedCapabilities::this_build()
        .capabilities()
        .map(ToString::to_string)
        .filter(|c| c != "network.connect")
        .collect();
    let without: Vec<&str> = without.iter().map(String::as_str).collect();
    let unsupported = lab
        .process(SupportedCapabilities::of(&without))
        .authorize_exec(
            &lab.context(lab.operation("exec")),
            &network(&["crates.io:443"]),
        )
        .unwrap_err();
    assert!(
        matches!(&unsupported, CapabilityError::Unsupported { capability }
            if capability.to_string() == "network.connect"),
        "{unsupported:?}"
    );

    standing_network(&lab, &["crates.io:443"]);
    let process = lab.process(with_network());
    let marker = lab.workspace.join("ran");
    let operation = lab.operation("exec");
    let refused = runtime()
        .block_on(async {
            let request = exec(&["touch", "/workspace/ran"], network(&["crates.io:443"]));
            let authorization =
                process.authorize_exec(&lab.context(operation), &request.elevation)?;
            process
                .exec_authorized(authorization, &request, None, &mut Unjournaled)
                .await
        })
        .unwrap_err();
    assert!(
        matches!(
            refused,
            CapabilityError::SandboxDenied {
                reason: SandboxDenialReason::RestrictionUnavailable
            }
        ),
        "{refused:?}"
    );
    assert!(!marker.exists(), "nothing ran");
    assert!(
        lab.events()
            .iter()
            .any(|e| matches!(&e.payload, DomainEvent::SandboxDenied(d)
            if d.operation_id == Some(operation.operation_id)))
    );
    // A process with no network still runs beside it.
    let plain = lab.process(with_network());
    let ran = runtime()
        .block_on(plain.exec(
            &lab.context(lab.operation("exec")),
            &exec(&["true"], ProcessElevation::default()),
        ))
        .unwrap();
    assert!(ran.succeeded());
}

// A delegated worker's process asks its person for a site, or for a credential
// through a stand-in, as a root agent's does. What it could only be given to
// keep, a credential's value or a secret file's words, it is refused before
// anything is asked or recorded, and told what to do instead.
#[test]
fn a_worker_may_ask_for_a_site_or_a_stand_in_and_never_for_a_secret_itself() {
    let lab = Lab::new();
    lab.record_binding(
        "stand-in-token",
        false,
        vec!["api.example.com:443".parse().unwrap()],
    );
    let worker = lab
        .process(with_network())
        .with_secrets(lab.secrets())
        .in_view(lab.world.workspace_id, false);
    for elevation in [
        network(&["crates.io:443"]),
        reference(VARIABLE, "stand-in-token"),
    ] {
        for refused in [
            worker.authorize_exec(&lab.context(lab.operation("exec")), &elevation),
            worker.authorize_start(&lab.context(lab.operation("process.start")), &elevation),
        ] {
            assert!(
                matches!(&refused, Err(CapabilityError::ApprovalRequired { .. })),
                "its person is asked: {refused:?}"
            );
        }
    }
    let secret_file = ProcessElevation {
        grants: vec![oath_execution::capability::process::ProcessGrantRequest {
            capability: "workspace.secret_path_read".into(),
            destinations: Vec::new(),
            paths: vec![".env".into()],
        }],
        env_refs: std::collections::BTreeMap::new(),
    };
    for (elevation, instead) in [
        (reference(VARIABLE, BINDING), "through"),
        (secret_file, "ask the agent that delegated"),
    ] {
        let refused = worker
            .authorize_exec(&lab.context(lab.operation("exec")), &elevation)
            .unwrap_err();
        let CapabilityError::InvalidArguments { detail } = &refused else {
            panic!("{refused:?}");
        };
        assert!(
            detail.contains(instead) || detail.contains("declare its destinations"),
            "{detail}"
        );
    }
    assert!(
        !lab.events()
            .iter()
            .any(|e| matches!(e.payload, DomainEvent::SecretRevealRequested(_))),
        "no value was ever asked for"
    );
    assert!(lab.process_grants().is_empty());
}

// Eight destinations and eight references a process (provisional); variables
// `[A-Z_][A-Z0-9_]*`, none the backend sets and no `LD_*`; network.connect the
// one capability `grants` names.
#[test]
fn a_processs_grants_and_references_are_bounded_and_their_names_checked() {
    let lab = Lab::new();
    let process = lab.process(with_network());
    let invalid = |elevation: &ProcessElevation| {
        matches!(
            process.authorize_exec(&lab.context(lab.operation("exec")), elevation),
            Err(CapabilityError::InvalidArguments { .. })
        )
    };
    let nine: Vec<String> = (0..9).map(|i| format!("host{i}.example.com:443")).collect();
    let nine: Vec<&str> = nine.iter().map(String::as_str).collect();
    assert!(invalid(&network(&nine)));
    assert!(invalid(&ProcessElevation {
        grants: Vec::new(),
        env_refs: (0..9)
            .map(|i| (format!("TOKEN_{i}"), BINDING.to_owned()))
            .collect(),
    }));
    for variable in [
        "PATH",
        "HOME",
        "LANG",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "HTTPS_PROXY",
        "SSL_CERT_FILE",
        // Set inside the sandbox before the command runs, so a value there
        // never reaches it.
        "PWD",
        "OLDPWD",
        "SHLVL",
        "_",
        "lowercase",
        "1LEADING",
        "WITH-DASH",
        "",
        &"A".repeat(129),
    ] {
        assert!(invalid(&reference(variable, BINDING)), "{variable:?}");
    }
    assert!(invalid(&ProcessElevation {
        grants: vec![ProcessGrantRequest {
            capability: "secrets.reveal".into(),
            destinations: vec!["crates.io:443".into()],
            paths: Vec::new(),
        }],
        env_refs: BTreeMap::new(),
    }));
    assert!(invalid(&network(&[])));
    assert!(invalid(&network(&["not a destination"])));
    assert!(invalid(&reference(VARIABLE, "nobody-declared-this")));
    // Eight of each is within bounds.
    let eight: Vec<String> = (0..8).map(|i| format!("host{i}.example.com:443")).collect();
    let eight: Vec<&str> = eight.iter().map(String::as_str).collect();
    assert!(matches!(
        process.authorize_exec(&lab.context(lab.operation("exec")), &network(&eight)),
        Err(CapabilityError::ApprovalRequired { .. })
    ));
    assert!(lab.process_grants().is_empty());
}

// A reference reaches only a `process:<name>` binding: an integration's of the
// same name, a stand-in's until the gateway, and a revoked one are refused, and
// the revoked one's value is refused at the launch too.
#[test]
fn only_an_active_binding_for_processes_declared_for_revealing_gives_a_value() {
    let lab = Lab::new();
    let process = lab.process(SupportedCapabilities::this_build());
    // An integration's binding is no process's.
    let integration = CredentialBinding {
        provider_or_integration: "github".into(),
        ..lab.record_binding("integration-token", true, Vec::new())
    };
    let _ = integration;
    lab.world
        .writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                lab.world.now(),
                DomainEvent::CredentialBindingRecorded(
                    oath_core::event::CredentialBindingRecorded {
                        binding: CredentialBinding {
                            destinations: Vec::new(),
                            reveal: false,
                            injection: None,
                            id: lab.world.ids.next_id(),
                            name: "github-token".into(),
                            credential_type: CredentialType::ApiKey,
                            provider_or_integration: "github".into(),
                            principal_id: lab.world.principal_id,
                            storage_ref: Vec::new(),
                            policy_tags: Vec::new(),
                            status: CredentialStatus::Active,
                        },
                    },
                ),
            )
            .build(),
            vec![StateMutation::RecordCredentialBinding(Box::new(
                CredentialBinding {
                    destinations: Vec::new(),
                    reveal: false,
                    injection: None,
                    id: lab.world.ids.next_id(),
                    name: "github-token".into(),
                    credential_type: CredentialType::ApiKey,
                    provider_or_integration: "github".into(),
                    principal_id: lab.world.principal_id,
                    storage_ref: Vec::new(),
                    policy_tags: Vec::new(),
                    status: CredentialStatus::Active,
                },
            ))],
        )
        .unwrap();
    assert!(matches!(
        process.authorize_exec(
            &lab.context(lab.operation("exec")),
            &reference(VARIABLE, "github-token")
        ),
        Err(CapabilityError::InvalidArguments { .. })
    ));

    // A stand-in's binding gives no value: since the egress gateway's
    // second half it is asked for under `secrets.use`, and records no reveal.
    lab.record_binding(
        "stand-in-token",
        false,
        vec!["api.example.com:443".parse().unwrap()],
    );
    let asked_before = lab
        .events()
        .iter()
        .filter(|e| matches!(e.payload, DomainEvent::SecretRevealRequested(_)))
        .count();
    let stand_in = process
        .authorize_exec(
            &lab.context(lab.operation("exec")),
            &reference(VARIABLE, "stand-in-token"),
        )
        .unwrap_err();
    assert!(
        matches!(&stand_in, CapabilityError::ApprovalRequired { .. }),
        "{stand_in:?}"
    );
    assert_eq!(
        lab.events()
            .iter()
            .filter(|e| matches!(e.payload, DomainEvent::SecretRevealRequested(_)))
            .count(),
        asked_before,
        "a stand-in reveals nothing"
    );

    let binding = lab.binding();
    lab.world
        .writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                lab.world.now(),
                DomainEvent::CredentialBindingRevoked(oath_core::event::CredentialBindingRevoked {
                    binding_id: binding.id,
                    name: binding.name.clone(),
                }),
            )
            .build(),
            vec![StateMutation::RevokeCredentialBinding(binding.id)],
        )
        .unwrap();
    assert!(matches!(
        process.authorize_exec(
            &lab.context(lab.operation("exec")),
            &reference(VARIABLE, BINDING)
        ),
        Err(CapabilityError::InvalidArguments { .. })
    ));
    assert!(matches!(
        lab.secrets().value(binding.id),
        Err(CapabilityError::InvalidArguments { .. })
    ));
    assert!(lab.process_grants().is_empty());
}

// ── Delivery ───────────────────────────────────────────────────────────────

/// Authorize a value for `operation`, answered once, and return the
/// authorization's process capability.
fn allowed_once(lab: &Lab, operation: OperationBinding) -> LocalProcess {
    let process = lab.process(SupportedCapabilities::this_build());
    let _ = process.authorize_exec(&lab.context(operation), &reference(VARIABLE, BINDING));
    lab.answer(
        "secrets.reveal",
        ResourceScope::Credential {
            binding_id: lab.binding().id,
        },
        operation,
        ApprovalResolution::AllowedOnce,
    )
    .unwrap();
    process
}

fn run_with_value(lab: &Lab, argv: &[&str]) -> oath_execution::capability::process::ExecOutcome {
    let operation = lab.operation("exec");
    let process = allowed_once(lab, operation);
    runtime()
        .block_on(async {
            let request = exec(argv, reference(VARIABLE, BINDING));
            let authorization =
                process.authorize_exec(&lab.context(operation), &request.elevation)?;
            process
                .exec_authorized(authorization, &request, None, &mut Unjournaled)
                .await
        })
        .unwrap()
}

// The value is in the granted process's environment, which is exactly the
// backend's three constants and its references, whatever `/bin/sh` the
// trampoline ran exports; what it prints of the value, raw or base64, is
// scrubbed; and the spec names the reference, never the value.
#[cfg(target_os = "linux")]
#[test]
fn a_revealed_value_is_in_the_granted_processs_exact_environment_and_scrubbed_from_its_output() {
    let lab = Lab::new();
    // `env` run directly, with no shell of its own: its environment is
    // bubblewrap's, exactly.
    let outcome = run_with_value(&lab, &["env"]);
    assert!(outcome.succeeded(), "{}", outcome.summary);
    let mut lines: Vec<String> = text(&outcome.stdout).lines().map(str::to_owned).collect();
    lines.sort();
    // `PWD` is bubblewrap's own, set to the directory `--chdir` named
    // inside the sandbox, never a host path.
    assert_eq!(
        lines,
        [
            format!(
                "{VARIABLE}={}",
                String::from_utf8_lossy(oath_execution::scrub::REDACTED)
            ),
            "HOME=/home/agent".to_owned(),
            "LANG=C.UTF-8".to_owned(),
            "PATH=/usr/local/bin:/usr/bin:/bin".to_owned(),
            "PWD=/workspace".to_owned(),
        ]
    );
    // The value itself is there: reversed, it is no form the scrubber
    // knows, so it is printed as it is.
    let shown = run_with_value(
        &lab,
        &[
            "sh",
            "-c",
            "printf '%s' \"$API_TOKEN\" | rev; echo; printf '%s' \"$API_TOKEN\"; echo; \
             printf '%s' \"$API_TOKEN\" | base64; printf '%s' \"$API_TOKEN\" >&2",
        ],
    );
    let out = text(&shown.stdout);
    let err = text(&shown.stderr);
    assert!(out.starts_with(&reversed(VALUE)), "{out}");
    for (name, form) in [("raw", VALUE.to_owned()), ("base64", base64(VALUE))] {
        assert!(!out.contains(&form), "{name} in stdout: {out}");
        assert!(!err.contains(&form), "{name} in stderr: {err}");
        assert!(!shown.summary.contains(&form), "{name} in the summary");
    }
    let reader = lab.world.db.reader().unwrap();
    let started: Vec<_> = lab
        .events()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::ProcessStarted(started) => Some(started),
            _ => None,
        })
        .collect();
    let sandbox = oath_store::repository::sandbox::get(&reader, started[0].sandbox_id)
        .unwrap()
        .unwrap();
    assert_eq!(sandbox.spec.secrets.len(), 1);
    assert_eq!(sandbox.spec.secrets[0].variable, VARIABLE);
    assert_eq!(sandbox.spec.secrets[0].binding_id, lab.binding().id);
    assert_eq!(sandbox.spec.secrets[0].form, SecretForm::Value);
    assert!(!sandbox.spec.environment.contains(&VARIABLE.to_owned()));
}

// What a granted process printed before its timeout stopped it is kept, and
// scrubbed of its value as any run's output is, raw and base64, in its output
// and its summary.
#[cfg(target_os = "linux")]
#[test]
fn what_a_granted_process_printed_before_its_timeout_is_kept_scrubbed_of_its_value() {
    let lab = Lab::new();
    let operation = lab.operation("exec");
    let process = allowed_once(&lab, operation);
    let marker = format!("{}.31", 40 + std::process::id() % 1000);
    let error = runtime()
        .block_on(async {
            let mut request = exec(
                &[
                    "sh",
                    "-c",
                    &format!(
                        "echo before; printf '%s' \"$API_TOKEN\"; echo; printf '%s' \
                         \"$API_TOKEN\" | base64; printf '%s' \"$API_TOKEN\" >&2; sleep {marker}"
                    ),
                ],
                reference(VARIABLE, BINDING),
            );
            request.timeout_ms = Some(1_000);
            let authorization =
                process.authorize_exec(&lab.context(operation), &request.elevation)?;
            process
                .exec_authorized(authorization, &request, None, &mut Unjournaled)
                .await
        })
        .unwrap_err();
    let Some(outcome) = error.stopped_outcome() else {
        panic!("a timeout carrying its outcome: {error}");
    };
    assert!(outcome.timed_out, "{}", outcome.summary);
    let out = text(&outcome.stdout);
    let err = text(&outcome.stderr);
    assert!(out.starts_with("before\n"), "{out}");
    for (name, form) in [("raw", VALUE.to_owned()), ("base64", base64(VALUE))] {
        assert!(!out.contains(&form), "{name} in stdout: {out}");
        assert!(!err.contains(&form), "{name} in stderr: {err}");
        assert!(!outcome.summary.contains(&form), "{name} in the summary");
    }
    assert!(
        out.contains(&*String::from_utf8_lossy(oath_execution::scrub::REDACTED)),
        "{out}"
    );
}

// While the granted process runs, its value is on no command line of any
// process of this host's user, and in the environment of the sandbox's own
// processes alone: not bubblewrap's launcher's, not the trampoline's, and not a
// process not granted it.
#[cfg(target_os = "linux")]
#[test]
fn a_running_processs_value_is_on_no_command_line_and_in_no_other_processs_environment() {
    let lab = Lab::new();
    let operation = lab.operation("process.start");
    let process = lab.process(SupportedCapabilities::this_build());
    let _ = process.authorize_start(&lab.context(operation), &reference(VARIABLE, BINDING));
    lab.answer(
        "secrets.reveal",
        ResourceScope::Credential {
            binding_id: lab.binding().id,
        },
        operation,
        ApprovalResolution::AllowedOnce,
    )
    .unwrap();
    let rt = runtime();
    let started = rt
        .block_on(async {
            let request = StartRequest {
                argv: vec!["sleep".into(), "30".into()],
                cwd: None,
                elevation: reference(VARIABLE, BINDING),
            };
            let authorization =
                process.authorize_start(&lab.context(operation), &request.elevation)?;
            process
                .start_authorized(authorization, &request, &mut Unjournaled)
                .await
        })
        .unwrap();
    // A process not granted it, running beside it.
    let ungranted = rt
        .block_on(async {
            let request = StartRequest {
                argv: vec!["sleep".into(), "30".into()],
                cwd: None,
                elevation: ProcessElevation::default(),
            };
            let authorization = process.authorize_start(
                &lab.context(lab.operation("process.start")),
                &request.elevation,
            )?;
            process
                .start_authorized(authorization, &request, &mut Unjournaled)
                .await
        })
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let cgroup_of =
        |pid: u32| std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
    let own = format!("/oath-host-{}-", std::process::id());
    let holders = loop {
        let mut on_command_line = Vec::new();
        let mut in_environment = Vec::new();
        for entry in std::fs::read_dir("/proc").unwrap().flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            // What another test's host runs beside this one holds the same value of its own.
            let cgroup = cgroup_of(pid);
            if cgroup.contains("/oath-host-") && !cgroup.contains(&own) {
                continue;
            }
            if let Ok(cmdline) = std::fs::read(entry.path().join("cmdline"))
                && cmdline.windows(VALUE.len()).any(|w| w == VALUE.as_bytes())
            {
                on_command_line.push(pid);
            }
            if let Ok(environ) = std::fs::read(entry.path().join("environ"))
                && environ.windows(VALUE.len()).any(|w| w == VALUE.as_bytes())
            {
                in_environment.push(pid);
            }
        }
        assert!(on_command_line.is_empty(), "{on_command_line:?}");
        if !in_environment.is_empty() || std::time::Instant::now() > deadline {
            break in_environment;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert!(!holders.is_empty(), "the granted command holds it");
    let granted = cgroup_of(holders[0]);
    for pid in &holders {
        let cgroup = cgroup_of(*pid);
        assert_eq!(cgroup, granted, "every holder is in the one sandbox");
        // The launcher, bubblewrap, holds none: its environment was emptied.
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        assert_ne!(comm.trim(), "bwrap", "pid {pid}");
        assert_ne!(comm.trim(), "sh", "pid {pid}");
    }
    let sandboxes = |pid: ProcessId| {
        let reader = lab.world.db.reader().unwrap();
        process_repo::get(&reader, pid).unwrap().unwrap().sandbox_id
    };
    let ungranted_sandbox = sandboxes(ungranted.process_id).to_string();
    assert!(
        !granted.contains(ungranted_sandbox.trim_start_matches("sandbox_")),
        "{granted}"
    );
    rt.block_on(async {
        for id in [started.process_id, ungranted.process_id] {
            let control = ProcessControl::Stop {
                process_id: id,
                grace_ms: Some(100),
            };
            let authorization = process
                .authorize_control(&lab.context(lab.operation("process.stop")), &control)
                .unwrap();
            process
                .control_authorized(authorization, &control, &mut Unjournaled)
                .await
                .unwrap();
        }
    });
}

// A value a process prints, raw or base64, is in no record, event, artifact or
// captured output, read while it runs or kept after; the store's files hold it
// nowhere; and the process's own grant ends with it.
#[cfg(target_os = "linux")]
#[test]
fn a_value_is_in_no_record_event_artifact_or_captured_output_and_the_grant_ends_with_its_process() {
    let lab = Lab::new();
    // A one-shot process printing it every way, enough to be kept as an
    // artifact.
    let script = "for i in $(seq 1 400); do printf '%s\\n' \"$API_TOKEN\"; \
                  printf '%s' \"$API_TOKEN\" | base64; done; \
                  printf 'tail %s' \"$API_TOKEN\" >&2";
    let outcome = run_with_value(&lab, &["sh", "-c", script]);
    assert!(outcome.succeeded(), "{}", outcome.summary);
    assert!(
        matches!(outcome.stdout, ResultPayload::Summarized { .. }),
        "kept as an artifact"
    );

    // A long-running one, read while it runs and kept when it ends.
    let operation = lab.operation("process.start");
    let process = lab.process(SupportedCapabilities::this_build());
    let _ = process.authorize_start(&lab.context(operation), &reference(VARIABLE, BINDING));
    lab.answer(
        "secrets.reveal",
        ResourceScope::Credential {
            binding_id: lab.binding().id,
        },
        operation,
        ApprovalResolution::AllowedOnce,
    )
    .unwrap();
    let rt = runtime();
    let read = rt.block_on(async {
        let request = StartRequest {
            argv: vec![
                "sh".into(),
                "-c".into(),
                "printf '%s' \"$API_TOKEN\" | head -c 9; sleep 0.2; \
                 printf '%s' \"$API_TOKEN\" | tail -c +10; echo; \
                 printf '%s' \"$API_TOKEN\" | base64; sleep 30"
                    .into(),
            ],
            cwd: None,
            elevation: reference(VARIABLE, BINDING),
        };
        let authorization = process
            .authorize_start(&lab.context(operation), &request.elevation)
            .unwrap();
        let started = process
            .start_authorized(authorization, &request, &mut Unjournaled)
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        let control = ProcessControl::Read {
            process_id: started.process_id,
            stdout_from: 0,
            stderr_from: 0,
            max_bytes: None,
        };
        let authorization = process
            .authorize_control(&lab.context(lab.operation("process.read")), &control)
            .unwrap();
        let read = process
            .control_authorized(authorization, &control, &mut Unjournaled)
            .await
            .unwrap();
        let stop = ProcessControl::Stop {
            process_id: started.process_id,
            grace_ms: Some(100),
        };
        let authorization = process
            .authorize_control(&lab.context(lab.operation("process.stop")), &stop)
            .unwrap();
        process
            .control_authorized(authorization, &stop, &mut Unjournaled)
            .await
            .unwrap();
        read
    });
    let oath_execution::capability::process::ControlOutcome::Read { stdout, .. } = read else {
        panic!("a read")
    };
    assert!(
        stdout
            .text
            .contains(&String::from_utf8_lossy(oath_execution::scrub::REDACTED).into_owned()),
        "{}",
        stdout.text
    );

    // Every form, in every record.
    let forms = [VALUE.to_owned(), base64(VALUE)];
    let leaks = |bytes: &[u8]| {
        forms
            .iter()
            .any(|f| bytes.windows(f.len()).any(|w| w == f.as_bytes()))
    };
    assert!(!leaks(stdout.text.as_bytes()), "{}", stdout.text);
    for event in lab.events() {
        let json = serde_json::to_vec(&event.payload).unwrap();
        assert!(!leaks(&json), "{:?}", event.event_type);
    }
    let reader = lab.world.db.reader().unwrap();
    for event in lab.events() {
        if let DomainEvent::ProcessEnded(ended) = &event.payload {
            for artifact in [ended.stdout_artifact_id, ended.stderr_artifact_id]
                .into_iter()
                .flatten()
            {
                let bytes = lab.artifacts.get(artifact).unwrap();
                assert!(!leaks(&bytes), "artifact {artifact}");
            }
        }
    }
    drop(reader);
    let mut files = vec![lab.world.dir.path().to_path_buf()];
    while let Some(path) = files.pop() {
        if path.starts_with(&lab.workspace) {
            continue;
        }
        if path.is_dir() {
            for entry in std::fs::read_dir(&path).unwrap().flatten() {
                files.push(entry.path());
            }
        } else if let Ok(bytes) = std::fs::read(&path) {
            assert!(!leaks(&bytes), "{}", path.display());
        }
    }

    // The processes' own grants ended with them.
    let held = lab.process_grants();
    assert_eq!(held.len(), 2);
    for grant in held {
        assert_eq!(
            lab.world.stored_grant(grant.id).status,
            GrantStatus::Invalid,
            "{grant:?}"
        );
    }
}

// A process not granted the reference never sees it, nor does one launched
// without its references, a kernel's among them: a channelled launch holding
// anything of its own is refused.
#[cfg(target_os = "linux")]
#[test]
fn a_process_not_granted_a_reference_never_sees_it() {
    let lab = Lab::new();
    let granted = run_with_value(&lab, &["true"]);
    assert!(granted.succeeded());
    let plain = runtime()
        .block_on(lab.process(SupportedCapabilities::this_build()).exec(
            &lab.context(lab.operation("exec")),
            &exec(
                &["sh", "-c", "env; printf '%s' \"${API_TOKEN:-unset}\""],
                ProcessElevation::default(),
            ),
        ))
        .unwrap();
    let out = text(&plain.stdout);
    assert!(!out.contains(VARIABLE), "{out}");
    assert!(out.ends_with("unset"), "{out}");

    let supervisor = lab.supervisor();
    let context = lab.context(lab.operation("python.execute"));
    let refused = runtime()
        .block_on(
            supervisor.start_channelled(oath_execution::supervisor::Launch {
                context: &context,
                access: oath_execution::WorkspaceAccess::Hidden,
                workspace_root: &lab.workspace,
                cwd: "/home/agent".into(),
                command: oath_core::process::CommandLine {
                    program: "cat".into(),
                    args: Vec::new(),
                },
                timeout: std::time::Duration::MAX,
                cancel: None,
                python_runtime: None,
                extensions: Vec::new(),
                dispatch: None,
                protection: oath_execution::protected::Protection::fixed(),
                elevated: oath_execution::supervisor::Elevated {
                    secrets: vec![(
                        oath_core::sandbox::SecretReference {
                            variable: VARIABLE.into(),
                            binding_id: lab.binding().id,
                            form: SecretForm::Value,
                        },
                        Secret::new(VALUE.to_owned()),
                    )],
                    ..oath_execution::supervisor::Elevated::none()
                },
            }),
        )
        .unwrap_err();
    assert!(matches!(refused, CapabilityError::InvalidArguments { .. }));
}

// A launch delivers exactly the values its spec's references name, in their
// order: a value its spec does not name, or one missing, is refused before
// anything runs.
#[cfg(target_os = "linux")]
#[test]
fn a_launch_delivers_only_the_values_its_spec_names() {
    use oath_execution::sandbox::{HostBindings, SystemLayout, WorkspaceAccess, derive_spec};
    let backend = bubblewrap();
    let layout = SystemLayout::discover();
    let bindings = HostBindings {
        shared: None,
        tools: None,
        reader: None,
        looked_at: None,
        workspace_root: PathBuf::from("/nonexistent"),
        layout: layout.clone(),
        python_runtime: None,
        extensions: Default::default(),
        reserved: Default::default(),
        egress: None,
        masks: None,
        landlock: None,
        toolchain: None,
        files: None,
    };
    let rt = runtime();
    let plain = rt
        .block_on(backend.prepare(
            &derive_spec(WorkspaceAccess::Hidden, false, &layout),
            &bindings,
        ))
        .unwrap();
    let value = Secret::new(VALUE.to_owned());
    let command = oath_core::process::CommandLine {
        program: "true".into(),
        args: Vec::new(),
    };
    let unnamed = rt.block_on(async {
        backend.spawn_with_secrets(
            &plain,
            oath_core::ids::SandboxId::generate(),
            "/",
            &command,
            false,
            &[(VARIABLE, &value)],
        )
    });
    assert_eq!(
        unnamed.unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput,
        "a value the spec does not name"
    );
    let mut spec = derive_spec(WorkspaceAccess::Hidden, false, &layout);
    spec.secrets.push(oath_core::sandbox::SecretReference {
        variable: VARIABLE.into(),
        binding_id: oath_core::ids::CredentialBindingId::generate(),
        form: SecretForm::Value,
    });
    let named = rt.block_on(backend.prepare(&spec, &bindings)).unwrap();
    let missing = rt.block_on(async {
        backend.spawn_with_secrets(
            &named,
            oath_core::ids::SandboxId::generate(),
            "/",
            &command,
            false,
            &[],
        )
    });
    assert_eq!(
        missing.unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput,
        "a value the spec names and the launch lacks"
    );
}

// The host's log never carries a value, whatever a launch logs on its way.
#[cfg(target_os = "linux")]
#[test]
fn the_hosts_log_never_carries_a_value() {
    let lab = Lab::new();
    let logged = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let sink = Arc::clone(&logged);
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || Writer(Arc::clone(&sink)))
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let outcome = run_with_value(&lab, &["sh", "-c", "printf '%s' \"$API_TOKEN\"; exit 3"]);
        assert_eq!(outcome.exit_code, Some(3));
        // A launch that fails logs too.
        let operation = lab.operation("exec");
        let process = allowed_once(&lab, operation);
        let _ = runtime().block_on(async {
            let request = exec(&["/nonexistent/program"], reference(VARIABLE, BINDING));
            let authorization =
                process.authorize_exec(&lab.context(operation), &request.elevation)?;
            process
                .exec_authorized(authorization, &request, None, &mut Unjournaled)
                .await
        });
    });
    let logged = logged.lock().unwrap();
    assert!(!logged.is_empty(), "something was logged");
    for form in [VALUE.to_owned(), base64(VALUE)] {
        assert!(
            !logged.windows(form.len()).any(|w| w == form.as_bytes()),
            "{}",
            String::from_utf8_lossy(&logged)
        );
    }
}

struct Writer(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The identities a test does not care about, generated deterministically.
#[allow(dead_code)]
fn unused(lab: &Lab) -> CredentialBindingId {
    lab.world.ids.next_id()
}

// A value no environment variable can hold, or past 64 KiB (provisional), is
// refused, naming the binding and never the value.
#[test]
fn a_value_an_environment_cannot_hold_or_too_large_is_refused_naming_no_value() {
    use oath_execution::process_secrets::{MAX_SECRET_VALUE_BYTES, check_value};
    check_value(BINDING, &Secret::new("x".repeat(MAX_SECRET_VALUE_BYTES))).unwrap();
    for (value, why) in [
        ("x".repeat(MAX_SECRET_VALUE_BYTES + 1), "too large"),
        (format!("{VALUE}\0tail"), "a NUL"),
    ] {
        let refused = check_value(BINDING, &Secret::new(value)).unwrap_err();
        let said = refused.to_string();
        assert!(said.contains(BINDING), "{why}: {said}");
        assert!(!said.contains(VALUE), "{why}: {said}");
    }
}

// Even an approved `ALLOW` at the compiled-safety layer, which would answer the
// built-in rule's question, makes a value no standing answer: the broker turns
// what would be allowed into a question.
#[test]
fn even_an_approved_allow_beside_the_reveal_rule_waives_nothing() {
    let lab = Lab::new();
    let process = lab.process(SupportedCapabilities::this_build());
    let approved = PolicyRule {
        id: lab.world.ids.next_id(),
        scope: PolicyScope::Global,
        effect: PolicyEffect::Allow,
        matcher: PolicyMatcher::Capability {
            capability: "secrets.reveal".parse().unwrap(),
            resource: ResourceMatch::Any,
        },
        constraints: Default::default(),
        source: PolicyLayer::CompiledSafety,
        priority: 0,
        trusted: true,
        approved_by: Some(
            lab.desk()
                .raise(
                    &lab.world.request("secrets.reveal"),
                    None,
                    "an answer no build records at this layer",
                    ApprovalRisk::Unknown,
                )
                .unwrap()
                .id,
        ),
        provenance: None,
        created_at: lab.world.now(),
        revoked_at: None,
    };
    lab.world.store_rule(&approved);
    assert!(matches!(
        process.authorize_exec(
            &lab.context(lab.operation("exec")),
            &reference(VARIABLE, BINDING)
        ),
        Err(CapabilityError::ApprovalRequired { .. })
    ));
    assert!(lab.process_grants().is_empty());
}

// ── Public suffixes ────────────────────────────────────────────────────────

/// A `Network` scope naming `*.<suffix>:443` and the host
/// `example.<suffix>:443`, as one stored before the host refused the first
/// could: decoded, since its text form no longer parses.
fn stored_wildcard(suffix: &str) -> ResourceScope {
    serde_json::from_value(serde_json::json!({
        "kind": "NETWORK",
        "destinations": [
            { "kind": "HOST_SUFFIX", "suffix": suffix, "port": 443 },
            { "kind": "HOST", "host": format!("example.{suffix}"), "port": 443 },
        ],
    }))
    .unwrap()
}

// A process's own `network.connect` names destinations parsed as every
// destination is, so a wildcard on a public suffix is refused, naming the
// suffix and why, before anything is asked or minted; a host beneath one, and a
// wildcard one label further down, are asked about as any destination is.
#[test]
fn a_processs_wildcard_on_a_public_suffix_is_refused_naming_it_before_anything_is_asked() {
    let lab = Lab::new();
    let process = lab.process(with_network());
    for (wildcard, suffix) in [
        ("*.co.uk:443", "co.uk"),
        ("*.github.io:443", "github.io"),
        ("*.s3.amazonaws.com:443", "s3.amazonaws.com"),
    ] {
        let refused = process
            .authorize_exec(
                &lab.context(lab.operation("exec")),
                &network(&["crates.io:443", wildcard]),
            )
            .unwrap_err();
        let CapabilityError::InvalidArguments { detail } = &refused else {
            panic!("{refused:?}");
        };
        assert!(
            detail.contains(&format!(
                "*.{suffix} would reach any site anyone can register beneath {suffix}, which is \
                 a public suffix"
            )),
            "{detail}"
        );
    }
    assert!(
        !lab.events()
            .iter()
            .any(|e| matches!(e.payload, DomainEvent::ApprovalRequested(_))),
        "nothing was asked"
    );
    for accepted in ["example.github.io:443", "*.example.co.uk:443"] {
        assert!(
            matches!(
                process.authorize_exec(&lab.context(lab.operation("exec")), &network(&[accepted])),
                Err(CapabilityError::ApprovalRequired { .. })
            ),
            "{accepted}"
        );
    }
    assert!(lab.process_grants().is_empty());
}

// A person's answer for the session and their standing rule, each on a wildcard
// on a public suffix and stored before the host refused one, are not honoured:
// the broker judges the scope unreadable rather than a match, as a whole, so a
// process asking for a host beneath the suffix, even the one the same scope
// names exactly, is asked about as if neither were there, and holds nothing.
// The same answers one label further down are honoured as before.
#[test]
fn a_stored_grant_or_standing_rule_on_a_public_suffix_is_never_honoured() {
    let lab = Lab::new();
    for resolution in [
        ApprovalResolution::AllowedSession,
        ApprovalResolution::AllowedPolicy,
    ] {
        lab.answer(
            "network.connect",
            stored_wildcard("github.io"),
            lab.operation("exec"),
            resolution,
        )
        .unwrap();
    }
    let process = lab.process(with_network());
    let asked = process
        .authorize_exec(
            &lab.context(lab.operation("exec")),
            &network(&["example.github.io:443"]),
        )
        .unwrap_err();
    assert!(
        matches!(&asked, CapabilityError::ApprovalRequired { .. }),
        "{asked:?}"
    );
    assert!(lab.process_grants().is_empty());

    lab.answer(
        "network.connect",
        network_scope(&["*.example.github.io:443"]),
        lab.operation("exec"),
        ApprovalResolution::AllowedSession,
    )
    .unwrap();
    process
        .authorize_exec(
            &lab.context(lab.operation("exec")),
            &network(&["api.example.github.io:443"]),
        )
        .unwrap();
    assert_eq!(lab.process_grants().len(), 1);
}

// A request whose scope names a wildcard on a public suffix, which only a scope
// built in code or stored before the host refused one can, is refused by the
// broker before policy: no rule mints it, no person is asked it, and a grant on
// the very same scope does not answer it. Its preview says so.
#[test]
fn a_request_naming_a_public_suffix_wildcard_is_refused_before_policy_is_asked() {
    let lab = Lab::new();
    let broker = lab.broker(with_network());
    let mut request = lab.world.request("network.connect");
    request.resource_scope = stored_wildcard("github.io");
    request.process = Some(lab.world.ids.next_id());
    request.operation = Some(lab.operation("exec"));
    assert_eq!(broker.preview(&request), Some(false));
    assert_eq!(
        broker.authorize(&request),
        AuthorizationDecision::Denied {
            reason: DenialReason::NoMatchingGrant
        }
    );
    lab.answer(
        "network.connect",
        stored_wildcard("github.io"),
        lab.operation("exec"),
        ApprovalResolution::AllowedSession,
    )
    .unwrap();
    assert_eq!(
        broker.authorize(&request),
        AuthorizationDecision::Denied {
            reason: DenialReason::NoMatchingGrant
        }
    );
    assert!(lab.process_grants().is_empty());
    assert!(
        !lab.events().iter().any(
            |e| matches!(&e.payload, DomainEvent::ApprovalRequested(asked)
                if asked.resource_scope == stored_wildcard("github.io")
                    && asked.operation_id == request.operation.map(|o| o.operation_id))
        ),
        "the broker asked no person"
    );

    // Where a rule would mint for anything asked, an allow over every
    // resource of a capability, a scope naming a public suffix's wildcard
    // is refused all the same, and its preview says so: the rule would
    // otherwise mint a grant on it.
    lab.world.rule(
        "filesystem.read",
        PolicyLayer::User,
        PolicyEffect::Allow,
        true,
    );
    let mut read = lab.world.request("filesystem.read");
    read.resource_scope = stored_wildcard("co.uk");
    assert_eq!(broker.preview(&read), Some(false));
    assert_eq!(
        broker.authorize(&read),
        AuthorizationDecision::Denied {
            reason: DenialReason::NoMatchingGrant
        }
    );
    read.resource_scope = lab.world.request("filesystem.read").resource_scope;
    assert_eq!(
        broker.preview(&read),
        Some(true),
        "a scope that can be read is answered"
    );
}
