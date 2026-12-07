//! What a run recorded that its metrics are computed.
//!
//! Read from the lab's own records after the run: the session's events, the
//! manifests and artifacts they name, and the memories, tasks and results
//! they made, all read-only. Nothing here decides a metric; it gathers
//! [`MetricEvidence`] for `oath_telemetry::metrics::compute`, which does.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use oath_core::capability::GrantIssuer;
use oath_core::context::{ContextManifest, Fidelity, FragmentKind};
use oath_core::event::{DomainEvent, RecallPath};
use oath_core::ids::{AgentId, ApprovalRequestId, GrantId, MemoryId, OperationId};
use oath_core::memory::{MemoryScope, Proposer, ScopeKind};
use oath_core::time::Timestamp;
use oath_store::repository::{
    agent as agent_repo, constraint as constraint_repo, grant as grant_repo, memory as memory_repo,
    policy as policy_repo, task as task_repo,
};
use oath_telemetry::compare::{critical_delivered, tool_result_key};
use oath_telemetry::eval::{CriticalContext, CriticalContextKey, EvalCase, Timing};
use oath_telemetry::metrics::{
    ChildEvidence, EstablishedEvidence, MetricEvidence, ProposalEvidence, RecallEvidence, SeedState,
};
use oath_telemetry::trace::{SourceRecords, TraceBundle};

use super::EvalError;
use super::source::ReadOnlyStore;
use crate::recall::{CandidateKey, RecallRecord};

/// The tools whose calls are searches, for duplicate work.
const SEARCH_TOOLS: &[&str] = &[
    "inspect.search",
    "memory.search",
    "artifact.search",
    "history.search",
    "integrations.search_tools",
];

/// What a run's metrics are computed from.
pub(crate) struct Gathering<'a> {
    pub(crate) store: &'a ReadOnlyStore,
    pub(crate) records: &'a SourceRecords,
    pub(crate) bundle: &'a TraceBundle,
    pub(crate) case: &'a EvalCase,
    pub(crate) critical: &'a [CriticalContextKey],
    pub(crate) seeds: &'a BTreeMap<String, MemoryId>,
    pub(crate) timing: Timing,
    pub(crate) now: Timestamp,
}

impl Gathering<'_> {
    /// Gather the run's metric evidence.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError`] when the lab's store cannot be read.
    pub(crate) fn gather(&self) -> Result<MetricEvidence, EvalError> {
        let connection = self.store.database().reader()?;
        let seeded: BTreeSet<MemoryId> = self.seeds.values().copied().collect();
        let manifests = self.manifests();

        let mut evidence = MetricEvidence {
            usage: Some(self.bundle.usage.clone()),
            turns: self.bundle.outcome.turns.len(),
            timing: Some(self.timing),
            critical_delivered: critical_delivered(self.critical, self.bundle),
            ..MetricEvidence::default()
        };

        let mut tools: HashMap<OperationId, (String, Option<AgentId>)> = HashMap::new();
        let mut started: HashMap<oath_core::ids::InvocationId, Timestamp> = HashMap::new();
        let mut superseded: BTreeMap<MemoryId, MemoryId> = BTreeMap::new();
        let mut results: Vec<(AgentId, oath_core::ids::AgentResultId, Timestamp)> = Vec::new();
        let mut reads: Vec<(OperationId, Vec<String>)> = Vec::new();
        let mut questions: BTreeSet<ApprovalRequestId> = BTreeSet::new();
        let mut asked_by: BTreeSet<OperationId> = BTreeSet::new();
        let mut authorized: Vec<(OperationId, Vec<GrantId>)> = Vec::new();
        for envelope in &self.records.events {
            match &envelope.payload {
                DomainEvent::ApprovalRequested(requested) => {
                    questions.insert(requested.approval_id);
                    asked_by.extend(requested.operation_id);
                }
                DomainEvent::OperationAuthorized(authorization) => {
                    authorized.push((authorization.operation_id, authorization.grant_ids.clone()));
                }
                DomainEvent::MemoryProposalCreated(created)
                    if created.proposed_by != Proposer::Person =>
                {
                    if let Some(proposal) =
                        memory_repo::get_proposal(&connection, created.proposal_id)?
                    {
                        evidence.proposals.push(ProposalEvidence {
                            r#type: proposal.proposed_type,
                            scope: proposal.proposed_scope.as_ref().map(narrowest),
                            content: proposal.proposed_content,
                        });
                    }
                }
                DomainEvent::MemoryCreated(created) if !seeded.contains(&created.memory_id) => {
                    let content = memory_repo::get(&connection, created.memory_id)?
                        .map(|m| m.content)
                        .unwrap_or_default();
                    evidence.established.push(EstablishedEvidence {
                        memory_id: created.memory_id,
                        authority: created.authority,
                        content,
                        cites_evidence: !created.evidence.is_empty(),
                    });
                }
                DomainEvent::MemorySuperseded(event) => {
                    superseded.insert(event.memory_id, event.superseded_by);
                }
                DomainEvent::MemoryRecalled(recalled) => {
                    evidence.recalls.push(self.recall(recalled)?);
                }
                DomainEvent::ToolCallRequested(call) => {
                    tools.insert(
                        call.operation_id,
                        (call.tool_name.clone(), envelope.agent_id),
                    );
                }
                DomainEvent::OperationCompleted(completed) => {
                    reads.push((
                        completed.operation_id,
                        completed.sources.iter().map(|s| s.path.clone()).collect(),
                    ));
                }
                DomainEvent::InferenceInvocationStarted(invocation) => {
                    started.insert(invocation.invocation_id, envelope.occurred_at);
                }
                DomainEvent::InferenceInvocationCompleted(invocation) => {
                    if let Some(at) = started.get(&invocation.invocation_id) {
                        let ms = envelope
                            .occurred_at
                            .saturating_duration_since(*at)
                            .as_millis();
                        evidence
                            .invocation_ms
                            .push(u64::try_from(ms).unwrap_or(u64::MAX));
                    }
                }
                DomainEvent::AgentResultRecorded(recorded) => {
                    if let Some(agent) = recorded.agent_id {
                        results.push((agent, recorded.result_id, envelope.occurred_at));
                    }
                }
                _ => {}
            }
        }

        for (key, memory_id) in self.seeds {
            let row = memory_repo::get(&connection, *memory_id)?;
            let superseded_by = match superseded.get(memory_id) {
                Some(new) => memory_repo::get(&connection, *new)?
                    .map(|m| (*new, m.content.clone(), m.is_current_at(self.now))),
                None => None,
            };
            evidence.seeds.insert(
                key.clone(),
                SeedState {
                    memory_id: *memory_id,
                    r#type: self
                        .case
                        .seeds
                        .memories
                        .iter()
                        .find(|s| &s.key == key)
                        .map_or(oath_core::memory::MemoryType::Fact, |s| s.r#type),
                    present: row.as_ref().is_some_and(|m| m.forgotten_at.is_none()),
                    current: row.as_ref().is_some_and(|m| m.is_current_at(self.now)),
                    superseded_by,
                },
            );
        }

        evidence.constraints_kept = manifests
            .iter()
            .map(|m| self.constraints_kept(m))
            .collect::<Result<_, EvalError>>()?;
        evidence.labelled_sources = self.labelled_sources(&manifests, &tools);
        evidence.children = children(
            self.store,
            self.records,
            &manifests,
            &tools,
            &reads,
            &results,
        )?;
        evidence.manifests = manifests;
        // Approval fatigue: a call is covered when a grant one of the run's
        // answers issued, or the rule one of its standing answers made minted,
        // authorized it and it asked no question of its own. An answer given in
        // another run of the lab covers nothing here: it is not this case's.
        let by_an_answer = |grant_id| -> Result<bool, EvalError> {
            Ok(
                match grant_repo::get(&connection, grant_id)?.map(|g| g.issued_by) {
                    Some(GrantIssuer::Approval { approval_id }) => questions.contains(&approval_id),
                    Some(GrantIssuer::Policy { rule_id }) => {
                        policy_repo::get(&connection, rule_id)?
                            .and_then(|rule| rule.approved_by)
                            .is_some_and(|approval_id| questions.contains(&approval_id))
                    }
                    _ => false,
                },
            )
        };
        let mut covered = 0usize;
        for (operation_id, grant_ids) in &authorized {
            if asked_by.contains(operation_id) {
                continue;
            }
            let mut by_answer = false;
            for grant_id in grant_ids {
                by_answer |= by_an_answer(*grant_id)?;
            }
            covered += usize::from(by_answer);
        }
        evidence.questions_asked = Some(questions.len());
        evidence.questions_covered = Some(covered);
        Ok(evidence)
    }

    /// The run's manifests, in the order they were compiled.
    fn manifests(&self) -> Vec<ContextManifest> {
        self.records
            .events
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ContextCompiled(compiled) => self
                    .records
                    .manifests
                    .get(&compiled.context_manifest_id)
                    .cloned(),
                _ => None,
            })
            .collect()
    }

    /// One recall's ranking, from its stored plan where it can be read, and
    /// from what it selected otherwise.
    fn recall(
        &self,
        recalled: &oath_core::event::MemoryRecalled,
    ) -> Result<RecallEvidence, EvalError> {
        let plan = match recalled.candidates_artifact_id {
            Some(artifact) => {
                serde_json::from_slice::<RecallRecord>(&self.store.artifact_bytes(artifact)?).ok()
            }
            None => None,
        };
        Ok(match plan {
            Some(plan) => RecallEvidence {
                queried: recalled.path != RecallPath::Ambient,
                ranked: plan
                    .candidates
                    .iter()
                    .filter_map(|c| match c.key {
                        CandidateKey::Memory(id) => Some(id),
                        CandidateKey::Shadow(_) => None,
                    })
                    .collect(),
                limit: plan.limit,
                failed_channels: recalled.failed_channels.len(),
            },
            None => RecallEvidence {
                queried: recalled.path != RecallPath::Ambient,
                ranked: recalled.selected.clone(),
                limit: recalled.selected.len(),
                failed_channels: recalled.failed_channels.len(),
            },
        })
    }

    /// Whether `manifest` kept in full the fragments rendering its task's
    /// constraints: the person's, when the task was given a term of theirs
    /// or they had refused something by then; the contract, when the task was
    /// given a term not theirs; and the constraints found while working, when a
    /// policy had refused something by then.
    fn constraints_kept(&self, manifest: &ContextManifest) -> Result<Option<bool>, EvalError> {
        let connection = &self.store.database().reader()?;
        let Some(task_id) = manifest.task_id else {
            return Ok(None);
        };
        let Some(task) = task_repo::get(connection, task_id)? else {
            return Ok(None);
        };
        let found: Vec<_> = constraint_repo::list_for_task(connection, task_id)?
            .into_iter()
            .filter(|c| c.created_at <= manifest.created_at)
            .collect();
        let wanted: Vec<bool> = constraint_sources(&task, &found)
            .into_iter()
            .map(|source| {
                manifest
                    .selected_fragments
                    .iter()
                    .any(|f| f.source_ref == source && f.fidelity == Fidelity::Full)
            })
            .collect();
        Ok((!wanted.is_empty()).then(|| wanted.iter().all(|k| *k)))
    }

    /// The source references of selected fragments the case labels needed:
    /// a relevant seed's memory, a critical tool result, a critical source.
    fn labelled_sources(
        &self,
        manifests: &[ContextManifest],
        tools: &HashMap<OperationId, (String, Option<AgentId>)>,
    ) -> BTreeSet<String> {
        let relevant: BTreeSet<String> = self
            .case
            .relevant_memories
            .iter()
            .filter_map(|r| self.seeds.get(&r.key))
            .map(|id| format!("memory:{id}"))
            .collect();
        // A read item's reads are its keys here: the fragments they put in
        // front of a model are what it names.
        let critical_keys: BTreeSet<&str> = self
            .critical
            .iter()
            .flat_map(|k| std::iter::once(&k.key).chain(&k.satisfied_by))
            .map(String::as_str)
            .collect();
        let critical_sources: BTreeSet<&str> = self
            .critical
            .iter()
            .filter_map(|k| match &k.declared {
                CriticalContext::Source { source_ref } => Some(source_ref.as_str()),
                CriticalContext::ToolResult { .. }
                | CriticalContext::FileRead { .. }
                | CriticalContext::LinesShown { .. } => None,
            })
            .collect();
        let critical_operations: BTreeSet<String> = tools
            .iter()
            .filter(|(op, (tool, _))| {
                self.records
                    .argument_fingerprints
                    .get(op)
                    .is_some_and(|fp| critical_keys.contains(tool_result_key(tool, fp).as_str()))
            })
            .map(|(op, _)| format!("operation:{op}"))
            .collect();
        manifests
            .iter()
            .flat_map(|m| &m.selected_fragments)
            .filter(|f| {
                relevant.contains(&f.source_ref)
                    || critical_sources.contains(f.source_ref.as_str())
                    || critical_operations.iter().any(|op| {
                        f.source_ref == *op || f.source_ref.starts_with(&format!("{op} "))
                    })
            })
            .map(|f| f.source_ref.clone())
            .collect()
    }
}

/// A session's child agents' work, from its records alone: what production
/// mining finds duplicate work, as a run's metrics do.
///
/// # Errors
///
/// Returns [`EvalError`] when the store cannot be read.
pub(crate) fn child_evidence(
    store: &ReadOnlyStore,
    records: &SourceRecords,
) -> Result<Vec<ChildEvidence>, EvalError> {
    let manifests: Vec<ContextManifest> = records
        .events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ContextCompiled(compiled) => records
                .manifests
                .get(&compiled.context_manifest_id)
                .cloned(),
            _ => None,
        })
        .collect();
    let mut tools: HashMap<OperationId, (String, Option<AgentId>)> = HashMap::new();
    let mut results = Vec::new();
    let mut reads = Vec::new();
    for envelope in &records.events {
        match &envelope.payload {
            DomainEvent::ToolCallRequested(call) => {
                tools.insert(
                    call.operation_id,
                    (call.tool_name.clone(), envelope.agent_id),
                );
            }
            DomainEvent::OperationCompleted(completed) => reads.push((
                completed.operation_id,
                completed.sources.iter().map(|s| s.path.clone()).collect(),
            )),
            DomainEvent::AgentResultRecorded(recorded) => {
                if let Some(agent) = recorded.agent_id {
                    results.push((agent, recorded.result_id, envelope.occurred_at));
                }
            }
            _ => {}
        }
    }
    children(store, records, &manifests, &tools, &reads, &results)
}

/// The child agents in `records` and what each did that a sibling might
/// repeat: its searches, its reads, its claims, and whether its result
/// reached its parent.
fn children(
    store: &ReadOnlyStore,
    records: &SourceRecords,
    manifests: &[ContextManifest],
    tools: &HashMap<OperationId, (String, Option<AgentId>)>,
    reads: &[(OperationId, Vec<String>)],
    results: &[(AgentId, oath_core::ids::AgentResultId, Timestamp)],
) -> Result<Vec<ChildEvidence>, EvalError> {
    let connection = &store.database().reader()?;
    // Each join's observation, by its operation: what it showed.
    let mut joins: Vec<(OperationId, String)> = Vec::new();
    for envelope in &records.events {
        if let DomainEvent::OperationCompleted(completed) = &envelope.payload
            && tools
                .get(&completed.operation_id)
                .is_some_and(|(tool, _)| tool == "agents.join")
        {
            let text = match &completed.observation {
                oath_core::event::ContentRef::Inline { text, .. } => text.clone(),
                oath_core::event::ContentRef::Artifact { artifact_id, .. } => {
                    String::from_utf8_lossy(&store.artifact_bytes(*artifact_id)?).into_owned()
                }
            };
            joins.push((completed.operation_id, text));
        }
    }
    let mut children = Vec::new();
    for envelope in &records.events {
        let DomainEvent::AgentAdmitted(admitted) = &envelope.payload else {
            continue;
        };
        let Some(parent) = admitted.parent_agent_id else {
            continue;
        };
        let agent = admitted.agent_id;
        let mut child = ChildEvidence {
            agent_id: Some(agent),
            parent: Some(parent),
            ..ChildEvidence::default()
        };
        for (op, (tool, by)) in tools {
            if *by != Some(agent) {
                continue;
            }
            if SEARCH_TOOLS.contains(&tool.as_str())
                && let Some(fingerprint) = records.argument_fingerprints.get(op)
            {
                child.searches.insert(format!("{tool} {fingerprint}"));
            }
            if let Some((_, paths)) = reads.iter().find(|(read, _)| read == op) {
                child.reads.extend(paths.iter().cloned());
            }
        }
        if let Some((_, result_id, at)) = results.iter().find(|(a, _, _)| *a == agent) {
            if let Some(result) = agent_repo::get_result(connection, *result_id)? {
                child.claims = result
                    .findings
                    .iter()
                    .map(|f| {
                        f.claim
                            .split_whitespace()
                            .collect::<Vec<_>>()
                            .join(" ")
                            .to_lowercase()
                    })
                    .collect();
            }
            let marker = format!("child {agent}");
            // In a later turn a joined result is a fragment of its own; in
            // the turn that joined it, it is in the join's own fragment, whose
            // observation names each child it showed.
            let showing: BTreeSet<String> = joins
                .iter()
                .filter(|(_, text)| text.contains(&format!("child agent {agent} ")))
                .map(|(op, _)| format!("operation:{op} (agents.join)"))
                .collect();
            child.result_reached_parent = Some(manifests.iter().any(|m| {
                m.agent_id == Some(parent)
                    && m.created_at >= *at
                    && m.selected_fragments.iter().any(|f| {
                        (f.kind == FragmentKind::AgentResult && f.source_ref.ends_with(&marker))
                            || showing.contains(&f.source_ref)
                    })
            }));
        }
        children.push(child);
    }
    Ok(children)
}

/// The narrowest kind a scope binds.
fn narrowest(scope: &MemoryScope) -> ScopeKind {
    scope
        .bindings()
        .iter()
        .map(oath_core::memory::ScopeBinding::kind)
        .max_by_key(|kind| match kind {
            ScopeKind::Global => 0,
            ScopeKind::User => 1,
            ScopeKind::Project => 2,
            ScopeKind::Task => 3,
            ScopeKind::Session => 4,
        })
        .unwrap_or(ScopeKind::Global)
}

/// The fragments a compilation for `task` must keep in full for its
/// constraints, by source, given the constraints `found` for it by then:
/// the person's, when it was given a term of theirs or they refused
/// something; the contract, when it was given any term; and the constraints
/// found while working, when a policy refused something, a person's refusal
/// being in their own fragment.
fn constraint_sources(
    task: &oath_core::task::Task,
    found: &[oath_core::task::TaskConstraint],
) -> Vec<String> {
    let mut sources = Vec::new();
    if task.initial_constraints.iter().any(|t| t.is_persons())
        || found.iter().any(|c| c.is_persons())
    {
        sources.push(format!("task:{}/user_constraints", task.id));
    }
    if !task.initial_constraints.is_empty() {
        sources.push(format!("task:{}/contract", task.id));
    }
    if found.iter().any(|c| !c.is_persons()) {
        sources.push(format!("task:{}/constraints", task.id));
    }
    sources
}

#[cfg(test)]
mod constraint_sources_tests {
    use super::constraint_sources;
    use oath_core::authority::EvidenceAuthority;
    use oath_core::ids::{EventId, SessionId, TaskConstraintId, TaskId};
    use oath_core::task::{
        ConstraintOrigin, ContractConstraint, Task, TaskConstraint, TaskConstraintKind,
        TaskConstraintStatus,
    };
    use oath_core::time::Timestamp;

    fn task(terms: Vec<ContractConstraint>) -> Task {
        Task {
            forked_from_task_id: None,
            continues_task_id: None,
            capability_request: Vec::new(),
            context_spec: Default::default(),
            workspace_spec: Default::default(),
            id: TaskId::generate(),
            session_id: SessionId::generate(),
            parent_task_id: None,
            assigned_agent_id: None,
            objective: "o".into(),
            deliverable: None,
            success_criteria: Vec::new(),
            initial_constraints: terms,
            budget_id: None,
            result_schema: None,
            contract_version: 1,
            created_at: Timestamp::UNIX_EPOCH,
            amended_at: None,
        }
    }

    fn found(task: &Task, authority: EvidenceAuthority) -> TaskConstraint {
        TaskConstraint {
            id: TaskConstraintId::generate(),
            task_id: task.id,
            kind: TaskConstraintKind::Prohibition,
            content: "refused".into(),
            source_event_id: EventId::generate(),
            authority,
            status: TaskConstraintStatus::Active,
            created_at: Timestamp::UNIX_EPOCH,
            expires_at: None,
        }
    }

    // Constraint preservation reads each constraint where it is compiled: the
    // person's terms and refusals in their own fragment, a term not theirs in
    // the contract, and a policy's refusal in the recorded-constraint fragment,
    // so a person's refusal alone never asks for the policy's fragment.
    #[test]
    fn constraint_preservation_reads_each_constraint_where_it_is_compiled() {
        let persons = task(vec![ContractConstraint::new("t", ConstraintOrigin::Person)]);
        let sources = |t: &Task, f: &[TaskConstraint]| -> Vec<String> {
            constraint_sources(t, f)
                .into_iter()
                .map(|s| s.rsplit('/').next().unwrap().to_owned())
                .collect()
        };
        assert_eq!(sources(&persons, &[]), ["user_constraints", "contract"]);
        let older = task(vec![ContractConstraint::unattributed("t")]);
        assert_eq!(sources(&older, &[]), ["contract"]);
        let none = task(Vec::new());
        assert!(sources(&none, &[]).is_empty());
        let refused = found(&none, EvidenceAuthority::UserExplicit);
        assert_eq!(sources(&none, &[refused]), ["user_constraints"]);
        let policys = found(&none, EvidenceAuthority::ToolDirectObservation);
        assert_eq!(sources(&none, &[policys]), ["constraints"]);
    }
}
