//! Child agents: profiles, delegation and admission.
//!
//! The model delegates with `agents.delegate`, the harness action, authorized
//! by `agents.spawn`. Admission runs inside the delegating call and checks,
//! order: the profile, the depth, the caller's children in total and running,
//! each requested capability against what the caller may delegate and the
//! profile's ceiling, the budget against the caller's remaining, a route that
//! produces structured output natively, and a snapshot view. The first failure
//! refuses, and a refused delegation records nothing but the operation's
//! failure.
//!
//! An admitted child is one fact told by several events, and they commit
//! together: its task's contract and state, its instance at `ADMITTED`, its
//! budget and its derived grants. Its view is made first, because a view is a
//! directory before it is a record, and is discarded if the rest cannot be
//! recorded.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde::Deserialize;

use oath_core::agent::{
    AgentInstance, AgentProfile, AgentStatus, CapabilityCeiling, EpistemicRole, ProfileStatus,
};
use oath_core::budget::{Budget, BudgetOwner, ResourceLimits};
use oath_core::capability::{
    Capability, CapabilityGrant, DelegationPolicy, GrantConstraints, GrantLifetime, GrantSubject,
};
use oath_core::event::{
    AgentAdmitted, BudgetAllocated, CapabilityGrantIssued, DomainEvent, EventEnvelope, NewEvent,
    StreamRef, TaskCreated,
};
use oath_core::ids::{AgentId, ArtifactId, TaskConstraintId, TaskId};
use oath_core::inference::InferenceRequirements;
use oath_core::task::{
    ContextSpec, RequestedCapability, Task, TaskConstraintKind, TaskState, WorkspaceSpec,
};
use oath_core::time::Clock;
use oath_core::workspace::WorkspaceMode;
use oath_execution::capability::agents::require_spawn;
use oath_execution::delegation::{ChildGrantRequest, derive_child_grant};
use oath_execution::isolation::{Attribution, WorkspaceService};
use oath_execution::{Authorization, CapabilityError};
use oath_inference::contract::ProviderAdapter;
use oath_store::repository::{
    agent as agent_repo, budget as budget_repo, constraint as constraint_repo, grant as grant_repo,
    task as task_repo,
};
use oath_store::{Database, EventQuery, EventStore, EventWriter, StateMutation};

use crate::budget::{ROOT_MAX_CHILDREN, ROOT_MAX_RUNNING_CHILDREN, TurnSpend};

/// The built-in explorer's name.
pub const EXPLORER: &str = "explorer";
/// Its version.
pub const EXPLORER_VERSION: u32 = 1;

/// The capabilities `explorer@1` may hold: the delegable read capabilities,
/// proposing memory and noting its own working memory.
pub const EXPLORER_CEILING: &[&str] = &[
    "filesystem.read",
    "artifact.read",
    "memory.read",
    "history.read",
    "memory.propose",
    "memory.note",
];

/// How deep a tree may grow: the root and its children.
pub const MAX_DEPTH: u32 = 1;

/// A child's wall time when neither its delegation nor its parent sets one.
/// **Provisional**: ten minutes is long enough for a read-only exploration and
/// short enough that a child that will not finish is ended.
pub const DEFAULT_CHILD_WALL_TIME_MS: u64 = 600_000;

/// The built-in profile named `name`, if there is one. Profile files wait for
/// the configuration system.
#[must_use]
pub fn builtin_profile(
    name: &str,
    id: oath_core::ids::AgentProfileId,
    now: oath_core::Timestamp,
) -> Option<AgentProfile> {
    (name == EXPLORER).then(|| AgentProfile {
        id,
        name: EXPLORER.to_owned(),
        version: EXPLORER_VERSION,
        role: "Explores a snapshot of the workspace and reports what it found".to_owned(),
        epistemic_role: EpistemicRole::Explorer,
        // The root's requirements: a profile asks for capabilities, never a
        // model.
        inference_requirements: InferenceRequirements::default(),
        capability_ceiling: CapabilityCeiling {
            allowed: EXPLORER_CEILING
                .iter()
                .map(|name| name.parse().expect("a built-in capability name is valid"))
                .collect(),
            delegation: DelegationPolicy::default(),
        },
        status: ProfileStatus::Active,
        created_at: now,
    })
}

/// What `agents.delegate` asks for.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegateRequest {
    /// A built-in profile's name, e.g. `explorer`.
    pub profile: String,
    /// What the child is for.
    pub objective: String,
    /// What it must produce, in words.
    #[serde(default)]
    pub deliverable: Option<String>,
    /// How its completion is judged.
    #[serde(default)]
    pub success_criteria: Vec<String>,
    /// The caller's active constraints to bind the child by.
    #[serde(default)]
    pub constraints: Vec<TaskConstraintId>,
    /// Workspace paths to offer the child.
    #[serde(default)]
    pub files: Vec<String>,
    /// Artifacts to offer the child.
    #[serde(default)]
    pub artifacts: Vec<ArtifactId>,
    /// The capabilities asked for; the profile's ceiling when none.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// The budget asked for; the caller's remaining where unset.
    #[serde(default)]
    pub budget: BudgetRequest,
    /// JSON Schema for task-specific fields, carried under `details`.
    #[serde(default)]
    pub result_schema: Option<serde_json::Value>,
}

/// A delegation's budget, in the dimensions this build enforces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetRequest {
    /// Model invocations.
    #[serde(default)]
    pub max_calls: Option<u64>,
    /// Tool calls.
    #[serde(default)]
    pub max_tool_calls: Option<u64>,
    /// Input tokens.
    #[serde(default)]
    pub max_input_tokens: Option<u64>,
    /// Output tokens.
    #[serde(default)]
    pub max_output_tokens: Option<u64>,
    /// Wall time, in milliseconds.
    #[serde(default)]
    pub max_wall_time_ms: Option<u64>,
}

/// The result schema a child's task carries: an object with `summary`,
/// `findings` and `unresolved`, and `details` satisfying the delegation's own
/// schema where it gave one.
#[must_use]
pub fn result_schema(details: Option<&serde_json::Value>) -> serde_json::Value {
    let evidence = serde_json::json!({
        "type": "object",
        "required": ["kind", "id"],
        "additionalProperties": false,
        "properties": {
            "kind": { "type": "string", "enum": ["EVENT", "ARTIFACT"] },
            "id": { "type": "string" }
        }
    });
    let finding = serde_json::json!({
        "type": "object",
        "required": ["claim", "epistemic_type", "evidence"],
        "additionalProperties": false,
        "properties": {
            "claim": { "type": "string" },
            "epistemic_type": { "type": "string", "enum": ["OBSERVATION", "INFERENCE", "HYPOTHESIS"] },
            "severity": { "type": "string" },
            "evidence": { "type": "array", "items": evidence },
            "scope": { "type": "string" }
        }
    });
    let mut required = vec!["summary", "findings", "unresolved"];
    let mut properties = serde_json::json!({
        "summary": { "type": "string" },
        "findings": { "type": "array", "items": finding },
        "unresolved": { "type": "array", "items": { "type": "string" } }
    });
    if let Some(details) = details {
        required.push("details");
        properties["details"] = details.clone();
    }
    serde_json::json!({
        "type": "object",
        "required": required,
        "additionalProperties": false,
        "properties": properties
    })
}

/// What an admitted delegation returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admitted {
    /// The child.
    pub agent_id: AgentId,
    /// Its task.
    pub task_id: TaskId,
}

/// Why a delegation was refused, said to the model as the call's failure.
fn refused(detail: impl Into<String>) -> CapabilityError {
    CapabilityError::InvalidArguments {
        detail: detail.into(),
    }
}

/// What a host needs to admit a child.
#[derive(Clone)]
pub struct AgentHost {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    events: Arc<dyn EventStore>,
    clock: Arc<dyn Clock>,
    workspaces: Arc<WorkspaceService>,
    adapters: Vec<Arc<dyn ProviderAdapter>>,
    default_limits: ResourceLimits,
}

impl std::fmt::Debug for AgentHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentHost").finish_non_exhaustive()
    }
}

impl AgentHost {
    /// A host over these stores, making views with `workspaces`, checking
    /// routes against `adapters`, and using `default_limits` for a root whose
    /// session predates stored budgets.
    #[must_use]
    pub fn new(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        events: Arc<dyn EventStore>,
        clock: Arc<dyn Clock>,
        workspaces: Arc<WorkspaceService>,
        adapters: Vec<Arc<dyn ProviderAdapter>>,
        default_limits: ResourceLimits,
    ) -> Self {
        Self {
            db,
            writer,
            events,
            clock,
            workspaces,
            adapters,
            default_limits,
        }
    }

    /// The workspace service views are made with.
    #[must_use]
    pub fn workspaces(&self) -> &Arc<WorkspaceService> {
        &self.workspaces
    }

    /// Admit a child, or say why not.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::NotAuthorized`] without `agents.spawn`,
    /// [`CapabilityError::InvalidArguments`] naming the check that refused,
    /// and the store's or workspace's error otherwise.
    #[allow(clippy::too_many_lines)]
    pub fn delegate(
        &self,
        authorization: &Authorization,
        request: &DelegateRequest,
    ) -> Result<Admitted, CapabilityError> {
        require_spawn(authorization)?;
        let context = authorization.context();
        let now = self.clock.now();
        let reader = self.db.reader().map_err(CapabilityError::from)?;
        let caller = agent_repo::get_agent(&reader, context.agent_id)?
            .ok_or_else(|| refused("the delegating agent is not recorded"))?;
        let caller_task = task_repo::get(&reader, context.task_id)?
            .ok_or_else(|| refused("there is no task to delegate from"))?;
        let caller_state = task_repo::get_state(&reader, caller_task.id)?
            .ok_or_else(|| refused("there is no task to delegate from"))?;

        // The profile.
        let existing =
            agent_repo::get_profile_by_name(&reader, &request.profile, EXPLORER_VERSION)?;
        let profile = match existing {
            Some(profile) => profile,
            None => builtin_profile(&request.profile, self.writer.ids().next(), now).ok_or_else(
                || {
                    refused(format!(
                        "there is no profile `{}`; this build has `{EXPLORER}`",
                        request.profile
                    ))
                },
            )?,
        };
        let new_profile = agent_repo::get_profile(&reader, profile.id)?.is_none();
        if profile.status != ProfileStatus::Active {
            return Err(refused(format!(
                "profile `{}` is not active",
                profile.qualified_name()
            )));
        }

        // Depth, then the caller's children.
        if caller.lineage.depth + 1 > MAX_DEPTH {
            return Err(refused(format!(
                "a child cannot delegate: the deepest a tree grows is {MAX_DEPTH}"
            )));
        }
        let caller_budget = match caller.budget_id {
            Some(id) => budget_repo::get(&reader, id)?.map(|b| b.limits),
            None => None,
        }
        .unwrap_or(self.default_limits);
        let children = task_repo::list_children(&reader, caller_task.id)?;
        let most = caller_budget.max_children.unwrap_or(ROOT_MAX_CHILDREN);
        if children.len() >= most as usize {
            return Err(refused(format!(
                "this task has delegated {} children, the most it may",
                children.len()
            )));
        }
        let child_agents = agent_repo::list_children(&reader, caller.id)?;
        let running = child_agents
            .iter()
            .filter(|a| !a.status.is_terminal())
            .count();
        let at_once = caller_budget
            .max_concurrency
            .unwrap_or(ROOT_MAX_RUNNING_CHILDREN);
        if running >= at_once as usize {
            return Err(refused(format!(
                "{running} child is still running, the most at once; join it first"
            )));
        }

        // Capabilities: each derived from a grant the caller holds and may
        // delegate, within the profile's ceiling.
        let child_id: AgentId = self.writer.ids().next();
        let asked: Vec<Capability> = if request.capabilities.is_empty() {
            profile.capability_ceiling.allowed.clone()
        } else {
            request
                .capabilities
                .iter()
                .map(|name| {
                    name.parse()
                        .map_err(|_| refused(format!("`{name}` is not a capability")))
                })
                .collect::<Result<_, _>>()?
        };
        let held = grant_repo::list_active_for_subject(&reader, GrantSubject::Agent(caller.id))?;
        let mut grants: Vec<CapabilityGrant> = Vec::new();
        for capability in &asked {
            let parents: Vec<&CapabilityGrant> = held
                .iter()
                .filter(|g| &g.capability == capability)
                .collect();
            let Some(parent) = parents
                .iter()
                .find(|g| g.delegation_policy.allowed)
                .or_else(|| parents.first())
            else {
                // Not held at all: an explorer asking for its whole ceiling
                // gets what its parent can give, and a named request that the
                // parent cannot cover is refused below.
                if request.capabilities.is_empty() {
                    continue;
                }
                return Err(refused(format!(
                    "`{capability}` is not held, so it cannot be delegated"
                )));
            };
            let child_request = ChildGrantRequest {
                child_agent_id: child_id,
                capability: capability.clone(),
                resource_scope: parent.resource_scope.clone(),
                lifetime: GrantLifetime::Task,
                constraints: GrantConstraints {
                    // Observation only where that means something (`grant.rs`'s
                    // read-only allowlist); the view is read-only on disk too.
                    read_only: matches!(
                        capability.to_string().as_str(),
                        "filesystem.read" | "artifact.read"
                    ),
                    ..GrantConstraints::default()
                },
                expires_at: None,
                delegation: DelegationPolicy::default(),
                reason: format!("delegated to child {child_id}"),
            };
            match derive_child_grant(
                parent,
                &child_request,
                &profile.capability_ceiling,
                self.writer.ids().next(),
                now,
            ) {
                Ok(grant) => grants.push(grant),
                Err(reason) if request.capabilities.is_empty() => {
                    // The ceiling is an upper bound, not a demand.
                    let _ = reason;
                }
                Err(reason) => {
                    return Err(refused(format!(
                        "`{capability}` cannot be delegated: {reason:?}"
                    )));
                }
            }
        }

        // The budget: carved from the caller's remaining.
        let remaining = self.remaining(&caller, caller_budget, authorization)?;
        let limits = carve(&request.budget, remaining)?;

        // A route that produces this child's result natively.
        let schema = result_schema(request.result_schema.as_ref());
        if !self
            .adapters
            .iter()
            .any(|adapter| adapter.natively_represents(&schema))
        {
            return Err(refused(
                "no route can produce a child's structured result natively",
            ));
        }

        // The contract: inherited constraints copied in as agreed terms, the
        // named ones and every active refusal.
        let active: BTreeSet<TaskConstraintId> =
            caller_state.active_constraint_ids.iter().copied().collect();
        let mut inherited_ids = Vec::new();
        let mut inherited_words = caller_task.initial_constraints.clone();
        for constraint in constraint_repo::list_for_task(&reader, caller_task.id)? {
            let named = request.constraints.contains(&constraint.id);
            let refusal = constraint.kind == TaskConstraintKind::Prohibition;
            if active.contains(&constraint.id) && (named || refusal) {
                inherited_ids.push(constraint.id);
                inherited_words.push(constraint.content.clone());
            }
        }
        for named in &request.constraints {
            if !inherited_ids.contains(named) {
                return Err(refused(format!(
                    "constraint {named} is not one of this task's active constraints"
                )));
            }
        }
        let child_task_id: TaskId = self.writer.ids().next();
        let budget = Budget {
            id: self.writer.ids().next(),
            owner: BudgetOwner::Agent(child_id),
            parent_budget_id: caller.budget_id,
            limits,
            created_at: now,
        };
        let task = Task {
            id: child_task_id,
            session_id: context.session_id,
            parent_task_id: Some(caller_task.id),
            assigned_agent_id: Some(child_id),
            objective: request.objective.clone(),
            deliverable: request.deliverable.clone(),
            success_criteria: request.success_criteria.clone(),
            initial_constraints: inherited_words,
            context_spec: ContextSpec {
                files: request.files.clone(),
                artifacts: request.artifacts.clone(),
                inherited_constraint_ids: inherited_ids,
            },
            capability_request: asked
                .iter()
                .map(|capability| RequestedCapability {
                    capability: capability.clone(),
                    resource_scope: None,
                })
                .collect(),
            workspace_spec: WorkspaceSpec {
                mode: WorkspaceMode::SnapshotRo,
            },
            budget_id: Some(budget.id),
            result_schema: Some(schema),
            contract_version: 1,
            created_at: now,
            amended_at: None,
        };

        // The view, made first (it is a directory before it is a record).
        let by = Attribution {
            principal_id: context.principal_id,
            session_id: Some(context.session_id),
            task_id: Some(child_task_id),
            agent_id: Some(child_id),
        };
        let view = self
            .workspaces
            .create_view(
                context.workspace_id,
                WorkspaceMode::SnapshotRo,
                Some(child_id),
                &by,
            )
            .map_err(|e| refused(format!("a snapshot view could not be made: {e}")))?;

        let child = AgentInstance {
            id: child_id,
            profile_id: profile.id,
            principal_id: context.principal_id,
            session_id: context.session_id,
            task_id: child_task_id,
            lineage: caller.lineage.child_of(caller.id),
            status: AgentStatus::Admitted,
            budget_id: Some(budget.id),
            workspace_id: Some(view.id),
            created_at: now,
            completed_at: None,
        };
        let caused_by = context.operation.as_ref().map(|op| op.requested_by);
        let event = |stream: StreamRef, payload: DomainEvent| {
            let mut builder = NewEvent::builder(stream, now, payload)
                .principal(context.principal_id)
                .session(context.session_id)
                .task(child_task_id)
                .agent(child_id);
            if let Some(cause) = caused_by {
                builder = builder.caused_by(cause);
            }
            builder.build()
        };
        let mut admit = vec![StateMutation::InsertAgent(Box::new(child.clone()))];
        if new_profile {
            admit.insert(
                0,
                StateMutation::InsertAgentProfile(Box::new(profile.clone())),
            );
        }
        let mut batch = vec![
            (
                event(
                    StreamRef::task(child_task_id),
                    DomainEvent::TaskCreated(TaskCreated {
                        task_id: child_task_id,
                        parent_task_id: Some(caller_task.id),
                        assigned_agent_id: Some(child_id),
                    }),
                ),
                vec![
                    StateMutation::InsertTask(Box::new(task)),
                    StateMutation::InsertTaskState(Box::new(TaskState::initial(
                        child_task_id,
                        now,
                    ))),
                ],
            ),
            (
                event(
                    StreamRef::agent(child_id),
                    DomainEvent::BudgetAllocated(BudgetAllocated {
                        budget_id: budget.id,
                        owner: budget.owner,
                        parent_budget_id: budget.parent_budget_id,
                        limits: budget.limits,
                    }),
                ),
                vec![StateMutation::InsertBudget(Box::new(budget.clone()))],
            ),
            (
                event(
                    StreamRef::agent(child_id),
                    DomainEvent::AgentAdmitted(AgentAdmitted {
                        agent_id: child_id,
                        profile_id: profile.id,
                        task_id: child_task_id,
                        parent_agent_id: Some(caller.id),
                        root_agent_id: child.lineage.root_agent_id,
                        depth: child.lineage.depth,
                        budget_id: Some(budget.id),
                        workspace_id: Some(view.id),
                    }),
                ),
                admit,
            ),
        ];
        for grant in &grants {
            batch.push((
                event(
                    StreamRef::capability(grant.id),
                    DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(grant)),
                ),
                vec![StateMutation::InsertCapabilityGrant(Box::new(
                    grant.clone(),
                ))],
            ));
        }
        if let Err(error) = self.writer.commit_all(batch) {
            let _ = self
                .workspaces
                .discard(view.id, "the child could not be admitted", &by);
            return Err(error.into());
        }
        Ok(Admitted {
            agent_id: child_id,
            task_id: child_task_id,
        })
    }

    /// The caller's remaining budget: its limits less what this turn spent,
    /// what its running children were allocated and what its finished
    /// children spent. Read from the ledger.
    fn remaining(
        &self,
        caller: &AgentInstance,
        limits: ResourceLimits,
        authorization: &Authorization,
    ) -> Result<ResourceLimits, CapabilityError> {
        let context = authorization.context();
        let reader = self.db.reader()?;
        let reader = &reader;
        let turn = match context.operation.as_ref() {
            Some(op) => self
                .events
                .read_one(op.requested_by)?
                .and_then(|e| e.turn_id),
            None => None,
        };
        let all = self
            .events
            .read(&EventQuery::for_session(context.session_id))?;
        let this_turn: Vec<&EventEnvelope> = all
            .iter()
            .filter(|e| turn.is_some() && e.turn_id == turn)
            .collect();
        let mut spent = spend_of(this_turn.iter().copied());
        for child in agent_repo::list_children(reader, caller.id)? {
            let Some(budget_id) = child.budget_id else {
                continue;
            };
            if child.status.is_terminal() {
                // What it spent, as its release recorded.
                if let Some(released) = all.iter().find_map(|e| match &e.payload {
                    DomainEvent::BudgetReleased(r) if r.budget_id == budget_id => Some(r.spent),
                    _ => None,
                }) {
                    spent.model_calls += released.model_calls;
                    spent.tool_calls += released.tool_calls;
                    spent.input_tokens += released.input_tokens;
                    spent.output_tokens += released.output_tokens;
                    spent.cost_micros += released.cost_micros;
                }
            } else if let Some(allocated) = budget_repo::get(reader, budget_id)? {
                let l = allocated.limits;
                spent.model_calls += l.max_calls.unwrap_or(0);
                spent.tool_calls += l.max_tool_calls.unwrap_or(0);
                spent.input_tokens += l.max_input_tokens.unwrap_or(0);
                spent.output_tokens += l.max_output_tokens.unwrap_or(0);
                spent.cost_micros += l.max_cost_micros.unwrap_or(0);
            }
        }
        let less = |limit: Option<u64>, used: u64| limit.map(|l| l.saturating_sub(used));
        Ok(ResourceLimits {
            max_calls: less(limits.max_calls, spent.model_calls),
            max_tool_calls: less(limits.max_tool_calls, spent.tool_calls),
            max_input_tokens: less(limits.max_input_tokens, spent.input_tokens),
            max_output_tokens: less(limits.max_output_tokens, spent.output_tokens),
            max_cost_micros: less(limits.max_cost_micros, spent.cost_micros),
            max_wall_time_ms: limits.max_wall_time_ms,
            // A child of this milestone delegates nothing (depth one).
            max_children: Some(0),
            max_concurrency: Some(0),
            max_external_calls: limits.max_external_calls,
        })
    }
}

/// A child's limits: what it asked for within the caller's remaining, the
/// remaining where it asked for nothing, never more.
fn carve(
    asked: &BudgetRequest,
    remaining: ResourceLimits,
) -> Result<ResourceLimits, CapabilityError> {
    let fit = |name: &str, asked: Option<u64>, left: Option<u64>| match (asked, left) {
        (Some(a), Some(l)) if a > l => Err(refused(format!(
            "the child asks for {a} {name}, and only {l} remain"
        ))),
        (Some(a), _) => Ok(Some(a)),
        (None, left) => Ok(left),
    };
    let limits = ResourceLimits {
        max_calls: fit("model calls", asked.max_calls, remaining.max_calls)?,
        max_tool_calls: fit("tool calls", asked.max_tool_calls, remaining.max_tool_calls)?,
        max_input_tokens: fit(
            "input tokens",
            asked.max_input_tokens,
            remaining.max_input_tokens,
        )?,
        max_output_tokens: fit(
            "output tokens",
            asked.max_output_tokens,
            remaining.max_output_tokens,
        )?,
        max_wall_time_ms: fit(
            "milliseconds of wall time",
            asked.max_wall_time_ms,
            remaining.max_wall_time_ms,
        )?
        .or(Some(DEFAULT_CHILD_WALL_TIME_MS)),
        ..remaining
    };
    if limits.max_calls == Some(0) {
        return Err(refused("no model calls remain to give a child"));
    }
    Ok(limits)
}

/// What `events` spent, counted from the ledger.
pub(crate) fn spend_of<'a>(events: impl Iterator<Item = &'a EventEnvelope>) -> TurnSpend {
    let mut spend = TurnSpend::default();
    for event in events {
        match &event.payload {
            DomainEvent::ToolCallRequested(_) => spend.tool_calls += 1,
            DomainEvent::InferenceInvocationStarted(_) => spend.model_calls += 1,
            DomainEvent::InferenceInvocationCompleted(completed) => {
                spend.input_tokens += completed.usage.input_tokens;
                spend.output_tokens += completed.usage.output_tokens;
                spend.cost_micros += completed.usage.cost_micros.unwrap_or(0);
            }
            _ => {}
        }
    }
    spend
}
