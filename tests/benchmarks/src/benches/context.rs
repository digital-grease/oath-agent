//! Context compilation with a thousand and ten thousand candidates.
//!
//! The final compilation against a chosen route, over a situation of tool
//! observations each with a pointer it may fall back to, in a window that
//! holds a fraction of them, so selection, fidelity reduction and exclusion
//! all do their work.

use std::time::Instant;

use oath_cognition::context::{
    CharDivisorEstimator, Compiler, FragmentSource, Situation, plan_demand,
};
use oath_core::context::{ContextAuthority, ContextPriority, Fidelity, FragmentKind, SemanticRole};
use oath_core::eval::BenchmarkSize;
use oath_core::ids::{
    AgentId, ContextDemandId, ContextManifestId, RouteDecisionId, SessionId, TaskId, TurnId,
};
use oath_core::inference::{Modality, ModelConstraints, ReasoningIntensity};
use oath_core::task::{Task, TaskState};
use oath_core::time::Timestamp;

use super::{Measured, sized};
use crate::measure::Dimension;
use crate::{BenchError, BenchResult};

/// The fixture: observations of about four hundred characters, a 200,000
/// token window.
const FIXTURE: u32 = 1;

pub(super) fn run(size: BenchmarkSize) -> BenchResult<Measured> {
    let runs: &[(usize, u32)] = sized(size, &[(1_000, 10)], &[(1_000, 50), (10_000, 10)]);
    let mut dimensions = Vec::new();
    for &(candidates, iterations) in runs {
        dimensions.push(compile(candidates, iterations)?);
    }
    Ok(Measured::of(FIXTURE, dimensions))
}

fn compile(candidates: usize, iterations: u32) -> BenchResult<Dimension> {
    let task = task();
    let state = TaskState::initial(task.id, Timestamp::UNIX_EPOCH);
    let mut fragments = vec![
        FragmentSource::full(
            FragmentKind::Policy,
            SemanticRole::SystemPolicy,
            ContextAuthority::AdminSystemPolicy,
            ContextPriority::Policy,
            "policy",
            "Work from what you have verified.",
        ),
        FragmentSource::full(
            FragmentKind::UserIntent,
            SemanticRole::CurrentUser,
            ContextAuthority::CurrentUserInstruction,
            ContextPriority::CurrentIntent,
            "user",
            "Find why the build fails.",
        ),
    ];
    for n in 0..candidates {
        fragments.push(
            FragmentSource::full(
                FragmentKind::ToolObservation,
                SemanticRole::ToolObservation,
                ContextAuthority::ExternalEvidence,
                ContextPriority::WorkingSet,
                format!("operation:{n}"),
                format!("observation {n}: ").repeat(25),
            )
            .with_rendering(Fidelity::Pointer, format!("operation {n}, see its output")),
        );
    }
    let situation = Situation {
        session_id: task.session_id,
        turn_id: Some(TurnId::generate()),
        agent_id: Some(AgentId::generate()),
        task: Some(&task),
        state: Some(&state),
        fragments,
        tool_requirements: Vec::new(),
        structured_output_required: false,
        extra_tool_definitions: Vec::new(),
    };
    let estimator = CharDivisorEstimator::new(4);
    let constraints = ModelConstraints {
        context_limit: 200_000,
        output_limit: 8_192,
        supported_modalities: vec![Modality::Text],
        supported_reasoning: vec![ReasoningIntensity::Medium],
        supports_tools: true,
        supports_structured_output: true,
        image_long_edge: None,
    };
    let mut samples = Vec::with_capacity(iterations as usize);
    for _ in 0..iterations {
        let started = Instant::now();
        let demand = plan_demand(
            ContextDemandId::generate(),
            &situation,
            &estimator,
            Timestamp::UNIX_EPOCH,
        );
        Compiler::new(&estimator)
            .compile(
                ContextManifestId::generate(),
                RouteDecisionId::generate(),
                &constraints,
                &demand,
                &situation,
                Timestamp::UNIX_EPOCH,
            )
            .map_err(|e| BenchError::from_cause("a compilation", e))?;
        samples.push(started.elapsed());
    }
    Ok(Dimension::of_durations(
        &format!("compile {candidates} candidates"),
        &samples,
    ))
}

fn task() -> Task {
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
        objective: "find why the build fails".into(),
        deliverable: None,
        success_criteria: Vec::new(),
        initial_constraints: Vec::new(),
        budget_id: None,
        result_schema: None,
        contract_version: 1,
        created_at: Timestamp::UNIX_EPOCH,
        amended_at: None,
    }
}
