//! The pre-route demand phase.
//!
//! Preflight estimates what an invocation will need *without* committing the
//! final fragment set or fidelity levels, so that routing can pick a model
//! before final compilation happens against it.
//!
//! The estimate is deliberately an upper bound on the mandatory material and a
//! separate figure for the desirable material. A router that is told one number
//! cannot tell "this will not fit anywhere" from "this would be nicer with more
//! room", and those call for different decisions.

use oath_core::context::{ContextDemand, ContextPriority, SemanticRole};
use oath_core::ids::ContextDemandId;
use oath_core::inference::Modality;
use oath_core::time::Timestamp;

use super::estimator::TokenEstimator;
use super::fragment::Situation;

/// How many tokens the response is assumed to need when nothing says otherwise.
///
/// **Provisional.** `ContextDemand` an `expected_output_tokens` and no way to
/// derive it, has no history to derive one from. 2048 is roughly a long answer
/// with a tool call in it; too small would make the output reserve meaningless,
/// and too large would exclude otherwise usable routes.
pub const DEFAULT_EXPECTED_OUTPUT_TOKENS: u64 = 2_048;

/// Estimate what a continuation will require, before a route is chosen.
///
/// The mandatory estimate covers P0 and P1 — policy and current intent — which
/// the design says pressure must never silently evict. The desired estimate
/// covers everything else, at its most expensive rendering, because an
/// under-estimate here is what produces a route that cannot hold the context it
/// is then asked to hold.
#[must_use]
pub fn plan_demand(
    id: ContextDemandId,
    situation: &Situation<'_>,
    estimator: &dyn TokenEstimator,
    now: Timestamp,
) -> ContextDemand {
    let mut mandatory = 0u64;
    let mut desired = 0u64;
    let mut mandatory_roles: Vec<SemanticRole> = Vec::new();

    for fragment in &situation.fragments {
        // The most expensive rendering, because this is an upper bound: the
        // compiler may later choose a cheaper one, and a route chosen against
        // the cheap figure would have no room to choose otherwise.
        let cost = fragment
            .renderings
            .last()
            .map_or(0, |rendering| estimator.estimate(&rendering.text));
        if fragment.priority.is_mandatory() {
            mandatory += cost;
            if !mandatory_roles.contains(&fragment.semantic_role) {
                mandatory_roles.push(fragment.semantic_role);
            }
        } else {
            desired += cost;
        }
    }

    ContextDemand {
        id,
        session_id: situation.session_id,
        turn_id: situation.turn_id,
        agent_id: situation.agent_id,
        task_id: situation.task_id(),
        mandatory_semantic_roles: mandatory_roles,
        estimated_mandatory_tokens: mandatory,
        estimated_desired_tokens: desired,
        expected_output_tokens: DEFAULT_EXPECTED_OUTPUT_TOKENS,
        minimum_output_capacity: Some(DEFAULT_EXPECTED_OUTPUT_TOKENS),
        modality_requirements: vec![Modality::Text],
        tool_requirements: situation.tool_requirements.clone(),
        structured_output_required: situation.structured_output_required,
        // The design makes cache affinity a routing input. Computing a
        // stable-prefix fingerprint needs a stable prefix, recompiles every
        // fragment on every invocation, so there is nothing yet whose stability
        // could be claimed. Absent rather than fabricated.
        stable_prefix_fingerprint: None,
        cache_affinity_hint: None,
        created_at: now,
    }
}

/// Whether a demand's mandatory material can fit a route at all.
///
/// The hard filter routing applies before scoring: a route whose window cannot
/// hold P0 and P1 plus the output reserve is not a candidate, however good its
/// other properties are.
#[must_use]
pub fn fits(demand: &ContextDemand, context_limit: u64, output_limit: u64) -> bool {
    let reserve = demand
        .minimum_output_capacity
        .unwrap_or(demand.expected_output_tokens);
    reserve <= output_limit
        && demand.estimated_mandatory_tokens.saturating_add(reserve) <= context_limit
}

/// The priority classes a demand treats as mandatory.
///
/// Stated as a function rather than duplicated in prose, so that the two places
/// that need the answer — planning and compilation — cannot drift.
#[must_use]
pub fn mandatory_classes() -> Vec<ContextPriority> {
    [
        ContextPriority::Policy,
        ContextPriority::CurrentIntent,
        ContextPriority::Anchors,
        ContextPriority::WorkingSet,
        ContextPriority::RecentTail,
        ContextPriority::HistoricalContext,
        ContextPriority::RecoverableDetail,
    ]
    .into_iter()
    .filter(|class| class.is_mandatory())
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::estimator::CharDivisorEstimator;
    use crate::context::fragment::FragmentSource;
    use oath_core::context::{ContextAuthority, Fidelity, FragmentKind};
    use oath_core::ids::{AgentId, SessionId, TaskId, TurnId};
    use oath_core::task::{Task, TaskState};

    fn task() -> Task {
        Task {
            id: TaskId::generate(),
            session_id: SessionId::generate(),
            parent_task_id: None,
            assigned_agent_id: None,
            objective: "make the tests pass".into(),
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

    fn situation<'a>(
        task: &'a Task,
        state: &'a TaskState,
        fragments: Vec<FragmentSource>,
    ) -> Situation<'a> {
        Situation {
            session_id: task.session_id,
            turn_id: Some(TurnId::generate()),
            agent_id: Some(AgentId::generate()),
            task: Some(task),
            state: Some(state),
            fragments,
            tool_requirements: vec!["inspect.file".into()],
            structured_output_required: false,
        }
    }

    #[test]
    fn mandatory_and_desired_are_estimated_separately() {
        // A router told one number cannot tell "will not fit" from "would be
        // nicer with more room".
        let task = task();
        let state = TaskState::initial(task.id, Timestamp::UNIX_EPOCH);
        let fragments = vec![
            FragmentSource::full(
                FragmentKind::Policy,
                SemanticRole::SystemPolicy,
                ContextAuthority::AdminSystemPolicy,
                ContextPriority::Policy,
                "policy",
                "x".repeat(40),
            ),
            FragmentSource::full(
                FragmentKind::Transcript,
                SemanticRole::Transcript,
                ContextAuthority::ExternalEvidence,
                ContextPriority::RecentTail,
                "transcript",
                "y".repeat(400),
            ),
        ];
        let demand = plan_demand(
            ContextDemandId::generate(),
            &situation(&task, &state, fragments),
            &CharDivisorEstimator::new(4),
            Timestamp::UNIX_EPOCH,
        );
        assert_eq!(demand.estimated_mandatory_tokens, 10);
        assert_eq!(demand.estimated_desired_tokens, 100);
        assert_eq!(
            demand.mandatory_semantic_roles,
            vec![SemanticRole::SystemPolicy]
        );
    }

    #[test]
    fn the_estimate_uses_the_most_expensive_rendering() {
        // An estimate built from the cheap rendering would pick a route with no
        // room for the compiler to choose the expensive one.
        let task = task();
        let state = TaskState::initial(task.id, Timestamp::UNIX_EPOCH);
        let fragment = FragmentSource::full(
            FragmentKind::UserIntent,
            SemanticRole::CurrentUser,
            ContextAuthority::CurrentUserInstruction,
            ContextPriority::CurrentIntent,
            "user",
            "z".repeat(400),
        )
        .with_rendering(Fidelity::Gist, "short");

        let demand = plan_demand(
            ContextDemandId::generate(),
            &situation(&task, &state, vec![fragment]),
            &CharDivisorEstimator::new(4),
            Timestamp::UNIX_EPOCH,
        );
        assert_eq!(demand.estimated_mandatory_tokens, 100);
    }

    #[test]
    fn a_route_that_cannot_hold_the_mandatory_material_is_not_a_candidate() {
        let task = task();
        let state = TaskState::initial(task.id, Timestamp::UNIX_EPOCH);
        let demand = plan_demand(
            ContextDemandId::generate(),
            &situation(&task, &state, Vec::new()),
            &CharDivisorEstimator::new(4),
            Timestamp::UNIX_EPOCH,
        );
        assert!(fits(&demand, 128_000, 8_000));
        assert!(
            !fits(&demand, 1_000, 8_000),
            "the output reserve alone exceeds the window"
        );
        assert!(
            !fits(&demand, 128_000, 100),
            "and the model cannot produce the expected output"
        );
    }

    #[test]
    fn the_mandatory_floor_is_p0_p1_and_p2() {
        // 13: "If mandatory P0/P1/P2 information cannot fit, it returns
        // ContextUnsatisfied." Stated once, here, so planning and compilation
        // cannot drift apart on which classes are the floor.
        assert_eq!(
            mandatory_classes(),
            vec![
                ContextPriority::Policy,
                ContextPriority::CurrentIntent,
                ContextPriority::Anchors
            ]
        );
    }
}
