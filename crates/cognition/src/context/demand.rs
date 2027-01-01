//! The pre-route demand phase.
//!
//! Preflight estimates what an invocation will need *without* committing the
//! final fragment set or fidelity levels, so that routing can pick a model
//! before final compilation happens against it.
//!
//! The estimate is two figures: what the mandatory material needs at the least,
//! and what the desirable material would cost at its fullest. A router that is
//! told one number cannot tell "this will not fit anywhere" from "this would be
//! nicer with more room", and those call for different decisions.

use oath_core::context::{ContextDemand, ContextPriority, SemanticRole};
use oath_core::ids::ContextDemandId;
use oath_core::inference::Modality;
use oath_core::time::Timestamp;

use super::estimator::TokenEstimator;
use super::fragment::{FragmentSource, Situation};

/// How many tokens the response is assumed to need when nothing says otherwise.
///
/// **Provisional.** `ContextDemand` an `expected_output_tokens` and no way to
/// derive it, has no history to derive one from. 2048 is roughly a long answer
/// with a tool call in it; too small would make the output reserve meaningless,
/// and too large would exclude otherwise usable routes.
pub const DEFAULT_EXPECTED_OUTPUT_TOKENS: u64 = 2_048;

/// Estimate what a continuation will require, before a route is chosen.
///
/// The mandatory estimate covers P0 to P2, which the design says pressure must
/// never silently evict, each at its cheapest rendering: what must fit, since
/// the compiler reduces fidelity before it gives up. Priced them at their
/// fullest, an upper bound that could refuse a route that fits. The desired
/// estimate covers everything else at its fullest.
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

    let mut stable = blake3::Hasher::new();
    let mut any_stable = false;
    for fragment in &situation.fragments {
        if fragment.priority.is_mandatory() {
            // The cheapest rendering: what must fit.
            mandatory += fragment
                .renderings
                .first()
                .map_or(0, |rendering| estimator.estimate_rendering(rendering));
            if !mandatory_roles.contains(&fragment.semantic_role) {
                mandatory_roles.push(fragment.semantic_role);
            }
        } else {
            // The fullest: what the compiler would spend given room.
            desired += fragment
                .renderings
                .last()
                .map_or(0, |rendering| estimator.estimate_rendering(rendering));
        }
        if fragment.stable {
            any_stable = true;
            for rendering in &fragment.renderings {
                stable.update(rendering.text.as_bytes());
                stable.update(&[0]);
            }
            stable.update(&[1]);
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
        // An image a fragment would carry asks for a route that accepts
        // one: "vision missing" is a hard filter, so the demand says so before
        // a route exists. An image the loop withheld for want of such a route
        // is carried by no fragment, and asks for nothing.
        modality_requirements: Modality::ALL
            .into_iter()
            .filter(|modality| {
                *modality == Modality::Text
                    || situation
                        .fragments
                        .iter()
                        .any(|fragment| fragment.attaches(*modality))
            })
            .collect(),
        tool_requirements: situation.tool_requirements.clone(),
        structured_output_required: situation.structured_output_required,
        // An image classed `SENSITIVE` or `SECRET_ADJACENT` a fragment
        // would carry asks for a route this host reaches at a loopback or a
        // private address, at every step routing takes: a narrowing, as an
        // image's modality is, and one withheld is carried by no fragment, and
        // asks for nothing.
        local_deployment_required: situation
            .fragments
            .iter()
            .any(FragmentSource::attaches_what_stays_on_host),
        // The design makes cache affinity a routing input. The stable
        // fragments, policy and the task contract, are what change least within
        // a session; absent when there are none.
        stable_prefix_fingerprint: any_stable
            .then(|| format!("blake3:{}", stable.finalize().to_hex())),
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
            forked_from_task_id: None,
            continues_task_id: None,
            capability_request: Vec::new(),
            context_spec: Default::default(),
            workspace_spec: Default::default(),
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
            extra_tool_definitions: Vec::new(),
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

    // What is mandatory is priced at what must fit, its cheapest rendering,
    // since the compiler reduces fidelity before it gives up; what is desired
    // at its fullest, what the compiler would spend.
    #[test]
    fn mandatory_is_priced_at_its_cheapest_and_desired_at_its_fullest() {
        let task = task();
        let state = TaskState::initial(task.id, Timestamp::UNIX_EPOCH);
        let mandatory = FragmentSource::full(
            FragmentKind::TaskState,
            SemanticRole::TaskState,
            ContextAuthority::ActiveTaskState,
            ContextPriority::Anchors,
            "state",
            "z".repeat(400),
        )
        .with_rendering(Fidelity::Gist, "x".repeat(8));
        let desired = FragmentSource::full(
            FragmentKind::ToolObservation,
            SemanticRole::ToolObservation,
            ContextAuthority::ExternalEvidence,
            ContextPriority::WorkingSet,
            "operation",
            "y".repeat(400),
        )
        .with_rendering(Fidelity::Pointer, "x".repeat(8));

        let demand = plan_demand(
            ContextDemandId::generate(),
            &situation(&task, &state, vec![mandatory, desired]),
            &CharDivisorEstimator::new(4),
            Timestamp::UNIX_EPOCH,
        );
        assert_eq!(demand.estimated_mandatory_tokens, 2);
        assert_eq!(demand.estimated_desired_tokens, 100);
    }

    // The fingerprint covers the stable fragments only, so it holds while the
    // dynamic ones change and moves when a stable one does.
    #[test]
    fn the_stable_prefix_fingerprint_follows_the_stable_fragments_only() {
        let task = task();
        let state = TaskState::initial(task.id, Timestamp::UNIX_EPOCH);
        let policy = |text: &str| {
            FragmentSource::full(
                FragmentKind::Policy,
                SemanticRole::SystemPolicy,
                ContextAuthority::AdminSystemPolicy,
                ContextPriority::Policy,
                "policy",
                text,
            )
            .stable()
        };
        let message = |text: &str| {
            FragmentSource::full(
                FragmentKind::UserIntent,
                SemanticRole::CurrentUser,
                ContextAuthority::CurrentUserInstruction,
                ContextPriority::CurrentIntent,
                "user",
                text,
            )
        };
        let fingerprint = |fragments| {
            plan_demand(
                ContextDemandId::generate(),
                &situation(&task, &state, fragments),
                &CharDivisorEstimator::new(4),
                Timestamp::UNIX_EPOCH,
            )
            .stable_prefix_fingerprint
        };

        let first = fingerprint(vec![policy("be careful"), message("hello")]);
        assert!(first.as_deref().is_some_and(|f| f.starts_with("blake3:")));
        assert_eq!(
            fingerprint(vec![policy("be careful"), message("something else")]),
            first
        );
        assert_ne!(
            fingerprint(vec![policy("be very careful"), message("hello")]),
            first
        );
        assert_eq!(fingerprint(vec![message("hello")]), None);
    }

    // A demand whose context would carry an image classed `SENSITIVE` or
    // `SECRET_ADJACENT`, at any rendering, requires a local route; one carrying
    // a `NORMAL` image, or the same result with its image left out, does not.
    #[test]
    fn a_demand_requires_a_local_route_only_for_an_image_classed_above_normal() {
        use crate::context::fragment::Rendering;
        use oath_core::sensitivity::Sensitivity;
        let task = task();
        let state = TaskState::initial(task.id, Timestamp::UNIX_EPOCH);
        let viewed = |sensitivity: Option<Sensitivity>| {
            let mut fragment = FragmentSource::full(
                FragmentKind::ToolObservation,
                SemanticRole::ToolObservation,
                ContextAuthority::ExternalEvidence,
                ContextPriority::WorkingSet,
                "operation:view (artifact.view)",
                "artifact a1: image/png, viewed",
            );
            fragment.renderings[0].fidelity = Fidelity::Compact;
            match sensitivity {
                None => fragment,
                Some(sensitivity) => fragment.with_full_rendering(
                    Rendering::new(Fidelity::Full, "artifact a1, the image follows")
                        .with_attachment(oath_core::context::Attachment {
                            artifact_id: oath_core::ids::ArtifactId::generate(),
                            modality: Modality::Image,
                            mime_type: "image/png".into(),
                            sensitivity,
                            shown_by_yes: false,
                            pixels: None,
                            closely: false,
                            whole: None,
                        }),
                ),
            }
        };
        let local = |sensitivity| {
            plan_demand(
                ContextDemandId::generate(),
                &situation(&task, &state, vec![viewed(sensitivity)]),
                &CharDivisorEstimator::new(4),
                Timestamp::UNIX_EPOCH,
            )
            .local_deployment_required
        };
        assert!(local(Some(Sensitivity::Sensitive)));
        assert!(local(Some(Sensitivity::SecretAdjacent)));
        assert!(!local(Some(Sensitivity::Normal)));
        assert!(!local(Some(Sensitivity::PublicMetadata)));
        assert!(!local(None), "an image withheld asks for nothing");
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
        // "If mandatory P0/P1/P2 information cannot fit, it returns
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
