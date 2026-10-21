//! Deterministic route selection.
//!
//! Routing is deterministic policy, not model judgement. V1 is a deterministic hard
//! filter and a static quality score, route changes to be auditable.
//!
//! The design is what makes that last part real: every decision records the
//! candidates it *excluded* and why. A router that reports only its winner cannot
//! be debugged, because the interesting question when routing goes wrong is always
//! about the candidate that should have won.
//!
//! # Order of operations
//!
//! ```text
//! hard filter          eliminate candidates that cannot satisfy the request
//!      ↓
//! static score         rank the survivors
//!      ↓
//! deterministic tie    registration order
//! ```
//!
//! Hard policy is never softened by scoring. A candidate eliminated by the filter
//! does not come back because it scored well.
//!
//! # What does not do
//!
//! No health, no quota, no stickiness, no cost or latency weighting, no
//! fallback chain, no user model pin. The design places all of those alongside the
//! second provider that gives them something to choose between.
//! [`Router::reconsider`] exists because needs it — a compilation that cannot fit
//! must be able to send the loop back to routing — and it is a re-filter rather
//! than a fallback chain.

use oath_core::context::ContextDemand;
use oath_core::ids::{DeploymentId, RouteDecisionId};
use oath_core::inference::{
    CandidateScore, InferenceIntent, ModelConstraints, ReasoningIntensity, RouteDecision,
    RouteExclusion,
};
use oath_core::time::Timestamp;

use crate::catalog::{ModelRegistry, RegisteredDeployment};

/// The policy version recorded on every decision this build makes.
///
/// **Provisional.** A `RouteDecision` a `policy_version` and does not say how it
/// is minted. A build-scoped constant is the honest answer while the policy is
/// compiled in: it changes when the policy changes, which is what the field is
/// for. A configured policy will supply its own.
pub const POLICY_VERSION: &str = "m1-static-deterministic";

/// Why no route could be selected.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum RoutingError {
    /// Every candidate was eliminated by the hard filter.
    ///
    /// Carries the exclusions and their reasons, because "no route" with no
    /// explanation is the least actionable failure a runtime can report.
    #[error("no deployment satisfies the request; {} candidate(s) excluded", exclusions.len())]
    NoCandidate {
        /// What was considered, and why each was excluded.
        exclusions: Vec<RouteExclusion>,
    },

    /// The registry holds nothing at all.
    #[error("no deployment is registered")]
    EmptyRegistry,
}

/// What policy permits for one invocation, decided before routing.
///
/// The router does not read policy itself: it is a pure function of the
/// registry and the request, so the caller evaluates policy and passes the
/// answer in. The default permits nothing, which is the safe direction for
/// every field.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoutingPermissions {
    /// Whether a candidate that cannot natively honour a requested schema may
    /// answer it by fallback parsing.
    pub structured_output_fallback: bool,
}

impl RoutingPermissions {
    /// Nothing permitted.
    pub const NONE: Self = Self {
        structured_output_fallback: false,
    };
}

/// How a route will produce a value for `schema`.
#[must_use]
pub fn output_mechanism(
    adapter: &dyn crate::contract::ProviderAdapter,
    schema: &serde_json::Value,
) -> oath_core::inference::StructuredOutputMechanism {
    if adapter.natively_represents(schema) {
        oath_core::inference::StructuredOutputMechanism::ProviderConstrained
    } else {
        oath_core::inference::StructuredOutputMechanism::FallbackParsed
    }
}

/// The deterministic router.
#[derive(Debug)]
pub struct Router {
    registry: ModelRegistry,
}

impl Router {
    /// A router over `registry`.
    #[must_use]
    pub const fn new(registry: ModelRegistry) -> Self {
        Self { registry }
    }

    /// The deployments it may choose from.
    #[must_use]
    pub const fn registry(&self) -> &ModelRegistry {
        &self.registry
    }

    /// Choose a route for `intent`, given the pre-route `demand`.
    ///
    /// # Errors
    ///
    /// Returns [`RoutingError::NoCandidate`] carrying every exclusion reason, or
    /// [`RoutingError::EmptyRegistry`].
    pub fn select(
        &self,
        id: RouteDecisionId,
        intent: &InferenceIntent,
        demand: &ContextDemand,
        now: Timestamp,
    ) -> Result<RouteDecision, RoutingError> {
        self.select_excluding(id, intent, demand, None, RoutingPermissions::NONE, &[], now)
    }

    /// Choose a route under what policy permits for this invocation, ignoring
    /// deployments already tried for it.
    ///
    /// # Errors
    ///
    /// As [`Router::select`].
    #[allow(clippy::too_many_arguments)]
    pub fn select_with(
        &self,
        id: RouteDecisionId,
        intent: &InferenceIntent,
        demand: &ContextDemand,
        schema: Option<&serde_json::Value>,
        permissions: RoutingPermissions,
        already_tried: &[DeploymentId],
        now: Timestamp,
    ) -> Result<RouteDecision, RoutingError> {
        self.select_excluding(id, intent, demand, schema, permissions, already_tried, now)
    }

    /// Choose a route, ignoring deployments that have already been tried.
    ///
    /// When final compilation returns `ContextUnsatisfied`, the loop returns
    /// the condition to routing so another compatible route can be considered.
    /// Excluding the route that failed is what stops that becoming a loop.
    ///
    /// # Errors
    ///
    /// As [`Router::select`].
    pub fn reconsider(
        &self,
        id: RouteDecisionId,
        intent: &InferenceIntent,
        demand: &ContextDemand,
        already_tried: &[DeploymentId],
        now: Timestamp,
    ) -> Result<RouteDecision, RoutingError> {
        self.select_excluding(
            id,
            intent,
            demand,
            None,
            RoutingPermissions::NONE,
            already_tried,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn select_excluding(
        &self,
        id: RouteDecisionId,
        intent: &InferenceIntent,
        demand: &ContextDemand,
        schema: Option<&serde_json::Value>,
        permissions: RoutingPermissions,
        already_tried: &[DeploymentId],
        now: Timestamp,
    ) -> Result<RouteDecision, RoutingError> {
        if self.registry.is_empty() {
            return Err(RoutingError::EmptyRegistry);
        }

        let mut candidate_scores: Vec<CandidateScore> = Vec::new();
        let mut exclusions: Vec<RouteExclusion> = Vec::new();
        let mut viable: Vec<(&RegisteredDeployment, ReasoningIntensity, usize)> = Vec::new();
        // Mutable: the native preference below may narrow it.

        for (order, entry) in self.registry.deployments().iter().enumerate() {
            let constraints = entry.adapter.constraints();
            let exclusion = if already_tried.contains(&entry.id()) {
                Some("already attempted for this invocation".to_owned())
            } else if !entry.deployment.serves(intent.workload_class) {
                // A deployment serves only what its configuration names, and a
                // memory workload only where it is named, since naming it is
                // consent to send memory there.
                Some(format!(
                    "it does not serve {} invocations",
                    workload_name(intent.workload_class)
                ))
            } else {
                hard_filter(
                    &constraints,
                    native(entry, schema),
                    intent,
                    demand,
                    permissions,
                )
            };

            match exclusion {
                Some(reason) => exclusions.push(RouteExclusion {
                    model_id: entry.model_id(),
                    deployment_id: entry.id(),
                    reason,
                }),
                None => {
                    let effort = effective_reasoning(&constraints, intent)
                        .expect("the hard filter admitted a supported level");
                    candidate_scores.push(CandidateScore {
                        model_id: entry.model_id(),
                        deployment_id: entry.id(),
                        score: f64::from(entry.quality),
                    });
                    viable.push((entry, effort, order));
                }
            }
        }

        // Native structured output is preferred wherever a route can provide
        // it. A candidate admitted only because fallback parsing is permitted
        // gives way to any that can constrain natively, and the decision says
        // so rather than letting a score decide it quietly.
        let schema_required =
            intent.requirements.requires_structured_output || demand.structured_output_required;
        if schema_required && viable.iter().any(|(entry, _, _)| native(entry, schema)) {
            let (native, fallback): (Vec<_>, Vec<_>) = viable
                .into_iter()
                .partition(|(entry, _, _)| native(entry, schema));
            for (entry, _, _) in fallback {
                candidate_scores.retain(|c| c.deployment_id != entry.id());
                exclusions.push(RouteExclusion {
                    model_id: entry.model_id(),
                    deployment_id: entry.id(),
                    reason: "admitted only by fallback parsing, and a candidate that \
                             constrains its output natively is available"
                        .to_owned(),
                });
            }
            viable = native;
        }

        // Highest score wins; registration order breaks a tie. Both halves are
        // total orders over integers, so there is no floating-point comparison
        // deciding a route.
        let winner = viable
            .into_iter()
            .max_by_key(|(entry, _, order)| (entry.quality, std::cmp::Reverse(*order)));

        let Some((entry, reasoning_effort, _)) = winner else {
            return Err(RoutingError::NoCandidate { exclusions });
        };

        Ok(RouteDecision {
            id,
            inference_intent_id: intent.id,
            selected_model_id: entry.model_id(),
            selected_deployment_id: entry.id(),
            // The selected binding is recorded, never its material. Pools and
            // rotation arrive with stored bindings.
            selected_credential_binding_id: entry.credential_binding_id,
            candidate_scores,
            exclusions,
            reasoning_effort,
            // Stability lease arrives with route stickiness. A router that
            // never switches has nothing to hold.
            route_lease_id: None,
            policy_version: POLICY_VERSION.to_owned(),
            created_at: now,
            fallback_step: None,
        })
    }
}

/// A workload class by its durable name.
fn workload_name(workload: oath_core::inference::WorkloadClass) -> String {
    serde_json::to_value(workload)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{workload:?}"))
}

/// Whether `entry` can natively constrain its output to the requested schema.
///
/// Per schema where there is one: a provider may constrain output in general
/// and not support every keyword a schema uses. With no schema in hand, the
/// deployment's general claim.
fn native(entry: &RegisteredDeployment, schema: Option<&serde_json::Value>) -> bool {
    match schema {
        Some(schema) => entry.adapter.natively_represents(schema),
        None => entry.adapter.constraints().supports_structured_output,
    }
}

/// Why `constraints` cannot satisfy the request, or `None` if they can.
///
/// Hard filter. Every check here is a *capability* question the deployment
/// either answers or does not; nothing here is a preference, which is what keeps
/// true.
fn hard_filter(
    constraints: &ModelConstraints,
    natively_constrains: bool,
    intent: &InferenceIntent,
    demand: &ContextDemand,
    permissions: RoutingPermissions,
) -> Option<String> {
    let requirements = &intent.requirements;

    let reserve = demand
        .minimum_output_capacity
        .unwrap_or(demand.expected_output_tokens);
    if reserve > constraints.output_limit {
        return Some(format!(
            "output limit {} is below the {reserve} tokens the invocation reserves",
            constraints.output_limit
        ));
    }
    let needed = demand.estimated_mandatory_tokens.saturating_add(reserve);
    if needed > constraints.context_limit {
        return Some(format!(
            "context limit {} cannot hold {needed} mandatory tokens plus the output reserve",
            constraints.context_limit
        ));
    }
    if let Some(minimum) = requirements.min_context_tokens
        && constraints.context_limit < minimum
    {
        return Some(format!(
            "context limit {} is below the required {minimum}",
            constraints.context_limit
        ));
    }
    if let Some(minimum) = requirements.min_output_tokens
        && constraints.output_limit < minimum
    {
        return Some(format!(
            "output limit {} is below the required {minimum}",
            constraints.output_limit
        ));
    }
    if (requirements.requires_tools || !demand.tool_requirements.is_empty())
        && !constraints.supports_tools
    {
        return Some("the deployment does not support tool calling".to_owned());
    }
    // The one entry policy can change, and only in one direction.
    if (requirements.requires_structured_output || demand.structured_output_required)
        && !natively_constrains
        && !permissions.structured_output_fallback
    {
        return Some(
            "the deployment cannot constrain output to the schema, and fallback parsing \
             is not permitted"
                .to_owned(),
        );
    }
    for modality in requirements
        .required_modalities
        .iter()
        .chain(demand.modality_requirements.iter())
    {
        if !constraints.supported_modalities.contains(modality) {
            return Some(format!("the deployment does not accept {modality:?}"));
        }
    }
    if effective_reasoning(constraints, intent).is_none() {
        return Some(
            match intent.desired_reasoning.or(requirements.desired_reasoning) {
                Some(level) => format!("the deployment does not support reasoning level {level:?}"),
                None => "the deployment advertises no reasoning level".to_owned(),
            },
        );
    }
    None
}

/// The reasoning level this deployment will actually be asked for.
///
/// "Adapters map only to the levels a provider actually supports. Unsupported
/// levels are **not** silently invented unless policy explicitly permits
/// approximation."
///
/// No policy in this build permits approximation, so there is no downgrade path:
/// a requested level the deployment does not advertise eliminates the candidate,
/// and it is the router's job to find one that does support it rather than to
/// quietly ask for something else. When nothing is requested, the lowest
/// advertised level is used, which asks for the least rather than assuming a
/// default the profile never expressed.
fn effective_reasoning(
    constraints: &ModelConstraints,
    intent: &InferenceIntent,
) -> Option<ReasoningIntensity> {
    match intent
        .desired_reasoning
        .or(intent.requirements.desired_reasoning)
    {
        Some(level) => constraints.supports_reasoning(level).then_some(level),
        None => constraints.supported_reasoning.iter().copied().min(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::RegisteredDeployment;
    use crate::scripted::ScriptedModel;
    use oath_core::ids::{
        AgentId, ContextDemandId, DeploymentId, InferenceIntentId, ModelId, SessionId, TurnId,
    };
    use oath_core::inference::{
        DeploymentDescriptor, InferenceRequirements, Modality, ModelDescriptor, WorkloadClass,
    };
    use std::sync::Arc;

    fn entry(constraints: ModelConstraints, quality: u32) -> RegisteredDeployment {
        let model_id = ModelId::generate();
        RegisteredDeployment::new(
            ModelDescriptor {
                id: model_id,
                name: "scripted".into(),
                family: "scripted".into(),
                version: "1".into(),
                provider_agnostic_name: None,
                modalities: constraints.supported_modalities.clone(),
                context_limit: constraints.context_limit,
                output_limit: constraints.output_limit,
                capability_claims: Vec::new(),
                benchmark_scores: Vec::new(),
                lifecycle_status: oath_core::inference::ModelLifecycle::Active,
                config_digest: None,
            },
            DeploymentDescriptor {
                id: DeploymentId::generate(),
                name: "scripted".into(),
                model_id,
                provider: oath_core::inference::ProviderKind::Scripted,
                provider_model: String::new(),
                endpoint: "in-process".into(),
                region: None,
                credential_pool_id: None,
                service_tier: None,
                policy_tags: Vec::new(),
                credential_binding_id: None,
                context_override: None,
                slots: None,
                local_network: false,
                pricing: None,
                workloads: Vec::new(),
                status: oath_core::inference::DeploymentStatus::Available,
                config_digest: None,
            },
            Arc::new(ScriptedModel::new(Vec::new()).with_constraints(constraints)),
        )
        .with_quality(quality)
    }

    fn constraints(context_limit: u64, tools: bool) -> ModelConstraints {
        ModelConstraints {
            context_limit,
            output_limit: 8_192,
            supported_modalities: vec![Modality::Text],
            supported_reasoning: vec![ReasoningIntensity::Off, ReasoningIntensity::Medium],
            supports_tools: tools,
            supports_structured_output: true,
        }
    }

    fn intent(requirements: InferenceRequirements) -> InferenceIntent {
        InferenceIntent {
            session_id: oath_core::ids::SessionId::generate(),
            id: InferenceIntentId::generate(),
            workload_class: WorkloadClass::AgentForeground,
            agent_id: None,
            task_id: None,
            budget_id: None,
            context_demand_id: None,
            desired_reasoning: requirements.desired_reasoning,
            requirements,
            created_at: Timestamp::UNIX_EPOCH,
        }
    }

    fn demand(mandatory: u64, tools: Vec<String>) -> ContextDemand {
        ContextDemand {
            id: ContextDemandId::generate(),
            session_id: SessionId::generate(),
            turn_id: Some(TurnId::generate()),
            agent_id: Some(AgentId::generate()),
            task_id: None,
            mandatory_semantic_roles: Vec::new(),
            estimated_mandatory_tokens: mandatory,
            estimated_desired_tokens: 0,
            expected_output_tokens: 2_048,
            minimum_output_capacity: Some(2_048),
            modality_requirements: vec![Modality::Text],
            tool_requirements: tools,
            structured_output_required: false,
            stable_prefix_fingerprint: None,
            cache_affinity_hint: None,
            created_at: Timestamp::UNIX_EPOCH,
        }
    }

    fn unconstrained(quality: u32) -> RegisteredDeployment {
        let mut c = constraints(128_000, true);
        c.supports_structured_output = false;
        entry(c, quality)
    }

    fn schema_demand() -> ContextDemand {
        let mut d = demand(100, Vec::new());
        d.structured_output_required = true;
        d
    }

    // A deployment serves only the workloads it names, and memory only where
    // named, since naming one is consent to send memory content to it.
    #[test]
    fn a_deployment_serves_only_its_workloads_and_memory_only_where_named() {
        let any = entry(constraints(128_000, true), 50);
        let mut memory = entry(constraints(128_000, true), 90);
        memory.deployment.workloads = vec![WorkloadClass::MemoryExtraction];
        let (any_id, memory_id) = (any.id(), memory.id());
        let router = Router::new(ModelRegistry::new(vec![any, memory]));

        let foreground = router
            .select(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements::default()),
                &demand(100, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(
            foreground.selected_deployment_id, any_id,
            "despite scoring lower"
        );
        assert!(
            foreground
                .exclusions
                .iter()
                .any(|e| e.deployment_id == memory_id && e.reason.contains("AGENT_FOREGROUND"))
        );

        let mut curation = intent(InferenceRequirements::default());
        curation.workload_class = WorkloadClass::MemoryExtraction;
        let decision = router
            .select(
                RouteDecisionId::generate(),
                &curation,
                &demand(100, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(decision.selected_deployment_id, memory_id);
        assert!(
            decision
                .exclusions
                .iter()
                .any(|e| e.deployment_id == any_id)
        );
    }

    #[test]
    fn a_candidate_that_cannot_constrain_output_is_excluded_by_default() {
        // Exclusion is the default; permission is explicit.
        let router = Router::new(ModelRegistry::new(vec![unconstrained(90)]));
        let refused = router
            .select(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements::default()),
                &schema_demand(),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap_err();
        let RoutingError::NoCandidate { exclusions } = refused else {
            panic!("expected an exclusion");
        };
        assert!(
            exclusions[0]
                .reason
                .contains("fallback parsing is not permitted")
        );
    }

    #[test]
    fn permission_admits_a_candidate_that_must_be_parsed() {
        let only = unconstrained(90);
        let wanted = only.id();
        let router = Router::new(ModelRegistry::new(vec![only]));
        let decision = router
            .select_with(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements::default()),
                &schema_demand(),
                None,
                RoutingPermissions {
                    structured_output_fallback: true,
                },
                &[],
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(decision.selected_deployment_id, wanted);
    }

    #[test]
    fn a_native_route_is_preferred_to_a_better_scoring_fallback_one() {
        // Native structured output is preferred wherever a route can provide
        // it, and the decision records why the other lost.
        let parsed = unconstrained(99);
        let parsed_id = parsed.id();
        let native = entry(constraints(128_000, true), 10);
        let wanted = native.id();
        let router = Router::new(ModelRegistry::new(vec![parsed, native]));
        let decision = router
            .select_with(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements::default()),
                &schema_demand(),
                None,
                RoutingPermissions {
                    structured_output_fallback: true,
                },
                &[],
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(decision.selected_deployment_id, wanted);
        assert!(
            decision
                .exclusions
                .iter()
                .any(|e| e.deployment_id == parsed_id
                    && e.reason.contains("constrains its output natively"))
        );
        assert!(
            !decision
                .candidate_scores
                .iter()
                .any(|c| c.deployment_id == parsed_id)
        );
    }

    #[test]
    fn without_a_schema_the_permission_changes_nothing() {
        let parsed = unconstrained(99);
        let wanted = parsed.id();
        let native = entry(constraints(128_000, true), 10);
        let router = Router::new(ModelRegistry::new(vec![parsed, native]));
        let decision = router
            .select_with(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements::default()),
                &demand(100, Vec::new()),
                None,
                RoutingPermissions {
                    structured_output_fallback: true,
                },
                &[],
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(
            decision.selected_deployment_id, wanted,
            "score decides as before"
        );
    }

    #[test]
    fn the_highest_scoring_viable_deployment_wins() {
        let weak = entry(constraints(128_000, true), 10);
        let strong = entry(constraints(128_000, true), 90);
        let wanted = strong.id();
        let router = Router::new(ModelRegistry::new(vec![weak, strong]));

        let decision = router
            .select(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements::default()),
                &demand(100, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(decision.selected_deployment_id, wanted);
        assert_eq!(decision.policy_version, POLICY_VERSION);
    }

    #[test]
    fn a_tie_is_broken_by_registration_order() {
        // Deterministic policy needs a total order. Without this, two equally
        // scored deployments would route by whatever the iterator felt like.
        let first = entry(constraints(128_000, true), 50);
        let second = entry(constraints(128_000, true), 50);
        let wanted = first.id();
        let router = Router::new(ModelRegistry::new(vec![first, second]));
        for _ in 0..4 {
            let decision = router
                .select(
                    RouteDecisionId::generate(),
                    &intent(InferenceRequirements::default()),
                    &demand(100, Vec::new()),
                    Timestamp::UNIX_EPOCH,
                )
                .unwrap();
            assert_eq!(decision.selected_deployment_id, wanted);
        }
    }

    #[test]
    fn every_candidate_is_recorded_with_its_exclusion_reason() {
        // Routing is inspectable, or it is not debuggable.
        let small = entry(constraints(1_000, true), 100);
        let usable = entry(constraints(128_000, true), 10);
        let small_id = small.id();
        let router = Router::new(ModelRegistry::new(vec![small, usable]));

        let decision = router
            .select(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements::default()),
                &demand(5_000, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();

        assert_eq!(decision.candidate_scores.len(), 1);
        assert_eq!(decision.exclusions.len(), 1);
        assert!(
            decision
                .candidate_scores
                .iter()
                .all(|c| c.deployment_id != small_id),
            "an excluded deployment is not also scored"
        );
        let excluded = decision
            .exclusions
            .iter()
            .find(|c| c.deployment_id == small_id)
            .unwrap();
        assert!(
            excluded.reason.contains("context limit"),
            "an exclusion says which check failed"
        );
    }

    #[test]
    fn hard_policy_is_not_softened_by_a_high_score() {
        // 52. The excluded deployment scores nine times higher and still loses,
        // because it cannot do what was asked.
        let no_tools = entry(constraints(128_000, false), 900);
        let tools = entry(constraints(128_000, true), 100);
        let wanted = tools.id();
        let router = Router::new(ModelRegistry::new(vec![no_tools, tools]));

        let decision = router
            .select(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements {
                    requires_tools: true,
                    ..Default::default()
                }),
                &demand(100, vec!["inspect.file".into()]),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(decision.selected_deployment_id, wanted);
    }

    #[test]
    fn an_unsupported_reasoning_level_excludes_rather_than_approximates() {
        // Unsupported levels are not silently invented. The candidate supports
        // OFF and MEDIUM; asking for MAX must not quietly become MEDIUM.
        let only = entry(constraints(128_000, true), 100);
        let router = Router::new(ModelRegistry::new(vec![only]));
        let error = router
            .select(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements {
                    desired_reasoning: Some(ReasoningIntensity::Max),
                    ..Default::default()
                }),
                &demand(100, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap_err();
        match error {
            RoutingError::NoCandidate { exclusions } => {
                assert!(exclusions[0].reason.contains("reasoning level"));
            }
            other => panic!("expected no candidate, got {other}"),
        }
    }

    #[test]
    fn a_supported_reasoning_level_is_requested_exactly() {
        let only = entry(constraints(128_000, true), 100);
        let router = Router::new(ModelRegistry::new(vec![only]));
        let decision = router
            .select(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements {
                    desired_reasoning: Some(ReasoningIntensity::Medium),
                    ..Default::default()
                }),
                &demand(100, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(decision.reasoning_effort, ReasoningIntensity::Medium);
    }

    #[test]
    fn asking_for_nothing_asks_for_the_least() {
        // A profile that expresses no reasoning requirement should not have one
        // chosen for it, and the cheapest advertised level is the closest thing
        // to not choosing.
        let only = entry(constraints(128_000, true), 100);
        let router = Router::new(ModelRegistry::new(vec![only]));
        let decision = router
            .select(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements::default()),
                &demand(100, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(decision.reasoning_effort, ReasoningIntensity::Off);
    }

    #[test]
    fn reconsidering_skips_what_already_failed() {
        // 20: a compilation that cannot fit sends the loop back to routing.
        // Handing back the same route would make that a loop.
        let first = entry(constraints(16_000, true), 100);
        let second = entry(constraints(128_000, true), 10);
        let first_id = first.id();
        let second_id = second.id();
        let router = Router::new(ModelRegistry::new(vec![first, second]));

        let initial = router
            .select(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements::default()),
                &demand(100, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(initial.selected_deployment_id, first_id);

        let again = router
            .reconsider(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements::default()),
                &demand(100, Vec::new()),
                &[first_id],
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(again.selected_deployment_id, second_id);
        assert!(
            again
                .exclusions
                .iter()
                .find(|c| c.deployment_id == first_id)
                .unwrap()
                .reason
                .contains("already attempted")
        );
    }

    #[test]
    fn an_empty_registry_is_a_distinct_failure() {
        // "Nothing is configured" and "nothing qualified" call for different
        // responses from an operator.
        let router = Router::new(ModelRegistry::default());
        assert_eq!(
            router
                .select(
                    RouteDecisionId::generate(),
                    &intent(InferenceRequirements::default()),
                    &demand(100, Vec::new()),
                    Timestamp::UNIX_EPOCH,
                )
                .unwrap_err(),
            RoutingError::EmptyRegistry
        );
    }
}
