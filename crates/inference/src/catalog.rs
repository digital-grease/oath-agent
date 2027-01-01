//! What the router may choose from.
//!
//! The design keeps three identities apart — model, deployment, and route — and
//! this is where the first two are bound to the adapter that can actually reach
//! them.
//!
//! [`constraints_of`] reads what a deployment can do from its records, them.
//!
//! # What is recorded, and what is observed
//!
//! Built a registry the router selects over; what it holds, each model and
//! deployment by name with its claims, and reads capabilities from those
//! records. A deployment's health is the host's observation of it
//! ([`crate::health`]), not a record, and probing and verification are
//! [`crate::probe`]'s. Quota accounting has no milestone yet.

use std::sync::Arc;

use oath_core::ids::{DeploymentId, ModelId};
use oath_core::inference::{
    CapabilityClaim, CostSource, DeploymentDescriptor, ModelConstraints, ModelDescriptor,
    PolicyTag, Pricing, ProviderKind, ReasoningIntensity, Usage, capability,
};

use crate::contract::ProviderAdapter;

/// What a deployment can do, as its records say.
///
/// Its window is its own where it declares a narrower one than its model's.
/// Each capability is read from the deployment's strongest claim, a
/// verification before a finding before a declaration, and then from its
/// model's; with neither it is taken as absent, and reasoning as `OFF` alone,
/// which sends nothing. A claim whose value is not of its capability's shape
/// is no claim, so a malformed one narrows rather than widens.
#[must_use]
pub fn constraints_of(
    model: &ModelDescriptor,
    deployment: &DeploymentDescriptor,
    deployment_claims: &[CapabilityClaim],
) -> ModelConstraints {
    fn strongest<'c>(claims: &'c [CapabilityClaim], name: &str) -> Option<&'c serde_json::Value> {
        claims
            .iter()
            .filter(|c| c.capability == name)
            .max_by_key(|c| c.source)
            .map(|c| &c.value)
    }
    let read = |name: &str| {
        strongest(deployment_claims, name).or_else(|| strongest(&model.capability_claims, name))
    };
    let flag = |name: &str| read(name).and_then(serde_json::Value::as_bool);
    // The levels claimed, within what the deployment's adapter can carry, so
    // that an unmappable level excludes the deployment at routing rather than
    // failing its call. The scripted model sends nothing, and takes whatever
    // level it is declared to.
    let reasoning = read(capability::REASONING)
        .and_then(|v| serde_json::from_value::<Vec<ReasoningIntensity>>(v.clone()).ok())
        .map(|mut levels| {
            if deployment.provider != ProviderKind::Scripted {
                let mappable = crate::probe::mappable_reasoning(deployment.provider);
                levels.retain(|level| mappable.contains(level));
            }
            levels
        })
        .filter(|levels| !levels.is_empty())
        .unwrap_or_else(|| vec![ReasoningIntensity::Off]);
    // A deployment a probe found not to read an image beside a tool's
    // result is not routed an image, whatever its model declares, nor a document one
    // found not to read one: a claim is not a verification.
    let mut modalities = model.modalities.clone();
    for (shown, modality) in [
        (
            capability::IMAGE_TOOL_RESULTS,
            oath_core::inference::Modality::Image,
        ),
        (
            capability::DOCUMENT_TOOL_RESULTS,
            oath_core::inference::Modality::Document,
        ),
    ] {
        if flag(shown) == Some(false) {
            modalities.retain(|declared| *declared != modality);
        }
    }
    ModelConstraints {
        context_limit: deployment
            .context_override
            .map_or(model.context_limit, |limit| limit.min(model.context_limit)),
        output_limit: model.output_limit,
        supported_modalities: modalities,
        supported_reasoning: reasoning,
        supports_tools: flag(capability::TOOLS).unwrap_or(false),
        supports_structured_output: flag(capability::STRUCTURED_OUTPUT).unwrap_or(false),
        // A whole number within the sides an image shown to a model may have,
        // or no claim, so a malformed one scales nothing.
        image_long_edge: read(capability::IMAGE_LONG_EDGE)
            .and_then(serde_json::Value::as_u64)
            .filter(|edge| (1..=u64::from(oath_core::image::MAX_VIEW_SIDE)).contains(edge))
            .and_then(|edge| u32::try_from(edge).ok()),
    }
}

/// What a token written to be kept longer costs where a deployment's price does
/// not say, in halves of its input price: the most either provider asks, two and
/// a half times.
const LASTING_WRITE: u64 = 5;

/// `usage` with its cost, from the deployment's configured prices where its
/// provider reported none.
///
/// A provider's own figure wins and is marked as the provider's. Only counts
/// the provider reported are priced: an estimate charges nothing. Cached
/// input and cache writes take their own price where configured and the
/// input price where not; reasoning tokens, which `Usage` holds only where
/// billed apart from output, are charged only where priced apart. A call with a
/// long prompt takes its provider's prices for one, and one served another way
/// than the price is for, its part of it. A part of a micro-unit is charged as a
/// whole one, so a ceiling is never passed by rounding.
#[must_use]
pub fn priced(mut usage: Usage, pricing: Option<&Pricing>) -> Usage {
    if usage.cost_micros.is_some() {
        usage.cost_source.get_or_insert(CostSource::Provider);
        return usage;
    }
    let Some(pricing) = pricing.filter(|_| usage.provider_reported) else {
        return usage;
    };
    let pricing = pricing.of_prompt(usage.sent_input_tokens());
    let tokens = |count: Option<u64>, price: Option<u64>, otherwise: u64| {
        u128::from(count.unwrap_or(0)) * u128::from(price.unwrap_or(otherwise))
    };
    let lasting = usage.lasting_cache_write_tokens.unwrap_or(0);
    let total = u128::from(usage.input_tokens) * u128::from(pricing.input_micros_per_mtok)
        + u128::from(usage.output_tokens) * u128::from(pricing.output_micros_per_mtok)
        + tokens(
            usage.cached_input_tokens,
            pricing.cached_input_micros_per_mtok,
            pricing.input_micros_per_mtok,
        )
        + tokens(
            usage
                .cache_write_tokens
                .map(|all| all.saturating_sub(lasting)),
            pricing.cache_write_micros_per_mtok,
            pricing.input_micros_per_mtok,
        )
        + tokens(
            Some(lasting),
            pricing.lasting_cache_write_micros_per_mtok,
            LASTING_WRITE.saturating_mul(pricing.input_micros_per_mtok) / 2,
        )
        + tokens(usage.reasoning_tokens, pricing.reasoning_micros_per_mtok, 0);
    let total = total * u128::from(usage.price_percent.unwrap_or(100));
    let tokens = u64::try_from(total.div_ceil(100_000_000)).unwrap_or(u64::MAX);
    let sound = pricing.of_sound(usage.sound_millis.unwrap_or(0));
    let searches = pricing.of_searches(usage.searches.unwrap_or(0));
    usage.cost_micros = Some(tokens.saturating_add(sound).saturating_add(searches));
    usage.cost_source = Some(CostSource::Price);
    usage
}

/// One model, served one way, reachable through one adapter.
#[derive(Debug, Clone)]
pub struct RegisteredDeployment {
    /// The reasoning system.
    pub model: ModelDescriptor,
    /// Where and how it is served.
    pub deployment: DeploymentDescriptor,
    /// The adapter that talks to it.
    pub adapter: Arc<dyn ProviderAdapter>,
    /// A static quality score.
    ///
    /// The design asks the initial router for a "static quality score table" and
    /// nothing learned. This is that table's one column: a host-configured
    /// integer, higher meaning preferred, with no claim to be a measurement. The
    /// design keeps routing deterministic policy, learned routing from
    /// overriding hard policy — neither is at risk from a number a human wrote
    /// down.
    pub quality: u32,
    /// The credential binding its calls use, recorded on every route decision
    /// that selects it. `None` for a deployment that needs no credential, such
    /// as the scripted model.
    pub credential_binding_id: Option<oath_core::ids::CredentialBindingId>,
    /// The deployment's own slots, where it has any: as many calls as it
    /// serves at once, beside the host's. Its declared `slots`, or one for a
    /// deployment on this host's network, which is commonly one server serving
    /// one call at a time; none for any other.
    pub slots: Option<Arc<tokio::sync::Semaphore>>,
    /// The signed-in account whose ChatGPT plan serves it, if it is served
    /// on a plan rather than per token: the host's own knowledge, from its
    /// binding, and not a field of its record.
    pub plan_account: Option<String>,
    /// Whether its credential is got again as it runs out, so one refused may
    /// be put right with no restart.
    pub renewed_credential: bool,
    /// The credential it is reached with, where it takes one.
    pub reached_by: Option<ReachedBy>,
}

/// The credential a deployment is reached with.
#[derive(Debug, Clone)]
pub struct ReachedBy {
    /// Its binding's name.
    pub binding: String,
    /// What kind it is.
    pub kind: crate::credential::CredentialKind,
    /// How what is there of it is read; none where that is asked for as a call is made.
    pub now: Option<crate::health::CredentialNow>,
}

/// How many calls a deployment on this host's network serves at once when it
/// declares no `slots`. **Provisional**, "a local one defaulting to one": a
/// single local server answers one call at a time, and a second sent meanwhile
/// only waits there, holding a host slot.
pub const LOCAL_SLOTS: u32 = 1;

impl RegisteredDeployment {
    /// A deployment with the default quality score.
    ///
    /// **Provisional**, the score. The initial router for a static quality table
    /// and names no numbers, so 100 is a midpoint a host can score above or
    /// below rather than a measurement of anything. With one deployment
    /// registered it decides nothing; it starts mattering when there are two.
    #[must_use]
    pub fn new(
        model: ModelDescriptor,
        deployment: DeploymentDescriptor,
        adapter: Arc<dyn ProviderAdapter>,
    ) -> Self {
        let local = deployment
            .policy_tags
            .iter()
            .any(|t| matches!(t, PolicyTag::Local | PolicyTag::Lan));
        let slots = deployment
            .slots
            .or_else(|| local.then_some(LOCAL_SLOTS))
            .map(|n| Arc::new(tokio::sync::Semaphore::new(n as usize)));
        Self {
            model,
            deployment,
            adapter,
            quality: 100,
            credential_binding_id: None,
            slots,
            plan_account: None,
            renewed_credential: false,
            reached_by: None,
        }
    }

    /// Say what it is reached with, so that one refused is held against it only until another is there.
    #[must_use]
    pub fn reached_by(mut self, by: ReachedBy) -> Self {
        self.reached_by = Some(by);
        self
    }

    /// Mark it served on `account`'s ChatGPT plan.
    #[must_use]
    pub fn on_plan(mut self, account: impl Into<String>) -> Self {
        self.plan_account = Some(account.into());
        self
    }

    /// Mark its credential one that is got again as it runs out: a cloud
    /// identity's.
    #[must_use]
    pub const fn with_renewed_credential(mut self) -> Self {
        self.renewed_credential = true;
        self
    }

    /// Whether a call to it is billed per token: neither on a plan, nor
    /// free, a free one being scripted, unpriced on this host's network
    /// (`local`), or priced at nothing. One with no price beyond this host's
    /// network is billed, at a price unknown.
    #[must_use]
    pub fn billed_per_token(&self, local: bool) -> bool {
        if self.plan_account.is_some() {
            return false;
        }
        match &self.deployment.pricing {
            Some(p) => {
                p.input_micros_per_mtok > 0
                    || p.output_micros_per_mtok > 0
                    || p.cached_input_micros_per_mtok.is_some_and(|m| m > 0)
                    || p.cache_write_micros_per_mtok.is_some_and(|m| m > 0)
                    || p.reasoning_micros_per_mtok.is_some_and(|m| m > 0)
            }
            None => {
                self.deployment.provider != oath_core::inference::ProviderKind::Scripted && !local
            }
        }
    }

    /// One of the deployment's own slots, waited for, where it has any; held
    /// for one call and no longer.
    pub async fn slot(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let slots = Arc::clone(self.slots.as_ref()?);
        slots.acquire_owned().await.ok()
    }

    /// Record the credential binding this deployment's calls use.
    #[must_use]
    pub const fn with_credential_binding(
        mut self,
        binding: oath_core::ids::CredentialBindingId,
    ) -> Self {
        self.credential_binding_id = Some(binding);
        self
    }

    /// Set the static quality score.
    #[must_use]
    pub const fn with_quality(mut self, quality: u32) -> Self {
        self.quality = quality;
        self
    }

    /// The deployment's identity.
    #[must_use]
    pub const fn id(&self) -> DeploymentId {
        self.deployment.id
    }

    /// The model's identity.
    #[must_use]
    pub const fn model_id(&self) -> ModelId {
        self.model.id
    }
}

/// Every deployment the host knows about, and what it prefers among them.
#[derive(Debug, Clone, Default)]
pub struct ModelRegistry {
    deployments: Vec<RegisteredDeployment>,
    preferences: crate::routing::RoutingPreferences,
    minimum_quality: Vec<oath_core::inference::WorkloadScore>,
    after_refusal: std::collections::BTreeMap<String, String>,
    digest: String,
}

/// The score `scores` give `workload`: its own or, for a worker's with none, the
/// conversation's.
pub(crate) fn score_for(
    scores: &[oath_core::inference::WorkloadScore],
    workload: oath_core::inference::WorkloadClass,
) -> Option<u32> {
    use oath_core::inference::WorkloadClass as W;
    let of = |class: W| {
        scores
            .iter()
            .find(|score| score.workload_class == class)
            .map(|score| score.score)
    };
    of(workload).or_else(|| {
        (workload == W::AgentSubtask)
            .then(|| of(W::AgentForeground))
            .flatten()
    })
}

impl ModelRegistry {
    /// A registry holding `deployments`.
    ///
    /// Order is preserved and is the tie-break the router falls back to, so a
    /// registry built the same way twice routes the same way twice.
    #[must_use]
    pub fn new(deployments: Vec<RegisteredDeployment>) -> Self {
        Self {
            deployments,
            preferences: crate::routing::RoutingPreferences::default(),
            minimum_quality: Vec::new(),
            after_refusal: std::collections::BTreeMap::new(),
            digest: String::new(),
        }
    }

    /// Prefer among candidates as `preferences` say.
    #[must_use]
    pub const fn with_preferences(
        mut self,
        preferences: crate::routing::RoutingPreferences,
    ) -> Self {
        self.preferences = preferences;
        self
    }

    /// Fall back below `minimums`' qualities only at fifth step.
    #[must_use]
    pub fn with_minimum_quality(
        mut self,
        minimums: Vec<oath_core::inference::WorkloadScore>,
    ) -> Self {
        self.minimum_quality = minimums;
        self
    }

    /// Let each model of `named`, by its configured name, have the other
    /// answer in its place where it declines.
    #[must_use]
    pub fn with_after_refusal(mut self, named: std::collections::BTreeMap<String, String>) -> Self {
        self.after_refusal = named;
        self
    }

    /// The model its person named to answer where `model` declines, if they
    /// named one.
    #[must_use]
    pub fn after_refusal(&self, model: &str) -> Option<&str> {
        self.after_refusal.get(model).map(String::as_str)
    }

    /// The configured minimum quality for `workload`, if one is configured; a
    /// worker's is the conversation's where it has none of its own.
    #[must_use]
    pub fn minimum_quality(&self, workload: oath_core::inference::WorkloadClass) -> Option<u32> {
        score_for(&self.minimum_quality, workload)
    }

    /// Name the configuration it was built from by `digest`, which every
    /// route decision's `policy_version` covers.
    #[must_use]
    pub fn with_digest(mut self, digest: impl Into<String>) -> Self {
        self.digest = digest.into();
        self
    }

    /// What it prefers among candidates.
    #[must_use]
    pub const fn preferences(&self) -> crate::routing::RoutingPreferences {
        self.preferences
    }

    /// The digest of the configuration it was built from; empty when
    /// nothing named one.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Add a deployment.
    #[must_use]
    pub fn with(mut self, deployment: RegisteredDeployment) -> Self {
        self.deployments.push(deployment);
        self
    }

    /// Every deployment, in registration order.
    #[must_use]
    pub fn deployments(&self) -> &[RegisteredDeployment] {
        &self.deployments
    }

    /// Whether the registry is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.deployments.is_empty()
    }

    /// Look one up by identity.
    #[must_use]
    pub fn get(&self, deployment_id: DeploymentId) -> Option<&RegisteredDeployment> {
        self.deployments
            .iter()
            .find(|candidate| candidate.id() == deployment_id)
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::scripted::ScriptedModel;

    fn deployment(quality: u32) -> RegisteredDeployment {
        let model_id = ModelId::generate();
        RegisteredDeployment::new(
            ModelDescriptor {
                id: model_id,
                name: "scripted".into(),
                family: "scripted".into(),
                version: "1".into(),
                provider_agnostic_name: None,
                modalities: vec![oath_core::inference::Modality::Text],
                context_limit: 128_000,
                output_limit: 8_192,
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
            Arc::new(ScriptedModel::new(Vec::new())),
        )
        .with_quality(quality)
    }

    // A deployment's own slots are what it declares, or one for one on this
    // host's network, and none for any other; a call holds one, and the next
    // waits for it.
    #[tokio::test]
    async fn a_local_deployment_serves_one_call_at_a_time_unless_it_declares_more() {
        use oath_core::inference::PolicyTag;
        let placed = |tags: Vec<PolicyTag>, slots: Option<u32>| {
            let mut entry = deployment(100);
            entry.deployment.policy_tags = tags;
            entry.deployment.slots = slots;
            RegisteredDeployment::new(entry.model, entry.deployment, entry.adapter)
        };
        let local = placed(vec![PolicyTag::Lan], None);
        let declared = placed(vec![PolicyTag::Local], Some(3));
        let cloud = placed(vec![PolicyTag::Cloud], None);
        assert_eq!(local.slots.as_ref().map(|s| s.available_permits()), Some(1));
        assert_eq!(
            declared.slots.as_ref().map(|s| s.available_permits()),
            Some(3)
        );
        assert!(cloud.slots.is_none() && cloud.slot().await.is_none());

        let held = local.slot().await.expect("a slot");
        let waiting = local.slot();
        tokio::pin!(waiting);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut waiting)
                .await
                .is_err(),
            "the second call waits"
        );
        drop(held);
        assert!(
            waiting.await.is_some(),
            "and is served once the first is done"
        );
    }

    fn claim(
        subject: oath_core::inference::ClaimSubject,
        name: &str,
        value: serde_json::Value,
        source: oath_core::inference::CapabilityClaimSource,
    ) -> CapabilityClaim {
        CapabilityClaim {
            subject,
            capability: name.into(),
            value,
            source,
            observed_at: oath_core::time::Timestamp::UNIX_EPOCH,
            test_version: (source == oath_core::inference::CapabilityClaimSource::Verified)
                .then(|| "contracts-1".into()),
        }
    }

    // A minute of sound costs what its provider asks for one, a part of a micro-unit
    // charged whole, beside any token; and a call is admitted at it before it is made.
    #[test]
    fn sound_is_priced_by_the_minute() {
        let pricing = Pricing {
            effective_from: oath_core::time::Timestamp::UNIX_EPOCH,
            input_micros_per_mtok: 0,
            output_micros_per_mtok: 0,
            cached_input_micros_per_mtok: None,
            cache_write_micros_per_mtok: None,
            lasting_cache_write_micros_per_mtok: None,
            reasoning_micros_per_mtok: None,
            sound_minute_micros: Some(4_500),
            long: None,
            search_thousand_micros: None,
        };
        let heard = |millis| Usage {
            input_tokens: 500,
            sound_millis: Some(millis),
            provider_reported: true,
            ..Usage::default()
        };
        for (millis, cost) in [(60_000, 4_500), (90_000, 6_750), (1, 1), (0, 0)] {
            let usage = priced(heard(millis), Some(&pricing));
            assert_eq!(usage.cost_micros, Some(cost), "{millis}");
        }
        let admitted = oath_core::inference::AdmittedSpend::at(500, 10, Some(&pricing))
            .with_sound(90_000, Some(&pricing));
        assert_eq!(admitted.cost_micros, Some(6_750));
        let unpriced = oath_core::inference::AdmittedSpend::at(500, 10, None);
        assert_eq!(unpriced.with_sound(90_000, None).cost_micros, None);
    }

    // A deployment's claim is read before its model's, and the strongest of its
    // claims wins.
    #[test]
    fn a_deployments_strongest_claim_is_read_before_its_models() {
        use oath_core::inference::{CapabilityClaimSource as Source, ClaimSubject};
        let mut entry = deployment(100);
        let of_model = ClaimSubject::Model {
            model_id: entry.model.id,
        };
        let of_deployment = ClaimSubject::Deployment {
            deployment_id: entry.deployment.id,
        };
        entry.model.capability_claims = vec![
            claim(of_model, capability::TOOLS, true.into(), Source::Declared),
            claim(
                of_model,
                capability::STRUCTURED_OUTPUT,
                true.into(),
                Source::Declared,
            ),
            claim(
                of_model,
                capability::REASONING,
                serde_json::json!(["OFF", "HIGH"]),
                Source::Declared,
            ),
        ];
        entry.deployment.context_override = Some(32_000);
        let found = [
            claim(
                of_deployment,
                capability::TOOLS,
                true.into(),
                Source::Declared,
            ),
            claim(
                of_deployment,
                capability::TOOLS,
                false.into(),
                Source::Verified,
            ),
        ];
        let constraints = constraints_of(&entry.model, &entry.deployment, &found);
        assert!(!constraints.supports_tools, "the verification wins");
        assert!(
            constraints.supports_structured_output,
            "the model's, unshadowed"
        );
        assert_eq!(
            constraints.supported_reasoning,
            [ReasoningIntensity::Off, ReasoningIntensity::High]
        );
        assert_eq!(constraints.context_limit, 32_000);
    }

    // A probe that found a deployment does not read an image beside a tool's
    // result narrows `IMAGE` out of what it is routed for, its model's
    // declaration notwithstanding; a finding that it does adds nothing a
    // declaration did not.
    #[test]
    fn a_deployment_found_not_to_read_an_image_is_not_routed_one() {
        use oath_core::inference::{CapabilityClaimSource as Source, ClaimSubject, Modality};
        let mut entry = deployment(100);
        entry.model.modalities = vec![Modality::Text, Modality::Image];
        let of_deployment = ClaimSubject::Deployment {
            deployment_id: entry.deployment.id,
        };
        let declared = constraints_of(&entry.model, &entry.deployment, &[]);
        assert!(declared.supported_modalities.contains(&Modality::Image));
        let absent = [claim(
            of_deployment,
            capability::IMAGE_TOOL_RESULTS,
            false.into(),
            Source::Discovered,
        )];
        let found = constraints_of(&entry.model, &entry.deployment, &absent);
        assert_eq!(found.supported_modalities, [Modality::Text]);
        entry.model.modalities = vec![Modality::Text];
        let verified = [claim(
            of_deployment,
            capability::IMAGE_TOOL_RESULTS,
            true.into(),
            Source::Verified,
        )];
        assert_eq!(
            constraints_of(&entry.model, &entry.deployment, &verified).supported_modalities,
            [Modality::Text]
        );
    }

    // A model's declared native edge is its deployment's, a whole number within
    // the sides an image may have; a claim of another shape scales nothing.
    #[test]
    fn a_declared_image_long_edge_reaches_the_constraints_and_a_malformed_one_does_not() {
        use oath_core::inference::{CapabilityClaimSource as Source, ClaimSubject};
        let mut entry = deployment(100);
        let of_model = ClaimSubject::Model {
            model_id: entry.model.id,
        };
        assert_eq!(
            constraints_of(&entry.model, &entry.deployment, &[]).image_long_edge,
            None
        );
        for (value, edge) in [
            (serde_json::json!(2_576), Some(2_576)),
            (serde_json::json!(8_000), Some(8_000)),
            (serde_json::json!(0), None),
            (serde_json::json!(8_001), None),
            (serde_json::json!("2576"), None),
        ] {
            entry.model.capability_claims = vec![claim(
                of_model,
                capability::IMAGE_LONG_EDGE,
                value.clone(),
                Source::Declared,
            )];
            assert_eq!(
                constraints_of(&entry.model, &entry.deployment, &[]).image_long_edge,
                edge,
                "{value}"
            );
        }
    }

    // A level the deployment's adapter cannot carry is not advertised, whatever
    // is declared, so the router excludes the deployment for it rather than its
    // call failing; the scripted model takes whatever it is declared to.
    #[test]
    fn a_declared_level_its_adapter_cannot_carry_is_not_advertised() {
        use oath_core::inference::{CapabilityClaimSource as Source, ClaimSubject};
        let mut entry = deployment(100);
        let of_model = ClaimSubject::Model {
            model_id: entry.model.id,
        };
        entry.model.capability_claims = vec![claim(
            of_model,
            capability::REASONING,
            serde_json::json!(["MINIMAL", "LOW", "MAX"]),
            Source::Declared,
        )];
        let scripted = constraints_of(&entry.model, &entry.deployment, &[]);
        assert_eq!(scripted.supported_reasoning.len(), 3);
        // The Messages API has every level but `MINIMAL`.
        entry.deployment.provider = ProviderKind::Anthropic;
        assert_eq!(
            constraints_of(&entry.model, &entry.deployment, &[]).supported_reasoning,
            [ReasoningIntensity::Low, ReasoningIntensity::Max]
        );
        entry.model.capability_claims = vec![claim(
            of_model,
            capability::REASONING,
            serde_json::json!(["MINIMAL"]),
            Source::Declared,
        )];
        assert_eq!(
            constraints_of(&entry.model, &entry.deployment, &[]).supported_reasoning,
            [ReasoningIntensity::Off],
            "nothing it can carry is nothing sent"
        );
    }

    // Silence claims nothing, and a malformed claim is no claim.
    #[test]
    fn silence_or_a_malformed_claim_narrows_to_nothing() {
        use oath_core::inference::{CapabilityClaimSource as Source, ClaimSubject};
        let mut entry = deployment(100);
        let constraints = constraints_of(&entry.model, &entry.deployment, &[]);
        assert!(!constraints.supports_tools);
        assert!(!constraints.supports_structured_output);
        assert_eq!(constraints.supported_reasoning, [ReasoningIntensity::Off]);
        let of_model = ClaimSubject::Model {
            model_id: entry.model.id,
        };
        entry.model.capability_claims = vec![
            claim(of_model, capability::TOOLS, "yes".into(), Source::Declared),
            claim(
                of_model,
                capability::REASONING,
                serde_json::json!(["SOME"]),
                Source::Declared,
            ),
        ];
        let constraints = constraints_of(&entry.model, &entry.deployment, &[]);
        assert!(!constraints.supports_tools);
        assert_eq!(constraints.supported_reasoning, [ReasoningIntensity::Off]);
    }

    fn price() -> Pricing {
        Pricing {
            effective_from: oath_core::time::Timestamp::UNIX_EPOCH,
            input_micros_per_mtok: 3_000_000,
            output_micros_per_mtok: 15_000_000,
            cached_input_micros_per_mtok: Some(300_000),
            cache_write_micros_per_mtok: None,
            lasting_cache_write_micros_per_mtok: None,
            reasoning_micros_per_mtok: None,
            sound_minute_micros: None,
            long: None,
            search_thousand_micros: None,
        }
    }

    // A call past its deployment's long-prompt length costs those prices, every
    // token of it, its cached input counted in the length; and one served
    // another way than the price is for costs its part of it.
    #[test]
    fn a_long_prompt_and_another_tier_are_priced_as_they_are_charged() {
        let mut pricing = price();
        pricing.long = Some(oath_core::inference::LongPricing {
            over_input_tokens: 1_000,
            input_micros_per_mtok: 6_000_000,
            output_micros_per_mtok: 30_000_000,
            cached_input_micros_per_mtok: Some(600_000),
            cache_write_micros_per_mtok: None,
            lasting_cache_write_micros_per_mtok: None,
        });
        let usage = |input, cached, percent| Usage {
            input_tokens: input,
            output_tokens: 10,
            cached_input_tokens: Some(cached),
            price_percent: percent,
            provider_reported: true,
            ..Usage::default()
        };
        let short = priced_with(usage(100, 900, None), &pricing);
        assert_eq!(short, priced_with(usage(100, 900, None), &price()));
        // 101 at 6, 900 at 0.6 and 10 at 30.
        assert_eq!(priced_with(usage(101, 900, None), &pricing), Some(1_446));
        assert_eq!(
            priced_with(usage(101, 900, Some(200)), &pricing),
            Some(2_892)
        );
        assert_eq!(priced_with(usage(101, 900, Some(50)), &pricing), Some(723));
        // A write kept longer is dearer, at its own price or the most any asks.
        let writes = |lasting| Usage {
            cache_write_tokens: Some(100),
            lasting_cache_write_tokens: lasting,
            ..usage(0, 0, None)
        };
        assert_eq!(priced_with(writes(None), &price()), Some(450));
        assert_eq!(priced_with(writes(Some(100)), &price()), Some(900));
        let mut declared = price();
        declared.lasting_cache_write_micros_per_mtok = Some(6_000_000);
        assert_eq!(priced_with(writes(Some(40)), &declared), Some(570));
        // Admitted the same way, before the call.
        let admitted =
            |input| oath_core::inference::AdmittedSpend::at(input, 10, Some(&pricing)).cost_micros;
        assert!(admitted(1_001).unwrap() > admitted(1_000).unwrap() * 3 / 2);
    }

    // A reported usage is charged at the configured price, each token class at
    // its own, and says so.
    #[test]
    fn a_reported_usage_is_priced_and_says_where_its_cost_came_from() {
        let usage = Usage {
            input_tokens: 1_000,
            output_tokens: 100,
            cached_input_tokens: Some(2_000),
            cache_write_tokens: Some(10),
            reasoning_tokens: Some(50),
            provider_reported: true,
            ..Usage::default()
        };
        let priced = priced(usage, Some(&price()));
        // 3000 + 1500 + 600 + 30, reasoning unpriced apart.
        assert_eq!(priced.cost_micros, Some(5_130));
        assert_eq!(priced.cost_source, Some(CostSource::Price));
        let mut dearer = price();
        dearer.reasoning_micros_per_mtok = Some(20_000_000);
        assert_eq!(priced_with(usage, &dearer), Some(6_130));
    }

    fn priced_with(usage: Usage, pricing: &Pricing) -> Option<u64> {
        priced(usage, Some(pricing)).cost_micros
    }

    // A provider's own figure wins, an estimate charges nothing, and an
    // unpriced deployment's cost stays unknown.
    #[test]
    fn a_providers_figure_wins_and_an_estimate_or_no_price_charges_nothing() {
        let reported = Usage {
            input_tokens: 1,
            cost_micros: Some(7),
            provider_reported: true,
            ..Usage::default()
        };
        let kept = priced(reported, Some(&price()));
        assert_eq!(kept.cost_micros, Some(7));
        assert_eq!(kept.cost_source, Some(CostSource::Provider));
        let estimated = Usage {
            input_tokens: 1_000,
            ..Usage::default()
        };
        assert_eq!(priced(estimated, Some(&price())).cost_micros, None);
        let unpriced = Usage {
            input_tokens: 1_000,
            provider_reported: true,
            ..Usage::default()
        };
        assert_eq!(priced(unpriced, None), unpriced);
        // A part of a micro-unit is charged whole.
        let one = Usage {
            input_tokens: 1,
            provider_reported: true,
            ..Usage::default()
        };
        assert_eq!(priced(one, Some(&price())).cost_micros, Some(3));
    }

    #[test]
    fn a_registry_finds_a_deployment_by_identity() {
        let first = deployment(100);
        let second = deployment(50);
        let wanted = second.id();
        let registry = ModelRegistry::new(vec![first, second]);
        assert_eq!(
            registry.get(wanted).map(RegisteredDeployment::id),
            Some(wanted)
        );
        assert!(registry.get(DeploymentId::generate()).is_none());
    }

    #[test]
    fn registration_order_is_preserved() {
        // It is the router's final tie-break, so it has to be stable.
        let ids: Vec<DeploymentId> = (0..4).map(|_| DeploymentId::generate()).collect();
        let mut registry = ModelRegistry::default();
        for id in &ids {
            let mut entry = deployment(100);
            entry.deployment.id = *id;
            registry = registry.with(entry);
        }
        let observed: Vec<DeploymentId> = registry
            .deployments()
            .iter()
            .map(RegisteredDeployment::id)
            .collect();
        assert_eq!(observed, ids);
    }

    #[test]
    fn an_empty_registry_is_visible_as_empty() {
        assert!(ModelRegistry::default().is_empty());
    }
}
