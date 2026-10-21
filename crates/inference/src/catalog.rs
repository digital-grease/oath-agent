//! What the router may choose from.
//!
//! The design keeps three identities apart — model, deployment, and route — and
//! this is where the first two are bound to the adapter that can actually reach
//! them.
//!
//! [`constraints_of`] reads what a deployment can do from its records, them.
//!
//! # Scope
//!
//! A registry, and nothing behind it. Discovery, probing, and verification,
//! health tracking and quota accounting, arrive together with the second
//! provider that makes them worth having. What exists now is the shape the
//! router selects over, so that selection is a real decision with recorded
//! candidates rather than "call the only adapter there is".

use std::sync::Arc;

use oath_core::ids::{DeploymentId, ModelId};
use oath_core::inference::{
    CapabilityClaim, DeploymentDescriptor, ModelConstraints, ModelDescriptor, ReasoningIntensity,
    capability,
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
    let reasoning = read(capability::REASONING)
        .and_then(|v| serde_json::from_value::<Vec<ReasoningIntensity>>(v.clone()).ok())
        .filter(|levels| !levels.is_empty())
        .unwrap_or_else(|| vec![ReasoningIntensity::Off]);
    ModelConstraints {
        context_limit: deployment
            .context_override
            .map_or(model.context_limit, |limit| limit.min(model.context_limit)),
        output_limit: model.output_limit,
        supported_modalities: model.modalities.clone(),
        supported_reasoning: reasoning,
        supports_tools: flag(capability::TOOLS).unwrap_or(false),
        supports_structured_output: flag(capability::STRUCTURED_OUTPUT).unwrap_or(false),
    }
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
}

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
        Self {
            model,
            deployment,
            adapter,
            quality: 100,
            credential_binding_id: None,
        }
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

/// Every deployment the host knows about.
#[derive(Debug, Clone, Default)]
pub struct ModelRegistry {
    deployments: Vec<RegisteredDeployment>,
}

impl ModelRegistry {
    /// A registry holding `deployments`.
    ///
    /// Order is preserved and is the tie-break the router falls back to, so a
    /// registry built the same way twice routes the same way twice.
    #[must_use]
    pub fn new(deployments: Vec<RegisteredDeployment>) -> Self {
        Self { deployments }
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
