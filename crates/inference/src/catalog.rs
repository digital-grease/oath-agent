//! What the router may choose from.
//!
//! The design keeps three identities apart — model, deployment, and route — and
//! this is where the first two are bound to the adapter that can actually reach
//! them.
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
use oath_core::inference::{DeploymentDescriptor, ModelDescriptor};

use crate::contract::ProviderAdapter;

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
