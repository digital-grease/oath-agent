//! Epistemic authority of a claim: where its support comes from.
//!
//! Named `EvidenceAuthority` rather than `Authority` because there is a second,
//! unrelated authority in the domain. `context::ContextAuthority` orders
//! fragments against each other when their contents conflict; this orders how
//! well a claim is *supported*. A user instruction has the highest context
//! authority and no evidence authority at all, and a reproduced test result has
//! strong evidence authority and must not outrank the instruction. One type for
//! both would make each of those sentences unsayable, both depend on saying
//! them.
//!
//! The design fixes the illustrative ordering below and forbids treating a
//! model's numeric self-report as authoritative. The design requires the data
//! model to keep observation and inference distinct, evidence to be grouped by
//! *family* so that one agent repeating itself is not counted as corroboration.
//!
//! Exact numeric weights remain implementation policy and are deliberately
//! absent here.

use serde::{Deserialize, Serialize};

/// Where a claim's support comes from, ordered strongest-first in the baseline.
///
/// `Ord` follows the baseline ordering with the strongest authority *greatest*,
/// so `max` selects the better-supported of two sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceAuthority {
    /// Unsupported conjecture.
    Speculation,
    /// What a remote agent reported: an assertion of an agent this host
    /// does not run and cannot inspect. Above speculation, since an agent did
    /// work to produce it, and below every inference of this host's own agents,
    /// whose reasoning and evidence are in the ledger. Never observational,
    /// whatever the remote agent called its claim, and never proposed to memory
    /// directly.
    ExternalAgentAssertion,
    /// A child agent's reasoning.
    SubagentInference,
    /// This agent's reasoning.
    AgentInference,
    /// Independent agreement between agents that are not correlated.
    MultiAgentInference,
    /// A third-party source of unverified standing.
    ExternalSource,
    /// A source the operator has designated authoritative.
    AuthoritativeExternal,
    /// Read directly out of the repository.
    RepositoryDirect,
    /// Reproduced by running a test.
    TestReproduced,
    /// Directly observed by a tool.
    ToolDirectObservation,
    /// The user confirmed it when asked.
    UserConfirmed,
    /// The user stated it outright.
    UserExplicit,
}

impl EvidenceAuthority {
    /// Whether this authority is established by observation rather than reasoning.
    ///
    /// The design requires the distinction to survive in the data model: "cargo
    /// test exited 0" is observed; "the implementation is correct" is not.
    #[must_use]
    pub fn is_observational(self) -> bool {
        matches!(
            self,
            Self::UserExplicit
                | Self::UserConfirmed
                | Self::ToolDirectObservation
                | Self::TestReproduced
                | Self::RepositoryDirect
        )
    }

    /// Whether this authority is the product of model reasoning.
    ///
    /// Inferential claims are subject to shadow-first promotion and must not
    /// bypass curation.
    #[must_use]
    pub fn is_inferential(self) -> bool {
        matches!(
            self,
            Self::MultiAgentInference
                | Self::AgentInference
                | Self::SubagentInference
                | Self::Speculation
        )
    }
}

/// Groups evidence that is *not* independent.
///
/// Repeated statements by the same agent, or agreement among highly correlated
/// agents, must not count as independent corroboration. Evidence sharing a
/// family identifier corroborates once.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct EvidenceFamilyId(String);

// Hand-written so deserialization goes through the validating constructor; see
// the note on `oath_core::event::EventType`.
impl<'de> Deserialize<'de> for EvidenceFamilyId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

impl EvidenceFamilyId {
    /// Wrap a family discriminator.
    ///
    /// # Errors
    ///
    /// Returns [`crate::DomainError::Empty`] for an empty discriminator.
    pub fn new(value: impl Into<String>) -> crate::DomainResult<Self> {
        let value = value.into();
        if value.is_empty() {
            return Err(crate::DomainError::Empty {
                field: "evidence_family_id",
            });
        }
        Ok(Self(value))
    }

    /// The underlying discriminator.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_ordering_is_preserved() {
        assert!(EvidenceAuthority::UserExplicit > EvidenceAuthority::ToolDirectObservation);
        assert!(EvidenceAuthority::ToolDirectObservation > EvidenceAuthority::AgentInference);
        assert!(EvidenceAuthority::AgentInference > EvidenceAuthority::SubagentInference);
        assert!(EvidenceAuthority::SubagentInference > EvidenceAuthority::Speculation);
        // A remote agent's assertion sits above speculation and below every
        // inference of the host's own agents.
        assert!(EvidenceAuthority::SubagentInference > EvidenceAuthority::ExternalAgentAssertion);
        assert!(EvidenceAuthority::ExternalAgentAssertion > EvidenceAuthority::Speculation);
    }

    #[test]
    fn observation_and_inference_are_disjoint() {
        for a in [
            EvidenceAuthority::Speculation,
            EvidenceAuthority::ExternalAgentAssertion,
            EvidenceAuthority::SubagentInference,
            EvidenceAuthority::AgentInference,
            EvidenceAuthority::MultiAgentInference,
            EvidenceAuthority::ExternalSource,
            EvidenceAuthority::AuthoritativeExternal,
            EvidenceAuthority::RepositoryDirect,
            EvidenceAuthority::TestReproduced,
            EvidenceAuthority::ToolDirectObservation,
            EvidenceAuthority::UserConfirmed,
            EvidenceAuthority::UserExplicit,
        ] {
            assert!(
                !(a.is_observational() && a.is_inferential()),
                "{a:?} must not be both observational and inferential"
            );
        }
    }

    // A remote agent's assertion is never observational, and it is not this
    // host's reasoning either, so it is not curated as an inference would be:
    // it is not proposed to memory at all.
    #[test]
    fn a_remote_agents_assertion_is_neither_observed_nor_this_hosts_inference() {
        assert!(!EvidenceAuthority::ExternalAgentAssertion.is_observational());
        assert!(!EvidenceAuthority::ExternalAgentAssertion.is_inferential());
    }

    #[test]
    fn empty_evidence_family_is_rejected() {
        assert!(EvidenceFamilyId::new("").is_err());
        assert_eq!(
            EvidenceFamilyId::new("agent_a").unwrap().as_str(),
            "agent_a"
        );
    }
}
