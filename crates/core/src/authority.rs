//! Epistemic authority of a claim.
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
pub enum Authority {
    /// Unsupported conjecture.
    Speculation,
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

impl Authority {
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
        assert!(Authority::UserExplicit > Authority::ToolDirectObservation);
        assert!(Authority::ToolDirectObservation > Authority::AgentInference);
        assert!(Authority::AgentInference > Authority::SubagentInference);
        assert!(Authority::SubagentInference > Authority::Speculation);
    }

    #[test]
    fn observation_and_inference_are_disjoint() {
        for a in [
            Authority::Speculation,
            Authority::SubagentInference,
            Authority::AgentInference,
            Authority::MultiAgentInference,
            Authority::ExternalSource,
            Authority::AuthoritativeExternal,
            Authority::RepositoryDirect,
            Authority::TestReproduced,
            Authority::ToolDirectObservation,
            Authority::UserConfirmed,
            Authority::UserExplicit,
        ] {
            assert!(
                !(a.is_observational() && a.is_inferential()),
                "{a:?} must not be both observational and inferential"
            );
        }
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
