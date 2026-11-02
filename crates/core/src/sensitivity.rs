//! Data sensitivity classification.
//!
//! The design requires events to classify sensitivity, artifacts to inherit and
//! possibly upgrade it. Sensitivity affects export, tracing, and retention; it
//! is not an authorization mechanism.

use serde::{Deserialize, Serialize};

/// How carefully a record's content must be handled.
///
/// Ordered from least to most restrictive; `Ord` follows that ordering so that
/// "inherit the stricter of two classifications" is `max`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Sensitivity {
    /// Safe to emit to external telemetry verbatim.
    PublicMetadata,
    /// Ordinary runtime content. The default.
    #[default]
    Normal,
    /// User or workspace content that should not leave the host by default.
    Sensitive,
    /// May contain or reveal credential material.
    SecretAdjacent,
}

impl Sensitivity {
    /// The stricter of two classifications.
    ///
    /// Derived records must never be *less* sensitive than their source
    /// (artifact store).
    #[must_use]
    pub fn inherit(self, other: Self) -> Self {
        self.max(other)
    }

    /// Its name, as its wire form spells it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PublicMetadata => "PUBLIC_METADATA",
            Self::Normal => "NORMAL",
            Self::Sensitive => "SENSITIVE",
            Self::SecretAdjacent => "SECRET_ADJACENT",
        }
    }
}

/// How long a record is retained before ordinary garbage collection may remove it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RetentionClass {
    /// Never collected automatically; removal requires explicit user deletion.
    Pinned,
    /// Retained indefinitely under ordinary policy.
    Durable,
    /// Retained under the default retention window.
    #[default]
    Standard,
    /// Short-lived working data.
    Ephemeral,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inheriting_never_downgrades() {
        assert_eq!(
            Sensitivity::Normal.inherit(Sensitivity::SecretAdjacent),
            Sensitivity::SecretAdjacent
        );
        assert_eq!(
            Sensitivity::SecretAdjacent.inherit(Sensitivity::PublicMetadata),
            Sensitivity::SecretAdjacent
        );
    }

    #[test]
    fn each_name_is_its_wire_form() {
        for sensitivity in [
            Sensitivity::PublicMetadata,
            Sensitivity::Normal,
            Sensitivity::Sensitive,
            Sensitivity::SecretAdjacent,
        ] {
            assert_eq!(
                serde_json::to_value(sensitivity).unwrap(),
                sensitivity.name()
            );
        }
    }

    #[test]
    fn wire_form_is_stable() {
        let json = serde_json::to_string(&Sensitivity::SecretAdjacent).unwrap();
        assert_eq!(json, "\"SECRET_ADJACENT\"");
        assert_eq!(
            serde_json::from_str::<Sensitivity>(&json).unwrap(),
            Sensitivity::SecretAdjacent
        );
    }
}
