//! The authority owner on whose behalf work is performed.
//!
//! A principal is not an agent, an agent profile, a model identity, or a
//! session. It owns or authorizes resources and policy.

use serde::{Deserialize, Serialize};

use crate::ids::PrincipalId;
use crate::time::Timestamp;

/// What kind of authority owner this is.
///
/// V1 primarily needs [`PrincipalKind::User`] and [`PrincipalKind::System`];
/// the others exist so that multi-user deployment is not precluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum PrincipalKind {
    /// A human operator.
    User,
    /// A group of operators.
    Team,
    /// A non-interactive automation identity.
    Service,
    /// The runtime itself, acting on no user's behalf.
    System,
}

/// Whether a principal may currently exercise authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PrincipalStatus {
    /// Authority may be exercised.
    Active,
    /// Authority is withheld without deleting history.
    Suspended,
}

/// An authority owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Principal {
    /// Stable identity.
    pub id: PrincipalId,
    /// What kind of owner this is.
    pub kind: PrincipalKind,
    /// Human-readable label. Never used for authorization.
    pub display_name: Option<String>,
    /// Reserved for future multi-tenant deployment.
    pub tenant_scope: Option<String>,
    /// Whether authority may currently be exercised.
    pub status: PrincipalStatus,
    /// When the principal was recorded.
    pub created_at: Timestamp,
}
