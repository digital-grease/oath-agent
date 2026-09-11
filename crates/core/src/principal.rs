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

/// The single local operator of a single-user installation.
///
/// A deployment with one person behind it has one `USER` principal, and every
/// session that person starts belongs to it. That invariant needs to be
/// enforceable, not merely intended: the host resolves the principal on one
/// connection and inserts it on another, so two creations racing on a fresh
/// database can both find nothing and both insert.
///
/// The identity is fixed rather than minted so the primary key enforces it.
/// A second insert collides, the losing transaction wrote nothing, and its retry
/// finds what the winner made. That works across *processes* as well as tasks,
/// which a lock in one of them would not (the embedded path).
///
/// **Not `display_name`.** The obvious alternative is a uniqueness constraint on
/// the name, and it would be wrong: `Principal::display_name` is optional and is
/// a human-readable label that is "never used for authorization". Making it
/// unique would turn presentation data into durable identity, forbid two people
/// from sharing a label if this ever serves more than one, and let a rename
/// change who a session belongs to.
///
/// This identity is well known and constant. Principals live inside one
/// database, so two installations holding the same value is not a collision.
/// Any other `USER` principal is minted normally; only the local singleton has
/// a name in code.
pub const LOCAL_USER: PrincipalId = PrincipalId::from_uuid(uuid::Uuid::from_u128(
    0x0197_a8f0_7a10_7000_8000_0000_0000_0001,
));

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
