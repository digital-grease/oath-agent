//! The operation lifecycle.
//!
//! A request is not proof that an effect occurred. The runtime does not promise exactly-once
//! external side effects it cannot control transactionally.
//!
//! [`OperationStatus::Unknown`] represents an externally ambiguous outcome and **must not be
//! blindly retried**. That rule is enforced in the type system here:
//! [`RecoveryStrategy::action_for`] returns [`RecoveryAction::RequireReconciliation`] for an
//! unknown non-idempotent operation, and there is no way to ask for a retry instead.

use serde::{Deserialize, Serialize};

use crate::ids::{AgentId, ArtifactId, OperationId, PrincipalId, TaskId};
use crate::time::Timestamp;

/// Lifecycle of an effectful host action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OperationStatus {
    /// The effect has been asked for.
    Requested,
    /// Authority has been established.
    Authorized,
    /// The effect is under way.
    Started,
    /// The effect definitely happened.
    Completed,
    /// The effect definitely did not happen.
    Failed,
    /// The effect was stopped before it happened.
    Cancelled,
    /// The runtime cannot determine whether the effect happened.
    ///
    /// This is the point of the whole state machine. It is not a failure and it
    /// is not a success, and it must not be collapsed into either.
    Unknown,
}

impl OperationStatus {
    /// Whether the outcome is settled one way or the other.
    #[must_use]
    pub const fn is_settled(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }

    /// Whether the outcome is ambiguous and needs reconciliation.
    #[must_use]
    pub const fn is_ambiguous(self) -> bool {
        matches!(self, Self::Unknown)
    }
}

/// A person's settlement of an [`OperationStatus::Unknown`] operation.
///
/// Closed. Only a person sets one: no model inference becomes the canonical
/// fact that an effect happened. It moves the operation to
/// [`OperationStatus::Completed`] or [`OperationStatus::Failed`], the one move
/// out of `UNKNOWN` there is, and its presence keeps that the operation was
/// `UNKNOWN` first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OperationResolution {
    /// The person says the effect happened.
    Happened,
    /// The person says the effect did not happen.
    DidNotHappen,
}

impl OperationResolution {
    /// The status a resolution settles an `UNKNOWN` operation to.
    #[must_use]
    pub const fn status(self) -> OperationStatus {
        match self {
            Self::Happened => OperationStatus::Completed,
            Self::DidNotHappen => OperationStatus::Failed,
        }
    }
}

/// How an interrupted operation may be recovered.
///
/// Closed: nine cases. Which tool takes which is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum RecoveryStrategy {
    /// A read with no side effect. Safe to retry.
    SafeRetry,
    /// A pure computation. Safe to retry.
    Recompute,
    /// A staged local mutation. Reconcile against the journal and hashes.
    JournalReconcile,
    /// An external API that accepts an idempotency key. Retry with the same key.
    IdempotentRetry,
    /// An external action whose outcome can be queried. Reconcile first.
    QueryThenReconcile,
    /// A non-idempotent external effect with no way to query the outcome.
    NonIdempotentAmbiguous,
    /// A model invocation. An interruption starts a new invocation.
    NewInvocation,
    /// A child agent. Reconcile against the agent registry.
    ReconcileAgentRegistry,
    /// A supervised process. Reconcile against the process supervisor.
    ReconcileSupervisor,
}

/// What recovery may do with an interrupted operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RecoveryAction {
    /// Nothing to do; the outcome is already settled.
    NoAction,
    /// Perform the operation again.
    Retry,
    /// Ask the external system or journal what happened before deciding.
    Reconcile,
    /// Neither retry nor assume; surface the ambiguity for explicit handling.
    RequireReconciliation,
}

impl RecoveryStrategy {
    /// What recovery may do, given how the operation was left.
    ///
    /// An ambiguous non-idempotent effect never yields
    /// [`RecoveryAction::Retry`].
    #[must_use]
    pub const fn action_for(self, status: OperationStatus) -> RecoveryAction {
        if status.is_settled() {
            return RecoveryAction::NoAction;
        }
        match self {
            Self::SafeRetry | Self::Recompute | Self::NewInvocation => RecoveryAction::Retry,
            Self::IdempotentRetry => {
                // Only safe because the idempotency key makes a duplicate
                // request a no-op at the external system.
                RecoveryAction::Retry
            }
            Self::JournalReconcile
            | Self::QueryThenReconcile
            | Self::ReconcileAgentRegistry
            | Self::ReconcileSupervisor => RecoveryAction::Reconcile,
            Self::NonIdempotentAmbiguous => RecoveryAction::RequireReconciliation,
        }
    }

    /// Whether an operation with this strategy is marked dispatched before
    /// its effect leaves the host.
    ///
    /// A read and a computation are not: neither leaves anything behind for
    /// a host to settle, so the commit would buy nothing. Every other
    /// strategy is, so the next host can tell an effect that never left from
    /// one that may have.
    #[must_use]
    pub const fn is_dispatch_marked(self) -> bool {
        !matches!(self, Self::SafeRetry | Self::Recompute)
    }
}

/// An idempotency key, where the external system supports one.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(transparent)]
pub struct IdempotencyKey(String);

// Hand-written so deserialization goes through the validating constructor; see
// the note on `oath_core::event::EventType`.
impl<'de> serde::Deserialize<'de> for IdempotencyKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

impl IdempotencyKey {
    /// Wrap a key.
    ///
    /// # Errors
    ///
    /// Returns [`crate::DomainError::Empty`] for an empty key.
    pub fn new(value: impl Into<String>) -> crate::DomainResult<Self> {
        let value = value.into();
        if value.is_empty() {
            return Err(crate::DomainError::Empty {
                field: "idempotency_key",
            });
        }
        Ok(Self(value))
    }

    /// The key.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One effectful host action with explicit lifecycle and recovery semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Operation {
    /// Stable identity.
    pub id: OperationId,
    /// What kind of effect this is, e.g. `workspace.publish`.
    pub kind: String,
    /// Whose authority it exercises.
    pub principal_id: PrincipalId,
    /// The agent that asked for it.
    pub agent_id: Option<AgentId>,
    /// The task it belongs to.
    pub task_id: Option<TaskId>,
    /// Lifecycle state.
    pub status: OperationStatus,
    /// The key that makes a retry safe, where one exists.
    pub idempotency_key: Option<IdempotencyKey>,
    /// How an interruption may be recovered.
    pub recovery_strategy: RecoveryStrategy,
    /// The serialized input, held as an artifact rather than inline.
    pub input_ref: Option<ArtifactId>,
    /// The serialized output, held as an artifact rather than inline.
    pub output_ref: Option<ArtifactId>,
    /// When it was requested.
    pub requested_at: Timestamp,
    /// When it started.
    pub started_at: Option<Timestamp>,
    /// When it was marked dispatched, immediately before its effect left the
    /// host's hands: the outbox's mark. An operation started and never marked
    /// was definitely never sent. A read or a computation is never marked.
    pub dispatched_at: Option<Timestamp>,
    /// When it finished.
    pub finished_at: Option<Timestamp>,
    /// A bounded description of the failure, when there is one.
    pub error: Option<String>,
    /// A person's settlement of it, after it was `UNKNOWN`.
    pub resolution: Option<OperationResolution>,
    /// Who settled it.
    pub resolved_by: Option<PrincipalId>,
    /// When.
    pub resolved_at: Option<Timestamp>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ambiguous_non_idempotent_effect_is_never_retried() {
        assert_eq!(
            RecoveryStrategy::NonIdempotentAmbiguous.action_for(OperationStatus::Unknown),
            RecoveryAction::RequireReconciliation
        );
        assert_eq!(
            RecoveryStrategy::NonIdempotentAmbiguous.action_for(OperationStatus::Started),
            RecoveryAction::RequireReconciliation
        );
    }

    #[test]
    fn settled_operations_need_no_recovery() {
        for status in [
            OperationStatus::Completed,
            OperationStatus::Failed,
            OperationStatus::Cancelled,
        ] {
            assert!(status.is_settled());
            for strategy in [
                RecoveryStrategy::SafeRetry,
                RecoveryStrategy::NonIdempotentAmbiguous,
                RecoveryStrategy::QueryThenReconcile,
            ] {
                assert_eq!(strategy.action_for(status), RecoveryAction::NoAction);
            }
        }
    }

    #[test]
    fn unknown_is_neither_success_nor_failure() {
        assert!(!OperationStatus::Unknown.is_settled());
        assert!(OperationStatus::Unknown.is_ambiguous());
        assert!(!OperationStatus::Failed.is_ambiguous());
        assert!(!OperationStatus::Completed.is_ambiguous());
    }

    #[test]
    fn only_reconcilable_strategies_reconcile() {
        assert_eq!(
            RecoveryStrategy::QueryThenReconcile.action_for(OperationStatus::Unknown),
            RecoveryAction::Reconcile
        );
        assert_eq!(
            RecoveryStrategy::SafeRetry.action_for(OperationStatus::Started),
            RecoveryAction::Retry
        );
    }

    // Only a read and a computation go unmarked.
    #[test]
    fn every_strategy_but_a_read_and_a_computation_is_marked_dispatched() {
        use RecoveryStrategy as S;
        let unmarked: Vec<_> = [
            S::SafeRetry,
            S::Recompute,
            S::JournalReconcile,
            S::IdempotentRetry,
            S::QueryThenReconcile,
            S::NonIdempotentAmbiguous,
            S::NewInvocation,
            S::ReconcileAgentRegistry,
            S::ReconcileSupervisor,
        ]
        .into_iter()
        .filter(|s| !s.is_dispatch_marked())
        .collect();
        assert_eq!(
            unmarked,
            vec![RecoveryStrategy::SafeRetry, RecoveryStrategy::Recompute]
        );
    }

    #[test]
    fn a_resolution_settles_an_unknown_one_way_or_the_other() {
        // A person's answer is the one move out of `UNKNOWN`, and it lands on a
        // settled status.
        assert_eq!(
            OperationResolution::Happened.status(),
            OperationStatus::Completed
        );
        assert_eq!(
            OperationResolution::DidNotHappen.status(),
            OperationStatus::Failed
        );
        assert!(OperationResolution::Happened.status().is_settled());
        assert!(OperationResolution::DidNotHappen.status().is_settled());
    }

    #[test]
    fn empty_idempotency_keys_are_rejected() {
        assert!(IdempotencyKey::new("").is_err());
        assert_eq!(IdempotencyKey::new("k1").unwrap().as_str(), "k1");
        // Both construction paths, not just the constructor.
        assert!(serde_json::from_str::<IdempotencyKey>("\"\"").is_err());
        assert_eq!(
            serde_json::from_str::<IdempotencyKey>("\"k1\"")
                .unwrap()
                .as_str(),
            "k1"
        );
    }
}
