//! The operation lifecycle.
//!
//! A request is not proof that an effect occurred. The runtime does not promise exactly-once
//! external side effects it cannot control transactionally.
//!
//! [`OperationStatus::Unknown`] represents an externally ambiguous outcome and **must not be
//! blindly retried**. That rule is enforced in the type system here: [`settle_at_start`], what a
//! host does with an operation its predecessor left, can only leave, close or mark one `UNKNOWN`;
//! there is no answer that performs an effect again.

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

impl RecoveryStrategy {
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

/// What a host found, at start, of an unsettled operation's effect: the
/// local evidence its strategy reads.
///
/// Gathered by the host and judged by [`settle_at_start`], so the rule is
/// one function, the same at every start, and testable without a store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    /// Nothing bears on it: its strategy alone decides.
    Nothing,
    /// A publish's journal, closed by the workspace recovery before
    /// operations are settled.
    Journal(JournalFound),
    /// A patch's files, read against the digests its dispatch mark carries.
    Files(FilesFound),
    /// Whether the record its call commits, a child's admission, a message,
    /// a note, a proposal, or a cancelled child's end, is in this host's
    /// store (items 15 and 16).
    Recorded(bool),
    /// Whether the supervisor recorded the process it would have launched.
    ProcessRecorded(bool),
}

/// What became of a publish's journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalFound {
    /// None was opened: no file changed.
    Absent,
    /// It completed: the change set was published.
    Published,
    /// It was rolled back: nothing it wrote stayed.
    RolledBack,
}

/// What a patch's files hold now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesFound {
    /// Every file has the digest the patch would leave.
    AsAfter,
    /// Every file has the digest it had before.
    AsBefore,
    /// Some other content, a mix, a view that is gone, or nothing recorded
    /// to compare against.
    Otherwise,
}

/// What a host does with an operation its predecessor left.
///
/// There is no answer that performs the operation again: recovery never
/// repeats an effect. A resumed turn's model may ask for it again, and that is
/// a new operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settlement {
    /// Leave it as it is: settled already, `UNKNOWN` (which only a person
    /// settles), or held by a turn that waits and will resume it.
    Leave,
    /// Its effect never happened.
    Cancelled,
    /// Its effect happened, as the evidence shows.
    Completed,
    /// Its effect definitely did not stay: a publish rolled back.
    Failed,
    /// Whether its effect happened cannot be told.
    Unknown,
}

impl Settlement {
    /// The status it settles an operation to, or `None` for [`Self::Leave`].
    #[must_use]
    pub const fn status(self) -> Option<OperationStatus> {
        match self {
            Self::Leave => None,
            Self::Cancelled => Some(OperationStatus::Cancelled),
            Self::Completed => Some(OperationStatus::Completed),
            Self::Failed => Some(OperationStatus::Failed),
            Self::Unknown => Some(OperationStatus::Unknown),
        }
    }
}

/// How a host settles an operation it found unsettled at start
/// (items 1, 3, 6, 14 to 16).
///
/// `held` says that the operation's turn waits durably, on an approval or a
/// join, and will resume it. `dispatched` says that it was marked before its
/// effect left; a ledger written before the mark existed had its started
/// operations marked by the migration that added it.
#[must_use]
pub const fn settle_at_start(
    status: OperationStatus,
    dispatched: bool,
    strategy: RecoveryStrategy,
    held: bool,
    evidence: Evidence,
) -> Settlement {
    use RecoveryStrategy as S;
    match status {
        OperationStatus::Completed
        | OperationStatus::Failed
        | OperationStatus::Cancelled
        | OperationStatus::Unknown => Settlement::Leave,
        OperationStatus::Requested if held => Settlement::Leave,
        OperationStatus::Requested | OperationStatus::Authorized => Settlement::Cancelled,
        // Started and never marked: it was definitely never sent.
        OperationStatus::Started if !dispatched => Settlement::Cancelled,
        OperationStatus::Started => match (strategy, evidence) {
            (S::SafeRetry | S::Recompute, _) => Settlement::Cancelled,
            (S::JournalReconcile, Evidence::Journal(JournalFound::Absent)) => Settlement::Cancelled,
            (S::JournalReconcile, Evidence::Journal(JournalFound::Published)) => {
                Settlement::Completed
            }
            (S::JournalReconcile, Evidence::Journal(JournalFound::RolledBack)) => {
                Settlement::Failed
            }
            (S::JournalReconcile, Evidence::Files(FilesFound::AsAfter)) => Settlement::Completed,
            (S::JournalReconcile, Evidence::Files(FilesFound::AsBefore)) => Settlement::Cancelled,
            (S::ReconcileAgentRegistry, Evidence::Recorded(true)) => Settlement::Completed,
            (S::ReconcileAgentRegistry, Evidence::Recorded(false)) => Settlement::Cancelled,
            // A process may have started, and what it did is not known.
            (S::ReconcileSupervisor, Evidence::ProcessRecorded(true)) => Settlement::Unknown,
            (S::ReconcileSupervisor, Evidence::ProcessRecorded(false)) => Settlement::Cancelled,
            // Everything else, including a reconciling strategy whose evidence
            // could not be read: the conservative reading.
            _ => Settlement::Unknown,
        },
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

    const STRATEGIES: [RecoveryStrategy; 9] = [
        RecoveryStrategy::SafeRetry,
        RecoveryStrategy::Recompute,
        RecoveryStrategy::JournalReconcile,
        RecoveryStrategy::IdempotentRetry,
        RecoveryStrategy::QueryThenReconcile,
        RecoveryStrategy::NonIdempotentAmbiguous,
        RecoveryStrategy::NewInvocation,
        RecoveryStrategy::ReconcileAgentRegistry,
        RecoveryStrategy::ReconcileSupervisor,
    ];

    const EVIDENCE: [Evidence; 11] = [
        Evidence::Nothing,
        Evidence::Journal(JournalFound::Absent),
        Evidence::Journal(JournalFound::Published),
        Evidence::Journal(JournalFound::RolledBack),
        Evidence::Files(FilesFound::AsAfter),
        Evidence::Files(FilesFound::AsBefore),
        Evidence::Files(FilesFound::Otherwise),
        Evidence::Recorded(true),
        Evidence::Recorded(false),
        Evidence::ProcessRecorded(true),
        Evidence::ProcessRecorded(false),
    ];

    // There is no settlement that performs an effect again, and an ambiguous
    // non-idempotent effect that may have left is UNKNOWN whatever else is
    // found.
    #[test]
    fn an_ambiguous_non_idempotent_effect_that_may_have_left_is_unknown() {
        for evidence in EVIDENCE {
            assert_eq!(
                settle_at_start(
                    OperationStatus::Started,
                    true,
                    RecoveryStrategy::NonIdempotentAmbiguous,
                    false,
                    evidence
                ),
                Settlement::Unknown,
                "{evidence:?}"
            );
        }
    }

    // Only a person moves an operation out of UNKNOWN, and a settled one never
    // moves again.
    #[test]
    fn a_settled_or_unknown_operation_is_left_as_it_is() {
        for status in [
            OperationStatus::Completed,
            OperationStatus::Failed,
            OperationStatus::Cancelled,
            OperationStatus::Unknown,
        ] {
            for strategy in STRATEGIES {
                for evidence in EVIDENCE {
                    for dispatched in [false, true] {
                        assert_eq!(
                            settle_at_start(status, dispatched, strategy, false, evidence),
                            Settlement::Leave,
                            "{status:?} {strategy:?} {evidence:?}"
                        );
                    }
                }
            }
        }
    }

    // An operation never marked dispatched never left, so it is CANCELLED
    // whatever its strategy; one held by a waiting turn is left for that turn.
    #[test]
    fn what_never_left_the_host_is_cancelled_unless_a_waiting_turn_holds_it() {
        for strategy in STRATEGIES {
            for evidence in EVIDENCE {
                for status in [OperationStatus::Requested, OperationStatus::Authorized] {
                    assert_eq!(
                        settle_at_start(status, false, strategy, false, evidence),
                        Settlement::Cancelled
                    );
                }
                assert_eq!(
                    settle_at_start(OperationStatus::Started, false, strategy, false, evidence),
                    Settlement::Cancelled,
                    "{strategy:?}: started and never marked"
                );
                assert_eq!(
                    settle_at_start(OperationStatus::Requested, false, strategy, true, evidence),
                    Settlement::Leave,
                    "{strategy:?}: held by a turn that will resume it"
                );
            }
        }
    }

    // A read or a computation is closed, never run again.
    #[test]
    fn a_read_or_a_computation_is_closed_rather_than_repeated() {
        for strategy in [RecoveryStrategy::SafeRetry, RecoveryStrategy::Recompute] {
            for evidence in EVIDENCE {
                assert_eq!(
                    settle_at_start(OperationStatus::Started, true, strategy, false, evidence),
                    Settlement::Cancelled
                );
            }
        }
    }

    // The design items 3 and 14: a publish by its journal, a patch by its
    // files, and anything unreadable UNKNOWN.
    #[test]
    fn a_journaled_effect_is_settled_by_its_journal_or_its_files() {
        let settle = |evidence| {
            settle_at_start(
                OperationStatus::Started,
                true,
                RecoveryStrategy::JournalReconcile,
                false,
                evidence,
            )
        };
        assert_eq!(
            settle(Evidence::Journal(JournalFound::Absent)),
            Settlement::Cancelled
        );
        assert_eq!(
            settle(Evidence::Journal(JournalFound::Published)),
            Settlement::Completed
        );
        assert_eq!(
            settle(Evidence::Journal(JournalFound::RolledBack)),
            Settlement::Failed
        );
        assert_eq!(
            settle(Evidence::Files(FilesFound::AsAfter)),
            Settlement::Completed
        );
        assert_eq!(
            settle(Evidence::Files(FilesFound::AsBefore)),
            Settlement::Cancelled
        );
        assert_eq!(
            settle(Evidence::Files(FilesFound::Otherwise)),
            Settlement::Unknown
        );
        assert_eq!(settle(Evidence::Nothing), Settlement::Unknown);
    }

    // The design items 6, 15, 16: what the store records is read from the
    // store; a process record means a process may have run.
    #[test]
    fn a_recorded_effect_is_settled_by_its_record_and_a_process_by_the_supervisor() {
        let settle = |strategy, evidence| {
            settle_at_start(OperationStatus::Started, true, strategy, false, evidence)
        };
        let registry = RecoveryStrategy::ReconcileAgentRegistry;
        let supervisor = RecoveryStrategy::ReconcileSupervisor;
        assert_eq!(
            settle(registry, Evidence::Recorded(true)),
            Settlement::Completed
        );
        assert_eq!(
            settle(registry, Evidence::Recorded(false)),
            Settlement::Cancelled
        );
        assert_eq!(
            settle(supervisor, Evidence::ProcessRecorded(true)),
            Settlement::Unknown
        );
        assert_eq!(
            settle(supervisor, Evidence::ProcessRecorded(false)),
            Settlement::Cancelled
        );
        assert_eq!(settle(registry, Evidence::Nothing), Settlement::Unknown);
        for strategy in [
            RecoveryStrategy::IdempotentRetry,
            RecoveryStrategy::QueryThenReconcile,
            RecoveryStrategy::NewInvocation,
        ] {
            assert_eq!(settle(strategy, Evidence::Nothing), Settlement::Unknown);
        }
    }

    #[test]
    fn a_settlement_names_the_status_it_settles_to() {
        assert_eq!(Settlement::Leave.status(), None);
        assert_eq!(Settlement::Unknown.status(), Some(OperationStatus::Unknown));
        for settlement in [
            Settlement::Cancelled,
            Settlement::Completed,
            Settlement::Failed,
        ] {
            assert!(settlement.status().is_some_and(OperationStatus::is_settled));
        }
    }

    #[test]
    fn unknown_is_neither_success_nor_failure() {
        assert!(!OperationStatus::Unknown.is_settled());
        assert!(OperationStatus::Unknown.is_ambiguous());
        assert!(!OperationStatus::Failed.is_ambiguous());
        assert!(!OperationStatus::Completed.is_ambiguous());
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
