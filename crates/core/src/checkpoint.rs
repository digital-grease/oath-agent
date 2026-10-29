//! Historical position, context checkpoints and runtime checkpoints.
//!
//! (`LOCKED`, amended by `adr/ -ledger-cursor.md`): a historical position is a
//! [`LedgerCursor`], never a per-stream sequence.

use serde::{Deserialize, Serialize};

use crate::event::GlobalSeq;
use crate::ids::{
    AgentId, ArtifactId, ContextCheckpointId, EventId, MemoryId, OperationId, ProcessId, SessionId,
    TaskId, TurnId, WorkspaceId,
};
use crate::time::Timestamp;

/// A position in committed history.
///
/// Both halves are carried deliberately. `global_seq` alone is a bare integer
/// whose meaning depends on which database produced it, and an off-by-one is
/// undetectable; `event_id` alone cannot express "everything up to here" without
/// a lookup, ordering and causality are different things. Together they are
/// self-checking.
///
/// A per-stream `stream_seq` cannot serve here: a session's history spans
/// several primary stream kinds, so a `SESSION` sequence orders only part of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct LedgerCursor {
    /// Stable identity of the event at this position.
    pub event_id: EventId,
    /// The committed historical cut.
    pub global_seq: GlobalSeq,
}

impl LedgerCursor {
    /// Build a cursor.
    #[must_use]
    pub const fn new(event_id: EventId, global_seq: GlobalSeq) -> Self {
        Self {
            event_id,
            global_seq,
        }
    }

    /// Whether `seq` is at or before this cursor.
    ///
    /// The reconstruction rule for a fork: events where
    /// `global_seq <= cursor.global_seq`.
    #[must_use]
    pub const fn includes(&self, seq: GlobalSeq) -> bool {
        seq.get() <= self.global_seq.get()
    }
}

/// A checkpoint that accelerates resume.
///
/// Never authoritative over later events: resume applies a checkpoint and then
/// replays everything after [`RuntimeCheckpoint::at_cursor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct RuntimeCheckpoint {
    /// Stable identity.
    pub id: crate::ids::CheckpointId,
    /// The session this checkpoints.
    pub session_id: SessionId,
    /// The historical position it was taken at.
    pub at_cursor: LedgerCursor,
    /// The task-state version current at that position.
    pub task_state_version: Option<u64>,
    /// A context checkpoint, when one was written.
    pub context_checkpoint_id: Option<ContextCheckpointId>,
    /// A workspace snapshot, when one was taken.
    pub workspace_snapshot_ref: Option<WorkspaceId>,
    /// How far memory consolidation had reached.
    pub memory_watermark: Option<GlobalSeq>,
    /// How far the child-agent registry had reached.
    pub child_registry_watermark: Option<GlobalSeq>,
    /// A Python kernel snapshot.
    ///
    /// An [`ArtifactId`], which keeps intact: losing it costs a rebuild, not
    /// correctness.
    pub kernel_snapshot_artifact: Option<ArtifactId>,
    /// The root task's [`TaskState`](crate::task::TaskState) at the cut,
    /// stored whole as an artifact.
    ///
    /// The store keeps a task's current state only, and `task.state.updated`
    /// names the fields that changed rather than their contents, so a state
    /// as of an earlier point cannot be rebuilt from the ledger; a fork starts
    /// from this one. Absent from a checkpoint of a session with no root task.
    #[serde(default)]
    pub task_state_artifact: Option<ArtifactId>,
    /// When the checkpoint was taken.
    pub created_at: Timestamp,
}

/// A run of the ledger's positions, `first` through `last` inclusive.
///
/// What a session's deletion removed, kept in its tombstone so that
/// `oath doctor` can tell a deletion's gap in `global_seq` from corruption.
/// Positions only, never what stood at them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct GlobalSeqRange {
    /// The first position removed.
    pub first: GlobalSeq,
    /// The last position removed, never before `first`.
    pub last: GlobalSeq,
}

impl GlobalSeqRange {
    /// The range `first` through `last`, or `None` when `last` is before
    /// `first`.
    #[must_use]
    pub const fn new(first: GlobalSeq, last: GlobalSeq) -> Option<Self> {
        if last.get() < first.get() {
            None
        } else {
            Some(Self { first, last })
        }
    }

    /// Whether `seq` is in the range.
    #[must_use]
    pub const fn contains(&self, seq: GlobalSeq) -> bool {
        self.first.get() <= seq.get() && seq.get() <= self.last.get()
    }

    /// The range from the first of `ranges` to the last, which every one of
    /// them lies within, or `None` when there are none. `ranges` are in
    /// ascending order, as [`GlobalSeqRange::covering`] makes them.
    #[must_use]
    pub fn span(ranges: &[Self]) -> Option<Self> {
        Some(Self {
            first: ranges.first()?.first,
            last: ranges.last()?.last,
        })
    }

    /// Ranges covering exactly `positions`, each run of consecutive positions
    /// one range, in ascending order. Duplicates are ignored.
    #[must_use]
    pub fn covering(positions: impl IntoIterator<Item = GlobalSeq>) -> Vec<Self> {
        let mut sorted: Vec<GlobalSeq> = positions.into_iter().collect();
        sorted.sort_unstable();
        sorted.dedup();
        let mut out: Vec<Self> = Vec::new();
        for seq in sorted {
            match out.last_mut() {
                Some(run) if run.last.get().checked_add(1) == Some(seq.get()) => run.last = seq,
                _ => out.push(Self {
                    first: seq,
                    last: seq,
                }),
            }
        }
        out
    }
}

/// What compaction leaves in a model's context in place of the history it
/// pages out.
///
/// Navigation, not evidence: the events it covers stay where they are, and the
/// records it was assembled from remain what is true. It is assembled from
/// canonical records by the host, never written by a model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ContextCheckpoint {
    /// Stable identity.
    pub id: ContextCheckpointId,
    /// The session whose history it covers.
    pub session_id: SessionId,
    /// The task of the turn whose compilation made it.
    pub task_id: Option<TaskId>,
    /// The agent of that turn.
    pub agent_id: Option<AgentId>,
    /// That turn.
    pub turn_id: Option<TurnId>,
    /// A session's checkpoints counted from 1.
    pub sequence: u32,
    /// The checkpoint before, absent only for the first.
    pub parent_checkpoint_id: Option<ContextCheckpointId>,
    /// The cut it covers: the session's events from its start through here.
    /// A historical position, so a cursor.
    pub covered_through: LedgerCursor,
    /// Its [`CheckpointBody`], stored as an artifact.
    pub body_artifact_id: ArtifactId,
    /// When it was made.
    pub created_at: Timestamp,
}

/// What a [`ContextCheckpoint`] holds.
///
/// Identities rather than copies of what was said or printed: a request and a
/// failure are named by their event and operation, and their words are read
/// from the ledger when the checkpoint is rendered, so purging the history a
/// checkpoint covers leaves it nothing of its own to purge.
///
/// Every field defaults when absent, so a body written before a field was
/// added still reads: expects the body to gain `TaskState`'s hypotheses and
/// decisions when they are given shapes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct CheckpointBody {
    /// The task's objective.
    pub goal: String,
    /// The task's status and current step.
    pub current_state: String,
    /// What the task records as done, and each finished turn's outcome.
    pub completed_work: Vec<String>,
    /// The `DECISION` memories the session's proposals became.
    pub accepted_decisions: Vec<MemoryId>,
    /// The contract's constraints and the active runtime constraints.
    pub active_constraints: Vec<String>,
    /// Paths the session's operations wrote, created, deleted or renamed.
    pub files_changed: Vec<String>,
    /// Failed operations in the range.
    pub known_failures: Vec<OperationId>,
    /// `TaskState.unresolved`, in place "unresolved hypotheses", which places
    /// in agent working memory.
    pub unresolved: Vec<String>,
    /// Plan steps not completed, and the task's current work.
    pub pending_work: Vec<String>,
    /// The person's messages in the range.
    pub requests: Vec<EventId>,
    /// Operations and processes the range produced.
    pub important_identifiers: Vec<CheckpointHandle>,
    /// Other memories recalled or made in the range.
    pub memory_refs: Vec<MemoryId>,
    /// Artifacts the range stored.
    pub artifact_refs: Vec<ArtifactId>,
}

/// A handle a checkpoint names so it can be found again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(tag = "kind", content = "id", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckpointHandle {
    /// An operation.
    Operation(OperationId),
    /// A host-supervised process.
    Process(ProcessId),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_bounds_history_inclusively() {
        let cursor = LedgerCursor::new(EventId::generate(), GlobalSeq::new(100));
        assert!(cursor.includes(GlobalSeq::new(99)));
        assert!(
            cursor.includes(GlobalSeq::new(100)),
            "the boundary event is included"
        );
        assert!(!cursor.includes(GlobalSeq::new(101)));
    }

    #[test]
    fn a_cursor_carries_both_halves_so_it_is_self_checking() {
        // Either half alone would be insufficient: the sequence has no meaning
        // outside its database, and the identity implies no position.
        let cursor = LedgerCursor::new(EventId::generate(), GlobalSeq::FIRST);
        let json = serde_json::to_value(cursor).unwrap();
        assert!(json.get("event_id").is_some());
        assert!(json.get("global_seq").is_some());
        assert_eq!(
            serde_json::from_value::<LedgerCursor>(json).unwrap(),
            cursor
        );
    }

    #[test]
    fn a_deletion_s_ranges_cover_its_positions_and_nothing_else() {
        // A tombstone's ranges are what `oath doctor` excuses, so a range wider
        // than what was removed would hide corruption beside it.
        let seq = GlobalSeq::new;
        let ranges = GlobalSeqRange::covering([seq(7), seq(3), seq(4), seq(9), seq(8), seq(4)]);
        assert_eq!(
            ranges,
            vec![
                GlobalSeqRange::new(seq(3), seq(4)).unwrap(),
                GlobalSeqRange::new(seq(7), seq(9)).unwrap(),
            ]
        );
        assert!(ranges[1].contains(seq(8)));
        assert!(!ranges.iter().any(|r| r.contains(seq(5))));
        assert!(GlobalSeqRange::new(seq(2), seq(1)).is_none());
        assert!(GlobalSeqRange::covering([]).is_empty());
    }

    #[test]
    fn a_checkpoint_written_before_its_task_state_artifact_still_reads() {
        // An added optional field needs no new version.
        let mut value = serde_json::to_value(RuntimeCheckpoint {
            id: crate::ids::CheckpointId::generate(),
            session_id: SessionId::generate(),
            at_cursor: LedgerCursor::new(EventId::generate(), GlobalSeq::FIRST),
            task_state_version: Some(1),
            context_checkpoint_id: None,
            workspace_snapshot_ref: None,
            memory_watermark: None,
            child_registry_watermark: None,
            kernel_snapshot_artifact: None,
            task_state_artifact: None,
            created_at: Timestamp::UNIX_EPOCH,
        })
        .unwrap();
        value.as_object_mut().unwrap().remove("task_state_artifact");
        let read: RuntimeCheckpoint = serde_json::from_value(value).unwrap();
        assert_eq!(read.task_state_artifact, None);
    }

    #[test]
    fn cursors_order_by_position() {
        let a = LedgerCursor::new(EventId::generate(), GlobalSeq::new(1));
        let b = LedgerCursor::new(EventId::generate(), GlobalSeq::new(2));
        assert!(a.global_seq < b.global_seq);
    }
}
