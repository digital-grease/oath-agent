//! Historical position and runtime checkpoints.
//!
//! (`LOCKED`, amended by `adr/ -ledger-cursor.md`): a historical position is a
//! [`LedgerCursor`], never a per-stream sequence.

use serde::{Deserialize, Serialize};

use crate::event::GlobalSeq;
use crate::ids::{ArtifactId, EventId, SessionId, WorkspaceId};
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
    pub context_checkpoint_id: Option<ArtifactId>,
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
    /// When the checkpoint was taken.
    pub created_at: Timestamp,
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
    fn cursors_order_by_position() {
        let a = LedgerCursor::new(EventId::generate(), GlobalSeq::new(1));
        let b = LedgerCursor::new(EventId::generate(), GlobalSeq::new(2));
        assert!(a.global_seq < b.global_seq);
    }
}
