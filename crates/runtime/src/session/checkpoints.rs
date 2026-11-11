//! Runtime checkpoints: written at a session's quiescent points, and read
//! back where a resumption reads the ledger.
//!
//! A checkpoint is written when a root turn ends, waiting or ended, with no
//! turn of its session running; when the session is paused with none
//! running; and when it is archived. Each is written right after the point's
//! own events, in a commit of its own, rather than in theirs: its cut is the
//! session's last event as a [`LedgerCursor`] of both halves, and an event's
//! `global_seq` is assigned only when it commits, so a checkpoint cannot name
//! an event of its own transaction; and a turn's end is several commits
//! (its ending, the grants and lease its task held, its notes, the
//! curator's pass), every one of which the cut should follow. What the
//! checkpoint names is read in one snapshot of the store, so its cut, its
//! task's state, its context checkpoint and its kernel's save agree.
//!
//! A checkpoint accelerates; it is never authoritative. A resumption reads the
//! session's events after the latest checkpoint at or before its turn's
//! trigger, and everything after that cut wins over it; a checkpoint whose task
//! state cannot be read is passed by for the whole ledger. One that cannot be
//! written is logged and the session goes on without it: the next quiescent
//! point writes another.

use oath_core::artifact::ArtifactKind;
use oath_core::checkpoint::{LedgerCursor, RuntimeCheckpoint};
use oath_core::event::{DomainEvent, EventEnvelope, NewEvent, RuntimeCheckpointCreated, StreamRef};
use oath_core::ids::{CheckpointId, SessionId};
use oath_core::sensitivity::RetentionClass;
use oath_core::session::{Turn, TurnStatus};
use oath_core::task::TaskState;
use oath_store::StateMutation;
use oath_store::artifact::{ArtifactStore, PutRequest};
use oath_store::repository::{
    context as context_repo, kernel as kernel_repo, runtime_checkpoint as checkpoint_repo,
    session as session_repo, task as task_repo,
};

use super::InProcessSessionRuntime;
use crate::error::{RuntimeError, RuntimeResult};

/// What a checkpoint taken now names, read in one snapshot of the store.
struct Taken {
    cut: LedgerCursor,
    principal_id: oath_core::ids::PrincipalId,
    root_agent_id: Option<oath_core::ids::AgentId>,
    state: Option<TaskState>,
    context_checkpoint_id: Option<oath_core::ids::ContextCheckpointId>,
    kernel_snapshot_artifact: Option<oath_core::ids::ArtifactId>,
    memory_watermark: Option<oath_core::event::GlobalSeq>,
}

impl InProcessSessionRuntime {
    /// Write a checkpoint of `session_id` at a quiescent point, unless a turn
    /// of it is running, which makes the point not quiescent, or nothing has
    /// been recorded since its latest. Returns the checkpoint written, if one
    /// was.
    ///
    /// Never fails what called it: a checkpoint that cannot be written, an
    /// artifact store that refuses its task's state or a ledger that will
    /// not commit, is logged once and left for the next quiescent point
    /// (a resume without it reads the ledger).
    pub(super) fn checkpoint_quiescent(&self, session_id: SessionId) -> Option<RuntimeCheckpoint> {
        match self.write_checkpoint(session_id) {
            Ok(written) => written,
            Err(error) => {
                tracing::warn!(
                    %error,
                    %session_id,
                    "a runtime checkpoint could not be written; the session goes on without it"
                );
                None
            }
        }
    }

    /// The checkpoint a root turn about to be triggered goes back to before
    /// its message: one written at the session's present unless its latest is
    /// already there (`take`'s own rule, one per point), written only where the
    /// host takes restore points, since undo is what needs it. One that cannot
    /// be written is logged and the turn runs, as at every quiescent point, and
    /// the latest earlier one is named: undoing the turn then goes back to that
    /// point. `None` for a host taking no restore points, and for a session no
    /// checkpoint was ever written for.
    pub(super) fn checkpoint_before_turn(&self, session_id: SessionId) -> Option<CheckpointId> {
        self.turn_points(None)?;
        match self.write_checkpoint(session_id) {
            Ok(Some(written)) => return Some(written.id),
            Ok(None) => {}
            Err(error) => tracing::warn!(
                %error,
                %session_id,
                "the checkpoint before a turn could not be written; its restore point names the \
                 latest earlier one"
            ),
        }
        match self.latest_checkpoint(session_id) {
            Ok(latest) => latest.map(|checkpoint| checkpoint.id),
            Err(error) => {
                tracing::warn!(%error, %session_id, "the session's latest checkpoint could not be read");
                None
            }
        }
    }

    /// Write a checkpoint of `session_id` now, as [`Self::checkpoint_quiescent`]
    /// does, saying why one could not be written: what a fork, which must
    /// start from its parent's present, needs. `None` when no checkpoint is due:
    /// a turn of it runs, or its latest is at its present.
    pub(super) fn write_checkpoint(
        &self,
        session_id: SessionId,
    ) -> RuntimeResult<Option<RuntimeCheckpoint>> {
        let Some(taken) = self.take(session_id)? else {
            return Ok(None);
        };
        // The root task's state as it was at the cut, whole, since the store
        // keeps only its current state: durable, as a kernel's save is, since a
        // fork may start from it long after.
        let task_state_artifact = match &taken.state {
            Some(state) => {
                let bytes = serde_json::to_vec(state).map_err(|e| {
                    RuntimeError::Configuration(format!("a checkpoint's task state: {e}"))
                })?;
                Some(
                    self.artifacts
                        .put(
                            &bytes,
                            PutRequest::new(ArtifactKind::Blob, "application/json")
                                .retention(RetentionClass::Durable),
                        )?
                        .id,
                )
            }
            None => None,
        };
        let checkpoint = RuntimeCheckpoint {
            id: self.writer.ids().next::<CheckpointId>(),
            session_id,
            at_cursor: taken.cut,
            task_state_version: taken.state.as_ref().map(|state| state.version),
            context_checkpoint_id: taken.context_checkpoint_id,
            // Absent until workspace forks are built.
            workspace_snapshot_ref: None,
            memory_watermark: taken.memory_watermark,
            // The session's agents as of the cut: their registry is the
            // store's, and the cut is how far it had reached.
            child_registry_watermark: Some(taken.cut.global_seq),
            kernel_snapshot_artifact: taken.kernel_snapshot_artifact,
            task_state_artifact,
            created_at: self.clock.now(),
        };
        let mut event = NewEvent::builder(
            StreamRef::session(session_id),
            self.clock.now(),
            DomainEvent::RuntimeCheckpointCreated(RuntimeCheckpointCreated {
                checkpoint_id: checkpoint.id,
                session_id,
                at_event_id: checkpoint.at_cursor.event_id,
                task_state_artifact,
            }),
        )
        .principal(taken.principal_id)
        .session(session_id)
        .caused_by(taken.cut.event_id);
        if let Some(state) = &taken.state {
            event = event.task(state.task_id);
        }
        if let Some(agent) = taken.root_agent_id {
            event = event.agent(agent);
        }
        self.writer.commit(
            event.build(),
            vec![StateMutation::InsertRuntimeCheckpoint(Box::new(
                checkpoint.clone(),
            ))],
        )?;
        Ok(Some(checkpoint))
    }

    /// What a checkpoint of `session_id` taken now names, or `None` when no
    /// checkpoint is due: a turn of the session runs, it has no events, or
    /// its latest checkpoint is at its last event already.
    fn take(&self, session_id: SessionId) -> RuntimeResult<Option<Taken>> {
        let reader = self.db.reader()?;
        // One snapshot: a commit landing while this reads is either wholly
        // in what it names or wholly out of it.
        let snapshot = reader
            .unchecked_transaction()
            .map_err(oath_store::StoreError::from)?;
        if session_repo::list_turns(&snapshot, session_id)?
            .iter()
            .any(|turn| turn.status == TurnStatus::Running)
        {
            return Ok(None);
        }
        let Some(session) = session_repo::get(&snapshot, session_id)? else {
            return Ok(None);
        };
        let Some(cut) = checkpoint_repo::session_cut(&snapshot, session_id)? else {
            return Ok(None);
        };
        // One per point: a second quiescent point with nothing recorded
        // between them is the same point, the cut passing by the first's own
        // event.
        if checkpoint_repo::latest_for_session(&snapshot, session_id)?
            .is_some_and(|latest| latest.at_cursor.global_seq >= cut.global_seq)
        {
            return Ok(None);
        }
        let state = match session.current_task_id {
            Some(task_id) => task_repo::get_state(&snapshot, task_id)?,
            None => None,
        };
        let taken = Taken {
            cut,
            principal_id: session.principal_id,
            root_agent_id: session.root_agent_id,
            state,
            context_checkpoint_id: context_repo::latest(&snapshot, session_id)?.map(|c| c.id),
            // The save a kernel starting at the cut starts from: the
            // session's own latest, or a fork's inherited one while it has
            // made none, so a fork of it starts from the same.
            kernel_snapshot_artifact: kernel_repo::starting_snapshot_for_session(
                &snapshot, session_id,
            )?
            .map(|save| save.artifact_id),
            memory_watermark: checkpoint_repo::memory_watermark(
                &snapshot,
                session_id,
                cut.global_seq,
            )?,
        };
        drop(snapshot);
        Ok(Some(taken))
    }

    /// The session's latest runtime checkpoint, the one a fork starts, or
    /// `None` for a session never checkpointed.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn latest_checkpoint(
        &self,
        session_id: SessionId,
    ) -> RuntimeResult<Option<RuntimeCheckpoint>> {
        Ok(checkpoint_repo::latest_for_session(
            &self.db.reader()?,
            session_id,
        )?)
    }

    /// The events of `turn`'s session a resumption of it reads: those after
    /// the latest checkpoint at or before the turn's trigger, or every one
    /// where there is no such checkpoint or its task state cannot be read.
    ///
    /// Bounded by the trigger rather than by the session's latest
    /// checkpoint: a turn that ended waiting was checkpointed after its own
    /// events, which its resumption needs. Everything a resumption reads, the
    /// turn's calls and results, its waits, the answers, messages, results,
    /// process ends and resume that end them, was recorded after its trigger.
    pub(super) fn events_for_turn(&self, turn: &Turn) -> RuntimeResult<Vec<EventEnvelope>> {
        use oath_store::EventStore as _;
        let after = self.resumes_after(turn)?;
        Ok(self.events.read(&oath_store::EventQuery {
            session_id: Some(turn.session_id),
            after_global_seq: after,
            ..oath_store::EventQuery::default()
        })?)
    }

    /// The cut of the checkpoint a resumption of `turn` reads after, if one
    /// stands at or before its trigger and is whole.
    fn resumes_after(&self, turn: &Turn) -> RuntimeResult<Option<oath_core::event::GlobalSeq>> {
        use oath_store::EventStore as _;
        let Some(trigger) = self.events.read_one(turn.trigger_event_id)? else {
            return Ok(None);
        };
        let Some(checkpoint) =
            checkpoint_repo::at_or_before(&self.db.reader()?, turn.session_id, trigger.global_seq)?
        else {
            return Ok(None);
        };
        // A checkpoint is used whole or not at all: one whose task state is
        // missing or unreadable is damaged, and its cut is not trusted
        // either. The whole ledger is always right, only slower.
        match checkpoint_task_state(self.artifacts.as_ref(), &checkpoint) {
            Ok(_) => Ok(Some(checkpoint.at_cursor.global_seq)),
            Err(error) => {
                tracing::warn!(
                    %error,
                    checkpoint = %checkpoint.id,
                    session_id = %turn.session_id,
                    "a runtime checkpoint's task state could not be read; resuming from the whole \
                     ledger"
                );
                Ok(None)
            }
        }
    }
}

/// The root task's state as `checkpoint` holds it: its state at the cut,
/// read from `task_state_artifact`. `None` for a checkpoint of a session with
/// no root task. What a fork starts its task.
///
/// # Errors
///
/// Returns the store's error for an artifact that is not held, and
/// [`RuntimeError::Refused`] for one that does not hold a task's state or
/// holds a state whose version is not the checkpoint's.
pub fn checkpoint_task_state(
    artifacts: &dyn ArtifactStore,
    checkpoint: &RuntimeCheckpoint,
) -> RuntimeResult<Option<TaskState>> {
    let Some(artifact_id) = checkpoint.task_state_artifact else {
        return Ok(None);
    };
    let bytes = artifacts.get(artifact_id)?;
    let state: TaskState = serde_json::from_slice(&bytes).map_err(|e| {
        RuntimeError::Refused(format!(
            "checkpoint {}'s task state does not read: {e}",
            checkpoint.id
        ))
    })?;
    if Some(state.version) != checkpoint.task_state_version {
        return Err(RuntimeError::Refused(format!(
            "checkpoint {}'s task state is at version {}, not the checkpoint's",
            checkpoint.id, state.version
        )));
    }
    Ok(Some(state))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use oath_core::event::EventEnvelope;
    use oath_core::ids::{EventId, SeededIds};
    use oath_core::time::{FixedClock, Timestamp};
    use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
    use oath_store::repository::{runtime_checkpoint as checkpoint_repo, session as session_repo};
    use oath_store::{
        Database, DatabaseConfig, EventQuery, EventStore as _, EventWriter, SqliteEventStore,
    };

    use super::InProcessSessionRuntime;
    use crate::{Cancellation, ModelSource, RuntimeConfig, SessionRuntime as _, tool_capabilities};

    fn text(message: &str) -> serde_json::Value {
        serde_json::json!({
            "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
        })
    }

    fn ids(events: &[EventEnvelope]) -> Vec<EventId> {
        events.iter().map(|e| e.id).collect()
    }

    // What a resumption reads is bounded by the latest checkpoint at or before
    // its turn's trigger, and starts just after that cut; with no such
    // checkpoint, or one whose task state is damaged, it reads the session's
    // whole ledger, from its first event. Observed at the read itself, which
    // two stores resuming alike cannot tell apart (the two-store test in
    // `tests/session_checkpoints.rs` shows what each read rebuilds is the
    // same).
    #[tokio::test]
    async fn a_resumption_reads_after_its_checkpoint_and_the_whole_ledger_without_a_whole_one() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace")).unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(
            EventWriter::new(Arc::clone(&db), clock.clone(), 64)
                .with_ids(Arc::new(SeededIds::new(0x16_45))),
        );
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap()
            .with_ids(Arc::new(SeededIds::new(0x16_46))),
        );
        let config = RuntimeConfig::new(
            dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({
                    "turns": [text("one"), text("two")], "structured_output": true
                })
                .to_string(),
            },
        )
        .granting(tool_capabilities())
        .unwrap()
        .with_state_dir(dir.path().join("state"));
        let host = InProcessSessionRuntime::new(
            Arc::clone(&db),
            Arc::clone(&writer),
            Arc::clone(&artifacts),
            clock,
            config,
        )
        .unwrap();
        let session_id = host.create_session("count").await.unwrap();
        let first = host
            .prompt(session_id, "one", Cancellation::new())
            .await
            .unwrap();
        let second = host
            .prompt(session_id, "two", Cancellation::new())
            .await
            .unwrap();
        let reader = db.reader().unwrap();
        let turn = |id| {
            session_repo::list_turns(&reader, session_id)
                .unwrap()
                .into_iter()
                .find(|t| t.id == id)
                .unwrap()
        };
        let (first, second) = (turn(first.turn_id), turn(second.turn_id));
        let checkpoint = checkpoint_repo::list_for_session(&reader, session_id)
            .unwrap()
            .remove(0);
        drop(reader);
        let everything = SqliteEventStore::from_writer(&writer)
            .read(&EventQuery::for_session(session_id))
            .unwrap();
        assert_eq!(everything[0].event_type.as_str(), "session.created");
        let cut = checkpoint.at_cursor.global_seq;

        // The second turn began after the first's checkpoint: its read
        // starts just after that cut, and holds every later event.
        assert_eq!(host.resumes_after(&second).unwrap(), Some(cut));
        let bounded = host.events_for_turn(&second).unwrap();
        let after: Vec<EventEnvelope> = everything
            .iter()
            .filter(|e| e.global_seq > cut)
            .cloned()
            .collect();
        assert_eq!(ids(&bounded), ids(&after), "exactly what follows the cut");
        assert!(bounded.len() < everything.len(), "the cut bounds the read");
        assert!(
            bounded.iter().all(|e| e.id != everything[0].id),
            "the session's first event is not read again"
        );

        // The first turn began before any checkpoint: the whole ledger.
        assert_eq!(host.resumes_after(&first).unwrap(), None);
        assert_eq!(
            ids(&host.events_for_turn(&first).unwrap()),
            ids(&everything)
        );

        // A checkpoint whose task state is gone is passed by, cut and all.
        artifacts
            .purge_content(checkpoint.task_state_artifact.unwrap())
            .unwrap();
        assert_eq!(host.resumes_after(&second).unwrap(), None);
        assert_eq!(
            ids(&host.events_for_turn(&second).unwrap()),
            ids(&everything),
            "from the session's first event"
        );
    }
}
