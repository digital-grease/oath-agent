//! A host's recovery at start.
//!
//! One sequence, which the daemon and every embedded command follow, after
//! taking the host lock and opening the store and before they serve:
//!
//! 3. workspaces: publish journals completed or rolled back, views found
//!    gone or corrupt ended, leftover directories and the artifact store's
//!    temporaries removed, and a kernel environment a killed
//!    `oath python add` left half made;
//! 4. every sandbox a dead host left running on this machine ended by its
//!    cgroup, what a remade environment set aside removed, then kernels, then the
//!    supervisor's processes, ended lost, each lost process's writable folder walked for the
//!    protected paths it created, then the runtime plugins' runs they served stopped, with
//!    their grants; and last, every sandbox ended, the folder half of each restore a dead
//!    host left unsettled, its folder completed or put back and its outcome recorded on its
//!    journal;
//! 5. route leases ended;
//! 6. memory's unwritten records written and its purges finished, and a
//!    session's deletion finished: its artifacts' content and its
//!    evaluation copies;
//! 7. children left in flight ended lost, and the agent programs left at work paused; then each
//!    restore whose folder
//!    half step 4 settled ended as its outcome says, its archive committed
//!    first where it was not, calling no model;
//! 8. every turn still `RUNNING` ended `INTERRUPTED`, its ending naming the
//!    dead host's last sign of life, which `recovery.started` names too, then every restore
//!    point of a turn's span a dead host left open closed by a scan of its folder,
//!    `RECOVERY`, one whose folder cannot be reached left open;
//! 9. every unsettled operation settled from what the earlier steps left;
//! 10. every inference invocation still `STARTED` ended `UNKNOWN`;
//! 11. grants swept: past their time `EXPIRED`, past their bound `INVALID`
//!     ([`crate::grant_sweep`]), after the turns, operations and tasks they
//!     are bound to are settled;
//! 12. approvals past their time expired; then each root turn a restored
//!     store holds waiting whose wait is now over ended `INTERRUPTED` as
//!     step 8 ends a running one, so its task waits for its person, held
//!     `RESTORED`, with what its calls held settled as step 9 settles an
//!     interrupted turn's; then an expiry pass over each folder the restore store holds
//!     anything of, and the restore store's orphans removed, its temporaries and, past the
//!     grace, the blobs no row names; then, last of all, the artifacts nothing references,
//!     stored more than a day before, collected, record and content, with the blobs no
//!     record names ([`oath_store::artifact::collection`]), once everything above has named
//!     what it settled;
//! 13. `recovery.completed`.
//!
//! Each step reads what the steps before it settled: an operation is settled
//! after the journal, process or child that is its evidence, and after the
//! turn that would have held it. A failure in any step stops the host, as a
//! journal that can be neither completed nor undone always has, except step 4's ending of
//! sandboxes no live host owns, which changes nothing canonical: what it cannot read or end
//! is logged, and the host starts; and step 12's expiry, orphans and collection, which
//! settle nothing a later step or a served request needs: one that fails removes nothing,
//! the collection's cursor where it was, and is logged, and the host starts.
//!
//! Every change is caused by `recovery.started`. A daemon writes it at every
//! start, before the first step, and `recovery.completed` with what was done
//! after the last, nothing included; an embedded command writes the pair only when a step
//! changes something, so a start that finds nothing adds no rows. Both are on the system
//! stream with no principal, and withheld from clients.
//!
//! Recovery never performs an effect again: it only leaves, closes or marks `UNKNOWN`, by
//! [`oath_core::operation::settle_at_start`]. It is idempotent: a second run finds nothing
//! unsettled and records nothing.

use std::path::Path;
use std::sync::Arc;

use oath_core::event::{
    ContentRef, DomainEvent, EventEnvelope, InferenceInvocationCompleted, NewEvent,
    OperationCancelled, OperationCompleted, OperationFailed, OperationUnknown, RecoveryCompleted,
    RecoveryCounts, RecoveryStarted, StreamRef, TurnCompleted,
};
use oath_core::ids::{AgentId, EventId, OperationId};
use oath_core::inference::{InvocationStatus, Usage};
use oath_core::operation::{
    Evidence, FilesFound, JournalFound, Operation, OperationStatus, RecoveryStrategy, Settlement,
    settle_at_start,
};
use oath_core::session::{LoopOutcome, TurnStatus};
use oath_core::time::Clock;
use oath_core::workspace::PublishJournalStatus;
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{
    agent as agent_repo, approval as approval_repo, changeset as changeset_repo,
    inference as inference_repo, operation as operation_repo, process as process_repo,
    session as session_repo, workspace as workspace_repo,
};
use oath_store::{
    Database, DeferredCause, EventQuery, EventStore as _, EventWriter, SqliteEventStore,
    StateMutation,
};

use crate::error::{RuntimeError, RuntimeResult};
use crate::session::InProcessSessionRuntime;

/// Which kind of host is recovering: it decides only whether recovery
/// records itself when it finds nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    /// A daemon, which records its recovery at every start.
    Daemon,
    /// An embedded command, which records its recovery only when it changed
    /// something.
    Embedded,
}

/// What the record `host.lock` held when a host took it says of the host
/// whose death its recovery settles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviousHost {
    /// It last beat at this time: its last sign of life is the later of
    /// this and the store's latest event.
    BeatAt(oath_core::time::Timestamp),
    /// A host after it had already read its last sign of life beside the
    /// store's events, and then failed before its recovery recorded it:
    /// this time, and the store's later events are that failed host's, not
    /// its.
    KnownAliveAt(oath_core::time::Timestamp),
}

/// What a host's recovery did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Recovered {
    /// What it did, by kind.
    pub counts: RecoveryCounts,
    /// `recovery.completed`, if it was written: always in a daemon, and in
    /// an embedded command when anything changed. A turn the daemon resumes
    /// after an interruption is triggered by it.
    pub completed: Option<EventId>,
}

/// A host's recovery at start, run in two halves around the session
/// runtime's construction: [`HostRecovery::before_runtime`] for what needs
/// only the store, [`HostRecovery::finish`] for what needs the runtime.
#[derive(Debug)]
pub struct HostRecovery {
    kind: HostKind,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<dyn Clock>,
    cause: DeferredCause,
    counts: RecoveryCounts,
    /// The last sign of life of the host whose death this recovery
    /// settles, when it found a turn that host left running: what each turn
    /// it interrupts records.
    host_last_alive_at: Option<oath_core::time::Timestamp>,
    /// Where the host keeps its views, once step 3 has run.
    state_dir: Option<std::path::PathBuf>,
    /// The artifact store's root, once step 3 has run: where step 12's
    /// collection unlinks what it collects.
    artifact_root: Option<std::path::PathBuf>,
    /// What the host's `[undo]` says, which a restore's own restore point
    /// is scanned within at the end of step 4; bounds where the host gives
    /// none.
    undo: crate::restore_points::UndoSettings,
    /// The policy directories the host reads, which a restore's folder is
    /// scanned by at the end of step 4, so a path a person's policy makes
    /// secret is secret there as in the host's own scans; none where the host
    /// gives none, as a runtime's are.
    policy: crate::policy_files::PolicyDirectories,
    /// The checks a person requires of a folder's pass, which every
    /// workspace service recovery builds holds, as every one the runtime
    /// builds does; none where the host gives none.
    required: crate::required_checks::VerifySettings,
    /// The waiting turns of a restored store this recovery ended at step
    /// 12, whose calls step 9's settling then words as ended with them.
    restored_waits: Vec<oath_core::ids::TurnId>,
}

impl HostRecovery {
    /// Begin a host's recovery: a daemon writes `recovery.started` now,
    /// once its store is open and before the first step; an embedded command
    /// when it first changes something.
    ///
    /// [`HostRecovery::begin_after`] with no heartbeat read: a host that
    /// took no host lock, as a library's or a test's may, judges the host
    /// before it by its latest event alone.
    ///
    /// # Errors
    ///
    /// Returns the store's error if a daemon's `recovery.started` cannot be
    /// committed.
    pub fn begin(
        kind: HostKind,
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        artifacts: Arc<dyn ArtifactStore>,
        clock: Arc<dyn Clock>,
    ) -> RuntimeResult<Self> {
        Self::begin_after(kind, db, writer, artifacts, clock, None, |_| Ok(()))
    }

    /// [`HostRecovery::begin`], after the host `previous` describes, as
    /// its `host.lock` record said: the record the lock held when this host
    /// took it, read before its own was written over it, since it is gone once
    /// overwritten.
    ///
    /// Where the store holds a turn still running, the host that ran it is
    /// dead, and its last sign of life is the later of its heartbeat and
    /// the latest event before this recovery's `recovery.started`, or the
    /// time a host after it had already read so, which failed before its
    /// recovery recorded it ([`PreviousHost::KnownAliveAt`]): recorded on
    /// `recovery.started` as `previous_host_last_alive_at` and on every
    /// turn this recovery interrupts as its ending's `host_last_alive_at`,
    /// which a daemon continuing the task later measures from. A host that
    /// left no heartbeat, one from an earlier build, is judged by its latest
    /// event alone, later than the truth by at most its idle time.
    ///
    /// `keep` is given that time, or `None` where nothing was left running,
    /// before this recovery writes anything: the host keeps it in its own
    /// `host.lock` record, so a host that fails before its recovery records
    /// the time leaves it to the next rather than its own start. The host
    /// clears it once [`HostRecovery::finish`] has recorded it.
    ///
    /// # Errors
    ///
    /// Returns the store's error if the store cannot be read, or a daemon's
    /// `recovery.started` cannot be committed, and
    /// [`RuntimeError::Configuration`] if `keep` fails: a time not kept is
    /// not risked on this host's own failing later.
    pub fn begin_after(
        kind: HostKind,
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        artifacts: Arc<dyn ArtifactStore>,
        clock: Arc<dyn Clock>,
        previous: Option<PreviousHost>,
        keep: impl FnOnce(Option<oath_core::time::Timestamp>) -> std::io::Result<()>,
    ) -> RuntimeResult<Self> {
        // An agent program at work is measured as a turn is: it may work while
        // its delegator's turn waits, or no turn runs.
        let left_running =
            !session_repo::list_turns_with_status(&db.reader()?, TurnStatus::Running)?.is_empty()
                || oath_store::repository::program_task::unended(&db.reader()?)?
                    .iter()
                    .any(oath_core::program_agent::ProgramTask::is_running);
        let host_last_alive_at = if left_running {
            last_sign_of_life(&SqliteEventStore::from_writer(&writer), previous)?
        } else {
            None
        };
        keep(host_last_alive_at).map_err(|error| {
            RuntimeError::Configuration(format!(
                "the last sign of life of the host before this one cannot be kept in its host \
                 lock: {error}"
            ))
        })?;
        let started = {
            let clock = Arc::clone(&clock);
            move || {
                NewEvent::builder(
                    StreamRef::system(),
                    clock.now(),
                    DomainEvent::RecoveryStarted(RecoveryStarted {
                        previous_host_last_alive_at: host_last_alive_at,
                    }),
                )
                .build()
            }
        };
        let cause = match kind {
            HostKind::Daemon => DeferredCause::committed(Arc::clone(&writer), started)?,
            HostKind::Embedded => DeferredCause::new(Arc::clone(&writer), started),
        };
        Ok(Self {
            kind,
            db,
            writer,
            artifacts,
            clock,
            cause,
            counts: RecoveryCounts::default(),
            host_last_alive_at,
            state_dir: None,
            artifact_root: None,
            undo: crate::restore_points::UndoSettings::host(),
            policy: crate::policy_files::PolicyDirectories::none(),
            required: crate::required_checks::VerifySettings::none(),
            restored_waits: Vec::new(),
        })
    }

    /// The same recovery, reading the policy files `policy` names, the
    /// runtime's own (`RuntimeConfig::policy_directories`), for what they
    /// classify of a restore's folder.
    #[must_use]
    pub fn with_policy_directories(
        mut self,
        policy: crate::policy_files::PolicyDirectories,
    ) -> Self {
        self.policy = policy;
        self
    }

    /// The same recovery, every workspace service it builds holding
    /// `required`, the runtime's own (`RuntimeConfig::required_checks`).
    #[must_use]
    pub fn with_required_checks(
        mut self,
        required: crate::required_checks::VerifySettings,
    ) -> Self {
        self.required = required;
        self
    }

    /// The same recovery, a restore's own restore point scanned within
    /// `undo`, the host's `[undo]`: its bounds, its `include` and its
    /// `exclude`.
    #[must_use]
    pub fn with_undo(mut self, undo: Option<crate::restore_points::UndoSettings>) -> Self {
        if let Some(undo) = undo {
            self.undo = undo;
        }
        self
    }

    /// Steps 3 to 6: workspaces, processes, leases and memory, which need
    /// only the store, before the session runtime is built.
    ///
    /// # Errors
    ///
    /// Returns the error of the step that could not finish; the host must
    /// not serve.
    pub fn before_runtime(
        &mut self,
        state_dir: &Path,
        artifact_store: &LocalCasArtifactStore,
    ) -> RuntimeResult<()> {
        // 3. Workspaces, and the artifact store's temporaries beside them:
        //    neither is canonical, so their removal is not a change recovery
        //    records.
        let report = crate::workspaces::recover_workspaces(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            Arc::clone(&self.clock),
            state_dir,
            &self.cause,
            &self.required,
        )?;
        self.counts.journals_completed = count(report.completed.len());
        self.counts.journals_rolled_back = count(report.rolled_back.len());
        self.counts.views_ended = count(report.lost.len() + report.corrupt.len());
        self.state_dir = Some(state_dir.to_path_buf());
        self.artifact_root = Some(artifact_store.root().to_path_buf());
        let temporaries = artifact_store.clean_temporaries()?;
        if temporaries > 0 {
            tracing::info!(
                count = temporaries,
                "removed artifact temporaries a previous host left"
            );
        }
        // And what a person's `oath python add`, killed before its
        // environment was in place, left: its staging directory, whose
        // builder is gone. Nothing was recorded, so nothing canonical
        // changes.
        remove_dead_environment_builders(state_dir);
        // 4. First every sandbox a dead host left running on this machine,
        // whichever data directory it served, ended by its cgroup, so that
        //    what is recorded lost below is no longer running. Nothing
        //    canonical changes, so it is not a change recovery records; and a
        //    sweep that cannot read or end something says so in the log and the
        //    host starts: refusing to start would end nothing, and `oath
        //    doctor` reports what is left.
        let every_sandbox_ended = end_orphaned_sandboxes();
        // Then the folders' environments a person's `oath python add` set
        // aside when it made one again, which a kernel that mounted one
        // before could read for as long as it ran: none runs now, unless a
        // dead host's sandbox could not be ended, when they wait for a
        // later start (amended).
        if every_sandbox_ended {
            remove_retired_environments(state_dir);
            // And a runtime or a skill's environment the host made again
            // when it found it linked to `uv`'s cache, set aside as a
            // folder's is, and what a host killed while it copied one left.
            remove_environments_made_again(state_dir);
            // And the home of each server of an editor's that no person lets
            // run any more.
            crate::editor_servers::sweep_homes(&self.db, state_dir);
        }
        // And the egress gateways' sockets a dead host left, so a later
        // host finds no socket of a gateway nobody runs.
        remove_dead_hosts_sockets();
        remove_dead_hosts_program_runs();
        // Then kernels, then processes.
        self.counts.processes_lost = count(crate::workspaces::recover_processes(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            &self.cause,
            state_dir,
        )?);
        // A plugin's run, after its process: the run is stopped once its
        // process is known ended.
        self.counts.plugin_runs_stopped = count(
            crate::plugins::recover_plugins(
                &self.db,
                &self.writer,
                self.clock.as_ref(),
                &self.cause,
            )?
            .len(),
        );
        // And, at step 4's end, once every sandbox a dead host left is
        // ended, the folder half of every restore a dead host left
        // unsettled, with the store and the execution layer alone: its folder
        // completed or put back and its outcome recorded on its journal, which
        // `finish` ends. Where the sweep could not end every sandbox, none is
        // settled at this start.
        crate::restores::settle_folders(
            &self.db,
            &self.writer,
            &self.artifacts,
            &self.clock,
            state_dir,
            &self.undo,
            &self.policy,
            &self.cause,
            every_sandbox_ended,
            &self.required,
        )?;
        // 5. Route leases.
        self.counts.leases_ended = count(crate::leases::recover_leases(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            &self.cause,
        )?);
        // 6. Memory. Its records stay caused by the curation that implied
        // them, as they would have been had the host not stopped, so a
        // reader of the ledger finds them where it always has; they are
        // still recovery's changes, and counted.
        let (written, _purged) = crate::memory::MemoryHost::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            Arc::clone(&self.clock),
        )
        .recover()?;
        if written > 0 {
            self.cause.id()?;
        }
        self.counts.memory_records_written = count(written);
        // A session's deletion that a stopped host committed and did not
        // finish: its artifacts' content and its evaluation copies, finished as
        // a forget's purge is. Neither is a canonical change, so neither is a
        // change recovery records.
        crate::session::finish_deletions(&self.db, self.artifacts.as_ref(), state_dir);
        Ok(())
    }

    /// Steps 7 to 13: children, turns, operations, invocations and
    /// approvals, then `recovery.completed`.
    ///
    /// # Errors
    ///
    /// Returns the error of the step that could not finish; the host must
    /// not serve.
    pub fn finish(mut self, runtime: &InProcessSessionRuntime) -> RuntimeResult<Recovered> {
        // Before anything goes by what they say: the person's files, where a dead
        // host had written some of a change of their settings and not the rest.
        runtime.settle_begun_changes()?;
        // Every turn found running is interrupted, a child's in step 7 with
        // its child and the rest in step 8, so the count is taken first.
        let running =
            session_repo::list_turns_with_status(&self.db.reader()?, TurnStatus::Running)?;
        self.counts.turns_interrupted = count(running.len());
        // 7. Children.
        self.counts.children_lost = count(runtime.recover_children(&self.cause)?.len());
        //    And the agent programs a dead host left at work: each paused where
        //    it was, to be taken up with the turn that waits for it.
        self.counts.program_tasks_stopped =
            count(runtime.recover_programs(&self.cause, self.host_last_alive_at)?);
        // The rest of each restore whose folder half step 4 settled, before
        // step 8: its archive committed where it was not, and its completion or
        // its rollback's end. Calls no model.
        runtime.finish_restores(&self.cause)?;
        // 8. Turns, then the restore points of their spans a dead host left
        //    open, each closed by a scan of its folder, `RECOVERY`: never
        //    stopping the start, a folder it cannot reach left open for the
        //    next and for `oath doctor`.
        self.interrupt_turns()?;
        if let Some(points) = runtime.restore_points() {
            points.close_left_open(&self.cause);
        }
        // 9. Operations, and then the remote tasks whose sends they were,
        //    when no remote agent ever named them.
        self.settle_operations(runtime)?;
        if let Some(extensions) = runtime.extensions() {
            crate::remote_tasks::settle_unanswered(extensions, &self.cause)?;
        }
        // 10. Inference invocations.
        self.end_invocations()?;
        // 11. Grants.
        let swept =
            crate::grant_sweep::sweep(&self.db, &self.writer, self.clock.as_ref(), &self.cause)?;
        self.counts.grants_expired = swept.expired;
        self.counts.grants_invalidated = swept.invalidated;
        // 12. Approvals past their time (a failure here stops the host, as
        //     every step's does).
        self.counts.approvals_expired = count(
            runtime
                .approval_desk()
                .expire_lapsed(&self.cause)
                .map_err(|error| match error {
                    oath_execution::ApprovalError::Store(error) => RuntimeError::Store(error),
                    other => RuntimeError::Refused(other.to_string()),
                })?
                .len(),
        );
        // Then each root turn a restored store holds waiting whose wait is
        // over now, its child recorded `LOST` at step 7, its process at
        // step 4, its approval just expired, or a wait over before the
        // backup was taken: ended `INTERRUPTED` as step 8 ends a running
        // one, so its task waits for its person, held `RESTORED`, rather
        // than going on by itself against a folder that has moved since
        // the backup. After the expiry, so a wait it ended is known over; the
        // calls it held, `REQUESTED`, are then settled as step 9 settles an
        // interrupted turn's, an answer held for one released to the turn that
        // continues the task. Its task does not end, so step 11's sweep would
        // find nothing new.
        let restored = runtime.restored_waits()?;
        if !restored.is_empty() {
            for turn in &restored {
                self.interrupt(turn, RESTORED_WAIT_DETAIL)?;
                self.restored_waits.push(turn.id);
            }
            self.counts.turns_interrupted = self
                .counts
                .turns_interrupted
                .saturating_add(count(restored.len()));
            self.settle_operations(runtime)?;
        }
        // Then what undo no longer keeps, one expiry pass over each folder
        // the restore store holds anything of, and after it the restore
        // store's orphans: every scan of this start's own, step 4's
        // settling and step 8's closes, has committed by now, and the host
        // serves nothing yet. Neither stops the start.
        if let Some(points) = runtime.restore_points() {
            points.expire_at_start(&self.cause);
        }
        // Then the artifacts nothing references, after every step above has
        // named what it settled, so nothing recovery records is judged
        // unreferenced.
        self.collect_artifacts();
        // 13.
        let completed = match (self.kind, self.cause.committed_id()) {
            (HostKind::Daemon, started) | (HostKind::Embedded, started @ Some(_)) => {
                let mut event = NewEvent::builder(
                    StreamRef::system(),
                    self.clock.now(),
                    DomainEvent::RecoveryCompleted(RecoveryCompleted {
                        counts: self.counts,
                    }),
                );
                if let Some(started) = started {
                    event = event.caused_by(started);
                }
                Some(self.writer.commit(event.build(), Vec::new())?.id)
            }
            (HostKind::Embedded, None) => None,
        };
        if completed.is_some() && self.counts != RecoveryCounts::default() {
            tracing::info!(counts = ?self.counts, "recovered what a previous host left");
        }
        Ok(Recovered {
            counts: self.counts,
            completed,
        })
    }

    /// Step 12's last: collect the artifacts nothing references, stored more than
    /// the grace before, and the blobs no record names
    /// ([`oath_store::artifact::collection::collect`]). Caused by
    /// `recovery.started` when it removes a record. A collection that fails
    /// is logged and removes nothing, and the host starts: it settles
    /// nothing a later step or a served request reads, and a host refusing
    /// to start would collect nothing either.
    fn collect_artifacts(&self) {
        let Some(root) = &self.artifact_root else {
            return;
        };
        match oath_store::artifact::collection::collect(
            &self.writer,
            root,
            self.clock.now(),
            &self.cause,
        ) {
            Ok(collected) => {
                if collected.removed > 0 || collected.blobs_unlinked > 0 {
                    tracing::info!(
                        removed = collected.removed,
                        bytes = collected.bytes,
                        blobs = collected.blobs_unlinked,
                        "collected artifacts nothing references"
                    );
                }
            }
            Err(error) => {
                tracing::warn!(%error, "the artifacts nothing references could not be collected");
            }
        }
    }

    /// Step 8: end every turn still `RUNNING` `INTERRUPTED`, beside `FAILED`.
    /// Its task is not ended: it continues in a new turn. Its ending
    /// says why, and names the dead host's last sign of life, which a daemon
    /// continuing the task measures.
    fn interrupt_turns(&self) -> RuntimeResult<()> {
        let running =
            session_repo::list_turns_with_status(&self.db.reader()?, TurnStatus::Running)?;
        for turn in running {
            self.interrupt(&turn, INTERRUPTED_DETAIL)?;
        }
        Ok(())
    }

    /// End `turn` `INTERRUPTED`, beside `FAILED`, its ending saying why in
    /// `detail` and naming the dead host's last sign of life where this
    /// recovery read one: step 8's for a running turn, and step 12's for a
    /// waiting turn of a restored store.
    fn interrupt(&self, turn: &oath_core::session::Turn, detail: &str) -> RuntimeResult<()> {
        let session = session_repo::get(&self.db.reader()?, turn.session_id)?
            .ok_or(RuntimeError::SessionNotFound(turn.session_id))?;
        let mut event = NewEvent::builder(
            StreamRef::turn(turn.id),
            self.clock.now(),
            DomainEvent::TurnCompleted(TurnCompleted {
                turn_id: turn.id,
                status: TurnStatus::Failed,
                outcome: LoopOutcome::Interrupted,
                ending: Some(oath_core::session::TurnEnding {
                    host_last_alive_at: self.host_last_alive_at,
                    ..oath_core::session::TurnEnding::new(detail)
                }),
                // What it used before its host stopped.
                usage: crate::usage::of_turn_in(&self.db, turn.id)
                    .filter(|usage| usage.validate().is_ok()),
            }),
        )
        .principal(session.principal_id)
        .session(turn.session_id)
        .agent(turn.agent_id.unwrap_or(turn.root_agent_id));
        if let Some(task_id) = turn.task_id {
            event = event.task(task_id);
        }
        if let Some(cause) = self.cause.id()? {
            event = event.caused_by(cause);
        }
        let interrupted = self.writer.commit(
            event.build(),
            vec![StateMutation::CompleteTurn {
                turn_id: turn.id,
                status: TurnStatus::Failed,
            }],
        )?;
        // A root's turn that asked its person and stopped before it waited
        // leaves its question with no turn to answer: it is withdrawn, as a
        // cancelled turn's is. The task continues in a new turn, which may ask
        // again.
        if turn
            .agent_id
            .is_none_or(|agent| agent == turn.root_agent_id)
        {
            for question in oath_store::repository::person_question::list_pending_for_session(
                &self.db.reader()?,
                turn.session_id,
            )? {
                crate::questions::withdraw(
                    &self.writer,
                    self.clock.as_ref(),
                    session.principal_id,
                    question.id,
                    Some(interrupted.id),
                )?;
            }
        }
        Ok(())
    }

    /// Step 9: settle every operation a stopped host left, by
    /// [`settle_at_start`] over the evidence its strategy reads.
    fn settle_operations(&mut self, runtime: &InProcessSessionRuntime) -> RuntimeResult<()> {
        let events = SqliteEventStore::from_writer(&self.writer);
        let reads = Reads {
            db: &self.db,
            events: &events,
            artifacts: self.artifacts.as_ref(),
            state_dir: self.state_dir.as_deref(),
        };
        for operation in operation_repo::list_unsettled(&self.db.reader()?)? {
            if operation.status == OperationStatus::Unknown {
                continue;
            }
            let Assessed {
                found,
                evidence,
                settlement,
            } = assess(&reads, &operation)?;
            if settlement == Settlement::Leave {
                continue;
            }
            // A question its call raised waits for a turn that is gone: it
            // is withdrawn, and its grant, if one was answered and unspent,
            // stays for the resumed turn's equivalent request.
            if operation.status == OperationStatus::Requested {
                self.withdraw_questions(runtime, operation.id)?;
            }
            let target = found
                .arguments
                .as_ref()
                .and_then(crate::interruption::target_of);
            // A call a restored store's waiting turn held waited with it,
            // and was not stopped by its host.
            let why = if settlement == Settlement::Cancelled
                && operation.status == OperationStatus::Requested
                && found
                    .turn
                    .is_some_and(|turn| self.restored_waits.contains(&turn))
            {
                ended_with_restored_wait(&operation, target.as_deref())
            } else {
                why(&operation, target.as_deref(), settlement, evidence)
            };
            self.record(&operation, &found, settlement, why)?;
            match settlement {
                Settlement::Completed => self.counts.operations_completed += 1,
                Settlement::Failed => self.counts.operations_failed += 1,
                Settlement::Cancelled => self.counts.operations_cancelled += 1,
                Settlement::Unknown => self.counts.operations_unknown += 1,
                Settlement::Leave => {}
            }
        }
        Ok(())
    }

    /// Withdraw the pending questions an operation's call raised.
    fn withdraw_questions(
        &self,
        runtime: &InProcessSessionRuntime,
        operation_id: OperationId,
    ) -> RuntimeResult<()> {
        let pending: Vec<_> = approval_repo::list_pending(&self.db.reader()?)?
            .into_iter()
            .filter(|request| request.operation_id == Some(operation_id))
            .collect();
        let desk = runtime.approval_desk();
        for request in pending {
            match desk.cancel_caused(request.id, self.cause.id()?) {
                Ok(()) | Err(oath_execution::ApprovalError::NotPending { .. }) => {}
                Err(oath_execution::ApprovalError::Store(error)) => return Err(error.into()),
                Err(other) => return Err(RuntimeError::Refused(other.to_string())),
            }
        }
        Ok(())
    }

    /// Record a settlement with the operation's own event, caused by
    /// `recovery.started`.
    fn record(
        &self,
        operation: &Operation,
        found: &Found,
        settlement: Settlement,
        why: String,
    ) -> RuntimeResult<()> {
        let Some(status) = settlement.status() else {
            return Ok(());
        };
        let operation_id = operation.id;
        let (payload, error) = match settlement {
            Settlement::Completed => (
                DomainEvent::OperationCompleted(OperationCompleted {
                    operation_id,
                    observation: ContentRef::inline(why)?,
                    sources: Vec::new(),
                    evidence_authority: None,
                }),
                None,
            ),
            Settlement::Failed => (
                DomainEvent::OperationFailed(OperationFailed {
                    operation_id,
                    status,
                    error: why.clone(),
                }),
                Some(why),
            ),
            Settlement::Cancelled => (
                DomainEvent::OperationCancelled(OperationCancelled {
                    operation_id,
                    reason: why.clone(),
                }),
                Some(why),
            ),
            Settlement::Unknown => (
                DomainEvent::OperationUnknown(OperationUnknown {
                    operation_id,
                    reason: why.clone(),
                }),
                Some(why),
            ),
            Settlement::Leave => return Ok(()),
        };
        let attribute = |mut event: oath_core::event::NewEventBuilder| {
            event = event.principal(operation.principal_id);
            if let Some(session) = found.session {
                event = event.session(session);
            }
            if let Some(turn) = found.turn {
                event = event.turn(turn);
            }
            if let Some(task) = operation.task_id {
                event = event.task(task);
            }
            if let Some(agent) = operation.agent_id {
                event = event.agent(agent);
            }
            if let Some(workspace) = found.workspace {
                event = event.workspace(workspace);
            }
            event
        };
        let mut event = attribute(NewEvent::builder(
            StreamRef::operation(operation_id),
            self.clock.now(),
            payload,
        ));
        if let Some(cause) = self.cause.id()? {
            event = event.caused_by(cause);
        }
        // A call its host's death left unsent passes the answer held for it
        // to the continuing turn; one that was sent spent it at its dispatch,
        // and any still held is ended with it.
        let held = match settlement {
            Settlement::Cancelled => crate::grants::Held::Released,
            _ if operation.dispatched_at.is_some() => crate::grants::Held::Spent,
            _ => crate::grants::Held::EndedUnsent,
        };
        crate::grants::commit_with_held(
            &self.writer,
            event.build(),
            vec![StateMutation::SetOperationStatus {
                operation_id,
                status,
                error,
            }],
            operation_id,
            held,
            self.clock.now(),
            attribute,
        )?;
        Ok(())
    }

    /// Step 10: end every invocation still `STARTED` `UNKNOWN`. Whatever was
    /// waiting for it asks again, as a new invocation. A call in flight when
    /// its host stopped may have been billed, so one whose start recorded what
    /// it was admitted is billed at most that, which the turn resumed counts;
    /// one started before admission was recorded charges nothing, as before,
    /// since nothing says what it could have cost.
    fn end_invocations(&mut self) -> RuntimeResult<()> {
        let events = SqliteEventStore::from_writer(&self.writer);
        for invocation in inference_repo::list_started_invocations(&self.db.reader()?)? {
            let billing = invocation
                .admitted
                .map(|_| oath_core::inference::Billing::AtMost);
            let started = events
                .read(&EventQuery::for_stream(StreamRef::inference(invocation.id)).limit(1))?
                .into_iter()
                .next();
            let usage = Usage {
                input_tokens: 0,
                output_tokens: 0,
                reasoning_tokens: None,
                thinking_tokens: None,
                cached_input_tokens: None,
                cache_write_tokens: None,
                lasting_cache_write_tokens: None,
                sound_millis: None,
                price_percent: None,
                cost_micros: None,
                cost_source: None,
                provider_reported: false,
                searches: None,
            };
            let mut event = NewEvent::builder(
                StreamRef::inference(invocation.id),
                self.clock.now(),
                DomainEvent::InferenceInvocationCompleted(InferenceInvocationCompleted {
                    invocation_id: invocation.id,
                    // No answer was received, so no reason either: `ERROR`
                    // would say the provider failed, which nobody knows. The
                    // row's status is `UNKNOWN` and its finish reason absent.
                    finish_reason: oath_core::inference::FinishReason::Unknown,
                    usage,
                    structured_output_mechanism: None,
                    error_class: None,
                    // No answer, so nothing says what it carried.
                    reasoning_carried: None,
                    billing,
                    goes_on: false,
                }),
            );
            if let Some(started) = &started {
                event = like(event, started);
            }
            if let Some(cause) = self.cause.id()? {
                event = event.caused_by(cause);
            }
            self.writer.commit(
                event.build(),
                vec![StateMutation::CompleteInferenceInvocation {
                    invocation_id: invocation.id,
                    status: InvocationStatus::Unknown,
                    usage,
                    finish_reason: None,
                    structured_output_mechanism: None,
                    error_class: None,
                    reasoning_carried: None,
                    billing,
                }],
            )?;
            self.counts.invocations_unknown += 1;
        }
        Ok(())
    }
}

/// How a host's recovery would settle an operation a stopped host left,
/// foreseen from the store as it stands, for `oath doctor`.
#[derive(Debug, Clone)]
pub struct Foreseen {
    /// The operation.
    pub operation: Operation,
    /// What recovery would settle it as; [`Settlement::Leave`] for one a
    /// waiting turn holds, which its turn resumes.
    pub settlement: Settlement,
    /// Its publish's journal is still open: recovery first finishes or
    /// undoes the publish, and settles it `COMPLETED` or `FAILED` by which.
    pub journal_open: bool,
    /// The call as a reader recognises it: its tool and its target.
    pub described: String,
    /// Why, in the words recovery would record.
    pub why: String,
}

/// What a host's recovery would settle each operation a stopped host left
/// unsettled as, `UNKNOWN` ones aside, by the rules and the evidence
/// recovery itself uses; nothing is written.
///
/// Foreseen from the store as it stands, before recovery's earlier steps:
/// an `agents.cancel` of a child still in flight, which recovery ends lost
/// before settling the call and so settles `COMPLETED`, is foreseen as the
/// child stands, and a patch in a view of such a child is compared with the
/// view's files, which recovery will have ended.
///
/// # Errors
///
/// Returns the store's error.
pub fn foresee(
    db: &Arc<Database>,
    artifacts: &dyn ArtifactStore,
    state_dir: &Path,
) -> RuntimeResult<Vec<Foreseen>> {
    let events = SqliteEventStore::new(
        Arc::clone(db),
        Arc::new(oath_core::event::UpcasterRegistry::builtin()),
    );
    let reads = Reads {
        db,
        events: &events,
        artifacts,
        state_dir: Some(state_dir),
    };
    let mut out = Vec::new();
    for operation in operation_repo::list_unsettled(&db.reader()?)? {
        if operation.status == OperationStatus::Unknown {
            continue;
        }
        let Assessed {
            found,
            evidence,
            settlement,
        } = assess(&reads, &operation)?;
        let journal_open = operation.recovery_strategy == RecoveryStrategy::JournalReconcile
            && changeset_repo::journal_for_operation(&db.reader()?, operation.id)?
                .is_some_and(|journal| journal.status == PublishJournalStatus::Open);
        let target = found
            .arguments
            .as_ref()
            .and_then(crate::interruption::target_of);
        let described = crate::interruption::described(&operation.kind, target.as_deref());
        let why = if journal_open {
            format!(
                "{described} was publishing when its host stopped; recovery finishes or undoes \
                 the publish, and settles it by which"
            )
        } else if settlement == Settlement::Leave {
            match held_for_sign_in(db, &events, &operation, &found)? {
                // What doctor says of a call a sign-in holds is that
                // it was never sent and what lets it go on.
                Some(name) => format!(
                    "{described} waits for its person to sign in to integration {name} and was \
                     never sent; once they sign in (`oath extension login {name}`) its turn \
                     resumes it and it is sent once"
                ),
                None => format!("{described} waits for its turn, which resumes it"),
            }
        } else {
            why(&operation, target.as_deref(), settlement, evidence)
        };
        out.push(Foreseen {
            operation,
            settlement,
            journal_open,
            described,
            why,
        });
    }
    Ok(out)
}

/// The name of the integration whose sign-in `operation`'s waiting turn
/// holds it for, if it is one of the calls that turn holds for a sign-in;
/// `None` for a call held for anything else.
fn held_for_sign_in(
    db: &Database,
    events: &SqliteEventStore,
    operation: &Operation,
    found: &Found,
) -> RuntimeResult<Option<String>> {
    let (Some(turn_id), Some(session_id)) = (found.turn, found.session) else {
        return Ok(None);
    };
    let Some(turn) = session_repo::get_turn(&db.reader()?, turn_id)? else {
        return Ok(None);
    };
    let ledger = events.read(&EventQuery::for_session(session_id))?;
    let Some(held) = crate::session::held_sign_in_calls(db, &turn, &ledger)?
        .into_iter()
        .find(|call| call.operation_id == operation.id)
    else {
        return Ok(None);
    };
    Ok(Some(
        oath_store::repository::extension::get_integration(&db.reader()?, held.integration_id)?
            .map_or_else(|| held.integration_id.to_string(), |i| i.name),
    ))
}

/// What recovery reads to settle an operation, which `doctor` reads too
/// to foresee it.
struct Reads<'a> {
    db: &'a Database,
    events: &'a SqliteEventStore,
    artifacts: &'a dyn ArtifactStore,
    /// Where the host keeps its views; without it, a patch's files cannot
    /// be compared.
    state_dir: Option<&'a Path>,
}

/// How recovery settles one operation, and what it read to decide.
struct Assessed {
    found: Found,
    evidence: Evidence,
    settlement: Settlement,
}

/// How recovery settles `operation`, by [`settle_at_start`] over the
/// evidence its strategy reads. Reads only.
fn assess(reads: &Reads<'_>, operation: &Operation) -> RuntimeResult<Assessed> {
    let found = Found::read(reads.db, reads.events, reads.artifacts, operation)?;
    let held = match found.turn {
        Some(turn) => session_repo::get_turn(&reads.db.reader()?, turn)?
            .is_some_and(|turn| turn.status == TurnStatus::Waiting),
        None => false,
    };
    // An older host took a person's publish from `AUTHORIZED` straight to its
    // journal, never started or marked, so one it left with a journal was sent,
    // and its journal says how it ended. This build marks a publish before its
    // journal opens, so only an older build's row is `AUTHORIZED` with one.
    let legacy_publish = operation.status == OperationStatus::Authorized
        && operation.kind == "changeset.publish"
        && changeset_repo::journal_for_operation(&reads.db.reader()?, operation.id)?.is_some();
    let (status, dispatched) = if legacy_publish {
        (OperationStatus::Started, true)
    } else {
        (operation.status, operation.dispatched_at.is_some())
    };
    let evidence = if status == OperationStatus::Started && dispatched {
        evidence(reads, operation, &found)?
    } else {
        Evidence::Nothing
    };
    let settlement = settle_at_start(
        status,
        dispatched,
        operation.recovery_strategy,
        held,
        evidence,
    );
    Ok(Assessed {
        found,
        evidence,
        settlement,
    })
}

/// What its strategy reads, for an operation that was started and
/// marked dispatched.
fn evidence(reads: &Reads<'_>, operation: &Operation, found: &Found) -> RuntimeResult<Evidence> {
    let reader = reads.db.reader()?;
    let events = reads.events;
    Ok(match operation.recovery_strategy {
        RecoveryStrategy::JournalReconcile => {
            match changeset_repo::journal_for_operation(&reader, operation.id)? {
                Some(journal) => match journal.status {
                    PublishJournalStatus::Completed => Evidence::Journal(JournalFound::Published),
                    PublishJournalStatus::RolledBack => Evidence::Journal(JournalFound::RolledBack),
                    // Step 3 closes every journal or stops the host.
                    PublishJournalStatus::Open => Evidence::Nothing,
                },
                // A publish is marked before its journal opens, and no
                // journal means no file changed.
                None if operation.kind == "changeset.publish" => {
                    Evidence::Journal(JournalFound::Absent)
                }
                None => Evidence::Files(files(reads, found)?),
            }
        }
        RecoveryStrategy::ReconcileAgentRegistry => {
            if operation.kind == "agents.cancel"
                && let Some(task) = found.argument("program_task_id")
            {
                // As a child's: settled when the program's task has ended.
                Evidence::Recorded(
                    task.parse()
                        .ok()
                        .map(|id| oath_store::repository::program_task::get(&reader, id))
                        .transpose()?
                        .flatten()
                        .is_some_and(|task| task.ended_at.is_some()),
                )
            } else if operation.kind == "agents.cancel" {
                // Settled when the child has ended by any status, `LOST`
                // included: cancelling it again would change nothing.
                match found.argument("agent_id") {
                    Some(child) => Evidence::Recorded(
                        child
                            .parse::<AgentId>()
                            .ok()
                            .map(|child| agent_repo::get_agent(&reader, child))
                            .transpose()?
                            .flatten()
                            .is_some_and(|child| child.status.is_terminal()),
                    ),
                    None => Evidence::Nothing,
                }
            } else {
                match (found.requested_by, recorded_by(&operation.kind)) {
                    (Some(requested_by), Some(types)) => {
                        let caused = events.read(&EventQuery {
                            caused_by: Some(requested_by),
                            ..EventQuery::default()
                        })?;
                        Evidence::Recorded(
                            caused
                                .iter()
                                .any(|event| types.contains(&event.event_type.as_str())),
                        )
                    }
                    _ => Evidence::Nothing,
                }
            }
        }
        RecoveryStrategy::ReconcileSupervisor => Evidence::ProcessRecorded(
            !process_repo::list_for_operation(&reader, operation.id)?.is_empty(),
        ),
        _ => Evidence::Nothing,
    })
}

/// What a patch's files hold now, against the digests its mark carries. A view
/// that is gone, a path that no longer resolves inside its workspace, or a mark
/// with no files cannot be compared.
fn files(reads: &Reads<'_>, found: &Found) -> RuntimeResult<FilesFound> {
    let (Some(workspace_id), false) = (found.workspace, found.files.is_empty()) else {
        return Ok(FilesFound::Otherwise);
    };
    let reader = reads.db.reader()?;
    let Some(workspace) = workspace_repo::get(&reader, workspace_id)? else {
        return Ok(FilesFound::Otherwise);
    };
    if workspace.status.is_terminal() {
        return Ok(FilesFound::Otherwise);
    }
    let Some(state_dir) = reads.state_dir else {
        return Ok(FilesFound::Otherwise);
    };
    let directory = oath_execution::isolation::workspace_directory(state_dir, &workspace);
    let Ok(root) = oath_execution::WorkspaceRoot::open(&directory) else {
        return Ok(FilesFound::Otherwise);
    };
    let mut after = true;
    let mut before = true;
    for file in &found.files {
        // Resolved and read through handles, as the file tools read: a
        // FIFO or a link a process left in the folder is neither waited on
        // nor followed out of it.
        let Ok(now) = root.file_hash(&file.path) else {
            return Ok(FilesFound::Otherwise);
        };
        after &= now == file.after;
        before &= now == file.before;
    }
    Ok(match (after, before) {
        (true, _) => FilesFound::AsAfter,
        (false, true) => FilesFound::AsBefore,
        (false, false) => FilesFound::Otherwise,
    })
}

/// What the ledger says of an operation beyond its row: the turn, session
/// and workspace it ran in, the event its call's effects cite as their
/// cause, its arguments, and the files its dispatch mark named.
#[derive(Debug, Default)]
struct Found {
    turn: Option<oath_core::ids::TurnId>,
    session: Option<oath_core::ids::SessionId>,
    workspace: Option<oath_core::ids::WorkspaceId>,
    /// What its call's effects are caused by: `operation.authorized`'s
    /// cause, the binding the capability was given.
    requested_by: Option<EventId>,
    arguments: Option<serde_json::Value>,
    files: Vec<oath_core::event::DispatchedFile>,
}

impl Found {
    fn read(
        db: &Database,
        events: &SqliteEventStore,
        artifacts: &dyn ArtifactStore,
        operation: &Operation,
    ) -> RuntimeResult<Self> {
        let mut found = Self::default();
        let own = events.read(&EventQuery::for_stream(StreamRef::operation(operation.id)))?;
        let request = operation_repo::request_event(&db.reader()?, operation.id)?
            .map(|id| events.read_one(id))
            .transpose()?
            .flatten();
        for event in request.iter().chain(&own) {
            found.turn = found.turn.or(event.turn_id);
            found.session = found.session.or(event.session_id);
            found.workspace = found.workspace.or(event.workspace_id);
            match &event.payload {
                DomainEvent::ToolCallRequested(requested) => {
                    // An argument too large to be inline is read from its
                    // artifact; one that cannot be read names no target.
                    found.arguments = match &requested.arguments {
                        ContentRef::Inline { text, .. } => serde_json::from_str(text).ok(),
                        ContentRef::Artifact { artifact_id, .. } => artifacts
                            .get(*artifact_id)
                            .ok()
                            .and_then(|bytes| serde_json::from_slice(&bytes).ok()),
                    };
                }
                DomainEvent::OperationAuthorized(_) => {
                    found.requested_by = found.requested_by.or(event.causation_id);
                }
                DomainEvent::OperationDispatched(dispatched) => {
                    found.files.clone_from(&dispatched.files);
                }
                _ => {}
            }
        }
        Ok(found)
    }

    fn argument(&self, name: &str) -> Option<&str> {
        self.arguments.as_ref()?.get(name)?.as_str()
    }
}

/// The events a store-local tool's call commits with its effect, by which a
/// host that stopped before its outcome was recorded tells whether it took
/// effect. Each is committed in the same transaction as the record it
/// describes, and caused by the call's request.
fn recorded_by(tool: &str) -> Option<&'static [&'static str]> {
    Some(match tool {
        "agents.delegate" => &["agent.admitted"],
        crate::program_tasks::TOOL => &["program_task.created"],
        // A child again, or a program's task taken up.
        "agents.restart" => &["agent.admitted", "program_task.extended"],
        "agents.message" => &["agent.message.sent", "program_task.message.sent"],
        "memory.note" => &["working_memory.item.created", "working_memory.item.expired"],
        "memory.propose" => &["memory.proposal.created", "memory.proposal.refused"],
        _ => return None,
    })
}

/// Why recovery settled an operation as it did, in the words the resumed
/// turn's model and a person read: the call named by its tool and its target,
/// and an uncertain one words, that the host could not confirm the result and
/// so did not retry it.
fn why(
    operation: &Operation,
    target: Option<&str>,
    settlement: Settlement,
    evidence: Evidence,
) -> String {
    let tool = &crate::interruption::described(&operation.kind, target);
    match (settlement, operation.status, evidence) {
        (Settlement::Cancelled, OperationStatus::Requested | OperationStatus::Authorized, _) => {
            format!("{tool} never ran: its host stopped before it started")
        }
        (Settlement::Cancelled, _, _) if operation.dispatched_at.is_none() => {
            format!("{tool} never ran: its host stopped before it was sent")
        }
        (Settlement::Cancelled, _, Evidence::Nothing) => format!(
            "{tool} changed nothing, and its result was lost when its host stopped; it was not run again"
        ),
        (Settlement::Cancelled, _, Evidence::Journal(_)) => {
            format!("{tool} never ran: its host stopped before its publish began")
        }
        (Settlement::Cancelled, _, Evidence::Files(_)) => {
            format!("{tool} never ran: its files are as they were before it")
        }
        (Settlement::Cancelled, _, Evidence::Recorded(_)) => {
            format!("{tool} never ran: its host stopped before recording it")
        }
        (Settlement::Cancelled, _, Evidence::ProcessRecorded(_)) => {
            format!("{tool} never ran: its host stopped before starting its process")
        }
        (Settlement::Completed, _, Evidence::Journal(_)) => {
            format!("{tool} completed: its host finished the publish when it started again")
        }
        (Settlement::Completed, _, Evidence::Files(_)) => {
            format!("{tool} completed: its files hold what it wrote")
        }
        (Settlement::Completed, _, _) => {
            format!("{tool} completed: its host recorded it before stopping")
        }
        (Settlement::Failed, _, _) => {
            format!("{tool} did not take effect: its host undid the publish when it started again")
        }
        (Settlement::Unknown, _, Evidence::ProcessRecorded(_)) => format!(
            "{tool} may have started its process before its host stopped. The host could not \
             confirm the result, so it did not retry it."
        ),
        _ => format!(
            "{tool} may have taken effect before its host stopped. The host could not confirm \
             the result, so it did not retry it."
        ),
    }
}

/// `event` with the envelope `like` was recorded under.
fn like(
    mut event: oath_core::event::NewEventBuilder,
    like: &EventEnvelope,
) -> oath_core::event::NewEventBuilder {
    if let Some(principal) = like.principal_id {
        event = event.principal(principal);
    }
    if let Some(session) = like.session_id {
        event = event.session(session);
    }
    if let Some(turn) = like.turn_id {
        event = event.turn(turn);
    }
    if let Some(task) = like.task_id {
        event = event.task(task);
    }
    if let Some(agent) = like.agent_id {
        event = event.agent(agent);
    }
    event
}

/// Step 4's first part: end the sandboxes no live host owns, and log what was
/// done and what could not be; whether every one found was ended.
fn end_orphaned_sandboxes() -> bool {
    #[cfg(target_os = "linux")]
    {
        let sweep = oath_execution::sandbox::orphans::end_orphaned_sandboxes();
        for orphan in &sweep.ended {
            tracing::info!(cgroup = %orphan.cgroup.display(), owner = ?orphan.owner,
                processes = orphan.processes,
                "ended a sandbox no live host owned");
        }
        for scope in &sweep.scopes_stopped {
            tracing::info!(%scope, "stopped a dead host's scope");
        }
        for failure in &sweep.failures {
            tracing::warn!(%failure,
                "a sandbox no live host owns could not be found or ended; the host starts anyway");
        }
        sweep.failures.is_empty()
    }
    #[cfg(not(target_os = "linux"))]
    true
}

/// Step 4's: remove the folders' environments a person's `oath python add`
/// set aside when it made one again, and log what was done and what could
/// not be. Nothing was recorded of them, so nothing canonical changes.
fn remove_retired_environments(data_dir: &Path) {
    let (removed, failures) =
        oath_execution::python::kernel_env::KernelEnvironments::new(data_dir).remove_retired();
    for dir in &removed {
        tracing::info!(directory = %dir.display(),
            "removed a folder's environment that one made again replaced");
    }
    for failure in &failures {
        tracing::warn!(%failure,
            "a folder's environment set aside could not be removed; the host starts anyway");
    }
}

/// Step 4's: remove the runtimes and the skills' environments the host set
/// aside when it made one again, linked to `uv`'s cache, and the copies a
/// killed host left half made, logging what was done and what could not be.
/// Nothing was recorded of them, so nothing canonical changes.
fn remove_environments_made_again(data_dir: &Path) {
    let roots = [
        data_dir.join("python"),
        oath_execution::python::skill_env::SkillEnvironments::new(data_dir)
            .root()
            .to_path_buf(),
    ];
    for root in roots {
        let (removed, failures) = oath_execution::python::cache_links::remove_set_aside(
            &root,
            &oath_execution::sandbox::orphans::Proc,
        );
        for dir in &removed {
            tracing::info!(directory = %dir.display(),
                "removed an environment that one made again replaced");
        }
        for failure in &failures {
            tracing::warn!(%failure,
                "an environment set aside could not be removed; the host starts anyway");
        }
    }
}

/// Step 3's last part: remove the staging directories of kernel
/// environments whose builder, by pid and start time, is gone, and log what
/// was done and what could not be. A live builder's, another process's
/// `oath python add` still running, is left alone.
fn remove_dead_environment_builders(data_dir: &Path) {
    let (removed, failures) = oath_execution::python::kernel_env::KernelEnvironments::new(data_dir)
        .remove_dead_builders(&oath_execution::sandbox::orphans::Proc);
    for dir in &removed {
        tracing::info!(directory = %dir.display(),
            "removed a folder's environment a killed `oath python add` left half made");
    }
    for failure in &failures {
        tracing::warn!(%failure,
            "a half-made environment could not be removed; the host starts anyway");
    }
}

/// Step 4's second part: remove the directories of egress gateway sockets
/// every dead host left in the runtime directory, and log what was done and
/// what could not be. Nothing canonical changes, as with the sandboxes.
fn remove_dead_hosts_sockets() {
    let Some(root) = oath_execution::egress::default_root() else {
        return;
    };
    let sweep =
        oath_execution::egress::remove_dead_hosts(&root, &oath_execution::sandbox::orphans::Proc);
    for removed in &sweep.removed {
        tracing::info!(directory = %removed.display(),
            "removed the egress gateway sockets a dead host left");
    }
    for failure in &sweep.failures {
        tracing::warn!(%failure,
            "the egress gateway sockets a dead host left could not be removed; the host starts anyway");
    }
}

/// The same of what every dead host's agent programs were started from, a copy
/// of a sign-in among it, which its host removed as each ended.
fn remove_dead_hosts_program_runs() {
    use oath_execution::program_agent::start;
    let Some(root) = start::default_root() else {
        return;
    };
    let sweep = start::remove_dead_hosts(&root, &oath_execution::sandbox::orphans::Proc);
    for removed in &sweep.removed {
        tracing::info!(directory = %removed.display(),
            "removed what a dead host's agent programs were started from");
    }
    for failure in &sweep.failures {
        tracing::warn!(%failure,
            "what a dead host's agent programs were started from could not be removed; the host \
             starts anyway");
    }
}

/// Why a turn recovery interrupted ended, in the person's words.
pub const INTERRUPTED_DETAIL: &str = "its host stopped while it was running";

/// Why a waiting turn of a restored store a start's recovery ended so its
/// task waits for its person ended, in the person's words.
pub const RESTORED_WAIT_DETAIL: &str = "the store was restored from a backup while it waited";

/// Why a call a restored store's waiting turn held, settled once its turn
/// was ended for its person, ended: it waited with its turn, and nothing of it
/// was run.
fn ended_with_restored_wait(operation: &Operation, target: Option<&str>) -> String {
    format!(
        "{} was not answered: the store was restored from a backup while its turn waited, \
         and the turn was ended for you to continue; nothing of it was run again",
        crate::interruption::described(&operation.kind, target)
    )
}

/// How many of the store's latest events [`last_sign_of_life`] looks back
/// through for one a restore did not write.
///
/// **Provisional**: a restore writes one `store.restored`, and a store restored
/// again and again with nothing run between holds one for each; past this many
/// in a row the latest event's own time stands.
const RESTORED_LOOKBACK: u64 = 64;

/// The last sign of life of the host `previous` describes: the later of
/// its `host.lock` record's heartbeat and the latest event's commit, or
/// the time a host after it read so before failing, whose own events are
/// later. `None` with neither.
///
/// The latest event is the latest no restore wrote: a `store.restored` is `oath
/// restore`'s, not the act of the host that ran the restored turns, whose last
/// sign of life is the backup's own latest event.
fn last_sign_of_life(
    events: &dyn oath_store::EventStore,
    previous: Option<PreviousHost>,
) -> RuntimeResult<Option<oath_core::time::Timestamp>> {
    let heartbeat = match previous {
        Some(PreviousHost::KnownAliveAt(known)) => return Ok(Some(known)),
        Some(PreviousHost::BeatAt(beat)) => Some(beat),
        None => None,
    };
    let latest = match events.head()? {
        Some(head) => {
            let window = events.read(&EventQuery {
                after_global_seq: Some(oath_core::event::GlobalSeq::new(
                    head.get().saturating_sub(RESTORED_LOOKBACK),
                )),
                through_global_seq: Some(head),
                ..EventQuery::default()
            })?;
            window
                .iter()
                .rev()
                .find(|event| !matches!(event.payload, DomainEvent::StoreRestored(_)))
                .or_else(|| window.last())
                .map(|event| event.recorded_at)
        }
        None => None,
    };
    Ok(match (heartbeat, latest) {
        (Some(beat), Some(event)) => Some(beat.max(event)),
        (beat, event) => beat.or(event),
    })
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}
