//! A restore's plan: what undoing a turn, restoring to before one, or a
//! redo would do, leave and ask, read from the restore points of the
//! session's history and from the folder now, changing nothing.
//!
//! # The target's spans
//!
//! A session's history is its line: its own spans, then each ancestor's up
//! to the cut its descendant was forked at, all in its one folder, ordered by
//! the ledger position of each restore point's taking. Undoing a turn, or
//! restoring to before it, reverses every span of the line after the cut of the
//! checkpoint the turn's first span names, newest first, the conversation then
//! forking from that checkpoint: so where the checkpoint before the turn could
//! not be written and the turn names an earlier one, **the target widens** to
//! every turn after it, and the plan says so. A redo reverses the restore's own
//! span, in the original's line, while the fork it made has started no turn.
//!
//! **Refused**, each saying why and how to go on: a target that would
//! reverse a span of another session that is not archived, since that
//! session may still hold work of its own in the folder; one of whose spans
//! is still open, or expired, or holds nothing; and a session that is
//! archived, or another principal's.
//!
//! # Asked as a turn ends
//!
//! A root turn's span is closed by a scan right after its `turn.completed`
//! (`crate::restore_points`), so a plan or a restore asked the moment a
//! turn ends, as a client that saw the end asks it, would find the span
//! open, or not yet taken, and be refused. Where the session's latest root
//! turn has ended and this host has a span of it still to close, the plan
//! and the restore first wait for that close, on the calling thread, at
//! most [`oath_core::restore::SPAN_CLOSE_WAIT`], and then go on as asked
//! (the remedy record carried). Nothing else is waited for: a turn that runs or
//! waits, and a span a host that stopped left open, which no live host will
//! close, are refused at once, as before.
//!
//! # Read only
//!
//! Computing a plan records nothing and writes nothing: the folder is read
//! by a walk that stores nothing (`oath_execution::isolation::restore::plan`),
//! the store is only read, and no event is committed.

use std::collections::{BTreeMap, BTreeSet};

use oath_core::artifact::{ContentDigest, DigestAlgorithm};
use oath_core::event::GlobalSeq;
use oath_core::ids::{CheckpointId, PrincipalId, SessionId, TurnId};
use oath_core::restore::{
    ArchiveEnding, ChangeWriter, MAX_CANNOT_UNDO_NAMED, PlanNames, RestoreCoverage,
    RestoreDisposition, RestoreJournalStatus, RestorePlan, RestorePoint, RestorePointReason,
    RestorePointStatus, RestoreTarget, UndoneOperation, WritableProcess,
};
use oath_core::session::{Session, SessionStatus, TurnStatus};
use oath_execution::isolation::restore::FolderLocks;
use oath_execution::isolation::restore::plan::{FolderPlanRequest, PlanSpan, plan_digest};
use oath_store::repository::{
    kernel as kernel_repo, process as process_repo, remote_task as remote_repo,
    restore as restore_rows, runtime_checkpoint, session as session_repo,
    workspace as workspace_repo,
};

use super::InProcessSessionRuntime;
use crate::error::{RuntimeError, RuntimeResult};

/// The capabilities whose effect reaches beyond the folder: an MCP call, a
/// remote agent's task or an agent program's, and what a process granted the
/// network sent. A call to
/// an executable skill's export reaches beyond it too, found by its tool's name
/// ([`SKILL_TOOL_PREFIX`]).
pub(crate) const OUTWARD_CAPABILITIES: &[&str] = &[
    "integration.mcp.read",
    "integration.mcp.write",
    "integration.a2a.delegate",
    "integration.program.delegate",
    "network.connect",
    "network.lan",
    "browser.signed_in",
    "browser.send",
    "browser.send_secret",
    "browser.trust",
];

/// The prefix of an executable skill's tools (`oath_core::extension`'s
/// `skill.<skill>.<export>`), each a call that reaches beyond the folder.
pub(crate) const SKILL_TOOL_PREFIX: &str = "skill.";

/// What a person asks a restore's plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreAsk {
    /// What it undoes.
    pub target: RestoreTarget,
    /// The paths the person named to overwrite, include and leave.
    pub names: PlanNames,
    /// Whether the plan carries the unified difference of the text files
    /// it would write.
    pub diff: bool,
}

/// One session of a line, with the cut its descendant was forked at, past
/// which none of its spans is the line's: `None` for the session itself.
#[derive(Debug)]
pub(super) struct LineSession {
    pub(super) session: Session,
    pub(super) until: Option<GlobalSeq>,
}

/// One span of a line, with the ledger position of its taking.
#[derive(Debug, Clone)]
pub(super) struct LineSpan {
    pub(super) point: RestorePoint,
    pub(super) seq: GlobalSeq,
}

/// How a plan names a span to the person.
fn label(point: &RestorePoint) -> String {
    match (point.turn_id, point.restore_id) {
        (Some(turn), _) if point.reason == RestorePointReason::TurnResumed => {
            format!("turn {turn} (after a wait)")
        }
        (Some(turn), _) => format!("turn {turn}"),
        (None, Some(restore)) => format!("restore {restore}"),
        (None, None) => format!("restore point {}", point.id),
    }
}

/// Whether an operation reached beyond the folder, and the capability that
/// did: one of [`OUTWARD_CAPABILITIES`], or an executable skill's call.
pub(super) fn outward(operation: &restore_rows::TurnOperation) -> Option<String> {
    operation
        .capabilities
        .iter()
        .find(|capability| OUTWARD_CAPABILITIES.contains(&capability.as_str()))
        .cloned()
        .or_else(|| {
            operation.tool.starts_with(SKILL_TOOL_PREFIX).then(|| {
                operation
                    .capabilities
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "skill".to_owned())
            })
        })
}

/// What the person is told plainly of every undo.
const TOLD_OF_AN_UNDO: &[&str] = &[
    "Your own message for each undone turn leaves the conversation with it: type it again if \
     you still want it.",
    "Undo erases nothing that was said: the undone turns stay in the archived session, and are \
     purged only by deleting the sessions of its line, newest first.",
    "After an undo the agent asks again for approvals already given, since the conversation's \
     new session is given its authority anew.",
    "A secret path is never put back.",
    "Every folder a session works in is copied into the host's data directory, within its \
     bounds, so that it can be put back.",
];

impl InProcessSessionRuntime {
    /// The plan of a restore of `session_id`'s folder that `ask` names, as
    /// `by` would make it (module documentation): every path's disposition
    /// and why, the checkpoint and the session the conversation forks from
    /// and the turn it returns to before, what cannot be undone, what the
    /// archive ends, who else works in the folder, its filesystem, what the
    /// person is told, and the digest a restore of it is made at. Read only:
    /// it records nothing and writes nothing.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session or
    /// one that is not `by`'s; [`RuntimeError::Refused`] for a host that
    /// keeps no restore points, an archived session, a name that is no
    /// workspace path, and a target refused (module documentation), each
    /// saying why and how to go on; and the store's or the walk's error.
    /// Asked just after a root turn ended, it first waits for this host to
    /// close the turn's span, at most the host's bound (module
    /// documentation, "Asked as a turn ends").
    pub fn plan_restore(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        ask: &RestoreAsk,
    ) -> RuntimeResult<RestorePlan> {
        if let Some(points) = self.restore_points()
            && let Some(turn) = self.ended_root_turn(by, session_id)
        {
            // At once where this host holds no span of it live, as for one
            // a host that stopped left open.
            points.live().wait_for(turn, points.close_wait());
        }
        self.plan_restore_holding(by, session_id, ask, None)
    }

    /// The latest root turn of `session_id`, a session of `by`'s, where it
    /// has ended: a span of it this host has still to close is what a plan
    /// or a restore asked just after the turn's end waits for (module
    /// documentation, "Asked as a turn ends"). `None` for a turn that runs
    /// or waits, refused at once, and for a session that is not `by`'s,
    /// whose wait would say it exists; and where the store cannot be read,
    /// the plan then reading it again and saying why.
    pub(super) fn ended_root_turn(&self, by: PrincipalId, session_id: SessionId) -> Option<TurnId> {
        let reader = self.db.reader().ok()?;
        session_repo::get(&reader, session_id)
            .ok()
            .flatten()
            .filter(|session| session.principal_id == by)?;
        // A child's turn takes no span, and one begun during the root's is
        // listed after it.
        let latest = session_repo::list_turns(&reader, session_id)
            .ok()?
            .into_iter()
            .rev()
            .find(|turn| {
                turn.agent_id
                    .is_none_or(|agent| agent == turn.root_agent_id)
            })?;
        if matches!(latest.status, TurnStatus::Running | TurnStatus::Waiting) {
            return None;
        }
        Some(latest.id)
    }

    /// [`Self::plan_restore`], its walk of the folder under `held`, the
    /// folder's locks a restore holds from its first step, or under locks it
    /// takes and lets go itself where `None`: so a restore verifies its plan
    /// under the locks it goes on holding, and never asks for them again.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn plan_restore_holding(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        ask: &RestoreAsk,
        held: Option<&FolderLocks>,
    ) -> RuntimeResult<RestorePlan> {
        let points = self.restore_points().ok_or_else(|| {
            RuntimeError::Refused(
                "this host keeps no restore points, so nothing can be undone".to_owned(),
            )
        })?;
        ask.names.validate().map_err(|error| {
            RuntimeError::Refused(format!("a path named for the restore is no path: {error}"))
        })?;
        let reader = self.db.reader()?;
        let session = session_repo::get(&reader, session_id)?
            .filter(|session| session.principal_id == by)
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        if session.status == SessionStatus::Archived {
            // One a restore continued elsewhere names the session its
            // conversation continues in, which is the one to undo or redo.
            return Err(RuntimeError::Refused(
                match restore_rows::continued_in(&reader, session_id)? {
                    Some(restore_rows::Continuation::In(continues)) => format!(
                        "the session is archived: a restore continued its conversation in \
                         session {continues}; undo or redo from that session, or unarchive \
                         this one"
                    ),
                    _ => "the session is archived: unarchive it to undo its turns".to_owned(),
                },
            ));
        }
        let folder = workspace_repo::of_session(&reader, session_id)?.ok_or_else(|| {
            RuntimeError::Refused("the session works in no folder to put back".to_owned())
        })?;
        let line = line_of(&self.db, &session)?;
        let spans = spans_of(&self.db, &line, folder.id)?;
        let statuses: BTreeMap<SessionId, SessionStatus> = line
            .iter()
            .map(|member| (member.session.id, member.session.status))
            .collect();

        let mut notes: Vec<String> = Vec::new();
        let (set, checkpoint, returns_before) = match ask.target {
            RestoreTarget::Turn { turn_id } | RestoreTarget::Before { turn_id } => {
                let (set, checkpoint, returns_before) = turn_set(&self.db, &spans, turn_id)?;
                if returns_before != turn_id {
                    notes.push(format!(
                        "The checkpoint before turn {turn_id} could not be written, so the \
                         conversation and the folder go back to before turn {returns_before}, \
                         every turn after it undone."
                    ));
                }
                (set, Some(checkpoint), Some(returns_before))
            }
            RestoreTarget::Restore { restore_id } => {
                let journal = restore_rows::journal(&reader, restore_id)?.ok_or_else(|| {
                    RuntimeError::Refused(format!("there is no restore {restore_id} to redo"))
                })?;
                if journal.status != RestoreJournalStatus::Completed {
                    return Err(RuntimeError::Refused(format!(
                        "restore {restore_id} did not complete, so there is nothing to redo"
                    )));
                }
                if journal.fork_session_id != Some(session_id) {
                    return Err(RuntimeError::Refused(format!(
                        "restore {restore_id}'s conversation does not continue in this \
                         session: redo it from the session that continues it"
                    )));
                }
                if !session_repo::list_turns(&reader, session_id)?.is_empty() {
                    return Err(RuntimeError::Refused(
                        "the conversation's session has started a turn of its own, so its work \
                         stands on the restored folder and the undo is not redone; the \
                         original stays archived, and may be unarchived"
                            .to_owned(),
                    ));
                }
                let own = journal.own_point_id.ok_or_else(|| {
                    RuntimeError::Refused(format!(
                        "restore {restore_id} recorded no span of its own to put back"
                    ))
                })?;
                let point = restore_rows::point(&reader, own)?.ok_or_else(|| {
                    RuntimeError::NotFound(format!("restore {restore_id}'s own restore point"))
                })?;
                let original = session_repo::get(&reader, journal.session_id)?
                    .ok_or(RuntimeError::SessionNotFound(journal.session_id))?;
                notes.push(
                    "A redo restarts nothing: the original's agent asks again for approvals \
                     given once or for its task, its kernel starts from its save at its next \
                     use, and its servers anew."
                        .to_owned(),
                );
                let mut statuses = statuses.clone();
                statuses.insert(original.id, original.status);
                check_spans(std::slice::from_ref(&point), session_id, &statuses, &spans)?;
                return self.finish_plan(
                    &self.db,
                    &points,
                    held,
                    PlanParts {
                        session_id,
                        folder: folder.id,
                        ask,
                        set: vec![point],
                        checkpoint: None,
                        returns_before: None,
                        notes,
                    },
                );
            }
        };
        let set: Vec<RestorePoint> = set.into_iter().map(|span| span.point).collect();
        check_spans(&set, session_id, &statuses, &spans)?;
        self.finish_plan(
            &self.db,
            &points,
            held,
            PlanParts {
                session_id,
                folder: folder.id,
                ask,
                set,
                checkpoint,
                returns_before,
                notes,
            },
        )
    }

    /// The rest of a plan, once its spans are chosen and allowed: each
    /// span's change list read, the folder walked and each path judged,
    /// what cannot be undone, what the archive ends, who else works there,
    /// what the person is told, and the digest.
    fn finish_plan(
        &self,
        db: &oath_store::Database,
        points: &crate::restore_points::RestorePoints,
        held: Option<&FolderLocks>,
        parts: PlanParts<'_>,
    ) -> RuntimeResult<RestorePlan> {
        let reader = &db.reader()?;
        let PlanParts {
            session_id,
            folder,
            ask,
            set,
            checkpoint,
            returns_before,
            mut notes,
        } = parts;
        let mut spans = Vec::with_capacity(set.len());
        for point in &set {
            // A point recorded with nothing holds no change list; one that
            // changed nothing holds none either, and undoes nothing.
            if point.coverage == RestoreCoverage::None {
                return Err(RuntimeError::Refused(format!(
                    "{}'s restore point holds nothing, so its folder cannot be put back",
                    label(point)
                )));
            }
            let changes = match &point.changes_digest {
                Some(digest) => points.store().change_list(digest)?,
                None => Vec::new(),
            };
            spans.push(PlanSpan {
                point_id: point.id,
                label: label(point),
                changes,
            });
            if point.coverage == RestoreCoverage::Partial {
                notes.push(format!(
                    "{}'s restore point did not hold the whole folder: what it did not reach or \
                     keep is not put back.",
                    label(point)
                ));
            }
        }
        // Newest first.
        spans.reverse();
        let planned = points.workspaces().plan_folder(
            &FolderPlanRequest {
                look: points.request(folder, false),
                // None beyond the journals' staging directories, which the
                // walk passes by itself.
                pass_by: Vec::new(),
                spans,
                names: ask.names.clone(),
                instruction_names: self
                    .config
                    .held
                    .now()
                    .instruction_names
                    .names()
                    .map(str::to_owned)
                    .collect(),
                diff: ask.diff,
            },
            held,
        )?;
        let mut planned = planned;

        // What cannot be undone: the undone turns' operations that reached
        // beyond the folder.
        let mut turns: Vec<TurnId> = Vec::new();
        for point in set.iter().rev() {
            if let Some(turn) = point.turn_id
                && !turns.contains(&turn)
            {
                turns.push(turn);
            }
        }
        let mut cannot_undo = Vec::new();
        let mut cannot_undo_unnamed = 0u64;
        for turn in turns {
            for operation in restore_rows::turn_operations(reader, turn)? {
                if !operation.started {
                    continue;
                }
                let Some(capability) = outward(&operation) else {
                    continue;
                };
                if cannot_undo.len() < MAX_CANNOT_UNDO_NAMED {
                    cannot_undo.push(UndoneOperation {
                        operation_id: operation.operation_id,
                        tool: operation.tool.clone(),
                        capability,
                    });
                } else {
                    cannot_undo_unnamed += 1;
                }
            }
        }

        // What the archive ends: the session's processes, its kernel, its
        // servers and its remote tasks.
        let kernel = kernel_repo::running_for_session(reader, session_id)?;
        let servers = self
            .extensions
            .as_ref()
            .map(|extensions| extensions.local_server_integrations(session_id))
            .unwrap_or_default();
        let mut ending = Vec::new();
        for process in process_repo::list_unended_for_session(reader, session_id)? {
            if kernel
                .as_ref()
                .is_some_and(|kernel| kernel.process_id == process.id)
                || servers.iter().any(|(_, server)| *server == process.id)
            {
                continue;
            }
            ending.push(ArchiveEnding::Process {
                process_id: process.id,
                operation_id: process.operation_id,
            });
        }
        if let Some(kernel) = &kernel {
            ending.push(ArchiveEnding::Kernel {
                kernel_id: kernel.id,
            });
        }
        for (integration_id, _) in &servers {
            ending.push(ArchiveEnding::Server {
                integration_id: *integration_id,
            });
        }
        for remote in remote_repo::for_session(reader, session_id)? {
            if remote.is_open() {
                ending.push(ArchiveEnding::RemoteTask {
                    remote_task_id: remote.id,
                    operation_id: Some(remote.operation_id),
                });
            }
        }
        if !ending.is_empty() {
            notes.push(
                "The session is archived before the folder is written, which ends what it holds; \
                 ending its processes may change files, and a restore that then finds a planned \
                 path changed is refused with nothing written."
                    .to_owned(),
            );
        }
        // Every other process still running with the folder writable.
        let processes: Vec<WritableProcess> = restore_rows::writable_processes(reader, folder)?
            .into_iter()
            .filter_map(|(process_id, session)| {
                let session = session?;
                (session != session_id).then_some(WritableProcess {
                    process_id,
                    session_id: session,
                })
            })
            .collect();
        // Every other session whose turn ran in the folder during an undone
        // span.
        let overlapped: Vec<SessionId> = set
            .iter()
            .flat_map(|point| point.overlapped_session_ids.iter().copied())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        // A protected path the person included is not written while another
        // session's process runs with the folder writable: that process's
        // protected-path watch would quarantine every protected path not
        // the one bound at its launch, the restore's write among them.
        if !processes.is_empty() {
            for entry in &mut planned.entries {
                if entry.written()
                    && ask.names.include.contains(&entry.path)
                    && points.workspaces().classifies(folder, &entry.path)
                {
                    entry.disposition = RestoreDisposition::Protected;
                    entry.note = Some(
                        "a protected path is not written while another session's process runs \
                         with the folder writable: its protected-path watch would move what the \
                         restore wrote there into the data directory"
                            .to_owned(),
                    );
                }
            }
        }
        if planned
            .entries
            .iter()
            .any(|entry| entry.written() && entry.writer == Some(ChangeWriter::Process))
        {
            notes.push(
                "Some paths changed while a process of this session ran with the folder \
                 writable: a person's edit made then cannot be told from the process's, and is \
                 put back with it unless named to be left (--leave)."
                    .to_owned(),
            );
        }
        let planned_paths: BTreeSet<&str> = planned
            .entries
            .iter()
            .map(|entry| entry.path.as_str())
            .collect();
        for name in ask
            .names
            .overwrite
            .iter()
            .chain(&ask.names.include)
            .chain(&ask.names.leave)
        {
            if !planned_paths.contains(name.as_str()) {
                notes.push(format!(
                    "{name} was named, and this plan does not touch it."
                ));
            }
        }
        notes.extend(planned.notes.iter().cloned());
        if matches!(
            ask.target,
            RestoreTarget::Turn { .. } | RestoreTarget::Before { .. }
        ) {
            notes.extend(TOLD_OF_AN_UNDO.iter().map(|told| (*told).to_owned()));
        }

        let forks_from = match checkpoint {
            Some(checkpoint_id) => Some(
                runtime_checkpoint::get(reader, checkpoint_id)?
                    .ok_or_else(|| RuntimeError::NotFound(format!("checkpoint {checkpoint_id}")))?
                    .session_id,
            ),
            None => None,
        };
        let mut plan = RestorePlan {
            session_id,
            workspace_id: folder,
            target: ask.target,
            point_ids: set.iter().rev().map(|point| point.id).collect(),
            checkpoint_id: checkpoint,
            forks_from,
            returns_before,
            names: ask.names.clone(),
            entries: planned.entries,
            cannot_undo,
            cannot_undo_unnamed,
            ending,
            processes,
            overlapped,
            filesystem: planned.filesystem,
            may_be_refused: planned.may_be_refused,
            notes,
            diff: planned.diff,
            diff_omitted: planned.diff_omitted,
            digest: ContentDigest::new(DigestAlgorithm::Blake3, vec![0; 32])
                .expect("a BLAKE3 digest is 32 bytes"),
        };
        plan.digest = plan_digest(&plan);
        Ok(plan)
    }
}

impl InProcessSessionRuntime {
    /// The plan a restore stored, computed again from its inputs under the
    /// restore's held `locks`: its target, its spans, its checkpoint, the turn
    /// it returns to before and the names the person gave, read against the
    /// folder now by a look that stores nothing. Never through
    /// [`Self::plan_restore`], which refuses the session the archive has just
    /// archived and takes the folder's locks itself, and never from the own
    /// point's storing scan, whose entries a look's would differ from near the
    /// disk floor or past the folder's bound.
    pub(crate) fn replan(
        &self,
        stored: &RestorePlan,
        locks: &FolderLocks,
    ) -> RuntimeResult<RestorePlan> {
        let points = self.restore_points().ok_or_else(|| {
            RuntimeError::Refused(
                "this host keeps no restore points, so nothing can be undone".to_owned(),
            )
        })?;
        let reader = self.db.reader()?;
        // Oldest first, as a plan's spans are chosen.
        let mut set = Vec::with_capacity(stored.point_ids.len());
        for point_id in stored.point_ids.iter().rev() {
            set.push(
                restore_rows::point(&reader, *point_id)?
                    .ok_or_else(|| RuntimeError::NotFound(format!("restore point {point_id}")))?,
            );
        }
        drop(reader);
        let ask = RestoreAsk {
            target: stored.target,
            names: stored.names.clone(),
            diff: false,
        };
        self.finish_plan(
            &self.db,
            &points,
            Some(locks),
            PlanParts {
                session_id: stored.session_id,
                folder: stored.workspace_id,
                ask: &ask,
                set,
                checkpoint: stored.checkpoint_id,
                returns_before: stored.returns_before,
                notes: Vec::new(),
            },
        )
    }
}

/// What [`InProcessSessionRuntime::finish_plan`] is given.
struct PlanParts<'a> {
    session_id: SessionId,
    folder: oath_core::ids::WorkspaceId,
    ask: &'a RestoreAsk,
    /// The spans undone, oldest first.
    set: Vec<RestorePoint>,
    checkpoint: Option<CheckpointId>,
    returns_before: Option<TurnId>,
    notes: Vec<String>,
}

/// `session`'s line: itself, then each ancestor with the cut its
/// descendant was forked at.
pub(super) fn line_of(
    db: &oath_store::Database,
    session: &Session,
) -> RuntimeResult<Vec<LineSession>> {
    let reader = &db.reader()?;
    let mut line = vec![LineSession {
        session: session.clone(),
        until: None,
    }];
    let mut at = session.clone();
    while let (Some(parent), Some(cut)) = (at.parent_session_id, at.fork_cursor) {
        if line.iter().any(|member| member.session.id == parent) {
            return Err(RuntimeError::Refused(
                "the session's line of forks loops back on itself".to_owned(),
            ));
        }
        let ancestor =
            session_repo::get(reader, parent)?.ok_or(RuntimeError::SessionNotFound(parent))?;
        line.push(LineSession {
            session: ancestor.clone(),
            until: Some(cut.global_seq),
        });
        at = ancestor;
    }
    Ok(line)
}

/// Every span of `line` in the folder `folder`, in the order of their
/// takings: each session's own, an ancestor's only up to its descendant's
/// cut.
pub(super) fn spans_of(
    db: &oath_store::Database,
    line: &[LineSession],
    folder: oath_core::ids::WorkspaceId,
) -> RuntimeResult<Vec<LineSpan>> {
    let reader = &db.reader()?;
    let mut spans = Vec::new();
    for member in line {
        for (point, seq) in restore_rows::points_taken_in_session(reader, member.session.id)? {
            if point.workspace_id != folder {
                continue;
            }
            let seq = seq.ok_or_else(|| {
                RuntimeError::Refused(format!(
                    "restore point {}'s taking cannot be read, so the session's history cannot \
                     be planned through it",
                    point.id
                ))
            })?;
            if member.until.is_none_or(|until| seq <= until) {
                spans.push(LineSpan { point, seq });
            }
        }
    }
    spans.sort_by_key(|span| span.seq);
    Ok(spans)
}

/// The spans undoing `turn_id` reverses, oldest first, the checkpoint the
/// conversation forks from and the turn it returns to before: every span after
/// the cut of the checkpoint the turn's first span names, so where that is an
/// earlier turn's checkpoint, the one before it could not be written, every
/// turn after that earlier one; the turn it returns to before is the earliest
/// whose first span is in the set. Refused where the cut falls within a turn,
/// its spans on both sides, since the fork would then start from a point whose
/// folder it does not put back.
fn turn_set(
    db: &oath_store::Database,
    spans: &[LineSpan],
    turn_id: TurnId,
) -> RuntimeResult<(Vec<LineSpan>, CheckpointId, TurnId)> {
    let reader = &db.reader()?;
    let first = spans
        .iter()
        .find(|span| {
            span.point.turn_id == Some(turn_id)
                && span.point.reason == RestorePointReason::TurnStarted
        })
        .ok_or_else(|| {
            RuntimeError::Refused(format!(
                "turn {turn_id} took no restore point in this session's history, so it cannot \
                 be undone"
            ))
        })?;
    let no_checkpoint = |turn: TurnId| {
        RuntimeError::Refused(format!(
            "turn {turn} has no checkpoint before it, so the conversation cannot go back to \
             before it"
        ))
    };
    let checkpoint_id = first
        .point
        .checkpoint_id
        .ok_or_else(|| no_checkpoint(turn_id))?;
    let cut = runtime_checkpoint::get(reader, checkpoint_id)?
        .ok_or_else(|| RuntimeError::NotFound(format!("checkpoint {checkpoint_id}")))?
        .at_cursor
        .global_seq;
    let set: Vec<LineSpan> = spans
        .iter()
        .filter(|span| span.seq > cut)
        .cloned()
        .collect();
    // A fork never starts from a point whose folder it does not put back:
    // every turn the set holds a span of, it holds whole.
    if let Some(split) = spans.iter().find(|span| {
        span.seq <= cut
            && span
                .point
                .turn_id
                .is_some_and(|turn| set.iter().any(|undone| undone.point.turn_id == Some(turn)))
    }) {
        return Err(RuntimeError::Refused(format!(
            "the checkpoint the conversation would go back to falls within {}, so its folder \
             and its conversation cannot go back together",
            label(&split.point)
        )));
    }
    let returns_before = set
        .iter()
        .find(|span| span.point.reason == RestorePointReason::TurnStarted)
        .and_then(|span| span.point.turn_id)
        .ok_or_else(|| no_checkpoint(turn_id))?;
    Ok((set, checkpoint_id, returns_before))
}

/// Refuse a set of spans a plan cannot reverse: one still open, one expired,
/// and one of another session that is not archived.
fn check_spans(
    set: &[RestorePoint],
    session_id: SessionId,
    statuses: &BTreeMap<SessionId, SessionStatus>,
    line: &[LineSpan],
) -> RuntimeResult<()> {
    for point in set {
        if point.status == RestorePointStatus::Open {
            return Err(RuntimeError::Refused(format!(
                "{}'s span is still open: a turn runs or waits, or a host that stopped left \
                 it so; finish or cancel the turn first",
                label(point)
            )));
        }
        if point.status == RestorePointStatus::Expired {
            return Err(RuntimeError::Refused(format!(
                "undo no longer reaches {}: {}",
                label(point),
                reach(line)
            )));
        }
        if point.session_id != session_id
            && statuses.get(&point.session_id) != Some(&SessionStatus::Archived)
        {
            return Err(RuntimeError::Refused(format!(
                "this would reverse {} of session {}, which is not archived and may still hold \
                 work of its own in the folder: archive it first",
                label(point),
                point.session_id
            )));
        }
    }
    Ok(())
}

/// How far back undo reaches in a line: the earliest turn after which no
/// span has expired.
fn reach(line: &[LineSpan]) -> String {
    let kept_from = line
        .iter()
        .rposition(|span| span.point.status == RestorePointStatus::Expired)
        .map_or(0, |expired| expired + 1);
    line[kept_from..]
        .iter()
        .find(|span| span.point.reason == RestorePointReason::TurnStarted)
        .and_then(|span| span.point.turn_id)
        .map_or_else(
            || "it reaches no turn of the session's history".to_owned(),
            |turn| format!("it reaches back to turn {turn}"),
        )
}
