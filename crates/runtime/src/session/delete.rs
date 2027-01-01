//! Deleting a session.
//!
//! A full purge, the person's explicit and irreversible act: the store's
//! deletion ([`oath_store::deletion`]) removes the session's history and
//! every record that names it in one commit, forgets the memories it was
//! the whole evidence of, takes from any other memory the evidence it gave,
//! and removes each artifact nothing surviving references, leaving a
//! tombstone and `session.deleted` on the system stream.
//!
//! In order:
//!
//! 1. **Refusals**, said before anything ends: a turn running or waiting, a
//!    process running that is not its kernel or one of its local servers,
//!    which the next step ends, a fork of it, or an effect in flight holding
//!    what its host holds for it (a publish's lock on its target).
//! 2. **What it holds ends**, as an archive ends it (`end_held`): its remote
//!    tasks asked to cancel, servers, unrun children, questions, kernel and
//!    leases; its children's live views are discarded. Nothing is
//!    consolidated: what consolidation would learn is what is being
//!    deleted.
//! 3. **The commit**, what it removes overwritten, then the file rewritten
//!    and its write-ahead log cut, so neither keeps the session's words.
//! 4. **What the commit left to finish**: the removed artifacts' content,
//!    the words of the proposals forgotten with a memory, the evaluation
//!    store's copies, which is another database and cannot share the
//!    commit, with that store's file rewritten, and this store's file where
//!    another connection held it at the commit. Each is queued in the
//!    commit and done now; a host that stops first, or whose file was held,
//!    finishes it later, at the next deletion or its next start
//!    ([`finish_deletions`]), as a memory's purge is finished.
//!
//! The person's folder and any change already published to it are never
//! touched. Deletion does not first need a close or an archive: nothing for
//! one, and a session active with nothing running is ended here as an archive
//! would end it.

use std::path::{Path, PathBuf};

use oath_core::ids::{MemoryProposalId, PrincipalId, SessionId};
use oath_core::mining::EvaluationForgotten;
use oath_core::session::SessionDeletionReport;
use oath_store::artifact::ArtifactStore;
use oath_store::deletion;
use oath_store::repository::workspace as workspace_repo;
use oath_store::{Database, DeletedSession};

use super::InProcessSessionRuntime;
use crate::error::{RuntimeError, RuntimeResult};
use crate::turn::Cancellation;

/// What deleting a session did, or a preview would do. Counts only: nothing the
/// session held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deleted {
    /// The session.
    pub session_id: SessionId,
    /// Whether it was deleted: `false` for a preview, which removed nothing.
    pub deleted: bool,
    /// What was removed and kept, and why, and what left the host.
    pub report: SessionDeletionReport,
    /// What the evaluation store removed, or would: `None` when the host
    /// keeps none, or it could not be reached and is left for the next
    /// start.
    pub evaluation: Option<EvaluationForgotten>,
}

/// How a memory's confidence follows from what evidence it keeps: the
/// curator's rule, for a memory that loses a deleted session's.
fn confidence(
    authority: oath_core::authority::EvidenceAuthority,
    evidence: &[oath_core::memory::MemoryEvidence],
    retracted: bool,
) -> oath_core::memory::UnitInterval {
    oath_cognition::memory::confidence::from_evidence(authority, evidence, 0, retracted)
}

impl InProcessSessionRuntime {
    /// Delete `session_id` as `by`, its person, or with `confirmed` unset
    /// say what deleting it would remove and keep, removing nothing. See the
    /// module.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session, and
    /// [`RuntimeError::Refused`] for one that is not `by`'s, has a turn
    /// running or waiting, a process running, a fork, or an effect in
    /// flight.
    pub async fn delete_session(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        confirmed: bool,
        cancellation: &Cancellation,
    ) -> RuntimeResult<Deleted> {
        let session = self.persons_session(by, session_id, "delete")?;
        if confirmed {
            // A call of its curator's is no effect in flight to refuse it for.
            self.passes.end(session_id).await;
        }
        // The session's local servers are ended first, as an archive ends
        // them, so they are no refusal, as its kernel is not (as built after
        // the sweep): no person-facing act stops one.
        let ended_first = self
            .extensions
            .as_ref()
            .map(|extensions| extensions.local_servers(session_id))
            .unwrap_or_default();
        if let Some(refused) = deletion::refusal(&self.db.reader()?, session_id, &ended_first)? {
            return Err(RuntimeError::Refused(refused.describe()));
        }
        let evaluation_dir = self.evaluation_dir();
        if !confirmed {
            // Counted as if they had ended, and none is ended: a preview
            // changes nothing.
            let report = deletion::preview(
                &self.db,
                session_id,
                &ended_first,
                &confidence,
                self.clock.now(),
            )
            .map_err(refused_by_store)?;
            let evaluation = match &evaluation_dir {
                Some(dir) => match crate::eval::ExportDirectory::existing(dir) {
                    Ok(Some(exports)) => {
                        Some(exports.forgetting_session(session_id).map_err(eval_error)?)
                    }
                    Ok(None) => None,
                    Err(error) => return Err(eval_error(error)),
                },
                None => None,
            };
            return Ok(Deleted {
                session_id,
                deleted: false,
                report,
                evaluation,
            });
        }
        // What it holds ends as an archive ends it, and nothing is learned
        // from it: what consolidation would keep is what is being deleted.
        self.end_held(by, &session, false, None, cancellation)
            .await?;
        self.discard_views(session_id);
        // The folders its restore points were taken in, each passed over by
        // expiry once the deletion commits.
        let folders: std::collections::BTreeSet<_> =
            oath_store::repository::restore::points_for_session(&self.db.reader()?, session_id)?
                .into_iter()
                .map(|point| point.workspace_id)
                .collect();
        let deleted = self
            .writer
            .delete_session(session_id, by, &confidence)
            .map_err(refused_by_store)?;
        // Committed; nothing of what it left to finish has been done.
        oath_core::failpoint!("session.deleted");
        // The restore store's change lists its restore points named, whose
        // rows went with it: their files, once no row names them
        // (`DeletedSession::restore_blobs`). One left is a file no row names,
        // which the restore store's orphans' removal at a host's start takes.
        if let Some(points) = self.restore_points() {
            if let Err(error) = points.store().unlink_unnamed(&deleted.restore_blobs) {
                tracing::warn!(%error, %session_id, "a deleted session's restore content was not unlinked");
            }
            // Then each folder it worked in passed over by expiry: the
            // content its restore points needed goes, unless another
            // session's kept or open restore point needs it, and a folder
            // no other session's restore point needs keeps nothing, so a
            // deletion's full purge leaves no copy of it. Pass after pass,
            // since no close in the folder may follow to run the next.
            for folder in folders {
                points.expire_all(folder, Some(deleted.event_id));
            }
        }
        let evaluation = finish(
            &self.db,
            self.artifacts.as_ref(),
            evaluation_dir.as_deref(),
            Some(&deleted),
            &|proposals| {
                self.memory.purge(proposals);
            },
        );
        Ok(Deleted {
            session_id,
            deleted: true,
            report: deleted.report,
            evaluation,
        })
    }

    /// Where this host keeps its evaluation store: its data directory's
    /// `eval`, the data directory being its state directory, as the command
    /// line and the daemon both make it.
    fn evaluation_dir(&self) -> Option<PathBuf> {
        self.config
            .state_dir
            .as_ref()
            .map(|dir| dir.join(crate::eval::mining::EVAL_DIR))
    }

    /// Discard the live views of the session's agents, each with its
    /// directory: a deletion removes their records, and the next start
    /// would otherwise remove what is left of them on disk. A failure is
    /// logged, and the next start removes the directory.
    fn discard_views(&self, session_id: SessionId) {
        let Some(workspaces) = &self.workspaces else {
            return;
        };
        let views = match self.db.reader().map_err(RuntimeError::from).and_then(|r| {
            let agents = oath_store::repository::agent::list_for_session(&r, session_id)?;
            Ok(workspace_repo::list_live_views(&r)?
                .into_iter()
                .filter_map(|view| {
                    let owner = view.owner_agent_id?;
                    agents
                        .iter()
                        .find(|a| a.id == owner)
                        .map(|a| (view.id, a.clone()))
                })
                .collect::<Vec<_>>())
        }) {
            Ok(views) => views,
            Err(error) => {
                tracing::warn!(%error, %session_id, "a deleted session's views could not be read");
                return;
            }
        };
        for (view, agent) in views {
            let by = oath_execution::isolation::Attribution {
                principal_id: agent.principal_id,
                session_id: Some(session_id),
                task_id: Some(agent.task_id),
                agent_id: Some(agent.id),
            };
            if let Err(error) = workspaces.discard(view, "its session is being deleted", &by) {
                tracing::warn!(%error, %view, "a deleted session's view could not be discarded");
            }
        }
    }
}

/// Finish what deletions left to do after their commits: the blobs of the
/// artifacts they removed, unlinked once nothing shares them; the bodies of
/// the proposals `just` forgot with a memory; the evaluation store's copies
/// of each deleted session whose removal is not yet recorded done, with that
/// store's file rewritten; and this store's file, rewritten and its log cut
/// where another connection held it when the deletion committed.
/// What a deletion does once it commits and what a host's recovery does at
/// start. A failure is logged and left for the next start. Returns what the
/// evaluation store removed of `just`'s session, if that was reached.
fn finish(
    db: &Database,
    artifacts: &dyn ArtifactStore,
    evaluation_dir: Option<&Path>,
    just: Option<&DeletedSession>,
    purge: &dyn Fn(&[MemoryProposalId]),
) -> Option<EvaluationForgotten> {
    if let Err(error) = artifacts.finish_deletions() {
        tracing::warn!(%error, "a deleted session's artifacts' content is left for the next start");
    }
    if let Some(deleted) = just {
        purge(&deleted.forgotten_proposals);
        // The content is gone and the evaluation store's copies are not yet:
        // another database, which no commit here can share.
        oath_core::failpoint!("deletion.content_removed");
    }
    let pending = match db.reader().and_then(|r| deletion::pending_evaluations(&r)) {
        Ok(pending) => pending,
        Err(error) => {
            tracing::warn!(%error, "the deletions left to finish could not be read");
            return None;
        }
    };
    let mut out = None;
    for session_id in pending {
        // Done, and what the evaluation store removed when it holds one: a
        // host that keeps none has nothing there to forget.
        let done: Option<Option<EvaluationForgotten>> = match evaluation_dir {
            None => Some(None),
            Some(dir) => match crate::eval::ExportDirectory::existing(dir) {
                Ok(None) => Some(None),
                Ok(Some(exports)) => match exports.forget_session(session_id) {
                    // Done once its file is rewritten too, so nothing it
                    // removed is left on the disk; a file another connection
                    // holds leaves the work queued, its copies gone.
                    Ok(forgotten) => match exports.index().scrub() {
                        Ok(true) => Some(Some(forgotten)),
                        Ok(false) | Err(_) => {
                            tracing::debug!(%session_id, "the evaluation store's file is rewritten later");
                            if just.is_some_and(|d| d.tombstone.session_id == session_id) {
                                out = Some(forgotten);
                            }
                            None
                        }
                    },
                    Err(error) => {
                        tracing::warn!(%error, %session_id, "a deleted session's evaluation copies are left for the next start");
                        None
                    }
                },
                Err(error) => {
                    tracing::warn!(%error, %session_id, "the evaluation store could not be opened; its copies are left for the next start");
                    None
                }
            },
        };
        let Some(forgotten) = done else {
            continue;
        };
        if let Err(error) = deletion::evaluation_forgotten(db, session_id) {
            tracing::warn!(%error, %session_id, "a deleted session's evaluation copies were removed and not recorded so; removing them again is harmless");
            continue;
        }
        if just.is_some_and(|d| d.tombstone.session_id == session_id) {
            out = forgotten;
        }
    }
    // The operational store's file, which the deletion rewrote as it
    // committed unless another connection held it then.
    if let Err(error) = deletion::finish_file(db) {
        tracing::warn!(%error, "a deleted session's database rewrite is left for the next start");
    }
    out
}

/// Finish, at a host's start, what deletions a stopped host committed left
/// undone: their artifacts' content and the evaluation store's copies. The
/// words of a proposal forgotten with a memory are finished by memory's own
/// recovery, which purges every forgotten proposal's body. `state_dir` is the
/// host's, whose `eval` holds its evaluation store.
pub fn finish_deletions(db: &Database, artifacts: &dyn ArtifactStore, state_dir: &Path) {
    let dir = state_dir.join(crate::eval::mining::EVAL_DIR);
    let _ = finish(db, artifacts, Some(&dir), None, &|_| {});
}

/// A store refusal as the person reads it: a session that may not be
/// deleted now is refused, saying why.
fn refused_by_store(error: oath_store::StoreError) -> RuntimeError {
    match error {
        oath_store::StoreError::InvalidTransition {
            entity: "session",
            actual,
            ..
        } => RuntimeError::Refused(actual),
        other => other.into(),
    }
}

fn eval_error(error: crate::eval::EvalError) -> RuntimeError {
    match error {
        crate::eval::EvalError::Store(store) => store.into(),
        crate::eval::EvalError::Runtime(runtime) => runtime,
        other => {
            RuntimeError::Configuration(format!("the evaluation store could not be read: {other}"))
        }
    }
}
