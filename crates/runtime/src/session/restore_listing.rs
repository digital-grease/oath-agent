//! A session's history as undo sees it (`session.restore_points`): its turns, its own
//! and those it inherited, what each changed and whether undo still reaches it, its
//! restores, the session that continues it once a restore archived it, the directories
//! its folder's restore points leave out, and how far back undo reaches. Read only:
//! the store alone is read, and the folder never.
//!
//! **The authority is the plan.** The listing says what the restore points
//! hold, so a person can choose a turn; whether a turn can be undone now is
//! decided by its plan (`super::restore_plan`), which refuses with its
//! reason, as it refuses an expired span.

use std::collections::{BTreeMap, BTreeSet};

use oath_core::event::{ContentRef, GlobalSeq};
use oath_core::ids::{PrincipalId, RestoreId, RestorePointId, SessionId, TurnId};
use oath_core::restore::{
    EntryKind, LeftOutDirectory, RestoreCoverage, RestoreJournal, RestoreJournalStatus,
    RestorePointReason, RestorePointStatus, RestoreTarget,
};
use oath_core::time::Timestamp;
use oath_store::EventStore as _;
use oath_store::repository::{
    restore as restore_rows, session as session_repo, workspace as workspace_repo,
};

use super::InProcessSessionRuntime;
use super::restore_plan::{LineSpan, line_of, outward, spans_of};
use crate::error::{RuntimeError, RuntimeResult};

/// The most characters of the first line of a person's message a listing
/// carries for a turn, the rest cut and marked.
///
/// **Provisional**: enough to tell one turn from another at a terminal's
/// width, and bounded so a listing of a long history fits its one frame
/// however long the person's messages were.
pub const FIRST_LINE_CHARS: usize = 200;

/// One turn of a session's history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryTurn {
    /// The turn.
    pub turn_id: TurnId,
    /// The session holding it: the session's own, or an ancestor's it
    /// inherited.
    pub session_id: SessionId,
    /// Its position in the history, from 1, the oldest first.
    pub position: u32,
    /// When it began.
    pub began_at: Timestamp,
    /// The first line of the person's message that started it, at most
    /// [`FIRST_LINE_CHARS`]; empty for a turn no message started.
    pub first_line: String,
    /// The least its spans' restore points hold; `NONE` for a turn that
    /// took none.
    pub coverage: RestoreCoverage,
    /// What its spans changed, by kind.
    pub changed: BTreeMap<EntryKind, u64>,
    /// How many of its operations reached beyond the folder.
    pub reached_beyond: u32,
    /// The completed undo that reversed it, not itself redone.
    pub undone_by: Option<RestoreId>,
    /// Whether any of its spans expired, so undo no longer reaches it.
    pub expired: bool,
}

/// One restore of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryRestore {
    /// The restore.
    pub restore_id: RestoreId,
    /// What it undid.
    pub target: RestoreTarget,
    /// Where it is.
    pub status: RestoreJournalStatus,
    /// The session the conversation continued in, once it completed: an
    /// undo's fork, or the original a redo brought back.
    pub continued_in: Option<SessionId>,
}

/// What `session.restore_points` answers with, before the wire bounds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreListing {
    /// Whether this host takes restore points (`[undo] enabled`).
    pub enabled: bool,
    /// The history's turns, newest first.
    pub turns: Vec<HistoryTurn>,
    /// The restores of the session: those of its line, the undo that made
    /// it, and a redo of that undo; newest first.
    pub restores: Vec<HistoryRestore>,
    /// For a session a restore archived, the session that continues it.
    pub continued_in: Option<SessionId>,
    /// A session on the way to it that was deleted, when one was.
    pub continuation_deleted: Option<SessionId>,
    /// The directories the folder's latest restore point left out, the
    /// largest first.
    pub left_out: Vec<LeftOutDirectory>,
    /// The earliest position undo reaches back to: the first turn after
    /// which no span of the history has expired.
    pub reaches_back_to: Option<u32>,
}

/// The first line of `text`, bounded to [`FIRST_LINE_CHARS`], cut with
/// `...` where it was longer.
fn first_line(text: &str) -> String {
    let line = text
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("");
    let line = line.trim();
    if line.chars().count() <= FIRST_LINE_CHARS {
        return line.to_owned();
    }
    let mut cut: String = line.chars().take(FIRST_LINE_CHARS).collect();
    cut.push_str("...");
    cut
}

/// Whether a journal's restore completed. A redo's names only the undo's
/// own span, never a turn's, so a completed redo undoes no turn of the
/// listing either.
fn completed(journal: &RestoreJournal) -> bool {
    journal.status == RestoreJournalStatus::Completed
}

/// The least of a turn's spans' coverages, `NONE` for a turn that took no
/// restore point: what can be put back of it is what its least span holds.
fn least_coverage(coverages: impl Iterator<Item = RestoreCoverage>) -> RestoreCoverage {
    coverages.max().unwrap_or(RestoreCoverage::None)
}

impl InProcessSessionRuntime {
    /// `session_id`'s history as undo sees it, as `by` reads it (module
    /// documentation). Read only.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session or
    /// one that is not `by`'s, as a session of another principal is never
    /// shown; and the store's error.
    #[allow(clippy::too_many_lines)]
    pub fn restore_listing(
        &self,
        by: PrincipalId,
        session_id: SessionId,
    ) -> RuntimeResult<RestoreListing> {
        let reader = self.db.reader()?;
        let session = session_repo::get(&reader, session_id)?
            .filter(|session| session.principal_id == by)
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        let enabled = self
            .config
            .held
            .now()
            .undo
            .as_ref()
            .is_some_and(|undo| undo.enabled);
        let line = line_of(&self.db, &session)?;
        let folder = workspace_repo::of_session(&reader, session_id)?;
        let spans: Vec<LineSpan> = match &folder {
            Some(folder) => spans_of(&self.db, &line, folder.id)?,
            None => Vec::new(),
        };
        let journals = match &folder {
            Some(folder) => restore_rows::journals_in(&reader, &[folder.id])?,
            None => Vec::new(),
        };

        // Every completed undo not itself redone, by each point it reversed.
        let redone: BTreeSet<RestoreId> = journals
            .iter()
            .filter(|journal| journal.status == RestoreJournalStatus::Completed)
            .filter_map(|journal| match journal.target {
                RestoreTarget::Restore { restore_id } => Some(restore_id),
                RestoreTarget::Turn { .. } | RestoreTarget::Before { .. } => None,
            })
            .collect();
        let mut undone: BTreeMap<RestorePointId, RestoreId> = BTreeMap::new();
        for journal in journals
            .iter()
            .filter(|journal| completed(journal) && !redone.contains(&journal.id))
        {
            for point in &journal.point_ids {
                undone.insert(*point, journal.id);
            }
        }

        // The line's root turns: the session's own, and each ancestor's
        // whose message came at or before the cut its descendant was forked
        // at, oldest first by that message's place in the ledger.
        let mut held: Vec<(GlobalSeq, oath_core::session::Turn, String)> = Vec::new();
        for member in &line {
            let began: std::collections::HashMap<_, _> = self
                .events
                .read(&oath_store::EventQuery {
                    event_type: oath_core::event::EventType::new("turn.started").ok(),
                    ..oath_store::EventQuery::for_session(member.session.id)
                })?
                .into_iter()
                .filter_map(|event| match event.payload {
                    oath_core::event::DomainEvent::TurnStarted(started) => {
                        Some((started.turn_id, event.global_seq))
                    }
                    _ => None,
                })
                .collect();
            for turn in session_repo::list_turns(&reader, member.session.id)? {
                if turn
                    .agent_id
                    .is_some_and(|agent| agent != turn.root_agent_id)
                {
                    continue;
                }
                let trigger = self.events.read_one(turn.trigger_event_id)?;
                let seq = trigger
                    .as_ref()
                    .map_or(GlobalSeq::new(u64::MAX), |event| event.global_seq);
                // Its place is its own beginning's, where what began it was
                // said to a turn before it, whose end came between.
                let seq = began.get(&turn.id).copied().unwrap_or(seq).max(seq);
                if member.until.is_some_and(|until| seq > until) {
                    continue;
                }
                let words = match trigger
                    .as_ref()
                    .and_then(|event| event.payload.said_by_the_person())
                {
                    Some(message) => match &message.content {
                        ContentRef::Inline { text, .. } => first_line(text),
                        ContentRef::Artifact { digest_text, .. } => first_line(digest_text),
                    },
                    _ => String::new(),
                };
                held.push((seq, turn, words));
            }
        }
        held.sort_by_key(|(seq, turn, _)| (*seq, turn.started_at, turn.id));

        let mut turns = Vec::with_capacity(held.len());
        let mut positions: BTreeMap<TurnId, u32> = BTreeMap::new();
        for (index, (_, turn, words)) in held.into_iter().enumerate() {
            let position = u32::try_from(index + 1).unwrap_or(u32::MAX);
            positions.insert(turn.id, position);
            let own: Vec<&LineSpan> = spans
                .iter()
                .filter(|span| span.point.turn_id == Some(turn.id))
                .collect();
            let coverage = least_coverage(own.iter().map(|span| span.point.coverage));
            let mut changed: BTreeMap<EntryKind, u64> = BTreeMap::new();
            for span in &own {
                if let Some(changes) = &span.point.changes {
                    for (kind, count) in &changes.by_kind {
                        *changed.entry(*kind).or_default() += count;
                    }
                }
            }
            let reached_beyond = restore_rows::turn_operations(&reader, turn.id)?
                .iter()
                .filter(|operation| operation.started && outward(operation).is_some())
                .count();
            turns.push(HistoryTurn {
                turn_id: turn.id,
                session_id: turn.session_id,
                position,
                began_at: turn.started_at,
                first_line: words,
                coverage,
                changed,
                reached_beyond: u32::try_from(reached_beyond).unwrap_or(u32::MAX),
                undone_by: own
                    .iter()
                    .find_map(|span| undone.get(&span.point.id).copied()),
                expired: own
                    .iter()
                    .any(|span| span.point.status == RestorePointStatus::Expired),
            });
        }

        // How far back undo reaches: the first turn begun after the last
        // span of the history that expired (as the plan's refusal says it).
        let kept_from = spans
            .iter()
            .rposition(|span| span.point.status == RestorePointStatus::Expired)
            .map_or(0, |expired| expired + 1);
        let reaches_back_to = spans[kept_from..]
            .iter()
            .find(|span| span.point.reason == RestorePointReason::TurnStarted)
            .and_then(|span| span.point.turn_id)
            .and_then(|turn| positions.get(&turn).copied());

        // The session's restores: those of its line (its journal's session
        // is the session), the undo that made it, and a redo of that undo.
        let made_it: BTreeSet<RestoreId> = journals
            .iter()
            .filter(|journal| journal.fork_session_id == Some(session_id))
            .map(|journal| journal.id)
            .collect();
        let mut restores: Vec<HistoryRestore> = journals
            .iter()
            .filter(|journal| {
                journal.session_id == session_id
                    || made_it.contains(&journal.id)
                    || matches!(journal.target,
                        RestoreTarget::Restore { restore_id } if made_it.contains(&restore_id))
            })
            .map(|journal| HistoryRestore {
                restore_id: journal.id,
                target: journal.target,
                status: journal.status,
                continued_in: (journal.status == RestoreJournalStatus::Completed)
                    .then(|| {
                        if journal.is_redo() {
                            journal.unarchive_session_id
                        } else {
                            journal.fork_session_id
                        }
                    })
                    .flatten(),
            })
            .collect();
        restores.reverse();

        let (continued_in, continuation_deleted) =
            match restore_rows::continued_in(&reader, session_id)? {
                Some(restore_rows::Continuation::In(continues)) => (Some(continues), None),
                Some(restore_rows::Continuation::Deleted(deleted)) => (None, Some(deleted)),
                None => (None, None),
            };

        // What the folder's latest restore point kept or open left out,
        // which is what its next one leaves out unless the person changes
        // `[undo]`: an older point's would name a directory the person has
        // since included.
        let left_out = match &folder {
            Some(folder) => {
                let mut left = restore_rows::points_in_folder(&reader, folder.id)?
                    .into_iter()
                    .filter(|point| point.status != RestorePointStatus::Expired)
                    .max_by(|a, b| (a.taken_at, a.id).cmp(&(b.taken_at, b.id)))
                    .map(|point| point.left_out)
                    .unwrap_or_default();
                left.sort_by(|a, b| {
                    (b.bytes, b.entries)
                        .cmp(&(a.bytes, a.entries))
                        .then_with(|| a.path.cmp(&b.path))
                });
                left
            }
            None => Vec::new(),
        };

        turns.reverse();
        Ok(RestoreListing {
            enabled,
            turns,
            restores,
            continued_in,
            continuation_deleted,
            left_out,
            reaches_back_to,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A turn's coverage is its least span's, a span kept in part or not at all
    // making the turn so, and a turn that took no restore point holds nothing.
    #[test]
    fn a_turns_coverage_is_its_least_spans() {
        use RestoreCoverage::{None as Nothing, Partial, Whole};
        assert_eq!(least_coverage([Whole, Partial, Whole].into_iter()), Partial);
        assert_eq!(least_coverage([Whole, Nothing].into_iter()), Nothing);
        assert_eq!(least_coverage([Whole].into_iter()), Whole);
        assert_eq!(least_coverage(std::iter::empty()), Nothing);
    }

    // A turn's first line is the first line of the person's words, bounded, and
    // marked where it was cut.
    #[test]
    fn a_turns_first_line_is_the_first_line_of_its_message_within_its_bound() {
        assert_eq!(
            first_line("fix the build\nand then the docs"),
            "fix the build"
        );
        assert_eq!(first_line("\n\n  tidy up  \nmore"), "tidy up");
        assert_eq!(first_line(""), "");
        let long = "x".repeat(FIRST_LINE_CHARS + 5);
        let cut = first_line(&long);
        assert_eq!(cut.chars().count(), FIRST_LINE_CHARS + 3);
        assert!(cut.ends_with("..."));
        let exact = "y".repeat(FIRST_LINE_CHARS);
        assert_eq!(first_line(&exact), exact);
    }
}
