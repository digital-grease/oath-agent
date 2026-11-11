//! Undo through the client protocol: `session.restore_points`, a session's history
//! as undo sees it, and `session.undo`, a restore's plan without a digest and the
//! restore itself at one. The one place both the daemon and `oath`'s commands in
//! process turn the runtime's answers into the wire's, so the two hosts answer
//! alike.
//!
//! **Never on the async executor.** A plan walks the folder, and a restore
//! scans, plans and writes it on its calling thread
//! (`oath_runtime::InProcessSessionRuntime::restore`'s documentation): the
//! daemon runs each on a blocking thread ([`answer_undo`]), so a large
//! folder holds no thread that serves other connections.

use std::sync::Arc;

use oath_core::artifact::ContentDigest;
use oath_core::ids::{PrincipalId, SessionId};
use oath_protocol::command::{SessionUndoParams, SessionUndoResult};
use oath_protocol::dto::{
    LeftOutDirectory, MAX_LISTING_BYTES, RestorableTurn, RestoreOutcome, RestorePointListing,
    RestoreSummary,
};
use oath_runtime::restores::RestoreEnd;
use oath_runtime::{RestoreAsk, RestoreListing, RestoreMade, SessionRuntime};

use crate::error::{DaemonError, DaemonResult};

/// What a person asks of a restore, from `session.undo`'s parameters: its
/// target, the paths named to overwrite, include and leave, and whether
/// the plan carries its difference.
#[must_use]
pub fn ask_of(params: &SessionUndoParams) -> RestoreAsk {
    RestoreAsk {
        target: params.target.into(),
        names: oath_core::restore::PlanNames {
            overwrite: params.overwrite.iter().cloned().collect(),
            include: params.include.iter().cloned().collect(),
            leave: params.leave.iter().cloned().collect(),
        },
        diff: params.diff,
    }
}

/// The digest a client gave as `plan`, as a restore is made at it.
///
/// # Errors
///
/// [`DaemonError::InvalidParams`] for a digest that is not one.
pub fn plan_digest(plan: &str) -> DaemonResult<ContentDigest> {
    plan.parse().map_err(|_| {
        DaemonError::InvalidParams(
            "the plan's digest is not a digest: give the one the plan was shown with".to_owned(),
        )
    })
}

/// What a restore came to, as `session.undo` answers it: its identity, its
/// state, how many paths each disposition took, the session the
/// conversation continues in once it completed, and otherwise why.
#[must_use]
pub fn outcome_of(made: &RestoreMade) -> RestoreOutcome {
    let (continued_in, path, reason) = match &made.end {
        RestoreEnd::Completed { continued_in } => (Some(*continued_in), None, None),
        RestoreEnd::RolledBack { path, reason } => (None, path.clone(), Some(reason.clone())),
        RestoreEnd::Waiting { why } => (None, None, Some(why.clone())),
    };
    RestoreOutcome {
        restore_id: made.restore_id,
        status: made.status.into(),
        counts: made
            .plan
            .counts()
            .into_iter()
            .map(|(disposition, count)| (disposition.into(), count))
            .collect(),
        continued_in,
        path,
        reason,
    }
}

/// A session's history as `session.restore_points` answers it: its turns and
/// restores listed newest first until they reach [`MAX_LISTING_BYTES`], the
/// rest counted, each disposition of the wire converted from the domain's.
#[must_use]
pub fn listing_of(listing: &RestoreListing) -> RestorePointListing {
    let mut spent = 0usize;
    let mut fits = |bytes: usize| {
        if spent.saturating_add(bytes) <= MAX_LISTING_BYTES {
            spent += bytes;
            true
        } else {
            false
        }
    };
    let mut turns = Vec::new();
    let mut unlisted_turns = 0u64;
    for turn in &listing.turns {
        let shown = RestorableTurn {
            turn_id: turn.turn_id,
            session_id: turn.session_id,
            position: turn.position,
            began_at: turn.began_at,
            first_line: turn.first_line.clone(),
            coverage: turn.coverage.into(),
            changed: turn
                .changed
                .iter()
                .map(|(kind, count)| ((*kind).into(), *count))
                .collect(),
            reached_beyond: turn.reached_beyond,
            undone_by: turn.undone_by,
            expired: turn.expired,
        };
        // Each turn's bytes as the answer carries it, and its comma; once
        // one does not fit, none older is listed, so the listed are the
        // newest, a prefix.
        let bytes = serde_json::to_vec(&shown).map_or(usize::MAX, |bytes| bytes.len() + 1);
        if unlisted_turns == 0 && fits(bytes) {
            turns.push(shown);
        } else {
            unlisted_turns += 1;
        }
    }
    let mut restores = Vec::new();
    let mut unlisted_restores = 0u64;
    for restore in &listing.restores {
        let shown = RestoreSummary {
            restore_id: restore.restore_id,
            target: restore.target.into(),
            status: restore.status.into(),
            continued_in: restore.continued_in,
        };
        let bytes = serde_json::to_vec(&shown).map_or(usize::MAX, |bytes| bytes.len() + 1);
        if unlisted_restores == 0 && fits(bytes) {
            restores.push(shown);
        } else {
            unlisted_restores += 1;
        }
    }
    RestorePointListing {
        enabled: listing.enabled,
        turns,
        unlisted_turns,
        restores,
        unlisted_restores,
        continued_in: listing.continued_in,
        continuation_deleted: listing.continuation_deleted,
        left_out: listing
            .left_out
            .iter()
            .map(|directory| LeftOutDirectory {
                path: directory.path.clone(),
                why: directory.why.into(),
                entries: directory.entries,
                bytes: directory.bytes,
                line: directory.line(),
            })
            .collect(),
        reaches_back_to: listing.reaches_back_to,
    }
}

/// `session.restore_points` for `by`, read on a blocking thread.
///
/// # Errors
///
/// `NOT_FOUND` for a session that is not `by`'s, and the store's error.
pub async fn answer_restore_points(
    runtime: Arc<dyn SessionRuntime>,
    by: PrincipalId,
    session_id: SessionId,
) -> DaemonResult<RestorePointListing> {
    let listing = tokio::task::spawn_blocking(move || runtime.restore_listing(by, session_id))
        .await
        .map_err(|_| DaemonError::Configuration("the listing's thread ended".to_owned()))??;
    Ok(listing_of(&listing))
}

/// `session.undo` for `by`: without `plan` a preview, the plan computed on a
/// blocking thread, which changes nothing; with one the restore of that plan,
/// made on a blocking thread from its first step to its last, the async parts
/// of it (the archive's endings) driven there too.
///
/// # Errors
///
/// `NOT_FOUND` for a session that is not `by`'s; `CONFLICT` for each
/// refusal of the plan and of the act, a folder changed since the plan
/// among them, nothing restored; `INVALID_REQUEST` for a digest that is not
/// one; and the store's error.
pub async fn answer_undo(
    runtime: Arc<dyn SessionRuntime>,
    by: PrincipalId,
    params: SessionUndoParams,
) -> DaemonResult<SessionUndoResult> {
    let session_id = params.session_id;
    let ask = ask_of(&params);
    let ended = || DaemonError::Configuration("the restore's thread ended".to_owned());
    match params.plan.as_deref() {
        None => {
            let plan =
                tokio::task::spawn_blocking(move || runtime.plan_restore(by, session_id, &ask))
                    .await
                    .map_err(|_| ended())??;
            Ok(SessionUndoResult::Plan(Box::new(
                oath_protocol::dto::RestorePlan::from(&plan),
            )))
        }
        Some(digest) => {
            let digest = plan_digest(digest)?;
            let handle = tokio::runtime::Handle::current();
            let made = tokio::task::spawn_blocking(move || {
                handle.block_on(async move { runtime.restore(by, session_id, &ask, &digest).await })
            })
            .await
            .map_err(|_| ended())??;
            Ok(SessionUndoResult::Restored(outcome_of(&made)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_runtime::{HistoryRestore, HistoryTurn};

    // A listing of a history too long for one frame lists its newest turns and
    // restores to the bound, a prefix, and counts the rest; one that fits lists
    // all and counts none.
    #[test]
    fn a_listing_past_its_bound_lists_the_newest_and_counts_the_rest() {
        let turn = |position: u32| HistoryTurn {
            turn_id: oath_core::ids::TurnId::generate(),
            session_id: SessionId::generate(),
            position,
            began_at: oath_core::time::Timestamp::UNIX_EPOCH,
            first_line: "x".repeat(oath_runtime::session::FIRST_LINE_CHARS),
            coverage: oath_core::restore::RestoreCoverage::Whole,
            changed: [(oath_core::restore::EntryKind::File, 3)].into(),
            reached_beyond: 0,
            undone_by: None,
            expired: false,
        };
        let restore = || HistoryRestore {
            restore_id: oath_core::ids::RestoreId::generate(),
            target: oath_core::restore::RestoreTarget::Turn {
                turn_id: oath_core::ids::TurnId::generate(),
            },
            status: oath_core::restore::RestoreJournalStatus::Completed,
            continued_in: Some(SessionId::generate()),
        };
        let many = 10_000u32;
        let listing = RestoreListing {
            enabled: true,
            turns: (1..=many).rev().map(turn).collect(),
            restores: (0..50).map(|_| restore()).collect(),
            continued_in: None,
            continuation_deleted: None,
            left_out: Vec::new(),
            reaches_back_to: Some(1),
        };
        let shown = listing_of(&listing);
        assert!(shown.unlisted_turns > 0, "{}", shown.unlisted_turns);
        assert_eq!(
            shown.turns.len() as u64 + shown.unlisted_turns,
            u64::from(many)
        );
        assert_eq!(shown.turns[0].position, many, "the newest first");
        let positions: Vec<u32> = shown.turns.iter().map(|turn| turn.position).collect();
        assert!(
            positions.windows(2).all(|pair| pair[0] == pair[1] + 1),
            "a prefix"
        );
        assert_eq!(shown.unlisted_restores, 50, "past the bound already");
        let bytes = serde_json::to_vec(&shown).unwrap().len();
        assert!(
            bytes < oath_protocol::transport::MAX_FRAME_BYTES,
            "{bytes} bytes fit one frame"
        );
        let few = RestoreListing {
            turns: (1..=3).rev().map(turn).collect(),
            restores: vec![restore()],
            ..listing
        };
        let shown = listing_of(&few);
        assert_eq!((shown.turns.len(), shown.unlisted_turns), (3, 0));
        assert_eq!((shown.restores.len(), shown.unlisted_restores), (1, 0));
        // Once one turn does not fit, no older one is listed, however small:
        // what is listed is always the newest.
        let mut huge = turn(2);
        huge.first_line = "x".repeat(MAX_LISTING_BYTES);
        let gap = RestoreListing {
            turns: vec![turn(3), huge, turn(1)],
            restores: Vec::new(),
            left_out: vec![oath_core::restore::LeftOutDirectory {
                path: ".toolstate".to_owned(),
                why: oath_core::restore::NotKept::Ignored,
                entries: 2_001,
                bytes: 9,
            }],
            ..few
        };
        let shown = listing_of(&gap);
        let positions: Vec<u32> = shown.turns.iter().map(|turn| turn.position).collect();
        assert_eq!((positions, shown.unlisted_turns), (vec![3], 2));
        // And each directory left out carries the line that would keep it.
        assert_eq!(shown.left_out[0].line, r#"include = [".toolstate/"]"#);
    }
}
