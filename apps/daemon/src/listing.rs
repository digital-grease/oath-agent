//! A person's listing of sessions, the one projection `session.list` and
//! `oath session list` in process both give.
//!
//! Each session is named with what it is called, its objective, the root
//! task's, and its last activity, the latest of its record's change and its
//! turns' starts and ends, as `SessionSummary.updated_at`. A session whose
//! records cannot be read whole is listed all the same, with what could
//! not be read as `unreadable`, so that one damaged record hides no other;
//! one whose identity, principal, status or times cannot be read cannot be
//! named at all, and is left out and logged. Nothing here calls a model: a
//! session's agent called it something as it worked. A session whose interrupted task a
//! daemon held for its person names the hold, why and how long its host
//! was down.
//!
//! A list longer than its client asked for at once goes on where that answer
//! ended, by a cursor only this host reads: when the last one listed was
//! created, and which it was. What is created meanwhile comes before where
//! the list goes on from, and what ends is left out of the rest, so that no
//! session is listed twice and none that was there is missed.

use oath_core::Timestamp;
use oath_core::ids::SessionId;
use oath_protocol::command::{SessionListParams, SessionListResult};
use oath_protocol::dto::SessionSummary;
use oath_store::repository::{
    session as session_repo, task as task_repo, workspace as workspace_repo,
};

use crate::error::{DaemonError, DaemonResult};

/// How many sessions a listing names when its client names no limit.
///
/// **Provisional.** Declares `session.list` and gives it no default page size,
/// and `SessionListParams.limit` is optional. Fifty is a person asking what is
/// running; a client that wants a different number says so.
pub const DEFAULT_LIMIT: u32 = 50;

/// The sessions `params` asks for, newest first, as a person's listing
/// names them (the module's documentation).
///
/// A folder named is made canonical as roots are judged, and one that is gone
/// is looked for by the name it is given; a folder no session has worked in
/// lists none.
///
/// # Errors
///
/// [`DaemonError::InvalidParams`] for a folder that is not absolute and for a
/// cursor this host did not give, and [`DaemonError::Store`] when the listing itself cannot be read; a
/// session's record that cannot be read is never an error here.
pub fn sessions(
    db: &oath_store::Database,
    events: &dyn oath_store::EventStore,
    params: &SessionListParams,
) -> DaemonResult<SessionListResult> {
    let reader = &db.reader()?;
    let limit = params.limit.unwrap_or(DEFAULT_LIMIT);
    let after = params.cursor.as_deref().map(place).transpose()?;
    let root = match &params.workspace {
        Some(path) => {
            let path = std::path::PathBuf::from(path);
            if !path.is_absolute() {
                return Err(DaemonError::InvalidParams(
                    "a workspace path must be absolute".to_owned(),
                ));
            }
            let found = std::fs::canonicalize(&path)
                .unwrap_or(path)
                .to_str()
                .map(|dir| workspace_repo::find_root(reader, dir))
                .transpose()?
                .flatten();
            // A folder no session has worked in, or none at all, has no
            // root, and so no sessions.
            match found {
                Some(root) => Some(root.id),
                None => {
                    return Ok(SessionListResult {
                        sessions: Vec::new(),
                        next_cursor: None,
                    });
                }
            }
        }
        None => None,
    };
    // One more than is listed says whether there are more.
    let (mut listed, left_out) = session_repo::list_tolerating(
        reader,
        root,
        params.principal_id,
        params.open,
        params.archived,
        after,
        limit.saturating_add(1),
    )?;
    let most = usize::try_from(limit).unwrap_or(usize::MAX);
    let is_all = listed.len() as u64 + left_out <= u64::from(limit);
    listed.truncate(most);
    let next_cursor = (listed.last())
        .filter(|_| !is_all)
        .map(|last| format!("{}{BETWEEN}{}", last.created_at.to_rfc3339(), last.id));
    if left_out > 0 {
        tracing::warn!(
            left_out,
            "sessions whose identity, principal, status or times cannot be read are left out \
             of a listing"
        );
    }
    // One listed session's summary: its record's projection with its
    // folder and its objective, its root task's, which is its title; or,
    // where any of them cannot be read, what can be with why the rest
    // cannot.
    let summary = |listed: &session_repo::ListedSession| -> SessionSummary {
        let read = listed.record.clone().and_then(|session| {
            let folder = workspace_repo::of_session(reader, session.id)
                .map_err(|error| error.to_string())?
                .and_then(|workspace| workspace.host_path);
            let objective = match session.current_task_id {
                Some(task_id) => task_repo::get(reader, task_id)
                    .map_err(|error| error.to_string())?
                    .map(|task| task.objective),
                None => None,
            };
            Ok((session, folder, objective))
        });
        match read {
            Ok((session, folder, objective)) => {
                let mut summary = SessionSummary::from_domain(&session).in_workspace(folder);
                summary.objective = objective;
                summary.updated_at = listed.last_activity;
                // The hold its task is under, if a daemon held it; one that
                // cannot be read is logged and left out, as nothing else of a
                // listing stops it.
                match oath_runtime::interruption::held_now(db, events, session.id) {
                    Ok(held) => {
                        summary.held = held.as_ref().map(oath_protocol::dto::HeldTask::from_domain);
                    }
                    Err(error) => {
                        tracing::warn!(session_id = %session.id, %error,
                            "whether a session's task is held could not be read");
                    }
                }
                summary
            }
            Err(why) => unreadable(listed, why),
        }
    };
    Ok(SessionListResult {
        sessions: listed.iter().map(summary).collect(),
        next_cursor,
    })
}

/// What stands between a cursor's two parts.
const BETWEEN: char = '~';

/// Where `cursor` goes on from.
fn place(cursor: &str) -> DaemonResult<(Timestamp, SessionId)> {
    let read = cursor.split_once(BETWEEN).and_then(|(created, id)| {
        Some((Timestamp::parse_rfc3339(created).ok()?, id.parse().ok()?))
    });
    read.ok_or_else(|| {
        DaemonError::InvalidParams(
            "the cursor is none this host gave: list from the beginning".to_owned(),
        )
    })
}

/// A session named by what could be read of it, and why the rest could
/// not.
fn unreadable(listed: &session_repo::ListedSession, why: String) -> SessionSummary {
    SessionSummary {
        session_id: listed.id,
        principal_id: listed.principal_id,
        status: listed.status.into(),
        forked_from: None,
        forked_at: None,
        created_at: listed.created_at,
        updated_at: listed.last_activity,
        workspace: None,
        title: None,
        objective: None,
        unreadable: Some(why),
        held: None,
    }
}
