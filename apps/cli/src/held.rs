//! The tasks a daemon held for their person, as `oath status` and `oath
//! daemon status` list them: each session whose interrupted task a daemon at
//! its start did not continue by itself, why, and the command that continues
//! it.
//!
//! Read from the one listing a serving daemon and the store both give
//! (`oath_daemon::listing`): through the daemon when one serves, and from
//! the store otherwise, which a command that only reads opens and never
//! makes (a read starts nothing).

use oath_protocol::command::SessionListParams;
use oath_protocol::dto::SessionSummary;

use crate::{Cli, CliError};

/// The listing that names every session a hold may be on: every folder's,
/// with no bound but the protocol's own.
#[must_use]
pub(crate) fn every_session() -> SessionListParams {
    SessionListParams {
        limit: Some(u32::MAX),
        ..SessionListParams::default()
    }
}

/// The held sessions among `sessions`.
#[must_use]
pub(crate) fn held(sessions: Vec<SessionSummary>) -> Vec<SessionSummary> {
    sessions
        .into_iter()
        .filter(|session| session.held.is_some())
        .collect()
}

/// The held sessions the store names, read in process: none where the data
/// directory holds no store yet, which this read does not make.
///
/// # Errors
///
/// The store's error, or one of the listing's.
pub(crate) fn from_store(cli: &Cli) -> Result<Vec<SessionSummary>, CliError> {
    let data =
        oath_store::paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
    if !oath_store::paths::database_path(&data).exists() {
        return Ok(Vec::new());
    }
    Ok(held(crate::reference::list_sessions(
        cli,
        None,
        every_session(),
    )?))
}

/// One line for each held session, or one saying none is: the session's
/// short id, why its task waits, and the command that continues it.
#[must_use]
pub(crate) fn lines(held: &[SessionSummary]) -> Vec<String> {
    if held.is_empty() {
        return vec!["held      none".to_owned()];
    }
    held.iter()
        .filter_map(|session| {
            let hold = session.held.as_ref()?;
            let short = oath_core::ids::short_form(&session.session_id);
            Some(format!(
                "held      {short} waits for you: {}; `oath session resume {short}` continues it",
                oath_tui::render::held_reason(hold)
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    // `oath status` lists each held task by its session's short id, why it
    // waits and the command that continues it, and says when none waits.
    #[test]
    fn a_held_task_is_listed_with_why_it_waits_and_how_to_continue_it() {
        assert_eq!(lines(&[]), vec!["held      none".to_owned()]);
        let at = oath_core::time::Timestamp::UNIX_EPOCH;
        let mut session = SessionSummary {
            title: None,
            session_id: "session_01920000-0000-7000-8000-00004f2a1c9b"
                .parse()
                .unwrap(),
            principal_id: oath_core::principal::LOCAL_USER,
            status: oath_protocol::dto::SessionState::Active,
            forked_from: None,
            forked_at: None,
            created_at: at,
            updated_at: at,
            workspace: None,
            objective: None,
            unreadable: None,
            held: None,
        };
        session.held = Some(oath_protocol::dto::HeldTask {
            task_id: oath_core::ids::TaskId::generate(),
            turn_id: oath_core::ids::TurnId::generate(),
            reason: oath_protocol::dto::ContinuationHeldReason::DownTooLong,
            down_seconds: Some(3 * 3600 + 12 * 60),
            in_a_row: 1,
            backup_taken_at: None,
        });
        let plain = SessionSummary {
            held: None,
            ..session.clone()
        };
        assert_eq!(
            lines(&held(vec![plain.clone()])),
            vec!["held      none".to_owned()]
        );
        let listed = lines(&held(vec![plain, session]));
        assert_eq!(
            listed,
            vec![
                "held      4f2a1c9b waits for you: the host was down 3 h 12 min, longer than an \
                 hour; `oath session resume 4f2a1c9b` continues it"
                    .to_owned()
            ]
        );
    }

    // A task held because the store was restored is listed saying so, naming
    // the backup by when it was taken, and the command that continues it.
    #[test]
    fn a_task_held_by_a_restore_is_listed_naming_the_backup_and_how_to_continue_it() {
        let at = oath_core::time::Timestamp::UNIX_EPOCH;
        let session = SessionSummary {
            title: None,
            session_id: "session_01920000-0000-7000-8000-00004f2a1c9b"
                .parse()
                .unwrap(),
            principal_id: oath_core::principal::LOCAL_USER,
            status: oath_protocol::dto::SessionState::Active,
            forked_from: None,
            forked_at: None,
            created_at: at,
            updated_at: at,
            workspace: None,
            objective: None,
            unreadable: None,
            held: Some(oath_protocol::dto::HeldTask {
                task_id: oath_core::ids::TaskId::generate(),
                turn_id: oath_core::ids::TurnId::generate(),
                reason: oath_protocol::dto::ContinuationHeldReason::Restored,
                down_seconds: None,
                in_a_row: 1,
                backup_taken_at: Some(
                    oath_core::time::Timestamp::parse_rfc3339("2026-11-01T09:30:00Z").unwrap(),
                ),
            }),
        };
        assert_eq!(
            lines(&held(vec![session])),
            vec![
                "held      4f2a1c9b waits for you: the store was restored from a backup taken \
                 2026-11-01 09:30 UTC; `oath session resume 4f2a1c9b` continues it"
                    .to_owned()
            ]
        );
    }
}
