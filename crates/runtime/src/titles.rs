//! What a session is called, in every list of sessions: its person's word for it, else its
//! agent's, else how its first prompt begins.
//!
//! An agent calls it something in the `task.update` it makes anyway, so a title costs no call of
//! its own. What its person calls it stands until they say otherwise: an agent's word after that is
//! kept beneath theirs, and is what the session is called again if they take theirs back.

use oath_core::event::{DomainEvent, NewEvent, NewEventBuilder, SessionTitleSet, StreamRef};
use oath_core::ids::SessionId;
use oath_core::session::{SessionTitle, TitleGiver};
use oath_core::time::Timestamp;
use oath_inference::contract::ToolDescriptor;
use oath_store::{EventWriter, StateMutation, repository::session as session_repo};

use crate::error::{RuntimeError, RuntimeResult};

/// Have `by` call `session_id` `title`, or, with none, nothing any more, at `now`, the event made
/// whole by `attribute`. Returns what it is called by each, and whether this changed any of it.
///
/// # Errors
///
/// [`RuntimeError::SessionNotFound`] for an unknown session, and [`RuntimeError::Refused`] for a
/// title that says nothing.
pub(crate) fn give(
    writer: &EventWriter,
    session_id: SessionId,
    by: TitleGiver,
    title: Option<&str>,
    now: Timestamp,
    attribute: impl Fn(NewEventBuilder) -> NewEventBuilder,
) -> RuntimeResult<(SessionTitle, bool)> {
    let title = match title {
        Some(words) => Some(oath_core::session::title_of(words).ok_or_else(|| {
            RuntimeError::Refused("a title needs something in it that can be read".to_owned())
        })?),
        None => None,
    };
    // Decided and kept as one, so that of two who call it something at once each is heard.
    let (given, _) = writer.commit_deciding(|connection| -> RuntimeResult<_> {
        let was = session_repo::get(connection, session_id)?
            .ok_or(RuntimeError::SessionNotFound(session_id))?
            .title;
        let mut called = was.unwrap_or_default();
        if *called.of(by) == title {
            return Ok(((called, false), Vec::new()));
        }
        called.of(by).clone_from(&title);
        let set = NewEvent::builder(
            StreamRef::session(session_id),
            now,
            DomainEvent::SessionTitleSet(SessionTitleSet {
                session_id,
                given_by: by,
                title: title.clone(),
                called: called.called().map(str::to_owned),
            }),
        );
        let event = attribute(set.session(session_id)).build();
        let mutation = StateMutation::SetSessionTitle {
            session_id,
            title: Box::new(called.clone()),
        };
        Ok(((called, true), vec![(event, vec![mutation])]))
    })?;
    Ok(given)
}

/// Offer a session's own agent the title, among what it says of its work with `task.update`.
pub(crate) fn offer(tools: &mut [ToolDescriptor]) {
    for tool in tools.iter_mut().filter(|tool| tool.name == "task.update") {
        tool.input_schema["properties"]["title"] = serde_json::json!({
            "type": "string",
            "description": "What this conversation is called in your person's list of them: what the \
                            work is, in a few words of their language, not how it goes. Always \
                            give it with your first update, and again when the work turns to \
                            something else.",
        });
    }
}

/// What an agent is told came of the title it gave: that it stands beneath its person's, where
/// they have one, so that it does not give it again.
pub(crate) fn told(called: &SessionTitle) -> String {
    match (&called.person, called.called()) {
        (Some(theirs), _) => format!(
            "the person calls this session {}, which stands",
            oath_core::text::quoted(theirs)
        ),
        (None, Some(now)) => {
            format!("the session is now called {}", oath_core::text::quoted(now))
        }
        (None, None) => "the session has no title".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Two who name a session at the same moment are both heard, whichever comes first, and neither's word is lost.
    #[test]
    fn two_who_name_a_session_at_once_are_both_heard() {
        use oath_core::session::{SessionLifecycle, SessionStatus};
        let dir = tempfile::tempdir().unwrap();
        let config = oath_store::DatabaseConfig::new(dir.path().join("state.db"));
        let db = std::sync::Arc::new(oath_store::Database::open(config).unwrap());
        let clock = std::sync::Arc::new(oath_core::time::FixedClock::new(
            Timestamp::UNIX_EPOCH,
            1_000_000,
        ));
        let writer = EventWriter::new(std::sync::Arc::clone(&db), clock, 64);
        let now = Timestamp::UNIX_EPOCH;
        let by = oath_core::principal::LOCAL_USER;
        let session_id = SessionId::generate();
        let person = oath_core::principal::Principal {
            id: by,
            kind: oath_core::principal::PrincipalKind::User,
            display_name: None,
            tenant_scope: None,
            status: oath_core::principal::PrincipalStatus::Active,
            created_at: now,
        };
        let session = oath_core::session::Session {
            id: session_id,
            principal_id: by,
            root_agent_id: None,
            status: SessionStatus::Active,
            lifecycle: SessionLifecycle::HostOwned,
            parent_session_id: None,
            fork_cursor: None,
            current_task_id: None,
            active_worker_id: None,
            created_at: now,
            updated_at: now,
            route_pin: None,
            reasoning: None,
            speed: None,
            title: None,
            archived_from: None,
            version: 1,
        };
        writer
            .commit(
                NewEvent::builder(
                    StreamRef::session(session_id),
                    now,
                    DomainEvent::SessionCreated(oath_core::event::SessionCreated {
                        session_id,
                        principal_id: by,
                        parent_session_id: None,
                        fork_cursor: None,
                    }),
                )
                .principal(by)
                .session(session_id)
                .build(),
                vec![
                    StateMutation::InsertPrincipal(Box::new(person)),
                    StateMutation::InsertSession(Box::new(session)),
                ],
            )
            .unwrap();
        std::thread::scope(|scope| {
            for giver in [TitleGiver::Person, TitleGiver::Agent] {
                let writer = &writer;
                scope.spawn(move || {
                    for n in 0..40 {
                        let title = format!("{giver:?} {n}");
                        let given = give(writer, session_id, giver, Some(&title), now, |event| {
                            event.principal(by)
                        });
                        given.unwrap();
                    }
                });
            }
        });
        let kept = session_repo::get(&db.reader().unwrap(), session_id).unwrap();
        let title = kept.unwrap().title.unwrap();
        assert_eq!(title.person.as_deref(), Some("Person 39"));
        assert_eq!(title.agent.as_deref(), Some("Agent 39"));
    }

    // A title is offered where an update is, and nowhere else.
    #[test]
    fn a_title_is_offered_with_the_update_it_goes_with() {
        let mut tools = crate::tools::ToolCatalog::descriptors();
        let before = tools.clone();
        let title = "/properties/title/type";
        assert!(
            before
                .iter()
                .all(|tool| tool.input_schema.pointer(title).is_none()),
            "none before it is offered, as to a child"
        );
        offer(&mut tools);
        for (tool, was) in tools.iter().zip(&before) {
            assert_eq!(tool == was, tool.name != "task.update", "{}", tool.name);
        }
        let update = tools.iter().find(|tool| tool.name == "task.update");
        let offered = update.unwrap().input_schema.pointer(title);
        assert_eq!(offered, Some(&serde_json::json!("string")));
    }
}
