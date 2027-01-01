//! The commands that ask something of the session itself: what it is doing and has used, that it stop for a
//! while and go on, what it is called, and that it be forked or put away.

use oath_core::ids::{SessionId, short_form};
use oath_protocol::dto::SessionSummary;

use crate::rpc::RpcError;
use crate::undo::after;

/// What a person asks of their session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OfSession {
    /// `/pause`.
    Pause,
    /// `/resume`.
    Resume,
    /// `/status`.
    Status,
    /// `/usage`.
    Usage,
    /// `/context`.
    Context,
    /// `/title`, which says what it is called, or calls it something.
    Title(Title),
    /// `/fork`.
    Fork,
    /// `/archive`.
    Archive,
}

/// What `/title` is followed by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Title {
    /// Nothing: what is it called?
    Asked,
    /// `default`: whatever its agent calls it.
    Agents,
    /// What its person calls it.
    Given(String),
}

/// What a prompt's words ask of the session, if they are one of its commands: refused where something follows
/// one that takes nothing.
pub(crate) fn of_session(text: &str) -> Option<Result<OfSession, RpcError>> {
    if let Some(title) = after(text, "/title") {
        return Some(Ok(OfSession::Title(match title {
            "" => Title::Asked,
            title if title.eq_ignore_ascii_case("default") => Title::Agents,
            title => Title::Given(title.to_owned()),
        })));
    }
    [
        ("/pause", OfSession::Pause),
        ("/resume", OfSession::Resume),
        ("/status", OfSession::Status),
        ("/usage", OfSession::Usage),
        ("/context", OfSession::Context),
        ("/fork", OfSession::Fork),
        ("/archive", OfSession::Archive),
    ]
    .into_iter()
    .find_map(|(name, asked)| {
        let rest = after(text, name)?;
        Some(if rest.is_empty() {
            Ok(asked)
        } else {
            Err(RpcError::invalid_params(format!(
                "{name} takes nothing after it"
            )))
        })
    })
}

/// The command a prompt's words are, where it is one that takes no file: what is attached to it would go
/// nowhere, and its person would not know.
pub(crate) fn taking_no_file(text: &str) -> Option<&'static str> {
    oath_protocol::CLIENT_COMMANDS
        .iter()
        .filter(|command| command.editor.yes())
        // A prompt of an MCP server's, and words for the turn at work or after it, are said with what is
        // attached to them.
        .filter(|command| {
            !command.name.starts_with("/mcp.") && !matches!(command.name, ":next" | ":now")
        })
        .find(|command| after(text, &format!("/{}", command.bare())).is_some())
        .map(|command| command.bare())
}

/// What a session is called, as `/title` says it.
pub(crate) fn called(title: Option<&str>) -> String {
    match title {
        Some(title) => format!("This session is called {}.", oath_core::text::quoted(title)),
        None => {
            "Nobody has called this session anything yet: its agent gives it a title as it works."
                .to_owned()
        }
    }
}

/// What came of `/fork`.
pub(crate) fn forked(fork: &SessionSummary) -> String {
    let id = short_form(&fork.session_id);
    let named = fork.called().map_or_else(
        || id.clone(),
        |title| format!("{} ({id})", oath_core::text::quoted(title)),
    );
    format!(
        "Forked: {named} goes on from here, beside this session. Open it from your editor's list of \
         sessions, or with `oath {id}` in a terminal."
    )
}

/// What came of `/archive` of `session`.
pub(crate) fn archived(session: SessionId) -> String {
    format!(
        "This session is archived: it takes no more prompts, and is left out of your lists. `oath \
         session unarchive {}` brings it back.",
        short_form(&session)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each command is read as what it asks, whatever its title's words, and one that takes nothing is refused
    // with something after it rather than done without it.
    #[test]
    fn a_sessions_commands_are_read_whole_or_refused() {
        let read = |text: &str| of_session(text).map(|read| read.map_err(|error| error.message));
        for (text, asked) in [
            ("/pause", OfSession::Pause),
            (" /status ", OfSession::Status),
            ("/title", OfSession::Title(Title::Asked)),
            ("/title Default", OfSession::Title(Title::Agents)),
            (
                "/title the  sign-in's\nwaits",
                OfSession::Title(Title::Given("the  sign-in's\nwaits".to_owned())),
            ),
        ] {
            assert_eq!(read(text), Some(Ok(asked)), "{text}");
        }
        assert_eq!(
            read("/fork it"),
            Some(Err("/fork takes nothing after it".to_owned()))
        );
        for text in ["/titles", "pause", "please /pause", "/statuses now"] {
            assert_eq!(read(text), None, "{text}");
        }
    }

    // Whatever takes no file says so, and a prompt, or what is said to a turn, is none of them.
    #[test]
    fn every_command_that_takes_no_file_is_known_to() {
        for text in [
            "/undo",
            "/undo before #3",
            "/status",
            "/title x",
            "/tell it",
            "/servers",
        ] {
            assert!(taking_no_file(text).is_some(), "{text}");
        }
        for text in [
            "/next and this",
            "/now look",
            "/mcp.a.b x=1",
            "look at /status",
            "/undoing",
        ] {
            assert_eq!(taking_no_file(text), None, "{text}");
        }
    }
}
