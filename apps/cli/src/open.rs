//! `oath` with no command: the shell on the folder's session.
//!
//! `oath` opens the shell, through the daemon, on the latest `ACTIVE`
//! session, by last activity, whose root is the current folder's, judged
//! canonical as roots are; with none there, a new session is made when the
//! person sends their first prompt, that prompt its objective cut to
//! [`OBJECTIVE_CHARS`] and the whole prompt the turn's, so that a shell
//! opened and closed records nothing. `oath --new` starts a new one so
//! whatever exists, and `oath <session>` opens that one. Its first line
//! says which session it opened and how many more the folder has.
//!
//! Opening a session it shows the last exchange, the latest prompt and the
//! answers it got ([`oath_tui::shell::RECAP_LINES`]), read by replaying from
//! just before that prompt, a position the client keeps beside the cursor
//! (`clients/<session>.recap`), or from the beginning when it keeps none;
//! `--from-start` shows the whole history instead. Bare `oath` with no
//! deployment declared refuses before anything, as `oath session new`
//! does.
//!
//! On a terminal it opens the full-screen client, which drives the same session
//! loop; with input or output that is not a terminal, `TERM=dumb` or `--plain`,
//! the line shell, a line per prompt (`oath_tui::client::wanted`). The client's
//! settings are `config.toml`'s `[shell]`, read here and handed over, the
//! client reading no file but its history, whose place in the state directory
//! is named here, and the files `:edit` makes.

use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::ids::{SessionId, short_form};
use oath_protocol::client::{Client, EventStream};
use oath_protocol::command::{Request, Response, SessionCreateParams, SessionListParams};
use oath_protocol::cursor::EventCursor;
use oath_protocol::dto::{SessionState, SessionSummary};
use oath_protocol::transport::Endpoint;
use oath_tui::{LineSource, Renderer};

use crate::{Cli, CliError, OpenArgs};

/// How many characters of a first prompt become its session's objective,
/// which is its title; the turn is given the whole prompt.
///
/// **Provisional**: two hundred characters hold a prompt's first sentence or
/// two, enough to tell sessions apart in a listing that shows sixty of them.
pub(crate) const OBJECTIVE_CHARS: usize = 200;

/// A first prompt's objective: its first [`OBJECTIVE_CHARS`] characters.
pub(crate) fn objective_of(prompt: &str) -> String {
    prompt.trim().chars().take(OBJECTIVE_CHARS).collect()
}

/// The session `oath` opens in `folder` among `here`, the folder's
/// sessions: the latest `ACTIVE` one by last activity, or none.
pub(crate) fn folder_session(here: &[SessionSummary]) -> Option<SessionId> {
    here.iter()
        .filter(|session| session.status == SessionState::Active && session.unreadable.is_none())
        .max_by_key(|session| session.updated_at)
        .map(|session| session.session_id)
}

/// Where a client keeps the position a recap of `session` replays from.
fn recap_path(data_dir: &Path, session: SessionId) -> PathBuf {
    data_dir.join("clients").join(format!("{session}.recap"))
}

/// The position a recap of `session` replays from: the one kept, or the
/// beginning.
fn read_recap(data_dir: &Path, session: SessionId) -> EventCursor {
    std::fs::read_to_string(recap_path(data_dir, session))
        .ok()
        .and_then(|kept| kept.trim().parse().ok())
        .unwrap_or(EventCursor::BEGINNING)
}

/// Keep the position a later recap of `session` replays from.
pub(crate) fn write_recap(
    data_dir: &Path,
    session: SessionId,
    cursor: EventCursor,
) -> Result<(), CliError> {
    let path = recap_path(data_dir, session);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| CliError::Io {
            what: parent.display().to_string(),
            source,
        })?;
    }
    std::fs::write(&path, cursor.to_string()).map_err(|source| CliError::Io {
        what: path.display().to_string(),
        source,
    })
}

/// Refuse `oath` before anything when no deployment is declared and no
/// daemon serves: it records nothing and starts nothing. A daemon serving
/// answers for itself, refusing the session at its first prompt when it has
/// nothing to serve it.
pub(crate) fn refuse_unconfigured(cli: &Cli) -> Result<(), CliError> {
    if !oath_runtime::first_run::refuses_unconfigured() {
        return Ok(());
    }
    let endpoint = match crate::connection(cli)? {
        Some(endpoint) => endpoint,
        None => crate::default_endpoint(cli)?,
    };
    if crate::daemon::serving(&endpoint) {
        return Ok(());
    }
    crate::refuse_without_a_deployment(false)
}

/// Run the shell as `oath` with no command does.
pub(crate) fn run(cli: &Cli, remote: Option<&Endpoint>, open: &OpenArgs) -> Result<(), CliError> {
    let endpoint = match remote {
        Some(endpoint) => endpoint.clone(),
        None => crate::default_endpoint(cli)?,
    };
    let data_dir =
        oath_store::paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
    let folder = crate::reference::current_folder().ok_or_else(|| {
        CliError::Usage(
            "the current folder cannot be read: `oath` opens the session of the folder it is \
             run in"
                .to_owned(),
        )
    })?;
    let here = crate::reference::list_sessions(
        cli,
        Some(&endpoint),
        SessionListParams {
            limit: Some(u32::MAX),
            workspace: Some(folder.clone()),
            ..SessionListParams::default()
        },
    )?;
    let target = match (&open.session, open.new) {
        (Some(named), _) => Some(named.id()),
        (None, true) => None,
        (None, false) => folder_session(&here),
    };
    // A session named from elsewhere is told by its own folder.
    let named_elsewhere = match target {
        Some(session) if !here.iter().any(|summary| summary.session_id == session) => {
            crate::reference::list_sessions(
                cli,
                Some(&endpoint),
                SessionListParams {
                    limit: Some(u32::MAX),
                    archived: true,
                    ..SessionListParams::default()
                },
            )?
            .into_iter()
            .find(|summary| summary.session_id == session)
        }
        _ => None,
    };
    let from_start = open.from_start;
    let kept = data_dir.clone();
    // The full-screen client on a terminal, the line shell otherwise.
    let full_screen = oath_tui::client::wanted(
        open.plain,
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
        std::env::var_os("TERM").as_deref(),
    );
    // The theme of the session's folder: its own where it was named from
    // elsewhere.
    let session_folder = named_elsewhere
        .as_ref()
        .and_then(|summary| summary.workspace.clone())
        .unwrap_or_else(|| folder.clone());
    let settings = full_screen.then(|| client_settings(&data_dir, &session_folder));
    let outcome = crate::block_on_multi(async move {
        let (client, events) = Client::connect(
            &endpoint,
            "oath",
            vec![oath_protocol::envelope::ClientCapability::SupportsMarkdown],
        )
        .await?;
        let opening = Opening {
            client: Arc::new(client),
            events,
            here,
            target,
            named_elsewhere,
            folder,
            from_start,
            kept,
        };
        match settings {
            None => {
                // The bell rung only where the output is a terminal: a byte no
                // person hears is noise in a file.
                let settings = &crate::config_in_effect().settings;
                let mut renderer = oath_tui::LineRenderer::new(std::io::stdout())
                    .with_bell(settings.notify.bell && std::io::stdout().is_terminal())
                    .with_thinking(settings.shell.thinking);
                let mut input = tokio::io::AsyncBufReadExt::lines(tokio::io::BufReader::new(
                    tokio::io::stdin(),
                ));
                opening.open(&mut renderer, &mut input).await
            }
            Some(settings) => {
                let (running, renderer, input) =
                    oath_tui::client::start(settings).map_err(|source| CliError::Io {
                        what: "the terminal".to_owned(),
                        source,
                    })?;
                // The renderer and the input end with the work, which
                // ends the client's screen.
                let work = async move {
                    let (mut renderer, mut input) = (renderer, input);
                    opening.open(&mut renderer, &mut input).await
                };
                match running.alongside(work).await {
                    Ok(Some(opened)) => opened,
                    // The client left first, by a signal: the session goes
                    // on, and nothing of this run is kept.
                    Ok(None) => Ok(None),
                    Err(source) => Err(CliError::Io {
                        what: "the terminal".to_owned(),
                        source,
                    }),
                }
            }
        }
    })?;
    // The positions are the client's own, kept beside it, for the session it
    // was attached to last.
    if let Some(outcome) = outcome {
        if let Some(cursor) = outcome.cursor {
            crate::write_cursor(&data_dir, outcome.session_id, cursor)?;
        }
        if let Some(recap) = outcome.recap_from {
            write_recap(&data_dir, outcome.session_id, recap)?;
        }
    }
    Ok(())
}

/// The full-screen client's settings: `config.toml`'s `[shell]`, `NO_COLOR`,
/// `$VISUAL` and `$EDITOR`, the runtime directory and the history's file, and
/// its themes for the session's `folder`.
fn client_settings(data_dir: &Path, folder: &str) -> oath_tui::client::ClientSettings {
    let shell = &crate::config_in_effect().settings.shell;
    let color = oath_tui::client::colour(shell.color, std::env::var_os("NO_COLOR").as_deref());
    oath_tui::client::ClientSettings {
        mouse: shell.mouse,
        color,
        print_on_exit: shell.print_on_exit,
        runtime_dir: oath_store::paths::runtime_dir(None, data_dir),
        history: shell.history,
        history_file: history_file(),
        open: shell.open.clone(),
        open_wait: shell.open_wait,
        visual: std::env::var_os("VISUAL"),
        editor: std::env::var_os("EDITOR"),
        // The bell and the title.
        bell: crate::config_in_effect().settings.notify.bell,
        title: shell.title,
        thinking: shell.thinking,
        // Its themes, read here: the client reads no file.
        theme: crate::theme::settings(shell, color, Some(folder)),
        folder: Some(folder.to_owned()),
        home: std::env::var("HOME").ok(),
    }
}

/// Where the client's history is kept: `$XDG_STATE_HOME/oath/shell_history`, or
/// `None` where there is no state directory. A test that names no state
/// directory of its own never writes the machine's, as its daemon's log does
/// not: its client keeps the history in memory alone.
fn history_file() -> Option<PathBuf> {
    let state_named = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .is_some_and(|path| path.is_absolute());
    crate::accounts::state_root()
        .filter(|_| state_named || !oath_runtime::log_in_data_for_tests())
        .map(|state| state.join(oath_tui::client::history::FILE_NAME))
}

/// What `oath` opens, once connected: the same for the line shell and the
/// full-screen client, which differ in their renderer and their input
/// alone.
struct Opening {
    client: Arc<Client>,
    events: EventStream,
    here: Vec<SessionSummary>,
    target: Option<SessionId>,
    named_elsewhere: Option<SessionSummary>,
    folder: String,
    from_start: bool,
    kept: PathBuf,
}

impl Opening {
    /// The opening line, the first prompt where no session is open, and
    /// the shell on the session; `None` when the person left before a
    /// prompt, nothing recorded.
    async fn open<R, S>(
        self,
        renderer: &mut R,
        input: &mut S,
    ) -> Result<Option<oath_tui::ShellOutcome>, CliError>
    where
        R: Renderer,
        S: LineSource,
    {
        let Self {
            client,
            mut events,
            here,
            mut target,
            mut named_elsewhere,
            folder,
            from_start,
            kept,
        } = self;
        // Lines nobody types at a terminal are prompts, each once the turn
        // before it ended.
        let typed = std::io::stdin().is_terminal();
        // Until the person leaves, or leaves a session for a new one in the
        // folder by `:new`, which their next prompt starts.
        loop {
            let others = here
                .iter()
                .filter(|session| Some(session.session_id) != target)
                .count();
            let more = match others {
                0 => String::new(),
                1 => ", 1 more here: `:sessions`".to_owned(),
                n => format!(", {n} more here: `:sessions`"),
            };
            let shell = match target {
                Some(session) => {
                    let in_here = here.iter().find(|summary| summary.session_id == session);
                    let opened = in_here.or(named_elsewhere.as_ref());
                    renderer.line(&format!(
                        "session …{} in {}{}",
                        short_form(&session),
                        opened
                            .and_then(|summary| summary.workspace.as_deref())
                            .map_or_else(|| "no folder of this host".to_owned(), shown_folder),
                        if in_here.is_some() { more.as_str() } else { "" }
                    ));
                    let shell = oath_tui::Shell::new(Arc::clone(&client), session)
                        .taking_lines_one_by_one(!typed);
                    if from_start {
                        (shell, EventCursor::BEGINNING)
                    } else {
                        (shell.recapping(), read_recap(&kept, session))
                    }
                }
                None => {
                    renderer.line(&format!(
                        "no session opened in {}{more}; your first prompt starts one",
                        shown_folder(&folder)
                    ));
                    let Some(prompt) =
                        oath_tui::shell::first_prompt_from(&client, &folder, input, renderer)
                            .await?
                    else {
                        // Nothing recorded: the person left before a prompt.
                        if let Ok(client) = Arc::try_unwrap(client) {
                            client.close().await;
                        }
                        return Ok(None);
                    };
                    let created = client
                        .call(Request::SessionCreate(SessionCreateParams {
                            // The host mints the principal.
                            principal_id: None,
                            objective: objective_of(&prompt.text),
                            workspace: Some(folder.clone()),
                        }))
                        .await?;
                    let Response::SessionCreate(created) = created else {
                        return Err(CliError::UnexpectedResponse {
                            method: created.method().as_str(),
                        });
                    };
                    let session = created.session.session_id;
                    renderer.line(&format!(
                        "session …{} started in {}",
                        short_form(&session),
                        shown_folder(&folder)
                    ));
                    (
                        oath_tui::Shell::new(Arc::clone(&client), session)
                            .taking_lines_one_by_one(!typed)
                            .with_first_prompt(prompt),
                        // A new session: nothing before it to replay.
                        EventCursor::BEGINNING,
                    )
                }
            };
            let (shell, resume) = shell;
            let outcome = shell
                .run_on(&mut events, &mut *input, renderer, Some(resume))
                .await
                .map_err(CliError::from)?;
            if !outcome.new_session {
                return Ok(Some(outcome));
            }
            // The session left goes on, its positions kept as on leaving.
            if let Some(cursor) = outcome.cursor {
                crate::write_cursor(&kept, outcome.session_id, cursor)?;
            }
            if let Some(recap) = outcome.recap_from {
                write_recap(&kept, outcome.session_id, recap)?;
            }
            target = None;
            named_elsewhere = None;
        }
    }
}

/// `folder` as a person reads it: under their home, behind `~`, and
/// revealed, so no control reaches the terminal.
fn shown_folder(folder: &str) -> String {
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    let shown = home
        .as_deref()
        .and_then(|home| std::path::Path::new(folder).strip_prefix(home).ok())
        .map_or_else(
            || folder.to_owned(),
            |rest| {
                if rest.as_os_str().is_empty() {
                    "~".to_owned()
                } else {
                    format!("~/{}", rest.display())
                }
            },
        );
    oath_core::text::reveal(&shown).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(status: SessionState, at: i128, unreadable: bool) -> SessionSummary {
        let now = oath_core::Timestamp::from_unix_nanos(at * 1_000_000_000).unwrap();
        SessionSummary {
            title: None,
            session_id: SessionId::generate(),
            principal_id: oath_core::principal::LOCAL_USER,
            status,
            forked_from: None,
            forked_at: None,
            created_at: now,
            updated_at: now,
            workspace: Some("/here".to_owned()),
            objective: None,
            unreadable: unreadable.then(|| "a damaged record".to_owned()),
            held: None,
        }
    }

    // `oath` opens the folder's latest ACTIVE session by last activity, never a
    // paused, ended or unreadable one, and none when the folder has none.
    #[test]
    fn oath_opens_the_folders_latest_active_session() {
        let here = [
            summary(SessionState::Active, 10, false),
            summary(SessionState::Active, 20, false),
            summary(SessionState::Paused, 30, false),
            summary(SessionState::Completed, 40, false),
            summary(SessionState::Active, 50, true),
        ];
        assert_eq!(folder_session(&here), Some(here[1].session_id));
        assert_eq!(folder_session(&here[2..4]), None);
        assert_eq!(folder_session(&[]), None);
    }

    // A first prompt's objective is its first 200 characters; the turn is given
    // the whole.
    #[test]
    fn a_first_prompts_objective_is_cut_to_two_hundred_characters() {
        let long = "é".repeat(250);
        assert_eq!(objective_of(&long).chars().count(), OBJECTIVE_CHARS);
        assert_eq!(objective_of("  fix the build  "), "fix the build");
    }
}
