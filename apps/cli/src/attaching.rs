//! The files a person gives with a prompt or an answer from the command line, `--attach`.
//!
//! Each is handed to whatever hosts the session, which reads it as they do and says what it
//! needs: one with a password is asked for it at the terminal, unseen and kept nowhere, and
//! one that looks like it holds a secret is asked about. A script, with nobody at a terminal
//! to ask, says both beforehand.

use std::path::{Path, PathBuf};

use oath_core::ids::SessionId;
use oath_protocol::client::Client;
use oath_protocol::command::{
    PromptAttachment, Request, Response, SessionGiveFileParams, SessionGiveFileResult,
};
use oath_protocol::transport::Endpoint;

use crate::CliError;

/// The most a password file is read of.
const MOST_PASSWORD: usize = 4096;

/// The files given with a prompt or an answer.
#[derive(Debug, Default, Clone, clap::Args)]
pub(crate) struct Attached {
    /// A file to give the agent with your words, read as you from anywhere
    /// you can: a picture, a document, a sheet, a recording, text. Repeat
    /// it for each.
    #[arg(long = "attach", value_name = "PATH")]
    paths: Vec<PathBuf>,

    /// Give the files `--attach` names though one looks like it holds a
    /// secret, rather than ask at the terminal.
    #[arg(long, requires = "paths")]
    attach_anyway: bool,

    /// A file whose first line is the password of those `--attach` names,
    /// rather than ask at the terminal.
    #[arg(long, value_name = "PATH", requires = "paths")]
    attach_password_file: Option<PathBuf>,
}

impl Attached {
    /// Each file given through the daemon at `endpoint`, as what goes with the words.
    ///
    /// # Errors
    ///
    /// For a file that cannot be given, or one that needs what nobody is there to say.
    pub(crate) async fn through(
        &self,
        endpoint: &Endpoint,
        session_id: SessionId,
    ) -> Result<Vec<PromptAttachment>, CliError> {
        if self.paths.is_empty() {
            return Ok(Vec::new());
        }
        let (client, _events) = Client::connect(endpoint, "oath session", Vec::new()).await?;
        let given = self
            .each(async |path: &Path, password, anyway| {
                match client
                    .call(Request::SessionGiveFile(SessionGiveFileParams {
                        session_id: Some(session_id),
                        path: path.to_string_lossy().into_owned(),
                        name: None,
                        password,
                        anyway,
                    }))
                    .await?
                {
                    Response::SessionGiveFile(given) => Ok(given),
                    other => Err(CliError::UnexpectedResponse {
                        method: other.method().as_str(),
                    }),
                }
            })
            .await;
        client.close().await;
        given
    }

    /// Each file given to the session `runtime`, this process, hosts.
    ///
    /// # Errors
    ///
    /// As [`Self::through`].
    pub(crate) async fn here(
        &self,
        runtime: &impl oath_runtime::session::SessionRuntime,
        session_id: SessionId,
    ) -> Result<Vec<oath_runtime::editor::Attachment>, CliError> {
        let given = self
            .each(async |path: &Path, password, anyway| {
                runtime
                    .give_file(
                        oath_core::principal::LOCAL_USER,
                        Some(session_id),
                        oath_runtime::given::Giving {
                            path: path.to_owned(),
                            name: None,
                            password,
                            anyway,
                        },
                    )
                    .await
                    .map(oath_daemon::given_file)
                    .map_err(CliError::Runtime)
            })
            .await?;
        Ok(oath_daemon::given_attachments(given))
    }

    /// Each file by `give`, asked for what it needs.
    async fn each(
        &self,
        give: impl AsyncFn(&Path, Option<String>, bool) -> Result<SessionGiveFileResult, CliError>,
    ) -> Result<Vec<PromptAttachment>, CliError> {
        let kept = self
            .attach_password_file
            .as_deref()
            .map(first_line)
            .transpose()?;
        let mut held = Vec::new();
        for path in &self.paths {
            let path = std::path::absolute(path)
                .map_err(|why| refused(path, &format!("could not be found: {why}")))?;
            let mut password = None;
            let mut anyway = self.attach_anyway;
            loop {
                match give(&path, password.clone(), anyway).await? {
                    SessionGiveFileResult::Held {
                        uri,
                        name,
                        described,
                        bytes,
                    } => {
                        // Beside whatever the command prints for a script to read.
                        eprintln!(
                            "oath: attached {}, {}, {}",
                            oath_core::text::reveal(&name),
                            oath_core::text::reveal(&described),
                            oath_tui::giving::size(bytes)
                        );
                        held.push(PromptAttachment {
                            uri,
                            media_type: None,
                            text: String::new(),
                        });
                        break;
                    }
                    // Said where there is no session, which there is.
                    SessionGiveFileResult::Seen { .. } => {
                        return Err(CliError::UnexpectedResponse {
                            method: "session.give_file",
                        });
                    }
                    SessionGiveFileResult::Locked => {
                        password = Some(match (&kept, password.is_some()) {
                            (Some(kept), false) => kept.clone(),
                            (Some(_), true) => {
                                return Err(refused(
                                    &path,
                                    "has a password, which is not the one in \
                                     `--attach-password-file`",
                                ));
                            }
                            (None, again) => asked(
                                &format!(
                                    "{}{} has a password; type it, or Enter alone to stop: ",
                                    if again { "that is not it. " } else { "" },
                                    shown(&path)
                                ),
                                true,
                            )?
                            .filter(|typed| !typed.is_empty())
                            .ok_or_else(|| {
                                refused(
                                    &path,
                                    "has a password: give it in a file with \
                                     `--attach-password-file`",
                                )
                            })?,
                        });
                    }
                    SessionGiveFileResult::Secret { why } => {
                        let why = oath_core::text::reveal(&why).into_owned();
                        let yes = asked(
                            &format!(
                                "{} may hold a secret: {why}. Give it to the model all the same? \
                                 [y/N] ",
                                shown(&path)
                            ),
                            false,
                        )?
                        .is_some_and(|said| {
                            matches!(said.trim().to_lowercase().as_str(), "y" | "yes")
                        });
                        if !yes {
                            return Err(refused(
                                &path,
                                &format!(
                                    "may hold a secret: {why}; `--attach-anyway` gives it all the \
                                     same"
                                ),
                            ));
                        }
                        anyway = true;
                    }
                }
            }
        }
        Ok(held)
    }
}

fn shown(path: &Path) -> String {
    oath_core::text::reveal(&path.display().to_string()).into_owned()
}

fn refused(path: &Path, why: &str) -> CliError {
    CliError::Usage(format!("{} {why}; nothing was sent", shown(path)))
}

/// The first line of the file at `path`.
fn first_line(path: &Path) -> Result<String, CliError> {
    use std::io::Read as _;
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(MOST_PASSWORD as u64).read_to_string(&mut text))
        .map_err(|why| refused(path, &format!("could not be read: {why}")))?;
    Ok(text.lines().next().unwrap_or_default().to_owned())
}

/// What a person types at their terminal after `prompt`, unseen where `hidden`: the terminal
/// itself, since standard input may be the prompt's words. None where there is none.
fn asked(prompt: &str, hidden: bool) -> Result<Option<String>, CliError> {
    use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
    use std::io::{BufRead as _, Write as _};
    let Ok(mut terminal) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
    else {
        return Ok(None);
    };
    let _ = write!(terminal, "{prompt}");
    let _ = terminal.flush();
    let before = tcgetattr(&terminal).ok().filter(|_| hidden);
    if let Some(before) = &before {
        let mut quiet = before.clone();
        quiet.local_modes.remove(LocalModes::ECHO);
        let _ = tcsetattr(&terminal, OptionalActions::Now, &quiet);
    }
    let mut line = String::new();
    let read = std::io::BufReader::new(&terminal).read_line(&mut line);
    if let Some(before) = &before {
        let _ = tcsetattr(&terminal, OptionalActions::Now, before);
        let _ = writeln!(&terminal);
    }
    read.map_err(|why| CliError::Usage(format!("the terminal could not be read: {why}")))?;
    Ok(Some(line.trim_end_matches(['\n', '\r']).to_owned()))
}
