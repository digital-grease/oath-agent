//! `oath session restore-points`, `undo` and `redo`: each through a daemon with
//! `--daemon` or `--socket`, and in process otherwise, answered in process by
//! the same functions the daemon answers with (`oath_daemon::undo`), so the two
//! hosts print alike.
//!
//! An undo or a redo prints its plan first, every path and line revealed
//! (`oath_tui::render::plan_lines`), and then, on a terminal, asks; elsewhere
//! it prints the exact command that makes that plan, `--plan <digest>`
//! naming its digest; `--yes` makes the plan it printed. A restore is made
//! only at the digest of the plan shown, so a folder that changed since is
//! refused and shown again. After a restore it prints the session the
//! conversation continues in. A restore that did not complete fails the
//! command, saying why.

use std::io::{BufRead, IsTerminal as _, Write};

use oath_core::ids::{RestoreId, SessionId};
use oath_protocol::command::{Request, Response, SessionUndoParams, SessionUndoResult};
use oath_protocol::dto::{RestorePlan, RestorePointListing, RestoreState, UndoTarget};
use oath_protocol::transport::Endpoint;
use oath_runtime::InProcessSessionRuntime;

use super::{
    Cli, CliError, RunArgs, block_on_client, build_runtime, refuse_if_a_daemon_is_serving,
    run_then_shut_down,
};

/// What a person asked of `oath session undo`.
#[derive(Debug, Clone)]
pub(crate) struct Asked {
    pub(crate) session: SessionId,
    /// `None`: the session's latest turn not undone.
    pub(crate) target: Option<UndoTarget>,
    pub(crate) overwrite: Vec<String>,
    pub(crate) include: Vec<String>,
    pub(crate) leave: Vec<String>,
    pub(crate) diff: bool,
    pub(crate) plan: Option<String>,
    pub(crate) yes: bool,
}

/// The host a command asks: a daemon, or this process's own.
enum Host<'a> {
    Remote(&'a Endpoint),
    Local(Box<InProcessSessionRuntime>),
}

impl<'a> Host<'a> {
    fn new(cli: &Cli, remote: Option<&'a Endpoint>, run: &RunArgs) -> Result<Self, CliError> {
        Ok(match remote {
            Some(endpoint) => Self::Remote(endpoint),
            None => {
                refuse_if_a_daemon_is_serving(cli)?;
                Self::Local(Box::new(build_runtime(cli, run)?))
            }
        })
    }

    fn listing(&self, session_id: SessionId) -> Result<RestorePointListing, CliError> {
        match self {
            Self::Remote(endpoint) => match block_on_client(endpoint, |client| async move {
                client
                    .call(Request::SessionRestorePoints(
                        oath_protocol::command::SessionRestorePointsParams { session_id },
                    ))
                    .await
            })? {
                Response::SessionRestorePoints(listing) => Ok(*listing),
                other => Err(CliError::UnexpectedResponse {
                    method: other.method().as_str(),
                }),
            },
            Self::Local(runtime) => Ok(oath_daemon::undo::listing_of(
                &runtime.restore_listing(oath_core::principal::LOCAL_USER, session_id)?,
            )),
        }
    }

    fn undo(&self, params: SessionUndoParams) -> Result<SessionUndoResult, CliError> {
        match self {
            Self::Remote(endpoint) => match block_on_client(endpoint, |client| async move {
                client.call(Request::SessionUndo(params)).await
            })? {
                Response::SessionUndo(answer) => Ok(answer),
                other => Err(CliError::UnexpectedResponse {
                    method: other.method().as_str(),
                }),
            },
            Self::Local(runtime) => {
                let ask = oath_daemon::undo::ask_of(&params);
                let by = oath_core::principal::LOCAL_USER;
                match params.plan.as_deref() {
                    None => {
                        let plan = runtime.plan_restore(by, params.session_id, &ask)?;
                        Ok(SessionUndoResult::Plan(Box::new(RestorePlan::from(&plan))))
                    }
                    Some(digest) => {
                        let digest = oath_daemon::undo::plan_digest(digest)?;
                        let made = run_then_shut_down(
                            runtime,
                            runtime.restore(by, params.session_id, &ask, &digest),
                        )?;
                        Ok(SessionUndoResult::Restored(oath_daemon::undo::outcome_of(
                            &made,
                        )))
                    }
                }
            }
        }
    }
}

/// `oath session restore-points <session>`: the listing, newest first.
pub(crate) fn restore_points(
    cli: &Cli,
    remote: Option<&Endpoint>,
    session: SessionId,
    run: &RunArgs,
) -> Result<(), CliError> {
    let host = Host::new(cli, remote, run)?;
    for line in oath_tui::render::listing_lines(&host.listing(session)?) {
        println!("{line}");
    }
    Ok(())
}

/// `oath session undo` (module documentation).
pub(crate) fn undo(
    cli: &Cli,
    remote: Option<&Endpoint>,
    asked: &Asked,
    run: &RunArgs,
) -> Result<(), CliError> {
    let host = Host::new(cli, remote, run)?;
    let target = match asked.target {
        Some(target) => target,
        None => latest_turn(&host.listing(asked.session)?)?,
    };
    let mut params = SessionUndoParams {
        session_id: asked.session,
        target,
        overwrite: asked.overwrite.clone(),
        include: asked.include.clone(),
        leave: asked.leave.clone(),
        diff: asked.diff,
        plan: None,
    };
    let command = |digest: &str| {
        let mut words = vec![
            "session".to_owned(),
            "undo".to_owned(),
            asked.session.to_string(),
        ];
        match target {
            UndoTarget::Turn(turn) => words.extend(["--turn".to_owned(), turn.to_string()]),
            UndoTarget::Before(turn) => words.extend(["--before".to_owned(), turn.to_string()]),
            UndoTarget::Restore(_) => {}
        }
        for (flag, paths) in [
            ("--overwrite", &asked.overwrite),
            ("--include", &asked.include),
            ("--leave", &asked.leave),
        ] {
            for path in paths {
                words.push(flag.to_owned());
                words.push(path.clone());
            }
        }
        words.extend(["--plan".to_owned(), digest.to_owned()]);
        exact_command(cli, remote, run, &words)
    };
    made_or_shown(
        &host,
        &mut params,
        asked.plan.clone(),
        asked.yes,
        false,
        &command,
    )
}

/// `oath session redo` (module documentation): asked of the session the
/// undo's conversation continues in, which a session the undo archived
/// names.
pub(crate) fn redo(
    cli: &Cli,
    remote: Option<&Endpoint>,
    session: SessionId,
    restore: Option<RestoreId>,
    plan: Option<String>,
    yes: bool,
    run: &RunArgs,
) -> Result<(), CliError> {
    let host = Host::new(cli, remote, run)?;
    let named = host.listing(session)?;
    // A redo is asked of the fork the undo made: named by the session it undid,
    // it is asked of the session that continues it.
    let (asked_of, listing) = match named.continued_in {
        Some(continues) if continues != session => {
            println!(
                "the conversation of session {session} continues in session {continues}; the \
                 redo is asked of it"
            );
            (continues, host.listing(continues)?)
        }
        _ => (session, named),
    };
    let restore = match restore {
        Some(restore) => restore,
        None => latest_undo(&listing, asked_of)?,
    };
    let mut params = SessionUndoParams {
        session_id: asked_of,
        target: UndoTarget::Restore(restore),
        overwrite: Vec::new(),
        include: Vec::new(),
        leave: Vec::new(),
        diff: false,
        plan: None,
    };
    let command = |digest: &str| {
        exact_command(
            cli,
            remote,
            run,
            &[
                "session".to_owned(),
                "redo".to_owned(),
                asked_of.to_string(),
                "--restore".to_owned(),
                restore.to_string(),
                "--plan".to_owned(),
                digest.to_owned(),
            ],
        )
    };
    made_or_shown(&host, &mut params, plan, yes, true, &command)
}

/// An undo's or a redo's plan printed and then made, asked about, or left
/// with the command that makes it; or, given `plan`, made at that digest.
fn made_or_shown(
    host: &Host<'_>,
    params: &mut SessionUndoParams,
    plan: Option<String>,
    yes: bool,
    redo: bool,
    command: &dyn Fn(&str) -> String,
) -> Result<(), CliError> {
    let session = params.session_id;
    let digest = match plan {
        Some(digest) => digest,
        None => {
            let SessionUndoResult::Plan(shown) = host.undo(params.clone())? else {
                return Err(CliError::UnexpectedResponse {
                    method: "session.undo",
                });
            };
            for line in oath_tui::render::plan_lines(&shown) {
                println!("{line}");
            }
            let terminal = std::io::stdin().is_terminal();
            let next = next_step(
                yes,
                terminal,
                &mut std::io::stdin().lock(),
                &mut std::io::stderr(),
            )
            .map_err(|source| CliError::Io {
                what: "the terminal".to_owned(),
                source,
            })?;
            match next {
                Next::Make => shown.digest,
                Next::Command => {
                    println!("nothing was restored; to make this plan, run:");
                    println!("  {}", command(&shown.digest));
                    return Ok(());
                }
                Next::Declined => {
                    println!("nothing was restored");
                    return Ok(());
                }
            }
        }
    };
    params.plan = Some(digest);
    let SessionUndoResult::Restored(outcome) = host.undo(params.clone())? else {
        return Err(CliError::UnexpectedResponse {
            method: "session.undo",
        });
    };
    for line in oath_tui::render::outcome_lines(&outcome, session, redo) {
        println!("{line}");
    }
    if outcome.status == RestoreState::Completed {
        Ok(())
    } else {
        Err(CliError::Runtime(oath_runtime::RuntimeError::Refused(
            "the restore did not complete, as said above".to_owned(),
        )))
    }
}

/// What a command does once the plan is printed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Next {
    /// Make the plan printed.
    Make,
    /// Print the exact command that makes it, there being no terminal to
    /// ask at.
    Command,
    /// The person said no at the terminal.
    Declined,
}

/// Whether to make the plan printed: with `--yes`, at once; on a terminal,
/// as the person answers, writing the question to `prompt` and reading the
/// answer from `input`, nothing but `y` or `yes` making it; elsewhere,
/// never, the exact command printed instead.
///
/// # Errors
///
/// The I/O error writing the question or reading the answer.
pub(crate) fn next_step(
    yes: bool,
    terminal: bool,
    input: &mut dyn BufRead,
    prompt: &mut dyn Write,
) -> std::io::Result<Next> {
    if yes {
        return Ok(Next::Make);
    }
    if !terminal {
        return Ok(Next::Command);
    }
    write!(prompt, "make this restore? [y/N] ")?;
    prompt.flush()?;
    let mut line = String::new();
    if input.read_line(&mut line)? == 0 {
        return Ok(Next::Declined);
    }
    Ok(match line.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Next::Make,
        _ => Next::Declined,
    })
}

/// The session's latest turn no restore undid, newest first in its listing:
/// what `oath session undo` undoes with no target.
fn latest_turn(listing: &RestorePointListing) -> Result<UndoTarget, CliError> {
    listing
        .turns
        .iter()
        .find(|turn| turn.undone_by.is_none())
        .map(|turn| UndoTarget::Turn(turn.turn_id))
        .ok_or_else(|| CliError::Usage("the session has no turn to undo".to_owned()))
}

/// The latest completed undo whose conversation continues in `session`,
/// not itself redone: what `oath session redo` redoes with no restore named.
fn latest_undo(listing: &RestorePointListing, session: SessionId) -> Result<RestoreId, CliError> {
    let redone: Vec<RestoreId> = listing
        .restores
        .iter()
        .filter(|restore| restore.status == RestoreState::Completed)
        .filter_map(|restore| match restore.target {
            UndoTarget::Restore(undone) => Some(undone),
            UndoTarget::Turn(_) | UndoTarget::Before(_) => None,
        })
        .collect();
    listing
        .restores
        .iter()
        .find(|restore| {
            !matches!(restore.target, UndoTarget::Restore(_))
                && restore.status == RestoreState::Completed
                && restore.continued_in == Some(session)
                && !redone.contains(&restore.restore_id)
        })
        .map(|restore| restore.restore_id)
        .ok_or_else(|| {
            CliError::Usage(format!(
                "there is no undo to redo whose conversation continues in session {session}"
            ))
        })
}

/// The exact command that makes a plan, to run elsewhere: `oath`, the
/// connection or data directory this command was given, `words`, and the
/// folder it ran in, each word revealed and quoted for a shell, so a path
/// no person can read whole is never printed raw. A word revealed differs
/// from the path named, and the plan made with it is then refused, failing
/// closed.
fn exact_command(cli: &Cli, remote: Option<&Endpoint>, run: &RunArgs, words: &[String]) -> String {
    let mut all = vec!["oath".to_owned()];
    if let Some(dir) = &cli.data_dir {
        all.push("--data-dir".to_owned());
        all.push(dir.display().to_string());
    }
    if let Some(socket) = &cli.socket {
        all.push("--socket".to_owned());
        all.push(socket.display().to_string());
    } else if cli.daemon {
        all.push("--daemon".to_owned());
    }
    all.extend(words.iter().cloned());
    if remote.is_none() && run.workspace != std::path::Path::new(".") {
        all.push("--workspace".to_owned());
        all.push(run.workspace.display().to_string());
    }
    all.iter()
        .map(|word| shell_word(&oath_core::text::reveal(word)))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `word` as a shell reads it: as it is when it holds only what no shell
/// treats specially, single-quoted otherwise.
fn shell_word(word: &str) -> String {
    if !word.is_empty()
        && word.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, '_' | '-' | '.' | '/' | ':' | '=' | '@' | ',' | '+')
        })
    {
        return word.to_owned();
    }
    format!("'{}'", word.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // `--yes` makes the plan printed without asking; on a terminal the person
    // is asked and only `y` or `yes` makes it, an end of input or anything else
    // declining; elsewhere nothing is asked and the exact command is printed
    // instead.
    #[test]
    fn a_plan_is_made_only_with_yes_or_a_yes_at_the_terminal() {
        let mut asked = Vec::new();
        let step = |yes, terminal, input: &str, asked: &mut Vec<u8>| {
            next_step(yes, terminal, &mut input.as_bytes(), asked).unwrap()
        };
        assert_eq!(step(true, false, "", &mut asked), Next::Make);
        assert_eq!(step(true, true, "n\n", &mut asked), Next::Make);
        assert!(asked.is_empty(), "--yes asks nothing");
        assert_eq!(step(false, false, "y\n", &mut asked), Next::Command);
        assert!(asked.is_empty(), "no terminal, nothing asked");
        assert_eq!(step(false, true, "y\n", &mut asked), Next::Make);
        assert!(String::from_utf8_lossy(&asked).contains("[y/N]"));
        for declined in ["\n", "n\n", "no\n", "", "yes please\n"] {
            assert_eq!(
                step(false, true, declined, &mut Vec::new()),
                Next::Declined,
                "{declined:?}"
            );
        }
        assert_eq!(step(false, true, " YES \n", &mut Vec::new()), Next::Make);
    }

    // A word of the printed command is revealed and quoted for a shell, so a
    // path with a space, a quote or a character no person can see is never
    // printed raw.
    #[test]
    fn the_printed_command_reveals_and_quotes_each_word() {
        assert_eq!(shell_word("src/lib.rs"), "src/lib.rs");
        assert_eq!(shell_word("my notes.txt"), "'my notes.txt'");
        assert_eq!(shell_word("it's"), "'it'\\''s'");
        assert_eq!(shell_word(""), "''");
        assert_eq!(shell_word("$(rm -rf ~)"), "'$(rm -rf ~)'");
        let revealed = oath_core::text::reveal("a\u{202E}b\nc");
        assert_eq!(shell_word(&revealed), "'a\\u{202E}b\\nc'");
    }
}
