//! `oath proposal`: the changes of their settings that a person's agents proposed.
//!
//! What a person is shown is the host's words, worked out over their files as they are, with the
//! agent's reason beneath and said to be the agent's. Every answer but a no is to that and names its
//! digest. A change that is theirs to make by hand is made here alone, at a terminal with somebody
//! at it: there is no way to say yes ahead, and one that lets an agent do more, names a program or
//! says where their words go has the setting's name typed out, which no habit does.

use std::io::{IsTerminal as _, Write as _};

use clap::Subcommand;
use oath_protocol::command::{
    Request, Response, SettingAnswer, SettingAnswerParams, SettingAnswerResult, SettingCheckParams,
    SettingCheckResult, SettingProposalsParams, SettingProposalsResult,
};
use oath_protocol::dto::{
    SettingNeeds, SettingProposalEntry, SettingProposalShown, SettingProposalStatus, SettingServer,
    SettingServerKey,
};
use oath_protocol::proposal_words::{Way, line_of, list_lines, settled, shown_lines, status_of};

use crate::{Cli, CliError};

#[derive(Debug, Subcommand)]
pub(crate) enum ProposalCommand {
    /// Those that wait for you; every one kept, with `--all`.
    List {
        /// Those applied, undone and let go too.
        #[arg(long)]
        all: bool,
        /// Print them as JSON.
        #[arg(long)]
        json: bool,
    },
    /// What one would do, over your files as they are now.
    Show {
        /// Its number.
        number: u32,
    },
    /// Apply one that a yes applies: shows it and asks.
    Yes {
        /// Its number.
        number: u32,
    },
    /// Let one go. Your agent proposes nothing more in that session until you
    /// write to it again.
    No {
        /// Its number.
        number: u32,
    },
    /// Apply one by your own hand, any one there is: shows it and asks, and for
    /// one that lets an agent do more, names a program or says where your words
    /// go, asks for the setting's name.
    Apply {
        /// Its number.
        number: u32,
    },
    /// Put back what one changed: shows it and asks. What you wrote since
    /// stays.
    Undo {
        /// Its number.
        number: u32,
    },
}

/// Where the answers come from: the daemon that serves, or a host of this command's own.
enum Asked {
    Daemon(oath_protocol::transport::Endpoint),
    Here(Box<oath_runtime::InProcessSessionRuntime>),
}

impl Asked {
    fn of(cli: &Cli) -> Result<Self, CliError> {
        if let Some(endpoint) = crate::serving_daemon(cli) {
            return Ok(Self::Daemon(endpoint));
        }
        let (runtime, _) = crate::build_host(cli, &crate::doctor::host_only())?;
        Ok(Self::Here(Box::new(runtime)))
    }

    fn proposals(
        &self,
        params: SettingProposalsParams,
    ) -> Result<SettingProposalsResult, CliError> {
        match self {
            Self::Daemon(endpoint) => {
                match crate::call_daemon(endpoint, Request::SettingProposals(params))? {
                    Response::SettingProposals(result) => Ok(result),
                    other => Err(CliError::UnexpectedResponse {
                        method: other.method().as_str(),
                    }),
                }
            }
            Self::Here(runtime) => oath_daemon::proposals::asked(
                runtime.as_ref(),
                oath_core::principal::LOCAL_USER,
                &params,
            )
            .map_err(CliError::Daemon),
        }
    }

    fn answer(&self, params: SettingAnswerParams) -> Result<SettingAnswerResult, CliError> {
        match self {
            Self::Daemon(endpoint) => {
                match crate::call_daemon(endpoint, Request::SettingAnswer(params))? {
                    Response::SettingAnswer(result) => Ok(result),
                    other => Err(CliError::UnexpectedResponse {
                        method: other.method().as_str(),
                    }),
                }
            }
            Self::Here(runtime) => oath_daemon::proposals::answered(
                runtime.as_ref(),
                oath_core::principal::LOCAL_USER,
                &params,
                Some("oath proposal".to_owned()),
            )
            .map_err(CliError::Daemon),
        }
    }

    /// Ask each server an applied one is of something.
    fn check(&self, params: SettingCheckParams) -> Result<SettingCheckResult, CliError> {
        match self {
            Self::Daemon(endpoint) => {
                match crate::call_daemon(endpoint, Request::SettingCheck(params))? {
                    Response::SettingCheck(result) => Ok(result),
                    other => Err(CliError::UnexpectedResponse {
                        method: other.method().as_str(),
                    }),
                }
            }
            Self::Here(runtime) => crate::run_then_shut_down(runtime, async {
                Ok(oath_daemon::proposals::checked(
                    runtime.as_ref(),
                    oath_core::principal::LOCAL_USER,
                    &params,
                )
                .await)
            })?
            .map_err(CliError::Daemon),
        }
    }

    /// One, and what its person is to be shown of it.
    fn one(
        &self,
        number: u32,
    ) -> Result<(SettingProposalEntry, Option<SettingProposalShown>), CliError> {
        let mut found = self.proposals(SettingProposalsParams {
            proposal: Some(number),
            ..SettingProposalsParams::default()
        })?;
        let one = found.proposals.pop().ok_or(CliError::NotFound {
            entity: "proposal",
            id: number.to_string(),
        })?;
        Ok((one, found.shown))
    }
}

pub(crate) fn run(cli: &Cli, command: Option<&ProposalCommand>) -> Result<(), CliError> {
    let asked = Asked::of(cli)?;
    match command.unwrap_or(&ProposalCommand::List {
        all: false,
        json: false,
    }) {
        ProposalCommand::List { all, json } => {
            let found = asked.proposals(SettingProposalsParams {
                waiting: !all,
                ..SettingProposalsParams::default()
            })?;
            if *json {
                println!(
                    "{}",
                    serde_json::to_string(&found.proposals)
                        .map_err(|e| CliError::Usage(e.to_string()))?
                );
                return Ok(());
            }
            print_lines(&list_lines(&found.proposals, *all, Way::Terminal));
            Ok(())
        }
        ProposalCommand::Show { number } => {
            let (one, shown) = asked.one(*number)?;
            match shown {
                Some(shown) => print_lines(&shown_lines(*number, &shown, Way::Terminal)),
                None => println!("{}", line_of(&one, Way::Terminal)),
            }
            Ok(())
        }
        ProposalCommand::No { number } => {
            asked.answer(SettingAnswerParams {
                proposal: *number,
                answer: SettingAnswer::No,
                shown: None,
            })?;
            println!("proposal {number} is let go, and nothing was changed");
            Ok(())
        }
        ProposalCommand::Yes { number } => settle(&asked, *number, SettingAnswer::Yes),
        ProposalCommand::Apply { number } => settle(&asked, *number, SettingAnswer::ByHand),
        ProposalCommand::Undo { number } => settle(&asked, *number, SettingAnswer::Undo),
    }
}

/// What `oath status` and `oath daemon status` say of those that wait: a line, or none.
pub(crate) fn status_line(waiting: usize) -> Option<String> {
    let (count, wait) = match waiting {
        0 => return None,
        1 => ("a change".to_owned(), "waits"),
        some => (format!("{some} changes"), "wait"),
    };
    Some(format!(
        "proposed  {count} of your settings {wait} for you: `oath proposal`"
    ))
}

/// How many wait, as the store has it: where no daemon answers, and none where there is no store.
///
/// # Errors
///
/// The store's.
pub(crate) fn waiting_in_store(cli: &Cli) -> Result<usize, CliError> {
    let data =
        oath_store::paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
    if !oath_store::paths::database_path(&data).exists() {
        return Ok(0);
    }
    let db = crate::open_database(cli)?;
    Ok(oath_store::repository::setting_proposal::list(
        &db.reader()?,
        None,
        Some(oath_core::setting::SettingProposalStatus::Waiting),
        usize::MAX,
    )?
    .len())
}

/// The question both ask a daemon.
pub(crate) fn those_waiting() -> Request {
    Request::SettingProposals(SettingProposalsParams {
        waiting: true,
        ..SettingProposalsParams::default()
    })
}

fn print_lines(lines: &[String]) {
    for line in lines {
        println!("{line}");
    }
}

/// `lines`, a screenful at a time where they are more and somebody is there to read them.
fn print_paged(lines: &[String]) {
    let rows = (std::io::stdin().is_terminal() && std::io::stdout().is_terminal())
        .then(|| rustix::termios::tcgetwinsize(std::io::stdout()).ok())
        .flatten()
        .map_or(0, |size| usize::from(size.ws_row));
    // Room for the question beneath, and one of a screen nobody can read on is whole.
    let page = rows.saturating_sub(2);
    if page < 5 || lines.len() <= page {
        return print_lines(lines);
    }
    let pages = lines.chunks(page).count();
    for (nth, some) in lines.chunks(page).enumerate() {
        print_lines(some);
        if nth + 1 < pages {
            print!("-- {} of {pages}: Enter for the rest --", nth + 1);
            let _ = std::io::stdout().flush();
            let mut line = String::new();
            if std::io::stdin().read_line(&mut line).unwrap_or(0) == 0 {
                println!();
                return print_lines(&lines[(nth + 1) * page..]);
            }
        }
    }
}

/// What was typed after `asked`.
fn answer_to(asked: &str) -> Result<String, CliError> {
    print!("{asked}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|source| CliError::Io {
            what: "standard input".to_owned(),
            source,
        })?;
    Ok(line.trim().to_owned())
}

/// The host's folder of configuration or of state that is another than this command's own, where one is: a
/// key kept here would then be read by nobody, or stand in the place of another's.
fn another_place(host: &oath_protocol::dto::ConfigDirectories) -> Option<String> {
    let ours = [
        oath_runtime::extensions::ExtensionDirectories::host().user,
        crate::accounts::state_root(),
    ];
    let same = |path: &std::path::Path| std::fs::canonicalize(path).unwrap_or(path.to_owned());
    [&host.config_person, &host.state]
        .into_iter()
        .zip(ours)
        .find_map(|(theirs, ours)| {
            let theirs = std::path::Path::new(theirs.as_deref()?);
            (ours.map(|ours| same(&ours)) != Some(same(theirs)))
                .then(|| theirs.display().to_string())
        })
}

/// What a server that was just set up still wants of its person: its key, which is asked for here and
/// nowhere an agent reads, naming the host it goes to. Whether it can be asked something then.
fn give_key(server: &SettingServer, elsewhere: Option<&str>) -> Result<bool, CliError> {
    let (name, to) = (&server.deployment, &server.goes_to);
    let binding = server.binding.as_deref().unwrap_or(name);
    match server.key {
        SettingServerKey::NoneNeeded => Ok(true),
        SettingServerKey::Kept => {
            println!("`{name}` is asked at {to} with the key `{binding}`, which you keep already.");
            Ok(true)
        }
        SettingServerKey::Wanted if elsewhere.is_some() => {
            println!(
                "`{name}` is asked at {to} with a key, which is not taken here: oath's host reads \
                 {} and this terminal another place. Where they are the same, `oath model key set \
                 {binding}` takes it.",
                elsewhere.unwrap_or_default()
            );
            Ok(false)
        }
        SettingServerKey::Wanted => {
            println!("`{name}` is asked at {to} with a key, which is kept nowhere yet.");
            let asked =
                format!("its key, sent to {to} and shown nowhere (empty to give it later): ");
            let given = crate::keys::read_unseen(&asked)?
                .map(|key| key.trim().to_owned())
                .filter(|key| !key.is_empty());
            let Some(key) = given else {
                println!("no key was given: `oath model key set {binding}` takes it");
                return Ok(false);
            };
            let (service, account, _) = crate::keys::entry_of(binding)?;
            let material = oath_runtime::first_run::Secret::new(key);
            crate::keys::keep(binding, &service, &account, &material)?;
            Ok(true)
        }
        SettingServerKey::SignedInTo | SettingServerKey::Unread => {
            if let Some(said) = &server.said {
                println!("`{name}`: {said}");
            }
            Ok(server.key == SettingServerKey::SignedInTo)
        }
    }
}

/// Have each server that a change made or changed given what it wants, and ask it something where its
/// person says so.
fn set_up(asked: &Asked, number: u32, done: &SettingAnswerResult) -> Result<(), CliError> {
    let servers = &done.servers;
    let elsewhere = done.directories.as_ref().and_then(another_place);
    let mut ready = true;
    for server in servers {
        ready &= give_key(server, elsewhere.as_deref())?;
    }
    if servers.is_empty() || !ready {
        return Ok(());
    }
    let names: Vec<String> = servers
        .iter()
        .map(|server| format!("`{}` at {}", server.deployment, server.goes_to))
        .collect();
    let said = answer_to(&format!(
        "ask {} something now, to see that it answers? A few short requests are sent. [Y/n] ",
        names.join(" and ")
    ))?;
    if matches!(said.to_ascii_lowercase().as_str(), "n" | "no") {
        return Ok(());
    }
    for check in asked.check(SettingCheckParams { proposal: number })?.checks {
        println!(
            "`{}` {}: {}",
            check.deployment,
            if check.answered {
                "answers"
            } else {
                "does not answer"
            },
            check.said
        );
    }
    Ok(())
}

/// Show one, ask, and do what was answered.
fn settle(asked: &Asked, number: u32, answer: SettingAnswer) -> Result<(), CliError> {
    let (one, shown) = asked.one(number)?;
    let undoes = answer == SettingAnswer::Undo;
    let Some(shown) = shown.filter(|shown| shown.undoing == undoes) else {
        return Err(CliError::Usage(match one.status {
            SettingProposalStatus::Waiting => format!("proposal {number} was not applied yet"),
            SettingProposalStatus::Applied => {
                format!("proposal {number} is applied: `oath proposal undo {number}` puts it back")
            }
            _ => format!("proposal {number} is {}", status_of(one.status)),
        }));
    };
    print_paged(&shown_lines(number, &shown, Way::Terminal));
    if answer == SettingAnswer::Yes && shown.needs == SettingNeeds::Hand {
        return Err(CliError::Usage(format!(
            "that is yours to apply by hand: `oath proposal apply {number}`"
        )));
    }
    if !std::io::stdin().is_terminal() {
        return Err(CliError::Usage(
            "nothing was changed: this asks you first, and its input is no terminal".to_owned(),
        ));
    }
    let typed = shown.type_out.as_deref().filter(|_| !undoes);
    let line = answer_to(&match typed {
        Some(key) => format!("type `{key}` to apply it, anything else to leave it: "),
        None if undoes => "put it back? [y/N] ".to_owned(),
        None => "apply it? [y/N] ".to_owned(),
    })?;
    if !is_yes(&line, typed) {
        println!("nothing was changed");
        return Ok(());
    }
    let done = asked.answer(SettingAnswerParams {
        proposal: number,
        answer,
        shown: Some(shown.digest),
    })?;
    for notice in &done.notices {
        println!("{notice}");
    }
    println!("{}", settled(number, &done, answer, Way::Terminal));
    set_up(asked, number, &done)
}

/// Whether what was typed applies it: the setting's name where that is asked, and a yes otherwise.
fn is_yes(line: &str, typed: Option<&str>) -> bool {
    typed.map_or_else(
        || matches!(line.to_ascii_lowercase().as_str(), "y" | "yes"),
        |key| line.trim_matches('`') == key,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // No habit applies what gives an agent more: a yes is not its name.
    #[test]
    fn what_gives_more_takes_its_name_typed() {
        let key = Some("grants.default");
        assert!(is_yes("grants.default", key) && is_yes("`grants.default`", key));
        for line in ["y", "yes", "", "grants"] {
            assert!(!is_yes(line, key), "{line}");
        }
        assert!(is_yes("y", None) && is_yes("Yes", None) && !is_yes("", None));
    }
}
