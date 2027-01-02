//! `oath process`: the programs a session's agents keep running in the background, from a terminal.

use std::io::{IsTerminal as _, Read as _, Write as _};

use oath_core::ids::ProcessId;
use oath_protocol::client::Client;
use oath_protocol::command::{Request, Response};
use oath_protocol::processes::{
    KeptProcess, MAX_LOOK_WAIT_MS, MAX_TYPED_BYTES, Printed, ProcessAct, ProcessActParams,
    ProcessListParams, ProcessLookParams, ProcessTypeParams, by_identity, end_words, label, listed,
    meant, running,
};

use crate::reference::SessionRef;
use crate::{CliError, Endpoint};

/// `oath process`, and what follows it.
#[derive(Debug, Clone, clap::Subcommand)]
pub(crate) enum ProcessCommand {
    /// List what a session's agents keep running, and what ended lately.
    List {
        /// The session: by its identity, six or more of its last digits, or `last`.
        #[arg(default_value = "last")]
        session: SessionRef,
    },
    /// Show what one prints.
    Show {
        /// Which: the end of its name in the list, or a word of its command; none where one alone
        /// runs.
        which: Option<String>,
        /// Go on showing it as it comes, until it ends or Ctrl-C, which ends this alone.
        #[arg(long, short)]
        follow: bool,
        #[command(flatten)]
        of: Of,
    },
    /// Stop one: it is asked to end, and ended five seconds later if it has not.
    Stop {
        /// Which, as `show` takes it.
        which: Option<String>,
        /// End it at once.
        #[arg(long)]
        now: bool,
        #[command(flatten)]
        of: Of,
    },
    /// Send one what Ctrl-C does.
    Interrupt {
        /// Which, as `show` takes it.
        which: Option<String>,
        #[command(flatten)]
        of: Of,
    },
    /// Send one a hang-up, which a server takes for reading its settings again.
    Reload {
        /// Which, as `show` takes it.
        which: Option<String>,
        #[command(flatten)]
        of: Of,
    },
    /// Type to one, a line's end after the words.
    Type {
        /// Which, by the end of its name in the list.
        which: String,
        /// The words; `-` reads them from standard input, which keeps them out of your shell's
        /// history.
        #[arg(required_unless_present = "hidden", conflicts_with = "hidden")]
        words: Vec<String>,
        /// Ask for them, show them to nobody, and take them out of what it prints: for a secret.
        #[arg(long)]
        hidden: bool,
        /// Send no line's end.
        #[arg(long)]
        no_line: bool,
        #[command(flatten)]
        of: Of,
    },
    /// End one's input, as Ctrl-D does.
    Close {
        /// Which, as `show` takes it.
        which: Option<String>,
        #[command(flatten)]
        of: Of,
    },
}

/// Whose it is.
#[derive(Debug, Clone, clap::Args)]
pub(crate) struct Of {
    /// The session whose agents keep it.
    #[arg(long, value_name = "SESSION", default_value = "last")]
    session: SessionRef,
}

impl ProcessCommand {
    /// The session it names.
    pub(crate) const fn session(&self) -> &SessionRef {
        match self {
            Self::List { session } => session,
            Self::Show { of, .. }
            | Self::Stop { of, .. }
            | Self::Interrupt { of, .. }
            | Self::Reload { of, .. }
            | Self::Type { of, .. }
            | Self::Close { of, .. } => &of.session,
        }
    }
}

/// What a person types to list them.
const LIST: &str = "oath process list";

/// Run it, against the daemon at `remote`: what an agent keeps running ends with its host, so with
/// none there is nothing.
pub(crate) fn run(remote: Option<&Endpoint>, command: &ProcessCommand) -> Result<(), CliError> {
    let endpoint = remote.cloned().ok_or_else(|| {
        CliError::Usage(
            "no daemon serves here, so nothing your agents started runs: `oath session show` says \
             what each left"
                .to_owned(),
        )
    })?;
    let words = match command {
        ProcessCommand::Type { words, hidden, .. } => Some(read_words(words, *hidden)?),
        _ => None,
    };
    let session_id = command.session().id();
    crate::block_on_multi(async move {
        let (client, _events) = Client::connect(&endpoint, "oath process", Vec::new()).await?;
        let kept = match client
            .call(Request::ProcessList(ProcessListParams { session_id }))
            .await?
        {
            Response::ProcessList(listed) => listed.processes,
            _ => return Err(mismatched()),
        };
        let one = |which: &Option<String>| {
            running(&kept, which.as_deref().unwrap_or_default(), LIST).map_err(CliError::Usage)
        };
        match command {
            ProcessCommand::List { .. } => {
                let now = oath_core::time::Clock::now(&oath_core::time::SystemClock);
                let how = "`oath process show <which>` shows what one prints, `--follow` as it \
                           comes; stop, interrupt, reload, type and close take which likewise";
                print(&listed(&kept, now, how));
                Ok(())
            }
            ProcessCommand::Show { which, follow, .. } => {
                let id = meant(&kept, which.as_deref().unwrap_or_default(), LIST)
                    .map_err(CliError::Usage)?;
                show(&client, id, *follow).await
            }
            ProcessCommand::Stop { which, now, .. } => {
                let act = if *now {
                    ProcessAct::StopNow
                } else {
                    ProcessAct::Stop
                };
                do_to(&client, &kept, one(which)?, act).await
            }
            ProcessCommand::Interrupt { which, .. } => {
                do_to(&client, &kept, one(which)?, ProcessAct::Interrupt).await
            }
            ProcessCommand::Reload { which, .. } => {
                do_to(&client, &kept, one(which)?, ProcessAct::Reload).await
            }
            ProcessCommand::Type {
                which,
                hidden,
                no_line,
                ..
            } => {
                // By its name alone: what is typed cannot be taken back.
                let process_id = by_identity(&kept, which)
                    .map(|one| one.process_id)
                    .ok_or_else(|| {
                        CliError::Usage(format!(
                            "{:?} is the end of no name: `{LIST}` lists them",
                            oath_core::text::reveal(which)
                        ))
                    })?;
                let typed = ProcessTypeParams {
                    process_id,
                    text: words.unwrap_or_default(),
                    line: !no_line,
                    secret: *hidden,
                    close: false,
                };
                type_to(&client, typed).await
            }
            ProcessCommand::Close { which, .. } => {
                let typed = ProcessTypeParams {
                    process_id: one(which)?,
                    text: String::new(),
                    line: false,
                    secret: false,
                    close: true,
                };
                type_to(&client, typed).await
            }
        }
    })
}

/// The words to type: as given, from standard input, or asked for and not shown.
fn read_words(words: &[String], hidden: bool) -> Result<String, CliError> {
    if hidden {
        let _unseen = oath_tui::giving::Unseen::begin();
        if std::io::stdin().is_terminal() {
            eprint!("what to type (not shown): ");
        }
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).map_err(unread)?;
        eprintln!();
        return Ok(line.trim_end_matches(['\n', '\r']).to_owned());
    }
    if words != ["-"] {
        return Ok(words.join(" "));
    }
    let mut read = Vec::new();
    std::io::stdin()
        .take(MAX_TYPED_BYTES as u64 + 1)
        .read_to_end(&mut read)
        .map_err(unread)?;
    let text = String::from_utf8(read)
        .map_err(|_| CliError::Usage("standard input is not text".to_owned()))?;
    // Its own line's end is the one that is sent.
    Ok(text.strip_suffix('\n').unwrap_or(&text).to_owned())
}

/// Print what `id` prints: what there is, and, to `follow` it, what comes.
async fn show(client: &Client, id: ProcessId, follow: bool) -> Result<(), CliError> {
    let (mut printed, mut from) = (Printed::default(), None);
    loop {
        let look = ProcessLookParams {
            process_id: id,
            from,
            most: None,
            wait_ms: if from.is_some() { MAX_LOOK_WAIT_MS } else { 0 },
        };
        let Response::ProcessLook(look) = client.call(Request::ProcessLook(look)).await? else {
            return Err(mismatched());
        };
        if from.is_none() && look.from > 0 {
            eprintln!(
                "(the last of what it printed; {} bytes came before)",
                look.from
            );
        } else if look.skipped > 0 {
            eprintln!(
                "({} bytes came faster than they could be shown, and are not kept)",
                look.skipped
            );
        }
        from = Some(look.to);
        print(&printed.more(&look.text));
        if look.ended.is_some() || !follow {
            print(&printed.unfinished().into_iter().collect::<Vec<_>>());
            if let Some(end) = &look.ended {
                eprintln!("({})", end_words(end));
            }
            return Ok(());
        }
    }
}

async fn do_to(
    client: &Client,
    kept: &[KeptProcess],
    process_id: ProcessId,
    act: ProcessAct,
) -> Result<(), CliError> {
    let Response::ProcessAct(done) = client
        .call(Request::ProcessAct(ProcessActParams { process_id, act }))
        .await?
    else {
        return Err(mismatched());
    };
    let named = kept
        .iter()
        .find(|one| one.process_id == process_id)
        .map_or_else(|| process_id.to_string(), label);
    match done.ended {
        Some(end) => println!("{named}: {}", end_words(&end)),
        None => println!("{named} is told; it runs on"),
    }
    Ok(())
}

async fn type_to(client: &Client, typed: ProcessTypeParams) -> Result<(), CliError> {
    match client.call(Request::ProcessType(typed)).await? {
        Response::ProcessType(_) => Ok(()),
        _ => Err(mismatched()),
    }
}

fn print(lines: &[String]) {
    let mut out = std::io::stdout().lock();
    for line in lines {
        let _ = writeln!(out, "{line}");
    }
    let _ = out.flush();
}

fn unread(source: std::io::Error) -> CliError {
    CliError::Io {
        what: "standard input".to_owned(),
        source,
    }
}

fn mismatched() -> CliError {
    CliError::Usage("the daemon answered something else".to_owned())
}
