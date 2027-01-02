//! `oath agent`, or `oath agents`: the workers a session's agents gave tasks
//! to, its child agents and the agent programs run for it.
//!
//! An agent program is spoken to here as from any client: told something as it
//! works, had go on where it stopped, or ended. Each is named by its task, whole
//! or by six or more of the last digits of its identity, as every other thing a
//! person names is.

use clap::Subcommand;
use oath_core::ids::{AgentId, ProgramTaskId, SessionId};
use oath_core::principal::LOCAL_USER;
use oath_protocol::command::{
    AgentInspectParams, ProgramGoingOn, ProgramTaskCancelParams, ProgramTaskResumeParams,
    ProgramTaskTellParams, Request, Response,
};
use oath_protocol::dto::{ProgramReached, ProgramTaskSummary, SessionSnapshot};
use oath_protocol::program_words;
use oath_protocol::transport::Endpoint;
use oath_runtime::session::{GoingOn, Reached, SessionRuntime as _};
use oath_runtime::{InProcessSessionRuntime, RuntimeResult};

use crate::reference::{Ref, SessionRef};
use crate::{Cli, CliError, RunArgs};

/// What a person speaks to a program with here.

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum AgentCommand {
    /// The workers at work, paused, or with a result nobody has read.
    ///
    /// A session's child agents, and the tasks its agents gave agent programs:
    /// what each is at, what it asks, and what it came to.
    List {
        /// The session. Every open one when absent.
        session: Option<SessionRef>,
    },
    /// A child agent's task, budget and result, or how an agent program's task
    /// stands.
    Show {
        /// The session a child agent works in, or an agent program's task.
        #[arg(value_name = "SESSION|TASK")]
        of: Named,
        /// The child agent.
        agent: Option<AgentId>,
    },
    /// Tell an agent program something as it works, or answer what it asks.
    ///
    /// It has your words with whatever it was told by the agent that gave it
    /// the task, which is told that you said them. One that is paused is taken
    /// up again with them.
    Tell {
        /// The agent program's task.
        task: Ref<ProgramTaskId>,
        /// What to tell it.
        #[arg(required = true, value_name = "WORDS")]
        words: Vec<String>,

        #[command(flatten)]
        run: RunArgs,
    },
    /// Have an agent program's task go on where it stopped, with more time or
    /// more of its plan where that is what it ran out of.
    Resume {
        /// The agent program's task.
        task: Ref<ProgramTaskId>,

        #[command(flatten)]
        with: GoingOnArgs,

        #[command(flatten)]
        run: RunArgs,
    },
    /// Cancel a child agent, or an agent program's task. The root ends with its
    /// session.
    ///
    /// A child waiting on an approval, or not yet run, ends now, and the
    /// turn that waits on it can be resumed; through a daemon, one running
    /// is asked to stop, and its parent resumes on its own. What an agent
    /// program changed before it was stopped is kept as a change set.
    Cancel {
        /// The session a child agent works in, or an agent program's task.
        #[arg(value_name = "SESSION|TASK")]
        of: Named,
        /// The child agent.
        agent: Option<AgentId>,

        #[command(flatten)]
        run: RunArgs,
    },
    /// Set up an agent program on this machine as a worker, such as
    /// Antigravity: what it may do, your sign-in to it and its model, each
    /// asked for, or given by a flag.
    Add(crate::setup::programs::AddProgramArgs),
    /// Sign in to an agent program that signs you in itself.
    ///
    /// The program runs in a sandbox and signs you in as it does when you run
    /// it: you sign in to its vendor and never to oath. What it keeps of that
    /// is kept for its runs alone, where no command an agent runs can reach it.
    /// Signing in again replaces it.
    #[command(visible_alias = "login")]
    SignIn {
        /// The agent program, by its configured name.
        program: String,
        /// Print the address to open rather than opening a browser.
        #[arg(long)]
        no_browser: bool,
        /// The way of its own it signs you in by, where it has several: asked
        /// for when not given.
        #[arg(long, value_name = "WAY")]
        method: Option<String>,
        /// Where the sign-in is kept: your keyring, or a protected file in the
        /// host's state directory.
        #[arg(long, value_enum, default_value = "keyring")]
        store: crate::accounts::Store,
    },
    /// Sign out of an agent program: ended with its vendor where the program
    /// can, and forgotten here either way.
    #[command(visible_alias = "logout")]
    SignOut {
        /// The agent program, by its configured name.
        program: String,
    },
}

/// What a program's task goes on with.
#[derive(Debug, Clone, clap::Args)]
pub(crate) struct GoingOnArgs {
    /// How many more minutes it may work.
    #[arg(long, value_name = "N")]
    minutes: Option<u32>,
    /// How many more tokens it may use.
    #[arg(long, value_name = "N")]
    tokens: Option<u64>,
    /// How much more of its plan's window it may use, in percent of it.
    #[arg(long, value_name = "N")]
    plan_percent: Option<u32>,
    /// How many more tokens it may use past its plan, which costs you more.
    #[arg(long, value_name = "N")]
    past_plan_tokens: Option<u64>,
    /// How much more it may cost, for one that says: `1.00 USD`.
    #[arg(long, value_name = "AMOUNT")]
    cost: Option<oath_core::program_agent::ProgramCost>,
    /// Another of the program's models, by its name for it.
    #[arg(long, value_name = "NAME")]
    model: Option<String>,
    /// Another effort, by the program's name for it.
    #[arg(long, value_name = "NAME")]
    effort: Option<String>,
    /// Go on by itself when its plan returns, rather than now.
    #[arg(long)]
    when_plan_returns: bool,
    /// Something to tell it as it goes on.
    #[arg(long, value_name = "WORDS")]
    say: Option<String>,
}

impl GoingOnArgs {
    fn asked(&self) -> ProgramGoingOn {
        ProgramGoingOn {
            more_time_ms: self.minutes.map(|minutes| u64::from(minutes) * 60_000),
            more_tokens: self.tokens,
            more_plan_percent: self.plan_percent,
            more_past_plan_tokens: self.past_plan_tokens,
            more_cost: self.cost.map(|cost| cost.to_string()),
            model: self.model.clone(),
            effort: self.effort.clone(),
            when_plan_returns: self.when_plan_returns,
            say: self.say.clone(),
        }
    }
}

/// The first of what `show` and `cancel` are given: a session, whose agent is
/// named after it, or an agent program's task, which is named alone. Digits
/// alone may be either's, so which is meant is what follows.
#[derive(Debug, Clone)]
pub(crate) struct Named {
    session: Result<SessionRef, String>,
    task: Result<Ref<ProgramTaskId>, String>,
}

impl std::str::FromStr for Named {
    type Err = String;

    fn from_str(written: &str) -> Result<Self, Self::Err> {
        let (session, task) = (written.parse(), written.parse());
        match (&session, &task) {
            (Err(_), Err(_)) => Err(format!(
                "{written:?} names no session and no agent program's task: write its identity, \
                 or six or more of its last digits"
            )),
            _ => Ok(Self { session, task }),
        }
    }
}

impl AgentCommand {
    /// The session it names, if one.
    pub(crate) fn session(&self) -> Option<&SessionRef> {
        match self {
            Self::List { session } => session.as_ref(),
            Self::Show { of, agent } | Self::Cancel { of, agent, .. } => {
                agent.as_ref().and(of.session.as_ref().ok())
            }
            Self::Tell { .. }
            | Self::Resume { .. }
            | Self::Add(_)
            | Self::SignIn { .. }
            | Self::SignOut { .. } => None,
        }
    }

    /// The agent program's task it names, if one.
    pub(crate) fn task(&self) -> Option<&Ref<ProgramTaskId>> {
        match self {
            Self::Show { of, agent: None }
            | Self::Cancel {
                of, agent: None, ..
            } => of.task.as_ref().ok(),
            Self::Tell { task, .. } | Self::Resume { task, .. } => Some(task),
            _ => None,
        }
    }

    /// How its host is configured, where it is one.
    pub(crate) const fn run(&self) -> Option<&RunArgs> {
        match self {
            Self::Tell { run, .. } | Self::Resume { run, .. } | Self::Cancel { run, .. } => {
                Some(run)
            }
            Self::List { .. }
            | Self::Show { .. }
            | Self::Add(_)
            | Self::SignIn { .. }
            | Self::SignOut { .. } => None,
        }
    }

    /// Whether it only reads.
    pub(crate) const fn reads(&self) -> bool {
        matches!(self, Self::List { .. } | Self::Show { .. })
    }

    /// Whether it is about a program itself and no session's work, so is done at
    /// the person's own terminal, whatever serves.
    pub(crate) const fn is_of_a_program(&self) -> bool {
        matches!(self, Self::SignIn { .. } | Self::SignOut { .. })
    }
}

/// Run one.
pub(crate) fn run(
    cli: &Cli,
    remote: &Option<Endpoint>,
    command: &AgentCommand,
) -> Result<(), CliError> {
    match command {
        AgentCommand::List { session } => list(cli, remote, session.as_ref().map(Ref::id)),
        AgentCommand::Show { of, agent } => match agent {
            Some(agent) => {
                let session = in_session(of)?;
                let request = Request::AgentInspect(AgentInspectParams {
                    session_id: session.id(),
                    agent_id: *agent,
                });
                crate::print_inspection(&crate::inspect(cli, remote, request)?, None);
                Ok(())
            }
            None => {
                let id = a_task(of)?.id();
                match find(cli, remote, id)? {
                    Some((session, task)) => {
                        println!("session   {session}");
                        print_task(&task);
                        Ok(())
                    }
                    None => Err(CliError::Unresolved(format!(
                        "no agent program's task {id} is at work, paused or unread; what an ended \
                         one came to is in its session: `oath session show <session>`"
                    ))),
                }
            }
        },
        AgentCommand::Tell { task, words, run } => {
            let (id, words) = (task.id(), words.join(" "));
            let request = Request::ProgramTaskTell(ProgramTaskTellParams {
                program_task_id: id,
                words: words.clone(),
            });
            speak(cli, remote, run, id, request, |runtime| {
                Box::pin(async move { runtime.person_tells_program(LOCAL_USER, id, &words).await })
            })
        }
        AgentCommand::Resume { task, with, run } => {
            let (id, with) = (task.id(), with.asked());
            let request = Request::ProgramTaskResume(ProgramTaskResumeParams {
                program_task_id: id,
                with: with.clone(),
            });
            speak(cli, remote, run, id, request, |runtime| {
                let with = going_on(with);
                Box::pin(async move { runtime.person_resumes_program(LOCAL_USER, id, &with).await })
            })
        }
        AgentCommand::Cancel { of, agent, run } => match agent {
            Some(agent) => cancel_agent(cli, remote, in_session(of)?.id(), *agent, run),
            None => cancel_task(cli, remote, a_task(of)?.id(), run),
        },
        AgentCommand::Add(args) => crate::setup::programs::add(cli, remote, args),
        AgentCommand::SignIn {
            program,
            no_browser,
            method,
            store,
        } => crate::program_sign_in::sign_in(program, *no_browser, method.as_deref(), *store),
        AgentCommand::SignOut { program } => crate::program_sign_in::sign_out(program),
    }
}

/// `with` as the runtime takes it.
fn going_on(with: ProgramGoingOn) -> GoingOn {
    GoingOn {
        more_time_ms: with.more_time_ms,
        more_tokens: with.more_tokens,
        more_plan_percent: with.more_plan_percent,
        more_past_plan_tokens: with.more_past_plan_tokens,
        // Written by this command from one it read.
        more_cost: with.more_cost.and_then(|cost| cost.parse().ok()),
        model: with.model,
        effort: with.effort,
        when_plan_returns: with.when_plan_returns,
        say: with.say,
    }
}

fn in_session(of: &Named) -> Result<&SessionRef, CliError> {
    of.session.as_ref().map_err(|why| {
        CliError::Usage(format!(
            "a child agent is named after the session it works in: {why}"
        ))
    })
}

fn a_task(of: &Named) -> Result<&Ref<ProgramTaskId>, CliError> {
    of.task.as_ref().map_err(|_| {
        CliError::Usage(
            "name the child agent after its session, or an agent program by its task alone \
             (`oath agents list`)"
                .to_owned(),
        )
    })
}

/// One session's workers, or each open session's.
fn list(cli: &Cli, remote: &Option<Endpoint>, session: Option<SessionId>) -> Result<(), CliError> {
    let mut any = false;
    for found in workers(cli, remote.as_ref(), session)? {
        if found.children.is_empty() && found.tasks.is_empty() {
            continue;
        }
        any = true;
        println!("session   {}", found.session);
        for child in &found.children {
            println!("child     {child}");
        }
        for task in &found.tasks {
            print_task(task);
        }
    }
    if !any {
        println!("no worker is at work, paused or unread");
    }
    Ok(())
}

pub(crate) fn print_task(task: &ProgramTaskSummary) {
    println!("program   {}", task.program_task_id);
    for line in program_words::lines(task, program_words::Typed::TERMINAL) {
        println!("  {line}");
    }
}

/// What a session's workers are, as the list shows them.
pub(crate) struct Workers {
    /// The session.
    pub(crate) session: SessionId,
    /// Its child agents that have not ended, each with what it is at.
    children: Vec<String>,
    /// The tasks its agents gave agent programs, not ended or not read.
    pub(crate) tasks: Vec<ProgramTaskSummary>,
}

impl Workers {
    fn of(snapshot: SessionSnapshot) -> Self {
        Self {
            session: snapshot.session.session_id,
            children: snapshot
                .agents
                .iter()
                .filter(|agent| agent.depth > 0)
                .filter(|agent| {
                    use oath_protocol::dto::AgentState;
                    !matches!(
                        agent.status,
                        AgentState::Completed
                            | AgentState::Failed
                            | AgentState::Cancelled
                            | AgentState::Lost
                    )
                })
                .map(|agent| {
                    format!(
                        "{} {}",
                        agent.agent_id,
                        crate::erased_serialize::Word::word(&agent.status)
                    )
                })
                .collect(),
            tasks: snapshot.program_tasks,
        }
    }
}

/// The workers of `session`, or of every open one, through the daemon serving
/// or from the store.
pub(crate) fn workers(
    cli: &Cli,
    remote: Option<&Endpoint>,
    session: Option<SessionId>,
) -> Result<Vec<Workers>, CliError> {
    let sessions = match session {
        Some(session) => vec![session],
        None => crate::reference::open_sessions(cli, remote)?,
    };
    match remote {
        Some(endpoint) => Ok(crate::reference::snapshots(endpoint, sessions)?
            .into_iter()
            .map(Workers::of)
            .collect()),
        None => {
            let db = std::sync::Arc::new(crate::open_database(cli)?);
            let events = oath_store::SqliteEventStore::new(
                std::sync::Arc::clone(&db),
                std::sync::Arc::new(oath_core::event::UpcasterRegistry::builtin()),
            );
            sessions
                .into_iter()
                .map(|session| {
                    Ok(Workers {
                        session,
                        children: oath_store::repository::agent::list_for_session(
                            &db.reader().map_err(CliError::Store)?,
                            session,
                        )
                        .map_err(CliError::Store)?
                        .iter()
                        .filter(|agent| agent.lineage.depth > 0 && !agent.status.is_terminal())
                        .map(|agent| {
                            format!(
                                "{} {}",
                                agent.id,
                                crate::erased_serialize::Word::word(&agent.status)
                            )
                        })
                        .collect(),
                        tasks: oath_runtime::inspect::program_tasks(&db, &events, session, None)
                            .map_err(CliError::Runtime)?
                            .iter()
                            .map(oath_daemon::snapshot::program_task_summary)
                            .collect(),
                    })
                })
                .collect()
        }
    }
}

/// The task `id`, where it is not ended or not read, and its session.
fn find(
    cli: &Cli,
    remote: &Option<Endpoint>,
    id: ProgramTaskId,
) -> Result<Option<(SessionId, ProgramTaskSummary)>, CliError> {
    Ok(workers(cli, remote.as_ref(), None)?
        .into_iter()
        .find_map(|found| {
            let task = found.tasks.into_iter().find(|t| t.program_task_id == id)?;
            Some((found.session, task))
        }))
}

type Saying<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = RuntimeResult<Reached>> + 'a>>;

/// Say something to the program on `id`: through the daemon by `request`, which
/// goes on with it there; in this process by `say`, which then stays until the
/// program ends or pauses again.
fn speak(
    cli: &Cli,
    remote: &Option<Endpoint>,
    run: &RunArgs,
    id: ProgramTaskId,
    request: Request,
    say: impl for<'a> FnOnce(&'a InProcessSessionRuntime) -> Saying<'a>,
) -> Result<(), CliError> {
    let reached = match remote {
        Some(endpoint) => {
            let answered =
                crate::block_on_client(
                    endpoint,
                    |client| async move { client.call(request).await },
                )?;
            match answered {
                Response::ProgramTaskTell(told) | Response::ProgramTaskResume(told) => told.reached,
                other => {
                    return Err(CliError::UnexpectedResponse {
                        method: other.method().as_str(),
                    });
                }
            }
        }
        None => {
            crate::refuse_if_a_daemon_is_serving(cli)?;
            let runtime = crate::build_runtime(cli, run)?;
            let mut telling = crate::headless::Telling::default();
            let reached = crate::run_turn_telling(cli, &runtime, &mut telling, |cancellation| {
                let runtime = &runtime;
                async move {
                    let reached = say(runtime).await?;
                    println!("{}", program_words::reached(shown(reached)));
                    // It works in this process, so this process stays; a Ctrl-C
                    // leaves it paused where it is, as a host's stop does.
                    tokio::select! {
                        () = runtime.program_settled(id) => {}
                        () = cancellation.cancelled() => {}
                    }
                    Ok(reached)
                }
            })?;
            if let Some((session, task)) = find(cli, remote, id)? {
                print_task(&task);
                if reached != Reached::Later {
                    println!(
                        "its session's agent reads this at its next turn: `oath session resume \
                         {session}` where a turn waits for it"
                    );
                }
            }
            return Ok(());
        }
    };
    println!("{}", program_words::reached(reached));
    Ok(())
}

/// `reached` as a client is told it.
const fn shown(reached: Reached) -> ProgramReached {
    match reached {
        Reached::Now => ProgramReached::Now,
        Reached::TakenUp => ProgramReached::TakenUp,
        Reached::Later => ProgramReached::Later,
        Reached::Ended => ProgramReached::Ended,
    }
}

fn cancel_task(
    cli: &Cli,
    remote: &Option<Endpoint>,
    id: ProgramTaskId,
    run: &RunArgs,
) -> Result<(), CliError> {
    use crate::erased_serialize::Word as _;
    let status = match remote {
        Some(endpoint) => {
            match crate::block_on_client(endpoint, |client| async move {
                client
                    .call(Request::ProgramTaskCancel(ProgramTaskCancelParams {
                        program_task_id: id,
                    }))
                    .await
            })? {
                Response::ProgramTaskCancel(result) => result.status.word(),
                other => {
                    return Err(CliError::UnexpectedResponse {
                        method: other.method().as_str(),
                    });
                }
            }
        }
        None => {
            crate::refuse_if_a_daemon_is_serving(cli)?;
            let runtime = crate::build_runtime(cli, run)?;
            crate::run_then_shut_down(&runtime, runtime.person_ends_program(LOCAL_USER, id))?.word()
        }
    };
    println!("{status}: agent program's task {id} has ended; what it changed is kept");
    Ok(())
}

fn cancel_agent(
    cli: &Cli,
    remote: &Option<Endpoint>,
    session_id: SessionId,
    agent_id: AgentId,
    run: &RunArgs,
) -> Result<(), CliError> {
    let word = |value: &dyn crate::erased_serialize::Word| value.word();
    let (outcome, status) = match remote {
        Some(endpoint) => {
            match crate::block_on_client(endpoint, |client| async move {
                client
                    .call(Request::AgentCancel(
                        oath_protocol::command::AgentCancelParams {
                            session_id,
                            agent_id,
                        },
                    ))
                    .await
            })? {
                Response::AgentCancel(result) => {
                    (word(&result.outcome), result.status.map(|s| word(&s)))
                }
                other => {
                    return Err(CliError::UnexpectedResponse {
                        method: other.method().as_str(),
                    });
                }
            }
        }
        None => {
            crate::refuse_if_a_daemon_is_serving(cli)?;
            let runtime = crate::build_runtime(cli, run)?;
            match crate::block_on(runtime.cancel_agent(LOCAL_USER, session_id, agent_id))? {
                oath_runtime::AgentCancellation::Cancelled(s) => {
                    ("CANCELLED".to_owned(), Some(word(&s)))
                }
                oath_runtime::AgentCancellation::Cancelling => ("CANCELLING".to_owned(), None),
                oath_runtime::AgentCancellation::AlreadyEnded(s) => {
                    ("ALREADY_ENDED".to_owned(), Some(word(&s)))
                }
            }
        }
    };
    match status {
        Some(status) => println!("{outcome}: agent {agent_id} ended {status}"),
        None => println!("{outcome}: agent {agent_id} has been asked to stop"),
    }
    if outcome == "CANCELLED" && remote.is_none() {
        println!("resume its parent with: oath session resume {session_id}");
    }
    Ok(())
}
