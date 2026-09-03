//! The single installed executable.
//!
//! The core CLI is Rust and MUST NOT require Node or Python merely to start. The
//! harness binary starts and performs non-Python work with no Node, npm, Python,
//! or pip present; Python is provisioned lazily for the programmable
//! environment, which does not exist.
//!
//! One installed executable with subcommands. `daemon`, `worker`, and the
//! interactive client become subcommands here rather than separate programs.
//!
//! # What it does
//!
//! Gave it three subcommands that later milestones depend on: reporting the
//! build's identity, emitting the protocol schemas CI checks for drift, and
//! initialising or inspecting the state database.
//!
//! The design adds the vertical slice: creating a session, running a turn
//! against a workspace, and reading back the durable record — which is
//! acceptance scenario, driven by hand.
//!
//! # Every session says what it authorized
//!
//! `session prompt` prints the capabilities it granted before it runs anything.
//! Authority nobody can see is authority nobody audits, and this is a program
//! whose one user is the person who typed the command.
//!
//! # The model comes from a script
//!
//! There is no live provider adapter yet, so `--model-script` is how a person
//! drives the loop. It is a development affordance, not a product surface, and
//! it is the visible edge of the deferral recorded in `oath_inference`.

// A command-line program's output *is* stdout and stderr. The workspace lint
// exists to keep library and daemon code from printing; here it would only
// force every line through a wrapper that did the same thing.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};

use oath_core::ids::{SessionId, TaskId};
use oath_core::time::SystemClock;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::LocalCasArtifactStore;
use oath_store::{
    Database, DatabaseConfig, EventQuery, EventStore, EventWriter, SqliteEventStore, paths,
};

/// Exit code for a command that could not complete.
const FAILURE: u8 = 1;

#[derive(Debug, Parser)]
#[command(
    name = "oath",
    version,
    about = "Agent harness host runtime",
    long_about = "The host runtime for a model-agnostic persistent agent harness.\n\n\
                  `session` runs an agent loop against a workspace and `events` reads back \
                  what it did. There is no live provider adapter yet, so a session is driven \
                  by a model script."
)]
struct Cli {
    /// Override the data directory holding the database and artifact store.
    #[arg(long, global = true, value_name = "DIR")]
    data_dir: Option<PathBuf>,

    /// Log filter, e.g. `info` or `oath_store=debug`.
    #[arg(long, global = true, default_value = "warn", value_name = "FILTER")]
    log: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print build and protocol version information.
    Version,

    /// Work with the generated protocol schemas.
    #[command(subcommand)]
    Schema(SchemaCommand),

    /// Work with the state database.
    #[command(subcommand)]
    Store(StoreCommand),

    /// Create, run, and inspect agent sessions.
    #[command(subcommand)]
    Session(SessionCommand),

    /// Inspect a durable task.
    #[command(subcommand)]
    Task(TaskCommand),

    /// Read the durable event ledger.
    Events(EventArgs),
}

/// What `session new` needs: somewhere to work, and nothing else.
///
/// Deliberately carries no `--allow`. Grants are minted per invocation and are
/// not persisted, so a capability set named here would have no effect on any
/// later `session prompt` — a flag that looks like it constrains a session and
/// does not is worse than no flag at all.
#[derive(Debug, clap::Args)]
struct NewArgs {
    /// The directory the agent works in.
    #[arg(long, value_name = "DIR", default_value = ".")]
    workspace: PathBuf,
}

/// How one continuation reaches a model, a workspace, and its authority.
#[derive(Debug, clap::Args)]
struct RunArgs {
    /// The directory the agent works in.
    #[arg(long, value_name = "DIR", default_value = ".")]
    workspace: PathBuf,

    /// A model script, in the scripted-model file form.
    ///
    /// There is no live provider adapter yet; this is how a person drives the
    /// loop until one lands.
    #[arg(long, value_name = "FILE")]
    model_script: PathBuf,

    /// Capabilities to grant this turn, as `namespace.action`.
    ///
    /// Authority is decided per invocation, because grants are not persisted.
    /// Omitting this grants the whole set tools need, including `process.exec`,
    /// which is unsandboxed; pass `--allow` to narrow it. Whatever is granted
    /// is printed before anything runs.
    #[arg(long, value_name = "CAPABILITY", value_delimiter = ',')]
    allow: Vec<String>,
}

#[derive(Debug, Subcommand)]
enum SessionCommand {
    /// Create a session and the task contract it works to.
    New {
        /// What the agent is being asked to achieve.
        #[arg(long)]
        objective: String,

        #[command(flatten)]
        run: NewArgs,
    },
    /// Run one continuation.
    Prompt {
        /// The session.
        session: SessionId,

        /// What to say to the agent.
        instruction: String,

        #[command(flatten)]
        run: RunArgs,
    },
    /// Show a session, its task, and its execution state.
    Show {
        /// The session.
        session: SessionId,
    },
}

#[derive(Debug, Subcommand)]
enum TaskCommand {
    /// Show a task contract and its execution state, side by side.
    Show {
        /// The task.
        task: TaskId,
    },
}

#[derive(Debug, clap::Args)]
struct EventArgs {
    /// Only events attached to this session.
    #[arg(long, value_name = "ID")]
    session: Option<SessionId>,

    /// Only events after this committed position.
    #[arg(long, value_name = "SEQ")]
    after: Option<u64>,

    /// At most this many.
    #[arg(long, default_value_t = 50)]
    limit: u32,
}

#[derive(Debug, Subcommand)]
enum SchemaCommand {
    /// Write the protocol JSON Schemas to a directory.
    Emit {
        /// Where to write them.
        #[arg(long, default_value = "schemas", value_name = "DIR")]
        out: PathBuf,
    },
    /// Fail if the schemas on disk differ from what this build generates.
    ///
    /// The CI drift check.
    Check {
        /// Where the checked-in schemas live.
        #[arg(long, default_value = "schemas", value_name = "DIR")]
        dir: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum StoreCommand {
    /// Create the state database if it does not exist and run migrations.
    Init,
    /// Report the database's location, schema version, and integrity.
    Info,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    oath_telemetry::init_tracing(&cli.log);

    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Written to stderr rather than traced: a CLI failure is for the
            // person running it, not for the log pipeline.
            eprintln!("oath: {error}");
            ExitCode::from(FAILURE)
        }
    }
}

fn run(cli: &Cli) -> Result<(), CliError> {
    match &cli.command {
        Command::Version => {
            let protocol = oath_protocol::ProtocolVersion::CURRENT;
            println!("oath {}", env!("CARGO_PKG_VERSION"));
            println!("protocol {}.{}", protocol.major, protocol.minor);
            println!("schema {}", oath_store::migration::target_version());
            Ok(())
        }

        Command::Schema(SchemaCommand::Emit { out }) => {
            let written = oath_protocol::schema::write_all(out).map_err(|e| CliError::Io {
                what: out.display().to_string(),
                source: e,
            })?;
            for name in &written {
                println!("{}", out.join(name).display());
            }
            Ok(())
        }

        Command::Schema(SchemaCommand::Check { dir }) => {
            let differences = oath_protocol::schema::drift(dir).map_err(|e| CliError::Io {
                what: dir.display().to_string(),
                source: e,
            })?;
            if differences.is_empty() {
                println!("protocol schemas are up to date");
                return Ok(());
            }
            for difference in &differences {
                eprintln!("  {difference}");
            }
            Err(CliError::SchemaDrift {
                count: differences.len(),
            })
        }

        Command::Store(StoreCommand::Init) => {
            let db = open_database(cli)?;
            println!("{}", db.path().display());
            println!("schema {}", db.schema_version().map_err(CliError::Store)?);
            Ok(())
        }

        Command::Session(SessionCommand::New { objective, run }) => {
            // Creating a session records a principal, a root agent, a workspace
            // identity and a task contract. It invokes no model, so it is given
            // an empty script and no authority: neither would be used, and
            // accepting either would imply they outlive the command.
            let runtime = build_runtime(
                cli,
                &RunArgs {
                    workspace: run.workspace.clone(),
                    model_script: PathBuf::new(),
                    allow: vec!["filesystem.read".to_owned()],
                },
            )?;
            let session_id = block_on(runtime.create_session(objective))?;
            println!("{session_id}");
            Ok(())
        }

        Command::Session(SessionCommand::Prompt {
            session,
            instruction,
            run,
        }) => {
            let runtime = build_runtime(cli, run)?;

            // Printed before anything runs. Authorization auditable, and the
            // person who typed the command is the audience.
            let grants = runtime.grants_for(*session).map_err(CliError::Runtime)?;
            if grants.is_empty() {
                println!("granted: nothing");
            } else {
                let names: Vec<String> = grants.iter().map(|g| g.capability.to_string()).collect();
                println!("granted: {}", names.join(", "));
            }

            let outcome = block_on(runtime.prompt(*session, instruction, Cancellation::new()))?;
            println!(
                "turn {} {:?} ({} model call(s), {} tool call(s))",
                outcome.turn_id, outcome.outcome, outcome.model_calls, outcome.tool_calls
            );
            if let Some(message) = &outcome.assistant_message {
                println!();
                println!("{message}");
            }
            if let Some(failure) = &outcome.failure {
                eprintln!();
                eprintln!("{failure}");
            }
            // A turn that did not produce a result is a failed command, so a
            // script driving this can tell without parsing the text.
            if outcome.status == oath_core::session::TurnStatus::Completed {
                Ok(())
            } else {
                Err(CliError::TurnDidNotComplete {
                    outcome: format!("{:?}", outcome.outcome),
                })
            }
        }

        Command::Session(SessionCommand::Show { session }) => {
            let db = Arc::new(open_database(cli)?);
            let reader = db.reader().map_err(CliError::Store)?;
            let record = oath_store::repository::session::get(&reader, *session)
                .map_err(CliError::Store)?
                .ok_or(CliError::NotFound {
                    entity: "session",
                    id: session.to_string(),
                })?;
            println!("session   {}", record.id);
            println!("principal {}", record.principal_id);
            println!("status    {:?}", record.status);
            println!("lifecycle {:?}", record.lifecycle);
            match record.root_agent_id {
                Some(agent) => println!("agent     {agent}"),
                None => println!("agent     none"),
            }
            match record.current_task_id {
                Some(task) => {
                    println!("task      {task}");
                    drop(reader);
                    print_task(&db, task)?;
                }
                None => println!("task      none"),
            }
            Ok(())
        }

        Command::Task(TaskCommand::Show { task }) => {
            let db = open_database(cli)?;
            print_task(&db, *task)
        }

        Command::Events(args) => {
            let db = Arc::new(open_database(cli)?);
            let store = SqliteEventStore::new(
                Arc::clone(&db),
                Arc::new(oath_core::event::UpcasterRegistry::builtin()),
            );
            let query = EventQuery {
                after_global_seq: args.after.map(oath_core::event::GlobalSeq::new),
                stream: None,
                session_id: args.session,
                task_id: None,
                event_type: None,
                limit: Some(args.limit),
            };
            for envelope in store.read(&query).map_err(CliError::Store)? {
                println!(
                    "{:>6}  {}  {}",
                    envelope.global_seq,
                    envelope.recorded_at.to_rfc3339(),
                    envelope.event_type
                );
            }
            Ok(())
        }

        Command::Store(StoreCommand::Info) => {
            let db = open_database(cli)?;
            println!("database {}", db.path().display());
            println!("schema   {}", db.schema_version().map_err(CliError::Store)?);
            match db.check_integrity() {
                Ok(()) => println!("integrity ok"),
                Err(e) => println!("integrity FAILED: {e}"),
            }
            Ok(())
        }
    }
}

fn open_database(cli: &Cli) -> Result<Database, CliError> {
    let data_dir = paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
    Database::open(DatabaseConfig::new(paths::database_path(&data_dir))).map_err(CliError::Store)
}

/// Build a session runtime over the shared data directory.
fn build_runtime(cli: &Cli, run: &RunArgs) -> Result<InProcessSessionRuntime, CliError> {
    let data_dir = paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
    let db = Arc::new(open_database(cli)?);
    let clock = Arc::new(SystemClock);
    // 64 live-event slots. **Provisional**: and client protocol require a slow
    // subscriber to miss frames rather than block the runtime, and durable
    // replay is how it catches up. The CLI has no subscriber at all, so the
    // number bounds a buffer nobody reads; it matters.
    let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
    let artifacts = Arc::new(
        LocalCasArtifactStore::open(
            paths::artifact_root(&data_dir),
            Arc::clone(&db),
            clock.clone(),
        )
        .map_err(CliError::Store)?,
    );

    // An empty path means no model is needed for this command.
    let script = if run.model_script.as_os_str().is_empty() {
        "{\"turns\":[]}".to_owned()
    } else {
        std::fs::read_to_string(&run.model_script).map_err(|source| CliError::Io {
            what: run.model_script.display().to_string(),
            source,
        })?
    };
    // The default is the set tools need. It is a default the *host* applies,
    // not one the runtime assumes: `RuntimeConfig` grants nothing until
    // something asks.
    let allow: Vec<String> = if run.allow.is_empty() {
        tool_capabilities().into_iter().map(str::to_owned).collect()
    } else {
        run.allow.clone()
    };

    let config = RuntimeConfig::new(&run.workspace, ModelSource::Scripted { script })
        .granting(allow)
        .map_err(CliError::Runtime)?;

    InProcessSessionRuntime::new(db, writer, artifacts, clock, config).map_err(CliError::Runtime)
}

/// Run a future to completion on a single-threaded runtime.
///
/// The CLI is one command doing one thing; a work-stealing pool would be
/// machinery with nothing to schedule.
fn block_on<T>(
    future: impl std::future::Future<Output = oath_runtime::RuntimeResult<T>>,
) -> Result<T, CliError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|source| CliError::Io {
            what: "async runtime".to_owned(),
            source,
        })?
        .block_on(future)
        .map_err(CliError::Runtime)
}

/// Print a task contract and its execution state, kept visibly apart.
///
/// They are two records with two versions, and a display that merged them would
/// be the first place the distinction stopped being obvious.
fn print_task(db: &Database, task_id: oath_core::ids::TaskId) -> Result<(), CliError> {
    let reader = db.reader().map_err(CliError::Store)?;
    let task = oath_store::repository::task::get(&reader, task_id)
        .map_err(CliError::Store)?
        .ok_or(CliError::NotFound {
            entity: "task",
            id: task_id.to_string(),
        })?;
    println!();
    println!("contract          {}", task.id);
    println!("  objective       {}", task.objective);
    if let Some(deliverable) = &task.deliverable {
        println!("  deliverable     {deliverable}");
    }
    for criterion in &task.success_criteria {
        println!("  success         {criterion}");
    }
    for constraint in &task.initial_constraints {
        println!("  constraint      {constraint}");
    }
    println!("  version         {}", task.contract_version);
    println!(
        "  amended         {}",
        task.amended_at
            .map_or_else(|| "never".to_owned(), |at| at.to_rfc3339())
    );

    match oath_store::repository::task::get_state(&reader, task_id).map_err(CliError::Store)? {
        Some(state) => {
            println!();
            println!("execution state");
            println!("  status          {:?}", state.status);
            println!("  version         {}", state.version);
            for (label, items) in [
                ("completed", &state.completed),
                ("current", &state.current),
                ("blocked", &state.blocked),
                ("files", &state.active_files),
                ("unresolved", &state.unresolved),
            ] {
                for item in items {
                    println!("  {label:<15} {item}");
                }
            }
        }
        None => println!("execution state   none"),
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
enum CliError {
    #[error("could not determine a data directory; pass --data-dir")]
    NoDataDirectory,

    #[error("{what}: {source}")]
    Io {
        what: String,
        #[source]
        source: std::io::Error,
    },

    #[error(
        "{count} protocol schema file(s) are out of date; run `oath schema emit` and commit the result"
    )]
    SchemaDrift { count: usize },

    #[error(transparent)]
    Store(#[from] oath_store::StoreError),

    #[error(transparent)]
    Runtime(#[from] oath_runtime::RuntimeError),

    #[error("no {entity} with id {id}")]
    NotFound { entity: &'static str, id: String },

    #[error("the turn ended {outcome} rather than completing")]
    TurnDidNotComplete { outcome: String },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn the_command_tree_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn the_binary_is_named_for_the_tool_not_the_crate() {
        assert_eq!(Cli::command().get_name(), "oath");
    }
}
