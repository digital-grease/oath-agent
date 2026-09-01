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
//! # Scope
//!
//! Three subcommands, all of which do real work that later milestones depend on:
//! reporting the build's identity, emitting the protocol schemas that CI checks
//! for drift, and initialising or inspecting the state database.

// A command-line program's output *is* stdout and stderr. The workspace lint
// exists to keep library and daemon code from printing; here it would only
// force every line through a wrapper that did the same thing.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use oath_store::{Database, DatabaseConfig, paths};

/// Exit code for a command that could not complete.
const FAILURE: u8 = 1;

#[derive(Debug, Parser)]
#[command(
    name = "oath",
    version,
    about = "Agent harness host runtime",
    long_about = "The host runtime for a model-agnostic persistent agent harness.\n\n\
                  This build provides the domain, persistence, and protocol foundation. \
                  Sessions, tools, and the agent loop arrive later."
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
