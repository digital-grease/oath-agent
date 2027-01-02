//! The single installed executable.
//!
//! The core CLI is Rust and MUST NOT require Node or Python merely to start. The
//! harness binary starts and performs non-Python work with no Node, npm, Python,
//! or pip present; Python is provisioned for the programmable environment by
//! `oath python install`, or at first use where policy allows.
//!
//! One installed executable with subcommands. `daemon`, `worker`, and the
//! interactive client become subcommands here rather than separate programs.
//!
//! # What it does
//!
//! It reports the build's identity, emits the protocol schemas CI checks for
//! drift, and initialises or inspects the state database. It creates a session,
//! runs a turn against a workspace, and reads back the durable record.
//!
//! It is also the daemon and its client. `daemon run` serves the client
//! protocol; `--socket` sends a session command through the daemon serving
//! there; and `session attach` is the basic shell that watches a session and
//! prompts it.
//!
//! # Two paths, one meaning
//!
//! An embedded runtime and a daemon's implement the same semantic contract, so
//! the same subcommands serve both: a person types the same thing either way,
//! and the work happens on one side of the socket or the other ([`daemon`]).
//!
//! `session show` and `events` read durable state whether or not a daemon is
//! running, which is the point of them.
//!
//! # Every session says what it authorized
//!
//! `session prompt` prints the capabilities it granted before it runs anything.
//! Authority nobody can see is authority nobody audits, and this is a program
//! whose one user is the person who typed the command.
//!
//! # Where the model comes from
//!
//! The deployments `models.toml` declares, in the system's and the person's
//! configuration directories, each with its credential bound in
//! `credentials.toml`. The flags remain as a shorthand for one deployment, and a
//! command given them routes the agent to that one alone: `--anthropic-model`
//! names a live Anthropic deployment, with its limits declared by the operator
//! and its key read from the keyring or an environment variable by the host's
//! resolver, and `--model-script` drives the deterministic scripted model
//! instead, for development and tests.
//!
//! # What a person does at their terminal
//!
//! The account commands a person signs in and out with, a ChatGPT
//! account's and a remote MCP server's, and the decline of a call waiting for
//! one, through a daemon serving or the store. The note it prints when started
//! in a folder no session may use. `oath python add`, `remove` and `packages`, a
//! person's packages for a folder's kernels, run at their terminal alone. `oath
//! session prompt --mcp-prompt`, a person's MCP prompt and its arguments, and
//! `oath instructions accept`, a person's acceptance of an instruction file.
//! `oath approval show`, one of the person's questions and everything its call
//! sends, from a daemon serving or the store; `oath session show` prints what
//! each question's call sends beneath it, bounded, and every listing a person
//! reviews before giving text standing names what it holds that no person can.
//! `oath instructions show`, an instruction file as the host read it, its hidden
//! characters named and its difference from the version last accepted, and `oath
//! instructions accept` of one file at the digest shown, both required; `oath
//! extension login` saying what a sign-in as another account withdrew. `oath
//! session show` marks a session's last answer where the provider cut it off at
//! its output limit, and `oath model probe` prints the window a Chat Completions
//! deployment serves beside the one it declares.
//!
//! `oath session restore-points`, `undo` and `redo` ([`undo`]): a plan printed
//! before anything is made, asked about on a terminal, the exact command that
//! makes it printed elsewhere, `--yes`, and the session the conversation
//! continues in printed after. `oath changeset publish` through a daemon says
//! when it waited for its folder.
//!
//! A first run: `oath setup` ([`setup`]), one flow for the four kinds of
//! provider by answers or flags, writing the person's `models.toml` and
//! `credentials.toml` after a difference and a yes and probing to a shown
//! answer; `oath model key set`, `remove` and `status` ([`keys`]), a key never
//! an argument; `oath model discover` and `add`; and `oath session new`
//! refusing, naming where the host looked, when nothing is configured.
//!
//! The daemon is the default ([`daemon`]): a command that runs or changes a
//! session's work goes through a serving daemon with no flag and starts one
//! where none serves, from the installed binary with its fixed environment, or
//! through the user service; a read uses a serving one and otherwise works in
//! process; `--in-process` keeps a command here, refused while a daemon serves.
//! `oath daemon stop`, `--signal`, `restart`, `install-service` and
//! `uninstall-service` stand beside `run` and `status`, which names the
//! daemon's pid, start, executable and log.
//!
//! `oath` with no command is the shell on the folder's session ([`open`]):
//! the folder's latest active one, or one made at the person's first prompt,
//! `--new` and `oath <session>` beside it, with a recap of the last exchange;
//! every session, approval and operation a command takes may be named by its
//! short id, and a session by `last`, resolved before the command runs
//! ([`mod@reference`]); and `oath session list` lists the current folder's
//! sessions, saying so, with each objective, `--all` for every folder's.
//!
//! `oath policy rules [--all]`, `oath policy withdraw <rule>` and `oath grant
//! list [--session <s>]` ([`standing`]) list a person's standing rules and live
//! grants with where each came from, and withdraw a standing answer; a rule and a grant are named by their short ids, resolved against
//! those listings.
//!
//! `oath uninstall` ([`uninstall`]) keeps one list, which the dry run prints and
//! the real run removes; `oath version` gives the commit, target and profile
//! (`build.rs`); and there is headless use ([`headless`]): a prompt or a resume through a
//! daemon waits for its turn's end and every command that runs a turn exits by
//! one closed table, `--json` writes JSON lines ending in a result, `--no-wait`
//! ends at a wait on the person with `6`, `--detach` returns once the prompt is
//! recorded, and `-` or a standard input that is no terminal gives the prompt. A
//! test walks every command's help for a citation of a design document, which a
//! person reading it does not have (`help_text`).
//!
//! `__egress-forwarder` is the hidden subcommand an egress forwarder runs as
//! inside a sandbox (one installed executable), and `__program-tools` and
//! `__program-browser` those an
//! agent program starts in its own to reach this host's tools.
//!
//! # The host's own process and files
//!
//! Before anything else, every subcommand sets its core bound to 0 and
//! makes itself non-dumpable ([`dumps`]), so a crash leaves no core and
//! nothing for the system's coredump service, which a core bound alone
//! would still hand the process's environment to; a host's start makes the
//! roots of its data, state and runtime directories its user's alone,
//! tightening one open to others and saying so in its log; and its async
//! runtimes give every thread [`oath_runtime::HOST_THREAD_STACK_BYTES`].

// A command-line program's output *is* stdout and stderr. The workspace lint
// exists to keep library and daemon code from printing; here it would only
// force every line through a wrapper that did the same thing.
#![allow(clippy::print_stdout, clippy::print_stderr)]

mod accounts;
mod acp;
mod agents;
mod attaching;
mod backup;
mod browser;
mod closed_output;
mod configuration;
mod daemon;
mod daemon_log;
mod descriptors;
mod doctor;
mod dumps;
mod eval;
mod guide;
mod headless;
mod held;
#[cfg(test)]
mod help_text;
mod instructions;
mod kept;
mod keys;
mod mcp_accounts;
mod namespaces;
mod open;
mod profile;
mod program_sign_in;
mod proposals;
mod python_packages;
mod reference;
mod sandbox;
mod setup;
mod standing;
mod theme;
mod undo;
mod uninstall;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};

use agents::AgentCommand;
use oath_core::ids::{CredentialBindingId, SessionId, TaskId};
use oath_core::inference::{Modality, ModelConstraints, ReasoningIntensity};
use oath_core::time::SystemClock;
use oath_protocol::client::Client;
use oath_protocol::command::{
    Request, Response, SessionCreateParams, SessionPromptParams, SessionSayParams,
};
use oath_protocol::cursor::EventCursor;
use oath_protocol::dto::SaidTo;
use oath_protocol::transport::Endpoint;
use oath_runtime::live::{AnthropicDeployment, CredentialBinding};
use oath_runtime::session::Said;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
};
use oath_store::artifact::LocalCasArtifactStore;
use oath_store::{
    Database, DatabaseConfig, EventQuery, EventStore, EventWriter, SqliteEventStore, paths,
};
use reference::SessionRef;

/// Exit code for a command that could not complete.
const FAILURE: u8 = 1;

/// What a person's publish says once a daemon answers that it waited for
/// its folder: the shell's words, so the two say it alike.
const PUBLISH_WAITED: &str = oath_tui::render::PUBLISH_WAITED;

#[derive(Debug, Parser)]
#[command(
    name = "oath",
    version,
    about = "Agent harness host runtime",
    long_about = "The host runtime for a model-agnostic persistent agent harness.\n\n\
                  `session` runs an agent loop against a workspace and `events` reads back \
                  what it did. `daemon run` serves the same sessions to clients over a \
                  socket, and `--socket` or `--daemon` sends a session command there \
                  instead of running it here.\n\n\
                  A session is routed to the deployments models.toml declares in \
                  /etc/oath or ~/.config/oath, or to the one deployment the command line \
                  names: a live Anthropic model (--anthropic-model) or a model script \
                  (--model-script).\n\n\
                  With no command, `oath` opens the shell on this folder's latest active \
                  session, or on a new one its first prompt starts; `oath --new` starts a \
                  new one whatever exists, and `oath <session>` opens that one."
)]
struct Cli {
    /// Override the data directory holding the database and artifact store.
    #[arg(long, global = true, value_name = "DIR")]
    data_dir: Option<PathBuf>,

    /// Log filter, e.g. `info` or `oath_store=debug`: `warn` for a command,
    /// which logs to standard error, and for the daemon's log `info` from
    /// oath and `warn` from the rest. `OATH_LOG` overrides it.
    #[arg(long, global = true, value_name = "FILTER")]
    log: Option<String>,

    // The embedded mode and the daemon's, one meaning.
    /// Send session commands to the daemon serving this socket.
    ///
    /// Without it, a command uses the daemon at its default socket, or runs
    /// in this process where it needs none. With it, the work happens in
    /// that daemon and this process is its client.
    #[arg(long, global = true, value_name = "PATH")]
    socket: Option<PathBuf>,

    /// Use the daemon at its default socket, as a command that runs a
    /// session's work does without it.
    #[arg(long, global = true, conflicts_with = "socket")]
    daemon: bool,

    /// Run the command in this process, as its own host, rather than
    /// through a daemon; refused while a daemon serves this data directory.
    /// For tests, evaluations and recovery.
    #[arg(long, global = true, conflicts_with_all = ["socket", "daemon"])]
    in_process: bool,

    /// With no command: the session to open, by its identity, six or more
    /// of its last hexadecimal digits, or `last`.
    #[arg(value_name = "SESSION")]
    open: Option<SessionRef>,

    /// With no command: start a new session in this folder, at your first
    /// prompt, whatever sessions it has.
    #[arg(long, conflicts_with = "open")]
    new: bool,

    /// With no command: show the session's history from its beginning,
    /// rather than its last exchange.
    #[arg(long)]
    from_start: bool,

    /// With no command: the line shell, a line per prompt, even on a
    /// terminal, rather than the full-screen client.
    #[arg(long)]
    plain: bool,

    #[command(subcommand)]
    subcommand: Option<Command>,

    /// The command run: the one named, or, with none, the shell's opening
    /// ([`Command::Open`]), filled by [`Cli::finish`].
    #[arg(skip)]
    command: Command,
}

impl Cli {
    /// The command line as parsed, its command the one named, or the
    /// shell's opening when none is.
    ///
    /// # Errors
    ///
    /// A usage error for a session, `--new` or `--from-start` given beside
    /// a command, which none of them is for.
    fn finish(mut self) -> Result<Self, clap::Error> {
        let opening = self.open.is_some() || self.new || self.from_start || self.plain;
        self.command = match self.subcommand.take() {
            Some(_) if opening => {
                return Err(clap::Error::raw(
                    clap::error::ErrorKind::ArgumentConflict,
                    "a session, --new, --from-start and --plain are for `oath` with no command; \
                     a command takes its session after its own name\n",
                ));
            }
            Some(command) => command,
            None => Command::Open(OpenArgs {
                session: self.open.take(),
                new: self.new,
                from_start: self.from_start,
                plain: self.plain,
            }),
        };
        Ok(self)
    }
}

/// What bare `oath` opens: this folder's latest active session, or one its
/// first prompt starts; with `new`, always one its first prompt starts; or the
/// session named.
#[derive(Debug, Clone, Default)]
struct OpenArgs {
    /// The session named.
    session: Option<SessionRef>,
    /// A new session whatever exists.
    new: bool,
    /// The whole history rather than a recap of the last exchange.
    from_start: bool,
    /// The line shell even on a terminal.
    plain: bool,
}

/// No command named: the shell's opening.
impl Default for Command {
    fn default() -> Self {
        Self::Open(OpenArgs::default())
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print build and protocol version information.
    Version,

    /// The guide: how to set oath up and use it, read here with no network.
    ///
    /// `oath guide` lists its pages, `oath guide shell` opens one, `oath guide
    /// shell themes` one part of it, and `oath guide --find <words>` says where
    /// something is said. A command's own options are in its `--help`.
    Guide(guide::GuideArgs),

    /// The changes of your settings that your agents proposed: list them, and
    /// apply, refuse or undo one.
    ///
    /// Ask your agent for a change of how oath is set up, "no more than two
    /// dollars a turn", and it proposes one. Nothing changes until you say so,
    /// here, in the shell with `:proposals`, or in your editor with
    /// `/proposals`. One that lets an agent do more, names a program or says
    /// where your words go is applied here alone, by `oath proposal apply`.
    Proposal {
        #[command(subcommand)]
        command: Option<proposals::ProposalCommand>,
    },

    /// What this host is doing for you: its daemon, the harness policy in
    /// effect, mining's last pass and the drafts that wait for you.
    Status,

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

    /// Run and inspect the host service.
    #[command(subcommand)]
    Daemon(DaemonCommand),

    /// Answer an approval request.
    #[command(subcommand)]
    Approval(ApprovalCommand),

    /// Ask why policy decides as it does, list your standing rules and
    /// withdraw one.
    #[command(subcommand)]
    Policy(PolicyCommand),

    /// Trust or untrust a workspace's directory.
    #[command(subcommand)]
    Workspace(WorkspaceCommand),

    /// Accept a folder's project instruction files an agent may have
    /// changed, so they are followed again.
    #[command(subcommand)]
    Instructions(InstructionsCommand),

    /// List the live grants held with your authority, and revoke one.
    #[command(subcommand)]
    Grant(GrantCommand),

    /// The configuration in effect, where each setting came from, the
    /// directories the host uses, and a check of every file.
    #[command(subcommand)]
    Config(configuration::ConfigCommand),

    /// List and settle the operations whose outcome the host could not
    /// confirm.
    #[command(subcommand)]
    Operation(OperationCommand),

    /// The sandbox's build cache, which `[sandbox] cache = true` in your
    /// config.toml binds writable into every sandbox that runs a command
    /// or a kernel.
    #[command(subcommand)]
    Sandbox(sandbox::SandboxCommand),

    /// Provision and inspect the managed Python runtime.
    #[command(subcommand)]
    Python(PythonCommand),

    /// Install the host's extensions.
    #[command(subcommand)]
    Extension(ExtensionCommand),

    /// Remember, correct, pin and forget what the agent knows of you.
    #[command(subcommand)]
    Memory(MemoryCommand),

    /// Explain what a model was given, and why.
    #[command(subcommand)]
    Context(ContextCommand),

    /// The workers a session's agents gave tasks to: its child agents, and the
    /// agent programs run for it.
    #[command(subcommand, visible_alias = "agents")]
    Agent(AgentCommand),

    /// Watch the browser your agents have, in your own, and take it over by hand.
    ///
    /// A page opens that shows it live, whichever browser your agent is at.
    /// Taken over, your agent waits while you use it with your own mouse and
    /// keyboard, for a captcha or a sign-in, and goes on once you give it back.
    Browser(browser::BrowserArgs),

    /// See the programs your agents keep running in the background, what each
    /// prints, stop one alone, or type to it.
    #[command(subcommand, visible_alias = "processes")]
    Process(kept::ProcessCommand),

    /// Inspect, publish or reject the change sets a session's children made.
    #[command(subcommand)]
    Changeset(ChangesetCommand),

    /// Probe the deployments `models.toml` declares.
    #[command(subcommand)]
    Model(ModelCommand),

    /// Speak the Agent Client Protocol to an editor on standard streams.
    ///
    /// An editor launches this as its agent. It reaches the daemon at its
    /// socket, starting a detached one where none serves, and translates
    /// what the editor asks into the client protocol: the editor closing it
    /// leaves every session running. Its standard output is ACP's, and its
    /// log goes to standard error.
    Acp {
        /// Run `oath setup` instead, for an editor that has its person sign
        /// in through a terminal by the command it runs this by.
        #[arg(long)]
        setup: bool,
    },

    /// Run the evaluation case corpus in labs of its own, and search, show,
    /// compare and score the runs it recorded.
    ///
    /// Embedded only: a run never touches the person's own sessions. Its
    /// records are kept in `eval/` in the data directory.
    #[command(subcommand)]
    Eval(eval::EvalCommand),

    /// The agent profiles in effect, and adopting a version of one.
    ///
    /// A profile is read from `profiles/` in the system's and your
    /// configuration directories, and from a trusted project's `.oath/`.
    #[command(subcommand)]
    Profile(profile::ProfileCommand),

    /// The full-screen client's themes: listing them, one resolved, and
    /// checking a theme file.
    ///
    /// A theme is read from `themes/` in the system's and your
    /// configuration directories, never a project's.
    #[command(subcommand)]
    Theme(theme::ThemeCommand),

    /// Check the state a stopped host left, and say what is wrong.
    ///
    /// Takes the data directory's lock, so it is refused while a daemon or
    /// another command works there, and runs no recovery: it sees the store
    /// exactly as its last host left it. Exits 0 when it finds no defect, 1
    /// when it finds one, and 2 when it could not look. An operation whose
    /// outcome is unknown, one a waiting turn holds, and a leftover
    /// temporary are listed for information and fail nothing.
    Doctor(doctor::DoctorArgs),

    /// Set up a model, from nothing to a verified answer, and any setting.
    ///
    /// Asks, in order: the provider (Anthropic, by a key, a sign-in or this
    /// machine's own identity; a ChatGPT plan; an OpenAI API key; or an
    /// OpenAI-compatible server), the deployment's name, its key, sign-in or
    /// endpoint, and the model, drafted from the endpoint's own list and the
    /// catalog of well-known models. Then it lists every other setting oath
    /// has, by subject, with what each holds now, to change or pass over. It
    /// shows what it will write to your models.toml, credentials.toml and
    /// config.toml and asks first, stores the key in your keyring or a
    /// protected file, then probes the deployment and shows what it answered.
    /// Every answer can be given as a flag; the key only on standard input,
    /// with --key-stdin. Run again, it also offers the settings alone, as
    /// --settings does.
    Setup(setup::SetupArgs),

    /// Back up the store, its artifacts and your configuration.
    ///
    /// Taken while a daemon serves: each store copied as one moment saw it,
    /// every artifact it holds, the evaluation store's files and your
    /// configuration directory, and backup.toml written last. Leaves out
    /// the managed Python, undo's restore points unless
    /// --with-restore-points, and every token, key and keyring value unless
    /// --with-credentials, saying so first. A store holding a publish or an
    /// undo still writing a folder is not kept: beside a serving daemon the
    /// backup waits, at most 60 seconds, for it to settle and takes its
    /// snapshot again, and with no host running it is refused, saying to
    /// start one. Without credentials it is what you move to another
    /// machine.
    Backup(backup::BackupArgs),

    /// Restore a backup into the data directory.
    ///
    /// Needs no host working there. Refuses a backup with no backup.toml,
    /// which is incomplete, or one whose store is newer than this build.
    /// Onto a data directory that holds a store it asks first, then moves
    /// what it replaces to `<data>.replaced-<time>`. Then checks the restored
    /// store as `oath doctor` does and says what it found. A task the backup
    /// holds unfinished waits for you, never continued by itself.
    Restore(backup::RestoreArgs),

    /// Remove everything oath made for you: its daemon and user service,
    /// your configuration, its data, state, runtime and cache directories,
    /// and its keyring entries, listed first and removed once you say so.
    ///
    /// `--dry-run` lists exactly what a run removes. /etc/oath is listed
    /// and never removed, and the program itself is removed last by the
    /// `cargo uninstall` the list ends with.
    Uninstall(uninstall::UninstallArgs),

    /// The egress forwarder a sandbox with network runs inside, before its
    /// command, relaying the proxy's port to its gateway's socket. Run only
    /// by a sandbox's launch, so it is hidden.
    #[command(name = "__egress-forwarder", hide = true)]
    EgressForwarder {
        /// `start` or `serve`, after `at` and the address it listens at where
        /// its sandbox shares its loopback.
        #[arg(required = true, num_args = 1..)]
        step: Vec<String>,
    },

    /// What an agent program starts to reach this host's tools, passing bytes
    /// between it and the socket the host listens at. Run only in such a
    /// program's sandbox, so it is hidden.
    #[command(name = "__program-tools", hide = true)]
    ProgramTools,

    /// What an agent program opens a page with as it signs its person in,
    /// which asks the host for it in their browser and passes on what the
    /// browser brings back. Run only in such a program's sandbox, so it is
    /// hidden.
    #[command(name = "__program-browser", hide = true)]
    ProgramBrowser {
        /// What a browser is given: a page's address, and any word beside it.
        #[arg(num_args = 0.., allow_hyphen_values = true, trailing_var_arg = true)]
        given: Vec<std::ffi::OsString>,
    },

    /// What reads a document, a picture or a recording from outside, asked on its
    /// standard input what of it. Run only in a sandbox that holds that file and
    /// nothing else, so it is hidden.
    #[command(name = "__look", hide = true)]
    Look {
        /// The file.
        file: std::path::PathBuf,
    },

    /// The shell's opening, what `oath` with no command runs: never named
    /// on the command line ([`Cli::finish`]).
    #[command(skip)]
    Open(OpenArgs),
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum ChangesetCommand {
    /// A change set: its files, what Git left out, and every verdict a
    /// verifier gave it.
    Show {
        /// The session one of whose children made it.
        session: SessionRef,
        /// The change set.
        changeset: oath_core::ids::ChangeSetId,
    },
    /// Publish a change set a verifier passed into the session's workspace.
    ///
    /// Only one passed for the workspace as it is now publishes, and never
    /// past a policy that denies publishing there.
    Publish {
        /// The session one of whose children made it.
        session: SessionRef,
        /// The change set.
        changeset: oath_core::ids::ChangeSetId,

        #[command(flatten)]
        run: RunArgs,
    },
    /// Reject a change set that is not yet published.
    Reject {
        /// The session one of whose children made it.
        session: SessionRef,
        /// The change set.
        changeset: oath_core::ids::ChangeSetId,
        /// Why, kept with the rejection.
        #[arg(long)]
        reason: Option<String>,

        #[command(flatten)]
        run: RunArgs,
    },
}

/// Which manifest to explain: the session's latest, a turn's last, or one.
#[derive(Debug, Clone, clap::Args)]
struct ContextTarget {
    /// The session.
    session: SessionRef,
    /// Its last manifest in this turn.
    #[arg(long, conflicts_with = "manifest")]
    turn: Option<oath_core::ids::TurnId>,
    /// This manifest.
    #[arg(long)]
    manifest: Option<oath_core::ids::ContextManifestId>,
}

#[derive(Debug, Subcommand)]
enum ContextCommand {
    /// Every fragment a context kept and left out, with the reason for each.
    Show {
        #[command(flatten)]
        target: ContextTarget,
    },
    /// Why one source was kept or left out; for a memory, why recall chose it.
    Why {
        /// The source, as `show` names it, for example `memory:memory_...`.
        source: String,
        #[command(flatten)]
        target: ContextTarget,
    },
    /// How the window was divided, and what each class cost.
    Budget {
        #[command(flatten)]
        target: ContextTarget,
    },
}

impl ContextTarget {
    fn request(&self) -> Request {
        Request::ContextInspect(oath_protocol::command::ContextInspectParams {
            session_id: self.session.id(),
            turn_id: self.turn,
            manifest_id: self.manifest,
        })
    }
}

/// The kinds a listing can be filtered to: every kind, episodes included.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum KindFilterArg {
    Fact,
    Decision,
    Constraint,
    Preference,
    Observation,
    Hypothesis,
    KnownFailure,
    Procedure,
    Episode,
    OpenQuestion,
}

impl From<KindFilterArg> for oath_protocol::dto::MemoryKind {
    fn from(kind: KindFilterArg) -> Self {
        match kind {
            KindFilterArg::Fact => Self::Fact,
            KindFilterArg::Decision => Self::Decision,
            KindFilterArg::Constraint => Self::Constraint,
            KindFilterArg::Preference => Self::Preference,
            KindFilterArg::Observation => Self::Observation,
            KindFilterArg::Hypothesis => Self::Hypothesis,
            KindFilterArg::KnownFailure => Self::KnownFailure,
            KindFilterArg::Procedure => Self::Procedure,
            KindFilterArg::Episode => Self::Episode,
            KindFilterArg::OpenQuestion => Self::OpenQuestion,
        }
    }
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum ScopeKindArg {
    Global,
    User,
    Project,
    Task,
    Session,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum VeracityArg {
    Unverified,
    Verified,
    Retracted,
}

/// A provider, as configuration names it.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum ProviderArg {
    #[value(name = "anthropic")]
    Anthropic,
    #[value(name = "openai")]
    Openai,
    #[value(name = "google")]
    Google,
    #[value(name = "openai_compatible")]
    OpenaiCompatible,
    #[value(name = "scripted")]
    Scripted,
}

impl From<ProviderArg> for oath_protocol::dto::RouteProvider {
    fn from(provider: ProviderArg) -> Self {
        match provider {
            ProviderArg::Anthropic => Self::Anthropic,
            ProviderArg::Openai => Self::Openai,
            ProviderArg::Google => Self::Google,
            ProviderArg::OpenaiCompatible => Self::OpenaiCompatible,
            ProviderArg::Scripted => Self::Scripted,
        }
    }
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum CurrencyArg {
    Active,
    Superseded,
    Expired,
}

/// Where a memory applies, as the person states it.
#[derive(Debug, Clone, Copy, clap::Args)]
#[group(multiple = false)]
struct ScopeArgs {
    /// For this project: the workspace root of the current directory.
    #[arg(long)]
    project: bool,
    /// For you, everywhere.
    #[arg(long)]
    everywhere: bool,
}

// Parsed once per process from the command line, as `SessionCommand` is.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
enum MemoryCommand {
    /// Remember something as yours.
    ///
    /// Without `--project` or `--everywhere` you are asked which you mean;
    /// where there is no terminal to ask at, the command is refused.
    Remember {
        /// What to remember, in your words.
        content: String,
        /// What kind of knowledge it is.
        #[arg(long = "type", value_enum, default_value = "fact")]
        kind: MemoryKindArg,
        #[command(flatten)]
        scope: ScopeArgs,
        /// The session it is remembered in, if any.
        #[arg(long)]
        session: Option<SessionRef>,
        /// Where its vectors come from, in this process; with a daemon, the
        /// daemon's source applies.
        #[command(flatten)]
        embedding: EmbeddingArgs,
    },
    /// Correct a memory: what is true instead, which supersedes it.
    Correct {
        /// The memory.
        memory: oath_core::ids::MemoryId,
        /// What is true instead.
        content: String,
        /// Where its vectors come from, in this process.
        #[command(flatten)]
        embedding: EmbeddingArgs,
    },
    /// Pin a memory, so it is always in view.
    Pin {
        /// The memory.
        memory: oath_core::ids::MemoryId,
    },
    /// Forget a memory, or a proposal that became none, clearing its words.
    Forget {
        /// The memory.
        #[arg(
            long,
            conflicts_with = "proposal",
            required_unless_present = "proposal"
        )]
        memory: Option<oath_core::ids::MemoryId>,
        /// The proposal.
        #[arg(long)]
        proposal: Option<oath_core::ids::MemoryProposalId>,
    },
    /// Answer a scope question a session asked.
    Answer {
        /// The question.
        question: oath_core::ids::MemoryScopeQuestionId,
        #[command(flatten)]
        scope: ScopeArgs,
        /// Where the memory's vectors come from, in this process.
        #[command(flatten)]
        embedding: EmbeddingArgs,
    },
    /// Consolidate a session left open.
    Consolidate {
        /// The session.
        session: SessionRef,
        #[command(flatten)]
        run: RunArgs,
    },
    /// List your memories, newest first.
    List {
        /// Only memories with a binding of this kind.
        #[arg(long, value_enum)]
        scope: Option<ScopeKindArg>,
        /// Only memories of this kind.
        #[arg(long = "type", value_enum)]
        kind: Option<KindFilterArg>,
        /// Only memories of this veracity.
        #[arg(long, value_enum)]
        veracity: Option<VeracityArg>,
        /// Only memories of this currency.
        #[arg(long, value_enum)]
        currency: Option<CurrencyArg>,
        /// Only pinned memories.
        #[arg(long, conflicts_with = "unpinned")]
        pinned: bool,
        /// Only unpinned memories.
        #[arg(long)]
        unpinned: bool,
        /// At most this many.
        #[arg(long)]
        limit: Option<u32>,
        /// The page after this memory.
        #[arg(long)]
        after: Option<oath_core::ids::MemoryId>,
    },
    /// Show one of your memories in full: its evidence, relations and
    /// curations.
    Show {
        /// Which memory.
        memory: oath_core::ids::MemoryId,
    },
    /// Download the local embedding model, checking every file's digest.
    InstallEmbedder,
    /// Rebuild the vector index from what is remembered, with the embedding
    /// source the run arguments configure.
    Reindex {
        #[command(flatten)]
        run: RunArgs,
    },
}

/// The kinds of knowledge a person may state. An episode is consolidation's,
/// not a person's to state.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum MemoryKindArg {
    Fact,
    Decision,
    Constraint,
    Preference,
    Observation,
    Hypothesis,
    KnownFailure,
    Procedure,
    OpenQuestion,
}

impl From<MemoryKindArg> for oath_protocol::dto::MemoryKind {
    fn from(kind: MemoryKindArg) -> Self {
        match kind {
            MemoryKindArg::Fact => Self::Fact,
            MemoryKindArg::Decision => Self::Decision,
            MemoryKindArg::Constraint => Self::Constraint,
            MemoryKindArg::Preference => Self::Preference,
            MemoryKindArg::Observation => Self::Observation,
            MemoryKindArg::Hypothesis => Self::Hypothesis,
            MemoryKindArg::KnownFailure => Self::KnownFailure,
            MemoryKindArg::Procedure => Self::Procedure,
            MemoryKindArg::OpenQuestion => Self::OpenQuestion,
        }
    }
}

/// What a server your editor passed may do, beside running in its sandbox.
#[derive(Debug, Clone, Copy, clap::Args)]
struct ServerReachArgs {
    /// Let a server your editor passed read its session's folder, and what its command names.
    #[arg(long)]
    read: bool,
    /// Let it write in its session's folder, which it then reads too.
    #[arg(long)]
    write: bool,
    /// Let it reach any site of the web.
    #[arg(long)]
    web: bool,
    /// Let it reach any machine of your own network.
    #[arg(long)]
    own_network: bool,
}

impl ServerReachArgs {
    /// What was said of it; none where nothing was.
    const fn given(self) -> Option<oath_protocol::dto::EditorServerReach> {
        let Self {
            read,
            write,
            web,
            own_network,
        } = self;
        if read || write || web || own_network {
            Some(oath_protocol::dto::EditorServerReach {
                read,
                write,
                web,
                own_network,
            })
        } else {
            None
        }
    }
}

#[derive(Debug, Subcommand)]
enum ExtensionCommand {
    /// Install the executable skill in a directory: copy it into the data
    /// directory and make its environment with uv.
    ///
    /// Downloads its hash-locked requirements once, and the managed Python
    /// runtime if it is not installed. A skill in a directory the host does
    /// not read installs as your own; a project's needs the project trusted,
    /// and an enable before it takes part. Installing grants nothing.
    Install {
        /// The skill's directory, holding its `SKILL.md` and `skill.toml`.
        path: PathBuf,
    },
    /// The host's extensions: what each is, where it came from, whether it
    /// takes part, an integration's tools with their classification, and a
    /// remote server's sign-in: its state, scopes and expiry, never a
    /// token.
    List,
    /// Sign in to a remote MCP server whose credential is an `OAUTH`
    /// binding in your credentials.toml: the host finds the server's
    /// authorization server, shows you what you are allowing, and keeps the
    /// session once you sign in in your browser.
    ///
    /// While it is signed in, the host acts as you at that server whenever
    /// an agent's call to it is authorized. Run at your own terminal. A call
    /// that waited for the sign-in then goes on, one from an agent's Python
    /// code inside the command or daemon running it.
    ///
    /// With `--decline`, signs in to nothing: each call that waits for this
    /// integration's sign-in fails, and its agent, or its code, is told.
    Login {
        /// The integration, by its configured name.
        integration: String,
        /// Print the address to open rather than opening a browser.
        #[arg(long, conflicts_with = "decline")]
        no_browser: bool,
        /// Where the session's tokens are kept: your keyring, or a
        /// protected file in the host's state directory.
        #[arg(
            long,
            value_enum,
            default_value = "keyring",
            conflicts_with = "decline"
        )]
        store: accounts::Store,
        /// Decline to sign in: every call of yours waiting for this
        /// integration's sign-in fails, its agent told, rather than waiting.
        #[arg(long)]
        decline: bool,
        /// With `--decline`, only this session's waiting calls.
        #[arg(long, requires = "decline", value_name = "SESSION")]
        session: Option<SessionRef>,
    },
    /// Sign out of a remote MCP server: the session is revoked where the
    /// server offers revocation, and forgotten here either way.
    Logout {
        /// The integration, by its configured name.
        integration: String,
    },
    /// The MCP servers your editors passed that you let run, each in its folder, and what you let it do there:
    /// it runs unasked whenever an editor passes the same one in a session of that folder.
    ///
    /// With `--forget`, the one of that name is no longer let run in this folder, or in `--folder`, and what
    /// it kept there is taken away. One that runs now is stopped in its editor, with `/servers disable`.
    Servers {
        /// Forget this one, by its name as its editor has it.
        #[arg(long, value_name = "NAME")]
        forget: Option<String>,
        /// The folder it is let run in, where it is not this one.
        #[arg(long, requires = "forget", value_name = "FOLDER")]
        folder: Option<PathBuf>,
    },
    /// Enable an extension at the digest it has now: a project's executable
    /// skill or MCP server takes part only once a person enables it, and its
    /// digest is pinned in the project's `.oath/extensions.lock`.
    Enable {
        /// The extension, as `oath extension list` shows it.
        extension: oath_core::ids::ExtensionId,
        /// The digest you were shown: the enable is refused if it changed.
        /// A plugin's is the digest of the version installed, and a remote
        /// agent's its card's.
        #[arg(long)]
        digest: Option<String>,
        /// How much of the trace a runtime plugin may see: `metadata`, the
        /// default, or `safe`. Never the full trace.
        #[arg(long, value_enum)]
        visibility: Option<TraceVisibilityArg>,
        #[command(flatten)]
        reach: ServerReachArgs,
    },
    /// Disable an extension.
    Disable {
        /// The extension, as `oath extension list` shows it.
        extension: oath_core::ids::ExtensionId,
    },
    /// Read a remote agent's card and show it: where a delegation would be
    /// sent, what it says it does and the credential it expects. A remote
    /// agent takes part only once you enable it at the card's digest, and a
    /// card that changes must be enabled again.
    Fetch {
        /// The remote agent, as `oath extension list` shows it.
        extension: oath_core::ids::ExtensionId,
    },
    /// An MCP integration's tools held back: changed by its server since
    /// you accepted them, or listed after you did. None is offered to a
    /// model or called until you accept it. Shows each with what it was and
    /// what it is now, and the digest to accept it at.
    ///
    /// `oath extension tools accept <integration> [<tool>] --digest <d>`
    /// accepts one tool at its definition's digest, or, with no tool, every
    /// tool held back at the digest of that set, as this listing shows them.
    #[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
    Tools {
        /// Accept what was shown.
        #[command(subcommand)]
        action: Option<ToolsAction>,
        /// The integration, by its configured name.
        #[arg(required = true)]
        integration: Option<String>,
    },
}

/// What `oath extension tools` does besides listing.
#[derive(Debug, Subcommand)]
enum ToolsAction {
    /// Accept a held-back tool at the digest you were shown, or every tool
    /// held back at the digest of that set. Refused when what you were shown
    /// changed since.
    Accept {
        /// The integration, by its configured name.
        integration: String,
        /// The tool, by its server's name; every tool held back when absent.
        tool: Option<String>,
        /// The digest `oath extension tools` showed: the tool's, or that of
        /// every tool held back.
        #[arg(long)]
        digest: String,
    },
}

/// How much of the trace a runtime plugin may.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum TraceVisibilityArg {
    /// Identities, kinds, timings, sizes and outcomes; no content.
    Metadata,
    /// Metadata and content redacted for export.
    Safe,
}

impl From<TraceVisibilityArg> for oath_protocol::dto::TraceExport {
    fn from(arg: TraceVisibilityArg) -> Self {
        match arg {
            TraceVisibilityArg::Metadata => Self::Metadata,
            TraceVisibilityArg::Safe => Self::Safe,
        }
    }
}

// Parsed once per process, as `SessionCommand` is: `restart` carries
// `RunArgs` for the command-line host it builds.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
enum PythonCommand {
    /// Install this build's Python runtime with uv, if it is not installed.
    ///
    /// Downloads a pinned CPython and a hash-locked package list into the
    /// data directory. A Python execution that finds no runtime installs it
    /// too, unless policy denies `runtime.python.auto_install`.
    Install,
    /// Say whether this build's runtime is installed, and where.
    Status,
    /// Restart a session's Python kernel.
    ///
    /// An execution running is interrupted and ends unknown. The namespace
    /// is saved and the kernel ended; the next kernel starts at the
    /// session's next execution, restored from the save. With --clean the
    /// saved namespace is set aside instead, and the next kernel starts
    /// empty; the saves themselves stay. Background processes the kernel's
    /// code started keep running. Through a daemon (--daemon or --socket)
    /// this reaches the kernel the daemon runs; without one no kernel is
    /// running, since each command's kernel ends with it, and only --clean
    /// has anything to do.
    Restart {
        /// The session.
        session: SessionRef,

        /// Set the saved namespace aside, so the next kernel starts empty.
        #[arg(long)]
        clean: bool,

        #[command(flatten)]
        run: RunArgs,
    },
    /// Add packages for the kernels of every session working in a folder.
    ///
    /// uv resolves the requirements, with any the folder already has, into
    /// a hash-locked list against the runtime's interpreter and installs it,
    /// wheels only, into an environment of the folder's under the data
    /// directory. Every kernel working in the folder sees it read-only,
    /// after the runtime's own packages, at its next execution. A
    /// requirement is a package's name, its extras, versions and a marker:
    /// never a URL, a path or a repository. With none named, the folder's
    /// packages are made again for this runtime, as after an upgrade. Only
    /// you add packages: no agent and no repository's file can.
    Add {
        /// Requirements, such as `numpy` or `pandas[excel]>=2.2`.
        requirements: Vec<String>,

        /// Read requirements from a file you name, one a line.
        #[arg(short = 'r', long = "requirement", value_name = "FILE")]
        files: Vec<PathBuf>,

        /// The folder; the current one by default.
        #[arg(long, value_name = "DIR", default_value = ".")]
        workspace: PathBuf,

        /// Resolve and install from this directory of wheels alone, asking
        /// no index.
        #[arg(long, value_name = "DIR")]
        wheels: Option<PathBuf>,
    },
    /// Remove packages from a folder's kernels.
    ///
    /// Named as they were added; what remains is resolved and installed
    /// again, and removing the last leaves the folder's kernels the
    /// runtime's packages alone.
    Remove {
        /// Packages, by name.
        #[arg(required = true)]
        packages: Vec<String>,

        /// The folder; the current one by default.
        #[arg(long, value_name = "DIR", default_value = ".")]
        workspace: PathBuf,

        /// Resolve and install from this directory of wheels alone, asking
        /// no index.
        #[arg(long, value_name = "DIR")]
        wheels: Option<PathBuf>,
    },
    /// Show the packages a folder's kernels see, and whether they are made
    /// for this runtime.
    Packages {
        /// The folder; the current one by default.
        #[arg(long, value_name = "DIR", default_value = ".")]
        workspace: PathBuf,
    },
}

/// An answer to an approval request.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum Answer {
    /// No.
    Deny,
    /// Yes, this once.
    Once,
    /// Yes, for the rest of the task.
    Task,
    /// Yes, for the rest of the session.
    Session,
    /// Yes, from now on: a standing policy rule.
    Policy,
}

impl From<Answer> for oath_protocol::dto::ApprovalAnswer {
    fn from(answer: Answer) -> Self {
        match answer {
            Answer::Deny => Self::Denied,
            Answer::Once => Self::AllowedOnce,
            Answer::Task => Self::AllowedTask,
            Answer::Session => Self::AllowedSession,
            Answer::Policy => Self::AllowedPolicy,
        }
    }
}

#[derive(Debug, Subcommand)]
enum ApprovalCommand {
    /// Answer a pending approval request as the local user; with no
    /// answer, print what each answer it offers would allow, and change
    /// nothing.
    Resolve {
        /// The request.
        approval: reference::Ref<oath_core::ids::ApprovalRequestId>,
        /// The answer.
        #[arg(value_enum)]
        answer: Option<Answer>,
    },
    /// Show one of your approval requests and everything its call sends,
    /// which `oath session show` bounds: every character you could not see
    /// written as its escape, each line behind the gutter.
    Show {
        /// The request.
        approval: reference::Ref<oath_core::ids::ApprovalRequestId>,
    },
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    /// Explain which policy rules match a capability for a session, and what
    /// became of each.
    Explain {
        /// The session.
        session: SessionRef,
        /// The capability, as `namespace.action`.
        capability: String,
    },
    /// List the rules that speak for you, each with its short id, what it
    /// says about which capability and resource, its layer, and where it
    /// came from: your answer `policy` to an approval (the approval, its
    /// session and when), or a policy file.
    Rules {
        /// Withdrawn rules as well.
        #[arg(long)]
        all: bool,
    },
    /// Withdraw a standing answer you gave, so the next call it covered asks
    /// again. A rule from a policy file is withdrawn by editing the file.
    Withdraw {
        /// The rule: its identity or six or more of its last digits, as
        /// `oath policy rules` shows it.
        rule: reference::Ref<oath_core::ids::PolicyRuleId>,
        /// Why, for the audit record.
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum WorkspaceCommand {
    /// Trust a directory, so its own policy files may allow as well as deny.
    Trust {
        /// The directory.
        #[arg(default_value = ".")]
        dir: PathBuf,
    },
    /// Withdraw trust in a directory.
    Untrust {
        /// The directory.
        #[arg(default_value = ".")]
        dir: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum InstructionsCommand {
    /// Print an instruction file of a folder as the host read it: its
    /// content, every character you cannot see named, its difference from
    /// the version last accepted, and the command that accepts it.
    Show {
        /// The file, relative to the folder.
        path: String,
        /// The folder.
        #[arg(long, default_value = ".")]
        folder: PathBuf,
    },
    /// Accept one instruction file of a folder at the digest of the content
    /// `oath instructions show` printed: refused unless that is the content
    /// the host read and the file's content now. One file at a time.
    Accept {
        /// The file, relative to the folder.
        path: String,
        /// The digest accepted, as `oath instructions show` gives it.
        #[arg(long)]
        digest: String,
        /// The folder.
        #[arg(long, default_value = ".")]
        folder: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum GrantCommand {
    /// List the live grants held with your authority, each with its short
    /// id, what it authorizes, how long it lasts and where it came from: an
    /// answer, a file or the default set.
    List {
        /// Only the grants serving this session.
        #[arg(long)]
        session: Option<SessionRef>,
    },
    /// Revoke a grant held with the local user's authority.
    Revoke {
        /// The grant: its identity or six or more of its last digits, as
        /// `oath grant list` shows it.
        grant: reference::Ref<oath_core::ids::GrantId>,
        /// Why, for the audit record.
        #[arg(long)]
        reason: String,
    },
}

#[derive(Debug, Subcommand)]
enum OperationCommand {
    /// List the operations whose outcome is unknown, oldest first, that no
    /// person has settled.
    List {
        /// Only this session's.
        #[arg(long)]
        session: Option<SessionRef>,
        /// Those whose outcome is unknown: the default, and so far the only
        /// listing.
        #[arg(long)]
        unknown: bool,
    },
    /// Settle an operation whose outcome is unknown, as having happened or
    /// not. Only a person does: the agent never settles one.
    Resolve {
        /// The operation.
        operation: reference::Ref<oath_core::ids::OperationId>,
        /// Its effect happened.
        #[arg(
            long,
            conflicts_with = "did_not_happen",
            required_unless_present = "did_not_happen"
        )]
        happened: bool,
        /// Its effect did not happen.
        #[arg(long)]
        did_not_happen: bool,
    },
}

// Parsed once per process from the command line; boxing `RunArgs` would
// save nothing that matters and cost a layer of indirection at every use.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Subcommand)]
enum DaemonCommand {
    /// Serve the client protocol until interrupted.
    Run {
        #[command(flatten)]
        run: RunArgs,

        /// Consolidate a session after this many minutes without work; 0
        /// never does. Overrides `[memory] idle_consolidation_minutes` in
        /// your `config.toml`; 30 with neither.
        #[arg(long, value_name = "MINUTES")]
        idle_consolidation_minutes: Option<u64>,

        /// Leave the session and process group of whatever started this,
        /// so its ending does not end the daemon: how `oath acp` starts one
        /// for an editor.
        #[arg(long)]
        detached: bool,
    },
    /// Report whether a daemon is reachable, what it negotiated, its pid,
    /// when it started, its executable and its log.
    Status,
    /// Stop the daemon: each running turn is interrupted at its next safe
    /// boundary and continued when a daemon next starts, never cancelled;
    /// its kernels are saved, and no sandbox is left.
    Stop {
        /// Send SIGTERM to the pid the data directory's lock records, for a
        /// daemon that does not answer.
        #[arg(long)]
        signal: bool,
    },
    /// Stop the daemon, and start one again.
    Restart,
    /// Write a systemd user service that runs the daemon, its sandboxes in
    /// its own delegated cgroup.
    InstallService {
        /// Write over a different service file, shown first.
        #[arg(long)]
        force: bool,
        /// Enable the service and start it now.
        #[arg(long)]
        enable: bool,
    },
    /// Stop, disable and remove the user service.
    UninstallService,
    /// Print the daemon's log, its last lines or as it grows.
    Log {
        /// Print what it writes from now on as well, until interrupted.
        #[arg(long)]
        follow: bool,
        /// How many of its last lines to print.
        #[arg(long, value_name = "N", default_value_t = daemon_log::DEFAULT_LINES)]
        lines: usize,
    },
}

/// What `session new` needs: somewhere to work, and nothing else.
///
/// Deliberately carries no `--allow`. A host stores, revokes or keeps a root's
/// grants so they match its own configuration, so a capability set named here
/// would have no effect on any later `session prompt`: a flag that looks like it
/// constrains a session and does not is worse than no flag at all.
#[derive(Debug, clap::Args)]
struct NewArgs {
    /// The directory the agent works in: this one in process, and through
    /// a daemon the daemon's own unless named.
    #[arg(long, value_name = "DIR")]
    workspace: Option<PathBuf>,
}

/// How one continuation reaches a model, a workspace, and its authority.
#[derive(Debug, clap::Args)]
struct RunArgs {
    /// The directory the agent works in.
    #[arg(long, value_name = "DIR", default_value = ".")]
    workspace: PathBuf,

    /// A model script, in the scripted-model file form.
    ///
    /// The deterministic model, for development and tests. With this or
    /// `--anthropic-model`, the agent is routed to that one deployment, and
    /// without either to those `models.toml` declares. Neither is used with
    /// `--socket`, where the daemon holds the model.
    #[arg(long, value_name = "FILE", conflicts_with = "anthropic_model")]
    model_script: Option<PathBuf>,

    /// A live Anthropic Messages model, by the name the API knows it by.
    ///
    /// Naming one here is the consent to send this workspace's content to the
    /// Anthropic API. Its limits are declared with `--context-limit` and
    /// `--output-limit`, because nothing in this program assumes what a
    /// model can do. The key is read from the keyring entry
    /// `oath`/`<--credential>`, then from `--credential-env`.
    #[arg(long, value_name = "MODEL")]
    anthropic_model: Option<String>,

    /// The Messages endpoint. HTTPS, or plain HTTP to a loopback address.
    #[arg(long, value_name = "URL", default_value = oath_runtime::live::DEFAULT_ENDPOINT)]
    anthropic_endpoint: String,

    /// The model's context window, in tokens, as the operator declares it.
    #[arg(long, value_name = "TOKENS", requires = "anthropic_model")]
    context_limit: Option<u64>,

    /// The most output tokens one call may ask for.
    #[arg(long, value_name = "TOKENS", requires = "anthropic_model")]
    output_limit: Option<u64>,

    /// The reasoning levels the model accepts: any of off, low, medium, high.
    #[arg(
        long,
        value_name = "LEVELS",
        value_delimiter = ',',
        default_value = "medium"
    )]
    reasoning: Vec<String>,

    /// Declare that the model can constrain its output to a JSON schema.
    #[arg(long, requires = "anthropic_model")]
    structured_output: bool,

    /// The credential binding's name, and its keyring account.
    #[arg(long, value_name = "NAME", default_value = "anthropic")]
    credential: String,

    /// The environment variable the credential falls back to.
    #[arg(long, value_name = "VAR", default_value = "ANTHROPIC_API_KEY")]
    credential_env: String,

    /// Capabilities to grant this turn, as `namespace.action`.
    ///
    /// Overrides `[grants] default` in your `config.toml`. With neither,
    /// every capability the built-in tools use is granted, `process.exec`
    /// among them, whose processes run in a sandbox showing them only what
    /// the other grants allow; `default = []` grants none. Whatever is
    /// granted is printed before anything runs.
    #[arg(long, value_name = "CAPABILITY", value_delimiter = ',')]
    allow: Vec<String>,

    #[command(flatten)]
    embedding: EmbeddingArgs,

    #[command(flatten)]
    curator: CuratorArgs,
}

/// The model that curates memory, if any: without one, the rules curate alone
/// and an agent's inference stays shadow.
#[derive(Debug, Default, clap::Args)]
struct CuratorArgs {
    /// A model script for the curator, in the scripted-model file form.
    #[arg(long, value_name = "FILE", conflicts_with = "curator_anthropic_model")]
    curator_model_script: Option<PathBuf>,

    /// A live Anthropic model for the curator. Naming one is consent to send
    /// it proposed memories and the evidence they cite; it is reached at
    /// `--anthropic-endpoint` with the key `--credential` names.
    #[arg(long, value_name = "MODEL", requires_all = ["curator_context_limit", "curator_output_limit"])]
    curator_anthropic_model: Option<String>,

    /// The curator model's context window, in tokens.
    #[arg(long, value_name = "TOKENS", requires = "curator_anthropic_model")]
    curator_context_limit: Option<u64>,

    /// The most output tokens one curator call may ask for.
    #[arg(long, value_name = "TOKENS", requires = "curator_anthropic_model")]
    curator_output_limit: Option<u64>,
}

/// Where memory's vectors come: at most one source, and none by default, when
/// recall uses its exact and full-text channels only.
#[derive(Debug, Default, clap::Args)]
struct EmbeddingArgs {
    /// An OpenAI-compatible embeddings endpoint, its full URL. HTTPS, or
    /// plain HTTP to a loopback address. Naming one is consent to send memory
    /// content and queries to it.
    #[arg(long, value_name = "URL", conflicts_with = "local_embedder", requires_all = ["embedding_model", "embedding_dimensions"])]
    embedding_endpoint: Option<String>,

    /// The endpoint's model, by the name it knows it by.
    #[arg(long, value_name = "MODEL", requires = "embedding_endpoint")]
    embedding_model: Option<String>,

    /// The endpoint's vector length, as the operator declares it.
    #[arg(long, value_name = "N", requires = "embedding_endpoint")]
    embedding_dimensions: Option<u32>,

    /// The keyring entry `oath`/`<NAME>` holding the endpoint's key, if it
    /// needs one.
    #[arg(long, value_name = "NAME", requires = "embedding_endpoint")]
    embedding_credential: Option<String>,

    /// The endpoint is on this host's network, where it may be plain HTTP; it is reached
    /// nowhere else.
    #[arg(long, requires = "embedding_endpoint")]
    embedding_local_network: bool,

    /// Embed with the local model `oath memory install-embedder` installed.
    #[arg(long)]
    local_embedder: bool,
}

// Parsed once per process from the command line; boxing `RunArgs` would
// save nothing that matters and cost a layer of indirection at every use.
#[allow(clippy::large_enum_variant)]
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
    ///
    /// Waits for the turn's end, printing what it shows, and exits with its
    /// code: 0 when it completed, and for anything else the code
    /// guide/headless.md lists, 7 for a failed turn, 8 for a rate or plan
    /// limit, 6 for a wait on you under --no-wait. `-` reads the prompt from
    /// standard input.
    ///
    /// With `--mcp-prompt <integration>.<prompt>`, invoke an MCP prompt as
    /// you, with `--arg name=value` for each of its arguments: the host
    /// gets it before your message is recorded, and the agent is shown its
    /// server's answer as the server's words, not instructions. What you
    /// say is then optional.
    Prompt {
        /// The session.
        session: SessionRef,

        /// What to say to the agent; `-`, or none with standard input not a
        /// terminal, reads it from standard input.
        instruction: Option<String>,

        /// An MCP prompt to invoke, `<integration>.<prompt>`.
        #[arg(long)]
        mcp_prompt: Option<String>,

        /// An argument of the MCP prompt, `name=value`; repeat for each.
        #[arg(long = "arg", requires = "mcp_prompt")]
        args: Vec<String>,

        #[command(flatten)]
        attached: attaching::Attached,

        #[command(flatten)]
        output: headless::TurnOutput,

        /// Through a daemon, return once the prompt is recorded, leaving
        /// the turn to run there.
        #[arg(long, conflicts_with = "no_wait")]
        detach: bool,

        #[command(flatten)]
        run: RunArgs,
    },
    /// Say something to a session's turn as it works.
    ///
    /// The turn reads it once what it is doing is done, a command that runs on
    /// going on beside it, and goes on with it in mind; one that waits for a
    /// process or an agent goes on at once, and one that asked you something
    /// takes it as the answer. With `--now` the answer it is writing ends where
    /// it is, and so does what it is running. Where no turn is at work, nothing
    /// is said, and `oath session prompt` starts one.
    Say {
        /// The session.
        session: SessionRef,

        /// What to say; `-`, or none with standard input not a terminal, reads
        /// it from standard input.
        words: Option<String>,

        /// Stop what the turn is writing or running, to read this at once.
        #[arg(long)]
        now: bool,

        #[command(flatten)]
        attached: attaching::Attached,

        #[command(flatten)]
        run: RunArgs,
    },
    /// Resume a turn that waited for an approval, once it is answered, a
    /// paused session, or a task its daemon's stop interrupted.
    ///
    /// A daemon also resumes a turn on its own when the last approval it
    /// waits on is answered, and at its start continues an
    /// interrupted task by itself when its host was down for under an hour
    /// and the task was interrupted fewer than three times in a row;
    /// otherwise the task waits for this command. A paused session only you
    /// resume: it then continues where it stopped. This waits for the turn
    /// to end and exits by the same codes as a prompt.
    Resume {
        /// The session.
        session: SessionRef,

        #[command(flatten)]
        output: headless::TurnOutput,

        #[command(flatten)]
        run: RunArgs,
    },
    /// End a session's waiting turn, withdrawing the approvals it waits on.
    ///
    /// Through a daemon this also stops a turn that is running.
    Cancel {
        /// The session.
        session: SessionRef,

        #[command(flatten)]
        run: RunArgs,
    },
    /// Close a session: consolidate it into memory and end it.
    ///
    /// Refused while a turn runs or waits. A closed session takes no further
    /// turns.
    Close {
        /// The session.
        session: SessionRef,

        #[command(flatten)]
        run: RunArgs,
    },
    /// Pause a session: it starts no model call until you resume it.
    ///
    /// A model call or tool already running finishes, and the turn then
    /// waits, across a restart, until `oath session resume`. Its background
    /// processes and Python kernel keep running, and its approvals may still
    /// be answered. `oath session cancel` still stops everything.
    Pause {
        /// The session.
        session: SessionRef,

        #[command(flatten)]
        run: RunArgs,
    },
    /// Archive a session: end what it holds and hide it from `oath session
    /// list`.
    ///
    /// Refused while a turn runs or waits. Its children, servers, kernel
    /// (saved first) and processes end, and a session not closed is
    /// consolidated into memory as a close would. It stays readable with
    /// `oath session show`.
    Archive {
        /// The session.
        session: SessionRef,

        #[command(flatten)]
        run: RunArgs,
    },
    /// Unarchive a session, restoring the status it was archived from.
    ///
    /// Nothing the archive ended is restarted.
    Unarchive {
        /// The session.
        session: SessionRef,

        #[command(flatten)]
        run: RunArgs,
    },
    /// Fork a session from its latest checkpoint into a new one.
    ///
    /// The new session's history is the session's up to the checkpoint, and
    /// its task starts where the session's task was then. It works in the
    /// same folder as it is now, keeps the session's pin, and is granted
    /// afresh: no approval you gave the session is carried. Refused while a
    /// turn of the session runs or waits. The session itself is untouched.
    Fork {
        /// The session to fork.
        session: SessionRef,

        #[command(flatten)]
        run: RunArgs,
    },
    /// List a session's turns as undo sees them, newest first.
    ///
    /// Each turn with its position (`#12`), its identity, the session
    /// holding it (the session's own, or one it inherited), when it began,
    /// the first line of your message that started it, what it changed,
    /// how many of its operations reached beyond the folder, and whether a
    /// restore undid it or it expired; how far back undo reaches; the
    /// session's restores; and each large directory its folder's restore
    /// points leave out, with the `[undo]` line that would keep it.
    #[command(name = "restore-points")]
    RestorePoints {
        /// The session.
        session: SessionRef,

        #[command(flatten)]
        run: RunArgs,
    },
    /// Undo a turn: put the folder back as it was before it, and take the
    /// conversation back with it.
    ///
    /// With no target, the session's latest turn. Undoing a turn undoes
    /// every later one too, newest first; `--before <turn>` names the turn
    /// the folder and the conversation go back to before. The plan is
    /// printed first: every path and what the undo does with it, what it
    /// cannot undo, what it ends and what still runs. On a terminal it then
    /// asks; elsewhere it prints the exact command that makes it, with
    /// `--plan <digest>`. `--yes` makes the plan it prints. A restore is
    /// made only at the digest of the plan shown: a folder that changed
    /// since is restored nothing, and is to be looked at again.
    ///
    /// A path someone else changed since the turn, or during it, is left
    /// as it is unless you name it: `--overwrite` for one changed since,
    /// `--include` for one changed by someone other than the session's
    /// agent or a protected one. `--leave` leaves a path whatever the plan
    /// would do; a path changed while one of the session's own processes
    /// ran with the folder writable is put back unless you leave it, since
    /// who changed it cannot be told.
    ///
    /// The conversation continues in a new session, forked from the
    /// checkpoint before the undone turn, and the session undone is
    /// archived, its processes and kernel ended (the kernel saved first).
    /// Your own message for each undone turn leaves the conversation with
    /// it: type it again if you still want it. Undo erases nothing that was
    /// said: the undone turns stay in the archived session, and are purged
    /// only by deleting the sessions of its line, newest first. After an
    /// undo the agent asks again for approvals you already gave, since the
    /// new session is given its authority anew. `oath session redo` puts
    /// the undo back while the new session has started no turn.
    ///
    /// It never undoes what left the host (an MCP call, a skill's call, a
    /// remote agent's task, what a process with the network sent, such as a
    /// push or an install), what still runs, the host's own records
    /// (memory, approvals, messages, children and their change sets), or
    /// what a restore point did not keep. A secret path is never put back.
    /// A file it writes is its own file afterwards, sharing no hard link;
    /// times, owners, extended attributes and access lists are not put
    /// back, and set-user, set-group and sticky bits are never set. Every
    /// folder a session works in is copied into the host's data directory,
    /// within its bounds, so that it can be put back.
    Undo {
        /// The session.
        session: SessionRef,

        /// The turn to undo, with every later one.
        #[arg(long, value_name = "TURN", conflicts_with = "before")]
        turn: Option<oath_core::ids::TurnId>,

        /// The turn the folder and the conversation go back to before.
        #[arg(long, value_name = "TURN")]
        before: Option<oath_core::ids::TurnId>,

        /// A path changed since the turn, to put back all the same; repeat
        /// for each.
        #[arg(long, value_name = "PATH")]
        overwrite: Vec<String>,

        /// A path changed by someone other than the session's agent, or a
        /// protected one, to put back all the same; repeat for each.
        #[arg(long, value_name = "PATH")]
        include: Vec<String>,

        /// A path to leave as it is, whatever the plan would do; repeat for
        /// each.
        #[arg(long, value_name = "PATH")]
        leave: Vec<String>,

        /// Show the difference of the text files it would write.
        #[arg(long)]
        diff: bool,

        /// Make the plan with this digest, as the plan printed it.
        #[arg(long, value_name = "DIGEST", conflicts_with = "yes")]
        plan: Option<String>,

        /// Yes: make the plan printed, without asking.
        #[arg(long)]
        yes: bool,

        #[command(flatten)]
        run: RunArgs,
    },
    /// Redo an undo: put the folder back as the undo found it, bring the
    /// undone session back and archive the one the undo made.
    ///
    /// With no restore, the latest undo whose conversation continues in the
    /// session, or in the session that continues it. Refused once that
    /// session has started a turn of its own: its work then stands on the
    /// restored folder. The plan is printed first and made as an undo's is:
    /// asked on a terminal, the exact command printed elsewhere, `--yes` to
    /// make it. A redo restarts nothing: the session brought back asks again
    /// for approvals given once or for its task, its kernel starts from its
    /// save at its next use, and its servers anew.
    Redo {
        /// The session the undo's conversation continues in, or the session
        /// it undid.
        session: SessionRef,

        /// The restore to redo.
        #[arg(long, value_name = "RESTORE")]
        restore: Option<oath_core::ids::RestoreId>,

        /// Make the plan with this digest, as the plan printed it.
        #[arg(long, value_name = "DIGEST", conflicts_with = "yes")]
        plan: Option<String>,

        /// Yes: make the plan printed, without asking.
        #[arg(long)]
        yes: bool,

        #[command(flatten)]
        run: RunArgs,
    },
    /// Delete a session and everything it holds, for good.
    ///
    /// Removes its history, records, kernel saves, checkpoints, working
    /// memory and evaluation copies. An artifact only it references is
    /// removed; one other sessions reference is kept. A memory it was all
    /// the evidence of is forgotten, its words purged; any other memory
    /// loses only what it gave. Your folder and anything already published
    /// to it are never touched. Refused while a turn runs or waits, a
    /// process runs, or a session forked from it exists. Without `--yes`
    /// it says what it would remove and removes nothing.
    Delete {
        /// The session.
        session: SessionRef,

        /// Yes: delete it. It cannot be undone.
        #[arg(long)]
        yes: bool,

        #[command(flatten)]
        run: RunArgs,
    },
    /// Answer a question the session's agent asked you, and let its turn go
    /// on with your words as the answer.
    ///
    /// It waits for the turn to end and exits by the same codes as a
    /// prompt. Prompting the session answers it too. A paused session's
    /// turn goes on once you resume it. An answer grants nothing: what the
    /// agent does next still needs its permissions, and your approval where
    /// policy asks for it.
    Answer {
        /// The session.
        session: SessionRef,

        /// The question, as `oath session show` names it.
        question: oath_core::ids::PersonQuestionId,

        /// Your answer.
        #[arg(required_unless_present = "decline")]
        answer: Option<String>,

        /// Say that you would rather not answer it: your agent is told so, and goes on without.
        #[arg(long, conflicts_with_all = ["answer", "paths"])]
        decline: bool,

        #[command(flatten)]
        attached: attaching::Attached,

        #[command(flatten)]
        output: headless::TurnOutput,

        #[command(flatten)]
        run: RunArgs,
    },
    /// List sessions, newest first, without the archived ones unless asked.
    ///
    /// Each by its short id, which any command taking a session takes, its
    /// status, last activity, folder and objective. In a folder with
    /// sessions, that folder's, and it says so; `--all` lists every
    /// folder's. A session whose records cannot be read is listed as such.
    List {
        /// Include archived sessions.
        #[arg(long)]
        archived: bool,

        /// Every folder's sessions, not only this folder's.
        #[arg(long)]
        all: bool,

        /// At most this many.
        #[arg(long, value_name = "N", default_value_t = 50)]
        limit: u32,
    },
    /// Pin a session's routing to one model or one provider.
    ///
    /// The pin is hard: every route the session's agents take, fallback
    /// included, stays within it, and a turn no route within it can serve
    /// ends blocked by policy rather than leaving it. It binds from the next
    /// route decision, a running turn's included.
    Pin {
        /// The session.
        session: SessionRef,

        /// A model, by the name `models.toml` gives it.
        #[arg(long, value_name = "NAME", required_unless_present = "provider")]
        model: Option<String>,

        /// A provider.
        #[arg(long, value_name = "PROVIDER", conflicts_with = "model")]
        provider: Option<ProviderArg>,
    },
    /// Remove a session's pin, so that it routes freely again.
    Unpin {
        /// The session.
        session: SessionRef,
    },
    /// Set the reasoning level a session's turns prefer, or return them to
    /// the host's default.
    ///
    /// A preference, not a requirement: a deployment that does not offer
    /// the level is asked for the nearest one it does, and each route
    /// decision records both. It binds from the next route decision, a
    /// running turn's included, and never changes which deployment is
    /// chosen. The host's default is `[turn] reasoning` in `config.toml`,
    /// medium unless it says otherwise.
    Reasoning {
        /// The session.
        session: SessionRef,

        /// off, minimal, low, medium, high, xhigh or max; or default, for
        /// the host's.
        #[arg(value_name = "LEVEL")]
        level: String,
    },
    /// Set how fast a session's calls are served, or return them to each
    /// deployment's own speed.
    ///
    /// The same model and the same answer, sooner and at more: `fast` is
    /// Anthropic's, OpenAI's and Google's faster service, at about twice the
    /// price, and `ultrafast` OpenAI's fastest, at three to six times it. A
    /// deployment that has no such speed serves at the one it has. It binds
    /// from the next call. `speed` in `models.toml` is a deployment's own.
    Speed {
        /// The session.
        session: SessionRef,

        /// standard, fast or ultrafast; or default, for each deployment's own.
        #[arg(value_name = "SPEED")]
        speed: String,
    },
    /// Call a session something, in every list of sessions.
    ///
    /// Its agent calls it something as it works; what you call it stands
    /// whatever its agent does after, until you call it something else or
    /// `--default` leaves it to its agent again. An ended session and an
    /// archived one may be named too.
    Title {
        /// The session.
        session: SessionRef,

        /// What to call it: a line, of up to a hundred characters.
        #[arg(value_name = "TITLE", required_unless_present = "default")]
        title: Option<String>,

        /// Take back what you called it.
        #[arg(long, conflicts_with = "title")]
        default: bool,
    },
    /// Show a session, its task, and its execution state.
    Show {
        /// The session.
        session: SessionRef,
    },
    // The basic shell.
    /// Watch a session and prompt it, through a daemon.
    ///
    /// Closing it leaves the session running, and reopening it hands back
    /// the position it left at, so the second run continues rather than
    /// starting blank.
    Attach {
        /// The session.
        session: SessionRef,

        /// Attach from the beginning of the session's history.
        #[arg(long)]
        from_start: bool,
    },
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum ModelCommand {
    /// Run the provider contract suite against a deployment, and record
    /// what it found on it.
    ///
    /// Each capability found is recorded as discovered, either way; one that
    /// passes every check of the suite is also recorded as verified, and a
    /// verification it no longer earns is withdrawn. A probe sends short
    /// test instructions, nothing of any session's, and obeys the routing
    /// policy the system and you set. What it records is read when a host
    /// next starts. Refused while a daemon serves this data directory.
    Probe {
        /// The deployment, by the name `models.toml` gives it.
        deployment: String,

        #[command(flatten)]
        run: RunArgs,
    },
    /// Sign in to ChatGPT, so deployments bound to the account use your
    /// ChatGPT plan rather than an API key.
    ///
    /// The host listens on 127.0.0.1, you sign in in your browser and allow
    /// the plan's use, and the account is kept in the host's state
    /// directory: its tokens in your keyring, or in a protected file where
    /// no keyring can be reached. Signing in again renews a signed-out
    /// account under the same registration.
    Login {
        /// The account's name, as `credentials.toml` names it.
        #[arg(long, default_value = accounts::DEFAULT_ACCOUNT)]
        account: String,
        /// Print the address to open, and open no browser.
        #[arg(long)]
        no_browser: bool,
        /// Where its tokens are kept.
        #[arg(long, value_enum, default_value = "keyring")]
        store: accounts::Store,
    },
    /// Sign out: end the account's session at ChatGPT and forget its tokens
    /// here, keeping its registration for a later sign-in.
    Logout {
        /// The account.
        #[arg(default_value = accounts::DEFAULT_ACCOUNT)]
        account: String,
    },
    /// The ChatGPT accounts kept here: who, whether the plan's use is
    /// allowed, and until when access lasts. Never a token.
    Accounts,
    /// The models an account's plan may use, by the name `models.toml`'s
    /// `provider_model` takes.
    Catalog {
        /// The account.
        #[arg(default_value = accounts::DEFAULT_ACCOUNT)]
        account: String,
    },
    /// Keep an account signed in on another machine: the credential record
    /// its sign-in wrote, kept with this host's own identity.
    Import {
        /// The record.
        file: PathBuf,
        /// The account's name here.
        #[arg(long, default_value = accounts::DEFAULT_ACCOUNT)]
        account: String,
        /// Where its tokens are kept.
        #[arg(long, value_enum, default_value = "keyring")]
        store: accounts::Store,
    },
    /// Store, remove and find a binding's API key.
    #[command(subcommand)]
    Key(keys::KeyCommand),
    /// Ask an endpoint what it serves, and draft models.toml entries for it.
    ///
    /// A deployment's endpoint is asked with its key; a compatible server's
    /// URL with none. A limit the endpoint did not report and the catalog of
    /// well-known models does not give is left out and marked required, and
    /// the host refuses the entry until it is filled. Printed, or offered to
    /// your models.toml with --write.
    Discover(setup::DiscoverArgs),
    /// Add one model and one deployment for it, drafted as `oath setup`
    /// drafts them: for a second deployment after setup.
    ///
    /// Leave out the provider or the model to be asked: the model is chosen
    /// by number or name from what the endpoint serves and the catalog of
    /// well-known models, each shown with the window and output limit its
    /// entry would be written with. The deployment's name, asked after the
    /// model, is the provider's own while no deployment has it, else the
    /// provider's and the model's joined by a hyphen, as `openai-gpt-6-luna`.
    /// A key you already gave for a deployment of the same provider at the
    /// same address is offered rather than asked for again: the new
    /// deployment's entry in credentials.toml reads the same keyring entry,
    /// and where no keyring can be reached a copy is kept in its own
    /// protected file. --credential names which, and --yes takes the one
    /// kept, refusing to choose between several. A ChatGPT plan uses the
    /// account already signed in. The changes are shown and asked about
    /// before anything is written; nothing is probed.
    Add(setup::AddArgs),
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
    session: Option<SessionRef>,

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
    // The CI drift check.
    /// Fail if the schemas on disk differ from what this build generates.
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
    // Before anything else: no core of this process, and nothing for the
    // system's coredump service.
    if let Err(why) = dumps::forbid() {
        eprintln!("oath: refused to start: {why}");
        return ExitCode::from(FAILURE);
    }
    // A reader that stops reading, as `head` does, ends the process quietly
    // with 141 rather than a panic's message.
    closed_output::end_quietly_when_closed();
    // Inside a sandbox, before its command: Landlock's step restricts
    // itself and becomes the command, whose words no option parser may
    // read, and whose descriptors it passes on as it found them. Nothing else
    // of the host runs.
    if std::env::args_os().nth(1).as_deref() == Some(oath_runtime::LANDLOCK_SUBCOMMAND.as_ref()) {
        let arguments: Vec<std::ffi::OsString> = std::env::args_os().collect();
        let status = oath_runtime::run_landlock_step(&arguments);
        return ExitCode::from(u8::try_from(status).unwrap_or(FAILURE));
    }
    // Outside every sandbox, and about to enter one's mounts to lay what fell off them again: one
    // thread, and nothing else of the host.
    if std::env::args_os().nth(1).as_deref() == Some(oath_runtime::COVERS_SUBCOMMAND.as_ref()) {
        let status = oath_runtime::run_covers_step(namespaces::owner);
        return ExitCode::from(u8::try_from(status).unwrap_or(FAILURE));
    }
    oath_runtime::covers_laid_by(oath_runtime::OWN_EXECUTABLE);
    // First, while there is one thread: nothing this process inherited open
    // may reach a process it starts, the sandbox's included.
    descriptors::close_inherited_on_exec();
    descriptors::hold_as_many_as_allowed();
    let cli = Cli::parse().finish().unwrap_or_else(|error| error.exit());
    // Inside a sandbox: no log, no data directory, nothing but the relay.
    if let Command::EgressForwarder { .. } = &cli.command {
        let arguments: Vec<std::ffi::OsString> = std::env::args_os().collect();
        let status = oath_runtime::run_egress_forwarder(&arguments);
        return ExitCode::from(u8::try_from(status).unwrap_or(FAILURE));
    }
    if let Command::ProgramTools = &cli.command {
        let status = oath_runtime::run_program_tools();
        return ExitCode::from(u8::try_from(status).unwrap_or(FAILURE));
    }
    if let Command::ProgramBrowser { given } = &cli.command {
        let status = oath_runtime::run_program_browser(given);
        return ExitCode::from(u8::try_from(status).unwrap_or(FAILURE));
    }
    if let Command::Look { file } = &cli.command {
        let (mut asked, mut answer) = (std::io::stdin().lock(), std::io::stdout().lock());
        return match oath_look::run(&mut asked, file, &mut answer) {
            Ok(()) => ExitCode::SUCCESS,
            Err(why) => {
                eprintln!("oath: the file could not be read: {why}");
                ExitCode::from(FAILURE)
            }
        };
    }
    // A command's log goes to standard error, never standard output, which
    // is its answer, or `oath acp`'s editor's protocol; a daemon's to its
    // own file, opened before anything else it does, and it does not start
    // without one.
    let daemon_log = if matches!(cli.command, Command::Daemon(DaemonCommand::Run { .. })) {
        match daemon_log::open(&cli) {
            Ok(log) => Some(log),
            Err(why) => {
                eprintln!("oath: refused to start: {why}");
                return ExitCode::from(FAILURE);
            }
        }
    } else {
        oath_telemetry::init_tracing_scrubbed(
            cli.log.as_deref().unwrap_or("warn"),
            Some(daemon_log::scrub()),
        );
        None
    };

    // Its own exit codes: 1 is a defect found, not a failure to look.
    if let Command::Doctor(args) = &cli.command {
        return ExitCode::from(doctor::run(&cli, args));
    }
    let outcome = run(&cli);
    if let Some(log) = &daemon_log {
        // A daemon's reason for stopping is its log's last line too.
        if let Err(error) = &outcome {
            tracing::error!(%error, "the daemon stopped");
        }
        log.flush_dropped();
    }
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Written to stderr rather than traced: a CLI failure is for the
            // person running it, not for the log pipeline.
            eprintln!("oath: {error}");
            // A command that runs a turn ends by the table a script reads; a
            // daemon that refuses its configuration ends with the table's code
            // for it, which the command it was started for carries; every other
            // keeps 1.
            let code = headless::error_code(&error);
            let refused_configuration =
                matches!(cli.command, Command::Daemon(DaemonCommand::Run { .. }))
                    && code == headless::CONFIGURATION;
            if runs_a_turn(&cli.command) || refused_configuration {
                ExitCode::from(code)
            } else {
                ExitCode::from(FAILURE)
            }
        }
    }
}

/// Whether `command` runs a turn, and so ends by [`headless::EXIT_CODES`].
const fn runs_a_turn(command: &Command) -> bool {
    matches!(
        command,
        Command::Session(
            SessionCommand::Prompt { .. }
                | SessionCommand::Resume { .. }
                | SessionCommand::Answer { .. }
        )
    )
}

fn run(cli: &Cli) -> Result<(), CliError> {
    // Resolved once: every session command needs to know whether it is a client
    // of a daemon or the host itself, and the two must not disagree within one
    // invocation. A command that needs a daemon and finds none starts one
    // here. Bare `oath` with nothing to serve it records and starts nothing.
    if let Command::Open(_) = &cli.command {
        open::refuse_unconfigured(cli)?;
    }
    let remote = daemon::route(cli)?;
    // Each identifier the person wrote short, or as `last`, named in full
    // before anything runs.
    reference::resolve_all(cli, &cli.command, remote.as_ref())?;
    match &cli.command {
        Command::Status => {
            let data = paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
            println!("data      {}", data.display());
            // A serving daemon is asked what changed since its start, which
            // it looks again to answer, and which sessions' tasks it held for
            // their person.
            let mut changes = None;
            let mut held_tasks = None;
            let mut proposed = None;
            let daemon = default_endpoint(cli).map_or_else(
                |error| format!("not running ({error})"),
                |endpoint| match block_on_multi(async move {
                    let (client, _events) =
                        Client::connect(&endpoint, "oath status", Vec::new()).await?;
                    let inspected = client
                        .call(oath_protocol::command::Request::ConfigInspect(
                            oath_protocol::command::ConfigInspectParams {},
                        ))
                        .await;
                    let listed = client
                        .call(oath_protocol::command::Request::SessionList(
                            held::every_session(),
                        ))
                        .await;
                    let waiting = client.call(proposals::those_waiting()).await;
                    client.close().await;
                    Ok((inspected, listed, waiting))
                }) {
                    Ok((inspected, listed, waiting)) => {
                        if let Ok(oath_protocol::command::Response::ConfigInspect(result)) =
                            inspected
                        {
                            changes = Some(result.files);
                        }
                        if let Ok(oath_protocol::command::Response::SessionList(result)) = listed {
                            held_tasks = Some(held::held(result.sessions));
                        }
                        if let Ok(oath_protocol::command::Response::SettingProposals(result)) =
                            waiting
                        {
                            proposed = Some(result.proposals.len());
                        }
                        "running".to_owned()
                    }
                    Err(error) => format!("not running ({error})"),
                },
            );
            println!("daemon    {daemon}");
            if let Some(log) = daemon_log::path(&data) {
                println!("log       {}", log.display());
            }
            // Each store's latest move of schema, and the copy kept from
            // before it.
            for line in backup::status_lines(&data) {
                println!("{line}");
            }
            // The host's live kernels.
            for line in python_packages::live_kernel_lines(&data, 10) {
                println!("{line}");
            }
            if let Some(files) = changes {
                configuration::print_changes(&files, daemon::daemon_replaced(&data));
            }
            // Each task a daemon held for its person, and why: the daemon's
            // answer, or the store's without one.
            let held_tasks = match held_tasks {
                Some(held_tasks) => held_tasks,
                None => held::from_store(cli)?,
            };
            for line in held::lines(&held_tasks) {
                println!("{line}");
            }
            let proposed = proposed.map_or_else(|| proposals::waiting_in_store(cli), Ok)?;
            if let Some(line) = proposals::status_line(proposed) {
                println!("{line}");
            }
            let harness =
                oath_runtime::harness::load(&oath_runtime::harness::HarnessDirectories::host());
            println!("harness   policy version {}", harness.policy.version);
            let eval = data.join(oath_runtime::eval::mining::EVAL_DIR);
            if eval.exists() {
                let exports = oath_runtime::eval::ExportDirectory::open(
                    &eval,
                    oath_runtime::eval::ExportPurpose::UserRequested,
                )?;
                println!(
                    "mining    {}",
                    exports.index().last_mining_run()?.map_or_else(
                        || "no pass yet".to_owned(),
                        |run| format!("last pass {}", run.completed_at.to_rfc3339())
                    )
                );
                let waiting = oath_runtime::eval::mining::waiting(&exports)?;
                if waiting > 0 {
                    println!("drafts    {waiting} wait for you: oath eval drafts list");
                } else {
                    println!("drafts    none waiting");
                }
            } else {
                println!("mining    no pass yet");
            }
            for line in accounts::status_lines() {
                println!("{line}");
            }
            Ok(())
        }
        Command::Version => {
            let protocol = oath_protocol::ProtocolVersion::CURRENT;
            println!("oath {}", env!("CARGO_PKG_VERSION"));
            // What was built, from what: `build.rs`.
            println!("commit {}", env!("OATH_BUILD_COMMIT"));
            println!("target {}", env!("OATH_BUILD_TARGET"));
            println!("profile {}", env!("OATH_BUILD_PROFILE"));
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

        // A read, from the daemon serving or the store, as `oath approval show`
        // reads one.
        Command::Instructions(InstructionsCommand::Show { path, folder }) => {
            // Sent canonical and absolute, as an acceptance's folder is.
            let root = std::fs::canonicalize(folder)
                .map_err(|source| CliError::Io {
                    what: folder.display().to_string(),
                    source,
                })?
                .display()
                .to_string();
            let shown = match &remote {
                Some(endpoint) => {
                    let request =
                        Request::InstructionsShow(oath_protocol::command::InstructionsShowParams {
                            root: root.clone(),
                            path: path.clone(),
                        });
                    match block_on_client(
                        endpoint,
                        |client| async move { client.call(request).await },
                    )? {
                        Response::InstructionsShow(result) => *result,
                        other => {
                            return Err(CliError::UnexpectedResponse {
                                method: other.method().as_str(),
                            });
                        }
                    }
                }
                None => {
                    let data_dir =
                        paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
                    let db = Arc::new(open_database(cli)?);
                    let clock: Arc<dyn oath_core::time::Clock> = Arc::new(SystemClock);
                    let artifacts = LocalCasArtifactStore::open(
                        paths::artifact_root(&data_dir),
                        Arc::clone(&db),
                        clock,
                    )
                    .map_err(CliError::Store)?;
                    oath_daemon::inspect::instruction(&db, &artifacts, &root, path)
                        .map_err(CliError::Daemon)?
                }
            };
            instructions::print_shown(&shown, &root);
            Ok(())
        }

        // A read, from the daemon serving or the store, as `oath session show`
        // reads each. With no answer, `resolve` prints each answer's reach
        // before one is chosen, from the same read.
        Command::Approval(
            shown @ (ApprovalCommand::Show { approval }
            | ApprovalCommand::Resolve {
                approval,
                answer: None,
            }),
        ) => {
            let approval_id = approval.id();
            let inspected = match &remote {
                Some(endpoint) => {
                    let response = block_on_client(endpoint, |client| async move {
                        client
                            .call(Request::ApprovalInspect(
                                oath_protocol::command::ApprovalInspectParams { approval_id },
                            ))
                            .await
                    })?;
                    match response {
                        Response::ApprovalInspect(result) => *result,
                        other => {
                            return Err(CliError::UnexpectedResponse {
                                method: other.method().as_str(),
                            });
                        }
                    }
                }
                None => {
                    let data_dir =
                        paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
                    let db = Arc::new(open_database(cli)?);
                    let clock: Arc<dyn oath_core::time::Clock> = Arc::new(SystemClock);
                    let artifacts = LocalCasArtifactStore::open(
                        paths::artifact_root(&data_dir),
                        Arc::clone(&db),
                        clock,
                    )
                    .map_err(CliError::Store)?;
                    let events = SqliteEventStore::new(
                        Arc::clone(&db),
                        Arc::new(oath_core::event::UpcasterRegistry::builtin()),
                    );
                    oath_daemon::inspect::approval(
                        &db,
                        &events,
                        &artifacts,
                        Some(&data_dir),
                        oath_core::principal::LOCAL_USER,
                        approval_id,
                    )
                    .map_err(CliError::Daemon)?
                }
            };
            if matches!(shown, ApprovalCommand::Resolve { .. }) {
                print_approval_reach(&inspected);
            } else {
                print_approval_whole(&inspected);
            }
            Ok(())
        }

        Command::Approval(_)
        | Command::Policy(_)
        | Command::Workspace(_)
        | Command::Instructions(_)
        | Command::Grant(_)
        | Command::Operation(OperationCommand::Resolve { .. })
        | Command::Session(
            SessionCommand::Pin { .. }
            | SessionCommand::Unpin { .. }
            | SessionCommand::Reasoning { .. }
            | SessionCommand::Speed { .. }
            | SessionCommand::Title { .. },
        ) => {
            let (request, reload) = authority_request(&cli.command)?;
            let response = match &remote {
                Some(endpoint) => {
                    block_on_client(endpoint, |client| async move { client.call(request).await })?
                }
                None => {
                    // In-process, as the local user: this process is that user,
                    // which is the identity the daemon reads off its socket.
                    // One answer for both paths, from one function.
                    refuse_if_a_daemon_is_serving(cli)?;
                    let db = Arc::new(open_database(cli)?);
                    let clock: Arc<dyn oath_core::time::Clock> = Arc::new(SystemClock);
                    let writer =
                        Arc::new(EventWriter::new(Arc::clone(&db), Arc::clone(&clock), 16));
                    let mut authority = oath_runtime::host_commands::HostAuthority::new(
                        Arc::clone(&db),
                        Arc::clone(&writer),
                        Arc::clone(&clock),
                    )
                    // The level a session returned to the default is told it
                    // prefers, `[turn] reasoning`.
                    .with_default_reasoning(Some(config_in_effect().settings.turn.reasoning));
                    if let Some(dir) = reload {
                        authority = authority
                            .reloading(dir, oath_runtime::policy_files::PolicyDirectories::host())
                            .reloading_extensions(
                                oath_runtime::extensions::ExtensionHost::unloaded(
                                    db,
                                    writer,
                                    clock,
                                    oath_runtime::extensions::ExtensionDirectories::host(),
                                ),
                            );
                    }
                    oath_daemon::answer_authority_request(
                        &authority,
                        Some(oath_core::principal::LOCAL_USER),
                        // The client is this command, by the name it gives
                        // the daemon when it goes through one.
                        Some("oath".to_owned()),
                        request,
                    )?
                }
            };
            print_authority_response(&response);
            Ok(())
        }

        Command::Session(SessionCommand::Close { session, .. }) if remote.is_some() => {
            let endpoint = remote.clone().expect("guarded above");
            let session_id = session.id();
            let response = block_on_client(&endpoint, |client| async move {
                client
                    .call(Request::SessionClose(
                        oath_protocol::command::SessionCloseParams { session_id },
                    ))
                    .await
            })?;
            if let Response::SessionClose(result) = response {
                print_closed(result.episode_id);
            }
            Ok(())
        }

        Command::Session(SessionCommand::Close { session, run }) => {
            refuse_if_a_daemon_is_serving(cli)?;
            let runtime = build_runtime(cli, run)?;
            let closed = run_then_shut_down(
                &runtime,
                runtime.close(
                    oath_core::principal::LOCAL_USER,
                    session.id(),
                    Cancellation::new(),
                ),
            )?;
            print_closed(closed.and_then(|c| c.episode_id));
            Ok(())
        }

        Command::Session(
            SessionCommand::Pause { session, .. }
            | SessionCommand::Archive { session, .. }
            | SessionCommand::Unarchive { session, .. },
        ) if remote.is_some() => {
            // The person's acts on their own session, through the daemon that
            // hosts it.
            let endpoint = remote.clone().expect("guarded above");
            let session_id = session.id();
            let request = match &cli.command {
                Command::Session(SessionCommand::Pause { .. }) => {
                    Request::SessionPause(oath_protocol::command::SessionPauseParams { session_id })
                }
                Command::Session(SessionCommand::Archive { .. }) => {
                    Request::SessionArchive(oath_protocol::command::SessionArchiveParams {
                        session_id,
                    })
                }
                _ => Request::SessionUnarchive(oath_protocol::command::SessionUnarchiveParams {
                    session_id,
                }),
            };
            let response =
                block_on_client(
                    &endpoint,
                    |client| async move { client.call(request).await },
                )?;
            print_lifecycle(&response, session_id);
            Ok(())
        }

        Command::Session(SessionCommand::Pause { session, run }) => {
            refuse_if_a_daemon_is_serving(cli)?;
            let runtime = build_runtime(cli, run)?;
            runtime.pause(oath_core::principal::LOCAL_USER, session.id())?;
            print_lifecycle(
                &Response::SessionPause(oath_protocol::command::SessionPauseResult {
                    status: oath_core::session::SessionStatus::Paused.into(),
                }),
                session.id(),
            );
            Ok(())
        }

        Command::Session(SessionCommand::Archive { session, run }) => {
            refuse_if_a_daemon_is_serving(cli)?;
            let runtime = build_runtime(cli, run)?;
            let archived = run_then_shut_down(
                &runtime,
                runtime.archive(
                    oath_core::principal::LOCAL_USER,
                    session.id(),
                    Cancellation::new(),
                ),
            )?;
            print_lifecycle(
                &Response::SessionArchive(oath_protocol::command::SessionArchiveResult {
                    archived_from: archived.archived_from.into(),
                    episode_id: archived.consolidation.and_then(|c| c.episode_id),
                }),
                session.id(),
            );
            Ok(())
        }

        Command::Session(SessionCommand::Unarchive { session, run }) => {
            refuse_if_a_daemon_is_serving(cli)?;
            let runtime = build_runtime(cli, run)?;
            let restored = runtime.unarchive(oath_core::principal::LOCAL_USER, session.id())?;
            print_lifecycle(
                &Response::SessionUnarchive(oath_protocol::command::SessionUnarchiveResult {
                    status: restored.into(),
                }),
                session.id(),
            );
            Ok(())
        }

        Command::Session(SessionCommand::Fork { session, .. }) if remote.is_some() => {
            // The person's act on their own session, through the daemon that
            // hosts it.
            let endpoint = remote.clone().expect("guarded above");
            let session_id = session.id();
            let response = block_on_client(&endpoint, |client| async move {
                client
                    .call(Request::SessionFork(
                        oath_protocol::command::SessionForkParams { session_id },
                    ))
                    .await
            })?;
            if let Response::SessionFork(forked) = response {
                print_forked(
                    forked.session.session_id,
                    session_id,
                    forked.fork_cursor,
                    forked.root_task.task_id,
                );
            }
            Ok(())
        }

        Command::Session(SessionCommand::Fork { session, run }) => {
            refuse_if_a_daemon_is_serving(cli)?;
            let runtime = build_runtime(cli, run)?;
            let forked = runtime.fork(oath_core::principal::LOCAL_USER, session.id())?;
            print_forked(
                forked.session_id,
                forked.forked_from,
                oath_protocol::cursor::EventCursor::from_global_seq(forked.fork_cursor.global_seq),
                forked.task_id,
            );
            Ok(())
        }

        Command::Session(SessionCommand::RestorePoints { session, run }) => {
            undo::restore_points(cli, remote.as_ref(), session.id(), run)
        }

        Command::Session(SessionCommand::Undo {
            session,
            turn,
            before,
            overwrite,
            include,
            leave,
            diff,
            plan,
            yes,
            run,
        }) => undo::undo(
            cli,
            remote.as_ref(),
            &undo::Asked {
                session: session.id(),
                target: match (turn, before) {
                    (Some(turn), _) => Some(oath_protocol::dto::UndoTarget::Turn(*turn)),
                    (None, Some(turn)) => Some(oath_protocol::dto::UndoTarget::Before(*turn)),
                    (None, None) => None,
                },
                overwrite: overwrite.clone(),
                include: include.clone(),
                leave: leave.clone(),
                diff: *diff,
                plan: plan.clone(),
                yes: *yes,
            },
            run,
        ),

        Command::Session(SessionCommand::Redo {
            session,
            restore,
            plan,
            yes,
            run,
        }) => undo::redo(
            cli,
            remote.as_ref(),
            session.id(),
            *restore,
            plan.clone(),
            *yes,
            run,
        ),

        Command::Session(SessionCommand::Delete { session, yes, .. }) if remote.is_some() => {
            // The person's act on their own session, through the daemon that
            // hosts it: without `--yes` the daemon says what would go and
            // removes nothing.
            let endpoint = remote.clone().expect("guarded above");
            let (session_id, confirm) = (session.id(), *yes);
            let response = block_on_client(&endpoint, |client| async move {
                client
                    .call(Request::SessionDelete(
                        oath_protocol::command::SessionDeleteParams {
                            session_id,
                            confirm,
                        },
                    ))
                    .await
            })?;
            if let Response::SessionDelete(result) = response {
                print_deleted(&result);
                if !result.deleted {
                    return Err(CliError::Runtime(oath_runtime::RuntimeError::Refused(
                        confirm_deletion(session_id),
                    )));
                }
            }
            Ok(())
        }

        Command::Session(SessionCommand::Delete { session, yes, run }) => {
            refuse_if_a_daemon_is_serving(cli)?;
            let runtime = build_runtime(cli, run)?;
            let deleted = run_then_shut_down(
                &runtime,
                runtime.delete(
                    oath_core::principal::LOCAL_USER,
                    session.id(),
                    *yes,
                    Cancellation::new(),
                ),
            )?;
            let result = oath_protocol::command::SessionDeleteResult {
                session_id: deleted.session_id,
                deleted: deleted.deleted,
                removed: deleted.report.removed.into(),
                kept: deleted.report.kept.into(),
                beyond_recall: deleted.report.beyond_recall.into(),
                evaluation: deleted.evaluation.map(Into::into),
            };
            print_deleted(&result);
            if !result.deleted {
                return Err(CliError::Runtime(oath_runtime::RuntimeError::Refused(
                    confirm_deletion(session.id()),
                )));
            }
            Ok(())
        }

        Command::Session(SessionCommand::Answer {
            session,
            question,
            answer,
            attached,
            output,
            ..
        }) if remote.is_some() => {
            // The person's answer, through the daemon that hosts the session,
            // which resumes the turn that waits on it; the turn is followed to
            // its end, as a prompt's is.
            let endpoint = remote.clone().expect("guarded above");
            block_on_multi(async move {
                let attachments = attached.through(&endpoint, session.id()).await?;
                headless::answer(headless::Answering {
                    endpoint,
                    session: session.id(),
                    question: *question,
                    answer: answer.clone(),
                    attachments,
                    output: *output,
                })
                .await
            })
        }

        Command::Session(SessionCommand::Answer {
            session,
            question,
            answer,
            decline: _,
            attached,
            output,
            run,
        }) => {
            // This process resumes the turn, so it needs a model, as a resume
            // does.
            required_model(run)?;
            refuse_if_a_daemon_is_serving(cli)?;
            // A headless command's turn is one no person is known to watch.
            let runtime =
                build_runtime(cli, run)?.admitting_as(oath_core::session::TurnIntent::Unattended);
            let db = open_database(cli)?;
            let asked = oath_store::repository::person_question::get(
                &db.reader().map_err(CliError::Store)?,
                *question,
            )
            .map_err(CliError::Store)?
            .filter(|asked| asked.session_id == session.id())
            .ok_or(CliError::NotFound {
                entity: "question of this session",
                id: question.to_string(),
            })?;
            let attachments = block_on_multi(attached.here(&runtime, session.id()))?;
            let by = oath_core::principal::LOCAL_USER;
            match answer {
                Some(answer) => runtime.answer_question_giving(by, asked.id, answer, attachments),
                None => runtime.decline_question(by, asked.id),
            }
            .map_err(CliError::Runtime)?;
            let paused = oath_store::repository::session::get(
                &db.reader().map_err(CliError::Store)?,
                session.id(),
            )
            .map_err(CliError::Store)?
            .is_some_and(|record| record.status == oath_core::session::SessionStatus::Paused);
            if paused {
                // Its turn still waits, on the pause: `6` under `--no-wait`,
                // as a turn that comes to wait on its person ends in process.
                return headless::answered_while_paused(session.id(), *output);
            }
            let mut telling = telling(cli, session.id(), *output)?;
            let outcome = run_turn_telling(cli, &runtime, &mut telling, |cancellation| {
                SessionRuntime::resume(&runtime, session.id(), cancellation)
            })?;
            report_turn(&outcome, session.id(), cli, *output, &mut telling)
        }

        Command::Session(SessionCommand::List {
            archived,
            all,
            limit,
        }) => {
            // Through the daemon serving or from the store, by the one
            // listing both give: in a folder with sessions, that folder's, said
            // so, unless every folder's is asked for.
            let every = oath_protocol::command::SessionListParams {
                limit: Some(*limit),
                archived: *archived,
                ..oath_protocol::command::SessionListParams::default()
            };
            let (mut sessions, mut more) = (Vec::new(), false);
            let mut filtered = None;
            if !*all && let Some(folder) = reference::current_folder() {
                (sessions, more) = reference::list_some(
                    cli,
                    remote.as_ref(),
                    oath_protocol::command::SessionListParams {
                        workspace: Some(folder.clone()),
                        ..every.clone()
                    },
                )?;
                if !sessions.is_empty() {
                    filtered = Some(folder);
                }
            }
            if filtered.is_none() {
                (sessions, more) = reference::list_some(cli, remote.as_ref(), every)?;
            }
            if let Some(folder) = &filtered {
                println!(
                    "in {}; `--all` for every folder",
                    oath_core::text::reveal(folder)
                );
            }
            if sessions.is_empty() {
                println!("no sessions");
            }
            for session in &sessions {
                println!("{}", oath_tui::render::session_line(session));
            }
            if more {
                println!("and more: `--limit {}`", limit.saturating_mul(2).max(100));
            }
            Ok(())
        }

        Command::Memory(MemoryCommand::Consolidate { session, run }) => {
            let response = match &remote {
                Some(endpoint) => {
                    let session_id = session.id();
                    block_on_client(endpoint, |client| async move {
                        client
                            .call(Request::MemoryConsolidate(
                                oath_protocol::command::MemoryConsolidateParams { session_id },
                            ))
                            .await
                    })?
                }
                None => {
                    refuse_if_a_daemon_is_serving(cli)?;
                    let runtime = build_runtime(cli, run)?;
                    let done = run_then_shut_down(
                        &runtime,
                        runtime.consolidate(session.id(), Cancellation::new(), true),
                    )?;
                    Response::MemoryConsolidate(oath_protocol::command::MemoryConsolidateResult {
                        consolidated: done.is_some(),
                        episode_id: done.as_ref().and_then(|d| d.episode_id),
                        proposals_decided: done.as_ref().map_or(0, |d| d.proposals_decided),
                        duplicates_merged: done.as_ref().map_or(0, |d| d.duplicates_merged),
                        memories_expired: done.as_ref().map_or(0, |d| d.memories_expired),
                    })
                }
            };
            print_memory_response(&response);
            Ok(())
        }

        Command::Memory(MemoryCommand::InstallEmbedder) => {
            let data_dir =
                paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
            let model = oath_runtime::embedding::PINNED_MODEL;
            if oath_runtime::embedding::local_model_installed(&data_dir).is_none() {
                eprintln!(
                    "downloading {} at {} and checking each file's digest",
                    model.name,
                    &model.revision[..12]
                );
            }
            let dir = block_on_multi(async move {
                oath_runtime::embedding::install_local_model(&data_dir)
                    .await
                    .map_err(|e| {
                        CliError::Runtime(oath_runtime::RuntimeError::Configuration(e.to_string()))
                    })
            })?;
            println!("model     {}", model.name);
            println!("revision  {}", model.revision);
            println!("path      {}", dir.display());
            Ok(())
        }

        Command::Memory(MemoryCommand::Reindex { run }) => {
            refuse_if_a_daemon_is_serving(cli)?;
            let runtime = build_runtime(cli, run)?;
            let memory = runtime
                .memory()
                .expect("the in-process runtime keeps memory");
            match memory.rebuild_index().map_err(CliError::Runtime)? {
                Some((space, vectors)) => println!("rebuilt {space}: {vectors} vectors"),
                None => println!(
                    "no embedding source is configured; pass --embedding-endpoint or --local-embedder"
                ),
            }
            Ok(())
        }

        Command::Memory(MemoryCommand::List {
            scope,
            kind,
            veracity,
            currency,
            pinned,
            unpinned,
            limit,
            after,
        }) => {
            use oath_protocol::dto::{MemoryCurrency, MemoryScopeKind, MemoryVeracity};
            let request = Request::MemoryInspect(oath_protocol::command::MemoryInspectParams {
                memory_id: None,
                scope: scope.map(|scope| match scope {
                    ScopeKindArg::Global => MemoryScopeKind::Global,
                    ScopeKindArg::User => MemoryScopeKind::User,
                    ScopeKindArg::Project => MemoryScopeKind::Project,
                    ScopeKindArg::Task => MemoryScopeKind::Task,
                    ScopeKindArg::Session => MemoryScopeKind::Session,
                }),
                kind: kind.map(Into::into),
                veracity: veracity.map(|veracity| match veracity {
                    VeracityArg::Unverified => MemoryVeracity::Unverified,
                    VeracityArg::Verified => MemoryVeracity::Verified,
                    VeracityArg::Retracted => MemoryVeracity::Retracted,
                }),
                currency: currency.map(|currency| match currency {
                    CurrencyArg::Active => MemoryCurrency::Active,
                    CurrencyArg::Superseded => MemoryCurrency::Superseded,
                    CurrencyArg::Expired => MemoryCurrency::Expired,
                }),
                pinned: if *pinned {
                    Some(true)
                } else if *unpinned {
                    Some(false)
                } else {
                    None
                },
                limit: *limit,
                after: *after,
            });
            print_inspection(&inspect(cli, &remote, request)?, None);
            Ok(())
        }

        Command::Memory(MemoryCommand::Show { memory }) => {
            let request = Request::MemoryInspect(oath_protocol::command::MemoryInspectParams {
                memory_id: Some(*memory),
                ..Default::default()
            });
            print_inspection(&inspect(cli, &remote, request)?, None);
            Ok(())
        }

        Command::Changeset(ChangesetCommand::Show { session, changeset }) => {
            let request =
                Request::ChangesetInspect(oath_protocol::command::ChangesetInspectParams {
                    session_id: session.id(),
                    changeset_id: *changeset,
                });
            print_inspection(&inspect(cli, &remote, request)?, None);
            Ok(())
        }

        Command::Changeset(ChangesetCommand::Publish {
            session,
            changeset,
            run,
        }) => {
            let (session_id, changeset_id) = (session.id(), *changeset);
            let conflicts = match &remote {
                Some(endpoint) => {
                    match block_on_client(endpoint, |client| async move {
                        client
                            .call(Request::ChangesetPublish(
                                oath_protocol::command::ChangesetPublishParams {
                                    session_id,
                                    changeset_id,
                                },
                            ))
                            .await
                    })? {
                        Response::ChangesetPublish(result) => {
                            // Said once the daemon answers, since it waited
                            // there.
                            if result.waited {
                                println!("{PUBLISH_WAITED}");
                            }
                            result.conflicts
                        }
                        other => {
                            return Err(CliError::UnexpectedResponse {
                                method: other.method().as_str(),
                            });
                        }
                    }
                }
                None => {
                    refuse_if_a_daemon_is_serving(cli)?;
                    let runtime = build_runtime(cli, run)?;
                    // No other host scans the folder while this one holds
                    // the host lock, and this host's start took and let go
                    // every folder's locks before it got here, so a
                    // publish in process never waits behind a scan: only
                    // a daemon's says so.
                    match block_on(runtime.publish_changeset(
                        oath_core::principal::LOCAL_USER,
                        session_id,
                        changeset_id,
                    ))? {
                        oath_runtime::ChangesetPublication::Published => Vec::new(),
                        oath_runtime::ChangesetPublication::Conflicted(paths) => paths,
                    }
                }
            };
            if conflicts.is_empty() {
                println!("PUBLISHED: change set {changeset_id}");
            } else {
                println!(
                    "CONFLICTED: change set {changeset_id}; the workspace changed under it at {}",
                    conflicts
                        .iter()
                        .map(|path| oath_core::text::reveal(path).into_owned())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            Ok(())
        }

        Command::Changeset(ChangesetCommand::Reject {
            session,
            changeset,
            reason,
            run,
        }) => {
            let (session_id, changeset_id) = (session.id(), *changeset);
            match &remote {
                Some(endpoint) => {
                    let reason = reason.clone();
                    match block_on_client(endpoint, |client| async move {
                        client
                            .call(Request::ChangesetReject(
                                oath_protocol::command::ChangesetRejectParams {
                                    session_id,
                                    changeset_id,
                                    reason,
                                },
                            ))
                            .await
                    })? {
                        Response::ChangesetReject => {}
                        other => {
                            return Err(CliError::UnexpectedResponse {
                                method: other.method().as_str(),
                            });
                        }
                    }
                }
                None => {
                    refuse_if_a_daemon_is_serving(cli)?;
                    let runtime = build_runtime(cli, run)?;
                    block_on(runtime.reject_changeset(
                        oath_core::principal::LOCAL_USER,
                        session_id,
                        changeset_id,
                        reason.as_deref().unwrap_or("rejected by the person"),
                    ))?;
                }
            }
            println!("REJECTED: change set {changeset_id}");
            Ok(())
        }

        Command::Agent(command) => agents::run(cli, &remote, command),
        Command::Browser(args) => browser::run(remote.as_ref(), args),
        Command::Process(command) => kept::run(remote.as_ref(), command),

        Command::Context(command) => {
            let (target, why) = match command {
                ContextCommand::Show { target } => (target, ContextView::Show),
                ContextCommand::Why { source, target } => (target, ContextView::Why(source)),
                ContextCommand::Budget { target } => (target, ContextView::Budget),
            };
            print_inspection(&inspect(cli, &remote, target.request())?, Some(why));
            Ok(())
        }

        Command::Memory(command) => {
            let request = memory_request(command)?;
            let response = match &remote {
                Some(endpoint) => {
                    block_on_client(endpoint, |client| async move { client.call(request).await })?
                }
                None => {
                    // In-process, as the local user, by the function the
                    // daemon answers.
                    refuse_if_a_daemon_is_serving(cli)?;
                    let data_dir =
                        paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
                    let db = Arc::new(open_database(cli)?);
                    let clock: Arc<dyn oath_core::time::Clock> = Arc::new(SystemClock);
                    let writer =
                        Arc::new(EventWriter::new(Arc::clone(&db), Arc::clone(&clock), 16));
                    let artifacts = Arc::new(
                        LocalCasArtifactStore::open(
                            paths::artifact_root(&data_dir),
                            Arc::clone(&db),
                            Arc::clone(&clock),
                        )
                        .map_err(CliError::Store)?,
                    );
                    let mut memory =
                        oath_runtime::memory::MemoryHost::new(db, writer, artifacts, clock);
                    let embedding = match command {
                        MemoryCommand::Remember { embedding, .. }
                        | MemoryCommand::Correct { embedding, .. }
                        | MemoryCommand::Answer { embedding, .. } => {
                            embedding_config(embedding, &data_dir)?
                        }
                        _ => None,
                    };
                    if let Some(source) = embedding {
                        memory = memory.with_embedder(
                            oath_runtime::memory::embedder_for(&source)
                                .map_err(CliError::Runtime)?,
                        );
                    }
                    // No recovery here: it is a host's to run when it starts,
                    // and racing a live in-process host's own records would
                    // duplicate them (found).
                    oath_daemon::answer_memory_request(
                        &memory,
                        Some(oath_core::principal::LOCAL_USER),
                        request,
                    )?
                }
            };
            print_memory_response(&response);
            Ok(())
        }

        Command::Python(PythonCommand::Install) => {
            let data_dir =
                paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
            if oath_runtime::python::installed(&data_dir).is_none() {
                eprintln!(
                    "installing CPython {} and the kernel's packages with uv",
                    oath_runtime::python::PYTHON_VERSION
                );
            }
            let runtime = oath_runtime::python::install(&data_dir).map_err(CliError::Runtime)?;
            print_python(&runtime);
            Ok(())
        }

        // A person's act at their terminal, in this process, whatever
        // --daemon says.
        Command::Extension(ExtensionCommand::Login {
            integration,
            no_browser,
            store,
            decline,
            session,
        }) => {
            if *decline {
                mcp_accounts::decline(cli, integration, session.as_ref().map(SessionRef::id))
            } else {
                mcp_accounts::login(cli, integration, *no_browser, *store)
            }
        }
        Command::Extension(ExtensionCommand::Logout { integration }) => {
            mcp_accounts::logout(cli, integration)
        }

        Command::Extension(ExtensionCommand::Install { path }) => {
            let data_dir =
                paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
            let db = open_database(cli)?;
            let clock = SystemClock;
            let writer = EventWriter::new(Arc::new(db), Arc::new(SystemClock), 64);
            let db = writer.database();
            eprintln!("installing the skill and its requirements with uv");
            let installed = oath_runtime::extensions::install_extension(
                db,
                &writer,
                &clock,
                &data_dir,
                &oath_runtime::extensions::ExtensionDirectories::host(),
                path,
                oath_core::principal::LOCAL_USER,
            )
            .map_err(CliError::Runtime)?;
            let identity = &installed.extension.identity;
            println!("extension {}", installed.extension.id);
            println!(
                "skill     {}/{} {}",
                oath_core::text::reveal(&identity.publisher),
                oath_core::text::reveal(&identity.name),
                oath_core::text::reveal(&identity.version)
            );
            // What its `SKILL.md` holds that no person can see, named before
            // anyone enables it.
            let invisible = std::fs::read(path.join("SKILL.md"))
                .map(|bytes| oath_core::text::invisible_in(&String::from_utf8_lossy(&bytes)))
                .unwrap_or_default();
            if !invisible.is_empty() {
                println!(
                    "holds     characters you cannot see: {}; they never reach a model",
                    oath_core::text::code_points(&invisible)
                );
            }
            println!("digest    {}", identity.digest);
            println!("source    {:?}", installed.extension.source);
            if !installed.newly {
                println!("unchanged: this version was installed already");
            }
            if installed.extension.source == oath_core::extension::ExtensionSource::Project
                && installed.extension.status != oath_core::extension::ExtensionStatus::Enabled
            {
                println!("a project's skill takes part once a person enables it");
            }
            // What its runner's launch declares, resolved, shown as it is
            // installed: each invocation asks for it.
            if !installed.declared.is_empty() {
                let reach = oath_runtime::extensions::resolve_declared(db, &installed.declared)
                    .map_err(CliError::Runtime)?;
                print_declared(&oath_daemon::server::declared_entry(reach), "");
            }
            // What a plugin asks for, shown before a person enables it.
            if let Some(plugin) = &installed.plugin {
                for declared in &plugin.interfaces {
                    println!(
                        "interface {:?} at versions {:?}",
                        declared.interface, declared.versions
                    );
                }
                match &plugin.launch {
                    oath_runtime::extensions::PluginLaunch::Program { path, args } => {
                        println!("launch    {path} {}", args.join(" "));
                    }
                    oath_runtime::extensions::PluginLaunch::Python { module } => {
                        println!("launch    python {module}");
                    }
                }
                println!(
                    "asks to see the trace at {:?}; it runs, in a sandbox with no network, \
                     only once you enable it with `oath extension enable {} --digest {}`",
                    plugin.requested_visibility, installed.extension.id, identity.digest
                );
            }
            Ok(())
        }

        // An integration's held-back tools, listed and accepted: the
        // integration found by its name in the listing, through the daemon or
        // in this process, as every extension command is.
        Command::Extension(ExtensionCommand::Servers { forget, folder }) => {
            editor_servers(cli, forget.as_deref(), folder.as_deref())
        }
        Command::Extension(ExtensionCommand::Tools {
            action,
            integration,
        }) => {
            let call = |request: Request| -> Result<Response, CliError> {
                match &remote {
                    Some(endpoint) => {
                        block_on_client(
                            endpoint,
                            |client| async move { client.call(request).await },
                        )
                    }
                    None => {
                        refuse_if_a_daemon_is_serving(cli)?;
                        let host = local_extensions(cli)?;
                        Ok(oath_daemon::answer_extension_request(
                            &host,
                            Some(oath_core::principal::LOCAL_USER),
                            request,
                        )?)
                    }
                }
            };
            let name = match action {
                Some(ToolsAction::Accept { integration, .. }) => integration.clone(),
                None => integration.clone().unwrap_or_default(),
            };
            let Response::ExtensionList(listed) = call(Request::ExtensionList(
                oath_protocol::command::ExtensionListParams {},
            ))?
            else {
                return Err(CliError::Usage(
                    "the host answered the listing with something else".into(),
                ));
            };
            let entry = integration_entry(&listed.extensions, &name)?;
            match action {
                None => print_held_back(entry),
                Some(ToolsAction::Accept { tool, digest, .. }) => {
                    let response = call(Request::IntegrationToolsAccept(
                        oath_protocol::command::IntegrationToolsAcceptParams {
                            integration_id: entry.extension_id,
                            tool: tool.clone(),
                            digest: digest.clone(),
                        },
                    ))?;
                    if let Response::IntegrationToolsAccept(result) = response {
                        print_tools_accepted(&result);
                    }
                }
            }
            Ok(())
        }

        Command::Extension(command) => {
            let request = match command {
                ExtensionCommand::List => {
                    Request::ExtensionList(oath_protocol::command::ExtensionListParams {})
                }
                ExtensionCommand::Enable {
                    extension,
                    digest,
                    visibility,
                    reach,
                } => Request::ExtensionEnable(oath_protocol::command::ExtensionEnableParams {
                    reach: reach.given(),
                    extension_id: *extension,
                    digest: digest.clone(),
                    visibility: visibility.map(Into::into),
                }),
                ExtensionCommand::Disable { extension } => {
                    Request::ExtensionDisable(oath_protocol::command::ExtensionDisableParams {
                        extension_id: *extension,
                    })
                }
                ExtensionCommand::Fetch { extension } => {
                    Request::ExtensionFetchCard(oath_protocol::command::ExtensionFetchCardParams {
                        extension_id: *extension,
                    })
                }
                ExtensionCommand::Install { .. }
                | ExtensionCommand::Servers { .. }
                | ExtensionCommand::Login { .. }
                | ExtensionCommand::Logout { .. }
                | ExtensionCommand::Tools { .. } => unreachable!("answered above"),
            };
            let response = extension_answer(cli, &remote, request)?;
            print_extension_response(&response);
            Ok(())
        }

        Command::Python(PythonCommand::Restart { session, clean, .. }) if remote.is_some() => {
            // The person's act on their own session's kernel, through the
            // daemon that runs it, answered at once.
            let endpoint = remote.clone().expect("guarded above");
            let session_id = session.id();
            let clean = *clean;
            let response = block_on_client(&endpoint, |client| async move {
                client
                    .call(Request::KernelRestart(
                        oath_protocol::command::KernelRestartParams { session_id, clean },
                    ))
                    .await
            })?;
            if let Response::KernelRestart(result) = response {
                print_kernel_restart(&result, clean);
            }
            Ok(())
        }

        Command::Python(PythonCommand::Restart {
            session,
            clean,
            run,
        }) => {
            // In process, as the local user, by the runtime's one function.
            // No kernel runs here, since each command's ends with it, so a
            // clean restart is what does something: it sets the saved
            // namespace aside for the next command's kernel.
            refuse_if_a_daemon_is_serving(cli)?;
            let runtime = build_runtime(cli, run)?;
            let restarted = run_then_shut_down(
                &runtime,
                runtime.restart_kernel(oath_core::principal::LOCAL_USER, session.id(), *clean),
            )?;
            print_kernel_restart(&oath_daemon::restart_result(&restarted), *clean);
            Ok(())
        }

        // A person's act at their terminal, in this process, whatever
        // --daemon says: no client method carries it.
        Command::Python(PythonCommand::Add {
            requirements,
            files,
            workspace,
            wheels,
        }) => python_packages::add(cli, requirements, files, workspace, wheels.as_deref()),
        Command::Python(PythonCommand::Remove {
            packages,
            workspace,
            wheels,
        }) => python_packages::remove(cli, packages, workspace, wheels.as_deref()),
        Command::Python(PythonCommand::Packages { workspace }) => {
            python_packages::packages(cli, workspace)
        }

        Command::Python(PythonCommand::Status) => {
            let data_dir =
                paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
            match oath_runtime::python::installed(&data_dir) {
                Some(runtime) => print_python(&runtime),
                None => println!(
                    "not installed: run `oath python install` (CPython {})",
                    oath_runtime::python::PYTHON_VERSION
                ),
            }
            Ok(())
        }

        Command::Store(StoreCommand::Init) => {
            let db = open_database(cli)?;
            println!("{}", db.path().display());
            println!("schema {}", db.schema_version().map_err(CliError::Store)?);
            Ok(())
        }

        Command::Session(SessionCommand::New { objective, run }) if remote.is_some() => {
            let endpoint = remote.clone().expect("guarded above");
            // The folder it names: a session through the daemon works where
            // the person said, and in the daemon's own folder when they
            // named none, as it did with `--daemon`.
            let folder = run
                .workspace
                .as_deref()
                .map(|workspace| {
                    std::path::absolute(workspace)
                        .map(|folder| folder.display().to_string())
                        .map_err(|source| CliError::Io {
                            what: workspace.display().to_string(),
                            source,
                        })
                })
                .transpose()?;
            let created = block_on_client(&endpoint, |client| async move {
                client
                    .call(Request::SessionCreate(SessionCreateParams {
                        // No principal is named: this client has none to name,
                        // and the host mints one rather than letting a request
                        // choose the subject its work runs.
                        principal_id: None,
                        objective: objective.clone(),
                        workspace: folder,
                    }))
                    .await
            })?;
            if let Response::SessionCreate(result) = created {
                println!("{}", result.session.session_id);
            }
            Ok(())
        }

        Command::Session(SessionCommand::Prompt {
            session,
            instruction,
            mcp_prompt,
            args,
            attached,
            output,
            detach,
            run,
        }) if remote.is_some() => {
            let endpoint = remote.clone().expect("guarded above");
            // Authority is the daemon's to decide and to print: it is the
            // process that will hold the grants. `--allow` and `--workspace`
            // configure a daemon at `daemon run`, not one command at a time.
            let _ = run;
            let invoked = invoked_prompt(mcp_prompt.as_deref(), args)?;
            let text = headless::prompt_text(instruction.as_deref(), invoked.is_some())?;
            // It waits for the turn's end and exits by the table, or with
            // `--detach` returns once the prompt is recorded.
            block_on_multi(async move {
                let attachments = attached.through(&endpoint, session.id()).await?;
                headless::watch(headless::Watch {
                    endpoint,
                    session: session.id(),
                    request: Request::SessionPrompt(SessionPromptParams {
                        session_id: session.id(),
                        text,
                        attachments,
                        integration_prompt: invoked,
                        // No person is known to watch a headless command's turn.
                        intent: Some(oath_protocol::dto::TurnIntent::Unattended),
                    }),
                    output: *output,
                    detach: *detach,
                    continues: false,
                })
                .await
            })
        }

        Command::Session(SessionCommand::Say {
            session,
            words,
            now,
            attached,
            run,
        }) => {
            let text = headless::prompt_text(words.as_deref(), false)?;
            let (session_id, now) = (session.id(), *now);
            let (said_to, waits) = if let Some(endpoint) = remote.clone() {
                let attachments = block_on_multi(attached.through(&endpoint, session_id))?;
                let said = block_on_client(&endpoint, |client| async move {
                    client
                        .call(Request::SessionSay(SessionSayParams {
                            session_id,
                            text,
                            attachments,
                            integration_prompt: None,
                            now,
                        }))
                        .await
                })?;
                match said {
                    // The daemon has one that waits go on.
                    Response::SessionSay(said) => (said.said_to, false),
                    other => {
                        return Err(CliError::UnexpectedResponse {
                            method: other.method().as_str(),
                        });
                    }
                }
            } else {
                refuse_if_a_daemon_is_serving(cli)?;
                let runtime = build_runtime(cli, run)?;
                let said = block_on_multi(async {
                    let attachments = attached.here(&runtime, session_id).await?;
                    runtime
                        .say(
                            oath_core::principal::LOCAL_USER,
                            session_id,
                            &text,
                            attachments,
                            None,
                            now,
                        )
                        .await
                        .map_err(CliError::Runtime)
                })?;
                match said {
                    Said::ToTurn { waits, .. } => (SaidTo::Turn, waits),
                    Said::Answered { waits } => (SaidTo::Question, waits),
                    Said::NobodyWorks => (SaidTo::Nobody, false),
                }
            };
            match said_to {
                SaidTo::Turn if now => println!("the turn stops to read it"),
                SaidTo::Turn => println!("the turn reads it once what it is doing is done"),
                SaidTo::Question => println!("the turn has it as the answer to its question"),
                SaidTo::Nobody => {
                    return Err(CliError::Runtime(oath_runtime::RuntimeError::Refused(
                        format!(
                            "no turn of the session is at work, so nothing was said; `oath \
                             session prompt {session_id}` starts one with it"
                        ),
                    )));
                }
            }
            if waits {
                println!("it waits; `oath session resume {session_id}` has it go on");
            }
            Ok(())
        }

        Command::Session(SessionCommand::New { objective, run }) => {
            // Nothing is recorded that nothing can serve: `session new` names
            // no model, so one must be declared.
            if oath_runtime::first_run::refuses_unconfigured() {
                refuse_without_a_deployment(false)?;
            }
            refuse_if_a_daemon_is_serving(cli)?;
            // Creating a session records a principal, a root agent, a workspace
            // identity and a task contract. It invokes no model, so it is given
            // an empty script and no authority: neither would be used, and
            // accepting either would imply they outlive the command.
            let runtime = build_runtime(
                cli,
                &RunArgs {
                    workspace: run.workspace.clone().unwrap_or_else(|| PathBuf::from(".")),
                    model_script: None,
                    anthropic_model: None,
                    anthropic_endpoint: oath_runtime::live::DEFAULT_ENDPOINT.to_owned(),
                    context_limit: None,
                    output_limit: None,
                    reasoning: vec!["medium".to_owned()],
                    structured_output: false,
                    credential: "anthropic".to_owned(),
                    credential_env: "ANTHROPIC_API_KEY".to_owned(),
                    allow: vec!["filesystem.read".to_owned()],
                    embedding: EmbeddingArgs::default(),
                    curator: CuratorArgs::default(),
                },
            )?;
            let session_id = block_on(runtime.create_session(objective))?;
            println!("{session_id}");
            Ok(())
        }

        Command::Session(SessionCommand::Prompt {
            session,
            instruction,
            mcp_prompt,
            args,
            attached,
            output,
            detach,
            run,
        }) => {
            if *detach {
                return Err(CliError::Usage(
                    "--detach is for a prompt through a daemon: a command that is its own host \
                     ends its turn with it"
                        .to_owned(),
                ));
            }
            let invoked = invoked_prompt(mcp_prompt.as_deref(), args)?;
            let instruction = headless::prompt_text(instruction.as_deref(), invoked.is_some())?;
            // This process is about to host the runtime, so it needs a model,
            // and it must not be the second host writing the same state.
            required_model(run)?;
            refuse_if_a_daemon_is_serving(cli)?;
            // A headless command's turn is one no person is known to watch.
            let runtime =
                build_runtime(cli, run)?.admitting_as(oath_core::session::TurnIntent::Unattended);

            // Printed before anything runs. Authorization auditable, and the
            // person who typed the command is the audience; under `--json` on
            // standard error, which is the person's.
            let grants = runtime
                .grants_for(session.id())
                .map_err(CliError::Runtime)?;
            let granted = if grants.is_empty() {
                "granted: nothing".to_owned()
            } else {
                let names: Vec<String> = grants.iter().map(|g| g.capability.to_string()).collect();
                format!("granted: {}", names.join(", "))
            };
            if output.json {
                eprintln!("{granted}");
            } else {
                println!("{granted}");
            }

            // The person at their terminal invokes an MCP prompt, and gives
            // files, as the session's person.
            let attachments = block_on_multi(attached.here(&runtime, session.id()))?;
            let invoked = invoked.map(|invoked| oath_runtime::integration_prompts::PromptRequest {
                integration: invoked.integration,
                prompt: invoked.prompt,
                arguments: invoked.arguments,
            });
            // This host ends with the command: what it started ends with it.
            // A call from Python that asks its person, or needs their
            // sign-in, waits inside its execution, and so does this command,
            // saying so.
            let mut telling = telling(cli, session.id(), *output)?;
            let outcome = run_turn_telling(cli, &runtime, &mut telling, |cancellation| {
                runtime.prompt_declaring(
                    session.id(),
                    &instruction,
                    attachments,
                    invoked,
                    Some(oath_core::session::TurnIntent::Unattended),
                    cancellation,
                    Some(oath_core::principal::LOCAL_USER),
                )
            });
            report_turn(&outcome?, session.id(), cli, *output, &mut telling)
        }

        Command::Session(SessionCommand::Resume {
            session, output, ..
        }) if remote.is_some() => {
            // `session.resume`: refused, naming the approvals, while any is
            // still pending. The turn it continues is followed to its end, as a
            // prompt's is.
            let endpoint = remote.clone().expect("guarded above");
            let session_id = session.id();
            block_on_multi(headless::watch(headless::Watch {
                endpoint,
                session: session_id,
                request: Request::SessionResume(oath_protocol::command::SessionResumeParams {
                    session_id,
                    // As a headless prompt's.
                    intent: Some(oath_protocol::dto::TurnIntent::Unattended),
                }),
                output: *output,
                detach: false,
                // The turn waiting, on a pause or a held continuation, goes
                // on under its own identity: it is the one followed.
                continues: true,
            }))
        }

        Command::Session(SessionCommand::Cancel { session, .. }) if remote.is_some() => {
            let endpoint = remote.clone().expect("guarded above");
            let session_id = session.id();
            block_on_client(&endpoint, |client| async move {
                client
                    .call(Request::SessionCancel(
                        oath_protocol::command::SessionCancelParams {
                            session_id,
                            reason: None,
                            turn_id: None,
                            message: None,
                        },
                    ))
                    .await
            })?;
            println!("cancelled");
            Ok(())
        }

        Command::Session(SessionCommand::Cancel { session, run }) => {
            refuse_if_a_daemon_is_serving(cli)?;
            let runtime = build_runtime(cli, run)?;
            match block_on(runtime.cancel_waiting(session.id()))? {
                Some(outcome) => println!("turn {} cancelled", outcome.turn_id),
                None => println!("no turn of this session is waiting"),
            }
            Ok(())
        }

        Command::Model(ModelCommand::Login {
            account,
            no_browser,
            store,
        }) => accounts::login(account, *no_browser, *store),
        Command::Model(ModelCommand::Logout { account }) => accounts::logout(account),
        Command::Model(ModelCommand::Key(command)) => keys::run(command),
        Command::Model(ModelCommand::Discover(args)) => setup::discover(args),
        Command::Model(ModelCommand::Add(args)) => setup::add(args),
        Command::Setup(args) => setup::setup(cli, args),
        Command::Uninstall(args) => uninstall::run(cli, *args),
        Command::Backup(args) => backup::backup(cli, args),
        Command::Restore(args) => backup::restore(cli, args),
        Command::Model(ModelCommand::Accounts) => accounts::list(),
        Command::Model(ModelCommand::Catalog { account }) => accounts::catalog(account),
        Command::Model(ModelCommand::Import {
            file,
            account,
            store,
        }) => accounts::import(file, account, *store),
        Command::Model(ModelCommand::Probe { deployment, run }) => {
            refuse_if_a_daemon_is_serving(cli)?;
            let runtime = build_runtime(cli, run)?;
            let probed = run_then_shut_down(
                &runtime,
                runtime.probe(oath_core::principal::LOCAL_USER, deployment),
            )?;
            print_probe(&probed);
            Ok(())
        }

        Command::Session(SessionCommand::Resume {
            session,
            output,
            run,
        }) => {
            required_model(run)?;
            refuse_if_a_daemon_is_serving(cli)?;
            // A headless command's turn is one no person is known to watch.
            let runtime =
                build_runtime(cli, run)?.admitting_as(oath_core::session::TurnIntent::Unattended);
            // As the person: a paused session is resumed first.
            let mut telling = telling(cli, session.id(), *output)?;
            let outcome = run_turn_telling(cli, &runtime, &mut telling, |cancellation| {
                runtime.resume_as(oath_core::principal::LOCAL_USER, session.id(), cancellation)
            })?;
            match outcome {
                Some(outcome) => report_turn(&outcome, session.id(), cli, *output, &mut telling),
                None => {
                    println!("resumed; no turn was waiting");
                    Ok(())
                }
            }
        }

        Command::Session(SessionCommand::Show { session }) if remote.is_some() => {
            // Through the daemon: attach for the snapshot defines, then detach.
            // Makes a detach a subscription change and nothing else, so this
            // reads a session without touching what it is doing.
            let endpoint = remote.clone().expect("guarded above");
            let session_id = session.id();
            let snapshot = block_on_multi(async move {
                let (client, _events) =
                    Client::connect(&endpoint, "oath session show", Vec::new()).await?;
                let attached = client
                    .call(Request::SessionAttach(
                        oath_protocol::command::SessionAttachParams {
                            session_id,
                            cursor: None,
                        },
                    ))
                    .await?;
                client
                    .call(Request::SessionDetach(
                        oath_protocol::command::SessionDetachParams { session_id },
                    ))
                    .await?;
                match attached {
                    Response::SessionAttach(result) => Ok(result.snapshot),
                    other => Err(CliError::UnexpectedResponse {
                        method: other.method().as_str(),
                    }),
                }
            })?;
            print_snapshot(&snapshot);
            Ok(())
        }

        Command::Task(TaskCommand::Show { task }) if remote.is_some() => {
            let endpoint = remote.clone().expect("guarded above");
            let task_id = *task;
            let inspected = block_on_client(&endpoint, |client| async move {
                client
                    .call(Request::TaskInspect(
                        oath_protocol::command::TaskInspectParams { task_id },
                    ))
                    .await
            })?;
            if let Response::TaskInspect(result) = inspected {
                println!("task      {}", result.task.task_id);
                println!("objective {}", result.task.objective);
                println!("status    {:?}", result.task.status);
                match result.assigned_agent_id {
                    Some(agent) => println!("agent     {agent}"),
                    None => println!("agent     none"),
                }
                for child in &result.children {
                    println!("child     {} {:?}", child.task_id, child.status);
                }
            }
            Ok(())
        }

        Command::Session(SessionCommand::Show { session }) => {
            let db = Arc::new(open_database(cli)?);
            let reader = db.reader().map_err(CliError::Store)?;
            let record = oath_store::repository::session::get(&reader, session.id())
                .map_err(CliError::Store)?
                .ok_or(CliError::NotFound {
                    entity: "session",
                    id: session.to_string(),
                })?;
            println!("session   {}", record.id);
            println!("principal {}", record.principal_id);
            println!("status    {:?}", record.status);
            if let (Some(parent), Some(cut)) = (record.parent_session_id, record.fork_cursor) {
                println!(
                    "forked    from {parent} at {}",
                    oath_protocol::cursor::EventCursor::from_global_seq(cut.global_seq)
                );
            }
            println!("lifecycle {:?}", record.lifecycle);
            match record.root_agent_id {
                Some(agent) => println!("agent     {agent}"),
                None => println!("agent     none"),
            }
            print_route(
                oath_runtime::inspect::current_route(&db, session.id())
                    .map_err(CliError::Runtime)?
                    .map(|(model, provider)| oath_protocol::dto::CurrentRoute {
                        model,
                        provider: provider.into(),
                    })
                    .as_ref(),
            );
            print_reasoning(
                oath_protocol::dto::ReasoningSummary::in_effect(
                    record.reasoning.as_ref(),
                    Some(config_in_effect().settings.turn.reasoning),
                )
                .as_ref(),
            );
            if let Some(pin) = &record.route_pin {
                match oath_protocol::dto::RoutePinSummary::from_domain(pin) {
                    Some(shown) => print_pin("pin      ", &shown),
                    // Never recorded by this host; shown as stored rather
                    // than hidden, since it still bounds every route.
                    None => println!("pin       provider `{}` (not a provider kind)", pin.target),
                }
            }
            let pending =
                oath_store::repository::approval::list_pending_for_session(&reader, session.id())
                    .map_err(CliError::Store)?;
            match record.current_task_id {
                Some(task) => {
                    println!("task      {task}");
                    drop(reader);
                    print_task(&db, task)?;
                }
                None => println!("task      none"),
            }
            // Each question as the snapshot projects it, the extension that
            // asked, its taint with its source and what its call sends.
            let events = SqliteEventStore::new(
                Arc::clone(&db),
                Arc::new(oath_core::event::UpcasterRegistry::builtin()),
            );
            for request in &pending {
                print_pending(
                    &oath_daemon::snapshot::pending_approval(&db, &events, request)
                        .map_err(CliError::Daemon)?,
                );
            }
            let reader = db.reader().map_err(CliError::Store)?;
            // The questions its agent asked you, and its processes still
            // running.
            for asked in oath_store::repository::person_question::list_pending_for_session(
                &reader,
                session.id(),
            )
            .map_err(CliError::Store)?
            {
                print_question(&oath_protocol::dto::PendingQuestion::from_domain(&asked));
            }
            for process in
                oath_store::repository::process::list_unended_for_session(&reader, session.id())
                    .map_err(CliError::Store)?
                    .iter()
                    .filter_map(oath_protocol::dto::RunningProcess::from_domain)
            {
                print_process(&process);
            }
            drop(reader);
            // Its folder's instruction files an agent may have changed.
            let artifacts = LocalCasArtifactStore::open(
                paths::artifact_root(
                    &paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?,
                ),
                Arc::clone(&db),
                Arc::new(SystemClock),
            )
            .map_err(CliError::Store)?;
            for unaccepted in oath_daemon::snapshot::unaccepted_instructions(
                &db,
                &artifacts,
                &SystemClock,
                session.id(),
            )
            .map_err(CliError::Daemon)?
            {
                print_unaccepted(&unaccepted);
            }
            // Its folder's instruction files while the person has not
            // trusted it, read with the names the person's files give, as a
            // host serving them reads them.
            let root = oath_store::repository::workspace::of_session(
                &db.reader().map_err(CliError::Store)?,
                session.id(),
            )
            .map_err(CliError::Store)?;
            if let Some(root) = root {
                let names = oath_runtime::instructions::load(
                    &oath_runtime::instructions::ConfigFiles::host(),
                )
                .names;
                let untrusted =
                    oath_runtime::instructions::untrusted_at_root(&db, &SystemClock, &root, &names)
                        .map_err(CliError::Runtime)?;
                if !untrusted.is_empty() {
                    println!(
                        "{}",
                        oath_tui::render::untrusted_line(&untrusted, root.host_path.as_deref())
                    );
                }
            }
            // The tools its agents selected that are held back.
            for held in oath_daemon::snapshot::held_back_tools(&db, session.id())
                .map_err(CliError::Daemon)?
            {
                print_held_back_tool(&held);
            }
            // Its children, and what they returned that no turn has read.
            let reader = db.reader().map_err(CliError::Store)?;
            for agent in oath_store::repository::agent::list_for_session(&reader, session.id())
                .map_err(CliError::Store)?
                .iter()
                .filter(|agent| agent.lineage.depth > 0)
            {
                println!(
                    "child     {} {}",
                    agent.id,
                    erased_serialize::Word::word(&agent.status)
                );
            }
            drop(reader);
            let events = SqliteEventStore::new(
                Arc::clone(&db),
                Arc::new(oath_core::event::UpcasterRegistry::builtin()),
            );
            for unread in oath_runtime::inspect::unread_results(&db, &events, session.id())
                .map_err(CliError::Runtime)?
            {
                if let Some(summary) = oath_protocol::dto::AgentResultSummary::from_domain(&unread)
                {
                    println!("unread    agent {}", summary.agent_id);
                    print_agent_result(&summary);
                }
            }
            // And the tasks its agents gave agent programs, likewise.
            for task in oath_runtime::inspect::program_tasks(&db, &events, session.id(), None)
                .map_err(CliError::Runtime)?
            {
                agents::print_task(&oath_daemon::snapshot::program_task_summary(&task));
            }
            // Its last answer, marked where it was cut off.
            let last_answer = events
                .read(&EventQuery::for_session(session.id()))
                .map_err(CliError::Store)?
                .into_iter()
                .rev()
                .find_map(|event| match event.payload {
                    oath_core::event::DomainEvent::AssistantMessageCompleted(message) => {
                        Some(message.cut())
                    }
                    _ => None,
                });
            if let Some(Some(cut)) = last_answer {
                println!(
                    "answer    ({})",
                    oath_protocol::dto::CutBy::from(cut).words()
                );
            }
            Ok(())
        }

        // `oath` with no command.
        Command::Open(open) => open::run(cli, remote.as_ref(), open),

        Command::Session(SessionCommand::Attach {
            session,
            from_start,
        }) => {
            let endpoint = match remote.clone() {
                Some(endpoint) => endpoint,
                None => default_endpoint(cli)?,
            };
            let data_dir =
                paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
            // `BEGINNING`, not `None`. They are different requests: a
            // missing cursor asks for no replay at all and the server answers
            // with the snapshot alone, which is the opposite of what this flag
            // says it does.
            let resume = if *from_start {
                Some(oath_protocol::cursor::EventCursor::BEGINNING)
            } else {
                read_cursor(&data_dir, session.id())
            };
            let outcome = block_on_multi(async move {
                let (client, events) = Client::connect(
                    &endpoint,
                    "oath session attach",
                    vec![oath_protocol::envelope::ClientCapability::SupportsMarkdown],
                )
                .await?;
                // Lines nobody types at a terminal are prompts, each once the
                // turn before it ended.
                let typed = std::io::IsTerminal::is_terminal(&std::io::stdin());
                let shell = oath_tui::Shell::new(Arc::new(client), session.id())
                    .taking_lines_one_by_one(!typed);
                let settings = &config_in_effect().settings;
                let terminal = std::io::IsTerminal::is_terminal(&std::io::stdout());
                let mut renderer = oath_tui::LineRenderer::new(std::io::stdout())
                    .with_bell(settings.notify.bell && terminal)
                    .with_thinking(settings.shell.thinking);
                shell
                    .run(events, tokio::io::stdin(), &mut renderer, resume)
                    .await
                    .map_err(CliError::from)
            })?;
            // The position is the client's own state, kept beside the client
            // rather than in the ledger: puts nothing a frontend owns into
            // canonical state, makes the cursor opaque to us. Kept for the
            // session the shell was attached to last, whose history the
            // position is in: the one a restore continued the conversation in,
            // where it did.
            if let Some(cursor) = outcome.cursor {
                write_cursor(&data_dir, outcome.session_id, cursor)?;
            }
            // And where a later recap replays.
            if let Some(recap) = outcome.recap_from {
                open::write_recap(&data_dir, outcome.session_id, recap)?;
            }
            Ok(())
        }

        Command::Acp { setup: true } => setup::setup(cli, &setup::SetupArgs::default()),
        Command::Acp { setup: false } => {
            let endpoint = match remote.clone() {
                Some(endpoint) => endpoint,
                None => default_endpoint(cli)?,
            };
            let data_dir =
                paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
            let connector = Arc::new(acp::Starting {
                endpoint,
                data_dir,
                data_dir_named: cli.data_dir.is_some(),
                socket: cli.socket.clone(),
                log: cli.log.clone(),
            });
            block_on_multi(async move {
                oath_acp::serve(tokio::io::stdin(), tokio::io::stdout(), connector)
                    .await
                    .map_err(|source| CliError::Io {
                        what: "the editor's input".to_owned(),
                        source,
                    })
            })
        }

        Command::Daemon(DaemonCommand::Run {
            run,
            idle_consolidation_minutes,
            detached,
        }) => {
            // Before anything else, as whatever started it: the daemon's
            // fixed environment.
            daemon::fix_own_environment(run)?;
            if *detached {
                // Fails only for a process that already leads a process
                // group, which one started as a child does not.
                if let Err(error) = rustix::process::setsid() {
                    tracing::warn!(%error, "the daemon could not leave its starter's session");
                }
            }
            let data_dir =
                paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
            secure_host_roots(&data_dir)?;
            let endpoint = match remote.clone() {
                Some(endpoint) => endpoint,
                None => default_endpoint(cli)?,
            };
            // Python's runtime lives beside the host's other state.
            // Views for child agents live under the same directory, which
            // workspace recovery reads at start.
            let mut runtime = runtime_config(&run.workspace, required_model(run)?, &run.allow)?
                .with_python(&data_dir)
                .with_state_dir(&data_dir);
            if let Some(embedding) = embedding_config(&run.embedding, &data_dir)? {
                runtime = runtime.with_embedding(embedding);
            }
            runtime.flagged.embedding = run.embedding.named();
            runtime.flagged.idle_consolidation = idle_consolidation_minutes.is_some();
            if let Some(curator) = curator_source(run)? {
                runtime = runtime.with_curator(curator);
            }
            // What `config.inspect` answers, and what an agent is told of its
            // host's settings: the files as this start read them, the flags given
            // over them, looked at again while it serves, each change told.
            let watch = oath_runtime::effective::Shared::new(configuration::watch_here(
                cli,
                &flag_overrides(run, *idle_consolidation_minutes),
            ));
            runtime.own_files = Some(watch.clone());
            runtime.themes = Some(theme::READER);
            let mut config = oath_daemon::DaemonConfig::new(endpoint.clone(), data_dir, runtime);
            // The flag over `[memory] idle_consolidation_minutes`, read by
            // the function every host reads its settings through.
            let minutes = idle_consolidation_minutes.unwrap_or(
                config_in_effect()
                    .settings
                    .memory
                    .idle_consolidation_minutes,
            );
            config.idle_consolidation =
                (minutes > 0).then(|| std::time::Duration::from_secs(minutes.saturating_mul(60)));
            config.configuration = std::sync::Arc::new(watch.lock().started().clone());
            config.watch = Some(watch);
            println!("serving {}", endpoint.describe());
            block_on_multi(async move {
                let daemon = oath_daemon::Daemon::open(&config)?;
                let shutdown = oath_daemon::Shutdown::new();
                let interrupt = shutdown.clone();
                // A graceful stop notifies clients and winds the workers down.
                // Both the interactive stop and the one a service manager sends
                // are graceful; only an unhandled kill is not, and the operation
                // journal is what covers that.
                tokio::spawn(async move {
                    wait_for_stop().await;
                    interrupt.trigger();
                });
                daemon.serve(&config.endpoint, shutdown).await?;
                Ok(())
            })
        }

        Command::Daemon(command) => daemon::run(cli, command),

        Command::Task(TaskCommand::Show { task }) => {
            let db = open_database(cli)?;
            print_task(&db, *task)
        }

        Command::Operation(OperationCommand::List { session, .. }) => {
            let unknown = unknown_operations(cli, session.as_ref().map(SessionRef::id))?;
            if unknown.is_empty() {
                println!("no operation's outcome is unknown");
            }
            for operation in unknown {
                println!(
                    "{}  {}  {}",
                    operation.operation_id,
                    operation
                        .started_at
                        .map_or_else(|| "never started".to_owned(), |at| at.to_rfc3339()),
                    // A call's words, every character no person can see
                    // shown as its escape.
                    oath_core::text::reveal(&oath_runtime::interruption::described(
                        operation.tool.as_deref().unwrap_or(&operation.kind),
                        operation.target.as_deref(),
                    )),
                );
                if let Some(session) = operation.session_id {
                    println!("    session {session}");
                }
                if let Some(reason) = operation.reason {
                    println!("    {reason}");
                }
            }
            Ok(())
        }

        Command::Events(args) => {
            let db = Arc::new(open_database(cli)?);
            let store = SqliteEventStore::new(
                Arc::clone(&db),
                Arc::new(oath_core::event::UpcasterRegistry::builtin()),
            );
            let query = EventQuery {
                after_global_seq: args.after.map(oath_core::event::GlobalSeq::new),
                // The ledger as stored: a session's own events, not its
                // lineage, since this reads rows.
                through_global_seq: None,
                stream: None,
                session_id: args.session.as_ref().map(SessionRef::id),
                task_id: None,
                event_type: None,
                caused_by: None,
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

        // `main` runs it, for its own exit codes; reached only if it did not.
        Command::Doctor(args) => std::process::exit(i32::from(doctor::run(cli, args))),
        // Run by `main` before anything else.
        Command::EgressForwarder { .. }
        | Command::ProgramTools
        | Command::Look { .. }
        | Command::ProgramBrowser { .. } => Ok(()),

        Command::Eval(command) => eval::run(cli, command),
        Command::Profile(command) => profile::run(cli, command),
        Command::Theme(command) => theme::run(command),
        Command::Guide(args) => guide::run(args),
        Command::Proposal { command } => proposals::run(cli, command.as_ref()),
        Command::Config(command) => configuration::run(cli, command),
        Command::Sandbox(command) => sandbox::run(command),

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

/// Print the snapshot defines. One question waiting for an answer: what `oath
/// approval resolve` names, and what it asks.
fn print_pending(pending: &oath_protocol::dto::PendingApproval) {
    print_approval_question(pending);
    // What its call sends, behind the gutter and bounded, with the command
    // that prints it whole.
    if let Some(arguments) = &pending.arguments {
        for line in oath_tui::render::sends(arguments, &pending.approval_id.to_string()) {
            println!("{line}");
        }
    }
}

/// A question, and what it asks, every character no person can see written
/// as its escape.
fn print_approval_question(pending: &oath_protocol::dto::PendingApproval) {
    use oath_core::text::reveal;
    println!(
        "approval  {} {} on {}: {}",
        pending.approval_id,
        reveal(&pending.capability),
        reveal(&pending.resource),
        reveal(&pending.reason)
    );
    if let Some(extension) = &pending.extension {
        let class = match extension.class {
            oath_protocol::dto::ExtensionKind::DeclarativeSkill => "skill",
            oath_protocol::dto::ExtensionKind::ExecutableSkill => "executable skill",
            oath_protocol::dto::ExtensionKind::ExternalIntegration => "integration",
            oath_protocol::dto::ExtensionKind::RuntimePlugin => "plugin",
        };
        println!(
            "          asked by {class} {}/{}@{} {}",
            extension.publisher, extension.name, extension.version, extension.digest
        );
    }
    // Asked because its task read private data: named with its source, and
    // answered once, for the task, or no.
    if let Some(taint) = &pending.taint {
        println!(
            "          tainted: {}; answer once, task or deny",
            describe_taint(taint)
        );
    }
}

/// What `oath approval resolve` with no answer prints: the question, and each
/// answer it offers with what it would allow, as the shell's panel shows them,
/// and the command that gives one.
fn print_approval_reach(inspected: &oath_protocol::command::ApprovalInspectResult) {
    let pending = &inspected.approval;
    print_approval_question(pending);
    if !inspected.pending {
        println!("          answered or ended: it no longer waits");
        return;
    }
    println!("  answers, each with what it would allow:");
    for line in oath_tui::render::reach_lines(&pending.capability, &pending.reach) {
        println!("{line}");
    }
    let mut offered: Vec<&str> = pending
        .reach
        .iter()
        .map(|reach| oath_tui::render::answer_word(reach.answer))
        .collect();
    if offered.is_empty() {
        offered.push("deny");
    }
    println!(
        "  answer with `oath approval resolve {} <{}>`",
        pending.approval_id,
        offered.join("|")
    );
}

/// One approval whole, as `oath approval show` prints it: the question, whether
/// it still waits, and everything its call sends, escaped behind the gutter;
/// what an answer leaves out past its bound is counted, never silently cut.
fn print_approval_whole(inspected: &oath_protocol::command::ApprovalInspectResult) {
    print_approval_question(&inspected.approval);
    if !inspected.pending {
        println!("          answered or ended: it no longer waits");
    }
    for line in oath_tui::render::change_lines(inspected.change.as_ref()) {
        println!("{line}");
    }
    match &inspected.sends {
        None => println!("  sends nothing: it stalls no call"),
        Some(sends) => {
            println!("  sends:");
            for line in oath_tui::render::sends_whole(&sends.text) {
                println!("{line}");
            }
            if sends.omitted > 0 {
                println!(
                    "  … {} more byte(s) of {} not shown{}",
                    sends.omitted,
                    sends.size,
                    sends
                        .artifact_id
                        .map(|artifact| format!(": they are in artifact {artifact}"))
                        .unwrap_or_default()
                );
            }
        }
    }
}

/// A task's taint in one line, as the command line shows it: the private
/// integration it read from, by name where known, and how it reached the task.
fn describe_taint(taint: &oath_protocol::dto::TaskTaintSummary) -> String {
    let how = match (taint.from_task_id, taint.operation_id) {
        (Some(from), _) => format!("passed from task {from}"),
        (None, Some(operation)) => format!("read by operation {operation}"),
        (None, None) => "in a prompt the person invoked".to_owned(),
    };
    format!("private data from {} ({how})", taint.whose())
}

/// An instruction file an agent may have changed, as the CLI shows it: its
/// path and digest, never its text, and how to accept it.
fn print_unaccepted(unaccepted: &oath_protocol::dto::UnacceptedInstruction) {
    use oath_core::text::reveal;
    println!(
        "changed   {} ({}), not followed: changed while an agent could have written it; read \
         it with `oath instructions show {} --folder {}`, which ends with the command that \
         accepts it",
        reveal(&unaccepted.path),
        unaccepted.digest,
        reveal(&unaccepted.path),
        reveal(&unaccepted.folder)
    );
    // What it holds that no person can see, named before it is accepted.
    if !unaccepted.invisible.is_empty() {
        println!(
            "          it holds characters you cannot see: {}; they never reach a model, and \
             reading it you see them escaped",
            named_code_points(&unaccepted.invisible)
        );
    }
}

/// Code points as `oath_core::text::code_points` names them, the rest
/// counted past its bound.
fn named_code_points(points: &[String]) -> String {
    oath_core::text::named_code_points(points)
}

/// A pin, as the CLI shows it: what it holds the session to, and who set
/// it when.
/// The reasoning level a session's turns prefer and where it comes.
fn print_reasoning(reasoning: Option<&oath_protocol::dto::ReasoningSummary>) {
    match reasoning {
        Some(shown) => match (shown.source, shown.set_by, shown.set_at) {
            (oath_protocol::dto::ReasoningSource::Session, Some(by), Some(at)) => println!(
                "reasoning {}, the session's, by {by} at {at}",
                shown.level.word()
            ),
            (oath_protocol::dto::ReasoningSource::Session, _, _) => {
                println!("reasoning {}, the session's", shown.level.word());
            }
            (oath_protocol::dto::ReasoningSource::Host, _, _) => {
                println!("reasoning {}, the host's default", shown.level.word());
            }
        },
        None => println!("reasoning the least each deployment offers"),
    }
}

fn print_pin(label: &str, pin: &oath_protocol::dto::RoutePinSummary) {
    println!(
        "{label} {} by {} at {}",
        describe_target(&pin.target),
        pin.set_by,
        pin.set_at
    );
}

fn describe_target(target: &oath_protocol::dto::RouteTarget) -> String {
    match target {
        oath_protocol::dto::RouteTarget::Model { name } => format!("model {name}"),
        oath_protocol::dto::RouteTarget::Provider { provider } => format!(
            "provider {}",
            oath_core::inference::ProviderKind::from(*provider).config_name()
        ),
    }
}

/// The route a session's root holds, as the CLI shows it.
fn print_route(route: Option<&oath_protocol::dto::CurrentRoute>) {
    match route {
        Some(route) => println!(
            "route     model {} through {}",
            route.model,
            oath_core::inference::ProviderKind::from(route.provider).config_name()
        ),
        None => println!("route     none held"),
    }
}

/// A turn's allocation in a line: whether a person watched it, and each
/// limit with what it spent of it, e.g. "unattended turn, 9 of 16 model
/// calls, 20 of 64 tool calls, 3 of 60 minutes running".
fn allocation_line(allocation: &oath_protocol::dto::TurnAllocationSummary) -> String {
    let of = |spent: u64, limit: Option<u64>, what: &str| match limit {
        Some(limit) => format!("{spent} of {limit} {what}"),
        None => format!("{spent} {what}, no limit"),
    };
    let watched = match allocation.intent {
        oath_protocol::dto::TurnIntent::Interactive => "interactive",
        oath_protocol::dto::TurnIntent::Unattended => "unattended",
    };
    let latest = if allocation.current {
        "turn"
    } else {
        "latest turn"
    };
    format!(
        "{watched} {latest}, {}, {}, {}",
        of(
            allocation.model_calls,
            allocation.max_model_calls,
            "model calls"
        ),
        of(
            allocation.tool_calls,
            allocation.max_tool_calls,
            "tool calls"
        ),
        of(
            allocation.running_seconds / 60,
            allocation.max_running_seconds.map(|s| s / 60),
            "minutes running"
        ),
    )
}

fn print_snapshot(snapshot: &oath_protocol::dto::SessionSnapshot) {
    println!("session   {}", snapshot.session.session_id);
    if let Some(title) = &snapshot.session.title {
        println!("called    {}", oath_core::text::reveal(title));
    }
    println!("principal {}", snapshot.session.principal_id);
    println!("status    {:?}", snapshot.session.status);
    if let (Some(parent), Some(cut)) = (snapshot.session.forked_from, snapshot.session.forked_at) {
        println!("forked    from {parent} at {cut}");
    }
    for agent in &snapshot.agents {
        println!("agent     {} {:?}", agent.agent_id, agent.status);
    }
    match &snapshot.root_task {
        Some(task) => {
            println!("task      {}", task.task_id);
            println!("objective {}", task.objective);
            // The task's execution state, not a turn's: a task left open
            // after its turn ended, failed or not, says no turn runs, so
            // "Running" is never read as a turn still running.
            match (task.status, snapshot.current_turn_id) {
                (oath_protocol::dto::TaskState::Running, None) => {
                    println!("progress  Running: the task is open, and no turn runs now");
                }
                (status, _) => println!("progress  {status:?}"),
            }
        }
        None => println!("task      none"),
    }
    for task in &snapshot.active_tasks {
        if snapshot
            .root_task
            .as_ref()
            .is_none_or(|root| root.task_id != task.task_id)
        {
            println!("active    {} {:?}", task.task_id, task.status);
        }
    }
    match snapshot.current_turn_id {
        Some(turn) => println!(
            "turn      {turn} {}",
            oath_protocol::state_words::turn_is(snapshot)
        ),
        None => println!("turn      none running"),
    }
    // What the latest turn was admitted with, and what it has spent.
    if let Some(allocation) = &snapshot.turn_allocation {
        println!("limits    {}", allocation_line(allocation));
    }
    print_route(snapshot.route.as_ref());
    print_reasoning(snapshot.reasoning.as_ref());
    if let Some(pin) = &snapshot.route_pin {
        print_pin("pin      ", pin);
    }
    for pending in &snapshot.pending_approvals {
        print_pending(pending);
    }
    for asked in &snapshot.pending_questions {
        print_question(asked);
    }
    // Its folder's instruction files an agent may have changed, each not
    // followed until the person accepts it.
    for unaccepted in &snapshot.unaccepted_instructions {
        print_unaccepted(unaccepted);
    }
    // Its folder's instruction files while the person has not trusted it.
    if !snapshot.untrusted_instructions.is_empty() {
        println!(
            "{}",
            oath_tui::render::untrusted_line(
                &snapshot.untrusted_instructions,
                snapshot.session.workspace.as_deref(),
            )
        );
    }
    // The tools its agents selected that are held back.
    for held in &snapshot.held_back_tools {
        print_held_back_tool(held);
    }
    for process in &snapshot.processes {
        print_process(process);
    }
    for task in &snapshot.program_tasks {
        agents::print_task(task);
    }
    for unread in &snapshot.unread_results {
        println!("unread    agent {}", unread.agent_id);
        print_agent_result(unread);
    }
    let word = |value: &dyn erased_serialize::Word| value.word();
    for changeset in &snapshot.changesets {
        println!(
            "changeset {} {} by agent {}{}",
            changeset.changeset_id,
            word(&changeset.status),
            changeset.made_by,
            if changeset.verified { ", verified" } else { "" }
        );
    }
    println!(
        "usage     {} in / {} out over {} invocation(s){}",
        snapshot.usage.sent_tokens(),
        snapshot.usage.output_tokens,
        snapshot.usage.invocations,
        match snapshot.usage.cost_micros {
            Some(cost) => format!(", {cost} micro-units"),
            None => ", cost not reported".to_owned(),
        }
    );
    if snapshot.usage.cut_short > 0 {
        println!(
            "          and perhaps more: {} call(s) were cut short, and may have been billed beyond \
             what they told",
            snapshot.usage.cut_short
        );
    }
    if let Some(before) = &snapshot.usage_before {
        println!(
            "          before an undo or a redo: {} in / {} out over {} invocation(s){}",
            before.sent_tokens(),
            before.output_tokens,
            before.invocations,
            before
                .cost_micros
                .map_or_else(String::new, |cost| format!(", {cost} micro-units"))
        );
    }
    println!("cursor    {}", snapshot.cursor);
}

/// The daemon serving this data directory, if one is: the endpoint named
/// with `--socket` or `--daemon`, or the default one when something answers
/// on it.
pub(crate) fn serving_daemon(cli: &Cli) -> Option<Endpoint> {
    if cli.in_process {
        return None;
    }
    if let Ok(Some(endpoint)) = connection(cli) {
        return Some(endpoint);
    }
    let endpoint = default_endpoint(cli).ok()?;
    #[cfg(unix)]
    if let oath_protocol::transport::Endpoint::UnixSocket(path) = &endpoint
        && std::os::unix::net::UnixStream::connect(path).is_ok()
    {
        return Some(endpoint);
    }
    None
}

/// Run one call on `endpoint` and close: [`block_on_client`] for another
/// module.
pub(crate) fn call_daemon(endpoint: &Endpoint, request: Request) -> Result<Response, CliError> {
    block_on_client(endpoint, |client| async move { client.call(request).await })
}

/// Refuse an embedded command while a daemon is serving the same state.
///
/// The operations whose outcome is unknown, oldest first, that no person
/// has settled, of one session or every one: a read of the records, which
/// a serving daemon does not stop, and what `oath operation resolve`'s
/// short ids resolve against.
fn unknown_operations(
    cli: &Cli,
    session: Option<SessionId>,
) -> Result<Vec<oath_runtime::inspect::UnknownOperation>, CliError> {
    let data_dir = paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
    let db = Arc::new(open_database(cli)?);
    let clock: Arc<dyn oath_core::time::Clock> = Arc::new(SystemClock);
    let artifacts =
        LocalCasArtifactStore::open(paths::artifact_root(&data_dir), Arc::clone(&db), clock)
            .map_err(CliError::Store)?;
    let events = SqliteEventStore::new(
        Arc::clone(&db),
        Arc::new(oath_core::event::UpcasterRegistry::builtin()),
    );
    oath_runtime::inspect::unknown_operations(&db, &events, &artifacts, session)
        .map_err(CliError::Runtime)
}

/// Every identifier reference `command` carries, which
/// [`reference::resolve_all`] resolves before the command runs. Each command
/// that takes a session, an approval or an operation is named here; one missed
/// would name the identity no host mints, and be refused as unknown.
fn references_of(command: &Command) -> reference::References<'_> {
    let mut found = reference::References::default();
    let session: Option<&SessionRef> = match command {
        Command::Changeset(
            ChangesetCommand::Show { session, .. }
            | ChangesetCommand::Publish { session, .. }
            | ChangesetCommand::Reject { session, .. },
        )
        | Command::Context(
            ContextCommand::Show {
                target: ContextTarget { session, .. },
            }
            | ContextCommand::Why {
                target: ContextTarget { session, .. },
                ..
            }
            | ContextCommand::Budget {
                target: ContextTarget { session, .. },
            },
        )
        | Command::Memory(MemoryCommand::Consolidate { session, .. })
        | Command::Python(PythonCommand::Restart { session, .. })
        | Command::Policy(PolicyCommand::Explain { session, .. })
        | Command::Session(
            SessionCommand::Prompt { session, .. }
            | SessionCommand::Say { session, .. }
            | SessionCommand::Resume { session, .. }
            | SessionCommand::Cancel { session, .. }
            | SessionCommand::Close { session, .. }
            | SessionCommand::Pause { session, .. }
            | SessionCommand::Archive { session, .. }
            | SessionCommand::Unarchive { session, .. }
            | SessionCommand::Fork { session, .. }
            | SessionCommand::RestorePoints { session, .. }
            | SessionCommand::Undo { session, .. }
            | SessionCommand::Redo { session, .. }
            | SessionCommand::Delete { session, .. }
            | SessionCommand::Answer { session, .. }
            | SessionCommand::Pin { session, .. }
            | SessionCommand::Unpin { session }
            | SessionCommand::Reasoning { session, .. }
            | SessionCommand::Speed { session, .. }
            | SessionCommand::Title { session, .. }
            | SessionCommand::Show { session }
            | SessionCommand::Attach { session, .. },
        ) => Some(session),
        Command::Memory(MemoryCommand::Remember { session, .. })
        | Command::Open(OpenArgs { session, .. })
        | Command::Extension(ExtensionCommand::Login { session, .. })
        | Command::Operation(OperationCommand::List { session, .. })
        | Command::Grant(GrantCommand::List { session })
        | Command::Events(EventArgs { session, .. }) => session.as_ref(),
        Command::Agent(command) => command.session(),
        Command::Browser(args) => args.session(),
        Command::Process(command) => Some(command.session()),
        _ => None,
    };
    found.sessions.extend(session);
    match command {
        Command::Approval(
            ApprovalCommand::Resolve { approval, .. } | ApprovalCommand::Show { approval },
        ) => found.approvals.push(approval),
        Command::Operation(OperationCommand::Resolve { operation, .. }) => {
            found.operations.push(operation);
        }
        Command::Grant(GrantCommand::Revoke { grant, .. }) => found.grants.push(grant),
        Command::Policy(PolicyCommand::Withdraw { rule, .. }) => found.rules.push(rule),
        Command::Agent(command) => found.program_tasks.extend(command.task()),
        _ => {}
    }
    found
}

/// Two hosts writing one database is not a race the store loses — `TaskState`
/// carries an optimistic version, so the loser is refused rather than
/// overwritten — but it is a session running under two supervisors, with the
/// daemon's clients told nothing about half of it. The daemon the canonical
/// writer; this is the CLI declining to be a second one by accident.
fn refuse_if_a_daemon_is_serving(cli: &Cli) -> Result<(), CliError> {
    let Ok(endpoint) = default_endpoint(cli) else {
        return Ok(());
    };
    #[cfg(unix)]
    if let oath_protocol::transport::Endpoint::UnixSocket(path) = &endpoint
        && std::os::unix::net::UnixStream::connect(path).is_ok()
    {
        return Err(CliError::DaemonIsServing {
            endpoint: endpoint.describe(),
        });
    }
    Ok(())
}

/// The endpoint a session command should use, if any.
///
/// Absent means embedded: the command opens the database in this process.
/// `--socket` names one explicitly; `--daemon` asks for the default one, which
/// is the same endpoint `daemon run` binds when nobody says otherwise.
fn connection(cli: &Cli) -> Result<Option<Endpoint>, CliError> {
    if let Some(path) = cli.socket.clone() {
        return Ok(Some(Endpoint::UnixSocket(path)));
    }
    if cli.daemon {
        return default_endpoint(cli).map(Some);
    }
    Ok(None)
}

/// Where a daemon listens when nobody said.
///
/// Puts the socket in the user runtime directory, which is where a thing that
/// dies with the process belongs.
fn default_endpoint(cli: &Cli) -> Result<Endpoint, CliError> {
    let data_dir = paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
    let runtime_dir = paths::runtime_dir(None, &data_dir);
    Ok(Endpoint::UnixSocket(paths::socket_path(&runtime_dir)))
}

/// Where a client keeps the position it left off at.
///
/// One file per session, beside the client's own state rather than in the
/// ledger. A cursor is opaque to a client: this stores the text the server gave
/// and hands the same text back, and a stored form the server no longer issues
/// fails to parse and is treated as no position at all.
fn cursor_path(data_dir: &std::path::Path, session: SessionId) -> PathBuf {
    data_dir.join("clients").join(format!("{session}.cursor"))
}

fn read_cursor(data_dir: &std::path::Path, session: SessionId) -> Option<EventCursor> {
    std::fs::read_to_string(cursor_path(data_dir, session))
        .ok()?
        .trim()
        .parse()
        .ok()
}

fn write_cursor(
    data_dir: &std::path::Path,
    session: SessionId,
    cursor: EventCursor,
) -> Result<(), CliError> {
    let path = cursor_path(data_dir, session);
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

/// The runtime configuration a host-side command supplies.
fn runtime_config(
    workspace: &std::path::Path,
    model: ModelSource,
    allow_flagged: &[String],
) -> Result<RuntimeConfig, CliError> {
    // The flags' set, else `[grants] default`, else the set the built-in
    // tools use, which following the files grants. A person's `default = []`
    // grants nothing, and a file naming `[grants]` that cannot be read refuses
    // the host rather than widening what it grants.
    let files = config_in_effect();
    if let Some(refusal) = &files.refusal {
        return Err(CliError::Runtime(
            oath_runtime::RuntimeError::Configuration(refusal.to_string()),
        ));
    }
    // A host that serves a person reads the policy files a person or an
    // administrator wrote, the skills and integrations they installed, the
    // profiles they adopted, and the harness policy they promoted. And the
    // instruction files and undo its `config.toml` files give: every root turn
    // takes restore points unless `[undo] enabled = false`.
    let config = RuntimeConfig::new(workspace, model)
        .with_policy_directories(oath_runtime::policy_files::PolicyDirectories::host())
        .with_extension_directories(oath_runtime::extensions::ExtensionDirectories::host())
        .with_profile_directories(oath_runtime::profiles::ProfileDirectories::host())
        .with_harness_files(
            oath_runtime::harness::HarnessDirectories::host(),
            harness_in_effect(),
        )
        .with_plan_issuer(accounts::plan_issuer())
        // The person's toolchain in the sandbox, `[sandbox]`.
        .with_toolchain(toolchain_in_effect());
    // And what the system's and the person's `config.toml` give.
    let mut config = config;
    config.flagged.grants = !allow_flagged.is_empty();
    let mut config = config
        .with_config_files(oath_runtime::instructions::ConfigFiles::host(), files)
        .map_err(CliError::Runtime)?;
    // The accounts a plan is used through are the host's, and no session
    // works where they are kept. The egress gateway's authority is kept there
    // too, for a process holding a stand-in.
    if let Some(state) = accounts::state_root() {
        config = config
            .reserving(&state, "the host's state directory")
            .with_egress_authority(state);
    }
    // The forwarder a process granted network runs inside its sandbox is
    // this binary's hidden subcommand; a binary that cannot open itself runs no
    // gateway, and such a process is refused. Opened once, from
    // `/proc/self/exe`, and bound from that descriptor, so a sandbox always
    // runs the build this host is, whatever its path names now.
    if let Ok(executable) = oath_runtime::HostExecutable::own() {
        // Once an install renames another build over the name it started
        // from, a private copy of this build, under the state directory,
        // is bound instead; a host's start removes the copies of any other
        // build. A test that names no state directory of its own never writes
        // the machine's, as its daemon's log does not.
        let state_named = std::env::var_os("XDG_STATE_HOME")
            .map(std::path::PathBuf::from)
            .is_some_and(|p| p.is_absolute());
        let copies = accounts::state_root()
            .filter(|_| state_named || !oath_runtime::log_in_data_for_tests());
        let executable = match copies {
            Some(state) => {
                let executable = executable.copying_into(state.join(EXECUTABLE_COPIES));
                if let Err(error) = executable.remove_other_copies() {
                    tracing::warn!(%error, "the copies of another build of oath could not be removed");
                }
                executable
            }
            None => executable,
        };
        // And the Landlock step every sandbox runs before its command, where
        // the kernel offers the restriction.
        config = config
            .with_landlock_step(oath_runtime::LandlockStep::installed(executable.clone()))
            .with_egress_forwarder(oath_runtime::EgressForwarder::installed(executable.clone()));
        // And what reads a file from outside, in a sandbox that holds it alone: a copy of
        // it is made in this host's own folder of the runtime directory, which goes with
        // the host however it ends, and in the state directory where there is none.
        let room = oath_runtime::host_run_folder()
            .or_else(accounts::state_root)
            .map(|folder| folder.join("looks"));
        if let Some(room) = room {
            config = config.with_file_reader(executable.clone(), room);
        }
        // And what an agent program reaches this host's tools by. A platform
        // that names no runtime directory runs no such program, since what one
        // is started from holds a copy of its person's sign-in.
        if let Some(programs) = oath_runtime::ProgramAgentsConfig::installed(executable) {
            config = config.with_program_agents(programs);
        }
        // And the sites its person signed in to for their agents.
        if let Some(sites) = oath_runtime::browsers::Sites::installed() {
            config = config.with_sites(sites);
        }
    }
    config.granting(allow_flagged).map_err(CliError::Runtime)
}

/// Where a host keeps the private copies of its own executable, under its
/// state directory.
pub(crate) const EXECUTABLE_COPIES: &str = "executables";

/// The person's toolchain as the system's and the person's `config.toml`
/// declare it, `[sandbox]`, with the home its `~/` names and the build
/// cache's directory.
pub(crate) fn toolchain_in_effect() -> oath_runtime::ToolchainConfig {
    oath_runtime::ToolchainConfig {
        declaration: config_in_effect().settings.sandbox.declaration(),
        home: std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map(std::path::PathBuf::from),
        cache: oath_runtime::settings::build_cache_dir(),
    }
}

/// The harness policy the person's and the system's `harness.toml` give,
/// each file set aside reported.
fn harness_in_effect() -> oath_core::harness::HarnessPolicy {
    let in_effect = oath_runtime::harness::load(&oath_runtime::harness::HarnessDirectories::host());
    for notice in &in_effect.notices {
        tracing::warn!(%notice, "a harness file was set aside");
    }
    in_effect.policy
}

/// What the person's and the system's `config.toml` give: the project
/// instruction files they name beside `AGENTS.md`
/// and `[undo]`, each file or key set aside reported.
///
/// Read once per process, so every host this process builds, in process or
/// the daemon, reads its settings through this one function, and each notice is
/// said once.
fn config_in_effect() -> &'static oath_runtime::instructions::Loaded {
    static LOADED: std::sync::OnceLock<oath_runtime::instructions::Loaded> =
        std::sync::OnceLock::new();
    LOADED.get_or_init(|| {
        let loaded =
            oath_runtime::instructions::load(&oath_runtime::instructions::ConfigFiles::host());
        for notice in &loaded.notices {
            tracing::warn!(%notice, "a configuration file was set aside or partly read");
        }
        loaded
    })
}

/// The values `run`'s flags give over `config.toml`'s, by the key each
/// overrides, for the inspection.
fn flag_overrides(run: &RunArgs, idle_minutes: Option<u64>) -> oath_runtime::effective::Overrides {
    let mut out = Vec::new();
    if !run.allow.is_empty() {
        out.push(("grants.default".to_owned(), run.allow.clone().into()));
    }
    if run.embedding.local_embedder {
        out.push((
            "memory.embedding".to_owned(),
            serde_json::json!({ "local": true }),
        ));
    } else if let Some(url) = &run.embedding.embedding_endpoint {
        out.push((
            "memory.embedding".to_owned(),
            serde_json::json!({
                "endpoint": url,
                "model": run.embedding.embedding_model,
                "dimensions": run.embedding.embedding_dimensions,
                "credential": run.embedding.embedding_credential,
            }),
        ));
    }
    if let Some(script) = &run.curator.curator_model_script {
        out.push((
            "memory.curator".to_owned(),
            format!("--curator-model-script {}", script.display()).into(),
        ));
    } else if let Some(model) = &run.curator.curator_anthropic_model {
        out.push((
            "memory.curator".to_owned(),
            format!("--curator-anthropic-model {model}").into(),
        ));
    }
    if let Some(minutes) = idle_minutes {
        out.push((
            "memory.idle_consolidation_minutes".to_owned(),
            minutes.into(),
        ));
    }
    oath_runtime::effective::Overrides(out)
}

/// The curator model `run` names, if any.
fn curator_source(run: &RunArgs) -> Result<Option<ModelSource>, CliError> {
    let args = &run.curator;
    if let Some(path) = &args.curator_model_script {
        let script = std::fs::read_to_string(path).map_err(|source| CliError::Io {
            what: path.display().to_string(),
            source,
        })?;
        return Ok(Some(ModelSource::Scripted { script }));
    }
    let Some(model) = &args.curator_anthropic_model else {
        return Ok(None);
    };
    let (Some(context_limit), Some(output_limit)) =
        (args.curator_context_limit, args.curator_output_limit)
    else {
        return Err(CliError::LimitsRequired);
    };
    Ok(Some(ModelSource::Anthropic(AnthropicDeployment {
        model: model.clone(),
        endpoint: run.anthropic_endpoint.clone(),
        constraints: ModelConstraints {
            context_limit,
            output_limit,
            supported_modalities: vec![Modality::Text],
            supported_reasoning: vec![ReasoningIntensity::Off],
            supports_tools: false,
            supports_structured_output: false,
            image_long_edge: None,
        },
        binding: CredentialBinding::for_provider(
            CredentialBindingId::generate(),
            run.credential.clone(),
            "anthropic",
            Some(run.credential_env.clone()),
        ),
        timeout: oath_runtime::live::DEFAULT_TIMEOUT,
    })))
}

/// The embedding source `args` names, if any.
fn embedding_config(
    args: &EmbeddingArgs,
    data_dir: &std::path::Path,
) -> Result<Option<oath_runtime::EmbeddingConfig>, CliError> {
    if args.local_embedder {
        let dir = oath_runtime::embedding::local_model_installed(data_dir).ok_or_else(|| {
            CliError::Runtime(oath_runtime::RuntimeError::Configuration(
                "the local embedding model is not installed; run `oath memory install-embedder`"
                    .to_owned(),
            ))
        })?;
        return Ok(Some(oath_runtime::EmbeddingConfig::Local { dir }));
    }
    let Some(url) = &args.embedding_endpoint else {
        // No flag: `[memory] embedding`, read by the function every host
        // reads its settings through.
        return (config_in_effect().settings.memory.embedding.as_ref())
            .map(|setting| oath_runtime::EmbeddingConfig::named(setting, data_dir))
            .transpose()
            .map_err(CliError::Runtime);
    };
    Ok(Some(oath_runtime::EmbeddingConfig::Endpoint {
        local_network: args.embedding_local_network,
        url: url.clone(),
        model: args.embedding_model.clone().unwrap_or_default(),
        dimensions: args.embedding_dimensions.unwrap_or_default(),
        credential: args.embedding_credential.as_ref().map(|name| {
            CredentialBinding::for_provider(
                CredentialBindingId::generate(),
                name.clone(),
                "embeddings",
                None,
            )
        }),
    }))
}

impl EmbeddingArgs {
    /// Whether the flags name a source, over whatever the files do.
    const fn named(&self) -> bool {
        self.local_embedder || self.embedding_endpoint.is_some()
    }
}

/// The model `run` names, if it names one.
fn model_source(run: &RunArgs) -> Result<Option<ModelSource>, CliError> {
    if let Some(model) = &run.anthropic_model {
        let (Some(context_limit), Some(output_limit)) = (run.context_limit, run.output_limit)
        else {
            return Err(CliError::LimitsRequired);
        };
        let supported_reasoning = run
            .reasoning
            .iter()
            .map(|level| match level.trim() {
                "off" => Ok(ReasoningIntensity::Off),
                "low" => Ok(ReasoningIntensity::Low),
                "medium" => Ok(ReasoningIntensity::Medium),
                "high" => Ok(ReasoningIntensity::High),
                other => Err(CliError::UnknownReasoning(other.to_owned())),
            })
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(Some(ModelSource::Anthropic(AnthropicDeployment {
            model: model.clone(),
            endpoint: run.anthropic_endpoint.clone(),
            constraints: ModelConstraints {
                context_limit,
                output_limit,
                supported_modalities: vec![Modality::Text],
                supported_reasoning,
                supports_tools: true,
                supports_structured_output: run.structured_output,
                image_long_edge: None,
            },
            binding: CredentialBinding::for_provider(
                // A binding is host configuration, minted per invocation
                // until bindings are stored; the route decision records this
                // identity.
                CredentialBindingId::generate(),
                run.credential.clone(),
                "anthropic",
                Some(run.credential_env.clone()),
            ),
            timeout: oath_runtime::live::DEFAULT_TIMEOUT,
        })));
    }
    match &run.model_script {
        Some(path) => {
            let script = std::fs::read_to_string(path).map_err(|source| CliError::Io {
                what: path.display().to_string(),
                source,
            })?;
            Ok(Some(ModelSource::Scripted { script }))
        }
        None => Ok(None),
    }
}

/// The model a command that hosts the runtime routes to: the flags'
/// deployment, or those `models.toml` declares.
fn host_model(run: &RunArgs) -> Result<ModelSource, CliError> {
    Ok(model_source(run)?.unwrap_or(ModelSource::Configured))
}

/// The MCP prompt `--mcp-prompt` and `--arg` name, the person's to invoke:
/// `<integration>.<prompt>`, and each argument `name=value`, once.
fn invoked_prompt(
    named: Option<&str>,
    args: &[String],
) -> Result<Option<oath_protocol::command::IntegrationPromptRequest>, CliError> {
    let Some(named) = named else {
        return Ok(None);
    };
    let (integration, prompt) = named
        .split_once('.')
        .filter(|(integration, prompt)| !integration.is_empty() && !prompt.is_empty())
        .ok_or_else(|| CliError::Usage("--mcp-prompt names <integration>.<prompt>".to_owned()))?;
    let mut arguments = std::collections::BTreeMap::new();
    for arg in args {
        let (name, value) = arg
            .split_once('=')
            .filter(|(name, _)| !name.is_empty())
            .ok_or_else(|| CliError::Usage(format!("--arg {arg} is not name=value")))?;
        if arguments
            .insert(name.to_owned(), value.to_owned())
            .is_some()
        {
            return Err(CliError::Usage(format!("--arg {name} is given twice")));
        }
    }
    Ok(Some(oath_protocol::command::IntegrationPromptRequest {
        integration: integration.to_owned(),
        prompt: prompt.to_owned(),
        arguments,
    }))
}

/// Refuse, naming where the host looked and `oath setup`, when neither
/// `models.toml` declares a deployment. A file that is refused refuses the
/// command, naming why.
fn refuse_without_a_deployment(flags: bool) -> Result<(), CliError> {
    let directories = oath_runtime::extensions::ExtensionDirectories::host();
    if oath_runtime::models::read_declarations(&directories)?
        .deployments
        .is_empty()
    {
        let refused = oath_runtime::first_run::no_model_configured(&directories);
        return Err(if flags {
            CliError::ModelRequired(refused)
        } else {
            CliError::NoModel(refused)
        });
    }
    Ok(())
}

/// The model a command that runs a turn must have: the flags' deployment, or
/// at least one `models.toml` declares. A file that is refused refuses the
/// command, naming why.
fn required_model(run: &RunArgs) -> Result<ModelSource, CliError> {
    let model = host_model(run)?;
    if model == ModelSource::Configured {
        refuse_without_a_deployment(true)?;
    }
    Ok(model)
}

/// `oath extension servers`: the servers a person's editors passed that they let run, or `forget` one of
/// them in `folder`.
fn editor_servers(
    cli: &Cli,
    forget: Option<&str>,
    folder: Option<&std::path::Path>,
) -> Result<(), CliError> {
    use oath_core::text::reveal;
    let db = Arc::new(open_database(cli)?);
    if let Some(name) = forget {
        let folder = match folder {
            Some(folder) => folder.to_path_buf(),
            None => std::env::current_dir().unwrap_or_default(),
        };
        // One that is gone is named as it was.
        let folder = std::fs::canonicalize(&folder).unwrap_or(folder);
        let folder = folder.to_string_lossy();
        let writer = EventWriter::new(Arc::clone(&db), Arc::new(SystemClock), 16);
        let state = paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
        let forgotten = oath_runtime::extensions::forget_editor_server(
            &writer,
            &SystemClock,
            oath_core::principal::LOCAL_USER,
            (&folder, name),
            &state,
        )
        .map_err(CliError::Runtime)?;
        if forgotten {
            println!(
                "{} no longer runs in {} unasked",
                reveal(name),
                reveal(&folder)
            );
        } else {
            println!(
                "no server called {} is let run in {}: `oath extension servers` lists them",
                reveal(name),
                reveal(&folder)
            );
        }
        return Ok(());
    }
    let reader = db.reader().map_err(CliError::Store)?;
    let all = oath_store::repository::editor_server::all(&reader).map_err(CliError::Store)?;
    if all.is_empty() {
        println!("you let no MCP server of an editor's run");
    }
    for one in all {
        let may: Vec<&str> = [
            (one.reach.read || one.reach.write, "read the project"),
            (one.reach.write, "write in it"),
            (one.reach.web, "reach the web"),
            (one.reach.own_network, "reach your own network"),
        ]
        .into_iter()
        .filter_map(|(may, what)| may.then_some(what))
        .collect();
        let may = if may.is_empty() {
            "nothing more than it is run from".to_owned()
        } else {
            may.join(", ")
        };
        println!("{}  in {}", reveal(&one.name), reveal(&one.folder));
        println!("    may: {may}");
        println!("    {}", one.digest);
    }
    Ok(())
}

pub(crate) fn open_database(cli: &Cli) -> Result<Database, CliError> {
    let data_dir = paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
    let db = Database::open(DatabaseConfig::new(paths::database_path(&data_dir)))
        .map_err(CliError::Store)?;
    // The person running the command is who should know what the store's
    // opening found or changed, on standard error, which a command's output
    // is not.
    for notice in db.notices() {
        eprintln!("oath: warning: {notice}");
    }
    Ok(db)
}

/// Build a session runtime over the shared data directory.
/// The data directory's host lock, held by an embedded host for the rest of
/// the process: the host below runs recovery, which only one host at a time
/// may.
static HOST_LOCK: std::sync::OnceLock<oath_daemon::HostLock> = std::sync::OnceLock::new();

fn build_runtime(cli: &Cli, run: &RunArgs) -> Result<InProcessSessionRuntime, CliError> {
    Ok(build_host(cli, run)?.0)
}

/// Identifiers from `OATH_ID_SEED=<seed>:<start>`, in a build for the fault
/// injection matrix only: the seeded source, its counter starting at `<start>`,
/// so that a test can name in a model's script the task and change set a run
/// will make, and each process of one scenario, given a later start, mints
/// identities unique to it and ordered after the last's.
#[cfg(feature = "fault-injection")]
fn seeded_ids() -> Option<Arc<dyn oath_core::ids::IdSource>> {
    let value = std::env::var("OATH_ID_SEED").ok()?;
    let (seed, start) = value.split_once(':')?;
    Some(Arc::new(oath_core::ids::SeededIds::starting_at(
        seed.parse().ok()?,
        start.parse().ok()?,
    )))
}

/// The roots of the host's state and runtime directories, each made its
/// user's alone where it is there, at a host's start: refused where it is a
/// link or another user's, and tightened where it is open to others, which the
/// log says. One not there is left for the code that first writes in it, which
/// makes it `0700`: the account store's, the egress gateway's and the client
/// socket's. The data directory's is the host lock's
/// ([`oath_daemon::hold_host_lock`]) and the store's own.
fn secure_host_roots(data_dir: &std::path::Path) -> Result<(), CliError> {
    let runtime = paths::runtime_dir(None, data_dir);
    let roots = [
        ("state", accounts::state_root()),
        (
            "runtime",
            (runtime.as_path() != data_dir).then_some(runtime.clone()),
        ),
    ];
    for (name, root) in roots {
        let Some(root) = root.filter(|root| std::fs::symlink_metadata(root).is_ok()) else {
            continue;
        };
        match paths::secure_root(&root)? {
            paths::RootSecured::Tightened { mode } => {
                // Said on standard error, as a command's warnings are, and
                // in the log.
                tracing::info!(directory = %root.display(), mode = format!("{mode:04o}"),
                    "a root of the host's was open to other users and is now 0700");
                eprintln!(
                    "oath: warning: the host's {name} directory {} was open to other users \
                     (mode {mode:04o}); it is now 0700, this user's alone",
                    root.display()
                );
            }
            paths::RootSecured::Made | paths::RootSecured::Private => {}
        }
    }
    Ok(())
}

/// [`build_runtime`], with what the host's recovery at start did.
fn build_host(
    cli: &Cli,
    run: &RunArgs,
) -> Result<(InProcessSessionRuntime, oath_runtime::recovery::Recovered), CliError> {
    let data_dir = paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
    let clock = oath_runtime::host_clock();
    if HOST_LOCK.get().is_none() {
        let lock = oath_daemon::hold_host_lock(
            &data_dir,
            oath_daemon::HostRole::Command,
            Arc::clone(&clock),
        )
        .map_err(CliError::Daemon)?;
        let _ = HOST_LOCK.set(lock);
    }
    secure_host_roots(&data_dir)?;
    let db = Arc::new(open_database(cli)?);
    // 64 live-event slots. **Provisional**: a slow subscriber misses frames
    // rather than blocking the runtime, and durable replay is how it catches
    // up. A command in process has no subscriber at all, so here the number
    // bounds a buffer nobody reads.
    let writer = EventWriter::new(Arc::clone(&db), clock.clone(), 64);
    let artifacts = LocalCasArtifactStore::open(
        paths::artifact_root(&data_dir),
        Arc::clone(&db),
        clock.clone(),
    )
    .map_err(CliError::Store)?;
    #[cfg(feature = "fault-injection")]
    let (writer, artifacts) = match seeded_ids() {
        Some(ids) => (writer.with_ids(Arc::clone(&ids)), artifacts.with_ids(ids)),
        None => (writer, artifacts),
    };
    let writer = Arc::new(writer);
    let artifacts = Arc::new(artifacts);

    // A command that invokes no model is still a host, and records what
    // models.toml declares; with nothing declared, an unplanned model call
    // fails loudly, finding no deployment.
    let model = host_model(run)?;
    let mut config = runtime_config(&run.workspace, model, &run.allow)?
        .with_python(&data_dir)
        .with_state_dir(&data_dir);
    if let Some(embedding) = embedding_config(&run.embedding, &data_dir)? {
        config = config.with_embedding(embedding);
    }
    config.flagged.embedding = run.embedding.named();
    if let Some(curator) = curator_source(run)? {
        config = config.with_curator(curator);
    }
    config.own_files = Some(oath_runtime::effective::Shared::new(
        configuration::watch_here(cli, &flag_overrides(run, None)),
    ));
    config.themes = Some(theme::READER);

    // Before any session runs, as the daemon does, in the order a host
    // recovers; a command records its recovery only when it changes something.
    // After the host before this one, whose last sign of life the lock's record
    // held when this process took it; doctor's, which writes no record, holds
    // the dead host's too. This process's record carries it until the recovery
    // has kept it, so a command that failed above leaves it to the next.
    let lock = HOST_LOCK.get();
    let mut recovery = oath_runtime::recovery::HostRecovery::begin_after(
        oath_runtime::recovery::HostKind::Embedded,
        Arc::clone(&db),
        Arc::clone(&writer),
        artifacts.clone(),
        clock.clone(),
        lock.and_then(oath_daemon::HostLock::previous_host),
        |alive_at| lock.map_or(Ok(()), |lock| lock.keep_inherited(alive_at)),
    )
    .map_err(CliError::Runtime)?
    // A restore a dead host left is settled within the host's `[undo]`.
    .with_undo(config.held.now().undo.clone())
    // And by what its policy files classify, a person's secret paths among
    // them.
    .with_policy_directories(config.policy_directories.clone())
    // And every workspace service it builds holds the checks a person
    // requires of a folder's pass, as the daemon's recovery's do.
    .with_required_checks(config.held.now().required_checks.clone());
    recovery
        .before_runtime(&data_dir, &artifacts)
        .map_err(CliError::Runtime)?;
    let runtime = InProcessSessionRuntime::new(db, writer, artifacts, clock, config)
        .map_err(CliError::Runtime)?;
    let recovered = recovery.finish(&runtime).map_err(CliError::Runtime)?;
    if let Some(Err(error)) = lock.map(oath_daemon::HostLock::settled) {
        tracing::warn!(%error, "the host lock's record could not be written");
    }
    // The person running the command is who can fix a misspelled key; the log
    // alone would hide it from them.
    for warning in runtime.policy_warnings() {
        eprintln!("oath: warning: {warning}");
    }
    // A host started where no session may work runs its commands, and says
    // where to start a session.
    if let Some(refusal) = runtime.default_folder_refusal() {
        eprintln!("oath: note: {refusal}");
    }
    Ok((runtime, recovered))
}

/// Run a turn, then end what the in-process host holds, recording each end,
/// before the command exits.
///
/// One async runtime for both: what the turn started (a kernel, a
/// long-running process) is supervised by tasks on the runtime it started on,
/// and a shutdown on another would find them gone rather than ask them to end.
/// Probe the deployment `deployment` that `models.toml` declares, in this
/// process: what `oath setup` verifies.
fn probe_configured(cli: &Cli, deployment: &str) -> Result<oath_runtime::probe::Probed, CliError> {
    let run = RunArgs {
        workspace: PathBuf::from("."),
        model_script: None,
        anthropic_model: None,
        anthropic_endpoint: oath_runtime::live::DEFAULT_ENDPOINT.to_owned(),
        context_limit: None,
        output_limit: None,
        reasoning: vec!["medium".to_owned()],
        structured_output: false,
        credential: "anthropic".to_owned(),
        credential_env: "ANTHROPIC_API_KEY".to_owned(),
        allow: vec!["filesystem.read".to_owned()],
        embedding: EmbeddingArgs::default(),
        curator: CuratorArgs::default(),
    };
    let runtime = build_runtime(cli, &run)?;
    run_then_shut_down(
        &runtime,
        runtime.probe(oath_core::principal::LOCAL_USER, deployment),
    )
}

/// What a probe found and recorded, a line each.
fn print_probe(probed: &oath_runtime::probe::Probed) {
    println!(
        "deployment {} (model {}, {}){}",
        probed.deployment.name,
        probed.model,
        probed.deployment.provider.config_name(),
        if probed.confined {
            ", confined to this host's network"
        } else {
            ""
        }
    );
    println!("suite      {}", probed.suite_version);
    for check in &probed.report.checks {
        println!(
            "check      {} {} {}",
            if check.passed { "pass" } else { "FAIL" },
            check.name,
            check.detail
        );
    }
    for claim in &probed.recorded {
        println!(
            "recorded   {} {} {}",
            claim.capability,
            erased_serialize::Word::word(&claim.source),
            claim.value
        );
    }
    for capability in &probed.withdrawn {
        println!("withdrawn  {capability} verified");
    }
    // A Chat Completions server's window, served beside declared.
    if let Some(window) = &probed.window {
        match (window.served(), window.reported) {
            (Some(served), _) => println!(
                "window     FAIL declares {} tokens and serves {served}: the word at the \
                 prompt's front did not come back. Set its context_limit in models.toml to \
                 {served}, or raise its server's own context length",
                window.declared
            ),
            (None, _) if window.sentinel_returned => println!(
                "window     pass declares {} tokens and held a prompt of about {} whole",
                window.declared, window.sent
            ),
            (None, _) => println!(
                "window     FAIL declares {} tokens; the word at the prompt's front did not \
                 come back, and the server reports no usage to say what it serves",
                window.declared
            ),
        }
    }
}

fn run_then_shut_down<T>(
    runtime: &InProcessSessionRuntime,
    turn: impl std::future::Future<Output = oath_runtime::RuntimeResult<T>>,
) -> Result<T, CliError> {
    block_on(async {
        let outcome = turn.await;
        runtime.shutdown().await;
        Ok(outcome)
    })?
    .map_err(CliError::Runtime)
}

/// Run a turn of this command's own host as [`run_then_shut_down`] does,
/// saying at the terminal each question a call from an execution's code
/// waits on, and how to answer it from another terminal, since the command
/// waits with it; and each sign-in such a call waits on, with the commands that
/// sign in and decline, which the execution finds in the store when another
/// terminal runs them. A Ctrl-C cancels the turn, which withdraws a question it
/// waits on and ends a call held for a sign-in unsent; a second ends the
/// command at once, as an interrupted process ends. Under `--json` the turn's
/// frames are written as they are recorded, by `telling`, and everything else
/// goes to standard error.
fn run_turn_telling<T, Fut>(
    cli: &Cli,
    runtime: &InProcessSessionRuntime,
    telling: &mut headless::Telling,
    turn: impl FnOnce(Cancellation) -> Fut,
) -> Result<T, CliError>
where
    Fut: std::future::Future<Output = oath_runtime::RuntimeResult<T>>,
{
    let cancellation = Cancellation::new();
    let mut heard = runtime.execution_waits().subscribe();
    let mut sign_ins = runtime.execution_waits().subscribe_sign_ins();
    let mut committed = runtime.committed();
    block_on(async {
        let turn = turn(cancellation.clone());
        tokio::pin!(turn);
        let mut listening = true;
        let mut listening_for_sign_ins = true;
        let mut listening_to_all = true;
        let mut interrupted = false;
        let outcome = loop {
            tokio::select! {
                outcome = &mut turn => break outcome,
                question = heard.recv(), if listening => match question {
                    Ok(question) => {
                        let sends = waiting_call(cli, &question).map(|pending| pending.arguments);
                        telling.say(&waiting_lines(&question, sends));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => listening = false,
                },
                sign_in = sign_ins.recv(), if listening_for_sign_ins => match sign_in {
                    Ok(sign_in) => telling.say(&waiting_sign_in_lines(&sign_in)),
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        listening_for_sign_ins = false;
                    }
                },
                event = committed.recv(), if listening_to_all => match event {
                    Ok(event) => {
                        tell_changed_cover(&event);
                        telling.hear(&event);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => telling.catch_up(),
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        listening_to_all = false;
                    }
                },
                stop = tokio::signal::ctrl_c() => {
                    if stop.is_err() || interrupted {
                        std::process::exit(130);
                    }
                    interrupted = true;
                    eprintln!("{}", headless::CANCELLING);
                    cancellation.cancel();
                }
            }
        };
        runtime.shutdown().await;
        while let Ok(event) = committed.try_recv() {
            tell_changed_cover(&event);
            telling.hear(&event);
        }
        Ok(outcome)
    })?
    .map_err(CliError::Runtime)
}

/// Say at the terminal, as it happens, that something a running process is kept
/// from changed under it, a secret its person just saved among them.
fn tell_changed_cover(event: &oath_store::CommittedEvent) {
    if let oath_core::event::DomainEvent::SandboxCoverChanged(changed) = &event.payload {
        eprintln!("  ({})", changed.words());
    }
}

/// What a question an execution's call waits on asks its person, as
/// `oath session show` projects it from the store, with what its call sends.
/// The question is committed before it is told, so the store holds it; one that
/// cannot be read is said so, never withheld.
fn waiting_call(
    cli: &Cli,
    question: &oath_runtime::waits::WaitingQuestion,
) -> Result<oath_protocol::dto::PendingApproval, String> {
    let data_dir = paths::data_dir(cli.data_dir.clone()).ok_or("no data directory")?;
    // The command opened this store already and said what its opening
    // found; it is not said twice.
    let db = Arc::new(
        Database::open(DatabaseConfig::new(paths::database_path(&data_dir)))
            .map_err(|e| e.to_string())?,
    );
    let request = oath_store::repository::approval::get(
        &db.reader().map_err(|e| e.to_string())?,
        question.approval_id,
    )
    .map_err(|e| e.to_string())?
    .ok_or("the question is not in the store")?;
    let events = SqliteEventStore::new(
        Arc::clone(&db),
        Arc::new(oath_core::event::UpcasterRegistry::builtin()),
    );
    oath_daemon::snapshot::pending_approval(&db, &events, &request).map_err(|e| e.to_string())
}

/// What the terminal says of a question an execution's call waits on, and
/// the answers the host takes for it, each an `oath approval resolve` line
/// another terminal can run: its reason revealed, and what its call sends
/// behind the gutter, bounded, with the command that prints it whole, as every
/// other question the command line shows. `sends` is what the store holds of
/// the call's arguments, or why it could not be read, which is said, the
/// question still asked.
fn waiting_lines(
    question: &oath_runtime::waits::WaitingQuestion,
    sends: Result<Option<oath_protocol::dto::ApprovalArguments>, String>,
) -> Vec<String> {
    use oath_core::capability::ApprovalResolution as Resolution;
    let asked: Option<oath_core::capability::Capability> = question.capability.parse().ok();
    let offered: Vec<&str> = [
        ("once", Resolution::AllowedOnce),
        ("task", Resolution::AllowedTask),
        ("session", Resolution::AllowedSession),
        ("policy", Resolution::AllowedPolicy),
        ("deny", Resolution::Denied),
    ]
    .into_iter()
    .filter(|(_, resolution)| {
        asked.as_ref().is_none_or(|capability| {
            oath_core::capability::answer_offered_for(capability, question.taint, *resolution)
        })
    })
    .map(|(word, _)| word)
    .collect();
    let mut lines = vec![
        String::new(),
        format!("waiting   approval {}", question.approval_id),
        oath_core::text::reveal(&question.reason).into_owned(),
    ];
    match sends {
        Ok(Some(arguments)) => lines.extend(oath_tui::render::sends(
            &arguments,
            &question.approval_id.to_string(),
        )),
        Ok(None) => {}
        Err(error) => lines.push(format!(
            "  what its call sends could not be read here ({}); \
             `oath approval show {}` prints it",
            oath_core::text::reveal(&error),
            question.approval_id
        )),
    }
    lines.push(format!(
        "the code waits for the answer; answer it from another terminal with \
         `oath approval resolve {} <{}>`, or press Ctrl-C to cancel the turn",
        question.approval_id,
        offered.join("|")
    ));
    lines
}

/// Say a sign-in an execution's call waits on: the integration, that
/// nothing of the call was sent, and the commands another terminal runs to
/// sign in or decline, which name no address. The command goes on by itself
/// once either is given; nothing need be resumed.
fn waiting_sign_in_lines(sign_in: &oath_runtime::waits::WaitingSignIn) -> [String; 4] {
    let name = &sign_in.integration;
    [
        String::new(),
        format!("waiting   sign-in to integration {name}"),
        format!(
            "the code's call to {} waits for you to sign in, and nothing of it was sent",
            sign_in.tool
        ),
        format!(
            "sign in from another terminal with `oath extension login {name}`, or decline with \
             `oath extension login {name} --decline`, which fails the call; the code goes on \
             either way. Or press Ctrl-C to cancel the turn"
        ),
    ]
}

fn print_python(runtime: &oath_runtime::python::Runtime) {
    println!("runtime   {}", runtime.id);
    println!("python    {}", runtime.version);
    println!("packages  {}", runtime.package_fingerprint);
    println!("path      {}", runtime.dir.display());
}

/// Wait for whichever stop signal arrives first.
///
/// `SIGINT` is a person at a terminal; `SIGTERM` is a service manager. Treating
/// only the first as graceful would make every managed shutdown look like a
/// crash to the recovery pass.
async fn wait_for_stop() {
    #[cfg(unix)]
    {
        let mut term =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(stream) => stream,
                // Without a handler the default disposition still stops the
                // process; what is lost is the graceful path, not the stop.
                Err(_) => {
                    let _ = tokio::signal::ctrl_c().await;
                    return;
                }
            };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Run a future to completion on a multi-threaded runtime.
///
/// The daemon and the shell both need one: a turn does synchronous SQLite work
/// inside an async call, and on a single-threaded runtime that would stall every
/// other connection while it ran, and no connection may stall another. Its
/// workers and its blocking pool are given
/// [`oath_runtime::HOST_THREAD_STACK_BYTES`] each, since a daemon runs a
/// session's turn on a worker.
fn block_on_multi<T>(
    future: impl std::future::Future<Output = Result<T, CliError>>,
) -> Result<T, CliError> {
    oath_runtime::host_runtime(true)
        .map_err(|source| CliError::Io {
            what: "async runtime".to_owned(),
            source,
        })?
        .block_on(future)
}

/// An inspection, through the daemon when one is reached and in process
/// otherwise, by the function the daemon answers with, as the local user.
/// A read, so a serving daemon does not stop it being answered in process.
fn inspect(cli: &Cli, remote: &Option<Endpoint>, request: Request) -> Result<Response, CliError> {
    match remote {
        Some(endpoint) => {
            block_on_client(endpoint, |client| async move { client.call(request).await })
        }
        None => {
            let data_dir =
                paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
            let db = Arc::new(open_database(cli)?);
            let clock: Arc<dyn oath_core::time::Clock> = Arc::new(SystemClock);
            let artifacts: Arc<dyn oath_store::artifact::ArtifactStore> = Arc::new(
                LocalCasArtifactStore::open(
                    paths::artifact_root(&data_dir),
                    Arc::clone(&db),
                    clock,
                )
                .map_err(CliError::Store)?,
            );
            let events = SqliteEventStore::new(
                Arc::clone(&db),
                Arc::new(oath_core::event::UpcasterRegistry::builtin()),
            );
            oath_daemon::inspect::answer_inspect_request(
                &db,
                &events,
                &artifacts,
                Some(&data_dir),
                Some(oath_core::principal::LOCAL_USER),
                request,
            )
            .map_err(CliError::Daemon)
        }
    }
}

/// Which part of a context explanation to print.
enum ContextView<'a> {
    Show,
    Why(&'a str),
    Budget,
}

fn print_inspection(response: &Response, view: Option<ContextView<'_>>) {
    use oath_protocol::command::ContextInspectResult;
    let word = |value: &dyn erased_serialize::Word| value.word();
    match response {
        Response::ContextInspect(result) => {
            let result: &ContextInspectResult = result;
            let budget = &result.budget;
            match view.unwrap_or(ContextView::Show) {
                ContextView::Budget => {
                    println!("manifest  {}", result.manifest_id);
                    println!("limit     {}", budget.context_limit);
                    println!("input     {}", budget.input_budget);
                    println!("reserve   {}", budget.output_reserve);
                    match budget.optional_budget {
                        Some(cap) => println!("optional  {cap}"),
                        None => println!("optional  not recorded"),
                    }
                    println!("spent     {}", budget.spent);
                    let mut classes: Vec<(String, u64, usize)> = Vec::new();
                    for fragment in &result.selected {
                        let class = fragment
                            .class
                            .map_or_else(|| "UNKNOWN".to_owned(), |c| word(&c));
                        match classes.iter_mut().find(|(name, _, _)| *name == class) {
                            Some(entry) => {
                                entry.1 += fragment.token_cost;
                                entry.2 += 1;
                            }
                            None => classes.push((class, fragment.token_cost, 1)),
                        }
                    }
                    for (class, cost, count) in classes {
                        println!("  {class:<20} {cost:>8} tokens in {count} fragment(s)");
                    }
                }
                ContextView::Show => {
                    println!(
                        "manifest  {}{}",
                        result.manifest_id,
                        result
                            .turn_id
                            .map(|turn| format!(" (turn {turn})"))
                            .unwrap_or_default()
                    );
                    println!(
                        "budget    {} of {} input, {} reserved for output",
                        budget.spent, budget.input_budget, budget.output_reserve
                    );
                    if let Some(checkpoint) = &result.checkpoint {
                        println!(
                            "checkpoint {} (#{}) through {}",
                            checkpoint.checkpoint_id,
                            checkpoint.sequence,
                            checkpoint.covered_through_event_id
                        );
                    }
                    for fragment in &result.selected {
                        println!(
                            "kept      {} {} {} {}",
                            fragment
                                .class
                                .map_or_else(|| "UNKNOWN".to_owned(), |c| word(&c)),
                            word(&fragment.fidelity),
                            fragment.token_cost,
                            fragment.source_ref
                        );
                        println!("          {}", fragment.reason);
                        if let Some(digest) = &fragment.digest {
                            println!("          from {digest}");
                        }
                    }
                    for excluded in &result.excluded {
                        println!(
                            "left out  {}",
                            excluded.source_ref.as_deref().unwrap_or("(unnamed)")
                        );
                        println!("          {}", excluded.reason);
                    }
                }
                ContextView::Why(source) => {
                    if let Some(fragment) = result.selected.iter().find(|f| f.source_ref == source)
                    {
                        println!("kept      {}", fragment.source_ref);
                        println!("reason    {}", fragment.reason);
                        if let Some(recall) = &fragment.recall {
                            println!(
                                "recalled  {}, through {}, rank {} of {}, score {:.3}",
                                word(&recall.path),
                                recall
                                    .channels
                                    .iter()
                                    .map(|c| word(c))
                                    .collect::<Vec<_>>()
                                    .join(" and "),
                                recall.rank,
                                recall.of,
                                recall.total
                            );
                            let c = &recall.components;
                            println!(
                                "          exact {:.2}, lexical {:.2}, semantic {:.2}, scope {:.2}, \
                                 entities {:.2}, task {:.2}, authority {:.2}, confidence {:.2}, \
                                 importance {:.2}, recency {:.2}",
                                c.exact,
                                c.lexical,
                                c.semantic,
                                c.scope_proximity,
                                c.entity_overlap,
                                c.task_applicability,
                                c.authority,
                                c.confidence,
                                c.importance,
                                c.recency
                            );
                            let p = &recall.penalties;
                            println!(
                                "          less contradiction {:.2}, stale {:.2}, shadow {:.2}, \
                                 not current {:.2}",
                                p.contradiction, p.stale, p.shadow, p.not_current
                            );
                        }
                    } else if let Some(excluded) = result
                        .excluded
                        .iter()
                        .find(|e| e.source_ref.as_deref() == Some(source))
                    {
                        println!("left out  {source}");
                        println!("reason    {}", excluded.reason);
                    } else {
                        println!("{source} was not a candidate for this context");
                    }
                }
            }
        }
        Response::MemoryInspect(result) => {
            if let Some(detail) = &result.detail {
                let memory = &detail.memory;
                print_memory_line(memory);
                println!("authority {}", word(&memory.authority));
                println!(
                    "standing  confidence {:.2}, importance {:.2}",
                    memory.confidence, memory.importance
                );
                println!(
                    "recalled  {} time(s){}",
                    memory.access_count,
                    memory
                        .last_accessed_at
                        .map(|at| format!(", last {}", at.to_rfc3339()))
                        .unwrap_or_default()
                );
                for edge in &detail.evidence {
                    println!(
                        "evidence  {} {} {} ({})",
                        word(&edge.relation),
                        edge.evidence,
                        word(&edge.authority),
                        edge.family
                    );
                }
                for relation in &detail.relations {
                    println!(
                        "relation  {} {} {}",
                        relation.source_memory_id,
                        word(&relation.link),
                        relation.target_memory_id
                    );
                }
                for curation in &detail.curations {
                    println!(
                        "curation  {} by {}: {}",
                        word(&curation.action),
                        word(&curation.curator),
                        curation.reason
                    );
                }
            } else if result.memories.is_empty() {
                println!("no memory matches");
            } else {
                for memory in &result.memories {
                    print_memory_line(memory);
                }
            }
        }
        Response::ChangesetInspect(result) => {
            println!("changeset {}", result.changeset_id);
            println!("status    {}", word(&result.status));
            if let Some(maker) = result.made_by {
                println!("made by   agent {maker}");
            }
            println!("target    {}", result.target_workspace_id);
            for file in &result.files {
                match file.size {
                    Some(size) => println!("  {} {} ({size} bytes)", word(&file.change), file.path),
                    None => println!("  {} {}", word(&file.change), file.path),
                }
            }
            if !result.excluded_paths.is_empty() {
                println!(
                    "left out  {} path(s) Git ignores",
                    result.excluded_paths.len()
                );
                for path in &result.excluded_paths {
                    println!("  {path}");
                }
            }
            println!("diff      artifact {}", result.diff_artifact_id);
            for verdict in &result.verdicts {
                println!(
                    "verdict   {} by agent {} against {}",
                    word(&verdict.verification),
                    verdict.verifier_agent_id,
                    verdict.target_revision
                );
                for check in &verdict.checks {
                    println!("{}", check_line(check));
                }
            }
            match &result.reviewed_revision {
                Some(revision) => println!("pinned    {revision}"),
                None => println!("pinned    no pass yet"),
            }
        }
        Response::AgentInspect(result) => {
            let agent = &result.agent;
            println!("agent     {}", agent.agent_id);
            println!("profile   {}", result.profile);
            println!("status    {}", word(&agent.status));
            match agent.parent_agent_id {
                Some(parent) => println!("parent    {parent} (depth {})", agent.depth),
                None => println!("parent    none (the root)"),
            }
            println!("task      {}", result.task.task_id);
            println!("objective {}", result.task.objective);
            println!("progress  {}", word(&result.task.status));
            if let Some(deliverable) = &result.deliverable {
                println!("deliver   {deliverable}");
            }
            for criterion in &result.success_criteria {
                println!("criterion {criterion}");
            }
            for constraint in &result.constraints {
                println!("bound by  {constraint}");
            }
            // What its delegation handed it.
            for skill in &result.skills_handed {
                println!("skill     {skill}");
            }
            for tool in &result.tools_handed {
                println!("tool      {tool}");
            }
            for (label, items) in [
                ("doing    ", &result.current),
                ("done     ", &result.completed),
                ("blocked  ", &result.blocked),
                ("open     ", &result.unresolved),
            ] {
                for item in items {
                    println!("{label} {item}");
                }
            }
            if let Some(budget) = &result.budget {
                let bound = |b: Option<u64>| b.map_or_else(|| "-".to_owned(), |b| b.to_string());
                println!(
                    "budget    {} call(s), {} tool call(s), {} ms",
                    bound(budget.max_calls),
                    bound(budget.max_tool_calls),
                    bound(budget.max_wall_time_ms)
                );
            }
            let spent = &result.spent;
            println!(
                "spent     {} call(s), {} tool call(s), {} in / {} out",
                spent.model_calls, spent.tool_calls, spent.input_tokens, spent.output_tokens
            );
            match &result.result {
                Some(ended) => print_agent_result(ended),
                None => println!("result    none yet"),
            }
        }
        other => println!("{other:?}"),
    }
}

/// A child's result, as `agent show` and `session show` print it.
fn print_agent_result(result: &oath_protocol::dto::AgentResultSummary) {
    let word = |value: &dyn erased_serialize::Word| value.word();
    println!(
        "result    {} {}: {}",
        result.result_id,
        word(&result.status),
        result.summary
    );
    for finding in &result.findings {
        println!(
            "finding   {}: {} ({} cited, {} unresolved)",
            word(&finding.kind),
            finding.claim,
            finding.evidence,
            finding.unresolved_evidence
        );
    }
    for open in &result.unresolved {
        println!("open      {open}");
    }
    println!("whole     artifact {}", result.artifact_id);
}

fn print_memory_line(memory: &oath_protocol::command::MemoryView) {
    let word = |value: &dyn erased_serialize::Word| value.word();
    let scope: Vec<String> = memory.scope.iter().map(|b| word(&b.kind)).collect();
    let content = memory.content.as_deref().unwrap_or("(forgotten)");
    let content: String = if content.chars().count() > 80 {
        format!("{}…", content.chars().take(80).collect::<String>())
    } else {
        content.to_owned()
    };
    println!(
        "{} {} {}/{}{} [{}] {}",
        memory.memory_id,
        word(&memory.kind),
        word(&memory.veracity),
        word(&memory.currency),
        if memory.pinned { " PINNED" } else { "" },
        scope.join("+"),
        content
    );
}

/// A wire vocabulary value as the wire spells it.
mod erased_serialize {
    /// Anything serializable to a string.
    pub(crate) trait Word {
        fn word(&self) -> String;
    }

    impl<T: serde::Serialize> Word for T {
        fn word(&self) -> String {
            serde_json::to_value(self)
                .ok()
                .and_then(|value| value.as_str().map(str::to_owned))
                .unwrap_or_default()
        }
    }
}

/// Connect, run one call, and close.
fn block_on_client<F, Fut>(endpoint: &Endpoint, call: F) -> Result<Response, CliError>
where
    F: FnOnce(Arc<Client>) -> Fut,
    Fut: std::future::Future<Output = Result<Response, oath_protocol::ClientError>>,
{
    let endpoint = endpoint.clone();
    block_on_multi(async move {
        let (client, _events) = Client::connect(&endpoint, "oath", Vec::new()).await?;
        let client = Arc::new(client);
        let response = call(Arc::clone(&client)).await?;
        Ok(response)
    })
}

/// Run a future to completion on a single-threaded runtime.
///
/// The CLI is one command doing one thing; a work-stealing pool would be
/// machinery with nothing to schedule. The future runs on the main thread;
/// its blocking pool is given [`oath_runtime::HOST_THREAD_STACK_BYTES`].
fn block_on<T>(
    future: impl std::future::Future<Output = oath_runtime::RuntimeResult<T>>,
) -> Result<T, CliError> {
    oath_runtime::host_runtime(false)
        .map_err(|source| CliError::Io {
            what: "async runtime".to_owned(),
            source,
        })?
        .block_on(future)
        .map_err(CliError::Runtime)
}

/// What writes the frames of a turn of `session` this process runs.
fn telling(
    cli: &Cli,
    session: SessionId,
    output: headless::TurnOutput,
) -> Result<headless::Telling, CliError> {
    Ok(if output.json {
        headless::Telling::json(Arc::new(open_database(cli)?), session)
    } else {
        headless::Telling::default()
    })
}

/// Print how a turn ended, and end the command by the table a script reads
/// ([`headless::EXIT_CODES`]): a turn that did not complete fails it with its
/// code; one that waits ends it with `6` under `--no-wait`, and otherwise with
/// `0`, as the module says. Under `--json` its frames, a `waiting` record for a
/// wait and its `result` are written instead of these lines.
fn report_turn(
    outcome: &oath_runtime::TurnOutcome,
    session: SessionId,
    cli: &Cli,
    output: headless::TurnOutput,
    telling: &mut headless::Telling,
) -> Result<(), CliError> {
    let (frames, mut ended) =
        headless::turn_of_store(&Arc::new(open_database(cli)?), session, outcome.turn_id)?;
    let waits = outcome.status == oath_core::session::TurnStatus::Waiting;
    if waits {
        // A waiting turn has no `turn.completed` yet: it is not ended.
        ended.outcome = Some(oath_protocol::dto::TurnOutcome::Waiting);
    }
    // A wait on a process or a child is no person's, so never `6`.
    let on_person = outcome.paused
        || outcome.waiting_on_question.is_some()
        || outcome.waiting_on_sign_in.is_some()
        || !outcome.waiting_on.is_empty();
    let code = if waits {
        if output.no_wait && on_person {
            headless::WAITING
        } else {
            headless::COMPLETED
        }
    } else if ended.outcome.is_some() {
        // The ledger's end, whose ending names the attempts' classes.
        ended.code()
    } else {
        headless::turn_code(oath_protocol::dto::TurnOutcome::from(outcome.outcome), None)
    };
    let ends = |code: u8| -> Result<(), CliError> {
        if code == headless::COMPLETED {
            return Ok(());
        }
        Err(CliError::Ended {
            code,
            message: if code == headless::WAITING {
                format!(
                    "the turn waits on you, kept: once it is answered, `oath session resume \
                     {session}` goes on"
                )
            } else {
                format!(
                    "the turn ended {:?} rather than completing (exit {code}: {})",
                    outcome.outcome,
                    headless::meaning(code)
                )
            },
        })
    };
    if output.json {
        telling.rest(&frames);
        if waits {
            headless::record(&serde_json::json!({
                "type": "waiting",
                "session": session,
                "approvals": outcome.waiting_on,
                "questions": outcome.waiting_on_question.into_iter().collect::<Vec<_>>(),
                "sign_ins": outcome.waiting_on_sign_in.into_iter().collect::<Vec<_>>(),
                "processes": outcome.waiting_on_processes,
                "paused": outcome.paused,
            }));
        }
        headless::record(&headless::result_record(session, &ended, code));
        if let Some(failure) = &outcome.failure {
            eprintln!("{failure}");
        }
        return ends(code);
    }
    // The turn's end in the two lines every client shows, in place of its
    // counts: the outcome and why, then what it used. A turn that waits has not
    // ended: it is named, and what it waits for follows.
    let lines = if waits {
        vec![format!("turn {} Waiting", outcome.turn_id)]
    } else {
        ended.lines()
    };
    for line in &lines {
        println!("{line}");
    }
    if lines.is_empty() {
        println!(
            "  {}",
            oath_tui::render::outcome_line(
                oath_protocol::dto::TurnOutcome::from(outcome.outcome),
                outcome.failure.as_deref()
            )
        );
    }
    if let Some(message) = &outcome.assistant_message {
        println!();
        println!("{message}");
    }
    if let Some(failure) = &outcome.failure {
        eprintln!();
        eprintln!("{failure}");
    }
    match outcome.status {
        oath_core::session::TurnStatus::Completed => ends(code),
        // Not a failure: the turn holds a call for an approval.
        oath_core::session::TurnStatus::Waiting if outcome.paused => {
            // The session was paused while the turn ran: what was in flight
            // finished, and it waits for its person.
            println!();
            println!("waiting   the session is paused");
            println!("run `oath session resume {session}` to continue it");
            ends(code)
        }
        // The agent asked its person a question: its words, and how to answer.
        oath_core::session::TurnStatus::Waiting if outcome.waiting_on_question.is_some() => {
            let question_id = outcome.waiting_on_question.expect("guarded above");
            let asked = oath_store::repository::person_question::get(
                &open_database(cli)?.reader().map_err(CliError::Store)?,
                question_id,
            )
            .map_err(CliError::Store)?;
            println!();
            println!("question  {question_id}");
            if let Some(asked) = asked {
                println!("{}", asked.question);
                for choice in &asked.choices {
                    println!("  - {choice}");
                }
            }
            println!();
            println!(
                "answer with `oath session answer {session} {question_id} <answer>`, or \
                 prompt the session with your answer"
            );
            ends(code)
        }
        // It waits for a background process to end: a host that stays up
        // resumes it when one does; this one ends its processes as it stops, so
        // the turn goes on at the next resume. A call waits for its person to
        // sign in to a remote MCP server: which, and how to let it go on or
        // fail it, never an approval that does not exist.
        oath_core::session::TurnStatus::Waiting if outcome.waiting_on_sign_in.is_some() => {
            let integration_id = outcome.waiting_on_sign_in.expect("guarded above");
            let name = oath_store::repository::extension::get_integration(
                &open_database(cli)?.reader().map_err(CliError::Store)?,
                integration_id,
            )
            .map_err(CliError::Store)?
            .map_or_else(
                || integration_id.to_string(),
                |integration| integration.name,
            );
            println!();
            println!("waiting   sign-in to integration {name}");
            for approval_id in &outcome.waiting_on {
                println!("waiting   approval {approval_id}");
            }
            println!(
                "a call waits for you to sign in, and nothing of it was sent: sign in with \
                 `oath extension login {name}`, then run `oath session resume {session}`; \
                 or decline with `oath extension login {name} --decline`, which fails it"
            );
            ends(code)
        }
        oath_core::session::TurnStatus::Waiting if !outcome.waiting_on_processes.is_empty() => {
            println!();
            for process_id in &outcome.waiting_on_processes {
                println!("waiting   process {process_id}");
            }
            println!(
                "the turn goes on once one ends; a daemon resumes it then, or run \
                 `oath session resume {session}`"
            );
            ends(code)
        }
        oath_core::session::TurnStatus::Waiting => {
            println!();
            for approval_id in &outcome.waiting_on {
                println!("waiting   approval {approval_id}");
            }
            println!(
                "answer each with `oath approval resolve <approval>`, then run \
                 `oath session resume {session}`"
            );
            ends(code)
        }
        // A turn that did not produce a result is a failed command, so a
        // script driving this can tell without parsing the text, by its
        // code.
        _ => ends(code),
    }
}

/// The protocol request a person's act about authority is, and the directory
/// whose policy files to re-read when it is answered in-process.
fn authority_request(command: &Command) -> Result<(Request, Option<PathBuf>), CliError> {
    use oath_protocol::command::{
        ApprovalResolveParams, GrantRevokeParams, PolicyExplainParams, WorkspaceTrustParams,
    };
    // A directory is sent canonical and absolute: the host's working directory
    // is not this process's.
    let canonical = |dir: &PathBuf| -> Result<(String, PathBuf), CliError> {
        let path = std::fs::canonicalize(dir).map_err(|source| CliError::Io {
            what: dir.display().to_string(),
            source,
        })?;
        Ok((path.display().to_string(), path))
    };
    Ok(match command {
        Command::Approval(ApprovalCommand::Resolve {
            approval,
            answer: Some(answer),
        }) => (
            Request::ApprovalResolve(ApprovalResolveParams {
                approval_id: approval.id(),
                answer: (*answer).into(),
            }),
            None,
        ),
        Command::Policy(PolicyCommand::Explain {
            session,
            capability,
        }) => (
            Request::PolicyExplain(PolicyExplainParams {
                session_id: session.id(),
                capability: capability.clone(),
            }),
            None,
        ),
        Command::Workspace(WorkspaceCommand::Trust { dir }) => {
            let (path, dir) = canonical(dir)?;
            (
                Request::WorkspaceTrust(WorkspaceTrustParams { path }),
                Some(dir),
            )
        }
        Command::Workspace(WorkspaceCommand::Untrust { dir }) => {
            let (path, dir) = canonical(dir)?;
            (
                Request::WorkspaceUntrust(WorkspaceTrustParams { path }),
                Some(dir),
            )
        }
        // A person's acceptance at their terminal, of one file at the digest
        // shown.
        Command::Instructions(InstructionsCommand::Accept {
            path,
            digest,
            folder,
        }) => {
            let (root, _) = canonical(folder)?;
            (
                Request::InstructionsAccept(oath_protocol::command::InstructionsAcceptParams {
                    root,
                    path: path.clone(),
                    digest: digest.clone(),
                }),
                None,
            )
        }
        Command::Instructions(InstructionsCommand::Show { .. }) => {
            unreachable!("a read, routed before the authority commands")
        }
        Command::Grant(GrantCommand::Revoke { grant, reason }) => (
            Request::GrantRevoke(GrantRevokeParams {
                grant_id: grant.id(),
                reason: reason.clone(),
            }),
            None,
        ),
        // A person's listings and withdrawal, answered as every act about
        // authority is.
        Command::Grant(GrantCommand::List { session }) => (
            Request::GrantList(oath_protocol::command::GrantListParams {
                session_id: session.as_ref().map(reference::Ref::id),
            }),
            None,
        ),
        Command::Policy(PolicyCommand::Rules { all }) => (
            Request::PolicyRules(oath_protocol::command::PolicyRulesParams { all: *all }),
            None,
        ),
        Command::Policy(PolicyCommand::Withdraw { rule, reason }) => (
            Request::PolicyRuleRevoke(oath_protocol::command::PolicyRuleRevokeParams {
                rule_id: rule.id(),
                reason: reason.clone(),
            }),
            None,
        ),
        Command::Session(SessionCommand::Pin {
            session,
            model,
            provider,
        }) => {
            let target = match (model, provider) {
                (Some(name), _) => oath_protocol::dto::RouteTarget::Model { name: name.clone() },
                (None, Some(provider)) => oath_protocol::dto::RouteTarget::Provider {
                    provider: (*provider).into(),
                },
                (None, None) => unreachable!("clap requires one of the two"),
            };
            (
                Request::SessionPinRoute(oath_protocol::command::SessionPinRouteParams {
                    session_id: session.id(),
                    target,
                }),
                None,
            )
        }
        Command::Session(SessionCommand::Unpin { session }) => (
            Request::SessionUnpinRoute(oath_protocol::command::SessionUnpinRouteParams {
                session_id: session.id(),
            }),
            None,
        ),
        Command::Session(SessionCommand::Reasoning { session, level }) => {
            let level = if level.trim().eq_ignore_ascii_case("default") {
                None
            } else {
                Some(
                    ReasoningIntensity::named(level)
                        .ok_or_else(|| CliError::UnknownSessionReasoning(level.clone()))?
                        .into(),
                )
            };
            (
                Request::SessionSetReasoning(oath_protocol::command::SessionSetReasoningParams {
                    session_id: session.id(),
                    level,
                }),
                None,
            )
        }
        Command::Session(SessionCommand::Speed { session, speed }) => {
            let speed = if speed.trim().eq_ignore_ascii_case("default") {
                None
            } else {
                Some(
                    oath_core::inference::Speed::named(speed)
                        .ok_or_else(|| {
                            CliError::Usage(format!(
                                "{} is no speed: standard, fast, ultrafast, or default for each \
                                 deployment's own",
                                oath_core::text::reveal(speed)
                            ))
                        })?
                        .into(),
                )
            };
            (
                Request::SessionSetSpeed(oath_protocol::command::SessionSetSpeedParams {
                    session_id: session.id(),
                    speed,
                }),
                None,
            )
        }
        Command::Session(SessionCommand::Title { session, title, .. }) => (
            Request::SessionSetTitle(oath_protocol::command::SessionSetTitleParams {
                session_id: session.id(),
                title: title.clone(),
            }),
            None,
        ),
        Command::Operation(OperationCommand::Resolve {
            operation,
            happened,
            ..
        }) => (
            Request::OperationResolve(oath_protocol::command::OperationResolveParams {
                operation_id: operation.id(),
                resolution: if *happened {
                    oath_protocol::dto::OperationResolution::Happened
                } else {
                    oath_protocol::dto::OperationResolution::DidNotHappen
                },
            }),
            None,
        ),
        _ => unreachable!("only the authority commands are routed here"),
    })
}

fn print_authority_response(response: &Response) {
    match response {
        Response::ApprovalResolve(result) => match (result.grant_id, result.policy_rule_id) {
            (Some(grant), _) => println!("granted   {grant}"),
            (None, Some(rule)) => println!("rule      {rule}"),
            (None, None) => println!("denied"),
        },
        Response::PolicyExplain(result) => {
            println!("verdict   {:?}", result.verdict);
            for rule in &result.considered {
                println!(
                    "rule      {} {:?} {:?} {:?}{}{}",
                    rule.rule_id,
                    rule.source,
                    rule.effect,
                    rule.standing,
                    if rule.trusted { "" } else { " (untrusted)" },
                    rule.file
                        .as_ref()
                        .map(|f| format!(" from {f}"))
                        .unwrap_or_default(),
                );
            }
        }
        Response::WorkspaceTrust(result) => println!("trusted   {}", result.trust_id),
        Response::WorkspaceUntrust(result) => match result.withdrawn {
            Some(trust) => println!("withdrawn {trust}"),
            None => println!("not trusted"),
        },
        Response::GrantRevoke => println!("revoked"),
        Response::GrantList(result) => standing::print_grants(result),
        Response::PolicyRules(result) => standing::print_rules(result),
        Response::PolicyRuleRevoke(result) => standing::print_withdrawn(result),
        Response::InstructionsAccept(result) => {
            if result.accepted.is_empty() {
                println!("nothing to accept: every instruction file of the folder is followed");
            }
            for accepted in &result.accepted {
                // What it holds that no person can see, said first.
                if !accepted.invisible.is_empty() {
                    println!(
                        "note      {} holds characters you cannot see: {}; they never reach a \
                         model",
                        oath_core::text::reveal(&accepted.path),
                        named_code_points(&accepted.invisible)
                    );
                }
                println!(
                    "{} {} {}",
                    if accepted.recorded {
                        "accepted "
                    } else {
                        "unchanged"
                    },
                    oath_core::text::reveal(&accepted.path),
                    accepted.digest
                );
            }
        }
        Response::SessionPinRoute(result) => {
            print_pin("pinned   ", &result.pin);
            if !result.changed {
                println!("unchanged: the session was already pinned to it");
            }
        }
        Response::OperationResolve(result) => {
            println!("resolved  {} {:?}", result.operation_id, result.status);
        }
        Response::SessionUnpinRoute(result) => match &result.unpinned {
            Some(pin) => print_pin("unpinned ", pin),
            None => println!("not pinned"),
        },
        Response::SessionSetSpeed(result) => {
            println!(
                "speed    {}",
                result
                    .speed
                    .map_or("each deployment's own", oath_protocol::dto::CallSpeed::word)
            );
            if !result.changed {
                println!("unchanged: the session already had it");
            }
        }
        Response::SessionSetTitle(result) => {
            println!(
                "title    {}",
                result.title.as_deref().map_or_else(
                    || "none yet: its agent gives one as it works".to_owned(),
                    |title| oath_core::text::reveal(title).into_owned()
                )
            );
            if !result.changed {
                println!("unchanged: it was called so already");
            }
        }
        Response::SessionSetReasoning(result) => {
            print_reasoning(result.reasoning.as_ref());
            if !result.changed {
                println!("unchanged: the session already preferred it");
            }
        }
        other => println!("{other:?}"),
    }
}

/// The protocol request a person's act on memory is.
fn memory_request(command: &MemoryCommand) -> Result<Request, CliError> {
    use oath_protocol::command::{
        MemoryAnswerScopeParams, MemoryCorrectParams, MemoryForgetParams, MemoryPinParams,
        MemoryRememberParams,
    };
    Ok(match command {
        MemoryCommand::Remember {
            content,
            kind,
            scope,
            session,
            ..
        } => {
            let scope = match stated_scope(*scope) {
                Some(scope) => scope,
                None => ask_scope(content)?,
            };
            // The directory is sent canonical and absolute: the host's
            // working directory is not this process's.
            let path = std::env::current_dir()
                .and_then(std::fs::canonicalize)
                .ok()
                .map(|dir| dir.display().to_string());
            Request::MemoryRemember(MemoryRememberParams {
                content: content.clone(),
                kind: (*kind).into(),
                scope,
                session_id: session.as_ref().map(SessionRef::id),
                path,
            })
        }
        MemoryCommand::Correct {
            memory, content, ..
        } => Request::MemoryCorrect(MemoryCorrectParams {
            memory_id: *memory,
            content: content.clone(),
        }),
        MemoryCommand::Pin { memory } => Request::MemoryPin(MemoryPinParams { memory_id: *memory }),
        MemoryCommand::Forget { memory, proposal } => Request::MemoryForget(MemoryForgetParams {
            memory_id: *memory,
            proposal_id: *proposal,
        }),
        MemoryCommand::Answer {
            question, scope, ..
        } => {
            let answer = stated_scope(*scope).ok_or(CliError::ScopeRequired)?;
            Request::MemoryAnswerScope(MemoryAnswerScopeParams {
                question_id: *question,
                answer,
            })
        }
        MemoryCommand::Consolidate { .. }
        | MemoryCommand::InstallEmbedder
        | MemoryCommand::Reindex { .. }
        | MemoryCommand::List { .. }
        | MemoryCommand::Show { .. } => {
            unreachable!("these are routed before a request is built")
        }
    })
}

fn stated_scope(scope: ScopeArgs) -> Option<oath_protocol::dto::ScopeAnswer> {
    if scope.project {
        Some(oath_protocol::dto::ScopeAnswer::Project)
    } else if scope.everywhere {
        Some(oath_protocol::dto::ScopeAnswer::Everywhere)
    } else {
        None
    }
}

/// Ask at the terminal whether a memory is for this project or everywhere;
/// refused where there is no terminal to ask at.
fn ask_scope(content: &str) -> Result<oath_protocol::dto::ScopeAnswer, CliError> {
    use std::io::{BufRead as _, IsTerminal as _, Write as _};
    if !std::io::stdin().is_terminal() {
        return Err(CliError::ScopeRequired);
    }
    let mut stderr = std::io::stderr();
    loop {
        let _ = write!(
            stderr,
            "remember \"{content}\" for this (p)roject, or (e)verywhere? "
        );
        let _ = stderr.flush();
        let mut line = String::new();
        if std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|source| CliError::Io {
                what: "the terminal".to_owned(),
                source,
            })?
            == 0
        {
            return Err(CliError::ScopeRequired);
        }
        match line.trim().to_ascii_lowercase().as_str() {
            "p" | "project" => return Ok(oath_protocol::dto::ScopeAnswer::Project),
            "e" | "everywhere" => return Ok(oath_protocol::dto::ScopeAnswer::Everywhere),
            _ => {}
        }
    }
}

/// What a person's kernel restart did: the kernel ended, whether its namespace
/// was saved and how much of it, what was set aside, and the execution
/// interrupted.
fn print_kernel_restart(result: &oath_protocol::command::KernelRestartResult, clean: bool) {
    for line in kernel_restart_lines(result, clean) {
        println!("{line}");
    }
}

/// The lines [`print_kernel_restart`] prints, one fact each.
fn kernel_restart_lines(
    result: &oath_protocol::command::KernelRestartResult,
    clean: bool,
) -> Vec<String> {
    let mut lines = vec![match result.kernel_id {
        Some(kernel) => format!("restarted kernel {kernel}"),
        None => "no kernel is running for the session".to_owned(),
    }];
    if let Some(operation) = result.interrupted_operation_id {
        lines.push(format!("interrupted {operation}: its outcome is unknown"));
    }
    if result.saved {
        lines.push(format!(
            "saved     {} name(s) kept, {} skipped",
            result.kept, result.skipped
        ));
    } else if result.stopped {
        // A clean restart sets the latest save aside, as its own line says,
        // so only a plain one leaves it standing.
        lines.push(format!(
            "stopped   it did not finish the interrupted execution in time, or its save broke \
             it; nothing was saved{}",
            if clean {
                ""
            } else {
                ", and the latest save stands"
            }
        ));
    } else if result.kernel_id.is_some() && !clean {
        lines.push("not saved; the latest save stands".to_owned());
    }
    match result.discarded_snapshot_id {
        Some(save) => lines.push(format!(
            "set aside {save} and every save before it; the next kernel starts empty, and the \
             saves are kept"
        )),
        None if clean => {
            lines.push("nothing saved to set aside; the next kernel starts empty".to_owned());
        }
        None => {}
    }
    if result.kernel_id.is_some() || result.discarded {
        lines.push("the next Python execution starts a new kernel".to_owned());
    }
    lines
}

/// What a pause, an archive or an unarchive did.
fn print_lifecycle(response: &Response, session: SessionId) {
    match response {
        Response::SessionPause(_) => {
            println!("paused");
            println!(
                "what is running finishes and starts no model call; run \
                 `oath session resume {session}` to continue it"
            );
        }
        Response::SessionArchive(result) => {
            println!(
                "archived; it was {}",
                erased_serialize::Word::word(&result.archived_from)
            );
            if let Some(episode) = result.episode_id {
                println!("episode   {episode}");
            }
        }
        Response::SessionUnarchive(result) => {
            println!(
                "unarchived; it is {}",
                erased_serialize::Word::word(&result.status)
            );
        }
        _ => {}
    }
}

/// What deleting a session removed and kept, and why, or would: counts only,
/// since nothing the session held is said again, and what this host cannot
/// recall.
fn print_deleted(result: &oath_protocol::command::SessionDeleteResult) {
    let r = &result.removed;
    if result.deleted {
        println!("deleted {}", result.session_id);
        println!("removed");
    } else {
        println!("deleting {} would remove", result.session_id);
    }
    for (count, what) in [
        (r.events, "events of its history"),
        (r.turns, "turns"),
        (r.tasks, "tasks"),
        (r.agents, "agents"),
        (r.operations, "operations"),
        (r.processes, "processes"),
        (r.approvals, "approvals"),
        (r.grants, "grants"),
        (r.budgets, "budgets"),
        (r.workspace_views, "workspace views"),
        (r.change_sets, "change sets"),
        (r.messages, "messages"),
        (r.agent_results, "agent results"),
        (r.route_leases, "route leases"),
        (r.model_calls, "model calls"),
        (r.context_checkpoints, "context checkpoints"),
        (r.runtime_checkpoints, "runtime checkpoints"),
        (r.kernels, "Python kernels"),
        (r.kernel_saves, "kernel saves"),
        (r.working_memory, "working-memory notes"),
        (r.person_questions, "questions to you"),
        (r.setting_proposals, "changes of your settings it proposed"),
        (r.memory_proposals, "memory proposals"),
        (
            r.memories_forgotten,
            "memories it was all the evidence of, forgotten: their words purged",
        ),
        (
            r.memory_evidence,
            "pieces of evidence it gave other memories",
        ),
        (r.remote_tasks, "remote tasks"),
        (r.program_tasks, "agent programs' tasks"),
        (r.extensions, "extensions recorded for it alone"),
        (r.policy_rules, "policy rules scoped to it"),
        (
            r.artifacts,
            "artifacts only it referenced, with their content",
        ),
    ] {
        if count > 0 {
            println!("  {count:>6}  {what}");
        }
    }
    if let Some(e) = &result.evaluation {
        for (count, what) in [
            (e.findings, "mining findings"),
            (e.drafts_removed, "case drafts made from it alone"),
            (e.labs_removed, "mining labs that read it"),
        ] {
            if count > 0 {
                println!("  {count:>6}  {what}");
            }
        }
    }
    let k = &result.kept;
    let mut kept: Vec<String> = Vec::new();
    if k.artifacts_still_referenced > 0 {
        kept.push(format!(
            "{} artifacts other sessions also reference, content included",
            k.artifacts_still_referenced
        ));
    }
    if k.memories_with_other_evidence > 0 {
        kept.push(format!(
            "{} memories that have other evidence, having lost what it gave",
            k.memories_with_other_evidence
        ));
    }
    if k.policy_rules_from_its_approvals > 0 {
        kept.push(format!(
            "{} standing policy rules you made answering its approvals",
            k.policy_rules_from_its_approvals
        ));
    }
    if let Some(e) = &result.evaluation {
        if e.drafts_kept > 0 {
            kept.push(format!(
                "{} case drafts that rest on other sessions too, without its findings",
                e.drafts_kept
            ));
        }
        if e.cases_kept > 0 {
            kept.push(format!(
                "{} evaluation cases you accepted from its drafts, which are yours",
                e.cases_kept
            ));
        }
    }
    kept.push("your folder, and every change already published to it".to_owned());
    println!("kept");
    for line in kept {
        println!("  {line}");
    }
    let b = &result.beyond_recall;
    if b.remote_tasks_sent > 0 || b.program_tasks_started > 0 || b.telemetry_deliveries > 0 {
        println!("beyond this host's recall");
        if b.remote_tasks_sent > 0 {
            println!(
                "  {} tasks it sent remote agents, which keep their own copy",
                b.remote_tasks_sent
            );
        }
        if b.program_tasks_started > 0 {
            println!(
                "  {} tasks it gave agent programs, whose vendors keep what they were sent",
                b.program_tasks_started
            );
        }
        if b.telemetry_deliveries > 0 {
            println!(
                "  what {} telemetry exporters delivered of it, which their destinations keep",
                b.telemetry_deliveries
            );
        }
    }
}

/// Why a deletion without `--yes` removed nothing, and how to go on.
fn confirm_deletion(session: SessionId) -> String {
    format!(
        "nothing was removed; deleting cannot be undone, so run `oath session delete {session} \
         --yes` to delete it"
    )
}

/// What a fork made: the new session, and where in the parent's history it was
/// cut, as the public cursor `oath session show` names it by.
fn print_forked(
    session: SessionId,
    parent: SessionId,
    cut: oath_protocol::cursor::EventCursor,
    task: oath_core::ids::TaskId,
) {
    println!("session   {session}");
    println!("forked    from {parent} at {cut}");
    println!("task      {task}");
}

/// A question the session's agent asked its person, and how to answer it.
fn print_question(asked: &oath_protocol::dto::PendingQuestion) {
    println!("question  {} {}", asked.question_id, asked.question);
    for choice in &asked.choices {
        println!("          - {choice}");
    }
}

/// A process of the session's still running, by identity alone: never what it
/// runs.
fn print_process(process: &oath_protocol::dto::RunningProcess) {
    println!(
        "process   {} by agent {} since {}",
        process.process_id, process.agent_id, process.started_at
    );
}

fn print_closed(episode: Option<oath_core::ids::MemoryId>) {
    match episode {
        Some(episode) => println!("closed; episode {episode}"),
        None => println!("closed"),
    }
}

/// The host's extensions, found as a host serving this directory finds
/// them: the system's and the person's, and the current directory's project
/// when a person trusts it.
fn local_extensions(cli: &Cli) -> Result<oath_runtime::extensions::ExtensionHost, CliError> {
    let data_dir = paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
    let db = Arc::new(open_database(cli)?);
    let clock: Arc<dyn oath_core::time::Clock> = Arc::new(SystemClock);
    let writer = Arc::new(EventWriter::new(Arc::clone(&db), Arc::clone(&clock), 16));
    let artifacts = Arc::new(
        LocalCasArtifactStore::open(
            paths::artifact_root(&data_dir),
            Arc::clone(&db),
            Arc::clone(&clock),
        )
        .map_err(CliError::Store)?,
    );
    let cwd = std::env::current_dir().map_err(|e| CliError::Io {
        what: "the current directory".to_owned(),
        source: e,
    })?;
    let (host, notices) = oath_runtime::extensions::host_for_directory(
        db,
        writer,
        clock,
        artifacts,
        data_dir,
        &cwd,
        &config_in_effect().settings.verify,
    )
    .map_err(CliError::Runtime)?;
    for notice in notices {
        eprintln!("{notice}");
    }
    Ok(host)
}

/// Answer `request`, one about the host's extensions, through the daemon that
/// serves or in process, as the local user, by the function it answers with.
pub(crate) fn extension_answer(
    cli: &Cli,
    remote: &Option<Endpoint>,
    request: Request,
) -> Result<Response, CliError> {
    if let Some(endpoint) = remote {
        return block_on_client(endpoint, |client| async move { client.call(request).await });
    }
    refuse_if_a_daemon_is_serving(cli)?;
    let host = local_extensions(cli)?;
    match request {
        // Reading a card is a request over the network.
        Request::ExtensionFetchCard(params) => block_on_multi(async {
            Ok(oath_daemon::answer_extension_fetch(
                &host,
                Some(oath_core::principal::LOCAL_USER),
                params,
            )
            .await?)
        }),
        request => Ok(oath_daemon::answer_extension_request(
            &host,
            Some(oath_core::principal::LOCAL_USER),
            request,
        )?),
    }
}

fn print_extension(entry: &oath_protocol::command::ExtensionEntry) {
    // What a person reads before enabling it is a file's or a server's
    // words: every character no person can see written as its escape, and
    // a file holding any named.
    use oath_core::text::reveal;
    println!("extension {}", entry.extension_id);
    println!(
        "  {:?} {}/{} {} ({:?}, {:?}){}",
        entry.class,
        reveal(&entry.publisher),
        reveal(&entry.name),
        reveal(&entry.version),
        entry.source,
        entry.status,
        if entry.takes_part { ", takes part" } else { "" }
    );
    println!("  shown as  {}", reveal(&entry.shown_as));
    if !entry.invisible.is_empty() {
        println!(
            "  holds     characters you cannot see: {}; shown escaped here, and they never \
             reach a model",
            named_code_points(&entry.invisible)
        );
    }
    println!("  digest    {}", entry.digest);
    if let Some(workspace) = entry.workspace_id {
        println!("  project   {workspace}");
    }
    if let Some(version) = &entry.installed_version {
        println!("  installed {version}");
    }
    if !entry.found {
        println!("  not found where it was recorded");
    }
    if let Some(launch) = &entry.launch {
        println!(
            "  runs      {} in {}",
            reveal(&launch.command.join(" ")),
            reveal(launch.directory.as_deref().unwrap_or("its private home"))
        );
    }
    if let Some(declared) = &entry.declared {
        print_declared(declared, "  ");
    }
    if let Some(agent) = &entry.remote_agent {
        println!("  card at   {}", reveal(&agent.card_url));
        match &agent.card {
            Some(card) => {
                println!(
                    "  agent     {} {}",
                    reveal(&card.name),
                    reveal(&card.version)
                );
                if !card.description.is_empty() {
                    println!("            {}", reveal(&card.description));
                }
                println!(
                    "  sends to  {} (A2A {}{})",
                    reveal(&card.endpoint),
                    reveal(&card.protocol_version),
                    if card.streaming { ", streams" } else { "" }
                );
                println!("  card      {}, read {}", card.digest, card.fetched_at);
            }
            None => println!(
                "  its card has not been read: `oath extension fetch {}`",
                entry.extension_id
            ),
        }
    }
    if let Some(agent) = &entry.program_agent {
        print_program_agent(agent);
    }
    if let Some(sign_in) = &entry.sign_in {
        let again = format!("`oath extension login {}`", entry.name);
        if !sign_in.signed_in {
            println!("  sign-in   not signed in: sign in with {again}");
        } else if !sign_in.current {
            println!(
                "  sign-in   signed in for another URL, issuer or client than its configuration \
                 names now, so not used: sign in again with {again}"
            );
        } else {
            println!(
                "  sign-in   signed in at {}{}{}",
                sign_in
                    .issuer
                    .as_deref()
                    .unwrap_or("its authorization server"),
                if sign_in.scopes.is_empty() {
                    String::new()
                } else {
                    format!(", scopes {}", sign_in.scopes.join(" "))
                },
                sign_in
                    .access_expires_at
                    .as_deref()
                    .map(|at| format!(", access until {at}, renewed by the host"))
                    .unwrap_or_default()
            );
        }
    }
    for tool in &entry.tools {
        println!(
            "  tool      {} ({:?}){}{}",
            reveal(&tool.local_name),
            tool.classification,
            if tool.available {
                ""
            } else {
                ", no longer listed"
            },
            if tool.held_back.is_some() {
                ", held back until you accept it (`oath extension tools`)"
            } else {
                ""
            }
        );
    }
}

/// An agent program, for a person to read before enabling it: what enabling
/// it agrees to is said plainly, whatever it is called.
fn print_program_agent(agent: &oath_protocol::command::ProgramAgentEntry) {
    use oath_core::text::reveal;
    println!("  program   {}", reveal(&agent.program));
    if let Some(model) = &agent.model {
        println!("  model     {}", reveal(model));
    }
    println!("  reaches   {}", reveal(&agent.reaches.join(", ")));
    println!(
        "  reads     all of the project copy it is given but its secret files, and may send what \
         it reads to those hosts"
    );
    println!(
        "  commands  {}",
        match (agent.commands, agent.commands_apart) {
            (true, true) =>
                "any, run by oath in a sandbox apart from the program; one that needs a site asks \
                 you",
            (true, false) if agent.converses =>
                "any, run by oath apart from the program where it asks oath to, and otherwise by \
                 the program inside its own sandbox",
            (true, false) => "any, run by the program inside its own sandbox",
            (false, _) => "none: it only edits files",
        }
    );
    println!(
        "  talks     {}",
        match (agent.converses, agent.goes_on) {
            (true, true) =>
                "it may ask questions, be told more as it works, and be taken up again after a stop",
            (true, false) =>
                "it may ask questions and be told more as it works; it cannot be taken up again \
                 after a stop, since its file names no folder of its `conversations`",
            (false, _) =>
                "it is given one task for one answer: it cannot ask, and is started afresh each \
                 time",
        }
    );
    if agent.holds_sign_in {
        println!(
            "  sign-in   its own is in its sandbox with it, {}, and nothing else of yours that is \
             secret",
            if agent.commands_apart || !agent.commands {
                "where no command runs"
            } else {
                "beside any command it runs there itself, which could read it"
            }
        );
    }
    for lack in &agent.lacks {
        println!("  lacks     {}", reveal(lack));
    }
    if !agent.own_files.is_empty() {
        println!("  shown     yours: {}", reveal(&agent.own_files.join(", ")));
    }
    if agent.converses && !agent.commands_apart {
        // One oath knows has its folder of a project written for it, with
        // nothing in it that runs.
        println!(
            "  project   {}; in one you trust it sees them, and starts itself what they start",
            if agent.project_files.is_empty() {
                "the files a project has for it are shown to it, since its own file does not name \
                 them as `project_files`"
                    .to_owned()
            } else {
                format!(
                    "in one you do not trust it is not shown {} or AGENTS.md",
                    reveal(&agent.project_files.join(", "))
                )
            }
        );
    }
    if agent.own_rules {
        println!(
            "  rules     your own rules and skills for it are shown to it, and never your hooks \
             or servers"
        );
    }
    println!(
        "  limits    {} at once, {} minutes each{}{}{}{}",
        agent.max_running,
        agent.wall_time_minutes,
        agent
            .task_tokens
            .map(|most| format!(", {} tokens each", oath_runtime::options::grouped(most)))
            .unwrap_or_default(),
        agent
            .task_cost
            .as_ref()
            .map(|most| format!(", {most} each by its own count"))
            .unwrap_or_default(),
        agent
            .plan_share
            .map(|share| format!(", {share}% of a quota window each"))
            .unwrap_or_default(),
        match (agent.pay_past_plan, agent.past_plan_tokens) {
            (true, Some(most)) => format!(
                "; it may go on past its plan's quota, which costs you more, for up to {} tokens \
                 a task",
                oath_runtime::options::grouped(most)
            ),
            (true, None) => "; it may go on past its plan's quota, which costs you more".to_owned(),
            (false, _) => "; it never pays past its plan".to_owned(),
        }
    );
}

/// What an extension declares its launched process may reach and hold,
/// for a person to read before enabling or installing it, each line led by
/// `indent`.
fn print_declared(declared: &oath_protocol::command::ExtensionDeclaredEntry, indent: &str) {
    use oath_protocol::command::SecretDelivery;
    for destination in &declared.network {
        println!("{indent}network   {destination}");
    }
    for destination in &declared.local_network {
        println!("{indent}network   {destination}, on your own network");
    }
    for reference in &declared.env {
        let how = match reference.delivery {
            SecretDelivery::StandIn => format!(
                "a stand-in, swapped only at {}",
                reference.destinations.join(", ")
            ),
            SecretDelivery::Value => {
                "its value, asked of you at each launch and never waived".to_owned()
            }
            SecretDelivery::Unavailable => format!(
                "nothing: {}",
                reference
                    .why
                    .as_deref()
                    .unwrap_or("the binding cannot be used")
            ),
        };
        println!(
            "{indent}env       {} from binding {}: {how}",
            reference.variable, reference.binding
        );
    }
    if !declared.destinations.is_empty() {
        println!(
            "{indent}reaches   {} through its egress gateway, asked at each launch",
            declared.destinations.join(", ")
        );
    }
}

/// The MCP integration configured as `name` in `extensions`: the one taking
/// part, else the one found, else any of that name.
fn integration_entry<'e>(
    extensions: &'e [oath_protocol::command::ExtensionEntry],
    name: &str,
) -> Result<&'e oath_protocol::command::ExtensionEntry, CliError> {
    let named: Vec<&oath_protocol::command::ExtensionEntry> = extensions
        .iter()
        .filter(|entry| entry.transport.is_some() && entry.name == name)
        .collect();
    named
        .iter()
        .find(|entry| entry.takes_part)
        .or_else(|| named.iter().find(|entry| entry.found))
        .or_else(|| named.first())
        .copied()
        .ok_or_else(|| CliError::Usage(format!("no MCP integration is named {name}")))
}

/// An integration's held-back tools, each with what it was and what it is,
/// revealed behind the approval's gutter, and the digests to accept them at.
fn print_held_back(entry: &oath_protocol::command::ExtensionEntry) {
    use oath_core::text::reveal;
    let name = reveal(&entry.name);
    println!("integration {name} (extension {})", entry.extension_id);
    let held: Vec<&oath_protocol::command::IntegrationToolEntry> = entry
        .tools
        .iter()
        .filter(|tool| tool.held_back.is_some())
        .collect();
    if held.is_empty() {
        println!("every tool it lists is accepted; none is held back");
        return;
    }
    println!(
        "held back {} tool(s): none is offered to a model or called until you accept it",
        held.len()
    );
    for tool in held {
        let Some(definition) = &tool.held_back else {
            continue;
        };
        println!();
        println!(
            "tool      {} ({}), {}",
            reveal(&tool.remote_name),
            reveal(&tool.local_name),
            if definition.accepted.is_some() {
                "changed by its server since you accepted it"
            } else {
                "listed by its server after you accepted its tools"
            }
        );
        let digest = tool.definition_digest.as_deref().unwrap_or("?");
        println!("digest    {digest}");
        if let Some(accepted) = &definition.accepted {
            print_definition("accepted", &accepted.description, &accepted.input_schema);
            if accepted.description == tool.description
                && accepted.input_schema == definition.input_schema
            {
                println!(
                    "          (what changed is past what a model is shown: cut from a \
                     description, or an example or comment dropped from its schema)"
                );
            }
        }
        print_definition("now", &tool.description, &definition.input_schema);
        if !definition.invisible.is_empty() {
            println!(
                "          it holds characters you cannot see: {}; they never reach a model",
                named_code_points(&definition.invisible)
            );
        }
        println!(
            "accept it with `oath extension tools accept {name} {} --digest {digest}`",
            reveal(&tool.remote_name)
        );
    }
    if let Some(all) = &entry.held_back_digest {
        println!();
        println!("accept every one with `oath extension tools accept {name} --digest {all}`");
    }
}

/// One definition of a tool, under `label`: its description and its schema,
/// pretty-printed, each line behind the gutter, revealed.
fn print_definition(label: &str, description: &str, schema: &serde_json::Value) {
    const GUTTER: &str = "  │ ";
    println!("{label}");
    println!("  description");
    for line in oath_core::text::reveal_keeping_lines(description).lines() {
        println!("{GUTTER}{line}");
    }
    println!("  schema");
    let pretty = serde_json::to_string_pretty(schema).unwrap_or_default();
    for line in oath_core::text::reveal_keeping_lines(&pretty).lines() {
        println!("{GUTTER}{line}");
    }
}

/// What an acceptance accepted.
fn print_tools_accepted(result: &oath_protocol::command::IntegrationToolsAcceptResult) {
    use oath_core::text::reveal;
    if result.accepted.is_empty() {
        println!(
            "nothing to accept: no tool of integration {} is held back",
            reveal(&result.integration)
        );
    }
    for tool in &result.accepted {
        println!(
            "accepted  {} of integration {} at {}{}",
            reveal(&tool.tool),
            reveal(&result.integration),
            tool.digest,
            if tool.recorded {
                ""
            } else {
                " (accepted already)"
            }
        );
    }
}

/// A tool a session's agent selected that is held back, with the commands that
/// show and accept it.
fn print_held_back_tool(held: &oath_protocol::dto::HeldBackTool) {
    use oath_core::text::reveal;
    println!(
        "held back {} of integration {}: its server changed it since you accepted it, and it \
         is not offered; `oath extension tools {}` shows it, `oath extension tools accept {} {} \
         --digest {}` accepts it",
        reveal(&held.local_name),
        reveal(&held.integration),
        reveal(&held.integration),
        reveal(&held.integration),
        reveal(&held.tool),
        held.digest
    );
}

fn print_extension_response(response: &Response) {
    match response {
        Response::ExtensionList(result) => {
            if result.extensions.is_empty() {
                println!("no extensions");
            }
            for entry in &result.extensions {
                print_extension(entry);
            }
        }
        Response::ExtensionEnable(result) | Response::ExtensionDisable(result) => {
            // Said first, before what it enabled.
            if matches!(response, Response::ExtensionEnable(_))
                && !result.extension.invisible.is_empty()
            {
                println!(
                    "note      its file holds characters you cannot see: {}; they never reach a \
                     model",
                    named_code_points(&result.extension.invisible)
                );
            }
            print_extension(&result.extension);
            if let Some(why) = &result.lock_failure {
                eprintln!("the project's extensions lock was not written: {why}");
            }
        }
        Response::ExtensionFetchCard(result) => {
            print_extension(&result.extension);
            for skill in &result.skills {
                println!(
                    "  skill     {}: {}",
                    oath_core::text::reveal(&skill.name),
                    oath_core::text::reveal(&skill.description)
                );
            }
            let shown = u32::try_from(result.skills.len()).unwrap_or(u32::MAX);
            if result.skill_count > shown {
                println!("  and {} more skills", result.skill_count - shown);
            }
            for (name, kind) in &result.security {
                println!("  expects   {name} ({kind})");
            }
            if !result.changed {
                println!("the card is the one read before");
            }
            if result.disabled {
                println!("the card has changed since you enabled it, so it was disabled");
            }
            let entry = &result.extension;
            if !entry.takes_part
                && let Some(card) = entry.remote_agent.as_ref().and_then(|a| a.card.as_ref())
            {
                println!(
                    "it is sent nothing until you enable it with `oath extension enable {} \
                     --digest {}`",
                    entry.extension_id, card.digest
                );
            }
        }
        other => println!("{other:?}"),
    }
}

fn print_memory_response(response: &Response) {
    use oath_protocol::dto::MemoryOutcome;
    match response {
        Response::MemoryRemember(result)
        | Response::MemoryCorrect(result)
        | Response::MemoryAnswerScope(result) => {
            let what = match result.outcome {
                MemoryOutcome::Remembered => "remembered",
                MemoryOutcome::Merged => "already known; added as evidence to",
                MemoryOutcome::Superseded => "remembered, superseding the old; now",
                MemoryOutcome::Shadow => "kept as an unverified shadow item",
                MemoryOutcome::Rejected => "rejected",
                MemoryOutcome::AwaitingScope => "waiting for a scope; question",
                MemoryOutcome::Refused => "refused",
            };
            let id = result
                .memory_id
                .map(|id| id.to_string())
                .or_else(|| result.question_id.map(|id| id.to_string()))
                .unwrap_or_default();
            println!("{what} {id}");
            if let Some(reason) = &result.reason {
                println!("  {reason}");
            }
        }
        Response::MemoryForget => println!("forgotten"),
        Response::MemoryPin => println!("pinned"),
        Response::MemoryConsolidate(result) if result.consolidated => {
            println!(
                "consolidated: {} decided, {} merged, {} expired{}",
                result.proposals_decided,
                result.duplicates_merged,
                result.memories_expired,
                result
                    .episode_id
                    .map(|e| format!("; episode {e}"))
                    .unwrap_or_default()
            );
        }
        Response::MemoryConsolidate(_) => println!("nothing new to consolidate"),
        other => println!("{other:?}"),
    }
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
        println!("  constraint      {}", constraint.text);
    }
    println!("  version         {}", task.contract_version);
    println!(
        "  amended         {}",
        task.amended_at
            .map_or_else(|| "never".to_owned(), |at| at.to_rfc3339())
    );
    // Its taint, never cleared within it: each send outward is asked about, and
    // the person sees why.
    for taint in
        oath_store::repository::taint::for_task(&reader, task_id).map_err(CliError::Store)?
    {
        let source = (taint.source.integration())
            .map(|id| oath_store::repository::extension::get(&reader, id))
            .transpose()
            .map_err(CliError::Store)?
            .flatten();
        println!(
            "  tainted         {}",
            describe_taint(&oath_protocol::dto::TaskTaintSummary::from_domain(
                &taint,
                source.as_ref(),
            ))
        );
    }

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

    /// A ChatGPT account could not be signed in, kept or read.
    #[error("{0}")]
    Account(String),

    #[error("no {entity} with id {id}")]
    NotFound { entity: &'static str, id: String },

    /// A turn that did not complete, with its exit code by the table
    /// ([`headless::EXIT_CODES`]).
    #[error("{message}")]
    Ended { code: u8, message: String },

    /// No deployment is declared and none is named by a flag: where the
    /// host looked, and `oath setup`.
    #[error(
        "{0}, or name one with --model-script or --anthropic-model; with --socket the daemon \
         supplies the model"
    )]
    ModelRequired(String),

    /// No deployment is declared, for a command that names none.
    #[error("{0}")]
    NoModel(String),

    #[error(
        "--anthropic-model needs --context-limit and --output-limit: the model's limits are \
         the operator's to declare, not this program's to assume"
    )]
    LimitsRequired,

    #[error(
        "the store is at schema version {found} and this build's is {expected}; a host's start \
         migrates it, as `oath doctor --repair` does"
    )]
    DoctorSchemaBehind { found: i64, expected: i64 },

    #[error("unknown reasoning level {0:?}; use off, low, medium or high")]
    UnknownReasoning(String),

    #[error(
        "unknown reasoning level {0:?}; use off, minimal, low, medium, high, xhigh or max, or \
         default for the host's"
    )]
    UnknownSessionReasoning(String),

    #[error(
        "a daemon is already serving this state at {endpoint}; run the command without \
         --in-process or the flags that make it its own host, and it goes through the daemon, \
         or stop the daemon (`oath daemon stop`) to work in this process"
    )]
    DaemonIsServing { endpoint: String },

    /// No daemon serves and none could be started, or a daemon's own
    /// command could not do what it was asked.
    #[error("{0}")]
    DaemonStart(String),

    /// The daemon started for this command stopped refusing its
    /// configuration, which a command that runs a turn ends `3` for, as it
    /// does in process.
    #[error("{0}")]
    DaemonConfiguration(String),

    #[error(
        "say where to remember it with --project or --everywhere; there is no terminal to ask at"
    )]
    ScopeRequired,

    #[error("the host answered {method} to a different request")]
    UnexpectedResponse { method: &'static str },

    /// A command's arguments that do not say what it needs.
    #[error("{0}")]
    Usage(String),

    /// A backup that could not be taken, or one that is not restored,
    /// saying why.
    #[error("{0}")]
    Backup(String),

    /// An identifier a person wrote that names none, or more than one, saying
    /// which.
    #[error("{0}")]
    Unresolved(String),

    #[error(transparent)]
    Client(#[from] oath_protocol::ClientError),

    #[error(transparent)]
    Daemon(#[from] oath_daemon::DaemonError),

    #[error(transparent)]
    Shell(#[from] oath_tui::ShellError),

    #[error(transparent)]
    Eval(#[from] oath_runtime::eval::EvalError),
}

/// One of a verdict's checks as `oath changeset show` prints it: what the
/// verifier said it found and what the host found of it, the run it was bound
/// to or none, first, in the host's words; then the verifier's own words, its
/// subject and its detail, each quoted on one line so that nothing in them can
/// seem to be the host's ([`oath_core::text::quotable`]).
fn check_line(check: &oath_protocol::dto::CheckSummary) -> String {
    let found = match (&check.check, &check.evidence) {
        (_, Some(ran)) => format!(", ran it, exit {}", ran.exit_code),
        (oath_protocol::dto::CheckResult::Passed, None) => ", no run of it found".to_owned(),
        _ => String::new(),
    };
    let quoted = |text: &str| format!("`{}`", oath_core::text::quotable(text));
    let said = erased_serialize::Word::word(&check.check);
    let mut line = format!("  {said}{found}: {}", quoted(&check.subject));
    if let Some(detail) = &check.detail {
        line.push_str(&format!(", saying {}", quoted(detail)));
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    // The person's `[verify]` reaches every host this binary builds, through
    // the function `runtime_config` gives each host's configuration its
    // `config.toml` with, so a host started on a file naming a folder's checks
    // holds them.
    #[test]
    fn the_persons_required_checks_reach_the_host_this_binary_builds() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("project");
        std::fs::create_dir_all(&folder).unwrap();
        let file = dir.path().join("config.toml");
        std::fs::write(
            &file,
            format!(
                "schema_version = 1\n[[verify.required]]\nfolder = \"{}\"\nchecks = [\"make check\"]\n",
                folder.display()
            ),
        )
        .unwrap();
        let files = oath_runtime::instructions::load(&oath_runtime::instructions::ConfigFiles {
            system: None,
            user: Some(file),
        });
        assert!(files.refusal.is_none(), "{:?}", files.refusal);
        let config = RuntimeConfig::new(
            &folder,
            ModelSource::Scripted {
                script: "{\"turns\": []}".to_owned(),
            },
        )
        .with_config_files(oath_runtime::instructions::ConfigFiles::none(), &files)
        .unwrap();
        assert_eq!(
            config
                .held
                .now()
                .required_checks
                .for_folder(&std::fs::canonicalize(&folder).unwrap()),
            ["make check"]
        );
    }

    // A check is printed with the host's words first and the verifier's quoted
    // on one line after them, so a detail cannot print a line of its own that
    // reads as another check the host found was run.
    #[test]
    fn a_checks_line_puts_the_hosts_words_before_the_verifiers() {
        use oath_protocol::dto::{CheckEvidence, CheckResult, CheckSummary};
        let ran = CheckSummary {
            subject: "cargo test --workspace".to_owned(),
            check: CheckResult::Passed,
            detail: Some("all tests passed".to_owned()),
            evidence: Some(CheckEvidence {
                operation_id: oath_core::ids::OperationId::generate(),
                exit_code: 0,
            }),
        };
        assert_eq!(
            check_line(&ran),
            "  PASSED, ran it, exit 0: `cargo test --workspace`, saying `all tests passed`"
        );
        let forging = CheckSummary {
            subject: "README.md".to_owned(),
            check: CheckResult::Passed,
            detail: Some("read it\n  PASSED, ran it, exit 0: `cargo test`\r".to_owned()),
            evidence: None,
        };
        let line = check_line(&forging);
        assert!(!line.contains('\n') && !line.contains('\r'), "{line}");
        assert!(
            line.starts_with("  PASSED, no run of it found: `README.md`, saying `read it\\n"),
            "{line}"
        );
        assert_eq!(line.matches('`').count(), 4, "{line}");
        let not_run = CheckSummary {
            subject: "cargo clippy".to_owned(),
            check: CheckResult::NotRun,
            detail: None,
            evidence: None,
        };
        assert_eq!(check_line(&not_run), "  NOT_RUN: `cargo clippy`");
    }

    fn parsed(arguments: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("oath").chain(arguments.iter().copied()))
            .expect("parses")
            .finish()
            .expect("finishes")
    }

    fn refused(arguments: &[&str]) -> bool {
        Cli::try_parse_from(std::iter::once("oath").chain(arguments.iter().copied()))
            .map_err(drop)
            .and_then(|cli| cli.finish().map_err(drop))
            .is_err()
    }

    // Every command that takes a session, an approval or an operation takes a
    // short id, and each is found to be resolved before the command runs; one
    // missed would name the unminted identity.
    #[test]
    fn every_reference_a_command_takes_is_resolved_before_it_runs() {
        let s = "4f2a1c9b";
        let commands: [&[&str]; 45] = [
            &[s],
            &["session", "prompt", s, "hi"],
            &["session", "resume", s],
            &["session", "cancel", s],
            &["session", "close", s],
            &["session", "pause", s],
            &["session", "archive", s],
            &["session", "unarchive", s],
            &["session", "fork", s],
            &["session", "restore-points", s],
            &["session", "undo", s],
            &["session", "redo", s],
            &["session", "delete", s],
            &[
                "session",
                "answer",
                s,
                "question_01920000-0000-7000-8000-000000000001",
                "yes",
            ],
            &["session", "pin", s, "--model", "m"],
            &["session", "unpin", s],
            &["session", "show", s],
            &["session", "attach", s],
            &[
                "changeset",
                "show",
                s,
                "changeset_01920000-0000-7000-8000-000000000001",
            ],
            &[
                "changeset",
                "publish",
                s,
                "changeset_01920000-0000-7000-8000-000000000001",
            ],
            &[
                "changeset",
                "reject",
                s,
                "changeset_01920000-0000-7000-8000-000000000001",
            ],
            &[
                "agent",
                "show",
                s,
                "agent_01920000-0000-7000-8000-000000000001",
            ],
            &[
                "agent",
                "cancel",
                s,
                "agent_01920000-0000-7000-8000-000000000001",
            ],
            &["context", "show", s],
            &["context", "why", "memory:x", s],
            &["context", "budget", s],
            &["memory", "consolidate", s],
            &["memory", "remember", "x", "--session", s],
            &["python", "restart", s],
            &["policy", "explain", s, "filesystem.read"],
            &["operation", "list", "--session", s],
            &["events", "--session", s],
            &["extension", "login", "x", "--decline", "--session", s],
            &["approval", "resolve", s, "once"],
            &["approval", "show", s],
            &["operation", "resolve", s, "--happened"],
            // Grants and rules by their short ids.
            &["grant", "list", "--session", s],
            &["grant", "revoke", s, "--reason", "x"],
            &["policy", "withdraw", s],
            &["policy", "rules"],
            &["grant", "list"],
            &["--new"],
            &["last"],
            &["--from-start", s],
            &["session", "list"],
        ];
        let mut found = 0;
        for arguments in commands {
            let cli = parsed(arguments);
            let references = references_of(&cli.command);
            let named = references.sessions.len()
                + references.approvals.len()
                + references.operations.len()
                + references.grants.len()
                + references.rules.len();
            let expected = usize::from(arguments.contains(&s) || arguments == ["last"]);
            assert_eq!(named, expected, "{arguments:?}");
            found += named;
        }
        assert_eq!(found, 41);
    }

    // `oath` with no command opens the shell, `oath
    // <session>` that session, and a command's name is never taken for a
    // session; `--new` names none.
    #[test]
    fn bare_oath_opens_the_shell_and_a_command_is_never_a_session() {
        assert!(matches!(
            parsed(&[]).command,
            Command::Open(OpenArgs {
                session: None,
                new: false,
                from_start: false,
                plain: false
            })
        ));
        assert!(matches!(
            parsed(&["--new"]).command,
            Command::Open(OpenArgs { new: true, .. })
        ));
        assert!(matches!(
            parsed(&["4f2a1c9b"]).command,
            Command::Open(OpenArgs {
                session: Some(_),
                ..
            })
        ));
        assert!(matches!(
            parsed(&["session", "list"]).command,
            Command::Session(SessionCommand::List { .. })
        ));
        assert!(matches!(
            parsed(&["--data-dir", "/d", "session", "list", "--all"]).command,
            Command::Session(SessionCommand::List { all: true, .. })
        ));
        assert!(refused(&["--new", "last"]));
        assert!(refused(&["--new", "session", "list"]));
        assert!(refused(&["4f2a1c9b", "session", "list"]));
        assert!(refused(&["--from-start", "status"]));
        assert!(refused(&["not-a-session"]));
    }

    // A question code waits on says, at the terminal, what its call sends
    // behind the gutter and its reason revealed; one whose call cannot be read
    // says so, names `oath approval show`, and is still asked.
    #[test]
    fn a_question_code_waits_on_says_what_its_call_sends_and_reveals_its_reason() {
        let question = oath_runtime::waits::WaitingQuestion {
            session_id: SessionId::generate(),
            approval_id: oath_core::ids::ApprovalRequestId::generate(),
            operation_id: oath_core::ids::OperationId::generate(),
            tool: "exec".to_owned(),
            capability: "process.exec".to_owned(),
            reason: "`exec\u{202E}` from Python needs process.exec".to_owned(),
            taint: None,
        };
        let lines = waiting_lines(
            &question,
            Ok(Some(oath_protocol::dto::ApprovalArguments::Inline {
                text: "{\"argv\":[\"rm\",\"-rf\"]}".to_owned(),
            })),
        );
        assert!(lines.contains(&"  sends:".to_owned()), "{lines:?}");
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with(oath_tui::render::GUTTER) && l.contains("rm")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("`exec\\u{202E}` from Python")),
            "{lines:?}"
        );
        assert!(!lines.iter().any(|l| l.contains('\u{202E}')), "{lines:?}");
        let unread = waiting_lines(&question, Err("the store is busy".to_owned()));
        assert!(
            unread.iter().any(|l| l.contains("could not be read here")
                && l.contains(&format!("oath approval show {}", question.approval_id))),
            "{unread:?}"
        );
        assert!(
            unread
                .last()
                .is_some_and(|l| l.contains("oath approval resolve")),
            "still asked: {unread:?}"
        );
    }
    use clap::CommandFactory;

    #[test]
    fn the_command_tree_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn the_binary_is_named_for_the_tool_not_the_crate() {
        assert_eq!(Cli::command().get_name(), "oath");
    }

    // A clean restart that stopped a wedged kernel set its save aside, so it
    // never says the latest save stands; a plain one does.
    #[test]
    fn a_clean_restart_that_stopped_its_kernel_never_says_the_latest_save_stands() {
        let ids = oath_core::ids::SeededIds::new(16);
        let ids: &dyn oath_core::ids::IdSource = &ids;
        let stopped = oath_protocol::command::KernelRestartResult {
            kernel_id: Some(ids.next()),
            saved: false,
            kept: 0,
            skipped: 0,
            stopped: true,
            discarded: true,
            discarded_snapshot_id: Some(ids.next()),
            interrupted_operation_id: Some(ids.next()),
        };
        let clean = kernel_restart_lines(&stopped, true).join("\n");
        assert!(!clean.contains("the latest save stands"), "{clean}");
        assert!(clean.contains("nothing was saved"), "{clean}");
        assert!(clean.contains("the next kernel starts empty"), "{clean}");
        let plain = oath_protocol::command::KernelRestartResult {
            discarded: false,
            discarded_snapshot_id: None,
            ..stopped
        };
        let plain = kernel_restart_lines(&plain, false).join("\n");
        assert!(plain.contains("the latest save stands"), "{plain}");
    }
}
