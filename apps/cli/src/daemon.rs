//! How a command reaches a host, and the daemon's own commands.
//!
//! # Which host a command uses
//!
//! A command that runs or changes a session's work ([`Reach::Daemon`]: every
//! `oath session` command that is not a read, `oath approval resolve`,
//! `oath grant revoke`, `oath operation resolve`, `oath agent cancel`, `tell` and
//! `resume`, `oath
//! changeset publish` and `reject`, `oath python restart` and `oath
//! extension login`) goes through the daemon at the default socket, or at
//! `--socket`, whenever one serves, with no flag; one that finds none
//! starts one ([`Start`]) and then goes through it. A command that reads,
//! or acts on authority beside a session's work ([`Reach::Either`]: `oath
//! session list`, `oath grant list` and `oath policy rules` among them), goes
//! through a serving daemon and otherwise works in process, starting
//! nothing. `--daemon` is still accepted and means the same as no flag;
//! `--in-process` keeps a command in process, as the default was, and is
//! refused while a daemon serves. A command that names a flag configuring
//! a host of its own (`--model-script`, `--anthropic-model`, `--allow`, a
//! curator's or an embedding source's) is its own host as `--in-process`
//! is: a daemon applies the model and grants it started with, so routing
//! such a command to one would ignore what the person named, an `--allow`
//! narrowing among it. The design holds: normal interactive use is through the
//! daemon, and in-process mode stays for tests, evaluations, embedding and
//! recovery.
//!
//! # Starting one
//!
//! With the user service installed, and the command naming no data
//! directory or socket of its own, the user manager is asked to start it;
//! otherwise the installed binary, as `/proc/self/exe` resolves it, is run
//! as `oath daemon run --detached`, detached from whatever started it,
//! with the daemon's fixed environment
//! ([`oath_daemon::environment::fixed`]). Either way the start waits up to
//! [`STARTUP`] for the socket, and a daemon that stops before serving has
//! its reason, the end of what it said on its standard error, told by the
//! command that started it.
//!
//! A command that runs a turn ends `3` for a refused configuration however
//! it reaches its host: before it starts a daemon it refuses as in process when
//! no deployment is declared or a `models.toml` does not read, which every
//! daemon's start refuses first; and a daemon that stops refusing anything else
//! of its configuration ends `3` itself, which its starter carries
//! ([`NotStarted`]).
//!
//! # Stopping one
//!
//! `oath daemon stop` sends `daemon.stop` and waits up to [`STOP_WAIT`] for
//! the socket to close and the host lock to be let go; `--signal` sends
//! `SIGTERM` instead to the pid the host lock's record names, once the
//! record is a daemon's, the lock is held, and the process with that pid
//! started when the record says. `oath daemon restart` is a stop and a
//! start. A stop interrupts every running root turn rather than cancelling
//! it.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use oath_protocol::client::{Client, ClientError};
use oath_protocol::command::{Request, Response};
use oath_protocol::transport::Endpoint;
use tokio::io::AsyncReadExt as _;

use crate::{
    ChangesetCommand, Cli, CliError, Command, DaemonCommand, EmbeddingArgs, ExtensionCommand,
    GrantCommand, MemoryCommand, OperationCommand, PythonCommand, RunArgs, SessionCommand,
};

/// How long a started daemon has to begin serving, and a stopped one to
/// end.
///
/// **Provisional**: a host recovers what a stopped one left before it serves,
/// which on a large store takes a while, and a stop waits for each running
/// turn's safe boundary and each kernel's save; past a minute a person is told
/// why it waits no longer.
pub(crate) const STARTUP: Duration = Duration::from_secs(60);

/// How long `oath daemon stop` waits for the daemon to end. **Provisional**,
/// for [`STARTUP`]'s reason: a turn's safe boundary and a kernel's save.
pub(crate) const STOP_WAIT: Duration = Duration::from_secs(60);

/// How much of a failed daemon's standard error is told.
///
/// **Provisional.** Two kibibytes: the end of a daemon's error output says
/// why it stopped, and a terminal or an editor shows it in a line or two,
/// not a log.
const ERROR_TAIL_BYTES: usize = 2 * 1024;

/// How a command reaches a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    /// It runs or changes a session's work: through the daemon, started if
    /// none serves.
    Daemon,
    /// It reads, or acts beside a session's work: through a serving daemon,
    /// and otherwise in process.
    Either,
    /// It is the host, a daemon's own command, or reads in process always.
    Here,
}

/// How `command` reaches a host.
pub(crate) const fn reach_of(command: &Command) -> Reach {
    match command {
        Command::Session(SessionCommand::List { .. } | SessionCommand::Show { .. }) => {
            Reach::Either
        }
        // Undo's history is a read.
        Command::Session(SessionCommand::RestorePoints { .. }) => Reach::Either,
        // A listing of grants is a read, as one of standing answers is; a
        // revocation changes authority, the daemon's.
        Command::Grant(GrantCommand::List { .. }) => Reach::Either,
        // The shell's opening is a client of the daemon.
        Command::Open(_)
        | Command::Session(_)
        | Command::Grant(GrantCommand::Revoke { .. })
        // An approval's reach, asked with no answer, is a read, and reaches its
        // host as `oath approval show` does.
        | Command::Approval(crate::ApprovalCommand::Resolve {
            answer: Some(_), ..
        })
        | Command::Operation(OperationCommand::Resolve { .. })
        | Command::Changeset(ChangesetCommand::Publish { .. } | ChangesetCommand::Reject { .. })
        | Command::Python(PythonCommand::Restart { .. })
        | Command::Extension(ExtensionCommand::Login { .. }) => Reach::Daemon,
        Command::Agent(command) if command.is_of_a_program() => Reach::Here,
        Command::Agent(crate::agents::AgentCommand::Add(_)) => Reach::Either,
        Command::Agent(command) if !command.reads() => Reach::Daemon,
        Command::Browser(args) if args.watches() => Reach::Either,
        Command::Process(_) => Reach::Either,
        Command::Approval(_)
        | Command::Policy(_)
        | Command::Workspace(_)
        | Command::Instructions(_)
        | Command::Task(_)
        | Command::Context(_)
        | Command::Agent(_)
        | Command::Changeset(_)
        | Command::Memory(
            MemoryCommand::Remember { .. }
            | MemoryCommand::Correct { .. }
            | MemoryCommand::Pin { .. }
            | MemoryCommand::Forget { .. }
            | MemoryCommand::Answer { .. }
            | MemoryCommand::Consolidate { .. }
            | MemoryCommand::List { .. }
            | MemoryCommand::Show { .. },
        )
        | Command::Extension(
            ExtensionCommand::List
            | ExtensionCommand::Enable { .. }
            | ExtensionCommand::Disable { .. }
            | ExtensionCommand::Fetch { .. }
            | ExtensionCommand::Tools { .. },
        ) => Reach::Either,
        _ => Reach::Here,
    }
}

/// The host-configuring flags `command` carries, if it carries any.
fn host_flags(command: &Command) -> (Option<&RunArgs>, Option<&EmbeddingArgs>) {
    let run = match command {
        Command::Session(
            SessionCommand::Prompt { run, .. }
            | SessionCommand::Say { run, .. }
            | SessionCommand::Resume { run, .. }
            | SessionCommand::Cancel { run, .. }
            | SessionCommand::Close { run, .. }
            | SessionCommand::Pause { run, .. }
            | SessionCommand::Archive { run, .. }
            | SessionCommand::Unarchive { run, .. }
            | SessionCommand::Fork { run, .. }
            | SessionCommand::RestorePoints { run, .. }
            | SessionCommand::Undo { run, .. }
            | SessionCommand::Redo { run, .. }
            | SessionCommand::Delete { run, .. }
            | SessionCommand::Answer { run, .. },
        )
        | Command::Python(PythonCommand::Restart { run, .. })
        | Command::Memory(MemoryCommand::Consolidate { run, .. })
        | Command::Changeset(
            ChangesetCommand::Publish { run, .. } | ChangesetCommand::Reject { run, .. },
        ) => Some(run),
        Command::Agent(command) => command.run(),
        _ => None,
    };
    let embedding = match command {
        Command::Memory(
            MemoryCommand::Remember { embedding, .. }
            | MemoryCommand::Correct { embedding, .. }
            | MemoryCommand::Answer { embedding, .. },
        ) => Some(embedding),
        _ => run.map(|run| &run.embedding),
    };
    (run, embedding)
}

/// Whether `command` names a flag that configures a host of its own: then
/// it is its own host, as `--in-process` would make it.
pub(crate) fn names_a_host(command: &Command) -> bool {
    let (run, embedding) = host_flags(command);
    run.is_some_and(|run| {
        run.model_script.is_some()
            || run.anthropic_model.is_some()
            || !run.allow.is_empty()
            || run.curator.curator_model_script.is_some()
            || run.curator.curator_anthropic_model.is_some()
    }) || embedding
        .is_some_and(|embedding| embedding.embedding_endpoint.is_some() || embedding.local_embedder)
}

/// Whether something answers on `endpoint` now.
pub(crate) fn serving(endpoint: &Endpoint) -> bool {
    match endpoint {
        Endpoint::UnixSocket(path) => std::os::unix::net::UnixStream::connect(path).is_ok(),
        _ => false,
    }
}

/// The endpoint a command uses, or `None` for in process, starting a daemon
/// for a command that needs one and finds none.
///
/// # Errors
///
/// [`CliError::Usage`] for `--in-process` given a command it has no meaning
/// for, and [`CliError::DaemonStart`] when no daemon serves and none could
/// be started, saying why and what to run.
pub(crate) fn route(cli: &Cli) -> Result<Option<Endpoint>, CliError> {
    if cli.in_process {
        if matches!(
            cli.command,
            Command::Daemon(_)
                | Command::Acp { .. }
                | Command::Open(_)
                | Command::Session(SessionCommand::Attach { .. })
        ) {
            return Err(CliError::Usage(
                "--in-process has no meaning here: this command is a daemon's, or a client of \
                 one"
                .to_owned(),
            ));
        }
        return Ok(None);
    }
    let reach = reach_of(&cli.command);
    let own_host = names_a_host(&cli.command);
    let explicit = crate::connection(cli)?;
    // A test's command not about routing (a build with `test-in-process`).
    if explicit.is_none() && oath_runtime::in_process_for_tests() {
        return Ok(None);
    }
    if let Some(endpoint) = explicit {
        if reach == Reach::Daemon && !own_host && !serving(&endpoint) {
            start_for(cli, &endpoint)?;
        }
        return Ok(Some(endpoint));
    }
    if reach == Reach::Here || own_host {
        return Ok(None);
    }
    let endpoint = crate::default_endpoint(cli)?;
    if serving(&endpoint) {
        return Ok(Some(endpoint));
    }
    if reach == Reach::Either {
        return Ok(None);
    }
    start_for(cli, &endpoint)?;
    Ok(Some(endpoint))
}

/// The folder a daemon started for `command` works in: the one it names,
/// or this process's.
fn folder_of(command: &Command) -> PathBuf {
    let named = match command {
        Command::Session(SessionCommand::New { run, .. }) => run.workspace.clone(),
        _ => host_flags(command).0.map(|run| run.workspace.clone()),
    };
    named.unwrap_or_else(|| PathBuf::from("."))
}

/// Start a daemon for `cli`'s command at `endpoint`, and wait until it
/// serves.
fn start_for(cli: &Cli, endpoint: &Endpoint) -> Result<(), CliError> {
    // What a daemon's start refuses first, refused here for a command that
    // runs a turn, in the words and with the code a command in process
    // gives: the daemon is started with no model flags, so the command's
    // own do not count.
    if crate::runs_a_turn(&cli.command) {
        crate::refuse_without_a_deployment(false)?;
    }
    let data_dir =
        oath_store::paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
    let start = Start {
        endpoint: endpoint.clone(),
        data_dir,
        data_dir_named: cli.data_dir.is_some(),
        socket: cli.socket.clone(),
        log: cli.log.clone(),
        folder: folder_of(&cli.command),
    };
    crate::block_on_multi(async move { start.run().await.map_err(CliError::from) })?;
    eprintln!("oath: started a daemon at {}", endpoint.describe());
    Ok(())
}

/// Why a daemon was not started: the reason in the person's terms, and
/// whether the daemon stopped refusing its configuration, exiting
/// [`crate::headless::CONFIGURATION`], which a command that runs a turn
/// then ends with too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NotStarted {
    /// Why.
    pub(crate) why: String,
    /// Whether its configuration was refused.
    pub(crate) configuration: bool,
}

impl From<String> for NotStarted {
    fn from(why: String) -> Self {
        Self {
            why,
            configuration: false,
        }
    }
}

impl From<NotStarted> for CliError {
    fn from(not: NotStarted) -> Self {
        if not.configuration {
            Self::DaemonConfiguration(not.why)
        } else {
            Self::DaemonStart(not.why)
        }
    }
}

/// A daemon to start, and where.
#[derive(Debug, Clone)]
pub(crate) struct Start {
    /// Where it serves.
    pub(crate) endpoint: Endpoint,
    /// The data directory it works in.
    pub(crate) data_dir: PathBuf,
    /// Whether the command named the data directory, which the user
    /// service, serving the default one, does not.
    pub(crate) data_dir_named: bool,
    /// The socket as the command line named it, passed to the daemon.
    pub(crate) socket: Option<PathBuf>,
    /// The log filter the command line named, passed to the daemon.
    pub(crate) log: Option<String>,
    /// The folder it works in by default.
    pub(crate) folder: PathBuf,
}

/// The person's configuration directory, `$XDG_CONFIG_HOME` or
/// `~/.config`.
pub(crate) fn config_home() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|h| !h.is_empty())
                .map(|h| PathBuf::from(h).join(".config"))
        })
}

/// Whether the user service is installed.
fn service_installed() -> bool {
    config_home().is_some_and(|home| oath_daemon::service::unit_path(&home).is_file())
}

/// The installed binary, as `/proc/self/exe` resolves it, refused when it
/// was removed or replaced since this process started.
///
/// # Errors
///
/// Why it cannot be named.
pub(crate) fn installed_binary() -> Result<PathBuf, String> {
    named_binary(
        std::fs::read_link("/proc/self/exe")
            .map_err(|error| format!("this program's executable cannot be found: {error}"))?,
    )
}

/// The binary `/proc/self/exe` names as `link`, refused when the kernel
/// says it was deleted, which a binary replaced by rename is.
fn named_binary(path: PathBuf) -> Result<PathBuf, String> {
    if path.as_os_str().as_encoded_bytes().ends_with(b" (deleted)") {
        return Err(
            "the oath this command runs from was replaced or removed since it started, so it \
             starts no daemon; run the command again"
                .to_owned(),
        );
    }
    Ok(path)
}

/// The daemon's fixed environment, from this process's, keeping what the
/// person's and the system's `credentials.toml` name and `extra`.
pub(crate) fn daemon_environment(
    extra: impl IntoIterator<Item = String>,
) -> Vec<(std::ffi::OsString, std::ffi::OsString)> {
    let mut named = oath_daemon::environment::credential_variables(
        &oath_runtime::extensions::ExtensionDirectories::host(),
    );
    named.extend(extra);
    oath_daemon::environment::fixed(std::env::vars_os(), &named)
}

impl Start {
    /// Whether the start goes through the user service, `installed` saying
    /// whether it is: only for a command naming no data directory or socket
    /// of its own, since the service serves the default ones.
    const fn through_service(&self, installed: bool) -> bool {
        self.socket.is_none() && !self.data_dir_named && installed
    }

    /// Start the daemon and wait until it serves.
    ///
    /// # Errors
    ///
    /// Why it could not be started, or why it stopped before serving, in
    /// the person's terms, and whether it stopped refusing its
    /// configuration.
    pub(crate) async fn run(&self) -> Result<(), NotStarted> {
        let Endpoint::UnixSocket(socket) = &self.endpoint else {
            return Err(format!("no daemon serves {}", self.endpoint.describe()).into());
        };
        if self.socket.is_none()
            && std::env::var_os("XDG_RUNTIME_DIR").is_none_or(|dir| dir.is_empty())
        {
            return Err(format!(
                "no daemon serves {}, and none is started: XDG_RUNTIME_DIR is not set, so \
                 there is no runtime directory for a daemon's socket; set it, or start one with \
                 `oath --socket <path> daemon run` and give this command the same \
                 `--socket <path>`, or run it with --in-process",
                socket.display()
            )
            .into());
        }
        if self.through_service(service_installed()) {
            return self.start_service(socket).await;
        }
        let program = installed_binary()?;
        let mut command = tokio::process::Command::new(program);
        let environment = daemon_environment(Vec::new());
        // Where its log is, as the daemon will find it, and how long it is
        // now: what it writes from here is this start's.
        let log = {
            let named = |name: &str| {
                environment
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, v)| v.clone())
            };
            log_of(
                &self.data_dir,
                named("XDG_STATE_HOME"),
                named("HOME"),
                named(oath_runtime::LOG_IN_DATA_FOR_TESTS_VARIABLE).is_some(),
            )
        };
        let logged_before = log.as_deref().map_or(0, oath_telemetry::log::length);
        command
            .env_clear()
            .envs(environment)
            .arg("--data-dir")
            .arg(&self.data_dir);
        if let Some(filter) = &self.log {
            command.arg("--log").arg(filter);
        }
        if let Some(socket) = &self.socket {
            command.arg("--socket").arg(socket);
        }
        command
            .args(["daemon", "run", "--detached", "--workspace"])
            .arg(&self.folder)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            // It outlives this command by design.
            .kill_on_drop(false);
        let mut child = command
            .spawn()
            .map_err(|error| format!("a daemon could not be started: {error}"))?;
        let said = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let reading = child.stderr.take().map(|mut stderr| {
            let said = Arc::clone(&said);
            tokio::spawn(async move {
                let mut chunk = [0u8; 1024];
                while let Ok(read) = stderr.read(&mut chunk).await {
                    if read == 0 {
                        break;
                    }
                    let mut said = said
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    said.extend_from_slice(&chunk[..read]);
                    let over = said.len().saturating_sub(ERROR_TAIL_BYTES);
                    said.drain(..over);
                }
            })
        });
        let deadline = tokio::time::Instant::now() + STARTUP;
        let mut exited = None;
        let outcome = loop {
            if tokio::net::UnixStream::connect(socket).await.is_ok() {
                break Ok(());
            }
            if exited.is_none()
                && let Ok(Some(status)) = child.try_wait()
            {
                exited = Some(status);
                // Another daemon may hold the data directory, starting as
                // this one tried to: then its socket is waited for. If none
                // does, or a command's host holds it, this one's failure is
                // the answer, its reason naming the holder.
                let another_daemon = oath_daemon::host_lock::held_elsewhere(&self.data_dir)
                    && oath_daemon::HostRecord::read(&self.data_dir).is_some_and(|record| {
                        record.role == oath_daemon::HostRole::Daemon && record.is_running()
                    });
                if !another_daemon {
                    break Err(format!("the daemon started for this stopped ({status})"));
                }
            }
            if tokio::time::Instant::now() >= deadline {
                break Err(format!(
                    "no daemon began serving {} within {} seconds",
                    socket.display(),
                    STARTUP.as_secs()
                ));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        if let Some(reading) = reading {
            // Let what it said before stopping be read in full.
            if exited.is_some() {
                let _ = tokio::time::timeout(Duration::from_secs(1), reading).await;
            } else {
                reading.abort();
            }
        }
        if exited.is_none() {
            // Reaped when it exits, so it is never a zombie of this process.
            tokio::spawn(async move {
                let _ = child.wait().await;
            });
        }
        // A daemon that refused its configuration exits with the table's
        // code for it (`main`), carried to the command it was started for.
        let configuration = exited
            .is_some_and(|status| status.code() == Some(i32::from(crate::headless::CONFIGURATION)));
        outcome.map_err(|why| {
            let said = said
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let said = String::from_utf8_lossy(&said);
            let said = said.trim();
            let why = if said.is_empty() {
                why
            } else {
                format!("{why}: {said}")
            };
            // And the last lines it logged, where it wrote any: its log says
            // what its standard error had no room for.
            let why = with_log(why, log.as_deref(), logged_before);
            NotStarted { why, configuration }
        })
    }

    /// Ask the user manager to start the installed service, and wait until
    /// it serves. While it waits, and once more when the socket never
    /// appears, the user manager is asked how the service's main process
    /// ended: one that exited [`oath_daemon::service::CONFIGURATION_REFUSED`],
    /// which the unit does not restart, refused its configuration, carried
    /// as such; anything the user manager does not say leaves the reason as
    /// it was, unclassed.
    async fn start_service(&self, socket: &Path) -> Result<(), NotStarted> {
        // Its log, where the daemon the service starts writes it from an
        // environment like this one's, and how long it is now.
        let log = log_of(
            &self.data_dir,
            std::env::var_os("XDG_STATE_HOME"),
            std::env::var_os("HOME"),
            false,
        );
        let logged_before = log.as_deref().map_or(0, oath_telemetry::log::length);
        let refused = |state: &ServiceState, why: String| NotStarted {
            why: with_log(why, log.as_deref(), logged_before),
            configuration: state.main_status
                == Some(i32::from(oath_daemon::service::CONFIGURATION_REFUSED)),
        };
        let started = tokio::process::Command::new("systemctl")
            .args(["--user", "start", oath_daemon::service::UNIT])
            .stdin(Stdio::null())
            .output()
            .await
            .map_err(|error| format!("systemctl could not be run to start the daemon: {error}"))?;
        if !started.status.success() {
            return Err(format!(
                "the user service {} did not start ({}): {}; `journalctl --user -u {}` says why",
                oath_daemon::service::UNIT,
                started.status,
                String::from_utf8_lossy(&started.stderr).trim(),
                oath_daemon::service::UNIT
            )
            .into());
        }
        let deadline = tokio::time::Instant::now() + STARTUP;
        let mut asked_at = tokio::time::Instant::now();
        while tokio::net::UnixStream::connect(socket).await.is_err() {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                let why = format!(
                    "the user service {} began no daemon serving {} within {} seconds; \
                     `journalctl --user -u {}` says why",
                    oath_daemon::service::UNIT,
                    socket.display(),
                    STARTUP.as_secs(),
                    oath_daemon::service::UNIT
                );
                let state = service_state().await.unwrap_or_default();
                return Err(refused(&state, why));
            }
            // A service that ended for good is not waited for.
            if now >= asked_at + SERVICE_ASKED_EVERY {
                asked_at = now;
                if let Some(state) = service_state().await
                    && state.active.as_deref() == Some("failed")
                {
                    let why = format!(
                        "the user service {} stopped before serving ({}, exit status {}); \
                         `journalctl --user -u {}` says why",
                        oath_daemon::service::UNIT,
                        state.result.as_deref().unwrap_or("its result unknown"),
                        state
                            .main_status
                            .map_or_else(|| "unknown".to_owned(), |s| s.to_string()),
                        oath_daemon::service::UNIT
                    );
                    return Err(refused(&state, why));
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(())
    }
}

/// How often a start through the user service asks the user manager
/// whether the service has ended while it waits for the socket.
///
/// **Provisional**: a process for each ask, and a refusal told within a
/// second of the daemon's exit.
const SERVICE_ASKED_EVERY: Duration = Duration::from_secs(1);

/// What the user manager says of the service: its state, its main
/// process's exit status and its result, each where it says it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ServiceState {
    /// `ActiveState`: `failed` once it ended for good.
    active: Option<String>,
    /// `ExecMainStatus`: the main process's exit status.
    main_status: Option<i32>,
    /// `Result`: `exit-code`, `success` and the like.
    result: Option<String>,
}

/// `systemctl show`'s `Key=Value` lines, read; a key it does not name, or
/// whose value does not read, is left unknown.
fn service_state_of(shown: &str) -> ServiceState {
    let mut state = ServiceState::default();
    for line in shown.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        match key.trim() {
            "ActiveState" if !value.is_empty() => state.active = Some(value.to_owned()),
            "ExecMainStatus" => state.main_status = value.parse().ok(),
            "Result" if !value.is_empty() => state.result = Some(value.to_owned()),
            _ => {}
        }
    }
    state
}

/// What the user manager says of the service now, through the `systemctl`
/// the start ran; `None` when it could not be asked or did not answer.
async fn service_state() -> Option<ServiceState> {
    let shown = tokio::process::Command::new("systemctl")
        .args([
            "--user",
            "show",
            "-p",
            "ActiveState,ExecMainStatus,Result",
            oath_daemon::service::UNIT,
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .ok()
        .filter(|shown| shown.status.success())?;
    Some(service_state_of(&String::from_utf8_lossy(&shown.stdout)))
}

/// `why`, with the last lines the daemon's log at `log` gained past
/// `before`, where it gained any: its log says what a refusal told
/// elsewhere had no room for.
fn with_log(why: String, log: Option<&Path>, before: u64) -> String {
    let Some(log) = log else {
        return why;
    };
    let lines = crate::daemon_log::since(log, before);
    if lines.is_empty() {
        return why;
    }
    format!(
        "{why}\nits log, {}, ends:\n  {}",
        log.display(),
        lines.join("\n  ")
    )
}

/// Where a daemon working in `data_dir` with `state_home` and `home` as its
/// environment's writes its log, as [`crate::daemon_log::path`] finds it in
/// that daemon, `in_data` whether its environment carries the test build's
/// variable that puts it under the data directory.
fn log_of(
    data_dir: &Path,
    state_home: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
    in_data: bool,
) -> Option<PathBuf> {
    if in_data && oath_runtime::log_in_data_for_tests() {
        return Some(oath_daemon::config::log_path(data_dir));
    }
    let state = state_home.map(PathBuf::from).filter(|p| p.is_absolute());
    let base = state.or_else(|| home.map(|h| PathBuf::from(h).join(".local").join("state")))?;
    Some(oath_daemon::config::log_path(&base.join("oath")))
}

/// `oath daemon run`'s own environment made the fixed one before it does
/// anything else: a daemon started with any other runs itself again with
/// it, whatever started it. `run` names the variable its own `--credential-env`
/// names, when a live model of its flags reads it.
///
/// # Errors
///
/// When it cannot run itself again.
pub(crate) fn fix_own_environment(run: &RunArgs) -> Result<(), CliError> {
    let flagged = (run.anthropic_model.is_some() || run.curator.curator_anthropic_model.is_some())
        .then(|| run.credential_env.clone());
    let mut named = oath_daemon::environment::credential_variables(
        &oath_runtime::extensions::ExtensionDirectories::host(),
    );
    named.extend(flagged);
    if oath_daemon::environment::is_fixed(std::env::vars_os(), &named) {
        return Ok(());
    }
    use std::os::unix::process::CommandExt as _;
    let mut arguments = std::env::args_os();
    let first = arguments.next().unwrap_or_else(|| "oath".into());
    let error = std::process::Command::new("/proc/self/exe")
        .arg0(first)
        .args(arguments)
        .env_clear()
        .envs(oath_daemon::environment::fixed(std::env::vars_os(), &named))
        .exec();
    Err(CliError::Io {
        what: "running the daemon again with its fixed environment".to_owned(),
        source: error,
    })
}

/// Wait until the daemon at `endpoint`, working in `data_dir`, has stopped:
/// its socket answers no one and the data directory's lock is free.
async fn stopped(endpoint: &Endpoint, data_dir: &Path, within: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        if !serving(endpoint) && !oath_daemon::host_lock::held_elsewhere(data_dir) {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// What a stop ended, for the person.
fn print_stopped(result: Option<&oath_protocol::command::DaemonStopResult>) {
    match result {
        Some(result) => {
            println!("stopped the daemon (pid {})", result.pid);
            for session in &result.interrupting {
                println!(
                    "interrupted session {session}'s running turn; a daemon's next start \
                     continues it, or `oath session resume {session}` does"
                );
            }
        }
        None => println!("stopped the daemon"),
    }
}

/// Send `SIGTERM` to the daemon the data directory's lock records, once the
/// record is a running daemon's and the lock is held.
fn signal(data_dir: &Path) -> Result<u32, CliError> {
    let refuse = |why: String| Err(CliError::DaemonStart(why));
    let Some(record) = oath_daemon::HostRecord::read(data_dir) else {
        return refuse(format!(
            "{} holds no record of a host this build reads, so there is no pid to signal",
            data_dir.join(oath_daemon::host_lock::LOCK_FILE).display()
        ));
    };
    if !oath_daemon::host_lock::held_elsewhere(data_dir) {
        return refuse(format!(
            "no host holds {}'s lock: the record there is a stopped host's (pid {}), and \
             nothing is signalled",
            data_dir.display(),
            record.pid
        ));
    }
    if record.role != oath_daemon::HostRole::Daemon {
        return refuse(format!(
            "the lock is held by a command running its host in process (pid {}), not a \
             daemon; --signal stops only a daemon",
            record.pid
        ));
    }
    if !record.is_running() {
        return refuse(format!(
            "pid {} is not the daemon that took the lock: it ended, or a later process has \
             its number, since its start time is not the one the lock records",
            record.pid
        ));
    }
    let pid = i32::try_from(record.pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
        .ok_or_else(|| CliError::DaemonStart(format!("pid {} is not a pid", record.pid)))?;
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).map_err(|error| {
        CliError::DaemonStart(format!(
            "pid {} could not be signalled: {error}",
            record.pid
        ))
    })?;
    Ok(record.pid)
}

/// `oath daemon stop`: what it ended, once it has ended.
fn stop(cli: &Cli, endpoint: &Endpoint, with_signal: bool) -> Result<bool, CliError> {
    let data_dir =
        oath_store::paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
    let asked = if with_signal {
        let pid = signal(&data_dir)?;
        println!("sent SIGTERM to the daemon (pid {pid})");
        None
    } else {
        let reached = endpoint.clone();
        let answered = crate::block_on_multi(async move {
            let (client, _events) =
                match Client::connect(&reached, "oath daemon stop", Vec::new()).await {
                    Ok(connected) => connected,
                    Err(ClientError::Transport(_)) => return Ok(None),
                    Err(other) => return Err(CliError::from(other)),
                };
            let response = client
                .call(Request::DaemonStop(
                    oath_protocol::command::DaemonStopParams {},
                ))
                .await?;
            client.close().await;
            Ok(Some(response))
        })?;
        match answered {
            None => {
                println!("no daemon serves {}; nothing to stop", endpoint.describe());
                return Ok(false);
            }
            Some(Response::DaemonStop(result)) => Some(result),
            Some(other) => {
                return Err(CliError::UnexpectedResponse {
                    method: other.method().as_str(),
                });
            }
        }
    };
    let ended = {
        let (endpoint, data_dir) = (endpoint.clone(), data_dir.clone());
        crate::block_on_multi(async move { Ok(stopped(&endpoint, &data_dir, STOP_WAIT).await) })?
    };
    if !ended {
        return Err(CliError::DaemonStart(format!(
            "the daemon did not stop within {} seconds{}",
            STOP_WAIT.as_secs(),
            if with_signal {
                ""
            } else {
                "; `oath daemon stop --signal` sends it SIGTERM"
            }
        )));
    }
    print_stopped(asked.as_ref());
    Ok(true)
}

/// `oath daemon status`: whether one serves, what it negotiated, and what
/// the data directory's lock records of it.
fn status(cli: &Cli, endpoint: &Endpoint) -> Result<(), CliError> {
    let reached = {
        let endpoint = endpoint.clone();
        crate::block_on_multi(async move {
            let (client, _events) =
                Client::connect(&endpoint, "oath daemon status", Vec::new()).await?;
            let negotiated = client.negotiated().clone();
            // Asked, the daemon looks again at what its start read.
            let inspected = client
                .call(Request::ConfigInspect(
                    oath_protocol::command::ConfigInspectParams {},
                ))
                .await;
            // And which sessions' tasks it held for their person.
            let listed = client
                .call(Request::SessionList(crate::held::every_session()))
                .await;
            let proposed = client.call(crate::proposals::those_waiting()).await;
            client.close().await;
            Ok((negotiated, inspected, listed, proposed))
        })
    };
    let (negotiated, inspected, listed, proposed) = match reached {
        Ok(negotiated) => negotiated,
        Err(error) => {
            // Not reachable is an answer, not a crash: asking whether a
            // daemon is running is the point of the command.
            println!("not running ({error})");
            return Ok(());
        }
    };
    println!("server   {}", negotiated.server_name);
    println!(
        "protocol {}.{}",
        negotiated.protocol.major, negotiated.protocol.minor
    );
    let data_dir =
        oath_store::paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
    match oath_daemon::HostRecord::read(&data_dir)
        .filter(|record| record.role == oath_daemon::HostRole::Daemon && record.is_running())
    {
        Some(record) => {
            println!("pid      {}", record.pid);
            println!("started  {}", record.started_at.to_rfc3339());
            println!(
                "binary   {}{}",
                record.executable.display(),
                if record.executable_replaced() {
                    " (replaced on disk since it started)"
                } else {
                    ""
                }
            );
            // The names its fixed environment kept, never a value.
            println!("env      {}", record.environment.join(" "));
        }
        None => println!(
            "pid      not recorded: {}'s lock names no running daemon",
            data_dir.display()
        ),
    }
    if let Some(log) = crate::daemon_log::path(&data_dir) {
        println!("log      {}", log.display());
    }
    // Its live kernels.
    for line in crate::python_packages::live_kernel_lines(&data_dir, 9) {
        println!("{line}");
    }
    let replaced = daemon_replaced(&data_dir);
    match inspected {
        Ok(Response::ConfigInspect(result)) => {
            crate::configuration::print_changes(&result.files, replaced);
        }
        Ok(other) => {
            return Err(CliError::UnexpectedResponse {
                method: other.method().as_str(),
            });
        }
        Err(error) => {
            println!("config   not asked ({error})");
            crate::configuration::print_changes(&[], replaced);
        }
    }
    match listed {
        Ok(Response::SessionList(result)) => {
            for line in crate::held::lines(&crate::held::held(result.sessions)) {
                println!("{line}");
            }
        }
        Ok(other) => {
            return Err(CliError::UnexpectedResponse {
                method: other.method().as_str(),
            });
        }
        Err(error) => println!("held      not asked ({error})"),
    }
    // An older daemon has none to tell of.
    if let Ok(Response::SettingProposals(found)) = proposed
        && let Some(line) = crate::proposals::status_line(found.proposals.len())
    {
        println!("{line}");
    }
    for capability in &negotiated.capabilities {
        println!("offers   {capability:?}");
    }
    Ok(())
}

/// Whether the daemon `data_dir`'s lock records as running started from an
/// executable since replaced on disk.
pub(crate) fn daemon_replaced(data_dir: &Path) -> bool {
    oath_daemon::HostRecord::read(data_dir)
        .filter(|record| record.role == oath_daemon::HostRole::Daemon && record.is_running())
        .is_some_and(|record| record.executable_replaced())
}

/// `oath daemon install-service`.
fn install_service(force: bool, enable: bool) -> Result<(), CliError> {
    let home = config_home().ok_or_else(|| {
        CliError::Usage(
            "neither XDG_CONFIG_HOME nor HOME says where the person's configuration is".to_owned(),
        )
    })?;
    let path = oath_daemon::service::unit_path(&home);
    let binary = installed_binary().map_err(CliError::DaemonStart)?;
    let wanted = oath_daemon::service::unit_file(&binary)
        .map_err(|error| CliError::Usage(error.to_string()))?;
    let io = |what: &Path| {
        let what = what.display().to_string();
        move |source| CliError::Io { what, source }
    };
    match std::fs::read_to_string(&path) {
        Ok(found) if found == wanted => {
            println!("installed {} (unchanged)", path.display());
        }
        Ok(found) => {
            for line in oath_daemon::service::difference(&found, &wanted) {
                println!("{line}");
            }
            if !force {
                return Err(CliError::Usage(format!(
                    "{} is a different service file; the lines above are what writing it would \
                     change, and --force writes it",
                    path.display()
                )));
            }
            write_whole(&path, &wanted).map_err(io(&path))?;
            println!("installed {} (written over)", path.display());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            write_whole(&path, &wanted).map_err(io(&path))?;
            println!("installed {}", path.display());
        }
        Err(error) => return Err(io(&path)(error)),
    }
    if enable {
        systemctl(&["daemon-reload"])?;
        systemctl(&["enable", "--now", oath_daemon::service::UNIT])?;
        println!("enabled and started {}", oath_daemon::service::UNIT);
    } else {
        println!(
            "`systemctl --user enable --now {}` starts it now and at each login, as \
             --enable does",
            oath_daemon::service::UNIT
        );
    }
    Ok(())
}

/// `oath daemon uninstall-service`: stopped, disabled and removed; and
/// `oath uninstall`'s.
pub(crate) fn uninstall_service() -> Result<(), CliError> {
    let home = config_home().ok_or_else(|| {
        CliError::Usage(
            "neither XDG_CONFIG_HOME nor HOME says where the person's configuration is".to_owned(),
        )
    })?;
    let path = oath_daemon::service::unit_path(&home);
    if !path.exists() {
        println!("no service is installed at {}", path.display());
        return Ok(());
    }
    systemctl(&["disable", "--now", oath_daemon::service::UNIT])?;
    std::fs::remove_file(&path).map_err(|source| CliError::Io {
        what: path.display().to_string(),
        source,
    })?;
    systemctl(&["daemon-reload"])?;
    println!("stopped, disabled and removed {}", path.display());
    Ok(())
}

fn systemctl(arguments: &[&str]) -> Result<(), CliError> {
    let output = std::process::Command::new("systemctl")
        .arg("--user")
        .args(arguments)
        .stdin(Stdio::null())
        .output()
        .map_err(|source| CliError::Io {
            what: "systemctl".to_owned(),
            source,
        })?;
    if output.status.success() {
        return Ok(());
    }
    Err(CliError::DaemonStart(format!(
        "`systemctl --user {}` failed ({}): {}",
        arguments.join(" "),
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    )))
}

/// `content` written whole beside `path` and renamed over it, its
/// directory made where it is not there.
fn write_whole(path: &Path, content: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension("service.new");
    std::fs::write(&temporary, content)?;
    std::fs::File::open(&temporary)?.sync_all()?;
    std::fs::rename(&temporary, path)
}

/// Stop the daemon serving `cli`'s endpoint, as `oath daemon stop` does:
/// `oath uninstall`'s first step.
pub(crate) fn stop_serving(cli: &Cli) -> Result<(), CliError> {
    let endpoint = match crate::connection(cli)? {
        Some(endpoint) => endpoint,
        None => crate::default_endpoint(cli)?,
    };
    stop(cli, &endpoint, false).map(|_| ())
}

/// Run one of the daemon's own commands but `run`.
pub(crate) fn run(cli: &Cli, command: &DaemonCommand) -> Result<(), CliError> {
    let endpoint = match crate::connection(cli)? {
        Some(endpoint) => endpoint,
        None => crate::default_endpoint(cli)?,
    };
    match command {
        DaemonCommand::Run { .. } => Ok(()),
        DaemonCommand::Status => status(cli, &endpoint),
        DaemonCommand::Stop { signal } => stop(cli, &endpoint, *signal).map(|_| ()),
        DaemonCommand::Restart => {
            stop(cli, &endpoint, false)?;
            let data_dir = oath_store::paths::data_dir(cli.data_dir.clone())
                .ok_or(CliError::NoDataDirectory)?;
            let start = Start {
                endpoint: endpoint.clone(),
                data_dir,
                data_dir_named: cli.data_dir.is_some(),
                socket: cli.socket.clone(),
                log: cli.log.clone(),
                folder: PathBuf::from("."),
            };
            crate::block_on_multi(async move { start.run().await.map_err(CliError::from) })?;
            println!("started a daemon at {}", endpoint.describe());
            Ok(())
        }
        DaemonCommand::InstallService { force, enable } => install_service(*force, *enable),
        DaemonCommand::UninstallService => uninstall_service(),
        DaemonCommand::Log { follow, lines } => crate::daemon_log::print(cli, *follow, *lines),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser as _;

    fn parsed(arguments: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("oath").chain(arguments.iter().copied()))
            .expect("parses")
            .finish()
            .expect("finishes")
    }

    // A command that runs or changes a session's work needs the daemon; one
    // that reads, or acts beside the work, uses one that serves; the rest never
    // route.
    #[test]
    fn each_command_reaches_the_host_its_work_needs() {
        let session = oath_core::ids::SessionId::generate().to_string();
        let approval = oath_core::ids::ApprovalRequestId::generate().to_string();
        for (arguments, reach) in [
            (vec!["session", "new", "--objective", "x"], Reach::Daemon),
            (vec!["session", "prompt", &session, "hi"], Reach::Daemon),
            (vec!["session", "attach", &session], Reach::Daemon),
            (vec!["session", "cancel", &session], Reach::Daemon),
            (vec!["session", "list"], Reach::Either),
            (vec!["session", "show", &session], Reach::Either),
            (vec!["approval", "show", &approval], Reach::Either),
            (
                vec!["approval", "resolve", &approval, "once"],
                Reach::Daemon,
            ),
            (vec!["memory", "list"], Reach::Either),
            // A listing of grants is a read, as one of standing answers is;
            // a revocation changes authority, the daemon's.
            (vec!["grant", "list"], Reach::Either),
            (vec!["policy", "rules"], Reach::Either),
            (
                vec!["grant", "revoke", "000000", "--reason", "x"],
                Reach::Daemon,
            ),
            // `oath` itself, a client of the daemon.
            (vec![], Reach::Daemon),
            (vec!["--new"], Reach::Daemon),
            (vec!["last"], Reach::Daemon),
            (vec!["store", "info"], Reach::Here),
            (vec!["events"], Reach::Here),
            (vec!["daemon", "status"], Reach::Here),
            (vec!["status"], Reach::Here),
        ] {
            assert_eq!(
                reach_of(&parsed(&arguments).command),
                reach,
                "{arguments:?}"
            );
        }
    }

    // A flag that configures a host makes the command its own host, so a daemon
    // never ignores an `--allow` narrowing or a named model; the defaults name
    // none.
    #[test]
    fn a_flag_that_configures_a_host_keeps_the_command_its_own_host() {
        let session = oath_core::ids::SessionId::generate().to_string();
        assert!(!names_a_host(
            &parsed(&["session", "prompt", &session, "hi"]).command
        ));
        for flags in [
            vec!["--allow", "filesystem.read"],
            vec!["--model-script", "m.json"],
            vec![
                "--anthropic-model",
                "m",
                "--context-limit",
                "1",
                "--output-limit",
                "1",
            ],
            vec!["--curator-model-script", "c.json"],
            vec!["--local-embedder"],
        ] {
            let mut arguments = vec!["session", "prompt", &session, "hi"];
            arguments.extend(flags.iter().copied());
            assert!(names_a_host(&parsed(&arguments).command), "{flags:?}");
        }
        assert!(names_a_host(
            &parsed(&[
                "memory",
                "remember",
                "x",
                "--everywhere",
                "--local-embedder"
            ])
            .command
        ));
    }

    // The user service starts the daemon only for a command naming no data
    // directory or socket of its own, which it serves.
    #[test]
    fn the_service_starts_only_the_daemon_it_serves() {
        let start = |data_dir_named, socket: Option<&str>| Start {
            endpoint: Endpoint::UnixSocket("/run/user/1/oath/oath.sock".into()),
            data_dir: "/d".into(),
            data_dir_named,
            socket: socket.map(PathBuf::from),
            log: None,
            folder: ".".into(),
        };
        assert!(start(false, None).through_service(true));
        assert!(!start(false, None).through_service(false));
        assert!(!start(true, None).through_service(true));
        assert!(!start(false, Some("/s")).through_service(true));
    }

    // The status the unit does not restart after, and that a start through the
    // service reads as a refused configuration, is the table's code for one;
    // `systemctl show`'s lines are read key by key, a status that does not read
    // left unknown so nothing is classed on it.
    #[test]
    fn a_service_that_exited_with_the_configuration_code_is_read_as_refusing_it() {
        assert_eq!(
            oath_daemon::service::CONFIGURATION_REFUSED,
            crate::headless::CONFIGURATION
        );
        assert_eq!(
            service_state_of("ActiveState=failed\nExecMainStatus=3\nResult=exit-code\n"),
            ServiceState {
                active: Some("failed".into()),
                main_status: Some(3),
                result: Some("exit-code".into()),
            }
        );
        assert_eq!(
            service_state_of("ExecMainStatus=\nnoise\nActiveState=\n"),
            ServiceState::default()
        );
    }

    // A command whose own executable was removed or replaced since it started
    // starts no daemon from it.
    #[test]
    fn a_replaced_binary_starts_no_daemon() {
        assert!(named_binary("/usr/bin/oath (deleted)".into()).is_err());
        assert_eq!(
            named_binary("/usr/bin/oath".into()).unwrap(),
            PathBuf::from("/usr/bin/oath")
        );
    }

    // `--in-process` keeps a command here, and has no meaning for a daemon's
    // own command or a client of one.
    #[test]
    fn in_process_keeps_a_command_here_and_is_refused_where_it_means_nothing() {
        let session = oath_core::ids::SessionId::generate().to_string();
        let here = parsed(&["--in-process", "session", "prompt", &session, "hi"]);
        assert_eq!(route(&here).unwrap(), None);
        for arguments in [
            vec!["--in-process", "daemon", "status"],
            vec!["--in-process", "acp"],
            vec!["--in-process", "session", "attach", &session],
        ] {
            assert!(
                matches!(route(&parsed(&arguments)), Err(CliError::Usage(_))),
                "{arguments:?}"
            );
        }
        assert!(
            Cli::try_parse_from(["oath", "--in-process", "--daemon", "session", "list"]).is_err(),
            "--in-process and --daemon conflict"
        );
    }
}
