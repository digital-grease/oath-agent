//! `oath config`: the effective configuration, where each part of it came
//! from, the directories the host uses, and a check of every file before a
//! restart.
//!
//! `show` asks a serving daemon, `config.inspect`, which answers with what
//! it holds; with none serving it reads the files in process. `reload` has a
//! serving daemon take up what they say now, `config.reload`, once its person
//! saw what differs and said yes.
//! `paths` names the directories. `validate` reads every file with the
//! host's own readers in process, whatever serves: it starts no host,
//! takes no lock, writes nothing, and exits non-zero on anything a start
//! would refuse, so a person checks a change before restarting a daemon.

use std::path::PathBuf;

use clap::Subcommand;

use oath_protocol::command::{
    ConfigInspectResult, ConfigReloadParams, ConfigReloadResult, Request, Response,
};
use oath_protocol::dto::{
    ConfigDifference, ConfigFileKind, ConfigFileState, ConfigLayer, ValueSource,
};
use oath_runtime::effective::{HostDirectories, Inspection, Overrides, Sources};
use oath_store::paths;

use crate::{Cli, CliError};

#[derive(Debug, Subcommand)]
pub(crate) enum ConfigCommand {
    /// Every file the host looks for, found, absent or set aside and why;
    /// each setting with the layer that set it; and every directory.
    ///
    /// Asks the daemon when one serves, which shows what it read at its
    /// start; otherwise reads the files now.
    Show {
        /// Print it as JSON, `config.inspect`'s answer.
        #[arg(long)]
        json: bool,
    },
    /// Have the running daemon take up what the files say now, with no
    /// restart: shows each setting that differs from what it goes by, and asks.
    ///
    /// Takes up every file at once, `config.toml`, `models.toml`,
    /// `credentials.toml`, your policies, profiles and integrations among
    /// them, or, where one of them cannot be read, none. A turn at work goes on
    /// by what it began with. Another oath on disk needs `oath daemon restart`.
    Reload {
        /// Take it up with nobody asked.
        #[arg(long)]
        yes: bool,
    },
    /// The directories the host uses.
    Paths,
    /// Read every configuration file as a start would, changing nothing,
    /// and exit non-zero on anything that would refuse one.
    ///
    /// Runs beside a serving daemon: it starts no host and takes no lock.
    Validate,
}

/// The directories this host uses: the system's and the person's configuration
/// directories, the data, state, runtime and cache directories and the client
/// socket.
pub(crate) fn host_directories(cli: &Cli) -> HostDirectories {
    let config_person = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .map(|dir| dir.join("oath"));
    let cache = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .map(|dir| dir.join("oath"));
    let data = paths::data_dir(cli.data_dir.clone());
    let runtime = data.as_deref().map(|data| paths::runtime_dir(None, data));
    HostDirectories {
        config_system: Some(PathBuf::from("/etc/oath")),
        config_person,
        socket: runtime.as_deref().map(paths::socket_path),
        runtime,
        state: crate::accounts::state_root(),
        log: data.as_deref().and_then(crate::daemon_log::path),
        data,
        cache,
    }
}

/// What the files say now, read in process, with `overrides` over them.
pub(crate) fn inspect_here(cli: &Cli, overrides: &Overrides) -> Inspection {
    let folder = std::env::current_dir().ok();
    oath_runtime::effective::inspect(&Sources::host(folder), overrides, host_directories(cli))
}

/// What the files say now, as [`inspect_here`] reads them, kept as a
/// daemon's start read them and watched for change.
pub(crate) fn watch_here(cli: &Cli, overrides: &Overrides) -> oath_runtime::effective::Watch {
    let folder = std::env::current_dir().ok();
    oath_runtime::effective::Watch::start(
        Sources::host(folder),
        overrides.clone(),
        host_directories(cli),
    )
}

/// Print what changed since a serving daemon read it, from its answer to
/// `config.inspect`, and whether its executable was replaced: what `oath
/// status` and `oath daemon status` say. Nothing where nothing changed.
pub(crate) fn print_changes(
    files: &[oath_protocol::dto::ConfigFileEntry],
    executable_replaced: bool,
) {
    let changed: Vec<_> = files.iter().filter(|f| f.changed).collect();
    for file in &changed {
        println!(
            "changed   {} {}{}",
            kind_word(file.kind).trim_end(),
            file.path,
            if file.refuses_start {
                " (it would refuse the daemon's start: oath config validate)"
            } else {
                ""
            }
        );
        if file.refuses_start {
            for reason in &file.reasons {
                println!("            {}", reason.shown);
            }
        }
    }
    if executable_replaced {
        println!("replaced  the oath on disk is not the one running; restart to use it");
    }
    if executable_replaced {
        println!("          {}", oath_daemon::RESTART_TO_APPLY);
    } else if !changed.is_empty() {
        println!("          {}", oath_daemon::RELOAD_TO_APPLY);
    }
}

pub(crate) fn run(cli: &Cli, command: &ConfigCommand) -> Result<(), CliError> {
    match command {
        ConfigCommand::Show { json } => {
            let result = match serving(cli) {
                Some(endpoint) => {
                    let response = crate::block_on_client(&endpoint, |client| async move {
                        client
                            .call(Request::ConfigInspect(
                                oath_protocol::command::ConfigInspectParams {},
                            ))
                            .await
                    })?;
                    match response {
                        Response::ConfigInspect(result) => result,
                        other => {
                            return Err(CliError::UnexpectedResponse {
                                method: other.method().as_str(),
                            });
                        }
                    }
                }
                None => {
                    oath_daemon::config_inspect_result(&inspect_here(cli, &Overrides::default()))
                }
            };
            if *json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result)
                        .map_err(|e| CliError::Usage(e.to_string()))?
                );
            } else {
                print_show(&result);
            }
            Ok(())
        }
        ConfigCommand::Reload { yes } => reload(cli, *yes),
        ConfigCommand::Paths => {
            let result = oath_daemon::config_inspect_result(&Inspection {
                directories: host_directories(cli),
                ..Inspection::default()
            });
            print_directories(&result);
            Ok(())
        }
        ConfigCommand::Validate => {
            let inspection = inspect_here(cli, &Overrides::default());
            let result = oath_daemon::config_inspect_result(&inspection);
            let mut problems = 0usize;
            for file in &result.files {
                if file.state == ConfigFileState::Absent {
                    continue;
                }
                let verdict = if file.refuses_start {
                    problems += 1;
                    "REFUSES A START"
                } else if file.state == ConfigFileState::SetAside {
                    "set aside"
                } else {
                    "ok"
                };
                println!("{verdict:15} {} {}", kind_word(file.kind), file.path);
                for reason in &file.reasons {
                    println!("                {}", reason.shown);
                }
            }
            if problems == 0 {
                println!("nothing here would refuse a start");
                Ok(())
            } else {
                Err(CliError::Runtime(
                    oath_runtime::RuntimeError::Configuration(format!(
                        "{problems} file{} would refuse a start; fix {} before restarting",
                        if problems == 1 { "" } else { "s" },
                        if problems == 1 { "it" } else { "them" }
                    )),
                ))
            }
        }
    }
}

/// Ask the daemon at `endpoint` what the files say that it does not hold, and, given the digest of
/// `changes` a person said yes to, to take it up.
fn reloaded(
    endpoint: &oath_protocol::transport::Endpoint,
    changes: Option<oath_core::artifact::ContentDigest>,
) -> Result<ConfigReloadResult, CliError> {
    let response = crate::block_on_client(endpoint, |client| async move {
        client
            .call(Request::ConfigReload(ConfigReloadParams { changes }))
            .await
    })?;
    match response {
        Response::ConfigReload(result) => Ok(result),
        other => Err(CliError::UnexpectedResponse {
            method: other.method().as_str(),
        }),
    }
}

fn reload(cli: &Cli, yes: bool) -> Result<(), CliError> {
    let Some(endpoint) = serving(cli) else {
        println!("no daemon is running: the next `oath` reads the files as they are");
        return Ok(());
    };
    let found = reloaded(&endpoint, None)?;
    if found.differs.is_empty() {
        println!("the daemon goes by what the files say");
        return Ok(());
    }
    for line in difference_lines(&found.differs) {
        println!("{line}");
    }
    for why in found.refused.iter().chain(&found.warned) {
        println!("{why}");
    }
    if !found.refused.is_empty() {
        return Err(CliError::Runtime(
            oath_runtime::RuntimeError::Configuration(
                "nothing was taken up: a file above cannot be read as it is, and the daemon goes \
                 on by what it holds"
                    .to_owned(),
            ),
        ));
    }
    if !yes {
        if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            return Err(CliError::Usage(
                "nothing was taken up: this asks you first, and its input is no terminal; \
                 `--yes` takes it up with nobody asked"
                    .to_owned(),
            ));
        }
        print!("have the daemon go by these? [y/N] ");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        let mut answer = String::new();
        std::io::stdin()
            .read_line(&mut answer)
            .map_err(|source| CliError::Io {
                what: "standard input".to_owned(),
                source,
            })?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("nothing was taken up");
            return Ok(());
        }
    }
    let taken = reloaded(&endpoint, Some(found.changes))?;
    for notice in &taken.notices {
        println!("{notice}");
    }
    println!("taken up: they hold from the next turn on");
    Ok(())
}

/// What `differs` says, each file once and what differs of it below.
fn difference_lines(differs: &[ConfigDifference]) -> Vec<String> {
    const NOTHING: &str = "not set";
    let mut lines = Vec::new();
    let mut file = "";
    for one in differs {
        let was = one.held.as_deref().unwrap_or(NOTHING);
        let now = one.now.as_deref().unwrap_or(NOTHING);
        if one.path != file {
            file = &one.path;
            lines.push(file.to_owned());
        }
        lines.push(if one.key.is_empty() {
            format!("  {now}")
        } else {
            format!(
                "  {}: {was}, now {now}{}",
                one.key,
                if one.overridden {
                    " (a flag the daemon was started with decides it)"
                } else {
                    ""
                }
            )
        });
    }
    lines
}

/// The daemon to ask, if one serves: the one `--socket` or `--daemon`
/// names, else the default endpoint's when something listens there.
fn serving(cli: &Cli) -> Option<oath_protocol::transport::Endpoint> {
    // A read: a serving daemon's answer, or this process's with
    // `--in-process` or none serving; it starts no daemon.
    if cli.in_process {
        return None;
    }
    if let Ok(Some(endpoint)) = crate::connection(cli) {
        return Some(endpoint);
    }
    crate::default_endpoint(cli)
        .ok()
        .filter(crate::daemon::serving)
}

const fn kind_word(kind: ConfigFileKind) -> &'static str {
    match kind {
        ConfigFileKind::Config => "config.toml     ",
        ConfigFileKind::Models => "models.toml     ",
        ConfigFileKind::Credentials => "credentials.toml",
        ConfigFileKind::Harness => "harness.toml    ",
        ConfigFileKind::Eval => "eval.toml       ",
        ConfigFileKind::Policy => "policy file     ",
        ConfigFileKind::Profile => "profile         ",
        ConfigFileKind::Integration => "integration     ",
        ConfigFileKind::Plugin => "plugin.toml     ",
        ConfigFileKind::Plugins => "plugins.toml    ",
    }
}

const fn layer_word(layer: ConfigLayer) -> &'static str {
    match layer {
        ConfigLayer::System => "system ",
        ConfigLayer::Person => "yours  ",
        ConfigLayer::Project => "project",
    }
}

const fn source_word(source: ValueSource) -> &'static str {
    match source {
        ValueSource::Default => "default",
        ValueSource::System => "system",
        ValueSource::Person => "yours",
        ValueSource::Flag => "flag",
    }
}

fn print_show(result: &ConfigInspectResult) {
    println!("files");
    for file in &result.files {
        let state = match file.state {
            ConfigFileState::Found => "found    ",
            ConfigFileState::Absent => "absent   ",
            ConfigFileState::SetAside => "set aside",
        };
        println!(
            "  {state} {} {} {}{}{}",
            layer_word(file.layer),
            kind_word(file.kind),
            file.path,
            if file.refuses_start {
                "  (refuses a start)"
            } else {
                ""
            },
            if file.changed {
                "  (changed since the daemon read it)"
            } else {
                ""
            }
        );
        for reason in &file.reasons {
            println!("            {}", reason.shown);
        }
    }
    println!("values");
    for value in &result.values {
        println!("  {} = {}", value.key, value.effective);
        for layer in &value.layers {
            println!("      {:8} {}", source_word(layer.source), layer.value);
        }
    }
    if result.files.iter().any(|f| f.changed) {
        println!("  {}", oath_daemon::RELOAD_TO_APPLY);
    }
    print_directories(result);
}

fn print_directories(result: &ConfigInspectResult) {
    println!("directories");
    let d = &result.directories;
    for (what, path) in [
        ("config (system)", &d.config_system),
        ("config (yours)", &d.config_person),
        ("data", &d.data),
        ("state", &d.state),
        ("runtime", &d.runtime),
        ("socket", &d.socket),
        ("cache", &d.cache),
        ("daemon log", &d.log),
    ] {
        println!(
            "  {what:16} {}",
            path.as_deref()
                .unwrap_or("(none: its variables are not set)")
        );
    }
}
