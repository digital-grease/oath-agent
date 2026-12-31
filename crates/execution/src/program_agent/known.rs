//! The agent programs this host knows how to run.
//!
//! What is here was read from a program's own published pages, and tried with
//! the program: how it is run without a terminal, where its settings are, what
//! it reaches, and which files its sign-in is. A program not here is run by the
//! command its person gives.

use std::path::{Path, PathBuf};

use oath_core::egress::{HostName, NetworkDestination, Port};
use oath_core::program_agent::{ProgramAgentConfig, ProgramKind};

use super::worker;
use crate::sandbox::ExtensionMount;

/// Where a known program's own file is shown inside its sandbox, read-only.
pub const PROGRAM_DIRECTORY: &str = "/opt/oath/program";

/// One program this host knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownProgram {
    /// What a person calls it.
    pub label: &'static str,
    /// Its file's name.
    pub file: &'static str,
    /// Where its own installer puts it, below the person's home.
    pub installed: &'static str,
    /// Variables it is started with, each a constant.
    pub environment: &'static [(&'static str, &'static str)],
    /// The hosts it needs to do a task, each at port 443: named one by one,
    /// never a whole domain, since a host it does not need is a way out for
    /// what it reads.
    pub hosts: &'static [&'static str],
    /// The hosts it needs besides to sign a person in.
    pub sign_in_hosts: &'static [&'static str],
    /// The files its sign-in is, below its home.
    pub sign_in_files: &'static [&'static str],
    /// The folder of its home it is configured in, shown to it read-only and
    /// written whole by the host.
    pub configuration: &'static str,
    /// The folders of that one that hold words, a person's own, and never a
    /// program.
    pub own_words: &'static [&'static str],
    /// The folders of a project's folder for it that hold words.
    pub project_words: &'static [&'static str],
    /// The folder of its home its conversations are files of, each named by
    /// its identity and this ending.
    pub conversations: (&'static str, &'static str),
    /// The folder of a project it is configured in. What it holds that runs,
    /// hooks, servers and plugins, the program would start itself, unasked and
    /// beside its sign-in, so the folder is never shown to it as it is.
    pub project_folder: &'static str,
    /// Files of a project it takes instructions from: shown to it only for a
    /// project its person trusts, as this host reads its own.
    pub project_files: &'static [&'static str],
    /// Its settings file, below its home.
    pub settings_file: &'static str,
    /// Its arguments to sign a person in where there is no browser: it prints
    /// a link, and reads the code the person is given there.
    pub sign_in: &'static [&'static str],
    /// What the link it prints for that begins with: opened for the person, who
    /// is shown it as well, and nothing else it prints is.
    pub sign_in_link: &'static str,
    /// Its arguments to say whether it is signed in, by its exit.
    pub signed_in: &'static [&'static str],
    /// Its arguments to end its sign-in.
    pub sign_out: &'static [&'static str],
    /// Its arguments to say its version.
    pub version: &'static [&'static str],
    /// Its arguments to list the models its person's plan has.
    pub models: &'static [&'static str],
    /// Its arguments to say what is left of its plan, which
    /// [`super::plan::Plan`] reads.
    pub usage: &'static [&'static str],
    /// The folder of its home it puts the files it makes for its person in,
    /// plans, reports and pictures, each conversation's in a folder of its own
    /// identity, and below that the name of what is its own and no person's.
    pub made: (&'static str, &'static str),
    /// Whether it takes more words while it works, in the turn it is in.
    /// Another is stopped first and told then.
    pub steered: bool,
}

/// Google's Antigravity command-line program.
///
/// Its hosts were read from what it asked for as it signed in and ran on a
/// personal plan: it stops without `www.googleapis.com`, where it asks who
/// is signed in, though that host serves people's files too. It asks for
/// `play.googleapis.com` as well and does all it is asked without it.
pub const ANTIGRAVITY: KnownProgram = KnownProgram {
    label: "Antigravity",
    file: "agy",
    installed: ".local/bin/agy",
    environment: &[("AGY_CLI_DISABLE_AUTO_UPDATE", "true")],
    hosts: &[
        "aicode.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "oauth2.googleapis.com",
        "www.googleapis.com",
    ],
    sign_in_hosts: &["businessaicode.googleapis.com"],
    sign_in_files: &[
        ".local/share/keyrings/login.keyring",
        ".local/share/keyrings/user.keystore",
        ".gemini/antigravity-cli/cache/onboarding.json",
    ],
    configuration: ".gemini/config",
    own_words: &["rules", "skills"],
    project_words: &["rules", "skills", "agents"],
    conversations: (".gemini/antigravity-cli/conversations", ".db"),
    project_folder: ".agents",
    project_files: &["AGENTS.md", "GEMINI.md"],
    settings_file: ".gemini/antigravity-cli/settings.json",
    sign_in: &["login", "--no-browser"],
    sign_in_link: "https://accounts.google.com/",
    signed_in: &["login", "--status"],
    sign_out: &["logout"],
    version: &["--version"],
    models: &["models"],
    usage: &["usage", "--json"],
    made: (".gemini/antigravity-cli/brain", ".system_generated"),
    steered: true,
};

/// The program `kind` names, if this host knows it.
#[must_use]
pub const fn known(kind: ProgramKind) -> Option<&'static KnownProgram> {
    match kind {
        ProgramKind::Antigravity => Some(&ANTIGRAVITY),
        ProgramKind::Acp | ProgramKind::Command => None,
    }
}

/// The models a known program lists to its person, each by the name it is asked
/// for by and the one a person reads, as its own command prints them: one a
/// line, a tab between the two.
#[must_use]
pub fn models(printed: &str) -> Vec<(String, String)> {
    let named = |name: &str| {
        !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-._".contains(c))
    };
    printed
        .lines()
        .filter_map(|line| line.trim().split_once('\t'))
        .filter(|(name, _)| named(name))
        .take(64)
        .map(|(name, title)| {
            (
                name.to_owned(),
                oath_core::text::reveal(title.trim()).into_owned(),
            )
        })
        .collect()
}

/// Why a program cannot be run as it is configured. Its text is for the
/// person, who can put it right.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotRunnable {
    /// Its file is not there.
    #[error("{label} is not at {}: install it, or name where it is as `executable`", .path.display())]
    NotInstalled {
        /// What it is called.
        label: String,
        /// Where it was looked for.
        path: PathBuf,
    },
    /// What is there is not a file that can be run.
    #[error("{} is not a program that can be run", .0.display())]
    NotAProgram(PathBuf),
    /// It is somewhere its sandbox does not show.
    #[error("{} cannot be run in a sandbox: name the folder it is in as `directory`", .0.display())]
    NotShown(PathBuf),
    /// A host in its configuration is not one.
    #[error("`network` names {0:?}, which is not a host and a port")]
    NotAHost(String),
    /// What it is to reach of its person's own network is not on one.
    #[error("`local_network` names {0:?}, which is not a machine of your own network and a port")]
    NotOnOwnNetwork(String),
}

impl KnownProgram {
    /// Its file on this host: where `config` says, or where its own installer
    /// puts it below `home`; canonical, so what is bound is what was judged.
    ///
    /// # Errors
    ///
    /// Returns [`NotRunnable`] for one that is not there or cannot be run.
    pub fn find(
        &self,
        config: &ProgramAgentConfig,
        home: Option<&Path>,
    ) -> Result<PathBuf, NotRunnable> {
        let named = match (&config.executable, home) {
            (Some(named), _) => PathBuf::from(named),
            (None, Some(home)) => home.join(self.installed),
            (None, None) => PathBuf::from("~").join(self.installed),
        };
        let missing = || NotRunnable::NotInstalled {
            label: self.label.to_owned(),
            path: named.clone(),
        };
        let found = std::fs::canonicalize(&named).map_err(|_| missing())?;
        if !runnable(&found) {
            return Err(NotRunnable::NotAProgram(found));
        }
        Ok(found)
    }

    /// Where its file is shown inside its sandbox.
    #[must_use]
    pub fn place(&self) -> String {
        format!("{PROGRAM_DIRECTORY}/{}", self.file)
    }

    /// Its settings for a run of `config`, as its settings file holds them.
    ///
    /// Written for every run, since nothing else a run finds in its home is
    /// the person's: whether it may go on past its plan's quota, off unless
    /// the person turned it on here whatever they chose elsewhere; and what it
    /// may touch. It has no shell to deny, and is denied one all the same. It
    /// is denied its sign-in's files, by its own rules before the host is ever
    /// asked, and every place but the workspace to write in.
    #[must_use]
    pub fn settings(&self, config: &ProgramAgentConfig) -> Vec<u8> {
        let home = crate::sandbox::HOME_TARGET;
        let mut deny = vec![
            "command(*)".to_owned(),
            "read_url(*)".to_owned(),
            "execute_url(*)".to_owned(),
            format!("read_file({})", super::start::TARGET),
            format!("read_file({})", super::start::RUN),
            format!("write_file({home})"),
        ];
        let mut folders: Vec<&str> = self
            .sign_in_files
            .iter()
            .filter_map(|file| Some(file.rsplit_once('/')?.0))
            .collect();
        folders.dedup();
        // Its cache is where it keeps what it was told on the way in, and no
        // part of what signs it in.
        deny.extend(
            folders
                .into_iter()
                .filter(|folder| !folder.ends_with("/cache"))
                .map(|folder| format!("read_file({home}/{folder})")),
        );
        serde_json::json!({
            "useG1Credits": config.pay_past_plan,
            "permissions": {
                "allow": [format!("mcp({}/*)", worker::TOOLS)],
                "deny": deny,
            },
        })
        .to_string()
        .into_bytes()
    }

    /// The host's server of tools, as the program's own list of servers holds
    /// it: `command`, run in the program's sandbox, which only passes on what
    /// it is told. Its own limit on how long a tool may take is turned off,
    /// since the host bounds a command itself and each wait past that limit
    /// would be asked of its model again. No other server is named.
    #[must_use]
    pub fn servers(command: Option<&[String]>) -> Vec<u8> {
        let mut servers = serde_json::Map::new();
        if let Some((program, arguments)) = command.and_then(<[String]>::split_first) {
            servers.insert(
                worker::TOOLS.to_owned(),
                serde_json::json!({
                    "command": program,
                    "args": arguments,
                    "timeoutSeconds": -1,
                }),
            );
        }
        serde_json::json!({ "mcpServers": servers })
            .to_string()
            .into_bytes()
    }

    /// Its arguments to hold a conversation as the agent the host wrote.
    #[must_use]
    pub fn arguments(&self) -> Vec<String> {
        ["acp", "--agent", worker::AGENT]
            .map(str::to_owned)
            .to_vec()
    }

    /// The file of its home that holds the conversation `identity`, or `None`
    /// for an identity that would name any other.
    #[must_use]
    pub fn conversation_file(&self, identity: &str) -> Option<String> {
        let plain = !identity.is_empty()
            && identity.len() <= 128
            && identity
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-');
        let (folder, ending) = self.conversations;
        plain.then(|| format!("{folder}/{identity}{ending}"))
    }
}

/// Whether `path` is a file someone may run.
#[must_use]
pub fn runnable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// Where a run of `config` may connect: what the program itself needs, and
/// what its person added.
///
/// # Errors
///
/// Returns [`NotRunnable::NotAHost`] for one that is not a host and a port.
pub fn destinations(
    config: &ProgramAgentConfig,
    signing_in: bool,
) -> Result<Vec<NetworkDestination>, NotRunnable> {
    let mut out: Vec<NetworkDestination> = Vec::new();
    if let Some(known) = known(config.program) {
        let besides: &[&str] = if signing_in { known.sign_in_hosts } else { &[] };
        for host in known.hosts.iter().chain(besides) {
            out.push(host_at(host, 443)?);
        }
    }
    let own = config
        .sign_in
        .iter()
        .filter(|_| signing_in)
        .flat_map(|way| &way.network);
    for named in config.network.iter().chain(own) {
        let wrong = || NotRunnable::NotAHost(named.clone());
        let (host, port) = named.rsplit_once(':').ok_or_else(wrong)?;
        let destination = host_at(host, port.parse().map_err(|_| wrong())?).map_err(|_| wrong())?;
        if !out.contains(&destination) {
            out.push(destination);
        }
    }
    Ok(out)
}

/// Where on its person's own network a run of `config` may connect.
///
/// # Errors
///
/// Returns [`NotRunnable::NotOnOwnNetwork`] for one that cannot be there.
pub fn local_network(config: &ProgramAgentConfig) -> Result<Vec<NetworkDestination>, NotRunnable> {
    let mut out: Vec<NetworkDestination> = Vec::new();
    for named in &config.local_network {
        let destination = NetworkDestination::on_own_network(named)
            .ok()
            .filter(|destination| match destination {
                NetworkDestination::Host { .. } => true,
                NetworkDestination::HostSuffix { .. } => false,
                NetworkDestination::AddressRange { range, .. } => range.on_own_network(),
            })
            .ok_or_else(|| NotRunnable::NotOnOwnNetwork(named.clone()))?;
        if !out.contains(&destination) {
            out.push(destination);
        }
    }
    Ok(out)
}

/// A program as this host starts it, one it knows or one its person gave the
/// command of.
#[derive(Debug, Clone, Default)]
pub struct Program {
    /// Where its file is in its sandbox.
    pub place: String,
    /// What it is given before anything else it is asked, as its person's
    /// command has it; nothing for one the host knows.
    pub arguments: Vec<String>,
    /// What shows it there.
    pub mounts: Vec<ExtensionMount>,
    /// What it is started with, each a constant.
    pub environment: &'static [(&'static str, &'static str)],
    /// Where it may connect.
    pub destinations: Vec<NetworkDestination>,
}

impl Program {
    /// The program `config` names, on this host.
    ///
    /// # Errors
    ///
    /// Returns [`NotRunnable`] saying what stops it being run.
    pub fn find(config: &ProgramAgentConfig, home: Option<&Path>) -> Result<Self, NotRunnable> {
        let destinations = destinations(config, false)?;
        if let Some(known) = known(config.program) {
            return Ok(Self::known(known, &known.find(config, home)?, destinations));
        }
        let (program, arguments) = config
            .command
            .split_first()
            .ok_or_else(|| NotRunnable::NotAProgram(PathBuf::new()))?;
        let file = std::fs::canonicalize(program)
            .map_err(|_| NotRunnable::NotAProgram(PathBuf::from(program)))?;
        let mut mounts = Vec::new();
        let shown = match &config.directory {
            Some(directory) => {
                let directory = std::fs::canonicalize(directory)
                    .map_err(|_| NotRunnable::NotAProgram(PathBuf::from(directory)))?;
                let within = file.starts_with(&directory);
                mounts.push(ExtensionMount::package(
                    directory.to_string_lossy().into_owned(),
                    directory,
                ));
                within
            }
            None => false,
        };
        if !(shown || file.starts_with("/usr")) || !runnable(&file) {
            return Err(NotRunnable::NotShown(file));
        }
        Ok(Self {
            place: file.to_string_lossy().into_owned(),
            arguments: arguments.to_vec(),
            mounts,
            environment: &[],
            destinations,
        })
    }

    /// `known`, its file `file`, reaching `destinations`.
    #[must_use]
    pub fn known(
        known: &'static KnownProgram,
        file: &Path,
        destinations: Vec<NetworkDestination>,
    ) -> Self {
        Self {
            place: known.place(),
            arguments: Vec::new(),
            mounts: vec![ExtensionMount::package(known.place(), file)],
            environment: known.environment,
            destinations,
        }
    }

    /// The same, reaching what `config` needs to sign its person in as well.
    ///
    /// # Errors
    ///
    /// Returns [`NotRunnable::NotAHost`] for one that is not a host and a port.
    pub fn signing_in(mut self, config: &ProgramAgentConfig) -> Result<Self, NotRunnable> {
        self.destinations = destinations(config, true)?;
        Ok(self)
    }
}

/// How a program's person is signed in to it, and what is kept of that.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Way {
    /// What it is given to sign them in; empty for one that is asked by its
    /// protocol how it does.
    pub sign_in: Vec<String>,
    /// What it is given to say whether it is signed in, by its exit.
    pub check: Vec<String>,
    /// What it is given to end its sign-in with its vendor.
    pub sign_out: Vec<String>,
    /// The files its sign-in is, below its home; every one it left there where
    /// none is named.
    pub files: Vec<String>,
    /// Whether it needs a keyring of its own.
    pub keyring: bool,
    /// Whether it signs them in at a terminal, as a program they would run
    /// themselves does. One known to need none is shown in plain words.
    pub terminal: bool,
    /// Whether it may ask for a page in their browser as it does
    /// ([`super::browser`]). One known to print its page's address does not.
    pub browser: bool,
    /// For one that sees to it itself once asked by its protocol, the way it is
    /// asked for, by its own name for it.
    pub method: Option<String>,
}

impl Way {
    /// How `known` is.
    #[must_use]
    pub fn known(known: &KnownProgram) -> Self {
        let words = |words: &[&str]| words.iter().map(|w| (*w).to_owned()).collect();
        Self {
            sign_in: words(known.sign_in),
            check: words(known.signed_in),
            sign_out: words(known.sign_out),
            files: words(known.sign_in_files),
            keyring: true,
            terminal: false,
            browser: false,
            method: None,
        }
    }

    /// How the program `config` names is signed in; `None` for one that is not.
    #[must_use]
    pub fn of(config: &ProgramAgentConfig) -> Option<Self> {
        if let Some(known) = known(config.program) {
            return Some(Self::known(known));
        }
        let way = config.sign_in.clone()?;
        Some(Self {
            sign_in: way.command,
            check: way.check,
            sign_out: way.sign_out,
            files: way.files,
            keyring: way.keyring,
            terminal: true,
            browser: true,
            method: None,
        })
    }
}

/// Where a program keeps its conversations, below its home.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conversations {
    /// The folder.
    pub folder: String,
    /// What the name of each one's file ends with, after its identity, for a
    /// program known to keep each in one. Another keeps them in files of its
    /// own naming, in folders of its own.
    pub ending: Option<&'static str>,
}

impl Conversations {
    /// Where the program `config` names keeps them; `None` where nobody says,
    /// and none can then be taken up again.
    #[must_use]
    pub fn of(config: &ProgramAgentConfig) -> Option<Self> {
        match known(config.program) {
            Some(known) => Some(Self {
                folder: known.conversations.0.to_owned(),
                ending: Some(known.conversations.1),
            }),
            None => config.conversations.clone().map(|folder| Self {
                folder,
                ending: None,
            }),
        }
    }
}

fn host_at(host: &str, port: u16) -> Result<NetworkDestination, NotRunnable> {
    let wrong = || NotRunnable::NotAHost(format!("{host}:{port}"));
    Ok(NetworkDestination::Host {
        host: HostName::new(host).map_err(|_| wrong())?,
        port: Port::new(port).map_err(|_| wrong())?,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use oath_core::program_agent::TaskInput;

    pub(crate) fn config() -> ProgramAgentConfig {
        ProgramAgentConfig {
            program: ProgramKind::Antigravity,
            command: Vec::new(),
            directory: None,
            executable: None,
            task_input: TaskInput::Stdin,
            model: None,
            network: Vec::new(),
            commands: true,
            max_running: 1,
            keep_days: 30,
            wall_time_minutes: 30,
            pay_past_plan: false,
            past_plan_tokens: None,
            plan_share: None,
            task_tokens: None,
            task_cost: None,
            own_rules: false,
            sign_in: None,
            env: std::collections::BTreeMap::new(),
            conversations: None,
            own_files: Vec::new(),
            project_files: Vec::new(),
            description: None,
            data: None,
            local_network: Vec::new(),
        }
    }

    #[test]
    fn its_settings_deny_its_shell_its_sign_in_and_every_other_place_to_write() {
        let mut config = config();
        for (commands, pays) in [(true, false), (false, false), (true, true)] {
            config.commands = commands;
            config.pay_past_plan = pays;
            let settings: serde_json::Value =
                serde_json::from_slice(&ANTIGRAVITY.settings(&config)).unwrap();
            assert_eq!(settings["useG1Credits"], pays, "always said");
            assert_eq!(
                settings["permissions"],
                serde_json::json!({
                    "allow": ["mcp(oath/*)"],
                    "deny": [
                        "command(*)",
                        "read_url(*)",
                        "execute_url(*)",
                        "read_file(/run/oath/program)",
                        "read_file(/tmp/oath-program)",
                        "write_file(/home/agent)",
                        "read_file(/home/agent/.local/share/keyrings)",
                    ],
                }),
                "whether or not the host runs commands for it"
            );
        }
    }

    #[test]
    fn it_holds_a_conversation_as_the_hosts_agent_and_is_named_one_server() {
        assert_eq!(ANTIGRAVITY.arguments(), ["acp", "--agent", "oath-worker"]);
        let servers: serde_json::Value = serde_json::from_slice(&KnownProgram::servers(Some(&[
            "/run/oath/tools".into(),
            "serve".into(),
        ])))
        .unwrap();
        assert_eq!(
            servers,
            serde_json::json!({"mcpServers": {"oath": {
                "command": "/run/oath/tools", "args": ["serve"], "timeoutSeconds": -1}}})
        );
        assert_eq!(KnownProgram::servers(None), b"{\"mcpServers\":{}}");
    }

    #[test]
    fn a_conversations_identity_names_one_file_of_its_own() {
        assert_eq!(
            ANTIGRAVITY
                .conversation_file("75b96c25-c5b9-41ab-b617-0fbd2b5814c9")
                .as_deref(),
            Some(".gemini/antigravity-cli/conversations/75b96c25-c5b9-41ab-b617-0fbd2b5814c9.db")
        );
        for other in ["", "../settings", "a/b", "a.db", "a b", &"a".repeat(129)] {
            assert_eq!(ANTIGRAVITY.conversation_file(other), None, "{other:?}");
        }
    }

    // A model served in the next room is named apart from what is on the web.
    #[test]
    fn a_run_reaches_machines_of_the_persons_own_network_named_as_such() {
        let mut config = config();
        config.program = ProgramKind::Acp;
        config.local_network = vec!["gpu:11434".into(), "192.168.1.13:8080".into()];
        assert_eq!(local_network(&config).unwrap().len(), 2);
        assert!(destinations(&config, false).unwrap().is_empty());
        for wrong in [
            "*.home.local:443",
            "93.184.215.14:443",
            "127.0.0.1:80",
            "gpu",
        ] {
            config.local_network = vec![wrong.into()];
            assert_eq!(
                local_network(&config),
                Err(NotRunnable::NotOnOwnNetwork(wrong.into()))
            );
        }
    }

    #[test]
    fn a_run_reaches_the_hosts_named_and_signing_in_a_few_more() {
        let mut config = config();
        let run = destinations(&config, false).unwrap();
        assert_eq!(run.len(), ANTIGRAVITY.hosts.len());
        assert!(
            run.iter()
                .all(|d| matches!(d, NetworkDestination::Host { .. })),
            "never a whole domain"
        );
        let signing_in = destinations(&config, true).unwrap();
        assert_eq!(
            signing_in.len(),
            run.len() + ANTIGRAVITY.sign_in_hosts.len()
        );
        config.program = ProgramKind::Acp;
        config.network = vec!["crates.io:443".into(), "crates.io:443".into()];
        assert_eq!(destinations(&config, false).unwrap().len(), 1);
        for wrong in ["crates.io", "crates.io:0", "*.io:443", "a b:443", ":443"] {
            config.network = vec![wrong.into()];
            assert_eq!(
                destinations(&config, false),
                Err(NotRunnable::NotAHost(wrong.into()))
            );
        }
    }

    #[test]
    fn a_program_is_found_where_it_is_installed_or_where_its_person_says() {
        use std::os::unix::fs::PermissionsExt as _;
        let home = tempfile::tempdir().unwrap();
        let mut config = config();
        assert!(matches!(
            ANTIGRAVITY.find(&config, Some(home.path())),
            Err(NotRunnable::NotInstalled { .. })
        ));
        let installed = home.path().join(ANTIGRAVITY.installed);
        std::fs::create_dir_all(installed.parent().unwrap()).unwrap();
        std::fs::write(&installed, "").unwrap();
        assert!(matches!(
            ANTIGRAVITY.find(&config, Some(home.path())),
            Err(NotRunnable::NotAProgram(_))
        ));
        std::fs::set_permissions(&installed, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = home.path().join("elsewhere");
        std::os::unix::fs::symlink(&installed, &link).unwrap();
        config.executable = Some(link.to_str().unwrap().to_owned());
        assert_eq!(
            ANTIGRAVITY.find(&config, None).unwrap(),
            installed.canonicalize().unwrap(),
            "the file itself, never a link to it"
        );
    }
}
