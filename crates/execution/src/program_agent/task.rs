//! One task given to an agent program: what its sandbox is started with.
//!
//! The program is given the task whole and works in its own loop, in a view
//! made for it alone, so what is decided here is what it is told, what it is
//! signed in by, what of the project it is not shown, and where it may
//! connect. What confines it, how long it may run and what became of it are the
//! supervisor's and the caller's.

use std::path::Path;

use oath_core::agent::EpistemicRole;
use oath_core::egress::NetworkDestination;
use oath_core::process::CommandLine;
use oath_core::program_agent::{ProgramAgentConfig, TaskInput};

use super::kept::KeptConversation;
use super::known::{self, Conversations, KnownProgram, NotRunnable, Program, Way};
use super::sign_in::ProgramSignIn;
use super::start::{self, Contents, Files, How, StartFolder};
use super::tools_link::ToolsBinding;
use super::worker::{self, Worker};
use crate::sandbox::ExtensionMount;
use crate::secret_paths::SecretRules;

/// What a program that holds no conversation is told before every task that
/// writes, in this host's words. One that holds one is told what it is to be
/// by [`super::worker`].
const WRITING: &str = "You are working alone in /workspace, a copy of a project made for this \
task. Do the task below there. Whoever gave it to you will read your changes from the files \
themselves, so leave the files as you mean them to be, and do not commit, push or publish \
anything. You cannot ask a question here, since you were started for one answer: where something \
is unclear, choose what the task most likely means and say what you chose.";

/// The same, before a task that only reads.
const READING: &str = "You are working alone in /workspace, a copy of a project you may read and \
not change. Do the task below. You cannot ask a question here, since you were started for one \
answer: where something is unclear, choose what the task most likely means and say what you chose.";

/// What a program that may run commands is told of its sandbox.
const WITH_COMMANDS: &str = "You may run commands. They reach no network but your own service's, \
so one that would download something fails: say so rather than working around it.";

/// What one that may not is told, so its turn is not spent reaching for one.
const WITHOUT_COMMANDS: &str = "You cannot run commands here. Do not try to: say at the end what \
should be run to check your work.";

/// What every such program is told to end with.
const ENDING: &str = "End by saying what you did, what you checked and what is left.";

/// One task to start.
#[derive(Debug, Clone, Copy)]
pub struct ProgramRun<'a> {
    /// The program, as its person configured it.
    pub config: &'a ProgramAgentConfig,
    /// The person's home, where a known program's installer puts it and their
    /// own words to it are.
    pub home: Option<&'a Path>,
    /// Its sign-in, for a program that has one.
    pub sign_in: Option<&'a ProgramSignIn>,
    /// The task's contract, in words: what a program that holds no
    /// conversation is started with. Any other is told it once it has opened
    /// one.
    pub task: &'a str,
    /// The view it works in.
    pub view: &'a Path,
    /// What it is asked to be.
    pub role: EpistemicRole,
    /// Whether the person trusts the project, so that what the project says
    /// to such a program is shown to it.
    pub trusted: bool,
    /// Whether a person allowed it to search the web.
    pub search: bool,
    /// Where its conversation is kept, for a program that holds one.
    pub kept: Option<&'a KeptConversation>,
    /// Where it puts the files it makes for its person, for a program known to.
    pub made: Option<&'a super::kept::MadeFolder>,
    /// The skills it is handed for its task, each file by its path below the
    /// folder a known program finds skills in; empty for any other, which is
    /// told their words.
    pub skills: &'a [(String, Vec<u8>)],
    /// The host's tools, offered to a program that holds a conversation.
    pub tools: Option<&'a ToolsBinding>,
    /// What looks like it holds a secret here, left out of what it is shown.
    pub secrets: &'a SecretRules,
    /// The host's runtime directory.
    pub runtime: Option<&'a Path>,
}

/// A task's launch, ready for the supervisor. Held until the program has
/// ended, since dropping it removes what the program is started from.
#[derive(Debug)]
pub struct PreparedRun {
    /// What its sandbox shows beside the view, each read-only.
    pub mounts: Vec<ExtensionMount>,
    /// What to run.
    pub command: CommandLine,
    /// Where it may connect.
    pub destinations: Vec<NetworkDestination>,
    /// Where on its person's own network it may, as its file names each: whoever
    /// launches it finds where they are first.
    pub local_network: Vec<NetworkDestination>,
    /// What it is told first on its standard input, before any conversation:
    /// what opens its keyring, for a program that has one.
    pub first_line: Option<zeroize::Zeroizing<Vec<u8>>>,
    /// The host's tools, for its sandbox to be given.
    pub tools: Option<ToolsBinding>,
    /// How many of its person's and the project's files of words were not
    /// shown to it, each past the bound, a program, a secret, or outside.
    pub words_left_out: usize,
    _start: StartFolder,
}

/// What of a project a program is not shown as it is, each by its path below
/// the project.
///
/// Its own sandbox shows something in place of each, and its commands' hold each
/// in place, so that none of them can take away what hides it
/// ([`crate::sandbox::shared::Shared::holding`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hidden {
    /// The folder shown as the host wrote it, there or not: a known program's.
    pub folder: Option<String>,
    /// What is shown empty where it is there: a file, or a folder.
    pub others: Vec<String>,
}

impl Hidden {
    /// What the program `config` names is not shown of a project its person
    /// trusts, or does not.
    #[must_use]
    pub fn from(config: &ProgramAgentConfig, trusted: bool) -> Self {
        let owned = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect();
        match super::known::known(config.program) {
            Some(known) => Self {
                folder: Some(known.project_folder.to_owned()),
                others: if trusted {
                    Vec::new()
                } else {
                    owned(known.project_files)
                },
            },
            None if trusted => Self::default(),
            None => Self {
                folder: None,
                others: owned(&["AGENTS.md"])
                    .into_iter()
                    .chain(config.project_files.iter().cloned())
                    .collect::<std::collections::BTreeSet<String>>()
                    .into_iter()
                    .collect(),
            },
        }
    }

    /// Each of them that is in the project at `view`.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        self.folder.iter().chain(&self.others).cloned().collect()
    }
}

/// Why a task could not be started, for the person or the delegating agent.
#[derive(Debug, thiserror::Error)]
pub enum NotStarted {
    /// The program cannot be run as configured.
    #[error(transparent)]
    NotRunnable(#[from] NotRunnable),
    /// It is signed out, or was never signed in.
    #[error("{0} is not signed in")]
    NotSignedIn(String),
    /// Something of the project that is hidden from it is a link, which nothing
    /// can hold in place: a command could put another in its stead.
    #[error(
        "`{0}` in this project is a link, which cannot be hidden from it safely: make it a file or \
         a folder of its own"
    )]
    Linked(String),
    /// What it is started from could not be written.
    #[error("what it is started from could not be written: {0}")]
    Io(#[from] std::io::Error),
}

/// What the program is told: this host's words, then the task's.
#[must_use]
pub fn words(task: &str, writes: bool, commands: bool) -> String {
    let opening = if writes { WRITING } else { READING };
    let running = if commands {
        WITH_COMMANDS
    } else {
        WITHOUT_COMMANDS
    };
    format!("{opening}\n\n{running}\n\n{ENDING}\n\nThe task:\n\n{task}")
}

impl ProgramRun<'_> {
    /// Write what the program is started from, and say how it is started.
    ///
    /// # Errors
    ///
    /// Returns [`NotStarted`] when it cannot be: nothing has run.
    pub fn prepare(&self) -> Result<PreparedRun, NotStarted> {
        let program = Program::find(self.config, self.home)?;
        let Some(known) = known::known(self.config.program) else {
            return self.prepare_command(program);
        };
        let sign_in = self
            .sign_in
            .ok_or_else(|| NotStarted::NotSignedIn(known.label.to_owned()))?;
        let (configuration, shown, words_left_out) = self.words_shown(known);
        let mut contents = sign_in.contents(vec![(
            known.settings_file.to_owned(),
            known.settings(self.config),
        )]);
        contents.fixed = Some((known.configuration, configuration));
        contents.shown = shown;
        let start = StartFolder::write(self.runtime, &contents)?;
        let mut mounts = start.mounts();
        mounts.extend(program.mounts);
        mounts.extend(self.conversations());
        mounts.extend(self.made.map(|made| made.mount(known)));
        let hidden = Hidden::from(self.config, self.trusted);
        // What is laid over a folder of the project needs that folder to be
        // there: a sandbox that may not write the view cannot make it, and a
        // command run beside this may make it later, with a hook in it. In a
        // view nobody may write, the host included, nobody does.
        if let Err(error) = std::fs::create_dir(self.view.join(known.project_folder))
            && !matches!(
                error.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
            )
        {
            return Err(error.into());
        }
        mounts.extend(start.hiding(self.view, &hidden)?);
        Ok(PreparedRun {
            mounts,
            command: start::command(
                How::Converse,
                known.environment,
                &known.place(),
                &known.arguments(),
            ),
            destinations: program.destinations,
            local_network: Vec::new(),
            first_line: sign_in.first_line(),
            tools: self.tools.cloned(),
            words_left_out,
            _start: start,
        })
    }

    /// What `known` is shown of its person's and the project's words to it:
    /// the files of its configuration's folder, with the agents this host
    /// writes and no hook or server but the host's own; those shown in the
    /// project's folder for it; and how many were left out.
    fn words_shown(&self, known: &KnownProgram) -> (Files, Files, usize) {
        let mut left_out = 0;
        let mut configuration = match self.home.filter(|_| self.config.own_rules) {
            Some(home) => {
                // A skill's programs are shown as the words they are, and run
                // apart from it ([`own_skills`]).
                let found = worker::words_below(
                    &home.join(known.configuration),
                    known.own_words,
                    home,
                    self.secrets,
                    true,
                );
                left_out += found.left_out;
                found.files
            }
            None => Vec::new(),
        };
        let mut shown = Vec::new();
        let mut helpers = Vec::new();
        if self.trusted {
            let worker::Found {
                files,
                left_out: out,
                ..
            } = worker::words_below(
                &self.view.join(known.project_folder),
                known.project_words,
                self.view,
                self.secrets,
                true,
            );
            left_out += out;
            // Its agents are written again with the host's list of tools, and
            // shown nowhere as the project has them.
            helpers = worker::helpers(&files);
            shown = files
                .into_iter()
                .filter(|(path, _)| !path.starts_with("agents/"))
                .collect();
        }
        // What it was handed is there whatever its person's own is called.
        configuration.retain(|(path, _)| !self.skills.iter().any(|(own, _)| own == path));
        configuration.extend(self.skills.iter().cloned());
        configuration.extend(
            Worker {
                role: self.role,
                commands: self.config.commands,
                search: self.search,
                helpers: &helpers,
            }
            .files(),
        );
        // There whether or not the person has them, so that neither is made.
        configuration.push(("hooks.json".to_owned(), b"{}".to_vec()));
        configuration.push((
            "mcp_config.json".to_owned(),
            KnownProgram::servers(self.tools.map(|tools| tools.link.command()).as_deref()),
        ));
        (configuration, shown, left_out)
    }

    /// What shows its conversations to it, for a program whose are kept.
    fn conversations(&self) -> Option<ExtensionMount> {
        Some(self.kept?.mount(&Conversations::of(self.config)?))
    }

    /// The same, for a program its person gives the command of: run at its own
    /// path, its folder shown there where it is not the system's, in a home that
    /// holds its sign-in and those of its person's own files they name.
    fn prepare_command(&self, program: Program) -> Result<PreparedRun, NotStarted> {
        if Way::of(self.config).is_some() && self.sign_in.is_none() {
            return Err(NotStarted::NotSignedIn(self.config.command.join(" ")));
        }
        let converses = self.config.program.converses();
        let words = words(
            self.task,
            self.role == EpistemicRole::Implementer,
            self.config.commands,
        );
        let (own, words_left_out) = own_files(self.config, self.home, self.secrets);
        let start = StartFolder::write(
            self.runtime,
            &Contents {
                task: (!converses).then_some(words.as_str()),
                ..match self.sign_in {
                    Some(sign_in) => sign_in.contents(own),
                    None => Contents {
                        home: own,
                        ..Contents::default()
                    },
                }
            },
        )?;
        let mut mounts = start.mounts();
        mounts.extend(program.mounts);
        mounts.extend(self.conversations());
        mounts.extend(start.hiding(self.view, &Hidden::from(self.config, self.trusted))?);
        Ok(PreparedRun {
            mounts,
            command: start::command(
                match self.config.task_input {
                    _ if converses => How::Converse,
                    TaskInput::Argument => How::Argument,
                    TaskInput::Stdin => How::Stdin,
                },
                program.environment,
                &program.place,
                &program.arguments,
            ),
            destinations: program.destinations,
            local_network: super::known::local_network(self.config)?,
            first_line: self.sign_in.and_then(ProgramSignIn::first_line),
            tools: self.tools.filter(|_| converses).cloned(),
            words_left_out,
            _start: start,
        })
    }
}

/// Its person's own files that `config` names for a program given by its
/// command, each at its place below their `home` and so in its own, read as a
/// known program's words are: never one a system would run, nor one that holds
/// a secret by its name; and how many were left out.
#[must_use]
pub fn own_files(
    config: &ProgramAgentConfig,
    home: Option<&Path>,
    secrets: &SecretRules,
) -> (Files, usize) {
    let Some(home) = home.filter(|_| !config.own_files.is_empty()) else {
        return (Files::new(), 0);
    };
    let names: Vec<&str> = config.own_files.iter().map(String::as_str).collect();
    let found = worker::words_below(home, &names, home, secrets, false);
    (found.files, found.left_out)
}

/// Its person's own skills for the program `config` names, copied below `into`,
/// a folder of the host's own, with what each runs: shown to the commands it has
/// run where the program finds them, so that a skill which says to run a file of
/// its own can. `None` where there are none, or the person does not show it
/// theirs.
///
/// # Errors
///
/// Returns the I/O error that stopped them being copied.
pub fn own_skills(
    config: &ProgramAgentConfig,
    home: Option<&Path>,
    secrets: &SecretRules,
    into: &Path,
) -> std::io::Result<Option<ExtensionMount>> {
    use std::os::unix::fs::PermissionsExt as _;
    let Some((known, home)) = super::known::known(config.program)
        .zip(home)
        .filter(|_| config.own_rules && config.commands)
    else {
        return Ok(None);
    };
    let from = home.join(known.configuration);
    let found = worker::words_below(&from, &[SKILLS], home, secrets, true);
    if found.programs.is_empty() {
        return Ok(None);
    }
    crate::isolation::remove_whole(into)?;
    for (path, content) in &found.files {
        let place = into.join(path);
        if let Some(parent) = place.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&place, content)?;
        let mode = if found.programs.contains(path) {
            0o700
        } else {
            0o600
        };
        std::fs::set_permissions(&place, std::fs::Permissions::from_mode(mode))?;
    }
    Ok(Some(ExtensionMount::package(
        format!(
            "{}/{}/{SKILLS}",
            crate::sandbox::HOME_TARGET,
            known.configuration
        ),
        into.join(SKILLS),
    )))
}

/// The folder skills are in, of a known program's configuration.
const SKILLS: &str = "skills";

/// What the project at `view` sets for the program `config` names that this host
/// starts none of: its hooks, servers and plugins, each by its path in the
/// project. A hook may be the project's own safeguard, so whoever gives the task
/// and its person are told.
#[must_use]
pub fn not_run(config: &ProgramAgentConfig, view: &Path) -> Vec<String> {
    let Some(known) = super::known::known(config.program) else {
        return Vec::new();
    };
    let mut out: Vec<String> = std::fs::read_dir(view.join(known.project_folder))
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| !known.project_words.contains(&name.as_str()))
        .map(|name| format!("{}/{name}", known.project_folder))
        .collect();
    out.sort_unstable();
    out.truncate(MOST_NAMED);
    out
}

/// The most of them named.
const MOST_NAMED: usize = 8;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_is_told_what_it_may_do_before_the_task_and_the_task_whole() {
        for writes in [true, false] {
            for commands in [true, false] {
                let told = words("Fix the parser.\nKeep the tests.", writes, commands);
                assert!(told.ends_with("The task:\n\nFix the parser.\nKeep the tests."));
                assert_eq!(told.contains("may read and not change"), !writes);
                assert_eq!(told.contains("You cannot run commands"), !commands);
                assert!(told.len() < 2_000, "{} bytes of the host's own", told.len());
            }
        }
    }

    fn antigravity(commands: bool) -> ProgramAgentConfig {
        let mut config = known::tests::config();
        config.commands = commands;
        config.own_rules = true;
        config
    }

    // A skill that says to run a file of its own works as it does for its person:
    // what the commands are shown keeps which files are run, and holds nothing that
    // looks like a secret.
    #[test]
    fn a_persons_skill_is_shown_to_commands_with_what_it_runs() {
        use std::os::unix::fs::PermissionsExt as _;
        let place = tempfile::tempdir().unwrap();
        let known = known::known(antigravity(true).program).unwrap();
        let home = place.path().join("home");
        let skill = home.join(known.configuration).join("skills/greet");
        std::fs::create_dir_all(&skill).unwrap();
        let secrets = SecretRules::built_in();
        let into = place.path().join("own");
        std::fs::write(skill.join("SKILL.md"), "Run greet.sh.").unwrap();
        let shown = |config| own_skills(&config, Some(&home), &secrets, &into).unwrap();
        assert_eq!(
            shown(antigravity(true)),
            None,
            "words alone are its own to read"
        );
        for (name, mode) in [("greet.sh", 0o755), (".env", 0o755)] {
            std::fs::write(skill.join(name), "x").unwrap();
            std::fs::set_permissions(skill.join(name), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }
        assert_eq!(shown(antigravity(false)), None, "it runs nothing");
        let mount = shown(antigravity(true)).unwrap();
        assert_eq!(
            mount.target(),
            format!(
                "{}/{}/skills",
                crate::sandbox::HOME_TARGET,
                known.configuration
            )
        );
        let mode = |name: &str| {
            std::fs::metadata(into.join("skills/greet").join(name))
                .map(|meta| meta.permissions().mode() & 0o777)
                .ok()
        };
        assert_eq!(mode("greet.sh"), Some(0o700));
        assert_eq!(mode("SKILL.md"), Some(0o600));
        assert_eq!(mode(".env"), None);
    }

    // What a project sets that is not started is named, and what it says in words is
    // not; and what a project nobody trusts says is hidden, whoever's program it is.
    #[test]
    fn what_is_not_started_is_named_and_what_is_not_trusted_is_hidden() {
        let view = tempfile::tempdir().unwrap();
        let config = antigravity(true);
        let known = known::known(config.program).unwrap();
        let folder = view.path().join(known.project_folder);
        std::fs::create_dir_all(folder.join(known.project_words[0])).unwrap();
        assert_eq!(not_run(&config, view.path()), Vec::<String>::new());
        std::fs::write(folder.join("hooks.json"), "{}").unwrap();
        assert_eq!(
            not_run(&config, view.path()),
            [format!("{}/hooks.json", known.project_folder)]
        );
        let mut own = config.clone();
        own.program = oath_core::program_agent::ProgramKind::Acp;
        own.project_files = vec![".own".to_owned()];
        assert_eq!(Hidden::from(&own, true), Hidden::default());
        assert_eq!(Hidden::from(&own, false).names(), [".own", "AGENTS.md"]);
        assert!(not_run(&own, view.path()).is_empty(), "none it is known by");
    }
}
