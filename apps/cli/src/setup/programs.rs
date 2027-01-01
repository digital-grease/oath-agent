//! `oath agents add`, and `oath setup`'s offer of it: an agent program set up as
//! a worker, by the questions its file needs answered and a list of everything
//! else that file takes.
//!
//! What can be found is found: where the program is, whether its person has
//! rules of their own for it, and, once they are signed in, the models their
//! plan has. What is written is shown whole and asked about, read by the host's
//! own reader first. The person then signs in, picks a model or leaves that to
//! their main agent, is shown what enabling it agrees to, and enables it.
//!
//! The MCP servers they set up for the program itself are offered to oath last,
//! each by its name and its command. They would run beside the program's sign-in
//! if it were let start them, so oath runs them apart from it instead. No
//! credential of theirs is read into anything: which variables and headers each
//! was given is said by name.

use std::path::{Path, PathBuf};

use clap::ValueEnum;
use oath_core::program_agent::{ProgramAgentConfig, ProgramKind};
use oath_protocol::command::{ExtensionEnableParams, ExtensionListParams, Request, Response};
use oath_protocol::transport::Endpoint;
use oath_runtime::options::{Offered, PROGRAM};
use oath_runtime::program_access;
use toml_edit::{Array, DocumentMut, Item, Table, value};

use oath_runtime::person_files::{DEFAULT, held_in, put, shown};

use super::options::read;
use super::{Asker, difference, existing, person_directory, write_whole};
use crate::accounts::Store;
use crate::{Cli, CliError};

/// Which program is set up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Which {
    /// Google's Antigravity, on your Google AI plan.
    Antigravity,
    /// Any other that speaks the Agent Client Protocol, by its command.
    Acp,
    /// Any other, by its command, given one task for one answer.
    Command,
}

impl Which {
    const ALL: [Self; 3] = [Self::Antigravity, Self::Acp, Self::Command];

    const fn kind(self) -> ProgramKind {
        match self {
            Self::Antigravity => ProgramKind::Antigravity,
            Self::Acp => ProgramKind::Acp,
            Self::Command => ProgramKind::Command,
        }
    }

    const fn word(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::Acp => "acp",
            Self::Command => "command",
        }
    }

    const fn about(self) -> &'static str {
        match self {
            Self::Antigravity => "Antigravity, Google's own agent, on your Google AI plan",
            Self::Acp => "Another that speaks the Agent Client Protocol (ACP), by its command",
            Self::Command => "Another that does not, by its command: one task for one answer",
        }
    }
}

/// `oath agents add`'s answers, each asked for where it is not given.
#[derive(Debug, Clone, clap::Args)]
pub(crate) struct AddProgramArgs {
    /// Which program.
    #[arg(value_enum)]
    program: Option<Which>,
    /// The name it is configured under, which your main agent gives tasks to.
    #[arg(long)]
    name: Option<String>,
    /// Whether it may have commands run, such as tests and builds.
    #[arg(long, value_name = "YES|NO", value_parser = yes_or_no)]
    commands: Option<bool>,
    /// Whether it is shown the rules and skills you wrote for it.
    #[arg(long, value_name = "YES|NO", value_parser = yes_or_no)]
    own_rules: Option<bool>,
    /// Its command, for one oath does not know, as you would type it.
    #[arg(long, value_name = "COMMAND")]
    command: Option<String>,
    /// The folder its files are in, where that is not the system's.
    #[arg(long, value_name = "DIR")]
    directory: Option<PathBuf>,
    /// Any other setting of its file, key=value; may be given more than once.
    #[arg(long, value_name = "KEY=VALUE")]
    set: Vec<String>,
    /// Sign in to it later.
    #[arg(long)]
    no_sign_in: bool,
    /// Print the address to sign in at rather than opening a browser.
    #[arg(long)]
    no_browser: bool,
    /// Where the sign-in is kept.
    #[arg(long, value_enum, default_value = "keyring")]
    store: Store,
    /// Replace the file of the same name.
    #[arg(long)]
    replace: bool,
    /// Ask nothing: write, sign in and enable it as the flags say.
    #[arg(long)]
    yes: bool,
}

fn yes_or_no(answer: &str) -> Result<bool, String> {
    match answer.to_ascii_lowercase().as_str() {
        "y" | "yes" | "true" => Ok(true),
        "n" | "no" | "false" => Ok(false),
        _ => Err("yes or no is needed".to_owned()),
    }
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
}

/// `path` with the home written `~`.
fn tilde(path: &Path) -> String {
    match home().and_then(|home| path.strip_prefix(home).ok().map(Path::to_path_buf)) {
        Some(below) => format!("~/{}", below.display()),
        None => path.display().to_string(),
    }
}

/// `oath agents add`.
pub(crate) fn add(
    cli: &Cli,
    remote: &Option<Endpoint>,
    args: &AddProgramArgs,
) -> Result<(), CliError> {
    let folder = person_directory()?.join("integrations");
    let asker = Asker {
        closed: args.yes.then_some("--yes asks nothing"),
    };
    let which = match args.program {
        Some(which) => which,
        None => {
            if asker.closed.is_none() {
                println!("Which program?");
                for (n, which) in Which::ALL.iter().enumerate() {
                    let there = match known_file(*which) {
                        Some(Ok(file)) => format!(" (found at {})", tilde(&file)),
                        Some(Err(())) => " (not installed)".to_owned(),
                        None => String::new(),
                    };
                    println!("  {}) {}{there}", n + 1, which.about());
                }
            }
            Which::ALL[asker.choose(
                "Program",
                "its argument, `oath agents add <program>`",
                Which::ALL.len(),
                Some(0),
            )?]
        }
    };
    if let Some(Err(())) = known_file(which)
        && !args.set.iter().any(|set| set.starts_with("executable="))
    {
        return Err(CliError::Usage(
            "Antigravity's command-line program, agy, is not installed for you: install it as \
             https://antigravity.google/docs/cli says, or name its file with \
             `--set executable=<path>`, and run this again"
                .to_owned(),
        ));
    }
    let mut doc = DocumentMut::new();
    doc["schema_version"] = value(1);
    doc["protocol"] = value("program");
    doc["program"] = value(which.word());
    let offered_name = if which == Which::Antigravity {
        "antigravity".to_owned()
    } else {
        by_command(which, args, &asker, &mut doc)?
    };
    let name = match (&args.name, asker.closed) {
        (Some(name), _) => name.clone(),
        (None, Some(_)) => offered_name,
        (None, None) => asker.until(
            &format!("Its name, which your main agent knows it by [{offered_name}]"),
            "--name",
            |answer| {
                let name = if answer.is_empty() {
                    offered_name.as_str()
                } else {
                    answer
                };
                checked_name(name).map(|()| name.to_owned())
            },
        )?,
    };
    checked_name(&name).map_err(CliError::Usage)?;
    let commands = match args.commands {
        Some(commands) => commands,
        None => {
            if asker.closed.is_none() {
                println!(
                    "It can have commands run, such as tests and builds: oath runs them in a \
                     sandbox that sees its copy of the project and no sign-in, and asks you when \
                     one needs a site."
                );
            }
            asker.agree("May it have commands run?", "--commands")?
        }
    };
    doc["commands"] = value(commands);
    ask_hosts(which, &mut doc, &asker)?;
    if which == Which::Antigravity {
        let own = match (args.own_rules, own_words()) {
            (Some(own), _) => own,
            (None, words) if words.is_empty() || asker.closed.is_some() => false,
            (None, words) => {
                println!(
                    "You have your own {} for Antigravity in ~/.gemini/config. It is never shown \
                     your hooks or its servers from there.",
                    words.join(" and ")
                );
                asker.agree("Show it those as it works for oath?", "--own-rules")?
            }
        };
        doc["own_rules"] = value(own);
    }
    for one in &args.set {
        by_flag(which, &mut doc, one)?;
    }
    if asker.closed.is_none() {
        offer(which, &mut doc, &asker)?;
    }
    let path = folder.join(format!("{name}.toml"));
    if !write(&path, &doc, args, &asker)? {
        return Ok(());
    }
    let config = checked(&doc.to_string()).map_err(CliError::Usage)?;
    let signed_in = sign_in(&name, &config, args, &asker)?;
    if signed_in
        && asker.closed.is_none()
        && config.model.is_none()
        && let Some(model) = pick_model(&name, &config, &asker)?
    {
        doc["model"] = value(model);
        checked(&doc.to_string()).map_err(CliError::Usage)?;
        write_whole(&path, &doc.to_string())?;
    }
    enable(cli, remote, &name, args.yes, &asker)?;
    if which == Which::Antigravity && asker.closed.is_none() {
        offer_servers(&folder, &asker)?;
    }
    Ok(())
}

/// Offered at the end of `oath setup`: an agent program found on this machine
/// and not yet set up.
pub(super) fn offer_after_setup(cli: &Cli, asker: &Asker) -> Result<(), CliError> {
    let configured = crate::program_sign_in::every();
    let has_one = configured
        .iter()
        .any(|(_, config)| config.program == ProgramKind::Antigravity);
    let Some(Ok(file)) = known_file(Which::Antigravity).filter(|_| !has_one) else {
        return Ok(());
    };
    println!();
    println!(
        "Antigravity is installed ({}). oath can give it whole tasks, which it works on in its \
         own copy of a project, on your Google AI plan rather than an API's price.",
        tilde(&file)
    );
    // Setup is done by now: nobody there to answer is no failure of it.
    let now = asker
        .confirm("Set it up now?", false, "`oath agents add`")
        .unwrap_or(false);
    if !now {
        println!("`oath agents add` does it whenever you like.");
        return Ok(());
    }
    let remote = crate::serving_daemon(cli);
    add(
        cli,
        &remote,
        &AddProgramArgs {
            program: Some(Which::Antigravity),
            name: None,
            commands: None,
            own_rules: None,
            command: None,
            directory: None,
            set: Vec::new(),
            no_sign_in: false,
            no_browser: false,
            store: Store::Keyring,
            replace: false,
            yes: false,
        },
    )
}

/// Where a program oath knows is, or that it is not there; `None` for one only
/// its person can say.
fn known_file(which: Which) -> Option<Result<PathBuf, ()>> {
    program_access::installed(which.kind(), home().as_deref()).map(|file| file.ok_or(()))
}

fn checked_name(name: &str) -> Result<(), String> {
    if oath_core::extension::valid_skill_name(name) {
        Ok(())
    } else {
        Err("a name is lowercase letters, digits and single hyphens".to_owned())
    }
}

/// `text` as the host reads an agent program's file, or why it does not.
fn checked(text: &str) -> Result<ProgramAgentConfig, String> {
    program_access::read_file(text)
}

/// The person's own words for Antigravity that there are.
fn own_words() -> Vec<&'static str> {
    let Some(home) = home() else {
        return Vec::new();
    };
    ["rules", "skills"]
        .into_iter()
        .filter(|folder| {
            std::fs::read_dir(home.join(".gemini/config").join(folder))
                .is_ok_and(|mut entries| entries.next().is_some())
        })
        .collect()
}

/// The questions of a program its person gives the command of; the name to
/// offer.
fn by_command(
    which: Which,
    args: &AddProgramArgs,
    asker: &Asker,
    doc: &mut DocumentMut,
) -> Result<String, CliError> {
    let words = |answer: &str| -> Result<Vec<String>, String> {
        let words = oath_core::process::shell_words(answer)
            .ok_or_else(|| "a quote is left open".to_owned())?;
        let Some(program) = words.first() else {
            return Err("its command is needed".to_owned());
        };
        let found = found_on_path(program)
            .ok_or_else(|| format!("{program} is not there, or cannot be run"))?;
        Ok(std::iter::once(found.display().to_string())
            .chain(words.into_iter().skip(1))
            .collect())
    };
    let command = match &args.command {
        Some(command) => {
            words(command).map_err(|why| CliError::Usage(format!("--command: {why}")))?
        }
        None => asker.until(
            match which {
                Which::Acp => {
                    "Its command, with what makes it speak ACP (for example, `example acp`)"
                }
                _ => "Its command, with what makes it run once and answer",
            },
            "--command",
            words,
        )?,
    };
    let file = PathBuf::from(&command[0]);
    let real = std::fs::canonicalize(&file).unwrap_or_else(|_| file.clone());
    doc["command"] = value(command.iter().map(String::as_str).collect::<Array>());
    // Shown to its sandbox, which shows the system's folders already.
    let directory = match &args.directory {
        Some(directory) => Some(directory.clone()),
        None if real.starts_with("/usr") => None,
        None => {
            let offered = real.parent().unwrap_or(Path::new("/")).to_path_buf();
            if asker.closed.is_some() {
                Some(offered)
            } else {
                println!(
                    "Its sandbox shows it the system's folders and its own copy of a project, and \
                     one folder more: the one its files are in, read-only."
                );
                let answer = asker.until(
                    &format!("That folder [{}]", offered.display()),
                    "--directory",
                    |answer| match answer {
                        "" => Ok(offered.clone()),
                        folder if Path::new(folder).is_absolute() => Ok(PathBuf::from(folder)),
                        _ => Err("a folder's full path is needed, from /".to_owned()),
                    },
                )?;
                Some(answer)
            }
        }
    };
    if let Some(directory) = directory {
        doc["directory"] = value(directory.display().to_string());
    }
    if which == Which::Command && asker.closed.is_none() {
        println!("How is it told its task?");
        println!("  1) On its standard input");
        println!("  2) As its last argument");
        let how = asker.choose("Told", "--set task_input=argument", 2, Some(0))?;
        doc["task_input"] = value(["stdin", "argument"][how]);
    }
    if which == Which::Acp && asker.closed.is_none() {
        println!(
            "How does it know you? Many sign you in themselves; others take a key. A key is named \
             under `env` below."
        );
        if asker.agree("Does it sign you in itself?", "--set sign_in.keyring=no")? {
            doc["sign_in"] = Item::Table(Table::new());
        }
    }
    let stem = real
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("agent");
    let name: String = stem
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let name = name
        .split('-')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    Ok(if name.is_empty() {
        "agent".to_owned()
    } else {
        name
    })
}

/// Ask which hosts a program given by its command needs. There is no default
/// that works: it reaches nothing it is not given.
fn ask_hosts(which: Which, doc: &mut DocumentMut, asker: &Asker) -> Result<(), CliError> {
    let hosts = settings(which).into_iter().find(|s| s.key == "network");
    let Some(hosts) = hosts.filter(|_| doc.get("network").is_none() && asker.closed.is_none())
    else {
        return Ok(());
    };
    println!(
        "It reaches no site but those named here: its vendor's, for one, which its own pages name. \
         What it is refused is said as it signs in and works."
    );
    loop {
        let answer = asker.line(
            &format!(
                "The hosts it needs, each with its port, as {}",
                hosts.example
            ),
            "--set network=...",
        )?;
        if answer.is_empty() {
            return Ok(());
        }
        match read(hosts, &answer).and_then(|to| set(doc, hosts, Some(to))) {
            Ok(()) => return Ok(()),
            Err(why) => println!("  {why}"),
        }
    }
}

/// `program` as a file that can be run: itself where it is a path, else the
/// first of its name on the person's `PATH`.
fn found_on_path(program: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;
    let runs = |path: &Path| {
        std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    if program.contains('/') {
        let path = std::path::absolute(program).ok()?;
        return runs(&path).then_some(path);
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .filter(|folder| folder.is_absolute())
        .map(|folder| folder.join(program))
        .find(|path| runs(path))
}

/// The settings of [`PROGRAM`] a program of this kind has.
fn settings(which: Which) -> Vec<&'static Offered> {
    PROGRAM
        .iter()
        .filter(|setting| setting.is_of(which.kind()))
        .collect()
}

/// Set `setting` in `doc`, or take it out, once the host's reader takes the
/// file as it would then be; else why it does not, and nothing is changed.
fn set(doc: &mut DocumentMut, setting: &Offered, to: Option<Item>) -> Result<(), String> {
    let before = doc.clone();
    let path: Vec<String> = setting.key.split('.').map(str::to_owned).collect();
    if setting.key == "past_plan_tokens" {
        // One is refused without the other.
        put(
            doc.as_table_mut(),
            &["pay_past_plan".to_owned()],
            to.as_ref().map(|_| value(true)),
        );
    }
    put(doc.as_table_mut(), &path, to);
    // An empty one says that a program signs its person in as its protocol
    // says, which one with no protocol cannot.
    let empty = doc
        .get("sign_in")
        .and_then(Item::as_table_like)
        .is_some_and(toml_edit::TableLike::is_empty);
    if empty && doc.get("program").and_then(Item::as_str) == Some(Which::Command.word()) {
        doc.remove("sign_in");
    }
    checked(&doc.to_string())
        .map(|_| ())
        .inspect_err(|_| *doc = before)
}

fn by_flag(which: Which, doc: &mut DocumentMut, one: &str) -> Result<(), CliError> {
    let (key, answer) = one.split_once('=').ok_or_else(|| {
        CliError::Usage(format!(
            "--set {one:?} is not a setting and its value, key=value"
        ))
    })?;
    let (key, answer) = (key.trim(), answer.trim());
    if key == "task_input" && which == Which::Command {
        doc["task_input"] = value(answer);
        return checked(&doc.to_string())
            .map(|_| ())
            .map_err(|why| CliError::Usage(format!("--set {key}: {why}")));
    }
    let settings = settings(which);
    let setting = settings
        .iter()
        .find(|setting| setting.key == key)
        .ok_or_else(|| {
            CliError::Usage(format!(
                "--set names no setting `{key}` of such a program; these are: {}",
                settings
                    .iter()
                    .map(|setting| setting.key)
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })?;
    let wrong = |why: String| CliError::Usage(format!("--set {key}: {why}"));
    let to = if answer == DEFAULT {
        None
    } else {
        Some(read(setting, answer).map_err(wrong)?)
    };
    set(doc, setting, to).map_err(wrong)
}

/// Offer everything else its file takes, until the person goes on.
fn offer(which: Which, doc: &mut DocumentMut, asker: &Asker) -> Result<(), CliError> {
    let settings = settings(which);
    loop {
        println!();
        println!("Everything else has a default that works. Change any of it, or go on:");
        for (n, setting) in settings.iter().enumerate() {
            println!("  {:>2}) {}: {}", n + 1, setting.key, now(doc, setting));
            println!("        {}", setting.about);
        }
        let Some(n) = asker.pick(
            "Change (a number, or Enter to go on)",
            "--set",
            settings.len(),
        )?
        else {
            return Ok(());
        };
        let setting = settings[n];
        println!("{}: {}", setting.key, setting.about);
        println!(
            "  takes: {}; for example, {}",
            setting.takes.in_words(),
            setting.example
        );
        loop {
            let answer = asker.line("New value (Enter keeps it, - for the default)", "--set")?;
            if answer.is_empty() {
                break;
            }
            let to = if answer == DEFAULT {
                Ok(None)
            } else {
                read(setting, &answer).map(Some)
            };
            match to.and_then(|to| set(doc, setting, to)) {
                Ok(()) => {
                    println!("  {} is now: {}", setting.key, now(doc, setting));
                    break;
                }
                Err(why) => println!("  {why}"),
            }
        }
    }
}

/// What `setting` holds in `doc`, as a person would type it.
fn now(doc: &DocumentMut, setting: &Offered) -> String {
    let path: Vec<String> = setting.key.split('.').map(str::to_owned).collect();
    held_in(&doc.to_string(), &path).map_or_else(
        || setting.unset.to_owned(),
        |held| shown(setting.takes, &held),
    )
}

/// Show the file, ask, and write it. Whether it was.
fn write(
    path: &Path,
    doc: &DocumentMut,
    args: &AddProgramArgs,
    asker: &Asker,
) -> Result<bool, CliError> {
    let text = doc.to_string();
    checked(&text).map_err(CliError::Usage)?;
    let before = existing(path)?;
    if before.as_deref() == Some(text.as_str()) {
        println!("{} already says this.", tilde(path));
        return Ok(true);
    }
    println!();
    println!("{}", path.display());
    for line in difference(before.as_deref().unwrap_or(""), &text) {
        println!("{line}");
    }
    if before.is_some() && !args.replace {
        let replace = asker.closed.is_none()
            && asker.confirm(
                &format!("{} is there already. Replace it?", tilde(path)),
                false,
                "--replace",
            )?;
        if !replace {
            return Err(CliError::Usage(format!(
                "{} already exists and is not replaced: say --replace, or choose another --name",
                path.display()
            )));
        }
    } else if !asker.confirm("Write this file?", args.yes, "--yes")? {
        println!("Nothing was written.");
        return Ok(false);
    }
    if existing(path)? != before {
        return Err(CliError::Usage(format!(
            "{} changed while you answered, so nothing was written: run this again",
            path.display()
        )));
    }
    write_whole(path, &text)?;
    println!("Wrote {}.", tilde(path));
    Ok(true)
}

/// Sign the person in to it, where it signs in. Whether they are signed in now.
fn sign_in(
    name: &str,
    config: &ProgramAgentConfig,
    args: &AddProgramArgs,
    asker: &Asker,
) -> Result<bool, CliError> {
    if !program_access::signs_in(config) {
        return Ok(false);
    }
    let later = format!("Sign in to it with `oath agents sign-in {name}`.");
    if args.no_sign_in {
        println!("{later}");
        return Ok(false);
    }
    println!();
    if asker.closed.is_none() && !asker.agree("Sign in to it now?", "--no-sign-in")? {
        println!("{later}");
        return Ok(false);
    }
    match crate::program_sign_in::sign_in_as(name, config, args.no_browser, None, args.store) {
        Ok(()) => Ok(true),
        // Its file is written and stands; what is left is said.
        Err(error) if asker.closed.is_none() => {
            println!("{error}");
            println!("{later}");
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

/// The model its person picks among those their plan has, where the program
/// lists them; `None` where they leave it to their main agent.
fn pick_model(
    name: &str,
    config: &ProgramAgentConfig,
    asker: &Asker,
) -> Result<Option<String>, CliError> {
    let access = crate::program_sign_in::access()?;
    let standing = crate::block_on_multi(async {
        access
            .standing(name, config)
            .await
            .map_err(CliError::Runtime)
    });
    let models = match standing {
        Ok(standing) => standing.models,
        Err(error) => {
            println!("Its models could not be listed: {error}");
            return Ok(None);
        }
    };
    if models.is_empty() {
        return Ok(None);
    }
    println!();
    println!("Its models on your plan:");
    for (n, (id, title)) in models.iter().enumerate() {
        println!("  {:>2}) {title}  ({id})", n + 1);
    }
    let picked = asker.pick(
        "Always use one (a number), or Enter to let your main agent choose for each task",
        "--set model=<name>",
        models.len(),
    )?;
    Ok(picked.map(|n| models[n].0.clone()))
}

/// Show what enabling it agrees to, ask, and enable it at the digest shown.
fn enable(
    cli: &Cli,
    remote: &Option<Endpoint>,
    name: &str,
    yes: bool,
    asker: &Asker,
) -> Result<(), CliError> {
    let listed = crate::extension_answer(
        cli,
        remote,
        Request::ExtensionList(ExtensionListParams::default()),
    )?;
    let Response::ExtensionList(listed) = listed else {
        return Err(CliError::UnexpectedResponse {
            method: "extension.list",
        });
    };
    let Some(entry) = listed
        .extensions
        .iter()
        .find(|entry| entry.program_agent.is_some() && entry.name == name)
    else {
        return Err(CliError::Usage(format!(
            "{name} was written and is not among the extensions this host reads: `oath extension \
             list` says why"
        )));
    };
    println!();
    crate::print_extension(entry);
    println!();
    if !asker.confirm(
        &format!("Enable {name}, so that your agents may give it tasks?"),
        yes,
        "--yes",
    )? {
        println!(
            "Enable it later with `oath extension enable {}`.",
            entry.extension_id
        );
        return Ok(());
    }
    crate::extension_answer(
        cli,
        remote,
        Request::ExtensionEnable(ExtensionEnableParams {
            reach: None,
            extension_id: entry.extension_id,
            digest: Some(entry.digest.clone()),
            visibility: None,
        }),
    )?;
    println!(
        "{name} is enabled. Ask for it by name in a session, or let your main agent choose it; you \
         are asked the first time a session gives it a task."
    );
    Ok(())
}

/// A server its person set up for the program itself.
struct Server {
    name: String,
    how: Reached,
    /// The variables or headers it is given, by name alone.
    given: Vec<String>,
}

enum Reached {
    Command(Vec<String>),
    Url(String),
}

/// The servers `text`, the program's own list of them, names.
fn servers(text: &str) -> Vec<Server> {
    let read: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
    let names = |of: &serde_json::Value, key: &str| -> Vec<String> {
        of.get(key)
            .and_then(serde_json::Value::as_object)
            .into_iter()
            .flat_map(|table| table.keys().cloned())
            .collect()
    };
    read.get("mcpServers")
        .and_then(serde_json::Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(name, server)| {
            let text = |key: &str| server.get(key)?.as_str().map(str::to_owned);
            let url = ["serverUrl", "httpUrl", "url"].into_iter().find_map(text);
            let (how, given) = match (text("command"), url) {
                (Some(command), _) => {
                    let arguments = server
                        .get("args")
                        .and_then(serde_json::Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(|word| word.as_str().map(str::to_owned));
                    (
                        Reached::Command(std::iter::once(command).chain(arguments).collect()),
                        names(server, "env"),
                    )
                }
                (None, Some(url)) => (Reached::Url(url), names(server, "headers")),
                (None, None) => return None,
            };
            Some(Server {
                name: name.clone(),
                how,
                given,
            })
        })
        .collect()
}

/// Offer each of them to oath, which runs it apart from the program and hands
/// it to a task that needs it.
fn offer_servers(folder: &Path, asker: &Asker) -> Result<(), CliError> {
    let Some(file) = home().map(|home| home.join(".gemini/config/mcp_config.json")) else {
        return Ok(());
    };
    let Some(text) = std::fs::read_to_string(&file).ok() else {
        return Ok(());
    };
    for server in servers(&text) {
        let name: String = server
            .name
            .to_ascii_lowercase()
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("-");
        let path = folder.join(format!("{name}.toml"));
        if name.is_empty() || existing(&path)?.is_some() {
            continue;
        }
        println!();
        println!(
            "You set up an MCP server for Antigravity itself, {}: {}",
            oath_core::text::reveal(&server.name),
            match &server.how {
                Reached::Command(words) => oath_core::text::reveal(&words.join(" ")).into_owned(),
                Reached::Url(url) => oath_core::text::reveal(url).into_owned(),
            }
        );
        println!(
            "It does not start it as it works for oath. oath can run it instead, in a sandbox of \
             its own, for your agents and for the tasks they hand it to."
        );
        if !asker.confirm("Add it to oath?", false, "a file in integrations/")? {
            continue;
        }
        let mut doc = DocumentMut::new();
        doc["schema_version"] = value(1);
        match &server.how {
            Reached::Url(url) => {
                doc["transport"] = value("http");
                doc["url"] = value(url.as_str());
            }
            Reached::Command(words) => {
                let Some(program) = found_on_path(&words[0]) else {
                    println!("  {} is not there, so it was not added.", words[0]);
                    continue;
                };
                doc["transport"] = value("stdio");
                doc["command"] = value(
                    std::iter::once(program.display().to_string())
                        .chain(words.iter().skip(1).cloned())
                        .collect::<Array>(),
                );
                let real = std::fs::canonicalize(&program).unwrap_or(program);
                if !real.starts_with("/usr")
                    && let Some(folder) = real.parent()
                {
                    doc["directory"] = value(folder.display().to_string());
                }
                let hosts = asker.line(
                    "The hosts it reaches, each with its port, a space between two (Enter for none)",
                    "network or local_network in its file",
                )?;
                if !hosts.is_empty() {
                    doc["network"] = value(hosts.split_whitespace().collect::<Array>());
                }
            }
        }
        let text = doc.to_string();
        if let Err(why) = program_access::read_server_file(&text) {
            println!("  It was not added: {why}");
            continue;
        }
        write_whole(&path, &text)?;
        println!("  Wrote {}. `oath extension list` shows it.", tilde(&path));
        if !server.given.is_empty() {
            println!(
                "  Antigravity gives it {}. Give it to oath's in credentials.toml, and name it in \
                 that file: the guide's page on configuration says how.",
                oath_core::text::reveal(&server.given.join(", "))
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every setting offered of each kind of program is one its file takes, by
    // the example shown, and the list holds nothing its kind does not have.
    #[test]
    fn every_setting_offered_is_taken_by_the_hosts_own_reader() {
        for which in Which::ALL {
            for setting in settings(which) {
                let mut doc = DocumentMut::new();
                doc["schema_version"] = value(1);
                doc["protocol"] = value("program");
                doc["program"] = value(which.word());
                doc["commands"] = value(true);
                if which != Which::Antigravity {
                    doc["command"] = value(["/usr/bin/w"].into_iter().collect::<Array>());
                }
                if which == Which::Command && setting.key.starts_with("sign_in.") {
                    // It speaks no protocol to say how it signs in by.
                    doc["sign_in"]["command"] = value(["login"].into_iter().collect::<Array>());
                }
                let to = read(setting, setting.example).unwrap();
                set(&mut doc, setting, Some(to))
                    .unwrap_or_else(|why| panic!("{} = {}: {why}", setting.key, setting.example));
                assert_eq!(now(&doc, setting), setting.example, "{}", setting.key);
                set(&mut doc, setting, None).unwrap_or_else(|why| panic!("{}: {why}", setting.key));
                assert_eq!(now(&doc, setting), setting.unset, "{}", setting.key);
            }
        }
    }

    // A server is known by its name and what runs it, and what it was given by
    // name alone, never by value.
    #[test]
    fn a_programs_own_servers_are_read_without_what_they_were_given() {
        let found = servers(
            r#"{"mcpServers": {
                "GitHub": {"command": "npx", "args": ["-y", "gh-mcp"], "env": {"TOKEN": "s3cret"}},
                "Docs": {"serverUrl": "https://x.example/mcp", "headers": {"X-Key": "s3cret"}},
                "odd": {"disabled": true}}}"#,
        );
        assert_eq!(found.len(), 2);
        let github = found.iter().find(|s| s.name == "GitHub").unwrap();
        assert!(
            matches!(&github.how, Reached::Command(words) if words == &["npx", "-y", "gh-mcp"])
        );
        assert_eq!(github.given, ["TOKEN"]);
        let docs = found.iter().find(|s| s.name == "Docs").unwrap();
        assert!(matches!(&docs.how, Reached::Url(url) if url == "https://x.example/mcp"));
        assert!(
            found
                .iter()
                .all(|s| !s.given.contains(&"s3cret".to_owned()))
        );
        assert!(servers("not json").is_empty());
    }
}
