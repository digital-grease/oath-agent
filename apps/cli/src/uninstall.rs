//! `oath uninstall`: everything oath made for its person, listed, and once
//! asked, removed.
//!
//! One function makes the list ([`plan`]), and the dry run prints it while
//! the real run prints it and removes exactly it, so the two cannot differ.
//! It stops a serving daemon first, and removes the user service if it is
//! installed; then the person's configuration directory, the data
//! directory, the state directory (sign-ins, keys, the daemon's log, the
//! shell's history, the private copies of a running build), the runtime
//! directory, the cache directory holding the build cache, and every
//! keyring entry of service `oath`, which the Secret Service's own search
//! on that attribute finds. `/etc/oath`, the system's, is listed and never
//! removed. The program itself is not removed by itself: the list ends
//! with the `cargo uninstall` that removes it, cargo's own record of it
//! included. Nothing updates oath, ever.
//!
//! Each directory is removed through no link: a link where a directory
//! was named is removed as a link, what it names kept, and a link inside a
//! directory is removed, never followed. A directory a tool made read-only
//! is given back its owner's bits through the host's handle walk first. A
//! directory that is the home, holds it, or is `/`, is refused and
//! nothing is removed, whatever named it.
//!
//! `--keep-data` keeps the state directory and the keyring's
//! entries beside the data directory, since a person who keeps their sessions
//! keeps the sign-ins and keys they ran with; `--keep-config` keeps the
//! configuration directory alone. The runtime directory and the cache are
//! removed either way: neither holds anything a host does not make again.

use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};

use crate::{Cli, CliError};

/// `oath uninstall`'s arguments.
#[derive(Debug, Clone, Copy, clap::Args)]
pub(crate) struct UninstallArgs {
    /// List what would be removed, and remove nothing.
    #[arg(long)]
    dry_run: bool,

    /// Keep your configuration directory.
    #[arg(long)]
    keep_config: bool,

    /// Keep your sessions, memory and artifacts, and the sign-ins, keys
    /// and keyring entries they ran with.
    #[arg(long)]
    keep_data: bool,

    /// Remove without asking.
    #[arg(long)]
    yes: bool,
}

/// One thing the list names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Item {
    /// The daemon serving at this socket, stopped first.
    Daemon(PathBuf),
    /// The user service's file, stopped, disabled and removed.
    Service(PathBuf),
    /// A directory oath made, removed whole, and the names it holds.
    Directory {
        /// What it is.
        what: &'static str,
        /// Where.
        path: PathBuf,
        /// The names directly under it, sorted, for the person to read.
        holds: Vec<String>,
    },
    /// A keyring entry of service `oath`.
    Keyring(String),
}

/// What the list says is kept, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Kept {
    /// What it is.
    pub(crate) what: String,
    /// Why it stays, and what removes it.
    pub(crate) why: String,
}

/// The whole list: what is removed, in order, and what is kept.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Plan {
    /// What is removed, in the order it is.
    pub(crate) removes: Vec<Item>,
    /// What stays.
    pub(crate) kept: Vec<Kept>,
}

/// Where everything is, as this host names it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Places {
    /// The person's configuration directory.
    pub(crate) config: Option<PathBuf>,
    /// The data directory.
    pub(crate) data: Option<PathBuf>,
    /// The state directory.
    pub(crate) state: Option<PathBuf>,
    /// The runtime directory.
    pub(crate) runtime: Option<PathBuf>,
    /// The cache directory, holding the build cache.
    pub(crate) cache: Option<PathBuf>,
    /// The system's configuration directory.
    pub(crate) system: Option<PathBuf>,
    /// The user service's file.
    pub(crate) service: Option<PathBuf>,
    /// The client socket.
    pub(crate) socket: Option<PathBuf>,
    /// Where the person let their agents' browser make its own sandbox, if they did.
    pub(crate) browser_let: Option<PathBuf>,
    /// The person's home, which nothing removed may be or hold.
    pub(crate) home: Option<PathBuf>,
    /// This program.
    pub(crate) program: Option<PathBuf>,
}

impl Places {
    /// This host's.
    fn host(cli: &Cli) -> Self {
        let directories = crate::configuration::host_directories(cli);
        Self {
            config: directories.config_person,
            data: directories.data,
            state: directories.state,
            runtime: directories.runtime,
            cache: directories.cache,
            system: directories.config_system,
            service: crate::daemon::config_home()
                .map(|home| oath_daemon::service::unit_path(&home)),
            socket: directories.socket,
            browser_let: crate::browser::is_let_by_its_person()
                .then(|| oath_runtime::browsers::allow::ADDED.into()),
            home: std::env::var_os("HOME")
                .filter(|h| !h.is_empty())
                .map(PathBuf::from),
            program: std::fs::read_link("/proc/self/exe").ok(),
        }
    }
}

/// The list, from `places`, the keyring and whether a daemon serves:
/// the one function the dry run and the real run share.
///
/// # Errors
///
/// [`CliError::Usage`] for a directory that is `/`, the home or one
/// holding it, named nothing being removed.
pub(crate) fn plan(
    places: &Places,
    args: UninstallArgs,
    serving: bool,
    keyring: &dyn oath_runtime::first_run::AccountKeyring,
) -> Result<Plan, CliError> {
    let mut plan = Plan::default();
    if serving && let Some(socket) = &places.socket {
        plan.removes.push(Item::Daemon(socket.clone()));
    }
    if let Some(service) = &places.service
        && std::fs::symlink_metadata(service).is_ok()
    {
        plan.removes.push(Item::Service(service.clone()));
    }
    let mut directories: Vec<(&'static str, &Option<PathBuf>, bool)> = vec![
        ("config", &places.config, args.keep_config),
        ("data", &places.data, args.keep_data),
        ("state", &places.state, args.keep_data),
        ("runtime", &places.runtime, false),
        ("cache", &places.cache, false),
    ];
    // A runtime directory that is the data directory, as it is with no
    // `XDG_RUNTIME_DIR`, is named once, as the data directory, and kept
    // with it under `--keep-data`.
    if places.runtime.is_some() && places.runtime == places.data {
        directories.retain(|(what, _, _)| *what != "runtime");
    }
    let mut named: Vec<PathBuf> = Vec::new();
    for (what, path, keep) in directories {
        let Some(path) = path else { continue };
        if keep {
            plan.kept.push(Kept {
                what: format!("{what}   {}", path.display()),
                why: format!(
                    "kept, as --keep-{} says",
                    if what == "config" { "config" } else { "data" }
                ),
            });
            continue;
        }
        if std::fs::symlink_metadata(path).is_err() || named.contains(path) {
            continue;
        }
        refuse_beyond(path, places.home.as_deref())?;
        named.push(path.clone());
        plan.removes.push(Item::Directory {
            what,
            path: path.clone(),
            holds: holds(path),
        });
    }
    // What a restore leaves (`backup.rs`): its staging inside the data
    // directory, listed apart where the data directory is kept, since it is
    // a partial copy and no one's data; and each store it moved aside,
    // beside the data directory, which is the person's data and kept with
    // it under `--keep-data`.
    if let Some(data) = &places.data {
        let (staging, replaced) = restore_leftovers(data);
        if args.keep_data {
            for path in staging {
                plan.removes.push(Item::Directory {
                    what: "staging",
                    holds: holds(&path),
                    path,
                });
            }
        }
        for path in replaced {
            if args.keep_data {
                plan.kept.push(Kept {
                    what: format!("replaced {}", path.display()),
                    why: "kept, as --keep-data says".to_owned(),
                });
                continue;
            }
            refuse_beyond(&path, places.home.as_deref())?;
            plan.removes.push(Item::Directory {
                what: "replaced",
                holds: holds(&path),
                path,
            });
        }
    }
    if args.keep_data {
        plan.kept.push(Kept {
            what: format!(
                "keyring entries of service {}",
                oath_runtime::first_run::KEYRING_SERVICE
            ),
            why: "kept, as --keep-data says".to_owned(),
        });
    } else {
        match keyring
            .reachable()
            .and_then(|()| keyring.accounts(oath_runtime::first_run::KEYRING_SERVICE))
        {
            Ok(accounts) => plan.removes.extend(accounts.into_iter().map(Item::Keyring)),
            Err(why) => plan.kept.push(Kept {
                what: format!(
                    "keyring entries of service {}",
                    oath_runtime::first_run::KEYRING_SERVICE
                ),
                why: format!(
                    "not searched, so none is listed or removed: {why}; remove them with your \
                     keyring's own tool where you have one"
                ),
            }),
        }
    }
    if let Some(system) = &places.system {
        plan.kept.push(Kept {
            what: format!("system   {}", system.display()),
            why: "the system's configuration, never removed by this command; remove it as root \
                  if you mean to"
                .to_owned(),
        });
    }
    if let Some(at) = &places.browser_let {
        plan.kept.push(Kept {
            what: format!("browser   {}", at.display()),
            why: "the lines you added as root so that your agents' browser starts; `oath browser \
                  allow --remove | sudo sh` takes them away, while the program is here to print it"
                .to_owned(),
        });
    }
    plan.kept.push(Kept {
        what: "program".to_owned(),
        why: removing_the_program(places.program.as_deref()),
    });
    Ok(plan)
}

/// What a restore left of `data`: its staging, `<data>/.restore-<time>`,
/// and each store it moved aside, `<data>.replaced-<time>[-n]`, each
/// sorted, links among them (removed as links, never followed).
fn restore_leftovers(data: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let starting = |dir: &Path, prefix: &str| -> Vec<PathBuf> {
        let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|e| e.file_name().to_string_lossy().starts_with(prefix))
                    .map(|e| e.path())
                    .collect()
            })
            .unwrap_or_default();
        found.sort();
        found
    };
    let staging = if std::fs::symlink_metadata(data).is_ok_and(|m| m.is_dir()) {
        starting(data, ".restore-")
    } else {
        Vec::new()
    };
    let replaced = match (data.parent(), data.file_name()) {
        (Some(parent), Some(name)) => {
            starting(parent, &format!("{}.replaced-", name.to_string_lossy()))
        }
        _ => Vec::new(),
    };
    (staging, replaced)
}

/// How the program itself is removed, which this command does not do.
fn removing_the_program(program: Option<&Path>) -> String {
    let Some(program) = program else {
        return "`cargo uninstall oath-cli` removes it".to_owned();
    };
    // Where cargo installed it, its record beside `bin/` names it, and
    // `cargo uninstall` removes the record with it.
    let root = program
        .parent()
        .filter(|bin| bin.file_name().is_some_and(|name| name == "bin"))
        .and_then(Path::parent)
        .filter(|root| {
            std::fs::read_to_string(root.join(".crates.toml"))
                .is_ok_and(|record| record.contains("oath-cli "))
        });
    match root {
        Some(root) => format!(
            "{}: `cargo uninstall --root {} oath-cli` removes it, last",
            program.display(),
            root.display()
        ),
        None => format!("{}: remove the file, last", program.display()),
    }
}

/// Refuse `path` when it is `/`, `home` or a directory holding `home`.
fn refuse_beyond(path: &Path, home: Option<&Path>) -> Result<(), CliError> {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let home = home.map(|home| std::fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf()));
    let holds_home = home
        .as_deref()
        .is_some_and(|home| home.starts_with(&resolved));
    if resolved == Path::new("/") || holds_home {
        return Err(CliError::Usage(format!(
            "{} is your home, or holds it, so oath uninstall removes nothing; name a data \
             directory of oath's own",
            path.display()
        )));
    }
    Ok(())
}

/// The names directly under `path`, sorted; none for a link or a file.
fn holds(path: &Path) -> Vec<String> {
    if !std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
        return Vec::new();
    }
    let mut names: Vec<String> = std::fs::read_dir(path)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| {
                    let name =
                        oath_core::text::reveal(&entry.file_name().to_string_lossy()).into_owned();
                    if entry.file_type().is_ok_and(|t| t.is_dir()) {
                        format!("{name}/")
                    } else {
                        name
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

/// The list as a person reads it: the lines the dry run and the real run
/// both print.
#[must_use]
pub(crate) fn lines(plan: &Plan) -> Vec<String> {
    let mut lines = Vec::new();
    if plan.removes.is_empty() {
        lines.push("oath uninstall finds nothing of oath's to remove".to_owned());
    } else {
        lines.push("oath uninstall removes, in this order:".to_owned());
    }
    for item in &plan.removes {
        match item {
            Item::Daemon(socket) => lines.push(format!(
                "  daemon    the one serving at {}, stopped first",
                socket.display()
            )),
            Item::Service(path) => lines.push(format!(
                "  service   {}, stopped and disabled first",
                path.display()
            )),
            Item::Directory { what, path, holds } => {
                lines.push(format!("  {what:<9} {}", path.display()));
                for name in holds {
                    lines.push(format!("              {name}"));
                }
            }
            Item::Keyring(account) => lines.push(format!(
                "  keyring   {}/{}",
                oath_runtime::first_run::KEYRING_SERVICE,
                oath_core::text::reveal(account)
            )),
        }
    }
    if !plan.kept.is_empty() {
        lines.push("and keeps:".to_owned());
        for kept in &plan.kept {
            lines.push(format!("  {}: {}", kept.what, kept.why));
        }
    }
    lines
}

/// Remove what `plan` lists, in its order.
///
/// # Errors
///
/// The first thing that could not be removed, named; what was removed
/// before it stays removed, and running the command again lists what is
/// left.
fn remove(
    cli: &Cli,
    plan: &Plan,
    keyring: &dyn oath_runtime::first_run::AccountKeyring,
) -> Result<(), CliError> {
    for item in &plan.removes {
        match item {
            Item::Daemon(_) => {
                crate::daemon::stop_serving(cli)?;
                println!("stopped the daemon");
            }
            Item::Service(_) => crate::daemon::uninstall_service()?,
            Item::Directory { path, .. } => {
                remove_tree(path)?;
                println!("removed {}", path.display());
            }
            Item::Keyring(account) => {
                keyring
                    .delete(oath_runtime::first_run::KEYRING_SERVICE, account)
                    .map_err(|why| {
                        CliError::Usage(format!(
                            "the keyring entry {}/{account} could not be removed: {why}",
                            oath_runtime::first_run::KEYRING_SERVICE
                        ))
                    })?;
                println!(
                    "removed keyring entry {}/{}",
                    oath_runtime::first_run::KEYRING_SERVICE,
                    oath_core::text::reveal(account)
                );
            }
        }
    }
    Ok(())
}

/// Remove `path` and everything under it through no link: a link at
/// `path` is removed as itself.
pub(crate) fn remove_tree(path: &Path) -> Result<(), CliError> {
    let io = |source| CliError::Io {
        what: path.display().to_string(),
        source,
    };
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(io(error)),
    };
    if !metadata.is_dir() {
        return std::fs::remove_file(path).map_err(io);
    }
    std::fs::remove_dir_all(path)
        .or_else(|_| {
            // A tree a tool made read-only: its owner's bits given back
            // through the handle walk, which follows no link, then removed.
            oath_runtime::make_removable(path)?;
            std::fs::remove_dir_all(path)
        })
        .map_err(io)
}

/// Run `oath uninstall`.
pub(crate) fn run(cli: &Cli, args: UninstallArgs) -> Result<(), CliError> {
    let places = Places::host(cli);
    let serving = places
        .socket
        .as_ref()
        .is_some_and(|socket| std::os::unix::net::UnixStream::connect(socket).is_ok());
    let keyring = oath_runtime::first_run::keyring();
    let plan = plan(&places, args, serving, keyring.as_ref())?;
    for line in lines(&plan) {
        println!("{line}");
    }
    if args.dry_run || plan.removes.is_empty() {
        return Ok(());
    }
    if !args.yes {
        if !std::io::stdin().is_terminal() {
            return Err(CliError::Usage(
                "nothing was removed: there is no terminal to ask at, so pass --yes to remove \
                 what is listed"
                    .to_owned(),
            ));
        }
        print!("remove all of it? [y/N] ");
        let _ = std::io::stdout().flush();
        let mut answer = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut answer)
            .map_err(|source| CliError::Io {
                what: "standard input".to_owned(),
                source,
            })?;
        if !matches!(answer.trim(), "y" | "Y" | "yes") {
            println!("nothing was removed");
            return Ok(());
        }
    }
    remove(cli, &plan, keyring.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A keyring holding entries in memory, as the Secret Service's search
    /// would find them.
    #[derive(Debug, Default)]
    struct Memory {
        entries: Mutex<Vec<(String, String)>>,
        unreachable: bool,
    }

    impl oath_runtime::first_run::Keyring for Memory {
        fn get(
            &self,
            _service: &str,
            _account: &str,
        ) -> Result<Option<oath_runtime::first_run::Secret>, String> {
            Ok(None)
        }
        fn reachable(&self) -> Result<(), String> {
            if self.unreachable {
                Err("no session bus".to_owned())
            } else {
                Ok(())
            }
        }
    }

    impl oath_runtime::first_run::AccountKeyring for Memory {
        fn set(
            &self,
            service: &str,
            account: &str,
            _material: &oath_runtime::first_run::Secret,
        ) -> Result<(), String> {
            self.entries
                .lock()
                .unwrap()
                .push((service.to_owned(), account.to_owned()));
            Ok(())
        }
        fn delete(&self, service: &str, account: &str) -> Result<(), String> {
            self.entries
                .lock()
                .unwrap()
                .retain(|(s, a)| !(s == service && a == account));
            Ok(())
        }
        fn accounts(&self, service: &str) -> Result<Vec<String>, String> {
            Ok(self
                .entries
                .lock()
                .unwrap()
                .iter()
                .filter(|(s, _)| s == service)
                .map(|(_, a)| a.clone())
                .collect())
        }
    }

    fn args() -> UninstallArgs {
        UninstallArgs {
            dry_run: true,
            keep_config: false,
            keep_data: false,
            yes: false,
        }
    }

    fn places(top: &Path) -> Places {
        for sub in [
            "home",
            "config/oath",
            "data",
            "state/oath/keys",
            "run/oath",
            "cache/oath",
        ] {
            std::fs::create_dir_all(top.join(sub)).unwrap();
        }
        Places {
            config: Some(top.join("config/oath")),
            data: Some(top.join("data")),
            state: Some(top.join("state/oath")),
            runtime: Some(top.join("run/oath")),
            cache: Some(top.join("cache/oath")),
            system: Some(PathBuf::from("/etc/oath")),
            service: Some(top.join("config/systemd/user/oath.service")),
            socket: Some(top.join("run/oath/oath.sock")),
            browser_let: None,
            home: Some(top.join("home")),
            program: Some(top.join("local/bin/oath")),
        }
    }

    // The list names every directory of oath's and each keyring entry of
    // service `oath` alone, keeps `/etc/oath` and the program, and names the
    // `cargo uninstall` that removes the program.
    #[test]
    fn the_list_names_every_directory_and_only_oaths_keyring_entries() {
        let top = tempfile::tempdir().unwrap();
        let places = places(top.path());
        let keyring = Memory::default();
        keyring.entries.lock().unwrap().extend([
            ("oath".to_owned(), "anthropic".to_owned()),
            ("oath".to_owned(), "account:work".to_owned()),
            ("someone-else".to_owned(), "theirs".to_owned()),
        ]);
        std::fs::create_dir_all(top.path().join("local/bin")).unwrap();
        std::fs::write(
            top.path().join("local/.crates.toml"),
            "[v1]\n\"oath-cli 0.0.0 (path+file:///src/apps/cli)\" = [\"oath\"]\n",
        )
        .unwrap();
        let plan = plan(&places, args(), false, &keyring).unwrap();
        let directories: Vec<&Path> = plan
            .removes
            .iter()
            .filter_map(|item| match item {
                Item::Directory { path, .. } => Some(path.as_path()),
                _ => None,
            })
            .collect();
        for named in [
            "config/oath",
            "data",
            "state/oath",
            "run/oath",
            "cache/oath",
        ] {
            assert!(
                directories.contains(&top.path().join(named).as_path()),
                "{named}"
            );
        }
        assert!(
            plan.removes
                .contains(&Item::Keyring("anthropic".to_owned()))
        );
        assert!(
            plan.removes
                .contains(&Item::Keyring("account:work".to_owned()))
        );
        assert!(!plan.removes.contains(&Item::Keyring("theirs".to_owned())));
        assert!(plan.kept.iter().any(|k| k.what.contains("/etc/oath")));
        let printed = lines(&plan).join("\n");
        assert!(
            printed.contains(&format!(
                "`cargo uninstall --root {} oath-cli`",
                top.path().join("local").display()
            )),
            "{printed}"
        );
        assert!(removing_the_program(Some(Path::new("/opt/oath"))).contains("remove the file"));
        assert!(printed.contains("              keys/"), "{printed}");

        // An unreachable keyring is said so, and nothing of it listed.
        let unreachable = Memory {
            unreachable: true,
            ..Memory::default()
        };
        let plan = super::plan(&places, args(), false, &unreachable).unwrap();
        assert!(!plan.removes.iter().any(|i| matches!(i, Item::Keyring(_))));
        assert!(plan.kept.iter().any(|k| k.why.contains("not searched")));
    }

    // `--keep-config` keeps the configuration directory, and `--keep-data` the
    // data and state directories and the keyring's entries; the runtime
    // directory and the cache go either way.
    #[test]
    fn keeping_config_or_data_keeps_exactly_those() {
        let top = tempfile::tempdir().unwrap();
        let places = places(top.path());
        let keyring = Memory::default();
        keyring
            .entries
            .lock()
            .unwrap()
            .push(("oath".to_owned(), "anthropic".to_owned()));
        let kept = plan(
            &places,
            UninstallArgs {
                keep_config: true,
                keep_data: true,
                ..args()
            },
            false,
            &keyring,
        )
        .unwrap();
        let removed: Vec<&'static str> = kept
            .removes
            .iter()
            .filter_map(|item| match item {
                Item::Directory { what, .. } => Some(*what),
                Item::Keyring(_) => Some("keyring"),
                _ => None,
            })
            .collect();
        assert_eq!(removed, ["runtime", "cache"]);
    }

    // What a person added to the system's rules as root, so that their agents' browser starts, is
    // not this command's to take away: it is named, with what takes it away while the program that
    // prints that is still here.
    #[test]
    fn a_browser_let_as_root_is_named_with_what_takes_that_back() {
        let top = tempfile::tempdir().unwrap();
        let mut places = places(top.path());
        let names = |places: &Places| {
            let plan = plan(places, args(), false, &Memory::default()).unwrap();
            lines(&plan).join("\n")
        };
        assert!(!names(&places).contains("browser allow"));
        places.browser_let = Some("/etc/apparmor.d/local/rule".into());
        let said = names(&places);
        let (rule, program) = (said.find("/local/rule: the lines"), said.find("program: "));
        assert!(rule.is_some() && rule < program, "{said}");
        assert!(said.contains("`oath browser allow --remove | sudo sh`"));
    }

    // A runtime directory that is the data directory, as with no
    // `XDG_RUNTIME_DIR`, is listed once; and a program no cargo record names is
    // the person's to remove, never `cargo uninstall`'s.
    #[test]
    fn a_shared_directory_is_listed_once_and_a_program_cargo_did_not_install_is_named() {
        let top = tempfile::tempdir().unwrap();
        let mut places = places(top.path());
        places.runtime = places.data.clone();
        let plan = plan(&places, args(), false, &Memory::default()).unwrap();
        let data = top.path().join("data");
        let named = plan
            .removes
            .iter()
            .filter(|item| matches!(item, Item::Directory { path, .. } if *path == data))
            .count();
        assert_eq!(named, 1);
        // And kept whole under `--keep-data`: never removed as the runtime
        // directory it also is.
        let kept = super::plan(
            &places,
            UninstallArgs {
                keep_data: true,
                ..args()
            },
            false,
            &Memory::default(),
        )
        .unwrap();
        assert!(
            !kept
                .removes
                .iter()
                .any(|item| matches!(item, Item::Directory { path, .. } if *path == data)),
            "{kept:?}"
        );
        std::fs::create_dir_all(top.path().join("other/bin")).unwrap();
        std::fs::write(
            top.path().join("other/.crates.toml"),
            "[v1]\n\"ripgrep 14.1.0 (registry+https://github.com/rust-lang/crates.io-index)\" = [\"rg\"]\n",
        )
        .unwrap();
        let said = removing_the_program(Some(&top.path().join("other/bin/oath")));
        assert!(
            said.contains("remove the file") && !said.contains("cargo"),
            "{said}"
        );
    }

    // What a restore leaves is listed: each store it moved aside beside the
    // data directory, kept under `--keep-data`, and its staging inside it,
    // removed apart where the data directory is kept; a link among them is
    // removed as a link, never followed; a directory of another name beside the
    // data directory is no one's.
    #[test]
    fn what_a_restore_leaves_is_listed_and_kept_with_the_data() {
        let top = tempfile::tempdir().unwrap();
        let places = places(top.path());
        let outside = top.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("kept"), b"kept").unwrap();
        let replaced = top.path().join("data.replaced-20261110T000000Z");
        let linked = top.path().join("data.replaced-20261110T000000Z-1");
        let staging = top.path().join("data/.restore-20261110T000001Z");
        std::fs::create_dir_all(&replaced).unwrap();
        std::fs::write(replaced.join("state.db"), b"db").unwrap();
        std::os::unix::fs::symlink(&outside, &linked).unwrap();
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::create_dir_all(top.path().join("data.other")).unwrap();
        let removed = |plan: &Plan| -> Vec<(&'static str, PathBuf)> {
            plan.removes
                .iter()
                .filter_map(|item| match item {
                    Item::Directory { what, path, .. } => Some((*what, path.clone())),
                    _ => None,
                })
                .collect()
        };
        let all = removed(&plan(&places, args(), false, &Memory::default()).unwrap());
        assert!(all.contains(&("replaced", replaced.clone())), "{all:?}");
        assert!(all.contains(&("replaced", linked.clone())), "{all:?}");
        assert!(
            !all.iter().any(|(_, p)| p.ends_with("data.other")),
            "{all:?}"
        );
        let kept = super::plan(
            &places,
            UninstallArgs {
                keep_data: true,
                ..args()
            },
            false,
            &Memory::default(),
        )
        .unwrap();
        let kept_removed = removed(&kept);
        assert!(
            kept_removed.contains(&("staging", staging.clone())),
            "{kept_removed:?}"
        );
        assert!(
            !kept_removed.iter().any(|(what, _)| *what == "replaced"),
            "{kept_removed:?}"
        );
        assert!(kept.kept.iter().any(|k| k.what.contains("data.replaced-")));
        remove_tree(&linked).unwrap();
        assert_eq!(std::fs::read(outside.join("kept")).unwrap(), b"kept");
    }

    // Removal follows no link: a link inside a directory is removed and what it
    // names kept whole, a link named as a directory is removed as a link, and a
    // read-only tree inside is removed too.
    #[test]
    fn removal_follows_no_link_and_takes_a_read_only_tree() {
        use std::os::unix::fs::PermissionsExt as _;
        let top = tempfile::tempdir().unwrap();
        let outside = top.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("kept"), b"kept").unwrap();
        let data = top.path().join("data");
        std::fs::create_dir_all(data.join("python/env/lib")).unwrap();
        std::fs::write(data.join("python/env/lib/x.py"), b"x").unwrap();
        std::os::unix::fs::symlink(&outside, data.join("linked")).unwrap();
        for read_only in ["python/env/lib", "python/env"] {
            std::fs::set_permissions(data.join(read_only), std::fs::Permissions::from_mode(0o555))
                .unwrap();
        }
        remove_tree(&data).unwrap();
        assert!(!data.exists());
        assert_eq!(std::fs::read(outside.join("kept")).unwrap(), b"kept");
        let link = top.path().join("link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        remove_tree(&link).unwrap();
        assert!(std::fs::symlink_metadata(&link).is_err());
        assert_eq!(std::fs::read(outside.join("kept")).unwrap(), b"kept");
    }

    // A directory that is the home, or holds it, is refused and nothing is
    // listed for removal.
    #[test]
    fn a_directory_holding_the_home_is_refused() {
        let top = tempfile::tempdir().unwrap();
        let mut places = places(top.path());
        let keyring = Memory::default();
        places.data = Some(top.path().to_path_buf());
        assert!(matches!(
            plan(&places, args(), false, &keyring),
            Err(CliError::Usage(_))
        ));
        places.data = Some(top.path().join("home"));
        assert!(matches!(
            plan(&places, args(), false, &keyring),
            Err(CliError::Usage(_))
        ));
        places.data = Some(PathBuf::from("/"));
        assert!(matches!(
            plan(&places, args(), false, &keyring),
            Err(CliError::Usage(_))
        ));
    }
}
