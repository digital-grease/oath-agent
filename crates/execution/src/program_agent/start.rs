//! What a run of an agent program is started from, and the step that starts
//! it.
//!
//! The host writes a folder of its own for one run, `0700` in its private
//! runtime directory and removed when the run is let go, and the run's sandbox
//! shows it read-only at [`TARGET`]:
//!
//! ```text
//! start               the step, `sh`'s to read
//! home/               laid in the sandbox's private home: the sign-in, settings
//! fixed/              shown read-only at places in that home: what the program is
//!                     to be, which nothing in the sandbox may change
//! bus.conf            a session bus's configuration, for a program that has a
//! services/           keyring of its own, which the bus starts when it is asked for
//! task                the task's words, for a program told them at its start
//! keep                the files of its home a sign-in keeps
//! terminal            what is run at a terminal of its own, for a sign-in that
//!                     wants one
//! browser             what a sign-in opens a page with, which asks the host to
//! users               the sandbox's user table, shown at `/etc/passwd`
//! shown/, empty/,     bound over what a project says to the program: what of it
//! nothing             may be read, and nothing
//! ```
//!
//! # The step
//!
//! [`STEP`] is a constant and every word of it is fixed: what differs between
//! runs is in the folder's files and in its positional parameters, which a
//! shell never reads as its own language. It runs inside the sandbox, under
//! its filter, limits and restrictions, with no more authority than the program
//! it becomes.
//!
//! # A keyring of its own
//!
//! A program that keeps its sign-in in the desktop's keyring finds one in its
//! sandbox: a session bus and a keyring service that hold that sign-in and
//! nothing else. The person's own bus and keyring are not there to be asked. The
//! bus starts the service when something first asks for it and holds the
//! question until it answers, so nothing waits for it to be ready.
//!
//! What the keyring opens with is in no file, there or on the host. It is the
//! first line of the run's standard input, passed on through a pipe that holds
//! it only until the keyring has read it, which is before the program is signed
//! in and so before any model of its can ask for anything.
//!
//! A bus asks the system who connects to it, and a sandbox shows no user table,
//! so a run is given one of a single line: the sandbox's own user, under the
//! host's number for them and a name that is nobody's.

use std::path::{Path, PathBuf};

use oath_core::process::CommandLine;
use oath_core::program_agent::below_home;

use crate::sandbox::ExtensionMount;

/// Where the folder is shown inside the sandbox.
pub const TARGET: &str = "/run/oath/program";

/// The programs the separate keyring needs of the system.
pub const KEYRING_PROGRAMS: &[&str] = &["dbus-daemon", "gnome-keyring-daemon"];

/// The directory every host's runs of agent programs are started below:
/// `programs` in the host's runtime directory, `$XDG_RUNTIME_DIR/oath`. `None`
/// when the platform names no runtime directory: what holds a copy of a sign-in
/// is written nowhere that outlives a session of the person's.
#[must_use]
pub fn default_root() -> Option<PathBuf> {
    std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(|dir| PathBuf::from(dir).join("oath").join("programs"))
}

/// This host's own folder below `root`, named by its process, so that a later
/// host can tell a dead one's from a live one's ([`remove_dead_hosts`]). `None`
/// where the process cannot be told from another of its number.
#[must_use]
pub fn host_folder(root: &Path) -> Option<PathBuf> {
    Some(root.join(crate::egress::host_directory_name(
        std::process::id(),
        crate::egress::own_start_time()?,
    )))
}

/// Remove, below `root`, whole, the folder of every host whose process is gone:
/// one that died never removed what its runs were started from, a copy of a
/// sign-in among it. A live host's is left alone, and so is anything not named
/// exactly as a host names its folder.
#[must_use]
pub fn remove_dead_hosts(
    root: &Path,
    processes: &dyn crate::sandbox::orphans::ProcessTable,
) -> crate::egress::Sweep {
    crate::egress::sweep_dead_hosts(root, processes, crate::isolation::remove_whole)
}

/// Where the separate bus is inside the sandbox: its private `/tmp`.
pub(super) const RUN: &str = "/tmp/oath-program";

/// The most bytes of a task's words. **Provisional**: the kernel takes 128
/// KiB in one argument, and a contract this host writes is far below half of
/// it.
pub const MAX_TASK_BYTES: usize = 64 * 1024;

/// The step a run starts with, `sh <TARGET>/start <how> <the command...>`.
///
/// Ends with 125 before the program runs when the home cannot be laid or the
/// separate bus does not start, as the sandbox's own steps do, so nothing runs
/// without what it needs and is then taken for the program's own failure.
pub const STEP: &str = r#"set -eu
from=/run/oath/program
how=$1
shift
umask 077
refuse() {
  printf '%s\n' "oath-program: $1" >&2
  exit 125
}
cp -R "$from/home/." "$HOME/" || refuse "its home could not be laid"
if [ -f "$from/bus.conf" ]; then
  mkdir /tmp/oath-program || refuse "its bus has no place"
  mkfifo /tmp/oath-program/opens || refuse "its keyring has no pipe"
  IFS= read -r opens || refuse "it was not told what its keyring opens with"
  { printf '%s' "$opens" >/tmp/oath-program/opens; } </dev/null 2>/dev/null &
  unset opens
  export XDG_RUNTIME_DIR=/tmp/oath-program
  dbus-daemon --config-file="$from/bus.conf" --nopidfile --fork || refuse "its bus did not start"
  export DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/oath-program/bus
fi
if [ -f "$from/browser" ]; then
  mkdir /tmp/oath-browser || refuse "its browser has no place"
  for name in xdg-open x-www-browser www-browser sensible-browser; do
    cp "$from/browser" "/tmp/oath-browser/$name" || refuse "its browser could not be laid"
    chmod 700 "/tmp/oath-browser/$name"
  done
  export PATH="/tmp/oath-browser:$PATH" BROWSER=/tmp/oath-browser/xdg-open WAYLAND_DISPLAY=oath
  (/tmp/oath-browser/xdg-open --wait </dev/null >/dev/null 2>&1 &)
fi
left=
case $how in
  argument) exec "$@" "$(cat "$from/task")" ;;
  stdin) exec "$@" <"$from/task" ;;
  converse) exec "$@" ;;
  keep | listened)
    status=0
    if [ "$how" = listened ]; then
      left=/tmp/oath-left
      mkfifo /tmp/oath-told || refuse "it could not be spoken to"
      exec 3<&0
      "$@" </tmp/oath-told 3<&- &
      program=$!
      {
        cat <&3 >/tmp/oath-told
        : >"$left"
        sleep 5
        kill "$program"
      } >/dev/null 2>&1 &
      exec 3<&-
      wait "$program" || status=$?
    else
      "$@" || status=$?
    fi
    [ "$status" -eq 0 ] || [ -f "$left" ] || exit "$status"
    if [ ! -s "$from/keep" ]; then
      cp -RP "$HOME/." . || refuse "what it kept could not be read"
      exit 0
    fi
    at=0
    while IFS= read -r file; do
      if [ -f "$HOME/$file" ]; then cat "$HOME/$file" >"./$at"; fi
      at=$((at + 1))
    done <"$from/keep"
    ;;
  plain) exec "$@" ;;
  *) refuse "it was not told how to start" ;;
esac
"#;

/// The separate bus's configuration: one listener in the sandbox's own `/tmp`,
/// the sandbox's one user, and no rule between what is on it, since everything
/// in the sandbox is one program and what it runs.
fn bus_configuration() -> String {
    format!(
        "<busconfig>\n  <type>session</type>\n  <listen>unix:path={RUN}/bus</listen>\n  \
         <auth>EXTERNAL</auth>\n  <servicedir>{TARGET}/services</servicedir>\n  \
         <policy context=\"default\">\n    <allow send_destination=\"*\" eavesdrop=\"true\"/>\n    \
         <allow eavesdrop=\"true\"/>\n    <allow own=\"*\"/>\n  </policy>\n</busconfig>\n"
    )
}

/// The keyring service the bus starts, which reads what it opens with from the
/// step's pipe, so it is on no command line and in no file.
const KEYRING_SERVICE: &str = "[D-BUS Service]\nName=org.freedesktop.secrets\nExec=/bin/sh -c \
     \"exec gnome-keyring-daemon --foreground --unlock --components=secrets \
     </tmp/oath-program/opens\"\n";

/// Where a run's user table is shown.
const USERS_TARGET: &str = "/etc/passwd";

/// The sandbox's one user, as a user table's line.
fn users() -> String {
    format!(
        "agent:x:{}:{}::{}:/bin/sh\n",
        rustix::process::getuid().as_raw(),
        rustix::process::getgid().as_raw(),
        crate::sandbox::HOME_TARGET
    )
}

/// Files to lay somewhere, each by its path below there.
pub type Files = Vec<(String, Vec<u8>)>;

/// How a program is told its task, and what becomes of its home.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// The task's words as its last argument.
    Argument,
    /// The task's words on its standard input.
    Stdin,
    /// Its standard streams are the host's conversation with it.
    Converse,
    /// No task: a question about itself, or a sign-out.
    Plain,
    /// No task, and once it ends well the files its sign-in is are copied to
    /// the folder it runs in, each named by its place in the list; or, with no
    /// list, all it left in its home, as it left it.
    Keep,
    /// The same of a program that is spoken to and does not end by itself: it is
    /// ended once it is told no more, which it is only once it has signed in.
    KeepOnceTold,
}

impl How {
    const fn word(self) -> &'static str {
        match self {
            Self::Argument => "argument",
            Self::Stdin => "stdin",
            Self::Converse => "converse",
            Self::Plain => "plain",
            Self::Keep => "keep",
            Self::KeepOnceTold => "listened",
        }
    }
}

/// What a run is started with.
#[derive(Debug, Default)]
pub struct Contents<'a> {
    /// Files laid in its home, each a path below it and its content.
    pub home: Files,
    /// A folder of its home shown read-only, by its path below the home, and
    /// the files in it: what is there is what the host wrote, and nothing in
    /// the sandbox changes it or adds to it.
    pub fixed: Option<(&'a str, Files)>,
    /// What is shown in place of a folder of the project's, by its path below
    /// that folder; none, and the folder is shown empty.
    pub shown: Files,
    /// Whether it is given a keyring of its own. What that opens with is then
    /// the first line of the run's standard input
    /// ([`super::sign_in::ProgramSignIn::first_line`]).
    pub keyring: bool,
    /// The task's words.
    pub task: Option<&'a str>,
    /// The files a sign-in keeps, below its home.
    pub keep: &'a [String],
    /// What is run at a terminal of its own, with how many rows and columns:
    /// for a program that signs a person in as it would at theirs.
    pub terminal: Option<AtTerminal<'a>>,
    /// What it opens a page with, given the page's address
    /// ([`super::browser`]); empty for a run that opens none.
    pub browser: &'a [String],
}

/// A command run at a terminal of its own inside the sandbox, which passes on
/// what is typed and drawn there.
#[derive(Debug, Clone, Copy)]
pub struct AtTerminal<'a> {
    /// The command: its program, and what it is given.
    pub command: &'a [String],
    /// How many rows and columns the terminal has.
    pub size: (u16, u16),
}

/// The program that gives a command a terminal of its own, which every
/// distribution has: util-linux's.
pub const TERMINAL_PROGRAM: &str = "script";

/// What a run at a terminal of its own is started as, in place of the command
/// itself, which is in a file of the start folder.
pub fn at_terminal() -> Vec<String> {
    [
        "/usr/bin/script",
        "--quiet",
        "--return",
        "--flush",
        "--command",
        "exec sh /run/oath/program/terminal",
        "/dev/null",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// The folder one run is started from, removed when this is dropped: held
/// until the run's sandbox has ended.
#[derive(Debug)]
pub struct StartFolder {
    dir: super::OwnFolder,
    /// Where in the home its fixed folder is shown, if it has one.
    fixed: Option<String>,
}

/// Why a file is not laid.
const NOT_BELOW: &str = "a file of a program's home is named by a path below it";

/// Write each of `files` below `root`, private.
fn lay(root: &Path, files: &[(String, Vec<u8>)]) -> std::io::Result<()> {
    for (path, content) in files {
        if !below_home(path) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                NOT_BELOW,
            ));
        }
        let place = root.join(path);
        if let Some(parent) = place.parent() {
            private_directory(parent)?;
        }
        private_file(&place, content)?;
    }
    Ok(())
}

impl StartFolder {
    /// Write the folder for one run, private, within `within` or the system's
    /// temporary directory: the process's own runtime directory, which no
    /// sandbox mounts whole.
    ///
    /// # Errors
    ///
    /// Returns the I/O error that stopped it being written, and
    /// [`std::io::ErrorKind::InvalidInput`] for a file that is not below the
    /// home, or a task too long.
    pub fn write(within: Option<&Path>, contents: &Contents<'_>) -> std::io::Result<Self> {
        let refused = |why: &str| std::io::Error::new(std::io::ErrorKind::InvalidInput, why);
        let dir = super::OwnFolder::new(within, "oath-program-")?;
        let root = dir.path();
        for name in ["home", "shown", "empty"] {
            private_directory(&root.join(name))?;
        }
        private_file(&root.join("start"), STEP.as_bytes())?;
        private_file(&root.join("nothing"), b"")?;
        private_file(&root.join("users"), users().as_bytes())?;
        lay(&root.join("home"), &contents.home)?;
        lay(&root.join("shown"), &contents.shown)?;
        let fixed = match &contents.fixed {
            Some((place, files)) => {
                if !below_home(place) {
                    return Err(refused(NOT_BELOW));
                }
                private_directory(&root.join("fixed"))?;
                lay(&root.join("fixed"), files)?;
                Some((*place).to_owned())
            }
            None => None,
        };
        if contents.keyring {
            private_file(&root.join("bus.conf"), bus_configuration().as_bytes())?;
            private_directory(&root.join("services"))?;
            private_file(
                &root.join("services/org.freedesktop.secrets.service"),
                KEYRING_SERVICE.as_bytes(),
            )?;
        }
        if let Some(task) = contents.task {
            if task.len() > MAX_TASK_BYTES || task.contains('\0') {
                return Err(refused("a task's words are too long, or hold a NUL"));
            }
            private_file(&root.join("task"), task.as_bytes())?;
        }
        if !contents.keep.iter().all(|file| below_home(file)) {
            return Err(refused("a kept file is named by a path below the home"));
        }
        let keep: String = contents
            .keep
            .iter()
            .flat_map(|file| [file.as_str(), "\n"])
            .collect();
        private_file(&root.join("keep"), keep.as_bytes())?;
        if let Some(at) = contents.terminal {
            let words: Vec<String> = at
                .command
                .iter()
                .map(|word| oath_core::text::shell_word(word))
                .collect();
            let (rows, columns) = at.size;
            private_file(
                &root.join("terminal"),
                format!(
                    "stty rows {rows} cols {columns} 2>/dev/null\nexec {}\n",
                    words.join(" ")
                )
                .as_bytes(),
            )?;
        }
        if !contents.browser.is_empty() {
            let words: Vec<String> = contents
                .browser
                .iter()
                .map(|word| oath_core::text::shell_word(word))
                .collect();
            private_file(
                &root.join("browser"),
                format!("#!/bin/sh\nexec {} \"$@\"\n", words.join(" ")).as_bytes(),
            )?;
        }
        Ok(Self { dir, fixed })
    }

    /// Where it is on the host.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// The mounts that show it to the run, read-only: itself, its user table
    /// where the system's would be, and its fixed folder in the home.
    #[must_use]
    pub fn mounts(&self) -> Vec<ExtensionMount> {
        let mut out = vec![
            ExtensionMount::program_start(TARGET, self.dir.path()),
            ExtensionMount::program_start(USERS_TARGET, self.dir.path().join("users")),
        ];
        out.extend(self.fixed.as_ref().map(|place| {
            ExtensionMount::program_start(
                format!("{}/{place}", crate::sandbox::HOME_TARGET),
                self.dir.path().join("fixed"),
            )
        }));
        out
    }

    /// The mounts that keep what `hidden` names of the project at `view` from a
    /// program: its folder shown as [`Contents::shown`] has it, there or not,
    /// so nothing else in it is read and none is made; and each other that is
    /// there shown empty.
    ///
    /// # Errors
    ///
    /// Returns [`super::task::NotStarted::Linked`] for one that is a link.
    pub fn hiding(
        &self,
        view: &Path,
        hidden: &super::task::Hidden,
    ) -> Result<Vec<ExtensionMount>, super::task::NotStarted> {
        let found = |name: &String| match std::fs::symlink_metadata(view.join(name)) {
            Ok(found) if found.file_type().is_symlink() => {
                Err(super::task::NotStarted::Linked(name.clone()))
            }
            Ok(found) => Ok(Some(found)),
            Err(_) => Ok(None),
        };
        let over = |name: &str, with: &str| {
            ExtensionMount::program_start(
                crate::sandbox::workspace_path(name),
                self.dir.path().join(with),
            )
        };
        let mut out = Vec::new();
        if let Some(name) = &hidden.folder
            && found(name)?.is_some()
        {
            out.push(over(name, "shown"));
        }
        for name in &hidden.others {
            match found(name)? {
                Some(found) if found.is_dir() => out.push(over(name, "empty")),
                Some(_) => out.push(over(name, "nothing")),
                None => {}
            }
        }
        Ok(out)
    }
}

/// The command a sandbox runs: the step, told `how`, then `program` at its
/// place inside with `environment` and `arguments`. The task's words are never
/// in it, so a process's record holds none of them.
#[must_use]
pub fn command(
    how: How,
    environment: &[(&str, &str)],
    program: &str,
    arguments: &[String],
) -> CommandLine {
    let mut args = vec![format!("{TARGET}/start"), how.word().to_owned()];
    if !environment.is_empty() {
        args.push("/usr/bin/env".to_owned());
        args.extend(
            environment
                .iter()
                .map(|(name, value)| format!("{name}={value}")),
        );
    }
    args.push(program.to_owned());
    args.extend(arguments.iter().cloned());
    CommandLine {
        program: "/bin/sh".to_owned(),
        args,
    }
}

/// Which of [`KEYRING_PROGRAMS`] this host does not have, where a sandbox looks
/// for them.
#[must_use]
pub fn missing_keyring_programs() -> Vec<&'static str> {
    KEYRING_PROGRAMS
        .iter()
        .copied()
        .filter(|name| {
            !["/usr/local/bin", "/usr/bin", "/bin"]
                .iter()
                .any(|dir| PathBuf::from(dir).join(name).is_file())
        })
        .collect()
}

/// Whether this host has [`TERMINAL_PROGRAM`] where a sandbox looks for it.
#[must_use]
pub fn has_terminal_program() -> bool {
    Path::new("/usr/bin").join(TERMINAL_PROGRAM).is_file()
}

fn private_directory(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

fn private_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(content)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    // What a host that died left of its runs, a copy of a sign-in among it, is
    // removed whole by the next, and a live host's is not touched.
    #[test]
    fn what_a_dead_host_started_programs_from_is_removed_and_a_live_ones_is_not() {
        struct Table(Vec<(u32, u64)>);
        impl crate::sandbox::orphans::ProcessTable for Table {
            fn start_time(&self, pid: u32) -> Option<u64> {
                self.0
                    .iter()
                    .find(|(found, _)| *found == pid)
                    .map(|(_, start)| *start)
            }
        }
        let root = tempfile::tempdir().unwrap();
        for name in ["41-900", "42-1000", "42-7", "kept"] {
            let run = root.path().join(name).join("oath-program-x/home");
            std::fs::create_dir_all(&run).unwrap();
            std::fs::write(run.join("login.keyring"), "x").unwrap();
        }
        let sweep = remove_dead_hosts(root.path(), &Table(vec![(42, 1000)]));
        assert!(sweep.failures.is_empty(), "{:?}", sweep.failures);
        let left: std::collections::BTreeSet<_> = std::fs::read_dir(root.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(
            left.iter().map(String::as_str).collect::<Vec<_>>(),
            ["42-1000", "kept"]
        );
    }

    #[test]
    fn a_runs_folder_is_the_persons_alone_and_goes_with_it() {
        let folder = StartFolder::write(
            None,
            &Contents {
                home: vec![("a/b/c.json".into(), b"{}".to_vec())],
                fixed: Some((".a/config", vec![("hooks.json".into(), b"{}".to_vec())])),
                shown: vec![("rules/a.md".into(), b"a".to_vec())],
                keyring: true,
                task: Some("fix it"),
                keep: &["a/b/c.json".to_owned()],
                ..Contents::default()
            },
        )
        .unwrap();
        let root = folder.path().to_path_buf();
        assert_eq!(mode(&root), 0o700);
        for file in [
            "task",
            "home/a/b/c.json",
            "fixed/hooks.json",
            "shown/rules/a.md",
            "start",
        ] {
            assert_eq!(mode(&root.join(file)), 0o600, "{file}");
        }
        assert_eq!(mode(&root.join("home/a")), 0o700);
        assert_eq!(
            std::fs::read_to_string(root.join("keep")).unwrap(),
            "a/b/c.json\n"
        );
        assert!(
            folder
                .mounts()
                .iter()
                .any(|m| m.target() == format!("{}/.a/config", crate::sandbox::HOME_TARGET))
        );
        drop(folder);
        assert!(!root.exists());
    }

    #[test]
    fn a_program_with_no_keyring_is_given_no_bus() {
        let folder = StartFolder::write(None, &Contents::default()).unwrap();
        for file in ["bus.conf", "fixed", "services", "task"] {
            assert!(!folder.path().join(file).exists(), "{file}");
        }
    }

    #[test]
    fn a_file_is_laid_only_below_the_home() {
        for path in [
            "",
            "/etc/passwd",
            "../x",
            "a/../../x",
            "a//b",
            "./a",
            "a\nb",
        ] {
            let contents = Contents {
                home: vec![(path.into(), Vec::new())],
                ..Contents::default()
            };
            assert!(StartFolder::write(None, &contents).is_err(), "{path:?}");
            let contents = Contents {
                fixed: Some((path, Vec::new())),
                ..Contents::default()
            };
            assert!(StartFolder::write(None, &contents).is_err(), "{path:?}");
            let kept = [path.to_owned()];
            let contents = Contents {
                keep: &kept,
                ..Contents::default()
            };
            assert!(StartFolder::write(None, &contents).is_err(), "{path:?}");
        }
    }

    #[test]
    fn a_task_past_its_bound_is_refused_and_no_command_line_holds_one() {
        let long = "x".repeat(MAX_TASK_BYTES + 1);
        for task in [long.as_str(), "a\0b"] {
            let contents = Contents {
                task: Some(task),
                ..Contents::default()
            };
            assert!(StartFolder::write(None, &contents).is_err());
        }
        let command = command(
            How::Argument,
            &[("A", "b")],
            "/opt/oath/program/agy",
            &["-p".into()],
        );
        assert_eq!(command.program, "/bin/sh");
        assert_eq!(
            command.args,
            [
                "/run/oath/program/start",
                "argument",
                "/usr/bin/env",
                "A=b",
                "/opt/oath/program/agy",
                "-p"
            ]
        );
    }

    #[test]
    fn a_projects_folder_of_hooks_and_its_files_are_hidden_where_they_are_and_no_link_is() {
        let view = tempfile::tempdir().unwrap();
        std::fs::write(view.path().join("AGENTS.md"), "do this").unwrap();
        std::fs::create_dir(view.path().join(".agents")).unwrap();
        let folder = StartFolder::write(None, &Contents::default()).unwrap();
        let hidden = crate::program_agent::task::Hidden {
            folder: Some(".agents".into()),
            others: ["AGENTS.md", "GEMINI.md", ".own"].map(Into::into).into(),
        };
        let targets = |mounts: &[ExtensionMount]| -> Vec<String> {
            mounts.iter().map(|m| m.target().to_owned()).collect()
        };
        assert_eq!(
            targets(&folder.hiding(view.path(), &hidden).unwrap()),
            ["/workspace/.agents", "/workspace/AGENTS.md"]
        );
        // A link could be replaced under what is laid over it.
        std::os::unix::fs::symlink("elsewhere", view.path().join(".own")).unwrap();
        let refused = folder.hiding(view.path(), &hidden).unwrap_err();
        assert!(refused.to_string().contains("`.own`"), "{refused}");
    }

    #[test]
    fn the_step_names_the_places_this_module_does() {
        assert!(STEP.contains(&format!("from={TARGET}\n")));
        assert!(STEP.contains(&format!("unix:path={RUN}/bus\n")));
        assert!(STEP.contains(&format!(">{RUN}/opens;")));
        assert!(KEYRING_SERVICE.contains(&format!("<{RUN}/opens")));
    }

    // What opens the keyring is in nothing the host writes for a run: a
    // program that reads files for a model could read it there.
    #[test]
    fn what_a_keyring_opens_with_is_never_a_file() {
        let folder = StartFolder::write(
            None,
            &Contents {
                keyring: true,
                ..Contents::default()
            },
        )
        .unwrap();
        let mut names: Vec<String> = std::fs::read_dir(folder.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "bus.conf", "empty", "home", "keep", "nothing", "services", "shown", "start",
                "users"
            ]
        );
        assert!(STEP.contains("unset opens"));
    }
}
