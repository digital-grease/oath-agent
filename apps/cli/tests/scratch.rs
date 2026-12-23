//! What a test leaves behind: nothing.
//!
//! A test's temporary directory can come to hold a tree the host made
//! read-only, an explorer's `SNAPSHOT_RO` view among them, or a directory a
//! sandboxed process made unreadable; removing the directory cannot enter
//! either, and `tempfile` says nothing when its removal fails, so the tree
//! outlives the test. [`Scratch`] makes every directory under it writable
//! again before it is removed, through the host's own handle walk
//! (`oath_execution::isolation::make_removable`, through
//! `oath_runtime::make_removable`), which follows no link out
//! of it, and says on standard error what it could not remove.
//!
//! A test that starts a daemon or a host as a process of its own holds it
//! in a [`Started`], which ends it and waits for it when dropped, so a
//! failed assertion leaves nothing running.
//!
//! One file, shared by each of this crate's test binaries.

// Shared by test binaries that each use part of it.
#![allow(
    dead_code,
    reason = "each test binary uses a different part of this module"
)]

use std::path::Path;
use std::process::{Child, Output};
use std::time::{Duration, Instant};

/// The installed executable, as every test runs it: its floor of free
/// space read as ample (`oath_runtime::disk::AMPLE_FOR_TESTS_VARIABLE`, which
/// only a build with the `test-disk-floor` feature reads, as this crate's
/// tests build it), so whether a test's turns run does not depend on how
/// full the machine's temporary filesystem is. The floor itself is tested
/// in-process, in `oath-runtime`'s `disk_floor`, with stand-ins for the free
/// space.
///
/// Its commands run in process, as `--in-process` makes them, unless they
/// name a daemon with `--socket` or `--daemon`
/// (`oath_runtime::IN_PROCESS_FOR_TESTS_VARIABLE`, read by a build with the
/// `test-in-process` feature alone): a test that is not about which host a
/// command uses starts no daemon. A test of that removes the variable
/// ([`oath_routed`]).
///
/// A person's directories are never its: each variable of
/// [`PERSONS_DIRECTORIES`] names a directory under [`ABSENT`], which does
/// not exist and which no process of the tests' can make. A command reads
/// what a machine never configured holds there, and one that writes fails
/// naming the variable its test must set, rather than reading or writing
/// the person's configuration, data, state, build cache or daemon socket.
/// A test that names its own directory sets the variable after this, and
/// its value is the one the command gets. Before this, a command that named
/// none read the person's own configuration, and a host's answer to a test
/// changed once the person had set one up (found 2026-11-12 by
/// `daemon_client`, after a first `oath setup`).
///
/// The session bus is kept: a host's sandboxes get their cgroup from the
/// user's systemd manager over it, and with it removed every sandbox would
/// be refused. The keyring on that bus answers only for a credential the
/// person's configuration binds, which a command here never reads, and for
/// a command that stores a key or a sign-in's tokens, whose tests remove the
/// bus or hold their keyring in memory.
pub(crate) fn oath_command() -> std::process::Command {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_oath"));
    let absent = absent();
    for variable in PERSONS_DIRECTORIES {
        command.env(variable, absent.join(variable));
    }
    command.env(oath_runtime::disk::AMPLE_FOR_TESTS_VARIABLE, "1");
    command.env(oath_runtime::IN_PROCESS_FOR_TESTS_VARIABLE, "1");
    // A session is recorded with no deployment declared, so a test that is not
    // about a first run needs no `models.toml`; a test of the refusal removes
    // it.
    command.env(
        oath_runtime::first_run::UNCONFIGURED_FOR_TESTS_VARIABLE,
        "1",
    );
    // A daemon's log under its data directory where the test sets no
    // `XDG_STATE_HOME`, never the machine's state directory.
    command.env(oath_runtime::LOG_IN_DATA_FOR_TESTS_VARIABLE, "1");
    command
}

/// The variables naming a person's directories, each set by
/// [`oath_command`] to a directory under [`ABSENT`]: the configuration,
/// data, state, build cache and runtime directories, the last holding the
/// daemon's socket and every host's network gateways.
pub(crate) const PERSONS_DIRECTORIES: [&str; 5] = [
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
];

/// Where [`oath_command`]'s person's directories are: under `/nonexistent`,
/// which by convention no system has, and which only the superuser could
/// make, since `/` is the superuser's to write. Each directory is named for
/// its variable, so a write that fails there says which variable its test
/// must set.
pub(crate) const ABSENT: &str = "/nonexistent/oath-tests";

/// [`ABSENT`], once checked to be what it promises: nothing under it, and
/// nothing able to make it.
///
/// # Panics
///
/// Where `/nonexistent` exists, or the tests run as the superuser: a
/// command could then find or leave something there, shared by every test.
fn absent() -> &'static Path {
    static CHECKED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    CHECKED.get_or_init(|| {
        let parent = Path::new(ABSENT).parent().expect("a parent");
        assert!(
            !parent.exists(),
            "{} exists, so the directories every test's command is given are not absent; \
             remove it",
            parent.display()
        );
        assert!(
            !rustix::process::geteuid().is_root(),
            "the tests run as the superuser, who could make {ABSENT}; run them as a user"
        );
    });
    Path::new(ABSENT)
}

/// [`oath_command`], its commands routed as a person's are: through a
/// serving daemon, one started where a command needs one and finds none.
pub(crate) fn oath_routed() -> std::process::Command {
    let mut command = oath_command();
    command.env_remove(oath_runtime::IN_PROCESS_FOR_TESTS_VARIABLE);
    command
}

/// A temporary directory, removed whole when dropped, read-only trees
/// under it included.
#[derive(Debug)]
pub(crate) struct Scratch(Option<tempfile::TempDir>);

impl Scratch {
    pub(crate) fn new() -> Self {
        Self(Some(tempfile::tempdir().expect("a temporary directory")))
    }

    pub(crate) fn path(&self) -> &Path {
        self.0.as_ref().expect("held until dropped").path()
    }
}

impl Default for Scratch {
    fn default() -> Self {
        Self::new()
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        self.path()
    }
}

/// A [`Scratch`] in the system's temporary directory, as
/// `tempfile::tempdir` makes one: what every fixture of this binary makes
/// its directory with.
///
/// # Errors
///
/// When the directory cannot be made.
pub(crate) fn tempdir() -> std::io::Result<Scratch> {
    tempfile::tempdir().map(|dir| Scratch(Some(dir)))
}

/// A [`Scratch`] in `dir`, as `tempfile::tempdir_in` makes one.
///
/// # Errors
///
/// When the directory cannot be made.
pub(crate) fn tempdir_in(dir: impl AsRef<Path>) -> std::io::Result<Scratch> {
    tempfile::tempdir_in(dir).map(|made| Scratch(Some(made)))
}

impl Drop for Scratch {
    fn drop(&mut self) {
        use std::io::Write as _;
        let Some(dir) = self.0.take() else { return };
        let path = dir.path().to_owned();
        if let Err(error) = oath_runtime::make_removable(&path) {
            let _ = writeln!(
                std::io::stderr(),
                "{} could not be made writable to remove: {error}",
                path.display()
            );
        }
        if let Err(error) = dir.close() {
            let _ = writeln!(
                std::io::stderr(),
                "{} was not removed whole: {error}",
                path.display()
            );
        }
    }
}

/// A process the test started, ended with `SIGTERM` and waited for when
/// dropped, killed if it has not ended within thirty seconds.
#[derive(Debug)]
pub(crate) struct Started(Option<Child>);

impl Started {
    pub(crate) const fn new(child: Child) -> Self {
        Self(Some(child))
    }

    pub(crate) fn id(&self) -> u32 {
        self.0.as_ref().map_or(0, Child::id)
    }

    pub(crate) fn child(&mut self) -> &mut Child {
        self.0.as_mut().expect("held until dropped")
    }

    /// The process, no longer ended on drop: the test waits for it itself.
    pub(crate) fn into_child(mut self) -> Child {
        self.0.take().expect("held until dropped")
    }

    /// Wait for the process to end by itself, and what it printed.
    pub(crate) fn wait_with_output(self) -> Output {
        self.into_child()
            .wait_with_output()
            .expect("wait for the process")
    }
}

impl Drop for Started {
    fn drop(&mut self) {
        let Some(mut child) = self.0.take() else {
            return;
        };
        // One the test already waited for is never signalled: its number
        // may be another process's by now.
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        if let Ok(pid) = i32::try_from(child.id())
            && let Some(pid) = rustix::process::Pid::from_raw(pid)
        {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        while child.try_wait().ok().flatten().is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = child.wait();
    }
}
