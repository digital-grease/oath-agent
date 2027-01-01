//! Covers that stay: what a sandbox hides or holds read-only, laid again when it falls.
//!
//! A cover is a mount over one path of a folder a sandbox is shown. The kernel takes a mount off when
//! what it lies on is replaced or removed from outside, as most programs save and `git switch`
//! does, and from then on the sandbox reaches what was put there. So the host watches, pauses the
//! whole sandbox as a cover falls, lays what is missing, looks from inside that every path is
//! covered, and only then lets it go on.
//!
//! # The step
//!
//! What lays them ([`run`]) enters the sandbox's user and mount namespaces, which takes a process of
//! one thread, so it is a run of the installed binary's own ([`SUBCOMMAND`]), started outside the
//! sandbox and ended in milliseconds. It is told what to look at on its standard input and answers
//! on its standard output. It reads no file's contents.
//!
//! The table of mounts is not what it goes by: that can list a cover that hides nothing, one laid
//! beneath another, or one whose file was moved into a folder that is a mount of its own. It looks
//! each path up as the sandbox would, and compares what it reaches. So does the host, from outside,
//! through the sandbox's own root, and starts the step only where something is to be laid.

mod holders;
pub mod judge;
mod names;
pub mod plan;
mod reins;
mod shown;
pub(crate) mod told;
pub mod watch;

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, StatVfsMountFlags};
use rustix::mount::{MountFlags, MoveMountFlags, OpenTreeFlags};
use serde::{Deserialize, Serialize};

/// The installed binary's hidden subcommand that runs the step.
pub const SUBCOMMAND: &str = "__covers";

/// Where the folder of what covers are made of is shown inside a sandbox, read-only.
pub const TARGET: &str = "/run/oath/covers";

/// The empty file in it, over a secret file, a socket or a FIFO.
pub const EMPTY: &str = "empty";

/// The empty folder in it, over a secret folder.
pub const EMPTY_FOLDER: &str = "empty-folder";

/// The name in it of a repository's configuration without its credential: by what the copy says, so
/// that one made at a launch and one made since are the same.
#[must_use]
pub fn copy_name(copy: &str) -> String {
    let digest = oath_store::artifact::content_digest(copy.as_bytes()).to_string();
    format!("copy-{}", digest.rsplit(':').next().unwrap_or_default())
}

/// The name in it of the `nth` file or folder of an extension's shown over a path of a folder.
#[must_use]
pub fn shown_name(nth: usize) -> String {
    format!("shown-{nth}")
}

/// What runs the step on this host, a program and what it is given.
static STEP: std::sync::OnceLock<Vec<std::ffi::OsString>> = std::sync::OnceLock::new();

/// Say what runs the step ([`run`]) on this host, for as long as this process lives. A host that
/// never does has nothing to lay a cover again with, and ends a sandbox as soon as one falls.
pub fn laid_by(program: impl Into<std::ffi::OsString>) {
    let _ = STEP.set(vec![program.into(), SUBCOMMAND.into()]);
}

/// This process's own executable, by the name that holds whatever its path names by now: what runs
/// the step of an installed host.
pub const OWN_EXECUTABLE: &str = "/proc/self/exe";

fn step_of_this_host() -> Vec<std::ffi::OsString> {
    STEP.get().cloned().unwrap_or_default()
}

/// What the step is told on its standard input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Order {
    /// The sandbox's init, as the host numbers it.
    pub init: u32,
    /// Each path to be covered, an outer one before what lies in it.
    pub places: Vec<Place>,
}

/// One path to be covered, and with what.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    /// Where, inside the sandbox.
    pub target: String,
    /// What lies over it.
    pub with: With,
}

/// What a cover is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum With {
    /// What the folder of covers holds under this name.
    Held(String),
    /// What stands there itself, read-only.
    Itself,
}

/// What the step answers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    /// Which of the places it laid a cover over, by their order.
    pub laid: Vec<usize>,
    /// Which were not there.
    pub absent: Vec<usize>,
    /// Which are reached all the same, looked at once every one was laid: replaced again meanwhile,
    /// or beneath another.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reached: Vec<usize>,
    /// Why one could not be laid, those before it laid all the same.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed: Option<String>,
}

/// Which file a path reaches: its device and inode.
type Reached = (u64, u64);

/// Run the step. `owner` gives the user namespace a mount namespace belongs to
/// (`NS_GET_USERNS`), which takes a call this crate forbids itself. Returns the status to end with.
#[must_use]
pub fn run(owner: impl FnOnce(BorrowedFd<'_>) -> std::io::Result<OwnedFd>) -> i32 {
    use std::io::{Read as _, Write as _};
    // A host that dies takes its step with it.
    let _ = rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL));
    let mut text = String::new();
    let answer = match std::io::stdin().read_to_string(&mut text) {
        Ok(_) => match serde_json::from_str::<Order>(&text) {
            Ok(order) => {
                // What was laid before one could not be is laid.
                let mut answer = Answer::default();
                answer.failed = lay(&order, owner, &mut answer).err();
                answer
            }
            Err(why) => failed(&why),
        },
        Err(why) => failed(&why),
    };
    let ok = answer.failed.is_none();
    let written = serde_json::to_string(&answer)
        .map_err(std::io::Error::other)
        .and_then(|answer| std::io::stdout().write_all(answer.as_bytes()));
    i32::from(!ok || written.is_err())
}

fn failed(why: &dyn std::fmt::Display) -> Answer {
    Answer {
        failed: Some(why.to_string()),
        ..Answer::default()
    }
}

fn lay(
    order: &Order,
    owner: impl FnOnce(BorrowedFd<'_>) -> std::io::Result<OwnedFd>,
    answer: &mut Answer,
) -> Result<(), String> {
    use rustix::thread::{LinkNameSpaceType, move_into_link_name_space};
    let said = |what: &str| {
        let what = what.to_owned();
        move |errno: rustix::io::Errno| format!("{what}: {}", std::io::Error::from(errno))
    };
    let mounts = rustix::fs::open(
        format!("/proc/{}/ns/mnt", order.init),
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(said("the sandbox's mounts"))?;
    let users = owner(mounts.as_fd()).map_err(|e| format!("the sandbox's owner: {e}"))?;
    move_into_link_name_space(users.as_fd(), Some(LinkNameSpaceType::User))
        .map_err(said("entering the sandbox"))?;
    move_into_link_name_space(mounts.as_fd(), Some(LinkNameSpaceType::Mount))
        .map_err(said("entering the sandbox's mounts"))?;

    let view = View::here().map_err(said("the sandbox's root"))?;
    for (index, place) in order.places.iter().enumerate() {
        let said =
            |errno: rustix::io::Errno| format!("{}: {}", place.target, std::io::Error::from(errno));
        let mut tried = 0;
        loop {
            let Some(at) = view.reach(&place.target)? else {
                answer.absent.push(index);
                break;
            };
            if view.covered(place, &at)? {
                break;
            }
            match cover(place, &at) {
                Ok(()) => {
                    answer.laid.push(index);
                    break;
                }
                Err(errno) => {
                    // Replaced between its being reached and its being covered, it is reached anew.
                    let there = view.reach(&place.target)?;
                    let same = there.is_some_and(
                        |there| matches!((reached(&there), reached(&at)), (Ok(a), Ok(b)) if a == b),
                    );
                    tried += 1;
                    if same || tried > 10 {
                        return Err(said(errno));
                    }
                }
            }
        }
    }
    // Looked at again once all are laid, since one may lie over another.
    for (index, place) in order.places.iter().enumerate() {
        if !view.stands(place)? {
            answer.reached.push(index);
        }
    }
    Ok(())
}

/// A sandbox's files as its processes reach them: from inside, or through its init from outside,
/// which crosses each mount as they do.
struct View {
    root: OwnedFd,
}

impl View {
    /// From inside.
    fn here() -> rustix::io::Result<Self> {
        Self::at("/")
    }

    /// From outside, of the sandbox whose init is `init`.
    fn of(init: u32) -> rustix::io::Result<Self> {
        Self::at(&format!("/proc/{init}/root"))
    }

    fn at(root: &str) -> rustix::io::Result<Self> {
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let root = rustix::fs::open(root, flags, Mode::empty())?;
        Ok(Self { root })
    }

    /// What is reached at `target`, through no link; `None` where there is nothing.
    fn reach(&self, target: &str) -> Result<Option<OwnedFd>, String> {
        let opened = rustix::fs::openat2(
            &self.root,
            target.trim_start_matches('/'),
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        );
        match opened {
            Ok(at) => Ok(Some(at)),
            Err(rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR) => Ok(None),
            Err(errno) => Err(format!("{target}: {}", std::io::Error::from(errno))),
        }
    }

    /// Whether what is reached at `place`, `at`, is its cover.
    fn covered(&self, place: &Place, at: &OwnedFd) -> Result<bool, String> {
        let said =
            |errno: rustix::io::Errno| format!("{}: {}", place.target, std::io::Error::from(errno));
        match &place.with {
            With::Held(name) => {
                let source = self
                    .reach(&held(name))?
                    .ok_or_else(|| format!("no cover {name}"))?;
                Ok(reached(at).map_err(said)? == reached(&source).map_err(said)?)
            }
            With::Itself => Ok(rustix::fs::fstatvfs(at)
                .map_err(said)?
                .f_flag
                .contains(StatVfsMountFlags::RDONLY)),
        }
    }

    /// Whether nothing is reached at `place` but its cover, as the step ends.
    fn stands(&self, place: &Place) -> Result<bool, String> {
        self.reach(&place.target)?
            .map_or(Ok(true), |at| self.covered(place, &at))
    }
}

fn reached(at: impl AsFd) -> rustix::io::Result<Reached> {
    Ok(identity(&rustix::fs::fstat(at)?))
}

/// Which file a link of `/proc`'s leads to.
fn reached_through(link: &Path) -> rustix::io::Result<Reached> {
    Ok(identity(&rustix::fs::stat(link)?))
}

#[allow(clippy::useless_conversion)]
fn identity(stat: &rustix::fs::Stat) -> Reached {
    (u64::from(stat.st_dev), u64::from(stat.st_ino))
}

/// How many names a file has.
#[allow(clippy::useless_conversion)]
fn names_it_has(stat: &rustix::fs::Stat) -> u64 {
    u64::from(stat.st_nlink)
}

fn held(name: &str) -> String {
    format!("{TARGET}/{name}")
}

/// Lay `place`'s cover over what stands at `at`.
fn cover(place: &Place, at: &OwnedFd) -> rustix::io::Result<()> {
    let onto = |cover: &OwnedFd| {
        rustix::mount::move_mount(
            cover,
            "",
            at,
            "",
            MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
        )
    };
    let clone = OpenTreeFlags::OPEN_TREE_CLONE | OpenTreeFlags::OPEN_TREE_CLOEXEC;
    match &place.with {
        // A copy of a mount that is read-only is.
        With::Held(name) => onto(&rustix::mount::open_tree(CWD, held(name), clone)?),
        With::Itself => {
            onto(&rustix::mount::open_tree(
                at,
                "",
                clone | OpenTreeFlags::AT_EMPTY_PATH,
            )?)?;
            // What the mount beneath forbids stays forbidden, which the kernel asks for.
            let has = rustix::fs::statvfs(Path::new(&place.target))?.f_flag;
            let mut flags = MountFlags::RDONLY | MountFlags::BIND;
            for (here, flag) in [
                (StatVfsMountFlags::NOSUID, MountFlags::NOSUID),
                (StatVfsMountFlags::NODEV, MountFlags::NODEV),
                (StatVfsMountFlags::NOEXEC, MountFlags::NOEXEC),
                (StatVfsMountFlags::NOATIME, MountFlags::NOATIME),
                (StatVfsMountFlags::NODIRATIME, MountFlags::NODIRATIME),
                (StatVfsMountFlags::RELATIME, MountFlags::RELATIME),
            ] {
                if has.contains(here) {
                    flags |= flag;
                }
            }
            rustix::mount::mount_remount(Path::new(&place.target), flags, "")
        }
    }
}
