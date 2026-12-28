//! Another vendor's agent program, run in a sandbox and given a whole task
//! ([`oath_core::program_agent`]).
//!
//! * [`known`]: the programs this host knows how to run: where each is, what
//!   it is started with, which hosts it needs, and which files its sign-in is.
//! * [`worker`]: what a known program is while it works here: the agent file it
//!   is started as, with the only tools it has, and the words it is shown.
//! * [`start`]: the folder a run is started from, read-only in its sandbox at
//!   [`start::TARGET`], and the step in it that lays the sign-in and the
//!   settings in the sandbox's private home, starts a keyring of the program's
//!   own there, and becomes the program.
//! * [`sign_in`]: the person's sign-in through the program itself, in a
//!   sandbox, and the copy of it this host keeps.
//! * [`task`]: one task given to it: what it is told, and what its sandbox is
//!   started with.
//! * [`tools_link`]: what it starts to reach this host's tools.
//! * [`kept`]: where its conversation is kept, so its task can be taken up again,
//!   and the files it makes for its person.
//! * [`plan`]: what is left of the plan it runs on, as it says.
//! * [`ceiling`]: the most a task given to it may have this host do.
//! * [`answer`]: what a program that holds no conversation said when it ended,
//!   which is not taken at its word.
//!
//! # A sign-in inside its sandbox
//!
//! Every other credential this host holds stays outside a sandbox, used for a
//! process and never shown to it. A program like these signs in as itself to
//! its vendor and needs its own sign-in wherever it runs, and its vendor lets
//! no other program use it. So its sign-in, and nothing else of the person's,
//! is in the sandbox with it, and nothing there runs a command: the program is
//! given no tool that could, what a project or its person set it up to start
//! is not shown to it, and the commands it needs are run by the host in a
//! sandbox of their own. What bounds the loss of the sign-in besides is that
//! it is the only one there, that what opens it is in no file, and that the
//! sandbox reaches the program's own hosts alone.
//!
//! # What a run writes
//!
//! The home a run writes to is the private one every sandbox has, which ends
//! with it, and what tells the program what to be is read-only there. So a run
//! that was talked into planting instructions, hooks or settings for the next
//! has nowhere to put them, and the kept sign-in is the one the person made.
//! What is kept of a run is its conversation, a file named here, and for its
//! own task alone.

pub mod answer;
pub mod browser;
pub mod ceiling;
pub mod kept;
pub mod known;
pub mod plan;
pub mod sign_in;
pub mod start;
pub mod task;
pub mod tools_link;
pub mod worker;

/// A folder of the host's own for one run, the person's alone, that a program
/// may have written in. Dropped, it is removed whole, whatever modes the
/// program left in it: it may hold a copy of a sign-in.
#[derive(Debug)]
pub(crate) struct OwnFolder(tempfile::TempDir);

impl OwnFolder {
    /// A new one named from `prefix`, below `within` or the system's temporary
    /// directory.
    pub(crate) fn new(within: Option<&std::path::Path>, prefix: &str) -> std::io::Result<Self> {
        use std::os::unix::fs::PermissionsExt as _;
        let mut builder = tempfile::Builder::new();
        builder
            .prefix(prefix)
            .permissions(std::fs::Permissions::from_mode(0o700));
        match within {
            Some(within) => builder.tempdir_in(within),
            None => builder.tempdir(),
        }
        .map(Self)
    }

    pub(crate) fn path(&self) -> &std::path::Path {
        self.0.path()
    }
}

impl Drop for OwnFolder {
    fn drop(&mut self) {
        if let Err(error) = crate::isolation::remove_whole(self.0.path()) {
            tracing::warn!(%error, "what a run of an agent program used could not be removed");
        }
    }
}
