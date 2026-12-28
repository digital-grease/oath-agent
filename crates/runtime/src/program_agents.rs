//! Agent programs: another vendor's agent program, run here in a sandbox and
//! given a whole task ([`oath_core::program_agent`]).

use oath_core::program_agent::{ProgramAgentConfig, ProgramKind};
use oath_execution::program_agent::known;

/// The folder of the state directory each program's sign-in has its record in.
pub const SIGN_INS_DIRECTORY: &str =
    oath_execution::program_agent::sign_in::PROGRAM_SIGN_INS.directory;

/// The folder of the data directory each task's conversation is kept in, for
/// its own task to be taken up again.
pub const TASKS_DIRECTORY: &str = crate::session::PROGRAM_TASKS;

/// What a program is called, as a person reads it: a known program's own name,
/// or the command its person gives for any other.
#[must_use]
pub fn called(config: &ProgramAgentConfig) -> String {
    match known::known(config.program) {
        Some(known) => known.label.to_owned(),
        None => config.command.join(" "),
    }
}

/// Whether a program's own sign-in is inside its sandbox with it: a known
/// program's always, since it signs in as itself; never any other's, which this
/// host keeps none for.
#[must_use]
pub const fn holds_sign_in(config: &ProgramAgentConfig) -> bool {
    matches!(config.program, ProgramKind::Antigravity)
}

/// Whether the commands it asks for are run by this host apart from it, in a
/// sandbox with no sign-in: a known program's always, whose own shell is taken
/// from it; never any other's, which runs its commands itself.
#[must_use]
pub const fn commands_apart(config: &ProgramAgentConfig) -> bool {
    holds_sign_in(config)
}

/// Every host a program's sandbox may reach as it works, `host:port`, in
/// order. A host this build cannot read is refused with its configuration, so
/// none is left out here.
#[must_use]
pub fn reaches(config: &ProgramAgentConfig) -> Vec<String> {
    known::destinations(config, false)
        .unwrap_or_default()
        .iter()
        .map(ToString::to_string)
        .collect()
}
