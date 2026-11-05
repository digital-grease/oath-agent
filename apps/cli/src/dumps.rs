//! No copy of this process's memory, at its very start.
//!
//! The host holds API keys, refresh tokens, values a person revealed and
//! the egress authority's key. A crash would otherwise leave all of them in
//! a core file, or hand them to the system's coredump service, which on a
//! systemd machine records the crashed process's environment in the
//! journal even when its core bound is 0, and lists the crash for
//! `coredumpctl`. So `main` first sets the core bound to 0, soft and hard,
//! and makes the process non-dumpable (`PR_SET_DUMPABLE` 0): the kernel then
//! dumps nothing and hands nothing to the service, and no other process of
//! the user can trace it or read its `/proc` entries' descriptors, memory
//! or environment.
//!
//! A non-dumpable host's `/proc/<pid>/fd` is closed to its own children, so
//! a sandbox's launch no longer opens the syscall filter's program and a
//! process's secrets there: the host maps them onto the launcher's
//! descriptors 3 and 4 (`oath_execution::sandbox::bubblewrap`).
//!
//! Every subcommand runs it, the steps a sandbox runs inside included: the
//! egress forwarder is then out of its command's reach for tracing, and the
//! Landlock step's command, which it becomes by `execve`, is dumpable again
//! as any program it runs is, under the sandbox's own core bound of 0.

/// Set the core bound to 0 and make the process non-dumpable, or say why
/// not: a process that cannot is refused its start, since it would hold
/// what it holds where a crash can copy it.
pub(crate) fn forbid() -> Result<(), String> {
    use rustix::process::{DumpableBehavior, Resource, Rlimit};
    rustix::process::setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(|e| format!("its core dump bound could not be set to 0: {e}"))?;
    rustix::process::set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .map_err(|e| format!("it could not be made non-dumpable: {e}"))
}
