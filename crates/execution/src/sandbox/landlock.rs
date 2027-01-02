//! Landlock's restriction on connecting to a named Unix socket.
//!
//! A socket or a FIFO in a workspace when a sandbox launches is masked by
//! the launch walk ([`crate::protected::launch_walk`], `CHANNEL_MASK`). One
//! a program outside the sandbox makes in the folder afterwards, while a
//! long-running process is up, can be refused only by the kernel: Landlock's
//! `LANDLOCK_ACCESS_FS_RESOLVE_UNIX`, which refuses `connect(2)`, and
//! `sendmsg(2)` with an address, to a pathname socket whose server was made
//! outside the restricted domain, a socket made inside it staying reachable.
//! The kernel's uapi header (`linux/landlock.h`) says the right "is available
//! since the ninth version of the Landlock ABI", and that version is Linux
//! 7.1's ([`SOCKET_RESTRICTION_ABI`]).
//!
//! # Where it is applied
//!
//! Inside the sandbox, by a step of its own between `prlimit` and the
//! command (`crate::sandbox::bubblewrap`'s wrapper). Not before bubblewrap:
//! a Landlock domain that handles any filesystem right refuses `mount(2)`,
//! which bubblewrap needs to build the sandbox. Not in a `pre_exec` hook,
//! which needs `unsafe` code, which this crate forbids. The step is the
//! installed binary's hidden subcommand, `oath __landlock`
//! ([`Step::installed`]), bound read-only at [`TARGET`] as the egress forwarder
//! is (one installed executable), and [`run`] its body, so a test can run it
//! from an executable of its own. It runs under the sandbox's syscall filter,
//! in its cgroup and under its rlimits, as `landlock_restrict_self(2)` needs:
//! bubblewrap has set `no_new_privs` for the filter. A step that cannot
//! restrict ends the launch with the trampoline's refusal status before the
//! command runs, so a preflight refuses the spec rather than run it
//! unrestricted.
//!
//! The restriction is handled for the sandbox's whole view,
//! not the workspace's tree alone: Landlock's rules only allow, so a
//! workspace mounted beneath `/` cannot be refused while `/` is allowed,
//! and nothing else a sandbox is shown is a channel a host program made,
//! but for the egress gateway's socket and the host's tools', which a sandbox
//! that has either is allowed by a rule of its own
//! ([`crate::egress::SOCKET_TARGET`],
//! [`crate::program_agent::tools_link::SOCKET_TARGET`]). A delegated worker's
//! commands are allowed the `/tmp` they share, where only they make one. A socket
//! the sandbox made, in the workspace or its private `/tmp`, is reached as
//! before.
//!
//! Any restriction of a filesystem right also refuses to move or link a file
//! from one folder to another, handled or not (`LANDLOCK_ACCESS_FS_REFER`),
//! with `EXDEV`, as between two disks. A compiler moves what it makes so, and
//! takes that for a failure, so a rule at `/` allows it: what a sandbox may
//! write is for its mounts to say. The kernel still refuses a move that would
//! give a file a right it had not where it was.
//!
//! # The probe
//!
//! The host asks the kernel once, at its start ([`probe`]): a ruleset
//! handling the right, required whole, is made and dropped, restricting
//! nothing. A kernel that cannot make it records `UNAVAILABLE` in every
//! spec, and `oath doctor` says so (`socket_restriction_unavailable`), the
//! residual.

use std::ffi::OsString;

/// The first Landlock ABI offering the restriction on connecting to a
/// pathname Unix socket, `LANDLOCK_ACCESS_FS_RESOLVE_UNIX`: the ninth,
/// Linux 7.1's, as the kernel's `linux/landlock.h` and the `landlock`
/// crate's `ABI::V9` record it.
pub const SOCKET_RESTRICTION_ABI: u32 = 9;

/// The installed binary's hidden subcommand that runs the step.
pub const SUBCOMMAND: &str = "__landlock";

/// Where the step's executable is bound inside a sandbox, read-only
/// ([`oath_core::sandbox::MountSource::HostBinary`]): beside the egress
/// forwarder's ([`crate::egress::FORWARDER_TARGET`]), at a place of its own,
/// since a test's step and forwarder are different executables.
pub const TARGET: &str = "/opt/oath/bin/oath-landlock";

/// Where it is in a browser's sandbox, beside all else that runs before the browser
/// ([`super::BROWSER_TARGET`]).
pub const BROWSERS_TARGET: &str = "/run/oath/browser/steps/oath-landlock";

/// Where it is in a sandbox of `spec`'s.
#[must_use]
pub const fn target(spec: &oath_core::sandbox::SandboxSpec) -> &'static str {
    if spec.browser.is_some() {
        BROWSERS_TARGET
    } else {
        TARGET
    }
}

/// The word after the step's own arguments: then how many paths are
/// allowed, each path, and the command.
pub const RESTRICT: &str = "restrict";

/// What the running kernel offers, as the host's start asked it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// Landlock's restriction on connecting to a named socket: the ninth
    /// ABI or later.
    Offered,
    /// No such restriction: a kernel before Linux 7.1, or one built or
    /// booted without Landlock.
    Unavailable,
}

/// Ask the running kernel whether it offers the restriction: a ruleset
/// handling it, required whole, made and dropped. Nothing is restricted.
#[must_use]
pub fn probe() -> Probe {
    #[cfg(target_os = "linux")]
    {
        use landlock::{AccessFs, CompatLevel, Compatible as _, Ruleset, RulesetAttr as _};
        let made = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::ResolveUnix)
            .and_then(Ruleset::create);
        match made {
            Ok(_) => Probe::Offered,
            Err(_) => Probe::Unavailable,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Probe::Unavailable
    }
}

/// The executable a sandbox's launch runs as its Landlock step, bound
/// read-only at [`TARGET`], and the arguments it is given before
/// [`RESTRICT`].
///
/// In a host, the installed binary and its hidden subcommand
/// ([`Step::installed`]). A library's tests name an executable of their
/// own that calls [`run`] with what it was given; whatever it is, it runs
/// inside the sandbox with no more authority than the command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    executable: super::executable::HostExecutable,
    arguments: Vec<OsString>,
}

impl Step {
    /// The installed binary, `executable`, run as `oath __landlock`: in a
    /// host, its own, held by the descriptor it opened at its start
    /// ([`super::executable::HostExecutable::own`]).
    #[must_use]
    pub fn installed(executable: impl Into<super::executable::HostExecutable>) -> Self {
        Self::new(executable, vec![SUBCOMMAND.into()])
    }

    /// `executable`, given `arguments` and then [`RESTRICT`].
    #[must_use]
    pub fn new(
        executable: impl Into<super::executable::HostExecutable>,
        arguments: Vec<OsString>,
    ) -> Self {
        Self {
            executable: executable.into(),
            arguments,
        }
    }

    /// Where it is on the host, or was when the host opened it.
    #[must_use]
    pub fn executable(&self) -> &std::path::Path {
        self.executable.path()
    }

    /// The executable a launch binds, by its descriptor or its path.
    #[must_use]
    pub const fn host_executable(&self) -> &super::executable::HostExecutable {
        &self.executable
    }

    /// Its argument vector inside the sandbox, before the command: the
    /// executable bound at `target`, its arguments, [`RESTRICT`], how many paths are
    /// allowed, and each of `allowed`.
    #[must_use]
    pub fn command(&self, target: &str, allowed: &[&str]) -> Vec<OsString> {
        let mut out = vec![OsString::from(target)];
        out.extend(self.arguments.iter().cloned());
        out.push(RESTRICT.into());
        out.push(allowed.len().to_string().into());
        out.extend(allowed.iter().map(OsString::from));
        out
    }
}

/// What the host holds for a sandbox's Landlock restriction: what its
/// start's probe found, and the step it would apply it with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Landlock {
    probe: Probe,
    step: Option<Step>,
}

impl Landlock {
    /// What `probe` found, applied through `step` where the kernel offers
    /// it.
    #[must_use]
    pub const fn new(probe: Probe, step: Option<Step>) -> Self {
        Self { probe, step }
    }

    /// What a spec says of it: `APPLIED` where the kernel offers it and the
    /// host names a step; `UNAVAILABLE` where the kernel does not; and
    /// nothing, as a spec recorded before specs named Landlock says, where the
    /// kernel offers it but the host names no step, as a library's tests and
    /// `oath-bench` name none
    /// (a spec never says the kernel lacks what it has, nor that
    /// what was not applied was).
    #[must_use]
    pub fn restriction(&self) -> Option<oath_core::sandbox::LandlockRestriction> {
        use oath_core::sandbox::LandlockRestriction;
        match (self.probe, &self.step) {
            (Probe::Unavailable, _) => Some(LandlockRestriction::Unavailable),
            (Probe::Offered, Some(_)) => Some(LandlockRestriction::Applied),
            (Probe::Offered, None) => None,
        }
    }

    /// The step, where it is applied.
    #[must_use]
    pub fn step(&self) -> Option<&Step> {
        match self.restriction() {
            Some(oath_core::sandbox::LandlockRestriction::Applied) => self.step.as_ref(),
            _ => None,
        }
    }
}

/// How the step ends when it cannot restrict: the trampoline's refusal, so
/// a preflight reports it as `RESTRICTION_UNAVAILABLE` before any command
/// runs.
const REFUSED: i32 = super::bubblewrap::TRAMPOLINE_REFUSED;

/// Run the step: `arguments` is the whole argument vector it was started
/// with, its program first, then whatever it was given before
/// [`RESTRICT`], how many paths are allowed, each path, and the command.
/// Restricts this process, and so everything it becomes and starts, then
/// replaces itself with the command. Returns only when it could not:
/// [`super::bubblewrap::TRAMPOLINE_REFUSED`] when the restriction could not
/// be applied whole, 127 when the command was not found and 126 when it
/// could not be run, as a shell says.
#[must_use]
pub fn run(arguments: &[OsString]) -> i32 {
    use std::io::Write as _;
    use std::os::unix::process::CommandExt as _;
    let refuse = |why: &str| {
        let _ = writeln!(
            std::io::stderr(),
            "oath-sandbox: Landlock's restriction on named sockets could not be applied: {why}"
        );
        REFUSED
    };
    let Some(at) = arguments.iter().skip(1).position(|a| a == RESTRICT) else {
        return refuse("run only by a sandbox's launch");
    };
    let rest = &arguments[at + 2..];
    let Some(count) = rest
        .first()
        .and_then(|n| n.to_str())
        .and_then(|n| n.parse::<usize>().ok())
    else {
        return refuse("no count of allowed paths");
    };
    let Some(allowed) = rest.get(1..=count) else {
        return refuse("fewer allowed paths than counted");
    };
    let command = &rest[1 + count..];
    let Some((program, args)) = command.split_first() else {
        return refuse("no command");
    };
    if let Err(why) = restrict(allowed) {
        return refuse(&why);
    }
    let error = std::process::Command::new(program).args(args).exec();
    let _ = writeln!(
        std::io::stderr(),
        "oath-sandbox: {}: {error}",
        program.to_string_lossy()
    );
    if error.kind() == std::io::ErrorKind::NotFound {
        127
    } else {
        126
    }
}

/// Restrict this process: connecting to a pathname socket made outside its
/// new domain refused, but at each of `allowed`; required whole. Nothing else
/// is refused it.
#[cfg(target_os = "linux")]
fn restrict(allowed: &[OsString]) -> Result<(), String> {
    use landlock::{
        AccessFs, CompatLevel, Compatible as _, PathBeneath, PathFd, Ruleset, RulesetAttr as _,
        RulesetCreatedAttr as _, RulesetStatus,
    };
    let mut ruleset = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::ResolveUnix | AccessFs::Refer)
        .and_then(Ruleset::create)
        .map_err(|e| e.to_string())?;
    let all = PathFd::new("/").map_err(|e| e.to_string())?;
    ruleset = ruleset
        .add_rule(PathBeneath::new(all, AccessFs::Refer))
        .map_err(|e| e.to_string())?;
    for path in allowed {
        let fd = PathFd::new(path).map_err(|e| e.to_string())?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, AccessFs::ResolveUnix))
            .map_err(|e| e.to_string())?;
    }
    let status = ruleset.restrict_self().map_err(|e| e.to_string())?;
    if status.ruleset != RulesetStatus::FullyEnforced {
        return Err(format!("the kernel enforced it {:?}", status.ruleset));
    }
    Ok(())
}

/// No Landlock but Linux's.
#[cfg(not(target_os = "linux"))]
fn restrict(_allowed: &[OsString]) -> Result<(), String> {
    Err("Landlock is Linux's alone".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::sandbox::LandlockRestriction;

    // A spec never says the kernel lacks what it has, nor that what was not
    // applied was.
    #[test]
    fn a_spec_says_applied_only_with_a_step_and_unavailable_only_of_the_kernel() {
        let step = Step::installed("/usr/local/bin/oath");
        assert_eq!(
            Landlock::new(Probe::Offered, Some(step.clone())).restriction(),
            Some(LandlockRestriction::Applied)
        );
        assert_eq!(
            Landlock::new(Probe::Offered, Some(step.clone())).step(),
            Some(&step)
        );
        assert_eq!(Landlock::new(Probe::Offered, None).restriction(), None);
        assert_eq!(Landlock::new(Probe::Offered, None).step(), None);
        for step in [Some(step), None] {
            let unavailable = Landlock::new(Probe::Unavailable, step);
            assert_eq!(
                unavailable.restriction(),
                Some(LandlockRestriction::Unavailable)
            );
            assert_eq!(unavailable.step(), None);
        }
    }

    // The step's words inside the sandbox: its target, its own arguments, the
    // marker, the count and each allowed path.
    #[test]
    fn the_steps_command_counts_what_it_allows() {
        let step = Step::installed("/usr/local/bin/oath");
        assert_eq!(
            step.command(TARGET, &["/run/oath/egress.sock"]),
            [TARGET, SUBCOMMAND, RESTRICT, "1", "/run/oath/egress.sock"].map(OsString::from)
        );
        assert_eq!(
            step.command(BROWSERS_TARGET, &[]),
            [BROWSERS_TARGET, SUBCOMMAND, RESTRICT, "0"].map(OsString::from)
        );
    }

    // A step run any other way than a launch runs it, or with its words short,
    // refuses with the trampoline's status and runs nothing.
    #[test]
    fn a_step_without_its_words_refuses_and_runs_nothing() {
        for words in [
            vec!["oath", "__landlock"],
            vec!["oath", "__landlock", RESTRICT],
            vec!["oath", "__landlock", RESTRICT, "x", "/bin/true"],
            vec!["oath", "__landlock", RESTRICT, "2", "/run/a"],
            vec!["oath", "__landlock", RESTRICT, "0"],
        ] {
            let words: Vec<OsString> = words.into_iter().map(OsString::from).collect();
            assert_eq!(run(&words), REFUSED, "{words:?}");
        }
    }
}
