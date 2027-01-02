//! The Linux reference backend: bubblewrap.
//!
//! bubblewrap builds a fresh set of namespaces and a filesystem view from
//! nothing, then runs one command in it. Everything the command can see was
//! put there by an argument this module wrote from a [`SandboxSpec`].
//!
//! # What a launch looks like
//!
//! ```text
//! /bin/sh -c <TRAMPOLINE> oath-sandbox <cgroup> <oom score> <secrets>
//!        bwrap  <namespaces> <hardening> --seccomp 3 <environment> <mounts>
//!               [--args 4]  --chdir <cwd>  --
//!        /usr/bin/prlimit <limits> --
//!        [/bin/sh -c <EGRESS_SCRIPT> oath-egress <n> <forwarder...>]
//!        <program> <args...>
//! ```
//!
//! The bracketed step is a sandbox with network's alone (`GATEWAY`):
//! [`EGRESS_SCRIPT`] starts the egress forwarder inside the sandbox and
//! replaces itself with the command once the forwarder listens
//! ([`BubblewrapBackend::wrapper_with`]). In a browser's sandbox each step
//! before the browser is run from a place of the browser's own
//! ([`super::BROWSER_TARGET`]).
//!
//! * **The trampoline**. The host launches `/bin/sh` with a fixed script,
//!   [`TRAMPOLINE`], not bubblewrap. In its own process, before it becomes
//!   bubblewrap, the shell moves itself into the sandbox's cgroup, by writing
//!   its own pid, and reads the cgroup's members back to see that it is there,
//!   so bubblewrap and everything it starts are born there; raises its own
//!   `oom_score_adj` to the score the host gives it, so every process of the
//!   sandbox is the kernel's choice under memory pressure before the host; and
//!   then replaces itself with bubblewrap, the syscall filter's program open on
//!   descriptor 3, where the host mapped a description of its sealed memfd of
//!   its own ([`super::syscall_filter::SealedFilter`]). The script is a
//!   literal; the cgroup, the score and bubblewrap's arguments reach it as
//!   positional parameters, never as text in it. It runs `set -eu`, so a cgroup
//!   it cannot join, a score it cannot set or a filter it was not given ends it
//!   before bubblewrap runs, which the preflight reports as a refusal.
//!   bubblewrap keeps the pid the host spawned. None of it needs `unsafe` code
//!   of this crate's own, which it forbids: the mapping is `command-fds`'s.
//! * **The environment** is the spec's: `--clearenv`, then `--setenv` for
//!   the backend's three constants ([`super::ENVIRONMENT`]); for a sandbox
//!   with network, the proxy's five ([`crate::egress::PROXY_ENVIRONMENT`]);
//!   for a process holding a stand-in, the five naming the host's
//!   authority's bundle ([`crate::egress::AUTHORITY_ENVIRONMENT`]); then,
//!   for a process holding secret references, `--args 4`, which reads the
//!   `--setenv` of each value or stand-in from a sealed memfd the host maps
//!   onto the trampoline's descriptor 4 ([`super::secret_environment`]). Every
//!   one of them is a constant of the backend or a value the spec names, never
//!   one read from the host. A value is never on a command line, the
//!   trampoline's or bubblewrap's, which every user of the machine can read;
//!   and since `--clearenv` empties what the trampoline's shell exported (its
//!   `PWD` and `SHLVL`, and whatever another shell adds), nothing of the host's
//!   environment reaches the command, whichever shell `/bin/sh` is. What is set
//!   inside before the command runs is added to it: bubblewrap sets `PWD` from
//!   `--chdir`, and in a sandbox with network the egress script's `/bin/sh` may
//!   add its own `SHLVL` (bash does, dash does not), so no secret reference may
//!   name either ([`crate::capability::process::LAUNCH_VARIABLES`]).
//! * **Namespaces:** user, mount, PID, network, IPC, UTS and cgroup. A
//!   non-`try` flag for each, so a host that cannot provide one fails the
//!   launch instead of quietly running without it. Nested user namespaces are
//!   disabled, which closes the usual route back to capabilities. The cgroup
//!   namespace makes the sandbox's own cgroup its root, and no `/sys` is
//!   mounted, so nothing inside can reach a cgroup's controls.
//! * **Hardening:** every capability dropped, a new session so the process
//!   cannot reach the host's terminal, death with the parent, and the
//!   syscall filter (`--seccomp 3`), which bubblewrap applies to the command
//!   once the sandbox is built. bubblewrap sets `no_new_privs` itself.
//! * **The whole tree ends together.** Every process of a sandbox is in its
//!   cgroup, bubblewrap's own included, and none can leave it. A stop kills
//!   the launcher, which can then start nothing more, writes the cgroup's
//!   `cgroup.kill`, which ends every process in it however it detached,
//!   waits for the cgroup to be empty, and reaps the launcher
//!   ([`SandboxBackend::stop`]): the supervisor never reports a stop that is
//!   still happening. A child dropped without a stop is ended the same way,
//!   without the wait ([`SandboxBackend::abandon`]). The launcher is killed
//!   first because until the trampoline has moved itself it is outside the
//!   cgroup; once it is killed, anything it started is inside.
//! * **Descriptors:** a launch passes on only what the host process holds
//!   without close-on-exec, and the filter's and the secrets' descriptors,
//!   which the host maps onto 3 and 4 and bubblewrap closes once it has
//!   read them.
//!   Everything Rust opens is close-on-exec, the filter's memfd included;
//!   what the host *inherited* open is marked at its start, by the binary
//!   (`apps/cli/src/descriptors.rs`), since this crate forbids the `unsafe`
//!   code that touching an inherited descriptor takes. Another program that
//!   drives this crate must do the same.
//! * **Limits:** `prlimit` runs inside the sandbox and applies the spec's
//!   rlimits before replacing itself with the command, so the limits bind the
//!   command and everything it starts. In a sandbox with network it replaces
//!   itself with the egress script instead, whose forwarder runs inside the
//!   sandbox under the same filter, cgroup and rlimits as the command it
//!   then becomes. The cgroup's limits, memory, tasks
//!   and CPU weight, are written to the sandbox's cgroup before the launch
//!   ([`super::cgroup`]).
//!
//! # The thread a sandbox is launched from
//!
//! bubblewrap's `--die-with-parent` asks the kernel to end the sandbox when
//! its parent ends, and the kernel's parent is the *thread* that forked it,
//! not its process: a sandbox launched from a thread that then exits, a
//! short-lived one or the blocking pool's past its keep-alive, would be
//! ended with that thread. So every launch is forked from one thread of the
//! host's that lives as long as the process, `launcher`, whichever thread asks,
//! and a sandbox ends only by its stop, its drop, or the host's end.
//!
//! # Refusing
//!
//! Every spec is launched once with `true` before the real command
//! ([`SandboxBackend::prepare`]), through the same trampoline, in a cgroup of
//! its own with the same limits and under the same filter. A spec that cannot
//! be set up is refused there, before a process is registered, and recorded as
//! `sandbox.denied`. A refusal is final: nothing here retries with fewer
//! restrictions.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use oath_core::ids::SandboxId;
use oath_core::process::CommandLine;
use oath_core::sandbox::{
    MountAccess, MountSource, SandboxBackendKind, SandboxDenialReason, SandboxSpec,
};

use super::{
    ENVIRONMENT, HostBindings, PreparedSandbox, ProcessSignal, SandboxBackend, SandboxRefusal,
    SandboxedChild, Spawned, workspace_path,
};

/// Where bubblewrap is looked for.
///
/// System directories only, never the daemon's `PATH`: which program is
/// trusted to build the sandbox should not depend on how the host was started.
pub(crate) const LAUNCHER_CANDIDATES: &[&str] =
    &["/usr/bin/bwrap", "/usr/local/bin/bwrap", "/bin/bwrap"];

/// The limit-setting program, inside the sandbox.
pub(crate) const PRLIMIT: &str = "/usr/bin/prlimit";

/// How long a probe or a preflight may take.
///
/// **Provisional.** Setting up a sandbox takes milliseconds; ten seconds only
/// stops a wedged launcher from holding an operation open forever.
const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(10);

/// The sandbox's host name, so a process cannot learn the host's.
pub(super) const HOSTNAME: &str = "oath-sandbox";

/// The shell the trampoline runs in. A system path, never looked up.
pub const TRAMPOLINE_SHELL: &str = "/bin/sh";

/// The trampoline, run as `sh -c TRAMPOLINE oath-sandbox <cgroup> <oom score>
/// <secrets>
/// <bubblewrap> <arguments...>`, `<secrets>` `4` for a process holding
/// secret references and empty for one holding none.
///
/// A literal, so nothing a spec, a workspace or a model supplies is ever
/// read as script: every path and argument is a positional parameter, and
/// quoted where it is used. It writes its own pid, `$$`, to the cgroup's
/// `cgroup.procs`, which moves the shell itself into the sandbox's cgroup;
/// reads `cgroup.procs` back, with the `read` builtin, and goes on only if
/// its own pid is there; writes the score to its own `oom_score_adj`, by
/// its pid, and reads it back, so it and everything it starts are the
/// kernel's choice under memory pressure before the host; checks the filter is
/// open on descriptor 3, and a process's secrets' arguments, when it holds any,
/// on descriptor 4, where the host mapped them; and replaces itself with
/// bubblewrap, for `--seccomp 3` and `--args 4`, a descriptor 4 of a process
/// holding none closed first. Any step failing ends it with
/// [`TRAMPOLINE_REFUSED`] and a line on standard error, before bubblewrap runs;
/// `set -eu` ends it on anything else.
///
/// Its own pid rather than `0`, or `self`, which name whichever process
/// writes or opens them, and the check after each: a shell whose `printf` is
/// not a builtin, as in some pdksh-derived shells, forks a `printf` to write,
/// and `0` or `/proc/self` would move or score that child and leave the shell,
/// and bubblewrap after it, outside every bound. `$$` is the shell's whoever
/// writes it, and the check makes a write that did not take a refusal, however
/// the shell wrote.
pub const TRAMPOLINE: &str = r#"set -eu
cgroup=$1
oom=$2
secrets=$3
shift 3
if ! printf '%s\n' "$$" > "$cgroup/cgroup.procs"; then
  echo "oath-sandbox: the sandbox's cgroup could not be joined" >&2
  exit 125
fi
joined=
if ! {
  while IFS= read -r member || [ -n "$member" ]; do
    if [ "$member" = "$$" ]; then joined=1; fi
  done < "$cgroup/cgroup.procs"
}; then
  echo "oath-sandbox: the sandbox's cgroup could not be read back" >&2
  exit 125
fi
if [ -z "$joined" ]; then
  echo "oath-sandbox: the sandbox's cgroup was written but not joined" >&2
  exit 125
fi
scored=
if printf '%s\n' "$oom" > "/proc/$$/oom_score_adj"; then
  IFS= read -r scored < "/proc/$$/oom_score_adj" || true
fi
if [ "$scored" != "$oom" ]; then
  echo "oath-sandbox: the sandbox could not be put before the host in the kernel's choice under memory pressure" >&2
  exit 125
fi
if ! { true <&3; } 2>/dev/null; then
  echo "oath-sandbox: the syscall filter could not be opened" >&2
  exit 125
fi
if [ -n "$secrets" ]; then
  if ! { true <&4; } 2>/dev/null; then
    echo "oath-sandbox: the process's secret references could not be opened" >&2
    exit 125
  fi
  exec "$@"
fi
exec "$@" 4<&-
"#;

/// The trampoline's own name, its `$0`.
const TRAMPOLINE_NAME: &str = "oath-sandbox";

/// What a sandbox with network runs inside, before its command, as `sh -c
/// EGRESS_SCRIPT oath-egress <n> <the forwarder's n words>
/// <the command...>`.
///
/// A literal, every word a positional parameter, as the trampoline's is. It
/// runs the forwarder's first step ([`crate::egress::forwarder`]) with its
/// standard input empty and its output captured, and waits for it to end:
/// it binds the proxy's port, starts the server that relays it, and says
/// [`crate::egress::forwarder::READY`]. Only then does the script replace
/// itself with the command, so the command's first connection waits in the
/// listening socket's backlog rather than racing the forwarder, and the
/// command keeps the place, the namespace init's first child, a signal
/// looks for it at. A forwarder that fails, or says anything else, ends the
/// launch with [`TRAMPOLINE_REFUSED`] and a line on standard error, before
/// the command runs.
pub const EGRESS_SCRIPT: &str = r#"set -eu
n=$1
shift
if ! said=$(
  i=0
  for word do
    if [ "$i" -eq 0 ]; then set --; fi
    if [ "$i" -lt "$n" ]; then set -- "$@" "$word"; fi
    i=$((i + 1))
  done
  exec "$@" </dev/null 2>&1
); then
  printf '%s\n' "oath-sandbox: the egress forwarder could not start: $said" >&2
  exit 125
fi
case $said in
  *"oath-egress-forwarder: listening"*) ;;
  *)
    printf '%s\n' "oath-sandbox: the egress forwarder did not start: $said" >&2
    exit 125
    ;;
esac
shift "$n"
exec "$@"
"#;

/// The forwarder script's own name, its `$0`.
const EGRESS_SCRIPT_NAME: &str = "oath-egress";

/// The status the trampoline ends with when it cannot place or filter the
/// sandbox. bubblewrap's own failures are 1, and a trial's command is `true`,
/// so in a preflight this status is the trampoline's alone.
pub const TRAMPOLINE_REFUSED: i32 = 125;

/// The descriptor the host maps the filter onto, which bubblewrap's
/// `--seccomp` reads.
const FILTER_FD: &str = "3";

/// [`FILTER_FD`] as a number, for the mapping.
#[cfg(target_os = "linux")]
const FILTER_DESCRIPTOR: std::os::fd::RawFd = 3;

/// The descriptor the host maps a process's secrets onto, which
/// bubblewrap's `--args` reads ([`super::secret_environment::SECRETS_FD`]).
#[cfg(target_os = "linux")]
const SECRETS_DESCRIPTOR: std::os::fd::RawFd = 4;

/// The descriptor the host maps its own executable onto for the Landlock
/// step's mount, which bubblewrap's `--ro-bind-fd` binds and then closes.
const STEP_FD: &str = "5";

/// The descriptor the host maps its own executable onto for the egress
/// forwarder's mount: one of its own, since bubblewrap closes each it binds
/// from and binds no descriptor twice.
const FORWARDER_FD: &str = "6";

/// The descriptor the host maps its own executable onto for what an agent
/// program starts to reach the host's tools. The number a shared network's
/// launch maps its user namespace onto: such a program runs in no such network
/// ([`check_tools`]), and each number is one digit, which is what every `sh`
/// can close.
const TOOLS_FD: &str = "7";

/// The descriptor the host maps its own executable onto for the process that reads a
/// file from outside: the forwarder's, since that process has no network and never one
/// ([`check_reader`]).
const READER_FD: &str = FORWARDER_FD;

/// The descriptor the host maps the recording that process reads onto: the one of the
/// host's tools, which it is never given ([`check_reader`]).
const LOOKED_AT_FD: &str = TOOLS_FD;

/// [`TOOLS_FD`] as a number, for the mapping.
const TOOLS_DESCRIPTOR: std::os::fd::RawFd = 7;

/// The descriptor a command waits on until its sandbox's covers are watched, which bubblewrap's
/// `--block-fd` reads once the sandbox is built. Past the one digit every shell can name, since
/// none has to: the trampoline's opens nothing at it and leaves it as it was given.
const HOLD_FD: &str = "10";

/// [`HOLD_FD`] as a number, for the mapping.
#[cfg(target_os = "linux")]
const HOLD_DESCRIPTOR: std::os::fd::RawFd = 10;

/// The options that bind the host's executable `executable` read-only at
/// `target`: from the descriptor the host holds, mapped onto `descriptor`,
/// never its path, for the host's own ([`super::executable`]); by its path for
/// one a library's test names. One held whose file is no longer on disk is
/// refused with the reason, since bubblewrap cannot bind it and no other build
/// is bound in its place.
fn host_binary(
    executable: &super::executable::HostExecutable,
    descriptor: &str,
    target: &std::ffi::OsStr,
) -> Result<Vec<OsString>, SandboxRefusal> {
    if !executable.has_descriptor() {
        return Ok(vec![
            "--ro-bind".into(),
            executable.path().as_os_str().to_owned(),
            target.to_owned(),
        ]);
    }
    executable
        .bindable()
        .map_err(|why| SandboxRefusal::new(SandboxDenialReason::RestrictionUnavailable, why))?;
    Ok(vec![
        "--ro-bind-fd".into(),
        descriptor.into(),
        target.to_owned(),
    ])
}

/// The host's executables a launch of `spec` maps onto their descriptors,
/// [`STEP_FD`], [`FORWARDER_FD`] and [`TOOLS_FD`], for the mounts [`host_binary`] binds
/// from them: each held by a descriptor, and only where `spec` mounts it.
fn host_binary_descriptors(
    spec: &SandboxSpec,
    bindings: &HostBindings,
) -> Vec<(std::os::fd::RawFd, super::executable::HostExecutable)> {
    let mounts = |target: &str| {
        spec.mounts
            .iter()
            .any(|m| m.source == MountSource::HostBinary && m.target == target)
    };
    let mut out = Vec::new();
    if mounts(super::landlock::target(spec))
        && let Some(step) = &bindings.landlock
        && step.host_executable().has_descriptor()
    {
        out.push((STEP_DESCRIPTOR, step.host_executable().clone()));
    }
    if mounts(crate::egress::FORWARDER_TARGET)
        && let Some(egress) = &bindings.egress
        && egress.forwarder.host_executable().has_descriptor()
    {
        out.push((
            FORWARDER_DESCRIPTOR,
            egress.forwarder.host_executable().clone(),
        ));
    }
    if mounts(crate::program_agent::tools_link::TARGET)
        && let Some(tools) = &bindings.tools
        && tools.link.host_executable().has_descriptor()
    {
        out.push((TOOLS_DESCRIPTOR, tools.link.host_executable().clone()));
    }
    if mounts(super::reader::TARGET)
        && let Some(reader) = &bindings.reader
        && reader.has_descriptor()
    {
        out.push((FORWARDER_DESCRIPTOR, reader.clone()));
    }
    out
}

/// The descriptor the host maps a sandbox's own names onto
/// ([`super::names::DESCRIPTOR`]).
const NAMES_FD: &str = "9";

/// [`STEP_FD`] as a number, for the mapping.
const STEP_DESCRIPTOR: std::os::fd::RawFd = 5;

/// [`FORWARDER_FD`] as a number, for the mapping.
const FORWARDER_DESCRIPTOR: std::os::fd::RawFd = 6;

/// Each preflight's cgroup is named for this host process and its count of
/// them.
static PREFLIGHTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The bubblewrap backend.
#[derive(Debug, Clone)]
pub struct BubblewrapBackend {
    launcher: PathBuf,
}

impl BubblewrapBackend {
    /// The backend, using the bubblewrap found in a system directory.
    ///
    /// Finding none is not an error here: the backend is still built, and
    /// every launch through it is refused as `BACKEND_UNAVAILABLE`. A host
    /// without bubblewrap runs no process, rather than running one unconfined.
    #[must_use]
    pub fn locate() -> Self {
        let launcher = LAUNCHER_CANDIDATES
            .iter()
            .map(PathBuf::from)
            .find(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from(LAUNCHER_CANDIDATES[0]));
        Self { launcher }
    }

    /// The backend, using the bubblewrap at `launcher`.
    #[must_use]
    pub fn at(launcher: impl Into<PathBuf>) -> Self {
        Self {
            launcher: launcher.into(),
        }
    }

    /// The bubblewrap options that realize `spec`, before `--chdir`.
    ///
    /// Pure, so the translation from a spec to a confinement can be read and
    /// tested without running anything.
    ///
    /// # Errors
    ///
    /// Returns a refusal when the spec names something this backend cannot
    /// place, such as a host-system mount with no host path.
    pub fn options(
        spec: &SandboxSpec,
        bindings: &HostBindings,
    ) -> Result<Vec<OsString>, SandboxRefusal> {
        refuse_unenforced(spec)?;
        check_shared(spec, bindings)?;
        check_tools(spec, bindings)?;
        check_reader(spec, bindings)?;
        check_browser(spec, bindings)?;
        // Before the gateway's check, whose environment holds the cache's
        // variables.
        check_toolchain(spec, bindings)?;
        check_gateway(spec, bindings)?;
        check_landlock(spec)?;
        require_cgroup_limits(spec)?;
        refuse_reserved_workspace(spec, bindings)?;
        // A mask counts as a protected path does: each is a bind the
        // launcher makes.
        let protected = spec
            .mounts
            .iter()
            .filter(|m| {
                matches!(
                    m.source,
                    MountSource::ProtectedPath
                        | MountSource::SecretPath
                        | MountSource::SecretRedacted
                        | MountSource::ChannelMask
                )
            })
            .count();
        if protected > crate::protected::MAX_BOUND_PATHS {
            return Err(SandboxRefusal::new(
                SandboxDenialReason::RestrictionUnavailable,
                format!(
                    "the spec binds and masks {protected} protected paths, more than {}",
                    crate::protected::MAX_BOUND_PATHS
                ),
            ));
        }
        let mut out: Vec<OsString> = Vec::new();
        let mut push =
            |parts: &[&std::ffi::OsStr]| out.extend(parts.iter().map(|p| (*p).to_owned()));

        for flag in [
            "--unshare-user",
            "--unshare-ipc",
            "--unshare-pid",
            "--unshare-uts",
            "--unshare-cgroup",
            "--die-with-parent",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--hostname",
            HOSTNAME,
            "--seccomp",
            FILTER_FD,
            "--clearenv",
        ] {
            push(&[flag.as_ref()]);
        }
        // Only a browser makes one of its own, for each page.
        if spec.browser.is_none() {
            push(&["--disable-userns".as_ref()]);
        }
        // `PATH` is the person's declared entries, checked above, then the
        // constant; the rest constants.
        let path = toolchain_path(spec);
        for (name, value) in ENVIRONMENT {
            let value: &std::ffi::OsStr = match (&path, *name) {
                (Some(path), "PATH") => path.as_ref(),
                _ => value.as_ref(),
            };
            push(&["--setenv".as_ref(), name.as_ref(), value]);
        }
        // A namespace of its own with loopback alone, unless its launch
        // joined one its worker's commands share, which has no more in it.
        if bindings.shared.is_none() {
            push(&["--unshare-net".as_ref()]);
        }
        // The proxy, for a sandbox with network: constants too, but for where
        // it listens in a shared network and what is reached beside it there.
        if spec.network != oath_core::sandbox::NetworkPolicy::Off {
            let shared = bindings
                .shared
                .as_ref()
                .map(|shared| crate::egress::proxy_url_at(shared.proxy()));
            for (name, value) in crate::egress::PROXY_ENVIRONMENT {
                let value = match &shared {
                    Some(_) if *name == "NO_PROXY" => crate::egress::SHARED_NO_PROXY,
                    Some(proxy) => proxy,
                    None => value,
                };
                push(&["--setenv".as_ref(), name.as_ref(), value.as_ref()]);
            }
        }
        // The bundle a stand-in's sandbox trusts, named for the common
        // tools: constants as well, and only for a process holding a
        // stand-in.
        if super::holds_stand_in(spec) {
            for (name, value) in crate::egress::AUTHORITY_ENVIRONMENT {
                push(&["--setenv".as_ref(), name.as_ref(), value.as_ref()]);
            }
        }
        // The build cache's variables, each a directory under its place,
        // for a sandbox that binds it, checked above.
        for (name, value) in cache_variables(spec, bindings) {
            push(&["--setenv".as_ref(), name.as_ref(), value.as_ref()]);
        }

        let workspace = bindings.workspace_root.as_path();
        for mount in &spec.mounts {
            let target: &std::ffi::OsStr = mount.target.as_ref();
            let bind = match mount.access {
                MountAccess::ReadOnly => "--ro-bind",
                MountAccess::ReadWrite => "--bind",
            };
            match mount.source {
                MountSource::HostSystem => {
                    let Some(host) = &mount.host_path else {
                        return Err(SandboxRefusal::new(
                            SandboxDenialReason::BackendFailed,
                            format!("host-system mount at {} names no host path", mount.target),
                        ));
                    };
                    if mount.access != MountAccess::ReadOnly {
                        return Err(SandboxRefusal::new(
                            SandboxDenialReason::BackendFailed,
                            format!("host-system mount at {} must be read-only", mount.target),
                        ));
                    }
                    push(&["--ro-bind".as_ref(), host.as_ref(), target]);
                }
                MountSource::Workspace => {
                    push(&[bind.as_ref(), workspace.as_os_str(), target]);
                    // What is held in place is bound onto itself, which
                    // changes nothing a command may do in it, and the kernel
                    // refuses to remove or rename what something is mounted
                    // on. Before every mask and protection, each of which is
                    // laid over what is there by then.
                    for name in bindings.shared.iter().flat_map(|shared| shared.held()) {
                        let host = workspace.join(name);
                        match std::fs::symlink_metadata(&host) {
                            Ok(found) if !found.file_type().is_symlink() => push(&[
                                bind.as_ref(),
                                host.as_os_str(),
                                workspace_path(name).as_ref(),
                            ]),
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            _ => {
                                return Err(SandboxRefusal::new(
                                    SandboxDenialReason::BackendFailed,
                                    format!("{name}, which is held in place, is a link now"),
                                ));
                            }
                        }
                    }
                }
                MountSource::GitMetadata => {
                    // Read-only whatever the spec's access says: `.git` is
                    // never writable from a sandbox. An existing one is bound
                    // read-only; where there is none, an empty read-only
                    // filesystem takes its place, so none can be created. Its
                    // mountpoint is left behind on the host as an empty
                    // directory, which git ignores when it looks for a
                    // repository and reuses when one is initialized there.
                    // Removing it afterwards would be worse: removing a
                    // mountpoint another sandbox is using detaches its mount.
                    //
                    // A `.git` that is a link refuses the sandbox, as a
                    // linked `.oath` does: binding it would bind wherever it
                    // points.
                    let host = workspace.join(".git");
                    match std::fs::symlink_metadata(&host) {
                        Ok(metadata) if metadata.file_type().is_symlink() => {
                            return Err(SandboxRefusal::new(
                                SandboxDenialReason::BackendFailed,
                                "the workspace's .git is a link".to_owned(),
                            ));
                        }
                        Ok(_) => push(&["--ro-bind".as_ref(), host.as_os_str(), target]),
                        Err(_) => {
                            push(&["--tmpfs".as_ref(), target]);
                            push(&["--remount-ro".as_ref(), target]);
                        }
                    }
                }
                MountSource::ProtectedPath => {
                    // Read-only whatever the spec's access says: a nested
                    // repository's `.git`, a nested `.oath`, or a path a
                    // policy classifies, found by the launch's walk. Bound from
                    // the workspace's own directory, and only as what the walk
                    // found: a link there now, or nothing, refuses the sandbox
                    // rather than binding what is not what was judged.
                    let Some(relative) = protected_relative(&mount.target) else {
                        return Err(SandboxRefusal::new(
                            SandboxDenialReason::BackendFailed,
                            format!(
                                "a protected path at {} is not in the workspace",
                                mount.target
                            ),
                        ));
                    };
                    let host = workspace.join(relative);
                    match std::fs::symlink_metadata(&host) {
                        Ok(metadata) if !metadata.file_type().is_symlink() => {
                            push(&["--ro-bind".as_ref(), host.as_os_str(), target]);
                        }
                        _ => {
                            return Err(SandboxRefusal::new(
                                SandboxDenialReason::BackendFailed,
                                format!(
                                    "the protected path at {} changed before its sandbox was built",
                                    mount.target
                                ),
                            ));
                        }
                    }
                }
                MountSource::PolicyConfiguration => {
                    // As `.git` above, with one difference: `.oath` is never
                    // legitimately anything but a directory, and binding a
                    // link would follow it, so a link or a file there refuses
                    // the sandbox, as it refuses the root's policy.
                    let host = workspace.join(".oath");
                    match std::fs::symlink_metadata(&host) {
                        Ok(metadata) if metadata.is_dir() => {
                            push(&["--ro-bind".as_ref(), host.as_os_str(), target]);
                        }
                        Ok(_) => {
                            return Err(SandboxRefusal::new(
                                SandboxDenialReason::BackendFailed,
                                "the workspace's .oath is not a directory".to_owned(),
                            ));
                        }
                        Err(_) => {
                            push(&["--tmpfs".as_ref(), target]);
                            push(&["--remount-ro".as_ref(), target]);
                        }
                    }
                }
                MountSource::PythonRuntime => {
                    // Read-only whatever the spec's access says: a kernel never
                    // alters the interpreter or its packages.
                    let Some(runtime) = &bindings.python_runtime else {
                        return Err(SandboxRefusal::new(
                            SandboxDenialReason::BackendFailed,
                            format!(
                                "no Python runtime is bound for the mount at {}",
                                mount.target
                            ),
                        ));
                    };
                    push(&["--ro-bind".as_ref(), runtime.as_os_str(), target]);
                }
                MountSource::ExtensionPackage
                | MountSource::ExtensionEnvironment
                | MountSource::KernelEnvironment
                | MountSource::ProgramStart => {
                    // Read-only whatever the spec's access says: an extension
                    // never alters its own package or environment, nor a kernel
                    // the packages a person added for its folder.
                    let Some(host) = bindings.extensions.get(&mount.target) else {
                        return Err(SandboxRefusal::new(
                            SandboxDenialReason::BackendFailed,
                            format!(
                                "no extension directory is bound for the mount at {}",
                                mount.target
                            ),
                        ));
                    };
                    push(&["--ro-bind".as_ref(), host.as_os_str(), target]);
                }
                // The one writable place an agent program has that outlives it:
                // in its private home and nowhere else, from a folder that is
                // the person's alone and no link to another.
                MountSource::ProgramConversation => {
                    let host = conversation_folder(mount, bindings)?;
                    push(&["--bind".as_ref(), host.as_os_str(), target]);
                }
                // A person's toolchain folder, read-only whatever the spec's
                // access says, from what the host judged, judged again here:
                // canonical still, a directory, and none of the reserved
                // directories.
                MountSource::Toolchain | MountSource::NamedFile => {
                    let host = toolchain_folder(mount, bindings)?;
                    push(&["--ro-bind".as_ref(), host.as_os_str(), target]);
                }
                // The person's build cache, writable, at its one place,
                // checked above, from the directory the host made theirs
                // alone.
                MountSource::BuildCache => {
                    let host = build_cache(bindings)?;
                    push(&["--bind".as_ref(), host.as_os_str(), target]);
                }
                // A server's own home, in the place of the private one, checked above.
                MountSource::ServerHome => {
                    let host = server_home(bindings)?;
                    push(&["--bind".as_ref(), host.as_os_str(), target]);
                }
                MountSource::PrivateTmpfs => push(&["--tmpfs".as_ref(), target]),
                // The folder a worker's commands share, checked above.
                MountSource::WorkerTmp => {
                    let Some(shared) = &bindings.shared else {
                        return Err(unenforced("a /tmp its worker's commands share"));
                    };
                    push(&["--bind".as_ref(), shared.tmp().as_os_str(), target]);
                }
                // What a browser and its host pass files by, checked above.
                MountSource::BrowserFiles => {
                    let Some(files) = &bindings.files else {
                        return Err(unenforced("a folder a browser passes files by"));
                    };
                    push(&["--bind".as_ref(), files.as_os_str(), target]);
                }
                // The host's tools for an agent program: their socket, and what
                // it starts to reach it, each read-only whatever the spec says,
                // checked above.
                MountSource::ToolsSocket => {
                    let Some(tools) = &bindings.tools else {
                        return Err(unenforced("the host's tools, which it does not serve"));
                    };
                    push(&["--ro-bind".as_ref(), tools.socket.as_os_str(), target]);
                }
                MountSource::HostBinary
                    if mount.target == crate::program_agent::tools_link::TARGET =>
                {
                    let Some(tools) = &bindings.tools else {
                        return Err(unenforced("the host's tools, which it does not serve"));
                    };
                    let bound = host_binary(tools.link.host_executable(), TOOLS_FD, target)?;
                    push(&bound.iter().map(OsString::as_os_str).collect::<Vec<_>>());
                }
                // The host's executable as what reads a file from outside, checked
                // above.
                MountSource::HostBinary if mount.target == super::reader::TARGET => {
                    let Some(reader) = &bindings.reader else {
                        return Err(unenforced("the reading of a file, which it does not do"));
                    };
                    let bound = host_binary(reader, READER_FD, target)?;
                    push(&bound.iter().map(OsString::as_os_str).collect::<Vec<_>>());
                }
                // The recording it reads, from the handle it is held open by, checked above.
                MountSource::LookedAt => {
                    if bindings.looked_at.is_none() {
                        return Err(unenforced("a recording, which it holds none of open"));
                    }
                    push(&["--ro-bind-fd".as_ref(), LOOKED_AT_FD.as_ref(), target]);
                }
                MountSource::Proc => push(&["--proc".as_ref(), target]),
                MountSource::Dev => push(&["--dev".as_ref(), target]),
                // Copied from the descriptor each launch maps, so it is no
                // file of the host's that could be another.
                MountSource::LocalNames => push(&[
                    "--ro-bind-data".as_ref(),
                    NAMES_FD.as_ref(),
                    super::names::TARGET.as_ref(),
                ]),
                // The bundle of the system's roots and the host's authority
                // a stand-in's process trusts, from its gateway, read-only;
                // checked above.
                MountSource::CertificateBundle
                    if mount.target == crate::egress::AUTHORITY_BUNDLE_TARGET =>
                {
                    let Some(bundle) = bindings
                        .egress
                        .as_ref()
                        .and_then(|e| e.authority_bundle.as_ref())
                    else {
                        return Err(unenforced("a stand-in, whose authority this host has not"));
                    };
                    push(&["--ro-bind".as_ref(), bundle.as_os_str(), target]);
                }
                // The host's own roots, at the same place, read-only
                // whatever the spec says; only those the host keeps, checked
                // above.
                MountSource::CertificateBundle => {
                    push(&["--ro-bind".as_ref(), target, target]);
                }
                // The Landlock step's executable, read-only whatever the
                // spec says, from the host's own step, checked above.
                MountSource::HostBinary if mount.target == super::landlock::target(spec) => {
                    let Some(step) = &bindings.landlock else {
                        return Err(unenforced(
                            "Landlock's restriction on named sockets, which this host has no \
                             step to apply",
                        ));
                    };
                    let bound = host_binary(step.host_executable(), STEP_FD, target)?;
                    push(&bound.iter().map(OsString::as_os_str).collect::<Vec<_>>());
                }
                // The gateway's socket and the forwarder's executable, each
                // read-only whatever the spec says, from the gateway the
                // host runs for this process alone, checked above.
                MountSource::EgressSocket | MountSource::HostBinary => {
                    let Some(egress) = &bindings.egress else {
                        return Err(unenforced("network through an egress gateway"));
                    };
                    if mount.source == MountSource::EgressSocket {
                        push(&["--ro-bind".as_ref(), egress.socket.as_os_str(), target]);
                    } else {
                        let bound =
                            host_binary(egress.forwarder.host_executable(), FORWARDER_FD, target)?;
                        push(&bound.iter().map(OsString::as_os_str).collect::<Vec<_>>());
                    }
                }
                // A secret path the launch's walk found, masked whatever the
                // spec's access says: an empty read-only file over a file,
                // an empty read-only directory over a directory, from what
                // the host wrote for this process, and only over what the
                // walk found: a link there now, or nothing, refuses the
                // sandbox rather than masking what was not judged.
                MountSource::SecretPath => {
                    let Some(masks) = &bindings.masks else {
                        return Err(unenforced(
                            "a secret path's mask, which this host wrote nothing for",
                        ));
                    };
                    let Some(host) = masked_host(spec, bindings, &mount.target) else {
                        return Err(SandboxRefusal::new(
                            SandboxDenialReason::BackendFailed,
                            format!(
                                "a secret path at {} is not in the workspace or a toolchain folder",
                                mount.target
                            ),
                        ));
                    };
                    match std::fs::symlink_metadata(host) {
                        Ok(metadata) if metadata.is_file() => {
                            push(&["--ro-bind".as_ref(), masks.empty().as_os_str(), target]);
                        }
                        Ok(metadata) if metadata.is_dir() => {
                            let empty = masks.empty_folder().as_os_str();
                            push(&["--ro-bind".as_ref(), empty, target]);
                        }
                        _ => {
                            return Err(SandboxRefusal::new(
                                SandboxDenialReason::BackendFailed,
                                format!(
                                    "the secret path at {} changed before its sandbox was built",
                                    mount.target
                                ),
                            ));
                        }
                    }
                }
                // A `.git/config` holding a credential, shown as the copy
                // without it the host wrote for this process, read-only,
                // over the file the walk judged.
                MountSource::SecretRedacted => {
                    let Some(copy) = bindings
                        .masks
                        .as_ref()
                        .and_then(|masks| masks.redacted(&mount.target))
                    else {
                        return Err(unenforced(
                            "a redacted .git/config, which this host wrote no copy of",
                        ));
                    };
                    let judged = masked_host(spec, bindings, &mount.target)
                        .and_then(|host| std::fs::symlink_metadata(host).ok())
                        .is_some_and(|metadata| metadata.is_file());
                    if !judged {
                        return Err(SandboxRefusal::new(
                            SandboxDenialReason::BackendFailed,
                            format!(
                                "the .git/config at {} changed before its sandbox was built",
                                mount.target
                            ),
                        ));
                    }
                    push(&["--ro-bind".as_ref(), copy.as_os_str(), target]);
                }
                // A socket or a FIFO the launch's walk found, masked
                // whatever the spec's access says by the empty read-only
                // file the host wrote for this process, so neither
                // `connect` nor `open` reaches a program outside the
                // sandbox, and only over what the walk found: anything else
                // there now, a link among it, refuses the sandbox rather
                // than masking what was not judged.
                MountSource::ChannelMask => {
                    let Some(masks) = &bindings.masks else {
                        return Err(unenforced(
                            "a socket's or a FIFO's mask, which this host wrote nothing for",
                        ));
                    };
                    let Some(host) = masked_host(spec, bindings, &mount.target) else {
                        return Err(SandboxRefusal::new(
                            SandboxDenialReason::BackendFailed,
                            format!(
                                "a channel at {} is not in the workspace or a toolchain folder",
                                mount.target
                            ),
                        ));
                    };
                    let channel = std::fs::symlink_metadata(host).is_ok_and(|metadata| {
                        use std::os::unix::fs::FileTypeExt as _;
                        metadata.file_type().is_socket() || metadata.file_type().is_fifo()
                    });
                    if !channel {
                        return Err(SandboxRefusal::new(
                            SandboxDenialReason::BackendFailed,
                            format!(
                                "the socket or FIFO at {} changed before its sandbox was built",
                                mount.target
                            ),
                        ));
                    }
                    push(&["--ro-bind".as_ref(), masks.empty().as_os_str(), target]);
                }
                // What a cover that fell is laid again from, read-only
                // whatever the spec says: what the host wrote for this
                // process, and each file of an extension's shown over a path
                // of a folder, once more, over the place made for it there.
                MountSource::Covers => {
                    let Some(masks) = &bindings.masks else {
                        return Err(unenforced(
                            "covers laid again as they fall, which this host wrote nothing for",
                        ));
                    };
                    push(&["--ro-bind".as_ref(), masks.dir().as_os_str(), target]);
                    for cover in super::covers::plan::covers_of(spec) {
                        let super::covers::watch::What::Shown(nth) = cover.what else {
                            continue;
                        };
                        let Some(host) = super::covers::plan::host_of(
                            cover.mount,
                            &bindings.workspace_root,
                            bindings.toolchain.as_ref(),
                            &bindings.extensions,
                        ) else {
                            return Err(SandboxRefusal::new(
                                SandboxDenialReason::BackendFailed,
                                format!(
                                    "no extension directory is bound for the mount at {}",
                                    cover.mount.target
                                ),
                            ));
                        };
                        let place = format!(
                            "{target_text}/{}",
                            super::covers::shown_name(nth),
                            target_text = mount.target
                        );
                        push(&["--ro-bind".as_ref(), host.as_os_str(), place.as_ref()]);
                    }
                }
            }
            // A merged-`/usr` host's top-level links point into `/usr`, so
            // they follow it.
            if mount.source == MountSource::HostSystem && mount.target == "/usr" {
                for (link, points_to) in bindings.layout.links() {
                    push(&["--symlink".as_ref(), points_to.as_ref(), link.as_ref()]);
                }
            }
        }
        Ok(out)
    }
}

/// A spec whose secret references cannot be held to is refused rather than
/// launched without them: a stand-in in a sandbox with no gateway to swap it, a
/// variable no process may be given, or one variable for two references.
///
/// This backend enforces the cgroup's limits, protected paths, a secret
/// reference's value and the egress gateway with its mounts
/// ([`check_gateway`]). A reference's stand-in, which only a gateway that
/// terminates TLS can swap, is delivered as a value is, and only to a process
/// whose network goes through its gateway, so a spec never says a sandbox was
/// asked for something it could not have had.
fn refuse_unenforced(spec: &SandboxSpec) -> Result<(), SandboxRefusal> {
    for reference in &spec.secrets {
        // A stand-in is useless but through its gateway, which only a
        // sandbox with network has.
        if reference.form == oath_core::sandbox::SecretForm::StandIn
            && spec.network == oath_core::sandbox::NetworkPolicy::Off
        {
            return Err(SandboxRefusal::new(
                SandboxDenialReason::BackendFailed,
                "a secret reference's stand-in, in a sandbox with no gateway to swap it",
            ));
        }
        if let Err(why) = crate::capability::process::check_variable(&reference.variable) {
            return Err(SandboxRefusal::new(SandboxDenialReason::BackendFailed, why));
        }
    }
    let mut variables: Vec<&str> = spec.secrets.iter().map(|r| r.variable.as_str()).collect();
    variables.sort_unstable();
    variables.dedup();
    if variables.len() != spec.secrets.len() {
        return Err(SandboxRefusal::new(
            SandboxDenialReason::BackendFailed,
            "the spec names one variable for two secret references",
        ));
    }
    let Some(given) = &spec.given else {
        return Ok(());
    };
    let mut names: Vec<&str> = given.variables.iter().map(String::as_str).collect();
    names.sort_unstable();
    names.dedup();
    if names.len() != given.variables.len() || variables.iter().any(|v| names.contains(v)) {
        return Err(SandboxRefusal::new(
            SandboxDenialReason::BackendFailed,
            "the spec gives a server one variable twice",
        ));
    }
    if super::reaches_openly(spec) && spec.network == oath_core::sandbox::NetworkPolicy::Off {
        return Err(SandboxRefusal::new(
            SandboxDenialReason::BackendFailed,
            "a server that may reach the network, in a sandbox with none",
        ));
    }
    for name in names {
        if let Err(why) = crate::given::check_name(name) {
            return Err(SandboxRefusal::new(
                SandboxDenialReason::BackendFailed,
                format!("a server's variable {name:?} {why}"),
            ));
        }
    }
    Ok(())
}

/// A spec's toolchain holds together, or is refused: each `TOOLCHAIN` mount
/// read-only, at a place that lies over nothing every sandbox shows, and bound
/// by the host; at most one `BUILD_CACHE`, writable, at its one place, never at
/// or under a workspace mount, and bound by the host with its variables, none
/// of which a secret reference names; and each `PATH` entry inside a
/// `TOOLCHAIN` mount. A spec naming none of them names no `PATH` entry.
fn check_toolchain(spec: &SandboxSpec, bindings: &HostBindings) -> Result<(), SandboxRefusal> {
    let failed = |why: String| SandboxRefusal::new(SandboxDenialReason::BackendFailed, why);
    let folders: Vec<&oath_core::sandbox::SandboxMount> = spec
        .mounts
        .iter()
        .filter(|m| matches!(m.source, MountSource::Toolchain | MountSource::NamedFile))
        .collect();
    for folder in &folders {
        if folder.access != MountAccess::ReadOnly {
            return Err(failed(format!(
                "a toolchain folder at {} is not read-only",
                folder.target
            )));
        }
        let in_home = Path::new(&folder.target).starts_with(super::HOME_TARGET);
        super::toolchain::check_target(&folder.target, in_home)
            .map_err(|why| failed(format!("a toolchain folder at {}: {why}", folder.target)))?;
    }
    let caches: Vec<&oath_core::sandbox::SandboxMount> = spec
        .mounts
        .iter()
        .filter(|m| m.source == MountSource::BuildCache)
        .collect();
    match caches.as_slice() {
        [] => {}
        [cache] => {
            if cache.access != MountAccess::ReadWrite
                || cache.target != super::toolchain::CACHE_TARGET
            {
                return Err(failed(
                    "the build cache is not writable at its place".to_owned(),
                ));
            }
            // Never at or under a workspace mount, nor holding one: the
            // cache is no workspace.
            let cache_at = Path::new(&cache.target);
            if spec.mounts.iter().any(|m| {
                matches!(
                    m.source,
                    MountSource::Workspace
                        | MountSource::GitMetadata
                        | MountSource::PolicyConfiguration
                        | MountSource::ProtectedPath
                ) && (cache_at.starts_with(&m.target) || Path::new(&m.target).starts_with(cache_at))
            }) || cache_at.starts_with(super::WORKSPACE_TARGET)
            {
                return Err(failed(
                    "the build cache lies at or under a workspace mount".to_owned(),
                ));
            }
            let Some(bound) = bindings.toolchain.as_ref().and_then(|t| t.cache.as_ref()) else {
                return Err(unenforced(&format!(
                    "a build cache at {}, which this host binds none for",
                    cache.target
                )));
            };
            for (name, value) in &bound.variables {
                super::toolchain::check_cache_variable(name)
                    .map_err(|why| failed(format!("the build cache's {name}: {why}")))?;
                let inside = value
                    .strip_prefix(super::toolchain::CACHE_TARGET)
                    .and_then(|rest| rest.strip_prefix('/'));
                if inside.is_none_or(|rest| super::toolchain::check_cache_value(rest).is_err()) {
                    return Err(failed(format!(
                        "the build cache's {name} is not a directory under its place"
                    )));
                }
                if spec.secrets.iter().any(|r| r.variable == *name) {
                    return Err(failed(format!(
                        "a secret reference names {name}, which the build cache sets"
                    )));
                }
            }
        }
        _ => {
            return Err(failed("the spec binds the build cache twice".to_owned()));
        }
    }
    // A home kept for one server is that server's alone, and there is one.
    let homes = (spec.mounts.iter()).filter(|m| m.source == MountSource::ServerHome);
    for (index, home) in homes.enumerate() {
        let is_its = index == 0
            && home.target == super::HOME_TARGET
            && home.access == MountAccess::ReadWrite
            && spec.given.is_some();
        if !is_its {
            return Err(failed(
                "a home kept for a server is not that server's, at its place".to_owned(),
            ));
        }
    }
    // Each mask within a folder lies over it: laid after it.
    for (index, mount) in spec.mounts.iter().enumerate() {
        if !matches!(
            mount.source,
            MountSource::SecretPath | MountSource::SecretRedacted | MountSource::ChannelMask
        ) {
            continue;
        }
        let beneath = spec.mounts[index..].iter().any(|later| {
            later.source == MountSource::Toolchain
                && Path::new(&mount.target).starts_with(&later.target)
        });
        if beneath {
            return Err(failed(format!(
                "the mask at {} lies beneath the toolchain folder it masks within",
                mount.target
            )));
        }
    }
    for entry in &spec.path {
        let at = Path::new(entry);
        let plain = at.is_absolute()
            && !entry.contains(':')
            && at.components().all(|c| {
                !matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            });
        if !plain || !folders.iter().any(|f| at.starts_with(&f.target)) {
            return Err(failed(format!(
                "a PATH entry, {entry}, lies inside no toolchain folder the spec binds"
            )));
        }
    }
    Ok(())
}

/// `PATH`'s value for `spec`, when it names entries: each, then the
/// constant. `None` when it names none, so `PATH` is exactly the constant.
fn toolchain_path(spec: &SandboxSpec) -> Option<String> {
    if spec.path.is_empty() {
        return None;
    }
    let constant = ENVIRONMENT
        .iter()
        .find(|(name, _)| *name == "PATH")
        .map_or("", |(_, value)| *value);
    Some(format!("{}:{constant}", spec.path.join(":")))
}

/// The build cache's variables `spec` sets, each with its value: the
/// cache's, for a spec binding it; none otherwise.
fn cache_variables<'a>(spec: &SandboxSpec, bindings: &'a HostBindings) -> Vec<(&'a str, &'a str)> {
    if !spec
        .mounts
        .iter()
        .any(|m| m.source == MountSource::BuildCache)
    {
        return Vec::new();
    }
    bindings
        .toolchain
        .as_ref()
        .and_then(|t| t.cache.as_ref())
        .map(|cache| {
            cache
                .variables
                .iter()
                .map(|(name, value)| (name.as_str(), value.as_str()))
                .collect()
        })
        .unwrap_or_default()
}

/// Where `mount`, a `PROGRAM_CONVERSATION` mount, is on the host: below the
/// sandbox's private home, writable, and a folder that is this process's
/// user's alone and no link; otherwise refused.
fn conversation_folder<'a>(
    mount: &oath_core::sandbox::SandboxMount,
    bindings: &'a HostBindings,
) -> Result<&'a Path, SandboxRefusal> {
    let below_home = mount
        .target
        .strip_prefix(super::HOME_TARGET)
        .is_some_and(|rest| rest.len() > 1 && rest.starts_with('/'));
    if !below_home || mount.access != MountAccess::ReadWrite {
        return Err(unenforced(&format!(
            "an agent program's conversation at {}, which is kept writable in its home alone",
            mount.target
        )));
    }
    let Some(host) = bindings.extensions.get(&mount.target) else {
        return Err(unenforced(&format!(
            "an agent program's conversation at {}, which this host binds nothing for",
            mount.target
        )));
    };
    if !super::shared::private(host) {
        return Err(SandboxRefusal::new(
            SandboxDenialReason::RestrictionUnavailable,
            "the folder an agent program's conversation is kept in is not its person's alone",
        ));
    }
    Ok(host)
}

/// Where `mount`, a `TOOLCHAIN` or a `NAMED_FILE` mount, is on the host, judged again as at
/// the host's start: what the host bound for its target, canonical still,
/// a directory or a file as it is said to be, and none of the reserved directories; otherwise refused.
fn toolchain_folder<'a>(
    mount: &oath_core::sandbox::SandboxMount,
    bindings: &'a HostBindings,
) -> Result<&'a Path, SandboxRefusal> {
    let Some(host) = bindings
        .toolchain
        .as_ref()
        .and_then(|t| t.folders.get(&mount.target))
    else {
        return Err(unenforced(&format!(
            "a toolchain folder at {}, which this host binds none for",
            mount.target
        )));
    };
    let is_file = mount.source == MountSource::NamedFile;
    let holds = std::fs::canonicalize(host).is_ok_and(|now| now == *host)
        && std::fs::symlink_metadata(host)
            .is_ok_and(|m| if is_file { m.is_file() } else { m.is_dir() });
    if !holds {
        return Err(SandboxRefusal::new(
            SandboxDenialReason::BackendFailed,
            format!(
                "the toolchain folder at {} changed before its sandbox was built",
                mount.target
            ),
        ));
    }
    // Bound read-only, so judged as it was at the host's start: a program the
    // host runs may be in it.
    bindings
        .reserved
        .for_reading()
        .check_root(host)
        .map_err(|refused| {
            SandboxRefusal::new(
                SandboxDenialReason::RestrictionUnavailable,
                format!(
                    "the toolchain folder at {} cannot be bound: {refused}",
                    mount.target
                ),
            )
        })?;
    Ok(host)
}

/// Where the build cache is on the host: what the host bound, a directory
/// that is no link and this user's own alone; otherwise refused.
fn build_cache(bindings: &HostBindings) -> Result<&Path, SandboxRefusal> {
    let Some(cache) = bindings.toolchain.as_ref().and_then(|t| t.cache.as_ref()) else {
        return Err(unenforced("a build cache, which this host binds none for"));
    };
    own_directory(&cache.host, "the build cache")
}

/// Where a server's own home is on the host, judged as the build cache is.
fn server_home(bindings: &HostBindings) -> Result<&Path, SandboxRefusal> {
    let Some(home) = bindings.toolchain.as_ref().and_then(|t| t.home.as_ref()) else {
        return Err(unenforced(
            "a server's own home, which this host binds none for",
        ));
    };
    own_directory(home, "a server's own home")
}

/// `host`, `what` it is, where it is a directory that is no link and this user's own alone.
fn own_directory<'a>(host: &'a Path, what: &str) -> Result<&'a Path, SandboxRefusal> {
    use std::os::unix::fs::MetadataExt as _;
    let own = std::fs::symlink_metadata(host).is_ok_and(|m| {
        m.is_dir() && m.uid() == rustix::process::geteuid().as_raw() && m.mode() & 0o077 == 0
    });
    if !own {
        return Err(SandboxRefusal::new(
            SandboxDenialReason::BackendFailed,
            format!("{what} is not a directory of this user's alone"),
        ));
    }
    Ok(host)
}

/// Where on the host the path a mask's `target` names is: in the workspace,
/// or, in a toolchain folder `spec` mounts, the deepest that holds it. `None`
/// for one in neither, or not a plain path below one.
fn masked_host(spec: &SandboxSpec, bindings: &HostBindings, target: &str) -> Option<PathBuf> {
    if let Some(relative) = protected_relative(target) {
        return Some(bindings.workspace_root.join(relative));
    }
    let folder = spec
        .mounts
        .iter()
        .filter(|m| m.source == MountSource::Toolchain)
        .filter_map(|m| {
            let rest = target.strip_prefix(&m.target)?.strip_prefix('/')?;
            Some((m, rest))
        })
        .max_by_key(|(m, _)| m.target.len())?;
    let (mount, relative) = folder;
    let plain = !relative.is_empty()
        && relative
            .split('/')
            .all(|c| !matches!(c, "" | "." | "..") && !c.contains('\0'));
    let host = bindings
        .toolchain
        .as_ref()
        .and_then(|t| t.folders.get(&mount.target))?;
    plain.then(|| host.join(relative))
}

/// A spec's network is enforced as it says, or refused.
///
/// `OFF` names none of the gateway's mounts or variables. `GATEWAY` names at
/// least one destination, the proxy variables beside the constants, the
/// gateway's socket and the forwarder's executable once each at their fixed
/// places, and certificate roots only where the host keeps them; and it
/// needs a gateway, which only a host that runs one binds: without one it is
/// refused `RESTRICTION_UNAVAILABLE`, that process alone (row). A spec whose
/// process holds a stand-in also names, once, the bundle of the system's roots
/// and the host's authority at its fixed place, and the variables naming it,
/// which no other spec names; and needs the gateway's bundle bound, which a
/// host keeping no authority cannot.
fn check_gateway(spec: &SandboxSpec, bindings: &HostBindings) -> Result<(), SandboxRefusal> {
    use oath_core::sandbox::NetworkPolicy;
    let failed = |why: &str| SandboxRefusal::new(SandboxDenialReason::BackendFailed, why);
    // The gateway's own mounts: the Landlock step's executable, the one an
    // agent program reaches the host's tools by and the one that reads a file from
    // outside, each a `HOST_BINARY` at its own place, are checked apart
    // ([`check_landlock`], [`check_tools`], [`check_reader`]).
    let gateways = || {
        spec.mounts.iter().filter(|m| {
            !(m.source == MountSource::HostBinary
                && [
                    super::landlock::target(spec),
                    crate::program_agent::tools_link::TARGET,
                    super::reader::TARGET,
                ]
                .contains(&m.target.as_str()))
        })
    };
    let count = |source: MountSource| gateways().filter(|m| m.source == source).count();
    let mut environment: Vec<&str> = ENVIRONMENT.iter().map(|(name, _)| *name).collect();
    let stand_in = super::holds_stand_in(spec);
    let bundles = spec
        .mounts
        .iter()
        .filter(|m| {
            m.source == MountSource::CertificateBundle
                && m.target == crate::egress::AUTHORITY_BUNDLE_TARGET
        })
        .count();
    match &spec.network {
        NetworkPolicy::Off => {
            if count(MountSource::EgressSocket)
                + count(MountSource::HostBinary)
                + count(MountSource::CertificateBundle)
                > 0
            {
                return Err(failed(
                    "a sandbox with no network names the gateway's mounts",
                ));
            }
        }
        NetworkPolicy::Gateway {
            destinations,
            local_network,
        } => {
            if destinations.is_empty()
                && local_network.is_empty()
                && spec.browser.is_none()
                && !super::reaches_openly(spec)
            {
                return Err(failed("a sandbox's gateway names no destination"));
            }
            environment.extend(
                crate::egress::PROXY_ENVIRONMENT
                    .iter()
                    .map(|(name, _)| *name),
            );
            let at = |source: MountSource, target: &str| {
                gateways()
                    .filter(|m| m.source == source)
                    .all(|m| m.target == target && m.access == MountAccess::ReadOnly)
                    && count(source) == 1
            };
            if !at(MountSource::EgressSocket, crate::egress::SOCKET_TARGET)
                || !at(MountSource::HostBinary, crate::egress::FORWARDER_TARGET)
            {
                return Err(failed(
                    "a sandbox's gateway is not one socket and one forwarder, read-only, at \
                     their places",
                ));
            }
            if spec
                .mounts
                .iter()
                .filter(|m| m.source == MountSource::CertificateBundle)
                .any(|m| {
                    m.access != MountAccess::ReadOnly
                        || !(bindings.layout.certificates().contains(&m.target)
                            || (stand_in && m.target == crate::egress::AUTHORITY_BUNDLE_TARGET))
                })
            {
                return Err(failed(
                    "a certificate root is not one the host keeps, or is not read-only",
                ));
            }
            // The host's authority is trusted by a stand-in's sandbox, once,
            // and by no other.
            if bundles != usize::from(stand_in) {
                return Err(failed(
                    "the host's authority is bundled into a sandbox holding no stand-in, or \
                     not exactly once into one that does",
                ));
            }
            if stand_in {
                environment.extend(
                    crate::egress::AUTHORITY_ENVIRONMENT
                        .iter()
                        .map(|(name, _)| *name),
                );
            }
            if bindings.egress.is_none() {
                return Err(unenforced(
                    "network through an egress gateway, which this host does not run for it",
                ));
            }
            if stand_in
                && bindings
                    .egress
                    .as_ref()
                    .is_none_or(|e| e.authority_bundle.is_none())
            {
                return Err(unenforced(
                    "a stand-in, whose gateway this host runs without its authority",
                ));
            }
        }
    }
    // The build cache's variables after the rest.
    environment.extend(
        cache_variables(spec, bindings)
            .into_iter()
            .map(|(name, _)| name),
    );
    if spec.environment.iter().map(String::as_str).ne(environment) {
        return Err(failed("the spec's environment is not the backend's"));
    }
    Ok(())
}

/// What a worker's commands share holds together, or is refused: a spec saying
/// its loopback is shared names the `/tmp` they share once, writable, at its
/// place, and one that does not names none; and it is what this host bound, a
/// folder of its person's alone.
fn check_shared(spec: &SandboxSpec, bindings: &HostBindings) -> Result<(), SandboxRefusal> {
    let failed = |why: &str| SandboxRefusal::new(SandboxDenialReason::BackendFailed, why);
    if spec.shared_loopback != bindings.shared.is_some() {
        return Err(failed(
            "whether a sandbox shares its loopback is not what this host bound for it",
        ));
    }
    let folders: Vec<&oath_core::sandbox::SandboxMount> = spec
        .mounts
        .iter()
        .filter(|m| m.source == MountSource::WorkerTmp)
        .collect();
    let held_together = match folders.as_slice() {
        [] => !spec.shared_loopback,
        [folder] => {
            spec.shared_loopback
                && folder.target == super::TMP_TARGET
                && folder.access == MountAccess::ReadWrite
        }
        _ => false,
    };
    if !held_together {
        return Err(failed(
            "a sandbox that shares its loopback names the /tmp shared with it once, writable, \
             at its place, and no other does",
        ));
    }
    if bindings
        .shared
        .as_ref()
        .is_some_and(|shared| !super::shared::private(shared.tmp()))
    {
        return Err(SandboxRefusal::new(
            SandboxDenialReason::RestrictionUnavailable,
            "the folder a worker's commands share as /tmp is not its person's alone",
        ));
    }
    Ok(())
}

/// The host's tools for an agent program hold together, or are refused: their
/// socket and what reaches it, once each, read-only, at their places, or
/// neither; and in no sandbox that shares its loopback, which is a command's
/// and never the program's.
fn check_tools(spec: &SandboxSpec, bindings: &HostBindings) -> Result<(), SandboxRefusal> {
    use crate::program_agent::tools_link;
    let failed = |why: &str| SandboxRefusal::new(SandboxDenialReason::BackendFailed, why);
    let named = |source: MountSource, target: &str| {
        spec.mounts
            .iter()
            .filter(|m| {
                (m.source == source && source == MountSource::ToolsSocket) || m.target == target
            })
            .map(|m| m.source == source && m.target == target && m.access == MountAccess::ReadOnly)
            .collect::<Vec<_>>()
    };
    let socket = named(MountSource::ToolsSocket, tools_link::SOCKET_TARGET);
    let link = named(MountSource::HostBinary, tools_link::TARGET);
    match (socket.as_slice(), link.as_slice()) {
        ([], []) => return Ok(()),
        ([true], [true]) => {}
        _ => {
            return Err(failed(
                "the host's tools are not one socket and what reaches it, read-only, at their \
                 places",
            ));
        }
    }
    if spec.shared_loopback {
        return Err(failed(
            "a sandbox that shares its loopback, a command's, names the host's tools",
        ));
    }
    if bindings.tools.is_none() {
        return Err(unenforced("the host's tools, which it does not serve"));
    }
    Ok(())
}

/// What reads a file from outside is the host's executable once, read-only, at its
/// place, in a sandbox that shows nothing it may write but what is its own, reaches
/// nothing and holds no secret; or it is refused.
fn check_reader(spec: &SandboxSpec, bindings: &HostBindings) -> Result<(), SandboxRefusal> {
    let named: Vec<&oath_core::sandbox::SandboxMount> = spec
        .mounts
        .iter()
        .filter(|m| m.target == super::reader::TARGET)
        .collect();
    let held: Vec<&oath_core::sandbox::SandboxMount> = spec
        .mounts
        .iter()
        .filter(|m| m.source == MountSource::LookedAt)
        .collect();
    // One recording, at the one place, for the process that reads one and for no other.
    let held_as_named = match held.as_slice() {
        [] => bindings.looked_at.is_none(),
        [one] => {
            !named.is_empty()
                && bindings.looked_at.is_some()
                && one.access == MountAccess::ReadOnly
                && one.target == super::reader::file_target()
        }
        _ => false,
    };
    if !held_as_named {
        return Err(SandboxRefusal::new(
            SandboxDenialReason::BackendFailed,
            "a recording held open is not one reader's alone, read-only, at its place",
        ));
    }
    if named.is_empty() {
        return Ok(());
    }
    let alone = matches!(named.as_slice(), [one] if one.source == MountSource::HostBinary
        && one.access == MountAccess::ReadOnly);
    let writes = spec.mounts.iter().any(|m| {
        m.access == MountAccess::ReadWrite
            && !matches!(
                m.source,
                MountSource::PrivateTmpfs | MountSource::Proc | MountSource::Dev
            )
    });
    let reaches = spec.network != oath_core::sandbox::NetworkPolicy::Off
        || spec.shared_loopback
        || !spec.secrets.is_empty()
        || spec.given.is_some()
        || bindings.tools.is_some()
        || bindings.egress.is_some();
    if !alone || writes || reaches {
        return Err(SandboxRefusal::new(
            SandboxDenialReason::BackendFailed,
            "what reads a file from outside is given more than the file",
        ));
    }
    if bindings.reader.is_none() {
        return Err(unenforced("the reading of a file, which it does not do"));
    }
    Ok(())
}

/// A browser of the host's holds together, or is refused: its filter and no other's
/// names it, and its sandbox shows nothing of a project, holds no secret, is given
/// none of the host's tools and reaches what it does through a gateway alone; its
/// agent's own pages are on the loopback its agent shares, and no other browser is.
fn check_browser(spec: &SandboxSpec, bindings: &HostBindings) -> Result<(), SandboxRefusal> {
    use oath_core::sandbox::{BrowserPages, SyscallFilterName};
    let failed = |why: &str| SandboxRefusal::new(SandboxDenialReason::BackendFailed, why);
    let filtered = spec
        .syscall_filter
        .is_some_and(|filter| filter.name == SyscallFilterName::Browser);
    let folders: Vec<_> = spec
        .mounts
        .iter()
        .filter(|m| m.source == MountSource::BrowserFiles)
        .collect();
    let Some(pages) = spec.browser else {
        return if filtered || !folders.is_empty() || bindings.files.is_some() {
            Err(failed(
                "a sandbox that is no browser's names a browser's filter or its folder",
            ))
        } else {
            Ok(())
        };
    };
    let passes = matches!(folders.as_slice(), [folder]
        if folder.target == super::BROWSER_FILES_TARGET
            && folder.access == MountAccess::ReadWrite);
    if !passes
        || !bindings
            .files
            .as_deref()
            .is_some_and(super::shared::private)
    {
        return Err(SandboxRefusal::new(
            SandboxDenialReason::RestrictionUnavailable,
            "the folder a browser and its host pass files by is not this user's alone",
        ));
    }
    let shows = spec.mounts.iter().any(|m| {
        !matches!(
            m.source,
            MountSource::HostSystem
                | MountSource::Proc
                | MountSource::Dev
                | MountSource::LocalNames
                | MountSource::PrivateTmpfs
                | MountSource::WorkerTmp
                | MountSource::BrowserFiles
                | MountSource::ExtensionPackage
                | MountSource::CertificateBundle
                | MountSource::EgressSocket
                | MountSource::HostBinary
        )
    });
    if !filtered
        || shows
        || !super::has_browser_steps(spec)
        || !spec.secrets.is_empty()
        || spec.given.is_some()
        || bindings.tools.is_some()
        || spec.network == oath_core::sandbox::NetworkPolicy::Off
        || spec.shared_loopback != (pages == BrowserPages::Own)
    {
        return Err(failed("a browser's sandbox is not what one is given"));
    }
    Ok(())
}

/// A spec's `landlock?` holds together, or is refused: `APPLIED` names the
/// step's executable once, read-only, at its place, which the mount's own arm
/// binds from the host's step, refusing it `RESTRICTION_UNAVAILABLE` without
/// one; `UNAVAILABLE`, or nothing, names no step, since nothing is applied.
fn check_landlock(spec: &SandboxSpec) -> Result<(), SandboxRefusal> {
    use oath_core::sandbox::LandlockRestriction;
    let steps: Vec<&oath_core::sandbox::SandboxMount> = spec
        .mounts
        .iter()
        .filter(|m| {
            [super::landlock::TARGET, super::landlock::BROWSERS_TARGET].contains(&m.target.as_str())
        })
        .collect();
    let applied = spec.landlock == Some(LandlockRestriction::Applied);
    if !applied {
        if steps.is_empty() {
            return Ok(());
        }
        return Err(SandboxRefusal::new(
            SandboxDenialReason::BackendFailed,
            "a sandbox not restricted by Landlock names Landlock's step",
        ));
    }
    if !matches!(steps.as_slice(), [step] if step.source == MountSource::HostBinary
        && step.access == MountAccess::ReadOnly
        && step.target == super::landlock::target(spec))
    {
        return Err(SandboxRefusal::new(
            SandboxDenialReason::BackendFailed,
            "a sandbox restricted by Landlock does not name its step once, read-only, at its place",
        ));
    }
    Ok(())
}

/// A workspace binding that is or holds a reserved directory is refused, as
/// `RESTRICTION_UNAVAILABLE`, defence in depth for a root recorded before
/// the rule that refuses it at its opening. One lying within the host's data
/// directory is not, since a child's view is made there.
fn refuse_reserved_workspace(
    spec: &SandboxSpec,
    bindings: &HostBindings,
) -> Result<(), SandboxRefusal> {
    if !spec
        .mounts
        .iter()
        .any(|m| m.source == MountSource::Workspace)
    {
        return Ok(());
    }
    bindings
        .reserved
        .check_binding(&bindings.workspace_root)
        .map_err(|refused| {
            SandboxRefusal::new(
                SandboxDenialReason::RestrictionUnavailable,
                format!("the workspace cannot be bound: {refused}"),
            )
        })
}

/// The workspace-relative path a protected path's target names, if it names
/// one: below the workspace's target, every component a plain name.
fn protected_relative(target: &str) -> Option<&str> {
    let relative = target
        .strip_prefix(super::WORKSPACE_TARGET)?
        .strip_prefix('/')?;
    (!relative.is_empty()
        && relative
            .split('/')
            .all(|c| !matches!(c, "" | "." | "..") && !c.contains('\0')))
    .then_some(relative)
}

/// A spec must name every cgroup limit, each within what the kernel takes:
/// every sandbox runs with its memory, task and CPU bounds, and a spec naming
/// none, as one recorded before specs named their limits does, is refused as
/// `RESTRICTION_UNAVAILABLE` rather than launched with limits nobody asked for.
fn require_cgroup_limits(spec: &SandboxSpec) -> Result<(), SandboxRefusal> {
    let limits = spec.limits;
    let (Some(memory), Some(_swap), Some(tasks), Some(weight)) = (
        limits.memory_max_bytes,
        limits.memory_swap_max_bytes,
        limits.tasks_max,
        limits.cpu_weight,
    ) else {
        return Err(SandboxRefusal::new(
            SandboxDenialReason::RestrictionUnavailable,
            "the spec does not name every cgroup limit: memory, swap, tasks and CPU weight",
        ));
    };
    if memory == 0 || tasks == 0 || !(1..=10_000).contains(&weight) {
        return Err(SandboxRefusal::new(
            SandboxDenialReason::BackendFailed,
            format!("cgroup limits out of range: memory {memory}, tasks {tasks}, weight {weight}"),
        ));
    }
    Ok(())
}

/// Where a restricted sandbox may still connect to a named socket made outside
/// it: its gateway's, the host's tools', and those another command of its
/// worker made in the `/tmp` they share, where nothing but such a command makes
/// one ([`super::shared`]).
fn allowed_sockets(spec: &SandboxSpec) -> Vec<&'static str> {
    spec.mounts
        .iter()
        .filter_map(|m| match m.source {
            MountSource::EgressSocket => Some(crate::egress::SOCKET_TARGET),
            MountSource::ToolsSocket => Some(crate::program_agent::tools_link::SOCKET_TARGET),
            MountSource::WorkerTmp => Some(super::TMP_TARGET),
            _ => None,
        })
        .collect()
}

fn unenforced(what: &str) -> SandboxRefusal {
    SandboxRefusal::new(
        SandboxDenialReason::RestrictionUnavailable,
        format!("the spec names {what}"),
    )
}

impl BubblewrapBackend {
    /// The limit-setting prefix that runs inside the sandbox, ending in `--`: from a
    /// browser's own place in its sandbox.
    #[must_use]
    pub fn wrapper(spec: &SandboxSpec) -> Vec<OsString> {
        let limits = spec.limits;
        let prlimit = if super::has_browser_steps(spec) {
            super::BROWSER_PRLIMIT
        } else {
            PRLIMIT
        };
        let both = |flag: &str, value: u64| OsString::from(format!("--{flag}={value}:{value}"));
        vec![
            prlimit.into(),
            both("nproc", limits.max_processes),
            both("nofile", limits.max_open_files),
            both("fsize", limits.max_file_size_bytes),
            both("core", limits.core_dump_bytes),
            "--".into(),
        ]
    }

    /// [`BubblewrapBackend::wrapper`]; for a sandbox restricted by Landlock
    /// its step next, which restricts itself and then replaces itself with
    /// what follows, so the forwarder and the command are restricted alike,
    /// what this host puts there to be connected to alone allowed
    /// (`allowed_sockets`); and for a
    /// sandbox with network the forwarder's start before the command
    /// ([`EGRESS_SCRIPT`]): `/bin/sh` inside the sandbox, under its filter, in
    /// its cgroup and its limits, runs the forwarder's first step and waits for
    /// it to say it is listening, then replaces itself with the command, which
    /// so keeps the place the namespace's init gave it.
    #[must_use]
    pub fn wrapper_with(spec: &SandboxSpec, bindings: &HostBindings) -> Vec<OsString> {
        let mut out = Self::steps(spec, bindings);
        // What its person gave it is given last, so that none of it is what the steps before are run by.
        out.extend(crate::given::step(spec.given.as_ref()));
        out
    }

    fn steps(spec: &SandboxSpec, bindings: &HostBindings) -> Vec<OsString> {
        let mut out = Self::wrapper(spec);
        if spec.landlock == Some(oath_core::sandbox::LandlockRestriction::Applied)
            && let Some(step) = &bindings.landlock
        {
            out.extend(step.command(super::landlock::target(spec), &allowed_sockets(spec)));
        }
        if spec.network == oath_core::sandbox::NetworkPolicy::Off {
            return out;
        }
        let Some(egress) = &bindings.egress else {
            return out;
        };
        let start = egress
            .forwarder
            .start_command(bindings.shared.as_ref().map(|s| s.proxy()));
        let shell = if super::has_browser_steps(spec) {
            super::BROWSER_SHELL
        } else {
            TRAMPOLINE_SHELL
        };
        out.extend([
            shell.into(),
            "-c".into(),
            EGRESS_SCRIPT.into(),
            EGRESS_SCRIPT_NAME.into(),
            start.len().to_string().into(),
        ]);
        out.extend(start);
        out
    }

    /// The trampoline's argument vector, after the shell: the script, its
    /// name, the cgroup, the score its processes are given in the kernel's
    /// choice under memory pressure, whether a process's secrets are on
    /// descriptor 4, bubblewrap and its arguments, whether the command waits
    /// until its covers are watched, and the command. Pure, so the launch can
    /// be read and tested without running anything.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn trampoline_arguments(
        prepared: &PreparedSandbox,
        cgroup: &Path,
        oom_score_adj: i32,
        secrets: bool,
        held: bool,
        cwd: &str,
        program: &str,
        args: &[String],
    ) -> Vec<OsString> {
        let mut out: Vec<OsString> = vec![
            "-c".into(),
            TRAMPOLINE.into(),
            TRAMPOLINE_NAME.into(),
            cgroup.into(),
            oom_score_adj.to_string().into(),
            if secrets {
                super::secret_environment::SECRETS_FD.into()
            } else {
                OsString::new()
            },
        ];
        // Joined before bubblewrap builds anything, so everything it builds
        // is in it.
        if prepared.shared.is_some() {
            out.extend(super::shared::Shared::joining());
        }
        out.push(prepared.launcher.clone().into());
        out.extend(prepared.options.iter().cloned());
        // After the environment's constants, so the values join them; never
        // a value itself.
        if secrets {
            out.push("--args".into());
            out.push(super::secret_environment::SECRETS_FD.into());
        }
        if held {
            out.push("--block-fd".into());
            out.push(HOLD_FD.into());
        }
        out.push("--chdir".into());
        out.push(cwd.into());
        out.push("--".into());
        out.extend(prepared.wrapper.iter().cloned());
        out.push(program.into());
        out.extend(args.iter().map(OsString::from));
        out
    }

    /// The trampoline's command: its arguments, an empty environment, and
    /// the filter's description, and a process's secrets', mapped onto
    /// descriptors 3 and 4 of the launcher alone; and `hold`, what the command
    /// waits on before it begins.
    #[cfg(target_os = "linux")]
    fn command(
        prepared: &PreparedSandbox,
        cgroup: &Path,
        secrets: Option<&super::secret_environment::SealedSecrets>,
        hold: Option<std::os::fd::OwnedFd>,
        cwd: &str,
        program: &str,
        args: &[String],
    ) -> std::io::Result<tokio::process::Command> {
        use command_fds::{CommandFdExt as _, FdMapping};
        let mut command = tokio::process::Command::new(TRAMPOLINE_SHELL);
        command
            .args(Self::trampoline_arguments(
                prepared,
                cgroup,
                super::oom_score_adj_for_sandboxes(),
                secrets.is_some(),
                hold.is_some(),
                cwd,
                program,
                args,
            ))
            // The trampoline's environment, and so bubblewrap's, is emptied
            // too. Neither needs anything from the host's, and `--clearenv`
            // covers only the command, the trampoline's own exports included.
            .env_clear()
            .stdin(Stdio::null())
            .kill_on_drop(true);
        let mut mappings = vec![
            FdMapping {
                parent_fd: prepared.sealed_filter.reopen()?,
                child_fd: FILTER_DESCRIPTOR,
            },
            FdMapping {
                parent_fd: super::names::descriptor()?,
                child_fd: super::names::DESCRIPTOR,
            },
        ];
        if let Some(secrets) = secrets {
            mappings.push(FdMapping {
                parent_fd: secrets.reopen()?,
                child_fd: SECRETS_DESCRIPTOR,
            });
        }
        if let Some(parent_fd) = hold {
            mappings.push(FdMapping {
                parent_fd,
                child_fd: HOLD_DESCRIPTOR,
            });
        }
        // The host's own executable, for each mount bound from its
        // descriptor, which bubblewrap closes once bound.
        for (child_fd, executable) in &prepared.executables {
            if let Some(parent_fd) = executable.descriptor_for_launch()? {
                mappings.push(FdMapping {
                    parent_fd,
                    child_fd: *child_fd,
                });
            }
        }
        if let Some(held) = &prepared.looked_at {
            mappings.push(FdMapping {
                parent_fd: held.file().try_clone()?.into(),
                child_fd: TOOLS_DESCRIPTOR,
            });
        }
        if let Some(shared) = &prepared.shared {
            for (child_fd, parent_fd) in shared.descriptors()? {
                mappings.push(FdMapping {
                    parent_fd,
                    child_fd,
                });
            }
        }
        command
            .fd_mappings(mappings)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok(command)
    }

    /// Launch `true` inside `prepared`, through the trampoline, in a cgroup
    /// of its own with the spec's limits, and report how it went.
    #[cfg(target_os = "linux")]
    async fn trial(&self, prepared: &PreparedSandbox) -> Result<(), Trial> {
        use tokio::io::AsyncReadExt as _;
        let subtree = super::cgroup::HostSubtree::host().map_err(Trial::Refused)?;
        // Named for this host process too, so a cgroup a dead predecessor
        // left in a subtree it shared is never this trial's.
        let name = super::cgroup::preflight_cgroup_name(
            std::process::id(),
            PREFLIGHTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        );
        let cgroup = subtree.sandbox(&name, &prepared.spec.limits).map_err(|e| {
            Trial::Refused(SandboxRefusal::new(
                SandboxDenialReason::RestrictionUnavailable,
                format!("the sandbox's cgroup could not be made: {e}"),
            ))
        })?;
        let mut command = Self::command(prepared, cgroup.path(), None, None, "/", "true", &[])
            .map_err(|e| {
                Trial::Refused(SandboxRefusal::new(
                    SandboxDenialReason::RestrictionUnavailable,
                    format!("the syscall filter could not be given to the launch: {e}"),
                ))
            })?;
        command.stdout(Stdio::null()).stderr(Stdio::piped());
        let child =
            launcher::spawn(command).map_err(|e| Trial::Failed(Some(e.kind()), e.to_string()))?;
        // Held as a launched sandbox is, so a trial dropped half way, its
        // caller's future dropped, ends what it launched.
        let mut child = SandboxedChild::new(
            Spawned::placed(child, cgroup),
            std::sync::Arc::new(self.clone()),
        );
        let mut stderr_pipe = child.stderr.take();
        let finished = tokio::time::timeout(PREFLIGHT_TIMEOUT, async {
            let mut stderr = Vec::new();
            let (waited, _) = tokio::join!(child.wait(), async {
                if let Some(pipe) = stderr_pipe.as_mut() {
                    let _ = pipe.read_to_end(&mut stderr).await;
                }
            });
            (waited, stderr)
        })
        .await;
        match finished {
            Err(_) => {
                // Ended as a stop ends a sandbox, not dropped, so the trial
                // reports only once nothing it launched is running.
                self.stop(&mut child).await;
                Err(Trial::Failed(
                    None,
                    "the launcher did not finish in time".to_owned(),
                ))
            }
            Ok((Err(e), _)) => Err(Trial::Failed(Some(e.kind()), e.to_string())),
            Ok((Ok(status), _)) if status.success() => Ok(()),
            Ok((Ok(status), stderr)) if status.code() == Some(TRAMPOLINE_REFUSED) => {
                Err(Trial::Refused(SandboxRefusal::new(
                    SandboxDenialReason::RestrictionUnavailable,
                    String::from_utf8_lossy(&stderr).trim().to_owned(),
                )))
            }
            Ok((Ok(status), stderr)) => Err(Trial::Failed(
                None,
                format!("{status}: {}", String::from_utf8_lossy(&stderr).trim()),
            )),
        }
    }

    fn prepared(
        &self,
        spec: &SandboxSpec,
        bindings: &HostBindings,
    ) -> Result<PreparedSandbox, SandboxRefusal> {
        // The filter the spec names, built before anything else, so a spec
        // naming none, or one this host has no program for, is refused
        // before a trial runs, and sealed for the trampoline.
        #[cfg(target_os = "linux")]
        let syscall_filter = super::syscall_filter::program_for_launch(spec)?;
        #[cfg(target_os = "linux")]
        let sealed_filter = super::syscall_filter::sealed(&syscall_filter).map_err(|e| {
            SandboxRefusal::new(
                SandboxDenialReason::RestrictionUnavailable,
                format!("the syscall filter could not be sealed: {e}"),
            )
        })?;
        #[cfg(not(target_os = "linux"))]
        return Err(SandboxRefusal::new(
            SandboxDenialReason::RestrictionUnavailable,
            "the syscall filter is built for Linux alone",
        ));
        #[cfg(target_os = "linux")]
        Ok(PreparedSandbox {
            spec: spec.clone(),
            launcher: self.launcher.clone(),
            options: Self::options(spec, bindings)?,
            wrapper: Self::wrapper_with(spec, bindings),
            masks: bindings.masks.clone(),
            executables: host_binary_descriptors(spec, bindings),
            looked_at: bindings.looked_at.clone(),
            shared: bindings.shared.clone(),
            covers: bindings
                .masks
                .as_ref()
                .filter(|_| super::covers::plan::shows_covers(spec))
                .map(|masks| super::covers::watch::Plan::of(spec, bindings, masks))
                .transpose()
                .map_err(|e| {
                    SandboxRefusal::new(
                        SandboxDenialReason::BackendFailed,
                        format!("a folder it is shown cannot be held open: {e}"),
                    )
                })?
                .flatten(),
            syscall_filter,
            sealed_filter,
        })
    }

    fn unavailable(&self) -> Option<SandboxRefusal> {
        if !self.launcher.is_file() {
            return Some(SandboxRefusal::new(
                SandboxDenialReason::BackendUnavailable,
                format!("bubblewrap is not installed at {}", self.launcher.display()),
            ));
        }
        if !Path::new(TRAMPOLINE_SHELL).is_file() {
            return Some(SandboxRefusal::new(
                SandboxDenialReason::BackendUnavailable,
                format!("{TRAMPOLINE_SHELL}, which launches every sandbox, is not installed"),
            ));
        }
        if !Path::new(PRLIMIT).is_file() {
            return Some(SandboxRefusal::new(
                SandboxDenialReason::RestrictionUnavailable,
                format!("{PRLIMIT} is not installed, so resource limits cannot be applied"),
            ));
        }
        // The host's cgroup subtree, found or made at its first launch.
        #[cfg(target_os = "linux")]
        if let Err(refusal) = super::cgroup::HostSubtree::host() {
            return Some(refusal);
        }
        None
    }

    /// The refusal a failed trial is, `failed_as` for one bubblewrap itself
    /// reported.
    #[cfg(target_os = "linux")]
    fn refusal(trial: Trial, failed_as: SandboxDenialReason) -> SandboxRefusal {
        match trial {
            Trial::Refused(refusal) => refusal,
            Trial::Failed(kind, detail) => {
                let reason = if kind == Some(std::io::ErrorKind::NotFound) {
                    SandboxDenialReason::BackendUnavailable
                } else {
                    failed_as
                };
                SandboxRefusal::new(reason, detail)
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl BubblewrapBackend {
    /// Launch `command` through the trampoline into a cgroup of its own,
    /// `sandbox-<sandbox id>`, made with the spec's limits first. In a sandbox
    /// with a cover the command begins once its covers are watched, and one
    /// whose covers cannot be is ended before it does
    /// ([`super::covers::watch::Watching`]).
    fn launch(
        &self,
        prepared: &PreparedSandbox,
        sandbox: SandboxId,
        cwd: &str,
        command: &CommandLine,
        stdin: bool,
        secrets: Option<super::secret_environment::SealedSecrets>,
    ) -> std::io::Result<Spawned> {
        let subtree = super::cgroup::HostSubtree::host()
            .map_err(|refusal| std::io::Error::other(refusal.detail))?;
        let cgroup = subtree.sandbox(&cgroup_name(sandbox), &prepared.spec.limits)?;
        // Held here until the child is: a launch that fails part way kills it
        // before what its command waits on is let go of.
        let (hold, release) = match &prepared.covers {
            Some(_) => {
                let (hold, release) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
                (Some(hold), Some(release))
            }
            None => (None, None),
        };
        let mut launch = Self::command(
            prepared,
            cgroup.path(),
            secrets.as_ref(),
            hold,
            cwd,
            &command.program,
            &command.args,
        )?;
        if stdin {
            launch.stdin(Stdio::piped());
        }
        launch.stdout(Stdio::piped()).stderr(Stdio::piped());
        let child = launcher::spawn(launch)?;
        let watched = match (&prepared.covers, release, child.id()) {
            (Some(plan), Some(release), Some(launcher)) => {
                let falls = std::sync::Arc::new(super::Falls::default());
                let told = std::sync::Arc::clone(&falls);
                let launched = super::covers::watch::Launched { launcher, release };
                let watching = super::covers::watch::Watching::launched(
                    plan.clone(),
                    launched,
                    cgroup.path(),
                    std::sync::Arc::new(move |fell| told.fell(fell)),
                )?;
                Some((watching, falls))
            }
            _ => None,
        };
        Ok(Spawned::placed(child, cgroup)
            .holding(secrets)
            .watched(watched))
    }

    /// The sealed `--setenv` arguments of `secrets`, which must be exactly
    /// the values of the references `prepared`'s spec names, in its order: no
    /// value reaches a process its spec does not name.
    fn sealed_secrets(
        prepared: &PreparedSandbox,
        secrets: &[(&str, &oath_core::secret::Secret)],
    ) -> std::io::Result<Option<super::secret_environment::SealedSecrets>> {
        let spec = &prepared.spec;
        let given = spec.given.iter().flat_map(|given| {
            let arguments = given.arguments.iter();
            (given.variables.iter())
                .map(|name| format!("{}{name}", crate::given::PREFIX))
                .chain(arguments.map(|at| format!("{}{at}", crate::given::ARGUMENT)))
        });
        let named: Vec<String> = (spec.secrets.iter().map(|r| r.variable.clone()))
            .chain(given)
            .collect();
        if !named
            .iter()
            .eq(secrets.iter().map(|(variable, _)| *variable))
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the values given are not the secret references the sandbox's spec names",
            ));
        }
        if secrets.is_empty() {
            return Ok(None);
        }
        super::secret_environment::SealedSecrets::seal(secrets).map(Some)
    }

    /// The fault matrix's `sandbox.building` ("The fault row"): launch with the
    /// namespace's init held in its setup, before it asks to die with its
    /// parent, as
    /// `a_sandbox_dropped_while_it_is_built_does_not_outlive_its_owner` holds
    /// it (`--file 0` copies standard input, held open, into the sandbox while
    /// it builds it), and end the host there once the init exists. Only in a
    /// build with the failpoints, and only when the point is set.
    #[cfg(feature = "fault-injection")]
    fn spawn_held(
        &self,
        prepared: &PreparedSandbox,
        sandbox: SandboxId,
        cwd: &str,
        command: &CommandLine,
    ) -> std::io::Result<Spawned> {
        let mut held = prepared.clone();
        held.options.extend(
            ["--tmpfs", "/oath-held", "--file", "0", "/oath-held/gate"].map(OsString::from),
        );
        let mut spawned = self.launch(&held, sandbox, cwd, command, true, None)?;
        let gate = spawned.child.stdin.take();
        if let Some(launcher) = spawned.child.id() {
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            while child_of(launcher).is_none() && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        // Open until the host ends, here.
        std::mem::forget(gate);
        oath_core::failpoint!("sandbox.building");
        Ok(spawned)
    }
}

/// The one thread every sandbox is forked from (the module documentation).
#[cfg(target_os = "linux")]
pub(crate) mod launcher {
    use std::sync::mpsc::{Sender, SyncSender, channel, sync_channel};
    use std::sync::{Mutex, OnceLock, PoisonError};

    type Spawned = std::io::Result<tokio::process::Child>;
    type Job = (
        tokio::process::Command,
        tokio::runtime::Handle,
        SyncSender<Spawned>,
    );

    /// The launcher thread's queue, or why it could not be started, made at
    /// the first launch and kept for the life of the process.
    static QUEUE: OnceLock<Result<Mutex<Sender<Job>>, String>> = OnceLock::new();

    /// The launcher thread's name, which a test looks for.
    pub(crate) const THREAD_NAME: &str = "oath-sandbox-launcher";

    /// Spawn `command` from the launcher thread, within the caller's
    /// runtime, so the child's parent, for `--die-with-parent`, is a thread
    /// that lives as long as the host, whichever thread asked.
    ///
    /// # Errors
    ///
    /// Returns the spawn's own failure, or why the launcher thread is not
    /// there: a host without it launches nothing.
    pub(crate) fn spawn(command: tokio::process::Command) -> Spawned {
        let handle = tokio::runtime::Handle::try_current().map_err(|_| {
            std::io::Error::other("a sandbox is launched only within the host's runtime")
        })?;
        let queue = QUEUE
            .get_or_init(|| {
                let (sender, receiver) = channel::<Job>();
                std::thread::Builder::new()
                    .name(THREAD_NAME.to_owned())
                    .spawn(move || {
                        for (mut command, handle, reply) in receiver {
                            let _entered = handle.enter();
                            let _ = reply.send(command.spawn());
                        }
                    })
                    .map(|_| Mutex::new(sender))
                    .map_err(|e| format!("the sandbox launcher thread could not start: {e}"))
            })
            .as_ref()
            .map_err(|why| std::io::Error::other(why.clone()))?;
        let (reply, answer) = sync_channel(1);
        queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .send((command, handle, reply))
            .map_err(|_| std::io::Error::other("the sandbox launcher thread has ended"))?;
        answer
            .recv()
            .map_err(|_| std::io::Error::other("the sandbox launcher thread has ended"))?
    }
}

/// How a preflight trial failed.
#[cfg(target_os = "linux")]
#[derive(Debug)]
enum Trial {
    /// The host could not give the sandbox its cgroup, its limits or its
    /// filter.
    Refused(SandboxRefusal),
    /// The launch failed, or bubblewrap could not build the sandbox.
    Failed(Option<std::io::ErrorKind>, String),
}

#[async_trait]
impl SandboxBackend for BubblewrapBackend {
    fn launcher(&self) -> Option<&Path> {
        Some(&self.launcher)
    }

    fn kind(&self) -> SandboxBackendKind {
        SandboxBackendKind::Bubblewrap
    }

    async fn probe(&self) -> Result<(), SandboxRefusal> {
        if let Some(refusal) = self.unavailable() {
            return Err(refusal);
        }
        // The narrowest sandbox there is: system files and nothing else. If
        // the namespaces cannot be made for this, they cannot be made at all.
        let layout = super::SystemLayout::discover();
        let spec = super::derive_spec(super::WorkspaceAccess::Hidden, false, &layout);
        let bindings = HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            workspace_root: PathBuf::from("/nonexistent"),
            layout,
            python_runtime: None,
            extensions: Default::default(),
            reserved: Default::default(),
            egress: None,
            masks: None,
            landlock: None,
            toolchain: None,
            files: None,
        };
        let prepared = self.prepared(&spec, &bindings)?;
        #[cfg(target_os = "linux")]
        self.trial(&prepared)
            .await
            .map_err(|trial| Self::refusal(trial, SandboxDenialReason::RestrictionUnavailable))?;
        #[cfg(not(target_os = "linux"))]
        let _ = prepared;
        Ok(())
    }

    async fn prepare(
        &self,
        spec: &SandboxSpec,
        bindings: &HostBindings,
    ) -> Result<PreparedSandbox, SandboxRefusal> {
        if let Some(refusal) = self.unavailable() {
            return Err(refusal);
        }
        // A cover falls as what it lies on is replaced from outside, so none
        // is relied on that could not be laid again.
        if !super::covers::plan::covers_of(spec).is_empty()
            && !super::covers::plan::shows_covers(spec)
        {
            return Err(unenforced(
                "a cover over a path of a folder with nothing to lay it again from",
            ));
        }
        let prepared = self.prepared(spec, bindings)?;
        #[cfg(target_os = "linux")]
        self.trial(&prepared)
            .await
            .map_err(|trial| Self::refusal(trial, SandboxDenialReason::BackendFailed))?;
        Ok(prepared)
    }

    /// Launched through the trampoline into a cgroup of its own,
    /// `sandbox-<sandbox id>`, made with the spec's limits first.
    #[cfg(target_os = "linux")]
    fn spawn(
        &self,
        prepared: &PreparedSandbox,
        sandbox: SandboxId,
        cwd: &str,
        command: &CommandLine,
        stdin: bool,
    ) -> std::io::Result<Spawned> {
        self.spawn_with_secrets(prepared, sandbox, cwd, command, stdin, &[])
    }

    /// Launched as [`SandboxBackend::spawn`] launches, its secrets' values
    /// carried on descriptor 4 in a sealed memfd for bubblewrap's `--args`,
    /// never on a command line.
    #[cfg(target_os = "linux")]
    fn spawn_with_secrets(
        &self,
        prepared: &PreparedSandbox,
        sandbox: SandboxId,
        cwd: &str,
        command: &CommandLine,
        stdin: bool,
        secrets: &[(&str, &oath_core::secret::Secret)],
    ) -> std::io::Result<Spawned> {
        let sealed = Self::sealed_secrets(prepared, secrets)?;
        #[cfg(feature = "fault-injection")]
        if oath_core::failpoint::is_set("sandbox.building") && sealed.is_none() {
            return self.spawn_held(prepared, sandbox, cwd, command);
        }
        self.launch(prepared, sandbox, cwd, command, stdin, sealed)
    }

    #[cfg(not(target_os = "linux"))]
    fn spawn(
        &self,
        _prepared: &PreparedSandbox,
        _sandbox: SandboxId,
        _cwd: &str,
        _command: &CommandLine,
        _stdin: bool,
    ) -> std::io::Result<Spawned> {
        Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
    }

    /// The command is the namespace init's child: bubblewrap's init runs it
    /// and does not pass signals on, so the signal goes to the command
    /// itself, opened by pidfd and checked to still be that child.
    #[cfg(target_os = "linux")]
    fn signal(&self, launcher_pid: u32, signal: ProcessSignal) -> std::io::Result<()> {
        let signal = match signal {
            ProcessSignal::Interrupt => rustix::process::Signal::INT,
            ProcessSignal::Terminate => rustix::process::Signal::TERM,
            ProcessSignal::Hangup => rustix::process::Signal::HUP,
            ProcessSignal::Kill => rustix::process::Signal::KILL,
        };
        let Some(init) = child_of(launcher_pid) else {
            // Between the launch and the namespace, or after the end: there is
            // nothing to signal yet, or any more.
            return Ok(());
        };
        let Some(command) = command_of(init) else {
            return Ok(());
        };
        let Some(pid) = rustix::process::Pid::from_raw(i32::try_from(command).unwrap_or(-1)) else {
            return Ok(());
        };
        let Ok(pidfd) = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())
        else {
            return Ok(());
        };
        // Still the init's child once it is held open: a pid reused in
        // between would be someone else.
        if parent_of(command) != Some(init) {
            return Ok(());
        }
        rustix::process::pidfd_send_signal(&pidfd, signal).map_err(std::io::Error::from)
    }

    #[cfg(not(target_os = "linux"))]
    fn signal(&self, _launcher_pid: u32, _signal: ProcessSignal) -> std::io::Result<()> {
        Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
    }

    #[cfg(target_os = "linux")]
    async fn stop(&self, child: &mut SandboxedChild) {
        stop_cgroup(child).await;
    }

    #[cfg(target_os = "linux")]
    fn abandon(&self, child: &mut SandboxedChild) {
        // The launcher first: once it is killed it can start nothing more,
        // and anything it started is in the cgroup, which the kill then
        // ends. The cgroup's own drop removes it once it is empty.
        let _ = child.start_kill();
        if let Some(cgroup) = child.cgroup() {
            let _ = cgroup.kill();
        }
    }
}

/// A sandbox's cgroup's name ([`super::cgroup::sandbox_cgroup_name`]).
#[cfg(target_os = "linux")]
fn cgroup_name(sandbox: SandboxId) -> String {
    super::cgroup::sandbox_cgroup_name(sandbox)
}

/// End a sandbox by its cgroup, and return once nothing in it is running and
/// its launcher is reaped.
///
/// The launcher is killed first: until the trampoline has moved itself, it
/// is outside the cgroup, and once it is killed it can neither move nor
/// start anything. Then `cgroup.kill` ends every process in the cgroup,
/// bubblewrap's, its namespace's init and everything the command started,
/// however it detached; a process killed this way cannot fork. Both are
/// repeated until the cgroup is empty, so nothing that raced the first kill
/// is missed. A child with no cgroup has only its launcher to end.
#[cfg(target_os = "linux")]
async fn stop_cgroup(child: &mut SandboxedChild) {
    let waited = tokio::time::timeout(super::TEARDOWN_LIMIT, async {
        loop {
            let _ = child.start_kill();
            let Some(cgroup) = child.cgroup() else {
                break;
            };
            let _ = cgroup.kill();
            if !cgroup.populated() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let _ = child.wait().await;
    })
    .await;
    if waited.is_err() {
        tracing::warn!(
            "a stopped sandbox did not empty in {:?}; reaping its launcher",
            super::TEARDOWN_LIMIT
        );
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

/// A child of `parent`, read from `/proc`. A sandbox's launcher has one, the
/// namespace's init, and the init has one, the command. The kernel's own lists
/// of them are asked, one for each thread, which costs a hundredth of a look at
/// every process there is, and that only where it keeps none.
#[cfg(target_os = "linux")]
pub(super) fn child_of(parent: u32) -> Option<u32> {
    let mut listed = false;
    for thread in std::fs::read_dir(format!("/proc/{parent}/task"))
        .ok()?
        .flatten()
    {
        if let Ok(children) = std::fs::read_to_string(thread.path().join("children")) {
            listed = true;
            if let Some(child) = children.split_whitespace().next() {
                return child.parse().ok();
            }
        }
    }
    if listed {
        return None;
    }
    std::fs::read_dir("/proc")
        .ok()?
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
        .find(|&pid| parent_of(pid) == Some(parent))
}

/// The command a sandbox's namespace init `init` runs: its child the PID
/// namespace numbers 2, the first the init made. A sandbox with network
/// also has its forwarder's server as the init's child, which the command
/// is told from by that number; with no number to read, an init with one
/// child alone is answered.
#[cfg(target_os = "linux")]
fn command_of(init: u32) -> Option<u32> {
    let children: Vec<u32> = std::fs::read_dir("/proc")
        .ok()?
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
        .filter(|&pid| parent_of(pid) == Some(init))
        .collect();
    if let Some(command) = children.iter().copied().find(|&pid| {
        std::fs::read_to_string(format!("/proc/{pid}/status"))
            .ok()
            .and_then(|status| innermost_pid(&status))
            == Some(2)
    }) {
        return Some(command);
    }
    match children.as_slice() {
        [only] => Some(*only),
        _ => None,
    }
}

/// The last pid a `/proc/<pid>/status`'s `NSpid` line names: the process's
/// number in its innermost PID namespace.
#[cfg(any(target_os = "linux", test))]
fn innermost_pid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("NSpid:"))?
        .split_whitespace()
        .last()?
        .parse()
        .ok()
}

/// The parent of `pid`, from `/proc/<pid>/stat`, whose name in it need be no text.
#[cfg(target_os = "linux")]
fn parent_of(pid: u32) -> Option<u32> {
    let line = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    parse_parent(&String::from_utf8_lossy(&line))
}

/// The parent field of a `/proc/<pid>/stat` line. The command name is in
/// parentheses and may itself contain spaces and parentheses, so fields are
/// counted from the last `)`: the state, then the parent (`proc(5)`).
#[cfg(any(target_os = "linux", test))]
fn parse_parent(line: &str) -> Option<u32> {
    line[line.rfind(')')? + 1..]
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::{SystemLayout, WorkspaceAccess, derive_spec};

    #[test]
    fn a_stat_line_is_read_past_a_command_name_that_looks_like_fields() {
        // A command can name itself anything, including `) R 1 2`; counting
        // from the first `)` would read part of the name as the parent.
        let line = "4242 (evil) R 1 2 3) S 77 4242 4242 0 -1 4194560 100 0 0 0";
        assert_eq!(parse_parent(line), Some(77));
        assert_eq!(parse_parent("4242 no-parentheses S 77"), None);
    }

    /// A pidfd for the child of `parent`, checked still to be its child once
    /// held open, and its number.
    #[cfg(target_os = "linux")]
    fn child_pidfd(parent: u32) -> Option<(u32, std::os::fd::OwnedFd)> {
        let child = child_of(parent)?;
        let pid = rustix::process::Pid::from_raw(i32::try_from(child).ok()?)?;
        let pidfd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).ok()?;
        (parent_of(child) == Some(parent)).then_some((child, pidfd))
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_child_of_a_process_is_found_and_opened() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        assert!(child_pidfd(std::process::id()).is_some());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// Poll `probe` until it yields, for at most twenty seconds.
    #[cfg(target_os = "linux")]
    fn within_twenty_seconds<T>(mut probe: impl FnMut() -> Option<T>) -> Option<T> {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(found) = probe() {
                return Some(found);
            }
            if std::time::Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Whether the process `pidfd` holds, `pid`, has exited: reaped, or a
    /// zombie waiting to be.
    #[cfg(target_os = "linux")]
    fn has_exited(pidfd: &std::os::fd::OwnedFd, pid: u32) -> bool {
        // `SIGCHLD` is ignored by default, so the probe changes nothing.
        let reaped =
            rustix::process::pidfd_send_signal(pidfd, rustix::process::Signal::CHILD).is_err();
        let zombie = std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|line| {
            line[line.rfind(')').unwrap_or(0) + 1..]
                .split_whitespace()
                .next()
                == Some("Z")
        });
        reaped || zombie
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_sandbox_dropped_while_it_is_built_does_not_outlive_its_owner() {
        // A sandbox never outlives the host that started it. bubblewrap's init
        // asks to die with its parent only once it has built the sandbox, so a
        // child dropped before then, as a host whose async runtime stops right
        // after a launch drops it, used to leave an init that went on to run
        // the command with nobody supervising it. The init is held in that
        // window here, not raced for: `--file 0` has it copy standard input
        // into the sandbox while it builds it, and standard input stays open
        // until after the drop. The drop ends it by its cgroup, and the cgroup
        // is removed once it is empty.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _entered = runtime.enter();
        let layout = SystemLayout::discover();
        let spec = derive_spec(WorkspaceAccess::Hidden, false, &layout);
        let bindings = HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            workspace_root: PathBuf::from("/nonexistent"),
            layout,
            python_runtime: None,
            extensions: Default::default(),
            reserved: Default::default(),
            egress: None,
            masks: None,
            landlock: None,
            toolchain: None,
            files: None,
        };
        let backend = BubblewrapBackend::locate();
        let mut prepared = runtime
            .block_on(backend.prepare(&spec, &bindings))
            .expect("this host builds sandboxes");
        prepared
            .options
            .extend(["--tmpfs", "/held", "--file", "0", "/held/gate"].map(OsString::from));
        let backend: std::sync::Arc<dyn SandboxBackend> = std::sync::Arc::new(backend);
        let command = CommandLine {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "while true; do sleep 0.05; done".into()],
        };
        let mut child = SandboxedChild::new(
            backend
                .spawn(
                    &prepared,
                    oath_core::ids::SandboxId::generate(),
                    "/",
                    &command,
                    true,
                )
                .unwrap(),
            std::sync::Arc::clone(&backend),
        );
        let gate = child.stdin.take().expect("standard input is piped");
        let launcher = child.id().expect("the launcher is running");
        let cgroup = child
            .cgroup()
            .expect("placed in a cgroup")
            .path()
            .to_owned();
        let (init_pid, init) =
            within_twenty_seconds(|| child_pidfd(launcher)).expect("bubblewrap made its namespace");

        drop(child);
        // An init that outlived the drop would now finish the sandbox and
        // run the command.
        drop(gate);
        let ended = within_twenty_seconds(|| has_exited(&init, init_pid).then_some(())).is_some();
        if !ended {
            // Not left running by the test that found it.
            let _ = rustix::process::pidfd_send_signal(&init, rustix::process::Signal::KILL);
        }
        assert!(ended, "the sandbox outlived the child that owned it");
        assert!(
            within_twenty_seconds(|| (!cgroup.exists()).then_some(())).is_some(),
            "its cgroup outlived it"
        );
    }

    fn bindings() -> HostBindings {
        HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            workspace_root: PathBuf::from("/host/projects/secret-name"),
            layout: SystemLayout::discover_under(Path::new("/nonexistent-root")),
            python_runtime: None,
            extensions: Default::default(),
            reserved: Default::default(),
            egress: None,
            masks: None,
            landlock: None,
            toolchain: None,
            files: None,
        }
    }

    // A recording held open is bound from its handle alone, read-only, once, at the one place
    // the process that reads files finds one, and for that process and no other.
    #[test]
    fn a_recording_held_open_is_its_readers_alone_read_only_and_at_its_place() {
        use crate::sandbox::reader;
        use oath_core::sandbox::SandboxMount;
        let held = || {
            let folder = tempfile::tempdir().unwrap();
            let path = folder.path().join("call.wav");
            std::fs::write(&path, b"RIFF").unwrap();
            crate::to_read::HeldOpen::new(std::fs::File::open(path).unwrap()).unwrap()
        };
        let mount = |target: &str, source, access| SandboxMount {
            target: target.to_owned(),
            source,
            host_path: None,
            access,
        };
        let place = reader::file_target();
        let recording = |access| mount(&place, MountSource::LookedAt, access);
        let binary = || {
            mount(
                reader::TARGET,
                MountSource::HostBinary,
                MountAccess::ReadOnly,
            )
        };
        let read_only = || recording(MountAccess::ReadOnly);
        let options = |mounts: Vec<SandboxMount>, is_held: bool| {
            let mut bindings = bindings();
            bindings.reader = Some(super::super::executable::HostExecutable::at("/host/oath"));
            bindings.looked_at = is_held.then(held);
            let mut spec = derive_spec(WorkspaceAccess::ReadOnly, false, &bindings.layout);
            spec.mounts.extend(mounts);
            BubblewrapBackend::options(&spec, &bindings)
        };
        let options_of_it = options(vec![read_only(), binary()], true).unwrap();
        let bound = ["--ro-bind-fd", LOOKED_AT_FD, place.as_str()].map(OsString::from);
        assert!(
            options_of_it.windows(3).any(|run| run == bound),
            "{options_of_it:?}"
        );
        for (mounts, is_held, why) in [
            (vec![read_only()], true, "no reader's"),
            (vec![read_only(), binary()], false, "none held"),
            (vec![binary()], true, "held, and not named"),
            (
                vec![recording(MountAccess::ReadWrite), binary()],
                true,
                "writable",
            ),
            (vec![read_only(), read_only(), binary()], true, "twice"),
            (
                vec![
                    mount(
                        "/home/agent/x",
                        MountSource::LookedAt,
                        MountAccess::ReadOnly,
                    ),
                    binary(),
                ],
                true,
                "elsewhere",
            ),
        ] {
            assert!(options(mounts, is_held).is_err(), "{why}");
        }
    }

    // A person's toolchain and build cache are bound only from what the host
    // judged; a spec naming either where the host binds none, read-only or
    // writable, is refused rather than launched without it.
    #[test]
    fn a_toolchain_or_build_cache_mount_the_host_binds_none_for_is_refused() {
        for (source, target, access) in [
            (
                MountSource::Toolchain,
                "/home/agent/.rustup",
                MountAccess::ReadOnly,
            ),
            (
                MountSource::BuildCache,
                "/home/agent/.cache/oath-build",
                MountAccess::ReadWrite,
            ),
        ] {
            let mut spec = derive_spec(WorkspaceAccess::ReadWrite, false, &bindings().layout);
            BubblewrapBackend::options(&spec, &bindings()).unwrap();
            spec.mounts.push(oath_core::sandbox::SandboxMount {
                target: target.into(),
                source,
                host_path: None,
                access,
            });
            let refused = BubblewrapBackend::options(&spec, &bindings()).unwrap_err();
            assert_eq!(
                refused.reason,
                SandboxDenialReason::RestrictionUnavailable,
                "{source:?}"
            );
            assert!(refused.detail.contains(target), "{}", refused.detail);
        }
    }

    // A toolchain folder may hold a program the host runs, since it is bound
    // read-only: the backend judges it as the host's start did, or every
    // process of a host whose token program is in its toolchain would be
    // refused. One that holds a secret is refused still.
    #[test]
    fn a_toolchain_folder_holding_a_program_the_host_runs_is_bound() {
        const TARGET: &str = "/home/agent/go";
        let folder = tempfile::tempdir().unwrap();
        let folder = std::fs::canonicalize(folder.path()).unwrap();
        std::fs::create_dir(folder.join("bin")).unwrap();
        std::fs::write(folder.join("bin/ant"), "").unwrap();
        let bound = |reserved: crate::reserved::ReservedDirectories| {
            let bindings = HostBindings {
                shared: None,
                tools: None,
                reader: None,
                looked_at: None,
                reserved,
                toolchain: Some(super::super::toolchain::ToolchainBinding {
                    folders: [(TARGET.to_owned(), folder.clone())].into(),
                    ..Default::default()
                }),
                ..bindings()
            };
            let mut spec = derive_spec(WorkspaceAccess::ReadWrite, false, &bindings.layout);
            spec.mounts.push(oath_core::sandbox::SandboxMount {
                target: TARGET.into(),
                source: MountSource::Toolchain,
                host_path: None,
                access: MountAccess::ReadOnly,
            });
            BubblewrapBackend::options(&spec, &bindings)
        };
        let none = crate::reserved::ReservedDirectories::default;
        let program = folder.join("bin/ant");
        bound(none().reserving_program(&program, "what the host runs")).unwrap();
        let refused = bound(none().reserving_secret(&program, "a token")).unwrap_err();
        assert!(refused.detail.contains("a token"), "{}", refused.detail);
    }

    fn rendered(access: WorkspaceAccess, git: bool) -> Vec<String> {
        let spec = derive_spec(access, git, &bindings().layout);
        BubblewrapBackend::options(&spec, &bindings())
            .unwrap()
            .into_iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect()
    }

    fn contains_run(haystack: &[String], needle: &[&str]) -> bool {
        haystack
            .windows(needle.len())
            .any(|w| w.iter().zip(needle).all(|(a, b)| a == b))
    }

    #[test]
    fn every_namespace_is_required_rather_than_tried() {
        // A `--unshare-*-try` flag would run without the namespace on a host
        // that lacks it, which is a sandbox quietly weaker than its spec.
        let options = rendered(WorkspaceAccess::ReadWrite, true);
        for flag in [
            "--unshare-user",
            "--unshare-ipc",
            "--unshare-pid",
            "--unshare-net",
            "--unshare-uts",
            "--unshare-cgroup",
            "--disable-userns",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
        ] {
            assert!(options.iter().any(|o| o == flag), "{flag} missing");
        }
        // The filter, on the descriptor the trampoline opens it on.
        assert!(contains_run(&options, &["--seccomp", "3"]));
        assert!(
            !options
                .iter()
                .any(|o| o.ends_with("-try") || o == "--unshare-all" || o == "--share-net")
        );
        assert!(contains_run(&options, &["--cap-drop", "ALL"]));
    }

    #[test]
    fn the_workspace_is_writable_only_when_the_spec_says_so() {
        let ro = rendered(WorkspaceAccess::ReadOnly, false);
        assert!(contains_run(
            &ro,
            &["--ro-bind", "/host/projects/secret-name", "/workspace"]
        ));
        assert!(!ro.iter().any(|o| o == "--bind"));

        let rw = rendered(WorkspaceAccess::ReadWrite, false);
        assert!(contains_run(
            &rw,
            &["--bind", "/host/projects/secret-name", "/workspace"]
        ));

        let hidden = rendered(WorkspaceAccess::Hidden, true);
        assert!(!hidden.iter().any(|o| o.contains("secret-name")));
    }

    #[test]
    fn git_metadata_is_bound_read_only_after_the_workspace() {
        // An existing `.git` is bound read-only over the workspace.
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join(".git")).unwrap();
        let bindings = HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            workspace_root: root.path().to_path_buf(),
            layout: SystemLayout::discover_under(Path::new("/nonexistent-root")),
            python_runtime: None,
            extensions: Default::default(),
            reserved: Default::default(),
            egress: None,
            masks: None,
            landlock: None,
            toolchain: None,
            files: None,
        };
        let spec = derive_spec(WorkspaceAccess::ReadWrite, true, &bindings.layout);
        let rw: Vec<String> = BubblewrapBackend::options(&spec, &bindings)
            .unwrap()
            .into_iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect();
        let host_git = root.path().join(".git").display().to_string();
        assert!(contains_run(
            &rw,
            &["--ro-bind", &host_git, "/workspace/.git"]
        ));
        let workspace = rw.iter().position(|o| o == "/workspace").unwrap();
        let git = rw.iter().position(|o| o == "/workspace/.git").unwrap();
        assert!(git > workspace, "mounted after, so it lies over it");
    }

    /// The options for a writable workspace at `root`.
    fn writable_options(root: &Path) -> Result<Vec<String>, SandboxRefusal> {
        let bindings = HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            workspace_root: root.to_path_buf(),
            layout: SystemLayout::discover_under(Path::new("/nonexistent-root")),
            python_runtime: None,
            extensions: Default::default(),
            reserved: Default::default(),
            egress: None,
            masks: None,
            landlock: None,
            toolchain: None,
            files: None,
        };
        let spec = derive_spec(WorkspaceAccess::ReadWrite, false, &bindings.layout);
        Ok(BubblewrapBackend::options(&spec, &bindings)?
            .into_iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect())
    }

    #[test]
    fn policy_configuration_is_bound_read_only_or_covered_when_absent() {
        // A process cannot write its project's policy files, and cannot create
        // them where there are none.
        let root = tempfile::tempdir().unwrap();
        let absent = writable_options(root.path()).unwrap();
        assert!(contains_run(&absent, &["--tmpfs", "/workspace/.oath"]));
        assert!(contains_run(&absent, &["--remount-ro", "/workspace/.oath"]));

        std::fs::create_dir(root.path().join(".oath")).unwrap();
        let present = writable_options(root.path()).unwrap();
        let host = root.path().join(".oath").display().to_string();
        assert!(contains_run(
            &present,
            &["--ro-bind", &host, "/workspace/.oath"]
        ));
        let workspace = present.iter().position(|o| o == "/workspace").unwrap();
        let oath = present
            .iter()
            .position(|o| o == "/workspace/.oath")
            .unwrap();
        assert!(oath > workspace, "mounted after, so it lies over it");
    }

    #[test]
    fn a_policy_configuration_link_refuses_the_sandbox_rather_than_following_it() {
        // Binding a link would bind wherever it points.
        let root = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), root.path().join(".oath")).unwrap();
        let refusal = writable_options(root.path()).unwrap_err();
        assert_eq!(refusal.reason, SandboxDenialReason::BackendFailed);
    }

    #[test]
    fn an_absent_git_is_covered_by_an_empty_read_only_filesystem() {
        // "always": nothing to bind, so nothing may be created.
        let rw = rendered(WorkspaceAccess::ReadWrite, false);
        assert!(contains_run(
            &rw,
            &[
                "--tmpfs",
                "/workspace/.git",
                "--remount-ro",
                "/workspace/.git"
            ]
        ));
    }

    #[test]
    fn the_environment_is_set_from_constants_only() {
        let options = rendered(WorkspaceAccess::Hidden, false);
        let names: Vec<&str> = options
            .windows(2)
            .filter(|w| w[0] == "--setenv")
            .map(|w| w[1].as_str())
            .collect();
        assert_eq!(names, ["PATH", "LANG", "HOME"]);
    }

    /// The options for a writable workspace at `root` with `protected`
    /// found by its walk, and nothing reserved but `reserved`.
    fn protected_options(
        root: &Path,
        reserved: crate::reserved::ReservedDirectories,
    ) -> Result<Vec<String>, SandboxRefusal> {
        let bindings = HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            workspace_root: root.to_path_buf(),
            layout: SystemLayout::discover_under(Path::new("/nonexistent-root")),
            python_runtime: None,
            extensions: Default::default(),
            reserved,
            egress: None,
            masks: None,
            landlock: None,
            toolchain: None,
            files: None,
        };
        let context = crate::capability::CapabilityContext {
            principal_id: oath_core::ids::PrincipalId::generate(),
            agent_id: oath_core::ids::AgentId::generate(),
            task_id: oath_core::ids::TaskId::generate(),
            session_id: oath_core::ids::SessionId::generate(),
            workspace_id: oath_core::ids::WorkspaceId::generate(),
            operation: None,
        };
        let launch = crate::protected::launch_walk(
            root,
            &crate::protected::Protection::fixed(),
            &context,
            true,
        )
        .map_err(|e| SandboxRefusal::new(SandboxDenialReason::BackendFailed, e.to_string()))?;
        let spec = crate::sandbox::with_protected(
            derive_spec(WorkspaceAccess::ReadWrite, true, &bindings.layout),
            &launch,
        );
        Ok(BubblewrapBackend::options(&spec, &bindings)?
            .into_iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect())
    }

    // Each nested `.git` the walk found is bound read-only over the workspace,
    // after it and after the root's own two.
    #[test]
    fn a_nested_git_is_bound_read_only_after_the_workspace_and_the_roots_own() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".git")).unwrap();
        std::fs::create_dir_all(root.path().join("vendor/lib/.git")).unwrap();
        let options = protected_options(root.path(), Default::default()).unwrap();
        let host = root.path().join("vendor/lib/.git").display().to_string();
        assert!(contains_run(
            &options,
            &["--ro-bind", &host, "/workspace/vendor/lib/.git"]
        ));
        let at = |target: &str| options.iter().position(|o| o == target).unwrap();
        assert!(at("/workspace/vendor/lib/.git") > at("/workspace"));
        assert!(at("/workspace/vendor/lib/.git") > at("/workspace/.git"));
        assert!(at("/workspace/vendor/lib/.git") > at("/workspace/.oath"));
    }

    // A nested `.oath` the walk found is bound read-only over the workspace,
    // after it and after the root's own `.oath`, as a nested `.git` is.
    #[test]
    fn a_nested_oath_is_bound_read_only_after_the_workspace_and_the_roots_own() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".oath")).unwrap();
        std::fs::create_dir_all(root.path().join("sub/.oath/policies")).unwrap();
        let options = protected_options(root.path(), Default::default()).unwrap();
        let host = root.path().join("sub/.oath").display().to_string();
        assert!(contains_run(
            &options,
            &["--ro-bind", &host, "/workspace/sub/.oath"]
        ));
        let at = |target: &str| options.iter().position(|o| o == target).unwrap();
        assert!(at("/workspace/sub/.oath") > at("/workspace"));
        assert!(at("/workspace/sub/.oath") > at("/workspace/.oath"));
    }

    // A protected path the walk found that became a link, or went, before the
    // sandbox was built refuses it rather than binding what was not judged.
    #[test]
    fn a_protected_path_that_changed_after_the_walk_refuses_the_sandbox() {
        let root = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("sub/.git")).unwrap();
        let bindings = HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            workspace_root: root.path().to_path_buf(),
            layout: SystemLayout::discover_under(Path::new("/nonexistent-root")),
            python_runtime: None,
            extensions: Default::default(),
            reserved: Default::default(),
            egress: None,
            masks: None,
            landlock: None,
            toolchain: None,
            files: None,
        };
        let mut spec = derive_spec(WorkspaceAccess::ReadWrite, false, &bindings.layout);
        spec.mounts.push(oath_core::sandbox::SandboxMount {
            target: "/workspace/sub/.git".into(),
            source: MountSource::ProtectedPath,
            host_path: None,
            access: MountAccess::ReadOnly,
        });
        BubblewrapBackend::options(&spec, &bindings).unwrap();
        std::fs::remove_dir(root.path().join("sub/.git")).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), root.path().join("sub/.git")).unwrap();
        assert_eq!(
            BubblewrapBackend::options(&spec, &bindings)
                .unwrap_err()
                .reason,
            SandboxDenialReason::BackendFailed
        );
        for outside in [
            "/workspace",
            "/etc/passwd",
            "/workspace/../etc",
            "/workspace/a//b",
        ] {
            let mut spec = derive_spec(WorkspaceAccess::ReadWrite, false, &bindings.layout);
            spec.mounts.push(oath_core::sandbox::SandboxMount {
                target: outside.into(),
                source: MountSource::ProtectedPath,
                host_path: None,
                access: MountAccess::ReadOnly,
            });
            assert!(
                BubblewrapBackend::options(&spec, &bindings).is_err(),
                "{outside}"
            );
        }
    }

    // "A `.git` that is a link refuses the sandbox, as a linked `.oath` does",
    // the root's own as well as a nested one.
    #[test]
    fn the_roots_git_as_a_link_refuses_the_sandbox() {
        let root = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), root.path().join(".git")).unwrap();
        let refusal = writable_options(root.path()).unwrap_err();
        assert_eq!(refusal.reason, SandboxDenialReason::BackendFailed);
    }

    // "At prepare": a workspace binding that is or holds a reserved directory
    // is refused; one within the data directory, where a child's view is, is
    // not.
    #[test]
    fn a_workspace_binding_that_is_or_holds_a_reserved_directory_is_refused() {
        let top = tempfile::tempdir().unwrap();
        let home = top.path().join("home");
        let data = top.path().join("data");
        let view = data.join("views/v1");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&view).unwrap();
        let reserved = crate::reserved::ReservedDirectories::with_homes(
            [home.clone()],
            [(data.clone(), "the host's data directory")],
        );
        for refused in [&home, &top.path().to_path_buf(), &data] {
            let refusal = protected_options(refused, reserved.clone()).unwrap_err();
            assert_eq!(
                refusal.reason,
                SandboxDenialReason::RestrictionUnavailable,
                "{}",
                refused.display()
            );
        }
        protected_options(&view, reserved.clone()).unwrap();
        std::fs::create_dir_all(home.join("project")).unwrap();
        protected_options(&home.join("project"), reserved).unwrap();
    }

    // A provisional thousand bound paths at most, refused by the backend too,
    // whatever the spec it is handed.
    #[test]
    fn a_spec_binding_more_than_a_thousand_protected_paths_is_refused() {
        let root = tempfile::tempdir().unwrap();
        let bindings = HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            workspace_root: root.path().to_path_buf(),
            layout: SystemLayout::discover_under(Path::new("/nonexistent-root")),
            python_runtime: None,
            extensions: Default::default(),
            reserved: Default::default(),
            egress: None,
            masks: None,
            landlock: None,
            toolchain: None,
            files: None,
        };
        let mut spec = derive_spec(WorkspaceAccess::ReadWrite, false, &bindings.layout);
        for n in 0..=crate::protected::MAX_BOUND_PATHS {
            spec.mounts.push(oath_core::sandbox::SandboxMount {
                target: format!("/workspace/r{n}/.git"),
                source: MountSource::ProtectedPath,
                host_path: None,
                access: MountAccess::ReadOnly,
            });
        }
        assert_eq!(
            BubblewrapBackend::options(&spec, &bindings)
                .unwrap_err()
                .reason,
            SandboxDenialReason::RestrictionUnavailable
        );
    }

    #[test]
    fn a_writable_host_system_mount_is_refused() {
        // A spec is only ever derived with system paths read-only, but the
        // backend does not take that on trust.
        let mut spec = derive_spec(WorkspaceAccess::Hidden, false, &bindings().layout);
        spec.mounts.push(oath_core::sandbox::SandboxMount {
            target: "/etc".into(),
            source: MountSource::HostSystem,
            host_path: Some("/etc".into()),
            access: MountAccess::ReadWrite,
        });
        let refused = BubblewrapBackend::options(&spec, &bindings()).unwrap_err();
        assert_eq!(refused.reason, SandboxDenialReason::BackendFailed);
    }

    #[test]
    fn a_stand_in_is_delivered_only_into_a_sandbox_whose_network_goes_through_its_gateway() {
        // A stand-in is useless but through its gateway, so a spec
        // naming one with no network is malformed, BACKEND_FAILED, whatever
        // made it. Every other record, the cgroup's limits, the protected
        // paths, a value and the gateway, is enforced.
        let base = derive_spec(WorkspaceAccess::Hidden, false, &bindings().layout);
        BubblewrapBackend::options(&base, &bindings()).unwrap();
        let mut secret = base.clone();
        secret.secrets.push(oath_core::sandbox::SecretReference {
            variable: "TOKEN".into(),
            binding_id: oath_core::ids::CredentialBindingId::generate(),
            form: oath_core::sandbox::SecretForm::StandIn,
        });
        let refusal = BubblewrapBackend::options(&secret, &bindings()).unwrap_err();
        assert_eq!(refusal.reason, SandboxDenialReason::BackendFailed);
    }

    /// A workspace holding a socket a host program listens on and a FIFO,
    /// walked at launch, with the spec and bindings the supervisor builds
    /// for it, and the listener, held open while the test runs.
    #[cfg(target_os = "linux")]
    fn channel_launch() -> (
        tempfile::TempDir,
        std::os::unix::net::UnixListener,
        SandboxSpec,
        HostBindings,
    ) {
        let root = tempfile::tempdir().unwrap();
        let listener =
            std::os::unix::net::UnixListener::bind(root.path().join("server.sock")).unwrap();
        let fifo = std::ffi::CString::new(
            root.path()
                .join("pipe")
                .as_os_str()
                .as_encoded_bytes()
                .to_vec(),
        )
        .unwrap();
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            fifo.as_c_str(),
            rustix::fs::Mode::from_raw_mode(0o600),
        )
        .unwrap();
        let context = crate::capability::CapabilityContext {
            principal_id: oath_core::ids::PrincipalId::generate(),
            agent_id: oath_core::ids::AgentId::generate(),
            task_id: oath_core::ids::TaskId::generate(),
            session_id: oath_core::ids::SessionId::generate(),
            workspace_id: oath_core::ids::WorkspaceId::generate(),
            operation: None,
        };
        let launch = crate::protected::launch_walk(
            root.path(),
            &crate::protected::Protection::fixed(),
            &context,
            false,
        )
        .unwrap();
        let spec = crate::sandbox::with_masked(
            derive_spec(WorkspaceAccess::ReadOnly, false, &bindings().layout),
            &launch,
        );
        let bindings = HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            workspace_root: root.path().to_path_buf(),
            masks: Some(crate::sandbox::MaskFiles::write(&launch, None).unwrap()),
            ..bindings()
        };
        (root, listener, spec, bindings)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_channel_is_masked_by_the_empty_file_and_one_unwritten_or_changed_since_is_refused() {
        // A socket and a FIFO in the workspace at launch are each
        // named CHANNEL_MASK by their target alone, after the workspace, and
        // bound over by the empty read-only file; a spec naming one the host
        // wrote nothing for is refused as unenforced, and one over a path no
        // longer a socket or a FIFO, a file or a link now, is refused rather
        // than masking what was not judged.
        let (root, _listener, spec, bindings) = channel_launch();
        let at = |target: &str| {
            spec.mounts
                .iter()
                .position(|m| m.target == target)
                .unwrap_or_else(|| panic!("{target} is not mounted"))
        };
        for target in ["/workspace/server.sock", "/workspace/pipe"] {
            assert!(at("/workspace") < at(target));
            assert_eq!(spec.mounts[at(target)].source, MountSource::ChannelMask);
            assert_eq!(spec.mounts[at(target)].access, MountAccess::ReadOnly);
            assert_eq!(spec.mounts[at(target)].host_path, None);
        }
        let rendered: Vec<String> = BubblewrapBackend::options(&spec, &bindings)
            .unwrap()
            .into_iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect();
        let empty = bindings
            .masks
            .as_ref()
            .unwrap()
            .empty()
            .to_string_lossy()
            .into_owned();
        for target in ["/workspace/server.sock", "/workspace/pipe"] {
            assert!(
                contains_run(&rendered, &["--ro-bind", empty.as_str(), target]),
                "{rendered:?}"
            );
        }
        let without = HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            masks: None,
            ..bindings.clone()
        };
        assert_eq!(
            BubblewrapBackend::options(&spec, &without)
                .unwrap_err()
                .reason,
            SandboxDenialReason::RestrictionUnavailable
        );
        std::fs::remove_file(root.path().join("server.sock")).unwrap();
        std::fs::write(root.path().join("server.sock"), "").unwrap();
        assert_eq!(
            BubblewrapBackend::options(&spec, &bindings)
                .unwrap_err()
                .reason,
            SandboxDenialReason::BackendFailed
        );
        std::fs::remove_file(root.path().join("server.sock")).unwrap();
        std::os::unix::fs::symlink("pipe", root.path().join("server.sock")).unwrap();
        assert_eq!(
            BubblewrapBackend::options(&spec, &bindings)
                .unwrap_err()
                .reason,
            SandboxDenialReason::BackendFailed
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn channel_masks_count_toward_the_thousand() {
        // A channel's mask is a bind the launcher makes, and counts with the
        // protected paths.
        let (_root, _listener, mut spec, bindings) = channel_launch();
        BubblewrapBackend::options(&spec, &bindings).unwrap();
        for i in 0..crate::protected::MAX_BOUND_PATHS - 1 {
            spec.mounts.push(oath_core::sandbox::SandboxMount {
                target: format!("/workspace/{i}"),
                source: MountSource::ProtectedPath,
                host_path: None,
                access: MountAccess::ReadOnly,
            });
        }
        assert_eq!(
            BubblewrapBackend::options(&spec, &bindings)
                .unwrap_err()
                .reason,
            SandboxDenialReason::RestrictionUnavailable
        );
    }

    fn landlock_step() -> crate::sandbox::landlock::Step {
        crate::sandbox::landlock::Step::installed("/usr/local/bin/oath")
    }

    #[test]
    fn a_spec_restricted_by_landlock_binds_its_step_and_runs_it_before_the_command() {
        // A spec saying APPLIED names the step's executable once, read-only at
        // its place, symbolic; the backend binds the host's step there and runs
        // it after the limits, before the forwarder and the command, allowing
        // the gateway's socket alone, and none without network.
        use crate::sandbox::landlock::{Landlock, Probe, RESTRICT, SUBCOMMAND, TARGET};
        let applied = Landlock::new(Probe::Offered, Some(landlock_step()));
        let spec = crate::sandbox::with_landlock(
            derive_spec(WorkspaceAccess::ReadWrite, false, &bindings().layout),
            &applied,
        );
        assert_eq!(
            spec.landlock,
            Some(oath_core::sandbox::LandlockRestriction::Applied)
        );
        let step = spec.mount_at(TARGET).unwrap();
        assert_eq!(
            (step.source, step.access, step.host_path.as_deref()),
            (MountSource::HostBinary, MountAccess::ReadOnly, None)
        );
        let bound = HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            landlock: Some(landlock_step()),
            toolchain: None,
            ..bindings()
        };
        let rendered: Vec<String> = BubblewrapBackend::options(&spec, &bound)
            .unwrap()
            .into_iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect();
        assert!(
            contains_run(&rendered, &["--ro-bind", "/usr/local/bin/oath", TARGET]),
            "{rendered:?}"
        );
        let wrapper: Vec<String> = BubblewrapBackend::wrapper_with(&spec, &bound)
            .into_iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect();
        let prlimit = BubblewrapBackend::wrapper(&spec).len();
        assert_eq!(&wrapper[prlimit..], [TARGET, SUBCOMMAND, RESTRICT, "0"]);
        // With network: the gateway's socket allowed, and the step before
        // the forwarder's script.
        let gateway = crate::sandbox::with_landlock(gateway_spec(), &applied);
        let bound = HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            landlock: Some(landlock_step()),
            toolchain: None,
            ..gateway_bindings(true)
        };
        BubblewrapBackend::options(&gateway, &bound).unwrap();
        let wrapper: Vec<String> = BubblewrapBackend::wrapper_with(&gateway, &bound)
            .into_iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            &wrapper[prlimit..prlimit + 6],
            [
                TARGET,
                SUBCOMMAND,
                RESTRICT,
                "1",
                crate::egress::SOCKET_TARGET,
                TRAMPOLINE_SHELL
            ]
        );
    }

    // The host's own executable, held by the descriptor it opened at
    // its start, is bound from that descriptor at the step's and the
    // forwarder's places, each on a descriptor of its own, and never by the
    // path it was opened at; a launch maps both.
    #[test]
    fn the_hosts_own_executable_is_bound_from_its_descriptor_never_its_path() {
        use crate::sandbox::executable::HostExecutable;
        use crate::sandbox::landlock::{Landlock, Probe, Step, TARGET};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oath");
        std::fs::write(&path, b"#!/bin/sh\n").unwrap();
        let held = HostExecutable::opened(&path).unwrap();
        let step = Step::installed(held.clone());
        let spec = crate::sandbox::with_landlock(
            gateway_spec(),
            &Landlock::new(Probe::Offered, Some(step.clone())),
        );
        let mut bound = gateway_bindings(true);
        bound.landlock = Some(step);
        if let Some(egress) = bound.egress.as_mut() {
            egress.forwarder = crate::egress::forwarder::Forwarder::installed(held);
        }
        let options: Vec<String> = BubblewrapBackend::options(&spec, &bound)
            .unwrap()
            .into_iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect();
        assert!(
            contains_run(&options, &["--ro-bind-fd", STEP_FD, TARGET]),
            "{options:?}"
        );
        assert!(
            contains_run(
                &options,
                &[
                    "--ro-bind-fd",
                    FORWARDER_FD,
                    crate::egress::FORWARDER_TARGET
                ]
            ),
            "{options:?}"
        );
        let shown = path.display().to_string();
        assert!(!options.iter().any(|o| o == &shown), "{options:?}");
        let mapped: Vec<std::os::fd::RawFd> = host_binary_descriptors(&spec, &bound)
            .into_iter()
            .map(|(fd, _)| fd)
            .collect();
        assert_eq!(mapped, [STEP_DESCRIPTOR, FORWARDER_DESCRIPTOR]);
        // A spec mounting neither maps neither.
        let plain = derive_spec(WorkspaceAccess::ReadWrite, false, &bindings().layout);
        assert!(host_binary_descriptors(&plain, &bound).is_empty());
    }

    // Where bubblewrap cannot bind the host's executable from its descriptor,
    // its file replaced or removed on disk, every launch that needs it is
    // refused with the reason, before bubblewrap runs, and nothing else is
    // bound in its place.
    #[test]
    fn a_launch_needing_an_executable_no_longer_on_disk_is_refused_with_why() {
        use crate::sandbox::executable::HostExecutable;
        use crate::sandbox::landlock::{Landlock, Probe, Step};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oath");
        std::fs::write(&path, b"#!/bin/sh\n").unwrap();
        let held = HostExecutable::opened(&path).unwrap();
        std::fs::write(dir.path().join("new"), b"another build").unwrap();
        std::fs::rename(dir.path().join("new"), &path).unwrap();
        let step = Step::installed(held.clone());
        let restricted = crate::sandbox::with_landlock(
            derive_spec(WorkspaceAccess::ReadWrite, false, &bindings().layout),
            &Landlock::new(Probe::Offered, Some(step.clone())),
        );
        let bound = HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            landlock: Some(step),
            toolchain: None,
            ..bindings()
        };
        let refused = BubblewrapBackend::options(&restricted, &bound).unwrap_err();
        assert_eq!(refused.reason, SandboxDenialReason::RestrictionUnavailable);
        assert!(
            refused.detail.contains("replaced or removed"),
            "{}",
            refused.detail
        );
        // The forwarder's too.
        let mut gateway = gateway_bindings(true);
        if let Some(egress) = gateway.egress.as_mut() {
            egress.forwarder = crate::egress::forwarder::Forwarder::installed(held);
        }
        let refused = BubblewrapBackend::options(&gateway_spec(), &gateway).unwrap_err();
        assert_eq!(refused.reason, SandboxDenialReason::RestrictionUnavailable);
    }

    #[test]
    fn a_spec_restricted_by_landlock_is_refused_without_the_hosts_step_or_its_mount_whole() {
        // APPLIED with no step bound is refused
        // RESTRICTION_UNAVAILABLE; APPLIED without its mount, or with two, or a
        // writable one, and a spec not restricted that names the step, are
        // refused as malformed; UNAVAILABLE, or nothing, is launched with no
        // step, the residual.
        use crate::sandbox::landlock::{Landlock, Probe, TARGET};
        let base = derive_spec(WorkspaceAccess::ReadWrite, false, &bindings().layout);
        let applied = crate::sandbox::with_landlock(
            base.clone(),
            &Landlock::new(Probe::Offered, Some(landlock_step())),
        );
        let bound = HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            landlock: Some(landlock_step()),
            toolchain: None,
            ..bindings()
        };
        assert_eq!(
            BubblewrapBackend::options(&applied, &bindings())
                .unwrap_err()
                .reason,
            SandboxDenialReason::RestrictionUnavailable
        );
        let mut unmounted = applied.clone();
        unmounted.mounts.retain(|m| m.target != TARGET);
        let mut twice = applied.clone();
        twice.mounts.push(applied.mount_at(TARGET).unwrap().clone());
        let mut writable = applied.clone();
        writable
            .mounts
            .iter_mut()
            .filter(|m| m.target == TARGET)
            .for_each(|m| m.access = MountAccess::ReadWrite);
        let mut unrestricted = applied.clone();
        unrestricted.landlock = Some(oath_core::sandbox::LandlockRestriction::Unavailable);
        for malformed in [unmounted, twice, writable, unrestricted] {
            assert_eq!(
                BubblewrapBackend::options(&malformed, &bound)
                    .unwrap_err()
                    .reason,
                SandboxDenialReason::BackendFailed,
                "{:?}",
                malformed.landlock
            );
        }
        let unavailable = crate::sandbox::with_landlock(
            base.clone(),
            &Landlock::new(Probe::Unavailable, Some(landlock_step())),
        );
        assert_eq!(
            unavailable.landlock,
            Some(oath_core::sandbox::LandlockRestriction::Unavailable)
        );
        assert!(unavailable.mount_at(TARGET).is_none());
        BubblewrapBackend::options(&unavailable, &bound).unwrap();
        assert_eq!(
            BubblewrapBackend::wrapper_with(&unavailable, &bound),
            BubblewrapBackend::wrapper(&unavailable)
        );
        BubblewrapBackend::options(&base, &bindings()).unwrap();
        assert_eq!(base.landlock, None);
    }

    /// A workspace holding a secret file, a secret directory and a
    /// credential in its `.git/config`, walked at launch, with the spec and
    /// bindings the supervisor builds for it.
    fn masked_launch() -> (tempfile::TempDir, SandboxSpec, HostBindings) {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".git")).unwrap();
        std::fs::create_dir_all(root.path().join("sub/.git")).unwrap();
        std::fs::create_dir_all(root.path().join("vault/inner")).unwrap();
        std::fs::write(root.path().join(".env"), "TOKEN=1").unwrap();
        for config in [".git/config", "sub/.git/config"] {
            std::fs::write(
                root.path().join(config),
                "[remote \"o\"]\n\turl = https://u:pw@example.com/r\n",
            )
            .unwrap();
        }
        let classified = crate::protected::ClassifiedPaths::none();
        classified.replace_secrets(vec!["vault".to_owned()], Vec::new());
        let context = crate::capability::CapabilityContext {
            principal_id: oath_core::ids::PrincipalId::generate(),
            agent_id: oath_core::ids::AgentId::generate(),
            task_id: oath_core::ids::TaskId::generate(),
            session_id: oath_core::ids::SessionId::generate(),
            workspace_id: oath_core::ids::WorkspaceId::generate(),
            operation: None,
        };
        let launch = crate::protected::launch_walk(
            root.path(),
            &crate::protected::Protection::classified(classified),
            &context,
            true,
        )
        .unwrap();
        let spec = crate::sandbox::with_masked(
            crate::sandbox::with_protected(
                derive_spec(WorkspaceAccess::ReadWrite, true, &bindings().layout),
                &launch,
            ),
            &launch,
        );
        let bindings = HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            workspace_root: root.path().to_path_buf(),
            masks: Some(crate::sandbox::MaskFiles::write(&launch, None).unwrap()),
            landlock: None,
            toolchain: None,
            ..bindings()
        };
        (root, spec, bindings)
    }

    #[test]
    fn a_secret_file_is_masked_by_an_empty_file_a_directory_whole_and_a_config_by_its_copy() {
        // The spec names each mask by its target alone, after the workspace and
        // `.git`; the backend binds an empty read-only file over a file, an
        // empty read-only directory over a directory, and the copy without its
        // credential over a `.git/config`, each read-only whatever the spec
        // says.
        let (_root, spec, bindings) = masked_launch();
        let at = |target: &str| {
            spec.mounts
                .iter()
                .position(|m| m.target == target)
                .unwrap_or_else(|| panic!("{target} is not mounted"))
        };
        assert!(at("/workspace/.git") < at("/workspace/.git/config"));
        // A nested repository's bound `.git` lies under its config's copy.
        assert!(at("/workspace/sub/.git") < at("/workspace/sub/.git/config"));
        assert!(at("/workspace") < at("/workspace/.env"));
        assert_eq!(
            spec.mounts[at("/workspace/.env")].source,
            MountSource::SecretPath
        );
        assert_eq!(
            spec.mounts[at("/workspace/vault")].source,
            MountSource::SecretPath
        );
        assert_eq!(
            spec.mounts[at("/workspace/.git/config")].source,
            MountSource::SecretRedacted
        );
        assert!(
            spec.mounts
                .iter()
                .all(|m| m.host_path.is_none() || m.source == MountSource::HostSystem)
        );
        let masks = bindings.masks.clone().unwrap();
        let copy = masks.redacted("/workspace/.git/config").unwrap().to_owned();
        assert_eq!(std::fs::read(masks.empty()).unwrap(), b"");
        let text = std::fs::read_to_string(&copy).unwrap();
        assert!(
            text.contains("https://u@example.com/r") && !text.contains("pw"),
            "{text}"
        );
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(masks.dir()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let rendered: Vec<String> = BubblewrapBackend::options(&spec, &bindings)
            .unwrap()
            .into_iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect();
        let empty = masks.empty().to_string_lossy().into_owned();
        assert!(
            rendered
                .windows(3)
                .any(|w| w == ["--ro-bind", empty.as_str(), "/workspace/.env"]),
            "{rendered:?}"
        );
        let folder = masks.empty_folder().to_string_lossy().into_owned();
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
        assert!(
            rendered
                .windows(3)
                .any(|w| w == ["--ro-bind", folder.as_str(), "/workspace/vault"]),
            "{rendered:?}"
        );
        let copy = copy.to_string_lossy().into_owned();
        assert!(
            rendered
                .windows(3)
                .any(|w| w == ["--ro-bind", copy.as_str(), "/workspace/.git/config"]),
            "{rendered:?}"
        );
    }

    #[test]
    fn more_than_a_thousand_masks_and_bindings_refuse_the_spec() {
        // A mask is a bind the launcher makes, and counts toward the thousand
        // with the protected paths.
        let (_root, mut spec, bindings) = masked_launch();
        BubblewrapBackend::options(&spec, &bindings).unwrap();
        for i in 0..crate::protected::MAX_BOUND_PATHS {
            spec.mounts.push(oath_core::sandbox::SandboxMount {
                target: format!("/workspace/{i}.pem"),
                source: MountSource::SecretPath,
                host_path: None,
                access: MountAccess::ReadOnly,
            });
        }
        assert_eq!(
            BubblewrapBackend::options(&spec, &bindings)
                .unwrap_err()
                .reason,
            SandboxDenialReason::RestrictionUnavailable
        );
    }

    #[test]
    fn a_secret_mask_with_no_files_written_or_over_a_path_changed_since_is_refused() {
        // A spec naming a mask the host wrote nothing for is
        // refused as unenforced, and one over a path that is no longer what the
        // walk judged, a link now, or gone, is refused rather than masking what
        // was not judged.
        let (root, spec, bindings) = masked_launch();
        let without = HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            masks: None,
            landlock: None,
            toolchain: None,
            ..bindings.clone()
        };
        // Each kind of mask alone, a file's and a copy's.
        for kept in [MountSource::SecretPath, MountSource::SecretRedacted] {
            let mut alone = spec.clone();
            alone.mounts.retain(|m| {
                !matches!(
                    m.source,
                    MountSource::SecretPath | MountSource::SecretRedacted
                ) || m.source == kept
            });
            assert_eq!(
                BubblewrapBackend::options(&alone, &without)
                    .unwrap_err()
                    .reason,
                SandboxDenialReason::RestrictionUnavailable,
                "{kept:?}"
            );
        }
        std::fs::remove_file(root.path().join(".env")).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", root.path().join(".env")).unwrap();
        assert_eq!(
            BubblewrapBackend::options(&spec, &bindings)
                .unwrap_err()
                .reason,
            SandboxDenialReason::BackendFailed
        );
        std::fs::remove_file(root.path().join(".env")).unwrap();
        std::fs::write(root.path().join(".env"), "TOKEN=1").unwrap();
        BubblewrapBackend::options(&spec, &bindings).unwrap();
        std::fs::remove_file(root.path().join(".git/config")).unwrap();
        assert_eq!(
            BubblewrapBackend::options(&spec, &bindings)
                .unwrap_err()
                .reason,
            SandboxDenialReason::BackendFailed
        );
    }

    /// A gateway spec whose process holds a stand-in, as the supervisor
    /// builds one: its references first, then the gateway.
    fn stand_in_spec() -> SandboxSpec {
        let mut spec = derive_spec(WorkspaceAccess::ReadWrite, false, &gateway_layout());
        spec.secrets.push(oath_core::sandbox::SecretReference {
            variable: "API_TOKEN".into(),
            binding_id: oath_core::ids::CredentialBindingId::generate(),
            form: oath_core::sandbox::SecretForm::StandIn,
        });
        crate::sandbox::with_gateway(
            spec,
            &["api.example.com:443".parse().unwrap()],
            &[],
            &gateway_layout(),
        )
    }

    fn stand_in_bindings(bundle: bool) -> HostBindings {
        let mut bindings = gateway_bindings(true);
        if let Some(egress) = bindings.egress.as_mut() {
            egress.authority_bundle = bundle
                .then(|| PathBuf::from("/run/user/1000/oath/egress/1-2/authority-bundle.pem"));
        }
        bindings
    }

    #[test]
    fn a_stand_ins_sandbox_alone_trusts_the_hosts_authority_and_names_it() {
        // "Termination": the bundle of the system's roots and the host's
        // authority, read-only at its fixed place, named by the five variables,
        // in a stand-in's sandbox and no other.
        let spec = stand_in_spec();
        let bundles: Vec<_> = spec
            .mounts
            .iter()
            .filter(|m| m.target == crate::egress::AUTHORITY_BUNDLE_TARGET)
            .collect();
        assert_eq!(bundles.len(), 1);
        assert_eq!(bundles[0].source, MountSource::CertificateBundle);
        assert_eq!(bundles[0].access, MountAccess::ReadOnly);
        assert!(bundles[0].host_path.is_none(), "symbolic, no host path");
        let options: Vec<String> = BubblewrapBackend::options(&spec, &stand_in_bindings(true))
            .unwrap()
            .into_iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect();
        assert!(contains_run(
            &options,
            &[
                "--ro-bind",
                "/run/user/1000/oath/egress/1-2/authority-bundle.pem",
                crate::egress::AUTHORITY_BUNDLE_TARGET
            ]
        ));
        for (name, value) in crate::egress::AUTHORITY_ENVIRONMENT {
            assert!(contains_run(&options, &["--setenv", name, value]), "{name}");
        }
        // A sandbox with network and no stand-in has neither.
        let plain: Vec<String> =
            BubblewrapBackend::options(&gateway_spec(), &stand_in_bindings(true))
                .unwrap()
                .into_iter()
                .map(|o| o.to_string_lossy().into_owned())
                .collect();
        assert!(
            !plain
                .iter()
                .any(|o| o == crate::egress::AUTHORITY_BUNDLE_TARGET)
        );
        assert!(!plain.iter().any(|o| o.contains("authority-bundle")));
        for (name, _) in crate::egress::AUTHORITY_ENVIRONMENT {
            assert!(!plain.iter().any(|o| o == name), "{name}");
        }
        // Nothing of the authority's but its certificate is bound: no
        // option names the state directory or a key.
        assert!(
            !options
                .iter()
                .any(|o| o.contains("egress-authority") || o.ends_with(".key"))
        );
    }

    #[test]
    fn a_stand_ins_authority_is_refused_where_it_does_not_belong_and_required_where_it_does() {
        // A host running the gateway without its authority cannot give a
        // stand-in, RESTRICTION_UNAVAILABLE; a spec naming the authority's
        // bundle without a stand-in, or a stand-in without it, or its variables
        // wrongly, is malformed.
        assert_eq!(
            BubblewrapBackend::options(&stand_in_spec(), &stand_in_bindings(false))
                .unwrap_err()
                .reason,
            SandboxDenialReason::RestrictionUnavailable
        );
        let mut malformed = Vec::new();
        let mut forged = gateway_spec();
        forged.mounts.push(oath_core::sandbox::SandboxMount {
            target: crate::egress::AUTHORITY_BUNDLE_TARGET.into(),
            source: MountSource::CertificateBundle,
            host_path: None,
            access: MountAccess::ReadOnly,
        });
        malformed.push(forged);
        let mut unbundled = stand_in_spec();
        unbundled
            .mounts
            .retain(|m| m.target != crate::egress::AUTHORITY_BUNDLE_TARGET);
        malformed.push(unbundled);
        let mut twice = stand_in_spec();
        twice.mounts.push(oath_core::sandbox::SandboxMount {
            target: crate::egress::AUTHORITY_BUNDLE_TARGET.into(),
            source: MountSource::CertificateBundle,
            host_path: None,
            access: MountAccess::ReadOnly,
        });
        malformed.push(twice);
        let mut writable = stand_in_spec();
        for mount in &mut writable.mounts {
            if mount.target == crate::egress::AUTHORITY_BUNDLE_TARGET {
                mount.access = MountAccess::ReadWrite;
            }
        }
        malformed.push(writable);
        let mut unnamed = stand_in_spec();
        unnamed.environment.retain(|v| v != "SSL_CERT_FILE");
        malformed.push(unnamed);
        let mut named_without = gateway_spec();
        named_without.environment.push("SSL_CERT_FILE".into());
        malformed.push(named_without);
        for spec in malformed {
            assert_eq!(
                BubblewrapBackend::options(&spec, &stand_in_bindings(true))
                    .unwrap_err()
                    .reason,
                SandboxDenialReason::BackendFailed,
                "{spec:?}"
            );
        }
    }

    /// A layout with the host's certificate roots where this test says.
    fn gateway_layout() -> SystemLayout {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("etc/ssl/certs")).unwrap();
        std::fs::write(root.path().join("etc/ssl/cert.pem"), b"roots").unwrap();
        std::fs::write(
            root.path().join("etc/ssl/certs/ca-certificates.crt"),
            b"roots",
        )
        .unwrap();
        SystemLayout::discover_under(root.path())
    }

    fn gateway_bindings(egress: bool) -> HostBindings {
        HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            layout: gateway_layout(),
            egress: egress.then(|| crate::sandbox::EgressBinding {
                socket: PathBuf::from("/run/user/1000/oath/egress/1-2/p.sock"),
                forwarder: crate::egress::forwarder::Forwarder::installed("/usr/local/bin/oath"),
                authority_bundle: None,
            }),
            ..bindings()
        }
    }

    fn gateway_spec() -> SandboxSpec {
        crate::sandbox::with_gateway(
            derive_spec(WorkspaceAccess::ReadWrite, false, &gateway_layout()),
            &["crates.io:443".parse().unwrap()],
            &[],
            &gateway_layout(),
        )
    }

    #[test]
    fn a_gateway_spec_binds_its_socket_forwarder_and_roots_and_sets_the_proxy() {
        // The socket and the installed binary, read-only at their places; the
        // host's roots where the system keeps them, a bundle inside a bound
        // directory not bound twice; the proxy variables, constants; and still
        // a network namespace of its own.
        let spec = gateway_spec();
        assert_eq!(
            spec.environment,
            [
                "PATH",
                "LANG",
                "HOME",
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "http_proxy",
                "https_proxy",
                "NO_PROXY"
            ]
        );
        let options: Vec<String> = BubblewrapBackend::options(&spec, &gateway_bindings(true))
            .unwrap()
            .into_iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect();
        assert!(options.iter().any(|o| o == "--unshare-net"));
        assert!(contains_run(
            &options,
            &[
                "--ro-bind",
                "/run/user/1000/oath/egress/1-2/p.sock",
                crate::egress::SOCKET_TARGET
            ]
        ));
        assert!(contains_run(
            &options,
            &[
                "--ro-bind",
                "/usr/local/bin/oath",
                crate::egress::FORWARDER_TARGET
            ]
        ));
        assert!(contains_run(
            &options,
            &["--ro-bind", "/etc/ssl/certs", "/etc/ssl/certs"]
        ));
        assert!(contains_run(
            &options,
            &["--ro-bind", "/etc/ssl/cert.pem", "/etc/ssl/cert.pem"]
        ));
        assert!(
            !options
                .iter()
                .any(|o| o == "/etc/ssl/certs/ca-certificates.crt")
        );
        for (name, value) in crate::egress::PROXY_ENVIRONMENT {
            assert!(contains_run(&options, &["--setenv", name, value]), "{name}");
        }
        // A sandbox with no network has none of it.
        let off = derive_spec(WorkspaceAccess::ReadWrite, false, &gateway_layout());
        let plain: Vec<String> = BubblewrapBackend::options(&off, &gateway_bindings(true))
            .unwrap()
            .into_iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect();
        assert!(
            !plain
                .iter()
                .any(|o| o.contains("proxy") || o.contains("PROXY"))
        );
        assert!(!plain.iter().any(|o| o == crate::egress::SOCKET_TARGET));
    }

    #[test]
    fn a_gateway_spec_is_refused_without_its_gateway_or_when_it_does_not_hold_together() {
        // Row: a process granted network on a host that runs no gateway for it
        // is refused RESTRICTION_UNAVAILABLE; a spec whose network and mounts
        // disagree is malformed, BACKEND_FAILED.
        let spec = gateway_spec();
        assert_eq!(
            BubblewrapBackend::options(&spec, &gateway_bindings(false))
                .unwrap_err()
                .reason,
            SandboxDenialReason::RestrictionUnavailable
        );
        let mut malformed = Vec::new();
        let mut no_destination = spec.clone();
        no_destination.network = oath_core::sandbox::NetworkPolicy::Gateway {
            destinations: Vec::new(),
            local_network: Vec::new(),
        };
        malformed.push(no_destination);
        let mut no_socket = spec.clone();
        no_socket
            .mounts
            .retain(|m| m.source != MountSource::EgressSocket);
        malformed.push(no_socket);
        let mut elsewhere = spec.clone();
        for mount in &mut elsewhere.mounts {
            if mount.source == MountSource::HostBinary {
                mount.target = "/workspace/oath".into();
            }
        }
        malformed.push(elsewhere);
        let mut writable = spec.clone();
        for mount in &mut writable.mounts {
            if mount.source == MountSource::EgressSocket {
                mount.access = MountAccess::ReadWrite;
            }
        }
        malformed.push(writable);
        let mut foreign_roots = spec.clone();
        foreign_roots.mounts.push(oath_core::sandbox::SandboxMount {
            target: "/home/person/.ssh".into(),
            source: MountSource::CertificateBundle,
            host_path: None,
            access: MountAccess::ReadOnly,
        });
        malformed.push(foreign_roots);
        let mut no_proxy = spec.clone();
        no_proxy.environment.truncate(3);
        malformed.push(no_proxy);
        let mut off_with_mounts = spec.clone();
        off_with_mounts.network = oath_core::sandbox::NetworkPolicy::Off;
        off_with_mounts.environment.truncate(3);
        malformed.push(off_with_mounts);
        let mut off_with_proxy = derive_spec(WorkspaceAccess::Hidden, false, &gateway_layout());
        off_with_proxy.environment.push("HTTPS_PROXY".into());
        malformed.push(off_with_proxy);
        for (n, spec) in malformed.iter().enumerate() {
            assert_eq!(
                BubblewrapBackend::options(spec, &gateway_bindings(true))
                    .unwrap_err()
                    .reason,
                SandboxDenialReason::BackendFailed,
                "{n}"
            );
        }
    }

    #[test]
    fn a_gateway_sandbox_starts_its_forwarder_inside_before_its_command() {
        // Inside, under the filter, in the cgroup and its rlimits, `/bin/sh`
        // runs the forwarder's first step, waits, then becomes the command; a
        // sandbox with no network runs none.
        let spec = gateway_spec();
        let wrapper: Vec<String> = BubblewrapBackend::wrapper_with(&spec, &gateway_bindings(true))
            .into_iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect();
        let prlimit = BubblewrapBackend::wrapper(&spec).len();
        assert_eq!(wrapper[prlimit - 1], "--", "after the limits");
        assert_eq!(
            &wrapper[prlimit..],
            [
                TRAMPOLINE_SHELL,
                "-c",
                EGRESS_SCRIPT,
                EGRESS_SCRIPT_NAME,
                "3",
                crate::egress::FORWARDER_TARGET,
                crate::egress::forwarder::SUBCOMMAND,
                crate::egress::forwarder::START
            ]
        );
        assert!(EGRESS_SCRIPT.contains(crate::egress::forwarder::READY));
        let off = derive_spec(WorkspaceAccess::Hidden, false, &gateway_layout());
        assert_eq!(
            BubblewrapBackend::wrapper_with(&off, &gateway_bindings(true)),
            BubblewrapBackend::wrapper(&off)
        );
    }

    /// Run the forwarder script on the host with `forwarder`, a shell
    /// script standing in for it, and the command `echo command-ran "$@"`.
    #[cfg(target_os = "linux")]
    fn run_egress_script(forwarder: &str, extra: &[&str]) -> (Option<i32>, String, String) {
        let mut forwarder_argv = vec!["/bin/sh", "-c", forwarder, "fake-forwarder"];
        forwarder_argv.extend(extra);
        let output = std::process::Command::new(TRAMPOLINE_SHELL)
            .arg("-c")
            .arg(EGRESS_SCRIPT)
            .arg(EGRESS_SCRIPT_NAME)
            .arg(forwarder_argv.len().to_string())
            .args(&forwarder_argv)
            .args([
                "/bin/sh",
                "-c",
                "echo command-ran \"$@\"",
                "cmd",
                "a b",
                "$(touch pwned)",
            ])
            .env_clear()
            .output()
            .unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_command_runs_only_after_its_forwarder_says_it_is_listening() {
        // The forwarder first, waited for; one that fails or says anything else
        // ends the launch with 125 before the command runs; every word a
        // parameter, never script.
        let dir = tempfile::tempdir().unwrap();
        let ready = format!("echo '{}'", crate::egress::forwarder::READY);
        let (code, out, err) = run_egress_script(&ready, &[]);
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(out, "command-ran a b $(touch pwned)\n");
        // The forwarder's own output never reaches the command's.
        assert!(!out.contains("listening"));
        for (forwarder, why) in [
            ("exit 1", "could not start"),
            ("echo 'something else'", "did not start"),
            ("true", "did not start"),
        ] {
            let (code, out, err) = run_egress_script(forwarder, &[]);
            assert_eq!(code, Some(TRAMPOLINE_REFUSED), "{forwarder}: {err}");
            assert!(err.contains(why), "{forwarder}: {err}");
            assert_eq!(out, "", "{forwarder}: the command never ran");
        }
        assert!(!Path::new("pwned").exists());
        // The forwarder's words reach it as words, and the command's are
        // not among them.
        let saw = dir.path().join("saw");
        let record = format!(
            "printf '%s|' \"$@\" > '{}'; echo 'oath-egress-forwarder: listening'",
            saw.display()
        );
        let (code, _, err) = run_egress_script(&record, &["x y", "$(touch pwned2)"]);
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(
            std::fs::read_to_string(&saw).unwrap(),
            "x y|$(touch pwned2)|"
        );
        assert!(!Path::new("pwned2").exists());
    }

    #[test]
    fn the_command_is_told_from_the_forwarder_by_its_number_in_the_namespace() {
        // A signal goes to the init's child the namespace numbers 2, the
        // command, not the forwarder's server beside it.
        let status = "Name:\tpython3\nNSpid:\t48211\t2\nNSsid:\t1\n";
        assert_eq!(innermost_pid(status), Some(2));
        assert_eq!(innermost_pid("NSpid:\t4242\n"), Some(4242));
        assert_eq!(innermost_pid("Name:\tx\n"), None);
    }

    #[test]
    fn every_spec_names_its_cgroup_limits_and_one_naming_none_is_refused() {
        // Every sandbox gets its memory, task and CPU bounds; a spec naming
        // none, as one recorded before specs named their limits does, is
        // refused, not launched unbounded.
        let base = derive_spec(WorkspaceAccess::Hidden, false, &bindings().layout);
        let limits = base.limits;
        assert_eq!(
            limits.memory_max_bytes,
            Some(crate::sandbox::memory_max_bytes())
        );
        assert!(limits.memory_max_bytes.unwrap() <= crate::sandbox::MEMORY_MAX_CEILING);
        assert_eq!(limits.memory_swap_max_bytes, Some(0));
        assert_eq!(limits.tasks_max, Some(512));
        assert_eq!(limits.cpu_weight, Some(50));
        assert!(
            limits.tasks_max.unwrap() > limits.max_processes,
            "the familiar rlimit binds first"
        );
        BubblewrapBackend::options(&base, &bindings()).unwrap();
        for unset in 0..4 {
            let mut spec = base.clone();
            match unset {
                0 => spec.limits.memory_max_bytes = None,
                1 => spec.limits.memory_swap_max_bytes = None,
                2 => spec.limits.tasks_max = None,
                _ => spec.limits.cpu_weight = None,
            }
            let refusal = BubblewrapBackend::options(&spec, &bindings()).unwrap_err();
            assert_eq!(
                refusal.reason,
                SandboxDenialReason::RestrictionUnavailable,
                "{unset}"
            );
        }
        for weight in [0, 10_001] {
            let mut spec = base.clone();
            spec.limits.cpu_weight = Some(weight);
            let refusal = BubblewrapBackend::options(&spec, &bindings()).unwrap_err();
            assert_eq!(refusal.reason, SandboxDenialReason::BackendFailed);
        }
    }

    /// The score a test's trampoline is given: above this test process's
    /// own, as a launch's is, so the write raises it.
    #[cfg(target_os = "linux")]
    fn test_score() -> i32 {
        super::super::oom_score_adj_for_sandboxes()
    }

    /// Run the trampoline with `cgroup` and `filter` on descriptor 3, its
    /// command listing its descriptors, and say how it ended and what it
    /// wrote.
    #[cfg(target_os = "linux")]
    fn run_trampoline(cgroup: &Path, filter: Option<&Path>) -> (Option<i32>, String, String) {
        run_trampoline_with(cgroup, filter, false, None)
    }

    /// The trampoline told it holds secrets when `flag`, with `four`, if
    /// any, on descriptor 4.
    #[cfg(target_os = "linux")]
    fn run_trampoline_with(
        cgroup: &Path,
        filter: Option<&Path>,
        flag: bool,
        four: Option<&Path>,
    ) -> (Option<i32>, String, String) {
        let (code, out, err, _) = run_script(
            TRAMPOLINE_SHELL,
            TRAMPOLINE,
            cgroup,
            &test_score().to_string(),
            filter,
            (flag, four),
        );
        (code, out, err)
    }

    /// Run `script` as the trampoline is run, under `shell`, with `oom` as
    /// its score, `filter` mapped onto descriptor 3, the secrets' flag set
    /// when `secrets.0`, and the file `secrets.1` names, if any, on
    /// descriptor 4; and say how it ended, what it wrote, and the shell's
    /// pid.
    #[cfg(target_os = "linux")]
    fn run_script(
        shell: &str,
        script: &str,
        cgroup: &Path,
        oom: &str,
        filter: Option<&Path>,
        secrets: (bool, Option<&Path>),
    ) -> (Option<i32>, String, String, u32) {
        use command_fds::{CommandFdExt as _, FdMapping};
        let mut command = std::process::Command::new(shell);
        command
            .arg("-c")
            .arg(script)
            .arg(TRAMPOLINE_NAME)
            .arg(cgroup)
            .arg(oom)
            .arg(if secrets.0 { "4" } else { "" })
            .args([
                "/bin/sh",
                "-c",
                "echo ran; cat /proc/self/oom_score_adj; /usr/bin/ls /proc/self/fd",
            ])
            .env_clear()
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let open = |path: &Path| std::os::fd::OwnedFd::from(std::fs::File::open(path).unwrap());
        let mut mappings = Vec::new();
        if let Some(filter) = filter {
            mappings.push(FdMapping {
                parent_fd: open(filter),
                child_fd: 3,
            });
        }
        if let Some(secrets) = secrets.1 {
            mappings.push(FdMapping {
                parent_fd: open(secrets),
                child_fd: 4,
            });
        }
        command.fd_mappings(mappings).unwrap();
        let child = command.spawn().unwrap();
        let pid = child.id();
        let output = child.wait_with_output().unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
            pid,
        )
    }

    /// A stand-in for a cgroup, whose `cgroup.procs` is a file the
    /// trampoline writes its pid to, and a stand-in for the filter.
    #[cfg(target_os = "linux")]
    fn stand_ins(root: &Path) -> (PathBuf, PathBuf) {
        let cgroup = root.join("cgroup");
        std::fs::create_dir(&cgroup).unwrap();
        std::fs::write(cgroup.join("cgroup.procs"), "").unwrap();
        let filter = root.join("filter");
        std::fs::write(&filter, b"bytes").unwrap();
        (cgroup, filter)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_trampoline_reads_every_path_as_a_parameter_never_as_script() {
        // The script is a literal, and a path holding shell syntax is a path. A
        // stand-in for a cgroup, whose `cgroup.procs` is a file the trampoline
        // writes its pid to, named to run a command if it were ever read as
        // script.
        let root = tempfile::tempdir().unwrap();
        let cgroup = root.path().join("a b;$(touch pwned)`touch pwned2`");
        std::fs::create_dir(&cgroup).unwrap();
        std::fs::write(cgroup.join("cgroup.procs"), "").unwrap();
        let filter = root.path().join("filter");
        std::fs::write(&filter, b"bytes").unwrap();
        let (code, out, err, shell) = run_script(
            TRAMPOLINE_SHELL,
            TRAMPOLINE,
            &cgroup,
            &test_score().to_string(),
            Some(&filter),
            (false, None),
        );
        assert_eq!(code, Some(0), "{err}");
        assert!(out.starts_with("ran\n"), "{out}");
        assert_eq!(
            std::fs::read_to_string(cgroup.join("cgroup.procs")).unwrap(),
            format!("{shell}\n"),
            "the shell moves itself, by writing its own pid"
        );
        for planted in ["pwned", "pwned2"] {
            assert!(!root.path().join(planted).exists(), "{planted}");
            assert!(!Path::new(planted).exists(), "{planted}");
        }
        // The filter reaches the command's launcher on descriptor 3, where
        // the host mapped it, and the trampoline opens nothing by path.
        let fds: Vec<&str> = out.lines().skip(2).collect();
        assert!(fds.contains(&"3"), "{fds:?}");
        assert!(!TRAMPOLINE.contains("/fd/"), "nothing opened through /proc");
    }

    // The trampoline raises its own score in the kernel's choice under memory
    // pressure, by its own pid, before it becomes bubblewrap, so its command
    // inherits it; one it cannot set, or that does not read back, refuses the
    // launch before anything runs.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_trampoline_puts_its_sandbox_before_the_host_and_refuses_a_score_it_cannot_set() {
        let root = tempfile::tempdir().unwrap();
        let (cgroup, filter) = stand_ins(root.path());
        let score = test_score();
        let own: i32 = std::fs::read_to_string("/proc/self/oom_score_adj")
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            score > own || score == 1000,
            "{score} above the host's {own}"
        );
        let (code, out, err) = run_trampoline(&cgroup, Some(&filter));
        assert_eq!(code, Some(0), "{err}");
        assert_eq!(
            out.lines().nth(1),
            Some(score.to_string().as_str()),
            "{out}"
        );
        assert!(
            TRAMPOLINE.contains(r#""/proc/$$/oom_score_adj""#),
            "by its own pid"
        );
        // Lowering needs a privilege no sandbox holds, and a score past the
        // kernel's greatest is no score: either is refused.
        for refused in ["-1000", "1001", "not a score"] {
            let (code, out, err, _) = run_script(
                TRAMPOLINE_SHELL,
                TRAMPOLINE,
                &cgroup,
                refused,
                Some(&filter),
                (false, None),
            );
            if refused == "-1000" && own == -1000 {
                continue;
            }
            assert_eq!(code, Some(TRAMPOLINE_REFUSED), "{refused}: {err}");
            assert!(err.contains("before the host"), "{err}");
            assert_eq!(out, "", "the command never ran");
        }
        assert_eq!(super::super::oom_score_adj_above(Some(0)), 500);
        assert_eq!(super::super::oom_score_adj_above(Some(200)), 500);
        assert_eq!(super::super::oom_score_adj_above(Some(500)), 501);
        assert_eq!(super::super::oom_score_adj_above(Some(1000)), 1000);
        assert_eq!(super::super::oom_score_adj_above(None), 500);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_trampoline_that_cannot_place_or_filter_runs_nothing() {
        // `set -eu`, and each step checked, so a cgroup it cannot join or a
        // filter it was not given ends it, with its own status, before the
        // command could run.
        let root = tempfile::tempdir().unwrap();
        let (cgroup, filter) = stand_ins(root.path());

        let (code, out, err) = run_trampoline(&root.path().join("absent"), Some(&filter));
        assert_eq!(code, Some(TRAMPOLINE_REFUSED), "{err}");
        assert!(err.contains("cgroup could not be joined"), "{err}");
        assert_eq!(out, "", "the command never ran");

        let (code, out, err) = run_trampoline(&cgroup, None);
        assert_eq!(code, Some(TRAMPOLINE_REFUSED), "{err}");
        assert!(err.contains("filter could not be opened"), "{err}");
        assert_eq!(out, "", "the command never ran");

        // A process's secrets it was not given end it the same way, before
        // anything runs.
        let (code, out, err) = run_trampoline_with(&cgroup, Some(&filter), true, None);
        assert_eq!(code, Some(TRAMPOLINE_REFUSED), "{err}");
        assert!(
            err.contains("secret references could not be opened"),
            "{err}"
        );
        assert_eq!(out, "", "the command never ran");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_trampoline_whose_printf_is_not_a_builtin_still_moves_the_shell_itself() {
        // A shell that forks a `printf` to write would, writing `0` or to
        // `/proc/self`, move or score the child and exec bubblewrap from
        // outside the cgroup and unscored. Its own pid, `$$`, moves and scores
        // the shell whoever writes it. bash, with its builtin turned off,
        // stands in for such a shell; the script is the literal itself.
        let root = tempfile::tempdir().unwrap();
        let (cgroup, filter) = stand_ins(root.path());
        let external = format!("enable -n printf\n{TRAMPOLINE}");
        let (code, out, err, shell) = run_script(
            "/bin/bash",
            &external,
            &cgroup,
            &test_score().to_string(),
            Some(&filter),
            (false, None),
        );
        assert_eq!(code, Some(0), "{err}");
        assert!(out.starts_with("ran\n"), "{out}");
        assert_eq!(out.lines().nth(1), Some(test_score().to_string().as_str()));
        assert_eq!(
            std::fs::read_to_string(cgroup.join("cgroup.procs")).unwrap(),
            format!("{shell}\n"),
            "the shell's own pid, though a forked printf wrote it"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_trampoline_not_in_its_cgroup_after_the_write_runs_nothing() {
        // The join is checked, not assumed. A `cgroup.procs` that takes the
        // write and does not list the shell after it, here one that discards
        // what it is given, ends the launch with the trampoline's own status
        // before bubblewrap could run outside the cgroup's bounds.
        let root = tempfile::tempdir().unwrap();
        let cgroup = root.path().join("cgroup");
        std::fs::create_dir(&cgroup).unwrap();
        std::os::unix::fs::symlink("/dev/null", cgroup.join("cgroup.procs")).unwrap();
        let filter = root.path().join("filter");
        std::fs::write(&filter, b"bytes").unwrap();
        let (code, out, err) = run_trampoline(&cgroup, Some(&filter));
        assert_eq!(code, Some(TRAMPOLINE_REFUSED), "{err}");
        assert!(err.contains("written but not joined"), "{err}");
        assert_eq!(out, "", "the command never ran");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_trampoline_passes_a_processs_secrets_on_descriptor_4_and_never_names_a_value() {
        // The values reach bubblewrap's `--args 4` from the sealed memfd the
        // host maps there, never through a path or a parameter; and a process
        // holding none gets no descriptor 4, one there closed before
        // bubblewrap.
        let root = tempfile::tempdir().unwrap();
        let (cgroup, filter) = stand_ins(root.path());
        let value = oath_core::secret::Secret::new("value-on-no-command-line".to_owned());
        let sealed =
            super::super::secret_environment::SealedSecrets::seal(&[("API_TOKEN", &value)])
                .unwrap();
        let (code, out, err) =
            run_trampoline_with(&cgroup, Some(&filter), true, Some(sealed.path()));
        assert_eq!(code, Some(0), "{err}");
        // `ls` reads its listing through a descriptor of its own, the
        // lowest free: 5 beside the filter's 3 and the secrets' 4, and 4
        // beside the filter's alone.
        assert_eq!(
            listed_by_the_trampoline(&out, &["0", "1", "2", "3", "4", "5"]),
            ["0", "1", "2", "3", "4", "5"],
            "{out}"
        );
        let (_, none, _) = run_trampoline(&cgroup, Some(&filter));
        assert_eq!(
            listed_by_the_trampoline(&none, &["0", "1", "2", "3", "4"]),
            ["0", "1", "2", "3", "4"],
            "{none}"
        );
        // A descriptor 4 the launcher was handed though it holds no
        // secrets is closed before bubblewrap: `ls`'s own takes 4 again.
        let (_, closed, _) =
            run_trampoline_with(&cgroup, Some(&filter), false, Some(sealed.path()));
        assert_eq!(
            listed_by_the_trampoline(&closed, &["0", "1", "2", "3", "4"]),
            ["0", "1", "2", "3", "4"],
            "{closed}"
        );
        assert!(!TRAMPOLINE.contains("value-on-no-command-line"));
    }

    /// The descriptors the trampoline's command listed, after its first
    /// two lines, less those this test process itself holds without
    /// close-on-exec and `expected` does not name.
    ///
    /// A descriptor the process running the trampoline *inherited* without
    /// close-on-exec is the host's start to close, not this crate's
    /// (`apps/cli/src/descriptors.rs`), and the test binary may be started
    /// holding some, a CI runner's for one; any other must be absent. As
    /// `sandbox_adversarial`'s `only_the_standard_streams_are_inherited` reads
    /// them.
    #[cfg(target_os = "linux")]
    fn listed_by_the_trampoline<'a>(out: &'a str, expected: &[&str]) -> Vec<&'a str> {
        let inherited = inherited_without_close_on_exec();
        out.lines()
            .skip(2)
            .filter(|fd| expected.contains(fd) || !inherited.iter().any(|held| held == fd))
            .collect()
    }

    /// This process's descriptors above the standard streams that are not
    /// close-on-exec, read from `/proc/self/fdinfo` (`O_CLOEXEC` is
    /// `0o2000000` in its octal `flags`).
    #[cfg(target_os = "linux")]
    fn inherited_without_close_on_exec() -> Vec<String> {
        std::fs::read_dir("/proc/self/fdinfo")
            .unwrap()
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().to_str()?.to_owned();
                let fd: u32 = name.parse().ok()?;
                let info = std::fs::read_to_string(entry.path()).ok()?;
                let flags = info.lines().find_map(|l| l.strip_prefix("flags:"))?.trim();
                let flags = u32::from_str_radix(flags, 8).ok()?;
                (fd > 2 && flags & 0o2_000_000 == 0).then_some(name)
            })
            .collect()
    }

    #[test]
    fn a_secret_reference_adds_args_4_after_the_constants_and_no_value() {
        // `--clearenv` stays, so the command's environment is the constants and
        // the references alone whatever `/bin/sh` exports, and a process
        // holding references reads them from descriptor 4.
        let spec = derive_spec(WorkspaceAccess::Hidden, false, &bindings().layout);
        let prepared = PreparedSandbox {
            shared: None,
            covers: None,
            spec: spec.clone(),
            launcher: PathBuf::from("/usr/bin/bwrap"),
            options: BubblewrapBackend::options(&spec, &bindings()).unwrap(),
            wrapper: BubblewrapBackend::wrapper(&spec),
            masks: None,
            executables: Vec::new(),
            looked_at: None,
            #[cfg(target_os = "linux")]
            syscall_filter: super::super::syscall_filter::program(super::super::SYSCALL_FILTER)
                .unwrap(),
            #[cfg(target_os = "linux")]
            sealed_filter: super::super::syscall_filter::sealed(
                &super::super::syscall_filter::program(super::super::SYSCALL_FILTER).unwrap(),
            )
            .unwrap(),
        };
        let render_held = |secrets: bool, held: bool| -> Vec<String> {
            BubblewrapBackend::trampoline_arguments(
                &prepared,
                Path::new("/cg"),
                500,
                secrets,
                held,
                "/",
                "env",
                &[],
            )
            .into_iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect()
        };
        let render = |secrets: bool| render_held(secrets, false);
        // A command whose covers are watched waits to be told, and no other.
        let held = render_held(true, true);
        let block = held.iter().position(|a| a == "--block-fd").unwrap();
        assert_eq!(held[block + 1], "10");
        assert!(block < held.iter().position(|a| a == "--chdir").unwrap());
        assert!(!render(true).iter().any(|a| a == "--block-fd"));
        let plain = render(false);
        assert_eq!(plain[4], "500", "the score");
        assert_eq!(plain[5], "", "no secrets for a process holding none");
        assert!(!plain.iter().any(|a| a == "--args"));
        let with = render(true);
        assert_eq!(with[5], "4", "the descriptor they are on, never a path");
        let clearenv = with.iter().position(|a| a == "--clearenv").unwrap();
        let args = with.iter().position(|a| a == "--args").unwrap();
        let chdir = with.iter().position(|a| a == "--chdir").unwrap();
        assert!(clearenv < args && args < chdir, "{with:?}");
        assert_eq!(with[args + 1], "4");
        let setenvs: Vec<&String> = with
            .windows(2)
            .filter(|w| w[0] == "--setenv")
            .map(|w| &w[1])
            .collect();
        assert_eq!(setenvs, ["PATH", "LANG", "HOME"], "only the constants");
    }

    #[test]
    fn a_secret_references_value_is_enforced_and_its_stand_in_and_a_bad_variable_are_refused() {
        // A value is delivered; a stand-in only into a sandbox whose network
        // goes through its gateway; a variable the backend sets, a loader's or
        // one named twice is refused whatever made the spec.
        let base = derive_spec(WorkspaceAccess::Hidden, false, &bindings().layout);
        let reference = |variable: &str, form| oath_core::sandbox::SecretReference {
            variable: variable.into(),
            binding_id: oath_core::ids::CredentialBindingId::generate(),
            form,
        };
        let mut value = base.clone();
        value.secrets.push(reference(
            "API_TOKEN",
            oath_core::sandbox::SecretForm::Value,
        ));
        BubblewrapBackend::options(&value, &bindings()).unwrap();
        let mut stand_in = base.clone();
        stand_in.secrets.push(reference(
            "API_TOKEN",
            oath_core::sandbox::SecretForm::StandIn,
        ));
        assert_eq!(
            BubblewrapBackend::options(&stand_in, &bindings())
                .unwrap_err()
                .reason,
            SandboxDenialReason::BackendFailed,
            "a stand-in with no gateway"
        );
        // `PWD` and `SHLVL` too, set inside before the command runs.
        for variable in [
            "PATH",
            "HOME",
            "LD_PRELOAD",
            "HTTPS_PROXY",
            "PWD",
            "SHLVL",
            "lower",
            "A-B",
        ] {
            let mut bad = base.clone();
            bad.secrets
                .push(reference(variable, oath_core::sandbox::SecretForm::Value));
            assert_eq!(
                BubblewrapBackend::options(&bad, &bindings())
                    .unwrap_err()
                    .reason,
                SandboxDenialReason::BackendFailed,
                "{variable}"
            );
        }
        let mut twice = value.clone();
        twice.secrets.push(reference(
            "API_TOKEN",
            oath_core::sandbox::SecretForm::Value,
        ));
        assert!(BubblewrapBackend::options(&twice, &bindings()).is_err());
    }

    #[test]
    fn a_sandboxs_cgroup_is_named_for_its_sandbox() {
        // `sandbox-<sandbox id>`, one per sandbox.
        let id = oath_core::ids::SandboxId::generate();
        let name = cgroup_name(id);
        let text = id.to_string();
        assert_eq!(
            name,
            format!("sandbox-{}", text.trim_start_matches("sandbox_"))
        );
        assert!(!name.contains('/'), "{name}");
    }

    #[test]
    fn limits_are_applied_as_hard_and_soft() {
        // A soft limit alone could be raised by the process it binds.
        let spec = derive_spec(WorkspaceAccess::Hidden, false, &bindings().layout);
        let wrapper: Vec<String> = BubblewrapBackend::wrapper(&spec)
            .into_iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect();
        assert_eq!(wrapper.first().map(String::as_str), Some(PRLIMIT));
        assert!(wrapper.contains(&"--nproc=256:256".to_owned()));
        assert!(wrapper.contains(&"--core=0:0".to_owned()));
        assert_eq!(wrapper.last().map(String::as_str), Some("--"));
    }

    #[test]
    fn a_missing_launcher_is_unavailable_not_a_failure() {
        let backend = BubblewrapBackend::at("/nonexistent/bwrap");
        let refusal = backend.unavailable().unwrap();
        assert_eq!(refusal.reason, SandboxDenialReason::BackendUnavailable);
    }
}
