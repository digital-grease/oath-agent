//! The Linux reference backend: bubblewrap.
//!
//! bubblewrap builds a fresh set of namespaces and a filesystem view from
//! nothing, then runs one command in it. Everything the command can see was
//! put there by an argument this module wrote from a [`SandboxSpec`].
//!
//! # What a launch looks like
//!
//! ```text
//! bwrap  <namespaces> <hardening> <environment> <mounts>  --chdir <cwd>  --
//!        /usr/bin/prlimit <limits> --
//!        <program> <args...>
//! ```
//!
//! * **Namespaces:** user, mount, PID, network, IPC, UTS and cgroup. A
//!   non-`try` flag for each, so a host that cannot provide one fails the
//!   launch instead of quietly running without it. Nested user namespaces are
//!   disabled, which closes the usual route back to capabilities.
//! * **Hardening:** every capability dropped, a new session so the process
//!   cannot reach the host's terminal, and death with the parent. bubblewrap
//!   sets `no_new_privs` itself.
//! * **The whole tree ends together.** The command runs in its own PID
//!   namespace, whose init is bubblewrap's, and that init dies with the
//!   bubblewrap process the supervisor holds. When a PID namespace's init
//!   dies the kernel kills every process in it, however it detached, so
//!   ending one child ends the sandbox. That is what makes a timeout a
//!   cleanup rather than a hope. The teardown is not instant, and the
//!   supervisor's process can be reaped before it finishes, so
//!   [`SandboxBackend::stop`] waits for the init itself to have exited, which
//!   the kernel allows only once every other process in the namespace is
//!   gone. A child dropped without a stop ends its sandbox the same way,
//!   by killing the init ([`SandboxBackend::abandon`]), since the init asks
//!   to die with its parent only once the sandbox is built.
//! * **Descriptors:** a launch passes on only what the host process holds
//!   without close-on-exec. Everything Rust opens is close-on-exec; what the
//!   host *inherited* open is marked at its start, by the binary
//!   (`apps/cli/src/descriptors.rs`), since this crate forbids the `unsafe`
//!   code that touching an inherited descriptor takes. Another program that
//!   drives this crate must do the same.
//! * **Limits:** `prlimit` runs inside the sandbox and applies the spec's
//!   rlimits before replacing itself with the command, so the limits bind the
//!   command and everything it starts.
//!
//! # Refusing
//!
//! Every spec is launched once with `true` before the real command
//! ([`SandboxBackend::prepare`]). A spec that cannot be set up is refused
//! there, before a process is registered, and recorded as `sandbox.denied`. A
//! refusal is final: nothing here retries with fewer restrictions.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use oath_core::process::CommandLine;
use oath_core::sandbox::{
    MountAccess, MountSource, SandboxBackendKind, SandboxDenialReason, SandboxSpec,
};

use super::{
    ENVIRONMENT, HostBindings, PreparedSandbox, ProcessSignal, SandboxBackend, SandboxRefusal,
    SandboxedChild,
};

/// Where bubblewrap is looked for.
///
/// System directories only, never the daemon's `PATH`: which program is
/// trusted to build the sandbox should not depend on how the host was started.
const LAUNCHER_CANDIDATES: &[&str] = &["/usr/bin/bwrap", "/usr/local/bin/bwrap", "/bin/bwrap"];

/// The limit-setting program, inside the sandbox.
const PRLIMIT: &str = "/usr/bin/prlimit";

/// How long a probe or a preflight may take.
///
/// **Provisional.** Setting up a sandbox takes milliseconds; ten seconds only
/// stops a wedged launcher from holding an operation open forever.
const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(10);

/// The sandbox's host name, so a process cannot learn the host's.
const HOSTNAME: &str = "oath-sandbox";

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
        let mut out: Vec<OsString> = Vec::new();
        let mut push =
            |parts: &[&std::ffi::OsStr]| out.extend(parts.iter().map(|p| (*p).to_owned()));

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
            "--cap-drop",
            "ALL",
            "--hostname",
            HOSTNAME,
            "--clearenv",
        ] {
            push(&[flag.as_ref()]);
        }
        for (name, value) in ENVIRONMENT {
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
                MountSource::Workspace => push(&[bind.as_ref(), workspace.as_os_str(), target]),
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
                    let host = workspace.join(".git");
                    if std::fs::symlink_metadata(&host).is_ok() {
                        push(&["--ro-bind".as_ref(), host.as_os_str(), target]);
                    } else {
                        push(&["--tmpfs".as_ref(), target]);
                        push(&["--remount-ro".as_ref(), target]);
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
                MountSource::ExtensionPackage | MountSource::ExtensionEnvironment => {
                    // Read-only whatever the spec's access says: an extension
                    // never alters its own package or environment.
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
                MountSource::PrivateTmpfs => push(&["--tmpfs".as_ref(), target]),
                MountSource::Proc => push(&["--proc".as_ref(), target]),
                MountSource::Dev => push(&["--dev".as_ref(), target]),
                // Refused above, by `refuse_unenforced`, until the unit that
                // binds each.
                MountSource::ProtectedPath
                | MountSource::CertificateBundle
                | MountSource::EgressSocket
                | MountSource::HostBinary => {
                    return Err(unenforced("a mount source this build does not bind"));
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

/// A spec naming a record this build does not yet enforce is refused, as
/// `RESTRICTION_UNAVAILABLE`, rather than launched without it (invariant 7).
///
/// The records arrive and their enforcement in the units after it: the cgroup's
/// limits in the second, protected paths in the fourth, secret references in
/// the fifth, the gateway and its mounts in the sixth. No spec this build
/// derives names any of them; the refusal is for one that does, so a spec never
/// says a sandbox was asked for something it could not have had. Each unit
/// removes its part of this check as it builds what it names.
fn refuse_unenforced(spec: &SandboxSpec) -> Result<(), SandboxRefusal> {
    let limits = spec.limits;
    if limits.memory_max_bytes.is_some()
        || limits.memory_swap_max_bytes.is_some()
        || limits.tasks_max.is_some()
        || limits.cpu_weight.is_some()
    {
        return Err(unenforced(
            "a cgroup limit, which this build does not apply",
        ));
    }
    if spec.network != oath_core::sandbox::NetworkPolicy::Off {
        return Err(unenforced(
            "network through the egress gateway, which this build has not",
        ));
    }
    if !spec.secrets.is_empty() {
        return Err(unenforced(
            "a secret reference, which this build does not deliver",
        ));
    }
    if spec.mounts.iter().any(|m| {
        matches!(
            m.source,
            MountSource::ProtectedPath
                | MountSource::CertificateBundle
                | MountSource::EgressSocket
                | MountSource::HostBinary
        )
    }) {
        return Err(unenforced("a mount source this build does not bind"));
    }
    Ok(())
}

fn unenforced(what: &str) -> SandboxRefusal {
    SandboxRefusal::new(
        SandboxDenialReason::RestrictionUnavailable,
        format!("the spec names {what}"),
    )
}

impl BubblewrapBackend {
    /// The limit-setting prefix that runs inside the sandbox, ending in `--`.
    #[must_use]
    pub fn wrapper(spec: &SandboxSpec) -> Vec<OsString> {
        let limits = spec.limits;
        let both = |flag: &str, value: u64| OsString::from(format!("--{flag}={value}:{value}"));
        vec![
            PRLIMIT.into(),
            both("nproc", limits.max_processes),
            both("nofile", limits.max_open_files),
            both("fsize", limits.max_file_size_bytes),
            both("core", limits.core_dump_bytes),
            "--".into(),
        ]
    }

    fn command(
        &self,
        prepared: &PreparedSandbox,
        cwd: &str,
        program: &str,
        args: &[String],
    ) -> tokio::process::Command {
        let mut command = tokio::process::Command::new(&prepared.launcher);
        command
            .args(&prepared.options)
            .arg("--chdir")
            .arg(cwd)
            .arg("--")
            .args(&prepared.wrapper)
            .arg(program)
            .args(args)
            // bubblewrap's own environment is emptied too. It needs nothing
            // from the host's, and `--clearenv` covers only the command.
            .env_clear()
            .stdin(Stdio::null())
            .kill_on_drop(true);
        command
    }

    /// Launch `true` inside `prepared` and report how it went.
    async fn trial(
        &self,
        prepared: &PreparedSandbox,
    ) -> Result<(), (Option<std::io::ErrorKind>, String)> {
        use tokio::io::AsyncReadExt as _;
        let mut command = self.command(prepared, "/", "true", &[]);
        command.stdout(Stdio::null()).stderr(Stdio::piped());
        // Held as a launched sandbox is, so a trial dropped half way, its
        // caller's future dropped, ends what it launched.
        let mut child = SandboxedChild::new(
            command
                .spawn()
                .map_err(|e| (Some(e.kind()), e.to_string()))?,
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
                // Ended as a stop ends a sandbox, not dropped: a launcher
                // wedged while building the sandbox is the one a kill of its
                // own process could leave running.
                self.stop(&mut child).await;
                Err((None, "the launcher did not finish in time".to_owned()))
            }
            Ok((Err(e), _)) => Err((Some(e.kind()), e.to_string())),
            Ok((Ok(status), _)) if status.success() => Ok(()),
            Ok((Ok(status), stderr)) => Err((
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
        // before a trial runs. Built, and not yet passed to the launcher: that
        // waits on.
        #[cfg(target_os = "linux")]
        let syscall_filter = super::syscall_filter::program_for_launch(spec)?;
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
            wrapper: Self::wrapper(spec),
            syscall_filter,
        })
    }

    fn unavailable(&self) -> Option<SandboxRefusal> {
        if !self.launcher.is_file() {
            return Some(SandboxRefusal::new(
                SandboxDenialReason::BackendUnavailable,
                format!("bubblewrap is not installed at {}", self.launcher.display()),
            ));
        }
        if !Path::new(PRLIMIT).is_file() {
            return Some(SandboxRefusal::new(
                SandboxDenialReason::RestrictionUnavailable,
                format!("{PRLIMIT} is not installed, so resource limits cannot be applied"),
            ));
        }
        None
    }
}

#[async_trait]
impl SandboxBackend for BubblewrapBackend {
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
            workspace_root: PathBuf::from("/nonexistent"),
            layout,
            python_runtime: None,
            extensions: Default::default(),
        };
        let prepared = self.prepared(&spec, &bindings)?;
        self.trial(&prepared).await.map_err(|(kind, detail)| {
            let reason = if kind == Some(std::io::ErrorKind::NotFound) {
                SandboxDenialReason::BackendUnavailable
            } else {
                SandboxDenialReason::RestrictionUnavailable
            };
            SandboxRefusal::new(reason, detail)
        })
    }

    async fn prepare(
        &self,
        spec: &SandboxSpec,
        bindings: &HostBindings,
    ) -> Result<PreparedSandbox, SandboxRefusal> {
        if let Some(refusal) = self.unavailable() {
            return Err(refusal);
        }
        let prepared = self.prepared(spec, bindings)?;
        self.trial(&prepared).await.map_err(|(kind, detail)| {
            let reason = if kind == Some(std::io::ErrorKind::NotFound) {
                SandboxDenialReason::BackendUnavailable
            } else {
                SandboxDenialReason::BackendFailed
            };
            SandboxRefusal::new(reason, detail)
        })?;
        Ok(prepared)
    }

    fn spawn(
        &self,
        prepared: &PreparedSandbox,
        cwd: &str,
        command: &CommandLine,
        stdin: bool,
    ) -> std::io::Result<tokio::process::Child> {
        let mut launch = self.command(prepared, cwd, &command.program, &command.args);
        if stdin {
            launch.stdin(Stdio::piped());
        }
        launch.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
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
        let Some(command) = child_of(init) else {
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
    async fn stop(&self, child: &mut tokio::process::Child) {
        stop_namespace(child).await;
    }

    #[cfg(target_os = "linux")]
    fn abandon(&self, child: &mut tokio::process::Child) {
        abandon_namespace(child);
    }
}

/// How long [`SandboxBackend::stop`] waits for the namespace to go before it
/// falls back to killing the supervisor's own child.
///
/// **Provisional.** The init appears within milliseconds of the launch and
/// dies within milliseconds of the kill, even with a fork bomb at the process
/// limit on a loaded host. Ten seconds only bounds a stop that would otherwise
/// wait forever on a host that does not behave as documented.
#[cfg(target_os = "linux")]
const TEARDOWN_LIMIT: Duration = Duration::from_secs(10);

/// End the sandbox by killing its PID namespace's init, then reap the
/// supervisor's child.
///
/// Killing the supervisor's child first and relying on `--die-with-parent` is
/// not enough, for two reasons found under load. A stop that arrives while
/// bubblewrap is still setting up can kill it after it has made the
/// namespace and before the init has asked to die with its parent, leaving a
/// sandbox that runs on with nobody supervising it. And even when the init
/// does follow, the kernel empties the namespace after the supervisor's child
/// has been reaped, so the supervisor would report a stop that was still
/// happening.
///
/// Killing the init instead closes both. A `SIGKILL` from an ancestor
/// namespace always reaches a namespace's init, whatever it has set up, and
/// its death makes the kernel kill everything else in the namespace and
/// reap it before the init itself can be reaped. bubblewrap's outer process
/// exits only after reaping the init, so once it has been waited for, nothing
/// in the sandbox is running.
#[cfg(target_os = "linux")]
async fn stop_namespace(child: &mut tokio::process::Child) {
    let waited = tokio::time::timeout(TEARDOWN_LIMIT, async {
        loop {
            // Exited: either it never made a namespace, or it reaped the
            // init, which happens only after the namespace is empty.
            if !matches!(child.try_wait(), Ok(None)) {
                return;
            }
            if let Some(parent) = child.id()
                && let Some(init) = namespace_init(parent)
            {
                let _ = rustix::process::pidfd_send_signal(&init, rustix::process::Signal::KILL);
                let _ = child.wait().await;
                return;
            }
            // Between the launch and the namespace: nothing to kill yet, and
            // killing bubblewrap now could orphan the namespace it is about
            // to make.
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    if waited.is_err() {
        tracing::warn!("a stopped sandbox did not end in {TEARDOWN_LIMIT:?}; killing its launcher");
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

/// End the sandbox of a child that is being dropped without a stop, by
/// killing its PID namespace's init, as [`stop_namespace`] does, without
/// waiting for the namespace to empty: the kernel finishes that on its own.
///
/// Leaving it to the child's own drop, which kills bubblewrap's outer process,
/// is not enough. bubblewrap's init asks to die with its parent only in
/// `do_init`, after it has built the whole sandbox, so a launcher killed in
/// the milliseconds before that leaves an init nobody supervises, which goes
/// on to run the command and outlives the host that started it. A host whose
/// async runtime stops right after a launch drops its child in exactly that
/// window.
///
/// Until the init exists nothing is killed, for the reason [`stop_namespace`]
/// gives; this waits for it by polling, blocking the dropping thread for the
/// millisecond or two bubblewrap takes to make the namespace.
#[cfg(target_os = "linux")]
fn abandon_namespace(child: &mut tokio::process::Child) {
    let deadline = std::time::Instant::now() + TEARDOWN_LIMIT;
    loop {
        // Exited: it never made a namespace, or it has reaped the init.
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        if let Some(parent) = child.id()
            && let Some(init) = namespace_init(parent)
        {
            let _ = rustix::process::pidfd_send_signal(&init, rustix::process::Signal::KILL);
            return;
        }
        if std::time::Instant::now() >= deadline {
            // The child's own drop kills its launcher.
            tracing::warn!(
                "a dropped sandbox made no namespace in {TEARDOWN_LIMIT:?}; killing its launcher"
            );
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A pidfd for the only child of `parent`, which for bubblewrap is the PID
/// namespace's init.
///
/// The child's number is found in `/proc`, then opened, then checked again to
/// still be `parent`'s child. `parent` is the supervisor's own unreaped child,
/// so its number cannot have been reused, and a process whose parent it is can
/// only be its child: the pidfd therefore refers to the init, and signalling it
/// cannot reach a process that merely inherited the init's old number.
#[cfg(target_os = "linux")]
fn namespace_init(parent: u32) -> Option<std::os::fd::OwnedFd> {
    let child = child_of(parent)?;
    let pid = rustix::process::Pid::from_raw(i32::try_from(child).ok()?)?;
    let pidfd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).ok()?;
    (parent_of(child) == Some(parent)).then_some(pidfd)
}

/// A child of `parent`, read from `/proc`. A sandbox's launcher has one, the
/// namespace's init, and the init has one, the command.
#[cfg(target_os = "linux")]
fn child_of(parent: u32) -> Option<u32> {
    std::fs::read_dir("/proc")
        .ok()?
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
        .find(|&pid| parent_of(pid) == Some(parent))
}

/// The parent of `pid`, from `/proc/<pid>/stat`.
#[cfg(target_os = "linux")]
fn parent_of(pid: u32) -> Option<u32> {
    parse_parent(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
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

    #[cfg(target_os = "linux")]
    #[test]
    fn the_child_of_a_process_is_found_and_opened() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        assert!(namespace_init(std::process::id()).is_some());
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
        // until after the drop.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _entered = runtime.enter();
        let layout = SystemLayout::discover();
        let spec = derive_spec(WorkspaceAccess::Hidden, false, &layout);
        let bindings = HostBindings {
            workspace_root: PathBuf::from("/nonexistent"),
            layout,
            python_runtime: None,
            extensions: Default::default(),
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
            backend.spawn(&prepared, "/", &command, true).unwrap(),
            std::sync::Arc::clone(&backend),
        );
        let gate = child.stdin.take().expect("standard input is piped");
        let launcher = child.id().expect("the launcher is running");
        let (init_pid, init) = within_twenty_seconds(|| {
            let pid = child_of(launcher)?;
            Some((pid, namespace_init(launcher)?))
        })
        .expect("bubblewrap made its namespace");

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
    }

    fn bindings() -> HostBindings {
        HostBindings {
            workspace_root: PathBuf::from("/host/projects/secret-name"),
            layout: SystemLayout::discover_under(Path::new("/nonexistent-root")),
            python_runtime: None,
            extensions: Default::default(),
        }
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
            workspace_root: root.path().to_path_buf(),
            layout: SystemLayout::discover_under(Path::new("/nonexistent-root")),
            python_runtime: None,
            extensions: Default::default(),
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
            workspace_root: root.to_path_buf(),
            layout: SystemLayout::discover_under(Path::new("/nonexistent-root")),
            python_runtime: None,
            extensions: Default::default(),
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
    fn a_spec_naming_a_record_this_build_does_not_enforce_is_refused() {
        // Invariant 7: the cgroup's limits, the gateway, a secret reference and
        // the new mount sources are records before they are enforced, and a
        // spec naming one is refused as RESTRICTION_UNAVAILABLE rather than
        // launched without it.
        let base = derive_spec(WorkspaceAccess::Hidden, false, &bindings().layout);
        BubblewrapBackend::options(&base, &bindings()).unwrap();
        let mut refused = Vec::new();
        let mut limit = base.clone();
        limit.limits.memory_max_bytes = Some(1 << 30);
        refused.push(limit);
        let mut cpu = base.clone();
        cpu.limits.cpu_weight = Some(50);
        refused.push(cpu);
        let mut gateway = base.clone();
        gateway.network = oath_core::sandbox::NetworkPolicy::Gateway {
            destinations: vec!["crates.io:443".parse().unwrap()],
        };
        refused.push(gateway);
        let mut secret = base.clone();
        secret.secrets.push(oath_core::sandbox::SecretReference {
            variable: "TOKEN".into(),
            binding_id: oath_core::ids::CredentialBindingId::generate(),
            form: oath_core::sandbox::SecretForm::StandIn,
        });
        refused.push(secret);
        for source in [
            MountSource::ProtectedPath,
            MountSource::CertificateBundle,
            MountSource::EgressSocket,
            MountSource::HostBinary,
        ] {
            let mut mount = base.clone();
            mount.mounts.push(oath_core::sandbox::SandboxMount {
                target: "/x".into(),
                source,
                host_path: None,
                access: MountAccess::ReadOnly,
            });
            refused.push(mount);
        }
        for spec in refused {
            let refusal = BubblewrapBackend::options(&spec, &bindings()).unwrap_err();
            assert_eq!(refusal.reason, SandboxDenialReason::RestrictionUnavailable);
        }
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
