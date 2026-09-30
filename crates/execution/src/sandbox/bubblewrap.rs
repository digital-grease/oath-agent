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
//!   cleanup rather than a hope.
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

use super::{ENVIRONMENT, HostBindings, PreparedSandbox, SandboxBackend, SandboxRefusal};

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
                    // never writable from a sandbox.
                    push(&[
                        "--ro-bind".as_ref(),
                        workspace.join(".git").as_os_str(),
                        target,
                    ]);
                }
                MountSource::PrivateTmpfs => push(&["--tmpfs".as_ref(), target]),
                MountSource::Proc => push(&["--proc".as_ref(), target]),
                MountSource::Dev => push(&["--dev".as_ref(), target]),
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
        let mut command = self.command(prepared, "/", "true", &[]);
        command.stdout(Stdio::null()).stderr(Stdio::piped());
        let child = command
            .spawn()
            .map_err(|e| (Some(e.kind()), e.to_string()))?;
        match tokio::time::timeout(PREFLIGHT_TIMEOUT, child.wait_with_output()).await {
            Err(_) => Err((None, "the launcher did not finish in time".to_owned())),
            Ok(Err(e)) => Err((Some(e.kind()), e.to_string())),
            Ok(Ok(output)) if output.status.success() => Ok(()),
            Ok(Ok(output)) => Err((
                None,
                format!(
                    "{}: {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            )),
        }
    }

    fn prepared(
        &self,
        spec: &SandboxSpec,
        bindings: &HostBindings,
    ) -> Result<PreparedSandbox, SandboxRefusal> {
        Ok(PreparedSandbox {
            spec: spec.clone(),
            launcher: self.launcher.clone(),
            options: Self::options(spec, bindings)?,
            wrapper: Self::wrapper(spec),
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
    ) -> std::io::Result<tokio::process::Child> {
        self.command(prepared, cwd, &command.program, &command.args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::{SystemLayout, WorkspaceAccess, derive_spec};

    fn bindings() -> HostBindings {
        HostBindings {
            workspace_root: PathBuf::from("/host/projects/secret-name"),
            layout: SystemLayout::discover_under(Path::new("/nonexistent-root")),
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
        let rw = rendered(WorkspaceAccess::ReadWrite, true);
        let workspace = rw.iter().position(|o| o == "/workspace").unwrap();
        assert!(contains_run(
            &rw,
            &[
                "--ro-bind",
                "/host/projects/secret-name/.git",
                "/workspace/.git"
            ]
        ));
        let git = rw.iter().position(|o| o == "/workspace/.git").unwrap();
        assert!(git > workspace);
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
