//! What `oath doctor` asks of this machine's sandbox, writing nothing.
//!
//! Each question is the one the backend itself asks before it launches,
//! asked again on its own so a person can be told which part is missing:
//! bubblewrap and the shell that launches it in the system directories
//! ([`launcher_under`], [`launcher_shell_under`]), `prlimit`
//! ([`prlimit_under`]), the host's delegated cgroup ([`cgroup`]), and a
//! trivial sandbox, the backend's own probe, `true` launched with no folder
//! in a cgroup of its own that ends whole ([`trivial_sandbox`]). A trivial
//! sandbox's failure is told apart as a refused user namespace by its words
//! ([`says_user_namespace_refused`]) and by the kernel's own settings
//! ([`UserNamespaces`]). Each lookup takes the filesystem root it reads
//! under, `/` for the host, so a test can lay a host out under a temporary
//! root.
//!
//! [`browser_standing`] asks whether the system holds a browser, which makes a sandbox
//! of its own inside the backend's, by reading what a program is held by at a
//! browser's own place in one.
//!
//! [`version_of`] is `oath doctor --run`'s: a named program's `--version`
//! in the narrowest sandbox there is, the system's files and nothing else,
//! told whether it ran.

use std::path::{Path, PathBuf};
use std::time::Duration;

use oath_core::process::CommandLine;

use super::bubblewrap::{BubblewrapBackend, LAUNCHER_CANDIDATES, PRLIMIT, TRAMPOLINE_SHELL};
use super::{HostBindings, SandboxBackend as _, SandboxedChild, SystemLayout};

/// `path`, a path as the host names it, under `root`.
fn under(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

/// The bubblewrap the backend would launch with, as the host names it,
/// found under `root` among the system directories it is looked for in,
/// never on a `PATH`; `None` when there is none.
#[must_use]
pub fn launcher_under(root: &Path) -> Option<&'static str> {
    LAUNCHER_CANDIDATES
        .iter()
        .copied()
        .find(|path| under(root, path).is_file())
}

/// The system directories bubblewrap is looked for in.
#[must_use]
pub fn launcher_candidates() -> &'static [&'static str] {
    LAUNCHER_CANDIDATES
}

/// Whether the shell every sandbox is launched through is under `root`.
#[must_use]
pub fn launcher_shell_under(root: &Path) -> bool {
    under(root, TRAMPOLINE_SHELL).is_file()
}

/// Where `prlimit` is looked for, as the host names it.
#[must_use]
pub const fn prlimit_path() -> &'static str {
    PRLIMIT
}

/// Whether `prlimit`, which applies a sandbox's limits inside it, is under
/// `root`.
#[must_use]
pub fn prlimit_under(root: &Path) -> bool {
    under(root, PRLIMIT).is_file()
}

/// The kernel's settings for unprivileged user namespaces, as far as they
/// can be read under `root`'s `/proc/sys`: each `None` where the setting is
/// not there, as on a kernel without it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UserNamespaces {
    /// `kernel.apparmor_restrict_unprivileged_userns`: set, AppArmor allows
    /// an unprivileged user namespace only to a program its profile names.
    pub apparmor_restricted: Option<bool>,
    /// `kernel.unprivileged_userns_clone`, Debian's: unset, none at all.
    pub unprivileged_clone: Option<bool>,
    /// `user.max_user_namespaces`: 0, none at all.
    pub max_user_namespaces: Option<u64>,
}

/// `kernel.apparmor_restrict_unprivileged_userns`, under `/proc/sys`.
const APPARMOR_RESTRICTION: &str = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";

/// `kernel.unprivileged_userns_clone`, under `/proc/sys`.
const UNPRIVILEGED_CLONE: &str = "/proc/sys/kernel/unprivileged_userns_clone";

/// `user.max_user_namespaces`, under `/proc/sys`.
const MAX_USER_NAMESPACES: &str = "/proc/sys/user/max_user_namespaces";

impl UserNamespaces {
    /// The settings under `root`.
    #[must_use]
    pub fn read_under(root: &Path) -> Self {
        let read = |path: &str| -> Option<u64> {
            std::fs::read_to_string(under(root, path))
                .ok()?
                .trim()
                .parse()
                .ok()
        };
        Self {
            apparmor_restricted: read(APPARMOR_RESTRICTION).map(|value| value != 0),
            unprivileged_clone: read(UNPRIVILEGED_CLONE).map(|value| value != 0),
            max_user_namespaces: read(MAX_USER_NAMESPACES),
        }
    }

    /// Why the kernel's settings alone refuse every unprivileged user
    /// namespace, and the setting that would allow one, if they do: what a
    /// sandbox's failure is then known to be without launching one.
    #[must_use]
    pub fn turned_off(&self) -> Option<String> {
        if self.unprivileged_clone == Some(false) {
            return Some(
                "the kernel allows no unprivileged user namespace \
                 (kernel.unprivileged_userns_clone = 0); `sysctl -w \
                 kernel.unprivileged_userns_clone=1` allows them"
                    .to_owned(),
            );
        }
        if self.max_user_namespaces == Some(0) {
            return Some(
                "the kernel allows no user namespace (user.max_user_namespaces = 0); `sysctl -w \
                 user.max_user_namespaces=<a number of them>` allows them"
                    .to_owned(),
            );
        }
        None
    }

    /// The kernel's AppArmor restriction, said with its usual fix, where it
    /// is set.
    #[must_use]
    pub fn apparmor(&self) -> Option<&'static str> {
        (self.apparmor_restricted == Some(true)).then_some(
            "the kernel's AppArmor restriction on unprivileged user namespaces is set \
             (kernel.apparmor_restrict_unprivileged_userns = 1): give bwrap an AppArmor profile \
             that allows `userns`, as later Ubuntus come with and 24.04 has in the package \
             `apparmor-profiles` (the guide's install page says how), or `sysctl -w \
             kernel.apparmor_restrict_unprivileged_userns=0`",
        )
    }
}

/// Whether a trivial sandbox's failure, in bubblewrap's words, is its user
/// namespace refused: bubblewrap says it could not make the namespace, map
/// its user or group, or, under AppArmor's restriction, configure the
/// namespace's loopback, which is the first thing it does with the
/// capabilities the namespace would have given it.
#[must_use]
pub fn says_user_namespace_refused(detail: &str) -> bool {
    let detail = detail.to_ascii_lowercase();
    [
        "namespace",
        "uid map",
        "gid map",
        "setgroups",
        "rtm_newaddr",
    ]
    .iter()
    .any(|words| detail.contains(words))
}

/// Whether this host process has a delegated cgroup for its sandboxes,
/// found or made as the backend finds or makes it at its first launch, and kept
/// for the process's life: why not, in the backend's words, naming each way it
/// tried and what answered.
///
/// # Errors
///
/// Why there is none.
pub fn cgroup() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        super::cgroup::HostSubtree::host()
            .map(|_| ())
            .map_err(|refusal| refusal.detail)
    }
    #[cfg(not(target_os = "linux"))]
    Err("a sandbox's cgroup is built for Linux alone".to_owned())
}

/// The backend's own probe: `true`, in the narrowest sandbox there is, with
/// no folder, through the trampoline into a cgroup of its own that ends
/// whole, as every launch is tried first.
///
/// # Errors
///
/// Why it did not run, in the backend's words.
pub async fn trivial_sandbox() -> Result<(), String> {
    BubblewrapBackend::locate()
        .probe()
        .await
        .map_err(|refusal| refusal.detail)
}

/// Whether what hides a secret from a sandbox is put back once the file is
/// replaced from outside, tried with a made-up one in a folder of its own, which
/// is gone afterwards.
///
/// # Errors
///
/// Why it was not: each program an agent has running is then ended as its
/// person saves a file that is hidden from it.
#[cfg(target_os = "linux")]
pub async fn cover_laid_again() -> Result<(), String> {
    use tokio::io::AsyncReadExt as _;
    let said = |e: std::io::Error| e.to_string();
    let dir = tempfile::tempdir().map_err(said)?;
    let folder = std::fs::canonicalize(dir.path()).map_err(said)?;
    std::fs::write(folder.join(".env"), "made up by oath doctor\n").map_err(said)?;
    let context = crate::capability::CapabilityContext {
        principal_id: oath_core::ids::PrincipalId::generate(),
        agent_id: oath_core::ids::AgentId::generate(),
        task_id: oath_core::ids::TaskId::generate(),
        session_id: oath_core::ids::SessionId::generate(),
        workspace_id: oath_core::ids::WorkspaceId::generate(),
        operation: None,
    };
    let fixed = crate::protected::Protection::fixed();
    let launch = crate::protected::launch_walk(&folder, &fixed, &context, true)
        .map_err(|refused| refused.to_string())?;
    let layout = SystemLayout::discover();
    let spec = super::derive_spec(super::WorkspaceAccess::ReadWrite, false, &layout);
    let spec = super::with_masked(super::with_protected(spec, &launch), &launch);
    let (spec, masks) =
        super::with_covers(spec, Some(&launch), None, &Default::default(), None).map_err(said)?;
    let bindings = HostBindings {
        shared: None,
        tools: None,
        reader: None,
        looked_at: None,
        workspace_root: folder.clone(),
        layout,
        python_runtime: None,
        extensions: Default::default(),
        reserved: Default::default(),
        egress: None,
        masks: masks.clone(),
        landlock: None,
        toolchain: None,
        files: None,
    };
    let backend: std::sync::Arc<dyn super::SandboxBackend> =
        std::sync::Arc::new(BubblewrapBackend::locate());
    let prepared = backend
        .prepare(&spec, &bindings)
        .await
        .map_err(|refusal| refusal.detail)?;
    let command = CommandLine {
        program: "/bin/sh".to_owned(),
        args: vec!["-c".to_owned(), "echo begun; exec sleep 60".to_owned()],
    };
    let sandbox = oath_core::ids::SandboxId::generate();
    let spawned = backend
        .spawn(&prepared, sandbox, "/", &command, false)
        .map_err(said)?;
    let mut child =
        SandboxedChild::new(spawned, std::sync::Arc::clone(&backend)).holding_masks(masks);
    let (tell, mut told) = tokio::sync::mpsc::unbounded_channel();
    child.telling(std::sync::Arc::new(move |fell| {
        let _ = tell.send(fell);
    }));
    let mut stdout = child.stdout.take();
    let tried = tokio::time::timeout(COVER_TIMEOUT, async {
        // Its command begins once its covers are watched.
        if let Some(stdout) = stdout.as_mut() {
            let _ = stdout.read(&mut [0; 16]).await;
        }
        let new = folder.join(".new");
        std::fs::write(&new, "made up again\n").map_err(said)?;
        std::fs::rename(&new, folder.join(".env")).map_err(said)?;
        match told.recv().await {
            Some(fell) => fell.ended.map_or(Ok(()), Err),
            None => Err("nothing was heard of it".to_owned()),
        }
    })
    .await;
    backend.stop(&mut child).await;
    tried.unwrap_or_else(|_| {
        Err(format!(
            "it was not put back in {} seconds",
            COVER_TIMEOUT.as_secs()
        ))
    })
}

/// How long trying a cover may take. **Provisional**: it takes a few hundredths
/// of a second.
#[cfg(target_os = "linux")]
const COVER_TIMEOUT: Duration = Duration::from_secs(10);

/// The program-name rule `--run` and an evaluation case's required
/// programs share, `oath_core`'s.
pub use oath_core::process::{PROGRAM_NAME_MAX, valid_program_name};

/// How long a program's `--version` may take.
///
/// **Provisional**: a program's version is printed in milliseconds; ten
/// seconds only stops one that waits for input it will not get.
pub const VERSION_TIMEOUT: Duration = Duration::from_secs(10);

/// The most of a program's output kept, its first line shown.
///
/// **Provisional**: a version is one line.
pub const VERSION_OUTPUT_MAX: usize = 4096;

/// What a program's `--version` came to in a sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ran {
    /// It ran and exited 0: the first line it printed, standard output's or
    /// else standard error's, possibly empty.
    Ran(String),
    /// It ran and failed, or was not found: its exit status, where it had
    /// one, and the first line it printed.
    Failed(Option<i32>, String),
    /// No sandbox could run it: why, in the backend's words.
    Refused(String),
}

/// Run `program --version` in the narrowest sandbox there is: the system's
/// files read-only, a private home, no folder, no network, the sandbox's
/// fixed environment, through the backend's own launch into a cgroup of its
/// own that ends whole. Its output is kept to [`VERSION_OUTPUT_MAX`] bytes
/// a stream, and it is ended after [`VERSION_TIMEOUT`].
///
/// The person's toolchain, `toolchain`, is laid over this spec as over a
/// command's: its folders read-only, their secret paths masked, its `PATH`
/// entries before the constant and its build cache, so a program a person's
/// toolchain gives is found as a command would find it. With none the sandbox
/// is exactly what every process gets.
pub async fn version_of(
    program: &str,
    toolchain: Option<std::sync::Arc<super::toolchain::Toolchain>>,
) -> Ran {
    let backend: std::sync::Arc<dyn super::SandboxBackend> =
        std::sync::Arc::new(BubblewrapBackend::locate());
    version_under(&backend, program, toolchain).await
}

/// [`version_of`] under `backend`, the sandbox a caller's other processes
/// run in: an evaluation lab's, so the programs a case requires are probed
/// where its runs' commands will run.
pub async fn version_under(
    backend: &std::sync::Arc<dyn super::SandboxBackend>,
    program: &str,
    toolchain: Option<std::sync::Arc<super::toolchain::Toolchain>>,
) -> Ran {
    if !valid_program_name(program) {
        return Ran::Refused(format!(
            "{program:?} is not a program's name: a bare name, looked up on the sandbox's PATH"
        ));
    }
    let layout = SystemLayout::discover();
    let mut spec = super::derive_spec(super::WorkspaceAccess::Hidden, false, &layout);
    let reserved = crate::reserved::ReservedDirectories::default();
    let placed = match toolchain {
        Some(toolchain) => {
            let held = reserved.clone();
            tokio::task::spawn_blocking(move || {
                toolchain.place(
                    &std::sync::Arc::new(crate::secret_paths::SecretRules::built_in()),
                    &held,
                )
            })
            .await
            .ok()
        }
        None => None,
    };
    let mut masks = None;
    if let Some(placed) = &placed {
        spec = super::with_toolchain(spec, placed);
        match super::with_covers(spec, None, Some(placed), &Default::default(), None) {
            Ok((covered, written)) => (spec, masks) = (covered, written),
            Err(error) => return Ran::Refused(format!("the masks' files: {error}")),
        }
    }
    let bindings = HostBindings {
        shared: None,
        tools: None,
        reader: None,
        looked_at: None,
        workspace_root: PathBuf::from("/nonexistent"),
        layout,
        python_runtime: None,
        extensions: Default::default(),
        reserved,
        egress: None,
        masks: masks.clone(),
        landlock: None,
        toolchain: placed.as_ref().map(super::toolchain::Placed::binding),
        files: None,
    };
    let command = CommandLine {
        program: program.to_owned(),
        args: vec!["--version".to_owned()],
    };
    ran(backend, &spec, &bindings, &command).await
}

/// How this system stands towards an agent's browser, which makes a sandbox of its own inside the
/// backend's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserStanding {
    /// Nothing of AppArmor's holds one that can be told from here.
    Free,
    /// What bubblewrap runs is held from making a sandbox, and a browser is let by a rule of its
    /// person's ([`crate::browser::allow`]).
    Let,
    /// What bubblewrap runs is held from making a sandbox, a browser with it.
    Held,
}

/// How this system stands towards an agent's browser: asked of the kernel, by a shell at the very
/// place a browser is run from, in a sandbox that holds nothing else, and not guessed from the
/// system's name or its files.
///
/// # Errors
///
/// Why no sandbox ran to ask it in.
pub async fn browser_standing() -> Result<BrowserStanding, String> {
    let backend: std::sync::Arc<dyn super::SandboxBackend> =
        std::sync::Arc::new(BubblewrapBackend::locate());
    let layout = SystemLayout::discover();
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
    let command = CommandLine {
        program: super::BROWSER_SHELL.to_owned(),
        args: [
            "-c",
            "read -r held < /proc/self/attr/apparmor/current; echo \"$held\"",
        ]
        .map(str::to_owned)
        .to_vec(),
    };
    match ran(
        &backend,
        &super::with_browser_steps(spec),
        &bindings,
        &command,
    )
    .await
    {
        Ran::Ran(label) => Ok(told_by(&label)),
        // A kernel with no AppArmor has no such file.
        Ran::Failed(..) => Ok(BrowserStanding::Free),
        Ran::Refused(why) => Err(why),
    }
}

/// What a program's AppArmor `label` at a browser's place says. One whose rule only complains is
/// not said to be held: a browser may start under it, and is tried.
fn told_by(label: &str) -> BrowserStanding {
    match label.trim().strip_suffix(" (enforce)") {
        Some("bwrap") => BrowserStanding::Let,
        Some(held) if held.split("//&").any(|one| one == "unpriv_bwrap") => BrowserStanding::Held,
        _ => BrowserStanding::Free,
    }
}

/// `command` run under `backend` as `spec` and `bindings` say, and the first line it printed.
async fn ran(
    backend: &std::sync::Arc<dyn super::SandboxBackend>,
    spec: &oath_core::sandbox::SandboxSpec,
    bindings: &HostBindings,
    command: &CommandLine,
) -> Ran {
    let prepared = match backend.prepare(spec, bindings).await {
        Ok(prepared) => prepared,
        Err(refusal) => return Ran::Refused(refusal.detail),
    };
    let spawned = match backend.spawn(
        &prepared,
        oath_core::ids::SandboxId::generate(),
        "/",
        command,
        false,
    ) {
        Ok(spawned) => spawned,
        Err(error) => return Ran::Refused(error.to_string()),
    };
    let mut child = SandboxedChild::new(spawned, std::sync::Arc::clone(backend))
        .holding_masks(bindings.masks.clone());
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let finished = tokio::time::timeout(VERSION_TIMEOUT, async {
        let (waited, out, err) = tokio::join!(child.wait(), bounded(stdout), bounded(stderr));
        (waited, out, err)
    })
    .await;
    match finished {
        Err(_) => {
            backend.stop(&mut child).await;
            Ran::Failed(
                None,
                format!("it did not finish in {} seconds", VERSION_TIMEOUT.as_secs()),
            )
        }
        Ok((Err(error), _, _)) => Ran::Refused(error.to_string()),
        Ok((Ok(status), out, err)) => {
            let line = first_line(&out)
                .or_else(|| first_line(&err))
                .unwrap_or_default();
            if status.success() {
                Ran::Ran(line)
            } else {
                Ran::Failed(status.code(), line)
            }
        }
    }
}

/// What `pipe` gives, up to [`VERSION_OUTPUT_MAX`] bytes, the rest read and
/// dropped so the program is never held on a full pipe.
async fn bounded<R: tokio::io::AsyncRead + Unpin>(pipe: Option<R>) -> Vec<u8> {
    use tokio::io::AsyncReadExt as _;
    let Some(mut pipe) = pipe else {
        return Vec::new();
    };
    let mut kept = Vec::new();
    let mut buffer = [0_u8; 1024];
    while let Ok(n) = pipe.read(&mut buffer).await {
        if n == 0 {
            break;
        }
        let room = VERSION_OUTPUT_MAX.saturating_sub(kept.len());
        kept.extend_from_slice(&buffer[..n.min(room)]);
    }
    kept
}

/// The first line of `bytes` with anything in it, trimmed and redacted, cut
/// to 200 characters.
fn first_line(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let line = text.lines().map(str::trim).find(|line| !line.is_empty())?;
    let line: String = oath_core::secret::redact(line)
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    Some(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(root: &Path, path: &str, text: &str) {
        let at = under(root, path);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(at, text).unwrap();
    }

    // What Ubuntu's kernel says of a program bubblewrap runs is told from what it says of one its
    // person let, and from every system that says neither.
    #[test]
    fn a_browser_is_held_by_the_label_it_would_have_and_by_nothing_else() {
        for (label, says) in [
            ("bwrap//&unpriv_bwrap (enforce)", BrowserStanding::Held),
            ("unpriv_bwrap//&bwrap (enforce)\n", BrowserStanding::Held),
            ("bwrap (enforce)", BrowserStanding::Let),
            ("bwrap//&unpriv_bwrap (mixed)", BrowserStanding::Free),
            ("bwrap//&unpriv_bwrap (complain)", BrowserStanding::Free),
            ("bwrap (unconfined)", BrowserStanding::Free),
            ("unconfined", BrowserStanding::Free),
            ("docker-default (enforce)", BrowserStanding::Free),
            ("", BrowserStanding::Free),
        ] {
            assert_eq!(told_by(label), says, "{label}");
        }
    }

    // Bubblewrap, its shell and `prlimit` are looked for in the system
    // directories under the root a host lays out, never on a `PATH`, and a host
    // without them is told so.
    #[test]
    fn the_launcher_and_prlimit_are_found_only_in_the_system_directories() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(launcher_under(root.path()), None);
        assert!(!launcher_shell_under(root.path()));
        assert!(!prlimit_under(root.path()));
        // One on no list of the backend's is not found.
        place(root.path(), "/home/me/bin/bwrap", "");
        place(root.path(), "/opt/bin/prlimit", "");
        assert_eq!(launcher_under(root.path()), None);
        assert!(!prlimit_under(root.path()));
        // A directory by the name is not the program.
        std::fs::create_dir_all(under(root.path(), "/usr/bin/bwrap")).unwrap();
        assert_eq!(launcher_under(root.path()), None);
        place(root.path(), "/usr/local/bin/bwrap", "");
        place(root.path(), "/bin/sh", "");
        place(root.path(), "/usr/bin/prlimit", "");
        assert_eq!(launcher_under(root.path()), Some("/usr/local/bin/bwrap"));
        assert!(launcher_shell_under(root.path()));
        assert!(prlimit_under(root.path()));
    }

    // A refused user namespace is told apart from any other failure of a
    // trivial sandbox by bubblewrap's words, and the kernel's own settings say
    // when none is allowed at all and when AppArmor restricts them.
    #[test]
    fn a_refused_user_namespace_is_told_by_its_words_and_the_kernels_settings() {
        for refused in [
            "bwrap: No permissions to create new namespace, likely because the kernel does not \
             allow non-privileged user namespaces.",
            "bwrap: setting up uid map: Permission denied",
            "bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted",
            "bwrap: Creating new namespace failed: No space left on device",
        ] {
            assert!(says_user_namespace_refused(refused), "{refused}");
        }
        for other in [
            "bwrap: Can't find source path /usr: No such file or directory",
            "exit status: 1: bwrap: execvp true: No such file or directory",
        ] {
            assert!(!says_user_namespace_refused(other), "{other}");
        }

        let root = tempfile::tempdir().unwrap();
        let none = UserNamespaces::read_under(root.path());
        assert_eq!(none, UserNamespaces::default());
        assert_eq!(none.turned_off(), None);
        assert_eq!(none.apparmor(), None);

        place(root.path(), APPARMOR_RESTRICTION, "1\n");
        place(root.path(), UNPRIVILEGED_CLONE, "1\n");
        place(root.path(), MAX_USER_NAMESPACES, "4096\n");
        let restricted = UserNamespaces::read_under(root.path());
        assert_eq!(restricted.turned_off(), None);
        assert!(
            restricted
                .apparmor()
                .is_some_and(|said| said.contains("apparmor_restrict_unprivileged_userns = 1"))
        );

        place(root.path(), UNPRIVILEGED_CLONE, "0\n");
        let off = UserNamespaces::read_under(root.path());
        assert!(
            off.turned_off()
                .is_some_and(|said| said.contains("unprivileged_userns_clone = 0"))
        );
        place(root.path(), UNPRIVILEGED_CLONE, "1\n");
        place(root.path(), MAX_USER_NAMESPACES, "0\n");
        assert!(
            UserNamespaces::read_under(root.path())
                .turned_off()
                .is_some_and(|said| said.contains("max_user_namespaces = 0"))
        );
    }

    // `--run` names a program and never a path, an option or anything a shell
    // would read.
    #[test]
    fn a_program_to_run_is_a_bare_name_and_never_a_path() {
        for name in [
            "cargo",
            "node",
            "python3",
            "g++",
            "clang-19",
            "rust_analyzer.x",
        ] {
            assert!(valid_program_name(name), "{name}");
        }
        let long = "a".repeat(PROGRAM_NAME_MAX + 1);
        for name in [
            "",
            "/usr/bin/cargo",
            "../cargo",
            "bin/cargo",
            "-rf",
            ".hidden",
            "cargo build",
            "cargo;id",
            "$(id)",
            long.as_str(),
        ] {
            assert!(!valid_program_name(name), "{name}");
        }
    }

    // A name that is not a program's is refused before any sandbox is made,
    // whoever calls.
    #[test]
    fn a_path_is_refused_before_any_sandbox_is_made() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for name in ["/bin/sh", "../sh", "-c"] {
            let ran = runtime.block_on(version_of(name, None));
            assert!(
                matches!(&ran, Ran::Refused(why) if why.contains("not a program's name")),
                "{name}: {ran:?}"
            );
        }
    }

    #[test]
    fn a_programs_output_is_kept_to_its_bound_and_read_to_its_end() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let long = vec![b'x'; VERSION_OUTPUT_MAX * 3 + 17];
        let kept = runtime.block_on(bounded(Some(long.as_slice())));
        assert_eq!(kept.len(), VERSION_OUTPUT_MAX);
        assert!(runtime.block_on(bounded(None::<&[u8]>)).is_empty());
    }

    #[test]
    fn a_programs_first_line_is_kept_redacted_and_bounded() {
        assert_eq!(
            first_line(b"\n\n  cargo 1.95.0 (abc 2026-01-01)  \nmore\n").as_deref(),
            Some("cargo 1.95.0 (abc 2026-01-01)")
        );
        assert_eq!(first_line(b"  \n"), None);
        let token = format!("v1 sk-ant-api03-{}", "A".repeat(40));
        let line = first_line(token.as_bytes()).unwrap();
        assert!(!line.contains("AAAAAAAAAAAAAAAAAAAA"), "{line}");
        assert_eq!(first_line("x".repeat(500).as_bytes()).unwrap().len(), 200);
    }
}
