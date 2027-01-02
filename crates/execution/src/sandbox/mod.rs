//! The OS sandbox: the second enforcement plane.
//!
//! Authority is enforced on two planes. The capability broker checks typed
//! operations; this module confines arbitrary code, which does not go through
//! the broker for anything it does once it is running. Capability checks
//! authorize host operations; sandboxing constrains arbitrary code even when it
//! does not use the host SDK.
//!
//! # What is decided here and what is not
//!
//! The *spec* is decided here, and only from authority: [`derive_spec`] turns
//! the grants held and the host's system layout into a
//! [`SandboxSpec`]. Nothing the workspace contains, and nothing the model
//! produced, is an input. A project cannot mount itself writable or give itself
//! a network, because there is no parameter through which it could ask.
//!
//! *Enforcement* is a backend's ([`SandboxBackend`]). A backend either enforces
//! a spec or refuses to launch; there is no third answer, and in particular no
//! fallback to an unconfined process.
//!
//! Every sandbox also runs under the syscall filter its spec names
//! ([`syscall_filter`]) and in a cgroup of its own, with the memory, task and
//! CPU limits its spec names ([`cgroup`]), both delivered by the launch's
//! trampoline. A host that cannot give a sandbox either runs nothing.

mod brought;
pub mod bubblewrap;
#[cfg(target_os = "linux")]
pub mod cgroup;
#[cfg(target_os = "linux")]
pub mod covers;
// What `oath doctor` asks of the machine's sandbox.
pub mod environment;
// The host's own executable, bound from its descriptor.
pub mod executable;
pub mod landlock;
// The syscall filter's probe, for the adversarial suites alone.
#[cfg(target_os = "linux")]
#[doc(hidden)]
pub mod filter_probe;
#[cfg(target_os = "linux")]
pub mod names;
pub mod orphans;
// The program that reads a file from outside.
pub mod reader;
#[cfg(target_os = "linux")]
pub mod secret_environment;
pub mod shared;
#[cfg(target_os = "linux")]
pub mod syscall_filter;
// The person's toolchain folders and build cache.
pub mod toolchain;
// A command the host runs for itself, recording nothing: an evaluation's
// command-exit oracle.
pub mod unrecorded;

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use oath_core::capability::{Capability, ResourceScope};
use oath_core::ids::SandboxId;
use oath_core::process::{CommandLine, LimitReached, ProcessStatus};
use oath_core::sandbox::{
    BrowserPages, MountAccess, MountSource, NetworkPolicy, ResourceLimits, SandboxBackendKind,
    SandboxDenialReason, SandboxMount, SandboxSpec, SyscallFilter, SyscallFilterName,
};

pub use bubblewrap::BubblewrapBackend;

use crate::broker::{CapabilityBroker, CapabilityRequest};
use crate::capability::CapabilityContext;

/// Where the workspace appears inside a sandbox.
///
/// A fixed path rather than the host's, so nothing a process does depends on
/// where the workspace lives on the host. It does not hide that location: the
/// sandbox's `/proc` shows bubblewrap's arguments and the mount table, which
/// name the host path. "private paths" are about the environment, which carries
/// none.
pub const WORKSPACE_TARGET: &str = "/workspace";

/// Where a sandbox's own temporary files go: private to it, or shared by one
/// worker's commands ([`shared`]).
pub const TMP_TARGET: &str = "/tmp";

/// The sandbox's private HOME.
pub const HOME_TARGET: &str = "/home/agent";

/// The environment every sandboxed process receives.
///
/// Constants of the backend, not values read from the host. A host `PATH`
/// naming a private directory, or a `HOME` naming the user's, never reaches a
/// sandbox, because nothing here reads either.
pub const ENVIRONMENT: &[(&str, &str)] = &[
    ("PATH", "/usr/local/bin:/usr/bin:/bin"),
    ("LANG", "C.UTF-8"),
    ("HOME", HOME_TARGET),
];

/// The resource limits every sandbox applies, but for its memory bound, which
/// depends on the host ([`memory_max_bytes`]) and is filled in by [`limits`].
///
/// **Provisional**, every number: what to bound is settled, and how much is not.
///
/// The rlimits, applied inside the sandbox by `prlimit`: 256 processes is
/// enough for a parallel build and stops a fork bomb long before it troubles
/// the host; the count is per user namespace on the kernels this backend
/// needs, so the host user's own processes do not count against it. 1024
/// descriptors is the common default. 1 GiB bounds a runaway writer without
/// refusing an ordinary build artifact. Core dumps are off, because a dump
/// is a copy of process memory written somewhere nobody asked for one.
///
/// The cgroup's, written to the sandbox's cgroup before anything is placed
/// in it: no swap, so a sandbox ends at its memory bound rather than pushing
/// the host into swap; 512 tasks, above the rlimit's 256 so the familiar limit
/// binds first, while the kernel counts what the rlimit does not, every thread
/// whatever its user, and says when it is reached; and a CPU weight of 50, half
/// the kernel's default, so the host and the person's desktop keep priority.
/// `memory.oom.group` is always set, so a sandbox at its memory bound ends
/// whole rather than losing one process at random.
pub const LIMITS: ResourceLimits = ResourceLimits {
    max_processes: 256,
    max_open_files: 1024,
    max_file_size_bytes: 1 << 30,
    core_dump_bytes: 0,
    memory_max_bytes: None,
    memory_swap_max_bytes: Some(0),
    tasks_max: Some(512),
    cpu_weight: Some(50),
};

/// The most memory a sandbox may hold: 8 GiB, or half the host's memory,
/// whichever is less.
///
/// **Provisional**: room for a parallel build, while leaving the host and the
/// person's desktop their own. A private tmpfs's pages are charged to the
/// cgroup, so this bounds them too.
pub const MEMORY_MAX_CEILING: u64 = 8 << 30;

/// [`MEMORY_MAX_CEILING`], or half this host's memory if that is less,
/// rounded down to a whole mebibyte: the kernel keeps `memory.max` in whole
/// pages, and a mebibyte is a whole number of pages on every page size this
/// backend runs on, so the spec names exactly the bound the cgroup holds.
#[must_use]
pub fn memory_max_bytes() -> u64 {
    const MEBIBYTE: u64 = 1 << 20;
    #[cfg(target_os = "linux")]
    {
        let info = rustix::system::sysinfo();
        // `totalram` is a C `unsigned long`, 32 bits wide on 32-bit targets.
        #[allow(clippy::useless_conversion)]
        let total = u64::from(info.totalram).saturating_mul(u64::from(info.mem_unit.max(1)));
        if total > 0 {
            return MEMORY_MAX_CEILING.min(total / 2) / MEBIBYTE * MEBIBYTE;
        }
    }
    MEMORY_MAX_CEILING
}

/// The score every sandboxed process is given in the kernel's choice of a
/// process to end under memory pressure, its `oom_score_adj`, raised by the
/// launch's trampoline before it becomes bubblewrap, so it and everything it
/// starts inherit it.
///
/// **Provisional**: raising needs no privilege, and puts every sandbox
/// before the host and the person's other programs, whose score is 0 by
/// default, in the kernel's choice. Not closed: a process inside may lower
/// its own score again, down to the least its process was ever given by a
/// privileged writer, which for most hosts is the host's own; it is then
/// the host's equal, and the kernel chooses between them by size, as it did
/// before. Going below that needs `CAP_SYS_RESOURCE`, which no sandbox
/// holds.
pub const OOM_SCORE_ADJ: i32 = 500;

/// The score a launch gives its sandbox: [`OOM_SCORE_ADJ`], or one above
/// the host's own where the host was itself started with a score at or
/// above it, so a sandbox is always before the host, up to the kernel's
/// greatest, 1000. A host whose own score cannot be read gives
/// [`OOM_SCORE_ADJ`].
#[must_use]
pub fn oom_score_adj_for_sandboxes() -> i32 {
    let own = std::fs::read_to_string("/proc/self/oom_score_adj")
        .ok()
        .and_then(|text| text.trim().parse::<i32>().ok());
    oom_score_adj_above(own)
}

/// [`oom_score_adj_for_sandboxes`] for a host whose own score is `own`.
#[must_use]
pub fn oom_score_adj_above(own: Option<i32>) -> i32 {
    match own {
        Some(own) => OOM_SCORE_ADJ.max(own.saturating_add(1)).min(1000),
        None => OOM_SCORE_ADJ,
    }
}

/// The most memory every sandbox together may hold, the shared cgroup's
/// `memory.max`: three quarters of this host's memory, rounded down to a
/// whole mebibyte as [`memory_max_bytes`] is.
///
/// **Provisional**: room for the person's own programs and the host beside
/// every sandbox at once, and above any one sandbox's own bound, which is
/// at most half the machine. A host whose memory cannot be read bounds them
/// together to [`MEMORY_MAX_CEILING`], as one sandbox is.
#[must_use]
pub fn sandboxes_memory_max_bytes() -> u64 {
    const MEBIBYTE: u64 = 1 << 20;
    #[cfg(target_os = "linux")]
    {
        let info = rustix::system::sysinfo();
        #[allow(clippy::useless_conversion)]
        let total = u64::from(info.totalram).saturating_mul(u64::from(info.mem_unit.max(1)));
        if total > 0 {
            return total / 4 * 3 / MEBIBYTE * MEBIBYTE;
        }
    }
    MEMORY_MAX_CEILING
}

/// The limits every spec names: [`LIMITS`], with this host's
/// [`memory_max_bytes`].
#[must_use]
pub fn limits() -> ResourceLimits {
    ResourceLimits {
        memory_max_bytes: Some(memory_max_bytes()),
        ..LIMITS
    }
}

/// How long ending a sandbox may take before the supervisor gives up
/// waiting for it to empty and kills its launcher alone.
///
/// **Provisional**. A sandbox's processes die within milliseconds of
/// `cgroup.kill`, even a fork bomb at its task limit on a loaded host. Ten
/// seconds only bounds a stop that would otherwise wait forever on a host that
/// does not behave as documented.
pub(crate) const TEARDOWN_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);

/// The syscall filter every spec names: `DEFAULT`, at version 1.
///
/// Built before every launch, by `syscall_filter::program_for_launch`, and
/// applied to the sandbox's command by bubblewrap from the descriptor the
/// launch's trampoline opens. A new version is a change to what
/// `syscall_filter::DenyClass::ALL` denies, made with the version raised, so
/// two specs naming the same version ask for the same program.
pub const SYSCALL_FILTER: SyscallFilter = SyscallFilter {
    name: SyscallFilterName::Default,
    version: 1,
};

/// The syscall filter of a browser the host runs: `BROWSER`, at version 1
/// ([`with_browser`]).
pub const BROWSER_FILTER: SyscallFilter = SyscallFilter {
    name: SyscallFilterName::Browser,
    version: 1,
};

/// The resource limits of a browser's sandbox, but for its memory bound, which is
/// any sandbox's.
///
/// **Provisional.** A browser runs a process for each site and dozens of threads in
/// each, and holds a descriptor for every connection and file of theirs, so the
/// limits of a command would stop it at the second page.
const BROWSER_LIMITS: ResourceLimits = ResourceLimits {
    max_processes: 4_096,
    max_open_files: 16_384,
    tasks_max: Some(4_096),
    ..LIMITS
};

/// Where a system says which fonts it has and how letters are drawn, shown to a
/// browser: what a person sees a page in.
const FONTS: &str = "/etc/fonts";

/// Where a browser and its host pass files, inside its sandbox.
pub const BROWSER_FILES_TARGET: &str = "/run/oath/files";

/// Where a browser is in its sandbox, with all that runs between the backend and it, each a
/// second sight of the system's own or the host's: a place of oath's that only a browser's
/// sandbox has.
///
/// A system may let bubblewrap make a sandbox and hold what bubblewrap runs from making one, as
/// Ubuntu does, and a browser keeps each page in one of its own. Such a system tells programs by
/// their path, and holds for good what it once holds: so nothing held may come before the
/// browser, and one rule of its person's, for this one path, lets whichever browser they have
/// ([`crate::browser::allow`]).
pub const BROWSER_TARGET: &str = "/run/oath/browser";

/// A browser's program, in its sandbox, whatever it is called where it is installed.
pub const BROWSER_PROGRAM: &str = "/run/oath/browser/its/oath-browser";

/// The folder it is installed in, whose files are put beside it there.
pub const BROWSER_BESIDE: &str = "/run/oath/browser/beside";

/// The limit-setting program of a browser's sandbox.
pub const BROWSER_PRLIMIT: &str = "/run/oath/browser/steps/prlimit";

/// The shell of a browser's sandbox, in which its forwarder and it are started.
pub const BROWSER_SHELL: &str = "/run/oath/browser/steps/sh";

/// `spec` with what runs before a browser at a browser's place, and so the wrapper of its
/// command run from there ([`BubblewrapBackend::wrapper_with`]).
fn with_browser_steps(mut spec: SandboxSpec) -> SandboxSpec {
    for (target, program) in [
        (BROWSER_PRLIMIT, bubblewrap::PRLIMIT),
        (BROWSER_SHELL, bubblewrap::TRAMPOLINE_SHELL),
    ] {
        spec.mounts.push(SandboxMount {
            target: target.to_owned(),
            source: MountSource::HostSystem,
            host_path: Some(program.to_owned()),
            access: MountAccess::ReadOnly,
        });
    }
    spec
}

/// Whether what runs before a command of `spec`'s is at a browser's place.
fn has_browser_steps(spec: &SandboxSpec) -> bool {
    spec.mounts.iter().any(|m| m.target == BROWSER_PRLIMIT)
        && spec.mounts.iter().any(|m| m.target == BROWSER_SHELL)
}

/// `spec` for a browser the host runs, for `pages`: the filter that leaves it its
/// own confinement of each page, limits it can work in, the system's fonts, the
/// folder it and its host pass files by, and what runs before it at its own place.
#[must_use]
pub fn with_browser(spec: SandboxSpec, pages: BrowserPages) -> SandboxSpec {
    let mut spec = with_browser_steps(spec);
    spec.mounts.push(SandboxMount {
        target: BROWSER_FILES_TARGET.to_owned(),
        source: MountSource::BrowserFiles,
        host_path: None,
        access: MountAccess::ReadWrite,
    });
    spec.browser = Some(pages);
    spec.syscall_filter = Some(BROWSER_FILTER);
    spec.limits = ResourceLimits {
        memory_max_bytes: spec.limits.memory_max_bytes,
        ..BROWSER_LIMITS
    };
    if std::path::Path::new(FONTS).is_dir() {
        spec.mounts.push(SandboxMount {
            target: FONTS.to_owned(),
            source: MountSource::HostSystem,
            host_path: Some(FONTS.to_owned()),
            access: MountAccess::ReadOnly,
        });
    }
    spec
}

/// The directory inside a sandbox that `relative` names in the workspace.
#[must_use]
pub fn workspace_path(relative: &str) -> String {
    if relative.is_empty() {
        WORKSPACE_TARGET.to_owned()
    } else {
        format!("{WORKSPACE_TARGET}/{relative}")
    }
}

/// How much of the workspace a process may.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceAccess {
    /// Not mounted at all.
    Hidden,
    /// Mounted read-only.
    ReadOnly,
    /// Mounted read-write, except `.git`.
    ReadWrite,
}

/// The filesystem capabilities a writable mount would exercise.
///
/// A writable directory cannot tell a write from a create, a delete or a
/// rename, so it is granted only when all four are held.
const MUTATING: &[&str] = &[
    "filesystem.write",
    "filesystem.create",
    "filesystem.delete",
    "filesystem.rename",
];

impl WorkspaceAccess {
    /// Derive the view from the standing authority `context` holds.
    ///
    /// Asks [`CapabilityBroker::holds`], which spends, mints and records
    /// nothing, so deriving a view is never mistaken for a request.
    #[must_use]
    pub fn derive(broker: &dyn CapabilityBroker, context: &CapabilityContext) -> Self {
        let holds = |name: &str| {
            let capability: Capability = name.parse().expect("a built-in capability name is valid");
            broker.holds(&CapabilityRequest {
                principal_id: context.principal_id,
                agent_id: context.agent_id,
                task_id: context.task_id,
                session_id: Some(context.session_id),
                workspace_id: Some(context.workspace_id),
                capability,
                resource_scope: ResourceScope::Workspace {
                    workspace_id: context.workspace_id,
                },
                operation: None,
                process: None,
                launching: None,
                publishing: None,
            })
        };
        if !holds("filesystem.read") {
            return Self::Hidden;
        }
        if MUTATING.iter().all(|name| holds(name)) {
            Self::ReadWrite
        } else {
            Self::ReadOnly
        }
    }

    /// This access, for a workspace that is an `EPHEMERAL` view when
    /// `ephemeral`: a view that is never finalized or published is mounted
    /// read-write whenever it is mounted at all, so a verifier that holds no
    /// write capability can still build and test in it. What is
    /// hidden stays hidden: the rule changes how a visible workspace is mounted,
    /// never whether it is.
    #[must_use]
    pub const fn in_ephemeral_view(self, ephemeral: bool) -> Self {
        match self {
            Self::ReadOnly if ephemeral => Self::ReadWrite,
            other => other,
        }
    }
}

/// The host system files a sandbox shows, read-only.
///
/// Discovered from the host rather than assumed, because a merged-`/usr` host
/// has `/bin` as a link and an older one has it as a directory, and the view
/// must work on both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemLayout {
    /// Paths bound read-only at the same place inside, in order.
    mounts: Vec<String>,
    /// Top-level links recreated inside, as `(path, target)`.
    ///
    /// Not part of the spec: a link into `/usr` exposes nothing `/usr` does
    /// not, and recording it would make the spec describe a host's packaging
    /// rather than a confinement.
    links: Vec<(String, String)>,
    /// The host's certificate roots, found where the system keeps them,
    /// bound read-only at the same place into a sandbox with network alone
    /// ("System roots"): each directory of [`CERTIFICATE_DIRECTORIES`] there,
    /// then each bundle of [`CERTIFICATE_BUNDLES`] there that none of them
    /// holds.
    certificates: Vec<String>,
}

/// Top-level system directories, which are a link or a directory by host.
const SYSTEM_DIRECTORIES: &[&str] = &["/bin", "/sbin", "/lib", "/lib64", "/lib32"];

/// The files from `/etc` a sandbox shows.
///
/// **Provisional**, and deliberately short. The dynamic loader's cache and
/// configuration, so programs start; `alternatives`, which Debian-family hosts
/// route ordinary commands through; and the timezone. Nothing that names a
/// user, a host, a credential or a network: no `passwd`, no `hosts`, no
/// `resolv.conf`, no `ssl`. A tool that needs more is the evidence for adding
/// it, one file at a time.
const ETC_FILES: &[&str] = &[
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
    "/etc/localtime",
];

/// Where the common distributions keep their certificate bundle, one file
/// of every root: Debian, Ubuntu, Arch and Gentoo; Fedora and RHEL; openSUSE;
/// OpenELEC; RHEL 7's extracted bundle; and Alpine's and OpenSSL's default.
///
/// **Provisional**: the list Go's `crypto/x509` reads, which covers what
/// OpenSSL, curl, Python and git look for on each.
pub const CERTIFICATE_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// The directories of single roots and the bundles' own extracted trees,
/// which OpenSSL's hashed lookup and the bundles' links reach: never a
/// directory a private key is kept in (`/etc/ssl/private`,
/// `/etc/pki/tls/private`). **Provisional**, as the bundles are.
pub const CERTIFICATE_DIRECTORIES: &[&str] = &[
    "/etc/ssl/certs",
    "/etc/pki/tls/certs",
    "/etc/ca-certificates/extracted",
    "/etc/pki/ca-trust/extracted",
];

impl SystemLayout {
    /// Read the host's layout.
    #[must_use]
    pub fn discover() -> Self {
        Self::discover_under(Path::new("/"))
    }

    /// Read the layout of a filesystem rooted at `root`, reporting paths as
    /// they would appear from inside it.
    #[must_use]
    pub fn discover_under(root: &Path) -> Self {
        let host = |path: &str| root.join(path.trim_start_matches('/'));
        let mut mounts = Vec::new();
        let mut links = Vec::new();
        if host("/usr").is_dir() {
            mounts.push("/usr".to_owned());
        }
        for dir in SYSTEM_DIRECTORIES {
            let Ok(metadata) = std::fs::symlink_metadata(host(dir)) else {
                continue;
            };
            if metadata.file_type().is_symlink() {
                if let Ok(target) = std::fs::read_link(host(dir)) {
                    links.push(((*dir).to_owned(), target.to_string_lossy().into_owned()));
                }
            } else if metadata.is_dir() {
                mounts.push((*dir).to_owned());
            }
        }
        for file in ETC_FILES {
            if host(file).exists() {
                mounts.push((*file).to_owned());
            }
        }
        let mut certificates: Vec<String> = CERTIFICATE_DIRECTORIES
            .iter()
            .filter(|dir| host(dir).is_dir())
            .map(|dir| (*dir).to_owned())
            .collect();
        for bundle in CERTIFICATE_BUNDLES {
            let within = certificates
                .iter()
                .any(|dir| Path::new(bundle).starts_with(dir));
            if !within && host(bundle).is_file() {
                certificates.push((*bundle).to_owned());
            }
        }
        Self {
            mounts,
            links,
            certificates,
        }
    }

    /// The links to recreate, as `(path, target)`.
    #[must_use]
    pub fn links(&self) -> &[(String, String)] {
        &self.links
    }

    /// The certificate roots a sandbox with network is shown.
    #[must_use]
    pub fn certificates(&self) -> &[String] {
        &self.certificates
    }
}

/// `spec` with the managed Python runtime laid over it, read-only at
/// [`crate::python::provision::SANDBOX_RUNTIME`]: what a kernel's sandbox adds
/// to the one an `exec` gets.
#[must_use]
pub fn with_python_runtime(mut spec: SandboxSpec) -> SandboxSpec {
    spec.mounts.push(SandboxMount {
        target: crate::python::provision::SANDBOX_RUNTIME.to_owned(),
        source: MountSource::PythonRuntime,
        host_path: None,
        access: MountAccess::ReadOnly,
    });
    spec
}

/// `spec` with what `placed` binds of a person's toolchain: each folder a
/// `TOOLCHAIN` mount, read-only, then the masks within them, then the build
/// cache, `BUILD_CACHE`, writable at [`toolchain::CACHE_TARGET`], all right
/// after the sandbox's private home, so each lies over it and the masks over
/// the folders, and every workspace mount after them; the `PATH` entries
/// recorded; and the cache's variables named after every other variable. Each
/// mount is symbolic, by its target alone. With nothing placed the spec is
/// returned as it was, byte for byte.
#[must_use]
pub fn with_toolchain(mut spec: SandboxSpec, placed: &toolchain::Placed) -> SandboxSpec {
    if placed.is_empty() {
        return spec;
    }
    let at = spec
        .mounts
        .iter()
        .position(|m| m.target == HOME_TARGET && m.source == MountSource::PrivateTmpfs)
        .map_or(spec.mounts.len(), |at| at + 1);
    let symbolic = |target: &str, source: MountSource, access: MountAccess| SandboxMount {
        target: target.to_owned(),
        source,
        host_path: None,
        access,
    };
    let mut laid: Vec<SandboxMount> = placed
        .folders
        .iter()
        .filter(|(target, _)| !placed.files.contains(target))
        .map(|(target, _)| symbolic(target, MountSource::Toolchain, MountAccess::ReadOnly))
        .collect();
    laid.extend(placed.masks.iter().map(|(target, kind)| {
        symbolic(
            target,
            match kind {
                crate::protected::MaskKind::Redacted(_) => MountSource::SecretRedacted,
                crate::protected::MaskKind::SecretFile
                | crate::protected::MaskKind::SecretDirectory => MountSource::SecretPath,
                crate::protected::MaskKind::Channel => MountSource::ChannelMask,
            },
            MountAccess::ReadOnly,
        )
    }));
    // Each over what is masked about it, and over its place in a folder that is shown.
    laid.extend(
        (placed.files.iter())
            .map(|target| symbolic(target, MountSource::NamedFile, MountAccess::ReadOnly)),
    );
    if let Some(cache) = &placed.cache {
        laid.push(symbolic(
            toolchain::CACHE_TARGET,
            MountSource::BuildCache,
            MountAccess::ReadWrite,
        ));
        spec.environment
            .extend(cache.variables.iter().map(|(name, _)| name.clone()));
    }
    spec.mounts.splice(at..at, laid);
    if placed.home.is_some()
        && let Some(home) = (spec.mounts.iter_mut())
            .find(|m| m.target == HOME_TARGET && m.source == MountSource::PrivateTmpfs)
    {
        home.source = MountSource::ServerHome;
    }
    spec.path.clone_from(&placed.path);
    spec
}

/// An extension's directory a launch shows its process, read-only: a local MCP
/// server's install directory, or an executable skill's package or environment.
/// Its source is one of the two extension members, and nothing else, since only
/// these constructors make one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionMount {
    target: String,
    source: MountSource,
    host: PathBuf,
}

impl ExtensionMount {
    /// An extension's package or install directory, `host`, at `target`.
    #[must_use]
    pub fn package(target: impl Into<String>, host: impl Into<PathBuf>) -> Self {
        Self {
            target: target.into(),
            source: MountSource::ExtensionPackage,
            host: host.into(),
        }
    }

    /// An executable skill's environment, `host`, at `target`.
    #[must_use]
    pub fn environment(target: impl Into<String>, host: impl Into<PathBuf>) -> Self {
        Self {
            target: target.into(),
            source: MountSource::ExtensionEnvironment,
            host: host.into(),
        }
    }

    /// The packages a person added for a kernel's folder, `host`, at
    /// `target`.
    #[must_use]
    pub fn kernel_environment(target: impl Into<String>, host: impl Into<PathBuf>) -> Self {
        Self {
            target: target.into(),
            source: MountSource::KernelEnvironment,
            host: host.into(),
        }
    }

    /// What an agent program is started with, `host`, at `target`
    /// ([`crate::program_agent::start`]).
    #[must_use]
    pub fn program_start(target: impl Into<String>, host: impl Into<PathBuf>) -> Self {
        Self {
            target: target.into(),
            source: MountSource::ProgramStart,
            host: host.into(),
        }
    }

    /// The folder an agent program keeps its conversation in, `host`, at
    /// `target`, a place in its private home: the one of these the process may
    /// write ([`crate::program_agent::kept`]).
    #[must_use]
    pub fn program_conversation(target: impl Into<String>, host: impl Into<PathBuf>) -> Self {
        Self {
            target: target.into(),
            source: MountSource::ProgramConversation,
            host: host.into(),
        }
    }

    /// Where it appears inside the sandbox.
    #[must_use]
    pub fn target(&self) -> &str {
        &self.target
    }

    /// Whether the process may write it.
    const fn access(&self) -> MountAccess {
        match self.source {
            MountSource::ProgramConversation => MountAccess::ReadWrite,
            _ => MountAccess::ReadOnly,
        }
    }
}

/// `spec` with `extensions` laid over it, each read-only but for an agent
/// program's folder of its own conversation, after everything
/// else so that each lies over what it covers. The spec names each by its
/// target and source only; where it is on the host is a binding.
///
/// One within the workspace, a project's server's program file as it was
/// digested, bound over its place there, is laid after the workspace and its
/// protected paths and beneath every mask, so a secret path, a socket or a FIFO
/// stays masked whatever an extension's file says.
#[must_use]
pub fn with_extensions(mut spec: SandboxSpec, extensions: &[ExtensionMount]) -> SandboxSpec {
    let workspace = format!("{WORKSPACE_TARGET}/");
    let mut beneath = spec
        .mounts
        .iter()
        .rposition(|m| {
            matches!(
                m.source,
                MountSource::Workspace
                    | MountSource::GitMetadata
                    | MountSource::PolicyConfiguration
                    | MountSource::ProtectedPath
            )
        })
        .map_or(spec.mounts.len(), |at| at + 1);
    for mount in extensions {
        let laid = SandboxMount {
            target: mount.target.clone(),
            source: mount.source,
            host_path: None,
            access: mount.access(),
        };
        if mount.target.starts_with(&workspace) {
            spec.mounts.insert(beneath, laid);
            beneath += 1;
        } else {
            spec.mounts.push(laid);
        }
    }
    spec
}

/// `spec` with the protected paths `launch` found laid read-only over its
/// writable workspace, each after the workspace and the root's own `.git`
/// and `.oath`, so each lies over what it covers. The spec names each by its
/// target inside the sandbox alone; the backend binds it from the workspace's
/// directory.
#[must_use]
pub fn with_protected(
    mut spec: SandboxSpec,
    launch: &crate::protected::ProtectedLaunch,
) -> SandboxSpec {
    // Asked for writable, and not to be, the person's configuration lying in
    // the root itself: as one asked for read-only, where no place is made for
    // a `.git` or a `.oath` that is not there.
    if let Some(git) = launch.narrowed() {
        spec.mounts.retain_mut(|mount| {
            if mount.source == MountSource::Workspace {
                mount.access = MountAccess::ReadOnly;
            }
            match mount.source {
                MountSource::GitMetadata => git,
                MountSource::PolicyConfiguration => false,
                _ => true,
            }
        });
    }
    let after = spec
        .mounts
        .iter()
        .rposition(|m| {
            matches!(
                m.source,
                MountSource::Workspace
                    | MountSource::GitMetadata
                    | MountSource::PolicyConfiguration
            )
        })
        .map_or(spec.mounts.len(), |at| at + 1);
    let protected = launch.bound().into_iter().map(|relative| SandboxMount {
        target: workspace_path(relative),
        source: MountSource::ProtectedPath,
        host_path: None,
        access: MountAccess::ReadOnly,
    });
    spec.mounts.splice(after..after, protected);
    spec
}

/// `spec` with the secret paths `launch` found masked, each after every
/// workspace mount and every protected path, so each lies over what it
/// covers, a redacted `.git/config` over its repository's `.git` among them: an
/// empty read-only file or directory, `SECRET_PATH`, or a copy without its
/// credential, `SECRET_REDACTED`. The spec names each by its target inside the
/// sandbox alone, recording no host path and no content; the backend binds it
/// from the host's [`MaskFiles`]. The masks over a socket or a FIFO are laid
/// here too, `CHANNEL_MASK`, the same empty read-only file over each.
#[must_use]
pub fn with_masked(
    mut spec: SandboxSpec,
    launch: &crate::protected::ProtectedLaunch,
) -> SandboxSpec {
    let after = spec
        .mounts
        .iter()
        .rposition(|m| {
            matches!(
                m.source,
                MountSource::Workspace
                    | MountSource::GitMetadata
                    | MountSource::PolicyConfiguration
                    | MountSource::ProtectedPath
            )
        })
        .map_or(spec.mounts.len(), |at| at + 1);
    let masked = launch.masked().iter().map(|mask| SandboxMount {
        target: workspace_path(&mask.relative),
        source: match mask.kind {
            crate::protected::MaskKind::Redacted(_) => MountSource::SecretRedacted,
            crate::protected::MaskKind::SecretFile
            | crate::protected::MaskKind::SecretDirectory => MountSource::SecretPath,
            crate::protected::MaskKind::Channel => MountSource::ChannelMask,
        },
        host_path: None,
        access: MountAccess::ReadOnly,
    });
    spec.mounts.splice(after..after, masked);
    spec
}

/// What the host writes for one process's masks, in a directory of its
/// own, `0700`, removed when the last holder lets it go: the sandbox's
/// prepared options and its launched child hold it while the process runs. An
/// empty file, read-only, bound over each secret file and, each socket and
/// FIFO; an empty folder over each secret folder; and each redacted
/// `.git/config`'s copy, read-only, by the target it is bound at. Its process
/// is shown it too, read-only at [`covers::TARGET`], for a cover that fell to
/// be laid again from. Nothing in it is secret: the copies are what remains
/// once the credential is taken out.
#[derive(Debug, Clone)]
pub struct MaskFiles {
    dir: std::sync::Arc<tempfile::TempDir>,
    empty: PathBuf,
    empty_folder: PathBuf,
    redacted: std::collections::BTreeMap<String, PathBuf>,
    /// What says which path is masked, for what comes while the process runs.
    judge: covers::judge::Judge,
}

impl PartialEq for MaskFiles {
    fn eq(&self, other: &Self) -> bool {
        self.empty == other.empty && self.redacted == other.redacted
    }
}

impl Eq for MaskFiles {}

impl MaskFiles {
    /// Write the files `launch`'s masks need into a new private directory
    /// within `within`, or the system's temporary directory: the process's
    /// own runtime directory, of which no sandbox is shown more than what was
    /// written for itself.
    ///
    /// # Errors
    ///
    /// Returns the I/O error that stopped a file being written.
    pub fn write(
        launch: &crate::protected::ProtectedLaunch,
        within: Option<&Path>,
    ) -> std::io::Result<Self> {
        Self::write_targets(&toolchain::mask_targets(Some(launch), None), within)
    }

    /// As [`Self::write`], for `masks`, each by its target inside the
    /// sandbox: a workspace's and a person's toolchain folders' alike.
    ///
    /// # Errors
    ///
    /// Returns the I/O error that stopped a file being written.
    pub fn write_targets(
        masks: &[(String, &crate::protected::MaskKind)],
        within: Option<&Path>,
    ) -> std::io::Result<Self> {
        use std::os::unix::fs::PermissionsExt as _;
        let mut builder = tempfile::Builder::new();
        builder
            .prefix("oath-masks-")
            .permissions(std::fs::Permissions::from_mode(0o700));
        let dir = match within {
            Some(within) => builder.tempdir_in(within)?,
            None => builder.tempdir()?,
        };
        let read_only = |path: &Path, content: &[u8]| -> std::io::Result<()> {
            std::fs::write(path, content)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o444))
        };
        let empty = dir.path().join(covers::EMPTY);
        read_only(&empty, b"")?;
        let empty_folder = dir.path().join(covers::EMPTY_FOLDER);
        std::fs::create_dir(&empty_folder)?;
        std::fs::set_permissions(&empty_folder, std::fs::Permissions::from_mode(0o555))?;
        let mut redacted = std::collections::BTreeMap::new();
        for (target, kind) in masks {
            if let crate::protected::MaskKind::Redacted(copy) = kind {
                // One for all that come to the same words.
                let path = dir.path().join(covers::copy_name(copy));
                if !path.exists() {
                    read_only(&path, copy.as_bytes())?;
                }
                redacted.insert(target.clone(), path);
            }
        }
        Ok(Self {
            dir: std::sync::Arc::new(dir),
            empty,
            empty_folder,
            redacted,
            judge: covers::judge::Judge::default(),
        })
    }

    /// What says which path is masked.
    pub(in crate::sandbox) const fn judge(&self) -> &covers::judge::Judge {
        &self.judge
    }

    /// The same, with a place for each file or folder of `extensions`', and each
    /// folder of `toolchain`'s, that `spec` shows over a path of another folder,
    /// which the launch lays it again at: a cover is laid again from here,
    /// whatever it is.
    ///
    /// # Errors
    ///
    /// Returns the I/O error that stopped one being made, one of an
    /// extension's that is not there among them.
    pub fn showing(
        self,
        spec: &SandboxSpec,
        toolchain: Option<&toolchain::ToolchainBinding>,
        extensions: &std::collections::BTreeMap<String, PathBuf>,
    ) -> std::io::Result<Self> {
        for cover in covers::plan::covers_of(spec) {
            if let covers::watch::What::Shown(nth) = cover.what
                && let Some(host) =
                    covers::plan::host_of(cover.mount, Path::new("/"), toolchain, extensions)
            {
                let place = self.dir().join(covers::shown_name(nth));
                if std::fs::metadata(host)?.is_dir() {
                    std::fs::create_dir(place)?;
                } else {
                    std::fs::File::create_new(place)?;
                }
            }
        }
        Ok(self)
    }

    /// The empty read-only file bound over a secret file, a socket or a
    /// FIFO.
    #[must_use]
    pub fn empty(&self) -> &Path {
        &self.empty
    }

    /// The empty read-only folder bound over a secret folder.
    #[must_use]
    pub fn empty_folder(&self) -> &Path {
        &self.empty_folder
    }

    /// The redacted copy bound at `target`, a `.git/config`'s place inside
    /// the sandbox, if one was written.
    #[must_use]
    pub fn redacted(&self, target: &str) -> Option<&Path> {
        self.redacted.get(target).map(PathBuf::as_path)
    }

    /// The directory holding them.
    #[must_use]
    pub fn dir(&self) -> &Path {
        self.dir.path()
    }
}

/// `spec` once every mount over its folders is laid, with what its covers are
/// made of shown to it ([`covers::plan::with_covers`]), and that written: the
/// files the masks of `launch` and `placed` need, and a place for each of
/// `extensions` laid over a path of a folder, in a directory of the process's
/// own within `within`. A spec with no cover is returned as it was, and nothing
/// is written.
///
/// # Errors
///
/// Returns the I/O error that stopped a file being written.
pub fn with_covers(
    spec: SandboxSpec,
    launch: Option<&crate::protected::ProtectedLaunch>,
    placed: Option<&toolchain::Placed>,
    extensions: &std::collections::BTreeMap<String, PathBuf>,
    within: Option<&Path>,
) -> std::io::Result<(SandboxSpec, Option<MaskFiles>)> {
    let spec = covers::plan::with_covers(spec);
    if !covers::plan::shows_covers(&spec) {
        return Ok((spec, None));
    }
    let mut files = MaskFiles::write_targets(&toolchain::mask_targets(launch, placed), within)?
        .showing(
            &spec,
            placed.map(toolchain::Placed::binding).as_ref(),
            extensions,
        )?;
    files.judge = covers::judge::Judge::of(launch, placed);
    Ok((spec, Some(files)))
}

/// Whether `spec`'s process may reach any site or any machine of its person's own network, as a server of
/// their editor's may.
pub(crate) fn reaches_openly(spec: &SandboxSpec) -> bool {
    (spec.given.as_ref()).is_some_and(|given| !given.network.is_shut())
}

/// `spec` with network through the egress gateway to `destinations`, and to
/// `local_network` of its person's own: the
/// `GATEWAY` policy naming them, which the digest covers; the proxy variables'
/// names beside the constants'; and, after everything else, the host's
/// certificate roots, the gateway's socket and the forwarder's executable, each
/// read-only and symbolic. A spec with no destination is returned as it was: a
/// process holds what it names, and one that named nothing has no network.
///
/// A spec whose secret references, already set, name a stand-in also gets
/// the bundle of the system's roots and the host's authority at
/// [`crate::egress::AUTHORITY_BUNDLE_TARGET`], read-only, and the names of
/// the variables that point at it; no other spec does.
#[must_use]
pub fn with_gateway(
    mut spec: SandboxSpec,
    destinations: &[oath_core::egress::NetworkDestination],
    local_network: &[oath_core::egress::NetworkDestination],
    layout: &SystemLayout,
) -> SandboxSpec {
    if destinations.is_empty()
        && local_network.is_empty()
        && spec.browser.is_none()
        && !reaches_openly(&spec)
    {
        return spec;
    }
    spec.network = NetworkPolicy::Gateway {
        destinations: destinations.to_vec(),
        local_network: local_network.to_vec(),
    };
    spec.environment.extend(
        crate::egress::PROXY_ENVIRONMENT
            .iter()
            .map(|(name, _)| (*name).to_owned()),
    );
    let read_only = |target: &str, source: MountSource| SandboxMount {
        target: target.to_owned(),
        source,
        host_path: None,
        access: MountAccess::ReadOnly,
    };
    for certificates in &layout.certificates {
        spec.mounts
            .push(read_only(certificates, MountSource::CertificateBundle));
    }
    spec.mounts.push(read_only(
        crate::egress::SOCKET_TARGET,
        MountSource::EgressSocket,
    ));
    spec.mounts.push(read_only(
        crate::egress::FORWARDER_TARGET,
        MountSource::HostBinary,
    ));
    if holds_stand_in(&spec) {
        spec.environment.extend(
            crate::egress::AUTHORITY_ENVIRONMENT
                .iter()
                .map(|(name, _)| (*name).to_owned()),
        );
        spec.mounts.push(read_only(
            crate::egress::AUTHORITY_BUNDLE_TARGET,
            MountSource::CertificateBundle,
        ));
    }
    spec
}

/// `spec` with what the host's Landlock restriction is for it: its `landlock?`,
/// `APPLIED`, `UNAVAILABLE` or nothing ([`landlock::Landlock::restriction`]),
/// and, where it is applied, the step's executable laid last, read-only at
/// its place ([`landlock::target`]), a `HOST_BINARY` mount, symbolic as the forwarder's is.
/// The digest covers both.
#[must_use]
pub fn with_landlock(mut spec: SandboxSpec, landlock: &landlock::Landlock) -> SandboxSpec {
    spec.landlock = landlock.restriction();
    if landlock.step().is_some() {
        spec.mounts.push(SandboxMount {
            target: landlock::target(&spec).to_owned(),
            source: MountSource::HostBinary,
            host_path: None,
            access: MountAccess::ReadOnly,
        });
    }
    spec
}

/// `spec` for a command of a delegated worker, whose commands share a loopback
/// and a `/tmp` ([`shared`]).
#[must_use]
pub fn with_shared(mut spec: SandboxSpec) -> SandboxSpec {
    spec.shared_loopback = true;
    for mount in &mut spec.mounts {
        if mount.target == TMP_TARGET {
            mount.source = MountSource::WorkerTmp;
        }
    }
    spec
}

/// `spec` for an agent program that is given this host's tools: the socket
/// they are reached at and what it starts to reach it, each read-only
/// ([`crate::program_agent::tools_link`]).
#[must_use]
pub fn with_tools(mut spec: SandboxSpec) -> SandboxSpec {
    use crate::program_agent::tools_link;
    for (target, source) in [
        (tools_link::SOCKET_TARGET, MountSource::ToolsSocket),
        (tools_link::TARGET, MountSource::HostBinary),
    ] {
        spec.mounts.push(SandboxMount {
            target: target.to_owned(),
            source,
            host_path: None,
            access: MountAccess::ReadOnly,
        });
    }
    spec
}

/// Whether `spec`'s process holds a stand-in.
#[must_use]
pub fn holds_stand_in(spec: &SandboxSpec) -> bool {
    spec.secrets
        .iter()
        .any(|r| r.form == oath_core::sandbox::SecretForm::StandIn)
}

/// The bindings `extensions` need, keyed by target.
#[must_use]
pub fn extension_bindings(
    extensions: &[ExtensionMount],
) -> std::collections::BTreeMap<String, PathBuf> {
    extensions
        .iter()
        .map(|m| (m.target.clone(), m.host.clone()))
        .collect()
}

/// Derive what a sandbox enforces.
///
/// The inputs are authority (`access`), whether the workspace has repository
/// metadata to protect, and the host's system layout. Nothing else: no argument
/// carries anything the workspace or the model supplied.
#[must_use]
pub fn derive_spec(
    access: WorkspaceAccess,
    git_metadata: bool,
    layout: &SystemLayout,
) -> SandboxSpec {
    let mut mounts: Vec<SandboxMount> = layout
        .mounts
        .iter()
        .map(|path| SandboxMount {
            target: path.clone(),
            source: MountSource::HostSystem,
            host_path: Some(path.clone()),
            access: MountAccess::ReadOnly,
        })
        .collect();
    let private = |target: &str, source: MountSource| SandboxMount {
        target: target.to_owned(),
        source,
        host_path: None,
        access: MountAccess::ReadWrite,
    };
    mounts.push(private("/proc", MountSource::Proc));
    mounts.push(private("/dev", MountSource::Dev));
    mounts.push(SandboxMount {
        target: names::TARGET.to_owned(),
        source: MountSource::LocalNames,
        host_path: None,
        access: MountAccess::ReadOnly,
    });
    mounts.push(private(TMP_TARGET, MountSource::PrivateTmpfs));
    mounts.push(private(HOME_TARGET, MountSource::PrivateTmpfs));
    let workspace = match access {
        WorkspaceAccess::Hidden => None,
        WorkspaceAccess::ReadOnly => Some(MountAccess::ReadOnly),
        WorkspaceAccess::ReadWrite => Some(MountAccess::ReadWrite),
    };
    if let Some(workspace) = workspace {
        mounts.push(SandboxMount {
            target: WORKSPACE_TARGET.to_owned(),
            source: MountSource::Workspace,
            host_path: None,
            access: workspace,
        });
        // After the workspace, so it lies over it: read-only whatever the
        // workspace is ("always"). A writable workspace gets it even when no
        // `.git` exists yet, so a process cannot create one: the backend then
        // mounts an empty read-only filesystem there. A read-only workspace
        // without one needs nothing, since nothing in it can be created.
        if git_metadata || workspace == MountAccess::ReadWrite {
            mounts.push(SandboxMount {
                target: format!("{WORKSPACE_TARGET}/.git"),
                source: MountSource::GitMetadata,
                host_path: None,
                access: MountAccess::ReadOnly,
            });
        }
        // The project's policy files, the same way and for a stronger reason:
        // a policy file a process could write would be repository text
        // granting authority. Nothing reads one from a read-only
        // workspace that it could have changed.
        if workspace == MountAccess::ReadWrite {
            mounts.push(SandboxMount {
                target: format!("{WORKSPACE_TARGET}/.oath"),
                source: MountSource::PolicyConfiguration,
                host_path: None,
                access: MountAccess::ReadOnly,
            });
        }
    }
    SandboxSpec {
        given: None,
        browser: None,
        shared_loopback: false,
        secrets: Vec::new(),
        mounts,
        network: NetworkPolicy::Off,
        limits: limits(),
        environment: ENVIRONMENT
            .iter()
            .map(|(name, _)| (*name).to_owned())
            .collect(),
        syscall_filter: Some(SYSCALL_FILTER),
        // Named by the host that probed the kernel at its start
        // ([`with_landlock`]), never by the derivation.
        landlock: None,
        path: Vec::new(),
    }
}

/// Where the symbolic sources of a spec are on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostBindings {
    /// The workspace root, for [`MountSource::Workspace`] and
    /// [`MountSource::GitMetadata`].
    pub workspace_root: PathBuf,
    /// The host's system layout.
    pub layout: SystemLayout,
    /// The provisioned Python runtime, for [`MountSource::PythonRuntime`].
    /// `None` for a process that runs no kernel.
    pub python_runtime: Option<PathBuf>,
    /// The host directories behind [`MountSource::ExtensionPackage`] and
    /// [`MountSource::ExtensionEnvironment`] mounts, and a kernel's
    /// [`MountSource::KernelEnvironment`], keyed by the mount's
    /// target, so a spec names no host path. Empty for a process that mounts no
    /// extension.
    pub extensions: std::collections::BTreeMap<String, PathBuf>,
    /// The directories no workspace binding may be or hold
    /// ("At prepare"): the home whoever built it, and the host's directories
    /// its host named.
    pub reserved: crate::reserved::ReservedDirectories,
    /// The process's egress gateway, for [`MountSource::EgressSocket`] and
    /// [`MountSource::HostBinary`]: `None` for a process with no network,
    /// and for one whose host runs no gateway, whose `GATEWAY` spec is then
    /// refused.
    pub egress: Option<EgressBinding>,
    /// What the host wrote for the process's masks, for
    /// [`MountSource::SecretPath`], [`MountSource::SecretRedacted`] and
    /// [`MountSource::ChannelMask`], and what every cover is laid again from,
    /// for [`MountSource::Covers`]: `None` for a process with no cover, whose
    /// spec naming one of these is then refused.
    pub masks: Option<MaskFiles>,
    /// The step that applies Landlock's restriction on named sockets inside
    /// the sandbox, for the [`MountSource::HostBinary`] at
    /// [`landlock::TARGET`]: `None` for a host that applies none, whose spec
    /// naming it `APPLIED` is then refused.
    pub landlock: Option<landlock::Step>,
    /// Where a person's toolchain folders and build cache are, for
    /// [`MountSource::Toolchain`] and [`MountSource::BuildCache`], and the
    /// cache's variables, and a server's own home, for [`MountSource::ServerHome`]: `None` for a process that binds none, whose spec
    /// naming either is then refused.
    pub toolchain: Option<toolchain::ToolchainBinding>,
    /// The network and the `/tmp` the process shares with the other commands of
    /// its worker, and where its proxy listens there: `None` for a process
    /// whose own they are, whose spec naming them shared is then refused.
    pub shared: Option<shared::Shared>,
    /// The host's tools for the task an agent program was given, for
    /// [`MountSource::ToolsSocket`]: `None` for every other process, whose spec
    /// naming them is then refused.
    pub tools: Option<crate::program_agent::tools_link::ToolsBinding>,
    /// The folder a browser and its host pass files by, for
    /// [`MountSource::BrowserFiles`]; `None` for what is no browser.
    pub files: Option<PathBuf>,
    /// The host's executable where the process is the one that reads a file from
    /// outside ([`reader`]), for the [`MountSource::HostBinary`] at
    /// [`reader::TARGET`]: `None` for every other, whose spec naming it is then
    /// refused.
    pub reader: Option<executable::HostExecutable>,
    /// The recording that process reads where it is held open, for
    /// [`MountSource::LookedAt`]: `None` where it reads a copy, and for every other, whose
    /// spec naming one is then refused.
    pub looked_at: Option<crate::to_read::HeldOpen>,
}

/// Where a process's gateway and the forwarder it starts are on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressBinding {
    /// The gateway's socket.
    pub socket: PathBuf,
    /// The forwarder's executable and how it is run.
    pub forwarder: crate::egress::forwarder::Forwarder,
    /// The bundle of the system's roots and the host's authority, for a
    /// process holding a stand-in alone.
    pub authority_bundle: Option<PathBuf>,
}

/// A signal a person or an agent may send a long-running process. Closed: these
/// four, and nothing that would stop a process without ending it, which the
/// supervisor could not then account for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProcessSignal {
    /// `SIGINT`: interrupt, as a terminal's Ctrl-C would.
    Interrupt,
    /// `SIGTERM`: ask it to end.
    Terminate,
    /// `SIGHUP`: often, reload.
    Hangup,
    /// `SIGKILL`: end it now.
    Kill,
}

/// Why a backend would not launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxRefusal {
    /// The durable reason.
    pub reason: SandboxDenialReason,
    /// The backend's own account, for the host's log. Never recorded in the
    /// ledger, because it can name host paths.
    pub detail: String,
}

impl SandboxRefusal {
    pub(crate) fn new(reason: SandboxDenialReason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
        }
    }
}

/// A spec a backend has checked it can enforce, ready to launch in.
#[derive(Debug, Clone)]
pub struct PreparedSandbox {
    spec: SandboxSpec,
    launcher: PathBuf,
    options: Vec<std::ffi::OsString>,
    wrapper: Vec<std::ffi::OsString>,
    /// The files its options bind over masked paths, held while it may be
    /// launched.
    masks: Option<MaskFiles>,
    /// The host's own executable, for each mount its options bind from a
    /// descriptor, with the descriptor number each launch maps it onto.
    executables: Vec<(std::os::fd::RawFd, executable::HostExecutable)>,
    /// The recording its options bind from its descriptor.
    looked_at: Option<crate::to_read::HeldOpen>,
    /// The network each launch joins, where its worker's commands share one.
    shared: Option<shared::Shared>,
    /// What is watched of each launch for as long as it runs, where it has a
    /// cover.
    #[cfg(target_os = "linux")]
    covers: Option<covers::watch::Plan>,
    #[cfg(target_os = "linux")]
    syscall_filter: syscall_filter::SyscallFilterProgram,
    /// The program, sealed, for the trampoline to open.
    #[cfg(target_os = "linux")]
    sealed_filter: std::sync::Arc<syscall_filter::SealedFilter>,
}

impl PreparedSandbox {
    /// What it enforces.
    #[must_use]
    pub const fn spec(&self) -> &SandboxSpec {
        &self.spec
    }

    /// The files its options bind over masked paths, which whatever it
    /// launches holds until it ends.
    #[must_use]
    pub const fn masks(&self) -> Option<&MaskFiles> {
        self.masks.as_ref()
    }

    /// The syscall filter's program its spec names, built for this host
    /// before the sandbox was prepared, and applied to every process
    /// launched in it ([`syscall_filter::program_for_launch`]).
    #[cfg(target_os = "linux")]
    #[must_use]
    pub const fn syscall_filter(&self) -> &syscall_filter::SyscallFilterProgram {
        &self.syscall_filter
    }

    /// The filter a process launched in this sandbox runs under, by name and
    /// version, for its record: its spec's, since the preflight showed it
    /// applied and a launch that cannot apply it ends before its command runs.
    /// What the record says is what ran.
    #[must_use]
    pub fn applied_syscall_filter(&self) -> Option<oath_core::sandbox::SyscallFilter> {
        #[cfg(target_os = "linux")]
        {
            self.spec.syscall_filter
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }
}

/// What a sandbox's cgroup said of its processes' end, counted since it was
/// made.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CgroupEvents {
    /// Processes the kernel killed at the memory bound (`memory.events`'s
    /// `oom_kill` and `oom_group_kill`).
    pub oom_kills: u64,
    /// Forks and threads refused at the task bound (`pids.events`'s `max`).
    pub tasks_refused: u64,
}

impl CgroupEvents {
    /// The ending to record for a process the supervisor saw end with
    /// `status` and `exit_code`, given what its cgroup counted.
    ///
    /// A sandbox the kernel ended at its memory bound is `FAILED`, ended by a
    /// signal the supervisor did not send, with `MEMORY`: `memory.oom.group`
    /// ends every process in it, bubblewrap's own included, so no exit code
    /// survives it. One the supervisor stopped stays `CANCELLED`, whatever
    /// else happened. A refused task is recorded as `TASKS` whatever the
    /// status. Memory first, when both: it is what ended the sandbox.
    #[must_use]
    pub fn settle(
        self,
        status: ProcessStatus,
        exit_code: Option<i32>,
    ) -> (ProcessStatus, Option<i32>, Option<LimitReached>) {
        let stopped = matches!(status, ProcessStatus::Cancelled | ProcessStatus::Lost);
        if self.oom_kills > 0 && !stopped {
            return (ProcessStatus::Failed, None, Some(LimitReached::Memory));
        }
        if self.tasks_refused > 0 {
            return (status, exit_code, Some(LimitReached::Tasks));
        }
        (status, exit_code, None)
    }
}

/// A backend's launched process, and the cgroup it was placed in, if the
/// backend places one.
#[derive(Debug)]
pub struct Spawned {
    /// The backend's own process.
    pub child: tokio::process::Child,
    #[cfg(target_os = "linux")]
    cgroup: Option<cgroup::SandboxCgroup>,
    /// The sealed arguments that carry its secrets' values to bubblewrap,
    /// held while the process runs, since its trampoline opens them through
    /// the host's own descriptor.
    #[cfg(target_os = "linux")]
    secrets: Option<secret_environment::SealedSecrets>,
    /// Its covers, watched while it runs, and what is heard of them.
    #[cfg(target_os = "linux")]
    covers: Option<(covers::watch::Watching, std::sync::Arc<Falls>)>,
}

impl Spawned {
    /// `child`, the whole of its sandbox, in no cgroup of the backend's.
    #[must_use]
    pub fn new(child: tokio::process::Child) -> Self {
        Self {
            child,
            #[cfg(target_os = "linux")]
            cgroup: None,
            #[cfg(target_os = "linux")]
            secrets: None,
            #[cfg(target_os = "linux")]
            covers: None,
        }
    }

    /// `child`, placed in `cgroup`.
    #[cfg(target_os = "linux")]
    pub(crate) fn placed(child: tokio::process::Child, cgroup: cgroup::SandboxCgroup) -> Self {
        Self {
            child,
            cgroup: Some(cgroup),
            secrets: None,
            covers: None,
        }
    }

    /// The same, its covers watched by `watching` for as long as its process
    /// runs, which says what falls to `falls`.
    #[cfg(target_os = "linux")]
    pub(crate) fn watched(
        mut self,
        covers: Option<(covers::watch::Watching, std::sync::Arc<Falls>)>,
    ) -> Self {
        self.covers = covers;
        self
    }

    /// The same, holding `secrets` for as long as its process runs.
    #[cfg(target_os = "linux")]
    pub(crate) fn holding(mut self, secrets: Option<secret_environment::SealedSecrets>) -> Self {
        self.secrets = secrets;
        self
    }

    /// The cgroup its sandbox was placed in.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn cgroup(&self) -> Option<&cgroup::SandboxCgroup> {
        self.cgroup.as_ref()
    }
}

/// An OS confinement mechanism.
///
/// A backend enforces a spec or refuses. It never runs a process less confined
/// than the spec says, because the only way to launch is through a
/// [`PreparedSandbox`], and only a backend that checked the spec makes one.
#[async_trait]
pub trait SandboxBackend: Send + Sync + std::fmt::Debug {
    /// Which mechanism this is.
    fn kind(&self) -> SandboxBackendKind;

    /// The bubblewrap it launches with, which a worker's shared network is made
    /// with too; `None` for a mechanism that has none, whose processes share
    /// nothing.
    fn launcher(&self) -> Option<&Path> {
        None
    }

    /// Whether this host can enforce a sandbox at all.
    ///
    /// # Errors
    ///
    /// Returns the refusal every launch would meet.
    async fn probe(&self) -> Result<(), SandboxRefusal>;

    /// Check that `spec` can be enforced here, before anything runs.
    ///
    /// # Errors
    ///
    /// Returns a refusal, which the supervisor records as `sandbox.denied`.
    async fn prepare(
        &self,
        spec: &SandboxSpec,
        bindings: &HostBindings,
    ) -> Result<PreparedSandbox, SandboxRefusal>;

    /// Launch `command` inside `prepared`, in `cwd` inside the sandbox
    /// `sandbox`, the record it is registered under.
    ///
    /// The returned child is the backend's own process, with the cgroup it
    /// placed it in, if any. Ending them ends the whole sandbox, every
    /// descendant included. Its standard output and error are piped; its
    /// standard input is piped when `stdin` is set, for a long-running
    /// process that is written to, and empty otherwise.
    ///
    /// # Errors
    ///
    /// Returns the launch failure.
    fn spawn(
        &self,
        prepared: &PreparedSandbox,
        sandbox: SandboxId,
        cwd: &str,
        command: &CommandLine,
        stdin: bool,
    ) -> std::io::Result<Spawned>;

    /// As [`SandboxBackend::spawn`], the command's environment also holding
    /// `secrets`, each a variable and its value: the values of the secret
    /// references its spec names, `VALUE` form, in that order. A value never
    /// reaches a command line, which every user of the machine can read.
    ///
    /// The default launches with none and refuses any: a backend that has
    /// not said how it delivers a value delivers none.
    ///
    /// # Errors
    ///
    /// Returns the launch failure, and [`std::io::ErrorKind::Unsupported`]
    /// from the default when `secrets` is not empty.
    fn spawn_with_secrets(
        &self,
        prepared: &PreparedSandbox,
        sandbox: SandboxId,
        cwd: &str,
        command: &CommandLine,
        stdin: bool,
        secrets: &[(&str, &oath_core::secret::Secret)],
    ) -> std::io::Result<Spawned> {
        if !secrets.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "this sandbox backend delivers no secret reference",
            ));
        }
        self.spawn(prepared, sandbox, cwd, command, stdin)
    }

    /// Deliver `signal` to the command a sandbox runs, whose launcher is the
    /// supervisor's child `launcher_pid`.
    ///
    /// The command, not the launcher: a sandbox's launcher may not pass a
    /// signal on, and the person asking to interrupt a server means the
    /// server. A command that has already exited is not an error.
    ///
    /// # Errors
    ///
    /// Returns the failure to deliver it.
    fn signal(&self, launcher_pid: u32, signal: ProcessSignal) -> std::io::Result<()>;

    /// End a sandbox the supervisor is stopping, and return only once nothing
    /// in it is still running.
    ///
    /// The default kills and reaps the backend's process, which is enough for
    /// a backend whose process is the whole sandbox. A backend whose sandbox
    /// outlives its process for a moment, as a PID namespace being torn down
    /// does, waits for that too: a supervisor that reports a stop must not be
    /// reporting it early.
    async fn stop(&self, child: &mut SandboxedChild) {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }

    /// End a sandbox whose child is being dropped without a stop: the task
    /// supervising it was dropped, as when the async runtime it ran on stops
    /// with its host.
    ///
    /// Synchronous, since it runs in a drop, and it may not leave anything in
    /// the sandbox running: a sandbox never outlives the host that started
    /// it. It need not wait for the sandbox to be gone, only make sure it
    /// will be. The default kills the backend's process, which is enough for
    /// a backend whose process is the whole sandbox; the child's own drop
    /// kills it again and reaps it.
    fn abandon(&self, child: &mut SandboxedChild) {
        let _ = child.start_kill();
    }
}

/// What fell of one sandbox's covers: kept until something asks to be told, and
/// told it from then on.
#[cfg(target_os = "linux")]
#[derive(Default)]
pub(crate) struct Falls {
    kept: std::sync::Mutex<(Vec<covers::watch::Fell>, Option<covers::watch::Told>)>,
    ended: std::sync::OnceLock<String>,
    replaced: std::sync::Mutex<std::collections::BTreeSet<String>>,
}

#[cfg(target_os = "linux")]
impl std::fmt::Debug for Falls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Falls")
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
impl Falls {
    fn fell(&self, fell: covers::watch::Fell) {
        if let Some(why) = &fell.ended {
            let _ = self.ended.set(why.clone());
        }
        let read_only = (fell.covers.iter())
            .filter(|cover| cover.what == covers::watch::What::ReadOnly)
            .map(|cover| covers::told::place(&cover.path));
        self.replaced
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend(read_only);
        let mut kept = self
            .kept
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &kept.1 {
            Some(told) => told(fell),
            None => kept.0.push(fell),
        }
    }

    fn tell(&self, told: covers::watch::Told) {
        let mut kept = self
            .kept
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for fell in kept.0.drain(..) {
            told(fell);
        }
        kept.1 = Some(told);
    }

    fn ended(&self) -> Option<String> {
        self.ended.get().cloned()
    }
}

/// A sandbox's launched child, which ends its sandbox if it is dropped
/// unstopped.
///
/// The backend's child is spawned to be killed as it is dropped, but killing
/// the backend's own process is not always enough to end the sandbox: a
/// bubblewrap launcher killed while it is still building the sandbox leaves a
/// namespace whose init has not yet asked to die with it, and that init goes
/// on to run the command with nobody supervising it. A stop handles that
/// ([`SandboxBackend::stop`]); this does the same for a child that is dropped
/// instead, through [`SandboxBackend::abandon`]. Its fields are then dropped in
/// order: the launcher, killed and reaped, and then its cgroup, whose drop ends
/// whatever is still in it and removes it.
pub struct SandboxedChild {
    child: tokio::process::Child,
    #[cfg(target_os = "linux")]
    cgroup: Option<cgroup::SandboxCgroup>,
    /// Held until the process is gone.
    #[cfg(target_os = "linux")]
    _secrets: Option<secret_environment::SealedSecrets>,
    /// Its covers, watched until it is let go of, and what fell of them.
    #[cfg(target_os = "linux")]
    covers: Option<(covers::watch::Watching, std::sync::Arc<Falls>)>,
    /// The files bound over its masked paths, held until it is gone.
    _masks: Option<MaskFiles>,
    /// What it runs, as its person is told it.
    ran: String,
    backend: std::sync::Arc<dyn SandboxBackend>,
}

impl SandboxedChild {
    /// `spawned`, launched by `backend`.
    pub(crate) fn new(spawned: Spawned, backend: std::sync::Arc<dyn SandboxBackend>) -> Self {
        Self {
            child: spawned.child,
            #[cfg(target_os = "linux")]
            cgroup: spawned.cgroup,
            #[cfg(target_os = "linux")]
            _secrets: spawned.secrets,
            #[cfg(target_os = "linux")]
            covers: spawned.covers,
            _masks: None,
            ran: String::new(),
            backend,
        }
    }

    /// The same, running `ran`, as its person is told it.
    pub(crate) fn running(mut self, ran: String) -> Self {
        self.ran = ran;
        self
    }

    /// The same, holding `masks`, its sandbox's mask files, until it is
    /// gone.
    #[must_use]
    pub fn holding_masks(mut self, masks: Option<MaskFiles>) -> Self {
        self._masks = masks;
        self
    }

    /// The cgroup its sandbox was placed in, if its backend places one.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn cgroup(&self) -> Option<&cgroup::SandboxCgroup> {
        self.cgroup.as_ref()
    }

    /// Tell `told` of each fall of one of its covers from now on, and of those
    /// already.
    #[cfg(target_os = "linux")]
    pub fn telling(&self, told: covers::watch::Told) {
        if let Some((_, falls)) = &self.covers {
            falls.tell(told);
        }
    }

    /// What was replaced while it ran of what it may not write.
    #[must_use]
    pub(crate) fn replaced(&self) -> covers::told::Replaced {
        #[cfg(target_os = "linux")]
        if let Some((_, falls)) = &self.covers {
            let paths = falls
                .replaced
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            return covers::told::Replaced {
                paths: paths.clone(),
                command: self.ran.clone(),
            };
        }
        covers::told::Replaced::default()
    }

    /// Why its covers ended it, where they did: one could not be laid again.
    #[must_use]
    pub fn uncovered(&self) -> Option<String> {
        #[cfg(target_os = "linux")]
        if let Some((_, falls)) = &self.covers {
            return falls.ended();
        }
        None
    }

    /// What its cgroup counted, read once its processes have ended: nothing
    /// for a sandbox in no cgroup.
    #[must_use]
    pub fn events(&self) -> CgroupEvents {
        #[cfg(target_os = "linux")]
        if let Some(cgroup) = &self.cgroup {
            return cgroup.events();
        }
        CgroupEvents::default()
    }
}

impl std::fmt::Debug for SandboxedChild {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxedChild")
            .field("launcher_pid", &self.child.id())
            .field("backend", &self.backend.kind())
            .finish()
    }
}

impl std::ops::Deref for SandboxedChild {
    type Target = tokio::process::Child;

    fn deref(&self) -> &Self::Target {
        &self.child
    }
}

impl std::ops::DerefMut for SandboxedChild {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.child
    }
}

impl Drop for SandboxedChild {
    fn drop(&mut self) {
        // Exited and reaped, by a stop or on its own: nothing is left to end.
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            return;
        }
        let backend = std::sync::Arc::clone(&self.backend);
        backend.abandon(self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout() -> SystemLayout {
        SystemLayout {
            mounts: vec!["/usr".into()],
            links: vec![("/bin".into(), "usr/bin".into())],
            certificates: vec!["/etc/ssl/certs".into(), "/etc/ssl/cert.pem".into()],
        }
    }

    #[test]
    fn a_hidden_workspace_is_not_mounted_at_all() {
        let spec = derive_spec(WorkspaceAccess::Hidden, true, &layout());
        assert!(spec.mount_at(WORKSPACE_TARGET).is_none());
        assert!(
            spec.mount_at("/workspace/.git").is_none(),
            "no metadata without the workspace it belongs to"
        );
    }

    #[test]
    fn a_writable_workspace_covers_git_metadata_even_when_there_is_none() {
        // "always". Without it, a process could create `.git` and plant a hook
        // that runs on the host at the next git command.
        let spec = derive_spec(WorkspaceAccess::ReadWrite, false, &layout());
        assert_eq!(
            spec.mount_at("/workspace/.git").map(|m| m.access),
            Some(MountAccess::ReadOnly)
        );
        let read_only = derive_spec(WorkspaceAccess::ReadOnly, false, &layout());
        assert!(read_only.mount_at("/workspace/.git").is_none());
    }

    #[test]
    fn a_writable_workspace_covers_policy_configuration_read_only() {
        // The agent cannot write its own project's policy files, even where no
        // `.oath` exists yet.
        let spec = derive_spec(WorkspaceAccess::ReadWrite, false, &layout());
        assert_eq!(
            spec.mount_at("/workspace/.oath")
                .map(|m| (m.source, m.access)),
            Some((MountSource::PolicyConfiguration, MountAccess::ReadOnly))
        );
        let workspace_at = spec
            .mounts
            .iter()
            .position(|m| m.target == WORKSPACE_TARGET);
        let oath_at = spec
            .mounts
            .iter()
            .position(|m| m.target == "/workspace/.oath");
        assert!(oath_at > workspace_at, "mounted after, so it lies over it");
        let read_only = derive_spec(WorkspaceAccess::ReadOnly, true, &layout());
        assert!(read_only.mount_at("/workspace/.oath").is_none());
    }

    #[test]
    fn git_metadata_is_read_only_over_a_writable_workspace() {
        let spec = derive_spec(WorkspaceAccess::ReadWrite, true, &layout());
        assert_eq!(
            spec.mount_at(WORKSPACE_TARGET).unwrap().access,
            MountAccess::ReadWrite
        );
        let git = spec.mount_at("/workspace/.git").unwrap();
        assert_eq!(git.access, MountAccess::ReadOnly);
        let workspace_at = spec
            .mounts
            .iter()
            .position(|m| m.target == WORKSPACE_TARGET);
        let git_at = spec
            .mounts
            .iter()
            .position(|m| m.target == "/workspace/.git");
        assert!(git_at > workspace_at, "mounted after, so it lies over it");
    }

    #[test]
    fn the_network_is_off_and_the_environment_names_three_variables() {
        // No parameter can change either.
        for access in [
            WorkspaceAccess::Hidden,
            WorkspaceAccess::ReadOnly,
            WorkspaceAccess::ReadWrite,
        ] {
            let spec = derive_spec(access, false, &layout());
            assert_eq!(spec.network, NetworkPolicy::Off);
            assert_eq!(spec.environment, ["PATH", "LANG", "HOME"]);
        }
    }

    #[test]
    fn the_environment_is_made_of_constants() {
        // Rebuilt, never passed through. The values are fixed text, so no host
        // value can be among them however the host was started.
        assert_eq!(
            ENVIRONMENT,
            &[
                ("PATH", "/usr/local/bin:/usr/bin:/bin"),
                ("LANG", "C.UTF-8"),
                ("HOME", "/home/agent"),
            ]
        );
    }

    #[test]
    fn only_host_system_mounts_carry_a_host_path() {
        // A spec names no private path.
        let spec = derive_spec(WorkspaceAccess::ReadWrite, true, &layout());
        for mount in &spec.mounts {
            assert_eq!(
                mount.host_path.is_some(),
                mount.source == MountSource::HostSystem,
                "{mount:?}"
            );
            if mount.source == MountSource::HostSystem {
                assert_eq!(mount.access, MountAccess::ReadOnly);
            }
        }
    }

    // A project's server's program file bound through the workspace lies
    // over the workspace and beneath every mask, so a mask over the same place
    // still covers it; any other extension mount still lies over the rest.
    #[test]
    fn an_extension_file_within_the_workspace_lies_beneath_its_masks() {
        let root = tempfile::tempdir().unwrap();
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
        let spec = with_extensions(
            with_masked(
                derive_spec(WorkspaceAccess::ReadOnly, false, &layout()),
                &launch,
            ),
            &[
                ExtensionMount::package("/workspace/pipe", "/copies/file-0"),
                ExtensionMount::package("/srv/server", "/srv/server"),
            ],
        );
        let at = |source: MountSource, target: &str| {
            spec.mounts
                .iter()
                .position(|m| m.source == source && m.target == target)
                .unwrap()
        };
        let copy = at(MountSource::ExtensionPackage, "/workspace/pipe");
        assert!(copy > at(MountSource::Workspace, WORKSPACE_TARGET));
        assert!(copy < at(MountSource::ChannelMask, "/workspace/pipe"));
        assert_eq!(
            spec.mounts.last().unwrap().target,
            "/srv/server",
            "laid over the rest"
        );
    }

    #[test]
    fn an_extension_mount_is_read_only_and_names_no_host_path() {
        // Whatever is asked, an extension's directory is read-only, and where
        // it is on the host is a binding, not the spec's.
        let mounts = [
            ExtensionMount::package("/srv/server", "/srv/server"),
            ExtensionMount::environment("/opt/oath/skill-env", "/data/env/abc"),
        ];
        let spec = with_extensions(
            derive_spec(WorkspaceAccess::ReadWrite, false, &layout()),
            &mounts,
        );
        let package = spec.mount_at("/srv/server").unwrap();
        assert_eq!(
            (package.source, package.access, package.host_path.as_deref()),
            (MountSource::ExtensionPackage, MountAccess::ReadOnly, None)
        );
        let environment = spec.mount_at("/opt/oath/skill-env").unwrap();
        assert_eq!(environment.source, MountSource::ExtensionEnvironment);
        assert_eq!(
            spec.mounts.last().unwrap().target,
            "/opt/oath/skill-env",
            "laid over the rest"
        );
        assert_eq!(
            extension_bindings(&mounts).get("/opt/oath/skill-env"),
            Some(&PathBuf::from("/data/env/abc"))
        );
        assert_eq!(spec.network, NetworkPolicy::Off);
    }

    #[test]
    fn a_sandbox_ended_at_its_memory_bound_is_failed_and_a_refused_task_is_recorded_on_any_end() {
        // MEMORY only on FAILED, TASKS whatever the status, and a stop the
        // supervisor made stays CANCELLED.
        let memory = CgroupEvents {
            oom_kills: 1,
            tasks_refused: 0,
        };
        let tasks = CgroupEvents {
            oom_kills: 0,
            tasks_refused: 3,
        };
        let both = CgroupEvents {
            oom_kills: 2,
            tasks_refused: 3,
        };
        for (status, code) in [
            (ProcessStatus::Exited, Some(137)),
            (ProcessStatus::Failed, None),
        ] {
            assert_eq!(
                memory.settle(status, code),
                (ProcessStatus::Failed, None, Some(LimitReached::Memory))
            );
            assert_eq!(
                both.settle(status, code),
                (ProcessStatus::Failed, None, Some(LimitReached::Memory))
            );
        }
        assert_eq!(
            memory.settle(ProcessStatus::Cancelled, None),
            (ProcessStatus::Cancelled, None, None)
        );
        assert_eq!(
            both.settle(ProcessStatus::Cancelled, None),
            (ProcessStatus::Cancelled, None, Some(LimitReached::Tasks))
        );
        assert_eq!(
            tasks.settle(ProcessStatus::Exited, Some(0)),
            (ProcessStatus::Exited, Some(0), Some(LimitReached::Tasks))
        );
        assert_eq!(
            CgroupEvents::default().settle(ProcessStatus::Exited, Some(4)),
            (ProcessStatus::Exited, Some(4), None)
        );
    }

    #[test]
    fn a_sandboxs_memory_bound_is_at_most_8_gib_and_half_the_host_in_whole_mebibytes() {
        // Provisional: room for a build, the host keeping its own; whole
        // mebibytes, so the spec names what the kernel holds.
        let bound = memory_max_bytes();
        assert!(bound > 0 && bound <= MEMORY_MAX_CEILING);
        assert_eq!(bound % (1 << 20), 0);
        assert_eq!(limits().memory_max_bytes, Some(bound));
        assert_eq!(
            derive_spec(WorkspaceAccess::Hidden, false, &layout()).limits,
            limits()
        );
    }

    #[test]
    fn a_layout_is_read_from_the_filesystem_it_describes() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("usr/bin")).unwrap();
        std::fs::create_dir_all(root.path().join("lib64")).unwrap();
        std::fs::create_dir_all(root.path().join("etc")).unwrap();
        std::fs::write(root.path().join("etc/ld.so.cache"), b"").unwrap();
        std::fs::write(root.path().join("etc/passwd"), b"root:x:0:0").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("usr/bin", root.path().join("bin")).unwrap();

        let layout = SystemLayout::discover_under(root.path());
        assert!(layout.mounts.contains(&"/usr".to_owned()));
        assert!(
            layout.mounts.contains(&"/lib64".to_owned()),
            "a real directory is bound"
        );
        assert!(layout.mounts.contains(&"/etc/ld.so.cache".to_owned()));
        assert!(
            !layout.mounts.iter().any(|m| m == "/etc/passwd"),
            "only the listed /etc files"
        );
        #[cfg(unix)]
        assert_eq!(
            layout.links,
            vec![("/bin".to_owned(), "usr/bin".to_owned())]
        );
    }
}
