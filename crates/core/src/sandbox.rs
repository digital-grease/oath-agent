//! The OS confinement a registered process runs inside.
//!
//! Authority is enforced on two planes: the capability broker for typed
//! operations, and an OS sandbox for arbitrary code. This module is the durable
//! record of the second one. It says what a sandbox was asked to enforce, so
//! "what confined this process" is answerable from the store rather than from a
//! backend's memory.
//!
//! Nothing here enforces anything. The backends live in `oath-execution`, since
//! `core` must not depend on a sandbox backend.

use serde::{Deserialize, Serialize};

use crate::artifact::ContentDigest;
use crate::egress::NetworkDestination;
use crate::ids::{CredentialBindingId, PluginInstanceId, SandboxId, TaskId, WorkspaceId};
use crate::time::Timestamp;

/// The mechanism that enforced a sandbox.
///
/// An open list with one member in this build. Another backend is a new member,
/// added with the code that enforces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum SandboxBackendKind {
    /// Linux namespaces through bubblewrap.
    Bubblewrap,
}

/// Where a sandbox is in its life. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SandboxStatus {
    /// Confining a running process.
    Active,
    /// Its process has ended, and so has it.
    Ended,
}

/// What a mount exposes inside the sandbox. Closed.
///
/// Symbolic rather than a host path, so a spec names no private location: the
/// workspace is `Workspace` wherever it lives on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MountSource {
    /// The workspace view the process runs against.
    Workspace,
    /// The workspace's `.git`, which is always read-only.
    GitMetadata,
    /// The workspace's `.oath`, its project's policy files, which is always
    /// read-only.
    PolicyConfiguration,
    /// The managed Python runtime a kernel runs, always read-only at
    /// `/opt/oath/python`. Symbolic, like the workspace: where the runtime is
    /// on the host is not recorded.
    PythonRuntime,
    /// An extension's own files, always read-only: a local MCP server's
    /// install directory, an executable skill's package, or an active
    /// declarative skill's directory; and a copy of each file of a trusted
    /// project's local server's program, as its launch's check digested it,
    /// bound over the file's place.
    ExtensionPackage,
    /// An executable skill's environment, always read-only.
    ExtensionEnvironment,
    /// What another vendor's agent program is started with, always read-only
    /// at `/run/oath/program`: a copy of its own sign-in, its settings and its
    /// task, and the step that lays them in its private home. The one mount
    /// that carries a sign-in, and that program's alone. Symbolic: where the
    /// copy is on the host is not recorded, nor what it holds.
    ProgramStart,
    /// Where another vendor's agent program keeps its conversation, writable,
    /// at the one folder of its private home it keeps them in: the one thing
    /// of its home that outlives it, for its own task to be taken up again.
    /// Symbolic: where the folder is on the host is not recorded.
    ProgramConversation,
    /// The packages a person added for the folder a kernel works in,
    /// always read-only at `/opt/oath/kernel-env`. Symbolic, like the runtime:
    /// where the environment is on the host is not recorded.
    KernelEnvironment,
    /// A path that must not be changed, bound read-only over a writable
    /// workspace: a nested repository's `.git`, a nested `.oath`, or a path
    /// a policy file classifies as protected. Its target names the path inside
    /// the sandbox; no host path is recorded.
    ProtectedPath,
    /// The certificate roots a process with network trusts, always
    /// read-only: the host's system bundle, and with it the host's own
    /// authority for a process holding a stand-in. Symbolic: where the bundle
    /// is on the host is not recorded.
    CertificateBundle,
    /// The Unix socket of the process's egress gateway, which the forwarder
    /// inside relays. Symbolic: the socket's path in the host's runtime
    /// directory is not recorded.
    EgressSocket,
    /// The installed `oath` binary, always read-only, for the forwarder it
    /// starts inside the sandbox and, each at a place of its own, for the step
    /// that applies Landlock's restriction on named sockets before the command
    /// and for what an agent program starts to reach the host's tools.
    /// Symbolic, like the Python runtime.
    HostBinary,
    /// An empty read-only file bound over a secret path a process holds no
    /// standing `workspace.secret_path_read` for, so it reads nothing there.
    /// Its target names the path inside the sandbox; no host path and no
    /// content is recorded.
    SecretPath,
    /// A copy of a `.git/config` that holds a credential with the
    /// credential removed, which the host writes into the process's private
    /// runtime directory and binds read-only over the original, so `git`
    /// keeps the remote's address without its password. Symbolic: where the
    /// copy is on the host is not recorded, nor what it holds.
    SecretRedacted,
    /// An empty read-only file bound over a Unix socket or a FIFO found in
    /// a mounted workspace at launch, so a process can neither connect to
    /// nor open a channel to a program outside its sandbox. Its target names
    /// the path inside the sandbox; no host path is recorded. Placed over git's
    /// own sockets inside a `.git` too.
    ChannelMask,
    /// What the sandbox's covers are made of, always read-only at
    /// `/run/oath/covers`: an empty file, an empty folder, each copy without
    /// its credential, and again each file of an extension's shown over a path
    /// of a folder. A cover is a mount over one path of a folder the sandbox is
    /// shown, and the kernel takes one off when that path is replaced from
    /// outside; the host then lays it again from here. In every sandbox that
    /// has a cover, and only there. Symbolic: where the folder is on the host
    /// is not recorded.
    Covers,
    /// A toolchain folder a person declared in their own or the system's
    /// `config.toml`, such as `~/.rustup`, always read-only. Its target is the
    /// declared form's place inside, `~/` mapped to the sandbox's home, so the
    /// spec records the declared form and never the expanded host path. Placed
    /// in every sandbox that runs a command or a kernel; a spec naming one the
    /// host binds none for is refused.
    Toolchain,
    /// The person's build cache, the one writable mount outside a workspace,
    /// at a place under the sandbox's home and never at or under a workspace
    /// mount. Symbolic: where the cache is on the host is not recorded. Placed
    /// at `/home/agent/.cache/oath-build`; a spec naming one the host binds
    /// none for is refused.
    BuildCache,
    /// A file the command of a server a person's editor passed names, always read-only, at its own place,
    /// where its person lets it read: whatever it holds, since they named it. Symbolic, as a toolchain's
    /// folder is.
    NamedFile,
    /// The home of a server a person's editor passed, writable, in place of the private one every other
    /// process has: a folder of its own, kept between its runs and shown to nothing else. Symbolic: where
    /// the folder is on the host is not recorded.
    ServerHome,
    /// A host system path, such as `/usr`. The only source with a host path.
    HostSystem,
    /// A private, empty, writable filesystem that ends with the sandbox.
    PrivateTmpfs,
    /// The folder one delegated worker's commands share, writable, at `/tmp`:
    /// kept as long as the worker's view is and shown to nobody else's
    /// sandbox. Symbolic: where the folder is on the host is not recorded.
    WorkerTmp,
    /// The folder a browser and its host pass files by, writable, at `/run/oath/files`: what
    /// its pages give, and what its agent gives them. One browser's alone, and gone with it.
    /// Symbolic: where the folder is on the host is not recorded.
    BrowserFiles,
    /// A recording or a video that is looked at, held open by the host, always read-only
    /// at the one place its reader finds a file, and in that reader's sandbox alone.
    /// Symbolic: where the file is on the host is not recorded.
    LookedAt,
    /// The Unix socket of the host's server of tools for one task given to an
    /// agent program, always read-only at `/run/oath/tools.sock` and in that
    /// program's sandbox alone. Symbolic, like the gateway's.
    ToolsSocket,
    /// The sandbox's own `/proc`, for its own PID namespace.
    Proc,
    /// Minimal pseudo-devices.
    Dev,
    /// The names a sandbox resolves by itself, always read-only at
    /// `/etc/hosts`: `localhost` and its own, a constant of the host's and
    /// never the system's file, which names what is on the person's network.
    LocalNames,
}

/// Whether a mount may be written. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MountAccess {
    /// Readable, not writable.
    ReadOnly,
    /// Readable and writable.
    ReadWrite,
}

/// One mount in a sandbox's filesystem view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SandboxMount {
    /// The absolute path inside the sandbox.
    pub target: String,
    /// What is mounted there.
    pub source: MountSource,
    /// The host path, set only for [`MountSource::HostSystem`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_path: Option<String>,
    /// Whether it may be written.
    pub access: MountAccess,
}

/// A sandbox's network policy. Closed.
///
/// Raw network is off by default. Under `GATEWAY` the sandbox keeps a network
/// namespace of its own with loopback alone, and reaches the destinations
/// named, and nothing else, through the host's egress gateway.
///
/// Serialized externally tagged, so `OFF` stays the bare string a spec recorded
/// before the gateway existed holds, and a gateway policy is
/// `{"GATEWAY":{"destinations":[...]}}`; the spec digest covers the
/// destinations.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NetworkPolicy {
    /// No network at all: a fresh network namespace with nothing in it.
    Off,
    /// Loopback alone inside, and the named destinations through the
    /// host's egress gateway.
    Gateway {
        /// Where the process may connect, each covered by a
        /// `network.connect` the process holds.
        destinations: Vec<NetworkDestination>,
        /// Where on its person's own network it may, each covered by a
        /// `network.lan` it holds: names, and the addresses they were at when
        /// it was asked for. At least one of the two lists names something.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        local_network: Vec<NetworkDestination>,
    },
}

/// Which pages a browser the host runs is for. Closed.
///
/// A worker may have one of each, apart: a page of the web never speaks to what
/// its agent serves, and a page the agent wrote sends nothing out unasked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BrowserPages {
    /// Its agent's own: what it serves on the loopback its processes share, and
    /// files of its project.
    Own,
    /// The web's, at the sites its person said yes to.
    Web,
    /// Those of the machines of its person's own network they said yes to, apart from the web's,
    /// so that no page of the web reaches one.
    Near,
    /// Those of one site its person signed in to for it.
    SignedIn,
}

/// Which syscall filter a sandbox asks for, by name. Closed.
///
/// Another arrives with the program that defines it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SyscallFilterName {
    /// The default filter: the host's own architecture only, and the calls a
    /// sandboxed process has no use for denied.
    Default,
    /// The default with what a browser confines each page by given back: a user,
    /// a process and a network namespace of its own making.
    Browser,
}

/// A syscall filter, named with its version.
///
/// A name and a version, never the program: the program is the execution
/// crate's, built from them (`oath_execution::sandbox::syscall_filter`), so a
/// spec says which filter was asked for without carrying bytes a reader would
/// have to disassemble. A version is a change to what the filter denies; two
/// specs that name the same version ask for the same program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SyscallFilter {
    /// Which filter.
    pub name: SyscallFilterName,
    /// Which version of it.
    pub version: u32,
}

/// The resource limits a sandbox applies.
///
/// The first four are rlimits, applied inside. The last four are the sandbox's
/// cgroup's, each optional: absent from a spec recorded before sandboxes had a
/// cgroup, and left out of the serialization when absent, so such a spec reads
/// back with its own digest. The host fills them with the values it applies, so
/// a spec never names a limit nothing enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ResourceLimits {
    /// Processes and threads, counted inside the sandbox's user namespace.
    pub max_processes: u64,
    /// Open file descriptors per process.
    pub max_open_files: u64,
    /// The largest file a process may write.
    pub max_file_size_bytes: u64,
    /// The largest core dump. Zero disables them.
    pub core_dump_bytes: u64,
    /// The cgroup's `memory.max`: the most memory the sandbox's processes,
    /// and its private tmpfs's pages, may hold together.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_max_bytes: Option<u64>,
    /// The cgroup's `memory.swap.max`: the most swap they may use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_swap_max_bytes: Option<u64>,
    /// The cgroup's `pids.max`: the most tasks, processes and threads,
    /// the kernel counts in the sandbox, whatever their user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tasks_max: Option<u64>,
    /// The cgroup's `cpu.weight`, 1 to 10000, 100 being the kernel's
    /// default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_weight: Option<u64>,
}

/// Whether a sandbox's processes are refused a connection to a named Unix
/// socket in the workspace's tree that appears after launch, by Landlock's
/// restriction, or the running kernel cannot refuse it. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LandlockRestriction {
    /// The restriction is applied over the workspace's tree for every
    /// process, a socket the sandbox itself made allowed.
    Applied,
    /// The running kernel offers no such restriction, as the host's start
    /// found: a socket a program outside the sandbox makes in the folder
    /// after launch is reachable until the process ends, the residual, and the
    /// host says so. A host that names no step to apply it with on a kernel
    /// that offers it names neither.
    Unavailable,
}

/// What a secret reference puts in a process's environment. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SecretForm {
    /// A stand-in, a token bound to the process and the binding that only
    /// the process's egress gateway can swap for the credential, at the
    /// binding's declared destinations alone. The default, under
    /// `secrets.use`.
    StandIn,
    /// The credential's value itself, under `secrets.reveal`, for a binding
    /// declared for revealing, asked of the person for each process.
    Value,
}

/// One secret reference a process was given: which variable, which
/// binding, and in which form.
///
/// Never a value and never a stand-in: a spec names what a process was
/// given, not what it holds.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SecretReference {
    /// The environment variable it is put in.
    pub variable: String,
    /// The `process:<name>` binding it refers.
    pub binding_id: CredentialBindingId,
    /// What the variable holds.
    pub form: SecretForm,
}

/// Whether `value` is what an absent one reads as, which a record leaves out.
fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

/// What a person gave a server of their editor's, as its sandbox's spec records it: the variables by
/// name, and what they let it reach. What a variable holds is recorded nowhere.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct GivenToServer {
    /// Its variables, by name, in the order given.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub variables: Vec<String>,
    /// Which of its arguments are given it apart, each by its place among them: one that holds a
    /// credential, which its command is recorded without.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<u32>,
    /// What it may reach, through its own way out.
    #[serde(default, skip_serializing_if = "is_default")]
    pub network: crate::egress::OpenNetwork,
}

/// What a sandbox was asked to enforce.
///
/// Derived from grants and workspace by the supervisor, never from anything
/// the workspace or the model supplied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SandboxSpec {
    /// The filesystem view, in the order it is assembled.
    pub mounts: Vec<SandboxMount>,
    /// The network policy.
    pub network: NetworkPolicy,
    /// The resource limits.
    pub limits: ResourceLimits,
    /// The environment's variable names. Values are never recorded.
    pub environment: Vec<String>,
    /// The syscall filter the sandbox is asked to apply.
    ///
    /// A spec built in this build names `DEFAULT` at version 1. The
    /// filter's program is built and checked before every launch, and a
    /// spec naming no filter, or one this host cannot build, is refused; the
    /// program reaches bubblewrap through the trampoline, which applies it to
    /// the command and everything it starts. What was applied to a process is
    /// its own record's, [`crate::process::Process::applied_syscall_filter`]:
    /// a spec recorded between the filter's record and its delivery names a
    /// filter its process did not run.
    ///
    /// Absent from a spec recorded before filters were named, whose process
    /// ran with no filter. Left out of the serialization when absent, so such a
    /// spec reads back with none and its recorded digest is still the digest of
    /// the spec read back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syscall_filter: Option<SyscallFilter>,
    /// The secret references the process was given, in the order requested.
    /// Their variables are not repeated in [`Self::environment`], which names
    /// what the backend sets.
    ///
    /// Empty for every spec recorded before secret references existed, and for
    /// a process that names no reference. Left out of the serialization when
    /// empty, so such a spec reads back with its own digest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SecretReference>,
    /// What its person gave it, where its process is a server their editor passed. Its variables are
    /// not repeated in [`Self::environment`].
    ///
    /// Absent from every other spec, and left out of the serialization then, so
    /// such a spec reads back with its own digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub given: Option<GivenToServer>,
    /// Whether the sandbox's processes are refused a connection to a named
    /// socket that appears in the folder after launch, or the kernel cannot
    /// refuse one.
    ///
    /// Absent from every spec recorded before this field existed, and left out
    /// of the serialization when absent, so such a spec reads back with its own
    /// digest. The host names it from its start's probe of the kernel:
    /// `APPLIED` where a step inside the sandbox applied the restriction before
    /// the command, and `UNAVAILABLE` where the kernel offers none; absent
    /// where the kernel offers it but the host names no step, as a library's
    /// tests do, so a spec never says what was not done.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landlock: Option<LandlockRestriction>,
    /// The `PATH` entries a person declared for their toolchain, as they
    /// appear inside the sandbox, in the order given: `PATH` is these and
    /// then the backend's constant. Each lies inside one of the spec's
    /// `TOOLCHAIN` mounts; a value of the person's configuration, never of the
    /// host's environment.
    ///
    /// Empty for every spec recorded before toolchains could be declared and
    /// for one whose person declared none, whose `PATH` is exactly the
    /// constant; left out of the serialization when empty, so such a spec reads
    /// back with its own digest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<String>,
    /// Whether its loopback is one shared with the other commands of the same
    /// delegated worker, so that one reaches a server another started, and
    /// with nothing else. Otherwise it is the sandbox's own.
    ///
    /// False for every spec recorded before one could be shared, and left out
    /// of the serialization when false, so such a spec reads back with its own
    /// digest.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shared_loopback: bool,
    /// Which pages it is for, where its process is a browser the host runs. Such
    /// a sandbox may name no destination yet: its gateway is told of each site as
    /// its worker's person says yes to it.
    ///
    /// Absent from every other spec, and left out of the serialization then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser: Option<BrowserPages>,
}

impl SandboxSpec {
    /// The mount at `target`, if there is one.
    #[must_use]
    pub fn mount_at(&self, target: &str) -> Option<&SandboxMount> {
        self.mounts.iter().find(|m| m.target == target)
    }

    /// The canonical serialization a spec digest is computed over.
    ///
    /// Field order is the declaration order and every collection is a `Vec` in
    /// assembly order, so the same spec always serializes to the same bytes.
    ///
    /// # Panics
    ///
    /// Never: every field is a string, an integer, an enum or a list of
    /// them, which `serde_json` always serializes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("a sandbox spec always serializes")
    }
}

/// The OS confinement one registered process runs inside.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Sandbox {
    /// Stable identity.
    pub id: SandboxId,
    /// The mechanism that enforced it.
    pub backend: SandboxBackendKind,
    /// The workspace view it exposes, for an agent's sandbox.
    pub workspace_id: Option<WorkspaceId>,
    /// The task it was prepared for, for an agent's sandbox.
    pub task_id: Option<TaskId>,
    /// The run of a runtime plugin it was prepared for, with no workspace
    /// and no task: present exactly when those two are absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_instance_id: Option<PluginInstanceId>,
    /// A digest of [`SandboxSpec::canonical_bytes`].
    pub spec_digest: ContentDigest,
    /// What it was asked to enforce.
    pub spec: SandboxSpec,
    /// Where it is in its life.
    pub status: SandboxStatus,
    /// When it was prepared.
    pub created_at: Timestamp,
    /// When it ended.
    pub ended_at: Option<Timestamp>,
}

impl Sandbox {
    /// Refuse a record whose owner is not exactly one of an agent's task and
    /// workspace or a plugin's run.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::DomainError::Malformed`] naming the rule.
    pub fn validate(&self) -> Result<(), crate::error::DomainError> {
        let agents = self.task_id.is_some() && self.workspace_id.is_some();
        let nobody = self.task_id.is_none() && self.workspace_id.is_none();
        let plugin = self.plugin_instance_id.is_some();
        if (agents && !plugin) || (nobody && plugin) {
            return Ok(());
        }
        Err(crate::error::DomainError::Malformed {
            field: "sandbox.owner",
            reason: "a sandbox is a task's against a workspace, or a plugin's run's",
        })
    }
}

/// Why the host refused to launch a process. Closed.
///
/// A refusal to launch fails closed and registers no process. It is not a
/// kill: a process the supervisor ended is recorded by its terminal status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SandboxDenialReason {
    /// The backend is not installed or does not run.
    BackendUnavailable,
    /// The backend could not set up this sandbox.
    BackendFailed,
    /// A restriction the spec requires cannot be applied on this host.
    RestrictionUnavailable,
}

/// What made a path protected, as `workspace.protected_path.attempted`
/// records it. Closed.
///
/// The fixed kinds and the classified: no path beyond a `.git`, a `.oath`, a
/// directory git would read as a repository without one and an editor's
/// settings, each at any depth, is protected unless a policy file says so.
/// Beside them, the secret class, a path protected from reading. And one more,
/// found only afterwards: a directory whose contents the walk cannot judge,
/// set aside whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProtectedPathKind {
    /// A `.git` at any depth: a directory, a git file or a link. Also a
    /// directory git would read as a repository with no `.git` (a `HEAD` beside
    /// `objects` and `refs`, or beside `commondir`), set aside whole, and the
    /// root's `HEAD` when a process makes the root one.
    Git,
    /// A `.oath` at any depth: the root's holds its project's policy files,
    /// and a nested one would be read as the policy of a session opened on
    /// its folder.
    PolicyConfiguration,
    /// A `.vscode`, `.zed` or `.idea` directory at any depth, the three named,
    /// and, as a judgment open to correction, a `*.code-workspace` file and a
    /// `.devcontainer` directory: an editor's settings, which run on the host
    /// when the person opens the folder. A fourth fixed kind, treated as a
    /// classified path is. Recorded by the walk that sets one aside.
    EditorConfiguration,
    /// A file the person's or the system's oath configuration is a link to,
    /// or a link on the way to it, wherever it is kept: no agent's to write,
    /// whatever it is granted.
    PersonConfiguration,
    /// A path a policy file's `protected_paths` names.
    Classified,
    /// A path a secret glob names, read only with a person's answer
    /// (`workspace.secret_path_read`), and never carried by a copy, a view
    /// or a change set.
    Secret,
    /// A directory the host's user owns whose contents the walk afterwards
    /// cannot judge, so it is set aside whole: one a process made
    /// unreadable and whose owner's read and search could not be given
    /// back, one the walk could not open, or one deeper than the walk
    /// enters (**Provisional**). Never found at launch, which refuses such a
    /// directory.
    Unreadable,
}

/// What one of a sandbox's covers is for, as `sandbox.cover.changed` records it.
/// Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CoverKind {
    /// It hides a secret file or folder.
    Secret,
    /// It shows a repository's settings without the credential in them.
    Credential,
    /// It holds read-only what no process may change.
    ReadOnly,
    /// It keeps a socket or a FIFO of a program outside out of reach.
    Channel,
    /// It shows a program as it was approved, in place of the file there.
    Program,
}

/// What became of a path one of a sandbox's covers lies over, or would have, as
/// `sandbox.cover.changed` records it. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CoverOutcome {
    /// What was there was replaced, which took the cover off, and it was laid
    /// again.
    LaidAgain,
    /// A secret came where there was none, somewhere the process cannot write,
    /// and was hidden from it.
    Hidden,
    /// A secret came where there was none, somewhere the process can write, so
    /// that it may be the process's own: it is left readable to it.
    LeftReadable,
    /// The sandbox was ended, since a cover could not be laid again or what it
    /// had kept out may have been taken in.
    Ended,
    /// What was there was replaced, and what came is there no longer: the
    /// process may have read it, or taken it to where it can.
    NoLongerThere,
    /// Each is hidden again, and the process may still have open what it opened
    /// before that.
    MayBeOpen,
    /// The process has ended, and what was put there while it ran was set
    /// aside: whether its person or the process did, the host cannot tell.
    SetAside,
}

/// What the host did with a protected path a process created, as
/// `workspace.protected_path.attempted` records it. Closed.
///
/// Never a deletion: the host moves it aside and keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QuarantineOutcome {
    /// Moved into the host's data directory, under the process that made
    /// it.
    Moved,
    /// Renamed in its own directory to a name nothing treats as protected,
    /// ending in random digits and made without replacing anything, since
    /// it could not be moved into the data directory: another filesystem,
    /// or a host that keeps none (**Provisional**).
    RenamedInPlace,
    /// Left where it was: a directory on the way changed under the walk,
    /// the host was refused the rename, or no fresh name could be made.
    /// Recorded and told, so a person can deal with it, and the walk is
    /// incomplete, so a later one tries again.
    LeftInPlace,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> SandboxSpec {
        SandboxSpec {
            given: None,
            shared_loopback: false,
            mounts: vec![SandboxMount {
                target: "/workspace".into(),
                source: MountSource::Workspace,
                host_path: None,
                access: MountAccess::ReadOnly,
            }],
            network: NetworkPolicy::Off,
            limits: ResourceLimits {
                max_processes: 1,
                max_open_files: 2,
                max_file_size_bytes: 3,
                core_dump_bytes: 0,
                memory_max_bytes: None,
                memory_swap_max_bytes: None,
                tasks_max: None,
                cpu_weight: None,
            },
            environment: vec!["PATH".into()],
            syscall_filter: Some(SyscallFilter {
                name: SyscallFilterName::Default,
                version: 1,
            }),
            secrets: Vec::new(),
            landlock: None,
            path: Vec::new(),
            browser: None,
        }
    }

    /// A spec naming every record: the cgroup's limits, a gateway with two
    /// destinations, a secret reference of each form, and the new mount
    /// sources.
    fn completed() -> SandboxSpec {
        let mut spec = spec();
        spec.limits.memory_max_bytes = Some(8 << 30);
        spec.limits.memory_swap_max_bytes = Some(0);
        spec.limits.tasks_max = Some(512);
        spec.limits.cpu_weight = Some(50);
        spec.network = NetworkPolicy::Gateway {
            destinations: vec![
                "crates.io:443".parse().unwrap(),
                "*.github.com:443".parse().unwrap(),
            ],
            local_network: Vec::new(),
        };
        let binding: CredentialBindingId = "credential_00000000-0000-4000-8000-000000000001"
            .parse()
            .unwrap();
        spec.secrets = vec![
            SecretReference {
                variable: "GITHUB_TOKEN".into(),
                binding_id: binding,
                form: SecretForm::StandIn,
            },
            SecretReference {
                variable: "SIGNING_KEY".into(),
                binding_id: binding,
                form: SecretForm::Value,
            },
        ];
        for (target, source) in [
            ("/workspace/sub/.git", MountSource::ProtectedPath),
            (
                "/etc/ssl/certs/ca-certificates.crt",
                MountSource::CertificateBundle,
            ),
            ("/run/oath/egress.sock", MountSource::EgressSocket),
            ("/opt/oath/bin/oath", MountSource::HostBinary),
        ] {
            spec.mounts.push(SandboxMount {
                target: target.into(),
                source,
                host_path: None,
                access: MountAccess::ReadOnly,
            });
        }
        spec
    }

    #[test]
    fn the_same_spec_always_serializes_to_the_same_bytes() {
        // Two sandboxes with the same confinement have the same digest, which
        // needs the serialization to be a function of the spec.
        assert_eq!(spec().canonical_bytes(), spec().canonical_bytes());
        let mut other = spec();
        other.mounts[0].access = MountAccess::ReadWrite;
        assert_ne!(spec().canonical_bytes(), other.canonical_bytes());
    }

    #[test]
    fn the_spec_digest_covers_the_syscall_filter_its_name_and_its_version() {
        // Two specs asking for different filters are different confinements, so
        // they serialize differently.
        let named = spec().canonical_bytes();
        let mut later = spec();
        later.syscall_filter = Some(SyscallFilter {
            name: SyscallFilterName::Default,
            version: 2,
        });
        assert_ne!(named, later.canonical_bytes());
        let mut none = spec();
        none.syscall_filter = None;
        assert_ne!(named, none.canonical_bytes());
        let text = String::from_utf8(named).unwrap();
        assert!(
            text.ends_with(r#""syscall_filter":{"name":"DEFAULT","version":1}}"#),
            "{text}"
        );
    }

    #[test]
    fn a_spec_recorded_before_the_filter_was_named_reads_back_with_its_own_digest() {
        // A spec recorded before the filter was named has no `syscall_filter`.
        // It reads back with none, which is what its process ran with, and
        // serializes to the bytes it was recorded as, so the digest recorded
        // beside it is still its spec's digest.
        let recorded = concat!(
            r#"{"mounts":[{"target":"/workspace","source":"WORKSPACE","access":"READ_ONLY"}],"#,
            r#""network":"OFF","#,
            r#""limits":{"max_processes":1,"max_open_files":2,"max_file_size_bytes":3,"core_dump_bytes":0},"#,
            r#""environment":["PATH"]}"#
        );
        let read: SandboxSpec = serde_json::from_str(recorded).unwrap();
        assert_eq!(read.syscall_filter, None);
        assert_eq!(read.canonical_bytes(), recorded.as_bytes());
        let mut expected = spec();
        expected.syscall_filter = None;
        assert_eq!(read, expected);
    }

    #[test]
    fn a_spec_recorded_before_limits_secrets_and_a_gateway_reads_back_with_its_own_digest() {
        // The cgroup's limits, the secret references and the gateway are
        // optional, absent from a spec recorded before them, and left out of
        // the serialization when absent, so such a spec, filter and all, reads
        // back unchanged and serializes to the bytes it was recorded as: no
        // recorded digest changes.
        let recorded = concat!(
            r#"{"mounts":[{"target":"/workspace","source":"WORKSPACE","access":"READ_ONLY"}],"#,
            r#""network":"OFF","#,
            r#""limits":{"max_processes":1,"max_open_files":2,"max_file_size_bytes":3,"core_dump_bytes":0},"#,
            r#""environment":["PATH"],"#,
            r#""syscall_filter":{"name":"DEFAULT","version":1}}"#
        );
        let read: SandboxSpec = serde_json::from_str(recorded).unwrap();
        assert_eq!(read, spec());
        assert_eq!(read.canonical_bytes(), recorded.as_bytes());
        assert_eq!(read.limits.memory_max_bytes, None);
        assert!(read.secrets.is_empty());
        assert_eq!(read.network, NetworkPolicy::Off);
    }

    #[test]
    fn the_spec_digest_covers_landlock_and_the_mask_mount_sources_absent_before() {
        // `landlock` is absent from every spec recorded before it existed,
        // which keeps its bytes (the test above); named, it and each new mount
        // source are part of the confinement, in the record's own spelling.
        let base = completed();
        let mut applied = completed();
        applied.landlock = Some(LandlockRestriction::Applied);
        let mut unavailable = completed();
        unavailable.landlock = Some(LandlockRestriction::Unavailable);
        let text = String::from_utf8(unavailable.canonical_bytes()).unwrap();
        assert!(text.ends_with(r#""landlock":"UNAVAILABLE"}"#), "{text}");
        assert!(
            !String::from_utf8(base.canonical_bytes())
                .unwrap()
                .contains("landlock")
        );
        assert_ne!(base.canonical_bytes(), applied.canonical_bytes());
        assert_ne!(applied.canonical_bytes(), unavailable.canonical_bytes());
        for (source, spelled) in [
            (MountSource::SecretPath, "SECRET_PATH"),
            (MountSource::SecretRedacted, "SECRET_REDACTED"),
            (MountSource::ChannelMask, "CHANNEL_MASK"),
        ] {
            let mut masked = completed();
            masked.mounts.push(SandboxMount {
                target: "/workspace/.env".into(),
                source,
                host_path: None,
                access: MountAccess::ReadOnly,
            });
            assert_ne!(base.canonical_bytes(), masked.canonical_bytes());
            let text = String::from_utf8(masked.canonical_bytes()).unwrap();
            assert!(text.contains(&format!(r#""source":"{spelled}""#)), "{text}");
            let read: SandboxSpec = serde_json::from_str(&text).unwrap();
            assert_eq!(read, masked);
        }
    }

    #[test]
    fn a_toolchain_and_the_build_cache_are_symbolic_mounts_the_digest_covers() {
        // Each is in the record's own spelling, part of the confinement, and
        // recorded by its place inside alone, never a host path.
        let base = completed();
        for (source, target, spelled) in [
            (MountSource::Toolchain, "/home/agent/.rustup", "TOOLCHAIN"),
            (
                MountSource::BuildCache,
                "/home/agent/.cache/oath-build",
                "BUILD_CACHE",
            ),
            (MountSource::Covers, "/run/oath/covers", "COVERS"),
        ] {
            let mut mounted = completed();
            mounted.mounts.push(SandboxMount {
                target: target.into(),
                source,
                host_path: None,
                access: MountAccess::ReadOnly,
            });
            assert_ne!(base.canonical_bytes(), mounted.canonical_bytes());
            let text = String::from_utf8(mounted.canonical_bytes()).unwrap();
            assert!(text.contains(&format!(r#""source":"{spelled}""#)), "{text}");
            assert!(!text.contains("/home/person"), "{text}");
            let read: SandboxSpec = serde_json::from_str(&text).unwrap();
            assert_eq!(read, mounted);
        }
    }

    #[test]
    fn a_toolchains_path_entries_are_recorded_and_a_spec_without_them_keeps_its_bytes() {
        // `PATH` is the person's entries and then the constant, its spec
        // recording the entries; a spec naming none serializes as before, so
        // one recorded before toolchain entries existed reads back with its
        // own digest.
        let base = completed();
        let text = String::from_utf8(base.canonical_bytes()).unwrap();
        assert!(!text.contains(r#""path""#), "{text}");
        let mut declared = completed();
        declared.path = vec!["/home/agent/.cargo/bin".into()];
        assert_ne!(base.canonical_bytes(), declared.canonical_bytes());
        let text = String::from_utf8(declared.canonical_bytes()).unwrap();
        assert!(
            text.ends_with(r#""path":["/home/agent/.cargo/bin"]}"#),
            "{text}"
        );
        let read: SandboxSpec = serde_json::from_str(&text).unwrap();
        assert_eq!(read, declared);
    }

    #[test]
    fn the_spec_digest_covers_cgroup_limits_destinations_secret_forms_and_mount_sources() {
        // Two sandboxes differing in a cgroup limit, a destination, a
        // reference's form or a mount's source are different confinements, so
        // they serialize differently.
        let base = completed();
        let text = String::from_utf8(base.canonical_bytes()).unwrap();
        assert!(text.contains(r#""network":{"GATEWAY":{"destinations":[{"kind":"HOST","host":"crates.io","port":443}"#), "{text}");
        assert!(text.contains(r#""memory_max_bytes":8589934592"#), "{text}");
        assert!(text.contains(r#""form":"STAND_IN""#), "{text}");
        let read: SandboxSpec = serde_json::from_slice(&base.canonical_bytes()).unwrap();
        assert_eq!(read, base);
        assert_eq!(read.canonical_bytes(), base.canonical_bytes());

        let mut variants = Vec::new();
        let mut limit = completed();
        limit.limits.memory_max_bytes = Some(4 << 30);
        variants.push(limit);
        let mut tasks = completed();
        tasks.limits.tasks_max = None;
        variants.push(tasks);
        let mut port = completed();
        port.network = NetworkPolicy::Gateway {
            destinations: vec![
                "crates.io:80".parse().unwrap(),
                "*.github.com:443".parse().unwrap(),
            ],
            local_network: Vec::new(),
        };
        variants.push(port);
        let mut off = completed();
        off.network = NetworkPolicy::Off;
        variants.push(off);
        let mut form = completed();
        form.secrets[0].form = SecretForm::Value;
        variants.push(form);
        let mut source = completed();
        let last = source.mounts.len() - 1;
        source.mounts[last].source = MountSource::HostSystem;
        variants.push(source);
        for variant in variants {
            assert_ne!(variant.canonical_bytes(), base.canonical_bytes());
        }
    }

    #[test]
    fn a_spec_never_records_a_secrets_value() {
        // A reference names its variable, its binding and its form, and nothing
        // a value could be put in.
        let text = String::from_utf8(completed().canonical_bytes()).unwrap();
        let reference = serde_json::to_value(&completed().secrets[0]).unwrap();
        let keys: Vec<&String> = reference.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["variable", "binding_id", "form"]);
        assert!(!text.contains("\"value\""), "{text}");
    }

    #[test]
    fn a_gateway_or_a_form_outside_the_vocabulary_does_not_decode() {
        // The network policy, a destination's kind and a reference's form are
        // closed, so a row naming another is corrupt.
        let mut value = serde_json::to_value(completed()).unwrap();
        value["network"] = "OPEN".into();
        assert!(serde_json::from_value::<SandboxSpec>(value).is_err());
        let mut value = serde_json::to_value(completed()).unwrap();
        value["secrets"][0]["form"] = "PLAINTEXT".into();
        assert!(serde_json::from_value::<SandboxSpec>(value).is_err());
        let mut value = serde_json::to_value(completed()).unwrap();
        value["mounts"][1]["source"] = "HOST_HOME".into();
        assert!(serde_json::from_value::<SandboxSpec>(value).is_err());
    }

    #[test]
    fn a_spec_naming_a_filter_outside_the_vocabulary_does_not_decode() {
        // The name is closed. A row naming another filter is a corrupt row, not
        // a sandbox asking for something unknown.
        let mut value = serde_json::to_value(spec()).unwrap();
        value["syscall_filter"]["name"] = "PERMISSIVE".into();
        assert!(serde_json::from_value::<SandboxSpec>(value).is_err());
    }

    #[test]
    fn a_workspace_mount_names_no_host_path() {
        // A spec carries no private path.
        let text = String::from_utf8(spec().canonical_bytes()).unwrap();
        assert!(!text.contains("host_path"));
        assert!(text.contains("\"WORKSPACE\""));
    }
}
