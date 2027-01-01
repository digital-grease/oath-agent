//! Authority enforcement.
//!
//! # Ownership
//!
//! This crate owns the capability broker, policy evaluation, the sandbox
//! abstraction, process supervision, and workspace backends, so that the
//! security-critical code is concentrated in one place.
//!
//! # The boundary came first
//!
//! The crate first shipped [`CapabilityBroker`] and one implementation that denies everything, so that the first tool
//! written had an authority check to call rather than quietly doing without. Denial dominates allowance, and
//! [`DenyAllBroker`] remains the default.
//!
//! # What it holds
//!
//! * [`PolicyBroker`]: the broker. It evaluates a request against stored policy, stored grants, and the host's session
//!   grants, and answers with one of four outcomes. It mints a grant when policy allows and none is held, and spends
//!   one-use grants, committing both with their events; it refuses a request naming a wildcard on a public suffix before
//!   policy, and a grant or a rule stored on one is judged unreadable, never a match;
//! * [`policy`]: the restrictive merge, with its explanation of which rule decided and which higher-level rule overrode a
//!   workspace's. A pure function the broker calls;
//! * [`ApprovalDesk`] — the approval flow: it raises a request when the broker
//!   answers `APPROVAL_REQUIRED`, and records an answer together with what it
//!   mints, a grant for once, the task or the session, or a standing rule, whose scope [`approval::standing_scope`] reads for
//!   the rule and for a person shown it before they answer;
//! * [`delegation`]: child-grant derivation, the parent's delegable authority intersected with the child's profile ceiling,
//!   under a lifetime table in which a child's grant cannot outlive its parent's ([`may_delegate_lifetime`]). The broker
//!   checks a derived grant's whole chain at use;
//! * [`SupportedCapabilities`] — what this build can enforce. Anything else
//!   is `UNSUPPORTED`;
//! * [`capability`]: the SDK's filesystem, process and artifact families, which authorize *inside* the shared
//!   implementation, so a direct action and a Python action converge. A patch's dispatch mark names, for each file it
//!   changes, the file its write reaches through the folder's links, resolved before it writes, and `artifact.view` refuses
//!   an image classed `SENSITIVE` or `SECRET_ADJACENT` to a route that does not keep it on the host, before a byte of it is
//!   read;
//! * [`workspace::WorkspaceRoot`] — path containment for one view: the
//!   session's [`oath_core::workspace::WorkspaceMode::LiveRw`] workspace, or
//!   a child's [`oath_core::workspace::WorkspaceMode::SnapshotRo`] snapshot;
//! * [`sandbox`]: the second enforcement plane, a spec derived from the grants held, and [`BubblewrapBackend`], which
//!   enforces it or refuses to launch. Every launch is forked from one long-lived thread, so `--die-with-parent` never ends
//!   a sandbox with the thread that asked for it, and goes through a fixed trampoline into a cgroup of its own, with the
//!   spec's memory, task and CPU limits, under the syscall filter its spec names, held in a sealed memfd, its process's
//!   `oom_score_adj` raised to [`sandbox::OOM_SCORE_ADJ`] by the trampoline. Every sandbox's cgroup is made in one shared
//!   child of the subtree delegated to the host, [`sandbox::cgroup::SANDBOXES`], bounded to three quarters of the machine
//!   and 4,096 tasks, the host's leaf asking for 256 MiB of `memory.min`. The filter's program and a process's secrets are
//!   mapped onto the launcher's descriptors 3 and 4 by `command-fds`, since a non-dumpable host's `/proc` is closed to its
//!   children. A dead host's sandboxes are ended at the next start, recovery's walk reading the shared child
//!   ([`sandbox::orphans`]). Every launch that mounts a workspace, read-only or writable, masks each secret path its
//!   process was not granted, an empty read-only file or directory, and shows a `.git/config` holding a credential as a
//!   copy without it ([`sandbox::MaskFiles`]), each submodule's repository's under `.git/modules` and a bare repository's
//!   the same way; the same walk masks every socket and FIFO it finds, git's own sockets in a `.git` among them
//!   (`CHANNEL_MASK`). Where the kernel offers Landlock's restriction on connecting to a named socket (its ninth ABI, Linux
//!   7.1), a step inside each sandbox applies it before the command, the host's start having probed for it, and every spec
//!   says whether it was applied ([`sandbox::landlock`]). A one-shot process the supervisor stops for its timeout or a
//!   cancellation keeps what it printed, its pipes read on for at most [`supervisor::STOPPED_DRAIN`] once the sandbox is
//!   ended, and `exec`'s failure carries its outcome. The command oracle [`sandbox::unrecorded`] runs a command the host
//!   runs for itself, an evaluation's check over a copy of a run's workspace, confined as an agent's command is and
//!   recording nothing;
//! * [`secret_paths`]: secret paths, a protected class for reading, the built-in list, what policy files add and exempt, the
//!   matcher in any case and in an 8.3 short form, the judge a walk applies, and a `.git/config`'s credentials found and
//!   removed, any repository's configuration holding one a secret path to the file tools; `workspace.secret_path_read` is
//!   supported, the file tools asking it, a search leaving out what is not held standing, a process asking it among its own
//!   grants, and copies, manifests and change sets never carrying one;
//! * [`protected`] and [`reserved`]: the walks that bind a workspace's protected paths read-only and quarantine one a
//!   process made, and the directories no sandbox's root may hold. An editor's settings, `.vscode`, `.zed`, `.idea`,
//!   `.devcontainer` and `*.code-workspace` at any depth, are a fourth fixed kind treated as a classified path is: the file
//!   tools ask `workspace.protected_path_write` for one, a writable sandbox binds one read-only, one a process makes is set
//!   aside, and publishing refuses one. A program the host runs for a credential and a file an identity token is read from
//!   are reserved too, each with every link on the way to it, so no session works in a folder that holds one;
//! * [`setting`] — policy settings, questions only policy answers, evaluated under the same merge and trust rule as capability
//!   rules;
//! * [`supervisor`] — the process supervisor, which registers every process
//!   and its sandbox before launching it, records how it ended, and commits a call's [`DispatchMark`] as the last thing
//!   before the spawn, so nothing leaves the host unmarked;
//! * [`background`] — the long-running processes the supervisor holds for the
//!   agent that started them, read from cursors and ended with their host,
//!   each end told to the runtime once it is recorded;
//! * [`python`]: the managed Python runtime, provisioned by `uv`; the host's end of a kernel, the protocol, framing and
//!   client, and a display's assembly from its frames, bounded and checked, since the kernel is untrusted; an executable
//!   skill's own environment and the runner its invocation speaks to; and a folder's kernel environment, made by the same
//!   `uv` and found on the host ([`python::kernel_env`]). An execution's result carries its failed calls and the late
//!   output it dropped: a thread carries the execution that started it, a call from one an ended execution left is refused,
//!   what it prints is dropped and counted, and the calls that failed are named ([`python::kernel::Execution`]). A kernel
//!   that stops answering keeps what it had received, and an environment linked to `uv`'s cache is found and made again
//!   before it is given ([`python::cache_links`]). It knows nothing of sessions or events: what a kernel's or a skill's
//!   host call may do is the caller's to decide and record;
//! * [`isolation`]: workspace roots and views, change sets, the all-or-nothing publish journal and the recovery a host runs
//!   before it serves, a change set's verification views, and publishing through directory handles under a lock per target.
//!   The handle resolver every file tool resolves a path with follows a link inside the folder itself and acts through the
//!   handles its one walk held. [`isolation::walk`] is the one walk of a tree a process can write, through handles and
//!   bounded in bytes, entries and time, a directory's listing included, on which a revision scan, a copy view, a
//!   verifier's copy, a snapshot's modes, a search and a publish's judgement run. [`isolation::program`] reads a project's
//!   local server's program, its scripts and what its `pin` names through the same handles and hashes them, a link refusing
//!   the server, and keeps each as hashed ([`isolation::program::program_files_kept`]): a copy of the bytes digested, which
//!   a launch binds over each file's place, a workspace's beneath its masks ([`sandbox::with_extensions`]).
//!   [`isolation::make_removable`] is the same walk giving every directory of a tree its owner's bits back, which a view's
//!   removal and every test binary's fixtures run before a tree is removed, so a read-only snapshot or a directory a
//!   process made unreadable is never left behind. Host Git cannot hold the host: every ignore file `check-ignore` reads
//!   for a path is judged on its own handle first, without following a link or blocking, and Git is not asked when one is
//!   not a regular file or is past [`isolation::git::MAX_IGNORE_FILE_BYTES`]; Git runs in a process group of its own under
//!   the system's `timeout`, each answer awaited within the host's deadline and a Git that does not answer ended with its
//!   group ([`isolation::git::IgnoreBounds`]), a host with no `timeout` keeping both bounds itself;
//!   [`isolation::git::CheckIgnore`] is the co-process asked path by path, which a view's change set asks every path of at
//!   once and a restore point's scan asks as it walks; and a change set that cannot be answered is refused as a Git failure
//!   is. [`isolation::restore`] is a restore point's scan of a root's folder on the same walk, writing nothing in it: every
//!   directory, file, link and permission recorded, a file read whole or not at all and its content stored in the restore
//!   store off its writer, an unchanged file judged by its identity and never read, what cannot be read or listed recorded
//!   and gone past ([`isolation::walk`] lets a visitor go past an entry it cannot judge, as no other walk does), a secret's
//!   other name never stored, the host's temporary names never hiding a file, what Git ignores kept within the set bounds
//!   by the co-process and nothing stored it could not judge, a folder in no repository kept within its bounds, the
//!   person's `include` and `exclude`, and the folder's scan and publish locks and those of every folder overlapping it
//!   held in one order ([`isolation::WorkspaceService::scan_folder`]). A scan is kept quick with no rule loosened: secret
//!   paths' globs are compiled once, what those that read a name alone say of a name is kept for a walk, and Git's verdicts
//!   are carried over by directory where their ignore files stand. [`isolation::restore::plan`] is a restore's plan: what
//!   it would do with each path the spans' change lists name and why, from a walk of the folder now on the scan's own
//!   machinery that stores and records nothing ([`isolation::WorkspaceService::look_folder`]), each rule across spans and
//!   every disposition, the folder's filesystems, the bounded difference and the plan's digest
//!   ([`isolation::WorkspaceService::plan_folder`]); a `.git` makes a folder a repository only as Git's own discovery takes
//!   one, so an empty one a sandbox leaves makes none. [`isolation::restore::engine`] is the restore's engine, the folder
//!   half of a person's restore: its staging directories, one at the folder's root and one at the top of each other mount
//!   it writes on, each recorded on its journal before it is made and probed with `RENAME_NOREPLACE`; each write through
//!   the folder's held handles, following no link, a file or a link written whole as `new.<n>` and the entry at its path
//!   moved away to `old.<n>` and judged there by the fields its scan records before anything is placed, every rename
//!   `RENAME_NOREPLACE`, a directory removed in place and every mode set last; a rollback from the restore's own restore
//!   point, recorded `ROLLING_BACK` first; and the judgment of what a host killed at any point leaves, each temporary by
//!   its own name and state and then each path, with the settling a start makes of it
//!   ([`isolation::WorkspaceService::settle_restore`]). Every scan and the plan's walk pass by the staging directories a
//!   journal records;
//! * [`package`] — an extension's package, read through the same no-follow
//!   directory handles, so a link in it is refused rather than followed, as a project's instruction file is too;
//! * [`credential`]: the host's credential resolver, which the provider adapter and the MCP gateway share, over the Secret
//!   Service keyring, a key's protected file, `keys/<binding>.key` in the state directory ([`credential::KeyFiles`]), and
//!   the environment, read in that order. A key is kept in the file by [`credential::store_key`] where the keyring is
//!   judged unreachable before the write, a binding with no material fails with why each source gave nothing, and the
//!   resolver keeps each value it hands out for the host's log to scrub ([`credential::scrub_handed_out`]);
//! * [`process_secrets`] and [`scrub`]: a process's secret references, the `process:<name>` bindings they name, the record that
//!   a value was asked for and the value read at its launch; and the scrubbing of every value a process holds out of what it
//!   prints;
//! * [`account`]: the account store, the host's per-machine state directory and identity, a ChatGPT account's record, its
//!   tokens in the keyring or a protected file and in no record, and the lock renewal, signing in and signing out take, shared
//!   by every kind of sign-in;
//! * [`oauth_session`]: a remote MCP server's session, one kind of that store, its record under `oauth/` and its tokens under
//!   `mcp:<extension id>`;
//! * [`cloud_access`], [`token_command`] and [`host_environment`]: the access a cloud identity was given, another kind of
//!   that store, kept by the identity it was given to so that a token exchanged once is; a person's program that prints a
//!   token, run by the host outside every sandbox as an argument list, bounded, told only the variables its binding names;
//!   and the fixed environment it and a daemon are given;
//! * [`taint`]: which requests are a tainted task's open-world sends, which the broker asks about under the built-in taint
//!   rule, whatever a standing answer or a policy file's `ALLOW` says, answered once or for the task, and how a question names
//!   the taint.
//!
//! # Refused rather than stubbed
//!
//! Workspace views, change sets and publishing are built ([`isolation`]); a child's view is mounted into its sandbox, and a
//! change set a verifier passed is published for a parent or a person. This crate puts nothing in front of a person: an
//! approval it raises is presented by the host's clients. The egress gateway is built ([`egress`]): a process's network
//! goes through it alone, to its destinations and never to the addresses it refuses, reached from inside the sandbox by the
//! forwarder's body, and a stand-in for a secret is swapped by it alone, over TLS it terminates for the stand-in's
//! destinations, signed by the host's certificate authority; a refusal it answers is closed lingering, at the gateway and
//! in the forwarder, so the answer reaches a client that sent on before it read. A local MCP server's or an executable
//! skill's runner's launch holds what its declaration was granted the same way ([`capability::process::authorize_launch`],
//! [`ProcessSupervisor::start_extension`]).
//!
//! Nothing is stubbed permissively, since that would be an unsandboxed shortcut: a host that cannot build a sandbox, or the
//! gateway or the authority a process needs, runs no process at all. So the backend refuses a spec naming a person's
//! toolchain folder or build cache that this host binds none for, `RESTRICTION_UNAVAILABLE`. [`sandbox::toolchain`] places
//! them: the folders a person declares in `[sandbox]` bound read-only into each sandbox that runs a command or a kernel,
//! under the sandbox's home where they are under the person's, each judged at the host's start and at each launch, walked
//! for its secret paths by [`protected::toolchain_walk`], the walk kept until a directory it listed changes and bounded as
//! the host's walks are; a cargo configuration at a folder's top judged by its content,
//! [`secret_paths::judge_cargo_config`]; `PATH` the person's entries and then the constant; and one writable build cache,
//! never at or under a workspace mount.
//!
//! The backend binds the host's own executable, which is the Landlock step and the egress forwarder, from the descriptor
//! the host opened at its start ([`sandbox::executable`]), never by its path, so a sandbox runs the build the host is or
//! none: a launch needing one whose name bubblewrap cannot resolve, replaced or removed on disk, is refused with the
//! reason, unless the host keeps copies, when it binds a private copy of its running build once an install renames another
//! over it, checked against its descriptor's digest. [`sandbox::environment`] asks again, on its own, what the backend asks
//! before every launch, so `oath doctor` can say which part is missing: bubblewrap, its shell and `prlimit` in the system
//! directories under a given root, the host's delegated cgroup, the kernel's settings for user namespaces, and a trivial
//! sandbox, the backend's own probe, its failure told apart as a refused user namespace; and runs a named program's
//! `--version` for `oath doctor --run`, the person's toolchain laid over its sandbox. It launches only through the backend,
//! so nothing it runs is less confined than any process.

#![forbid(unsafe_code)]

pub mod account;
pub mod approval;
pub mod authority;
pub mod background;
pub mod broker;
pub mod browser;
pub mod capability;
pub mod cloud_access;
pub mod credential;
pub mod delegation;
pub mod denial;
pub mod egress;
pub mod error;
pub mod given;
mod grant;
pub mod held;
pub mod holder;
pub mod host_environment;
pub mod isolation;
pub mod oauth_session;
pub mod package;
pub mod policy;
pub mod process_secrets;
pub mod program_agent;
pub mod protected;
pub mod publication;
pub mod python;
pub mod reserved;
pub mod sandbox;
pub mod scrub;
pub mod secret_paths;
pub mod setting;
pub mod supervisor;
pub mod swapping;
pub mod taint;
pub mod to_read;
pub mod token_command;
pub mod workspace;

pub use approval::{APPROVAL_LIFETIME, ApprovalDesk, ApprovalError, ApprovalOutcome};
pub use authority::{PolicyBroker, SupportedCapabilities};
pub use broker::{
    AuthorizationDecision, CapabilityBroker, CapabilityRequest, DenialReason, DenyAllBroker,
    OperationBinding, Publication,
};
pub use capability::dispatch::{DispatchMark, Unjournaled};
pub use capability::filesystem::{FilesystemCapability, LocalFilesystem};
pub use capability::process::{LocalProcess, ProcessCapability};
pub use capability::{Authorization, CapabilityContext, ResultPayload};
pub use delegation::{
    ChildGrantRequest, DelegationError, GrantDelegator, derive_child_grant, may_delegate_lifetime,
};
pub use error::{CapabilityError, CapabilityResult};
pub use policy::{Consideration, PolicyEvaluation, PolicyVerdict, Standing, evaluate};
pub use sandbox::{BubblewrapBackend, SandboxBackend, WorkspaceAccess};
pub use setting::SettingContext;
pub use supervisor::ProcessSupervisor;
pub use workspace::WorkspaceRoot;
