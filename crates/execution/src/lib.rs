//! Authority enforcement.
//!
//! # Ownership
//!
//! This crate owns the capability broker, policy evaluation, the sandbox
//! abstraction, process supervision, and workspace backends
//! (which asks for security-critical code to be concentrated here).
//!
//! # The boundary came first
//!
//! Shipped [`CapabilityBroker`] and one implementation that denies everything, so that the first tool written had an authority
//! check to call rather than quietly doing without. The design ends with "denial dominates allowance", and [`DenyAllBroker`]
//! remains the default.
//!
//! # What it holds
//!
//! * [`PolicyBroker`] — the broker describes: it evaluates a request against stored policy, stored grants, and the host's
//!   session grants, and answers with one four outcomes. It mints a grant when policy allows and none is held, and spends
//!   one-use grants, committing both with their events; it refuses a request naming a wildcard on a public suffix before
//!   policy, and a grant or a rule stored on one is judged unreadable, never a match;
//! * [`policy`] — restrictive merge, with the explanation for. A pure function the broker calls;
//! * [`ApprovalDesk`] — the approval flow: it raises a request when the broker
//!   answers `APPROVAL_REQUIRED`, and records an answer together with what it
//!   mints, a grant for once, the task or the session, or a standing rule, whose scope [`approval::standing_scope`] reads for
//!   the rule and for a person shown it before they answer;
//! * [`delegation`] — child-grant derivation: the parent's delegable authority, intersected with the child's profile ceiling,
//!   lifetime table. The broker checks a derived grant's whole chain at use;
//! * [`SupportedCapabilities`] — what this build can enforce. Anything else
//!   is `UNSUPPORTED` (invariant 8);
//! * [`capability`] — the SDK: filesystem, process and artifact families that authorize *inside* the shared implementation,
//!   which is what means by a direct action and a Python action converging; a patch's dispatch mark names, for each file it
//!   changes, the file its write reaches through the folder's links, resolved before it writes, and `artifact.view` refuses an
//!   image classed `SENSITIVE` or `SECRET_ADJACENT` to a route that does not keep it on the host, before a byte of it is read;
//! * [`workspace::WorkspaceRoot`] — path containment for one view: the
//!   session's [`oath_core::workspace::WorkspaceMode::LiveRw`] workspace, or
//!   a child's [`oath_core::workspace::WorkspaceMode::SnapshotRo`] snapshot;
//! * [`sandbox`] — the second enforcement plane: a spec derived from the grants held, and [`BubblewrapBackend`], which enforces
//!   it or refuses to launch; every sandbox is launched through a fixed trampoline into a cgroup of its own, in a subtree
//!   delegated to the host, with the spec's memory, task and CPU limits, and under the syscall filter its spec names, held in a
//!   sealed memfd, and a dead host's sandboxes are ended at the next start ([`sandbox::orphans`]); a Python execution's result
//!   carries its failed calls and dropped late output, which its eleventh fills: a thread carries the execution that started
//!   it, a call from one an ended execution left is refused, what it prints is dropped and counted, and the calls that failed
//!   are named ([`python::kernel::Execution`]); and since that unit a one-shot process the supervisor stops for its timeout or
//!   a cancellation keeps what it printed, its pipes read on for at most [`supervisor::STOPPED_DRAIN`] once the sandbox is
//!   ended, and `exec`'s failure carries its outcome, a kernel that stops answering keeps what it had received, and an
//!   environment linked to `uv`'s cache is found and made again before it is given ([`python::cache_links`]); since its third
//!   every launch that mounts a workspace, read-only or writable, masks each secret path its process was not granted, an empty
//!   read-only file or directory, and shows a `.git/config` holding a credential as a copy without it ([`sandbox::MaskFiles`]),
//!   each submodule's repository's under `.git/modules` and a bare repository's the same way; and since its fourth the same
//!   walk masks every socket and FIFO it finds, git's own sockets in a `.git` among them (`CHANNEL_MASK`), and where the kernel
//!   offers Landlock's restriction on connecting to a named socket (its ninth ABI, Linux 7.1) a step inside each sandbox
//!   applies it before the command, the host's start having probed for it, and every spec says whether it was applied
//!   ([`sandbox::landlock`]); and since its fifth every sandbox's cgroup is made in one shared child of the host's subtree,
//!   [`sandbox::cgroup::SANDBOXES`], bounded to three quarters of the machine and 4,096 tasks, the host's leaf asking for 256
//!   MiB of `memory.min`, every sandboxed process's `oom_score_adj` raised to [`sandbox::OOM_SCORE_ADJ`] by the trampoline,
//!   recovery's walk reading the shared child; the filter's program and a process's secrets mapped onto the launcher's
//!   descriptors 3 and 4 by `command-fds`, since a non-dumpable host's `/proc` is closed to its children; and every launch
//!   forked from one long-lived thread, so `--die-with-parent` never ends a sandbox with the thread that asked for it; and
//!   since the command oracle [`sandbox::unrecorded`] runs a command the host runs for itself, an evaluation's check over a
//!   copy of a run's workspace, confined as an agent's command is and recording nothing;
//! * [`secret_paths`]: secret paths, a protected class for reading, the built-in list, what policy files add and exempt, the
//!   matcher in any case and in an 8.3 short form, the judge a walk applies, and a `.git/config`'s credentials found and
//!   removed, any repository's configuration holding one a secret path to the file tools; `workspace.secret_path_read` is
//!   supported, the file tools asking it, a search leaving out what is not held standing, a process asking it among its own
//!   grants, and copies, manifests and change sets never carrying one;
//! * [`protected`] and [`reserved`]: the walks that bind a workspace's protected paths read-only and quarantine one a process
//!   made, and the directories no sandbox's root may hold an editor's settings, `.vscode`, `.zed`, `.idea`, `.devcontainer` and
//!   `*.code-workspace` at any depth, are a fourth fixed kind treated as a classified path is: the file tools ask
//!   `workspace.protected_path_write` for one, a writable sandbox binds one read-only, one a process makes is set aside, and
//!   publishing refuses one;
//! * [`setting`] — policy settings, questions only policy answers, evaluated under the same merge and trust rule as capability
//!   rules;
//! * [`supervisor`] — the process supervisor, which registers every process
//!   and its sandbox before launching it and records how it ended commits a call's [`DispatchMark`] as the last thing before
//!   the spawn, so nothing leaves the host unmarked;
//! * [`background`] — the long-running processes the supervisor holds for the
//!   agent that started them, read from cursors and ended with their host,
//!   each end told to the runtime once it is recorded;
//! * [`python`] — the managed Python runtime, provisioned by `uv`, and the host's end of a kernel: the protocol, framing and
//!   client an executable skill's own environment and the runner its invocation speaks a display's assembly from its frames,
//!   bounded and checked, since the kernel is untrusted, and a folder's kernel environment, made by the same `uv` and found on
//!   the host ([`python::kernel_env`]). It knows nothing of sessions or events: what a kernel's or a skill's host call may do
//!   is the caller's to decide and record;
//! * [`isolation`] — workspace roots and views, change sets, the all-or-nothing
//!   publish journal and the recovery a host runs before it serves, a change set's verification views, and publishing through
//!   directory handles under a lock per target; the handle resolver every file tool resolves a path with, following a link
//!   inside the folder itself and acting through the handles its one walk held, and [`isolation::walk`], the one walk of a tree
//!   a process can write, through handles and bounded in bytes, entries and time, a directory's listing included, on which a
//!   revision scan, a copy view, a verifier's copy, a snapshot's modes, a search and a publish's judgement run
//!   [`isolation::program`], a project's local server's program read through the same handles and hashed, its program, its
//!   scripts and what its `pin` names, a link refusing kept as hashed ([`isolation::program::program_files_kept`]), a copy of
//!   the bytes digested that a launch binds over each file's place, a workspace's beneath its masks
//!   ([`sandbox::with_extensions`]); [`isolation::make_removable`], the same walk giving every directory of a tree its owner's
//!   bits back, which a view's removal and every test binary's fixtures run before a tree is removed, so a read-only snapshot
//!   or a directory a process made unreadable is never left behind host Git cannot hold the host: every ignore file
//!   `check-ignore` reads for a path judged on its own handle first, without following a link or blocking, and Git not asked
//!   when one is not a regular file or is past [`isolation::git::MAX_IGNORE_FILE_BYTES`]; Git run in a process group of its own
//!   under the system's `timeout`, each answer awaited within the host's deadline and a Git that does not answer ended with its
//!   group ([`isolation::git::IgnoreBounds`]), a host with no `timeout` keeping both bounds itself;
//!   [`isolation::git::CheckIgnore`], the co-process asked path by path, which a view's change set asks every path of at once
//!   and a restore point's scan asks as it walks; and a change set that cannot be answered refused as a Git failure is; and
//!   since its fourth [`isolation::restore`], a restore point's scan of a root's folder on the same walk, writing nothing in
//!   it: every directory, file, link and permission recorded, a file read whole or not at all and its content stored in the
//!   restore store off its writer, an unchanged file judged by its identity and never read, what cannot be read or listed
//!   recorded and gone past ([`isolation::walk`]'s visitors may now go past an entry they cannot judge, every other walk
//!   failing as before), a secret's other name never stored, the host's temporary names never hiding a file, what Git ignores
//!   kept within the set bounds by the co-process and nothing stored it could not judge, a folder in no repository kept within
//!   its bounds, the person's `include` and `exclude`, and the folder's scan and publish locks and those of every folder
//!   overlapping it held in one order ([`isolation::WorkspaceService::scan_folder`]); and since its sixth
//!   [`isolation::restore::plan`], a restore's plan: what it would do with each path the spans' change lists name and why, from
//!   a walk of the folder now on the scan's own machinery that stores and records nothing
//!   ([`isolation::WorkspaceService::look_folder`]), each rule across spans and every disposition, the folder's filesystems,
//!   the bounded difference and the plan's digest ([`isolation::WorkspaceService::plan_folder`]); with it, a `.git` making a
//!   folder a repository only as Git's own discovery takes one, an empty one a sandbox leaves none; and since its seventh
//!   [`isolation::restore::engine`], the restore's engine, the folder half of a person's restore: its staging directories, one
//!   at the folder's root and one at the top of each other mount it writes on, each recorded on its journal before it is made
//!   and probed with `RENAME_NOREPLACE`; each write through the folder's held handles, following no link, a file or a link
//!   written whole as `new.<n>` and the entry at its path moved away to `old.<n>` and judged there by the fields its scan
//!   records before anything is placed, every rename `RENAME_NOREPLACE`, a directory removed in place and every mode set last;
//!   a rollback from the restore's own restore point, recorded `ROLLING_BACK` first; and the judgment of what a host killed at
//!   any point leaves, each temporary by its own name and state and then each path, with the settling a start makes of it
//!   ([`isolation::WorkspaceService::settle_restore`]); every scan and the plan's walk passing by the staging directories a
//!   journal records; and since its thirteenth, a scan made to meet with no rule loosened: secret paths' globs compiled once,
//!   what those reading a name alone say of a name kept for a walk, and Git's verdicts carried over by directory where their
//!   ignore files stand;
//! * [`package`] — an extension's package, read through the same no-follow
//!   directory handles, so a link in it is refused rather than followed, as a project's instruction file is too;
//! * [`credential`] — the host's credential resolver, over the Secret Service
//!   keyring and the environment, which the provider adapter and the MCP
//!   gateway share over a key's protected file too, `keys/<binding>.key` in the state directory ([`credential::KeyFiles`]),
//!   read after the keyring and before the variable, a key kept there by [`credential::store_key`] where the keyring is judged
//!   unreachable before the write, and a binding with no material failing with why each source gave nothing;
//! * [`process_secrets`] and [`scrub`]: a process's secret references, the `process:<name>` bindings they name, the record that
//!   a value was asked for and the value read at its launch; and the scrubbing of every value a process holds out of what it
//!   prints;
//! * [`account`]: the account store, the host's per-machine state directory and identity, a ChatGPT account's record, its
//!   tokens in the keyring or a protected file and in no record, and the lock renewal, signing in and signing out take, shared
//!   by every kind of sign-in;
//! * [`oauth_session`]: a remote MCP server's session, one kind of that store, its record under `oauth/` and its tokens under
//!   `mcp:<extension id>`;
//! * [`taint`]: which requests are a tainted task's open-world sends, which the broker asks about under the built-in taint
//!   rule, whatever a standing answer or a policy file's `ALLOW` says, answered once or for the task, and how a question names
//!   the taint.
//!
//! # What is still deliberately absent
//!
//! Workspace views, change sets and publishing are built ([`isolation`]); a
//! child's view is mounted into its sandbox, and a change set a verifier
//! passed is published for a parent or a person. There is no presenter that puts an approval in front of a person; it is later
//! work. The egress gateway is built ([`egress`]): a process's network goes through it alone, to its destinations and never to
//! the addresses it refuses, reached from inside the sandbox by the forwarder's body, and a stand-in for a secret is swapped by
//! it alone, over TLS it terminates for the stand-in's destinations, signed by the host's certificate authority; a refusal it
//! answers is closed lingering, at the gateway and in the forwarder, so the answer reaches a client that sent on before it
//! read. A local MCP server's or an executable skill's runner's launch holds what its declaration was granted the same way
//! ([`capability::process::authorize_launch`], [`ProcessSupervisor::start_extension`]). Nothing is stubbed permissively: warns
//! against "an unsandboxed shortcut", and a host that cannot build a sandbox, or the gateway or the authority a process needs,
//! runs no process at all. So the backend refuses a spec naming a person's toolchain or build cache it binds none for,
//! `RESTRICTION_UNAVAILABLE`, and the host's resolver refused a binding's protected key file read one. Its twelfth places them
//! ([`sandbox::toolchain`]): the folders a person declares in `[sandbox]` bound read-only into each sandbox that runs a command
//! or a kernel, under the sandbox's home where they are under the person's, each judged at the host's start and at each launch,
//! walked for its secret paths by [`protected::toolchain_walk`], the walk kept until a directory it listed changes and bounded
//! as the host's walks are; a cargo configuration at a folder's top judged by its content,
//! [`secret_paths::judge_cargo_config`]; `PATH` the person's entries and then the constant; and one writable build cache, never
//! at or under a workspace mount. And a host keeping copies binds a private copy of its running build once an install renames
//! another over it, checked against its descriptor's digest ([`sandbox::executable`]). 's [`sandbox::environment`] asks again,
//! on its own, what the backend asks before every launch, so `oath doctor` can say which part is missing: bubblewrap, its shell
//! and `prlimit` in the system directories under a given root, the host's delegated cgroup, the kernel's settings for user
//! namespaces, and a trivial sandbox, the backend's own probe, its failure told apart as a refused user namespace; and runs a
//! named program's `--version` for `oath doctor --run`, the person's toolchain laid over its sandbox. It launches only through
//! the backend, so nothing it runs is less confined than any process. Its sixth binds the host's own executable, the Landlock
//! step and the egress forwarder, from the descriptor the host opened at its start ([`sandbox::executable`]), never its path,
//! so a sandbox runs the build the host is or none: a launch needing one whose name bubblewrap cannot resolve, replaced or
//! removed on disk, is refused with the reason; and the resolver keeps each value it hands out for the host's log to scrub
//! ([`credential::scrub_handed_out`]).

#![forbid(unsafe_code)]

pub mod account;
pub mod approval;
pub mod authority;
pub mod background;
pub mod broker;
pub mod capability;
pub mod credential;
pub mod delegation;
mod denial;
pub mod egress;
pub mod error;
mod grant;
pub mod isolation;
pub mod oauth_session;
pub mod package;
pub mod policy;
pub mod process_secrets;
pub mod protected;
pub mod publication;
pub mod python;
pub mod reserved;
pub mod sandbox;
pub mod scrub;
pub mod secret_paths;
pub mod setting;
pub mod supervisor;
pub mod taint;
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
