//! One-shot process execution.
//!
//! `exec` runs a command given as an argument vector, the preferred form.
//!
//! # Two planes
//!
//! Both are required, and both run. The broker authorizes `process.exec`;
//! then the process supervisor runs the command inside an OS sandbox whose view
//! is derived from the grants the agent holds ([`crate::sandbox`]). Authority to
//! run a program is not authority over the host: what the program can see and
//! change is what the agent's filesystem grants would let it see and change,
//! minus `.git`, with no network, no host environment and no host HOME.
//!
//! A host that cannot build the sandbox runs nothing. The refusal is recorded
//! as `sandbox.denied` and returned as [`CapabilityError::SandboxDenied`];
//! there is no unconfined fallback.
//!
//! # A process's own grants and secret references
//!
//! `exec` and `process.start` take `grants`, capability requests for that
//! process alone, `network.connect` over destinations and `network.lan` over
//! those of its person's own network, and `env_refs`,
//! environment variables and the `process:<name>` bindings to put in them. Each
//! is asked of the broker by the agent, for the process
//! ([`crate::broker::CapabilityRequest::process`]), and what is minted is the
//! process's, for that operation: a process holds what it names and nothing
//! more, so a standing network grant gives a process that did not ask nothing. A
//! binding declared for revealing puts its value in the process's environment
//! under `secrets.reveal`, asked of the person for each process; a binding that
//! declares destinations gives a stand-in under `secrets.use`, which the
//! process's egress gateway alone swaps for the credential, at those
//! destinations, which the process's `network.connect` is asked over too. Only a
//! root agent's process names either: a child's call naming one is refused, and
//! a Python kernel never asks.
//!
//! # What this does not do
//!
//! * String-shell form is absent. It is "semantically distinct", and the
//!   distinction is that a shell re-parses its argument, which is a different
//!   security question, taken deliberately or not at all;
//! * `SUPERVISED_DURABLE` processes are absent: a long-running process here is
//!   `ATTACHED`, and ends with its host.
//!
//! # Long-running processes
//!
//! `process.start` launches one the supervisor keeps, authorized by
//! `process.spawn_background` and confined exactly as an `exec` is. Reading one,
//! writing to it and asking about it need `process.spawn_background` too;
//! signalling and stopping one need `process.signal`. Only the agent that
//! started a process may act on it.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use oath_core::capability::{Capability, ResourceScope};
use oath_core::egress::NetworkDestination;
use oath_core::extension::LaunchDeclaration;
use oath_core::ids::{CredentialBindingId, ExtensionId, ProcessId};
use oath_core::inference::CredentialStatus;
use oath_core::process::CommandLine;
use oath_core::sandbox::{SecretForm, SecretReference};
use serde::{Deserialize, Serialize};

use super::dispatch::{DispatchMark, Unjournaled};
use super::{Authorization, CapabilityContext, ResultPayload, truncate_on_char_boundary};
use crate::broker::CapabilityBroker;
use crate::error::{CapabilityError, CapabilityResult};
use crate::sandbox::{
    ExtensionMount, HOME_TARGET, WORKSPACE_TARGET, WorkspaceAccess, workspace_path,
};
use crate::supervisor::{Launch, MAX_CAPTURED_OUTPUT_BYTES, ProcessSupervisor};
use crate::workspace::WorkspaceRoot;

/// How long a child runs when the caller names no limit.
///
/// **Provisional.** `exec` a `timeout?` and no default. Two minutes is long
/// enough for a test suite of the size the milestone acceptance scenario
/// describes and short enough that a hung child does not hold a session open
/// indefinitely. A caller that needs longer says so.
pub const DEFAULT_TIMEOUT_MS: u64 = 120_000;

/// The longest timeout a caller may ask for.
///
/// **Provisional.** A bound on the bound: without one, `timeout_ms` is a way for
/// a tool argument to pin a session worker for as long as it likes.
pub const MAX_TIMEOUT_MS: u64 = 600_000;

/// The same for a command whose caller goes on without it ([`ExecRequest::wait_seconds`]).
///
/// **Provisional**: an hour, the longest build or test run a turn is likely to hold on for.
pub const MAX_UNWAITED_TIMEOUT_MS: u64 = 3_600_000;

/// How much of each stream the summary quotes.
///
/// **Provisional.** Response has a `summary` and `important_ranges`; deciding
/// which ranges of a build log matter is a judgement no rule in the suite makes,
/// so this build quotes the tail — where a failing command puts its error — and
/// leaves the full text in an artifact.
pub const SUMMARY_TAIL_BYTES: usize = 512;

/// A request to run one process to completion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecRequest {
    /// The program and its arguments. The first element is the program.
    ///
    /// A vector rather than a string: prefers it, and it is the form that has
    /// no quoting rules to get wrong.
    pub argv: Vec<String>,
    /// The workspace-relative directory to run in. Defaults to the root.
    pub cwd: Option<String>,
    /// How long to allow, in milliseconds.
    pub timeout_ms: Option<u64>,
    /// Whether it changes nothing, which its sandbox holds it to: its folder is shown to it
    /// read-only, and it is given no network and nothing of its own. Such a command leaves
    /// nothing behind, so it may run beside another and be run again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reads_only: bool,
    /// How long its caller waits before it is told that it still runs, in seconds: it then runs
    /// on beside what the caller does next. Without it the caller waits for its end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_seconds: Option<u64>,
    /// What the process asks for itself.
    #[serde(flatten)]
    pub elevation: ProcessElevation,
}

impl ExecRequest {
    /// Itself, where what it asks for agrees with what it says of itself.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::InvalidArguments`] for one that only reads and asks for
    /// something of its own, by which it could do more.
    pub fn checked(&self) -> CapabilityResult<()> {
        if self.reads_only && !self.elevation.is_empty() {
            return Err(CapabilityError::InvalidArguments {
                detail: "a command that only reads is given nothing of its own: leave out \
                         `grants` and `env_refs`, or `reads_only`"
                    .to_owned(),
            });
        }
        Ok(())
    }
}

/// The most destinations one process's grants name, all its grants
/// together.
///
/// **Provisional**: a size a person can read in an approval, and a binding's
/// own bound.
pub const MAX_PROCESS_DESTINATIONS: usize = 8;

/// The most secret references one process names. **Provisional**, as
/// [`MAX_PROCESS_DESTINATIONS`] is.
pub const MAX_SECRET_REFERENCES: usize = 8;

/// The most secret paths one process's grants name, all its grants
/// together. **Provisional**, as [`MAX_PROCESS_DESTINATIONS`] is: a size a
/// person can read in an approval.
pub const MAX_PROCESS_SECRET_PATHS: usize = 8;

/// The longest variable a reference names, in bytes. **Provisional**: a
/// name is recorded in the sandbox's spec, and no tool reads a longer one.
pub const MAX_VARIABLE_BYTES: usize = 128;

/// The variables the sandbox's backend sets or will set, which no reference
/// may name: the environment every sandbox gets
/// ([`crate::sandbox::ENVIRONMENT`]), and the egress gateway's proxy and
/// certificate variables, reserved now so a reference never takes a name the
/// gateway's needs. Their lowercase forms the name's pattern already refuses.
pub const GATEWAY_VARIABLES: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
];

/// The variables set by what runs inside a sandbox before its command,
/// which no reference may name either, since a value put there would be
/// overwritten before the command saw it ("none the backend sets"): `PWD`,
/// which bubblewrap sets from `--chdir` after every `--setenv`, and what a
/// POSIX shell sets for itself, as the egress script's `/bin/sh` runs before
/// the command in a sandbox with network: `OLDPWD`, `SHLVL`, which bash exports
/// even when unset, and `_`, which bash sets.
///
/// **Provisional**, as a list: it names what bubblewrap and the shells this
/// project has been run with (bash, dash) set, and a shell that sets more
/// would overwrite more; the command's environment is still exactly the
/// spec's in a sandbox without network, since `--clearenv` empties
/// whatever the trampoline's shell exported.
pub const LAUNCH_VARIABLES: &[&str] = &["PWD", "OLDPWD", "SHLVL", "_"];

/// Whether `variable` is one the sandbox sets, which no reference may name:
/// the sandbox's constant environment ([`crate::sandbox::ENVIRONMENT`]), the
/// gateway's ([`GATEWAY_VARIABLES`]) and what runs before the command
/// ([`LAUNCH_VARIABLES`]). The one place the backend's own refusal and a
/// request's checking both read.
#[must_use]
pub fn is_reserved_variable(variable: &str) -> bool {
    crate::sandbox::ENVIRONMENT
        .iter()
        .any(|(name, _)| *name == variable)
        || GATEWAY_VARIABLES.contains(&variable)
        || LAUNCH_VARIABLES.contains(&variable)
}

/// What a process asks for itself, beyond running: `grants` and `env_refs`.
/// Empty for a process that asks for nothing: every child's and every
/// kernel's, and every one recorded before a process could ask for itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessElevation {
    /// Capability requests for this process alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<ProcessGrantRequest>,
    /// Environment variables, each naming the `process:<name>` binding to
    /// put in it, by the binding's name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env_refs: BTreeMap<String, String>,
}

impl ProcessElevation {
    /// Whether it asks for nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.grants.is_empty() && self.env_refs.is_empty()
    }
}

/// One capability request a process makes for itself.
///
/// Three kinds: `network.connect` over destinations, `network.lan` over those
/// of its person's own network, and `workspace.secret_path_read` over secret paths its sandbox then leaves unmasked. A secret is asked for by
/// naming it in `env_refs`, never here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessGrantRequest {
    /// The capability, `network.connect`, `network.lan` or
    /// `workspace.secret_path_read`.
    pub capability: String,
    /// Where it may connect, each as a person writes one: `crates.io:443`,
    /// `*.example.com:443`, `203.0.113.0/24:443`; and for `network.lan`,
    /// `nas.local:5000`, `192.168.1.13:5000`. For those two alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destinations: Vec<String>,
    /// The secret paths it may read, each relative to the workspace's root.
    /// For `workspace.secret_path_read` alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
}

/// What a process was authorized to hold of its own, carried from its
/// authorization to its launch: its identity, minted before the grants that
/// name it, the destinations its `network.connect` covers, and its secret
/// references, never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessAuthority {
    /// The process the grants were minted for, which it is registered as.
    pub(crate) process_id: ProcessId,
    /// Where its `network.connect` reaches.
    pub(crate) destinations: Vec<NetworkDestination>,
    /// Where its `network.lan` does, each name with its addresses.
    pub(crate) local_network: Vec<NetworkDestination>,
    /// Its references, by variable.
    pub(crate) secrets: Vec<SecretReference>,
    /// The extension whose launch the process is: a local MCP server's or
    /// an executable skill's runner's, asked for from its declaration; `None`
    /// for an `exec`'s or a `process.start`'s.
    pub(crate) extension_id: Option<ExtensionId>,
}

/// The refusal a delegated worker's call naming a secret path meets. A worker's
/// process may ask its person for a site, or for a credential through a
/// stand-in, which it never holds; what a secret file says it could only be
/// given to keep.
pub const WORKER_SECRET_PATH_REFUSED: &str = "a delegated worker's process is never shown a secret path: ask the agent that delegated the task to do what needs it";

/// Why a worker's process is not given the value of the credential `name`.
fn worker_value_refused(name: &str) -> String {
    format!(
        "credential binding {name} gives its value, which a delegated worker's process is never \
         given; a person may declare its destinations and how it is sent in credentials.toml, \
         and it is then used without the worker holding it"
    )
}

/// A process's elevation, checked, each thing it names once.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckedElevation {
    /// The destinations its `network.connect` grants name.
    pub destinations: Vec<NetworkDestination>,
    /// Those its `network.lan` grants name of its person's own network.
    pub local_network: Vec<NetworkDestination>,
    /// Its references as (variable, binding name).
    pub references: Vec<(String, String)>,
}

impl CheckedElevation {
    /// The same, each name of its person's own network with the addresses `own`
    /// found it at.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::NamesToFind`] for names not found yet,
    /// [`CapabilityError::InvalidArguments`] for what is not on it, and
    /// [`CapabilityError::UnsupportedOperation`] where this host runs no gateway.
    pub fn placed(
        mut self,
        own: Option<&crate::egress::own_network::OwnNetwork>,
    ) -> CapabilityResult<Self> {
        if !self.local_network.is_empty() {
            let own = own.ok_or_else(|| CapabilityError::UnsupportedOperation {
                detail: "this host runs no egress gateway, which network.lan needs".to_owned(),
            })?;
            use crate::egress::own_network::NotPlaced;
            self.local_network = own.placed(&self.local_network).map_err(|why| match why {
                NotPlaced::ToFind(names) => CapabilityError::NamesToFind { names },
                NotPlaced::Refused(detail) => CapabilityError::InvalidArguments { detail },
            })?;
        }
        Ok(self)
    }
}

/// `elevation` checked: what its grants name, each once, and its references,
/// within the bounds.
///
/// # Errors
///
/// Returns [`CapabilityError::InvalidArguments`] naming what is wrong.
pub fn check_elevation(elevation: &ProcessElevation) -> CapabilityResult<CheckedElevation> {
    let invalid = |detail: String| CapabilityError::InvalidArguments { detail };
    let mut checked = CheckedElevation::default();
    for grant in &elevation.grants {
        // A secret path's read, checked by [`check_secret_paths`].
        if grant.capability == "workspace.secret_path_read" {
            if grant.paths.is_empty() || !grant.destinations.is_empty() {
                return Err(invalid(
                    "a workspace.secret_path_read grant names at least one path, and no \
                     destination"
                        .to_owned(),
                ));
            }
            continue;
        }
        let capability = &grant.capability;
        type Read = fn(&str) -> oath_core::DomainResult<NetworkDestination>;
        let (destinations, read): (_, Read) = match capability.as_str() {
            "network.connect" => (&mut checked.destinations, str::parse),
            "network.lan" => (
                &mut checked.local_network,
                NetworkDestination::on_own_network,
            ),
            _ => {
                return Err(invalid(format!(
                    "a process's grants name network.connect, network.lan or \
                     workspace.secret_path_read alone, not {capability}; a secret is named in \
                     env_refs"
                )));
            }
        };
        if !grant.paths.is_empty() {
            return Err(invalid(format!(
                "a {capability} grant names destinations, not paths"
            )));
        }
        if grant.destinations.is_empty() {
            return Err(invalid(format!(
                "a {capability} grant names at least one destination"
            )));
        }
        for text in &grant.destinations {
            let destination =
                read(text).map_err(|error| invalid(format!("destination {text:?}: {error}")))?;
            if !destinations.contains(&destination) {
                destinations.push(destination);
            }
        }
    }
    let named = checked.destinations.len() + checked.local_network.len();
    if named > MAX_PROCESS_DESTINATIONS {
        return Err(invalid(format!(
            "a process names at most {MAX_PROCESS_DESTINATIONS} destinations; these grants name \
             {named}"
        )));
    }
    if elevation.env_refs.len() > MAX_SECRET_REFERENCES {
        return Err(invalid(format!(
            "a process names at most {MAX_SECRET_REFERENCES} secret references; env_refs names {}",
            elevation.env_refs.len()
        )));
    }
    for (variable, binding) in &elevation.env_refs {
        check_variable(variable).map_err(invalid)?;
        if binding.is_empty() {
            return Err(invalid(format!("{variable} names no binding")));
        }
        checked.references.push((variable.clone(), binding.clone()));
    }
    Ok(checked)
}

/// The secret paths `elevation`'s grants name, each once, within
/// [`MAX_PROCESS_SECRET_PATHS`], each a path relative to the workspace's
/// root that `secrets` takes for a secret path: a path that is none is masked
/// by nothing, and asking a person about it would be a question with nothing
/// behind it.
///
/// # Errors
///
/// Returns [`CapabilityError::InvalidArguments`] naming what is wrong.
pub fn check_secret_paths(
    elevation: &ProcessElevation,
    secrets: &crate::secret_paths::SecretRules,
) -> CapabilityResult<Vec<String>> {
    let invalid = |detail: String| CapabilityError::InvalidArguments { detail };
    let mut paths: Vec<String> = Vec::new();
    for grant in &elevation.grants {
        if grant.capability != "workspace.secret_path_read" {
            continue;
        }
        for path in &grant.paths {
            let path = path.trim_start_matches("./").to_owned();
            if oath_core::capability::ResourceScope::workspace_path(
                oath_core::ids::WorkspaceId::generate(),
                &path,
            )
            .is_none()
            {
                return Err(invalid(format!(
                    "secret path {path:?} is not a path relative to the workspace's root"
                )));
            }
            if !secrets.is_secret(&path) {
                return Err(invalid(format!(
                    "{path} is not a secret path, so the sandbox masks nothing there and \
                     needs no grant to read it"
                )));
            }
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
    }
    if paths.len() > MAX_PROCESS_SECRET_PATHS {
        return Err(invalid(format!(
            "a process names at most {MAX_PROCESS_SECRET_PATHS} secret paths; these grants name {}",
            paths.len()
        )));
    }
    Ok(paths)
}

/// Whether `variable` may hold a secret: `[A-Z_][A-Z0-9_]*`, at most
/// [`MAX_VARIABLE_BYTES`], none the sandbox sets ([`is_reserved_variable`])
/// and no `LD_*`, which would let a value choose what the dynamic loader
/// runs.
///
/// # Errors
///
/// Returns why not, naming the variable.
pub fn check_variable(variable: &str) -> Result<(), String> {
    let mut bytes = variable.bytes();
    let well_formed = bytes
        .next()
        .is_some_and(|b| b.is_ascii_uppercase() || b == b'_')
        && bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if !well_formed || variable.len() > MAX_VARIABLE_BYTES {
        return Err(format!(
            "{variable:?} is not a variable a reference may name: [A-Z_][A-Z0-9_]*, at most \
             {MAX_VARIABLE_BYTES} bytes"
        ));
    }
    if variable.starts_with("LD_") {
        return Err(format!(
            "{variable} is the dynamic loader's, which no reference may set"
        ));
    }
    if is_reserved_variable(variable) {
        return Err(format!(
            "{variable} is set by the sandbox itself, which no reference may replace"
        ));
    }
    Ok(())
}

/// What `exec` returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecOutcome {
    /// The program that ran.
    pub program: String,
    /// The exit status, absent when a signal ended the process or it timed out.
    pub exit_code: Option<i32>,
    /// How long it took, in milliseconds.
    pub duration_ms: u64,
    /// Whether the timeout stopped it.
    pub timed_out: bool,
    /// Whether a cancellation of the work it served stopped it. Left out when
    /// it was not, as it is from every outcome recorded before this field
    /// existed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cancelled: bool,
    /// A bounded human-readable summary.
    pub summary: String,
    /// Standard output, inline or as an artifact.
    pub stdout: ResultPayload,
    /// Standard error, likewise.
    pub stderr: ResultPayload,
    /// The protected paths it created that the host set aside when it ended,
    /// which `summary` tells too. Left out when there were none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected_paths: Vec<oath_core::event::ProtectedPathFound>,
    /// The limit its sandbox reached, as its end records it: `MEMORY` when the
    /// kernel ended the whole sandbox at its memory bound, `TASKS` when a
    /// process it started was refused at its task bound. `summary` tells it
    /// too, so an agent does not take an ending at a bound for a signal of its
    /// own making. Left out when none was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_reached: Option<oath_core::process::LimitReached>,
    /// Each toolchain folder the person declared that its sandbox did not
    /// bind, and why, which `summary` tells too, so an agent whose program is
    /// not found learns the reason. Left out when none was.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub toolchain_left_out: Vec<crate::sandbox::toolchain::LeftOutFolder>,
}

impl ExecOutcome {
    /// Whether the process reported success.
    #[must_use]
    pub fn succeeded(&self) -> bool {
        self.exit_code == Some(0) && !self.timed_out
    }
}

/// Running processes, behind the broker.
#[async_trait]
/// Two forms, as for the filesystem: authorize and then run, so the runtime can
/// journal the authorization in between, or both in one call.
pub trait ProcessCapability: Send + Sync + std::fmt::Debug {
    /// Find `names` on its person's own network, for a question to say where each
    /// is: those an authorization was refused for want of
    /// ([`CapabilityError::NamesToFind`]).
    async fn find(&self, names: &[NetworkDestination]);

    /// Authorize running a process, and what it asks for itself
    /// (`elevation`): every request decided now, each refusal or question as
    /// any request's is. A Python kernel's authorization asks for nothing
    /// beyond running.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::Denied`] if authority refuses, and
    /// [`CapabilityError::InvalidArguments`] for an elevation out of bounds,
    /// malformed, naming no binding for processes, or a child's.
    fn authorize_exec(
        &self,
        context: &CapabilityContext,
        elevation: &ProcessElevation,
    ) -> CapabilityResult<Authorization>;

    /// Run one process to completion, under an authorization, ending it early
    /// if `cancel` becomes `true`, and marking it dispatched through `mark`
    /// immediately before it is spawned.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::NotAuthorized`] if the authorization does not
    /// cover it, [`CapabilityError::Timeout`] if the child outran its limit,
    /// [`CapabilityError::Cancelled`] if it was ended by a cancellation, each
    /// carrying its outcome as far as it went, what it printed before its
    /// sandbox was ended, and [`CapabilityError::ProcessFailed`] if it could
    /// not be started.
    async fn exec_authorized(
        &self,
        authorization: Authorization,
        request: &ExecRequest,
        cancel: Option<tokio::sync::watch::Receiver<bool>>,
        mark: &mut dyn DispatchMark,
    ) -> CapabilityResult<ExecOutcome>;

    /// Authorize starting a long-running process (`process.spawn_background`),
    /// and what it asks for itself, as [`ProcessCapability::authorize_exec`].
    ///
    /// # Errors
    ///
    /// As [`ProcessCapability::authorize_exec`].
    fn authorize_start(
        &self,
        context: &CapabilityContext,
        elevation: &ProcessElevation,
    ) -> CapabilityResult<Authorization>;

    /// Start a long-running process under an authorization, marking it
    /// dispatched through `mark` immediately before it is spawned.
    ///
    /// # Errors
    ///
    /// As [`ProcessCapability::exec_authorized`], less the timeout.
    async fn start_authorized(
        &self,
        authorization: Authorization,
        request: &StartRequest,
        mark: &mut dyn DispatchMark,
    ) -> CapabilityResult<StartOutcome>;

    /// Authorize `control`, with the capability it needs.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::Denied`] if authority refuses.
    fn authorize_control(
        &self,
        context: &CapabilityContext,
        control: &ProcessControl,
    ) -> CapabilityResult<Authorization>;

    /// Act on a started process under an authorization. A write to its
    /// input, a signal and a stop are marked dispatched through `mark`
    /// immediately before they reach it; a read or a status changes nothing
    /// and is not.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::NotAuthorized`] if the authorization does
    /// not cover it, and [`CapabilityError::InvalidArguments`] for a process
    /// this agent did not start, or one that cannot take the request.
    async fn control_authorized(
        &self,
        authorization: Authorization,
        control: &ProcessControl,
        mark: &mut dyn DispatchMark,
    ) -> CapabilityResult<ControlOutcome>;

    /// End each process `owner` started that still runs holding network
    /// `task_id`'s private-data taint did not answer, its own grants
    /// revoked first, and return those ended
    /// ([`crate::supervisor::ProcessSupervisor::end_networks_before_taint`]):
    /// the host's own act once the task is tainted, under no agent's authority.
    ///
    /// Required, with no default: an implementation that holds processes
    /// says how it ends them, rather than leave a network a taint should
    /// have ended in force.
    async fn end_networks_before_taint(
        &self,
        task_id: oath_core::ids::TaskId,
        owner: crate::background::Starter,
    ) -> Vec<oath_core::ids::ProcessId>;

    /// Whether any of `process_ids`, each the caller's, has ended, under an
    /// authorization for [`ProcessControl::Wait`]: whether a `process.wait`
    /// answers at once or its turn waits durably for one to end. Reads only, so
    /// the authorization is borrowed rather than spent; the call itself is
    /// [`ProcessCapability::control_authorized`] when it runs.
    ///
    /// The default refuses: an implementation that holds no processes has
    /// none to wait on.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::NotAuthorized`] if the authorization does
    /// not cover `process.spawn_background`, [`CapabilityError::NotFound`]
    /// for a process this agent did not start, and
    /// [`CapabilityError::UnsupportedOperation`] from the default.
    fn any_ended(
        &self,
        authorization: &Authorization,
        process_ids: &[oath_core::ids::ProcessId],
    ) -> CapabilityResult<bool> {
        let _ = (authorization, process_ids);
        Err(CapabilityError::UnsupportedOperation {
            detail: "this process capability holds no processes to wait on".to_owned(),
        })
    }

    /// The workspace access a Python kernel runs with, under an
    /// authorization to run a process (running Python is `process.exec`).
    ///
    /// The kernel is a process like any other, so its sandbox is derived the
    /// way `exec`'s is. The default refuses: an implementation that has not
    /// said how its processes are confined runs no kernel.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::NotAuthorized`] if the authorization does
    /// not cover `process.exec`, and [`CapabilityError::UnsupportedOperation`]
    /// from the default.
    fn python_access(&self, authorization: &Authorization) -> CapabilityResult<WorkspaceAccess> {
        let _ = authorization;
        Err(CapabilityError::UnsupportedOperation {
            detail: "this process capability runs no Python kernel".to_owned(),
        })
    }

    /// Run one process to completion.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::Denied`] if authority refuses, and otherwise
    /// as [`ProcessCapability::exec_authorized`].
    async fn exec(
        &self,
        context: &CapabilityContext,
        request: &ExecRequest,
    ) -> CapabilityResult<ExecOutcome> {
        let authorization = self.authorize_exec(context, &request.elevation)?;
        self.exec_authorized(authorization, request, None, &mut Unjournaled)
            .await
    }
}

fn exec_capability() -> Capability {
    "process.exec"
        .parse()
        .expect("process.exec is a valid capability")
}

fn spawn_background_capability() -> Capability {
    "process.spawn_background"
        .parse()
        .expect("process.spawn_background is a valid capability")
}

fn signal_capability() -> Capability {
    "process.signal"
        .parse()
        .expect("process.signal is a valid capability")
}

fn network_lan_capability() -> Capability {
    "network.lan"
        .parse()
        .expect("network.lan is a valid capability")
}

fn network_connect_capability() -> Capability {
    "network.connect"
        .parse()
        .expect("network.connect is a valid capability")
}

fn secrets_use_capability() -> Capability {
    "secrets.use"
        .parse()
        .expect("secrets.use is a valid capability")
}

fn secrets_reveal_capability() -> Capability {
    "secrets.reveal"
        .parse()
        .expect("secrets.reveal is a valid capability")
}

/// How long a stop waits for a process to end on its own after being asked,
/// when the caller names no grace.
///
/// **Provisional.** Long enough for a server to close its connections, short
/// enough that a stop is not a wait.
pub const DEFAULT_STOP_GRACE_MS: u64 = 5_000;

/// The longest grace a caller may ask for. **Provisional**, a bound on a
/// bound, as [`MAX_TIMEOUT_MS`] is.
pub const MAX_STOP_GRACE_MS: u64 = 60_000;

/// The most processes one `process.wait` names.
///
/// **Provisional**: as many as a session may have running at once, so a wait
/// can name every one.
pub const MAX_WAITED: usize = crate::background::MAX_RUNNING;

/// The most standard input one write carries. **Provisional**: a write is a
/// tool argument, which an event bounds.
pub const MAX_STDIN_BYTES: usize = 64 * 1024;

/// A request to start a long-running process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartRequest {
    /// The program and its arguments, as for `exec`.
    pub argv: Vec<String>,
    /// The workspace-relative directory to run in. Defaults to the root.
    pub cwd: Option<String>,
    /// What the process asks for itself, as for `exec`.
    #[serde(flatten)]
    pub elevation: ProcessElevation,
}

/// What `process.start` returns: the handle's identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartOutcome {
    /// The registered process.
    pub process_id: oath_core::ids::ProcessId,
    /// The program it runs.
    pub program: String,
    /// Each toolchain folder the person declared that its sandbox did not
    /// bind, and why. Left out when none was.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub toolchain_left_out: Vec<crate::sandbox::toolchain::LeftOutFolder>,
}

/// What may be asked of a started process, and the capability each needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProcessControl {
    /// Read its output from cursors. `process.spawn_background`.
    Read {
        /// Which process.
        process_id: oath_core::ids::ProcessId,
        /// Where to read standard output from; the start when absent.
        #[serde(default)]
        stdout_from: u64,
        /// Where to read standard error from.
        #[serde(default)]
        stderr_from: u64,
        /// The most of each stream to return.
        max_bytes: Option<usize>,
    },
    /// Write to its standard input. `process.spawn_background`.
    Stdin {
        /// Which process.
        process_id: oath_core::ids::ProcessId,
        /// What to write.
        data: String,
        /// Close standard input after.
        #[serde(default)]
        close: bool,
    },
    /// Where it is. `process.spawn_background`.
    Status {
        /// Which process.
        process_id: oath_core::ids::ProcessId,
    },
    /// Signal it. `process.signal`.
    Signal {
        /// Which process.
        process_id: oath_core::ids::ProcessId,
        /// Which signal.
        signal: crate::sandbox::ProcessSignal,
    },
    /// Ask it to end, and end it after a grace. `process.signal`.
    Stop {
        /// Which process.
        process_id: oath_core::ids::ProcessId,
        /// How long to wait before ending it.
        grace_ms: Option<u64>,
    },
    /// Where each of several is, read at once: what `process.wait` answers
    /// with once any has ended. It waits for nothing itself; a turn's wait
    /// for one to end is the runtime's, durable in the ledger.
    /// `process.spawn_background`, as a status is.
    Wait {
        /// Which processes, at least one and at most [`MAX_WAITED`].
        process_ids: Vec<oath_core::ids::ProcessId>,
    },
}

impl ProcessControl {
    /// The capability this control needs.
    #[must_use]
    pub fn capability(&self) -> Capability {
        match self {
            Self::Read { .. } | Self::Stdin { .. } | Self::Status { .. } | Self::Wait { .. } => {
                spawn_background_capability()
            }
            Self::Signal { .. } | Self::Stop { .. } => signal_capability(),
        }
    }
}

/// What a control returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlOutcome {
    /// Output read, and where the process is.
    Read {
        /// Standard output from its cursor.
        stdout: crate::background::StreamRead,
        /// Standard error from its cursor.
        stderr: crate::background::StreamRead,
        /// Where it is.
        report: crate::background::Report,
    },
    /// Written.
    Written,
    /// Signalled.
    Signalled,
    /// Where it is, after a status or a stop.
    Report(crate::background::Report),
    /// Where each is, after a wait, in the order asked.
    Reports(Vec<crate::background::Report>),
}

/// The extensions' directories an agent's processes see, read-only: an
/// active declarative skill's at `/oath/skills/<name>`. Asked again for every
/// launch, so a skill activated during a task is there for its next process.
/// Never asked for a kernel.
pub trait ProcessMounts: Send + Sync + std::fmt::Debug {
    /// What a process `context` launches sees besides its workspace.
    ///
    /// # Errors
    ///
    /// Returns the error that kept them from being read; the process is not
    /// launched without them.
    fn mounts(&self, context: &CapabilityContext) -> CapabilityResult<Vec<ExtensionMount>>;
}

/// The local implementation: authority from the broker, confinement from the
/// supervisor.
#[derive(Debug)]
pub struct LocalProcess {
    root: WorkspaceRoot,
    broker: Arc<dyn CapabilityBroker>,
    supervisor: Arc<ProcessSupervisor>,
    /// The view `root` is, when it is a child's: its requests name the view.
    view: Option<oath_core::ids::WorkspaceId>,
    /// Whether that view is `EPHEMERAL`, and so mounted read-write whatever
    /// the grants (as amended).
    ephemeral: bool,
    /// The extensions' directories its processes see, when any may.
    mounts: Option<Arc<dyn ProcessMounts>>,
    /// The paths its root's policy files classify as protected, bound
    /// read-only over a writable workspace unless its agent holds standing
    /// authority to write them.
    classified: crate::protected::ClassifiedPaths,
    /// Where its processes' secret references are resolved, for a delegated
    /// worker's through stand-ins alone; `None` refuses every reference.
    secrets: Option<Arc<dyn crate::process_secrets::ProcessSecrets>>,
    /// The loopback and the `/tmp` its processes share with one another; `None`
    /// gives each its own.
    shared: Option<Sharing>,
}

/// What one agent's processes share, made or to be made.
#[derive(Debug)]
enum Sharing {
    /// A delegated program's, made as it was set to work.
    Made(crate::sandbox::shared::Shared),
    /// An agent's of this host's.
    Own(Arc<crate::sandbox::shared::Own>),
}

impl LocalProcess {
    /// Build a process capability rooted at `root`.
    #[must_use]
    pub fn new(
        root: WorkspaceRoot,
        broker: Arc<dyn CapabilityBroker>,
        supervisor: Arc<ProcessSupervisor>,
    ) -> Self {
        Self {
            root,
            broker,
            supervisor,
            view: None,
            ephemeral: false,
            mounts: None,
            classified: crate::protected::ClassifiedPaths::none(),
            secrets: None,
            shared: None,
        }
    }

    /// The same capability, its processes' secret references resolved by
    /// `secrets`: for a delegated worker's, those used through a stand-in.
    #[must_use]
    pub fn with_secrets(
        mut self,
        secrets: Arc<dyn crate::process_secrets::ProcessSecrets>,
    ) -> Self {
        self.secrets = Some(secrets);
        self
    }

    /// Authorize `base`, the capability running the process needs, and what
    /// the process asks for itself.
    ///
    /// Asking for nothing, this is `base` alone, as before. Otherwise: a
    /// delegated worker's call naming a secret path, or a credential that
    /// gives its value, is refused; the elevation is checked; each reference's
    /// binding is found and a revoked one refused, and a stand-in's
    /// destinations join those the process asks `network.connect` over,
    /// within the same bound, and each name of its person's own network is given
    /// the addresses it was found at; the process's identity is minted, for the
    /// grants to name; `secret.reveal.requested` is recorded for each value
    /// asked for, before any decision; and `base`, `network.connect` over
    /// every destination, `secrets.reveal` over each binding giving a value
    /// and `secrets.use` over each giving a stand-in are decided together,
    /// each for the process.
    fn authorize_process(
        &self,
        context: &CapabilityContext,
        base: Capability,
        elevation: &ProcessElevation,
    ) -> CapabilityResult<Authorization> {
        let scoped = self.scoped(context);
        if elevation.is_empty() {
            return scoped.authorize_all(self.broker.as_ref(), &[base]);
        }
        let checked = check_elevation(elevation)?.placed(self.supervisor.own_network())?;
        let secret_paths = check_secret_paths(elevation, &self.classified.secrets().rules())?;
        if self.view.is_some() {
            if !secret_paths.is_empty() {
                return Err(CapabilityError::InvalidArguments {
                    detail: WORKER_SECRET_PATH_REFUSED.to_owned(),
                });
            }
            for (_, name) in &checked.references {
                let gives_its_value = match &self.secrets {
                    Some(source) => source.binding(name)?.is_some_and(|b| b.reveal),
                    None => false,
                };
                if gives_its_value {
                    return Err(CapabilityError::InvalidArguments {
                        detail: worker_value_refused(name),
                    });
                }
            }
        }
        authorize_elevated(
            &scoped,
            self.broker.as_ref(),
            self.secrets.as_deref(),
            self.supervisor.next_process_id(),
            vec![scoped.request_for(&base)],
            checked,
            secret_paths,
            None,
        )
    }

    /// What the process `authorization` launches holds of its own, its
    /// values read now, at its launch, and a stand-in made now for each
    /// binding that gives one, with the credential it stands for, which its
    /// gateway alone is given.
    async fn elevated(
        &self,
        authorization: &Authorization,
    ) -> CapabilityResult<crate::supervisor::Elevated> {
        let elevated = elevate(authorization, self.secrets.as_deref())?;
        let shared = match &self.shared {
            None => None,
            Some(Sharing::Made(shared)) => Some(shared.clone()),
            // Without it a command runs as well, and reaches no other's
            // server.
            Some(Sharing::Own(own)) => match own.get().await {
                Ok(shared) => Some(shared),
                Err(error) => {
                    tracing::warn!(%error, "an agent's commands share no loopback");
                    None
                }
            },
        };
        Ok(crate::supervisor::Elevated { shared, ..elevated })
    }

    /// The same capability, its processes sharing `loopback` with one another:
    /// one delegated worker's, so that a test reaches the server started
    /// before it.
    #[must_use]
    pub fn sharing(mut self, loopback: crate::sandbox::shared::Shared) -> Self {
        self.shared = Some(Sharing::Made(loopback));
        self
    }

    /// The same capability, its processes sharing `own` with one another, made
    /// when the first of them needs it: one agent's of this host's.
    #[must_use]
    pub fn sharing_its_own(mut self, own: Arc<crate::sandbox::shared::Own>) -> Self {
        self.shared = Some(Sharing::Own(own));
        self
    }

    /// The same capability, its processes' writable workspaces protecting
    /// the paths `classified` names as well as the fixed two.
    #[must_use]
    pub fn with_classified(mut self, classified: crate::protected::ClassifiedPaths) -> Self {
        self.classified = classified;
        self
    }

    /// What its processes' writable workspaces protect: the fixed two, the
    /// classified paths, and those its agent's standing grants leave
    /// writable.
    fn protection(&self) -> crate::protected::Protection {
        crate::protected::Protection::classified(self.classified.clone())
            .granting(Arc::clone(&self.broker))
    }

    /// The same capability, its processes seeing what `mounts` says as well
    /// as their workspace.
    #[must_use]
    pub fn with_mounts(mut self, mounts: Arc<dyn ProcessMounts>) -> Self {
        self.mounts = Some(mounts);
        self
    }

    /// The extensions' directories a process `context` launches sees.
    fn extensions(&self, context: &CapabilityContext) -> CapabilityResult<Vec<ExtensionMount>> {
        let mut out = match &self.mounts {
            Some(mounts) => mounts.mounts(context)?,
            None => Vec::new(),
        };
        // And what its worker's commands are all shown.
        out.extend(
            self.shared
                .iter()
                .filter_map(|shared| match shared {
                    Sharing::Made(shared) => Some(shared.shows()),
                    // What an agent of this host's is shown is its mounts'.
                    Sharing::Own(_) => None,
                })
                .flatten()
                .cloned(),
        );
        Ok(out)
    }

    /// The same capability over a child's view: `root` is the view's
    /// directory, every authorization it asks for names the view, and an
    /// `EPHEMERAL` one is mounted read-write.
    #[must_use]
    pub const fn in_view(mut self, view: oath_core::ids::WorkspaceId, ephemeral: bool) -> Self {
        self.view = Some(view);
        self.ephemeral = ephemeral;
        self
    }

    /// `context`, naming this capability's view when it has one.
    fn scoped(&self, context: &CapabilityContext) -> CapabilityContext {
        match self.view {
            Some(workspace_id) => CapabilityContext {
                workspace_id,
                ..*context
            },
            None => *context,
        }
    }

    /// How the workspace is mounted for a process `context` runs.
    fn access(&self, context: &CapabilityContext) -> WorkspaceAccess {
        WorkspaceAccess::derive(self.broker.as_ref(), context).in_ephemeral_view(self.ephemeral)
    }

    /// The directory inside the sandbox that `cwd` names.
    fn sandbox_cwd(
        &self,
        cwd: Option<&String>,
        access: WorkspaceAccess,
    ) -> CapabilityResult<String> {
        let Some(relative) = cwd else {
            return Ok(match access {
                WorkspaceAccess::Hidden => HOME_TARGET.to_owned(),
                _ => WORKSPACE_TARGET.to_owned(),
            });
        };
        if access == WorkspaceAccess::Hidden {
            return Err(CapabilityError::InvalidArguments {
                detail: "cwd names a workspace directory, and this agent holds no \
                         filesystem.read, so the workspace is not visible to the process"
                    .to_owned(),
            });
        }
        let resolved = self.root.resolve(relative)?;
        if !resolved.is_dir() {
            return Err(CapabilityError::PathNotFound {
                path: relative.clone(),
            });
        }
        let inside = self.root.relativize(&resolved).ok_or_else(|| {
            CapabilityError::PathOutsideWorkspace {
                path: relative.clone(),
            }
        })?;
        Ok(workspace_path(&inside))
    }
}

/// The longest command this build registers, in bytes of program and
/// arguments together.
///
/// **Provisional.** The command is recorded whole in `process.started` and the
/// `processes` row, and an event payload is bounded. 16 KiB is far beyond any
/// command a person would type and a quarter of the payload bound.
pub const MAX_COMMAND_BYTES: usize = 16 * 1024;

#[async_trait]
impl ProcessCapability for LocalProcess {
    async fn find(&self, names: &[NetworkDestination]) {
        if let Some(own) = self.supervisor.own_network() {
            own.find(names).await;
        }
    }

    fn authorize_exec(
        &self,
        context: &CapabilityContext,
        elevation: &ProcessElevation,
    ) -> CapabilityResult<Authorization> {
        self.authorize_process(context, exec_capability(), elevation)
    }

    fn authorize_start(
        &self,
        context: &CapabilityContext,
        elevation: &ProcessElevation,
    ) -> CapabilityResult<Authorization> {
        self.authorize_process(context, spawn_background_capability(), elevation)
    }

    async fn start_authorized(
        &self,
        authorization: Authorization,
        request: &StartRequest,
        mark: &mut dyn DispatchMark,
    ) -> CapabilityResult<StartOutcome> {
        authorization.require(&[spawn_background_capability()])?;
        let (program, arguments) = command_of(&request.argv)?;
        let context = *authorization.context();
        let access = self.access(&context);
        let cwd = self.sandbox_cwd(request.cwd.as_ref(), access)?;
        let extensions = self.extensions(&context)?;
        let elevated = self.elevated(&authorization).await?;
        let started = self
            .supervisor
            .start(Launch {
                context: &context,
                access,
                workspace_root: self.root.path(),
                cwd,
                command: CommandLine {
                    program: program.clone(),
                    args: arguments.to_vec(),
                },
                // Not waited for: it runs until it exits or is stopped.
                timeout: std::time::Duration::MAX,
                cancel: None,
                python_runtime: None,
                extensions,
                dispatch: Some(mark),
                protection: self.protection(),
                elevated,
            })
            .await?;
        Ok(StartOutcome {
            process_id: started.process_id,
            program: program.clone(),
            toolchain_left_out: crate::sandbox::toolchain::LeftOutFolder::all(
                &started.toolchain_left_out,
            ),
        })
    }

    fn authorize_control(
        &self,
        context: &CapabilityContext,
        control: &ProcessControl,
    ) -> CapabilityResult<Authorization> {
        self.scoped(context)
            .authorize_all(self.broker.as_ref(), &[control.capability()])
    }

    async fn control_authorized(
        &self,
        authorization: Authorization,
        control: &ProcessControl,
        mark: &mut dyn DispatchMark,
    ) -> CapabilityResult<ControlOutcome> {
        authorization.require(&[control.capability()])?;
        let owner = crate::background::Starter::from(authorization.context());
        let held = self.supervisor.held();
        let held_error = |error: crate::background::HeldError| match error {
            crate::background::HeldError::NotFound(_) => CapabilityError::NotFound {
                detail: error.to_string(),
            },
            other => CapabilityError::InvalidArguments {
                detail: other.to_string(),
            },
        };
        match control {
            ProcessControl::Read {
                process_id,
                stdout_from,
                stderr_from,
                max_bytes,
            } => {
                let (stdout, stderr, report) = held
                    .read(
                        *process_id,
                        owner,
                        *stdout_from,
                        *stderr_from,
                        max_bytes.unwrap_or(crate::background::MAX_READ_BYTES / 4),
                    )
                    .map_err(held_error)?;
                Ok(ControlOutcome::Read {
                    stdout,
                    stderr,
                    report,
                })
            }
            ProcessControl::Stdin {
                process_id,
                data,
                close,
            } => {
                if data.len() > MAX_STDIN_BYTES {
                    return Err(CapabilityError::InvalidArguments {
                        detail: format!(
                            "one write carries at most {MAX_STDIN_BYTES} bytes; this is {}",
                            data.len()
                        ),
                    });
                }
                mark.dispatched(Vec::new())?;
                held.write(*process_id, owner, data.as_bytes(), *close)
                    .await
                    .map_err(held_error)?;
                Ok(ControlOutcome::Written)
            }
            ProcessControl::Status { process_id } => Ok(ControlOutcome::Report(
                held.report(*process_id, owner).map_err(held_error)?,
            )),
            ProcessControl::Wait { process_ids } => {
                let process_ids = waited(process_ids)?;
                Ok(ControlOutcome::Reports(
                    process_ids
                        .iter()
                        .map(|process_id| held.report(*process_id, owner))
                        .collect::<Result<_, _>>()
                        .map_err(held_error)?,
                ))
            }
            ProcessControl::Signal { process_id, signal } => {
                mark.dispatched(Vec::new())?;
                held.signal(*process_id, owner, *signal)
                    .map_err(held_error)?;
                Ok(ControlOutcome::Signalled)
            }
            ProcessControl::Stop {
                process_id,
                grace_ms,
            } => {
                let grace = grace_ms.unwrap_or(DEFAULT_STOP_GRACE_MS);
                if grace > MAX_STOP_GRACE_MS {
                    return Err(CapabilityError::InvalidArguments {
                        detail: format!("grace may be at most {MAX_STOP_GRACE_MS} milliseconds"),
                    });
                }
                if !held.holds(*process_id, owner) {
                    // Ended on a predecessor host, or let go: its record says
                    // how, and there is nothing left to stop.
                    return Ok(ControlOutcome::Report(
                        held.report(*process_id, owner).map_err(held_error)?,
                    ));
                }
                mark.dispatched(Vec::new())?;
                Ok(ControlOutcome::Report(
                    held.stop(*process_id, owner, std::time::Duration::from_millis(grace))
                        .await
                        .map_err(held_error)?,
                ))
            }
        }
    }

    async fn end_networks_before_taint(
        &self,
        task_id: oath_core::ids::TaskId,
        owner: crate::background::Starter,
    ) -> Vec<oath_core::ids::ProcessId> {
        let owner = crate::background::Starter {
            workspace_id: self.view.unwrap_or(owner.workspace_id),
            ..owner
        };
        self.supervisor
            .end_networks_before_taint(task_id, owner)
            .await
    }

    fn any_ended(
        &self,
        authorization: &Authorization,
        process_ids: &[oath_core::ids::ProcessId],
    ) -> CapabilityResult<bool> {
        authorization.require(&[spawn_background_capability()])?;
        let owner = crate::background::Starter::from(authorization.context());
        let held = self.supervisor.held();
        let mut ended = false;
        // Every one is looked up, so another agent's is not found whether or
        // not one before it has ended.
        for process_id in waited(process_ids)? {
            let report =
                held.report(process_id, owner)
                    .map_err(|error| CapabilityError::NotFound {
                        detail: error.to_string(),
                    })?;
            ended |= report.status.is_terminal();
        }
        Ok(ended)
    }

    fn python_access(&self, authorization: &Authorization) -> CapabilityResult<WorkspaceAccess> {
        authorization.require(&[exec_capability()])?;
        Ok(self.access(authorization.context()))
    }

    async fn exec_authorized(
        &self,
        authorization: Authorization,
        request: &ExecRequest,
        cancel: Option<tokio::sync::watch::Receiver<bool>>,
        mark: &mut dyn DispatchMark,
    ) -> CapabilityResult<ExecOutcome> {
        authorization.require(&[exec_capability()])?;
        let (program, arguments) = command_of(&request.argv)?;
        let timeout_ms = request.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
        // One nobody waits out may take longer.
        let most = if request.wait_seconds.is_some() {
            MAX_UNWAITED_TIMEOUT_MS
        } else {
            MAX_TIMEOUT_MS
        };
        if timeout_ms == 0 || timeout_ms > most {
            return Err(CapabilityError::InvalidArguments {
                detail: format!("timeout must be between 1 and {most} milliseconds"),
            });
        }

        let context = *authorization.context();
        let mut access = self.access(&context);
        let mut elevated = self.elevated(&authorization).await?;
        if request.reads_only {
            request.checked()?;
            if access == WorkspaceAccess::ReadWrite {
                access = WorkspaceAccess::ReadOnly;
            }
            // Nor the servers a worker's other commands keep, which it could change.
            elevated.shared = None;
        }
        let cwd = self.sandbox_cwd(request.cwd.as_ref(), access)?;
        let extensions = self.extensions(&context)?;

        let supervised = self
            .supervisor
            .run(Launch {
                context: &context,
                access,
                workspace_root: self.root.path(),
                cwd,
                command: CommandLine {
                    program: program.clone(),
                    args: arguments.to_vec(),
                },
                timeout: std::time::Duration::from_millis(timeout_ms),
                cancel,
                python_runtime: None,
                extensions,
                dispatch: Some(mark),
                protection: self.protection(),
                elevated,
            })
            .await?;
        let stopped = supervised.stopped;
        let (out, err) = &supervised.kept;
        let (out_total, err_total) = supervised.produced;
        let truncated = out_total > out.len() as u64 || err_total > err.len() as u64;
        let mut summary = match stopped {
            None => summarize(program, supervised.exit_code, out, err),
            // Stopped by the supervisor: what it printed before then, its
            // tail where it stopped.
            Some(crate::supervisor::Stopped::Timeout) => summarize_as(
                program,
                &format!("was stopped at its timeout of {timeout_ms}ms"),
                out,
                err,
            ),
            Some(crate::supervisor::Stopped::Cancelled) => summarize_as(
                program,
                "was stopped when the work it served was cancelled",
                out,
                err,
            ),
        };
        // A bound its sandbox reached, as recorded.
        if let Some(limit) = supervised.limit_reached {
            summary.push('\n');
            summary.push_str(limit_notice(limit));
        }
        // Ended by the host, since what it is kept from could not be kept.
        if let Some(why) = &supervised.uncovered {
            summary.push('\n');
            summary.push_str(&uncovered_notice(why));
        }
        // What it created that the host set aside, told in its result.
        if let Some(notice) = crate::protected::notice(&supervised.protected_paths) {
            summary.push('\n');
            summary.push_str(&notice);
        }
        // Why it could not write where it is read-only, which its own error
        // does not say.
        if supervised.exit_code != Some(0)
            && let Some(notice) = crate::protected::read_only_notice(&supervised.read_only)
        {
            summary.push('\n');
            summary.push_str(&notice);
        }
        // A declared toolchain folder its sandbox left out, and why: the
        // program's own error would not say.
        let toolchain_left_out =
            crate::sandbox::toolchain::LeftOutFolder::all(&supervised.toolchain_left_out);
        if let Some(notice) = crate::sandbox::toolchain::left_out_notice(&toolchain_left_out) {
            summary.push('\n');
            summary.push_str(&notice);
        }
        if truncated {
            summary.push_str(&format!(
                "\n(output truncated: {out_total} bytes stdout and {err_total} bytes stderr \
                 were produced; the first {MAX_CAPTURED_OUTPUT_BYTES} of each were kept)"
            ));
        }

        let outcome = ExecOutcome {
            program: program.clone(),
            exit_code: supervised.exit_code,
            duration_ms: supervised.duration_ms,
            timed_out: stopped == Some(crate::supervisor::Stopped::Timeout),
            cancelled: stopped == Some(crate::supervisor::Stopped::Cancelled),
            summary,
            stdout: supervised.stdout,
            stderr: supervised.stderr,
            protected_paths: supervised.protected_paths,
            limit_reached: supervised.limit_reached,
            toolchain_left_out,
        };
        match stopped {
            None => Ok(outcome),
            // Ended by the supervisor because the work was cancelled. What it
            // did before then is not known, so like a timeout this is not a
            // failure the record may promise never happened; what it printed
            // until then is its outcome's.
            Some(crate::supervisor::Stopped::Cancelled) => Err(CapabilityError::Cancelled {
                outcome: Some(Box::new(outcome)),
            }),
            // The sandbox, and everything in it, has ended. What it did before
            // it ended is not known, which is why a timed-out operation is
            // `UNKNOWN` rather than `FAILED`; what it printed until then is
            // kept, so the model sees where it stopped.
            Some(crate::supervisor::Stopped::Timeout) => Err(CapabilityError::Timeout {
                after_ms: timeout_ms,
                outcome: Some(Box::new(outcome)),
            }),
        }
    }
}

/// Authorize what a process asks for itself: `requests`, those of the call
/// that launches it, and, each for the process `process_id`,
/// `network.connect` over `destinations` and every destination a stand-in's
/// binding declares, `secrets.reveal` over each binding giving a value and
/// `secrets.use` over each giving a stand-in.
///
/// Each reference's binding is found and a revoked one refused; a value
/// asked for is recorded `secret.reveal.requested` before any decision;
/// the whole is decided together, doubtful first. `launching` names the
/// extension whose launch the process is, for a local server's or a
/// skill's runner's.
#[allow(clippy::too_many_arguments)]
fn authorize_elevated(
    scoped: &CapabilityContext,
    broker: &dyn CapabilityBroker,
    secrets_source: Option<&dyn crate::process_secrets::ProcessSecrets>,
    process_id: ProcessId,
    mut requests: Vec<crate::broker::CapabilityRequest>,
    checked: CheckedElevation,
    secret_paths: Vec<String>,
    launching: Option<ExtensionId>,
) -> CapabilityResult<Authorization> {
    if scoped.operation.is_none() {
        return Err(CapabilityError::InvalidArguments {
            detail: "a process's own grants are asked for by an operation".to_owned(),
        });
    }
    let CheckedElevation {
        mut destinations,
        local_network,
        references,
    } = checked;
    let mut secrets: Vec<SecretReference> = Vec::with_capacity(references.len());
    for (variable, name) in references {
        let source = secrets_source.ok_or_else(|| CapabilityError::UnsupportedOperation {
            detail: "this host resolves no secret reference".to_owned(),
        })?;
        let binding = source
            .binding(&name)?
            .ok_or_else(|| CapabilityError::InvalidArguments {
                detail: format!(
                    "no credential binding for processes is named {name}; a person declares one \
                     in credentials.toml with process = true"
                ),
            })?;
        // A revoked binding refuses its next reference.
        if binding.status != CredentialStatus::Active {
            return Err(CapabilityError::InvalidArguments {
                detail: format!("credential binding {name} is revoked"),
            });
        }
        let form = if binding.reveal {
            SecretForm::Value
        } else if !binding.destinations.is_empty() {
            SecretForm::StandIn
        } else {
            return Err(CapabilityError::InvalidArguments {
                detail: format!(
                    "credential binding {name} declares neither destinations nor reveal"
                ),
            });
        };
        // A stand-in is swapped by the process's egress gateway at the
        // binding's destinations, in the form it declares, so the process
        // reaches them: they join its `network.connect`. A binding recorded
        // before its form was (migration 0036) has none, and gives nothing
        // until it is declared again.
        if form == SecretForm::StandIn {
            if binding.injection.is_none() {
                return Err(CapabilityError::InvalidArguments {
                    detail: format!(
                        "credential binding {name} declares no form for its credential in a \
                         request; a person declares one in credentials.toml with inject"
                    ),
                });
            }
            for destination in &binding.destinations {
                if !destinations.contains(destination) {
                    destinations.push(destination.clone());
                }
            }
        }
        secrets.push(SecretReference {
            variable,
            binding_id: binding.id,
            form,
        });
    }
    if destinations.len() > MAX_PROCESS_DESTINATIONS {
        return Err(CapabilityError::InvalidArguments {
            detail: format!(
                "a process names at most {MAX_PROCESS_DESTINATIONS} destinations; its grants and \
                 its stand-ins' bindings name {}",
                destinations.len()
            ),
        });
    }
    let for_process = |capability: Capability, resource_scope: ResourceScope| {
        let mut request = scoped.request_for(&capability);
        request.resource_scope = resource_scope;
        request.process = Some(process_id);
        request.launching = launching;
        request
    };
    if !destinations.is_empty() {
        requests.push(for_process(
            network_connect_capability(),
            ResourceScope::Network {
                destinations: destinations.clone(),
            },
        ));
    }
    if !local_network.is_empty() {
        requests.push(for_process(
            network_lan_capability(),
            ResourceScope::Network {
                destinations: local_network.clone(),
            },
        ));
    }
    // Each secret path its sandbox is to leave unmasked, asked as a process's
    // own read, which the built-in rule asks a person about.
    for path in &secret_paths {
        let scope = ResourceScope::workspace_path(scoped.workspace_id, path).ok_or_else(|| {
            CapabilityError::InvalidArguments {
                detail: format!(
                    "secret path {path:?} is not a path relative to the workspace's root"
                ),
            }
        })?;
        requests.push(for_process(crate::secret_paths::secret_path_read(), scope));
    }
    let mut asked: Vec<CredentialBindingId> = Vec::new();
    for reference in &secrets {
        if !asked.contains(&reference.binding_id) {
            asked.push(reference.binding_id);
            let capability = match reference.form {
                SecretForm::Value => secrets_reveal_capability(),
                SecretForm::StandIn => secrets_use_capability(),
            };
            requests.push(for_process(
                capability,
                ResourceScope::Credential {
                    binding_id: reference.binding_id,
                },
            ));
        }
    }
    // Recorded before any decision is made, for a value alone: a stand-in
    // reveals nothing.
    if let Some(source) = secrets_source {
        for reference in secrets.iter().filter(|r| r.form == SecretForm::Value) {
            source.reveal_requested(scoped, reference.binding_id, &reference.variable)?;
        }
    }
    // The secret paths it may read, which its sandbox leaves unmasked,
    // carried as a file tool's are.
    Ok(secret_paths.into_iter().fold(
        scoped
            .authorize_requests(broker, &requests)?
            .for_process(ProcessAuthority {
                process_id,
                destinations,
                local_network,
                secrets,
                extension_id: launching,
            }),
        Authorization::reading_secret,
    ))
}

/// Authorize the launch of `extension_id`'s process, a local MCP server or
/// an executable skill's runner, as `process_id`, holding what `declared`
/// says: its `network`, `local_network` and `env`, asked for as an `exec`'s `grants` and
/// `env_refs` are, each for that process alone. Built-in rules,
/// `network.connect`, `network.lan` and `secrets.use` are asked unless a person's
/// standing answer waives them, and `secrets.reveal` is asked each time and never
/// waived; while the task is tainted, the network is the taint rule's question
/// ([`crate::taint::OpenWorldSend::ExtensionNetwork`]).
///
/// Joined to the authorization of the call that needs the launch, so its
/// questions are asked, and its grants minted for the process, before
/// anything of the call is sent. `context` is the call's, with its
/// operation; `secrets` is the host's, a root agent's alone; and `own` is where
/// names on its person's own network were found.
///
/// # Errors
///
/// Returns [`CapabilityError::InvalidArguments`] for a declaration past a
/// process's bounds, a binding not found, revoked or without its form, and
/// a context with no operation; [`CapabilityError::UnsupportedOperation`]
/// for references on a host that resolves none; and the broker's refusal
/// or question, as for any request.
pub fn authorize_launch(
    context: &CapabilityContext,
    broker: &dyn CapabilityBroker,
    secrets: Option<&dyn crate::process_secrets::ProcessSecrets>,
    process_id: ProcessId,
    extension_id: ExtensionId,
    declared: &LaunchDeclaration,
    own: Option<&crate::egress::own_network::OwnNetwork>,
) -> CapabilityResult<Authorization> {
    let elevation = ProcessElevation {
        grants: [
            ("network.connect", &declared.network),
            ("network.lan", &declared.local_network),
        ]
        .into_iter()
        .filter(|(_, destinations)| !destinations.is_empty())
        .map(|(capability, destinations)| ProcessGrantRequest {
            capability: capability.to_owned(),
            destinations: destinations.iter().map(ToString::to_string).collect(),
            paths: Vec::new(),
        })
        .collect(),
        env_refs: declared.env.clone(),
    };
    let checked = check_elevation(&elevation)?.placed(own)?;
    // A launch's declaration names no secret path: its sandbox masks every
    // one.
    authorize_elevated(
        context,
        broker,
        secrets,
        process_id,
        Vec::new(),
        checked,
        Vec::new(),
        Some(extension_id),
    )
}

/// What the process `authorization` launches holds of its own, its values
/// read now, at its launch, and a stand-in made now for each binding that
/// gives one, with the credential it stands for, which its gateway alone is
/// given. Nothing for an authorization that names no process of its own.
///
/// # Errors
///
/// Returns [`CapabilityError::NotAuthorized`] when the authorization does
/// not cover what the process holds, and the source's errors for a binding
/// revoked since, or material that cannot be read.
pub fn elevate(
    authorization: &Authorization,
    secrets_source: Option<&dyn crate::process_secrets::ProcessSecrets>,
) -> CapabilityResult<crate::supervisor::Elevated> {
    let Some(process) = authorization.process() else {
        return Ok(crate::supervisor::Elevated::none());
    };
    if !process.destinations.is_empty() {
        authorization.require(&[network_connect_capability()])?;
    }
    if !process.local_network.is_empty() {
        authorization.require(&[network_lan_capability()])?;
    }
    let secret_paths = authorization.secret_paths().to_vec();
    if !secret_paths.is_empty() {
        authorization.require(&[crate::secret_paths::secret_path_read()])?;
    }
    let mut values = Vec::with_capacity(process.secrets.len());
    let mut stand_ins = Vec::new();
    if !process.secrets.is_empty() {
        if process.secrets.iter().any(|r| r.form == SecretForm::Value) {
            authorization.require(&[secrets_reveal_capability()])?;
        }
        if process
            .secrets
            .iter()
            .any(|r| r.form == SecretForm::StandIn)
        {
            authorization.require(&[secrets_use_capability()])?;
        }
        let source = secrets_source.ok_or_else(|| CapabilityError::UnsupportedOperation {
            detail: "this host resolves no secret reference".to_owned(),
        })?;
        for reference in &process.secrets {
            match reference.form {
                SecretForm::Value => {
                    values.push((reference.clone(), source.value(reference.binding_id)?));
                }
                SecretForm::StandIn => {
                    let (injection, destinations, credential) =
                        source.stand_in(reference.binding_id)?;
                    let token = crate::egress::stand_in::new_token()
                        .map_err(|detail| CapabilityError::ProcessFailed { detail })?;
                    values.push((
                        reference.clone(),
                        oath_core::secret::Secret::new(token.to_string()),
                    ));
                    stand_ins.push(crate::egress::stand_in::StandIn::new(
                        reference.binding_id,
                        token,
                        &credential,
                        injection,
                        destinations,
                    ));
                }
            }
        }
    }
    Ok(crate::supervisor::Elevated {
        process_id: Some(process.process_id),
        destinations: process.destinations.clone(),
        local_network: process.local_network.clone(),
        secrets: values,
        stand_ins,
        secret_paths,
        ..crate::supervisor::Elevated::none()
    })
}

/// What `extension_id`'s launch holds of its own, as `authorization`
/// authorized it ([`authorize_launch`]), read now ([`elevate`]); `None`
/// when the authorization names no launch of that extension, so a launch
/// it does not cover holds nothing and is refused by its caller.
///
/// # Errors
///
/// As [`elevate`].
pub fn launch_elevation(
    authorization: &Authorization,
    extension_id: ExtensionId,
    secrets: Option<&dyn crate::process_secrets::ProcessSecrets>,
) -> CapabilityResult<Option<crate::supervisor::Elevated>> {
    match authorization.process() {
        Some(process) if process.extension_id == Some(extension_id) => {
            elevate(authorization, secrets).map(Some)
        }
        _ => Ok(None),
    }
}

/// Whether `authorization` authorizes a launch of `extension_id`'s process
/// of its own ([`authorize_launch`]).
#[must_use]
pub fn authorizes_launch(authorization: &Authorization, extension_id: ExtensionId) -> bool {
    authorization
        .process()
        .is_some_and(|process| process.extension_id == Some(extension_id))
}

/// What an agent is told of a process the host ended since one of its sandbox's
/// covers could not be laid again, or what it kept out may have been taken in:
/// where a reached bound is ([`limit_notice`]).
#[must_use]
pub fn uncovered_notice(why: &str) -> String {
    format!("The host ended it: {why}. What it had done by then stays done.")
}

/// What an agent is told of a process its person stopped: where it asks how the
/// process is, and as its next turn begins.
pub const STOPPED_BY_PERSON: &str = "Your person stopped it. It did not fail: start it again only \
                                     if they ask you to.";

/// What an agent is told of a bound its process's sandbox reached: in `exec`'s
/// summary, and in a background process's report once it has ended.
#[must_use]
pub const fn limit_notice(limit: oath_core::process::LimitReached) -> &'static str {
    match limit {
        oath_core::process::LimitReached::Memory => {
            "Its sandbox reached its memory limit, and the host's kernel ended every process \
             in it."
        }
        oath_core::process::LimitReached::Tasks => {
            "Its sandbox reached its limit on processes, and a process it tried to start was \
             refused."
        }
    }
}

/// The program and its arguments from an argument vector, checked.
/// The processes a wait names, each once, in the order first named: at
/// least one and at most [`MAX_WAITED`].
fn waited(
    process_ids: &[oath_core::ids::ProcessId],
) -> CapabilityResult<Vec<oath_core::ids::ProcessId>> {
    let mut unique = Vec::with_capacity(process_ids.len());
    for process_id in process_ids {
        if !unique.contains(process_id) {
            unique.push(*process_id);
        }
    }
    if unique.is_empty() || unique.len() > MAX_WAITED {
        return Err(CapabilityError::InvalidArguments {
            detail: format!("a wait names between 1 and {MAX_WAITED} processes"),
        });
    }
    Ok(unique)
}

fn command_of(argv: &[String]) -> CapabilityResult<(&String, &[String])> {
    let Some((program, arguments)) = argv.split_first() else {
        return Err(CapabilityError::InvalidArguments {
            detail: "argv is empty; the first element is the program".to_owned(),
        });
    };
    if program.is_empty() {
        return Err(CapabilityError::InvalidArguments {
            detail: "the program name is empty".to_owned(),
        });
    }
    let command_bytes: usize = argv.iter().map(String::len).sum();
    if command_bytes > MAX_COMMAND_BYTES {
        return Err(CapabilityError::InvalidArguments {
            detail: format!(
                "the command is {command_bytes} bytes; the limit is {MAX_COMMAND_BYTES}"
            ),
        });
    }
    Ok((program, arguments))
}

/// A bounded description of how a command went.
///
/// Quotes the *tail* of the streams, because that is where a failing command
/// puts the reason.
fn summarize(program: &str, exit_code: Option<i32>, stdout: &[u8], stderr: &[u8]) -> String {
    let status = match exit_code {
        Some(0) => "succeeded".to_owned(),
        Some(code) => format!("exited {code}"),
        None => "was signalled".to_owned(),
    };
    summarize_as(program, &status, stdout, stderr)
}

/// A bounded description of how a command went, its `status` as given.
fn summarize_as(program: &str, status: &str, stdout: &[u8], stderr: &[u8]) -> String {
    let mut summary = format!(
        "{program} {status}; {} bytes stdout, {} bytes stderr",
        stdout.len(),
        stderr.len()
    );
    let tail = if stderr.is_empty() { stdout } else { stderr };
    if !tail.is_empty() {
        let text = String::from_utf8_lossy(tail);
        let start = text.len().saturating_sub(SUMMARY_TAIL_BYTES);
        let mut from = start;
        while from < text.len() && !text.is_char_boundary(from) {
            from += 1;
        }
        summary.push('\n');
        summary.push_str(truncate_on_char_boundary(
            text[from..].trim_end(),
            SUMMARY_TAIL_BYTES,
        ));
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_summary_quotes_the_tail_where_the_error_is() {
        let stderr = format!(
            "{}error: the last thing that happened",
            "noise\n".repeat(400)
        );
        let summary = summarize("cargo", Some(101), b"", stderr.as_bytes());
        assert!(summary.contains("exited 101"));
        assert!(summary.contains("the last thing that happened"));
        assert!(summary.len() < stderr.len());
    }

    #[test]
    fn a_summary_of_a_quiet_success_stays_one_line() {
        let summary = summarize("true", Some(0), b"", b"");
        assert!(summary.contains("succeeded"));
        assert!(!summary.contains('\n'));
    }

    #[test]
    fn a_signalled_process_is_not_reported_as_an_exit_code() {
        let summary = summarize("sleep", None, b"", b"");
        assert!(summary.contains("signalled"));
    }

    #[test]
    fn a_multibyte_tail_does_not_split_a_character() {
        let stderr = "é".repeat(2000);
        let summary = summarize("x", Some(1), b"", stderr.as_bytes());
        assert!(summary.is_char_boundary(summary.len()));
    }
}
